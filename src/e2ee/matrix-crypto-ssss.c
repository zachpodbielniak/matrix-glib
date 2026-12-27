/* matrix-crypto-ssss.c - secret storage (SSSS) and secret sharing
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Secret storage keeps our private keys (cross-signing seeds, the key
 * backup key) in account data, encrypted with m.secret_storage.v1.aes-
 * hmac-sha2 under a key only the user holds (a recovery key, or one
 * derived from a passphrase with PBKDF2-SHA-512, 500000 iterations for
 * new keys).  The primitives are in matrix-secret-storage.c; this file
 * moves secrets between the server, the machine and the secret store.
 *   - A key is used only if its description carries a key check and the
 *     check passes; a secret is decrypted only after its MAC verifies.
 *   - Every secret obtained (from storage or from another device) is
 *     validated against the public key it must match before use.
 * Secret sharing (m.secret.request / m.secret.send) works only between
 * our own verified devices, and secrets travel only Olm-encrypted: a
 * plaintext m.secret.send is dropped (matrix-crypto-machine.c) and an
 * m.secret.send for a request we did not make is refused.
 */

#include "e2ee/matrix-crypto-machine-private.h"
#include "util/matrix-source.h"

#include <string.h>

static const gchar *const SECRET_NAMES[] = {
	MATRIX_SECRET_CROSS_SIGNING_MASTER,
	MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING,
	MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING,
	MATRIX_SECRET_MEGOLM_BACKUP,
	MATRIX_SECRET_DEHYDRATED_DEVICE,
	NULL
};

/* The account data path for @type. */
static gchar *
account_data_path(
	MatrixCryptoMachine *self,
	const gchar         *type
){
	g_autofree gchar *user = NULL;
	g_autofree gchar *escaped = NULL;

	user = matrix_http_escape_path_segment(self->user_id);
	escaped = matrix_http_escape_path_segment(type);
	return g_strconcat("/_matrix/client/v3/user/", user, "/account_data/", escaped, NULL);
}

/* The account data path of @type for the dehydration code, which
 * clears its secret from secret storage on request. */
gchar *
matrix_crypto_machine_account_data_path_internal(
	MatrixCryptoMachine *self,
	const gchar         *type
){
	return account_data_path(self, type);
}

/* Imports a decoded secret by its spec name. */
static gboolean
import_secret(
	MatrixCryptoMachine *self,
	const gchar         *name,
	const gchar         *encoded,
	GError             **error
){
	g_autoptr(GBytes) raw = NULL;
	guint8 *bytes;
	gsize len;

	bytes = matrix_unpadded_base64_decode(encoded, MATRIX_PICKLE_KEY_LEN, &len, error);
	if (bytes == NULL)
		return FALSE;
	raw = matrix_secure_bytes_new_take(bytes, len);
	if (len != MATRIX_PICKLE_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "A secret key must be 32 bytes");
		return FALSE;
	}
	if (strcmp(name, MATRIX_SECRET_MEGOLM_BACKUP) == 0)
		return matrix_crypto_machine_import_backup_key_internal(self, raw, error);
	if (strcmp(name, MATRIX_SECRET_DEHYDRATED_DEVICE) == 0)
		return matrix_crypto_machine_import_dehydration_key_internal(self, raw, error);
	return matrix_crypto_machine_import_cross_signing_seed_internal(self, name, raw, error);
}

/* ── Sequential account data writes ──────────────────────────────────── */

/*
 * Creating secret storage: the key description, each secret, and the
 * default key last, so that until everything is stored the account
 * keeps pointing at the key it had (or none), whose recovery key the
 * user knows.  For the same reason a secret is first written beside the
 * copies under other keys; those go once the new key is the default.
 */
typedef struct
{
	GPtrArray *paths;    /* gchar* */
	GPtrArray *bodies;   /* JsonNode* */
	GPtrArray *raws;     /* GBytes*: raws[i] is the secret in bodies[i + 1] */
	guint      n_secrets;/* paths[1 .. n_secrets] are secrets */
	guint      next;
	gboolean   merged;   /* a secret has copies under other keys */
	gboolean   cleaning; /* the new key is the default: dropping those */
	guint      late;     /* writes of secrets that changed meanwhile */
	gboolean   waiting;  /* only for those */
	GBytes    *key;
	gchar     *key_id;
	gchar     *result;   /* the recovery key (secret) */
} WriteData;

static void
write_data_free(
	gpointer data
){
	WriteData *wd;

	wd = data;
	g_ptr_array_unref(wd->paths);
	g_ptr_array_unref(wd->bodies);
	g_ptr_array_unref(wd->raws);
	g_clear_pointer(&wd->key, g_bytes_unref);
	g_free(wd->key_id);
	matrix_secure_free_string(wd->result);
	g_free(wd);
}

static void write_next(GTask *task);

static void
on_written(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	WriteData *wd;
	g_autoptr(JsonNode) root = NULL;
	GError *error;

	task = user_data;
	wd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error);
	if (root == NULL)
	{
		if (wd->cleaning)
		{
			/* the new storage is complete: its key must be shown */
			g_warning("E2EE: a secret keeps its copy under an earlier secret storage key: %s",
			          error->message);
			g_error_free(error);
			write_next(task);
			return;
		}
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	write_next(task);
}

/* Got what is stored under a secret's name: adds our copy to it. */
static void
on_secret_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	WriteData *wd;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *stored;
	GError *error;
	guint i;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	wd = g_task_get_task_data(task);
	i = wd->next - 1;
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL && !g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	g_clear_error(&error);
	stored = root != NULL && JSON_NODE_HOLDS_OBJECT(root) ?
	         matrix_json_get_object(json_node_get_object(root), "encrypted") : NULL;
	if (stored != NULL && json_object_get_size(stored) > 0)
	{
		JsonObject *ours;
		JsonObject *content;
		JsonObject *encrypted;
		JsonObjectIter iter;
		const gchar *id;
		JsonNode *copy;

		ours = matrix_json_get_object(json_node_get_object(g_ptr_array_index(wd->bodies, i)), "encrypted");
		content = json_object_new();
		encrypted = json_object_new();
		json_object_iter_init(&iter, stored);
		while (json_object_iter_next(&iter, &id, &copy))
			json_object_set_member(encrypted, id, json_node_copy(copy));
		json_object_set_object_member(encrypted, wd->key_id,
		                              json_object_ref(json_object_get_object_member(ours, wd->key_id)));
		json_object_set_object_member(content, "encrypted", encrypted);
		node = json_node_new(JSON_NODE_OBJECT);
		json_node_take_object(node, content);
		wd->merged = TRUE;
	}
	matrix_crypto_machine_request_internal(self, "PUT", g_ptr_array_index(wd->paths, i), NULL,
	                                       node != NULL ? node : g_ptr_array_index(wd->bodies, i), on_written, task);
}

/* Whether the secret written at @i of @wd is still the one we hold: a
 * new key backup, say, replaces its key while the rest is written. */
static gboolean
secret_is_current(
	MatrixCryptoMachine *self,
	WriteData           *wd,
	guint                i
){
	g_autoptr(GBytes) now = NULL;
	guint k;

	for (k = 0; SECRET_NAMES[k] != NULL; k++)
	{
		g_autofree gchar *path = account_data_path(self, SECRET_NAMES[k]);

		if (strcmp(path, g_ptr_array_index(wd->paths, i)) == 0)
			now = matrix_crypto_machine_get_local_secret_internal(self, SECRET_NAMES[k]);
	}
	return now != NULL && g_bytes_equal(now, g_ptr_array_index(wd->raws, i - 1));
}

/* A secret that changed while the storage was being created was written
 * after all, or could not be: the new storage stands, and its recovery key
 * must be shown. */
static void
on_late_written(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = user_data;
	g_autoptr(GError) error = NULL;
	WriteData *wd;

	wd = g_task_get_task_data(task);
	if (!matrix_crypto_machine_store_secret_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error) &&
	    !g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		g_warning("E2EE: could not store a secret in secret storage: %s", error->message);
	wd->late--;
	if (wd->waiting && wd->late == 0)
		write_next(task);
}

/* Everything is stored: from now on this session writes under the new
 * key.  Secrets that came or changed while it was being written follow,
 * and the creation ends after them. */
static void
storage_created(
	GTask *task
){
	MatrixCryptoMachine *self;
	WriteData *wd;
	guint i;

	self = g_task_get_source_object(task);
	wd = g_task_get_task_data(task);

	g_clear_pointer(&self->ssss_key, g_bytes_unref);
	self->ssss_key = g_steal_pointer(&wd->key);
	g_free(self->ssss_key_id);
	self->ssss_key_id = g_steal_pointer(&wd->key_id);
	for (i = 0; SECRET_NAMES[i] != NULL; i++)
	{
		g_autofree gchar *path = account_data_path(self, SECRET_NAMES[i]);
		g_autoptr(GBytes) held = NULL;
		guint at;

		held = matrix_crypto_machine_get_local_secret_internal(self, SECRET_NAMES[i]);
		if (held == NULL || (g_ptr_array_find_with_equal_func(wd->paths, path, g_str_equal, &at) &&
		                     secret_is_current(self, wd, at)))
			continue;
		wd->late++;
		matrix_crypto_machine_store_secret_async_internal(self, SECRET_NAMES[i], NULL, on_late_written,
		                                                  g_object_ref(task));
	}
}

static void
write_next(
	GTask *task
){
	MatrixCryptoMachine *self;
	WriteData *wd;
	guint i;

	self = g_task_get_source_object(task);
	wd = g_task_get_task_data(task);
	if (!wd->cleaning && wd->next >= wd->paths->len)
	{
		storage_created(task);
		wd->cleaning = TRUE;
		wd->next = 1;
	}
	/* one that changed was written anew, under the new key only */
	while (wd->cleaning && wd->merged && wd->next <= wd->n_secrets && !secret_is_current(self, wd, wd->next))
		wd->next++;
	if (wd->cleaning && (!wd->merged || wd->next > wd->n_secrets))
	{
		gchar *recovery;

		if (wd->late > 0)
		{
			wd->waiting = TRUE;
			return;   /* on_late_written() goes on */
		}
		recovery = wd->result;
		wd->result = NULL;
		g_task_return_pointer(task, recovery, (GDestroyNotify)matrix_secure_free_string);
		g_object_unref(task);
		return;
	}
	i = wd->next++;
	if (!wd->cleaning && i >= 1 && i <= wd->n_secrets)
	{
		matrix_crypto_machine_request_internal(self, "GET", g_ptr_array_index(wd->paths, i), NULL, NULL,
		                                       on_secret_read, task);
		return;
	}
	matrix_crypto_machine_request_internal(self, "PUT", g_ptr_array_index(wd->paths, i), NULL,
	                                       g_ptr_array_index(wd->bodies, i), on_written, task);
}

/* Queues one account data write. */
static void
queue_write(
	MatrixCryptoMachine *self,
	WriteData           *wd,
	const gchar         *type,
	JsonObject          *content
){
	JsonNode *node;

	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, content);
	g_ptr_array_add(wd->paths, account_data_path(self, type));
	g_ptr_array_add(wd->bodies, node);
}

/* Queues the encrypted copy of every secret we hold. */
static gboolean
queue_secrets(
	MatrixCryptoMachine *self,
	WriteData           *wd,
	GBytes              *key,
	const gchar         *key_id,
	GError             **error
){
	guint i;

	for (i = 0; SECRET_NAMES[i] != NULL; i++)
	{
		g_autoptr(GBytes) raw = NULL;
		g_autoptr(GBytes) encoded_bytes = NULL;
		g_autoptr(JsonObject) content = NULL;
		JsonObject *encrypted;
		JsonObject *per_key;
		gchar *encoded;

		raw = matrix_crypto_machine_get_local_secret_internal(self, SECRET_NAMES[i]);
		if (raw == NULL)
			continue;
		encoded = matrix_unpadded_base64_encode(g_bytes_get_data(raw, NULL), g_bytes_get_size(raw));
		encoded_bytes = matrix_secure_bytes_new(encoded, strlen(encoded));
		matrix_secure_free_string(encoded);
		per_key = matrix_secret_storage_encrypt(key, SECRET_NAMES[i], encoded_bytes, error);
		if (per_key == NULL)
			return FALSE;
		content = json_object_new();
		encrypted = json_object_new();
		json_object_set_object_member(encrypted, key_id, per_key);
		json_object_set_object_member(content, "encrypted", encrypted);
		queue_write(self, wd, SECRET_NAMES[i], content);
		g_ptr_array_add(wd->raws, g_steal_pointer(&raw));
	}
	return TRUE;
}

/* ── Passphrase keys, off the loop ───────────────────────────────────── */

/*
 * PBKDF2 with hundreds of thousands of iterations is seconds of CPU, and
 * the count of an existing key comes from account data: the server's
 * word.  Both derivations (a new passphrase key at bootstrap, and the
 * stored key's count at unlock, up to
 * MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS) ran on the client's main
 * context and froze it for as long (VENTURE #811).  They run on a worker
 * now; the completion comes back on the machine's context.
 */
typedef struct
{
	gchar *passphrase; /* secret */
	gchar *salt;
	guint  iterations;
} DeriveJob;

static void
derive_job_free(
	gpointer data
){
	DeriveJob *job;

	job = data;
	matrix_secure_free_string(job->passphrase);
	g_free(job->salt);
	g_free(job);
}

static void
derive_thread(
	GTask        *task,
	gpointer      source,
	gpointer      data,
	GCancellable *cancellable
){
	DeriveJob *job;
	GBytes *key;
	GError *error;

	(void)source;
	(void)cancellable;
	job = data;
	error = NULL;
	key = matrix_secret_storage_derive_passphrase_key(job->passphrase, job->salt, job->iterations, &error);
	if (key == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, key, (GDestroyNotify)g_bytes_unref);
}

/* Derives a passphrase key on a worker; @callback runs on @self's context. */
static void
derive_key_async(
	MatrixCryptoMachine *self,
	const gchar         *passphrase,
	const gchar         *salt,
	guint                iterations,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GMainContext *context;
	GTask *task;
	DeriveJob *job;

	/* the completion is attached to the thread-default context at
	 * creation: make that the machine's, wherever this was reached from */
	context = matrix_context_of(G_OBJECT(self));
	g_main_context_push_thread_default(context);
	task = g_task_new(self, cancellable, callback, user_data);
	g_main_context_pop_thread_default(context);
	g_task_set_source_tag(task, derive_key_async);
	job = g_new0(DeriveJob, 1);
	job->passphrase = g_strdup(passphrase);
	job->salt = g_strdup(salt);
	job->iterations = iterations;
	g_task_set_task_data(task, job, derive_job_free);
	g_task_run_in_thread(task, derive_thread);
	g_object_unref(task);
}

static GBytes *
derive_key_finish(
	GAsyncResult *result,
	GError      **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_crypto_machine_create_secret_storage_async:
 * @self: a #MatrixCryptoMachine
 * @passphrase: (nullable): a passphrase to derive the key from, or %NULL
 *   for a random key
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Creates a new default secret storage key and stores every secret this
 * device holds (cross-signing keys, backup key) encrypted under it.  A
 * passphrase key uses PBKDF2-SHA-512 with a random salt and
 * %MATRIX_SECRET_STORAGE_PBKDF2_ITERATIONS iterations.  The recovery key
 * (returned by the finish function) is the only way back if the
 * passphrase is forgotten.
 */
static void create_with_key(GTask *task, GBytes *key, const gchar *salt);

static void
on_create_key_derived(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	g_autoptr(GBytes) key = NULL;
	g_autofree gchar *salt = NULL;
	GError *error;

	(void)source;
	task = user_data;
	error = NULL;
	salt = g_strdup(((DeriveJob *)g_task_get_task_data(G_TASK(result)))->salt);
	key = derive_key_finish(result, &error);
	if (key == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	create_with_key(task, key, salt);
}

void
matrix_crypto_machine_create_secret_storage_async(
	MatrixCryptoMachine *self,
	const gchar         *passphrase,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	g_autoptr(GBytes) key = NULL;
	g_autofree gchar *salt = NULL;
	GError *error;
	guint8 *raw;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_create_secret_storage_async);
	error = NULL;
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}

	/* 1. The key: from the passphrase on a worker, or random. */
	if (passphrase != NULL)
	{
		salt = matrix_random_token(24, &error);
		if (salt == NULL)
		{
			g_task_return_error(task, error);
			g_object_unref(task);
			return;
		}
		derive_key_async(self, passphrase, salt, MATRIX_SECRET_STORAGE_PBKDF2_ITERATIONS, cancellable,
		                 on_create_key_derived, task);
		return;
	}
	raw = g_malloc(MATRIX_SECRET_STORAGE_KEY_LEN);
	if (!matrix_secure_random(raw, MATRIX_SECRET_STORAGE_KEY_LEN, &error))
	{
		g_free(raw);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	key = matrix_secure_bytes_new_take(raw, MATRIX_SECRET_STORAGE_KEY_LEN);
	create_with_key(task, key, NULL);
}

/* The rest of creating secret storage, once @key exists (@salt: the
 * passphrase salt, or NULL for a random key).  Consumes @task. */
static void
create_with_key(
	GTask       *task,
	GBytes      *key,
	const gchar *salt
){
	MatrixCryptoMachine *self;
	WriteData *wd;
	g_autoptr(JsonObject) description = NULL;
	g_autoptr(JsonObject) default_key = NULL;
	g_autofree gchar *key_id = NULL;
	g_autofree gchar *type = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	error = NULL;
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}
	key_id = matrix_random_token(16, &error);
	if (key_id == NULL)
		goto fail;
	description = matrix_secret_storage_create_key_description(key, NULL, salt,
	                                                           MATRIX_SECRET_STORAGE_PBKDF2_ITERATIONS, &error);
	if (description == NULL)
		goto fail;

	/* 2. Writes: key description, each secret, then the default key. */
	wd = g_new0(WriteData, 1);
	wd->paths = g_ptr_array_new_with_free_func(g_free);
	wd->bodies = g_ptr_array_new_with_free_func((GDestroyNotify)json_node_unref);
	wd->raws = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
	g_task_set_task_data(task, wd, write_data_free);
	type = g_strconcat("m.secret_storage.key.", key_id, NULL);
	queue_write(self, wd, type, description);
	if (!queue_secrets(self, wd, key, key_id, &error))
		goto fail;
	wd->n_secrets = wd->paths->len - 1;
	default_key = json_object_new();
	json_object_set_string_member(default_key, "key", key_id);
	queue_write(self, wd, "m.secret_storage.default_key", default_key);
	wd->result = matrix_recovery_key_encode(key, &error);
	if (wd->result == NULL)
		goto fail;

	/* Kept for this session (new secrets, e.g. a backup key), once
	 * everything is stored. */
	wd->key = g_bytes_ref(key);
	wd->key_id = g_strdup(key_id);
	write_next(task);
	return;

fail:
	g_task_return_error(task, error);
	g_object_unref(task);
}

/**
 * matrix_crypto_machine_create_secret_storage_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_create_secret_storage_async().
 *
 * Returns: (transfer full) (nullable): the recovery key (secret: show it
 *   once, then free it with matrix_secure_free_string()), or %NULL
 */
gchar *
matrix_crypto_machine_create_secret_storage_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Unlocking ───────────────────────────────────────────────────────── */

typedef struct
{
	gchar  *recovery_key;   /* secret */
	gchar  *passphrase;     /* secret */
	gchar  *key_id;
	GBytes *key;
	JsonObject *description; /* the key's description, while the key is derived */
	guint   next_secret;
	guint   imported;
} UnlockData;

static void
unlock_data_free(
	gpointer data
){
	UnlockData *ud;

	ud = data;
	matrix_secure_free_string(ud->recovery_key);
	matrix_secure_free_string(ud->passphrase);
	g_free(ud->key_id);
	g_clear_pointer(&ud->key, g_bytes_unref);
	g_clear_pointer(&ud->description, json_object_unref);
	g_free(ud);
}

static void fetch_next_secret(GTask *task);

static void
on_secret_fetched(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	UnlockData *ud;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) secret = NULL;
	g_autofree gchar *text = NULL;
	JsonObject *encrypted;
	const gchar *name;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	ud = g_task_get_task_data(task);
	name = SECRET_NAMES[ud->next_secret - 1];
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	encrypted = root != NULL ? matrix_json_get_object(matrix_json_get_object(json_node_get_object(root),
	                                                                         "encrypted"), ud->key_id) : NULL;
	if (encrypted == NULL)
	{
		/* Not stored (or not under this key): nothing to import. */
		fetch_next_secret(task);
		return;
	}
	secret = matrix_secret_storage_decrypt(ud->key, name, encrypted, &error);
	if (secret == NULL)
	{
		/* The key check passed, so a MAC failure here is tampering. */
		g_autofree gchar *msg = NULL;

		msg = g_strdup_printf("Secret %s in secret storage failed its check: %s", name, error->message);
		matrix_crypto_machine_security_warning_internal(self, error->code, msg);
		fetch_next_secret(task);
		return;
	}
	text = g_strndup(g_bytes_get_data(secret, NULL), g_bytes_get_size(secret));
	g_clear_error(&error);
	if (import_secret(self, name, text, &error))
	{
		ud->imported++;
		/* the self-signing key signs this device, as the gossip path does
		 * (#273: without it the session stayed unverified to others) */
		if (strcmp(name, MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING) == 0)
		{
			/* a new key: the repair may look again (when this device's
			 * keys are not known yet, signing here does nothing and the
			 * next keys query signs it) */
			self->own_device_repaired = FALSE;
			matrix_crypto_machine_sign_own_device_internal(self, self->device_id);
		}
	}
	else
	{
		g_autofree gchar *msg = NULL;

		msg = g_strdup_printf("Secret %s was not imported: %s", name, error->message);
		matrix_crypto_machine_security_warning_internal(self, error->code, msg);
	}
	matrix_secure_wipe(text, strlen(text));
	fetch_next_secret(task);
}

static void
fetch_next_secret(
	GTask *task
){
	MatrixCryptoMachine *self;
	UnlockData *ud;
	g_autofree gchar *path = NULL;

	self = g_task_get_source_object(task);
	ud = g_task_get_task_data(task);
	if (SECRET_NAMES[ud->next_secret] == NULL)
	{
		g_clear_pointer(&self->ssss_key, g_bytes_unref);
		self->ssss_key = g_bytes_ref(ud->key);
		g_free(self->ssss_key_id);
		self->ssss_key_id = g_strdup(ud->key_id);
		matrix_crypto_machine_recompute_trust_internal(self);
		matrix_crypto_machine_emit_devices_changed_internal(self, self->user_id);
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	path = account_data_path(self, SECRET_NAMES[ud->next_secret++]);
	matrix_crypto_machine_request_internal(self, "GET", path, NULL, NULL, on_secret_fetched, task);
}

static void
on_own_identity_fresh(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_ensure_devices_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: own key query failed: %s", error->message);
	fetch_next_secret(user_data);
}

/* The candidate key is in ud->key: check it, then fetch the secrets.
 * Consumes @task. */
static void
unlock_with_key(
	GTask *task
){
	MatrixCryptoMachine *self;
	UnlockData *ud;
	GError *error;
	const gchar *users[2];

	self = g_task_get_source_object(task);
	ud = g_task_get_task_data(task);
	error = NULL;

	/* The key check must pass before any secret is touched. */
	if (!matrix_secret_storage_check_key(ud->key, ud->description, &error))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* Our published identity is what imported seeds are checked against. */
	users[0] = self->user_id;
	users[1] = NULL;
	matrix_crypto_machine_ensure_devices_async_internal(self, users, NULL, on_own_identity_fresh, task);
}

static void
on_unlock_key_derived(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	UnlockData *ud;
	GError *error;

	(void)source;
	task = user_data;
	ud = g_task_get_task_data(task);
	error = NULL;
	ud->key = derive_key_finish(result, &error);
	if (ud->key == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	unlock_with_key(task);
}

static void
on_key_description(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	UnlockData *ud;
	g_autoptr(JsonNode) root = NULL;
	JsonObject *description;
	JsonObject *pp;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	ud = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root) || json_node_get_object(root) == NULL)
	{
		if (error == NULL)
			error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed secret storage key");
		goto fail;
	}
	description = json_node_get_object(root);
	ud->description = json_object_ref(description);

	/* Derive the candidate key: a recovery key is decoded at once; a
	 * passphrase is stretched on a worker, with the server's iteration
	 * count bounded first. */
	if (ud->recovery_key != NULL)
	{
		ud->key = matrix_recovery_key_decode(ud->recovery_key, &error);
		if (ud->key == NULL)
			goto fail;
		unlock_with_key(task);
		return;
	}
	{
		gint64 iterations;
		const gchar *salt;

		pp = matrix_json_get_object(description, "passphrase");
		salt = pp != NULL ? matrix_json_object_get_string(pp, "salt") : NULL;
		if (pp == NULL || g_strcmp0(matrix_json_object_get_string(pp, "algorithm"), "m.pbkdf2") != 0 ||
		    salt == NULL || !matrix_json_object_get_int(pp, "iterations", &iterations) || iterations <= 0 ||
		    iterations > MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS)
		{
			error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
			                            "The secret storage key cannot be derived from a passphrase");
			goto fail;
		}
		derive_key_async(self, ud->passphrase, salt, (guint)iterations, g_task_get_cancellable(task),
		                 on_unlock_key_derived, task);
		return;
	}

fail:
	g_task_return_error(task, error);
	g_object_unref(task);
}

static void
on_default_key(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	UnlockData *ud;
	g_autoptr(JsonNode) root = NULL;
	g_autofree gchar *type = NULL;
	g_autofree gchar *path = NULL;
	const gchar *key_id;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	ud = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	key_id = root != NULL ? matrix_json_object_get_string(json_node_get_object(root), "key") : NULL;
	if (key_id == NULL || *key_id == '\0' || strlen(key_id) > 255)
	{
		if (error == NULL)
			error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "No default secret storage key");
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	ud->key_id = g_strdup(key_id);
	type = g_strconcat("m.secret_storage.key.", key_id, NULL);
	path = account_data_path(self, type);
	matrix_crypto_machine_request_internal(self, "GET", path, NULL, NULL, on_key_description, task);
}

/**
 * matrix_crypto_machine_unlock_secret_storage_async:
 * @self: a #MatrixCryptoMachine
 * @recovery_key: (nullable): the recovery key
 * @passphrase: (nullable): the passphrase (exactly one of the two)
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Opens the default secret storage key and imports the secrets stored
 * under it: cross-signing keys (accepted only if they match our published
 * identity) and the key backup key (only if it matches the backup).  A
 * wrong key fails with %MATRIX_ERROR_SIGNATURE before any secret is
 * decrypted; a recovery key with a typo fails with %MATRIX_ERROR_DECODE.
 */
void
matrix_crypto_machine_unlock_secret_storage_async(
	MatrixCryptoMachine *self,
	const gchar         *recovery_key,
	const gchar         *passphrase,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	UnlockData *ud;
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_unlock_secret_storage_async);
	if (!self->ready || (recovery_key == NULL) == (passphrase == NULL))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Give exactly one of a recovery key and a passphrase");
		g_object_unref(task);
		return;
	}
	ud = g_new0(UnlockData, 1);
	ud->recovery_key = g_strdup(recovery_key);
	ud->passphrase = g_strdup(passphrase);
	g_task_set_task_data(task, ud, unlock_data_free);
	path = account_data_path(self, "m.secret_storage.default_key");
	matrix_crypto_machine_request_internal(self, "GET", path, NULL, NULL, on_default_key, task);
}

/**
 * matrix_crypto_machine_unlock_secret_storage_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_unlock_secret_storage_async().
 *
 * Returns: %TRUE if the key was right (secrets that failed their own
 *   checks are reported through #MatrixCryptoMachine::security-warning)
 */
gboolean
matrix_crypto_machine_unlock_secret_storage_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Storing one more secret ─────────────────────────────────────────── */

typedef struct
{
	gchar   *name;
	gchar   *key_id;     /* the secret storage key the write is for */
	GBytes  *written;    /* the secret in the request on its way; wipe-on-free */
	guint    failures;
} StoreSecretData;

static void
store_secret_data_free(
	gpointer data
){
	StoreSecretData *sd;

	sd = data;
	g_free(sd->name);
	g_free(sd->key_id);
	g_clear_pointer(&sd->written, g_bytes_unref);
	g_free(sd);
}

static void store_secret_start(GTask *task);

static gboolean
on_store_secret_retry(
	gpointer user_data
){
	g_autoptr(MatrixCryptoMachine) self = NULL;
	GTask *task;

	task = user_data;
	self = g_object_ref(g_task_get_source_object(task));
	if (g_cancellable_is_cancelled(self->cancellable))
	{
		g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "The crypto machine was stopped");
		g_object_unref(task);
	}
	else
		store_secret_start(task);
	matrix_crypto_machine_op_end_internal(self);
	return G_SOURCE_REMOVE;
}

/* A step of @task (taken) failed with @error (taken): once more after a
 * wait if that may help. */
static void
store_secret_failed(
	GTask  *task,
	GError *error
){
	MatrixCryptoMachine *self;
	StoreSecretData *sd;

	self = g_task_get_source_object(task);
	sd = g_task_get_task_data(task);
	if ((!g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_HTTP) &&
	     !g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED)) ||
	    sd->failures >= MATRIX_E2EE_STORE_SECRET_RETRIES)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	g_debug("E2EE: storing %s in secret storage failed, trying again: %s", sd->name, error->message);
	g_error_free(error);
	matrix_crypto_machine_op_begin_internal(self);
	matrix_timeout_add(matrix_context_of(G_OBJECT(self)), MATRIX_E2EE_STORE_SECRET_RETRY_MS << sd->failures++,
	                   on_store_secret_retry, task);
}

static void
on_secret_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	StoreSecretData *sd;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GBytes) now = NULL;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	sd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_passing_internal(self, result, &error);
	if (root == NULL)
	{
		store_secret_failed(task, error);
		return;
	}
	/* replaced while it was on its way: the new one belongs there */
	now = matrix_crypto_machine_get_local_secret_internal(self, sd->name);
	if (now != NULL && !g_bytes_equal(now, sd->written))
	{
		store_secret_start(task);
		return;
	}
	g_task_return_boolean(task, TRUE);
	g_object_unref(task);
}

/* Encrypts the secret as it is now and writes it (takes @task). */
static void
store_secret_write(
	GTask *task
){
	MatrixCryptoMachine *self;
	StoreSecretData *sd;
	g_autoptr(GBytes) encoded_bytes = NULL;
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *path = NULL;
	JsonObject *encrypted;
	JsonObject *per_key;
	GError *error;
	gchar *encoded;

	self = g_task_get_source_object(task);
	sd = g_task_get_task_data(task);
	error = NULL;
	g_clear_pointer(&sd->written, g_bytes_unref);
	sd->written = matrix_crypto_machine_get_local_secret_internal(self, sd->name);
	if (sd->written == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY, "This device does not hold the secret");
		g_object_unref(task);
		return;
	}
	encoded = matrix_unpadded_base64_encode(g_bytes_get_data(sd->written, NULL), g_bytes_get_size(sd->written));
	encoded_bytes = matrix_secure_bytes_new(encoded, strlen(encoded));
	matrix_secure_free_string(encoded);
	per_key = matrix_secret_storage_encrypt(self->ssss_key, sd->name, encoded_bytes, &error);
	if (per_key == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	content = json_object_new();
	encrypted = json_object_new();
	json_object_set_object_member(encrypted, sd->key_id, per_key);
	json_object_set_object_member(content, "encrypted", encrypted);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, content);
	path = account_data_path(self, sd->name);
	matrix_crypto_machine_request_internal(self, "PUT", path, NULL, node, on_secret_stored, task);
}

static void
on_store_secret_default(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	StoreSecretData *sd;
	g_autoptr(JsonNode) root = NULL;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	sd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_passing_internal(self, result, &error);
	if (root == NULL && !g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		store_secret_failed(task, error);
		return;
	}
	g_clear_error(&error);
	if (self->ssss_key == NULL || g_strcmp0(self->ssss_key_id, sd->key_id) != 0)
	{
		/* closed, or created anew here, while we asked: from the start */
		store_secret_start(task);
		return;
	}
	if (root == NULL ||
	    g_strcmp0(matrix_json_object_get_string(json_node_get_object(root), "key"), sd->key_id) != 0)
	{
		/* Secret storage was set up again elsewhere (or removed).  Our key
		 * opens nothing the user has a recovery key for, and a write under
		 * it would replace the copy that one opens. */
		g_clear_pointer(&self->ssss_key, g_bytes_unref);
		g_clear_pointer(&self->ssss_key_id, g_free);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "Secret storage was replaced since it was opened; unlock it again");
		g_object_unref(task);
		return;
	}
	store_secret_write(task);
}

/* Begins a try of @task (taken): is our key still the default one? */
static void
store_secret_start(
	GTask *task
){
	MatrixCryptoMachine *self;
	StoreSecretData *sd;
	g_autofree gchar *path = NULL;

	self = g_task_get_source_object(task);
	sd = g_task_get_task_data(task);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	if (self->ssss_key == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY, "Secret storage is not open");
		g_object_unref(task);
		return;
	}
	g_free(sd->key_id);
	sd->key_id = g_strdup(self->ssss_key_id);
	path = account_data_path(self, "m.secret_storage.default_key");
	matrix_crypto_machine_request_internal(self, "GET", path, NULL, NULL, on_store_secret_default, task);
}

/*
 * matrix_crypto_machine_store_secret_async_internal:
 *
 * Writes the secret @name we hold to secret storage: %MATRIX_ERROR_KEY if
 * that is not open, %MATRIX_ERROR_UNTRUSTED (and closed) if its key is no
 * longer the account's default.  Failures that may pass are tried again
 * MATRIX_E2EE_STORE_SECRET_RETRIES times.
 */
void
matrix_crypto_machine_store_secret_async_internal(
	MatrixCryptoMachine *self,
	const gchar         *name,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	StoreSecretData *sd;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_store_secret_async_internal);
	sd = g_new0(StoreSecretData, 1);
	sd->name = g_strdup(name);
	g_task_set_task_data(task, sd, store_secret_data_free);
	store_secret_start(task);
}

gboolean
matrix_crypto_machine_store_secret_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_crypto_machine_is_secret_storage_open:
 * @self: a #MatrixCryptoMachine
 *
 * Whether secret storage was created or unlocked in this session, so a
 * new secret (the key of a key backup created now) can be stored there.
 * The key is never kept past the session: after a restart this is %FALSE
 * until matrix_crypto_machine_unlock_secret_storage_async() or
 * matrix_crypto_machine_create_secret_storage_async() completes.  It says
 * nothing about whether the account has a secret storage.
 *
 * Returns: %TRUE if secret storage is open
 *
 * Since: 0.25.0
 */
gboolean
matrix_crypto_machine_is_secret_storage_open(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	return self->ssss_key != NULL;
}

/* ── Secret sharing ──────────────────────────────────────────────────── */

static gboolean
is_known_secret(
	const gchar *name
){
	return name != NULL && g_strv_contains(SECRET_NAMES, name);
}

static void
on_secret_request_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_send_to_device_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: secret request failed: %s", error->message);
}

/**
 * matrix_crypto_machine_request_secrets:
 * @self: a #MatrixCryptoMachine
 * @error: return location for a #GError
 *
 * Asks our own verified devices for the secrets this device lacks
 * (cross-signing keys, backup key) with `m.secret.request`.  Replies are
 * accepted only Olm-encrypted from those devices and only if the secret
 * matches the public key it belongs to.
 *
 * Returns: %TRUE if a request was sent; %MATRIX_ERROR_UNTRUSTED when we
 *   have no verified device to ask
 */
gboolean
matrix_crypto_machine_request_secrets(
	MatrixCryptoMachine *self,
	GError             **error
){
	g_autoptr(JsonObject) messages = NULL;
	MatrixUserDevices *own;
	GHashTableIter iter;
	gpointer value;
	guint i;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	own = self->ready ? matrix_crypto_machine_lookup_user_internal(self, self->user_id) : NULL;
	if (own == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED, "No verified device to ask");
		return FALSE;
	}
	for (i = 0; SECRET_NAMES[i] != NULL; i++)
	{
		g_autoptr(GBytes) have = NULL;
		g_autoptr(JsonObject) content = NULL;
		g_autofree gchar *request_id = NULL;
		JsonObject *per_user;

		have = matrix_crypto_machine_get_local_secret_internal(self, SECRET_NAMES[i]);
		if (have != NULL)
			continue;
		request_id = matrix_http_new_transaction_id();
		content = json_object_new();
		json_object_set_string_member(content, "name", SECRET_NAMES[i]);
		json_object_set_string_member(content, "action", "request");
		json_object_set_string_member(content, "requesting_device_id", self->device_id);
		json_object_set_string_member(content, "request_id", request_id);

		messages = json_object_new();
		per_user = json_object_new();
		g_hash_table_iter_init(&iter, own->devices);
		while (g_hash_table_iter_next(&iter, NULL, &value))
		{
			MatrixDevice *device;

			device = value;
			if (g_strcmp0(device->device_id, self->device_id) != 0 && !device->dehydrated &&
			    matrix_device_is_verified(device))
				json_object_set_object_member(per_user, device->device_id, json_object_ref(content));
		}
		if (json_object_get_size(per_user) == 0)
		{
			json_object_unref(per_user);
			g_clear_pointer(&messages, json_object_unref);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED, "No verified device to ask");
			return FALSE;
		}
		json_object_set_object_member(messages, self->user_id, per_user);
		g_hash_table_replace(self->secret_requests, g_strdup(request_id), g_strdup(SECRET_NAMES[i]));
		matrix_crypto_machine_send_to_device_internal(self, "m.secret.request", messages, on_secret_request_sent,
		                                              NULL);
		g_clear_pointer(&messages, json_object_unref);
	}
	return TRUE;
}

static void
on_secret_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_send_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: could not send a secret: %s", error->message);
}

/* Answers m.secret.request: own verified devices only, Olm only. */
void
matrix_crypto_machine_handle_secret_request_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	JsonObject          *content
){
	g_autoptr(GBytes) raw = NULL;
	g_autoptr(JsonObject) reply = NULL;
	g_autoptr(GPtrArray) devices = NULL;
	MatrixDevice *device;
	const gchar *name;
	const gchar *requesting;
	const gchar *request_id;
	gchar *encoded;

	if (g_strcmp0(matrix_json_object_get_string(content, "action"), "request") != 0)
		return;
	name = matrix_json_object_get_string(content, "name");
	requesting = matrix_json_object_get_string(content, "requesting_device_id");
	request_id = matrix_json_object_get_string(content, "request_id");
	if (g_strcmp0(sender, self->user_id) != 0 || !is_known_secret(name) || requesting == NULL ||
	    request_id == NULL || strlen(request_id) > 255 || g_strcmp0(requesting, self->device_id) == 0)
		return;
	device = matrix_crypto_machine_get_device(self, sender, requesting);
	if (device == NULL || device->dehydrated || !matrix_device_is_verified(device))
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "Refused a secret request from an unverified device");
		return;
	}
	raw = matrix_crypto_machine_get_local_secret_internal(self, name);
	if (raw == NULL)
		return;
	encoded = matrix_unpadded_base64_encode(g_bytes_get_data(raw, NULL), g_bytes_get_size(raw));
	reply = json_object_new();
	json_object_set_string_member(reply, "request_id", request_id);
	json_object_set_string_member(reply, "secret", encoded);
	matrix_secure_free_string(encoded);
	devices = g_ptr_array_new();
	g_ptr_array_add(devices, device);
	matrix_crypto_machine_send_olm_async_internal(self, devices, "m.secret.send", reply, on_secret_sent, NULL);
	matrix_e2ee_json_wipe_object(reply);
}

/* Accepts an Olm-decrypted m.secret.send for one of our requests. */
void
matrix_crypto_machine_handle_secret_send_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	MatrixDevice        *device,
	JsonObject          *content
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *name = NULL;
	g_autofree gchar *stolen_id = NULL;
	const gchar *request_id;
	const gchar *secret;

	request_id = matrix_json_object_get_string(content, "request_id");
	secret = matrix_json_object_get_string(content, "secret");
	if (request_id == NULL || secret == NULL)
		return;
	if (g_strcmp0(sender, self->user_id) != 0 || !matrix_device_is_verified(device) ||
	    !g_hash_table_steal_extended(self->secret_requests, request_id, (gpointer *)&stolen_id,
	                                 (gpointer *)&name))
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "Refused a secret that was not requested from one of "
		                                                "our own verified devices");
		return;
	}
	if (!import_secret(self, name, secret, &error))
	{
		g_autofree gchar *msg = NULL;

		msg = g_strdup_printf("Refused the shared secret %s: %s", name, error->message);
		matrix_crypto_machine_security_warning_internal(self, error->code, msg);
		return;
	}
	if (strcmp(name, MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING) == 0)
	{
		matrix_crypto_machine_sign_own_device_internal(self, self->device_id);
		self->own_device_repaired = TRUE;
		/* and the sessions verified here before the key was */
		matrix_crypto_machine_repair_own_device_internal(self);
	}
	matrix_crypto_machine_emit_devices_changed_internal(self, self->user_id);
}
