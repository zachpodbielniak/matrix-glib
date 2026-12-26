/* matrix-crypto-backup.c - server-side key backup (m.megolm_backup.v1.curve25519-aes-sha2)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Room keys are backed up encrypted to a Curve25519 public key whose
 * private half only the user holds (in secret storage, or as a recovery
 * key).  The scheme does not authenticate ciphertexts, so trust rests
 * entirely on knowing the right public key:
 *   - a backup version is used for uploads only if its auth_data is
 *     signed by our trusted master key or by one of our own verified
 *     devices, or if its public key is the public half of the backup key
 *     we hold.  A server that substitutes its own public key gets
 *     nothing;
 *   - a backup decryption key is accepted only if its public key equals
 *     the backup's;
 *   - restored keys are stored as "from backup": untrusted for sender
 *     authentication (MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED) and
 *     still subject to replay protection;
 *   - every restored session must decrypt to the session id it is listed
 *     under, in a valid room.
 */

#include "e2ee/matrix-crypto-machine-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define BACKUP_BATCH (100)

/* ── State ───────────────────────────────────────────────────────────── */

static void
save_backup_record(
	MatrixCryptoMachine *self
){
	g_autoptr(JsonObject) record = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *json = NULL;
	MatrixStore *store;

	store = matrix_crypto_machine_get_store_internal(self);
	if (store == NULL)
		return;
	record = json_object_new();
	if (self->backup_version != NULL)
		json_object_set_string_member(record, "version", self->backup_version);
	if (self->backup_public_key != NULL)
		json_object_set_string_member(record, "public_key", self->backup_public_key);
	json_object_set_int_member(record, "state", self->backup_state);
	json = matrix_json_object_to_string(record);
	if (!matrix_store_set_value(store, MATRIX_E2EE_KEY_BACKUP, json, &error))
		g_warning("E2EE: could not persist the backup state: %s", error->message);
}

/* The Curve25519 public key of a 32-byte backup decryption key. */
static gchar *
public_key_of(
	MatrixCryptoMachine *self,
	GBytes              *key,
	GError             **error
){
	g_autoptr(MatrixPkDecryption) decryption = NULL;

	decryption = matrix_crypto_provider_create_pk_decryption(self->provider, key, error);
	if (decryption == NULL)
		return NULL;
	return matrix_pk_decryption_get_public_key(decryption);
}

/* Restores the persisted backup state from its record, read on the
 * store's thread (trust is re-derived: a stored "trusted" state stays
 * only while the key, if any, still matches). */
void
matrix_crypto_machine_restore_backup_internal(
	MatrixCryptoMachine *self,
	JsonObject          *record
){
	gint64 state;

	if (record == NULL)
		return;
	self->backup_version = g_strdup(matrix_json_object_get_string(record, "version"));
	self->backup_public_key = g_strdup(matrix_json_object_get_string(record, "public_key"));
	if (matrix_json_object_get_int(record, "state", &state) &&
	    (state == MATRIX_KEY_BACKUP_STATE_ENABLED || state == MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY ||
	     state == MATRIX_KEY_BACKUP_STATE_NONE || state == MATRIX_KEY_BACKUP_STATE_UNTRUSTED) &&
	    self->backup_version != NULL)
		self->backup_state = (MatrixKeyBackupState)state;
}

/* The backup was checked for a key that arrived before it: import it now. */
static void
on_pending_backup_checked(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self = MATRIX_CRYPTO_MACHINE(source);
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;

	(void)user_data;
	(void)matrix_crypto_machine_check_key_backup_finish(self, result, &error);
	key = g_steal_pointer(&self->pending_backup_key);
	if (key == NULL)
		return;
	if (self->backup_public_key == NULL)
	{
		g_message("E2EE: a shared backup key was dropped: there is no key backup to use it with%s%s",
		          error != NULL ? ": " : "", error != NULL ? error->message : "");
		return;
	}
	if (!matrix_crypto_machine_import_backup_key_internal(self, key, &error))
		g_message("E2EE: Refused the shared secret m.megolm_backup.v1: %s", error->message);
}

/* Accepts a backup decryption key only if it matches the backup.  A key
 * that arrives before this device checked the server's backup (a new
 * session verified by another, which shares the key at once) is held
 * while the backup is checked, then imported if it matches: refusing it
 * would leave the new session unable to read history from before it. */
gboolean
matrix_crypto_machine_import_backup_key_internal(
	MatrixCryptoMachine *self,
	GBytes              *key,
	GError             **error
){
	g_autofree gchar *pub = NULL;
	gboolean is_new;

	pub = public_key_of(self, key, error);
	if (pub == NULL)
		return FALSE;
	if (self->backup_public_key == NULL && self->ready)
	{
		g_clear_pointer(&self->pending_backup_key, g_bytes_unref);
		self->pending_backup_key = matrix_secure_bytes_new(g_bytes_get_data(key, NULL), g_bytes_get_size(key));
		matrix_crypto_machine_check_key_backup_async(self, NULL, on_pending_backup_checked, NULL);
		return TRUE;
	}
	if (self->backup_public_key == NULL || strcmp(pub, self->backup_public_key) != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "The backup key does not match the current key backup");
		return FALSE;
	}
	is_new = self->backup_key == NULL || !g_bytes_equal(self->backup_key, key);
	g_clear_pointer(&self->backup_key, g_bytes_unref);
	self->backup_key = matrix_secure_bytes_new(g_bytes_get_data(key, NULL), g_bytes_get_size(key));
	matrix_crypto_machine_store_secret_internal(self, MATRIX_E2EE_SECRET_BACKUP, key);
	if (self->backup_state == MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY ||
	    self->backup_state == MATRIX_KEY_BACKUP_STATE_UNTRUSTED)
		matrix_crypto_machine_set_backup_state_internal(self, MATRIX_KEY_BACKUP_STATE_ENABLED);
	save_backup_record(self);
	/* a key we did not hold: sessions missing until now may be in the
	 * backup (lookups that found nothing could not have opened them),
	 * and the application may want to restore it */
	if (is_new)
	{
		g_hash_table_remove_all(self->backup_lookups);
		matrix_crypto_machine_backup_key_received_internal(self);
	}
	return TRUE;
}

/**
 * matrix_crypto_machine_get_key_backup_state:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: the #MatrixKeyBackupState
 */
MatrixKeyBackupState
matrix_crypto_machine_get_key_backup_state(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), MATRIX_KEY_BACKUP_STATE_UNKNOWN);
	return self->backup_state;
}

/**
 * matrix_crypto_machine_get_key_backup_version:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: (nullable): the backup version in use, or %NULL
 */
const gchar *
matrix_crypto_machine_get_key_backup_version(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	return self->backup_version;
}

/* ── Checking the server's backup ────────────────────────────────────── */

/* Whether @auth_data is signed by our trusted master key or one of our
 * own verified devices. */
static gboolean
auth_data_trusted(
	MatrixCryptoMachine *self,
	JsonObject          *auth_data
){
	MatrixUserDevices *own;
	JsonObject *mine;
	JsonObjectIter iter;
	const gchar *key_id;

	own = matrix_crypto_machine_lookup_user_internal(self, self->user_id);
	mine = matrix_json_get_object(matrix_json_get_object(auth_data, "signatures"), self->user_id);
	if (own == NULL || mine == NULL)
		return FALSE;
	json_object_iter_init(&iter, mine);
	while (json_object_iter_next(&iter, &key_id, NULL))
	{
		const gchar *id;
		MatrixDevice *device;

		if (!g_str_has_prefix(key_id, "ed25519:"))
			continue;
		id = key_id + 8;

		/* Our master key, if this device trusts it. */
		if (own->identity != NULL && g_strcmp0(own->identity->master_key, id) == 0 &&
		    matrix_crypto_machine_own_identity_trusted_internal(self) &&
		    matrix_e2ee_verify_json_signature(self->provider, auth_data, self->user_id, key_id, id, NULL))
			return TRUE;

		/* Or one of our verified devices (this one included). */
		device = g_hash_table_lookup(own->devices, id);
		if (device != NULL && matrix_device_is_verified(device) &&
		    matrix_e2ee_verify_json_signature(self->provider, auth_data, self->user_id, key_id, device->ed25519,
		                                      NULL))
			return TRUE;
	}
	return FALSE;
}

/* Applies a GET /room_keys/version response (or its absence). */
static MatrixKeyBackupState
apply_backup_version(
	MatrixCryptoMachine *self,
	JsonObject          *info
){
	JsonObject *auth_data;
	const gchar *version;
	const gchar *public_key;
	g_autofree gchar *held_pub = NULL;
	gboolean trusted;
	gboolean key_matches;
	MatrixKeyBackupState state;

	self->backup_recheck = FALSE;   /* this is the answer it waited for */
	if (info == NULL)
	{
		g_clear_pointer(&self->backup_version, g_free);
		g_clear_pointer(&self->backup_public_key, g_free);
		matrix_crypto_machine_set_backup_state_internal(self, MATRIX_KEY_BACKUP_STATE_NONE);
		save_backup_record(self);
		return MATRIX_KEY_BACKUP_STATE_NONE;
	}
	version = matrix_json_object_get_string(info, "version");
	auth_data = matrix_json_get_object(info, "auth_data");
	public_key = auth_data != NULL ? matrix_json_object_get_string(auth_data, "public_key") : NULL;
	if (g_strcmp0(matrix_json_object_get_string(info, "algorithm"), MATRIX_BACKUP_ALGORITHM) != 0 ||
	    version == NULL || strlen(version) > 255 || public_key == NULL || strlen(public_key) != 43)
	{
		/* Unknown algorithm or malformed: never used. */
		matrix_crypto_machine_set_backup_state_internal(self, MATRIX_KEY_BACKUP_STATE_UNTRUSTED);
		return MATRIX_KEY_BACKUP_STATE_UNTRUSTED;
	}

	/* A new version invalidates "backed up" marks. */
	if (g_strcmp0(self->backup_version, version) != 0)
	{
		GHashTableIter iter;
		gpointer value;

		g_hash_table_iter_init(&iter, self->inbound);
		while (g_hash_table_iter_next(&iter, NULL, &value))
		{
			MatrixInboundEntry *entry;

			entry = value;
			if (entry->backed_up)
			{
				entry->backed_up = FALSE;
				matrix_crypto_machine_save_inbound_internal(self, entry);
			}
		}
	}
	g_free(self->backup_version);
	self->backup_version = g_strdup(version);
	g_free(self->backup_public_key);
	self->backup_public_key = g_strdup(public_key);

	held_pub = self->backup_key != NULL ? public_key_of(self, self->backup_key, NULL) : NULL;
	key_matches = held_pub != NULL && strcmp(held_pub, public_key) == 0;
	trusted = key_matches || auth_data_trusted(self, auth_data);
	if (!trusted)
		state = MATRIX_KEY_BACKUP_STATE_UNTRUSTED;
	else if (key_matches)
		state = MATRIX_KEY_BACKUP_STATE_ENABLED;
	else
		state = MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY;
	matrix_crypto_machine_set_backup_state_internal(self, state);
	save_backup_record(self);
	if (state != MATRIX_KEY_BACKUP_STATE_UNTRUSTED)
		matrix_crypto_machine_schedule_backup_internal(self);
	return state;
}

static void
on_backup_version(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
		{
			g_clear_error(&error);
			g_task_return_int(task, apply_backup_version(self, NULL));
			return;
		}
		g_task_return_error(task, error);
		return;
	}
	g_task_return_int(task, apply_backup_version(self, json_node_get_object(root)));
}

/**
 * matrix_crypto_machine_check_key_backup_async:
 * @self: a #MatrixCryptoMachine
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Fetches the current backup version and decides whether to trust it
 * (see #MatrixKeyBackupState).  Room keys are uploaded only to a trusted
 * backup.
 */
void
matrix_crypto_machine_check_key_backup_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_check_key_backup_async);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}
	matrix_crypto_machine_request_internal(self, "GET", "/_matrix/client/v3/room_keys/version", NULL, NULL,
	                                       on_backup_version, task);
}

/**
 * matrix_crypto_machine_check_key_backup_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_check_key_backup_async().
 *
 * Returns: the new state (%MATRIX_KEY_BACKUP_STATE_UNKNOWN on error)
 */
MatrixKeyBackupState
matrix_crypto_machine_check_key_backup_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	GError *local_error;
	gssize state;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), MATRIX_KEY_BACKUP_STATE_UNKNOWN);
	g_return_val_if_fail(g_task_is_valid(result, self), MATRIX_KEY_BACKUP_STATE_UNKNOWN);
	local_error = NULL;
	state = g_task_propagate_int(G_TASK(result), &local_error);
	if (local_error != NULL)
	{
		g_propagate_error(error, local_error);
		return MATRIX_KEY_BACKUP_STATE_UNKNOWN;
	}
	return (MatrixKeyBackupState)state;
}

/* ── Creating a backup ───────────────────────────────────────────────── */

/* What a create task ends with. */
typedef struct
{
	GBytes   *key;          /* wipe-on-free */
	gchar    *public_key;
	gboolean  wait_stored;  /* try to store the key also when secret storage is closed, to say so */
	gchar    *version;      /* once created */
	gboolean  key_stored;
} CreateData;

static void
create_data_free(
	gpointer data
){
	CreateData *cd;

	cd = data;
	g_clear_pointer(&cd->key, g_bytes_unref);
	g_free(cd->public_key);
	g_free(cd->version);
	g_free(cd);
}

/* The new backup's key was written to secret storage, or was not.  Either
 * way the backup exists and is in use. */
static void
on_new_key_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(GError) error = NULL;
	CreateData *cd;

	task = user_data;
	cd = g_task_get_task_data(task);
	cd->key_stored = matrix_crypto_machine_store_secret_finish_internal(MATRIX_CRYPTO_MACHINE(source), result,
	                                                                    &error);
	if (!cd->key_stored)
		g_message("E2EE: the new key backup's key is not in secret storage: %s", error->message);
	g_task_return_pointer(task, g_strdup(cd->version), g_free);
}

static void
on_backup_created(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	const gchar *version;
	CreateData *cd;
	GHashTableIter iter;
	gpointer value;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	version = matrix_json_object_get_string(json_node_get_object(root), "version");
	if (version == NULL || strlen(version) > 255)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "No backup version in the response");
		return;
	}
	cd = g_task_get_task_data(task);
	cd->version = g_strdup(version);
	self->backup_recheck = FALSE;

	/* Ours, by construction: enabled; every session must be uploaded. */
	g_free(self->backup_version);
	self->backup_version = g_strdup(version);
	g_free(self->backup_public_key);
	self->backup_public_key = g_strdup(cd->public_key);
	g_clear_pointer(&self->backup_key, g_bytes_unref);
	self->backup_key = g_bytes_ref(cd->key);
	matrix_crypto_machine_store_secret_internal(self, MATRIX_E2EE_SECRET_BACKUP, cd->key);
	g_hash_table_iter_init(&iter, self->inbound);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixInboundEntry *entry;

		entry = value;
		if (entry->backed_up)
		{
			entry->backed_up = FALSE;
			matrix_crypto_machine_save_inbound_internal(self, entry);
		}
	}
	matrix_crypto_machine_set_backup_state_internal(self, MATRIX_KEY_BACKUP_STATE_ENABLED);
	save_backup_record(self);
	matrix_crypto_machine_schedule_backup_internal(self);

	/* Without its key in secret storage the recovery key does not open the
	 * backup, and a client that ends as soon as this is done must not leave
	 * it like that: done is when the key was written, or cannot be. */
	if (cd->wait_stored || self->ssss_key != NULL)
	{
		matrix_crypto_machine_store_secret_async_internal(self, MATRIX_SECRET_MEGOLM_BACKUP,
		                                                  g_task_get_cancellable(task), on_new_key_stored,
		                                                  g_object_ref(task));
		return;
	}
	g_task_return_pointer(task, g_strdup(version), g_free);
}

static void create_backup(GTask *task, gboolean wait_stored);

/**
 * matrix_crypto_machine_create_key_backup_async:
 * @self: a #MatrixCryptoMachine
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Creates a new backup version with a fresh decryption key.  Its
 * `auth_data` is signed by this device and, when we hold it, our master
 * key.  The key is kept in the secret store and, if secret storage was
 * created or unlocked in this session, stored there too before this ends
 * (a failure to do so does not make it fail).  Existing room keys are
 * uploaded in the background.
 *
 * Whether the key reached secret storage is not reported; use
 * matrix_crypto_machine_create_key_backup_stored_async() to know.
 */
void
matrix_crypto_machine_create_key_backup_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_create_key_backup_async);
	create_backup(task, FALSE);
}

/**
 * matrix_crypto_machine_create_key_backup_stored_async:
 * @self: a #MatrixCryptoMachine
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * As matrix_crypto_machine_create_key_backup_async(), but ends only when
 * the new backup's key was written to secret storage or could not be
 * (tried again a few times when the failure may pass), and says which.
 * A backup whose key is not in secret storage cannot be opened with the
 * recovery key on a new device.  Secret storage has to be open for the
 * write (matrix_crypto_machine_is_secret_storage_open()): when the account
 * has one, ask for the recovery key and unlock it first.
 *
 * Since: 0.25.0
 */
void
matrix_crypto_machine_create_key_backup_stored_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_create_key_backup_stored_async);
	create_backup(task, TRUE);
}

/* Makes the key pair and posts the version (takes @task). */
static void
create_backup(
	GTask    *task,
	gboolean  wait_stored
){
	MatrixCryptoMachine *self;
	CreateData *cd;
	g_autoptr(MatrixPkDecryption) decryption = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *auth_data;
	g_autofree gchar *pub = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	error = NULL;
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}

	/* 1. A fresh key pair. */
	decryption = matrix_crypto_provider_create_pk_decryption(self->provider, NULL, &error);
	key = decryption != NULL ? matrix_pk_decryption_get_secret_key(decryption, &error) : NULL;
	if (key == NULL)
		goto fail;
	pub = matrix_pk_decryption_get_public_key(decryption);

	/* 2. auth_data signed by this device and our master key. */
	auth_data = json_object_new();
	json_object_set_string_member(auth_data, "public_key", pub);
	body = json_object_new();
	json_object_set_string_member(body, "algorithm", MATRIX_BACKUP_ALGORITHM);
	json_object_set_object_member(body, "auth_data", auth_data);
	if (self->master_seed != NULL)
	{
		g_autofree gchar *master_pub = NULL;
		g_autofree gchar *master_id = NULL;
		g_autofree gchar *signature = NULL;

		master_pub = matrix_crypto_provider_ed25519_public_key(self->provider, self->master_seed, &error);
		signature = master_pub != NULL ? matrix_e2ee_sign_with_seed(self->provider, self->master_seed, auth_data,
		                                                            &error) : NULL;
		if (signature == NULL)
			goto fail;
		master_id = g_strconcat("ed25519:", master_pub, NULL);
		matrix_e2ee_add_signature(auth_data, self->user_id, master_id, signature);
	}
	if (!matrix_crypto_machine_sign_json_internal(self, auth_data, &error))
		goto fail;

	cd = g_new0(CreateData, 1);
	cd->key = g_bytes_ref(key);
	cd->public_key = g_strdup(pub);
	cd->wait_stored = wait_stored;
	g_task_set_task_data(task, cd, create_data_free);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	matrix_crypto_machine_request_internal(self, "POST", "/_matrix/client/v3/room_keys/version", NULL, node,
	                                       on_backup_created, task);
	return;

fail:
	g_task_return_error(task, error);
	g_object_unref(task);
}

/**
 * matrix_crypto_machine_create_key_backup_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_create_key_backup_async().
 *
 * Returns: (transfer full) (nullable): the new backup version
 */
gchar *
matrix_crypto_machine_create_key_backup_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_crypto_machine_create_key_backup_stored_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @key_stored: (out) (optional): whether the backup's key is in secret
 *   storage now
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_create_key_backup_stored_async().  A
 * backup that was created is in use even if its key could not be stored:
 * the result is the version then, with @key_stored %FALSE, and the
 * application should say so and try
 * matrix_crypto_machine_store_backup_key_async() again once secret storage
 * is open.
 *
 * Returns: (transfer full) (nullable): the new backup version, or %NULL
 *   when none was created
 *
 * Since: 0.25.0
 */
gchar *
matrix_crypto_machine_create_key_backup_stored_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	gboolean            *key_stored,
	GError             **error
){
	CreateData *cd;

	if (key_stored != NULL)
		*key_stored = FALSE;
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	g_return_val_if_fail(g_async_result_is_tagged(result, matrix_crypto_machine_create_key_backup_stored_async), NULL);
	cd = g_task_get_task_data(G_TASK(result));
	if (key_stored != NULL && cd != NULL)
		*key_stored = cd->key_stored;
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
on_backup_key_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	if (matrix_crypto_machine_store_secret_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_task_return_boolean(task, TRUE);
	else
		g_task_return_error(task, error);
}

/**
 * matrix_crypto_machine_store_backup_key_async:
 * @self: a #MatrixCryptoMachine
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Writes the key of the current backup to secret storage, for a backup
 * whose key did not get there when it was created (secret storage was
 * locked, or the write failed).  Fails with %MATRIX_ERROR_KEY when this
 * device does not hold the key of the backup in use or secret storage is
 * not open, and with %MATRIX_ERROR_UNTRUSTED when another client made
 * another secret storage key the default one since it was opened: it is
 * closed then, and has to be unlocked with the new recovery key.  A
 * failure that may pass is tried again a few times before it is reported.
 *
 * Since: 0.25.0
 */
void
matrix_crypto_machine_store_backup_key_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_store_backup_key_async);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}
	if (self->backup_key == NULL || self->backup_state != MATRIX_KEY_BACKUP_STATE_ENABLED)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                        "This device does not hold the key of the current key backup");
		g_object_unref(task);
		return;
	}
	matrix_crypto_machine_store_secret_async_internal(self, MATRIX_SECRET_MEGOLM_BACKUP, cancellable,
	                                                  on_backup_key_stored, task);
}

/**
 * matrix_crypto_machine_store_backup_key_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_store_backup_key_async().
 *
 * Returns: %TRUE if the key is in secret storage
 *
 * Since: 0.25.0
 */
gboolean
matrix_crypto_machine_store_backup_key_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Uploading ───────────────────────────────────────────────────────── */

/* Whether room keys may go to the backup we know of now: only then may
 * anything be encrypted to its public key. */
static gboolean
backup_accepts_uploads(
	MatrixCryptoMachine *self
){
	return (self->backup_state == MATRIX_KEY_BACKUP_STATE_ENABLED ||
	        self->backup_state == MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY) &&
	       self->backup_public_key != NULL && self->backup_version != NULL;
}

/* The encrypted session_data of one session for the backup whose public
 * key is @public_key, or NULL. */
static JsonObject *
encrypt_session(
	MatrixCryptoMachine *self,
	MatrixInboundEntry  *entry,
	const gchar         *public_key,
	GError             **error
){
	g_autoptr(JsonObject) plain = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autofree gchar *json = NULL;
	g_autofree gchar *ciphertext = NULL;
	g_autofree gchar *mac = NULL;
	g_autofree gchar *ephemeral = NULL;
	JsonObject *claimed;
	JsonArray *chain;
	JsonObject *out;
	gchar *exported;
	guint i;

	exported = matrix_megolm_inbound_session_export_at(
		entry->session, matrix_megolm_inbound_session_get_first_known_index(entry->session), error);
	if (exported == NULL)
		return NULL;
	plain = json_object_new();
	json_object_set_string_member(plain, "algorithm", MATRIX_MEGOLM_ALGORITHM);
	json_object_set_string_member(plain, "sender_key", entry->sender_key);
	claimed = json_object_new();
	if (entry->sender_ed25519 != NULL)
		json_object_set_string_member(claimed, "ed25519", entry->sender_ed25519);
	json_object_set_object_member(plain, "sender_claimed_keys", claimed);
	chain = json_array_new();
	for (i = 0; entry->forwarding_chain != NULL && entry->forwarding_chain[i] != NULL; i++)
		json_array_add_string_element(chain, entry->forwarding_chain[i]);
	json_object_set_array_member(plain, "forwarding_curve25519_key_chain", chain);
	json_object_set_string_member(plain, "session_key", exported);
	matrix_secure_free_string(exported);
	json = matrix_json_object_to_string(plain);
	matrix_e2ee_json_wipe_object(plain);
	plaintext = matrix_secure_bytes_new(json, strlen(json));
	matrix_secure_wipe(json, strlen(json));
	if (!matrix_crypto_provider_pk_encrypt(self->provider, public_key, plaintext, &ciphertext, &mac,
	                                       &ephemeral, error))
		return NULL;
	out = json_object_new();
	json_object_set_string_member(out, "ciphertext", ciphertext);
	json_object_set_string_member(out, "mac", mac);
	json_object_set_string_member(out, "ephemeral", ephemeral);
	return out;
}

typedef struct
{
	GPtrArray *keys;       /* table keys of the entries in flight */
	GPtrArray *sessions;   /* MatrixMegolmInboundSession*: what was encrypted for each */
	gchar     *version;    /* the backup the request in flight is for */
	gchar     *public_key;
	guint      uploaded;
} UploadData;

static void
upload_data_free(
	gpointer data
){
	UploadData *ud;

	ud = data;
	g_ptr_array_unref(ud->keys);
	g_ptr_array_unref(ud->sessions);
	g_free(ud->version);
	g_free(ud->public_key);
	g_free(ud);
}

static void upload_batch(GTask *task);

/* Whether the backup is still the one the request in flight was for: a
 * version check may have been answered while it was on its way. */
static gboolean
same_backup(
	MatrixCryptoMachine *self,
	UploadData          *ud
){
	return g_strcmp0(ud->version, self->backup_version) == 0 &&
	       g_strcmp0(ud->public_key, self->backup_public_key) == 0;
}

/* Puts off the next automatic try (matrix_crypto_machine_after_sync_internal()),
 * longer after every failure in a row. */
static void
backup_back_off(
	MatrixCryptoMachine *self
){
	self->backup_retry_s = CLAMP(self->backup_retry_s * 2, MATRIX_E2EE_BACKUP_RETRY_MIN_S,
	                             MATRIX_E2EE_BACKUP_RETRY_MAX_S);
	self->backup_retry_us = g_get_monotonic_time() + (gint64)self->backup_retry_s * G_USEC_PER_SEC;
}

static void
on_backup_rechecked(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GError) error = NULL;

	(void)user_data;
	self = MATRIX_CRYPTO_MACHINE(source);
	(void)matrix_crypto_machine_check_key_backup_finish(self, result, &error);
	if (error == NULL)
		return;   /* trusted: the check scheduled the upload */
	g_debug("E2EE: could not check the key backup again: %s", error->message);
	backup_back_off(self);
}

/*
 * matrix_crypto_machine_recheck_backup_internal:
 *
 * Asks for the current backup after the server refused an upload because
 * the version is gone (the backup was reset by another client).  Until it
 * is known no key is backed up; if the new one is trusted, checking it
 * starts the upload again.
 */
void
matrix_crypto_machine_recheck_backup_internal(
	MatrixCryptoMachine *self
){
	matrix_crypto_machine_check_key_backup_async(self, NULL, on_backup_rechecked, NULL);
}

static void
on_batch_uploaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	UploadData *ud;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	gboolean gone;
	guint i;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	ud = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		gone = g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_WRONG_ROOM_KEYS_VERSION) ||
		       g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND);
		if (gone && !same_backup(self, ud) && backup_accepts_uploads(self))
		{
			/* the replacement is known already: on with that one */
			g_error_free(error);
			upload_batch(task);
			return;
		}
		self->backup_uploading = FALSE;
		/* The backup changed or went under us: it must be checked
		 * again.  Any other failure (a dropped connection, a 5xx)
		 * says nothing about it and used to end the backing up of
		 * keys for the whole run. */
		if (gone && same_backup(self, ud) && backup_accepts_uploads(self))
		{
			matrix_crypto_machine_set_backup_state_internal(self, MATRIX_KEY_BACKUP_STATE_UNKNOWN);
			/* Nobody else asks: keys would silently stay out of the
			 * backup.  At once the first time, then with the back-off
			 * of failed uploads: a server that names a version and
			 * refuses it must not have us ask in a loop. */
			self->backup_recheck = TRUE;
			if (self->backup_retry_s == 0)
				matrix_crypto_machine_recheck_backup_internal(self);
			else if (self->backup_retry_us == 0)
				self->backup_retry_us = g_get_monotonic_time() +
				                        (gint64)self->backup_retry_s * G_USEC_PER_SEC;
		}
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	/* Only what was sent is backed up, and only in the backup it was sent
	 * to: an entry may have been replaced by a better copy of the session,
	 * or the version by a new one, while the request was on its way. */
	for (i = 0; i < ud->keys->len && same_backup(self, ud); i++)
	{
		MatrixInboundEntry *entry;

		entry = g_hash_table_lookup(self->inbound, g_ptr_array_index(ud->keys, i));
		if (entry != NULL && !entry->backed_up && entry->session == g_ptr_array_index(ud->sessions, i))
		{
			entry->backed_up = TRUE;
			matrix_crypto_machine_save_inbound_internal(self, entry);
			ud->uploaded++;
		}
	}
	upload_batch(task);
}

/* Sends the next batch, or finishes @task (taken) when there is none.
 * Trust is decided anew for every batch: the backup may have been replaced
 * by one the server made up while the last was on its way, and its key
 * would open every session sent from then on. */
static void
upload_batch(
	GTask *task
){
	MatrixCryptoMachine *self;
	UploadData *ud;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GHashTable) query = NULL;
	JsonObject *rooms;
	GHashTableIter iter;
	gpointer key;
	gpointer value;

	self = g_task_get_source_object(task);
	ud = g_task_get_task_data(task);
	g_ptr_array_set_size(ud->keys, 0);
	g_ptr_array_set_size(ud->sessions, 0);
	if (!backup_accepts_uploads(self))
	{
		self->backup_uploading = FALSE;
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "The key backup was replaced by one that is not trusted");
		g_object_unref(task);
		return;
	}
	g_free(ud->version);
	ud->version = g_strdup(self->backup_version);
	g_free(ud->public_key);
	ud->public_key = g_strdup(self->backup_public_key);
	body = json_object_new();
	rooms = json_object_new();
	json_object_set_object_member(body, "rooms", rooms);
	g_hash_table_iter_init(&iter, self->inbound);
	while (g_hash_table_iter_next(&iter, &key, &value) && ud->keys->len < BACKUP_BATCH)
	{
		g_autoptr(GError) error = NULL;
		MatrixInboundEntry *entry;
		JsonObject *session_data;
		JsonObject *room;
		JsonObject *sessions;
		JsonObject *item;

		entry = value;
		if (entry->backed_up)
			continue;
		session_data = encrypt_session(self, entry, ud->public_key, &error);
		if (session_data == NULL)
			continue;
		room = matrix_json_get_object(rooms, entry->room_id);
		if (room == NULL)
		{
			room = json_object_new();
			json_object_set_object_member(room, "sessions", json_object_new());
			json_object_set_object_member(rooms, entry->room_id, room);
		}
		sessions = matrix_json_get_object(room, "sessions");
		item = json_object_new();
		json_object_set_int_member(item, "first_message_index",
		                           matrix_megolm_inbound_session_get_first_known_index(entry->session));
		json_object_set_int_member(item, "forwarded_count",
		                           entry->forwarding_chain != NULL ? g_strv_length(entry->forwarding_chain) : 0);
		json_object_set_boolean_member(item, "is_verified", entry->trusted);
		json_object_set_object_member(item, "session_data", session_data);
		json_object_set_object_member(sessions, entry->session_id, item);
		g_ptr_array_add(ud->keys, g_strdup(key));
		g_ptr_array_add(ud->sessions, g_object_ref(entry->session));
	}
	if (ud->keys->len == 0)
	{
		self->backup_uploading = FALSE;
		g_task_return_int(task, ud->uploaded);
		g_object_unref(task);
		return;
	}
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"version", ud->version);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	matrix_crypto_machine_request_internal(self, "PUT", "/_matrix/client/v3/room_keys/keys", query, node,
	                                       on_batch_uploaded, task);
}

/**
 * matrix_crypto_machine_upload_room_keys_async:
 * @self: a #MatrixCryptoMachine
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Uploads every room key not yet in the backup.  New keys are uploaded
 * automatically; this forces it.  Refused (%MATRIX_ERROR_UNTRUSTED) unless
 * the backup is trusted, and ended with that error when a version check
 * finds an untrusted one in its place while keys are being uploaded.
 */
void
matrix_crypto_machine_upload_room_keys_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	UploadData *ud;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_upload_room_keys_async);
	if (!backup_accepts_uploads(self))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "There is no trusted key backup to upload to");
		g_object_unref(task);
		return;
	}
	if (self->backup_uploading)
	{
		g_task_return_int(task, 0);
		g_object_unref(task);
		return;
	}
	self->backup_uploading = TRUE;
	ud = g_new0(UploadData, 1);
	ud->keys = g_ptr_array_new_with_free_func(g_free);
	ud->sessions = g_ptr_array_new_with_free_func(g_object_unref);
	g_task_set_task_data(task, ud, upload_data_free);
	upload_batch(task);
}

/**
 * matrix_crypto_machine_upload_room_keys_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_upload_room_keys_async().
 *
 * Returns: the number of sessions uploaded
 */
guint
matrix_crypto_machine_upload_room_keys_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	gssize n;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), 0);
	g_return_val_if_fail(g_task_is_valid(result, self), 0);
	n = g_task_propagate_int(G_TASK(result), error);
	return n > 0 ? (guint)n : 0;
}

static void
on_auto_uploaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GError) error = NULL;

	self = MATRIX_CRYPTO_MACHINE(source);
	matrix_crypto_machine_upload_room_keys_finish(self, result, &error);
	if (error == NULL)
	{
		self->backup_retry_us = 0;
		self->backup_retry_s = 0;
		return;
	}
	g_debug("E2EE: automatic key backup failed: %s", error->message);
	/* again after a later sync, even if no new key comes */
	backup_back_off(self);
}

static gboolean
on_backup_timer(
	gpointer user_data
){
	MatrixCryptoMachine *self;

	self = MATRIX_CRYPTO_MACHINE(user_data);
	self->backup_timer = 0;
	if (self->backup_state == MATRIX_KEY_BACKUP_STATE_ENABLED ||
	    self->backup_state == MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY)
		matrix_crypto_machine_upload_room_keys_async(self, NULL, on_auto_uploaded, NULL);
	matrix_crypto_machine_op_end_internal(self);
	return G_SOURCE_REMOVE;
}

/* Coalesces new keys into one upload on the next main loop iteration. */
void
matrix_crypto_machine_schedule_backup_internal(
	MatrixCryptoMachine *self
){
	if (self->backup_timer != 0 || !self->ready ||
	    (self->backup_state != MATRIX_KEY_BACKUP_STATE_ENABLED &&
	     self->backup_state != MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY))
		return;
	matrix_crypto_machine_op_begin_internal(self);
	self->backup_timer = matrix_idle_add(matrix_context_of(G_OBJECT(self)), on_backup_timer, self);
}

/* ── Restoring ───────────────────────────────────────────────────────── */

/* Entries imported per main-loop iteration: small enough that a large
 * backup never holds the loop for long (each entry is a PK decryption, a
 * Megolm import and a store write), large enough that the per-iteration
 * overhead stays small. */
#define RESTORE_CHUNK (64)

struct _MatrixBackupRestoreProgress
{
	MatrixBackupRestoreStage stage;
	guint                    total;
	guint                    imported;
	guint                    failed;
};

G_DEFINE_BOXED_TYPE(MatrixBackupRestoreProgress, matrix_backup_restore_progress,
                    matrix_backup_restore_progress_copy, matrix_backup_restore_progress_free)

/**
 * matrix_backup_restore_stage_get_type:
 *
 * Registers #MatrixBackupRestoreStage.
 *
 * Returns: the #GType of #MatrixBackupRestoreStage
 */
GType
matrix_backup_restore_stage_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_BACKUP_RESTORE_STAGE_CHECKING, "MATRIX_BACKUP_RESTORE_STAGE_CHECKING", "checking" },
		{ MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING, "MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING", "downloading" },
		{ MATRIX_BACKUP_RESTORE_STAGE_IMPORTING, "MATRIX_BACKUP_RESTORE_STAGE_IMPORTING", "importing" },
		{ MATRIX_BACKUP_RESTORE_STAGE_DONE, "MATRIX_BACKUP_RESTORE_STAGE_DONE", "done" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
	{
		GType id;

		id = g_enum_register_static(g_intern_static_string("MatrixBackupRestoreStage"), values);
		g_once_init_leave(&type_id, id);
	}
	return (GType)type_id;
}

/**
 * matrix_backup_restore_progress_copy:
 * @self: a #MatrixBackupRestoreProgress
 *
 * Copies a progress snapshot.
 *
 * Returns: (transfer full): a copy of @self
 */
MatrixBackupRestoreProgress *
matrix_backup_restore_progress_copy(
	const MatrixBackupRestoreProgress *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return (MatrixBackupRestoreProgress *)g_memdup2(self, sizeof(*self));
}

/**
 * matrix_backup_restore_progress_free:
 * @self: (nullable): a #MatrixBackupRestoreProgress
 *
 * Frees a progress snapshot.
 */
void
matrix_backup_restore_progress_free(
	MatrixBackupRestoreProgress *self
){
	g_free(self);
}

/**
 * matrix_backup_restore_progress_get_stage:
 * @self: a #MatrixBackupRestoreProgress
 *
 * Returns: where the restore is
 */
MatrixBackupRestoreStage
matrix_backup_restore_progress_get_stage(
	const MatrixBackupRestoreProgress *self
){
	g_return_val_if_fail(self != NULL, MATRIX_BACKUP_RESTORE_STAGE_CHECKING);
	return self->stage;
}

/**
 * matrix_backup_restore_progress_get_total:
 * @self: a #MatrixBackupRestoreProgress
 *
 * The number of entries the backup listed: every backed-up session, plus
 * one for each room whose entry could not be read.  0 until the stage is
 * %MATRIX_BACKUP_RESTORE_STAGE_IMPORTING.
 *
 * Returns: the total
 */
guint
matrix_backup_restore_progress_get_total(
	const MatrixBackupRestoreProgress *self
){
	g_return_val_if_fail(self != NULL, 0);
	return self->total;
}

/**
 * matrix_backup_restore_progress_get_imported:
 * @self: a #MatrixBackupRestoreProgress
 *
 * Returns: how many sessions were imported so far
 */
guint
matrix_backup_restore_progress_get_imported(
	const MatrixBackupRestoreProgress *self
){
	g_return_val_if_fail(self != NULL, 0);
	return self->imported;
}

/**
 * matrix_backup_restore_progress_get_failed:
 * @self: a #MatrixBackupRestoreProgress
 *
 * How many entries could not be imported so far: malformed, not
 * decryptable with the backup key, not a Megolm export, not matching the
 * session id they are listed under, or in an invalid room.
 *
 * Returns: the failures so far
 */
guint
matrix_backup_restore_progress_get_failed(
	const MatrixBackupRestoreProgress *self
){
	g_return_val_if_fail(self != NULL, 0);
	return self->failed;
}

/**
 * matrix_backup_restore_progress_get_fraction:
 * @self: a #MatrixBackupRestoreProgress
 *
 * The share of entries handled (imported or failed), for a progress bar:
 * 0.0 before the total is known, 1.0 once done (also for an empty
 * backup).
 *
 * Returns: a value from 0.0 to 1.0
 */
gdouble
matrix_backup_restore_progress_get_fraction(
	const MatrixBackupRestoreProgress *self
){
	g_return_val_if_fail(self != NULL, 0.0);
	if (self->stage == MATRIX_BACKUP_RESTORE_STAGE_DONE)
		return 1.0;
	if (self->total == 0)
		return 0.0;
	return MIN(1.0, (gdouble)(self->imported + self->failed) / (gdouble)self->total);
}

/* One listed entry; every pointer is borrowed from RestoreData.root. */
typedef struct
{
	const gchar *room_id;
	const gchar *session_id;  /* NULL for a room whose entry is unreadable */
	JsonObject  *item;        /* NULL when the entry is not an object */
} RestoreEntry;

typedef struct
{
	GBytes                          *key;
	gchar                           *version;
	gboolean                         from_recovery_key;
	MatrixBackupRestoreProgress      progress;
	MatrixBackupRestoreProgressFunc  progress_func;
	gpointer                         progress_data;
	GDestroyNotify                   progress_destroy;
	JsonNode                        *root;        /* the download while importing (ciphertexts only) */
	MatrixPkDecryption              *decryption;
	GArray                          *entries;     /* RestoreEntry */
	guint                            next;        /* the next entry to import */
} RestoreData;

static void
restore_data_free(
	gpointer data
){
	RestoreData *rd;

	rd = data;
	g_clear_pointer(&rd->key, g_bytes_unref);
	g_free(rd->version);
	if (rd->progress_destroy != NULL)
		rd->progress_destroy(rd->progress_data);
	g_clear_pointer(&rd->entries, g_array_unref);
	g_clear_object(&rd->decryption);
	g_clear_pointer(&rd->root, json_node_unref);
	g_free(rd);
}

/* Hands a snapshot of the progress to the caller's function, if any.  A
 * copy, so a callback can never change our counts. */
static void
restore_report(
	RestoreData *rd
){
	MatrixBackupRestoreProgress snapshot;

	if (rd->progress_func == NULL)
		return;
	snapshot = rd->progress;
	rd->progress_func(&snapshot, rd->progress_data);
}

/* Returns the task with G_IO_ERROR_CANCELLED (and drops our reference)
 * when its cancellable fired; the HTTP requests below cannot be cancelled
 * themselves, so this runs after each of them and between import
 * batches.  Keys imported before the cancel stay imported. */
static gboolean
restore_cancelled(
	GTask *task
){
	if (!g_task_return_error_if_cancelled(task))
		return FALSE;
	g_object_unref(task);
	return TRUE;
}

/* Decrypts and imports one backed-up session; returns TRUE if stored. */
static gboolean
restore_session(
	MatrixCryptoMachine *self,
	MatrixPkDecryption  *decryption,
	const gchar         *room_id,
	const gchar         *session_id,
	JsonObject          *item
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(MatrixMegolmInboundSession) session = NULL;
	g_autofree gchar *actual_id = NULL;
	g_auto(GStrv) chain = NULL;
	JsonObject *data;
	JsonObject *plain;
	const gchar *sender_key;
	const gchar *session_key;
	gconstpointer bytes;
	gsize len;
	gboolean ok;

	data = matrix_json_get_object(item, "session_data");
	if (data == NULL || !matrix_id_is_valid_room_id(room_id))
		return FALSE;
	plaintext = matrix_pk_decryption_decrypt(decryption, matrix_json_object_get_string(data, "ciphertext"),
	                                         matrix_json_object_get_string(data, "mac"),
	                                         matrix_json_object_get_string(data, "ephemeral"), &error);
	if (plaintext == NULL)
		return FALSE;
	bytes = g_bytes_get_data(plaintext, &len);
	node = len <= MATRIX_E2EE_MAX_PLAINTEXT ? matrix_json_parse_object(bytes, len, NULL) : NULL;
	if (node == NULL)
		return FALSE;
	plain = json_node_get_object(node);
	sender_key = matrix_json_object_get_string(plain, "sender_key");
	session_key = matrix_json_object_get_string(plain, "session_key");
	if (g_strcmp0(matrix_json_object_get_string(plain, "algorithm"), MATRIX_MEGOLM_ALGORITHM) != 0 ||
	    sender_key == NULL || strlen(sender_key) != 43 || session_key == NULL)
	{
		matrix_json_wipe(node);
		return FALSE;
	}
	session = matrix_crypto_provider_import_megolm_inbound_session(self->provider, session_key, &error);
	if (session == NULL)
	{
		matrix_json_wipe(node);
		return FALSE;
	}
	actual_id = matrix_megolm_inbound_session_get_session_id(session);
	if (g_strcmp0(actual_id, session_id) != 0)
	{
		matrix_json_wipe(node);
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "A backed-up key does not match its session id");
		return FALSE;
	}
	chain = matrix_json_array_to_id_strv(matrix_json_get_array(plain, "forwarding_curve25519_key_chain"), NULL,
	                                     MATRIX_E2EE_MAX_FORWARDING_CHAIN);
	ok = matrix_crypto_machine_add_inbound_internal(
		self, session, room_id, sender_key,
		matrix_json_object_get_string(matrix_json_get_object(plain, "sender_claimed_keys"), "ed25519"),
		(const gchar * const *)chain, MATRIX_KEY_SOURCE_BACKUP, TRUE, &error);
	matrix_json_wipe(node);
	return ok;
}


/* ── Per-session lookup ──────────────────────────────────────────────── */

/*
 * When a message cannot be decrypted for want of its Megolm session, the
 * backup is asked for that one session, so history from before this
 * device (or a session no other device forwarded) becomes readable
 * without a full restore.  Each "session|room" pair is asked once at a
 * time and at most MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT pairs at once; a
 * session the backup does not hold is remembered (NOT_FOUND) and not
 * asked again until matrix_crypto_machine_retry_backup_lookup() or a new
 * backup key.  The table is bounded by MATRIX_E2EE_MAX_UTD.  What comes
 * back is checked and imported exactly like a restored session
 * (restore_session(): it must decrypt with our backup key and carry the
 * session id it is asked under), so a hostile server can only withhold.
 */

typedef struct
{
	gchar *room_id;
	gchar *session_id;
	gchar *pair;
} LookupData;

static void
lookup_data_free(
	LookupData *ld
){
	g_free(ld->room_id);
	g_free(ld->session_id);
	g_free(ld->pair);
	g_free(ld);
}

/* Records @state for the pair (NONE forgets it) and announces it. */
static void
lookup_set(
	MatrixCryptoMachine *self,
	const gchar         *pair,
	const gchar         *room_id,
	const gchar         *session_id,
	MatrixBackupLookup   state
){
	if (state == MATRIX_BACKUP_LOOKUP_NONE)
		g_hash_table_remove(self->backup_lookups, pair);
	else
		g_hash_table_replace(self->backup_lookups, g_strdup(pair), GINT_TO_POINTER(state));
	matrix_crypto_machine_backup_lookup_changed_internal(self, room_id, session_id);
}

static void
on_backup_session(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self = MATRIX_CRYPTO_MACHINE(source);
	LookupData *ld = user_data;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixPkDecryption) decryption = NULL;

	if (self->backup_lookups_in_flight > 0)
		self->backup_lookups_in_flight--;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);

	/* 1. Not in the backup: remembered, so it is not asked again. */
	if (root == NULL && g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		lookup_set(self, ld->pair, ld->room_id, ld->session_id, MATRIX_BACKUP_LOOKUP_NOT_FOUND);
		lookup_data_free(ld);
		return;
	}
	/* 2. Any other failure, or the key went away meanwhile. */
	if (root == NULL || self->backup_key == NULL)
	{
		if (error != NULL)
			g_debug("E2EE: key backup lookup for a session failed: %s", error->message);
		lookup_set(self, ld->pair, ld->room_id, ld->session_id, MATRIX_BACKUP_LOOKUP_FAILED);
		lookup_data_free(ld);
		return;
	}
	/* 3. Decrypt and import like a restored session: the add retries the
	 *    waiting messages and emits room-key-received. */
	decryption = matrix_crypto_provider_create_pk_decryption(self->provider, self->backup_key, &error);
	if (decryption == NULL ||
	    !restore_session(self, decryption, ld->room_id, ld->session_id, json_node_get_object(root)))
		lookup_set(self, ld->pair, ld->room_id, ld->session_id, MATRIX_BACKUP_LOOKUP_FAILED);
	else
		lookup_set(self, ld->pair, ld->room_id, ld->session_id, MATRIX_BACKUP_LOOKUP_NONE);
	if (JSON_NODE_HOLDS_OBJECT(root))
		matrix_e2ee_json_wipe_object(json_node_get_object(root));
	lookup_data_free(ld);
}

/* Asks the backup for one missing session, if it can and should. */
void
matrix_crypto_machine_lookup_backup_session_internal(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *room = NULL;
	g_autofree gchar *session = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *pair = NULL;
	gpointer state;
	LookupData *ld;

	/* 1. Only with a trusted backup whose key this device holds. */
	if (self->backup_key == NULL || self->backup_version == NULL ||
	    self->backup_state != MATRIX_KEY_BACKUP_STATE_ENABLED ||
	    !matrix_id_is_valid_room_id(room_id) || session_id == NULL || *session_id == '\0')
		return;

	/* 2. Once per pair at a time; never again after NOT_FOUND; bounded. */
	pair = matrix_e2ee_pair_key(session_id, room_id);
	if (g_hash_table_lookup_extended(self->backup_lookups, pair, NULL, &state) &&
	    GPOINTER_TO_INT(state) != MATRIX_BACKUP_LOOKUP_FAILED)
		return;
	if (self->backup_lookups_in_flight >= MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT ||
	    g_hash_table_size(self->backup_lookups) >= MATRIX_E2EE_MAX_UTD)
		return;

	/* 3. GET /room_keys/keys/{roomId}/{sessionId}?version= */
	room = matrix_http_escape_path_segment(room_id);
	session = matrix_http_escape_path_segment(session_id);
	path = g_strconcat("/_matrix/client/v3/room_keys/keys/", room, "/", session, NULL);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"version", self->backup_version);
	ld = g_new0(LookupData, 1);
	ld->room_id = g_strdup(room_id);
	ld->session_id = g_strdup(session_id);
	ld->pair = g_strdup(pair);
	self->backup_lookups_in_flight++;
	lookup_set(self, pair, room_id, session_id, MATRIX_BACKUP_LOOKUP_PENDING);
	matrix_crypto_machine_request_internal(self, "GET", path, query, NULL, on_backup_session, ld);
}

/**
 * matrix_crypto_machine_get_backup_lookup:
 * @self: a #MatrixCryptoMachine
 * @room_id: the room of an undecryptable message
 * @session_id: its Megolm session id
 *
 * Where the key backup lookup for the session of an undecryptable message
 * is.  A frontend shows it beside "Unable to decrypt":
 *
 * |[<!-- language="C" -->
 * switch (matrix_crypto_machine_get_backup_lookup (machine, room_id, session_id))
 *   {
 *   case MATRIX_BACKUP_LOOKUP_PENDING:   detail = "Looking in your key backup…"; break;
 *   case MATRIX_BACKUP_LOOKUP_NOT_FOUND: detail = "Not in your key backup"; break;
 *   default: break;
 *   }
 * ]|
 *
 * Returns: the #MatrixBackupLookup (%MATRIX_BACKUP_LOOKUP_NONE when
 *   nothing was asked)
 */
MatrixBackupLookup
matrix_crypto_machine_get_backup_lookup(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
){
	g_autofree gchar *pair = NULL;
	gpointer state;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), MATRIX_BACKUP_LOOKUP_NONE);
	if (room_id == NULL || session_id == NULL)
		return MATRIX_BACKUP_LOOKUP_NONE;
	pair = matrix_e2ee_pair_key(session_id, room_id);
	if (!g_hash_table_lookup_extended(self->backup_lookups, pair, NULL, &state))
		return MATRIX_BACKUP_LOOKUP_NONE;
	return (MatrixBackupLookup)GPOINTER_TO_INT(state);
}

/**
 * matrix_crypto_machine_retry_backup_lookup:
 * @self: a #MatrixCryptoMachine
 * @room_id: the room of an undecryptable message
 * @session_id: its Megolm session id
 *
 * Asks the key backup for the session again, even when it did not hold
 * it last time (a "Retry decryption" action: another session may have
 * backed it up since).  Nothing is asked when this device holds no backup
 * key, a lookup for the session is already running, or the in-flight
 * bound (%MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT) is reached.
 *
 * Returns: %TRUE if a lookup was started
 */
gboolean
matrix_crypto_machine_retry_backup_lookup(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
){
	g_autofree gchar *pair = NULL;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	if (room_id == NULL || session_id == NULL)
		return FALSE;
	pair = matrix_e2ee_pair_key(session_id, room_id);
	if (matrix_crypto_machine_get_backup_lookup(self, room_id, session_id) == MATRIX_BACKUP_LOOKUP_PENDING)
		return FALSE;
	g_hash_table_remove(self->backup_lookups, pair);
	matrix_crypto_machine_lookup_backup_session_internal(self, room_id, session_id);
	return matrix_crypto_machine_get_backup_lookup(self, room_id, session_id) == MATRIX_BACKUP_LOOKUP_PENDING;
}

/**
 * matrix_crypto_machine_has_backup_key:
 * @self: a #MatrixCryptoMachine
 *
 * Whether this device holds the decryption key of the current key backup
 * (so it can restore it, and look sessions up in it, without a recovery
 * key).
 *
 * Returns: %TRUE if the key is held
 */
gboolean
matrix_crypto_machine_has_backup_key(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	return self->backup_key != NULL;
}

/* Flattens the downloaded `rooms` object into rd->entries.  A room whose
 * value is not an object with a `sessions` object counts as one entry
 * (it fails on import), so a malformed reply shows up in the failed
 * count rather than vanishing.  More than @max entries is refused before
 * anything is imported. */
static gboolean
restore_collect(
	RestoreData *rd,
	JsonObject  *rooms,
	guint        max,
	GError     **error
){
	JsonObjectIter riter;
	const gchar *room_id;
	JsonNode *room_node;

	rd->entries = g_array_new(FALSE, FALSE, sizeof(RestoreEntry));
	json_object_iter_init(&riter, rooms);
	while (json_object_iter_next(&riter, &room_id, &room_node))
	{
		JsonObject *sessions;
		JsonObjectIter siter;
		const gchar *session_id;
		JsonNode *item;
		RestoreEntry entry;

		sessions = JSON_NODE_HOLDS_OBJECT(room_node) ?
		           matrix_json_get_object(json_node_get_object(room_node), "sessions") : NULL;
		if (sessions == NULL)
		{
			/* an unreadable room: one failed entry */
			entry.room_id = room_id;
			entry.session_id = NULL;
			entry.item = NULL;
			g_array_append_val(rd->entries, entry);
		}
		else
		{
			json_object_iter_init(&siter, sessions);
			while (json_object_iter_next(&siter, &session_id, &item))
			{
				entry.room_id = room_id;
				entry.session_id = session_id;
				entry.item = JSON_NODE_HOLDS_OBJECT(item) ? json_node_get_object(item) : NULL;
				g_array_append_val(rd->entries, entry);
				if (rd->entries->len > max)
					break;
			}
		}
		if (rd->entries->len > max)
		{
			g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
			            "The key backup lists more than %u keys", max);
			return FALSE;
		}
	}
	return TRUE;
}

/* Imports the next batch of entries, reports, and either continues on
 * the next main-loop iteration or completes the task. */
static gboolean
restore_import_batch(
	gpointer user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	RestoreData *rd;
	guint end;

	task = user_data;
	rd = g_task_get_task_data(task);
	self = g_task_get_source_object(task);
	if (restore_cancelled(task))
		return G_SOURCE_REMOVE;

	/* 1. One batch: every entry is either imported or failed. */
	end = MIN(rd->next + RESTORE_CHUNK, rd->entries->len);
	for (; rd->next < end; rd->next++)
	{
		RestoreEntry *entry;

		entry = &g_array_index(rd->entries, RestoreEntry, rd->next);
		if (entry->session_id != NULL && entry->item != NULL &&
		    restore_session(self, rd->decryption, entry->room_id, entry->session_id, entry->item))
			rd->progress.imported++;
		else
			rd->progress.failed++;
	}

	/* 2. Report the batch; the callback may cancel, which the next
	 *    iteration (or the check below) honours. */
	restore_report(rd);
	if (rd->next < rd->entries->len)
		return G_SOURCE_CONTINUE;
	if (restore_cancelled(task))
		return G_SOURCE_REMOVE;

	/* 3. Done.  A recovery key that opened the backup is now our backup
	 *    key. */
	if (rd->from_recovery_key)
		matrix_crypto_machine_import_backup_key_internal(self, rd->key, NULL);
	rd->progress.stage = MATRIX_BACKUP_RESTORE_STAGE_DONE;
	restore_report(rd);
	g_task_return_pointer(task, matrix_backup_restore_progress_copy(&rd->progress),
	                      (GDestroyNotify)matrix_backup_restore_progress_free);
	g_object_unref(task);
	return G_SOURCE_REMOVE;
}

static void
on_backup_keys(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	RestoreData *rd;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GSource) idle = NULL;
	JsonObject *rooms;
	JsonNode *rooms_node;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	rd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
		goto fail;
	if (restore_cancelled(task))
		return;

	/* 1. The reply's shape: `rooms` absent means an empty backup; present
	 *    but not an object is a broken server. */
	rooms_node = json_object_get_member(json_node_get_object(root), "rooms");
	if (rooms_node != NULL && !JSON_NODE_HOLDS_OBJECT(rooms_node))
	{
		error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed key backup");
		goto fail;
	}
	rooms = rooms_node != NULL ? json_node_get_object(rooms_node) : NULL;

	/* 2. The decryption key and the list of entries, bounded. */
	rd->decryption = matrix_crypto_provider_create_pk_decryption(self->provider, rd->key, &error);
	if (rd->decryption == NULL)
		goto fail;
	if (rooms == NULL)
		rd->entries = g_array_new(FALSE, FALSE, sizeof(RestoreEntry));
	else if (!restore_collect(rd, rooms,
	                          self->restore_max_sessions > 0 ? self->restore_max_sessions
	                                                         : MATRIX_BACKUP_RESTORE_MAX_SESSIONS,
	                          &error))
		goto fail;
	rd->root = g_steal_pointer(&root);

	/* 3. The total is known: report, then import in batches from idle so
	 *    the main loop (and a UI on it) keeps running. */
	rd->progress.stage = MATRIX_BACKUP_RESTORE_STAGE_IMPORTING;
	rd->progress.total = rd->entries->len;
	restore_report(rd);
	idle = g_idle_source_new();
	g_task_attach_source(task, idle, restore_import_batch);
	g_source_set_priority(idle, G_PRIORITY_DEFAULT_IDLE);
	return;

fail:
	g_task_return_error(task, error);
	g_object_unref(task);
}

static void
on_restore_version(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	RestoreData *rd;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *pub = NULL;
	JsonObject *info;
	const gchar *version;
	const gchar *public_key;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	rd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
		goto fail;
	if (restore_cancelled(task))
		return;
	info = json_node_get_object(root);
	version = matrix_json_object_get_string(info, "version");
	public_key = matrix_json_object_get_string(matrix_json_get_object(info, "auth_data"), "public_key");
	if (g_strcmp0(matrix_json_object_get_string(info, "algorithm"), MATRIX_BACKUP_ALGORITHM) != 0 ||
	    version == NULL || public_key == NULL)
	{
		error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "Unsupported key backup");
		goto fail;
	}

	/* The key must open exactly this backup. */
	pub = public_key_of(self, rd->key, &error);
	if (pub == NULL)
		goto fail;
	if (strcmp(pub, public_key) != 0)
	{
		error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_KEY, "The key does not belong to this backup");
		goto fail;
	}
	if (g_strcmp0(self->backup_version, version) != 0)
		apply_backup_version(self, info);
	rd->version = g_strdup(version);
	rd->progress.stage = MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING;
	restore_report(rd);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"version", rd->version);
	matrix_crypto_machine_request_internal(self, "GET", "/_matrix/client/v3/room_keys/keys", query, NULL,
	                                       on_backup_keys, task);
	return;

fail:
	g_task_return_error(task, error);
	g_object_unref(task);
}

/**
 * matrix_crypto_machine_restore_key_backup_with_progress_async:
 * @self: a #MatrixCryptoMachine
 * @recovery_key: (nullable): the backup recovery key, or %NULL to use the
 *   backup key this device holds
 * @progress_func: (nullable) (scope notified) (closure progress_data) (destroy progress_destroy):
 *   called as the restore moves, or %NULL
 * @progress_data: (nullable): data for @progress_func
 * @progress_destroy: (nullable): frees @progress_data once the restore
 *   is over
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Downloads and imports every room key in the current backup, as
 * matrix_crypto_machine_restore_key_backup_async() does, reporting
 * progress to @progress_func and honouring @cancellable between steps.
 *
 * The restore starts in %MATRIX_BACKUP_RESTORE_STAGE_CHECKING (reading
 * the backup version, checking the key; not reported itself).  Reports
 * follow, in this order, never from inside this call: one
 * %MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING once the key is known to open
 * the backup; one %MATRIX_BACKUP_RESTORE_STAGE_IMPORTING with the total
 * and zero counts; one per batch of imported entries (imported + failed
 * only ever grow); and one %MATRIX_BACKUP_RESTORE_STAGE_DONE on success.
 * Entries are imported in batches on idle, so a large backup never holds
 * the main loop.
 *
 * Cancelling @cancellable stops the restore at the next step with
 * %G_IO_ERROR_CANCELLED; keys imported until then stay imported (each is
 * complete on its own).  A reply listing more than
 * %MATRIX_BACKUP_RESTORE_MAX_SESSIONS entries fails with
 * %MATRIX_ERROR_TOO_LARGE, one whose `rooms` is not an object with
 * %MATRIX_ERROR_PROTOCOL, both before anything is imported.
 */
void
matrix_crypto_machine_restore_key_backup_with_progress_async(
	MatrixCryptoMachine             *self,
	const gchar                     *recovery_key,
	MatrixBackupRestoreProgressFunc  progress_func,
	gpointer                         progress_data,
	GDestroyNotify                   progress_destroy,
	GCancellable                    *cancellable,
	GAsyncReadyCallback              callback,
	gpointer                         user_data
){
	GTask *task;
	RestoreData *rd;
	GError *error;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_restore_key_backup_with_progress_async);
	error = NULL;
	rd = g_new0(RestoreData, 1);
	rd->progress.stage = MATRIX_BACKUP_RESTORE_STAGE_CHECKING;
	rd->progress_func = progress_func;
	rd->progress_data = progress_data;
	rd->progress_destroy = progress_destroy;
	g_task_set_task_data(task, rd, restore_data_free);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}
	if (recovery_key != NULL)
	{
		rd->key = matrix_recovery_key_decode(recovery_key, &error);
		rd->from_recovery_key = TRUE;
		if (rd->key == NULL)
		{
			g_task_return_error(task, error);
			g_object_unref(task);
			return;
		}
	}
	else if (self->backup_key != NULL)
		rd->key = g_bytes_ref(self->backup_key);
	else
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY, "No backup key is available");
		g_object_unref(task);
		return;
	}
	matrix_crypto_machine_request_internal(self, "GET", "/_matrix/client/v3/room_keys/version", NULL, NULL,
	                                       on_restore_version, task);
}

/**
 * matrix_crypto_machine_restore_key_backup_with_progress_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_restore_key_backup_with_progress_async()
 * (or matrix_crypto_machine_restore_key_backup_async()).
 *
 * Returns: (transfer full) (nullable): the final progress (stage
 *   %MATRIX_BACKUP_RESTORE_STAGE_DONE, with the imported and failed
 *   counts), or %NULL with @error set
 */
MatrixBackupRestoreProgress *
matrix_crypto_machine_restore_key_backup_with_progress_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_crypto_machine_restore_key_backup_async:
 * @self: a #MatrixCryptoMachine
 * @recovery_key: (nullable): the backup recovery key, or %NULL to use the
 *   backup key this device holds
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Downloads and imports every room key in the current backup.  The key
 * must be the private half of the backup's public key
 * (%MATRIX_ERROR_KEY otherwise).  Restored keys are marked "from backup":
 * events they decrypt are %MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED,
 * and replay protection still applies.  For progress reports use
 * matrix_crypto_machine_restore_key_backup_with_progress_async().
 */
void
matrix_crypto_machine_restore_key_backup_async(
	MatrixCryptoMachine *self,
	const gchar         *recovery_key,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	matrix_crypto_machine_restore_key_backup_with_progress_async(self, recovery_key, NULL, NULL, NULL,
	                                                             cancellable, callback, user_data);
}

/**
 * matrix_crypto_machine_restore_key_backup_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_restore_key_backup_async() (or
 * matrix_crypto_machine_restore_key_backup_with_progress_async()).
 *
 * Returns: the number of sessions imported
 */
guint
matrix_crypto_machine_restore_key_backup_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_autoptr(MatrixBackupRestoreProgress) progress = NULL;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), 0);
	g_return_val_if_fail(g_task_is_valid(result, self), 0);
	progress = g_task_propagate_pointer(G_TASK(result), error);
	return progress != NULL ? progress->imported : 0;
}
