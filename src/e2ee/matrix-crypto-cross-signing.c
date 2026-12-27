/* matrix-crypto-cross-signing.c - cross-signing keys and signatures
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Three Ed25519 keys per user, generated here as 32-byte seeds through
 * the crypto provider and kept only in the secret store (and, encrypted,
 * in secret storage):
 *   master        the identity; signs the other two
 *   self_signing  signs our devices
 *   user_signing  signs other users' master keys (= "I verified them")
 * Bootstrapping uploads all three with user-interactive auth, then signs
 * this device with the self-signing key.  A seed imported later (secret
 * storage, secret sharing) is accepted only if its public key equals the
 * corresponding key the server lists for us, so a wrong or hostile secret
 * cannot replace our identity.
 */

#include "e2ee/matrix-crypto-machine-private.h"

#include <string.h>

/* Local secret store names for each spec secret name. */
static const gchar *
local_name(
	const gchar *spec_name
){
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_MASTER) == 0)
		return MATRIX_E2EE_SECRET_MASTER;
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING) == 0)
		return MATRIX_E2EE_SECRET_SELF_SIGNING;
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING) == 0)
		return MATRIX_E2EE_SECRET_USER_SIGNING;
	if (g_strcmp0(spec_name, MATRIX_SECRET_MEGOLM_BACKUP) == 0)
		return MATRIX_E2EE_SECRET_BACKUP;
	if (g_strcmp0(spec_name, MATRIX_SECRET_DEHYDRATED_DEVICE) == 0)
		return MATRIX_E2EE_SECRET_DEHYDRATED;
	return NULL;
}

/* The machine field holding @spec_name's key. */
static GBytes **
seed_slot(
	MatrixCryptoMachine *self,
	const gchar         *spec_name
){
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_MASTER) == 0)
		return &self->master_seed;
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING) == 0)
		return &self->self_signing_seed;
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING) == 0)
		return &self->user_signing_seed;
	if (g_strcmp0(spec_name, MATRIX_SECRET_MEGOLM_BACKUP) == 0)
		return &self->backup_key;
	if (g_strcmp0(spec_name, MATRIX_SECRET_DEHYDRATED_DEVICE) == 0)
		return &self->dehydration_key;
	return NULL;
}

/* The key the server lists for us in @spec_name's role, or NULL. */
static const gchar *
listed_key(
	MatrixCryptoMachine *self,
	const gchar         *spec_name
){
	MatrixUserIdentity *identity;

	identity = matrix_crypto_machine_get_user_identity(self, self->user_id);
	if (identity == NULL)
		return NULL;
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_MASTER) == 0)
		return identity->master_key;
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING) == 0)
		return identity->self_signing_key;
	if (g_strcmp0(spec_name, MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING) == 0)
		return identity->user_signing_key;
	return NULL;
}

/* The secret of @spec_name this device holds (raw 32 bytes), or NULL. */
GBytes *
matrix_crypto_machine_get_local_secret_internal(
	MatrixCryptoMachine *self,
	const gchar         *spec_name
){
	GBytes **slot;

	slot = seed_slot(self, spec_name);
	return slot != NULL && *slot != NULL ? g_bytes_ref(*slot) : NULL;
}

/* ── Secret store I/O ────────────────────────────────────────────────── */

static void
on_secret_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixCryptoMachine) self = NULL;
	g_autoptr(GError) error = NULL;

	self = user_data;
	if (!matrix_secret_store_store_finish(MATRIX_SECRET_STORE(source), result, &error))
	{
		/* stopped (matrix_crypto_machine_stop()): not a failure */
		if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
			g_debug("E2EE: storing a key in the secret store was cancelled");
		else
			g_warning("E2EE: could not store a key in the secret store: %s", error->message);
	}
	matrix_crypto_machine_op_end_internal(self);
}

/* Stores @value under the local secret store name for @name. */
void
matrix_crypto_machine_store_secret_internal(
	MatrixCryptoMachine *self,
	const gchar         *name,
	GBytes              *value
){
	MatrixSecretStore *secrets;

	secrets = self->client != NULL ? matrix_client_get_secret_store(self->client) : NULL;
	if (secrets == NULL)
		return;
	matrix_crypto_machine_op_begin_internal(self);
	matrix_secret_store_store_async(secrets, self->user_id, name, value, NULL, on_secret_stored,
	                                g_object_ref(self));
}

/* Accepts a seed for @spec_name if it matches the key we are listed with
 * (when the server lists one), keeps and stores it. */
gboolean
matrix_crypto_machine_import_cross_signing_seed_internal(
	MatrixCryptoMachine *self,
	const gchar         *spec_name,
	GBytes              *seed,
	GError             **error
){
	g_autofree gchar *pub = NULL;
	const gchar *listed;
	GBytes **slot;

	slot = seed_slot(self, spec_name);
	if (slot == NULL || slot == &self->backup_key || slot == &self->dehydration_key)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not a cross-signing secret");
		return FALSE;
	}
	pub = matrix_crypto_provider_ed25519_public_key(self->provider, seed, error);
	if (pub == NULL)
		return FALSE;
	listed = listed_key(self, spec_name);
	if (listed == NULL || strcmp(listed, pub) != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "The cross-signing key does not match our published identity");
		return FALSE;
	}
	g_clear_pointer(slot, g_bytes_unref);
	*slot = matrix_secure_bytes_new(g_bytes_get_data(seed, NULL), g_bytes_get_size(seed));
	matrix_crypto_machine_store_secret_internal(self, local_name(spec_name), seed);
	matrix_crypto_machine_recompute_trust_internal(self);
	return TRUE;
}

/* ── Loading at start ────────────────────────────────────────────────── */

static const gchar *const LOADED_SECRETS[] = {
	MATRIX_SECRET_CROSS_SIGNING_MASTER,
	MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING,
	MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING,
	MATRIX_SECRET_MEGOLM_BACKUP,
	MATRIX_SECRET_DEHYDRATED_DEVICE,
	NULL
};

static void load_next_secret(GTask *task);

static void
on_secret_loaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixCryptoMachine *self;
	g_autoptr(GBytes) value = NULL;
	g_autoptr(GError) error = NULL;
	guint index;
	GBytes **slot;

	task = user_data;
	self = g_task_get_source_object(task);
	index = GPOINTER_TO_UINT(g_task_get_task_data(task));
	value = matrix_secret_store_lookup_finish(MATRIX_SECRET_STORE(source), result, &error);
	if (value != NULL && g_bytes_get_size(value) == MATRIX_PICKLE_KEY_LEN)
	{
		slot = seed_slot(self, LOADED_SECRETS[index]);
		g_clear_pointer(slot, g_bytes_unref);
		*slot = g_bytes_ref(value);
	}
	g_task_set_task_data(task, GUINT_TO_POINTER(index + 1), NULL);
	load_next_secret(task);
}

static void
load_next_secret(
	GTask *task
){
	MatrixCryptoMachine *self;
	MatrixSecretStore *secrets;
	guint index;

	self = g_task_get_source_object(task);
	index = GPOINTER_TO_UINT(g_task_get_task_data(task));
	secrets = self->client != NULL ? matrix_client_get_secret_store(self->client) : NULL;
	if (LOADED_SECRETS[index] == NULL || secrets == NULL)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	matrix_secret_store_lookup_async(secrets, self->user_id, local_name(LOADED_SECRETS[index]),
	                                 g_task_get_cancellable(task), on_secret_loaded, task);
}

/* Loads the cross-signing seeds and the backup key, if stored. */
void
matrix_crypto_machine_load_cross_signing_async_internal(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_task_data(task, GUINT_TO_POINTER(0), NULL);
	load_next_secret(task);
}

gboolean
matrix_crypto_machine_load_cross_signing_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_crypto_machine_has_cross_signing_keys:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: %TRUE if this device holds all three cross-signing private keys
 */
gboolean
matrix_crypto_machine_has_cross_signing_keys(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	return self->master_seed != NULL && self->self_signing_seed != NULL && self->user_signing_seed != NULL;
}

/* ── Signatures upload ───────────────────────────────────────────────── */

static void
on_signatures_uploaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	JsonObject *failures;
	const gchar *user;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		if (task != NULL)
			g_task_return_error(task, error);
		else
			g_clear_error(&error);
		return;
	}
	failures = matrix_json_get_object(json_node_get_object(root), "failures");
	if (failures != NULL && json_object_get_size(failures) > 0)
	{
		if (task != NULL)
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "The server rejected a signature");
		return;
	}

	/* Re-fetch the signed user so the new signature is reflected. */
	user = task != NULL ? g_object_get_data(G_OBJECT(task), "user") : NULL;
	if (user != NULL)
	{
		MatrixUserDevices *record;

		record = matrix_crypto_machine_lookup_user_internal(self, user);
		if (record != NULL)
		{
			record->outdated = TRUE;
			record->serial++;
		}
		matrix_crypto_machine_query_outdated_internal(self);
	}
	if (task != NULL)
		g_task_return_boolean(task, TRUE);
}

/* POST /keys/signatures/upload {user: {key_id_or_device: signed_object}}. */
static void
upload_signature(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *target,
	JsonObject          *signed_object,
	GTask               *task
){
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *per_user;

	body = json_object_new();
	per_user = json_object_new();
	json_object_set_object_member(per_user, target, json_object_ref(signed_object));
	json_object_set_object_member(body, user_id, per_user);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	if (task != NULL)
		g_object_set_data_full(G_OBJECT(task), "user", g_strdup(user_id), g_free);
	matrix_crypto_machine_request_internal(self, "POST", "/_matrix/client/v3/keys/signatures/upload", NULL, node,
	                                       on_signatures_uploaded, task);
}

/* How long a failed upload of this device's own signature waits. */
#define OWN_SIGN_RETRY_US (G_GINT64_CONSTANT(5) * 60 * G_USEC_PER_SEC)

/*
 * on_own_device_signed:
 *
 * A signature that did not reach the server leaves a session everybody
 * else withholds room keys from, while it looks fine to itself.  It is
 * said, and for this very device tried again after a while
 * (matrix_crypto_machine_after_sync_internal()).
 */
static void
on_own_device_signed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self = MATRIX_CRYPTO_MACHINE(source);
	g_autofree gchar *device_id = user_data;
	g_autoptr(GError) error = NULL;

	if (g_task_propagate_boolean(G_TASK(result), &error))
		return;
	g_message("E2EE: could not publish the signature of session %s: %s", device_id, error->message);
	if (g_strcmp0(device_id, self->device_id) == 0)
		self->own_sign_retry_us = matrix_e2ee_monotonic_us() + OWN_SIGN_RETRY_US;
}

/* Signs @device_id (one of ours) with the self-signing key and uploads. */
void
matrix_crypto_machine_sign_own_device_internal(
	MatrixCryptoMachine *self,
	const gchar         *device_id
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) keys = NULL;
	g_autofree gchar *ssk_pub = NULL;
	g_autofree gchar *key_id = NULL;
	g_autofree gchar *signature = NULL;
	MatrixDevice *device;
	GTask *task;

	if (self->self_signing_seed == NULL)
		return;
	device = matrix_crypto_machine_get_device(self, self->user_id, device_id);
	if (device == NULL || device->keys == NULL)
		return;
	ssk_pub = matrix_crypto_provider_ed25519_public_key(self->provider, self->self_signing_seed, &error);
	if (ssk_pub == NULL)
		return;
	keys = matrix_e2ee_json_deep_copy(device->keys);
	json_object_remove_member(keys, "unsigned");
	signature = matrix_e2ee_sign_with_seed(self->provider, self->self_signing_seed, keys, &error);
	if (signature == NULL)
		return;
	key_id = g_strconcat("ed25519:", ssk_pub, NULL);
	matrix_e2ee_add_signature(keys, self->user_id, key_id, signature);
	task = g_task_new(self, NULL, on_own_device_signed, g_strdup(device_id));
	upload_signature(self, self->user_id, device_id, keys, task);
}

/*
 * matrix_crypto_machine_vouch_for_session_internal:
 *
 * The user verified the own session @device_id on this one (emoji, QR):
 * signs it, or, while the self-signing key is not here, remembers to.
 * Without that both sides said "verified", nobody signed, and everybody
 * else went on withholding room keys from the session.
 *
 * What is remembered is bound to the identity of now: after a reset (which
 * may have been made because of that very session) nothing is signed.
 */
void
matrix_crypto_machine_vouch_for_session_internal(
	MatrixCryptoMachine *self,
	const gchar         *device_id
){
	MatrixUserDevices *own;
	MatrixDevice *device;

	own = matrix_crypto_machine_lookup_user_internal(self, self->user_id);
	device = own != NULL ? g_hash_table_lookup(own->devices, device_id) : NULL;
	if (device == NULL)
		return;
	g_free(device->sign_for);
	device->sign_for = g_strdup(own->identity != NULL && own->identity->master_key != NULL
	                            ? own->identity->master_key : "");
	device->sign_next_us = 0;
	matrix_crypto_machine_save_user_internal(self, own);
	matrix_crypto_machine_repair_own_device_internal(self);
}

/* Signs what matrix_crypto_machine_vouch_for_session_internal() left to be
 * signed.  The caller checked that the key held is the published one. */
static void
sign_vouched_sessions(
	MatrixCryptoMachine *self
){
	MatrixUserDevices *own;
	GHashTableIter iter;
	gpointer value;
	gboolean changed = FALSE;

	own = matrix_crypto_machine_lookup_user_internal(self, self->user_id);
	g_hash_table_iter_init(&iter, own->devices);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixDevice *device = value;

		if (device->sign_for == NULL)
			continue;
		/* done, taken back, or meant for an identity that is gone */
		if (matrix_device_is_signed_by_owner(device) || device->deleted || device->dehydrated ||
		    device->local_trust != MATRIX_DEVICE_LOCAL_TRUST_VERIFIED ||
		    (*device->sign_for != '\0' && g_strcmp0(device->sign_for, own->identity->master_key) != 0))
		{
			g_clear_pointer(&device->sign_for, g_free);
			changed = TRUE;
			continue;
		}
		/* kept until the server lists the signature: an upload may fail */
		if (device->keys == NULL || matrix_e2ee_monotonic_us() < device->sign_next_us)
			continue;
		device->sign_next_us = matrix_e2ee_monotonic_us() + OWN_SIGN_RETRY_US;
		g_info("E2EE: session %s was verified here: signing it", device->device_id);
		matrix_crypto_machine_sign_own_device_internal(self, device->device_id);
	}
	if (changed)
		matrix_crypto_machine_save_user_internal(self, own);
}

/*
 * matrix_crypto_machine_repair_own_device_internal:
 *
 * A session that holds the self-signing key but whose own device
 * carries no signature from it signs the device (once per run, and again
 * when the upload failed).  Before
 * matrix-glib 0.10.13 unlocking secret storage imported the key without
 * signing (#273): such a session believed itself trusted while everyone
 * else saw an unverified device and withheld room keys from it.  The key
 * must be the published one: after a cross-signing reset elsewhere a
 * stale key signs nothing.  Called after every keys query.
 */
void
matrix_crypto_machine_repair_own_device_internal(
	MatrixCryptoMachine *self
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *ssk_pub = NULL;
	MatrixUserIdentity *identity;
	MatrixDevice *device;

	if (self->self_signing_seed == NULL || self->device_id == NULL)
		return;
	device = matrix_crypto_machine_get_device(self, self->user_id, self->device_id);
	identity = matrix_crypto_machine_get_user_identity(self, self->user_id);
	if (device == NULL || device->keys == NULL || identity == NULL || identity->self_signing_key == NULL)
		return;
	ssk_pub = matrix_crypto_provider_ed25519_public_key(self->provider, self->self_signing_seed, &error);
	if (ssk_pub == NULL || g_strcmp0(ssk_pub, identity->self_signing_key) != 0)
	{
		g_debug("E2EE: the self-signing key held is not the published one: it signs nothing");
		return;
	}
	sign_vouched_sessions(self);
	if (self->own_device_repaired)
		return;
	self->own_device_repaired = TRUE;
	if (matrix_device_is_signed_by_owner(device))
		return;
	g_info("E2EE: own device %s was not signed by its self-signing key: signing it", self->device_id);
	matrix_crypto_machine_sign_own_device_internal(self, self->device_id);
}

/* ── Bootstrap ───────────────────────────────────────────────────────── */

typedef struct
{
	GBytes *seeds[3];   /* master, self-signing, user-signing */
	gchar  *pubs[3];
} BootstrapData;

static void
bootstrap_data_free(
	gpointer data
){
	BootstrapData *bd;
	guint i;

	bd = data;
	for (i = 0; i < 3; i++)
	{
		g_clear_pointer(&bd->seeds[i], g_bytes_unref);
		g_free(bd->pubs[i]);
	}
	g_free(bd);
}

/* A cross-signing key object for @pub with @usage. */
static JsonObject *
key_object(
	const gchar *user_id,
	const gchar *usage,
	const gchar *pub
){
	JsonObject *key;
	JsonObject *keys;
	JsonArray *usages;
	g_autofree gchar *key_id = NULL;

	key = json_object_new();
	json_object_set_string_member(key, "user_id", user_id);
	usages = json_array_new();
	json_array_add_string_element(usages, usage);
	json_object_set_array_member(key, "usage", usages);
	keys = json_object_new();
	key_id = g_strconcat("ed25519:", pub, NULL);
	json_object_set_string_member(keys, key_id, pub);
	json_object_set_object_member(key, "keys", keys);
	return key;
}

static void
on_own_keys_requeried(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GTask) task = NULL;
	g_autoptr(GError) error = NULL;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	if (!matrix_crypto_machine_ensure_devices_finish_internal(self, result, &error))
		g_debug("E2EE: re-query after bootstrap failed: %s", error->message);
	matrix_crypto_machine_recompute_trust_internal(self);
	matrix_crypto_machine_sign_own_device_internal(self, self->device_id);
	g_task_return_boolean(task, TRUE);
}

static void
on_cross_signing_uploaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixCryptoMachine *self;
	BootstrapData *bd;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	MatrixUserDevices *own;
	const gchar *users[2];

	task = user_data;
	self = g_task_get_source_object(task);
	bd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_uia_request_finish(result, &error);
	matrix_crypto_machine_op_end_internal(self);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* The server has the public keys: keep the private ones. */
	g_clear_pointer(&self->master_seed, g_bytes_unref);
	g_clear_pointer(&self->self_signing_seed, g_bytes_unref);
	g_clear_pointer(&self->user_signing_seed, g_bytes_unref);
	self->master_seed = g_bytes_ref(bd->seeds[0]);
	self->self_signing_seed = g_bytes_ref(bd->seeds[1]);
	self->user_signing_seed = g_bytes_ref(bd->seeds[2]);
	matrix_crypto_machine_store_secret_internal(self, MATRIX_E2EE_SECRET_MASTER, bd->seeds[0]);
	matrix_crypto_machine_store_secret_internal(self, MATRIX_E2EE_SECRET_SELF_SIGNING, bd->seeds[1]);
	matrix_crypto_machine_store_secret_internal(self, MATRIX_E2EE_SECRET_USER_SIGNING, bd->seeds[2]);

	/* Fetch our new identity, then sign this device with it. */
	own = matrix_crypto_machine_ensure_user_internal(self, self->user_id);
	own->outdated = TRUE;
	own->serial++;
	users[0] = self->user_id;
	users[1] = NULL;
	matrix_crypto_machine_ensure_devices_async_internal(self, users, g_task_get_cancellable(task),
	                                                    on_own_keys_requeried, task);
}

/**
 * matrix_crypto_machine_bootstrap_cross_signing_async:
 * @self: a #MatrixCryptoMachine
 * @stage_func: (scope notified) (closure stage_data) (destroy stage_destroy):
 *   supplies user-interactive auth (e.g. the account password)
 * @stage_data: data for @stage_func
 * @stage_destroy: (nullable): frees @stage_data
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Creates a new cross-signing identity: generates the master,
 * self-signing and user-signing keys, uploads their public halves with
 * user-interactive auth, keeps the private halves in the secret store and
 * signs this device.  Replacing an existing identity resets every
 * verification others made of us; frontends must make that clear.
 * Store the keys in secret storage afterwards
 * (matrix_crypto_machine_create_secret_storage_async()) so other devices
 * can use them.
 */
void
matrix_crypto_machine_bootstrap_cross_signing_async(
	MatrixCryptoMachine *self,
	MatrixUiaStageFunc   stage_func,
	gpointer             stage_data,
	GDestroyNotify       stage_destroy,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	BootstrapData *bd;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *master;
	JsonObject *ssk;
	JsonObject *usk;
	g_autofree gchar *master_id = NULL;
	gchar *signature;
	GError *error;
	guint i;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_bootstrap_cross_signing_async);
	error = NULL;
	if (!self->ready)
	{
		if (stage_destroy != NULL)
			stage_destroy(stage_data);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}

	/* 1. Three fresh seeds. */
	bd = g_new0(BootstrapData, 1);
	g_task_set_task_data(task, bd, bootstrap_data_free);
	for (i = 0; i < 3; i++)
	{
		guint8 *raw;

		raw = g_malloc(MATRIX_PICKLE_KEY_LEN);
		if (!matrix_secure_random(raw, MATRIX_PICKLE_KEY_LEN, &error))
		{
			g_free(raw);
			goto fail;
		}
		bd->seeds[i] = matrix_secure_bytes_new_take(raw, MATRIX_PICKLE_KEY_LEN);
		bd->pubs[i] = matrix_crypto_provider_ed25519_public_key(self->provider, bd->seeds[i], &error);
		if (bd->pubs[i] == NULL)
			goto fail;
	}

	/* 2. Key objects; sub-keys signed by the master key, the master key
	 *    signed by this device (so our other devices can link them). */
	master = key_object(self->user_id, "master", bd->pubs[0]);
	ssk = key_object(self->user_id, "self_signing", bd->pubs[1]);
	usk = key_object(self->user_id, "user_signing", bd->pubs[2]);
	body = json_object_new();
	json_object_set_object_member(body, "master_key", master);
	json_object_set_object_member(body, "self_signing_key", ssk);
	json_object_set_object_member(body, "user_signing_key", usk);
	master_id = g_strconcat("ed25519:", bd->pubs[0], NULL);
	signature = matrix_e2ee_sign_with_seed(self->provider, bd->seeds[0], ssk, &error);
	if (signature == NULL)
		goto fail;
	matrix_e2ee_add_signature(ssk, self->user_id, master_id, signature);
	g_free(signature);
	signature = matrix_e2ee_sign_with_seed(self->provider, bd->seeds[0], usk, &error);
	if (signature == NULL)
		goto fail;
	matrix_e2ee_add_signature(usk, self->user_id, master_id, signature);
	g_free(signature);
	if (!matrix_crypto_machine_sign_json_internal(self, master, &error))
		goto fail;

	/* 3. Upload with user-interactive auth. */
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	matrix_crypto_machine_op_begin_internal(self);
	matrix_uia_request_async(self->http, "POST", "/_matrix/client/v3/keys/device_signing/upload", node, stage_func,
	                         stage_data, stage_destroy, cancellable, on_cross_signing_uploaded, task);
	return;

fail:
	if (stage_destroy != NULL)
		stage_destroy(stage_data);
	g_task_return_error(task, error);
	g_object_unref(task);
}

/**
 * matrix_crypto_machine_bootstrap_cross_signing_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_bootstrap_cross_signing_async().
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_crypto_machine_bootstrap_cross_signing_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Verifying other users ───────────────────────────────────────────── */

/**
 * matrix_crypto_machine_verify_user_async:
 * @self: a #MatrixCryptoMachine
 * @user_id: the user whose current master key we vouch for
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Marks @user_id's current cross-signing identity verified and signs
 * its master key with our user-signing key (uploaded, so our other
 * devices trust it too).  Interactive verification calls this when both
 * MACs check out; calling it by hand is a deliberate user decision.
 * Without our user-signing key the verification stays local
 * (%MATRIX_ERROR_KEY is returned after recording it).
 */
void
matrix_crypto_machine_verify_user_async(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	MatrixUserDevices *user;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) master = NULL;
	g_autofree gchar *usk_pub = NULL;
	g_autofree gchar *usk_id = NULL;
	g_autofree gchar *signature = NULL;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	g_return_if_fail(user_id != NULL);

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_verify_user_async);
	user = matrix_crypto_machine_lookup_user_internal(self, user_id);
	if (user == NULL || user->identity == NULL || user->identity->master == NULL ||
	    g_strcmp0(user_id, self->user_id) == 0)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "The user has no known cross-signing identity");
		g_object_unref(task);
		return;
	}

	/* 1. Local record: this master key is verified. */
	g_free(user->identity->verified_master);
	user->identity->verified_master = g_strdup(user->identity->master_key);
	user->identity->changed = FALSE;
	matrix_crypto_machine_recompute_trust_internal(self);
	matrix_crypto_machine_save_user_internal(self, user);
	matrix_crypto_machine_emit_devices_changed_internal(self, user_id);

	/* 2. Publish: our user-signing key signs their master key. */
	if (self->user_signing_seed == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                        "Verified locally; no user-signing key to publish the verification");
		g_object_unref(task);
		return;
	}
	usk_pub = matrix_crypto_provider_ed25519_public_key(self->provider, self->user_signing_seed, &error);
	master = matrix_e2ee_json_deep_copy(user->identity->master);
	json_object_remove_member(master, "signatures");
	signature = usk_pub != NULL ? matrix_e2ee_sign_with_seed(self->provider, self->user_signing_seed, master,
	                                                         &error) : NULL;
	if (signature == NULL)
	{
		g_task_return_error(task, g_steal_pointer(&error));
		g_object_unref(task);
		return;
	}
	usk_id = g_strconcat("ed25519:", usk_pub, NULL);
	matrix_e2ee_add_signature(master, self->user_id, usk_id, signature);
	upload_signature(self, user_id, user->identity->master_key, master, task);
}

/**
 * matrix_crypto_machine_verify_user_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_verify_user_async().
 *
 * Returns: %TRUE if the verification was published
 */
gboolean
matrix_crypto_machine_verify_user_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}
