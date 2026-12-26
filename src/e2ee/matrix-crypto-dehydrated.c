/* matrix-crypto-dehydrated.c - MSC3814 dehydrated devices
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A dehydrated device is an extra Olm device whose account lives on the
 * server, encrypted under a 32-byte key that only the user holds (the
 * `org.matrix.msc3814` secret, kept in secret storage).  Senders share
 * room keys with it like with any other device, so a message sent while
 * the user has no device online can still be read later:
 *
 *   create     a fresh account; device id = its Curve25519 key (MSC3814);
 *              device keys flagged "dehydrated": true, self-signed and
 *              cross-signed with our self-signing key (senders must not
 *              encrypt to an uncross-signed dehydrated device); one-time
 *              and fallback keys signed; the account encrypted with the
 *              dehydration key; PUT /dehydrated_device (replaces any old
 *              one).  Repeated every rotation interval.
 *   rehydrate  GET /dehydrated_device; decrypt it (a wrong key or a
 *              tampered pickle fails); require device id == Curve25519
 *              key; page through /dehydrated_device/{id}/events; Olm-
 *              decrypt each to-device message with the rehydrated
 *              account; keep only m.room_key payloads that bind the
 *              sender, us and the dehydrated device's Ed25519 key; then,
 *              once the senders' device lists are current, import each
 *              through the ordinary m.room_key path (same checks, same
 *              trust as a key delivered over Olm to this device).
 *              Finally the dehydrated device is replaced by a new one (or
 *              deleted when we cannot cross-sign a replacement).
 *
 * The rehydrated account and its sessions are discarded afterwards; they
 * never become this device's identity.
 */

#include "e2ee/matrix-crypto-machine-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define DEHYDRATED_PATH       "/_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device"
#define DEHYDRATED_ALGORITHM  "org.matrix.msc3814.v2"
#define DEHYDRATED_NAME       "Dehydrated device"
#define DEHYDRATED_OTKS       (50)
#define DEHYDRATED_MAX_BATCHES (200)
#define DEHYDRATED_MAX_EVENTS (10000)

/**
 * matrix_dehydrated_device_state_get_type:
 *
 * Registers #MatrixDehydratedDeviceState.
 *
 * Returns: the #GType of #MatrixDehydratedDeviceState
 */
GType
matrix_dehydrated_device_state_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_DEHYDRATED_DEVICE_STATE_UNKNOWN, "MATRIX_DEHYDRATED_DEVICE_STATE_UNKNOWN", "unknown" },
		{ MATRIX_DEHYDRATED_DEVICE_STATE_NONE, "MATRIX_DEHYDRATED_DEVICE_STATE_NONE", "none" },
		{ MATRIX_DEHYDRATED_DEVICE_STATE_NO_KEY, "MATRIX_DEHYDRATED_DEVICE_STATE_NO_KEY", "no-key" },
		{ MATRIX_DEHYDRATED_DEVICE_STATE_ACTIVE, "MATRIX_DEHYDRATED_DEVICE_STATE_ACTIVE", "active" },
		{ MATRIX_DEHYDRATED_DEVICE_STATE_REHYDRATED, "MATRIX_DEHYDRATED_DEVICE_STATE_REHYDRATED", "rehydrated" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixDehydratedDeviceState"),
		                                                   values));
	return (GType)type_id;
}

/* ── The dehydration key ─────────────────────────────────────────────── */

/* Accepts the 32-byte dehydration key (from secret storage or secret
 * sharing) and keeps it in the local secret store.  It is a symmetric
 * key with no public half, so there is nothing to check it against; a
 * wrong key simply fails to decrypt the dehydrated device. */
gboolean
matrix_crypto_machine_import_dehydration_key_internal(
	MatrixCryptoMachine *self,
	GBytes              *key,
	GError             **error
){
	if (key == NULL || g_bytes_get_size(key) != MATRIX_PICKLE_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "The dehydration key must be 32 bytes");
		return FALSE;
	}
	g_clear_pointer(&self->dehydration_key, g_bytes_unref);
	self->dehydration_key = matrix_secure_bytes_new(g_bytes_get_data(key, NULL), g_bytes_get_size(key));
	matrix_crypto_machine_store_secret_internal(self, MATRIX_E2EE_SECRET_DEHYDRATED, self->dehydration_key);
	return TRUE;
}

/* A new random dehydration key.  Only made while secret storage is open: a
 * key that exists nowhere but on this device would make the dehydrated
 * device useless to every future login. */
static gboolean
make_dehydration_key(
	MatrixCryptoMachine *self,
	GError             **error
){
	g_autoptr(GBytes) key = NULL;
	guint8 *raw;

	raw = g_malloc(MATRIX_PICKLE_KEY_LEN);
	if (!matrix_secure_random(raw, MATRIX_PICKLE_KEY_LEN, error))
	{
		matrix_secure_wipe(raw, MATRIX_PICKLE_KEY_LEN);
		g_free(raw);
		return FALSE;
	}
	key = matrix_secure_bytes_new_take(raw, MATRIX_PICKLE_KEY_LEN);
	return matrix_crypto_machine_import_dehydration_key_internal(self, key, error);
}

/* ── Building the device ─────────────────────────────────────────────── */

/* Signs @object with @account as user/@device_id. */
static gboolean
sign_with_account(
	MatrixCryptoMachine *self,
	MatrixOlmAccount    *account,
	const gchar         *device_id,
	JsonObject          *object,
	GError             **error
){
	g_autofree gchar *canonical = NULL;
	g_autofree gchar *signature = NULL;
	g_autofree gchar *key_id = NULL;

	canonical = matrix_canonical_json_signable(object, error);
	if (canonical == NULL)
		return FALSE;
	signature = matrix_olm_account_sign(account, canonical, error);
	if (signature == NULL)
		return FALSE;
	key_id = g_strconcat("ed25519:", device_id, NULL);
	matrix_e2ee_add_signature(object, self->user_id, key_id, signature);
	return TRUE;
}

/* {signed_curve25519:id: {key, [fallback], signatures}} for @keys. */
static JsonObject *
signed_keys(
	MatrixCryptoMachine *self,
	MatrixOlmAccount    *account,
	const gchar         *device_id,
	GHashTable          *keys,
	gboolean             fallback,
	GError             **error
){
	g_autoptr(JsonObject) out = NULL;
	GHashTableIter iter;
	gpointer key_id;
	gpointer public_key;

	out = json_object_new();
	g_hash_table_iter_init(&iter, keys);
	while (g_hash_table_iter_next(&iter, &key_id, &public_key))
	{
		g_autoptr(JsonObject) one = NULL;
		g_autofree gchar *id = NULL;

		one = json_object_new();
		json_object_set_string_member(one, "key", public_key);
		if (fallback)
			json_object_set_boolean_member(one, "fallback", TRUE);
		if (!sign_with_account(self, account, device_id, one, error))
			return NULL;
		id = g_strconcat(MATRIX_SIGNED_CURVE25519 ":", (const gchar *)key_id, NULL);
		json_object_set_object_member(out, id, g_steal_pointer(&one));
	}
	return g_steal_pointer(&out);
}

/* The complete PUT /dehydrated_device body for a fresh account. */
static JsonObject *
build_dehydrated_device(
	MatrixCryptoMachine  *self,
	gchar               **device_id_out,
	GError              **error
){
	g_autoptr(MatrixOlmAccount) account = NULL;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonObject) device_keys = NULL;
	g_autoptr(GHashTable) otks = NULL;
	g_autoptr(GHashTable) fallback = NULL;
	g_autofree gchar *ed25519 = NULL;
	g_autofree gchar *curve25519 = NULL;
	g_autofree gchar *ed_id = NULL;
	g_autofree gchar *curve_id = NULL;
	g_autofree gchar *ssk_pub = NULL;
	g_autofree gchar *ssk_id = NULL;
	g_autofree gchar *cross_signature = NULL;
	g_autofree gchar *ciphertext = NULL;
	g_autofree gchar *nonce = NULL;
	JsonObject *key_map;
	JsonObject *device_data;
	JsonObject *signed_otks;
	JsonObject *signed_fallback;
	JsonArray *algorithms;
	gsize max;
	guint count;

	/* 1. A fresh account; MSC3814 makes its Curve25519 key the device id. */
	account = matrix_crypto_provider_create_account(self->provider, error);
	if (account == NULL)
		return NULL;
	ed25519 = matrix_olm_account_get_ed25519_key(account);
	curve25519 = matrix_olm_account_get_curve25519_key(account);
	if (ed25519 == NULL || curve25519 == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "The new account has no identity keys");
		return NULL;
	}

	/* 2. Device keys: self-signed, then cross-signed by our SSK. */
	device_keys = json_object_new();
	json_object_set_string_member(device_keys, "user_id", self->user_id);
	json_object_set_string_member(device_keys, "device_id", curve25519);
	algorithms = json_array_new();
	json_array_add_string_element(algorithms, MATRIX_OLM_ALGORITHM);
	json_array_add_string_element(algorithms, MATRIX_MEGOLM_ALGORITHM);
	json_object_set_array_member(device_keys, "algorithms", algorithms);
	key_map = json_object_new();
	ed_id = g_strconcat("ed25519:", curve25519, NULL);
	curve_id = g_strconcat("curve25519:", curve25519, NULL);
	json_object_set_string_member(key_map, ed_id, ed25519);
	json_object_set_string_member(key_map, curve_id, curve25519);
	json_object_set_object_member(device_keys, "keys", key_map);
	json_object_set_boolean_member(device_keys, "dehydrated", TRUE);
	if (!sign_with_account(self, account, curve25519, device_keys, error))
		return NULL;
	ssk_pub = matrix_crypto_provider_ed25519_public_key(self->provider, self->self_signing_seed, error);
	if (ssk_pub == NULL)
		return NULL;
	cross_signature = matrix_e2ee_sign_with_seed(self->provider, self->self_signing_seed, device_keys, error);
	if (cross_signature == NULL)
		return NULL;
	ssk_id = g_strconcat("ed25519:", ssk_pub, NULL);
	matrix_e2ee_add_signature(device_keys, self->user_id, ssk_id, cross_signature);

	/* 3. One-time keys and a fallback key, signed by the account. */
	max = matrix_olm_account_get_max_one_time_keys(account);
	count = (guint)MIN((gsize)DEHYDRATED_OTKS, max > 1 ? max / 2 : (gsize)DEHYDRATED_OTKS);
	if (!matrix_olm_account_generate_one_time_keys(account, count, error))
		return NULL;
	otks = matrix_olm_account_get_one_time_keys(account, error);
	if (otks == NULL)
		return NULL;
	signed_otks = signed_keys(self, account, curve25519, otks, FALSE, error);
	if (signed_otks == NULL)
		return NULL;
	if (!matrix_olm_account_generate_fallback_key(account, error))
	{
		json_object_unref(signed_otks);
		return NULL;
	}
	fallback = matrix_olm_account_get_fallback_key(account, error);
	signed_fallback = fallback != NULL ? signed_keys(self, account, curve25519, fallback, TRUE, error) : NULL;
	if (signed_fallback == NULL)
	{
		json_object_unref(signed_otks);
		return NULL;
	}

	/* 4. The account itself, encrypted with the dehydration key. */
	ciphertext = matrix_olm_account_to_dehydrated_device(account, self->dehydration_key, &nonce, error);
	if (ciphertext == NULL)
	{
		json_object_unref(signed_otks);
		json_object_unref(signed_fallback);
		return NULL;
	}

	body = json_object_new();
	json_object_set_string_member(body, "device_id", curve25519);
	device_data = json_object_new();
	json_object_set_string_member(device_data, "algorithm", DEHYDRATED_ALGORITHM);
	json_object_set_string_member(device_data, "device_pickle", ciphertext);
	json_object_set_string_member(device_data, "nonce", nonce);
	json_object_set_object_member(body, "device_data", device_data);
	json_object_set_string_member(body, "initial_device_display_name", DEHYDRATED_NAME);
	json_object_set_object_member(body, "device_keys", g_steal_pointer(&device_keys));
	json_object_set_object_member(body, "one_time_keys", signed_otks);
	json_object_set_object_member(body, "fallback_keys", signed_fallback);
	*device_id_out = g_steal_pointer(&curve25519);
	return g_steal_pointer(&body);
}

/* ── Rotation ────────────────────────────────────────────────────────── */

static void schedule_rotation(MatrixCryptoMachine *self);

static void
on_rotated(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *device_id = NULL;

	self = MATRIX_CRYPTO_MACHINE(source);
	device_id = matrix_crypto_machine_create_dehydrated_device_finish(self, result, &error);
	/* stopped (matrix_crypto_machine_stop()): not a failure */
	if (device_id == NULL && g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		g_debug("E2EE: rotating the dehydrated device was cancelled");
	else if (device_id == NULL)
	{
		g_warning("E2EE: could not rotate the dehydrated device: %s", error->message);
		/* the old one is still there: replace it next time */
		if (self->dehydrated_state == MATRIX_DEHYDRATED_DEVICE_STATE_ACTIVE && self->dehydration_timer == 0)
			schedule_rotation(self);
	}
}

static gboolean
on_rotation_due(
	gpointer user_data
){
	MatrixCryptoMachine *self;

	self = MATRIX_CRYPTO_MACHINE(user_data);
	self->dehydration_timer = 0;
	matrix_crypto_machine_create_dehydrated_device_async(self, NULL, on_rotated, NULL);
	return G_SOURCE_REMOVE;
}

/* (Re)arms the rotation timer.  The source holds no reference: dispose
 * removes it (matrix_crypto_machine_stop_dehydration_internal()). */
static void
schedule_rotation(
	MatrixCryptoMachine *self
){
	if (self->dehydration_timer != 0)
		matrix_source_remove(self->dehydration_timer);
	if (self->dehydration_rotation_ms != 0)
		self->dehydration_timer = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), self->dehydration_rotation_ms, on_rotation_due, self);
	else
		self->dehydration_timer = matrix_timeout_add_seconds(matrix_context_of(G_OBJECT(self)), self->dehydration_rotation_s, on_rotation_due, self);
}

/* Stops rotation (dispose). */
void
matrix_crypto_machine_stop_dehydration_internal(
	MatrixCryptoMachine *self
){
	if (self->dehydration_timer != 0)
	{
		matrix_source_remove(self->dehydration_timer);
		self->dehydration_timer = 0;
	}
}

/* Tests: a rotation interval in milliseconds (0 = back to seconds). */
void
matrix_crypto_machine_set_dehydration_rotation_ms_for_testing(
	MatrixCryptoMachine *self,
	guint                ms
){
	self->dehydration_rotation_ms = ms;
	if (self->dehydration_timer != 0)
		schedule_rotation(self);
}

/**
 * matrix_crypto_machine_set_dehydrated_device_rotation:
 * @self: a #MatrixCryptoMachine
 * @seconds: the rotation interval (at least 60)
 *
 * Sets how often a dehydrated device this machine created is replaced by a fresh one (default %MATRIX_DEHYDRATED_DEVICE_ROTATION_S).  Takes effect from the next creation.
 */
void
matrix_crypto_machine_set_dehydrated_device_rotation(
	MatrixCryptoMachine *self,
	guint                seconds
){
	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	self->dehydration_rotation_s = MAX(seconds, 60);
}

/* ── Creating ────────────────────────────────────────────────────────── */

typedef struct
{
	GBytes *key;            /* the dehydration key that is (being) stored */
	gchar  *ssss_key_id;    /* storage closed: the account's default key */
	gchar  *device_id;      /* of the device being put */
} CreateDeviceData;

static void
create_device_data_free(
	gpointer data
){
	CreateDeviceData *cd = data;

	g_clear_pointer(&cd->key, g_bytes_unref);
	g_free(cd->ssss_key_id);
	g_free(cd->device_id);
	g_free(cd);
}

/* Ends a create (takes @task and @error). */
static void
create_failed(
	GTask  *task,
	GError *error
){
	MatrixCryptoMachine *self;

	self = g_task_get_source_object(task);
	self->dehydrating = FALSE;
	g_task_return_error(task, error);
	g_object_unref(task);
}

static void
on_dehydrated_put(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	const gchar *wanted;
	const gchar *given;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	self->dehydrating = FALSE;
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* The server must have stored it under the id we chose: senders look
	 * the device up by it and MSC3814 binds it to the Curve25519 key. */
	wanted = ((CreateDeviceData *)g_task_get_task_data(task))->device_id;
	given = matrix_json_object_get_string(json_node_get_object(root), "device_id");
	if (given != NULL && g_strcmp0(given, wanted) != 0)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "The server stored the dehydrated device under another id");
		g_object_unref(task);
		return;
	}
	g_free(self->dehydrated_device_id);
	self->dehydrated_device_id = g_strdup(wanted);
	self->dehydrated_state = MATRIX_DEHYDRATED_DEVICE_STATE_ACTIVE;
	schedule_rotation(self);
	g_task_return_pointer(task, g_strdup(wanted), g_free);
	g_object_unref(task);
}

static void check_key_stored(GTask *task);

/* The dehydration key is in secret storage: makes the device and puts it
 * (takes @task). */
static void
put_device(
	GTask *task
){
	MatrixCryptoMachine *self;
	CreateDeviceData *cd;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	cd = g_task_get_task_data(task);
	if (self->dehydration_key == NULL || !g_bytes_equal(self->dehydration_key, cd->key))
	{
		/* another one meanwhile (unlocked, or sent by a device of ours) */
		check_key_stored(task);
		return;
	}
	error = NULL;
	if (self->self_signing_seed == NULL)
	{
		create_failed(task, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                                        "A dehydrated device must be cross-signed: the self-signing key "
		                                        "is needed"));
		return;
	}
	body = build_dehydrated_device(self, &cd->device_id, &error);
	if (body == NULL)
	{
		create_failed(task, error);
		return;
	}
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	matrix_crypto_machine_request_internal(self, "PUT", DEHYDRATED_PATH, NULL, node, on_dehydrated_put, task);
}

static void
on_dehydration_key_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GError *error;

	error = NULL;
	if (matrix_crypto_machine_store_secret_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		put_device(user_data);
	else
		create_failed(user_data, error);
}

/* Nobody but this device has the key, as far as we can tell. */
static GError *
key_not_stored_error(void)
{
	return g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
	                           "Create or unlock secret storage before creating a dehydrated device");
}

/* What the account data has under the dehydration key's name: a copy that
 * the account's recovery key opens? */
static void
on_stored_key_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	CreateDeviceData *cd;
	g_autoptr(JsonNode) root = NULL;
	JsonObject *encrypted;
	GError *error;

	task = user_data;
	cd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_passing_internal(MATRIX_CRYPTO_MACHINE(source), result, &error);
	if (root == NULL && !g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		create_failed(task, error);
		return;
	}
	g_clear_error(&error);
	encrypted = root != NULL ? matrix_json_get_object(json_node_get_object(root), "encrypted") : NULL;
	if (encrypted == NULL || matrix_json_get_object(encrypted, cd->ssss_key_id) == NULL)
		create_failed(task, key_not_stored_error());
	else
		put_device(task);
}

static void
on_default_key_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	CreateDeviceData *cd;
	g_autoptr(JsonNode) root = NULL;
	g_autofree gchar *path = NULL;
	const gchar *key_id;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	cd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_passing_internal(self, result, &error);
	if (root == NULL && !g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		create_failed(task, error);
		return;
	}
	g_clear_error(&error);
	key_id = root != NULL ? matrix_json_object_get_string(json_node_get_object(root), "key") : NULL;
	if (key_id == NULL)
	{
		create_failed(task, key_not_stored_error());
		return;
	}
	g_free(cd->ssss_key_id);
	cd->ssss_key_id = g_strdup(key_id);
	path = matrix_crypto_machine_account_data_path_internal(self, MATRIX_SECRET_DEHYDRATED_DEVICE);
	matrix_crypto_machine_request_internal(self, "GET", path, NULL, NULL, on_stored_key_read, task);
}

/*
 * check_key_stored:
 * @task: (transfer full): a create
 *
 * The device goes to the server only after its key is known to be in
 * secret storage.  In the other order (or with a key whose write failed)
 * the next login finds a device nobody can open, and the room keys sent
 * to it are lost.  Asked every time, rotation included: an earlier write
 * may have failed, and the storage may have been replaced since.  While
 * the storage is open the key is simply written; closed, the server must
 * have a copy under the account's default key.
 */
static void
check_key_stored(
	GTask *task
){
	MatrixCryptoMachine *self;
	CreateDeviceData *cd;
	g_autofree gchar *path = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	cd = g_task_get_task_data(task);
	error = NULL;
	if (self->dehydration_key == NULL)
	{
		if (self->ssss_key == NULL)
		{
			create_failed(task, key_not_stored_error());
			return;
		}
		if (!make_dehydration_key(self, &error))
		{
			create_failed(task, error);
			return;
		}
	}
	g_clear_pointer(&cd->key, g_bytes_unref);
	cd->key = g_bytes_ref(self->dehydration_key);
	if (self->ssss_key != NULL)
	{
		matrix_crypto_machine_store_secret_async_internal(self, MATRIX_SECRET_DEHYDRATED_DEVICE,
		                                                  g_task_get_cancellable(task),
		                                                  on_dehydration_key_stored, task);
		return;
	}
	path = matrix_crypto_machine_account_data_path_internal(self, "m.secret_storage.default_key");
	matrix_crypto_machine_request_internal(self, "GET", path, NULL, NULL, on_default_key_read, task);
}

/**
 * matrix_crypto_machine_create_dehydrated_device_async:
 * @self: a started #MatrixCryptoMachine
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Creates (or replaces) the user's MSC3814 dehydrated device so room keys sent while none of the user's devices is online are kept for the next login.  Needs the self-signing key (bootstrap cross-signing or import it first: senders refuse an uncross-signed dehydrated device) and secret storage open, unless the dehydration key is held and secret storage has a copy of it already (%MATRIX_ERROR_NOT_SUPPORTED otherwise).
 *
 * The dehydration key is in secret storage before the device is sent to the server.  When it cannot be written this fails, no device is sent, and the next call writes the key again.  The device is then replaced every rotation interval while this machine runs.
 */
void
matrix_crypto_machine_create_dehydrated_device_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));

	task = g_task_new(self, cancellable, callback, user_data);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}
	if (self->self_signing_seed == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "A dehydrated device must be cross-signed: the self-signing key is needed");
		g_object_unref(task);
		return;
	}
	if (self->dehydrating)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "A dehydrated device is already being created");
		g_object_unref(task);
		return;
	}
	g_task_set_task_data(task, g_new0(CreateDeviceData, 1), create_device_data_free);
	self->dehydrating = TRUE;
	check_key_stored(task);
}

/**
 * matrix_crypto_machine_create_dehydrated_device_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the new dehydrated device's id
 */
gchar *
matrix_crypto_machine_create_dehydrated_device_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Rehydrating ─────────────────────────────────────────────────────── */

typedef struct
{
	MatrixOlmAccount *account;
	gchar            *device_id;
	gchar            *ed25519;
	gchar            *next_batch;
	guint             batches;
	guint             events;
	GHashTable       *sessions;   /* sender curve25519 -> GPtrArray<MatrixOlmSession*> */
	GPtrArray        *payloads;   /* JsonObject* {sender, sender_key, payload} */
	guint             imported;
} RehydrateData;

static void
held_payload_free(
	gpointer data
){
	JsonObject *held;

	held = data;
	matrix_e2ee_json_wipe_object(held);
	json_object_unref(held);
}

static void
rehydrate_data_free(
	gpointer data
){
	RehydrateData *rd;

	rd = data;
	g_clear_object(&rd->account);
	g_free(rd->device_id);
	g_free(rd->ed25519);
	g_free(rd->next_batch);
	g_hash_table_unref(rd->sessions);
	g_ptr_array_unref(rd->payloads);
	g_free(rd);
}

/* Olm-decrypts one message for the dehydrated account. */
static GBytes *
rehydrated_decrypt(
	RehydrateData *rd,
	const gchar   *sender_key,
	gint64         type,
	const gchar   *body,
	GError       **error
){
	GPtrArray *list;
	MatrixOlmSession *session;
	GBytes *plaintext;
	guint i;

	list = g_hash_table_lookup(rd->sessions, sender_key);
	for (i = 0; list != NULL && i < list->len; i++)
	{
		gboolean matches;

		session = g_ptr_array_index(list, i);
		matches = FALSE;
		if (type == 0 && (!matrix_olm_session_matches_prekey(session, body, &matches, NULL) || !matches))
			continue;
		plaintext = matrix_olm_session_decrypt(session, (guint)type, body, NULL);
		if (plaintext != NULL)
			return plaintext;
		if (type == 0)
		{
			/* The pre-key message matched this session but failed. */
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Olm decryption failed");
			return NULL;
		}
	}
	if (type != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "No Olm session could decrypt the message");
		return NULL;
	}
	if (list != NULL && list->len >= MATRIX_E2EE_MAX_OLM_PER_SENDER)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Too many Olm sessions from one sender");
		return NULL;
	}
	session = matrix_olm_account_create_inbound_session(rd->account, sender_key, body, &plaintext, error);
	if (session == NULL)
		return NULL;
	if (list == NULL)
	{
		list = g_ptr_array_new_with_free_func(g_object_unref);
		g_hash_table_insert(rd->sessions, g_strdup(sender_key), list);
	}
	g_ptr_array_add(list, session);
	return plaintext;
}

/* Decrypts and checks one to-device event sent to the dehydrated device;
 * keeps it if it is an m.room_key bound to the sender, us and the
 * dehydrated device.  Everything else is dropped quietly: the events
 * come from the server and may be anything. */
static void
rehydrate_event(
	MatrixCryptoMachine *self,
	RehydrateData       *rd,
	JsonObject          *event
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *content;
	JsonObject *mine;
	JsonObject *payload;
	JsonObject *held;
	const gchar *sender;
	const gchar *sender_key;
	const gchar *body;
	const gchar *recipient_ed25519;
	gconstpointer data;
	gsize len;
	gint64 type;

	/* 1. Envelope. */
	sender = matrix_json_object_get_string(event, "sender");
	content = matrix_json_get_object(event, "content");
	if (g_strcmp0(matrix_json_object_get_string(event, "type"), "m.room.encrypted") != 0 ||
	    !matrix_id_is_valid_user_id(sender) ||
	    g_strcmp0(matrix_json_object_get_string(content, "algorithm"), MATRIX_OLM_ALGORITHM) != 0)
		return;
	sender_key = matrix_json_object_get_string(content, "sender_key");
	mine = matrix_json_get_object(matrix_json_get_object(content, "ciphertext"), rd->device_id);
	body = mine != NULL ? matrix_json_object_get_string(mine, "body") : NULL;
	if (sender_key == NULL || strlen(sender_key) != 43 || body == NULL ||
	    strlen(body) > MATRIX_E2EE_MAX_PLAINTEXT * 2 || !matrix_json_object_get_int(mine, "type", &type) ||
	    (type != 0 && type != 1))
		return;

	/* 2. Decrypt with the rehydrated account. */
	plaintext = rehydrated_decrypt(rd, sender_key, type, body, &error);
	if (plaintext == NULL)
	{
		g_debug("E2EE: a message to the dehydrated device did not decrypt: %s", error->message);
		return;
	}
	data = g_bytes_get_data(plaintext, &len);
	if (len > MATRIX_E2EE_MAX_PLAINTEXT)
		return;
	node = matrix_json_parse_object(data, len, NULL);
	if (node == NULL)
		return;
	payload = json_node_get_object(node);

	/* 3. Only a room key bound to this sender, us and the dehydrated
	 * device's own Ed25519 key. */
	recipient_ed25519 = matrix_json_object_get_string(matrix_json_get_object(payload, "recipient_keys"), "ed25519");
	if (g_strcmp0(matrix_json_object_get_string(payload, "type"), "m.room_key") != 0 ||
	    g_strcmp0(matrix_json_object_get_string(payload, "sender"), sender) != 0 ||
	    g_strcmp0(matrix_json_object_get_string(payload, "recipient"), self->user_id) != 0 ||
	    recipient_ed25519 == NULL || g_strcmp0(recipient_ed25519, rd->ed25519) != 0 ||
	    matrix_json_object_get_string(matrix_json_get_object(payload, "keys"), "ed25519") == NULL ||
	    matrix_json_get_object(payload, "content") == NULL)
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "Dropped a message to the dehydrated device whose type, "
		                                                "sender, recipient or keys do not match");
		matrix_json_wipe(node);
		return;
	}
	held = json_object_new();
	json_object_set_string_member(held, "sender", sender);
	json_object_set_string_member(held, "sender_key", sender_key);
	json_object_set_object_member(held, "payload", json_object_ref(payload));
	g_ptr_array_add(rd->payloads, held);
}

static void fetch_events(GTask *task);

static void
on_old_device_gone(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	RehydrateData *rd;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	rd = g_task_get_task_data(task);
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
		g_debug("E2EE: could not delete the dehydrated device: %s", error->message);
	self->dehydrated_state = MATRIX_DEHYDRATED_DEVICE_STATE_REHYDRATED;
	g_clear_pointer(&self->dehydrated_device_id, g_free);
	g_task_return_int(task, rd->imported);
	g_object_unref(task);
}

static void
on_replaced(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	RehydrateData *rd;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *device_id = NULL;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	rd = g_task_get_task_data(task);
	device_id = matrix_crypto_machine_create_dehydrated_device_finish(self, result, &error);
	if (device_id == NULL)
	{
		/* The keys are imported; keep that, but do not leave the old
		 * device (whose messages we consumed) in place. */
		g_debug("E2EE: could not replace the dehydrated device: %s", error->message);
		matrix_crypto_machine_request_internal(self, "DELETE", DEHYDRATED_PATH, NULL, NULL, on_old_device_gone,
		                                       task);
		return;
	}
	g_task_return_int(task, rd->imported);
	g_object_unref(task);
}

/*
 * Whether nobody told us @sender's devices: the query failed, their server
 * did not answer it, or they did not fit in it.  That is not "the sender
 * has no such device", and what they sent must not be lost over it.
 */
static gboolean
sender_unanswered(
	MatrixCryptoMachine *self,
	const gchar         *sender
){
	MatrixUserDevices *user;

	user = matrix_crypto_machine_lookup_user_internal(self, sender);
	return user == NULL || user->outdated;
}

/* Imports the collected room keys once the senders' devices are known,
 * then replaces (or deletes) the dehydrated device.  The server's copy of
 * the messages goes with the device, so a key whose sender could not be
 * asked about is held here, on disk, as one that came over sync would be;
 * when there are too many for that the device stays. */
static void
on_senders_known(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	RehydrateData *rd;
	g_autoptr(GError) error = NULL;
	g_autoptr(GPtrArray) unanswered = NULL;
	guint i;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	rd = g_task_get_task_data(task);
	if (!matrix_crypto_machine_ensure_devices_finish_internal(self, result, &error))
		g_debug("E2EE: key query for rehydration failed: %s", error->message);
	unanswered = g_ptr_array_new();

	for (i = 0; i < rd->payloads->len; i++)
	{
		JsonObject *held;
		JsonObject *payload;
		JsonObject *content;
		MatrixDevice *device;
		const gchar *sender;
		const gchar *sender_key;
		const gchar *claimed_ed25519;
		gboolean had;

		held = g_ptr_array_index(rd->payloads, i);
		sender = matrix_json_object_get_string(held, "sender");
		sender_key = matrix_json_object_get_string(held, "sender_key");
		payload = matrix_json_get_object(held, "payload");
		content = matrix_json_get_object(payload, "content");
		claimed_ed25519 = matrix_json_object_get_string(matrix_json_get_object(payload, "keys"), "ed25519");

		/* Same binding as a live Olm message: the sender's device must
		 * be listed with this Curve25519 and Ed25519 key. */
		device = matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key);
		if (device == NULL && sender_unanswered(self, sender))
		{
			g_ptr_array_add(unanswered, held);
			continue;
		}
		if (device == NULL || device->dehydrated || device->ed25519 == NULL ||
		    g_strcmp0(device->ed25519, claimed_ed25519) != 0)
		{
			matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
			                                                "Dropped a room key sent to the dehydrated device by "
			                                                "a device its sender does not list");
			continue;
		}
		had = matrix_crypto_machine_lookup_inbound_internal(self, matrix_json_object_get_string(content, "room_id"),
		                                                    matrix_json_object_get_string(content,
		                                                                                  "session_id")) != NULL;
		matrix_crypto_machine_handle_room_key_internal(self, sender, device, sender_key, "m.room_key", content);
		if (!had && matrix_crypto_machine_lookup_inbound_internal(self,
		                                                          matrix_json_object_get_string(content, "room_id"),
		                                                          matrix_json_object_get_string(content,
		                                                                                        "session_id")) !=
		    NULL)
			rd->imported++;
	}
	if (unanswered->len + g_queue_get_length(&self->pending_to_device) > MATRIX_E2EE_MAX_PENDING_TO_DEVICE / 2)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_HTTP,
		                        "The devices that sent %u room keys could not be asked for: the dehydrated device "
		                        "was kept, rehydrate it again later%s%s", unanswered->len, error != NULL ? ": " : "",
		                        error != NULL ? error->message : "");
		g_object_unref(task);
		return;
	}
	for (i = 0; i < unanswered->len; i++)
	{
		JsonObject *held;

		held = g_ptr_array_index(unanswered, i);
		matrix_crypto_machine_hold_payload_internal(self, matrix_json_object_get_string(held, "sender"),
		                                            matrix_json_object_get_string(held, "sender_key"),
		                                            matrix_json_get_object(held, "payload"));
	}
	g_ptr_array_set_size(rd->payloads, 0);
	g_clear_object(&rd->account);
	g_hash_table_remove_all(rd->sessions);

	/* Replace the consumed device (or delete it if we cannot cross-sign a
	 * new one). */
	if (self->self_signing_seed != NULL)
		matrix_crypto_machine_create_dehydrated_device_async(self, NULL, on_replaced, task);
	else
		matrix_crypto_machine_request_internal(self, "DELETE", DEHYDRATED_PATH, NULL, NULL, on_old_device_gone,
		                                       task);
}

/* All events read: make sure every sender's device list is current. */
static void
events_done(
	GTask *task
){
	MatrixCryptoMachine *self;
	RehydrateData *rd;
	g_autoptr(GPtrArray) users = NULL;
	guint i;

	self = g_task_get_source_object(task);
	rd = g_task_get_task_data(task);
	users = g_ptr_array_new();
	for (i = 0; i < rd->payloads->len; i++)
	{
		const gchar *sender;

		sender = matrix_json_object_get_string(g_ptr_array_index(rd->payloads, i), "sender");
		if (!g_ptr_array_find_with_equal_func(users, sender, g_str_equal, NULL))
			g_ptr_array_add(users, (gpointer)sender);
	}
	g_ptr_array_add(users, NULL);
	matrix_crypto_machine_ensure_devices_async_internal(self, (const gchar * const *)users->pdata, NULL,
	                                                    on_senders_known, task);
}

static void
on_events(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	RehydrateData *rd;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	JsonArray *events;
	const gchar *next;
	guint i;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	rd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	events = matrix_json_get_array(json_node_get_object(root), "events");
	for (i = 0; events != NULL && i < json_array_get_length(events); i++)
	{
		JsonNode *element;

		if (++rd->events > DEHYDRATED_MAX_EVENTS)
			break;
		element = json_array_get_element(events, i);
		if (JSON_NODE_HOLDS_OBJECT(element))
			rehydrate_event(self, rd, json_node_get_object(element));
	}

	/* next_batch present means more remain (an empty page does not mean
	 * done); a server that repeats a token or never ends is cut off. */
	next = matrix_json_object_get_string(json_node_get_object(root), "next_batch");
	if (next != NULL && (strlen(next) > 255 || g_strcmp0(next, rd->next_batch) == 0 ||
	                     rd->batches >= DEHYDRATED_MAX_BATCHES || rd->events > DEHYDRATED_MAX_EVENTS))
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_PROTOCOL,
		                                                "Stopped reading the dehydrated device's messages: the "
		                                                "server's paging did not end");
		next = NULL;
	}
	if (next != NULL)
	{
		g_free(rd->next_batch);
		rd->next_batch = g_strdup(next);
		fetch_events(task);
		return;
	}
	events_done(task);
}

static void
fetch_events(
	GTask *task
){
	MatrixCryptoMachine *self;
	RehydrateData *rd;
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;

	self = g_task_get_source_object(task);
	rd = g_task_get_task_data(task);
	rd->batches++;
	escaped = matrix_http_escape_path_segment(rd->device_id);
	path = g_strconcat(DEHYDRATED_PATH "/", escaped, "/events", NULL);
	if (rd->next_batch != NULL)
	{
		query = g_hash_table_new(g_str_hash, g_str_equal);
		g_hash_table_insert(query, "from", rd->next_batch);
	}
	matrix_crypto_machine_request_internal(self, "GET", path, query, NULL, on_events, task);
}

static void
on_dehydrated_device(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	RehydrateData *rd;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	JsonObject *data;
	const gchar *device_id;
	const gchar *pickle;
	const gchar *nonce;
	g_autofree gchar *curve = NULL;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	rd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
		{
			g_clear_error(&error);
			self->dehydrated_state = MATRIX_DEHYDRATED_DEVICE_STATE_NONE;
			g_task_return_int(task, 0);
		}
		else
			g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* 1. Shape (untrusted). */
	device_id = matrix_json_object_get_string(json_node_get_object(root), "device_id");
	data = matrix_json_get_object(json_node_get_object(root), "device_data");
	pickle = matrix_json_object_get_string(data, "device_pickle");
	nonce = matrix_json_object_get_string(data, "nonce");
	if (device_id == NULL || strlen(device_id) > 255 || pickle == NULL || nonce == NULL ||
	    g_strcmp0(matrix_json_object_get_string(data, "algorithm"), DEHYDRATED_ALGORITHM) != 0)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "The dehydrated device is malformed or uses an unsupported algorithm");
		g_object_unref(task);
		return;
	}

	/* 2. Decrypt; a wrong key or tampered pickle fails here. */
	rd->account = matrix_crypto_provider_account_from_dehydrated_device(self->provider, pickle, nonce,
	                                                                    self->dehydration_key, &error);
	if (rd->account == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* 3. Its id must be its Curve25519 key, or the server could point
	 * us at another device's messages under this account. */
	curve = matrix_olm_account_get_curve25519_key(rd->account);
	if (curve == NULL || strcmp(curve, device_id) != 0)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "The dehydrated device's id does not match its key");
		g_object_unref(task);
		return;
	}
	rd->device_id = g_strdup(device_id);
	rd->ed25519 = matrix_olm_account_get_ed25519_key(rd->account);
	fetch_events(task);
}

/**
 * matrix_crypto_machine_rehydrate_async:
 * @self: a started #MatrixCryptoMachine
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Rehydrates the user's MSC3814 dehydrated device (typically right after a new login, once secret storage is unlocked so the dehydration key is held): downloads it, decrypts the to-device messages sent to it, imports the room keys among them with the same checks and trust as keys delivered over Olm to this device, and replaces the dehydrated device with a fresh one (or deletes it when the self-signing key is not held).  Finishes with 0 imported keys when the server has no dehydrated device.
 *
 * A room key whose sender's device list could not be fetched is not counted: it is kept and imported when the list arrives.  With more of those than are kept (%MATRIX_ERROR_HTTP) the dehydrated device stays on the server, so that rehydrating again later finds them; creating a new one before that would lose them.
 */
void
matrix_crypto_machine_rehydrate_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	RehydrateData *rd;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));

	task = g_task_new(self, cancellable, callback, user_data);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}
	if (self->dehydration_key == NULL)
	{
		self->dehydrated_state = MATRIX_DEHYDRATED_DEVICE_STATE_NO_KEY;
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                        "The dehydration key is not held: unlock secret storage first");
		g_object_unref(task);
		return;
	}
	rd = g_new0(RehydrateData, 1);
	rd->sessions = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_ptr_array_unref);
	rd->payloads = g_ptr_array_new_with_free_func(held_payload_free);
	g_task_set_task_data(task, rd, rehydrate_data_free);
	matrix_crypto_machine_request_internal(self, "GET", DEHYDRATED_PATH, NULL, NULL, on_dehydrated_device, task);
}

/**
 * matrix_crypto_machine_rehydrate_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: the number of new room keys imported (0 on error; check @error)
 */
guint
matrix_crypto_machine_rehydrate_finish(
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

/* ── Deleting ────────────────────────────────────────────────────────── */

/* The last step: the local copy of the dehydration key is gone. */
static void
on_local_secret_cleared(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	GError *error;

	task = user_data;
	error = NULL;
	if (!matrix_secret_store_clear_finish(MATRIX_SECRET_STORE(source), result, &error))
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
	g_object_unref(task);
}

/* The SSSS copy is overwritten; now forget the key locally. */
static void
on_ssss_secret_cleared(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	MatrixSecretStore *secrets;
	g_autoptr(JsonNode) root = NULL;
	GTask *task;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	secrets = self->client != NULL ? matrix_client_get_secret_store(self->client) : NULL;
	if (secrets == NULL)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	matrix_secret_store_clear_async(secrets, self->user_id, MATRIX_E2EE_SECRET_DEHYDRATED,
	                                g_task_get_cancellable(task), on_local_secret_cleared, task);
}

static void
on_dehydrated_deleted(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(JsonNode) empty = NULL;
	g_autofree gchar *path = NULL;
	GTask *task;
	GError *error;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	error = NULL;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);

	/* 1. No dehydrated device on the server is what we wanted anyway. */
	if (root == NULL && !g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	g_clear_error(&error);
	self->dehydrated_state = MATRIX_DEHYDRATED_DEVICE_STATE_NONE;
	g_clear_pointer(&self->dehydrated_device_id, g_free);

	if (!GPOINTER_TO_INT(g_task_get_task_data(task)))
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}

	/* 2. Clear the secret: drop the key in memory, then overwrite the
	 * SSSS account data with an empty object (account data cannot be
	 * deleted; a content without "encrypted" holds no secret), then the
	 * local secret store copy. */
	g_clear_pointer(&self->dehydration_key, g_bytes_unref);
	path = matrix_crypto_machine_account_data_path_internal(self, MATRIX_SECRET_DEHYDRATED_DEVICE);
	empty = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(empty, json_object_new());
	matrix_crypto_machine_request_internal(self, "PUT", path, NULL, empty, on_ssss_secret_cleared, task);
}

/**
 * matrix_crypto_machine_delete_dehydrated_device_async:
 * @self: a started #MatrixCryptoMachine
 * @clear_secret: also forget the dehydration key: in memory, in secret
 *   storage (its `org.matrix.msc3814` account data is overwritten with
 *   an empty object) and in the local secret store
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Deletes the user's MSC3814 dehydrated device (`DELETE
 * /_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device`) and
 * stops rotating it, e.g. when the user turns offline message delivery
 * off.  A server without a dehydrated device counts as success.  The
 * state becomes %MATRIX_DEHYDRATED_DEVICE_STATE_NONE.  Without
 * @clear_secret the key is kept, so a later
 * matrix_crypto_machine_create_dehydrated_device_async() reuses it.
 * Fails with %MATRIX_ERROR_INVALID_ARGUMENT while the machine is not
 * started or a dehydrated device is being created.
 */
void
matrix_crypto_machine_delete_dehydrated_device_async(
	MatrixCryptoMachine *self,
	gboolean             clear_secret,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_delete_dehydrated_device_async);
	g_task_set_task_data(task, GINT_TO_POINTER(clear_secret ? 1 : 0), NULL);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}
	if (self->dehydrating)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "A dehydrated device is being created");
		g_object_unref(task);
		return;
	}

	/* No rotation may bring it back. */
	matrix_crypto_machine_stop_dehydration_internal(self);
	matrix_crypto_machine_request_internal(self, "DELETE", DEHYDRATED_PATH, NULL, NULL, on_dehydrated_deleted, task);
}

/**
 * matrix_crypto_machine_delete_dehydrated_device_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the dehydrated device is gone (and, if asked, the
 *   secret cleared)
 */
gboolean
matrix_crypto_machine_delete_dehydrated_device_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_crypto_machine_get_dehydrated_device_state:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: what this machine knows about the user's dehydrated device
 */
MatrixDehydratedDeviceState
matrix_crypto_machine_get_dehydrated_device_state(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), MATRIX_DEHYDRATED_DEVICE_STATE_UNKNOWN);
	return (MatrixDehydratedDeviceState)self->dehydrated_state;
}

/**
 * matrix_crypto_machine_get_dehydrated_device_id:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: (transfer none) (nullable): the id of the dehydrated device this machine created, or %NULL
 */
const gchar *
matrix_crypto_machine_get_dehydrated_device_id(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	return self->dehydrated_device_id;
}
