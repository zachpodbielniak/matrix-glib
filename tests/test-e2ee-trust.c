/* test-e2ee-trust.c - cross-signing, identity resets, secret storage, secret sharing, key backup
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-e2ee.c"

static const gchar *const ROOM_MEMBERS[] = { E2EE_USER_A, E2EE_USER_B, NULL };

/* Re-fetches @user on @device. */
static void
requery(
	E2eeDevice  *device,
	const gchar *user
){
	g_autoptr(GAsyncResult) result = NULL;
	const gchar *users[2];

	users[0] = user;
	users[1] = NULL;
	matrix_crypto_machine_query_keys_async(device->machine, users, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_query_keys_finish(device->machine, result, NULL));
	e2ee_settle_one(device);
}

/* Ends when the creation does: what is still under way then stays so. */
static gchar *
create_ssss_only(
	E2eeDevice  *device,
	const gchar *passphrase
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	gchar *recovery;

	matrix_crypto_machine_create_secret_storage_async(device->machine, passphrase, NULL, mock_store_result, &result);
	mock_await(&result);
	recovery = matrix_crypto_machine_create_secret_storage_finish(device->machine, result, &error);
	g_assert_no_error(error);
	g_assert_nonnull(recovery);
	return recovery;
}

static gchar *
create_ssss(
	E2eeDevice  *device,
	const gchar *passphrase
){
	gchar *recovery;

	recovery = create_ssss_only(device, passphrase);
	e2ee_settle_one(device);
	return recovery;
}

static gboolean
unlock_ssss(
	E2eeDevice  *device,
	const gchar *recovery_key,
	const gchar *passphrase,
	GError     **error
){
	g_autoptr(GAsyncResult) result = NULL;
	gboolean ok;

	matrix_crypto_machine_unlock_secret_storage_async(device->machine, recovery_key, passphrase, NULL,
	                                                  mock_store_result, &result);
	mock_await(&result);
	ok = matrix_crypto_machine_unlock_secret_storage_finish(device->machine, result, error);
	e2ee_settle_one(device);
	return ok;
}

/* ── Cross-signing ───────────────────────────────────────────────────── */

static void
test_cross_signing_trust(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	E2eeDevice *bob;
	MatrixDevice *device;
	MatrixUserIdentity *identity;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	guint uploads;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");

	/* 1. Bootstrap with UIA (one 401 round, then the dummy stage). */
	uploads = mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/device_signing/upload");
	e2ee_bootstrap(alice);
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/device_signing/upload"), ==,
	                 uploads + 2);
	g_assert_true(matrix_crypto_machine_has_cross_signing_keys(alice->machine));
	requery(alice, E2EE_USER_A);
	identity = matrix_crypto_machine_get_user_identity(alice->machine, E2EE_USER_A);
	g_assert_nonnull(identity);
	g_assert_true(matrix_user_identity_is_verified(identity));
	g_assert_nonnull(matrix_user_identity_get_self_signing_key(identity));
	g_assert_nonnull(matrix_user_identity_get_user_signing_key(identity));
	device = matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A, "ALICE1");
	g_assert_true(matrix_device_is_cross_signing_trusted(device));

	/* 2. An own device the self-signing key never signed: untrusted;
	 *    once signed: trusted. */
	device = matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A, "ALICE2");
	g_assert_nonnull(device);
	g_assert_false(matrix_device_is_signed_by_owner(device));
	g_assert_false(matrix_device_is_verified(device));
	matrix_crypto_machine_sign_own_device_internal(alice->machine, "ALICE2");
	e2ee_settle_one(alice);
	requery(alice, E2EE_USER_A);
	device = matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A, "ALICE2");
	g_assert_true(matrix_device_is_signed_by_owner(device));
	g_assert_true(matrix_device_is_cross_signing_trusted(device));
	g_assert_true(matrix_device_is_verified(device));

	/* 3. Bob's identity: his device is signed by him, but alice has not
	 *    verified bob, so it is not trusted. */
	e2ee_bootstrap(bob);
	requery(alice, E2EE_USER_B);
	identity = matrix_crypto_machine_get_user_identity(alice->machine, E2EE_USER_B);
	g_assert_nonnull(identity);
	g_assert_null(matrix_user_identity_get_user_signing_key(identity));   /* only ours is visible */
	g_assert_false(matrix_user_identity_is_verified(identity));
	device = matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B, "BOB1");
	g_assert_true(matrix_device_is_signed_by_owner(device));
	g_assert_false(matrix_device_is_cross_signing_trusted(device));

	/* 4. Alice verifies bob: her user-signing key signs his master key. */
	matrix_crypto_machine_verify_user_async(alice->machine, E2EE_USER_B, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_verify_user_finish(alice->machine, result, &error));
	g_assert_no_error(error);
	e2ee_settle_one(alice);
	requery(alice, E2EE_USER_B);
	identity = matrix_crypto_machine_get_user_identity(alice->machine, E2EE_USER_B);
	g_assert_true(matrix_user_identity_is_verified(identity));
	device = matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B, "BOB1");
	g_assert_true(matrix_device_is_cross_signing_trusted(device));
	g_assert_true(matrix_device_is_verified(device));

	/* 5. ALICE2 inherits that trust once it trusts alice's identity
	 *    (here: by holding the cross-signing keys from SSSS). */
	{
		gchar *recovery;

		recovery = create_ssss(alice, NULL);
		g_assert_true(unlock_ssss(alice2, recovery, NULL, &error));
		g_assert_no_error(error);
		matrix_secure_free_string(recovery);
		requery(alice2, E2EE_USER_B);
		device = matrix_crypto_machine_get_device(alice2->machine, E2EE_USER_B, "BOB1");
		g_assert_true(matrix_device_is_cross_signing_trusted(device));
	}

	/* 6. Bob, who verified nobody, trusts none of alice's devices. */
	requery(bob, E2EE_USER_A);
	device = matrix_crypto_machine_get_device(bob->machine, E2EE_USER_A, "ALICE2");
	g_assert_true(matrix_device_is_signed_by_owner(device));
	g_assert_false(matrix_device_is_cross_signing_trusted(device));
	g_assert_false(matrix_device_is_verified(device));

	e2ee_device_free(alice);
	e2ee_device_free(alice2);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

static void
on_identity_changed(
	MatrixCryptoMachine *machine,
	const gchar         *user_id,
	gboolean             was_verified,
	gpointer             user_data
){
	*(gint *)user_data = was_verified ? 2 : 1;
}

static void
test_identity_reset(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	MatrixUserIdentity *identity;
	g_autoptr(GAsyncResult) result = NULL;
	g_autofree gchar *old_master = NULL;
	gint changed;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(server, E2EE_ROOM, ROOM_MEMBERS);
	e2ee_bootstrap(alice);
	e2ee_bootstrap(bob);
	requery(alice, E2EE_USER_B);
	matrix_crypto_machine_verify_user_async(alice->machine, E2EE_USER_B, NULL, mock_store_result, &result);
	mock_await(&result);
	e2ee_settle_one(alice);
	identity = matrix_crypto_machine_get_user_identity(alice->machine, E2EE_USER_B);
	g_assert_true(matrix_user_identity_is_verified(identity));
	old_master = g_strdup(matrix_user_identity_get_master_key(identity));

	/* Bob resets his identity; alice learns through device_lists. */
	changed = 0;
	g_signal_connect(alice->machine, "identity-changed", G_CALLBACK(on_identity_changed), &changed);
	e2ee_bootstrap(bob);
	e2ee_sync(alice);
	e2ee_settle(alice, bob, NULL);
	identity = matrix_crypto_machine_get_user_identity(alice->machine, E2EE_USER_B);
	g_assert_cmpstr(matrix_user_identity_get_master_key(identity), !=, old_master);
	g_assert_cmpint(changed, ==, 2);
	g_assert_true(matrix_user_identity_has_changed(identity));
	g_assert_true(matrix_user_identity_was_previously_verified(identity));
	g_assert_false(matrix_user_identity_is_verified(identity));
	g_assert_false(matrix_device_is_cross_signing_trusted(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B,
	                                                                                       "BOB1")));
	g_assert_cmpuint(alice->warnings, >, 0);

	/* Acknowledged: the flag clears, verification does not come back. */
	g_assert_true(matrix_crypto_machine_acknowledge_identity_change(alice->machine, E2EE_USER_B, NULL));
	g_assert_false(matrix_user_identity_has_changed(identity));
	g_assert_false(matrix_user_identity_is_verified(identity));

	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

/* ── Secret storage ──────────────────────────────────────────────────── */

/* account data, but the last secret cannot be written */
static void
refuse_secret(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	if (strcmp(request->method, "PUT") != 0 ||
	    !g_str_has_suffix(request->path, MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING))
	{
		h_account_data(mock, msg, request, user_data);
		return;
	}
	e2ee_reply_text(msg, 403, "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"not now\"}");
}

/* Creating secret storage fails halfway: the account keeps the storage
 * it had, whole, and only a creation that worked replaces it. */
static void
test_ssss_create_failed(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	E2eeDevice *alice3;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *old_id = NULL;
	JsonObject *data;
	JsonObject *encrypted;
	gchar *recovery;
	gchar *renewed;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice, NULL);
	data = json_object_get_object_member(server->account_data, E2EE_USER_A);
	old_id = g_strdup(json_object_get_string_member(json_object_get_object_member(data,
	                                                                               "m.secret_storage.default_key"), "key"));
	g_assert_cmpstr(alice->machine->ssss_key_id, ==, old_id);

	path = g_strconcat("/_matrix/client/v3/user/" E2EE_USER_A "/account_data/",
	                   MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING, NULL);
	mock_homeserver_add_handler(server->mock, "PUT", path, refuse_secret, server);
	matrix_crypto_machine_create_secret_storage_async(alice->machine, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_crypto_machine_create_secret_storage_finish(alice->machine, result, &error));
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	g_clear_error(&error);
	e2ee_settle_one(alice);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(data, "m.secret_storage.default_key"),
	                                              "key"), ==, old_id);
	g_assert_cmpstr(alice->machine->ssss_key_id, ==, old_id);
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	g_assert_true(unlock_ssss(alice2, recovery, NULL, &error));
	g_assert_no_error(error);
	g_assert_true(matrix_crypto_machine_has_cross_signing_keys(alice2->machine));

	/* it works again: the new key opens everything, the old one nothing */
	mock_homeserver_add_handler(server->mock, "PUT", path, h_account_data, server);
	renewed = create_ssss(alice, NULL);
	g_assert_cmpstr(alice->machine->ssss_key_id, !=, old_id);
	encrypted = json_object_get_object_member(json_object_get_object_member(data, MATRIX_SECRET_CROSS_SIGNING_MASTER),
	                                          "encrypted");
	g_assert_cmpuint(json_object_get_size(encrypted), ==, 1);
	g_assert_true(json_object_has_member(encrypted, alice->machine->ssss_key_id));
	alice3 = e2ee_device_new(server, E2EE_USER_A, "ALICE3");
	g_assert_true(unlock_ssss(alice3, renewed, NULL, &error));
	g_assert_no_error(error);
	g_assert_true(matrix_crypto_machine_has_cross_signing_keys(alice3->machine));

	matrix_secure_free_string(recovery);
	matrix_secure_free_string(renewed);
	e2ee_device_free(alice);
	e2ee_device_free(alice2);
	e2ee_device_free(alice3);
	mock_e2ee_free(server);
}

typedef struct
{
	MockE2ee   *server;
	E2eeDevice *device;
	GBytes     *fresh;    /* the seed that replaces the one being written */
} ReplaceSecret;

/* account data; the first write of the default key finds the user-
 * signing key replaced meanwhile */
static void
replace_secret(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	ReplaceSecret *replace = user_data;

	if (replace->fresh != NULL)
	{
		g_clear_pointer(&replace->device->machine->user_signing_seed, g_bytes_unref);
		replace->device->machine->user_signing_seed = g_steal_pointer(&replace->fresh);
	}
	h_account_data(mock, msg, request, replace->server);
}

/* A secret replaced while secret storage is being created: the storage
 * ends with the new one, not with the copy made at the start. */
static void
test_ssss_secret_replaced(void)
{
	ReplaceSecret replace;
	guint round;

	for (round = 0; round < 2; round++)
	{
		g_autoptr(GBytes) fresh = NULL;
		g_autoptr(GBytes) stored = NULL;
		g_autoptr(GError) error = NULL;
		g_autofree gchar *path = g_strconcat("/_matrix/client/v3/user/" E2EE_USER_A "/account_data/",
		                                     "m.secret_storage.default_key", NULL);
		g_autofree gchar *encoded = NULL;
		JsonObject *data;
		JsonObject *encrypted;
		gchar *recovery;
		guint8 raw[32];

		replace.server = mock_e2ee_new();
		replace.device = e2ee_device_new(replace.server, E2EE_USER_A, "ALICE1");
		e2ee_bootstrap(replace.device);
		/* the second round has copies under an earlier key to drop */
		if (round == 1)
			matrix_secure_free_string(create_ssss(replace.device, NULL));
		memset(raw, 0x5a, sizeof raw);
		fresh = g_bytes_new(raw, sizeof raw);
		replace.fresh = g_bytes_ref(fresh);
		mock_homeserver_add_handler(replace.server->mock, "PUT", path, replace_secret, &replace);
		recovery = create_ssss_only(replace.device, NULL);
		g_assert_null(replace.fresh);
		data = json_object_get_object_member(replace.server->account_data, E2EE_USER_A);
		encrypted = json_object_get_object_member(
			json_object_get_object_member(data, MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING), "encrypted");
		g_assert_cmpuint(json_object_get_size(encrypted), ==, 1);
		stored = matrix_secret_storage_decrypt(replace.device->machine->ssss_key,
		                                       MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING,
		                                       json_object_get_object_member(encrypted,
		                                                                     replace.device->machine->ssss_key_id),
		                                       &error);
		g_assert_no_error(error);
		encoded = matrix_unpadded_base64_encode(raw, sizeof raw);
		g_assert_cmpmem(g_bytes_get_data(stored, NULL), g_bytes_get_size(stored), encoded, strlen(encoded));
		matrix_secure_free_string(recovery);
		e2ee_device_free(replace.device);
		mock_e2ee_free(replace.server);
	}
}

static void
test_ssss_machine(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	E2eeDevice *alice3;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) random = NULL;
	gchar *recovery;
	gchar *wrong;
	gchar *typo;
	guint8 raw[32];
	JsonObject *data;
	guint warnings;
	guint uploads;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice, NULL);
	data = json_object_get_object_member(server->account_data, E2EE_USER_A);
	g_assert_true(json_object_has_member(data, "m.secret_storage.default_key"));
	g_assert_true(json_object_has_member(data, MATRIX_SECRET_CROSS_SIGNING_MASTER));
	g_assert_true(json_object_has_member(data, MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING));
	g_assert_true(json_object_has_member(data, MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING));

	/* A new device: a wrong key and a typo are refused, nothing imported. */
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	g_assert_true(matrix_secure_random(raw, sizeof(raw), NULL));
	random = g_bytes_new(raw, sizeof(raw));
	wrong = matrix_recovery_key_encode(random, NULL);
	g_assert_false(unlock_ssss(alice2, wrong, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	matrix_secure_free_string(wrong);
	typo = g_strdup(recovery);
	typo[2] = typo[2] == 'x' ? 'y' : 'x';
	g_assert_false(unlock_ssss(alice2, typo, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	matrix_secure_free_string(typo);
	g_assert_false(matrix_crypto_machine_has_cross_signing_keys(alice2->machine));

	/* The right key imports the cross-signing keys, and the unlock itself
	 * uploads this device's signature (not a later keys query's repair). */
	uploads = mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload");
	g_assert_true(unlock_ssss(alice2, recovery, NULL, &error));
	while (mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload") == uploads &&
	       g_main_context_iteration(NULL, FALSE))
		;
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload"), >, uploads);
	g_assert_no_error(error);
	g_assert_true(matrix_crypto_machine_has_cross_signing_keys(alice2->machine));
	g_assert_true(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(alice2->machine,
	                                                                                       E2EE_USER_A)));
	/* ... and signs this device with the self-signing key (#273: it did
	 * not, so to everyone else the session stayed unverified) */
	e2ee_settle_one(alice2);
	requery(alice, E2EE_USER_A);
	g_assert_true(matrix_device_is_signed_by_owner(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A,
	                                                                                "ALICE2")));
	g_assert_true(matrix_device_is_cross_signing_trusted(matrix_crypto_machine_get_device(alice->machine,
	                                                                                      E2EE_USER_A, "ALICE2")));
	matrix_secure_free_string(recovery);

	/* A tampered secret is refused (MAC first), the others still load. */
	{
		JsonObject *secret;
		JsonObject *encrypted;
		GList *ids;
		JsonObject *per_key;
		g_autofree gchar *ct = NULL;

		recovery = create_ssss(alice, NULL);
		secret = json_object_get_object_member(data, MATRIX_SECRET_CROSS_SIGNING_MASTER);
		encrypted = json_object_get_object_member(secret, "encrypted");
		ids = json_object_get_members(encrypted);
		per_key = json_object_get_object_member(encrypted, ids->data);
		g_list_free(ids);
		ct = g_strdup(json_object_get_string_member(per_key, "ciphertext"));
		ct[1] = ct[1] == 'A' ? 'B' : 'A';
		json_object_set_string_member(per_key, "ciphertext", ct);
		alice3 = e2ee_device_new(server, E2EE_USER_A, "ALICE3");
		warnings = alice3->warnings;
		g_assert_true(unlock_ssss(alice3, recovery, NULL, &error));
		g_assert_no_error(error);
		g_assert_cmpuint(alice3->warnings, >, warnings);
		g_assert_null(alice3->machine->master_seed);
		g_assert_nonnull(alice3->machine->self_signing_seed);
		matrix_secure_free_string(recovery);
		e2ee_device_free(alice3);
	}

	/* Passphrase keys. */
	recovery = create_ssss(alice, "correct horse battery staple");
	alice3 = e2ee_device_new(server, E2EE_USER_A, "ALICE4");
	g_assert_false(unlock_ssss(alice3, NULL, "wrong horse", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	g_assert_true(unlock_ssss(alice3, NULL, "correct horse battery staple", &error));
	g_assert_no_error(error);
	g_assert_true(matrix_crypto_machine_has_cross_signing_keys(alice3->machine));
	/* The new key's description records >= 500000 iterations. */
	{
		JsonObject *default_key;
		g_autofree gchar *type = NULL;
		JsonObject *description;

		default_key = json_object_get_object_member(data, "m.secret_storage.default_key");
		type = g_strconcat("m.secret_storage.key.", json_object_get_string_member(default_key, "key"), NULL);
		description = json_object_get_object_member(data, type);
		g_assert_cmpint(json_object_get_int_member(json_object_get_object_member(description, "passphrase"),
		                                           "iterations"), >=, 500000);
	}
	matrix_secure_free_string(recovery);

	e2ee_device_free(alice3);
	e2ee_device_free(alice);
	e2ee_device_free(alice2);
	mock_e2ee_free(server);
}

/*
 * VENTURE #811: the PBKDF2 behind a passphrase key -- 500000 iterations
 * for a new key, up to the server-supplied count for an existing one --
 * ran on the client's main context.  A hook stalls every derivation
 * (whatever thread runs it) and notes the ones on this thread, the one
 * iterating the context; a heartbeat there records the longest gap.
 * Creating and unlocking a passphrase key must derive on a worker and
 * keep the loop ticking.  An iteration count over the cap is refused
 * without deriving anything.
 */
#define SSSS_STALL_MS (600)
#define SSSS_GAP_MS   (300)

static GThread *ssss_loop_thread;
static gint     ssss_on_loop;
static gint     ssss_derivations;

static void
ssss_pbkdf2_hook(void)
{
	g_atomic_int_inc(&ssss_derivations);
	if (g_thread_self() == ssss_loop_thread)
		g_atomic_int_inc(&ssss_on_loop);
	g_usleep(SSSS_STALL_MS * 1000);
}

typedef struct
{
	gint64 last;
	gint64 max_gap;
} SsssBeat;

static gboolean
ssss_beat(
	gpointer user_data
){
	SsssBeat *beat;
	gint64 now;

	beat = user_data;
	now = g_get_monotonic_time();
	if (beat->last != 0 && now - beat->last > beat->max_gap)
		beat->max_gap = now - beat->last;
	beat->last = now;
	return G_SOURCE_CONTINUE;
}

static void
test_ssss_passphrase_off_loop(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	g_autoptr(GError) error = NULL;
	SsssBeat beat = { 0, 0 };
	GSource *source;
	JsonObject *data;
	JsonObject *default_key;
	JsonObject *description;
	g_autofree gchar *type = NULL;
	gchar *recovery;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");

	ssss_loop_thread = g_thread_self();
	g_atomic_int_set(&ssss_on_loop, 0);
	g_atomic_int_set(&ssss_derivations, 0);
	matrix_sym_set_pbkdf2_hook_for_testing(ssss_pbkdf2_hook);
	source = g_timeout_source_new(2);
	g_source_set_callback(source, ssss_beat, &beat, NULL);
	g_source_attach(source, g_main_context_default());

	recovery = create_ssss(alice, "correct horse battery staple");
	g_assert_true(unlock_ssss(alice2, NULL, "correct horse battery staple", &error));
	g_assert_no_error(error);
	g_assert_true(matrix_crypto_machine_has_cross_signing_keys(alice2->machine));

	g_source_destroy(source);
	g_source_unref(source);
	g_assert_cmpint(g_atomic_int_get(&ssss_derivations), ==, 2);
	g_assert_cmpint(g_atomic_int_get(&ssss_on_loop), ==, 0);
	g_assert_cmpint(beat.max_gap, <, SSSS_GAP_MS * 1000);

	/* A count over the cap, from the server: refused, nothing derived. */
	data = json_object_get_object_member(server->account_data, E2EE_USER_A);
	default_key = json_object_get_object_member(data, "m.secret_storage.default_key");
	type = g_strconcat("m.secret_storage.key.", json_object_get_string_member(default_key, "key"), NULL);
	description = json_object_get_object_member(data, type);
	json_object_set_int_member(json_object_get_object_member(description, "passphrase"), "iterations",
	                           MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS + 1);
	g_assert_cmpint(MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS, <=, 2000000);
	g_atomic_int_set(&ssss_derivations, 0);
	g_assert_false(unlock_ssss(alice2, NULL, "correct horse battery staple", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_assert_cmpint(g_atomic_int_get(&ssss_derivations), ==, 0);

	matrix_sym_set_pbkdf2_hook_for_testing(NULL);
	matrix_secure_free_string(recovery);
	e2ee_device_free(alice2);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

static void
test_secret_sharing(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	g_autoptr(GError) error = NULL;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	e2ee_bootstrap(alice);

	/* Without a verified device to ask, nothing is requested. */
	g_assert_false(matrix_crypto_machine_request_secrets(alice2->machine, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);

	/* ALICE1 does not trust ALICE2 yet: it refuses to answer. */
	e2ee_trust(alice2, alice);
	g_assert_true(matrix_crypto_machine_request_secrets(alice2->machine, &error));
	g_assert_no_error(error);
	e2ee_settle(alice, alice2, NULL);
	requery(alice, E2EE_USER_A);
	e2ee_sync(alice);
	e2ee_settle(alice, alice2, NULL);
	e2ee_sync(alice2);
	e2ee_settle(alice, alice2, NULL);
	g_assert_false(matrix_crypto_machine_has_cross_signing_keys(alice2->machine));

	/* Once trusted both ways, the secrets arrive over Olm. */
	e2ee_trust(alice, alice2);
	g_assert_true(matrix_crypto_machine_request_secrets(alice2->machine, &error));
	e2ee_settle(alice, alice2, NULL);
	e2ee_sync(alice);
	e2ee_settle(alice, alice2, NULL);
	e2ee_sync(alice2);
	e2ee_settle(alice, alice2, NULL);
	g_assert_true(matrix_crypto_machine_has_cross_signing_keys(alice2->machine));

	/* An unsolicited m.secret.send is refused. */
	{
		g_autoptr(GPtrArray) devices = NULL;
		g_autoptr(JsonObject) content = NULL;
		g_autoptr(GBytes) before = NULL;
		g_autoptr(GAsyncResult) sent = NULL;
		guint warnings;

		devices = g_ptr_array_new();
		g_ptr_array_add(devices, matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A, "ALICE2"));
		content = json_object_new();
		json_object_set_string_member(content, "request_id", "not-requested");
		json_object_set_string_member(content, "secret", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
		matrix_crypto_machine_send_olm_async_internal(alice->machine, devices, "m.secret.send", content,
		                                              mock_store_result, &sent);
		mock_await(&sent);
		g_assert_true(matrix_crypto_machine_send_olm_finish_internal(alice->machine, sent, NULL));
		e2ee_settle(alice, alice2, NULL);
		warnings = alice2->warnings;
		before = g_bytes_ref(alice2->machine->master_seed);
		e2ee_sync(alice2);
		e2ee_settle(alice, alice2, NULL);
		g_assert_cmpuint(alice2->warnings, >, warnings);
		g_assert_true(g_bytes_equal(before, alice2->machine->master_seed));
	}
	e2ee_device_free(alice);
	e2ee_device_free(alice2);
	mock_e2ee_free(server);
}

/* ── Key backup ──────────────────────────────────────────────────────── */

static void
send_and_wait(
	E2eeDevice  *device,
	const gchar *text
){
	g_autoptr(MatrixEvent) echo = NULL;
	gint64 deadline;

	echo = matrix_room_send_text(matrix_client_get_room(device->client, E2EE_ROOM), text, NULL, NULL);
	g_assert_nonnull(echo);
	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_event_get_send_state(echo) != MATRIX_SEND_STATE_SENT)
	{
		g_assert_cmpint(matrix_event_get_send_state(echo), !=, MATRIX_SEND_STATE_FAILED);
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	e2ee_settle_one(device);
}

/* what the server answers to a key backup upload */
static void
refuse_backup(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	(void)mock;
	(void)request;
	e2ee_reply_text(msg, GPOINTER_TO_UINT(user_data), "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"not now\"}");
}

/* Counts how often the backup's state became UNKNOWN. */
static void
on_backup_state(
	MatrixCryptoMachine *machine,
	GParamSpec          *pspec,
	gpointer             user_data
){
	(void)pspec;
	if (matrix_crypto_machine_get_key_backup_state(machine) == MATRIX_KEY_BACKUP_STATE_UNKNOWN)
		(*(guint *)user_data)++;
}

/* The sessions of the room the server's backup holds. */
static guint
backed_up_sessions(
	MockE2ee *server
){
	JsonObject *rooms;

	rooms = json_object_get_object_member(server->backup_keys, "rooms");
	return json_object_get_size(json_object_get_object_member(json_object_get_object_member(rooms, E2EE_ROOM),
	                                                          "sessions"));
}

/* An upload that failed leaves the backup on: the keys go again after a
 * later sync.  Only a backup that changed turns it off, until it was
 * looked at again. */
static void
test_key_backup_upload_failed(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *version = NULL;
	guint unknown = 0;
	guint puts;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	mock_e2ee_create_room(server, E2EE_ROOM, ROOM_MEMBERS);
	e2ee_sync(alice);
	e2ee_settle_one(alice);
	e2ee_bootstrap(alice);
	matrix_crypto_machine_create_key_backup_async(alice->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	version = matrix_crypto_machine_create_key_backup_finish(alice->machine, result, &error);
	g_assert_no_error(error);

	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/room_keys/keys", refuse_backup,
	                            GUINT_TO_POINTER(403));
	send_and_wait(alice, "one");
	e2ee_settle_one(alice);
	puts = mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys");
	g_assert_cmpuint(puts, >=, 1);
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(alice->machine), ==, MATRIX_KEY_BACKUP_STATE_ENABLED);

	/* not at once, but once the wait is over */
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/room_keys/keys", h_backup_keys, server);
	e2ee_sync(alice);
	e2ee_settle_one(alice);
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys"), ==, puts);
	g_assert_cmpint(alice->machine->backup_retry_us, >, g_get_monotonic_time());
	alice->machine->backup_retry_us = 1;
	e2ee_sync(alice);
	e2ee_settle_one(alice);
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys"), ==, puts + 1);
	g_assert_true(json_object_has_member(json_object_get_object_member(server->backup_keys, "rooms"), E2EE_ROOM));
	g_assert_cmpint(alice->machine->backup_retry_us, ==, 0);

	/* Another version on the server: not the backup we checked, so nothing
	 * more goes to it until it is.  It is ours after all, and backing up
	 * goes on with it by itself: every key, the new one too. */
	json_object_set_string_member(server->backup, "version", "2");
	g_clear_pointer(&server->backup_keys, json_object_unref);
	server->backup_keys = json_object_new();
	g_signal_connect(alice->machine, "notify::key-backup-state", G_CALLBACK(on_backup_state), &unknown);
	g_hash_table_remove(alice->machine->outbound, E2EE_ROOM);
	send_and_wait(alice, "two");
	e2ee_settle_one(alice);
	g_assert_cmpuint(unknown, ==, 1);
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(alice->machine), ==, MATRIX_KEY_BACKUP_STATE_ENABLED);
	g_assert_cmpstr(alice->machine->backup_version, ==, "2");
	alice->machine->backup_retry_us = alice->machine->backup_retry_us != 0 ? 1 : 0;
	e2ee_sync(alice);
	e2ee_settle_one(alice);
	g_assert_cmpuint(backed_up_sessions(server), ==, 2);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* Holds the upload it is given; the test answers it with release_held(). */
static void
hold_backup(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	SoupServerMessage **held = user_data;

	(void)mock;
	(void)request;
	soup_server_message_pause(msg);
	*held = g_object_ref(msg);
}

static void
wait_held(
	SoupServerMessage **held
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (*held == NULL)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

static void
release_held(
	SoupServerMessage **held
){
	e2ee_reply_text(*held, 200, "{\"count\":1,\"etag\":\"1\"}");
	soup_server_message_unpause(*held);
	g_clear_object(held);
}

/* Queues @text and waits until it is sent, whatever else is in flight. */
static void
send_only(
	E2eeDevice  *device,
	const gchar *text
){
	g_autoptr(MatrixEvent) echo = NULL;
	gint64 deadline;

	echo = matrix_room_send_text(matrix_client_get_room(device->client, E2EE_ROOM), text, NULL, NULL);
	g_assert_nonnull(echo);
	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_event_get_send_state(echo) != MATRIX_SEND_STATE_SENT)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* Alice with a room and a backup of hers whose uploads are held. */
static E2eeDevice *
backup_held_setup(
	MockE2ee           *server,
	SoupServerMessage **held
){
	E2eeDevice *alice;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *version = NULL;

	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	mock_e2ee_create_room(server, E2EE_ROOM, ROOM_MEMBERS);
	e2ee_sync(alice);
	e2ee_settle_one(alice);
	e2ee_bootstrap(alice);
	matrix_crypto_machine_create_key_backup_async(alice->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	version = matrix_crypto_machine_create_key_backup_finish(alice->machine, result, &error);
	g_assert_no_error(error);
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/room_keys/keys", hold_backup, held);
	return alice;
}

/*
 * The server swaps in a backup with a key of its own while an upload is on
 * its way, and the client finds out: the upload goes on in batches, and
 * no further one may be encrypted to that key.
 */
static void
test_key_backup_swapped_while_uploading(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	SoupServerMessage *held = NULL;
	g_autoptr(MatrixPkDecryption) attacker = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *pub = NULL;
	JsonObject *auth_data;
	guint puts;

	server = mock_e2ee_new();
	alice = backup_held_setup(server, &held);
	send_only(alice, "one");
	wait_held(&held);
	puts = mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys");

	attacker = matrix_crypto_provider_create_pk_decryption(matrix_crypto_provider_get_default(), NULL, NULL);
	pub = matrix_pk_decryption_get_public_key(attacker);
	json_object_set_string_member(server->backup, "version", "666");
	auth_data = json_object_new();
	json_object_set_string_member(auth_data, "public_key", pub);
	json_object_set_object_member(server->backup, "auth_data", auth_data);
	matrix_crypto_machine_check_key_backup_async(alice->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_cmpint(matrix_crypto_machine_check_key_backup_finish(alice->machine, result, &error), ==,
	                MATRIX_KEY_BACKUP_STATE_UNTRUSTED);
	g_assert_no_error(error);

	/* another key waits for the next batch */
	g_hash_table_remove(alice->machine->outbound, E2EE_ROOM);
	send_only(alice, "two");
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/room_keys/keys", h_backup_keys, server);
	release_held(&held);
	e2ee_settle_one(alice);
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys"), ==, puts);
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(alice->machine), ==, MATRIX_KEY_BACKUP_STATE_UNTRUSTED);
	g_assert_false(alice->machine->backup_uploading);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* A session that was replaced by another copy while the first was being
 * uploaded is not backed up: the new copy goes next. */
static void
test_key_backup_session_replaced(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	SoupServerMessage *held = NULL;
	MatrixInboundEntry *entry;
	GHashTableIter iter;
	gpointer value;
	gchar *exported;
	guint puts;

	server = mock_e2ee_new();
	alice = backup_held_setup(server, &held);
	send_only(alice, "one");
	wait_held(&held);
	puts = mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys");
	g_hash_table_iter_init(&iter, alice->machine->inbound);
	g_assert_true(g_hash_table_iter_next(&iter, NULL, &value));
	entry = value;
	exported = matrix_megolm_inbound_session_export_at(entry->session, 0, NULL);
	g_assert_nonnull(exported);
	g_object_unref(entry->session);
	entry->session = matrix_crypto_provider_import_megolm_inbound_session(matrix_crypto_provider_get_default(),
	                                                                      exported, NULL);
	matrix_secure_free_string(exported);
	g_assert_nonnull(entry->session);

	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/room_keys/keys", h_backup_keys, server);
	release_held(&held);
	e2ee_settle_one(alice);
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys"), ==, puts + 1);
	g_assert_true(entry->backed_up);
	g_assert_cmpuint(backed_up_sessions(server), ==, 1);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* ── The backup's key in secret storage ──────────────────────────────── */

typedef struct
{
	MockE2ee *server;
	guint     failures;   /* PUTs still to refuse */
	guint     puts;
} BackupKeyPuts;

static void
flaky_account_data(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	BackupKeyPuts *puts = user_data;

	if (g_str_has_suffix(request->path, "/" MATRIX_SECRET_MEGOLM_BACKUP))
	{
		puts->puts++;
		if (puts->failures > 0)
		{
			puts->failures--;
			e2ee_reply_text(msg, 502, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"bad gateway\"}");
			return;
		}
	}
	h_account_data(mock, msg, request, puts->server);
}

static gchar *
create_backup_stored(
	E2eeDevice *device,
	gboolean   *stored
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	gchar *version;

	matrix_crypto_machine_create_key_backup_stored_async(device->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	version = matrix_crypto_machine_create_key_backup_stored_finish(device->machine, result, stored, &error);
	g_assert_no_error(error);
	g_assert_nonnull(version);
	return version;
}

static gboolean
store_backup_key(
	E2eeDevice *device,
	GError    **error
){
	g_autoptr(GAsyncResult) result = NULL;

	matrix_crypto_machine_store_backup_key_async(device->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	return matrix_crypto_machine_store_backup_key_finish(device->machine, result, error);
}

static gboolean
server_has_backup_key(
	MockE2ee *server
){
	return json_object_has_member(json_object_get_object_member(server->account_data, E2EE_USER_A),
	                              MATRIX_SECRET_MEGOLM_BACKUP);
}

/* Creating a backup says whether its key is in secret storage, after the
 * write and not before, and a failure that passes is tried again. */
static void
test_key_backup_key_stored(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	BackupKeyPuts puts = { NULL, 1, 0 };
	g_autoptr(GError) error = NULL;
	g_autofree gchar *version = NULL;
	gchar *recovery;
	gboolean stored = FALSE;

	server = mock_e2ee_new();
	puts.server = server;
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	g_assert_false(matrix_crypto_machine_is_secret_storage_open(alice->machine));
	recovery = create_ssss(alice, NULL);
	g_assert_true(matrix_crypto_machine_is_secret_storage_open(alice->machine));

	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/user/*", flaky_account_data, &puts);
	version = create_backup_stored(alice, &stored);
	g_assert_true(stored);
	g_assert_cmpuint(puts.puts, ==, 2);
	g_assert_true(server_has_backup_key(server));

	/* so the recovery key alone gets a new device the backup's key */
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	g_assert_true(unlock_ssss(alice2, recovery, NULL, &error));
	g_assert_no_error(error);
	g_assert_nonnull(alice2->machine->backup_key);
	g_assert_true(g_bytes_equal(alice2->machine->backup_key, alice->machine->backup_key));
	matrix_secure_free_string(recovery);
	e2ee_device_free(alice2);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* The older call does not say so, but its key is written, too, when it is
 * done: the client may end right there. */
static void
test_key_backup_create_then_stop(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *version = NULL;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	matrix_secure_free_string(create_ssss(alice, NULL));
	matrix_crypto_machine_create_key_backup_async(alice->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	version = matrix_crypto_machine_create_key_backup_finish(alice->machine, result, &error);
	g_assert_no_error(error);
	g_assert_nonnull(version);
	g_clear_object(&result);
	e2ee_device_free(alice);
	g_assert_true(server_has_backup_key(server));
	mock_e2ee_free(server);
}

/* Secret storage locked: the backup is made and in use, its key is not
 * stored, the caller is told, and can store it after an unlock. */
static void
test_key_backup_key_not_stored(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *version = NULL;
	gchar *recovery;
	gboolean stored = TRUE;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice, NULL);
	e2ee_device_stop(alice);
	e2ee_device_start(alice);
	g_assert_false(matrix_crypto_machine_is_secret_storage_open(alice->machine));

	/* no backup yet: no key to store */
	g_assert_false(store_backup_key(alice, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);

	version = create_backup_stored(alice, &stored);
	g_assert_false(stored);
	g_assert_false(server_has_backup_key(server));
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(alice->machine), ==, MATRIX_KEY_BACKUP_STATE_ENABLED);
	g_assert_false(store_backup_key(alice, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);

	g_assert_true(unlock_ssss(alice, recovery, NULL, &error));
	g_assert_no_error(error);
	g_assert_true(matrix_crypto_machine_is_secret_storage_open(alice->machine));
	g_assert_true(store_backup_key(alice, &error));
	g_assert_no_error(error);
	g_assert_true(server_has_backup_key(server));
	matrix_secure_free_string(recovery);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* Another client replaced secret storage: a secret under the old key is
 * lost to everyone, so nothing is written and the storage is closed. */
static void
test_key_backup_storage_replaced(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	JsonObject *other;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *version = NULL;
	gchar *recovery;
	gboolean stored = TRUE;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice, NULL);
	other = json_object_new();
	json_object_set_string_member(other, "key", "someone-elses");
	json_object_set_object_member(json_object_get_object_member(server->account_data, E2EE_USER_A),
	                              "m.secret_storage.default_key", other);
	version = create_backup_stored(alice, &stored);
	g_assert_false(stored);
	g_assert_false(server_has_backup_key(server));
	g_assert_false(matrix_crypto_machine_is_secret_storage_open(alice->machine));
	g_assert_false(store_backup_key(alice, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	matrix_secure_free_string(recovery);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

static void
test_key_backup(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) event = NULL;
	g_autofree gchar *version = NULL;
	g_autofree gchar *backup_recovery = NULL;
	MatrixEvent *decrypted;
	guint n;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	mock_e2ee_create_room(server, E2EE_ROOM, ROOM_MEMBERS);
	e2ee_sync(alice);
	e2ee_settle_one(alice);
	e2ee_bootstrap(alice);

	/* 1. Create: signed by device and master key, enabled. */
	matrix_crypto_machine_create_key_backup_async(alice->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	version = matrix_crypto_machine_create_key_backup_finish(alice->machine, result, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(version, ==, "1");
	g_clear_object(&result);
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(alice->machine), ==, MATRIX_KEY_BACKUP_STATE_ENABLED);
	{
		JsonObject *signatures;

		signatures = json_object_get_object_member(json_object_get_object_member(
			json_object_get_object_member(server->backup, "auth_data"), "signatures"), E2EE_USER_A);
		g_assert_true(json_object_has_member(signatures, "ed25519:ALICE1"));
		g_assert_cmpuint(json_object_get_size(signatures), ==, 2);
	}

	/* 2. A message: its session is backed up automatically. */
	send_and_wait(alice, "back me up");
	e2ee_settle_one(alice);
	g_assert_nonnull(server->backup_keys);
	g_assert_true(json_object_has_member(json_object_get_object_member(server->backup_keys, "rooms"), E2EE_ROOM));

	/* 3. A new device restores with the backup recovery key. */
	backup_recovery = matrix_recovery_key_encode(alice->machine->backup_key, NULL);
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	e2ee_sync(alice2);
	e2ee_settle(alice, alice2, NULL);
	{
		MatrixTimeline *timeline;

		timeline = matrix_room_get_timeline(matrix_client_get_room(alice2->client, E2EE_ROOM));
		event = g_list_model_get_item(G_LIST_MODEL(timeline), g_list_model_get_n_items(G_LIST_MODEL(timeline)) - 1);
	}
	g_assert_null(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)));

	/* A wrong key opens nothing. */
	{
		guint8 raw[32];
		g_autoptr(GBytes) other = NULL;
		gchar *wrong;

		g_assert_true(matrix_secure_random(raw, sizeof(raw), NULL));
		other = g_bytes_new(raw, sizeof(raw));
		wrong = matrix_recovery_key_encode(other, NULL);
		matrix_crypto_machine_restore_key_backup_async(alice2->machine, wrong, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_cmpuint(matrix_crypto_machine_restore_key_backup_finish(alice2->machine, result, &error), ==, 0);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
		g_clear_error(&error);
		g_clear_object(&result);
		matrix_secure_free_string(wrong);
	}
	matrix_crypto_machine_restore_key_backup_async(alice2->machine, backup_recovery, NULL, mock_store_result, &result);
	mock_await(&result);
	n = matrix_crypto_machine_restore_key_backup_finish(alice2->machine, result, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(n, >=, 1);
	g_clear_object(&result);
	e2ee_settle(alice, alice2, NULL);
	decrypted = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
	g_assert_nonnull(decrypted);
	g_assert_cmpstr(json_object_get_string_member(matrix_event_get_content(decrypted), "body"), ==, "back me up");
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
	                MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED);
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(alice2->machine), ==, MATRIX_KEY_BACKUP_STATE_ENABLED);

	/* 4. The server swaps in a backup with its own key: untrusted, and
	 *    nothing is uploaded to it. */
	{
		g_autoptr(MatrixPkDecryption) attacker = NULL;
		g_autofree gchar *pub = NULL;
		JsonObject *auth_data;
		guint puts;

		attacker = matrix_crypto_provider_create_pk_decryption(matrix_crypto_provider_get_default(), NULL, NULL);
		pub = matrix_pk_decryption_get_public_key(attacker);
		json_object_set_string_member(server->backup, "version", "666");
		auth_data = json_object_new();
		json_object_set_string_member(auth_data, "public_key", pub);
		json_object_set_object_member(server->backup, "auth_data", auth_data);
		matrix_crypto_machine_check_key_backup_async(alice->machine, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_cmpint(matrix_crypto_machine_check_key_backup_finish(alice->machine, result, &error), ==,
		                MATRIX_KEY_BACKUP_STATE_UNTRUSTED);
		g_assert_no_error(error);
		g_clear_object(&result);
		puts = mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys");
		send_and_wait(alice, "not for the attacker");
		matrix_crypto_machine_upload_room_keys_async(alice->machine, NULL, mock_store_result, &result);
		mock_await(&result);
		matrix_crypto_machine_upload_room_keys_finish(alice->machine, result, &error);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
		e2ee_settle_one(alice);
		g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/room_keys/keys"), ==, puts);
	}
	matrix_secure_wipe(backup_recovery, strlen(backup_recovery));
	e2ee_device_free(alice);
	e2ee_device_free(alice2);
	mock_e2ee_free(server);
}

/*
 * A session that holds the self-signing key but whose own device was
 * never signed with it (it unlocked secret storage under matrix-glib
 * 0.10.12 or earlier, #273) signs it when it next reads its own keys,
 * once; a self-signing key that is not the published one (cross-signing
 * was reset elsewhere) signs nothing.
 */
static void
test_own_device_repair(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	E2eeDevice *alice3;
	E2eeDevice *alice4;
	guint8 raw[32];
	guint uploads;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);

	/* the state an old unlock left: the key, an unsigned device */
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	requery(alice, E2EE_USER_A);
	g_assert_false(matrix_device_is_signed_by_owner(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A,
	                                                                                 "ALICE2")));
	alice2->machine->self_signing_seed = g_bytes_ref(alice->machine->self_signing_seed);

	/* reading its own keys repairs it */
	requery(alice2, E2EE_USER_A);
	e2ee_settle_one(alice2);
	requery(alice, E2EE_USER_A);
	g_assert_true(matrix_device_is_signed_by_owner(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A,
	                                                                                "ALICE2")));
	/* signed now: another read uploads nothing */
	uploads = mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload");
	requery(alice2, E2EE_USER_A);
	e2ee_settle_one(alice2);
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload"), ==, uploads);

	/* an upload that fails is not the end of it: not at once again, but
	 * after a while (it was dropped in silence until the next start) */
	alice4 = e2ee_device_new(server, E2EE_USER_A, "ALICE4");
	alice4->machine->self_signing_seed = g_bytes_ref(alice->machine->self_signing_seed);
	server->fail_signatures = 1;
	requery(alice4, E2EE_USER_A);
	e2ee_settle_one(alice4);
	g_assert_cmpuint(server->fail_signatures, ==, 0);
	g_assert_cmpint(alice4->machine->own_sign_retry_us, !=, 0);
	uploads = mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload");
	e2ee_sync(alice4);
	e2ee_settle_one(alice4);
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload"), ==, uploads);
	matrix_e2ee_clock_skew_us += G_GINT64_CONSTANT(6) * 60 * G_USEC_PER_SEC;
	e2ee_sync(alice4);
	e2ee_settle_one(alice4);
	matrix_e2ee_clock_skew_us = 0;
	requery(alice, E2EE_USER_A);
	g_assert_true(matrix_device_is_signed_by_owner(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A,
	                                                                                "ALICE4")));

	/* a stale self-signing key: no signature */
	alice3 = e2ee_device_new(server, E2EE_USER_A, "ALICE3");
	g_assert_true(matrix_secure_random(raw, sizeof(raw), NULL));
	alice3->machine->self_signing_seed = g_bytes_new(raw, sizeof(raw));
	uploads = mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload");
	requery(alice3, E2EE_USER_A);
	e2ee_settle_one(alice3);
	g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/signatures/upload"), ==, uploads);
	requery(alice, E2EE_USER_A);
	g_assert_false(matrix_device_is_signed_by_owner(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_A,
	                                                                                 "ALICE3")));

	e2ee_device_free(alice4);
	e2ee_device_free(alice3);
	e2ee_device_free(alice2);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/e2ee/cross-signing/trust-matrix", test_cross_signing_trust);
	g_test_add_func("/e2ee/cross-signing/identity-reset", test_identity_reset);
	g_test_add_func("/e2ee/ssss/create-failed", test_ssss_create_failed);
	g_test_add_func("/e2ee/ssss/secret-replaced", test_ssss_secret_replaced);
	g_test_add_func("/e2ee/ssss/machine", test_ssss_machine);
	g_test_add_func("/e2ee/own-device-repair", test_own_device_repair);
	g_test_add_func("/e2ee/ssss/secret-sharing", test_secret_sharing);
	g_test_add_func("/e2ee/ssss/passphrase-off-loop", test_ssss_passphrase_off_loop);
	g_test_add_func("/e2ee/backup/upload-failed", test_key_backup_upload_failed);
	g_test_add_func("/e2ee/backup/swapped-while-uploading", test_key_backup_swapped_while_uploading);
	g_test_add_func("/e2ee/backup/session-replaced-while-uploading", test_key_backup_session_replaced);
	g_test_add_func("/e2ee/backup/key-stored", test_key_backup_key_stored);
	g_test_add_func("/e2ee/backup/create-then-stop", test_key_backup_create_then_stop);
	g_test_add_func("/e2ee/backup/key-not-stored", test_key_backup_key_not_stored);
	g_test_add_func("/e2ee/backup/secret-storage-replaced", test_key_backup_storage_replaced);
	g_test_add_func("/e2ee/backup/create-upload-restore-untrusted", test_key_backup);
	return g_test_run();
}
