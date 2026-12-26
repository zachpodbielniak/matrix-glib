/* test-e2ee-dehydrated.c - MSC3814 dehydrated devices
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Alice creates a dehydrated device, then has no device online; Bob
 * sends her an encrypted message; a brand-new login of Alice unlocks
 * secret storage, rehydrates, and reads the message.  The negative cases
 * cover a wrong dehydration key, a dehydrated device whose id does not
 * match its key, an uncross-signed dehydrated device (never shared with),
 * payloads that are not room keys, endless paging, and a dehydration key
 * that did not reach secret storage.
 */

#include "mock-e2ee.c"

static const gchar *const MEMBERS[] = { E2EE_USER_A, E2EE_USER_B, NULL };

/* Re-fetches @user's keys on @device. */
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

static gchar *
create_ssss(
	E2eeDevice *device
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	gchar *recovery;

	matrix_crypto_machine_create_secret_storage_async(device->machine, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	recovery = matrix_crypto_machine_create_secret_storage_finish(device->machine, result, &error);
	g_assert_no_error(error);
	e2ee_settle_one(device);
	return recovery;
}

static void
unlock_ssss(
	E2eeDevice  *device,
	const gchar *recovery
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	matrix_crypto_machine_unlock_secret_storage_async(device->machine, recovery, NULL, NULL, mock_store_result,
	                                                  &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_unlock_secret_storage_finish(device->machine, result, &error));
	g_assert_no_error(error);
	e2ee_settle_one(device);
}

static gchar *
dehydrate(
	E2eeDevice *device,
	GError    **error
){
	g_autoptr(GAsyncResult) result = NULL;
	gchar *id;

	matrix_crypto_machine_create_dehydrated_device_async(device->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	id = matrix_crypto_machine_create_dehydrated_device_finish(device->machine, result, error);
	e2ee_settle_one(device);
	return id;
}

static guint
rehydrate(
	E2eeDevice *device,
	GError    **error
){
	g_autoptr(GAsyncResult) result = NULL;
	guint n;

	matrix_crypto_machine_rehydrate_async(device->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	n = matrix_crypto_machine_rehydrate_finish(device->machine, result, error);
	e2ee_settle_one(device);
	return n;
}

/* The decrypted body of the newest room event on @device, or NULL. */
static const gchar *
last_body(
	E2eeDevice *device
){
	g_autoptr(MatrixEvent) event = NULL;
	MatrixTimeline *timeline;
	MatrixEvent *decrypted;
	guint n;

	timeline = matrix_room_get_timeline(matrix_client_get_room(device->client, E2EE_ROOM));
	n = g_list_model_get_n_items(G_LIST_MODEL(timeline));
	g_assert_cmpuint(n, >, 0);
	event = g_list_model_get_item(G_LIST_MODEL(timeline), n - 1);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(event));
	decrypted = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
	if (decrypted == NULL)
		return NULL;
	return json_object_get_string_member(matrix_event_get_content(decrypted), "body");
}

/* Bob verifies Alice's dehydrated device locally (after seeing it). */
static void
bob_trusts(
	E2eeDevice  *bob,
	const gchar *device_id
){
	g_autoptr(GError) error = NULL;

	requery(bob, E2EE_USER_A);
	g_assert_true(matrix_crypto_machine_set_device_local_trust(bob->machine, E2EE_USER_A, device_id,
	                                                           MATRIX_DEVICE_LOCAL_TRUST_VERIFIED, &error));
	g_assert_no_error(error);
}

/* The message sent while Alice is offline is readable after a new login
 * rehydrates; the dehydrated device is then replaced. */
static void
test_rehydrate_reads_offline_message(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	E2eeDevice *bob;
	MatrixDevice *seen;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *dehydrated_id = NULL;
	g_autofree gchar *pickle = NULL;
	guint imported;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(server, E2EE_ROOM, MEMBERS);

	/* 1. Alice: cross-signing, secret storage, a dehydrated device. */
	g_assert_cmpint(matrix_crypto_machine_get_dehydrated_device_state(alice->machine), ==,
	                MATRIX_DEHYDRATED_DEVICE_STATE_UNKNOWN);
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	dehydrated_id = dehydrate(alice, &error);
	g_assert_no_error(error);
	g_assert_nonnull(dehydrated_id);
	g_assert_cmpuint(strlen(dehydrated_id), ==, 43);
	g_assert_cmpstr(matrix_crypto_machine_get_dehydrated_device_id(alice->machine), ==, dehydrated_id);
	g_assert_cmpint(matrix_crypto_machine_get_dehydrated_device_state(alice->machine), ==,
	                MATRIX_DEHYDRATED_DEVICE_STATE_ACTIVE);
	/* The key went to secret storage; only ciphertext went to the server. */
	g_assert_true(json_object_has_member(json_object_get_object_member(server->account_data, E2EE_USER_A),
	                                     MATRIX_SECRET_DEHYDRATED_DEVICE));
	pickle = g_strdup(json_object_get_string_member(json_object_get_object_member(json_object_get_object_member(
		server->dehydrated, E2EE_USER_A), "device_data"), "device_pickle"));
	g_assert_nonnull(pickle);

	/* 2. Alice goes offline: no device of hers runs. */
	e2ee_device_free(alice);
	alice = NULL;

	/* 3. Bob sees a cross-signed, dehydrated device and shares with it. */
	e2ee_sync(bob);
	e2ee_settle_one(bob);
	bob_trusts(bob, dehydrated_id);
	seen = matrix_crypto_machine_get_device(bob->machine, E2EE_USER_A, dehydrated_id);
	g_assert_nonnull(seen);
	g_assert_true(matrix_device_is_dehydrated(seen));
	g_assert_true(matrix_device_is_signed_by_owner(seen));
	send_text(bob, "sent while you were away");

	/* 4. A new login of Alice: unlock secret storage, rehydrate. */
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	g_assert_cmpuint(rehydrate(alice2, &error), ==, 0);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);
	g_assert_cmpint(matrix_crypto_machine_get_dehydrated_device_state(alice2->machine), ==,
	                MATRIX_DEHYDRATED_DEVICE_STATE_NO_KEY);
	unlock_ssss(alice2, recovery);
	server->dehydrated_page = 1;   /* exercise next_batch paging */
	imported = rehydrate(alice2, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(imported, ==, 1);

	/* 5. The message decrypts on the new login. */
	e2ee_sync(alice2);
	e2ee_settle(alice2, bob, NULL);
	g_assert_cmpstr(last_body(alice2), ==, "sent while you were away");

	/* 6. The consumed dehydrated device was replaced by a fresh one. */
	g_assert_cmpint(matrix_crypto_machine_get_dehydrated_device_state(alice2->machine), ==,
	                MATRIX_DEHYDRATED_DEVICE_STATE_ACTIVE);
	g_assert_cmpstr(matrix_crypto_machine_get_dehydrated_device_id(alice2->machine), !=, dehydrated_id);
	g_assert_false(json_object_has_member(json_object_get_object_member(server->device_keys, E2EE_USER_A),
	                                      dehydrated_id));

	/* Rehydrating again yields nothing new (the new device is empty). */
	g_assert_cmpuint(rehydrate(alice2, &error), ==, 0);
	g_assert_no_error(error);

	e2ee_device_free(alice2);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

/*
 * Bob writes @messages messages, each with a key of its own, while alice
 * has no device online; then his server does not answer.  Returns her new
 * login, ready to rehydrate, and the server's dehydrated device in @id.
 */
static E2eeDevice *
offline_setup(
	MockE2ee    *server,
	E2eeDevice **bob,
	guint        messages,
	gchar      **id
){
	E2eeDevice *alice;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	guint i;

	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	*bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(server, E2EE_ROOM, MEMBERS);
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	*id = dehydrate(alice, &error);
	g_assert_no_error(error);
	e2ee_device_free(alice);
	e2ee_sync(*bob);
	e2ee_settle_one(*bob);
	bob_trusts(*bob, *id);
	for (i = 0; i < messages; i++)
	{
		g_hash_table_remove_all((*bob)->machine->outbound);
		send_text(*bob, "sent while you were away");
	}
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	unlock_ssss(alice, recovery);
	server->query_failing = E2EE_USER_B;
	return alice;
}

/*
 * Nobody says which devices bob has while alice rehydrates: the key he sent
 * goes with the dehydrated device, so it is kept, over a restart too, and
 * used when his list comes.
 */
static void
test_rehydrate_sender_unanswered(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *id = NULL;

	server = mock_e2ee_new();
	alice = offline_setup(server, &bob, 1, &id);
	g_assert_cmpuint(rehydrate(alice, &error), ==, 0);
	g_assert_no_error(error);
	g_assert_cmpuint(alice->warnings, ==, 0);
	g_assert_cmpstr(matrix_crypto_machine_get_dehydrated_device_id(alice->machine), !=, id);

	e2ee_device_stop(alice);
	e2ee_device_start(alice);
	g_assert_cmpuint(g_queue_get_length(&alice->machine->pending_to_device), ==, 1);
	server->query_failing = NULL;
	e2ee_mark_changed(server, E2EE_USER_B);
	e2ee_sync(alice);
	e2ee_settle(alice, bob, NULL);
	g_assert_cmpstr(last_body(alice), ==, "sent while you were away");
	g_assert_cmpuint(g_queue_get_length(&alice->machine->pending_to_device), ==, 0);
	g_assert_cmpuint(alice->warnings, ==, 0);
	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

/* More such keys than are held: the dehydrated device stays as it was, and
 * rehydrating it again later finds them all. */
static void
test_rehydrate_too_many_unanswered(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *id = NULL;
	const guint messages = MATRIX_E2EE_MAX_PENDING_TO_DEVICE / 2 + 1;

	server = mock_e2ee_new();
	alice = offline_setup(server, &bob, messages, &id);
	g_assert_cmpuint(rehydrate(alice, &error), ==, 0);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_clear_error(&error);
	g_assert_cmpuint(g_queue_get_length(&alice->machine->pending_to_device), ==, 0);
	g_assert_true(json_object_has_member(json_object_get_object_member(server->device_keys, E2EE_USER_A), id));

	server->query_failing = NULL;
	e2ee_mark_changed(server, E2EE_USER_B);
	e2ee_sync(alice);
	e2ee_settle(alice, bob, NULL);
	g_assert_cmpuint(rehydrate(alice, &error), ==, messages);
	g_assert_no_error(error);
	g_assert_false(json_object_has_member(json_object_get_object_member(server->device_keys, E2EE_USER_A), id));
	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

/* No dehydrated device on the server: NONE, zero keys, no error. */
static void
test_rehydrate_none(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *id = NULL;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	id = dehydrate(alice, &error);
	g_assert_no_error(error);
	e2ee_drop_dehydrated(server, E2EE_USER_A);
	g_assert_cmpuint(rehydrate(alice, &error), ==, 0);
	g_assert_no_error(error);
	g_assert_cmpint(matrix_crypto_machine_get_dehydrated_device_state(alice->machine), ==,
	                MATRIX_DEHYDRATED_DEVICE_STATE_NONE);
	(void)id;
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* dehydrate(), and nothing after it: what is still under way when it is
 * done, is under way when this returns. */
static gchar *
dehydrate_only(
	E2eeDevice *device,
	GError    **error
){
	g_autoptr(GAsyncResult) result = NULL;

	matrix_crypto_machine_create_dehydrated_device_async(device->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	return matrix_crypto_machine_create_dehydrated_device_finish(device->machine, result, error);
}

/* What secret storage has under the dehydration key's name, or NULL. */
static JsonObject *
stored_key(
	MockE2ee *server
){
	JsonObject *mine = json_object_get_object_member(server->account_data, E2EE_USER_A);

	return json_object_has_member(mine, MATRIX_SECRET_DEHYDRATED_DEVICE) ?
	       json_object_get_object_member(mine, MATRIX_SECRET_DEHYDRATED_DEVICE) : NULL;
}

/* The place of the first @method request to a path with @part in it. */
static guint
request_index(
	MockE2ee    *server,
	const gchar *method,
	const gchar *part
){
	guint i;

	for (i = 0; i < server->mock->requests->len; i++)
	{
		MockRequest *request = g_ptr_array_index(server->mock->requests, i);

		if (strcmp(request->method, method) == 0 && strstr(request->path, part) != NULL)
			return i;
	}
	g_assert_not_reached();
}

/*
 * The client ends the moment its dehydrated device is made: the key is in
 * secret storage by then (it went first), so the next login reads what was
 * sent meanwhile.
 */
static void
test_create_then_stop(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	E2eeDevice *bob;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *id = NULL;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(server, E2EE_ROOM, MEMBERS);
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	id = dehydrate_only(alice, &error);
	g_assert_no_error(error);
	e2ee_device_free(alice);
	g_assert_nonnull(stored_key(server));
	g_assert_cmpuint(request_index(server, "PUT", "/account_data/" MATRIX_SECRET_DEHYDRATED_DEVICE), <,
	                 request_index(server, "PUT", "/dehydrated_device"));

	e2ee_sync(bob);
	e2ee_settle_one(bob);
	bob_trusts(bob, id);
	send_text(bob, "sent while you were away");

	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	unlock_ssss(alice2, recovery);
	g_assert_cmpuint(rehydrate(alice2, &error), ==, 1);
	g_assert_no_error(error);
	e2ee_device_free(alice2);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

/* Refuses the dehydration key; everything else is served. */
static void
refuse_dehydration_key(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	if (g_str_has_suffix(request->path, "/" MATRIX_SECRET_DEHYDRATED_DEVICE))
		e2ee_reply_text(msg, 403, "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"no\"}");
	else
		h_account_data(mock, msg, request, user_data);
}

/*
 * A key that cannot be written: no device.  The key is held from then on,
 * which must not pass for stored: not on the next try, and not after a
 * restart with secret storage closed.
 */
static void
test_create_key_not_stored(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	JsonObject *data;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *id = NULL;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/user/*", refuse_dehydration_key, server);
	g_assert_null(dehydrate(alice, &error));
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	g_clear_error(&error);
	g_assert_null(dehydrate(alice, &error));
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	g_clear_error(&error);
	g_assert_nonnull(alice->machine->dehydration_key);
	g_assert_false(json_object_has_member(server->dehydrated, E2EE_USER_A));
	g_assert_null(stored_key(server));
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/user/*", h_account_data, server);

	e2ee_device_stop(alice);
	e2ee_device_start(alice);
	g_assert_nonnull(alice->machine->dehydration_key);
	g_assert_null(dehydrate(alice, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_assert_false(json_object_has_member(server->dehydrated, E2EE_USER_A));

	unlock_ssss(alice, recovery);
	id = dehydrate_only(alice, &error);
	g_assert_no_error(error);
	g_assert_nonnull(id);
	g_assert_nonnull(stored_key(server));
	g_clear_pointer(&id, g_free);

	/* stored: enough after a restart, with secret storage closed... */
	e2ee_device_stop(alice);
	e2ee_device_start(alice);
	id = dehydrate(alice, &error);
	g_assert_no_error(error);
	g_assert_nonnull(id);

	/* ...unless the account has another secret storage key by now */
	data = json_object_new();
	json_object_set_string_member(data, "key", "another");
	json_object_set_object_member(json_object_get_object_member(server->account_data, E2EE_USER_A),
	                              "m.secret_storage.default_key", data);
	g_assert_null(dehydrate(alice, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* A rotation that failed is tried again after the next interval. */
static void
test_rotation_failed(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *first = NULL;
	gint64 deadline;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	first = dehydrate(alice, &error);
	g_assert_no_error(error);
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/user/*", refuse_dehydration_key, server);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*could not rotate the dehydrated device*");
	matrix_crypto_machine_set_dehydration_rotation_ms_for_testing(alice->machine, 200);
	deadline = g_get_monotonic_time() + 20 * G_USEC_PER_SEC;
	while (alice->machine->dehydration_timer != 0 || alice->machine->dehydrating)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		/* (armed again: the failure is behind us) */
		if (mock_homeserver_count(server->mock, "/_matrix/client/v3/user/" E2EE_USER_A "/account_data/"
		                          MATRIX_SECRET_DEHYDRATED_DEVICE) >= 2 && !alice->machine->dehydrating)
			break;
	}
	g_test_assert_expected_messages();
	g_assert_cmpstr(matrix_crypto_machine_get_dehydrated_device_id(alice->machine), ==, first);
	g_assert_cmpuint(alice->machine->dehydration_timer, !=, 0);
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/user/*", h_account_data, server);
	while (g_strcmp0(matrix_crypto_machine_get_dehydrated_device_id(alice->machine), first) == 0)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	matrix_crypto_machine_set_dehydration_rotation_ms_for_testing(alice->machine, 0);
	e2ee_settle_one(alice);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* Creating needs the self-signing key and open secret storage. */
static void
test_create_preconditions(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *id = NULL;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	id = dehydrate(alice, &error);
	g_assert_null(id);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	e2ee_bootstrap(alice);
	id = dehydrate(alice, &error);
	g_assert_null(id);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_assert_false(json_object_has_member(server->dehydrated, E2EE_USER_A));
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* A server-swapped pickle or device id is refused; the key is never
 * guessed. */
static void
test_rehydrate_tampered(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *id = NULL;
	JsonObject *record;
	JsonObject *data;
	g_autofree gchar *pickle = NULL;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	id = dehydrate(alice, &error);
	g_assert_no_error(error);
	record = json_object_get_object_member(server->dehydrated, E2EE_USER_A);
	data = json_object_get_object_member(record, "device_data");

	/* 1. Another device id for the same pickle. */
	json_object_set_string_member(record, "device_id", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	g_assert_cmpuint(rehydrate(alice, &error), ==, 0);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	json_object_set_string_member(record, "device_id", id);

	/* 2. A flipped ciphertext byte. */
	pickle = g_strdup(json_object_get_string_member(data, "device_pickle"));
	pickle[20] = pickle[20] == 'A' ? 'B' : 'A';
	json_object_set_string_member(data, "device_pickle", pickle);
	g_assert_cmpuint(rehydrate(alice, &error), ==, 0);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);

	/* 3. An unknown algorithm and a missing nonce. */
	json_object_set_string_member(data, "algorithm", "org.matrix.msc3814.v1");
	g_assert_cmpuint(rehydrate(alice, &error), ==, 0);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);
	json_object_set_string_member(data, "algorithm", "org.matrix.msc3814.v2");
	json_object_remove_member(data, "nonce");
	g_assert_cmpuint(rehydrate(alice, &error), ==, 0);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* A dehydrated device the owner did not cross-sign never gets keys, even
 * if locally "verified". */
static void
test_uncross_signed_never_shared(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *id = NULL;
	g_autofree gchar *pair = NULL;
	JsonObject *keys;
	JsonObject *sigs;
	GList *key_ids;
	GList *l;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(server, E2EE_ROOM, MEMBERS);
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	id = dehydrate(alice, &error);
	g_assert_no_error(error);

	/* The server strips the self-signing signature. */
	keys = json_object_get_object_member(json_object_get_object_member(server->device_keys, E2EE_USER_A), id);
	sigs = json_object_get_object_member(json_object_get_object_member(keys, "signatures"), E2EE_USER_A);
	key_ids = json_object_get_members(sigs);
	for (l = key_ids; l != NULL; l = l->next)
		if (strcmp((const gchar *)l->data + strlen("ed25519:"), id) != 0)
			json_object_remove_member(sigs, l->data);
	g_list_free(key_ids);

	e2ee_sync(bob);
	e2ee_settle_one(bob);
	bob_trusts(bob, id);
	g_assert_false(matrix_device_is_signed_by_owner(matrix_crypto_machine_get_device(bob->machine, E2EE_USER_A, id)));
	send_text(bob, "not for the dehydrated device");
	pair = e2ee_pair(E2EE_USER_A, id);

	/* Nothing Olm-encrypted reached it (a withheld notice at most). */
	if (json_object_has_member(server->inbox, pair))
	{
		JsonArray *inbox;
		guint i;

		inbox = json_object_get_array_member(server->inbox, pair);
		for (i = 0; i < json_array_get_length(inbox); i++)
			g_assert_cmpstr(json_object_get_string_member(json_array_get_object_element(inbox, i), "type"), !=,
			                "m.room.encrypted");
	}
	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

/* Rotation replaces the dehydrated device on a timer. */
static void
test_rotation(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *first = NULL;
	gint64 deadline;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	matrix_crypto_machine_set_dehydration_rotation_ms_for_testing(alice->machine, 50);
	first = dehydrate(alice, &error);
	g_assert_no_error(error);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (g_strcmp0(matrix_crypto_machine_get_dehydrated_device_id(alice->machine), first) == 0)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	e2ee_settle_one(alice);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(server->dehydrated, E2EE_USER_A),
	                                              "device_id"), ==,
	                matrix_crypto_machine_get_dehydrated_device_id(alice->machine));
	matrix_crypto_machine_set_dehydration_rotation_ms_for_testing(alice->machine, 0);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

static gboolean
delete_dehydrated(
	E2eeDevice *device,
	gboolean    clear_secret,
	GError    **error
){
	g_autoptr(GAsyncResult) result = NULL;
	gboolean ok;

	matrix_crypto_machine_delete_dehydrated_device_async(device->machine, clear_secret, NULL, mock_store_result,
	                                                     &result);
	mock_await(&result);
	ok = matrix_crypto_machine_delete_dehydrated_device_finish(device->machine, result, error);
	e2ee_settle_one(device);
	return ok;
}

/* The local secret store's copy of the dehydration key, or NULL. */
static GBytes *
local_dehydration_key(
	E2eeDevice *device
){
	g_autoptr(GAsyncResult) result = NULL;

	matrix_secret_store_lookup_async(device->secrets, device->user_id, MATRIX_E2EE_SECRET_DEHYDRATED, NULL,
	                                 mock_store_result, &result);
	mock_await(&result);
	return matrix_secret_store_lookup_finish(device->secrets, result, NULL);
}

/*
 * Deleting the dehydrated device: DELETE on the server, rotation stopped,
 * state NONE; the key kept unless asked, then cleared in memory, in
 * secret storage and locally, so a new login cannot rehydrate any more.
 */
static void
test_delete(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *alice2;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *first = NULL;
	g_autofree gchar *second = NULL;
	g_autoptr(GBytes) kept = NULL;
	g_autoptr(GBytes) gone = NULL;
	const MockRequest *request;
	JsonObject *ssss;
	gint64 until;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	matrix_crypto_machine_set_dehydration_rotation_ms_for_testing(alice->machine, 50);
	first = dehydrate(alice, &error);
	g_assert_no_error(error);

	/* 1. Delete, keeping the key: gone from the server, rotation stopped. */
	g_assert_true(delete_dehydrated(alice, FALSE, &error));
	g_assert_no_error(error);
	request = mock_homeserver_last(server->mock, E2EE_DEHYDRATED_PATH);
	g_assert_cmpstr(request->method, ==, "DELETE");
	g_assert_false(json_object_has_member(server->dehydrated, E2EE_USER_A));
	g_assert_false(json_object_has_member(json_object_get_object_member(server->device_keys, E2EE_USER_A), first));
	g_assert_cmpint(matrix_crypto_machine_get_dehydrated_device_state(alice->machine), ==,
	                MATRIX_DEHYDRATED_DEVICE_STATE_NONE);
	g_assert_null(matrix_crypto_machine_get_dehydrated_device_id(alice->machine));
	until = g_get_monotonic_time() + 300 * 1000;
	while (g_get_monotonic_time() < until)
		g_main_context_iteration(NULL, FALSE);
	e2ee_settle_one(alice);
	g_assert_false(json_object_has_member(server->dehydrated, E2EE_USER_A));
	kept = local_dehydration_key(alice);
	g_assert_nonnull(kept);

	/* 2. Deleting when there is none succeeds (404 is the goal). */
	g_assert_true(delete_dehydrated(alice, FALSE, &error));
	g_assert_no_error(error);

	/* 3. Re-create (the kept key is reused), then delete and clear. */
	matrix_crypto_machine_set_dehydration_rotation_ms_for_testing(alice->machine, 0);
	second = dehydrate(alice, &error);
	g_assert_no_error(error);
	g_assert_nonnull(second);
	g_assert_true(delete_dehydrated(alice, TRUE, &error));
	g_assert_no_error(error);
	g_assert_false(json_object_has_member(server->dehydrated, E2EE_USER_A));
	ssss = json_object_get_object_member(json_object_get_object_member(server->account_data, E2EE_USER_A),
	                                     MATRIX_SECRET_DEHYDRATED_DEVICE);
	g_assert_nonnull(ssss);
	g_assert_false(json_object_has_member(ssss, "encrypted"));
	gone = local_dehydration_key(alice);
	g_assert_null(gone);

	/* A new login unlocking secret storage finds no dehydration key in
	 * it any more, so it cannot rehydrate. */
	e2ee_device_free(alice);
	alice2 = e2ee_device_new(server, E2EE_USER_A, "ALICE2");
	unlock_ssss(alice2, recovery);
	g_assert_cmpuint(rehydrate(alice2, &error), ==, 0);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);
	e2ee_device_free(alice2);
	mock_e2ee_free(server);
}

static void
on_olm_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_assert_true(matrix_crypto_machine_send_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, NULL));
	*(gboolean *)user_data = TRUE;
}

/* Only m.room_key payloads are taken from the dehydrated device's inbox:
 * a forwarded key or a secret sent to it is dropped with a warning. */
static void
test_rehydrate_only_room_keys(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *recovery = NULL;
	g_autofree gchar *id = NULL;
	g_autoptr(GPtrArray) targets = NULL;
	g_autoptr(JsonObject) content = NULL;
	gboolean sent;
	guint warnings;
	gint64 deadline;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	e2ee_bootstrap(alice);
	recovery = create_ssss(alice);
	id = dehydrate(alice, &error);
	g_assert_no_error(error);
	bob_trusts(bob, id);

	/* Bob Olm-sends a forwarded room key and a secret to the device. */
	targets = g_ptr_array_new();
	g_ptr_array_add(targets, matrix_crypto_machine_get_device(bob->machine, E2EE_USER_A, id));
	content = json_object_new();
	json_object_set_string_member(content, "algorithm", "m.megolm.v1.aes-sha2");
	json_object_set_string_member(content, "room_id", E2EE_ROOM);
	json_object_set_string_member(content, "session_id", "fake");
	json_object_set_string_member(content, "session_key", "AAAA");
	sent = FALSE;
	matrix_crypto_machine_send_olm_async_internal(bob->machine, targets, "m.forwarded_room_key", content,
	                                              on_olm_sent, &sent);
	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (!sent)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	e2ee_settle_one(bob);

	warnings = alice->warnings;
	g_assert_cmpuint(rehydrate(alice, &error), ==, 0);
	g_assert_no_error(error);
	g_assert_cmpuint(alice->warnings, >, warnings);
	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);

	g_test_add_func("/e2ee/dehydrated/rehydrate-reads-offline-message", test_rehydrate_reads_offline_message);
	g_test_add_func("/e2ee/dehydrated/sender-unanswered", test_rehydrate_sender_unanswered);
	g_test_add_func("/e2ee/dehydrated/too-many-unanswered", test_rehydrate_too_many_unanswered);
	g_test_add_func("/e2ee/dehydrated/rehydrate-none", test_rehydrate_none);
	g_test_add_func("/e2ee/dehydrated/create-preconditions", test_create_preconditions);
	g_test_add_func("/e2ee/dehydrated/rehydrate-tampered", test_rehydrate_tampered);
	g_test_add_func("/e2ee/dehydrated/uncross-signed-never-shared", test_uncross_signed_never_shared);
	g_test_add_func("/e2ee/dehydrated/create-then-stop", test_create_then_stop);
	g_test_add_func("/e2ee/dehydrated/create-key-not-stored", test_create_key_not_stored);
	g_test_add_func("/e2ee/dehydrated/rotation-failed", test_rotation_failed);
	g_test_add_func("/e2ee/dehydrated/rotation", test_rotation);
	g_test_add_func("/e2ee/dehydrated/delete", test_delete);
	g_test_add_func("/e2ee/dehydrated/rehydrate-only-room-keys", test_rehydrate_only_room_keys);

	return g_test_run();
}
