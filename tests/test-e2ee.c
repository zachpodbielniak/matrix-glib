/* test-e2ee.c - the E2EE machine: keys, devices, Olm, Megolm, policy, replay, forwarding, persistence
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Several in-process devices talk through the stateful mock homeserver
 * in mock-e2ee.c; every crypto operation is real (vodozemac).
 */

#include "mock-e2ee.c"
#include "store/matrix-store-writer-private.h"

#include <orm.h>

/* ── Fixture: alice and bob, one device each, in one encrypted room ──── */

typedef struct
{
	MockE2ee   *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
} Pair;

static void
pair_setup(
	Pair    *p,
	gboolean verified
){
	static const gchar *const members[] = { E2EE_USER_A, E2EE_USER_B, NULL };

	p->server = mock_e2ee_new();
	p->alice = e2ee_device_new(p->server, E2EE_USER_A, "ALICE1");
	p->bob = e2ee_device_new(p->server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(p->server, E2EE_ROOM, members);
	e2ee_sync(p->alice);
	e2ee_sync(p->bob);
	e2ee_settle(p->alice, p->bob, NULL);
	if (verified)
	{
		e2ee_trust(p->alice, p->bob);
		e2ee_trust(p->bob, p->alice);
	}
}

static void
pair_teardown(
	Pair *p
){
	e2ee_device_free(p->alice);
	e2ee_device_free(p->bob);
	mock_e2ee_free(p->server);
}

/*
 * A server that does not answer a device query says nothing about its
 * users' devices: they stay outdated, a room key from one of them is
 * held, and it is read once the server answers.  They used to pass for
 * users without devices, and the key was dropped for good.
 */
static void
test_query_failures(void)
{
	static const gchar *const members[] = { E2EE_USER_A, E2EE_USER_B, NULL };
	Pair p;
	MatrixUserDevices *user;
	g_autoptr(MatrixEvent) event = NULL;
	gint64 wait;

	p.server = mock_e2ee_new();
	p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
	p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(p.server, E2EE_ROOM, members);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	e2ee_trust(p.bob, p.alice);
	p.server->query_failing = E2EE_USER_B;
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	user = matrix_crypto_machine_lookup_user_internal(p.alice->machine, E2EE_USER_B);
	g_assert_nonnull(user);
	g_assert_true(user->outdated);
	g_assert_cmpuint(user->query_failures, ==, 1);
	wait = user->query_retry_us;
	g_assert_cmpint(wait, >, g_get_monotonic_time());

	/* not asked again with every batch */
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, NULL);
	g_assert_cmpuint(user->query_failures, ==, 1);

	send_text(p.bob, "hello");
	e2ee_settle(p.alice, p.bob, NULL);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), >=, 1);
	g_assert_cmpuint(p.alice->warnings, ==, 0);

	/* the server is back and the wait over */
	p.server->query_failing = NULL;
	user->query_retry_us = 0;
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_false(user->outdated);
	g_assert_cmpuint(user->query_failures, ==, 0);
	g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), ==, 0);
	event = last_event(p.alice);
	g_assert_cmpstr(body_of_decrypted(event), ==, "hello");
	pair_teardown(&p);
}

/*
 * A store used again by another device (a new login) starts with a new
 * account and without the old one's Olm and outbound sessions, now and
 * after a restart: messages sent with those were refused by everyone.
 * What it could read before it still reads.
 */
static void
test_persistence_other_device(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autofree gchar *old_key = NULL;
	guint inbound;
	guint i;

	pair_setup(&p, TRUE);
	send_text(p.alice, "from the old device");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(g_hash_table_size(p.alice->machine->olm), >, 0);
	g_assert_cmpuint(g_hash_table_size(p.alice->machine->outbound), >, 0);
	inbound = g_hash_table_size(p.alice->machine->inbound);
	g_assert_cmpuint(inbound, >, 0);
	old_key = g_strdup(matrix_crypto_machine_get_curve25519_key(p.alice->machine));
	e2ee_device_stop(p.alice);

	g_free(p.alice->device_id);
	p.alice->device_id = g_strdup("ALICE2");
	g_free(p.alice->token);
	p.alice->token = g_strdup("tok-ALICE2");
	g_hash_table_replace(p.server->tokens, g_strdup(p.alice->token), e2ee_pair(E2EE_USER_A, "ALICE2"));
	for (i = 0; i < 2; i++)
	{
		e2ee_device_start(p.alice);
		g_assert_cmpstr(matrix_crypto_machine_get_curve25519_key(p.alice->machine), !=, old_key);
		g_assert_cmpuint(g_hash_table_size(p.alice->machine->olm), ==, 0);
		g_assert_cmpuint(g_hash_table_size(p.alice->machine->outbound), ==, 0);
		g_assert_cmpuint(g_hash_table_size(p.alice->machine->inbound), ==, inbound);
		if (i == 0)
			e2ee_device_stop(p.alice);
	}

	e2ee_sync(p.alice);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	e2ee_trust(p.alice, p.bob);
	send_text(p.alice, "from the new one");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(event), ==, "from the new one");
	pair_teardown(&p);
}

/* ── Keys ────────────────────────────────────────────────────────────── */

/*
 * Restarts never pile up one-time keys: a session that starts tops up
 * from the count the server reports, not from an assumed zero.  (Each
 * start used to add a batch nobody claimed, until the server refused
 * the upload, past its per-device maximum, and encryption could not
 * start at all.)
 */
static void
test_keys_restart_no_pileup(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	JsonObject *otks;
	guint first;
	guint i;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_sync(alice);
	otks = json_object_get_object_member(server->otks, E2EE_USER_A "|ALICE1");
	first = json_object_get_size(otks);
	g_assert_cmpuint(first, >=, 25);
	for (i = 0; i < 6; i++)
	{
		e2ee_device_stop(alice);
		e2ee_device_start(alice);
		e2ee_sync(alice);
		e2ee_settle(alice, NULL);
		otks = json_object_get_object_member(server->otks, E2EE_USER_A "|ALICE1");
		g_assert_cmpuint(json_object_get_size(otks), ==, first);
	}
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

static void
test_keys_upload(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	JsonObject *keys;
	JsonObject *otks;
	MatrixCryptoProvider *provider;
	g_autofree gchar *canonical = NULL;
	g_autoptr(GBytes) message = NULL;
	g_autoptr(GError) error = NULL;
	GList *ids;
	GList *l;
	const gchar *signature;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	provider = matrix_crypto_provider_get_default();

	/* Device keys: right ids, both keys, self-signed. */
	keys = json_object_get_object_member(json_object_get_object_member(server->device_keys, E2EE_USER_A), "ALICE1");
	g_assert_cmpstr(json_object_get_string_member(keys, "user_id"), ==, E2EE_USER_A);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(keys, "keys"), "ed25519:ALICE1"), ==,
	                matrix_crypto_machine_get_ed25519_key(alice->machine));
	canonical = matrix_canonical_json_signable(keys, &error);
	message = g_bytes_new(canonical, strlen(canonical));
	signature = json_object_get_string_member(json_object_get_object_member(
		json_object_get_object_member(keys, "signatures"), E2EE_USER_A), "ed25519:ALICE1");
	g_assert_true(matrix_crypto_provider_ed25519_verify(provider, matrix_crypto_machine_get_ed25519_key(alice->machine),
	                                                    message, signature, &error));
	g_assert_no_error(error);

	/* One-time keys: half of the account's capacity, each signed. */
	otks = json_object_get_object_member(server->otks, E2EE_USER_A "|ALICE1");
	g_assert_cmpuint(json_object_get_size(otks), >=, 25);
	ids = json_object_get_members(otks);
	for (l = ids; l != NULL; l = l->next)
	{
		JsonObject *otk;
		g_autofree gchar *c = NULL;
		g_autoptr(GBytes) m = NULL;

		g_assert_true(g_str_has_prefix(l->data, "signed_curve25519:"));
		otk = json_object_get_object_member(otks, l->data);
		c = matrix_canonical_json_signable(otk, NULL);
		m = g_bytes_new(c, strlen(c));
		g_assert_true(matrix_crypto_provider_ed25519_verify(
			provider, matrix_crypto_machine_get_ed25519_key(alice->machine), m,
			json_object_get_string_member(json_object_get_object_member(
				json_object_get_object_member(otk, "signatures"), E2EE_USER_A), "ed25519:ALICE1"), NULL));
	}
	g_list_free(ids);
	g_assert_true(json_object_has_member(server->fallbacks, E2EE_USER_A "|ALICE1"));

	/* Replenish: the server reports few keys left. */
	{
		JsonObject *pool;
		GList *all;
		guint before;

		pool = json_object_get_object_member(server->otks, E2EE_USER_A "|ALICE1");
		all = json_object_get_members(pool);
		for (l = all; l != NULL && l->next != NULL && l->next->next != NULL; l = l->next)
			json_object_remove_member(pool, l->data);
		g_list_free(all);
		before = mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/upload");
		/* The fallback key was used, too. */
		json_object_remove_member(server->fallbacks, E2EE_USER_A "|ALICE1");
		e2ee_sync(alice);
		e2ee_settle_one(alice);
		g_assert_cmpuint(mock_homeserver_count(server->mock, "/_matrix/client/v3/keys/upload"), ==, before + 1);
		g_assert_cmpuint(json_object_get_size(json_object_get_object_member(server->otks, E2EE_USER_A "|ALICE1")),
		                 >=, 25);
		g_assert_true(json_object_has_member(server->fallbacks, E2EE_USER_A "|ALICE1"));
	}
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* holds the key upload it is given (the test answers it later) */
static void
hold_request(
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

/* refuses a key upload and remembers the fallback keys it carried */
static void
refuse_upload(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	g_autoptr(JsonObject) body = e2ee_parse(request->body);
	GPtrArray *seen = user_data;

	(void)mock;
	g_assert_true(json_object_has_member(body, "fallback_keys"));
	g_ptr_array_add(seen, matrix_json_object_to_string(json_object_get_object_member(body, "fallback_keys")));
	e2ee_reply_text(msg, 400, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"not now\"}");
}

/* The fallback key of an upload that failed is the one sent again, so
 * the account still has the private half of the one on the server. */
static void
test_keys_fallback_retried(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GPtrArray) seen = g_ptr_array_new_with_free_func(g_free);
	JsonObject *mine;
	GList *ids;
	guint i;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	json_object_remove_member(server->fallbacks, E2EE_USER_A "|ALICE1");
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/keys/upload", refuse_upload, seen);
	for (i = 0; i < 3; i++)
	{
		g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*key upload failed*");
		e2ee_sync(alice);
		e2ee_settle_one(alice);
		g_test_assert_expected_messages();
	}
	g_assert_cmpuint(seen->len, ==, 3);
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/keys/upload", h_keys_upload, server);
	e2ee_sync(alice);
	e2ee_settle_one(alice);
	g_assert_true(json_object_has_member(server->fallbacks, E2EE_USER_A "|ALICE1"));
	mine = json_object_get_object_member(server->fallbacks, E2EE_USER_A "|ALICE1");
	ids = json_object_get_members(mine);
	g_assert_cmpuint(g_list_length(ids), ==, 1);
	for (i = 0; i < seen->len; i++)
		g_assert_nonnull(strstr(g_ptr_array_index(seen, i), ids->data));
	g_list_free(ids);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/*
 * test_keys_upload_stopped:
 *
 * A key upload in flight when the machine is stopped is cancelled and
 * ends quietly: no warning (warnings abort tests), even once the server
 * answers.  (A stopped account's upload used to go on holding the
 * machine and, with the server gone, warn "key upload failed".)
 */
static void
test_keys_upload_stopped(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	SoupServerMessage *held = NULL;
	gint64 until;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	/* the fallback key used: the next sync uploads a new one, held */
	json_object_remove_member(server->fallbacks, E2EE_USER_A "|ALICE1");
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/keys/upload", hold_request, &held);
	e2ee_sync(alice);
	until = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
	while (held == NULL && g_get_monotonic_time() < until)
		g_main_context_iteration(NULL, TRUE);
	g_assert_nonnull(held);

	matrix_crypto_machine_stop(alice->machine);
	matrix_crypto_machine_stop(alice->machine);   /* twice: harmless */
	e2ee_device_stop(alice);
	/* the server answers after all: nobody is listening any more */
	soup_server_message_set_status(held, 500, NULL);
	soup_server_message_unpause(held);
	g_clear_object(&held);
	until = g_get_monotonic_time() + 300 * 1000;
	while (g_get_monotonic_time() < until)
		g_main_context_iteration(NULL, FALSE);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* ── Megolm end to end ───────────────────────────────────────────────── */

static void
test_megolm_end_to_end(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEvent) own = NULL;
	const MockRequest *sent;

	pair_setup(&p, TRUE);
	send_text(p.alice, "hello bob");

	/* Only ciphertext left the device. */
	sent = mock_homeserver_last(p.server->mock, NULL);
	(void)sent;
	g_assert_cmpuint(json_object_get_size(p.server->inbox), >, 0);

	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(event), ==, "hello bob");
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
	                MATRIX_EVENT_VERIFICATION_VERIFIED);
	g_assert_cmpstr(matrix_encrypted_event_get_sender_device_id(MATRIX_ENCRYPTED_EVENT(event)), ==, "ALICE1");

	/* Alice reads her own message back. */
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	own = last_event(p.alice);
	g_assert_cmpstr(body_of_decrypted(own), ==, "hello bob");
	pair_teardown(&p);
}

/* What a helper gets reads the messages to come, not the ones before. */
static void
test_megolm_export_next(void)
{
	Pair p;
	g_autoptr(MatrixEvent) first = NULL;
	g_autoptr(MatrixEvent) second = NULL;
	g_autoptr(MatrixMegolmInboundSession) session = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) plain = NULL;
	const gchar *session_id;
	guint32 index = 0;
	gchar *key;

	pair_setup(&p, TRUE);
	send_text(p.alice, "before");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	first = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(first), ==, "before");
	session_id = matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(first));

	g_assert_null(matrix_crypto_machine_export_next_room_key(p.bob->machine, "!other:mock.test", session_id, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
	g_clear_error(&error);
	key = matrix_crypto_machine_export_next_room_key(p.bob->machine, E2EE_ROOM, session_id, &error);
	g_assert_no_error(error);
	session = matrix_crypto_provider_import_megolm_inbound_session(matrix_crypto_provider_get_default(), key, &error);
	g_assert_no_error(error);
	matrix_secure_free_string(key);

	send_text(p.alice, "after");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	second = last_event(p.bob);
	g_assert_cmpstr(matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(second)), ==, session_id);
	plain = matrix_megolm_inbound_session_decrypt(session,
		matrix_encrypted_event_get_ciphertext(MATRIX_ENCRYPTED_EVENT(second)), &index, &error);
	g_assert_no_error(error);
	g_assert_nonnull(g_strstr_len(g_bytes_get_data(plain, NULL), (gssize)g_bytes_get_size(plain), "after"));
	g_assert_null(matrix_megolm_inbound_session_decrypt(session,
		matrix_encrypted_event_get_ciphertext(MATRIX_ENCRYPTED_EVENT(first)), &index, &error));
	g_assert_nonnull(error);
	pair_teardown(&p);
}

/* A key that no message was read with has no "next" message: nothing is
 * exported, not everything.  Where reading stopped survives a restart. */
static void
test_megolm_export_next_unread(void)
{
	Pair p;
	g_autoptr(MatrixEvent) first = NULL;
	g_autoptr(MatrixMegolmInboundSession) session = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *session_id;
	guint32 index = 0;
	gchar *key;

	pair_setup(&p, TRUE);
	send_text(p.alice, "before");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	first = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(first), ==, "before");
	session_id = matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(first));

	/* the new process knows from its store what was read */
	e2ee_device_stop(p.bob);
	e2ee_device_start(p.bob);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	key = matrix_crypto_machine_export_next_room_key(p.bob->machine, E2EE_ROOM, session_id, &error);
	g_assert_no_error(error);
	session = matrix_crypto_provider_import_megolm_inbound_session(matrix_crypto_provider_get_default(), key, &error);
	g_assert_no_error(error);
	matrix_secure_free_string(key);
	plain = matrix_megolm_inbound_session_decrypt(session,
		matrix_encrypted_event_get_ciphertext(MATRIX_ENCRYPTED_EVENT(first)), &index, &error);
	g_assert_null(plain);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX);
	g_clear_error(&error);

	/* as after a restore of the key backup: the key, and nothing read */
	g_assert_true(g_hash_table_remove(p.bob->machine->replay_max, session_id));
	key = matrix_crypto_machine_export_next_room_key(p.bob->machine, E2EE_ROOM, session_id, &error);
	g_assert_null(key);
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND);
	pair_teardown(&p);
}

/* Waits for an echo to be sent. */
static void
wait_sent(
	MatrixEvent *echo
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_event_get_send_state(echo) != MATRIX_SEND_STATE_SENT)
	{
		g_assert_cmpint(matrix_event_get_send_state(echo), !=, MATRIX_SEND_STATE_FAILED);
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* The newest event the server holds for the room. */
static JsonObject *
server_last_event(
	MockE2ee *server
){
	JsonArray *events;

	events = json_object_get_array_member(json_object_get_object_member(server->rooms, E2EE_ROOM), "events");
	return json_array_get_object_element(events, json_array_get_length(events) - 1);
}

/* An m.room.encrypted MatrixEvent rebuilt from @event with overrides. */
static MatrixEncryptedEvent *
rebuilt(
	MatrixEvent *event,
	const gchar *room_id,
	const gchar *event_id,
	gint64       ts
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonObject) object = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;
	MatrixEvent *out;

	json = matrix_event_to_json_string(event);
	object = e2ee_parse(json);
	json_object_set_string_member(object, "room_id", room_id);
	json_object_set_string_member(object, "event_id", event_id);
	json_object_set_int_member(object, "origin_server_ts", ts);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, object);
	out = matrix_event_new_from_json(node, room_id, &error);
	g_assert_no_error(error);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(out));
	return MATRIX_ENCRYPTED_EVENT(out);
}

/* ── Device key checks ───────────────────────────────────────────────── */

/* Signed device keys for a fresh Olm account (the "device"). */
static JsonObject *
signed_device_keys(
	MatrixOlmAccount *account,
	const gchar      *user_id,
	const gchar      *device_id,
	const gchar      *listed_user,
	const gchar      *listed_device
){
	JsonObject *keys;
	JsonObject *map;
	g_autofree gchar *ed = NULL;
	g_autofree gchar *curve = NULL;
	g_autofree gchar *ed_id = NULL;
	g_autofree gchar *curve_id = NULL;
	g_autofree gchar *canonical = NULL;
	g_autofree gchar *signature = NULL;
	JsonObject *signatures;
	JsonObject *mine;

	ed = matrix_olm_account_get_ed25519_key(account);
	curve = matrix_olm_account_get_curve25519_key(account);
	keys = json_object_new();
	json_object_set_string_member(keys, "user_id", listed_user);
	json_object_set_string_member(keys, "device_id", listed_device);
	map = json_object_new();
	ed_id = g_strconcat("ed25519:", device_id, NULL);
	curve_id = g_strconcat("curve25519:", device_id, NULL);
	json_object_set_string_member(map, ed_id, ed);
	json_object_set_string_member(map, curve_id, curve);
	json_object_set_object_member(keys, "keys", map);
	canonical = matrix_canonical_json_signable(keys, NULL);
	signature = matrix_olm_account_sign(account, canonical, NULL);
	signatures = json_object_new();
	mine = json_object_new();
	json_object_set_string_member(mine, ed_id, signature);
	json_object_set_object_member(signatures, user_id, mine);
	json_object_set_object_member(keys, "signatures", signatures);
	return keys;
}

/* Feeds a keys/query response listing @keys as @user's @device_id. */
static void
feed_query(
	E2eeDevice  *device,
	const gchar *user,
	const gchar *device_id,
	JsonObject  *keys
){
	g_autoptr(JsonObject) response = NULL;
	JsonObject *users;
	JsonObject *devices;

	response = json_object_new();
	users = json_object_new();
	devices = json_object_new();
	json_object_set_object_member(devices, device_id, keys);
	json_object_set_object_member(users, user, devices);
	json_object_set_object_member(response, "device_keys", users);
	g_assert_true(matrix_crypto_machine_process_keys_query_internal(device->machine, response, NULL));
}

static void
test_device_signature_checks(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	MatrixCryptoProvider *provider;
	g_autoptr(MatrixOlmAccount) account = NULL;
	g_autoptr(MatrixOlmAccount) replacement = NULL;
	JsonObject *keys;
	MatrixDevice *device;
	const gchar *users[] = { E2EE_USER_B, NULL };
	guint warnings;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	provider = matrix_crypto_provider_get_default();
	account = matrix_crypto_provider_create_account(provider, NULL);
	matrix_crypto_machine_track_users_internal(alice->machine, users);

	/* Tampered after signing: refused. */
	warnings = alice->warnings;
	keys = signed_device_keys(account, E2EE_USER_B, "BOB1", E2EE_USER_B, "BOB1");
	json_object_set_string_member(json_object_get_object_member(keys, "keys"), "curve25519:BOB1",
	                              "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	feed_query(alice, E2EE_USER_B, "BOB1", keys);
	g_assert_null(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B, "BOB1"));
	g_assert_cmpuint(alice->warnings, >, warnings);

	/* Listed under another device id: refused. */
	warnings = alice->warnings;
	keys = signed_device_keys(account, E2EE_USER_B, "BOB1", E2EE_USER_B, "BOB1");
	feed_query(alice, E2EE_USER_B, "OTHER", keys);
	g_assert_null(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B, "OTHER"));
	g_assert_cmpuint(alice->warnings, >, warnings);

	/* Naming another user: refused. */
	warnings = alice->warnings;
	keys = signed_device_keys(account, E2EE_USER_B, "BOB1", "@carol:example.org", "BOB1");
	feed_query(alice, E2EE_USER_B, "BOB1", keys);
	g_assert_null(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B, "BOB1"));
	g_assert_cmpuint(alice->warnings, >, warnings);

	/* Missing signature: refused. */
	keys = signed_device_keys(account, E2EE_USER_B, "BOB1", E2EE_USER_B, "BOB1");
	json_object_remove_member(keys, "signatures");
	feed_query(alice, E2EE_USER_B, "BOB1", keys);
	g_assert_null(matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B, "BOB1"));

	/* Correct: accepted. */
	keys = signed_device_keys(account, E2EE_USER_B, "BOB1", E2EE_USER_B, "BOB1");
	feed_query(alice, E2EE_USER_B, "BOB1", keys);
	device = matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B, "BOB1");
	g_assert_nonnull(device);
	g_assert_false(matrix_device_is_verified(device));
	g_assert_true(matrix_crypto_machine_set_device_local_trust(alice->machine, E2EE_USER_B, "BOB1",
	                                                           MATRIX_DEVICE_LOCAL_TRUST_VERIFIED, NULL));
	g_assert_true(matrix_device_is_verified(device));

	/* Same device id, new identity keys: a new, unverified device. */
	warnings = alice->warnings;
	replacement = matrix_crypto_provider_create_account(provider, NULL);
	keys = signed_device_keys(replacement, E2EE_USER_B, "BOB1", E2EE_USER_B, "BOB1");
	feed_query(alice, E2EE_USER_B, "BOB1", keys);
	device = matrix_crypto_machine_get_device(alice->machine, E2EE_USER_B, "BOB1");
	g_assert_nonnull(device);
	g_assert_false(matrix_device_is_verified(device));
	g_assert_cmpint(matrix_device_get_local_trust(device), ==, MATRIX_DEVICE_LOCAL_TRUST_UNSET);
	g_assert_cmpuint(alice->warnings, >, warnings);

	/* A device that disappears from the list is deleted. */
	{
		g_autoptr(JsonObject) response = NULL;
		JsonObject *users_obj;

		response = json_object_new();
		users_obj = json_object_new();
		json_object_set_object_member(users_obj, E2EE_USER_B, json_object_new());
		json_object_set_object_member(response, "device_keys", users_obj);
		g_assert_true(matrix_crypto_machine_process_keys_query_internal(alice->machine, response, NULL));
		g_assert_true(matrix_device_is_deleted(device));
	}
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* ── Olm ─────────────────────────────────────────────────────────────── */

static void
store_bool_result(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	*(gboolean *)user_data = matrix_crypto_machine_send_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result,
	                                                                        &error) ? 1 : 2;
}

/* Sends a benign Olm message so a session exists. */
static void
establish_olm(
	E2eeDevice *from,
	E2eeDevice *to
){
	g_autoptr(GPtrArray) devices = NULL;
	g_autoptr(JsonObject) content = NULL;
	gboolean done;

	devices = g_ptr_array_new();
	g_ptr_array_add(devices, matrix_crypto_machine_get_device(from->machine, to->user_id, to->device_id));
	g_assert_nonnull(g_ptr_array_index(devices, 0));
	content = json_object_new();
	done = 0;
	matrix_crypto_machine_send_olm_async_internal(from->machine, devices, "m.dummy", content, store_bool_result,
	                                              &done);
	while (done == 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpint(done, ==, 1);
	e2ee_sync(to);
	e2ee_settle(from, to, NULL);
}

/* A valid room key for a fresh outbound session; returns its id. */
static JsonObject *
fresh_room_key(
	gchar **session_id
){
	g_autoptr(MatrixMegolmSession) session = NULL;
	JsonObject *content;
	gchar *key;

	session = matrix_crypto_provider_create_megolm_session(matrix_crypto_provider_get_default(), NULL);
	*session_id = matrix_megolm_session_get_session_id(session);
	key = matrix_megolm_session_get_session_key(session, NULL);
	content = json_object_new();
	json_object_set_string_member(content, "algorithm", "m.megolm.v1.aes-sha2");
	json_object_set_string_member(content, "room_id", E2EE_ROOM);
	json_object_set_string_member(content, "session_id", *session_id);
	json_object_set_string_member(content, "session_key", key);
	matrix_secure_free_string(key);
	return content;
}

/* Olm-encrypts an arbitrary payload from @from to @to with the existing
 * session and delivers it as a to-device event from @envelope_sender. */
static void
deliver_crafted(
	E2eeDevice  *from,
	E2eeDevice  *to,
	JsonObject  *payload,
	const gchar *envelope_sender
){
	g_autoptr(JsonObject) event = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autofree gchar *json = NULL;
	g_autofree gchar *body = NULL;
	JsonObject *content;
	JsonObject *ciphertext;
	JsonObject *entry;
	GPtrArray *list;
	MatrixOlmEntry *olm;
	guint type;

	list = g_hash_table_lookup(from->machine->olm, matrix_crypto_machine_get_curve25519_key(to->machine));
	g_assert_nonnull(list);
	olm = g_ptr_array_index(list, 0);
	json = matrix_json_object_to_string(payload);
	plaintext = g_bytes_new(json, strlen(json));
	body = matrix_olm_session_encrypt(olm->session, plaintext, &type, NULL);
	g_assert_nonnull(body);
	content = json_object_new();
	json_object_set_string_member(content, "algorithm", "m.olm.v1.curve25519-aes-sha2");
	json_object_set_string_member(content, "sender_key", matrix_crypto_machine_get_curve25519_key(from->machine));
	ciphertext = json_object_new();
	entry = json_object_new();
	json_object_set_int_member(entry, "type", type);
	json_object_set_string_member(entry, "body", body);
	json_object_set_object_member(ciphertext, matrix_crypto_machine_get_curve25519_key(to->machine), entry);
	json_object_set_object_member(content, "ciphertext", ciphertext);
	event = json_object_new();
	json_object_set_string_member(event, "type", "m.room.encrypted");
	json_object_set_string_member(event, "sender", envelope_sender);
	json_object_set_object_member(event, "content", content);
	matrix_crypto_machine_handle_to_device_internal(to->machine, event);
}

/* A correct Olm payload from @from to @to carrying @content. */
static JsonObject *
payload_for(
	E2eeDevice  *from,
	E2eeDevice  *to,
	const gchar *type,
	JsonObject  *content
){
	JsonObject *payload;
	JsonObject *keys;

	payload = json_object_new();
	json_object_set_string_member(payload, "type", type);
	json_object_set_object_member(payload, "content", content);
	json_object_set_string_member(payload, "sender", from->user_id);
	json_object_set_string_member(payload, "recipient", to->user_id);
	keys = json_object_new();
	json_object_set_string_member(keys, "ed25519", matrix_crypto_machine_get_ed25519_key(to->machine));
	json_object_set_object_member(payload, "recipient_keys", keys);
	keys = json_object_new();
	json_object_set_string_member(keys, "ed25519", matrix_crypto_machine_get_ed25519_key(from->machine));
	json_object_set_object_member(payload, "keys", keys);
	return payload;
}

/* Olm sessions @device has stored. */
static guint
stored_olm_count(
	E2eeDevice *device
){
	g_auto(GStrv) ids = NULL;

	ids = matrix_store_list_pickle_ids(device->store, MATRIX_E2EE_KIND_OLM, NULL);
	return ids != NULL ? g_strv_length(ids) : 0;
}

/* Payloads @device has stored until they are acted on. */
static guint
stored_held_count(
	E2eeDevice *device
){
	g_auto(GStrv) ids = NULL;

	ids = matrix_store_list_pickle_ids(device->store, MATRIX_E2EE_KIND_HELD, NULL);
	return ids != NULL ? g_strv_length(ids) : 0;
}

/*
 * Sends @to one pre-key Olm message from a brand new account (a device
 * nobody has ever listed) whose payload claims @claimed_sender, using a
 * fresh one-time key of @to's.
 */
static void
deliver_prekey_from_stranger(
	E2eeDevice  *to,
	const gchar *claimed_sender
){
	g_autoptr(MatrixOlmAccount) stranger = NULL;
	g_autoptr(MatrixOlmSession) session = NULL;
	g_autoptr(GHashTable) otks = NULL;
	g_autoptr(JsonObject) payload = NULL;
	g_autoptr(JsonObject) event = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *json = NULL;
	g_autofree gchar *body = NULL;
	g_autofree gchar *curve = NULL;
	g_autofree gchar *ed25519 = NULL;
	JsonObject *content;
	JsonObject *ciphertext;
	JsonObject *entry;
	JsonObject *keys;
	GHashTableIter iter;
	gpointer otk;
	guint type;

	stranger = matrix_crypto_provider_create_account(to->machine->provider, &error);
	g_assert_no_error(error);
	curve = matrix_olm_account_get_curve25519_key(stranger);
	ed25519 = matrix_olm_account_get_ed25519_key(stranger);
	g_assert_true(matrix_olm_account_generate_one_time_keys(to->machine->account, 1, &error));
	otks = matrix_olm_account_get_one_time_keys(to->machine->account, &error);
	g_assert_no_error(error);
	g_hash_table_iter_init(&iter, otks);
	g_assert_true(g_hash_table_iter_next(&iter, NULL, &otk));
	session = matrix_olm_account_create_outbound_session(stranger, matrix_crypto_machine_get_curve25519_key(to->machine),
	                                                     otk, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_olm_account_mark_keys_as_published(to->machine->account, &error));

	payload = json_object_new();
	json_object_set_string_member(payload, "type", "m.dummy");
	json_object_set_object_member(payload, "content", json_object_new());
	json_object_set_string_member(payload, "sender", claimed_sender);
	json_object_set_string_member(payload, "recipient", to->user_id);
	keys = json_object_new();
	json_object_set_string_member(keys, "ed25519", matrix_crypto_machine_get_ed25519_key(to->machine));
	json_object_set_object_member(payload, "recipient_keys", keys);
	keys = json_object_new();
	json_object_set_string_member(keys, "ed25519", ed25519);
	json_object_set_object_member(payload, "keys", keys);
	json = matrix_json_object_to_string(payload);
	plaintext = g_bytes_new(json, strlen(json));
	body = matrix_olm_session_encrypt(session, plaintext, &type, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(type, ==, 0);

	content = json_object_new();
	json_object_set_string_member(content, "algorithm", "m.olm.v1.curve25519-aes-sha2");
	json_object_set_string_member(content, "sender_key", curve);
	ciphertext = json_object_new();
	entry = json_object_new();
	json_object_set_int_member(entry, "type", type);
	json_object_set_string_member(entry, "body", body);
	json_object_set_object_member(ciphertext, matrix_crypto_machine_get_curve25519_key(to->machine), entry);
	json_object_set_object_member(content, "ciphertext", ciphertext);
	event = json_object_new();
	json_object_set_string_member(event, "type", "m.room.encrypted");
	json_object_set_string_member(event, "sender", claimed_sender);
	json_object_set_object_member(event, "content", content);
	matrix_crypto_machine_handle_to_device_internal(to->machine, event);
}

/*
 * #831 item 4: every pre-key message made and stored a new inbound
 * session before anything said who sent it, and the sender key in the
 * envelope is the sender's word -- so pre-key messages under made-up
 * keys grew the session table and the store without bound.  A session
 * from a key no known device has is now provisional: never among the
 * stored sessions, at most MATRIX_E2EE_MAX_PROVISIONAL_OLM sender keys of
 * them, and dropped with everything stored for it when a list fetched
 * after the message shows no such device and
 * MATRIX_E2EE_HELD_UNLISTED_MS pass (that list may have been an old
 * copy).  However many there are, one
 * user's list is not asked for more than once per
 * MATRIX_E2EE_QUERY_RETRY_US.
 */
static void
test_olm_prekey_flood_bounded(void)
{
	Pair p;
	guint sessions;
	guint stored;
	guint warnings;
	guint queries;
	guint i;

	pair_setup(&p, TRUE);
	establish_olm(p.alice, p.bob);
	sessions = g_hash_table_size(p.bob->machine->olm);
	stored = stored_olm_count(p.bob);
	g_assert_cmpuint(stored, >=, 1);

	/* Claiming a user whose device list is known and up to date: it is
	 * asked for again, once, and the device is not on it, so the session
	 * goes with the message a few minutes later. */
	warnings = p.bob->warnings;
	queries = mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query");
	deliver_prekey_from_stranger(p.bob, E2EE_USER_A);
	g_assert_cmpuint(stored_held_count(p.bob), ==, 1);
	matrix_crypto_machine_after_sync_internal(p.bob->machine);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(p.bob->warnings, ==, warnings);
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_HELD_UNLISTED_MS * 1000;
	matrix_crypto_machine_after_sync_internal(p.bob->machine);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(p.bob->warnings, ==, warnings + 1);
	g_assert_cmpuint(g_hash_table_size(p.bob->machine->olm), ==, sessions);
	g_assert_cmpuint(stored_olm_count(p.bob), ==, stored);
	g_assert_cmpuint(stored_held_count(p.bob), ==, 0);
	for (i = 0; i < 16; i++)
	{
		deliver_prekey_from_stranger(p.bob, E2EE_USER_A);
		matrix_crypto_machine_after_sync_internal(p.bob->machine);
		e2ee_settle(p.alice, p.bob, NULL);
	}
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query"), ==, queries + 2);
	g_assert_cmpuint(stored_olm_count(p.bob), ==, stored);
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_QUERY_RETRY_US;
	matrix_crypto_machine_after_sync_internal(p.bob->machine);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query"), ==, queries + 3);
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_HELD_UNLISTED_MS * 1000;
	matrix_crypto_machine_after_sync_internal(p.bob->machine);
	g_assert_cmpuint(g_hash_table_size(p.bob->machine->olm), ==, sessions);
	g_assert_cmpuint(stored_held_count(p.bob), ==, 0);

	/* Claiming a user nobody knows yet (the payload is held): bounded,
	 * and never among the stored sessions. */
	for (i = 0; i < MATRIX_E2EE_MAX_PROVISIONAL_OLM + 16; i++)
		deliver_prekey_from_stranger(p.bob, "@mallory:example.org");
	g_assert_cmpuint(g_hash_table_size(p.bob->machine->olm), <=, sessions + MATRIX_E2EE_MAX_PROVISIONAL_OLM);
	g_assert_cmpuint(stored_olm_count(p.bob), ==, stored);
	for (i = 0; i < MATRIX_E2EE_MAX_PENDING_TO_DEVICE; i++)
		deliver_prekey_from_stranger(p.bob, "@mallory:example.org");
	g_assert_cmpuint(stored_held_count(p.bob), <=, MATRIX_E2EE_MAX_PENDING_TO_DEVICE);
	g_assert_cmpuint(stored_olm_count(p.bob), ==, stored);

	matrix_e2ee_clock_skew_us = 0;
	pair_teardown(&p);
}

/* A clock set back behind the use of every session with a sender: the
 * new session is still the newest, not the one evicted. */
static void
test_olm_clock_set_back(void)
{
	Pair p;
	GPtrArray *list = NULL;
	g_autoptr(GHashTable) old = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	MatrixOlmEntry *newest;
	guint i;

	pair_setup(&p, TRUE);
	for (i = 0; i <= MATRIX_E2EE_MAX_OLM_PER_SENDER; i++)
	{
		/* alice forgets hers, so the next message starts another */
		g_hash_table_remove(p.alice->machine->olm, matrix_crypto_machine_get_curve25519_key(p.bob->machine));
		establish_olm(p.alice, p.bob);
		list = g_hash_table_lookup(p.bob->machine->olm, matrix_crypto_machine_get_curve25519_key(p.alice->machine));
		g_assert_nonnull(list);
		if (i + 1 == MATRIX_E2EE_MAX_OLM_PER_SENDER)
		{
			guint k;

			g_assert_cmpuint(list->len, ==, MATRIX_E2EE_MAX_OLM_PER_SENDER);
			for (k = 0; k < list->len; k++)
			{
				MatrixOlmEntry *entry = g_ptr_array_index(list, k);

				entry->last_used_ms += G_GINT64_CONSTANT(3600) * 1000;
				g_hash_table_add(old, g_strdup(entry->session_id));
			}
		}
	}
	g_assert_cmpuint(list->len, ==, MATRIX_E2EE_MAX_OLM_PER_SENDER);
	newest = g_ptr_array_index(list, 0);
	g_assert_false(g_hash_table_contains(old, newest->session_id));
	pair_teardown(&p);
}

/*
 * The other half of #831 item 4: a genuine new device whose payload is
 * held until its owner's devices are queried keeps its session, and the
 * session is stored once the payload is bound to the device.
 */
static void
test_olm_provisional_promoted(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	const gchar *users[] = { E2EE_USER_B, NULL };
	g_autoptr(GAsyncResult) result = NULL;
	g_autofree gchar *prefix = NULL;
	g_auto(GStrv) ids = NULL;
	gboolean found;
	guint i;

	server = mock_e2ee_new();
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	/* Alice knows Bob's device; Bob has never heard of Alice. */
	matrix_crypto_machine_query_keys_async(alice->machine, users, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_crypto_machine_get_device(bob->machine, E2EE_USER_A, "ALICE1"));

	establish_olm(alice, bob);
	g_assert_nonnull(matrix_crypto_machine_get_device(bob->machine, E2EE_USER_A, "ALICE1"));
	g_assert_cmpuint(g_queue_get_length(&bob->machine->olm_provisional), ==, 0);
	prefix = g_strconcat(matrix_crypto_machine_get_curve25519_key(alice->machine), "|", NULL);
	ids = matrix_store_list_pickle_ids(bob->store, MATRIX_E2EE_KIND_OLM, NULL);
	found = FALSE;
	for (i = 0; ids != NULL && ids[i] != NULL; i++)
		found = found || g_str_has_prefix(ids[i], prefix);
	g_assert_true(found);

	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

static void
test_olm_plaintext_checks(void)
{
	Pair p;
	guint i;

	pair_setup(&p, TRUE);
	establish_olm(p.alice, p.bob);

	/* 0: correct; 1..5: each binding broken. */
	for (i = 0; i <= 5; i++)
	{
		g_autoptr(JsonObject) payload = NULL;
		g_autofree gchar *session_id = NULL;
		JsonObject *content;
		const gchar *envelope;
		guint warnings;

		content = fresh_room_key(&session_id);
		payload = payload_for(p.alice, p.bob, "m.room_key", content);
		envelope = E2EE_USER_A;
		switch (i)
		{
		case 1: json_object_set_string_member(payload, "recipient", "@carol:example.org"); break;
		case 2:
			json_object_set_string_member(json_object_get_object_member(payload, "recipient_keys"), "ed25519",
			                              matrix_crypto_machine_get_ed25519_key(p.alice->machine));
			break;
		case 3:
			json_object_set_string_member(json_object_get_object_member(payload, "keys"), "ed25519",
			                              matrix_crypto_machine_get_ed25519_key(p.bob->machine));
			break;
		case 4: json_object_set_string_member(payload, "sender", "@mallory:example.org"); break;
		case 5: envelope = "@mallory:example.org"; break;
		default: break;
		}
		warnings = p.bob->warnings;
		deliver_crafted(p.alice, p.bob, payload, envelope);
		e2ee_settle(p.alice, p.bob, NULL);
		if (i == 0)
			g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id));
		else
		{
			g_assert_null(matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id));
			g_assert_cmpuint(p.bob->warnings, >, warnings);
		}
	}

	/* A plaintext m.room_key is never accepted. */
	{
		g_autoptr(JsonObject) event = NULL;
		g_autofree gchar *session_id = NULL;

		event = json_object_new();
		json_object_set_string_member(event, "type", "m.room_key");
		json_object_set_string_member(event, "sender", E2EE_USER_A);
		json_object_set_object_member(event, "content", fresh_room_key(&session_id));
		matrix_crypto_machine_handle_to_device_internal(p.bob->machine, event);
		g_assert_null(matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id));
	}
	pair_teardown(&p);
}

static void
test_olm_unwedge(void)
{
	Pair p;
	g_autoptr(JsonObject) event = NULL;
	JsonObject *content;
	JsonObject *ciphertext;
	JsonObject *entry;
	guint claims;

	pair_setup(&p, TRUE);
	establish_olm(p.alice, p.bob);

	/* A normal (type 1) message no session decrypts: bob starts a new
	 * session and sends m.dummy, once. */
	claims = mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/claim");
	content = json_object_new();
	json_object_set_string_member(content, "algorithm", "m.olm.v1.curve25519-aes-sha2");
	json_object_set_string_member(content, "sender_key", matrix_crypto_machine_get_curve25519_key(p.alice->machine));
	ciphertext = json_object_new();
	entry = json_object_new();
	json_object_set_int_member(entry, "type", 1);
	json_object_set_string_member(entry, "body", "AwogAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	json_object_set_object_member(ciphertext, matrix_crypto_machine_get_curve25519_key(p.bob->machine), entry);
	json_object_set_object_member(content, "ciphertext", ciphertext);
	event = json_object_new();
	json_object_set_string_member(event, "type", "m.room.encrypted");
	json_object_set_string_member(event, "sender", E2EE_USER_A);
	json_object_set_object_member(event, "content", content);
	matrix_crypto_machine_handle_to_device_internal(p.bob->machine, event);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/claim"), ==, claims + 1);
	/* Rate limited: a second failure does not claim again. */
	matrix_crypto_machine_handle_to_device_internal(p.bob->machine, event);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/claim"), ==, claims + 1);
	pair_teardown(&p);
}

/* ── Application to-device messages ──────────────────────────────────── */

typedef struct
{
	guint  count;
	gchar *sender;
	gchar *device_id;
	gchar *type;
	gchar *value;
} AppMessages;

static void
on_app_message(
	MatrixCryptoMachine *machine,
	const gchar         *sender,
	MatrixDevice        *device,
	const gchar         *event_type,
	JsonObject          *content,
	gpointer             user_data
){
	AppMessages *seen;

	seen = user_data;
	seen->count++;
	g_free(seen->sender);
	g_free(seen->device_id);
	g_free(seen->type);
	g_free(seen->value);
	seen->sender = g_strdup(sender);
	seen->device_id = g_strdup(matrix_device_get_device_id(device));
	seen->type = g_strdup(event_type);
	seen->value = g_strdup(json_object_get_string_member_with_default(content, "value", ""));
}

static void
test_app_to_device(void)
{
	Pair p;
	AppMessages seen;
	g_autoptr(GPtrArray) devices = NULL;
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	MatrixDevice *bob_device;
	gulong handler;
	const gchar * const reserved[] = { "m.room_key", "m.secret.send", "m.key.verification.start", "m.dummy", NULL };
	guint i;

	memset(&seen, 0, sizeof seen);
	pair_setup(&p, TRUE);
	handler = g_signal_connect(p.bob->machine, "to-device-decrypted", G_CALLBACK(on_app_message), &seen);
	bob_device = matrix_crypto_machine_get_device(p.alice->machine, E2EE_USER_B, "BOB1");
	g_assert_nonnull(bob_device);
	devices = g_ptr_array_new();
	g_ptr_array_add(devices, bob_device);
	content = json_object_new();
	json_object_set_string_member(content, "value", "hello");

	/* Encrypted: surfaced with the authenticated sender device. */
	matrix_crypto_machine_send_encrypted_to_device_async(p.alice->machine, devices, "org.example.app", content,
	                                                     NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_send_encrypted_to_device_finish(p.alice->machine, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	e2ee_settle(p.alice, p.bob, NULL);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(seen.count, ==, 1);
	g_assert_cmpstr(seen.sender, ==, E2EE_USER_A);
	g_assert_cmpstr(seen.device_id, ==, "ALICE1");
	g_assert_cmpstr(seen.type, ==, "org.example.app");
	g_assert_cmpstr(seen.value, ==, "hello");

	/* The machine's own protocol types cannot be sent this way. */
	for (i = 0; reserved[i] != NULL; i++)
	{
		g_autoptr(GError) local_error = NULL;

		matrix_crypto_machine_send_encrypted_to_device_async(p.alice->machine, devices, reserved[i], content,
		                                                     NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_false(matrix_crypto_machine_send_encrypted_to_device_finish(p.alice->machine, result,
		                                                                     &local_error));
		g_assert_error(local_error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_object(&result);
	}

	/* A plaintext to-device message of the same type is never surfaced. */
	{
		g_autoptr(JsonObject) event = NULL;

		event = json_object_new();
		json_object_set_string_member(event, "type", "org.example.app");
		json_object_set_string_member(event, "sender", E2EE_USER_A);
		json_object_set_object_member(event, "content", json_object_ref(content));
		matrix_crypto_machine_handle_to_device_internal(p.bob->machine, event);
		g_assert_cmpuint(seen.count, ==, 1);
	}

	g_signal_handler_disconnect(p.bob->machine, handler);
	g_free(seen.sender);
	g_free(seen.device_id);
	g_free(seen.type);
	g_free(seen.value);
	pair_teardown(&p);
}

/* ── Megolm: policy, withheld, replay, room binding ──────────────────── */

static void
test_megolm_withheld_unverified(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEvent) second = NULL;
	g_autoptr(MatrixCryptoPolicy) policy = NULL;
	const GError *error;

	/* Default policy, nobody verified: bob gets m.unverified. */
	pair_setup(&p, FALSE);
	send_text(p.alice, "only for verified devices");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	g_assert_null(body_of_decrypted(event));
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
	                MATRIX_EVENT_VERIFICATION_UNDECRYPTABLE);
	error = matrix_encrypted_event_get_decryption_error(MATRIX_ENCRYPTED_EVENT(event));
	g_assert_nonnull(error);
	g_assert_true(g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED));
	g_assert_nonnull(strstr(error->message, "m.unverified"));

	/* An explicit opt-in shares with unverified devices (new session). */
	policy = matrix_crypto_policy_new();
	matrix_crypto_policy_set_share_keys_with(policy, MATRIX_KEY_SHARE_ALL);
	matrix_crypto_machine_set_policy(p.alice->machine, policy);
	send_text(p.alice, "now for everyone");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	second = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(second), ==, "now for everyone");
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(second)), ==,
	                MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE);
	/* The old message stays undecryptable: its key was never shared. */
	g_assert_null(body_of_decrypted(event));

	/* blacklist_unverified overrides the opt-in. */
	matrix_crypto_policy_set_blacklist_unverified(policy, TRUE);
	matrix_crypto_machine_set_policy(p.alice->machine, policy);
	send_text(p.alice, "verified only again");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	g_clear_object(&second);
	second = last_event(p.bob);
	g_assert_null(body_of_decrypted(second));
	pair_teardown(&p);
}

static void
count_items_changed(
	GListModel *model,
	guint       position,
	guint       removed,
	guint       added,
	gpointer    user_data
){
	(void)model;
	(void)position;
	(void)removed;
	(void)added;
	(*(guint *)user_data)++;
}

/*
 * A message's verdict follows trust after it was decrypted: bob reads
 * alice's message from an unverified session, then verifies her session;
 * the same message is verified now and the timeline announces it again
 * (views redraw the badge).  Taking the trust back moves it back.  It
 * once kept "unverified session" for good.
 */
static void
test_megolm_verdict_follows_trust(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixCryptoPolicy) policy = NULL;
	g_autoptr(GError) error = NULL;
	MatrixTimeline *timeline;
	guint changed = 0;
	gulong handler;

	pair_setup(&p, FALSE);
	policy = matrix_crypto_policy_new();
	matrix_crypto_policy_set_share_keys_with(policy, MATRIX_KEY_SHARE_ALL);
	matrix_crypto_machine_set_policy(p.alice->machine, policy);
	send_text(p.alice, "before the verification");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(event), ==, "before the verification");
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
	                MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE);

	timeline = matrix_room_get_timeline(matrix_client_get_room(p.bob->client, E2EE_ROOM));
	handler = g_signal_connect(timeline, "items-changed", G_CALLBACK(count_items_changed), &changed);

	/* bob verifies alice's session: the old message is verified now */
	g_assert_true(matrix_crypto_machine_set_device_local_trust(p.bob->machine, p.alice->user_id,
	                                                           p.alice->device_id,
	                                                           MATRIX_DEVICE_LOCAL_TRUST_VERIFIED, &error));
	g_assert_no_error(error);
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
	                MATRIX_EVENT_VERIFICATION_VERIFIED);
	g_assert_cmpuint(changed, >=, 1);
	g_assert_cmpstr(body_of_decrypted(event), ==, "before the verification");

	/* and back */
	changed = 0;
	g_assert_true(matrix_crypto_machine_set_device_local_trust(p.bob->machine, p.alice->user_id,
	                                                           p.alice->device_id,
	                                                           MATRIX_DEVICE_LOCAL_TRUST_UNSET, &error));
	g_assert_no_error(error);
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
	                MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE);
	g_assert_cmpuint(changed, >=, 1);

	g_signal_handler_disconnect(timeline, handler);
	pair_teardown(&p);
}

static void
test_megolm_rotation(void)
{
	Pair p;
	g_autofree gchar *first = NULL;
	MatrixOutboundEntry *entry;

	pair_setup(&p, TRUE);
	send_text(p.alice, "one");
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	g_assert_nonnull(entry);
	first = g_strdup(entry->session_id);
	send_text(p.alice, "two");
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	g_assert_cmpstr(entry->session_id, ==, first);

	/* Blocking a recipient rotates the session. */
	g_assert_true(matrix_crypto_machine_set_device_local_trust(p.alice->machine, E2EE_USER_B, "BOB1",
	                                                           MATRIX_DEVICE_LOCAL_TRUST_BLOCKED, NULL));
	send_text(p.alice, "three");
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	g_assert_cmpstr(entry->session_id, !=, first);
	g_assert_false(g_hash_table_contains(entry->shared, E2EE_USER_B "|BOB1"));
	g_assert_cmpstr(g_hash_table_lookup(entry->withheld, E2EE_USER_B "|BOB1"), ==, "m.blacklisted");
	g_clear_pointer(&first, g_free);
	first = g_strdup(entry->session_id);

	/* The message limit rotates too (clamped room setting). */
	entry->message_count = entry->rotation_msgs;
	send_text(p.alice, "four");
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	g_assert_cmpstr(entry->session_id, !=, first);
	g_assert_cmpuint(entry->rotation_msgs, <=, MATRIX_MEGOLM_MAX_ROTATION_MSGS);
	pair_teardown(&p);
}

/*
 * Somebody who left in a part of the timeline sync skipped (which lazy
 * loading does not mention) gets no key any more: after a gap, and
 * after a restart, the member list is asked for again and corrects ours.
 */
static void
test_megolm_member_left_in_gap(void)
{
	guint round;

	for (round = 0; round < 2; round++)
	{
		Pair p;
		g_autofree gchar *first = NULL;
		MatrixOutboundEntry *entry;
		MatrixRoomMember *member;

		pair_setup(&p, TRUE);
		send_text(p.alice, "one");
		entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
		first = g_strdup(entry->session_id);
		g_assert_true(g_hash_table_contains(entry->shared, E2EE_USER_B "|BOB1"));

		/* bob is gone; no event says so */
		json_array_remove_element(e2ee_array(json_object_get_object_member(p.server->rooms, E2EE_ROOM), "members"),
		                          1);
		if (round == 0)
		{
			p.server->limited = TRUE;
			e2ee_sync(p.alice);
			p.server->limited = FALSE;
			e2ee_settle(p.alice, NULL);
		}
		else
		{
			e2ee_device_stop(p.alice);
			e2ee_device_start(p.alice);
			g_assert_true(matrix_client_load_from_store(p.alice->client, NULL));
		}
		member = matrix_room_get_member(matrix_client_get_room(p.alice->client, E2EE_ROOM), E2EE_USER_B);
		g_assert_cmpint(matrix_room_member_get_membership(member), ==, MATRIX_MEMBERSHIP_JOIN);

		send_text(p.alice, "two");
		entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
		g_assert_cmpstr(entry->session_id, !=, first);
		g_assert_false(g_hash_table_contains(entry->shared, E2EE_USER_B "|BOB1"));
		member = matrix_room_get_member(matrix_client_get_room(p.alice->client, E2EE_ROOM), E2EE_USER_B);
		g_assert_cmpint(matrix_room_member_get_membership(member), ==, MATRIX_MEMBERSHIP_LEAVE);
		pair_teardown(&p);
	}
}

/* A member event of bob's in the room, as sync delivers it. */
static void
bob_member_event(
	MockE2ee    *server,
	const gchar *membership
){
	JsonObject *event = json_object_new();
	JsonObject *content = json_object_new();
	JsonArray *events = e2ee_array(json_object_get_object_member(server->rooms, E2EE_ROOM), "events");
	g_autofree gchar *id = g_strdup_printf("$bob-%s%u", membership, json_array_get_length(events));

	json_object_set_string_member(event, "type", "m.room.member");
	json_object_set_string_member(event, "state_key", E2EE_USER_B);
	json_object_set_string_member(event, "event_id", id);
	json_object_set_string_member(event, "sender", E2EE_USER_B);
	json_object_set_int_member(event, "origin_server_ts", 10);
	json_object_set_string_member(content, "membership", membership);
	json_object_set_object_member(event, "content", content);
	json_array_add_object_element(events, event);
}

/*
 * The other way round: somebody we saw leave, who came back in the part
 * sync skipped, gets the key again.  What we had won over the list, so
 * they were left out until their next member event.
 */
static void
test_megolm_member_back_in_gap(void)
{
	Pair p;
	MatrixOutboundEntry *entry;
	MatrixRoomMember *member;
	JsonArray *members;

	pair_setup(&p, TRUE);
	members = e2ee_array(json_object_get_object_member(p.server->rooms, E2EE_ROOM), "members");
	json_array_remove_element(members, 1);
	bob_member_event(p.server, "leave");
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, NULL);
	send_text(p.alice, "without bob");
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	g_assert_false(g_hash_table_contains(entry->shared, E2EE_USER_B "|BOB1"));

	/* he is back; no event says so */
	json_array_add_string_element(members, E2EE_USER_B);
	p.server->limited = TRUE;
	e2ee_sync(p.alice);
	p.server->limited = FALSE;
	e2ee_settle(p.alice, NULL);
	send_text(p.alice, "with bob");
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	g_assert_true(g_hash_table_contains(entry->shared, E2EE_USER_B "|BOB1"));
	member = matrix_room_get_member(matrix_client_get_room(p.alice->client, E2EE_ROOM), E2EE_USER_B);
	g_assert_cmpint(matrix_room_member_get_membership(member), ==, MATRIX_MEMBERSHIP_JOIN);

	/* one who leaves again and is seen leaving stays out */
	json_array_remove_element(members, 1);
	bob_member_event(p.server, "leave");
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, NULL);
	send_text(p.alice, "gone again");
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	g_assert_false(g_hash_table_contains(entry->shared, E2EE_USER_B "|BOB1"));
	pair_teardown(&p);
}

/* finishes an encryption without keeping its task */
static void
on_encrypt_refused(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	JsonObject *out;

	out = matrix_crypto_machine_encrypt_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, user_data);
	g_assert_null(out);
}

/*
 * A message cancelled while the member list is on its way, with a gap in
 * sync meanwhile: the list is not asked for again for it, and it ends as
 * cancelled, with its room free for the next message.
 */
static void
test_megolm_gap_cancelled(void)
{
	Pair p;
	SoupServerMessage *held = NULL;
	MatrixRoom *room;
	g_autoptr(GCancellable) cancellable = g_cancellable_new();
	g_autoptr(JsonObject) content = json_object_new();
	g_autoptr(GError) error = NULL;

	pair_setup(&p, TRUE);
	room = matrix_client_get_room(p.alice->client, E2EE_ROOM);
	matrix_crypto_machine_room_gap_internal(p.alice->machine, room);
	mock_homeserver_add_handler(p.server->mock, "GET", "/_matrix/client/v3/rooms/" E2EE_ROOM "/members",
	                            hold_request, &held);
	json_object_set_string_member(content, "body", "never sent");
	matrix_crypto_machine_encrypt_async_internal(p.alice->machine, room, "m.room.message", content, cancellable,
	                                             on_encrypt_refused, &error);
	while (held == NULL)
		g_main_context_iteration(NULL, TRUE);
	matrix_crypto_machine_room_gap_internal(p.alice->machine, room);
	g_cancellable_cancel(cancellable);
	soup_server_message_set_status(held, 200, NULL);
	soup_server_message_set_response(held, "application/json", SOUP_MEMORY_STATIC, "{\"chunk\":[]}", 12);
	soup_server_message_unpause(held);
	g_clear_object(&held);
	while (error == NULL)
		g_main_context_iteration(NULL, TRUE);
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	g_assert_null(g_hash_table_lookup(p.alice->machine->room_jobs, E2EE_ROOM));
	pair_teardown(&p);
}

static void
test_megolm_replay(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEncryptedEvent) same = NULL;
	g_autoptr(MatrixEncryptedEvent) replay = NULL;
	g_autoptr(MatrixEncryptedEvent) late = NULL;
	g_autoptr(GError) error = NULL;
	guint warnings;

	pair_setup(&p, TRUE);
	send_text(p.alice, "say it once");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(event), ==, "say it once");

	/* The same event again (restart, back-pagination): fine. */
	same = rebuilt(event, E2EE_ROOM, matrix_event_get_event_id(event), matrix_event_get_origin_server_ts(event));
	g_assert_true(matrix_crypto_machine_decrypt_room_event(p.bob->machine, same, &error));
	g_assert_no_error(error);

	/* Another event id at the same message index: replay. */
	warnings = p.bob->warnings;
	replay = rebuilt(event, E2EE_ROOM, "$replayed:example.org", matrix_event_get_origin_server_ts(event));
	g_assert_false(matrix_crypto_machine_decrypt_room_event(p.bob->machine, replay, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_REPLAY);
	g_clear_error(&error);
	g_assert_null(matrix_encrypted_event_get_decrypted(replay));
	g_assert_cmpint(matrix_encrypted_event_get_verification(replay), ==, MATRIX_EVENT_VERIFICATION_UNDECRYPTABLE);
	g_assert_cmpuint(p.bob->warnings, >, warnings);

	/* Same id, different timestamp: replay too. */
	late = rebuilt(event, E2EE_ROOM, matrix_event_get_event_id(event), matrix_event_get_origin_server_ts(event) + 1);
	g_assert_false(matrix_crypto_machine_decrypt_room_event(p.bob->machine, late, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_REPLAY);
	pair_teardown(&p);
}

/* An exported copy of @genuine at @index with the ratchet replaced by
 * random bytes: the genuine session id, a ratchet that decrypts nothing
 * -- what anyone holding the backup's public key can write. */
static MatrixMegolmInboundSession *
forged_copy(
	MatrixMegolmInboundSession *genuine,
	guint32                     index
){
	g_autofree guint8 *raw = NULL;
	g_autofree gchar *forged = NULL;
	gchar *exported;
	gsize len;

	exported = matrix_megolm_inbound_session_export_at(genuine, index, NULL);
	g_assert_nonnull(exported);
	raw = matrix_unpadded_base64_decode(exported, 1024, &len, NULL);
	matrix_secure_free_string(exported);
	/* version (1), index (4), ratchet (128), signing key (32) */
	g_assert_cmpuint(len, ==, 165);
	g_assert_true(matrix_secure_random(raw + 5, 128, NULL));
	forged = matrix_unpadded_base64_encode(raw, len);
	return matrix_crypto_provider_import_megolm_inbound_session(matrix_crypto_provider_get_default(), forged, NULL);
}

/* A copy of @genuine starting at @index. */
static MatrixMegolmInboundSession *
genuine_copy(
	MatrixMegolmInboundSession *genuine,
	guint32                     index
){
	MatrixMegolmInboundSession *copy;
	gchar *exported;

	exported = matrix_megolm_inbound_session_export_at(genuine, index, NULL);
	g_assert_nonnull(exported);
	copy = matrix_crypto_provider_import_megolm_inbound_session(matrix_crypto_provider_get_default(), exported, NULL);
	matrix_secure_free_string(exported);
	g_assert_nonnull(copy);
	return copy;
}

/*
 * #831 item 5: a backup entry is unauthenticated -- anyone with the
 * backup's public key can write one -- and an exported key carries no
 * signature, so the genuine session id can be paired with a ratchet that
 * decrypts nothing.  At index 0 it blocked the genuine key forwarded by
 * our own device (same trust, same or later index) for good.  A stronger
 * claim that disagrees with it now replaces it at any index, a weaker
 * one that disagrees with a stronger one is refused, and a failure to
 * decrypt with a backup entry asks our own devices for the key.
 */
static void
test_megolm_forged_backup_entry(void)
{
	Pair p;
	E2eeDevice *bob2;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEncryptedEvent) attempt = NULL;
	g_autoptr(MatrixMegolmInboundSession) genuine = NULL;
	g_autoptr(MatrixMegolmInboundSession) forged = NULL;
	g_autoptr(MatrixMegolmInboundSession) forwarded = NULL;
	g_autoptr(MatrixMegolmInboundSession) forged_early = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *pair = NULL;
	g_autofree gchar *sender_key = NULL;
	g_autofree gchar *sender_ed25519 = NULL;
	MatrixInboundEntry *entry;
	const gchar *session_id;

	pair_setup(&p, TRUE);
	/* Bob has a second, verified device to ask for keys. */
	bob2 = e2ee_device_new(p.server, E2EE_USER_B, "BOB2");
	e2ee_trust(p.bob, bob2);
	send_text(p.alice, "history worth keeping");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	session_id = matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(event));
	entry = matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id);
	g_assert_nonnull(entry);
	genuine = g_object_ref(entry->session);
	sender_key = g_strdup(entry->sender_key);
	sender_ed25519 = g_strdup(entry->sender_ed25519);

	/* Bob forgets the session; the backup offers a forged one at index 0. */
	pair = matrix_e2ee_pair_key(session_id, E2EE_ROOM);
	g_assert_true(g_hash_table_remove(p.bob->machine->inbound, pair));
	forged = forged_copy(genuine, 0);
	g_assert_nonnull(forged);
	g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, forged, E2EE_ROOM, sender_key,
	                                                         sender_ed25519, NULL, MATRIX_KEY_SOURCE_BACKUP,
	                                                         TRUE, NULL));

	/* It decrypts nothing, and that sends a key request to Bob's device. */
	attempt = rebuilt(event, E2EE_ROOM, matrix_event_get_event_id(event), matrix_event_get_origin_server_ts(event));
	g_assert_false(matrix_crypto_machine_decrypt_room_event(p.bob->machine, attempt, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_clear_object(&attempt);
	g_assert_true(g_hash_table_contains(p.bob->machine->requested, pair));

	/* The genuine key, forwarded at index 0, replaces it ... */
	forwarded = genuine_copy(genuine, 0);
	g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, forwarded, E2EE_ROOM, sender_key,
	                                                         sender_ed25519, NULL, MATRIX_KEY_SOURCE_FORWARDED,
	                                                         FALSE, NULL));
	attempt = rebuilt(event, E2EE_ROOM, matrix_event_get_event_id(event), matrix_event_get_origin_server_ts(event));
	g_assert_true(matrix_crypto_machine_decrypt_room_event(p.bob->machine, attempt, &error));
	g_assert_no_error(error);
	g_clear_object(&attempt);

	/* ... and a forged entry at an earlier index than a forwarded copy
	 * (genuine from index 1) does not displace it. */
	g_clear_object(&forwarded);
	g_assert_true(g_hash_table_remove(p.bob->machine->inbound, pair));
	forwarded = genuine_copy(genuine, 1);
	g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, forwarded, E2EE_ROOM, sender_key,
	                                                         sender_ed25519, NULL, MATRIX_KEY_SOURCE_FORWARDED,
	                                                         FALSE, NULL));
	forged_early = forged_copy(genuine, 0);
	g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, forged_early, E2EE_ROOM, sender_key,
	                                                         sender_ed25519, NULL, MATRIX_KEY_SOURCE_BACKUP,
	                                                         TRUE, NULL));
	entry = matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id);
	g_assert_true(entry->session == forwarded);
	g_assert_cmpint(entry->source, ==, MATRIX_KEY_SOURCE_FORWARDED);

	e2ee_device_free(bob2);
	pair_teardown(&p);
}

/*
 * The sender key of a backup entry is no more authenticated than the rest
 * of it: a forged entry that names another device must not keep the
 * genuine key out.  A copy with the genuine ratchet stays whoever claims
 * to have made it: any member can send a session on, from a later index.
 */
static void
test_megolm_forged_backup_sender(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEncryptedEvent) attempt = NULL;
	g_autoptr(MatrixMegolmInboundSession) genuine = NULL;
	g_autoptr(MatrixMegolmInboundSession) copy = NULL;
	g_autoptr(MatrixMegolmInboundSession) forged = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *pair = NULL;
	g_autofree gchar *sender_key = NULL;
	g_autofree gchar *sender_ed25519 = NULL;
	MatrixInboundEntry *entry;
	const gchar *session_id;
	const gchar *other;

	pair_setup(&p, TRUE);
	send_text(p.alice, "history worth keeping");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	session_id = matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(event));
	entry = matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id);
	g_assert_nonnull(entry);
	genuine = g_object_ref(entry->session);
	sender_key = g_strdup(entry->sender_key);
	sender_ed25519 = g_strdup(entry->sender_ed25519);
	other = matrix_crypto_machine_get_curve25519_key(p.bob->machine);
	pair = matrix_e2ee_pair_key(session_id, E2EE_ROOM);

	/* 1. The forgery gives way to the key its creator sent. */
	g_assert_true(g_hash_table_remove(p.bob->machine->inbound, pair));
	forged = forged_copy(genuine, 0);
	g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, forged, E2EE_ROOM, other,
	                                                         sender_ed25519, NULL, MATRIX_KEY_SOURCE_BACKUP,
	                                                         TRUE, NULL));
	g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, genuine, E2EE_ROOM, sender_key,
	                                                         sender_ed25519, NULL, MATRIX_KEY_SOURCE_DIRECT,
	                                                         FALSE, &error));
	g_assert_no_error(error);
	entry = matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id);
	g_assert_cmpstr(entry->sender_key, ==, sender_key);
	attempt = rebuilt(event, E2EE_ROOM, matrix_event_get_event_id(event), matrix_event_get_origin_server_ts(event));
	g_assert_true(matrix_crypto_machine_decrypt_room_event(p.bob->machine, attempt, &error));
	g_assert_no_error(error);

	/* ... and does not come back over it */
	g_assert_false(matrix_crypto_machine_add_inbound_internal(p.bob->machine, forged, E2EE_ROOM, other,
	                                                          sender_ed25519, NULL, MATRIX_KEY_SOURCE_BACKUP,
	                                                          TRUE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);

	/* 2. A member who sends the session on does not take it over. */
	g_assert_true(g_hash_table_remove(p.bob->machine->inbound, pair));
	copy = genuine_copy(genuine, 0);
	g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, copy, E2EE_ROOM, sender_key,
	                                                         sender_ed25519, NULL, MATRIX_KEY_SOURCE_BACKUP,
	                                                         TRUE, NULL));
	g_clear_object(&copy);
	copy = genuine_copy(genuine, 1);
	g_assert_false(matrix_crypto_machine_add_inbound_internal(p.bob->machine, copy, E2EE_ROOM, other,
	                                                          sender_ed25519, NULL, MATRIX_KEY_SOURCE_DIRECT,
	                                                          FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	entry = matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id);
	g_assert_cmpstr(entry->sender_key, ==, sender_key);
	g_assert_cmpuint(matrix_megolm_inbound_session_get_first_known_index(entry->session), ==, 0);
	pair_teardown(&p);
}

/* Whether a copy of @event, decrypted now, comes out as @expected. */
static void
assert_verdict(
	E2eeDevice              *device,
	MatrixEvent             *event,
	MatrixEventVerification  expected
){
	g_autoptr(MatrixEncryptedEvent) attempt = NULL;
	g_autoptr(GError) error = NULL;

	attempt = rebuilt(event, E2EE_ROOM, matrix_event_get_event_id(event), matrix_event_get_origin_server_ts(event));
	g_assert_true(matrix_crypto_machine_decrypt_room_event(device->machine, attempt, &error));
	g_assert_no_error(error);
	g_assert_cmpint(matrix_encrypted_event_get_verification(attempt), ==, expected);
}

/*
 * A new session restores its backup (the key from the first message on)
 * and is then given the same key by its sender, from a later message on.
 * The later start used to be reason enough to drop the sender's copy, so
 * every message, new ones too, stayed "untrusted" until the sender changed
 * keys; in the other order the backup's earlier start was dropped, and the
 * messages before it stayed unreadable.  Both orders end with one session
 * that starts at the first message and is attested by its sender, and the
 * message on screen follows.  A forged copy gains nothing.
 */
static void
test_megolm_direct_key_over_backup(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixMegolmInboundSession) genuine = NULL;
	g_autoptr(MatrixMegolmInboundSession) early = NULL;
	g_autoptr(MatrixMegolmInboundSession) late = NULL;
	g_autoptr(MatrixMegolmInboundSession) forged = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *pair = NULL;
	g_autofree gchar *sender_key = NULL;
	g_autofree gchar *sender_ed25519 = NULL;
	MatrixInboundEntry *entry;
	const gchar *session_id;
	guint order;

	pair_setup(&p, TRUE);
	send_text(p.alice, "from before the new session");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	session_id = matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(event));
	entry = matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id);
	g_assert_nonnull(entry);
	genuine = g_object_ref(entry->session);
	sender_key = g_strdup(entry->sender_key);
	sender_ed25519 = g_strdup(entry->sender_ed25519);
	pair = matrix_e2ee_pair_key(session_id, E2EE_ROOM);
	early = genuine_copy(genuine, 0);
	late = genuine_copy(genuine, 7);
	forged = forged_copy(genuine, 0);

	for (order = 0; order < 2; order++)
	{
		g_assert_true(g_hash_table_remove(p.bob->machine->inbound, pair));
		if (order == 0)
		{
			g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, early, E2EE_ROOM, sender_key,
			                                                         sender_ed25519, NULL,
			                                                         MATRIX_KEY_SOURCE_BACKUP, TRUE, &error));
			g_assert_no_error(error);
			assert_verdict(p.bob, event, MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED);
			/* the one in the timeline too */
			g_assert_true(matrix_crypto_machine_decrypt_room_event(p.bob->machine, MATRIX_ENCRYPTED_EVENT(event),
			                                                       &error));
			g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
			                MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED);
		}
		g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, late, E2EE_ROOM, sender_key,
		                                                         sender_ed25519, NULL, MATRIX_KEY_SOURCE_DIRECT,
		                                                         FALSE, &error));
		g_assert_no_error(error);
		if (order == 0)
			g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
			                MATRIX_EVENT_VERIFICATION_VERIFIED);
		else
		{
			/* a forged earlier start is refused, the genuine one taken */
			guint warnings = p.bob->warnings;

			g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, forged, E2EE_ROOM, sender_key,
			                                                         sender_ed25519, NULL,
			                                                         MATRIX_KEY_SOURCE_BACKUP, TRUE, NULL));
			entry = matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id);
			g_assert_true(entry->session == late);
			g_assert_cmpuint(p.bob->warnings, >, warnings);
			g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, early, E2EE_ROOM, sender_key,
			                                                         sender_ed25519, NULL,
			                                                         MATRIX_KEY_SOURCE_BACKUP, TRUE, &error));
			g_assert_no_error(error);
		}
		entry = matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, session_id);
		g_assert_cmpint(entry->source, ==, MATRIX_KEY_SOURCE_DIRECT);
		g_assert_true(entry->trusted);
		g_assert_true(entry->backed_up);
		g_assert_cmpuint(matrix_megolm_inbound_session_get_first_known_index(entry->session), ==, 0);
		assert_verdict(p.bob, event, MATRIX_EVENT_VERIFICATION_VERIFIED);
	}
	pair_teardown(&p);
}

static void
test_megolm_room_mismatch(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEncryptedEvent) moved = NULL;
	g_autoptr(MatrixMegolmInboundSession) copy = NULL;
	g_autoptr(GError) error = NULL;
	MatrixInboundEntry *entry;
	gchar *exported;

	pair_setup(&p, TRUE);
	send_text(p.alice, "for this room only");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	entry = matrix_crypto_machine_lookup_inbound_internal(
		p.bob->machine, E2EE_ROOM, matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(event)));
	g_assert_nonnull(entry);

	/* Even with the key registered for another room, the plaintext's
	 * room_id gives the move away. */
	exported = matrix_megolm_inbound_session_export_at(entry->session, 0, NULL);
	copy = matrix_crypto_provider_import_megolm_inbound_session(matrix_crypto_provider_get_default(), exported, NULL);
	matrix_secure_free_string(exported);
	g_assert_true(matrix_crypto_machine_add_inbound_internal(p.bob->machine, copy, "!other:example.org",
	                                                         entry->sender_key, entry->sender_ed25519, NULL,
	                                                         MATRIX_KEY_SOURCE_DIRECT, FALSE, NULL));
	moved = rebuilt(event, "!other:example.org", "$moved:example.org", 5);
	g_assert_false(matrix_crypto_machine_decrypt_room_event(p.bob->machine, moved, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);

	/* A different sender key for a known session id is refused. */
	g_clear_error(&error);
	g_assert_false(matrix_crypto_machine_add_inbound_internal(p.bob->machine, copy, E2EE_ROOM,
	                                                          matrix_crypto_machine_get_curve25519_key(p.bob->machine),
	                                                          entry->sender_ed25519, NULL, MATRIX_KEY_SOURCE_DIRECT,
	                                                          FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	pair_teardown(&p);
}

static void
test_megolm_unknown_device(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEncryptedEvent) spoofed = NULL;
	g_autofree gchar *json = NULL;
	g_autoptr(JsonObject) object = NULL;
	g_autoptr(JsonNode) node = NULL;

	pair_setup(&p, TRUE);
	send_text(p.alice, "from alice");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);

	/* The same ciphertext claimed by another sender: the session's
	 * device does not belong to them. */
	json = matrix_event_to_json_string(event);
	object = e2ee_parse(json);
	json_object_set_string_member(object, "sender", "@mallory:example.org");
	json_object_set_string_member(object, "event_id", "$spoof:example.org");
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, object);
	/* A fresh replay entry would trigger first; use the original id. */
	json_object_set_string_member(object, "event_id", matrix_event_get_event_id(event));
	spoofed = MATRIX_ENCRYPTED_EVENT(matrix_event_new_from_json(node, E2EE_ROOM, NULL));
	g_assert_true(matrix_crypto_machine_decrypt_room_event(p.bob->machine, spoofed, NULL));
	g_assert_cmpint(matrix_encrypted_event_get_verification(spoofed), ==, MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE);
	g_assert_null(matrix_encrypted_event_get_sender_device_id(spoofed));
	pair_teardown(&p);
}

static void
test_megolm_relations_and_attachments(void)
{
	Pair p;
	g_autoptr(MatrixEvent) target = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(MatrixEvent) received = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(GBytes) ciphertext = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(MatrixMediaInfo) info = NULL;
	g_autoptr(JsonObject) file_json = NULL;
	g_autofree gchar *raw = NULL;
	JsonObject *sent;
	JsonObject *content;
	MatrixRoom *room;
	MatrixEvent *decrypted;

	pair_setup(&p, TRUE);
	send_text(p.alice, "react to me");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	target = last_event(p.bob);

	/* A reaction: m.relates_to stays in the clear. */
	room = matrix_client_get_room(p.bob->client, E2EE_ROOM);
	echo = matrix_room_send_reaction(room, matrix_event_get_event_id(target), "🥩", &error);
	g_assert_no_error(error);
	wait_sent(echo);
	e2ee_settle(p.alice, p.bob, NULL);
	sent = server_last_event(p.server);
	g_assert_cmpstr(json_object_get_string_member(sent, "type"), ==, "m.room.encrypted");
	content = json_object_get_object_member(sent, "content");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "m.relates_to"), "event_id"),
	                ==, matrix_event_get_event_id(target));
	g_assert_false(json_object_has_member(content, "key"));

	/* An encrypted attachment: the file description travels inside. */
	plaintext = g_bytes_new_static("PNGDATA", 7);
	file = matrix_encrypted_file_encrypt(plaintext, &ciphertext, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/attachment", &error));
	file_json = matrix_encrypted_file_to_json(file);
	info = matrix_media_info_new_encrypted(file_json, "image/png", &error);
	g_assert_no_error(error);
	room = matrix_client_get_room(p.alice->client, E2EE_ROOM);
	g_clear_object(&echo);
	echo = matrix_room_send_media(room, MATRIX_MSG_TYPE_IMAGE, "pic.png", info, &error);
	g_assert_no_error(error);
	wait_sent(echo);
	e2ee_settle(p.alice, p.bob, NULL);
	sent = server_last_event(p.server);
	raw = matrix_json_object_to_string(sent);
	g_assert_cmpstr(json_object_get_string_member(sent, "type"), ==, "m.room.encrypted");
	g_assert_null(strstr(raw, "mxc://example.org/attachment"));
	g_assert_null(strstr(raw, "pic.png"));
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	received = last_event(p.bob);
	decrypted = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(received));
	g_assert_nonnull(decrypted);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(matrix_event_get_content(decrypted),
	                                                                            "file"), "url"), ==,
	                "mxc://example.org/attachment");
	pair_teardown(&p);
}

/*
 * Encrypted edits and reactions are relations, not messages: classified
 * by their decrypted content, hidden from the list and applied to their
 * target.  Regression for the outer m.room.encrypted wrapper being
 * classified instead (found by the Synapse integration test).
 */
static void
test_megolm_encrypted_relations_applied(void)
{
	Pair p;
	g_autoptr(MatrixEvent) target = NULL;
	g_autoptr(MatrixEvent) edit = NULL;
	g_autoptr(MatrixEvent) reaction = NULL;
	g_autoptr(MatrixEvent) shown = NULL;
	g_autoptr(GError) error = NULL;
	MatrixTimeline *bob_timeline;
	MatrixTimeline *alice_timeline;
	MatrixEvent *inner;
	MatrixEvent *alice_target;
	MatrixReactionSummary *summary;
	guint bob_items;
	guint alice_items;

	pair_setup(&p, TRUE);
	send_text(p.alice, "original text");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	target = last_event(p.bob);
	bob_timeline = matrix_room_get_timeline(matrix_client_get_room(p.bob->client, E2EE_ROOM));
	bob_items = g_list_model_get_n_items(G_LIST_MODEL(bob_timeline));

	/* Alice edits: bob's list does not grow and the target reads edited. */
	edit = matrix_room_send_edit(matrix_client_get_room(p.alice->client, E2EE_ROOM),
	                             matrix_event_get_event_id(target), "edited text", NULL, &error);
	g_assert_no_error(error);
	wait_sent(edit);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(bob_timeline)), ==, bob_items);
	shown = last_event(p.bob);
	g_assert_true(shown == target);
	inner = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(shown));
	g_assert_nonnull(inner);
	g_assert_true(matrix_event_is_edited(inner));
	g_assert_cmpstr(json_object_get_string_member(matrix_event_get_effective_content(inner), "body"), ==,
	                "edited text");

	/* Bob reacts: alice's list does not grow and the target counts it. */
	alice_timeline = matrix_room_get_timeline(matrix_client_get_room(p.alice->client, E2EE_ROOM));
	alice_items = g_list_model_get_n_items(G_LIST_MODEL(alice_timeline));
	reaction = matrix_room_send_reaction(matrix_client_get_room(p.bob->client, E2EE_ROOM),
	                                     matrix_event_get_event_id(target), "👍", &error);
	g_assert_no_error(error);
	wait_sent(reaction);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(alice_timeline)), ==, alice_items);
	alice_target = matrix_timeline_lookup_event(alice_timeline, matrix_event_get_event_id(target));
	g_assert_nonnull(alice_target);
	summary = matrix_event_get_reactions(alice_target);
	g_assert_nonnull(summary);
	g_assert_cmpuint(matrix_reaction_summary_get_count(summary, "👍"), ==, 1);
	pair_teardown(&p);
}

/*
 * A voice message in an encrypted room: the attachment is encrypted, the
 * whole content (waveform, duration, voice marker) travels inside the
 * Megolm ciphertext, and the receiver parses it after decryption.  An
 * unencrypted attachment is refused before anything is queued.
 */
static void
test_megolm_voice_message(void)
{
	Pair p;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(MatrixEvent) received = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(GBytes) ciphertext = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(MatrixMediaInfo) info = NULL;
	g_autoptr(MatrixMediaInfo) plain_info = NULL;
	g_autoptr(MatrixMediaInfo) received_info = NULL;
	g_autoptr(JsonObject) file_json = NULL;
	g_autofree gchar *raw = NULL;
	g_autofree guint16 *read = NULL;
	guint16 waveform[] = { 10, 300, 1000 };
	MatrixEvent *decrypted;
	MatrixRoom *room;
	JsonObject *sent;
	gsize n;

	pair_setup(&p, TRUE);
	room = matrix_client_get_room(p.alice->client, E2EE_ROOM);

	/* Unencrypted attachment: refused. */
	plain_info = matrix_media_info_new("mxc://example.org/clear", "audio/ogg", &error);
	g_assert_no_error(error);
	g_assert_null(matrix_room_send_voice_message(room, plain_info, 1000, waveform, 3, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);

	plaintext = g_bytes_new_static("OggS-opus", 9);
	file = matrix_encrypted_file_encrypt(plaintext, &ciphertext, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/voice", &error));
	file_json = matrix_encrypted_file_to_json(file);
	info = matrix_media_info_new_encrypted(file_json, "audio/ogg", &error);
	g_assert_no_error(error);
	echo = matrix_room_send_voice_message(room, info, 2500, waveform, G_N_ELEMENTS(waveform), "voice", &error);
	g_assert_no_error(error);
	wait_sent(echo);
	e2ee_settle(p.alice, p.bob, NULL);
	sent = server_last_event(p.server);
	raw = matrix_json_object_to_string(sent);
	g_assert_cmpstr(json_object_get_string_member(sent, "type"), ==, "m.room.encrypted");
	g_assert_null(strstr(raw, "msc3245"));
	g_assert_null(strstr(raw, "waveform"));
	g_assert_null(strstr(raw, "mxc://example.org/voice"));

	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	received = last_event(p.bob);
	decrypted = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(received));
	g_assert_nonnull(decrypted);
	g_assert_true(MATRIX_IS_MESSAGE_EVENT(decrypted));
	g_assert_true(matrix_message_event_is_voice(MATRIX_MESSAGE_EVENT(decrypted)));
	g_assert_cmpint(matrix_message_event_get_audio_duration(MATRIX_MESSAGE_EVENT(decrypted)), ==, 2500);
	read = matrix_message_event_get_audio_waveform(MATRIX_MESSAGE_EVENT(decrypted), &n);
	g_assert_cmpuint(n, ==, 3);
	g_assert_cmpuint(read[1], ==, 300);
	received_info = matrix_message_event_get_media_info(MATRIX_MESSAGE_EVENT(decrypted));
	g_assert_nonnull(received_info);
	g_assert_true(matrix_media_info_is_encrypted(received_info));
	g_assert_cmpstr(matrix_media_info_get_url(received_info), ==, "mxc://example.org/voice");
	pair_teardown(&p);
}

/*
 * Editing our own message after the server copy (an m.room.encrypted
 * event) replaced the local echo.  Regression: the edit was validated
 * against the outer wrapper (type m.room.encrypted, not a message) and
 * refused with "Only your own messages can be edited".
 */
static void
test_megolm_edit_own_after_remote_echo(void)
{
	Pair p;
	g_autoptr(MatrixEvent) own = NULL;
	g_autoptr(MatrixEvent) edit = NULL;
	g_autoptr(MatrixEvent) shown = NULL;
	g_autoptr(MatrixEvent) bad = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *raw = NULL;
	MatrixRoom *room;
	MatrixEvent *inner;
	JsonObject *sent;
	MatrixEvent *decrypted;
	MatrixEvent *replacement;
	JsonObject *content;

	pair_setup(&p, TRUE);
	send_text(p.alice, "first draft");

	/* Alice's own sync: the remote copy replaces the local echo. */
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	own = last_event(p.alice);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(own));
	g_assert_false(matrix_event_is_local_echo(own));
	g_assert_nonnull(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(own)));

	/* The edit is accepted and goes out encrypted, m.new_content inside. */
	room = matrix_client_get_room(p.alice->client, E2EE_ROOM);
	edit = matrix_room_send_edit(room, matrix_event_get_event_id(own), "second draft", NULL, &error);
	g_assert_no_error(error);
	g_assert_nonnull(edit);
	wait_sent(edit);
	e2ee_settle(p.alice, p.bob, NULL);
	sent = server_last_event(p.server);
	raw = matrix_json_object_to_string(sent);
	g_assert_cmpstr(json_object_get_string_member(sent, "type"), ==, "m.room.encrypted");
	g_assert_null(strstr(raw, "second draft"));
	g_assert_null(strstr(raw, "m.new_content"));

	/* Bob decrypts it as an m.replace with m.new_content. */
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	shown = last_event(p.bob);
	inner = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(shown));
	g_assert_nonnull(inner);
	g_assert_true(matrix_event_is_edited(inner));
	g_assert_cmpstr(json_object_get_string_member(matrix_event_get_effective_content(inner), "body"), ==,
	                "second draft");

	/* The edit event itself carried m.new_content. */
	replacement = matrix_event_get_replacement(inner);
	g_assert_nonnull(replacement);
	decrypted = MATRIX_IS_ENCRYPTED_EVENT(replacement) ?
	            matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(replacement)) : replacement;
	g_assert_nonnull(decrypted);
	content = matrix_event_get_content(decrypted);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "m.new_content"), "body"),
	                ==, "second draft");

	/* Negative: bob still may not edit alice's (decrypted) message. */
	bad = matrix_room_send_edit(matrix_client_get_room(p.bob->client, E2EE_ROOM), matrix_event_get_event_id(own),
	                            "hijack", NULL, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_assert_null(bad);
	pair_teardown(&p);
}

/* ── Key requests and forwarding ─────────────────────────────────────── */

/* An event of a Megolm session (@n) nobody has the key of. */
static MatrixEncryptedEvent *
keyless_event(
	MatrixEvent *like,
	guint        n
){
	g_autofree gchar *json = matrix_event_to_json_string(like);
	g_autofree gchar *event_id = g_strdup_printf("$keyless%u:example.org", n);
	g_autofree gchar *session_id = g_strdup_printf("KeylessSession%029u", n);
	g_autoptr(JsonObject) object = e2ee_parse(json);
	g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
	MatrixEvent *out;

	json_object_set_string_member(object, "event_id", event_id);
	json_object_set_string_member(json_object_get_object_member(object, "content"), "session_id", session_id);
	json_node_set_object(node, object);
	out = matrix_event_new_from_json(node, E2EE_ROOM, NULL);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(out));
	return MATRIX_ENCRYPTED_EVENT(out);
}

/*
 * Both tables of messages without a key are bounded, and neither fills
 * up for good: a new event takes the place of the oldest, a new request
 * that of one nobody answered for a while.
 */
static void
test_utd_tables_full(void)
{
	Pair p;
	E2eeDevice *alice2;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEncryptedEvent) extra = NULL;
	g_autoptr(GPtrArray) kept = g_ptr_array_new_with_free_func(g_object_unref);
	GHashTableIter iter;
	gpointer value;
	guint i;

	pair_setup(&p, TRUE);
	send_text(p.alice, "first");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	alice2 = e2ee_device_new(p.server, E2EE_USER_A, "ALICE2");
	event = last_event(p.bob);

	/* 1. full before any other device can be asked: no requests yet */
	for (i = 0; i < MATRIX_E2EE_MAX_UTD; i++)
	{
		MatrixEncryptedEvent *keyless = keyless_event(event, i);

		g_ptr_array_add(kept, keyless);
		g_assert_false(matrix_crypto_machine_decrypt_room_event(alice2->machine, keyless, NULL));
	}
	g_assert_cmpuint(alice2->machine->utd_order.length, ==, MATRIX_E2EE_MAX_UTD);
	g_assert_cmpuint(g_hash_table_size(alice2->machine->key_requests), ==, 0);

	/* 2. the requests, full too */
	e2ee_trust(alice2, p.alice);
	e2ee_trust(p.alice, alice2);
	for (i = 0; i <= MATRIX_E2EE_MAX_KEY_REQUESTS; i++)
		matrix_crypto_machine_decrypt_room_event(alice2->machine, g_ptr_array_index(kept, i), NULL);
	g_assert_cmpuint(g_hash_table_size(alice2->machine->key_requests), ==, MATRIX_E2EE_MAX_KEY_REQUESTS);
	e2ee_settle(p.alice, alice2, NULL);
	extra = keyless_event(event, MATRIX_E2EE_MAX_UTD);
	g_assert_false(matrix_crypto_machine_decrypt_room_event(alice2->machine, extra, NULL));
	g_assert_cmpuint(alice2->machine->utd_order.length, ==, MATRIX_E2EE_MAX_UTD);
	g_assert_cmpuint(g_hash_table_size(alice2->machine->utd), ==, MATRIX_E2EE_MAX_UTD);
	g_assert_cmpuint(g_hash_table_size(alice2->machine->key_requests), ==, MATRIX_E2EE_MAX_KEY_REQUESTS);
	g_hash_table_iter_init(&iter, alice2->machine->key_requests);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		((MatrixKeyRequest *)value)->sent_ms -= MATRIX_E2EE_KEY_REQUEST_EXPIRY_MS;

	/* 3. a message whose key comes late is still asked for and read */
	e2ee_sync(alice2);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	g_clear_object(&event);
	event = last_event(alice2);
	g_assert_null(body_of_decrypted(event));
	g_assert_cmpuint(g_hash_table_size(alice2->machine->key_requests), ==, MATRIX_E2EE_MAX_KEY_REQUESTS);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	e2ee_sync(alice2);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	g_assert_cmpstr(body_of_decrypted(event), ==, "first");
	e2ee_device_free(alice2);
	pair_teardown(&p);
}

static void
test_key_request_flow(void)
{
	Pair p;
	E2eeDevice *alice2;
	g_autoptr(MatrixEvent) event = NULL;
	guint warnings;

	pair_setup(&p, TRUE);
	send_text(p.alice, "before the new device");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);

	/* A second device of alice's, verified both ways with the first. */
	alice2 = e2ee_device_new(p.server, E2EE_USER_A, "ALICE2");
	e2ee_trust(alice2, p.alice);
	e2ee_trust(p.alice, alice2);

	/* It sees the old message, cannot read it and asks ALICE1. */
	e2ee_sync(alice2);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	event = last_event(alice2);
	g_assert_null(body_of_decrypted(event));
	g_assert_true(g_error_matches(matrix_encrypted_event_get_decryption_error(MATRIX_ENCRYPTED_EVENT(event)),
	                              MATRIX_ERROR, MATRIX_ERROR_KEY));
	g_assert_cmpuint(g_hash_table_size(alice2->machine->key_requests), ==, 1);

	/* ALICE1 answers; ALICE2 accepts, retries and decrypts. */
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	warnings = alice2->warnings;
	e2ee_sync(alice2);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	g_assert_cmpuint(alice2->warnings, ==, warnings);
	g_assert_cmpstr(body_of_decrypted(event), ==, "before the new device");
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)), ==,
	                MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED);
	g_assert_cmpuint(g_hash_table_size(alice2->machine->key_requests), ==, 0);

	/* Bob (not our user) forwarding a key unasked: refused. */
	{
		g_autoptr(GPtrArray) devices = NULL;
		g_autoptr(JsonObject) forward = NULL;
		g_autofree gchar *session_id = NULL;
		JsonObject *room_key;
		JsonArray *chain;
		gboolean done;
		const gchar *users[] = { E2EE_USER_A, NULL };
		g_autoptr(GAsyncResult) result = NULL;

		matrix_crypto_machine_query_keys_async(p.bob->machine, users, NULL, mock_store_result, &result);
		mock_await(&result);
		room_key = fresh_room_key(&session_id);
		forward = room_key;
		json_object_set_string_member(forward, "sender_key", matrix_crypto_machine_get_curve25519_key(p.bob->machine));
		json_object_set_string_member(forward, "sender_claimed_ed25519_key",
		                              matrix_crypto_machine_get_ed25519_key(p.bob->machine));
		chain = json_array_new();
		json_object_set_array_member(forward, "forwarding_curve25519_key_chain", chain);
		/* fresh_room_key() gave a session key, not an export: build one. */
		{
			g_autoptr(MatrixMegolmInboundSession) inbound = NULL;
			gchar *exported;

			inbound = matrix_crypto_provider_create_megolm_inbound_session(
				matrix_crypto_provider_get_default(), json_object_get_string_member(forward, "session_key"), NULL);
			exported = matrix_megolm_inbound_session_export_at(inbound, 0, NULL);
			json_object_set_string_member(forward, "session_key", exported);
			matrix_secure_free_string(exported);
		}
		devices = g_ptr_array_new();
		g_ptr_array_add(devices, matrix_crypto_machine_get_device(p.bob->machine, E2EE_USER_A, "ALICE2"));
		done = 0;
		matrix_crypto_machine_send_olm_async_internal(p.bob->machine, devices, "m.forwarded_room_key", forward,
		                                              store_bool_result, &done);
		while (done == 0)
			g_main_context_iteration(NULL, TRUE);
		warnings = alice2->warnings;
		e2ee_sync(alice2);
		e2ee_settle(p.alice, p.bob, alice2, NULL);
		g_assert_null(matrix_crypto_machine_lookup_inbound_internal(alice2->machine, E2EE_ROOM, session_id));
		g_assert_cmpuint(alice2->warnings, >, warnings);

		/* Our own verified device, but for a session we never asked for:
		 * refused as well. */
		g_clear_pointer(&devices, g_ptr_array_unref);
		devices = g_ptr_array_new();
		g_ptr_array_add(devices, matrix_crypto_machine_get_device(p.alice->machine, E2EE_USER_A, "ALICE2"));
		done = 0;
		matrix_crypto_machine_send_olm_async_internal(p.alice->machine, devices, "m.forwarded_room_key", forward,
		                                              store_bool_result, &done);
		while (done == 0)
			g_main_context_iteration(NULL, TRUE);
		warnings = alice2->warnings;
		e2ee_sync(alice2);
		e2ee_settle(p.alice, p.bob, alice2, NULL);
		g_assert_null(matrix_crypto_machine_lookup_inbound_internal(alice2->machine, E2EE_ROOM, session_id));
		g_assert_cmpuint(alice2->warnings, >, warnings);
	}
	e2ee_device_free(alice2);
	pair_teardown(&p);
}

#ifndef MATRIX_E2EE_MAX_WITHHELD
#define MATRIX_E2EE_MAX_WITHHELD (2000) /* the bound, for a build without it */
#endif

/* Delivers a plaintext m.room_key.withheld to @device's machine. */
static void
inject_withheld(
	E2eeDevice  *device,
	const gchar *sender,
	const gchar *sender_key,
	const gchar *session_id,
	const gchar *code
){
	g_autoptr(JsonObject) event = NULL;
	JsonObject *content;

	event = json_object_new();
	json_object_set_string_member(event, "type", "m.room_key.withheld");
	json_object_set_string_member(event, "sender", sender);
	content = json_object_new();
	json_object_set_string_member(content, "algorithm", MATRIX_MEGOLM_ALGORITHM);
	json_object_set_string_member(content, "room_id", E2EE_ROOM);
	json_object_set_string_member(content, "session_id", session_id);
	json_object_set_string_member(content, "code", code);
	if (sender_key != NULL)
		json_object_set_string_member(content, "sender_key", sender_key);
	json_object_set_object_member(event, "content", content);
	matrix_crypto_machine_handle_to_device_internal(device->machine, event);
}

/*
 * VENTURE #809: m.room_key.withheld arrives in the clear and was taken
 * from anybody, for any session.  A withheld session was then never
 * requested from our own devices nor looked up in the backup, so a
 * forged notice made a message permanently unreadable; and the table had
 * no bound.  Here bob forges notices for alice's session before ALICE2
 * sees the message: ALICE2 still asks ALICE1, gets the key and reads it.
 * A notice whose sender_key is not one of the sender's devices is not
 * kept at all, a genuine one from alice still does not stop the request,
 * and the table stays bounded.
 */
static void
test_withheld_forged_does_not_block(void)
{
	Pair p;
	E2eeDevice *alice2;
	g_autoptr(MatrixEvent) event = NULL;
	g_autofree gchar *session_id = NULL;
	g_autofree gchar *pair = NULL;
	MatrixOutboundEntry *entry;
	const gchar *bob_curve;
	const gchar *alice_curve;
	guint i;

	pair_setup(&p, TRUE);
	send_text(p.alice, "the key is not withheld");
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	g_assert_nonnull(entry);
	session_id = g_strdup(entry->session_id);
	pair = matrix_e2ee_pair_key(session_id, E2EE_ROOM);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);

	alice2 = e2ee_device_new(p.server, E2EE_USER_A, "ALICE2");
	e2ee_trust(alice2, p.alice);
	e2ee_trust(p.alice, alice2);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	bob_curve = matrix_crypto_machine_get_curve25519_key(p.bob->machine);
	alice_curve = matrix_crypto_machine_get_curve25519_key(p.alice->machine);

	/* bob claims alice's device key: not a device of bob's, not kept */
	inject_withheld(alice2, E2EE_USER_B, alice_curve, session_id, "m.unverified");
	g_assert_false(g_hash_table_contains(alice2->machine->withheld_in, pair));
	/* no sender_key at all: not kept */
	inject_withheld(alice2, E2EE_USER_B, NULL, session_id, "m.unverified");
	g_assert_false(g_hash_table_contains(alice2->machine->withheld_in, pair));
	/* bob, with his own key, about alice's session: kept as his word,
	 * which says nothing about alice's events */
	inject_withheld(alice2, E2EE_USER_B, bob_curve, session_id, "m.blacklisted");

	/* ALICE2 sees the message: bob's notice is not about alice's event,
	 * and the request to ALICE1 goes out regardless. */
	e2ee_sync(alice2);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	event = last_event(alice2);
	g_assert_null(body_of_decrypted(event));
	g_assert_true(g_error_matches(matrix_encrypted_event_get_decryption_error(MATRIX_ENCRYPTED_EVENT(event)),
	                              MATRIX_ERROR, MATRIX_ERROR_KEY));
	g_assert_cmpuint(g_hash_table_size(alice2->machine->key_requests), ==, 1);

	/* Even alice's own notice explains the error but stops nothing. */
	inject_withheld(alice2, E2EE_USER_A, alice_curve, session_id, "m.unverified");
	g_assert_true(g_error_matches(matrix_encrypted_event_get_decryption_error(MATRIX_ENCRYPTED_EVENT(event)),
	                              MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED));

	/* ALICE1 answers and ALICE2 reads the message. */
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	e2ee_sync(alice2);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	g_assert_cmpstr(body_of_decrypted(event), ==, "the key is not withheld");

	/* Bounded: a flood keeps the newest MATRIX_E2EE_MAX_WITHHELD. */
	for (i = 0; i < MATRIX_E2EE_MAX_WITHHELD + 50; i++)
	{
		g_autofree gchar *flood = g_strdup_printf("flood-session-%u", i);

		inject_withheld(alice2, E2EE_USER_B, bob_curve, flood, "m.unverified");
	}
	g_assert_cmpuint(g_hash_table_size(alice2->machine->withheld_in), <=, MATRIX_E2EE_MAX_WITHHELD);
	{
		g_autofree gchar *newest = g_strdup_printf("flood-session-%u", MATRIX_E2EE_MAX_WITHHELD + 49);
		g_autofree gchar *newest_pair = matrix_e2ee_pair_key(newest, E2EE_ROOM);

		g_assert_true(g_hash_table_contains(alice2->machine->withheld_in, newest_pair));
	}

	e2ee_device_free(alice2);
	pair_teardown(&p);
}

static void
test_key_request_unverified_ignored(void)
{
	Pair p;
	E2eeDevice *alice2;
	guint sends;

	pair_setup(&p, TRUE);
	send_text(p.alice, "secret");
	/* ALICE2 trusts ALICE1, but ALICE1 does not trust ALICE2. */
	alice2 = e2ee_device_new(p.server, E2EE_USER_A, "ALICE2");
	e2ee_trust(alice2, p.alice);
	e2ee_sync(alice2);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	sends = mock_homeserver_count(p.server->mock, NULL);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, alice2, NULL);
	/* No m.forwarded_room_key went out (no Olm traffic to ALICE2). */
	g_assert_false(json_object_has_member(p.server->inbox, E2EE_USER_A "|ALICE2"));
	(void)sends;
	e2ee_device_free(alice2);
	pair_teardown(&p);
}

/* ── Persistence ─────────────────────────────────────────────────────── */

/* Asserts no record in @store contains @needle. */
static void
assert_store_lacks(
	MatrixStore *store,
	const gchar *needle
){
	static const gchar *const kinds[] = {
		"e2ee.account", "e2ee.olm", "e2ee.inbound", "e2ee.outbound", "e2ee.megolm_index", "e2ee.user", NULL
	};
	guint k;

	for (k = 0; kinds[k] != NULL; k++)
	{
		g_auto(GStrv) ids = NULL;
		guint i;

		ids = matrix_store_list_pickle_ids(store, kinds[k], NULL);
		for (i = 0; ids != NULL && ids[i] != NULL; i++)
		{
			g_autofree gchar *value = NULL;

			value = matrix_store_get_pickle(store, kinds[k], ids[i], NULL);
			g_assert_null(strstr(value, needle));
		}
	}
}

static void
test_persistence(void)
{
	Pair p;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEvent) later = NULL;
	g_autoptr(MatrixEncryptedEvent) again = NULL;
	g_autofree gchar *ed = NULL;
	g_autofree gchar *curve = NULL;
	gchar *exported;
	MatrixInboundEntry *entry;
	MatrixOutboundEntry *outbound;
	gchar *session_key;

	pair_setup(&p, TRUE);
	send_text(p.alice, "remember me");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	event = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(event), ==, "remember me");

	/* Nothing secret is stored in the clear. */
	entry = matrix_crypto_machine_lookup_inbound_internal(
		p.bob->machine, E2EE_ROOM, matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(event)));
	exported = matrix_megolm_inbound_session_export_at(entry->session, 0, NULL);
	assert_store_lacks(p.bob->store, exported);
	assert_store_lacks(p.alice->store, exported);
	matrix_secure_free_string(exported);
	outbound = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	session_key = matrix_megolm_session_get_session_key(outbound->session, NULL);
	assert_store_lacks(p.alice->store, session_key);
	matrix_secure_free_string(session_key);

	/* Restart both. */
	ed = g_strdup(matrix_crypto_machine_get_ed25519_key(p.bob->machine));
	curve = g_strdup(matrix_crypto_machine_get_curve25519_key(p.bob->machine));
	e2ee_device_stop(p.bob);
	e2ee_device_stop(p.alice);
	e2ee_device_start(p.bob);
	e2ee_device_start(p.alice);
	g_assert_cmpstr(matrix_crypto_machine_get_ed25519_key(p.bob->machine), ==, ed);
	g_assert_cmpstr(matrix_crypto_machine_get_curve25519_key(p.bob->machine), ==, curve);
	/* Devices and their trust survived. */
	g_assert_true(matrix_device_is_verified(matrix_crypto_machine_get_device(p.bob->machine, E2EE_USER_A, "ALICE1")));

	/* The old event decrypts again (once its replay record is read, on
	 * the store's thread: an old index is not decided on the main
	 * loop); a new one too. */
	again = rebuilt(event, E2EE_ROOM, matrix_event_get_event_id(event), matrix_event_get_origin_server_ts(event));
	{
		g_autoptr(GError) pending = NULL;

		if (!matrix_crypto_machine_decrypt_room_event(p.bob->machine, again, &pending))
		{
			g_assert_error(pending, G_IO_ERROR, G_IO_ERROR_PENDING);
			e2ee_settle_one(p.bob);
		}
	}
	g_assert_cmpint(matrix_encrypted_event_get_verification(again), ==, MATRIX_EVENT_VERIFICATION_VERIFIED);
	e2ee_sync(p.alice);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	send_text(p.alice, "after the restart");
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	later = last_event(p.bob);
	g_assert_cmpstr(body_of_decrypted(later), ==, "after the restart");

	/* A wrong pickle key: the stored account is refused, not replaced. */
	{
		g_autoptr(GAsyncResult) result = NULL;
		g_autoptr(GError) error = NULL;
		g_autoptr(GBytes) wrong = NULL;
		guint8 raw[32];

		e2ee_device_stop(p.bob);
		memset(raw, 7, sizeof(raw));
		wrong = g_bytes_new(raw, sizeof(raw));
		matrix_secret_store_store_async(p.bob->secrets, E2EE_USER_B, MATRIX_CRYPTO_MACHINE_PICKLE_KEY_SECRET, wrong,
		                                NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_true(matrix_secret_store_store_finish(p.bob->secrets, result, NULL));
		g_clear_object(&result);
		{
			g_autoptr(MatrixHttp) http = NULL;
			g_autoptr(MatrixSession) session = NULL;

			http = mock_http_new(p.server->mock);
			p.bob->client = matrix_client_new(http, p.bob->secrets, p.bob->store);
			session = matrix_session_new(mock_homeserver_get_url(p.server->mock), E2EE_USER_B, "BOB1", p.bob->token);
			g_assert_true(matrix_client_set_session(p.bob->client, session, NULL));
			p.bob->machine = matrix_crypto_machine_new(p.bob->client, NULL);
			matrix_crypto_machine_start_async(p.bob->machine, NULL, mock_store_result, &result);
			mock_await(&result);
			g_assert_false(matrix_crypto_machine_start_finish(p.bob->machine, result, &error));
			g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
			g_assert_null(matrix_client_get_encryptor(p.bob->client));
		}
	}
	pair_teardown(&p);
}

/* Runs @sql on the closed SQL store at @path, with its key. */
static void
run_on_store_file(
	const gchar *path,
	GBytes      *key,
	const gchar *sql
){
	g_autoptr(OrmEngine) engine = NULL;
	g_autoptr(OrmConnection) connection = NULL;
	g_autoptr(GError) error = NULL;
	gconstpointer data;
	gsize len;

	matrix_store_sql_wait_closed_internal(path);
	engine = orm_engine_new_sqlite(path, &error);
	g_assert_no_error(error);
	data = g_bytes_get_data(key, &len);
	g_assert_true(orm_engine_set_encryption_key(engine, data, len, &error));
	connection = orm_engine_connect(engine, &error);
	g_assert_no_error(error);
	g_assert_true(orm_connection_execute(connection, sql, &error));
	g_assert_no_error(error);
	orm_connection_close(connection);
}

/*
 * VENTURE #747: a store read that fails at the step (an I/O error,
 * SQLITE_BUSY, a corrupt page) read as "no account", and start created a
 * new Olm account over this device's -- new identity keys, every Olm
 * session gone.  Start must fail with the store's error instead, and the
 * device must come back with its own keys once the store reads again.
 */
static void
test_persistence_store_read_error(void)
{
	MockE2ee *server;
	E2eeDevice *bob;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *base = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *ed = NULL;
	guint8 raw[MATRIX_STORE_KEY_LEN];

	memset(raw, 0x5a, sizeof(raw));
	key = matrix_secure_bytes_new(raw, sizeof(raw));
	base = g_dir_make_tmp("matrix-e2ee-store-XXXXXX", NULL);
	g_assert_nonnull(base);
	path = g_build_filename(base, "state", "store.db", NULL);

	/* a device whose account lives in an SQL store */
	server = mock_e2ee_new();
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	e2ee_device_stop(bob);
	g_clear_object(&bob->store);
	bob->store = MATRIX_STORE(matrix_store_sql_new(path, key, &error));
	g_assert_no_error(error);
	e2ee_device_start(bob);
	ed = g_strdup(matrix_crypto_machine_get_ed25519_key(bob->machine));
	e2ee_device_stop(bob);
	g_clear_object(&bob->store);

	/* every read of the pickles now fails when stepped */
	run_on_store_file(path, key,
	                  "ALTER TABLE pickles RENAME TO pickles_real; "
	                  "CREATE VIEW pickles AS SELECT * FROM pickles_real "
	                  "WHERE abs(-9223372036854775807 - 1) IS NOT NULL");
	bob->store = MATRIX_STORE(matrix_store_sql_new(path, key, &error));
	g_assert_no_error(error);
	{
		g_autoptr(MatrixHttp) http = NULL;
		g_autoptr(MatrixSession) session = NULL;

		http = mock_http_new(server->mock);
		matrix_http_set_max_retries(http, 0);
		bob->client = matrix_client_new(http, bob->secrets, bob->store);
		session = matrix_session_new(mock_homeserver_get_url(server->mock), bob->user_id, bob->device_id,
		                             bob->token);
		g_assert_true(matrix_client_set_session(bob->client, session, NULL));
		bob->machine = matrix_crypto_machine_new(bob->client, e2ee_next_provider);
		matrix_crypto_machine_start_async(bob->machine, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_false(matrix_crypto_machine_start_finish(bob->machine, result, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
		g_clear_error(&error);
		g_assert_null(matrix_client_get_encryptor(bob->client));
	}
	e2ee_device_stop(bob);
	g_clear_object(&bob->store);

	/* mended: the same device, the same identity */
	run_on_store_file(path, key, "DROP VIEW pickles; ALTER TABLE pickles_real RENAME TO pickles");
	bob->store = MATRIX_STORE(matrix_store_sql_new(path, key, &error));
	g_assert_no_error(error);
	e2ee_device_start(bob);
	g_assert_cmpstr(matrix_crypto_machine_get_ed25519_key(bob->machine), ==, ed);

	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/e2ee/keys/upload-and-replenish", test_keys_upload);
	g_test_add_func("/e2ee/keys/upload-stopped", test_keys_upload_stopped);
	g_test_add_func("/e2ee/keys/fallback-retried", test_keys_fallback_retried);
	g_test_add_func("/e2ee/keys/restart-no-pileup", test_keys_restart_no_pileup);
	g_test_add_func("/e2ee/megolm/end-to-end", test_megolm_end_to_end);
	g_test_add_func("/e2ee/megolm/export-next", test_megolm_export_next);
	g_test_add_func("/e2ee/megolm/export-next-unread", test_megolm_export_next_unread);
	g_test_add_func("/e2ee/devices/query-failures", test_query_failures);
	g_test_add_func("/e2ee/devices/signature-checks", test_device_signature_checks);
	g_test_add_func("/e2ee/olm/plaintext-checks", test_olm_plaintext_checks);
	g_test_add_func("/e2ee/olm/prekey-flood-bounded", test_olm_prekey_flood_bounded);
	g_test_add_func("/e2ee/olm/clock-set-back", test_olm_clock_set_back);
	g_test_add_func("/e2ee/olm/provisional-promoted", test_olm_provisional_promoted);
	g_test_add_func("/e2ee/olm/unwedge", test_olm_unwedge);
	g_test_add_func("/e2ee/olm/application-to-device", test_app_to_device);
	g_test_add_func("/e2ee/megolm/withheld-unverified", test_megolm_withheld_unverified);
	g_test_add_func("/e2ee/megolm/verdict-follows-trust", test_megolm_verdict_follows_trust);
	g_test_add_func("/e2ee/megolm/rotation", test_megolm_rotation);
	g_test_add_func("/e2ee/megolm/member-left-in-gap", test_megolm_member_left_in_gap);
	g_test_add_func("/e2ee/megolm/member-back-in-gap", test_megolm_member_back_in_gap);
	g_test_add_func("/e2ee/megolm/gap-cancelled", test_megolm_gap_cancelled);
	g_test_add_func("/e2ee/megolm/replay", test_megolm_replay);
	g_test_add_func("/e2ee/megolm/room-mismatch", test_megolm_room_mismatch);
	g_test_add_func("/e2ee/megolm/forged-backup-entry", test_megolm_forged_backup_entry);
	g_test_add_func("/e2ee/megolm/forged-backup-sender", test_megolm_forged_backup_sender);
	g_test_add_func("/e2ee/megolm/direct-key-over-backup", test_megolm_direct_key_over_backup);
	g_test_add_func("/e2ee/megolm/unknown-device", test_megolm_unknown_device);
	g_test_add_func("/e2ee/megolm/relations-and-attachments", test_megolm_relations_and_attachments);
	g_test_add_func("/e2ee/megolm/encrypted-relations-applied", test_megolm_encrypted_relations_applied);
	g_test_add_func("/e2ee/megolm/edit-own-after-remote-echo", test_megolm_edit_own_after_remote_echo);
	g_test_add_func("/e2ee/megolm/voice-message", test_megolm_voice_message);
	g_test_add_func("/e2ee/megolm/utd-tables-full", test_utd_tables_full);
	g_test_add_func("/e2ee/keys/request-and-forward", test_key_request_flow);
	g_test_add_func("/e2ee/megolm/withheld-forged-does-not-block", test_withheld_forged_does_not_block);
	g_test_add_func("/e2ee/keys/request-from-unverified-ignored", test_key_request_unverified_ignored);
	g_test_add_func("/e2ee/persistence/restart", test_persistence);
	g_test_add_func("/e2ee/persistence/other-device", test_persistence_other_device);
	g_test_add_func("/e2ee/persistence/store-read-error", test_persistence_store_read_error);
	return g_test_run();
}
