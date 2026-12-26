/* test-e2ee-delivery.c - no encrypted message is lost or left unreadable by a failure that passes
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Incoming: a new device's first message, however sync brings it; a
 * message for a one-time key we no longer have; a restart between
 * receiving a key and acting on it.  Outgoing: device queries and key
 * claims that fail, for a moment or for good; events that are too large
 * once encrypted; the order of storing a ratchet and sending what it
 * encrypted.  Several in-process devices talk through the stateful mock
 * homeserver in mock-e2ee.c; every crypto operation is real.
 */

#include "mock-e2ee.c"
#include "store/matrix-store-writer-private.h"

#include <glib/gstdio.h>

#define CLAIM_PATH "/_matrix/client/v3/keys/claim"

/* ── Fixture: alice and bob, one device each, in one encrypted room ──── */

typedef struct
{
	MockE2ee   *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	SoupServerMessage *held;   /* an answer held back */
} Pair;

static const gchar *const pair_members[] = { E2EE_USER_A, E2EE_USER_B, NULL };

/* The policy that shares keys with every device: the tests here are not
 * about trust. */
static void
share_with_all(
	E2eeDevice *device
){
	g_autoptr(MatrixCryptoPolicy) policy = matrix_crypto_policy_new();

	matrix_crypto_policy_set_share_keys_with(policy, MATRIX_KEY_SHARE_ALL);
	matrix_crypto_policy_set_blacklist_unverified(policy, FALSE);
	matrix_crypto_machine_set_policy(device->machine, policy);
}

static void
pair_setup(
	Pair *p
){
	p->held = NULL;
	p->server = mock_e2ee_new();
	p->alice = e2ee_device_new(p->server, E2EE_USER_A, "ALICE1");
	p->bob = e2ee_device_new(p->server, E2EE_USER_B, "BOB1");
	share_with_all(p->alice);
	share_with_all(p->bob);
	mock_e2ee_create_room(p->server, E2EE_ROOM, pair_members);
	e2ee_sync(p->alice);
	e2ee_sync(p->bob);
	e2ee_settle(p->alice, p->bob, NULL);
}

static void
pair_teardown(
	Pair *p
){
	e2ee_device_free(p->alice);
	e2ee_device_free(p->bob);
	mock_e2ee_free(p->server);
}

/* Room events the server holds. */
static guint
server_event_count(
	MockE2ee *server
){
	return json_array_get_length(json_object_get_array_member(json_object_get_object_member(server->rooms, E2EE_ROOM),
	                                                          "events"));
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

/* The id of the Megolm session @device sends with. */
static const gchar *
sending_session(
	E2eeDevice *device
){
	MatrixOutboundEntry *entry;

	entry = g_hash_table_lookup(device->machine->outbound, E2EE_ROOM);
	g_assert_nonnull(entry);
	return entry->session_id;
}

/* @device syncs and reads @text as the newest message. */
static void
assert_reads(
	E2eeDevice  *device,
	E2eeDevice  *other,
	const gchar *text
){
	g_autoptr(MatrixEvent) event = NULL;

	e2ee_sync(device);
	e2ee_settle(device, other, NULL);
	event = last_event(device);
	g_assert_cmpstr(body_of_decrypted(event), ==, text);
}

/* Queues @text without waiting. */
static MatrixEvent *
queue_text(
	E2eeDevice  *device,
	const gchar *text
){
	MatrixEvent *echo;
	GError *error = NULL;

	echo = matrix_room_send_text(matrix_client_get_room(device->client, E2EE_ROOM), text, NULL, &error);
	g_assert_no_error(error);
	return echo;
}

static void
wait_state(
	MatrixEvent    *echo,
	MatrixSendState state
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_event_get_send_state(echo) != state)
	{
		g_assert_cmpint(matrix_event_get_send_state(echo), !=,
		                state == MATRIX_SEND_STATE_SENT ? MATRIX_SEND_STATE_FAILED : MATRIX_SEND_STATE_SENT);
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* Sends @text, which must not go out: FAILED with @domain/@code, and the
 * server saw no event. */
static MatrixEvent *
assert_not_sent(
	Pair        *p,
	const gchar *text,
	gint         code
){
	MatrixEvent *echo;
	guint events;

	events = server_event_count(p->server);
	echo = queue_text(p->alice, text);
	wait_state(echo, MATRIX_SEND_STATE_FAILED);
	e2ee_settle(p->alice, p->bob, NULL);
	g_assert_error(matrix_event_get_send_error(echo), MATRIX_ERROR, code);
	g_assert_cmpuint(server_event_count(p->server), ==, events);
	return echo;
}

/* ── A new device's first message ────────────────────────────────────── */

/*
 * Bob signs in on a second device and writes while alice is away.  Her
 * next sync says that his devices changed and brings the new device's
 * room key.  @announced: FALSE when the server has not told alice of the
 * change yet, so that his list still passes for up to date.
 */
static void
new_device_writes(
	gboolean announced
){
	Pair p;
	E2eeDevice *bob2;
	MatrixUserDevices *user;

	pair_setup(&p);
	send_text(p.bob, "from the first device");
	assert_reads(p.alice, p.bob, "from the first device");
	user = matrix_crypto_machine_lookup_user_internal(p.alice->machine, E2EE_USER_B);
	g_assert_false(user->outdated);

	bob2 = e2ee_device_new(p.server, E2EE_USER_B, "BOB2");
	share_with_all(bob2);
	e2ee_sync(bob2);
	e2ee_settle(p.alice, bob2, NULL);
	send_text(bob2, "from the new device");
	if (!announced)
		json_object_remove_member(p.server->changed, E2EE_USER_A "|ALICE1");
	else
		g_assert_true(json_object_has_member(p.server->changed, E2EE_USER_A "|ALICE1"));
	assert_reads(p.alice, bob2, "from the new device");
	g_assert_cmpuint(p.alice->warnings, ==, 0);
	g_assert_cmpuint(stored_held_count(p.alice), ==, 0);
	send_text(bob2, "and once more");
	assert_reads(p.alice, bob2, "and once more");

	e2ee_device_free(bob2);
	pair_teardown(&p);
}

static void
test_new_device_same_batch(void)
{
	new_device_writes(TRUE);
}

static void
test_new_device_not_announced(void)
{
	new_device_writes(FALSE);
}

/*
 * A query that was on its way when the message came may have been answered
 * before the device existed: it does not count, another is sent.
 */
static void
test_new_device_query_in_flight(void)
{
	Pair p;
	E2eeDevice *bob2;
	MatrixUserDevices *user;
	g_autoptr(JsonObject) response = NULL;

	pair_setup(&p);
	bob2 = e2ee_device_new(p.server, E2EE_USER_B, "BOB2");
	share_with_all(bob2);
	e2ee_sync(bob2);
	e2ee_settle(p.alice, bob2, NULL);
	send_text(bob2, "hello");

	user = matrix_crypto_machine_lookup_user_internal(p.alice->machine, E2EE_USER_B);
	user->querying = 1;   /* as if one were on its way */
	response = e2ee_sync_response(p.server, E2EE_USER_A, "ALICE1");
	matrix_crypto_machine_handle_sync_internal(p.alice->machine, response);
	g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), ==, 1);
	/* it comes, and does not list the device */
	user->querying = 0;
	user->outdated = FALSE;
	user->listed_seq = p.alice->machine->query_seq;
	matrix_crypto_machine_process_pending_to_device_internal(p.alice->machine);
	g_assert_cmpuint(p.alice->warnings, ==, 0);
	e2ee_settle(p.alice, bob2, NULL);
	g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), ==, 0);
	g_assert_cmpuint(p.alice->warnings, ==, 0);
	g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(p.alice->machine, E2EE_ROOM, sending_session(bob2)));

	e2ee_device_free(bob2);
	pair_teardown(&p);
}

/* ── A one-time key we no longer have ────────────────────────────────── */

/* Alice forgets her Olm sessions; bob, who has not heard from her, goes on
 * with pre-key messages for a one-time key that is used up. */
static void
lose_sessions(
	Pair *p
){
	g_auto(GStrv) ids = NULL;
	guint i;

	send_text(p->bob, "one");
	assert_reads(p->alice, p->bob, "one");
	ids = matrix_store_list_pickle_ids(p->alice->store, MATRIX_E2EE_KIND_OLM, NULL);
	for (i = 0; ids[i] != NULL; i++)
		g_assert_true(matrix_store_set_pickle(p->alice->store, MATRIX_E2EE_KIND_OLM, ids[i], "", NULL));
	g_hash_table_remove_all(p->alice->machine->olm);
	/* a new Megolm session, whose key travels over the lost Olm one */
	matrix_crypto_machine_invalidate_outbound_internal(p->bob->machine, E2EE_USER_A);
}

static void
test_prekey_unwedges(void)
{
	Pair p;
	g_autoptr(MatrixEvent) lost = NULL;
	guint claims;
	gboolean known;

	for (known = TRUE; known >= FALSE; known--)
	{
		pair_setup(&p);
		lose_sessions(&p);
		/* also when the device is not known at the moment */
		if (!known)
			g_hash_table_remove(p.alice->machine->users, E2EE_USER_B);
		claims = mock_homeserver_count(p.server->mock, CLAIM_PATH);
		send_text(p.bob, "two");
		e2ee_sync(p.alice);
		e2ee_settle(p.alice, p.bob, NULL);
		g_clear_object(&lost);
		lost = last_event(p.alice);
		g_assert_null(body_of_decrypted(lost));
		g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), ==, claims + 1);
		g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), ==, 0);

		/* bob got a session alice has, and uses it from now on */
		e2ee_sync(p.bob);
		e2ee_settle(p.alice, p.bob, NULL);
		matrix_crypto_machine_invalidate_outbound_internal(p.bob->machine, E2EE_USER_A);
		send_text(p.bob, "three");
		assert_reads(p.alice, p.bob, "three");
		pair_teardown(&p);
	}
}

/* A pre-key message seen before is a replay: its session is there, so
 * nothing is wedged and no key is claimed. */
static void
test_prekey_replay_does_not_unwedge(void)
{
	Pair p;
	g_autoptr(JsonArray) inbox = NULL;
	guint claims;

	pair_setup(&p);
	send_text(p.bob, "one");
	inbox = json_array_ref(json_object_get_array_member(p.server->inbox, E2EE_USER_A "|ALICE1"));
	g_assert_cmpuint(json_array_get_length(inbox), ==, 1);
	assert_reads(p.alice, p.bob, "one");
	claims = mock_homeserver_count(p.server->mock, CLAIM_PATH);
	matrix_crypto_machine_handle_to_device_internal(p.alice->machine, json_array_get_object_element(inbox, 0));
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), ==, claims);
	pair_teardown(&p);
}

/* An unwedging whose claim failed is tried again after a minute, not an
 * hour, and before that not at all. */
static void
test_unwedge_failed_retries(void)
{
	Pair p;
	const gchar *key;
	gint64 *last;
	gint64 now;
	guint claims;

	pair_setup(&p);
	lose_sessions(&p);
	p.server->fail_claims = 1;
	claims = mock_homeserver_count(p.server->mock, CLAIM_PATH);
	send_text(p.bob, "two");
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), ==, claims + 1);
	key = matrix_crypto_machine_get_curve25519_key(p.bob->machine);
	last = g_hash_table_lookup(p.alice->machine->unwedged, key);
	g_assert_nonnull(last);
	now = g_get_real_time() / 1000;
	g_assert_cmpint(*last + MATRIX_E2EE_UNWEDGE_INTERVAL_MS, >, now);
	g_assert_cmpint(*last + MATRIX_E2EE_UNWEDGE_INTERVAL_MS, <=, now + MATRIX_E2EE_UNWEDGE_RETRY_MS);

	*last -= MATRIX_E2EE_UNWEDGE_RETRY_MS;   /* a minute later */
	matrix_crypto_machine_invalidate_outbound_internal(p.bob->machine, E2EE_USER_A);
	send_text(p.bob, "three");
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), ==, claims + 2);
	pair_teardown(&p);
}

/* ── A restart before a received key was acted on ────────────────────── */

/*
 * Bob's server does not answer, so alice holds bob's room key, whose
 * one-time key is used up and which the server deletes.  She restarts.
 * @tamper: the stored record was changed meanwhile.
 */
static void
restart_with_held(
	gboolean tamper
){
	Pair p;
	g_auto(GStrv) ids = NULL;
	g_autofree gchar *record = NULL;
	g_autofree gchar *session_id = NULL;

	p.server = mock_e2ee_new();
	p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
	p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
	share_with_all(p.bob);
	mock_e2ee_create_room(p.server, E2EE_ROOM, pair_members);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	p.server->query_failing = E2EE_USER_B;
	send_text(p.bob, "hello");
	session_id = g_strdup(sending_session(p.bob));
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), ==, 1);

	/* what is stored: one record, no key and no payload in the clear */
	ids = matrix_store_list_pickle_ids(p.alice->store, MATRIX_E2EE_KIND_HELD, NULL);
	g_assert_cmpuint(g_strv_length(ids), ==, 1);
	record = matrix_store_get_pickle(p.alice->store, MATRIX_E2EE_KIND_HELD, ids[0], NULL);
	g_assert_nonnull(strstr(record, "sealed"));
	g_assert_null(strstr(record, "session_key"));
	g_assert_null(strstr(record, "m.room_key"));
	g_assert_null(strstr(record, session_id));

	e2ee_device_stop(p.alice);
	p.server->query_failing = NULL;
	if (tamper)
	{
		g_autoptr(JsonObject) object = e2ee_parse(record);
		g_autofree gchar *changed = NULL;

		/* the same payload under another name */
		json_object_set_string_member(object, "sender", "@mallory:example.org");
		changed = matrix_json_object_to_string(object);
		g_assert_true(matrix_store_set_pickle(p.alice->store, MATRIX_E2EE_KIND_HELD, ids[0], changed, NULL));
		g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*unreadable held message*");
	}
	e2ee_device_start(p.alice);
	if (tamper)
		g_test_assert_expected_messages();
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	if (tamper)
		g_assert_null(matrix_crypto_machine_lookup_inbound_internal(p.alice->machine, E2EE_ROOM, session_id));
	else
	{
		g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(p.alice->machine, E2EE_ROOM, session_id));
		g_assert_cmpuint(stored_held_count(p.alice), ==, 0);
		/* and so did the Olm session it came over */
		g_assert_true(matrix_crypto_machine_has_olm_session_internal(
			p.alice->machine, matrix_crypto_machine_get_curve25519_key(p.bob->machine)));
		g_assert_cmpuint(g_queue_get_length(&p.alice->machine->olm_provisional), ==, 0);
		matrix_crypto_machine_invalidate_outbound_internal(p.bob->machine, E2EE_USER_A);
		send_text(p.bob, "again");
		assert_reads(p.alice, p.bob, "again");
	}
	pair_teardown(&p);
}

static void
test_held_survives_restart(void)
{
	restart_with_held(FALSE);
}

static void
test_held_tampered(void)
{
	restart_with_held(TRUE);
}

/* ── Key claims that fail ────────────────────────────────────────────── */

/* One failed claim: the message goes out a little later, readable. */
static void
test_claim_fails_once(void)
{
	Pair p;

	pair_setup(&p);
	p.server->fail_claims = 1;
	send_text(p.alice, "hello");
	g_assert_cmpuint(p.server->fail_claims, ==, 0);
	assert_reads(p.bob, p.alice, "hello");
	pair_teardown(&p);
}

/* Claims that keep failing: the message fails, visibly, and the server
 * never sees it; a retry later sends it. */
static void
test_claim_keeps_failing(void)
{
	Pair p;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;

	pair_setup(&p);
	p.server->fail_claims = 1000;
	echo = assert_not_sent(&p, "hello", MATRIX_ERROR_HTTP);
	/* first try and every retry */
	g_assert_cmpuint(1000 - p.server->fail_claims, ==,
	                 matrix_send_queue_get_max_retries(matrix_client_get_send_queue(p.alice->client)) + 1);
	g_assert_nonnull(strstr(matrix_event_get_send_error(echo)->message, "BOB1"));

	p.server->fail_claims = 0;
	g_assert_true(matrix_send_queue_retry(matrix_client_get_send_queue(p.alice->client), echo, &error));
	g_assert_no_error(error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	assert_reads(p.bob, p.alice, "hello");
	pair_teardown(&p);
}

static void
on_olm_ensured(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GError **error = user_data;

	if (matrix_crypto_machine_ensure_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, error))
		*error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_FAILED, "it succeeded");
}

/* Whoever waits for a claim already on its way hears that it failed. */
static void
test_claim_waiter_hears(void)
{
	Pair p;
	g_autoptr(GPtrArray) devices = g_ptr_array_new();
	GError *errors[2] = { NULL, NULL };
	guint i;

	pair_setup(&p);
	g_ptr_array_add(devices, matrix_crypto_machine_get_device(p.alice->machine, E2EE_USER_B, "BOB1"));
	g_assert_nonnull(g_ptr_array_index(devices, 0));
	p.server->fail_claims = 1;
	for (i = 0; i < 2; i++)
		matrix_crypto_machine_ensure_olm_async_internal(p.alice->machine, devices, NULL, on_olm_ensured, &errors[i]);
	while (errors[0] == NULL || errors[1] == NULL)
		g_main_context_iteration(NULL, TRUE);
	for (i = 0; i < 2; i++)
	{
		g_assert_error(errors[i], MATRIX_ERROR, MATRIX_ERROR_HTTP);
		g_error_free(errors[i]);
	}
	pair_teardown(&p);
}

/* Seconds since @start (monotonic). */
static gdouble
seconds_since(
	gint64 start
){
	return (gdouble)(g_get_monotonic_time() - start) / G_USEC_PER_SEC;
}

/* What bob was told about the room's session, or NULL. */
static const gchar *
withheld_from_bob(
	Pair *p
){
	MatrixOutboundEntry *entry = g_hash_table_lookup(p->alice->machine->outbound, E2EE_ROOM);

	return g_hash_table_lookup(entry->withheld, E2EE_USER_B "|BOB1");
}

static MatrixServerState *
bobs_server(
	Pair *p
){
	return matrix_crypto_machine_lookup_user_internal(p->alice->machine, E2EE_USER_B)->server;
}

/*
 * The homeserver answers, and says that bob's own server did not.  With
 * the send queue as it comes, nobody retrying by hand and no clock moved:
 * the message waits for his server a few seconds, then goes out without
 * him, and so does the one behind it.  He is told.  After that his server
 * holds up nothing, now or after a restart, and is not asked with every
 * message.  When it is back he reads on.
 */
static void
test_claim_remote_silent(void)
{
	Pair p;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(MatrixEvent) two = NULL;
	guint claims;
	gint64 start;

	pair_setup(&p);
	matrix_send_queue_set_backoff_ms(matrix_client_get_send_queue(p.alice->client),
	                                 MATRIX_SEND_QUEUE_DEFAULT_BACKOFF_MS);
	p.server->claim_failing = E2EE_USER_B;
	start = g_get_monotonic_time();
	one = queue_text(p.alice, "one");
	two = queue_text(p.alice, "two");
	wait_state(one, MATRIX_SEND_STATE_SENT);
	g_assert_cmpfloat(seconds_since(start), >, 8.0);
	g_assert_cmpfloat(seconds_since(start), <, 20.0);
	wait_state(two, MATRIX_SEND_STATE_SENT);
	g_assert_cmpstr(withheld_from_bob(&p), ==, "m.no_olm");
	e2ee_settle(p.alice, p.bob, NULL);

	claims = mock_homeserver_count(p.server->mock, CLAIM_PATH);
	g_assert_cmpuint(claims, <=, 6);
	send_text(p.alice, "three");
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), ==, claims);   /* backing off */

	e2ee_device_stop(p.alice);
	e2ee_device_start(p.alice);
	share_with_all(p.alice);
	/* the server gives the room again */
	json_object_remove_member(p.server->cursors, E2EE_USER_A "|ALICE1|" E2EE_ROOM);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	start = g_get_monotonic_time();
	matrix_crypto_machine_invalidate_outbound_internal(p.alice->machine, E2EE_USER_B);   /* a new session: told anew */
	send_text(p.alice, "four");
	g_assert_cmpfloat(seconds_since(start), <, 5.0);

	p.server->claim_failing = NULL;
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_QUERY_RETRY_MAX_US;
	send_text(p.alice, "five");
	g_assert_false(bobs_server(&p)->silent);
	assert_reads(p.bob, p.alice, "five");
	matrix_e2ee_clock_skew_us = 0;
	pair_teardown(&p);
}

static gboolean
on_server_back(
	gpointer user_data
){
	((MockE2ee *)user_data)->claim_failing = NULL;
	return G_SOURCE_REMOVE;
}

/* His server is back within those seconds: the message was not sent
 * without his key. */
static void
test_claim_remote_back(void)
{
	Pair p;

	pair_setup(&p);
	p.server->claim_failing = E2EE_USER_B;
	g_timeout_add(1500, on_server_back, p.server);
	send_text(p.alice, "hello");
	assert_reads(p.bob, p.alice, "hello");
	pair_teardown(&p);
}

/* The client goes away while a message waits for somebody's server: the
 * wait ends quietly. */
static void
test_claim_stop_while_waiting(void)
{
	Pair p;
	g_autoptr(MatrixEvent) echo = NULL;
	gint64 end;

	pair_setup(&p);
	p.server->claim_failing = E2EE_USER_B;
	echo = queue_text(p.alice, "hello");
	while (mock_homeserver_count(p.server->mock, CLAIM_PATH) < 2)
		g_main_context_iteration(NULL, TRUE);
	e2ee_device_stop(p.alice);
	end = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
	while (g_get_monotonic_time() < end)
	{
		if (!g_main_context_iteration(NULL, FALSE))
			g_usleep(10000);
	}
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), <=, 3);
	pair_teardown(&p);
}

/*
 * A server that answers now and then, without a key, and is silent again
 * the next time does not get its few seconds every time: once an hour at
 * most, and only when it was of use in between.
 */
static void
test_claim_one_grace(void)
{
	Pair p;
	MatrixServerState *server;
	g_autoptr(JsonObject) otks = NULL;
	g_autoptr(JsonObject) fallbacks = NULL;
	guint round;

	pair_setup(&p);
	otks = e2ee_copy(json_object_get_object_member(p.server->otks, E2EE_USER_B "|BOB1"));
	fallbacks = e2ee_copy(json_object_get_object_member(p.server->fallbacks, E2EE_USER_B "|BOB1"));
	json_object_remove_member(p.server->otks, E2EE_USER_B "|BOB1");
	json_object_remove_member(p.server->fallbacks, E2EE_USER_B "|BOB1");
	server = bobs_server(&p);
	for (round = 0; round < 4; round++)
	{
		MatrixDevice *device = matrix_crypto_machine_get_device(p.alice->machine, E2EE_USER_B, "BOB1");
		gint64 start = g_get_monotonic_time();

		/* a device nothing is known of, as another of his would be */
		device->keyless = FALSE;
		matrix_crypto_machine_invalidate_outbound_internal(p.alice->machine, E2EE_USER_B);
		p.server->claim_failing = E2EE_USER_B;
		send_text(p.alice, "silent");
		if (round == 0)
			g_assert_cmpfloat(seconds_since(start), >, 8.0);
		else
			g_assert_cmpfloat(seconds_since(start), <, 5.0);
		matrix_e2ee_clock_skew_us += MATRIX_E2EE_QUERY_RETRY_MAX_US;
		p.server->claim_failing = NULL;
		send_text(p.alice, "answered, without a key");
		g_assert_false(server->silent);
	}
	/* hours are not enough either */
	server->useful = FALSE;
	matrix_e2ee_clock_skew_us += 2 * MATRIX_E2EE_GRACE_INTERVAL_MS * 1000;
	matrix_server_state_claimed_internal(server, FALSE);
	g_assert_false(matrix_server_state_awaited_internal(server));

	/* it gives a key: from an hour after the last wait on, another */
	json_object_set_object_member(p.server->otks, E2EE_USER_B "|BOB1", g_steal_pointer(&otks));
	json_object_set_object_member(p.server->fallbacks, E2EE_USER_B "|BOB1", g_steal_pointer(&fallbacks));
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_QUERY_RETRY_MAX_US;
	send_text(p.alice, "with a key");
	g_assert_true(server->useful);
	matrix_server_state_claimed_internal(server, FALSE);
	g_assert_true(matrix_server_state_awaited_internal(server));
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_GRACE_MS * 1000;
	g_assert_false(matrix_server_state_awaited_internal(server));
	server->useful = TRUE;
	matrix_server_state_claimed_internal(server, FALSE);
	g_assert_false(matrix_server_state_awaited_internal(server));   /* not within the hour */
	matrix_e2ee_clock_skew_us = 0;
	pair_teardown(&p);
}

/*
 * A device known to have no key to give does not hold up the room when a
 * later claim fails altogether.  Every message asks for one: the first
 * after it uploaded some is read, whatever came before.
 */
static void
test_claim_known_keyless(void)
{
	Pair p;
	g_autoptr(JsonObject) otks = NULL;
	guint claims;

	pair_setup(&p);
	otks = e2ee_copy(json_object_get_object_member(p.server->otks, E2EE_USER_B "|BOB1"));
	json_object_remove_member(p.server->otks, E2EE_USER_B "|BOB1");
	json_object_remove_member(p.server->fallbacks, E2EE_USER_B "|BOB1");
	send_text(p.alice, "one");
	g_assert_cmpstr(withheld_from_bob(&p), ==, "m.no_olm");
	claims = mock_homeserver_count(p.server->mock, CLAIM_PATH);
	send_text(p.alice, "two");
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), ==, claims + 1);

	p.server->fail_claims = 1000;
	send_text(p.alice, "three");
	g_assert_cmpuint(p.server->fail_claims, ==, 999);
	/* and by what is stored, after a restart */
	e2ee_device_stop(p.alice);
	e2ee_device_start(p.alice);
	share_with_all(p.alice);
	json_object_remove_member(p.server->cursors, E2EE_USER_A "|ALICE1|" E2EE_ROOM);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpstr(withheld_from_bob(&p), ==, "m.no_olm");
	send_text(p.alice, "four");
	g_assert_cmpuint(p.server->fail_claims, ==, 998);

	p.server->fail_claims = 0;
	json_object_set_object_member(p.server->otks, E2EE_USER_B "|BOB1", g_steal_pointer(&otks));
	send_text(p.alice, "five");
	assert_reads(p.bob, p.alice, "five");
	pair_teardown(&p);
}

/*
 * A short outage of bob's server, at the timings as they are.  Back right
 * after the wait for it, the next message asks it again.  Back later, the
 * pause is ten seconds and no more; or none, when it shows that it is
 * there: bob writes.
 */
static void
test_claim_after_outage(void)
{
	guint round;

	for (round = 0; round < 3; round++)
	{
		Pair p;
		MatrixServerState *server;
		guint claims;

		pair_setup(&p);
		server = bobs_server(&p);
		p.server->claim_failing = E2EE_USER_B;
		send_text(p.alice, "during");
		g_assert_cmpuint(server->claim_failures, ==, 0);
		if (round > 0)
		{
			send_text(p.alice, "still during");   /* asks once more, then pauses */
			g_assert_cmpuint(server->claim_failures, ==, 1);
			g_assert_cmpint(server->claim_retry_us - g_get_monotonic_time(), <=, 10 * G_USEC_PER_SEC);
			claims = mock_homeserver_count(p.server->mock, CLAIM_PATH);
			send_text(p.alice, "and still");
			g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), ==, claims);
		}
		p.server->claim_failing = NULL;
		if (round == 1)
		{
			send_text(p.bob, "I am here");
			e2ee_sync(p.alice);
			e2ee_settle(p.alice, p.bob, NULL);
		}
		else if (round == 2)
			matrix_e2ee_clock_skew_us += 10 * G_USEC_PER_SEC;
		send_text(p.alice, "after");
		assert_reads(p.bob, p.alice, "after");
		matrix_e2ee_clock_skew_us = 0;
		pair_teardown(&p);
	}
}

/* A server that sends events but answers nothing cuts its pause short now
 * and then, not with every event. */
static void
test_claim_alive_but_silent(void)
{
	Pair p;
	MatrixServerState *server;
	guint i;

	pair_setup(&p);
	server = bobs_server(&p);
	matrix_server_state_claimed_internal(server, FALSE);
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_GRACE_MS * 1000;
	matrix_server_state_claimed_internal(server, FALSE);   /* the last of the wait */
	g_assert_true(matrix_server_state_claim_due_internal(server));
	for (i = 0; i < 4; i++)
	{
		matrix_server_state_claimed_internal(server, FALSE);
		g_assert_false(matrix_server_state_claim_due_internal(server));
		matrix_crypto_machine_server_alive_internal(p.alice->machine, E2EE_USER_B);
		g_assert_true(matrix_server_state_claim_due_internal(server));
		matrix_server_state_claimed_internal(server, FALSE);
		matrix_crypto_machine_server_alive_internal(p.alice->machine, E2EE_USER_B);
		g_assert_false(matrix_server_state_claim_due_internal(server));
		matrix_e2ee_clock_skew_us += MATRIX_E2EE_ALIVE_INTERVAL_US;
	}
	g_assert_cmpuint(server->claim_failures, ==, 8);   /* still counted */
	matrix_e2ee_clock_skew_us = 0;
	pair_teardown(&p);

	/* a message is enough of an event, one that brings no key too */
	pair_setup(&p);
	send_text(p.bob, "with a key");
	assert_reads(p.alice, p.bob, "with a key");
	server = bobs_server(&p);
	for (i = 0; i < 3; i++)
		matrix_server_state_claimed_internal(server, FALSE);
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_GRACE_MS * 1000;
	for (i = 0; i < 3; i++)
		matrix_server_state_claimed_internal(server, FALSE);
	g_assert_false(matrix_server_state_claim_due_internal(server));
	send_text(p.bob, "without");
	g_assert_false(matrix_server_state_claim_due_internal(server));
	assert_reads(p.alice, p.bob, "without");
	g_assert_true(matrix_server_state_claim_due_internal(server));
	matrix_e2ee_clock_skew_us = 0;
	pair_teardown(&p);
}

/* A device whose server answers but has no key for it does not hold up
 * the room, not even once. */
static void
test_claim_no_keys(void)
{
	Pair p;
	guint claims;

	pair_setup(&p);
	json_object_remove_member(p.server->otks, E2EE_USER_B "|BOB1");
	json_object_remove_member(p.server->fallbacks, E2EE_USER_B "|BOB1");
	claims = mock_homeserver_count(p.server->mock, CLAIM_PATH);
	send_text(p.alice, "hello");
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, CLAIM_PATH), ==, claims + 1);
	pair_teardown(&p);
}

/* Nor does a failing claim for a device that is not to have the key. */
static void
test_claim_blocked_device(void)
{
	Pair p;
	g_autoptr(GError) error = NULL;

	pair_setup(&p);
	g_assert_true(matrix_crypto_machine_set_device_local_trust(p.alice->machine, E2EE_USER_B, "BOB1",
	                                                           MATRIX_DEVICE_LOCAL_TRUST_BLOCKED, &error));
	g_assert_no_error(error);
	p.server->fail_claims = 1000;
	send_text(p.alice, "hello");
	pair_teardown(&p);
}

/* ── Device queries that fail ────────────────────────────────────────── */

/* @failures failed queries before alice knows any device of bob's. */
static void
query_setup(
	Pair *p,
	guint failures
){
	p->held = NULL;
	p->server = mock_e2ee_new();
	p->alice = e2ee_device_new(p->server, E2EE_USER_A, "ALICE1");
	p->bob = e2ee_device_new(p->server, E2EE_USER_B, "BOB1");
	share_with_all(p->alice);
	mock_e2ee_create_room(p->server, E2EE_ROOM, pair_members);
	e2ee_sync(p->bob);
	e2ee_settle(p->alice, p->bob, NULL);
	p->server->fail_queries = failures;
	e2ee_sync(p->alice);
	e2ee_settle(p->alice, p->bob, NULL);
}

static void
test_query_fails_twice(void)
{
	Pair p;

	query_setup(&p, 2);   /* after the sync, and before sending */
	g_assert_cmpuint(p.server->fail_queries, ==, 1);
	send_text(p.alice, "hello");
	g_assert_cmpuint(p.server->fail_queries, ==, 0);
	assert_reads(p.bob, p.alice, "hello");
	pair_teardown(&p);
}

static void
test_query_keeps_failing(void)
{
	Pair p;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;

	query_setup(&p, 1000);
	echo = assert_not_sent(&p, "hello", MATRIX_ERROR_HTTP);
	p.server->fail_queries = 0;
	g_assert_true(matrix_send_queue_retry(matrix_client_get_send_queue(p.alice->client), echo, &error));
	g_assert_no_error(error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	assert_reads(p.bob, p.alice, "hello");

	/* A list we have, although an old one, is enough to go on. */
	p.server->fail_queries = 1000;
	e2ee_mark_changed(p.server, E2EE_USER_B);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	send_text(p.alice, "with the old list");
	assert_reads(p.bob, p.alice, "with the old list");
	pair_teardown(&p);
}

/* More members than one query names: all are asked about before the key is
 * shared, however many queries that takes. */
static void
test_query_many_members(void)
{
	Pair p;
	g_autoptr(GPtrArray) members = g_ptr_array_new_with_free_func(g_free);
	guint i;

	p.server = mock_e2ee_new();
	p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
	p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
	share_with_all(p.alice);
	g_ptr_array_add(members, g_strdup(E2EE_USER_A));
	for (i = 0; i < 2 * MATRIX_E2EE_MAX_QUERY_USERS; i++)
		g_ptr_array_add(members, g_strdup_printf("@member%u:example.org", i));
	g_ptr_array_add(members, g_strdup(E2EE_USER_B));
	g_ptr_array_add(members, NULL);
	mock_e2ee_create_room(p.server, E2EE_ROOM, (const gchar * const *)members->pdata);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	p.server->fail_queries = 1;   /* the one after the sync */
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	send_text(p.alice, "hello");
	for (i = 0; g_ptr_array_index(members, i) != NULL; i++)
		g_assert_true(matrix_crypto_machine_lookup_user_internal(p.alice->machine, g_ptr_array_index(members, i))->listed);
	assert_reads(p.bob, p.alice, "hello");
	pair_teardown(&p);
}

/* The same outage while bob's devices are not known yet: his server
 * fails the queries.  Counted with those of the wait, the first pause
 * would be minutes long. */
static void
test_query_after_outage(void)
{
	guint round;

	for (round = 0; round < 3; round++)
	{
		Pair p;
		MatrixUserDevices *user;

		p.server = mock_e2ee_new();
		p.server->query_failing = E2EE_USER_B;
		p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
		p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
		share_with_all(p.alice);
		mock_e2ee_create_room(p.server, E2EE_ROOM, pair_members);
		e2ee_sync(p.bob);
		e2ee_sync(p.alice);
		e2ee_settle(p.alice, p.bob, NULL);
		send_text(p.alice, "during");
		user = matrix_crypto_machine_lookup_user_internal(p.alice->machine, E2EE_USER_B);
		g_assert_cmpuint(user->query_failures, ==, 1);
		if (round > 0)
		{
			send_text(p.alice, "still during");
			g_assert_cmpuint(user->query_failures, ==, 1);
			g_assert_cmpint(user->query_retry_us - g_get_monotonic_time(), <=, 10 * G_USEC_PER_SEC);
		}
		p.server->query_failing = NULL;
		if (round == 1)
		{
			send_text(p.bob, "I am here");
			e2ee_sync(p.alice);
			e2ee_settle(p.alice, p.bob, NULL);
		}
		else if (round == 2)
			matrix_e2ee_clock_skew_us += 10 * G_USEC_PER_SEC;
		send_text(p.alice, "after");
		assert_reads(p.bob, p.alice, "after");
		matrix_e2ee_clock_skew_us = 0;
		pair_teardown(&p);
	}
}

static gboolean
on_query_back(
	gpointer user_data
){
	((MockE2ee *)user_data)->query_failing = NULL;
	return G_SOURCE_REMOVE;
}

/*
 * A new member whose server fails the first queries about them gets the same
 * few seconds as for a claim, and reads the first message; a server that
 * stays silent holds it up no longer than that.
 */
static void
test_query_remote_fails_once(void)
{
	Pair p;
	gint64 start;

	p.server = mock_e2ee_new();
	p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
	p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
	share_with_all(p.alice);
	mock_e2ee_create_room(p.server, E2EE_ROOM, pair_members);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	p.server->query_failing = E2EE_USER_B;
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_timeout_add(1500, on_query_back, p.server);
	start = g_get_monotonic_time();
	send_text(p.alice, "hello");
	g_assert_cmpfloat(seconds_since(start), <, 8.0);
	assert_reads(p.bob, p.alice, "hello");
	pair_teardown(&p);
}

static void
test_query_remote_silent(void)
{
	Pair p;
	gint64 start;

	p.server = mock_e2ee_new();
	p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
	p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
	share_with_all(p.alice);
	mock_e2ee_create_room(p.server, E2EE_ROOM, pair_members);
	p.server->query_failing = E2EE_USER_B;
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	start = g_get_monotonic_time();
	send_text(p.alice, "one");
	g_assert_cmpfloat(seconds_since(start), <, 20.0);
	start = g_get_monotonic_time();
	send_text(p.alice, "two");
	g_assert_cmpfloat(seconds_since(start), <, 5.0);
	pair_teardown(&p);
}

/*
 * After a restart every list counts as old.  In a room of more members
 * than one query names, all of them are brought up to date before the key
 * is shared: whoever signed in on a new device meanwhile reads the next
 * message, whichever query names them.
 */
static void
test_query_many_outdated(void)
{
	Pair p;
	g_autoptr(GPtrArray) members = g_ptr_array_new_with_free_func(g_free);
	g_autoptr(GPtrArray) fresh = g_ptr_array_new_with_free_func((GDestroyNotify)e2ee_device_free);
	GHashTableIter iter;
	gpointer value;
	guint queries;
	guint i;

	p.server = mock_e2ee_new();
	p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
	p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
	share_with_all(p.alice);
	g_ptr_array_add(members, g_strdup(E2EE_USER_A));
	for (i = 0; i < 2 * MATRIX_E2EE_MAX_QUERY_USERS + 500; i++)
		g_ptr_array_add(members, g_strdup_printf("@member%u:example.org", i));
	g_ptr_array_add(members, g_strdup(E2EE_USER_B));
	g_ptr_array_add(members, NULL);
	mock_e2ee_create_room(p.server, E2EE_ROOM, (const gchar * const *)members->pdata);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	send_text(p.alice, "hello");
	e2ee_device_stop(p.alice);
	for (i = 0; i < 6; i++)
		g_ptr_array_add(fresh, e2ee_device_new(p.server, g_ptr_array_index(members, 1 + i * 480), "FRESH"));

	/* she sends before her first sync has the lists asked for */
	e2ee_device_start(p.alice);
	share_with_all(p.alice);
	json_object_remove_member(p.server->cursors, E2EE_USER_A "|ALICE1|" E2EE_ROOM);
	{
		g_autoptr(JsonObject) response = e2ee_sync_response(p.server, E2EE_USER_A, "ALICE1");
		g_autoptr(GError) error = NULL;

		json_object_set_string_member(response, "next_batch", "s1");
		g_assert_true(matrix_client_process_sync_internal(p.alice->client, response, &error));
		g_assert_no_error(error);
	}
	queries = mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query");
	send_text(p.alice, "after the restart");
	g_assert_cmpuint(mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query") - queries, <=, 6);
	g_hash_table_iter_init(&iter, p.alice->machine->users);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		g_assert_false(((MatrixUserDevices *)value)->outdated);
	for (i = 0; i < fresh->len; i++)
		assert_reads(g_ptr_array_index(fresh, i), p.alice, "after the restart");
	pair_teardown(&p);
}

/* ── Who may fill what is held ───────────────────────────────────────── */

static void
on_flood_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	(*(guint *)user_data)++;
}

/* @n messages from @from to @to; @sessions: each over an Olm session of
 * its own. */
static void
flood(
	E2eeDevice *from,
	E2eeDevice *to,
	guint       n,
	gboolean    sessions
){
	const gchar *users[] = { to->user_id, NULL };
	g_autoptr(GPtrArray) devices = g_ptr_array_new();
	guint done = 0;
	guint i;

	matrix_crypto_machine_ensure_devices_async_internal(from->machine, users, NULL, NULL, NULL);
	e2ee_settle_one(from);
	g_ptr_array_add(devices, matrix_crypto_machine_get_device(from->machine, to->user_id, to->device_id));
	g_assert_nonnull(g_ptr_array_index(devices, 0));
	for (i = 0; i < n; i++)
	{
		g_autoptr(JsonObject) content = json_object_new();

		if (sessions)
			g_hash_table_remove_all(from->machine->olm);
		matrix_crypto_machine_send_olm_async_internal(from->machine, devices, "org.example.x", content,
		                                              on_flood_sent, &done);
		while (done <= i)
			g_main_context_iteration(NULL, TRUE);
	}
	e2ee_settle_one(from);
}

/* A device of @user the server does not list (any more). */
static E2eeDevice *
unlisted_device(
	MockE2ee    *server,
	const gchar *user
){
	E2eeDevice *device = e2ee_device_new(server, user, "HIDDEN");

	json_object_remove_member(json_object_get_object_member(server->device_keys, user), "HIDDEN");
	return device;
}

/* Fills what alice may hold with messages of @hostile devices on one
 * server while she waits for the list of bob's new device: his key is
 * still there when the list comes. */
static void
flooded(
	const gchar * const *hostile,
	guint                each
){
	Pair p;
	E2eeDevice *bob2;
	guint i;

	pair_setup(&p);
	bob2 = e2ee_device_new(p.server, E2EE_USER_B, "BOB2");
	share_with_all(bob2);
	e2ee_sync(bob2);
	e2ee_settle(p.alice, bob2, NULL);
	send_text(bob2, "from the new device");
	p.server->query_failing = E2EE_USER_B;
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, bob2, NULL);
	g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), ==, 1);
	for (i = 0; hostile[i] != NULL; i++)
	{
		E2eeDevice *device = unlisted_device(p.server, hostile[i]);

		flood(device, p.alice, each, FALSE);
		e2ee_sync(p.alice);
		e2ee_settle(p.alice, device, NULL);
		e2ee_device_free(device);
	}
	g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), <=, MATRIX_E2EE_MAX_PENDING_TO_DEVICE);
	p.server->query_failing = NULL;
	e2ee_mark_changed(p.server, E2EE_USER_B);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, bob2, NULL);
	g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(p.alice->machine, E2EE_ROOM, sending_session(bob2)));
	e2ee_device_free(bob2);
	pair_teardown(&p);
}

static void
test_held_one_sender_floods(void)
{
	static const gchar *const hostile[] = { "@mallory:example.net", NULL };

	flooded(hostile, MATRIX_E2EE_MAX_PENDING_TO_DEVICE + 20);
}

static void
test_held_one_server_floods(void)
{
	static const gchar *const hostile[] = {
		"@m1:example.net", "@m2:example.net", "@m3:example.net", "@m4:example.net", "@m5:example.net",
		"@m6:example.net", "@m7:example.net", "@m8:example.net", "@m9:example.net", "@m10:example.net", NULL
	};

	flooded(hostile, MATRIX_E2EE_MAX_PENDING_TO_DEVICE / 10 + 5);
}

/* However many such messages a sync brings, one query follows. */
static void
test_held_query_storm(void)
{
	Pair p;
	E2eeDevice *mallory;
	guint queries;
	guint i;

	pair_setup(&p);
	mallory = unlisted_device(p.server, "@mallory:example.net");
	for (i = 0; i < 3; i++)
	{
		flood(mallory, p.alice, 60, TRUE);
		e2ee_mark_changed(p.server, E2EE_USER_B);
		queries = mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query");
		e2ee_sync(p.alice);
		e2ee_settle(p.alice, mallory, NULL);
		g_assert_cmpuint(mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query"), <=, queries + 1);
	}
	e2ee_device_free(mallory);
	pair_teardown(&p);
}

/* ── How long something is held ──────────────────────────────────────── */

/*
 * The server answers the query about bob from an old copy, without his new
 * device, and says that his devices changed a little later: the key that
 * came with the first message is still there.
 */
static void
test_new_device_stale_answer(void)
{
	Pair p;
	E2eeDevice *bob2;
	JsonObject *mine;
	JsonObject *keys;

	pair_setup(&p);
	bob2 = e2ee_device_new(p.server, E2EE_USER_B, "BOB2");
	share_with_all(bob2);
	e2ee_sync(bob2);
	e2ee_settle(p.alice, bob2, NULL);
	send_text(bob2, "from the new device");
	mine = json_object_get_object_member(p.server->device_keys, E2EE_USER_B);
	keys = e2ee_copy(json_object_get_object_member(mine, "BOB2"));
	json_object_remove_member(mine, "BOB2");
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, bob2, NULL);
	g_assert_cmpuint(stored_held_count(p.alice), ==, 1);
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_HELD_UNLISTED_MS * 1000 / 2;
	json_object_set_object_member(mine, "BOB2", keys);
	e2ee_mark_changed(p.server, E2EE_USER_B);
	assert_reads(p.alice, bob2, "from the new device");
	g_assert_cmpuint(p.alice->warnings, ==, 0);
	g_assert_cmpuint(stored_held_count(p.alice), ==, 0);
	matrix_e2ee_clock_skew_us = 0;
	e2ee_device_free(bob2);
	pair_teardown(&p);
}

/*
 * What is held for a user whose server is dead does not have it asked more
 * often than any other dead server, before or after a restart, and goes
 * after a day.
 */
static void
test_held_dead_server(void)
{
	Pair p;
	MatrixUserDevices *user;
	guint restart;
	guint i;

	p.server = mock_e2ee_new();
	p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
	p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
	share_with_all(p.bob);
	mock_e2ee_create_room(p.server, E2EE_ROOM, pair_members);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	p.server->query_failing = E2EE_USER_B;
	send_text(p.bob, "hello");
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	for (restart = 0; restart < 2; restart++)
	{
		g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), ==, 1);
		user = matrix_crypto_machine_lookup_user_internal(p.alice->machine, E2EE_USER_B);
		for (i = 0; i < 9; i++)
		{
			guint queries;

			matrix_e2ee_clock_skew_us += MAX(user->query_retry_us - matrix_e2ee_monotonic_us(), 0);
			queries = mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query");
			matrix_crypto_machine_after_sync_internal(p.alice->machine);
			e2ee_settle(p.alice, p.bob, NULL);
			g_assert_cmpuint(mock_homeserver_count(p.server->mock, "/_matrix/client/v3/keys/query"), ==,
			                 queries + 1);
		}
		g_assert_cmpint(user->query_retry_us - matrix_e2ee_monotonic_us(), >,
		                MATRIX_E2EE_QUERY_RETRY_MAX_US - 10 * G_USEC_PER_SEC);
		if (restart == 0)
		{
			e2ee_device_stop(p.alice);
			e2ee_device_start(p.alice);
		}
	}
	matrix_e2ee_clock_skew_us += MATRIX_E2EE_HELD_MAX_MS * 1000;
	e2ee_device_stop(p.alice);
	e2ee_device_start(p.alice);
	matrix_crypto_machine_after_sync_internal(p.alice->machine);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_cmpuint(g_queue_get_length(&p.alice->machine->pending_to_device), ==, 0);
	g_assert_cmpuint(stored_held_count(p.alice), ==, 0);
	matrix_e2ee_clock_skew_us = 0;
	pair_teardown(&p);
}

/* ── A batch the store does not take ─────────────────────────────────── */

/* The memory store with batches: writes are kept until the commit, and
 * the next @batch_failures commits fail and drop them. */
static struct
{
	gboolean    open;
	guint       failures;
	GPtrArray  *writes;   /* kind, id, json, ... */
	gboolean  (*set_pickle)(MatrixStore *, const gchar *, const gchar *, const gchar *, GError **);
} batch;

static gboolean
batch_begin(
	MatrixStore  *store,
	GError      **error
){
	if (batch.open)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "a batch is open");
		return FALSE;
	}
	batch.open = TRUE;
	batch.writes = g_ptr_array_new_with_free_func(g_free);
	return TRUE;
}

static gboolean
batch_set_pickle(
	MatrixStore  *store,
	const gchar  *kind,
	const gchar  *id,
	const gchar  *json,
	GError      **error
){
	if (!batch.open)
		return batch.set_pickle(store, kind, id, json, error);
	g_ptr_array_add(batch.writes, g_strdup(kind));
	g_ptr_array_add(batch.writes, g_strdup(id));
	g_ptr_array_add(batch.writes, g_strdup(json));
	return TRUE;
}

static void
batch_rollback(
	MatrixStore *store
){
	batch.open = FALSE;
	g_clear_pointer(&batch.writes, g_ptr_array_unref);
}

static gboolean
batch_commit(
	MatrixStore  *store,
	GError      **error
){
	guint i;

	batch.open = FALSE;
	if (batch.failures > 0)
	{
		batch.failures--;
		batch_rollback(store);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "the disk is full");
		return FALSE;
	}
	for (i = 0; i < batch.writes->len; i += 3)
		if (!batch.set_pickle(store, g_ptr_array_index(batch.writes, i), g_ptr_array_index(batch.writes, i + 1),
		                      g_ptr_array_index(batch.writes, i + 2), error))
			return FALSE;
	batch_rollback(store);
	return TRUE;
}

/*
 * The store does not take the writes of a received message, twice.  They
 * are written after the next sync, so that a restart finds the session,
 * the used one-time key gone and the message, which was held.
 */
static void
test_held_batch_fails(void)
{
	Pair p;
	MatrixStoreInterface *iface;
	MatrixStoreInterface saved;
	g_autofree gchar *session_id = NULL;
	g_autofree gchar *before = NULL;
	g_autofree gchar *after = NULL;

	p.server = mock_e2ee_new();
	p.alice = e2ee_device_new(p.server, E2EE_USER_A, "ALICE1");
	p.bob = e2ee_device_new(p.server, E2EE_USER_B, "BOB1");
	share_with_all(p.bob);
	mock_e2ee_create_room(p.server, E2EE_ROOM, pair_members);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	p.server->query_failing = E2EE_USER_B;
	send_text(p.bob, "hello");
	session_id = g_strdup(sending_session(p.bob));

	iface = MATRIX_STORE_GET_IFACE(p.alice->store);
	saved = *iface;
	batch.set_pickle = iface->set_pickle;
	iface->begin_batch = batch_begin;
	iface->commit_batch = batch_commit;
	iface->rollback_batch = batch_rollback;
	iface->set_pickle = batch_set_pickle;
	batch.failures = 2;
	before = matrix_store_get_pickle(p.alice->store, MATRIX_E2EE_KIND_ACCOUNT, "account", NULL);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*could not persist a received Olm message*");
	{
		g_autoptr(JsonObject) response = e2ee_sync_response(p.server, E2EE_USER_A, "ALICE1");

		matrix_crypto_machine_handle_sync_internal(p.alice->machine, response);
	}
	g_test_assert_expected_messages();
	g_assert_cmpuint(batch.failures, ==, 0);
	g_assert_cmpuint(stored_held_count(p.alice), ==, 0);
	matrix_crypto_machine_after_sync_internal(p.alice->machine);
	g_assert_cmpuint(stored_held_count(p.alice), ==, 1);
	after = matrix_store_get_pickle(p.alice->store, MATRIX_E2EE_KIND_ACCOUNT, "account", NULL);
	g_assert_cmpstr(before, !=, after);
	*iface = saved;
	e2ee_settle(p.alice, p.bob, NULL);

	e2ee_device_stop(p.alice);
	p.server->query_failing = NULL;
	e2ee_device_start(p.alice);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(p.alice->machine, E2EE_ROOM, session_id));
	pair_teardown(&p);
}

/* ── The size of an encrypted event ──────────────────────────────────── */

static JsonObject *
text_of(
	gsize length
){
	g_autofree gchar *text = g_strnfill(length, 'x');
	JsonObject *content = json_object_new();

	json_object_set_string_member(content, "msgtype", "m.text");
	json_object_set_string_member(content, "body", text);
	return content;
}

/*
 * The limit holds for the event as sent, which Megolm and base64 make a
 * third larger.  What is too large is refused at once, in words, and
 * leaves the room usable; the largest that is accepted fits.
 */
static void
test_encrypted_size(void)
{
	Pair p;
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *sent = NULL;
	MatrixRoom *room;
	JsonArray *events;
	gsize low;
	gsize high;
	gsize measured;

	pair_setup(&p);
	room = matrix_client_get_room(p.alice->client, E2EE_ROOM);

	/* 50 KB fits in the clear, not encrypted */
	content = text_of(50 * 1024);
	g_assert_cmpuint(matrix_room_measure_event(room, "m.room.message", content), >, MATRIX_EVENT_MAX_SIZE);
	g_assert_null(matrix_room_send_event(room, "m.room.message", content, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_assert_nonnull(strstr(error->message, "encrypted"));
	g_assert_cmpuint(matrix_send_queue_get_pending_count(matrix_client_get_send_queue(p.alice->client)), ==, 0);

	/* the largest text the measure allows */
	low = 0;
	high = 50 * 1024;
	while (high - low > 1)
	{
		gsize middle = (low + high) / 2;

		g_clear_pointer(&content, json_object_unref);
		content = text_of(middle);
		if (matrix_room_measure_event(room, "m.room.message", content) > MATRIX_EVENT_MAX_SIZE)
			high = middle;
		else
			low = middle;
	}
	g_clear_pointer(&content, json_object_unref);
	content = text_of(low);
	measured = matrix_room_measure_event(room, "m.room.message", content);
	g_clear_error(&error);
	echo = matrix_room_send_event(room, "m.room.message", content, &error);
	g_assert_no_error(error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	events = json_object_get_array_member(json_object_get_object_member(p.server->rooms, E2EE_ROOM), "events");
	sent = matrix_json_object_to_string(json_array_get_object_element(events, json_array_get_length(events) - 1));
	/* never too low, and not far off either */
	g_assert_cmpuint(strlen(sent), <=, measured);
	g_assert_cmpuint(measured - strlen(sent), <, 3 * 1024);
	pair_teardown(&p);
}

/* ── The ratchet is stored before what it encrypted is sent ──────────── */

typedef struct
{
	GMutex   lock;
	GCond    cond;
	gboolean open;
} Gate;

/* On the store's thread: nothing queued after this is written until the
 * gate opens. */
static gpointer
wait_at_gate(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	Gate *gate = data;

	(void)handle;
	(void)cancellable;
	(void)error;
	g_mutex_lock(&gate->lock);
	while (!gate->open)
		g_cond_wait(&gate->cond, &gate->lock);
	g_mutex_unlock(&gate->lock);
	return NULL;
}

static gboolean
on_tick(
	gpointer user_data
){
	*(gboolean *)user_data = TRUE;
	return G_SOURCE_REMOVE;
}

static void
test_ratchet_stored_first(void)
{
	Pair p;
	Gate gate;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GBytes) key = g_bytes_new_static("0123456789abcdef0123456789abcdef", 32);
	g_autoptr(GError) error = NULL;
	g_autofree gchar *dir = NULL;
	g_autofree gchar *path = NULL;
	gboolean waited;
	guint events;

	dir = g_dir_make_tmp("matrix-delivery-XXXXXX", &error);
	g_assert_no_error(error);
	path = g_build_filename(dir, "store.db", NULL);
	pair_setup(&p);
	e2ee_device_stop(p.alice);
	g_clear_object(&p.alice->store);
	g_clear_object(&p.alice->secrets);
	p.alice->secrets = MATRIX_SECRET_STORE(matrix_secret_store_memory_new());
	p.alice->store = MATRIX_STORE(matrix_store_sql_new(path, key, &error));
	g_assert_no_error(error);
	g_free(p.alice->device_id);
	p.alice->device_id = g_strdup("ALICE2");
	g_free(p.alice->token);
	p.alice->token = g_strdup("tok-ALICE2");
	g_hash_table_replace(p.server->tokens, g_strdup(p.alice->token), e2ee_pair(E2EE_USER_A, "ALICE2"));
	e2ee_device_start(p.alice);
	share_with_all(p.alice);
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, p.bob, NULL);
	send_text(p.alice, "one");   /* shares the key: the next only encrypts */

	/* The disk stands still: the next message is not sent. */
	memset(&gate, 0, sizeof gate);
	g_mutex_init(&gate.lock);
	g_cond_init(&gate.cond);
	matrix_store_run_async_internal(p.alice->store, wait_at_gate, &gate, NULL, NULL, NULL, NULL, NULL);
	events = server_event_count(p.server);
	echo = queue_text(p.alice, "two");
	waited = FALSE;
	g_timeout_add(300, on_tick, &waited);
	while (!waited)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpint(matrix_event_get_send_state(echo), ==, MATRIX_SEND_STATE_SENDING);
	g_assert_cmpuint(server_event_count(p.server), ==, events);

	g_mutex_lock(&gate.lock);
	gate.open = TRUE;
	g_cond_signal(&gate.cond);
	g_mutex_unlock(&gate.lock);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	assert_reads(p.bob, p.alice, "two");

	pair_teardown(&p);
	g_mutex_clear(&gate.lock);
	g_cond_clear(&gate.cond);
	g_unlink(path);
	g_rmdir(dir);
}

/* ── Answers that come late, or never ────────────────────────────────── */

/* Answers the query with what is listed now, but holds the answer back. */
static void
hold_query_answer(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	Pair *p = user_data;

	h_keys_query(mock, msg, request, p->server);
	soup_server_message_pause(msg);
	g_assert_null(p->held);
	p->held = g_object_ref(msg);
}

static void
query_bob(
	Pair          *p,
	GAsyncResult **result
){
	static const gchar *const users[] = { E2EE_USER_B, NULL };

	matrix_crypto_machine_query_keys_async(p->alice->machine, users, NULL, mock_store_result, result);
}

/*
 * Two queries about bob overlap and the older one is answered last, from
 * before he removed a device: the device stays removed.
 */
static void
test_query_answered_out_of_order(void)
{
	Pair p;
	E2eeDevice *bob2;
	MatrixUserDevices *user;
	g_autoptr(GAsyncResult) older = NULL;
	g_autoptr(GAsyncResult) newer = NULL;

	pair_setup(&p);
	bob2 = e2ee_device_new(p.server, E2EE_USER_B, "BOB2");
	mock_homeserver_add_handler(p.server->mock, "POST", "/_matrix/client/v3/keys/query", hold_query_answer, &p);
	query_bob(&p, &older);
	while (p.held == NULL)
		g_main_context_iteration(NULL, TRUE);

	json_object_remove_member(json_object_get_object_member(p.server->device_keys, E2EE_USER_B), "BOB2");
	mock_homeserver_add_handler(p.server->mock, "POST", "/_matrix/client/v3/keys/query", h_keys_query, p.server);
	query_bob(&p, &newer);
	mock_await(&newer);
	g_assert_true(matrix_crypto_machine_query_keys_finish(p.alice->machine, newer, NULL));
	g_assert_null(older);
	g_assert_null(matrix_crypto_machine_device_by_curve_internal(p.alice->machine, E2EE_USER_B,
	                                                             matrix_crypto_machine_get_curve25519_key(bob2->machine)));

	soup_server_message_unpause(p.held);
	g_clear_object(&p.held);
	mock_await(&older);
	g_assert_true(matrix_crypto_machine_query_keys_finish(p.alice->machine, older, NULL));
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_null(matrix_crypto_machine_device_by_curve_internal(p.alice->machine, E2EE_USER_B,
	                                                             matrix_crypto_machine_get_curve25519_key(bob2->machine)));
	user = matrix_crypto_machine_lookup_user_internal(p.alice->machine, E2EE_USER_B);
	g_assert_false(user->outdated);
	e2ee_device_free(bob2);
	pair_teardown(&p);
}

/* Delivers the messages, but the answer is lost on the way back. */
static void
deliver_but_fail(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	h_send_to_device(mock, msg, request, user_data);
	soup_message_body_truncate(soup_server_message_get_response_body(msg));
	e2ee_reply_text(msg, 502, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"bad gateway\"}");
}

/*
 * The room key reached bob although the server said it failed.  Then alice
 * blocks him: what she writes next is under another session, also when
 * she restarted in between.
 */
static void
unconfirmed_share(
	gboolean restart
){
	Pair p;
	MatrixOutboundEntry *entry;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *first = NULL;
	g_autofree gchar *pair = NULL;

	pair_setup(&p);
	mock_homeserver_add_handler(p.server->mock, "PUT", "/_matrix/client/v3/sendToDevice/*", deliver_but_fail,
	                            p.server);
	echo = queue_text(p.alice, "one");
	wait_state(echo, MATRIX_SEND_STATE_FAILED);
	e2ee_settle(p.alice, p.bob, NULL);
	first = g_strdup(sending_session(p.alice));
	g_assert_true(matrix_send_queue_cancel(matrix_client_get_send_queue(p.alice->client), echo, NULL));
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, first));

	mock_homeserver_add_handler(p.server->mock, "PUT", "/_matrix/client/v3/sendToDevice/*", h_send_to_device,
	                            p.server);
	if (restart)
	{
		e2ee_device_stop(p.alice);
		e2ee_device_start(p.alice);
		share_with_all(p.alice);
		json_object_remove_member(p.server->cursors, E2EE_USER_A "|ALICE1|" E2EE_ROOM);
		e2ee_sync(p.alice);
		e2ee_settle(p.alice, p.bob, NULL);
		g_assert_cmpstr(sending_session(p.alice), ==, first);
		/* setting the policy marks every session for replacement; the
		 * restart alone must be enough to know that bob may hold it */
		entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
		entry->invalidated = FALSE;
	}
	/* he is not known to hold it: he would be sent it again */
	entry = g_hash_table_lookup(p.alice->machine->outbound, E2EE_ROOM);
	pair = matrix_e2ee_pair_key(E2EE_USER_B, "BOB1");
	g_assert_false(g_hash_table_contains(entry->shared, pair));
	g_assert_true(matrix_crypto_machine_set_device_local_trust(p.alice->machine, E2EE_USER_B, "BOB1",
	                                                           MATRIX_DEVICE_LOCAL_TRUST_BLOCKED, &error));
	g_assert_no_error(error);
	send_text(p.alice, "not for bob");
	g_assert_cmpstr(sending_session(p.alice), !=, first);
	e2ee_sync(p.bob);
	e2ee_settle(p.alice, p.bob, NULL);
	g_assert_null(matrix_crypto_machine_lookup_inbound_internal(p.bob->machine, E2EE_ROOM, sending_session(p.alice)));
	pair_teardown(&p);
}

static void
test_unconfirmed_share(void)
{
	unconfirmed_share(FALSE);
}

static void
test_unconfirmed_share_restart(void)
{
	unconfirmed_share(TRUE);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/e2ee-delivery/new-device/same-batch", test_new_device_same_batch);
	g_test_add_func("/e2ee-delivery/new-device/not-announced", test_new_device_not_announced);
	g_test_add_func("/e2ee-delivery/new-device/query-in-flight", test_new_device_query_in_flight);
	g_test_add_func("/e2ee-delivery/query/answered-out-of-order", test_query_answered_out_of_order);
	g_test_add_func("/e2ee-delivery/share/unconfirmed", test_unconfirmed_share);
	g_test_add_func("/e2ee-delivery/share/unconfirmed-restart", test_unconfirmed_share_restart);
	g_test_add_func("/e2ee-delivery/prekey/unwedges", test_prekey_unwedges);
	g_test_add_func("/e2ee-delivery/prekey/replay-does-not-unwedge", test_prekey_replay_does_not_unwedge);
	g_test_add_func("/e2ee-delivery/prekey/failed-unwedge-retries", test_unwedge_failed_retries);
	g_test_add_func("/e2ee-delivery/held/survives-restart", test_held_survives_restart);
	g_test_add_func("/e2ee-delivery/held/tampered", test_held_tampered);
	g_test_add_func("/e2ee-delivery/claim/fails-once", test_claim_fails_once);
	g_test_add_func("/e2ee-delivery/claim/keeps-failing", test_claim_keeps_failing);
	g_test_add_func("/e2ee-delivery/claim/waiter-hears", test_claim_waiter_hears);
	g_test_add_func("/e2ee-delivery/claim/remote-silent", test_claim_remote_silent);
	g_test_add_func("/e2ee-delivery/claim/remote-back", test_claim_remote_back);
	g_test_add_func("/e2ee-delivery/claim/one-grace", test_claim_one_grace);
	g_test_add_func("/e2ee-delivery/claim/stop-while-waiting", test_claim_stop_while_waiting);
	g_test_add_func("/e2ee-delivery/claim/known-keyless", test_claim_known_keyless);
	g_test_add_func("/e2ee-delivery/claim/after-outage", test_claim_after_outage);
	g_test_add_func("/e2ee-delivery/claim/alive-but-silent", test_claim_alive_but_silent);
	g_test_add_func("/e2ee-delivery/query/after-outage", test_query_after_outage);
	g_test_add_func("/e2ee-delivery/claim/no-keys", test_claim_no_keys);
	g_test_add_func("/e2ee-delivery/claim/blocked-device", test_claim_blocked_device);
	g_test_add_func("/e2ee-delivery/query/fails-twice", test_query_fails_twice);
	g_test_add_func("/e2ee-delivery/query/keeps-failing", test_query_keeps_failing);
	g_test_add_func("/e2ee-delivery/query/many-members", test_query_many_members);
	g_test_add_func("/e2ee-delivery/query/many-outdated", test_query_many_outdated);
	g_test_add_func("/e2ee-delivery/query/remote-fails-once", test_query_remote_fails_once);
	g_test_add_func("/e2ee-delivery/query/remote-silent", test_query_remote_silent);
	g_test_add_func("/e2ee-delivery/new-device/stale-answer", test_new_device_stale_answer);
	g_test_add_func("/e2ee-delivery/held/one-sender-floods", test_held_one_sender_floods);
	g_test_add_func("/e2ee-delivery/held/one-server-floods", test_held_one_server_floods);
	g_test_add_func("/e2ee-delivery/held/query-storm", test_held_query_storm);
	g_test_add_func("/e2ee-delivery/held/dead-server", test_held_dead_server);
	g_test_add_func("/e2ee-delivery/held/batch-fails", test_held_batch_fails);
	g_test_add_func("/e2ee-delivery/size/encrypted", test_encrypted_size);
	g_test_add_func("/e2ee-delivery/ratchet/stored-first", test_ratchet_stored_first);
	return g_test_run();
}
