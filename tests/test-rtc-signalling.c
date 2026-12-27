/* test-rtc-signalling.c - MatrixRTC signalling: transports, memberships, delayed events, tokens, ringing
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Everything that needs no media, against the in-process mock homeserver
 * (and a second mock playing the MatrixRTC JWT service): transport
 * discovery with its fallbacks, membership parsing (legacy state, MSC4143
 * sticky, Element Call 2025), the session's join/refresh/leave including
 * MSC4140 delayed leaves, OpenID + /sfu/get and MSC4195 get_token, the
 * MSC4195 identity hash vectors, and MSC4075/MSC4310 ringing.
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

#define ROOM      "!call:example.org"
#define ALICE     "@alice:example.org"
#define BOB       "@bob:example.org"
#define DELAYED   "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/"
#define LEGACY_KEY "_@alice:example.org_ALICE_m.call"
#define STATE_PATH "/_matrix/client/v3/rooms/" ROOM "/state/org.matrix.msc3401.call.member/" LEGACY_KEY

/* An m.room.member join (state) for @user. */
#define JOINED(user) \
	"{\"type\":\"m.room.member\",\"state_key\":\"" user "\",\"sender\":\"" user "\",\"event_id\":\"$j" user "\"," \
	"\"origin_server_ts\":1,\"content\":{\"membership\":\"join\"}}"

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
} Fixture;

static void
feed(
	Fixture     *f,
	const gchar *json
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

/* A joined room with the given extra state and timeline events. */
static void
feed_room(
	Fixture     *f,
	const gchar *state,
	const gchar *timeline
){
	g_autofree gchar *json = NULL;

	json = g_strdup_printf("{\"next_batch\":\"x\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	                       "{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":\"" ALICE "\","
	                       "\"event_id\":\"$create\",\"origin_server_ts\":1,\"content\":{\"room_version\":\"11\"}},"
	                       "{\"type\":\"m.room.member\",\"state_key\":\"" ALICE "\",\"sender\":\"" ALICE "\","
	                       "\"event_id\":\"$m\",\"origin_server_ts\":1,\"content\":{\"membership\":\"join\"}}%s%s]},"
	                       "\"timeline\":{\"events\":[%s]}}}}}",
	                       state != NULL ? "," : "", state != NULL ? state : "", timeline != NULL ? timeline : "");
	feed(f, json);
}

static void
setup(
	Fixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;

	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	matrix_http_set_max_retries(http, 0);
	f->client = matrix_client_new(http, NULL, MATRIX_STORE(matrix_store_memory_new()));
	session = matrix_session_new(mock_homeserver_get_url(f->mock), ALICE, "ALICE", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	g_object_unref(matrix_client_get_store(f->client));
	feed_room(f, NULL, NULL);
}

static void
teardown(
	Fixture *f
){
	g_clear_object(&f->client);
	mock_homeserver_free(f->mock);
}

static MatrixRoom *
room(
	Fixture *f
){
	MatrixRoom *r;

	r = matrix_client_get_room(f->client, ROOM);
	g_assert_nonnull(r);
	return r;
}

static JsonObject *
parse(
	const gchar *text
){
	g_autoptr(JsonNode) node = NULL;

	node = json_from_string(text, NULL);
	g_assert_nonnull(node);
	g_assert_true(JSON_NODE_HOLDS_OBJECT(node));
	return json_object_ref(json_node_get_object(node));
}


/* Spins until @path was requested @n times. */
static void
wait_requests(
	Fixture     *f,
	const gchar *path,
	guint        n
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 20 * G_USEC_PER_SEC;
	while (mock_homeserver_count(f->mock, path) < n)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* Runs the main loop for @ms, for something that must not happen. */
static void
spin(
	guint ms
){
	gint64 end = g_get_monotonic_time() + (gint64)ms * 1000;

	while (g_get_monotonic_time() < end)
		if (!g_main_context_iteration(NULL, FALSE))
			g_usleep(1000);
}

/* ── Identity hashing (MSC4195 vectors) ──────────────────────────────── */

static void
test_hash_identity(void)
{
	g_autofree gchar *identity = NULL;
	g_autofree gchar *alias = NULL;

	identity = matrix_rtc_hash_identity("@alice:example.com", "memberABC");
	g_assert_cmpstr(identity, ==, "M3VnsLXrkbxIDINXO64u8PZzFyD9ZYFiQULR2dshWYs");
	alias = matrix_rtc_hash_identity("!roomid:example.com", "slot1234");
	g_assert_cmpstr(alias, ==, "O8437W3+jmzMVjoIP3tNwbm+XxHQk2iKpOA7aqw3qSc");
	g_assert_null(matrix_rtc_hash_identity("\xff", "x"));
}

/* ── Transports ──────────────────────────────────────────────────────── */

static GPtrArray *
discover(
	Fixture *f
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	GPtrArray *transports;

	matrix_rtc_discover_transports_async(f->client, NULL, mock_store_result, &result);
	mock_await(&result);
	transports = matrix_rtc_discover_transports_finish(f->client, result, &error);
	g_assert_no_error(error);
	return transports;
}

static void
test_transports(void)
{
	Fixture f;
	g_autoptr(GPtrArray) t = NULL;
	MatrixRtcTransport *first;

	setup(&f);
	/* Nothing anywhere: an empty list. */
	t = discover(&f);
	g_assert_cmpuint(t->len, ==, 0);
	g_clear_pointer(&t, g_ptr_array_unref);

	/* .well-known only: the single-object form; an insecure entry is
	 * skipped in the list form. */
	mock_homeserver_add_response(f.mock, "GET", "/.well-known/matrix/client", 200,
		"{\"org.matrix.msc4143.rtc_foci\":{\"type\":\"livekit\",\"livekit_service_url\":\"https://jwt.example.org\"}}",
		NULL, NULL);
	t = discover(&f);
	g_assert_cmpuint(t->len, ==, 1);
	g_assert_cmpstr(matrix_rtc_transport_get_livekit_service_url(g_ptr_array_index(t, 0)), ==,
	                "https://jwt.example.org");
	g_assert_null(mock_homeserver_last(f.mock, "/.well-known/matrix/client")->authorization);
	g_clear_pointer(&t, g_ptr_array_unref);

	/* The unstable endpoint (field rtc_transports) beats .well-known. */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/unstable/org.matrix.msc4143/rtc/transports", 200,
		"{\"rtc_transports\":[{\"type\":\"livekit\",\"livekit_service_url\":\"http://evil.example.org\"},"
		"{\"type\":\"carrier-pigeon\"},{\"type\":\"m.livekit\",\"url\":\"wss://sfu.example.org\"}]}", NULL, NULL);
	t = discover(&f);
	g_assert_cmpuint(t->len, ==, 1);
	first = g_ptr_array_index(t, 0);
	g_assert_cmpstr(matrix_rtc_transport_get_transport_type(first), ==, MATRIX_RTC_TRANSPORT_M_LIVEKIT);
	g_assert_cmpstr(matrix_rtc_transport_get_url(first), ==, "wss://sfu.example.org");
	g_assert_true(matrix_rtc_transport_uses_hashed_identity(first));
	g_clear_pointer(&t, g_ptr_array_unref);

	/* v1 (field transports) beats both. */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v1/rtc/transports", 200,
		"{\"transports\":[{\"type\":\"livekit\",\"livekit_service_url\":\"https://jwt.example.org/v1\"}]}",
		NULL, NULL);
	t = discover(&f);
	g_assert_cmpuint(t->len, ==, 1);
	g_assert_cmpstr(matrix_rtc_transport_get_livekit_service_url(g_ptr_array_index(t, 0)), ==,
	                "https://jwt.example.org/v1");
	g_assert_nonnull(mock_homeserver_last(f.mock, "/_matrix/client/v1/rtc/transports")->authorization);
	teardown(&f);
}

static void
test_transport_json(void)
{
	g_autoptr(JsonObject) bad_ws = NULL;
	g_autoptr(JsonObject) userinfo = NULL;
	g_autoptr(JsonObject) both = NULL;
	g_autoptr(JsonObject) out = NULL;
	g_autoptr(MatrixRtcTransport) t = NULL;
	g_autoptr(GError) error = NULL;

	bad_ws = parse("{\"type\":\"m.livekit\",\"url\":\"ws://sfu.example.org\"}");
	g_assert_null(matrix_rtc_transport_new_from_json(bad_ws, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	userinfo = parse("{\"type\":\"livekit\",\"livekit_service_url\":\"https://u:p@jwt.example.org\"}");
	g_assert_null(matrix_rtc_transport_new_from_json(userinfo, &error));
	g_clear_error(&error);
	both = parse("{\"type\":\"livekit\",\"livekit_service_url\":\"https://jwt.example.org\","
	             "\"url\":\"wss://sfu.example.org\",\"livekit_alias\":\"!x:y\"}");
	t = matrix_rtc_transport_new_from_json(both, &error);
	g_assert_no_error(error);
	g_assert_false(matrix_rtc_transport_uses_hashed_identity(t));
	g_assert_cmpstr(matrix_rtc_transport_get_url(t), ==, "wss://sfu.example.org");
	out = matrix_rtc_transport_to_json(t);
	g_assert_cmpstr(json_object_get_string_member(out, "type"), ==, "livekit");
	g_assert_null(matrix_rtc_transport_new_livekit("ftp://x.example.org"));
	g_assert_null(matrix_rtc_transport_new_m_livekit("https://x.example.org"));
}

/* ── Membership parsing ──────────────────────────────────────────────── */

static MatrixEvent *
event_from(
	const gchar *json
){
	g_autoptr(GError) error = NULL;
	MatrixEvent *event;

	event = matrix_event_new_from_string(json, ROOM, &error);
	g_assert_no_error(error);
	return event;
}

static void
test_membership_legacy(void)
{
	g_autoptr(MatrixEvent) join = NULL;
	g_autoptr(MatrixEvent) leave = NULL;
	g_autoptr(MatrixEvent) bad = NULL;
	g_autoptr(MatrixEvent) both = NULL;
	g_autoptr(MatrixEvent) plain = NULL;
	g_autoptr(MatrixRtcMembership) m = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *hash = NULL;
	g_autofree gchar *other = NULL;
	g_autofree gchar *fallback = NULL;

	/* Element Call's state membership (created_ts earlier than the event). */
	join = event_from("{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_BOB_m.call\","
	                  "\"sender\":\"" BOB "\",\"event_id\":\"$j\",\"origin_server_ts\":2000,\"content\":{"
	                  "\"application\":\"m.call\",\"call_id\":\"\",\"scope\":\"m.room\",\"device_id\":\"BOB\","
	                  "\"membershipID\":\"@bob:example.org:BOB\",\"created_ts\":1000,\"expires\":5000,"
	                  "\"m.call.intent\":\"audio\",\"focus_active\":{\"type\":\"livekit\","
	                  "\"focus_selection\":\"oldest_membership\"},\"foci_preferred\":[{\"type\":\"livekit\","
	                  "\"livekit_service_url\":\"https://jwt.example.org\",\"livekit_alias\":\"" ROOM "\"}]}}");
	m = matrix_rtc_membership_new_from_event(join, NULL, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_rtc_membership_is_joined(m));
	g_assert_cmpint(matrix_rtc_membership_get_kind(m), ==, MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE);
	g_assert_cmpstr(matrix_rtc_membership_get_user_id(m), ==, BOB);
	g_assert_cmpstr(matrix_rtc_membership_get_device_id(m), ==, "BOB");
	g_assert_false(matrix_rtc_membership_is_device_authenticated(m));
	g_assert_cmpstr(matrix_rtc_membership_get_slot_id(m), ==, "m.call#room");
	g_assert_cmpstr(matrix_rtc_membership_get_call_id(m), ==, "");
	g_assert_cmpint(matrix_rtc_membership_get_intent(m), ==, MATRIX_RTC_CALL_INTENT_AUDIO);
	g_assert_cmpstr(matrix_rtc_membership_get_focus_selection(m), ==, "oldest_membership");
	g_assert_cmpuint(matrix_rtc_membership_get_foci_preferred(m)->len, ==, 1);
	g_assert_cmpint(matrix_rtc_membership_get_joined_ts(m), ==, 1000);
	g_assert_cmpint(matrix_rtc_membership_get_expires_ts(m), ==, 6000);
	g_assert_false(matrix_rtc_membership_is_expired(m, 5999));
	g_assert_true(matrix_rtc_membership_is_expired(m, 6000));
	g_assert_cmpstr(matrix_rtc_membership_get_livekit_identity(m), ==, "@bob:example.org:BOB");
	g_assert_cmpstr(matrix_rtc_membership_get_key(m), ==, "_@bob:example.org_BOB_m.call");
	/* A JWT service only: user:device is the one name. */
	hash = matrix_rtc_hash_identity(BOB, "@bob:example.org:BOB");
	g_assert_null(matrix_rtc_membership_get_hashed_livekit_identity(m));
	g_assert_true(matrix_rtc_membership_has_livekit_identity(m, "@bob:example.org:BOB"));
	g_assert_false(matrix_rtc_membership_has_livekit_identity(m, hash));
	g_assert_false(matrix_rtc_membership_has_livekit_identity(m, NULL));
	g_clear_object(&m);

	/* Element Call on a homeserver with the MSC4195 endpoint: the same
	 * state event, its transport names the SFU too, and the device is on
	 * the SFU under the hash of [sender, membershipID]. */
	both = event_from("{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_BOB_m.call\","
	                  "\"sender\":\"" BOB "\",\"event_id\":\"$h\",\"origin_server_ts\":2000,\"content\":{"
	                  "\"application\":\"m.call\",\"call_id\":\"\",\"scope\":\"m.room\",\"device_id\":\"BOB\","
	                  "\"membershipID\":\"@bob:example.org:BOB\",\"expires\":5000,\"focus_active\":{\"type\":"
	                  "\"livekit\",\"focus_selection\":\"multi_sfu\"},\"foci_preferred\":[{\"type\":\"livekit\","
	                  "\"livekit_service_url\":\"https://jwt.example.org\",\"livekit_alias\":\"" ROOM "\","
	                  "\"url\":\"wss://sfu.example.org\"}]}}");
	m = matrix_rtc_membership_new_from_event(both, NULL, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_rtc_membership_get_livekit_identity(m), ==, "@bob:example.org:BOB");
	g_assert_cmpstr(matrix_rtc_membership_get_hashed_livekit_identity(m), ==, hash);
	g_assert_true(matrix_rtc_membership_has_livekit_identity(m, "@bob:example.org:BOB"));
	g_assert_true(matrix_rtc_membership_has_livekit_identity(m, hash));
	/* the hash covers the sender: another user's hash of bob's member id is not bob */
	other = matrix_rtc_hash_identity("@mallory:example.org", "@bob:example.org:BOB");
	g_assert_false(matrix_rtc_membership_has_livekit_identity(m, other));
	g_assert_false(matrix_rtc_membership_has_livekit_identity(m, ""));
	g_assert_false(matrix_rtc_membership_has_livekit_identity(m, "@bob:example.org:OTHER"));
	g_assert_false(matrix_rtc_membership_has_livekit_identity(m, NULL));
	g_clear_object(&m);

	/* No membershipID: the member id, and so the hash, falls back to user:device. */
	plain = event_from("{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_B2_m.call\","
	                   "\"sender\":\"" BOB "\",\"event_id\":\"$p\",\"origin_server_ts\":2000,\"content\":{"
	                   "\"application\":\"m.call\",\"call_id\":\"\",\"device_id\":\"B2\",\"foci_preferred\":[{"
	                   "\"type\":\"livekit\",\"livekit_service_url\":\"https://jwt.example.org\","
	                   "\"url\":\"wss://sfu.example.org\"}]}}");
	m = matrix_rtc_membership_new_from_event(plain, NULL, &error);
	g_assert_no_error(error);
	fallback = matrix_rtc_hash_identity(BOB, "@bob:example.org:B2");
	g_assert_cmpstr(matrix_rtc_membership_get_hashed_livekit_identity(m), ==, fallback);
	g_clear_object(&m);

	/* {} is a leave. */
	leave = event_from("{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_BOB_m.call\","
	                   "\"sender\":\"" BOB "\",\"event_id\":\"$l\",\"origin_server_ts\":3000,\"content\":{}}");
	m = matrix_rtc_membership_new_from_event(leave, NULL, &error);
	g_assert_no_error(error);
	g_assert_false(matrix_rtc_membership_is_joined(m));
	g_assert_true(matrix_rtc_membership_is_expired(m, 0));
	g_assert_null(matrix_rtc_membership_get_hashed_livekit_identity(m));
	g_assert_false(matrix_rtc_membership_has_livekit_identity(m, "@bob:example.org:BOB"));
	g_clear_object(&m);

	/* No device id: refused. */
	bad = event_from("{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"x\",\"sender\":\"" BOB "\","
	                 "\"event_id\":\"$b\",\"origin_server_ts\":1,\"content\":{\"application\":\"m.call\"}}");
	g_assert_null(matrix_rtc_membership_new_from_event(bad, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
}

static void
test_membership_sticky(void)
{
	g_autoptr(MatrixEvent) join = NULL;
	g_autoptr(MatrixEvent) leave = NULL;
	g_autoptr(MatrixEvent) mismatch = NULL;
	g_autoptr(MatrixEvent) ec2025 = NULL;
	g_autoptr(MatrixRtcMembership) m = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *json = NULL;
	g_autofree gchar *hash = NULL;
	gint64 now;

	now = g_get_real_time() / 1000;
	json = g_strdup_printf("{\"type\":\"org.matrix.msc4143.rtc.member\",\"sender\":\"" BOB "\",\"event_id\":\"$s\","
	                       "\"origin_server_ts\":%" G_GINT64_FORMAT ",\"msc4354_sticky\":{\"duration_ms\":60000},"
	                       "\"content\":{\"slot_id\":\"m.call#ROOM\",\"application\":{\"type\":\"m.call\","
	                       "\"m.call.intent\":\"video\"},\"member\":{\"id\":\"abc123\",\"membership\":\"join\"},"
	                       "\"msc4354_sticky_key\":\"abc123\",\"transports\":{\"published\":[{\"type\":\"m.livekit\","
	                       "\"url\":\"wss://sfu.example.org\"}],\"can_subscribe\":[\"m.livekit\"]}}}", now);
	join = event_from(json);
	/* Cleartext: no attributable device. */
	m = matrix_rtc_membership_new_from_event(join, NULL, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_rtc_membership_is_joined(m));
	g_assert_cmpint(matrix_rtc_membership_get_kind(m), ==, MATRIX_RTC_MEMBERSHIP_KIND_STICKY);
	g_assert_null(matrix_rtc_membership_get_device_id(m));
	g_assert_cmpstr(matrix_rtc_membership_get_slot_id(m), ==, "m.call#room");
	g_assert_cmpstr(matrix_rtc_membership_get_member_id(m), ==, "abc123");
	g_assert_cmpint(matrix_rtc_membership_get_expires_ts(m), ==, now + 60000);
	hash = matrix_rtc_hash_identity(BOB, "abc123");
	g_assert_cmpstr(matrix_rtc_membership_get_livekit_identity(m), ==, hash);
	g_clear_object(&m);
	/* Decrypted: the device comes from the Megolm session. */
	m = matrix_rtc_membership_new_from_event(join, "BOBDEV", &error);
	g_assert_cmpstr(matrix_rtc_membership_get_device_id(m), ==, "BOBDEV");
	g_assert_true(matrix_rtc_membership_is_device_authenticated(m));
	g_clear_object(&m);

	leave = event_from("{\"type\":\"m.rtc.member\",\"sender\":\"" BOB "\",\"event_id\":\"$sl\","
	                   "\"origin_server_ts\":5,\"content\":{\"slot_id\":\"m.call#room\",\"member\":{\"id\":\"abc123\","
	                   "\"membership\":\"leave\"},\"msc4354_sticky_key\":\"abc123\",\"leave_reason\":{\"code\":\"leave\"}}}");
	m = matrix_rtc_membership_new_from_event(leave, NULL, &error);
	g_assert_no_error(error);
	g_assert_false(matrix_rtc_membership_is_joined(m));
	g_clear_object(&m);

	mismatch = event_from("{\"type\":\"m.rtc.member\",\"sender\":\"" BOB "\",\"event_id\":\"$x\","
	                      "\"origin_server_ts\":5,\"content\":{\"member\":{\"id\":\"a\",\"membership\":\"join\"},"
	                      "\"msc4354_sticky_key\":\"a\",\"sticky_key\":\"b\",\"application\":{\"type\":\"m.call\"}}}");
	g_assert_null(matrix_rtc_membership_new_from_event(mismatch, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	/* Element Call 2025: rtc_transports with a JWT service, no membership
	 * field: joined, user:device identity once the device is known. */
	ec2025 = event_from("{\"type\":\"org.matrix.msc4143.rtc.member\",\"sender\":\"" BOB "\",\"event_id\":\"$e\","
	                    "\"origin_server_ts\":5,\"content\":{\"application\":{\"type\":\"m.call\","
	                    "\"m.call.intent\":\"audio\"},\"slot_id\":\"m.call#ROOM\",\"rtc_transports\":[{\"type\":"
	                    "\"livekit\",\"livekit_service_url\":\"https://jwt.example.org\"}],\"member\":{\"device_id\":"
	                    "\"BOB\",\"user_id\":\"" BOB "\",\"id\":\"m1\"},\"versions\":[],\"msc4354_sticky_key\":\"m1\"}}");
	m = matrix_rtc_membership_new_from_event(ec2025, "BOB", &error);
	g_assert_no_error(error);
	g_assert_true(matrix_rtc_membership_is_joined(m));
	g_assert_cmpstr(matrix_rtc_membership_get_livekit_identity(m), ==, "@bob:example.org:BOB");
}

/* ── Session ─────────────────────────────────────────────────────────── */

static GPtrArray *
legacy_transports(void)
{
	GPtrArray *t;

	t = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(t, matrix_rtc_transport_new_livekit("https://jwt.example.org"));
	return t;
}

static void
join_session(
	MatrixRtcSession *session,
	GPtrArray        *transports
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	matrix_rtc_session_join_async(session, MATRIX_RTC_CALL_INTENT_VIDEO, transports, NULL, mock_store_result,
	                              &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_session_join_finish(session, result, &error));
	g_assert_no_error(error);
}

static void
leave_session(
	MatrixRtcSession *session
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	matrix_rtc_session_leave_async(session, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_session_leave_finish(session, result, &error));
	g_assert_no_error(error);
}

static void
test_session_legacy(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(JsonObject) join = NULL;
	const MockRequest *request;
	JsonObject *foci;
	guint state_puts;

	setup(&f);
	/* The delayed leave answers first, then the join. */
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"delay_id\":\"syd_1\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$myjoin\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", DELAYED "syd_1", 200, "{}", NULL, NULL);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	g_object_set(session, "delayed-leave-ms", 5000, "delayed-leave-restart-ms", 100, NULL);
	transports = legacy_transports();
	join_session(session, transports);
	g_assert_true(matrix_rtc_session_is_joined(session));
	g_assert_cmpstr(matrix_rtc_session_get_delayed_leave_id(session), ==, "syd_1");
	g_assert_cmpstr(matrix_rtc_session_get_own_event_id(session), ==, "$myjoin");
	g_assert_cmpstr(matrix_rtc_session_get_own_livekit_identity(session), ==, "@alice:example.org:ALICE");

	/* Request 1: the delayed leave ({} with the MSC4140 delay). */
	g_assert_cmpuint(mock_homeserver_count(f.mock, STATE_PATH), ==, 2);
	request = g_ptr_array_index(f.mock->requests, f.mock->requests->len - 2);
	g_assert_cmpstr(request->path, ==, STATE_PATH);
	g_assert_cmpstr(request->query, ==, "org.matrix.msc4140.delay=5000");
	g_assert_cmpstr(request->body, ==, "{}");
	/* Request 2: the join, as Element Call writes it. */
	request = mock_homeserver_last(f.mock, STATE_PATH);
	g_assert_null(request->query);
	join = parse(request->body);
	g_assert_cmpstr(json_object_get_string_member(join, "application"), ==, "m.call");
	g_assert_cmpstr(json_object_get_string_member(join, "call_id"), ==, "");
	g_assert_cmpstr(json_object_get_string_member(join, "scope"), ==, "m.room");
	g_assert_cmpstr(json_object_get_string_member(join, "device_id"), ==, "ALICE");
	g_assert_cmpstr(json_object_get_string_member(join, "membershipID"), ==, "@alice:example.org:ALICE");
	g_assert_cmpstr(json_object_get_string_member(join, "m.call.intent"), ==, "video");
	g_assert_cmpint(json_object_get_int_member(join, "expires"), >=, G_GINT64_CONSTANT(14400000));
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(join, "focus_active"),
	                                              "focus_selection"), ==, "oldest_membership");
	foci = json_array_get_object_element(json_object_get_array_member(join, "foci_preferred"), 0);
	g_assert_cmpstr(json_object_get_string_member(foci, "livekit_service_url"), ==, "https://jwt.example.org");
	g_assert_cmpstr(json_object_get_string_member(foci, "livekit_alias"), ==, ROOM);

	/* The delayed leave is restarted periodically. */
	wait_requests(&f, DELAYED "syd_1", 2);
	{
		g_autoptr(JsonObject) action = NULL;

		action = parse(mock_homeserver_last(f.mock, DELAYED "syd_1")->body);
		g_assert_cmpstr(json_object_get_string_member(action, "action"), ==, "restart");
	}

	/* A restart that finds the delayed event gone (it fired): publish
	 * again with a new delayed leave. */
	state_puts = mock_homeserver_count(f.mock, STATE_PATH);
	mock_homeserver_add_response(f.mock, "POST", DELAYED "syd_1", 404,
	                             "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"gone\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"delay_id\":\"syd_2\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$rejoin\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", DELAYED "syd_2", 200, "{}", NULL, NULL);
	wait_requests(&f, STATE_PATH, state_puts + 2);
	wait_requests(&f, DELAYED "syd_2", 1);
	g_assert_cmpstr(matrix_rtc_session_get_delayed_leave_id(session), ==, "syd_2");

	/* A clean leave: publish {}, then cancel the delayed leave. */
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$leave\"}", NULL, NULL);
	leave_session(session);
	g_assert_false(matrix_rtc_session_is_joined(session));
	{
		g_autoptr(JsonObject) action = NULL;

		action = parse(mock_homeserver_last(f.mock, DELAYED "syd_2")->body);
		g_assert_cmpstr(json_object_get_string_member(action, "action"), ==, "cancel");
	}
	g_assert_cmpstr(mock_homeserver_last(f.mock, STATE_PATH)->body, ==, "{}");
	g_assert_null(matrix_rtc_session_get_delayed_leave_id(session));
	teardown(&f);
}

/* Our membership in the room, by @sender: a join, or a leave (@joined
 * FALSE), as the next sync brings it. */
static void
feed_own_membership(
	Fixture     *f,
	const gchar *event_id,
	const gchar *sender,
	gboolean     joined
){
	g_autofree gchar *event = NULL;

	event = g_strdup_printf("{\"type\":\"org.matrix.msc3401.call.member\","
	                        "\"state_key\":\"_@alice:example.org_ALICE_m.call\",\"sender\":\"%s\","
	                        "\"event_id\":\"%s\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":%s}", sender,
	                        event_id, g_get_real_time() / 1000,
	                        joined ? "{\"application\":\"m.call\",\"call_id\":\"\",\"scope\":\"m.room\","
	                                 "\"device_id\":\"ALICE\",\"expires\":14400000,"
	                                 "\"focus_active\":{\"type\":\"livekit\",\"focus_selection\":\"oldest_membership\"},"
	                                 "\"foci_preferred\":[]}" : "{}");
	feed_room(f, NULL, event);
}

/* The delayed leave of an earlier run of this session ends the membership
 * of the call we joined since: it is published again, once.  A leave that
 * somebody else sent for us, and our own, stay. */
static void
test_session_wiped(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	const MockRequest *request;
	guint puts;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"delay_id\":\"syd_1\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$myjoin\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$again\"}", NULL, NULL);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	transports = legacy_transports();
	join_session(session, transports);
	puts = mock_homeserver_count(f.mock, STATE_PATH);

	/* a leave from before the join, seen late, is nothing to answer */
	feed_own_membership(&f, "$older", ALICE, FALSE);
	spin(100);
	g_assert_cmpuint(mock_homeserver_count(f.mock, STATE_PATH), ==, puts);

	/* our join, then the old session's leave */
	feed_own_membership(&f, "$myjoin", ALICE, TRUE);
	feed_own_membership(&f, "$stale", ALICE, FALSE);
	wait_requests(&f, STATE_PATH, puts + 1);
	request = mock_homeserver_last(f.mock, STATE_PATH);
	g_assert_null(request->query);
	g_assert_nonnull(strstr(request->body, "\"m.call\""));
	g_assert_cmpstr(matrix_rtc_session_get_delayed_leave_id(session), ==, "syd_1");

	/* back in the room; removed by a moderator: that stands */
	feed_own_membership(&f, "$again", ALICE, TRUE);
	feed_own_membership(&f, "$kicked", BOB, FALSE);
	spin(100);
	g_assert_cmpuint(mock_homeserver_count(f.mock, STATE_PATH), ==, puts + 1);

	/* left by ourselves: the echo of the leave brings nothing back */
	feed_own_membership(&f, "$again2", ALICE, TRUE);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$leave\"}", NULL, NULL);
	leave_session(session);
	feed_own_membership(&f, "$leave", ALICE, FALSE);
	spin(100);
	g_assert_cmpuint(mock_homeserver_count(f.mock, STATE_PATH), ==, puts + 2);
	teardown(&f);
}

/* A server without delayed events: joining still works. */
static void
test_session_no_delayed_events(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GPtrArray) transports = NULL;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 400,
	                             "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"no\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$j\"}", NULL, NULL);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	transports = legacy_transports();
	join_session(session, transports);
	g_assert_true(matrix_rtc_session_is_joined(session));
	g_assert_null(matrix_rtc_session_get_delayed_leave_id(session));
	leave_session(session);

	/* No usable transport: refused. */
	{
		g_autoptr(GPtrArray) none = NULL;
		g_autoptr(GAsyncResult) result = NULL;
		g_autoptr(GError) error = NULL;

		none = g_ptr_array_new_with_free_func(g_object_unref);
		g_ptr_array_add(none, matrix_rtc_transport_new_m_livekit("wss://sfu.example.org"));
		matrix_rtc_session_join_async(session, MATRIX_RTC_CALL_INTENT_AUDIO, none, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_false(matrix_rtc_session_join_finish(session, result, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	}
	teardown(&f);
}

static void
test_session_sticky(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(JsonObject) delayed = NULL;
	g_autoptr(JsonObject) join = NULL;
	g_autoptr(JsonObject) leave = NULL;
	const MockRequest *request;
	JsonObject *content;
	const gchar *member_id;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT",
		"/_matrix/client/unstable/org.matrix.msc4140/rooms/" ROOM "/delayed_event/org.matrix.msc4143.rtc.member/*",
		200, "{\"delay_id\":\"d1\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT",
		"/_matrix/client/v3/rooms/" ROOM "/send/org.matrix.msc4143.rtc.member/*", 200, "{\"event_id\":\"$st\"}",
		NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", DELAYED "d1", 200, "{}", NULL, NULL);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	matrix_rtc_session_set_membership_kind(session, MATRIX_RTC_MEMBERSHIP_KIND_STICKY);
	transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(transports, matrix_rtc_transport_new_livekit("https://jwt.example.org"));
	g_ptr_array_add(transports, matrix_rtc_transport_new_m_livekit("wss://sfu.example.org"));
	join_session(session, transports);
	member_id = matrix_rtc_session_get_own_member_id(session);
	g_assert_cmpuint(strlen(member_id), ==, 32);
	/* The m.livekit transport is preferred, so the identity is hashed. */
	{
		g_autofree gchar *hash = NULL;

		hash = matrix_rtc_hash_identity(ALICE, member_id);
		g_assert_cmpstr(matrix_rtc_session_get_own_livekit_identity(session), ==, hash);
	}

	/* The delayed sticky leave goes through the body-based endpoint. */
	request = g_ptr_array_index(f.mock->requests, f.mock->requests->len - 2);
	g_assert_true(g_str_has_prefix(request->path, "/_matrix/client/unstable/org.matrix.msc4140/rooms/"));
	delayed = parse(request->body);
	g_assert_cmpint(json_object_get_int_member(delayed, "delay_ms"), ==, 18000);
	g_assert_cmpint(json_object_get_int_member(delayed, "org.matrix.msc4354.sticky_duration_ms"), ==, 3600000);
	content = json_object_get_object_member(delayed, "content");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "member"), "membership"),
	                ==, "leave");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "leave_reason"), "code"),
	                ==, "delayed_leave");
	/* The join is a sticky event. */
	request = g_ptr_array_index(f.mock->requests, f.mock->requests->len - 1);
	g_assert_cmpstr(request->query, ==, "org.matrix.msc4354.sticky_duration_ms=3600000");
	join = parse(request->body);
	g_assert_cmpstr(json_object_get_string_member(join, "slot_id"), ==, "m.call#room");
	g_assert_cmpstr(json_object_get_string_member(join, "msc4354_sticky_key"), ==, member_id);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(join, "member"), "id"), ==,
	                member_id);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(join, "application"), "type"), ==,
	                "m.call");
	g_assert_cmpstr(json_object_get_string_member(json_array_get_object_element(json_object_get_array_member(
		json_object_get_object_member(join, "transports"), "published"), 0), "type"), ==, "m.livekit");

	leave_session(session);
	/* the last but one: then the delayed leave is cancelled */
	request = g_ptr_array_index(f.mock->requests, f.mock->requests->len - 2);
	leave = parse(request->body);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(leave, "member"), "membership"), ==,
	                "leave");
	teardown(&f);
}

/* An encryptor whose first @failures encryptions fail for a moment. */
#define FLAKY_TYPE_ENCRYPTOR (flaky_encryptor_get_type())
G_DECLARE_FINAL_TYPE(FlakyEncryptor, flaky_encryptor, FLAKY, ENCRYPTOR, GObject)

struct _FlakyEncryptor
{
	GObject parent_instance;
	guint   failures;
	guint   calls;
	gboolean hold;      /* the next one stays in @held */
	GTask  *held;
};

static void
flaky_encrypt_async(
	MatrixEncryptor    *encryptor,
	MatrixRoom         *room,
	const gchar        *event_type,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	FlakyEncryptor *self = FLAKY_ENCRYPTOR(encryptor);
	g_autoptr(GTask) task = g_task_new(self, cancellable, callback, user_data);

	self->calls++;
	if (self->hold)
	{
		self->hold = FALSE;
		g_task_set_task_data(task, json_object_ref(content), (GDestroyNotify)json_object_unref);
		/* it is encrypted already when the cancellation comes */
		g_task_set_check_cancellable(task, FALSE);
		self->held = g_steal_pointer(&task);
		return;
	}
	if (self->failures > 0)
	{
		self->failures--;
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_HTTP, "bad gateway");
	}
	else
		g_task_return_pointer(task, json_object_ref(content), (GDestroyNotify)json_object_unref);
}

static JsonObject *
flaky_encrypt_finish(
	MatrixEncryptor *encryptor,
	GAsyncResult    *result,
	GError         **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
flaky_encryptor_iface_init(
	MatrixEncryptorInterface *iface
){
	iface->encrypt_async = flaky_encrypt_async;
	iface->encrypt_finish = flaky_encrypt_finish;
}

G_DEFINE_TYPE_WITH_CODE(FlakyEncryptor, flaky_encryptor, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_ENCRYPTOR, flaky_encryptor_iface_init))

static void
flaky_encryptor_class_init(
	FlakyEncryptorClass *klass
){
}

static void
flaky_encryptor_init(
	FlakyEncryptor *self
){
}

/* In an encrypted room no send queue is behind our membership: one key
 * claim that fails does not fail the call. */
static void
test_session_encrypt_retried(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GPtrArray) transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_autoptr(FlakyEncryptor) encryptor = g_object_new(FLAKY_TYPE_ENCRYPTOR, NULL);

	setup(&f);
	{
		g_autoptr(JsonObject) sync = NULL;
		g_autoptr(GError) error = NULL;

		sync = parse("{\"next_batch\":\"enc\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
		             "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$enc\",\"sender\":\"" ALICE "\","
		             "\"origin_server_ts\":1,\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}]}}}}}");
		g_assert_true(matrix_client_process_sync_internal(f.client, sync, &error));
		g_assert_no_error(error);
	}
	g_assert_true(matrix_room_is_encrypted(room(&f)));
	matrix_client_set_encryptor(f.client, MATRIX_ENCRYPTOR(encryptor));
	mock_homeserver_add_response(f.mock, "PUT",
		"/_matrix/client/unstable/org.matrix.msc4140/rooms/" ROOM "/delayed_event/m.room.encrypted/*",
		200, "{\"delay_id\":\"d1\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/send/m.room.encrypted/*", 200,
	                             "{\"event_id\":\"$st\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", DELAYED "d1", 200, "{}", NULL, NULL);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	matrix_rtc_session_set_membership_kind(session, MATRIX_RTC_MEMBERSHIP_KIND_STICKY);
	g_ptr_array_add(transports, matrix_rtc_transport_new_m_livekit("wss://sfu.example.org"));
	encryptor->failures = 1;
	join_session(session, transports);
	g_assert_cmpuint(encryptor->calls, ==, 3);   /* the delayed leave twice, the join */
	g_assert_cmpstr(matrix_rtc_session_get_delayed_leave_id(session), ==, "d1");
	leave_session(session);

	/* It ends: the join fails when the failure stays. */
	{
		g_autoptr(GAsyncResult) result = NULL;
		g_autoptr(GCancellable) cancellable = g_cancellable_new();
		g_autoptr(GError) error = NULL;

		encryptor->failures = 1000;
		encryptor->calls = 0;
		matrix_rtc_session_join_async(session, MATRIX_RTC_CALL_INTENT_AUDIO, transports, cancellable,
		                              mock_store_result, &result);
		while (encryptor->calls < 2)
			g_main_context_iteration(NULL, TRUE);
		g_cancellable_cancel(cancellable);
		mock_await(&result);
		g_assert_false(matrix_rtc_session_join_finish(session, result, &error));
		g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	}
	teardown(&f);
}

/* ── Leaving while the membership is refreshed ───────────────────────── */

/* A joined session in an encrypted room, refreshed every second.  The
 * sent memberships are in @sent, in the order the server got them. */
typedef struct
{
	Fixture            f;
	MatrixRtcSession  *session;
	FlakyEncryptor    *encryptor;
	GPtrArray         *transports;
	GString           *sent;       /* J(oin), L(eave), d(elayed leave), c(ancelled) */
	gboolean           hold_join;  /* do not answer the next one yet */
	gboolean           hold_delay;
	guint              limited;    /* joins to be answered 429 */
	guint              restarts;
	gboolean           fired;      /* the delayed leave: a restart finds none */
	guint              delays;
	SoupServerMessage *held;
	guint              refuse;       /* answer the joins with this status */
	gboolean           no_delays;    /* a server without delayed events */
} Refresh;

static void
refresh_answer(
	SoupServerMessage *msg,
	guint              status,
	const gchar       *body
){
	soup_server_message_set_status(msg, status, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, body, strlen(body));
}

static void
refresh_hold(
	Refresh           *r,
	SoupServerMessage *msg,
	gboolean          *hold
){
	if (!*hold)
		return;
	*hold = FALSE;
	g_assert_null(r->held);
	r->held = g_object_ref(msg);
	soup_server_message_pause(msg);
}

static void
refresh_release(
	Refresh *r
){
	g_autoptr(SoupServerMessage) held = g_steal_pointer(&r->held);

	soup_server_message_unpause(held);
}

static void
on_refresh_send(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	Refresh *r = user_data;
	gboolean leave = strstr(request->body, "\"leave\"") != NULL;

	if (!leave && r->limited > 0)
	{
		r->limited--;
		refresh_answer(msg, 429, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"retry_after_ms\":100}");
		return;
	}
	g_string_append_c(r->sent, leave ? 'L' : 'J');
	if (!leave && r->refuse != 0)
		refresh_answer(msg, r->refuse, "{\"errcode\":\"M_UNKNOWN\"}");
	else
		refresh_answer(msg, 200, "{\"event_id\":\"$st\"}");
	if (!leave)
		refresh_hold(r, msg, &r->hold_join);
}

static void
on_refresh_delay(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	Refresh *r = user_data;
	g_autofree gchar *body = NULL;

	if (r->no_delays)
	{
		refresh_answer(msg, 404, "{\"errcode\":\"M_UNRECOGNIZED\"}");
		return;
	}
	g_string_append_c(r->sent, 'd');
	body = g_strdup_printf("{\"delay_id\":\"d%u\"}", ++r->delays);
	refresh_answer(msg, 200, body);
	refresh_hold(r, msg, &r->hold_delay);
}

static void
on_refresh_action(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	Refresh *r = user_data;

	if (strstr(request->body, "cancel") != NULL)
	{
		g_string_append_c(r->sent, 'c');
		g_string_append_c(r->sent, request->path[strlen(request->path) - 1]);
	}
	else
	{
		r->restarts++;
		if (r->fired)
		{
			r->fired = FALSE;
			refresh_answer(msg, 404, "{\"errcode\":\"M_NOT_FOUND\"}");
			return;
		}
	}
	refresh_answer(msg, 200, "{}");
}

static void
refresh_setup(
	Refresh *r
){
	g_autoptr(JsonObject) sync = NULL;
	g_autoptr(GError) error = NULL;

	memset(r, 0, sizeof *r);
	setup(&r->f);
	r->sent = g_string_new(NULL);
	sync = parse("{\"next_batch\":\"enc\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	             "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$enc\",\"sender\":\"" ALICE "\","
	             "\"origin_server_ts\":1,\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}]}}}}}");
	g_assert_true(matrix_client_process_sync_internal(r->f.client, sync, &error));
	g_assert_no_error(error);
	matrix_http_set_max_retries(matrix_client_get_http(r->f.client), 3);
	r->encryptor = g_object_new(FLAKY_TYPE_ENCRYPTOR, NULL);
	matrix_client_set_encryptor(r->f.client, MATRIX_ENCRYPTOR(r->encryptor));
	mock_homeserver_add_handler(r->f.mock, "PUT",
		"/_matrix/client/unstable/org.matrix.msc4140/rooms/" ROOM "/delayed_event/m.room.encrypted/*",
		on_refresh_delay, r);
	mock_homeserver_add_handler(r->f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/send/m.room.encrypted/*",
	                            on_refresh_send, r);
	mock_homeserver_add_handler(r->f.mock, "POST", DELAYED "*", on_refresh_action, r);
	r->session = matrix_rtc_session_new(r->f.client, room(&r->f), NULL);
	matrix_rtc_session_set_membership_kind(r->session, MATRIX_RTC_MEMBERSHIP_KIND_STICKY);
	g_object_set(r->session, "membership-lifetime-ms", (gint64)3000, "delayed-leave-restart-ms", 200, NULL);
	r->transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(r->transports, matrix_rtc_transport_new_m_livekit("wss://sfu.example.org"));
	join_session(r->session, r->transports);
	g_assert_cmpstr(r->sent->str, ==, "dJ");
}

static void
refresh_teardown(
	Refresh *r
){
	g_clear_object(&r->session);
	g_clear_object(&r->encryptor);
	g_ptr_array_unref(r->transports);
	g_string_free(r->sent, TRUE);
	teardown(&r->f);
}

static void
refresh_run(
	guint ms
){
	gint64 end = g_get_monotonic_time() + (gint64)ms * 1000;

	while (g_get_monotonic_time() < end)
		if (!g_main_context_iteration(NULL, FALSE))
			g_usleep(1000);
}

/* A refresh whose encryption failed is not tried again once we left: it
 * told everybody we were still in the call. */
static void
test_leave_during_retry(void)
{
	Refresh r;
	guint calls;

	refresh_setup(&r);
	calls = r.encryptor->calls;
	r.encryptor->failures = 1;
	while (r.encryptor->calls == calls)
		g_main_context_iteration(NULL, TRUE);
	leave_session(r.session);
	g_assert_cmpstr(r.sent->str, ==, "dJLc1");
	refresh_run(2500);
	g_assert_cmpstr(r.sent->str, ==, "dJLc1");
	refresh_teardown(&r);
}

/* Nor is one sent whose encryption was under way when we left, and the
 * leave does not wait for it. */
static void
test_leave_during_encryption(void)
{
	Refresh r;
	g_autoptr(GTask) held = NULL;

	refresh_setup(&r);
	r.encryptor->hold = TRUE;
	while (r.encryptor->held == NULL)
		g_main_context_iteration(NULL, TRUE);
	leave_session(r.session);
	g_assert_cmpstr(r.sent->str, ==, "dJLc1");
	held = g_steal_pointer(&r.encryptor->held);
	g_task_return_pointer(held, json_object_ref(g_task_get_task_data(held)), (GDestroyNotify)json_object_unref);
	refresh_run(500);
	g_assert_cmpstr(r.sent->str, ==, "dJLc1");
	refresh_teardown(&r);
}

/* Nor behind a rate limit; without a leave it is. */
static void
test_leave_during_rate_limit(void)
{
	Refresh r;

	refresh_setup(&r);
	r.limited = 1;
	while (strcmp(r.sent->str, "dJJ") != 0)
		g_main_context_iteration(NULL, TRUE);
	r.limited = 1;
	while (r.limited > 0)
		g_main_context_iteration(NULL, TRUE);
	refresh_run(100);
	leave_session(r.session);
	g_assert_cmpstr(r.sent->str, ==, "dJJLc1");
	refresh_run(2500);
	g_assert_cmpstr(r.sent->str, ==, "dJJLc1");
	refresh_teardown(&r);
}

/* One the server may have already is waited for, and the leave comes after
 * it.  A join called meanwhile comes after the leave, as another member. */
static void
test_leave_during_refresh(void)
{
	Refresh r;
	g_autoptr(GAsyncResult) left = NULL;
	g_autoptr(GAsyncResult) joined = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *member = NULL;

	refresh_setup(&r);
	member = g_strdup(matrix_rtc_session_get_own_member_id(r.session));
	r.hold_join = TRUE;
	while (r.held == NULL)
		g_main_context_iteration(NULL, TRUE);
	matrix_rtc_session_leave_async(r.session, NULL, mock_store_result, &left);
	g_assert_false(matrix_rtc_session_is_joined(r.session));
	matrix_rtc_session_join_async(r.session, MATRIX_RTC_CALL_INTENT_AUDIO, r.transports, NULL, mock_store_result,
	                              &joined);
	refresh_run(500);
	g_assert_null(left);
	g_assert_null(joined);
	g_assert_cmpstr(r.sent->str, ==, "dJJ");
	refresh_release(&r);
	mock_await(&left);
	g_assert_true(matrix_rtc_session_leave_finish(r.session, left, &error));
	g_assert_no_error(error);
	g_assert_cmpstr(r.sent->str, ==, "dJJLc1");
	mock_await(&joined);
	g_assert_true(matrix_rtc_session_join_finish(r.session, joined, &error));
	g_assert_no_error(error);
	g_assert_cmpstr(r.sent->str, ==, "dJJLc1dJ");
	g_assert_cmpstr(matrix_rtc_session_get_own_member_id(r.session), !=, member);
	/* and is kept up like the first */
	while (strcmp(r.sent->str, "dJJLc1dJJ") != 0)
		g_main_context_iteration(NULL, TRUE);
	leave_session(r.session);
	g_assert_cmpstr(r.sent->str, ==, "dJJLc1dJJLc2");
	refresh_teardown(&r);
}

/* A delayed leave that is scheduled while we leave is cancelled, or it
 * would end the next call we join. */
static void
test_leave_during_new_delay(void)
{
	Refresh r;
	g_autoptr(GAsyncResult) left = NULL;
	g_autoptr(GError) error = NULL;

	refresh_setup(&r);
	r.hold_delay = TRUE;
	r.fired = TRUE;
	while (r.held == NULL)
		g_main_context_iteration(NULL, TRUE);
	matrix_rtc_session_leave_async(r.session, NULL, mock_store_result, &left);
	refresh_run(200);
	g_assert_null(left);
	refresh_release(&r);
	mock_await(&left);
	g_assert_true(matrix_rtc_session_leave_finish(r.session, left, &error));
	g_assert_no_error(error);
	refresh_run(1500);
	g_assert_true(g_str_has_suffix(r.sent->str, "dLc2"));
	refresh_teardown(&r);
}

/* A server that does not answer the refresh does not hold up the leave for
 * long.  The refresh may still come after it, so the delayed leave stays.
 * What came of the refresh does not touch the next join. */
static void
test_leave_wait_limit(void)
{
	Refresh r;
	g_autoptr(GError) error = NULL;
	gint64 start;

	refresh_setup(&r);
	r.hold_join = TRUE;
	while (r.held == NULL)
		g_main_context_iteration(NULL, TRUE);
	start = g_get_monotonic_time();
	leave_session(r.session);
	g_assert_cmpint(g_get_monotonic_time() - start, >=, 2 * G_USEC_PER_SEC);
	g_assert_cmpint(g_get_monotonic_time() - start, <, 20 * G_USEC_PER_SEC);
	g_assert_cmpstr(r.sent->str, ==, "dJJL");
	join_session(r.session, r.transports);
	g_assert_cmpstr(r.sent->str, ==, "dJJLdJ");
	refresh_release(&r);
	while (strcmp(r.sent->str, "dJJLdJJ") != 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpstr(matrix_rtc_session_get_delayed_leave_id(r.session), ==, "d2");
	leave_session(r.session);
	g_assert_cmpstr(r.sent->str, ==, "dJJLdJJLc2");
	refresh_teardown(&r);
}

/* A leave that waits ends at once when it is cancelled, and the join that
 * waited for it starts.  Nothing of ours says that we left, so the delayed
 * leave does. */
static void
test_leave_wait_cancelled(void)
{
	Refresh r;
	g_autoptr(GCancellable) cancellable = g_cancellable_new();
	g_autoptr(GAsyncResult) left = NULL;
	g_autoptr(GAsyncResult) joined = NULL;
	g_autoptr(GError) error = NULL;

	refresh_setup(&r);
	r.hold_join = TRUE;
	while (r.held == NULL)
		g_main_context_iteration(NULL, TRUE);
	matrix_rtc_session_leave_async(r.session, cancellable, mock_store_result, &left);
	matrix_rtc_session_join_async(r.session, MATRIX_RTC_CALL_INTENT_AUDIO, r.transports, NULL, mock_store_result,
	                              &joined);
	refresh_run(100);
	g_assert_null(left);
	g_cancellable_cancel(cancellable);
	refresh_run(1000);
	g_assert_nonnull(left);
	g_assert_false(matrix_rtc_session_leave_finish(r.session, left, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	g_clear_error(&error);
	mock_await(&joined);
	g_assert_true(matrix_rtc_session_join_finish(r.session, joined, &error));
	g_assert_no_error(error);
	g_assert_true(g_str_has_prefix(r.sent->str, "dJJdJ"));
	g_assert_null(strchr(r.sent->str, 'c'));
	refresh_release(&r);
	leave_session(r.session);
	g_assert_true(g_str_has_suffix(r.sent->str, "Lc2"));
	refresh_teardown(&r);
}

/* A join cancelled when the server has it already leaves the delayed leave
 * in place, or we would be seen in the call until the membership expires.
 * The same without a definite answer; a refused one leaves nothing. */
static void
test_join_given_up(void)
{
	Refresh r;
	g_autoptr(GCancellable) cancellable = g_cancellable_new();
	g_autoptr(GAsyncResult) joined = NULL;
	g_autoptr(GError) error = NULL;
	guint i;

	refresh_setup(&r);
	leave_session(r.session);
	g_string_truncate(r.sent, 0);
	r.hold_join = TRUE;
	matrix_rtc_session_join_async(r.session, MATRIX_RTC_CALL_INTENT_AUDIO, r.transports, cancellable,
	                              mock_store_result, &joined);
	while (r.held == NULL)
		g_main_context_iteration(NULL, TRUE);
	g_cancellable_cancel(cancellable);
	mock_await(&joined);
	g_assert_false(matrix_rtc_session_join_finish(r.session, joined, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	refresh_release(&r);
	refresh_run(300);
	g_assert_cmpstr(r.sent->str, ==, "dJ");
	g_assert_null(matrix_rtc_session_get_delayed_leave_id(r.session));
	for (i = 0; i < 2; i++)
	{
		g_clear_object(&joined);
		g_clear_error(&error);
		g_string_truncate(r.sent, 0);
		r.refuse = i == 0 ? 502 : 403;
		matrix_rtc_session_join_async(r.session, MATRIX_RTC_CALL_INTENT_AUDIO, r.transports, NULL,
		                              mock_store_result, &joined);
		mock_await(&joined);
		g_assert_false(matrix_rtc_session_join_finish(r.session, joined, &error));
		g_assert_nonnull(error);
		refresh_run(300);
		g_assert_cmpstr(r.sent->str, ==, i == 0 ? "dJ" : "dJc4");
	}
	refresh_teardown(&r);
}

/* Without a delayed leave on the server nothing would end a join that got
 * no clear answer: our leave does, before a join that follows.  A refused
 * one needs none. */
static void
test_join_taken_back(void)
{
	Refresh r;
	g_autoptr(GAsyncResult) joined = NULL;
	g_autoptr(GAsyncResult) again = NULL;
	g_autoptr(GError) error = NULL;

	refresh_setup(&r);
	leave_session(r.session);
	r.no_delays = TRUE;
	r.refuse = 403;
	g_string_truncate(r.sent, 0);
	matrix_rtc_session_join_async(r.session, MATRIX_RTC_CALL_INTENT_AUDIO, r.transports, NULL, mock_store_result,
	                              &joined);
	mock_await(&joined);
	g_assert_false(matrix_rtc_session_join_finish(r.session, joined, &error));
	g_clear_error(&error);
	g_clear_object(&joined);
	refresh_run(200);
	g_assert_cmpstr(r.sent->str, ==, "J");

	r.refuse = 502;
	g_string_truncate(r.sent, 0);
	matrix_rtc_session_join_async(r.session, MATRIX_RTC_CALL_INTENT_AUDIO, r.transports, NULL, mock_store_result,
	                              &joined);
	mock_await(&joined);
	g_assert_false(matrix_rtc_session_join_finish(r.session, joined, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	r.refuse = 0;
	matrix_rtc_session_join_async(r.session, MATRIX_RTC_CALL_INTENT_AUDIO, r.transports, NULL, mock_store_result,
	                              &again);
	mock_await(&again);
	g_assert_true(matrix_rtc_session_join_finish(r.session, again, &error));
	g_assert_no_error(error);
	g_assert_cmpstr(r.sent->str, ==, "JLJ");
	leave_session(r.session);
	refresh_teardown(&r);
}

static void
on_state_send(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	if (request->query != NULL && strstr(request->query, "delay") != NULL)
		on_refresh_delay(mock, msg, request, user_data);
	else
	{
		g_string_append_c(((Refresh *)user_data)->sent, strcmp(request->body, "{}") == 0 ? 'L' : 'J');
		refresh_answer(msg, 200, "{\"event_id\":\"$st\"}");
	}
}

/* A state membership has one place for every join: a delayed leave that was
 * kept would end the next one, which therefore cancels it. */
static void
test_leave_cancelled_state(void)
{
	Refresh r;
	g_autoptr(GCancellable) cancellable = g_cancellable_new();
	g_autoptr(GPtrArray) transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GAsyncResult) left = NULL;
	g_autoptr(GError) error = NULL;

	refresh_setup(&r);
	leave_session(r.session);
	g_string_truncate(r.sent, 0);
	mock_homeserver_add_handler(r.f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/state/*", on_state_send, &r);
	session = matrix_rtc_session_new(r.f.client, room(&r.f), NULL);
	matrix_rtc_session_set_membership_kind(session, MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE);
	g_ptr_array_add(transports, matrix_rtc_transport_new_livekit("https://jwt.example.org"));
	join_session(session, transports);
	g_assert_cmpstr(r.sent->str, ==, "dJ");
	g_cancellable_cancel(cancellable);
	matrix_rtc_session_leave_async(session, cancellable, mock_store_result, &left);
	mock_await(&left);
	g_assert_false(matrix_rtc_session_leave_finish(session, left, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	refresh_run(200);
	g_assert_cmpstr(r.sent->str, ==, "dJ");
	join_session(session, transports);
	refresh_run(200);
	g_assert_nonnull(strstr(r.sent->str, "c2"));
	g_assert_null(strstr(r.sent->str, "c3"));
	g_assert_cmpstr(matrix_rtc_session_get_delayed_leave_id(session), ==, "d3");
	leave_session(session);
	g_assert_true(g_str_has_suffix(r.sent->str, "Lc3"));
	refresh_teardown(&r);
}

static void
on_changed(
	MatrixRtcSession *session,
	gpointer          user_data
){
	(*(guint *)user_data)++;
}

static void
test_session_memberships(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autofree gchar *state = NULL;
	g_autofree gchar *timeline = NULL;
	GListModel *list;
	MatrixRtcMembership *m;
	gint64 now;
	guint changed;

	setup(&f);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	list = matrix_rtc_session_get_memberships(session);
	g_assert_cmpuint(g_list_model_get_n_items(list), ==, 0);
	changed = 0;
	g_signal_connect(session, "memberships-changed", G_CALLBACK(on_changed), &changed);

	now = g_get_real_time() / 1000;
	/* bob (joined earlier), dave (expires in 300 ms), erin (left), frank
	 * (another call id), carol (sticky), all joined to the room; gina's
	 * room membership is unknown (lazy loading), so hers does not count
	 * until the member list (asked for once) says she is joined. */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/rooms/" ROOM "/members", 200,
		"{\"chunk\":[]}", NULL, NULL);
	state = g_strdup_printf(
		JOINED(BOB) "," JOINED("@dave:example.org") "," JOINED("@erin:example.org") ","
		JOINED("@frank:example.org") "," JOINED("@carol:example.org") ","
		"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@gina:example.org_G_m.call\","
		"\"sender\":\"@gina:example.org\",\"event_id\":\"$g\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{"
		"\"application\":\"m.call\",\"call_id\":\"\",\"device_id\":\"G\",\"expires\":60000}},"
		"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_BOB_m.call\","
		"\"sender\":\"" BOB "\",\"event_id\":\"$b\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{"
		"\"application\":\"m.call\",\"call_id\":\"\",\"device_id\":\"BOB\",\"created_ts\":%" G_GINT64_FORMAT ","
		"\"expires\":60000,\"foci_preferred\":[{\"type\":\"livekit\",\"livekit_service_url\":"
		"\"https://bob-jwt.example.org\"}],\"focus_active\":{\"type\":\"livekit\",\"focus_selection\":"
		"\"oldest_membership\"}}},"
		"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@dave:example.org_D_m.call\","
		"\"sender\":\"@dave:example.org\",\"event_id\":\"$d\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{"
		"\"application\":\"m.call\",\"call_id\":\"\",\"device_id\":\"D\",\"expires\":300}},"
		"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@erin:example.org_E_m.call\","
		"\"sender\":\"@erin:example.org\",\"event_id\":\"$e\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{}},"
		"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@frank:example.org_F_m.call\","
		"\"sender\":\"@frank:example.org\",\"event_id\":\"$f\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{"
		"\"application\":\"m.call\",\"call_id\":\"other\",\"device_id\":\"F\"}}",
		now, now, now - 10000, now, now, now);
	timeline = g_strdup_printf(
		"{\"type\":\"org.matrix.msc4143.rtc.member\",\"sender\":\"@carol:example.org\",\"event_id\":\"$c\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"msc4354_sticky\":{\"duration_ms\":60000},\"content\":{"
		"\"slot_id\":\"m.call#room\",\"application\":{\"type\":\"m.call\"},\"member\":{\"id\":\"c1\","
		"\"membership\":\"join\"},\"msc4354_sticky_key\":\"c1\"}}", now);
	feed_room(&f, state, timeline);
	g_assert_cmpuint(changed, >=, 1);
	g_assert_cmpuint(g_list_model_get_n_items(list), ==, 3);
	m = g_list_model_get_item(list, 0);
	g_assert_cmpstr(matrix_rtc_membership_get_user_id(m), ==, BOB);   /* the oldest */
	g_object_unref(m);
	g_assert_nonnull(matrix_rtc_session_find_membership(session, BOB, "BOB"));
	g_assert_null(matrix_rtc_session_find_membership(session, BOB, "OTHER"));
	g_assert_null(matrix_rtc_session_find_membership(session, "@erin:example.org", "E"));
	g_assert_null(matrix_rtc_session_find_membership(session, "@gina:example.org", "G"));
	wait_requests(&f, "/_matrix/client/v3/rooms/" ROOM "/members", 1);
	/* oldest_membership: bob's transport is proposed, but it is not ours
	 * and nobody accepted it, so it is not used (not joined: no transport
	 * of our own either). */
	g_assert_cmpstr(matrix_rtc_transport_get_livekit_service_url(matrix_rtc_session_get_proposed_transport(session)),
	                ==, "https://bob-jwt.example.org");
	g_assert_false(matrix_rtc_session_is_transport_trusted(session, matrix_rtc_session_get_proposed_transport(session)));
	g_assert_null(matrix_rtc_session_get_active_transport(session));
	/* the user accepts it: now it is the active one */
	{
		g_autoptr(GError) error = NULL;

		g_assert_true(matrix_rtc_session_trust_transport(session, matrix_rtc_session_get_proposed_transport(session),
		                                                 &error));
		g_assert_no_error(error);
	}
	g_assert_cmpstr(matrix_rtc_transport_get_livekit_service_url(matrix_rtc_session_get_active_transport(session)),
	                ==, "https://bob-jwt.example.org");

	/* dave's membership expires by itself. */
	{
		gint64 deadline;

		deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
		while (g_list_model_get_n_items(list) != 2)
		{
			g_main_context_iteration(NULL, TRUE);
			g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		}
	}
	g_assert_null(matrix_rtc_session_find_membership(session, "@dave:example.org", "D"));

	/* gina's member event arrives: her membership counts now. */
	feed_room(&f, JOINED("@gina:example.org"), NULL);
	g_assert_cmpuint(g_list_model_get_n_items(list), ==, 3);
	g_assert_nonnull(matrix_rtc_session_find_membership(session, "@gina:example.org", "G"));

	/* carol is banned: her (sticky, still live) membership stops counting
	 * at once, and is not asked about again. */
	feed_room(&f, "{\"type\":\"m.room.member\",\"state_key\":\"@carol:example.org\",\"sender\":\"" ALICE "\","
	              "\"event_id\":\"$ban\",\"origin_server_ts\":50,\"content\":{\"membership\":\"ban\"}}", NULL);
	g_assert_cmpuint(g_list_model_get_n_items(list), ==, 2);
	g_assert_cmpuint(mock_homeserver_count(f.mock, "/_matrix/client/v3/rooms/" ROOM "/members"), ==, 1);

	/* bob leaves ({} replaces his state). */
	feed_room(&f, "{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_BOB_m.call\","
	              "\"sender\":\"" BOB "\",\"event_id\":\"$b2\",\"origin_server_ts\":99,\"content\":{}}", NULL);
	g_assert_cmpuint(g_list_model_get_n_items(list), ==, 1);
	teardown(&f);
}

/* One legacy membership, for test_session_many_memberships(). */
static void
append_membership(
	GString     *state,
	const gchar *state_key,
	const gchar *user,
	const gchar *device,
	gint64       ts,
	gint64       expires
){
	g_string_append_printf(state,
		"%s{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"%s\",\"sender\":\"%s\",\"event_id\":\"$%s\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"application\":\"m.call\",\"call_id\":\"\","
		"\"device_id\":\"%s\",\"expires\":%" G_GINT64_FORMAT "}}",
		state->len > 0 ? "," : "", state_key, user, device, ts, device, expires);
}

/* More ended memberships than the list may hold, sorting before bob's, do
 * not hide him; and one user does not fill the list alone. */
static void
test_session_many_memberships(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GString) state = NULL;
	GListModel *list;
	gint64 now;
	guint i;

	setup(&f);
	state = g_string_new(JOINED(BOB) "," JOINED("@aaa:example.org"));
	now = g_get_real_time() / 1000;
	for (i = 0; i < 1100; i++)
	{
		g_autofree gchar *key = g_strdup_printf("_@aaa:example.org_OLD%04u_m.call", i);
		g_autofree gchar *device = g_strdup_printf("OLD%04u", i);

		append_membership(state, key, "@aaa:example.org", device, now - 100000, 1000);
	}
	for (i = 0; i < 40; i++)
	{
		g_autofree gchar *key = g_strdup_printf("_@aaa:example.org_ZNEW%02u_m.call", i);
		g_autofree gchar *device = g_strdup_printf("ZNEW%02u", i);

		append_membership(state, key, "@aaa:example.org", device, now - 1000 + i, 600000);
	}
	append_membership(state, "_@bob:example.org_BOB_m.call", BOB, "BOB", now, 600000);
	feed_room(&f, state->str, NULL);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	matrix_rtc_session_refresh(session);
	list = matrix_rtc_session_get_memberships(session);
	g_assert_nonnull(matrix_rtc_session_find_membership(session, BOB, "BOB"));
	g_assert_cmpuint(g_list_model_get_n_items(list), ==, 33);
	/* the newest ones of the user with too many */
	g_assert_nonnull(matrix_rtc_session_find_membership(session, "@aaa:example.org", "ZNEW39"));
	g_assert_null(matrix_rtc_session_find_membership(session, "@aaa:example.org", "ZNEW00"));
	teardown(&f);
}

/* ── OpenID and SFU tokens ───────────────────────────────────────────── */

typedef struct
{
	gchar *answer;
} JwtService;

static void
h_sfu_get(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	JwtService *service;

	service = user_data;
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, service->answer,
	                                 strlen(service->answer));
}

static MatrixRtcSfuCredentials *
get_credentials(
	MatrixRtcSession   *session,
	MatrixRtcTransport *transport,
	GError            **error
){
	g_autoptr(GAsyncResult) result = NULL;

	matrix_rtc_get_sfu_credentials_async(session, transport, NULL, mock_store_result, &result);
	mock_await(&result);
	return matrix_rtc_get_sfu_credentials_finish(session, result, error);
}

static void
test_sfu_legacy(void)
{
	Fixture f;
	MockHomeserver *jwt;
	JwtService service;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(MatrixRtcTransport) transport = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(MatrixRtcSfuCredentials) creds = NULL;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *service_url = NULL;
	const MockRequest *request;
	JsonObject *openid;

	setup(&f);
	jwt = mock_homeserver_new();
	service.answer = g_strdup("{\"url\":\"ws://127.0.0.1:7880\",\"jwt\":\"eyJ.secret.sig\"}");
	mock_homeserver_add_handler(jwt, "POST", "/livekit/jwt/sfu/get", h_sfu_get, &service);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/user/" ALICE "/openid/request_token", 200,
		"{\"access_token\":\"openid-tok\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"example.org\","
		"\"expires_in\":3600}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$j\"}", NULL, NULL);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	service_url = g_strconcat(mock_homeserver_get_url(jwt), "/livekit/jwt/", NULL);
	transport = matrix_rtc_transport_new_livekit(service_url);

	/* Not joined yet: refused. */
	g_assert_null(get_credentials(session, transport, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(transports, g_object_ref(transport));
	join_session(session, transports);
	creds = get_credentials(session, transport, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_rtc_sfu_credentials_get_url(creds), ==, "ws://127.0.0.1:7880");
	g_assert_cmpstr(matrix_rtc_sfu_credentials_get_jwt(creds), ==, "eyJ.secret.sig");
	g_assert_cmpstr(matrix_rtc_sfu_credentials_get_identity(creds), ==, "@alice:example.org:ALICE");
	/* The service gets {room, openid_token, device_id} and never our
	 * homeserver access token. */
	request = mock_homeserver_last(jwt, "/livekit/jwt/sfu/get");
	g_assert_null(request->authorization);
	body = parse(request->body);
	g_assert_cmpstr(json_object_get_string_member(body, "room"), ==, ROOM);
	g_assert_cmpstr(json_object_get_string_member(body, "device_id"), ==, "ALICE");
	openid = json_object_get_object_member(body, "openid_token");
	g_assert_cmpstr(json_object_get_string_member(openid, "access_token"), ==, "openid-tok");
	g_assert_cmpstr(json_object_get_string_member(openid, "matrix_server_name"), ==, "example.org");
	g_assert_cmpint(json_object_get_int_member(openid, "expires_in"), ==, 3600);
	g_clear_pointer(&creds, matrix_rtc_sfu_credentials_unref);

	/* Hostile answers: a non-WebSocket or insecure SFU URL, no jwt. */
	g_free(service.answer);
	service.answer = g_strdup("{\"url\":\"ws://sfu.example.org\",\"jwt\":\"x\"}");
	g_assert_null(get_credentials(session, transport, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);
	g_free(service.answer);
	service.answer = g_strdup("{\"url\":\"https://sfu.example.org\",\"jwt\":\"x\"}");
	g_assert_null(get_credentials(session, transport, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);
	g_free(service.answer);
	service.answer = g_strdup("{\"url\":\"wss://sfu.example.org\"}");
	g_assert_null(get_credentials(session, transport, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	/* A malformed OpenID answer. */
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/user/" ALICE "/openid/request_token", 200,
	                             "{\"access_token\":\"t\"}", NULL, NULL);
	g_assert_null(get_credentials(session, transport, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	/*
	 * Another member's JWT service never gets our OpenID token unless the
	 * user accepted it, and a loopback service from a room event is not
	 * even parsed: bob (joined) proposes one on this machine.
	 */
	{
		g_autoptr(MatrixRtcTransport) foreign = NULL;
		g_autoptr(MatrixRtcTransport) loopback = NULL;
		g_autofree gchar *bob_state = NULL;
		guint openid_before;
		guint jwt_before;

		openid_before = mock_homeserver_count(f.mock, "/_matrix/client/v3/user/" ALICE "/openid/request_token");
		jwt_before = mock_homeserver_count(jwt, "/livekit/jwt/sfu/get");
		foreign = matrix_rtc_transport_new_livekit("https://evil.example.org/jwt");
		g_assert_false(matrix_rtc_session_is_transport_trusted(session, foreign));
		g_assert_null(get_credentials(session, foreign, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
		g_clear_error(&error);
		g_assert_cmpuint(mock_homeserver_count(f.mock, "/_matrix/client/v3/user/" ALICE "/openid/request_token"), ==,
		                 openid_before);
		g_assert_cmpuint(mock_homeserver_count(jwt, "/livekit/jwt/sfu/get"), ==, jwt_before);

		/* our own service stays trusted (loopback is fine for ours) */
		g_assert_true(matrix_rtc_session_is_transport_trusted(session, transport));
		/* the user can never accept a loopback or plain-http service */
		loopback = matrix_rtc_transport_new_livekit("http://127.0.0.1:9/jwt");
		g_assert_false(matrix_rtc_session_trust_transport(session, loopback, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		g_assert_false(matrix_rtc_session_is_transport_trusted(session, loopback));

		bob_state = g_strdup_printf(
			JOINED(BOB) ",{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_BOB_m.call\","
			"\"sender\":\"" BOB "\",\"event_id\":\"$bob\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{"
			"\"application\":\"m.call\",\"call_id\":\"\",\"device_id\":\"BOB\","
			"\"expires\":60000,\"foci_preferred\":[{\"type\":\"livekit\",\"livekit_service_url\":"
			"\"http://127.0.0.1:9/jwt\"}],\"focus_active\":{\"type\":\"livekit\",\"focus_selection\":"
			"\"oldest_membership\"}}}", g_get_real_time() / 1000);
		feed_room(&f, bob_state, NULL);
		g_assert_nonnull(matrix_rtc_session_find_membership(session, BOB, "BOB"));
		g_assert_cmpuint(matrix_rtc_membership_get_foci_preferred(
			matrix_rtc_session_find_membership(session, BOB, "BOB"))->len, ==, 0);
		g_assert_true(matrix_rtc_session_get_active_transport(session) == matrix_rtc_session_get_own_transport(session));
	}
	g_free(service.answer);
	mock_homeserver_free(jwt);
	teardown(&f);
}

static void
test_sfu_msc4195(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(MatrixRtcSfuCredentials) creds = NULL;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *hash = NULL;
	MatrixRtcTransport *transport;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT",
		"/_matrix/client/unstable/org.matrix.msc4140/rooms/" ROOM "/delayed_event/org.matrix.msc4143.rtc.member/*",
		404, "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"no\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT",
		"/_matrix/client/v3/rooms/" ROOM "/send/org.matrix.msc4143.rtc.member/*", 200, "{\"event_id\":\"$st\"}",
		NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token",
	                             200, "{\"jwt\":\"tok\",\"url\":\"wss://elsewhere.example.org\"}", NULL, NULL);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	matrix_rtc_session_set_membership_kind(session, MATRIX_RTC_MEMBERSHIP_KIND_STICKY);
	transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(transports, matrix_rtc_transport_new_m_livekit("wss://sfu.example.org"));
	join_session(session, transports);
	transport = matrix_rtc_session_get_own_transport(session);
	creds = get_credentials(session, transport, &error);
	g_assert_no_error(error);
	/* The SFU URL is the one we asked for, never the server's. */
	g_assert_cmpstr(matrix_rtc_sfu_credentials_get_url(creds), ==, "wss://sfu.example.org");
	hash = matrix_rtc_hash_identity(ALICE, matrix_rtc_session_get_own_member_id(session));
	g_assert_cmpstr(matrix_rtc_sfu_credentials_get_identity(creds), ==, hash);
	body = parse(mock_homeserver_last(f.mock, "/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token")->body);
	g_assert_cmpstr(json_object_get_string_member(body, "url"), ==, "wss://sfu.example.org");
	g_assert_cmpstr(json_object_get_string_member(body, "room_id"), ==, ROOM);
	g_assert_cmpstr(json_object_get_string_member(body, "slot_id"), ==, "m.call#room");
	g_assert_cmpstr(json_object_get_string_member(body, "member_id"), ==, matrix_rtc_session_get_own_member_id(session));
	teardown(&f);
}

/* ── Ringing ─────────────────────────────────────────────────────────── */

static void
test_notification_content(void)
{
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(JsonObject) decline = NULL;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEvent) bad = NULL;
	g_autoptr(MatrixRtcNotification) n = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *json = NULL;
	g_autofree gchar *content_json = NULL;
	const gchar *users[] = { BOB, NULL };
	gint64 now;

	content = matrix_rtc_notification_build_content(MATRIX_RTC_NOTIFICATION_KIND_RING, MATRIX_RTC_CALL_INTENT_AUDIO,
	                                                "$member", users, FALSE, 999999);
	g_assert_cmpstr(json_object_get_string_member(content, "notification_type"), ==, "ring");
	g_assert_cmpint(json_object_get_int_member(content, "lifetime"), ==, MATRIX_RTC_NOTIFICATION_MAX_LIFETIME_MS);
	g_assert_cmpstr(json_object_get_string_member(content, "m.call.intent"), ==, "audio");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "m.relates_to"),
	                                              "rel_type"), ==, "m.reference");

	/* Parse it back as an event from bob. */
	now = g_get_real_time() / 1000;
	{
		g_autoptr(JsonNode) node = NULL;

		node = json_node_new(JSON_NODE_OBJECT);
		json_node_set_object(node, content);
		content_json = json_to_string(node, FALSE);
	}
	json = g_strdup_printf("{\"type\":\"org.matrix.msc4075.rtc.notification\",\"sender\":\"" BOB "\","
	                       "\"event_id\":\"$ring\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":%s}",
	                       now, content_json);
	event = event_from(json);
	n = matrix_rtc_notification_new_from_event(event, &error);
	g_assert_no_error(error);
	g_assert_cmpint(matrix_rtc_notification_get_kind(n), ==, MATRIX_RTC_NOTIFICATION_KIND_RING);
	g_assert_cmpint(matrix_rtc_notification_get_intent(n), ==, MATRIX_RTC_CALL_INTENT_AUDIO);
	g_assert_cmpstr(matrix_rtc_notification_get_member_event_id(n), ==, "$member");
	g_assert_true(matrix_rtc_notification_mentions_user(n, BOB));
	g_assert_false(matrix_rtc_notification_mentions_user(n, "@carol:example.org"));
	/* Lifetime clamped to 120 s from the earlier timestamp. */
	g_assert_cmpint(matrix_rtc_notification_get_expires_ts(n), <=, now + MATRIX_RTC_NOTIFICATION_MAX_LIFETIME_MS);
	g_assert_false(matrix_rtc_notification_is_expired(n, now));
	g_assert_true(matrix_rtc_notification_is_expired(n, now + 121000));

	bad = event_from("{\"type\":\"org.matrix.msc4075.rtc.notification\",\"sender\":\"" BOB "\",\"event_id\":\"$x\","
	                 "\"origin_server_ts\":1,\"content\":{\"notification_type\":\"scream\"}}");
	g_assert_null(matrix_rtc_notification_new_from_event(bad, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);

	decline = matrix_rtc_decline_build_content("$ring");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(decline, "m.relates_to"), "event_id"),
	                ==, "$ring");
}

typedef struct
{
	guint  rings;
	guint  declines;
	gchar *declined;
} RingSeen;

static void
on_ring(
	MatrixRtcSession      *session,
	MatrixRtcNotification *notification,
	gpointer               user_data
){
	((RingSeen *)user_data)->rings++;
}

static void
on_decline(
	MatrixRtcSession *session,
	const gchar      *sender,
	const gchar      *event_id,
	gpointer          user_data
){
	RingSeen *seen;

	seen = user_data;
	seen->declines++;
	g_free(seen->declined);
	seen->declined = g_strdup(event_id);
}

static void
test_session_ringing(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) session = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *timeline = NULL;
	RingSeen seen;
	gint64 now;

	memset(&seen, 0, sizeof seen);
	setup(&f);
	session = matrix_rtc_session_new(f.client, room(&f), NULL);
	g_signal_connect(session, "notification-received", G_CALLBACK(on_ring), &seen);
	g_signal_connect(session, "declined", G_CALLBACK(on_decline), &seen);

	/* Ringing before joining is refused. */
	g_assert_null(matrix_rtc_session_send_notification(session, MATRIX_RTC_NOTIFICATION_KIND_RING, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	mock_homeserver_add_response(f.mock, "PUT", STATE_PATH, 200, "{\"event_id\":\"$j\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT",
		"/_matrix/client/v3/rooms/" ROOM "/send/org.matrix.msc4075.rtc.notification/*", 200,
		"{\"event_id\":\"$myring\"}", NULL, NULL);
	transports = legacy_transports();
	join_session(session, transports);
	echo = matrix_rtc_session_send_notification(session, MATRIX_RTC_NOTIFICATION_KIND_RING, NULL, &error);
	g_assert_no_error(error);
	g_assert_nonnull(echo);
	wait_requests(&f, "/_matrix/client/v3/rooms/" ROOM "/send/org.matrix.msc4075.rtc.notification/*", 0);
	{
		gint64 deadline;

		deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
		while (matrix_event_get_send_state(echo) != MATRIX_SEND_STATE_SENT)
		{
			g_main_context_iteration(NULL, TRUE);
			g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		}
	}

	/* Bob rings (live), an expired ring, and a decline of ours. */
	now = g_get_real_time() / 1000;
	timeline = g_strdup_printf(
		"{\"type\":\"org.matrix.msc4075.rtc.notification\",\"sender\":\"" BOB "\",\"event_id\":\"$r1\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"notification_type\":\"ring\",\"sender_ts\":"
		"%" G_GINT64_FORMAT ",\"lifetime\":30000}},"
		"{\"type\":\"org.matrix.msc4075.rtc.notification\",\"sender\":\"" BOB "\",\"event_id\":\"$r2\","
		"\"origin_server_ts\":1000,\"content\":{\"notification_type\":\"ring\",\"sender_ts\":1000,\"lifetime\":30000}},"
		"{\"type\":\"org.matrix.msc4310.rtc.decline\",\"sender\":\"" BOB "\",\"event_id\":\"$d1\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.reference\","
		"\"event_id\":\"$myring\"}}}", now, now, now);
	feed_room(&f, NULL, timeline);
	g_assert_cmpuint(seen.rings, ==, 1);
	g_assert_cmpuint(seen.declines, ==, 1);
	g_assert_cmpstr(seen.declined, ==, "$myring");
	g_free(seen.declined);
	teardown(&f);
}

/* ── Game sessions ───────────────────────────────────────────────────── */

#define GAME_STATE_PATH \
	"/_matrix/client/v3/rooms/" ROOM "/state/org.matrix.msc3401.call.member/_" ALICE "_ALICE_com.podbielniak.game_match1"

/* A game membership of bob, as another build of this library writes it. */
static gchar *
game_member(
	const gchar *session_id,
	const gchar *details
){
	return g_strdup_printf(
		"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_BOB_com.podbielniak.game_%s\","
		"\"sender\":\"" BOB "\",\"event_id\":\"$bob%s\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{"
		"\"application\":\"com.podbielniak.game\",\"call_id\":\"%s\",\"device_id\":\"BOB\",\"membershipID\":\"m1\","
		"\"expires\":60000,\"com.podbielniak.game\":%s,"
		"\"foci_preferred\":[{\"type\":\"livekit\",\"livekit_service_url\":\"https://jwt.example.org\"}],"
		"\"focus_active\":{\"type\":\"livekit\",\"focus_selection\":\"oldest_membership\"}}}",
		session_id, session_id, g_get_real_time() / 1000, session_id, details);
}

static MatrixRtcSession *
game_session(
	Fixture     *f,
	const gchar *session_id
){
	g_autoptr(MatrixRtcGameDetails) details = NULL;

	details = matrix_rtc_game_details_new("org.example.chess", "3", 2);
	return matrix_rtc_session_new_for_game_internal(f->client, room(f), NULL, session_id, details);
}

/* What a game publishes, and that a call and a game in one room do not see
 * each other. */
static void
test_game_membership(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) game = NULL;
	g_autoptr(MatrixRtcSession) call = NULL;
	g_autoptr(MatrixRtcSession) every = NULL;
	g_autoptr(MatrixRtcSession) other = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(JsonObject) join = NULL;
	g_autoptr(GString) state = NULL;
	g_autofree gchar *member = NULL;
	g_autofree gchar *identity = NULL;
	g_autofree gchar *first_id = NULL;
	const MatrixRtcGameDetails *details;
	MatrixRtcMembership *bob;
	JsonObject *object;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", GAME_STATE_PATH, 200, "{\"event_id\":\"$g\"}", NULL, NULL);
	game = game_session(&f, "match1");
	transports = legacy_transports();
	join_session(game, transports);
	join = parse(mock_homeserver_last(f.mock, GAME_STATE_PATH)->body);
	g_assert_cmpstr(json_object_get_string_member(join, "application"), ==, "com.podbielniak.game");
	g_assert_cmpstr(json_object_get_string_member(join, "call_id"), ==, "match1");
	g_assert_false(json_object_has_member(join, "m.call.intent"));
	object = json_object_get_object_member(join, "com.podbielniak.game");
	g_assert_cmpstr(json_object_get_string_member(object, "game_id"), ==, "org.example.chess");
	g_assert_cmpstr(json_object_get_string_member(object, "version"), ==, "3");
	g_assert_cmpint(json_object_get_int_member(object, "max_players"), ==, 2);
	/* the SFU's name for us is the hash of user, device and member id */
	first_id = g_strdup(matrix_rtc_session_get_own_member_id(game));
	g_assert_cmpstr(json_object_get_string_member(join, "membershipID"), ==, first_id);
	identity = matrix_rtc_hash_member_identity_internal(ALICE, "ALICE", first_id);
	g_assert_cmpstr(matrix_rtc_session_get_own_livekit_identity(game), ==, identity);

	/* bob has a game, a game of another id, and a call */
	member = game_member("match1", "{\"game_id\":\"org.example.chess\",\"version\":\"3\",\"max_players\":2}");
	state = g_string_new(JOINED(BOB) ",");
	g_string_append(state, member);
	g_clear_pointer(&member, g_free);
	member = game_member("match2", "{\"game_id\":\"org.example.go\",\"version\":\"1\"}");
	g_string_append_printf(state, ",%s", member);
	append_membership(state, "_@bob:example.org_BOB_m.call", BOB, "BOB", g_get_real_time() / 1000, 600000);
	feed_room(&f, state->str, NULL);
	call = matrix_rtc_session_new(f.client, room(&f), NULL);
	every = matrix_rtc_session_new_for_game_internal(f.client, room(&f), NULL, NULL, NULL);
	other = game_session(&f, "match3");
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_session_get_memberships(call)), ==, 1);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_session_get_memberships(game)), ==, 1);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_session_get_memberships(every)), ==, 2);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_session_get_memberships(other)), ==, 0);
	bob = matrix_rtc_session_find_membership(call, BOB, "BOB");
	g_assert_cmpstr(matrix_rtc_membership_get_livekit_identity(bob), ==, "@bob:example.org:BOB");
	g_assert_null(matrix_rtc_membership_get_game_details_internal(bob));
	bob = matrix_rtc_session_find_membership(game, BOB, "BOB");
	g_clear_pointer(&identity, g_free);
	identity = matrix_rtc_hash_member_identity_internal(BOB, "BOB", "m1");
	g_assert_cmpstr(matrix_rtc_membership_get_livekit_identity(bob), ==, identity);
	details = matrix_rtc_membership_get_game_details_internal(bob);
	g_assert_nonnull(details);
	g_assert_cmpstr(details->game, ==, "org.example.chess");
	g_assert_cmpstr(details->version, ==, "3");
	g_assert_cmpuint(details->max_players, ==, 2);

	/* every join has a name of its own */
	leave_session(game);
	g_assert_cmpstr(mock_homeserver_last(f.mock, GAME_STATE_PATH)->body, ==, "{}");
	join_session(game, transports);
	g_assert_cmpstr(matrix_rtc_session_get_own_member_id(game), !=, first_id);
	teardown(&f);
}

static void
assert_join_refused(
	MatrixRtcSession *session
){
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	transports = legacy_transports();
	matrix_rtc_session_join_async(session, MATRIX_RTC_CALL_INTENT_VIDEO, transports, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_rtc_session_join_finish(session, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* Details that say nothing usable, ids that are none, and sessions that
 * cannot be joined. */
static void
test_game_malformed(void)
{
	static const gchar * const bad[] = {
		"{}", "{\"game_id\":\"a b\",\"version\":\"1\"}", "{\"game_id\":7,\"version\":\"1\"}", "\"x\"",
		"{\"game_id\":\"x\",\"version\":\"\"}", "null"
	};
	Fixture f;
	g_autoptr(MatrixRtcSession) every = NULL;
	g_autofree gchar *too_long = NULL;
	guint i;

	for (i = 0; i < G_N_ELEMENTS(bad); i++)
	{
		g_autofree gchar *member = NULL;
		g_autofree gchar *state = NULL;
		g_autoptr(MatrixRtcSession) game = NULL;
		MatrixRtcMembership *bob;

		setup(&f);
		member = game_member("match1", bad[i]);
		state = g_strconcat(JOINED(BOB) ",", member, NULL);
		feed_room(&f, state, NULL);
		game = game_session(&f, "match1");
		bob = matrix_rtc_session_find_membership(game, BOB, "BOB");
		if (bob != NULL)
			g_assert_null(matrix_rtc_membership_get_game_details_internal(bob));
		teardown(&f);
	}
	too_long = g_strnfill(MATRIX_RTC_GAME_MAX_ID_LEN + 1, 'x');
	g_assert_true(matrix_rtc_game_session_id_is_valid("match-1"));
	g_assert_false(matrix_rtc_game_session_id_is_valid(NULL));
	g_assert_false(matrix_rtc_game_session_id_is_valid(""));
	g_assert_false(matrix_rtc_game_session_id_is_valid("room"));
	g_assert_false(matrix_rtc_game_session_id_is_valid("ROOM"));
	g_assert_false(matrix_rtc_game_session_id_is_valid("a#b"));
	g_assert_false(matrix_rtc_game_session_id_is_valid("a\nb"));
	g_assert_false(matrix_rtc_game_session_id_is_valid(too_long));

	setup(&f);
	every = matrix_rtc_session_new_for_game_internal(f.client, room(&f), NULL, NULL, NULL);
	assert_join_refused(every);
	teardown(&f);
}

/* A game's token is for its own room on the SFU: `/get_token` with the slot,
 * and never `/sfu/get`, which knows the call's only. */
static void
test_game_sfu(void)
{
	Fixture f;
	MockHomeserver *jwt;
	JwtService service;
	g_autoptr(MatrixRtcSession) game = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(MatrixRtcSfuCredentials) creds = NULL;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *member;

	setup(&f);
	jwt = mock_homeserver_new();
	service.answer = "{\"url\":\"ws://127.0.0.1:7880\",\"jwt\":\"eyJ.secret.sig\"}";
	mock_homeserver_add_handler(jwt, "POST", "/get_token", h_sfu_get, &service);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/user/" ALICE "/openid/request_token", 200,
		"{\"access_token\":\"openid-tok\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"example.org\","
		"\"expires_in\":3600}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", GAME_STATE_PATH, 200, "{\"event_id\":\"$g\"}", NULL, NULL);
	game = game_session(&f, "match1");
	transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(transports, matrix_rtc_transport_new_livekit(mock_homeserver_get_url(jwt)));
	join_session(game, transports);
	creds = get_credentials(game, g_ptr_array_index(transports, 0), &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_rtc_sfu_credentials_get_identity(creds), ==,
	                matrix_rtc_session_get_own_livekit_identity(game));
	g_assert_null(mock_homeserver_last(jwt, "/get_token")->authorization);
	body = parse(mock_homeserver_last(jwt, "/get_token")->body);
	g_assert_cmpstr(json_object_get_string_member(body, "room_id"), ==, ROOM);
	g_assert_cmpstr(json_object_get_string_member(body, "slot_id"), ==, "com.podbielniak.game#match1");
	g_assert_true(json_object_has_member(body, "openid_token"));
	member = json_object_get_object_member(body, "member");
	g_assert_cmpstr(json_object_get_string_member(member, "id"), ==, matrix_rtc_session_get_own_member_id(game));
	g_assert_cmpstr(json_object_get_string_member(member, "claimed_user_id"), ==, ALICE);
	g_assert_cmpstr(json_object_get_string_member(member, "claimed_device_id"), ==, "ALICE");
	mock_homeserver_free(jwt);
	teardown(&f);

	/* an old service: said so, and `/sfu/get` left alone */
	setup(&f);
	jwt = mock_homeserver_new();
	mock_homeserver_add_response(jwt, "POST", "/get_token", 404, "404 page not found", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/user/" ALICE "/openid/request_token", 200,
		"{\"access_token\":\"openid-tok\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"example.org\","
		"\"expires_in\":3600}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", GAME_STATE_PATH, 200, "{\"event_id\":\"$g\"}", NULL, NULL);
	g_clear_object(&game);
	game = game_session(&f, "match1");
	g_ptr_array_set_size(transports, 0);
	g_ptr_array_add(transports, matrix_rtc_transport_new_livekit(mock_homeserver_get_url(jwt)));
	join_session(game, transports);
	g_assert_null(get_credentials(game, g_ptr_array_index(transports, 0), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_assert_cmpuint(mock_homeserver_count(jwt, "/sfu/get"), ==, 0);
	mock_homeserver_free(jwt);
	teardown(&f);
}

typedef struct
{
	guint  invites;
	gchar *session_id;
} InviteSeen;

static void
on_invite(
	MatrixRtcSession      *session,
	MatrixRtcNotification *notification,
	gpointer               user_data
){
	InviteSeen *seen;

	seen = user_data;
	seen->invites++;
	g_free(seen->session_id);
	seen->session_id = g_strdup(matrix_rtc_notification_get_session_id_internal(notification));
}

/* An invitation to a game rings no call, and a ring invites to no game. */
static void
test_game_invite(void)
{
	Fixture f;
	g_autoptr(MatrixRtcSession) game = NULL;
	g_autoptr(MatrixRtcSession) call = NULL;
	g_autoptr(MatrixRtcSession) every = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *timeline = NULL;
	InviteSeen games;
	RingSeen calls;
	JsonObject *content;
	gint64 now;

	memset(&games, 0, sizeof games);
	memset(&calls, 0, sizeof calls);
	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", GAME_STATE_PATH, 200, "{\"event_id\":\"$g\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT",
		"/_matrix/client/v3/rooms/" ROOM "/send/com.podbielniak.game.notification/*", 200,
		"{\"event_id\":\"$inv\"}", NULL, NULL);
	game = game_session(&f, "match1");
	call = matrix_rtc_session_new(f.client, room(&f), NULL);
	every = matrix_rtc_session_new_for_game_internal(f.client, room(&f), NULL, NULL, NULL);
	g_signal_connect(call, "notification-received", G_CALLBACK(on_ring), &calls);
	g_signal_connect(every, "notification-received", G_CALLBACK(on_invite), &games);
	transports = legacy_transports();
	join_session(game, transports);
	echo = matrix_rtc_session_send_notification(game, MATRIX_RTC_NOTIFICATION_KIND_RING, NULL, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_event_get_event_type(echo), ==, "com.podbielniak.game.notification");
	content = matrix_event_get_content(echo);
	g_assert_cmpstr(json_object_get_string_member(content, "session_id"), ==, "match1");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "com.podbielniak.game"),
	                                              "game_id"), ==, "org.example.chess");
	now = g_get_real_time() / 1000;
	timeline = g_strdup_printf(
		"{\"type\":\"com.podbielniak.game.notification\",\"sender\":\"" BOB "\",\"event_id\":\"$i1\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"notification_type\":\"ring\",\"session_id\":\"match9\","
		"\"com.podbielniak.game\":{\"game_id\":\"org.example.go\",\"version\":\"1\"}}},"
		/* the id of no session, and no game */
		"{\"type\":\"com.podbielniak.game.notification\",\"sender\":\"" BOB "\",\"event_id\":\"$i2\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"notification_type\":\"ring\",\"session_id\":\"room\","
		"\"com.podbielniak.game\":{\"game_id\":\"org.example.go\",\"version\":\"1\"}}},"
		"{\"type\":\"com.podbielniak.game.notification\",\"sender\":\"" BOB "\",\"event_id\":\"$i3\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"notification_type\":\"ring\",\"session_id\":\"m\"}},"
		"{\"type\":\"org.matrix.msc4075.rtc.notification\",\"sender\":\"" BOB "\",\"event_id\":\"$r1\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"notification_type\":\"ring\"}}", now, now, now, now);
	feed_room(&f, NULL, timeline);
	g_assert_cmpuint(games.invites, ==, 1);
	g_assert_cmpstr(games.session_id, ==, "match9");
	g_assert_cmpuint(calls.rings, ==, 1);
	g_free(games.session_id);
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/rtc/identity/msc4195-vectors", test_hash_identity);
	g_test_add_func("/rtc/transports/discovery", test_transports);
	g_test_add_func("/rtc/transports/json", test_transport_json);
	g_test_add_func("/rtc/membership/legacy", test_membership_legacy);
	g_test_add_func("/rtc/membership/sticky", test_membership_sticky);
	g_test_add_func("/rtc/session/legacy-join-restart-leave", test_session_legacy);
	g_test_add_func("/rtc/session/wiped-membership", test_session_wiped);
	g_test_add_func("/rtc/session/no-delayed-events", test_session_no_delayed_events);
	g_test_add_func("/rtc/session/sticky-join-leave", test_session_sticky);
	g_test_add_func("/rtc/session/encrypt-retried", test_session_encrypt_retried);
	g_test_add_func("/rtc/session/leave/during-retry", test_leave_during_retry);
	g_test_add_func("/rtc/session/leave/during-encryption", test_leave_during_encryption);
	g_test_add_func("/rtc/session/leave/during-rate-limit", test_leave_during_rate_limit);
	g_test_add_func("/rtc/session/leave/during-refresh", test_leave_during_refresh);
	g_test_add_func("/rtc/session/leave/during-new-delay", test_leave_during_new_delay);
	g_test_add_func("/rtc/session/leave/wait-limit", test_leave_wait_limit);
	g_test_add_func("/rtc/session/leave/wait-cancelled", test_leave_wait_cancelled);
	g_test_add_func("/rtc/session/leave/cancelled-state", test_leave_cancelled_state);
	g_test_add_func("/rtc/session/join/given-up", test_join_given_up);
	g_test_add_func("/rtc/session/join/taken-back", test_join_taken_back);
	g_test_add_func("/rtc/session/memberships", test_session_memberships);
	g_test_add_func("/rtc/session/many-memberships", test_session_many_memberships);
	g_test_add_func("/rtc/sfu/legacy-openid", test_sfu_legacy);
	g_test_add_func("/rtc/sfu/msc4195", test_sfu_msc4195);
	g_test_add_func("/rtc/ringing/content", test_notification_content);
	g_test_add_func("/rtc/ringing/session", test_session_ringing);
	g_test_add_func("/rtc/game/membership", test_game_membership);
	g_test_add_func("/rtc/game/malformed", test_game_malformed);
	g_test_add_func("/rtc/game/sfu-token", test_game_sfu);
	g_test_add_func("/rtc/game/invite", test_game_invite);
	return g_test_run();
}
