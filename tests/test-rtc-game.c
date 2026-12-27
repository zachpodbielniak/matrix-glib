/* test-rtc-game.c - games over MatrixRTC, as a game sees them
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * MatrixRtcGameSession, its channels and peers, and MatrixRtcGameLobby,
 * against the mock homeserver and a mock of LiveKit's signalling.  Media is
 * off, so the session's data engine gets a wire of ours: a hub that hands
 * its packets to other engines in this process, who are the other players,
 * the way the SFU does (to the destinations a packet names, or to all).
 * What the packets look like and which are refused is test-rtc-data.c's;
 * the real data channels and a real server are integration-rtc-game.sh's.
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-call-private.h"
#include "rtc/matrix-rtc-livekit-private.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

#define ROOM    "!game:example.org"
#define ALICE   "@alice:example.org"
#define GAME    "org.example.chess"
#define DETAILS "{\"game_id\":\"" GAME "\",\"version\":\"3\",\"max_players\":3}"

/* ── The hub ─────────────────────────────────────────────────────────── */

#define MAX_PLAYERS 9

typedef struct
{
	GMutex         lock;
	MatrixRtcData *engines[MAX_PLAYERS];
	gchar         *ids[MAX_PLAYERS];
} Hub;

typedef struct
{
	Hub   *hub;
	guint  place;
} Seat;

/* An engine's thread: the packet to everybody it is for. */
static gboolean
hub_send(
	guint     kind,
	GBytes   *bytes,
	gpointer  user_data
){
	Seat *seat;
	Hub *hub;
	g_autoptr(MatrixRtcLkData) packet = NULL;
	MatrixRtcData *to[MAX_PLAYERS];
	gconstpointer data;
	gsize len;
	guint i;
	guint k;

	seat = user_data;
	hub = seat->hub;
	data = g_bytes_get_data(bytes, &len);
	packet = matrix_rtc_lk_data_decode(data, len, NULL);
	g_assert_nonnull(packet);
	g_mutex_lock(&hub->lock);
	for (i = 0; i < MAX_PLAYERS; i++)
	{
		gboolean wanted;

		to[i] = NULL;
		if (i == seat->place || hub->engines[i] == NULL)
			continue;
		wanted = packet->destinations == NULL || packet->destinations->len == 0;
		for (k = 0; !wanted && k < packet->destinations->len; k++)
			wanted = strcmp(g_ptr_array_index(packet->destinations, k), hub->ids[i]) == 0;
		if (wanted)
			to[i] = matrix_rtc_data_ref(hub->engines[i]);
	}
	g_mutex_unlock(&hub->lock);
	for (i = 0; i < MAX_PLAYERS; i++)
		if (to[i] != NULL)
		{
			matrix_rtc_data_receive(to[i], kind, data, len);
			matrix_rtc_data_unref(to[i]);
		}
	return TRUE;
}

static gboolean
hub_is_ready(
	guint    kind,
	gpointer user_data
){
	return TRUE;
}

static const MatrixRtcDataWire hub_wire = { hub_send, hub_is_ready };

/* ── The mock SFU: a JoinResponse, and nothing else ──────────────────── */

typedef struct
{
	MockHomeserver          *mock;
	MockHomeserver          *jwt;
	SoupServer              *sfu;
	SoupWebsocketConnection *conn;
	guint                    connections;
	MatrixClient            *client;
	gchar                   *answer;
	Hub                      hub;
	Seat                     seats[MAX_PLAYERS];
} Fixture;

static void
on_connection(
	SoupServer              *server,
	SoupServerMessage       *msg,
	const char              *path,
	SoupWebsocketConnection *conn,
	gpointer                 user_data
){
	Fixture *f;
	g_autoptr(MatrixRtcLkResponse) join = NULL;
	g_autoptr(GBytes) bytes = NULL;

	f = user_data;
	g_set_object(&f->conn, conn);
	f->connections++;
	join = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_JOIN);
	join->join = g_new0(MatrixRtcLkJoin, 1);
	join->join->room_sid = g_strdup("RM_1");
	join->join->participant = g_new0(MatrixRtcLkParticipant, 1);
	join->join->participant->tracks = g_ptr_array_new_with_free_func(matrix_rtc_lk_track_free);
	join->join->participant->sid = g_strdup("PA_me");
	join->join->participant->identity = g_strdup("me");
	join->join->participant->state = 1;
	join->join->others = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
	join->join->ice_servers = g_ptr_array_new_with_free_func(matrix_rtc_lk_ice_server_free);
	bytes = matrix_rtc_lk_response_encode(join);
	soup_websocket_connection_send_message(conn, SOUP_WEBSOCKET_DATA_BINARY, bytes);
}

static void
h_get_token(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	Fixture *f;

	f = user_data;
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, f->answer, strlen(f->answer));
}

/* State events for the room, as a sync brings them. */
static void
feed(
	Fixture     *f,
	const gchar *state,
	const gchar *timeline
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	json = g_strdup_printf("{\"next_batch\":\"x\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":[%s]},"
	                       "\"timeline\":{\"events\":[%s]}}}}}", state, timeline != NULL ? timeline : "");
	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

static MatrixRoom *
room(
	Fixture *f
){
	return matrix_client_get_room(f->client, ROOM);
}

/* @name is in the room; their device is NAME. */
static void
feed_member(
	Fixture     *f,
	const gchar *name
){
	g_autofree gchar *json = NULL;

	json = g_strdup_printf("{\"type\":\"m.room.member\",\"state_key\":\"@%s:example.org\",\"sender\":"
	                       "\"@%s:example.org\",\"event_id\":\"$m%s\",\"origin_server_ts\":2,"
	                       "\"content\":{\"membership\":\"join\"}}", name, name, name);
	feed(f, json, NULL);
}

/* @name plays @session since @age_ms ago; @details NULL: not any more. */
static void
feed_player(
	Fixture     *f,
	const gchar *name,
	const gchar *member_id,
	const gchar *session,
	const gchar *details,
	gint64       age_ms
){
	g_autofree gchar *content = NULL;
	g_autofree gchar *json = NULL;
	static guint n;
	gint64 since;

	since = g_get_real_time() / 1000 - age_ms;
	content = details == NULL ? g_strdup("{}") : g_strdup_printf(
		"{\"application\":\"com.podbielniak.game\",\"call_id\":\"%s\",\"device_id\":\"DEV%s\",\"membershipID\":\"%s\","
		"\"created_ts\":%" G_GINT64_FORMAT ",\"expires\":7200000,\"com.podbielniak.game\":%s,"
		"\"foci_preferred\":[{\"type\":\"livekit\",\"livekit_service_url\":\"%s/jwt\"}],"
		"\"focus_active\":{\"type\":\"livekit\",\"focus_selection\":\"oldest_membership\"}}",
		session, name, member_id, since, details, mock_homeserver_get_url(f->jwt));
	json = g_strdup_printf("{\"type\":\"org.matrix.msc3401.call.member\","
		"\"state_key\":\"_@%s:example.org_DEV%s_com.podbielniak.game_%s\",\"sender\":\"@%s:example.org\","
		"\"event_id\":\"$g%u\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":%s}",
		name, name, session, name, n++, since, content);
	feed(f, json, NULL);
}

static void
setup(
	Fixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autofree gchar *transports = NULL;
	g_autoptr(GError) error = NULL;
	GSList *uris;
	guint i;

	memset(f, 0, sizeof *f);
	g_mutex_init(&f->hub.lock);
	for (i = 0; i < MAX_PLAYERS; i++)
	{
		f->seats[i].hub = &f->hub;
		f->seats[i].place = i;
	}
	f->mock = mock_homeserver_new();
	f->jwt = mock_homeserver_new();
	f->sfu = soup_server_new(NULL, NULL);
	soup_server_add_websocket_handler(f->sfu, "/sfu/rtc", NULL, NULL, on_connection, f, NULL);
	g_assert_true(soup_server_listen_local(f->sfu, 0, SOUP_SERVER_LISTEN_IPV4_ONLY, &error));
	g_assert_no_error(error);
	uris = soup_server_get_uris(f->sfu);
	f->answer = g_strdup_printf("{\"url\":\"ws://127.0.0.1:%d/sfu\",\"jwt\":\"t\"}", g_uri_get_port(uris->data));
	g_slist_free_full(uris, (GDestroyNotify)g_uri_unref);

	http = mock_http_new(f->mock);
	matrix_http_set_max_retries(http, 0);
	f->client = matrix_client_new(http, NULL, MATRIX_STORE(matrix_store_memory_new()));
	g_object_unref(matrix_client_get_store(f->client));
	session = matrix_session_new(mock_homeserver_get_url(f->mock), ALICE, "DEValice", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	feed(f, "{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":\"" ALICE "\",\"event_id\":\"$c\","
	        "\"origin_server_ts\":1,\"content\":{\"room_version\":\"11\"}}", NULL);
	feed_member(f, "alice");
	transports = g_strdup_printf("{\"transports\":[{\"type\":\"livekit\",\"livekit_service_url\":\"%s/jwt\"}]}",
	                             mock_homeserver_get_url(f->jwt));
	mock_homeserver_add_response(f->mock, "GET", "/_matrix/client/v1/rtc/transports", 200, transports, NULL, NULL);
	mock_homeserver_add_response(f->mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/state/*", 200,
	                             "{\"event_id\":\"$state\"}", NULL, NULL);
	mock_homeserver_add_response(f->mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/send/*", 200,
	                             "{\"event_id\":\"$sent\"}", NULL, NULL);
	mock_homeserver_add_response(f->mock, "POST", "/_matrix/client/v3/user/" ALICE "/openid/request_token", 200,
		"{\"access_token\":\"o\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"example.org\",\"expires_in\":60}",
		NULL, NULL);
	mock_homeserver_add_handler(f->jwt, "POST", "/jwt/get_token", h_get_token, f);
}

/* Takes a seat's engine out of the game. */
static void
unseat(
	Fixture *f,
	guint    place
){
	MatrixRtcData *engine;

	g_mutex_lock(&f->hub.lock);
	engine = g_steal_pointer(&f->hub.engines[place]);
	g_clear_pointer(&f->hub.ids[place], g_free);
	g_mutex_unlock(&f->hub.lock);
	if (engine == NULL)
		return;
	matrix_rtc_data_set_wire(engine, NULL, NULL);
	if (place != 0)
		matrix_rtc_data_stop(engine);
	matrix_rtc_data_unref(engine);
}

static void
teardown(
	Fixture *f
){
	guint i;

	for (i = 0; i < MAX_PLAYERS; i++)
		unseat(f, i);
	g_clear_object(&f->client);
	if (f->conn != NULL && soup_websocket_connection_get_state(f->conn) == SOUP_WEBSOCKET_STATE_OPEN)
		soup_websocket_connection_close(f->conn, SOUP_WEBSOCKET_CLOSE_NORMAL, NULL);
	g_clear_object(&f->conn);
	soup_server_disconnect(f->sfu);
	g_object_unref(f->sfu);
	mock_homeserver_free(f->jwt);
	mock_homeserver_free(f->mock);
	g_free(f->answer);
	g_mutex_clear(&f->hub.lock);
}

/* Seats the session's own engine, at place 0. */
static void
seat_session(
	Fixture              *f,
	MatrixRtcGameSession *session
){
	MatrixRtcCall *call;
	MatrixRtcData *data;

	call = matrix_rtc_game_session_get_call(session);
	data = matrix_rtc_call_get_data_internal(call);
	g_assert_nonnull(data);
	g_mutex_lock(&f->hub.lock);
	f->hub.engines[0] = matrix_rtc_data_ref(data);
	f->hub.ids[0] = g_strdup(matrix_rtc_session_get_own_livekit_identity(matrix_rtc_call_get_session(call)));
	g_mutex_unlock(&f->hub.lock);
	matrix_rtc_data_set_wire(data, &hub_wire, &f->seats[0]);
}

/* Seats another player: an engine that listens on "moves" and "at". */
static MatrixRtcData *
seat_player(
	Fixture     *f,
	guint        place,
	const gchar *name,
	const gchar *member_id
){
	const gchar *members[MAX_PLAYERS + 1];
	g_autofree gchar *user_id = NULL;
	g_autofree gchar *device_id = NULL;
	MatrixRtcData *data;
	guint i;
	guint n;

	user_id = g_strdup_printf("@%s:example.org", name);
	device_id = g_strdup_printf("DEV%s", name);
	f->hub.ids[place] = matrix_rtc_hash_member_identity_internal(user_id, device_id, member_id);
	data = matrix_rtc_data_new(NULL, f->hub.ids[place], FALSE);
	n = 0;
	for (i = 0; i < place; i++)
		if (f->hub.ids[i] != NULL)
			members[n++] = f->hub.ids[i];
	members[n] = NULL;
	matrix_rtc_data_set_members(data, members);
	matrix_rtc_data_open(data, "moves");
	matrix_rtc_data_open(data, "at");
	g_mutex_lock(&f->hub.lock);
	f->hub.engines[place] = data;
	g_mutex_unlock(&f->hub.lock);
	matrix_rtc_data_set_wire(data, &hub_wire, &f->seats[place]);
	return data;
}

static MatrixRtcGameSession *
session_new(
	Fixture     *f,
	const gchar *id,
	guint        max_players
){
	MatrixRtcGameSession *session;
	g_autoptr(GError) error = NULL;
	MatrixRtcCall *call;

	session = matrix_rtc_game_session_new(f->client, room(f), NULL, id, GAME, "3", max_players, FALSE, &error);
	g_assert_no_error(error);
	call = matrix_rtc_game_session_get_call(session);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	g_object_set(call, "reconnect-delay-ms", 50, NULL);
	return session;
}

static gboolean
join(
	MatrixRtcGameSession  *session,
	GError               **error
){
	g_autoptr(GAsyncResult) result = NULL;

	matrix_rtc_game_session_join_async(session, NULL, mock_store_result, &result);
	mock_await(&result);
	return matrix_rtc_game_session_join_finish(session, result, error);
}

static void
leave(
	MatrixRtcGameSession *session
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	matrix_rtc_game_session_leave_async(session, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_game_session_leave_finish(session, result, &error));
	g_assert_no_error(error);
}

/* The sync brings our own membership back, @age_ms old. */
static void
feed_self(
	Fixture              *f,
	MatrixRtcGameSession *session,
	gint64                age_ms
){
	MatrixRtcSession *below;

	below = matrix_rtc_call_get_session(matrix_rtc_game_session_get_call(session));
	feed_player(f, "alice", matrix_rtc_session_get_own_member_id(below),
	            matrix_rtc_game_session_get_session_id(session), DETAILS, age_ms);
}

/* ── What a game is told ─────────────────────────────────────────────── */

typedef struct
{
	GString *log;
	guint    readable;
} Seen;

static void
on_peer(
	MatrixRtcGameSession *session,
	MatrixRtcGamePeer    *peer,
	gpointer              user_data
){
	g_string_append_printf(user_data, "+%s ", matrix_rtc_game_peer_get_user_id(peer));
}

static void
on_peer_gone(
	MatrixRtcGameSession *session,
	MatrixRtcGamePeer    *peer,
	gpointer              user_data
){
	g_string_append_printf(user_data, "-%s ", matrix_rtc_game_peer_get_user_id(peer));
}

static void
on_host(
	MatrixRtcGameSession *session,
	MatrixRtcGamePeer    *peer,
	gpointer              user_data
){
	g_assert_nonnull(peer);
	g_string_append_printf(user_data, "host=%s ", matrix_rtc_game_peer_get_user_id(peer));
}

static void
on_back(
	MatrixRtcGameSession *session,
	gpointer              user_data
){
	g_string_append(user_data, "back ");
}

static void
on_readable(
	MatrixRtcDataChannel *channel,
	gpointer              user_data
){
	(*(guint *)user_data)++;
}

static GString *
watch(
	MatrixRtcGameSession *session
){
	GString *log;

	log = g_string_new(NULL);
	g_signal_connect(session, "peer-joined", G_CALLBACK(on_peer), log);
	g_signal_connect(session, "peer-left", G_CALLBACK(on_peer_gone), log);
	g_signal_connect(session, "host-changed", G_CALLBACK(on_host), log);
	g_signal_connect(session, "reconnected", G_CALLBACK(on_back), log);
	return log;
}

/* Runs the loop until @log is @expected. */
static void
expect(
	GString     *log,
	const gchar *expected
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 15 * G_USEC_PER_SEC;
	while (strcmp(log->str, expected) != 0)
	{
		if (!g_main_context_iteration(NULL, FALSE))
			g_usleep(1000);
		if (g_get_monotonic_time() > deadline)
			g_assert_cmpstr(log->str, ==, expected);
	}
}

static void
expect_count(
	const guint *count,
	guint        expected
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 15 * G_USEC_PER_SEC;
	while (*count < expected)
	{
		if (!g_main_context_iteration(NULL, FALSE))
			g_usleep(1000);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

static GBytes *
text(
	const gchar *said
){
	return g_bytes_new(said, strlen(said));
}

/* The next message of @data on @topic, or fail; checks what and from whom. */
static void
assert_next(
	MatrixRtcData *data,
	const gchar   *topic,
	const gchar   *sender,
	const gchar   *said
){
	g_autoptr(GBytes) expected = NULL;
	MatrixRtcDataMessage *message;
	gint64 deadline;

	expected = text(said);
	deadline = g_get_monotonic_time() + 15 * G_USEC_PER_SEC;
	while ((message = matrix_rtc_data_pop(data, topic)) == NULL)
	{
		g_usleep(1000);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_assert_cmpstr(matrix_rtc_data_message_get_sender(message), ==, sender);
	g_assert_true(g_bytes_equal(matrix_rtc_data_message_get_payload(message), expected));
	matrix_rtc_data_message_unref(message);
}

/* A whole game: alice joins bob, carol comes, they talk, bob (the host)
 * leaves, alice does. */
static void
test_session(void)
{
	Fixture f;
	g_autoptr(MatrixRtcGameSession) session = NULL;
	g_autoptr(MatrixRtcDataChannel) moves = NULL;
	g_autoptr(MatrixRtcDataChannel) again = NULL;
	g_autoptr(MatrixRtcDataChannel) at = NULL;
	g_autoptr(MatrixRtcGamePeer) host = NULL;
	g_autoptr(MatrixRtcGamePeer) carol_peer = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) said = NULL;
	g_autoptr(GBytes) large = NULL;
	g_autofree gchar *large_data = NULL;
	MatrixRtcData *bob;
	MatrixRtcData *carol;
	MatrixRtcDataMessage *message;
	const gchar *only_carol[2];
	GString *log;
	guint readable;
	guint64 sent;
	guint64 received;
	guint64 rejected;
	gint64 theirs;

	setup(&f);
	feed_member(&f, "bob");
	feed_member(&f, "carol");
	feed_player(&f, "bob", "mb", "match1", DETAILS, 60000);

	session = session_new(&f, "match1", 3);
	log = watch(session);
	readable = 0;
	/* before joining, as documented; the same one again, but no other */
	moves = matrix_rtc_game_session_open_channel(session, "moves", TRUE, &error);
	g_assert_no_error(error);
	g_signal_connect(moves, "readable", G_CALLBACK(on_readable), &readable);
	again = matrix_rtc_game_session_open_channel(session, "moves", TRUE, &error);
	g_assert_true(again == moves);
	g_assert_null(matrix_rtc_game_session_open_channel(session, "moves", FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_rtc_game_session_open_channel(session, "a b", FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	said = text("e2e4");
	g_assert_false(matrix_rtc_data_channel_send(moves, said, NULL, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED);
	g_clear_error(&error);
	g_assert_null(matrix_rtc_data_channel_pop(moves));
	g_assert_null(matrix_rtc_game_session_get_host(session));
	g_assert_cmpint(matrix_rtc_game_session_get_host_time(session), ==, -1);

	g_assert_true(join(session, &error));
	g_assert_no_error(error);
	g_assert_cmpint(matrix_rtc_game_session_get_state(session), ==, MATRIX_RTC_CALL_STATE_CONNECTED);
	feed_self(&f, session, 1000);
	seat_session(&f, session);
	/* bob is in the room's list, and does not answer yet */
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_game_session_get_peers(session)), ==, 2);
	host = matrix_rtc_game_session_get_host(session);
	g_assert_cmpstr(matrix_rtc_game_peer_get_user_id(host), ==, "@bob:example.org");
	g_assert_cmpstr(matrix_rtc_game_peer_get_device_id(host), ==, "DEVbob");
	g_assert_false(matrix_rtc_game_peer_is_connected(host));
	g_assert_cmpint(matrix_rtc_game_peer_get_round_trip_time(host), ==, -1);
	g_assert_false(matrix_rtc_game_session_is_host(session));
	g_assert_cmpstr(log->str, ==, "");
	bob = seat_player(&f, 1, "bob", "mb");
	expect(log, "+@bob:example.org ");
	g_assert_true(matrix_rtc_game_peer_is_connected(host));
	g_assert_cmpint(matrix_rtc_game_peer_get_round_trip_time(host), >=, 0);
	/* one clock in this process: what they share is that one */
	theirs = matrix_rtc_game_session_get_host_time(session);
	g_assert_cmpint(ABS(theirs - g_get_monotonic_time()), <, 5 * G_USEC_PER_SEC);

	/* carol comes later */
	feed_player(&f, "carol", "mc", "match1", DETAILS, 500);
	carol = seat_player(&f, 2, "carol", "mc");
	expect(log, "+@bob:example.org +@carol:example.org ");

	/* to all, and to one */
	g_assert_true(matrix_rtc_data_channel_send(moves, said, NULL, &error));
	g_assert_no_error(error);
	assert_next(bob, "moves", f.hub.ids[0], "e2e4");
	assert_next(carol, "moves", f.hub.ids[0], "e2e4");
	only_carol[0] = f.hub.ids[2];
	only_carol[1] = NULL;
	{
		g_autoptr(GBytes) whisper = text("psst");
		g_autoptr(GBytes) loud = text("all");

		g_assert_true(matrix_rtc_data_channel_send(moves, whisper, only_carol, &error));
		g_assert_true(matrix_rtc_data_channel_send(moves, loud, NULL, &error));
		assert_next(carol, "moves", f.hub.ids[0], "psst");
		assert_next(carol, "moves", f.hub.ids[0], "all");
		assert_next(bob, "moves", f.hub.ids[0], "all");
	}

	/* and back: announced once for as many as came */
	{
		g_autoptr(GBytes) first = text("e7e5");
		g_autoptr(GBytes) second = text("resign");

		g_assert_true(matrix_rtc_data_send(bob, TRUE, "moves", NULL, first, &error));
		expect_count(&readable, 1);
		message = matrix_rtc_data_channel_pop(moves);
		g_assert_nonnull(message);
		g_assert_cmpstr(matrix_rtc_data_message_get_sender(message), ==, matrix_rtc_game_peer_get_id(host));
		g_assert_true(g_bytes_equal(matrix_rtc_data_message_get_payload(message), first));
		g_assert_true(matrix_rtc_data_message_is_reliable(message));
		g_assert_cmpint(matrix_rtc_data_message_get_received_time(message), <=, g_get_monotonic_time());
		matrix_rtc_data_message_unref(message);
		g_assert_null(matrix_rtc_data_channel_pop(moves));
		g_assert_true(matrix_rtc_data_send(bob, TRUE, "moves", NULL, second, &error));
		expect_count(&readable, 2);
	}

	/* a channel opened while playing works too; and the sizes are kept */
	at = matrix_rtc_game_session_open_channel(session, "at", FALSE, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_rtc_data_channel_send(at, said, NULL, &error));
	assert_next(bob, "at", f.hub.ids[0], "e2e4");
	large_data = g_malloc0(MATRIX_RTC_GAME_MAX_RELIABLE + 1);
	large = g_bytes_new(large_data, MATRIX_RTC_GAME_MAX_LOSSY + 1);
	g_assert_false(matrix_rtc_data_channel_send(at, large, NULL, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_true(matrix_rtc_data_channel_send(moves, large, NULL, &error));
	g_clear_pointer(&large, g_bytes_unref);
	large = g_bytes_new(large_data, MATRIX_RTC_GAME_MAX_RELIABLE + 1);
	g_assert_false(matrix_rtc_data_channel_send(moves, large, NULL, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);

	/* the host leaves: the next oldest is alice */
	unseat(&f, 1);
	feed_player(&f, "bob", "mb", "match1", NULL, 0);
	expect(log, "+@bob:example.org +@carol:example.org -@bob:example.org host=@alice:example.org ");
	g_assert_true(matrix_rtc_game_session_is_host(session));
	g_assert_false(matrix_rtc_game_peer_is_connected(host));
	g_assert_null(matrix_rtc_game_session_find_peer(session, matrix_rtc_game_peer_get_id(host)));
	carol_peer = matrix_rtc_game_session_find_peer(session, f.hub.ids[2]);
	g_assert_nonnull(carol_peer);

	/* bob is back at once: somebody new, with a name of its own */
	feed_player(&f, "bob", "mb2", "match1", DETAILS, 0);
	seat_player(&f, 1, "bob", "mb2");
	expect(log, "+@bob:example.org +@carol:example.org -@bob:example.org host=@alice:example.org +@bob:example.org ");

	matrix_rtc_game_session_get_statistics(session, &sent, &received, &rejected, NULL, NULL);
	g_assert_cmpuint(sent, >=, 6);
	g_assert_cmpuint(received, >=, 4);
	g_assert_cmpuint(rejected, ==, 0);

	/* we leave: that is not everybody leaving us */
	unseat(&f, 0);
	leave(session);
	g_assert_cmpint(matrix_rtc_game_session_get_state(session), ==, MATRIX_RTC_CALL_STATE_ENDED);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_game_session_get_peers(session)), ==, 0);
	g_assert_null(matrix_rtc_game_session_get_host(session));
	g_assert_false(matrix_rtc_data_channel_send(moves, said, NULL, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_NOT_CONNECTED);
	g_assert_true(g_str_has_suffix(log->str, "+@bob:example.org "));
	matrix_rtc_game_session_get_statistics(session, &sent, NULL, NULL, NULL, NULL);
	g_assert_cmpuint(sent, ==, 0);
	g_signal_handlers_disconnect_by_data(session, log);
	g_string_free(log, TRUE);
	teardown(&f);
}

/* A peer that stops answering is not connected, but has not left; and it is
 * announced once only. */
static void
test_silent(void)
{
	Fixture f;
	g_autoptr(MatrixRtcGameSession) session = NULL;
	g_autoptr(MatrixRtcGamePeer) peer = NULL;
	g_autoptr(GError) error = NULL;
	GString *log;
	gint64 deadline;

	setup(&f);
	feed_member(&f, "bob");
	session = session_new(&f, NULL, 0);
	/* an id of its own, that nobody guesses */
	g_assert_cmpuint(strlen(matrix_rtc_game_session_get_session_id(session)), ==, 16);
	log = watch(session);
	g_assert_true(join(session, &error));
	feed_self(&f, session, 1000);
	seat_session(&f, session);
	g_assert_true(matrix_rtc_game_session_is_host(session));
	feed_player(&f, "bob", "mb", matrix_rtc_game_session_get_session_id(session), DETAILS, 0);
	seat_player(&f, 1, "bob", "mb");
	expect(log, "+@bob:example.org ");
	peer = matrix_rtc_game_session_find_peer(session, f.hub.ids[1]);
	unseat(&f, 1);
	deadline = g_get_monotonic_time() + 20 * G_USEC_PER_SEC;
	while (matrix_rtc_game_peer_is_connected(peer))
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_game_session_get_peers(session)), ==, 2);
	seat_player(&f, 1, "bob", "mb");
	while (!matrix_rtc_game_peer_is_connected(peer))
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_assert_cmpstr(log->str, ==, "+@bob:example.org ");
	unseat(&f, 0);
	g_signal_handlers_disconnect_by_data(session, log);
	g_string_free(log, TRUE);
	g_clear_object(&session);
	teardown(&f);
}

/* Who cannot play is told why, before anything is published where that can
 * be known. */
static void
test_refused(void)
{
	Fixture f;
	g_autoptr(MatrixRtcGameSession) session = NULL;
	g_autoptr(MatrixRtcGameSession) full = NULL;
	g_autoptr(MatrixRtcGameSession) late = NULL;
	g_autoptr(GError) error = NULL;
	guint published;
	gint64 deadline;

	setup(&f);
	feed_member(&f, "bob");
	feed_member(&f, "carol");
	g_assert_null(matrix_rtc_game_session_new(f.client, room(&f), NULL, NULL, "a game", "1", 0, FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_rtc_game_session_new(f.client, room(&f), NULL, "a#b", GAME, "1", 0, FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	/* another version */
	feed_player(&f, "bob", "mb", "old", "{\"game_id\":\"" GAME "\",\"version\":\"2\"}", 1000);
	published = mock_homeserver_count(f.mock, NULL);
	session = session_new(&f, "old", 0);
	g_assert_false(join(session, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);

	/* full */
	feed_player(&f, "bob", "mb", "match1", DETAILS, 3000);
	feed_player(&f, "carol", "mc", "match1", DETAILS, 2000);
	full = session_new(&f, "match1", 2);
	g_assert_false(join(full, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_FAILED);
	g_assert_nonnull(strstr(error->message, "full"));
	g_clear_error(&error);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, published);

	/* full only once we were in: two saw the last place, we were later */
	feed_player(&f, "bob", "mb", "match2", DETAILS, 3000);
	late = session_new(&f, "match2", 2);
	g_assert_true(join(late, &error));
	g_assert_no_error(error);
	feed_player(&f, "carol", "mc", "match2", DETAILS, 2000);
	feed_self(&f, late, 1000);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (matrix_rtc_game_session_get_state(late) != MATRIX_RTC_CALL_STATE_FAILED)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_assert_nonnull(strstr(matrix_rtc_game_session_get_error(late)->message, "full"));
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->body, ==, "{}");
	teardown(&f);
}

/* The connection breaks: what is sent reliably meanwhile arrives after it. */
static void
test_reconnect(void)
{
	Fixture f;
	g_autoptr(MatrixRtcGameSession) session = NULL;
	g_autoptr(MatrixRtcDataChannel) moves = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) before = NULL;
	g_autoptr(GBytes) meanwhile = NULL;
	MatrixRtcData *bob;
	MatrixRtcData *own;
	GString *log;

	setup(&f);
	feed_member(&f, "bob");
	session = session_new(&f, "match1", 0);
	log = watch(session);
	moves = matrix_rtc_game_session_open_channel(session, "moves", TRUE, NULL);
	g_assert_true(join(session, &error));
	feed_self(&f, session, 1000);
	seat_session(&f, session);
	feed_player(&f, "bob", "mb", "match1", DETAILS, 0);
	bob = seat_player(&f, 1, "bob", "mb");
	expect(log, "+@bob:example.org ");
	before = text("one");
	g_assert_true(matrix_rtc_data_channel_send(moves, before, NULL, &error));
	assert_next(bob, "moves", f.hub.ids[0], "one");

	/* the channels go with the connection, the engine and its queue stay */
	own = matrix_rtc_call_get_data_internal(matrix_rtc_game_session_get_call(session));
	matrix_rtc_data_set_wire(own, NULL, NULL);
	soup_websocket_connection_close(f.conn, SOUP_WEBSOCKET_CLOSE_GOING_AWAY, NULL);
	while (matrix_rtc_game_session_get_state(session) != MATRIX_RTC_CALL_STATE_RECONNECTING)
		g_main_context_iteration(NULL, TRUE);
	meanwhile = text("two");
	g_assert_true(matrix_rtc_data_channel_send(moves, meanwhile, NULL, &error));
	g_assert_no_error(error);
	expect(log, "+@bob:example.org back ");
	g_assert_cmpuint(f.connections, ==, 2);
	g_assert_true(matrix_rtc_call_get_data_internal(matrix_rtc_game_session_get_call(session)) == own);
	matrix_rtc_data_set_wire(own, &hub_wire, &f.seats[0]);
	assert_next(bob, "moves", f.hub.ids[0], "two");
	unseat(&f, 0);
	g_signal_handlers_disconnect_by_data(session, log);
	g_string_free(log, TRUE);
	g_clear_object(&session);
	teardown(&f);
}

/* ── A game that is busy ─────────────────────────────────────────────── */

#define OTHERS  7
#define FRAMES  90

typedef struct
{
	MatrixRtcDataChannel *channel;
	gint                  received;     /* atomic */
	gint                  stop;         /* atomic */
} Loop;

/* A game's loop on a thread of its own: no main context. */
static gpointer
game_loop(
	gpointer data
){
	Loop *loop;

	loop = data;
	while (!g_atomic_int_get(&loop->stop))
	{
		g_autoptr(GBytes) at = NULL;
		MatrixRtcDataMessage *message;

		at = g_bytes_new_static("12345678", 8);
		matrix_rtc_data_channel_send(loop->channel, at, NULL, NULL);
		while ((message = matrix_rtc_data_channel_pop(loop->channel)) != NULL)
		{
			g_atomic_int_inc(&loop->received);
			matrix_rtc_data_message_unref(message);
		}
		g_usleep(G_USEC_PER_SEC / 60);
	}
	return NULL;
}

static gboolean
on_tick(
	gpointer user_data
){
	(*(guint *)user_data)++;
	return G_SOURCE_CONTINUE;
}

/* Eight players at sixty messages a second: the main loop does not notice.
 * It is asked of an unrelated timer, and in turns of the loop rather than
 * in time, which a busy machine has less of. */
static void
test_main_loop(void)
{
	static const gchar * const names[OTHERS] = { "bob", "carol", "dave", "eve", "frank", "grace", "heidi" };
	Fixture f;
	g_autoptr(MatrixRtcGameSession) session = NULL;
	g_autoptr(MatrixRtcDataChannel) at = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) payload = NULL;
	Loop loop;
	GThread *thread;
	guint ticks;
	guint tick_source;
	guint frame;
	guint i;
	gint64 deadline;

	setup(&f);
	session = session_new(&f, "match1", 0);
	at = matrix_rtc_game_session_open_channel(session, "at", FALSE, NULL);
	g_assert_true(join(session, &error));
	feed_self(&f, session, 1000);
	seat_session(&f, session);
	for (i = 0; i < OTHERS; i++)
	{
		feed_member(&f, names[i]);
		feed_player(&f, names[i], "m", "match1", DETAILS, 0);
		seat_player(&f, i + 1, names[i], "m");
	}
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_game_session_get_peers(session)), ==, OTHERS + 1);
	memset(&loop, 0, sizeof loop);
	loop.channel = at;
	thread = g_thread_new("game", game_loop, &loop);
	ticks = 0;
	tick_source = g_timeout_add(1, on_tick, &ticks);
	payload = g_bytes_new_static("abcdefgh", 8);
	for (frame = 0; frame < FRAMES; frame++)
	{
		guint before;
		guint turns;

		for (i = 0; i < OTHERS; i++)
			g_assert_true(matrix_rtc_data_send(f.hub.engines[i + 1], FALSE, "at", NULL, payload, NULL));
		/* the timer gets its turn within a few of the loop's, always */
		before = ticks;
		for (turns = 0; ticks == before; turns++)
		{
			g_assert_cmpuint(turns, <, 50);
			g_main_context_iteration(NULL, TRUE);
		}
		g_usleep(G_USEC_PER_SEC / 60);
	}
	deadline = g_get_monotonic_time() + 15 * G_USEC_PER_SEC;
	while (g_atomic_int_get(&loop.received) < OTHERS * FRAMES)
	{
		g_usleep(1000);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_atomic_int_set(&loop.stop, 1);
	g_thread_join(thread);
	g_source_remove(tick_source);
	g_assert_cmpint(loop.received, ==, OTHERS * FRAMES);
	unseat(&f, 0);
	/* let go in the middle of it, with packets on their way */
	g_clear_object(&session);
	teardown(&f);
}

/* ── The lobby ───────────────────────────────────────────────────────── */

typedef struct
{
	guint  changed;
	guint  invited;
	gchar *session;
	gchar *sender;
	gboolean mentioned;
} LobbySeen;

static void
on_changed(
	MatrixRtcGameLobby *lobby,
	gpointer            user_data
){
	((LobbySeen *)user_data)->changed++;
}

static void
on_invited(
	MatrixRtcGameLobby *lobby,
	MatrixRtcGameInfo  *info,
	const gchar        *sender,
	gboolean            mentioned,
	gpointer            user_data
){
	LobbySeen *seen;

	seen = user_data;
	seen->invited++;
	g_free(seen->session);
	seen->session = g_strdup(matrix_rtc_game_info_get_session_id(info));
	g_free(seen->sender);
	seen->sender = g_strdup(sender);
	seen->mentioned = mentioned;
}

/* An invitation of @sender to the session, that mentions @whom. */
static void
feed_invite(
	Fixture     *f,
	const gchar *sender,
	const gchar *session,
	const gchar *game,
	const gchar *whom
){
	g_autofree gchar *event = NULL;
	g_autofree gchar *body = NULL;
	static guint n;

	body = g_strdup_printf("{\"sender_ts\":%" G_GINT64_FORMAT ",\"lifetime\":30000,\"notification_type\":\"ring\","
		"\"session_id\":\"%s\",\"com.podbielniak.game\":{\"game_id\":\"%s\",\"version\":\"3\"},"
		"\"m.mentions\":{%s}}", g_get_real_time() / 1000, session, game, whom);
	event = g_strdup_printf("{\"type\":\"com.podbielniak.game.notification\",\"sender\":\"%s\",\"event_id\":\"$i%u\","
		"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":%s}", sender, n++, g_get_real_time() / 1000, body);
	feed(f, "", event);
}

static void
test_lobby(void)
{
	Fixture f;
	g_autoptr(MatrixRtcGameLobby) lobby = NULL;
	g_autoptr(MatrixRtcGameLobby) every = NULL;
	g_autoptr(MatrixRtcGameInfo) info = NULL;
	g_autoptr(MatrixRtcGameSession) session = NULL;
	g_autoptr(GError) error = NULL;
	LobbySeen seen;
	GListModel *sessions;
	const gchar *whom[2];

	setup(&f);
	feed_member(&f, "bob");
	feed_member(&f, "carol");
	memset(&seen, 0, sizeof seen);
	lobby = matrix_rtc_game_lobby_new(f.client, room(&f), GAME);
	every = matrix_rtc_game_lobby_new(f.client, room(&f), NULL);
	g_signal_connect(lobby, "changed", G_CALLBACK(on_changed), &seen);
	g_signal_connect(lobby, "invited", G_CALLBACK(on_invited), &seen);
	sessions = matrix_rtc_game_lobby_get_sessions(lobby);
	g_assert_cmpuint(g_list_model_get_n_items(sessions), ==, 0);

	/* one session of our game, one of another; and a call is no game */
	feed_player(&f, "bob", "mb", "match1", DETAILS, 2000);
	feed_player(&f, "bob", "mx", "go1", "{\"game_id\":\"org.example.go\",\"version\":\"1\"}", 1000);
	feed(&f, "{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_DEVbob_m.call\","
	         "\"sender\":\"@bob:example.org\",\"event_id\":\"$call\",\"origin_server_ts\":1,\"content\":{"
	         "\"application\":\"m.call\",\"call_id\":\"\",\"scope\":\"m.room\",\"device_id\":\"DEVbob\","
	         "\"expires\":4102444800000}}", NULL);
	g_assert_cmpuint(g_list_model_get_n_items(sessions), ==, 1);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_game_lobby_get_sessions(every)), ==, 2);
	g_assert_cmpuint(seen.changed, >=, 1);
	info = matrix_rtc_game_lobby_find(lobby, "match1");
	g_assert_nonnull(info);
	g_assert_null(matrix_rtc_game_lobby_find(lobby, "go1"));
	g_assert_cmpstr(matrix_rtc_game_info_get_game(info), ==, GAME);
	g_assert_cmpstr(matrix_rtc_game_info_get_version(info), ==, "3");
	g_assert_cmpstr(matrix_rtc_game_info_get_host(info), ==, "@bob:example.org");
	g_assert_cmpuint(matrix_rtc_game_info_get_max_players(info), ==, 3);
	g_assert_cmpuint(matrix_rtc_game_info_get_n_players(info), ==, 1);
	g_assert_false(matrix_rtc_game_info_is_full(info));

	/* two more: full */
	feed_player(&f, "carol", "mc", "match1", DETAILS, 1000);
	feed_player(&f, "alice", "ma", "match1", DETAILS, 500);
	g_clear_object(&info);
	info = matrix_rtc_game_lobby_find(lobby, "match1");
	g_assert_cmpuint(matrix_rtc_game_info_get_n_players(info), ==, 3);
	g_assert_true(matrix_rtc_game_info_is_full(info));

	/* invited, by somebody who plays it; to another game it is not ours */
	feed_invite(&f, "@bob:example.org", "match1", GAME, "\"user_ids\":[\"" ALICE "\"]");
	g_assert_cmpuint(seen.invited, ==, 1);
	g_assert_cmpstr(seen.session, ==, "match1");
	g_assert_cmpstr(seen.sender, ==, "@bob:example.org");
	g_assert_true(seen.mentioned);
	feed_invite(&f, "@bob:example.org", "match1", GAME, "\"room\":true");
	g_assert_cmpuint(seen.invited, ==, 2);
	feed_invite(&f, "@bob:example.org", "go1", "org.example.go", "\"room\":true");
	g_assert_cmpuint(seen.invited, ==, 2);

	/* everybody goes: so does the session */
	feed_player(&f, "bob", "mb", "match1", NULL, 0);
	feed_player(&f, "carol", "mc", "match1", NULL, 0);
	feed_player(&f, "alice", "ma", "match1", NULL, 0);
	g_assert_cmpuint(g_list_model_get_n_items(sessions), ==, 0);
	g_assert_null(matrix_rtc_game_lobby_find(lobby, "match1"));

	/* our own invitation names whom it is for, and rings no call */
	session = session_new(&f, "match5", 0);
	g_assert_true(join(session, &error));
	whom[0] = "@bob:example.org";
	whom[1] = NULL;
	g_assert_true(matrix_rtc_game_session_invite(session, whom, &error));
	g_assert_no_error(error);
	{
		const MockRequest *request;
		gint64 deadline;

		deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
		while ((request = mock_homeserver_last(f.mock, NULL)) == NULL || strstr(request->path, "/send/") == NULL)
		{
			g_main_context_iteration(NULL, TRUE);
			g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		}
		g_assert_nonnull(strstr(request->path, "/send/com.podbielniak.game.notification/"));
		g_assert_nonnull(strstr(request->body, "@bob:example.org"));
	}
	leave(session);
	g_free(seen.session);
	g_free(seen.sender);
	g_signal_handlers_disconnect_by_data(lobby, &seen);
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/rtc/game/session", test_session);
	g_test_add_func("/rtc/game/silent-peer", test_silent);
	g_test_add_func("/rtc/game/refused", test_refused);
	g_test_add_func("/rtc/game/reconnect", test_reconnect);
	g_test_add_func("/rtc/game/main-loop", test_main_loop);
	g_test_add_func("/rtc/game/lobby", test_lobby);
	return g_test_run();
}
