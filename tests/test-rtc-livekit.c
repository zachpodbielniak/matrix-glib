/* test-rtc-livekit.c - LiveKit signalling client and MatrixRtcCall against a mock SFU
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A libsoup WebSocket server on 127.0.0.1 plays the LiveKit SFU (binary
 * protobuf frames, decoded and recorded), next to the mock homeserver and
 * a mock JWT service.  Covers the signalling client (URL, join, trickle,
 * participant/speaker/mute updates, malformed-frame tolerance and limit,
 * ping timeout) and the whole MatrixRtcCall flow with media disabled
 * (membership, token, join, participants, reconnection, leave), plus the
 * encrypted-room refusal.  The webrtcbin media path is covered by
 * test-rtc-frame.c's loopback (skipped without libnice's plugin).
 * Screen sharing: remote screen shares told apart from cameras (media
 * off), the refusals, and, where libnice's plugin is installed, a
 * published share from a videotestsrc (AddTrackRequest fields, the
 * renegotiated publisher offers) with nothing but test sources.
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-livekit-private.h"
#include "rtc/matrix-rtc-media-private.h"

#include <string.h>

#define ROOM  "!call:example.org"
#define ALICE "@alice:example.org"

/* ── The mock SFU ────────────────────────────────────────────────────── */

typedef struct
{
	SoupServer              *server;
	gchar                   *url;          /* ws://127.0.0.1:port */
	SoupWebsocketConnection *conn;
	GPtrArray               *requests;     /* MatrixRtcLkRequest */
	gchar                   *last_token;
	gchar                   *last_query;
	guint                    connections;
	gboolean                 answer_pings;
	gboolean                 publish_tracks;   /* answer AddTrackRequests */
	gboolean                 bob_left;         /* JoinResponses without him */
	guint                    published;
	gint                     ping_interval;
	gint                     ping_timeout;
} MockSfu;

static void
sfu_send(
	MockSfu             *sfu,
	MatrixRtcLkResponse *response
){
	g_autoptr(GBytes) bytes = NULL;

	bytes = matrix_rtc_lk_response_encode(response);
	soup_websocket_connection_send_message(sfu->conn, SOUP_WEBSOCKET_DATA_BINARY, bytes);
}

static void
sfu_send_raw(
	MockSfu      *sfu,
	const guint8 *data,
	gsize         len
){
	soup_websocket_connection_send_binary(sfu->conn, data, len);
}

static MatrixRtcLkParticipant *
participant(
	const gchar *sid,
	const gchar *identity,
	guint        state
){
	MatrixRtcLkParticipant *p;
	MatrixRtcLkTrack *t;

	p = g_new0(MatrixRtcLkParticipant, 1);
	p->tracks = g_ptr_array_new_with_free_func(matrix_rtc_lk_track_free);
	p->sid = g_strdup(sid);
	p->identity = g_strdup(identity);
	p->state = state;
	p->name = g_strdup(identity);
	t = g_new0(MatrixRtcLkTrack, 1);
	t->sid = g_strdup_printf("TR_%s", sid);
	t->type = MATRIX_RTC_LK_TRACK_AUDIO;
	t->source = MATRIX_RTC_LK_SOURCE_MICROPHONE;
	t->muted = FALSE;
	g_ptr_array_add(p->tracks, t);
	return p;
}

static void
sfu_send_join(
	MockSfu *sfu
){
	g_autoptr(MatrixRtcLkResponse) join = NULL;

	join = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_JOIN);
	join->join = g_new0(MatrixRtcLkJoin, 1);
	join->join->room_sid = g_strdup("RM_1");
	join->join->participant = participant("PA_me", "@alice:example.org:ALICE", 1);
	join->join->others = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
	if (!sfu->bob_left)
		g_ptr_array_add(join->join->others, participant("PA_bob", "@bob:example.org:BOB", 2));
	join->join->ice_servers = g_ptr_array_new_with_free_func(matrix_rtc_lk_ice_server_free);
	join->join->ping_interval = sfu->ping_interval;
	join->join->ping_timeout = sfu->ping_timeout;
	sfu_send(sfu, join);
}

static void
sfu_on_message(
	SoupWebsocketConnection *conn,
	gint                     type,
	GBytes                  *message,
	gpointer                 user_data
){
	MockSfu *sfu;
	MatrixRtcLkRequest *request;
	const guint8 *data;
	gsize len;

	sfu = user_data;
	data = g_bytes_get_data(message, &len);
	request = matrix_rtc_lk_request_decode(data, len, NULL);
	g_assert_nonnull(request);
	g_ptr_array_add(sfu->requests, request);
	if (request->kind == MATRIX_RTC_LK_REQ_PING_REQ && sfu->answer_pings)
	{
		g_autoptr(MatrixRtcLkResponse) pong = NULL;

		pong = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_PONG_RESP);
		pong->pong = request->ping;
		pong->pong_ts = 1;
		sfu_send(sfu, pong);
	}
	if (request->kind == MATRIX_RTC_LK_REQ_ADD_TRACK && sfu->publish_tracks)
	{
		g_autoptr(MatrixRtcLkResponse) published = NULL;

		published = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_TRACK_PUBLISHED);
		published->cid = g_strdup(request->add_track.cid);
		published->track = g_new0(MatrixRtcLkTrack, 1);
		published->track->sid = g_strdup_printf("TR_mine%u", ++sfu->published);
		published->track->type = request->add_track.type;
		published->track->source = request->add_track.source;
		sfu_send(sfu, published);
	}
}

static void
sfu_on_connection(
	SoupServer              *server,
	SoupServerMessage       *msg,
	const char              *path,
	SoupWebsocketConnection *conn,
	gpointer                 user_data
){
	MockSfu *sfu;
	GUri *uri;
	g_autoptr(GHashTable) params = NULL;

	sfu = user_data;
	uri = soup_server_message_get_uri(msg);
	g_free(sfu->last_query);
	sfu->last_query = g_strdup(g_uri_get_query(uri));
	params = g_uri_parse_params(g_uri_get_query(uri), -1, "&", G_URI_PARAMS_NONE, NULL);
	g_free(sfu->last_token);
	sfu->last_token = g_strdup(params != NULL ? g_hash_table_lookup(params, "access_token") : NULL);
	g_clear_object(&sfu->conn);
	sfu->conn = g_object_ref(conn);
	sfu->connections++;
	g_signal_connect(conn, "message", G_CALLBACK(sfu_on_message), sfu);
	sfu_send_join(sfu);
}

static MockSfu *
mock_sfu_new(void)
{
	MockSfu *sfu;
	GSList *uris;
	GError *error;

	sfu = g_new0(MockSfu, 1);
	sfu->requests = g_ptr_array_new_with_free_func((GDestroyNotify)matrix_rtc_lk_request_free);
	sfu->answer_pings = TRUE;
	sfu->server = soup_server_new(NULL, NULL);
	soup_server_add_websocket_handler(sfu->server, "/sfu/rtc", NULL, NULL, sfu_on_connection, sfu, NULL);
	error = NULL;
	g_assert_true(soup_server_listen_local(sfu->server, 0, SOUP_SERVER_LISTEN_IPV4_ONLY, &error));
	g_assert_no_error(error);
	uris = soup_server_get_uris(sfu->server);
	sfu->url = g_strdup_printf("ws://127.0.0.1:%d/sfu", g_uri_get_port(uris->data));
	g_slist_free_full(uris, (GDestroyNotify)g_uri_unref);
	return sfu;
}

static void
mock_sfu_free(
	MockSfu *sfu
){
	if (sfu->conn != NULL && soup_websocket_connection_get_state(sfu->conn) == SOUP_WEBSOCKET_STATE_OPEN)
		soup_websocket_connection_close(sfu->conn, SOUP_WEBSOCKET_CLOSE_NORMAL, NULL);
	g_clear_object(&sfu->conn);
	soup_server_disconnect(sfu->server);
	g_object_unref(sfu->server);
	g_ptr_array_unref(sfu->requests);
	g_free(sfu->url);
	g_free(sfu->last_token);
	g_free(sfu->last_query);
	g_free(sfu);
}

static guint
count_requests(
	MockSfu                *sfu,
	MatrixRtcLkRequestKind  kind
){
	guint i;
	guint n;

	n = 0;
	for (i = 0; i < sfu->requests->len; i++)
		if (((MatrixRtcLkRequest *)g_ptr_array_index(sfu->requests, i))->kind == kind)
			n++;
	return n;
}

static void
wait_until(
	gboolean (*cond)(gpointer),
	gpointer   data,
	guint      seconds
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + (gint64)seconds * G_USEC_PER_SEC;
	while (!cond(data))
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* ── The signalling client ───────────────────────────────────────────── */

typedef struct
{
	GPtrArray *kinds;
	gboolean   disconnected;
	gboolean   lost;
	guint      updates;
	guint      speakers;
} ClientSeen;

static void
on_response(
	MatrixRtcLivekitSignal *signal,
	gpointer                data,
	gpointer                user_data
){
	ClientSeen *seen;
	MatrixRtcLkResponse *response;

	seen = user_data;
	response = data;
	g_ptr_array_add(seen->kinds, GUINT_TO_POINTER(response->kind));
	if (response->kind == MATRIX_RTC_LK_RESP_UPDATE)
		seen->updates++;
	if (response->kind == MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED)
		seen->speakers++;
}

static void
on_disconnected(
	MatrixRtcLivekitSignal *signal,
	gboolean                lost,
	gpointer                user_data
){
	ClientSeen *seen;

	seen = user_data;
	seen->disconnected = TRUE;
	seen->lost = lost;
}

static gboolean
has_join(
	gpointer data
){
	ClientSeen *seen;

	seen = data;
	return seen->kinds->len > 0;
}

static gboolean
is_disconnected(
	gpointer data
){
	return ((ClientSeen *)data)->disconnected;
}

typedef struct
{
	MockSfu                *sfu;
	MatrixRtcLkRequestKind  kind;
	guint                   n;
} RequestWait;

static gboolean
has_requests(
	gpointer data
){
	RequestWait *w;

	w = data;
	return count_requests(w->sfu, w->kind) >= w->n;
}

static gboolean
has_updates(
	gpointer data
){
	return ((ClientSeen *)data)->speakers > 0;
}

static void
test_signal_client(void)
{
	MockSfu *sfu;
	g_autoptr(MatrixRtcLivekitSignal) signal = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixRtcLkRequest) trickle = NULL;
	g_autofree gchar *url = NULL;
	ClientSeen seen;
	RequestWait w;
	MatrixRtcLkRequest *got;
	guint i;

	/* The URL: token escaped, protocol and SDK named; no insecure ws://
	 * to a non-loopback host, no query in the base URL. */
	url = matrix_rtc_livekit_signal_build_url("wss://sfu.example.org/livekit/", "a.b+c", &error);
	g_assert_no_error(error);
	g_assert_true(g_str_has_prefix(url, "wss://sfu.example.org/livekit/rtc?access_token=a.b%2Bc&"));
	g_assert_nonnull(strstr(url, "protocol=" MATRIX_RTC_LK_PROTOCOL_VERSION));
	g_assert_null(matrix_rtc_livekit_signal_build_url("ws://sfu.example.org", "t", &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_null(matrix_rtc_livekit_signal_build_url("wss://sfu.example.org?x=1", "t", &error));
	g_clear_error(&error);

	memset(&seen, 0, sizeof seen);
	seen.kinds = g_ptr_array_new();
	sfu = mock_sfu_new();
	signal = matrix_rtc_livekit_signal_new(NULL);
	g_signal_connect(signal, "response", G_CALLBACK(on_response), &seen);
	g_signal_connect(signal, "disconnected", G_CALLBACK(on_disconnected), &seen);
	matrix_rtc_livekit_signal_connect_async(signal, sfu->url, "jwt-token", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_livekit_signal_connect_finish(signal, result, &error));
	g_assert_no_error(error);
	g_assert_cmpstr(sfu->last_token, ==, "jwt-token");
	g_assert_nonnull(strstr(sfu->last_query, "auto_subscribe=1"));
	wait_until(has_join, &seen, 10);
	g_assert_cmpuint(GPOINTER_TO_UINT(g_ptr_array_index(seen.kinds, 0)), ==, MATRIX_RTC_LK_RESP_JOIN);

	/* A request reaches the server decoded. */
	trickle = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_TRICKLE);
	trickle->trickle.candidate_init = g_strdup("{\"candidate\":\"c\"}");
	trickle->trickle.target = MATRIX_RTC_LK_TARGET_SUBSCRIBER;
	g_assert_true(matrix_rtc_livekit_signal_send(signal, trickle));
	w.sfu = sfu;
	w.kind = MATRIX_RTC_LK_REQ_TRICKLE;
	w.n = 1;
	wait_until(has_requests, &w, 10);
	got = g_ptr_array_index(sfu->requests, sfu->requests->len - 1);
	g_assert_cmpstr(got->trickle.candidate_init, ==, "{\"candidate\":\"c\"}");

	/* Malformed frames are dropped (and counted), text frames ignored;
	 * the connection survives and later frames still arrive. */
	{
		static const guint8 garbage[] = { 0x4b, 0xff };
		g_autoptr(MatrixRtcLkResponse) speakers = NULL;
		MatrixRtcLkSpeaker *s;

		sfu_send_raw(sfu, garbage, sizeof garbage);
		soup_websocket_connection_send_text(sfu->conn, "{\"not\":\"protobuf\"}");
		speakers = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED);
		speakers->speakers = g_ptr_array_new_with_free_func(matrix_rtc_lk_speaker_free);
		s = g_new0(MatrixRtcLkSpeaker, 1);
		s->sid = g_strdup("PA_bob");
		s->level = 0.7f;
		s->active = TRUE;
		g_ptr_array_add(speakers->speakers, s);
		sfu_send(sfu, speakers);
		wait_until(has_updates, &seen, 10);
		g_assert_cmpuint(matrix_rtc_livekit_signal_get_bad_frames(signal), ==, 1);
		g_assert_false(seen.disconnected);
	}

	/* Too many malformed frames: the client gives up on the server. */
	for (i = 0; i < MATRIX_RTC_LK_MAX_BAD_FRAMES; i++)
	{
		static const guint8 garbage[] = { 0x0a, 0x7f };

		sfu_send_raw(sfu, garbage, sizeof garbage);
	}
	wait_until(is_disconnected, &seen, 10);
	g_assert_true(seen.lost);
	g_assert_false(matrix_rtc_livekit_signal_is_open(signal));
	g_ptr_array_unref(seen.kinds);
	mock_sfu_free(sfu);
}

/* No pong within the server's timeout: lost. */
static void
test_signal_ping_timeout(void)
{
	MockSfu *sfu;
	g_autoptr(MatrixRtcLivekitSignal) signal = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	ClientSeen seen;
	RequestWait w;

	memset(&seen, 0, sizeof seen);
	seen.kinds = g_ptr_array_new();
	sfu = mock_sfu_new();
	sfu->answer_pings = TRUE;
	signal = matrix_rtc_livekit_signal_new(NULL);
	g_signal_connect(signal, "response", G_CALLBACK(on_response), &seen);
	g_signal_connect(signal, "disconnected", G_CALLBACK(on_disconnected), &seen);
	matrix_rtc_livekit_signal_connect_async(signal, sfu->url, "t", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_livekit_signal_connect_finish(signal, result, NULL));
	matrix_rtc_livekit_signal_start_pings(signal, 1, 2);
	/* Answered pings keep it alive. */
	w.sfu = sfu;
	w.kind = MATRIX_RTC_LK_REQ_PING_REQ;
	w.n = 3;
	wait_until(has_requests, &w, 10);
	g_assert_false(seen.disconnected);
	g_assert_cmpuint(count_requests(sfu, MATRIX_RTC_LK_REQ_PING), >=, 3);
	/* Silence: lost after the timeout. */
	sfu->answer_pings = FALSE;
	wait_until(is_disconnected, &seen, 10);
	g_assert_true(seen.lost);
	g_ptr_array_unref(seen.kinds);
	mock_sfu_free(sfu);
}

/* ── The call ────────────────────────────────────────────────────────── */

typedef struct
{
	MockHomeserver *mock;
	MockHomeserver *jwt;
	MockSfu        *sfu;
	MatrixClient   *client;
	gchar          *jwt_answer;
} CallFixture;

static void
h_sfu_get(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	CallFixture *f;

	f = user_data;
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, f->jwt_answer,
	                                 strlen(f->jwt_answer));
}

static void
feed(
	CallFixture *f,
	gboolean     encrypted
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	json = g_strdup_printf("{\"next_batch\":\"x\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	                       "{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":\"" ALICE "\","
	                       "\"event_id\":\"$c\",\"origin_server_ts\":1,\"content\":{\"room_version\":\"11\"}},"
	                       "{\"type\":\"m.room.member\",\"state_key\":\"" ALICE "\",\"sender\":\"" ALICE "\","
	                       "\"event_id\":\"$m\",\"origin_server_ts\":1,\"content\":{\"membership\":\"join\"}}%s]},"
	                       "\"timeline\":{\"events\":[]}}}}}",
	                       encrypted ? ",{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"sender\":\"" ALICE "\","
	                                   "\"event_id\":\"$e\",\"origin_server_ts\":1,\"content\":{\"algorithm\":"
	                                   "\"m.megolm.v1.aes-sha2\"}}" : "");
	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

/* Feeds extra state events for the call room. */
static void
feed_state(
	CallFixture *f,
	const gchar *events
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	json = g_strdup_printf("{\"next_batch\":\"y\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":[%s]},"
	                       "\"timeline\":{\"events\":[]}}}}}", events);
	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

static void
call_fixture_setup(
	CallFixture *f,
	gboolean     encrypted
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autofree gchar *transports = NULL;

	f->mock = mock_homeserver_new();
	f->jwt = mock_homeserver_new();
	f->sfu = mock_sfu_new();
	http = mock_http_new(f->mock);
	matrix_http_set_max_retries(http, 0);
	f->client = matrix_client_new(http, NULL, MATRIX_STORE(matrix_store_memory_new()));
	g_object_unref(matrix_client_get_store(f->client));
	session = matrix_session_new(mock_homeserver_get_url(f->mock), ALICE, "ALICE", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	feed(f, encrypted);
	transports = g_strdup_printf("{\"transports\":[{\"type\":\"livekit\",\"livekit_service_url\":\"%s/jwt\"}]}",
	                             mock_homeserver_get_url(f->jwt));
	mock_homeserver_add_response(f->mock, "GET", "/_matrix/client/v1/rtc/transports", 200, transports, NULL, NULL);
	mock_homeserver_add_response(f->mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/state/*", 200,
	                             "{\"event_id\":\"$state\"}", NULL, NULL);
	mock_homeserver_add_response(f->mock, "POST", "/_matrix/client/v3/user/" ALICE "/openid/request_token", 200,
		"{\"access_token\":\"o\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"example.org\",\"expires_in\":60}",
		NULL, NULL);
	f->jwt_answer = g_strdup_printf("{\"url\":\"%s\",\"jwt\":\"sfu-jwt\"}", f->sfu->url);
	mock_homeserver_add_handler(f->jwt, "POST", "/jwt/sfu/get", h_sfu_get, f);
}

static void
call_fixture_teardown(
	CallFixture *f
){
	g_clear_object(&f->client);
	mock_sfu_free(f->sfu);
	mock_homeserver_free(f->jwt);
	mock_homeserver_free(f->mock);
	g_free(f->jwt_answer);
}

static gboolean
call_connected(
	gpointer data
){
	return matrix_rtc_call_get_state(MATRIX_RTC_CALL(data)) == MATRIX_RTC_CALL_STATE_CONNECTED;
}

static gboolean
call_reconnecting(
	gpointer data
){
	return matrix_rtc_call_get_state(MATRIX_RTC_CALL(data)) == MATRIX_RTC_CALL_STATE_RECONNECTING;
}

static gboolean
bob_speaking(
	gpointer data
){
	GListModel *list;
	guint i;

	list = matrix_rtc_call_get_participants(MATRIX_RTC_CALL(data));
	for (i = 0; i < g_list_model_get_n_items(list); i++)
	{
		g_autoptr(MatrixRtcParticipant) p = NULL;

		p = g_list_model_get_item(list, i);
		if (g_strcmp0(matrix_rtc_participant_get_sid(p), "PA_bob") == 0 && matrix_rtc_participant_is_speaking(p))
			return TRUE;
	}
	return FALSE;
}

static gboolean
two_participants_gone(
	gpointer data
){
	return g_list_model_get_n_items(matrix_rtc_call_get_participants(MATRIX_RTC_CALL(data))) == 1;
}

static void
test_call(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRtcParticipant *local;
	GListModel *participants;
	RequestWait w;

	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	g_object_set(call, "reconnect-delay-ms", 50, NULL);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	g_assert_cmpint(matrix_rtc_call_get_state(call), ==, MATRIX_RTC_CALL_STATE_CONNECTING);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_no_error(error);
	g_assert_cmpint(matrix_rtc_call_get_state(call), ==, MATRIX_RTC_CALL_STATE_CONNECTED);
	g_assert_false(matrix_rtc_call_is_encrypted(call));
	/* The JWT from the service reached the SFU; the membership was published. */
	g_assert_cmpstr(f.sfu->last_token, ==, "sfu-jwt");
	g_assert_cmpuint(mock_homeserver_count(f.jwt, "/jwt/sfu/get"), ==, 1);
	g_assert_true(matrix_rtc_session_is_joined(matrix_rtc_call_get_session(call)));

	/* Participants: ourselves first, then bob from the JoinResponse. */
	participants = matrix_rtc_call_get_participants(call);
	g_assert_cmpuint(g_list_model_get_n_items(participants), ==, 2);
	local = matrix_rtc_call_get_local_participant(call);
	g_assert_true(matrix_rtc_participant_is_local(local));
	g_assert_cmpstr(matrix_rtc_participant_get_identity(local), ==, "@alice:example.org:ALICE");
	g_assert_cmpstr(matrix_rtc_participant_get_user_id(local), ==, ALICE);
	g_assert_cmpstr(matrix_rtc_participant_get_device_id(local), ==, "ALICE");
	{
		g_autoptr(MatrixRtcParticipant) bob = NULL;

		g_autofree gchar *state = NULL;

		bob = g_list_model_get_item(participants, 1);
		g_assert_true(matrix_rtc_participant_has_audio(bob));
		g_assert_false(matrix_rtc_participant_is_encrypted(bob));
		g_assert_true(matrix_rtc_participant_is_member(local));
		/* The SFU says "@bob:example.org:BOB", but nothing in the room
		 * does yet: not a member, no Matrix user. */
		g_assert_false(matrix_rtc_participant_is_member(bob));
		g_assert_null(matrix_rtc_participant_get_user_id(bob));
		g_assert_null(matrix_rtc_participant_get_device_id(bob));

		/* bob's call membership alone (he is not in the room) is not enough ... */
		state = g_strdup_printf(
			"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_BOB_m.call\","
			"\"sender\":\"@bob:example.org\",\"event_id\":\"$bob-call\",\"origin_server_ts\":%" G_GINT64_FORMAT ","
			"\"content\":{\"application\":\"m.call\",\"call_id\":\"\",\"scope\":\"m.room\",\"device_id\":\"BOB\","
			"\"expires\":3600000}}", g_get_real_time() / 1000);
		feed_state(&f, state);
		g_assert_false(matrix_rtc_participant_is_member(bob));
		g_assert_null(matrix_rtc_participant_get_user_id(bob));
		/* ... once he is joined, the SFU participant is bob's device. */
		feed_state(&f, "{\"type\":\"m.room.member\",\"state_key\":\"@bob:example.org\",\"sender\":"
		               "\"@bob:example.org\",\"event_id\":\"$bob-join\",\"origin_server_ts\":2,"
		               "\"content\":{\"membership\":\"join\"}}");
		g_assert_true(matrix_rtc_participant_is_member(bob));
		g_assert_cmpstr(matrix_rtc_participant_get_user_id(bob), ==, "@bob:example.org");
		g_assert_cmpstr(matrix_rtc_participant_get_device_id(bob), ==, "BOB");
	}

	/* Speaking indicators. */
	{
		g_autoptr(MatrixRtcLkResponse) speakers = NULL;
		MatrixRtcLkSpeaker *s;

		speakers = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED);
		speakers->speakers = g_ptr_array_new_with_free_func(matrix_rtc_lk_speaker_free);
		s = g_new0(MatrixRtcLkSpeaker, 1);
		s->sid = g_strdup("PA_bob");
		s->level = 0.9f;
		s->active = TRUE;
		g_ptr_array_add(speakers->speakers, s);
		sfu_send(f.sfu, speakers);
		wait_until(bob_speaking, call, 10);
	}

	/* Mute: local state and a MuteTrackRequest (once tracks exist; with
	 * media off only the local flag changes). */
	matrix_rtc_call_set_microphone_muted(call, TRUE);
	g_assert_true(matrix_rtc_call_get_microphone_muted(call));
	g_assert_true(matrix_rtc_participant_is_audio_muted(local));

	/* The server drops us: reconnect, a second JoinResponse. */
	soup_websocket_connection_close(f.sfu->conn, SOUP_WEBSOCKET_CLOSE_GOING_AWAY, NULL);
	wait_until(call_reconnecting, call, 10);
	wait_until(call_connected, call, 10);
	g_assert_cmpuint(f.sfu->connections, ==, 2);

	/* bob disconnects. */
	{
		g_autoptr(MatrixRtcLkResponse) update = NULL;

		update = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_UPDATE);
		update->participants = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
		g_ptr_array_add(update->participants, participant("PA_bob", "@bob:example.org:BOB",
		                                                  MATRIX_RTC_LK_STATE_DISCONNECTED));
		sfu_send(f.sfu, update);
		wait_until(two_participants_gone, call, 10);
	}

	/* Leave: LeaveRequest to the SFU, membership {} published, ENDED. */
	g_clear_object(&result);
	matrix_rtc_call_leave_async(call, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_leave_finish(call, result, &error));
	g_assert_no_error(error);
	g_assert_cmpint(matrix_rtc_call_get_state(call), ==, MATRIX_RTC_CALL_STATE_ENDED);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->body, ==, "{}");
	w.sfu = f.sfu;
	w.kind = MATRIX_RTC_LK_REQ_LEAVE;
	w.n = 1;
	wait_until(has_requests, &w, 10);
	call_fixture_teardown(&f);
}

static gboolean
carol_is_member(
	gpointer data
){
	GListModel *list;
	guint i;

	list = matrix_rtc_call_get_participants(MATRIX_RTC_CALL(data));
	for (i = 0; i < g_list_model_get_n_items(list); i++)
	{
		g_autoptr(MatrixRtcParticipant) p = NULL;

		p = g_list_model_get_item(list, i);
		if (g_strcmp0(matrix_rtc_participant_get_sid(p), "PA_carol") == 0 && matrix_rtc_participant_is_member(p))
			return TRUE;
	}
	return FALSE;
}

static gboolean
has_four(
	gpointer data
){
	return g_list_model_get_n_items(matrix_rtc_call_get_participants(MATRIX_RTC_CALL(data))) == 4;
}

/*
 * Element Call on a homeserver with the MSC4195 endpoint publishes the
 * legacy state membership and joins the SFU under the hash of
 * [sender, membershipID], not user:device.  That participant is the
 * member; the same member id hashed with another user is nobody.
 */
static void
test_call_legacy_member_hashed(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixRtcLkResponse) update = NULL;
	g_autofree gchar *state = NULL;
	g_autofree gchar *carol_id = NULL;
	g_autofree gchar *mallory_id = NULL;
	GListModel *participants;
	guint i;
	guint seen;

	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_no_error(error);

	feed_state(&f, "{\"type\":\"m.room.member\",\"state_key\":\"@carol:example.org\",\"sender\":"
	               "\"@carol:example.org\",\"event_id\":\"$carol-join\",\"origin_server_ts\":2,"
	               "\"content\":{\"membership\":\"join\"}}");
	state = g_strdup_printf(
		"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@carol:example.org_CAROL_m.call\","
		"\"sender\":\"@carol:example.org\",\"event_id\":\"$carol-call\",\"origin_server_ts\":%" G_GINT64_FORMAT ","
		"\"content\":{\"application\":\"m.call\",\"call_id\":\"\",\"scope\":\"m.room\",\"device_id\":\"CAROL\","
		"\"membershipID\":\"@carol:example.org:CAROL\",\"expires\":3600000,\"focus_active\":{\"type\":\"livekit\","
		"\"focus_selection\":\"multi_sfu\"},\"foci_preferred\":[{\"type\":\"livekit\",\"livekit_service_url\":"
		"\"https://jwt.example.org\",\"url\":\"wss://sfu.example.org\"}]}}", g_get_real_time() / 1000);
	feed_state(&f, state);

	carol_id = matrix_rtc_hash_identity("@carol:example.org", "@carol:example.org:CAROL");
	mallory_id = matrix_rtc_hash_identity("@mallory:example.org", "@carol:example.org:CAROL");
	update = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_UPDATE);
	update->participants = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
	g_ptr_array_add(update->participants, participant("PA_carol", carol_id, 2));
	g_ptr_array_add(update->participants, participant("PA_mallory", mallory_id, 2));
	sfu_send(f.sfu, update);
	wait_until(has_four, call, 10);
	wait_until(carol_is_member, call, 10);

	participants = matrix_rtc_call_get_participants(call);
	seen = 0;
	for (i = 0; i < g_list_model_get_n_items(participants); i++)
	{
		g_autoptr(MatrixRtcParticipant) p = NULL;

		p = g_list_model_get_item(participants, i);
		if (g_strcmp0(matrix_rtc_participant_get_sid(p), "PA_carol") == 0)
		{
			g_assert_cmpstr(matrix_rtc_participant_get_user_id(p), ==, "@carol:example.org");
			g_assert_cmpstr(matrix_rtc_participant_get_device_id(p), ==, "CAROL");
			seen++;
		}
		else if (g_strcmp0(matrix_rtc_participant_get_sid(p), "PA_mallory") == 0)
		{
			g_assert_false(matrix_rtc_participant_is_member(p));
			g_assert_null(matrix_rtc_participant_get_user_id(p));
			g_assert_null(matrix_rtc_participant_get_device_id(p));
			seen++;
		}
	}
	g_assert_cmpuint(seen, ==, 2);

	g_clear_object(&result);
	matrix_rtc_call_leave_async(call, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_leave_finish(call, result, NULL));
	call_fixture_teardown(&f);
}

/* The SFU never comes back: FAILED after the attempts, membership left. */
static void
test_call_reconnect_gives_up(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	gint64 deadline;

	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	g_object_set(call, "reconnect-delay-ms", 20, "max-reconnect-attempts", 2, NULL);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, NULL));
	soup_server_disconnect(f.sfu->server);
	soup_websocket_connection_close(f.sfu->conn, SOUP_WEBSOCKET_CLOSE_GOING_AWAY, NULL);
	deadline = g_get_monotonic_time() + 20 * G_USEC_PER_SEC;
	while (matrix_rtc_call_get_state(call) != MATRIX_RTC_CALL_STATE_FAILED)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_assert_error(matrix_rtc_call_get_error(call), MATRIX_ERROR, MATRIX_ERROR_HTTP);
	call_fixture_teardown(&f);
}

/* Leaving while still connecting: the call never comes up afterwards. */
static void
test_call_leave_while_connecting(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) join = NULL;
	g_autoptr(GAsyncResult) leave = NULL;
	g_autoptr(GError) error = NULL;
	gint64 until;

	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &join);
	matrix_rtc_call_leave_async(call, NULL, mock_store_result, &leave);
	mock_await(&join);
	g_assert_false(matrix_rtc_call_join_finish(call, join, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	mock_await(&leave);
	g_assert_true(matrix_rtc_call_leave_finish(call, leave, NULL));
	until = g_get_monotonic_time() + G_USEC_PER_SEC;
	while (g_get_monotonic_time() < until)
		g_main_context_iteration(NULL, FALSE);
	g_assert_cmpint(matrix_rtc_call_get_state(call), ==, MATRIX_RTC_CALL_STATE_ENDED);
	g_assert_cmpuint(f.sfu->connections, ==, 0);
	call_fixture_teardown(&f);
}

/* An encrypted room without a crypto machine: refused, unless waived. */
static void
test_call_encryption_required(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	call_fixture_setup(&f, TRUE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_VIDEO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_assert_cmpint(matrix_rtc_call_get_state(call), ==, MATRIX_RTC_CALL_STATE_FAILED);
	/* Nothing was published. */
	g_assert_cmpuint(mock_homeserver_count(f.jwt, "/jwt/sfu/get"), ==, 0);
	g_clear_error(&error);
	g_clear_object(&result);

	matrix_rtc_call_set_allow_unencrypted(call, TRUE);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_VIDEO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_no_error(error);
	g_assert_false(matrix_rtc_call_is_encrypted(call));
	call_fixture_teardown(&f);
}

/* Media needs webrtcbin and libnice's elements; without them the join
 * fails cleanly instead of half-working. */
static void
test_call_media_requirements(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	GstElementFactory *nice;

	g_assert_true(matrix_rtc_init(NULL));
	nice = gst_element_factory_find("nicesrc");
	if (nice != NULL)
	{
		gst_object_unref(nice);
		g_test_skip("libnice's GStreamer plugin is installed; nothing to refuse");
		return;
	}
	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_assert_cmpint(matrix_rtc_call_get_state(call), ==, MATRIX_RTC_CALL_STATE_FAILED);
	call_fixture_teardown(&f);
}

/* ── Screen sharing ──────────────────────────────────────────────────── */

static gboolean
bob_sharing(
	gpointer data
){
	g_autoptr(MatrixRtcParticipant) bob = NULL;

	bob = g_list_model_get_item(matrix_rtc_call_get_participants(MATRIX_RTC_CALL(data)), 1);
	return bob != NULL && matrix_rtc_participant_has_screen_share(bob);
}

static gboolean
bob_share_muted(
	gpointer data
){
	g_autoptr(MatrixRtcParticipant) bob = NULL;

	bob = g_list_model_get_item(matrix_rtc_call_get_participants(MATRIX_RTC_CALL(data)), 1);
	return bob != NULL && matrix_rtc_participant_is_screen_share_muted(bob);
}

static gboolean
bob_not_sharing(
	gpointer data
){
	g_autoptr(MatrixRtcParticipant) bob = NULL;

	bob = g_list_model_get_item(matrix_rtc_call_get_participants(MATRIX_RTC_CALL(data)), 1);
	return bob != NULL && !matrix_rtc_participant_has_screen_share(bob);
}

/* bob's ParticipantInfo with a microphone and, if @screen, a screen share
 * (and its audio). */
static void
send_bob(
	MockSfu  *sfu,
	gboolean  screen
){
	g_autoptr(MatrixRtcLkResponse) update = NULL;
	MatrixRtcLkParticipant *bob;
	MatrixRtcLkTrack *t;

	update = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_UPDATE);
	update->participants = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
	bob = participant("PA_bob", "@bob:example.org:BOB", 2);
	if (screen)
	{
		t = g_new0(MatrixRtcLkTrack, 1);
		t->sid = g_strdup("TR_screen");
		t->type = MATRIX_RTC_LK_TRACK_VIDEO;
		t->source = MATRIX_RTC_LK_SOURCE_SCREEN_SHARE;
		t->name = g_strdup("screen_share");
		t->width = 1920;
		t->height = 1080;
		g_ptr_array_add(bob->tracks, t);
		t = g_new0(MatrixRtcLkTrack, 1);
		t->sid = g_strdup("TR_screen_audio");
		t->type = MATRIX_RTC_LK_TRACK_AUDIO;
		t->source = MATRIX_RTC_LK_SOURCE_SCREEN_SHARE_AUDIO;
		g_ptr_array_add(bob->tracks, t);
	}
	g_ptr_array_add(update->participants, bob);
	sfu_send(sfu, update);
}

/* A remote screen share is not a camera: has-screen-share, its own mute,
 * gone when the track goes; the microphone flags are untouched. */
static void
test_call_screen_share_remote(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(MatrixRtcParticipant) bob = NULL;

	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, NULL));
	bob = g_list_model_get_item(matrix_rtc_call_get_participants(call), 1);
	g_assert_false(matrix_rtc_participant_has_screen_share(bob));

	send_bob(f.sfu, TRUE);
	wait_until(bob_sharing, call, 10);
	g_assert_false(matrix_rtc_participant_has_video(bob));   /* no camera */
	g_assert_true(matrix_rtc_participant_has_audio(bob));    /* the microphone */
	g_assert_false(matrix_rtc_participant_is_audio_muted(bob));
	g_assert_false(matrix_rtc_participant_is_screen_share_muted(bob));
	{
		gboolean sharing;

		g_object_get(bob, "has-screen-share", &sharing, NULL);
		g_assert_true(sharing);
	}

	/* the SFU pauses it */
	{
		g_autoptr(MatrixRtcLkResponse) mute = NULL;

		mute = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_MUTE);
		mute->mute.sid = g_strdup("TR_screen");
		mute->mute.muted = TRUE;
		sfu_send(f.sfu, mute);
		wait_until(bob_share_muted, call, 10);
		g_assert_false(matrix_rtc_participant_is_audio_muted(bob));
	}

	/* bob stops sharing */
	send_bob(f.sfu, FALSE);
	wait_until(bob_not_sharing, call, 10);
	g_assert_false(matrix_rtc_participant_is_screen_share_muted(bob));
	g_assert_true(matrix_rtc_participant_has_audio(bob));
	g_assert_false(matrix_rtc_call_get_screen_sharing(call));
	call_fixture_teardown(&f);
}

/* Sharing needs a connected call with media; nothing is announced
 * otherwise. */
static void
test_call_screen_share_refused(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	g_assert_true(matrix_rtc_init(NULL));
	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	g_assert_false(matrix_rtc_call_start_screen_share(call, gst_element_factory_make("videotestsrc", NULL), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_VIDEO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, NULL));
	g_assert_false(matrix_rtc_call_start_screen_share(call, gst_element_factory_make("videotestsrc", NULL), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_assert_false(matrix_rtc_call_get_screen_sharing(call));
	g_assert_false(matrix_rtc_participant_has_screen_share(matrix_rtc_call_get_local_participant(call)));
	matrix_rtc_call_stop_screen_share(call);   /* not sharing: nothing to do */
	g_assert_cmpuint(count_requests(f.sfu, MATRIX_RTC_LK_REQ_ADD_TRACK), ==, 0);
	call_fixture_teardown(&f);
}

/* The newest publisher offer's SDP. */
static const gchar *
last_offer(
	MockSfu *sfu
){
	guint i;

	for (i = sfu->requests->len; i > 0; i--)
	{
		MatrixRtcLkRequest *r;

		r = g_ptr_array_index(sfu->requests, i - 1);
		if (r->kind == MATRIX_RTC_LK_REQ_OFFER)
			return r->sdp.sdp;
	}
	return NULL;
}

/* The media section of @sdp whose msid names @cid, or NULL. */
static gchar *
media_for_cid(
	const gchar *sdp,
	const gchar *cid
){
	g_auto(GStrv) sections = NULL;
	g_autofree gchar *needle = NULL;
	guint i;

	sections = g_strsplit(sdp, "\r\nm=", -1);
	needle = g_strdup_printf("a=msid:%s %s", cid, cid);
	for (i = 1; sections[i] != NULL; i++)
		if (strstr(sections[i], needle) != NULL)
			return g_strdup(sections[i]);
	return NULL;
}

static void
count_notify(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	(*(guint *)user_data)++;
}

/* With media (libnice's plugin installed): a share from videotestsrc is
 * announced as LiveKit's screen share track and renegotiated in and out
 * of the publisher; then the microphone is switched in the running call
 * without asking the SFU anything; only test sources are used. */
static void
test_call_screen_share_publish(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *section = NULL;
	MatrixRtcLkRequest *add;
	MatrixRtcLkLayer *layer;
	GstElementFactory *nice;
	GstElement *mic;
	GstElement *screen;
	RequestWait w;
	guint notified;
	guint i;

	g_assert_true(matrix_rtc_init(NULL));
	nice = gst_element_factory_find("nicesrc");
	if (nice == NULL)
	{
		g_test_skip("libnice's GStreamer plugin is not installed");
		return;
	}
	gst_object_unref(nice);
	call_fixture_setup(&f, FALSE);
	f.sfu->publish_tracks = TRUE;
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	mic = gst_element_factory_make("audiotestsrc", NULL);
	g_object_set(mic, "is-live", TRUE, "volume", 0.0, NULL);
	matrix_rtc_call_set_audio_source(call, mic);
	notified = 0;
	g_signal_connect(call, "notify::screen-sharing", G_CALLBACK(count_notify), &notified);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_no_error(error);
	/* the microphone: AddTrack, TrackPublished, the first offer */
	w.sfu = f.sfu;
	w.kind = MATRIX_RTC_LK_REQ_OFFER;
	w.n = 1;
	wait_until(has_requests, &w, 20);
	/* the offer names the microphone's m-line by its cid (a=msid:cid cid),
	 * which is how LiveKit matches it to the AddTrackRequest */
	add = g_ptr_array_index(f.sfu->requests, 0);
	for (i = 0; add->kind != MATRIX_RTC_LK_REQ_ADD_TRACK; i++)
		add = g_ptr_array_index(f.sfu->requests, i + 1);
	section = media_for_cid(last_offer(f.sfu), add->add_track.cid);
	g_assert_nonnull(section);
	g_assert_true(g_str_has_prefix(section, "audio "));
	g_clear_pointer(&section, g_free);

	/* Start: a video AddTrackRequest with the screen share source. */
	screen = gst_element_factory_make("videotestsrc", NULL);
	g_object_set(screen, "is-live", TRUE, "pattern", 0, NULL);
	g_assert_true(matrix_rtc_call_start_screen_share(call, screen, &error));
	g_assert_no_error(error);
	g_assert_true(matrix_rtc_call_get_screen_sharing(call));
	g_assert_true(matrix_rtc_participant_has_screen_share(matrix_rtc_call_get_local_participant(call)));
	g_assert_cmpuint(notified, ==, 1);
	w.kind = MATRIX_RTC_LK_REQ_ADD_TRACK;
	w.n = 2;
	wait_until(has_requests, &w, 10);
	add = NULL;
	for (i = 0; i < f.sfu->requests->len; i++)
	{
		MatrixRtcLkRequest *r;

		r = g_ptr_array_index(f.sfu->requests, i);
		if (r->kind == MATRIX_RTC_LK_REQ_ADD_TRACK && r->add_track.source == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE)
			add = r;
	}
	g_assert_nonnull(add);
	g_assert_cmpuint(add->add_track.type, ==, MATRIX_RTC_LK_TRACK_VIDEO);
	g_assert_cmpstr(add->add_track.name, ==, "screen_share");
	g_assert_cmpuint(add->add_track.width, ==, MATRIX_RTC_SCREEN_SHARE_MAX_WIDTH);
	g_assert_cmpuint(add->add_track.height, ==, MATRIX_RTC_SCREEN_SHARE_MAX_HEIGHT);
	g_assert_cmpuint(add->add_track.encryption, ==, MATRIX_RTC_LK_ENCRYPTION_NONE);   /* unencrypted room */
	g_assert_false(add->add_track.muted);
	g_assert_nonnull(add->add_track.layers);
	g_assert_cmpuint(add->add_track.layers->len, ==, 1);
	layer = g_ptr_array_index(add->add_track.layers, 0);
	g_assert_cmpuint(layer->quality, ==, MATRIX_RTC_LK_QUALITY_HIGH);
	/* a second offer (after TrackPublished) carries the share, sending */
	w.kind = MATRIX_RTC_LK_REQ_OFFER;
	w.n = 2;
	wait_until(has_requests, &w, 20);
	section = media_for_cid(last_offer(f.sfu), add->add_track.cid);
	g_assert_nonnull(section);
	g_assert_true(g_str_has_prefix(section, "video "));
	g_assert_nonnull(strstr(section, "VP8/90000"));
	g_assert_nonnull(strstr(section, "a=sendonly"));
	/* the offer waited for the encoder's caps: the m-line declares the
	 * SSRC the share is sent with (an SFU drops RTP whose SSRC its media
	 * section does not list: LiveKit "unhandled RTP ssrc") */
	g_assert_nonnull(strstr(section, "a=ssrc:"));
	/* generic NACK, so lost packets of a large frame are resent */
	g_assert_nonnull(strstr(section, "a=rtcp-fb:96 nack\r\n"));
	g_clear_pointer(&section, g_free);

	/* Sharing twice is refused. */
	g_assert_false(matrix_rtc_call_start_screen_share(call, gst_element_factory_make("videotestsrc", NULL), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	/* Stop: a third offer withdraws it (inactive). */
	matrix_rtc_call_stop_screen_share(call);
	g_assert_false(matrix_rtc_call_get_screen_sharing(call));
	g_assert_false(matrix_rtc_participant_has_screen_share(matrix_rtc_call_get_local_participant(call)));
	g_assert_cmpuint(notified, ==, 2);
	w.n = 3;
	wait_until(has_requests, &w, 20);
	section = media_for_cid(last_offer(f.sfu), add->add_track.cid);
	g_assert_nonnull(section);
	g_assert_nonnull(strstr(section, "a=inactive"));
	g_clear_pointer(&section, g_free);

	/* Switching the microphone in the running call: the new source plays
	 * in the track's send bin at once, the old one is gone from it, and
	 * nothing is asked of the SFU (same track, transceiver and key). */
	{
		GstElement *mic2 = gst_element_factory_make("audiotestsrc", NULL);
		guint before = f.sfu->requests->len;
		GstObject *parent;
		GstState state = GST_STATE_NULL;

		g_object_set(mic2, "is-live", TRUE, "volume", 0.0, NULL);
		gst_object_ref(mic2);
		/* ours, so it can be looked at after the call lets it go */
		gst_object_ref(mic);
		matrix_rtc_call_set_audio_source(call, mic2);
		parent = gst_object_get_parent(GST_OBJECT(mic2));
		g_assert_nonnull(parent);
		gst_object_unref(parent);
		g_assert_null(GST_OBJECT_PARENT(mic));
		/* it is started on another thread */
		for (i = 0; i < 5000 && state != GST_STATE_PLAYING; i++)
		{
			g_assert_cmpint(gst_element_get_state(mic2, &state, NULL, 0), !=, GST_STATE_CHANGE_FAILURE);
			g_usleep(1000);
		}
		g_assert_cmpint(state, ==, GST_STATE_PLAYING);
		g_assert_cmpuint(f.sfu->requests->len, ==, before);
		gst_object_unref(mic2);
		gst_object_unref(mic);
	}

	g_clear_object(&result);
	matrix_rtc_call_leave_async(call, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_leave_finish(call, result, NULL));
	call_fixture_teardown(&f);
}

/* ── Reconnecting, moderation, a proxy ───────────────────────────────── */

/*
 * A reconnection asks for a new token (the one of the join has expired in
 * a long call), and a participant who left meanwhile, whom the new
 * JoinResponse does not name, is gone from the list.
 */
static void
test_call_reconnect_afresh(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	GListModel *participants;

	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	g_object_set(call, "reconnect-delay-ms", 20, NULL);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_no_error(error);
	participants = matrix_rtc_call_get_participants(call);
	g_assert_cmpuint(g_list_model_get_n_items(participants), ==, 2);

	g_free(f.jwt_answer);
	f.jwt_answer = g_strdup_printf("{\"url\":\"%s\",\"jwt\":\"second-jwt\"}", f.sfu->url);
	f.sfu->bob_left = TRUE;
	soup_websocket_connection_close(f.sfu->conn, SOUP_WEBSOCKET_CLOSE_GOING_AWAY, NULL);
	wait_until(call_reconnecting, call, 10);
	wait_until(call_connected, call, 10);
	g_assert_cmpstr(f.sfu->last_token, ==, "second-jwt");
	g_assert_cmpuint(g_list_model_get_n_items(participants), ==, 1);

	/* no new token to be had: the old one is tried */
	g_free(f.jwt_answer);
	f.jwt_answer = g_strdup("{}");
	soup_websocket_connection_close(f.sfu->conn, SOUP_WEBSOCKET_CLOSE_GOING_AWAY, NULL);
	wait_until(call_reconnecting, call, 10);
	wait_until(call_connected, call, 10);
	g_assert_cmpuint(f.sfu->connections, ==, 3);
	g_assert_cmpstr(f.sfu->last_token, ==, "second-jwt");

	g_clear_object(&result);
	matrix_rtc_call_leave_async(call, NULL, mock_store_result, &result);
	mock_await(&result);
	call_fixture_teardown(&f);
}

/* The SFU's word on the track @sid. */
static void
sfu_send_mute(
	MockSfu     *sfu,
	const gchar *sid,
	gboolean     muted
){
	g_autoptr(MatrixRtcLkResponse) mute = NULL;

	mute = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_MUTE);
	mute->mute.sid = g_strdup(sid);
	mute->mute.muted = muted;
	sfu_send(sfu, mute);
}

static gboolean
mic_muted(
	gpointer data
){
	return matrix_rtc_call_get_microphone_muted(MATRIX_RTC_CALL(data));
}

static gboolean
camera_off(
	gpointer data
){
	return !matrix_rtc_call_get_camera_enabled(MATRIX_RTC_CALL(data));
}

/* Our last MuteTrackRequest. */
static MatrixRtcLkRequest *
last_mute(
	MockSfu *sfu
){
	guint i;

	for (i = sfu->requests->len; i > 0; i--)
	{
		MatrixRtcLkRequest *r;

		r = g_ptr_array_index(sfu->requests, i - 1);
		if (r->kind == MATRIX_RTC_LK_REQ_MUTE)
			return r;
	}
	return NULL;
}

/*
 * An SFU can mute our microphone and turn our camera off, and the
 * properties say so; it can turn neither on: a request to do that is
 * answered with how it is.  Then the connection drops, and the next one
 * takes over the same capture sources.
 */
static void
test_call_sfu_mutes_only(void)
{
	static const gchar * const names[] = { "TR_mine1", "TR_mine2" };
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	GstElement *mic;
	GstElement *camera;
	MatrixRtcLkRequest *told;
	RequestWait w;
	guint mic_notified;
	guint camera_notified;
	guint i;

	g_assert_true(matrix_rtc_init(NULL));
	if (!matrix_rtc_media_is_available(NULL))
	{
		g_test_skip("the media elements are not installed");
		return;
	}
	call_fixture_setup(&f, FALSE);
	f.sfu->publish_tracks = TRUE;
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	mic = gst_element_factory_make("audiotestsrc", NULL);
	camera = gst_element_factory_make("videotestsrc", NULL);
	g_object_set(mic, "is-live", TRUE, "volume", 0.0, NULL);
	g_object_set(camera, "is-live", TRUE, NULL);
	matrix_rtc_call_set_audio_source(call, mic);
	matrix_rtc_call_set_video_source(call, camera);
	g_object_set(call, "reconnect-delay-ms", 20, NULL);
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_VIDEO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_no_error(error);
	w.sfu = f.sfu;
	w.kind = MATRIX_RTC_LK_REQ_OFFER;
	w.n = 1;
	wait_until(has_requests, &w, 20);
	mic_notified = 0;
	camera_notified = 0;
	g_signal_connect(call, "notify::microphone-muted", G_CALLBACK(count_notify), &mic_notified);
	g_signal_connect(call, "notify::camera-enabled", G_CALLBACK(count_notify), &camera_notified);

	/* a moderator mutes both */
	sfu_send_mute(f.sfu, names[0], TRUE);
	sfu_send_mute(f.sfu, names[1], TRUE);
	wait_until(mic_muted, call, 10);
	wait_until(camera_off, call, 10);
	g_assert_cmpuint(mic_notified, ==, 1);
	g_assert_cmpuint(camera_notified, ==, 1);
	g_assert_true(matrix_rtc_participant_is_audio_muted(matrix_rtc_call_get_local_participant(call)));
	w.kind = MATRIX_RTC_LK_REQ_MUTE;
	w.n = 2;
	wait_until(has_requests, &w, 10);

	/* it wants them on again: they stay off, and it is told */
	for (i = 0; i < G_N_ELEMENTS(names); i++)
	{
		sfu_send_mute(f.sfu, names[i], FALSE);
		w.n = 3 + i;
		wait_until(has_requests, &w, 10);
		told = last_mute(f.sfu);
		g_assert_nonnull(told);
		g_assert_true(told->mute.muted);
		g_assert_cmpstr(told->mute.sid, ==, names[i]);
		g_assert_true(matrix_rtc_call_get_microphone_muted(call));
		g_assert_false(matrix_rtc_call_get_camera_enabled(call));
	}
	g_assert_cmpuint(mic_notified, ==, 1);
	g_assert_cmpuint(camera_notified, ==, 1);

	/* the user can */
	matrix_rtc_call_set_microphone_muted(call, FALSE);
	g_assert_false(matrix_rtc_call_get_microphone_muted(call));

	/* the next connection publishes both sources again, once the last one
	 * has let go of them */
	soup_websocket_connection_close(f.sfu->conn, SOUP_WEBSOCKET_CLOSE_GOING_AWAY, NULL);
	wait_until(call_reconnecting, call, 10);
	wait_until(call_connected, call, 20);
	w.kind = MATRIX_RTC_LK_REQ_ADD_TRACK;
	w.n = 4;
	wait_until(has_requests, &w, 10);
	w.kind = MATRIX_RTC_LK_REQ_OFFER;
	w.n = 2;
	wait_until(has_requests, &w, 20);
	g_assert_nonnull(GST_OBJECT_PARENT(mic));

	g_clear_object(&result);
	matrix_rtc_call_leave_async(call, NULL, mock_store_result, &result);
	mock_await(&result);
	call_fixture_teardown(&f);
}

static gboolean
on_proxied(
	GSocketService    *service,
	GSocketConnection *connection,
	GObject           *source,
	gpointer           user_data
){
	(*(guint *)user_data)++;
	return FALSE;   /* and it closes */
}

/* The signalling goes to the proxy, and to nothing else when that fails. */
static void
test_signal_proxy(void)
{
	MockSfu *sfu;
	g_autoptr(MatrixRtcLivekitSignal) signal = NULL;
	g_autoptr(GSocketService) proxy = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *uri = NULL;
	guint16 port;
	guint seen;

	sfu = mock_sfu_new();
	proxy = g_socket_service_new();
	port = g_socket_listener_add_any_inet_port(G_SOCKET_LISTENER(proxy), NULL, &error);
	g_assert_no_error(error);
	seen = 0;
	g_signal_connect(proxy, "incoming", G_CALLBACK(on_proxied), &seen);
	uri = g_strdup_printf("http://127.0.0.1:%u", port);
	signal = matrix_rtc_livekit_signal_new(uri);
	matrix_rtc_livekit_signal_connect_async(signal, sfu->url, "jwt", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_rtc_livekit_signal_connect_finish(signal, result, &error));
	g_assert_nonnull(error);
	g_assert_cmpuint(seen, >=, 1);
	g_assert_cmpuint(sfu->connections, ==, 0);
	g_socket_service_stop(proxy);
	mock_sfu_free(sfu);
}

/* Media goes around a proxy, so a call with media is refused, before
 * anything is sent, until that is allowed. */
static void
test_call_proxy_refused(void)
{
	CallFixture f;
	g_autoptr(MatrixRtcCall) call = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	call_fixture_setup(&f, FALSE);
	call = matrix_rtc_call_new(f.client, matrix_client_get_room(f.client, ROOM), NULL);
	g_assert_false(matrix_rtc_call_needs_direct_media(call));
	/* nobody listens on port 1: what is sent at all, fails */
	g_assert_true(matrix_http_set_proxy(matrix_client_get_http(f.client), "http://127.0.0.1:1", &error));
	g_assert_no_error(error);
	g_assert_true(matrix_rtc_call_needs_direct_media(call));
	g_assert_false(matrix_rtc_call_get_allow_direct_media(call));
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_assert_cmpint(matrix_rtc_call_get_state(call), ==, MATRIX_RTC_CALL_STATE_FAILED);
	g_clear_error(&error);
	g_clear_object(&result);

	/* allowed: it gets as far as the proxy that is not there */
	matrix_rtc_call_set_allow_direct_media(call, TRUE);
	g_assert_true(matrix_rtc_call_get_allow_direct_media(call));
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_false(g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED));
	g_clear_error(&error);
	g_clear_object(&result);

	/* without media there is nothing to go around it */
	matrix_rtc_call_set_allow_direct_media(call, FALSE);
	matrix_rtc_call_set_media_enabled(call, FALSE);
	g_assert_false(matrix_rtc_call_needs_direct_media(call));
	matrix_rtc_call_join_async(call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_rtc_call_join_finish(call, result, &error));
	g_assert_false(g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED));
	g_assert_cmpuint(f.sfu->connections, ==, 0);
	call_fixture_teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/rtc/livekit/signal-client", test_signal_client);
	g_test_add_func("/rtc/livekit/ping-timeout", test_signal_ping_timeout);
	g_test_add_func("/rtc/call/join-participants-reconnect-leave", test_call);
	g_test_add_func("/rtc/call/legacy-member-hashed-identity", test_call_legacy_member_hashed);
	g_test_add_func("/rtc/livekit/proxy", test_signal_proxy);
	g_test_add_func("/rtc/call/reconnect-gives-up", test_call_reconnect_gives_up);
	g_test_add_func("/rtc/call/reconnect-afresh", test_call_reconnect_afresh);
	g_test_add_func("/rtc/call/sfu-mutes-only", test_call_sfu_mutes_only);
	g_test_add_func("/rtc/call/proxy-refused", test_call_proxy_refused);
	g_test_add_func("/rtc/call/leave-while-connecting", test_call_leave_while_connecting);
	g_test_add_func("/rtc/call/encryption-required", test_call_encryption_required);
	g_test_add_func("/rtc/call/media-requirements", test_call_media_requirements);
	g_test_add_func("/rtc/call/screen-share-remote", test_call_screen_share_remote);
	g_test_add_func("/rtc/call/screen-share-refused", test_call_screen_share_refused);
	g_test_add_func("/rtc/call/screen-share-publish", test_call_screen_share_publish);
	return g_test_run();
}
