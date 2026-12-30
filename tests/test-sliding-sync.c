/* test-sliding-sync.c - simplified sliding sync (MSC4186): processing, positions, extensions, E2EE
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-e2ee.c"
#include "sync/matrix-sync-private.h"

#include <string.h>

#define SS_PATH MATRIX_SLIDING_SYNC_PATH

/* ── Fixture ─────────────────────────────────────────────────────────── */

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
	MatrixStore    *store;
	guint           synced;
	guint           stop_after;
	guint           to_device;
	gboolean        room_seen_before_to_device;
	gchar         **changed;
	gint64          otk;
	guint           rooms_added;
	guint           lists_updated;
} SsFixture;

static void
on_synced(
	MatrixSyncProvider *provider,
	gboolean            initial,
	gpointer            user_data
){
	SsFixture *f;

	f = user_data;
	f->synced++;
	if (f->synced >= f->stop_after)
		matrix_sync_provider_stop(provider);
}

static void
on_to_device(
	MatrixSyncProvider *provider,
	JsonObject         *event,
	gpointer            user_data
){
	SsFixture *f;

	f = user_data;
	g_assert_cmpstr(json_object_get_string_member(event, "sender"), ==, "@bob:example.org");
	if (f->rooms_added > 0)
		f->room_seen_before_to_device = TRUE;
	f->to_device++;
}

static void
on_device_lists(
	MatrixSyncProvider *provider,
	gchar             **changed,
	gchar             **left,
	gpointer            user_data
){
	SsFixture *f;

	f = user_data;
	g_strfreev(f->changed);
	f->changed = g_strdupv(changed);
}

static void
on_otk(
	MatrixSyncProvider *provider,
	JsonObject         *counts,
	gchar             **fallback,
	gpointer            user_data
){
	((SsFixture *)user_data)->otk = json_object_get_int_member(counts, "signed_curve25519");
}

static void
on_room_added(
	MatrixClient *client,
	MatrixRoom   *room,
	gpointer      user_data
){
	((SsFixture *)user_data)->rooms_added++;
}

static void
on_lists_updated(
	MatrixSlidingSync *sync,
	gpointer           user_data
){
	((SsFixture *)user_data)->lists_updated++;
}

static void
setup(
	SsFixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	MatrixSyncProvider *provider;

	memset(f, 0, sizeof(*f));
	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	f->store = MATRIX_STORE(matrix_store_memory_new());
	f->client = matrix_client_new(http, NULL, f->store);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	matrix_client_set_sync_mode(f->client, MATRIX_SYNC_MODE_SLIDING);
	provider = matrix_client_get_sync_provider(f->client);
	g_assert_true(MATRIX_IS_SLIDING_SYNC(provider));
	matrix_sliding_sync_set_backoff_ms(MATRIX_SLIDING_SYNC(provider), 5);
	f->stop_after = 1;
	g_signal_connect(provider, "synced", G_CALLBACK(on_synced), f);
	g_signal_connect(provider, "to-device-event", G_CALLBACK(on_to_device), f);
	g_signal_connect(provider, "device-lists-changed", G_CALLBACK(on_device_lists), f);
	g_signal_connect(provider, "one-time-keys-count", G_CALLBACK(on_otk), f);
	g_signal_connect(provider, "lists-updated", G_CALLBACK(on_lists_updated), f);
	g_signal_connect(f->client, "room-added", G_CALLBACK(on_room_added), f);
}

static void
teardown(
	SsFixture *f
){
	g_clear_object(&f->client);
	g_clear_object(&f->store);
	mock_homeserver_free(f->mock);
	g_strfreev(f->changed);
}

static void
run_until_stopped(
	SsFixture *f
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_STOPPED &&
	       matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_ERROR)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* The idx-th recorded request to @path (0-based). */
static const MockRequest *
nth_request(
	MockHomeserver *mock,
	const gchar    *path,
	guint           idx
){
	guint i;
	guint seen;

	seen = 0;
	for (i = 0; i < mock->requests->len; i++)
	{
		MockRequest *request;

		request = g_ptr_array_index(mock->requests, i);
		if (g_strcmp0(request->path, path) == 0 && seen++ == idx)
			return request;
	}
	g_assert_not_reached();
	return NULL;
}

static JsonObject *
parse(
	const gchar *text
){
	g_autoptr(JsonNode) node = NULL;

	node = json_from_string(text, NULL);
	g_assert_nonnull(node);
	return json_object_ref(json_node_get_object(node));
}

#define EV(type, key, id, sender, content) \
	"{\"type\":\"" type "\",\"state_key\":\"" key "\",\"event_id\":\"" id "\",\"sender\":\"" sender "\"," \
	"\"origin_server_ts\":1,\"content\":" content "}"
#define MSG(id, sender, ts, body) \
	"{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":" ts \
	",\"content\":{\"msgtype\":\"m.text\",\"body\":\"" body "\"}}"

static const gchar initial_response[] =
	"{\"pos\":\"p1\","
	 "\"lists\":{\"all\":{\"count\":3,\"ops\":[{\"op\":\"SYNC\",\"range\":[0,2],"
	  "\"room_ids\":[\"!a:example.org\",\"!inv:example.org\",\"!left:example.org\"]}]}},"
	 "\"rooms\":{"
	  "\"!a:example.org\":{\"name\":\"Alpha\",\"initial\":true,"
	   "\"required_state\":["
	    EV("m.room.create", "", "$c", "@alice:example.org", "{\"room_version\":\"11\"}") ","
	    EV("m.room.name", "", "$n", "@alice:example.org", "{\"name\":\"Alpha\"}") ","
	    EV("m.room.member", "@alice:example.org", "$ma", "@alice:example.org", "{\"membership\":\"join\"}") ","
	    EV("m.room.member", "@bob:example.org", "$mb", "@bob:example.org", "{\"membership\":\"join\"}") "],"
	   "\"timeline\":[" MSG("$m1", "@bob:example.org", "10", "one") "," MSG("$m2", "@bob:example.org", "11", "two") "],"
	   "\"prev_batch\":\"pb1\",\"limited\":true,\"joined_count\":2,\"invited_count\":0,"
	   "\"notification_count\":2,\"highlight_count\":1,\"heroes\":[{\"user_id\":\"@bob:example.org\"},{\"user_id\":\"bad\"}]},"
	  "\"!inv:example.org\":{\"invite_state\":["
	    "{\"type\":\"m.room.name\",\"state_key\":\"\",\"sender\":\"@bob:example.org\",\"content\":{\"name\":\"Invite\"}},"
	    "{\"type\":\"m.room.member\",\"state_key\":\"@alice:example.org\",\"sender\":\"@bob:example.org\","
	     "\"content\":{\"membership\":\"invite\"}}]},"
	  "\"!left:example.org\":{\"required_state\":["
	    EV("m.room.member", "@alice:example.org", "$ml", "@alice:example.org", "{\"membership\":\"leave\"}") "]},"
	  "\"not-a-room\":{\"timeline\":[]},"
	  "\"!junk:example.org\":42"
	 "},"
	 "\"extensions\":{"
	  "\"to_device\":{\"next_batch\":\"td1\",\"events\":[{\"type\":\"m.dummy\",\"sender\":\"@bob:example.org\","
	   "\"content\":{}},{\"type\":\"m.dummy\",\"sender\":\"not-a-user\",\"content\":{}}]},"
	  "\"e2ee\":{\"device_lists\":{\"changed\":[\"@bob:example.org\",\"junk\"],\"left\":[]},"
	   "\"device_one_time_keys_count\":{\"signed_curve25519\":50,\"evil\":-3},"
	   "\"device_unused_fallback_key_types\":[\"signed_curve25519\"]},"
	  "\"account_data\":{\"global\":[{\"type\":\"m.direct\",\"content\":{\"@bob:example.org\":[\"!a:example.org\"]}}],"
	   "\"rooms\":{\"!a:example.org\":[{\"type\":\"m.tag\",\"content\":{\"tags\":{\"m.favourite\":{}}}}],"
	   "\"!unknown:example.org\":[{\"type\":\"m.tag\",\"content\":{\"tags\":{}}}]}},"
	  "\"receipts\":{\"rooms\":{\"!a:example.org\":{\"type\":\"m.receipt\",\"content\":{\"$m2\":{\"m.read\":"
	   "{\"@bob:example.org\":{\"ts\":5}}}}}}},"
	  "\"typing\":{\"rooms\":{\"!a:example.org\":{\"type\":\"m.typing\",\"content\":{\"user_ids\":[\"@bob:example.org\"]}}}}"
	 "}}";

static const gchar second_response[] =
	"{\"pos\":\"p2\",\"rooms\":{\"!a:example.org\":{\"timeline\":[" MSG("$m3", "@bob:example.org", "12", "three") "]}},"
	 "\"extensions\":{\"to_device\":{\"next_batch\":\"td2\",\"events\":[]},"
	  "\"typing\":{\"rooms\":{\"!a:example.org\":{\"type\":\"m.typing\",\"content\":{\"user_ids\":[]}}}}}}";

/* ── Tests ───────────────────────────────────────────────────────────── */

static void
test_request_body(void)
{
	SsFixture f;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(MatrixSlidingSyncList) dms = NULL;
	MatrixSlidingSync *sync;
	JsonObject *all;
	JsonObject *filters;
	JsonObject *extensions;
	JsonArray *required;
	gboolean lazy;
	gboolean me;
	guint i;
	const gchar *spaces[] = { "!space:example.org", "not-a-room", NULL };
	const gchar *types[] = { "", "m.space", NULL };

	setup(&f);
	sync = MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client));
	dms = matrix_sliding_sync_list_new("dms");
	matrix_sliding_sync_list_add_range(dms, 0, 9);
	matrix_sliding_sync_list_set_filter_is_dm(dms, MATRIX_TRISTATE_TRUE);
	matrix_sliding_sync_list_set_filter_is_invite(dms, MATRIX_TRISTATE_FALSE);
	matrix_sliding_sync_list_set_filter_spaces(dms, spaces);
	matrix_sliding_sync_list_set_filter_not_room_types(dms, types);
	matrix_sliding_sync_list_set_timeline_limit(dms, 5000);
	matrix_sliding_sync_add_list(sync, dms);
	matrix_sliding_sync_subscribe_room(sync, "!open:example.org", 30);
	matrix_sliding_sync_subscribe_room(sync, "nonsense", 30);

	body = matrix_sliding_sync_build_request(sync);
	all = json_object_get_object_member(json_object_get_object_member(body, "lists"), "all");
	g_assert_nonnull(all);
	g_assert_cmpint(json_array_get_int_element(json_array_get_array_element(json_object_get_array_member(all, "ranges"),
	                                                                        0), 1), ==, 499);
	required = json_object_get_array_member(all, "required_state");
	lazy = me = FALSE;
	for (i = 0; i < json_array_get_length(required); i++)
	{
		JsonArray *pair;

		pair = json_array_get_array_element(required, i);
		if (g_strcmp0(json_array_get_string_element(pair, 0), "m.room.member") == 0)
		{
			lazy |= g_strcmp0(json_array_get_string_element(pair, 1), "$LAZY") == 0;
			me |= g_strcmp0(json_array_get_string_element(pair, 1), "$ME") == 0;
		}
	}
	g_assert_true(lazy && me);

	/* Filters: tristates, validated spaces, "" -> null room type; the
	 * timeline limit is clamped. */
	filters = json_object_get_object_member(json_object_get_object_member(json_object_get_object_member(body, "lists"),
	                                                                      "dms"), "filters");
	g_assert_true(json_object_get_boolean_member(filters, "is_dm"));
	g_assert_false(json_object_get_boolean_member(filters, "is_invite"));
	g_assert_false(json_object_has_member(filters, "is_encrypted"));
	g_assert_cmpuint(json_array_get_length(json_object_get_array_member(filters, "spaces")), ==, 1);
	g_assert_true(JSON_NODE_HOLDS_NULL(json_array_get_element(json_object_get_array_member(filters, "not_room_types"),
	                                                          0)));
	g_assert_cmpuint(matrix_sliding_sync_list_get_timeline_limit(dms), ==, 1000);

	/* Subscriptions: valid ids only. */
	g_assert_cmpuint(json_object_get_size(json_object_get_object_member(body, "room_subscriptions")), ==, 1);

	/* Extensions: E2EE ones on; thread subscriptions only if advertised. */
	extensions = json_object_get_object_member(body, "extensions");
	g_assert_true(json_object_get_boolean_member(json_object_get_object_member(extensions, "to_device"), "enabled"));
	g_assert_true(json_object_get_boolean_member(json_object_get_object_member(extensions, "e2ee"), "enabled"));
	g_assert_true(json_object_has_member(extensions, "receipts"));
	g_assert_false(json_object_has_member(extensions, "io.element.msc4308.thread_subscriptions"));
	g_assert_false(json_object_has_member(json_object_get_object_member(extensions, "to_device"), "since"));
	/* #831: a batch carries at most this many to-device events. */
	g_assert_cmpint(json_object_get_int_member(json_object_get_object_member(extensions, "to_device"), "limit"), ==,
	                MATRIX_SYNC_MAX_TO_DEVICE);

	g_assert_true(matrix_sliding_sync_remove_list(sync, "dms"));
	g_assert_false(matrix_sliding_sync_remove_list(sync, "dms"));
	teardown(&f);
}

static void
test_process_and_positions(void)
{
	SsFixture f;
	g_autofree gchar *pos = NULL;
	g_autofree gchar *td = NULL;
	g_autoptr(JsonObject) second_body = NULL;
	g_auto(GStrv) typing = NULL;
	MatrixSlidingSync *sync;
	MatrixSlidingSyncList *all;
	MatrixRoom *a;
	MatrixRoom *inv;
	const MockRequest *request;

	setup(&f);
	sync = MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client));
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, initial_response, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, second_response, NULL, NULL);
	f.stop_after = 2;
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	g_assert_cmpuint(f.synced, ==, 2);

	/* E2EE extensions first, validated. */
	g_assert_cmpuint(f.to_device, ==, 1);
	g_assert_false(f.room_seen_before_to_device);
	g_assert_cmpuint(g_strv_length(f.changed), ==, 1);
	g_assert_cmpint(f.otk, ==, 50);

	/* Rooms: joined, invited; never-seen left room and junk skipped. */
	g_assert_cmpuint(g_list_model_get_n_items(matrix_client_get_rooms(f.client)), ==, 2);
	a = matrix_client_get_room(f.client, "!a:example.org");
	inv = matrix_client_get_room(f.client, "!inv:example.org");
	g_assert_nonnull(a);
	g_assert_nonnull(inv);
	g_assert_null(matrix_client_get_room(f.client, "!left:example.org"));
	g_assert_cmpint(matrix_room_get_membership(a), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_cmpint(matrix_room_get_membership(inv), ==, MATRIX_MEMBERSHIP_INVITE);
	g_assert_cmpstr(matrix_room_get_name(a), ==, "Alpha");
	g_assert_cmpstr(matrix_room_get_name(inv), ==, "Invite");
	g_assert_cmpuint(matrix_room_get_joined_member_count(a), ==, 2);
	g_assert_cmpuint(matrix_room_get_notification_count(a), ==, 2);
	g_assert_cmpuint(matrix_room_get_highlight_count(a), ==, 1);

	/* Timeline: the batch, the second batch appended, a gap before. */
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(matrix_room_get_timeline(a))), ==, 3);
	g_assert_true(matrix_timeline_can_paginate_backwards(matrix_room_get_timeline(a)));

	/* Extensions routed: account data (global, room), receipts, typing. */
	g_assert_true(matrix_room_is_direct(a));
	g_assert_true(matrix_room_is_favourite(a));
	g_assert_cmpstr(matrix_room_get_user_receipt(a, "@bob:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$m2");
	typing = matrix_room_get_typing_user_ids(a);
	g_assert_cmpuint(g_strv_length(typing), ==, 0);   /* cleared by the second batch */

	/* Lists: count and the window's rooms (left room not known). */
	all = matrix_sliding_sync_get_list(sync, "all");
	g_assert_cmpuint(matrix_sliding_sync_list_get_count(all), ==, 3);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_sliding_sync_list_get_rooms(all)), ==, 2);
	g_assert_cmpuint(f.lists_updated, ==, 2);

	/* Positions: committed after processing, sent back. */
	g_assert_cmpstr(matrix_sliding_sync_get_pos(sync), ==, "p2");
	pos = matrix_store_get_value(f.store, MATRIX_STORE_KEY_SLIDING_SYNC_POS, NULL);
	td = matrix_store_get_value(f.store, MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE, NULL);
	g_assert_cmpstr(pos, ==, "p2");
	g_assert_cmpstr(td, ==, "td2");
	request = nth_request(f.mock, SS_PATH, 0);
	g_assert_null(strstr(request->query, "pos="));
	g_assert_nonnull(strstr(request->query, "timeout=0"));
	request = nth_request(f.mock, SS_PATH, 1);
	g_assert_nonnull(strstr(request->query, "pos=p1"));
	second_body = parse(request->body);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(
		json_object_get_object_member(second_body, "extensions"), "to_device"), "since"), ==, "td1");
	teardown(&f);
}

static void
test_leave_and_tombstone_filter(void)
{
	SsFixture f;
	MatrixSlidingSyncList *all;

	setup(&f);
	all = matrix_sliding_sync_get_list(MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client)), "all");
	matrix_sliding_sync_list_set_filter_not_tombstoned(all, TRUE);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, initial_response, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200,
		"{\"pos\":\"p2\",\"lists\":{\"all\":{\"count\":2,\"ops\":[{\"op\":\"SYNC\",\"range\":[0,1],"
		 "\"room_ids\":[\"!a:example.org\",\"!inv:example.org\"]}]}},\"rooms\":{"
		 "\"!a:example.org\":{\"timeline\":["
		  EV("m.room.tombstone", "", "$t", "@alice:example.org",
		     "{\"replacement_room\":\"!new:example.org\",\"body\":\"moved\"}") "]},"
		 "\"!inv:example.org\":{\"timeline\":["
		  EV("m.room.member", "@alice:example.org", "$rej", "@alice:example.org", "{\"membership\":\"leave\"}") "]}}}",
		NULL, NULL);
	f.stop_after = 2;
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);

	/* The rejected invite is gone; the tombstoned room is hidden from
	 * the list (but still a room). */
	g_assert_null(matrix_client_get_room(f.client, "!inv:example.org"));
	g_assert_nonnull(matrix_client_get_room(f.client, "!a:example.org"));
	g_assert_cmpuint(g_list_model_get_n_items(matrix_sliding_sync_list_get_rooms(all)), ==, 0);
	g_assert_cmpuint(matrix_sliding_sync_list_get_count(all), ==, 2);
	teardown(&f);
}

static void
test_unknown_pos_resets(void)
{
	SsFixture f;
	g_autoptr(JsonObject) body1 = NULL;
	g_autoptr(JsonObject) body2 = NULL;
	const MockRequest *request;

	setup(&f);
	g_assert_true(matrix_store_set_value(f.store, MATRIX_STORE_KEY_SLIDING_SYNC_POS, "stale", NULL));
	g_assert_true(matrix_store_set_value(f.store, MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE, "td0", NULL));
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 400,
	                             "{\"errcode\":\"M_UNKNOWN_POS\",\"error\":\"Unknown position\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, "{\"pos\":\"fresh\",\"rooms\":{}}", NULL, NULL);
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);

	/* First request resumed; second started over, keeping to-device. */
	request = nth_request(f.mock, SS_PATH, 0);
	g_assert_nonnull(strstr(request->query, "pos=stale"));
	body1 = parse(request->body);
	request = nth_request(f.mock, SS_PATH, 1);
	g_assert_null(strstr(request->query, "pos="));
	body2 = parse(request->body);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(
		json_object_get_object_member(body2, "extensions"), "to_device"), "since"), ==, "td0");
	g_assert_cmpstr(matrix_sliding_sync_get_pos(MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client))), ==,
	                "fresh");
	teardown(&f);
}

/* A position of a release that could store a room's newest events in front
 * of a gap marker is not resumed (they are sent again); the to-device
 * position is another stream and is kept. */
static void
test_old_position_starts_over(void)
{
	SsFixture f;
	g_autoptr(JsonObject) body = NULL;
	const MockRequest *request;

	setup(&f);
	g_assert_true(matrix_store_set_value(f.store, "matrix.sliding_sync.pos", "old", NULL));
	g_assert_true(matrix_store_set_value(f.store, MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE, "td0", NULL));
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, "{\"pos\":\"fresh\",\"rooms\":{}}", NULL, NULL);
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	request = nth_request(f.mock, SS_PATH, 0);
	g_assert_null(strstr(request->query, "pos="));
	body = parse(request->body);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(
		json_object_get_object_member(body, "extensions"), "to_device"), "since"), ==, "td0");
	teardown(&f);
}

/* Holds the first request (a dead path); answers the rest with @answer. */
typedef struct
{
	SoupServerMessage *held;
	guint              seen;
	const gchar       *answer;
} HoldFirst;

static void
hold_first(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	HoldFirst *hold = user_data;

	(void)mock;
	(void)request;
	if (hold->seen++ == 0)
	{
		soup_server_message_pause(msg);
		hold->held = g_object_ref(msg);
		return;
	}
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, hold->answer,
	                                 strlen(hold->answer));
}

/* Lets go of a held request after the test is done with it. */
static void
release_held(
	HoldFirst *hold
){
	if (hold->held == NULL)
		return;
	soup_server_message_set_status(hold->held, 500, NULL);
	soup_server_message_unpause(hold->held);
	g_clear_object(&hold->held);
}

static gboolean
keep_ticking(
	gpointer user_data
){
	(void)user_data;
	return G_SOURCE_CONTINUE;
}

/* Spins until the provider stopped or errored, failing after @seconds. */
static void
run_until_stopped_within(
	SsFixture *f,
	gint64       seconds
){
	gint64 deadline;
	GSource *tick;

	/* A tick wakes the loop, so a request that never ends cannot block
	 * an iteration past the watchdog. */
	tick = g_timeout_source_new(100);
	g_source_set_callback(tick, keep_ticking, NULL, NULL);
	g_source_attach(tick, NULL);
	deadline = g_get_monotonic_time() + seconds * G_USEC_PER_SEC;
	while (matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_STOPPED &&
	       matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_ERROR)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_source_destroy(tick);
	g_source_unref(tick);
}

/*
 * VENTURE #814: a sliding-sync request without a position had no
 * timeout, so a connection that died during the first one waited for
 * ever.  It now has a generous limit (shortened here) and backs off.
 */
static void
test_initial_timeout(void)
{
	SsFixture f;
	HoldFirst hold = { NULL, 0, "{\"pos\":\"p1\"}" };

	setup(&f);
	matrix_sliding_sync_set_initial_timeout_internal(MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client)),
	                                                 200);
	mock_homeserver_add_handler(f.mock, "POST", SS_PATH, hold_first, &hold);
	matrix_client_start_sync(f.client);
	run_until_stopped_within(&f, 10);
	g_assert_cmpuint(f.synced, ==, 1);
	g_assert_cmpuint(hold.seen, ==, 2);
	release_held(&hold);
	teardown(&f);
}

/* Answers the first request, never the second (its connection is dead),
 * and the rest: with an error while @fail, else with @answer. */
typedef struct
{
	SoupServerMessage *held;
	guint              seen;
	guint              fail;
	gchar             *pos;       /* that the last request resumed from */
	gchar             *timeout;   /* how long it lets the server wait for news */
} DeadLine;

static void
dead_line(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	DeadLine *line = user_data;
	GHashTable *query = g_uri_get_query(soup_server_message_get_uri(msg)) != NULL
		? soup_form_decode(g_uri_get_query(soup_server_message_get_uri(msg))) : NULL;
	const gchar *answer;

	(void)mock;
	(void)request;
	g_free(line->pos);
	line->pos = query != NULL ? g_strdup(g_hash_table_lookup(query, "pos")) : NULL;
	g_free(line->timeout);
	line->timeout = query != NULL ? g_strdup(g_hash_table_lookup(query, "timeout")) : NULL;
	g_clear_pointer(&query, g_hash_table_unref);
	line->seen++;
	if (line->seen == 2 && line->fail == 0)
	{
		soup_server_message_pause(msg);
		line->held = g_object_ref(msg);
		return;
	}
	if (line->seen >= 2 && line->seen < 2 + line->fail)
	{
		soup_server_message_set_status(msg, 502, NULL);
		return;
	}
	answer = line->seen == 1 ? "{\"pos\":\"p1\"}" : "{\"pos\":\"p2\"}";
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, answer, strlen(answer));
}

/* Until the server saw @n requests and the client is in @state. */
static void
run_until_seen(
	SsFixture       *f,
	DeadLine        *line,
	guint            n,
	MatrixSyncState  state
){
	gint64 deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	guint tick = g_timeout_add(50, keep_ticking, NULL);

	while (line->seen < n || matrix_client_get_sync_state(f->client) != state)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_source_remove(tick);
}

/* The device slept: the request that waits for news never gets an answer.
 * Woken, the client asks again at once and from the same position (on a
 * connection of its own: /http/renew-connections). */
static void
test_wake_dead_connection(void)
{
	SsFixture f;
	DeadLine line = { NULL, 0, 0, NULL, NULL };

	setup(&f);
	f.stop_after = 2;
	mock_homeserver_add_handler(f.mock, "POST", SS_PATH, dead_line, &line);
	matrix_client_start_sync(f.client);
	run_until_seen(&f, &line, 2, MATRIX_SYNC_STATE_SYNCING);
	g_assert_cmpuint(f.synced, ==, 1);
	g_assert_cmpstr(line.timeout, ==, "30000");
	matrix_client_wake(f.client);
	run_until_stopped_within(&f, 5);
	g_assert_cmpuint(f.synced, ==, 2);
	g_assert_cmpuint(line.seen, ==, 3);
	g_assert_cmpstr(line.pos, ==, "p1");
	g_assert_cmpstr(line.timeout, ==, "0");   /* an answer at once, news or none */
	/* stopped stays stopped */
	matrix_client_wake(f.client);
	g_assert_cmpint(matrix_client_get_sync_state(f.client), ==, MATRIX_SYNC_STATE_STOPPED);
	soup_server_message_set_status(line.held, 500, NULL);
	soup_server_message_unpause(line.held);
	g_clear_object(&line.held);
	g_free(line.pos);
	g_free(line.timeout);
	teardown(&f);
}

/* A wait for the next try ends, and the next failure waits briefly again. */
static void
test_wake_ends_backoff(void)
{
	SsFixture f;
	DeadLine line = { NULL, 0, 1, NULL, NULL };

	setup(&f);
	f.stop_after = 2;
	matrix_sliding_sync_set_backoff_ms(MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client)), 60000);
	mock_homeserver_add_handler(f.mock, "POST", SS_PATH, dead_line, &line);
	matrix_client_start_sync(f.client);
	run_until_seen(&f, &line, 2, MATRIX_SYNC_STATE_BACKOFF);
	matrix_client_wake(f.client);
	run_until_stopped_within(&f, 5);
	g_assert_cmpuint(f.synced, ==, 2);
	g_assert_cmpuint(line.seen, ==, 3);
	g_assert_cmpstr(line.pos, ==, "p1");
	g_assert_cmpstr(line.timeout, ==, "0");
	g_free(line.pos);
	g_free(line.timeout);
	teardown(&f);
}

/* Fails four times, then never answers, fails once more, and answers. */
typedef struct
{
	SoupServerMessage *held;
	guint              seen;
} LongAway;

static void
long_away(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	LongAway *away = user_data;
	const gchar *answer = "{\"pos\":\"p1\"}";

	(void)mock;
	(void)request;
	away->seen++;
	if (away->seen == 5)
	{
		soup_server_message_pause(msg);
		away->held = g_object_ref(msg);
	}
	else if (away->seen < 7)
		soup_server_message_set_status(msg, 502, NULL);
	else
	{
		soup_server_message_set_status(msg, 200, NULL);
		soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, answer, strlen(answer));
	}
}

/* Woken with a request on its way after many failures: should the next one
 * fail too (the network is not quite back), it is made again after the
 * first wait of the schedule, 100 ms, and not after the fifth, 1.6 s. */
static void
test_wake_starts_schedule_over(void)
{
	SsFixture f;
	LongAway away = { NULL, 0 };
	gint64 woken;

	setup(&f);
	f.stop_after = 1;
	matrix_sliding_sync_set_backoff_ms(MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client)), 100);
	mock_homeserver_add_handler(f.mock, "POST", SS_PATH, long_away, &away);
	matrix_client_start_sync(f.client);
	while (away.seen < 5)
		g_main_context_iteration(NULL, TRUE);
	matrix_client_wake(f.client);
	woken = g_get_monotonic_time();
	run_until_stopped_within(&f, 10);
	g_assert_cmpint(g_get_monotonic_time() - woken, <, G_USEC_PER_SEC);
	g_assert_cmpuint(f.synced, ==, 1);
	g_assert_cmpuint(away.seen, ==, 7);
	soup_server_message_set_status(away.held, 500, NULL);
	soup_server_message_unpause(away.held);
	g_clear_object(&away.held);
	teardown(&f);
}

static void
test_malformed_not_committed(void)
{
	SsFixture f;
	g_autofree gchar *pos = NULL;
	MatrixSlidingSync *sync;

	setup(&f);
	sync = MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client));
	/* No pos, then a hostile to-device token: both refused, nothing
	 * committed; then a good batch. */
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, "{\"rooms\":{}}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200,
	                             "{\"pos\":\"p1\",\"extensions\":{\"to_device\":{\"next_batch\":\"bad\\ntoken\"}}}",
	                             NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, "{\"pos\":\"p9\"}", NULL, NULL);
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	g_assert_cmpuint(mock_homeserver_count(f.mock, SS_PATH), ==, 3);
	g_assert_null(matrix_sliding_sync_get_last_error(sync));
	pos = matrix_store_get_value(f.store, MATRIX_STORE_KEY_SLIDING_SYNC_POS, NULL);
	g_assert_cmpstr(pos, ==, "p9");
	teardown(&f);
}

static void
on_invalidated(
	MatrixClient *client,
	gboolean      soft,
	gpointer      user_data
){
	(*(guint *)user_data)++;
}

static void
test_invalid_token_stops(void)
{
	SsFixture f;
	guint invalidated;

	invalidated = 0;
	setup(&f);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"nope\"}", NULL, NULL);
	g_signal_connect(f.client, "session-invalidated", G_CALLBACK(on_invalidated), &invalidated);
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	/* The client reacts to the dead token: sync stops, the application
	 * is told; nothing was committed. */
	g_assert_cmpuint(invalidated, ==, 1);
	g_assert_cmpuint(mock_homeserver_count(f.mock, SS_PATH), ==, 1);
	g_assert_null(matrix_store_get_value(f.store, MATRIX_STORE_KEY_SLIDING_SYNC_POS, NULL));
	teardown(&f);
}

static void
count_notify(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	(*(guint *)user_data)++;
}

static void
test_mode_selection(void)
{
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(MatrixServerInfo) info = NULL;
	g_autoptr(MatrixServerInfo) plain = NULL;
	g_autoptr(JsonNode) versions = NULL;
	g_autoptr(JsonNode) old_versions = NULL;
	guint changes;

	http = matrix_http_new("https://example.org", FALSE, NULL);
	client = matrix_client_new(http, NULL, NULL);
	changes = 0;
	g_signal_connect(client, "notify::sync-provider", G_CALLBACK(count_notify), &changes);

	/* Auto without server info: sync v2. */
	g_assert_cmpint(matrix_client_get_sync_mode(client), ==, MATRIX_SYNC_MODE_AUTO);
	g_assert_true(MATRIX_IS_SYNC_V2(matrix_client_get_sync_provider(client)));

	/* A server advertising MSC4186: sliding sync. */
	versions = json_from_string("{\"versions\":[\"v1.12\"],\"unstable_features\":"
	                            "{\"org.matrix.simplified_msc3575\":true}}", NULL);
	info = matrix_server_info_new_from_versions("https://example.org", versions, NULL);
	matrix_client_set_server_info(client, info);
	g_assert_true(MATRIX_IS_SLIDING_SYNC(matrix_client_get_sync_provider(client)));
	g_assert_cmpuint(changes, ==, 1);

	/* Forced v2, then forced sliding even without the feature. */
	matrix_client_set_sync_mode(client, MATRIX_SYNC_MODE_V2);
	g_assert_true(MATRIX_IS_SYNC_V2(matrix_client_get_sync_provider(client)));
	old_versions = json_from_string("{\"versions\":[\"v1.12\"]}", NULL);
	plain = matrix_server_info_new_from_versions("https://example.org", old_versions, NULL);
	matrix_client_set_server_info(client, plain);
	matrix_client_set_sync_mode(client, MATRIX_SYNC_MODE_SLIDING);
	g_assert_true(MATRIX_IS_SLIDING_SYNC(matrix_client_get_sync_provider(client)));
	matrix_client_set_sync_mode(client, MATRIX_SYNC_MODE_AUTO);
	g_assert_true(MATRIX_IS_SYNC_V2(matrix_client_get_sync_provider(client)));
	g_assert_cmpuint(changes, ==, 4);
}

/* ── E2EE over sliding sync (stateful mock homeserver) ───────────────── */

typedef struct
{
	MockE2ee *server;
	guint     pos;
} SlidingServer;

/* Serves POST .../simplified_msc3575/sync from the mock-e2ee state, for
 * the calling device: to-device inbox, device lists, key counts and the
 * new timeline events of its rooms, in sliding sync shape. */
static void
h_sliding_sync(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	SlidingServer *ss;
	MockE2ee *server;
	g_autoptr(JsonObject) response = NULL;
	g_autofree gchar *pos = NULL;
	const gchar *pair;
	JsonObject *extensions;
	JsonObject *to_device;
	JsonObject *e2ee;
	JsonObject *lists;
	JsonObject *counts;
	JsonObject *rooms;
	JsonArray *changed;
	GList *names;
	GList *l;

	ss = user_data;
	server = ss->server;
	pair = e2ee_caller(server, request);
	g_assert_nonnull(pair);
	response = json_object_new();
	pos = g_strdup_printf("pos%u", ++ss->pos);
	json_object_set_string_member(response, "pos", pos);
	extensions = json_object_new();

	to_device = json_object_new();
	json_object_set_string_member(to_device, "next_batch", pos);
	json_object_set_array_member(to_device, "events", json_object_has_member(server->inbox, pair)
	                             ? json_array_ref(json_object_get_array_member(server->inbox, pair)) : json_array_new());
	json_object_remove_member(server->inbox, pair);
	json_object_set_object_member(extensions, "to_device", to_device);

	e2ee = json_object_new();
	lists = json_object_new();
	changed = json_array_new();
	if (json_object_has_member(server->changed, pair))
	{
		GList *users;
		GList *u;

		users = json_object_get_members(json_object_get_object_member(server->changed, pair));
		for (u = users; u != NULL; u = u->next)
			json_array_add_string_element(changed, u->data);
		g_list_free(users);
		json_object_remove_member(server->changed, pair);
	}
	json_object_set_array_member(lists, "changed", changed);
	json_object_set_object_member(e2ee, "device_lists", lists);
	counts = json_object_new();
	json_object_set_int_member(counts, "signed_curve25519", json_object_has_member(server->otks, pair)
	                           ? json_object_get_size(json_object_get_object_member(server->otks, pair)) : 0);
	json_object_set_object_member(e2ee, "device_one_time_keys_count", counts);
	json_object_set_array_member(e2ee, "device_unused_fallback_key_types", json_array_new());
	json_object_set_object_member(extensions, "e2ee", e2ee);
	json_object_set_object_member(response, "extensions", extensions);

	rooms = json_object_new();
	names = json_object_get_members(server->rooms);
	for (l = names; l != NULL; l = l->next)
	{
		g_autofree gchar *cursor_key = NULL;
		JsonObject *room;
		JsonArray *events;
		JsonArray *timeline;
		JsonObject *entry;
		gint64 from;
		guint i;

		room = json_object_get_object_member(server->rooms, l->data);
		events = e2ee_array(room, "events");
		cursor_key = g_strconcat(pair, "|", (const gchar *)l->data, NULL);
		from = json_object_has_member(server->cursors, cursor_key)
		       ? json_object_get_int_member(server->cursors, cursor_key) : 0;
		if ((guint)from >= json_array_get_length(events))
			continue;
		timeline = json_array_new();
		for (i = (guint)from; i < json_array_get_length(events); i++)
			json_array_add_object_element(timeline, e2ee_copy(json_array_get_object_element(events, i)));
		json_object_set_int_member(server->cursors, cursor_key, json_array_get_length(events));
		entry = json_object_new();
		json_object_set_array_member(entry, "timeline", timeline);
		json_object_set_object_member(rooms, l->data, entry);
	}
	g_list_free(names);
	json_object_set_object_member(response, "rooms", rooms);
	e2ee_reply(msg, 200, response);
}

static void
stop_on_synced(
	MatrixSyncProvider *provider,
	gboolean            initial,
	gpointer            user_data
){
	(*(guint *)user_data)++;
	matrix_sync_provider_stop(provider);
}

/* Runs one sliding sync round on @device's real provider. */
static void
sliding_round(
	E2eeDevice *device
){
	MatrixSyncProvider *provider;
	gint64 deadline;
	guint synced;
	gulong id;

	provider = matrix_client_get_sync_provider(device->client);
	g_assert_true(MATRIX_IS_SLIDING_SYNC(provider));
	synced = 0;
	id = g_signal_connect(provider, "synced", G_CALLBACK(stop_on_synced), &synced);
	matrix_sync_provider_start(provider);
	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_sync_provider_get_state(provider) != MATRIX_SYNC_STATE_STOPPED)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_signal_handler_disconnect(provider, id);
	g_assert_cmpuint(synced, ==, 1);
	e2ee_settle_one(device);
}

static void
test_e2ee_over_sliding_sync(void)
{
	static const gchar *const members[] = { E2EE_USER_A, E2EE_USER_B, NULL };
	SlidingServer ss;
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(MatrixEvent) last = NULL;
	g_autoptr(GError) error = NULL;
	MatrixTimeline *timeline;
	MatrixEvent *decrypted;
	gint64 deadline;

	server = mock_e2ee_new();
	ss.server = server;
	ss.pos = 0;
	mock_homeserver_add_handler(server->mock, "POST", SS_PATH, h_sliding_sync, &ss);
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(server, E2EE_ROOM, members);

	/* Bob switches to sliding sync after his machine started: the machine
	 * must follow the provider change. */
	matrix_client_set_sync_mode(bob->client, MATRIX_SYNC_MODE_SLIDING);
	e2ee_sync(alice);
	sliding_round(bob);
	e2ee_settle(alice, bob, NULL);
	e2ee_trust(alice, bob);
	e2ee_trust(bob, alice);

	/* Alice sends; bob receives the room key and the message via sliding
	 * sync (to-device before the timeline) and decrypts it. */
	echo = matrix_room_send_text(matrix_client_get_room(alice->client, E2EE_ROOM), "over sliding sync", NULL, &error);
	g_assert_no_error(error);
	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_event_get_send_state(echo) != MATRIX_SEND_STATE_SENT)
	{
		g_assert_cmpint(matrix_event_get_send_state(echo), !=, MATRIX_SEND_STATE_FAILED);
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	e2ee_settle(alice, bob, NULL);
	sliding_round(bob);
	e2ee_settle(alice, bob, NULL);

	timeline = matrix_room_get_timeline(matrix_client_get_room(bob->client, E2EE_ROOM));
	last = g_list_model_get_item(G_LIST_MODEL(timeline), g_list_model_get_n_items(G_LIST_MODEL(timeline)) - 1);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(last));
	decrypted = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(last));
	g_assert_nonnull(decrypted);
	g_assert_cmpstr(json_object_get_string_member(matrix_event_get_content(decrypted), "body"), ==,
	                "over sliding sync");
	g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(last)), ==,
	                MATRIX_EVENT_VERIFICATION_VERIFIED);

	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/sliding-sync/request-body", test_request_body);
	g_test_add_func("/sliding-sync/process-and-positions", test_process_and_positions);
	g_test_add_func("/sliding-sync/leave-and-tombstone-filter", test_leave_and_tombstone_filter);
	g_test_add_func("/sliding-sync/unknown-pos-resets", test_unknown_pos_resets);
	g_test_add_func("/sliding-sync/old-position-starts-over", test_old_position_starts_over);
	g_test_add_func("/sliding-sync/malformed-not-committed", test_malformed_not_committed);
	g_test_add_func("/sliding-sync/initial-timeout", test_initial_timeout);
	g_test_add_func("/sliding-sync/wake-dead-connection", test_wake_dead_connection);
	g_test_add_func("/sliding-sync/wake-ends-backoff", test_wake_ends_backoff);
	g_test_add_func("/sliding-sync/wake-starts-schedule-over", test_wake_starts_schedule_over);
	g_test_add_func("/sliding-sync/invalid-token-stops", test_invalid_token_stops);
	g_test_add_func("/sliding-sync/mode-selection", test_mode_selection);
	g_test_add_func("/sliding-sync/e2ee", test_e2ee_over_sliding_sync);
	return g_test_run();
}
