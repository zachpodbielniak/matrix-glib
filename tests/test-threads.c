/* test-threads.c - threads, /threads, /relations, /context, threaded unread counts
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"

#include <string.h>

#define ROOM "!r:example.org"
#define ME   "@alice:example.org"

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
	MatrixRoom     *room;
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

#define MEMBER(user, id) \
	"{\"type\":\"m.room.member\",\"state_key\":\"" user "\",\"event_id\":\"" id "\",\"sender\":\"" user "\"," \
	"\"origin_server_ts\":1,\"content\":{\"membership\":\"join\"}}"
#define TEXT(id, sender, ts, body) \
	"{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":" ts "," \
	"\"content\":{\"msgtype\":\"m.text\",\"body\":\"" body "\"}}"
#define REPLY(id, sender, ts, root) \
	"{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":" ts "," \
	"\"content\":{\"msgtype\":\"m.text\",\"body\":\"r\",\"m.relates_to\":{\"rel_type\":\"m.thread\"," \
	"\"event_id\":\"" root "\",\"is_falling_back\":true,\"m.in_reply_to\":{\"event_id\":\"" root "\"}}}}"
#define ROOT_WITH_SUMMARY \
	"{\"type\":\"m.room.message\",\"event_id\":\"$root\",\"sender\":\"@bob:example.org\",\"origin_server_ts\":10," \
	"\"content\":{\"msgtype\":\"m.text\",\"body\":\"root\"},\"unsigned\":{\"m.relations\":{\"m.thread\":{" \
	"\"count\":5,\"current_user_participated\":false,\"latest_event\":" REPLY("$t9", "@bob:example.org", "90", "$root") \
	"}}}}"

static void
setup(
	Fixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;

	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	f->client = matrix_client_new(http, NULL, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), ME, "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	feed(f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":[" MEMBER(ME, "$m1") ","
	        MEMBER("@bob:example.org", "$m2") "]},\"timeline\":{\"events\":[" ROOT_WITH_SUMMARY ","
	        REPLY("$t1", "@bob:example.org", "20", "$root") "," REPLY("$t2", ME, "30", "$root") ","
	        TEXT("$x", "@bob:example.org", "40", "unrelated") "]},"
	        "\"unread_thread_notifications\":{\"$root\":{\"notification_count\":3,\"highlight_count\":1},"
	        "\"not-an-event\":{\"notification_count\":9}}}}}}");
	f->room = matrix_client_get_room(f->client, ROOM);
	g_assert_nonnull(f->room);
}

static void
teardown(
	Fixture *f
){
	g_clear_object(&f->client);
	mock_homeserver_free(f->mock);
}

static void
test_thread_model(void)
{
	Fixture f;
	MatrixThread *thread;
	MatrixEvent *latest;
	guint n;
	guint h;

	setup(&f);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_room_get_threads(f.room)), ==, 1);
	thread = matrix_room_get_thread(f.room, "$root");
	g_assert_nonnull(thread);
	g_assert_true(thread == g_list_model_get_item(matrix_room_get_threads(f.room), 0));
	g_object_unref(thread);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(thread)), ==, 2);
	g_assert_cmpstr(matrix_event_get_event_id(matrix_thread_get_root_event(thread)), ==, "$root");
	g_assert_cmpuint(matrix_thread_get_count(thread), ==, 5);
	g_assert_true(matrix_thread_get_participated(thread));   /* alice replied */
	latest = matrix_thread_get_latest_event(thread);
	g_assert_cmpstr(matrix_event_get_event_id(latest), ==, "$t9");   /* the summary's, newer */
	g_assert_true(matrix_thread_get_room(thread) == f.room);

	/* Server-side per-thread counts (unencrypted room). */
	matrix_thread_get_unread_counts(thread, &n, &h);
	g_assert_cmpuint(n, ==, 3);
	g_assert_cmpuint(h, ==, 1);
	matrix_room_get_thread_notification_counts(f.room, "not-an-event", &n, NULL);
	g_assert_cmpuint(n, ==, 0);

	/* A live reply lands in the thread; an invalid root id is refused. */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         REPLY("$t10", "@bob:example.org", "100", "$root") "]}}}}}");
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(thread)), ==, 3);
	g_assert_cmpstr(matrix_event_get_event_id(matrix_thread_get_latest_event(thread)), ==, "$t10");
	g_assert_null(matrix_room_get_thread(f.room, "nope"));
	teardown(&f);
}

static void
test_thread_send_fallback(void)
{
	Fixture f;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(MatrixEvent) explicit_reply = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *relates;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/send/*", 200,
	                             "{\"event_id\":\"$sent\"}", NULL, NULL);

	/* No explicit reply: the fallback points at the newest thread event. */
	echo = matrix_room_send_thread_reply(f.room, "$root", NULL, "hi", NULL, &error);
	g_assert_no_error(error);
	relates = json_object_get_object_member(matrix_event_get_content(echo), "m.relates_to");
	g_assert_cmpstr(json_object_get_string_member(relates, "rel_type"), ==, "m.thread");
	g_assert_cmpstr(json_object_get_string_member(relates, "event_id"), ==, "$root");
	g_assert_true(json_object_get_boolean_member(relates, "is_falling_back"));
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(relates, "m.in_reply_to"), "event_id"),
	                ==, "$t9");

	/* An explicit reply is a real reply, not a fallback. */
	explicit_reply = matrix_room_send_thread_reply(f.room, "$root", "$t1", "re", NULL, &error);
	g_assert_no_error(error);
	relates = json_object_get_object_member(matrix_event_get_content(explicit_reply), "m.relates_to");
	g_assert_false(json_object_get_boolean_member(relates, "is_falling_back"));
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(relates, "m.in_reply_to"), "event_id"),
	                ==, "$t1");
	teardown(&f);
}

static void
test_thread_paginate(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	MatrixThread *thread;
	g_autoptr(MatrixEvent) first = NULL;
	const MockRequest *request;

	setup(&f);
	thread = matrix_room_get_thread(f.room, "$root");
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v1/rooms/" ROOM "/relations/$root/m.thread", 200,
		"{\"chunk\":[" REPLY("$t0b", "@bob:example.org", "15", "$root") "," REPLY("$t0a", "@bob:example.org", "12", "$root")
		",{\"bad\":1}," REPLY("$other", "@bob:example.org", "13", "$elsewhere") "],\"next_batch\":\"older\"}",
		NULL, NULL);
	result = NULL;
	g_assert_true(matrix_thread_can_paginate(thread));
	matrix_thread_paginate_async(thread, 2, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_thread_paginate_finish(thread, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, "/_matrix/client/v1/rooms/" ROOM "/relations/$root/m.thread");
	g_assert_nonnull(strstr(request->query, "dir=b"));
	g_assert_nonnull(strstr(request->query, "limit=2"));

	/* Older replies inserted in order before the loaded ones; replies of
	 * another thread ignored. */
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(thread)), ==, 4);
	first = g_list_model_get_item(G_LIST_MODEL(thread), 0);
	g_assert_cmpstr(matrix_event_get_event_id(first), ==, "$t0a");
	g_assert_true(matrix_thread_can_paginate(thread));

	/* The last page ends pagination. */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v1/rooms/" ROOM "/relations/$root/m.thread", 200,
	                             "{\"chunk\":[]}", NULL, NULL);
	matrix_thread_paginate_async(thread, 0, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_thread_paginate_finish(thread, result, &error));
	g_clear_object(&result);
	g_assert_nonnull(strstr(mock_homeserver_last(f.mock, NULL)->query, "from=older"));
	g_assert_false(matrix_thread_can_paginate(thread));
	matrix_thread_paginate_async(thread, 0, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_thread_paginate_finish(thread, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_object(&result);
	teardown(&f);
}

static void
test_list_threads(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GListModel) threads = NULL;
	g_autoptr(MatrixThread) second = NULL;
	g_autofree gchar *next = NULL;

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v1/rooms/" ROOM "/threads", 200,
		"{\"chunk\":[" ROOT_WITH_SUMMARY ","
		 "{\"type\":\"m.room.message\",\"event_id\":\"$root2\",\"sender\":\"" ME "\",\"origin_server_ts\":50,"
		 "\"content\":{\"msgtype\":\"m.text\",\"body\":\"mine\"},\"unsigned\":{\"m.relations\":{\"m.thread\":"
		 "{\"count\":1,\"current_user_participated\":true}}}},{\"not\":\"an event\"}],\"next_batch\":\"page2\"}",
		NULL, NULL);
	result = NULL;
	matrix_room_list_threads_async(f.room, MATRIX_THREAD_INCLUDE_PARTICIPATED, NULL, 10, NULL, mock_store_result,
	                               &result);
	mock_await(&result);
	threads = matrix_room_list_threads_finish(f.room, result, &next, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_nonnull(strstr(mock_homeserver_last(f.mock, NULL)->query, "include=participated"));
	g_assert_cmpstr(next, ==, "page2");
	g_assert_cmpuint(g_list_model_get_n_items(threads), ==, 2);

	/* The room's own thread objects, updated. */
	g_assert_true(g_list_model_get_item(threads, 0) == (gpointer)matrix_room_get_thread(f.room, "$root"));
	g_object_unref(matrix_room_get_thread(f.room, "$root"));
	second = g_list_model_get_item(threads, 1);
	g_assert_true(matrix_thread_get_participated(second));
	g_assert_cmpuint(matrix_thread_get_count(second), ==, 1);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_room_get_threads(f.room)), ==, 2);
	teardown(&f);
}

static void
test_relations(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GListModel) events = NULL;
	g_autoptr(MatrixEvent) first = NULL;
	g_autofree gchar *next = NULL;
	const MockRequest *request;
	guint before;

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET",
		"/_matrix/client/v1/rooms/" ROOM "/relations/$x/m.annotation/m.reaction", 200,
		"{\"chunk\":[{\"type\":\"m.reaction\",\"event_id\":\"$re2\",\"sender\":\"@bob:example.org\","
		"\"origin_server_ts\":3,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$x\","
		"\"key\":\"b\"}}},{\"type\":\"m.reaction\",\"event_id\":\"$re1\",\"sender\":\"@bob:example.org\","
		"\"origin_server_ts\":2,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$x\","
		"\"key\":\"a\"}}}],\"next_batch\":\"n\\u0001bad\"}", NULL, NULL);
	result = NULL;
	matrix_room_get_relations_async(f.room, "$x", "m.annotation", "m.reaction", NULL, 0, TRUE, NULL,
	                                mock_store_result, &result);
	mock_await(&result);
	events = matrix_room_get_relations_finish(f.room, result, &next, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, NULL);
	g_assert_nonnull(strstr(request->query, "recurse=true"));
	g_assert_cmpuint(g_list_model_get_n_items(events), ==, 2);
	first = g_list_model_get_item(events, 0);
	g_assert_cmpstr(matrix_event_get_event_id(first), ==, "$re1");   /* oldest first */
	g_assert_null(next);   /* control characters in the token: dropped */

	/* Negative: no request for invalid arguments. */
	before = mock_homeserver_count(f.mock, NULL);
	matrix_room_get_relations_async(f.room, "$x", "m/thread", NULL, NULL, 0, FALSE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_room_get_relations_finish(f.room, result, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_room_get_relations_async(f.room, "$x", NULL, "m.reaction", NULL, 0, FALSE, NULL, mock_store_result,
	                                &result);
	mock_await(&result);
	g_assert_null(matrix_room_get_relations_finish(f.room, result, NULL, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_room_get_relations_async(f.room, "x", NULL, NULL, NULL, 0, FALSE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_room_get_relations_finish(f.room, result, NULL, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);
	teardown(&f);
}

static void
test_context(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GListModel) events = NULL;
	g_autoptr(MatrixEvent) at = NULL;
	g_autoptr(MatrixEvent) oldest = NULL;
	g_autofree gchar *start = NULL;
	g_autofree gchar *end = NULL;
	guint position;

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/rooms/" ROOM "/context/$target", 200,
		"{\"event\":" TEXT("$target", "@bob:example.org", "50", "here") ","
		"\"events_before\":[" TEXT("$b2", "@bob:example.org", "40", "b2") "," TEXT("$b1", "@bob:example.org", "30", "b1")
		"],\"events_after\":[" TEXT("$a1", "@bob:example.org", "60", "a1") "],\"start\":\"s\",\"end\":\"e\","
		"\"state\":[]}", NULL, NULL);
	result = NULL;
	matrix_room_get_event_context_async(f.room, "$target", 5, NULL, mock_store_result, &result);
	mock_await(&result);
	events = matrix_room_get_event_context_finish(f.room, result, &position, &start, &end, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpuint(g_list_model_get_n_items(events), ==, 4);
	g_assert_cmpuint(position, ==, 2);
	at = g_list_model_get_item(events, position);
	oldest = g_list_model_get_item(events, 0);
	g_assert_cmpstr(matrix_event_get_event_id(at), ==, "$target");
	g_assert_cmpstr(matrix_event_get_event_id(oldest), ==, "$b1");
	g_assert_cmpstr(start, ==, "s");
	g_assert_cmpstr(end, ==, "e");
	g_assert_nonnull(strstr(mock_homeserver_last(f.mock, NULL)->query, "limit=5"));

	/* A response without the event is a protocol error. */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/rooms/" ROOM "/context/$target", 200,
	                             "{\"events_before\":[]}", NULL, NULL);
	matrix_room_get_event_context_async(f.room, "$target", 0, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_room_get_event_context_finish(f.room, result, NULL, NULL, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_object(&result);
	teardown(&f);
}

/* Files a reply to @root with @id and @ts straight into the room's threads. */
static void
note_reply(
	Fixture     *f,
	const gchar *id,
	gint64       ts,
	const gchar *root,
	gboolean     live
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(GError) error = NULL;

	json = g_strdup_printf("{\"type\":\"m.room.message\",\"event_id\":\"%s\",\"sender\":\"@bob:example.org\","
	                       "\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"msgtype\":\"m.text\",\"body\":\"r\","
	                       "\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"%s\"}}}", id, ts, root);
	node = json_from_string(json, &error);
	g_assert_no_error(error);
	event = matrix_event_new_from_json(node, ROOM, &error);
	g_assert_no_error(error);
	matrix_room_note_thread_event_internal(f->room, event, live);
}

/*
 * VENTURE #817: once a thread held MATRIX_THREAD_MAX_REPLIES replies, or
 * a room that many threads, everything new was refused for good -- the
 * newest replies and new threads were the ones lost.  Full, the cap keeps
 * the newest: the oldest reply and the quietest thread make room, and an
 * older back-paginated reply is the one dropped.
 */
static void
test_thread_caps_keep_newest(void)
{
	Fixture f;
	MatrixThread *thread;
	GHashTable *threads;
	gchar id[64];
	guint i;

	setup(&f);
	thread = matrix_room_get_thread(f.room, "$root");
	g_assert_nonnull(thread);
	/* $t1 and $t2 are loaded; fill to the cap with live replies. */
	for (i = 2; i < MATRIX_THREAD_MAX_REPLIES; i++)
	{
		g_snprintf(id, sizeof id, "$f%u", i);
		note_reply(&f, id, 1000 + (gint64)i, "$root", TRUE);
	}
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(thread)), ==, MATRIX_THREAD_MAX_REPLIES);

	/* A new live reply is kept; the oldest ($t1) makes room. */
	note_reply(&f, "$newest", 10000000, "$root", TRUE);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(thread)), ==, MATRIX_THREAD_MAX_REPLIES);
	g_assert_cmpstr(matrix_event_get_event_id(matrix_thread_get_latest_event(thread)), ==, "$newest");
	{
		g_autoptr(MatrixEvent) first = g_list_model_get_item(G_LIST_MODEL(thread), 0);

		g_assert_cmpstr(matrix_event_get_event_id(first), ==, "$t2");
	}

	/* An older page than anything kept is dropped, not the newest. */
	note_reply(&f, "$ancient", 5, "$root", FALSE);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(thread)), ==, MATRIX_THREAD_MAX_REPLIES);
	g_assert_cmpstr(matrix_event_get_event_id(matrix_thread_get_latest_event(thread)), ==, "$newest");

	/* Fill the room's thread table; $root is the busiest. */
	for (i = 1; i < MATRIX_THREAD_MAX_REPLIES; i++)
	{
		gchar root_id[64];

		g_snprintf(root_id, sizeof root_id, "$r%u", i);
		g_snprintf(id, sizeof id, "$rr%u", i);
		note_reply(&f, id, 100 + (gint64)i, root_id, TRUE);
	}
	g_assert_cmpuint(g_list_model_get_n_items(matrix_room_get_threads(f.room)), ==, MATRIX_THREAD_MAX_REPLIES);

	/* A new thread is filed; the quietest ($r1) is the one evicted. */
	note_reply(&f, "$fr", 20000000, "$fresh", TRUE);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_room_get_threads(f.room)), ==, MATRIX_THREAD_MAX_REPLIES);
	/* Looked up in the table: matrix_room_get_thread() would create one. */
	threads = matrix_room_get_thread_table_internal(f.room);
	g_assert_nonnull(g_hash_table_lookup(threads, "$fresh"));
	g_assert_null(g_hash_table_lookup(threads, "$r1"));
	g_assert_nonnull(g_hash_table_lookup(threads, "$root"));
	teardown(&f);
}

/* receipts-changed: the thread's count as a handler sees it */
static void
on_receipts_seen(
	MatrixRoom *room,
	gpointer    user_data
){
	matrix_room_get_thread_notification_counts(room, "$root", (guint *)user_data, NULL);
}

/* Sends a threaded receipt on @event_id in the thread at @root. */
static void
thread_receipt(
	Fixture     *f,
	const gchar *event_id,
	const gchar *root
){
	g_autofree gchar *path = NULL;
	g_autoptr(GError) error = NULL;
	GAsyncResult *result;

	path = g_strdup_printf("/_matrix/client/v3/rooms/" ROOM "/receipt/m.read/%s", event_id);
	mock_homeserver_add_response(f->mock, "POST", path, 200, "{}", NULL, NULL);
	result = NULL;
	matrix_room_send_read_receipt_async(f->room, event_id, MATRIX_RECEIPT_TYPE_READ, root, NULL,
	                                    mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_send_read_receipt_finish(f->room, result, &error));
	g_assert_no_error(error);
	g_object_unref(result);
}

#define THREAD_COUNTS(n) \
	"{\"rooms\":{\"join\":{\"" ROOM "\":{\"unread_notifications\":{\"notification_count\":0," \
	"\"highlight_count\":0},\"unread_thread_notifications\":{\"$root\":{\"notification_count\":" n "}}}}}}"

/*
 * The server lists only threads with notifications and leaves the object
 * out when none has: a room entry that carries the room's counts
 * replaces every thread's, so a thread read (here or on another device)
 * is not kept unread by its last nonzero count.  A threaded receipt on
 * the thread's newest reply clears it at once, even when only the
 * bundled summary holds that reply.
 */
static void
test_thread_counts_follow_server(void)
{
	Fixture f;
	guint n;

	setup(&f);
	matrix_room_get_thread_notification_counts(f.room, "$root", &n, NULL);
	g_assert_cmpuint(n, ==, 3);

	/* an entry without counts (a timeline only) keeps them */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         TEXT("$y", "@bob:example.org", "50", "more") "]}}}}}");
	matrix_room_get_thread_notification_counts(f.room, "$root", &n, NULL);
	g_assert_cmpuint(n, ==, 3);

	/* the room's counts without the thread: it was read */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"unread_notifications\":{\"notification_count\":0,"
	         "\"highlight_count\":0}}}}}");
	matrix_room_get_thread_notification_counts(f.room, "$root", &n, NULL);
	g_assert_cmpuint(n, ==, 0);

	/* malformed thread counts (not an object) clear them too */
	feed(&f, THREAD_COUNTS("2"));
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"unread_notifications\":{\"notification_count\":0},"
	         "\"unread_thread_notifications\":[1,2]}}}}");
	matrix_room_get_thread_notification_counts(f.room, "$root", &n, NULL);
	g_assert_cmpuint(n, ==, 0);

	/* a receipt on an older reply the timeline does not hold: the
	 * server decides */
	feed(&f, THREAD_COUNTS("2"));
	thread_receipt(&f, "$old", "$root");
	matrix_room_get_thread_notification_counts(f.room, "$root", &n, NULL);
	g_assert_cmpuint(n, ==, 2);

	/* on the newest reply, known from the summary only ($t9): read, and
	 * a receipts-changed handler already sees it read */
	{
		guint seen = 99;
		gulong id;

		id = g_signal_connect(f.room, "receipts-changed", G_CALLBACK(on_receipts_seen), &seen);
		thread_receipt(&f, "$t9", "$root");
		g_signal_handler_disconnect(f.room, id);
		g_assert_cmpuint(seen, ==, 0);
	}
	matrix_room_get_thread_notification_counts(f.room, "$root", &n, NULL);
	g_assert_cmpuint(n, ==, 0);

	/* a thread receipt is not undone by a later main-timeline message:
	 * it never covered the main timeline */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         REPLY("$t11", "@bob:example.org", "110", "$root") ","
	         TEXT("$z", "@bob:example.org", "120", "main") "]},"
	         "\"unread_notifications\":{\"notification_count\":1,\"highlight_count\":0},"
	         "\"unread_thread_notifications\":{\"$root\":{\"notification_count\":1}}}}}}");
	thread_receipt(&f, "$t11", "$root");
	matrix_room_get_thread_notification_counts(f.room, "$root", &n, NULL);
	g_assert_cmpuint(n, ==, 0);
	g_assert_cmpuint(matrix_room_get_notification_count(f.room), ==, 1);
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/threads/model", test_thread_model);
	g_test_add_func("/threads/send-fallback", test_thread_send_fallback);
	g_test_add_func("/threads/paginate", test_thread_paginate);
	g_test_add_func("/threads/list", test_list_threads);
	g_test_add_func("/threads/relations", test_relations);
	g_test_add_func("/threads/context", test_context);
	g_test_add_func("/threads/caps-keep-newest", test_thread_caps_keep_newest);
	g_test_add_func("/threads/counts-follow-server", test_thread_counts_follow_server);
	return g_test_run();
}
