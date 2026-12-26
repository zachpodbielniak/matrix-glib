/* test-event-index.c - the event index: rows, queries, both stores, the client's policy
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "store/matrix-event-index-worker-private.h"

#include <string.h>
#include <glib/gstdio.h>

#define ROOM  "!r:example.org"
#define ROOM2 "!two:example.org"

/* Values shaped like SQL injection: data, stored and matched verbatim. */
#define EVIL_ROOM "!r'; DROP TABLE event_index; --:example.org"
#define EVIL_TEXT "%' OR 1=1 --"

/* ── Store helpers ───────────────────────────────────────────────────── */

typedef struct
{
	gchar       *dir;    /* the SQL store's temporary directory, or NULL */
	gchar       *path;
	MatrixStore *store;
} StoreFixture;

static GBytes *
test_key(void)
{
	guint8 key[MATRIX_STORE_KEY_LEN];

	memset(key, 0x5a, sizeof(key));
	return matrix_secure_bytes_new(key, sizeof(key));
}

static void
open_sql(
	StoreFixture *f
){
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;

	key = test_key();
	f->store = MATRIX_STORE(matrix_store_sql_new(f->path, key, &error));
	g_assert_no_error(error);
	g_assert_nonnull(f->store);
}

static void
store_setup(
	StoreFixture *f,
	gboolean      sql
){
	memset(f, 0, sizeof(*f));
	if (!sql)
	{
		f->store = MATRIX_STORE(matrix_store_memory_new());
		return;
	}
	f->dir = g_dir_make_tmp("matrix-index-XXXXXX", NULL);
	g_assert_nonnull(f->dir);
	f->path = g_build_filename(f->dir, "state", "store.db", NULL);
	open_sql(f);
}

static void
store_teardown(
	StoreFixture *f
){
	g_clear_object(&f->store);
	if (f->dir != NULL)
	{
		g_autofree gchar *state = g_path_get_dirname(f->path);

		g_autofree gchar *wal = g_strconcat(f->path, "-wal", NULL);
		g_autofree gchar *shm = g_strconcat(f->path, "-shm", NULL);

		g_remove(f->path);
		g_remove(wal);
		g_remove(shm);
		g_rmdir(state);
		g_rmdir(f->dir);
	}
	g_free(f->path);
	g_free(f->dir);
}

static MatrixIndexedEvent *
row(
	const gchar *room_id,
	const gchar *event_id,
	const gchar *sender,
	gint64       ts,
	const gchar *msgtype,
	const gchar *body
){
	MatrixIndexedEvent *r;

	r = matrix_indexed_event_new(room_id, event_id, sender, ts, "m.room.message");
	matrix_indexed_event_set_msgtype(r, msgtype);
	matrix_indexed_event_set_body(r, body);
	return r;
}

static void
put(
	MatrixStore        *store,
	MatrixIndexedEvent *r
){
	g_autoptr(GError) error = NULL;

	g_assert_true(matrix_store_index_event(store, r, &error));
	g_assert_no_error(error);
	matrix_indexed_event_unref(r);
}

/* The rows' event ids, space-separated, in result order. */
static gchar *
ids(
	MatrixStore      *store,
	MatrixEventQuery *query
){
	g_autoptr(GPtrArray) rows = NULL;
	g_autoptr(GError) error = NULL;
	GString *out;
	guint i;

	rows = matrix_store_query_index(store, query, &error);
	g_assert_no_error(error);
	g_assert_nonnull(rows);
	out = g_string_new(NULL);
	for (i = 0; i < rows->len; i++)
		g_string_append_printf(out, "%s%s", i > 0 ? " " : "",
		                       matrix_indexed_event_get_event_id(g_ptr_array_index(rows, i)));
	return g_string_free(out, FALSE);
}

/* Fills @store with a small history across three rooms. */
static void
fill(
	MatrixStore *store
){
	MatrixIndexedEvent *r;

	put(store, row(ROOM, "$a", "@alice:example.org", 100, "m.text", "Hello Straße world"));
	put(store, row(ROOM, "$b", "@bob:example.org", 200, "m.text", "bacon and EGGS"));
	r = row(ROOM, "$c", "@alice:example.org", 300, "m.image", "cat.png");
	matrix_indexed_event_set_media(r, "mxc://example.org/cat", "image/png", "cat.png", 2048);
	put(store, r);
	r = row(ROOM2, "$d", "@bob:example.org", 400, "m.file", "report");
	matrix_indexed_event_set_media(r, "mxc://example.org/pdf", "application/pdf", "Q4-report.pdf", 90000);
	matrix_indexed_event_set_encrypted(r, TRUE);
	put(store, r);
	r = row(ROOM2, "$e", "@carol:example.org", 500, "m.video", "clip");
	matrix_indexed_event_set_media(r, "mxc://example.org/vid", "video/webm", NULL, -1);
	matrix_indexed_event_set_relations(r, "$a", "$b");
	put(store, r);
	r = matrix_indexed_event_new(ROOM2, "$f", "@carol:example.org", 600, "m.sticker");
	matrix_indexed_event_set_body(r, "a bacon sticker");
	matrix_indexed_event_set_media(r, "mxc://example.org/st", "image/webp", NULL, 512);
	put(store, r);
	put(store, row(EVIL_ROOM, "$g", "@mallory:example.org", 700, "m.text", EVIL_TEXT));
}

#define CHECK(store, query, expected)                         \
	G_STMT_START {                                            \
		g_autofree gchar *got_ = ids((store), (query));       \
		g_assert_cmpstr(got_, ==, (expected));                \
	} G_STMT_END

/* Every filter, the order and the limit; run on both stores. */
static void
check_queries(
	MatrixStore *store
){
	g_autoptr(GError) error = NULL;
	MatrixEventQuery *q;

	fill(store);
	g_assert_cmpint(matrix_store_count_index(store, NULL, &error), ==, 7);
	g_assert_cmpint(matrix_store_count_index(store, ROOM2, &error), ==, 3);

	/* Everything, newest first by default; oldest first on request. */
	q = matrix_event_query_new();
	CHECK(store, q, "$g $f $e $d $c $b $a");
	matrix_event_query_set_newest_first(q, FALSE);
	CHECK(store, q, "$a $b $c $d $e $f $g");
	matrix_event_query_set_limit(q, 2);
	CHECK(store, q, "$a $b");
	matrix_event_query_unref(q);

	/* Rooms and senders: any of the listed. */
	q = matrix_event_query_new();
	g_assert_true(matrix_event_query_add_room(q, ROOM2));
	g_assert_true(matrix_event_query_add_room(q, ROOM2));   /* duplicates fold */
	g_assert_cmpuint(g_strv_length((gchar **)matrix_event_query_get_rooms(q)), ==, 1);
	CHECK(store, q, "$f $e $d");
	g_assert_true(matrix_event_query_add_sender(q, "@bob:example.org"));
	CHECK(store, q, "$d");
	matrix_event_query_unref(q);

	q = matrix_event_query_new();
	g_assert_true(matrix_event_query_add_room(q, EVIL_ROOM));
	CHECK(store, q, "$g");
	matrix_event_query_unref(q);

	/* Types and message types. */
	q = matrix_event_query_new();
	g_assert_true(matrix_event_query_add_event_type(q, "m.sticker"));
	CHECK(store, q, "$f");
	matrix_event_query_unref(q);
	q = matrix_event_query_new();
	g_assert_true(matrix_event_query_add_msgtype(q, "m.image"));
	g_assert_true(matrix_event_query_add_msgtype(q, "m.video"));
	CHECK(store, q, "$e $c");
	matrix_event_query_unref(q);

	/* Time: since inclusive, until exclusive. */
	q = matrix_event_query_new();
	matrix_event_query_set_since(q, 200);
	matrix_event_query_set_until(q, 400);
	CHECK(store, q, "$c $b");
	matrix_event_query_unref(q);

	/* Attachments, by exact type and by prefix. */
	q = matrix_event_query_new();
	matrix_event_query_set_media_only(q, TRUE);
	CHECK(store, q, "$f $e $d $c");
	g_assert_true(matrix_event_query_set_mimetype(q, "image/", TRUE));
	CHECK(store, q, "$f $c");
	g_assert_true(matrix_event_query_set_mimetype(q, "image/png", FALSE));
	CHECK(store, q, "$c");
	g_assert_true(matrix_event_query_set_mimetype(q, "image", FALSE));
	CHECK(store, q, "");
	/* A wildcard in the value is a literal, not a pattern. */
	g_assert_true(matrix_event_query_set_mimetype(q, "%", TRUE));
	CHECK(store, q, "");
	matrix_event_query_unref(q);

	/* Text: case and normalisation folded, body or file name. */
	q = matrix_event_query_new();
	g_assert_true(matrix_event_query_set_text(q, "STRASSE"));
	CHECK(store, q, "$a");
	g_assert_true(matrix_event_query_set_text(q, "eggs"));
	CHECK(store, q, "$b");
	g_assert_true(matrix_event_query_set_text(q, "q4-REPORT"));
	CHECK(store, q, "$d");
	g_assert_true(matrix_event_query_set_text(q, "bacon"));
	CHECK(store, q, "$f $b");
	g_assert_true(matrix_event_query_set_text(q, EVIL_TEXT));
	CHECK(store, q, "$g");
	g_assert_true(matrix_event_query_set_text(q, "%"));
	CHECK(store, q, "$g");
	g_assert_true(matrix_event_query_set_text(q, NULL));
	CHECK(store, q, "$g $f $e $d $c $b $a");
	matrix_event_query_unref(q);

	/* Every filter together. */
	q = matrix_event_query_new();
	matrix_event_query_add_room(q, ROOM);
	matrix_event_query_add_sender(q, "@alice:example.org");
	matrix_event_query_set_since(q, 150);
	matrix_event_query_set_text(q, "CAT");
	matrix_event_query_set_mimetype(q, "image/", TRUE);
	CHECK(store, q, "$c");
	matrix_event_query_unref(q);

	/* A row reads back with every field. */
	{
		g_autoptr(GPtrArray) rows = NULL;
		MatrixIndexedEvent *e;

		q = matrix_event_query_new();
		matrix_event_query_add_room(q, ROOM2);
		matrix_event_query_set_text(q, "clip");
		rows = matrix_store_query_index(store, q, &error);
		matrix_event_query_unref(q);
		g_assert_no_error(error);
		g_assert_cmpuint(rows->len, ==, 1);
		e = g_ptr_array_index(rows, 0);
		g_assert_cmpstr(matrix_indexed_event_get_sender(e), ==, "@carol:example.org");
		g_assert_cmpint(matrix_indexed_event_get_origin_server_ts(e), ==, 500);
		g_assert_cmpstr(matrix_indexed_event_get_event_type(e), ==, "m.room.message");
		g_assert_cmpstr(matrix_indexed_event_get_msgtype(e), ==, "m.video");
		g_assert_cmpstr(matrix_indexed_event_get_url(e), ==, "mxc://example.org/vid");
		g_assert_cmpstr(matrix_indexed_event_get_mimetype(e), ==, "video/webm");
		g_assert_null(matrix_indexed_event_get_filename(e));
		g_assert_cmpint(matrix_indexed_event_get_size(e), ==, -1);
		g_assert_cmpstr(matrix_indexed_event_get_thread_root(e), ==, "$a");
		g_assert_cmpstr(matrix_indexed_event_get_reply_to(e), ==, "$b");
		g_assert_false(matrix_indexed_event_get_encrypted(e));
		g_assert_true(matrix_indexed_event_has_media(e));
	}

	/* Replace (an edit), remove (a redaction), purge (a room; encrypted). */
	{
		MatrixIndexedEvent *edited;

		edited = row(ROOM, "$b", "@bob:example.org", 200, "m.text", "steak and eggs");
		matrix_indexed_event_set_edited(edited, TRUE);
		put(store, edited);
		q = matrix_event_query_new();
		matrix_event_query_set_text(q, "bacon");
		CHECK(store, q, "$f");
		matrix_event_query_set_text(q, "steak");
		CHECK(store, q, "$b");
		matrix_event_query_unref(q);
		g_assert_cmpint(matrix_store_count_index(store, NULL, &error), ==, 7);
	}
	g_assert_true(matrix_store_unindex_event(store, ROOM, "$b", &error));
	g_assert_true(matrix_store_unindex_event(store, ROOM, "$nope", &error));
	g_assert_no_error(error);
	g_assert_cmpint(matrix_store_count_index(store, NULL, &error), ==, 6);
	g_assert_true(matrix_store_purge_index(store, ROOM2, TRUE, &error));
	g_assert_cmpint(matrix_store_count_index(store, ROOM2, &error), ==, 2);
	g_assert_true(matrix_store_purge_index(store, EVIL_ROOM, FALSE, &error));
	g_assert_cmpint(matrix_store_count_index(store, NULL, &error), ==, 4);
	g_assert_true(matrix_store_purge_index(store, NULL, FALSE, &error));
	g_assert_cmpint(matrix_store_count_index(store, NULL, &error), ==, 0);
	g_assert_no_error(error);
}

static void
test_memory_queries(void)
{
	StoreFixture f;

	store_setup(&f, FALSE);
	check_queries(f.store);
	store_teardown(&f);
}

static void
test_sql_queries(void)
{
	StoreFixture f;

	store_setup(&f, TRUE);
	check_queries(f.store);
	store_teardown(&f);
}

/* The index persists in the encrypted file, and is not readable in it. */
static void
test_sql_persists_encrypted(void)
{
	StoreFixture f;
	g_autoptr(MatrixEventQuery) q = NULL;
	g_autofree gchar *contents = NULL;
	g_autoptr(GError) error = NULL;
	gsize len;

	store_setup(&f, TRUE);
	g_assert_cmpint(matrix_store_sql_get_schema_version(MATRIX_STORE_SQL(f.store), &error), ==, 11);
	put(f.store, row(ROOM, "$secret", "@alice:example.org", 1, "m.text", "TOPSECRETPLAINTEXT"));
	g_clear_object(&f.store);

	g_assert_true(g_file_get_contents(f.path, &contents, &len, NULL));
	g_assert_null(g_strstr_len(contents, (gssize)len, "TOPSECRETPLAINTEXT"));
	g_assert_null(g_strstr_len(contents, (gssize)len, "topsecretplaintext"));

	open_sql(&f);
	q = matrix_event_query_new();
	matrix_event_query_set_text(q, "topsecret");
	CHECK(f.store, q, "$secret");
	store_teardown(&f);
}

/* The wrappers refuse bad input before a backend sees it. */
static void
test_validation(void)
{
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(MatrixEventQuery) q = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *long_text = NULL;
	guint i;

	store = MATRIX_STORE(matrix_store_memory_new());
	q = matrix_event_query_new();
	g_assert_false(matrix_event_query_add_room(q, ""));
	g_assert_false(matrix_event_query_add_room(q, NULL));
	g_assert_false(matrix_event_query_add_sender(q, "\xff\xfe"));
	g_assert_false(matrix_event_query_set_mimetype(q, "", TRUE));
	long_text = g_strnfill(MATRIX_EVENT_QUERY_MAX_TEXT + 1, 'x');
	g_assert_false(matrix_event_query_set_text(q, long_text));
	g_assert_false(matrix_event_query_set_text(q, "\xc3"));
	for (i = 0; i < MATRIX_EVENT_QUERY_MAX_TERMS; i++)
	{
		g_autofree gchar *id = g_strdup_printf("!room%u:example.org", i);

		g_assert_true(matrix_event_query_add_room(q, id));
	}
	g_assert_false(matrix_event_query_add_room(q, "!onemore:example.org"));
	g_assert_cmpuint(matrix_event_query_get_limit(q), ==, MATRIX_EVENT_QUERY_MAX_LIMIT);
	matrix_event_query_set_limit(q, G_MAXUINT);
	g_assert_cmpuint(matrix_event_query_get_limit(q), ==, MATRIX_EVENT_QUERY_MAX_LIMIT);

	g_assert_false(matrix_store_unindex_event(store, "", "$e", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_store_purge_index(store, "", FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* ── Rows from events ────────────────────────────────────────────────── */

static MatrixEvent *
parse(
	const gchar *json
){
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;
	MatrixEvent *event;

	node = json_from_string(json, &error);
	g_assert_no_error(error);
	event = matrix_event_new_from_json(node, ROOM, &error);
	g_assert_no_error(error);
	return event;
}

#define MSG(id, sender, ts, content) \
	"{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":" ts \
	",\"content\":" content "}"
#define TEXT(body) "{\"msgtype\":\"m.text\",\"body\":\"" body "\"}"
#define EDIT(target, body) \
	"{\"msgtype\":\"m.text\",\"body\":\"* " body "\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"" body \
	"\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"" target "\"}}"

static void
test_from_event(void)
{
	g_autoptr(MatrixEvent) text = NULL;
	g_autoptr(MatrixEvent) image = NULL;
	g_autoptr(MatrixEvent) sticker = NULL;
	g_autoptr(MatrixEvent) edit = NULL;
	g_autoptr(MatrixEvent) reaction = NULL;
	g_autoptr(MatrixEvent) state = NULL;
	g_autoptr(MatrixEvent) encrypted = NULL;
	g_autoptr(MatrixIndexedEvent) r = NULL;

	text = parse(MSG("$t", "@alice:example.org", "10",
	                 "{\"msgtype\":\"m.text\",\"body\":\"hi\",\"m.relates_to\":{\"rel_type\":\"m.thread\","
	                 "\"event_id\":\"$root\",\"m.in_reply_to\":{\"event_id\":\"$parent\"}}}"));
	r = matrix_indexed_event_new_from_event(text);
	g_assert_nonnull(r);
	g_assert_cmpstr(matrix_indexed_event_get_room_id(r), ==, ROOM);
	g_assert_cmpstr(matrix_indexed_event_get_body(r), ==, "hi");
	g_assert_cmpstr(matrix_indexed_event_get_msgtype(r), ==, "m.text");
	g_assert_cmpstr(matrix_indexed_event_get_thread_root(r), ==, "$root");
	g_assert_false(matrix_indexed_event_has_media(r));
	g_assert_false(matrix_indexed_event_get_encrypted(r));
	g_clear_pointer(&r, matrix_indexed_event_unref);

	/* A file's name falls back to its body. */
	image = parse(MSG("$i", "@alice:example.org", "11",
	                  "{\"msgtype\":\"m.image\",\"body\":\"cat.png\",\"url\":\"mxc://example.org/abc\","
	                  "\"info\":{\"mimetype\":\"image/png\",\"size\":1234}}"));
	r = matrix_indexed_event_new_from_event(image);
	g_assert_cmpstr(matrix_indexed_event_get_mimetype(r), ==, "image/png");
	g_assert_cmpstr(matrix_indexed_event_get_filename(r), ==, "cat.png");
	g_assert_cmpstr(matrix_indexed_event_get_url(r), ==, "mxc://example.org/abc");
	g_assert_cmpint(matrix_indexed_event_get_size(r), ==, 1234);
	g_clear_pointer(&r, matrix_indexed_event_unref);

	sticker = parse("{\"type\":\"m.sticker\",\"event_id\":\"$s\",\"sender\":\"@alice:example.org\","
	                "\"origin_server_ts\":12,\"content\":{\"body\":\"wave\",\"url\":\"mxc://example.org/s\","
	                "\"info\":{\"mimetype\":\"image/webp\"}}}");
	r = matrix_indexed_event_new_from_event(sticker);
	g_assert_nonnull(r);
	g_assert_cmpstr(matrix_indexed_event_get_event_type(r), ==, "m.sticker");
	g_assert_cmpstr(matrix_indexed_event_get_mimetype(r), ==, "image/webp");
	g_clear_pointer(&r, matrix_indexed_event_unref);

	/* Not rows: an edit itself, a reaction, state, undecrypted. */
	edit = parse(MSG("$ed", "@alice:example.org", "13", EDIT("$t", "hello")));
	g_assert_null(matrix_indexed_event_new_from_event(edit));
	reaction = parse("{\"type\":\"m.reaction\",\"event_id\":\"$r\",\"sender\":\"@b:example.org\",\"origin_server_ts\":1,"
	                 "\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$t\",\"key\":\"x\"}}}");
	g_assert_null(matrix_indexed_event_new_from_event(reaction));
	state = parse("{\"type\":\"m.room.name\",\"state_key\":\"\",\"event_id\":\"$n\",\"sender\":\"@b:example.org\","
	              "\"origin_server_ts\":1,\"content\":{\"name\":\"x\"}}");
	g_assert_null(matrix_indexed_event_new_from_event(state));
	encrypted = parse("{\"type\":\"m.room.encrypted\",\"event_id\":\"$x\",\"sender\":\"@b:example.org\","
	                  "\"origin_server_ts\":1,\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\","
	                  "\"ciphertext\":\"AAAA\",\"session_id\":\"s\",\"sender_key\":\"k\",\"device_id\":\"D\"}}");
	g_assert_null(matrix_indexed_event_new_from_event(encrypted));
}

/* ── The client: timelines, policy, history, backfill ────────────────── */

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
	MatrixStore    *store;
} ClientFixture;

static void
client_setup(
	ClientFixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;

	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	f->store = MATRIX_STORE(matrix_store_memory_new());
	f->client = matrix_client_new(http, NULL, f->store);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
}

static void
client_teardown(
	ClientFixture *f
){
	g_clear_object(&f->client);
	g_clear_object(&f->store);
	mock_homeserver_free(f->mock);
}

static void
feed(
	ClientFixture *f,
	const gchar   *json
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	root = json_from_string(json, &error);
	g_assert_no_error(error);
	matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error);
	g_assert_no_error(error);
}

static void
feed_timeline(
	ClientFixture *f,
	const gchar   *room_id,
	const gchar   *events
){
	g_autofree gchar *json = NULL;

	json = g_strdup_printf("{\"next_batch\":\"x\",\"rooms\":{\"join\":{\"%s\":{\"timeline\":{\"events\":[%s]}}}}}",
	                       room_id, events);
	feed(f, json);
	/* Timelines exist once asked for; the index follows them. */
	(void)matrix_room_get_timeline(matrix_client_get_room(f->client, room_id));
}

static gchar *
search(
	ClientFixture *f,
	const gchar   *text
){
	g_autoptr(MatrixEventQuery) q = NULL;
	g_autoptr(GPtrArray) rows = NULL;
	g_autoptr(GError) error = NULL;
	GString *out;
	guint i;

	q = matrix_event_query_new();
	matrix_event_query_set_text(q, text);
	rows = matrix_client_query_events(f->client, q, &error);
	g_assert_no_error(error);
	out = g_string_new(NULL);
	for (i = 0; i < rows->len; i++)
	{
		MatrixIndexedEvent *e = g_ptr_array_index(rows, i);

		g_string_append_printf(out, "%s%s=%s", i > 0 ? " " : "", matrix_indexed_event_get_event_id(e),
		                       matrix_indexed_event_get_body(e));
	}
	return g_string_free(out, FALSE);
}

#define SEARCH(f, text, expected)                             \
	G_STMT_START {                                            \
		g_autofree gchar *got_ = search((f), (text));         \
		g_assert_cmpstr(got_, ==, (expected));                \
	} G_STMT_END

static void
test_timeline_policy(void)
{
	ClientFixture f;
	MatrixIndexedEvent *enc;
	g_autoptr(GError) error = NULL;

	client_setup(&f);

	/* Off by default: nothing is indexed. */
	g_assert_false(matrix_client_get_index_events(f.client));
	g_assert_false(matrix_client_get_index_encrypted(f.client));
	feed_timeline(&f, ROOM, MSG("$early", "@bob:example.org", "1", TEXT("before indexing")));
	g_assert_cmpint(matrix_store_count_index(f.store, NULL, NULL), ==, 0);

	/* On: live messages, edits and redactions follow. */
	matrix_client_set_index_events(f.client, TRUE);
	feed_timeline(&f, ROOM,
	              MSG("$m1", "@bob:example.org", "100", TEXT("bacon")) ","
	              MSG("$m2", "@carol:example.org", "101", TEXT("eggs")));
	SEARCH(&f, NULL, "$m2=eggs $m1=bacon");
	feed_timeline(&f, ROOM, MSG("$e1", "@bob:example.org", "110", EDIT("$m1", "crispy bacon")));
	SEARCH(&f, "CRISPY", "$m1=crispy bacon");
	/* An impostor's edit changes nothing. */
	feed_timeline(&f, ROOM, MSG("$e2", "@mallory:example.org", "111", EDIT("$m1", "pwned")));
	SEARCH(&f, "pwned", "");
	feed_timeline(&f, ROOM,
	              "{\"type\":\"m.room.redaction\",\"event_id\":\"$x\",\"sender\":\"@carol:example.org\","
	              "\"origin_server_ts\":120,\"content\":{\"redacts\":\"$m2\"}}");
	SEARCH(&f, NULL, "$m1=crispy bacon");

	/* A second room, then leaving it removes its rows. */
	feed_timeline(&f, ROOM2, MSG("$o1", "@bob:example.org", "130", TEXT("other room bacon")));
	SEARCH(&f, "bacon", "$o1=other room bacon $m1=crispy bacon");
	feed(&f, "{\"next_batch\":\"y\",\"rooms\":{\"leave\":{\"" ROOM2 "\":{\"timeline\":{\"events\":[]}}}}}");
	SEARCH(&f, "bacon", "$m1=crispy bacon");

	/* Encrypted rows go when indexing them is turned off. */
	matrix_client_set_index_encrypted(f.client, TRUE);
	enc = row(ROOM, "$enc", "@bob:example.org", 140, "m.text", "encrypted bacon");
	matrix_indexed_event_set_encrypted(enc, TRUE);
	put(f.store, enc);
	SEARCH(&f, "bacon", "$enc=encrypted bacon $m1=crispy bacon");
	matrix_client_set_index_encrypted(f.client, FALSE);
	SEARCH(&f, "bacon", "$m1=crispy bacon");

	/* Turning indexing off clears it. */
	matrix_client_set_index_events(f.client, FALSE);
	g_assert_cmpint(matrix_store_count_index(f.store, NULL, &error), ==, 0);
	client_teardown(&f);
}

static void
on_int64(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	/* the answer names the client it came from */
	g_assert_true(MATRIX_IS_CLIENT(source));
	*(GAsyncResult **)user_data = g_object_ref(result);
}

static gint64
run_history(
	ClientFixture *f,
	const gchar   *room_id
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	gint64 n;

	matrix_client_index_history_async(f->client, room_id, NULL, on_int64, &result);
	mock_await(&result);
	n = matrix_client_index_history_finish(f->client, result, &error);
	g_assert_no_error(error);
	return n;
}

/* Stored history indexed after the fact, edits applied (only the
 * author's, however many fakes are newer), once per room. */
static void
test_history(void)
{
	ClientFixture f;
	g_autoptr(GString) events = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *json = NULL;
	guint i;

	client_setup(&f);
	/* More than one chunk, an edit, and a redacted message. */
	events = g_string_new(NULL);
	for (i = 0; i < MATRIX_EVENT_INDEXER_CHUNK + 30; i++)
		g_string_append_printf(events, "%s{\"type\":\"m.room.message\",\"event_id\":\"$h%u\",\"sender\":\"@bob:example.org\","
		                       "\"origin_server_ts\":%u,\"content\":{\"msgtype\":\"m.text\",\"body\":\"old %u\"}}",
		                       i > 0 ? "," : "", i, 1000 + i, i);
	g_string_append(events, "," MSG("$edit", "@bob:example.org", "5000", EDIT("$h3", "edited three")));
	/* a later fake edit by someone else must not hide bob's real one */
	g_string_append(events, "," MSG("$fake", "@mallory:example.org", "6000", EDIT("$h3", "forged three")));
	g_string_append(events, ",{\"type\":\"m.room.redaction\",\"event_id\":\"$red\",\"sender\":\"@bob:example.org\","
	                         "\"origin_server_ts\":5001,\"content\":{\"redacts\":\"$h4\"}}");
	json = g_strdup_printf("{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{"
	                       "\"events\":[%s]}}}}}", events->str);
	feed(&f, json);
	feed_timeline(&f, ROOM2, MSG("$z", "@bob:example.org", "1", TEXT("zed")));
	g_assert_cmpint(matrix_store_count_index(f.store, NULL, NULL), ==, 0);

	/* Off: refused. */
	matrix_client_index_history_async(f.client, NULL, NULL, on_int64, &result);
	mock_await(&result);
	g_assert_cmpint(matrix_client_index_history_finish(f.client, result, &error), ==, -1);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_clear_object(&result);

	matrix_client_set_index_events(f.client, TRUE);
	/* 130 messages, one of them redacted; the second room's one. */
	g_assert_cmpint(run_history(&f, NULL), ==, MATRIX_EVENT_INDEXER_CHUNK + 30 - 1 + 1);
	SEARCH(&f, "three", "$h3=edited three");
	SEARCH(&f, "forged", "");
	SEARCH(&f, "old 4", "$h49=old 49 $h48=old 48 $h47=old 47 $h46=old 46 $h45=old 45 $h44=old 44 $h43=old 43 "
	                    "$h42=old 42 $h41=old 41 $h40=old 40");
	/* Done once: nothing to walk the second time. */
	g_assert_cmpint(run_history(&f, NULL), ==, 0);
	/* Naming a room walks it again from scratch. */
	g_assert_cmpint(run_history(&f, ROOM2), ==, 1);
	g_assert_cmpint(matrix_store_count_index(f.store, ROOM2, NULL), ==, 1);

	/* An unknown room is an error. */
	matrix_client_index_history_async(f.client, "!nope:example.org", NULL, on_int64, &result);
	mock_await(&result);
	g_assert_cmpint(matrix_client_index_history_finish(f.client, result, &error), ==, -1);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	client_teardown(&f);
}

static gint64
run_reindex(
	ClientFixture *f
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	gint64 n;

	matrix_client_reindex_encrypted_history_async(f->client, NULL, on_int64, &result);
	mock_await(&result);
	n = matrix_client_reindex_encrypted_history_finish(f->client, result, &error);
	g_assert_no_error(error);
	return n;
}

/* The re-index after many keys arrived: only encrypted rooms, even ones
 * walked before, and nothing removed or doubled; nothing at all while
 * encrypted messages are not indexed. */
static void
test_reindex_encrypted(void)
{
	ClientFixture f;
	g_autofree gchar *json = NULL;

	client_setup(&f);
	json = g_strdup_printf("{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	                       "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$enc\","
	                       "\"sender\":\"@bob:example.org\",\"origin_server_ts\":1,"
	                       "\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}]},"
	                       "\"timeline\":{\"events\":[%s,%s]}}}}}",
	                       MSG("$e1", "@bob:example.org", "10", TEXT("brisket")),
	                       MSG("$e2", "@bob:example.org", "11", TEXT("tallow")));
	feed(&f, json);
	feed_timeline(&f, ROOM2, MSG("$p1", "@bob:example.org", "12", TEXT("plain")));
	matrix_client_set_index_events(f.client, TRUE);
	g_assert_true(matrix_room_is_encrypted(matrix_client_get_room(f.client, ROOM)));

	/* walked once: both rooms marked done */
	g_assert_cmpint(run_history(&f, NULL), ==, 3);
	g_assert_cmpint(run_history(&f, NULL), ==, 0);

	/* encrypted messages not indexed: no walk */
	g_assert_cmpint(run_reindex(&f), ==, 0);

	/* indexed: the encrypted room again, the plain one not; no duplicates */
	matrix_client_set_index_encrypted(f.client, TRUE);
	g_assert_cmpint(run_history(&f, NULL), >=, 0);
	g_assert_cmpint(run_reindex(&f), ==, 2);
	g_assert_cmpint(matrix_store_count_index(f.store, ROOM, NULL), ==, 2);
	g_assert_cmpint(matrix_store_count_index(f.store, ROOM2, NULL), ==, 1);
	g_assert_cmpint(run_reindex(&f), ==, 2);
	g_assert_cmpint(matrix_store_count_index(f.store, ROOM, NULL), ==, 2);
	client_teardown(&f);
}

#define REDACT(id, sender, target) \
	"{\"type\":\"m.room.redaction\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":900," \
	"\"content\":{\"redacts\":\"" target "\"}}"

/* A gap in sync: the timeline starts anew, and what came before is only in
 * the store. */
static void
unload(
	ClientFixture *f
){
	feed(f, "{\"next_batch\":\"g\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":true,"
	        "\"prev_batch\":\"p\",\"events\":[]}}}}}");
	g_assert_null(matrix_timeline_lookup_event(matrix_room_get_timeline(matrix_client_get_room(f->client, ROOM)), "$m1"));
}

/* Whether some stored event of ROOM has @text in it. */
static gboolean
stored_text(
	ClientFixture *f,
	const gchar   *text
){
	g_auto(GStrv) rows = NULL;
	g_autoptr(GError) error = NULL;
	gint64 oldest;
	guint i;

	rows = matrix_store_get_timeline(f->store, ROOM, G_MAXINT64, 1000, &oldest, &error);
	g_assert_no_error(error);
	for (i = 0; rows[i] != NULL; i++)
		if (strstr(rows[i], text) != NULL)
			return TRUE;
	return FALSE;
}

/* So that a wait for something that never comes ends at its deadline. */
static gboolean
on_tick(
	gpointer user_data
){
	(void)user_data;
	return G_SOURCE_CONTINUE;
}

/* Runs the main loop until search() for @text gives @expected. */
static void
wait_search(
	ClientFixture *f,
	const gchar   *text,
	const gchar   *expected
){
	gint64 deadline = g_get_monotonic_time() + 20 * G_USEC_PER_SEC;
	guint tick = g_timeout_add(50, on_tick, NULL);

	for (;;)
	{
		g_autofree gchar *got = search(f, text);

		if (strcmp(got, expected) == 0)
			break;
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		g_main_context_iteration(NULL, TRUE);
	}
	g_source_remove(tick);
}

/*
 * A redaction of a message no timeline has loaded: its text leaves the
 * index and the store now, not when somebody scrolls back to it.  Not for
 * a sender who may not redact it.
 */
static void
test_redacted_unloaded(void)
{
	ClientFixture f;

	client_setup(&f);
	matrix_client_set_index_events(f.client, TRUE);
	feed_timeline(&f, ROOM,
	              MSG("$m1", "@bob:example.org", "100", TEXT("bacon")) ","
	              MSG("$m2", "@carol:example.org", "101", TEXT("eggs")) ","
	              MSG("$m3", "@bob:example.org", "102", TEXT("plain")) ","
	              MSG("$ed", "@bob:example.org", "103", EDIT("$m3", "secretly edited")));
	SEARCH(&f, NULL, "$m3=secretly edited $m2=eggs $m1=bacon");
	unload(&f);

	/* mallory's comes first: once the last one has worked, it was read */
	feed_timeline(&f, ROOM, REDACT("$x0", "@mallory:example.org", "$m2"));
	feed_timeline(&f, ROOM, REDACT("$x1", "@bob:example.org", "$m1"));
	wait_search(&f, NULL, "$m3=secretly edited $m2=eggs");
	g_assert_false(stored_text(&f, "bacon"));
	g_assert_true(stored_text(&f, "eggs"));

	/* a redacted edit: the original's text again */
	feed_timeline(&f, ROOM, REDACT("$x2", "@bob:example.org", "$ed"));
	wait_search(&f, NULL, "$m3=plain $m2=eggs");
	g_assert_false(stored_text(&f, "secretly"));
	client_teardown(&f);
}

/* The walk through stored history honours the redactions it passes, for
 * stores where they were not applied when they came. */
static void
test_history_redacted(void)
{
	static const struct
	{
		const gchar *id;
		const gchar *json;
	} rows[] = {
		{ "$m1", MSG("$m1", "@bob:example.org", "100", TEXT("bacon")) },
		{ "$m2", MSG("$m2", "@carol:example.org", "101", TEXT("eggs")) },
		{ "$m3", MSG("$m3", "@bob:example.org", "102", TEXT("plain")) },
		{ "$ed", MSG("$ed", "@bob:example.org", "103", EDIT("$m3", "secretly edited")) },
		{ "$x1", REDACT("$x1", "@bob:example.org", "$m1") },
		{ "$x0", REDACT("$x0", "@mallory:example.org", "$m2") },
		{ "$x2", REDACT("$x2", "@bob:example.org", "$ed") }
	};
	ClientFixture f;
	guint i;

	client_setup(&f);
	feed(&f, "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":[]}}}}}");
	for (i = 0; i < G_N_ELEMENTS(rows); i++)
		g_assert_true(matrix_store_add_timeline_event(f.store, ROOM, rows[i].id, rows[i].json, FALSE, NULL, NULL));
	matrix_client_set_index_events(f.client, TRUE);
	run_history(&f, NULL);
	SEARCH(&f, NULL, "$m3=plain $m2=eggs");
	g_assert_false(stored_text(&f, "bacon"));
	g_assert_false(stored_text(&f, "secretly"));
	client_teardown(&f);
}

#define MESSAGES_PATH "/_matrix/client/v3/rooms/" ROOM "/messages"

/* Backfill pages history in until the cutoff, and the index follows. */
static void
test_backfill(void)
{
	ClientFixture f;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	client_setup(&f);
	matrix_client_set_index_events(f.client, TRUE);
	feed(&f, "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":true,\"prev_batch\":\"p2\","
	         "\"events\":[" MSG("$now", "@bob:example.org", "3000", TEXT("now")) "]}}}}}");
	(void)matrix_room_get_timeline(matrix_client_get_room(f.client, ROOM));
	mock_homeserver_add_response(f.mock, "GET", MESSAGES_PATH, 200,
	                             "{\"start\":\"p2\",\"end\":\"p1\",\"chunk\":["
	                             MSG("$b2", "@bob:example.org", "2000", TEXT("backfilled two")) "]}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", MESSAGES_PATH, 200,
	                             "{\"start\":\"p1\",\"end\":\"p0\",\"chunk\":["
	                             MSG("$b1", "@bob:example.org", "1000", TEXT("backfilled one")) "]}", NULL, NULL);

	/* The cutoff at 1500: two pages, then the oldest is older. */
	matrix_client_backfill_room_async(f.client, ROOM, 1500, 10, NULL, on_int64, &result);
	mock_await(&result);
	g_assert_cmpuint(matrix_client_backfill_room_finish(f.client, result, &error), ==, 2);
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(f.mock, MESSAGES_PATH), ==, 2);
	SEARCH(&f, "backfilled", "$b2=backfilled two $b1=backfilled one");
	g_clear_object(&result);

	/* An unknown room is an error. */
	matrix_client_backfill_room_async(f.client, "!nope:example.org", 0, 1, NULL, on_int64, &result);
	mock_await(&result);
	g_assert_cmpuint(matrix_client_backfill_room_finish(f.client, result, &error), ==, 0);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	client_teardown(&f);
}

/*
 * With an SQLCipher store the index has its own thread and connection:
 * writes are queued (nothing on disk until handed over), queries answer
 * asynchronously after every write queued before them, the history walk
 * reads through the thread, a purge resets the walk, and disposing the
 * client writes what is still queued.
 */
static void
on_query(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	*(GAsyncResult **)user_data = g_object_ref(result);
}

static guint
query_async_count(
	ClientFixture *f,
	const gchar   *text
){
	g_autoptr(MatrixEventQuery) q = matrix_event_query_new();
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GPtrArray) rows = NULL;
	g_autoptr(GError) error = NULL;

	matrix_event_query_set_text(q, text);
	matrix_client_query_events_async(f->client, q, NULL, on_query, &result);
	mock_await(&result);
	rows = matrix_client_query_events_finish(f->client, result, &error);
	g_assert_no_error(error);
	return rows->len;
}

static void
test_threaded(void)
{
	ClientFixture f;
	StoreFixture sf;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GString) events = NULL;
	g_autofree gchar *json = NULL;
	guint i;

	store_setup(&sf, TRUE);
	f.mock = mock_homeserver_new();
	http = mock_http_new(f.mock);
	f.store = g_object_ref(sf.store);
	f.client = matrix_client_new(http, NULL, f.store);
	session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(f.client, session, NULL));

	/* stored before indexing: the walk finds them through the thread */
	events = g_string_new(NULL);
	for (i = 0; i < MATRIX_EVENT_INDEXER_CHUNK + 5; i++)
		g_string_append_printf(events, "%s{\"type\":\"m.room.message\",\"event_id\":\"$s%u\",\"sender\":\"@bob:example.org\","
		                       "\"origin_server_ts\":%u,\"content\":{\"msgtype\":\"m.text\",\"body\":\"stored %u\"}}",
		                       i > 0 ? "," : "", i, 100 + i, i);
	json = g_strdup_printf("{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{"
	                       "\"events\":[%s]}}}}}", events->str);
	feed(&f, json);
	/* write-ahead logging: the log file sits beside the open store */
	{
		g_autofree gchar *wal = g_strconcat(sf.path, "-wal", NULL);

		g_assert_true(g_file_test(wal, G_FILE_TEST_EXISTS));
	}
	matrix_client_set_index_events(f.client, TRUE);
	g_assert_cmpint(run_history(&f, NULL), ==, MATRIX_EVENT_INDEXER_CHUNK + 5);
	g_assert_cmpuint(query_async_count(&f, "stored"), ==, MATRIX_EVENT_INDEXER_CHUNK + 5);
	g_assert_cmpint(run_history(&f, NULL), ==, 0);

	/* a live message is queued, then searchable once handed over */
	feed_timeline(&f, ROOM, MSG("$live", "@bob:example.org", "9000", TEXT("live bacon")));
	g_assert_cmpuint(query_async_count(&f, "bacon"), ==, 1);

	/* a purge (encrypted switch: nothing encrypted here) resets the walk */
	matrix_client_set_index_encrypted(f.client, TRUE);
	matrix_client_set_index_encrypted(f.client, FALSE);
	g_assert_cmpint(run_history(&f, NULL), ==, MATRIX_EVENT_INDEXER_CHUNK + 5 + 1);

	/* queued writes survive the client's end (dropping it does not
	 * wait: the index thread finishes its queue by itself) */
	feed_timeline(&f, ROOM, MSG("$last", "@bob:example.org", "9100", TEXT("last words")));
	g_clear_object(&f.client);
	matrix_index_worker_wait_stopped_for_testing();
	{
		g_autoptr(MatrixEventQuery) q = matrix_event_query_new();
		g_autoptr(GPtrArray) rows = NULL;

		matrix_event_query_set_text(q, "last words");
		rows = matrix_store_query_index(f.store, q, NULL);
		g_assert_cmpuint(rows->len, ==, 1);
	}
	g_clear_object(&f.store);
	mock_homeserver_free(f.mock);
	store_teardown(&sf);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/event-index/memory-queries", test_memory_queries);
	g_test_add_func("/event-index/sql-queries", test_sql_queries);
	g_test_add_func("/event-index/sql-persists-encrypted", test_sql_persists_encrypted);
	g_test_add_func("/event-index/validation", test_validation);
	g_test_add_func("/event-index/from-event", test_from_event);
	g_test_add_func("/event-index/timeline-policy", test_timeline_policy);
	g_test_add_func("/event-index/history", test_history);
	g_test_add_func("/event-index/history-redacted", test_history_redacted);
	g_test_add_func("/event-index/redacted-unloaded", test_redacted_unloaded);
	g_test_add_func("/event-index/reindex-encrypted", test_reindex_encrypted);
	g_test_add_func("/event-index/backfill", test_backfill);
	g_test_add_func("/event-index/threaded", test_threaded);
	return g_test_run();
}
