/* test-sync-batch.c - chunked sync processing: store batches, positions, progress, growing windows
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The first sync of an account can carry thousands of events.  These
 * cases pin how matrix-glib applies one without freezing the application
 * and without losing durability:
 *
 *   /sync-batch/rollback                 a failed batch writes nothing (one store batch)
 *   /sync-batch/v2/position-not-committed     a chunk that fails rolls back; the token is not committed
 *   /sync-batch/sliding/position-not-committed  the same for pos and the to-device token
 *   /sync-batch/main-loop-responsive     a timeout fires between the chunks of a large sync
 *   /sync-batch/progress/v2              rooms loaded vs rooms in the first /sync
 *   /sync-batch/progress/sliding-growing a growing list: windows, no long-poll, progress, completion
 *   /sync-batch/growing/resume           resuming from a position asks for the full ranges at once
 *   /sync-batch/growing/empty            a count of 0 completes the load at once
 *   /sync-batch/growing/api              matrix_sliding_sync_list_set_growing() argument rules
 *
 * Every store is SQLCipher (MatrixStoreSql) under the sandbox's TMPDIR,
 * wrapped by a store that can be told to fail a state write, so a failure
 * lands in the middle of a real database transaction.
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "sync/matrix-sync-private.h"

#include <string.h>

#define SS_PATH     MATRIX_SLIDING_SYNC_PATH
#define FILTER_PATH "/_matrix/client/v3/user/@alice:example.org/filter"
#define SYNC_PATH   "/_matrix/client/v3/sync"

/* ── A SQL store that fails the Nth state write ──────────────────────── */

#define TEST_TYPE_BATCH_STORE (test_batch_store_get_type())
G_DECLARE_FINAL_TYPE(TestBatchStore, test_batch_store, TEST, BATCH_STORE, GObject)

struct _TestBatchStore
{
	GObject      parent_instance;
	MatrixStore *inner;          /* a MatrixStoreSql */
	gint         fail_after;     /* state writes left before one fails; -1: never */
	guint        commits;        /* batches committed */
	guint        rollbacks;      /* batches rolled back */
};

static void test_batch_store_iface_init(MatrixStoreInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(TestBatchStore, test_batch_store, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_STORE, test_batch_store_iface_init))

#define BS_INNER(s) (MATRIX_STORE_GET_IFACE(TEST_BATCH_STORE(s)->inner))
#define BS_IN(s) (TEST_BATCH_STORE(s)->inner)

static gchar *bs_get_value(MatrixStore *s, const gchar *k, GError **e) { return BS_INNER(s)->get_value(BS_IN(s), k, e); }
static gboolean bs_set_value(MatrixStore *s, const gchar *k, const gchar *v, GError **e) { return BS_INNER(s)->set_value(BS_IN(s), k, v, e); }
static gchar *bs_get_ad(MatrixStore *s, const gchar *r, const gchar *t, GError **e) { return BS_INNER(s)->get_account_data(BS_IN(s), r, t, e); }
static gboolean bs_set_ad(MatrixStore *s, const gchar *r, const gchar *t, const gchar *c, GError **e) { return BS_INNER(s)->set_account_data(BS_IN(s), r, t, c, e); }
static gchar *bs_get_state(MatrixStore *s, const gchar *r, const gchar *t, const gchar *k, GError **e) { return BS_INNER(s)->get_state_event(BS_IN(s), r, t, k, e); }
static gchar **bs_get_states(MatrixStore *s, const gchar *r, const gchar *t, GError **e) { return BS_INNER(s)->get_state_events(BS_IN(s), r, t, e); }
static gboolean bs_add_tl(MatrixStore *s, const gchar *r, const gchar *i, const gchar *ev, gboolean p, gint64 *pos, GError **e) { return BS_INNER(s)->add_timeline_event(BS_IN(s), r, i, ev, p, pos, e); }
static gchar **bs_get_tl(MatrixStore *s, const gchar *r, gint64 b, guint l, gint64 *o, GError **e) { return BS_INNER(s)->get_timeline(BS_IN(s), r, b, l, o, e); }
static gchar *bs_get_pt(MatrixStore *s, const gchar *r, GError **e) { return BS_INNER(s)->get_pagination_token(BS_IN(s), r, e); }
static gboolean bs_set_pt(MatrixStore *s, const gchar *r, const gchar *t, GError **e) { return BS_INNER(s)->set_pagination_token(BS_IN(s), r, t, e); }
static gchar *bs_get_pickle(MatrixStore *s, const gchar *k, const gchar *i, GError **e) { return BS_INNER(s)->get_pickle(BS_IN(s), k, i, e); }
static gboolean bs_set_pickle(MatrixStore *s, const gchar *k, const gchar *i, const gchar *p, GError **e) { return BS_INNER(s)->set_pickle(BS_IN(s), k, i, p, e); }
static gchar **bs_list_pickles(MatrixStore *s, const gchar *k, GError **e) { return BS_INNER(s)->list_pickle_ids(BS_IN(s), k, e); }
static gboolean bs_begin(MatrixStore *s, GError **e) { return BS_INNER(s)->begin_batch(BS_IN(s), e); }

static gboolean
bs_commit(
	MatrixStore *s,
	GError     **e
){
	TEST_BATCH_STORE(s)->commits++;
	return BS_INNER(s)->commit_batch(BS_IN(s), e);
}

static void
bs_rollback(
	MatrixStore *s
){
	TEST_BATCH_STORE(s)->rollbacks++;
	BS_INNER(s)->rollback_batch(BS_IN(s));
}

/* The failure point: a room state write, as a full disk would fail it. */
static gboolean
bs_set_state(
	MatrixStore *s,
	const gchar *r,
	const gchar *t,
	const gchar *k,
	const gchar *ev,
	GError     **e
){
	TestBatchStore *self;

	self = TEST_BATCH_STORE(s);
	if (self->fail_after == 0)
	{
		g_set_error_literal(e, MATRIX_ERROR, MATRIX_ERROR_STORE, "simulated disk failure");
		return FALSE;
	}
	if (self->fail_after > 0)
		self->fail_after--;
	return BS_INNER(s)->set_state_event(BS_IN(s), r, t, k, ev, e);
}

static void
test_batch_store_iface_init(
	MatrixStoreInterface *iface
){
	iface->get_value = bs_get_value;
	iface->set_value = bs_set_value;
	iface->get_account_data = bs_get_ad;
	iface->set_account_data = bs_set_ad;
	iface->get_state_event = bs_get_state;
	iface->set_state_event = bs_set_state;
	iface->get_state_events = bs_get_states;
	iface->add_timeline_event = bs_add_tl;
	iface->get_timeline = bs_get_tl;
	iface->get_pagination_token = bs_get_pt;
	iface->set_pagination_token = bs_set_pt;
	iface->get_pickle = bs_get_pickle;
	iface->set_pickle = bs_set_pickle;
	iface->list_pickle_ids = bs_list_pickles;
	iface->begin_batch = bs_begin;
	iface->commit_batch = bs_commit;
	iface->rollback_batch = bs_rollback;
}

static void
test_batch_store_finalize(
	GObject *object
){
	g_clear_object(&TEST_BATCH_STORE(object)->inner);
	G_OBJECT_CLASS(test_batch_store_parent_class)->finalize(object);
}

static void
test_batch_store_class_init(
	TestBatchStoreClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = test_batch_store_finalize;
}

static void
test_batch_store_init(
	TestBatchStore *self
){
	self->fail_after = -1;
}

/* A fresh SQLCipher store in its own temporary directory. */
static TestBatchStore *
batch_store_new(void)
{
	g_autofree gchar *base = NULL;
	g_autofree gchar *path = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	guint8 raw[MATRIX_STORE_KEY_LEN];
	TestBatchStore *store;

	base = g_dir_make_tmp("matrix-sync-batch-XXXXXX", NULL);
	g_assert_nonnull(base);
	path = g_build_filename(base, "store.db", NULL);
	memset(raw, 0x5a, sizeof(raw));
	key = matrix_secure_bytes_new(raw, sizeof(raw));
	store = g_object_new(TEST_TYPE_BATCH_STORE, NULL);
	store->inner = MATRIX_STORE(matrix_store_sql_new(path, key, &error));
	g_assert_no_error(error);
	g_assert_nonnull(store->inner);
	return store;
}

/* ── Responses ───────────────────────────────────────────────────────── */

/*
 * room_json:
 * One joined room as /sync v2 (@v2) or sliding sync shapes it: a create,
 * a name, our member event and @n_events messages.
 */
static void
append_room(
	GString     *out,
	gboolean     v2,
	guint        index,
	guint        n_events
){
	guint i;

	g_string_append_printf(out, "\"!r%u:example.org\":{", index);
	if (v2)
		g_string_append(out, "\"state\":{\"events\":[");
	else
		g_string_append(out, "\"required_state\":[");
	g_string_append_printf(out,
		"{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$c%u\",\"sender\":\"@alice:example.org\","
		"\"origin_server_ts\":1,\"content\":{\"room_version\":\"11\"}},"
		"{\"type\":\"m.room.name\",\"state_key\":\"\",\"event_id\":\"$n%u\",\"sender\":\"@alice:example.org\","
		"\"origin_server_ts\":1,\"content\":{\"name\":\"Room %u\"}},"
		"{\"type\":\"m.room.member\",\"state_key\":\"@alice:example.org\",\"event_id\":\"$m%u\","
		"\"sender\":\"@alice:example.org\",\"origin_server_ts\":1,\"content\":{\"membership\":\"join\"}}",
		index, index, index, index);
	g_string_append(out, v2 ? "]},\"timeline\":{\"events\":[" : "],\"timeline\":[");
	for (i = 0; i < n_events; i++)
		g_string_append_printf(out,
			"%s{\"type\":\"m.room.message\",\"event_id\":\"$e%u_%u\",\"sender\":\"@bob:example.org\","
			"\"origin_server_ts\":%u,\"content\":{\"msgtype\":\"m.text\",\"body\":\"message %u\"}}",
			i == 0 ? "" : ",", index, i, 10 + i, i);
	g_string_append(out, v2 ? "],\"limited\":false}}" : "],\"limited\":false}");
}

/* A /sync v2 response with rooms [@first, @first + @n). */
static gchar *
v2_response(
	const gchar *next_batch,
	guint        first,
	guint        n,
	guint        n_events
){
	GString *out;
	guint i;

	out = g_string_new(NULL);
	g_string_append_printf(out, "{\"next_batch\":\"%s\",\"rooms\":{\"join\":{", next_batch);
	for (i = 0; i < n; i++)
	{
		if (i > 0)
			g_string_append_c(out, ',');
		append_room(out, TRUE, first + i, n_events);
	}
	g_string_append(out, "}}}");
	return g_string_free(out, FALSE);
}

/* A sliding sync response with rooms [@first, @first + @n) and @count. */
static gchar *
ss_response(
	const gchar *pos,
	guint        count,
	guint        first,
	guint        n,
	guint        n_events
){
	GString *out;
	guint i;

	out = g_string_new(NULL);
	g_string_append_printf(out, "{\"pos\":\"%s\",\"lists\":{\"all\":{\"count\":%u}},\"rooms\":{", pos, count);
	for (i = 0; i < n; i++)
	{
		if (i > 0)
			g_string_append_c(out, ',');
		append_room(out, FALSE, first + i, n_events);
	}
	g_string_append_printf(out, "},\"extensions\":{\"to_device\":{\"next_batch\":\"td-%s\",\"events\":[]}}}", pos);
	return g_string_free(out, FALSE);
}

/* ── Fixture ─────────────────────────────────────────────────────────── */

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
	TestBatchStore *store;
	guint           synced;
	guint           stop_after;
	guint           progress_notifies;
	gboolean        loading_seen;
	guint           max_loaded;
	guint           last_total;
	guint           ticks;          /* timeout runs */
	guint           ticks_inside;   /* ... while a batch was half applied */
} BatchFixture;

static void
on_synced(
	MatrixSyncProvider *provider,
	gboolean            initial,
	gpointer            user_data
){
	BatchFixture *f;

	f = user_data;
	f->synced++;
	if (f->synced >= f->stop_after)
		matrix_sync_provider_stop(provider);
}

static void
on_progress(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	BatchFixture *f;
	MatrixSyncProgress *progress;

	f = user_data;
	progress = MATRIX_SYNC_PROGRESS(object);
	f->progress_notifies++;
	if (matrix_sync_progress_get_loading(progress))
	{
		f->loading_seen = TRUE;
		/* never goes backwards within a load, never past the total */
		g_assert_cmpuint(matrix_sync_progress_get_rooms_loaded(progress), >=, f->max_loaded);
		f->max_loaded = matrix_sync_progress_get_rooms_loaded(progress);
		if (matrix_sync_progress_get_rooms_total(progress) > 0)
			g_assert_cmpfloat(matrix_sync_progress_get_fraction(progress), <=, 1.0);
	}
	f->last_total = matrix_sync_progress_get_rooms_total(progress);
}

static void
setup(
	BatchFixture  *f,
	MatrixSyncMode mode
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	MatrixSyncProvider *provider;

	memset(f, 0, sizeof(*f));
	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	f->store = batch_store_new();
	f->client = matrix_client_new(http, NULL, MATRIX_STORE(f->store));
	session = matrix_session_new(mock_homeserver_get_url(f->mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	matrix_client_set_sync_mode(f->client, mode);
	provider = matrix_client_get_sync_provider(f->client);
	if (MATRIX_IS_SLIDING_SYNC(provider))
		matrix_sliding_sync_set_backoff_ms(MATRIX_SLIDING_SYNC(provider), 5);
	else
		matrix_sync_v2_set_backoff_ms(MATRIX_SYNC_V2(provider), 5);
	f->stop_after = 1;
	g_signal_connect(provider, "synced", G_CALLBACK(on_synced), f);
	g_signal_connect(matrix_client_get_sync_progress(f->client), "notify", G_CALLBACK(on_progress), f);
	mock_homeserver_add_response(f->mock, "POST", FILTER_PATH, 200, "{\"filter_id\":\"f1\"}", NULL, NULL);
}

static void
teardown(
	BatchFixture *f
){
	g_clear_object(&f->client);
	g_clear_object(&f->store);
	mock_homeserver_free(f->mock);
}

static void
run_until_stopped(
	BatchFixture *f
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 60 * G_USEC_PER_SEC;
	while (matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_STOPPED &&
	       matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_ERROR)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* Runs the main loop until @f->store has rolled back once. */
static void
run_until_rollback(
	BatchFixture *f
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (f->store->rollbacks == 0)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* The idx-th request to @path (0-based). */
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

/* The `all` list's requested window [start, end] in a request body. */
static void
requested_range(
	const MockRequest *request,
	gint64            *start,
	gint64            *end
){
	g_autoptr(JsonNode) node = NULL;
	JsonArray *ranges;
	JsonArray *range;

	node = json_from_string(request->body, NULL);
	g_assert_nonnull(node);
	ranges = json_object_get_array_member(json_object_get_object_member(
		json_object_get_object_member(json_node_get_object(node), "lists"), "all"), "ranges");
	g_assert_cmpuint(json_array_get_length(ranges), ==, 1);
	range = json_array_get_array_element(ranges, 0);
	*start = json_array_get_int_element(range, 0);
	*end = json_array_get_int_element(range, 1);
}

/* Whether the inner SQL store holds room @index's name event. */
static gboolean
stored_room(
	BatchFixture *f,
	guint         index
){
	g_autofree gchar *room_id = NULL;
	g_autofree gchar *json = NULL;

	room_id = g_strdup_printf("!r%u:example.org", index);
	json = matrix_store_get_state_event(f->store->inner, room_id, "m.room.name", "", NULL);
	return json != NULL;
}

/* ── Tests ───────────────────────────────────────────────────────────── */

static void
test_rollback(void)
{
	BatchFixture f;
	g_autofree gchar *body = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;

	setup(&f, MATRIX_SYNC_MODE_V2);
	g_assert_true(matrix_client_load_from_store(f.client, NULL));

	/* Three rooms, three state events each: the 8th state write fails,
	 * in the third room.  matrix_client_process_sync_internal() applies
	 * everything in one store batch, so nothing of the first two rooms
	 * may persist either. */
	body = v2_response("s1", 0, 3, 2);
	node = json_from_string(body, NULL);
	f.store->fail_after = 7;
	g_assert_false(matrix_client_process_sync_internal(f.client, json_node_get_object(node), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_assert_cmpuint(f.store->rollbacks, ==, 1);
	g_assert_cmpuint(f.store->commits, ==, 0);
	g_assert_false(stored_room(&f, 0));
	g_assert_false(stored_room(&f, 1));
	g_assert_false(stored_room(&f, 2));

	/* The store still works: the same batch, healthy, commits once. */
	g_clear_error(&error);
	f.store->fail_after = -1;
	g_assert_true(matrix_client_process_sync_internal(f.client, json_node_get_object(node), &error));
	g_assert_no_error(error);
	g_assert_cmpuint(f.store->commits, ==, 1);
	g_assert_true(stored_room(&f, 0));
	g_assert_true(stored_room(&f, 2));
	teardown(&f);
}

static void
test_v2_position_not_committed(void)
{
	BatchFixture f;
	g_autofree gchar *body = NULL;
	g_autofree gchar *token = NULL;

	setup(&f, MATRIX_SYNC_MODE_V2);
	/* One room per chunk; the 4th room's state write fails: rooms 0-2
	 * were committed in their own chunks, room 3's chunk is rolled back,
	 * and the token must not be in the store. */
	matrix_client_set_sync_chunk_us_internal(f.client, 0);
	body = v2_response("s1", 0, 5, 1);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, body, NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, body, NULL, NULL);
	f.store->fail_after = 9;
	matrix_client_start_sync(f.client);
	run_until_rollback(&f);
	token = matrix_store_get_sync_token(MATRIX_STORE(f.store), NULL);
	g_assert_null(token);
	g_assert_true(stored_room(&f, 2));
	g_assert_false(stored_room(&f, 3));
	g_assert_false(stored_room(&f, 4));
	g_assert_null(matrix_sync_v2_get_since(MATRIX_SYNC_V2(matrix_client_get_sync_provider(f.client))));

	/* The retry (same token, after the back-off) applies everything and
	 * commits the token with its last chunk. */
	f.store->fail_after = -1;
	run_until_stopped(&f);
	g_assert_cmpuint(f.synced, ==, 1);
	token = matrix_store_get_sync_token(MATRIX_STORE(f.store), NULL);
	g_assert_cmpstr(token, ==, "s1");
	g_assert_true(stored_room(&f, 4));
	g_assert_null(strstr(nth_request(f.mock, SYNC_PATH, 1)->query, "since="));
	teardown(&f);
}

static void
test_sliding_position_not_committed(void)
{
	BatchFixture f;
	g_autofree gchar *body = NULL;
	g_autofree gchar *pos = NULL;
	g_autofree gchar *td = NULL;
	MatrixSlidingSync *sync;

	setup(&f, MATRIX_SYNC_MODE_SLIDING);
	sync = MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client));
	matrix_client_set_sync_chunk_us_internal(f.client, 0);
	body = ss_response("p1", 5, 0, 5, 1);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, body, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, body, NULL, NULL);
	f.store->fail_after = 13;   /* the 5th room, the last chunk */
	matrix_client_start_sync(f.client);
	run_until_rollback(&f);
	pos = matrix_store_get_value(MATRIX_STORE(f.store), MATRIX_STORE_KEY_SLIDING_SYNC_POS, NULL);
	td = matrix_store_get_value(MATRIX_STORE(f.store), MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE, NULL);
	g_assert_null(pos);
	g_assert_null(td);
	g_assert_null(matrix_sliding_sync_get_pos(sync));
	g_assert_true(stored_room(&f, 3));
	g_assert_false(stored_room(&f, 4));

	f.store->fail_after = -1;
	run_until_stopped(&f);
	pos = matrix_store_get_value(MATRIX_STORE(f.store), MATRIX_STORE_KEY_SLIDING_SYNC_POS, NULL);
	td = matrix_store_get_value(MATRIX_STORE(f.store), MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE, NULL);
	g_assert_cmpstr(pos, ==, "p1");
	g_assert_cmpstr(td, ==, "td-p1");
	g_assert_cmpstr(matrix_sliding_sync_get_pos(sync), ==, "p1");
	g_assert_true(stored_room(&f, 4));
	/* the retry started over from no position */
	g_assert_null(strstr(nth_request(f.mock, SS_PATH, 1)->query, "pos="));
	teardown(&f);
}

/* A 1 ms timeout: counts runs, and runs while a batch is half applied. */
static gboolean
on_tick(
	gpointer user_data
){
	BatchFixture *f;
	MatrixSyncProgress *progress;
	guint loaded;

	f = user_data;
	progress = matrix_client_get_sync_progress(f->client);
	loaded = matrix_sync_progress_get_rooms_loaded(progress);
	f->ticks++;
	if (matrix_sync_progress_get_loading(progress) &&
	    matrix_sync_progress_get_stage(progress) == MATRIX_SYNC_STAGE_ROOMS && loaded > 0 &&
	    loaded < matrix_sync_progress_get_rooms_total(progress))
		f->ticks_inside++;
	return G_SOURCE_CONTINUE;
}

static void
test_main_loop_responsive(void)
{
	BatchFixture f;
	g_autofree gchar *body = NULL;
	guint tick;

	setup(&f, MATRIX_SYNC_MODE_SLIDING);
	/* 200 rooms of 20 events: a first sync of 4000 events, applied in
	 * chunks of at most 2 ms (the default is 20 ms; smaller here so the
	 * case does not depend on the machine's speed). */
	matrix_client_set_sync_chunk_us_internal(f.client, 2000);
	body = ss_response("p1", 200, 0, 200, 20);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, body, NULL, NULL);
	tick = g_timeout_add(1, on_tick, &f);
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	g_source_remove(tick);

	/* The main loop ran (our timeout fired) between chunks, with part of
	 * the batch applied, and every chunk was its own store batch. */
	g_assert_cmpuint(f.ticks_inside, >=, 2);
	g_assert_cmpuint(f.store->commits, >=, 2);
	g_assert_cmpuint(f.store->rollbacks, ==, 0);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_client_get_rooms(f.client)), ==, 200);
	g_assert_true(stored_room(&f, 199));
	teardown(&f);
}

static void
test_progress_v2(void)
{
	BatchFixture f;
	g_autofree gchar *body = NULL;
	MatrixSyncProgress *progress;

	setup(&f, MATRIX_SYNC_MODE_V2);
	progress = matrix_client_get_sync_progress(f.client);
	g_assert_false(matrix_sync_progress_get_loading(progress));
	g_assert_cmpint(matrix_sync_progress_get_stage(progress), ==, MATRIX_SYNC_STAGE_IDLE);
	g_assert_cmpfloat(matrix_sync_progress_get_fraction(progress), ==, 0.0);
	body = v2_response("s1", 0, 7, 2);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, body, NULL, NULL);
	matrix_client_set_sync_chunk_us_internal(f.client, 0);
	/* the load opens once the store's thread says there is no stored
	 * token (read off the main loop): f.loading_seen below */
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);

	/* loading while it ran, rooms counted one by one, then done: 7 of 7 */
	g_assert_true(f.loading_seen);
	g_assert_cmpuint(f.max_loaded, ==, 7);
	g_assert_false(matrix_sync_progress_get_loading(progress));
	g_assert_cmpuint(matrix_sync_progress_get_rooms_loaded(progress), ==, 7);
	g_assert_cmpuint(matrix_sync_progress_get_rooms_total(progress), ==, 7);
	g_assert_cmpfloat(matrix_sync_progress_get_fraction(progress), ==, 1.0);
	g_assert_cmpint(matrix_sync_progress_get_stage(progress), ==, MATRIX_SYNC_STAGE_IDLE);
	g_assert_cmpuint(f.progress_notifies, >=, 7);
	teardown(&f);
}

static void
test_progress_sliding_growing(void)
{
	BatchFixture f;
	g_autofree gchar *r1 = NULL;
	g_autofree gchar *r2 = NULL;
	g_autofree gchar *r3 = NULL;
	g_autofree gchar *r4 = NULL;
	MatrixSlidingSync *sync;
	MatrixSlidingSyncList *all;
	MatrixSyncProgress *progress;
	gint64 start;
	gint64 end;

	setup(&f, MATRIX_SYNC_MODE_SLIDING);
	sync = MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client));
	progress = matrix_client_get_sync_progress(f.client);
	all = matrix_sliding_sync_get_list(sync, MATRIX_SLIDING_SYNC_DEFAULT_LIST);
	g_assert_nonnull(all);
	g_assert_false(matrix_sliding_sync_list_get_growing(all));
	matrix_sliding_sync_list_clear_ranges(all);
	matrix_sliding_sync_list_add_range(all, 0, 9);
	matrix_sliding_sync_list_set_growing(all, 2, 2);
	g_assert_true(matrix_sliding_sync_list_get_growing(all));

	/* 5 rooms: windows [0,1], [0,3], [0,5] (covers them), then the
	 * list's own range [0,9] and a long-poll. */
	r1 = ss_response("p1", 5, 0, 2, 1);
	r2 = ss_response("p2", 5, 2, 2, 1);
	r3 = ss_response("p3", 5, 4, 1, 1);
	r4 = ss_response("p4", 5, 0, 0, 0);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, r1, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, r2, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, r3, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, r4, NULL, NULL);
	f.stop_after = 4;
	matrix_client_start_sync(f.client);
	g_assert_false(matrix_sliding_sync_list_get_fully_loaded(all));
	/* the load opens once the store's thread says there is no stored
	 * position (read off the main loop): f.loading_seen below */
	run_until_stopped(&f);

	requested_range(nth_request(f.mock, SS_PATH, 0), &start, &end);
	g_assert_cmpint(start, ==, 0);
	g_assert_cmpint(end, ==, 1);
	g_assert_nonnull(strstr(nth_request(f.mock, SS_PATH, 0)->query, "timeout=0"));
	requested_range(nth_request(f.mock, SS_PATH, 1), &start, &end);
	g_assert_cmpint(end, ==, 3);
	g_assert_nonnull(strstr(nth_request(f.mock, SS_PATH, 1)->query, "timeout=0"));
	requested_range(nth_request(f.mock, SS_PATH, 2), &start, &end);
	g_assert_cmpint(end, ==, 5);
	g_assert_nonnull(strstr(nth_request(f.mock, SS_PATH, 2)->query, "timeout=0"));
	requested_range(nth_request(f.mock, SS_PATH, 3), &start, &end);
	g_assert_cmpint(end, ==, 9);
	g_assert_null(strstr(nth_request(f.mock, SS_PATH, 3)->query, "timeout=0"));

	/* The load: a total from the first answer on, 5 of 5 at the end. */
	g_assert_true(f.loading_seen);
	g_assert_cmpuint(f.max_loaded, ==, 5);
	g_assert_false(matrix_sync_progress_get_loading(progress));
	g_assert_cmpuint(matrix_sync_progress_get_rooms_loaded(progress), ==, 5);
	g_assert_cmpuint(matrix_sync_progress_get_rooms_total(progress), ==, 5);
	g_assert_true(matrix_sliding_sync_list_get_fully_loaded(all));
	g_assert_cmpuint(g_list_model_get_n_items(matrix_client_get_rooms(f.client)), ==, 5);
	teardown(&f);
}

static void
test_growing_resume(void)
{
	BatchFixture f;
	g_autofree gchar *r1 = NULL;
	MatrixSlidingSync *sync;
	MatrixSlidingSyncList *all;
	gint64 start;
	gint64 end;

	setup(&f, MATRIX_SYNC_MODE_SLIDING);
	sync = MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client));
	all = matrix_sliding_sync_get_list(sync, MATRIX_SLIDING_SYNC_DEFAULT_LIST);
	matrix_sliding_sync_list_set_growing(all, 20, 100);
	/* A stored position: not a first sync, so no load and no windows. */
	g_assert_true(matrix_store_set_value(MATRIX_STORE(f.store), MATRIX_STORE_KEY_SLIDING_SYNC_POS, "p9", NULL));
	r1 = ss_response("p10", 3, 0, 0, 0);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, r1, NULL, NULL);
	matrix_client_start_sync(f.client);
	g_assert_false(matrix_sync_progress_get_loading(matrix_client_get_sync_progress(f.client)));
	run_until_stopped(&f);
	/* the stored position was read (off the main loop): no windows */
	g_assert_true(matrix_sliding_sync_list_get_fully_loaded(all));
	requested_range(nth_request(f.mock, SS_PATH, 0), &start, &end);
	g_assert_cmpint(end, ==, 499);
	g_assert_nonnull(strstr(nth_request(f.mock, SS_PATH, 0)->query, "pos=p9"));
	/* an answer at once, news or none; the long-poll comes after it */
	g_assert_nonnull(strstr(nth_request(f.mock, SS_PATH, 0)->query, "timeout=0"));
	g_assert_false(f.loading_seen);
	teardown(&f);
}

static void
test_growing_empty(void)
{
	BatchFixture f;
	g_autofree gchar *r1 = NULL;
	MatrixSlidingSyncList *all;
	MatrixSyncProgress *progress;

	setup(&f, MATRIX_SYNC_MODE_SLIDING);
	all = matrix_sliding_sync_get_list(MATRIX_SLIDING_SYNC(matrix_client_get_sync_provider(f.client)),
	                                   MATRIX_SLIDING_SYNC_DEFAULT_LIST);
	matrix_sliding_sync_list_set_growing(all, 20, 100);
	progress = matrix_client_get_sync_progress(f.client);
	r1 = ss_response("p1", 0, 0, 0, 0);
	mock_homeserver_add_response(f.mock, "POST", SS_PATH, 200, r1, NULL, NULL);
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	/* an account without rooms: the first answer completes the load */
	g_assert_true(matrix_sliding_sync_list_get_fully_loaded(all));
	g_assert_false(matrix_sync_progress_get_loading(progress));
	g_assert_cmpuint(matrix_sync_progress_get_rooms_total(progress), ==, 0);
	teardown(&f);
}

static void
test_growing_api(void)
{
	g_autoptr(MatrixSlidingSyncList) list = NULL;
	g_autoptr(JsonObject) json = NULL;
	JsonArray *ranges;

	list = matrix_sliding_sync_list_new("test");
	matrix_sliding_sync_list_add_range(list, 10, 49);
	matrix_sliding_sync_list_set_growing(list, 5, 10);

	/* the window starts at the range's start */
	json = matrix_sliding_sync_list_to_json(list);
	ranges = json_object_get_array_member(json, "ranges");
	g_assert_cmpuint(json_array_get_length(ranges), ==, 1);
	g_assert_cmpint(json_array_get_int_element(json_array_get_array_element(ranges, 0), 0), ==, 10);
	g_assert_cmpint(json_array_get_int_element(json_array_get_array_element(ranges, 0), 1), ==, 14);

	/* off again: the ranges as added */
	matrix_sliding_sync_list_set_growing(list, 0, 0);
	g_assert_false(matrix_sliding_sync_list_get_growing(list));
	g_assert_true(matrix_sliding_sync_list_get_fully_loaded(list));
	g_clear_pointer(&json, json_object_unref);
	json = matrix_sliding_sync_list_to_json(list);
	ranges = json_object_get_array_member(json, "ranges");
	g_assert_cmpint(json_array_get_int_element(json_array_get_array_element(ranges, 0), 1), ==, 49);

	/* a half-set pair is a programmer error */
	if (g_test_undefined())
	{
		g_test_expect_message("Matrix", G_LOG_LEVEL_CRITICAL, "*first == 0*");
		matrix_sliding_sync_list_set_growing(list, 5, 0);
		g_test_assert_expected_messages();
		g_assert_false(matrix_sliding_sync_list_get_growing(list));
	}
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/sync-batch/rollback", test_rollback);
	g_test_add_func("/sync-batch/v2/position-not-committed", test_v2_position_not_committed);
	g_test_add_func("/sync-batch/sliding/position-not-committed", test_sliding_position_not_committed);
	g_test_add_func("/sync-batch/main-loop-responsive", test_main_loop_responsive);
	g_test_add_func("/sync-batch/progress/v2", test_progress_v2);
	g_test_add_func("/sync-batch/progress/sliding-growing", test_progress_sliding_growing);
	g_test_add_func("/sync-batch/growing/resume", test_growing_resume);
	g_test_add_func("/sync-batch/growing/empty", test_growing_empty);
	g_test_add_func("/sync-batch/growing/api", test_growing_api);
	return g_test_run();
}
