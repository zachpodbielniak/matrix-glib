/* test-store-thread.c - the SQL store writes and reads on a thread of its own
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Every case holds the store's thread on a gate (a job that waits until
 * the test opens it) and checks what the main loop can do meanwhile:
 * write without waiting, read back what is queued, restore and sync
 * without blocking.  Then it opens the gate and checks the disk.
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "store/matrix-store-writer-private.h"

#include <orm.h>
#include <string.h>
#include <glib/gstdio.h>

#define ROOM "!r:example.org"
#define NAME_EVENT \
	"{\"type\":\"m.room.name\",\"state_key\":\"\",\"sender\":\"@alice:example.org\"," \
	"\"event_id\":\"$name\",\"origin_server_ts\":1,\"content\":{\"name\":\"Kitchen\"}}"

/* ── Fixture ─────────────────────────────────────────────────────────── */

typedef struct
{
	gchar       *dir;
	gchar       *path;
	MatrixStore *store;
	MatrixStore *peek;      /* another connection: what is on disk */
} Fixture;

static GBytes *
test_key(void)
{
	guint8 key[MATRIX_STORE_KEY_LEN];

	memset(key, 0x6b, sizeof(key));
	return matrix_secure_bytes_new(key, sizeof(key));
}

static void
setup(
	Fixture *f
){
	g_autoptr(GBytes) key = test_key();
	g_autoptr(GError) error = NULL;

	memset(f, 0, sizeof(*f));
	f->dir = g_dir_make_tmp("matrix-store-thread-XXXXXX", NULL);
	f->path = g_build_filename(f->dir, "state", "store.db", NULL);
	f->store = MATRIX_STORE(matrix_store_sql_new(f->path, key, &error));
	g_assert_no_error(error);
	f->peek = matrix_store_open_thread_handle(f->store, &error);
	g_assert_no_error(error);
}

static void
teardown(
	Fixture *f
){
	g_autofree gchar *state = g_path_get_dirname(f->path);
	g_autofree gchar *wal = g_strconcat(f->path, "-wal", NULL);
	g_autofree gchar *shm = g_strconcat(f->path, "-shm", NULL);

	g_clear_object(&f->peek);
	g_clear_object(&f->store);
	g_remove(f->path);
	g_remove(wal);
	g_remove(shm);
	g_rmdir(state);
	g_rmdir(f->dir);
	g_free(f->path);
	g_free(f->dir);
}

/* ── The gate ────────────────────────────────────────────────────────── */

typedef struct
{
	GMutex   lock;
	GCond    cond;
	gboolean entered;
	gboolean open;
	gboolean finished;
} Gate;

static gpointer
gate_wait(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	Gate *gate = data;

	g_mutex_lock(&gate->lock);
	gate->entered = TRUE;
	g_cond_broadcast(&gate->cond);
	while (!gate->open)
		g_cond_wait(&gate->cond, &gate->lock);
	g_mutex_unlock(&gate->lock);
	return GINT_TO_POINTER(1);
}

static void
on_gate_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	Gate *gate = user_data;

	g_assert_nonnull(matrix_store_run_finish_internal(MATRIX_STORE(source), result, NULL));
	gate->finished = TRUE;
}

/* Holds the store's thread until gate_open(). */
static void
gate_close(
	Fixture *f,
	Gate    *gate
){
	memset(gate, 0, sizeof(*gate));
	g_mutex_init(&gate->lock);
	g_cond_init(&gate->cond);
	matrix_store_run_async_internal(f->store, gate_wait, gate, NULL, NULL, NULL, on_gate_done, gate);
	g_mutex_lock(&gate->lock);
	while (!gate->entered)
		g_cond_wait(&gate->cond, &gate->lock);
	g_mutex_unlock(&gate->lock);
}

static void
gate_open(
	Gate *gate
){
	g_mutex_lock(&gate->lock);
	gate->open = TRUE;
	g_cond_broadcast(&gate->cond);
	g_mutex_unlock(&gate->lock);
	while (!gate->finished)
		g_main_context_iteration(NULL, TRUE);
	g_mutex_clear(&gate->lock);
	g_cond_clear(&gate->cond);
}

static gboolean
strv_has(
	gchar      **strv,
	const gchar *item
){
	return strv != NULL && g_strv_contains((const gchar * const *)strv, item);
}

/* Runs the main loop for @ms whatever comes. */
static gboolean
on_spin_done(
	gpointer user_data
){
	*(gboolean *)user_data = TRUE;
	return G_SOURCE_REMOVE;
}

static void
spin(
	guint ms
){
	gboolean done = FALSE;

	g_timeout_add(ms, on_spin_done, &done);
	while (!done)
		g_main_context_iteration(NULL, TRUE);
}

/* ── Writes ──────────────────────────────────────────────────────────── */

/*
 * While the thread is held, a whole batch is written and committed on
 * the main loop at once; the store answers every read from what is
 * queued (keyed items, lists merged), and nothing is on disk until the
 * thread runs.  A rolled-back batch leaves no trace; a queued deletion
 * hides what is on disk.
 */
static void
test_writes(void)
{
	Fixture f;
	Gate gate;
	g_autoptr(GError) error = NULL;
	gchar *value;
	gchar **list;

	setup(&f);
	gate_close(&f, &gate);

	g_assert_true(matrix_store_begin_batch(f.store, &error));
	g_assert_true(matrix_store_set_value(f.store, "k", "v", &error));
	g_assert_true(matrix_store_set_state_event(f.store, ROOM, "m.room.name", "", NAME_EVENT, &error));
	g_assert_true(matrix_store_set_pickle(f.store, "olm", "s1", "pickle", &error));
	g_assert_true(matrix_store_set_account_data(f.store, NULL, "m.direct", "{}", &error));
	g_assert_true(matrix_store_add_timeline_event(f.store, ROOM, "$e1", "{\"event_id\":\"$e1\"}", FALSE, NULL,
	                                              &error));
	g_assert_true(matrix_store_set_pagination_token(f.store, ROOM, "t1", &error));
	g_assert_true(matrix_store_commit_batch(f.store, &error));
	g_assert_no_error(error);

	/* the main loop reads what is queued */
	value = matrix_store_get_value(f.store, "k", &error);
	g_assert_cmpstr(value, ==, "v");
	g_free(value);
	value = matrix_store_get_state_event(f.store, ROOM, "m.room.name", "", &error);
	g_assert_cmpstr(value, ==, NAME_EVENT);
	g_free(value);
	list = matrix_store_get_state_events(f.store, ROOM, NULL, &error);
	g_assert_true(strv_has(list, NAME_EVENT));
	g_strfreev(list);
	list = matrix_store_get_state_events(f.store, ROOM, "m.room.name", &error);
	g_assert_cmpuint(g_strv_length(list), ==, 1);
	g_strfreev(list);
	list = matrix_store_list_pickle_ids(f.store, "olm", &error);
	g_assert_true(strv_has(list, "s1"));
	g_strfreev(list);
	value = matrix_store_get_account_data(f.store, NULL, "m.direct", &error);
	g_assert_cmpstr(value, ==, "{}");
	g_free(value);
	value = matrix_store_get_pagination_token(f.store, ROOM, &error);
	g_assert_cmpstr(value, ==, "t1");
	g_free(value);
	g_assert_no_error(error);

	/* none of it is on disk yet */
	value = matrix_store_get_value(f.peek, "k", &error);
	g_assert_null(value);
	list = matrix_store_list_pickle_ids(f.peek, "olm", &error);
	g_assert_cmpuint(g_strv_length(list), ==, 0);
	g_strfreev(list);

	/* a rolled-back batch leaves no trace */
	g_assert_true(matrix_store_begin_batch(f.store, &error));
	g_assert_true(matrix_store_set_value(f.store, "k", "rolled back", &error));
	value = matrix_store_get_value(f.store, "k", &error);
	g_assert_cmpstr(value, ==, "rolled back");
	g_free(value);
	matrix_store_rollback_batch(f.store);
	value = matrix_store_get_value(f.store, "k", &error);
	g_assert_cmpstr(value, ==, "v");
	g_free(value);

	/* the thread runs: everything is on disk, in one transaction */
	gate_open(&gate);
	g_assert_true(matrix_store_flush(f.store, &error));
	g_assert_no_error(error);
	value = matrix_store_get_value(f.peek, "k", &error);
	g_assert_cmpstr(value, ==, "v");
	g_free(value);
	value = matrix_store_get_state_event(f.peek, ROOM, "m.room.name", "", &error);
	g_assert_cmpstr(value, ==, NAME_EVENT);
	g_free(value);
	list = matrix_store_get_timeline(f.peek, ROOM, G_MAXINT64, 10, NULL, &error);
	g_assert_cmpuint(g_strv_length(list), ==, 1);
	g_strfreev(list);

	/* a queued deletion hides what is on disk, in keyed reads and lists */
	gate_close(&f, &gate);
	g_assert_true(matrix_store_set_value(f.store, "k", NULL, &error));
	g_assert_true(matrix_store_set_pickle(f.store, "olm", "s1", NULL, &error));
	g_assert_true(matrix_store_set_state_event(f.store, ROOM, "m.room.name", "", NULL, &error));
	value = matrix_store_get_value(f.store, "k", &error);
	g_assert_null(value);
	list = matrix_store_list_pickle_ids(f.store, "olm", &error);
	g_assert_false(strv_has(list, "s1"));
	g_strfreev(list);
	list = matrix_store_get_state_events(f.store, ROOM, NULL, &error);
	g_assert_cmpuint(g_strv_length(list), ==, 0);
	g_strfreev(list);
	value = matrix_store_get_value(f.peek, "k", &error);
	g_assert_cmpstr(value, ==, "v");
	g_free(value);
	gate_open(&gate);
	g_assert_true(matrix_store_flush(f.store, &error));
	value = matrix_store_get_value(f.peek, "k", &error);
	g_assert_null(value);
	g_assert_no_error(error);

	/* closing writes what is queued */
	gate_close(&f, &gate);
	g_assert_true(matrix_store_set_value(f.store, "last", "written", &error));
	gate_open(&gate);
	g_clear_object(&f.peek);
	g_clear_object(&f.store);
	{
		g_autoptr(GBytes) key = test_key();

		f.store = MATRIX_STORE(matrix_store_sql_new(f.path, key, &error));
		g_assert_no_error(error);
		value = matrix_store_get_value(f.store, "last", &error);
		g_assert_cmpstr(value, ==, "written");
		g_free(value);
	}
	teardown(&f);
}

/* Runs @sql on the open store's file through a connection of its own. */
static void
run_on_file(
	Fixture     *f,
	const gchar *sql
){
	g_autoptr(GBytes) key = test_key();
	g_autoptr(OrmEngine) engine = NULL;
	g_autoptr(OrmConnection) connection = NULL;
	g_autoptr(GError) error = NULL;
	gconstpointer data;
	gsize len;

	engine = orm_engine_new_sqlite(f->path, &error);
	g_assert_no_error(error);
	data = g_bytes_get_data(key, &len);
	g_assert_true(orm_engine_set_encryption_key(engine, data, len, &error));
	connection = orm_engine_connect(engine, &error);
	g_assert_no_error(error);
	g_assert_true(orm_connection_execute(connection, sql, &error));
	g_assert_no_error(error);
	orm_connection_close(connection);
}

static void
assert_value(
	MatrixStore *store,
	const gchar *key,
	const gchar *expected
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *value = matrix_store_get_value(store, key, &error);

	g_assert_no_error(error);
	g_assert_cmpstr(value, ==, expected);
}

/*
 * A write that fails (here: its table is gone for a while, as on a full
 * disk) holds the writes after it: nothing lands out of order, a flush
 * and a batch say so, single writes queue up and reads still answer
 * with them.  Once the disk takes writes the next try lands everything
 * in order and the store works again.  The failure used to be kept for
 * the life of the process: sync repeated the same batch for ever.
 */
static void
test_failed_write_recovers(void)
{
	Fixture f;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *pickle = NULL;
	gint64 deadline;

	setup(&f);
	run_on_file(&f, "ALTER TABLE kv RENAME TO kv_away");
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*A store write failed*");
	g_assert_true(matrix_store_set_value(f.store, "first", "1", &error));
	g_assert_true(matrix_store_set_pickle(f.store, "olm", "s1", "ratchet", &error));
	g_assert_false(matrix_store_flush(f.store, &error));
	g_test_assert_expected_messages();
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_clear_error(&error);

	/* the pickle's own table is fine, but it is behind the failed write */
	pickle = matrix_store_get_pickle(f.peek, "olm", "s1", &error);
	g_assert_null(pickle);
	g_assert_no_error(error);

	/* held: refused as a batch, queued and readable as single writes */
	g_assert_false(matrix_store_begin_batch(f.store, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_clear_error(&error);
	g_assert_true(matrix_store_set_pickle(f.store, "olm", "s2", "later", &error));
	assert_value(f.store, "first", "1");
	pickle = matrix_store_get_pickle(f.store, "olm", "s2", &error);
	g_assert_cmpstr(pickle, ==, "later");
	g_clear_pointer(&pickle, g_free);
	g_assert_false(matrix_store_flush(f.store, &error));
	g_clear_error(&error);

	/* the disk is back: a refused batch alone gets the store going */
	run_on_file(&f, "ALTER TABLE kv_away RENAME TO kv");
	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (!matrix_store_begin_batch(f.store, NULL))
	{
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		g_usleep(1000);
	}
	g_assert_true(matrix_store_set_value(f.store, "first", "2", &error));
	g_assert_true(matrix_store_commit_batch(f.store, &error));
	g_assert_true(matrix_store_flush(f.store, &error));
	g_assert_no_error(error);
	assert_value(f.peek, "first", "2");
	pickle = matrix_store_get_pickle(f.peek, "olm", "s1", &error);
	g_assert_cmpstr(pickle, ==, "ratchet");
	g_clear_pointer(&pickle, g_free);
	pickle = matrix_store_get_pickle(f.peek, "olm", "s2", &error);
	g_assert_cmpstr(pickle, ==, "later");
	teardown(&f);
}

/*
 * A pickle queued before the ids are listed is in the list, also when
 * the thread writes it while the list is being made.
 */
static void
test_list_during_write(void)
{
	Fixture f;
	g_autoptr(GError) error = NULL;
	guint i;

	setup(&f);
	for (i = 0; i < 3000; i++)
	{
		g_autofree gchar *id = g_strdup_printf("s%u", i % 20);
		g_auto(GStrv) ids = NULL;

		g_assert_true(matrix_store_set_pickle(f.store, "olm", id, "p", &error));
		if (i % 3 == 0)
			g_usleep(i % 200);   /* move the write across the reads */
		ids = matrix_store_list_pickle_ids(f.store, "olm", &error);
		g_assert_no_error(error);
		if (!strv_has(ids, id))
			g_error("round %u: %s is missing", i, id);
		g_assert_true(matrix_store_set_pickle(f.store, "olm", id, NULL, &error));
		g_assert_true(matrix_store_flush(f.store, &error));
	}
	teardown(&f);
}

/* ── The client ──────────────────────────────────────────────────────── */

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
} Client;

static void
client_new(
	Client      *c,
	MatrixStore *store
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;

	c->mock = mock_homeserver_new();
	http = mock_http_new(c->mock);
	c->client = matrix_client_new(http, NULL, store);
	session = matrix_session_new(mock_homeserver_get_url(c->mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(c->client, session, NULL));
}

static void
client_free(
	Client *c
){
	g_clear_object(&c->client);
	mock_homeserver_free(c->mock);
}

/* A sync response: @n messages in ROOM, with its name. */
static JsonObject *
sync_response(
	guint n
){
	g_autoptr(GString) events = g_string_new(NULL);
	g_autofree gchar *json = NULL;
	JsonNode *root;
	JsonObject *object;
	guint i;

	for (i = 0; i < n; i++)
		g_string_append_printf(events,
		                       "%s{\"type\":\"m.room.message\",\"sender\":\"@bob:example.org\",\"event_id\":\"$m%u\","
		                       "\"origin_server_ts\":%u,\"content\":{\"msgtype\":\"m.text\",\"body\":\"m%u\"}}",
		                       i > 0 ? "," : "", i, 1000 + i, i);
	json = g_strdup_printf("{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"" ROOM "\":{"
	                       "\"state\":{\"events\":[" NAME_EVENT "]},"
	                       "\"timeline\":{\"limited\":false,\"events\":[%s]}}}}}", events->str);
	root = json_from_string(json, NULL);
	object = json_object_ref(json_node_get_object(root));
	json_node_unref(root);
	return object;
}

static void
on_result(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	*(GAsyncResult **)user_data = g_object_ref(result);
}

/*
 * A start-up restore reads on the store's thread: while it is held, the
 * main loop runs and no room appears; then the rooms come, with their
 * names and newest messages.  Back-pagination from the store reads
 * there too.
 */
static void
test_restore(void)
{
	Fixture f;
	Gate gate;
	Client first;
	Client second;
	g_autoptr(JsonObject) response = sync_response(70);
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRoom *room;
	MatrixTimeline *timeline;
	guint shown;

	setup(&f);
	client_new(&first, f.store);
	g_assert_true(matrix_client_process_sync_internal(first.client, response, &error));
	g_assert_no_error(error);
	client_free(&first);
	g_assert_true(matrix_store_flush(f.store, &error));

	client_new(&second, f.store);
	gate_close(&f, &gate);
	matrix_client_load_from_store_async(second.client, NULL, on_result, &result);
	spin(100);
	g_assert_null(result);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_client_get_rooms(second.client)), ==, 0);
	gate_open(&gate);
	while (result == NULL)
		g_main_context_iteration(NULL, TRUE);
	g_assert_true(matrix_client_load_from_store_finish(second.client, result, &error));
	g_assert_no_error(error);
	room = matrix_client_get_room(second.client, ROOM);
	g_assert_nonnull(room);
	g_assert_cmpstr(matrix_room_get_name(room), ==, "Kitchen");
	timeline = matrix_room_get_timeline(room);
	shown = g_list_model_get_n_items(G_LIST_MODEL(timeline));
	g_assert_cmpuint(shown, ==, MATRIX_TIMELINE_RESTORE_LIMIT);

	/* older stored events: read on the thread too */
	g_clear_object(&result);
	gate_close(&f, &gate);
	matrix_timeline_paginate_backwards_async(timeline, 10, NULL, on_result, &result);
	spin(50);
	g_assert_null(result);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, shown);
	gate_open(&gate);
	while (result == NULL)
		g_main_context_iteration(NULL, TRUE);
	g_assert_true(matrix_timeline_paginate_backwards_finish(timeline, result, &error));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, shown + 10);

	/* the synchronous load still works (programs, tests) */
	client_free(&second);
	client_new(&second, f.store);
	g_assert_true(matrix_client_load_from_store(second.client, &error));
	g_assert_nonnull(matrix_client_get_room(second.client, ROOM));
	client_free(&second);
	teardown(&f);
}

/*
 * A sync batch is applied on the main loop and written on the thread;
 * it completes (and the provider may acknowledge it) only once it is on
 * disk, and waiting for that does not hold the main loop.  (The room is
 * known before the gate closes: a room a batch brings first is read
 * from the store on the thread before the batch applies; test-loop-io.c
 * covers that.)
 */
static void
test_sync_waits_for_disk(void)
{
	Fixture f;
	Gate gate;
	Client c;
	g_autoptr(JsonObject) known = sync_response(1);
	g_autoptr(JsonObject) response = sync_response(3);
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *commit[] = { "sync.token", "s1", NULL };
	g_autofree gchar *token = NULL;

	setup(&f);
	client_new(&c, f.store);
	g_assert_true(matrix_client_load_from_store(c.client, &error));
	g_assert_true(matrix_client_process_sync_internal(c.client, known, &error));
	g_assert_true(matrix_store_flush(f.store, &error));
	g_assert_no_error(error);
	gate_close(&f, &gate);
	matrix_client_process_sync_async_internal(c.client, response, commit, NULL, on_result, &result);
	spin(150);
	/* applied (the room is there) but not done: not on disk */
	g_assert_nonnull(matrix_client_get_room(c.client, ROOM));
	g_assert_null(result);
	token = matrix_store_get_value(f.peek, "sync.token", &error);
	g_assert_null(token);
	gate_open(&gate);
	while (result == NULL)
		g_main_context_iteration(NULL, TRUE);
	g_assert_true(matrix_client_process_sync_finish_internal(c.client, result, &error));
	g_assert_no_error(error);
	token = matrix_store_get_value(f.peek, "sync.token", &error);
	g_assert_cmpstr(token, ==, "s1");
	client_free(&c);
	teardown(&f);
}

/* ── A result nobody takes ───────────────────────────────────────────── */

static gpointer
make_result(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	return data;            /* the counter, handed back as the result */
}

static void
count_free(
	gpointer data
){
	(*(guint *)data)++;
}

static void
on_cancelled_run(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	g_assert_null(matrix_store_run_finish_internal(MATRIX_STORE(source), result, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	*(gboolean *)user_data = TRUE;
}

/*
 * A job that ran on the store's thread and was cancelled before its
 * answer reached the main loop (a sync stopped while its start read was
 * out): the caller gets G_IO_ERROR_CANCELLED and the result is freed
 * once.  It leaked: the writer's task had no free function for it.
 */
static void
test_cancelled_result_freed(void)
{
	Fixture f;
	Gate gate;
	g_autoptr(GCancellable) cancellable = g_cancellable_new();
	guint freed = 0;
	gboolean done = FALSE;

	setup(&f);
	matrix_store_run_async_internal(f.store, make_result, &freed, NULL, count_free, cancellable,
	                                on_cancelled_run, &done);
	/* the gate queued behind it is entered only once the job has run */
	gate_close(&f, &gate);
	g_cancellable_cancel(cancellable);
	gate_open(&gate);
	while (!done)
		g_main_context_iteration(NULL, TRUE);
	spin(20);
	g_assert_cmpuint(freed, ==, 1);
	teardown(&f);
}


int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/store-thread/writes", test_writes);
	g_test_add_func("/store-thread/failed-write-recovers", test_failed_write_recovers);
	g_test_add_func("/store-thread/list-during-write", test_list_during_write);
	g_test_add_func("/store-thread/restore", test_restore);
	g_test_add_func("/store-thread/sync-waits-for-disk", test_sync_waits_for_disk);
	g_test_add_func("/store-thread/cancelled-result-freed", test_cancelled_result_freed);
	return g_test_run();
}
