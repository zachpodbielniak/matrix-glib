/* test-loop-io.c - the client's main context never waits for the store
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A test hook stalls every statement the SQL store runs (on whatever
 * thread runs it) and notes the ones run on the test's own thread, the
 * thread that iterates the clients' main context.  A heartbeat on that
 * context records the longest gap between two ticks.  Each case drives
 * one of the moments that used to read the encrypted store on the main
 * loop and checks that nothing touched the disk there and the loop kept
 * ticking through the stalls:
 *
 *   /off-loop/crypto-start   building the client (the event index opens
 *                            its connection) and starting the E2EE
 *                            machine over persisted state;
 *   /off-loop/first-sight    a Megolm message index seen for the first
 *                            time (the replay records);
 *   /off-loop/sync-start     starting sync v2 and sliding sync from a
 *                            stored position and filter;
 *   /off-loop/replay-across-restart
 *                            an old Megolm index seen again after a
 *                            restart (its record read on the store's
 *                            thread, the event waiting), on a store from
 *                            before the replay bounds;
 *   /off-loop/new-room       a sync batch that brings a room the client
 *                            did not have (restored from the store,
 *                            here a rejoined room with its old name);
 *   /off-loop/unsent         queueing and sending a message (its record
 *                            is on disk before the request), and what a
 *                            restart finds of one that was not sent;
 *   /off-loop/redact-unloaded
 *                            redacting a message only the store has;
 *   /off-loop/drop           dropping the client and its store while
 *                            the store's thread is busy.
 */

#include "mock-e2ee.c"
#include "store/matrix-store-writer-private.h"

#include <string.h>
#include <glib/gstdio.h>

/* How long the hook holds every statement, and the longest gap between
 * two heartbeats the main loop may show meanwhile.  A single statement
 * run on the loop's thread makes the gap at least STALL_MS. */
#define STALL_MS   (150)
#define GAP_MS     (120)
#define BEAT_MS    (2)

/* ── The hook and the heartbeat ──────────────────────────────────────── */

static GThread *loop_thread;
static gint     stall_ms;
static gint     loop_calls;
static gint     all_calls;
static GMutex   first_lock;
static gchar   *first_on_loop;   /* the first statement run on the loop's thread */

static void
io_hook(
	const gchar *what
){
	g_atomic_int_inc(&all_calls);
	if (g_thread_self() == loop_thread)
	{
		g_atomic_int_inc(&loop_calls);
		g_mutex_lock(&first_lock);
		if (first_on_loop == NULL)
			first_on_loop = g_strdup(what);
		g_mutex_unlock(&first_lock);
	}
	if (g_atomic_int_get(&stall_ms) > 0)
		g_usleep((gulong)g_atomic_int_get(&stall_ms) * 1000);
}

typedef struct
{
	gint64 last;
	gint64 max_gap;
	guint  ticks;
	guint  source;
} Beat;

static Beat beat;

static gboolean
on_beat(
	gpointer user_data
){
	gint64 now = g_get_monotonic_time();

	if (now - beat.last > beat.max_gap)
		beat.max_gap = now - beat.last;
	beat.last = now;
	beat.ticks++;
	return G_SOURCE_CONTINUE;
}

/* Starts measuring: every statement stalls, the heartbeat runs. */
static void
probe_begin(void)
{
	g_atomic_int_set(&loop_calls, 0);
	g_atomic_int_set(&all_calls, 0);
	g_mutex_lock(&first_lock);
	g_clear_pointer(&first_on_loop, g_free);
	g_mutex_unlock(&first_lock);
	memset(&beat, 0, sizeof(beat));
	beat.last = g_get_monotonic_time();
	beat.source = g_timeout_add(BEAT_MS, on_beat, NULL);
	g_atomic_int_set(&stall_ms, STALL_MS);
}

/* Stops measuring and checks: the store worked (somewhere), never on
 * the loop's thread, and the loop never stood still for a stall. */
static void
probe_end(
	const gchar *phase
){
	g_atomic_int_set(&stall_ms, 0);
	on_beat(NULL);
	g_source_remove(beat.source);
	g_test_message("%s: %d statements, %d on the main loop (first: %s), %u beats, longest gap %" G_GINT64_FORMAT
	               " ms", phase, g_atomic_int_get(&all_calls), g_atomic_int_get(&loop_calls),
	               first_on_loop != NULL ? first_on_loop : "none", beat.ticks, beat.max_gap / 1000);
	g_assert_cmpint(g_atomic_int_get(&all_calls), >, 0);
	g_assert_cmpstr(first_on_loop, ==, NULL);
	g_assert_cmpint(g_atomic_int_get(&loop_calls), ==, 0);
	g_assert_cmpint(beat.max_gap / 1000, <, GAP_MS);
}

/* ── Stores ──────────────────────────────────────────────────────────── */

typedef struct
{
	gchar *dir;
	gchar *path;
} StoreDir;

static GBytes *
test_key(void)
{
	guint8 key[MATRIX_STORE_KEY_LEN];

	memset(key, 0x5a, sizeof(key));
	return matrix_secure_bytes_new(key, sizeof(key));
}

static MatrixStore *
store_open(
	StoreDir *sd
){
	g_autoptr(GBytes) key = test_key();
	g_autoptr(GError) error = NULL;
	MatrixStoreSql *store;

	if (sd->dir == NULL)
	{
		sd->dir = g_dir_make_tmp("matrix-loop-io-XXXXXX", NULL);
		sd->path = g_build_filename(sd->dir, "store.db", NULL);
	}
	store = matrix_store_sql_new(sd->path, key, &error);
	g_assert_no_error(error);
	return MATRIX_STORE(store);
}

static void
store_dir_free(
	StoreDir *sd
){
	static const gchar * const suffixes[] = { "", "-wal", "-shm", NULL };
	guint i;

	/* a store dropped a moment ago may still be closing */
	matrix_store_sql_wait_closed_internal(sd->path);
	for (i = 0; suffixes[i] != NULL; i++)
	{
		g_autofree gchar *file = g_strconcat(sd->path, suffixes[i], NULL);

		g_remove(file);
	}
	g_rmdir(sd->dir);
	g_free(sd->path);
	g_free(sd->dir);
}

/* ── E2EE: crypto start and a first-seen message ─────────────────────── */

/* A device of @server like e2ee_device_new(), on the SQL store at @sd,
 * not started. */
static E2eeDevice *
sql_device_new(
	MockE2ee    *server,
	const gchar *user_id,
	const gchar *device_id,
	StoreDir    *sd
){
	E2eeDevice *device;

	device = g_new0(E2eeDevice, 1);
	device->server = server;
	device->user_id = g_strdup(user_id);
	device->device_id = g_strdup(device_id);
	device->token = g_strdup_printf("tok-%s", device_id);
	device->store = store_open(sd);
	device->secrets = MATRIX_SECRET_STORE(matrix_secret_store_memory_new());
	g_hash_table_replace(server->tokens, g_strdup(device->token), e2ee_pair(user_id, device_id));
	return device;
}

/* Delivers what is pending for @device the way the sync provider does:
 * the E2EE sections, then the chunked (asynchronous) client path. */
static void
sync_async(
	E2eeDevice *device
){
	g_autoptr(JsonObject) response = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	response = e2ee_sync_response(device->server, device->user_id, device->device_id);
	matrix_crypto_machine_handle_sync_internal(device->machine, response);
	matrix_client_process_sync_async_internal(device->client, response, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_process_sync_finish_internal(device->client, result, &error));
	g_assert_no_error(error);
	matrix_crypto_machine_after_sync_internal(device->machine);
	e2ee_settle_one(device);
}

/*
 * Alice (SQL store) and Bob share an encrypted room; Alice holds Olm and
 * Megolm sessions, replay records and tracked users.  She restarts:
 * building her client and starting her machine read all of it, and none
 * of it on the main loop.  Then a message at a Megolm index she has not
 * seen arrives: its replay check does not read the store either.
 */
static void
test_crypto_start(void)
{
	static const gchar *const members[] = { E2EE_USER_A, E2EE_USER_B, NULL };
	StoreDir sd = { 0 };
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	g_autoptr(MatrixEvent) before = NULL;
	g_autoptr(MatrixEvent) after = NULL;
	g_autoptr(GError) error = NULL;

	server = mock_e2ee_new();
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	alice = sql_device_new(server, E2EE_USER_A, "ALICE1", &sd);
	e2ee_device_start(alice);
	mock_e2ee_create_room(server, E2EE_ROOM, members);
	e2ee_sync(alice);
	e2ee_sync(bob);
	e2ee_settle(alice, bob, NULL);
	e2ee_trust(alice, bob);
	e2ee_trust(bob, alice);
	send_text(bob, "before the restart");
	e2ee_sync(alice);
	e2ee_settle(alice, bob, NULL);
	before = last_event(alice);
	g_assert_cmpstr(body_of_decrypted(before), ==, "before the restart");
	send_text(alice, "from alice");
	e2ee_sync(bob);
	e2ee_settle(alice, bob, NULL);
	g_assert_true(matrix_store_flush(alice->store, &error));
	g_assert_no_error(error);

	/* The restart: client, event index, machine and all its state. */
	e2ee_device_stop(alice);
	probe_begin();
	e2ee_device_start(alice);
	probe_end("crypto start");
	g_assert_cmpuint(g_hash_table_size(alice->machine->inbound), >, 0);
	g_assert_cmpuint(g_hash_table_size(alice->machine->outbound), >, 0);
	g_assert_cmpuint(g_hash_table_size(alice->machine->olm), >, 0);
	/* the replay records stay on disk: only each session's bound */
	g_assert_cmpuint(g_hash_table_size(alice->machine->replay), ==, 0);
	g_assert_cmpuint(g_hash_table_size(alice->machine->replay_max), >, 0);
	g_assert_nonnull(g_hash_table_lookup(alice->machine->users, E2EE_USER_B));

	/* A Megolm index seen for the first time. */
	send_text(bob, "after the restart");
	probe_begin();
	sync_async(alice);
	probe_end("first sight");
	after = last_event(alice);
	g_assert_cmpstr(body_of_decrypted(after), ==, "after the restart");

	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
	store_dir_free(&sd);
}

/* An m.room.encrypted event rebuilt from @event under another event id. */
static MatrixEncryptedEvent *
rebuilt(
	MatrixEvent *event,
	const gchar *event_id
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonObject) object = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;
	MatrixEvent *out;

	json = matrix_event_to_json_string(event);
	object = e2ee_parse(json);
	json_object_set_string_member(object, "room_id", E2EE_ROOM);
	json_object_set_string_member(object, "event_id", event_id);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, object);
	out = matrix_event_new_from_json(node, E2EE_ROOM, &error);
	g_assert_no_error(error);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(out));
	return MATRIX_ENCRYPTED_EVENT(out);
}

/* Removes every replay bound from @store: a store from before they
 * existed (replay records only). */
static void
forget_replay_bounds(
	MatrixStore *store
){
	g_auto(GStrv) ids = NULL;
	g_autoptr(GError) error = NULL;
	guint i;

	ids = matrix_store_list_pickle_ids(store, MATRIX_E2EE_KIND_INDEX_MAX, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(g_strv_length(ids), >, 0);
	for (i = 0; ids[i] != NULL; i++)
		g_assert_true(matrix_store_set_pickle(store, MATRIX_E2EE_KIND_INDEX_MAX, ids[i], NULL, &error));
	g_assert_true(matrix_store_flush(store, &error));
	g_assert_no_error(error);
}

/* Decrypts @event, which may have to wait for its replay record to be
 * read on the store's thread; the result is then on @event. */
static void
decrypt_waiting(
	E2eeDevice           *device,
	MatrixEncryptedEvent *event
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_decrypt_room_event(device->machine, event, &error))
	{
		g_assert_error(error, G_IO_ERROR, G_IO_ERROR_PENDING);
		g_assert_cmpint(matrix_encrypted_event_get_verification(event), ==, MATRIX_EVENT_VERIFICATION_PENDING);
		e2ee_settle_one(device);
	}
}

/*
 * A replay is still refused across a restart, though the replay records
 * stay on disk: a message's Megolm index, delivered again under another
 * event id, is MATRIX_ERROR_REPLAY once its record is read (on the
 * store's thread; the event waits, PENDING).  The original event still
 * decrypts.  The store here predates the replay bounds (only records):
 * start derives them.  Nothing reads the store on the main loop.
 */
static void
test_replay_across_restart(void)
{
	static const gchar *const members[] = { E2EE_USER_A, E2EE_USER_B, NULL };
	StoreDir sd = { 0 };
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	g_autoptr(MatrixEvent) original = NULL;
	g_autoptr(MatrixEncryptedEvent) again = NULL;
	g_autoptr(MatrixEncryptedEvent) replayed = NULL;
	g_autoptr(GError) error = NULL;
	guint warnings;

	server = mock_e2ee_new();
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	alice = sql_device_new(server, E2EE_USER_A, "ALICE1", &sd);
	e2ee_device_start(alice);
	mock_e2ee_create_room(server, E2EE_ROOM, members);
	e2ee_sync(alice);
	e2ee_sync(bob);
	e2ee_settle(alice, bob, NULL);
	e2ee_trust(alice, bob);
	e2ee_trust(bob, alice);
	send_text(bob, "only once");
	e2ee_sync(alice);
	e2ee_settle(alice, bob, NULL);
	original = last_event(alice);
	g_assert_cmpstr(body_of_decrypted(original), ==, "only once");
	g_assert_true(matrix_store_flush(alice->store, &error));
	e2ee_device_stop(alice);
	forget_replay_bounds(alice->store);
	g_atomic_int_set(&loop_calls, 0);
	e2ee_device_start(alice);
	g_assert_cmpuint(g_hash_table_size(alice->machine->replay_max), >, 0);

	/* the same ciphertext under another event id first: a replay, once
	 * its record is read */
	warnings = alice->warnings;
	replayed = rebuilt(original, "$replayed:example.org");
	g_assert_false(matrix_crypto_machine_decrypt_room_event(alice->machine, replayed, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_PENDING);
	g_clear_error(&error);
	e2ee_settle_one(alice);
	g_assert_cmpint(matrix_encrypted_event_get_verification(replayed), ==, MATRIX_EVENT_VERIFICATION_UNDECRYPTABLE);
	g_assert_null(matrix_encrypted_event_get_decrypted(replayed));
	g_assert_cmpuint(alice->warnings, >, warnings);

	/* the same event again decrypts (its record is cached now) */
	again = rebuilt(original, matrix_event_get_event_id(original));
	decrypt_waiting(alice, again);
	g_assert_cmpstr(body_of_decrypted(MATRIX_EVENT(again)), ==, "only once");
	g_assert_cmpint(g_atomic_int_get(&loop_calls), ==, 0);

	/* the bounds were written: a further start reads them */
	e2ee_device_stop(alice);
	g_assert_true(matrix_store_flush(alice->store, &error));
	{
		g_auto(GStrv) ids = matrix_store_list_pickle_ids(alice->store, MATRIX_E2EE_KIND_INDEX_MAX, &error);

		g_assert_cmpuint(g_strv_length(ids), >, 0);
	}

	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
	store_dir_free(&sd);
}

/* ── Sync start ──────────────────────────────────────────────────────── */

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
	matrix_http_set_max_retries(http, 0);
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

/* Runs the loop until @mock has seen a request to @path. */
static void
await_request(
	MockHomeserver *mock,
	const gchar    *path
){
	gint64 deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;

	while (mock_homeserver_count(mock, path) == 0)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/*
 * Sync v2 resumes from the stored token with the stored filter, and
 * sliding sync from its stored position: both read on the store's
 * thread.  The first request carries what was stored.
 */
static void
test_sync_start(void)
{
	StoreDir sd = { 0 };
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(GError) error = NULL;
	MatrixSyncProvider *provider;
	const MockRequest *request;
	Client c;

	store = store_open(&sd);
	g_assert_true(matrix_store_set_sync_token(store, "s5", &error));
	g_assert_true(matrix_store_set_value(store, "matrix.filter_version", "2", &error));
	g_assert_true(matrix_store_set_filter_id(store, "f7", &error));
	g_assert_true(matrix_store_set_value(store, MATRIX_STORE_KEY_SLIDING_SYNC_POS, "p5", &error));
	g_assert_true(matrix_store_flush(store, &error));
	g_assert_no_error(error);

	/* v2 */
	client_new(&c, store);
	mock_homeserver_add_response(c.mock, "GET", "/_matrix/client/v3/sync", 200, "{\"next_batch\":\"s6\"}", NULL,
	                             NULL);
	provider = matrix_client_get_sync_provider(c.client);
	g_assert_true(MATRIX_IS_SYNC_V2(provider));
	probe_begin();
	matrix_sync_provider_start(provider);
	await_request(c.mock, "/_matrix/client/v3/sync");
	probe_end("sync v2 start");
	matrix_sync_provider_stop(provider);
	request = mock_homeserver_last(c.mock, "/_matrix/client/v3/sync");
	g_assert_nonnull(strstr(request->query, "since=s5"));
	g_assert_nonnull(strstr(request->query, "filter=f7"));
	/* the stored filter: nothing but /sync was asked for */
	g_assert_cmpuint(mock_homeserver_count(c.mock, NULL), ==,
	                 mock_homeserver_count(c.mock, "/_matrix/client/v3/sync"));

	/* sliding sync */
	matrix_client_set_sync_mode(c.client, MATRIX_SYNC_MODE_SLIDING);
	mock_homeserver_add_response(c.mock, "POST", MATRIX_SLIDING_SYNC_PATH, 200, "{\"pos\":\"p6\"}", NULL, NULL);
	provider = matrix_client_get_sync_provider(c.client);
	g_assert_true(MATRIX_IS_SLIDING_SYNC(provider));
	probe_begin();
	matrix_sync_provider_start(provider);
	await_request(c.mock, MATRIX_SLIDING_SYNC_PATH);
	probe_end("sliding sync start");
	matrix_sync_provider_stop(provider);
	request = mock_homeserver_last(c.mock, MATRIX_SLIDING_SYNC_PATH);
	g_assert_nonnull(request->query);
	g_assert_nonnull(strstr(request->query, "pos=p5"));

	client_free(&c);
	g_clear_object(&store);
	store_dir_free(&sd);
}

/* ── A room seen for the first time ──────────────────────────────────── */

#define ROOM "!kitchen:example.org"

static JsonObject *
parse_object(
	const gchar *json
){
	g_autoptr(JsonNode) root = json_from_string(json, NULL);

	g_assert_nonnull(root);
	return json_object_ref(json_node_get_object(root));
}

static void
process_async(
	Client      *c,
	const gchar *json
){
	g_autoptr(JsonObject) response = parse_object(json);
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	matrix_client_process_sync_async_internal(c->client, response, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_process_sync_finish_internal(c->client, result, &error));
	g_assert_no_error(error);
}

/*
 * A batch that brings a room the client does not have restores whatever
 * the store holds for it (a rejoined room keeps its name), and that read
 * happens on the store's thread.  A brand-new room in the same kind of
 * batch reads nothing there either.
 */
static void
test_new_room(void)
{
	StoreDir sd = { 0 };
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(GError) error = NULL;
	Client c;

	store = store_open(&sd);
	client_new(&c, store);

	/* joined with a name, then left: the room goes, its state stays */
	process_async(&c, "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	                  "{\"type\":\"m.room.name\",\"state_key\":\"\",\"sender\":\"@bob:example.org\","
	                  "\"event_id\":\"$name\",\"origin_server_ts\":1,\"content\":{\"name\":\"Kitchen\"}}]},"
	                  "\"timeline\":{\"limited\":false,\"events\":[]}}}}}");
	g_assert_cmpstr(matrix_room_get_name(matrix_client_get_room(c.client, ROOM)), ==, "Kitchen");
	process_async(&c, "{\"next_batch\":\"s2\",\"rooms\":{\"leave\":{\"" ROOM "\":{"
	                  "\"timeline\":{\"limited\":false,\"events\":[]}}}}}");
	g_assert_null(matrix_client_get_room(c.client, ROOM));
	g_assert_true(matrix_store_flush(store, &error));
	g_assert_no_error(error);

	/* rejoined (no name in the batch) and a brand-new room */
	probe_begin();
	process_async(&c, "{\"next_batch\":\"s3\",\"rooms\":{\"join\":{"
	                  "\"" ROOM "\":{\"timeline\":{\"limited\":false,\"events\":[{\"type\":\"m.room.message\","
	                  "\"sender\":\"@bob:example.org\",\"event_id\":\"$back\",\"origin_server_ts\":5,"
	                  "\"content\":{\"msgtype\":\"m.text\",\"body\":\"back\"}}]}},"
	                  "\"!new:example.org\":{\"timeline\":{\"limited\":false,\"events\":[]}}}}}");
	probe_end("new rooms");
	g_assert_nonnull(matrix_client_get_room(c.client, "!new:example.org"));
	g_assert_cmpstr(matrix_room_get_name(matrix_client_get_room(c.client, ROOM)), ==, "Kitchen");

	client_free(&c);
	g_clear_object(&store);
	store_dir_free(&sd);
}

/* ── Unsent messages, and a redaction of what is not loaded ─────────── */

/* Runs the main loop for @ms. */
static gboolean
on_spun(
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

	g_timeout_add(ms, on_spun, &done);
	while (!done)
		g_main_context_iteration(NULL, TRUE);
}

#define SEND_PATH "/_matrix/client/v3/rooms/" ROOM "/send/m.room.message/"

/* Runs the loop until @echo is in @state. */
static void
await_state(
	MatrixEvent     *echo,
	MatrixSendState  state
){
	gint64 deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;

	while (matrix_event_get_send_state(echo) != state)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/*
 * A message's record is written on the store's thread, and its request
 * waits for that without the main loop doing so; the next start reads what
 * was left there, too.
 */
static void
test_unsent(void)
{
	StoreDir sd = { 0 };
	MatrixStore *store;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GPtrArray) held = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	Client c;

	store = store_open(&sd);
	client_new(&c, store);
	g_object_unref(store);
	matrix_send_queue_set_max_retries(matrix_client_get_send_queue(c.client), 0);
	mock_homeserver_add_response(c.mock, "PUT", SEND_PATH "*", 502, NULL, NULL, NULL);
	process_async(&c, "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":[]}}}}}");
	(void)matrix_room_get_timeline(matrix_client_get_room(c.client, ROOM));
	probe_begin();
	echo = matrix_room_send_text(matrix_client_get_room(c.client, ROOM), "hello", NULL, &error);
	g_assert_no_error(error);
	await_state(echo, MATRIX_SEND_STATE_FAILED);
	probe_end("sending");
	client_free(&c);

	store = store_open(&sd);
	client_new(&c, store);
	g_object_unref(store);
	probe_begin();
	matrix_client_load_from_store_async(c.client, NULL, mock_store_result, &result);
	mock_await(&result);
	probe_end("restoring the unsent");
	g_assert_true(matrix_client_load_from_store_finish(c.client, result, &error));
	g_assert_no_error(error);
	held = matrix_send_queue_get_held(matrix_client_get_send_queue(c.client));
	g_assert_cmpuint(held->len, ==, 1);
	client_free(&c);
	store_dir_free(&sd);
}

/* The target of a redaction is looked up, and its stripped form written, on
 * the store's thread. */
static void
test_redact_unloaded(void)
{
	StoreDir sd = { 0 };
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(GError) error = NULL;
	gint64 deadline;
	Client c;

	store = store_open(&sd);
	client_new(&c, store);
	process_async(&c, "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	                  "{\"type\":\"m.room.message\",\"sender\":\"@bob:example.org\",\"event_id\":\"$old\","
	                  "\"origin_server_ts\":5,\"content\":{\"msgtype\":\"m.text\",\"body\":\"bacon\"}}]}}}}}");
	(void)matrix_room_get_timeline(matrix_client_get_room(c.client, ROOM));
	process_async(&c, "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":true,"
	                  "\"prev_batch\":\"p\",\"events\":[]}}}}}");
	g_assert_true(matrix_store_flush(store, &error));
	probe_begin();
	process_async(&c, "{\"next_batch\":\"s3\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	                  "{\"type\":\"m.room.redaction\",\"sender\":\"@bob:example.org\",\"event_id\":\"$r\","
	                  "\"origin_server_ts\":6,\"redacts\":\"$old\",\"content\":{\"redacts\":\"$old\"}}]}}}}}");
	spin(4 * STALL_MS);
	probe_end("redacting what is not loaded");

	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	for (;;)
	{
		g_autofree gchar *json = NULL;

		g_assert_true(matrix_store_flush(store, &error));
		json = matrix_store_find_timeline_event_internal(store, ROOM, "$old", &error);
		g_assert_no_error(error);
		g_assert_nonnull(json);
		if (strstr(json, "bacon") == NULL)
			break;
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		g_main_context_iteration(NULL, FALSE);
	}
	client_free(&c);
	g_clear_object(&store);
	store_dir_free(&sd);
}

/* ── Dropping the client and the store ───────────────────────────────── */

/*
 * Dropping a client and its store while the store's thread is busy
 * (every statement stalled, writes queued) never waits for the disk:
 * the store's thread writes what is queued and closes the connections
 * by itself, as does the event index's thread.  What was queued is on
 * disk when the store is opened again.
 */
static void
test_drop(void)
{
	StoreDir sd = { 0 };
	MatrixStore *store;
	g_autoptr(GError) error = NULL;
	Client c;
	guint i;

	store = store_open(&sd);
	client_new(&c, store);
	g_object_unref(store);   /* the client holds it now */
	probe_begin();
	for (i = 0; i < 8; i++)
	{
		g_autofree gchar *key = g_strdup_printf("queued.%u", i);

		/* each one a job of its own, each statement stalled */
		g_assert_true(matrix_store_set_value(store, key, "written", &error));
	}
	client_free(&c);   /* the client, its event index and the store go */
	spin(STALL_MS);
	probe_end("drop");

	/* reopening waits for the old store to finish closing */
	store = store_open(&sd);
	for (i = 0; i < 8; i++)
	{
		g_autofree gchar *key = g_strdup_printf("queued.%u", i);
		g_autofree gchar *value = matrix_store_get_value(store, key, &error);

		g_assert_cmpstr(value, ==, "written");
	}
	g_object_unref(store);
	store_dir_free(&sd);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	loop_thread = g_thread_self();
	matrix_store_sql_set_io_hook_for_testing(io_hook);
	g_test_add_func("/off-loop/crypto-start", test_crypto_start);
	g_test_add_func("/off-loop/replay-across-restart", test_replay_across_restart);
	g_test_add_func("/off-loop/sync-start", test_sync_start);
	g_test_add_func("/off-loop/new-room", test_new_room);
	g_test_add_func("/off-loop/unsent", test_unsent);
	g_test_add_func("/off-loop/redact-unloaded", test_redact_unloaded);
	g_test_add_func("/off-loop/drop", test_drop);
	return g_test_run();
}
