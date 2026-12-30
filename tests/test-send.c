/* test-send.c - send queue, local echo, encryption hook, room and client action request shapes
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "store/matrix-store-writer-private.h"

#include <string.h>

#define ROOM       "!r:example.org"
#define ROOM_PATH  "/_matrix/client/v3/rooms/" ROOM
#define DIRECTORY_PATH "/_matrix/client/v3/directory/list/room/" ROOM
#define SEND_MSG   ROOM_PATH "/send/m.room.message/"
#define SEND_ENC   ROOM_PATH "/send/m.room.encrypted/"

/* ── A test encryptor ────────────────────────────────────────────────── */

#define TEST_TYPE_ENCRYPTOR (test_encryptor_get_type())
G_DECLARE_FINAL_TYPE(TestEncryptor, test_encryptor, TEST, ENCRYPTOR, GObject)

struct _TestEncryptor
{
	GObject parent_instance;
	guint   calls;
	gchar  *last_type;
	GError *fail;        /* what the next calls fail with, or NULL */
	guint   fail_times;
	gsize   padding;     /* bytes added to every ciphertext */
};

static void test_encryptor_iface_init(MatrixEncryptorInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(TestEncryptor, test_encryptor, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_ENCRYPTOR, test_encryptor_iface_init))

/* "Encrypts" by base64-encoding: enough to prove no plaintext leaves. */
static void
test_encryptor_encrypt_async(
	MatrixEncryptor    *encryptor,
	MatrixRoom         *room,
	const gchar        *event_type,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	TestEncryptor *self;
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *plain = NULL;
	g_autofree gchar *cipher = NULL;
	JsonObject *out;

	self = TEST_ENCRYPTOR(encryptor);
	self->calls++;
	g_free(self->last_type);
	self->last_type = g_strdup(event_type);
	if (self->fail_times > 0)
	{
		self->fail_times--;
		task = g_task_new(encryptor, cancellable, callback, user_data);
		g_task_return_error(task, g_error_copy(self->fail));
		return;
	}
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, content);
	plain = json_to_string(node, FALSE);
	cipher = g_base64_encode((const guchar *)plain, strlen(plain));
	if (self->padding > 0)
	{
		g_autofree gchar *pad = g_strnfill(self->padding, 'A');
		gchar *longer = g_strconcat(cipher, pad, NULL);

		g_free(cipher);
		cipher = longer;
	}
	out = json_object_new();
	json_object_set_string_member(out, "algorithm", "m.megolm.v1.aes-sha2");
	json_object_set_string_member(out, "ciphertext", cipher);
	json_object_set_string_member(out, "session_id", "sess");
	task = g_task_new(encryptor, cancellable, callback, user_data);
	g_task_return_pointer(task, out, (GDestroyNotify)json_object_unref);
}

static JsonObject *
test_encryptor_encrypt_finish(
	MatrixEncryptor *encryptor,
	GAsyncResult    *result,
	GError         **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
test_encryptor_iface_init(
	MatrixEncryptorInterface *iface
){
	iface->encrypt_async = test_encryptor_encrypt_async;
	iface->encrypt_finish = test_encryptor_encrypt_finish;
}

static void
test_encryptor_finalize(
	GObject *object
){
	g_free(TEST_ENCRYPTOR(object)->last_type);
	g_clear_error(&TEST_ENCRYPTOR(object)->fail);
	G_OBJECT_CLASS(test_encryptor_parent_class)->finalize(object);
}

static void
test_encryptor_class_init(
	TestEncryptorClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = test_encryptor_finalize;
}

static void
test_encryptor_init(
	TestEncryptor *self
){
}

/* ── Fixture ─────────────────────────────────────────────────────────── */

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
	MatrixRoom     *room;
} SendFixture;

static void
feed(
	SendFixture *f,
	const gchar *json
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

static void
setup(
	SendFixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;

	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	matrix_http_set_max_retries(http, 0);
	f->client = matrix_client_new(http, NULL, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	matrix_send_queue_set_backoff_ms(matrix_client_get_send_queue(f->client), 1);
	feed(f, "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	        "{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$c\",\"sender\":\"@alice:example.org\","
	        "\"origin_server_ts\":1,\"content\":{\"room_version\":\"11\"}},"
	        "{\"type\":\"m.room.member\",\"state_key\":\"@bob:example.org\",\"event_id\":\"$mb\",\"sender\":\"@bob:example.org\","
	        "\"origin_server_ts\":1,\"content\":{\"membership\":\"join\"}}]},"
	        "\"timeline\":{\"events\":[{\"type\":\"m.room.message\",\"event_id\":\"$bobmsg\",\"sender\":\"@bob:example.org\","
	        "\"origin_server_ts\":2,\"content\":{\"msgtype\":\"m.text\",\"body\":\"hi\"}}]}}}}}");
	f->room = matrix_client_get_room(f->client, ROOM);
	g_assert_nonnull(f->room);
}

static void
teardown(
	SendFixture *f
){
	g_clear_object(&f->client);
	mock_homeserver_free(f->mock);
}

/* Requests whose path starts with @prefix. */
static GPtrArray *
requests_with_prefix(
	SendFixture *f,
	const gchar *prefix
){
	GPtrArray *out;
	guint i;

	out = g_ptr_array_new();
	for (i = 0; i < f->mock->requests->len; i++)
	{
		MockRequest *request;

		request = g_ptr_array_index(f->mock->requests, i);
		if (g_str_has_prefix(request->path, prefix))
			g_ptr_array_add(out, request);
	}
	return out;
}

static void
wait_state(
	MatrixEvent    *echo,
	MatrixSendState state
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 20 * G_USEC_PER_SEC;
	while (matrix_event_get_send_state(echo) != state)
	{
		/* the other end: nothing would come after it */
		if (state == MATRIX_SEND_STATE_SENT)
			g_assert_cmpint(matrix_event_get_send_state(echo), !=, MATRIX_SEND_STATE_FAILED);
		else if (state == MATRIX_SEND_STATE_FAILED)
			g_assert_cmpint(matrix_event_get_send_state(echo), !=, MATRIX_SEND_STATE_SENT);
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

static JsonObject *
body_of(
	const MockRequest *request,
	JsonNode         **keep
){
	*keep = json_from_string(request->body, NULL);
	g_assert_nonnull(*keep);
	return json_node_get_object(*keep);
}

/* ── Local echo and remote echo ──────────────────────────────────────── */

static void
test_local_echo(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	g_autoptr(JsonNode) keep = NULL;
	g_autoptr(MatrixEvent) item = NULL;
	g_autofree gchar *sync = NULL;
	MatrixTimeline *timeline;
	const MockRequest *request;
	const gchar *txn;
	guint n;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$real1\"}", NULL, NULL);
	timeline = matrix_room_get_timeline(f.room);
	n = g_list_model_get_n_items(G_LIST_MODEL(timeline));

	echo = matrix_room_send_text(f.room, "hello world", "<b>hello</b> world", &error);
	g_assert_no_error(error);
	g_assert_nonnull(echo);
	g_assert_true(matrix_event_is_local_echo(echo));
	g_assert_cmpstr(matrix_event_get_sender(echo), ==, "@alice:example.org");
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, n + 1);
	item = g_list_model_get_item(G_LIST_MODEL(timeline), n);
	g_assert_true(item == echo);
	g_clear_object(&item);
	txn = matrix_event_get_transaction_id(echo);
	g_assert_nonnull(txn);

	wait_state(echo, MATRIX_SEND_STATE_SENT);
	g_assert_cmpstr(matrix_event_get_event_id(echo), ==, "$real1");
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 1);
	request = g_ptr_array_index(puts, 0);
	g_assert_true(g_str_has_suffix(request->path, txn));
	g_assert_cmpstr(json_object_get_string_member(body_of(request, &keep), "body"), ==, "hello world");
	g_assert_cmpstr(json_object_get_string_member(json_node_get_object(keep), "formatted_body"), ==,
	                "<b>hello</b> world");
	g_assert_true(json_object_has_member(json_node_get_object(keep), "m.mentions"));

	/* The remote echo (same txn) replaces the local one in place. */
	sync = g_strdup_printf("{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	                       "{\"type\":\"m.room.message\",\"event_id\":\"$real1\",\"sender\":\"@alice:example.org\","
	                       "\"origin_server_ts\":5,\"content\":{\"msgtype\":\"m.text\",\"body\":\"hello world\"},"
	                       "\"unsigned\":{\"transaction_id\":\"%s\"}}]}}}}}", txn);
	feed(&f, sync);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, n + 1);
	item = g_list_model_get_item(G_LIST_MODEL(timeline), n);
	g_assert_false(item == echo);
	g_assert_false(matrix_event_is_local_echo(item));
	g_assert_cmpstr(matrix_event_get_event_id(item), ==, "$real1");
	g_assert_true(matrix_timeline_lookup_event(timeline, "$real1") == item);
	teardown(&f);
}

/* The remote echo may arrive before the send response. */
static void
on_put_delayed(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	static const gchar body[] = "{\"event_id\":\"$early\"}";

	*(gchar **)user_data = g_strdup(strrchr(request->path, '/') + 1);
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, body, strlen(body));
}

static void
test_remote_echo_first(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autofree gchar *txn = NULL;
	g_autofree gchar *sync = NULL;
	MatrixTimeline *timeline;
	guint n;

	setup(&f);
	mock_homeserver_add_handler(f.mock, "PUT", SEND_MSG "*", on_put_delayed, &txn);
	timeline = matrix_room_get_timeline(f.room);
	n = g_list_model_get_n_items(G_LIST_MODEL(timeline));
	echo = matrix_room_send_notice(f.room, "bot says", NULL, &error);
	g_assert_no_error(error);

	/* Sync delivers the remote copy while the PUT is in flight. */
	sync = g_strdup_printf("{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	                       "{\"type\":\"m.room.message\",\"event_id\":\"$early\",\"sender\":\"@alice:example.org\","
	                       "\"origin_server_ts\":5,\"content\":{\"msgtype\":\"m.notice\",\"body\":\"bot says\"},"
	                       "\"unsigned\":{\"transaction_id\":\"%s\"}}]}}}}}", matrix_event_get_transaction_id(echo));
	feed(&f, sync);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, n + 1);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	while (matrix_send_queue_get_pending_count(matrix_client_get_send_queue(f.client)) > 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, n + 1);
	g_assert_cmpstr(txn, ==, matrix_event_get_transaction_id(echo));
	teardown(&f);
}

/* ── Ordering, retry, failure, cancel ────────────────────────────────── */

static void
count_failed(
	MatrixSendQueue *queue,
	MatrixEvent     *echo,
	gpointer         user_data
){
	(*(guint *)user_data)++;
}

/* The first two sends of a message are cut off (the connection closes
 * without an answer), the third is answered. */
static void
drop_twice(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	guint *calls = user_data;
	GIOStream *io;

	(void)mock;
	(void)request;
	if ((*calls)++ < 2)
	{
		io = soup_server_message_steal_connection(msg);
		g_io_stream_close(io, NULL, NULL);
		g_object_unref(io);
		return;
	}
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, "{\"event_id\":\"$net\"}",
	                                 strlen("{\"event_id\":\"$net\"}"));
}

/*
 * A dropped connection is transient: the send backs off (1, 2, 4, 8 s by
 * default, MATRIX_SEND_QUEUE_DEFAULT_MAX_RETRIES of them) and goes out
 * again instead of failing at once.
 */
static void
test_retry_dropped_connection(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) event = NULL;
	MatrixSendQueue *queue;
	guint calls = 0;
	guint failed = 0;

	setup(&f);
	queue = matrix_client_get_send_queue(f.client);
	g_assert_cmpuint(matrix_send_queue_get_max_retries(queue), ==, 4);
	g_signal_connect(queue, "failed", G_CALLBACK(count_failed), &failed);
	mock_homeserver_add_handler(f.mock, "PUT", SEND_MSG "*", drop_twice, &calls);
	event = matrix_room_send_text(f.room, "through a flaky network", NULL, &error);
	g_assert_no_error(error);
	wait_state(event, MATRIX_SEND_STATE_SENT);
	g_assert_cmpuint(calls, >=, 3);
	g_assert_cmpuint(failed, ==, 0);
	g_assert_cmpstr(matrix_event_get_event_id(event), ==, "$net");
	teardown(&f);
}

static void
test_retry_and_failure(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(MatrixEvent) two = NULL;
	g_autoptr(MatrixEvent) three = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	MatrixSendQueue *queue;
	guint failed;
	guint i;
	const gchar *txn;

	setup(&f);
	queue = matrix_client_get_send_queue(f.client);
	matrix_send_queue_set_max_retries(queue, 2);
	failed = 0;
	g_signal_connect(queue, "failed", G_CALLBACK(count_failed), &failed);

	/* Transient failures are retried with the same txn id. */
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 500, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"x\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 502, NULL, NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$one\"}", NULL, NULL);
	one = matrix_room_send_text(f.room, "one", NULL, &error);
	wait_state(one, MATRIX_SEND_STATE_SENT);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 3);
	txn = matrix_event_get_transaction_id(one);
	for (i = 0; i < puts->len; i++)
		g_assert_true(g_str_has_suffix(((MockRequest *)g_ptr_array_index(puts, i))->path, txn));
	g_clear_pointer(&puts, g_ptr_array_unref);

	/* Out of retries: FAILED, and the room's queue is blocked behind it. */
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 503, NULL, NULL, NULL);
	two = matrix_room_send_text(f.room, "two", NULL, &error);
	three = matrix_room_send_text(f.room, "three", NULL, &error);
	wait_state(two, MATRIX_SEND_STATE_FAILED);
	g_assert_cmpuint(failed, ==, 1);
	g_assert_error(matrix_event_get_send_error(two), MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_assert_cmpint(matrix_event_get_send_state(three), ==, MATRIX_SEND_STATE_QUEUED);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 3 + 3);
	for (i = 3; i < puts->len; i++)
		g_assert_nonnull(strstr(((MockRequest *)g_ptr_array_index(puts, i))->body, "\"two\""));
	g_clear_pointer(&puts, g_ptr_array_unref);

	/* Manual retry: two goes out, then three, in order. */
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$ok\"}", NULL, NULL);
	g_assert_true(matrix_send_queue_retry(queue, two, &error));
	g_assert_no_error(error);
	g_assert_false(matrix_send_queue_retry(queue, two, &error));
	g_clear_error(&error);
	wait_state(three, MATRIX_SEND_STATE_SENT);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_nonnull(strstr(((MockRequest *)g_ptr_array_index(puts, puts->len - 2))->body, "\"two\""));
	g_assert_nonnull(strstr(((MockRequest *)g_ptr_array_index(puts, puts->len - 1))->body, "\"three\""));
	g_clear_pointer(&puts, g_ptr_array_unref);
	teardown(&f);
}

/* The copy sync brings of our message with transaction id @txn. */
static void
feed_copy(
	SendFixture *f,
	const gchar *event_id,
	const gchar *txn
){
	g_autofree gchar *sync = NULL;

	sync = g_strdup_printf("{\"next_batch\":\"c\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	                       "{\"type\":\"m.room.message\",\"event_id\":\"%s\",\"sender\":\"@alice:example.org\","
	                       "\"origin_server_ts\":5,\"content\":{\"msgtype\":\"m.text\",\"body\":\"copy\"},"
	                       "\"unsigned\":{\"transaction_id\":\"%s\"}}]}}}}}", event_id, txn);
	feed(f, sync);
}

/* So that a wait for something that never comes ends at its deadline. */
static gboolean
on_tick(
	gpointer user_data
){
	(void)user_data;
	return G_SOURCE_CONTINUE;
}

/*
 * The server took a message but its answer was lost, and sync brings the
 * message while the queue waits for its next try (@failed: after it gave
 * up).  It is sent: not tried again, and the next one is not blocked.
 */
static void
check_answer_lost(
	gboolean failed
){
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(MatrixEvent) two = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	MatrixSendQueue *queue;
	guint sent = 0;
	guint tick;

	setup(&f);
	tick = g_timeout_add(100, on_tick, NULL);
	queue = matrix_client_get_send_queue(f.client);
	matrix_send_queue_set_max_retries(queue, failed ? 0 : 5);
	matrix_send_queue_set_backoff_ms(queue, 60000);
	g_signal_connect(queue, "sent", G_CALLBACK(count_failed), &sent);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 502, NULL, NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$two\"}", NULL, NULL);
	one = matrix_room_send_text(f.room, "one", NULL, &error);
	g_assert_no_error(error);
	two = matrix_room_send_text(f.room, "two", NULL, &error);
	g_assert_no_error(error);
	wait_state(one, MATRIX_SEND_STATE_SENDING);
	wait_state(one, failed ? MATRIX_SEND_STATE_FAILED : MATRIX_SEND_STATE_QUEUED);

	feed_copy(&f, "$one", matrix_event_get_transaction_id(one));
	g_assert_cmpint(matrix_event_get_send_state(one), ==, MATRIX_SEND_STATE_SENT);
	wait_state(two, MATRIX_SEND_STATE_SENT);
	g_assert_cmpstr(matrix_event_get_event_id(one), ==, "$one");
	while (matrix_send_queue_get_pending_count(queue) > 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(sent, ==, 2);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 2);
	g_assert_nonnull(strstr(((MockRequest *)g_ptr_array_index(puts, 1))->body, "\"two\""));
	g_source_remove(tick);
	teardown(&f);
}

/* A message that waits a minute for its next try is sent when the client is
 * woken, once. */
static void
test_wake_sends(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	guint tick;

	setup(&f);
	tick = g_timeout_add(100, on_tick, NULL);
	matrix_send_queue_set_max_retries(matrix_client_get_send_queue(f.client), 5);
	matrix_send_queue_set_backoff_ms(matrix_client_get_send_queue(f.client), 60000);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 502, NULL, NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$one\"}", NULL, NULL);
	one = matrix_room_send_text(f.room, "one", NULL, &error);
	g_assert_no_error(error);
	wait_state(one, MATRIX_SEND_STATE_SENDING);
	wait_state(one, MATRIX_SEND_STATE_QUEUED);
	matrix_client_wake(f.client);
	matrix_client_wake(f.client);
	wait_state(one, MATRIX_SEND_STATE_SENT);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 2);
	g_source_remove(tick);
	teardown(&f);
}

static void
test_answer_lost_waiting(void)
{
	check_answer_lost(FALSE);
}

static void
test_answer_lost_failed(void)
{
	check_answer_lost(TRUE);
}

/* Whether a failure may pass is told by the HTTP status: an errcode
 * nobody knows says nothing, and a proxy answers without one. */
static void
test_error_transient(void)
{
	static const struct
	{
		guint        status;
		const gchar *body;
		gboolean     transient;
	} cases[] = {
		{ 400, "{\"errcode\":\"M_WEIRD\",\"error\":\"no\"}", FALSE },
		{ 404, NULL, FALSE },
		{ 413, "{\"errcode\":\"M_TOO_LARGE\"}", FALSE },
		{ 429, "{\"errcode\":\"M_LIMIT_EXCEEDED\"}", TRUE },
		{ 500, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"oops\"}", TRUE },
		{ 502, "<html>bad gateway</html>", TRUE }
	};
	SendFixture f;
	MatrixSendQueue *queue;
	guint i;

	setup(&f);
	queue = matrix_client_get_send_queue(f.client);
	matrix_http_set_max_retries(matrix_client_get_http(f.client), 0);
	matrix_send_queue_set_max_retries(queue, 1);
	for (i = 0; i < G_N_ELEMENTS(cases); i++)
	{
		g_autoptr(MatrixEvent) echo = NULL;
		g_autoptr(GPtrArray) before = requests_with_prefix(&f, SEND_MSG);
		g_autoptr(GPtrArray) after = NULL;
		g_autoptr(GError) error = NULL;

		mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", cases[i].status, cases[i].body, NULL, NULL);
		echo = matrix_room_send_text(f.room, "hello", NULL, &error);
		g_assert_no_error(error);
		g_assert_false(matrix_event_is_send_error_transient(echo));
		wait_state(echo, MATRIX_SEND_STATE_FAILED);
		g_assert_nonnull(matrix_event_get_send_error(echo));
		g_assert_cmpint(matrix_event_is_send_error_transient(echo), ==, cases[i].transient);
		after = requests_with_prefix(&f, SEND_MSG);
		g_assert_cmpuint(after->len - before->len, ==, cases[i].transient ? 2 : 1);
		mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$ok\"}", NULL, NULL);
		g_assert_true(matrix_send_queue_retry(queue, echo, &error));
		g_assert_false(matrix_event_is_send_error_transient(echo));
		wait_state(echo, MATRIX_SEND_STATE_SENT);
	}
	teardown(&f);
}

static void
test_permanent_failure_and_cancel(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) bad = NULL;
	g_autoptr(MatrixEvent) next = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	MatrixSendQueue *queue;
	MatrixTimeline *timeline;
	guint n;

	setup(&f);
	queue = matrix_client_get_send_queue(f.client);
	timeline = matrix_room_get_timeline(f.room);
	n = g_list_model_get_n_items(G_LIST_MODEL(timeline));

	/* M_FORBIDDEN is not retried. */
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 403, "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"no\"}", NULL, NULL);
	bad = matrix_room_send_text(f.room, "forbidden", NULL, &error);
	next = matrix_room_send_text(f.room, "next", NULL, &error);
	wait_state(bad, MATRIX_SEND_STATE_FAILED);
	g_assert_error(matrix_event_get_send_error(bad), MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 1);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, n + 2);

	/* Cancel it: it leaves the timeline and the queue moves on. */
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$next\"}", NULL, NULL);
	g_assert_true(matrix_send_queue_cancel(queue, bad, &error));
	g_assert_no_error(error);
	g_assert_cmpint(matrix_event_get_send_state(bad), ==, MATRIX_SEND_STATE_CANCELLED);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, n + 1);
	g_assert_false(matrix_send_queue_cancel(queue, bad, &error));
	g_clear_error(&error);
	wait_state(next, MATRIX_SEND_STATE_SENT);
	g_assert_cmpuint(matrix_send_queue_get_pending_count(queue), ==, 0);
	teardown(&f);
}

/* ── Encryption hook ─────────────────────────────────────────────────── */

static void
make_encrypted(
	SendFixture *f
){
	feed(f, "{\"next_batch\":\"e\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	        "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$enc\",\"sender\":\"@alice:example.org\","
	        "\"origin_server_ts\":3,\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}]}}}}}");
	g_assert_true(matrix_room_is_encrypted(f->room));
}

static void
test_encrypted_refused_without_encryptor(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) blocked = NULL;
	g_autoptr(MatrixEvent) queued = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	MatrixEvent *echo;
	guint n;

	setup(&f);

	/* A message queued behind a failure while the room was plaintext. */
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 403, "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"no\"}", NULL, NULL);
	blocked = matrix_room_send_text(f.room, "before", NULL, &error);
	queued = matrix_room_send_text(f.room, "PLAINTEXT-MUST-NOT-LEAK", NULL, &error);
	wait_state(blocked, MATRIX_SEND_STATE_FAILED);

	/* The room becomes encrypted. */
	make_encrypted(&f);
	n = g_list_model_get_n_items(G_LIST_MODEL(matrix_room_get_timeline(f.room)));

	/* New sends are refused at once, with no local echo. */
	echo = matrix_room_send_text(f.room, "secret", NULL, &error);
	g_assert_null(echo);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	echo = matrix_room_send_reaction(f.room, "$bobmsg", "👍", &error);
	g_assert_null(echo);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(matrix_room_get_timeline(f.room))), ==, n);

	/* The already queued plaintext fails instead of being sent. */
	g_assert_true(matrix_send_queue_cancel(matrix_client_get_send_queue(f.client), blocked, &error));
	wait_state(queued, MATRIX_SEND_STATE_FAILED);
	g_assert_error(matrix_event_get_send_error(queued), MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	puts = requests_with_prefix(&f, ROOM_PATH "/send/");
	g_assert_cmpuint(puts->len, ==, 1);
	g_assert_null(strstr(((MockRequest *)g_ptr_array_index(puts, 0))->body, "PLAINTEXT-MUST-NOT-LEAK"));

	/* An unencrypted attachment is refused for an encrypted room. */
	{
		g_autoptr(MatrixMediaInfo) info = NULL;

		info = matrix_media_info_new("mxc://example.org/pic", "image/png", &error);
		g_assert_no_error(error);
		matrix_client_set_encryptor(f.client, MATRIX_ENCRYPTOR(g_object_new(TEST_TYPE_ENCRYPTOR, NULL)));
		g_object_unref(matrix_client_get_encryptor(f.client));
		echo = matrix_room_send_media(f.room, MATRIX_MSG_TYPE_IMAGE, "pic.png", info, &error);
		g_assert_null(echo);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	}
	teardown(&f);
}

static void
test_encrypted_with_encryptor(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(TestEncryptor) encryptor = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	g_autoptr(JsonNode) keep = NULL;
	JsonObject *body;
	JsonObject *relates_to;

	setup(&f);
	make_encrypted(&f);
	encryptor = g_object_new(TEST_TYPE_ENCRYPTOR, NULL);
	matrix_client_set_encryptor(f.client, MATRIX_ENCRYPTOR(encryptor));
	mock_homeserver_add_response(f.mock, "PUT", SEND_ENC "*", 200, "{\"event_id\":\"$encsent\"}", NULL, NULL);

	echo = matrix_room_send_reaction(f.room, "$bobmsg", "🥩", &error);
	g_assert_no_error(error);
	/* The local echo aggregates at once. */
	g_assert_cmpuint(matrix_reaction_summary_get_count(
		matrix_event_get_reactions(matrix_timeline_lookup_event(matrix_room_get_timeline(f.room), "$bobmsg")), "🥩"), ==, 1);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	g_assert_cmpuint(encryptor->calls, ==, 1);
	g_assert_cmpstr(encryptor->last_type, ==, "m.reaction");
	puts = requests_with_prefix(&f, ROOM_PATH "/send/");
	g_assert_cmpuint(puts->len, ==, 1);
	g_assert_true(g_str_has_prefix(((MockRequest *)g_ptr_array_index(puts, 0))->path, SEND_ENC));
	body = body_of(g_ptr_array_index(puts, 0), &keep);
	g_assert_cmpstr(json_object_get_string_member(body, "algorithm"), ==, "m.megolm.v1.aes-sha2");
	/* m.relates_to stays in the clear (the spec requires it for
	 * aggregation); everything else is only in the ciphertext. */
	relates_to = json_object_get_object_member(body, "m.relates_to");
	g_assert_cmpstr(json_object_get_string_member(relates_to, "rel_type"), ==, "m.annotation");
	g_assert_true(json_object_has_member(body, "ciphertext"));
	g_clear_object(&echo);
	g_clear_pointer(&puts, g_ptr_array_unref);

	/* A message body never appears in the request. */
	echo = matrix_room_send_text(f.room, "SECRET-BODY", NULL, &error);
	g_assert_no_error(error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	puts = requests_with_prefix(&f, ROOM_PATH "/send/");
	g_assert_cmpuint(puts->len, ==, 2);
	g_assert_true(g_str_has_prefix(((MockRequest *)g_ptr_array_index(puts, 1))->path, SEND_ENC));
	g_assert_null(strstr(((MockRequest *)g_ptr_array_index(puts, 1))->body, "SECRET-BODY"));
	g_assert_cmpuint(encryptor->calls, ==, 2);
	teardown(&f);
}

/*
 * An encryptor that fails for a moment (a recipient could not be given
 * the key) does not cost the message: it is encrypted again after the
 * queue's back-off, under one transaction id, and only for as many
 * times as a send is tried.  Any other failure is final at once.
 */
static void
test_encryptor_failures(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(TestEncryptor) encryptor = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	MatrixSendQueue *queue;
	guint retries;
	guint i;

	setup(&f);
	make_encrypted(&f);
	queue = matrix_client_get_send_queue(f.client);
	retries = matrix_send_queue_get_max_retries(queue);
	encryptor = g_object_new(TEST_TYPE_ENCRYPTOR, NULL);
	matrix_client_set_encryptor(f.client, MATRIX_ENCRYPTOR(encryptor));
	mock_homeserver_add_response(f.mock, "PUT", SEND_ENC "*", 200, "{\"event_id\":\"$encsent\"}", NULL, NULL);
	for (i = 0; i < 4; i++)
	{
		g_autoptr(MatrixEvent) echo = NULL;
		gboolean sent = i == 0 || i == 3;

		g_clear_error(&encryptor->fail);
		if (i == 2)
			encryptor->fail = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED, "no");
		else if (i == 3)
			encryptor->fail = g_error_new_literal(MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED, "slow");
		else
			encryptor->fail = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_HTTP, "bad gateway");
		encryptor->fail_times = sent ? retries : retries + 1;
		encryptor->calls = 0;
		echo = matrix_room_send_text(f.room, "hello", NULL, &error);
		g_assert_no_error(error);
		wait_state(echo, sent ? MATRIX_SEND_STATE_SENT : MATRIX_SEND_STATE_FAILED);
		g_assert_cmpuint(encryptor->calls, ==, i == 2 ? 1 : retries + 1);
		if (sent)
			continue;
		g_assert_error(matrix_event_get_send_error(echo), MATRIX_ERROR, encryptor->fail->code);
		g_assert_true(matrix_send_queue_cancel(queue, echo, &error));
		g_assert_no_error(error);
	}
	puts = requests_with_prefix(&f, ROOM_PATH "/send/");
	g_assert_cmpuint(puts->len, ==, 2);
	teardown(&f);
}

/*
 * What the encryptor made is measured before it is sent: an event that is
 * too large fails here, in words, and never reaches the server.
 */
static void
test_encrypted_too_large(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(TestEncryptor) encryptor = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GPtrArray) puts = NULL;

	setup(&f);
	make_encrypted(&f);
	encryptor = g_object_new(TEST_TYPE_ENCRYPTOR, NULL);
	encryptor->padding = MATRIX_EVENT_MAX_SIZE;
	matrix_client_set_encryptor(f.client, MATRIX_ENCRYPTOR(encryptor));
	mock_homeserver_add_response(f.mock, "PUT", SEND_ENC "*", 200, "{\"event_id\":\"$encsent\"}", NULL, NULL);
	echo = matrix_room_send_text(f.room, "hello", NULL, &error);
	g_assert_no_error(error);
	wait_state(echo, MATRIX_SEND_STATE_FAILED);
	g_assert_error(matrix_event_get_send_error(echo), MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	puts = requests_with_prefix(&f, ROOM_PATH "/send/");
	g_assert_cmpuint(puts->len, ==, 0);
	teardown(&f);
}

/* The measure of a room without encryption: a text that fits there. */
static void
test_plain_size(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(JsonObject) content = json_object_new();
	g_autofree gchar *body = NULL;
	gsize plain;

	setup(&f);
	body = g_strnfill(50 * 1024, 'x');
	json_object_set_string_member(content, "body", body);
	plain = matrix_room_measure_event(f.room, "m.room.message", content);
	g_assert_cmpuint(plain, >, 50 * 1024);
	g_assert_cmpuint(plain, <=, MATRIX_EVENT_MAX_SIZE);
	g_clear_pointer(&body, g_free);
	body = g_strnfill(MATRIX_EVENT_MAX_SIZE - 64, 'x');
	json_object_set_string_member(content, "body", body);
	/* the content alone fits, the event does not */
	echo = matrix_room_send_event(f.room, "m.room.message", content, &error);
	g_assert_null(echo);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	make_encrypted(&f);
	json_object_set_string_member(content, "body", "x");
	g_assert_cmpuint(matrix_room_measure_event(f.room, "m.room.message", content), <, 4096);
	teardown(&f);
}

/* ── Message shapes ──────────────────────────────────────────────────── */

static JsonObject *
last_content(
	SendFixture *f,
	const gchar *prefix,
	JsonNode   **keep
){
	g_autoptr(GPtrArray) puts = NULL;

	puts = requests_with_prefix(f, prefix);
	g_assert_cmpuint(puts->len, >, 0);
	return body_of(g_ptr_array_index(puts, puts->len - 1), keep);
}

static void
test_message_shapes(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(JsonNode) keep = NULL;
	JsonObject *content;
	JsonObject *relates_to;
	const gchar *answers[] = { "Steak", "Bacon", NULL };
	const gchar *picks[] = { "answer-1", NULL };

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/send/*", 200, "{\"event_id\":\"$ok\"}", NULL, NULL);

	/* Reply: m.in_reply_to, mention, and no fallback quote (v1.13+). */
	echo = matrix_room_send_reply(f.room, "$bobmsg", "sure", NULL, &error);
	g_assert_no_error(error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	content = last_content(&f, SEND_MSG, &keep);
	g_assert_cmpstr(json_object_get_string_member(content, "body"), ==, "sure");
	g_assert_false(json_object_has_member(content, "formatted_body"));
	relates_to = json_object_get_object_member(content, "m.relates_to");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(relates_to, "m.in_reply_to"),
	                                              "event_id"), ==, "$bobmsg");
	g_assert_cmpstr(json_array_get_string_element(json_object_get_array_member(
		json_object_get_object_member(content, "m.mentions"), "user_ids"), 0), ==, "@bob:example.org");
	g_clear_object(&echo);
	g_clear_pointer(&keep, json_node_unref);

	/* Thread reply without an explicit target: falls back to the root. */
	echo = matrix_room_send_thread_reply(f.room, "$bobmsg", NULL, "in thread", NULL, &error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	content = last_content(&f, SEND_MSG, &keep);
	relates_to = json_object_get_object_member(content, "m.relates_to");
	g_assert_cmpstr(json_object_get_string_member(relates_to, "rel_type"), ==, "m.thread");
	g_assert_true(json_object_get_boolean_member(relates_to, "is_falling_back"));
	g_clear_object(&echo);
	g_clear_pointer(&keep, json_node_unref);

	/* Edit of someone else's message is refused; of ours is shaped. */
	echo = matrix_room_send_edit(f.room, "$bobmsg", "nope", NULL, &error);
	g_assert_null(echo);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	echo = matrix_room_send_edit(f.room, "$someunknown", "fixed", "<i>fixed</i>", &error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	content = last_content(&f, SEND_MSG, &keep);
	g_assert_cmpstr(json_object_get_string_member(content, "body"), ==, "* fixed");
	g_assert_cmpstr(json_object_get_string_member(content, "formatted_body"), ==, "* <i>fixed</i>");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "m.new_content"), "body"), ==,
	                "fixed");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "m.relates_to"), "rel_type"),
	                ==, "m.replace");
	g_clear_object(&echo);
	g_clear_pointer(&keep, json_node_unref);

	/* Emote, location, sticker, poll start/response/end. */
	echo = matrix_room_send_emote(f.room, "grills", NULL, &error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	content = last_content(&f, SEND_MSG, &keep);
	g_assert_cmpstr(json_object_get_string_member(content, "msgtype"), ==, "m.emote");
	g_clear_object(&echo);
	g_clear_pointer(&keep, json_node_unref);

	g_assert_null(matrix_room_send_location(f.room, "x", "http://evil", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	echo = matrix_room_send_location(f.room, "steakhouse", "geo:1,2", &error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	content = last_content(&f, SEND_MSG, &keep);
	g_assert_cmpstr(json_object_get_string_member(content, "geo_uri"), ==, "geo:1,2");
	g_clear_object(&echo);
	g_clear_pointer(&keep, json_node_unref);

	{
		g_autoptr(MatrixMediaInfo) info = NULL;

		info = matrix_media_info_new("mxc://example.org/st", "image/png", &error);
		matrix_media_info_set_dimensions(info, 128, 128);
		echo = matrix_room_send_sticker(f.room, "cow", info, &error);
		g_assert_no_error(error);
		wait_state(echo, MATRIX_SEND_STATE_SENT);
		content = last_content(&f, ROOM_PATH "/send/m.sticker/", &keep);
		g_assert_cmpstr(json_object_get_string_member(content, "url"), ==, "mxc://example.org/st");
		g_assert_cmpint(json_object_get_int_member(json_object_get_object_member(content, "info"), "w"), ==, 128);
		g_clear_object(&echo);
		g_clear_pointer(&keep, json_node_unref);
	}

	echo = matrix_room_send_poll_start(f.room, "Dinner?", answers, MATRIX_POLL_KIND_DISCLOSED, 1, &error);
	g_assert_no_error(error);
	g_assert_true(MATRIX_IS_POLL_START_EVENT(echo));
	g_assert_cmpstr(matrix_poll_start_event_get_answer_text(MATRIX_POLL_START_EVENT(echo), "answer-2"), ==, "Bacon");
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	g_clear_object(&echo);
	echo = matrix_room_send_poll_response(f.room, "$ok", picks, &error);
	g_assert_true(MATRIX_IS_POLL_RESPONSE_EVENT(echo));
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	g_clear_object(&echo);
	echo = matrix_room_send_poll_end(f.room, "$ok", NULL, &error);
	g_assert_true(MATRIX_IS_POLL_END_EVENT(echo));
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	g_clear_object(&echo);

	/* Invalid input never reaches the queue. */
	g_assert_null(matrix_room_send_reaction(f.room, "not-an-id", "x", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_room_send_reply(f.room, "$a b", "x", NULL, &error));
	g_clear_error(&error);
	teardown(&f);
}

/* ── Room and client action request shapes ───────────────────────────── */

typedef gboolean (*BoolFinish)(gpointer self, GAsyncResult *result, GError **error);

static void
finish_ok(
	gpointer     self,
	GAsyncResult **slot,
	BoolFinish   finish
){
	g_autoptr(GError) error = NULL;

	mock_await(slot);
	g_assert_true(finish(self, *slot, &error));
	g_assert_no_error(error);
	g_clear_object(slot);
}

static void
assert_request(
	SendFixture *f,
	const gchar *method,
	const gchar *path,
	const gchar *body_part
){
	const MockRequest *request;

	request = mock_homeserver_last(f->mock, path);
	g_assert_cmpstr(request->method, ==, method);
	g_assert_cmpstr(request->authorization, ==, "Bearer tok");
	if (body_part != NULL && strstr(request->body, body_part) == NULL)
		g_error("%s %s: body %s lacks %s", method, path, request->body, body_part);
}

static void
count_signal(
	gpointer instance,
	gpointer user_data
){
	(void)instance;
	(*(guint *)user_data)++;
}

/* ::account-data-changed: counts the changes of one type */
static void
count_account_data(
	MatrixClient *client,
	const gchar  *type,
	gpointer      user_data
){
	(void)client;
	if (g_strcmp0(type, "org.example.test") == 0)
		(*(guint *)user_data)++;
}

/* One room's sync with @timeline events and the server's counts. */
static gchar *
counts_sync(
	const gchar *timeline,
	guint        notifications,
	guint        highlights,
	const gchar *thread_counts
){
	return g_strdup_printf("{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"" ROOM "\":{"
	                       "\"timeline\":{\"events\":[%s]},"
	                       "\"unread_notifications\":{\"notification_count\":%u,\"highlight_count\":%u}"
	                       "%s%s}}}}", timeline, notifications, highlights,
	                       thread_counts != NULL ? ",\"unread_thread_notifications\":" : "",
	                       thread_counts != NULL ? thread_counts : "");
}

#define BOB_EVENT(id) "{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"@bob:example.org\"," \
	"\"origin_server_ts\":3,\"content\":{\"msgtype\":\"m.text\",\"body\":\"more\"}}"
#define OWN_EVENT(id) "{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"@alice:example.org\"," \
	"\"origin_server_ts\":4,\"content\":{\"msgtype\":\"m.text\",\"body\":\"mine\"}}"

/*
 * A receipt the server accepted applies at once, without waiting for
 * /sync to bring it back: the receipt and the fully-read marker are the
 * room's, and the server's counts it clears are zero.  Never backwards,
 * never when the request failed, and never while someone else's event
 * came after it.
 */
static void
test_own_receipt_applied(void)
{
	SendFixture f;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *sync1 = NULL;
	g_autofree gchar *sync2 = NULL;
	g_autofree gchar *sync3 = NULL;
	guint changed = 0;
	guint thread_n = 0;
	MatrixRoom *r;

	setup(&f);
	r = f.room;
	g_signal_connect(r, "receipts-changed", G_CALLBACK(count_signal), &changed);
	sync1 = counts_sync(BOB_EVENT("$b2"), 3, 1, "{\"$root\":{\"notification_count\":2,\"highlight_count\":0}}");
	feed(&f, sync1);
	g_assert_cmpuint(matrix_room_get_notification_count(r), ==, 3);
	matrix_room_get_thread_notification_counts(r, "$root", &thread_n, NULL);
	g_assert_cmpuint(thread_n, ==, 2);

	/* 1. a receipt on an older event with bob's after it: stored, the
	 *    counts stay (the server still counts $b2) */
	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/receipt/m.read/$bobmsg", 200, "{}", NULL, NULL);
	matrix_room_send_read_receipt_async(r, "$bobmsg", MATRIX_RECEIPT_TYPE_READ, NULL, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_send_read_receipt_finish);
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$bobmsg");
	g_assert_cmpuint(changed, ==, 1);
	g_assert_cmpuint(matrix_room_get_notification_count(r), ==, 3);

	/* 2. the read markers on the newest event: everything is read now */
	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/read_markers", 200, "{}", NULL, NULL);
	matrix_room_set_fully_read_async(r, "$b2", "$b2", MATRIX_RECEIPT_TYPE_READ, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_fully_read_finish);
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$b2");
	g_assert_cmpstr(matrix_room_get_fully_read(r), ==, "$b2");
	g_assert_cmpuint(changed, ==, 2);
	g_assert_cmpuint(matrix_room_get_notification_count(r), ==, 0);
	g_assert_cmpuint(matrix_room_get_highlight_count(r), ==, 0);
	matrix_room_get_thread_notification_counts(r, "$root", &thread_n, NULL);
	g_assert_cmpuint(thread_n, ==, 0);

	/* 3. never backwards: a receipt on $bobmsg (before $b2) is not stored */
	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/receipt/m.read/$bobmsg", 200, "{}", NULL, NULL);
	matrix_room_send_read_receipt_async(r, "$bobmsg", MATRIX_RECEIPT_TYPE_READ, NULL, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_send_read_receipt_finish);
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$b2");
	g_assert_cmpuint(changed, ==, 2);

	/* 4. a failed request changes nothing */
	sync2 = counts_sync(BOB_EVENT("$b3"), 1, 0, NULL);
	feed(&f, sync2);
	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/receipt/m.read/$b3", 500,
	                             "{\"errcode\":\"M_UNKNOWN\",\"error\":\"no\"}", NULL, NULL);
	matrix_room_send_read_receipt_async(r, "$b3", MATRIX_RECEIPT_TYPE_READ, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_send_read_receipt_finish(r, result, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_clear_object(&result);
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$b2");
	g_assert_cmpuint(matrix_room_get_notification_count(r), ==, 1);

	/* 5. only our own events after the receipt: the room is read; a
	 *    private receipt is its own kind */
	sync3 = counts_sync(OWN_EVENT("$mine"), 1, 0, NULL);
	feed(&f, sync3);
	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/receipt/m.read.private/$b3", 200, "{}", NULL, NULL);
	matrix_room_send_read_receipt_async(r, "$b3", MATRIX_RECEIPT_TYPE_READ_PRIVATE, NULL, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_send_read_receipt_finish);
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ_PRIVATE), ==, "$b3");
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$b2");
	g_assert_cmpuint(matrix_room_get_notification_count(r), ==, 0);

	/* the local unread computation agrees */
	{
		guint notifications = 99;

		matrix_room_compute_unread_counts(r, NULL, &notifications, NULL);
		g_assert_cmpuint(notifications, ==, 0);
	}
	teardown(&f);
}

/*
 * Media captions (spec v1.10): body is the caption, filename the name,
 * format/formatted_body the formatted caption; a plain attachment (body
 * = file name) has no caption; a caption needs a file name.
 */
static void
test_media_caption(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixMediaInfo) info = NULL;
	g_autoptr(MatrixMediaInfo) nameless = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(MatrixEvent) plain = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	const gchar *body;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$cap\"}", NULL, NULL);
	info = matrix_media_info_new("mxc://example.org/pic", "image/png", &error);
	g_assert_no_error(error);
	nameless = matrix_media_info_new("mxc://example.org/pic", "image/png", &error);

	/* no file name: refused, nothing sent */
	g_assert_null(matrix_room_send_media_with_caption(f.room, MATRIX_MSG_TYPE_IMAGE, nameless, "look", NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	matrix_media_info_set_filename(info, "pic.png");
	g_assert_null(matrix_room_send_media_with_caption(f.room, MATRIX_MSG_TYPE_IMAGE, info, "", NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_room_send_media_with_caption(f.room, MATRIX_MSG_TYPE_TEXT, info, "look", NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	echo = matrix_room_send_media_with_caption(f.room, MATRIX_MSG_TYPE_IMAGE, info, "Look at *this*",
	                                           "Look at <em>this</em>", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_message_event_get_caption(MATRIX_MESSAGE_EVENT(echo)), ==, "Look at *this*");
	g_assert_cmpstr(matrix_message_event_get_formatted_body(MATRIX_MESSAGE_EVENT(echo)), ==, "Look at <em>this</em>");
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 1);
	body = ((MockRequest *)g_ptr_array_index(puts, 0))->body;
	g_assert_nonnull(strstr(body, "\"body\":\"Look at *this*\""));
	g_assert_nonnull(strstr(body, "\"filename\":\"pic.png\""));
	g_assert_nonnull(strstr(body, "\"format\":\"org.matrix.custom.html\""));
	g_assert_nonnull(strstr(body, "\"formatted_body\":\"Look at <em>this</em>\""));
	g_assert_nonnull(strstr(body, "\"msgtype\":\"m.image\""));
	g_assert_nonnull(strstr(body, "\"url\":\"mxc://example.org/pic\""));

	/* the body is just the name: no caption */
	plain = matrix_room_send_media(f.room, MATRIX_MSG_TYPE_IMAGE, "pic.png", info, &error);
	g_assert_no_error(error);
	g_assert_null(matrix_message_event_get_caption(MATRIX_MESSAGE_EVENT(plain)));
	wait_state(plain, MATRIX_SEND_STATE_SENT);
	teardown(&f);
}

static void
test_room_actions(void)
{
	SendFixture f;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) pl = NULL;
	g_autofree gchar *new_room = NULL;
	g_autoptr(GPtrArray) redacts = NULL;
	const gchar *pinned[] = { "$bobmsg", NULL };
	MatrixRoom *r;

	setup(&f);
	r = f.room;
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/redact/$bobmsg/*", 200, "{\"event_id\":\"$red\"}", NULL, NULL);
	matrix_room_redact_async(r, "$bobmsg", "spam", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_redact_finish);
	redacts = requests_with_prefix(&f, ROOM_PATH "/redact/$bobmsg/");
	g_assert_cmpuint(redacts->len, ==, 1);
	g_assert_nonnull(strstr(((MockRequest *)g_ptr_array_index(redacts, 0))->body, "\"reason\":\"spam\""));

	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/receipt/m.read.private/$bobmsg", 200, "{}", NULL, NULL);
	matrix_room_send_read_receipt_async(r, "$bobmsg", MATRIX_RECEIPT_TYPE_READ_PRIVATE, "main", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_send_read_receipt_finish);
	assert_request(&f, "POST", ROOM_PATH "/receipt/m.read.private/$bobmsg", "\"thread_id\":\"main\"");

	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/read_markers", 200, "{}", NULL, NULL);
	matrix_room_set_fully_read_async(r, "$bobmsg", "$bobmsg", MATRIX_RECEIPT_TYPE_READ, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_fully_read_finish);
	assert_request(&f, "POST", ROOM_PATH "/read_markers", "\"m.fully_read\":\"$bobmsg\"");
	assert_request(&f, "POST", ROOM_PATH "/read_markers", "\"m.read\":\"$bobmsg\"");

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/typing/@alice:example.org", 200, "{}", NULL, NULL);
	matrix_room_set_typing_async(r, TRUE, 5000, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_typing_finish);
	assert_request(&f, "PUT", ROOM_PATH "/typing/@alice:example.org", "\"timeout\":5000");

	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/invite", 200, "{}", NULL, NULL);
	matrix_room_invite_async(r, "@carol:example.org", "join us", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_invite_finish);
	assert_request(&f, "POST", ROOM_PATH "/invite", "\"user_id\":\"@carol:example.org\"");

	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/kick", 200, "{}", NULL, NULL);
	matrix_room_kick_async(r, "@bob:example.org", "bye", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_kick_finish);
	assert_request(&f, "POST", ROOM_PATH "/kick", "\"reason\":\"bye\"");

	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/ban", 200, "{}", NULL, NULL);
	matrix_room_ban_async(r, "@bob:example.org", NULL, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_ban_finish);
	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/unban", 200, "{}", NULL, NULL);
	matrix_room_unban_async(r, "@bob:example.org", NULL, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_unban_finish);
	assert_request(&f, "POST", ROOM_PATH "/unban", "\"user_id\":\"@bob:example.org\"");

	/* Invalid user ids never reach the network. */
	matrix_room_kick_async(r, "bob", NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_kick_finish(r, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.name/", 200, "{\"event_id\":\"$n\"}", NULL, NULL);
	matrix_room_set_name_async(r, "Beef", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_name_finish);
	assert_request(&f, "PUT", ROOM_PATH "/state/m.room.name/", "\"name\":\"Beef\"");

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.topic/", 200, "{\"event_id\":\"$t\"}", NULL, NULL);
	matrix_room_set_topic_async(r, "fat", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_topic_finish);

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.avatar/", 200, "{\"event_id\":\"$a\"}", NULL, NULL);
	matrix_room_set_avatar_async(r, "mxc://example.org/av", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_avatar_finish);
	assert_request(&f, "PUT", ROOM_PATH "/state/m.room.avatar/", "mxc://example.org/av");

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.power_levels/", 200, "{\"event_id\":\"$p\"}", NULL, NULL);
	matrix_room_set_user_power_level_async(r, "@bob:example.org", 50, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_user_power_level_finish);
	assert_request(&f, "PUT", ROOM_PATH "/state/m.room.power_levels/", "\"@bob:example.org\":50");
	pl = json_object_new();
	json_object_set_int_member(pl, "ban", 75);
	matrix_room_set_power_levels_async(r, pl, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_power_levels_finish);
	assert_request(&f, "PUT", ROOM_PATH "/state/m.room.power_levels/", "\"ban\":75");

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.join_rules/", 200, "{\"event_id\":\"$j\"}", NULL, NULL);
	matrix_room_set_join_rule_async(r, MATRIX_JOIN_RULE_KNOCK, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_join_rule_finish);
	assert_request(&f, "PUT", ROOM_PATH "/state/m.room.join_rules/", "\"join_rule\":\"knock\"");

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.history_visibility/", 200, "{\"event_id\":\"$h\"}", NULL, NULL);
	matrix_room_set_history_visibility_async(r, MATRIX_HISTORY_VISIBILITY_WORLD_READABLE, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_history_visibility_finish);
	assert_request(&f, "PUT", ROOM_PATH "/state/m.room.history_visibility/", "world_readable");

	/* addresses: published ones are state, local ones the server's */
	{
		static const gchar *const alts[] = { "#beef:example.org", "#tallow:example.org", NULL };
		static const gchar *const bad[] = { "#beef:example.org", "beef", NULL };
		g_auto(GStrv) none = matrix_room_get_alt_aliases(r);
		g_auto(GStrv) aliases = NULL;
		g_autoptr(GError) refused = NULL;
		gboolean listed = FALSE;

		g_assert_cmpuint(g_strv_length(none), ==, 0);
		mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.canonical_alias/", 200,
		                             "{\"event_id\":\"$ca\"}", NULL, NULL);
		matrix_room_set_canonical_alias_async(r, "#grill:example.org", alts, NULL, mock_store_result, &result);
		finish_ok(r, &result, (BoolFinish)matrix_room_set_canonical_alias_finish);
		assert_request(&f, "PUT", ROOM_PATH "/state/m.room.canonical_alias/", "\"alias\":\"#grill:example.org\"");
		assert_request(&f, "PUT", ROOM_PATH "/state/m.room.canonical_alias/",
		               "\"alt_aliases\":[\"#beef:example.org\",\"#tallow:example.org\"]");
		matrix_room_set_canonical_alias_async(r, NULL, NULL, NULL, mock_store_result, &result);
		finish_ok(r, &result, (BoolFinish)matrix_room_set_canonical_alias_finish);
		g_assert_cmpstr(mock_homeserver_last(f.mock, ROOM_PATH "/state/m.room.canonical_alias/")->body, ==, "{}");
		matrix_room_set_canonical_alias_async(r, NULL, bad, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_false(matrix_room_set_canonical_alias_finish(r, result, &refused));
		g_assert_error(refused, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&refused);
		g_clear_object(&result);

		mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/directory/room/#beef:example.org", 200, "{}",
		                             NULL, NULL);
		matrix_room_add_alias_async(r, "#beef:example.org", NULL, mock_store_result, &result);
		finish_ok(r, &result, (BoolFinish)matrix_room_add_alias_finish);
		assert_request(&f, "PUT", "/_matrix/client/v3/directory/room/#beef:example.org", "\"room_id\":\"!");
		mock_homeserver_add_response(f.mock, "DELETE", "/_matrix/client/v3/directory/room/#beef:example.org", 200, "{}",
		                             NULL, NULL);
		matrix_room_remove_alias_async(r, "#beef:example.org", NULL, mock_store_result, &result);
		finish_ok(r, &result, (BoolFinish)matrix_room_remove_alias_finish);
		matrix_room_add_alias_async(r, "beef", NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_false(matrix_room_add_alias_finish(r, result, &refused));
		g_assert_error(refused, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&refused);
		g_clear_object(&result);

		mock_homeserver_add_response(f.mock, "GET", ROOM_PATH "/aliases", 200,
		                             "{\"aliases\":[\"#beef:example.org\",7,\"nonsense\",\"#grill:example.org\"]}", NULL, NULL);
		matrix_room_load_aliases_async(r, NULL, mock_store_result, &result);
		mock_await(&result);
		aliases = matrix_room_load_aliases_finish(r, result, &refused);
		g_assert_no_error(refused);
		g_assert_cmpuint(g_strv_length(aliases), ==, 2);
		g_assert_cmpstr(aliases[1], ==, "#grill:example.org");
		g_clear_object(&result);

		mock_homeserver_add_response(f.mock, "GET", DIRECTORY_PATH, 200, "{\"visibility\":\"public\"}", NULL, NULL);
		matrix_room_load_directory_listed_async(r, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_true(matrix_room_load_directory_listed_finish(r, result, &listed, &refused));
		g_assert_no_error(refused);
		g_assert_true(listed);
		g_clear_object(&result);
		mock_homeserver_add_response(f.mock, "GET", DIRECTORY_PATH, 200, "{\"visibility\":\"maybe\"}", NULL, NULL);
		matrix_room_load_directory_listed_async(r, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_false(matrix_room_load_directory_listed_finish(r, result, &listed, &refused));
		g_assert_error(refused, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
		g_assert_false(listed);
		g_clear_error(&refused);
		g_clear_object(&result);
		mock_homeserver_add_response(f.mock, "PUT", DIRECTORY_PATH, 200, "{}", NULL, NULL);
		matrix_room_set_directory_listed_async(r, FALSE, NULL, mock_store_result, &result);
		finish_ok(r, &result, (BoolFinish)matrix_room_set_directory_listed_finish);
		assert_request(&f, "PUT", DIRECTORY_PATH, "\"visibility\":\"private\"");
	}

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.guest_access/", 200, "{\"event_id\":\"$g\"}", NULL, NULL);
	matrix_room_set_guest_access_async(r, MATRIX_GUEST_ACCESS_CAN_JOIN, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_guest_access_finish);

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.pinned_events/", 200, "{\"event_id\":\"$pe\"}", NULL, NULL);
	matrix_room_set_pinned_events_async(r, pinned, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_pinned_events_finish);
	assert_request(&f, "PUT", ROOM_PATH "/state/m.room.pinned_events/", "\"pinned\":[\"$bobmsg\"]");

	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/state/m.room.encryption/", 200, "{\"event_id\":\"$e\"}", NULL, NULL);
	matrix_room_enable_encryption_async(r, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_enable_encryption_finish);
	assert_request(&f, "PUT", ROOM_PATH "/state/m.room.encryption/", "\"algorithm\":\"m.megolm.v1.aes-sha2\"");

	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/upgrade", 200, "{\"replacement_room\":\"!new:example.org\"}", NULL, NULL);
	matrix_room_upgrade_async(r, "12", NULL, mock_store_result, &result);
	mock_await(&result);
	new_room = matrix_room_upgrade_finish(r, result, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(new_room, ==, "!new:example.org");
	g_clear_object(&result);
	assert_request(&f, "POST", ROOM_PATH "/upgrade", "\"new_version\":\"12\"");

	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/report/$bobmsg", 200, "{}", NULL, NULL);
	matrix_room_report_event_async(r, "$bobmsg", "rude", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_report_event_finish);

	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/user/@alice:example.org/rooms/" ROOM "/tags/m.favourite",
	                             200, "{}", NULL, NULL);
	matrix_room_set_tag_async(r, "m.favourite", 0.25, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_set_tag_finish);
	assert_request(&f, "PUT", "/_matrix/client/v3/user/@alice:example.org/rooms/" ROOM "/tags/m.favourite", "\"order\":0.25");
	/* accepted: the room has the tag now, before any sync */
	g_assert_true(matrix_room_is_favourite(r));
	mock_homeserver_add_response(f.mock, "DELETE", "/_matrix/client/v3/user/@alice:example.org/rooms/" ROOM "/tags/m.favourite",
	                             200, "{}", NULL, NULL);
	matrix_room_remove_tag_async(r, "m.favourite", NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_remove_tag_finish);
	g_assert_false(matrix_room_is_favourite(r));
	/* refused: nothing changes */
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/user/@alice:example.org/rooms/" ROOM "/tags/u.work",
	                             403, "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"no\"}", NULL, NULL);
	matrix_room_set_tag_async(r, "u.work", -1, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_set_tag_finish(r, result, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	g_assert_false(matrix_room_has_tag(r, "u.work"));

	/* account data: accepted, it is the client's at once, with the signal */
	{
		g_autoptr(JsonObject) content = json_object_new();
		guint changed = 0;
		JsonObject *local;

		json_object_set_string_member(content, "hello", "world");
		g_signal_connect(f.client, "account-data-changed", G_CALLBACK(count_account_data), &changed);
		mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/user/@alice:example.org/account_data/org.example.test",
		                             200, "{}", NULL, NULL);
		matrix_client_set_account_data_async(f.client, "org.example.test", content, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_true(matrix_client_set_account_data_finish(f.client, result, &error));
		g_assert_no_error(error);
		g_clear_object(&result);
		local = matrix_client_get_account_data(f.client, "org.example.test");
		g_assert_nonnull(local);
		g_assert_cmpstr(json_object_get_string_member(local, "hello"), ==, "world");
		g_assert_cmpuint(changed, ==, 1);
		g_signal_handlers_disconnect_by_data(f.client, &changed);
	}

	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/leave", 200, "{}", NULL, NULL);
	matrix_room_leave_async(r, NULL, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_leave_finish);

	/* Forget removes the room from the client. */
	mock_homeserver_add_response(f.mock, "POST", ROOM_PATH "/forget", 200, "{}", NULL, NULL);
	g_object_ref(r);
	matrix_room_forget_async(r, NULL, mock_store_result, &result);
	finish_ok(r, &result, (BoolFinish)matrix_room_forget_finish);
	g_assert_null(matrix_client_get_room(f.client, ROOM));
	g_object_unref(r);
	teardown(&f);
}

/* Parses an m.audio message whose content is @content_json. */
static MatrixMessageEvent *
audio_event(
	const gchar *content_json
){
	g_autofree gchar *json = NULL;
	g_autoptr(GError) error = NULL;
	MatrixEvent *event;

	json = g_strdup_printf("{\"type\":\"m.room.message\",\"event_id\":\"$v\",\"sender\":\"@bob:example.org\","
	                       "\"origin_server_ts\":3,\"content\":%s}", content_json);
	event = matrix_event_new_from_string(json, ROOM, &error);
	g_assert_no_error(error);
	g_assert_true(MATRIX_IS_MESSAGE_EVENT(event));
	return MATRIX_MESSAGE_EVENT(event);
}

/*
 * Voice messages (MSC3245 + MSC1767 audio): the sent shape, the
 * validation of the caller's data, and the parsing of untrusted
 * received waveforms and durations.
 */
static void
test_voice_message(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(JsonNode) keep = NULL;
	g_autoptr(MatrixMediaInfo) info = NULL;
	g_autoptr(MatrixMediaInfo) image = NULL;
	g_autoptr(MatrixMessageEvent) parsed = NULL;
	g_autofree guint16 *read = NULL;
	g_autofree guint16 *big = NULL;
	guint16 waveform[] = { 0, 512, 1024, 7 };
	guint16 bad_waveform[] = { 0, 1025 };
	JsonObject *content;
	JsonObject *audio;
	JsonArray *samples;
	gsize n;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/send/*", 200, "{\"event_id\":\"$ok\"}", NULL, NULL);
	info = matrix_media_info_new("mxc://example.org/voice", "audio/ogg", &error);
	g_assert_no_error(error);
	matrix_media_info_set_size(info, 4096);

	/* 1. Negatives: nothing is queued. */
	image = matrix_media_info_new("mxc://example.org/pic", "image/png", &error);
	g_assert_null(matrix_room_send_voice_message(f.room, image, 1000, waveform, 4, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_room_send_voice_message(f.room, info, -1, waveform, 4, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_room_send_voice_message(f.room, info, MATRIX_VOICE_MAX_DURATION_MS + 1, waveform, 4, NULL,
	                                             &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_room_send_voice_message(f.room, info, 1000, bad_waveform, 2, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	big = g_new0(guint16, MATRIX_VOICE_WAVEFORM_MAX_SAMPLES + 1);
	g_assert_null(matrix_room_send_voice_message(f.room, info, 1000, big, MATRIX_VOICE_WAVEFORM_MAX_SAMPLES + 1, NULL,
	                                             &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	{
		g_autoptr(GPtrArray) none = requests_with_prefix(&f, SEND_MSG);

		g_assert_cmpuint(none->len, ==, 0);
	}

	/* 2. The sent shape. */
	echo = matrix_room_send_voice_message(f.room, info, 4321, waveform, G_N_ELEMENTS(waveform), NULL, &error);
	g_assert_no_error(error);
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	content = last_content(&f, SEND_MSG, &keep);
	g_assert_cmpstr(json_object_get_string_member(content, "msgtype"), ==, "m.audio");
	g_assert_cmpstr(json_object_get_string_member(content, "body"), ==, "Voice message");
	g_assert_cmpstr(json_object_get_string_member(content, "url"), ==, "mxc://example.org/voice");
	g_assert_cmpstr(json_object_get_string_member(content, "org.matrix.msc1767.text"), ==, "Voice message");
	g_assert_cmpint(json_object_get_int_member(json_object_get_object_member(content, "info"), "duration"), ==,
	                4321);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content, "info"), "mimetype"), ==,
	                "audio/ogg");
	audio = json_object_get_object_member(content, "org.matrix.msc1767.audio");
	g_assert_cmpint(json_object_get_int_member(audio, "duration"), ==, 4321);
	samples = json_object_get_array_member(audio, "waveform");
	g_assert_cmpuint(json_array_get_length(samples), ==, 4);
	g_assert_cmpint(json_array_get_int_element(samples, 2), ==, 1024);
	g_assert_cmpuint(json_object_get_size(json_object_get_object_member(content, "org.matrix.msc3245.voice")), ==,
	                 0);

	/* The local echo parses back. */
	g_assert_true(matrix_message_event_is_voice(MATRIX_MESSAGE_EVENT(echo)));
	g_assert_cmpint(matrix_message_event_get_audio_duration(MATRIX_MESSAGE_EVENT(echo)), ==, 4321);
	read = matrix_message_event_get_audio_waveform(MATRIX_MESSAGE_EVENT(echo), &n);
	g_assert_cmpuint(n, ==, 4);
	g_assert_cmpmem(read, n * sizeof(guint16), waveform, sizeof(waveform));
	g_clear_pointer(&read, g_free);

	/* 3. Received: plain audio is not voice; info.duration is the fallback. */
	parsed = audio_event("{\"msgtype\":\"m.audio\",\"body\":\"song\",\"url\":\"mxc://x.org/a\","
	                     "\"info\":{\"duration\":99}}");
	g_assert_false(matrix_message_event_is_voice(parsed));
	g_assert_cmpint(matrix_message_event_get_audio_duration(parsed), ==, 99);
	g_assert_null(matrix_message_event_get_audio_waveform(parsed, &n));
	g_assert_cmpuint(n, ==, 0);
	g_clear_object(&parsed);

	/* Untrusted waveforms: out of range, wrong type, too long -> none;
	 * a garbage duration -> unknown; a non-object marker -> not voice. */
	parsed = audio_event("{\"msgtype\":\"m.audio\",\"body\":\"v\",\"url\":\"mxc://x.org/a\","
	                     "\"org.matrix.msc3245.voice\":{},\"org.matrix.msc1767.audio\":{\"duration\":-5,"
	                     "\"waveform\":[1,2,1025]}}");
	g_assert_true(matrix_message_event_is_voice(parsed));
	g_assert_cmpint(matrix_message_event_get_audio_duration(parsed), ==, -1);
	g_assert_null(matrix_message_event_get_audio_waveform(parsed, &n));
	g_assert_cmpuint(n, ==, 0);
	g_clear_object(&parsed);
	parsed = audio_event("{\"msgtype\":\"m.audio\",\"body\":\"v\",\"url\":\"mxc://x.org/a\","
	                     "\"org.matrix.msc3245.voice\":true,\"org.matrix.msc1767.audio\":{\"duration\":\"12\","
	                     "\"waveform\":[1,\"2\",3]}}");
	g_assert_false(matrix_message_event_is_voice(parsed));
	g_assert_cmpint(matrix_message_event_get_audio_duration(parsed), ==, -1);
	g_assert_null(matrix_message_event_get_audio_waveform(parsed, &n));
	g_clear_object(&parsed);
	{
		GString *json;
		guint i;

		json = g_string_new("{\"msgtype\":\"m.audio\",\"body\":\"v\",\"url\":\"mxc://x.org/a\","
		                    "\"org.matrix.msc3245.voice\":{},\"org.matrix.msc1767.audio\":{\"waveform\":[");
		for (i = 0; i <= MATRIX_VOICE_WAVEFORM_MAX_SAMPLES; i++)
			g_string_append(json, i == 0 ? "1" : ",1");
		g_string_append(json, "]}}");
		parsed = audio_event(json->str);
		g_string_free(json, TRUE);
		g_assert_null(matrix_message_event_get_audio_waveform(parsed, &n));
		g_clear_object(&parsed);
	}
	/* A non-audio message never reads as voice. */
	parsed = audio_event("{\"msgtype\":\"m.text\",\"body\":\"v\",\"org.matrix.msc3245.voice\":{},"
	                     "\"org.matrix.msc1767.audio\":{\"duration\":5,\"waveform\":[1]}}");
	g_assert_false(matrix_message_event_is_voice(parsed));
	g_assert_cmpint(matrix_message_event_get_audio_duration(parsed), ==, -1);
	g_assert_null(matrix_message_event_get_audio_waveform(parsed, &n));
	teardown(&f);
}

/*
 * Creating a space: creation_content.type m.space, Element's power-level
 * defaults (caller overrides win), initial m.space.child state, plus the
 * builder's negative checks.
 */
static void
test_create_space(void)
{
	SendFixture f;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixCreateRoomOptions) options = NULL;
	g_autoptr(MatrixCreateRoomOptions) room_options = NULL;
	g_autoptr(JsonNode) keep = NULL;
	g_autoptr(JsonObject) plain = NULL;
	g_autoptr(JsonObject) override = NULL;
	g_autoptr(JsonObject) creation = NULL;
	g_autofree gchar *room_id = NULL;
	g_autofree gchar *long_alias = NULL;
	const gchar *via[] = { "a.example", "b.example", NULL };
	const gchar *bad_via[] = { "bad server", NULL };
	const gchar *invite[] = { "@bob:example.org", NULL };
	const gchar *bad_invite[] = { "bob", NULL };
	JsonObject *body;
	JsonObject *levels;
	JsonArray *initial;
	JsonObject *child;
	guint i;

	setup(&f);

	/* Builder negatives: nothing changes on failure. */
	options = matrix_create_room_options_new_space();
	g_assert_cmpstr(matrix_create_room_options_get_room_type(options), ==, MATRIX_ROOM_TYPE_SPACE);
	g_assert_false(matrix_create_room_options_set_room_type(options, "", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_create_room_options_set_room_type(options, "m.sp\nace", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_cmpstr(matrix_create_room_options_get_room_type(options), ==, MATRIX_ROOM_TYPE_SPACE);
	g_assert_false(matrix_create_room_options_set_invite(options, bad_invite, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_create_room_options_set_room_alias_name(options, "a:b", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	long_alias = g_strnfill(256, 'a');
	g_assert_false(matrix_create_room_options_set_room_alias_name(options, long_alias, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_create_room_options_add_space_child(options, "not-a-room", NULL, FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_create_room_options_add_space_child(options, "!a:example.org", bad_via, FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	/* A room version 12 id names no server: via is required. */
	g_assert_false(matrix_create_room_options_add_space_child(options,
	                                                          "!31hneApxJ_1o-63DmFrpeqnkFfWppnzWso1JvH3ogLM",
	                                                          NULL, FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	/* The space. */
	matrix_create_room_options_set_name(options, "Carnivores");
	matrix_create_room_options_set_topic(options, "meat");
	g_assert_true(matrix_create_room_options_set_invite(options, invite, &error));
	g_assert_true(matrix_create_room_options_set_room_alias_name(options, "carnivores", &error));
	g_assert_true(matrix_create_room_options_add_space_child(options, "!a:example.org", NULL, TRUE, &error));
	g_assert_true(matrix_create_room_options_add_space_child(options, "!b:example.org", via, FALSE, &error));
	g_assert_no_error(error);
	g_assert_false(matrix_create_room_options_add_space_child(options, "!a:example.org", NULL, FALSE, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	override = json_object_new();
	json_object_set_int_member(override, "invite", 0);
	matrix_create_room_options_set_power_level_content_override(options, override);
	creation = json_object_new();
	json_object_set_boolean_member(creation, "m.federate", FALSE);
	json_object_set_string_member(creation, "type", "org.example.overridden");
	matrix_create_room_options_set_creation_content(options, creation);

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/createRoom", 200,
	                             "{\"room_id\":\"!space:example.org\"}", NULL, NULL);
	matrix_client_create_room_with_options_async(f.client, options, NULL, mock_store_result, &result);
	mock_await(&result);
	room_id = matrix_client_create_room_with_options_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(room_id, ==, "!space:example.org");
	g_clear_object(&result);

	body = body_of(mock_homeserver_last(f.mock, "/_matrix/client/v3/createRoom"), &keep);
	g_assert_cmpstr(json_object_get_string_member(body, "name"), ==, "Carnivores");
	g_assert_cmpstr(json_object_get_string_member(body, "preset"), ==, "private_chat");
	g_assert_cmpstr(json_object_get_string_member(body, "visibility"), ==, "private");
	g_assert_cmpstr(json_object_get_string_member(body, "room_alias_name"), ==, "carnivores");
	g_assert_cmpstr(json_array_get_string_element(json_object_get_array_member(body, "invite"), 0), ==,
	                "@bob:example.org");
	/* The room type wins over a caller's creation_content.type. */
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(body, "creation_content"), "type"),
	                ==, "m.space");
	g_assert_false(json_object_get_boolean_member(json_object_get_object_member(body, "creation_content"),
	                                              "m.federate"));
	levels = json_object_get_object_member(body, "power_level_content_override");
	g_assert_cmpint(json_object_get_int_member(levels, "events_default"), ==, 100);
	g_assert_cmpint(json_object_get_int_member(levels, "invite"), ==, 0);
	initial = json_object_get_array_member(body, "initial_state");
	g_assert_cmpuint(json_array_get_length(initial), ==, 2);
	for (i = 0; i < 2; i++)
		g_assert_cmpstr(json_object_get_string_member(json_array_get_object_element(initial, i), "type"), ==,
		                "m.space.child");
	child = json_array_get_object_element(initial, 0);
	g_assert_cmpstr(json_object_get_string_member(child, "state_key"), ==, "!a:example.org");
	g_assert_cmpstr(json_array_get_string_element(json_object_get_array_member(
	                json_object_get_object_member(child, "content"), "via"), 0), ==, "example.org");
	g_assert_true(json_object_get_boolean_member(json_object_get_object_member(child, "content"), "suggested"));
	child = json_array_get_object_element(initial, 1);
	g_assert_cmpstr(json_object_get_string_member(child, "state_key"), ==, "!b:example.org");
	g_assert_cmpuint(json_array_get_length(json_object_get_array_member(json_object_get_object_member(child,
	                 "content"), "via")), ==, 2);
	g_assert_false(json_object_has_member(json_object_get_object_member(child, "content"), "suggested"));

	/* Without an override, a private space needs power 50 to invite. */
	matrix_create_room_options_set_power_level_content_override(options, NULL);
	plain = matrix_create_room_options_to_json(options);
	g_assert_cmpint(json_object_get_int_member(json_object_get_object_member(plain, "power_level_content_override"),
	                                           "invite"), ==, 50);
	g_clear_pointer(&plain, json_object_unref);
	matrix_create_room_options_set_preset(options, MATRIX_ROOM_PRESET_PUBLIC_CHAT);
	matrix_create_room_options_set_published(options, TRUE);
	plain = matrix_create_room_options_to_json(options);
	g_assert_cmpint(json_object_get_int_member(json_object_get_object_member(plain, "power_level_content_override"),
	                                           "invite"), ==, 0);
	g_assert_cmpstr(json_object_get_string_member(plain, "visibility"), ==, "public");
	g_clear_pointer(&plain, json_object_unref);

	/* An ordinary room: no type, no space defaults, children ignored. */
	room_options = matrix_create_room_options_new();
	matrix_create_room_options_set_encrypted(room_options, TRUE);
	g_assert_true(matrix_create_room_options_add_space_child(room_options, "!a:example.org", NULL, FALSE, &error));
	plain = matrix_create_room_options_to_json(room_options);
	g_assert_false(json_object_has_member(plain, "creation_content"));
	g_assert_false(json_object_has_member(plain, "power_level_content_override"));
	initial = json_object_get_array_member(plain, "initial_state");
	g_assert_cmpuint(json_array_get_length(initial), ==, 1);
	g_assert_cmpstr(json_object_get_string_member(json_array_get_object_element(initial, 0), "type"), ==,
	                "m.room.encryption");

	/* A response without a valid room id is a protocol error. */
	g_clear_pointer(&room_id, g_free);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/createRoom", 200, "{\"room_id\":\"nope\"}",
	                             NULL, NULL);
	matrix_client_create_room_with_options_async(f.client, room_options, NULL, mock_store_result, &result);
	mock_await(&result);
	room_id = matrix_client_create_room_with_options_finish(f.client, result, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_assert_null(room_id);
	teardown(&f);
}

static void
test_client_actions(void)
{
	SendFixture f;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *room_id = NULL;
	g_autofree gchar *name = NULL;
	g_autofree gchar *avatar = NULL;
	g_auto(GStrv) servers = NULL;
	g_autoptr(JsonNode) node = NULL;
	const gchar *via[] = { "a.example", "b.example", NULL };
	const gchar *invite[] = { "@bob:example.org", NULL };
	const MockRequest *request;

	setup(&f);

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/createRoom", 200, "{\"room_id\":\"!made:example.org\"}", NULL, NULL);
	matrix_client_create_room_async(f.client, "Grill", "meat", MATRIX_ROOM_PRESET_PRIVATE_CHAT, TRUE, invite, FALSE,
	                                NULL, mock_store_result, &result);
	mock_await(&result);
	room_id = matrix_client_create_room_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(room_id, ==, "!made:example.org");
	g_clear_object(&result);
	g_clear_pointer(&room_id, g_free);
	assert_request(&f, "POST", "/_matrix/client/v3/createRoom", "\"m.room.encryption\"");
	assert_request(&f, "POST", "/_matrix/client/v3/createRoom", "\"preset\":\"private_chat\"");

	/* A DM also records the room in m.direct. */
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/user/@alice:example.org/account_data/m.direct", 200, "{}", NULL, NULL);
	matrix_client_create_dm_async(f.client, "@bob:example.org", TRUE, NULL, mock_store_result, &result);
	mock_await(&result);
	room_id = matrix_client_create_dm_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	assert_request(&f, "POST", "/_matrix/client/v3/createRoom", "\"is_direct\":true");
	assert_request(&f, "POST", "/_matrix/client/v3/createRoom", "trusted_private_chat");
	assert_request(&f, "PUT", "/_matrix/client/v3/user/@alice:example.org/account_data/m.direct",
	               "{\"@bob:example.org\":[\"!made:example.org\"]}");
	g_clear_pointer(&room_id, g_free);

	/* Join with repeated via parameters. */
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/join/#grill:example.org", 200,
	                             "{\"room_id\":\"!grill:example.org\"}", NULL, NULL);
	matrix_client_join_room_async(f.client, "#grill:example.org", via, NULL, mock_store_result, &result);
	mock_await(&result);
	room_id = matrix_client_join_room_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(room_id, ==, "!grill:example.org");
	g_clear_object(&result);
	g_clear_pointer(&room_id, g_free);
	request = mock_homeserver_last(f.mock, "/_matrix/client/v3/join/#grill:example.org");
	g_assert_cmpstr(request->query, ==, "via=a.example&via=b.example");
	g_assert_cmpstr(request->authorization, ==, "Bearer tok");

	matrix_client_join_room_async(f.client, "garbage", NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_client_join_room_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/knock/!k:example.org", 200, "{\"room_id\":\"!k:example.org\"}", NULL, NULL);
	matrix_client_knock_room_async(f.client, "!k:example.org", "let me in", NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	room_id = matrix_client_knock_room_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_clear_pointer(&room_id, g_free);
	assert_request(&f, "POST", "/_matrix/client/v3/knock/!k:example.org", "let me in");

	/* Leave by room id, with no MatrixRoom for it (#478 part B): the
	 * request goes out with the reason; an alias or garbage sends nothing;
	 * a cancelled call reports so. */
	{
		gboolean left;
		guint before;
		g_autoptr(GCancellable) cancel = g_cancellable_new();

		g_assert_null(matrix_client_get_room(f.client, "!gone:example.org"));
		mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/rooms/!gone:example.org/leave", 200, "{}",
		                             NULL, NULL);
		matrix_client_leave_room_async(f.client, "!gone:example.org", "bye", NULL, mock_store_result, &result);
		mock_await(&result);
		left = matrix_client_leave_room_finish(f.client, result, &error);
		g_assert_no_error(error);
		g_assert_true(left);
		g_clear_object(&result);
		assert_request(&f, "POST", "/_matrix/client/v3/rooms/!gone:example.org/leave", "\"reason\":\"bye\"");
		g_assert_cmpstr(mock_homeserver_last(f.mock, "/_matrix/client/v3/rooms/!gone:example.org/leave")->authorization,
		                ==, "Bearer tok");

		before = mock_homeserver_count(f.mock, NULL);
		matrix_client_leave_room_async(f.client, "#grill:example.org", NULL, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_false(matrix_client_leave_room_finish(f.client, result, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		g_clear_object(&result);
		g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);

		/*
		 * #709: a room id with characters a path gives meaning to ('/',
		 * '..', '%', '?', '#', ':') goes out as one escaped segment.  The
		 * mock sees the path decoded once, so it equals the id exactly
		 * only when '?' and '#' did not start a query or fragment and the
		 * '%' was escaped (else "%2F" would arrive as a slash); the query
		 * is empty.  libsoup's server answers 400 before any handler to a
		 * decoded path holding "/../", so "..%2F" stands in for it; it
		 * cannot show whether '/' itself was escaped, which decodes the
		 * same either way.
		 */
		mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/rooms/!a/..%2Fx?y#z:example.org/leave", 200,
		                             "{}", NULL, NULL);
		matrix_client_leave_room_async(f.client, "!a/..%2Fx?y#z:example.org", NULL, NULL, mock_store_result, &result);
		mock_await(&result);
		left = matrix_client_leave_room_finish(f.client, result, &error);
		g_assert_no_error(error);
		g_assert_true(left);
		g_clear_object(&result);
		g_assert_null(mock_homeserver_last(f.mock, "/_matrix/client/v3/rooms/!a/..%2Fx?y#z:example.org/leave")->query);

		g_cancellable_cancel(cancel);
		matrix_client_leave_room_async(f.client, "!gone:example.org", NULL, cancel, mock_store_result, &result);
		mock_await(&result);
		g_assert_false(matrix_client_leave_room_finish(f.client, result, &error));
		g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
		g_clear_error(&error);
		g_clear_object(&result);
	}

	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/directory/room/#grill:example.org", 200,
	                             "{\"room_id\":\"!grill:example.org\",\"servers\":[\"example.org\",\"bad host\"]}", NULL, NULL);
	matrix_client_resolve_alias_async(f.client, "#grill:example.org", NULL, mock_store_result, &result);
	mock_await(&result);
	room_id = matrix_client_resolve_alias_finish(f.client, result, &servers, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(room_id, ==, "!grill:example.org");
	g_assert_cmpuint(g_strv_length(servers), ==, 1);
	g_clear_object(&result);

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/publicRooms", 200, "{\"chunk\":[]}", NULL, NULL);
	matrix_client_query_public_rooms_async(f.client, "matrix.org", "steak", 10, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	node = matrix_client_query_public_rooms_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_clear_pointer(&node, json_node_unref);
	request = mock_homeserver_last(f.mock, "/_matrix/client/v3/publicRooms");
	g_assert_cmpstr(request->query, ==, "server=matrix.org");
	g_assert_nonnull(strstr(request->body, "\"generic_search_term\":\"steak\""));

	/* Server-side message search: the term, keys, order, room filter
	 * and the page token go where the spec says; bad input never leaves. */
	{
		const gchar *rooms[] = { "!grill:example.org", NULL };
		const gchar *bad_rooms[] = { "not-a-room", NULL };

		mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/search", 200,
		                             "{\"search_categories\":{\"room_events\":{\"results\":[],\"count\":0}}}",
		                             NULL, NULL);
		matrix_client_search_messages_async(f.client, "brisket", rooms, 20, "page2", NULL, mock_store_result,
		                                    &result);
		mock_await(&result);
		node = matrix_client_search_messages_finish(f.client, result, &error);
		g_assert_no_error(error);
		g_assert_nonnull(node);
		g_clear_object(&result);
		g_clear_pointer(&node, json_node_unref);
		request = mock_homeserver_last(f.mock, "/_matrix/client/v3/search");
		g_assert_cmpstr(request->query, ==, "next_batch=page2");
		g_assert_nonnull(strstr(request->body, "\"search_term\":\"brisket\""));
		g_assert_nonnull(strstr(request->body, "\"keys\":[\"content.body\"]"));
		g_assert_nonnull(strstr(request->body, "\"order_by\":\"recent\""));
		g_assert_nonnull(strstr(request->body, "\"rooms\":[\"!grill:example.org\"]"));
		g_assert_nonnull(strstr(request->body, "\"limit\":20"));

		matrix_client_search_messages_async(f.client, "", NULL, 0, NULL, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_null(matrix_client_search_messages_finish(f.client, result, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		g_clear_object(&result);
		matrix_client_search_messages_async(f.client, "x", bad_rooms, 0, NULL, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_null(matrix_client_search_messages_finish(f.client, result, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		g_clear_object(&result);
	}

	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v1/rooms/!space:example.org/hierarchy", 200, "{\"rooms\":[]}", NULL, NULL);
	matrix_client_get_space_hierarchy_async(f.client, "!space:example.org", NULL, 5, NULL, mock_store_result, &result);
	mock_await(&result);
	node = matrix_client_get_space_hierarchy_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_clear_pointer(&node, json_node_unref);

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/user_directory/search", 200, "{\"results\":[]}", NULL, NULL);
	matrix_client_search_user_directory_async(f.client, "bob", 3, NULL, mock_store_result, &result);
	mock_await(&result);
	node = matrix_client_search_user_directory_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	assert_request(&f, "POST", "/_matrix/client/v3/user_directory/search", "\"limit\":3");

	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/profile/@bob:example.org", 200,
	                             "{\"displayname\":\"Bob\\u202e\",\"avatar_url\":\"http://evil\"}", NULL, NULL);
	matrix_client_get_profile_async(f.client, "@bob:example.org", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_get_profile_finish(f.client, result, &name, &avatar, &error));
	g_assert_cmpstr(name, ==, "Bob");
	g_assert_null(avatar);
	g_clear_object(&result);

	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/profile/@alice:example.org/displayname", 200, "{}", NULL, NULL);
	matrix_client_set_display_name_async(f.client, "Alice B", NULL, mock_store_result, &result);
	finish_ok(f.client, &result, (BoolFinish)matrix_client_set_display_name_finish);
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/presence/@alice:example.org/status", 200, "{}", NULL, NULL);
	matrix_client_set_presence_async(f.client, MATRIX_PRESENCE_UNAVAILABLE, "eating", NULL, mock_store_result, &result);
	finish_ok(f.client, &result, (BoolFinish)matrix_client_set_presence_finish);
	assert_request(&f, "PUT", "/_matrix/client/v3/presence/@alice:example.org/status", "\"presence\":\"unavailable\"");
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/user/@alice:example.org/account_data/m.ignored_user_list",
	                             200, "{}", NULL, NULL);
	matrix_client_ignore_user_async(f.client, "@spam:evil.example", TRUE, NULL, mock_store_result, &result);
	finish_ok(f.client, &result, (BoolFinish)matrix_client_ignore_user_finish);
	assert_request(&f, "PUT", "/_matrix/client/v3/user/@alice:example.org/account_data/m.ignored_user_list",
	               "\"@spam:evil.example\":{}");
	teardown(&f);
}

/* The server's m.ignored_user_list: GET reads it, PUT replaces it. */
static void
serve_ignored(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	gchar **stored = user_data;
	const gchar *body = "{}";

	(void)mock;
	if (strcmp(request->method, "PUT") == 0)
	{
		g_free(*stored);
		*stored = g_strdup(request->body);
	}
	else
		body = *stored;
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, body, strlen(body));
}

/*
 * Ignoring a user before any sync brought the list, twice in quick
 * succession: nobody is lost, neither who was on the server's list nor
 * the first of the two.  When the list cannot be read nothing is written.
 */
static void
test_account_data_updates(void)
{
	static const gchar path[] = "/_matrix/client/v3/user/@alice:example.org/account_data/m.ignored_user_list";
	SendFixture f;
	g_autoptr(GAsyncResult) first = NULL;
	g_autoptr(GAsyncResult) second = NULL;
	g_autoptr(GAsyncResult) third = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *stored = g_strdup("{\"ignored_users\":{\"@old:example.org\":{}}}");

	setup(&f);
	mock_homeserver_add_handler(f.mock, "GET", path, serve_ignored, &stored);
	mock_homeserver_add_handler(f.mock, "PUT", path, serve_ignored, &stored);
	matrix_client_ignore_user_async(f.client, "@one:example.org", TRUE, NULL, mock_store_result, &first);
	matrix_client_ignore_user_async(f.client, "@two:example.org", TRUE, NULL, mock_store_result, &second);
	mock_await(&second);
	mock_await(&first);
	g_assert_true(matrix_client_ignore_user_finish(f.client, first, &error));
	g_assert_no_error(error);
	g_assert_true(matrix_client_ignore_user_finish(f.client, second, &error));
	g_assert_no_error(error);
	g_assert_nonnull(strstr(stored, "@old:example.org"));
	g_assert_nonnull(strstr(stored, "@one:example.org"));
	g_assert_nonnull(strstr(stored, "@two:example.org"));
	g_assert_true(matrix_client_is_user_ignored(f.client, "@old:example.org"));
	teardown(&f);

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET", path, 500, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"down\"}", NULL, NULL);
	mock_homeserver_add_handler(f.mock, "PUT", path, serve_ignored, &stored);
	matrix_client_ignore_user_async(f.client, "@one:example.org", TRUE, NULL, mock_store_result, &third);
	mock_await(&third);
	g_assert_false(matrix_client_ignore_user_finish(f.client, third, &error));
	g_assert_nonnull(error);
	g_assert_cmpuint(mock_homeserver_count(f.mock, path), ==, 1);
	teardown(&f);
}

/* ── Session persistence through the client ──────────────────────────── */

static void
test_login_and_restore(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSecretStoreMemory) secrets = NULL;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(MatrixClient) second = NULL;
	g_autoptr(MatrixLoginPassword) flow = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	mock = mock_homeserver_new();
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/login", 200,
	                             "{\"user_id\":\"@alice:example.org\",\"access_token\":\"syt_x\",\"device_id\":\"D1\"}", NULL, NULL);
	http = mock_http_new(mock);
	secrets = matrix_secret_store_memory_new();
	client = matrix_client_new(http, MATRIX_SECRET_STORE(secrets), NULL);
	flow = matrix_login_password_new("alice", "pw");
	matrix_client_login_async(client, MATRIX_AUTH_FLOW(flow), NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_login_finish(client, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(matrix_client_get_user_id(client), ==, "@alice:example.org");
	g_assert_cmpstr(matrix_client_get_device_id(client), ==, "D1");

	/* Another client restores the session from the secret store. */
	{
		g_autoptr(MatrixHttp) http2 = NULL;

		http2 = mock_http_new(mock);
		second = matrix_client_new(http2, MATRIX_SECRET_STORE(secrets), NULL);
	}
	matrix_client_restore_session_async(second, "@alice:example.org", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_restore_session_finish(second, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(matrix_session_get_access_token(matrix_client_get_session(second)), ==, "syt_x");
	g_assert_true(matrix_http_has_access_token(matrix_client_get_http(second)));

	/* Logout clears it everywhere. */
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/logout", 200, "{}", NULL, NULL);
	matrix_client_logout_async(second, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_logout_finish(second, result, &error));
	g_clear_object(&result);
	g_assert_null(matrix_client_get_session(second));
	matrix_client_restore_session_async(client, "@alice:example.org", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_restore_session_finish(client, result, &error));
	g_assert_nonnull(error);

	g_clear_object(&client);
	g_clear_object(&second);
	mock_homeserver_free(mock);
}

/* ── Unsent messages over a restart ──────────────────────────────────── */

/* A client on @store, the room loaded from it if it was there before. */
static void
start_run(
	SendFixture *f,
	MatrixStore *store,
	const gchar *user_id,
	const gchar *device_id
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	http = mock_http_new(f->mock);
	matrix_http_set_max_retries(http, 0);
	f->client = matrix_client_new(http, NULL, store);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), user_id, device_id, "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	matrix_send_queue_set_backoff_ms(matrix_client_get_send_queue(f->client), 1);
	matrix_send_queue_set_max_retries(matrix_client_get_send_queue(f->client), 0);
	matrix_client_load_from_store_async(f->client, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_load_from_store_finish(f->client, result, &error));
	g_assert_no_error(error);
	f->room = matrix_client_get_room(f->client, ROOM);
}

/* The first run: the room, encrypted or not. */
static void
first_run(
	SendFixture *f,
	MatrixStore *store,
	gboolean     encrypted
){
	f->mock = mock_homeserver_new();
	start_run(f, store, "@alice:example.org", "DEV");
	g_assert_null(f->room);
	feed(f, "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	        "{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$c\",\"sender\":\"@alice:example.org\","
	        "\"origin_server_ts\":1,\"content\":{\"room_version\":\"11\"}}]}}}}}");
	f->room = matrix_client_get_room(f->client, ROOM);
	g_assert_nonnull(f->room);
	if (encrypted)
		make_encrypted(f);
}

static void
end_run(
	SendFixture *f
){
	f->room = NULL;
	g_clear_object(&f->client);
}

/* The records in @store. */
static GPtrArray *
records(
	MatrixStore *store
){
	GPtrArray *rows;
	g_autoptr(GError) error = NULL;

	rows = matrix_store_list_pickles_internal(store, MATRIX_SEND_QUEUE_STORE_KIND, &error);
	g_assert_no_error(error);
	return rows;
}

static guint
count_records(
	MatrixStore *store
){
	g_autoptr(GPtrArray) rows = records(store);

	return rows->len;
}

/* Three round trips to the server: a message that was sent by itself would
 * have got there before them. */
static void
settle(
	SendFixture *f
){
	guint i;

	for (i = 0; i < 3; i++)
	{
		g_autoptr(GAsyncResult) result = NULL;
		g_autoptr(JsonNode) root = NULL;

		matrix_http_request_async(matrix_client_get_http(f->client), "GET", "/probe", NULL, NULL,
		                          MATRIX_HTTP_FLAG_NONE, NULL, mock_store_result, &result);
		mock_await(&result);
		root = matrix_http_request_finish(matrix_client_get_http(f->client), result, NULL, NULL);
	}
}

/* On the server: the record was on disk, marked, before the request. */
static void
on_put_recorded(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	g_autoptr(GPtrArray) rows = records(user_data);

	(void)mock;
	(void)request;
	g_assert_cmpuint(rows->len, >=, 1);
	g_assert_nonnull(strstr(((MatrixStorePickleRow *)g_ptr_array_index(rows, 0))->pickle, "\"attempted\":true"));
	soup_server_message_set_status(msg, 502, NULL);
}

/*
 * What was not sent is there after a restart: held, shown as failed, not
 * sent by itself, and in no new message's way.  Resumed it goes out in
 * order under the transaction ids it had.
 */
static void
test_restart_resume(void)
{
	SendFixture f;
	g_autoptr(MatrixStoreMemory) memory = matrix_store_memory_new();
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(MatrixEvent) two = NULL;
	g_autoptr(MatrixEvent) fresh = NULL;
	g_autoptr(GPtrArray) held = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	g_autofree gchar *txn_one = NULL;
	g_autofree gchar *txn_two = NULL;
	MatrixSendQueue *queue;
	gboolean maybe_sent;
	MatrixEvent *echo;

	first_run(&f, MATRIX_STORE(memory), FALSE);
	matrix_send_queue_set_max_retries(matrix_client_get_send_queue(f.client), 0);
	mock_homeserver_add_handler(f.mock, "PUT", SEND_MSG "*", on_put_recorded, memory);
	one = matrix_room_send_text(f.room, "one", NULL, &error);
	two = matrix_room_send_text(f.room, "two", NULL, &error);
	g_assert_no_error(error);
	wait_state(one, MATRIX_SEND_STATE_FAILED);
	txn_one = g_strdup(matrix_event_get_transaction_id(one));
	txn_two = g_strdup(matrix_event_get_transaction_id(two));
	g_assert_cmpuint(count_records(MATRIX_STORE(memory)), ==, 2);
	end_run(&f);
	mock_homeserver_free(f.mock);
	f.mock = mock_homeserver_new();

	start_run(&f, MATRIX_STORE(memory), "@alice:example.org", "DEV");
	g_assert_nonnull(f.room);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 200, "{\"event_id\":\"$ok\"}", NULL, NULL);
	queue = matrix_client_get_send_queue(f.client);
	held = matrix_send_queue_get_held(queue);
	g_assert_cmpuint(held->len, ==, 2);
	echo = g_ptr_array_index(held, 0);
	g_assert_cmpstr(matrix_event_get_transaction_id(echo), ==, txn_one);
	g_assert_cmpint(matrix_event_get_send_state(echo), ==, MATRIX_SEND_STATE_FAILED);
	g_assert_true(matrix_event_is_local_echo(echo));
	g_assert_true(matrix_send_queue_is_held(queue, echo, &maybe_sent));
	g_assert_true(maybe_sent);
	g_assert_true(matrix_send_queue_is_held(queue, g_ptr_array_index(held, 1), &maybe_sent));
	g_assert_false(maybe_sent);
	g_assert_true(matrix_timeline_lookup_event(matrix_room_get_timeline(f.room), matrix_event_get_event_id(echo)) == echo);
	g_assert_cmpuint(matrix_send_queue_get_pending_count(queue), ==, 2);
	settle(&f);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 0);
	g_clear_pointer(&puts, g_ptr_array_unref);

	/* a new message goes past them, and leaves them held */
	fresh = matrix_room_send_text(f.room, "fresh", NULL, &error);
	g_assert_no_error(error);
	g_assert_false(matrix_send_queue_is_held(queue, fresh, NULL));
	wait_state(fresh, MATRIX_SEND_STATE_SENT);
	settle(&f);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 1);
	g_clear_pointer(&puts, g_ptr_array_unref);

	g_assert_cmpuint(matrix_send_queue_resume_held(queue), ==, 2);
	wait_state(g_ptr_array_index(held, 1), MATRIX_SEND_STATE_SENT);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 3);
	g_assert_true(g_str_has_suffix(((MockRequest *)g_ptr_array_index(puts, 1))->path, txn_one));
	g_assert_true(g_str_has_suffix(((MockRequest *)g_ptr_array_index(puts, 2))->path, txn_two));
	g_assert_cmpuint(matrix_send_queue_get_pending_count(queue), ==, 0);
	g_assert_cmpuint(count_records(MATRIX_STORE(memory)), ==, 0);
	teardown(&f);
}

/* Discarded messages are gone, also from the store; what is part of a
 * running exchange was never kept. */
static void
test_restart_discard(void)
{
	SendFixture f;
	g_autoptr(MatrixStoreMemory) memory = matrix_store_memory_new();
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(MatrixEvent) reaction = NULL;
	g_autoptr(MatrixEvent) request = NULL;
	g_autoptr(GPtrArray) held = NULL;
	g_autoptr(JsonNode) content = NULL;
	MatrixSendQueue *queue;

	first_run(&f, MATRIX_STORE(memory), FALSE);
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/send/*", 502, NULL, NULL, NULL);
	one = matrix_room_send_text(f.room, "one", NULL, &error);
	reaction = matrix_room_send_reaction(f.room, "$c", "x", &error);
	content = json_from_string("{\"msgtype\":\"m.key.verification.request\",\"body\":\"v\"}", NULL);
	request = matrix_send_queue_enqueue_internal(matrix_client_get_send_queue(f.client), f.room, "m.room.message",
	                                             json_node_get_object(content), &error);
	g_assert_no_error(error);
	wait_state(one, MATRIX_SEND_STATE_FAILED);
	g_assert_cmpuint(count_records(MATRIX_STORE(memory)), ==, 1);
	end_run(&f);

	start_run(&f, MATRIX_STORE(memory), "@alice:example.org", "DEV");
	queue = matrix_client_get_send_queue(f.client);
	held = matrix_send_queue_get_held(queue);
	g_assert_cmpuint(held->len, ==, 1);
	g_assert_cmpuint(matrix_send_queue_discard_held(queue), ==, 1);
	g_assert_cmpint(matrix_event_get_send_state(g_ptr_array_index(held, 0)), ==, MATRIX_SEND_STATE_CANCELLED);
	g_assert_cmpuint(matrix_send_queue_get_pending_count(queue), ==, 0);
	g_assert_cmpuint(count_records(MATRIX_STORE(memory)), ==, 0);
	teardown(&f);
}

/* A held message that did arrive leaves by itself when sync brings it, and
 * one whose copy is in the timeline already is not held at all. */
static void
test_restart_delivered(void)
{
	SendFixture f;
	g_autoptr(MatrixStoreMemory) memory = matrix_store_memory_new();
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(GPtrArray) held = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	g_autoptr(GPtrArray) rows = NULL;
	MatrixStorePickleRow *row;
	MatrixSendQueue *queue;

	first_run(&f, MATRIX_STORE(memory), FALSE);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 502, NULL, NULL, NULL);
	one = matrix_room_send_text(f.room, "one", NULL, &error);
	g_assert_no_error(error);
	wait_state(one, MATRIX_SEND_STATE_FAILED);
	rows = records(MATRIX_STORE(memory));
	g_assert_cmpuint(rows->len, ==, 1);
	end_run(&f);

	start_run(&f, MATRIX_STORE(memory), "@alice:example.org", "DEV");
	queue = matrix_client_get_send_queue(f.client);
	held = matrix_send_queue_get_held(queue);
	g_assert_cmpuint(held->len, ==, 1);
	feed_copy(&f, "$one", matrix_event_get_transaction_id(one));
	while (matrix_send_queue_get_pending_count(queue) > 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpint(matrix_event_get_send_state(g_ptr_array_index(held, 0)), ==, MATRIX_SEND_STATE_SENT);
	g_assert_cmpuint(count_records(MATRIX_STORE(memory)), ==, 0);
	g_assert_cmpuint(matrix_send_queue_resume_held(queue), ==, 0);
	end_run(&f);

	/* the application ended before the record was dropped */
	row = g_ptr_array_index(rows, 0);
	g_assert_true(matrix_store_set_pickle(MATRIX_STORE(memory), MATRIX_SEND_QUEUE_STORE_KIND, row->id, row->pickle, &error));
	start_run(&f, MATRIX_STORE(memory), "@alice:example.org", "DEV");
	(void)matrix_room_get_timeline(f.room);
	settle(&f);
	g_assert_cmpuint(matrix_send_queue_get_pending_count(matrix_client_get_send_queue(f.client)), ==, 0);
	puts = requests_with_prefix(&f, SEND_MSG);
	g_assert_cmpuint(puts->len, ==, 1);
	teardown(&f);
}

/* A new device gets a new transaction id; another user gets nothing; and
 * records that are not ours to read are dropped or left. */
static void
test_restart_identity(void)
{
	static const gchar *const bad[] = {
		"", "[]", "{}{}", "{\"v\":1}",
		"{\"v\":1,\"user_id\":\"@alice:example.org\",\"room_id\":\"" ROOM "\",\"type\":\"m.room.message\","
		"\"txn\":\"t\",\"ts\":1,\"encrypted\":{},\"attempted\":false,\"content\":{\"body\":\"x\"}}",
		"{\"v\":1,\"user_id\":\"@alice:example.org\",\"room_id\":\"" ROOM "\",\"type\":\"m.room.power_levels\","
		"\"txn\":\"t\",\"ts\":1,\"encrypted\":false,\"attempted\":false,\"content\":{\"body\":\"x\"}}"
	};
	SendFixture f;
	g_autoptr(MatrixStoreMemory) memory = matrix_store_memory_new();
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(GPtrArray) held = NULL;
	guint i;

	first_run(&f, MATRIX_STORE(memory), FALSE);
	mock_homeserver_add_response(f.mock, "PUT", SEND_MSG "*", 502, NULL, NULL, NULL);
	one = matrix_room_send_text(f.room, "one", NULL, &error);
	g_assert_no_error(error);
	wait_state(one, MATRIX_SEND_STATE_FAILED);
	end_run(&f);

	start_run(&f, MATRIX_STORE(memory), "@bob:example.org", "BOBDEV");
	g_assert_cmpuint(matrix_send_queue_get_pending_count(matrix_client_get_send_queue(f.client)), ==, 0);
	g_assert_cmpuint(count_records(MATRIX_STORE(memory)), ==, 1);
	end_run(&f);

	for (i = 0; i < G_N_ELEMENTS(bad); i++)
	{
		g_autofree gchar *id = g_strdup_printf("bad%u", i);

		g_assert_true(matrix_store_set_pickle(MATRIX_STORE(memory), MATRIX_SEND_QUEUE_STORE_KIND, id, bad[i], &error));
	}
	start_run(&f, MATRIX_STORE(memory), "@alice:example.org", "NEWDEV");
	held = matrix_send_queue_get_held(matrix_client_get_send_queue(f.client));
	g_assert_cmpuint(held->len, ==, 1);
	g_assert_cmpstr(matrix_event_get_transaction_id(g_ptr_array_index(held, 0)), !=,
	                matrix_event_get_transaction_id(one));
	g_assert_cmpuint(count_records(MATRIX_STORE(memory)), ==, 1);
	teardown(&f);
}

/* What was written for an encrypted room never leaves in plaintext: not
 * without an encryptor, and not when the room passes for unencrypted. */
static void
test_restart_encrypted(void)
{
	SendFixture f;
	g_autoptr(MatrixStoreMemory) memory = matrix_store_memory_new();
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) one = NULL;
	g_autoptr(GPtrArray) held = NULL;
	g_autoptr(GPtrArray) puts = NULL;
	g_autoptr(TestEncryptor) encryptor = NULL;
	g_autoptr(GPtrArray) rows = NULL;
	g_autofree gchar *txn = NULL;
	MatrixSendQueue *queue;
	MatrixEvent *echo;
	guint i;

	encryptor = g_object_new(TEST_TYPE_ENCRYPTOR, NULL);
	first_run(&f, MATRIX_STORE(memory), TRUE);
	matrix_client_set_encryptor(f.client, MATRIX_ENCRYPTOR(encryptor));
	mock_homeserver_add_response(f.mock, "PUT", SEND_ENC "*", 502, NULL, NULL, NULL);
	one = matrix_room_send_text(f.room, "SECRET-BODY", NULL, &error);
	g_assert_no_error(error);
	txn = g_strdup(matrix_event_get_transaction_id(one));
	wait_state(one, MATRIX_SEND_STATE_FAILED);
	rows = records(MATRIX_STORE(memory));
	g_assert_cmpuint(rows->len, ==, 1);
	g_assert_null(strstr(((MatrixStorePickleRow *)g_ptr_array_index(rows, 0))->pickle, "ciphertext"));
	g_assert_nonnull(strstr(((MatrixStorePickleRow *)g_ptr_array_index(rows, 0))->pickle, "\"encrypted\":true"));
	end_run(&f);

	start_run(&f, MATRIX_STORE(memory), "@alice:example.org", "DEV");
	queue = matrix_client_get_send_queue(f.client);
	held = matrix_send_queue_get_held(queue);
	g_assert_cmpuint(held->len, ==, 1);
	echo = g_ptr_array_index(held, 0);
	g_assert_cmpuint(matrix_send_queue_resume_held(queue), ==, 1);
	wait_state(echo, MATRIX_SEND_STATE_FAILED);
	g_assert_error(matrix_event_get_send_error(echo), MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);

	matrix_client_set_encryptor(f.client, MATRIX_ENCRYPTOR(encryptor));
	mock_homeserver_add_response(f.mock, "PUT", SEND_ENC "*", 200, "{\"event_id\":\"$e\"}", NULL, NULL);
	/* (the first answer was 502 and may be used up or not) */
	while (matrix_event_get_send_state(echo) != MATRIX_SEND_STATE_SENT)
	{
		if (matrix_event_get_send_state(echo) == MATRIX_SEND_STATE_FAILED)
			g_assert_true(matrix_send_queue_retry(queue, echo, NULL));
		g_main_context_iteration(NULL, TRUE);
	}
	puts = requests_with_prefix(&f, ROOM_PATH "/send/");
	g_assert_cmpuint(puts->len, >=, 2);
	for (i = 0; i < puts->len; i++)
	{
		MockRequest *request = g_ptr_array_index(puts, i);

		g_assert_true(g_str_has_prefix(request->path, SEND_ENC));
		g_assert_true(g_str_has_suffix(request->path, txn));
		g_assert_null(strstr(request->body, "SECRET-BODY"));
	}
	teardown(&f);
}

/* A session for another homeserver is refused. */
static void
test_session_homeserver_mismatch(void)
{
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GError) error = NULL;

	http = matrix_http_new("https://matrix.example.org", FALSE, &error);
	client = matrix_client_new(http, NULL, NULL);
	session = matrix_session_new("https://evil.example", "@alice:example.org", "D", "t");
	g_assert_false(matrix_client_set_session(client, session, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_assert_false(matrix_http_has_access_token(http));
}

/* The media cache key is per account, generated once, kept in secrets. */
static void
test_media_cache_key(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSecretStoreMemory) secrets = NULL;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) first = NULL;
	g_autoptr(GBytes) second = NULL;
	g_autofree gchar *dir = NULL;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	secrets = matrix_secret_store_memory_new();
	client = matrix_client_new(http, MATRIX_SECRET_STORE(secrets), NULL);

	/* Without a session it refuses. */
	dir = g_build_filename(g_get_tmp_dir(), "media-cache-test", NULL);
	matrix_client_enable_media_cache_async(client, dir, 1024 * 1024, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_enable_media_cache_finish(client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);

	session = matrix_session_new(mock_homeserver_get_url(mock), "@alice:example.org", "DEV", "tok");
	matrix_client_set_session(client, session, NULL);
	matrix_client_enable_media_cache_async(client, dir, 1024 * 1024, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_enable_media_cache_finish(client, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	matrix_secret_store_lookup_async(MATRIX_SECRET_STORE(secrets), "@alice:example.org",
	                                 MATRIX_CLIENT_MEDIA_CACHE_SECRET, NULL, mock_store_result, &result);
	mock_await(&result);
	first = matrix_secret_store_lookup_finish(MATRIX_SECRET_STORE(secrets), result, &error);
	g_assert_nonnull(first);
	g_assert_cmpuint(g_bytes_get_size(first), ==, MATRIX_MEDIA_CACHE_KEY_LEN);
	g_clear_object(&result);

	/* A second enable reuses the stored key. */
	matrix_client_enable_media_cache_async(client, dir, 1024 * 1024, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_enable_media_cache_finish(client, result, &error));
	g_clear_object(&result);
	matrix_secret_store_lookup_async(MATRIX_SECRET_STORE(secrets), "@alice:example.org",
	                                 MATRIX_CLIENT_MEDIA_CACHE_SECRET, NULL, mock_store_result, &result);
	mock_await(&result);
	second = matrix_secret_store_lookup_finish(MATRIX_SECRET_STORE(secrets), result, &error);
	g_assert_true(g_bytes_equal(first, second));
	g_clear_object(&client);
	mock_homeserver_free(mock);
}

/* Un-reacting after the echo must redact the real event, never the
 * local placeholder id. */
static void
test_reaction_real_id(void)
{
	SendFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GPtrArray) redacts = NULL;
	g_autofree gchar *sync = NULL;
	MatrixReactionSummary *summary;
	MatrixEvent *target;
	const gchar *placeholder;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/send/m.reaction/*", 200, "{\"event_id\":\"$react1\"}",
	                             NULL, NULL);
	echo = matrix_room_send_reaction(f.room, "$bobmsg", "👍", &error);
	g_assert_no_error(error);
	target = matrix_timeline_lookup_event(matrix_room_get_timeline(f.room), "$bobmsg");
	summary = matrix_event_get_reactions(target);
	placeholder = matrix_reaction_summary_get_reaction_event_id(summary, "👍", "@alice:example.org");
	g_assert_true(g_str_has_prefix(placeholder, "$local."));

	/* The send response carries the real id. */
	wait_state(echo, MATRIX_SEND_STATE_SENT);
	summary = matrix_event_get_reactions(target);
	g_assert_cmpstr(matrix_reaction_summary_get_reaction_event_id(summary, "👍", "@alice:example.org"), ==,
	                "$react1");

	/* The remote echo keeps it (and does not double count). */
	sync = g_strdup_printf("{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	                       "{\"type\":\"m.reaction\",\"event_id\":\"$react1\",\"sender\":\"@alice:example.org\","
	                       "\"origin_server_ts\":5,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\","
	                       "\"event_id\":\"$bobmsg\",\"key\":\"👍\"}},"
	                       "\"unsigned\":{\"transaction_id\":\"%s\"}}]}}}}}", matrix_event_get_transaction_id(echo));
	feed(&f, sync);
	summary = matrix_event_get_reactions(target);
	g_assert_cmpuint(matrix_reaction_summary_get_count(summary, "👍"), ==, 1);
	g_assert_cmpstr(matrix_reaction_summary_get_reaction_event_id(summary, "👍", "@alice:example.org"), ==,
	                "$react1");

	/* Un-react: the redaction targets $react1. */
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/redact/$react1/*", 200, "{\"event_id\":\"$red\"}",
	                             NULL, NULL);
	matrix_room_redact_async(f.room, matrix_reaction_summary_get_reaction_event_id(summary, "👍",
	                                                                                "@alice:example.org"),
	                         NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_redact_finish(f.room, result, &error));
	g_assert_no_error(error);
	redacts = requests_with_prefix(&f, ROOM_PATH "/redact/$react1/");
	g_assert_cmpuint(redacts->len, ==, 1);
	teardown(&f);
}

/* ── Delayed events (MSC4140) ────────────────────────────────────────── */

static void
on_delayed_result(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	*(GAsyncResult **)user_data = g_object_ref(result);
}

/* The last request whose path starts with @prefix (fails without one). */
static const MockRequest *
last_with_prefix(
	SendFixture *f,
	const gchar *prefix
){
	g_autoptr(GPtrArray) all = requests_with_prefix(f, prefix);

	if (all->len == 0)
		g_error("no request to %s", prefix);
	return g_ptr_array_index(all, all->len - 1);
}

/* Send later: the delay goes as org.matrix.msc4140.delay on the normal
 * send endpoint, the delay_id comes back; actions and the list use the
 * unstable endpoints; an encrypted room sends ciphertext only; bad input
 * and a missing delay_id are refused. */
static void
test_delayed_events(void)
{
	SendFixture f;
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *delay_id = NULL;
	g_auto(GStrv) pending = NULL;
	const MockRequest *request;

	setup(&f);
	content = json_object_new();
	json_object_set_string_member(content, "msgtype", "m.text");
	json_object_set_string_member(content, "body", "good morning");

	/* not advertised: the client says so */
	g_assert_false(matrix_client_supports_delayed_events(f.client));

	/* 1. a plain room */
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/send/m.room.message/*", 200, "{\"delay_id\":\"syd_abc\"}",
	                             NULL, NULL);
	matrix_client_send_delayed_event_async(f.client, ROOM, "m.room.message", content, 60000, NULL, on_delayed_result,
	                                       &result);
	mock_await(&result);
	delay_id = matrix_client_send_delayed_event_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(delay_id, ==, "syd_abc");
	g_clear_object(&result);
	request = last_with_prefix(&f, ROOM_PATH "/send/m.room.message/");
	g_assert_nonnull(request);
	g_assert_cmpstr(request->query, ==, "org.matrix.msc4140.delay=60000");
	g_assert_nonnull(strstr(request->body, "good morning"));

	/* 2. cancel, restart, send now */
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/syd_abc",
	                             200, "{}", NULL, NULL);
	matrix_client_update_delayed_event_async(f.client, "syd_abc", MATRIX_DELAYED_ACTION_SEND, NULL, on_delayed_result,
	                                         &result);
	mock_await(&result);
	g_assert_true(matrix_client_update_delayed_event_finish(f.client, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	request = last_with_prefix(&f, "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/syd_abc");
	g_assert_nonnull(strstr(request->body, "\"action\":\"send\""));

	/* 2b. gone: a bare 404 (no errcode) and an empty 200 */
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/syd_gone",
	                             404, "", NULL, NULL);
	matrix_client_update_delayed_event_async(f.client, "syd_gone", MATRIX_DELAYED_ACTION_CANCEL, NULL,
	                                         on_delayed_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_update_delayed_event_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND);
	g_clear_error(&error);
	g_clear_object(&result);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/syd_abc",
	                             200, "", NULL, NULL);
	matrix_client_update_delayed_event_async(f.client, "syd_abc", MATRIX_DELAYED_ACTION_RESTART, NULL,
	                                         on_delayed_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_update_delayed_event_finish(f.client, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);

	/* 3. the list: delay ids only, bad ones dropped */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/unstable/org.matrix.msc4140/delayed_events", 200,
	                             "{\"delayed_events\":[{\"delay_id\":\"syd_1\"},{\"delay_id\":\"bad id\"},{\"x\":1},"
	                             "{\"delay_id\":\"syd_2\"}]}", NULL, NULL);
	matrix_client_get_delayed_events_async(f.client, NULL, on_delayed_result, &result);
	mock_await(&result);
	pending = matrix_client_get_delayed_events_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(g_strv_length(pending), ==, 2);
	g_assert_cmpstr(pending[0], ==, "syd_1");
	g_assert_cmpstr(pending[1], ==, "syd_2");
	g_clear_object(&result);

	/* 4. bad input never leaves */
	matrix_client_send_delayed_event_async(f.client, "!nope:example.org", "m.room.message", content, 1000, NULL,
	                                       on_delayed_result, &result);
	mock_await(&result);
	g_assert_null(matrix_client_send_delayed_event_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_client_send_delayed_event_async(f.client, ROOM, "m.room.message", content, 0, NULL, on_delayed_result,
	                                       &result);
	mock_await(&result);
	g_assert_null(matrix_client_send_delayed_event_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);

	/* 5. encrypted: refused without an encryptor, ciphertext with one */
	make_encrypted(&f);
	matrix_client_send_delayed_event_async(f.client, ROOM, "m.room.message", content, 1000, NULL, on_delayed_result,
	                                       &result);
	mock_await(&result);
	g_assert_null(matrix_client_send_delayed_event_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_clear_object(&result);
	{
		g_autoptr(GObject) encryptor = g_object_new(TEST_TYPE_ENCRYPTOR, NULL);

		matrix_client_set_encryptor(f.client, MATRIX_ENCRYPTOR(encryptor));
	}
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/send/m.room.encrypted/*", 200,
	                             "{\"delay_id\":\"syd_enc\"}", NULL, NULL);
	matrix_client_send_delayed_event_async(f.client, ROOM, "m.room.message", content, 1000, NULL, on_delayed_result,
	                                       &result);
	mock_await(&result);
	g_clear_pointer(&delay_id, g_free);
	delay_id = matrix_client_send_delayed_event_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(delay_id, ==, "syd_enc");
	g_clear_object(&result);
	request = last_with_prefix(&f, ROOM_PATH "/send/m.room.encrypted/");
	g_assert_nonnull(request);
	g_assert_null(strstr(request->body, "good morning"));
	g_assert_nonnull(strstr(request->body, "ciphertext"));

	/* 6. too large once encrypted: refused here */
	{
		g_autoptr(JsonObject) large = json_object_new();
		g_autofree gchar *body = g_strnfill(50 * 1024, 'x');
		guint requests = f.mock->requests->len;

		json_object_set_string_member(large, "body", body);
		matrix_client_send_delayed_event_async(f.client, ROOM, "m.room.message", large, 1000, NULL,
		                                       on_delayed_result, &result);
		mock_await(&result);
		g_assert_null(matrix_client_send_delayed_event_finish(f.client, result, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
		g_assert_cmpuint(f.mock->requests->len, ==, requests);
		g_clear_error(&error);
		g_clear_object(&result);
	}

	/* 7. an answer without a delay_id is a protocol error */
	mock_homeserver_add_response(f.mock, "PUT", ROOM_PATH "/send/m.room.encrypted/*", 200, "{\"event_id\":\"$x\"}",
	                             NULL, NULL);
	matrix_client_send_delayed_event_async(f.client, ROOM, "m.room.message", content, 1000, NULL, on_delayed_result,
	                                       &result);
	mock_await(&result);
	g_assert_null(matrix_client_send_delayed_event_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	teardown(&f);
}

/* ── Presence ────────────────────────────────────────────────────────── */

static void
count_presence(
	MatrixClient *client,
	const gchar  *user_id,
	gpointer      user_data
){
	(void)client;
	(void)user_id;
	(*(guint *)user_data)++;
}

/* Presence from sync read safely (unknown states, bad times, control
 * characters), and fetched with GET /presence/{user}/status. */
static void
test_presence(void)
{
	SendFixture f;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *status = NULL;
	MatrixPresence presence;
	gint64 ago;
	gboolean active;
	guint changes = 0;

	setup(&f);
	g_signal_connect(f.client, "presence-changed", G_CALLBACK(count_presence), &changes);
	g_assert_false(matrix_client_get_user_presence(f.client, "@bob:example.org", &presence, NULL, NULL, NULL));
	g_assert_cmpint(presence, ==, MATRIX_PRESENCE_OFFLINE);
	feed(&f, "{\"next_batch\":\"p\",\"presence\":{\"events\":["
	         "{\"type\":\"m.presence\",\"sender\":\"@bob:example.org\",\"content\":{\"presence\":\"online\","
	         "\"last_active_ago\":2000,\"currently_active\":true,\"status_msg\":\"at lunch\\u202e\\u0007 back soon\"}},"
	         "{\"type\":\"m.presence\",\"sender\":\"@eve:example.org\",\"content\":{\"presence\":\"plotting\","
	         "\"last_active_ago\":-5}},"
	         "{\"type\":\"m.presence\",\"sender\":\"not a user\",\"content\":{\"presence\":\"online\"}}]}}");
	g_assert_cmpuint(changes, ==, 2);
	g_assert_true(matrix_client_get_user_presence(f.client, "@bob:example.org", &presence, &ago, &active, &status));
	g_assert_cmpint(presence, ==, MATRIX_PRESENCE_ONLINE);
	g_assert_cmpint(ago, ==, 2000);
	g_assert_true(active);
	g_assert_cmpstr(status, ==, "at lunch   back soon");
	g_clear_pointer(&status, g_free);
	g_assert_true(matrix_client_get_user_presence(f.client, "@eve:example.org", &presence, &ago, &active, &status));
	g_assert_cmpint(presence, ==, MATRIX_PRESENCE_OFFLINE);
	g_assert_cmpint(ago, ==, -1);
	g_assert_false(active);
	g_assert_null(status);

	/* fetched: kept like one from sync */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/presence/@carol:example.org/status", 200,
	                             "{\"presence\":\"unavailable\",\"status_msg\":\"in a meeting\"}", NULL, NULL);
	matrix_client_fetch_presence_async(f.client, "@carol:example.org", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_fetch_presence_finish(f.client, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpuint(changes, ==, 3);
	g_assert_true(matrix_client_get_user_presence(f.client, "@carol:example.org", &presence, NULL, NULL, &status));
	g_assert_cmpint(presence, ==, MATRIX_PRESENCE_UNAVAILABLE);
	g_assert_cmpstr(status, ==, "in a meeting");

	/* refused before a request */
	matrix_client_fetch_presence_async(f.client, "carol", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_fetch_presence_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/send/local-echo", test_local_echo);
	g_test_add_func("/send/reaction-real-id", test_reaction_real_id);
	g_test_add_func("/send/remote-echo-first", test_remote_echo_first);
	g_test_add_func("/send/retry-and-failure", test_retry_and_failure);
	g_test_add_func("/send/wake", test_wake_sends);
	g_test_add_func("/send/answer-lost/waiting", test_answer_lost_waiting);
	g_test_add_func("/send/answer-lost/failed", test_answer_lost_failed);
	g_test_add_func("/send/restart/resume", test_restart_resume);
	g_test_add_func("/send/restart/discard", test_restart_discard);
	g_test_add_func("/send/restart/delivered", test_restart_delivered);
	g_test_add_func("/send/restart/identity", test_restart_identity);
	g_test_add_func("/send/restart/encrypted", test_restart_encrypted);
	g_test_add_func("/send/retry-dropped-connection", test_retry_dropped_connection);
	g_test_add_func("/send/permanent-failure-and-cancel", test_permanent_failure_and_cancel);
	g_test_add_func("/send/encrypted-refused-without-encryptor", test_encrypted_refused_without_encryptor);
	g_test_add_func("/send/encrypted-with-encryptor", test_encrypted_with_encryptor);
	g_test_add_func("/send/encryptor-failures", test_encryptor_failures);
	g_test_add_func("/send/encrypted-too-large", test_encrypted_too_large);
	g_test_add_func("/send/error-transient", test_error_transient);
	g_test_add_func("/send/plain-size", test_plain_size);
	g_test_add_func("/send/message-shapes", test_message_shapes);
	g_test_add_func("/send/room-actions", test_room_actions);
	g_test_add_func("/send/client-actions", test_client_actions);
	g_test_add_func("/send/create-space", test_create_space);
	g_test_add_func("/send/voice-message", test_voice_message);
	g_test_add_func("/send/login-and-restore", test_login_and_restore);
	g_test_add_func("/send/session-homeserver-mismatch", test_session_homeserver_mismatch);
	g_test_add_func("/send/media-cache-key", test_media_cache_key);
	g_test_add_func("/send/own-receipt-applied", test_own_receipt_applied);
	g_test_add_func("/send/media-caption", test_media_caption);
	g_test_add_func("/send/delayed-events", test_delayed_events);
	g_test_add_func("/send/presence", test_presence);
	g_test_add_func("/send/account-data-updates", test_account_data_updates);
	return g_test_run();
}
