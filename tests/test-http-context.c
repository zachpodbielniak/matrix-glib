/* test-http-context.c - MatrixHttp and MatrixClient on a non-default main context
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A daemon that runs several clients on its own GMainContext needs every
 * request of a client to start, run and answer on that context.  libsoup
 * and GIO attach their sources to whatever context is thread-default when
 * they are called, and libsoup's queue moves a message only while the
 * context it was sent under is thread-default.  So a request started, or
 * iterated, while the context is not thread-default (g_main_loop_run()
 * does not push it) was never answered: silently.  These tests pin the
 * contract of #MatrixHttp:main-context:
 *
 *   - started and iterated with the transport's context thread-default, a
 *     request is answered on that context, retries included, and no other
 *     context is iterated;
 *   - started with any other context thread-default it is refused, loudly
 *     (a warning and MATRIX_ERROR_INVALID_ARGUMENT), and never reaches the
 *     server;
 *   - iterated while another context is thread-default it is skipped by
 *     libsoup's queue; that is reported by a warning at once, and the
 *     request goes on once the queue runs again under the right context.
 *
 * The mock homeserver runs on a thread of its own, on its own context, so
 * the client's context is the only one this thread iterates.
 */

#include "mock-homeserver.c"

/* How long a test waits for an answer before calling it a hang. */
#define ANSWER_TIMEOUT_MS (5000)

#define PROFILE_ROUTE "/_matrix/client/v3/profile/*"
#define PROFILE_BODY  "{\"displayname\":\"Alice\",\"avatar_url\":\"mxc://localhost/a\"}"
#define USER_ID       "@alice:localhost"

/* ── The mock homeserver on its own thread ─────────────────────────── */

typedef void (*ServerSetup)(MockHomeserver *mock);

typedef struct
{
	GMutex          lock;
	GCond           cond;
	GThread        *thread;
	GMainContext   *context;
	GMainLoop      *loop;
	MockHomeserver *mock;
	ServerSetup     setup;
	gchar          *url;
} ServerThread;

/* The server thread: its own context, pushed for the whole run, so the
 * SoupServer listens and answers there and never on the test's. */
static gpointer
server_thread_main(
	gpointer user_data
){
	ServerThread *server;

	server = user_data;
	g_main_context_push_thread_default(server->context);

	g_mutex_lock(&server->lock);
	server->mock = mock_homeserver_new();
	if (server->setup != NULL)
		server->setup(server->mock);
	server->url = g_strdup(mock_homeserver_get_url(server->mock));
	g_cond_signal(&server->cond);
	g_mutex_unlock(&server->lock);

	g_main_loop_run(server->loop);

	mock_homeserver_free(server->mock);
	server->mock = NULL;
	g_main_context_pop_thread_default(server->context);
	return NULL;
}

static ServerThread *
server_start(
	ServerSetup setup
){
	ServerThread *server;

	server = g_new0(ServerThread, 1);
	g_mutex_init(&server->lock);
	g_cond_init(&server->cond);
	server->context = g_main_context_new();
	server->loop = g_main_loop_new(server->context, FALSE);
	server->setup = setup;

	g_mutex_lock(&server->lock);
	server->thread = g_thread_new("mock-homeserver", server_thread_main, server);
	while (server->url == NULL)
		g_cond_wait(&server->cond, &server->lock);
	g_mutex_unlock(&server->lock);
	return server;
}

static gboolean
server_quit_cb(
	gpointer user_data
){
	g_main_loop_quit((GMainLoop *)user_data);
	return G_SOURCE_REMOVE;
}

static void
server_stop(
	ServerThread *server
){
	g_main_context_invoke(server->context, server_quit_cb, server->loop);
	g_thread_join(server->thread);
	g_main_loop_unref(server->loop);
	g_main_context_unref(server->context);
	g_mutex_clear(&server->lock);
	g_cond_clear(&server->cond);
	g_free(server->url);
	g_free(server);
}

typedef struct
{
	ServerThread *server;
	const gchar  *path;
	guint         count;
	gboolean      done;
} CountRequest;

/* Runs on the server thread: the mock's state is only touched there. */
static gboolean
server_count_cb(
	gpointer user_data
){
	CountRequest *request;

	request = user_data;
	g_mutex_lock(&request->server->lock);
	request->count = mock_homeserver_count(request->server->mock, request->path);
	request->done = TRUE;
	g_cond_signal(&request->server->cond);
	g_mutex_unlock(&request->server->lock);
	return G_SOURCE_REMOVE;
}

/* How many requests for @path (NULL: any) the server has seen. */
static guint
server_count(
	ServerThread *server,
	const gchar  *path
){
	CountRequest request;

	memset(&request, 0, sizeof request);
	request.server = server;
	request.path = path;
	g_main_context_invoke(server->context, server_count_cb, &request);
	g_mutex_lock(&server->lock);
	while (!request.done)
		g_cond_wait(&server->cond, &server->lock);
	g_mutex_unlock(&server->lock);
	return request.count;
}

static void
setup_profile(
	MockHomeserver *mock
){
	mock_homeserver_add_response(mock, "GET", PROFILE_ROUTE, 200, PROFILE_BODY, NULL, NULL);
}

/* Rate limited once (with a short retry_after_ms), then answered. */
static void
setup_profile_rate_limited(
	MockHomeserver *mock
){
	mock_homeserver_add_response(mock, "GET", PROFILE_ROUTE, 429,
	                             "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow down\",\"retry_after_ms\":20}",
	                             NULL, NULL);
	mock_homeserver_add_response(mock, "GET", PROFILE_ROUTE, 200, PROFILE_BODY, NULL, NULL);
}

/* ── Driving a request on one context ──────────────────────────────── */

typedef struct
{
	MatrixClient *client;
	GMainLoop    *loop;
	GAsyncResult *result;
	gboolean      timed_out;
} Drive;

static void
on_profile(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	Drive *drive;

	drive = user_data;
	drive->result = g_object_ref(result);
	g_main_loop_quit(drive->loop);
}

/* Started from inside the loop: a callback dispatched on the client's
 * context, the way a daemon's timers and handlers reach the client. */
static gboolean
start_profile_cb(
	gpointer user_data
){
	Drive *drive;

	drive = user_data;
	matrix_client_get_profile_async(drive->client, USER_ID, NULL, on_profile, drive);
	return G_SOURCE_REMOVE;
}

static gboolean
on_answer_timeout(
	gpointer user_data
){
	Drive *drive;

	drive = user_data;
	drive->timed_out = TRUE;
	g_main_loop_quit(drive->loop);
	return G_SOURCE_REMOVE;
}

typedef enum
{
	START_HERE,             /* with whatever the caller made thread-default */
	START_FROM_IDLE         /* from an idle the loop dispatches */
} StartMode;

/*
 * run_profile_on:
 * Fetches a profile through @client and waits for the answer by running a
 * loop on @context alone, bounded by ANSWER_TIMEOUT_MS.  g_main_loop_run()
 * iterates @context without pushing it, so the caller decides what is
 * thread-default; @mode says how the request is started.  Returns the
 * result (or NULL on a hang).
 */
static GAsyncResult *
run_profile_on(
	MatrixClient *client,
	GMainContext *context,
	StartMode     mode
){
	Drive drive;
	GSource *timeout;
	GSource *idle;

	memset(&drive, 0, sizeof drive);
	drive.client = client;
	drive.loop = g_main_loop_new(context, FALSE);

	timeout = g_timeout_source_new(ANSWER_TIMEOUT_MS);
	g_source_set_callback(timeout, on_answer_timeout, &drive, NULL);
	g_source_attach(timeout, context);

	switch (mode)
	{
	case START_FROM_IDLE:
		idle = g_idle_source_new();
		g_source_set_callback(idle, start_profile_cb, &drive, NULL);
		g_source_attach(idle, context);
		g_source_unref(idle);
		break;
	case START_HERE:
	default:
		start_profile_cb(&drive);
		break;
	}

	if (drive.result == NULL)
		g_main_loop_run(drive.loop);

	g_source_destroy(timeout);
	g_source_unref(timeout);
	g_main_loop_unref(drive.loop);
	if (drive.timed_out)
		g_test_message("no answer within %d ms", ANSWER_TIMEOUT_MS);
	return drive.result;
}

static void
assert_profile_ok(
	MatrixClient *client,
	GAsyncResult *result
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *display_name = NULL;
	g_autofree gchar *avatar_url = NULL;

	g_assert_nonnull(result);
	g_assert_true(matrix_client_get_profile_finish(client, result, &display_name, &avatar_url, &error));
	g_assert_no_error(error);
	g_assert_cmpstr(display_name, ==, "Alice");
	g_assert_cmpstr(avatar_url, ==, "mxc://localhost/a");
}

/*
 * drain_context:
 * Lets what is still queued on @context finish before it is dropped: the
 * stream closes libsoup completes after a response, the idles GTask uses
 * to deliver.  Iterates @context (pushed) until it has been idle for a
 * while, bounded, so the test frees everything it made.
 */
static void
drain_context(
	GMainContext *context
){
	gint64 deadline;
	gint64 quiet_since;

	g_main_context_push_thread_default(context);
	deadline = g_get_monotonic_time() + 2 * G_USEC_PER_SEC;
	quiet_since = g_get_monotonic_time();
	while (g_get_monotonic_time() < deadline && g_get_monotonic_time() - quiet_since < 100 * 1000)
	{
		if (g_main_context_iteration(context, FALSE))
			quiet_since = g_get_monotonic_time();
		else
			g_usleep(1000);
	}
	g_main_context_pop_thread_default(context);
}

/* ── Tests ─────────────────────────────────────────────────────────── */

/*
 * The contract: a client created with a non-default context
 * thread-default, a request started with it thread-default, and only that
 * context iterated, with it pushed for the whole wait (as a daemon thread
 * does).  Answered.
 */
static void
test_pushed(void)
{
	ServerThread *server;
	GMainContext *context;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(GError) error = NULL;
	GAsyncResult *result;

	server = server_start(setup_profile);
	context = g_main_context_new();

	g_main_context_push_thread_default(context);
	client = matrix_client_new_for_homeserver(server->url, NULL, NULL, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_get_main_context(client) == context);
	result = run_profile_on(client, context, START_HERE);
	g_main_context_pop_thread_default(context);
	assert_profile_ok(client, result);
	g_clear_object(&result);
	g_assert_cmpuint(server_count(server, NULL), ==, 1);

	g_clear_object(&client);
	drain_context(context);
	g_main_context_unref(context);
	server_stop(server);
}

/*
 * The same through a rate-limit retry, started from the loop's own timer
 * and from an idle: both pass the transport's context check because the
 * context is pushed while it is iterated.
 */
static void
test_retry_pushed(void)
{
	ServerThread *server;
	GMainContext *context;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(GError) error = NULL;
	GAsyncResult *result;

	server = server_start(setup_profile_rate_limited);
	context = g_main_context_new();

	g_main_context_push_thread_default(context);
	client = matrix_client_new_for_homeserver(server->url, NULL, NULL, &error);
	g_assert_no_error(error);
	result = run_profile_on(client, context, START_FROM_IDLE);
	g_main_context_pop_thread_default(context);
	assert_profile_ok(client, result);
	g_clear_object(&result);
	g_assert_cmpuint(server_count(server, NULL), ==, 2);

	g_clear_object(&client);
	drain_context(context);
	g_main_context_unref(context);
	server_stop(server);
}

/*
 * A request started correctly, then iterated with the context not
 * thread-default (popped, as g_main_loop_run() leaves it).  libsoup skips
 * the message and does not look at it again until its queue is kicked.
 * Before the fix that was a silent hang; now the transport's guard says so
 * with a warning on the first such iteration.  Done properly afterwards (a
 * second request, iterated pushed), the queue runs again and both are
 * answered.
 */
static void
test_unpushed_iteration_warns(void)
{
	ServerThread *server;
	GMainContext *context;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(GError) error = NULL;
	Drive drive;
	GSource *timeout;
	GAsyncResult *second;

	server = server_start(setup_profile);
	context = g_main_context_new();

	g_main_context_push_thread_default(context);
	client = matrix_client_new_for_homeserver(server->url, NULL, NULL, &error);
	g_assert_no_error(error);
	memset(&drive, 0, sizeof drive);
	drive.client = client;
	drive.loop = g_main_loop_new(context, FALSE);
	start_profile_cb(&drive);
	g_main_context_pop_thread_default(context);

	/* One iteration with the global default thread-default. */
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*iterated while*thread-default*");
	g_main_context_iteration(context, FALSE);
	g_test_assert_expected_messages();
	g_assert_null(drive.result);

	/* Pushed again, a second request kicks libsoup's queue: both are
	 * answered.  (The second one's Drive is run_profile_on()'s own.) */
	timeout = g_timeout_source_new(ANSWER_TIMEOUT_MS);
	g_source_set_callback(timeout, on_answer_timeout, &drive, NULL);
	g_source_attach(timeout, context);
	g_main_context_push_thread_default(context);
	second = run_profile_on(client, context, START_HERE);
	while (drive.result == NULL && !drive.timed_out)
		g_main_context_iteration(context, TRUE);
	g_main_context_pop_thread_default(context);
	g_source_destroy(timeout);
	g_source_unref(timeout);
	g_main_loop_unref(drive.loop);
	g_assert_false(drive.timed_out);
	assert_profile_ok(client, drive.result);
	assert_profile_ok(client, second);
	g_clear_object(&drive.result);
	g_clear_object(&second);
	g_assert_cmpuint(server_count(server, NULL), ==, 2);

	g_clear_object(&client);
	drain_context(context);
	g_main_context_unref(context);
	server_stop(server);
}

/*
 * A request started from a callback of a loop that iterates the client's
 * context without pushing it: the global default context is thread-default
 * there, so the client's own task and libsoup's work would go to it and
 * never be answered.  Before the fix that was a silent hang; now the
 * transport refuses it with a warning, and the error arrives on the
 * context that was thread-default (here the global default).
 */
static void
test_unpushed_callback_refused(void)
{
	ServerThread *server;
	GMainContext *context;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(GError) error = NULL;
	GAsyncResult *result;
	Drive drive;
	GSource *idle;
	gint64 deadline;

	server = server_start(setup_profile);
	context = g_main_context_new();

	g_main_context_push_thread_default(context);
	client = matrix_client_new_for_homeserver(server->url, NULL, NULL, &error);
	g_main_context_pop_thread_default(context);
	g_assert_no_error(error);

	/* One dispatch of the client's context, unpushed, starts the request. */
	memset(&drive, 0, sizeof drive);
	drive.client = client;
	drive.loop = g_main_loop_new(g_main_context_default(), FALSE);
	idle = g_idle_source_new();
	g_source_set_callback(idle, start_profile_cb, &drive, NULL);
	g_source_attach(idle, context);
	g_source_unref(idle);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*main context*refused*");
	g_main_context_iteration(context, FALSE);
	g_test_assert_expected_messages();

	/* The refusal is delivered where the call was made from. */
	deadline = g_get_monotonic_time() + ANSWER_TIMEOUT_MS * 1000;
	while (drive.result == NULL && g_get_monotonic_time() < deadline)
		g_main_context_iteration(NULL, TRUE);
	result = drive.result;
	g_main_loop_unref(drive.loop);
	g_assert_nonnull(result);
	g_assert_false(matrix_client_get_profile_finish(client, result, NULL, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_object(&result);
	g_assert_cmpuint(server_count(server, NULL), ==, 0);

	g_clear_object(&client);
	drain_context(context);
	g_main_context_unref(context);
	server_stop(server);
}

/*
 * A client built while the default context is thread-default, told which
 * context to run on: matrix_client_get_main_context() says so, and a
 * request started with that context pushed is answered on it.
 */
static void
test_explicit_context(void)
{
	ServerThread *server;
	GMainContext *context;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(GError) error = NULL;
	GMainContext *recorded;
	GAsyncResult *result;

	server = server_start(setup_profile);
	context = g_main_context_new();

	client = matrix_client_new_for_homeserver_with_context(server->url, NULL, NULL, context, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_get_main_context(client) == context);
	g_assert_true(matrix_http_get_main_context(matrix_client_get_http(client)) == context);
	recorded = NULL;
	g_object_get(matrix_client_get_http(client), "main-context", &recorded, NULL);
	g_assert_true(recorded == context);
	g_main_context_unref(recorded);

	g_main_context_push_thread_default(context);
	result = run_profile_on(client, context, START_HERE);
	g_main_context_pop_thread_default(context);
	assert_profile_ok(client, result);
	g_clear_object(&result);

	g_clear_object(&client);
	drain_context(context);
	g_main_context_unref(context);
	server_stop(server);
}

/* Without an explicit context the transport takes the thread-default one
 * of its construction, never NULL. */
static void
test_default_context(void)
{
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixHttp) pushed_http = NULL;
	g_autoptr(GError) error = NULL;
	GMainContext *context;

	http = matrix_http_new("https://matrix.example.org", FALSE, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_http_get_main_context(http) == g_main_context_default());

	context = g_main_context_new();
	g_main_context_push_thread_default(context);
	pushed_http = matrix_http_new_with_context("https://matrix.example.org", FALSE, NULL, &error);
	g_main_context_pop_thread_default(context);
	g_assert_no_error(error);
	g_assert_true(matrix_http_get_main_context(pushed_http) == context);
	drain_context(context);
	g_main_context_unref(context);
}

/*
 * The documented failure mode: a request started while another context is
 * thread-default and the transport's own is not being iterated by this
 * thread.  It must be refused loudly (a warning, and
 * MATRIX_ERROR_INVALID_ARGUMENT delivered on the caller's context) and
 * never sent, instead of being sent and never answered.
 */
static void
test_foreign_context_refused(void)
{
	ServerThread *server;
	GMainContext *own;
	GMainContext *foreign;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(GError) error = NULL;
	GAsyncResult *result;

	server = server_start(setup_profile);
	own = g_main_context_new();
	foreign = g_main_context_new();

	client = matrix_client_new_for_homeserver_with_context(server->url, NULL, NULL, own, &error);
	g_assert_no_error(error);

	g_main_context_push_thread_default(foreign);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*main context*refused*");
	result = run_profile_on(client, foreign, START_HERE);
	g_test_assert_expected_messages();
	g_main_context_pop_thread_default(foreign);

	g_assert_nonnull(result);
	g_assert_false(matrix_client_get_profile_finish(client, result, NULL, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_object(&result);
	g_assert_cmpuint(server_count(server, NULL), ==, 0);

	/* The transport is not broken by the refusal: on its own context the
	 * same client is answered. */
	g_main_context_push_thread_default(own);
	result = run_profile_on(client, own, START_HERE);
	g_main_context_pop_thread_default(own);
	assert_profile_ok(client, result);
	g_clear_object(&result);
	g_assert_cmpuint(server_count(server, NULL), ==, 1);

	g_clear_object(&client);
	drain_context(foreign);
	g_main_context_unref(foreign);
	drain_context(own);
	g_main_context_unref(own);
	server_stop(server);
}

/*
 * A client created while the default context is thread-default (no
 * context named) and then used with another context pushed: the transport
 * runs on the default context, so the request is refused, not sent.
 */
static void
test_created_elsewhere_refused(void)
{
	ServerThread *server;
	GMainContext *context;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(GError) error = NULL;
	GAsyncResult *result;

	server = server_start(setup_profile);
	context = g_main_context_new();

	client = matrix_client_new_for_homeserver(server->url, NULL, NULL, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_get_main_context(client) == g_main_context_default());

	g_main_context_push_thread_default(context);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*main context*refused*");
	result = run_profile_on(client, context, START_HERE);
	g_test_assert_expected_messages();
	g_main_context_pop_thread_default(context);

	g_assert_nonnull(result);
	g_assert_false(matrix_client_get_profile_finish(client, result, NULL, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_object(&result);
	g_assert_cmpuint(server_count(server, NULL), ==, 0);

	g_clear_object(&client);
	drain_context(context);
	g_main_context_unref(context);
	server_stop(server);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/http/context/pushed", test_pushed);
	g_test_add_func("/http/context/retry-pushed", test_retry_pushed);
	g_test_add_func("/http/context/unpushed-iteration-warns", test_unpushed_iteration_warns);
	g_test_add_func("/http/context/unpushed-callback-refused", test_unpushed_callback_refused);
	g_test_add_func("/http/context/explicit", test_explicit_context);
	g_test_add_func("/http/context/default", test_default_context);
	g_test_add_func("/http/context/foreign-refused", test_foreign_context_refused);
	g_test_add_func("/http/context/created-elsewhere-refused", test_created_elsewhere_refused);
	return g_test_run();
}
