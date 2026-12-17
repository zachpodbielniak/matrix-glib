/* test-sync-context.c - sync back-off on the context the client was built under
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * g_timeout_add() and g_source_attach(source, NULL) land on the global
 * default main context. A host that embeds MatrixClient on its own
 * context, and never iterates the default, never sees the sync back-off:
 * the first error is delivered (the HTTP session follows the context
 * that was current when it was created) and the retry is not.
 *
 * This drives only that private context. On a build that still attaches
 * the back-off to the default context the watchdog fires and the
 * assertion fails; it does not iterate the default context and it does
 * not block past the watchdog.
 */

#include "mock-homeserver.c"

#define FILTER_PATH "/_matrix/client/v3/user/@alice:example.org/filter"
#define SYNC_PATH   "/_matrix/client/v3/sync"

static gboolean
on_watchdog(
	gpointer user_data
){
	gboolean *timed_out;

	timed_out = user_data;
	*timed_out = TRUE;
	return G_SOURCE_REMOVE;
}

static void
test_sync_backoff_on_private_context(void)
{
	GMainContext *context;
	GSource *watchdog;
	gboolean timed_out;
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(MatrixSession) session = NULL;
	MatrixSyncProvider *provider;

	context = g_main_context_new();
	g_main_context_push_thread_default(context);

	/* The mock, the session and the client are all created while this
	 * context is the thread default, which is what an embedder does.
	 * Nothing below iterates the global default. */
	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	store = MATRIX_STORE(matrix_store_memory_new());
	client = matrix_client_new(http, NULL, store);
	session = matrix_session_new(mock_homeserver_get_url(mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(client, session, NULL));
	provider = matrix_client_get_sync_provider(client);
	g_assert_true(MATRIX_IS_SYNC_V2(provider));
	matrix_sync_v2_set_backoff_ms(MATRIX_SYNC_V2(provider), 5);
	mock_homeserver_add_response(mock, "POST", FILTER_PATH, 200, "{\"filter_id\":\"f1\"}", NULL, NULL);
	mock_homeserver_add_response(mock, "GET", SYNC_PATH, 500,
	                             "{\"errcode\":\"M_UNKNOWN\",\"error\":\"boom\"}", NULL, NULL);
	mock_homeserver_add_response(mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"ok1\"}", NULL, NULL);

	timed_out = FALSE;
	watchdog = g_timeout_source_new_seconds(2);
	g_source_set_callback(watchdog, on_watchdog, &timed_out, NULL);
	g_source_attach(watchdog, context);
	g_source_unref(watchdog);

	matrix_client_start_sync(client);
	while (!timed_out && mock_homeserver_count(mock, SYNC_PATH) < 2)
		g_main_context_iteration(context, TRUE);

	g_assert_false(timed_out);
	g_assert_cmpuint(mock_homeserver_count(mock, SYNC_PATH), >=, 2);

	matrix_client_stop_sync(client);
	g_clear_object(&client);
	g_clear_object(&http);
	g_clear_object(&store);
	mock_homeserver_free(mock);
	g_main_context_pop_thread_default(context);
	g_main_context_unref(context);
}

/*
 * A client created with matrix_http_new_with_context(ctx_b) while another
 * context (ctx_a) is thread-default, as a daemon does when it builds its
 * agents' clients on one thread and runs each on its own context.  The
 * client's components (the sync provider, the send queue, the store it is
 * given) must schedule on ctx_b, the client's main context, not on ctx_a,
 * which nothing iterates.  Only ctx_b is iterated (pushed): the first sync
 * fails, and the back-off retry has to fire there.
 */
static void
test_sync_backoff_created_elsewhere(void)
{
	GMainContext *ctx_a;
	GMainContext *ctx_b;
	GSource *watchdog;
	gboolean timed_out;
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GError) error = NULL;
	MatrixSyncProvider *provider;

	ctx_a = g_main_context_new();
	ctx_b = g_main_context_new();

	/* The mock serves on ctx_b, the context that will be iterated. */
	g_main_context_push_thread_default(ctx_b);
	mock = mock_homeserver_new();
	g_main_context_pop_thread_default(ctx_b);

	/* Everything of the client is built while ctx_a is thread-default. */
	g_main_context_push_thread_default(ctx_a);
	http = matrix_http_new_with_context(mock_homeserver_get_url(mock), TRUE, ctx_b, &error);
	g_assert_no_error(error);
	store = MATRIX_STORE(matrix_store_memory_new());
	client = matrix_client_new(http, NULL, store);
	g_main_context_pop_thread_default(ctx_a);
	g_assert_true(matrix_client_get_main_context(client) == ctx_b);

	g_main_context_push_thread_default(ctx_b);
	session = matrix_session_new(mock_homeserver_get_url(mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(client, session, NULL));
	provider = matrix_client_get_sync_provider(client);
	g_assert_true(MATRIX_IS_SYNC_V2(provider));
	matrix_sync_v2_set_backoff_ms(MATRIX_SYNC_V2(provider), 5);
	mock_homeserver_add_response(mock, "POST", FILTER_PATH, 200, "{\"filter_id\":\"f1\"}", NULL, NULL);
	mock_homeserver_add_response(mock, "GET", SYNC_PATH, 500,
	                             "{\"errcode\":\"M_UNKNOWN\",\"error\":\"boom\"}", NULL, NULL);
	mock_homeserver_add_response(mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"ok1\"}", NULL, NULL);

	timed_out = FALSE;
	watchdog = g_timeout_source_new_seconds(2);
	g_source_set_callback(watchdog, on_watchdog, &timed_out, NULL);
	g_source_attach(watchdog, ctx_b);
	g_source_unref(watchdog);

	matrix_client_start_sync(client);
	while (!timed_out && mock_homeserver_count(mock, SYNC_PATH) < 2)
		g_main_context_iteration(ctx_b, TRUE);

	g_assert_false(timed_out);
	g_assert_cmpuint(mock_homeserver_count(mock, SYNC_PATH), >=, 2);

	matrix_client_stop_sync(client);
	g_clear_object(&client);
	g_clear_object(&http);
	g_clear_object(&store);
	mock_homeserver_free(mock);
	g_main_context_pop_thread_default(ctx_b);
	g_main_context_unref(ctx_b);
	g_main_context_unref(ctx_a);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/sync/private-context/backoff", test_sync_backoff_on_private_context);
	g_test_add_func("/sync/private-context/created-elsewhere", test_sync_backoff_created_elsewhere);
	return g_test_run();
}
