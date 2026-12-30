/* test-http.c - MatrixHttp transport policy, error mapping, rate limiting
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "http/matrix-http-private.h"

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#define TEST_TOKEN "syt_secret_token_value_0123456789"

/* Sends one request and waits for it. */
static JsonNode *
do_request(
	MatrixHttp     *http,
	const gchar    *method,
	const gchar    *path,
	GHashTable     *query,
	JsonNode       *body,
	MatrixHttpFlags flags,
	GCancellable   *cancellable,
	guint          *status,
	GError        **error
){
	GAsyncResult *result;
	JsonNode *node;

	result = NULL;
	matrix_http_request_async(http, method, path, query, body, flags, cancellable,
	                          mock_store_result, &result);
	mock_await(&result);
	node = matrix_http_request_finish(http, result, status, error);
	g_object_unref(result);
	return node;
}

static JsonNode *
do_request_url(
	MatrixHttp     *http,
	const gchar    *url,
	MatrixHttpFlags flags,
	GError        **error
){
	GAsyncResult *result;
	JsonNode *node;

	result = NULL;
	matrix_http_request_url_async(http, "GET", url, NULL, NULL, flags, NULL,
	                              mock_store_result, &result);
	mock_await(&result);
	node = matrix_http_request_url_finish(http, result, NULL, error);
	g_object_unref(result);
	return node;
}

/* https only; http only for loopback with the opt-in; no userinfo. */
static void
test_url_policy(void)
{
	static const gchar * const refused_always[] = {
		"http://example.org", "http://localhost.example.org", "http://10.0.0.1:8008",
		"ftp://example.org", "file:///etc/passwd", "https://user:pw@example.org",
		"example.org", "", "https://", "javascript:alert(1)", NULL
	};
	static const gchar * const loopback[] = {
		"http://127.0.0.1:8008", "http://127.4.5.6", "http://localhost:8448", "http://[::1]:8008", NULL
	};
	guint i;

	for (i = 0; refused_always[i] != NULL; i++)
	{
		g_autoptr(GError) error = NULL;
		g_autoptr(MatrixHttp) http = NULL;

		g_assert_false(matrix_http_check_url(refused_always[i], TRUE, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		http = matrix_http_new(refused_always[i], TRUE, &error);
		g_assert_null(http);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	}
	for (i = 0; loopback[i] != NULL; i++)
	{
		g_autoptr(GError) error = NULL;

		g_assert_true(matrix_http_check_url(loopback[i], TRUE, NULL));
		g_assert_false(matrix_http_check_url(loopback[i], FALSE, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	}
	g_assert_true(matrix_http_check_url("https://matrix.example.org", FALSE, NULL));

	{
		g_autoptr(MatrixHttp) http = NULL;

		http = matrix_http_new("https://matrix.example.org/", FALSE, NULL);
		g_assert_nonnull(http);
		g_assert_cmpstr(matrix_http_get_homeserver(http), ==, "https://matrix.example.org");
		g_assert_false(matrix_http_get_allow_insecure_loopback(http));
	}
}

/* The token is write-only and never in a GError message. */
static void
test_token_write_only(void)
{
	g_autoptr(MatrixHttp) http = NULL;
	GObjectClass *klass;
	GParamSpec *pspec;

	http = matrix_http_new("https://matrix.example.org", FALSE, NULL);
	klass = G_OBJECT_GET_CLASS(http);
	pspec = g_object_class_find_property(klass, "access-token");
	g_assert_nonnull(pspec);
	g_assert_false(pspec->flags & G_PARAM_READABLE);
	g_assert_true(pspec->flags & G_PARAM_WRITABLE);

	g_assert_false(matrix_http_has_access_token(http));
	g_object_set(http, "access-token", TEST_TOKEN, NULL);
	g_assert_true(matrix_http_has_access_token(http));
	matrix_http_set_access_token(http, NULL);
	g_assert_false(matrix_http_has_access_token(http));
}

/* Success: JSON in and out, token sent, path segments and query encoded. */
static void
test_request_success(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(JsonNode) body = NULL;
	g_autoptr(GHashTable) query = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *room = NULL;
	g_autofree gchar *path = NULL;
	const MockRequest *request;
	guint status;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	matrix_http_set_access_token(http, TEST_TOKEN);

	room = matrix_http_escape_path_segment("!room/x?y#:example.org");
	g_assert_cmpstr(room, ==, "%21room%2Fx%3Fy%23%3Aexample.org");
	path = g_strconcat("/_matrix/client/v3/rooms/", room, "/state", NULL);
	/* SoupServer hands handlers the decoded path. */
	mock_homeserver_add_response(mock, "PUT", "/_matrix/client/v3/rooms/!room/x?y#:example.org/state", 200, "{\"event_id\":\"$e\"}", NULL, NULL);

	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, "from", "a b&c=d");
	body = json_from_string("{\"k\":\"v\"}", NULL);

	node = do_request(http, "PUT", path, query, body, MATRIX_HTTP_FLAG_NONE, NULL, &status, &error);
	g_assert_no_error(error);
	g_assert_nonnull(node);
	g_assert_cmpuint(status, ==, 200);
	g_assert_cmpstr(json_object_get_string_member(json_node_get_object(node), "event_id"), ==, "$e");

	request = mock_homeserver_last(mock, NULL);
	g_assert_cmpstr(request->authorization, ==, "Bearer " TEST_TOKEN);
	g_assert_cmpstr(request->query, ==, "from=a%20b%26c%3Dd");
	g_assert_cmpstr(request->body, ==, "{\"k\":\"v\"}");
	g_assert_cmpstr(request->content_type, ==, "application/json");

	/* NO_AUTH really omits the header. */
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/versions", 200, "{}", NULL, NULL);
	g_clear_pointer(&node, json_node_unref);
	node = do_request(http, "GET", "/_matrix/client/versions", NULL, NULL, MATRIX_HTTP_FLAG_NO_AUTH,
	                  NULL, NULL, &error);
	g_assert_no_error(error);
	g_assert_null(mock_homeserver_last(mock, "/_matrix/client/versions")->authorization);

	mock_homeserver_free(mock);
}

/* Malformed paths are refused before anything is sent. */
static void
test_bad_paths(void)
{
	static const gchar * const bad[] = {
		"no-slash", "/a b", "/a?b=c", "/a#frag", "/a\\b", "/caf\xc3\xa9", NULL
	};
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	guint i;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	for (i = 0; bad[i] != NULL; i++)
	{
		g_autoptr(GError) error = NULL;
		JsonNode *node;

		node = do_request(http, "GET", bad[i], NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
		g_assert_null(node);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	}
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 0);
	mock_homeserver_free(mock);
}

static void
on_token_invalid(
	MatrixHttp *http,
	gboolean    soft_logout,
	gpointer    user_data
){
	*(gint *)user_data = soft_logout ? 2 : 1;
}

/* Matrix error bodies map to MATRIX_SERVER_ERROR; everything else to
 * MATRIX_ERROR_HTTP / _PROTOCOL; server text is sanitised; tokens never
 * appear in messages. */
static void
test_error_mapping(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	JsonNode *node;
	guint status;
	gint signalled;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	matrix_http_set_access_token(http, TEST_TOKEN);

	mock_homeserver_add_response(mock, "GET", "/forbidden", 403,
	                             "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\\u001b[31m way\\u202e!\\n" TEST_TOKEN "\"}",
	                             NULL, NULL);
	node = do_request(http, "GET", "/forbidden", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, &status, &error);
	g_assert_null(node);
	g_assert_cmpuint(status, ==, 403);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	g_assert_null(strchr(error->message, '\x1b'));
	g_assert_null(strchr(error->message, '\n'));
	g_assert_null(strstr(error->message, "\xe2\x80\xae"));
	g_assert_nonnull(strstr(error->message, "M_FORBIDDEN"));
	g_assert_nonnull(strstr(error->message, "No[31m way!"));
	g_clear_error(&error);

	/* Custom errcodes map to UNKNOWN but keep their name. */
	mock_homeserver_add_response(mock, "GET", "/custom", 400,
	                             "{\"errcode\":\"IO.EXAMPLE.X\",\"error\":\"custom\"}", NULL, NULL);
	node = do_request(http, "GET", "/custom", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNKNOWN);
	g_assert_nonnull(strstr(error->message, "IO.EXAMPLE.X"));
	g_clear_error(&error);

	/* HTML error page: transport error, no server text. */
	mock_homeserver_add_response(mock, "GET", "/html", 502, NULL, NULL, NULL);
	node = do_request(http, "GET", "/html", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_clear_error(&error);

	/* errcode of the wrong JSON type is not an errcode. */
	mock_homeserver_add_response(mock, "GET", "/numcode", 400, "{\"errcode\":42}", NULL, NULL);
	node = do_request(http, "GET", "/numcode", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_clear_error(&error);

	/* 2xx bodies must be JSON objects in valid UTF-8. */
	mock_homeserver_add_response(mock, "GET", "/array", 200, "[1,2]", NULL, NULL);
	mock_homeserver_add_response(mock, "GET", "/garbage", 200, "{not json", NULL, NULL);
	mock_homeserver_add_response(mock, "GET", "/empty", 200, "", NULL, NULL);
	mock_homeserver_add_response(mock, "GET", "/utf8", 200, "{\"a\":\"\xff\xfe\"}", NULL, NULL);
	{
		static const gchar * const paths[] = { "/array", "/garbage", "/empty", "/utf8", NULL };
		guint i;

		for (i = 0; paths[i] != NULL; i++)
		{
			node = do_request(http, "GET", paths[i], NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
			g_assert_null(node);
			g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
			g_clear_error(&error);
		}
	}

	/* M_UNKNOWN_TOKEN emits token-invalid with soft_logout. */
	signalled = 0;
	g_signal_connect(http, "token-invalid", G_CALLBACK(on_token_invalid), &signalled);
	mock_homeserver_add_response(mock, "GET", "/soft", 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\",\"soft_logout\":true}",
	                             NULL, NULL);
	node = do_request(http, "GET", "/soft", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNKNOWN_TOKEN);
	g_assert_cmpint(signalled, ==, 2);
	g_clear_error(&error);

	signalled = 0;
	mock_homeserver_add_response(mock, "GET", "/hard", 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"gone\",\"soft_logout\":\"yes\"}",
	                             NULL, NULL);
	node = do_request(http, "GET", "/hard", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_cmpint(signalled, ==, 1);
	g_assert_null(strstr(error->message, TEST_TOKEN));
	g_clear_error(&error);

	/* A UIA challenge is returned as data only when asked for. */
	mock_homeserver_add_response(mock, "POST", "/uia", 401,
	                             "{\"flows\":[{\"stages\":[\"m.login.dummy\"]}],\"session\":\"s\"}", NULL, NULL);
	node = do_request(http, "POST", "/uia", NULL, NULL, MATRIX_HTTP_FLAG_ACCEPT_UIA, NULL, &status, &error);
	g_assert_no_error(error);
	g_assert_nonnull(node);
	g_assert_cmpuint(status, ==, 401);
	json_node_unref(node);
	node = do_request(http, "POST", "/uia", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);

	mock_homeserver_free(mock);
}

/* Back-off is bounded and honours the server. */
static void
test_backoff(void)
{
	guint i;

	g_assert_cmpuint(matrix_http_compute_backoff_ms(0, 1234), ==, 1234);
	g_assert_cmpuint(matrix_http_compute_backoff_ms(5, 0), ==, 0);
	g_assert_cmpuint(matrix_http_compute_backoff_ms(0, G_MAXINT64), ==, MATRIX_HTTP_MAX_RETRY_DELAY_MS);
	for (i = 0; i < 40; i++)
	{
		guint delay;
		guint64 base;

		delay = matrix_http_compute_backoff_ms(i, -1);
		base = MIN((guint64)500 << MIN(i, 16u), (guint64)MATRIX_HTTP_MAX_RETRY_DELAY_MS);
		g_assert_cmpuint(delay, >=, base);
		g_assert_cmpuint(delay, <=, MATRIX_HTTP_MAX_RETRY_DELAY_MS);
		g_assert_cmpuint(delay, <=, base + base / 2);
	}
}

/* 429 with Retry-After, then success; M_LIMIT_EXCEEDED with
 * retry_after_ms; exhaustion; NO_RETRY. */
static void
test_rate_limit(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	JsonNode *node;
	guint i;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);

	mock_homeserver_add_response(mock, "GET", "/a", 429, NULL, "Retry-After", "0");
	mock_homeserver_add_response(mock, "GET", "/a", 200, "{\"ok\":true}", NULL, NULL);
	node = do_request(http, "GET", "/a", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_no_error(error);
	g_assert_nonnull(node);
	g_assert_cmpuint(mock_homeserver_count(mock, "/a"), ==, 2);
	json_node_unref(node);

	mock_homeserver_add_response(mock, "GET", "/b", 429,
	                             "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":20}",
	                             NULL, NULL);
	mock_homeserver_add_response(mock, "GET", "/b", 429,
	                             "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":20}",
	                             NULL, NULL);
	mock_homeserver_add_response(mock, "GET", "/b", 200, "{}", NULL, NULL);
	node = do_request(http, "GET", "/b", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(mock, "/b"), ==, 3);
	json_node_unref(node);

	/* Always limited: max_retries + 1 attempts, then the server error. */
	matrix_http_set_max_retries(http, 2);
	mock_homeserver_add_response(mock, "GET", "/c", 429,
	                             "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"no\",\"retry_after_ms\":1}",
	                             NULL, NULL);
	node = do_request(http, "GET", "/c", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED);
	g_assert_cmpuint(mock_homeserver_count(mock, "/c"), ==, 3);
	g_clear_error(&error);

	node = do_request(http, "GET", "/c", NULL, NULL, MATRIX_HTTP_FLAG_NO_RETRY, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED);
	g_assert_cmpuint(mock_homeserver_count(mock, "/c"), ==, 4);
	g_clear_error(&error);

	/* A proxy's page, or another errcode, limits just as well. */
	for (i = 0; i < 2; i++)
	{
		mock_homeserver_add_response(mock, "GET", "/d", 429, i == 0 ? "slow down" : "{\"errcode\":\"M_UNKNOWN\"}",
		                             NULL, NULL);
		node = do_request(http, "GET", "/d", NULL, NULL, MATRIX_HTTP_FLAG_NO_RETRY, NULL, NULL, &error);
		g_assert_null(node);
		g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED);
		g_clear_error(&error);
	}

	mock_homeserver_free(mock);
}

static gboolean
cancel_later(
	gpointer user_data
){
	g_cancellable_cancel(G_CANCELLABLE(user_data));
	return G_SOURCE_REMOVE;
}

/* A long server-requested wait is cancellable. */
static void
test_rate_limit_cancel(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GCancellable) cancellable = NULL;
	JsonNode *node;
	gint64 start;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	cancellable = g_cancellable_new();
	mock_homeserver_add_response(mock, "GET", "/slow", 429,
	                             "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"retry_after_ms\":50000}", NULL, NULL);
	g_timeout_add(100, cancel_later, cancellable);
	start = g_get_monotonic_time();
	node = do_request(http, "GET", "/slow", NULL, NULL, MATRIX_HTTP_FLAG_NONE, cancellable, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	g_assert_cmpint(g_get_monotonic_time() - start, <, 10 * G_USEC_PER_SEC);
	g_assert_cmpuint(mock_homeserver_count(mock, "/slow"), ==, 1);
	mock_homeserver_free(mock);
}

static void
chunked_handler(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	SoupMessageBody *body;
	guint i;

	/* No Content-Length: the cap must be enforced while reading. */
	soup_server_message_set_status(msg, 200, NULL);
	soup_message_headers_set_encoding(soup_server_message_get_response_headers(msg),
	                                  SOUP_ENCODING_CHUNKED);
	soup_message_headers_set_content_type(soup_server_message_get_response_headers(msg),
	                                      "application/json", NULL);
	body = soup_server_message_get_response_body(msg);
	soup_message_body_append(body, SOUP_MEMORY_STATIC, "{\"pad\":\"", 8);
	for (i = 0; i < 64; i++)
		soup_message_body_append(body, SOUP_MEMORY_STATIC,
		                         "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 64);
	soup_message_body_append(body, SOUP_MEMORY_STATIC, "\"}", 2);
	soup_message_body_complete(body);
}

/* Responses over the cap fail with TOO_LARGE, announced or not. */
static void
test_body_cap(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *big = NULL;
	g_autofree gchar *body = NULL;
	JsonNode *node;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	matrix_http_set_max_response_size(http, 1024);
	g_assert_cmpuint(matrix_http_get_max_response_size(http), ==, 1024);

	big = g_strnfill(4096, 'y');
	body = g_strdup_printf("{\"pad\":\"%s\"}", big);
	mock_homeserver_add_response(mock, "GET", "/big", 200, body, NULL, NULL);
	node = do_request(http, "GET", "/big", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);

	mock_homeserver_add_handler(mock, "GET", "/chunked", chunked_handler, NULL);
	node = do_request(http, "GET", "/chunked", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);

	/* Under the cap, a chunked body is read whole. */
	matrix_http_set_max_response_size(http, 8192);
	node = do_request(http, "GET", "/chunked", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(strlen(json_object_get_string_member(json_node_get_object(node), "pad")), ==, 64 * 64);
	json_node_unref(node);

	mock_homeserver_free(mock);
}

/*
 * Bodies of 256 KiB and more are parsed on a worker thread; the result
 * (and every failure) must be exactly what the inline parser gives.
 */
static void
test_threaded_parse(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *pad = NULL;
	g_autofree gchar *good = NULL;
	g_autofree gchar *truncated = NULL;
	g_autofree gchar *binary = NULL;
	g_autofree gchar *array = NULL;
	g_autofree gchar *forbidden = NULL;
	JsonNode *node;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	pad = g_strnfill(512 * 1024, 'p');

	/* a large, valid object */
	good = g_strdup_printf("{\"pad\":\"%s\",\"n\":7}", pad);
	mock_homeserver_add_response(mock, "GET", "/good", 200, good, NULL, NULL);
	node = do_request(http, "GET", "/good", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_no_error(error);
	g_assert_nonnull(node);
	g_assert_cmpint(json_object_get_int_member(json_node_get_object(node), "n"), ==, 7);
	g_assert_cmpuint(strlen(json_object_get_string_member(json_node_get_object(node), "pad")), ==, 512 * 1024);
	json_node_unref(node);

	/* truncated JSON, invalid UTF-8, a top-level array: all PROTOCOL */
	truncated = g_strdup_printf("{\"pad\":\"%s", pad);
	mock_homeserver_add_response(mock, "GET", "/truncated", 200, truncated, NULL, NULL);
	node = do_request(http, "GET", "/truncated", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	binary = g_strdup_printf("{\"pad\":\"%s\xff\xfe\"}", pad);
	mock_homeserver_add_response(mock, "GET", "/binary", 200, binary, NULL, NULL);
	node = do_request(http, "GET", "/binary", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	array = g_strdup_printf("[\"%s\"]", pad);
	mock_homeserver_add_response(mock, "GET", "/array", 200, array, NULL, NULL);
	node = do_request(http, "GET", "/array", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	/* a large error body still maps to its errcode */
	forbidden = g_strdup_printf("{\"errcode\":\"M_FORBIDDEN\",\"error\":\"no\",\"pad\":\"%s\"}", pad);
	mock_homeserver_add_response(mock, "GET", "/forbidden", 403, forbidden, NULL, NULL);
	node = do_request(http, "GET", "/forbidden", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	g_clear_error(&error);

	mock_homeserver_free(mock);
}

/* The token never reaches another origin: not via redirects, not via
 * absolute URLs, not via a followed redirect. */
static void
test_token_not_cross_origin(void)
{
	MockHomeserver *home;
	MockHomeserver *other;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *target = NULL;
	g_autofree gchar *home_url = NULL;
	JsonNode *node;

	home = mock_homeserver_new();
	other = mock_homeserver_new();
	http = mock_http_new(home);
	matrix_http_set_access_token(http, TEST_TOKEN);

	target = g_strconcat(mock_homeserver_get_url(other), "/steal", NULL);
	mock_homeserver_add_response(other, "GET", "/steal", 200, "{}", NULL, NULL);
	mock_homeserver_add_response(home, "GET", "/redirect", 302, NULL, "Location", target);

	/* Authenticated request + redirect: not followed at all. */
	node = do_request(http, "GET", "/redirect", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_assert_cmpuint(mock_homeserver_count(other, NULL), ==, 0);
	g_assert_cmpstr(mock_homeserver_last(home, "/redirect")->authorization, ==, "Bearer " TEST_TOKEN);
	g_clear_error(&error);

	/* Absolute URL on another origin: sent without credentials. */
	node = do_request_url(http, target, MATRIX_HTTP_FLAG_NONE, &error);
	g_assert_no_error(error);
	json_node_unref(node);
	g_assert_cmpuint(mock_homeserver_count(other, "/steal"), ==, 1);
	g_assert_null(mock_homeserver_last(other, "/steal")->authorization);

	/* FOLLOW_REDIRECT follows one hop, never with credentials. */
	node = do_request(http, "GET", "/redirect", NULL, NULL, MATRIX_HTTP_FLAG_FOLLOW_REDIRECT, NULL, NULL, &error);
	g_assert_no_error(error);
	json_node_unref(node);
	g_assert_null(mock_homeserver_last(home, "/redirect")->authorization);
	g_assert_cmpuint(mock_homeserver_count(other, "/steal"), ==, 2);
	g_assert_null(mock_homeserver_last(other, "/steal")->authorization);

	/* ... and only one hop. */
	home_url = g_strconcat(mock_homeserver_get_url(home), "/redirect", NULL);
	mock_homeserver_add_response(home, "GET", "/loop", 302, NULL, "Location", home_url);
	node = do_request(http, "GET", "/loop", NULL, NULL, MATRIX_HTTP_FLAG_FOLLOW_REDIRECT, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_clear_error(&error);

	/* A redirect to plain http on a non-loopback host is refused. */
	mock_homeserver_add_response(home, "GET", "/downgrade", 302, NULL, "Location", "http://example.org/x");
	node = do_request(http, "GET", "/downgrade", NULL, NULL, MATRIX_HTTP_FLAG_FOLLOW_REDIRECT, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);

	mock_homeserver_free(home);
	mock_homeserver_free(other);
}

/* A homeserver with allow_insecure_loopback=FALSE refuses even a
 * loopback http:// URL at request time. */
static void
test_http_refused_non_loopback(void)
{
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	JsonNode *node;

	http = matrix_http_new("https://matrix.example.org", FALSE, &error);
	g_assert_no_error(error);
	node = do_request_url(http, "http://127.0.0.1:1/x", MATRIX_HTTP_FLAG_NONE, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	node = do_request_url(http, "http://example.org/x", MATRIX_HTTP_FLAG_NONE, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* Transaction ids are unique and URL-safe. */
static void
test_transaction_ids(void)
{
	g_autoptr(GHashTable) seen = NULL;
	guint i;

	seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	for (i = 0; i < 2000; i++)
	{
		gchar *txn;
		const gchar *p;

		txn = matrix_http_new_transaction_id();
		for (p = txn; *p != '\0'; p++)
			g_assert_true(g_ascii_isalnum(*p) || *p == '.' || *p == '_' || *p == '-');
		g_assert_false(g_hash_table_contains(seen, txn));
		g_hash_table_add(seen, txn);
	}
}

/* ── Proxy and timeout ───────────────────────────────────────────────── */

static void
test_proxy_validation(void)
{
	static const gchar *const refused[] = {
		"ftp://proxy.example:21", "http://user:secret@proxy.example:3128", "http://proxy.example:3128/path",
		"socks5://", "not a uri", "http://proxy.example:3128?x=1", "socks4://proxy.example:1080", NULL
	};
	static const gchar *const accepted[] = {
		"http://proxy.example:3128", "https://proxy.example", "socks5://127.0.0.1:9050", "HTTP://p.example:1/",
		NULL
	};
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	guint i;

	http = matrix_http_new("https://matrix.example.org", FALSE, &error);
	g_assert_null(matrix_http_get_proxy(http));
	for (i = 0; accepted[i] != NULL; i++)
	{
		g_assert_true(matrix_http_set_proxy(http, accepted[i], &error));
		g_assert_no_error(error);
		g_assert_cmpstr(matrix_http_get_proxy(http), ==, accepted[i]);
	}
	for (i = 0; refused[i] != NULL; i++)
	{
		g_assert_false(matrix_http_set_proxy(http, refused[i], &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		/* Nothing changed. */
		g_assert_cmpstr(matrix_http_get_proxy(http), ==, accepted[3]);
	}
	g_assert_true(matrix_http_set_proxy(http, NULL, &error));
	g_assert_null(matrix_http_get_proxy(http));
	g_assert_true(matrix_http_set_proxy(http, "", &error));
	g_assert_null(matrix_http_get_proxy(http));

	/* The timeout property. */
	g_assert_cmpuint(matrix_http_get_timeout(http), ==, 0);
	g_object_set(http, "timeout", 20, NULL);
	g_assert_cmpuint(matrix_http_get_timeout(http), ==, 20);
}

/* A proxy that cannot be reached fails the request: no direct fallback. */
static void
test_proxy_no_direct_fallback(void)
{
	static const gchar *const dead[] = { "socks5://127.0.0.1:1", "http://127.0.0.1:1", NULL };
	MockHomeserver *mock;
	guint i;

	mock = mock_homeserver_new();
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/versions", 200, "{\"versions\":[\"v1.11\"]}",
	                             NULL, NULL);
	for (i = 0; dead[i] != NULL; i++)
	{
		g_autoptr(MatrixHttp) http = NULL;
		g_autoptr(JsonNode) node = NULL;
		g_autoptr(GError) error = NULL;

		http = mock_http_new(mock);
		matrix_http_set_max_retries(http, 0);
		g_assert_true(matrix_http_set_proxy(http, dead[i], &error));
		node = do_request(http, "GET", "/_matrix/client/versions", NULL, NULL, MATRIX_HTTP_FLAG_NO_AUTH, NULL, NULL,
		                  &error);
		g_assert_null(node);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	}
	g_assert_cmpuint(mock_homeserver_count(mock, "/_matrix/client/versions"), ==, 0);

	/* Discovery made from such a transport does not bypass it either. */
	{
		g_autoptr(MatrixHttp) settings = NULL;
		g_autoptr(GError) error = NULL;
		g_autoptr(GUri) uri = NULL;
		g_autofree gchar *server = NULL;
		GAsyncResult *result;
		MatrixServerInfo *info;

		settings = mock_http_new(mock);
		g_assert_true(matrix_http_set_proxy(settings, dead[0], NULL));
		uri = g_uri_parse(mock_homeserver_get_url(mock), G_URI_FLAGS_NONE, NULL);
		server = g_strdup_printf("localhost:%d", g_uri_get_port(uri));
		result = NULL;
		matrix_discovery_resolve_with_http_async(server, TRUE, settings, NULL, mock_store_result, &result);
		mock_await(&result);
		info = matrix_discovery_resolve_finish(result, &error);
		g_object_unref(result);
		g_assert_null(info);
		g_assert_nonnull(error);
		g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 0);
	}
	mock_homeserver_free(mock);
}

/* An HTTP proxy is really used: the homeserver itself is unreachable,
 * only the proxy (the mock, answering absolute-form requests) is. */
static void
test_proxy_used(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;

	mock = mock_homeserver_new();
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/versions", 200, "{\"versions\":[\"v1.11\"]}",
	                             NULL, NULL);
	http = matrix_http_new("http://127.0.0.2:9", TRUE, &error);
	matrix_http_set_max_retries(http, 0);
	g_assert_true(matrix_http_set_proxy(http, mock_homeserver_get_url(mock), &error));
	node = do_request(http, "GET", "/_matrix/client/versions", NULL, NULL, MATRIX_HTTP_FLAG_NO_AUTH, NULL, NULL,
	                  &error);
	g_assert_no_error(error);
	g_assert_nonnull(node);
	g_assert_cmpuint(mock_homeserver_count(mock, "/_matrix/client/versions"), ==, 1);
	mock_homeserver_free(mock);
}

/* Never answers (the message stays paused). */
static void
hang_handler(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	g_ptr_array_add((GPtrArray *)user_data, g_object_ref(msg));
	soup_server_message_pause(msg);
}

static void
test_request_timeout(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GCancellable) cancellable = NULL;
	g_autoptr(GPtrArray) hung = NULL;
	GAsyncResult *result;
	gint64 started;
	guint i;

	mock = mock_homeserver_new();
	hung = g_ptr_array_new_with_free_func(g_object_unref);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v3/slow", hang_handler, hung);
	http = mock_http_new(mock);
	matrix_http_set_max_retries(http, 0);
	matrix_http_set_timeout(http, 1);

	/* The deadline fails the request as a timeout, not a cancellation. */
	started = g_get_monotonic_time();
	node = do_request(http, "GET", "/_matrix/client/v3/slow", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_assert_nonnull(strstr(error->message, "timed out"));
	g_assert_cmpint(g_get_monotonic_time() - started, <, 10 * G_USEC_PER_SEC);
	g_clear_error(&error);

	/* The caller's cancellation is still reported as one. */
	cancellable = g_cancellable_new();
	matrix_http_set_timeout(http, 30);
	result = NULL;
	matrix_http_request_async(http, "GET", "/_matrix/client/v3/slow", NULL, NULL, MATRIX_HTTP_FLAG_NONE, cancellable,
	                          mock_store_result, &result);
	while (hung->len < 2)
		g_main_context_iteration(NULL, TRUE);
	g_cancellable_cancel(cancellable);
	mock_await(&result);
	node = matrix_http_request_finish(http, result, NULL, &error);
	g_object_unref(result);
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);

	for (i = 0; i < hung->len; i++)
		soup_server_message_unpause(g_ptr_array_index(hung, i));
	mock_homeserver_free(mock);
}

/* Refuses the token it is sent; meanwhile the transport got a new one
 * (as when a refresh for another request ends while this one is out). */
static void
refuse_replaced_token(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	static const gchar refusal[] = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\"}";
	static const gchar ok[] = "{\"ok\":true}";
	gboolean current;

	current = g_strcmp0(request->authorization, "Bearer new") == 0;
	if (!current)
		matrix_http_set_access_token((MatrixHttp *)user_data, "new");
	soup_server_message_set_status(msg, current ? 200 : 401, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, current ? ok : refusal,
	                                 current ? strlen(ok) : strlen(refusal));
}

/* Says "slow down" and, like above, a refresh ends during the wait. */
static void
limit_and_replace_token(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	static const gchar limited[] = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":10}";
	static const gchar ok[] = "{\"ok\":true}";
	gboolean current;

	current = g_strcmp0(request->authorization, "Bearer new") == 0;
	matrix_http_set_access_token((MatrixHttp *)user_data, "new");
	soup_server_message_set_status(msg, current ? 200 : 429, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, current ? ok : limited,
	                                 current ? strlen(ok) : strlen(limited));
}

/* Takes the session away while the request is out, then refuses it. */
static void
refuse_after_clear(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	static const gchar refusal[] = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"gone\"}";

	matrix_http_set_access_token((MatrixHttp *)user_data, NULL);
	soup_server_message_set_status(msg, 401, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, refusal, strlen(refusal));
}

/*
 * The refusal of a token that was replaced meanwhile says nothing about
 * the session: the request goes out again with the current one and
 * ::token-invalid is not emitted.  It used to be, and a client without a
 * refresh in progress then took the account for signed out.
 */
static void
test_superseded_token(void)
{
	static const gchar * const paths[] = { "/_matrix/client/v3/one", "/_matrix/client/v3/two" };
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	gint signalled = 0;
	guint i;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	g_signal_connect(http, "token-invalid", G_CALLBACK(on_token_invalid), &signalled);
	mock_homeserver_add_handler(mock, "GET", paths[0], refuse_replaced_token, http);
	mock_homeserver_add_handler(mock, "GET", paths[1], limit_and_replace_token, http);
	for (i = 0; i < G_N_ELEMENTS(paths); i++)
	{
		g_autoptr(JsonNode) node = NULL;

		matrix_http_set_access_token(http, "old");
		node = do_request(http, "GET", paths[i], NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
		g_assert_no_error(error);
		g_assert_nonnull(node);
		g_assert_cmpuint(mock_homeserver_count(mock, paths[i]), ==, 2);
		g_assert_cmpstr(mock_homeserver_last(mock, paths[i])->authorization, ==, "Bearer new");
		g_assert_cmpint(signalled, ==, 0);
	}

	/* no session any more: the request fails, the signal stays silent */
	matrix_http_set_access_token(http, "old");
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v3/three", refuse_after_clear, http);
	g_assert_null(do_request(http, "GET", "/_matrix/client/v3/three", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL,
	                         &error));
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNKNOWN_TOKEN);
	g_assert_cmpuint(mock_homeserver_count(mock, "/_matrix/client/v3/three"), ==, 1);
	g_assert_cmpint(signalled, ==, 0);
	mock_homeserver_free(mock);
}

static void
answer_port(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	GSocketAddress *address = soup_server_message_get_remote_address(msg);

	(void)mock;
	(void)request;
	*(guint *)user_data = g_inet_socket_address_get_port(G_INET_SOCKET_ADDRESS(address));
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, "{}", 2);
}

/* Requests share a connection; after matrix_http_renew_connections_internal()
 * (matrix_client_wake()) the next one has its own. */
static void
test_renew_connections(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	guint seen = 0;
	guint ports[4];
	guint i;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v3/port", answer_port, &seen);
	for (i = 0; i < G_N_ELEMENTS(ports); i++)
	{
		g_autoptr(GError) error = NULL;
		g_autoptr(JsonNode) node = NULL;

		if (i == 2)
			matrix_http_renew_connections_internal(http);
		node = do_request(http, "GET", "/_matrix/client/v3/port", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL,
		                  &error);
		g_assert_no_error(error);
		g_assert_nonnull(node);
		ports[i] = seen;
		/* the connection becomes free again */
		while (g_main_context_iteration(NULL, FALSE))
			;
	}
	g_assert_cmpuint(ports[1], ==, ports[0]);
	g_assert_cmpuint(ports[2], !=, ports[1]);
	g_assert_cmpuint(ports[3], ==, ports[2]);
	mock_homeserver_free(mock);
}

/* One request to the "port" route; Returns: the port of its connection. */
static guint
port_of_request(
	MatrixHttp *http,
	guint      *seen
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) node = NULL;

	node = do_request(http, "GET", "/_matrix/client/v3/port", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, NULL, &error);
	g_assert_no_error(error);
	g_assert_nonnull(node);
	/* the connection becomes free again */
	while (g_main_context_iteration(NULL, FALSE))
		;
	return *seen;
}

/* A request that got no answer in time takes the other connections with
 * it: the next one does not go to a server that may be out of reach (with
 * HTTP/2 it would have shared the dead connection). */
static void
test_timeout_renews(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GPtrArray) hung = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) node = NULL;
	GAsyncResult *result = NULL;
	guint seen = 0;
	guint port;
	guint i;

	mock = mock_homeserver_new();
	hung = g_ptr_array_new_with_free_func(g_object_unref);
	http = mock_http_new(mock);
	matrix_http_set_max_retries(http, 0);
	matrix_http_set_timeout(http, 1);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v3/slow", hang_handler, hung);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v3/port", answer_port, &seen);

	matrix_http_request_async(http, "GET", "/_matrix/client/v3/slow", NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL,
	                          mock_store_result, &result);
	while (hung->len < 1)
		g_main_context_iteration(NULL, TRUE);
	/* the first one is taken, so this is another, and it is used again */
	port = port_of_request(http, &seen);
	g_assert_cmpuint(port_of_request(http, &seen), ==, port);

	mock_await(&result);
	node = matrix_http_request_finish(http, result, NULL, &error);
	g_object_unref(result);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_assert_cmpuint(port_of_request(http, &seen), !=, port);

	for (i = 0; i < hung->len; i++)
		soup_server_message_unpause(g_ptr_array_index(hung, i));
	mock_homeserver_free(mock);
}

/* The kernel looks after a connection: it asks for signs of life while
 * the connection is silent, and ends it when none come. */
static void
test_dead_connection_options(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	guint seen = 0;
	guint port;
	guint found = 0;
	gint fd;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v3/port", answer_port, &seen);
	port = port_of_request(http, &seen);
	/* our end of it is the socket with that port */
	for (fd = 3; fd < 1024; fd++)
	{
		struct sockaddr_in address;
		socklen_t size = sizeof(address);
		gint value = 0;

		memset(&address, 0, sizeof(address));
		if (getsockname(fd, (struct sockaddr *)&address, &size) != 0 || address.sin_family != AF_INET ||
		    g_ntohs(address.sin_port) != port)
			continue;
		found++;
		size = sizeof(value);
		g_assert_cmpint(getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &value, &size), ==, 0);
		g_assert_cmpint(value, !=, 0);
#ifdef TCP_KEEPIDLE
		size = sizeof(value);
		g_assert_cmpint(getsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &value, &size), ==, 0);
		g_assert_cmpint(value, <=, 30);
#endif
#ifdef TCP_SYNCNT
		size = sizeof(value);
		g_assert_cmpint(getsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, &value, &size), ==, 0);
		g_assert_cmpint(value, ==, 4);
#endif
#ifdef TCP_USER_TIMEOUT
		size = sizeof(value);
		g_assert_cmpint(getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &value, &size), ==, 0);
		g_assert_cmpint(value, >, 0);
		g_assert_cmpint(value, <=, 30000);
#endif
	}
	g_assert_cmpuint(found, ==, 1);
	mock_homeserver_free(mock);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/http/renew-connections", test_renew_connections);
	g_test_add_func("/http/timeout-renews-connections", test_timeout_renews);
	g_test_add_func("/http/dead-connection-options", test_dead_connection_options);
	g_test_add_func("/http/url-policy", test_url_policy);
	g_test_add_func("/http/token-write-only", test_token_write_only);
	g_test_add_func("/http/request-success", test_request_success);
	g_test_add_func("/http/bad-paths", test_bad_paths);
	g_test_add_func("/http/error-mapping", test_error_mapping);
	g_test_add_func("/http/backoff", test_backoff);
	g_test_add_func("/http/rate-limit", test_rate_limit);
	g_test_add_func("/http/rate-limit-cancel", test_rate_limit_cancel);
	g_test_add_func("/http/body-cap", test_body_cap);
	g_test_add_func("/http/threaded-parse", test_threaded_parse);
	g_test_add_func("/http/token-not-cross-origin", test_token_not_cross_origin);
	g_test_add_func("/http/http-refused-non-loopback", test_http_refused_non_loopback);
	g_test_add_func("/http/transaction-ids", test_transaction_ids);
	g_test_add_func("/http/proxy/validation", test_proxy_validation);
	g_test_add_func("/http/proxy/no-direct-fallback", test_proxy_no_direct_fallback);
	g_test_add_func("/http/proxy/used", test_proxy_used);
	g_test_add_func("/http/timeout", test_request_timeout);
	g_test_add_func("/http/superseded-token", test_superseded_token);
	return g_test_run();
}
