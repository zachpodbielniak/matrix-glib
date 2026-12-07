/* mock-homeserver.c - in-process scripted homeserver for hermetic tests
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Included (not linked) by the suites that need it; see mock-homeserver.h.
 */

#include "mock-homeserver.h"

#include <string.h>

/* A scripted route: a FIFO of canned responses or a custom handler.  The
 * last canned response is sticky so a route answers any number of
 * requests, until new responses are scripted for the route. */
typedef struct
{
	gchar      *method;
	gchar      *path;
	GQueue      responses;  /* of CannedResponse* */
	MockHandler handler;
	gpointer    handler_data;
} MockRoute;

typedef struct
{
	guint  status;
	gchar *body;
	gchar *header_name;
	gchar *header_value;
	gboolean served;
} CannedResponse;

struct _MockHomeserver
{
	SoupServer *server;
	gchar      *url;
	GPtrArray  *routes;    /* of MockRoute* */
	GPtrArray  *requests;  /* of MockRequest* */
};

static void
canned_response_free(
	gpointer data
){
	CannedResponse *canned;

	canned = (CannedResponse *)data;
	g_free(canned->body);
	g_free(canned->header_name);
	g_free(canned->header_value);
	g_free(canned);
}

static void
mock_route_free(
	gpointer data
){
	MockRoute *route;

	route = (MockRoute *)data;
	g_free(route->method);
	g_free(route->path);
	g_queue_clear_full(&route->responses, canned_response_free);
	g_free(route);
}

static void
mock_request_free(
	gpointer data
){
	MockRequest *request;

	request = (MockRequest *)data;
	g_free(request->method);
	g_free(request->path);
	g_free(request->query);
	g_free(request->body);
	g_free(request->authorization);
	g_free(request->content_type);
	g_free(request);
}

static MockRoute *
mock_find_route(
	MockHomeserver *mock,
	const gchar    *method,
	const gchar    *path
){
	guint i;

	for (i = 0; i < mock->routes->len; i++)
	{
		MockRoute *route;

		route = g_ptr_array_index(mock->routes, i);
		if (g_strcmp0(route->method, method) != 0)
			continue;
		if (g_strcmp0(route->path, path) == 0)
			return route;
		/* A route ending in '*' matches every path with that prefix
		 * (e.g. send endpoints whose last segment is a txn id). */
		if (g_str_has_suffix(route->path, "*") && path != NULL &&
		    strncmp(path, route->path, strlen(route->path) - 1) == 0)
			return route;
	}
	return NULL;
}

static void
mock_server_callback(
	SoupServer        *server,
	SoupServerMessage *msg,
	const char        *path,
	GHashTable        *query,
	gpointer           user_data
){
	MockHomeserver *mock;
	MockRequest *request;
	MockRoute *route;
	SoupMessageBody *body;
	GBytes *flat;
	GUri *uri;
	const gchar *method;

	mock = (MockHomeserver *)user_data;
	method = soup_server_message_get_method(msg);
	uri = soup_server_message_get_uri(msg);
	body = soup_server_message_get_request_body(msg);
	flat = soup_message_body_flatten(body);

	/* Record exactly what arrived, for assertions. */
	request = g_new0(MockRequest, 1);
	request->method = g_strdup(method);
	request->path = g_strdup(path);
	request->query = g_strdup(g_uri_get_query(uri));
	request->body = g_strndup(g_bytes_get_data(flat, NULL) != NULL ? g_bytes_get_data(flat, NULL) : "",
	                          g_bytes_get_size(flat));
	g_bytes_unref(flat);
	request->authorization = g_strdup(soup_message_headers_get_one(
		soup_server_message_get_request_headers(msg), "Authorization"));
	request->content_type = g_strdup(soup_message_headers_get_one(
		soup_server_message_get_request_headers(msg), "Content-Type"));
	g_ptr_array_add(mock->requests, request);

	route = mock_find_route(mock, method, path);
	if (route == NULL)
	{
		static const gchar unrecognized[] = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Unrecognized request\"}";

		soup_server_message_set_status(msg, 404, NULL);
		soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC,
		                                 unrecognized, strlen(unrecognized));
		return;
	}
	if (route->handler != NULL)
	{
		route->handler(mock, msg, request, route->handler_data);
		return;
	}

	{
		CannedResponse *canned;

		canned = g_queue_get_length(&route->responses) > 1
			? g_queue_pop_head(&route->responses) : g_queue_peek_head(&route->responses);
		canned->served = TRUE;
		soup_server_message_set_status(msg, canned->status, NULL);
		if (canned->header_name != NULL)
			soup_message_headers_replace(soup_server_message_get_response_headers(msg),
			                             canned->header_name, canned->header_value);
		if (canned->body != NULL)
			soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY,
			                                 canned->body, strlen(canned->body));
		if (g_queue_peek_head(&route->responses) != canned)
			canned_response_free(canned);
	}
}

static MockHomeserver *
mock_homeserver_new(void)
{
	MockHomeserver *mock;
	GSList *uris;
	GError *error;
	GUri *uri;

	mock = g_new0(MockHomeserver, 1);
	mock->routes = g_ptr_array_new_with_free_func(mock_route_free);
	mock->requests = g_ptr_array_new_with_free_func(mock_request_free);
	mock->server = soup_server_new(NULL, NULL);
	soup_server_add_handler(mock->server, NULL, mock_server_callback, mock, NULL);

	error = NULL;
	g_assert_true(soup_server_listen_local(mock->server, 0, SOUP_SERVER_LISTEN_IPV4_ONLY, &error));
	g_assert_no_error(error);

	uris = soup_server_get_uris(mock->server);
	g_assert_nonnull(uris);
	uri = uris->data;
	mock->url = g_strdup_printf("http://127.0.0.1:%d", g_uri_get_port(uri));
	g_slist_free_full(uris, (GDestroyNotify)g_uri_unref);
	return mock;
}

static void
mock_homeserver_free(
	MockHomeserver *mock
){
	if (mock == NULL)
		return;
	soup_server_disconnect(mock->server);
	g_object_unref(mock->server);
	g_ptr_array_unref(mock->routes);
	g_ptr_array_unref(mock->requests);
	g_free(mock->url);
	g_free(mock);
}

static const gchar *
mock_homeserver_get_url(
	MockHomeserver *mock
){
	return mock->url;
}

static MockRoute *
mock_get_route(
	MockHomeserver *mock,
	const gchar    *method,
	const gchar    *path
){
	MockRoute *route;

	route = mock_find_route(mock, method, path);
	if (route == NULL)
	{
		route = g_new0(MockRoute, 1);
		route->method = g_strdup(method);
		route->path = g_strdup(path);
		g_queue_init(&route->responses);
		g_ptr_array_add(mock->routes, route);
	}
	return route;
}

static void
mock_homeserver_add_response(
	MockHomeserver *mock,
	const gchar    *method,
	const gchar    *path,
	guint           status,
	const gchar    *body,
	const gchar    *header_name,
	const gchar    *header_value
){
	MockRoute *route;
	CannedResponse *canned;

	route = mock_get_route(mock, method, path);
	/* A sticky response that already answered gives way to new script. */
	while (!g_queue_is_empty(&route->responses) &&
	       ((CannedResponse *)g_queue_peek_head(&route->responses))->served)
		canned_response_free(g_queue_pop_head(&route->responses));
	canned = g_new0(CannedResponse, 1);
	canned->status = status;
	canned->body = g_strdup(body);
	canned->header_name = g_strdup(header_name);
	canned->header_value = g_strdup(header_value);
	g_queue_push_tail(&route->responses, canned);
}

static void
mock_homeserver_add_handler(
	MockHomeserver *mock,
	const gchar    *method,
	const gchar    *path,
	MockHandler     handler,
	gpointer        user_data
){
	MockRoute *route;

	route = mock_get_route(mock, method, path);
	route->handler = handler;
	route->handler_data = user_data;
}

static guint
mock_homeserver_count(
	MockHomeserver *mock,
	const gchar    *path
){
	guint i;
	guint n;

	n = 0;
	for (i = 0; i < mock->requests->len; i++)
	{
		MockRequest *request;

		request = g_ptr_array_index(mock->requests, i);
		if (path == NULL || g_strcmp0(request->path, path) == 0)
			n++;
	}
	return n;
}

static const MockRequest *
mock_homeserver_last(
	MockHomeserver *mock,
	const gchar    *path
){
	guint i;

	for (i = mock->requests->len; i > 0; i--)
	{
		MockRequest *request;

		request = g_ptr_array_index(mock->requests, i - 1);
		if (path == NULL || g_strcmp0(request->path, path) == 0)
			return request;
	}
	g_error("mock: no request recorded for %s", path != NULL ? path : "(any)");
}

static void
mock_store_result(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	*(GAsyncResult **)user_data = g_object_ref(result);
}

/* Spins the default main context until @slot is filled (with a timeout
 * so a hang fails the test instead of the CI job). */
static GAsyncResult *
mock_await(
	GAsyncResult **slot
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 60 * G_USEC_PER_SEC;
	while (*slot == NULL)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	return *slot;
}

static MatrixHttp *
mock_http_new(
	MockHomeserver *mock
){
	MatrixHttp *http;
	GError *error;

	error = NULL;
	http = matrix_http_new(mock->url, TRUE, &error);
	g_assert_no_error(error);
	g_assert_nonnull(http);
	return http;
}
