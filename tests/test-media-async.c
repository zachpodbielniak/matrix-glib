/* test-media-async.c - asynchronous uploads (/create + PUT), media config limits, M_NOT_YET_UPLOADED retries
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"

#include <string.h>

#define CREATE   "/_matrix/media/v1/create"
#define PUT_PATH "/_matrix/media/v3/upload/example.org/abc"
#define CONFIG   "/_matrix/client/v1/media/config"
#define DOWNLOAD "/_matrix/client/v1/media/download/example.org/abc"

typedef struct
{
	MockHomeserver     *mock;
	MatrixHttp         *http;
	MatrixMediaManager *media;
} Fixture;

static void
setup(
	Fixture *f
){
	f->mock = mock_homeserver_new();
	f->http = mock_http_new(f->mock);
	matrix_http_set_access_token(f->http, "tok");
	matrix_http_set_max_retries(f->http, 0);
	f->media = matrix_media_manager_new(f->http, NULL);
}

static void
teardown(
	Fixture *f
){
	g_clear_object(&f->media);
	g_clear_object(&f->http);
	mock_homeserver_free(f->mock);
}

/* Serves "pixels" with a binary content type. */
static void
serve_pixels(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	guint *pending;

	pending = user_data;
	if (*pending > 0)
	{
		static const gchar body[] = "{\"errcode\":\"M_NOT_YET_UPLOADED\",\"error\":\"not yet\"}";

		(*pending)--;
		soup_server_message_set_status(msg, 504, NULL);
		soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, body, strlen(body));
		return;
	}
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "image/png", SOUP_MEMORY_STATIC, "pixels", 6);
}

static void
test_create_and_upload(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) data = NULL;
	g_autofree gchar *mxc = NULL;
	const MockRequest *request;
	gint64 expires;

	setup(&f);
	mock_homeserver_add_response(f.mock, "POST", CREATE, 200,
	                             "{\"content_uri\":\"mxc://example.org/abc\",\"unused_expires_at\":1700000000000}",
	                             NULL, NULL);
	result = NULL;
	matrix_media_manager_create_content_async(f.media, NULL, mock_store_result, &result);
	mock_await(&result);
	mxc = matrix_media_manager_create_content_finish(f.media, result, &expires, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(mxc, ==, "mxc://example.org/abc");
	g_assert_cmpint(expires, ==, G_GINT64_CONSTANT(1700000000000));

	mock_homeserver_add_response(f.mock, "PUT", PUT_PATH, 200, "{}", NULL, NULL);
	data = g_bytes_new_static("steak", 5);
	matrix_media_manager_upload_to_async(f.media, mxc, data, "image/png", "steak.png", NULL, mock_store_result,
	                                     &result);
	mock_await(&result);
	g_assert_true(matrix_media_manager_upload_to_finish(f.media, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, PUT_PATH);
	g_assert_cmpstr(request->method, ==, "PUT");
	g_assert_cmpstr(request->body, ==, "steak");
	g_assert_cmpstr(request->content_type, ==, "image/png");
	g_assert_cmpstr(request->query, ==, "filename=steak.png");

	/* The server refuses to overwrite: its error comes through. */
	mock_homeserver_add_response(f.mock, "PUT", PUT_PATH, 409,
	                             "{\"errcode\":\"M_CANNOT_OVERWRITE_MEDIA\",\"error\":\"already\"}", NULL, NULL);
	matrix_media_manager_upload_to_async(f.media, mxc, data, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_media_manager_upload_to_finish(f.media, result, &error));
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_CANNOT_OVERWRITE_MEDIA);
	g_clear_error(&error);
	g_clear_object(&result);

	/* A hostile create response or URI: refused. */
	mock_homeserver_add_response(f.mock, "POST", CREATE, 200, "{\"content_uri\":\"https://evil/x\"}", NULL, NULL);
	matrix_media_manager_create_content_async(f.media, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_media_manager_create_content_finish(f.media, result, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_media_manager_upload_to_async(f.media, "mxc://../../etc", data, NULL, NULL, NULL, mock_store_result,
	                                     &result);
	mock_await(&result);
	g_assert_false(matrix_media_manager_upload_to_finish(f.media, result, &error));
	g_assert_nonnull(error);
	g_clear_object(&result);
	teardown(&f);
}

static void
test_config_limit(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) small = NULL;
	g_autoptr(GBytes) big = NULL;
	g_autofree gchar *uri = NULL;
	guint before;

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET", CONFIG, 200, "{\"m.upload.size\":10}", NULL, NULL);
	result = NULL;
	g_assert_cmpuint(matrix_media_manager_get_server_upload_limit(f.media), ==, 0);
	matrix_media_manager_get_config_async(f.media, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_media_manager_get_config_finish(f.media, result, &error));
	g_clear_object(&result);
	g_assert_cmpuint(matrix_media_manager_get_server_upload_limit(f.media), ==, 10);

	/* Over the server's limit: refused before any request, both ways. */
	big = g_bytes_new_static("0123456789A", 11);
	before = mock_homeserver_count(f.mock, NULL);
	matrix_media_manager_upload_async(f.media, big, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_media_manager_upload_finish(f.media, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_media_manager_upload_to_async(f.media, "mxc://example.org/abc", big, NULL, NULL, NULL, mock_store_result,
	                                     &result);
	mock_await(&result);
	g_assert_false(matrix_media_manager_upload_to_finish(f.media, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);
	g_clear_object(&result);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);

	/* Within it: sent. */
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/media/v3/upload", 200,
	                             "{\"content_uri\":\"mxc://example.org/ok\"}", NULL, NULL);
	small = g_bytes_new_static("0123456789", 10);
	matrix_media_manager_upload_async(f.media, small, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	uri = matrix_media_manager_upload_finish(f.media, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);

	/* Our own cap still applies when lower. */
	matrix_media_manager_set_max_upload_size(f.media, 5);
	matrix_media_manager_upload_async(f.media, small, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_media_manager_upload_finish(f.media, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);
	g_clear_object(&result);

	/* A nonsensical config means "no server limit". */
	mock_homeserver_add_response(f.mock, "GET", CONFIG, 200, "{\"m.upload.size\":-4}", NULL, NULL);
	matrix_media_manager_get_config_async(f.media, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_media_manager_get_config_finish(f.media, result, &error));
	g_clear_object(&result);
	g_assert_cmpuint(matrix_media_manager_get_server_upload_limit(f.media), ==, 0);
	teardown(&f);
}

static void
test_not_yet_uploaded(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) bytes = NULL;
	guint pending;

	setup(&f);
	matrix_media_manager_set_pending_retry(f.media, 3, 1);
	pending = 2;
	mock_homeserver_add_handler(f.mock, "GET", DOWNLOAD, serve_pixels, &pending);
	result = NULL;
	matrix_media_manager_download_async(f.media, "mxc://example.org/abc", NULL, mock_store_result, &result);
	mock_await(&result);
	bytes = matrix_media_manager_download_finish(f.media, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpuint(g_bytes_get_size(bytes), ==, 6);
	g_assert_cmpuint(mock_homeserver_count(f.mock, DOWNLOAD), ==, 3);

	/* Retries exhausted: the error comes through. */
	pending = 10;
	matrix_media_manager_download_async(f.media, "mxc://example.org/abc", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_media_manager_download_finish(f.media, result, &error));
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_YET_UPLOADED);
	g_clear_object(&result);
	g_assert_cmpuint(mock_homeserver_count(f.mock, DOWNLOAD), ==, 3 + 4);
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/media/async/create-and-upload", test_create_and_upload);
	g_test_add_func("/media/async/config-limit", test_config_limit);
	g_test_add_func("/media/async/not-yet-uploaded", test_not_yet_uploaded);
	return g_test_run();
}
