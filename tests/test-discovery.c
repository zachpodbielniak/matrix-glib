/* test-discovery.c - .well-known and /versions discovery
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"

#define VERSIONS_BODY \
	"{\"versions\":[\"v1.11\",\"v1.17\"]," \
	"\"unstable_features\":{\"org.matrix.msc4186\":true,\"org.matrix.msc3916\":false,\"weird\":\"yes\"}}"

static MatrixServerInfo *
resolve(
	const gchar *input,
	GError     **error
){
	GAsyncResult *result;
	MatrixServerInfo *info;

	result = NULL;
	matrix_discovery_resolve_async(input, TRUE, NULL, mock_store_result, &result);
	mock_await(&result);
	info = matrix_discovery_resolve_finish(result, error);
	g_object_unref(result);
	return info;
}

/* "http://127.0.0.1:N" -> "127.0.0.1:N" */
static const gchar *
server_name_of(
	MockHomeserver *mock
){
	return mock_homeserver_get_url(mock) + strlen("http://");
}

/* A valid delegation: base_url is used and /versions parsed. */
static void
test_valid(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixServerInfo) info = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *well_known = NULL;
	g_autofree gchar *user_id = NULL;
	const gchar * const *versions;

	mock = mock_homeserver_new();
	well_known = g_strdup_printf("{\"m.homeserver\":{\"base_url\":\"%s/\"}}", mock_homeserver_get_url(mock));
	mock_homeserver_add_response(mock, "GET", "/.well-known/matrix/client", 200, well_known, NULL, NULL);
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/versions", 200, VERSIONS_BODY, NULL, NULL);

	info = resolve(server_name_of(mock), &error);
	g_assert_no_error(error);
	g_assert_nonnull(info);
	g_assert_cmpstr(matrix_server_info_get_base_url(info), ==, mock_homeserver_get_url(mock));
	versions = matrix_server_info_get_versions(info);
	g_assert_cmpstr(versions[0], ==, "v1.11");
	g_assert_cmpstr(versions[1], ==, "v1.17");
	g_assert_null(versions[2]);
	g_assert_true(matrix_server_info_supports(info, "v1.17"));
	g_assert_false(matrix_server_info_supports(info, "v1.1"));
	g_assert_true(matrix_server_info_has_feature(info, "org.matrix.msc4186"));
	g_assert_false(matrix_server_info_has_feature(info, "org.matrix.msc3916"));
	g_assert_false(matrix_server_info_has_feature(info, "weird"));
	g_assert_false(matrix_server_info_has_feature(info, "absent"));
	g_assert_cmpuint(g_hash_table_size(matrix_server_info_get_unstable_features(info)), ==, 2);

	/* Discovery never sends credentials. */
	g_assert_null(mock_homeserver_last(mock, "/.well-known/matrix/client")->authorization);

	/* A user id resolves through its server name. */
	g_clear_pointer(&info, matrix_server_info_unref);
	user_id = g_strdup_printf("@alice:%s", server_name_of(mock));
	info = resolve(user_id, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_server_info_supports(info, "v1.11"));

	mock_homeserver_free(mock);
}

/* 404 on .well-known: the server name itself is the homeserver. */
static void
test_no_well_known(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixServerInfo) info = NULL;
	g_autoptr(GError) error = NULL;

	mock = mock_homeserver_new();
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/versions", 200, VERSIONS_BODY, NULL, NULL);
	info = resolve(server_name_of(mock), &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_server_info_get_base_url(info), ==, mock_homeserver_get_url(mock));
	mock_homeserver_free(mock);
}

/* The one allowed redirect is followed, then base_url is used. */
static void
test_redirect(void)
{
	MockHomeserver *mock;
	MockHomeserver *other;
	g_autoptr(MatrixServerInfo) info = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *location = NULL;
	g_autofree gchar *well_known = NULL;

	mock = mock_homeserver_new();
	other = mock_homeserver_new();
	location = g_strconcat(mock_homeserver_get_url(other), "/.well-known/matrix/client", NULL);
	well_known = g_strdup_printf("{\"m.homeserver\":{\"base_url\":\"%s\"}}", mock_homeserver_get_url(other));
	mock_homeserver_add_response(mock, "GET", "/.well-known/matrix/client", 301, NULL, "Location", location);
	mock_homeserver_add_response(other, "GET", "/.well-known/matrix/client", 200, well_known, NULL, NULL);
	mock_homeserver_add_response(other, "GET", "/_matrix/client/versions", 200, VERSIONS_BODY, NULL, NULL);

	info = resolve(server_name_of(mock), &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_server_info_get_base_url(info), ==, mock_homeserver_get_url(other));
	mock_homeserver_free(mock);
	mock_homeserver_free(other);
}

/* An http:// base_url on a real host is refused before any request. */
static void
test_http_base_url_rejected(void)
{
	static const gchar * const bad[] = {
		"{\"m.homeserver\":{\"base_url\":\"http://matrix.example.org\"}}",
		"{\"m.homeserver\":{\"base_url\":\"ftp://matrix.example.org\"}}",
		"{\"m.homeserver\":{\"base_url\":\"https://user:pw@matrix.example.org\"}}",
		"{\"m.homeserver\":{\"base_url\":\"not a url\"}}",
		NULL
	};
	guint i;

	for (i = 0; bad[i] != NULL; i++)
	{
		MockHomeserver *mock;
		g_autoptr(GError) error = NULL;
		MatrixServerInfo *info;

		mock = mock_homeserver_new();
		mock_homeserver_add_response(mock, "GET", "/.well-known/matrix/client", 200, bad[i], NULL, NULL);
		info = resolve(server_name_of(mock), &error);
		g_assert_null(info);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
		g_assert_cmpuint(mock_homeserver_count(mock, "/_matrix/client/versions"), ==, 0);
		mock_homeserver_free(mock);
	}
}

/* Garbage everywhere fails cleanly with a typed error. */
static void
test_garbage(void)
{
	static const gchar * const bad_well_known[] = {
		"not json", "[]", "{}", "{\"m.homeserver\":\"x\"}", "{\"m.homeserver\":{\"base_url\":7}}",
		"{\"m.homeserver\":{}}", "\"string\"", NULL
	};
	static const gchar * const bad_versions[] = {
		"{}", "{\"versions\":\"v1.1\"}", "{\"versions\":[1,2]}", "{\"versions\":[\"\"]}",
		"[\"v1.1\"]", "garbage", NULL
	};
	guint i;

	for (i = 0; bad_well_known[i] != NULL; i++)
	{
		MockHomeserver *mock;
		g_autoptr(GError) error = NULL;
		MatrixServerInfo *info;

		mock = mock_homeserver_new();
		mock_homeserver_add_response(mock, "GET", "/.well-known/matrix/client", 200,
		                             bad_well_known[i], NULL, NULL);
		info = resolve(server_name_of(mock), &error);
		g_assert_null(info);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
		mock_homeserver_free(mock);
	}

	for (i = 0; bad_versions[i] != NULL; i++)
	{
		MockHomeserver *mock;
		g_autoptr(GError) error = NULL;
		MatrixServerInfo *info;

		mock = mock_homeserver_new();
		mock_homeserver_add_response(mock, "GET", "/_matrix/client/versions", 200, bad_versions[i], NULL, NULL);
		info = resolve(server_name_of(mock), &error);
		g_assert_null(info);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
		mock_homeserver_free(mock);
	}

	/* A 500 on .well-known is fatal (FAIL_PROMPT), not a fallback. */
	{
		MockHomeserver *mock;
		g_autoptr(GError) error = NULL;
		MatrixServerInfo *info;

		mock = mock_homeserver_new();
		mock_homeserver_add_response(mock, "GET", "/.well-known/matrix/client", 500, NULL, NULL, NULL);
		mock_homeserver_add_response(mock, "GET", "/_matrix/client/versions", 200, VERSIONS_BODY, NULL, NULL);
		info = resolve(server_name_of(mock), &error);
		g_assert_null(info);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
		mock_homeserver_free(mock);
	}

	/* An oversized .well-known is refused. */
	{
		MockHomeserver *mock;
		g_autoptr(GError) error = NULL;
		g_autofree gchar *pad = NULL;
		g_autofree gchar *body = NULL;
		MatrixServerInfo *info;

		mock = mock_homeserver_new();
		pad = g_strnfill(MATRIX_DISCOVERY_MAX_WELL_KNOWN_SIZE, 'p');
		body = g_strdup_printf("{\"pad\":\"%s\"}", pad);
		mock_homeserver_add_response(mock, "GET", "/.well-known/matrix/client", 200, body, NULL, NULL);
		info = resolve(server_name_of(mock), &error);
		g_assert_null(info);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
		mock_homeserver_free(mock);
	}
}

/* Bad server names and user ids never reach the network. */
static void
test_bad_input(void)
{
	static const gchar * const bad[] = {
		"", "bad name", "example.org:99999", "example.org:", "@alice", "@:example.org",
		"@ali ce:example.org", "exa_mple.org", "[::1", "example.org/path", NULL
	};
	guint i;

	for (i = 0; bad[i] != NULL; i++)
	{
		g_autoptr(GError) error = NULL;
		g_autofree gchar *name = NULL;
		MatrixServerInfo *info;

		name = matrix_discovery_server_name_from_input(bad[i], &error);
		g_assert_null(name);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		info = resolve(bad[i], &error);
		g_assert_null(info);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	}

	{
		g_autofree gchar *name = NULL;

		name = matrix_discovery_server_name_from_input("@Alice:Example.ORG:8448", NULL);
		g_assert_cmpstr(name, ==, "example.org:8448");
		g_free(g_steal_pointer(&name));
		name = matrix_discovery_server_name_from_input("[::1]:8008", NULL);
		g_assert_cmpstr(name, ==, "[::1]:8008");
	}
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/discovery/valid", test_valid);
	g_test_add_func("/discovery/no-well-known", test_no_well_known);
	g_test_add_func("/discovery/redirect", test_redirect);
	g_test_add_func("/discovery/http-base-url-rejected", test_http_base_url_rejected);
	g_test_add_func("/discovery/garbage", test_garbage);
	g_test_add_func("/discovery/bad-input", test_bad_input);
	return g_test_run();
}
