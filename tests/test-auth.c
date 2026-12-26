/* test-auth.c - sessions, password/token/OAuth 2.0 login, UIA, logout
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "util/matrix-util-private.h"

#define LOGIN_OK \
	"{\"user_id\":\"@alice:example.org\",\"access_token\":\"syt_access\"," \
	"\"device_id\":\"DEVICEID\",\"refresh_token\":\"syr_refresh\",\"expires_in_ms\":60000}"

static MatrixSession *
run_login(
	MatrixAuthFlow *flow,
	MatrixHttp     *http,
	GError        **error
){
	GAsyncResult *result;
	MatrixSession *session;

	result = NULL;
	matrix_auth_flow_login_async(flow, http, NULL, mock_store_result, &result);
	mock_await(&result);
	session = matrix_auth_flow_login_finish(flow, result, error);
	g_object_unref(result);
	return session;
}

static JsonNode *
parse_body(
	const MockRequest *request
){
	JsonNode *node;

	node = json_from_string(request->body, NULL);
	g_assert_nonnull(node);
	return node;
}

/* ── Sessions ────────────────────────────────────────────────────────── */

static void
test_session_json_roundtrip(void)
{
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(MatrixSession) restored = NULL;
	g_autoptr(MatrixSession) copy = NULL;
	g_autoptr(GBytes) json = NULL;
	g_autoptr(GError) error = NULL;

	session = matrix_session_new("https://matrix.example.org", "@alice:example.org", "DEV", "tok");
	matrix_session_set_refresh_token(session, "ref");
	matrix_session_set_expires_in_ms(session, 1234);
	matrix_session_set_oidc(session, "https://auth.example.org/", "client");
	matrix_session_set_oidc_token_endpoint(session, "https://auth.example.org/oauth2/token");

	json = matrix_session_to_json(session);
	restored = matrix_session_new_from_json(json, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_session_get_homeserver(restored), ==, "https://matrix.example.org");
	g_assert_cmpstr(matrix_session_get_user_id(restored), ==, "@alice:example.org");
	g_assert_cmpstr(matrix_session_get_device_id(restored), ==, "DEV");
	g_assert_cmpstr(matrix_session_get_access_token(restored), ==, "tok");
	g_assert_cmpstr(matrix_session_get_refresh_token(restored), ==, "ref");
	g_assert_cmpint(matrix_session_get_expires_in_ms(restored), ==, 1234);
	g_assert_cmpstr(matrix_session_get_oidc_issuer(restored), ==, "https://auth.example.org/");
	g_assert_cmpstr(matrix_session_get_oidc_client_id(restored), ==, "client");
	g_assert_cmpstr(matrix_session_get_oidc_token_endpoint(restored), ==, "https://auth.example.org/oauth2/token");

	copy = matrix_session_copy(restored);
	g_assert_cmpstr(matrix_session_get_oidc_token_endpoint(copy), ==, "https://auth.example.org/oauth2/token");
	matrix_session_set_access_token(copy, "other");
	g_assert_cmpstr(matrix_session_get_access_token(restored), ==, "tok");
	g_assert_cmpstr(matrix_session_get_access_token(copy), ==, "other");

	/* Without the optional fields. */
	g_clear_pointer(&session, matrix_session_free);
	g_clear_pointer(&restored, matrix_session_free);
	g_clear_pointer(&json, g_bytes_unref);
	session = matrix_session_new("http://127.0.0.1:8008", "@b:localhost", "D2", "t2");
	json = matrix_session_to_json(session);
	restored = matrix_session_new_from_json(json, &error);
	g_assert_no_error(error);
	g_assert_null(matrix_session_get_refresh_token(restored));
	g_assert_cmpint(matrix_session_get_expires_in_ms(restored), ==, -1);
	g_assert_null(matrix_session_get_oidc_token_endpoint(restored));
}

static void
test_session_json_invalid(void)
{
	static const gchar * const bad[] = {
		"", "garbage", "[]", "{}",
		"{\"version\":2,\"homeserver\":\"https://a.org\",\"user_id\":\"@a:a.org\",\"device_id\":\"D\",\"access_token\":\"t\"}",
		"{\"version\":1,\"homeserver\":\"http://a.org\",\"user_id\":\"@a:a.org\",\"device_id\":\"D\",\"access_token\":\"t\"}",
		"{\"version\":1,\"homeserver\":\"https://a.org\",\"user_id\":\"alice\",\"device_id\":\"D\",\"access_token\":\"t\"}",
		"{\"version\":1,\"homeserver\":\"https://a.org\",\"user_id\":\"@a:a.org\",\"device_id\":\"\",\"access_token\":\"t\"}",
		"{\"version\":1,\"homeserver\":\"https://a.org\",\"user_id\":\"@a:a.org\",\"device_id\":\"D\",\"access_token\":5}",
		"{\"version\":1,\"homeserver\":\"https://a.org\",\"user_id\":\"@a:a.org\",\"device_id\":\"D\",\"access_token\":\"t\",\"expires_in_ms\":-5}",
		"{\"version\":1,\"homeserver\":\"https://a.org\",\"user_id\":\"@a:a.org\",\"device_id\":\"D\",\"access_token\":\"t\",\"refresh_token\":\"\"}",
		/* a pinned token endpoint must be an https URL */
		"{\"version\":1,\"homeserver\":\"https://a.org\",\"user_id\":\"@a:a.org\",\"device_id\":\"D\",\"access_token\":\"t\",\"oidc_token_endpoint\":\"http://evil.org/token\"}",
		"{\"version\":1,\"homeserver\":\"https://a.org\",\"user_id\":\"@a:a.org\",\"device_id\":\"D\",\"access_token\":\"t\",\"oidc_token_endpoint\":5}",
		NULL
	};
	guint i;

	for (i = 0; bad[i] != NULL; i++)
	{
		g_autoptr(GBytes) bytes = NULL;
		g_autoptr(GError) error = NULL;
		MatrixSession *session;

		bytes = g_bytes_new(bad[i], strlen(bad[i]));
		session = matrix_session_new_from_json(bytes, &error);
		g_assert_null(session);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	}
}

/* Wiping really clears the strings in a JSON tree (what every login
 * path relies on for bodies carrying passwords and tokens). */
static void
test_json_wipe(void)
{
	JsonNode *node;
	JsonObject *object;
	const gchar *secret;
	g_autoptr(GBytes) bytes = NULL;

	node = json_from_string("{\"password\":\"hunter2\",\"nested\":{\"t\":[\"abc\"]}}", NULL);
	object = json_node_get_object(node);
	secret = json_object_get_string_member(object, "password");
	g_assert_cmpstr(secret, ==, "hunter2");
	matrix_json_wipe(node);
	g_assert_cmpint(secret[0], ==, 0);
	g_assert_cmpint(secret[6], ==, 0);
	g_assert_cmpstr(json_array_get_string_element(json_object_get_array_member(
		json_object_get_object_member(object, "nested"), "t"), 0), ==, "");
	json_node_unref(node);

	/* Session serialisation produces a wipe-on-free buffer that parses. */
	{
		g_autoptr(MatrixSession) session = NULL;

		session = matrix_session_new("https://a.org", "@a:a.org", "D", "secret-token");
		bytes = matrix_session_to_json(session);
		g_assert_nonnull(g_strstr_len(g_bytes_get_data(bytes, NULL), (gssize)g_bytes_get_size(bytes), "secret-token"));
	}
}

static void
test_login_response_validation(void)
{
	static const gchar * const bad[] = {
		"{}", "{\"user_id\":\"@a:b\",\"access_token\":\"t\"}",
		"{\"user_id\":\"a:b\",\"access_token\":\"t\",\"device_id\":\"D\"}",
		"{\"user_id\":\"@a:b\",\"access_token\":\"\",\"device_id\":\"D\"}",
		"{\"user_id\":\"@a:b\",\"access_token\":\"t\\n\",\"device_id\":\"D\"}",
		"{\"user_id\":\"@a:b\",\"access_token\":\"t\",\"device_id\":[\"D\"]}",
		"{\"user_id\":\"@a:b\",\"access_token\":\"t\",\"device_id\":\"D\",\"expires_in_ms\":\"10\"}",
		"{\"user_id\":\"@a:b\",\"access_token\":\"t\",\"device_id\":\"D\",\"refresh_token\":7}",
		NULL
	};
	guint i;

	for (i = 0; bad[i] != NULL; i++)
	{
		g_autoptr(JsonNode) node = NULL;
		g_autoptr(GError) error = NULL;

		node = json_from_string(bad[i], NULL);
		g_assert_null(matrix_session_new_from_login_response("https://a.org", node, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	}
}

/* ── Password login ──────────────────────────────────────────────────── */

static void
test_password_login_success(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixLoginPassword) flow = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) body = NULL;
	JsonObject *object;
	const MockRequest *request;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	matrix_http_set_access_token(http, "old-token-must-not-be-sent");
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/login", 200, LOGIN_OK, NULL, NULL);

	flow = matrix_login_password_new("alice", "hunter2");
	matrix_login_password_set_device_display_name(flow, "lattice test");
	g_assert_cmpstr(matrix_auth_flow_get_name(MATRIX_AUTH_FLOW(flow)), ==, "m.login.password");
	session = run_login(MATRIX_AUTH_FLOW(flow), http, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_session_get_user_id(session), ==, "@alice:example.org");
	g_assert_cmpstr(matrix_session_get_access_token(session), ==, "syt_access");
	g_assert_cmpstr(matrix_session_get_device_id(session), ==, "DEVICEID");
	g_assert_cmpstr(matrix_session_get_refresh_token(session), ==, "syr_refresh");
	g_assert_cmpint(matrix_session_get_expires_in_ms(session), ==, 60000);
	g_assert_cmpstr(matrix_session_get_homeserver(session), ==, mock_homeserver_get_url(mock));

	request = mock_homeserver_last(mock, "/_matrix/client/v3/login");
	g_assert_null(request->authorization);
	body = parse_body(request);
	object = json_node_get_object(body);
	g_assert_cmpstr(json_object_get_string_member(object, "type"), ==, "m.login.password");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(object, "identifier"), "type"),
	                ==, "m.id.user");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(object, "identifier"), "user"),
	                ==, "alice");
	g_assert_cmpstr(json_object_get_string_member(object, "password"), ==, "hunter2");
	g_assert_cmpstr(json_object_get_string_member(object, "initial_device_display_name"), ==, "lattice test");
	g_assert_true(json_object_get_boolean_member(object, "refresh_token"));
	g_assert_false(json_object_has_member(object, "device_id"));

	mock_homeserver_free(mock);
}

static void
test_password_login_failure(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	MatrixLoginPassword *flow;
	MatrixSession *session;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);

	/* Wrong password. */
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/login", 403,
	                             "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid password\"}", NULL, NULL);
	flow = matrix_login_password_new("@alice:example.org", "wrong-password");
	session = run_login(MATRIX_AUTH_FLOW(flow), http, &error);
	g_assert_null(session);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	g_assert_null(strstr(error->message, "wrong-password"));
	g_clear_error(&error);
	g_object_unref(flow);

	/* Malformed success response. */
	mock_homeserver_free(mock);
	mock = mock_homeserver_new();
	g_clear_object(&http);
	http = mock_http_new(mock);
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/login", 200,
	                             "{\"user_id\":\"not-a-user\",\"access_token\":\"t\",\"device_id\":\"D\"}", NULL, NULL);
	flow = matrix_login_password_new("alice", "pw");
	session = run_login(MATRIX_AUTH_FLOW(flow), http, &error);
	g_assert_null(session);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);
	g_object_unref(flow);

	/* Bad arguments never reach the network. */
	flow = matrix_login_password_new("alice", "");
	session = run_login(MATRIX_AUTH_FLOW(flow), http, &error);
	g_assert_null(session);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_object_unref(flow);
	flow = matrix_login_password_new("ali\nce", "pw");
	session = run_login(MATRIX_AUTH_FLOW(flow), http, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_object_unref(flow);
	g_assert_cmpuint(mock_homeserver_count(mock, "/_matrix/client/v3/login"), ==, 1);

	mock_homeserver_free(mock);
}

/* ── Token / SSO login, flows, logout, refresh ───────────────────────── */

static void
test_token_login_and_sso(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixLoginToken) flow = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) body = NULL;
	g_autofree gchar *url = NULL;
	g_autofree gchar *token = NULL;

	url = matrix_sso_get_redirect_url("https://matrix.example.org/", "http://127.0.0.1:9000/cb?x=1",
	                                  NULL, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(url, ==, "https://matrix.example.org/_matrix/client/v3/login/sso/redirect"
	                "?redirectUrl=http%3A%2F%2F127.0.0.1%3A9000%2Fcb%3Fx%3D1");
	g_free(g_steal_pointer(&url));
	url = matrix_sso_get_redirect_url("https://matrix.example.org", "http://127.0.0.1:9000/cb",
	                                  "oidc-github/x", &error);
	g_assert_no_error(error);
	g_assert_true(g_str_has_prefix(url, "https://matrix.example.org/_matrix/client/v3/login/sso/redirect/oidc-github%2Fx?"));
	g_assert_null(matrix_sso_get_redirect_url("http://example.org", "http://127.0.0.1/cb", NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_sso_get_redirect_url("https://example.org", "not a url", NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	token = matrix_sso_parse_login_token("http://127.0.0.1:9000/cb?loginToken=abc%2Bdef&x=1", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(token, ==, "abc+def");
	g_assert_null(matrix_sso_parse_login_token("http://127.0.0.1:9000/cb?x=1", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/login", 200, LOGIN_OK, NULL, NULL);
	flow = matrix_login_token_new(token);
	matrix_login_token_set_device_id(flow, "DEVICEID");
	session = run_login(MATRIX_AUTH_FLOW(flow), http, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_session_get_device_id(session), ==, "DEVICEID");
	body = parse_body(mock_homeserver_last(mock, "/_matrix/client/v3/login"));
	g_assert_cmpstr(json_object_get_string_member(json_node_get_object(body), "type"), ==, "m.login.token");
	g_assert_cmpstr(json_object_get_string_member(json_node_get_object(body), "token"), ==, "abc+def");
	g_assert_cmpstr(json_object_get_string_member(json_node_get_object(body), "device_id"), ==, "DEVICEID");
	mock_homeserver_free(mock);
}

static void
test_login_flows_and_logout(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	g_auto(GStrv) flows = NULL;
	GAsyncResult *result;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/v3/login", 200,
	                             "{\"flows\":[{\"type\":\"m.login.password\"},{\"type\":\"m.login.sso\","
	                             "\"identity_providers\":[]},{\"type\":7},\"junk\",{\"type\":\"m.login.password\"},"
	                             "{\"type\":\"m.login.token\"}]}", NULL, NULL);
	result = NULL;
	matrix_auth_get_login_flows_async(http, NULL, mock_store_result, &result);
	mock_await(&result);
	flows = matrix_auth_get_login_flows_finish(result, &error);
	g_object_unref(result);
	g_assert_no_error(error);
	g_assert_cmpuint(g_strv_length(flows), ==, 3);
	g_assert_cmpstr(flows[0], ==, "m.login.password");
	g_assert_cmpstr(flows[1], ==, "m.login.sso");
	g_assert_cmpstr(flows[2], ==, "m.login.token");

	/* Logout without a token is refused locally. */
	result = NULL;
	matrix_auth_logout_async(http, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_auth_logout_finish(result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_object_unref(result);

	matrix_http_set_access_token(http, "tok");
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/logout", 200, "{}", NULL, NULL);
	result = NULL;
	matrix_auth_logout_async(http, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_auth_logout_finish(result, &error));
	g_assert_no_error(error);
	g_object_unref(result);
	g_assert_cmpstr(mock_homeserver_last(mock, "/_matrix/client/v3/logout")->authorization, ==, "Bearer tok");
	g_assert_false(matrix_http_has_access_token(http));
	mock_homeserver_free(mock);
}

static void
test_legacy_refresh(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(MatrixSession) fresh = NULL;
	g_autoptr(JsonNode) body = NULL;
	GAsyncResult *result;

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	session = matrix_session_new(mock_homeserver_get_url(mock), "@a:example.org", "D", "old");
	matrix_session_set_refresh_token(session, "r1");
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/refresh", 200,
	                             "{\"access_token\":\"new\",\"refresh_token\":\"r2\",\"expires_in_ms\":5}", NULL, NULL);
	result = NULL;
	matrix_session_refresh_async(session, http, NULL, mock_store_result, &result);
	mock_await(&result);
	fresh = matrix_session_refresh_finish(result, &error);
	g_object_unref(result);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_session_get_access_token(fresh), ==, "new");
	g_assert_cmpstr(matrix_session_get_refresh_token(fresh), ==, "r2");
	g_assert_cmpint(matrix_session_get_expires_in_ms(fresh), ==, 5);
	g_assert_cmpstr(matrix_session_get_access_token(session), ==, "old");
	body = parse_body(mock_homeserver_last(mock, "/_matrix/client/v3/refresh"));
	g_assert_cmpstr(json_object_get_string_member(json_node_get_object(body), "refresh_token"), ==, "r1");

	/* A malformed answer is a protocol error. */
	g_clear_pointer(&fresh, matrix_session_free);
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/refresh", 200, "{\"access_token\":1}", NULL, NULL);
	result = NULL;
	matrix_session_refresh_async(session, http, NULL, mock_store_result, &result);
	mock_await(&result);
	fresh = matrix_session_refresh_finish(result, &error);
	g_object_unref(result);
	g_assert_null(fresh);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	mock_homeserver_free(mock);
}

/* ── UIA ─────────────────────────────────────────────────────────────── */

typedef struct
{
	guint    calls;
	gboolean give_up_on_error;
	gchar   *last_stage;
} UiaState;

static JsonNode *
uia_stage_cb(
	MatrixUia   *uia,
	const gchar *stage,
	gpointer     user_data
){
	UiaState *state;

	state = (UiaState *)user_data;
	state->calls++;
	g_free(state->last_stage);
	state->last_stage = g_strdup(stage);
	if (state->give_up_on_error && matrix_uia_get_errcode(uia) != NULL)
		return NULL;
	if (g_strcmp0(stage, "m.login.password") == 0)
		return matrix_uia_build_password_auth(uia, "@alice:example.org", "hunter2");
	if (g_strcmp0(stage, "m.login.dummy") == 0)
		return matrix_uia_build_dummy_auth(uia);
	return NULL;
}

static JsonNode *
run_uia(
	MatrixHttp *http,
	JsonNode   *body,
	UiaState   *state,
	GError    **error
){
	GAsyncResult *result;
	JsonNode *node;

	result = NULL;
	matrix_uia_request_async(http, "POST", "/_matrix/client/v3/delete_devices", body,
	                         uia_stage_cb, state, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	node = matrix_uia_request_finish(result, error);
	g_object_unref(result);
	return node;
}

#define CHALLENGE \
	"{\"flows\":[{\"stages\":[\"m.login.password\"]},{\"stages\":[\"m.login.email.identity\"]}]," \
	"\"params\":{\"m.login.password\":{}},\"session\":\"S1\"}"

static void
test_uia_flow(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) body = NULL;
	g_autoptr(JsonNode) sent = NULL;
	JsonNode *node;
	JsonObject *auth;
	UiaState state = { 0, FALSE, NULL };

	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	matrix_http_set_access_token(http, "tok");
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/delete_devices", 401, CHALLENGE, NULL, NULL);
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/delete_devices", 200, "{}", NULL, NULL);

	body = json_from_string("{\"devices\":[\"A\",\"B\"]}", NULL);
	node = run_uia(http, body, &state, &error);
	g_assert_no_error(error);
	g_assert_nonnull(node);
	json_node_unref(node);
	g_assert_cmpuint(state.calls, ==, 1);
	g_assert_cmpstr(state.last_stage, ==, "m.login.password");

	/* The caller's body is untouched; the retry carried body + auth. */
	g_assert_cmpstr(json_array_get_string_element(json_object_get_array_member(
		json_node_get_object(body), "devices"), 0), ==, "A");
	g_assert_false(json_object_has_member(json_node_get_object(body), "auth"));
	g_assert_cmpuint(mock_homeserver_count(mock, "/_matrix/client/v3/delete_devices"), ==, 2);
	sent = parse_body(mock_homeserver_last(mock, "/_matrix/client/v3/delete_devices"));
	g_assert_cmpuint(json_array_get_length(json_object_get_array_member(json_node_get_object(sent), "devices")), ==, 2);
	auth = json_object_get_object_member(json_node_get_object(sent), "auth");
	g_assert_cmpstr(json_object_get_string_member(auth, "type"), ==, "m.login.password");
	g_assert_cmpstr(json_object_get_string_member(auth, "session"), ==, "S1");
	g_assert_cmpstr(json_object_get_string_member(auth, "password"), ==, "hunter2");
	g_assert_cmpstr(mock_homeserver_last(mock, "/_matrix/client/v3/delete_devices")->authorization, ==, "Bearer tok");

	g_free(state.last_stage);
	mock_homeserver_free(mock);
}

static void
test_uia_failures(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	JsonNode *node;
	UiaState state = { 0, TRUE, NULL };

	/* Wrong password: the server repeats the challenge with M_FORBIDDEN. */
	mock = mock_homeserver_new();
	http = mock_http_new(mock);
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/delete_devices", 401, CHALLENGE, NULL, NULL);
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/delete_devices", 401,
	                             "{\"flows\":[{\"stages\":[\"m.login.password\"]}],\"session\":\"S1\","
	                             "\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid password\"}", NULL, NULL);
	node = run_uia(http, NULL, &state, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	g_assert_cmpuint(state.calls, ==, 2);
	g_clear_error(&error);
	g_clear_pointer(&state.last_stage, g_free);
	mock_homeserver_free(mock);

	/* No flow we can do. */
	mock = mock_homeserver_new();
	g_clear_object(&http);
	http = mock_http_new(mock);
	state.calls = 0;
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/delete_devices", 401,
	                             "{\"flows\":[{\"stages\":[\"m.login.recaptcha\"]}],\"session\":\"S\"}", NULL, NULL);
	node = run_uia(http, NULL, &state, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_FAILED);
	g_clear_error(&error);
	g_clear_pointer(&state.last_stage, g_free);
	mock_homeserver_free(mock);

	/* A server that never stops challenging is cut off. */
	mock = mock_homeserver_new();
	g_clear_object(&http);
	http = mock_http_new(mock);
	state.calls = 0;
	mock_homeserver_add_response(mock, "POST", "/_matrix/client/v3/delete_devices", 401,
	                             "{\"flows\":[{\"stages\":[\"m.login.dummy\"]}],\"session\":\"S\"}", NULL, NULL);
	node = run_uia(http, NULL, &state, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_assert_cmpuint(state.calls, ==, MATRIX_UIA_MAX_ROUNDS);
	g_clear_error(&error);
	g_clear_pointer(&state.last_stage, g_free);
	mock_homeserver_free(mock);

	/* Malformed challenges. */
	{
		static const gchar * const bad[] = {
			"{\"flows\":[]}", "{\"flows\":\"x\"}", "{\"flows\":[{\"stages\":[1]}]}",
			"{\"flows\":[{\"stages\":[\"a\"]}],\"session\":5}",
			"{\"flows\":[{\"stages\":[\"a\"]}],\"completed\":\"a\"}",
			"{\"flows\":[{\"stages\":[\"a\\nb\"]}]}", NULL
		};
		guint i;

		for (i = 0; bad[i] != NULL; i++)
		{
			g_autoptr(JsonNode) challenge = NULL;
			g_autoptr(GError) parse_error = NULL;

			challenge = json_from_string(bad[i], NULL);
			g_assert_null(matrix_uia_new_from_response(challenge, &parse_error));
			g_assert_error(parse_error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
		}
	}
}

static void
test_uia_next_stage(void)
{
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(MatrixUia) uia = NULL;
	g_autoptr(GError) error = NULL;

	node = json_from_string("{\"flows\":[{\"stages\":[\"m.login.recaptcha\",\"m.login.terms\"]},"
	                        "{\"stages\":[\"m.login.terms\",\"m.login.dummy\"]}],"
	                        "\"completed\":[\"m.login.terms\"],\"session\":\"X\","
	                        "\"params\":{\"m.login.terms\":{\"policies\":{}}}}", NULL);
	uia = matrix_uia_new_from_response(node, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(matrix_uia_get_n_flows(uia), ==, 2);
	g_assert_cmpstr(matrix_uia_get_flow(uia, 1)[1], ==, "m.login.dummy");
	g_assert_cmpstr(matrix_uia_get_completed(uia)[0], ==, "m.login.terms");
	g_assert_cmpstr(matrix_uia_get_session(uia), ==, "X");
	g_assert_nonnull(matrix_uia_get_params(uia, "m.login.terms"));
	g_assert_null(matrix_uia_get_params(uia, "m.login.dummy"));
	/* Flow 0 contains the completed stage: its remaining stage is next. */
	g_assert_cmpstr(matrix_uia_get_next_stage(uia), ==, "m.login.recaptcha");
}

/* ── OAuth 2.0 ───────────────────────────────────────────────────────── */

static void
test_pkce_challenge(void)
{
	g_autofree gchar *challenge = NULL;

	/* RFC 7636 appendix B. */
	challenge = matrix_oidc_compute_code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
	g_assert_cmpstr(challenge, ==, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
}

static void
test_oidc_parse_redirect(void)
{
	g_autoptr(GError) error = NULL;
	g_autofree gchar *code = NULL;

	g_assert_true(matrix_oidc_parse_redirect("http://127.0.0.1:1/cb?code=c0de&state=ST4TE", "ST4TE", &code, &error));
	g_assert_no_error(error);
	g_assert_cmpstr(code, ==, "c0de");
	g_clear_pointer(&code, g_free);

	/* Fragment mode works too. */
	g_assert_true(matrix_oidc_parse_redirect("http://127.0.0.1:1/cb#state=S&code=x", "S", &code, &error));
	g_assert_cmpstr(code, ==, "x");
	g_clear_pointer(&code, g_free);

	/* Mismatched, missing, prefix, longer state: untrusted. */
	g_assert_false(matrix_oidc_parse_redirect("http://127.0.0.1:1/cb?code=c&state=EVIL", "ST4TE", &code, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_assert_false(matrix_oidc_parse_redirect("http://127.0.0.1:1/cb?code=c", "ST4TE", &code, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_assert_false(matrix_oidc_parse_redirect("http://127.0.0.1:1/cb?code=c&state=ST4T", "ST4TE", &code, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_assert_false(matrix_oidc_parse_redirect("http://127.0.0.1:1/cb?code=c&state=ST4TEE", "ST4TE", &code, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);

	/* Errors from the authorization server; missing code; garbage. */
	g_assert_false(matrix_oidc_parse_redirect("http://127.0.0.1:1/cb?error=access_denied&state=S", "S", &code, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_FAILED);
	g_clear_error(&error);
	g_assert_false(matrix_oidc_parse_redirect("http://127.0.0.1:1/cb?state=S", "S", &code, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);
	g_assert_false(matrix_oidc_parse_redirect("not a url", "S", &code, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_assert_null(code);
}

typedef struct
{
	MockHomeserver *mock;
	gchar          *challenge;
	gchar          *device_id;
	gboolean        verifier_ok;
	gboolean        wrong_device;
	guint           token_calls;
} OidcState;

static void
token_handler(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	OidcState *state;
	g_autoptr(GHashTable) form = NULL;
	const gchar *grant;
	const gchar *body;

	state = (OidcState *)user_data;
	state->token_calls++;
	form = g_uri_parse_params(request->body, -1, "&", G_URI_PARAMS_WWW_FORM, NULL);
	g_assert_nonnull(form);
	g_assert_cmpstr(request->content_type, ==, "application/x-www-form-urlencoded");
	g_assert_null(request->authorization);
	g_assert_cmpstr(g_hash_table_lookup(form, "client_id"), ==, "client123");
	grant = g_hash_table_lookup(form, "grant_type");

	if (g_strcmp0(grant, "authorization_code") == 0)
	{
		g_autofree gchar *expected = NULL;

		/* The verifier must hash to the challenge sent in the URL. */
		expected = matrix_oidc_compute_code_challenge(g_hash_table_lookup(form, "code_verifier"));
		state->verifier_ok = g_strcmp0(expected, state->challenge) == 0;
		g_assert_cmpstr(g_hash_table_lookup(form, "code"), ==, "the-code");
		g_assert_cmpstr(g_hash_table_lookup(form, "redirect_uri"), ==, "http://127.0.0.1:9/callback");
		body = "{\"access_token\":\"oat_access\",\"token_type\":\"Bearer\",\"refresh_token\":\"oat_refresh\",\"expires_in\":300}";
	}
	else
	{
		g_assert_cmpstr(grant, ==, "refresh_token");
		g_assert_cmpstr(g_hash_table_lookup(form, "refresh_token"), ==, "oat_refresh");
		body = "{\"access_token\":\"oat_access2\",\"token_type\":\"bearer\",\"expires_in\":600}";
	}
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, body, strlen(body));
}

static void
whoami_handler(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	OidcState *state;
	g_autofree gchar *body = NULL;

	state = (OidcState *)user_data;
	g_assert_cmpstr(request->authorization, ==, "Bearer oat_access");
	body = g_strdup_printf("{\"user_id\":\"@alice:example.org\",\"device_id\":\"%s\"}",
	                       state->wrong_device ? "OTHERDEVICE" : state->device_id);
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, body, strlen(body));
}

static void
setup_oidc_mock(
	MockHomeserver *mock,
	OidcState      *state,
	const gchar    *challenge_methods
){
	g_autofree gchar *metadata = NULL;
	const gchar *base;

	base = mock_homeserver_get_url(mock);
	metadata = g_strdup_printf("{\"issuer\":\"%s/\",\"authorization_endpoint\":\"%s/authorize\","
	                           "\"token_endpoint\":\"%s/token\",\"registration_endpoint\":\"%s/register\","
	                           "\"revocation_endpoint\":\"%s/revoke\",\"account_management_uri\":\"%s/account\","
	                           "\"response_types_supported\":[\"code\"],"
	                           "\"code_challenge_methods_supported\":%s}",
	                           base, base, base, base, base, base, challenge_methods);
	/* Stable endpoint absent: exercises the MSC2965 fallback. */
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata",
	                             200, metadata, NULL, NULL);
	mock_homeserver_add_response(mock, "POST", "/register", 201, "{\"client_id\":\"client123\"}", NULL, NULL);
	mock_homeserver_add_response(mock, "POST", "/revoke", 200, NULL, NULL, NULL);
	mock_homeserver_add_handler(mock, "POST", "/token", token_handler, state);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v3/account/whoami", whoami_handler, state);
}

static gboolean
oidc_discover_and_register(
	MatrixLoginOidc *oidc,
	MatrixHttp      *http,
	GError         **error
){
	GAsyncResult *result;
	gboolean ok;

	result = NULL;
	matrix_login_oidc_discover_async(oidc, http, NULL, mock_store_result, &result);
	mock_await(&result);
	ok = matrix_login_oidc_discover_finish(oidc, result, error);
	g_object_unref(result);
	if (!ok)
		return FALSE;
	result = NULL;
	matrix_login_oidc_register_client_async(oidc, http, NULL, mock_store_result, &result);
	mock_await(&result);
	ok = matrix_login_oidc_register_client_finish(oidc, result, error);
	g_object_unref(result);
	return ok;
}

/* Starts an attempt and returns the URL's parameters. */
static GHashTable *
start_attempt(
	MatrixLoginOidc *oidc,
	OidcState       *state
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *url = NULL;
	g_autoptr(GUri) uri = NULL;
	GHashTable *params;

	url = matrix_login_oidc_build_authorization_url(oidc, NULL, &error);
	g_assert_no_error(error);
	uri = g_uri_parse(url, G_URI_FLAGS_NONE, NULL);
	g_assert_cmpstr(g_uri_get_path(uri), ==, "/authorize");
	params = g_uri_parse_params(g_uri_get_query(uri), -1, "&", G_URI_PARAMS_NONE, NULL);
	g_free(state->challenge);
	g_free(state->device_id);
	state->challenge = g_strdup(g_hash_table_lookup(params, "code_challenge"));
	state->device_id = g_strdup(matrix_login_oidc_get_device_id(oidc));
	return params;
}

static void
test_oidc_full_flow(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixLoginOidc) oidc = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(MatrixSession) fresh = NULL;
	g_autoptr(GHashTable) params = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) registration = NULL;
	g_autofree gchar *scope = NULL;
	g_autofree gchar *redirect = NULL;
	GAsyncResult *result;
	OidcState state = { NULL, NULL, NULL, FALSE, FALSE, 0 };

	mock = mock_homeserver_new();
	state.mock = mock;
	setup_oidc_mock(mock, &state, "[\"plain\",\"S256\"]");
	http = mock_http_new(mock);
	oidc = matrix_login_oidc_new("http://127.0.0.1:9/callback", "lattice", "https://lattice.example");

	g_assert_true(oidc_discover_and_register(oidc, http, &error));
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(mock, "/_matrix/client/v1/auth_metadata"), ==, 1);
	g_assert_cmpstr(matrix_login_oidc_get_client_id(oidc), ==, "client123");
	g_assert_nonnull(matrix_login_oidc_get_account_management_uri(oidc));
	g_assert_true(g_str_has_suffix(matrix_login_oidc_get_issuer(oidc), "/"));
	registration = parse_body(mock_homeserver_last(mock, "/register"));
	g_assert_cmpstr(json_object_get_string_member(json_node_get_object(registration), "token_endpoint_auth_method"),
	                ==, "none");
	g_assert_cmpstr(json_array_get_string_element(json_object_get_array_member(
		json_node_get_object(registration), "redirect_uris"), 0), ==, "http://127.0.0.1/callback");

	/* Authorization URL: PKCE S256, state, nonce, scopes. */
	params = start_attempt(oidc, &state);
	g_assert_cmpstr(g_hash_table_lookup(params, "response_type"), ==, "code");
	g_assert_cmpstr(g_hash_table_lookup(params, "client_id"), ==, "client123");
	g_assert_cmpstr(g_hash_table_lookup(params, "code_challenge_method"), ==, "S256");
	g_assert_cmpstr(g_hash_table_lookup(params, "redirect_uri"), ==, "http://127.0.0.1:9/callback");
	g_assert_cmpuint(strlen(g_hash_table_lookup(params, "code_challenge")), ==, 43);
	g_assert_cmpuint(strlen(g_hash_table_lookup(params, "state")), >=, 22);
	g_assert_nonnull(g_hash_table_lookup(params, "nonce"));
	g_assert_cmpstr(g_hash_table_lookup(params, "state"), !=, g_hash_table_lookup(params, "nonce"));
	scope = g_strconcat("urn:matrix:client:api:* urn:matrix:client:device:", state.device_id, NULL);
	g_assert_cmpstr(g_hash_table_lookup(params, "scope"), ==, scope);
	g_assert_cmpuint(strlen(state.device_id), ==, 10);

	/* Wrong state, wrong redirect URI, refusal: all rejected. */
	g_assert_false(matrix_login_oidc_set_redirect_response(oidc, "http://127.0.0.1:9/callback?code=the-code&state=forged", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	redirect = g_strdup_printf("http://127.0.0.1:9/elsewhere?code=the-code&state=%s",
	                           (const gchar *)g_hash_table_lookup(params, "state"));
	g_assert_false(matrix_login_oidc_set_redirect_response(oidc, redirect, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_free(redirect);

	/* Login before a valid redirect is refused. */
	g_assert_null(run_login(MATRIX_AUTH_FLOW(oidc), http, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	redirect = g_strdup_printf("http://127.0.0.1:9/callback?code=the-code&state=%s",
	                           (const gchar *)g_hash_table_lookup(params, "state"));
	g_assert_true(matrix_login_oidc_set_redirect_response(oidc, redirect, &error));
	g_assert_no_error(error);
	/* The state is single-use. */
	g_assert_false(matrix_login_oidc_set_redirect_response(oidc, redirect, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	/* Code exchange + whoami. */
	session = run_login(MATRIX_AUTH_FLOW(oidc), http, &error);
	g_assert_no_error(error);
	g_assert_true(state.verifier_ok);
	g_assert_cmpstr(matrix_session_get_user_id(session), ==, "@alice:example.org");
	g_assert_cmpstr(matrix_session_get_device_id(session), ==, state.device_id);
	g_assert_cmpstr(matrix_session_get_access_token(session), ==, "oat_access");
	g_assert_cmpstr(matrix_session_get_refresh_token(session), ==, "oat_refresh");
	g_assert_cmpint(matrix_session_get_expires_in_ms(session), ==, 300000);
	g_assert_cmpstr(matrix_session_get_oidc_client_id(session), ==, "client123");
	g_assert_false(matrix_http_has_access_token(http));

	/* The code is single-use. */
	g_assert_null(run_login(MATRIX_AUTH_FLOW(oidc), http, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	/* The token endpoint is pinned in the session at login. */
	{
		g_autofree gchar *token_url = g_strdup_printf("%s/token", mock_homeserver_get_url(mock));

		g_assert_cmpstr(matrix_session_get_oidc_token_endpoint(session), ==, token_url);
	}

	/* Refresh keeps the refresh token when none is rotated in. */
	result = NULL;
	matrix_login_oidc_refresh_async(oidc, http, session, NULL, mock_store_result, &result);
	mock_await(&result);
	fresh = matrix_login_oidc_refresh_finish(oidc, result, &error);
	g_object_unref(result);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_session_get_access_token(fresh), ==, "oat_access2");
	g_assert_cmpstr(matrix_session_get_refresh_token(fresh), ==, "oat_refresh");
	g_assert_cmpint(matrix_session_get_expires_in_ms(fresh), ==, 600000);
	g_assert_cmpstr(matrix_session_get_oidc_token_endpoint(fresh), ==,
	                matrix_session_get_oidc_token_endpoint(session));

	/*
	 * The refresh token never goes to another endpoint: a session pinned
	 * elsewhere is refused before any request, and so is an unpinned
	 * (older) session whose issuer is on another origin.
	 */
	{
		g_autoptr(MatrixSession) moved = matrix_session_copy(session);
		g_autoptr(MatrixSession) legacy = matrix_session_copy(session);
		g_autoptr(MatrixSession) legacy_ok = matrix_session_copy(session);
		g_autoptr(MatrixSession) refreshed = NULL;
		guint before;

		before = mock_homeserver_count(mock, "/token");
		matrix_session_set_oidc_token_endpoint(moved, "https://auth.example.org/token");
		result = NULL;
		matrix_login_oidc_refresh_async(oidc, http, moved, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_null(matrix_login_oidc_refresh_finish(oidc, result, &error));
		g_object_unref(result);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
		g_clear_error(&error);

		matrix_session_set_oidc_token_endpoint(legacy, NULL);
		matrix_session_set_oidc(legacy, "https://auth.example.org/", "client123");
		result = NULL;
		matrix_login_oidc_refresh_async(oidc, http, legacy, NULL, mock_store_result, &result);
		mock_await(&result);
		g_assert_null(matrix_login_oidc_refresh_finish(oidc, result, &error));
		g_object_unref(result);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
		g_clear_error(&error);
		g_assert_cmpuint(mock_homeserver_count(mock, "/token"), ==, before);

		/* An unpinned session on the issuer's origin refreshes, and pins. */
		matrix_session_set_oidc_token_endpoint(legacy_ok, NULL);
		result = NULL;
		matrix_login_oidc_refresh_async(oidc, http, legacy_ok, NULL, mock_store_result, &result);
		mock_await(&result);
		refreshed = matrix_login_oidc_refresh_finish(oidc, result, &error);
		g_object_unref(result);
		g_assert_no_error(error);
		g_assert_cmpstr(matrix_session_get_oidc_token_endpoint(refreshed), ==,
		                matrix_session_get_oidc_token_endpoint(session));
	}

	/* Revocation tolerates the empty RFC 7009 body. */
	result = NULL;
	matrix_login_oidc_revoke_async(oidc, http, "oat_access2", "access_token", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_login_oidc_revoke_finish(oidc, result, &error));
	g_assert_no_error(error);
	g_object_unref(result);

	g_free(state.challenge);
	g_free(state.device_id);
	mock_homeserver_free(mock);
}

static void
test_oidc_negative(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixLoginOidc) oidc = NULL;
	g_autoptr(GHashTable) params = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *redirect = NULL;
	g_autofree gchar *metadata = NULL;
	OidcState state = { NULL, NULL, NULL, FALSE, TRUE, 0 };
	GAsyncResult *result;

	/* No S256: refused. */
	mock = mock_homeserver_new();
	setup_oidc_mock(mock, &state, "[\"plain\"]");
	http = mock_http_new(mock);
	oidc = matrix_login_oidc_new("http://127.0.0.1:9/callback", "lattice", NULL);
	g_assert_false(oidc_discover_and_register(oidc, http, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_assert_null(matrix_login_oidc_build_authorization_url(oidc, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	mock_homeserver_free(mock);
	g_clear_object(&http);
	g_clear_object(&oidc);

	/* Plain-http endpoint on a real host in the metadata: refused. */
	mock = mock_homeserver_new();
	metadata = g_strdup_printf("{\"issuer\":\"%s/\",\"authorization_endpoint\":\"http://auth.example.org/a\","
	                           "\"token_endpoint\":\"%s/token\",\"code_challenge_methods_supported\":[\"S256\"]}",
	                           mock_homeserver_get_url(mock), mock_homeserver_get_url(mock));
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/v1/auth_metadata", 200, metadata, NULL, NULL);
	http = mock_http_new(mock);
	oidc = matrix_login_oidc_new("http://127.0.0.1:9/callback", "lattice", NULL);
	result = NULL;
	matrix_login_oidc_discover_async(oidc, http, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_login_oidc_discover_finish(oidc, result, &error));
	g_object_unref(result);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);
	g_assert_cmpuint(mock_homeserver_count(mock, "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata"), ==, 0);
	mock_homeserver_free(mock);
	g_clear_object(&http);
	g_clear_object(&oidc);

	/* Token bound to a different device than requested: untrusted. */
	mock = mock_homeserver_new();
	state.mock = mock;
	setup_oidc_mock(mock, &state, "[\"S256\"]");
	http = mock_http_new(mock);
	oidc = matrix_login_oidc_new("http://127.0.0.1:9/callback", "lattice", NULL);
	g_assert_true(oidc_discover_and_register(oidc, http, &error));
	params = start_attempt(oidc, &state);
	redirect = g_strdup_printf("http://127.0.0.1:9/callback?code=the-code&state=%s",
	                           (const gchar *)g_hash_table_lookup(params, "state"));
	g_assert_true(matrix_login_oidc_set_redirect_response(oidc, redirect, &error));
	g_assert_null(run_login(MATRIX_AUTH_FLOW(oidc), http, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_assert_true(state.verifier_ok);

	g_free(state.challenge);
	g_free(state.device_id);
	mock_homeserver_free(mock);
}

/* The token endpoint rejects the client. */
static void
token_rejects_client(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	static const gchar body[] = "{\"error\":\"invalid_client\",\"error_description\":\"unknown client\"}";

	soup_server_message_set_status(msg, 401, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, body, strlen(body));
}

static void
test_oidc_registration_reuse(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixLoginOidc) first = NULL;
	g_autoptr(MatrixLoginOidc) second = NULL;
	g_autoptr(GHashTable) params = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *client_id = NULL;
	g_autofree gchar *issuer = NULL;
	g_autofree gchar *redirect = NULL;
	g_autoptr(MatrixSession) session = NULL;
	OidcState state = { NULL, NULL, NULL, FALSE, FALSE, 0 };

	mock = mock_homeserver_new();
	state.mock = mock;
	setup_oidc_mock(mock, &state, "[\"S256\"]");
	http = mock_http_new(mock);

	/* First sign-in: registers, without the loopback port. */
	first = matrix_login_oidc_new("http://127.0.0.1:41000/callback", "lattice", "https://lattice.example");
	g_assert_true(oidc_discover_and_register(first, http, &error));
	g_assert_cmpuint(mock_homeserver_count(mock, "/register"), ==, 1);
	g_assert_true(matrix_login_oidc_get_client_registration(first, &client_id, &issuer));
	g_assert_cmpstr(client_id, ==, "client123");
	g_assert_cmpstr(issuer, ==, matrix_login_oidc_get_issuer(first));

	/* Next sign-in, another port: the registration is reused. */
	second = matrix_login_oidc_new("http://127.0.0.1:42000/callback", "lattice", "https://lattice.example");
	g_assert_false(matrix_login_oidc_set_client_registration(second, "", issuer, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_true(matrix_login_oidc_set_client_registration(second, client_id, issuer, &error));
	g_assert_true(oidc_discover_and_register(second, http, &error));
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(mock, "/register"), ==, 1);
	params = start_attempt(second, &state);
	g_assert_cmpstr(g_hash_table_lookup(params, "client_id"), ==, "client123");
	g_assert_cmpstr(g_hash_table_lookup(params, "redirect_uri"), ==, "http://127.0.0.1:42000/callback");

	/* A registration made with another issuer is not reused. */
	{
		g_autoptr(MatrixLoginOidc) other = NULL;

		other = matrix_login_oidc_new("http://127.0.0.1:43000/callback", "lattice", NULL);
		g_assert_true(matrix_login_oidc_set_client_registration(other, "stale", "https://elsewhere.example/",
		                                                        NULL));
		g_assert_true(oidc_discover_and_register(other, http, &error));
		g_assert_cmpuint(mock_homeserver_count(mock, "/register"), ==, 2);
		g_assert_cmpstr(matrix_login_oidc_get_client_id(other), ==, "client123");
	}

	/* The server no longer knows the client: the registration is
	 * forgotten and the next attempt registers again. */
	mock_homeserver_add_handler(mock, "POST", "/token", token_rejects_client, NULL);
	redirect = g_strdup_printf("http://127.0.0.1:42000/callback?code=the-code&state=%s",
	                           (const gchar *)g_hash_table_lookup(params, "state"));
	g_assert_true(matrix_login_oidc_set_redirect_response(second, redirect, &error));
	session = run_login(MATRIX_AUTH_FLOW(second), http, &error);
	g_assert_null(session);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_clear_error(&error);
	g_assert_false(matrix_login_oidc_get_client_registration(second, NULL, NULL));
	g_assert_null(matrix_login_oidc_get_client_id(second));
	g_assert_true(oidc_discover_and_register(second, http, &error));
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(mock, "/register"), ==, 3);
	g_assert_true(matrix_login_oidc_get_client_registration(second, NULL, NULL));

	g_free(state.challenge);
	g_free(state.device_id);
	mock_homeserver_free(mock);
}

/* A body is one JSON object.  Several values in a row, which any server can
 * send, made json-glib abort the process. */
static void
test_json_one_object(void)
{
	static const gchar *const bad[] = {
		"{}{}", "{}{\"a\":1}", "{} []", "[] {}", "5 {}", "{}5", "{} x", "[]", "5", "null", "{'a':1}", "/* */ {}", "{"
	};
	g_autoptr(JsonNode) good = NULL;
	g_autoptr(GError) error = NULL;
	guint i;

	for (i = 0; i < G_N_ELEMENTS(bad); i++)
	{
		g_assert_null(matrix_json_parse_object(bad[i], strlen(bad[i]), &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
		g_clear_error(&error);
	}
	good = matrix_json_parse_object(" {\"a\":1} \n", 10, &error);
	g_assert_no_error(error);
	g_assert_true(json_node_is_immutable(good));
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/auth/session/json-roundtrip", test_session_json_roundtrip);
	g_test_add_func("/auth/session/json-invalid", test_session_json_invalid);
	g_test_add_func("/auth/session/json-wipe", test_json_wipe);
	g_test_add_func("/auth/json-one-object", test_json_one_object);
	g_test_add_func("/auth/session/login-response-validation", test_login_response_validation);
	g_test_add_func("/auth/password/success", test_password_login_success);
	g_test_add_func("/auth/password/failure", test_password_login_failure);
	g_test_add_func("/auth/token-and-sso", test_token_login_and_sso);
	g_test_add_func("/auth/login-flows-and-logout", test_login_flows_and_logout);
	g_test_add_func("/auth/legacy-refresh", test_legacy_refresh);
	g_test_add_func("/auth/uia/flow", test_uia_flow);
	g_test_add_func("/auth/uia/failures", test_uia_failures);
	g_test_add_func("/auth/uia/next-stage", test_uia_next_stage);
	g_test_add_func("/auth/oidc/pkce-challenge", test_pkce_challenge);
	g_test_add_func("/auth/oidc/parse-redirect", test_oidc_parse_redirect);
	g_test_add_func("/auth/oidc/full-flow", test_oidc_full_flow);
	g_test_add_func("/auth/oidc/registration-reuse", test_oidc_registration_reuse);
	g_test_add_func("/auth/oidc/negative", test_oidc_negative);
	return g_test_run();
}
