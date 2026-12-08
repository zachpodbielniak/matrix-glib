/* test-account.c - devices, 3PIDs, password, deactivation, login flows, reports, previews, ACLs, joins, upgrades
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"

#include <string.h>

#define ROOM "!r:example.org"
#define ME   "@alice:example.org"

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
} Fixture;

static void
setup(
	Fixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;

	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	matrix_http_set_max_retries(http, 0);
	f->client = matrix_client_new(http, NULL, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), ME, "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
}

static void
teardown(
	Fixture *f
){
	g_clear_object(&f->client);
	mock_homeserver_free(f->mock);
}

static void
feed(
	Fixture     *f,
	const gchar *json
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

/* A UIA stage function answering m.login.password; counts calls. */
static guint password_stages;

static JsonNode *
password_stage(
	MatrixUia   *uia,
	const gchar *stage,
	gpointer     user_data
){
	if (g_strcmp0(stage, "m.login.password") != 0)
		return NULL;
	password_stages++;
	return matrix_uia_build_password_auth(uia, ME, "old-password");
}

static const gchar uia_challenge[] =
	"{\"flows\":[{\"stages\":[\"m.login.password\"]}],\"params\":{},\"session\":\"sess\"}";

/* ── Devices ─────────────────────────────────────────────────────────── */

static void
test_devices(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GListModel) devices = NULL;
	g_autoptr(MatrixDeviceInfo) first = NULL;
	g_autoptr(MatrixDeviceInfo) second = NULL;
	const gchar *ids[] = { "OLD1", NULL };
	const gchar *bad_ids[] = { "a/b", NULL };
	const gchar *empty[] = { NULL };
	const MockRequest *request;
	guint before;

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/devices", 200,
		"{\"devices\":[{\"device_id\":\"OLD1\",\"display_name\":\"Old phone\",\"last_seen_ts\":10,"
		"\"last_seen_ip\":\"10.0.0.1\"},{\"device_id\":\"NEW\",\"last_seen_ts\":100,"
		"\"org.matrix.msc3852.last_seen_user_agent\":\"lattice\"},{\"device_id\":\"DEV\",\"last_seen_ts\":5},"
		"{\"display_name\":\"no id\"},7]}", NULL, NULL);
	result = NULL;
	matrix_client_get_devices_async(f.client, NULL, mock_store_result, &result);
	mock_await(&result);
	devices = matrix_client_get_devices_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);

	/* Current device first, then most recently seen. */
	g_assert_cmpuint(g_list_model_get_n_items(devices), ==, 3);
	first = g_list_model_get_item(devices, 0);
	second = g_list_model_get_item(devices, 1);
	g_assert_cmpstr(matrix_device_info_get_device_id(first), ==, "DEV");
	g_assert_true(matrix_device_info_is_current(first));
	g_assert_cmpstr(matrix_device_info_get_device_id(second), ==, "NEW");
	g_assert_cmpstr(matrix_device_info_get_last_seen_user_agent(second), ==, "lattice");

	/* Rename. */
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/devices/OLD1", 200, "{}", NULL, NULL);
	matrix_client_rename_device_async(f.client, "OLD1", "Dusty phone", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_rename_device_finish(f.client, result, &error));
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->body, ==, "{\"display_name\":\"Dusty phone\"}");

	/* Delete with UIA: 401 challenge, then success. */
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/delete_devices", 401, uia_challenge, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/delete_devices", 200, "{}", NULL, NULL);
	password_stages = 0;
	matrix_client_delete_devices_async(f.client, ids, password_stage, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_delete_devices_finish(f.client, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpuint(password_stages, ==, 1);
	request = mock_homeserver_last(f.mock, "/_matrix/client/v3/delete_devices");
	g_assert_nonnull(strstr(request->body, "\"devices\":[\"OLD1\"]"));
	g_assert_nonnull(strstr(request->body, "\"session\":\"sess\""));

	/* Negative: no request. */
	before = mock_homeserver_count(f.mock, NULL);
	matrix_client_delete_devices_async(f.client, bad_ids, password_stage, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_delete_devices_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_client_delete_devices_async(f.client, empty, password_stage, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_delete_devices_finish(f.client, result, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_client_rename_device_async(f.client, "", "x", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_rename_device_finish(f.client, result, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);
	teardown(&f);
}

/* ── 3PIDs, password, deactivation ───────────────────────────────────── */

static void
test_3pids(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GListModel) ids = NULL;
	g_autoptr(MatrixThirdPartyId) first = NULL;
	g_autofree gchar *secret = NULL;
	g_autofree gchar *sid = NULL;

	setup(&f);
	secret = matrix_client_generate_client_secret(&error);
	g_assert_no_error(error);
	g_assert_cmpuint(strlen(secret), >=, 40);

	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/account/3pid", 200,
		"{\"threepids\":[{\"medium\":\"email\",\"address\":\"a@example.org\",\"validated_at\":5,\"added_at\":6},"
		"{\"medium\":\"email\"},\"x\"]}", NULL, NULL);
	result = NULL;
	matrix_client_get_3pids_async(f.client, NULL, mock_store_result, &result);
	mock_await(&result);
	ids = matrix_client_get_3pids_finish(f.client, result, &error);
	g_clear_object(&result);
	g_assert_cmpuint(g_list_model_get_n_items(ids), ==, 1);
	first = g_list_model_get_item(ids, 0);
	g_assert_cmpstr(matrix_third_party_id_get_address(first), ==, "a@example.org");
	g_assert_cmpint(matrix_third_party_id_get_validated_at(first), ==, 5);

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/3pid/email/requestToken", 200,
	                             "{\"sid\":\"abc123\"}", NULL, NULL);
	matrix_client_request_email_token_async(f.client, "b@example.org", secret, 1, NULL, NULL, mock_store_result,
	                                        &result);
	mock_await(&result);
	sid = matrix_client_request_email_token_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(sid, ==, "abc123");

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/3pid/add", 401, uia_challenge, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/3pid/add", 200, "{}", NULL, NULL);
	matrix_client_add_3pid_async(f.client, secret, sid, password_stage, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_add_3pid_finish(f.client, result, &error));
	g_clear_object(&result);

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/3pid/delete", 200,
	                             "{\"id_server_unbind_result\":\"success\"}", NULL, NULL);
	matrix_client_delete_3pid_async(f.client, "email", "a@example.org", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_delete_3pid_finish(f.client, result, &error));
	g_clear_object(&result);

	/* Negative: bad secret, bad medium, malformed sid. */
	matrix_client_request_email_token_async(f.client, "b@example.org", "bad secret!", 1, NULL, NULL,
	                                        mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_client_request_email_token_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_client_delete_3pid_async(f.client, "pigeon", "x", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_delete_3pid_finish(f.client, result, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/3pid/email/requestToken", 200,
	                             "{\"sid\":\"a b\"}", NULL, NULL);
	matrix_client_request_email_token_async(f.client, "b@example.org", secret, 2, NULL, NULL, mock_store_result,
	                                        &result);
	mock_await(&result);
	g_assert_null(matrix_client_request_email_token_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_object(&result);
	teardown(&f);
}

static void
test_password_and_deactivate(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	const MockRequest *request;
	guint before;

	setup(&f);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/password", 401, uia_challenge, NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/password", 200, "{}", NULL, NULL);
	result = NULL;
	matrix_client_change_password_async(f.client, "n3w-secret", FALSE, password_stage, NULL, NULL, NULL,
	                                    mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_change_password_finish(f.client, result, &error));
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, "/_matrix/client/v3/account/password");
	g_assert_nonnull(strstr(request->body, "\"new_password\":\"n3w-secret\""));
	g_assert_nonnull(strstr(request->body, "\"logout_devices\":false"));

	/* Deactivation must be confirmed; nothing is sent otherwise. */
	before = mock_homeserver_count(f.mock, NULL);
	matrix_client_deactivate_account_async(f.client, TRUE, FALSE, password_stage, NULL, NULL, NULL, mock_store_result,
	                                       &result);
	mock_await(&result);
	g_assert_false(matrix_client_deactivate_account_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_client_change_password_async(f.client, "", TRUE, password_stage, NULL, NULL, NULL, mock_store_result,
	                                    &result);
	mock_await(&result);
	g_assert_false(matrix_client_change_password_finish(f.client, result, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);

	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/deactivate", 401, uia_challenge, NULL,
	                             NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/deactivate", 200,
	                             "{\"id_server_unbind_result\":\"no-support\"}", NULL, NULL);
	matrix_client_deactivate_account_async(f.client, TRUE, TRUE, password_stage, NULL, NULL, NULL, mock_store_result,
	                                       &result);
	mock_await(&result);
	g_assert_true(matrix_client_deactivate_account_finish(f.client, result, &error));
	g_clear_object(&result);
	g_assert_nonnull(strstr(mock_homeserver_last(f.mock, NULL)->body, "\"erase\":true"));

	/* A failing stage function ends the flow with the server's error. */
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/account/password", 401,
	                             "{\"flows\":[{\"stages\":[\"m.login.sso\"]}],\"session\":\"s2\"}", NULL, NULL);
	matrix_client_change_password_async(f.client, "x", TRUE, password_stage, NULL, NULL, NULL, mock_store_result,
	                                    &result);
	mock_await(&result);
	g_assert_false(matrix_client_change_password_finish(f.client, result, &error));
	g_assert_nonnull(error);
	g_clear_object(&result);
	teardown(&f);
}

/* ── Login flows, reports ────────────────────────────────────────────── */

static void
test_login_flows(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GListModel) idps = NULL;
	g_autoptr(MatrixIdentityProvider) idp = NULL;
	g_auto(GStrv) flows = NULL;

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/login", 200,
		"{\"flows\":[{\"type\":\"m.login.password\"},{\"type\":\"m.login.sso\",\"identity_providers\":["
		"{\"id\":\"oidc-gitlab\",\"name\":\"GitLab\",\"brand\":\"gitlab\",\"icon\":\"mxc://example.org/gl\"},"
		"{\"id\":\"evil\",\"name\":\"Evil\",\"icon\":\"https://tracker.example.com/pixel\"},"
		"{\"name\":\"no id\"}]},{\"type\":\"m.login.token\"},{\"type\":5}]}", NULL, NULL);
	result = NULL;
	matrix_login_flows_fetch_async(matrix_client_get_http(f.client), NULL, mock_store_result, &result);
	mock_await(&result);
	idps = matrix_login_flows_fetch_finish(result, &flows, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpuint(g_strv_length(flows), ==, 3);
	g_assert_cmpuint(g_list_model_get_n_items(idps), ==, 2);
	idp = g_list_model_get_item(idps, 0);
	g_assert_cmpstr(matrix_identity_provider_get_id(idp), ==, "oidc-gitlab");
	g_assert_cmpstr(matrix_identity_provider_get_brand(idp), ==, "gitlab");
	g_assert_cmpstr(matrix_identity_provider_get_icon(idp), ==, "mxc://example.org/gl");
	g_clear_object(&idp);
	idp = g_list_model_get_item(idps, 1);
	g_assert_null(matrix_identity_provider_get_icon(idp));   /* only mxc:// icons */
	/* The login listing is unauthenticated. */
	g_assert_null(mock_homeserver_last(f.mock, "/_matrix/client/v3/login")->authorization);
	teardown(&f);
}

static void
test_reports(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	MatrixRoom *room;

	setup(&f);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":[]}}}}}");
	room = matrix_client_get_room(f.client, ROOM);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/rooms/" ROOM "/report", 200, "{}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/users/@spam:example.org/report", 200, "{}", NULL,
	                             NULL);
	result = NULL;
	matrix_room_report_async(room, "spam room", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_report_finish(room, result, &error));
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->body, ==, "{\"reason\":\"spam room\"}");
	matrix_client_report_user_async(f.client, "@spam:example.org", "spammer", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_report_user_finish(f.client, result, &error));
	g_clear_object(&result);
	matrix_client_report_user_async(f.client, "spam", "x", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_client_report_user_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_object(&result);
	teardown(&f);
}

/* ── Room previews ───────────────────────────────────────────────────── */

static void
test_room_summary(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixRoomPreview) preview = NULL;
	g_autoptr(MatrixRoomPreview) fallback = NULL;
	const gchar *via[] = { "example.org", "other.example", NULL };
	const gchar *bad_via[] = { "not a server", NULL };

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v1/room_summary/#meat:example.org", 200,
		"{\"room_id\":\"!meat:example.org\",\"name\":\"Meat\\u202e\",\"topic\":\"carnivore\","
		"\"num_joined_members\":42,\"join_rule\":\"knock\",\"room_type\":\"m.space\",\"encryption\":"
		"\"m.megolm.v1.aes-sha2\",\"room_version\":\"11\",\"world_readable\":false,\"guest_can_join\":false,"
		"\"membership\":\"invite\",\"avatar_url\":\"javascript:alert(1)\",\"canonical_alias\":\"#meat:example.org\"}",
		NULL, NULL);
	result = NULL;
	matrix_client_get_room_summary_async(f.client, "#meat:example.org", via, NULL, mock_store_result, &result);
	mock_await(&result);
	preview = matrix_client_get_room_summary_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->query, ==, "via=example.org&via=other.example");
	g_assert_cmpstr(matrix_room_preview_get_room_id(preview), ==, "!meat:example.org");
	g_assert_cmpstr(matrix_room_preview_get_name(preview), ==, "Meat");          /* bidi override stripped */
	g_assert_cmpuint(matrix_room_preview_get_num_joined_members(preview), ==, 42);
	g_assert_cmpint(matrix_room_preview_get_join_rule(preview), ==, MATRIX_JOIN_RULE_KNOCK);
	g_assert_true(matrix_room_preview_is_encrypted(preview));
	g_assert_cmpint(matrix_room_preview_get_membership(preview), ==, MATRIX_MEMBERSHIP_INVITE);
	g_assert_null(matrix_room_preview_get_avatar_url(preview));
	g_assert_cmpstr(matrix_room_preview_get_room_type(preview), ==, "m.space");

	/* Older server: the stable path is unrecognized, the unstable one
	 * answers (with its prefixed fields). */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/unstable/im.nheko.summary/summary/!old:example.org",
	                             200, "{\"room_id\":\"!old:example.org\",\"im.nheko.summary.room_version\":\"10\","
	                             "\"im.nheko.summary.encryption\":\"m.megolm.v1.aes-sha2\",\"num_joined_members\":1}",
	                             NULL, NULL);
	matrix_client_get_room_summary_async(f.client, "!old:example.org", NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	fallback = matrix_client_get_room_summary_finish(f.client, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(matrix_room_preview_get_room_version(fallback), ==, "10");
	g_assert_true(matrix_room_preview_is_encrypted(fallback));

	/* Negative: bad target or via; a response without room id. */
	matrix_client_get_room_summary_async(f.client, "meat", NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_client_get_room_summary_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_client_get_room_summary_async(f.client, "#meat:example.org", bad_via, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_client_get_room_summary_finish(f.client, result, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v1/room_summary/!x:example.org", 200,
	                             "{\"name\":\"no id\"}", NULL, NULL);
	matrix_client_get_room_summary_async(f.client, "!x:example.org", NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_client_get_room_summary_finish(f.client, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_object(&result);
	teardown(&f);
}

/* ── ACLs, restricted joins, upgrades ────────────────────────────────── */

#define STATE(type, key, id, content) \
	"{\"type\":\"" type "\",\"state_key\":\"" key "\",\"event_id\":\"" id "\",\"sender\":\"" ME "\"," \
	"\"origin_server_ts\":1,\"content\":" content "}"

static void
test_server_acl(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_auto(GStrv) allow = NULL;
	g_auto(GStrv) deny = NULL;
	gboolean ip;
	MatrixRoom *room;
	const gchar *allow_all[] = { "*", NULL };
	const gchar *deny_mine[] = { "*.org", NULL };
	const gchar *deny_evil[] = { "evil.example", "*.evil.example", NULL };
	const gchar *bad[] = { "has space", NULL };
	guint before;

	setup(&f);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	         STATE("m.room.create", "", "$c", "{\"room_version\":\"11\"}") ","
	         STATE("m.room.power_levels", "", "$pl", "{\"users\":{\"" ME "\":100}}") "]},"
	         "\"timeline\":{\"events\":[]}}}}}");
	room = matrix_client_get_room(f.client, ROOM);
	g_assert_false(matrix_room_get_server_acl(room, NULL, NULL, NULL));
	g_assert_true(matrix_room_is_server_allowed(room, "anything.example"));

	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         STATE("m.room.server_acl", "", "$acl", "{\"allow\":[\"*\",42],\"deny\":[\"*.evil.example\","
	               "\"Evil.Example\"],\"allow_ip_literals\":false}") "]}}}}}");
	g_assert_true(matrix_room_get_server_acl(room, &allow, &deny, &ip));
	g_assert_cmpuint(g_strv_length(allow), ==, 1);
	g_assert_cmpuint(g_strv_length(deny), ==, 2);
	g_assert_false(ip);
	g_assert_true(matrix_room_is_server_allowed(room, "example.org:8448"));
	g_assert_false(matrix_room_is_server_allowed(room, "evil.example"));        /* case-insensitive */
	g_assert_false(matrix_room_is_server_allowed(room, "a.evil.example"));
	g_assert_false(matrix_room_is_server_allowed(room, "1.2.3.4"));
	g_assert_false(matrix_room_is_server_allowed(room, "[::1]:8448"));
	g_assert_false(matrix_room_is_server_allowed(room, "bad name"));

	/* Setting: an ACL that locks out our own server is refused. */
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/state/*", 200,
	                             "{\"event_id\":\"$new\"}", NULL, NULL);
	before = mock_homeserver_count(f.mock, NULL);
	result = NULL;
	matrix_room_set_server_acl_async(room, allow_all, deny_mine, FALSE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_set_server_acl_finish(room, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_room_set_server_acl_async(room, NULL, NULL, TRUE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_set_server_acl_finish(room, result, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_room_set_server_acl_async(room, allow_all, bad, TRUE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_set_server_acl_finish(room, result, &error));
	g_clear_error(&error);
	g_clear_object(&result);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);
	matrix_room_set_server_acl_async(room, allow_all, deny_evil, FALSE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_set_server_acl_finish(room, result, &error));
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->path, ==,
	                "/_matrix/client/v3/rooms/" ROOM "/state/m.room.server_acl/");
	teardown(&f);
}

static void
test_restricted_join(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_auto(GStrv) allow = NULL;
	MatrixRoom *room;
	const gchar *spaces[] = { "!space:example.org", NULL };
	const gchar *bad[] = { "space", NULL };

	setup(&f);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	         STATE("m.room.create", "", "$c", "{\"room_version\":\"9\"}") ","
	         STATE("m.room.join_rules", "", "$jr", "{\"join_rule\":\"restricted\",\"allow\":["
	               "{\"type\":\"m.room_membership\",\"room_id\":\"!space:example.org\"},"
	               "{\"type\":\"m.future\",\"room_id\":\"!x:example.org\"},"
	               "{\"type\":\"m.room_membership\",\"room_id\":\"bad\"}]}") "]},"
	         "\"timeline\":{\"events\":[]}}}}}");
	room = matrix_client_get_room(f.client, ROOM);
	g_assert_cmpint(matrix_room_get_join_rule(room), ==, MATRIX_JOIN_RULE_RESTRICTED);
	allow = matrix_room_get_join_rule_allow_rooms(room);
	g_assert_cmpuint(g_strv_length(allow), ==, 1);
	g_assert_cmpstr(allow[0], ==, "!space:example.org");

	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/state/*", 200,
	                             "{\"event_id\":\"$new\"}", NULL, NULL);
	result = NULL;
	matrix_room_set_restricted_join_rule_async(room, spaces, FALSE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_set_restricted_join_rule_finish(room, result, &error));
	g_clear_object(&result);
	g_assert_nonnull(strstr(mock_homeserver_last(f.mock, NULL)->body, "\"join_rule\":\"restricted\""));

	/* knock_restricted needs room v10; bad ids refused. */
	matrix_room_set_restricted_join_rule_async(room, spaces, TRUE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_set_restricted_join_rule_finish(room, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_room_set_restricted_join_rule_async(room, bad, FALSE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_set_restricted_join_rule_finish(room, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_object(&result);
	teardown(&f);
}

static void
test_upgrade_links(void)
{
	Fixture f;
	MatrixRoom *old_room;
	MatrixRoom *new_room;
	MatrixRoom *impostor;

	setup(&f);
	feed(&f, "{\"rooms\":{\"join\":{"
	         "\"!old:example.org\":{\"state\":{\"events\":["
	          STATE("m.room.create", "", "$c1", "{\"room_version\":\"10\"}") ","
	          STATE("m.room.tombstone", "", "$t", "{\"replacement_room\":\"!new:example.org\",\"body\":\"up\"}")
	          "]},\"timeline\":{\"events\":[]}},"
	         "\"!new:example.org\":{\"state\":{\"events\":["
	          STATE("m.room.create", "", "$c2", "{\"room_version\":\"11\",\"predecessor\":{\"room_id\":"
	                "\"!old:example.org\",\"event_id\":\"$t\"}}") "]},\"timeline\":{\"events\":[]}},"
	         "\"!impostor:example.org\":{\"state\":{\"events\":["
	          STATE("m.room.create", "", "$c3", "{\"room_version\":\"11\",\"predecessor\":{\"room_id\":"
	                "\"!old:example.org\"}}") "]},\"timeline\":{\"events\":[]}}}}}");
	old_room = matrix_client_get_room(f.client, "!old:example.org");
	new_room = matrix_client_get_room(f.client, "!new:example.org");
	impostor = matrix_client_get_room(f.client, "!impostor:example.org");
	g_assert_true(matrix_room_get_successor_room(old_room) == new_room);
	g_assert_true(matrix_room_get_predecessor_room(new_room) == old_room);
	g_assert_cmpstr(matrix_room_get_predecessor_id(impostor), ==, "!old:example.org");
	/* The impostor claims the old room, which did not tombstone to it. */
	g_assert_null(matrix_room_get_predecessor_room(impostor));
	g_assert_null(matrix_room_get_successor_room(new_room));
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/account/devices", test_devices);
	g_test_add_func("/account/3pids", test_3pids);
	g_test_add_func("/account/password-and-deactivate", test_password_and_deactivate);
	g_test_add_func("/account/login-flows", test_login_flows);
	g_test_add_func("/account/reports", test_reports);
	g_test_add_func("/rooms/summary", test_room_summary);
	g_test_add_func("/rooms/server-acl", test_server_acl);
	g_test_add_func("/rooms/restricted-join", test_restricted_join);
	g_test_add_func("/rooms/upgrade-links", test_upgrade_links);
	return g_test_run();
}
