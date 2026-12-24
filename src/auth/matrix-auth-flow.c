/* matrix-auth-flow.c - login flow interface and account-level calls
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"
#include "auth/matrix-auth-private.h"

#include <string.h>

#define MAX_LOGIN_FLOWS (64)

/**
 * MatrixAuthFlow:
 *
 * A way of obtaining a #MatrixSession: #MatrixLoginPassword,
 * #MatrixLoginToken or #MatrixLoginOidc.
 */

G_DEFINE_INTERFACE(MatrixAuthFlow, matrix_auth_flow, G_TYPE_OBJECT)

static void
matrix_auth_flow_default_init(
	MatrixAuthFlowInterface *iface
){
	(void)iface;
}

/**
 * matrix_auth_flow_get_name:
 * @self: a #MatrixAuthFlow
 *
 * Gets the flow's login type, e.g. `m.login.password`.
 *
 * Returns: (transfer none): the login type
 */
const gchar *
matrix_auth_flow_get_name(
	MatrixAuthFlow *self
){
	MatrixAuthFlowInterface *iface;

	g_return_val_if_fail(MATRIX_IS_AUTH_FLOW(self), NULL);

	iface = MATRIX_AUTH_FLOW_GET_IFACE(self);
	if (iface->get_name == NULL)
	{
		g_critical("%s does not implement get_name()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return iface->get_name(self);
}

/**
 * matrix_auth_flow_login_async:
 * @self: a #MatrixAuthFlow
 * @http: the #MatrixHttp for the homeserver
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when login completes
 * @user_data: data for @callback
 *
 * Logs in.  The access token of @http is neither used nor changed; apply
 * the resulting session with matrix_http_set_access_token().
 */
void
matrix_auth_flow_login_async(
	MatrixAuthFlow     *self,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixAuthFlowInterface *iface;

	g_return_if_fail(MATRIX_IS_AUTH_FLOW(self));
	g_return_if_fail(MATRIX_IS_HTTP(http));

	iface = MATRIX_AUTH_FLOW_GET_IFACE(self);
	if (iface->login_async == NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_auth_flow_login_async,
		                        MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "%s does not implement login", G_OBJECT_TYPE_NAME(self));
		return;
	}
	iface->login_async(self, http, cancellable, callback, user_data);
}

/**
 * matrix_auth_flow_login_finish:
 * @self: a #MatrixAuthFlow
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_auth_flow_login_async().
 *
 * Returns: (transfer full) (nullable): the new session
 */
MatrixSession *
matrix_auth_flow_login_finish(
	MatrixAuthFlow *self,
	GAsyncResult   *result,
	GError        **error
){
	MatrixAuthFlowInterface *iface;

	g_return_val_if_fail(MATRIX_IS_AUTH_FLOW(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (g_async_result_is_tagged(result, matrix_auth_flow_login_async))
		return g_task_propagate_pointer(G_TASK(result), error);

	iface = MATRIX_AUTH_FLOW_GET_IFACE(self);
	if (iface->login_finish == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement login", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return iface->login_finish(self, result, error);
}

/* ── GET /login ──────────────────────────────────────────────────────── */

static void
on_login_flows(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GPtrArray) types = NULL;
	JsonNode *flows;
	JsonArray *array;
	GError *error;
	guint i;

	task = G_TASK(user_data);
	error = NULL;
	node = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		g_task_return_error(task, error);
		return;
	}

	flows = json_object_get_member(json_node_get_object(node), "flows");
	if (flows == NULL || !JSON_NODE_HOLDS_ARRAY(flows) ||
	    json_array_get_length(json_node_get_array(flows)) > MAX_LOGIN_FLOWS)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "/login response has no valid flows array");
		return;
	}

	/* Keep each distinct, well-formed type once, in server order. */
	array = json_node_get_array(flows);
	types = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i < json_array_get_length(array); i++)
	{
		JsonNode *flow;
		const gchar *type;
		guint j;
		gboolean seen;

		flow = json_array_get_element(array, i);
		if (!JSON_NODE_HOLDS_OBJECT(flow))
			continue;
		type = matrix_json_object_get_string(json_node_get_object(flow), "type");
		if (type == NULL || *type == '\0' || strlen(type) > 255)
			continue;
		seen = FALSE;
		for (j = 0; j < types->len; j++)
			seen = seen || g_strcmp0(g_ptr_array_index(types, j), type) == 0;
		if (!seen)
			g_ptr_array_add(types, g_strdup(type));
	}
	g_ptr_array_add(types, NULL);
	g_task_return_pointer(task, g_ptr_array_free(g_steal_pointer(&types), FALSE),
	                      (GDestroyNotify)g_strfreev);
}

/**
 * matrix_auth_get_login_flows_async:
 * @http: the #MatrixHttp for the homeserver
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the request completes
 * @user_data: data for @callback
 *
 * Lists the login types the homeserver offers (`GET /_matrix/client/v3/login`).
 */
void
matrix_auth_get_login_flows_async(
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_HTTP(http));

	task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_auth_get_login_flows_async);
	matrix_http_request_async(http, "GET", "/_matrix/client/v3/login", NULL, NULL,
	                          MATRIX_HTTP_FLAG_NO_AUTH, cancellable, on_login_flows, task);
}

/**
 * matrix_auth_get_login_flows_finish:
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_auth_get_login_flows_async().
 *
 * Returns: (transfer full) (array zero-terminated=1) (nullable): the
 *   distinct login types, e.g. `m.login.password`, `m.login.sso`
 */
gchar **
matrix_auth_get_login_flows_finish(
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, NULL), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── POST /logout ────────────────────────────────────────────────────── */

static void
on_logout(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) node = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	node = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	/* The token is dead server-side; forget it here too. */
	matrix_http_set_access_token(MATRIX_HTTP(source), NULL);
	g_task_return_boolean(task, TRUE);
}

/**
 * matrix_auth_logout_async:
 * @http: the #MatrixHttp carrying the session's access token
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the request completes
 * @user_data: data for @callback
 *
 * Invalidates the access token and deletes the device
 * (`POST /_matrix/client/v3/logout`).  On success the token is also
 * cleared from @http.
 */
void
matrix_auth_logout_async(
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;
	g_autoptr(JsonNode) body = NULL;

	g_return_if_fail(MATRIX_IS_HTTP(http));

	task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_auth_logout_async);
	if (!matrix_http_has_access_token(http))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Not logged in: no access token");
		g_object_unref(task);
		return;
	}
	body = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(body, json_object_new());
	matrix_http_request_async(http, "POST", "/_matrix/client/v3/logout", NULL, body,
	                          MATRIX_HTTP_FLAG_NONE, cancellable, on_logout, task);
}

/**
 * matrix_auth_logout_finish:
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_auth_logout_async().
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_auth_logout_finish(
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, NULL), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Shared /login plumbing (matrix-auth-private.h) ──────────────────── */

gboolean
matrix_auth_check_text(
	const gchar *text,
	gsize        max_len
){
	const gchar *p;
	gsize len;

	if (text == NULL)
		return FALSE;
	len = strlen(text);
	if (len == 0 || len > max_len || !g_utf8_validate(text, (gssize)len, NULL))
		return FALSE;
	for (p = text; *p != '\0'; p++)
		if ((guchar)*p < 0x20 || (guchar)*p == 0x7f)
			return FALSE;
	return TRUE;
}

void
matrix_auth_add_device_members(
	JsonBuilder *builder,
	const gchar *device_id,
	const gchar *device_display_name
){
	if (device_id != NULL)
	{
		json_builder_set_member_name(builder, "device_id");
		json_builder_add_string_value(builder, device_id);
	}
	if (device_display_name != NULL)
	{
		json_builder_set_member_name(builder, "initial_device_display_name");
		json_builder_add_string_value(builder, device_display_name);
	}
	json_builder_set_member_name(builder, "refresh_token");
	json_builder_add_boolean_value(builder, TRUE);
}

static void
on_post_login(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *node;
	MatrixSession *session;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	node = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	session = matrix_session_new_from_login_response(matrix_http_get_homeserver(MATRIX_HTTP(source)),
	                                                 node, &error);
	matrix_json_node_free_wiped(node);
	if (session == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	g_task_return_pointer(task, session, (GDestroyNotify)matrix_session_free);
}

void
matrix_auth_post_login(
	gpointer            source,
	gpointer            source_tag,
	MatrixHttp         *http,
	JsonNode           *body,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	task = g_task_new(source, cancellable, callback, user_data);
	g_task_set_source_tag(task, source_tag);
	matrix_http_request_async(http, "POST", "/_matrix/client/v3/login", NULL, body,
	                          MATRIX_HTTP_FLAG_NO_AUTH, cancellable, on_post_login, task);
	/* The body was serialised into a wiped buffer; wipe the tree too. */
	matrix_json_node_free_wiped(body);
}

/* ── What a failed request says ──────────────────────────────────────── */

#define TRANSIENT_KEY "matrix-auth-transient"

void
matrix_auth_note_failure_internal(
	GTask        *task,
	const GError *error,
	guint         status
){
	gboolean transient;

	if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		transient = FALSE;
	else if (status == 0)   /* no answer: the network, a proxy, TLS */
		transient = g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_HTTP) || error->domain == G_IO_ERROR;
	else if (status < 400)
		/* cut off while the body came, or answered by something else
		 * (a captive portal's page): a refusal is a 4xx */
		transient = TRUE;
	else
		transient = status == 408 || status == 429 || status >= 500 ||
		            g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED);
	g_object_set_data(G_OBJECT(task), TRANSIENT_KEY, GINT_TO_POINTER(transient));
}

gboolean
matrix_auth_failure_is_transient_internal(
	GAsyncResult *result
){
	return GPOINTER_TO_INT(g_object_get_data(G_OBJECT(result), TRANSIENT_KEY)) != 0;
}
