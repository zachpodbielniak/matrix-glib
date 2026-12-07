/* matrix-login-token.c - m.login.token and the SSO redirect URL
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * SSO login is: open matrix_sso_get_redirect_url() in a browser, receive
 * the browser on the redirect URL (a loopback listener the caller owns),
 * extract loginToken with matrix_sso_parse_login_token(), then run a
 * MatrixLoginToken.
 */

#include "matrix-glib.h"
#include "auth/matrix-auth-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_LOGIN_TOKEN_LEN (4096)

/**
 * MatrixLoginToken:
 *
 * Login with a short-lived login token (`m.login.token`), as returned to
 * the client's redirect URL at the end of an SSO flow.  The token is
 * wiped when the object is finalised.
 */
struct _MatrixLoginToken
{
	GObject  parent_instance;

	gchar   *token;  /* secret: wiped */
	gchar   *device_id;
	gchar   *device_display_name;
};

static void matrix_login_token_auth_flow_init(MatrixAuthFlowInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixLoginToken, matrix_login_token, G_TYPE_OBJECT,
                              G_IMPLEMENT_INTERFACE(MATRIX_TYPE_AUTH_FLOW,
                                                    matrix_login_token_auth_flow_init))

static void
matrix_login_token_finalize(
	GObject *object
){
	MatrixLoginToken *self;

	self = MATRIX_LOGIN_TOKEN(object);
	matrix_secure_free_string(self->token);
	g_free(self->device_id);
	g_free(self->device_display_name);
	G_OBJECT_CLASS(matrix_login_token_parent_class)->finalize(object);
}

static void
matrix_login_token_class_init(
	MatrixLoginTokenClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_login_token_finalize;
}

static void
matrix_login_token_init(
	MatrixLoginToken *self
){
	(void)self;
}

static const gchar *
token_get_name(
	MatrixAuthFlow *flow
){
	return "m.login.token";
}

static void
token_login_async(
	MatrixAuthFlow     *flow,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixLoginToken *self;
	g_autoptr(JsonBuilder) builder = NULL;

	self = MATRIX_LOGIN_TOKEN(flow);
	if (!matrix_auth_check_text(self->token, MAX_LOGIN_TOKEN_LEN) ||
	    (self->device_id != NULL && !matrix_auth_check_text(self->device_id, 255)))
	{
		g_task_report_new_error(self, callback, user_data, token_login_async,
		                        MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Invalid login token or device id");
		return;
	}

	builder = json_builder_new();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "type");
	json_builder_add_string_value(builder, "m.login.token");
	json_builder_set_member_name(builder, "token");
	json_builder_add_string_value(builder, self->token);
	matrix_auth_add_device_members(builder, self->device_id, self->device_display_name);
	json_builder_end_object(builder);

	matrix_auth_post_login(self, token_login_async, http, json_builder_get_root(builder),
	                       cancellable, callback, user_data);
	json_builder_reset(builder);
}

static MatrixSession *
token_login_finish(
	MatrixAuthFlow *flow,
	GAsyncResult   *result,
	GError        **error
){
	g_return_val_if_fail(g_task_is_valid(result, flow), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
matrix_login_token_auth_flow_init(
	MatrixAuthFlowInterface *iface
){
	iface->get_name = token_get_name;
	iface->login_async = token_login_async;
	iface->login_finish = token_login_finish;
}

/**
 * matrix_login_token_new:
 * @token: the `loginToken` from the SSO redirect (copied)
 *
 * Creates an `m.login.token` flow.
 *
 * Returns: (transfer full): a new #MatrixLoginToken
 */
MatrixLoginToken *
matrix_login_token_new(
	const gchar *token
){
	MatrixLoginToken *self;

	self = g_object_new(MATRIX_TYPE_LOGIN_TOKEN, NULL);
	self->token = g_strdup(token);
	return self;
}

/**
 * matrix_login_token_set_device_display_name:
 * @self: a #MatrixLoginToken
 * @device_display_name: (nullable): the `initial_device_display_name`
 *
 * Sets the display name for a newly created device.
 */
void
matrix_login_token_set_device_display_name(
	MatrixLoginToken *self,
	const gchar      *device_display_name
){
	g_return_if_fail(MATRIX_IS_LOGIN_TOKEN(self));
	g_free(self->device_display_name);
	self->device_display_name = g_strdup(device_display_name);
}

/**
 * matrix_login_token_set_device_id:
 * @self: a #MatrixLoginToken
 * @device_id: (nullable): an existing device id to log in as
 *
 * Reuses an existing device instead of creating a new one.
 */
void
matrix_login_token_set_device_id(
	MatrixLoginToken *self,
	const gchar      *device_id
){
	g_return_if_fail(MATRIX_IS_LOGIN_TOKEN(self));
	g_free(self->device_id);
	self->device_id = g_strdup(device_id);
}

/**
 * matrix_sso_get_redirect_url:
 * @homeserver: the homeserver base URL (https; http only for loopback)
 * @redirect_url: where the homeserver sends the browser back to, usually
 *   a loopback listener owned by the client
 * @idp_id: (nullable): a specific identity provider from the
 *   `m.login.sso` flow's `identity_providers`, or %NULL for the server's
 *   choice
 * @error: return location for a #GError
 *
 * Builds the URL to open in a browser to start SSO login
 * (`/_matrix/client/v3/login/sso/redirect[/{idpId}]?redirectUrl=...`).
 *
 * Returns: (transfer full) (nullable): the URL
 */
gchar *
matrix_sso_get_redirect_url(
	const gchar *homeserver,
	const gchar *redirect_url,
	const gchar *idp_id,
	GError     **error
){
	g_autoptr(GUri) redirect = NULL;
	g_autofree gchar *base = NULL;
	g_autofree gchar *escaped_redirect = NULL;
	gsize len;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!matrix_http_check_url(homeserver, TRUE, error))
		return NULL;
	redirect = redirect_url != NULL ? g_uri_parse(redirect_url, G_URI_FLAGS_NONE, NULL) : NULL;
	if (redirect == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Redirect URL is not an absolute URL");
		return NULL;
	}
	if (idp_id != NULL && !matrix_auth_check_text(idp_id, 255))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Invalid identity provider id");
		return NULL;
	}

	base = g_strdup(homeserver);
	len = strlen(base);
	while (len > 0 && base[len - 1] == '/')
		base[--len] = '\0';
	escaped_redirect = g_uri_escape_string(redirect_url, NULL, FALSE);
	if (idp_id != NULL)
	{
		g_autofree gchar *escaped_idp = NULL;

		escaped_idp = g_uri_escape_string(idp_id, NULL, FALSE);
		return g_strdup_printf("%s/_matrix/client/v3/login/sso/redirect/%s?redirectUrl=%s",
		                       base, escaped_idp, escaped_redirect);
	}
	return g_strdup_printf("%s/_matrix/client/v3/login/sso/redirect?redirectUrl=%s",
	                       base, escaped_redirect);
}

/**
 * matrix_sso_parse_login_token:
 * @callback_url: the URL the browser was redirected to
 * @error: return location for a #GError
 *
 * Extracts the `loginToken` query parameter from the SSO callback.
 *
 * Returns: (transfer full) (nullable): the login token; wipe it with
 *   matrix_secure_free_string()
 */
gchar *
matrix_sso_parse_login_token(
	const gchar *callback_url,
	GError     **error
){
	g_autoptr(GUri) uri = NULL;
	g_autoptr(GHashTable) params = NULL;
	const gchar *token;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	uri = callback_url != NULL ? g_uri_parse(callback_url, G_URI_FLAGS_NONE, NULL) : NULL;
	if (uri == NULL || g_uri_get_query(uri) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "SSO callback URL has no query");
		return NULL;
	}
	params = g_uri_parse_params(g_uri_get_query(uri), -1, "&", G_URI_PARAMS_NONE, NULL);
	token = params != NULL ? g_hash_table_lookup(params, "loginToken") : NULL;
	if (!matrix_auth_check_text(token, MAX_LOGIN_TOKEN_LEN))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "SSO callback URL has no valid loginToken");
		return NULL;
	}
	return g_strdup(token);
}
