/* matrix-session.c - an authenticated session (tokens and identity)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A MatrixSession holds the access and refresh tokens, so every path
 * that frees or replaces one wipes it, and the JSON form (for a secret
 * store) is a wipe-on-free GBytes.
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"
#include "auth/matrix-auth-private.h"

#include <string.h>

#define SESSION_FORMAT_VERSION (1)
#define MAX_TOKEN_LEN          (8192)
#define MAX_ID_LEN             (255)
#define MAX_SESSION_JSON       (64 * 1024)
#define MAX_URL_LEN            (2048)

/**
 * MatrixSession:
 *
 * The identity and credentials of one logged-in device: homeserver,
 * user id, device id, access token, optional refresh token and expiry,
 * and for OAuth 2.0 sessions the issuer and client id needed to refresh.
 * Freeing or copying never leaves an unwiped token behind.
 */
struct _MatrixSession
{
	gchar  *homeserver;
	gchar  *user_id;
	gchar  *device_id;
	gchar  *access_token;
	gchar  *refresh_token;
	gint64  expires_in_ms;
	gchar  *oidc_issuer;
	gchar  *oidc_client_id;
	gchar  *oidc_token_endpoint;   /* pinned at login; NULL for older sessions */
};

G_DEFINE_BOXED_TYPE(MatrixSession, matrix_session, matrix_session_copy, matrix_session_free)

/**
 * matrix_session_new:
 * @homeserver: the homeserver base URL
 * @user_id: the fully-qualified user id
 * @device_id: the device id
 * @access_token: the access token
 *
 * Creates a session from known values.  Data from the network goes
 * through matrix_session_new_from_login_response() or
 * matrix_session_new_from_json() instead, which validate it.
 *
 * Returns: (transfer full): a new #MatrixSession
 */
MatrixSession *
matrix_session_new(
	const gchar *homeserver,
	const gchar *user_id,
	const gchar *device_id,
	const gchar *access_token
){
	MatrixSession *self;

	g_return_val_if_fail(homeserver != NULL, NULL);
	g_return_val_if_fail(user_id != NULL, NULL);
	g_return_val_if_fail(device_id != NULL, NULL);
	g_return_val_if_fail(access_token != NULL, NULL);

	self = g_new0(MatrixSession, 1);
	self->homeserver = g_strdup(homeserver);
	self->user_id = g_strdup(user_id);
	self->device_id = g_strdup(device_id);
	self->access_token = g_strdup(access_token);
	self->expires_in_ms = -1;
	return self;
}

/**
 * matrix_session_copy:
 * @self: a #MatrixSession
 *
 * Deep-copies @self, tokens included.
 *
 * Returns: (transfer full): a copy
 */
MatrixSession *
matrix_session_copy(
	const MatrixSession *self
){
	MatrixSession *copy;

	g_return_val_if_fail(self != NULL, NULL);

	copy = matrix_session_new(self->homeserver, self->user_id, self->device_id, self->access_token);
	copy->refresh_token = g_strdup(self->refresh_token);
	copy->expires_in_ms = self->expires_in_ms;
	copy->oidc_issuer = g_strdup(self->oidc_issuer);
	copy->oidc_client_id = g_strdup(self->oidc_client_id);
	copy->oidc_token_endpoint = g_strdup(self->oidc_token_endpoint);
	return copy;
}

/**
 * matrix_session_free:
 * @self: (nullable) (transfer full): a #MatrixSession
 *
 * Wipes the tokens and frees @self.
 */
void
matrix_session_free(
	MatrixSession *self
){
	if (self == NULL)
		return;
	g_free(self->homeserver);
	g_free(self->user_id);
	g_free(self->device_id);
	matrix_secure_free_string(self->access_token);
	matrix_secure_free_string(self->refresh_token);
	g_free(self->oidc_issuer);
	g_free(self->oidc_client_id);
	g_free(self->oidc_token_endpoint);
	matrix_secure_wipe(self, sizeof(*self));
	g_free(self);
}

/**
 * matrix_session_get_homeserver:
 * @self: a #MatrixSession
 *
 * Gets the homeserver base URL.
 *
 * Returns: (transfer none): the homeserver URL
 */
const gchar *
matrix_session_get_homeserver(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->homeserver;
}

/**
 * matrix_session_get_user_id:
 * @self: a #MatrixSession
 *
 * Gets the user id.
 *
 * Returns: (transfer none): the user id
 */
const gchar *
matrix_session_get_user_id(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->user_id;
}

/**
 * matrix_session_get_device_id:
 * @self: a #MatrixSession
 *
 * Gets the device id.
 *
 * Returns: (transfer none): the device id
 */
const gchar *
matrix_session_get_device_id(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->device_id;
}

/**
 * matrix_session_get_access_token:
 * @self: a #MatrixSession
 *
 * Gets the access token.  Treat it as a secret: never log it.
 *
 * Returns: (transfer none): the access token
 */
const gchar *
matrix_session_get_access_token(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->access_token;
}

/**
 * matrix_session_set_access_token:
 * @self: a #MatrixSession
 * @access_token: the new access token
 *
 * Replaces the access token; the old one is wiped.
 */
void
matrix_session_set_access_token(
	MatrixSession *self,
	const gchar   *access_token
){
	g_return_if_fail(self != NULL);
	g_return_if_fail(access_token != NULL);

	matrix_secure_free_string(self->access_token);
	self->access_token = g_strdup(access_token);
}

/**
 * matrix_session_get_refresh_token:
 * @self: a #MatrixSession
 *
 * Gets the refresh token, if the server issued one.
 *
 * Returns: (transfer none) (nullable): the refresh token
 */
const gchar *
matrix_session_get_refresh_token(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->refresh_token;
}

/**
 * matrix_session_set_refresh_token:
 * @self: a #MatrixSession
 * @refresh_token: (nullable): the new refresh token
 *
 * Replaces the refresh token; the old one is wiped.
 */
void
matrix_session_set_refresh_token(
	MatrixSession *self,
	const gchar   *refresh_token
){
	g_return_if_fail(self != NULL);

	matrix_secure_free_string(self->refresh_token);
	self->refresh_token = g_strdup(refresh_token);
}

/**
 * matrix_session_get_expires_in_ms:
 * @self: a #MatrixSession
 *
 * Gets the access token lifetime the server announced when it was
 * issued, in milliseconds.
 *
 * Returns: the lifetime, or -1 if the token does not expire
 */
gint64
matrix_session_get_expires_in_ms(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->expires_in_ms;
}

/**
 * matrix_session_set_expires_in_ms:
 * @self: a #MatrixSession
 * @expires_in_ms: the lifetime in milliseconds, or -1 for none
 *
 * Sets the access token lifetime.
 */
void
matrix_session_set_expires_in_ms(
	MatrixSession *self,
	gint64         expires_in_ms
){
	g_return_if_fail(self != NULL);
	self->expires_in_ms = expires_in_ms < 0 ? -1 : expires_in_ms;
}

/**
 * matrix_session_get_oidc_issuer:
 * @self: a #MatrixSession
 *
 * Gets the OAuth 2.0 issuer for sessions created by #MatrixLoginOidc.
 *
 * Returns: (transfer none) (nullable): the issuer
 */
const gchar *
matrix_session_get_oidc_issuer(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->oidc_issuer;
}

/**
 * matrix_session_get_oidc_client_id:
 * @self: a #MatrixSession
 *
 * Gets the OAuth 2.0 client id for sessions created by #MatrixLoginOidc.
 *
 * Returns: (transfer none) (nullable): the client id
 */
const gchar *
matrix_session_get_oidc_client_id(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->oidc_client_id;
}

/**
 * matrix_session_set_oidc:
 * @self: a #MatrixSession
 * @issuer: (nullable): the OAuth 2.0 issuer
 * @client_id: (nullable): the registered client id
 *
 * Records the OAuth 2.0 issuer and client id needed to refresh or revoke
 * this session's tokens.
 */
void
matrix_session_set_oidc(
	MatrixSession *self,
	const gchar   *issuer,
	const gchar   *client_id
){
	g_return_if_fail(self != NULL);

	g_free(self->oidc_issuer);
	g_free(self->oidc_client_id);
	self->oidc_issuer = g_strdup(issuer);
	self->oidc_client_id = g_strdup(client_id);
}

/**
 * matrix_session_get_oidc_token_endpoint:
 * @self: a #MatrixSession
 *
 * Gets the OAuth 2.0 token endpoint this session's refresh token was
 * issued for, pinned when #MatrixLoginOidc created the session.  A
 * refresh is refused when the homeserver's metadata later names another
 * endpoint, so a hostile or compromised homeserver cannot redirect the
 * refresh token.  Sessions saved before the endpoint was pinned have
 * none; their first refresh accepts only an endpoint on the issuer's
 * origin and pins it.
 *
 * Returns: (transfer none) (nullable): the pinned token endpoint
 */
const gchar *
matrix_session_get_oidc_token_endpoint(
	const MatrixSession *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->oidc_token_endpoint;
}

/**
 * matrix_session_set_oidc_token_endpoint:
 * @self: a #MatrixSession
 * @token_endpoint: (nullable): the OAuth 2.0 token endpoint
 *
 * Pins the token endpoint the refresh token may be sent to (see
 * matrix_session_get_oidc_token_endpoint()).  #MatrixLoginOidc does this
 * itself; applications only need it to build sessions by hand.
 */
void
matrix_session_set_oidc_token_endpoint(
	MatrixSession *self,
	const gchar   *token_endpoint
){
	g_return_if_fail(self != NULL);

	g_free(self->oidc_token_endpoint);
	self->oidc_token_endpoint = g_strdup(token_endpoint);
}

/* Bounded, control-character-free string member, or NULL. */
static const gchar *
get_bounded_string(
	JsonObject  *object,
	const gchar *member,
	gsize        max_len
){
	const gchar *value;
	const gchar *p;
	gsize len;

	value = matrix_json_object_get_string(object, member);
	if (value == NULL)
		return NULL;
	len = strlen(value);
	if (len == 0 || len > max_len)
		return NULL;
	for (p = value; *p != '\0'; p++)
		if ((guchar)*p < 0x20 || (guchar)*p == 0x7f)
			return NULL;
	return value;
}

/**
 * matrix_session_new_from_login_response:
 * @homeserver: the homeserver base URL the response came from
 * @response: the body of a `/login` (or OAuth token + whoami) response
 * @error: return location for a #GError
 *
 * Validates a login response and builds a session from it: `user_id` must
 * be a valid user id, `access_token` and `device_id` non-empty bounded
 * strings, `refresh_token` (optional) a bounded string and
 * `expires_in_ms` (optional) a non-negative integer.  Anything else fails
 * with %MATRIX_ERROR_PROTOCOL.
 *
 * Returns: (transfer full) (nullable): a new #MatrixSession
 */
MatrixSession *
matrix_session_new_from_login_response(
	const gchar *homeserver,
	JsonNode    *response,
	GError     **error
){
	MatrixSession *self;
	JsonObject *object;
	const gchar *user_id;
	const gchar *device_id;
	const gchar *access_token;
	const gchar *refresh_token;
	gint64 expires;

	g_return_val_if_fail(homeserver != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (response == NULL || !JSON_NODE_HOLDS_OBJECT(response))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Login response is not a JSON object");
		return NULL;
	}
	object = json_node_get_object(response);

	user_id = matrix_json_object_get_string(object, "user_id");
	if (!matrix_is_valid_user_id(user_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Login response has no valid user_id");
		return NULL;
	}
	device_id = get_bounded_string(object, "device_id", MAX_ID_LEN);
	access_token = get_bounded_string(object, "access_token", MAX_TOKEN_LEN);
	if (device_id == NULL || access_token == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Login response lacks a valid device_id or access_token");
		return NULL;
	}
	refresh_token = NULL;
	if (json_object_has_member(object, "refresh_token"))
	{
		refresh_token = get_bounded_string(object, "refresh_token", MAX_TOKEN_LEN);
		if (refresh_token == NULL)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                    "Login response has an invalid refresh_token");
			return NULL;
		}
	}
	expires = -1;
	if (json_object_has_member(object, "expires_in_ms") &&
	    (!matrix_json_object_get_int(object, "expires_in_ms", &expires) || expires < 0))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Login response has an invalid expires_in_ms");
		return NULL;
	}

	self = matrix_session_new(homeserver, user_id, device_id, access_token);
	self->refresh_token = g_strdup(refresh_token);
	self->expires_in_ms = expires;
	return self;
}

/**
 * matrix_session_to_json:
 * @self: a #MatrixSession
 *
 * Serialises the session (tokens included) for a secret store such as
 * #MatrixSecretStore.  The result is a wipe-on-free #GBytes; never write
 * it anywhere unencrypted.
 *
 * Returns: (transfer full): the JSON document
 */
GBytes *
matrix_session_to_json(
	const MatrixSession *self
){
	g_autoptr(JsonBuilder) builder = NULL;
	JsonNode *root;
	GBytes *bytes;

	g_return_val_if_fail(self != NULL, NULL);

	builder = json_builder_new_immutable();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "version");
	json_builder_add_int_value(builder, SESSION_FORMAT_VERSION);
	json_builder_set_member_name(builder, "homeserver");
	json_builder_add_string_value(builder, self->homeserver);
	json_builder_set_member_name(builder, "user_id");
	json_builder_add_string_value(builder, self->user_id);
	json_builder_set_member_name(builder, "device_id");
	json_builder_add_string_value(builder, self->device_id);
	json_builder_set_member_name(builder, "access_token");
	json_builder_add_string_value(builder, self->access_token);
	if (self->refresh_token != NULL)
	{
		json_builder_set_member_name(builder, "refresh_token");
		json_builder_add_string_value(builder, self->refresh_token);
	}
	if (self->expires_in_ms >= 0)
	{
		json_builder_set_member_name(builder, "expires_in_ms");
		json_builder_add_int_value(builder, self->expires_in_ms);
	}
	if (self->oidc_issuer != NULL)
	{
		json_builder_set_member_name(builder, "oidc_issuer");
		json_builder_add_string_value(builder, self->oidc_issuer);
	}
	if (self->oidc_client_id != NULL)
	{
		json_builder_set_member_name(builder, "oidc_client_id");
		json_builder_add_string_value(builder, self->oidc_client_id);
	}
	if (self->oidc_token_endpoint != NULL)
	{
		json_builder_set_member_name(builder, "oidc_token_endpoint");
		json_builder_add_string_value(builder, self->oidc_token_endpoint);
	}
	json_builder_end_object(builder);

	root = json_builder_get_root(builder);
	bytes = matrix_json_to_secure_bytes(root);
	matrix_json_node_free_wiped(root);
	return bytes;
}

/**
 * matrix_session_new_from_json:
 * @json: a document produced by matrix_session_to_json()
 * @error: return location for a #GError
 *
 * Restores a session.  The document is validated as strictly as a login
 * response; a wrong version or malformed field fails with
 * %MATRIX_ERROR_DECODE.
 *
 * Returns: (transfer full) (nullable): the session
 */
MatrixSession *
matrix_session_new_from_json(
	GBytes  *json,
	GError **error
){
	g_autoptr(GError) local_error = NULL;
	JsonNode *root;
	JsonObject *object;
	MatrixSession *self;
	const gchar *homeserver;
	const gchar *issuer;
	const gchar *client_id;
	const gchar *token_endpoint;
	gint64 version;
	gsize len;
	gconstpointer data;

	g_return_val_if_fail(json != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	data = g_bytes_get_data(json, &len);
	if (len > MAX_SESSION_JSON)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		                    "Stored session is too large");
		return NULL;
	}
	root = matrix_json_parse_object(data, len, &local_error);
	if (root == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
		                    "Stored session is not a JSON object");
		return NULL;
	}
	object = json_node_get_object(root);

	homeserver = matrix_json_object_get_string(object, "homeserver");
	if (!matrix_json_object_get_int(object, "version", &version) || version != SESSION_FORMAT_VERSION ||
	    homeserver == NULL || !matrix_http_check_url(homeserver, TRUE, NULL))
	{
		matrix_json_node_free_wiped(root);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
		                    "Stored session has an unsupported version or invalid homeserver");
		return NULL;
	}

	self = matrix_session_new_from_login_response(homeserver, root, &local_error);
	if (self == NULL)
	{
		matrix_json_node_free_wiped(root);
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Stored session is invalid: %s",
		            local_error->message);
		return NULL;
	}

	issuer = matrix_json_object_get_string(object, "oidc_issuer");
	client_id = matrix_json_object_get_string(object, "oidc_client_id");
	matrix_session_set_oidc(self, issuer, client_id);
	/* A pinned endpoint must be a valid URL; absent (older sessions) is
	 * fine, the first refresh pins one on the issuer's origin. */
	token_endpoint = matrix_json_object_get_string(object, "oidc_token_endpoint");
	if (json_object_has_member(object, "oidc_token_endpoint") &&
	    (token_endpoint == NULL || strlen(token_endpoint) > MAX_URL_LEN ||
	     !matrix_http_check_url(token_endpoint, TRUE, NULL)))
	{
		matrix_session_free(self);
		matrix_json_node_free_wiped(root);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
		                    "Stored session has an invalid OAuth 2.0 token endpoint");
		return NULL;
	}
	matrix_session_set_oidc_token_endpoint(self, token_endpoint);
	matrix_json_node_free_wiped(root);
	return self;
}

/* ── Legacy (non-OAuth) refresh: POST /_matrix/client/v3/refresh ────── */

static void
on_refreshed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *node;
	JsonObject *object;
	MatrixSession *fresh;
	const gchar *access_token;
	const gchar *refresh_token;
	gint64 expires;
	GError *error;
	guint status;

	task = G_TASK(user_data);
	error = NULL;
	node = matrix_http_request_finish(MATRIX_HTTP(source), result, &status, &error);
	if (node == NULL)
	{
		matrix_auth_note_failure_internal(task, error, status);
		g_task_return_error(task, error);
		return;
	}

	object = json_node_get_object(node);
	access_token = get_bounded_string(object, "access_token", MAX_TOKEN_LEN);
	refresh_token = get_bounded_string(object, "refresh_token", MAX_TOKEN_LEN);
	expires = -1;
	if (access_token == NULL ||
	    (json_object_has_member(object, "refresh_token") && refresh_token == NULL) ||
	    (json_object_has_member(object, "expires_in_ms") &&
	     (!matrix_json_object_get_int(object, "expires_in_ms", &expires) || expires < 0)))
	{
		matrix_json_node_free_wiped(node);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "Refresh response is malformed");
		return;
	}

	/* The new refresh token replaces the old one; absent means keep. */
	fresh = matrix_session_copy(g_task_get_task_data(task));
	matrix_session_set_access_token(fresh, access_token);
	if (refresh_token != NULL)
		matrix_session_set_refresh_token(fresh, refresh_token);
	fresh->expires_in_ms = expires;
	matrix_json_node_free_wiped(node);
	g_task_return_pointer(task, fresh, (GDestroyNotify)matrix_session_free);
}

/**
 * matrix_session_refresh_async:
 * @self: a #MatrixSession with a refresh token
 * @http: the #MatrixHttp for the session's homeserver
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the refresh completes
 * @user_data: data for @callback
 *
 * Exchanges the refresh token for a new access token with
 * `POST /_matrix/client/v3/refresh` (sessions from `/login`; OAuth 2.0
 * sessions use matrix_login_oidc_refresh_async()).  @self is not
 * modified; the result is a new session.  Typically run from a
 * #MatrixHttp::token-invalid handler on soft logout.
 */
void
matrix_session_refresh_async(
	const MatrixSession *self,
	MatrixHttp          *http,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	g_autoptr(JsonBuilder) builder = NULL;
	JsonNode *body;

	g_return_if_fail(self != NULL);
	g_return_if_fail(MATRIX_IS_HTTP(http));

	task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_session_refresh_async);
	g_task_set_task_data(task, matrix_session_copy(self), (GDestroyNotify)matrix_session_free);

	if (self->refresh_token == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Session has no refresh token");
		g_object_unref(task);
		return;
	}

	builder = json_builder_new();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "refresh_token");
	json_builder_add_string_value(builder, self->refresh_token);
	json_builder_end_object(builder);
	body = json_builder_get_root(builder);

	matrix_http_request_async(http, "POST", "/_matrix/client/v3/refresh", NULL, body,
	                          MATRIX_HTTP_FLAG_NO_AUTH, cancellable, on_refreshed, task);
	matrix_json_node_free_wiped(body);
}

/**
 * matrix_session_refresh_finish:
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_session_refresh_async().
 *
 * Returns: (transfer full) (nullable): the refreshed session
 */
MatrixSession *
matrix_session_refresh_finish(
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, NULL), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}
