/* matrix-login-oidc.c - OAuth 2.0 / OIDC-native login (next-gen auth)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The client-server "OAuth 2.0 API" (MSC3861 / MSC2965, in the spec since
 * v1.15).  The sequence a client drives:
 *
 *   1. matrix_login_oidc_discover_async(): GET /_matrix/client/v1/auth_metadata
 *      (falling back to the MSC2965 unstable path) and validate it: every
 *      endpoint https (http only for an allowed loopback host), PKCE S256
 *      supported.
 *   2. matrix_login_oidc_register_client_async(): RFC 7591 dynamic client
 *      registration as a public client (or matrix_login_oidc_set_client_id()
 *      for a pre-registered one).
 *   3. matrix_login_oidc_build_authorization_url(): fresh PKCE verifier,
 *      state and nonce from the CSPRNG, scopes for the API and the device.
 *   4. The caller opens the URL and receives the browser on its loopback
 *      redirect URI, then calls matrix_login_oidc_set_redirect_response(),
 *      which checks the state in constant time.
 *   5. matrix_auth_flow_login_async(): exchange the code (with the
 *      verifier), then /account/whoami with the new token; the device id
 *      must be the one we asked for.
 *
 * Refresh (refresh_token grant) and revocation (RFC 7009) complete it.
 *
 * The RFC 8628 device authorization grant (used by sign in with QR,
 * MSC4108) is the alternative to steps 3-5 for a device without a
 * browser: matrix_login_oidc_request_device_authorization_async() gets a
 * device code and the verification URI another device opens, and
 * matrix_login_oidc_poll_device_token_async() polls the token endpoint
 * until the user approved (or denied, or the code expired).
 * The verifier and code are single-use and wiped after the exchange.
 */

#include "matrix-glib.h"
#include "auth/matrix-auth-private.h"
#include "http/matrix-http-private.h"
#include "util/matrix-util-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define MAX_TOKEN_LEN        (8192)
#define MAX_EXPIRES_IN_S     (G_GINT64_CONSTANT(315360000))  /* ten years */
#define DEVICE_ID_LEN        (10)
#define SCOPE_API            "urn:matrix:client:api:*"
#define SCOPE_DEVICE_PREFIX  "urn:matrix:client:device:"
#define GRANT_DEVICE_CODE    "urn:ietf:params:oauth:grant-type:device_code"
#define DEVICE_POLL_DEFAULT_MS (5000)
#define DEVICE_POLL_MAX_MS     (60000)
#define DEVICE_CODE_MAX_S      (G_GINT64_CONSTANT(1800))

/**
 * MatrixLoginOidc:
 *
 * OAuth 2.0 authorization-code login with PKCE (S256) against the
 * homeserver's authorization server, including dynamic client
 * registration, token refresh and revocation.  The redirect itself is
 * handled by the caller (typically a loopback listener); this object
 * builds the authorization URL and validates what comes back.
 */
struct _MatrixLoginOidc
{
	GObject   parent_instance;

	gchar    *redirect_uri;
	gchar    *client_name;
	gchar    *client_uri;

	/* From the authorization server metadata. */
	gboolean  discovered;
	gboolean  allow_insecure_loopback;
	gchar    *issuer;
	gchar    *authorization_endpoint;
	gchar    *token_endpoint;
	gchar    *registration_endpoint;
	gchar    *revocation_endpoint;
	gchar    *account_management_uri;
	gchar    *device_authorization_endpoint;

	gchar    *client_id;
	gchar    *registered_issuer;  /* issuer of a dynamic registration */
	gchar    *device_id;

	/* One authorization attempt; secrets wiped. */
	gchar    *state;
	gchar    *nonce;
	gchar    *code_verifier;
	gchar    *code;

	/* One device authorization (RFC 8628); the device code is secret. */
	gchar    *device_code;
	gchar    *user_code;
	gchar    *verification_uri;
	gchar    *verification_uri_complete;
	gint64    device_deadline_us;   /* monotonic */
	guint     poll_interval_ms;
	guint     poll_interval_override_ms;  /* tests */
};

static void matrix_login_oidc_auth_flow_init(MatrixAuthFlowInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixLoginOidc, matrix_login_oidc, G_TYPE_OBJECT,
                              G_IMPLEMENT_INTERFACE(MATRIX_TYPE_AUTH_FLOW,
                                                    matrix_login_oidc_auth_flow_init))

static void
clear_attempt(
	MatrixLoginOidc *self
){
	g_clear_pointer(&self->state, matrix_secure_free_string);
	g_clear_pointer(&self->nonce, matrix_secure_free_string);
	g_clear_pointer(&self->code_verifier, matrix_secure_free_string);
	g_clear_pointer(&self->code, matrix_secure_free_string);
	g_clear_pointer(&self->device_code, matrix_secure_free_string);
	g_clear_pointer(&self->user_code, matrix_secure_free_string);
	g_clear_pointer(&self->verification_uri, g_free);
	g_clear_pointer(&self->verification_uri_complete, g_free);
}

static void
clear_metadata(
	MatrixLoginOidc *self
){
	self->discovered = FALSE;
	g_clear_pointer(&self->issuer, g_free);
	g_clear_pointer(&self->authorization_endpoint, g_free);
	g_clear_pointer(&self->token_endpoint, g_free);
	g_clear_pointer(&self->registration_endpoint, g_free);
	g_clear_pointer(&self->revocation_endpoint, g_free);
	g_clear_pointer(&self->account_management_uri, g_free);
	g_clear_pointer(&self->device_authorization_endpoint, g_free);
}

static void
matrix_login_oidc_finalize(
	GObject *object
){
	MatrixLoginOidc *self;

	self = MATRIX_LOGIN_OIDC(object);
	matrix_context_release(object);
	clear_attempt(self);
	clear_metadata(self);
	g_free(self->redirect_uri);
	g_free(self->client_name);
	g_free(self->client_uri);
	g_free(self->client_id);
	g_free(self->registered_issuer);
	g_free(self->device_id);
	G_OBJECT_CLASS(matrix_login_oidc_parent_class)->finalize(object);
}

static void
matrix_login_oidc_class_init(
	MatrixLoginOidcClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_login_oidc_finalize;
}

static void
matrix_login_oidc_init(
	MatrixLoginOidc *self
){
	matrix_context_capture(G_OBJECT(self));
}

/**
 * matrix_login_oidc_new:
 * @redirect_uri: the redirect URI registered for this client, typically a
 *   loopback URL such as `http://127.0.0.1:PORT/callback`
 * @client_name: the human-readable client name shown on the consent page
 * @client_uri: (nullable): the client's home page (https), as dynamic
 *   registration expects
 *
 * Creates an OAuth 2.0 login flow.
 *
 * Returns: (transfer full): a new #MatrixLoginOidc
 */
MatrixLoginOidc *
matrix_login_oidc_new(
	const gchar *redirect_uri,
	const gchar *client_name,
	const gchar *client_uri
){
	MatrixLoginOidc *self;

	g_return_val_if_fail(redirect_uri != NULL, NULL);
	g_return_val_if_fail(client_name != NULL, NULL);

	self = g_object_new(MATRIX_TYPE_LOGIN_OIDC, NULL);
	self->redirect_uri = g_strdup(redirect_uri);
	self->client_name = g_strdup(client_name);
	self->client_uri = g_strdup(client_uri);
	return self;
}

/* ── Helpers ─────────────────────────────────────────────────────────── */

/**
 * matrix_oidc_compute_code_challenge:
 * @code_verifier: a PKCE code verifier
 *
 * Computes the PKCE `S256` challenge: unpadded base64url of the SHA-256
 * of the verifier (RFC 7636 section 4.2).
 *
 * Returns: (transfer full): the code challenge
 */
gchar *
matrix_oidc_compute_code_challenge(
	const gchar *code_verifier
){
	g_autoptr(GChecksum) checksum = NULL;
	guint8 digest[32];
	gsize digest_len;
	gchar *out;

	g_return_val_if_fail(code_verifier != NULL, NULL);

	checksum = g_checksum_new(G_CHECKSUM_SHA256);
	g_checksum_update(checksum, (const guchar *)code_verifier, (gssize)strlen(code_verifier));
	digest_len = sizeof(digest);
	g_checksum_get_digest(checksum, digest, &digest_len);
	out = matrix_base64url_encode(digest, digest_len);
	matrix_secure_wipe(digest, sizeof(digest));
	return out;
}

/* Constant-time string equality (lengths are not secret here). */
static gboolean
secure_str_equal(
	const gchar *a,
	const gchar *b
){
	gsize len;

	if (a == NULL || b == NULL)
		return FALSE;
	len = strlen(a);
	if (len != strlen(b))
		return FALSE;
	return matrix_secure_equal(a, b, len);
}

/**
 * matrix_oidc_parse_redirect:
 * @redirect: the URL the authorization server redirected the browser to
 * @expected_state: the `state` sent in the authorization request
 * @code: (out) (transfer full) (optional): the authorization code; wipe it
 *   with matrix_secure_free_string()
 * @error: return location for a #GError
 *
 * Validates an authorization response (query, or fragment for
 * `response_mode=fragment`).  An `error` parameter fails with
 * %MATRIX_ERROR_FAILED; a missing or different `state` (compared in
 * constant time) fails with %MATRIX_ERROR_UNTRUSTED, since it means the
 * response was not for our request; a missing code with
 * %MATRIX_ERROR_PROTOCOL.
 *
 * Returns: %TRUE if the response is valid
 */
gboolean
matrix_oidc_parse_redirect(
	const gchar *redirect,
	const gchar *expected_state,
	gchar      **code,
	GError     **error
){
	g_autoptr(GUri) uri = NULL;
	g_autoptr(GHashTable) params = NULL;
	const gchar *raw;
	const gchar *value;

	g_return_val_if_fail(expected_state != NULL, FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	uri = redirect != NULL ? g_uri_parse(redirect, G_URI_FLAGS_ENCODED, NULL) : NULL;
	raw = uri != NULL ? g_uri_get_query(uri) : NULL;
	if (raw == NULL && uri != NULL)
		raw = g_uri_get_fragment(uri);
	params = raw != NULL ? g_uri_parse_params(raw, -1, "&", G_URI_PARAMS_NONE, NULL) : NULL;
	if (params == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Authorization response carries no parameters");
		return FALSE;
	}

	/* The state check comes first: an error for someone else's request
	 * is not ours to report either. */
	if (!secure_str_equal(g_hash_table_lookup(params, "state"), expected_state))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "Authorization response state does not match the request");
		return FALSE;
	}

	value = g_hash_table_lookup(params, "error");
	if (value != NULL)
	{
		g_autofree gchar *safe = NULL;

		safe = matrix_sanitize_server_text(value);
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "Authorization was refused: %s", safe);
		return FALSE;
	}

	value = g_hash_table_lookup(params, "code");
	if (!matrix_auth_check_text(value, MAX_TOKEN_LEN))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Authorization response has no valid code");
		return FALSE;
	}
	if (code != NULL)
		*code = g_strdup(value);

	/* Wipe the code from the parsed table before it is freed. */
	matrix_secure_wipe((gpointer)value, strlen(value));
	return TRUE;
}

static GHashTable *
new_form(void)
{
	return g_hash_table_new_full(g_str_hash, g_str_equal, NULL,
	                             (GDestroyNotify)matrix_secure_free_string);
}

/* ── Discovery ───────────────────────────────────────────────────────── */

static gboolean
array_contains_string(
	JsonObject  *object,
	const gchar *member,
	const gchar *needle,
	gboolean     absent_ok
){
	JsonNode *node;
	JsonArray *array;
	guint i;

	node = json_object_get_member(object, member);
	if (node == NULL)
		return absent_ok;
	if (!JSON_NODE_HOLDS_ARRAY(node))
		return FALSE;
	array = json_node_get_array(node);
	for (i = 0; i < json_array_get_length(array); i++)
	{
		JsonNode *element;

		element = json_array_get_element(array, i);
		if (JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING &&
		    g_strcmp0(json_node_get_string(element), needle) == 0)
			return TRUE;
	}
	return FALSE;
}

/* Reads and validates one endpoint URL. */
static gboolean
take_endpoint(
	MatrixLoginOidc *self,
	JsonObject      *object,
	const gchar     *member,
	gboolean         required,
	gchar          **out,
	GError         **error
){
	const gchar *value;

	value = matrix_json_object_get_string(object, member);
	if (value == NULL)
	{
		if (!required && !json_object_has_member(object, member))
			return TRUE;
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		            "Authorization server metadata lacks a valid %s", member);
		return FALSE;
	}
	if (!matrix_http_check_url(value, self->allow_insecure_loopback, NULL))
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		            "Authorization server metadata %s is not an https URL", member);
		return FALSE;
	}
	*out = g_strdup(value);
	return TRUE;
}

static gboolean
parse_metadata(
	MatrixLoginOidc *self,
	JsonNode        *node,
	GError         **error
){
	JsonObject *object;

	clear_metadata(self);
	object = json_node_get_object(node);
	if (!take_endpoint(self, object, "issuer", TRUE, &self->issuer, error) ||
	    !take_endpoint(self, object, "authorization_endpoint", TRUE, &self->authorization_endpoint, error) ||
	    !take_endpoint(self, object, "token_endpoint", TRUE, &self->token_endpoint, error) ||
	    !take_endpoint(self, object, "registration_endpoint", FALSE, &self->registration_endpoint, error) ||
	    !take_endpoint(self, object, "revocation_endpoint", FALSE, &self->revocation_endpoint, error) ||
	    !take_endpoint(self, object, "account_management_uri", FALSE, &self->account_management_uri, error) ||
	    !take_endpoint(self, object, "device_authorization_endpoint", FALSE, &self->device_authorization_endpoint,
	                   error))
	{
		clear_metadata(self);
		return FALSE;
	}

	/* PKCE S256 is mandatory; we never fall back to "plain". */
	if (!array_contains_string(object, "code_challenge_methods_supported", "S256", FALSE))
	{
		clear_metadata(self);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                    "Authorization server does not support PKCE S256");
		return FALSE;
	}
	if (!array_contains_string(object, "response_types_supported", "code", TRUE) ||
	    !array_contains_string(object, "grant_types_supported", "authorization_code", TRUE))
	{
		clear_metadata(self);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                    "Authorization server does not support the authorization code flow");
		return FALSE;
	}
	self->discovered = TRUE;
	return TRUE;
}

static void
on_metadata(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
);

static void
fetch_metadata(
	GTask       *task,
	MatrixHttp  *http,
	const gchar *path
){
	matrix_http_request_async(http, "GET", path, NULL, NULL, MATRIX_HTTP_FLAG_NO_AUTH,
	                          g_task_get_cancellable(task), on_metadata, task);
}

static void
on_metadata(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixLoginOidc *self;
	g_autoptr(JsonNode) node = NULL;
	GError *error;
	guint status;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	node = matrix_http_request_finish(MATRIX_HTTP(source), result, &status, &error);
	if (node == NULL)
	{
		/* Stable endpoint missing: try the MSC2965 unstable one, once. */
		if (g_task_get_task_data(task) == NULL &&
		    (status == 404 || g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNRECOGNIZED)))
		{
			g_error_free(error);
			g_task_set_task_data(task, GINT_TO_POINTER(1), NULL);
			fetch_metadata(task, MATRIX_HTTP(source),
			               "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata");
			return;
		}
		matrix_auth_note_failure_internal(task, error, status);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (!parse_metadata(self, node, &error))
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
	g_object_unref(task);
}

/**
 * matrix_login_oidc_discover_async:
 * @self: a #MatrixLoginOidc
 * @http: the #MatrixHttp for the homeserver
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when discovery completes
 * @user_data: data for @callback
 *
 * Fetches and validates the authorization server metadata
 * (`/_matrix/client/v1/auth_metadata`, falling back to the MSC2965
 * unstable path).  Fails with %MATRIX_ERROR_NOT_SUPPORTED if the server
 * does not offer the authorization code flow with PKCE S256.
 */
void
matrix_login_oidc_discover_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_LOGIN_OIDC(self));
	g_return_if_fail(MATRIX_IS_HTTP(http));

	self->allow_insecure_loopback = matrix_http_get_allow_insecure_loopback(http);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_login_oidc_discover_async);
	fetch_metadata(task, http, "/_matrix/client/v1/auth_metadata");
}

/**
 * matrix_login_oidc_discover_finish:
 * @self: a #MatrixLoginOidc
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_login_oidc_discover_async().
 *
 * Returns: %TRUE if the metadata is usable
 */
gboolean
matrix_login_oidc_discover_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Dynamic client registration (RFC 7591) ──────────────────────────── */

static void
on_registered(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) node = NULL;
	MatrixLoginOidc *self;
	const gchar *client_id;
	GError *error;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	node = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	client_id = matrix_json_object_get_string(json_node_get_object(node), "client_id");
	if (!matrix_auth_check_text(client_id, 1024))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "Client registration response has no valid client_id");
		return;
	}
	matrix_login_oidc_set_client_id(self, client_id);
	self->registered_issuer = g_strdup(self->issuer);
	g_task_return_boolean(task, TRUE);
}

/*
 * registration_redirect_uri:
 * The redirect URI to register.  For a loopback IP literal over http
 * (127.0.0.1, [::1]) the port is dropped, as RFC 8252 section 7.3
 * prescribes: the authorization server must then accept any port at
 * authorization time, so one registration serves every sign-in although
 * the loopback listener's port changes.
 */
static gchar *
registration_redirect_uri(
	MatrixLoginOidc *self
){
	g_autoptr(GUri) uri = NULL;
	const gchar *host;

	uri = g_uri_parse(self->redirect_uri, G_URI_FLAGS_ENCODED, NULL);
	if (uri == NULL || g_ascii_strcasecmp(g_uri_get_scheme(uri), "http") != 0 || g_uri_get_port(uri) < 0)
		return g_strdup(self->redirect_uri);
	host = g_uri_get_host(uri);
	if (g_strcmp0(host, "127.0.0.1") != 0 && g_strcmp0(host, "::1") != 0)
		return g_strdup(self->redirect_uri);
	return g_uri_join(G_URI_FLAGS_ENCODED, "http", NULL, host, -1, g_uri_get_path(uri), g_uri_get_query(uri),
	                  NULL);
}

/* Forgets the client registration (the server rejected it); the next
 * matrix_login_oidc_register_client_async() registers again. */
static void
check_client_rejected(
	MatrixLoginOidc *self,
	const GError    *error
){
	if (error == NULL || !g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_HTTP) ||
	    (strstr(error->message, ": invalid_client") == NULL &&
	     strstr(error->message, ": unauthorized_client") == NULL))
		return;
	g_message("OAuth 2.0: the server rejected the client registration; it will be renewed");
	g_clear_pointer(&self->client_id, g_free);
	g_clear_pointer(&self->registered_issuer, g_free);
}

/**
 * matrix_login_oidc_register_client_async:
 * @self: a discovered #MatrixLoginOidc
 * @http: the #MatrixHttp for the homeserver
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when registration completes
 * @user_data: data for @callback
 *
 * Registers this client as a public (`token_endpoint_auth_method: none`)
 * native client with the redirect URI, for the authorization code and
 * refresh token grants.  A loopback redirect URI (`http://127.0.0.1:PORT/...`
 * or `http://[::1]:PORT/...`) is registered without its port (RFC 8252
 * section 7.3), so the registration can be reused across sign-ins with
 * different listener ports.
 *
 * If a registration set with matrix_login_oidc_set_client_registration()
 * (or obtained earlier) belongs to the discovered issuer, it is reused and
 * no request is made.  A registration for another issuer is discarded.  A
 * registration the server later rejects (`invalid_client` from the token
 * endpoint) is forgotten, so the next call registers again.  Persist
 * matrix_login_oidc_get_client_registration() after this call.
 */
void
matrix_login_oidc_register_client_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;
	g_autoptr(JsonBuilder) builder = NULL;
	g_autoptr(JsonNode) body = NULL;

	g_return_if_fail(MATRIX_IS_LOGIN_OIDC(self));
	g_return_if_fail(MATRIX_IS_HTTP(http));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_login_oidc_register_client_async);
	if (!self->discovered || self->registration_endpoint == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "Authorization server does not offer dynamic client registration");
		g_object_unref(task);
		return;
	}

	/* Reuse a registration made with this very issuer. */
	if (self->client_id != NULL && self->registered_issuer != NULL)
	{
		if (g_strcmp0(self->registered_issuer, self->issuer) == 0)
		{
			g_task_return_boolean(task, TRUE);
			g_object_unref(task);
			return;
		}
		g_clear_pointer(&self->client_id, g_free);
		g_clear_pointer(&self->registered_issuer, g_free);
	}

	builder = json_builder_new();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "client_name");
	json_builder_add_string_value(builder, self->client_name);
	if (self->client_uri != NULL)
	{
		json_builder_set_member_name(builder, "client_uri");
		json_builder_add_string_value(builder, self->client_uri);
	}
	json_builder_set_member_name(builder, "application_type");
	json_builder_add_string_value(builder, "native");
	json_builder_set_member_name(builder, "token_endpoint_auth_method");
	json_builder_add_string_value(builder, "none");
	json_builder_set_member_name(builder, "redirect_uris");
	json_builder_begin_array(builder);
	{
		g_autofree gchar *registered = NULL;

		registered = registration_redirect_uri(self);
		json_builder_add_string_value(builder, registered);
	}
	json_builder_end_array(builder);
	json_builder_set_member_name(builder, "grant_types");
	json_builder_begin_array(builder);
	json_builder_add_string_value(builder, "authorization_code");
	json_builder_add_string_value(builder, "refresh_token");
	if (self->device_authorization_endpoint != NULL)
		json_builder_add_string_value(builder, GRANT_DEVICE_CODE);
	json_builder_end_array(builder);
	json_builder_set_member_name(builder, "response_types");
	json_builder_begin_array(builder);
	json_builder_add_string_value(builder, "code");
	json_builder_end_array(builder);
	json_builder_end_object(builder);
	body = json_builder_get_root(builder);

	matrix_http_request_url_async(http, "POST", self->registration_endpoint, NULL, body,
	                              MATRIX_HTTP_FLAG_NO_AUTH, cancellable, on_registered, task);
}

/**
 * matrix_login_oidc_register_client_finish:
 * @self: a #MatrixLoginOidc
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_login_oidc_register_client_async().
 *
 * Returns: %TRUE if a client id was obtained
 */
gboolean
matrix_login_oidc_register_client_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Accessors ───────────────────────────────────────────────────────── */

/**
 * matrix_login_oidc_get_issuer:
 * @self: a #MatrixLoginOidc
 *
 * Gets the issuer from the discovered metadata.
 *
 * Returns: (transfer none) (nullable): the issuer
 */
const gchar *
matrix_login_oidc_get_issuer(
	MatrixLoginOidc *self
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	return self->issuer;
}

/**
 * matrix_login_oidc_get_account_management_uri:
 * @self: a #MatrixLoginOidc
 *
 * Gets the account management page the server advertises, if any.
 *
 * Returns: (transfer none) (nullable): the URL
 */
const gchar *
matrix_login_oidc_get_account_management_uri(
	MatrixLoginOidc *self
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	return self->account_management_uri;
}

/**
 * matrix_login_oidc_get_client_id:
 * @self: a #MatrixLoginOidc
 *
 * Gets the OAuth 2.0 client id.
 *
 * Returns: (transfer none) (nullable): the client id
 */
const gchar *
matrix_login_oidc_get_client_id(
	MatrixLoginOidc *self
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	return self->client_id;
}

/**
 * matrix_login_oidc_set_client_id:
 * @self: a #MatrixLoginOidc
 * @client_id: (nullable): a previously registered client id
 *
 * Uses an existing client registration.
 */
void
matrix_login_oidc_set_client_id(
	MatrixLoginOidc *self,
	const gchar     *client_id
){
	g_return_if_fail(MATRIX_IS_LOGIN_OIDC(self));
	g_free(self->client_id);
	self->client_id = g_strdup(client_id);
	g_clear_pointer(&self->registered_issuer, g_free);
}

/**
 * matrix_login_oidc_set_client_registration:
 * @self: a #MatrixLoginOidc
 * @client_id: a client id from an earlier dynamic registration
 * @issuer: the issuer it was registered with
 * @error: return location for a #GError
 *
 * Restores a persisted dynamic client registration.  Public clients have
 * no client secret, so the client id and its issuer are all there is to
 * keep.  matrix_login_oidc_register_client_async() reuses it if the
 * discovered issuer matches.
 *
 * Returns: %TRUE if the values were acceptable
 */
gboolean
matrix_login_oidc_set_client_registration(
	MatrixLoginOidc *self,
	const gchar     *client_id,
	const gchar     *issuer,
	GError         **error
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (!matrix_auth_check_text(client_id, 1024) || !matrix_auth_check_text(issuer, 2048))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid client registration");
		return FALSE;
	}
	g_free(self->client_id);
	self->client_id = g_strdup(client_id);
	g_free(self->registered_issuer);
	self->registered_issuer = g_strdup(issuer);
	return TRUE;
}

/**
 * matrix_login_oidc_get_client_registration:
 * @self: a #MatrixLoginOidc
 * @client_id: (out) (transfer full) (optional) (nullable): the client id
 * @issuer: (out) (transfer full) (optional) (nullable): its issuer
 *
 * The dynamic client registration to persist for reuse (see
 * matrix_login_oidc_set_client_registration()).  Nothing secret.
 *
 * Returns: %TRUE if there is a registration
 */
gboolean
matrix_login_oidc_get_client_registration(
	MatrixLoginOidc *self,
	gchar          **client_id,
	gchar          **issuer
){
	gboolean have;

	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), FALSE);
	have = self->client_id != NULL && self->registered_issuer != NULL;
	if (client_id != NULL)
		*client_id = have ? g_strdup(self->client_id) : NULL;
	if (issuer != NULL)
		*issuer = have ? g_strdup(self->registered_issuer) : NULL;
	return have;
}

/**
 * matrix_login_oidc_get_device_id:
 * @self: a #MatrixLoginOidc
 *
 * Gets the device id requested by the last authorization URL.
 *
 * Returns: (transfer none) (nullable): the device id
 */
const gchar *
matrix_login_oidc_get_device_id(
	MatrixLoginOidc *self
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	return self->device_id;
}

/* ── Authorization request ───────────────────────────────────────────── */

static gchar *
generate_device_id(
	GError **error
){
	static const gchar alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
	guint8 raw[DEVICE_ID_LEN];
	gchar *out;
	guint i;

	if (!matrix_secure_random(raw, sizeof(raw), error))
		return NULL;
	out = g_malloc(DEVICE_ID_LEN + 1);
	for (i = 0; i < DEVICE_ID_LEN; i++)
		out[i] = alphabet[raw[i] % (sizeof(alphabet) - 1)];
	out[DEVICE_ID_LEN] = '\0';
	return out;
}

static void
append_param(
	GString     *url,
	const gchar *name,
	const gchar *value
){
	/* Always follows "response_type=code", so '&' is right. */
	g_string_append_c(url, '&');
	g_string_append(url, name);
	g_string_append_c(url, '=');
	g_string_append_uri_escaped(url, value, NULL, FALSE);
}

/**
 * matrix_login_oidc_build_authorization_url:
 * @self: a discovered #MatrixLoginOidc with a client id
 * @device_id: (nullable): the device id to request, or %NULL to generate
 *   one (reuse an existing id to keep a device's crypto identity)
 * @error: return location for a #GError
 *
 * Starts an authorization attempt: generates a fresh PKCE verifier
 * (32 CSPRNG bytes), `state` and `nonce`, and builds the URL to open in
 * the browser with `response_type=code`, `response_mode=query`,
 * `code_challenge_method=S256` and the API and device scopes.  A previous
 * attempt is discarded.
 *
 * Returns: (transfer full) (nullable): the authorization URL
 */
gchar *
matrix_login_oidc_build_authorization_url(
	MatrixLoginOidc *self,
	const gchar     *device_id,
	GError         **error
){
	g_autofree gchar *challenge = NULL;
	g_autofree gchar *scope = NULL;
	GString *url;

	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!self->discovered || self->client_id == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Discover the authorization server and register a client first");
		return NULL;
	}
	if (self->registered_issuer != NULL && g_strcmp0(self->registered_issuer, self->issuer) != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "The client registration belongs to another authorization server");
		return NULL;
	}
	if (device_id != NULL && !matrix_auth_check_text(device_id, 255))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Invalid device id");
		return NULL;
	}

	clear_attempt(self);
	self->code_verifier = matrix_random_token(32, error);
	if (self->code_verifier == NULL)
		return NULL;
	self->state = matrix_random_token(16, error);
	self->nonce = self->state != NULL ? matrix_random_token(16, error) : NULL;
	if (self->nonce == NULL)
	{
		clear_attempt(self);
		return NULL;
	}
	g_free(self->device_id);
	self->device_id = device_id != NULL ? g_strdup(device_id) : generate_device_id(error);
	if (self->device_id == NULL)
	{
		clear_attempt(self);
		return NULL;
	}

	challenge = matrix_oidc_compute_code_challenge(self->code_verifier);
	scope = g_strconcat(SCOPE_API, " ", SCOPE_DEVICE_PREFIX, self->device_id, NULL);

	url = g_string_new(self->authorization_endpoint);
	g_string_append_c(url, strchr(self->authorization_endpoint, '?') != NULL ? '&' : '?');
	g_string_append(url, "response_type=code");
	append_param(url, "client_id", self->client_id);
	append_param(url, "redirect_uri", self->redirect_uri);
	append_param(url, "scope", scope);
	append_param(url, "state", self->state);
	append_param(url, "nonce", self->nonce);
	append_param(url, "code_challenge", challenge);
	append_param(url, "code_challenge_method", "S256");
	append_param(url, "response_mode", "query");
	return g_string_free(url, FALSE);
}

/* Same scheme, host, port and path as the registered redirect URI. */
static gboolean
redirect_matches(
	const gchar *registered,
	const gchar *received
){
	g_autoptr(GUri) a = NULL;
	g_autoptr(GUri) b = NULL;

	a = g_uri_parse(registered, G_URI_FLAGS_ENCODED, NULL);
	b = received != NULL ? g_uri_parse(received, G_URI_FLAGS_ENCODED, NULL) : NULL;
	if (a == NULL || b == NULL)
		return FALSE;
	return g_ascii_strcasecmp(g_uri_get_scheme(a), g_uri_get_scheme(b)) == 0 &&
	       g_ascii_strcasecmp(g_uri_get_host(a) != NULL ? g_uri_get_host(a) : "",
	                          g_uri_get_host(b) != NULL ? g_uri_get_host(b) : "") == 0 &&
	       g_uri_get_port(a) == g_uri_get_port(b) &&
	       g_strcmp0(g_uri_get_path(a), g_uri_get_path(b)) == 0;
}

/**
 * matrix_login_oidc_set_redirect_response:
 * @self: a #MatrixLoginOidc with an authorization attempt in progress
 * @redirect: the full URL the browser was redirected to
 * @error: return location for a #GError
 *
 * Accepts the authorization response: it must arrive on the registered
 * redirect URI and pass matrix_oidc_parse_redirect() against this
 * attempt's `state`.  On success matrix_auth_flow_login_async() can
 * exchange the code.
 *
 * Returns: %TRUE if the response was accepted
 */
gboolean
matrix_login_oidc_set_redirect_response(
	MatrixLoginOidc *self,
	const gchar     *redirect,
	GError         **error
){
	gchar *code;

	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (self->state == NULL || self->code_verifier == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "No authorization attempt is in progress");
		return FALSE;
	}
	if (!redirect_matches(self->redirect_uri, redirect))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "Authorization response did not arrive on the registered redirect URI");
		return FALSE;
	}
	code = NULL;
	if (!matrix_oidc_parse_redirect(redirect, self->state, &code, error))
		return FALSE;
	matrix_secure_free_string(self->code);
	self->code = code;
	/* The state is single-use. */
	g_clear_pointer(&self->state, matrix_secure_free_string);
	return TRUE;
}

/* ── Token responses ─────────────────────────────────────────────────── */

typedef struct
{
	MatrixHttp    *http;
	MatrixSession *base;           /* refresh: the session being refreshed */
	gchar         *access_token;   /* secret */
	gchar         *refresh_token;  /* secret */
	gint64         expires_in_ms;
} TokenData;

static void
token_data_free(
	gpointer user_data
){
	TokenData *data;

	data = (TokenData *)user_data;
	g_clear_object(&data->http);
	g_clear_pointer(&data->base, matrix_session_free);
	matrix_secure_free_string(data->access_token);
	matrix_secure_free_string(data->refresh_token);
	g_free(data);
}

/* Validates an RFC 6749 token response into @data. */
static gboolean
parse_token_response(
	JsonNode  *node,
	TokenData *data,
	GError   **error
){
	JsonObject *object;
	const gchar *access_token;
	const gchar *token_type;
	const gchar *refresh_token;
	gint64 expires_in;

	object = json_node_get_object(node);
	access_token = matrix_json_object_get_string(object, "access_token");
	token_type = matrix_json_object_get_string(object, "token_type");
	refresh_token = matrix_json_object_get_string(object, "refresh_token");
	if (!matrix_auth_check_text(access_token, MAX_TOKEN_LEN) ||
	    token_type == NULL || g_ascii_strcasecmp(token_type, "Bearer") != 0 ||
	    (json_object_has_member(object, "refresh_token") &&
	     !matrix_auth_check_text(refresh_token, MAX_TOKEN_LEN)))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Token response is malformed");
		return FALSE;
	}
	data->expires_in_ms = -1;
	if (json_object_has_member(object, "expires_in"))
	{
		if (!matrix_json_object_get_int(object, "expires_in", &expires_in) ||
		    expires_in < 0 || expires_in > MAX_EXPIRES_IN_S)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                    "Token response has an invalid expires_in");
			return FALSE;
		}
		data->expires_in_ms = expires_in * 1000;
	}
	matrix_secure_free_string(data->access_token);
	matrix_secure_free_string(data->refresh_token);
	data->access_token = g_strdup(access_token);
	data->refresh_token = g_strdup(refresh_token);
	return TRUE;
}

static void
on_whoami(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) node = NULL;
	MatrixLoginOidc *self;
	TokenData *data;
	MatrixSession *session;
	JsonObject *object;
	const gchar *user_id;
	const gchar *device_id;
	GError *error;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	data = g_task_get_task_data(task);
	error = NULL;
	node = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		g_task_return_error(task, error);
		return;
	}

	object = json_node_get_object(node);
	user_id = matrix_json_object_get_string(object, "user_id");
	device_id = matrix_json_object_get_string(object, "device_id");
	if (!matrix_is_valid_user_id(user_id))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "whoami response has no valid user_id");
		return;
	}
	/* The token must be bound to the device we asked for. */
	if (device_id != NULL && g_strcmp0(device_id, self->device_id) != 0)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "Token was issued for a different device than requested");
		return;
	}

	session = matrix_session_new(matrix_http_get_homeserver(data->http), user_id, self->device_id,
	                             data->access_token);
	matrix_session_set_refresh_token(session, data->refresh_token);
	matrix_session_set_expires_in_ms(session, data->expires_in_ms);
	matrix_session_set_oidc(session, self->issuer, self->client_id);
	/* the refresh token may only ever go back to this endpoint */
	matrix_session_set_oidc_token_endpoint(session, self->token_endpoint);
	g_task_return_pointer(task, session, (GDestroyNotify)matrix_session_free);
}

static void
on_code_exchanged(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	TokenData *data;
	JsonNode *node;
	g_autofree gchar *url = NULL;
	GError *error;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;
	node = matrix_http_request_url_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
		check_client_rejected(MATRIX_LOGIN_OIDC(g_task_get_source_object(task)), error);
	if (node == NULL || !parse_token_response(node, data, &error))
	{
		matrix_json_node_free_wiped(node);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_json_node_free_wiped(node);

	/* Who is this token for?  Asked with the new token, to the homeserver. */
	url = matrix_http_build_url(data->http, "/_matrix/client/v3/account/whoami", NULL, &error);
	if (url == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_http_send_internal(data->http, "GET", url, NULL, NULL, MATRIX_HTTP_FLAG_NONE,
	                          data->access_token, g_task_get_cancellable(task), on_whoami, task);
}

static const gchar *
oidc_get_name(
	MatrixAuthFlow *flow
){
	return "m.login.oauth2";
}

static void
oidc_login_async(
	MatrixAuthFlow     *flow,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixLoginOidc *self;
	g_autoptr(GHashTable) form = NULL;
	TokenData *data;
	GTask *task;

	self = MATRIX_LOGIN_OIDC(flow);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, oidc_login_async);
	if (!self->discovered || self->client_id == NULL || self->code == NULL ||
	    self->code_verifier == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "No authorization code: complete the redirect first");
		g_object_unref(task);
		return;
	}

	data = g_new0(TokenData, 1);
	data->http = g_object_ref(http);
	g_task_set_task_data(task, data, token_data_free);

	/* Code and verifier are single-use: they leave this object now. */
	form = new_form();
	g_hash_table_insert(form, "grant_type", g_strdup("authorization_code"));
	g_hash_table_insert(form, "code", g_steal_pointer(&self->code));
	g_hash_table_insert(form, "code_verifier", g_steal_pointer(&self->code_verifier));
	g_hash_table_insert(form, "redirect_uri", g_strdup(self->redirect_uri));
	g_hash_table_insert(form, "client_id", g_strdup(self->client_id));
	clear_attempt(self);

	matrix_http_request_url_async(http, "POST", self->token_endpoint, form, NULL,
	                              MATRIX_HTTP_FLAG_NO_AUTH | MATRIX_HTTP_FLAG_NO_RETRY,
	                              cancellable, on_code_exchanged, task);
}

static MatrixSession *
oidc_login_finish(
	MatrixAuthFlow *flow,
	GAsyncResult   *result,
	GError        **error
){
	g_return_val_if_fail(g_task_is_valid(result, flow), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
matrix_login_oidc_auth_flow_init(
	MatrixAuthFlowInterface *iface
){
	iface->get_name = oidc_get_name;
	iface->login_async = oidc_login_async;
	iface->login_finish = oidc_login_finish;
}

/* ── Device authorization grant (RFC 8628) ───────────────────────────── */

/* The OAuth "error" code of a token endpoint failure, or NULL.  The
 * transport reports OAuth errors as MATRIX_ERROR_HTTP with the message
 * "HTTP <status>: <code>[: <description>]". */
static gchar *
oauth_error_code(
	const GError *error
){
	const gchar *start;
	const gchar *end;

	if (error == NULL || !g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_HTTP) ||
	    !g_str_has_prefix(error->message, "HTTP "))
		return NULL;
	start = strstr(error->message, ": ");
	if (start == NULL)
		return NULL;
	start += 2;
	end = strstr(start, ": ");
	return end != NULL ? g_strndup(start, end - start) : g_strdup(start);
}

/* A verification URI must be one we can safely hand to a browser. */
static gboolean
check_verification_uri(
	MatrixLoginOidc *self,
	const gchar     *uri
){
	return uri != NULL && strlen(uri) <= 2048 && matrix_http_check_url(uri, self->allow_insecure_loopback, NULL);
}

static void
on_device_authorization(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixLoginOidc *self;
	JsonNode *node;
	JsonObject *object;
	const gchar *device_code;
	const gchar *user_code;
	const gchar *uri;
	const gchar *uri_complete;
	gint64 expires_in;
	gint64 interval;
	GError *error;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	node = matrix_http_request_url_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		check_client_rejected(self, error);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* Untrusted: every field bounded and the URIs policy-checked. */
	object = json_node_get_object(node);
	device_code = matrix_json_object_get_string(object, "device_code");
	user_code = matrix_json_object_get_string(object, "user_code");
	uri = matrix_json_object_get_string(object, "verification_uri");
	uri_complete = matrix_json_object_get_string(object, "verification_uri_complete");
	if (!matrix_auth_check_text(device_code, MAX_TOKEN_LEN) || !matrix_auth_check_text(user_code, 64) ||
	    !check_verification_uri(self, uri) ||
	    (json_object_has_member(object, "verification_uri_complete") &&
	     !check_verification_uri(self, uri_complete)) ||
	    !matrix_json_object_get_int(object, "expires_in", &expires_in) || expires_in <= 0 ||
	    expires_in > DEVICE_CODE_MAX_S)
	{
		matrix_json_node_free_wiped(node);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "Device authorization response is malformed");
		g_object_unref(task);
		return;
	}
	if (!matrix_json_object_get_int(object, "interval", &interval) || interval < 1)
		interval = DEVICE_POLL_DEFAULT_MS / 1000;
	self->device_code = g_strdup(device_code);
	self->user_code = g_strdup(user_code);
	self->verification_uri = g_strdup(uri);
	self->verification_uri_complete = g_strdup(uri_complete);
	self->device_deadline_us = g_get_monotonic_time() + expires_in * G_USEC_PER_SEC;
	self->poll_interval_ms = (guint)MIN(interval * 1000, (gint64)DEVICE_POLL_MAX_MS);
	matrix_json_node_free_wiped(node);
	g_task_return_boolean(task, TRUE);
	g_object_unref(task);
}

/**
 * matrix_login_oidc_supports_device_authorization:
 * @self: a discovered #MatrixLoginOidc
 *
 * Whether the authorization server advertised a `device_authorization_endpoint` (RFC 8628), which sign in with QR needs.
 *
 * Returns: %TRUE if the device authorization grant can be used
 */
gboolean
matrix_login_oidc_supports_device_authorization(
	MatrixLoginOidc *self
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), FALSE);
	return self->discovered && self->device_authorization_endpoint != NULL;
}

/**
 * matrix_login_oidc_request_device_authorization_async:
 * @self: a discovered #MatrixLoginOidc with a client id
 * @http: the #MatrixHttp for the homeserver
 * @device_id: (nullable): the device id to request, or %NULL to generate one
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the request completes
 * @user_data: data for @callback
 *
 * Starts an RFC 8628 device authorization for the Matrix API and device scopes.  On success the user code and verification URIs are available from the getters, and matrix_login_oidc_poll_device_token_async() completes the login once the user approved on another device.
 */
void
matrix_login_oidc_request_device_authorization_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	const gchar        *device_id,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) form = NULL;
	GError *error;
	GTask *task;

	g_return_if_fail(MATRIX_IS_LOGIN_OIDC(self));
	g_return_if_fail(MATRIX_IS_HTTP(http));

	task = g_task_new(self, cancellable, callback, user_data);
	if (!self->discovered || self->client_id == NULL || self->device_authorization_endpoint == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "The authorization server does not offer the device authorization grant, "
		                        "or no client is registered");
		g_object_unref(task);
		return;
	}
	if (device_id != NULL && !matrix_auth_check_text(device_id, 255))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid device id");
		g_object_unref(task);
		return;
	}
	clear_attempt(self);
	error = NULL;
	g_free(self->device_id);
	self->device_id = device_id != NULL ? g_strdup(device_id) : generate_device_id(&error);
	if (self->device_id == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	form = new_form();
	g_hash_table_insert(form, "client_id", g_strdup(self->client_id));
	g_hash_table_insert(form, "scope", g_strconcat("openid ", SCOPE_API, " ", SCOPE_DEVICE_PREFIX, self->device_id,
	                                               NULL));
	matrix_http_request_url_async(http, "POST", self->device_authorization_endpoint, form, NULL,
	                              MATRIX_HTTP_FLAG_NO_AUTH | MATRIX_HTTP_FLAG_NO_RETRY, cancellable,
	                              on_device_authorization, task);
}

/**
 * matrix_login_oidc_request_device_authorization_finish:
 * @self: a #MatrixLoginOidc
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE if a device code was obtained
 */
gboolean
matrix_login_oidc_request_device_authorization_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_login_oidc_get_user_code:
 * @self: a #MatrixLoginOidc
 *
 * Returns: (transfer none) (nullable): the user code of the current device authorization, to display
 */
const gchar *
matrix_login_oidc_get_user_code(
	MatrixLoginOidc *self
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	return self->user_code;
}

/**
 * matrix_login_oidc_get_verification_uri:
 * @self: a #MatrixLoginOidc
 *
 * Returns: (transfer none) (nullable): the verification URI of the current device authorization
 */
const gchar *
matrix_login_oidc_get_verification_uri(
	MatrixLoginOidc *self
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	return self->verification_uri;
}

/**
 * matrix_login_oidc_get_verification_uri_complete:
 * @self: a #MatrixLoginOidc
 *
 * Returns: (transfer none) (nullable): the verification URI with the user code embedded, if the server gave one
 */
const gchar *
matrix_login_oidc_get_verification_uri_complete(
	MatrixLoginOidc *self
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	return self->verification_uri_complete;
}

/* Tests: poll every @ms milliseconds regardless of the server's interval. */
void
matrix_login_oidc_set_poll_interval_for_testing(
	MatrixLoginOidc *self,
	guint            ms
){
	self->poll_interval_override_ms = ms;
}

static void poll_device_token(GTask *task);

static gboolean
on_poll_due(
	gpointer user_data
){
	poll_device_token(G_TASK(user_data));
	return G_SOURCE_REMOVE;
}

static void
schedule_poll(
	GTask *task
){
	MatrixLoginOidc *self;

	self = g_task_get_source_object(task);
	matrix_timeout_add(matrix_context_of(G_OBJECT(self)),
	                   self->poll_interval_override_ms != 0 ? self->poll_interval_override_ms : self->poll_interval_ms,
	                   on_poll_due, task);
}

static void
on_device_token(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixLoginOidc *self;
	TokenData *data;
	JsonNode *node;
	g_autofree gchar *code = NULL;
	g_autofree gchar *url = NULL;
	GError *error;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	data = g_task_get_task_data(task);
	error = NULL;
	node = matrix_http_request_url_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		/* RFC 8628 section 3.5: pending and slow_down keep polling. */
		code = oauth_error_code(error);
		if (g_strcmp0(code, "authorization_pending") == 0 || g_strcmp0(code, "slow_down") == 0)
		{
			g_clear_error(&error);
			if (g_strcmp0(code, "slow_down") == 0)
				self->poll_interval_ms = MIN(self->poll_interval_ms + 5000, (guint)DEVICE_POLL_MAX_MS);
			schedule_poll(task);
			return;
		}
		if (g_strcmp0(code, "access_denied") == 0)
		{
			g_clear_error(&error);
			error = g_error_new_literal(G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "The user declined the sign in");
		}
		else if (g_strcmp0(code, "expired_token") == 0)
		{
			g_clear_error(&error);
			error = g_error_new_literal(G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "The device code expired");
		}
		else
			check_client_rejected(self, error);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (!parse_token_response(node, data, &error))
	{
		matrix_json_node_free_wiped(node);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_json_node_free_wiped(node);
	g_clear_pointer(&self->device_code, matrix_secure_free_string);

	/* Who is this token for?  Asked with the new token, to the homeserver. */
	url = matrix_http_build_url(data->http, "/_matrix/client/v3/account/whoami", NULL, &error);
	if (url == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_http_send_internal(data->http, "GET", url, NULL, NULL, MATRIX_HTTP_FLAG_NONE,
	                          data->access_token, g_task_get_cancellable(task), on_whoami, task);
}

static void
poll_device_token(
	GTask *task
){
	MatrixLoginOidc *self;
	TokenData *data;
	g_autoptr(GHashTable) form = NULL;

	self = g_task_get_source_object(task);
	data = g_task_get_task_data(task);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	if (self->device_code == NULL || g_get_monotonic_time() >= self->device_deadline_us)
	{
		g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "The device code expired");
		g_object_unref(task);
		return;
	}
	form = new_form();
	g_hash_table_insert(form, "grant_type", g_strdup(GRANT_DEVICE_CODE));
	g_hash_table_insert(form, "device_code", g_strdup(self->device_code));
	g_hash_table_insert(form, "client_id", g_strdup(self->client_id));
	matrix_http_request_url_async(data->http, "POST", self->token_endpoint, form, NULL,
	                              MATRIX_HTTP_FLAG_NO_AUTH | MATRIX_HTTP_FLAG_NO_RETRY, g_task_get_cancellable(task),
	                              on_device_token, task);
	/* The form held the device code: wipe our copy of it. */
	matrix_secure_wipe(g_hash_table_lookup(form, "device_code"), strlen(self->device_code));
}

/**
 * matrix_login_oidc_poll_device_token_async:
 * @self: a #MatrixLoginOidc after matrix_login_oidc_request_device_authorization_finish()
 * @http: the #MatrixHttp for the homeserver
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the login completes or fails
 * @user_data: data for @callback
 *
 * Polls the token endpoint at the server's interval until the user approves the device authorization on another device, then checks with `/account/whoami` that the token belongs to the requested device.  A denial fails with %G_IO_ERROR_PERMISSION_DENIED, an expired code with %G_IO_ERROR_TIMED_OUT.
 */
void
matrix_login_oidc_poll_device_token_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	TokenData *data;
	GTask *task;

	g_return_if_fail(MATRIX_IS_LOGIN_OIDC(self));
	g_return_if_fail(MATRIX_IS_HTTP(http));

	task = g_task_new(self, cancellable, callback, user_data);
	if (self->device_code == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "No device authorization in progress");
		g_object_unref(task);
		return;
	}
	data = g_new0(TokenData, 1);
	data->http = g_object_ref(http);
	g_task_set_task_data(task, data, token_data_free);
	poll_device_token(task);
}

/**
 * matrix_login_oidc_poll_device_token_finish:
 * @self: a #MatrixLoginOidc
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the new session
 */
MatrixSession *
matrix_login_oidc_poll_device_token_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
){
	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Refresh ─────────────────────────────────────────────────────────── */

static void
on_refreshed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	TokenData *data;
	JsonNode *node;
	MatrixSession *fresh;
	GError *error;
	guint status;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;
	node = matrix_http_request_url_finish(MATRIX_HTTP(source), result, &status, &error);
	if (node == NULL)
	{
		matrix_auth_note_failure_internal(task, error, status);
		check_client_rejected(MATRIX_LOGIN_OIDC(g_task_get_source_object(task)), error);
	}
	if (node == NULL || !parse_token_response(node, data, &error))
	{
		matrix_json_node_free_wiped(node);
		g_task_return_error(task, error);
		return;
	}
	matrix_json_node_free_wiped(node);

	/* A rotated refresh token replaces the old one; absent means keep. */
	fresh = matrix_session_copy(data->base);
	matrix_session_set_access_token(fresh, data->access_token);
	if (data->refresh_token != NULL)
		matrix_session_set_refresh_token(fresh, data->refresh_token);
	matrix_session_set_expires_in_ms(fresh, data->expires_in_ms);
	g_task_return_pointer(task, fresh, (GDestroyNotify)matrix_session_free);
}

/*
 * same_origin:
 *
 * Whether two URLs share scheme, host and port (RFC 6454), the default
 * port of the scheme standing in for an absent one.
 */
static gboolean
same_origin(
	const gchar *a,
	const gchar *b
){
	g_autoptr(GUri) ua = NULL;
	g_autoptr(GUri) ub = NULL;
	gint pa;
	gint pb;

	if (a == NULL || b == NULL)
		return FALSE;
	ua = g_uri_parse(a, G_URI_FLAGS_NONE, NULL);
	ub = g_uri_parse(b, G_URI_FLAGS_NONE, NULL);
	if (ua == NULL || ub == NULL || g_uri_get_host(ua) == NULL || g_uri_get_host(ub) == NULL ||
	    g_ascii_strcasecmp(g_uri_get_scheme(ua), g_uri_get_scheme(ub)) != 0 ||
	    g_ascii_strcasecmp(g_uri_get_host(ua), g_uri_get_host(ub)) != 0)
		return FALSE;
	pa = g_uri_get_port(ua);
	pb = g_uri_get_port(ub);
	if (pa < 0)
		pa = g_ascii_strcasecmp(g_uri_get_scheme(ua), "https") == 0 ? 443 : 80;
	if (pb < 0)
		pb = g_ascii_strcasecmp(g_uri_get_scheme(ub), "https") == 0 ? 443 : 80;
	return pa == pb;
}

/*
 * token_endpoint_allowed:
 *
 * The refresh token goes only to the token endpoint pinned in @session
 * at login; a session from before pinning accepts only an endpoint on
 * the origin of the issuer it was created with.  Either way a homeserver
 * that rewrites its OAuth 2.0 metadata cannot collect the refresh token.
 */
static gboolean
token_endpoint_allowed(
	MatrixLoginOidc     *self,
	const MatrixSession *session
){
	const gchar *pinned;

	pinned = matrix_session_get_oidc_token_endpoint(session);
	if (pinned != NULL)
		return g_strcmp0(pinned, self->token_endpoint) == 0;
	return same_origin(self->token_endpoint, matrix_session_get_oidc_issuer(session));
}

/**
 * matrix_login_oidc_refresh_async:
 * @self: a discovered #MatrixLoginOidc
 * @http: the #MatrixHttp for the homeserver
 * @session: the session whose refresh token to use
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the refresh completes
 * @user_data: data for @callback
 *
 * Runs the `refresh_token` grant at the token endpoint.  The client id is
 * this object's, or else the session's.  The result is a new session;
 * @session is not modified.
 *
 * The refresh token is sent only to the token endpoint pinned in
 * @session (matrix_session_get_oidc_token_endpoint()); a session without
 * one (saved by an older version) accepts only an endpoint on its
 * issuer's origin, and the refreshed session pins it.  Anything else
 * fails with %MATRIX_ERROR_UNTRUSTED before a request is made.
 */
void
matrix_login_oidc_refresh_async(
	MatrixLoginOidc     *self,
	MatrixHttp          *http,
	const MatrixSession *session,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(GHashTable) form = NULL;
	const gchar *client_id;
	TokenData *data;
	GTask *task;

	g_return_if_fail(MATRIX_IS_LOGIN_OIDC(self));
	g_return_if_fail(MATRIX_IS_HTTP(http));
	g_return_if_fail(session != NULL);

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_login_oidc_refresh_async);
	client_id = self->client_id != NULL ? self->client_id : matrix_session_get_oidc_client_id(session);
	if (!self->discovered || client_id == NULL || matrix_session_get_refresh_token(session) == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Refresh needs discovered metadata, a client id and a refresh token");
		g_object_unref(task);
		return;
	}

	if (!token_endpoint_allowed(self, session))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "The OAuth 2.0 token endpoint is not the one this session was issued by; "
		                        "not sending the refresh token");
		g_object_unref(task);
		return;
	}

	data = g_new0(TokenData, 1);
	data->http = g_object_ref(http);
	data->base = matrix_session_copy(session);
	/* pin it for sessions that predate pinning (the check above passed) */
	if (matrix_session_get_oidc_token_endpoint(data->base) == NULL)
		matrix_session_set_oidc_token_endpoint(data->base, self->token_endpoint);
	g_task_set_task_data(task, data, token_data_free);

	form = new_form();
	g_hash_table_insert(form, "grant_type", g_strdup("refresh_token"));
	g_hash_table_insert(form, "refresh_token", g_strdup(matrix_session_get_refresh_token(session)));
	g_hash_table_insert(form, "client_id", g_strdup(client_id));
	matrix_http_request_url_async(http, "POST", self->token_endpoint, form, NULL,
	                              MATRIX_HTTP_FLAG_NO_AUTH | MATRIX_HTTP_FLAG_NO_RETRY,
	                              cancellable, on_refreshed, task);
}

/**
 * matrix_login_oidc_refresh_finish:
 * @self: a #MatrixLoginOidc
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_login_oidc_refresh_async().
 *
 * Returns: (transfer full) (nullable): the refreshed session
 */
MatrixSession *
matrix_login_oidc_refresh_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Revocation (RFC 7009) ───────────────────────────────────────────── */

static void
on_revoked(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *node;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	node = matrix_http_request_url_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	json_node_unref(node);
	g_task_return_boolean(task, TRUE);
}

/**
 * matrix_login_oidc_revoke_async:
 * @self: a discovered #MatrixLoginOidc
 * @http: the #MatrixHttp for the homeserver
 * @token: the access or refresh token to revoke
 * @token_type_hint: (nullable): `access_token` or `refresh_token`
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when revocation completes
 * @user_data: data for @callback
 *
 * Revokes a token at the revocation endpoint (the OAuth 2.0 equivalent
 * of logging out).  The endpoint must be on the issuer's origin (scheme,
 * host and port), else this fails with %MATRIX_ERROR_UNTRUSTED and the
 * token is not sent.
 */
void
matrix_login_oidc_revoke_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	const gchar        *token,
	const gchar        *token_type_hint,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) form = NULL;
	GTask *task;

	g_return_if_fail(MATRIX_IS_LOGIN_OIDC(self));
	g_return_if_fail(MATRIX_IS_HTTP(http));
	g_return_if_fail(token != NULL);

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_login_oidc_revoke_async);
	if (!self->discovered || self->revocation_endpoint == NULL || self->client_id == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "No revocation endpoint or client id");
		g_object_unref(task);
		return;
	}
	/* a token is only ever handed to the issuer's own origin */
	if (!same_origin(self->revocation_endpoint, self->issuer))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "The revocation endpoint is not on the issuer's origin");
		g_object_unref(task);
		return;
	}

	form = new_form();
	g_hash_table_insert(form, "token", g_strdup(token));
	g_hash_table_insert(form, "client_id", g_strdup(self->client_id));
	if (token_type_hint != NULL)
		g_hash_table_insert(form, "token_type_hint", g_strdup(token_type_hint));
	matrix_http_request_url_async(http, "POST", self->revocation_endpoint, form, NULL,
	                              MATRIX_HTTP_FLAG_NO_AUTH | MATRIX_HTTP_FLAG_ALLOW_EMPTY_BODY,
	                              cancellable, on_revoked, task);
}

/**
 * matrix_login_oidc_revoke_finish:
 * @self: a #MatrixLoginOidc
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_login_oidc_revoke_async().
 *
 * Returns: %TRUE if the token was revoked
 */
gboolean
matrix_login_oidc_revoke_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}
