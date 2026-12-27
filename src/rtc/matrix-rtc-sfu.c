/* matrix-rtc-sfu.c - OpenID tokens and LiveKit SFU credentials (JWT)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Two ways to a LiveKit token:
 *
 *   legacy  POST /_matrix/client/v3/user/{user}/openid/request_token, then
 *           POST {livekit_service_url}/sfu/get with
 *           {room, openid_token, device_id} -> {url, jwt}.  The identity is
 *           `user:device`, the LiveKit room is derived from the room id.
 *           The OpenID token goes only to the transport the session uses;
 *           it lets the service confirm our user id with the homeserver.
 *   MSC4195 POST /_matrix/client/v1/rtc/livekit/get_token (the unstable
 *           io.element.msc4195 path unless the server announces
 *           `org.matrix.msc4195.stable`) with {url, room_id, slot_id,
 *           member_id} -> {jwt}.  The homeserver mints the token; the
 *           identity is the hash of [user, member_id].
 *
 * Both answers are untrusted: the SFU URL must be wss:// (ws:// only on
 * loopback) and the JWT bounded.  Tokens are wiped when dropped.
 */

#include "rtc/matrix-rtc-sfu.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

struct _MatrixRtcSfuCredentials
{
	gint   ref_count;
	gchar *url;
	gchar *jwt;
	gchar *identity;
};

G_DEFINE_BOXED_TYPE(MatrixRtcSfuCredentials, matrix_rtc_sfu_credentials,
                    matrix_rtc_sfu_credentials_ref, matrix_rtc_sfu_credentials_unref)

/**
 * matrix_rtc_sfu_credentials_new:
 * @url: the SFU WebSocket URL
 * @jwt: the access token
 * @identity: the participant identity
 *
 * Returns: (transfer full): new credentials
 */
MatrixRtcSfuCredentials *
matrix_rtc_sfu_credentials_new(
	const gchar *url,
	const gchar *jwt,
	const gchar *identity
){
	MatrixRtcSfuCredentials *self;

	g_return_val_if_fail(url != NULL && jwt != NULL && identity != NULL, NULL);
	self = g_new0(MatrixRtcSfuCredentials, 1);
	self->ref_count = 1;
	self->url = g_strdup(url);
	self->jwt = g_strdup(jwt);
	self->identity = g_strdup(identity);
	return self;
}

/**
 * matrix_rtc_sfu_credentials_ref:
 * @self: credentials
 *
 * Returns: (transfer full): @self
 */
MatrixRtcSfuCredentials *
matrix_rtc_sfu_credentials_ref(
	MatrixRtcSfuCredentials *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_rtc_sfu_credentials_unref:
 * @self: (transfer full): credentials
 *
 * Drops a reference; the token is wiped with the last one.
 */
void
matrix_rtc_sfu_credentials_unref(
	MatrixRtcSfuCredentials *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->url);
	matrix_secure_free_string(self->jwt);
	g_free(self->identity);
	g_free(self);
}

/**
 * matrix_rtc_sfu_credentials_get_url:
 * @self: credentials
 *
 * Returns: (transfer none): the SFU WebSocket URL
 */
const gchar *
matrix_rtc_sfu_credentials_get_url(
	MatrixRtcSfuCredentials *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->url;
}

/**
 * matrix_rtc_sfu_credentials_get_jwt:
 * @self: credentials
 *
 * Returns: (transfer none): the access token (secret; never log it)
 */
const gchar *
matrix_rtc_sfu_credentials_get_jwt(
	MatrixRtcSfuCredentials *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->jwt;
}

/**
 * matrix_rtc_sfu_credentials_get_identity:
 * @self: credentials
 *
 * Returns: (transfer none): the participant identity
 */
const gchar *
matrix_rtc_sfu_credentials_get_identity(
	MatrixRtcSfuCredentials *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->identity;
}

/* ── OpenID ──────────────────────────────────────────────────────────── */

static void
on_openid(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	JsonObject *body;
	JsonObject *token;
	gint64 expires;

	task = user_data;
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	body = json_node_get_object(root);
	if (!matrix_rtc_is_bounded_string(matrix_rtc_json_string(body, "access_token"), 4096) ||
	    !matrix_rtc_is_bounded_string(matrix_rtc_json_string(body, "token_type"), 64) ||
	    !matrix_id_is_valid_server_name(matrix_rtc_json_string(body, "matrix_server_name")) ||
	    !matrix_rtc_json_int(body, "expires_in", &expires) || expires <= 0)
	{
		matrix_rtc_json_wipe(body);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed OpenID token response");
		return;
	}
	/* A private copy of exactly the four fields; the response is wiped. */
	token = json_object_new();
	json_object_set_string_member(token, "access_token", matrix_rtc_json_string(body, "access_token"));
	json_object_set_string_member(token, "token_type", matrix_rtc_json_string(body, "token_type"));
	json_object_set_string_member(token, "matrix_server_name", matrix_rtc_json_string(body, "matrix_server_name"));
	json_object_set_int_member(token, "expires_in", expires);
	matrix_rtc_json_wipe(body);
	g_task_return_pointer(task, token, (GDestroyNotify)json_object_unref);
}

/**
 * matrix_rtc_request_openid_token_async:
 * @client: a logged-in #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Requests an OpenID token (`POST /user/{userId}/openid/request_token`),
 * which a third party (the MatrixRTC authorisation service) can use to
 * confirm our user id with the homeserver.
 */
void
matrix_rtc_request_openid_token_async(
	MatrixClient        *client,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(JsonObject) empty = NULL;
	g_autoptr(JsonNode) body = NULL;
	g_autofree gchar *user = NULL;
	g_autofree gchar *path = NULL;
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(client));
	task = g_task_new(client, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_request_openid_token_async);
	if (matrix_client_get_user_id(client) == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The client is not logged in");
		g_object_unref(task);
		return;
	}
	user = matrix_http_escape_path_segment(matrix_client_get_user_id(client));
	path = g_strconcat("/_matrix/client/v3/user/", user, "/openid/request_token", NULL);
	empty = json_object_new();
	body = matrix_rtc_json_node(empty);
	matrix_http_request_async(matrix_client_get_http(client), "POST", path, NULL, body, MATRIX_HTTP_FLAG_NONE,
	                          cancellable, on_openid, task);
}

/**
 * matrix_rtc_request_openid_token_finish:
 * @client: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): `{access_token, token_type,
 *   matrix_server_name, expires_in}`; wipe it when done
 */
JsonObject *
matrix_rtc_request_openid_token_finish(
	MatrixClient *client,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, client), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── SFU credentials ─────────────────────────────────────────────────── */

typedef struct
{
	MatrixRtcTransport *transport;
	gchar              *identity;
	gboolean            own;        /* our own transport: loopback SFU allowed */
} SfuData;

static void
sfu_data_free(
	gpointer data
){
	SfuData *s;

	s = data;
	g_clear_object(&s->transport);
	g_free(s->identity);
	g_free(s);
}

/* Validates a token answer and completes @task with credentials. */
static void
complete_with(
	GTask       *task,
	JsonObject  *body,
	const gchar *fallback_url
){
	SfuData *s;
	const gchar *url;
	const gchar *jwt;
	g_autoptr(GError) error = NULL;

	s = g_task_get_task_data(task);
	url = matrix_rtc_json_string(body, "url");
	if (url == NULL)
		url = fallback_url;
	jwt = matrix_rtc_json_string(body, "jwt");
	if (!matrix_rtc_is_bounded_string(jwt, MATRIX_RTC_MAX_JWT_LEN))
	{
		matrix_rtc_json_wipe(body);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "The SFU token answer has no valid jwt");
		return;
	}
	/* a loopback SFU only from our own service (local development) */
	if (!matrix_rtc_check_service_url(url, TRUE, s->own, &error))
	{
		matrix_rtc_json_wipe(body);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "The SFU URL is not acceptable: %s",
		                        error->message);
		return;
	}
	g_task_return_pointer(task, matrix_rtc_sfu_credentials_new(url, jwt, s->identity),
	                      (GDestroyNotify)matrix_rtc_sfu_credentials_unref);
	matrix_rtc_json_wipe(body);
}

static void
on_token_answer(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	SfuData *s;
	guint status;

	task = user_data;
	s = g_task_get_task_data(task);
	error = NULL;
	status = 0;
	root = matrix_http_request_url_finish(MATRIX_HTTP(source), result, &status, &error);
	if (root == NULL)
	{
		/* only a game asks for a slot */
		if (matrix_rtc_session_is_game_internal(g_task_get_source_object(task)) && (status == 404 || status == 405))
		{
			g_clear_error(&error);
			error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
			                            "The MatrixRTC authorisation service has tokens for calls only, not for games "
			                            "(it has no /get_token)");
		}
		g_task_return_error(task, error);
		return;
	}
	complete_with(task, json_node_get_object(root), matrix_rtc_transport_get_url(s->transport));
}

static void
on_get_token_answer(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	SfuData *s;

	task = user_data;
	s = g_task_get_task_data(task);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	/* MSC4195: the SFU URL is the one we asked for. */
	if (json_object_has_member(json_node_get_object(root), "url"))
		json_object_remove_member(json_node_get_object(root), "url");
	complete_with(task, json_node_get_object(root), matrix_rtc_transport_get_url(s->transport));
}

static void
on_openid_for_sfu(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	g_autoptr(JsonObject) token = NULL;
	g_autoptr(JsonObject) body_object = NULL;
	g_autoptr(JsonNode) body = NULL;
	g_autofree gchar *url = NULL;
	GError *error;
	MatrixRtcSession *session;
	SfuData *s;
	const gchar *service;
	gsize len;

	task = user_data;
	session = g_task_get_source_object(task);
	s = g_task_get_task_data(task);
	error = NULL;
	token = matrix_rtc_request_openid_token_finish(MATRIX_CLIENT(source), result, &error);
	if (token == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	service = matrix_rtc_transport_get_livekit_service_url(s->transport);
	len = strlen(service);
	while (len > 0 && service[len - 1] == '/')
		len--;
	body_object = json_object_new();
	json_object_set_object_member(body_object, "openid_token", json_object_ref(token));
	if (matrix_rtc_session_is_game_internal(session))
	{
		/* `/sfu/get` knows no slot: its token is for the room's call, and
		 * a game must never end up in there. */
		JsonObject *member;

		url = g_strdup_printf("%.*s/get_token", (gint)len, service);
		json_object_set_string_member(body_object, "room_id",
		                              matrix_room_get_room_id(matrix_rtc_session_get_room(session)));
		json_object_set_string_member(body_object, "slot_id", matrix_rtc_session_get_slot_id_internal(session));
		member = json_object_new();
		json_object_set_string_member(member, "id", matrix_rtc_session_get_own_member_id(session));
		json_object_set_string_member(member, "claimed_user_id",
		                              matrix_client_get_user_id(matrix_rtc_session_get_client(session)));
		json_object_set_string_member(member, "claimed_device_id",
		                              matrix_client_get_device_id(matrix_rtc_session_get_client(session)));
		json_object_set_object_member(body_object, "member", member);
	}
	else
	{
		url = g_strdup_printf("%.*s/sfu/get", (gint)len, service);
		json_object_set_string_member(body_object, "room",
		                              matrix_room_get_room_id(matrix_rtc_session_get_room(session)));
		json_object_set_string_member(body_object, "device_id",
		                              matrix_client_get_device_id(matrix_rtc_session_get_client(session)));
	}
	body = matrix_rtc_json_node(body_object);
	/* NO_AUTH: the homeserver access token never goes to the service. */
	matrix_http_request_url_async(matrix_client_get_http(matrix_rtc_session_get_client(session)), "POST", url, NULL,
	                              body, MATRIX_HTTP_FLAG_NO_AUTH | MATRIX_HTTP_FLAG_NO_RETRY,
	                              g_task_get_cancellable(task), on_token_answer, task);
	/* The request serialised the body; wipe the token copies. */
	matrix_rtc_json_wipe(token);
}

/**
 * matrix_rtc_get_sfu_credentials_async:
 * @session: a joined #MatrixRtcSession (its member id and identity are used)
 * @transport: the transport to get a token for
 *   (matrix_rtc_session_get_active_transport())
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Obtains the SFU URL and JWT: through the legacy JWT service
 * (`/sfu/get`, with an OpenID token; `/get_token` for a game session,
 * %MATRIX_ERROR_NOT_SUPPORTED when it has none) for a `livekit` transport, through
 * the homeserver's MSC4195 `get_token` for an `m.livekit` one.  The
 * OpenID token goes only to a trusted service
 * (matrix_rtc_session_is_transport_trusted(): our own, or one the user
 * accepted), else this fails with %MATRIX_ERROR_UNTRUSTED before any
 * request; an SFU URL on a loopback host is accepted only from our own.
 */
void
matrix_rtc_get_sfu_credentials_async(
	MatrixRtcSession    *session,
	MatrixRtcTransport  *transport,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	SfuData *s;
	MatrixClient *client;

	g_return_if_fail(MATRIX_RTC_IS_SESSION(session));
	g_return_if_fail(MATRIX_RTC_IS_TRANSPORT(transport));
	task = g_task_new(session, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_get_sfu_credentials_async);
	client = matrix_rtc_session_get_client(session);
	if (matrix_rtc_session_get_own_member_id(session) == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Join the session first");
		g_object_unref(task);
		return;
	}
	s = g_new0(SfuData, 1);
	s->transport = g_object_ref(transport);
	s->own = matrix_rtc_session_get_own_transport(session) == transport ||
	         (matrix_rtc_session_get_own_transport(session) != NULL &&
	          matrix_rtc_transport_equal(matrix_rtc_session_get_own_transport(session), transport));
	g_task_set_task_data(task, s, sfu_data_free);

	if (matrix_rtc_transport_uses_hashed_identity(transport))
	{
		g_autoptr(JsonObject) body_object = NULL;
		g_autoptr(JsonNode) body = NULL;
		MatrixServerInfo *info;
		const gchar *path;

		s->identity = matrix_rtc_hash_identity(matrix_client_get_user_id(client),
		                                       matrix_rtc_session_get_own_member_id(session));
		info = matrix_client_get_server_info(client);
		path = info != NULL && matrix_server_info_has_feature(info, "org.matrix.msc4195.stable")
			? "/_matrix/client/v1/rtc/livekit/get_token"
			: "/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token";
		body_object = json_object_new();
		json_object_set_string_member(body_object, "url", matrix_rtc_transport_get_url(transport));
		json_object_set_string_member(body_object, "room_id",
		                              matrix_room_get_room_id(matrix_rtc_session_get_room(session)));
		json_object_set_string_member(body_object, "slot_id", matrix_rtc_session_get_slot_id_internal(session));
		json_object_set_string_member(body_object, "member_id", matrix_rtc_session_get_own_member_id(session));
		body = matrix_rtc_json_node(body_object);
		matrix_http_request_async(matrix_client_get_http(client), "POST", path, NULL, body, MATRIX_HTTP_FLAG_NONE,
		                          cancellable, on_get_token_answer, task);
		return;
	}
	if (matrix_rtc_transport_get_livekit_service_url(transport) == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "The transport has no JWT service");
		g_object_unref(task);
		return;
	}
	/* The OpenID token proves our Matrix id to whoever receives it: only
	 * our own service, or one the user accepted for this session. */
	if (!matrix_rtc_session_is_transport_trusted(session, transport))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "The JWT service is not ours and was not accepted; not sending the OpenID token");
		g_object_unref(task);
		return;
	}
	if (!s->own && matrix_rtc_session_get_own_transport(session) != NULL)
		s->own = matrix_rtc_service_url_equal(matrix_rtc_transport_get_livekit_service_url(transport),
			matrix_rtc_transport_get_livekit_service_url(matrix_rtc_session_get_own_transport(session)));
	s->identity = matrix_rtc_session_is_game_internal(session)
		? g_strdup(matrix_rtc_session_get_own_livekit_identity(session))
		: g_strconcat(matrix_client_get_user_id(client), ":", matrix_client_get_device_id(client), NULL);
	matrix_rtc_request_openid_token_async(client, cancellable, on_openid_for_sfu, task);
}

/**
 * matrix_rtc_get_sfu_credentials_finish:
 * @session: a #MatrixRtcSession
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the credentials
 */
MatrixRtcSfuCredentials *
matrix_rtc_get_sfu_credentials_finish(
	MatrixRtcSession *session,
	GAsyncResult     *result,
	GError          **error
){
	g_return_val_if_fail(g_task_is_valid(result, session), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}
