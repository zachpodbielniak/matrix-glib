/* matrix-rtc-livekit.c - the LiveKit signalling client (WebSocket + protobuf)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Connects to `{sfu}/rtc?access_token=JWT&auto_subscribe=1&protocol=15&
 * sdk=...&version=...` over libsoup's WebSocket client (TLS verified as
 * for every other connection; ws:// only for loopback) and exchanges
 * binary SignalRequest / SignalResponse frames.  Incoming frames are
 * bounded (1 MiB) and decoded defensively; a malformed one is dropped and
 * counted, and too many of them close the connection.  Text frames are
 * not part of the protocol and are ignored.  After the JoinResponse the
 * client pings at the server's interval and reports the connection lost
 * when no pong arrives within the server's timeout.  The access token is
 * in the URL (as LiveKit requires) and is never logged.
 */

#include "rtc/matrix-rtc-livekit-private.h"
#include "rtc/matrix-rtc-private.h"
#include "http/matrix-soup-session-private.h"
#include "util/matrix-source.h"

#include <libsoup/soup.h>
#include <string.h>

struct _MatrixRtcLivekitSignal
{
	GObject                  parent_instance;

	SoupSession             *soup;
	SoupWebsocketConnection *ws;
	gulong                   message_handler;
	gulong                   closed_handler;
	guint                    bad_frames;
	guint                    ping_source;
	gint                     ping_timeout_s;
	gint64                   last_pong;      /* monotonic us */
	gboolean                 lost;
};

enum
{
	SIGNAL_RESPONSE,
	SIGNAL_DISCONNECTED,
	N_SIGNALS
};

static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcLivekitSignal, matrix_rtc_livekit_signal, G_TYPE_OBJECT)

static void
drop_socket(
	MatrixRtcLivekitSignal *self
){
	g_clear_handle_id(&self->ping_source, matrix_source_remove);
	if (self->ws != NULL)
	{
		g_clear_signal_handler(&self->message_handler, self->ws);
		g_clear_signal_handler(&self->closed_handler, self->ws);
		if (soup_websocket_connection_get_state(self->ws) == SOUP_WEBSOCKET_STATE_OPEN)
			soup_websocket_connection_close(self->ws, SOUP_WEBSOCKET_CLOSE_NORMAL, NULL);
		g_clear_object(&self->ws);
	}
}

static void
matrix_rtc_livekit_signal_dispose(
	GObject *object
){
	MatrixRtcLivekitSignal *self;

	self = MATRIX_RTC_LIVEKIT_SIGNAL(object);
	drop_socket(self);
	matrix_context_release(object);
	g_clear_object(&self->soup);
	G_OBJECT_CLASS(matrix_rtc_livekit_signal_parent_class)->dispose(object);
}

static void
matrix_rtc_livekit_signal_class_init(
	MatrixRtcLivekitSignalClass *klass
){
	G_OBJECT_CLASS(klass)->dispose = matrix_rtc_livekit_signal_dispose;

	/* response(MatrixRtcLkResponse *): valid during the emission only. */
	signals[SIGNAL_RESPONSE] = g_signal_new("response", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_POINTER);
	/* disconnected(gboolean lost): lost is TRUE for a failure/timeout. */
	signals[SIGNAL_DISCONNECTED] = g_signal_new("disconnected", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_BOOLEAN);
}

static void
matrix_rtc_livekit_signal_init(
	MatrixRtcLivekitSignal *self
){
	matrix_context_capture(G_OBJECT(self));
}

/*
 * matrix_rtc_livekit_signal_new:
 * @proxy: (nullable): the client's proxy (matrix_http_get_proxy()), or %NULL
 *   for the system's settings
 *
 * As the client's own transport, a configured @proxy is used for every
 * host and never falls back to a direct connection.
 */
MatrixRtcLivekitSignal *
matrix_rtc_livekit_signal_new(
	const gchar *proxy
){
	MatrixRtcLivekitSignal *self;
	g_autoptr(GProxyResolver) resolver = NULL;

	self = g_object_new(MATRIX_RTC_TYPE_LIVEKIT_SIGNAL, NULL);
	if (proxy != NULL)
		resolver = g_simple_proxy_resolver_new(proxy, NULL);
	self->soup = matrix_soup_session_new_internal(NULL, resolver);
	return self;
}

/* The signalling URL (contains the token: never log it). */
gchar *
matrix_rtc_livekit_signal_build_url(
	const gchar *sfu_url,
	const gchar *jwt,
	GError     **error
){
	g_autofree gchar *escaped = NULL;
	gsize len;

	if (!matrix_rtc_check_service_url(sfu_url, TRUE, TRUE, error))
		return NULL;
	if (!matrix_rtc_is_bounded_string(jwt, MATRIX_RTC_MAX_JWT_LEN) || strchr(sfu_url, '?') != NULL ||
	    strchr(sfu_url, '#') != NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid SFU URL or token");
		return NULL;
	}
	len = strlen(sfu_url);
	while (len > 0 && sfu_url[len - 1] == '/')
		len--;
	escaped = g_uri_escape_string(jwt, NULL, FALSE);
	return g_strdup_printf("%.*s/rtc?access_token=%s&auto_subscribe=1&adaptive_stream=0&protocol="
	                       MATRIX_RTC_LK_PROTOCOL_VERSION "&sdk=matrix-glib&version=%s",
	                       (gint)len, sfu_url, escaped, matrix_glib_get_version());
}

static void
on_ws_message(
	SoupWebsocketConnection *ws,
	gint                     type,
	GBytes                  *message,
	gpointer                 user_data
){
	MatrixRtcLivekitSignal *self;
	g_autoptr(MatrixRtcLkResponse) response = NULL;
	g_autoptr(GError) error = NULL;
	const guint8 *data;
	gsize len;

	self = user_data;
	/* Once closing, nothing more is read. */
	if (type != SOUP_WEBSOCKET_DATA_BINARY || soup_websocket_connection_get_state(ws) != SOUP_WEBSOCKET_STATE_OPEN)
		return;
	data = g_bytes_get_data(message, &len);
	response = matrix_rtc_lk_response_decode(data, len, &error);
	if (response == NULL)
	{
		self->bad_frames++;
		g_debug("MatrixRTC: dropped a malformed LiveKit frame: %s", error->message);
		if (self->bad_frames >= MATRIX_RTC_LK_MAX_BAD_FRAMES)
		{
			self->lost = TRUE;
			soup_websocket_connection_close(ws, SOUP_WEBSOCKET_CLOSE_PROTOCOL_ERROR, NULL);
		}
		return;
	}
	if (response->kind == MATRIX_RTC_LK_RESP_PONG || response->kind == MATRIX_RTC_LK_RESP_PONG_RESP)
		self->last_pong = g_get_monotonic_time();
	if (response->kind != MATRIX_RTC_LK_RESP_NONE)
		g_signal_emit(self, signals[SIGNAL_RESPONSE], 0, response);
}

static void
on_ws_closed(
	SoupWebsocketConnection *ws,
	gpointer                 user_data
){
	MatrixRtcLivekitSignal *self;
	gboolean lost;

	self = user_data;
	lost = self->lost || soup_websocket_connection_get_close_code(ws) != SOUP_WEBSOCKET_CLOSE_NORMAL;
	g_object_ref(self);
	drop_socket(self);
	g_signal_emit(self, signals[SIGNAL_DISCONNECTED], 0, lost);
	g_object_unref(self);
}

static void
on_ws_connected(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	MatrixRtcLivekitSignal *self;
	SoupWebsocketConnection *ws;
	GError *error;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	ws = soup_session_websocket_connect_finish(SOUP_SESSION(source), result, &error);
	if (ws == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	self->ws = ws;
	soup_websocket_connection_set_max_incoming_payload_size(ws, MATRIX_RTC_LK_MAX_FRAME);
	soup_websocket_connection_set_keepalive_interval(ws, 0);
	self->message_handler = g_signal_connect(ws, "message", G_CALLBACK(on_ws_message), self);
	self->closed_handler = g_signal_connect(ws, "closed", G_CALLBACK(on_ws_closed), self);
	self->bad_frames = 0;
	self->lost = FALSE;
	g_task_return_boolean(task, TRUE);
}

/* Opens the signalling WebSocket. */
void
matrix_rtc_livekit_signal_connect_async(
	MatrixRtcLivekitSignal *self,
	const gchar            *sfu_url,
	const gchar            *jwt,
	GCancellable           *cancellable,
	GAsyncReadyCallback     callback,
	gpointer                user_data
){
	g_autoptr(SoupMessage) msg = NULL;
	g_autofree gchar *url = NULL;
	g_autofree gchar *http_url = NULL;
	GError *error;
	GTask *task;

	task = g_task_new(self, cancellable, callback, user_data);
	error = NULL;
	drop_socket(self);
	url = matrix_rtc_livekit_signal_build_url(sfu_url, jwt, &error);
	if (url == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	/* libsoup takes http(s) URLs for WebSocket handshakes. */
	http_url = g_str_has_prefix(url, "wss:") ? g_strconcat("https:", url + 4, NULL)
	                                         : g_strconcat("http:", url + 3, NULL);
	msg = soup_message_new(SOUP_METHOD_GET, http_url);
	matrix_secure_wipe(url, strlen(url));
	matrix_secure_wipe(http_url, strlen(http_url));
	if (msg == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid SFU URL");
		g_object_unref(task);
		return;
	}
	soup_session_websocket_connect_async(self->soup, msg, NULL, NULL, G_PRIORITY_DEFAULT, cancellable,
	                                     on_ws_connected, task);
}

gboolean
matrix_rtc_livekit_signal_connect_finish(
	MatrixRtcLivekitSignal *self,
	GAsyncResult           *result,
	GError                **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* Sends one request; FALSE when the socket is not open. */
gboolean
matrix_rtc_livekit_signal_send(
	MatrixRtcLivekitSignal   *self,
	const MatrixRtcLkRequest *request
){
	g_autoptr(GBytes) bytes = NULL;

	if (!matrix_rtc_livekit_signal_is_open(self))
		return FALSE;
	bytes = matrix_rtc_lk_request_encode(request);
	soup_websocket_connection_send_message(self->ws, SOUP_WEBSOCKET_DATA_BINARY, bytes);
	return TRUE;
}

static gboolean
on_ping(
	gpointer user_data
){
	MatrixRtcLivekitSignal *self;
	g_autoptr(MatrixRtcLkRequest) ping = NULL;
	g_autoptr(MatrixRtcLkRequest) ping_req = NULL;
	gint64 now;

	self = user_data;
	now = g_get_monotonic_time();
	if (self->ping_timeout_s > 0 && now - self->last_pong > (gint64)self->ping_timeout_s * G_USEC_PER_SEC)
	{
		/* No pong within the server's timeout: the connection is dead. */
		self->ping_source = 0;
		self->lost = TRUE;
		if (self->ws != NULL && soup_websocket_connection_get_state(self->ws) == SOUP_WEBSOCKET_STATE_OPEN)
			soup_websocket_connection_close(self->ws, SOUP_WEBSOCKET_CLOSE_GOING_AWAY, NULL);
		return G_SOURCE_REMOVE;
	}
	ping = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_PING);
	ping->ping = g_get_real_time() / 1000;
	matrix_rtc_livekit_signal_send(self, ping);
	ping_req = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_PING_REQ);
	ping_req->ping = ping->ping;
	matrix_rtc_livekit_signal_send(self, ping_req);
	return G_SOURCE_CONTINUE;
}

/* Starts pinging (JoinResponse ping_interval / ping_timeout, seconds). */
void
matrix_rtc_livekit_signal_start_pings(
	MatrixRtcLivekitSignal *self,
	gint                    interval_s,
	gint                    timeout_s
){
	g_clear_handle_id(&self->ping_source, matrix_source_remove);
	if (interval_s <= 0)
		return;
	self->ping_timeout_s = CLAMP(timeout_s, 0, 3600);
	self->last_pong = g_get_monotonic_time();
	self->ping_source = matrix_timeout_add_seconds(matrix_context_of(G_OBJECT(self)), (guint)CLAMP(interval_s, 1, 3600), on_ping, self);
}

/* Closes cleanly (no "disconnected" emission). */
void
matrix_rtc_livekit_signal_close(
	MatrixRtcLivekitSignal *self
){
	drop_socket(self);
}

gboolean
matrix_rtc_livekit_signal_is_open(
	MatrixRtcLivekitSignal *self
){
	return self->ws != NULL && soup_websocket_connection_get_state(self->ws) == SOUP_WEBSOCKET_STATE_OPEN;
}

guint
matrix_rtc_livekit_signal_get_bad_frames(
	MatrixRtcLivekitSignal *self
){
	return self->bad_frames;
}
