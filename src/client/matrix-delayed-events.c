/* matrix-delayed-events.c - messages sent later by the homeserver (MSC4140)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A delayed event is a room event the homeserver holds and sends by
 * itself once its delay is over, even while every client of the user is
 * offline ("send later").  It is sent with the normal send endpoint and
 * the `org.matrix.msc4140.delay` query parameter; the answer is a
 * `delay_id`, with which it can be cancelled, restarted or sent now
 * (POST /delayed_events/{delay_id}).
 *
 * In an encrypted room the content is encrypted now, with the room's
 * current Megolm session, exactly as a message sent now would be: the
 * homeserver never sees the plaintext.  Members who join before the event
 * is sent cannot read it (they never received that session), as with any
 * message sent before they joined.
 */

#include "matrix-glib.h"
#include "client/matrix-client-private.h"
#include "rooms/matrix-room-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define DELAYED_PREFIX "/_matrix/client/unstable/org.matrix.msc4140"
#define DELAY_PARAM    "org.matrix.msc4140.delay"
/* the most delay ids matrix_client_get_delayed_events_finish() returns */
#define MAX_LISTED     (1000)
/* bounded strings the server sends back */
#define MAX_ID_LEN     (255)

/**
 * matrix_delayed_action_get_type:
 *
 * Registers #MatrixDelayedAction.
 *
 * Returns: the #GType of #MatrixDelayedAction
 */
GType
matrix_delayed_action_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_DELAYED_ACTION_CANCEL, "MATRIX_DELAYED_ACTION_CANCEL", "cancel" },
		{ MATRIX_DELAYED_ACTION_RESTART, "MATRIX_DELAYED_ACTION_RESTART", "restart" },
		{ MATRIX_DELAYED_ACTION_SEND, "MATRIX_DELAYED_ACTION_SEND", "send" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixDelayedAction"), values));
	return (GType)type_id;
}

/* A bounded, printable id from the server, or NULL. */
static const gchar *
server_id(
	JsonObject  *object,
	const gchar *member
){
	JsonNode *node = object != NULL ? json_object_get_member(object, member) : NULL;
	const gchar *id;
	const gchar *p;

	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING)
		return NULL;
	id = json_node_get_string(node);
	if (*id == '\0' || strlen(id) > MAX_ID_LEN)
		return NULL;
	for (p = id; *p != '\0'; p++)
		if ((guchar)*p < 0x21 || (guchar)*p > 0x7e)
			return NULL;
	return id;
}

/**
 * matrix_client_supports_delayed_events:
 * @self: a #MatrixClient
 *
 * Whether the homeserver advertised delayed events
 * (%MATRIX_DELAYED_EVENTS_FEATURE in `/versions`; see
 * matrix_client_get_server_info()).  Without it,
 * matrix_client_send_delayed_event_async() is refused by the server and
 * an application keeps the message itself.
 *
 * Returns: %TRUE if delayed events can be sent
 */
gboolean
matrix_client_supports_delayed_events(
	MatrixClient *self
){
	MatrixServerInfo *info;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	info = matrix_client_get_server_info(self);
	return info != NULL && matrix_server_info_has_feature(info, MATRIX_DELAYED_EVENTS_FEATURE);
}

/* ── Sending ─────────────────────────────────────────────────────────── */

typedef struct
{
	gchar      *room_id;
	gchar      *event_type;
	JsonObject *content;
	guint64     delay_ms;
} SendData;

static void
send_data_free(
	SendData *sd
){
	g_free(sd->room_id);
	g_free(sd->event_type);
	g_clear_pointer(&sd->content, json_object_unref);
	g_free(sd);
}

static void
on_delayed_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	g_autoptr(JsonNode) root = NULL;
	GError *error = NULL;
	const gchar *delay_id;

	root = matrix_client_finish_node_internal(MATRIX_CLIENT(source), result, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	delay_id = JSON_NODE_HOLDS_OBJECT(root) ? server_id(json_node_get_object(root), "delay_id") : NULL;
	if (delay_id == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "The server answered a delayed event without a delay_id");
		return;
	}
	g_task_return_pointer(task, g_strdup(delay_id), g_free);
}

/* PUT /rooms/{room}/send/{type}/{txn}?org.matrix.msc4140.delay=ms */
static void
delayed_send(
	GTask *task
){
	MatrixClient *self = g_task_get_source_object(task);
	SendData *sd = g_task_get_task_data(task);
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *room = NULL;
	g_autofree gchar *type = NULL;
	g_autofree gchar *txn = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *delay = NULL;

	room = matrix_http_escape_path_segment(sd->room_id);
	type = matrix_http_escape_path_segment(sd->event_type);
	txn = matrix_http_new_transaction_id();
	path = g_strconcat("/_matrix/client/v3/rooms/", room, "/send/", type, "/", txn, NULL);
	delay = g_strdup_printf("%" G_GUINT64_FORMAT, sd->delay_ms);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)DELAY_PARAM, delay);
	matrix_client_request_internal(self, matrix_client_send_delayed_event_async, "PUT", path, query,
	                               json_object_ref(sd->content), g_task_get_cancellable(task), on_delayed_sent,
	                               task);
}

static void
on_delayed_encrypted(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task = G_TASK(user_data);
	SendData *sd = g_task_get_task_data(task);
	GError *error = NULL;
	JsonObject *encrypted;
	MatrixRoom *room;

	encrypted = matrix_encryptor_encrypt_finish(MATRIX_ENCRYPTOR(source), result, &error);
	if (encrypted == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	room = matrix_client_get_room(MATRIX_CLIENT(g_task_get_source_object(task)), sd->room_id);
	if (room != NULL && !matrix_room_check_event_size_internal(room, "m.room.encrypted", encrypted, FALSE, &error))
	{
		json_object_unref(encrypted);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	g_free(sd->event_type);
	sd->event_type = g_strdup("m.room.encrypted");
	json_object_unref(sd->content);
	sd->content = encrypted;
	delayed_send(task);
}

/**
 * matrix_client_send_delayed_event_async:
 * @self: a #MatrixClient
 * @room_id: a joined room
 * @event_type: the event type (`m.room.message`, ...)
 * @content: the event content (not changed; encrypted for an encrypted room)
 * @delay_ms: how long the homeserver waits before sending it (1 ms to
 *   %MATRIX_DELAYED_EVENTS_MAX_DELAY_MS)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the homeserver holds the event
 * @user_data: data for @callback
 *
 * Hands a room event to the homeserver to send after @delay_ms, even
 * while no client of the user is online (MSC4140, "send later").  In an
 * encrypted room the content is encrypted now through the client's
 * #MatrixEncryptor, so the homeserver only holds ciphertext; without an
 * encryptor the call fails with %MATRIX_ERROR_UNTRUSTED and nothing is
 * sent.  The event does not enter the timeline until the homeserver
 * sends it.
 *
 * |[<!-- language="C" -->
 * g_autoptr(JsonObject) content = json_object_new ();
 * json_object_set_string_member (content, "msgtype", "m.text");
 * json_object_set_string_member (content, "body", "good morning");
 * if (matrix_client_supports_delayed_events (client))
 *   matrix_client_send_delayed_event_async (client, room_id, "m.room.message", content,
 *                                           8 * 60 * 60 * 1000, NULL, on_scheduled, self);
 * ]|
 *
 * The homeserver refuses it when it does not support delayed events, or
 * the delay is longer than it allows (`M_MAX_DELAY_EXCEEDED`, as a
 * #MATRIX_SERVER_ERROR).  An event that would be too large as sent
 * (matrix_room_measure_event()) fails with %MATRIX_ERROR_TOO_LARGE.
 */
void
matrix_client_send_delayed_event_async(
	MatrixClient        *self,
	const gchar         *room_id,
	const gchar         *event_type,
	JsonObject          *content,
	guint64              delay_ms,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	SendData *sd;
	MatrixRoom *room;
	MatrixEncryptor *encryptor;
	GError *error = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(content != NULL);
	if (!matrix_client_check_logged_in_internal(self, matrix_client_send_delayed_event_async, callback, user_data))
		return;
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_send_delayed_event_async);

	/* 1. The arguments: a room we are in, a type, a bounded delay. */
	room = room_id != NULL ? matrix_client_get_room(self, room_id) : NULL;
	if (room == NULL || event_type == NULL || *event_type == '\0' || strlen(event_type) > MAX_ID_LEN ||
	    delay_ms == 0 || delay_ms > MATRIX_DELAYED_EVENTS_MAX_DELAY_MS)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid delayed event");
		g_object_unref(task);
		return;
	}
	if (!matrix_room_check_event_size_internal(room, event_type, content, matrix_room_is_encrypted(room), &error))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	sd = g_new0(SendData, 1);
	sd->room_id = g_strdup(room_id);
	sd->event_type = g_strdup(event_type);
	sd->content = json_object_ref(content);
	sd->delay_ms = delay_ms;
	g_task_set_task_data(task, sd, (GDestroyNotify)send_data_free);

	/* 2. An encrypted room gets ciphertext only, never plaintext. */
	if (matrix_room_is_encrypted(room))
	{
		encryptor = matrix_client_get_encryptor(self);
		if (encryptor == NULL)
		{
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
			                        "The room is encrypted and no encryptor is set");
			g_object_unref(task);
			return;
		}
		matrix_encryptor_encrypt_async(encryptor, room, event_type, content, cancellable, on_delayed_encrypted,
		                               task);
		return;
	}
	delayed_send(task);
}

/**
 * matrix_client_send_delayed_event_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the `delay_id` the homeserver
 *   holds the event under, for matrix_client_update_delayed_event_async()
 */
gchar *
matrix_client_send_delayed_event_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Managing ────────────────────────────────────────────────────────── */

/**
 * matrix_client_update_delayed_event_async:
 * @self: a #MatrixClient
 * @delay_id: a delayed event's id (matrix_client_send_delayed_event_finish())
 * @action: cancel it, restart its delay, or send it now
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * `POST /delayed_events/{delay_id}` with the action.  A delayed event the
 * homeserver already sent (or that never existed) fails with
 * %MATRIX_SERVER_ERROR_NOT_FOUND, also when the server answers a bare
 * HTTP 404.  Rate-limited requests are retried; an empty success body
 * is a success.
 */
void
matrix_client_update_delayed_event_async(
	MatrixClient        *self,
	const gchar         *delay_id,
	MatrixDelayedAction  action,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	matrix_client_update_delayed_event_internal(self, delay_id, action, MATRIX_HTTP_FLAG_NONE, cancellable,
	                                            callback, user_data);
}

/* The management action answered: a 404 is the event gone (it was sent,
 * cancelled, or never existed), whatever the body says. */
static void
on_delayed_updated(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	g_autoptr(JsonNode) root = NULL;
	GError *error = NULL;
	guint status = 0;

	root = matrix_http_request_finish(MATRIX_HTTP(source), result, &status, &error);
	if (root != NULL)
	{
		g_task_return_boolean(task, TRUE);
		return;
	}
	if (status == 404 && !g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		g_clear_error(&error);
		g_set_error_literal(&error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND,
		                    "The homeserver holds no such delayed event");
	}
	g_task_return_error(task, error);
}

void
matrix_client_update_delayed_event_internal(
	MatrixClient        *self,
	const gchar         *delay_id,
	MatrixDelayedAction  action,
	MatrixHttpFlags      flags,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autofree gchar *id = NULL;
	g_autofree gchar *path = NULL;
	g_autoptr(JsonObject) object = NULL;
	g_autoptr(JsonNode) body = NULL;
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!matrix_client_check_logged_in_internal(self, matrix_client_update_delayed_event_async, callback,
	                                            user_data))
		return;
	if (delay_id == NULL || *delay_id == '\0' || strlen(delay_id) > MAX_ID_LEN ||
	    action > MATRIX_DELAYED_ACTION_SEND)
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_update_delayed_event_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid delayed event action");
		return;
	}
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_update_delayed_event_async);
	id = matrix_http_escape_path_segment(delay_id);
	path = g_strconcat(DELAYED_PREFIX "/delayed_events/", id, NULL);
	object = json_object_new();
	json_object_set_string_member(object, "action", action == MATRIX_DELAYED_ACTION_CANCEL ? "cancel"
	                                                : action == MATRIX_DELAYED_ACTION_RESTART ? "restart" : "send");
	body = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(body, object);
	/* an empty 200 is a success too: servers differ */
	matrix_http_request_async(matrix_client_get_http(self), "POST", path, NULL, body,
	                          flags | MATRIX_HTTP_FLAG_ALLOW_EMPTY_BODY, cancellable, on_delayed_updated, task);
}

/**
 * matrix_client_update_delayed_event_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_update_delayed_event_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Listing ─────────────────────────────────────────────────────────── */

static void
on_delayed_listed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GStrvBuilder) ids = NULL;
	GError *error = NULL;
	JsonNode *list;
	JsonArray *array;
	guint n;
	guint i;

	root = matrix_client_finish_node_internal(MATRIX_CLIENT(source), result, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	ids = g_strv_builder_new();
	list = JSON_NODE_HOLDS_OBJECT(root) ? json_object_get_member(json_node_get_object(root), "delayed_events") : NULL;
	array = list != NULL && JSON_NODE_HOLDS_ARRAY(list) ? json_node_get_array(list) : NULL;
	n = array != NULL ? MIN(json_array_get_length(array), MAX_LISTED) : 0;
	for (i = 0; i < n; i++)
	{
		JsonNode *item = json_array_get_element(array, i);
		const gchar *id;

		if (!JSON_NODE_HOLDS_OBJECT(item))
			continue;
		id = server_id(json_node_get_object(item), "delay_id");
		if (id != NULL)
			g_strv_builder_add(ids, id);
	}
	g_task_return_pointer(task, g_strv_builder_end(ids), (GDestroyNotify)g_strfreev);
}

/**
 * matrix_client_get_delayed_events_async:
 * @self: a #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Asks the homeserver which of the user's delayed events it still holds
 * (`GET /delayed_events`), so an application can tell which of its
 * scheduled messages were sent while it was not running.
 */
void
matrix_client_get_delayed_events_async(
	MatrixClient        *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!matrix_client_check_logged_in_internal(self, matrix_client_get_delayed_events_async, callback, user_data))
		return;
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_get_delayed_events_async);
	matrix_client_request_internal(self, matrix_client_get_delayed_events_async, "GET",
	                               DELAYED_PREFIX "/delayed_events", NULL, NULL, cancellable, on_delayed_listed,
	                               task);
}

/**
 * matrix_client_get_delayed_events_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (array zero-terminated=1): the `delay_id`s the
 *   homeserver still holds (at most 1000), or %NULL on error
 */
GStrv
matrix_client_get_delayed_events_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}
