/* matrix-rtc-notification.c - MSC4075 call notifications (ringing) and MSC4310 declines
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Wire form (org.matrix.msc4075.rtc.notification):
 *   {"notification_type":"ring"|"notification", "sender_ts":ms,
 *    "lifetime":ms, "m.call.intent":"audio"|"video",
 *    "m.mentions":{"user_ids":[...],"room":bool},
 *    "m.relates_to":{"rel_type":"m.reference","event_id":<membership>}}
 * A decline (org.matrix.msc4310.rtc.decline) is an m.reference to the
 * notification.  A notification is live from min(sender_ts,
 * origin_server_ts) for at most 120 s, so a sender cannot make a stale or
 * future-dated ring ring forever.
 */

#include "rtc/matrix-rtc-notification.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

#define MAX_MENTIONS (1000)

struct _MatrixRtcNotification
{
	GObject                    parent_instance;

	gchar                     *sender;
	gchar                     *event_id;
	MatrixRtcNotificationKind  kind;
	MatrixRtcCallIntent        intent;
	gchar                     *member_event_id;
	gint64                     expires_ts;
	gchar                    **mentions;
	gboolean                   mention_room;
	gchar                     *session_id;     /* of an invitation to a game */
	MatrixRtcGameDetails      *game;
};

G_DEFINE_FINAL_TYPE(MatrixRtcNotification, matrix_rtc_notification, G_TYPE_OBJECT)

static void
matrix_rtc_notification_finalize(
	GObject *object
){
	MatrixRtcNotification *self;

	self = MATRIX_RTC_NOTIFICATION(object);
	g_free(self->sender);
	g_free(self->event_id);
	g_free(self->member_event_id);
	g_strfreev(self->mentions);
	g_free(self->session_id);
	matrix_rtc_game_details_free(self->game);
	G_OBJECT_CLASS(matrix_rtc_notification_parent_class)->finalize(object);
}

static void
matrix_rtc_notification_class_init(
	MatrixRtcNotificationClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_rtc_notification_finalize;
}

static void
matrix_rtc_notification_init(
	MatrixRtcNotification *self
){
}

/**
 * matrix_rtc_notification_new_from_event:
 * @event: an `org.matrix.msc4075.rtc.notification` (or `m.rtc.notification`)
 *   room event, or an invitation to a game (%MATRIX_RTC_GAME_INVITE_TYPE),
 *   decrypted
 * @error: return location for a #GError
 *
 * Parses a call notification (untrusted).  Fails with
 * %MATRIX_ERROR_PROTOCOL on a malformed one.
 *
 * Returns: (transfer full) (nullable): the notification
 */
MatrixRtcNotification *
matrix_rtc_notification_new_from_event(
	MatrixEvent *event,
	GError     **error
){
	g_autoptr(MatrixRtcNotification) self = NULL;
	JsonObject *content;
	JsonObject *relates;
	JsonObject *mentions;
	JsonArray *users;
	const gchar *type;
	const gchar *kind;
	const gchar *intent;
	gint64 sender_ts;
	gint64 lifetime;
	gint64 start;
	gboolean game;
	GPtrArray *list;
	guint i;

	g_return_val_if_fail(MATRIX_IS_EVENT(event), NULL);
	type = matrix_event_get_event_type(event);
	game = g_strcmp0(type, MATRIX_RTC_GAME_INVITE_TYPE) == 0;
	if (!game && g_strcmp0(type, MATRIX_RTC_NOTIFICATION_TYPE) != 0 && g_strcmp0(type, "m.rtc.notification") != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not a call notification");
		return NULL;
	}
	content = matrix_event_get_content(event);
	kind = matrix_rtc_json_string(content, "notification_type");
	if (!matrix_id_is_valid_user_id(matrix_event_get_sender(event)) ||
	    (g_strcmp0(kind, "ring") != 0 && g_strcmp0(kind, "notification") != 0))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed call notification");
		return NULL;
	}
	self = g_object_new(MATRIX_RTC_TYPE_NOTIFICATION, NULL);
	if (game)
	{
		self->session_id = g_strdup(matrix_rtc_json_string(content, "session_id"));
		self->game = matrix_rtc_game_details_parse(content);
		if (!matrix_rtc_game_session_id_is_valid(self->session_id) || self->game == NULL)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed invitation to a game");
			return NULL;
		}
	}
	self->sender = g_strdup(matrix_event_get_sender(event));
	self->event_id = g_strdup(matrix_event_get_event_id(event));
	self->kind = strcmp(kind, "ring") == 0 ? MATRIX_RTC_NOTIFICATION_KIND_RING : MATRIX_RTC_NOTIFICATION_KIND_NOTIFICATION;
	intent = matrix_rtc_json_string(content, "m.call.intent");
	self->intent = g_strcmp0(intent, "audio") == 0 ? MATRIX_RTC_CALL_INTENT_AUDIO : MATRIX_RTC_CALL_INTENT_VIDEO;
	relates = matrix_rtc_json_object(content, "m.relates_to");
	if (g_strcmp0(matrix_rtc_json_string(relates, "rel_type"), "m.reference") == 0 &&
	    matrix_id_is_valid_event_id(matrix_rtc_json_string(relates, "event_id")))
		self->member_event_id = g_strdup(matrix_rtc_json_string(relates, "event_id"));

	/* Live window: from the earlier of the two timestamps, bounded. */
	start = matrix_event_get_origin_server_ts(event);
	if (matrix_rtc_json_int(content, "sender_ts", &sender_ts) && sender_ts > 0 && sender_ts < start)
		start = sender_ts;
	if (!matrix_rtc_json_int(content, "lifetime", &lifetime) || lifetime <= 0)
		lifetime = MATRIX_RTC_NOTIFICATION_DEFAULT_LIFETIME_MS;
	self->expires_ts = start + MIN(lifetime, MATRIX_RTC_NOTIFICATION_MAX_LIFETIME_MS);

	mentions = matrix_rtc_json_object(content, "m.mentions");
	users = matrix_rtc_json_array(mentions, "user_ids");
	list = g_ptr_array_new();
	for (i = 0; users != NULL && i < json_array_get_length(users) && i < MAX_MENTIONS; i++)
	{
		JsonNode *element;

		element = json_array_get_element(users, i);
		if (JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING &&
		    matrix_id_is_valid_user_id(json_node_get_string(element)))
			g_ptr_array_add(list, g_strdup(json_node_get_string(element)));
	}
	g_ptr_array_add(list, NULL);
	self->mentions = (gchar **)g_ptr_array_free(list, FALSE);
	if (mentions != NULL && json_object_has_member(mentions, "room"))
	{
		JsonNode *room;

		room = json_object_get_member(mentions, "room");
		self->mention_room = JSON_NODE_HOLDS_VALUE(room) && json_node_get_value_type(room) == G_TYPE_BOOLEAN &&
		                     json_node_get_boolean(room);
	}
	return g_steal_pointer(&self);
}

/**
 * matrix_rtc_notification_build_content:
 * @kind: ring or notification
 * @intent: audio or video
 * @member_event_id: (nullable): our own membership event (the MSC4075
 *   `m.reference`)
 * @mention_user_ids: (nullable) (array zero-terminated=1): users to ring
 * @mention_room: whether to mention the whole room
 * @lifetime_ms: the ring's lifetime (clamped to
 *   %MATRIX_RTC_NOTIFICATION_MAX_LIFETIME_MS; 0 for the default)
 *
 * Returns: (transfer full): the content of an
 *   `org.matrix.msc4075.rtc.notification` event
 */
JsonObject *
matrix_rtc_notification_build_content(
	MatrixRtcNotificationKind  kind,
	MatrixRtcCallIntent        intent,
	const gchar               *member_event_id,
	const gchar * const       *mention_user_ids,
	gboolean                   mention_room,
	gint64                     lifetime_ms
){
	JsonObject *content;
	JsonObject *mentions;
	JsonArray *users;
	guint i;

	if (lifetime_ms <= 0)
		lifetime_ms = MATRIX_RTC_NOTIFICATION_DEFAULT_LIFETIME_MS;
	lifetime_ms = MIN(lifetime_ms, MATRIX_RTC_NOTIFICATION_MAX_LIFETIME_MS);
	content = json_object_new();
	json_object_set_string_member(content, "notification_type",
	                              kind == MATRIX_RTC_NOTIFICATION_KIND_RING ? "ring" : "notification");
	json_object_set_int_member(content, "sender_ts", matrix_rtc_now_ms());
	json_object_set_int_member(content, "lifetime", lifetime_ms);
	json_object_set_string_member(content, "m.call.intent", matrix_rtc_call_intent_to_string(intent));
	mentions = json_object_new();
	users = json_array_new();
	for (i = 0; mention_user_ids != NULL && mention_user_ids[i] != NULL; i++)
		json_array_add_string_element(users, mention_user_ids[i]);
	json_object_set_array_member(mentions, "user_ids", users);
	json_object_set_boolean_member(mentions, "room", mention_room);
	json_object_set_object_member(content, "m.mentions", mentions);
	if (member_event_id != NULL)
	{
		JsonObject *relates;

		relates = json_object_new();
		json_object_set_string_member(relates, "rel_type", "m.reference");
		json_object_set_string_member(relates, "event_id", member_event_id);
		json_object_set_object_member(content, "m.relates_to", relates);
	}
	return content;
}

/**
 * matrix_rtc_decline_build_content:
 * @notification_event_id: the ring being declined
 *
 * Returns: (transfer full): the content of an
 *   `org.matrix.msc4310.rtc.decline` event
 */
JsonObject *
matrix_rtc_decline_build_content(
	const gchar *notification_event_id
){
	JsonObject *content;
	JsonObject *relates;

	g_return_val_if_fail(notification_event_id != NULL, NULL);
	content = json_object_new();
	relates = json_object_new();
	json_object_set_string_member(relates, "rel_type", "m.reference");
	json_object_set_string_member(relates, "event_id", notification_event_id);
	json_object_set_object_member(content, "m.relates_to", relates);
	return content;
}

const gchar *
matrix_rtc_notification_get_session_id_internal(
	MatrixRtcNotification *self
){
	return self->session_id;
}

const MatrixRtcGameDetails *
matrix_rtc_notification_get_game_details_internal(
	MatrixRtcNotification *self
){
	return self->game;
}

/**
 * matrix_rtc_notification_get_sender:
 * @self: a #MatrixRtcNotification
 *
 * Returns: (transfer none): who started the call
 */
const gchar *
matrix_rtc_notification_get_sender(
	MatrixRtcNotification *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_NOTIFICATION(self), NULL);
	return self->sender;
}

/**
 * matrix_rtc_notification_get_event_id:
 * @self: a #MatrixRtcNotification
 *
 * Returns: (transfer none) (nullable): the notification event id (what a
 *   decline refers to)
 */
const gchar *
matrix_rtc_notification_get_event_id(
	MatrixRtcNotification *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_NOTIFICATION(self), NULL);
	return self->event_id;
}

/**
 * matrix_rtc_notification_get_kind:
 * @self: a #MatrixRtcNotification
 *
 * Returns: ring or notification
 */
MatrixRtcNotificationKind
matrix_rtc_notification_get_kind(
	MatrixRtcNotification *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_NOTIFICATION(self), MATRIX_RTC_NOTIFICATION_KIND_NOTIFICATION);
	return self->kind;
}

/**
 * matrix_rtc_notification_get_intent:
 * @self: a #MatrixRtcNotification
 *
 * Returns: audio or video
 */
MatrixRtcCallIntent
matrix_rtc_notification_get_intent(
	MatrixRtcNotification *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_NOTIFICATION(self), MATRIX_RTC_CALL_INTENT_VIDEO);
	return self->intent;
}

/**
 * matrix_rtc_notification_get_member_event_id:
 * @self: a #MatrixRtcNotification
 *
 * Returns: (transfer none) (nullable): the sender's membership event
 */
const gchar *
matrix_rtc_notification_get_member_event_id(
	MatrixRtcNotification *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_NOTIFICATION(self), NULL);
	return self->member_event_id;
}

/**
 * matrix_rtc_notification_get_expires_ts:
 * @self: a #MatrixRtcNotification
 *
 * Returns: when the ring stops (ms since the epoch)
 */
gint64
matrix_rtc_notification_get_expires_ts(
	MatrixRtcNotification *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_NOTIFICATION(self), 0);
	return self->expires_ts;
}

/**
 * matrix_rtc_notification_mentions_user:
 * @self: a #MatrixRtcNotification
 * @user_id: a user id
 *
 * Returns: %TRUE if @user_id (or the whole room) is mentioned
 */
gboolean
matrix_rtc_notification_mentions_user(
	MatrixRtcNotification *self,
	const gchar           *user_id
){
	g_return_val_if_fail(MATRIX_RTC_IS_NOTIFICATION(self), FALSE);
	g_return_val_if_fail(user_id != NULL, FALSE);
	return self->mention_room || g_strv_contains((const gchar * const *)self->mentions, user_id);
}

/**
 * matrix_rtc_notification_is_expired:
 * @self: a #MatrixRtcNotification
 * @now_ms: the current time (ms since the epoch)
 *
 * Returns: %TRUE once the ring is over
 */
gboolean
matrix_rtc_notification_is_expired(
	MatrixRtcNotification *self,
	gint64                 now_ms
){
	g_return_val_if_fail(MATRIX_RTC_IS_NOTIFICATION(self), TRUE);
	return self->expires_ts <= now_ms;
}
