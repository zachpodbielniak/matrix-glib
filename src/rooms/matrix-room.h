/* matrix-room.h - a room: state, members, timeline and actions
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ROOM_H
#define MATRIX_ROOM_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "events/matrix-event.h"
#include "events/matrix-media-info.h"
#include "events/matrix-poll-events.h"
#include "rooms/matrix-room-member.h"
#include "rooms/matrix-timeline.h"

G_BEGIN_DECLS

/**
 * MATRIX_ROOM_DEFAULT_ENCRYPTION_ALGORITHM:
 *
 * The only room encryption algorithm matrix-glib uses.
 */
#define MATRIX_ROOM_DEFAULT_ENCRYPTION_ALGORITHM "m.megolm.v1.aes-sha2"

/**
 * MatrixJoinRule:
 * @MATRIX_JOIN_RULE_UNKNOWN: absent or unrecognised
 * @MATRIX_JOIN_RULE_PUBLIC: `public`
 * @MATRIX_JOIN_RULE_INVITE: `invite`
 * @MATRIX_JOIN_RULE_KNOCK: `knock`
 * @MATRIX_JOIN_RULE_RESTRICTED: `restricted`
 * @MATRIX_JOIN_RULE_KNOCK_RESTRICTED: `knock_restricted`
 * @MATRIX_JOIN_RULE_PRIVATE: `private`
 *
 * A room's `m.room.join_rules`.
 */
typedef enum
{
	MATRIX_JOIN_RULE_UNKNOWN,
	MATRIX_JOIN_RULE_PUBLIC,
	MATRIX_JOIN_RULE_INVITE,
	MATRIX_JOIN_RULE_KNOCK,
	MATRIX_JOIN_RULE_RESTRICTED,
	MATRIX_JOIN_RULE_KNOCK_RESTRICTED,
	MATRIX_JOIN_RULE_PRIVATE
} MatrixJoinRule;

GType
matrix_join_rule_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_JOIN_RULE (matrix_join_rule_get_type ())

/**
 * MatrixHistoryVisibility:
 * @MATRIX_HISTORY_VISIBILITY_SHARED: `shared` (also the default)
 * @MATRIX_HISTORY_VISIBILITY_INVITED: `invited`
 * @MATRIX_HISTORY_VISIBILITY_JOINED: `joined`
 * @MATRIX_HISTORY_VISIBILITY_WORLD_READABLE: `world_readable`
 *
 * A room's `m.room.history_visibility`.
 */
typedef enum
{
	MATRIX_HISTORY_VISIBILITY_SHARED,
	MATRIX_HISTORY_VISIBILITY_INVITED,
	MATRIX_HISTORY_VISIBILITY_JOINED,
	MATRIX_HISTORY_VISIBILITY_WORLD_READABLE
} MatrixHistoryVisibility;

GType
matrix_history_visibility_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_HISTORY_VISIBILITY (matrix_history_visibility_get_type ())

/**
 * MatrixGuestAccess:
 * @MATRIX_GUEST_ACCESS_FORBIDDEN: `forbidden` (also the default)
 * @MATRIX_GUEST_ACCESS_CAN_JOIN: `can_join`
 *
 * A room's `m.room.guest_access`.
 */
typedef enum
{
	MATRIX_GUEST_ACCESS_FORBIDDEN,
	MATRIX_GUEST_ACCESS_CAN_JOIN
} MatrixGuestAccess;

GType
matrix_guest_access_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_GUEST_ACCESS (matrix_guest_access_get_type ())

/**
 * MatrixRoomAction:
 * @MATRIX_ROOM_ACTION_SEND_MESSAGE: send a message event of a type
 * @MATRIX_ROOM_ACTION_SEND_STATE: send a state event of a type
 * @MATRIX_ROOM_ACTION_INVITE: invite users
 * @MATRIX_ROOM_ACTION_KICK: kick users
 * @MATRIX_ROOM_ACTION_BAN: ban and unban users
 * @MATRIX_ROOM_ACTION_REDACT_OWN: redact one's own events
 * @MATRIX_ROOM_ACTION_REDACT_OTHERS: redact other users' events
 * @MATRIX_ROOM_ACTION_NOTIFY_ROOM: mention the whole room (\@room)
 *
 * What matrix_room_can_user() checks against the power levels.
 */
typedef enum
{
	MATRIX_ROOM_ACTION_SEND_MESSAGE,
	MATRIX_ROOM_ACTION_SEND_STATE,
	MATRIX_ROOM_ACTION_INVITE,
	MATRIX_ROOM_ACTION_KICK,
	MATRIX_ROOM_ACTION_BAN,
	MATRIX_ROOM_ACTION_REDACT_OWN,
	MATRIX_ROOM_ACTION_REDACT_OTHERS,
	MATRIX_ROOM_ACTION_NOTIFY_ROOM
} MatrixRoomAction;

GType
matrix_room_action_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_ROOM_ACTION (matrix_room_action_get_type ())

#define MATRIX_TYPE_ROOM (matrix_room_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRoom, matrix_room, MATRIX, ROOM, GObject)

/* ── State ───────────────────────────────────────────────────────────── */

const gchar *
matrix_room_get_room_id(
	MatrixRoom *self
);

const gchar *
matrix_room_get_display_name(
	MatrixRoom *self
);

const gchar *
matrix_room_get_name(
	MatrixRoom *self
);

const gchar *
matrix_room_get_topic(
	MatrixRoom *self
);

const gchar *
matrix_room_get_avatar_url(
	MatrixRoom *self
);

const gchar *
matrix_room_get_canonical_alias(
	MatrixRoom *self
);

gchar **
matrix_room_get_alt_aliases(
	MatrixRoom *self
);

const gchar *
matrix_room_get_room_version(
	MatrixRoom *self
);

MatrixJoinRule
matrix_room_get_join_rule(
	MatrixRoom *self
);

MatrixHistoryVisibility
matrix_room_get_history_visibility(
	MatrixRoom *self
);

MatrixGuestAccess
matrix_room_get_guest_access(
	MatrixRoom *self
);

gboolean
matrix_room_is_encrypted(
	MatrixRoom *self
);

const gchar *
matrix_room_get_encryption_algorithm(
	MatrixRoom *self
);

MatrixMembership
matrix_room_get_membership(
	MatrixRoom *self
);

gboolean
matrix_room_is_direct(
	MatrixRoom *self
);

gboolean
matrix_room_is_space(
	MatrixRoom *self
);

guint
matrix_room_get_notification_count(
	MatrixRoom *self
);

guint
matrix_room_get_highlight_count(
	MatrixRoom *self
);

guint
matrix_room_get_joined_member_count(
	MatrixRoom *self
);

guint
matrix_room_get_invited_member_count(
	MatrixRoom *self
);

gchar **
matrix_room_get_heroes(
	MatrixRoom *self
);

gchar **
matrix_room_get_tags(
	MatrixRoom *self
);

gboolean
matrix_room_has_tag(
	MatrixRoom  *self,
	const gchar *tag
);

gboolean
matrix_room_is_favourite(
	MatrixRoom *self
);

gboolean
matrix_room_is_low_priority(
	MatrixRoom *self
);

gchar **
matrix_room_get_space_children(
	MatrixRoom *self
);

gchar **
matrix_room_get_space_parents(
	MatrixRoom *self
);

const gchar *
matrix_room_get_tombstone_replacement(
	MatrixRoom *self
);

const gchar *
matrix_room_get_tombstone_body(
	MatrixRoom *self
);

const gchar *
matrix_room_get_invite_sender(
	MatrixRoom *self
);

gchar **
matrix_room_get_pinned_events(
	MatrixRoom *self
);

gchar **
matrix_room_get_typing_user_ids(
	MatrixRoom *self
);

const gchar *
matrix_room_get_fully_read(
	MatrixRoom *self
);

MatrixReceipt **
matrix_room_get_receipts(
	MatrixRoom  *self,
	const gchar *event_id
);

const gchar *
matrix_room_get_user_receipt(
	MatrixRoom        *self,
	const gchar       *user_id,
	MatrixReceiptType  receipt_type
);

const gchar *
matrix_room_get_user_thread_receipt(
	MatrixRoom        *self,
	const gchar       *user_id,
	MatrixReceiptType  receipt_type,
	const gchar       *thread_id
);

MatrixTimeline *
matrix_room_get_timeline(
	MatrixRoom *self
);

GListModel *
matrix_room_get_members(
	MatrixRoom *self
);

MatrixRoomMember *
matrix_room_get_member(
	MatrixRoom  *self,
	const gchar *user_id
);

MatrixEvent *
matrix_room_get_state_event(
	MatrixRoom  *self,
	const gchar *event_type,
	const gchar *state_key
);

GListModel *
matrix_room_get_state_events(
	MatrixRoom  *self,
	const gchar *event_type
);

GListModel *
matrix_room_get_sticky_events(
	MatrixRoom *self
);

JsonObject *
matrix_room_get_account_data(
	MatrixRoom  *self,
	const gchar *event_type
);

JsonObject *
matrix_room_get_power_levels(
	MatrixRoom *self
);

gint64
matrix_room_get_user_power_level(
	MatrixRoom  *self,
	const gchar *user_id
);

gboolean
matrix_room_can_user(
	MatrixRoom       *self,
	const gchar      *user_id,
	MatrixRoomAction  action,
	const gchar      *event_type
);

/* ── Sending (local echo returned at once) ───────────────────────────── */

gsize
matrix_room_measure_event(
	MatrixRoom   *self,
	const gchar  *event_type,
	JsonObject   *content
);

MatrixEvent *
matrix_room_send_event(
	MatrixRoom   *self,
	const gchar  *event_type,
	JsonObject   *content,
	GError      **error
);

MatrixEvent *
matrix_room_send_text(
	MatrixRoom   *self,
	const gchar  *body,
	const gchar  *formatted_body,
	GError      **error
);

MatrixEvent *
matrix_room_send_emote(
	MatrixRoom   *self,
	const gchar  *body,
	const gchar  *formatted_body,
	GError      **error
);

MatrixEvent *
matrix_room_send_notice(
	MatrixRoom   *self,
	const gchar  *body,
	const gchar  *formatted_body,
	GError      **error
);

MatrixEvent *
matrix_room_send_reply(
	MatrixRoom   *self,
	const gchar  *in_reply_to,
	const gchar  *body,
	const gchar  *formatted_body,
	GError      **error
);

MatrixEvent *
matrix_room_send_thread_reply(
	MatrixRoom   *self,
	const gchar  *thread_root,
	const gchar  *in_reply_to,
	const gchar  *body,
	const gchar  *formatted_body,
	GError      **error
);

MatrixEvent *
matrix_room_send_edit(
	MatrixRoom   *self,
	const gchar  *event_id,
	const gchar  *body,
	const gchar  *formatted_body,
	GError      **error
);

MatrixEvent *
matrix_room_send_reaction(
	MatrixRoom   *self,
	const gchar  *event_id,
	const gchar  *key,
	GError      **error
);

MatrixEvent *
matrix_room_send_media(
	MatrixRoom       *self,
	MatrixMsgType     msg_type,
	const gchar      *body,
	MatrixMediaInfo  *info,
	GError          **error
);

MatrixEvent *
matrix_room_send_media_with_caption(
	MatrixRoom       *self,
	MatrixMsgType     msg_type,
	MatrixMediaInfo  *info,
	const gchar      *caption,
	const gchar      *formatted_caption,
	GError          **error
);

MatrixEvent *
matrix_room_send_voice_message(
	MatrixRoom       *self,
	MatrixMediaInfo  *info,
	gint64            duration_ms,
	const guint16    *waveform,
	gsize             n_samples,
	const gchar      *body,
	GError          **error
);

MatrixEvent *
matrix_room_send_sticker(
	MatrixRoom       *self,
	const gchar      *body,
	MatrixMediaInfo  *info,
	GError          **error
);

MatrixEvent *
matrix_room_send_location(
	MatrixRoom   *self,
	const gchar  *body,
	const gchar  *geo_uri,
	GError      **error
);

MatrixEvent *
matrix_room_send_poll_start(
	MatrixRoom           *self,
	const gchar          *question,
	const gchar * const  *answers,
	MatrixPollKind        kind,
	guint                 max_selections,
	GError              **error
);

MatrixEvent *
matrix_room_send_poll_response(
	MatrixRoom           *self,
	const gchar          *poll_start_id,
	const gchar * const  *answer_ids,
	GError              **error
);

MatrixEvent *
matrix_room_send_poll_end(
	MatrixRoom   *self,
	const gchar  *poll_start_id,
	const gchar  *text,
	GError      **error
);

/* ── Actions (asynchronous) ──────────────────────────────────────────── */

void
matrix_room_redact_async(
	MatrixRoom          *self,
	const gchar         *event_id,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_redact_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_send_read_receipt_async(
	MatrixRoom          *self,
	const gchar         *event_id,
	MatrixReceiptType    receipt_type,
	const gchar         *thread_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_send_read_receipt_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_fully_read_async(
	MatrixRoom          *self,
	const gchar         *fully_read,
	const gchar         *read_receipt,
	MatrixReceiptType    receipt_type,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_fully_read_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_typing_async(
	MatrixRoom          *self,
	gboolean             typing,
	guint                timeout_ms,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_typing_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_leave_async(
	MatrixRoom          *self,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_leave_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_forget_async(
	MatrixRoom          *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_forget_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_invite_async(
	MatrixRoom          *self,
	const gchar         *user_id,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_invite_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_kick_async(
	MatrixRoom          *self,
	const gchar         *user_id,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_kick_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_ban_async(
	MatrixRoom          *self,
	const gchar         *user_id,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_ban_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_unban_async(
	MatrixRoom          *self,
	const gchar         *user_id,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_unban_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_send_state_event_async(
	MatrixRoom          *self,
	const gchar         *event_type,
	const gchar         *state_key,
	JsonObject          *content,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_room_send_state_event_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_name_async(
	MatrixRoom          *self,
	const gchar         *name,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_name_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_topic_async(
	MatrixRoom          *self,
	const gchar         *topic,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_topic_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_avatar_async(
	MatrixRoom          *self,
	const gchar         *avatar_url,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_avatar_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_power_levels_async(
	MatrixRoom          *self,
	JsonObject          *content,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_power_levels_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_user_power_level_async(
	MatrixRoom          *self,
	const gchar         *user_id,
	gint64               level,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_user_power_level_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_enable_encryption_async(
	MatrixRoom          *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_enable_encryption_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_join_rule_async(
	MatrixRoom          *self,
	MatrixJoinRule       join_rule,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_join_rule_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_history_visibility_async(
	MatrixRoom              *self,
	MatrixHistoryVisibility  visibility,
	GCancellable            *cancellable,
	GAsyncReadyCallback      callback,
	gpointer                 user_data
);

gboolean
matrix_room_set_history_visibility_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_canonical_alias_async(
	MatrixRoom *self,
	const gchar *alias,
	const gchar * const *alt_aliases,
	GCancellable *cancellable,
	GAsyncReadyCallback callback,
	gpointer user_data
);

gboolean
matrix_room_set_canonical_alias_finish(
	MatrixRoom *self,
	GAsyncResult *result,
	GError **error
);

void
matrix_room_add_alias_async(
	MatrixRoom *self,
	const gchar *alias,
	GCancellable *cancellable,
	GAsyncReadyCallback callback,
	gpointer user_data
);

gboolean
matrix_room_add_alias_finish(
	MatrixRoom *self,
	GAsyncResult *result,
	GError **error
);

void
matrix_room_remove_alias_async(
	MatrixRoom *self,
	const gchar *alias,
	GCancellable *cancellable,
	GAsyncReadyCallback callback,
	gpointer user_data
);

gboolean
matrix_room_remove_alias_finish(
	MatrixRoom *self,
	GAsyncResult *result,
	GError **error
);

void
matrix_room_load_aliases_async(
	MatrixRoom *self,
	GCancellable *cancellable,
	GAsyncReadyCallback callback,
	gpointer user_data
);

gchar **
matrix_room_load_aliases_finish(
	MatrixRoom *self,
	GAsyncResult *result,
	GError **error
);

void
matrix_room_load_directory_listed_async(
	MatrixRoom *self,
	GCancellable *cancellable,
	GAsyncReadyCallback callback,
	gpointer user_data
);

gboolean
matrix_room_load_directory_listed_finish(
	MatrixRoom *self,
	GAsyncResult *result,
	gboolean *listed,
	GError **error
);

void
matrix_room_set_directory_listed_async(
	MatrixRoom *self,
	gboolean listed,
	GCancellable *cancellable,
	GAsyncReadyCallback callback,
	gpointer user_data
);

gboolean
matrix_room_set_directory_listed_finish(
	MatrixRoom *self,
	GAsyncResult *result,
	GError **error
);

void
matrix_room_set_guest_access_async(
	MatrixRoom          *self,
	MatrixGuestAccess    guest_access,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_guest_access_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_pinned_events_async(
	MatrixRoom          *self,
	const gchar * const *event_ids,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_pinned_events_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_upgrade_async(
	MatrixRoom          *self,
	const gchar         *new_version,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_room_upgrade_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_report_event_async(
	MatrixRoom          *self,
	const gchar         *event_id,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_report_event_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_set_tag_async(
	MatrixRoom          *self,
	const gchar         *tag,
	gdouble              order,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_tag_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_room_remove_tag_async(
	MatrixRoom          *self,
	const gchar         *tag,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_remove_tag_finish(
	MatrixRoom    *self,
	GAsyncResult  *result,
	GError       **error
);

G_END_DECLS

#endif /* MATRIX_ROOM_H */
