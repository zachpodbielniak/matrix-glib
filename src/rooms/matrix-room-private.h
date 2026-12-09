/* matrix-room-private.h - internal entry points of rooms, timelines and the client
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed; everything here is G_GNUC_INTERNAL.  The client feeds
 * sync data into rooms, rooms feed timelines, and the send queue drives
 * local echoes through these functions.
 */

#ifndef MATRIX_ROOM_PRIVATE_H
#define MATRIX_ROOM_PRIVATE_H

#include "matrix-glib.h"

G_BEGIN_DECLS

/* Store value keys (see docs/rooms-timeline/index.org). */
#define MATRIX_STORE_KEY_ROOMS          "matrix.rooms"
#define MATRIX_STORE_KEY_ROOM_PREFIX    "matrix.room."
#define MATRIX_STORE_KEY_ACCOUNT_TYPES  "matrix.account_data_types"

/* Bounds on lists taken from the network. */
#define MATRIX_ROOM_MAX_TYPING          (100)
#define MATRIX_ROOM_MAX_PINNED          (1000)
#define MATRIX_ROOM_MAX_HEROES          (5)
#define MATRIX_ROOM_MAX_SPACE_LINKS     (10000)
#define MATRIX_ROOM_MAX_TAGS            (100)
#define MATRIX_TIMELINE_MAX_PENDING     (5000)
#define MATRIX_TIMELINE_RESTORE_LIMIT   (50)

/* ── Room members ────────────────────────────────────────────────────── */

G_GNUC_INTERNAL MatrixRoomMember *
matrix_room_member_new_internal(
	const gchar *user_id
);

G_GNUC_INTERNAL gboolean
matrix_room_member_update_internal(
	MatrixRoomMember *self,
	MatrixMembership  membership,
	const gchar      *display_name,
	const gchar      *avatar_url
);

G_GNUC_INTERNAL void
matrix_room_member_set_display_name_internal(
	MatrixRoomMember *self,
	const gchar      *display_name
);

G_GNUC_INTERNAL void
matrix_room_member_set_power_level_internal(
	MatrixRoomMember *self,
	gint64            power_level
);

/* ── Timeline ────────────────────────────────────────────────────────── */

G_GNUC_INTERNAL MatrixTimeline *
matrix_timeline_new_internal(
	MatrixRoom *room
);

G_GNUC_INTERNAL gboolean
matrix_timeline_append_live_internal(
	MatrixTimeline *self,
	GPtrArray      *events,
	gboolean        limited,
	const gchar    *prev_batch,
	GError        **error
);

G_GNUC_INTERNAL gboolean
matrix_timeline_restore_internal(
	MatrixTimeline *self,
	guint           limit,
	GError        **error
);

G_GNUC_INTERNAL void
matrix_timeline_add_local_echo_internal(
	MatrixTimeline *self,
	MatrixEvent    *echo
);

G_GNUC_INTERNAL void
matrix_timeline_remove_local_echo_internal(
	MatrixTimeline *self,
	MatrixEvent    *echo
);

G_GNUC_INTERNAL void
matrix_timeline_local_echo_sent_internal(
	MatrixTimeline *self,
	MatrixEvent    *echo,
	const gchar    *event_id
);

G_GNUC_INTERNAL void
matrix_timeline_detach_internal(
	MatrixTimeline *self
);

/* Drops the loaded events of users in m.ignored_user_list (not state). */
G_GNUC_INTERNAL void
matrix_timeline_drop_ignored_internal(
	MatrixTimeline *self
);

/* ── Room ────────────────────────────────────────────────────────────── */

/* Thread bookkeeping of a room (fields owned by the room, logic in
 * matrix-thread.c). */
G_GNUC_INTERNAL GHashTable *
matrix_room_get_thread_table_internal(
	MatrixRoom *self
);

G_GNUC_INTERNAL GListStore *
matrix_room_get_thread_store_internal(
	MatrixRoom *self
);

G_GNUC_INTERNAL GHashTable *
matrix_room_get_thread_counts_internal(
	MatrixRoom *self
);

/* Files @event (live or from history) under its thread, if it is a
 * thread reply or a thread root with a bundled summary. */
G_GNUC_INTERNAL void
matrix_room_note_thread_event_internal(
	MatrixRoom  *self,
	MatrixEvent *event,
	gboolean     live
);

/* The newest known event of the thread at @root_id (the root itself
 * when no reply is known). */
G_GNUC_INTERNAL const gchar *
matrix_room_thread_latest_internal(
	MatrixRoom  *self,
	const gchar *root_id
);

G_GNUC_INTERNAL MatrixRoom *
matrix_room_new_internal(
	MatrixClient *client,
	const gchar  *room_id
);

G_GNUC_INTERNAL MatrixClient *
matrix_room_get_client_internal(
	MatrixRoom *self
);

G_GNUC_INTERNAL const gchar *
matrix_room_get_own_user_id_internal(
	MatrixRoom *self
);

G_GNUC_INTERNAL gboolean
matrix_room_process_sync_internal(
	MatrixRoom      *self,
	MatrixMembership section,
	JsonObject      *room_json,
	GError         **error
);

G_GNUC_INTERNAL gboolean
matrix_room_restore_internal(
	MatrixRoom *self,
	GError    **error
);

G_GNUC_INTERNAL void
matrix_room_set_direct_internal(
	MatrixRoom *self,
	gboolean    is_direct
);

G_GNUC_INTERNAL void
matrix_room_set_membership_internal(
	MatrixRoom      *self,
	MatrixMembership membership
);

G_GNUC_INTERNAL void
matrix_room_apply_lazy_member_internal(
	MatrixRoom  *self,
	MatrixEvent *event
);

G_GNUC_INTERNAL guint
matrix_room_apply_members_internal(
	MatrixRoom *self,
	GPtrArray  *events
);

G_GNUC_INTERNAL void
matrix_room_detach_internal(
	MatrixRoom *self
);

/* ── Client ──────────────────────────────────────────────────────────── */

G_GNUC_INTERNAL gboolean
matrix_client_process_sync_internal(
	MatrixClient *self,
	JsonObject   *response,
	GError      **error
);

/* How long one chunk of matrix_client_process_sync_async_internal() may
 * apply rooms before it commits and yields to the main loop (µs). */
#define MATRIX_CLIENT_SYNC_CHUNK_US (20 * 1000)

G_GNUC_INTERNAL void
matrix_client_process_sync_async_internal(
	MatrixClient        *self,
	JsonObject          *response,
	const gchar * const *commit_kv,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL void
matrix_client_set_sync_chunk_us_internal(
	MatrixClient *self,
	guint         chunk_us
);

G_GNUC_INTERNAL gboolean
matrix_client_process_sync_finish_internal(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

G_GNUC_INTERNAL void
matrix_client_room_left_internal(
	MatrixClient *self,
	MatrixRoom   *room
);

/* ── Send queue ──────────────────────────────────────────────────────── */

G_GNUC_INTERNAL MatrixSendQueue *
matrix_send_queue_new_internal(
	MatrixClient *client
);

G_GNUC_INTERNAL MatrixEvent *
matrix_send_queue_enqueue_internal(
	MatrixSendQueue *self,
	MatrixRoom      *room,
	const gchar     *event_type,
	JsonObject      *content,
	GError         **error
);

G_GNUC_INTERNAL void
matrix_send_queue_detach_internal(
	MatrixSendQueue *self
);

G_END_DECLS

#endif /* MATRIX_ROOM_PRIVATE_H */
