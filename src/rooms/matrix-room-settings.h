/* matrix-room-settings.h - room previews, reporting, server ACLs, restricted joins, upgrades
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ROOM_SETTINGS_H
#define MATRIX_ROOM_SETTINGS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "rooms/matrix-room.h"
#include "client/matrix-client.h"

G_BEGIN_DECLS

/**
 * MATRIX_SERVER_ACL_MAX_ENTRIES:
 *
 * The most `allow` or `deny` entries read from or written to
 * `m.room.server_acl`.
 */
#define MATRIX_SERVER_ACL_MAX_ENTRIES (1000)

/* ── MatrixRoomPreview ───────────────────────────────────────────────── */

#define MATRIX_TYPE_ROOM_PREVIEW (matrix_room_preview_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRoomPreview, matrix_room_preview, MATRIX, ROOM_PREVIEW, GObject)

const gchar *
matrix_room_preview_get_room_id(
	MatrixRoomPreview *self
);

const gchar *
matrix_room_preview_get_name(
	MatrixRoomPreview *self
);

const gchar *
matrix_room_preview_get_topic(
	MatrixRoomPreview *self
);

const gchar *
matrix_room_preview_get_avatar_url(
	MatrixRoomPreview *self
);

const gchar *
matrix_room_preview_get_canonical_alias(
	MatrixRoomPreview *self
);

guint
matrix_room_preview_get_num_joined_members(
	MatrixRoomPreview *self
);

MatrixJoinRule
matrix_room_preview_get_join_rule(
	MatrixRoomPreview *self
);

const gchar *
matrix_room_preview_get_room_type(
	MatrixRoomPreview *self
);

const gchar *
matrix_room_preview_get_room_version(
	MatrixRoomPreview *self
);

gboolean
matrix_room_preview_is_encrypted(
	MatrixRoomPreview *self
);

gboolean
matrix_room_preview_is_world_readable(
	MatrixRoomPreview *self
);

gboolean
matrix_room_preview_get_guest_can_join(
	MatrixRoomPreview *self
);

MatrixMembership
matrix_room_preview_get_membership(
	MatrixRoomPreview *self
);

void
matrix_client_get_room_summary_async(
	MatrixClient        *self,
	const gchar         *room_id_or_alias,
	const gchar * const *via,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

MatrixRoomPreview *
matrix_client_get_room_summary_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

/* ── Reporting rooms ─────────────────────────────────────────────────── */

void
matrix_room_report_async(
	MatrixRoom         *self,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_room_report_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
);

/* ── Server ACLs ─────────────────────────────────────────────────────── */

gboolean
matrix_room_get_server_acl(
	MatrixRoom *self,
	gchar    ***allow,
	gchar    ***deny,
	gboolean   *allow_ip_literals
);

gboolean
matrix_room_is_server_allowed(
	MatrixRoom  *self,
	const gchar *server_name
);

void
matrix_room_set_server_acl_async(
	MatrixRoom          *self,
	const gchar * const *allow,
	const gchar * const *deny,
	gboolean             allow_ip_literals,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_server_acl_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
);

/* ── Restricted join rules ───────────────────────────────────────────── */

gchar **
matrix_room_get_join_rule_allow_rooms(
	MatrixRoom *self
);

void
matrix_room_set_restricted_join_rule_async(
	MatrixRoom          *self,
	const gchar * const *allow_rooms,
	gboolean             allow_knock,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_room_set_restricted_join_rule_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
);

/* ── Upgrades ────────────────────────────────────────────────────────── */

const gchar *
matrix_room_get_predecessor_id(
	MatrixRoom *self
);

MatrixRoom *
matrix_room_get_predecessor_room(
	MatrixRoom *self
);

MatrixRoom *
matrix_room_get_successor_room(
	MatrixRoom *self
);

G_END_DECLS

#endif /* MATRIX_ROOM_SETTINGS_H */
