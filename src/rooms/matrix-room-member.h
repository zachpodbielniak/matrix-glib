/* matrix-room-member.h - one member of a room
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ROOM_MEMBER_H
#define MATRIX_ROOM_MEMBER_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

/**
 * MATRIX_DISPLAY_NAME_MAX_LEN:
 *
 * Longest display name kept, in characters; longer names are truncated.
 */
#define MATRIX_DISPLAY_NAME_MAX_LEN (256)

/**
 * MatrixMembership:
 * @MATRIX_MEMBERSHIP_NONE: no membership (never joined, or forgotten)
 * @MATRIX_MEMBERSHIP_JOIN: `join`
 * @MATRIX_MEMBERSHIP_INVITE: `invite`
 * @MATRIX_MEMBERSHIP_LEAVE: `leave` (including kicked)
 * @MATRIX_MEMBERSHIP_BAN: `ban`
 * @MATRIX_MEMBERSHIP_KNOCK: `knock`
 *
 * A room membership state.
 */
typedef enum
{
	MATRIX_MEMBERSHIP_NONE,
	MATRIX_MEMBERSHIP_JOIN,
	MATRIX_MEMBERSHIP_INVITE,
	MATRIX_MEMBERSHIP_LEAVE,
	MATRIX_MEMBERSHIP_BAN,
	MATRIX_MEMBERSHIP_KNOCK
} MatrixMembership;

GType
matrix_membership_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_MEMBERSHIP (matrix_membership_get_type ())

MatrixMembership
matrix_membership_from_string(
	const gchar *membership
);

const gchar *
matrix_membership_to_string(
	MatrixMembership membership
);

#define MATRIX_TYPE_ROOM_MEMBER (matrix_room_member_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRoomMember, matrix_room_member, MATRIX, ROOM_MEMBER, GObject)

const gchar *
matrix_room_member_get_user_id(
	MatrixRoomMember *self
);

const gchar *
matrix_room_member_get_raw_display_name(
	MatrixRoomMember *self
);

const gchar *
matrix_room_member_get_display_name(
	MatrixRoomMember *self
);

const gchar *
matrix_room_member_get_avatar_url(
	MatrixRoomMember *self
);

MatrixMembership
matrix_room_member_get_membership(
	MatrixRoomMember *self
);

gint64
matrix_room_member_get_power_level(
	MatrixRoomMember *self
);

G_END_DECLS

#endif /* MATRIX_ROOM_MEMBER_H */
