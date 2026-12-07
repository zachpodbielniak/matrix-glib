/* matrix-room-member.c - one member of a room
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Members are owned and updated by their MatrixRoom (from m.room.member
 * state and power levels); applications only read them.  Display names
 * are untrusted text: they are sanitised (controls and bidi overrides
 * removed, length capped) before they are stored, and the room computes
 * the disambiguated form the spec requires.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

struct _MatrixRoomMember
{
	GObject          parent_instance;

	gchar           *user_id;
	gchar           *raw_display_name;
	gchar           *display_name;
	gchar           *avatar_url;
	MatrixMembership membership;
	gint64           power_level;
};

enum
{
	PROP_0,
	PROP_USER_ID,
	PROP_RAW_DISPLAY_NAME,
	PROP_DISPLAY_NAME,
	PROP_AVATAR_URL,
	PROP_MEMBERSHIP,
	PROP_POWER_LEVEL,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

G_DEFINE_FINAL_TYPE(MatrixRoomMember, matrix_room_member, G_TYPE_OBJECT)

/**
 * matrix_membership_get_type:
 *
 * Registers #MatrixMembership.
 *
 * Returns: the #GType of #MatrixMembership
 */
GType
matrix_membership_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_MEMBERSHIP_NONE, "MATRIX_MEMBERSHIP_NONE", "none" },
		{ MATRIX_MEMBERSHIP_JOIN, "MATRIX_MEMBERSHIP_JOIN", "join" },
		{ MATRIX_MEMBERSHIP_INVITE, "MATRIX_MEMBERSHIP_INVITE", "invite" },
		{ MATRIX_MEMBERSHIP_LEAVE, "MATRIX_MEMBERSHIP_LEAVE", "leave" },
		{ MATRIX_MEMBERSHIP_BAN, "MATRIX_MEMBERSHIP_BAN", "ban" },
		{ MATRIX_MEMBERSHIP_KNOCK, "MATRIX_MEMBERSHIP_KNOCK", "knock" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixMembership"), values));
	return (GType)type_id;
}

/**
 * matrix_membership_from_string:
 * @membership: (nullable): a wire membership, e.g. `join`
 *
 * Returns: the membership, %MATRIX_MEMBERSHIP_NONE for unknown values
 */
MatrixMembership
matrix_membership_from_string(
	const gchar *membership
){
	if (g_strcmp0(membership, "join") == 0)
		return MATRIX_MEMBERSHIP_JOIN;
	if (g_strcmp0(membership, "invite") == 0)
		return MATRIX_MEMBERSHIP_INVITE;
	if (g_strcmp0(membership, "leave") == 0)
		return MATRIX_MEMBERSHIP_LEAVE;
	if (g_strcmp0(membership, "ban") == 0)
		return MATRIX_MEMBERSHIP_BAN;
	if (g_strcmp0(membership, "knock") == 0)
		return MATRIX_MEMBERSHIP_KNOCK;
	return MATRIX_MEMBERSHIP_NONE;
}

/**
 * matrix_membership_to_string:
 * @membership: a #MatrixMembership
 *
 * Returns: (nullable): the wire value, or %NULL for
 *   %MATRIX_MEMBERSHIP_NONE
 */
const gchar *
matrix_membership_to_string(
	MatrixMembership membership
){
	switch (membership)
	{
	case MATRIX_MEMBERSHIP_JOIN:   return "join";
	case MATRIX_MEMBERSHIP_INVITE: return "invite";
	case MATRIX_MEMBERSHIP_LEAVE:  return "leave";
	case MATRIX_MEMBERSHIP_BAN:    return "ban";
	case MATRIX_MEMBERSHIP_KNOCK:  return "knock";
	case MATRIX_MEMBERSHIP_NONE:
	default:
		return NULL;
	}
}

static void
matrix_room_member_finalize(
	GObject *object
){
	MatrixRoomMember *self;

	self = MATRIX_ROOM_MEMBER(object);
	g_free(self->user_id);
	g_free(self->raw_display_name);
	g_free(self->display_name);
	g_free(self->avatar_url);
	G_OBJECT_CLASS(matrix_room_member_parent_class)->finalize(object);
}

static void
matrix_room_member_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRoomMember *self;

	self = MATRIX_ROOM_MEMBER(object);
	switch (prop_id)
	{
	case PROP_USER_ID:
		g_value_set_string(value, self->user_id);
		break;
	case PROP_RAW_DISPLAY_NAME:
		g_value_set_string(value, self->raw_display_name);
		break;
	case PROP_DISPLAY_NAME:
		g_value_set_string(value, matrix_room_member_get_display_name(self));
		break;
	case PROP_AVATAR_URL:
		g_value_set_string(value, self->avatar_url);
		break;
	case PROP_MEMBERSHIP:
		g_value_set_enum(value, self->membership);
		break;
	case PROP_POWER_LEVEL:
		g_value_set_int64(value, self->power_level);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_room_member_class_init(
	MatrixRoomMemberClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_room_member_finalize;
	object_class->get_property = matrix_room_member_get_property;

	/**
	 * MatrixRoomMember:user-id:
	 *
	 * The member's user id.
	 */
	properties[PROP_USER_ID] = g_param_spec_string("user-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRoomMember:raw-display-name:
	 *
	 * The sanitised `displayname` from the member event, or %NULL.
	 */
	properties[PROP_RAW_DISPLAY_NAME] = g_param_spec_string("raw-display-name", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRoomMember:display-name:
	 *
	 * The name to show: disambiguated with the user id when another
	 * member uses the same name, the user id when there is none.
	 */
	properties[PROP_DISPLAY_NAME] = g_param_spec_string("display-name", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRoomMember:avatar-url:
	 *
	 * The validated `mxc://` avatar, or %NULL.
	 */
	properties[PROP_AVATAR_URL] = g_param_spec_string("avatar-url", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRoomMember:membership:
	 *
	 * The member's membership.
	 */
	properties[PROP_MEMBERSHIP] = g_param_spec_enum("membership", NULL, NULL, MATRIX_TYPE_MEMBERSHIP,
		MATRIX_MEMBERSHIP_NONE, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRoomMember:power-level:
	 *
	 * The member's power level (%G_MAXINT64 for a room-version-12
	 * creator).
	 */
	properties[PROP_POWER_LEVEL] = g_param_spec_int64("power-level", NULL, NULL, G_MININT64, G_MAXINT64, 0,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_room_member_init(
	MatrixRoomMember *self
){
}

/* ── Internal ────────────────────────────────────────────────────────── */

MatrixRoomMember *
matrix_room_member_new_internal(
	const gchar *user_id
){
	MatrixRoomMember *self;

	self = g_object_new(MATRIX_TYPE_ROOM_MEMBER, NULL);
	self->user_id = g_strdup(user_id);
	return self;
}

/*
 * Applies the content of an m.room.member event: membership,
 * sanitised display name and validated avatar.  Returns TRUE if the raw
 * display name changed (the room then re-disambiguates).
 */
gboolean
matrix_room_member_update_internal(
	MatrixRoomMember *self,
	MatrixMembership  membership,
	const gchar      *display_name,
	const gchar      *avatar_url
){
	g_autofree gchar *clean = NULL;
	gboolean name_changed;

	g_object_freeze_notify(G_OBJECT(self));

	/* Display name: sanitised and truncated; empty means "none". */
	if (display_name != NULL && *display_name != '\0')
	{
		clean = matrix_sanitize_server_text(display_name);
		if (g_utf8_strlen(clean, -1) > MATRIX_DISPLAY_NAME_MAX_LEN)
		{
			gchar *end;

			end = g_utf8_offset_to_pointer(clean, MATRIX_DISPLAY_NAME_MAX_LEN);
			*end = '\0';
		}
		if (*clean == '\0')
			g_clear_pointer(&clean, g_free);
	}
	name_changed = g_strcmp0(clean, self->raw_display_name) != 0;
	if (name_changed)
	{
		g_free(self->raw_display_name);
		self->raw_display_name = g_steal_pointer(&clean);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_RAW_DISPLAY_NAME]);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_DISPLAY_NAME]);
	}

	/* Avatar: only a valid mxc:// URI is kept. */
	if (!matrix_mxc_uri_is_valid(avatar_url))
		avatar_url = NULL;
	if (g_strcmp0(avatar_url, self->avatar_url) != 0)
	{
		g_free(self->avatar_url);
		self->avatar_url = g_strdup(avatar_url);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_AVATAR_URL]);
	}

	if (membership != self->membership)
	{
		self->membership = membership;
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MEMBERSHIP]);
	}
	g_object_thaw_notify(G_OBJECT(self));
	return name_changed;
}

/* Sets the disambiguated name the room computed (NULL: use raw/user id). */
void
matrix_room_member_set_display_name_internal(
	MatrixRoomMember *self,
	const gchar      *display_name
){
	if (g_strcmp0(display_name, self->display_name) == 0)
		return;
	g_free(self->display_name);
	self->display_name = g_strdup(display_name);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_DISPLAY_NAME]);
}

void
matrix_room_member_set_power_level_internal(
	MatrixRoomMember *self,
	gint64            power_level
){
	if (power_level == self->power_level)
		return;
	self->power_level = power_level;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_POWER_LEVEL]);
}

/* ── Public accessors ────────────────────────────────────────────────── */

/**
 * matrix_room_member_get_user_id:
 * @self: a #MatrixRoomMember
 *
 * Returns: the member's user id
 */
const gchar *
matrix_room_member_get_user_id(
	MatrixRoomMember *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_MEMBER(self), NULL);
	return self->user_id;
}

/**
 * matrix_room_member_get_raw_display_name:
 * @self: a #MatrixRoomMember
 *
 * Returns: (nullable): the sanitised `displayname`, or %NULL
 */
const gchar *
matrix_room_member_get_raw_display_name(
	MatrixRoomMember *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_MEMBER(self), NULL);
	return self->raw_display_name;
}

/**
 * matrix_room_member_get_display_name:
 * @self: a #MatrixRoomMember
 *
 * The name to show, per the spec's "Calculating the display name for a
 * user": the display name, disambiguated as `name (@user:server)` when
 * it is not unique among joined and invited members, or the user id when
 * there is none.
 *
 * Returns: the display name
 */
const gchar *
matrix_room_member_get_display_name(
	MatrixRoomMember *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_MEMBER(self), NULL);
	if (self->display_name != NULL)
		return self->display_name;
	if (self->raw_display_name != NULL)
		return self->raw_display_name;
	return self->user_id;
}

/**
 * matrix_room_member_get_avatar_url:
 * @self: a #MatrixRoomMember
 *
 * Returns: (nullable): the `mxc://` avatar, or %NULL
 */
const gchar *
matrix_room_member_get_avatar_url(
	MatrixRoomMember *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_MEMBER(self), NULL);
	return self->avatar_url;
}

/**
 * matrix_room_member_get_membership:
 * @self: a #MatrixRoomMember
 *
 * Returns: the membership
 */
MatrixMembership
matrix_room_member_get_membership(
	MatrixRoomMember *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_MEMBER(self), MATRIX_MEMBERSHIP_NONE);
	return self->membership;
}

/**
 * matrix_room_member_get_power_level:
 * @self: a #MatrixRoomMember
 *
 * Returns: the power level
 */
gint64
matrix_room_member_get_power_level(
	MatrixRoomMember *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_MEMBER(self), 0);
	return self->power_level;
}
