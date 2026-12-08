/* matrix-create-room-options.c - the full request of POST /createRoom (rooms and spaces)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * MatrixCreateRoomOptions is a builder for the body of `POST
 * /createRoom`: everything matrix_client_create_room_async() offers plus
 * `creation_content` (above all its `type`, which makes a space),
 * `power_level_content_override`, `room_alias_name`, `visibility` and
 * initial `m.space.child` state.  It is a separate entry point, so the
 * older function keeps its signature (and ABI).
 *
 * Spaces (`type` m.space) get the power-level defaults Element uses: only
 * moderators may send events (`events_default` 100, a space's timeline
 * is not a chat) and, unless the space is public, inviting needs power
 * 50.  Explicit `power_level_content_override` members win over these.
 *
 * Everything is validated when it is set, so to_json() cannot fail and
 * the request never carries an invalid id.
 */

#include "matrix-glib.h"
#include "client/matrix-client-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

/* Longest name/topic/alias/type accepted, in bytes. */
#define CREATE_ROOM_MAX_TYPE_LEN  (255)
#define CREATE_ROOM_MAX_ALIAS_LEN (255)

typedef struct
{
	gchar  *room_id;
	gchar **via;
	gboolean suggested;
} SpaceChild;

struct _MatrixCreateRoomOptions
{
	gint              ref_count;
	gchar            *name;
	gchar            *topic;
	MatrixRoomPreset  preset;
	gboolean          encrypted;
	gboolean          is_direct;
	gboolean          published;
	gchar           **invite;
	gchar            *alias_name;
	gchar            *room_type;
	JsonObject       *creation_content;    /* copy, or NULL */
	JsonObject       *power_override;      /* copy, or NULL */
	GPtrArray        *children;            /* SpaceChild* */
};

G_DEFINE_BOXED_TYPE(MatrixCreateRoomOptions, matrix_create_room_options, matrix_create_room_options_ref,
                    matrix_create_room_options_unref)

static void
space_child_free(
	gpointer data
){
	SpaceChild *child;

	child = data;
	g_free(child->room_id);
	g_strfreev(child->via);
	g_free(child);
}

/**
 * matrix_create_room_options_new:
 *
 * Creates options for an ordinary room: preset `private_chat`, not
 * encrypted, nobody invited, not published in the room directory.
 *
 * Returns: (transfer full): new options
 */
MatrixCreateRoomOptions *
matrix_create_room_options_new(void)
{
	MatrixCreateRoomOptions *self;

	self = g_new0(MatrixCreateRoomOptions, 1);
	self->ref_count = 1;
	self->preset = MATRIX_ROOM_PRESET_PRIVATE_CHAT;
	self->children = g_ptr_array_new_with_free_func(space_child_free);
	return self;
}

/**
 * matrix_create_room_options_new_space:
 *
 * Creates options for a space: matrix_create_room_options_new() with the
 * room type %MATRIX_ROOM_TYPE_SPACE.
 *
 * Returns: (transfer full): new options
 */
MatrixCreateRoomOptions *
matrix_create_room_options_new_space(void)
{
	MatrixCreateRoomOptions *self;

	self = matrix_create_room_options_new();
	self->room_type = g_strdup(MATRIX_ROOM_TYPE_SPACE);
	return self;
}

/**
 * matrix_create_room_options_ref:
 * @self: a #MatrixCreateRoomOptions
 *
 * Returns: (transfer full): @self
 */
MatrixCreateRoomOptions *
matrix_create_room_options_ref(
	MatrixCreateRoomOptions *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_create_room_options_unref:
 * @self: (transfer full): a #MatrixCreateRoomOptions
 *
 * Drops a reference; frees @self with the last one.
 */
void
matrix_create_room_options_unref(
	MatrixCreateRoomOptions *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->name);
	g_free(self->topic);
	g_strfreev(self->invite);
	g_free(self->alias_name);
	g_free(self->room_type);
	g_clear_pointer(&self->creation_content, json_object_unref);
	g_clear_pointer(&self->power_override, json_object_unref);
	g_ptr_array_unref(self->children);
	g_free(self);
}

/**
 * matrix_create_room_options_set_name:
 * @self: a #MatrixCreateRoomOptions
 * @name: (nullable): the room name, or %NULL for none
 *
 * Sets `name` (the initial `m.room.name`).
 */
void
matrix_create_room_options_set_name(
	MatrixCreateRoomOptions *self,
	const gchar             *name
){
	g_return_if_fail(self != NULL);
	g_free(self->name);
	self->name = g_strdup(name);
}

/**
 * matrix_create_room_options_set_topic:
 * @self: a #MatrixCreateRoomOptions
 * @topic: (nullable): the topic, or %NULL for none
 *
 * Sets `topic` (the initial `m.room.topic`).
 */
void
matrix_create_room_options_set_topic(
	MatrixCreateRoomOptions *self,
	const gchar             *topic
){
	g_return_if_fail(self != NULL);
	g_free(self->topic);
	self->topic = g_strdup(topic);
}

/**
 * matrix_create_room_options_set_preset:
 * @self: a #MatrixCreateRoomOptions
 * @preset: the preset
 *
 * Sets `preset`.  For a space, %MATRIX_ROOM_PRESET_PUBLIC_CHAT also lets
 * every member invite (power 0 instead of 50).
 */
void
matrix_create_room_options_set_preset(
	MatrixCreateRoomOptions *self,
	MatrixRoomPreset         preset
){
	g_return_if_fail(self != NULL);
	self->preset = preset;
}

/**
 * matrix_create_room_options_set_encrypted:
 * @self: a #MatrixCreateRoomOptions
 * @encrypted: whether to start encrypted
 *
 * Adds `m.room.encryption` (Megolm) to `initial_state`.
 */
void
matrix_create_room_options_set_encrypted(
	MatrixCreateRoomOptions *self,
	gboolean                 encrypted
){
	g_return_if_fail(self != NULL);
	self->encrypted = encrypted;
}

/**
 * matrix_create_room_options_set_is_direct:
 * @self: a #MatrixCreateRoomOptions
 * @is_direct: whether the room is a direct chat
 *
 * Sets `is_direct` (the flag on the invites).
 */
void
matrix_create_room_options_set_is_direct(
	MatrixCreateRoomOptions *self,
	gboolean                 is_direct
){
	g_return_if_fail(self != NULL);
	self->is_direct = is_direct;
}

/**
 * matrix_create_room_options_set_published:
 * @self: a #MatrixCreateRoomOptions
 * @published: whether to list the room in the server's room directory
 *
 * Sets `visibility` to `public` (%TRUE) or `private` (%FALSE, the
 * default).
 */
void
matrix_create_room_options_set_published(
	MatrixCreateRoomOptions *self,
	gboolean                 published
){
	g_return_if_fail(self != NULL);
	self->published = published;
}

/**
 * matrix_create_room_options_set_invite:
 * @self: a #MatrixCreateRoomOptions
 * @invite: (nullable) (array zero-terminated=1): users to invite
 * @error: return location for a #GError
 *
 * Sets `invite`.  Every entry must be a valid user id and there may be
 * at most %MATRIX_CREATE_ROOM_MAX_INVITES; otherwise nothing changes and
 * %MATRIX_ERROR_INVALID_ARGUMENT is returned.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_create_room_options_set_invite(
	MatrixCreateRoomOptions *self,
	const gchar * const     *invite,
	GError                 **error
){
	guint i;

	g_return_val_if_fail(self != NULL, FALSE);
	for (i = 0; invite != NULL && invite[i] != NULL; i++)
	{
		if (i >= MATRIX_CREATE_ROOM_MAX_INVITES || !matrix_id_is_valid_user_id(invite[i]))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "Invalid user id in the invite list, or too many invites");
			return FALSE;
		}
	}
	g_strfreev(self->invite);
	self->invite = invite != NULL && invite[0] != NULL ? g_strdupv((gchar **)invite) : NULL;
	return TRUE;
}

/* A non-empty, bounded UTF-8 string without control characters or any
 * of @forbidden. */
static gboolean
is_clean_text(
	const gchar *text,
	gsize        max,
	const gchar *forbidden
){
	const gchar *p;
	gsize len;

	if (text == NULL)
		return FALSE;
	len = strnlen(text, max + 1);
	if (len == 0 || len > max || !g_utf8_validate(text, (gssize)len, NULL))
		return FALSE;
	for (p = text; *p != '\0'; p = g_utf8_next_char(p))
	{
		gunichar c;

		c = g_utf8_get_char(p);
		if (g_unichar_iscntrl(c) || (c < 0x80 && strchr(forbidden, (gchar)c) != NULL))
			return FALSE;
	}
	return TRUE;
}

/**
 * matrix_create_room_options_set_room_alias_name:
 * @self: a #MatrixCreateRoomOptions
 * @localpart: (nullable): the alias localpart (`grill` for
 *   `#grill:server`), or %NULL for none
 * @error: return location for a #GError
 *
 * Sets `room_alias_name`.  The localpart must be 1..255 bytes of UTF-8
 * without whitespace, control characters, `:` or `#`
 * (%MATRIX_ERROR_INVALID_ARGUMENT otherwise; nothing changes).
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_create_room_options_set_room_alias_name(
	MatrixCreateRoomOptions *self,
	const gchar             *localpart,
	GError                 **error
){
	g_return_val_if_fail(self != NULL, FALSE);
	if (localpart != NULL && !is_clean_text(localpart, CREATE_ROOM_MAX_ALIAS_LEN, " :#"))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room alias localpart");
		return FALSE;
	}
	g_free(self->alias_name);
	self->alias_name = g_strdup(localpart);
	return TRUE;
}

/**
 * matrix_create_room_options_set_room_type:
 * @self: a #MatrixCreateRoomOptions
 * @room_type: (nullable): the room type (%MATRIX_ROOM_TYPE_SPACE for a
 *   space), or %NULL for an ordinary room
 * @error: return location for a #GError
 *
 * Sets `creation_content.type`, overriding any `type` given with
 * matrix_create_room_options_set_creation_content().  The type must be
 * 1..255 bytes of UTF-8 without whitespace or control characters
 * (%MATRIX_ERROR_INVALID_ARGUMENT otherwise; nothing changes).
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_create_room_options_set_room_type(
	MatrixCreateRoomOptions *self,
	const gchar             *room_type,
	GError                 **error
){
	g_return_val_if_fail(self != NULL, FALSE);
	if (room_type != NULL && !is_clean_text(room_type, CREATE_ROOM_MAX_TYPE_LEN, " "))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room type");
		return FALSE;
	}
	g_free(self->room_type);
	self->room_type = g_strdup(room_type);
	return TRUE;
}

/**
 * matrix_create_room_options_get_room_type:
 * @self: a #MatrixCreateRoomOptions
 *
 * Returns: (nullable): the room type set with
 *   matrix_create_room_options_set_room_type(), or %NULL
 */
const gchar *
matrix_create_room_options_get_room_type(
	MatrixCreateRoomOptions *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->room_type;
}

/**
 * matrix_create_room_options_set_creation_content:
 * @self: a #MatrixCreateRoomOptions
 * @content: (nullable): extra `m.room.create` content (copied), e.g.
 *   `m.federate`, or %NULL for none
 *
 * Sets `creation_content`.  A room type set with
 * matrix_create_room_options_set_room_type() replaces its `type`.
 */
void
matrix_create_room_options_set_creation_content(
	MatrixCreateRoomOptions *self,
	JsonObject              *content
){
	g_return_if_fail(self != NULL);
	g_clear_pointer(&self->creation_content, json_object_unref);
	if (content != NULL)
		self->creation_content = matrix_json_object_copy(content);
}

/**
 * matrix_create_room_options_set_power_level_content_override:
 * @self: a #MatrixCreateRoomOptions
 * @content: (nullable): members to set on the initial
 *   `m.room.power_levels` (copied), or %NULL for none
 *
 * Sets `power_level_content_override`.  For a space its members win
 * over the space defaults (`events_default` 100, `invite` 50 or 0).
 */
void
matrix_create_room_options_set_power_level_content_override(
	MatrixCreateRoomOptions *self,
	JsonObject              *content
){
	g_return_if_fail(self != NULL);
	g_clear_pointer(&self->power_override, json_object_unref);
	if (content != NULL)
		self->power_override = matrix_json_object_copy(content);
}

/**
 * matrix_create_room_options_add_space_child:
 * @self: a #MatrixCreateRoomOptions
 * @room_id: the child room
 * @via: (nullable) (array zero-terminated=1): servers to join the child
 *   through; %NULL uses the server name in @room_id
 * @suggested: whether the child is suggested (`suggested`)
 * @error: return location for a #GError
 *
 * Adds an `m.space.child` event for @room_id to `initial_state` (the
 * state key is the child's id, the content its `via` list).  Fails with
 * %MATRIX_ERROR_INVALID_ARGUMENT for an invalid room id or server name,
 * no `via` (none given and none in @room_id, as in room version 12 ids),
 * more than %MATRIX_CREATE_ROOM_MAX_VIA servers, a repeated child, or
 * more than %MATRIX_CREATE_ROOM_MAX_CHILDREN children.  Only spaces have
 * children: to_json() leaves them out unless the room type is
 * %MATRIX_ROOM_TYPE_SPACE.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_create_room_options_add_space_child(
	MatrixCreateRoomOptions *self,
	const gchar             *room_id,
	const gchar * const     *via,
	gboolean                 suggested,
	GError                 **error
){
	g_auto(GStrv) servers = NULL;
	SpaceChild *child;
	guint i;

	g_return_val_if_fail(self != NULL, FALSE);
	if (!matrix_id_is_valid_room_id(room_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid child room id");
		return FALSE;
	}
	if (self->children->len >= MATRIX_CREATE_ROOM_MAX_CHILDREN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Too many space children");
		return FALSE;
	}
	for (i = 0; i < self->children->len; i++)
	{
		if (strcmp(((SpaceChild *)g_ptr_array_index(self->children, i))->room_id, room_id) == 0)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Space child added twice");
			return FALSE;
		}
	}

	/* The via list: the caller's, validated, or the room id's server. */
	if (via != NULL && via[0] != NULL)
	{
		for (i = 0; via[i] != NULL; i++)
		{
			if (i >= MATRIX_CREATE_ROOM_MAX_VIA || !matrix_id_is_valid_server_name(via[i]))
			{
				g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
				                    "Invalid via server name, or too many");
				return FALSE;
			}
		}
		servers = g_strdupv((gchar **)via);
	}
	else
	{
		gchar *server;

		server = matrix_id_get_server_name(room_id);
		if (server == NULL)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "The child room id names no server: give via servers");
			return FALSE;
		}
		servers = g_new0(gchar *, 2);
		servers[0] = server;
	}

	child = g_new0(SpaceChild, 1);
	child->room_id = g_strdup(room_id);
	child->via = g_steal_pointer(&servers);
	child->suggested = suggested;
	g_ptr_array_add(self->children, child);
	return TRUE;
}

/* A state event for initial_state. */
static JsonObject *
state_event(
	const gchar *type,
	const gchar *state_key,
	JsonObject  *content
){
	JsonObject *event;

	event = json_object_new();
	json_object_set_string_member(event, "type", type);
	json_object_set_string_member(event, "state_key", state_key);
	json_object_set_object_member(event, "content", content);
	return event;
}

/* Copies every member of @from into @to (replacing same-named ones). */
static void
merge_members(
	JsonObject *to,
	JsonObject *from
){
	GList *members;
	GList *l;

	members = json_object_get_members(from);
	for (l = members; l != NULL; l = l->next)
		json_object_set_member(to, l->data, json_node_copy(json_object_get_member(from, l->data)));
	g_list_free(members);
}

/**
 * matrix_create_room_options_to_json:
 * @self: a #MatrixCreateRoomOptions
 *
 * Builds the `POST /createRoom` request body.
 *
 * Returns: (transfer full): the body
 */
JsonObject *
matrix_create_room_options_to_json(
	MatrixCreateRoomOptions *self
){
	JsonObject *body;
	JsonArray *initial;
	gboolean is_space;
	guint i;

	g_return_val_if_fail(self != NULL, NULL);
	is_space = g_strcmp0(self->room_type, MATRIX_ROOM_TYPE_SPACE) == 0;

	/* 1. The fields matrix_client_create_room_async() also sends. */
	body = json_object_new();
	if (self->name != NULL)
		json_object_set_string_member(body, "name", self->name);
	if (self->topic != NULL)
		json_object_set_string_member(body, "topic", self->topic);
	json_object_set_string_member(body, "preset", self->preset == MATRIX_ROOM_PRESET_PUBLIC_CHAT ? "public_chat"
	                              : self->preset == MATRIX_ROOM_PRESET_TRUSTED_PRIVATE_CHAT ? "trusted_private_chat"
	                              : "private_chat");
	json_object_set_string_member(body, "visibility", self->published ? "public" : "private");
	if (self->invite != NULL)
	{
		JsonArray *list;

		list = json_array_new();
		for (i = 0; self->invite[i] != NULL; i++)
			json_array_add_string_element(list, self->invite[i]);
		json_object_set_array_member(body, "invite", list);
	}
	if (self->is_direct)
		json_object_set_boolean_member(body, "is_direct", TRUE);
	if (self->alias_name != NULL)
		json_object_set_string_member(body, "room_alias_name", self->alias_name);

	/* 2. creation_content: the caller's, with the room type on top. */
	if (self->creation_content != NULL || self->room_type != NULL)
	{
		JsonObject *creation;

		creation = self->creation_content != NULL ? matrix_json_object_copy(self->creation_content)
		         : json_object_new();
		if (self->room_type != NULL)
			json_object_set_string_member(creation, "type", self->room_type);
		json_object_set_object_member(body, "creation_content", creation);
	}

	/* 3. Power levels: the space defaults (Element's), then the caller's. */
	if (is_space || self->power_override != NULL)
	{
		JsonObject *levels;

		levels = json_object_new();
		if (is_space)
		{
			json_object_set_int_member(levels, "events_default", 100);
			json_object_set_int_member(levels, "invite", self->preset == MATRIX_ROOM_PRESET_PUBLIC_CHAT ? 0 : 50);
		}
		if (self->power_override != NULL)
			merge_members(levels, self->power_override);
		json_object_set_object_member(body, "power_level_content_override", levels);
	}

	/* 4. initial_state: encryption, then the space's children. */
	initial = json_array_new();
	if (self->encrypted)
	{
		JsonObject *content;

		content = json_object_new();
		json_object_set_string_member(content, "algorithm", MATRIX_ROOM_DEFAULT_ENCRYPTION_ALGORITHM);
		json_array_add_object_element(initial, state_event("m.room.encryption", "", content));
	}
	for (i = 0; is_space && i < self->children->len; i++)
	{
		SpaceChild *child;
		JsonObject *content;
		JsonArray *via;
		guint j;

		child = g_ptr_array_index(self->children, i);
		content = json_object_new();
		via = json_array_new();
		for (j = 0; child->via[j] != NULL; j++)
			json_array_add_string_element(via, child->via[j]);
		json_object_set_array_member(content, "via", via);
		if (child->suggested)
			json_object_set_boolean_member(content, "suggested", TRUE);
		json_array_add_object_element(initial, state_event("m.space.child", child->room_id, content));
	}
	if (json_array_get_length(initial) > 0)
		json_object_set_array_member(body, "initial_state", initial);
	else
		json_array_unref(initial);
	return body;
}

/**
 * matrix_client_create_room_with_options_async:
 * @self: a #MatrixClient
 * @options: the room to create
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Creates a room (or, with a room type of %MATRIX_ROOM_TYPE_SPACE, a
 * space) with `POST /createRoom`, the body built by
 * matrix_create_room_options_to_json().
 */
void
matrix_client_create_room_with_options_async(
	MatrixClient            *self,
	MatrixCreateRoomOptions *options,
	GCancellable            *cancellable,
	GAsyncReadyCallback      callback,
	gpointer                 user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(options != NULL);
	if (!matrix_client_check_logged_in_internal(self, matrix_client_create_room_with_options_async, callback,
	                                            user_data))
		return;
	matrix_client_request_internal(self, matrix_client_create_room_with_options_async, "POST",
	                               "/_matrix/client/v3/createRoom", NULL, matrix_create_room_options_to_json(options),
	                               cancellable, callback, user_data);
}

/**
 * matrix_client_create_room_with_options_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the new room id; a response
 *   without a valid one is %MATRIX_ERROR_PROTOCOL
 */
gchar *
matrix_client_create_room_with_options_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	const gchar *room_id;

	root = matrix_client_finish_node_internal(self, result, error);
	if (root == NULL)
		return NULL;
	room_id = JSON_NODE_HOLDS_OBJECT(root) ? matrix_json_object_get_string(json_node_get_object(root), "room_id")
	        : NULL;
	if (!matrix_id_is_valid_room_id(room_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Response has no valid room_id");
		return NULL;
	}
	return g_strdup(room_id);
}
