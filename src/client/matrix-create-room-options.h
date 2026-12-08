/* matrix-create-room-options.h - the full request of POST /createRoom (rooms and spaces)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_CREATE_ROOM_OPTIONS_H
#define MATRIX_CREATE_ROOM_OPTIONS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>

#include "client/matrix-client.h"

G_BEGIN_DECLS

/**
 * MATRIX_ROOM_TYPE_SPACE:
 *
 * The `type` of a space in `m.room.create` (`creation_content.type`).
 */
#define MATRIX_ROOM_TYPE_SPACE "m.space"

/**
 * MATRIX_CREATE_ROOM_MAX_CHILDREN:
 *
 * Most initial `m.space.child` events one #MatrixCreateRoomOptions holds.
 */
#define MATRIX_CREATE_ROOM_MAX_CHILDREN (100)

/**
 * MATRIX_CREATE_ROOM_MAX_VIA:
 *
 * Most `via` servers of one initial `m.space.child` event.
 */
#define MATRIX_CREATE_ROOM_MAX_VIA (16)

/**
 * MATRIX_CREATE_ROOM_MAX_INVITES:
 *
 * Most users one #MatrixCreateRoomOptions invites.
 */
#define MATRIX_CREATE_ROOM_MAX_INVITES (1000)

typedef struct _MatrixCreateRoomOptions MatrixCreateRoomOptions;

#define MATRIX_TYPE_CREATE_ROOM_OPTIONS (matrix_create_room_options_get_type ())

GType
matrix_create_room_options_get_type(void) G_GNUC_CONST;

MatrixCreateRoomOptions *
matrix_create_room_options_new(void);

MatrixCreateRoomOptions *
matrix_create_room_options_new_space(void);

MatrixCreateRoomOptions *
matrix_create_room_options_ref(
	MatrixCreateRoomOptions *self
);

void
matrix_create_room_options_unref(
	MatrixCreateRoomOptions *self
);

void
matrix_create_room_options_set_name(
	MatrixCreateRoomOptions *self,
	const gchar             *name
);

void
matrix_create_room_options_set_topic(
	MatrixCreateRoomOptions *self,
	const gchar             *topic
);

void
matrix_create_room_options_set_preset(
	MatrixCreateRoomOptions *self,
	MatrixRoomPreset         preset
);

void
matrix_create_room_options_set_encrypted(
	MatrixCreateRoomOptions *self,
	gboolean                 encrypted
);

void
matrix_create_room_options_set_is_direct(
	MatrixCreateRoomOptions *self,
	gboolean                 is_direct
);

void
matrix_create_room_options_set_published(
	MatrixCreateRoomOptions *self,
	gboolean                 published
);

gboolean
matrix_create_room_options_set_invite(
	MatrixCreateRoomOptions *self,
	const gchar * const     *invite,
	GError                 **error
);

gboolean
matrix_create_room_options_set_room_alias_name(
	MatrixCreateRoomOptions *self,
	const gchar             *localpart,
	GError                 **error
);

gboolean
matrix_create_room_options_set_room_type(
	MatrixCreateRoomOptions *self,
	const gchar             *room_type,
	GError                 **error
);

const gchar *
matrix_create_room_options_get_room_type(
	MatrixCreateRoomOptions *self
);

void
matrix_create_room_options_set_creation_content(
	MatrixCreateRoomOptions *self,
	JsonObject              *content
);

void
matrix_create_room_options_set_power_level_content_override(
	MatrixCreateRoomOptions *self,
	JsonObject              *content
);

gboolean
matrix_create_room_options_add_space_child(
	MatrixCreateRoomOptions *self,
	const gchar             *room_id,
	const gchar * const     *via,
	gboolean                 suggested,
	GError                 **error
);

JsonObject *
matrix_create_room_options_to_json(
	MatrixCreateRoomOptions *self
);

void
matrix_client_create_room_with_options_async(
	MatrixClient            *self,
	MatrixCreateRoomOptions *options,
	GCancellable            *cancellable,
	GAsyncReadyCallback      callback,
	gpointer                 user_data
);

gchar *
matrix_client_create_room_with_options_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixCreateRoomOptions, matrix_create_room_options_unref)

G_END_DECLS

#endif /* MATRIX_CREATE_ROOM_OPTIONS_H */
