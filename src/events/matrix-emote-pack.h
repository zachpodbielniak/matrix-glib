/* matrix-emote-pack.h - custom emote and sticker packs (MSC2545)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_EMOTE_PACK_H
#define MATRIX_EMOTE_PACK_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "rooms/matrix-room.h"
#include "client/matrix-client.h"

G_BEGIN_DECLS

/**
 * MATRIX_EMOTE_PACK_USER_TYPE:
 *
 * Account data type of the user's personal pack.
 */
#define MATRIX_EMOTE_PACK_USER_TYPE "im.ponies.user_emotes"

/**
 * MATRIX_EMOTE_PACK_ROOM_TYPE:
 *
 * State event type of a room's packs (any state key).
 */
#define MATRIX_EMOTE_PACK_ROOM_TYPE "im.ponies.room_emotes"

/**
 * MATRIX_EMOTE_PACK_ROOMS_TYPE:
 *
 * Account data type listing room packs the user enabled everywhere.
 */
#define MATRIX_EMOTE_PACK_ROOMS_TYPE "im.ponies.emote_rooms"

/**
 * MATRIX_EMOTE_PACK_MAX_IMAGES:
 *
 * The most images read from one pack.
 */
#define MATRIX_EMOTE_PACK_MAX_IMAGES (2000)

/**
 * MatrixEmoteUsage:
 * @MATRIX_EMOTE_USAGE_NONE: no usage
 * @MATRIX_EMOTE_USAGE_EMOTICON: usable as an inline emoticon
 * @MATRIX_EMOTE_USAGE_STICKER: usable as a sticker
 *
 * How an image may be used.  An image without `usage` inherits its
 * pack's; a pack without `usage` allows both.
 */
typedef enum
{
	MATRIX_EMOTE_USAGE_NONE     = 0,
	MATRIX_EMOTE_USAGE_EMOTICON = 1 << 0,
	MATRIX_EMOTE_USAGE_STICKER  = 1 << 1
} MatrixEmoteUsage;

GType
matrix_emote_usage_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_EMOTE_USAGE (matrix_emote_usage_get_type ())

/* ── MatrixEmote ─────────────────────────────────────────────────────── */

#define MATRIX_TYPE_EMOTE (matrix_emote_get_type ())

G_DECLARE_FINAL_TYPE(MatrixEmote, matrix_emote, MATRIX, EMOTE, GObject)

const gchar *
matrix_emote_get_shortcode(
	MatrixEmote *self
);

const gchar *
matrix_emote_get_url(
	MatrixEmote *self
);

const gchar *
matrix_emote_get_body(
	MatrixEmote *self
);

JsonObject *
matrix_emote_get_info(
	MatrixEmote *self
);

MatrixEmoteUsage
matrix_emote_get_usage(
	MatrixEmote *self
);

/* ── MatrixEmotePack ─────────────────────────────────────────────────── */

#define MATRIX_TYPE_EMOTE_PACK (matrix_emote_pack_get_type ())

G_DECLARE_FINAL_TYPE(MatrixEmotePack, matrix_emote_pack, MATRIX, EMOTE_PACK, GObject)

MatrixEmotePack *
matrix_emote_pack_new(
	const gchar *display_name
);

MatrixEmotePack *
matrix_emote_pack_new_from_json(
	JsonObject *content,
	GError    **error
);

JsonObject *
matrix_emote_pack_to_json(
	MatrixEmotePack *self
);

const gchar *
matrix_emote_pack_get_display_name(
	MatrixEmotePack *self
);

void
matrix_emote_pack_set_display_name(
	MatrixEmotePack *self,
	const gchar     *display_name
);

const gchar *
matrix_emote_pack_get_avatar_url(
	MatrixEmotePack *self
);

gboolean
matrix_emote_pack_set_avatar_url(
	MatrixEmotePack *self,
	const gchar     *avatar_url,
	GError         **error
);

const gchar *
matrix_emote_pack_get_attribution(
	MatrixEmotePack *self
);

MatrixEmoteUsage
matrix_emote_pack_get_usage(
	MatrixEmotePack *self
);

void
matrix_emote_pack_set_usage(
	MatrixEmotePack *self,
	MatrixEmoteUsage usage
);

const gchar *
matrix_emote_pack_get_room_id(
	MatrixEmotePack *self
);

const gchar *
matrix_emote_pack_get_state_key(
	MatrixEmotePack *self
);

MatrixEmote *
matrix_emote_pack_lookup(
	MatrixEmotePack *self,
	const gchar     *shortcode
);

gboolean
matrix_emote_pack_add_emote(
	MatrixEmotePack *self,
	const gchar     *shortcode,
	const gchar     *url,
	const gchar     *body,
	JsonObject      *info,
	MatrixEmoteUsage usage,
	GError         **error
);

gboolean
matrix_emote_pack_remove_emote(
	MatrixEmotePack *self,
	const gchar     *shortcode
);

/* ── Client and room API ─────────────────────────────────────────────── */

MatrixEmotePack *
matrix_client_get_user_emote_pack(
	MatrixClient *self
);

GListModel *
matrix_room_get_emote_packs(
	MatrixRoom *self
);

GListModel *
matrix_client_get_emote_packs(
	MatrixClient    *self,
	MatrixRoom      *room,
	MatrixEmoteUsage usage
);

void
matrix_client_set_user_emote_pack_async(
	MatrixClient       *self,
	MatrixEmotePack    *pack,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_set_user_emote_pack_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_set_emote_room_enabled_async(
	MatrixClient       *self,
	const gchar        *room_id,
	const gchar        *state_key,
	gboolean            enabled,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_set_emote_room_enabled_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_room_set_emote_pack_async(
	MatrixRoom         *self,
	const gchar        *state_key,
	MatrixEmotePack    *pack,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_room_set_emote_pack_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_room_delete_emote_pack_async(
	MatrixRoom         *self,
	const gchar        *state_key,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_room_delete_emote_pack_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_EMOTE_PACK_H */
