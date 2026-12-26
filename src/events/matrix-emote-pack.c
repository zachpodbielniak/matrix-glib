/* matrix-emote-pack.c - custom emote and sticker packs (MSC2545)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Format (MSC2545 "Image packs")
 *   {
 *     "images": { "<shortcode>": { "url": "mxc://...", "body": "...",
 *                                  "info": {ImageInfo}, "usage": [...] } },
 *     "pack":   { "display_name": "...", "avatar_url": "mxc://...",
 *                 "usage": ["emoticon", "sticker"], "attribution": "..." }
 *   }
 *   Sources: the user's pack in account data im.ponies.user_emotes, room
 *   packs in state im.ponies.room_emotes (any state key), and room packs
 *   the user enabled everywhere, listed in account data
 *   im.ponies.emote_rooms as {"rooms": {room id: {state key: {}}}}.
 *
 * Untrusted input
 *   Pack content comes from other users (room state).  Shortcodes are
 *   1-100 bytes of valid UTF-8 without whitespace or ':'; URLs must be
 *   valid mxc:// URIs; text fields are bounded; images beyond
 *   MATRIX_EMOTE_PACK_MAX_IMAGES and malformed images are skipped.
 *   Nothing here fetches media: the URLs go through MatrixMediaManager
 *   like any other mxc URI.
 */

#include "matrix-glib.h"
#include "client/matrix-client-private.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_SHORTCODE_LEN (100)
#define MAX_TEXT_LEN      (1024)

/**
 * matrix_emote_usage_get_type:
 *
 * Registers #MatrixEmoteUsage.
 *
 * Returns: the #GType of #MatrixEmoteUsage
 */
GType
matrix_emote_usage_get_type(void)
{
	static gsize type_id = 0;
	static const GFlagsValue values[] = {
		{ MATRIX_EMOTE_USAGE_NONE, "MATRIX_EMOTE_USAGE_NONE", "none" },
		{ MATRIX_EMOTE_USAGE_EMOTICON, "MATRIX_EMOTE_USAGE_EMOTICON", "emoticon" },
		{ MATRIX_EMOTE_USAGE_STICKER, "MATRIX_EMOTE_USAGE_STICKER", "sticker" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_flags_register_static(g_intern_static_string("MatrixEmoteUsage"), values));
	return (GType)type_id;
}

/* A shortcode: 1..100 bytes, UTF-8, no whitespace, no ':'. */
static gboolean
valid_shortcode(
	const gchar *shortcode
){
	const gchar *p;

	if (shortcode == NULL || *shortcode == '\0' || strlen(shortcode) > MAX_SHORTCODE_LEN ||
	    !g_utf8_validate(shortcode, -1, NULL))
		return FALSE;
	for (p = shortcode; *p != '\0'; p = g_utf8_next_char(p))
	{
		gunichar c;

		c = g_utf8_get_char(p);
		if (c == ':' || g_unichar_isspace(c) || g_unichar_iscntrl(c))
			return FALSE;
	}
	return TRUE;
}

/* A bounded string member, or NULL. */
static const gchar *
text_member(
	JsonObject  *object,
	const gchar *member
){
	const gchar *text;

	text = matrix_json_object_get_string(object, member);
	return text != NULL && strlen(text) <= MAX_TEXT_LEN && g_utf8_validate(text, -1, NULL) ? text : NULL;
}

/* A `usage` array as flags; NONE when absent or empty of known values. */
static MatrixEmoteUsage
parse_usage(
	JsonObject *object
){
	JsonArray *usage;
	MatrixEmoteUsage flags;
	guint i;

	usage = matrix_json_get_array(object, "usage");
	flags = MATRIX_EMOTE_USAGE_NONE;
	for (i = 0; usage != NULL && i < json_array_get_length(usage) && i < 16; i++)
	{
		JsonNode *element;

		element = json_array_get_element(usage, i);
		if (!JSON_NODE_HOLDS_VALUE(element) || json_node_get_value_type(element) != G_TYPE_STRING)
			continue;
		if (strcmp(json_node_get_string(element), "emoticon") == 0)
			flags |= MATRIX_EMOTE_USAGE_EMOTICON;
		else if (strcmp(json_node_get_string(element), "sticker") == 0)
			flags |= MATRIX_EMOTE_USAGE_STICKER;
	}
	return flags;
}

static JsonArray *
usage_to_array(
	MatrixEmoteUsage usage
){
	JsonArray *array;

	array = json_array_new();
	if (usage & MATRIX_EMOTE_USAGE_EMOTICON)
		json_array_add_string_element(array, "emoticon");
	if (usage & MATRIX_EMOTE_USAGE_STICKER)
		json_array_add_string_element(array, "sticker");
	return array;
}

/* ── MatrixEmote ─────────────────────────────────────────────────────── */

struct _MatrixEmote
{
	GObject          parent_instance;

	gchar           *shortcode;
	gchar           *url;
	gchar           *body;
	JsonObject      *info;
	MatrixEmoteUsage own_usage;   /* as written; NONE = inherit */
	MatrixEmoteUsage usage;       /* effective */
};

G_DEFINE_FINAL_TYPE(MatrixEmote, matrix_emote, G_TYPE_OBJECT)

static void
matrix_emote_finalize(
	GObject *object
){
	MatrixEmote *self;

	self = MATRIX_EMOTE(object);
	g_free(self->shortcode);
	g_free(self->url);
	g_free(self->body);
	g_clear_pointer(&self->info, json_object_unref);
	G_OBJECT_CLASS(matrix_emote_parent_class)->finalize(object);
}

static void
matrix_emote_class_init(
	MatrixEmoteClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_emote_finalize;
}

static void
matrix_emote_init(
	MatrixEmote *self
){
}

/**
 * matrix_emote_get_shortcode:
 * @self: a #MatrixEmote
 *
 * Returns: the shortcode (without colons)
 */
const gchar *
matrix_emote_get_shortcode(
	MatrixEmote *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE(self), NULL);
	return self->shortcode;
}

/**
 * matrix_emote_get_url:
 * @self: a #MatrixEmote
 *
 * Returns: the image's `mxc://` URI
 */
const gchar *
matrix_emote_get_url(
	MatrixEmote *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE(self), NULL);
	return self->url;
}

/**
 * matrix_emote_get_body:
 * @self: a #MatrixEmote
 *
 * Returns: (nullable): the image's description (used as sticker body),
 *   or %NULL
 */
const gchar *
matrix_emote_get_body(
	MatrixEmote *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE(self), NULL);
	return self->body;
}

/**
 * matrix_emote_get_info:
 * @self: a #MatrixEmote
 *
 * Returns: (transfer none) (nullable): the `ImageInfo` (untrusted), or
 *   %NULL
 */
JsonObject *
matrix_emote_get_info(
	MatrixEmote *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE(self), NULL);
	return self->info;
}

/**
 * matrix_emote_get_usage:
 * @self: a #MatrixEmote
 *
 * Returns: the effective usage (its own, else its pack's)
 */
MatrixEmoteUsage
matrix_emote_get_usage(
	MatrixEmote *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE(self), MATRIX_EMOTE_USAGE_NONE);
	return self->usage;
}

/* ── MatrixEmotePack ─────────────────────────────────────────────────── */

struct _MatrixEmotePack
{
	GObject          parent_instance;

	gchar           *display_name;
	gchar           *avatar_url;
	gchar           *attribution;
	MatrixEmoteUsage usage;        /* NONE = both */
	gchar           *room_id;      /* room packs */
	gchar           *state_key;
	GPtrArray       *emotes;       /* MatrixEmote* */
};

static void matrix_emote_pack_list_model_init(GListModelInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixEmotePack, matrix_emote_pack, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(G_TYPE_LIST_MODEL, matrix_emote_pack_list_model_init))

static GType
matrix_emote_pack_get_item_type(
	GListModel *model
){
	return MATRIX_TYPE_EMOTE;
}

static guint
matrix_emote_pack_get_n_items(
	GListModel *model
){
	return MATRIX_EMOTE_PACK(model)->emotes->len;
}

static gpointer
matrix_emote_pack_get_item(
	GListModel *model,
	guint       position
){
	MatrixEmotePack *self;

	self = MATRIX_EMOTE_PACK(model);
	if (position >= self->emotes->len)
		return NULL;
	return g_object_ref(g_ptr_array_index(self->emotes, position));
}

static void
matrix_emote_pack_list_model_init(
	GListModelInterface *iface
){
	iface->get_item_type = matrix_emote_pack_get_item_type;
	iface->get_n_items = matrix_emote_pack_get_n_items;
	iface->get_item = matrix_emote_pack_get_item;
}

static void
matrix_emote_pack_finalize(
	GObject *object
){
	MatrixEmotePack *self;

	self = MATRIX_EMOTE_PACK(object);
	g_free(self->display_name);
	g_free(self->avatar_url);
	g_free(self->attribution);
	g_free(self->room_id);
	g_free(self->state_key);
	g_ptr_array_unref(self->emotes);
	G_OBJECT_CLASS(matrix_emote_pack_parent_class)->finalize(object);
}

static void
matrix_emote_pack_class_init(
	MatrixEmotePackClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_emote_pack_finalize;
}

static void
matrix_emote_pack_init(
	MatrixEmotePack *self
){
	self->emotes = g_ptr_array_new_with_free_func(g_object_unref);
}

/* Effective usage of an image in this pack. */
static MatrixEmoteUsage
effective_usage(
	MatrixEmotePack *self,
	MatrixEmoteUsage own
){
	if (own != MATRIX_EMOTE_USAGE_NONE)
		return own;
	if (self->usage != MATRIX_EMOTE_USAGE_NONE)
		return self->usage;
	return MATRIX_EMOTE_USAGE_EMOTICON | MATRIX_EMOTE_USAGE_STICKER;
}

/**
 * matrix_emote_pack_new:
 * @display_name: (nullable): the pack's name
 *
 * Creates an empty pack to fill and publish.
 *
 * Returns: (transfer full): a new #MatrixEmotePack
 */
MatrixEmotePack *
matrix_emote_pack_new(
	const gchar *display_name
){
	MatrixEmotePack *self;

	self = g_object_new(MATRIX_TYPE_EMOTE_PACK, NULL);
	matrix_emote_pack_set_display_name(self, display_name);
	return self;
}

/**
 * matrix_emote_pack_new_from_json:
 * @content: a pack (`images`, `pack`); untrusted
 * @error: return location for a #GError
 *
 * Parses a pack; malformed images are skipped.  A content without an
 * `images` object is %MATRIX_ERROR_PROTOCOL.
 *
 * Returns: (transfer full) (nullable): the pack, or %NULL
 */
MatrixEmotePack *
matrix_emote_pack_new_from_json(
	JsonObject *content,
	GError    **error
){
	g_autoptr(MatrixEmotePack) self = NULL;
	JsonObject *images;
	JsonObject *pack;
	JsonObjectIter iter;
	const gchar *shortcode;
	JsonNode *value;

	g_return_val_if_fail(content != NULL, NULL);
	images = matrix_json_get_object(content, "images");
	if (images == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Emote pack has no images object");
		return NULL;
	}
	self = g_object_new(MATRIX_TYPE_EMOTE_PACK, NULL);
	pack = matrix_json_get_object(content, "pack");
	self->display_name = g_strdup(text_member(pack, "display_name"));
	if (matrix_mxc_uri_is_valid(matrix_json_object_get_string(pack, "avatar_url")))
		self->avatar_url = g_strdup(matrix_json_object_get_string(pack, "avatar_url"));
	self->attribution = g_strdup(text_member(pack, "attribution"));
	self->usage = parse_usage(pack);

	json_object_iter_init(&iter, images);
	while (json_object_iter_next(&iter, &shortcode, &value) && self->emotes->len < MATRIX_EMOTE_PACK_MAX_IMAGES)
	{
		JsonObject *image;
		JsonObject *info;

		if (!JSON_NODE_HOLDS_OBJECT(value))
			continue;
		image = json_node_get_object(value);
		info = matrix_json_get_object(image, "info");
		if (!matrix_emote_pack_add_emote(self, shortcode, matrix_json_object_get_string(image, "url"),
		                                 text_member(image, "body"), info, parse_usage(image), NULL))
			g_debug("Skipping a malformed emote in a pack");
	}
	return g_steal_pointer(&self);
}

/**
 * matrix_emote_pack_to_json:
 * @self: a #MatrixEmotePack
 *
 * Returns: (transfer full): the pack's content, for account data or
 *   room state
 */
JsonObject *
matrix_emote_pack_to_json(
	MatrixEmotePack *self
){
	JsonObject *content;
	JsonObject *images;
	JsonObject *pack;
	guint i;

	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), NULL);
	content = json_object_new();
	images = json_object_new();
	for (i = 0; i < self->emotes->len; i++)
	{
		MatrixEmote *emote;
		JsonObject *image;

		emote = g_ptr_array_index(self->emotes, i);
		image = json_object_new();
		json_object_set_string_member(image, "url", emote->url);
		if (emote->body != NULL)
			json_object_set_string_member(image, "body", emote->body);
		if (emote->info != NULL)
			json_object_set_object_member(image, "info", matrix_json_object_copy(emote->info));
		if (emote->own_usage != MATRIX_EMOTE_USAGE_NONE)
			json_object_set_array_member(image, "usage", usage_to_array(emote->own_usage));
		json_object_set_object_member(images, emote->shortcode, image);
	}
	json_object_set_object_member(content, "images", images);
	pack = json_object_new();
	if (self->display_name != NULL)
		json_object_set_string_member(pack, "display_name", self->display_name);
	if (self->avatar_url != NULL)
		json_object_set_string_member(pack, "avatar_url", self->avatar_url);
	if (self->attribution != NULL)
		json_object_set_string_member(pack, "attribution", self->attribution);
	if (self->usage != MATRIX_EMOTE_USAGE_NONE)
		json_object_set_array_member(pack, "usage", usage_to_array(self->usage));
	json_object_set_object_member(content, "pack", pack);
	return content;
}

/**
 * matrix_emote_pack_get_display_name:
 * @self: a #MatrixEmotePack
 *
 * Returns: (nullable): the pack's name
 */
const gchar *
matrix_emote_pack_get_display_name(
	MatrixEmotePack *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), NULL);
	return self->display_name;
}

/**
 * matrix_emote_pack_set_display_name:
 * @self: a #MatrixEmotePack
 * @display_name: (nullable): the new name (at most 1024 bytes)
 *
 * Renames the pack (locally; publish to save).
 */
void
matrix_emote_pack_set_display_name(
	MatrixEmotePack *self,
	const gchar     *display_name
){
	g_return_if_fail(MATRIX_IS_EMOTE_PACK(self));
	g_free(self->display_name);
	self->display_name = display_name != NULL && strlen(display_name) <= MAX_TEXT_LEN &&
	                     g_utf8_validate(display_name, -1, NULL) ? g_strdup(display_name) : NULL;
}

/**
 * matrix_emote_pack_get_avatar_url:
 * @self: a #MatrixEmotePack
 *
 * Returns: (nullable): the pack's avatar
 */
const gchar *
matrix_emote_pack_get_avatar_url(
	MatrixEmotePack *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), NULL);
	return self->avatar_url;
}

/**
 * matrix_emote_pack_set_avatar_url:
 * @self: a #MatrixEmotePack
 * @avatar_url: (nullable): an `mxc://` URI, or %NULL
 * @error: return location for a #GError
 *
 * Returns: %TRUE when set (%MATRIX_ERROR_INVALID_ARGUMENT for a bad URI)
 */
gboolean
matrix_emote_pack_set_avatar_url(
	MatrixEmotePack *self,
	const gchar     *avatar_url,
	GError         **error
){
	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), FALSE);
	if (avatar_url != NULL && !matrix_mxc_uri_is_valid(avatar_url))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid mxc:// URI");
		return FALSE;
	}
	g_free(self->avatar_url);
	self->avatar_url = g_strdup(avatar_url);
	return TRUE;
}

/**
 * matrix_emote_pack_get_attribution:
 * @self: a #MatrixEmotePack
 *
 * Returns: (nullable): the pack's attribution text
 */
const gchar *
matrix_emote_pack_get_attribution(
	MatrixEmotePack *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), NULL);
	return self->attribution;
}

/**
 * matrix_emote_pack_get_usage:
 * @self: a #MatrixEmotePack
 *
 * Returns: the pack's default usage (both when unspecified)
 */
MatrixEmoteUsage
matrix_emote_pack_get_usage(
	MatrixEmotePack *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), MATRIX_EMOTE_USAGE_NONE);
	return effective_usage(self, MATRIX_EMOTE_USAGE_NONE);
}

/**
 * matrix_emote_pack_set_usage:
 * @self: a #MatrixEmotePack
 * @usage: the default usage (%MATRIX_EMOTE_USAGE_NONE: unspecified)
 *
 * Sets the pack's default usage; images without their own follow it.
 */
void
matrix_emote_pack_set_usage(
	MatrixEmotePack *self,
	MatrixEmoteUsage usage
){
	guint i;

	g_return_if_fail(MATRIX_IS_EMOTE_PACK(self));
	self->usage = usage & (MATRIX_EMOTE_USAGE_EMOTICON | MATRIX_EMOTE_USAGE_STICKER);
	for (i = 0; i < self->emotes->len; i++)
	{
		MatrixEmote *emote;

		emote = g_ptr_array_index(self->emotes, i);
		emote->usage = effective_usage(self, emote->own_usage);
	}
}

/**
 * matrix_emote_pack_get_room_id:
 * @self: a #MatrixEmotePack
 *
 * Returns: (nullable): the room of a room pack, %NULL for the user pack
 */
const gchar *
matrix_emote_pack_get_room_id(
	MatrixEmotePack *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), NULL);
	return self->room_id;
}

/**
 * matrix_emote_pack_get_state_key:
 * @self: a #MatrixEmotePack
 *
 * Returns: (nullable): the state key of a room pack
 */
const gchar *
matrix_emote_pack_get_state_key(
	MatrixEmotePack *self
){
	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), NULL);
	return self->state_key;
}

/**
 * matrix_emote_pack_lookup:
 * @self: a #MatrixEmotePack
 * @shortcode: a shortcode (without colons)
 *
 * Returns: (transfer none) (nullable): the emote, or %NULL
 */
MatrixEmote *
matrix_emote_pack_lookup(
	MatrixEmotePack *self,
	const gchar     *shortcode
){
	guint i;

	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), NULL);
	g_return_val_if_fail(shortcode != NULL, NULL);
	for (i = 0; i < self->emotes->len; i++)
		if (strcmp(MATRIX_EMOTE(g_ptr_array_index(self->emotes, i))->shortcode, shortcode) == 0)
			return g_ptr_array_index(self->emotes, i);
	return NULL;
}

/**
 * matrix_emote_pack_add_emote:
 * @self: a #MatrixEmotePack
 * @shortcode: the shortcode (1-100 bytes, no whitespace or ':')
 * @url: the image's `mxc://` URI
 * @body: (nullable): a description
 * @info: (nullable): an `ImageInfo` (copied)
 * @usage: the image's own usage (%MATRIX_EMOTE_USAGE_NONE: the pack's)
 * @error: return location for a #GError
 *
 * Adds an image, replacing one with the same shortcode.
 *
 * Returns: %TRUE when added (%MATRIX_ERROR_INVALID_ARGUMENT otherwise)
 */
gboolean
matrix_emote_pack_add_emote(
	MatrixEmotePack *self,
	const gchar     *shortcode,
	const gchar     *url,
	const gchar     *body,
	JsonObject      *info,
	MatrixEmoteUsage usage,
	GError         **error
){
	MatrixEmote *emote;
	guint position;

	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), FALSE);
	if (!valid_shortcode(shortcode) || !matrix_mxc_uri_is_valid(url) ||
	    (body != NULL && (strlen(body) > MAX_TEXT_LEN || !g_utf8_validate(body, -1, NULL))))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid emote shortcode, URL or body");
		return FALSE;
	}
	if (self->emotes->len >= MATRIX_EMOTE_PACK_MAX_IMAGES && matrix_emote_pack_lookup(self, shortcode) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Emote pack is full");
		return FALSE;
	}
	emote = g_object_new(MATRIX_TYPE_EMOTE, NULL);
	emote->shortcode = g_strdup(shortcode);
	emote->url = g_strdup(url);
	emote->body = g_strdup(body);
	emote->info = info != NULL ? matrix_json_object_copy(info) : NULL;
	emote->own_usage = usage & (MATRIX_EMOTE_USAGE_EMOTICON | MATRIX_EMOTE_USAGE_STICKER);
	emote->usage = effective_usage(self, emote->own_usage);

	for (position = 0; position < self->emotes->len; position++)
		if (strcmp(MATRIX_EMOTE(g_ptr_array_index(self->emotes, position))->shortcode, shortcode) == 0)
			break;
	if (position < self->emotes->len)
	{
		g_object_unref(g_ptr_array_index(self->emotes, position));
		g_ptr_array_index(self->emotes, position) = emote;
		g_list_model_items_changed(G_LIST_MODEL(self), position, 1, 1);
	}
	else
	{
		g_ptr_array_add(self->emotes, emote);
		g_list_model_items_changed(G_LIST_MODEL(self), position, 0, 1);
	}
	return TRUE;
}

/**
 * matrix_emote_pack_remove_emote:
 * @self: a #MatrixEmotePack
 * @shortcode: the shortcode
 *
 * Returns: whether an image was removed
 */
gboolean
matrix_emote_pack_remove_emote(
	MatrixEmotePack *self,
	const gchar     *shortcode
){
	guint i;

	g_return_val_if_fail(MATRIX_IS_EMOTE_PACK(self), FALSE);
	g_return_val_if_fail(shortcode != NULL, FALSE);
	for (i = 0; i < self->emotes->len; i++)
	{
		if (strcmp(MATRIX_EMOTE(g_ptr_array_index(self->emotes, i))->shortcode, shortcode) == 0)
		{
			g_ptr_array_remove_index(self->emotes, i);
			g_list_model_items_changed(G_LIST_MODEL(self), i, 1, 0);
			return TRUE;
		}
	}
	return FALSE;
}

/* ── Client and room API ─────────────────────────────────────────────── */

/**
 * matrix_client_get_user_emote_pack:
 * @self: a #MatrixClient
 *
 * Returns: (transfer full) (nullable): the user's personal pack
 *   (`im.ponies.user_emotes`), or %NULL when none or malformed
 */
MatrixEmotePack *
matrix_client_get_user_emote_pack(
	MatrixClient *self
){
	JsonObject *content;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	content = matrix_client_get_account_data(self, MATRIX_EMOTE_PACK_USER_TYPE);
	return content != NULL ? matrix_emote_pack_new_from_json(content, NULL) : NULL;
}

/* The pack in room state @event, tagged with its origin; NULL if empty. */
static MatrixEmotePack *
room_pack(
	MatrixRoom  *room,
	MatrixEvent *event
){
	MatrixEmotePack *pack;

	if (matrix_event_is_redacted(event))
		return NULL;
	pack = matrix_emote_pack_new_from_json(matrix_event_get_content(event), NULL);
	if (pack == NULL)
		return NULL;
	if (pack->emotes->len == 0)
	{
		g_object_unref(pack);
		return NULL;
	}
	pack->room_id = g_strdup(matrix_room_get_room_id(room));
	pack->state_key = g_strdup(matrix_event_get_state_key(event));
	return pack;
}

/**
 * matrix_room_get_emote_packs:
 * @self: a #MatrixRoom
 *
 * The room's packs (`im.ponies.room_emotes`, every state key; empty or
 * deleted packs are left out).
 *
 * Returns: (transfer full): a #GListModel of #MatrixEmotePack
 */
GListModel *
matrix_room_get_emote_packs(
	MatrixRoom *self
){
	g_autoptr(GListModel) events = NULL;
	GListStore *store;
	guint i;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	store = g_list_store_new(MATRIX_TYPE_EMOTE_PACK);
	events = matrix_room_get_state_events(self, MATRIX_EMOTE_PACK_ROOM_TYPE);
	for (i = 0; i < g_list_model_get_n_items(events); i++)
	{
		g_autoptr(MatrixEvent) event = NULL;
		g_autoptr(MatrixEmotePack) pack = NULL;

		event = g_list_model_get_item(events, i);
		pack = room_pack(self, event);
		if (pack != NULL)
			g_list_store_append(store, pack);
	}
	return G_LIST_MODEL(store);
}

/* Adds @pack to @store if it offers @usage and is not there yet. */
static void
add_pack(
	GListStore      *store,
	MatrixEmotePack *pack,
	MatrixEmoteUsage usage
){
	guint i;
	gboolean offers;

	offers = usage == MATRIX_EMOTE_USAGE_NONE;
	for (i = 0; !offers && i < pack->emotes->len; i++)
		offers = (MATRIX_EMOTE(g_ptr_array_index(pack->emotes, i))->usage & usage) != 0;
	if (!offers)
		return;
	for (i = 0; i < g_list_model_get_n_items(G_LIST_MODEL(store)); i++)
	{
		g_autoptr(MatrixEmotePack) other = NULL;

		other = g_list_model_get_item(G_LIST_MODEL(store), i);
		if (other->room_id != NULL && g_strcmp0(other->room_id, pack->room_id) == 0 &&
		    g_strcmp0(other->state_key, pack->state_key) == 0)
			return;
	}
	g_list_store_append(store, pack);
}

/**
 * matrix_client_get_emote_packs:
 * @self: a #MatrixClient
 * @room: (nullable): the room being written in (its packs come first
 *   after the user's)
 * @usage: only packs with images of this usage
 *   (%MATRIX_EMOTE_USAGE_NONE: all)
 *
 * The packs available for an emote or sticker picker: the user's pack,
 * @room's packs, then the room packs enabled everywhere in
 * `im.ponies.emote_rooms` (for joined rooms whose state is loaded).
 *
 * Returns: (transfer full): a #GListModel of #MatrixEmotePack
 */
GListModel *
matrix_client_get_emote_packs(
	MatrixClient    *self,
	MatrixRoom      *room,
	MatrixEmoteUsage usage
){
	g_autoptr(MatrixEmotePack) user_pack = NULL;
	GListStore *store;
	JsonObject *rooms;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(room == NULL || MATRIX_IS_ROOM(room), NULL);
	store = g_list_store_new(MATRIX_TYPE_EMOTE_PACK);
	user_pack = matrix_client_get_user_emote_pack(self);
	if (user_pack != NULL)
		add_pack(store, user_pack, usage);
	if (room != NULL)
	{
		g_autoptr(GListModel) packs = NULL;
		guint i;

		packs = matrix_room_get_emote_packs(room);
		for (i = 0; i < g_list_model_get_n_items(packs); i++)
		{
			g_autoptr(MatrixEmotePack) pack = NULL;

			pack = g_list_model_get_item(packs, i);
			add_pack(store, pack, usage);
		}
	}
	rooms = matrix_json_get_object(matrix_client_get_account_data(self, MATRIX_EMOTE_PACK_ROOMS_TYPE), "rooms");
	if (rooms != NULL)
	{
		JsonObjectIter iter;
		const gchar *room_id;
		JsonNode *value;

		json_object_iter_init(&iter, rooms);
		while (json_object_iter_next(&iter, &room_id, &value))
		{
			JsonObjectIter keys;
			const gchar *state_key;
			JsonNode *unused;
			MatrixRoom *other;

			other = matrix_id_is_valid_room_id(room_id) ? matrix_client_get_room(self, room_id) : NULL;
			if (other == NULL || !JSON_NODE_HOLDS_OBJECT(value))
				continue;
			json_object_iter_init(&keys, json_node_get_object(value));
			while (json_object_iter_next(&keys, &state_key, &unused))
			{
				g_autoptr(MatrixEmotePack) pack = NULL;
				MatrixEvent *event;

				event = matrix_room_get_state_event(other, MATRIX_EMOTE_PACK_ROOM_TYPE, state_key);
				pack = event != NULL ? room_pack(other, event) : NULL;
				if (pack != NULL)
					add_pack(store, pack, usage);
			}
		}
	}
	return G_LIST_MODEL(store);
}

/**
 * matrix_client_set_user_emote_pack_async:
 * @self: a #MatrixClient
 * @pack: the pack to publish as the user's personal pack
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Saves @pack to account data `im.ponies.user_emotes`.
 */
void
matrix_client_set_user_emote_pack_async(
	MatrixClient       *self,
	MatrixEmotePack    *pack,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonObject) content = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(MATRIX_IS_EMOTE_PACK(pack));
	content = matrix_emote_pack_to_json(pack);
	matrix_client_set_account_data_async(self, MATRIX_EMOTE_PACK_USER_TYPE, content, cancellable, callback,
	                                     user_data);
}

/**
 * matrix_client_set_user_emote_pack_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_user_emote_pack_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_set_account_data_finish(self, result, error);
}

/* One room pack switched on or off in every room. */
typedef struct
{
	gchar   *room_id;
	gchar   *state_key;
	gboolean enabled;
} EmoteRoomUpdate;

static void
emote_room_update_free(
	gpointer data
){
	EmoteRoomUpdate *update = data;

	g_free(update->room_id);
	g_free(update->state_key);
	g_free(update);
}

static void
update_emote_rooms(
	JsonObject *content,
	gpointer    data
){
	EmoteRoomUpdate *update = data;
	JsonObject *rooms;
	JsonObject *keys;

	rooms = matrix_json_get_object(content, "rooms");
	if (rooms == NULL)
	{
		rooms = json_object_new();
		json_object_set_object_member(content, "rooms", rooms);
	}
	keys = matrix_json_get_object(rooms, update->room_id);
	if (keys == NULL)
	{
		keys = json_object_new();
		json_object_set_object_member(rooms, update->room_id, keys);
	}
	if (update->enabled)
		json_object_set_object_member(keys, update->state_key, json_object_new());
	else
	{
		json_object_remove_member(keys, update->state_key);
		if (json_object_get_size(keys) == 0)
			json_object_remove_member(rooms, update->room_id);
	}
}

/**
 * matrix_client_set_emote_room_enabled_async:
 * @self: a #MatrixClient
 * @room_id: the room holding the pack
 * @state_key: the pack's state key
 * @enabled: %TRUE to use the pack in every room, %FALSE to stop
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Updates `im.ponies.emote_rooms`, starting from the server's current copy.
 */
void
matrix_client_set_emote_room_enabled_async(
	MatrixClient       *self,
	const gchar        *room_id,
	const gchar        *state_key,
	gboolean            enabled,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	EmoteRoomUpdate *update;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(room_id != NULL);
	g_return_if_fail(state_key != NULL);
	if (!matrix_id_is_valid_room_id(room_id) || strlen(state_key) > 255)
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_set_emote_room_enabled_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room id or state key");
		return;
	}
	update = g_new0(EmoteRoomUpdate, 1);
	update->room_id = g_strdup(room_id);
	update->state_key = g_strdup(state_key);
	update->enabled = enabled;
	matrix_client_update_account_data_internal(self, MATRIX_EMOTE_PACK_ROOMS_TYPE, update_emote_rooms, update,
	                                           emote_room_update_free, cancellable, callback, user_data);
}

/**
 * matrix_client_set_emote_room_enabled_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_emote_room_enabled_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_set_account_data_finish(self, result, error);
}

static void
on_pack_state_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autofree gchar *event_id = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	event_id = matrix_room_send_state_event_finish(MATRIX_ROOM(source), result, &error);
	if (event_id == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/* Sends @content as the pack @state_key after checking power levels. */
static void
send_pack_state(
	MatrixRoom         *self,
	gpointer            tag,
	const gchar        *state_key,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	const gchar *user_id;
	GTask *task;

	if (state_key == NULL || strlen(state_key) > 255 || !g_utf8_validate(state_key, -1, NULL))
	{
		g_task_report_new_error(self, callback, user_data, tag, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Invalid pack state key");
		return;
	}
	user_id = matrix_room_get_own_user_id_internal(self);
	if (user_id == NULL ||
	    !matrix_room_can_user(self, user_id, MATRIX_ROOM_ACTION_SEND_STATE, MATRIX_EMOTE_PACK_ROOM_TYPE))
	{
		g_task_report_new_error(self, callback, user_data, tag, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN,
		                        "Not allowed to change this room's emote packs");
		return;
	}
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, tag);
	matrix_room_send_state_event_async(self, MATRIX_EMOTE_PACK_ROOM_TYPE, state_key, content, cancellable,
	                                   on_pack_state_sent, task);
}

/**
 * matrix_room_set_emote_pack_async:
 * @self: a #MatrixRoom
 * @state_key: the pack's state key (`""` for the room's default pack)
 * @pack: the pack
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Publishes @pack as room state `im.ponies.room_emotes`.  The user's
 * power level is checked first (%MATRIX_SERVER_ERROR_FORBIDDEN without
 * sending anything).
 */
void
matrix_room_set_emote_pack_async(
	MatrixRoom         *self,
	const gchar        *state_key,
	MatrixEmotePack    *pack,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonObject) content = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(MATRIX_IS_EMOTE_PACK(pack));
	content = matrix_emote_pack_to_json(pack);
	send_pack_state(self, matrix_room_set_emote_pack_async, state_key, content, cancellable, callback, user_data);
}

/**
 * matrix_room_set_emote_pack_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_emote_pack_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_room_delete_emote_pack_async:
 * @self: a #MatrixRoom
 * @state_key: the pack's state key
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Deletes a room pack by replacing its state with empty content (after
 * the same power check as matrix_room_set_emote_pack_async()).
 */
void
matrix_room_delete_emote_pack_async(
	MatrixRoom         *self,
	const gchar        *state_key,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonObject) content = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	content = json_object_new();
	send_pack_state(self, matrix_room_delete_emote_pack_async, state_key, content, cancellable, callback,
	                user_data);
}

/**
 * matrix_room_delete_emote_pack_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_delete_emote_pack_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}
