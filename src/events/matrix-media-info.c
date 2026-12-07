/* matrix-media-info.c - media metadata of image/file/audio/video/sticker events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Parses `url` / `file` and the `info` block of media messages.  Every
 * field is optional and type-checked on its own: a wrong type, a value
 * out of range or an invalid mxc:// URI makes that field "unknown"
 * rather than failing the event, except that a media info needs at least
 * one usable source (a valid `url` or a valid encrypted `file`).  The
 * encrypted `file` object carries the attachment key, so the copy kept
 * here is wiped when the info is freed.
 */

#include "matrix-glib.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

struct _MatrixMediaInfo
{
	gint             ref_count;
	gchar           *url;
	JsonNode        *file;       /* encrypted file description (secret) */
	gchar           *mimetype;
	gchar           *filename;
	gint64           size;
	gint             width;
	gint             height;
	gint64           duration;
	gchar           *blurhash;
	MatrixMediaInfo *thumbnail;
};

G_DEFINE_BOXED_TYPE(MatrixMediaInfo, matrix_media_info, matrix_media_info_ref, matrix_media_info_unref)

static MatrixMediaInfo *
media_info_alloc(void)
{
	MatrixMediaInfo *self;

	self = g_new0(MatrixMediaInfo, 1);
	self->ref_count = 1;
	self->size = -1;
	self->width = -1;
	self->height = -1;
	self->duration = -1;
	return self;
}

/* A short, bounded display string or NULL. */
static gchar *
bounded_string(
	JsonObject  *object,
	const gchar *member,
	gsize        max
){
	const gchar *value;

	value = matrix_json_object_get_string(object, member);
	if (value == NULL || *value == '\0' || strlen(value) > max)
		return NULL;
	return g_strdup(value);
}

/* A non-negative integer within @max, or -1. */
static gint64
bounded_int(
	JsonObject  *object,
	const gchar *member,
	gint64       max
){
	gint64 value;

	if (!matrix_json_object_get_int(object, member, &value) || value < 0 || value > max)
		return -1;
	return value;
}

/*
 * Validates an encrypted `file` object with the attachment parser and
 * keeps a private (wipe-on-free) copy; the url comes from it.
 */
static gboolean
take_encrypted_file(
	MatrixMediaInfo *self,
	JsonObject      *file,
	GError         **error
){
	g_autoptr(MatrixEncryptedFile) parsed = NULL;
	JsonNode *node;

	parsed = matrix_encrypted_file_new_from_json(file, error);
	if (parsed == NULL)
		return FALSE;
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(node, matrix_encrypted_file_to_json(parsed));
	self->file = node;
	g_free(self->url);
	self->url = g_strdup(matrix_encrypted_file_get_url(parsed));
	return TRUE;
}

/* Reads w/h/size/mimetype/duration/blurhash from an `info` block. */
static void
read_info_fields(
	MatrixMediaInfo *self,
	JsonObject      *info
){
	gint64 value;

	if (info == NULL)
		return;
	if (self->mimetype == NULL)
		self->mimetype = bounded_string(info, "mimetype", 255);
	self->size = bounded_int(info, "size", G_MAXINT64);
	value = bounded_int(info, "w", G_MAXINT);
	self->width = (gint)value;
	value = bounded_int(info, "h", G_MAXINT);
	self->height = (gint)value;
	self->duration = bounded_int(info, "duration", G_MAXINT64);
	self->blurhash = bounded_string(info, "xyz.amorgan.blurhash", MATRIX_BLURHASH_MAX_LEN);
}

/**
 * matrix_media_info_new:
 * @url: an `mxc://` content URI
 * @mimetype: (nullable): the MIME type
 * @error: return location for a #GError
 *
 * Creates media info for an unencrypted upload, e.g. to send a sticker.
 *
 * Returns: (transfer full) (nullable): the info, or %NULL with
 *   %MATRIX_ERROR_INVALID_ARGUMENT for an invalid URI
 */
MatrixMediaInfo *
matrix_media_info_new(
	const gchar *url,
	const gchar *mimetype,
	GError     **error
){
	MatrixMediaInfo *self;

	if (!matrix_mxc_uri_parse(url, NULL, NULL, error))
		return NULL;
	self = media_info_alloc();
	self->url = g_strdup(url);
	self->mimetype = g_strdup(mimetype);
	return self;
}

/**
 * matrix_media_info_new_encrypted:
 * @file: an encrypted file description (see #MatrixEncryptedFile)
 * @mimetype: (nullable): the MIME type of the plaintext
 * @error: return location for a #GError
 *
 * Creates media info for an encrypted attachment.  @file is validated
 * strictly and copied.
 *
 * Returns: (transfer full) (nullable): the info, or %NULL
 */
MatrixMediaInfo *
matrix_media_info_new_encrypted(
	JsonObject  *file,
	const gchar *mimetype,
	GError     **error
){
	MatrixMediaInfo *self;

	g_return_val_if_fail(file != NULL, NULL);

	self = media_info_alloc();
	if (!take_encrypted_file(self, file, error))
	{
		matrix_media_info_unref(self);
		return NULL;
	}
	self->mimetype = g_strdup(mimetype);
	return self;
}

/**
 * matrix_media_info_new_from_content:
 * @content: a media message's content
 * @error: return location for a #GError
 *
 * Parses `url` or `file`, `filename` and `info` (including the
 * thumbnail and the `xyz.amorgan.blurhash` field) of a media message.
 *
 * Returns: (transfer full) (nullable): the info, or %NULL with
 *   %MATRIX_ERROR_PROTOCOL when the content has no valid media source
 */
MatrixMediaInfo *
matrix_media_info_new_from_content(
	JsonObject *content,
	GError    **error
){
	MatrixMediaInfo *self;
	JsonObject *info;
	JsonObject *file;
	JsonObject *thumbnail_info;
	JsonObject *thumbnail_file;
	const gchar *url;
	const gchar *thumbnail_url;

	g_return_val_if_fail(content != NULL, NULL);

	self = media_info_alloc();

	/* Source: an encrypted file wins over a plain url. */
	file = matrix_json_get_object(content, "file");
	url = matrix_json_object_get_string(content, "url");
	if (file != NULL)
	{
		if (!take_encrypted_file(self, file, error))
		{
			matrix_media_info_unref(self);
			return NULL;
		}
	}
	else if (matrix_mxc_uri_is_valid(url))
		self->url = g_strdup(url);
	else
	{
		matrix_media_info_unref(self);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Media message has no valid url or file");
		return NULL;
	}

	self->filename = bounded_string(content, "filename", 255);
	info = matrix_json_get_object(content, "info");
	read_info_fields(self, info);

	/* Thumbnail: its own source plus thumbnail_info; invalid is dropped. */
	thumbnail_url = matrix_json_object_get_string(info, "thumbnail_url");
	thumbnail_file = matrix_json_get_object(info, "thumbnail_file");
	thumbnail_info = matrix_json_get_object(info, "thumbnail_info");
	if (thumbnail_file != NULL || matrix_mxc_uri_is_valid(thumbnail_url))
	{
		MatrixMediaInfo *thumbnail;

		thumbnail = media_info_alloc();
		if (thumbnail_file != NULL && !take_encrypted_file(thumbnail, thumbnail_file, NULL))
			g_clear_pointer(&thumbnail, matrix_media_info_unref);
		else if (thumbnail_file == NULL)
			thumbnail->url = g_strdup(thumbnail_url);
		if (thumbnail != NULL)
		{
			read_info_fields(thumbnail, thumbnail_info);
			self->thumbnail = thumbnail;
		}
	}
	return self;
}

/**
 * matrix_media_info_ref:
 * @self: a #MatrixMediaInfo
 *
 * Takes a reference.
 *
 * Returns: (transfer full): @self
 */
MatrixMediaInfo *
matrix_media_info_ref(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_media_info_unref:
 * @self: (transfer full): a #MatrixMediaInfo
 *
 * Drops a reference; the encrypted file description (which holds the
 * attachment key) is wiped when the last one goes.
 */
void
matrix_media_info_unref(
	MatrixMediaInfo *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->url);
	g_clear_pointer(&self->file, matrix_json_node_free_wiped);
	g_free(self->mimetype);
	g_free(self->filename);
	g_free(self->blurhash);
	g_clear_pointer(&self->thumbnail, matrix_media_info_unref);
	g_free(self);
}

/**
 * matrix_media_info_get_url:
 * @self: a #MatrixMediaInfo
 *
 * Returns: the validated `mxc://` URI (of the ciphertext when encrypted)
 */
const gchar *
matrix_media_info_get_url(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->url;
}

/**
 * matrix_media_info_is_encrypted:
 * @self: a #MatrixMediaInfo
 *
 * Returns: %TRUE for an encrypted attachment
 */
gboolean
matrix_media_info_is_encrypted(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->file != NULL;
}

/**
 * matrix_media_info_get_encrypted_file:
 * @self: a #MatrixMediaInfo
 *
 * The validated encrypted file description; pass it to
 * matrix_encrypted_file_new_from_json() to download and decrypt.  It
 * contains the attachment key: do not log it.
 *
 * Returns: (transfer none) (nullable): the `file` object, or %NULL
 */
JsonObject *
matrix_media_info_get_encrypted_file(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->file != NULL ? json_node_get_object(self->file) : NULL;
}

/**
 * matrix_media_info_get_mimetype:
 * @self: a #MatrixMediaInfo
 *
 * Returns: (nullable): the MIME type, or %NULL if unknown
 */
const gchar *
matrix_media_info_get_mimetype(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->mimetype;
}

/**
 * matrix_media_info_get_filename:
 * @self: a #MatrixMediaInfo
 *
 * Returns: (nullable): the `filename`, or %NULL
 */
const gchar *
matrix_media_info_get_filename(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->filename;
}

/**
 * matrix_media_info_set_filename:
 * @self: a #MatrixMediaInfo
 * @filename: (nullable): the file name to send
 *
 * Sets the `filename` field.
 */
void
matrix_media_info_set_filename(
	MatrixMediaInfo *self,
	const gchar     *filename
){
	g_return_if_fail(self != NULL);
	g_free(self->filename);
	self->filename = g_strdup(filename);
}

/**
 * matrix_media_info_get_size:
 * @self: a #MatrixMediaInfo
 *
 * Returns: the size in bytes, or -1 if unknown
 */
gint64
matrix_media_info_get_size(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->size;
}

/**
 * matrix_media_info_set_size:
 * @self: a #MatrixMediaInfo
 * @size: the size in bytes, or -1
 *
 * Sets `info.size`.
 */
void
matrix_media_info_set_size(
	MatrixMediaInfo *self,
	gint64           size
){
	g_return_if_fail(self != NULL);
	self->size = size >= 0 ? size : -1;
}

/**
 * matrix_media_info_get_width:
 * @self: a #MatrixMediaInfo
 *
 * Returns: the width in pixels, or -1 if unknown
 */
gint
matrix_media_info_get_width(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->width;
}

/**
 * matrix_media_info_get_height:
 * @self: a #MatrixMediaInfo
 *
 * Returns: the height in pixels, or -1 if unknown
 */
gint
matrix_media_info_get_height(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->height;
}

/**
 * matrix_media_info_set_dimensions:
 * @self: a #MatrixMediaInfo
 * @width: width in pixels, or -1
 * @height: height in pixels, or -1
 *
 * Sets `info.w` and `info.h`.
 */
void
matrix_media_info_set_dimensions(
	MatrixMediaInfo *self,
	gint             width,
	gint             height
){
	g_return_if_fail(self != NULL);
	self->width = width >= 0 ? width : -1;
	self->height = height >= 0 ? height : -1;
}

/**
 * matrix_media_info_get_duration:
 * @self: a #MatrixMediaInfo
 *
 * Returns: the duration in milliseconds, or -1 if unknown
 */
gint64
matrix_media_info_get_duration(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->duration;
}

/**
 * matrix_media_info_set_duration:
 * @self: a #MatrixMediaInfo
 * @duration_ms: duration in milliseconds, or -1
 *
 * Sets `info.duration`.
 */
void
matrix_media_info_set_duration(
	MatrixMediaInfo *self,
	gint64           duration_ms
){
	g_return_if_fail(self != NULL);
	self->duration = duration_ms >= 0 ? duration_ms : -1;
}

/**
 * matrix_media_info_get_blurhash:
 * @self: a #MatrixMediaInfo
 *
 * Returns: (nullable): the BlurHash (`xyz.amorgan.blurhash`, MSC2448),
 *   or %NULL
 */
const gchar *
matrix_media_info_get_blurhash(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->blurhash;
}

/**
 * matrix_media_info_set_blurhash:
 * @self: a #MatrixMediaInfo
 * @blurhash: (nullable): a BlurHash string
 *
 * Sets `info.xyz.amorgan.blurhash`; strings over
 * %MATRIX_BLURHASH_MAX_LEN are ignored.
 */
void
matrix_media_info_set_blurhash(
	MatrixMediaInfo *self,
	const gchar     *blurhash
){
	g_return_if_fail(self != NULL);
	g_free(self->blurhash);
	self->blurhash = blurhash != NULL && strlen(blurhash) <= MATRIX_BLURHASH_MAX_LEN ? g_strdup(blurhash) : NULL;
}

/**
 * matrix_media_info_get_thumbnail:
 * @self: a #MatrixMediaInfo
 *
 * Returns: (transfer none) (nullable): the thumbnail's media info, or
 *   %NULL
 */
MatrixMediaInfo *
matrix_media_info_get_thumbnail(
	MatrixMediaInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->thumbnail;
}

/**
 * matrix_media_info_set_thumbnail:
 * @self: a #MatrixMediaInfo
 * @thumbnail: (nullable): the thumbnail's media info
 *
 * Sets the thumbnail (`thumbnail_url` or `thumbnail_file`, and
 * `thumbnail_info`).
 */
void
matrix_media_info_set_thumbnail(
	MatrixMediaInfo *self,
	MatrixMediaInfo *thumbnail
){
	g_return_if_fail(self != NULL);
	g_return_if_fail(thumbnail != self);
	if (thumbnail != NULL)
		matrix_media_info_ref(thumbnail);
	g_clear_pointer(&self->thumbnail, matrix_media_info_unref);
	self->thumbnail = thumbnail;
}

/* Writes w/h/size/mimetype/duration/blurhash into @info. */
static void
write_info_fields(
	MatrixMediaInfo *self,
	JsonObject      *info
){
	if (self->mimetype != NULL)
		json_object_set_string_member(info, "mimetype", self->mimetype);
	if (self->size >= 0)
		json_object_set_int_member(info, "size", self->size);
	if (self->width >= 0)
		json_object_set_int_member(info, "w", self->width);
	if (self->height >= 0)
		json_object_set_int_member(info, "h", self->height);
	if (self->duration >= 0)
		json_object_set_int_member(info, "duration", self->duration);
	if (self->blurhash != NULL)
		json_object_set_string_member(info, "xyz.amorgan.blurhash", self->blurhash);
}

/**
 * matrix_media_info_write_to_content:
 * @self: a #MatrixMediaInfo
 * @content: a message content object to fill
 *
 * Writes `url` or `file`, `filename` and `info` into @content, the shape
 * media messages and stickers use.
 */
void
matrix_media_info_write_to_content(
	MatrixMediaInfo *self,
	JsonObject      *content
){
	JsonObject *info;

	g_return_if_fail(self != NULL);
	g_return_if_fail(content != NULL);

	if (self->file != NULL)
		json_object_set_object_member(content, "file",
		                              matrix_json_object_copy(json_node_get_object(self->file)));
	else
		json_object_set_string_member(content, "url", self->url);
	if (self->filename != NULL)
		json_object_set_string_member(content, "filename", self->filename);

	info = json_object_new();
	write_info_fields(self, info);
	if (self->thumbnail != NULL)
	{
		JsonObject *thumbnail_info;

		if (self->thumbnail->file != NULL)
			json_object_set_object_member(info, "thumbnail_file",
			                              matrix_json_object_copy(json_node_get_object(self->thumbnail->file)));
		else
			json_object_set_string_member(info, "thumbnail_url", self->thumbnail->url);
		thumbnail_info = json_object_new();
		write_info_fields(self->thumbnail, thumbnail_info);
		json_object_set_object_member(info, "thumbnail_info", thumbnail_info);
	}
	json_object_set_object_member(content, "info", info);
}
