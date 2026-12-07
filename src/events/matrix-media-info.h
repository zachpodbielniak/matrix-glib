/* matrix-media-info.h - media metadata of image/file/audio/video/sticker events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_MEDIA_INFO_H
#define MATRIX_MEDIA_INFO_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/**
 * MATRIX_BLURHASH_MAX_LEN:
 *
 * Longest blurhash string kept, in bytes.
 */
#define MATRIX_BLURHASH_MAX_LEN (512)

typedef struct _MatrixMediaInfo MatrixMediaInfo;

#define MATRIX_TYPE_MEDIA_INFO (matrix_media_info_get_type ())

GType
matrix_media_info_get_type(void) G_GNUC_CONST;

MatrixMediaInfo *
matrix_media_info_new(
	const gchar *url,
	const gchar *mimetype,
	GError     **error
);

MatrixMediaInfo *
matrix_media_info_new_encrypted(
	JsonObject  *file,
	const gchar *mimetype,
	GError     **error
);

MatrixMediaInfo *
matrix_media_info_new_from_content(
	JsonObject *content,
	GError    **error
);

MatrixMediaInfo *
matrix_media_info_ref(
	MatrixMediaInfo *self
);

void
matrix_media_info_unref(
	MatrixMediaInfo *self
);

const gchar *
matrix_media_info_get_url(
	MatrixMediaInfo *self
);

gboolean
matrix_media_info_is_encrypted(
	MatrixMediaInfo *self
);

JsonObject *
matrix_media_info_get_encrypted_file(
	MatrixMediaInfo *self
);

const gchar *
matrix_media_info_get_mimetype(
	MatrixMediaInfo *self
);

const gchar *
matrix_media_info_get_filename(
	MatrixMediaInfo *self
);

void
matrix_media_info_set_filename(
	MatrixMediaInfo *self,
	const gchar     *filename
);

gint64
matrix_media_info_get_size(
	MatrixMediaInfo *self
);

void
matrix_media_info_set_size(
	MatrixMediaInfo *self,
	gint64           size
);

gint
matrix_media_info_get_width(
	MatrixMediaInfo *self
);

gint
matrix_media_info_get_height(
	MatrixMediaInfo *self
);

void
matrix_media_info_set_dimensions(
	MatrixMediaInfo *self,
	gint             width,
	gint             height
);

gint64
matrix_media_info_get_duration(
	MatrixMediaInfo *self
);

void
matrix_media_info_set_duration(
	MatrixMediaInfo *self,
	gint64           duration_ms
);

const gchar *
matrix_media_info_get_blurhash(
	MatrixMediaInfo *self
);

void
matrix_media_info_set_blurhash(
	MatrixMediaInfo *self,
	const gchar     *blurhash
);

MatrixMediaInfo *
matrix_media_info_get_thumbnail(
	MatrixMediaInfo *self
);

void
matrix_media_info_set_thumbnail(
	MatrixMediaInfo *self,
	MatrixMediaInfo *thumbnail
);

void
matrix_media_info_write_to_content(
	MatrixMediaInfo *self,
	JsonObject      *content
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixMediaInfo, matrix_media_info_unref)

G_END_DECLS

#endif /* MATRIX_MEDIA_INFO_H */
