/* matrix-url-preview.h - parsed, sanitised URL previews (OpenGraph from /preview_url)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_URL_PREVIEW_H
#define MATRIX_URL_PREVIEW_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>

#include "media/matrix-media-manager.h"

G_BEGIN_DECLS

/**
 * MATRIX_URL_PREVIEW_MAX_TITLE:
 *
 * Longest title (and site name) kept, in characters; longer ones are
 * cut.
 */
#define MATRIX_URL_PREVIEW_MAX_TITLE (256)

/**
 * MATRIX_URL_PREVIEW_MAX_DESCRIPTION:
 *
 * Longest description kept, in characters; longer ones are cut.
 */
#define MATRIX_URL_PREVIEW_MAX_DESCRIPTION (1024)

/**
 * MATRIX_URL_PREVIEW_MAX_IMAGE_DIMENSION:
 *
 * Largest image width or height accepted, in pixels; larger values read
 * as unknown.
 */
#define MATRIX_URL_PREVIEW_MAX_IMAGE_DIMENSION (65535)

typedef struct _MatrixUrlPreview MatrixUrlPreview;

#define MATRIX_TYPE_URL_PREVIEW (matrix_url_preview_get_type ())

GType
matrix_url_preview_get_type(void) G_GNUC_CONST;

MatrixUrlPreview *
matrix_url_preview_new_from_json(
	JsonObject  *og,
	GError     **error
);

MatrixUrlPreview *
matrix_url_preview_ref(
	MatrixUrlPreview *self
);

void
matrix_url_preview_unref(
	MatrixUrlPreview *self
);

const gchar *
matrix_url_preview_get_title(
	MatrixUrlPreview *self
);

const gchar *
matrix_url_preview_get_description(
	MatrixUrlPreview *self
);

const gchar *
matrix_url_preview_get_site_name(
	MatrixUrlPreview *self
);

const gchar *
matrix_url_preview_get_image_url(
	MatrixUrlPreview *self
);

const gchar *
matrix_url_preview_get_image_mimetype(
	MatrixUrlPreview *self
);

gint
matrix_url_preview_get_image_width(
	MatrixUrlPreview *self
);

gint
matrix_url_preview_get_image_height(
	MatrixUrlPreview *self
);

gint64
matrix_url_preview_get_image_size(
	MatrixUrlPreview *self
);

void
matrix_media_manager_get_url_preview_async(
	MatrixMediaManager  *self,
	const gchar         *url,
	gint64               ts,
	gboolean             room_is_encrypted,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

MatrixUrlPreview *
matrix_media_manager_get_url_preview_finish(
	MatrixMediaManager  *self,
	GAsyncResult        *result,
	GError             **error
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixUrlPreview, matrix_url_preview_unref)

G_END_DECLS

#endif /* MATRIX_URL_PREVIEW_H */
