/* matrix-media-manager.h - content repository: upload, download, cache
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_MEDIA_MANAGER_H
#define MATRIX_MEDIA_MANAGER_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "http/matrix-http.h"
#include "core/matrix-discovery.h"
#include "media/matrix-encrypted-file.h"

G_BEGIN_DECLS

/**
 * MATRIX_MEDIA_DEFAULT_MAX_SIZE:
 *
 * Default upload and download cap, in bytes (100 MiB).
 */
#define MATRIX_MEDIA_DEFAULT_MAX_SIZE (G_GUINT64_CONSTANT(100) * 1024 * 1024)

/**
 * MATRIX_MEDIA_PENDING_RETRIES:
 *
 * Default number of retries of a download answered with
 * `M_NOT_YET_UPLOADED`.
 */
#define MATRIX_MEDIA_PENDING_RETRIES (5)

/**
 * MATRIX_MEDIA_PENDING_DELAY_MS:
 *
 * Default first wait before such a retry (doubled each time).
 */
#define MATRIX_MEDIA_PENDING_DELAY_MS (1000)

/**
 * MATRIX_MEDIA_CACHE_KEY_LEN:
 *
 * Length in bytes of the key matrix_media_manager_set_cache() requires.
 */
#define MATRIX_MEDIA_CACHE_KEY_LEN (32)

/**
 * MatrixThumbnailMethod:
 * @MATRIX_THUMBNAIL_METHOD_SCALE: fit within the requested size, keeping
 *   the aspect ratio (`scale`)
 * @MATRIX_THUMBNAIL_METHOD_CROP: fill the requested size, cropping
 *   (`crop`)
 *
 * The `method` parameter of a thumbnail request.
 */
typedef enum
{
	MATRIX_THUMBNAIL_METHOD_SCALE,
	MATRIX_THUMBNAIL_METHOD_CROP
} MatrixThumbnailMethod;

GType
matrix_thumbnail_method_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_THUMBNAIL_METHOD (matrix_thumbnail_method_get_type ())

#define MATRIX_TYPE_MEDIA_MANAGER (matrix_media_manager_get_type ())

G_DECLARE_FINAL_TYPE(MatrixMediaManager, matrix_media_manager, MATRIX, MEDIA_MANAGER, GObject)

MatrixMediaManager *
matrix_media_manager_new(
	MatrixHttp       *http,
	MatrixServerInfo *server_info
);

guint64
matrix_media_manager_get_max_upload_size(
	MatrixMediaManager *self
);

void
matrix_media_manager_set_max_upload_size(
	MatrixMediaManager *self,
	guint64             max_upload_size
);

guint64
matrix_media_manager_get_max_download_size(
	MatrixMediaManager *self
);

void
matrix_media_manager_set_max_download_size(
	MatrixMediaManager *self,
	guint64             max_download_size
);

gboolean
matrix_media_manager_get_allow_legacy_media(
	MatrixMediaManager *self
);

void
matrix_media_manager_set_allow_legacy_media(
	MatrixMediaManager *self,
	gboolean            allow_legacy_media
);

gboolean
matrix_media_manager_get_allow_url_previews(
	MatrixMediaManager *self
);

void
matrix_media_manager_set_allow_url_previews(
	MatrixMediaManager *self,
	gboolean            allow_url_previews
);

gboolean
matrix_media_manager_uses_legacy_media(
	MatrixMediaManager *self
);

gboolean
matrix_media_manager_set_cache(
	MatrixMediaManager *self,
	const gchar        *directory,
	GBytes             *cache_key,
	guint64             max_bytes,
	GError            **error
);

gboolean
matrix_media_manager_clear_cache(
	MatrixMediaManager *self,
	GError            **error
);

void
matrix_media_manager_set_cache_async(
	MatrixMediaManager *self,
	const gchar        *directory,
	GBytes             *cache_key,
	guint64             max_bytes,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_media_manager_set_cache_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_clear_cache_async(
	MatrixMediaManager *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_media_manager_clear_cache_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_upload_async(
	MatrixMediaManager *self,
	GBytes             *data,
	const gchar        *content_type,
	const gchar        *filename,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gchar *
matrix_media_manager_upload_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_download_async(
	MatrixMediaManager *self,
	const gchar        *mxc_uri,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GBytes *
matrix_media_manager_download_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_download_full_async(
	MatrixMediaManager *self,
	const gchar        *mxc_uri,
	guint64             max_bytes,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GBytes *
matrix_media_manager_download_full_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_thumbnail_async(
	MatrixMediaManager   *self,
	const gchar          *mxc_uri,
	guint                 width,
	guint                 height,
	MatrixThumbnailMethod method,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
);

GBytes *
matrix_media_manager_thumbnail_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_upload_encrypted_async(
	MatrixMediaManager *self,
	GBytes             *plaintext,
	const gchar        *filename,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

MatrixEncryptedFile *
matrix_media_manager_upload_encrypted_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_download_encrypted_async(
	MatrixMediaManager  *self,
	MatrixEncryptedFile *file,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

GBytes *
matrix_media_manager_download_encrypted_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_download_encrypted_full_async(
	MatrixMediaManager  *self,
	MatrixEncryptedFile *file,
	guint64              max_bytes,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

GBytes *
matrix_media_manager_download_encrypted_full_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_preview_url_async(
	MatrixMediaManager *self,
	const gchar        *url,
	gint64              ts,
	gboolean            room_is_encrypted,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

JsonNode *
matrix_media_manager_preview_url_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_create_content_async(
	MatrixMediaManager *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gchar *
matrix_media_manager_create_content_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	gint64             *unused_expires_at,
	GError            **error
);

void
matrix_media_manager_upload_to_async(
	MatrixMediaManager *self,
	const gchar        *mxc_uri,
	GBytes             *data,
	const gchar        *content_type,
	const gchar        *filename,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_media_manager_upload_to_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

void
matrix_media_manager_get_config_async(
	MatrixMediaManager *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_media_manager_get_config_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
);

guint64
matrix_media_manager_get_server_upload_limit(
	MatrixMediaManager *self
);

void
matrix_media_manager_set_pending_retry(
	MatrixMediaManager *self,
	guint               retries,
	guint               delay_ms
);

G_END_DECLS

#endif /* MATRIX_MEDIA_MANAGER_H */
