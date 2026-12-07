/* matrix-media-cache-private.h - encrypted on-disk media cache
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed: G_GNUC_INTERNAL only.
 */

#ifndef MATRIX_MEDIA_CACHE_PRIVATE_H
#define MATRIX_MEDIA_CACHE_PRIVATE_H

#include <glib.h>

G_BEGIN_DECLS

typedef struct _MatrixMediaCache MatrixMediaCache;

/* Opens (creating 0700) @directory with a 32-byte @cache_key. */
G_GNUC_INTERNAL MatrixMediaCache *
matrix_media_cache_new(
	const gchar *directory,
	GBytes      *cache_key,
	guint64      max_bytes,
	GError     **error
);

G_GNUC_INTERNAL void
matrix_media_cache_free(
	MatrixMediaCache *cache
);

/* The decrypted entry for @name, or NULL (missing or discarded as corrupt). */
G_GNUC_INTERNAL GBytes *
matrix_media_cache_lookup(
	MatrixMediaCache *cache,
	const gchar      *name
);

/* Stores @data encrypted under @name and evicts down to the size bound. */
G_GNUC_INTERNAL gboolean
matrix_media_cache_store(
	MatrixMediaCache *cache,
	const gchar      *name,
	GBytes           *data,
	GError          **error
);

G_GNUC_INTERNAL gboolean
matrix_media_cache_clear(
	MatrixMediaCache *cache,
	GError          **error
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixMediaCache, matrix_media_cache_free)

G_END_DECLS

#endif /* MATRIX_MEDIA_CACHE_PRIVATE_H */
