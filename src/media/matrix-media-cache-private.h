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

/* Reference counted: a worker-thread job holds its own reference. */
G_GNUC_INTERNAL MatrixMediaCache *
matrix_media_cache_ref(
	MatrixMediaCache *cache
);

G_GNUC_INTERNAL void
matrix_media_cache_unref(
	MatrixMediaCache *cache
);

/* The decrypted entry for @name, or NULL (missing or discarded as corrupt).
 * Lookup, store and clear block on disk I/O and are serialised by the
 * cache's lock: run lookup and store on a worker thread. */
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

/* Removes the entry for @name, if any (an entry that decrypted but whose
 * content failed a check above the cache, such as an attachment hash).
 * Blocking disk I/O: run it on a worker thread. */
G_GNUC_INTERNAL void
matrix_media_cache_remove(
	MatrixMediaCache *cache,
	const gchar      *name
);

G_GNUC_INTERNAL gboolean
matrix_media_cache_clear(
	MatrixMediaCache *cache,
	GError          **error
);

/* Tests only: @hook is called (on the calling thread) at every lookup,
 * store, creation, removal and clear, with "lookup", "store", "create",
 * "remove" or "clear"; NULL removes it. */
typedef void (*MatrixMediaCacheIoHook)(const gchar *operation);

G_GNUC_INTERNAL void
matrix_media_cache_set_io_hook_for_testing(
	MatrixMediaCacheIoHook hook
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixMediaCache, matrix_media_cache_unref)

G_END_DECLS

#endif /* MATRIX_MEDIA_CACHE_PRIVATE_H */
