/* matrix-sync-private.h - internal helpers shared by the sync providers
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed; everything here is G_GNUC_INTERNAL.  Sync v2 and
 * simplified sliding sync feed the same machinery: both hand the
 * end-to-end-encryption sections to MatrixSyncProvider's signals through
 * matrix_sync_emit_e2ee_internal() (to-device first, before any room is
 * processed), then the rooms through matrix_client_process_sync_internal().
 */

#ifndef MATRIX_SYNC_PRIVATE_H
#define MATRIX_SYNC_PRIVATE_H

#include "matrix-glib.h"

G_BEGIN_DECLS

/* Longest sync token (next_batch, pos, to-device since) accepted. */
#define MATRIX_SYNC_MAX_TOKEN_LEN   (4096)
/* Most to-device events handled per batch. */
#define MATRIX_SYNC_MAX_TO_DEVICE   (1000)
/* Most user ids taken from device_lists.changed / left. */
#define MATRIX_SYNC_MAX_DEVICE_LIST (10000)

G_GNUC_INTERNAL gboolean
matrix_sync_token_is_valid_internal(
	const gchar *token
);

G_GNUC_INTERNAL void
matrix_sync_emit_e2ee_internal(
	MatrixSyncProvider *provider,
	JsonArray          *to_device,
	JsonObject         *device_lists,
	JsonObject         *otk_counts,
	JsonNode           *fallback_types
);

G_END_DECLS

#endif /* MATRIX_SYNC_PRIVATE_H */
