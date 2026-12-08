/* matrix-sync-v2.h - /sync long-polling (sync v2)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SYNC_V2_H
#define MATRIX_SYNC_V2_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "sync/matrix-sync-provider.h"
#include "client/matrix-client.h"

G_BEGIN_DECLS

/**
 * MATRIX_SYNC_V2_DEFAULT_TIMEOUT_MS:
 *
 * Default long-poll timeout of incremental syncs (30 s).
 */
#define MATRIX_SYNC_V2_DEFAULT_TIMEOUT_MS (30000)

/**
 * MATRIX_SYNC_V2_MAX_BACKOFF_MS:
 *
 * Longest wait between failed sync attempts (60 s).
 */
#define MATRIX_SYNC_V2_MAX_BACKOFF_MS (60000)

/**
 * MATRIX_SYNC_V2_TIMEOUT_MARGIN_MS:
 *
 * The minimum slack the client allows a long-poll beyond the server-side
 * `timeout` before it gives up on the request (30 seconds).
 */
#define MATRIX_SYNC_V2_TIMEOUT_MARGIN_MS (30000)

#define MATRIX_TYPE_SYNC_V2 (matrix_sync_v2_get_type ())

G_DECLARE_FINAL_TYPE(MatrixSyncV2, matrix_sync_v2, MATRIX, SYNC_V2, GObject)

MatrixSyncV2 *
matrix_sync_v2_new(
	MatrixClient *client
);

guint
matrix_sync_v2_get_timeout_ms(
	MatrixSyncV2 *self
);

void
matrix_sync_v2_set_timeout_ms(
	MatrixSyncV2 *self,
	guint         timeout_ms
);

guint
matrix_sync_v2_get_backoff_ms(
	MatrixSyncV2 *self
);

void
matrix_sync_v2_set_backoff_ms(
	MatrixSyncV2 *self,
	guint         backoff_ms
);

void
matrix_sync_v2_request_full_state(
	MatrixSyncV2 *self
);

const gchar *
matrix_sync_v2_get_filter_id(
	MatrixSyncV2 *self
);

const gchar *
matrix_sync_v2_get_since(
	MatrixSyncV2 *self
);

const GError *
matrix_sync_v2_get_last_error(
	MatrixSyncV2 *self
);

G_END_DECLS

#endif /* MATRIX_SYNC_V2_H */
