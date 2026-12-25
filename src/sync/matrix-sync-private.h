/* matrix-sync-private.h - internal helpers shared by the sync providers
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed; everything here is G_GNUC_INTERNAL.  Sync v2 and
 * simplified sliding sync feed the same machinery: both hand the
 * end-to-end-encryption sections to MatrixSyncProvider's signals through
 * matrix_sync_emit_e2ee_internal() (device lists, then to-device, before any
 * room is processed), then the rooms through matrix_client_process_sync_async_internal(),
 * and both keep the client's MatrixSyncProgress current.
 */

#ifndef MATRIX_SYNC_PRIVATE_H
#define MATRIX_SYNC_PRIVATE_H

#include "matrix-glib.h"

G_BEGIN_DECLS

/* Longest sync token (next_batch, pos, to-device since) accepted. */
#define MATRIX_SYNC_MAX_TOKEN_LEN   (4096)
/* Most to-device events sliding sync asks for per batch (its extension's
 * limit).  Every event a batch carries is handled: one skipped is lost. */
#define MATRIX_SYNC_MAX_TO_DEVICE   (1000)
/* Most user ids taken from device_lists.changed / left. */
#define MATRIX_SYNC_MAX_DEVICE_LIST (10000)

/* Most distinct room ids one MatrixSyncProgress load remembers. */
#define MATRIX_SYNC_PROGRESS_MAX_ROOMS (10000)

/*
 * The limit on a sync request that does not long-poll: the first /sync,
 * and a sliding-sync request without a position or still growing its
 * windows.  These may legitimately take minutes on a large account, so
 * the limit is generous -- but it exists: with none, a connection that
 * died during the first sync waited for ever and the client never
 * reached SYNCING or BACKOFF (VENTURE #814).  A timed-out attempt backs
 * off and asks again, and a server that was still computing answers
 * the retry from its cache.
 */
#define MATRIX_SYNC_INITIAL_TIMEOUT_MS (300000)

G_GNUC_INTERNAL MatrixSyncProgress *
matrix_sync_progress_new_internal(void);

G_GNUC_INTERNAL void
matrix_sync_progress_set_stage_internal(
	MatrixSyncProgress *self,
	MatrixSyncStage     stage
);

G_GNUC_INTERNAL void
matrix_sync_progress_begin_load_internal(
	MatrixSyncProgress *self
);

G_GNUC_INTERNAL void
matrix_sync_progress_set_total_internal(
	MatrixSyncProgress *self,
	guint               total
);

G_GNUC_INTERNAL void
matrix_sync_progress_room_loaded_internal(
	MatrixSyncProgress *self,
	const gchar        *room_id
);

G_GNUC_INTERNAL void
matrix_sync_progress_finish_load_internal(
	MatrixSyncProgress *self
);

G_GNUC_INTERNAL void
matrix_sync_progress_stop_internal(
	MatrixSyncProgress *self
);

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

/* Tests shorten MATRIX_SYNC_INITIAL_TIMEOUT_MS per provider. */
G_GNUC_INTERNAL void
matrix_sync_v2_set_initial_timeout_internal(
	MatrixSyncV2 *self,
	guint         timeout_ms
);

G_GNUC_INTERNAL void
matrix_sliding_sync_set_initial_timeout_internal(
	MatrixSlidingSync *self,
	guint              timeout_ms
);

G_END_DECLS

#endif /* MATRIX_SYNC_PRIVATE_H */
