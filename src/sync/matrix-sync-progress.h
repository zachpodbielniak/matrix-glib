/* matrix-sync-progress.h - how far the first sync has come
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SYNC_PROGRESS_H
#define MATRIX_SYNC_PROGRESS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

/**
 * MatrixSyncStage:
 * @MATRIX_SYNC_STAGE_IDLE: nothing is running (stopped, or between batches)
 * @MATRIX_SYNC_STAGE_WAITING: a request is out; waiting for the server
 * @MATRIX_SYNC_STAGE_ENCRYPTION: handling the batch's to-device messages,
 *   device lists and key counts
 * @MATRIX_SYNC_STAGE_ROOMS: applying and saving the batch's rooms
 *
 * What the sync loop is doing right now.  Values are append-only.
 */
typedef enum
{
	MATRIX_SYNC_STAGE_IDLE,
	MATRIX_SYNC_STAGE_WAITING,
	MATRIX_SYNC_STAGE_ENCRYPTION,
	MATRIX_SYNC_STAGE_ROOMS
} MatrixSyncStage;

GType
matrix_sync_stage_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_SYNC_STAGE (matrix_sync_stage_get_type ())

#define MATRIX_TYPE_SYNC_PROGRESS (matrix_sync_progress_get_type ())

G_DECLARE_FINAL_TYPE(MatrixSyncProgress, matrix_sync_progress, MATRIX, SYNC_PROGRESS, GObject)

MatrixSyncStage
matrix_sync_progress_get_stage(
	MatrixSyncProgress *self
);

gboolean
matrix_sync_progress_get_loading(
	MatrixSyncProgress *self
);

guint
matrix_sync_progress_get_rooms_loaded(
	MatrixSyncProgress *self
);

guint
matrix_sync_progress_get_rooms_total(
	MatrixSyncProgress *self
);

gdouble
matrix_sync_progress_get_fraction(
	MatrixSyncProgress *self
);

G_END_DECLS

#endif /* MATRIX_SYNC_PROGRESS_H */
