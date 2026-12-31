/* matrix-event-index-worker-private.h - the event index's own thread
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed; everything here is G_GNUC_INTERNAL.
 */

#ifndef MATRIX_EVENT_INDEX_WORKER_PRIVATE_H
#define MATRIX_EVENT_INDEX_WORKER_PRIVATE_H

#include "matrix-glib.h"

G_BEGIN_DECLS

typedef struct _MatrixIndexWorker MatrixIndexWorker;

/*
 * MatrixIndexOp:
 * One index write: @row to add or replace, or (@row NULL) the row of
 * @room_id / @event_id to remove.
 */
typedef struct
{
	MatrixIndexedEvent *row;
	gchar              *room_id;
	gchar              *event_id;
} MatrixIndexOp;

G_GNUC_INTERNAL MatrixIndexOp *
matrix_index_op_new_internal(
	MatrixIndexedEvent *row,
	const gchar        *room_id,
	const gchar        *event_id
);

G_GNUC_INTERNAL void
matrix_index_op_free_internal(
	gpointer op
);

G_GNUC_INTERNAL MatrixIndexWorker *
matrix_index_worker_new_internal(
	MatrixStore *store
);

G_GNUC_INTERNAL void
matrix_index_worker_free_internal(
	MatrixIndexWorker *self
);

G_GNUC_INTERNAL void
matrix_index_worker_write_internal(
	MatrixIndexWorker *self,
	GPtrArray         *ops
);

G_GNUC_INTERNAL void
matrix_index_worker_purge_internal(
	MatrixIndexWorker   *self,
	const gchar         *room_id,
	gboolean             encrypted_only,
	const gchar * const *walked_rooms
);

G_GNUC_INTERNAL void
matrix_index_worker_set_value_internal(
	MatrixIndexWorker *self,
	const gchar       *key,
	const gchar       *value
);

G_GNUC_INTERNAL void
matrix_index_worker_query_async_internal(
	MatrixIndexWorker  *self,
	MatrixEventQuery   *query,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

G_GNUC_INTERNAL GPtrArray *
matrix_index_worker_query_finish_internal(
	GAsyncResult *result,
	GError      **error
);

G_GNUC_INTERNAL void
matrix_index_worker_read_async_internal(
	MatrixIndexWorker  *self,
	const gchar        *room_id,
	gint64              before,
	guint               limit,
	const gchar        *done_key,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

G_GNUC_INTERNAL gchar **
matrix_index_worker_read_finish_internal(
	GAsyncResult *result,
	gint64       *oldest,
	gboolean     *done,
	GError      **error
);

/* The same as the next, for matrix_store_wait_closed(): no longer than
 * until @until (g_get_monotonic_time()); FALSE when one is still at it. */
G_GNUC_INTERNAL gboolean
matrix_index_worker_wait_stopped_until_internal(
	gint64 until
);

/* Blocks until every index thread that was stopped has finished its
 * queue (dropping a client does not wait for it).  Tests only. */
G_GNUC_INTERNAL void
matrix_index_worker_wait_stopped_for_testing(void);

G_END_DECLS

#endif /* MATRIX_EVENT_INDEX_WORKER_PRIVATE_H */
