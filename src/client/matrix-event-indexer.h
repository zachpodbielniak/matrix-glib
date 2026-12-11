/* matrix-event-indexer.h - keeping and searching the event index
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_EVENT_INDEXER_H
#define MATRIX_EVENT_INDEXER_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include "client/matrix-client.h"
#include "store/matrix-event-index.h"

G_BEGIN_DECLS

/**
 * MATRIX_EVENT_INDEXER_CHUNK:
 *
 * How many stored events matrix_client_index_history_async() reads (on
 * the index's thread), then decrypts and indexes, at a time.
 */
#define MATRIX_EVENT_INDEXER_CHUNK (100)

/**
 * MATRIX_EVENT_INDEXER_QUEUE_MAX:
 *
 * How many index writes matrix_client_index_event() queues before it
 * writes them at once (otherwise an idle writes them, in one
 * transaction).
 */
#define MATRIX_EVENT_INDEXER_QUEUE_MAX (1000)

/**
 * MATRIX_EVENT_INDEXER_PAGE_DELAY_MS:
 *
 * The pause between two history pages of
 * matrix_client_backfill_room_async(), so backfilling never floods the
 * homeserver.
 */
#define MATRIX_EVENT_INDEXER_PAGE_DELAY_MS (500)

void
matrix_client_set_index_events(
	MatrixClient *self,
	gboolean      enabled
);

gboolean
matrix_client_get_index_events(
	MatrixClient *self
);

void
matrix_client_set_index_encrypted(
	MatrixClient *self,
	gboolean      enabled
);

gboolean
matrix_client_get_index_encrypted(
	MatrixClient *self
);

gboolean
matrix_client_index_event(
	MatrixClient *self,
	MatrixEvent  *event,
	GError      **error
);

gboolean
matrix_client_flush_event_index(
	MatrixClient *self,
	GError      **error
);

GPtrArray *
matrix_client_query_events(
	MatrixClient     *self,
	MatrixEventQuery *query,
	GError          **error
);

void
matrix_client_query_events_async(
	MatrixClient       *self,
	MatrixEventQuery   *query,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GPtrArray *
matrix_client_query_events_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_index_history_async(
	MatrixClient        *self,
	const gchar         *room_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gint64
matrix_client_index_history_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_reindex_encrypted_history_async(
	MatrixClient        *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gint64
matrix_client_reindex_encrypted_history_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_backfill_room_async(
	MatrixClient        *self,
	const gchar         *room_id,
	gint64               since_ms,
	guint                max_pages,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

guint
matrix_client_backfill_room_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_EVENT_INDEXER_H */
