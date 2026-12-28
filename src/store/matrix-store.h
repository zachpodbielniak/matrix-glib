/* matrix-store.h - persistent client state
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_STORE_H
#define MATRIX_STORE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "store/matrix-event-index.h"

G_BEGIN_DECLS

/**
 * MATRIX_STORE_MAX_VALUE:
 *
 * Largest value (event JSON, account data, pickle, token) a #MatrixStore
 * accepts, in bytes (4 MiB).
 */
#define MATRIX_STORE_MAX_VALUE (4 * 1024 * 1024)

/**
 * MATRIX_STORE_MAX_KEY:
 *
 * Longest identifier (room id, event id, type, state key, kind, key) a
 * #MatrixStore accepts, in bytes.
 */
#define MATRIX_STORE_MAX_KEY (65535)

/**
 * MATRIX_STORE_KEY_SYNC_TOKEN:
 *
 * The key/value entry matrix_store_get_sync_token() uses.
 */
#define MATRIX_STORE_KEY_SYNC_TOKEN "matrix.sync_token"

/**
 * MATRIX_STORE_KEY_FILTER_ID:
 *
 * The key/value entry matrix_store_get_filter_id() uses.
 */
#define MATRIX_STORE_KEY_FILTER_ID "matrix.filter_id"

#define MATRIX_TYPE_STORE (matrix_store_get_type ())

G_DECLARE_INTERFACE(MatrixStore, matrix_store, MATRIX, STORE, GObject)

/**
 * MatrixStoreInterface:
 * @parent_iface: the parent interface
 * @get_value: implements matrix_store_get_value()
 * @set_value: implements matrix_store_set_value()
 * @get_account_data: implements matrix_store_get_account_data()
 * @set_account_data: implements matrix_store_set_account_data()
 * @get_state_event: implements matrix_store_get_state_event()
 * @set_state_event: implements matrix_store_set_state_event()
 * @get_state_events: implements matrix_store_get_state_events()
 * @add_timeline_event: implements matrix_store_add_timeline_event()
 * @get_timeline: implements matrix_store_get_timeline()
 * @get_pagination_token: implements matrix_store_get_pagination_token()
 * @set_pagination_token: implements matrix_store_set_pagination_token()
 * @get_pickle: implements matrix_store_get_pickle()
 * @set_pickle: implements matrix_store_set_pickle()
 * @list_pickle_ids: implements matrix_store_list_pickle_ids()
 * @begin_batch: implements matrix_store_begin_batch() (optional)
 * @commit_batch: implements matrix_store_commit_batch() (optional)
 * @rollback_batch: implements matrix_store_rollback_batch() (optional)
 * @index_event: implements matrix_store_index_event() (optional)
 * @unindex_event: implements matrix_store_unindex_event() (optional)
 * @query_index: implements matrix_store_query_index() (optional)
 * @purge_index: implements matrix_store_purge_index() (optional)
 * @count_index: implements matrix_store_count_index() (optional)
 * @open_thread_handle: implements matrix_store_open_thread_handle() (optional)
 * @remove_timeline_event: implements matrix_store_remove_timeline_event() (optional)
 *
 * Persistent client state.  Calls are synchronous (a local, encrypted
 * database); run them on a worker thread if latency matters.  The
 * wrappers validate every argument before an implementation sees it, so
 * implementations may assume non-NULL, bounded, valid UTF-8 input.  A
 * missing entry is %NULL without an error.
 *
 * Batches are optional: an implementation without @begin_batch fails
 * matrix_store_begin_batch() with %MATRIX_ERROR_NOT_SUPPORTED, and its
 * callers then write without one (every write applies at once).  New
 * virtual functions are only ever appended to this structure.
 */
struct _MatrixStoreInterface
{
	GTypeInterface parent_iface;

	gchar *(*get_value)(MatrixStore *self, const gchar *key, GError **error);
	gboolean (*set_value)(MatrixStore *self, const gchar *key, const gchar *value, GError **error);
	gchar *(*get_account_data)(MatrixStore *self, const gchar *room_id, const gchar *type, GError **error);
	gboolean (*set_account_data)(MatrixStore *self, const gchar *room_id, const gchar *type,
	                             const gchar *content, GError **error);
	gchar *(*get_state_event)(MatrixStore *self, const gchar *room_id, const gchar *type,
	                          const gchar *state_key, GError **error);
	gboolean (*set_state_event)(MatrixStore *self, const gchar *room_id, const gchar *type,
	                            const gchar *state_key, const gchar *event, GError **error);
	gchar **(*get_state_events)(MatrixStore *self, const gchar *room_id, const gchar *type, GError **error);
	gboolean (*add_timeline_event)(MatrixStore *self, const gchar *room_id, const gchar *event_id,
	                               const gchar *event, gboolean prepend, gint64 *position, GError **error);
	gchar **(*get_timeline)(MatrixStore *self, const gchar *room_id, gint64 before, guint limit,
	                        gint64 *oldest_position, GError **error);
	gchar *(*get_pagination_token)(MatrixStore *self, const gchar *room_id, GError **error);
	gboolean (*set_pagination_token)(MatrixStore *self, const gchar *room_id, const gchar *token,
	                                 GError **error);
	gchar *(*get_pickle)(MatrixStore *self, const gchar *kind, const gchar *id, GError **error);
	gboolean (*set_pickle)(MatrixStore *self, const gchar *kind, const gchar *id, const gchar *pickle,
	                       GError **error);
	gchar **(*list_pickle_ids)(MatrixStore *self, const gchar *kind, GError **error);
	gboolean (*begin_batch)(MatrixStore *self, GError **error);
	gboolean (*commit_batch)(MatrixStore *self, GError **error);
	void (*rollback_batch)(MatrixStore *self);
	gboolean (*index_event)(MatrixStore *self, MatrixIndexedEvent *event, GError **error);
	gboolean (*unindex_event)(MatrixStore *self, const gchar *room_id, const gchar *event_id, GError **error);
	GPtrArray *(*query_index)(MatrixStore *self, MatrixEventQuery *query, GError **error);
	gboolean (*purge_index)(MatrixStore *self, const gchar *room_id, gboolean encrypted_only, GError **error);
	gint64 (*count_index)(MatrixStore *self, const gchar *room_id, GError **error);
	MatrixStore *(*open_thread_handle)(MatrixStore *self, GError **error);
	gboolean (*remove_timeline_event)(MatrixStore *self, const gchar *room_id, const gchar *event_id,
	                                  GError **error);
};

gchar *
matrix_store_get_value(
	MatrixStore *self,
	const gchar *key,
	GError     **error
);

gboolean
matrix_store_set_value(
	MatrixStore *self,
	const gchar *key,
	const gchar *value,
	GError     **error
);

gchar *
matrix_store_get_sync_token(
	MatrixStore *self,
	GError     **error
);

gboolean
matrix_store_set_sync_token(
	MatrixStore *self,
	const gchar *token,
	GError     **error
);

gchar *
matrix_store_get_filter_id(
	MatrixStore *self,
	GError     **error
);

gboolean
matrix_store_set_filter_id(
	MatrixStore *self,
	const gchar *filter_id,
	GError     **error
);

gchar *
matrix_store_get_account_data(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	GError     **error
);

gboolean
matrix_store_set_account_data(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	const gchar *content,
	GError     **error
);

gchar *
matrix_store_get_state_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	const gchar *state_key,
	GError     **error
);

gboolean
matrix_store_set_state_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	const gchar *state_key,
	const gchar *event,
	GError     **error
);

gchar **
matrix_store_get_state_events(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	GError     **error
);

gboolean
matrix_store_add_timeline_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *event_id,
	const gchar *event,
	gboolean     prepend,
	gint64      *position,
	GError     **error
);

gboolean
matrix_store_remove_timeline_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
);

gchar **
matrix_store_get_timeline(
	MatrixStore *self,
	const gchar *room_id,
	gint64       before,
	guint        limit,
	gint64      *oldest_position,
	GError     **error
);

gchar *
matrix_store_get_pagination_token(
	MatrixStore *self,
	const gchar *room_id,
	GError     **error
);

gboolean
matrix_store_set_pagination_token(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *token,
	GError     **error
);

gchar *
matrix_store_get_pickle(
	MatrixStore *self,
	const gchar *kind,
	const gchar *id,
	GError     **error
);

gboolean
matrix_store_set_pickle(
	MatrixStore *self,
	const gchar *kind,
	const gchar *id,
	const gchar *pickle,
	GError     **error
);

gchar **
matrix_store_list_pickle_ids(
	MatrixStore *self,
	const gchar *kind,
	GError     **error
);

gboolean
matrix_store_begin_batch(
	MatrixStore *self,
	GError     **error
);

gboolean
matrix_store_commit_batch(
	MatrixStore *self,
	GError     **error
);

void
matrix_store_rollback_batch(
	MatrixStore *self
);

gboolean
matrix_store_index_event(
	MatrixStore        *self,
	MatrixIndexedEvent *event,
	GError            **error
);

gboolean
matrix_store_unindex_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
);

GPtrArray *
matrix_store_query_index(
	MatrixStore      *self,
	MatrixEventQuery *query,
	GError          **error
);

gboolean
matrix_store_purge_index(
	MatrixStore *self,
	const gchar *room_id,
	gboolean     encrypted_only,
	GError     **error
);

gint64
matrix_store_count_index(
	MatrixStore *self,
	const gchar *room_id,
	GError     **error
);

MatrixStore *
matrix_store_open_thread_handle(
	MatrixStore *self,
	GError     **error
);

gboolean
matrix_store_flush(
	MatrixStore *self,
	GError     **error
);

void
matrix_store_flush_async(
	MatrixStore        *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_store_flush_finish(
	MatrixStore  *self,
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_STORE_H */
