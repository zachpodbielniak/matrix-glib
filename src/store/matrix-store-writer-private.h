/* matrix-store-writer-private.h - the SQL store's own thread
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed; everything here is G_GNUC_INTERNAL.
 */

#ifndef MATRIX_STORE_WRITER_PRIVATE_H
#define MATRIX_STORE_WRITER_PRIVATE_H

#include "matrix-glib.h"

G_BEGIN_DECLS

typedef struct _MatrixStoreWriter MatrixStoreWriter;

/*
 * MatrixStoreOpKind:
 * What one queued write does (the arguments are the store call's).
 */
typedef enum
{
	MATRIX_STORE_OP_VALUE,          /* a: key, b: value (NULL: delete) */
	MATRIX_STORE_OP_ACCOUNT_DATA,   /* a: room id (NULL: global), b: type, c: content */
	MATRIX_STORE_OP_STATE,          /* a: room id, b: type, c: state key, d: event */
	MATRIX_STORE_OP_TIMELINE,       /* a: room id, b: event id, c: event, prepend */
	MATRIX_STORE_OP_TOKEN,          /* a: room id, b: token */
	MATRIX_STORE_OP_PICKLE,         /* a: kind, b: id, c: pickle (NULL: delete) */
	MATRIX_STORE_OP_TIMELINE_REMOVE /* a: room id, b: event id */
} MatrixStoreOpKind;

/*
 * MatrixStoreThreadFunc:
 * @handle: the thread's own connection to the store
 * @data: the caller's data
 * @cancellable: (nullable): the caller's cancellable
 * @error: return location for a #GError
 *
 * Work run on the store's thread, after every write queued before it.
 *
 * Returns: the result (NULL with @error set on failure)
 */
typedef gpointer (*MatrixStoreThreadFunc)(MatrixStore  *handle,
                                          gpointer      data,
                                          GCancellable *cancellable,
                                          GError      **error);

G_GNUC_INTERNAL MatrixStoreWriter *
matrix_store_writer_new_internal(
	MatrixStore *handle
);

G_GNUC_INTERNAL void
matrix_store_writer_free_internal(
	MatrixStoreWriter *self,
	GDestroyNotify     last,
	gpointer           last_data
);

G_GNUC_INTERNAL gboolean
matrix_store_writer_check_internal(
	MatrixStoreWriter *self,
	GError           **error
);

G_GNUC_INTERNAL void
matrix_store_writer_retry_internal(
	MatrixStoreWriter *self
);

G_GNUC_INTERNAL gboolean
matrix_store_writer_begin_internal(
	MatrixStoreWriter *self,
	GError           **error
);

G_GNUC_INTERNAL gboolean
matrix_store_writer_in_batch_internal(
	MatrixStoreWriter *self
);

G_GNUC_INTERNAL gboolean
matrix_store_writer_record_internal(
	MatrixStoreWriter *self,
	MatrixStoreOpKind  kind,
	const gchar       *a,
	const gchar       *b,
	const gchar       *c,
	const gchar       *d,
	gboolean           prepend,
	GError           **error
);

G_GNUC_INTERNAL gboolean
matrix_store_writer_commit_internal(
	MatrixStoreWriter *self,
	GError           **error
);

G_GNUC_INTERNAL void
matrix_store_writer_rollback_internal(
	MatrixStoreWriter *self
);

G_GNUC_INTERNAL gboolean
matrix_store_writer_lookup_internal(
	MatrixStoreWriter *self,
	const gchar       *key,
	gchar            **value
);

G_GNUC_INTERNAL GHashTable *
matrix_store_writer_collect_internal(
	MatrixStoreWriter *self,
	const gchar       *prefix
);

G_GNUC_INTERNAL void
matrix_store_writer_wait_room_internal(
	MatrixStoreWriter *self,
	const gchar       *room_id
);

G_GNUC_INTERNAL guint64
matrix_store_writer_get_seq_internal(
	MatrixStoreWriter *self
);

G_GNUC_INTERNAL void
matrix_store_writer_wait_internal(
	MatrixStoreWriter *self,
	guint64            seq
);

G_GNUC_INTERNAL void
matrix_store_writer_run_async_internal(
	MatrixStoreWriter    *self,
	MatrixStoreThreadFunc func,
	gpointer              data,
	GDestroyNotify        data_free,
	GDestroyNotify        result_free,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
);

G_GNUC_INTERNAL gpointer
matrix_store_writer_run_finish_internal(
	GAsyncResult *result,
	GError      **error
);

G_GNUC_INTERNAL MatrixStoreWriter *
matrix_store_sql_get_writer_internal(
	MatrixStoreSql *self
);

/* Overlay keys: one per stored item the queue may hold a newer copy of. */
G_GNUC_INTERNAL gchar *
matrix_store_writer_key_internal(
	MatrixStoreOpKind kind,
	const gchar      *a,
	const gchar      *b,
	const gchar      *c
);

/* The generic side (matrix-store.c): any store. */
G_GNUC_INTERNAL void
matrix_store_run_async_internal(
	MatrixStore          *self,
	MatrixStoreThreadFunc func,
	gpointer              data,
	GDestroyNotify        data_free,
	GDestroyNotify        result_free,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
);

G_GNUC_INTERNAL gpointer
matrix_store_run_finish_internal(
	MatrixStore  *self,
	GAsyncResult *result,
	GError      **error
);

G_GNUC_INTERNAL guint64
matrix_store_get_write_seq_internal(
	MatrixStore *self
);

G_GNUC_INTERNAL void
matrix_store_wait_written_internal(
	MatrixStore *self,
	guint64      seq
);

G_GNUC_INTERNAL void
matrix_store_read_values_async_internal(
	MatrixStore         *self,
	const gchar * const *keys,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL GPtrArray *
matrix_store_read_values_finish_internal(
	MatrixStore  *self,
	GAsyncResult *result,
	GError      **error
);

/*
 * MatrixStorePickleRow:
 * One stored pickle (kind implied), as matrix_store_list_pickles_internal()
 * reads them.  The pickle is wiped when the row is freed.
 */
typedef struct
{
	gchar *id;
	gchar *pickle;
} MatrixStorePickleRow;

G_GNUC_INTERNAL void
matrix_store_pickle_row_free_internal(
	gpointer data
);

/* Every pickle of @kind, ordered by id (on the store's thread). */
G_GNUC_INTERNAL GPtrArray *
matrix_store_list_pickles_internal(
	MatrixStore *self,
	const gchar *kind,
	GError     **error
);

/* For ids "group|number": group -> GUINT_TO_POINTER(largest number + 1)
 * over every pickle of @kind (on the store's thread). */
G_GNUC_INTERNAL GHashTable *
matrix_store_max_index_by_group_internal(
	MatrixStore *self,
	const gchar *kind,
	GError     **error
);

G_GNUC_INTERNAL GHashTable *
matrix_store_sql_max_index_by_group_internal(
	MatrixStoreSql *self,
	const gchar    *kind,
	GError        **error
);

G_GNUC_INTERNAL GPtrArray *
matrix_store_sql_list_pickles_internal(
	MatrixStoreSql *self,
	const gchar    *kind,
	GError        **error
);

G_GNUC_INTERNAL gchar *
matrix_store_find_timeline_event_internal(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
);

G_GNUC_INTERNAL gchar *
matrix_store_sql_find_timeline_event_internal(
	MatrixStoreSql *self,
	const gchar    *room_id,
	const gchar    *event_id,
	GError        **error
);

/*
 * MatrixStoreIoHook:
 * @what: the statement (or "configure", "BEGIN IMMEDIATE", ...)
 *
 * Called by every SQL store and thread handle before it touches the
 * database, on the thread that does.  Tests only.
 */
typedef void (*MatrixStoreIoHook)(const gchar *what);

G_GNUC_INTERNAL void
matrix_store_sql_wait_closed_internal(
	const gchar *path
);

G_GNUC_INTERNAL void
matrix_store_sql_set_io_hook_for_testing(
	MatrixStoreIoHook hook
);

G_END_DECLS

#endif /* MATRIX_STORE_WRITER_PRIVATE_H */
