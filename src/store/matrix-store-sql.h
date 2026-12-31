/* matrix-store-sql.h - MatrixStore on SQLCipher (orm-glib)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_STORE_SQL_H
#define MATRIX_STORE_SQL_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "store/matrix-store.h"

G_BEGIN_DECLS

/**
 * MATRIX_STORE_KEY_LEN:
 *
 * Length in bytes of the raw SQLCipher key a #MatrixStoreSql requires.
 */
#define MATRIX_STORE_KEY_LEN (32)

/**
 * MATRIX_STORE_SQL_SCHEMA_VERSION:
 *
 * The schema version (highest migration) this build creates.
 */
#define MATRIX_STORE_SQL_SCHEMA_VERSION (11)

#define MATRIX_TYPE_STORE_SQL (matrix_store_sql_get_type ())

G_DECLARE_FINAL_TYPE(MatrixStoreSql, matrix_store_sql, MATRIX, STORE_SQL, GObject)

MatrixStoreSql *
matrix_store_sql_new(
	const gchar *path,
	GBytes      *key,
	GError     **error
);

void
matrix_store_sql_new_async(
	const gchar         *path,
	GBytes              *key,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

MatrixStoreSql *
matrix_store_sql_new_finish(
	GAsyncResult *result,
	GError      **error
);

gint64
matrix_store_sql_get_schema_version(
	MatrixStoreSql *self,
	GError        **error
);

gboolean
matrix_store_sql_wait_all_closed(
	guint timeout_ms
);

G_END_DECLS

#endif /* MATRIX_STORE_SQL_H */
