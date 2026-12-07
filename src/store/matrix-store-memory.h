/* matrix-store-memory.h - in-memory MatrixStore (tests)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_STORE_MEMORY_H
#define MATRIX_STORE_MEMORY_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "store/matrix-store.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_STORE_MEMORY (matrix_store_memory_get_type ())

G_DECLARE_FINAL_TYPE(MatrixStoreMemory, matrix_store_memory, MATRIX, STORE_MEMORY, GObject)

MatrixStoreMemory *
matrix_store_memory_new(void);

G_END_DECLS

#endif /* MATRIX_STORE_MEMORY_H */
