/* matrix-secret-store-memory.h - in-memory secret store (tests)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SECRET_STORE_MEMORY_H
#define MATRIX_SECRET_STORE_MEMORY_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "secret/matrix-secret-store.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_SECRET_STORE_MEMORY (matrix_secret_store_memory_get_type ())

G_DECLARE_FINAL_TYPE(MatrixSecretStoreMemory, matrix_secret_store_memory, MATRIX, SECRET_STORE_MEMORY, GObject)

MatrixSecretStoreMemory *
matrix_secret_store_memory_new(void);

G_END_DECLS

#endif /* MATRIX_SECRET_STORE_MEMORY_H */
