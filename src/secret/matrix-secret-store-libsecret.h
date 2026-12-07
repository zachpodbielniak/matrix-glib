/* matrix-secret-store-libsecret.h - secret store on the desktop keyring
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SECRET_STORE_LIBSECRET_H
#define MATRIX_SECRET_STORE_LIBSECRET_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "secret/matrix-secret-store.h"

G_BEGIN_DECLS

/**
 * MATRIX_SECRET_SCHEMA_NAME:
 *
 * The libsecret schema name used by #MatrixSecretStoreLibsecret.  Items
 * carry two string attributes, `account` and `name`.
 */
#define MATRIX_SECRET_SCHEMA_NAME "org.lattice.Matrix"

#define MATRIX_TYPE_SECRET_STORE_LIBSECRET (matrix_secret_store_libsecret_get_type ())

G_DECLARE_FINAL_TYPE(MatrixSecretStoreLibsecret, matrix_secret_store_libsecret, MATRIX, SECRET_STORE_LIBSECRET, GObject)

MatrixSecretStoreLibsecret *
matrix_secret_store_libsecret_new(void);

G_END_DECLS

#endif /* MATRIX_SECRET_STORE_LIBSECRET_H */
