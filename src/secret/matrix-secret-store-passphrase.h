/* matrix-secret-store-passphrase.h - passphrase-encrypted file secret store
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SECRET_STORE_PASSPHRASE_H
#define MATRIX_SECRET_STORE_PASSPHRASE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "secret/matrix-secret-store.h"

G_BEGIN_DECLS

/**
 * MATRIX_SECRET_FILE_VERSION:
 *
 * Format version written by #MatrixSecretStorePassphrase.
 */
#define MATRIX_SECRET_FILE_VERSION (1)

/**
 * MATRIX_SECRET_FILE_SCRYPT_LOG2_N:
 *
 * scrypt cost parameter (N = 2^17) for format version 1, with r = 8 and
 * p = 1.
 */
#define MATRIX_SECRET_FILE_SCRYPT_LOG2_N (17)

#define MATRIX_TYPE_SECRET_STORE_PASSPHRASE (matrix_secret_store_passphrase_get_type ())

G_DECLARE_FINAL_TYPE(MatrixSecretStorePassphrase, matrix_secret_store_passphrase, MATRIX, SECRET_STORE_PASSPHRASE, GObject)

MatrixSecretStorePassphrase *
matrix_secret_store_passphrase_new(
	const gchar *directory,
	const gchar *passphrase,
	GError     **error
);

gchar *
matrix_secret_store_passphrase_get_path(
	MatrixSecretStorePassphrase *self,
	const gchar                 *account,
	const gchar                 *name
);

G_END_DECLS

#endif /* MATRIX_SECRET_STORE_PASSPHRASE_H */
