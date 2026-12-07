/* matrix-encrypted-file.h - encrypted attachments (EncryptedFile, v2)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ENCRYPTED_FILE_H
#define MATRIX_ENCRYPTED_FILE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/**
 * MATRIX_ENCRYPTED_FILE_MAX_SIZE:
 *
 * Largest attachment matrix_encrypted_file_encrypt() and
 * matrix_encrypted_file_decrypt() accept, in bytes (1 GiB).
 */
#define MATRIX_ENCRYPTED_FILE_MAX_SIZE (G_GUINT64_CONSTANT(1) << 30)

typedef struct _MatrixEncryptedFile MatrixEncryptedFile;

#define MATRIX_TYPE_ENCRYPTED_FILE (matrix_encrypted_file_get_type ())

GType
matrix_encrypted_file_get_type(void) G_GNUC_CONST;

MatrixEncryptedFile *
matrix_encrypted_file_new_from_json(
	JsonObject *file,
	GError    **error
);

MatrixEncryptedFile *
matrix_encrypted_file_ref(
	MatrixEncryptedFile *self
);

void
matrix_encrypted_file_unref(
	MatrixEncryptedFile *self
);

JsonObject *
matrix_encrypted_file_to_json(
	MatrixEncryptedFile *self
);

const gchar *
matrix_encrypted_file_get_url(
	MatrixEncryptedFile *self
);

gboolean
matrix_encrypted_file_set_url(
	MatrixEncryptedFile *self,
	const gchar         *url,
	GError             **error
);

MatrixEncryptedFile *
matrix_encrypted_file_encrypt(
	GBytes  *plaintext,
	GBytes **ciphertext,
	GError **error
);

GBytes *
matrix_encrypted_file_decrypt(
	MatrixEncryptedFile *self,
	GBytes              *ciphertext,
	GError             **error
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixEncryptedFile, matrix_encrypted_file_unref)

G_END_DECLS

#endif /* MATRIX_ENCRYPTED_FILE_H */
