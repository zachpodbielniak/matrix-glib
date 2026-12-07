/* matrix-pk-decryption.h - abstract Curve25519 public-key decryption
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MATRIX_PK_DECRYPTION_H
#define MATRIX_PK_DECRYPTION_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "core/matrix-types.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_PK_DECRYPTION (matrix_pk_decryption_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixPkDecryption, matrix_pk_decryption, MATRIX, PK_DECRYPTION, GObject)

/**
 * MatrixPkDecryptionClass:
 * @parent_class: the parent class
 * @get_public_key: implements matrix_pk_decryption_get_public_key()
 * @get_secret_key: implements matrix_pk_decryption_get_secret_key()
 * @decrypt: implements matrix_pk_decryption_decrypt()
 *
 * Decryption half of the m.megolm_backup.v1.curve25519-aes-sha2 scheme.  That scheme does not authenticate ciphertexts: backup trust must be established separately (signed backup version).
 */
struct _MatrixPkDecryptionClass
{
	GObjectClass parent_class;

	gchar *(*get_public_key)(MatrixPkDecryption *self);
	GBytes *(*get_secret_key)(MatrixPkDecryption *self, GError **error);
	GBytes *(*decrypt)(MatrixPkDecryption *self, const gchar *ciphertext, const gchar *mac, const gchar *ephemeral, GError **error);

	/*< private >*/
	gpointer padding[8];
};

gchar *
matrix_pk_decryption_get_public_key(
	MatrixPkDecryption *self
);

GBytes *
matrix_pk_decryption_get_secret_key(
	MatrixPkDecryption *self,
	GError             **error
);

GBytes *
matrix_pk_decryption_decrypt(
	MatrixPkDecryption *self,
	const gchar        *ciphertext,
	const gchar        *mac,
	const gchar        *ephemeral,
	GError             **error
);

G_END_DECLS

#endif /* MATRIX_PK_DECRYPTION_H */
