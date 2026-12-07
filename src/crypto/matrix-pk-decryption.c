/* matrix-pk-decryption.c - abstract Curve25519 public-key decryption
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "matrix-glib.h"

/**
 * MatrixPkDecryption:
 *
 * Decryption half of the m.megolm_backup.v1.curve25519-aes-sha2 scheme.  That scheme does not authenticate ciphertexts: backup trust must be established separately (signed backup version).
 */

G_DEFINE_ABSTRACT_TYPE(MatrixPkDecryption, matrix_pk_decryption, G_TYPE_OBJECT)

static void
matrix_pk_decryption_class_init(
	MatrixPkDecryptionClass *klass
){
	(void)klass;
}

static void
matrix_pk_decryption_init(
	MatrixPkDecryption *self
){
	(void)self;
}

/**
 * matrix_pk_decryption_get_public_key:
 * @self: a #MatrixPkDecryption
 *
 * Gets the public key (the backup's auth_data.public_key).
 *
 * Returns: (transfer full) (nullable): the unpadded base64 Curve25519 public key
 */
gchar *
matrix_pk_decryption_get_public_key(
	MatrixPkDecryption *self
){
	MatrixPkDecryptionClass *klass;

	g_return_val_if_fail(MATRIX_IS_PK_DECRYPTION(self), NULL);

	klass = MATRIX_PK_DECRYPTION_GET_CLASS(self);
	if (klass->get_public_key == NULL)
	{
		g_critical("%s does not implement get_public_key()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_public_key(self);
}

/**
 * matrix_pk_decryption_get_secret_key:
 * @self: a #MatrixPkDecryption
 * @error: return location for a #GError
 *
 * Gets the secret key, for storing in SSSS.
 *
 * Returns: (transfer full) (nullable): the 32-byte secret key (wipe-on-free)
 */
GBytes *
matrix_pk_decryption_get_secret_key(
	MatrixPkDecryption *self,
	GError             **error
){
	MatrixPkDecryptionClass *klass;

	g_return_val_if_fail(MATRIX_IS_PK_DECRYPTION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_PK_DECRYPTION_GET_CLASS(self);
	if (klass->get_secret_key == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement get_secret_key()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_secret_key(self, error);
}

/**
 * matrix_pk_decryption_decrypt:
 * @self: a #MatrixPkDecryption
 * @ciphertext: unpadded base64 ciphertext
 * @mac: unpadded base64 MAC
 * @ephemeral: unpadded base64 ephemeral key
 * @error: return location for a #GError
 *
 * Decrypts a backed-up session.
 *
 * Returns: (transfer full) (nullable): the plaintext (wipe-on-free)
 */
GBytes *
matrix_pk_decryption_decrypt(
	MatrixPkDecryption *self,
	const gchar        *ciphertext,
	const gchar        *mac,
	const gchar        *ephemeral,
	GError             **error
){
	MatrixPkDecryptionClass *klass;

	g_return_val_if_fail(MATRIX_IS_PK_DECRYPTION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (ciphertext == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "ciphertext must not be NULL");
		return NULL;
	}
	if (mac == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "mac must not be NULL");
		return NULL;
	}
	if (ephemeral == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "ephemeral must not be NULL");
		return NULL;
	}

	klass = MATRIX_PK_DECRYPTION_GET_CLASS(self);
	if (klass->decrypt == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement decrypt()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->decrypt(self, ciphertext, mac, ephemeral, error);
}
