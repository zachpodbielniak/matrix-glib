/* matrix-sas.c - abstract SAS key agreement
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "matrix-glib.h"

/**
 * MatrixSas:
 *
 * Short Authentication String key agreement for interactive device verification (m.sas.v1).  Call matrix_sas_set_their_public_key() once, then derive emoji or decimals and MACs.
 */

G_DEFINE_ABSTRACT_TYPE(MatrixSas, matrix_sas, G_TYPE_OBJECT)

static void
matrix_sas_class_init(
	MatrixSasClass *klass
){
	(void)klass;
}

static void
matrix_sas_init(
	MatrixSas *self
){
	(void)self;
}

/**
 * matrix_sas_get_public_key:
 * @self: a #MatrixSas
 *
 * Gets our ephemeral public key for m.key.verification.key.
 *
 * Returns: (transfer full) (nullable): our unpadded base64 ephemeral public key
 */
gchar *
matrix_sas_get_public_key(
	MatrixSas *self
){
	MatrixSasClass *klass;

	g_return_val_if_fail(MATRIX_IS_SAS(self), NULL);

	klass = MATRIX_SAS_GET_CLASS(self);
	if (klass->get_public_key == NULL)
	{
		g_critical("%s does not implement get_public_key()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_public_key(self);
}

/**
 * matrix_sas_set_their_public_key:
 * @self: a #MatrixSas
 * @public_key: their ephemeral public key
 * @error: return location for a #GError
 *
 * Completes the key agreement.  Fails for a non-contributory key.
 *
 * Returns: %TRUE once the shared secret is established
 */
gboolean
matrix_sas_set_their_public_key(
	MatrixSas   *self,
	const gchar *public_key,
	GError      **error
){
	MatrixSasClass *klass;

	g_return_val_if_fail(MATRIX_IS_SAS(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (public_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "public_key must not be NULL");
		return FALSE;
	}

	klass = MATRIX_SAS_GET_CLASS(self);
	if (klass->set_their_public_key == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement set_their_public_key()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->set_their_public_key(self, public_key, error);
}

/**
 * matrix_sas_is_established:
 * @self: a #MatrixSas
 *
 * Returns whether matrix_sas_set_their_public_key() succeeded.
 *
 * Returns: whether the key agreement has completed
 */
gboolean
matrix_sas_is_established(
	MatrixSas *self
){
	MatrixSasClass *klass;

	g_return_val_if_fail(MATRIX_IS_SAS(self), FALSE);

	klass = MATRIX_SAS_GET_CLASS(self);
	if (klass->is_established == NULL)
	{
		g_critical("%s does not implement is_established()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->is_established(self);
}

/**
 * matrix_sas_get_emoji_indices:
 * @self: a #MatrixSas
 * @info: the spec-defined info string
 * @indices: (out caller-allocates) (array fixed-size=7): seven indices into the SAS emoji table
 * @error: return location for a #GError
 *
 * Derives the seven SAS emoji.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_sas_get_emoji_indices(
	MatrixSas   *self,
	const gchar *info,
	guint8      *indices,
	GError      **error
){
	MatrixSasClass *klass;

	g_return_val_if_fail(MATRIX_IS_SAS(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	g_return_val_if_fail(indices != NULL, FALSE);
	if (info == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "info must not be NULL");
		return FALSE;
	}

	klass = MATRIX_SAS_GET_CLASS(self);
	if (klass->get_emoji_indices == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement get_emoji_indices()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->get_emoji_indices(self, info, indices, error);
}

/**
 * matrix_sas_get_decimals:
 * @self: a #MatrixSas
 * @info: the spec-defined info string
 * @decimals: (out caller-allocates) (array fixed-size=3): three numbers in 1000..9191
 * @error: return location for a #GError
 *
 * Derives the three SAS decimals.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_sas_get_decimals(
	MatrixSas   *self,
	const gchar *info,
	guint16     *decimals,
	GError      **error
){
	MatrixSasClass *klass;

	g_return_val_if_fail(MATRIX_IS_SAS(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	g_return_val_if_fail(decimals != NULL, FALSE);
	if (info == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "info must not be NULL");
		return FALSE;
	}

	klass = MATRIX_SAS_GET_CLASS(self);
	if (klass->get_decimals == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement get_decimals()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->get_decimals(self, info, decimals, error);
}

/**
 * matrix_sas_calculate_mac:
 * @self: a #MatrixSas
 * @input: the key or key list to MAC
 * @info: the spec-defined info string
 * @error: return location for a #GError
 *
 * Calculates a MAC for m.key.verification.mac (hkdf-hmac-sha256.v2).
 *
 * Returns: (transfer full) (nullable): the unpadded base64 MAC
 */
gchar *
matrix_sas_calculate_mac(
	MatrixSas   *self,
	const gchar *input,
	const gchar *info,
	GError      **error
){
	MatrixSasClass *klass;

	g_return_val_if_fail(MATRIX_IS_SAS(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (input == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "input must not be NULL");
		return NULL;
	}
	if (info == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "info must not be NULL");
		return NULL;
	}

	klass = MATRIX_SAS_GET_CLASS(self);
	if (klass->calculate_mac == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement calculate_mac()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->calculate_mac(self, input, info, error);
}

/**
 * matrix_sas_verify_mac:
 * @self: a #MatrixSas
 * @input: the key or key list that was MACed
 * @info: the spec-defined info string
 * @mac: the received MAC
 * @error: return location for a #GError
 *
 * Verifies a received MAC in constant time.
 *
 * Returns: %TRUE if the MAC is valid
 */
gboolean
matrix_sas_verify_mac(
	MatrixSas   *self,
	const gchar *input,
	const gchar *info,
	const gchar *mac,
	GError      **error
){
	MatrixSasClass *klass;

	g_return_val_if_fail(MATRIX_IS_SAS(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (input == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "input must not be NULL");
		return FALSE;
	}
	if (info == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "info must not be NULL");
		return FALSE;
	}
	if (mac == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "mac must not be NULL");
		return FALSE;
	}

	klass = MATRIX_SAS_GET_CLASS(self);
	if (klass->verify_mac == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement verify_mac()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->verify_mac(self, input, info, mac, error);
}
