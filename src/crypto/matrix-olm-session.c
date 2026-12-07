/* matrix-olm-session.c - abstract Olm 1:1 session
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "matrix-glib.h"

/**
 * MatrixOlmSession:
 *
 * A pairwise Olm (double ratchet) session with one other device, used for to-device messages such as m.room_key.
 */

G_DEFINE_ABSTRACT_TYPE(MatrixOlmSession, matrix_olm_session, G_TYPE_OBJECT)

static void
matrix_olm_session_class_init(
	MatrixOlmSessionClass *klass
){
	(void)klass;
}

static void
matrix_olm_session_init(
	MatrixOlmSession *self
){
	(void)self;
}

/**
 * matrix_olm_session_get_session_id:
 * @self: a #MatrixOlmSession
 *
 * Gets the session's identifier.
 *
 * Returns: (transfer full) (nullable): the session id
 */
gchar *
matrix_olm_session_get_session_id(
	MatrixOlmSession *self
){
	MatrixOlmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_SESSION(self), NULL);

	klass = MATRIX_OLM_SESSION_GET_CLASS(self);
	if (klass->get_session_id == NULL)
	{
		g_critical("%s does not implement get_session_id()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_session_id(self);
}

/**
 * matrix_olm_session_matches_prekey:
 * @self: a #MatrixOlmSession
 * @prekey_message: a type-0 Olm message body
 * @matches: (out): whether the message belongs to this session
 * @error: return location for a #GError
 *
 * Checks whether a pre-key message was created for this session.
 *
 * Returns: %TRUE if the message was checked; see @matches
 */
gboolean
matrix_olm_session_matches_prekey(
	MatrixOlmSession *self,
	const gchar      *prekey_message,
	gboolean         *matches,
	GError           **error
){
	MatrixOlmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_SESSION(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	g_return_val_if_fail(matches != NULL, FALSE);
	if (prekey_message == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "prekey_message must not be NULL");
		return FALSE;
	}

	klass = MATRIX_OLM_SESSION_GET_CLASS(self);
	if (klass->matches_prekey == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement matches_prekey()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->matches_prekey(self, prekey_message, matches, error);
}

/**
 * matrix_olm_session_encrypt:
 * @self: a #MatrixOlmSession
 * @plaintext: the plaintext
 * @message_type: (out): 0 for a pre-key message, 1 for a normal one
 * @error: return location for a #GError
 *
 * Encrypts a message to the other device.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 message body
 */
gchar *
matrix_olm_session_encrypt(
	MatrixOlmSession *self,
	GBytes           *plaintext,
	guint            *message_type,
	GError           **error
){
	MatrixOlmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	g_return_val_if_fail(message_type != NULL, NULL);
	if (plaintext == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "plaintext must not be NULL");
		return NULL;
	}

	klass = MATRIX_OLM_SESSION_GET_CLASS(self);
	if (klass->encrypt == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement encrypt()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->encrypt(self, plaintext, message_type, error);
}

/**
 * matrix_olm_session_decrypt:
 * @self: a #MatrixOlmSession
 * @message_type: 0 (pre-key) or 1 (normal)
 * @ciphertext: the unpadded base64 message body
 * @error: return location for a #GError
 *
 * Decrypts a message from the other device.
 *
 * Returns: (transfer full) (nullable): the plaintext (wipe-on-free)
 */
GBytes *
matrix_olm_session_decrypt(
	MatrixOlmSession *self,
	guint            message_type,
	const gchar      *ciphertext,
	GError           **error
){
	MatrixOlmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (ciphertext == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "ciphertext must not be NULL");
		return NULL;
	}

	klass = MATRIX_OLM_SESSION_GET_CLASS(self);
	if (klass->decrypt == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement decrypt()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->decrypt(self, message_type, ciphertext, error);
}

/**
 * matrix_olm_session_pickle:
 * @self: a #MatrixOlmSession
 * @pickle_key: 32-byte key that encrypts the pickle at rest
 * @error: return location for a #GError
 *
 * Serialises and encrypts the session for storage.
 *
 * Returns: (transfer full) (nullable): the encrypted pickle; free with matrix_secure_free_string()
 */
gchar *
matrix_olm_session_pickle(
	MatrixOlmSession *self,
	GBytes           *pickle_key,
	GError           **error
){
	MatrixOlmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (pickle_key == NULL || g_bytes_get_size(pickle_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_OLM_SESSION_GET_CLASS(self);
	if (klass->pickle == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement pickle()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->pickle(self, pickle_key, error);
}
