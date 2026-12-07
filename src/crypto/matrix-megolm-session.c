/* matrix-megolm-session.c - abstract outbound Megolm session
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "matrix-glib.h"

/**
 * MatrixMegolmSession:
 *
 * An outbound Megolm group session: encrypts room messages.  Its session key is shared with recipients over Olm.
 */

G_DEFINE_ABSTRACT_TYPE(MatrixMegolmSession, matrix_megolm_session, G_TYPE_OBJECT)

static void
matrix_megolm_session_class_init(
	MatrixMegolmSessionClass *klass
){
	(void)klass;
}

static void
matrix_megolm_session_init(
	MatrixMegolmSession *self
){
	(void)self;
}

/**
 * matrix_megolm_session_get_session_id:
 * @self: a #MatrixMegolmSession
 *
 * Gets the session's identifier.
 *
 * Returns: (transfer full) (nullable): the session id
 */
gchar *
matrix_megolm_session_get_session_id(
	MatrixMegolmSession *self
){
	MatrixMegolmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_SESSION(self), NULL);

	klass = MATRIX_MEGOLM_SESSION_GET_CLASS(self);
	if (klass->get_session_id == NULL)
	{
		g_critical("%s does not implement get_session_id()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_session_id(self);
}

/**
 * matrix_megolm_session_get_message_index:
 * @self: a #MatrixMegolmSession
 *
 * Gets the ratchet index the next message will use; drives rotation (rotation_period_msgs).
 *
 * Returns: the index of the next message
 */
guint32
matrix_megolm_session_get_message_index(
	MatrixMegolmSession *self
){
	MatrixMegolmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_SESSION(self), 0);

	klass = MATRIX_MEGOLM_SESSION_GET_CLASS(self);
	if (klass->get_message_index == NULL)
	{
		g_critical("%s does not implement get_message_index()", G_OBJECT_TYPE_NAME(self));
		return 0;
	}
	return klass->get_message_index(self);
}

/**
 * matrix_megolm_session_get_session_key:
 * @self: a #MatrixMegolmSession
 * @error: return location for a #GError
 *
 * Gets the key recipients need to decrypt from the current index.
 *
 * Returns: (transfer full) (nullable): the session key for an m.room_key event (secret)
 */
gchar *
matrix_megolm_session_get_session_key(
	MatrixMegolmSession *self,
	GError              **error
){
	MatrixMegolmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_MEGOLM_SESSION_GET_CLASS(self);
	if (klass->get_session_key == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement get_session_key()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_session_key(self, error);
}

/**
 * matrix_megolm_session_encrypt:
 * @self: a #MatrixMegolmSession
 * @plaintext: the event JSON to encrypt
 * @error: return location for a #GError
 *
 * Encrypts a room event.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 ciphertext
 */
gchar *
matrix_megolm_session_encrypt(
	MatrixMegolmSession *self,
	GBytes              *plaintext,
	GError              **error
){
	MatrixMegolmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (plaintext == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "plaintext must not be NULL");
		return NULL;
	}

	klass = MATRIX_MEGOLM_SESSION_GET_CLASS(self);
	if (klass->encrypt == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement encrypt()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->encrypt(self, plaintext, error);
}

/**
 * matrix_megolm_session_pickle:
 * @self: a #MatrixMegolmSession
 * @pickle_key: 32-byte key that encrypts the pickle at rest
 * @error: return location for a #GError
 *
 * Serialises and encrypts the session for storage.
 *
 * Returns: (transfer full) (nullable): the encrypted pickle; free with matrix_secure_free_string()
 */
gchar *
matrix_megolm_session_pickle(
	MatrixMegolmSession *self,
	GBytes              *pickle_key,
	GError              **error
){
	MatrixMegolmSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (pickle_key == NULL || g_bytes_get_size(pickle_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_MEGOLM_SESSION_GET_CLASS(self);
	if (klass->pickle == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement pickle()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->pickle(self, pickle_key, error);
}
