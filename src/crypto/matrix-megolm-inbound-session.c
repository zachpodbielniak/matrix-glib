/* matrix-megolm-inbound-session.c - abstract inbound Megolm session
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "matrix-glib.h"

/**
 * MatrixMegolmInboundSession:
 *
 * An inbound Megolm group session: decrypts room messages from one sender device.  Callers enforce replay protection using the message index returned by decryption.
 */

G_DEFINE_ABSTRACT_TYPE(MatrixMegolmInboundSession, matrix_megolm_inbound_session, G_TYPE_OBJECT)

static void
matrix_megolm_inbound_session_class_init(
	MatrixMegolmInboundSessionClass *klass
){
	(void)klass;
}

static void
matrix_megolm_inbound_session_init(
	MatrixMegolmInboundSession *self
){
	(void)self;
}

/**
 * matrix_megolm_inbound_session_get_session_id:
 * @self: a #MatrixMegolmInboundSession
 *
 * Gets the session's identifier.
 *
 * Returns: (transfer full) (nullable): the session id
 */
gchar *
matrix_megolm_inbound_session_get_session_id(
	MatrixMegolmInboundSession *self
){
	MatrixMegolmInboundSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_INBOUND_SESSION(self), NULL);

	klass = MATRIX_MEGOLM_INBOUND_SESSION_GET_CLASS(self);
	if (klass->get_session_id == NULL)
	{
		g_critical("%s does not implement get_session_id()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_session_id(self);
}

/**
 * matrix_megolm_inbound_session_get_first_known_index:
 * @self: a #MatrixMegolmInboundSession
 *
 * Gets the earliest message index this session can decrypt.
 *
 * Returns: the first decryptable index
 */
guint32
matrix_megolm_inbound_session_get_first_known_index(
	MatrixMegolmInboundSession *self
){
	MatrixMegolmInboundSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_INBOUND_SESSION(self), 0);

	klass = MATRIX_MEGOLM_INBOUND_SESSION_GET_CLASS(self);
	if (klass->get_first_known_index == NULL)
	{
		g_critical("%s does not implement get_first_known_index()", G_OBJECT_TYPE_NAME(self));
		return 0;
	}
	return klass->get_first_known_index(self);
}

/**
 * matrix_megolm_inbound_session_decrypt:
 * @self: a #MatrixMegolmInboundSession
 * @ciphertext: the unpadded base64 Megolm ciphertext
 * @message_index: (out): the ratchet index of the message
 * @error: return location for a #GError
 *
 * Decrypts a room event.
 *
 * Returns: (transfer full) (nullable): the plaintext (wipe-on-free)
 */
GBytes *
matrix_megolm_inbound_session_decrypt(
	MatrixMegolmInboundSession *self,
	const gchar                *ciphertext,
	guint32                    *message_index,
	GError                     **error
){
	MatrixMegolmInboundSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_INBOUND_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	g_return_val_if_fail(message_index != NULL, NULL);
	if (ciphertext == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "ciphertext must not be NULL");
		return NULL;
	}

	klass = MATRIX_MEGOLM_INBOUND_SESSION_GET_CLASS(self);
	if (klass->decrypt == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement decrypt()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->decrypt(self, ciphertext, message_index, error);
}

/**
 * matrix_megolm_inbound_session_export_at:
 * @self: a #MatrixMegolmInboundSession
 * @index: the index to export from
 * @error: return location for a #GError
 *
 * Exports the session from @index, for key forwarding or backup.
 *
 * Returns: (transfer full) (nullable): the exported session key (secret)
 */
gchar *
matrix_megolm_inbound_session_export_at(
	MatrixMegolmInboundSession *self,
	guint32                    index,
	GError                     **error
){
	MatrixMegolmInboundSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_INBOUND_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_MEGOLM_INBOUND_SESSION_GET_CLASS(self);
	if (klass->export_at == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement export_at()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->export_at(self, index, error);
}

/**
 * matrix_megolm_inbound_session_pickle:
 * @self: a #MatrixMegolmInboundSession
 * @pickle_key: 32-byte key that encrypts the pickle at rest
 * @error: return location for a #GError
 *
 * Serialises and encrypts the session for storage.
 *
 * Returns: (transfer full) (nullable): the encrypted pickle; free with matrix_secure_free_string()
 */
gchar *
matrix_megolm_inbound_session_pickle(
	MatrixMegolmInboundSession *self,
	GBytes                     *pickle_key,
	GError                     **error
){
	MatrixMegolmInboundSessionClass *klass;

	g_return_val_if_fail(MATRIX_IS_MEGOLM_INBOUND_SESSION(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (pickle_key == NULL || g_bytes_get_size(pickle_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_MEGOLM_INBOUND_SESSION_GET_CLASS(self);
	if (klass->pickle == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement pickle()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->pickle(self, pickle_key, error);
}
