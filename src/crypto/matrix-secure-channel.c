/* matrix-secure-channel.c - abstract HPKE secure channel (MSC4388)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Public wrappers validate their arguments (programmer errors through
 * g_return_val_if_fail, data through GError) and dispatch to the
 * provider's subclass.  Messages are bounded here so no provider ever
 * sees an oversized attacker-supplied string.
 */
#include "matrix-glib.h"

#include <string.h>

/* Largest base64 message accepted: the rendezvous payload limit is 4096
 * bytes, so anything near this is already hostile. */
#define MATRIX_SECURE_CHANNEL_MAX_MESSAGE (16 * 1024)

/**
 * MatrixSecureChannel:
 *
 * One side of the MSC4388 secure channel (HPKE, info "MATRIX_QR_CODE_LOGIN") used by sign in with QR.  See #MatrixSecureChannelClass for the call order.
 */

G_DEFINE_ABSTRACT_TYPE(MatrixSecureChannel, matrix_secure_channel, G_TYPE_OBJECT)

/**
 * matrix_secure_channel_role_get_type:
 *
 * Registers #MatrixSecureChannelRole.
 *
 * Returns: the #GType of #MatrixSecureChannelRole
 */
GType
matrix_secure_channel_role_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_SECURE_CHANNEL_ROLE_GENERATOR, "MATRIX_SECURE_CHANNEL_ROLE_GENERATOR", "generator" },
		{ MATRIX_SECURE_CHANNEL_ROLE_SCANNER, "MATRIX_SECURE_CHANNEL_ROLE_SCANNER", "scanner" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixSecureChannelRole"),
		                                                   values));
	return (GType)type_id;
}

static void
matrix_secure_channel_class_init(
	MatrixSecureChannelClass *klass
){
	(void)klass;
}

static void
matrix_secure_channel_init(
	MatrixSecureChannel *self
){
	(void)self;
}

/* Validates a received message string (untrusted). */
static gboolean
check_message(
	const gchar  *message,
	GError      **error
){
	if (message == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "message must not be NULL");
		return FALSE;
	}
	if (strnlen(message, MATRIX_SECURE_CHANNEL_MAX_MESSAGE + 1) > MATRIX_SECURE_CHANNEL_MAX_MESSAGE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "secure channel message is too large");
		return FALSE;
	}
	return TRUE;
}

/* Validates a plaintext to seal. */
static gboolean
check_plaintext(
	GBytes   *plaintext,
	GError  **error
){
	if (plaintext == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "plaintext must not be NULL");
		return FALSE;
	}
	if (g_bytes_get_size(plaintext) > MATRIX_SECURE_CHANNEL_MAX_MESSAGE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "plaintext is too large");
		return FALSE;
	}
	return TRUE;
}

/* The standard "provider did not implement it" error. */
static void
not_supported(
	MatrixSecureChannel  *self,
	const gchar          *what,
	GError              **error
){
	g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "%s does not implement %s()",
	            G_OBJECT_TYPE_NAME(self), what);
}

/**
 * matrix_secure_channel_get_role:
 * @self: a #MatrixSecureChannel
 *
 * Gets which side of the channel this is.
 *
 * Returns: the role the channel was created with
 */
MatrixSecureChannelRole
matrix_secure_channel_get_role(
	MatrixSecureChannel *self
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), MATRIX_SECURE_CHANNEL_ROLE_GENERATOR);

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->get_role == NULL)
	{
		g_critical("%s does not implement get_role()", G_OBJECT_TYPE_NAME(self));
		return MATRIX_SECURE_CHANNEL_ROLE_GENERATOR;
	}
	return klass->get_role(self);
}

/**
 * matrix_secure_channel_get_public_key:
 * @self: a #MatrixSecureChannel
 * @error: return location for a #GError
 *
 * Gets our ephemeral Curve25519 public key: for a generator at any time (it goes into the QR code), for a scanner once the channel is established.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 public key
 */
gchar *
matrix_secure_channel_get_public_key(
	MatrixSecureChannel *self,
	GError             **error
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->get_public_key == NULL)
	{
		not_supported(self, "get_public_key", error);
		return NULL;
	}
	return klass->get_public_key(self, error);
}

/**
 * matrix_secure_channel_initiate:
 * @self: a scanner #MatrixSecureChannel
 * @their_public_key: the generator's unpadded base64 Curve25519 key (from the QR code)
 * @plaintext: the first plaintext ("MATRIX_QR_CODE_LOGIN_INITIATE")
 * @aad: (nullable): additional authenticated data
 * @error: return location for a #GError
 *
 * Scanner step 1: encapsulates to the generator's key and seals @plaintext.
 *
 * Returns: (transfer full) (nullable): the initial message (unpadded base64 of enc || ciphertext)
 */
gchar *
matrix_secure_channel_initiate(
	MatrixSecureChannel *self,
	const gchar         *their_public_key,
	GBytes              *plaintext,
	GBytes              *aad,
	GError             **error
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (their_public_key == NULL || strlen(their_public_key) != 43)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "their_public_key is not a Curve25519 key");
		return NULL;
	}
	if (!check_plaintext(plaintext, error))
		return NULL;

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->initiate == NULL)
	{
		not_supported(self, "initiate", error);
		return NULL;
	}
	return klass->initiate(self, their_public_key, plaintext, aad, error);
}

/**
 * matrix_secure_channel_accept:
 * @self: a generator #MatrixSecureChannel
 * @message: the scanner's initial message
 * @aad: (nullable): additional authenticated data
 * @error: return location for a #GError
 *
 * Generator step 1: decapsulates and opens the scanner's initial message.  The caller must check the plaintext is exactly "MATRIX_QR_CODE_LOGIN_INITIATE".
 *
 * Returns: (transfer full) (nullable): the plaintext (wipe-on-free)
 */
GBytes *
matrix_secure_channel_accept(
	MatrixSecureChannel *self,
	const gchar         *message,
	GBytes              *aad,
	GError             **error
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!check_message(message, error))
		return NULL;

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->accept == NULL)
	{
		not_supported(self, "accept", error);
		return NULL;
	}
	return klass->accept(self, message, aad, error);
}

/**
 * matrix_secure_channel_respond:
 * @self: a generator #MatrixSecureChannel
 * @plaintext: the response plaintext ("MATRIX_QR_CODE_LOGIN_OK")
 * @aad: (nullable): additional authenticated data
 * @error: return location for a #GError
 *
 * Generator step 2: seals the initial response, establishing the channel.
 *
 * Returns: (transfer full) (nullable): the response message (unpadded base64 of nonce || ciphertext)
 */
gchar *
matrix_secure_channel_respond(
	MatrixSecureChannel *self,
	GBytes              *plaintext,
	GBytes              *aad,
	GError             **error
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!check_plaintext(plaintext, error))
		return NULL;

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->respond == NULL)
	{
		not_supported(self, "respond", error);
		return NULL;
	}
	return klass->respond(self, plaintext, aad, error);
}

/**
 * matrix_secure_channel_finish:
 * @self: a scanner #MatrixSecureChannel
 * @message: the generator's response message
 * @aad: (nullable): additional authenticated data
 * @error: return location for a #GError
 *
 * Scanner step 2: opens the generator's response, establishing the channel.  The caller must check the plaintext is exactly "MATRIX_QR_CODE_LOGIN_OK".
 *
 * Returns: (transfer full) (nullable): the plaintext (wipe-on-free)
 */
GBytes *
matrix_secure_channel_finish(
	MatrixSecureChannel *self,
	const gchar         *message,
	GBytes              *aad,
	GError             **error
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!check_message(message, error))
		return NULL;

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->finish == NULL)
	{
		not_supported(self, "finish", error);
		return NULL;
	}
	return klass->finish(self, message, aad, error);
}

/**
 * matrix_secure_channel_get_check_code:
 * @self: an established #MatrixSecureChannel
 * @code: (out caller-allocates) (array fixed-size=2): the raw check-code bytes
 * @error: return location for a #GError
 *
 * Gets the raw check code exported from the HPKE context: `Export("MATRIX_QR_CODE_LOGIN_CHECKCODE" || Gp || Sp, 2)`.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_secure_channel_get_check_code(
	MatrixSecureChannel *self,
	guint8              *code,
	GError             **error
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), FALSE);
	g_return_val_if_fail(code != NULL, FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->get_check_code == NULL)
	{
		not_supported(self, "get_check_code", error);
		return FALSE;
	}
	return klass->get_check_code(self, code, error);
}

/**
 * matrix_secure_channel_get_check_code_digits:
 * @self: an established #MatrixSecureChannel
 * @error: return location for a #GError
 *
 * Gets the two-digit check code the user compares, per MSC4388: `((b0 % 9) + 1) * 10 + (b1 % 10)`, always in 10..99.
 *
 * Returns: the check code, or 0 on error
 */
guint
matrix_secure_channel_get_check_code_digits(
	MatrixSecureChannel *self,
	GError             **error
){
	guint8 code[MATRIX_SECURE_CHANNEL_CHECK_CODE_LEN];

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), 0);
	g_return_val_if_fail(error == NULL || *error == NULL, 0);

	if (!matrix_secure_channel_get_check_code(self, code, error))
		return 0;
	return (guint)(((code[0] % 9) + 1) * 10 + (code[1] % 10));
}

/**
 * matrix_secure_channel_seal:
 * @self: an established #MatrixSecureChannel
 * @plaintext: the plaintext
 * @aad: (nullable): additional authenticated data
 * @error: return location for a #GError
 *
 * Encrypts a message for the other side.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 ciphertext
 */
gchar *
matrix_secure_channel_seal(
	MatrixSecureChannel *self,
	GBytes              *plaintext,
	GBytes              *aad,
	GError             **error
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!check_plaintext(plaintext, error))
		return NULL;

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->seal == NULL)
	{
		not_supported(self, "seal", error);
		return NULL;
	}
	return klass->seal(self, plaintext, aad, error);
}

/**
 * matrix_secure_channel_open:
 * @self: an established #MatrixSecureChannel
 * @message: an unpadded base64 ciphertext from the other side
 * @aad: (nullable): additional authenticated data
 * @error: return location for a #GError
 *
 * Decrypts a message from the other side.  Messages must be opened in the order they were sealed; a tampered, replayed or reordered message fails with %MATRIX_ERROR_CRYPTO.
 *
 * Returns: (transfer full) (nullable): the plaintext (wipe-on-free)
 */
GBytes *
matrix_secure_channel_open(
	MatrixSecureChannel *self,
	const gchar         *message,
	GBytes              *aad,
	GError             **error
){
	MatrixSecureChannelClass *klass;

	g_return_val_if_fail(MATRIX_IS_SECURE_CHANNEL(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!check_message(message, error))
		return NULL;

	klass = MATRIX_SECURE_CHANNEL_GET_CLASS(self);
	if (klass->open == NULL)
	{
		not_supported(self, "open", error);
		return NULL;
	}
	return klass->open(self, message, aad, error);
}
