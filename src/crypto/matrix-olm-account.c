/* matrix-olm-account.c - abstract Olm device account
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "matrix-glib.h"

/**
 * MatrixOlmAccount:
 *
 * An Olm account: a device's long-term Ed25519/Curve25519 identity keys plus its one-time and fallback keys.  Abstract; a #MatrixCryptoProvider creates concrete instances.  The account holds private keys: persist it only via matrix_olm_account_pickle() with a key from the secret store.
 */

G_DEFINE_ABSTRACT_TYPE(MatrixOlmAccount, matrix_olm_account, G_TYPE_OBJECT)

static void
matrix_olm_account_class_init(
	MatrixOlmAccountClass *klass
){
	(void)klass;
}

static void
matrix_olm_account_init(
	MatrixOlmAccount *self
){
	(void)self;
}

/**
 * matrix_olm_account_get_ed25519_key:
 * @self: a #MatrixOlmAccount
 *
 * Gets the device's Ed25519 signing key.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 Ed25519 identity (fingerprint) key
 */
gchar *
matrix_olm_account_get_ed25519_key(
	MatrixOlmAccount *self
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->get_ed25519_key == NULL)
	{
		g_critical("%s does not implement get_ed25519_key()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_ed25519_key(self);
}

/**
 * matrix_olm_account_get_curve25519_key:
 * @self: a #MatrixOlmAccount
 *
 * Gets the device's Curve25519 identity key.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 Curve25519 identity key
 */
gchar *
matrix_olm_account_get_curve25519_key(
	MatrixOlmAccount *self
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->get_curve25519_key == NULL)
	{
		g_critical("%s does not implement get_curve25519_key()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_curve25519_key(self);
}

/**
 * matrix_olm_account_sign:
 * @self: a #MatrixOlmAccount
 * @message: the canonical JSON (or other text) to sign
 * @error: return location for a #GError
 *
 * Signs @message with the device's Ed25519 key.  Callers sign canonical JSON with `signatures` and `unsigned` removed.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 Ed25519 signature
 */
gchar *
matrix_olm_account_sign(
	MatrixOlmAccount *self,
	const gchar      *message,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (message == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "message must not be NULL");
		return NULL;
	}

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->sign == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement sign()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->sign(self, message, error);
}

/**
 * matrix_olm_account_get_max_one_time_keys:
 * @self: a #MatrixOlmAccount
 *
 * Gets how many one-time keys the account can hold.
 *
 * Returns: the maximum number of one-time keys the account stores
 */
gsize
matrix_olm_account_get_max_one_time_keys(
	MatrixOlmAccount *self
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), 0);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->get_max_one_time_keys == NULL)
	{
		g_critical("%s does not implement get_max_one_time_keys()", G_OBJECT_TYPE_NAME(self));
		return 0;
	}
	return klass->get_max_one_time_keys(self);
}

/**
 * matrix_olm_account_generate_one_time_keys:
 * @self: a #MatrixOlmAccount
 * @count: number of keys to generate
 * @error: return location for a #GError
 *
 * Generates @count new one-time keys (at most matrix_olm_account_get_max_one_time_keys()).
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_olm_account_generate_one_time_keys(
	MatrixOlmAccount *self,
	guint            count,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->generate_one_time_keys == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement generate_one_time_keys()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->generate_one_time_keys(self, count, error);
}

/**
 * matrix_olm_account_get_one_time_keys:
 * @self: a #MatrixOlmAccount
 * @error: return location for a #GError
 *
 * Gets the one-time keys not yet marked as published.
 *
 * Returns: (transfer full) (element-type utf8 utf8) (nullable): key id to unpadded base64 Curve25519 key
 */
GHashTable *
matrix_olm_account_get_one_time_keys(
	MatrixOlmAccount *self,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->get_one_time_keys == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement get_one_time_keys()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_one_time_keys(self, error);
}

/**
 * matrix_olm_account_generate_fallback_key:
 * @self: a #MatrixOlmAccount
 * @error: return location for a #GError
 *
 * Generates a new fallback key, keeping the previous one until it is forgotten (messages may still arrive for it).
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_olm_account_generate_fallback_key(
	MatrixOlmAccount *self,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->generate_fallback_key == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement generate_fallback_key()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->generate_fallback_key(self, error);
}

/**
 * matrix_olm_account_get_fallback_key:
 * @self: a #MatrixOlmAccount
 * @error: return location for a #GError
 *
 * Gets the unpublished fallback key, if any.
 *
 * Returns: (transfer full) (element-type utf8 utf8) (nullable): key id to unpadded base64 Curve25519 key
 */
GHashTable *
matrix_olm_account_get_fallback_key(
	MatrixOlmAccount *self,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->get_fallback_key == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement get_fallback_key()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_fallback_key(self, error);
}

/**
 * matrix_olm_account_forget_fallback_key:
 * @self: a #MatrixOlmAccount
 * @error: return location for a #GError
 *
 * Forgets the previous fallback key once no more pre-key messages can use it.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_olm_account_forget_fallback_key(
	MatrixOlmAccount *self,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->forget_fallback_key == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement forget_fallback_key()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->forget_fallback_key(self, error);
}

/**
 * matrix_olm_account_mark_keys_as_published:
 * @self: a #MatrixOlmAccount
 * @error: return location for a #GError
 *
 * Marks current one-time and fallback keys as uploaded.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_olm_account_mark_keys_as_published(
	MatrixOlmAccount *self,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->mark_keys_as_published == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement mark_keys_as_published()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->mark_keys_as_published(self, error);
}

/**
 * matrix_olm_account_pickle:
 * @self: a #MatrixOlmAccount
 * @pickle_key: 32-byte key that encrypts the pickle at rest
 * @error: return location for a #GError
 *
 * Serialises and encrypts the account for storage.
 *
 * Returns: (transfer full) (nullable): the encrypted pickle; free with matrix_secure_free_string()
 */
gchar *
matrix_olm_account_pickle(
	MatrixOlmAccount *self,
	GBytes           *pickle_key,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (pickle_key == NULL || g_bytes_get_size(pickle_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->pickle == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement pickle()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->pickle(self, pickle_key, error);
}

/**
 * matrix_olm_account_create_outbound_session:
 * @self: a #MatrixOlmAccount
 * @identity_key: their Curve25519 identity key
 * @one_time_key: a one-time or fallback key claimed from their device, whose signature the caller has already verified
 * @error: return location for a #GError
 *
 * Starts an Olm session to another device.
 *
 * Returns: (transfer full) (nullable): a new #MatrixOlmSession
 */
MatrixOlmSession *
matrix_olm_account_create_outbound_session(
	MatrixOlmAccount *self,
	const gchar      *identity_key,
	const gchar      *one_time_key,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (identity_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "identity_key must not be NULL");
		return NULL;
	}
	if (one_time_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "one_time_key must not be NULL");
		return NULL;
	}

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->create_outbound_session == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement create_outbound_session()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->create_outbound_session(self, identity_key, one_time_key, error);
}

/**
 * matrix_olm_account_create_inbound_session:
 * @self: a #MatrixOlmAccount
 * @identity_key: the sender's Curve25519 identity key
 * @prekey_message: the type-0 Olm message body
 * @plaintext: (out) (transfer full): the decrypted first message (wipe-on-free)
 * @error: return location for a #GError
 *
 * Creates a session from a received pre-key message.  The used one-time key is consumed: persist the account afterwards.
 *
 * Returns: (transfer full) (nullable): a new #MatrixOlmSession
 */
MatrixOlmSession *
matrix_olm_account_create_inbound_session(
	MatrixOlmAccount *self,
	const gchar      *identity_key,
	const gchar      *prekey_message,
	GBytes           **plaintext,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	g_return_val_if_fail(plaintext != NULL, NULL);
	if (identity_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "identity_key must not be NULL");
		return NULL;
	}
	if (prekey_message == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "prekey_message must not be NULL");
		return NULL;
	}

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->create_inbound_session == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement create_inbound_session()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->create_inbound_session(self, identity_key, prekey_message, plaintext, error);
}

/**
 * matrix_olm_account_to_dehydrated_device:
 * @self: a #MatrixOlmAccount with no Olm sessions (a fresh account)
 * @key: the 32-byte dehydration key (the `org.matrix.msc3814` secret)
 * @nonce: (out) (transfer full): the unpadded base64 nonce
 * @error: return location for a #GError
 *
 * Encrypts the account as an MSC3814 dehydrated device (`device_pickle` of the `org.matrix.msc3814.v2` algorithm).  The account's one-time and fallback private keys travel inside, so upload their public halves with the device.  Providers that cannot produce this format fail with %MATRIX_ERROR_NOT_SUPPORTED.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 ciphertext
 */
gchar *
matrix_olm_account_to_dehydrated_device(
	MatrixOlmAccount *self,
	GBytes           *key,
	gchar            **nonce,
	GError           **error
){
	MatrixOlmAccountClass *klass;

	g_return_val_if_fail(MATRIX_IS_OLM_ACCOUNT(self), NULL);
	g_return_val_if_fail(nonce != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (key == NULL || g_bytes_get_size(key) != MATRIX_PICKLE_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "the dehydration key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_OLM_ACCOUNT_GET_CLASS(self);
	if (klass->to_dehydrated_device == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement to_dehydrated_device()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->to_dehydrated_device(self, key, nonce, error);
}
