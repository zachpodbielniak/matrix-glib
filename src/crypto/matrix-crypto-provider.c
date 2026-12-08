/* matrix-crypto-provider.c - crypto primitive provider interface
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#include "matrix-glib.h"

#include <string.h>

/**
 * MatrixCryptoProvider:
 *
 * Supplies the Olm/Megolm/SAS/PK primitives matrix-glib's E2EE layer is built on.  Everything above this interface (device tracking, key sharing, trust, verification flows) is provider-independent, so an audited implementation (vodozemac, #MatrixCryptoVodozemac) and a future native C one are interchangeable.
 */

G_DEFINE_INTERFACE(MatrixCryptoProvider, matrix_crypto_provider, G_TYPE_OBJECT)

static void
matrix_crypto_provider_default_init(
	MatrixCryptoProviderInterface *iface
){
	(void)iface;
}

/**
 * matrix_crypto_provider_get_name:
 * @self: a #MatrixCryptoProvider
 *
 * Gets the provider's name for logs and diagnostics.
 *
 * Returns: (transfer none): a short provider name, e.g. "vodozemac"
 */
const gchar *
matrix_crypto_provider_get_name(
	MatrixCryptoProvider *self
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->get_name == NULL)
	{
		g_critical("%s does not implement get_name()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->get_name(self);
}

/**
 * matrix_crypto_provider_create_account:
 * @self: a #MatrixCryptoProvider
 * @error: return location for a #GError
 *
 * Creates a new device account with fresh identity keys.
 *
 * Returns: (transfer full) (nullable): a new account
 */
MatrixOlmAccount *
matrix_crypto_provider_create_account(
	MatrixCryptoProvider *self,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->create_account == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement create_account()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->create_account(self, error);
}

/**
 * matrix_crypto_provider_unpickle_account:
 * @self: a #MatrixCryptoProvider
 * @pickle: a pickle from matrix_olm_account_pickle()
 * @pickle_key: 32-byte key that encrypts the pickle at rest
 * @error: return location for a #GError
 *
 * Restores an account from storage.
 *
 * Returns: (transfer full) (nullable): the account
 */
MatrixOlmAccount *
matrix_crypto_provider_unpickle_account(
	MatrixCryptoProvider *self,
	const gchar          *pickle,
	GBytes               *pickle_key,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (pickle == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle must not be NULL");
		return NULL;
	}
	if (pickle_key == NULL || g_bytes_get_size(pickle_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->unpickle_account == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement unpickle_account()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->unpickle_account(self, pickle, pickle_key, error);
}

/**
 * matrix_crypto_provider_unpickle_olm_session:
 * @self: a #MatrixCryptoProvider
 * @pickle: a pickle from matrix_olm_session_pickle()
 * @pickle_key: 32-byte key that encrypts the pickle at rest
 * @error: return location for a #GError
 *
 * Restores an Olm session from storage.
 *
 * Returns: (transfer full) (nullable): the session
 */
MatrixOlmSession *
matrix_crypto_provider_unpickle_olm_session(
	MatrixCryptoProvider *self,
	const gchar          *pickle,
	GBytes               *pickle_key,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (pickle == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle must not be NULL");
		return NULL;
	}
	if (pickle_key == NULL || g_bytes_get_size(pickle_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->unpickle_olm_session == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement unpickle_olm_session()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->unpickle_olm_session(self, pickle, pickle_key, error);
}

/**
 * matrix_crypto_provider_create_megolm_session:
 * @self: a #MatrixCryptoProvider
 * @error: return location for a #GError
 *
 * Creates a new outbound Megolm session.
 *
 * Returns: (transfer full) (nullable): a new outbound session
 */
MatrixMegolmSession *
matrix_crypto_provider_create_megolm_session(
	MatrixCryptoProvider *self,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->create_megolm_session == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement create_megolm_session()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->create_megolm_session(self, error);
}

/**
 * matrix_crypto_provider_unpickle_megolm_session:
 * @self: a #MatrixCryptoProvider
 * @pickle: a pickle from matrix_megolm_session_pickle()
 * @pickle_key: 32-byte key that encrypts the pickle at rest
 * @error: return location for a #GError
 *
 * Restores an outbound Megolm session from storage.
 *
 * Returns: (transfer full) (nullable): the session
 */
MatrixMegolmSession *
matrix_crypto_provider_unpickle_megolm_session(
	MatrixCryptoProvider *self,
	const gchar          *pickle,
	GBytes               *pickle_key,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (pickle == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle must not be NULL");
		return NULL;
	}
	if (pickle_key == NULL || g_bytes_get_size(pickle_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->unpickle_megolm_session == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement unpickle_megolm_session()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->unpickle_megolm_session(self, pickle, pickle_key, error);
}

/**
 * matrix_crypto_provider_create_megolm_inbound_session:
 * @self: a #MatrixCryptoProvider
 * @session_key: the session_key from an Olm-encrypted m.room_key
 * @error: return location for a #GError
 *
 * Creates an inbound session from a signed session key.
 *
 * Returns: (transfer full) (nullable): a new inbound session
 */
MatrixMegolmInboundSession *
matrix_crypto_provider_create_megolm_inbound_session(
	MatrixCryptoProvider *self,
	const gchar          *session_key,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (session_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "session_key must not be NULL");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->create_megolm_inbound_session == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement create_megolm_inbound_session()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->create_megolm_inbound_session(self, session_key, error);
}

/**
 * matrix_crypto_provider_import_megolm_inbound_session:
 * @self: a #MatrixCryptoProvider
 * @exported_key: an exported key (forwarded or from backup); NOT signed, so the caller must apply its forwarded-key trust policy first
 * @error: return location for a #GError
 *
 * Imports an exported (unsigned) session key.
 *
 * Returns: (transfer full) (nullable): a new inbound session
 */
MatrixMegolmInboundSession *
matrix_crypto_provider_import_megolm_inbound_session(
	MatrixCryptoProvider *self,
	const gchar          *exported_key,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (exported_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "exported_key must not be NULL");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->import_megolm_inbound_session == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement import_megolm_inbound_session()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->import_megolm_inbound_session(self, exported_key, error);
}

/**
 * matrix_crypto_provider_unpickle_megolm_inbound_session:
 * @self: a #MatrixCryptoProvider
 * @pickle: a pickle from matrix_megolm_inbound_session_pickle()
 * @pickle_key: 32-byte key that encrypts the pickle at rest
 * @error: return location for a #GError
 *
 * Restores an inbound Megolm session from storage.
 *
 * Returns: (transfer full) (nullable): the session
 */
MatrixMegolmInboundSession *
matrix_crypto_provider_unpickle_megolm_inbound_session(
	MatrixCryptoProvider *self,
	const gchar          *pickle,
	GBytes               *pickle_key,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (pickle == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle must not be NULL");
		return NULL;
	}
	if (pickle_key == NULL || g_bytes_get_size(pickle_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "pickle_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->unpickle_megolm_inbound_session == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement unpickle_megolm_inbound_session()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->unpickle_megolm_inbound_session(self, pickle, pickle_key, error);
}

/**
 * matrix_crypto_provider_create_sas:
 * @self: a #MatrixCryptoProvider
 * @error: return location for a #GError
 *
 * Starts a SAS key agreement.
 *
 * Returns: (transfer full) (nullable): a new SAS
 */
MatrixSas *
matrix_crypto_provider_create_sas(
	MatrixCryptoProvider *self,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->create_sas == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement create_sas()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->create_sas(self, error);
}

/**
 * matrix_crypto_provider_create_pk_decryption:
 * @self: a #MatrixCryptoProvider
 * @secret_key: (nullable): a 32-byte secret key, or %NULL to generate one
 * @error: return location for a #GError
 *
 * Creates a backup decryption key.
 *
 * Returns: (transfer full) (nullable): the decryption object
 */
MatrixPkDecryption *
matrix_crypto_provider_create_pk_decryption(
	MatrixCryptoProvider *self,
	GBytes               *secret_key,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (secret_key != NULL && g_bytes_get_size(secret_key) != 32)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "secret_key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->create_pk_decryption == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement create_pk_decryption()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->create_pk_decryption(self, secret_key, error);
}

/**
 * matrix_crypto_provider_pk_encrypt:
 * @self: a #MatrixCryptoProvider
 * @public_key: the backup public key
 * @plaintext: the session data to back up
 * @ciphertext: (out) (transfer full): unpadded base64 ciphertext
 * @mac: (out) (transfer full): unpadded base64 MAC
 * @ephemeral: (out) (transfer full): unpadded base64 ephemeral key
 * @error: return location for a #GError
 *
 * Encrypts a session for server-side key backup.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_crypto_provider_pk_encrypt(
	MatrixCryptoProvider *self,
	const gchar          *public_key,
	GBytes               *plaintext,
	gchar                **ciphertext,
	gchar                **mac,
	gchar                **ephemeral,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	g_return_val_if_fail(ciphertext != NULL, FALSE);
	g_return_val_if_fail(mac != NULL, FALSE);
	g_return_val_if_fail(ephemeral != NULL, FALSE);
	if (public_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "public_key must not be NULL");
		return FALSE;
	}
	if (plaintext == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "plaintext must not be NULL");
		return FALSE;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->pk_encrypt == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement pk_encrypt()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->pk_encrypt(self, public_key, plaintext, ciphertext, mac, ephemeral, error);
}

/**
 * matrix_crypto_provider_ed25519_verify:
 * @self: a #MatrixCryptoProvider
 * @public_key: unpadded base64 Ed25519 public key
 * @message: the signed bytes (canonical JSON)
 * @signature: unpadded base64 signature
 * @error: return location for a #GError
 *
 * Verifies an Ed25519 signature with strict verification.  An invalid signature is reported as %MATRIX_ERROR_SIGNATURE.
 *
 * Returns: %TRUE if the signature is valid
 */
gboolean
matrix_crypto_provider_ed25519_verify(
	MatrixCryptoProvider *self,
	const gchar          *public_key,
	GBytes               *message,
	const gchar          *signature,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (public_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "public_key must not be NULL");
		return FALSE;
	}
	if (message == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "message must not be NULL");
		return FALSE;
	}
	if (signature == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "signature must not be NULL");
		return FALSE;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->ed25519_verify == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement ed25519_verify()", G_OBJECT_TYPE_NAME(self));
		return FALSE;
	}
	return klass->ed25519_verify(self, public_key, message, signature, error);
}

/* Both seed-based Ed25519 operations take exactly a 32-byte seed. */
static gboolean
check_seed(
	GBytes  *seed,
	GError **error
){
	if (seed == NULL || g_bytes_get_size(seed) != MATRIX_PICKLE_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "An Ed25519 seed must be exactly 32 bytes");
		return FALSE;
	}
	return TRUE;
}

/**
 * matrix_crypto_provider_ed25519_public_key:
 * @self: a #MatrixCryptoProvider
 * @seed: the 32-byte Ed25519 private key seed (a cross-signing key)
 * @error: return location for a #GError
 *
 * Derives the public key of an Ed25519 key given as its 32-byte seed,
 * the form in which cross-signing private keys are generated, stored and
 * shared (secret storage, secret sharing).
 *
 * Returns: (transfer full) (nullable): the unpadded base64 public key,
 *   or %NULL on error
 */
gchar *
matrix_crypto_provider_ed25519_public_key(
	MatrixCryptoProvider *self,
	GBytes               *seed,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!check_seed(seed, error))
		return NULL;

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->ed25519_public_key == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement ed25519_public_key()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->ed25519_public_key(self, seed, error);
}

/**
 * matrix_crypto_provider_ed25519_sign:
 * @self: a #MatrixCryptoProvider
 * @seed: the 32-byte Ed25519 private key seed
 * @message: the bytes to sign (canonical JSON)
 * @error: return location for a #GError
 *
 * Signs @message with the Ed25519 key whose seed is @seed.  This is the
 * cross-signing counterpart of matrix_olm_account_sign(); the seed is
 * only borrowed and never kept by the provider.
 *
 * Returns: (transfer full) (nullable): the unpadded base64 signature, or
 *   %NULL on error
 */
gchar *
matrix_crypto_provider_ed25519_sign(
	MatrixCryptoProvider *self,
	GBytes               *seed,
	GBytes               *message,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!check_seed(seed, error))
		return NULL;
	if (message == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "message must not be NULL");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->ed25519_sign == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement ed25519_sign()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->ed25519_sign(self, seed, message, error);
}

/**
 * matrix_crypto_provider_account_from_dehydrated_device:
 * @self: a #MatrixCryptoProvider
 * @ciphertext: the dehydrated device's `device_pickle`
 * @nonce: the dehydrated device's `nonce`
 * @key: the 32-byte dehydration key
 * @error: return location for a #GError
 *
 * Decrypts an MSC3814 dehydrated device (from the server, so untrusted) back into an account.  A wrong key or a tampered ciphertext fails with %MATRIX_ERROR_PICKLE.
 *
 * Returns: (transfer full) (nullable): the rehydrated account
 */
MatrixOlmAccount *
matrix_crypto_provider_account_from_dehydrated_device(
	MatrixCryptoProvider *self,
	const gchar          *ciphertext,
	const gchar          *nonce,
	GBytes               *key,
	GError               **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (ciphertext == NULL || nonce == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "ciphertext and nonce must not be NULL");
		return NULL;
	}
	if (strlen(ciphertext) > 1024 * 1024 || strlen(nonce) > 64)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "dehydrated device is too large");
		return NULL;
	}
	if (key == NULL || g_bytes_get_size(key) != MATRIX_PICKLE_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "the dehydration key must be exactly 32 bytes");
		return NULL;
	}

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->account_from_dehydrated_device == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement account_from_dehydrated_device()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->account_from_dehydrated_device(self, ciphertext, nonce, key, error);
}

/**
 * matrix_crypto_provider_create_secure_channel:
 * @self: a #MatrixCryptoProvider
 * @role: which side of the channel to create
 * @error: return location for a #GError
 *
 * Creates one side of an MSC4388 secure channel with a fresh ephemeral key.
 *
 * Returns: (transfer full) (nullable): a new #MatrixSecureChannel
 */
MatrixSecureChannel *
matrix_crypto_provider_create_secure_channel(
	MatrixCryptoProvider    *self,
	MatrixSecureChannelRole  role,
	GError                 **error
){
	MatrixCryptoProviderInterface *klass;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_PROVIDER(self), NULL);
	g_return_val_if_fail(role == MATRIX_SECURE_CHANNEL_ROLE_GENERATOR || role == MATRIX_SECURE_CHANNEL_ROLE_SCANNER,
	                     NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	klass = MATRIX_CRYPTO_PROVIDER_GET_IFACE(self);
	if (klass->create_secure_channel == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		            "%s does not implement create_secure_channel()", G_OBJECT_TYPE_NAME(self));
		return NULL;
	}
	return klass->create_secure_channel(self, role, error);
}
