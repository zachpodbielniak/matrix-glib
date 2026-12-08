/* matrix-crypto-provider.h - crypto primitive provider interface
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MATRIX_CRYPTO_PROVIDER_H
#define MATRIX_CRYPTO_PROVIDER_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "core/matrix-types.h"
#include "crypto/matrix-secure-channel.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_CRYPTO_PROVIDER (matrix_crypto_provider_get_type ())

G_DECLARE_INTERFACE(MatrixCryptoProvider, matrix_crypto_provider, MATRIX, CRYPTO_PROVIDER, GObject)

/**
 * MatrixCryptoProviderInterface:
 * @parent_iface: the parent interface
 * @get_name: implements matrix_crypto_provider_get_name()
 * @create_account: implements matrix_crypto_provider_create_account()
 * @unpickle_account: implements matrix_crypto_provider_unpickle_account()
 * @unpickle_olm_session: implements matrix_crypto_provider_unpickle_olm_session()
 * @create_megolm_session: implements matrix_crypto_provider_create_megolm_session()
 * @unpickle_megolm_session: implements matrix_crypto_provider_unpickle_megolm_session()
 * @create_megolm_inbound_session: implements matrix_crypto_provider_create_megolm_inbound_session()
 * @import_megolm_inbound_session: implements matrix_crypto_provider_import_megolm_inbound_session()
 * @unpickle_megolm_inbound_session: implements matrix_crypto_provider_unpickle_megolm_inbound_session()
 * @create_sas: implements matrix_crypto_provider_create_sas()
 * @create_pk_decryption: implements matrix_crypto_provider_create_pk_decryption()
 * @pk_encrypt: implements matrix_crypto_provider_pk_encrypt()
 * @ed25519_verify: implements matrix_crypto_provider_ed25519_verify()
 * @ed25519_public_key: implements matrix_crypto_provider_ed25519_public_key()
 * @ed25519_sign: implements matrix_crypto_provider_ed25519_sign()
 * @account_from_dehydrated_device: implements matrix_crypto_provider_account_from_dehydrated_device()
 * @create_secure_channel: implements matrix_crypto_provider_create_secure_channel()
 *
 * Supplies the Olm/Megolm/SAS/PK primitives matrix-glib's E2EE layer is built on.  Everything above this interface (device tracking, key sharing, trust, verification flows) is provider-independent, so an audited implementation (vodozemac, #MatrixCryptoVodozemac) and a future native C one are interchangeable.
 */
struct _MatrixCryptoProviderInterface
{
	GTypeInterface parent_iface;

	const gchar *(*get_name)(MatrixCryptoProvider *self);
	MatrixOlmAccount *(*create_account)(MatrixCryptoProvider *self, GError **error);
	MatrixOlmAccount *(*unpickle_account)(MatrixCryptoProvider *self, const gchar *pickle, GBytes *pickle_key, GError **error);
	MatrixOlmSession *(*unpickle_olm_session)(MatrixCryptoProvider *self, const gchar *pickle, GBytes *pickle_key, GError **error);
	MatrixMegolmSession *(*create_megolm_session)(MatrixCryptoProvider *self, GError **error);
	MatrixMegolmSession *(*unpickle_megolm_session)(MatrixCryptoProvider *self, const gchar *pickle, GBytes *pickle_key, GError **error);
	MatrixMegolmInboundSession *(*create_megolm_inbound_session)(MatrixCryptoProvider *self, const gchar *session_key, GError **error);
	MatrixMegolmInboundSession *(*import_megolm_inbound_session)(MatrixCryptoProvider *self, const gchar *exported_key, GError **error);
	MatrixMegolmInboundSession *(*unpickle_megolm_inbound_session)(MatrixCryptoProvider *self, const gchar *pickle, GBytes *pickle_key, GError **error);
	MatrixSas *(*create_sas)(MatrixCryptoProvider *self, GError **error);
	MatrixPkDecryption *(*create_pk_decryption)(MatrixCryptoProvider *self, GBytes *secret_key, GError **error);
	gboolean (*pk_encrypt)(MatrixCryptoProvider *self, const gchar *public_key, GBytes *plaintext, gchar **ciphertext, gchar **mac, gchar **ephemeral, GError **error);
	gboolean (*ed25519_verify)(MatrixCryptoProvider *self, const gchar *public_key, GBytes *message, const gchar *signature, GError **error);
	gchar *(*ed25519_public_key)(MatrixCryptoProvider *self, GBytes *seed, GError **error);
	gchar *(*ed25519_sign)(MatrixCryptoProvider *self, GBytes *seed, GBytes *message, GError **error);
	MatrixOlmAccount *(*account_from_dehydrated_device)(MatrixCryptoProvider *self, const gchar *ciphertext, const gchar *nonce, GBytes *key, GError **error);
	MatrixSecureChannel *(*create_secure_channel)(MatrixCryptoProvider *self, MatrixSecureChannelRole role, GError **error);
};

const gchar *
matrix_crypto_provider_get_name(
	MatrixCryptoProvider *self
);

MatrixOlmAccount *
matrix_crypto_provider_create_account(
	MatrixCryptoProvider *self,
	GError               **error
);

MatrixOlmAccount *
matrix_crypto_provider_unpickle_account(
	MatrixCryptoProvider *self,
	const gchar          *pickle,
	GBytes               *pickle_key,
	GError               **error
);

MatrixOlmSession *
matrix_crypto_provider_unpickle_olm_session(
	MatrixCryptoProvider *self,
	const gchar          *pickle,
	GBytes               *pickle_key,
	GError               **error
);

MatrixMegolmSession *
matrix_crypto_provider_create_megolm_session(
	MatrixCryptoProvider *self,
	GError               **error
);

MatrixMegolmSession *
matrix_crypto_provider_unpickle_megolm_session(
	MatrixCryptoProvider *self,
	const gchar          *pickle,
	GBytes               *pickle_key,
	GError               **error
);

MatrixMegolmInboundSession *
matrix_crypto_provider_create_megolm_inbound_session(
	MatrixCryptoProvider *self,
	const gchar          *session_key,
	GError               **error
);

MatrixMegolmInboundSession *
matrix_crypto_provider_import_megolm_inbound_session(
	MatrixCryptoProvider *self,
	const gchar          *exported_key,
	GError               **error
);

MatrixMegolmInboundSession *
matrix_crypto_provider_unpickle_megolm_inbound_session(
	MatrixCryptoProvider *self,
	const gchar          *pickle,
	GBytes               *pickle_key,
	GError               **error
);

MatrixSas *
matrix_crypto_provider_create_sas(
	MatrixCryptoProvider *self,
	GError               **error
);

MatrixPkDecryption *
matrix_crypto_provider_create_pk_decryption(
	MatrixCryptoProvider *self,
	GBytes               *secret_key,
	GError               **error
);

gboolean
matrix_crypto_provider_pk_encrypt(
	MatrixCryptoProvider *self,
	const gchar          *public_key,
	GBytes               *plaintext,
	gchar                **ciphertext,
	gchar                **mac,
	gchar                **ephemeral,
	GError               **error
);

gboolean
matrix_crypto_provider_ed25519_verify(
	MatrixCryptoProvider *self,
	const gchar          *public_key,
	GBytes               *message,
	const gchar          *signature,
	GError               **error
);

gchar *
matrix_crypto_provider_ed25519_public_key(
	MatrixCryptoProvider *self,
	GBytes               *seed,
	GError               **error
);

gchar *
matrix_crypto_provider_ed25519_sign(
	MatrixCryptoProvider *self,
	GBytes               *seed,
	GBytes               *message,
	GError               **error
);

MatrixOlmAccount *
matrix_crypto_provider_account_from_dehydrated_device(
	MatrixCryptoProvider *self,
	const gchar          *ciphertext,
	const gchar          *nonce,
	GBytes               *key,
	GError               **error
);

MatrixSecureChannel *
matrix_crypto_provider_create_secure_channel(
	MatrixCryptoProvider    *self,
	MatrixSecureChannelRole  role,
	GError                 **error
);

G_END_DECLS

#endif /* MATRIX_CRYPTO_PROVIDER_H */
