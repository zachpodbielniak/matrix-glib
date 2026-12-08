/* matrix-crypto-native.c - opt-in native C MatrixCryptoProvider (unaudited)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The second implementation of MatrixCryptoProvider: Olm, Megolm, SAS, PK
 * and Ed25519 written in C over OpenSSL libcrypto, interoperable on the
 * wire with vodozemac (the default provider) and checked against it by
 * tests/test-crypto-native.c.  It is always built and never selected
 * implicitly: a caller must pass matrix_crypto_native_new() to
 * matrix_crypto_machine_new() (or use it directly).  It has not been
 * audited; see docs/e2ee/native-provider.org before using it.
 *
 * Not provided (fails with MATRIX_ERROR_NOT_SUPPORTED): MSC3814
 * dehydrated-device pickles (vodozemac's own format) and the MSC4388
 * secure channel.  Pickles are this provider's own AES-256-GCM format
 * and cannot be read by vodozemac (nor the other way round).
 */

#include "crypto/native/matrix-crypto-native-private.h"

#include <string.h>

/**
 * MatrixCryptoNative:
 *
 * An opt-in, unaudited #MatrixCryptoProvider in native C over OpenSSL, wire-compatible with the default vodozemac provider.  Stateless; select it explicitly with matrix_crypto_native_new(); nothing ever switches to it on its own.
 */
struct _MatrixCryptoNative
{
	GObject parent_instance;
};

static void matrix_crypto_native_provider_init(MatrixCryptoProviderInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixCryptoNative, matrix_crypto_native, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_CRYPTO_PROVIDER, matrix_crypto_native_provider_init))

static const gchar *
native_get_name(
	MatrixCryptoProvider *provider
){
	(void)provider;
	return "native";
}

static MatrixOlmAccount *
native_create_account(
	MatrixCryptoProvider  *provider,
	GError               **error
){
	(void)provider;
	return mn_account_new(error);
}

static MatrixOlmAccount *
native_unpickle_account(
	MatrixCryptoProvider  *provider,
	const gchar           *pickle,
	GBytes                *pickle_key,
	GError               **error
){
	(void)provider;
	return mn_account_unpickle(pickle, pickle_key, error);
}

static MatrixOlmSession *
native_unpickle_olm_session(
	MatrixCryptoProvider  *provider,
	const gchar           *pickle,
	GBytes                *pickle_key,
	GError               **error
){
	(void)provider;
	return mn_session_unpickle(pickle, pickle_key, error);
}

static MatrixMegolmSession *
native_create_megolm_session(
	MatrixCryptoProvider  *provider,
	GError               **error
){
	(void)provider;
	return mn_megolm_new(error);
}

static MatrixMegolmSession *
native_unpickle_megolm_session(
	MatrixCryptoProvider  *provider,
	const gchar           *pickle,
	GBytes                *pickle_key,
	GError               **error
){
	(void)provider;
	return mn_megolm_unpickle(pickle, pickle_key, error);
}

static MatrixMegolmInboundSession *
native_create_megolm_inbound_session(
	MatrixCryptoProvider  *provider,
	const gchar           *session_key,
	GError               **error
){
	(void)provider;
	return mn_inbound_new(session_key, FALSE, error);
}

static MatrixMegolmInboundSession *
native_import_megolm_inbound_session(
	MatrixCryptoProvider  *provider,
	const gchar           *exported_key,
	GError               **error
){
	(void)provider;
	return mn_inbound_new(exported_key, TRUE, error);
}

static MatrixMegolmInboundSession *
native_unpickle_megolm_inbound_session(
	MatrixCryptoProvider  *provider,
	const gchar           *pickle,
	GBytes                *pickle_key,
	GError               **error
){
	(void)provider;
	return mn_inbound_unpickle(pickle, pickle_key, error);
}

static MatrixSas *
native_create_sas(
	MatrixCryptoProvider  *provider,
	GError               **error
){
	(void)provider;
	return mn_sas_new(error);
}

static MatrixPkDecryption *
native_create_pk_decryption(
	MatrixCryptoProvider  *provider,
	GBytes                *secret_key,
	GError               **error
){
	(void)provider;
	return mn_pk_decryption_new(secret_key, error);
}

static gboolean
native_pk_encrypt(
	MatrixCryptoProvider  *provider,
	const gchar           *public_key,
	GBytes                *plaintext,
	gchar                **ciphertext,
	gchar                **mac,
	gchar                **ephemeral,
	GError               **error
){
	(void)provider;
	return mn_pk_encrypt(public_key, plaintext, ciphertext, mac, ephemeral, error);
}

static gboolean
native_ed25519_verify(
	MatrixCryptoProvider  *provider,
	const gchar           *public_key,
	GBytes                *message,
	const gchar           *signature,
	GError               **error
){
	guint8 pub[MN_KEY_LEN];
	guint8 *sig;
	gsize sig_len;
	gconstpointer data;
	gsize len;
	gboolean ok;

	(void)provider;
	if (!mn_b64_key(public_key, pub, error))
		return FALSE;
	sig = mn_b64_decode(signature, MN_SIG_LEN, &sig_len, NULL);
	if (sig == NULL || sig_len != MN_SIG_LEN)
	{
		g_free(sig);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed Ed25519 signature");
		return FALSE;
	}
	data = g_bytes_get_data(message, &len);
	ok = mn_ed_verify(pub, data, len, sig, error);
	g_free(sig);
	return ok;
}

static gchar *
native_ed25519_public_key(
	MatrixCryptoProvider  *provider,
	GBytes                *seed,
	GError               **error
){
	MnEdKey key;
	gchar *out;

	(void)provider;
	if (!mn_ed_from_seed(&key, g_bytes_get_data(seed, NULL), error))
		return NULL;
	out = mn_b64_encode(key.pub, MN_KEY_LEN);
	mn_wipe(&key, sizeof(key));
	return out;
}

static gchar *
native_ed25519_sign(
	MatrixCryptoProvider  *provider,
	GBytes                *seed,
	GBytes                *message,
	GError               **error
){
	guint8 sig[MN_SIG_LEN];
	gconstpointer data;
	gsize len;

	(void)provider;
	data = g_bytes_get_data(message, &len);
	if (!mn_ed_sign(g_bytes_get_data(seed, NULL), data, len, sig, error))
		return NULL;
	return mn_b64_encode(sig, sizeof(sig));
}

static void
matrix_crypto_native_provider_init(
	MatrixCryptoProviderInterface *iface
){
	iface->get_name = native_get_name;
	iface->create_account = native_create_account;
	iface->unpickle_account = native_unpickle_account;
	iface->unpickle_olm_session = native_unpickle_olm_session;
	iface->create_megolm_session = native_create_megolm_session;
	iface->unpickle_megolm_session = native_unpickle_megolm_session;
	iface->create_megolm_inbound_session = native_create_megolm_inbound_session;
	iface->import_megolm_inbound_session = native_import_megolm_inbound_session;
	iface->unpickle_megolm_inbound_session = native_unpickle_megolm_inbound_session;
	iface->create_sas = native_create_sas;
	iface->create_pk_decryption = native_create_pk_decryption;
	iface->pk_encrypt = native_pk_encrypt;
	iface->ed25519_verify = native_ed25519_verify;
	iface->ed25519_public_key = native_ed25519_public_key;
	iface->ed25519_sign = native_ed25519_sign;
	/* account_from_dehydrated_device, create_secure_channel: not
	 * provided; the wrappers report MATRIX_ERROR_NOT_SUPPORTED. */
}

static void
matrix_crypto_native_class_init(
	MatrixCryptoNativeClass *klass
){
	(void)klass;
}

static void
matrix_crypto_native_init(
	MatrixCryptoNative *self
){
	(void)self;
}

/**
 * matrix_crypto_native_new:
 *
 * Creates the native C provider.  It is opt-in and unaudited: the default stays vodozemac (matrix_crypto_provider_get_default()), and this provider is used only where a caller passes it explicitly.
 *
 * Returns: (transfer full): a new #MatrixCryptoNative
 */
MatrixCryptoNative *
matrix_crypto_native_new(void)
{
	return g_object_new(MATRIX_TYPE_CRYPTO_NATIVE, NULL);
}
