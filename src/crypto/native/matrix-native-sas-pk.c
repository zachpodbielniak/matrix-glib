/* matrix-native-sas-pk.c - SAS and PK (key backup) in native C
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * SAS (m.sas.v1): X25519 between two ephemeral keys; the shared secret is
 * expanded with HKDF-SHA-256 (no salt) and the caller's info string into
 * six bytes for emoji (7 x 6 bits) and decimals (3 x 13 bits + 1000), or
 * into a 32-byte key for hkdf-hmac-sha256.v2 MACs (unpadded base64 of the
 * HMAC-SHA-256 of the input).  MACs are compared in constant time.
 *
 * PK (m.megolm_backup.v1.curve25519-aes-sha2, libolm's PkEncryption): an
 * ephemeral X25519 key; HKDF-SHA-256(salt 0x00, shared secret, info "")
 * -> AES-256 key || HMAC key || IV; AES-256-CBC/PKCS#7; the "MAC" is
 * HMAC-SHA-256(HMAC key, "") truncated to 8 bytes.  It authenticates
 * nothing (a libolm quirk the backup format keeps), which is why backup
 * trust is established from signatures, never from a successful decrypt.
 */

#include "crypto/native/matrix-crypto-native-private.h"

#include <string.h>

#define PK_MAX_CIPHERTEXT (16 * 1024 * 1024)

/* ── SAS ─────────────────────────────────────────────────────────────── */

#define MATRIX_TYPE_NATIVE_SAS (matrix_native_sas_get_type ())
G_DECLARE_FINAL_TYPE(MatrixNativeSas, matrix_native_sas, MATRIX, NATIVE_SAS, MatrixSas)

struct _MatrixNativeSas
{
	MatrixSas   parent_instance;
	MnCurveKey *key;
	guint8     *shared;     /* 32 bytes once established, else NULL */
};

G_DEFINE_FINAL_TYPE(MatrixNativeSas, matrix_native_sas, MATRIX_TYPE_SAS)

static gchar *
sas_get_public_key(
	MatrixSas *sas
){
	return mn_b64_encode(MATRIX_NATIVE_SAS(sas)->key->pub, MN_KEY_LEN);
}

static gboolean
sas_set_their_public_key(
	MatrixSas    *sas,
	const gchar  *public_key,
	GError      **error
){
	MatrixNativeSas *self;
	guint8 theirs[MN_KEY_LEN];
	guint8 *shared;

	self = MATRIX_NATIVE_SAS(sas);
	if (self->shared != NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "SAS is already established");
		return FALSE;
	}
	if (!mn_b64_key(public_key, theirs, error))
		return FALSE;
	shared = g_malloc(MN_KEY_LEN);
	if (!mn_x25519(self->key->secret, theirs, shared, error))
	{
		g_free(shared);
		return FALSE;
	}
	self->shared = shared;
	/* The ephemeral secret is not needed any more. */
	mn_wipe(self->key->secret, MN_KEY_LEN);
	return TRUE;
}

static gboolean
sas_is_established(
	MatrixSas *sas
){
	return MATRIX_NATIVE_SAS(sas)->shared != NULL;
}

static gboolean
sas_bytes(
	MatrixNativeSas  *self,
	const gchar      *info,
	guint8           *out,
	gsize             len,
	GError          **error
){
	if (self->shared == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "SAS is not established");
		return FALSE;
	}
	return mn_hkdf_sha256(NULL, 0, self->shared, MN_KEY_LEN, info, out, len, error);
}

static gboolean
sas_get_emoji_indices(
	MatrixSas    *sas,
	const gchar  *info,
	guint8       *indices,
	GError      **error
){
	guint8 b[6];
	guint64 num;
	guint i;

	if (!sas_bytes(MATRIX_NATIVE_SAS(sas), info, b, sizeof(b), error))
		return FALSE;
	num = 0;
	for (i = 0; i < 6; i++)
		num = (num << 8) | b[i];
	for (i = 0; i < 7; i++)
		indices[i] = (guint8)((num >> (42 - 6 * i)) & 63);
	return TRUE;
}

static gboolean
sas_get_decimals(
	MatrixSas    *sas,
	const gchar  *info,
	guint16      *decimals,
	GError      **error
){
	guint8 b[6];

	if (!sas_bytes(MATRIX_NATIVE_SAS(sas), info, b, sizeof(b), error))
		return FALSE;
	decimals[0] = (guint16)((((guint)b[0] << 5) | ((guint)b[1] >> 3)) + 1000);
	decimals[1] = (guint16)(((((guint)b[1] & 0x7) << 10) | ((guint)b[2] << 2) | ((guint)b[3] >> 6)) + 1000);
	decimals[2] = (guint16)(((((guint)b[3] & 0x3F) << 7) | ((guint)b[4] >> 1)) + 1000);
	return TRUE;
}

static gboolean
sas_mac(
	MatrixNativeSas  *self,
	const gchar      *input,
	const gchar      *info,
	guint8           *mac,
	GError          **error
){
	guint8 key[32];

	if (!sas_bytes(self, info, key, sizeof(key), error))
		return FALSE;
	mn_hmac_sha256(key, sizeof(key), input, strlen(input), mac);
	mn_wipe(key, sizeof(key));
	return TRUE;
}

static gchar *
sas_calculate_mac(
	MatrixSas    *sas,
	const gchar  *input,
	const gchar  *info,
	GError      **error
){
	guint8 mac[32];

	if (!sas_mac(MATRIX_NATIVE_SAS(sas), input, info, mac, error))
		return NULL;
	return mn_b64_encode(mac, sizeof(mac));
}

static gboolean
sas_verify_mac(
	MatrixSas    *sas,
	const gchar  *input,
	const gchar  *info,
	const gchar  *mac,
	GError      **error
){
	guint8 expected[32];
	guint8 *given;
	gsize len;
	gboolean ok;

	given = mn_b64_decode(mac, 64, &len, error);
	if (given == NULL)
		return FALSE;
	if (!sas_mac(MATRIX_NATIVE_SAS(sas), input, info, expected, error))
	{
		g_free(given);
		return FALSE;
	}
	ok = len == sizeof(expected) && mn_equal(given, expected, sizeof(expected));
	g_free(given);
	mn_wipe(expected, sizeof(expected));
	if (!ok)
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE, "The SAS MAC does not match");
	return ok;
}

MatrixSas *
mn_sas_new(
	GError **error
){
	g_autoptr(MatrixNativeSas) self = NULL;

	self = g_object_new(MATRIX_TYPE_NATIVE_SAS, NULL);
	self->key = g_new0(MnCurveKey, 1);
	if (!mn_curve_generate(self->key, error))
		return NULL;
	return MATRIX_SAS(g_steal_pointer(&self));
}

static void
matrix_native_sas_finalize(
	GObject *object
){
	MatrixNativeSas *self;

	self = MATRIX_NATIVE_SAS(object);
	if (self->key != NULL)
		mn_wipe(self->key, sizeof(MnCurveKey));
	g_free(self->key);
	if (self->shared != NULL)
		mn_wipe(self->shared, MN_KEY_LEN);
	g_free(self->shared);
	G_OBJECT_CLASS(matrix_native_sas_parent_class)->finalize(object);
}

static void
matrix_native_sas_class_init(
	MatrixNativeSasClass *klass
){
	MatrixSasClass *sas_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_native_sas_finalize;
	sas_class = MATRIX_SAS_CLASS(klass);
	sas_class->get_public_key = sas_get_public_key;
	sas_class->set_their_public_key = sas_set_their_public_key;
	sas_class->is_established = sas_is_established;
	sas_class->get_emoji_indices = sas_get_emoji_indices;
	sas_class->get_decimals = sas_get_decimals;
	sas_class->calculate_mac = sas_calculate_mac;
	sas_class->verify_mac = sas_verify_mac;
}

static void
matrix_native_sas_init(
	MatrixNativeSas *self
){
	(void)self;
}

/* ── PK ──────────────────────────────────────────────────────────────── */

#define MATRIX_TYPE_NATIVE_PK_DECRYPTION (matrix_native_pk_decryption_get_type ())
G_DECLARE_FINAL_TYPE(MatrixNativePkDecryption, matrix_native_pk_decryption, MATRIX, NATIVE_PK_DECRYPTION,
                     MatrixPkDecryption)

struct _MatrixNativePkDecryption
{
	MatrixPkDecryption parent_instance;
	MnCurveKey        *key;
};

G_DEFINE_FINAL_TYPE(MatrixNativePkDecryption, matrix_native_pk_decryption, MATRIX_TYPE_PK_DECRYPTION)

/* The three derived keys and the (empty-input) truncated MAC. */
static gboolean
pk_keys(
	const guint8 *shared,
	guint8       *keys,
	guint8       *mac,
	GError      **error
){
	guint8 full[32];

	if (!mn_cipher_keys(shared, MN_KEY_LEN, "", keys, error))
		return FALSE;
	mn_hmac_sha256(keys + 32, 32, "", 0, full);
	memcpy(mac, full, MN_MAC_TRUNCATED);
	mn_wipe(full, sizeof(full));
	return TRUE;
}

static gchar *
pk_get_public_key(
	MatrixPkDecryption *pk
){
	return mn_b64_encode(MATRIX_NATIVE_PK_DECRYPTION(pk)->key->pub, MN_KEY_LEN);
}

static GBytes *
pk_get_secret_key(
	MatrixPkDecryption  *pk,
	GError             **error
){
	(void)error;
	return matrix_secure_bytes_new(MATRIX_NATIVE_PK_DECRYPTION(pk)->key->secret, MN_KEY_LEN);
}

static GBytes *
pk_decrypt(
	MatrixPkDecryption  *pk,
	const gchar         *ciphertext,
	const gchar         *mac,
	const gchar         *ephemeral,
	GError             **error
){
	MatrixNativePkDecryption *self;
	guint8 eph[MN_KEY_LEN];
	guint8 shared[MN_KEY_LEN];
	guint8 keys[80];
	guint8 expected[MN_MAC_TRUNCATED];
	guint8 *given_mac;
	guint8 *ct;
	gsize mac_len;
	gsize ct_len;
	GBytes *plaintext;

	self = MATRIX_NATIVE_PK_DECRYPTION(pk);
	if (!mn_b64_key(ephemeral, eph, error))
		return NULL;
	given_mac = mn_b64_decode(mac, 32, &mac_len, error);
	if (given_mac == NULL)
		return NULL;
	ct = mn_b64_decode(ciphertext, PK_MAX_CIPHERTEXT, &ct_len, error);
	if (ct == NULL)
	{
		g_free(given_mac);
		return NULL;
	}
	plaintext = NULL;
	if (mn_x25519(self->key->secret, eph, shared, error) && pk_keys(shared, keys, expected, error))
	{
		if (mac_len != MN_MAC_TRUNCATED || !mn_equal(given_mac, expected, MN_MAC_TRUNCATED))
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "The backup MAC is invalid");
		else
			plaintext = mn_aes_cbc_decrypt(keys, keys + 64, ct, ct_len, error);
	}
	mn_wipe(shared, sizeof(shared));
	mn_wipe(keys, sizeof(keys));
	g_free(given_mac);
	g_free(ct);
	return plaintext;
}

/* Restores from a 32-byte secret, or generates one. */
MatrixPkDecryption *
mn_pk_decryption_new(
	GBytes  *secret_key,
	GError **error
){
	g_autoptr(MatrixNativePkDecryption) self = NULL;
	gboolean ok;

	self = g_object_new(MATRIX_TYPE_NATIVE_PK_DECRYPTION, NULL);
	self->key = g_new0(MnCurveKey, 1);
	ok = secret_key != NULL ? mn_curve_from_secret(self->key, g_bytes_get_data(secret_key, NULL), error) :
	     mn_curve_generate(self->key, error);
	if (!ok)
		return NULL;
	return MATRIX_PK_DECRYPTION(g_steal_pointer(&self));
}

gboolean
mn_pk_encrypt(
	const gchar  *public_key,
	GBytes       *plaintext,
	gchar       **ciphertext,
	gchar       **mac,
	gchar       **ephemeral,
	GError      **error
){
	MnCurveKey eph;
	guint8 theirs[MN_KEY_LEN];
	guint8 shared[MN_KEY_LEN];
	guint8 keys[80];
	guint8 tag[MN_MAC_TRUNCATED];
	GByteArray *ct;
	gconstpointer data;
	gsize len;

	if (!mn_b64_key(public_key, theirs, error) || !mn_curve_generate(&eph, error))
		return FALSE;
	ct = NULL;
	if (mn_x25519(eph.secret, theirs, shared, error) && pk_keys(shared, keys, tag, error))
	{
		data = g_bytes_get_data(plaintext, &len);
		ct = mn_aes_cbc_encrypt(keys, keys + 64, data, len, error);
	}
	mn_wipe(shared, sizeof(shared));
	mn_wipe(keys, sizeof(keys));
	if (ct == NULL)
	{
		mn_wipe(&eph, sizeof(eph));
		return FALSE;
	}
	*ciphertext = mn_b64_encode(ct->data, ct->len);
	*mac = mn_b64_encode(tag, sizeof(tag));
	*ephemeral = mn_b64_encode(eph.pub, MN_KEY_LEN);
	g_byte_array_unref(ct);
	mn_wipe(&eph, sizeof(eph));
	return TRUE;
}

static void
matrix_native_pk_decryption_finalize(
	GObject *object
){
	MatrixNativePkDecryption *self;

	self = MATRIX_NATIVE_PK_DECRYPTION(object);
	if (self->key != NULL)
		mn_wipe(self->key, sizeof(MnCurveKey));
	g_free(self->key);
	G_OBJECT_CLASS(matrix_native_pk_decryption_parent_class)->finalize(object);
}

static void
matrix_native_pk_decryption_class_init(
	MatrixNativePkDecryptionClass *klass
){
	MatrixPkDecryptionClass *pk_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_native_pk_decryption_finalize;
	pk_class = MATRIX_PK_DECRYPTION_CLASS(klass);
	pk_class->get_public_key = pk_get_public_key;
	pk_class->get_secret_key = pk_get_secret_key;
	pk_class->decrypt = pk_decrypt;
}

static void
matrix_native_pk_decryption_init(
	MatrixNativePkDecryption *self
){
	(void)self;
}
