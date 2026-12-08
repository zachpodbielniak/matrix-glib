/* matrix-native-primitives.c - OpenSSL-backed primitives of the native provider
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Everything here is a thin, checked wrapper over OpenSSL libcrypto (the
 * only crypto dependency matrix-glib has besides vodozemac): X25519 and
 * Ed25519 through EVP_PKEY with raw keys, SHA-256, HMAC-SHA-256, HKDF,
 * AES-256-CBC with PKCS#7 and AES-256-GCM for pickles.  Plus the encodings
 * the Olm and Megolm wire formats need: strict unpadded base64 and the
 * small protobuf subset (varints and length-delimited fields).
 *
 * Secrets are wiped with OPENSSL_cleanse() (mn_wipe) and compared with
 * CRYPTO_memcmp() (mn_equal).  No function logs key material or puts it
 * into an error message.
 */

#include "crypto/native/matrix-crypto-native-private.h"

#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#define PICKLE_MAGIC_0   ('M')
#define PICKLE_MAGIC_1   ('N')
#define PICKLE_VERSION   (1)
#define PICKLE_HEADER    (4)
#define PICKLE_NONCE     (12)
#define PICKLE_TAG       (16)
#define PICKLE_MAX       (4 * 1024 * 1024)

/* ── Memory ──────────────────────────────────────────────────────────── */

void
mn_wipe(
	gpointer data,
	gsize    len
){
	if (data != NULL && len > 0)
		OPENSSL_cleanse(data, len);
}

/* Constant-time equality (length is public). */
gboolean
mn_equal(
	gconstpointer a,
	gconstpointer b,
	gsize         len
){
	return CRYPTO_memcmp(a, b, len) == 0;
}

void
mn_byte_array_free_wiped(
	GByteArray *array
){
	if (array == NULL)
		return;
	mn_wipe(array->data, array->len);
	g_byte_array_unref(array);
}

static gboolean
crypto_failed(
	GError      **error,
	const gchar  *what
){
	g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "%s failed", what);
	return FALSE;
}

/* ── X25519 ──────────────────────────────────────────────────────────── */

/* Derives the public half of a raw X25519 secret. */
gboolean
mn_curve_from_secret(
	MnCurveKey   *key,
	const guint8 *secret,
	GError      **error
){
	EVP_PKEY *pkey;
	size_t len;
	gboolean ok;

	if (secret != key->secret)
		memcpy(key->secret, secret, MN_KEY_LEN);
	pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, key->secret, MN_KEY_LEN);
	len = MN_KEY_LEN;
	ok = pkey != NULL && EVP_PKEY_get_raw_public_key(pkey, key->pub, &len) == 1 && len == MN_KEY_LEN;
	EVP_PKEY_free(pkey);
	if (!ok)
		return crypto_failed(error, "X25519 key derivation");
	return TRUE;
}

gboolean
mn_curve_generate(
	MnCurveKey *key,
	GError    **error
){
	if (!matrix_secure_random(key->secret, MN_KEY_LEN, error))
		return FALSE;
	return mn_curve_from_secret(key, key->secret, error);
}

/* X25519(secret, their_public); refuses a non-contributory (all-zero)
 * result, as vodozemac does. */
gboolean
mn_x25519(
	const guint8 *secret,
	const guint8 *their_public,
	guint8       *shared,
	GError      **error
){
	static const guint8 zero[MN_KEY_LEN] = { 0 };
	EVP_PKEY *ours;
	EVP_PKEY *theirs;
	EVP_PKEY_CTX *ctx;
	size_t len;
	gboolean ok;

	ours = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, secret, MN_KEY_LEN);
	theirs = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, their_public, MN_KEY_LEN);
	ctx = ours != NULL ? EVP_PKEY_CTX_new(ours, NULL) : NULL;
	len = MN_KEY_LEN;
	ok = ctx != NULL && theirs != NULL && EVP_PKEY_derive_init(ctx) == 1 &&
	     EVP_PKEY_derive_set_peer(ctx, theirs) == 1 && EVP_PKEY_derive(ctx, shared, &len) == 1 &&
	     len == MN_KEY_LEN;
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(ours);
	EVP_PKEY_free(theirs);
	if (!ok || mn_equal(shared, zero, MN_KEY_LEN))
	{
		mn_wipe(shared, MN_KEY_LEN);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "Non-contributory Curve25519 key");
		return FALSE;
	}
	return TRUE;
}

/* ── Ed25519 ─────────────────────────────────────────────────────────── */

gboolean
mn_ed_from_seed(
	MnEdKey      *key,
	const guint8 *seed,
	GError      **error
){
	EVP_PKEY *pkey;
	size_t len;
	gboolean ok;

	if (seed != key->seed)
		memcpy(key->seed, seed, MN_KEY_LEN);
	pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, key->seed, MN_KEY_LEN);
	len = MN_KEY_LEN;
	ok = pkey != NULL && EVP_PKEY_get_raw_public_key(pkey, key->pub, &len) == 1 && len == MN_KEY_LEN;
	EVP_PKEY_free(pkey);
	if (!ok)
		return crypto_failed(error, "Ed25519 key derivation");
	return TRUE;
}

gboolean
mn_ed_generate(
	MnEdKey *key,
	GError **error
){
	if (!matrix_secure_random(key->seed, MN_KEY_LEN, error))
		return FALSE;
	return mn_ed_from_seed(key, key->seed, error);
}

gboolean
mn_ed_sign(
	const guint8 *seed,
	gconstpointer message,
	gsize         len,
	guint8       *signature,
	GError      **error
){
	EVP_PKEY *pkey;
	EVP_MD_CTX *ctx;
	size_t sig_len;
	gboolean ok;

	pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, MN_KEY_LEN);
	ctx = EVP_MD_CTX_new();
	sig_len = MN_SIG_LEN;
	ok = pkey != NULL && ctx != NULL && EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
	     EVP_DigestSign(ctx, signature, &sig_len, message, len) == 1 && sig_len == MN_SIG_LEN;
	EVP_MD_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	if (!ok)
		return crypto_failed(error, "Ed25519 signing");
	return TRUE;
}

gboolean
mn_ed_verify(
	const guint8 *pub,
	gconstpointer message,
	gsize         len,
	const guint8 *signature,
	GError      **error
){
	EVP_PKEY *pkey;
	EVP_MD_CTX *ctx;
	gboolean ok;

	pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, MN_KEY_LEN);
	if (pkey == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "Invalid Ed25519 public key");
		return FALSE;
	}
	ctx = EVP_MD_CTX_new();
	ok = ctx != NULL && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
	     EVP_DigestVerify(ctx, signature, MN_SIG_LEN, message, len) == 1;
	EVP_MD_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	if (!ok)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE, "The Ed25519 signature is invalid");
		return FALSE;
	}
	return TRUE;
}

/* ── Hashes, MACs, KDF ───────────────────────────────────────────────── */

void
mn_sha256(
	gconstpointer data,
	gsize         len,
	guint8       *out
){
	unsigned int out_len;

	out_len = 0;
	if (EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) != 1 || out_len != 32)
	{
		memset(out, 0, 32);
		g_error("SHA-256 failed");
	}
}

/* HMAC-SHA-256 cannot fail short of memory exhaustion: never return an
 * uninitialised MAC. */
void
mn_hmac_sha256(
	const guint8 *key,
	gsize         key_len,
	gconstpointer data,
	gsize         len,
	guint8       *out
){
	unsigned int out_len;

	out_len = 0;
	if (HMAC(EVP_sha256(), key, (int)key_len, data, len, out, &out_len) == NULL || out_len != 32)
	{
		memset(out, 0, 32);
		g_error("HMAC-SHA-256 failed");
	}
}

/* HKDF-SHA-256 (RFC 5869).  A NULL or empty salt means HashLen zeros. */
gboolean
mn_hkdf_sha256(
	const guint8 *salt,
	gsize         salt_len,
	const guint8 *ikm,
	gsize         ikm_len,
	const gchar  *info,
	guint8       *out,
	gsize         out_len,
	GError      **error
){
	static const guint8 zero_salt[32] = { 0 };
	EVP_KDF *kdf;
	EVP_KDF_CTX *ctx;
	OSSL_PARAM params[5];
	gboolean ok;

	if (salt == NULL || salt_len == 0)
	{
		salt = zero_salt;
		salt_len = sizeof(zero_salt);
	}
	kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
	ctx = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
	EVP_KDF_free(kdf);
	if (ctx == NULL)
		return crypto_failed(error, "HKDF");
	params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
	params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
	params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
	params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)(info != NULL ? info : ""),
	                                              info != NULL ? strlen(info) : 0);
	params[4] = OSSL_PARAM_construct_end();
	ok = EVP_KDF_derive(ctx, out, out_len, params) == 1;
	EVP_KDF_CTX_free(ctx);
	if (!ok)
	{
		mn_wipe(out, out_len);
		return crypto_failed(error, "HKDF");
	}
	return TRUE;
}

/* Olm/Megolm/PK message keys: HKDF(salt = 0x00, secret, info) -> 80 bytes. */
gboolean
mn_cipher_keys(
	gconstpointer secret,
	gsize         secret_len,
	const gchar  *info,
	guint8       *keys,
	GError      **error
){
	static const guint8 salt[1] = { 0 };

	return mn_hkdf_sha256(salt, sizeof(salt), secret, secret_len, info, keys, 80, error);
}

/* ── AES-256-CBC with PKCS#7 ─────────────────────────────────────────── */

GByteArray *
mn_aes_cbc_encrypt(
	const guint8 *key,
	const guint8 *iv,
	gconstpointer plaintext,
	gsize         len,
	GError      **error
){
	EVP_CIPHER_CTX *ctx;
	GByteArray *out;
	int n;
	int fin;
	gboolean ok;

	if (len > MN_MAX_MESSAGE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Plaintext is too large");
		return NULL;
	}
	out = g_byte_array_sized_new((guint)len + 16);
	g_byte_array_set_size(out, (guint)len + 16);
	ctx = EVP_CIPHER_CTX_new();
	n = 0;
	fin = 0;
	ok = ctx != NULL && EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) == 1 &&
	     EVP_EncryptUpdate(ctx, out->data, &n, plaintext, (int)len) == 1 &&
	     EVP_EncryptFinal_ex(ctx, out->data + n, &fin) == 1;
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
	{
		mn_byte_array_free_wiped(out);
		crypto_failed(error, "AES-256-CBC encryption");
		return NULL;
	}
	g_byte_array_set_size(out, (guint)(n + fin));
	return out;
}

/* Decrypts; a wrong padding fails with MATRIX_ERROR_CRYPTO. */
GBytes *
mn_aes_cbc_decrypt(
	const guint8 *key,
	const guint8 *iv,
	gconstpointer ciphertext,
	gsize         len,
	GError      **error
){
	EVP_CIPHER_CTX *ctx;
	guint8 *out;
	int n;
	int fin;
	gboolean ok;

	if (len == 0 || len % 16 != 0 || len > MN_MAX_MESSAGE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Invalid ciphertext length");
		return NULL;
	}
	out = g_malloc(len + 16);
	ctx = EVP_CIPHER_CTX_new();
	n = 0;
	fin = 0;
	ok = ctx != NULL && EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) == 1 &&
	     EVP_DecryptUpdate(ctx, out, &n, ciphertext, (int)len) == 1 && EVP_DecryptFinal_ex(ctx, out + n, &fin) == 1;
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
	{
		mn_wipe(out, len + 16);
		g_free(out);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Decryption failed (bad padding)");
		return NULL;
	}
	return matrix_secure_bytes_new_take(g_realloc(out, (gsize)(n + fin) > 0 ? (gsize)(n + fin) : 1),
	                                    (gsize)(n + fin));
}

/* ── Base64 (standard alphabet, unpadded on output) ──────────────────── */

gchar *
mn_b64_encode(
	gconstpointer data,
	gsize         len
){
	gchar *out;
	gsize n;

	out = g_base64_encode(data, len);
	n = strlen(out);
	while (n > 0 && out[n - 1] == '=')
		out[--n] = '\0';
	return out;
}

static gint
b64_value(
	gchar c
){
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

/* Strict decoder: the standard alphabet only, optional correct padding,
 * no whitespace; at most @max_len output bytes. */
guint8 *
mn_b64_decode(
	const gchar *text,
	gsize        max_len,
	gsize       *out_len,
	GError     **error
){
	gsize len;
	gsize i;
	gsize o;
	guint32 acc;
	guint bits;
	guint8 *out;

	if (text == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Missing base64 input");
		return NULL;
	}
	len = strlen(text);
	if (len % 4 == 0 && len >= 2 && text[len - 1] == '=')
		len -= text[len - 2] == '=' ? 2 : 1;
	if (len % 4 == 1 || (len * 3) / 4 > max_len)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Invalid base64 length");
		return NULL;
	}
	out = g_malloc((len * 3) / 4 + 1);
	o = 0;
	acc = 0;
	bits = 0;
	for (i = 0; i < len; i++)
	{
		gint v;

		v = b64_value(text[i]);
		if (v < 0)
		{
			mn_wipe(out, (len * 3) / 4 + 1);
			g_free(out);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Invalid base64");
			return NULL;
		}
		acc = (acc << 6) | (guint32)v;
		bits += 6;
		if (bits >= 8)
		{
			bits -= 8;
			out[o++] = (guint8)((acc >> bits) & 0xff);
		}
	}
	/* Leftover bits must be zero (canonical encoding). */
	if (bits > 0 && (acc & ((1u << bits) - 1)) != 0)
	{
		mn_wipe(out, (len * 3) / 4 + 1);
		g_free(out);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Non-canonical base64");
		return NULL;
	}
	*out_len = o;
	return out;
}

/* Decodes a 32-byte key; anything else is MATRIX_ERROR_KEY. */
gboolean
mn_b64_key(
	const gchar *text,
	guint8      *out,
	GError     **error
){
	guint8 *raw;
	gsize len;

	raw = mn_b64_decode(text, MN_KEY_LEN, &len, NULL);
	if (raw == NULL || len != MN_KEY_LEN)
	{
		if (raw != NULL)
			g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "Invalid Curve25519/Ed25519 key");
		return FALSE;
	}
	memcpy(out, raw, MN_KEY_LEN);
	g_free(raw);
	return TRUE;
}

/* ── Protobuf subset ─────────────────────────────────────────────────── */

void
mn_pb_put_varint(
	GByteArray *out,
	guint64     value
){
	do
	{
		guint8 b;

		b = (guint8)(value & 0x7f);
		value >>= 7;
		if (value != 0)
			b |= 0x80;
		g_byte_array_append(out, &b, 1);
	} while (value != 0);
}

void
mn_pb_put_bytes(
	GByteArray   *out,
	guint         field,
	const guint8 *data,
	gsize         len
){
	mn_pb_put_varint(out, ((guint64)field << 3) | 2);
	mn_pb_put_varint(out, len);
	g_byte_array_append(out, data, (guint)len);
}

void
mn_pb_put_uint(
	GByteArray *out,
	guint       field,
	guint64     value
){
	mn_pb_put_varint(out, ((guint64)field << 3) | 0);
	mn_pb_put_varint(out, value);
}

static gboolean
read_varint(
	const guint8 *buf,
	gsize         len,
	gsize        *pos,
	guint64      *value
){
	guint shift;

	*value = 0;
	for (shift = 0; shift < 64; shift += 7)
	{
		guint8 b;

		if (*pos >= len)
			return FALSE;
		b = buf[(*pos)++];
		*value |= (guint64)(b & 0x7f) << shift;
		if ((b & 0x80) == 0)
			return TRUE;
	}
	return FALSE;
}

/* Reads the next field; FALSE at the end or on malformed input (the
 * caller tells them apart by *pos == len).  Only varint and
 * length-delimited fields exist in these formats; anything else is
 * malformed. */
gboolean
mn_pb_next(
	const guint8 *buf,
	gsize         len,
	gsize        *pos,
	MnPbField    *field
){
	guint64 key;

	if (*pos >= len || !read_varint(buf, len, pos, &key))
		return FALSE;
	field->field = (guint)(key >> 3);
	field->wire_type = (guint)(key & 7);
	field->data = NULL;
	field->len = 0;
	field->value = 0;
	if (field->wire_type == 0)
		return read_varint(buf, len, pos, &field->value);
	if (field->wire_type == 2)
	{
		guint64 n;

		if (!read_varint(buf, len, pos, &n) || n > len - *pos)
			return FALSE;
		field->data = buf + *pos;
		field->len = (gsize)n;
		*pos += (gsize)n;
		return TRUE;
	}
	return FALSE;
}

/* ── Pickle serialisation ────────────────────────────────────────────── */

void
mn_put_u8(
	GByteArray *out,
	guint8      value
){
	g_byte_array_append(out, &value, 1);
}

void
mn_put_u32(
	GByteArray *out,
	guint32     value
){
	guint8 b[4];

	b[0] = (guint8)(value >> 24);
	b[1] = (guint8)(value >> 16);
	b[2] = (guint8)(value >> 8);
	b[3] = (guint8)value;
	g_byte_array_append(out, b, 4);
}

void
mn_put_u64(
	GByteArray *out,
	guint64     value
){
	mn_put_u32(out, (guint32)(value >> 32));
	mn_put_u32(out, (guint32)value);
}

void
mn_put_raw(
	GByteArray   *out,
	const guint8 *data,
	gsize         len
){
	g_byte_array_append(out, data, (guint)len);
}

guint8
mn_get_u8(
	MnReader *reader
){
	if (reader->failed || reader->pos + 1 > reader->len)
	{
		reader->failed = TRUE;
		return 0;
	}
	return reader->data[reader->pos++];
}

guint32
mn_get_u32(
	MnReader *reader
){
	guint32 v;

	if (reader->failed || reader->pos + 4 > reader->len)
	{
		reader->failed = TRUE;
		return 0;
	}
	v = ((guint32)reader->data[reader->pos] << 24) | ((guint32)reader->data[reader->pos + 1] << 16) |
	    ((guint32)reader->data[reader->pos + 2] << 8) | (guint32)reader->data[reader->pos + 3];
	reader->pos += 4;
	return v;
}

guint64
mn_get_u64(
	MnReader *reader
){
	guint64 hi;

	hi = mn_get_u32(reader);
	return (hi << 32) | mn_get_u32(reader);
}

void
mn_get_raw(
	MnReader *reader,
	guint8   *out,
	gsize     len
){
	if (reader->failed || len > reader->len - reader->pos)
	{
		reader->failed = TRUE;
		memset(out, 0, len);
		return;
	}
	memcpy(out, reader->data + reader->pos, len);
	reader->pos += len;
}

/* Pickle envelope: base64("MN" || version || type || nonce || AES-256-GCM
 * ciphertext || tag), the 4-byte header authenticated as AAD.  The key is
 * the caller's 32-byte pickle key, used directly. */
gchar *
mn_pickle_seal(
	guint8       type,
	GByteArray   *plaintext,
	GBytes       *pickle_key,
	GError      **error
){
	EVP_CIPHER_CTX *ctx;
	GByteArray *out;
	guint8 header[PICKLE_HEADER];
	int n;
	int fin;
	gboolean ok;
	gchar *text;

	header[0] = PICKLE_MAGIC_0;
	header[1] = PICKLE_MAGIC_1;
	header[2] = PICKLE_VERSION;
	header[3] = type;
	out = g_byte_array_sized_new(PICKLE_HEADER + PICKLE_NONCE + plaintext->len + PICKLE_TAG);
	g_byte_array_append(out, header, PICKLE_HEADER);
	g_byte_array_set_size(out, PICKLE_HEADER + PICKLE_NONCE + plaintext->len + PICKLE_TAG);
	if (!matrix_secure_random(out->data + PICKLE_HEADER, PICKLE_NONCE, error))
	{
		g_byte_array_unref(out);
		return NULL;
	}
	ctx = EVP_CIPHER_CTX_new();
	n = 0;
	fin = 0;
	ok = ctx != NULL && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, PICKLE_NONCE, NULL) == 1 &&
	     EVP_EncryptInit_ex(ctx, NULL, NULL, g_bytes_get_data(pickle_key, NULL), out->data + PICKLE_HEADER) == 1 &&
	     EVP_EncryptUpdate(ctx, NULL, &n, header, PICKLE_HEADER) == 1 &&
	     EVP_EncryptUpdate(ctx, out->data + PICKLE_HEADER + PICKLE_NONCE, &n, plaintext->data,
	                       (int)plaintext->len) == 1 &&
	     EVP_EncryptFinal_ex(ctx, out->data + PICKLE_HEADER + PICKLE_NONCE + n, &fin) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, PICKLE_TAG,
	                         out->data + PICKLE_HEADER + PICKLE_NONCE + plaintext->len) == 1;
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
	{
		g_byte_array_unref(out);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE, "Pickle encryption failed");
		return NULL;
	}
	text = mn_b64_encode(out->data, out->len);
	g_byte_array_unref(out);
	return text;
}

/* Opens a pickle of @type; a wrong key, another type or any change fails
 * with MATRIX_ERROR_PICKLE.  The plaintext is wipe-on-free. */
GBytes *
mn_pickle_open(
	guint8        type,
	const gchar  *pickle,
	GBytes       *pickle_key,
	GError      **error
){
	EVP_CIPHER_CTX *ctx;
	guint8 *raw;
	guint8 *plain;
	gsize len;
	gsize body;
	int n;
	int fin;
	gboolean ok;

	raw = mn_b64_decode(pickle, PICKLE_MAX, &len, NULL);
	if (raw == NULL || len < PICKLE_HEADER + PICKLE_NONCE + PICKLE_TAG || raw[0] != PICKLE_MAGIC_0 ||
	    raw[1] != PICKLE_MAGIC_1 || raw[2] != PICKLE_VERSION || raw[3] != type)
	{
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE, "Not a native-provider pickle of this type");
		return NULL;
	}
	body = len - PICKLE_HEADER - PICKLE_NONCE - PICKLE_TAG;
	plain = g_malloc(body + 1);
	ctx = EVP_CIPHER_CTX_new();
	n = 0;
	fin = 0;
	ok = ctx != NULL && EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, PICKLE_NONCE, NULL) == 1 &&
	     EVP_DecryptInit_ex(ctx, NULL, NULL, g_bytes_get_data(pickle_key, NULL), raw + PICKLE_HEADER) == 1 &&
	     EVP_DecryptUpdate(ctx, NULL, &n, raw, PICKLE_HEADER) == 1 &&
	     EVP_DecryptUpdate(ctx, plain, &n, raw + PICKLE_HEADER + PICKLE_NONCE, (int)body) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, PICKLE_TAG, raw + len - PICKLE_TAG) == 1 &&
	     EVP_DecryptFinal_ex(ctx, plain + n, &fin) == 1;
	EVP_CIPHER_CTX_free(ctx);
	g_free(raw);
	if (!ok)
	{
		mn_wipe(plain, body + 1);
		g_free(plain);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE, "Pickle decryption failed (wrong key?)");
		return NULL;
	}
	return matrix_secure_bytes_new_take(plain, body);
}
