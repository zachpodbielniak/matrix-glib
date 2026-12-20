/* matrix-crypto-symmetric.c - internal symmetric primitives for the E2EE layer
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Thin, bounds-checked wrappers over OpenSSL libcrypto.  Nothing here
 * logs; errors describe what failed, never with what.
 */

#include "matrix-glib.h"
#include "e2ee/matrix-crypto-symmetric-private.h"

#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

static gint aes_ctr_calls = 0;

/*
 * matrix_sym_aes256_ctr_count:
 *
 * Returns: how many AES-CTR operations ran in this process
 */
guint
matrix_sym_aes256_ctr_count(void)
{
	return (guint)g_atomic_int_get(&aes_ctr_calls);
}

/*
 * matrix_sym_sha256:
 * @data: input bytes
 * @len: length of @data
 * @out: (out caller-allocates): 32 bytes of output
 *
 * SHA-256 of @data.
 */
void
matrix_sym_sha256(
	gconstpointer data,
	gsize         len,
	guint8       *out
){
	unsigned int out_len;

	out_len = 0;
	if (EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) != 1 || out_len != MATRIX_SYM_SHA256_LEN)
	{
		/* EVP_Digest() cannot fail for SHA-256 short of memory
		 * exhaustion; never return an uninitialised digest. */
		memset(out, 0, MATRIX_SYM_SHA256_LEN);
		g_error("SHA-256 failed");
	}
}

/*
 * matrix_sym_hmac_sha256:
 *
 * HMAC-SHA-256 of @data under @key into the 32-byte @out.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_sym_hmac_sha256(
	const guint8 *key,
	gsize         key_len,
	gconstpointer data,
	gsize         len,
	guint8       *out,
	GError      **error
){
	unsigned int out_len;

	if (len > MATRIX_SYM_MAX_INPUT || key_len > G_MAXINT)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "HMAC input is too large");
		return FALSE;
	}
	out_len = 0;
	if (HMAC(EVP_sha256(), key, (int)key_len, data, len, out, &out_len) == NULL ||
	    out_len != MATRIX_SYM_SHA256_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "HMAC-SHA-256 failed");
		return FALSE;
	}
	return TRUE;
}

/*
 * matrix_sym_hkdf_sha256:
 *
 * HKDF-SHA-256 (RFC 5869) of @ikm with @salt (empty means the RFC's
 * all-zero salt) and the UTF-8 @info string, into @out_len bytes.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_sym_hkdf_sha256(
	const guint8 *ikm,
	gsize         ikm_len,
	const guint8 *salt,
	gsize         salt_len,
	const gchar  *info,
	guint8       *out,
	gsize         out_len,
	GError      **error
){
	EVP_KDF *kdf;
	EVP_KDF_CTX *ctx;
	OSSL_PARAM params[5];
	guint n;
	gboolean ok;

	if (ikm_len == 0 || out_len == 0 || out_len > 255 * MATRIX_SYM_SHA256_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Bad HKDF parameters");
		return FALSE;
	}
	kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
	ctx = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
	EVP_KDF_free(kdf);
	if (ctx == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "HKDF is unavailable");
		return FALSE;
	}

	/* Digest, key, optional salt, info. */
	n = 0;
	params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
	params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
	if (salt != NULL && salt_len > 0)
		params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
	params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)(info != NULL ? info : ""),
	                                                info != NULL ? strlen(info) : 0);
	params[n] = OSSL_PARAM_construct_end();
	ok = EVP_KDF_derive(ctx, out, out_len, params) == 1;
	EVP_KDF_CTX_free(ctx);
	if (!ok)
	{
		matrix_secure_wipe(out, out_len);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "HKDF derivation failed");
	}
	return ok;
}

static void (*pbkdf2_hook)(void);

/* Tests: see the header. */
void
matrix_sym_set_pbkdf2_hook_for_testing(
	void (*hook)(void)
){
	g_atomic_pointer_set(&pbkdf2_hook, hook);
}

/*
 * matrix_sym_pbkdf2_sha512:
 *
 * PBKDF2-HMAC-SHA-512 of @passphrase with the UTF-8 @salt.
 * @iterations is bounded by the caller (secret storage).
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_sym_pbkdf2_sha512(
	const gchar  *passphrase,
	const gchar  *salt,
	guint         iterations,
	guint8       *out,
	gsize         out_len,
	GError      **error
){
	gsize pass_len;
	gsize salt_len;
	void (*hook)(void);

	hook = g_atomic_pointer_get(&pbkdf2_hook);
	if (hook != NULL)
		hook();
	pass_len = strlen(passphrase);
	salt_len = strlen(salt);
	if (iterations == 0 || iterations > G_MAXINT || pass_len > G_MAXINT || salt_len > G_MAXINT ||
	    out_len == 0 || out_len > G_MAXINT)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Bad PBKDF2 parameters");
		return FALSE;
	}
	if (PKCS5_PBKDF2_HMAC(passphrase, (int)pass_len, (const unsigned char *)salt, (int)salt_len,
	                      (int)iterations, EVP_sha512(), (int)out_len, out) != 1)
	{
		matrix_secure_wipe(out, out_len);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "PBKDF2 derivation failed");
		return FALSE;
	}
	return TRUE;
}

/*
 * matrix_sym_aes256_ctr:
 *
 * AES-256-CTR of @len bytes (encryption and decryption are the same
 * operation) with a 32-byte @key and 16-byte initial counter @iv.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_sym_aes256_ctr(
	const guint8 *key,
	const guint8 *iv,
	gconstpointer in,
	gsize         len,
	guint8       *out,
	GError      **error
){
	EVP_CIPHER_CTX *ctx;
	int n;
	int final_len;
	gboolean ok;

	if (len > MATRIX_SYM_MAX_INPUT)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "AES input is too large");
		return FALSE;
	}
	g_atomic_int_inc(&aes_ctr_calls);
	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "AES is unavailable");
		return FALSE;
	}
	n = 0;
	final_len = 0;
	ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv) == 1 &&
	     (len == 0 || EVP_EncryptUpdate(ctx, out, &n, in, (int)len) == 1) &&
	     EVP_EncryptFinal_ex(ctx, out + n, &final_len) == 1 &&
	     (gsize)n + (gsize)final_len == len;
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
	{
		matrix_secure_wipe(out, len);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "AES-256-CTR failed");
	}
	return ok;
}

/*
 * matrix_unpadded_base64_encode:
 *
 * Returns: (transfer full): unpadded standard base64 of @data
 */
gchar *
matrix_unpadded_base64_encode(
	gconstpointer data,
	gsize         len
){
	gchar *text;
	gsize n;

	text = g_base64_encode(data, len);
	n = strlen(text);
	while (n > 0 && text[n - 1] == '=')
		text[--n] = '\0';
	return text;
}

/*
 * matrix_unpadded_base64_decode:
 *
 * Strictly decodes standard base64 (padded or unpadded).  Characters
 * outside the alphabet, misplaced padding and inputs that decode to more
 * than @max_len bytes are rejected with %MATRIX_ERROR_DECODE or
 * %MATRIX_ERROR_TOO_LARGE.  The caller wipes the result if it is secret.
 *
 * Returns: (transfer full) (nullable): the bytes, or %NULL on error
 */
guint8 *
matrix_unpadded_base64_decode(
	const gchar *text,
	gsize        max_len,
	gsize       *out_len,
	GError     **error
){
	gsize len;
	gsize body;
	gsize i;
	gchar *padded;
	guint8 *out;
	gsize decoded;

	*out_len = 0;
	if (text == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Missing base64 value");
		return NULL;
	}
	len = strlen(text);
	if (len / 4 * 3 > max_len + 3)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Base64 value is too long");
		return NULL;
	}

	/* Validate the alphabet; '=' only at the end, at most two. */
	body = len;
	while (body > 0 && text[body - 1] == '=' && len - body < 2)
		body--;
	for (i = 0; i < body; i++)
	{
		gchar c;

		c = text[i];
		if (!g_ascii_isalnum(c) && c != '+' && c != '/')
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed base64 value");
			return NULL;
		}
	}
	if (body % 4 == 1 || (len != body && len % 4 != 0))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed base64 value");
		return NULL;
	}

	/* Re-pad and decode. */
	padded = g_malloc(body + 4);
	memcpy(padded, text, body);
	for (i = body; i % 4 != 0; i++)
		padded[i] = '=';
	padded[i] = '\0';
	out = g_base64_decode(padded, &decoded);
	matrix_secure_wipe(padded, body + 4);
	g_free(padded);
	if (decoded > max_len)
	{
		matrix_secure_wipe(out, decoded);
		g_free(out);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Base64 value is too long");
		return NULL;
	}
	*out_len = decoded;
	return out;
}
