/* matrix-secure.c - helpers for handling secret material
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Everything that holds a key, a pickle or a decrypted plaintext goes
 * through these helpers, so "is this wiped before it is freed?" has one
 * answer to audit instead of one per call site.
 */

#include "matrix-glib.h"

#include <string.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/err.h>

/**
 * matrix_secure_wipe:
 * @data: (nullable): memory to clear
 * @len: number of bytes
 *
 * Overwrites @len bytes with zeros in a way the compiler may not elide.
 * A plain memset() before free() is a dead store that optimisers remove,
 * which is exactly how keys survive in freed heap pages.
 */
void
matrix_secure_wipe(
	gpointer data,
	gsize    len
){
	if (data == NULL || len == 0)
		return;
	OPENSSL_cleanse(data, len);
}

/**
 * matrix_secure_equal:
 * @a: first buffer
 * @b: second buffer
 * @len: bytes to compare
 *
 * Constant-time comparison for MACs, tags and key fingerprints: the time
 * taken does not depend on where the buffers first differ.
 *
 * Returns: %TRUE if the buffers are equal
 */
gboolean
matrix_secure_equal(
	gconstpointer a,
	gconstpointer b,
	gsize         len
){
	g_return_val_if_fail(a != NULL || len == 0, FALSE);
	g_return_val_if_fail(b != NULL || len == 0, FALSE);
	if (len == 0)
		return TRUE;
	return CRYPTO_memcmp(a, b, len) == 0;
}

/**
 * matrix_secure_random:
 * @buf: (array length=len) (out caller-allocates): buffer to fill
 * @len: number of bytes
 * @error: return location for a #GError
 *
 * Fills @buf from the operating system CSPRNG (via OpenSSL's DRBG).  Never
 * use g_random_*() for anything secret: it is not cryptographic.
 *
 * Returns: %TRUE on success; on failure @buf is wiped
 */
gboolean
matrix_secure_random(
	guint8  *buf,
	gsize    len,
	GError **error
){
	g_return_val_if_fail(buf != NULL || len == 0, FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (len == 0)
		return TRUE;
	if (len > G_MAXINT)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		            "Random request of %" G_GSIZE_FORMAT " bytes is too large", len);
		return FALSE;
	}
	if (RAND_bytes(buf, (int)len) != 1)
	{
		matrix_secure_wipe(buf, len);
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO,
		            "CSPRNG failure (OpenSSL error %lu)", ERR_get_error());
		return FALSE;
	}
	return TRUE;
}

typedef struct
{
	gpointer data;
	gsize    len;
} SecureChunk;

static void
secure_chunk_free(
	gpointer user_data
){
	SecureChunk *chunk;

	chunk = (SecureChunk *)user_data;
	matrix_secure_wipe(chunk->data, chunk->len);
	g_free(chunk->data);
	g_free(chunk);
}

/**
 * matrix_secure_bytes_new_take:
 * @data: (transfer full) (array length=len) (element-type guint8) (nullable):
 *   g_malloc()ed memory; ownership passes to the returned #GBytes
 * @len: length of @data
 *
 * Wraps @data in a #GBytes whose free function wipes it before releasing
 * it.  Use for keys and decrypted plaintexts handed to callers.
 *
 * Returns: (transfer full): a new #GBytes
 */
GBytes *
matrix_secure_bytes_new_take(
	gpointer data,
	gsize    len
){
	SecureChunk *chunk;

	chunk = g_new0(SecureChunk, 1);
	chunk->data = data;
	chunk->len = len;
	return g_bytes_new_with_free_func(data, len, secure_chunk_free, chunk);
}

/**
 * matrix_secure_bytes_new:
 * @data: (array length=len) (element-type guint8) (nullable): bytes to copy
 * @len: length of @data
 *
 * Copies @data into a wipe-on-free #GBytes.
 *
 * Returns: (transfer full): a new #GBytes
 */
GBytes *
matrix_secure_bytes_new(
	gconstpointer data,
	gsize         len
){
	return matrix_secure_bytes_new_take(len > 0 ? g_memdup2(data, len) : NULL, len);
}

/**
 * matrix_secure_free_string:
 * @str: (nullable) (transfer full): a secret string to wipe and free
 *
 * Wipes a NUL-terminated secret (pickle, passphrase, recovery key) and
 * frees it.
 */
void
matrix_secure_free_string(
	gchar *str
){
	if (str == NULL)
		return;
	matrix_secure_wipe(str, strlen(str));
	g_free(str);
}
