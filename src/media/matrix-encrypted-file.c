/* matrix-encrypted-file.c - encrypted attachments (EncryptedFile, v2)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Implements the spec's "Sending encrypted attachments" (v1.17):
 *
 *   - AES-256-CTR with a fresh random 256-bit key per file;
 *   - a 128-bit counter block whose top 64 bits are random and whose low
 *     64 bits start at zero (so the counter never wraps into the nonce);
 *   - SHA-256 of the *ciphertext*, published in hashes.sha256;
 *   - the key as a JWK {kty:oct, key_ops:[encrypt,decrypt], alg:A256CTR,
 *     k, ext:true}, protocol version "v2".
 *
 * CTR is unauthenticated, so the SHA-256 hash is the only integrity check
 * the format has.  Decryption therefore verifies the hash, in constant
 * time, before a single byte is decrypted: tampered ciphertext never
 * produces plaintext.  Note what the hash cannot do: it binds the
 * ciphertext, not the key, so a *wrong but well-formed* key yields
 * garbage plaintext rather than an error.  Key authenticity comes from
 * the (Megolm-encrypted) event that carries the JWK.
 *
 * Primitives come from OpenSSL libcrypto (EVP); key material is wiped.
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"

#include <string.h>
#include <openssl/evp.h>

#define KEY_LEN  (32)
#define IV_LEN   (16)
#define HASH_LEN (32)

struct _MatrixEncryptedFile
{
	gint    ref_count;
	gchar  *url;
	guint8  key[KEY_LEN];   /* secret: wiped */
	guint8  iv[IV_LEN];
	guint8  sha256[HASH_LEN];
};

G_DEFINE_BOXED_TYPE(MatrixEncryptedFile, matrix_encrypted_file,
                    matrix_encrypted_file_ref, matrix_encrypted_file_unref)

/* ── base64 helpers ──────────────────────────────────────────────────── */

/*
 * Strictly decodes (unpadded or padded) base64 into exactly @expected
 * bytes.  @urlsafe selects the RFC 4648 section 5 alphabet.  g_base64_
 * decode() silently skips invalid characters, so the alphabet is checked
 * here first; the decoded length must match exactly.
 */
static gboolean
decode_exact(
	const gchar *text,
	gboolean     urlsafe,
	guint8      *out,
	gsize        expected
){
	g_autofree gchar *copy = NULL;
	guchar *decoded;
	gsize len;
	gsize i;
	gsize decoded_len;
	gboolean ok;

	if (text == NULL)
		return FALSE;
	len = strlen(text);
	if (len == 0 || len > 256)
		return FALSE;
	/* Strip optional padding (at most two '='). */
	while (len > 0 && text[len - 1] == '=')
		len--;
	if (strlen(text) - len > 2 || len % 4 == 1)
		return FALSE;

	copy = g_malloc0(len + 4);
	for (i = 0; i < len; i++)
	{
		gchar c;

		c = text[i];
		if (g_ascii_isalnum(c))
			copy[i] = c;
		else if (urlsafe && c == '-')
			copy[i] = '+';
		else if (urlsafe && c == '_')
			copy[i] = '/';
		else if (!urlsafe && (c == '+' || c == '/'))
			copy[i] = c;
		else
			return FALSE;
	}
	while (i % 4 != 0)
		copy[i++] = '=';
	copy[i] = '\0';

	decoded = g_base64_decode(copy, &decoded_len);
	ok = decoded != NULL && decoded_len == expected;
	if (ok)
		memcpy(out, decoded, expected);
	if (decoded != NULL)
	{
		matrix_secure_wipe(decoded, decoded_len);
		g_free(decoded);
	}
	matrix_secure_wipe(copy, len + 4);
	return ok;
}

/* Unpadded standard base64. */
static gchar *
encode_unpadded(
	const guint8 *data,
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

/* ── lifecycle ───────────────────────────────────────────────────────── */

static MatrixEncryptedFile *
encrypted_file_alloc(void)
{
	MatrixEncryptedFile *self;

	self = g_new0(MatrixEncryptedFile, 1);
	self->ref_count = 1;
	return self;
}

/**
 * matrix_encrypted_file_ref:
 * @self: a #MatrixEncryptedFile
 *
 * Takes a reference.
 *
 * Returns: (transfer full): @self
 */
MatrixEncryptedFile *
matrix_encrypted_file_ref(
	MatrixEncryptedFile *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_encrypted_file_unref:
 * @self: (transfer full): a #MatrixEncryptedFile
 *
 * Drops a reference; the last one wipes the key and frees @self.
 */
void
matrix_encrypted_file_unref(
	MatrixEncryptedFile *self
){
	if (self == NULL)
		return;
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->url);
	matrix_secure_wipe(self, sizeof(*self));
	g_free(self);
}

/* ── JSON ────────────────────────────────────────────────────────────── */

static gboolean
fail(
	GError     **error,
	gint         code,
	const gchar *message
){
	g_set_error_literal(error, MATRIX_ERROR, code, message);
	return FALSE;
}

/* Validates the JWK object and extracts the raw key. */
static gboolean
parse_jwk(
	JsonObject *jwk,
	guint8     *key,
	GError    **error
){
	JsonNode *node;
	JsonArray *ops;
	gboolean has_encrypt;
	gboolean has_decrypt;
	guint i;

	if (g_strcmp0(matrix_json_object_get_string(jwk, "kty"), "oct") != 0)
		return fail(error, MATRIX_ERROR_DECODE, "Attachment key: kty is not \"oct\"");
	if (g_strcmp0(matrix_json_object_get_string(jwk, "alg"), "A256CTR") != 0)
		return fail(error, MATRIX_ERROR_NOT_SUPPORTED, "Attachment key: alg is not \"A256CTR\"");

	node = json_object_get_member(jwk, "ext");
	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) ||
	    json_node_get_value_type(node) != G_TYPE_BOOLEAN || !json_node_get_boolean(node))
		return fail(error, MATRIX_ERROR_DECODE, "Attachment key: ext is not true");

	/* key_ops must contain both "encrypt" and "decrypt" (and only strings). */
	node = json_object_get_member(jwk, "key_ops");
	if (node == NULL || !JSON_NODE_HOLDS_ARRAY(node))
		return fail(error, MATRIX_ERROR_DECODE, "Attachment key: key_ops missing");
	ops = json_node_get_array(node);
	if (json_array_get_length(ops) > 16)
		return fail(error, MATRIX_ERROR_DECODE, "Attachment key: key_ops too long");
	has_encrypt = FALSE;
	has_decrypt = FALSE;
	for (i = 0; i < json_array_get_length(ops); i++)
	{
		JsonNode *op;
		const gchar *value;

		op = json_array_get_element(ops, i);
		if (!JSON_NODE_HOLDS_VALUE(op) || json_node_get_value_type(op) != G_TYPE_STRING)
			return fail(error, MATRIX_ERROR_DECODE, "Attachment key: key_ops entry is not a string");
		value = json_node_get_string(op);
		if (g_strcmp0(value, "encrypt") == 0)
			has_encrypt = TRUE;
		else if (g_strcmp0(value, "decrypt") == 0)
			has_decrypt = TRUE;
	}
	if (!has_encrypt || !has_decrypt)
		return fail(error, MATRIX_ERROR_DECODE, "Attachment key: key_ops lacks encrypt/decrypt");

	if (!decode_exact(matrix_json_object_get_string(jwk, "k"), TRUE, key, KEY_LEN))
		return fail(error, MATRIX_ERROR_DECODE, "Attachment key: k is not a 256-bit base64url key");
	return TRUE;
}

/**
 * matrix_encrypted_file_new_from_json:
 * @file: an `EncryptedFile` JSON object (the `file` or `thumbnail_file`
 *   member of a message)
 * @error: return location for a #GError
 *
 * Parses and strictly validates an encrypted-file description: `url` must
 * be a valid `mxc://` URI, `key` a JWK with `kty` `oct`, `alg` `A256CTR`,
 * `ext` true, `key_ops` containing `encrypt` and `decrypt` and a 256-bit
 * `k`; `iv` must decode to 16 bytes, `hashes.sha256` to 32 bytes, and `v`
 * must be `v2`.  Errors: %MATRIX_ERROR_DECODE (malformed),
 * %MATRIX_ERROR_NOT_SUPPORTED (another algorithm or version),
 * %MATRIX_ERROR_INVALID_ARGUMENT (bad URL).
 *
 * Returns: (transfer full) (nullable): the file, or %NULL on error
 */
MatrixEncryptedFile *
matrix_encrypted_file_new_from_json(
	JsonObject *file,
	GError    **error
){
	g_autoptr(MatrixEncryptedFile) self = NULL;
	JsonNode *node;
	const gchar *url;
	const gchar *v;

	if (file == NULL)
	{
		fail(error, MATRIX_ERROR_DECODE, "Encrypted file description is missing");
		return NULL;
	}
	self = encrypted_file_alloc();

	/* Version first: an unknown version is "not supported", not "bad". */
	v = matrix_json_object_get_string(file, "v");
	if (v == NULL)
	{
		fail(error, MATRIX_ERROR_DECODE, "Encrypted file: v is missing");
		return NULL;
	}
	if (g_strcmp0(v, "v2") != 0)
	{
		fail(error, MATRIX_ERROR_NOT_SUPPORTED, "Encrypted file: only version v2 is supported");
		return NULL;
	}

	url = matrix_json_object_get_string(file, "url");
	if (!matrix_mxc_uri_parse(url, NULL, NULL, error))
		return NULL;
	self->url = g_strdup(url);

	node = json_object_get_member(file, "key");
	if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node))
	{
		fail(error, MATRIX_ERROR_DECODE, "Encrypted file: key is not an object");
		return NULL;
	}
	if (!parse_jwk(json_node_get_object(node), self->key, error))
		return NULL;

	if (!decode_exact(matrix_json_object_get_string(file, "iv"), FALSE, self->iv, IV_LEN))
	{
		fail(error, MATRIX_ERROR_DECODE, "Encrypted file: iv is not 16 bytes of base64");
		return NULL;
	}

	node = json_object_get_member(file, "hashes");
	if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node) ||
	    !decode_exact(matrix_json_object_get_string(json_node_get_object(node), "sha256"),
	                  FALSE, self->sha256, HASH_LEN))
	{
		fail(error, MATRIX_ERROR_DECODE, "Encrypted file: hashes.sha256 is missing or malformed");
		return NULL;
	}
	return g_steal_pointer(&self);
}

/**
 * matrix_encrypted_file_to_json:
 * @self: a #MatrixEncryptedFile
 *
 * Serialises @self as an `EncryptedFile` object for a message's `file`
 * member.  The result contains the key: it belongs only inside an
 * encrypted event.
 *
 * Returns: (transfer full): the JSON object
 */
JsonObject *
matrix_encrypted_file_to_json(
	MatrixEncryptedFile *self
){
	JsonObject *object;
	JsonObject *jwk;
	JsonObject *hashes;
	JsonArray *ops;
	gchar *k;

	g_return_val_if_fail(self != NULL, NULL);

	jwk = json_object_new();
	json_object_set_string_member(jwk, "kty", "oct");
	ops = json_array_new();
	json_array_add_string_element(ops, "encrypt");
	json_array_add_string_element(ops, "decrypt");
	json_object_set_array_member(jwk, "key_ops", ops);
	json_object_set_string_member(jwk, "alg", "A256CTR");
	k = matrix_base64url_encode(self->key, KEY_LEN);
	json_object_set_string_member(jwk, "k", k);
	matrix_secure_free_string(k);
	json_object_set_boolean_member(jwk, "ext", TRUE);

	hashes = json_object_new();
	{
		gchar *h;

		h = encode_unpadded(self->sha256, HASH_LEN);
		json_object_set_string_member(hashes, "sha256", h);
		g_free(h);
	}

	object = json_object_new();
	if (self->url != NULL)
		json_object_set_string_member(object, "url", self->url);
	json_object_set_object_member(object, "key", jwk);
	{
		gchar *iv;

		iv = encode_unpadded(self->iv, IV_LEN);
		json_object_set_string_member(object, "iv", iv);
		g_free(iv);
	}
	json_object_set_object_member(object, "hashes", hashes);
	json_object_set_string_member(object, "v", "v2");
	return object;
}

/**
 * matrix_encrypted_file_get_url:
 * @self: a #MatrixEncryptedFile
 *
 * Returns: (nullable): the `mxc://` URI of the ciphertext, or %NULL
 *   before it has been uploaded
 */
const gchar *
matrix_encrypted_file_get_url(
	MatrixEncryptedFile *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->url;
}

/**
 * matrix_encrypted_file_set_url:
 * @self: a #MatrixEncryptedFile
 * @url: the `mxc://` URI the ciphertext was uploaded to
 * @error: return location for a #GError
 *
 * Records where the ciphertext lives.
 *
 * Returns: %TRUE on success; %FALSE with %MATRIX_ERROR_INVALID_ARGUMENT
 *   if @url is not a valid content URI
 */
gboolean
matrix_encrypted_file_set_url(
	MatrixEncryptedFile *self,
	const gchar         *url,
	GError             **error
){
	g_return_val_if_fail(self != NULL, FALSE);

	if (!matrix_mxc_uri_parse(url, NULL, NULL, error))
		return FALSE;
	g_free(self->url);
	self->url = g_strdup(url);
	return TRUE;
}

/* ── crypto ──────────────────────────────────────────────────────────── */

/* AES-256-CTR over @len bytes into @out (same length). */
static gboolean
aes_ctr(
	const guint8 *key,
	const guint8 *iv,
	const guint8 *in,
	gsize         len,
	guint8       *out,
	GError      **error
){
	EVP_CIPHER_CTX *ctx;
	gsize done;
	gboolean ok;

	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
		return fail(error, MATRIX_ERROR_CRYPTO, "Cannot allocate a cipher context");
	ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv) == 1;

	/* EVP takes int lengths: feed large inputs in chunks. */
	done = 0;
	while (ok && done < len)
	{
		gint chunk;
		gint written;

		chunk = (gint)MIN(len - done, (gsize)(1 << 30));
		written = 0;
		ok = EVP_EncryptUpdate(ctx, out + done, &written, in + done, chunk) == 1 && written == chunk;
		done += (gsize)chunk;
	}
	if (ok)
	{
		gint final_len;

		final_len = 0;
		ok = EVP_EncryptFinal_ex(ctx, out + done, &final_len) == 1 && final_len == 0;
	}
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
		return fail(error, MATRIX_ERROR_CRYPTO, "AES-CTR operation failed");
	return TRUE;
}

static gboolean
sha256(
	const guint8 *data,
	gsize         len,
	guint8       *out,
	GError      **error
){
	unsigned int out_len;

	out_len = 0;
	if (EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) != 1 || out_len != HASH_LEN)
		return fail(error, MATRIX_ERROR_CRYPTO, "SHA-256 failed");
	return TRUE;
}

/**
 * matrix_encrypted_file_encrypt:
 * @plaintext: the attachment
 * @ciphertext: (out) (transfer full): the bytes to upload
 * @error: return location for a #GError
 *
 * Encrypts an attachment with a fresh random key and IV (the low 64 bits
 * of the counter block are zero) and computes the ciphertext hash.  The
 * returned description has no URL until matrix_encrypted_file_set_url().
 *
 * Returns: (transfer full) (nullable): the encrypted-file description,
 *   or %NULL with %MATRIX_ERROR_TOO_LARGE or %MATRIX_ERROR_CRYPTO
 */
MatrixEncryptedFile *
matrix_encrypted_file_encrypt(
	GBytes  *plaintext,
	GBytes **ciphertext,
	GError **error
){
	g_autoptr(MatrixEncryptedFile) self = NULL;
	const guint8 *data;
	guint8 *out;
	gsize len;

	g_return_val_if_fail(plaintext != NULL, NULL);
	g_return_val_if_fail(ciphertext != NULL, NULL);

	*ciphertext = NULL;
	data = g_bytes_get_data(plaintext, &len);
	if ((guint64)len > MATRIX_ENCRYPTED_FILE_MAX_SIZE)
	{
		fail(error, MATRIX_ERROR_TOO_LARGE, "Attachment is too large to encrypt");
		return NULL;
	}

	self = encrypted_file_alloc();
	/* Key: 256 random bits.  IV: 64 random bits, then a zero counter. */
	if (!matrix_secure_random(self->key, KEY_LEN, error) ||
	    !matrix_secure_random(self->iv, IV_LEN / 2, error))
		return NULL;
	memset(self->iv + IV_LEN / 2, 0, IV_LEN / 2);

	out = g_malloc(len > 0 ? len : 1);
	if (!aes_ctr(self->key, self->iv, data != NULL ? data : (const guint8 *)"", len, out, error) ||
	    !sha256(out, len, self->sha256, error))
	{
		g_free(out);
		return NULL;
	}
	*ciphertext = g_bytes_new_take(out, len);
	return g_steal_pointer(&self);
}

/**
 * matrix_encrypted_file_decrypt:
 * @self: a #MatrixEncryptedFile
 * @ciphertext: the downloaded ciphertext
 * @error: return location for a #GError
 *
 * Verifies the SHA-256 hash of @ciphertext against `hashes.sha256` in
 * constant time and only then decrypts.  A mismatch is
 * %MATRIX_ERROR_SIGNATURE and nothing is decrypted.  A well-formed but
 * wrong key cannot be detected by the format (the hash covers the
 * ciphertext only) and yields unrelated bytes.
 *
 * Returns: (transfer full) (nullable): the plaintext as a wipe-on-free
 *   #GBytes, or %NULL on error
 */
GBytes *
matrix_encrypted_file_decrypt(
	MatrixEncryptedFile *self,
	GBytes              *ciphertext,
	GError             **error
){
	guint8 digest[HASH_LEN];
	const guint8 *data;
	guint8 *out;
	gsize len;

	g_return_val_if_fail(self != NULL, NULL);
	g_return_val_if_fail(ciphertext != NULL, NULL);

	data = g_bytes_get_data(ciphertext, &len);
	if ((guint64)len > MATRIX_ENCRYPTED_FILE_MAX_SIZE)
	{
		fail(error, MATRIX_ERROR_TOO_LARGE, "Attachment is too large to decrypt");
		return NULL;
	}
	if (data == NULL)
		data = (const guint8 *)"";

	/* Integrity first: no plaintext from unverified ciphertext. */
	if (!sha256(data, len, digest, error))
		return NULL;
	if (!matrix_secure_equal(digest, self->sha256, HASH_LEN))
	{
		fail(error, MATRIX_ERROR_SIGNATURE, "Attachment hash does not match; refusing to decrypt");
		return NULL;
	}

	out = g_malloc(len > 0 ? len : 1);
	if (!aes_ctr(self->key, self->iv, data, len, out, error))
	{
		matrix_secure_wipe(out, len > 0 ? len : 1);
		g_free(out);
		return NULL;
	}
	return matrix_secure_bytes_new_take(out, len);
}
