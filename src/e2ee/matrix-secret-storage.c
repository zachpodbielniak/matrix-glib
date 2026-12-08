/* matrix-secret-storage.c - SSSS primitives: recovery keys, passphrases, AES-HMAC-SHA2 secrets
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * m.secret_storage.v1.aes-hmac-sha2 (spec "Secret storage"):
 *   keys      = HKDF-SHA-256(ikm = storage key, salt = 32 zero bytes,
 *                            info = secret name) -> 64 bytes;
 *               the first 32 are the AES-256 key, the last 32 the HMAC key
 *   iv        = 16 random bytes with bit 63 cleared (CTR counter headroom)
 *   ciphertext= AES-256-CTR(aes key, iv, secret)
 *   mac       = HMAC-SHA-256(hmac key, ciphertext)
 * Decryption verifies the MAC in constant time *before* any decryption
 * happens; a mismatch is MATRIX_ERROR_SIGNATURE and nothing is decrypted.
 *
 * A key description carries a "key check": the encryption of 32 zero
 * bytes under the empty name, whose iv and mac are stored, so a candidate
 * key can be tested without touching a real secret.
 *
 * Recovery keys are base58 (Bitcoin alphabet) of 0x8B 0x01 || key ||
 * parity, where parity is the XOR of every preceding byte, shown in
 * groups of four characters.
 */

#include "matrix-glib.h"
#include "e2ee/matrix-crypto-symmetric-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define RECOVERY_PREFIX_0 (0x8B)
#define RECOVERY_PREFIX_1 (0x01)
#define RECOVERY_RAW_LEN  (2 + MATRIX_SECRET_STORAGE_KEY_LEN + 1)
#define MAX_SECRET_LEN    (64 * 1024)
#define MAX_RECOVERY_TEXT (256)

static const gchar BASE58_ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/* ── base58 ──────────────────────────────────────────────────────────── */

/* Base58 of @data (big-endian number; leading zero bytes become '1'). */
static gchar *
base58_encode(
	const guint8 *data,
	gsize         len
){
	guint8 *digits;
	gsize n_digits;
	gsize zeros;
	gsize i;
	gsize j;
	gchar *out;

	/* log(256)/log(58) < 1.37, so len * 138 / 100 + 1 digits suffice. */
	digits = g_malloc0(len * 138 / 100 + 2);
	n_digits = 0;
	for (zeros = 0; zeros < len && data[zeros] == 0; zeros++)
		;
	for (i = zeros; i < len; i++)
	{
		guint carry;

		carry = data[i];
		for (j = 0; j < n_digits; j++)
		{
			carry += (guint)digits[j] << 8;
			digits[j] = (guint8)(carry % 58);
			carry /= 58;
		}
		while (carry > 0)
		{
			digits[n_digits++] = (guint8)(carry % 58);
			carry /= 58;
		}
	}
	out = g_malloc(zeros + n_digits + 1);
	for (i = 0; i < zeros; i++)
		out[i] = '1';
	for (j = 0; j < n_digits; j++)
		out[zeros + j] = BASE58_ALPHABET[digits[n_digits - 1 - j]];
	out[zeros + n_digits] = '\0';
	matrix_secure_wipe(digits, len * 138 / 100 + 2);
	g_free(digits);
	return out;
}

/* Decodes base58 @text into at most @max bytes; NULL on a bad character
 * or overflow. */
static guint8 *
base58_decode(
	const gchar *text,
	gsize        max,
	gsize       *out_len
){
	guint8 *bytes;
	gsize n_bytes;
	gsize zeros;
	gsize i;
	gsize j;
	guint8 *out;

	*out_len = 0;
	bytes = g_malloc0(max + 1);
	n_bytes = 0;
	for (zeros = 0; text[zeros] == '1'; zeros++)
		;
	for (i = zeros; text[i] != '\0'; i++)
	{
		const gchar *pos;
		guint carry;

		pos = strchr(BASE58_ALPHABET, text[i]);
		if (pos == NULL || text[i] == '\0')
			goto fail;
		carry = (guint)(pos - BASE58_ALPHABET);
		for (j = 0; j < n_bytes; j++)
		{
			carry += (guint)bytes[j] * 58;
			bytes[j] = (guint8)(carry & 0xff);
			carry >>= 8;
		}
		while (carry > 0)
		{
			if (n_bytes >= max)
				goto fail;
			bytes[n_bytes++] = (guint8)(carry & 0xff);
			carry >>= 8;
		}
	}
	if (zeros + n_bytes > max)
		goto fail;
	out = g_malloc0(zeros + n_bytes + 1);
	for (j = 0; j < n_bytes; j++)
		out[zeros + j] = bytes[n_bytes - 1 - j];
	*out_len = zeros + n_bytes;
	matrix_secure_wipe(bytes, max + 1);
	g_free(bytes);
	return out;

fail:
	matrix_secure_wipe(bytes, max + 1);
	g_free(bytes);
	return NULL;
}

/* ── Recovery keys ───────────────────────────────────────────────────── */

/**
 * matrix_recovery_key_encode:
 * @key: the 32-byte secret storage key
 * @error: return location for a #GError
 *
 * Formats @key as a Matrix recovery key: base58 of the 0x8B 0x01 prefix,
 * the key and a parity byte, in space-separated groups of four
 * characters.  The result is secret: free it with
 * matrix_secure_free_string().
 *
 * Returns: (transfer full) (nullable): the recovery key, or %NULL on error
 */
gchar *
matrix_recovery_key_encode(
	GBytes  *key,
	GError **error
){
	guint8 raw[RECOVERY_RAW_LEN];
	g_autofree gchar *plain = NULL;
	GString *out;
	guint8 parity;
	gsize i;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (key == NULL || g_bytes_get_size(key) != MATRIX_SECRET_STORAGE_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A secret storage key must be 32 bytes");
		return NULL;
	}

	/* prefix || key || parity */
	raw[0] = RECOVERY_PREFIX_0;
	raw[1] = RECOVERY_PREFIX_1;
	memcpy(raw + 2, g_bytes_get_data(key, NULL), MATRIX_SECRET_STORAGE_KEY_LEN);
	parity = 0;
	for (i = 0; i < RECOVERY_RAW_LEN - 1; i++)
		parity ^= raw[i];
	raw[RECOVERY_RAW_LEN - 1] = parity;
	plain = base58_encode(raw, sizeof(raw));
	matrix_secure_wipe(raw, sizeof(raw));

	/* Group in fours for humans. */
	out = g_string_sized_new(strlen(plain) + strlen(plain) / 4 + 1);
	for (i = 0; plain[i] != '\0'; i++)
	{
		if (i > 0 && i % 4 == 0)
			g_string_append_c(out, ' ');
		g_string_append_c(out, plain[i]);
	}
	matrix_secure_wipe(plain, strlen(plain));
	return g_string_free(out, FALSE);
}

/**
 * matrix_recovery_key_decode:
 * @recovery_key: a recovery key as the user typed it (whitespace is
 *   ignored)
 * @error: return location for a #GError
 *
 * Parses a recovery key.  A bad character, wrong length, wrong prefix or
 * wrong parity byte fails with %MATRIX_ERROR_DECODE (parity catches most
 * typos before any key is tried).
 *
 * Returns: (transfer full) (nullable): the 32-byte key (wipe-on-free), or
 *   %NULL on error
 */
GBytes *
matrix_recovery_key_decode(
	const gchar *recovery_key,
	GError     **error
){
	gchar compact[MAX_RECOVERY_TEXT + 1];
	guint8 *raw;
	gsize raw_len;
	gsize n;
	gsize i;
	guint8 parity;
	GBytes *key;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (recovery_key == NULL || strlen(recovery_key) > MAX_RECOVERY_TEXT)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed recovery key");
		return NULL;
	}

	/* Drop whitespace. */
	n = 0;
	for (i = 0; recovery_key[i] != '\0'; i++)
		if (!g_ascii_isspace(recovery_key[i]))
			compact[n++] = recovery_key[i];
	compact[n] = '\0';

	raw = base58_decode(compact, RECOVERY_RAW_LEN, &raw_len);
	matrix_secure_wipe(compact, sizeof(compact));
	if (raw == NULL || raw_len != RECOVERY_RAW_LEN ||
	    raw[0] != RECOVERY_PREFIX_0 || raw[1] != RECOVERY_PREFIX_1)
	{
		if (raw != NULL)
			matrix_secure_wipe(raw, raw_len);
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed recovery key");
		return NULL;
	}

	/* The XOR of every byte, parity included, is zero. */
	parity = 0;
	for (i = 0; i < RECOVERY_RAW_LEN; i++)
		parity ^= raw[i];
	if (parity != 0)
	{
		matrix_secure_wipe(raw, raw_len);
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Recovery key parity check failed");
		return NULL;
	}
	key = matrix_secure_bytes_new(raw + 2, MATRIX_SECRET_STORAGE_KEY_LEN);
	matrix_secure_wipe(raw, raw_len);
	g_free(raw);
	return key;
}

/**
 * matrix_secret_storage_derive_passphrase_key:
 * @passphrase: the user's passphrase
 * @salt: the key description's salt
 * @iterations: the key description's iteration count (at most
 *   %MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS)
 * @error: return location for a #GError
 *
 * Derives a secret storage key from a passphrase (`m.pbkdf2`: PBKDF2 with
 * HMAC-SHA-512, 256 bits).
 *
 * Returns: (transfer full) (nullable): the 32-byte key (wipe-on-free), or
 *   %NULL on error
 */
GBytes *
matrix_secret_storage_derive_passphrase_key(
	const gchar *passphrase,
	const gchar *salt,
	guint        iterations,
	GError     **error
){
	guint8 *key;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (passphrase == NULL || *passphrase == '\0' || salt == NULL || strlen(salt) > 1024)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Bad passphrase or salt");
		return NULL;
	}
	if (iterations == 0 || iterations > MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "PBKDF2 iteration count is out of range");
		return NULL;
	}
	key = g_malloc(MATRIX_SECRET_STORAGE_KEY_LEN);
	if (!matrix_sym_pbkdf2_sha512(passphrase, salt, iterations, key, MATRIX_SECRET_STORAGE_KEY_LEN, error))
	{
		g_free(key);
		return NULL;
	}
	return matrix_secure_bytes_new_take(key, MATRIX_SECRET_STORAGE_KEY_LEN);
}

/* ── AES-HMAC-SHA2 ───────────────────────────────────────────────────── */

/* HKDF(storage key, 32 zero bytes, name) -> aes key || hmac key. */
static gboolean
derive_keys(
	GBytes      *key,
	const gchar *name,
	guint8      *keys,
	GError     **error
){
	static const guint8 zero_salt[32] = { 0 };

	if (key == NULL || g_bytes_get_size(key) != MATRIX_SECRET_STORAGE_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A secret storage key must be 32 bytes");
		return FALSE;
	}
	return matrix_sym_hkdf_sha256(g_bytes_get_data(key, NULL), MATRIX_SECRET_STORAGE_KEY_LEN,
	                              zero_salt, sizeof(zero_salt), name, keys, 64, error);
}

/* Encrypts @secret under @key/@name with the given @iv. */
static JsonObject *
encrypt_with_iv(
	GBytes        *key,
	const gchar   *name,
	const guint8  *iv,
	gconstpointer  secret,
	gsize          secret_len,
	GError       **error
){
	guint8 keys[64];
	guint8 mac[MATRIX_SYM_SHA256_LEN];
	guint8 *ciphertext;
	JsonObject *out;
	gchar *text;

	if (!derive_keys(key, name, keys, error))
		return NULL;
	ciphertext = g_malloc(secret_len + 1);
	if (!matrix_sym_aes256_ctr(keys, iv, secret, secret_len, ciphertext, error) ||
	    !matrix_sym_hmac_sha256(keys + 32, 32, ciphertext, secret_len, mac, error))
	{
		matrix_secure_wipe(keys, sizeof(keys));
		g_free(ciphertext);
		return NULL;
	}
	matrix_secure_wipe(keys, sizeof(keys));

	out = json_object_new();
	text = matrix_unpadded_base64_encode(iv, MATRIX_SYM_AES_IV_LEN);
	json_object_set_string_member(out, "iv", text);
	g_free(text);
	text = matrix_unpadded_base64_encode(ciphertext, secret_len);
	json_object_set_string_member(out, "ciphertext", text);
	g_free(text);
	text = matrix_unpadded_base64_encode(mac, sizeof(mac));
	json_object_set_string_member(out, "mac", text);
	g_free(text);
	g_free(ciphertext);
	return out;
}

/* A fresh IV with bit 63 cleared, as the spec requires. */
static gboolean
new_iv(
	guint8  *iv,
	GError **error
){
	if (!matrix_secure_random(iv, MATRIX_SYM_AES_IV_LEN, error))
		return FALSE;
	iv[8] &= 0x7f;
	return TRUE;
}

/**
 * matrix_secret_storage_encrypt:
 * @key: the 32-byte secret storage key
 * @name: the secret's name (e.g. %MATRIX_SECRET_CROSS_SIGNING_MASTER)
 * @secret: the secret (for keys, the unpadded base64 of the key)
 * @error: return location for a #GError
 *
 * Encrypts @secret with `m.secret_storage.v1.aes-hmac-sha2`.
 *
 * Returns: (transfer full) (nullable): an object with `iv`, `ciphertext`
 *   and `mac`, or %NULL on error
 */
JsonObject *
matrix_secret_storage_encrypt(
	GBytes      *key,
	const gchar *name,
	GBytes      *secret,
	GError     **error
){
	guint8 iv[MATRIX_SYM_AES_IV_LEN];
	gconstpointer data;
	gsize len;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (name == NULL || secret == NULL || g_bytes_get_size(secret) > MAX_SECRET_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Bad secret or name");
		return NULL;
	}
	if (!new_iv(iv, error))
		return NULL;
	data = g_bytes_get_data(secret, &len);
	return encrypt_with_iv(key, name, iv, data, len, error);
}

/* Decodes one base64 member of an encrypted secret. */
static guint8 *
member_bytes(
	JsonObject  *object,
	const gchar *member,
	gsize        max,
	gsize       *len,
	GError     **error
){
	const gchar *text;

	text = matrix_json_object_get_string(object, member);
	if (text == NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Encrypted secret has no %s", member);
		return NULL;
	}
	return matrix_unpadded_base64_decode(text, max, len, error);
}

/**
 * matrix_secret_storage_decrypt:
 * @key: the 32-byte secret storage key
 * @name: the secret's name
 * @encrypted: the object with `iv`, `ciphertext` and `mac`
 * @error: return location for a #GError
 *
 * Decrypts a secret.  The MAC is checked in constant time before any
 * decryption; a wrong key or tampered ciphertext fails with
 * %MATRIX_ERROR_SIGNATURE and nothing is decrypted.  Malformed input
 * fails with %MATRIX_ERROR_DECODE.
 *
 * Returns: (transfer full) (nullable): the secret (wipe-on-free), or
 *   %NULL on error
 */
GBytes *
matrix_secret_storage_decrypt(
	GBytes      *key,
	const gchar *name,
	JsonObject  *encrypted,
	GError     **error
){
	g_autofree guint8 *iv = NULL;
	g_autofree guint8 *ciphertext = NULL;
	g_autofree guint8 *mac = NULL;
	gsize iv_len;
	gsize ct_len;
	gsize mac_len;
	guint8 keys[64];
	guint8 expected[MATRIX_SYM_SHA256_LEN];
	guint8 *plain;
	gboolean match;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (name == NULL || encrypted == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Bad secret or name");
		return NULL;
	}

	/* 1. Parse strictly. */
	iv = member_bytes(encrypted, "iv", MATRIX_SYM_AES_IV_LEN, &iv_len, error);
	if (iv == NULL)
		return NULL;
	ciphertext = member_bytes(encrypted, "ciphertext", MAX_SECRET_LEN, &ct_len, error);
	if (ciphertext == NULL)
		return NULL;
	mac = member_bytes(encrypted, "mac", MATRIX_SYM_SHA256_LEN, &mac_len, error);
	if (mac == NULL)
		return NULL;
	if (iv_len != MATRIX_SYM_AES_IV_LEN || mac_len != MATRIX_SYM_SHA256_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed encrypted secret");
		return NULL;
	}

	/* 2. Authenticate before decrypting anything. */
	if (!derive_keys(key, name, keys, error))
		return NULL;
	if (!matrix_sym_hmac_sha256(keys + 32, 32, ciphertext, ct_len, expected, error))
	{
		matrix_secure_wipe(keys, sizeof(keys));
		return NULL;
	}
	match = matrix_secure_equal(expected, mac, sizeof(expected));
	if (!match)
	{
		matrix_secure_wipe(keys, sizeof(keys));
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE,
		                    "Secret MAC does not match (wrong key or tampered data)");
		return NULL;
	}

	/* 3. Decrypt. */
	plain = g_malloc(ct_len + 1);
	if (!matrix_sym_aes256_ctr(keys, iv, ciphertext, ct_len, plain, error))
	{
		matrix_secure_wipe(keys, sizeof(keys));
		g_free(plain);
		return NULL;
	}
	matrix_secure_wipe(keys, sizeof(keys));
	return matrix_secure_bytes_new_take(plain, ct_len);
}

/**
 * matrix_secret_storage_create_key_description:
 * @key: the 32-byte secret storage key
 * @name: (nullable): a human-readable key name
 * @passphrase_salt: (nullable): the PBKDF2 salt when @key came from a
 *   passphrase
 * @passphrase_iterations: the PBKDF2 iteration count (ignored without a
 *   salt)
 * @error: return location for a #GError
 *
 * Builds the `m.secret_storage.key.<id>` account data content for @key:
 * the algorithm, the key check (`iv` and `mac` of 32 zero bytes under the
 * empty name) and, for passphrase keys, the `m.pbkdf2` parameters.
 *
 * Returns: (transfer full) (nullable): the key description, or %NULL on
 *   error
 */
JsonObject *
matrix_secret_storage_create_key_description(
	GBytes      *key,
	const gchar *name,
	const gchar *passphrase_salt,
	guint        passphrase_iterations,
	GError     **error
){
	static const guint8 zeros[32] = { 0 };
	guint8 iv[MATRIX_SYM_AES_IV_LEN];
	g_autoptr(JsonObject) check = NULL;
	JsonObject *description;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!new_iv(iv, error))
		return NULL;
	check = encrypt_with_iv(key, "", iv, zeros, sizeof(zeros), error);
	if (check == NULL)
		return NULL;

	description = json_object_new();
	json_object_set_string_member(description, "algorithm", MATRIX_SECRET_STORAGE_ALGORITHM);
	json_object_set_string_member(description, "iv", json_object_get_string_member(check, "iv"));
	json_object_set_string_member(description, "mac", json_object_get_string_member(check, "mac"));
	if (name != NULL)
		json_object_set_string_member(description, "name", name);
	if (passphrase_salt != NULL)
	{
		JsonObject *pp;

		pp = json_object_new();
		json_object_set_string_member(pp, "algorithm", "m.pbkdf2");
		json_object_set_string_member(pp, "salt", passphrase_salt);
		json_object_set_int_member(pp, "iterations", passphrase_iterations);
		json_object_set_int_member(pp, "bits", 256);
		json_object_set_object_member(description, "passphrase", pp);
	}
	return description;
}

/**
 * matrix_secret_storage_check_key:
 * @key: a candidate 32-byte secret storage key
 * @key_description: the `m.secret_storage.key.<id>` content
 * @error: return location for a #GError
 *
 * Tests @key against the description's key check in constant time.  An
 * unsupported algorithm is %MATRIX_ERROR_NOT_SUPPORTED, a malformed
 * description %MATRIX_ERROR_DECODE and a wrong key
 * %MATRIX_ERROR_SIGNATURE.  A description without a key check is
 * refused (%MATRIX_ERROR_UNTRUSTED): matrix-glib does not use a key it
 * cannot test.
 *
 * Returns: %TRUE if @key is the described key
 */
gboolean
matrix_secret_storage_check_key(
	GBytes     *key,
	JsonObject *key_description,
	GError    **error
){
	static const guint8 zeros[32] = { 0 };
	g_autofree guint8 *iv = NULL;
	g_autofree guint8 *mac = NULL;
	g_autoptr(JsonObject) check = NULL;
	g_autofree guint8 *computed = NULL;
	gsize iv_len;
	gsize mac_len;
	gsize computed_len;

	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (key_description == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "No key description");
		return FALSE;
	}
	if (g_strcmp0(matrix_json_object_get_string(key_description, "algorithm"),
	              MATRIX_SECRET_STORAGE_ALGORITHM) != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                    "Unsupported secret storage algorithm");
		return FALSE;
	}
	if (matrix_json_object_get_string(key_description, "iv") == NULL ||
	    matrix_json_object_get_string(key_description, "mac") == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "Secret storage key has no key check");
		return FALSE;
	}
	iv = member_bytes(key_description, "iv", MATRIX_SYM_AES_IV_LEN, &iv_len, error);
	if (iv == NULL)
		return FALSE;
	mac = member_bytes(key_description, "mac", MATRIX_SYM_SHA256_LEN, &mac_len, error);
	if (mac == NULL)
		return FALSE;
	if (iv_len != MATRIX_SYM_AES_IV_LEN || mac_len != MATRIX_SYM_SHA256_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed key check");
		return FALSE;
	}

	/* Recompute the check with the stored IV and compare the MACs. */
	check = encrypt_with_iv(key, "", iv, zeros, sizeof(zeros), error);
	if (check == NULL)
		return FALSE;
	computed = matrix_unpadded_base64_decode(json_object_get_string_member(check, "mac"),
	                                         MATRIX_SYM_SHA256_LEN, &computed_len, error);
	if (computed == NULL)
		return FALSE;
	if (computed_len != MATRIX_SYM_SHA256_LEN || !matrix_secure_equal(computed, mac, MATRIX_SYM_SHA256_LEN))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE,
		                    "The key does not match this secret storage key");
		return FALSE;
	}
	return TRUE;
}
