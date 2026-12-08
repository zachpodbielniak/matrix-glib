/* test-e2ee-primitives.c - canonical JSON, symmetric helpers, recovery keys, SSSS, QR, Ed25519 seeds, SAS table
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "e2ee/matrix-crypto-symmetric-private.h"

#include <string.h>

/* ── Helpers ─────────────────────────────────────────────────────────── */

static gchar *
canonical_of(
	const gchar *json,
	GError     **error
){
	g_autoptr(JsonParser) parser = NULL;

	parser = json_parser_new();
	g_assert_true(json_parser_load_from_data(parser, json, -1, NULL));
	return matrix_canonical_json_encode(json_parser_get_root(parser), error);
}

static GBytes *
hex_bytes(
	const gchar *hex
){
	GByteArray *out;
	gsize i;

	out = g_byte_array_new();
	for (i = 0; hex[i] != '\0' && hex[i + 1] != '\0'; i += 2)
	{
		guint8 b;

		b = (guint8)((g_ascii_xdigit_value(hex[i]) << 4) | g_ascii_xdigit_value(hex[i + 1]));
		g_byte_array_append(out, &b, 1);
	}
	return g_byte_array_free_to_bytes(out);
}

static gchar *
to_hex(
	const guint8 *data,
	gsize         len
){
	GString *out;
	gsize i;

	out = g_string_new(NULL);
	for (i = 0; i < len; i++)
		g_string_append_printf(out, "%02x", data[i]);
	return g_string_free(out, FALSE);
}

static GBytes *
random_key(void)
{
	guint8 raw[32];

	g_assert_true(matrix_secure_random(raw, sizeof(raw), NULL));
	return matrix_secure_bytes_new(raw, sizeof(raw));
}

/* ── Canonical JSON ──────────────────────────────────────────────────── */

static void
test_canonical_vectors(void)
{
	/* The spec's appendix vectors. */
	static const gchar *const vectors[][2] = {
		{ "{}", "{}" },
		{ "{\"one\": 1, \"two\": \"Two\"}", "{\"one\":1,\"two\":\"Two\"}" },
		{ "{\"b\": \"2\", \"a\": \"1\"}", "{\"a\":\"1\",\"b\":\"2\"}" },
		{ "{\"auth\":{\"success\":true,\"mxid\":\"@john.doe:example.com\",\"profile\":{\"display_name\":"
		  "\"John Doe\",\"three_pids\":[{\"medium\":\"email\",\"address\":\"john.doe@example.org\"},"
		  "{\"medium\":\"msisdn\",\"address\":\"123456789\"}]}}}",
		  "{\"auth\":{\"mxid\":\"@john.doe:example.com\",\"profile\":{\"display_name\":\"John Doe\","
		  "\"three_pids\":[{\"address\":\"john.doe@example.org\",\"medium\":\"email\"},"
		  "{\"address\":\"123456789\",\"medium\":\"msisdn\"}]},\"success\":true}}" },
		{ "{\"a\": \"日本語\"}", "{\"a\":\"日本語\"}" },
		{ "{\"本\": 2, \"日\": 1}", "{\"日\":1,\"本\":2}" },
		{ "{\"a\": \"\\u65E5\"}", "{\"a\":\"日\"}" },
		{ "{\"a\": null}", "{\"a\":null}" },
		{ "{\"a\": -0, \"b\": 1e10}", "{\"a\":0,\"b\":10000000000}" },
		{ "{\"a\": \"\\u0001\\n\\\"\\\\\"}", "{\"a\":\"\\u0001\\n\\\"\\\\\"}" },
		{ "[1, [2, {\"z\": [], \"y\": {}}]]", "[1,[2,{\"y\":{},\"z\":[]}]]" },
	};
	guint i;

	for (i = 0; i < G_N_ELEMENTS(vectors); i++)
	{
		g_autoptr(GError) error = NULL;
		g_autofree gchar *out = NULL;

		out = canonical_of(vectors[i][0], &error);
		g_assert_no_error(error);
		g_assert_cmpstr(out, ==, vectors[i][1]);
	}
}

static void
test_canonical_negative(void)
{
	g_autoptr(GError) error = NULL;
	g_autofree gchar *out = NULL;
	g_autoptr(JsonNode) node = NULL;
	GString *deep;
	guint i;

	/* Non-integers and out-of-range integers. */
	out = canonical_of("{\"a\": 1.5}", &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	out = canonical_of("{\"a\": 9007199254740992}", &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	out = canonical_of("{\"a\": 9007199254740991}", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(out, ==, "{\"a\":9007199254740991}");
	g_clear_pointer(&out, g_free);

	/* Invalid UTF-8 in a string. */
	node = json_node_new(JSON_NODE_VALUE);
	json_node_set_string(node, "\xff\xfe");
	out = matrix_canonical_json_encode(node, &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);

	/* Hostile nesting. */
	deep = g_string_new(NULL);
	for (i = 0; i < 200; i++)
		g_string_append_c(deep, '[');
	for (i = 0; i < 200; i++)
		g_string_append_c(deep, ']');
	out = canonical_of(deep->str, &error);
	g_string_free(deep, TRUE);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
}

static void
test_canonical_signable(void)
{
	g_autoptr(JsonParser) parser = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *out = NULL;
	JsonObject *object;

	parser = json_parser_new();
	g_assert_true(json_parser_load_from_data(parser,
		"{\"b\":1,\"signatures\":{\"@a:x\":{\"ed25519:D\":\"sig\"}},\"unsigned\":{\"age\":3},\"a\":{\"signatures\":1}}",
		-1, NULL));
	object = json_node_get_object(json_parser_get_root(parser));
	out = matrix_canonical_json_signable(object, &error);
	g_assert_no_error(error);
	/* Only the top-level signatures/unsigned go. */
	g_assert_cmpstr(out, ==, "{\"a\":{\"signatures\":1},\"b\":1}");
	g_assert_true(json_object_has_member(object, "signatures"));
}

/* ── Symmetric primitives (published test vectors) ───────────────────── */

static void
test_symmetric_vectors(void)
{
	g_autoptr(GBytes) ikm = NULL;
	g_autoptr(GBytes) salt = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) iv = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *hex = NULL;
	guint8 okm[42];
	guint8 out[32];
	guint8 ct[16];
	const gchar info[] = "\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9";

	/* RFC 5869 A.1 */
	ikm = hex_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
	salt = hex_bytes("000102030405060708090a0b0c");
	g_assert_true(matrix_sym_hkdf_sha256(g_bytes_get_data(ikm, NULL), g_bytes_get_size(ikm),
	                                     g_bytes_get_data(salt, NULL), g_bytes_get_size(salt), info, okm,
	                                     sizeof(okm), &error));
	g_assert_no_error(error);
	hex = to_hex(okm, sizeof(okm));
	g_assert_cmpstr(hex, ==, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
	g_clear_pointer(&hex, g_free);

	/* PBKDF2-HMAC-SHA-512, P="password", S="salt", c=1. */
	g_assert_true(matrix_sym_pbkdf2_sha512("password", "salt", 1, out, sizeof(out), &error));
	hex = to_hex(out, sizeof(out));
	g_assert_cmpstr(hex, ==, "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252");
	g_clear_pointer(&hex, g_free);
	g_assert_false(matrix_sym_pbkdf2_sha512("password", "salt", 0, out, sizeof(out), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	/* NIST SP 800-38A F.5.5, CTR-AES256, first block. */
	key = hex_bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
	iv = hex_bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
	plain = hex_bytes("6bc1bee22e409f96e93d7e117393172a");
	g_assert_true(matrix_sym_aes256_ctr(g_bytes_get_data(key, NULL), g_bytes_get_data(iv, NULL),
	                                    g_bytes_get_data(plain, NULL), 16, ct, &error));
	hex = to_hex(ct, sizeof(ct));
	g_assert_cmpstr(hex, ==, "601ec313775789a5b7a7f504bbf3d228");
}

static void
test_base64(void)
{
	g_autoptr(GError) error = NULL;
	g_autofree gchar *text = NULL;
	g_autofree guint8 *raw = NULL;
	gsize len;

	text = matrix_unpadded_base64_encode("ab", 2);
	g_assert_cmpstr(text, ==, "YWI");
	raw = matrix_unpadded_base64_decode("YWI", 16, &len, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(len, ==, 2);
	g_clear_pointer(&raw, g_free);
	raw = matrix_unpadded_base64_decode("YWI=", 16, &len, &error);
	g_assert_no_error(error);
	g_clear_pointer(&raw, g_free);
	raw = matrix_unpadded_base64_decode("Y$I", 16, &len, &error);
	g_assert_null(raw);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	raw = matrix_unpadded_base64_decode("Y", 16, &len, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	raw = matrix_unpadded_base64_decode("YWJjZGVmZ2g", 4, &len, &error);
	g_assert_null(raw);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
}

/* ── Recovery keys ───────────────────────────────────────────────────── */

static void
test_recovery_key(void)
{
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) back = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *compact = NULL;
	gchar *encoded;
	gchar *tampered;
	gsize i;
	gsize n;

	key = random_key();
	encoded = matrix_recovery_key_encode(key, &error);
	g_assert_no_error(error);
	g_assert_nonnull(encoded);
	/* Groups of four, base58 only. */
	g_assert_cmpuint(strlen(encoded), >, 40);
	for (i = 0; encoded[i] != '\0'; i++)
		g_assert_true(encoded[i] == ' ' || g_ascii_isalnum(encoded[i]));
	back = matrix_recovery_key_decode(encoded, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(key, back));
	g_clear_pointer(&back, g_bytes_unref);

	/* Whitespace is ignored. */
	compact = g_strdup(encoded);
	for (i = 0, n = 0; compact[i] != '\0'; i++)
		if (compact[i] != ' ')
			compact[n++] = compact[i];
	compact[n] = '\0';
	back = matrix_recovery_key_decode(compact, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(key, back));
	g_clear_pointer(&back, g_bytes_unref);

	/*
	 * A typo breaks the parity.  The parity is one XOR byte (the format's,
	 * not ours) and a changed base58 character changes several decoded
	 * bytes, so for about 1 key in 256 a given typo goes unnoticed: the
	 * check uses a fixed key and typo, where it is caught, instead of the
	 * random key above (which made this test fail 1 run in 256).
	 */
	{
		static const guint8 fixed[32] = {
			0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
			0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
		};
		g_autoptr(GBytes) fixed_key = g_bytes_new_static(fixed, sizeof fixed);
		g_autofree gchar *fixed_encoded = matrix_recovery_key_encode(fixed_key, &error);

		g_assert_no_error(error);
		tampered = g_strdup(fixed_encoded);
		tampered[5] = tampered[5] == 'a' ? 'b' : 'a';
		back = matrix_recovery_key_decode(tampered, &error);
		g_assert_null(back);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
		g_clear_error(&error);
		matrix_secure_free_string(tampered);
	}

	/* Characters outside base58, short keys, garbage. */
	back = matrix_recovery_key_decode("EsT0 OOOO", &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	back = matrix_recovery_key_decode("EsTc", &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	back = matrix_recovery_key_decode(NULL, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_null(matrix_recovery_key_encode(NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	matrix_secure_free_string(encoded);
}

static void
test_recovery_key_parity(void)
{
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *a = NULL;
	guint8 zero[32];

	/* Every recovery key starts with "Es" (the 0x8B 0x01 prefix). */
	memset(zero, 0, sizeof(zero));
	key = g_bytes_new(zero, sizeof(zero));
	a = matrix_recovery_key_encode(key, &error);
	g_assert_no_error(error);
	g_assert_true(g_str_has_prefix(a, "Es"));
}

/* ── Secret storage ──────────────────────────────────────────────────── */

static void
test_ssss_roundtrip(void)
{
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) other = NULL;
	g_autoptr(GBytes) secret = NULL;
	g_autoptr(GBytes) back = NULL;
	g_autoptr(JsonObject) encrypted = NULL;
	g_autoptr(JsonObject) tampered = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *ct = NULL;
	guint before;

	key = random_key();
	other = random_key();
	secret = g_bytes_new_static("c2VjcmV0LXNlZWQ", 15);
	encrypted = matrix_secret_storage_encrypt(key, MATRIX_SECRET_CROSS_SIGNING_MASTER, secret, &error);
	g_assert_no_error(error);
	g_assert_nonnull(json_object_get_string_member(encrypted, "iv"));
	back = matrix_secret_storage_decrypt(key, MATRIX_SECRET_CROSS_SIGNING_MASTER, encrypted, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(secret, back));
	g_clear_pointer(&back, g_bytes_unref);

	/* Wrong key, wrong name: MAC fails, nothing is decrypted. */
	before = matrix_sym_aes256_ctr_count();
	back = matrix_secret_storage_decrypt(other, MATRIX_SECRET_CROSS_SIGNING_MASTER, encrypted, &error);
	g_assert_null(back);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	back = matrix_secret_storage_decrypt(key, MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING, encrypted, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);

	/* Tampered ciphertext: the decrypt helper is never reached. */
	tampered = json_object_new();
	ct = g_strdup(json_object_get_string_member(encrypted, "ciphertext"));
	ct[0] = ct[0] == 'A' ? 'B' : 'A';
	json_object_set_string_member(tampered, "iv", json_object_get_string_member(encrypted, "iv"));
	json_object_set_string_member(tampered, "ciphertext", ct);
	json_object_set_string_member(tampered, "mac", json_object_get_string_member(encrypted, "mac"));
	back = matrix_secret_storage_decrypt(key, MATRIX_SECRET_CROSS_SIGNING_MASTER, tampered, &error);
	g_assert_null(back);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	g_assert_cmpuint(matrix_sym_aes256_ctr_count(), ==, before);

	/* Malformed members. */
	json_object_set_string_member(tampered, "iv", "short");
	back = matrix_secret_storage_decrypt(key, MATRIX_SECRET_CROSS_SIGNING_MASTER, tampered, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	json_object_remove_member(tampered, "mac");
	back = matrix_secret_storage_decrypt(key, MATRIX_SECRET_CROSS_SIGNING_MASTER, tampered, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_assert_cmpuint(matrix_sym_aes256_ctr_count(), ==, before);
}

static void
test_ssss_key_check(void)
{
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) other = NULL;
	g_autoptr(GBytes) derived = NULL;
	g_autoptr(GBytes) derived2 = NULL;
	g_autoptr(JsonObject) description = NULL;
	g_autoptr(JsonObject) no_check = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *pp;

	key = random_key();
	other = random_key();
	description = matrix_secret_storage_create_key_description(key, "Recovery", NULL, 0, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(json_object_get_string_member(description, "algorithm"), ==, MATRIX_SECRET_STORAGE_ALGORITHM);
	g_assert_true(matrix_secret_storage_check_key(key, description, &error));
	g_assert_no_error(error);
	g_assert_false(matrix_secret_storage_check_key(other, description, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);

	/* A description without a key check is not used. */
	no_check = json_object_new();
	json_object_set_string_member(no_check, "algorithm", MATRIX_SECRET_STORAGE_ALGORITHM);
	g_assert_false(matrix_secret_storage_check_key(key, no_check, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	json_object_set_string_member(no_check, "algorithm", "m.secret_storage.v2.unknown");
	g_assert_false(matrix_secret_storage_check_key(key, no_check, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);

	/* Passphrase keys: deterministic, parameters recorded, bounded. */
	derived = matrix_secret_storage_derive_passphrase_key("correct horse", "saltsalt", 1000, &error);
	g_assert_no_error(error);
	derived2 = matrix_secret_storage_derive_passphrase_key("correct horse", "saltsalt", 1000, &error);
	g_assert_true(g_bytes_equal(derived, derived2));
	g_clear_pointer(&description, json_object_unref);
	description = matrix_secret_storage_create_key_description(derived, NULL, "saltsalt", 1000, &error);
	pp = json_object_get_object_member(description, "passphrase");
	g_assert_cmpstr(json_object_get_string_member(pp, "algorithm"), ==, "m.pbkdf2");
	g_assert_cmpint(json_object_get_int_member(pp, "iterations"), ==, 1000);
	g_assert_true(matrix_secret_storage_check_key(derived, description, &error));
	g_assert_null(matrix_secret_storage_derive_passphrase_key("x", "s",
	                                                          MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS + 1,
	                                                          &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_secret_storage_derive_passphrase_key("", "s", 10, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* ── QR codes ────────────────────────────────────────────────────────── */

static void
test_qr_code(void)
{
	g_autoptr(GBytes) secret = NULL;
	g_autoptr(GBytes) bytes = NULL;
	g_autoptr(GBytes) truncated = NULL;
	g_autoptr(MatrixQrCode) code = NULL;
	g_autoptr(MatrixQrCode) parsed = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *k1 = "ZdHuDiXOdYB0lH4Z6V4UYuzKlvIUJS3UkyrqVyyN9kc";
	const gchar *k2 = "nDS0SfMv9z8MHhfZsrtuO2DutGzbmCVLckhdHjoI7wQ";
	const guint8 *data;
	gsize len;

	secret = g_bytes_new_static("12345678abc", 11);
	code = matrix_qr_code_new(MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER, "$event:example.org", k1, k2, secret, &error);
	g_assert_no_error(error);
	bytes = matrix_qr_code_encode(code);
	data = g_bytes_get_data(bytes, &len);
	g_assert_cmpmem(data, 6, "MATRIX", 6);
	g_assert_cmpuint(data[6], ==, 2);
	g_assert_cmpuint(len, ==, 6 + 4 + strlen("$event:example.org") + 64 + 11);
	parsed = matrix_qr_code_parse(bytes, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_qr_code_get_flow_id(parsed), ==, "$event:example.org");
	g_assert_cmpstr(matrix_qr_code_get_first_key(parsed), ==, k1);
	g_assert_cmpstr(matrix_qr_code_get_second_key(parsed), ==, k2);
	g_assert_true(g_bytes_equal(matrix_qr_code_get_shared_secret(parsed), secret));

	/* Truncation, bad magic, short secret, bad keys. */
	truncated = g_bytes_new(data, len - 5);
	g_clear_pointer(&parsed, matrix_qr_code_free);
	parsed = matrix_qr_code_parse(truncated, &error);
	g_assert_null(parsed);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_clear_pointer(&truncated, g_bytes_unref);
	truncated = g_bytes_new_static("NOTQRxxxxxxxxxxxxxxxxxxxxxx", 27);
	parsed = matrix_qr_code_parse(truncated, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_clear_pointer(&truncated, g_bytes_unref);
	truncated = g_bytes_new_static("short", 5);
	g_assert_null(matrix_qr_code_new(MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER, "t", k1, k2, truncated, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_qr_code_new(MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER, "t", "bad", k2, secret, &error));
	g_assert_nonnull(error);
}

/* ── Ed25519 from seeds (cross-signing keys) ─────────────────────────── */

static void
test_ed25519_seed(void)
{
	MatrixCryptoProvider *provider;
	g_autoptr(GBytes) seed = NULL;
	g_autoptr(GBytes) message = NULL;
	g_autoptr(GBytes) other = NULL;
	g_autoptr(GBytes) short_seed = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *pub = NULL;
	g_autofree gchar *pub2 = NULL;
	g_autofree gchar *sig = NULL;

	provider = matrix_crypto_provider_get_default();
	seed = random_key();
	pub = matrix_crypto_provider_ed25519_public_key(provider, seed, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(strlen(pub), ==, 43);
	pub2 = matrix_crypto_provider_ed25519_public_key(provider, seed, &error);
	g_assert_cmpstr(pub, ==, pub2);
	message = g_bytes_new_static("{\"a\":1}", 7);
	sig = matrix_crypto_provider_ed25519_sign(provider, seed, message, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_crypto_provider_ed25519_verify(provider, pub, message, sig, &error));
	g_assert_no_error(error);
	other = g_bytes_new_static("{\"a\":2}", 7);
	g_assert_false(matrix_crypto_provider_ed25519_verify(provider, pub, other, sig, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	short_seed = g_bytes_new_static("too short", 9);
	g_assert_null(matrix_crypto_provider_ed25519_sign(provider, short_seed, message, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_crypto_provider_ed25519_public_key(provider, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* ── SAS emoji table and policy defaults ─────────────────────────────── */

static void
test_sas_table(void)
{
	guint i;

	for (i = 0; i < 64; i++)
	{
		g_assert_nonnull(matrix_sas_emoji_get_symbol(i));
		g_assert_true(g_utf8_validate(matrix_sas_emoji_get_symbol(i), -1, NULL));
		g_assert_nonnull(matrix_sas_emoji_get_description(i));
	}
	g_assert_null(matrix_sas_emoji_get_symbol(64));
	g_assert_cmpstr(matrix_sas_emoji_get_description(0), ==, "Dog");
	g_assert_cmpstr(matrix_sas_emoji_get_description(29), ==, "Heart");
	g_assert_cmpstr(matrix_sas_emoji_get_description(47), ==, "Key");
	g_assert_cmpstr(matrix_sas_emoji_get_description(63), ==, "Pin");
	g_assert_cmpstr(matrix_sas_emoji_get_symbol(0), ==, "🐶");
}

static void
test_policy_defaults(void)
{
	g_autoptr(MatrixCryptoPolicy) policy = NULL;
	g_autoptr(MatrixCryptoPolicy) copy = NULL;

	policy = matrix_crypto_policy_new();
	g_assert_cmpint(matrix_crypto_policy_get_share_keys_with(policy), ==, MATRIX_KEY_SHARE_VERIFIED);
	g_assert_cmpint(matrix_crypto_policy_get_accept_forwarded(policy), ==, MATRIX_FORWARDED_KEYS_OWN_VERIFIED);
	g_assert_false(matrix_crypto_policy_get_blacklist_unverified(policy));
	matrix_crypto_policy_set_share_keys_with(policy, MATRIX_KEY_SHARE_ALL);
	copy = matrix_crypto_policy_copy(policy);
	g_assert_cmpint(matrix_crypto_policy_get_share_keys_with(copy), ==, MATRIX_KEY_SHARE_ALL);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/e2ee/canonical-json/vectors", test_canonical_vectors);
	g_test_add_func("/e2ee/canonical-json/negative", test_canonical_negative);
	g_test_add_func("/e2ee/canonical-json/signable", test_canonical_signable);
	g_test_add_func("/e2ee/symmetric/vectors", test_symmetric_vectors);
	g_test_add_func("/e2ee/symmetric/base64", test_base64);
	g_test_add_func("/e2ee/recovery-key/roundtrip", test_recovery_key);
	g_test_add_func("/e2ee/recovery-key/zero-key", test_recovery_key_parity);
	g_test_add_func("/e2ee/ssss/roundtrip-and-mac-first", test_ssss_roundtrip);
	g_test_add_func("/e2ee/ssss/key-check", test_ssss_key_check);
	g_test_add_func("/e2ee/qr/payload", test_qr_code);
	g_test_add_func("/e2ee/provider/ed25519-seed", test_ed25519_seed);
	g_test_add_func("/e2ee/sas/emoji-table", test_sas_table);
	g_test_add_func("/e2ee/policy/defaults", test_policy_defaults);
	return g_test_run();
}
