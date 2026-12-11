/* test-game-crypto.c - commitments, shuffles and the SRA cipher for games
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "e2ee/matrix-crypto-symmetric-private.h"

#include <string.h>
#include <openssl/bn.h>

/* ── Helpers ─────────────────────────────────────────────────────────── */

/*
 * element_from_bn:
 *
 * A raw number as a wire element, for building hostile input.
 */
static gchar *
element_from_bn(
	const BIGNUM *x
){
	guint8 raw[MATRIX_GAME_SRA_ELEMENT_LEN];

	g_assert_cmpint(BN_bn2binpad(x, raw, (int)sizeof(raw)), ==, (int)sizeof(raw));
	return matrix_unpadded_base64_encode(raw, sizeof(raw));
}

static gchar *
element_from_word(
	BN_ULONG w
){
	BIGNUM *x;
	gchar *text;

	x = BN_new();
	g_assert_true(BN_set_word(x, w));
	text = element_from_bn(x);
	BN_free(x);
	return text;
}

/*
 * element_p_minus:
 *
 * p - @k for the RFC 3526 prime.
 */
static gchar *
element_p_minus(
	BN_ULONG k
){
	BIGNUM *p;
	gchar *text;

	p = BN_get_rfc3526_prime_2048(NULL);
	g_assert_true(BN_sub_word(p, k));
	text = element_from_bn(p);
	BN_free(p);
	return text;
}

/*
 * flip_base64:
 *
 * A copy of @text with one character changed to another alphabet letter.
 */
static gchar *
flip_base64(
	const gchar *text,
	gsize        at
){
	gchar *copy;

	copy = g_strdup(text);
	copy[at] = copy[at] == 'A' ? 'B' : 'A';
	return copy;
}

/* ── Commitments ─────────────────────────────────────────────────────── */

static void
test_commit_roundtrip(void)
{
	g_autoptr(GBytes) value = NULL;
	g_autoptr(GBytes) empty = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *commitment = NULL;
	g_autofree gchar *nonce = NULL;
	g_autofree gchar *commitment2 = NULL;
	g_autofree gchar *nonce2 = NULL;

	value = g_bytes_new_static("A5 B1 C3", 8);
	commitment = matrix_game_commit(value, &nonce, &error);
	g_assert_no_error(error);
	g_assert_nonnull(commitment);
	g_assert_nonnull(nonce);
	g_assert_true(matrix_game_commitment_verify(commitment, nonce, value, &error));
	g_assert_no_error(error);

	/* The same value twice gives unrelated commitments (random nonce). */
	commitment2 = matrix_game_commit(value, &nonce2, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(commitment, !=, commitment2);
	g_assert_cmpstr(nonce, !=, nonce2);

	/* The nonce of one commitment does not open the other. */
	g_assert_false(matrix_game_commitment_verify(commitment, nonce2, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);

	/* An empty value is a value. */
	g_clear_pointer(&commitment2, g_free);
	g_clear_pointer(&nonce2, g_free);
	empty = g_bytes_new_static("", 0);
	commitment2 = matrix_game_commit(empty, &nonce2, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_game_commitment_verify(commitment2, nonce2, empty, &error));
	g_assert_no_error(error);
	g_assert_false(matrix_game_commitment_verify(commitment2, nonce2, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
}

static void
test_commit_tampered(void)
{
	g_autoptr(GBytes) value = NULL;
	g_autoptr(GBytes) other = NULL;
	g_autoptr(GBytes) longer = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *commitment = NULL;
	g_autofree gchar *nonce = NULL;
	g_autofree gchar *bad_commitment = NULL;
	g_autofree gchar *bad_nonce = NULL;

	value = g_bytes_new_static("board", 5);
	other = g_bytes_new_static("boarD", 5);
	longer = g_bytes_new_static("board ", 6);
	commitment = matrix_game_commit(value, &nonce, &error);
	g_assert_no_error(error);

	/* A changed value, a value with a byte appended. */
	g_assert_false(matrix_game_commitment_verify(commitment, nonce, other, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	g_assert_false(matrix_game_commitment_verify(commitment, nonce, longer, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);

	/* A changed commitment, a changed nonce. */
	bad_commitment = flip_base64(commitment, 3);
	g_assert_false(matrix_game_commitment_verify(bad_commitment, nonce, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	bad_nonce = flip_base64(nonce, 5);
	g_assert_false(matrix_game_commitment_verify(commitment, bad_nonce, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);

	/* Commitment and nonce swapped still has the right shape and fails. */
	g_assert_false(matrix_game_commitment_verify(nonce, commitment, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
}

static void
test_commit_malformed(void)
{
	g_autoptr(GBytes) value = NULL;
	g_autoptr(GBytes) huge = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *commitment = NULL;
	g_autofree gchar *nonce = NULL;
	g_autofree gchar *nonce_out = NULL;
	g_autofree gchar *truncated = NULL;
	g_autofree guint8 *big = NULL;

	value = g_bytes_new_static("x", 1);
	commitment = matrix_game_commit(value, &nonce, &error);
	g_assert_no_error(error);

	/* Missing, garbage and non-alphabet input. */
	g_assert_false(matrix_game_commitment_verify(NULL, nonce, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_false(matrix_game_commitment_verify(commitment, NULL, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_false(matrix_game_commitment_verify("!!!!", nonce, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_false(matrix_game_commitment_verify(commitment, "\xff\xfe", value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);

	/* Short and long values. */
	truncated = g_strndup(commitment, 20);
	g_assert_false(matrix_game_commitment_verify(truncated, nonce, value, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_false(matrix_game_commitment_verify("", nonce, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_false(matrix_game_commitment_verify(
		"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB", nonce, value, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);

	/* Oversized values are refused both ways. */
	big = g_malloc0(MATRIX_GAME_COMMITMENT_MAX_VALUE + 1);
	huge = g_bytes_new(big, MATRIX_GAME_COMMITMENT_MAX_VALUE + 1);
	g_assert_null(matrix_game_commit(huge, &nonce_out, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_assert_null(nonce_out);
	g_clear_error(&error);
	g_assert_false(matrix_game_commitment_verify(commitment, nonce, huge, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
}

/* ── Permutations ────────────────────────────────────────────────────── */

static void
test_permutation(void)
{
	g_autoptr(GError) error = NULL;
	g_autofree guint *perm = NULL;
	g_autofree guint *one = NULL;
	gboolean seen[52];
	guint i;

	perm = matrix_game_random_permutation(52, &error);
	g_assert_no_error(error);
	memset(seen, 0, sizeof(seen));
	for (i = 0; i < 52; i++)
	{
		g_assert_cmpuint(perm[i], <, 52);
		g_assert_false(seen[perm[i]]);
		seen[perm[i]] = TRUE;
	}

	one = matrix_game_random_permutation(1, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(one[0], ==, 0);

	g_assert_null(matrix_game_random_permutation(0, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_game_random_permutation(MATRIX_GAME_MAX_PERMUTATION + 1, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

static void
test_permutation_uniform(void)
{
	g_autoptr(GError) error = NULL;
	guint counts[3][3];
	guint round;
	guint i;
	guint j;

	/* Every card lands in every slot about a third of the time; a
	 * modulo-biased or broken shuffle drifts far outside the bounds. */
	memset(counts, 0, sizeof(counts));
	for (round = 0; round < 3000; round++)
	{
		g_autofree guint *perm = NULL;

		perm = matrix_game_random_permutation(3, &error);
		g_assert_no_error(error);
		for (i = 0; i < 3; i++)
			counts[i][perm[i]]++;
	}
	for (i = 0; i < 3; i++)
		for (j = 0; j < 3; j++)
		{
			g_assert_cmpuint(counts[i][j], >, 800);
			g_assert_cmpuint(counts[i][j], <, 1200);
		}
}

/* ── SRA ─────────────────────────────────────────────────────────────── */

static void
test_sra_cards(void)
{
	g_autoptr(GError) error = NULL;
	guint i;

	for (i = 0; i < 52; i++)
	{
		g_autofree gchar *card = NULL;
		guint index;

		card = matrix_game_sra_encode_card(i, &error);
		g_assert_no_error(error);
		g_assert_true(matrix_game_sra_element_is_valid(card));
		g_assert_true(matrix_game_sra_decode_card(card, 52, &index, &error));
		g_assert_no_error(error);
		g_assert_cmpuint(index, ==, i);
	}

	/* A card from a larger deck is not a card of a smaller one. */
	{
		g_autofree gchar *card = NULL;
		guint index;

		card = matrix_game_sra_encode_card(60, &error);
		g_assert_no_error(error);
		g_assert_false(matrix_game_sra_decode_card(card, 52, &index, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
		g_clear_error(&error);
		g_assert_false(matrix_game_sra_decode_card(card, 0, &index, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		g_assert_false(matrix_game_sra_decode_card(card, MATRIX_GAME_SRA_MAX_CARDS + 1, &index, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
	}

	g_assert_null(matrix_game_sra_encode_card(MATRIX_GAME_SRA_MAX_CARDS, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

static void
test_sra_commutes(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixGameSraKey) a = NULL;
	g_autoptr(MatrixGameSraKey) b = NULL;
	g_autofree gchar *card = NULL;
	g_autofree gchar *ab = NULL;
	g_autofree gchar *ba = NULL;
	g_autofree gchar *a_only = NULL;
	g_autofree gchar *plain = NULL;
	g_autofree gchar *a_layer = NULL;
	guint index;

	a = matrix_game_sra_key_new(&error);
	g_assert_no_error(error);
	b = matrix_game_sra_key_new(&error);
	g_assert_no_error(error);
	card = matrix_game_sra_encode_card(17, &error);
	g_assert_no_error(error);

	{
		g_autofree gchar *t = NULL;

		t = matrix_game_sra_key_encrypt(a, card, &error);
		g_assert_no_error(error);
		g_assert_cmpstr(t, !=, card);
		ab = matrix_game_sra_key_encrypt(b, t, &error);
		g_assert_no_error(error);
	}
	{
		g_autofree gchar *t = NULL;

		t = matrix_game_sra_key_encrypt(b, card, &error);
		g_assert_no_error(error);
		ba = matrix_game_sra_key_encrypt(a, t, &error);
		g_assert_no_error(error);
	}
	g_assert_cmpstr(ab, ==, ba);

	/* Remove A first, then B: any order works. */
	a_only = matrix_game_sra_key_decrypt(a, ab, &error);
	g_assert_no_error(error);
	plain = matrix_game_sra_key_decrypt(b, a_only, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(plain, ==, card);
	g_assert_true(matrix_game_sra_decode_card(plain, 52, &index, &error));
	g_assert_cmpuint(index, ==, 17);

	/* With one layer still on, the element is not a card. */
	a_layer = matrix_game_sra_key_decrypt(b, ab, &error);
	g_assert_no_error(error);
	g_assert_false(matrix_game_sra_decode_card(a_layer, 52, &index, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
}

static void
test_sra_export_import(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixGameSraKey) key = NULL;
	g_autoptr(MatrixGameSraKey) copy = NULL;
	g_autoptr(MatrixGameSraKey) wrong = NULL;
	g_autofree gchar *card = NULL;
	g_autofree gchar *enc = NULL;
	g_autofree gchar *enc2 = NULL;
	g_autofree gchar *dec = NULL;
	g_autofree gchar *wrong_dec = NULL;
	gchar *secret;
	guint index;

	key = matrix_game_sra_key_new(&error);
	g_assert_no_error(error);
	secret = matrix_game_sra_key_export_secret(key);
	g_assert_nonnull(secret);
	copy = matrix_game_sra_key_new_from_secret(secret, &error);
	g_assert_no_error(error);
	matrix_secure_free_string(secret);

	/* The imported key encrypts and decrypts exactly as the original. */
	card = matrix_game_sra_encode_card(3, &error);
	enc = matrix_game_sra_key_encrypt(key, card, &error);
	g_assert_no_error(error);
	enc2 = matrix_game_sra_key_encrypt(copy, card, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(enc, ==, enc2);
	dec = matrix_game_sra_key_decrypt(copy, enc, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(dec, ==, card);

	/* A wrong key decrypts to something that is not a card. */
	wrong = matrix_game_sra_key_new(&error);
	g_assert_no_error(error);
	wrong_dec = matrix_game_sra_key_decrypt(wrong, enc, &error);
	g_assert_no_error(error);
	g_assert_false(matrix_game_sra_decode_card(wrong_dec, 52, &index, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
}

static void
test_sra_bad_secret(void)
{
	g_autoptr(GError) error = NULL;
	g_autofree gchar *zero = NULL;
	g_autofree gchar *one = NULL;
	g_autofree gchar *q = NULL;
	g_autofree gchar *short_key = NULL;
	BIGNUM *qn;
	guint8 raw[16];

	zero = element_from_word(0);
	one = element_from_word(1);
	g_assert_null(matrix_game_sra_key_new_from_secret(zero, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);
	g_assert_null(matrix_game_sra_key_new_from_secret(one, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);

	/* q itself is out of range (exponents live modulo q). */
	qn = BN_get_rfc3526_prime_2048(NULL);
	g_assert_true(BN_sub_word(qn, 1));
	g_assert_true(BN_rshift1(qn, qn));
	q = element_from_bn(qn);
	BN_free(qn);
	g_assert_null(matrix_game_sra_key_new_from_secret(q, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);

	memset(raw, 7, sizeof(raw));
	short_key = matrix_unpadded_base64_encode(raw, sizeof(raw));
	g_assert_null(matrix_game_sra_key_new_from_secret(short_key, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_null(matrix_game_sra_key_new_from_secret("not base64!", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_null(matrix_game_sra_key_new_from_secret(NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
}

static void
test_sra_bad_elements(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixGameSraKey) key = NULL;
	g_autofree gchar *zero = NULL;
	g_autofree gchar *one = NULL;
	g_autofree gchar *p_minus_1 = NULL;
	g_autofree gchar *p_minus_4 = NULL;
	g_autofree gchar *p_itself = NULL;
	g_autofree gchar *all_ff = NULL;
	g_autofree gchar *short_el = NULL;
	g_autofree gchar *long_el = NULL;
	guint8 raw[MATRIX_GAME_SRA_ELEMENT_LEN + 1];
	const gchar *bad[8];
	guint i;

	key = matrix_game_sra_key_new(&error);
	g_assert_no_error(error);

	zero = element_from_word(0);
	one = element_from_word(1);
	p_minus_1 = element_p_minus(1);
	/* p = 3 (mod 4), so -1 is a non-residue and -4 = p - 4 is one too */
	p_minus_4 = element_p_minus(4);
	p_itself = element_p_minus(0);
	memset(raw, 0xff, sizeof(raw));
	all_ff = matrix_unpadded_base64_encode(raw, MATRIX_GAME_SRA_ELEMENT_LEN);
	short_el = matrix_unpadded_base64_encode(raw, 32);
	long_el = matrix_unpadded_base64_encode(raw, sizeof(raw));

	bad[0] = zero;
	bad[1] = one;
	bad[2] = p_minus_1;
	bad[3] = p_minus_4;
	bad[4] = p_itself;
	bad[5] = all_ff;
	bad[6] = short_el;
	bad[7] = long_el;
	for (i = 0; i < G_N_ELEMENTS(bad); i++)
	{
		g_autofree gchar *out = NULL;

		g_assert_false(matrix_game_sra_element_is_valid(bad[i]));
		out = matrix_game_sra_key_encrypt(key, bad[i], &error);
		g_assert_null(out);
		g_assert_nonnull(error);
		g_assert_true(error->domain == MATRIX_ERROR);
		g_assert_true(error->code == MATRIX_ERROR_KEY || error->code == MATRIX_ERROR_DECODE
		              || error->code == MATRIX_ERROR_TOO_LARGE);
		g_clear_error(&error);
		out = matrix_game_sra_key_decrypt(key, bad[i], &error);
		g_assert_null(out);
		g_assert_nonnull(error);
		g_clear_error(&error);
	}
	g_assert_false(matrix_game_sra_element_is_valid(NULL));
	g_assert_false(matrix_game_sra_element_is_valid("****"));
	g_assert_false(matrix_game_sra_element_is_valid(""));
}

/*
 * test_sra_two_player_deal:
 *
 * The whole mental-poker flow for a 52-card deck between Alice and Bob:
 * both encrypt and shuffle, both swap their shuffle layer for a key per
 * position, then each card is read by its owner with the other's key.
 * Every card comes out exactly once.
 */
static void
test_sra_two_player_deal(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixGameSraKey) alice = NULL;
	g_autoptr(MatrixGameSraKey) bob = NULL;
	g_autoptr(GPtrArray) deck = NULL;
	g_autoptr(GPtrArray) alice_keys = NULL;
	g_autoptr(GPtrArray) bob_keys = NULL;
	gboolean seen[52];
	guint pass;
	guint i;

	alice = matrix_game_sra_key_new(&error);
	g_assert_no_error(error);
	bob = matrix_game_sra_key_new(&error);
	g_assert_no_error(error);

	deck = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i < 52; i++)
		g_ptr_array_add(deck, matrix_game_sra_encode_card(i, NULL));

	/* Pass 1: each player encrypts every card and shuffles the deck. */
	for (pass = 0; pass < 2; pass++)
	{
		MatrixGameSraKey *key;
		g_autoptr(GPtrArray) next = NULL;
		g_autofree guint *perm = NULL;

		key = pass == 0 ? alice : bob;
		perm = matrix_game_random_permutation(52, &error);
		g_assert_no_error(error);
		next = g_ptr_array_new_with_free_func(g_free);
		for (i = 0; i < 52; i++)
		{
			gchar *enc;

			g_assert_true(matrix_game_sra_element_is_valid(g_ptr_array_index(deck, perm[i])));
			enc = matrix_game_sra_key_encrypt(key, g_ptr_array_index(deck, perm[i]), &error);
			g_assert_no_error(error);
			g_ptr_array_add(next, enc);
		}
		g_clear_pointer(&deck, g_ptr_array_unref);
		deck = g_steal_pointer(&next);
	}

	/* Pass 2: each player swaps their deck layer for per-position keys. */
	alice_keys = g_ptr_array_new_with_free_func(g_object_unref);
	bob_keys = g_ptr_array_new_with_free_func(g_object_unref);
	for (pass = 0; pass < 2; pass++)
	{
		MatrixGameSraKey *key;
		GPtrArray *keys;

		key = pass == 0 ? alice : bob;
		keys = pass == 0 ? alice_keys : bob_keys;
		for (i = 0; i < 52; i++)
		{
			g_autofree gchar *stripped = NULL;
			MatrixGameSraKey *card_key;

			card_key = matrix_game_sra_key_new(&error);
			g_assert_no_error(error);
			g_ptr_array_add(keys, card_key);
			stripped = matrix_game_sra_key_decrypt(key, g_ptr_array_index(deck, i), &error);
			g_assert_no_error(error);
			g_free(g_ptr_array_index(deck, i));
			g_ptr_array_index(deck, i) = matrix_game_sra_key_encrypt(card_key, stripped, &error);
			g_assert_no_error(error);
		}
	}

	/* Reveal: odd positions go to Alice (Bob sends his key), even ones to
	 * Bob (Alice sends hers); the receiver removes both layers. */
	memset(seen, 0, sizeof(seen));
	for (i = 0; i < 52; i++)
	{
		g_autoptr(MatrixGameSraKey) received = NULL;
		g_autofree gchar *first = NULL;
		g_autofree gchar *plain = NULL;
		MatrixGameSraKey *sender_key;
		MatrixGameSraKey *own_key;
		gchar *secret;
		guint index;

		sender_key = (i % 2) ? g_ptr_array_index(bob_keys, i) : g_ptr_array_index(alice_keys, i);
		own_key = (i % 2) ? g_ptr_array_index(alice_keys, i) : g_ptr_array_index(bob_keys, i);
		secret = matrix_game_sra_key_export_secret(sender_key);
		received = matrix_game_sra_key_new_from_secret(secret, &error);
		matrix_secure_free_string(secret);
		g_assert_no_error(error);

		first = matrix_game_sra_key_decrypt(received, g_ptr_array_index(deck, i), &error);
		g_assert_no_error(error);
		plain = matrix_game_sra_key_decrypt(own_key, first, &error);
		g_assert_no_error(error);
		g_assert_true(matrix_game_sra_decode_card(plain, 52, &index, &error));
		g_assert_no_error(error);
		g_assert_false(seen[index]);
		seen[index] = TRUE;
	}
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);

	g_test_add_func("/game/commit/roundtrip", test_commit_roundtrip);
	g_test_add_func("/game/commit/tampered", test_commit_tampered);
	g_test_add_func("/game/commit/malformed", test_commit_malformed);
	g_test_add_func("/game/permutation/basic", test_permutation);
	g_test_add_func("/game/permutation/uniform", test_permutation_uniform);
	g_test_add_func("/game/sra/cards", test_sra_cards);
	g_test_add_func("/game/sra/commutes", test_sra_commutes);
	g_test_add_func("/game/sra/export-import", test_sra_export_import);
	g_test_add_func("/game/sra/bad-secret", test_sra_bad_secret);
	g_test_add_func("/game/sra/bad-elements", test_sra_bad_elements);
	g_test_add_func("/game/sra/two-player-deal", test_sra_two_player_deal);

	return g_test_run();
}
