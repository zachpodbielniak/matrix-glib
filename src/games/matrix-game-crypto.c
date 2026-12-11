/* matrix-game-crypto.c - commitments, shuffles and the SRA cipher for games
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The game primitives keep their own small OpenSSL wrapper, as the media
 * and RTC code do: SHA-256 comes through matrix_sym_sha256(), randomness
 * through matrix_secure_random(), and the only direct libcrypto calls are
 * the BIGNUM operations of the SRA cipher below.  Nothing here logs, and
 * no error message names a value.
 *
 * SRA in brief.  Let p be the RFC 3526 2048-bit safe prime, p = 2q + 1
 * with q prime.  The quadratic residues modulo p form the subgroup of
 * order q.  A key is a pair (e, d) with e * d = 1 (mod q); encryption is
 * x^e mod p and decryption x^d mod p.  Because exponentiation commutes,
 * (x^a)^b = (x^b)^a, players can encrypt a deck in turn and remove their
 * layers in any order.  Cards are encoded as quadratic residues
 * ((index + 2)^2) and every element read from the wire must be one, so
 * the Legendre symbol, which plain SRA leaks, carries nothing.
 */

#include "matrix-glib.h"
#include "e2ee/matrix-crypto-symmetric-private.h"

#include <string.h>
#include <openssl/bn.h>

/* Domain separation for commitments: a game commitment can never be
 * confused with a hash computed anywhere else. */
#define COMMIT_DOMAIN     "matrix-glib game commitment v1"
#define COMMIT_DOMAIN_LEN (sizeof(COMMIT_DOMAIN))

/* Size of the random encryption exponent.  Recovering it from a known
 * card and its encryption is a discrete logarithm with a 2^256 range
 * (2^128 work for the kangaroo method). */
#define SRA_EXPONENT_LEN  (32)

struct _MatrixGameSraKey
{
	GObject parent_instance;

	BIGNUM *e;
	BIGNUM *d;
};

G_DEFINE_FINAL_TYPE(MatrixGameSraKey, matrix_game_sra_key, G_TYPE_OBJECT)

/* ── The group ───────────────────────────────────────────────────────── */

typedef struct
{
	BIGNUM *p;
	BIGNUM *q;
	BIGNUM *p_minus_1;
} SraGroup;

/*
 * sra_group_get:
 *
 * The modulus and subgroup order, computed once per process and never
 * freed.  Read-only after initialisation, so safe to share between
 * threads (each operation uses its own BN_CTX).
 */
static const SraGroup *
sra_group_get(void)
{
	static SraGroup group;
	static gsize initialised = 0;

	if (g_once_init_enter(&initialised))
	{
		group.p = BN_get_rfc3526_prime_2048(NULL);
		group.q = BN_dup(group.p);
		group.p_minus_1 = BN_dup(group.p);
		if (group.p == NULL || group.q == NULL || group.p_minus_1 == NULL
		    || !BN_sub_word(group.p_minus_1, 1)
		    || !BN_sub_word(group.q, 1)
		    || !BN_rshift1(group.q, group.q))
			g_error("SRA group setup failed");
		g_once_init_leave(&initialised, 1);
	}
	return &group;
}

/* ── Element encoding ────────────────────────────────────────────────── */

/*
 * element_decode:
 * @text: an unpadded base64 element
 * @ctx: a BN_CTX
 * @error: return location for a #GError
 *
 * Decodes and validates one element: exactly MATRIX_GAME_SRA_ELEMENT_LEN
 * bytes, 1 < x < p - 1, and a quadratic residue (x^q = 1 mod p).  The
 * last check keeps every value inside the prime-order subgroup, where the
 * cipher is a permutation and leaks no symbol.
 *
 * Returns: (transfer full) (nullable): the number, or %NULL on error
 */
static BIGNUM *
element_decode(
	const gchar *text,
	BN_CTX      *ctx,
	GError     **error
){
	const SraGroup *group;
	g_autofree guint8 *raw = NULL;
	gsize raw_len;
	BIGNUM *x;
	BIGNUM *check;
	gboolean ok;

	group = sra_group_get();
	raw = matrix_unpadded_base64_decode(text, MATRIX_GAME_SRA_ELEMENT_LEN, &raw_len, error);
	if (raw == NULL)
		return NULL;
	if (raw_len != MATRIX_GAME_SRA_ELEMENT_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
		                    "Game element has the wrong length");
		return NULL;
	}

	x = BN_bin2bn(raw, (int)raw_len, NULL);
	if (x == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Out of memory");
		return NULL;
	}

	/* Range: 1 and p - 1 are the elements of order 1 and 2. */
	if (BN_cmp(x, BN_value_one()) <= 0 || BN_cmp(x, group->p_minus_1) >= 0)
	{
		BN_free(x);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                    "Game element is out of range");
		return NULL;
	}

	/* Subgroup membership (public value, so the plain exponentiation). */
	check = BN_new();
	ok = check != NULL && BN_mod_exp(check, x, group->q, group->p, ctx) && BN_is_one(check);
	BN_free(check);
	if (!ok)
	{
		BN_free(x);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                    "Game element is not in the card group");
		return NULL;
	}
	return x;
}

/*
 * element_encode:
 * @x: a number below p
 *
 * Returns: (transfer full): @x as fixed-length unpadded base64
 */
static gchar *
element_encode(
	const BIGNUM *x
){
	guint8 raw[MATRIX_GAME_SRA_ELEMENT_LEN];
	gchar *text;

	if (BN_bn2binpad(x, raw, (int)sizeof(raw)) != (int)sizeof(raw))
		g_error("SRA element does not fit");
	text = matrix_unpadded_base64_encode(raw, sizeof(raw));
	matrix_secure_wipe(raw, sizeof(raw));
	return text;
}

/* ── Commitments ─────────────────────────────────────────────────────── */

/*
 * commitment_digest:
 *
 * SHA-256(domain || NUL || nonce || value) into @out.
 */
static void
commitment_digest(
	const guint8 *nonce,
	gconstpointer value,
	gsize         value_len,
	guint8       *out
){
	guint8 *buf;
	gsize len;

	len = COMMIT_DOMAIN_LEN + MATRIX_GAME_COMMITMENT_NONCE_LEN + value_len;
	buf = g_malloc(len);
	memcpy(buf, COMMIT_DOMAIN, COMMIT_DOMAIN_LEN);
	memcpy(buf + COMMIT_DOMAIN_LEN, nonce, MATRIX_GAME_COMMITMENT_NONCE_LEN);
	if (value_len > 0)
		memcpy(buf + COMMIT_DOMAIN_LEN + MATRIX_GAME_COMMITMENT_NONCE_LEN, value, value_len);
	matrix_sym_sha256(buf, len, out);

	/* The value is hidden information until it is revealed. */
	matrix_secure_wipe(buf, len);
	g_free(buf);
}

/**
 * matrix_game_commit:
 * @value: the value to commit to (at most %MATRIX_GAME_COMMITMENT_MAX_VALUE bytes)
 * @out_nonce: (out) (transfer full): the random nonce, unpadded base64;
 *   keep it secret until the value is revealed
 * @error: return location for a #GError, or %NULL
 *
 * Commits to @value: the result can be published now, and later anyone
 * given @value and the nonce checks with matrix_game_commitment_verify()
 * that the value was fixed when the commitment was made.  The 32-byte
 * random nonce hides even a value from a small set (a Battleship board,
 * a card), and the digest is domain-separated.
 *
 * Returns: (transfer full) (nullable): the commitment, unpadded base64,
 *   or %NULL on error
 */
gchar *
matrix_game_commit(
	GBytes  *value,
	gchar  **out_nonce,
	GError **error
){
	guint8 nonce[MATRIX_GAME_COMMITMENT_NONCE_LEN];
	guint8 digest[MATRIX_GAME_COMMITMENT_LEN];
	gconstpointer data;
	gsize len;
	gchar *commitment;

	g_return_val_if_fail(value != NULL, NULL);
	g_return_val_if_fail(out_nonce != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	*out_nonce = NULL;
	data = g_bytes_get_data(value, &len);
	if (len > MATRIX_GAME_COMMITMENT_MAX_VALUE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		                    "Committed value is too large");
		return NULL;
	}
	if (!matrix_secure_random(nonce, sizeof(nonce), error))
		return NULL;

	commitment_digest(nonce, data, len, digest);
	commitment = matrix_unpadded_base64_encode(digest, sizeof(digest));
	*out_nonce = matrix_unpadded_base64_encode(nonce, sizeof(nonce));
	matrix_secure_wipe(nonce, sizeof(nonce));
	return commitment;
}

/**
 * matrix_game_commitment_verify:
 * @commitment: the published commitment, base64
 * @nonce: the revealed nonce, base64
 * @value: the revealed value
 * @error: return location for a #GError, or %NULL
 *
 * Checks that @value and @nonce open @commitment.  The digests are
 * compared in constant time.  A malformed commitment or nonce fails with
 * %MATRIX_ERROR_DECODE, a value over %MATRIX_GAME_COMMITMENT_MAX_VALUE
 * with %MATRIX_ERROR_TOO_LARGE and a mismatch with %MATRIX_ERROR_SIGNATURE.
 *
 * Returns: %TRUE when the commitment opens to @value
 */
gboolean
matrix_game_commitment_verify(
	const gchar *commitment,
	const gchar *nonce,
	GBytes      *value,
	GError     **error
){
	g_autofree guint8 *want = NULL;
	g_autofree guint8 *nonce_raw = NULL;
	guint8 digest[MATRIX_GAME_COMMITMENT_LEN];
	gconstpointer data;
	gsize len;
	gsize want_len;
	gsize nonce_len;
	gboolean equal;

	g_return_val_if_fail(value != NULL, FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	/* Shapes first: both values come from another player. */
	want = matrix_unpadded_base64_decode(commitment, MATRIX_GAME_COMMITMENT_LEN, &want_len, error);
	if (want == NULL)
		return FALSE;
	nonce_raw = matrix_unpadded_base64_decode(nonce, MATRIX_GAME_COMMITMENT_NONCE_LEN, &nonce_len, error);
	if (nonce_raw == NULL)
		return FALSE;
	if (want_len != MATRIX_GAME_COMMITMENT_LEN || nonce_len != MATRIX_GAME_COMMITMENT_NONCE_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
		                    "Commitment or nonce has the wrong length");
		return FALSE;
	}
	data = g_bytes_get_data(value, &len);
	if (len > MATRIX_GAME_COMMITMENT_MAX_VALUE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		                    "Committed value is too large");
		return FALSE;
	}

	commitment_digest(nonce_raw, data, len, digest);
	equal = matrix_secure_equal(digest, want, MATRIX_GAME_COMMITMENT_LEN);
	matrix_secure_wipe(digest, sizeof(digest));
	if (!equal)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE,
		                    "Commitment does not match the revealed value");
		return FALSE;
	}
	return TRUE;
}

/* ── Shuffles ────────────────────────────────────────────────────────── */

/*
 * random_below:
 *
 * A uniform integer in [0, bound) from the CSPRNG, by rejection: draws
 * that fall in the incomplete last block of 2^32 are thrown away, so
 * there is no modulo bias.
 */
static gboolean
random_below(
	guint32  bound,
	guint32 *out,
	GError **error
){
	guint32 limit;
	guint32 draw;

	limit = G_MAXUINT32 - (G_MAXUINT32 % bound);
	do
	{
		if (!matrix_secure_random((guint8 *)&draw, sizeof(draw), error))
			return FALSE;
	} while (draw >= limit);
	*out = draw % bound;
	return TRUE;
}

/**
 * matrix_game_random_permutation:
 * @n: the number of positions (1 to %MATRIX_GAME_MAX_PERMUTATION)
 * @error: return location for a #GError, or %NULL
 *
 * A uniformly random permutation of 0 .. @n - 1 (Fisher-Yates over the
 * CSPRNG, without modulo bias), for shuffling a deck.  Free with g_free().
 *
 * Returns: (transfer full) (array length=n) (nullable): the permutation,
 *   or %NULL on error
 */
guint *
matrix_game_random_permutation(
	guint    n,
	GError **error
){
	g_autofree guint *perm = NULL;
	guint i;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (n == 0 || n > MATRIX_GAME_MAX_PERMUTATION)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Permutation size is out of range");
		return NULL;
	}
	perm = g_new(guint, n);
	for (i = 0; i < n; i++)
		perm[i] = i;

	/* Walk down, swapping each slot with a uniform earlier-or-same one. */
	for (i = n - 1; i > 0; i--)
	{
		guint32 j;
		guint tmp;

		if (!random_below((guint32)i + 1, &j, error))
			return NULL;
		tmp = perm[i];
		perm[i] = perm[j];
		perm[j] = tmp;
	}
	return g_steal_pointer(&perm);
}

/* ── Card encoding ───────────────────────────────────────────────────── */

/*
 * card_value:
 *
 * The group element of card @index: (index + 2)^2, a quadratic residue
 * well inside the range (index + 2 > 1, and the square is tiny next to p).
 */
static BIGNUM *
card_value(
	guint index
){
	BIGNUM *x;
	guint64 v;

	v = (guint64)index + 2;
	x = BN_new();
	if (x == NULL || !BN_set_word(x, (BN_ULONG)(v * v)))
		g_error("SRA card setup failed");
	return x;
}

/**
 * matrix_game_sra_encode_card:
 * @index: the card's position in the unshuffled deck
 *   (below %MATRIX_GAME_SRA_MAX_CARDS)
 * @error: return location for a #GError, or %NULL
 *
 * The plaintext group element for card @index, ready for the first
 * player's matrix_game_sra_key_encrypt().  Every client computes the
 * same values, so the unencrypted deck is never sent.
 *
 * Returns: (transfer full) (nullable): the element, unpadded base64
 */
gchar *
matrix_game_sra_encode_card(
	guint    index,
	GError **error
){
	BIGNUM *x;
	gchar *text;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (index >= MATRIX_GAME_SRA_MAX_CARDS)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Card index is out of range");
		return NULL;
	}
	x = card_value(index);
	text = element_encode(x);
	BN_free(x);
	return text;
}

/**
 * matrix_game_sra_decode_card:
 * @element: a fully decrypted element, base64
 * @n_cards: the size of the deck (1 to %MATRIX_GAME_SRA_MAX_CARDS)
 * @out_index: (out): the card's index
 * @error: return location for a #GError, or %NULL
 *
 * Maps a fully decrypted element back to its card.  An element that is
 * not one of the deck's cards (a layer is still on it, or someone sent a
 * wrong key) fails with %MATRIX_ERROR_KEY.
 *
 * Returns: %TRUE when @element is a card of the deck
 */
gboolean
matrix_game_sra_decode_card(
	const gchar *element,
	guint        n_cards,
	guint       *out_index,
	GError     **error
){
	BN_CTX *ctx;
	BIGNUM *x;
	guint i;
	gboolean found;

	g_return_val_if_fail(out_index != NULL, FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	*out_index = 0;
	if (n_cards == 0 || n_cards > MATRIX_GAME_SRA_MAX_CARDS)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Deck size is out of range");
		return FALSE;
	}
	ctx = BN_CTX_new();
	if (ctx == NULL)
		g_error("Out of memory");
	x = element_decode(element, ctx, error);
	BN_CTX_free(ctx);
	if (x == NULL)
		return FALSE;

	/* A card value fits in a machine word; anything larger is not one. */
	found = FALSE;
	if (BN_num_bytes(x) <= (int)sizeof(BN_ULONG))
	{
		BN_ULONG w;

		w = BN_get_word(x);
		for (i = 0; i < n_cards; i++)
		{
			guint64 v;

			v = (guint64)i + 2;
			if ((BN_ULONG)(v * v) == w)
			{
				*out_index = i;
				found = TRUE;
				break;
			}
		}
	}
	BN_free(x);
	if (!found)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                    "Element is not a card of this deck");
		return FALSE;
	}
	return TRUE;
}

/**
 * matrix_game_sra_element_is_valid:
 * @element: (nullable): a base64 element
 *
 * Whether @element is well-formed: the right length and a member of the
 * card group.  Use it to check a whole deck from another player before
 * working on it.
 *
 * Returns: %TRUE when @element can be encrypted or decrypted
 */
gboolean
matrix_game_sra_element_is_valid(
	const gchar *element
){
	BN_CTX *ctx;
	BIGNUM *x;

	ctx = BN_CTX_new();
	if (ctx == NULL)
		g_error("Out of memory");
	x = element_decode(element, ctx, NULL);
	BN_CTX_free(ctx);
	if (x == NULL)
		return FALSE;
	BN_free(x);
	return TRUE;
}

/* ── Keys ────────────────────────────────────────────────────────────── */

static void
matrix_game_sra_key_finalize(
	GObject *object
){
	MatrixGameSraKey *self;

	self = MATRIX_GAME_SRA_KEY(object);
	BN_clear_free(self->e);
	BN_clear_free(self->d);
	G_OBJECT_CLASS(matrix_game_sra_key_parent_class)->finalize(object);
}

static void
matrix_game_sra_key_class_init(
	MatrixGameSraKeyClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_game_sra_key_finalize;
}

static void
matrix_game_sra_key_init(
	MatrixGameSraKey *self
){
}

/*
 * key_from_exponent:
 * @exponent: (transfer full): one half of the key pair, 1 < x < q
 * @exponent_is_e: whether @exponent is the encryption half
 *
 * Builds a key by inverting @exponent modulo q (prime, so every exponent
 * in range is invertible).  Both halves are marked constant-time.
 */
static MatrixGameSraKey *
key_from_exponent(
	BIGNUM  *exponent,
	gboolean exponent_is_e,
	GError **error
){
	const SraGroup *group;
	MatrixGameSraKey *self;
	BN_CTX *ctx;
	BIGNUM *other;

	group = sra_group_get();
	BN_set_flags(exponent, BN_FLG_CONSTTIME);
	ctx = BN_CTX_new();
	if (ctx == NULL)
		g_error("Out of memory");
	other = BN_mod_inverse(NULL, exponent, group->q, ctx);
	BN_CTX_free(ctx);
	if (other == NULL)
	{
		BN_clear_free(exponent);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                    "Game key is not invertible");
		return NULL;
	}
	BN_set_flags(other, BN_FLG_CONSTTIME);

	self = g_object_new(MATRIX_TYPE_GAME_SRA_KEY, NULL);
	self->e = exponent_is_e ? exponent : other;
	self->d = exponent_is_e ? other : exponent;
	return self;
}

/**
 * matrix_game_sra_key_new:
 * @error: return location for a #GError, or %NULL
 *
 * A fresh random SRA key.  A player makes one for their shuffle layer
 * and one for each card position; revealing a card's key (with
 * matrix_game_sra_key_export_secret()) reveals that card and nothing else.
 *
 * Returns: (transfer full) (nullable): the key, or %NULL on error
 */
MatrixGameSraKey *
matrix_game_sra_key_new(
	GError **error
){
	guint8 raw[SRA_EXPONENT_LEN];
	BIGNUM *e;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	/* An odd 256-bit exponent: below q, above 1, so it is invertible. */
	if (!matrix_secure_random(raw, sizeof(raw), error))
		return NULL;
	raw[0] |= 0x80;
	raw[sizeof(raw) - 1] |= 0x01;
	e = BN_secure_new();
	if (e == NULL)
		e = BN_new();
	if (e == NULL || BN_bin2bn(raw, (int)sizeof(raw), e) == NULL)
		g_error("Out of memory");
	matrix_secure_wipe(raw, sizeof(raw));
	return key_from_exponent(e, TRUE, error);
}

/**
 * matrix_game_sra_key_new_from_secret:
 * @secret: a decryption exponent from matrix_game_sra_key_export_secret()
 * @error: return location for a #GError, or %NULL
 *
 * Rebuilds a key another player revealed.  The exponent must be in
 * 1 < d < q; anything else fails with %MATRIX_ERROR_KEY or
 * %MATRIX_ERROR_DECODE.
 *
 * Returns: (transfer full) (nullable): the key, or %NULL on error
 */
MatrixGameSraKey *
matrix_game_sra_key_new_from_secret(
	const gchar *secret,
	GError     **error
){
	const SraGroup *group;
	g_autofree guint8 *raw = NULL;
	gsize raw_len;
	BIGNUM *d;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	group = sra_group_get();
	raw = matrix_unpadded_base64_decode(secret, MATRIX_GAME_SRA_ELEMENT_LEN, &raw_len, error);
	if (raw == NULL)
		return NULL;
	if (raw_len != MATRIX_GAME_SRA_ELEMENT_LEN)
	{
		matrix_secure_wipe(raw, raw_len);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
		                    "Game key has the wrong length");
		return NULL;
	}
	d = BN_bin2bn(raw, (int)raw_len, NULL);
	matrix_secure_wipe(raw, raw_len);
	if (d == NULL)
		g_error("Out of memory");
	if (BN_cmp(d, BN_value_one()) <= 0 || BN_cmp(d, group->q) >= 0)
	{
		BN_clear_free(d);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                    "Game key is out of range");
		return NULL;
	}
	return key_from_exponent(d, FALSE, error);
}

/**
 * matrix_game_sra_key_export_secret:
 * @self: a #MatrixGameSraKey
 *
 * The decryption exponent, for handing a card's key to another player
 * (or every key to everyone once a hand is over, so the deal can be
 * audited).  The encryption exponent follows from it, so export a key
 * only when its card may be read.  Free with matrix_secure_free_string().
 *
 * Returns: (transfer full): the exponent, unpadded base64
 */
gchar *
matrix_game_sra_key_export_secret(
	MatrixGameSraKey *self
){
	g_return_val_if_fail(MATRIX_IS_GAME_SRA_KEY(self), NULL);

	return element_encode(self->d);
}

/*
 * key_apply:
 *
 * x^exponent mod p for a validated element, in constant time (the
 * exponent is secret).
 */
static gchar *
key_apply(
	const BIGNUM *exponent,
	const gchar  *element,
	GError      **error
){
	const SraGroup *group;
	BN_CTX *ctx;
	BIGNUM *x;
	BIGNUM *y;
	gchar *text;

	group = sra_group_get();
	ctx = BN_CTX_new();
	if (ctx == NULL)
		g_error("Out of memory");
	x = element_decode(element, ctx, error);
	if (x == NULL)
	{
		BN_CTX_free(ctx);
		return NULL;
	}
	y = BN_new();
	if (y == NULL || !BN_mod_exp_mont_consttime(y, x, exponent, group->p, ctx, NULL))
	{
		BN_free(x);
		BN_free(y);
		BN_CTX_free(ctx);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO,
		                    "Game cipher operation failed");
		return NULL;
	}
	text = element_encode(y);
	BN_clear_free(x);
	BN_clear_free(y);
	BN_CTX_free(ctx);
	return text;
}

/**
 * matrix_game_sra_key_encrypt:
 * @self: a #MatrixGameSraKey
 * @element: an element, base64 (a card from matrix_game_sra_encode_card()
 *   or one already encrypted by other players)
 * @error: return location for a #GError, or %NULL
 *
 * Adds this key's layer to @element.  Layers commute: they can be
 * removed in any order.  A malformed element or one outside the card
 * group fails with %MATRIX_ERROR_DECODE or %MATRIX_ERROR_KEY.
 *
 * Returns: (transfer full) (nullable): the encrypted element, base64
 */
gchar *
matrix_game_sra_key_encrypt(
	MatrixGameSraKey *self,
	const gchar      *element,
	GError          **error
){
	g_return_val_if_fail(MATRIX_IS_GAME_SRA_KEY(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	return key_apply(self->e, element, error);
}

/**
 * matrix_game_sra_key_decrypt:
 * @self: a #MatrixGameSraKey
 * @element: an element carrying this key's layer, base64
 * @error: return location for a #GError, or %NULL
 *
 * Removes this key's layer from @element.  Decrypting with the wrong key
 * gives another group element, not an error; matrix_game_sra_decode_card()
 * catches that at the end.
 *
 * Returns: (transfer full) (nullable): the element, base64
 */
gchar *
matrix_game_sra_key_decrypt(
	MatrixGameSraKey *self,
	const gchar      *element,
	GError          **error
){
	g_return_val_if_fail(MATRIX_IS_GAME_SRA_KEY(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	return key_apply(self->d, element, error);
}
