/* matrix-game-crypto.h - primitives for games played over Matrix events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Games between clients have no referee: the homeserver relays events it
 * does not understand.  Hidden information (a Battleship board, a dealt
 * card) needs two primitives so that nobody has to trust the other side:
 *
 *   - salted commitments: publish a hash now, reveal the value later, and
 *     anyone can check the value was fixed in advance;
 *   - an SRA commutative cipher ("mental poker"): every player encrypts
 *     the deck in turn and shuffles it, so no single player knows the
 *     order, and a card is read only when every other player hands over
 *     the key for it.
 *
 * Every value that crosses the wire is unpadded standard base64.  The
 * functions are CPU-bound (2048-bit modular exponentiation); callers on
 * a GLib main loop run them in a worker thread.  A MatrixGameSraKey is
 * immutable once created, so one key may be used from several threads.
 */

#ifndef MATRIX_GAME_CRYPTO_H
#define MATRIX_GAME_CRYPTO_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

/**
 * MATRIX_GAME_COMMITMENT_LEN:
 *
 * Length in bytes of a decoded commitment (a SHA-256 digest).
 */
#define MATRIX_GAME_COMMITMENT_LEN (32)

/**
 * MATRIX_GAME_COMMITMENT_NONCE_LEN:
 *
 * Length in bytes of a decoded commitment nonce.
 */
#define MATRIX_GAME_COMMITMENT_NONCE_LEN (32)

/**
 * MATRIX_GAME_COMMITMENT_MAX_VALUE:
 *
 * The largest value, in bytes, that can be committed to or checked.
 */
#define MATRIX_GAME_COMMITMENT_MAX_VALUE (64 * 1024)

/**
 * MATRIX_GAME_SRA_ELEMENT_LEN:
 *
 * Length in bytes of a decoded SRA element: a number modulo the RFC 3526
 * 2048-bit safe prime, big-endian, zero-padded.
 */
#define MATRIX_GAME_SRA_ELEMENT_LEN (256)

/**
 * MATRIX_GAME_SRA_MAX_CARDS:
 *
 * The largest deck matrix_game_sra_encode_card() and
 * matrix_game_sra_decode_card() accept.
 */
#define MATRIX_GAME_SRA_MAX_CARDS (1024)

/**
 * MATRIX_GAME_MAX_PERMUTATION:
 *
 * The largest permutation matrix_game_random_permutation() draws.
 */
#define MATRIX_GAME_MAX_PERMUTATION (65536)

gchar *
matrix_game_commit(
	GBytes  *value,
	gchar  **out_nonce,
	GError **error
);

gboolean
matrix_game_commitment_verify(
	const gchar *commitment,
	const gchar *nonce,
	GBytes      *value,
	GError     **error
);

guint *
matrix_game_random_permutation(
	guint    n,
	GError **error
);

gchar *
matrix_game_sra_encode_card(
	guint    index,
	GError **error
);

gboolean
matrix_game_sra_decode_card(
	const gchar *element,
	guint        n_cards,
	guint       *out_index,
	GError     **error
);

gboolean
matrix_game_sra_element_is_valid(
	const gchar *element
);

#define MATRIX_TYPE_GAME_SRA_KEY (matrix_game_sra_key_get_type())
G_DECLARE_FINAL_TYPE(MatrixGameSraKey, matrix_game_sra_key, MATRIX, GAME_SRA_KEY, GObject)

MatrixGameSraKey *
matrix_game_sra_key_new(
	GError **error
);

MatrixGameSraKey *
matrix_game_sra_key_new_from_secret(
	const gchar *secret,
	GError     **error
);

gchar *
matrix_game_sra_key_export_secret(
	MatrixGameSraKey *self
);

gchar *
matrix_game_sra_key_encrypt(
	MatrixGameSraKey *self,
	const gchar      *element,
	GError          **error
);

gchar *
matrix_game_sra_key_decrypt(
	MatrixGameSraKey *self,
	const gchar      *element,
	GError          **error
);

G_END_DECLS

#endif /* MATRIX_GAME_CRYPTO_H */
