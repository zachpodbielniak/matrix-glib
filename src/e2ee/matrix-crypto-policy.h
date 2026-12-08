/* matrix-crypto-policy.h - key sharing and key acceptance policy
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_CRYPTO_POLICY_H
#define MATRIX_CRYPTO_POLICY_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

/**
 * MatrixKeyShareMode:
 * @MATRIX_KEY_SHARE_VERIFIED: share room keys only with devices that are
 *   verified: locally (SAS, manual) or through a cross-signing chain that
 *   ends in an identity we verified (the default)
 * @MATRIX_KEY_SHARE_CROSS_SIGNED: also share with devices their owner
 *   cross-signed, even if we never verified the owner (trust on first use
 *   of the owner's identity)
 * @MATRIX_KEY_SHARE_ALL: share with every device that is not blocked
 *   (the spec's permissive behaviour; an explicit opt-in)
 *
 * Which devices of room members receive our outbound Megolm keys.
 * Devices left out get an `m.room_key.withheld` notice.
 */
typedef enum
{
	MATRIX_KEY_SHARE_VERIFIED,
	MATRIX_KEY_SHARE_CROSS_SIGNED,
	MATRIX_KEY_SHARE_ALL
} MatrixKeyShareMode;

GType
matrix_key_share_mode_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_KEY_SHARE_MODE (matrix_key_share_mode_get_type ())

/**
 * MatrixForwardedKeyMode:
 * @MATRIX_FORWARDED_KEYS_OWN_VERIFIED: accept `m.forwarded_room_key` only
 *   from our own verified devices, and only for sessions we requested
 *   (the default)
 * @MATRIX_FORWARDED_KEYS_NONE: never accept forwarded keys
 *
 * Which forwarded room keys are accepted.
 */
typedef enum
{
	MATRIX_FORWARDED_KEYS_OWN_VERIFIED,
	MATRIX_FORWARDED_KEYS_NONE
} MatrixForwardedKeyMode;

GType
matrix_forwarded_key_mode_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_FORWARDED_KEY_MODE (matrix_forwarded_key_mode_get_type ())

/**
 * MatrixCryptoPolicy:
 *
 * The user-visible E2EE trust policy of a #MatrixCryptoMachine.  The
 * defaults are the strictest settings; anything looser is an explicit
 * opt-in (see docs/security/stricter-than-spec.org).
 */
typedef struct _MatrixCryptoPolicy MatrixCryptoPolicy;

GType
matrix_crypto_policy_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_CRYPTO_POLICY (matrix_crypto_policy_get_type ())

MatrixCryptoPolicy *
matrix_crypto_policy_new(void);

MatrixCryptoPolicy *
matrix_crypto_policy_copy(
	const MatrixCryptoPolicy *self
);

void
matrix_crypto_policy_free(
	MatrixCryptoPolicy *self
);

MatrixKeyShareMode
matrix_crypto_policy_get_share_keys_with(
	const MatrixCryptoPolicy *self
);

void
matrix_crypto_policy_set_share_keys_with(
	MatrixCryptoPolicy *self,
	MatrixKeyShareMode  mode
);

MatrixForwardedKeyMode
matrix_crypto_policy_get_accept_forwarded(
	const MatrixCryptoPolicy *self
);

void
matrix_crypto_policy_set_accept_forwarded(
	MatrixCryptoPolicy     *self,
	MatrixForwardedKeyMode  mode
);

gboolean
matrix_crypto_policy_get_blacklist_unverified(
	const MatrixCryptoPolicy *self
);

void
matrix_crypto_policy_set_blacklist_unverified(
	MatrixCryptoPolicy *self,
	gboolean            blacklist
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixCryptoPolicy, matrix_crypto_policy_free)

G_END_DECLS

#endif /* MATRIX_CRYPTO_POLICY_H */
