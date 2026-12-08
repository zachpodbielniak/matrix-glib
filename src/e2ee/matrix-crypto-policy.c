/* matrix-crypto-policy.c - key sharing and key acceptance policy
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

struct _MatrixCryptoPolicy
{
	MatrixKeyShareMode     share_keys_with;
	MatrixForwardedKeyMode accept_forwarded;
	gboolean               blacklist_unverified;
};

G_DEFINE_BOXED_TYPE(MatrixCryptoPolicy, matrix_crypto_policy, matrix_crypto_policy_copy, matrix_crypto_policy_free)

/**
 * matrix_key_share_mode_get_type:
 *
 * Registers #MatrixKeyShareMode.
 *
 * Returns: the #GType of #MatrixKeyShareMode
 */
GType
matrix_key_share_mode_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_KEY_SHARE_VERIFIED, "MATRIX_KEY_SHARE_VERIFIED", "verified" },
		{ MATRIX_KEY_SHARE_CROSS_SIGNED, "MATRIX_KEY_SHARE_CROSS_SIGNED", "cross-signed" },
		{ MATRIX_KEY_SHARE_ALL, "MATRIX_KEY_SHARE_ALL", "all" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixKeyShareMode"), values));
	return (GType)type_id;
}

/**
 * matrix_forwarded_key_mode_get_type:
 *
 * Registers #MatrixForwardedKeyMode.
 *
 * Returns: the #GType of #MatrixForwardedKeyMode
 */
GType
matrix_forwarded_key_mode_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_FORWARDED_KEYS_OWN_VERIFIED, "MATRIX_FORWARDED_KEYS_OWN_VERIFIED", "own-verified" },
		{ MATRIX_FORWARDED_KEYS_NONE, "MATRIX_FORWARDED_KEYS_NONE", "none" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id,
		                  g_enum_register_static(g_intern_static_string("MatrixForwardedKeyMode"), values));
	return (GType)type_id;
}

/**
 * matrix_crypto_policy_new:
 *
 * Creates a policy with the strict defaults: share keys only with
 * verified devices, accept forwarded keys only from our own verified
 * devices, and do not additionally blacklist unverified devices (with
 * %MATRIX_KEY_SHARE_VERIFIED they are excluded anyway).
 *
 * Returns: (transfer full): a new #MatrixCryptoPolicy
 */
MatrixCryptoPolicy *
matrix_crypto_policy_new(void)
{
	MatrixCryptoPolicy *self;

	self = g_new0(MatrixCryptoPolicy, 1);
	self->share_keys_with = MATRIX_KEY_SHARE_VERIFIED;
	self->accept_forwarded = MATRIX_FORWARDED_KEYS_OWN_VERIFIED;
	self->blacklist_unverified = FALSE;
	return self;
}

/**
 * matrix_crypto_policy_copy:
 * @self: a #MatrixCryptoPolicy
 *
 * Returns: (transfer full): a copy of @self
 */
MatrixCryptoPolicy *
matrix_crypto_policy_copy(
	const MatrixCryptoPolicy *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return g_memdup2(self, sizeof(*self));
}

/**
 * matrix_crypto_policy_free:
 * @self: (nullable): a #MatrixCryptoPolicy
 *
 * Frees @self.
 */
void
matrix_crypto_policy_free(
	MatrixCryptoPolicy *self
){
	g_free(self);
}

/**
 * matrix_crypto_policy_get_share_keys_with:
 * @self: a #MatrixCryptoPolicy
 *
 * Returns: which devices receive our room keys
 */
MatrixKeyShareMode
matrix_crypto_policy_get_share_keys_with(
	const MatrixCryptoPolicy *self
){
	g_return_val_if_fail(self != NULL, MATRIX_KEY_SHARE_VERIFIED);
	return self->share_keys_with;
}

/**
 * matrix_crypto_policy_set_share_keys_with:
 * @self: a #MatrixCryptoPolicy
 * @mode: which devices receive our room keys
 *
 * Sets the key sharing mode.  Anything but %MATRIX_KEY_SHARE_VERIFIED is
 * an opt-in the user must have made explicitly.
 */
void
matrix_crypto_policy_set_share_keys_with(
	MatrixCryptoPolicy *self,
	MatrixKeyShareMode  mode
){
	g_return_if_fail(self != NULL);
	g_return_if_fail(mode <= MATRIX_KEY_SHARE_ALL);
	self->share_keys_with = mode;
}

/**
 * matrix_crypto_policy_get_accept_forwarded:
 * @self: a #MatrixCryptoPolicy
 *
 * Returns: which forwarded room keys are accepted
 */
MatrixForwardedKeyMode
matrix_crypto_policy_get_accept_forwarded(
	const MatrixCryptoPolicy *self
){
	g_return_val_if_fail(self != NULL, MATRIX_FORWARDED_KEYS_OWN_VERIFIED);
	return self->accept_forwarded;
}

/**
 * matrix_crypto_policy_set_accept_forwarded:
 * @self: a #MatrixCryptoPolicy
 * @mode: which forwarded room keys are accepted
 *
 * Sets the forwarded key policy.  There is deliberately no mode that
 * accepts keys from other users' devices.
 */
void
matrix_crypto_policy_set_accept_forwarded(
	MatrixCryptoPolicy     *self,
	MatrixForwardedKeyMode  mode
){
	g_return_if_fail(self != NULL);
	g_return_if_fail(mode <= MATRIX_FORWARDED_KEYS_NONE);
	self->accept_forwarded = mode;
}

/**
 * matrix_crypto_policy_get_blacklist_unverified:
 * @self: a #MatrixCryptoPolicy
 *
 * Returns: whether unverified devices are always excluded
 */
gboolean
matrix_crypto_policy_get_blacklist_unverified(
	const MatrixCryptoPolicy *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->blacklist_unverified;
}

/**
 * matrix_crypto_policy_set_blacklist_unverified:
 * @self: a #MatrixCryptoPolicy
 * @blacklist: whether to exclude every unverified device
 *
 * When %TRUE, devices that are not verified never receive room keys,
 * whatever the share mode says (they get an
 * `m.unverified` withheld notice).  Useful with
 * %MATRIX_KEY_SHARE_CROSS_SIGNED or %MATRIX_KEY_SHARE_ALL as a per-session
 * "verified only" switch.
 */
void
matrix_crypto_policy_set_blacklist_unverified(
	MatrixCryptoPolicy *self,
	gboolean            blacklist
){
	g_return_if_fail(self != NULL);
	self->blacklist_unverified = blacklist != FALSE;
}
