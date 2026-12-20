/* matrix-secret-storage.h - SSSS primitives: recovery keys, passphrases, AES-HMAC-SHA2 secrets
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SECRET_STORAGE_H
#define MATRIX_SECRET_STORAGE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/**
 * MATRIX_SECRET_STORAGE_ALGORITHM:
 *
 * The only secret storage algorithm matrix-glib reads or writes.
 */
#define MATRIX_SECRET_STORAGE_ALGORITHM "m.secret_storage.v1.aes-hmac-sha2"

/**
 * MATRIX_SECRET_STORAGE_KEY_LEN:
 *
 * The length of a secret storage key in bytes.
 */
#define MATRIX_SECRET_STORAGE_KEY_LEN (32)

/**
 * MATRIX_SECRET_STORAGE_PBKDF2_ITERATIONS:
 *
 * The PBKDF2 iteration count matrix-glib uses for new passphrase keys.
 */
#define MATRIX_SECRET_STORAGE_PBKDF2_ITERATIONS (500000)

/**
 * MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS:
 *
 * The largest iteration count accepted from a stored key description; a
 * larger (hostile) value is refused rather than spending unbounded CPU.
 * Four times the count every common client writes (500000); it was
 * 10000000 before 0.22.10, tens of seconds of CPU for a value the
 * homeserver chooses.
 */
#define MATRIX_SECRET_STORAGE_PBKDF2_MAX_ITERATIONS (2000000)

/**
 * MATRIX_SECRET_CROSS_SIGNING_MASTER:
 *
 * The secret name of the cross-signing master key.
 */
#define MATRIX_SECRET_CROSS_SIGNING_MASTER "m.cross_signing.master"

/**
 * MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING:
 *
 * The secret name of the cross-signing self-signing key.
 */
#define MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING "m.cross_signing.self_signing"

/**
 * MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING:
 *
 * The secret name of the cross-signing user-signing key.
 */
#define MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING "m.cross_signing.user_signing"

/**
 * MATRIX_SECRET_MEGOLM_BACKUP:
 *
 * The secret name of the key backup decryption key.
 */
#define MATRIX_SECRET_MEGOLM_BACKUP "m.megolm_backup.v1"

/**
 * MATRIX_SECRET_DEHYDRATED_DEVICE:
 *
 * The secret name of the MSC3814 dehydrated-device key (unstable name; the 32-byte key that encrypts the dehydrated device's pickle).
 */
#define MATRIX_SECRET_DEHYDRATED_DEVICE "org.matrix.msc3814"

gchar *
matrix_recovery_key_encode(
	GBytes  *key,
	GError **error
);

GBytes *
matrix_recovery_key_decode(
	const gchar *recovery_key,
	GError     **error
);

GBytes *
matrix_secret_storage_derive_passphrase_key(
	const gchar *passphrase,
	const gchar *salt,
	guint        iterations,
	GError     **error
);

JsonObject *
matrix_secret_storage_encrypt(
	GBytes      *key,
	const gchar *name,
	GBytes      *secret,
	GError     **error
);

GBytes *
matrix_secret_storage_decrypt(
	GBytes      *key,
	const gchar *name,
	JsonObject  *encrypted,
	GError     **error
);

JsonObject *
matrix_secret_storage_create_key_description(
	GBytes      *key,
	const gchar *name,
	const gchar *passphrase_salt,
	guint        passphrase_iterations,
	GError     **error
);

gboolean
matrix_secret_storage_check_key(
	GBytes     *key,
	JsonObject *key_description,
	GError    **error
);

G_END_DECLS

#endif /* MATRIX_SECRET_STORAGE_H */
