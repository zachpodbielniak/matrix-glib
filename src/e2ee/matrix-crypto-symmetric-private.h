/* matrix-crypto-symmetric-private.h - internal symmetric primitives for the E2EE layer
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The E2EE protocol needs a few symmetric primitives that vodozemac does
 * not cover: AES-256-CTR, HMAC-SHA-256, HKDF-SHA-256 and PBKDF2-SHA-512
 * (secret storage, key backup, QR shared secrets) plus SHA-256 (SAS
 * commitments).  They come from OpenSSL libcrypto and are reached only
 * through this small internal helper, never directly from protocol code,
 * so they can move behind the provider interface later without touching
 * a caller.  Every output that is key material is wiped by the caller.
 */

#ifndef MATRIX_CRYPTO_SYMMETRIC_PRIVATE_H
#define MATRIX_CRYPTO_SYMMETRIC_PRIVATE_H

#include <glib-object.h>

G_BEGIN_DECLS

#define MATRIX_SYM_SHA256_LEN     (32)
#define MATRIX_SYM_AES_KEY_LEN    (32)
#define MATRIX_SYM_AES_IV_LEN     (16)

/* Largest payload any helper here accepts (secrets and backup entries are
 * far smaller); bounds work done on attacker-controlled input. */
#define MATRIX_SYM_MAX_INPUT      (16 * 1024 * 1024)

G_GNUC_INTERNAL void
matrix_sym_sha256(
	gconstpointer data,
	gsize         len,
	guint8       *out
);

G_GNUC_INTERNAL gboolean
matrix_sym_hmac_sha256(
	const guint8 *key,
	gsize         key_len,
	gconstpointer data,
	gsize         len,
	guint8       *out,
	GError      **error
);

G_GNUC_INTERNAL gboolean
matrix_sym_hkdf_sha256(
	const guint8 *ikm,
	gsize         ikm_len,
	const guint8 *salt,
	gsize         salt_len,
	const gchar  *info,
	guint8       *out,
	gsize         out_len,
	GError      **error
);

G_GNUC_INTERNAL gboolean
matrix_sym_pbkdf2_sha512(
	const gchar  *passphrase,
	const gchar  *salt,
	guint         iterations,
	guint8       *out,
	gsize         out_len,
	GError      **error
);

/* Tests: called at the start of every PBKDF2 derivation, on the thread
 * that runs it (NULL removes it). */
G_GNUC_INTERNAL void
matrix_sym_set_pbkdf2_hook_for_testing(
	void (*hook)(void)
);

G_GNUC_INTERNAL gboolean
matrix_sym_aes256_ctr(
	const guint8 *key,
	const guint8 *iv,
	gconstpointer in,
	gsize         len,
	guint8       *out,
	GError      **error
);

/* Number of AES-CTR operations performed so far (tests use it to prove
 * that a MAC failure is detected before anything is decrypted). */
G_GNUC_INTERNAL guint
matrix_sym_aes256_ctr_count(void);

/* Unpadded standard base64 (the Matrix encoding of keys and MACs). */
G_GNUC_INTERNAL gchar *
matrix_unpadded_base64_encode(
	gconstpointer data,
	gsize         len
);

G_GNUC_INTERNAL guint8 *
matrix_unpadded_base64_decode(
	const gchar *text,
	gsize        max_len,
	gsize       *out_len,
	GError     **error
);

G_END_DECLS

#endif /* MATRIX_CRYPTO_SYMMETRIC_PRIVATE_H */
