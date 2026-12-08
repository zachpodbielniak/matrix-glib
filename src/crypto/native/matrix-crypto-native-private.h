/* matrix-crypto-native-private.h - internals of the native C crypto provider
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed, not introspected.  Shared between the native provider's
 * sources (src/crypto/native/): primitive wrappers over OpenSSL libcrypto,
 * strict base64, the protobuf subset Olm and Megolm messages use, the
 * versioned AES-256-GCM pickle envelope, and the constructors of the
 * provider's private subclasses.
 */
#ifndef MATRIX_CRYPTO_NATIVE_PRIVATE_H
#define MATRIX_CRYPTO_NATIVE_PRIVATE_H

#include "matrix-glib.h"

G_BEGIN_DECLS

#define MN_KEY_LEN        (32)
#define MN_SIG_LEN        (64)
#define MN_MAC_TRUNCATED  (8)
#define MN_MAX_MESSAGE    (256 * 1024)   /* decoded wire message bound */

/* Pickle envelope types (one byte in the header). */
#define MN_PICKLE_ACCOUNT  (1)
#define MN_PICKLE_SESSION  (2)
#define MN_PICKLE_OUTBOUND (3)
#define MN_PICKLE_INBOUND  (4)

/* A Curve25519 (X25519) key pair; the secret is wiped by mn_wipe(). */
typedef struct
{
	guint8 secret[MN_KEY_LEN];
	guint8 pub[MN_KEY_LEN];
} MnCurveKey;

/* An Ed25519 key pair held as its 32-byte seed. */
typedef struct
{
	guint8 seed[MN_KEY_LEN];
	guint8 pub[MN_KEY_LEN];
} MnEdKey;

/* ── Primitives (matrix-native-primitives.c) ─────────────────────────── */

G_GNUC_INTERNAL void
mn_wipe(
	gpointer data,
	gsize    len
);

G_GNUC_INTERNAL gboolean
mn_equal(
	gconstpointer a,
	gconstpointer b,
	gsize         len
);

G_GNUC_INTERNAL gboolean
mn_curve_generate(
	MnCurveKey *key,
	GError    **error
);

G_GNUC_INTERNAL gboolean
mn_curve_from_secret(
	MnCurveKey   *key,
	const guint8 *secret,
	GError      **error
);

G_GNUC_INTERNAL gboolean
mn_x25519(
	const guint8 *secret,
	const guint8 *their_public,
	guint8       *shared,
	GError      **error
);

G_GNUC_INTERNAL gboolean
mn_ed_generate(
	MnEdKey *key,
	GError **error
);

G_GNUC_INTERNAL gboolean
mn_ed_from_seed(
	MnEdKey      *key,
	const guint8 *seed,
	GError      **error
);

G_GNUC_INTERNAL gboolean
mn_ed_sign(
	const guint8 *seed,
	gconstpointer message,
	gsize         len,
	guint8       *signature,
	GError      **error
);

G_GNUC_INTERNAL gboolean
mn_ed_verify(
	const guint8 *pub,
	gconstpointer message,
	gsize         len,
	const guint8 *signature,
	GError      **error
);

G_GNUC_INTERNAL void
mn_sha256(
	gconstpointer data,
	gsize         len,
	guint8       *out
);

G_GNUC_INTERNAL void
mn_hmac_sha256(
	const guint8 *key,
	gsize         key_len,
	gconstpointer data,
	gsize         len,
	guint8       *out
);

G_GNUC_INTERNAL gboolean
mn_hkdf_sha256(
	const guint8 *salt,
	gsize         salt_len,
	const guint8 *ikm,
	gsize         ikm_len,
	const gchar  *info,
	guint8       *out,
	gsize         out_len,
	GError      **error
);

G_GNUC_INTERNAL GByteArray *
mn_aes_cbc_encrypt(
	const guint8 *key,
	const guint8 *iv,
	gconstpointer plaintext,
	gsize         len,
	GError      **error
);

G_GNUC_INTERNAL GBytes *
mn_aes_cbc_decrypt(
	const guint8 *key,
	const guint8 *iv,
	gconstpointer ciphertext,
	gsize         len,
	GError      **error
);

/* The 80 bytes AES key || HMAC key || IV derived for one message. */
G_GNUC_INTERNAL gboolean
mn_cipher_keys(
	gconstpointer secret,
	gsize         secret_len,
	const gchar  *info,
	guint8       *keys,
	GError      **error
);

/* ── Encoding ────────────────────────────────────────────────────────── */

G_GNUC_INTERNAL gchar *
mn_b64_encode(
	gconstpointer data,
	gsize         len
);

G_GNUC_INTERNAL guint8 *
mn_b64_decode(
	const gchar *text,
	gsize        max_len,
	gsize       *out_len,
	GError     **error
);

G_GNUC_INTERNAL gboolean
mn_b64_key(
	const gchar *text,
	guint8      *out,
	GError     **error
);

G_GNUC_INTERNAL void
mn_pb_put_varint(
	GByteArray *out,
	guint64     value
);

G_GNUC_INTERNAL void
mn_pb_put_bytes(
	GByteArray   *out,
	guint         field,
	const guint8 *data,
	gsize         len
);

G_GNUC_INTERNAL void
mn_pb_put_uint(
	GByteArray *out,
	guint       field,
	guint64     value
);

/* One parsed protobuf field: length-delimited (data/len) or varint. */
typedef struct
{
	guint         field;
	guint         wire_type;
	const guint8 *data;
	gsize         len;
	guint64       value;
} MnPbField;

G_GNUC_INTERNAL gboolean
mn_pb_next(
	const guint8 *buf,
	gsize         len,
	gsize        *pos,
	MnPbField    *field
);

/* ── Pickles ─────────────────────────────────────────────────────────── */

G_GNUC_INTERNAL void
mn_put_u8(
	GByteArray *out,
	guint8      value
);

G_GNUC_INTERNAL void
mn_put_u32(
	GByteArray *out,
	guint32     value
);

G_GNUC_INTERNAL void
mn_put_u64(
	GByteArray *out,
	guint64     value
);

G_GNUC_INTERNAL void
mn_put_raw(
	GByteArray   *out,
	const guint8 *data,
	gsize         len
);

typedef struct
{
	const guint8 *data;
	gsize         len;
	gsize         pos;
	gboolean      failed;
} MnReader;

G_GNUC_INTERNAL guint8
mn_get_u8(
	MnReader *reader
);

G_GNUC_INTERNAL guint32
mn_get_u32(
	MnReader *reader
);

G_GNUC_INTERNAL guint64
mn_get_u64(
	MnReader *reader
);

G_GNUC_INTERNAL void
mn_get_raw(
	MnReader *reader,
	guint8   *out,
	gsize     len
);

G_GNUC_INTERNAL gchar *
mn_pickle_seal(
	guint8       type,
	GByteArray   *plaintext,
	GBytes       *pickle_key,
	GError      **error
);

G_GNUC_INTERNAL GBytes *
mn_pickle_open(
	guint8        type,
	const gchar  *pickle,
	GBytes       *pickle_key,
	GError      **error
);

/* Wipes and frees a GByteArray holding secrets. */
G_GNUC_INTERNAL void
mn_byte_array_free_wiped(
	GByteArray *array
);

/* ── Objects (matrix-native-olm.c, -megolm.c, -sas-pk.c) ─────────────── */

G_GNUC_INTERNAL MatrixOlmAccount *
mn_account_new(
	GError **error
);

G_GNUC_INTERNAL MatrixOlmAccount *
mn_account_unpickle(
	const gchar *pickle,
	GBytes      *pickle_key,
	GError     **error
);

G_GNUC_INTERNAL MatrixOlmSession *
mn_session_unpickle(
	const gchar *pickle,
	GBytes      *pickle_key,
	GError     **error
);

G_GNUC_INTERNAL MatrixMegolmSession *
mn_megolm_new(
	GError **error
);

G_GNUC_INTERNAL MatrixMegolmSession *
mn_megolm_unpickle(
	const gchar *pickle,
	GBytes      *pickle_key,
	GError     **error
);

G_GNUC_INTERNAL MatrixMegolmInboundSession *
mn_inbound_new(
	const gchar *session_key,
	gboolean     exported,
	GError     **error
);

G_GNUC_INTERNAL MatrixMegolmInboundSession *
mn_inbound_unpickle(
	const gchar *pickle,
	GBytes      *pickle_key,
	GError     **error
);

G_GNUC_INTERNAL MatrixSas *
mn_sas_new(
	GError **error
);

G_GNUC_INTERNAL MatrixPkDecryption *
mn_pk_decryption_new(
	GBytes  *secret_key,
	GError **error
);

G_GNUC_INTERNAL gboolean
mn_pk_encrypt(
	const gchar  *public_key,
	GBytes       *plaintext,
	gchar       **ciphertext,
	gchar       **mac,
	gchar       **ephemeral,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_CRYPTO_NATIVE_PRIVATE_H */
