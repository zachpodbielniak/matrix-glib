/* matrix-native-megolm.c - Megolm outbound and inbound sessions in native C
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Megolm v1 (m.megolm.v1.aes-sha2), wire-compatible with vodozemac:
 *
 *   ratchet  R0..R3 (4 x 32 bytes) and a 32-bit counter; part i is
 *            rehashed with HMAC-SHA-256(R_j, [i]) as in the Megolm spec.
 *   message  keys = HKDF-SHA-256(salt 0x00, R0||R1||R2||R3, "MEGOLM_KEYS")
 *            -> AES-256 key || HMAC key || IV; AES-256-CBC/PKCS#7;
 *            version 0x03 {1: message index (varint), 2: ciphertext} ||
 *            HMAC truncated to 8 bytes || Ed25519 signature (64) over all
 *            of the above.
 *   keys     session key: 0x02 || index (BE32) || R || Ed25519 public key
 *            || signature over the previous bytes; exported key: 0x01 ||
 *            index || R || public key (unsigned).  The session id is the
 *            base64 Ed25519 public key.
 *
 * Megolm does not prevent replays: the same (index, ciphertext) decrypts
 * again.  The E2EE layer records (session, index) -> event id.
 */

#include "crypto/native/matrix-crypto-native-private.h"

#include <string.h>

#define MEGOLM_VERSION       (0x03)
#define SESSION_KEY_VERSION  (0x02)
#define EXPORT_VERSION       (0x01)
#define RATCHET_LEN          (128)
#define SESSION_KEY_LEN      (1 + 4 + RATCHET_LEN + MN_KEY_LEN + MN_SIG_LEN)
#define EXPORT_LEN           (1 + 4 + RATCHET_LEN + MN_KEY_LEN)
#define PICKLE_V             (1)

typedef struct
{
	guint8  data[RATCHET_LEN];
	guint32 counter;
} Ratchet;

/* R_to = HMAC(R_from, [to]). */
static void
ratchet_update(
	Ratchet *r,
	guint    from,
	guint    to
){
	guint8 seed;
	guint8 out[32];

	seed = (guint8)to;
	mn_hmac_sha256(r->data + 32 * from, 32, &seed, 1, out);
	memcpy(r->data + 32 * to, out, 32);
	mn_wipe(out, sizeof(out));
}

/* One step forward. */
static void
ratchet_advance(
	Ratchet *r
){
	guint32 mask;
	guint h;
	gint i;

	mask = 0x00FFFFFF;
	h = 0;
	r->counter++;
	for (h = 0; h < 4; h++)
	{
		if ((r->counter & mask) == 0)
			break;
		mask >>= 8;
	}
	if (h > 3)
		h = 3;
	for (i = 3; i >= (gint)h; i--)
		ratchet_update(r, h, (guint)i);
}

/* Jumps forward to @target (vodozemac's advance_to, with wrapping
 * arithmetic exactly as compiled there). */
static void
ratchet_advance_to(
	Ratchet *r,
	guint32  target
){
	guint j;

	for (j = 0; j < 4; j++)
	{
		guint shift;
		guint32 mask;
		guint32 steps;
		gint k;

		shift = (3 - j) * 8;
		mask = shift >= 32 ? 0 : (~(guint32)0) << shift;
		steps = ((target >> shift) - (r->counter >> shift)) & 0xff;
		if (steps == 0)
		{
			if (target < r->counter)
				steps = 0x100;
			else
				continue;
		}
		while (steps > 1)
		{
			ratchet_update(r, j, j);
			steps--;
		}
		for (k = 3; k >= (gint)j; k--)
			ratchet_update(r, j, (guint)k);
		r->counter = target & mask;
	}
}

static gboolean
message_keys(
	const Ratchet *r,
	guint8        *keys,
	GError       **error
){
	return mn_cipher_keys(r->data, RATCHET_LEN, "MEGOLM_KEYS", keys, error);
}

/* version || {1: index, 2: ciphertext}: the MACed bytes. */
static GByteArray *
encode_body(
	guint32       index,
	const guint8 *ciphertext,
	gsize         len
){
	GByteArray *out;
	guint8 version;

	out = g_byte_array_new();
	version = MEGOLM_VERSION;
	g_byte_array_append(out, &version, 1);
	mn_pb_put_uint(out, 1, index);
	mn_pb_put_bytes(out, 2, ciphertext, len);
	return out;
}

/* The fixed-layout key blob: version || BE32 index || R || public key. */
static GByteArray *
key_blob(
	guint8         version,
	const Ratchet *r,
	const guint8  *pub
){
	GByteArray *out;

	out = g_byte_array_sized_new(SESSION_KEY_LEN);
	mn_put_u8(out, version);
	mn_put_u32(out, r->counter);
	mn_put_raw(out, r->data, RATCHET_LEN);
	mn_put_raw(out, pub, MN_KEY_LEN);
	return out;
}

/* ── Outbound ────────────────────────────────────────────────────────── */

#define MATRIX_TYPE_NATIVE_MEGOLM_SESSION (matrix_native_megolm_session_get_type ())
G_DECLARE_FINAL_TYPE(MatrixNativeMegolmSession, matrix_native_megolm_session, MATRIX, NATIVE_MEGOLM_SESSION,
                     MatrixMegolmSession)

struct _MatrixNativeMegolmSession
{
	MatrixMegolmSession parent_instance;
	Ratchet            *ratchet;
	MnEdKey            *signing;
};

G_DEFINE_FINAL_TYPE(MatrixNativeMegolmSession, matrix_native_megolm_session, MATRIX_TYPE_MEGOLM_SESSION)

static MatrixNativeMegolmSession *
outbound_alloc(void)
{
	MatrixNativeMegolmSession *self;

	self = g_object_new(MATRIX_TYPE_NATIVE_MEGOLM_SESSION, NULL);
	self->ratchet = g_new0(Ratchet, 1);
	self->signing = g_new0(MnEdKey, 1);
	return self;
}

static gchar *
outbound_get_session_id(
	MatrixMegolmSession *session
){
	return mn_b64_encode(MATRIX_NATIVE_MEGOLM_SESSION(session)->signing->pub, MN_KEY_LEN);
}

static guint32
outbound_get_message_index(
	MatrixMegolmSession *session
){
	return MATRIX_NATIVE_MEGOLM_SESSION(session)->ratchet->counter;
}

static gchar *
outbound_get_session_key(
	MatrixMegolmSession  *session,
	GError              **error
){
	MatrixNativeMegolmSession *self;
	GByteArray *blob;
	guint8 sig[MN_SIG_LEN];
	gchar *out;

	self = MATRIX_NATIVE_MEGOLM_SESSION(session);
	blob = key_blob(SESSION_KEY_VERSION, self->ratchet, self->signing->pub);
	if (!mn_ed_sign(self->signing->seed, blob->data, blob->len, sig, error))
	{
		mn_byte_array_free_wiped(blob);
		return NULL;
	}
	g_byte_array_append(blob, sig, MN_SIG_LEN);
	out = mn_b64_encode(blob->data, blob->len);
	mn_byte_array_free_wiped(blob);
	return out;
}

static gchar *
outbound_encrypt(
	MatrixMegolmSession  *session,
	GBytes               *plaintext,
	GError              **error
){
	MatrixNativeMegolmSession *self;
	g_autoptr(GByteArray) body = NULL;
	GByteArray *ct;
	guint8 keys[80];
	guint8 mac[32];
	guint8 sig[MN_SIG_LEN];
	gconstpointer data;
	gsize len;

	self = MATRIX_NATIVE_MEGOLM_SESSION(session);
	if (!message_keys(self->ratchet, keys, error))
		return NULL;
	data = g_bytes_get_data(plaintext, &len);
	ct = mn_aes_cbc_encrypt(keys, keys + 64, data, len, error);
	if (ct == NULL)
	{
		mn_wipe(keys, sizeof(keys));
		return NULL;
	}
	body = encode_body(self->ratchet->counter, ct->data, ct->len);
	g_byte_array_unref(ct);
	mn_hmac_sha256(keys + 32, 32, body->data, body->len, mac);
	mn_wipe(keys, sizeof(keys));
	g_byte_array_append(body, mac, MN_MAC_TRUNCATED);
	if (!mn_ed_sign(self->signing->seed, body->data, body->len, sig, error))
		return NULL;
	g_byte_array_append(body, sig, MN_SIG_LEN);
	ratchet_advance(self->ratchet);
	return mn_b64_encode(body->data, body->len);
}

static gchar *
outbound_pickle(
	MatrixMegolmSession  *session,
	GBytes               *pickle_key,
	GError              **error
){
	MatrixNativeMegolmSession *self;
	GByteArray *buf;
	gchar *out;

	self = MATRIX_NATIVE_MEGOLM_SESSION(session);
	buf = g_byte_array_new();
	mn_put_u32(buf, PICKLE_V);
	mn_put_raw(buf, self->ratchet->data, RATCHET_LEN);
	mn_put_u32(buf, self->ratchet->counter);
	mn_put_raw(buf, self->signing->seed, MN_KEY_LEN);
	out = mn_pickle_seal(MN_PICKLE_OUTBOUND, buf, pickle_key, error);
	mn_byte_array_free_wiped(buf);
	return out;
}

MatrixMegolmSession *
mn_megolm_new(
	GError **error
){
	g_autoptr(MatrixNativeMegolmSession) self = NULL;

	self = outbound_alloc();
	if (!matrix_secure_random(self->ratchet->data, RATCHET_LEN, error) || !mn_ed_generate(self->signing, error))
		return NULL;
	return MATRIX_MEGOLM_SESSION(g_steal_pointer(&self));
}

MatrixMegolmSession *
mn_megolm_unpickle(
	const gchar *pickle,
	GBytes      *pickle_key,
	GError     **error
){
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(MatrixNativeMegolmSession) self = NULL;
	MnReader r;

	plain = mn_pickle_open(MN_PICKLE_OUTBOUND, pickle, pickle_key, error);
	if (plain == NULL)
		return NULL;
	memset(&r, 0, sizeof(r));
	r.data = g_bytes_get_data(plain, &r.len);
	self = outbound_alloc();
	if (mn_get_u32(&r) != PICKLE_V)
		r.failed = TRUE;
	mn_get_raw(&r, self->ratchet->data, RATCHET_LEN);
	self->ratchet->counter = mn_get_u32(&r);
	mn_get_raw(&r, self->signing->seed, MN_KEY_LEN);
	if (r.failed || r.pos != r.len || !mn_ed_from_seed(self->signing, self->signing->seed, NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE, "Malformed Megolm session pickle");
		return NULL;
	}
	return MATRIX_MEGOLM_SESSION(g_steal_pointer(&self));
}

static void
matrix_native_megolm_session_finalize(
	GObject *object
){
	MatrixNativeMegolmSession *self;

	self = MATRIX_NATIVE_MEGOLM_SESSION(object);
	mn_wipe(self->ratchet, sizeof(Ratchet));
	mn_wipe(self->signing, sizeof(MnEdKey));
	g_free(self->ratchet);
	g_free(self->signing);
	G_OBJECT_CLASS(matrix_native_megolm_session_parent_class)->finalize(object);
}

static void
matrix_native_megolm_session_class_init(
	MatrixNativeMegolmSessionClass *klass
){
	MatrixMegolmSessionClass *session_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_native_megolm_session_finalize;
	session_class = MATRIX_MEGOLM_SESSION_CLASS(klass);
	session_class->get_session_id = outbound_get_session_id;
	session_class->get_message_index = outbound_get_message_index;
	session_class->get_session_key = outbound_get_session_key;
	session_class->encrypt = outbound_encrypt;
	session_class->pickle = outbound_pickle;
}

static void
matrix_native_megolm_session_init(
	MatrixNativeMegolmSession *self
){
	(void)self;
}

/* ── Inbound ─────────────────────────────────────────────────────────── */

#define MATRIX_TYPE_NATIVE_MEGOLM_INBOUND (matrix_native_megolm_inbound_get_type ())
G_DECLARE_FINAL_TYPE(MatrixNativeMegolmInbound, matrix_native_megolm_inbound, MATRIX, NATIVE_MEGOLM_INBOUND,
                     MatrixMegolmInboundSession)

struct _MatrixNativeMegolmInbound
{
	MatrixMegolmInboundSession parent_instance;
	Ratchet                   *initial;
	Ratchet                   *latest;
	guint8                     signing_key[MN_KEY_LEN];
};

G_DEFINE_FINAL_TYPE(MatrixNativeMegolmInbound, matrix_native_megolm_inbound, MATRIX_TYPE_MEGOLM_INBOUND_SESSION)

static MatrixNativeMegolmInbound *
inbound_alloc(void)
{
	MatrixNativeMegolmInbound *self;

	self = g_object_new(MATRIX_TYPE_NATIVE_MEGOLM_INBOUND, NULL);
	self->initial = g_new0(Ratchet, 1);
	self->latest = g_new0(Ratchet, 1);
	return self;
}

/* The ratchet at @index, if it is not before the first known one. */
static const Ratchet *
find_ratchet(
	MatrixNativeMegolmInbound *self,
	guint32                    index
){
	if (self->initial->counter == index)
		return self->initial;
	if (self->latest->counter == index)
		return self->latest;
	if (self->latest->counter < index)
	{
		ratchet_advance_to(self->latest, index);
		return self->latest;
	}
	if (self->initial->counter < index)
	{
		memcpy(self->latest, self->initial, sizeof(Ratchet));
		ratchet_advance_to(self->latest, index);
		return self->latest;
	}
	return NULL;
}

static gchar *
inbound_get_session_id(
	MatrixMegolmInboundSession *session
){
	return mn_b64_encode(MATRIX_NATIVE_MEGOLM_INBOUND(session)->signing_key, MN_KEY_LEN);
}

static guint32
inbound_get_first_known_index(
	MatrixMegolmInboundSession *session
){
	return MATRIX_NATIVE_MEGOLM_INBOUND(session)->initial->counter;
}

static GBytes *
inbound_decrypt(
	MatrixMegolmInboundSession  *session,
	const gchar                 *ciphertext,
	guint32                     *message_index,
	GError                     **error
){
	MatrixNativeMegolmInbound *self;
	g_autoptr(GByteArray) body = NULL;
	const Ratchet *r;
	MnPbField field;
	guint8 *raw;
	gsize len;
	gsize pos;
	gsize end;
	guint8 keys[80];
	guint8 mac[32];
	const guint8 *ct;
	gsize ct_len;
	guint64 index;
	gboolean have_index;
	GBytes *plaintext;

	self = MATRIX_NATIVE_MEGOLM_INBOUND(session);
	raw = mn_b64_decode(ciphertext, MN_MAX_MESSAGE, &len, error);
	if (raw == NULL)
		return NULL;

	/* 1. Shape: version, fields, MAC, signature. */
	if (len < 1 + MN_MAC_TRUNCATED + MN_SIG_LEN + 1 || raw[0] != MEGOLM_VERSION)
	{
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Not a Megolm v1 message");
		return NULL;
	}
	end = len - MN_MAC_TRUNCATED - MN_SIG_LEN;
	pos = 1;
	have_index = FALSE;
	index = 0;
	ct = NULL;
	ct_len = 0;
	while (pos < end)
	{
		if (!mn_pb_next(raw, end, &pos, &field))
		{
			g_free(raw);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed Megolm message");
			return NULL;
		}
		if (field.field == 1 && field.wire_type == 0)
		{
			index = field.value;
			have_index = TRUE;
		}
		else if (field.field == 2 && field.wire_type == 2)
		{
			ct = field.data;
			ct_len = field.len;
		}
	}
	if (!have_index || index > G_MAXUINT32 || ct == NULL)
	{
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Incomplete Megolm message");
		return NULL;
	}

	/*
	 * 2. Only the canonical encoding, then the signature over the bytes
	 * as received.  The signature and the MAC used to be checked over a
	 * re-encoding of the two fields read, so a message carrying an
	 * unknown field, a repeated one or a padded varint still verified
	 * (VENTURE #912).  Every conforming sender (vodozemac, libolm)
	 * writes the canonical form, so this rejects only altered messages,
	 * and the received bytes are then exactly what vodozemac verifies.
	 */
	body = encode_body((guint32)index, ct, ct_len);
	if (body->len != end || memcmp(body->data, raw, end) != 0)
	{
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
		                    "Megolm message is not canonically encoded");
		return NULL;
	}
	if (!mn_ed_verify(self->signing_key, raw, end + MN_MAC_TRUNCATED, raw + end + MN_MAC_TRUNCATED, error))
	{
		g_free(raw);
		return NULL;
	}

	/* 3. The ratchet at that index, then the MAC, then decrypt. */
	r = find_ratchet(self, (guint32)index);
	if (r == NULL)
	{
		g_free(raw);
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX,
		            "The message index %u precedes the first known index %u", (guint)index,
		            (guint)self->initial->counter);
		return NULL;
	}
	if (!message_keys(r, keys, error))
	{
		g_free(raw);
		return NULL;
	}
	mn_hmac_sha256(keys + 32, 32, raw, end, mac);
	if (!mn_equal(mac, raw + end, MN_MAC_TRUNCATED))
	{
		mn_wipe(keys, sizeof(keys));
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "The Megolm message MAC is invalid");
		return NULL;
	}
	plaintext = mn_aes_cbc_decrypt(keys, keys + 64, ct, ct_len, error);
	mn_wipe(keys, sizeof(keys));
	g_free(raw);
	if (plaintext != NULL)
		*message_index = (guint32)index;
	return plaintext;
}

static gchar *
inbound_export_at(
	MatrixMegolmInboundSession  *session,
	guint32                      index,
	GError                     **error
){
	MatrixNativeMegolmInbound *self;
	const Ratchet *r;
	GByteArray *blob;
	gchar *out;

	self = MATRIX_NATIVE_MEGOLM_INBOUND(session);
	r = find_ratchet(self, index);
	if (r == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX,
		                    "index precedes first known index");
		return NULL;
	}
	blob = key_blob(EXPORT_VERSION, r, self->signing_key);
	out = mn_b64_encode(blob->data, blob->len);
	mn_byte_array_free_wiped(blob);
	return out;
}

static gchar *
inbound_pickle(
	MatrixMegolmInboundSession  *session,
	GBytes                      *pickle_key,
	GError                     **error
){
	MatrixNativeMegolmInbound *self;
	GByteArray *buf;
	gchar *out;

	self = MATRIX_NATIVE_MEGOLM_INBOUND(session);
	buf = g_byte_array_new();
	mn_put_u32(buf, PICKLE_V);
	mn_put_raw(buf, self->initial->data, RATCHET_LEN);
	mn_put_u32(buf, self->initial->counter);
	mn_put_raw(buf, self->signing_key, MN_KEY_LEN);
	out = mn_pickle_seal(MN_PICKLE_INBOUND, buf, pickle_key, error);
	mn_byte_array_free_wiped(buf);
	return out;
}

/* From a session key (signed, @exported FALSE) or an exported key. */
MatrixMegolmInboundSession *
mn_inbound_new(
	const gchar *session_key,
	gboolean     exported,
	GError     **error
){
	g_autoptr(MatrixNativeMegolmInbound) self = NULL;
	MnReader r;
	guint8 *raw;
	gsize len;
	gsize want;

	want = exported ? EXPORT_LEN : SESSION_KEY_LEN;
	raw = mn_b64_decode(session_key, SESSION_KEY_LEN, &len, NULL);
	if (raw == NULL || len != want || raw[0] != (exported ? EXPORT_VERSION : SESSION_KEY_VERSION))
	{
		if (raw != NULL)
		{
			mn_wipe(raw, len);
			g_free(raw);
		}
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed Megolm session key");
		return NULL;
	}
	self = inbound_alloc();
	memset(&r, 0, sizeof(r));
	r.data = raw;
	r.len = len;
	mn_get_u8(&r);
	self->initial->counter = mn_get_u32(&r);
	mn_get_raw(&r, self->initial->data, RATCHET_LEN);
	mn_get_raw(&r, self->signing_key, MN_KEY_LEN);
	if (!exported && !mn_ed_verify(self->signing_key, raw, EXPORT_LEN, raw + EXPORT_LEN, NULL))
	{
		mn_wipe(raw, len);
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE, "The session key signature is invalid");
		return NULL;
	}
	mn_wipe(raw, len);
	g_free(raw);
	memcpy(self->latest, self->initial, sizeof(Ratchet));
	return MATRIX_MEGOLM_INBOUND_SESSION(g_steal_pointer(&self));
}

MatrixMegolmInboundSession *
mn_inbound_unpickle(
	const gchar *pickle,
	GBytes      *pickle_key,
	GError     **error
){
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(MatrixNativeMegolmInbound) self = NULL;
	MnReader r;

	plain = mn_pickle_open(MN_PICKLE_INBOUND, pickle, pickle_key, error);
	if (plain == NULL)
		return NULL;
	memset(&r, 0, sizeof(r));
	r.data = g_bytes_get_data(plain, &r.len);
	self = inbound_alloc();
	if (mn_get_u32(&r) != PICKLE_V)
		r.failed = TRUE;
	mn_get_raw(&r, self->initial->data, RATCHET_LEN);
	self->initial->counter = mn_get_u32(&r);
	mn_get_raw(&r, self->signing_key, MN_KEY_LEN);
	if (r.failed || r.pos != r.len)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE, "Malformed Megolm inbound pickle");
		return NULL;
	}
	memcpy(self->latest, self->initial, sizeof(Ratchet));
	return MATRIX_MEGOLM_INBOUND_SESSION(g_steal_pointer(&self));
}

static void
matrix_native_megolm_inbound_finalize(
	GObject *object
){
	MatrixNativeMegolmInbound *self;

	self = MATRIX_NATIVE_MEGOLM_INBOUND(object);
	mn_wipe(self->initial, sizeof(Ratchet));
	mn_wipe(self->latest, sizeof(Ratchet));
	g_free(self->initial);
	g_free(self->latest);
	G_OBJECT_CLASS(matrix_native_megolm_inbound_parent_class)->finalize(object);
}

static void
matrix_native_megolm_inbound_class_init(
	MatrixNativeMegolmInboundClass *klass
){
	MatrixMegolmInboundSessionClass *inbound_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_native_megolm_inbound_finalize;
	inbound_class = MATRIX_MEGOLM_INBOUND_SESSION_CLASS(klass);
	inbound_class->get_session_id = inbound_get_session_id;
	inbound_class->get_first_known_index = inbound_get_first_known_index;
	inbound_class->decrypt = inbound_decrypt;
	inbound_class->export_at = inbound_export_at;
	inbound_class->pickle = inbound_pickle;
}

static void
matrix_native_megolm_inbound_init(
	MatrixNativeMegolmInbound *self
){
	(void)self;
}
