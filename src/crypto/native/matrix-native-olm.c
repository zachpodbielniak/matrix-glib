/* matrix-native-olm.c - Olm accounts and sessions in native C
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Olm v1 (m.olm.v1.curve25519-aes-sha2) as specified by the Olm spec and
 * implemented by vodozemac (SessionConfig::version_1), wire-compatible
 * with it:
 *
 *   3DH      Alice: DH(IA, OB) || DH(EA, IB) || DH(EA, OB); Bob mirrors.
 *            HKDF-SHA-256(salt 0x00, info "OLM_ROOT") -> root key || chain key.
 *   ratchet  root' || chain = HKDF(salt = root, DH(our ratchet, their
 *            ratchet), info "OLM_RATCHET"); a new sending ratchet key is
 *            made when we first send after receiving a new remote key.
 *   chain    message key = HMAC(chain, 0x01); next chain = HMAC(chain, 0x02).
 *   message  keys = HKDF(salt 0x00, message key, "OLM_KEYS") -> AES-256 key
 *            || HMAC key || IV; AES-256-CBC/PKCS#7; HMAC-SHA-256 over the
 *            encoded message, truncated to 8 bytes.
 *   encoding version 0x03, protobuf {1: ratchet key, 2: chain index,
 *            4: ciphertext} || MAC8; pre-key: 0x03 {1: one-time key,
 *            2: base key, 3: identity key, 4: message}.
 *   limits   5 receiver chains, 40 skipped message keys, a gap of at most
 *            2000 messages, as vodozemac.
 *
 * Accounts and sessions are persisted in this provider's own versioned
 * AES-256-GCM pickles; only the wire format is shared with vodozemac.
 */

#include "crypto/native/matrix-crypto-native-private.h"

#include <string.h>

#define OLM_VERSION          (0x03)
#define MAX_RECEIVER_CHAINS  (5)
#define MAX_SKIPPED_KEYS     (40)
#define MAX_MESSAGE_GAP      (2000)
#define PUBLIC_MAX_OTKS      (50)
#define STORED_MAX_OTKS      (5000)
#define ACCOUNT_PICKLE_V     (1)
#define SESSION_PICKLE_V     (1)

/* ── Message encoding ────────────────────────────────────────────────── */

typedef struct
{
	guint8        ratchet_key[MN_KEY_LEN];
	guint64       chain_index;
	const guint8 *ciphertext;
	gsize         ciphertext_len;
	const guint8 *mac;            /* 8 bytes */
} OlmMessage;

typedef struct
{
	guint8        one_time_key[MN_KEY_LEN];
	guint8        base_key[MN_KEY_LEN];
	guint8        identity_key[MN_KEY_LEN];
	const guint8 *message;
	gsize         message_len;
} OlmPreKey;

/* version || {1: ratchet, 2: index, 4: ciphertext}: the MACed bytes. */
static GByteArray *
encode_message(
	const guint8 *ratchet_key,
	guint64       chain_index,
	const guint8 *ciphertext,
	gsize         ciphertext_len
){
	GByteArray *out;
	guint8 version;

	out = g_byte_array_new();
	version = OLM_VERSION;
	g_byte_array_append(out, &version, 1);
	mn_pb_put_bytes(out, 1, ratchet_key, MN_KEY_LEN);
	mn_pb_put_uint(out, 2, chain_index);
	mn_pb_put_bytes(out, 4, ciphertext, ciphertext_len);
	return out;
}

/* Parses a normal message (untrusted). */
static gboolean
parse_message(
	const guint8 *raw,
	gsize         len,
	OlmMessage   *msg,
	GError      **error
){
	MnPbField field;
	gsize pos;
	gsize body;
	gboolean have_key;
	gboolean have_index;

	if (len < 1 + MN_MAC_TRUNCATED + 1 || raw[0] != OLM_VERSION)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Not an Olm v1 message");
		return FALSE;
	}
	body = len - MN_MAC_TRUNCATED;
	pos = 1;
	have_key = FALSE;
	have_index = FALSE;
	msg->ciphertext = NULL;
	msg->ciphertext_len = 0;
	while (pos < body)
	{
		if (!mn_pb_next(raw, body, &pos, &field))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed Olm message");
			return FALSE;
		}
		if (field.field == 1 && field.wire_type == 2)
		{
			if (field.len != MN_KEY_LEN)
			{
				g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Bad ratchet key length");
				return FALSE;
			}
			memcpy(msg->ratchet_key, field.data, MN_KEY_LEN);
			have_key = TRUE;
		}
		else if (field.field == 2 && field.wire_type == 0)
		{
			msg->chain_index = field.value;
			have_index = TRUE;
		}
		else if (field.field == 4 && field.wire_type == 2)
		{
			msg->ciphertext = field.data;
			msg->ciphertext_len = field.len;
		}
	}
	if (!have_key || !have_index || msg->ciphertext == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Incomplete Olm message");
		return FALSE;
	}

	/*
	 * Only the canonical encoding is accepted: the bytes received must
	 * be exactly what encode_message() writes for the fields read.  The
	 * MAC used to be checked over a re-encoding, so a message carrying
	 * an unknown field, a repeated one or a padded varint still
	 * authenticated (VENTURE #912).  Every conforming sender (vodozemac,
	 * libolm) writes the canonical form, so this rejects only messages
	 * somebody altered; and with the received bytes equal to the
	 * re-encoding, the MAC over one is the MAC over the other.
	 */
	{
		g_autoptr(GByteArray) canonical = NULL;

		canonical = encode_message(msg->ratchet_key, msg->chain_index, msg->ciphertext,
		                           msg->ciphertext_len);
		if (canonical->len != body || memcmp(canonical->data, raw, body) != 0)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
			                    "Olm message is not canonically encoded");
			return FALSE;
		}
	}
	msg->mac = raw + body;
	return TRUE;
}

static gboolean
parse_prekey(
	const guint8 *raw,
	gsize         len,
	OlmPreKey    *msg,
	GError      **error
){
	MnPbField field;
	gsize pos;
	guint seen;

	if (len < 2 || raw[0] != OLM_VERSION)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Not an Olm v1 pre-key message");
		return FALSE;
	}
	pos = 1;
	seen = 0;
	msg->message = NULL;
	while (pos < len)
	{
		guint8 *dst;

		if (!mn_pb_next(raw, len, &pos, &field))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed Olm pre-key message");
			return FALSE;
		}
		if (field.wire_type != 2 || field.field < 1 || field.field > 4)
			continue;
		if (field.field == 4)
		{
			msg->message = field.data;
			msg->message_len = field.len;
			seen |= 8;
			continue;
		}
		if (field.len != MN_KEY_LEN)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Bad key length in pre-key message");
			return FALSE;
		}
		dst = field.field == 1 ? msg->one_time_key : field.field == 2 ? msg->base_key : msg->identity_key;
		memcpy(dst, field.data, MN_KEY_LEN);
		seen |= 1u << (field.field - 1);
	}
	if (seen != 15)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Incomplete Olm pre-key message");
		return FALSE;
	}
	return TRUE;
}

/* ── Session ─────────────────────────────────────────────────────────── */

typedef struct
{
	guint64 index;
	guint8  key[MN_KEY_LEN];
} SkippedKey;

typedef struct
{
	guint8     ratchet_key[MN_KEY_LEN];
	guint8     chain_key[MN_KEY_LEN];
	guint64    index;
	SkippedKey skipped[MAX_SKIPPED_KEYS];
	guint      n_skipped;
} ReceiverChain;

/* Sending state: active (we hold a ratchet key and a sending chain) or
 * inactive (we know their newest ratchet key and the root to derive our
 * next sending chain from). */
typedef struct
{
	gboolean   active;
	guint8     root_key[MN_KEY_LEN];
	MnCurveKey ratchet;                  /* active */
	guint8     chain_key[MN_KEY_LEN];    /* active */
	guint64    chain_index;              /* active */
	guint8     their_ratchet[MN_KEY_LEN];/* inactive */
} SendingState;

#define MATRIX_TYPE_NATIVE_OLM_SESSION (matrix_native_olm_session_get_type ())
G_DECLARE_FINAL_TYPE(MatrixNativeOlmSession, matrix_native_olm_session, MATRIX, NATIVE_OLM_SESSION, MatrixOlmSession)

struct _MatrixNativeOlmSession
{
	MatrixOlmSession parent_instance;

	/* Session keys: the creator's identity key, base key, one-time key. */
	guint8           identity_key[MN_KEY_LEN];
	guint8           base_key[MN_KEY_LEN];
	guint8           one_time_key[MN_KEY_LEN];

	SendingState     sending;
	ReceiverChain   *chains;                     /* MAX_RECEIVER_CHAINS, oldest first */
	guint            n_chains;
};

G_DEFINE_FINAL_TYPE(MatrixNativeOlmSession, matrix_native_olm_session, MATRIX_TYPE_OLM_SESSION)

static MatrixNativeOlmSession *
session_new(void)
{
	MatrixNativeOlmSession *self;

	self = g_object_new(MATRIX_TYPE_NATIVE_OLM_SESSION, NULL);
	self->chains = g_new0(ReceiverChain, MAX_RECEIVER_CHAINS);
	return self;
}

/* root || chain from the 3DH secret. */
static gboolean
expand_3dh(
	const guint8 *secret,
	guint8       *root,
	guint8       *chain,
	GError      **error
){
	static const guint8 salt[1] = { 0 };
	guint8 out[64];

	if (!mn_hkdf_sha256(salt, 1, secret, 96, "OLM_ROOT", out, sizeof(out), error))
		return FALSE;
	memcpy(root, out, MN_KEY_LEN);
	memcpy(chain, out + MN_KEY_LEN, MN_KEY_LEN);
	mn_wipe(out, sizeof(out));
	return TRUE;
}

/* root' || chain = HKDF(salt = root, DH(ours, theirs), "OLM_RATCHET"). */
static gboolean
ratchet_kdf(
	const guint8 *root,
	const guint8 *our_secret,
	const guint8 *their_public,
	guint8       *new_root,
	guint8       *chain,
	GError      **error
){
	guint8 shared[MN_KEY_LEN];
	guint8 out[64];
	gboolean ok;

	if (!mn_x25519(our_secret, their_public, shared, error))
		return FALSE;
	ok = mn_hkdf_sha256(root, MN_KEY_LEN, shared, MN_KEY_LEN, "OLM_RATCHET", out, sizeof(out), error);
	mn_wipe(shared, sizeof(shared));
	if (!ok)
		return FALSE;
	memcpy(new_root, out, MN_KEY_LEN);
	memcpy(chain, out + MN_KEY_LEN, MN_KEY_LEN);
	mn_wipe(out, sizeof(out));
	return TRUE;
}

/* message key and next chain key. */
static void
chain_step(
	guint8 *chain,
	guint8 *message_key
){
	static const guint8 one = 0x01;
	static const guint8 two = 0x02;
	guint8 next[MN_KEY_LEN];

	if (message_key != NULL)
		mn_hmac_sha256(chain, MN_KEY_LEN, &one, 1, message_key);
	mn_hmac_sha256(chain, MN_KEY_LEN, &two, 1, next);
	memcpy(chain, next, MN_KEY_LEN);
	mn_wipe(next, sizeof(next));
}

/* Inactive -> active: a fresh ratchet key and sending chain. */
static gboolean
activate(
	SendingState *state,
	GError      **error
){
	SendingState next;

	memset(&next, 0, sizeof(next));
	if (!mn_curve_generate(&next.ratchet, error) ||
	    !ratchet_kdf(state->root_key, next.ratchet.secret, state->their_ratchet, next.root_key, next.chain_key, error))
	{
		mn_wipe(&next, sizeof(next));
		return FALSE;
	}
	next.active = TRUE;
	next.chain_index = 0;
	memcpy(state, &next, sizeof(next));
	mn_wipe(&next, sizeof(next));
	return TRUE;
}

/* Decrypts @msg (already parsed from @raw) with message key @mk. */
static GBytes *
decrypt_with_key(
	const guint8 *mk,
	const guint8 *raw,
	gsize         raw_len,
	OlmMessage   *msg,
	GError      **error
){
	guint8 keys[80];
	guint8 mac[32];
	GBytes *plaintext;

	if (!mn_cipher_keys(mk, MN_KEY_LEN, "OLM_KEYS", keys, error))
		return NULL;
	/*
	 * MAC over the bytes as received.  parse_message() has already
	 * required them to be the canonical encoding, which is what
	 * vodozemac MACs, so the two agree on every message it accepts.
	 */
	mn_hmac_sha256(keys + 32, MN_KEY_LEN, raw, raw_len - MN_MAC_TRUNCATED, mac);
	if (!mn_equal(mac, msg->mac, MN_MAC_TRUNCATED))
	{
		mn_wipe(keys, sizeof(keys));
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "The Olm message MAC is invalid");
		return NULL;
	}
	plaintext = mn_aes_cbc_decrypt(keys, keys + 64, msg->ciphertext, msg->ciphertext_len, error);
	mn_wipe(keys, sizeof(keys));
	mn_wipe(mac, sizeof(mac));
	return plaintext;
}

/* Adds a skipped key, evicting the oldest when full. */
static void
chain_add_skipped(
	ReceiverChain *chain,
	guint64        index,
	const guint8  *key
){
	if (chain->n_skipped == MAX_SKIPPED_KEYS)
	{
		mn_wipe(&chain->skipped[0], sizeof(SkippedKey));
		memmove(&chain->skipped[0], &chain->skipped[1], sizeof(SkippedKey) * (MAX_SKIPPED_KEYS - 1));
		chain->n_skipped--;
	}
	chain->skipped[chain->n_skipped].index = index;
	memcpy(chain->skipped[chain->n_skipped].key, key, MN_KEY_LEN);
	chain->n_skipped++;
}

/* Decrypts within one receiver chain; commits only on success. */
static GBytes *
chain_decrypt(
	ReceiverChain *chain,
	const guint8  *raw,
	gsize          raw_len,
	OlmMessage    *msg,
	GError       **error
){
	ReceiverChain *work;
	guint8 mk[MN_KEY_LEN];
	GBytes *plaintext;
	guint i;

	/* 1. An older index: only a stored skipped key can open it. */
	if (msg->chain_index < chain->index)
	{
		for (i = 0; i < chain->n_skipped; i++)
		{
			if (chain->skipped[i].index != msg->chain_index)
				continue;
			plaintext = decrypt_with_key(chain->skipped[i].key, raw, raw_len, msg, error);
			if (plaintext != NULL)
			{
				/* Single use: forget it. */
				mn_wipe(&chain->skipped[i], sizeof(SkippedKey));
				memmove(&chain->skipped[i], &chain->skipped[i + 1],
				        sizeof(SkippedKey) * (chain->n_skipped - i - 1));
				chain->n_skipped--;
			}
			return plaintext;
		}
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO,
		                    "The Olm message key was already used or is unknown");
		return NULL;
	}
	if (msg->chain_index - chain->index > MAX_MESSAGE_GAP)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Too many skipped Olm messages");
		return NULL;
	}

	/* 2. Advance a copy, keeping at most the last 40 skipped keys. */
	work = g_new(ReceiverChain, 1);
	memcpy(work, chain, sizeof(*work));
	while (work->index < msg->chain_index)
	{
		if (msg->chain_index - work->index > MAX_SKIPPED_KEYS)
			chain_step(work->chain_key, NULL);
		else
		{
			chain_step(work->chain_key, mk);
			chain_add_skipped(work, work->index, mk);
		}
		work->index++;
	}
	chain_step(work->chain_key, mk);
	work->index++;
	plaintext = decrypt_with_key(mk, raw, raw_len, msg, error);
	mn_wipe(mk, sizeof(mk));
	if (plaintext != NULL)
		memcpy(chain, work, sizeof(*work));
	mn_wipe(work, sizeof(*work));
	g_free(work);
	return plaintext;
}

/* Decrypts a normal message (bytes), creating a receiver chain for a new
 * ratchet key. */
static GBytes *
session_decrypt_message(
	MatrixNativeOlmSession *self,
	const guint8           *raw,
	gsize                   len,
	GError                **error
){
	OlmMessage msg;
	SendingState next;
	ReceiverChain *chain;
	GBytes *plaintext;
	guint i;

	if (!parse_message(raw, len, &msg, error))
		return NULL;
	for (i = 0; i < self->n_chains; i++)
		if (mn_equal(self->chains[i].ratchet_key, msg.ratchet_key, MN_KEY_LEN))
			return chain_decrypt(&self->chains[i], raw, len, &msg, error);

	/* A new remote ratchet key: advance a copy of the root. */
	memcpy(&next, &self->sending, sizeof(next));
	chain = g_new0(ReceiverChain, 1);
	if ((!next.active && !activate(&next, error)) ||
	    !ratchet_kdf(next.root_key, next.ratchet.secret, msg.ratchet_key, next.root_key, chain->chain_key, error))
	{
		mn_wipe(&next, sizeof(next));
		mn_wipe(chain, sizeof(*chain));
		g_free(chain);
		return NULL;
	}
	memcpy(chain->ratchet_key, msg.ratchet_key, MN_KEY_LEN);
	plaintext = chain_decrypt(chain, raw, len, &msg, error);
	if (plaintext != NULL)
	{
		/* Commit: inactive on the new root with their new key. */
		next.active = FALSE;
		mn_wipe(&next.ratchet, sizeof(next.ratchet));
		mn_wipe(next.chain_key, sizeof(next.chain_key));
		next.chain_index = 0;
		memcpy(next.their_ratchet, msg.ratchet_key, MN_KEY_LEN);
		memcpy(&self->sending, &next, sizeof(next));
		if (self->n_chains == MAX_RECEIVER_CHAINS)
		{
			mn_wipe(&self->chains[0], sizeof(ReceiverChain));
			memmove(&self->chains[0], &self->chains[1], sizeof(ReceiverChain) * (MAX_RECEIVER_CHAINS - 1));
			self->n_chains--;
		}
		memcpy(&self->chains[self->n_chains++], chain, sizeof(*chain));
	}
	mn_wipe(&next, sizeof(next));
	mn_wipe(chain, sizeof(*chain));
	g_free(chain);
	return plaintext;
}

static gchar *
native_session_get_session_id(
	MatrixOlmSession *session
){
	MatrixNativeOlmSession *self;
	guint8 buf[3 * MN_KEY_LEN];
	guint8 digest[32];

	self = MATRIX_NATIVE_OLM_SESSION(session);
	memcpy(buf, self->identity_key, MN_KEY_LEN);
	memcpy(buf + MN_KEY_LEN, self->base_key, MN_KEY_LEN);
	memcpy(buf + 2 * MN_KEY_LEN, self->one_time_key, MN_KEY_LEN);
	mn_sha256(buf, sizeof(buf), digest);
	return mn_b64_encode(digest, sizeof(digest));
}

static gboolean
native_session_matches_prekey(
	MatrixOlmSession  *session,
	const gchar       *prekey_message,
	gboolean          *matches,
	GError           **error
){
	MatrixNativeOlmSession *self;
	OlmPreKey pre;
	guint8 *raw;
	gsize len;
	gboolean ok;

	self = MATRIX_NATIVE_OLM_SESSION(session);
	raw = mn_b64_decode(prekey_message, MN_MAX_MESSAGE, &len, error);
	if (raw == NULL)
		return FALSE;
	ok = parse_prekey(raw, len, &pre, error);
	if (ok)
		*matches = memcmp(pre.identity_key, self->identity_key, MN_KEY_LEN) == 0 &&
		           memcmp(pre.base_key, self->base_key, MN_KEY_LEN) == 0 &&
		           memcmp(pre.one_time_key, self->one_time_key, MN_KEY_LEN) == 0;
	g_free(raw);
	return ok;
}

static gchar *
native_session_encrypt(
	MatrixOlmSession  *session,
	GBytes            *plaintext,
	guint             *message_type,
	GError           **error
){
	MatrixNativeOlmSession *self;
	g_autoptr(GByteArray) body = NULL;
	GByteArray *ct;
	guint8 mk[MN_KEY_LEN];
	guint8 keys[80];
	guint8 mac[32];
	gconstpointer data;
	gsize len;
	guint64 index;
	gchar *out;

	self = MATRIX_NATIVE_OLM_SESSION(session);
	if (!self->sending.active && !activate(&self->sending, error))
		return NULL;
	index = self->sending.chain_index;
	chain_step(self->sending.chain_key, mk);
	self->sending.chain_index++;
	if (!mn_cipher_keys(mk, MN_KEY_LEN, "OLM_KEYS", keys, error))
	{
		mn_wipe(mk, sizeof(mk));
		return NULL;
	}
	mn_wipe(mk, sizeof(mk));
	data = g_bytes_get_data(plaintext, &len);
	ct = mn_aes_cbc_encrypt(keys, keys + 64, data, len, error);
	if (ct == NULL)
	{
		mn_wipe(keys, sizeof(keys));
		return NULL;
	}
	body = encode_message(self->sending.ratchet.pub, index, ct->data, ct->len);
	g_byte_array_unref(ct);
	mn_hmac_sha256(keys + 32, MN_KEY_LEN, body->data, body->len, mac);
	g_byte_array_append(body, mac, MN_MAC_TRUNCATED);
	mn_wipe(keys, sizeof(keys));

	/* Until a reply arrived, wrap it as a pre-key message. */
	if (self->n_chains == 0)
	{
		g_autoptr(GByteArray) pre = NULL;
		guint8 version;

		pre = g_byte_array_new();
		version = OLM_VERSION;
		g_byte_array_append(pre, &version, 1);
		mn_pb_put_bytes(pre, 1, self->one_time_key, MN_KEY_LEN);
		mn_pb_put_bytes(pre, 2, self->base_key, MN_KEY_LEN);
		mn_pb_put_bytes(pre, 3, self->identity_key, MN_KEY_LEN);
		mn_pb_put_bytes(pre, 4, body->data, body->len);
		*message_type = 0;
		out = mn_b64_encode(pre->data, pre->len);
	}
	else
	{
		*message_type = 1;
		out = mn_b64_encode(body->data, body->len);
	}
	return out;
}

static GBytes *
native_session_decrypt(
	MatrixOlmSession  *session,
	guint              message_type,
	const gchar       *ciphertext,
	GError           **error
){
	MatrixNativeOlmSession *self;
	guint8 *raw;
	gsize len;
	GBytes *plaintext;

	self = MATRIX_NATIVE_OLM_SESSION(session);
	if (message_type > 1)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown Olm message type");
		return NULL;
	}
	raw = mn_b64_decode(ciphertext, MN_MAX_MESSAGE, &len, error);
	if (raw == NULL)
		return NULL;
	if (message_type == 0)
	{
		OlmPreKey pre;

		plaintext = parse_prekey(raw, len, &pre, error) ?
		            session_decrypt_message(self, pre.message, pre.message_len, error) : NULL;
	}
	else
		plaintext = session_decrypt_message(self, raw, len, error);
	g_free(raw);
	return plaintext;
}

/* Session pickle: keys, sending state, receiver chains. */
static gchar *
native_session_pickle(
	MatrixOlmSession  *session,
	GBytes            *pickle_key,
	GError           **error
){
	MatrixNativeOlmSession *self;
	GByteArray *buf;
	gchar *out;
	guint i;
	guint j;

	self = MATRIX_NATIVE_OLM_SESSION(session);
	buf = g_byte_array_new();
	mn_put_u32(buf, SESSION_PICKLE_V);
	mn_put_raw(buf, self->identity_key, MN_KEY_LEN);
	mn_put_raw(buf, self->base_key, MN_KEY_LEN);
	mn_put_raw(buf, self->one_time_key, MN_KEY_LEN);
	mn_put_u8(buf, (guint8)self->sending.active);
	mn_put_raw(buf, self->sending.root_key, MN_KEY_LEN);
	mn_put_raw(buf, self->sending.ratchet.secret, MN_KEY_LEN);
	mn_put_raw(buf, self->sending.chain_key, MN_KEY_LEN);
	mn_put_u64(buf, self->sending.chain_index);
	mn_put_raw(buf, self->sending.their_ratchet, MN_KEY_LEN);
	mn_put_u8(buf, (guint8)self->n_chains);
	for (i = 0; i < self->n_chains; i++)
	{
		ReceiverChain *chain;

		chain = &self->chains[i];
		mn_put_raw(buf, chain->ratchet_key, MN_KEY_LEN);
		mn_put_raw(buf, chain->chain_key, MN_KEY_LEN);
		mn_put_u64(buf, chain->index);
		mn_put_u8(buf, (guint8)chain->n_skipped);
		for (j = 0; j < chain->n_skipped; j++)
		{
			mn_put_u64(buf, chain->skipped[j].index);
			mn_put_raw(buf, chain->skipped[j].key, MN_KEY_LEN);
		}
	}
	out = mn_pickle_seal(MN_PICKLE_SESSION, buf, pickle_key, error);
	mn_byte_array_free_wiped(buf);
	return out;
}

MatrixOlmSession *
mn_session_unpickle(
	const gchar *pickle,
	GBytes      *pickle_key,
	GError     **error
){
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(MatrixNativeOlmSession) self = NULL;
	MnReader r;
	guint i;
	guint j;

	plain = mn_pickle_open(MN_PICKLE_SESSION, pickle, pickle_key, error);
	if (plain == NULL)
		return NULL;
	memset(&r, 0, sizeof(r));
	r.data = g_bytes_get_data(plain, &r.len);
	self = session_new();
	if (mn_get_u32(&r) != SESSION_PICKLE_V)
		r.failed = TRUE;
	mn_get_raw(&r, self->identity_key, MN_KEY_LEN);
	mn_get_raw(&r, self->base_key, MN_KEY_LEN);
	mn_get_raw(&r, self->one_time_key, MN_KEY_LEN);
	self->sending.active = mn_get_u8(&r) != 0;
	mn_get_raw(&r, self->sending.root_key, MN_KEY_LEN);
	mn_get_raw(&r, self->sending.ratchet.secret, MN_KEY_LEN);
	mn_get_raw(&r, self->sending.chain_key, MN_KEY_LEN);
	self->sending.chain_index = mn_get_u64(&r);
	mn_get_raw(&r, self->sending.their_ratchet, MN_KEY_LEN);
	self->n_chains = mn_get_u8(&r);
	if (self->n_chains > MAX_RECEIVER_CHAINS)
		r.failed = TRUE;
	for (i = 0; !r.failed && i < self->n_chains; i++)
	{
		ReceiverChain *chain;

		chain = &self->chains[i];
		mn_get_raw(&r, chain->ratchet_key, MN_KEY_LEN);
		mn_get_raw(&r, chain->chain_key, MN_KEY_LEN);
		chain->index = mn_get_u64(&r);
		chain->n_skipped = mn_get_u8(&r);
		if (chain->n_skipped > MAX_SKIPPED_KEYS)
			r.failed = TRUE;
		for (j = 0; !r.failed && j < chain->n_skipped; j++)
		{
			chain->skipped[j].index = mn_get_u64(&r);
			mn_get_raw(&r, chain->skipped[j].key, MN_KEY_LEN);
		}
	}
	if (r.failed || r.pos != r.len ||
	    (self->sending.active && !mn_curve_from_secret(&self->sending.ratchet, self->sending.ratchet.secret, NULL)))
	{
		self->n_chains = 0;
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE, "Malformed Olm session pickle");
		return NULL;
	}
	return MATRIX_OLM_SESSION(g_steal_pointer(&self));
}

static void
matrix_native_olm_session_finalize(
	GObject *object
){
	MatrixNativeOlmSession *self;

	self = MATRIX_NATIVE_OLM_SESSION(object);
	mn_wipe(&self->sending, sizeof(self->sending));
	mn_wipe(self->chains, sizeof(ReceiverChain) * MAX_RECEIVER_CHAINS);
	g_free(self->chains);
	G_OBJECT_CLASS(matrix_native_olm_session_parent_class)->finalize(object);
}

static void
matrix_native_olm_session_class_init(
	MatrixNativeOlmSessionClass *klass
){
	MatrixOlmSessionClass *session_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_native_olm_session_finalize;
	session_class = MATRIX_OLM_SESSION_CLASS(klass);
	session_class->get_session_id = native_session_get_session_id;
	session_class->matches_prekey = native_session_matches_prekey;
	session_class->encrypt = native_session_encrypt;
	session_class->decrypt = native_session_decrypt;
	session_class->pickle = native_session_pickle;
}

static void
matrix_native_olm_session_init(
	MatrixNativeOlmSession *self
){
	(void)self;
}

/* ── Account ─────────────────────────────────────────────────────────── */

typedef struct
{
	guint64    id;
	MnCurveKey key;
	gboolean   published;
} OneTimeKey;

#define MATRIX_TYPE_NATIVE_OLM_ACCOUNT (matrix_native_olm_account_get_type ())
G_DECLARE_FINAL_TYPE(MatrixNativeOlmAccount, matrix_native_olm_account, MATRIX, NATIVE_OLM_ACCOUNT, MatrixOlmAccount)

struct _MatrixNativeOlmAccount
{
	MatrixOlmAccount parent_instance;

	MnEdKey          signing;
	MnCurveKey       identity;
	GArray          *otks;            /* OneTimeKey, oldest first */
	guint64          next_id;
	gboolean         has_fallback;
	OneTimeKey       fallback;
	gboolean         has_prev_fallback;
	OneTimeKey       prev_fallback;
};

G_DEFINE_FINAL_TYPE(MatrixNativeOlmAccount, matrix_native_olm_account, MATRIX_TYPE_OLM_ACCOUNT)

static MatrixNativeOlmAccount *
account_alloc(void)
{
	MatrixNativeOlmAccount *self;

	self = g_object_new(MATRIX_TYPE_NATIVE_OLM_ACCOUNT, NULL);
	self->otks = g_array_new(FALSE, TRUE, sizeof(OneTimeKey));
	return self;
}

/* Key ids: unpadded base64 of the 64-bit counter, big endian. */
static gchar *
key_id_string(
	guint64 id
){
	guint8 be[8];
	guint i;

	for (i = 0; i < 8; i++)
		be[i] = (guint8)(id >> (56 - 8 * i));
	return mn_b64_encode(be, sizeof(be));
}

static gchar *
native_account_get_ed25519_key(
	MatrixOlmAccount *account
){
	return mn_b64_encode(MATRIX_NATIVE_OLM_ACCOUNT(account)->signing.pub, MN_KEY_LEN);
}

static gchar *
native_account_get_curve25519_key(
	MatrixOlmAccount *account
){
	return mn_b64_encode(MATRIX_NATIVE_OLM_ACCOUNT(account)->identity.pub, MN_KEY_LEN);
}

static gchar *
native_account_sign(
	MatrixOlmAccount  *account,
	const gchar       *message,
	GError           **error
){
	guint8 sig[MN_SIG_LEN];

	if (!mn_ed_sign(MATRIX_NATIVE_OLM_ACCOUNT(account)->signing.seed, message, strlen(message), sig, error))
		return NULL;
	return mn_b64_encode(sig, sizeof(sig));
}

static gsize
native_account_get_max_one_time_keys(
	MatrixOlmAccount *account
){
	(void)account;
	return PUBLIC_MAX_OTKS;
}

static gboolean
native_account_generate_one_time_keys(
	MatrixOlmAccount  *account,
	guint              count,
	GError           **error
){
	MatrixNativeOlmAccount *self;
	guint i;

	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	if (count > PUBLIC_MAX_OTKS)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "count exceeds max one-time keys");
		return FALSE;
	}
	for (i = 0; i < count; i++)
	{
		OneTimeKey otk;

		memset(&otk, 0, sizeof(otk));
		if (!mn_curve_generate(&otk.key, error))
			return FALSE;
		otk.id = self->next_id++;
		if (self->otks->len >= STORED_MAX_OTKS)
		{
			mn_wipe(&g_array_index(self->otks, OneTimeKey, 0), sizeof(OneTimeKey));
			g_array_remove_index(self->otks, 0);
		}
		g_array_append_val(self->otks, otk);
		mn_wipe(&otk, sizeof(otk));
	}
	return TRUE;
}

static GHashTable *
key_table(void)
{
	return g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
}

static GHashTable *
native_account_get_one_time_keys(
	MatrixOlmAccount  *account,
	GError           **error
){
	MatrixNativeOlmAccount *self;
	GHashTable *table;
	guint i;

	(void)error;
	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	table = key_table();
	for (i = 0; i < self->otks->len; i++)
	{
		OneTimeKey *otk;

		otk = &g_array_index(self->otks, OneTimeKey, i);
		if (!otk->published)
			g_hash_table_insert(table, key_id_string(otk->id), mn_b64_encode(otk->key.pub, MN_KEY_LEN));
	}
	return table;
}

static gboolean
native_account_generate_fallback_key(
	MatrixOlmAccount  *account,
	GError           **error
){
	MatrixNativeOlmAccount *self;
	OneTimeKey next;

	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	memset(&next, 0, sizeof(next));
	if (!mn_curve_generate(&next.key, error))
		return FALSE;
	next.id = self->next_id++;
	if (self->has_fallback)
	{
		memcpy(&self->prev_fallback, &self->fallback, sizeof(OneTimeKey));
		self->has_prev_fallback = TRUE;
	}
	memcpy(&self->fallback, &next, sizeof(next));
	self->has_fallback = TRUE;
	mn_wipe(&next, sizeof(next));
	return TRUE;
}

static GHashTable *
native_account_get_fallback_key(
	MatrixOlmAccount  *account,
	GError           **error
){
	MatrixNativeOlmAccount *self;
	GHashTable *table;

	(void)error;
	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	table = key_table();
	if (self->has_fallback && !self->fallback.published)
		g_hash_table_insert(table, key_id_string(self->fallback.id), mn_b64_encode(self->fallback.key.pub,
		                                                                           MN_KEY_LEN));
	return table;
}

static gboolean
native_account_forget_fallback_key(
	MatrixOlmAccount  *account,
	GError           **error
){
	MatrixNativeOlmAccount *self;

	(void)error;
	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	mn_wipe(&self->prev_fallback, sizeof(OneTimeKey));
	self->has_prev_fallback = FALSE;
	return TRUE;
}

static gboolean
native_account_mark_keys_as_published(
	MatrixOlmAccount  *account,
	GError           **error
){
	MatrixNativeOlmAccount *self;
	guint i;

	(void)error;
	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	for (i = 0; i < self->otks->len; i++)
		g_array_index(self->otks, OneTimeKey, i).published = TRUE;
	if (self->has_fallback)
		self->fallback.published = TRUE;
	return TRUE;
}

static void
put_otk(
	GByteArray *buf,
	OneTimeKey *otk
){
	mn_put_u64(buf, otk->id);
	mn_put_raw(buf, otk->key.secret, MN_KEY_LEN);
	mn_put_u8(buf, (guint8)otk->published);
}

static gboolean
get_otk(
	MnReader   *r,
	OneTimeKey *otk
){
	otk->id = mn_get_u64(r);
	mn_get_raw(r, otk->key.secret, MN_KEY_LEN);
	otk->published = mn_get_u8(r) != 0;
	return !r->failed && mn_curve_from_secret(&otk->key, otk->key.secret, NULL);
}

static gchar *
native_account_pickle(
	MatrixOlmAccount  *account,
	GBytes            *pickle_key,
	GError           **error
){
	MatrixNativeOlmAccount *self;
	GByteArray *buf;
	gchar *out;
	guint i;

	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	buf = g_byte_array_new();
	mn_put_u32(buf, ACCOUNT_PICKLE_V);
	mn_put_raw(buf, self->signing.seed, MN_KEY_LEN);
	mn_put_raw(buf, self->identity.secret, MN_KEY_LEN);
	mn_put_u64(buf, self->next_id);
	mn_put_u32(buf, self->otks->len);
	for (i = 0; i < self->otks->len; i++)
		put_otk(buf, &g_array_index(self->otks, OneTimeKey, i));
	mn_put_u8(buf, (guint8)self->has_fallback);
	if (self->has_fallback)
		put_otk(buf, &self->fallback);
	mn_put_u8(buf, (guint8)self->has_prev_fallback);
	if (self->has_prev_fallback)
		put_otk(buf, &self->prev_fallback);
	out = mn_pickle_seal(MN_PICKLE_ACCOUNT, buf, pickle_key, error);
	mn_byte_array_free_wiped(buf);
	return out;
}

MatrixOlmAccount *
mn_account_unpickle(
	const gchar *pickle,
	GBytes      *pickle_key,
	GError     **error
){
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(MatrixNativeOlmAccount) self = NULL;
	MnReader r;
	guint32 count;
	guint i;
	gboolean ok;

	plain = mn_pickle_open(MN_PICKLE_ACCOUNT, pickle, pickle_key, error);
	if (plain == NULL)
		return NULL;
	memset(&r, 0, sizeof(r));
	r.data = g_bytes_get_data(plain, &r.len);
	self = account_alloc();
	if (mn_get_u32(&r) != ACCOUNT_PICKLE_V)
		r.failed = TRUE;
	mn_get_raw(&r, self->signing.seed, MN_KEY_LEN);
	mn_get_raw(&r, self->identity.secret, MN_KEY_LEN);
	self->next_id = mn_get_u64(&r);
	count = mn_get_u32(&r);
	ok = !r.failed && count <= STORED_MAX_OTKS && mn_ed_from_seed(&self->signing, self->signing.seed, NULL) &&
	     mn_curve_from_secret(&self->identity, self->identity.secret, NULL);
	for (i = 0; ok && i < count; i++)
	{
		OneTimeKey otk;

		memset(&otk, 0, sizeof(otk));
		ok = get_otk(&r, &otk);
		if (ok)
			g_array_append_val(self->otks, otk);
		mn_wipe(&otk, sizeof(otk));
	}
	if (ok)
	{
		self->has_fallback = mn_get_u8(&r) != 0;
		ok = !self->has_fallback || get_otk(&r, &self->fallback);
	}
	if (ok)
	{
		self->has_prev_fallback = mn_get_u8(&r) != 0;
		ok = !self->has_prev_fallback || get_otk(&r, &self->prev_fallback);
	}
	if (!ok || r.failed || r.pos != r.len)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE, "Malformed Olm account pickle");
		return NULL;
	}
	return MATRIX_OLM_ACCOUNT(g_steal_pointer(&self));
}

static MatrixOlmSession *
native_account_create_outbound_session(
	MatrixOlmAccount  *account,
	const gchar       *identity_key,
	const gchar       *one_time_key,
	GError           **error
){
	MatrixNativeOlmAccount *self;
	MatrixNativeOlmSession *session;
	MnCurveKey base;
	guint8 their_identity[MN_KEY_LEN];
	guint8 their_otk[MN_KEY_LEN];
	guint8 secret[96];
	gboolean ok;

	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	if (!mn_b64_key(identity_key, their_identity, error) || !mn_b64_key(one_time_key, their_otk, error))
		return NULL;
	if (!mn_curve_generate(&base, error))
		return NULL;

	/* 3DH: DH(IA, OB) || DH(EA, IB) || DH(EA, OB). */
	ok = mn_x25519(self->identity.secret, their_otk, secret, error) &&
	     mn_x25519(base.secret, their_identity, secret + 32, error) &&
	     mn_x25519(base.secret, their_otk, secret + 64, error);
	session = NULL;
	if (ok)
	{
		session = session_new();
		memcpy(session->identity_key, self->identity.pub, MN_KEY_LEN);
		memcpy(session->base_key, base.pub, MN_KEY_LEN);
		memcpy(session->one_time_key, their_otk, MN_KEY_LEN);
		session->sending.active = TRUE;
		ok = expand_3dh(secret, session->sending.root_key, session->sending.chain_key, error) &&
		     mn_curve_generate(&session->sending.ratchet, error);
		if (!ok)
			g_clear_object(&session);
	}
	mn_wipe(secret, sizeof(secret));
	mn_wipe(&base, sizeof(base));
	return session != NULL ? MATRIX_OLM_SESSION(session) : NULL;
}

/* The secret of the one-time or fallback key with public key @pub. */
static const MnCurveKey *
find_otk(
	MatrixNativeOlmAccount *self,
	const guint8           *pub,
	gint                   *index
){
	guint i;

	*index = -1;
	for (i = 0; i < self->otks->len; i++)
	{
		OneTimeKey *otk;

		otk = &g_array_index(self->otks, OneTimeKey, i);
		if (memcmp(otk->key.pub, pub, MN_KEY_LEN) == 0)
		{
			*index = (gint)i;
			return &otk->key;
		}
	}
	if (self->has_fallback && memcmp(self->fallback.key.pub, pub, MN_KEY_LEN) == 0)
		return &self->fallback.key;
	if (self->has_prev_fallback && memcmp(self->prev_fallback.key.pub, pub, MN_KEY_LEN) == 0)
		return &self->prev_fallback.key;
	return NULL;
}

static MatrixOlmSession *
native_account_create_inbound_session(
	MatrixOlmAccount  *account,
	const gchar       *identity_key,
	const gchar       *prekey_message,
	GBytes           **plaintext,
	GError           **error
){
	MatrixNativeOlmAccount *self;
	g_autoptr(MatrixNativeOlmSession) session = NULL;
	const MnCurveKey *otk;
	OlmPreKey pre;
	OlmMessage inner;
	guint8 their_identity[MN_KEY_LEN];
	guint8 secret[96];
	guint8 *raw;
	gsize len;
	gint index;
	gboolean ok;

	self = MATRIX_NATIVE_OLM_ACCOUNT(account);
	*plaintext = NULL;
	if (!mn_b64_key(identity_key, their_identity, error))
		return NULL;
	raw = mn_b64_decode(prekey_message, MN_MAX_MESSAGE, &len, error);
	if (raw == NULL)
		return NULL;
	if (!parse_prekey(raw, len, &pre, error) || !parse_message(pre.message, pre.message_len, &inner, error))
	{
		g_free(raw);
		return NULL;
	}
	if (memcmp(pre.identity_key, their_identity, MN_KEY_LEN) != 0)
	{
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO,
		                    "The pre-key message is from another identity key");
		return NULL;
	}
	otk = find_otk(self, pre.one_time_key, &index);
	if (otk == NULL)
	{
		g_free(raw);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Unknown or already used one-time key");
		return NULL;
	}

	/* 3DH as Bob: DH(OB, IA) || DH(IB, EA) || DH(OB, EA). */
	ok = mn_x25519(otk->secret, pre.identity_key, secret, error) &&
	     mn_x25519(self->identity.secret, pre.base_key, secret + 32, error) &&
	     mn_x25519(otk->secret, pre.base_key, secret + 64, error);
	if (ok)
	{
		session = session_new();
		memcpy(session->identity_key, pre.identity_key, MN_KEY_LEN);
		memcpy(session->base_key, pre.base_key, MN_KEY_LEN);
		memcpy(session->one_time_key, pre.one_time_key, MN_KEY_LEN);
		session->sending.active = FALSE;
		memcpy(session->sending.their_ratchet, inner.ratchet_key, MN_KEY_LEN);
		memcpy(session->chains[0].ratchet_key, inner.ratchet_key, MN_KEY_LEN);
		session->n_chains = 1;
		ok = expand_3dh(secret, session->sending.root_key, session->chains[0].chain_key, error);
	}
	mn_wipe(secret, sizeof(secret));
	if (ok)
		*plaintext = session_decrypt_message(session, pre.message, pre.message_len, error);
	g_free(raw);
	if (*plaintext == NULL)
		return NULL;

	/* The one-time key is consumed (fallback keys stay). */
	if (index >= 0)
	{
		mn_wipe(&g_array_index(self->otks, OneTimeKey, index), sizeof(OneTimeKey));
		g_array_remove_index(self->otks, (guint)index);
	}
	return MATRIX_OLM_SESSION(g_steal_pointer(&session));
}

MatrixOlmAccount *
mn_account_new(
	GError **error
){
	g_autoptr(MatrixNativeOlmAccount) self = NULL;

	self = account_alloc();
	if (!mn_ed_generate(&self->signing, error) || !mn_curve_generate(&self->identity, error))
		return NULL;
	return MATRIX_OLM_ACCOUNT(g_steal_pointer(&self));
}

static void
matrix_native_olm_account_finalize(
	GObject *object
){
	MatrixNativeOlmAccount *self;

	self = MATRIX_NATIVE_OLM_ACCOUNT(object);
	mn_wipe(&self->signing, sizeof(self->signing));
	mn_wipe(&self->identity, sizeof(self->identity));
	mn_wipe(&self->fallback, sizeof(self->fallback));
	mn_wipe(&self->prev_fallback, sizeof(self->prev_fallback));
	if (self->otks->len > 0)
		mn_wipe(self->otks->data, sizeof(OneTimeKey) * self->otks->len);
	g_array_unref(self->otks);
	G_OBJECT_CLASS(matrix_native_olm_account_parent_class)->finalize(object);
}

static void
matrix_native_olm_account_class_init(
	MatrixNativeOlmAccountClass *klass
){
	MatrixOlmAccountClass *account_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_native_olm_account_finalize;
	account_class = MATRIX_OLM_ACCOUNT_CLASS(klass);
	account_class->get_ed25519_key = native_account_get_ed25519_key;
	account_class->get_curve25519_key = native_account_get_curve25519_key;
	account_class->sign = native_account_sign;
	account_class->get_max_one_time_keys = native_account_get_max_one_time_keys;
	account_class->generate_one_time_keys = native_account_generate_one_time_keys;
	account_class->get_one_time_keys = native_account_get_one_time_keys;
	account_class->generate_fallback_key = native_account_generate_fallback_key;
	account_class->get_fallback_key = native_account_get_fallback_key;
	account_class->forget_fallback_key = native_account_forget_fallback_key;
	account_class->mark_keys_as_published = native_account_mark_keys_as_published;
	account_class->pickle = native_account_pickle;
	account_class->create_outbound_session = native_account_create_outbound_session;
	account_class->create_inbound_session = native_account_create_inbound_session;
	/* to_dehydrated_device: not supported (vodozemac's pickle format). */
}

static void
matrix_native_olm_account_init(
	MatrixNativeOlmAccount *self
){
	(void)self;
}
