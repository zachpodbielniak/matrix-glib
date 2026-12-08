/* matrix-rtc-frame-crypto.c - LiveKit end-to-end frame encryption (AES-GCM)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The LiveKit "GCM" scheme (livekit-client src/e2ee/worker/FrameCryptor.ts),
 * applied to whole encoded frames before RTP packetisation:
 *
 *   out = header || AES-GCM(key, iv, aad = header, payload) || tag(16)
 *         || iv(12) || iv_len (1 byte, 12) || key_index (1 byte)
 *
 * The header stays in clear so the SFU and the depacketiser can read it:
 * 1 byte of an Opus frame (the TOC byte), 10 bytes of a VP8 key frame
 * (frame tag + start code + dimensions), 3 of a VP8 delta frame.  A VP8
 * frame is a key frame when bit 0 of its first byte is clear.
 *
 * The IV is SSRC (4, big endian) || RTP timestamp (4) || a per-participant
 * counter (4).  LiveKit puts `timestamp - sendCount` in the last word; any
 * IV is interoperable because the receiver reads it from the trailer, and
 * a strictly incrementing counter (random start) guarantees uniqueness
 * under one key for 2^32 frames, which the timestamp form does not.
 *
 * Decryption refuses anything malformed (short, wrong IV length, unknown
 * key index, failed tag): a frame that does not authenticate is dropped,
 * never passed on.
 */

#include "rtc/matrix-rtc-frame-crypto.h"
#include "rtc/matrix-rtc-keyring-private.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

#define GCM_TAG_LEN   (16)
#define AUDIO_HEADER  (1)
#define VP8_KEY_HDR   (10)
#define VP8_DELTA_HDR (3)

/**
 * matrix_rtc_frame_unencrypted_bytes:
 * @kind: the media kind
 * @frame: (array length=len): the frame
 * @len: its length
 *
 * Returns: how many leading bytes of @frame stay in clear (never more
 *   than @len)
 */
gsize
matrix_rtc_frame_unencrypted_bytes(
	MatrixRtcMediaKind  kind,
	const guint8       *frame,
	gsize               len
){
	gsize header;

	if (len == 0 || frame == NULL)
		return 0;
	if (kind == MATRIX_RTC_MEDIA_KIND_AUDIO)
		header = AUDIO_HEADER;
	else
		header = (frame[0] & 0x01) == 0 ? VP8_KEY_HDR : VP8_DELTA_HDR;
	return MIN(header, len);
}

/**
 * matrix_rtc_frame_encrypt:
 * @keyring: the keyring holding our key
 * @identity: our participant identity (its send index selects the key)
 * @kind: the media kind of the frame
 * @ssrc: the RTP SSRC of the stream (IV input)
 * @timestamp: the frame's RTP timestamp (IV input)
 * @frame: the encoded frame
 * @error: return location for a #GError
 *
 * Encrypts one encoded frame.  Fails with %MATRIX_ERROR_KEY when no send
 * key is selected, %MATRIX_ERROR_TOO_LARGE for an oversized frame.
 *
 * Returns: (transfer full) (nullable): the encrypted frame
 */
GBytes *
matrix_rtc_frame_encrypt(
	MatrixRtcKeyring   *keyring,
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	guint32             ssrc,
	guint32             timestamp,
	GBytes             *frame,
	GError            **error
){
	guint8 key[MATRIX_RTC_FRAME_KEY_LEN];
	guint8 iv[MATRIX_RTC_FRAME_IV_LEN];
	const guint8 *in;
	guint8 *out;
	gsize len;
	gsize header;
	gsize body;
	guint index;
	guint32 counter;
	guint32 be;
	gboolean ok;

	g_return_val_if_fail(MATRIX_RTC_IS_KEYRING(keyring), NULL);
	g_return_val_if_fail(identity != NULL, NULL);
	g_return_val_if_fail(frame != NULL, NULL);
	in = g_bytes_get_data(frame, &len);
	if (len > MATRIX_RTC_FRAME_MAX_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Frame too large");
		return NULL;
	}
	if (!matrix_rtc_keyring_next_send_internal(keyring, identity, &index, &counter, key))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "No media key selected for sending");
		return NULL;
	}
	be = GUINT32_TO_BE(ssrc);
	memcpy(iv, &be, 4);
	be = GUINT32_TO_BE(timestamp);
	memcpy(iv + 4, &be, 4);
	be = GUINT32_TO_BE(counter);
	memcpy(iv + 8, &be, 4);

	header = matrix_rtc_frame_unencrypted_bytes(kind, in, len);
	body = len - header;
	out = g_malloc(len + MATRIX_RTC_FRAME_OVERHEAD);
	memcpy(out, in, header);
	ok = matrix_rtc_aes_gcm_encrypt(key, sizeof key, iv, sizeof iv, in, header, in + header, body, out + header,
	                                out + header + body);
	matrix_secure_wipe(key, sizeof key);
	if (!ok)
	{
		g_free(out);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Frame encryption failed");
		return NULL;
	}
	memcpy(out + header + body + GCM_TAG_LEN, iv, sizeof iv);
	out[len + MATRIX_RTC_FRAME_OVERHEAD - 2] = MATRIX_RTC_FRAME_IV_LEN;
	out[len + MATRIX_RTC_FRAME_OVERHEAD - 1] = (guint8)index;
	return g_bytes_new_take(out, len + MATRIX_RTC_FRAME_OVERHEAD);
}

/**
 * matrix_rtc_frame_decrypt:
 * @keyring: the keyring holding the sender's keys
 * @identity: the sending participant's identity
 * @kind: the media kind of the frame
 * @frame: the encrypted frame (untrusted)
 * @key_index: (out) (optional): the key index the frame named
 * @error: return location for a #GError
 *
 * Authenticates and decrypts one frame.  Fails with %MATRIX_ERROR_DECODE
 * (malformed trailer or too short), %MATRIX_ERROR_KEY (no key at the
 * named index) or %MATRIX_ERROR_CRYPTO (the tag does not verify: wrong
 * key or tampering).  Nothing of a failed frame is returned.
 *
 * Returns: (transfer full) (nullable): the decrypted frame
 */
GBytes *
matrix_rtc_frame_decrypt(
	MatrixRtcKeyring   *keyring,
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	GBytes             *frame,
	guint              *key_index,
	GError            **error
){
	guint8 key[MATRIX_RTC_FRAME_KEY_LEN];
	const guint8 *in;
	const guint8 *iv;
	const guint8 *tag;
	guint8 *out;
	gsize len;
	gsize header;
	gsize body;
	guint index;
	gboolean ok;

	g_return_val_if_fail(MATRIX_RTC_IS_KEYRING(keyring), NULL);
	g_return_val_if_fail(identity != NULL, NULL);
	g_return_val_if_fail(frame != NULL, NULL);
	in = g_bytes_get_data(frame, &len);
	if (len > MATRIX_RTC_FRAME_MAX_LEN + MATRIX_RTC_FRAME_OVERHEAD)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Frame too large");
		return NULL;
	}
	if (len < MATRIX_RTC_FRAME_OVERHEAD || in[len - 2] != MATRIX_RTC_FRAME_IV_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Not an encrypted frame");
		return NULL;
	}
	index = in[len - 1];
	if (key_index != NULL)
		*key_index = index;
	/* The clear header is computed on the frame as sent (its first bytes
	 * are the clear header), bounded by what remains. */
	header = matrix_rtc_frame_unencrypted_bytes(kind, in, len - MATRIX_RTC_FRAME_OVERHEAD);
	body = len - MATRIX_RTC_FRAME_OVERHEAD - header;
	tag = in + header + body;
	iv = tag + GCM_TAG_LEN;
	if (!matrix_rtc_keyring_copy_frame_key_internal(keyring, identity, index, key))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "No media key for this frame");
		return NULL;
	}
	out = g_malloc(MAX(header + body, 1));
	memcpy(out, in, header);
	ok = matrix_rtc_aes_gcm_decrypt(key, sizeof key, iv, MATRIX_RTC_FRAME_IV_LEN, in, header, in + header, body, tag,
	                                out + header);
	matrix_secure_wipe(key, sizeof key);
	if (!ok)
	{
		matrix_secure_wipe(out, MAX(header + body, 1));
		g_free(out);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Frame authentication failed");
		return NULL;
	}
	return g_bytes_new_take(out, header + body);
}
