/* matrix-rtc-frame-crypto.h - LiveKit end-to-end frame encryption (AES-GCM)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_FRAME_CRYPTO_H
#define MATRIX_RTC_FRAME_CRYPTO_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <glib-object.h>
#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-keyring.h"

G_BEGIN_DECLS

/**
 * MATRIX_RTC_FRAME_IV_LEN:
 *
 * Length of the per-frame AES-GCM IV carried in the frame trailer.
 */
#define MATRIX_RTC_FRAME_IV_LEN (12)

/**
 * MATRIX_RTC_FRAME_OVERHEAD:
 *
 * Bytes an encrypted frame adds: the 16-byte GCM tag, the IV and the
 * two-byte trailer (IV length, key index).
 */
#define MATRIX_RTC_FRAME_OVERHEAD (16 + MATRIX_RTC_FRAME_IV_LEN + 2)

/**
 * MATRIX_RTC_FRAME_MAX_LEN:
 *
 * The largest encoded frame accepted (4 MiB).
 */
#define MATRIX_RTC_FRAME_MAX_LEN (4 * 1024 * 1024)

gsize
matrix_rtc_frame_unencrypted_bytes(
	MatrixRtcMediaKind  kind,
	const guint8       *frame,
	gsize               len
);

GBytes *
matrix_rtc_frame_encrypt(
	MatrixRtcKeyring   *keyring,
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	guint32             ssrc,
	guint32             timestamp,
	GBytes             *frame,
	GError            **error
);

GBytes *
matrix_rtc_frame_decrypt(
	MatrixRtcKeyring   *keyring,
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	GBytes             *frame,
	guint              *key_index,
	GError            **error
);

G_END_DECLS

#endif /* MATRIX_RTC_FRAME_CRYPTO_H */
