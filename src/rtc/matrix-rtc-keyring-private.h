/* matrix-rtc-keyring-private.h - keyring access for the frame cryptor
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_KEYRING_PRIVATE_H
#define MATRIX_RTC_KEYRING_PRIVATE_H

#include "rtc/matrix-rtc-keyring.h"

G_BEGIN_DECLS

/* The AES-GCM key LiveKit derives from a media key (AES-128). */
#define MATRIX_RTC_FRAME_KEY_LEN (16)

G_GNUC_INTERNAL gboolean
matrix_rtc_keyring_copy_frame_key_internal(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint             index,
	guint8            out[MATRIX_RTC_FRAME_KEY_LEN]
);

G_GNUC_INTERNAL void
matrix_rtc_keyring_copy_participant_internal(
	MatrixRtcKeyring *self,
	const gchar      *from,
	const gchar      *to
);

G_GNUC_INTERNAL gboolean
matrix_rtc_keyring_next_send_internal(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint            *index,
	guint32          *counter,
	guint8            out[MATRIX_RTC_FRAME_KEY_LEN]
);

G_END_DECLS

#endif /* MATRIX_RTC_KEYRING_PRIVATE_H */
