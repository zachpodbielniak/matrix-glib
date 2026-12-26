/* matrix-rtc-livekit-private.h - the LiveKit signalling client (WebSocket + protobuf)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_LIVEKIT_PRIVATE_H
#define MATRIX_RTC_LIVEKIT_PRIVATE_H

#include <gio/gio.h>
#include "rtc/matrix-rtc-proto-private.h"

G_BEGIN_DECLS

/* The LiveKit signalling protocol version this client speaks. */
#define MATRIX_RTC_LK_PROTOCOL_VERSION "15"
/* Malformed frames tolerated before the connection is dropped. */
#define MATRIX_RTC_LK_MAX_BAD_FRAMES   (16)

#define MATRIX_RTC_TYPE_LIVEKIT_SIGNAL (matrix_rtc_livekit_signal_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcLivekitSignal, matrix_rtc_livekit_signal, MATRIX_RTC, LIVEKIT_SIGNAL, GObject)

G_GNUC_INTERNAL MatrixRtcLivekitSignal *
matrix_rtc_livekit_signal_new(
	const gchar *proxy
);

G_GNUC_INTERNAL gchar *
matrix_rtc_livekit_signal_build_url(
	const gchar *sfu_url,
	const gchar *jwt,
	GError     **error
);

G_GNUC_INTERNAL void
matrix_rtc_livekit_signal_connect_async(
	MatrixRtcLivekitSignal *self,
	const gchar            *sfu_url,
	const gchar            *jwt,
	GCancellable           *cancellable,
	GAsyncReadyCallback     callback,
	gpointer                user_data
);

G_GNUC_INTERNAL gboolean
matrix_rtc_livekit_signal_connect_finish(
	MatrixRtcLivekitSignal *self,
	GAsyncResult           *result,
	GError                **error
);

G_GNUC_INTERNAL gboolean
matrix_rtc_livekit_signal_send(
	MatrixRtcLivekitSignal   *self,
	const MatrixRtcLkRequest *request
);

G_GNUC_INTERNAL void
matrix_rtc_livekit_signal_start_pings(
	MatrixRtcLivekitSignal *self,
	gint                    interval_s,
	gint                    timeout_s
);

G_GNUC_INTERNAL void
matrix_rtc_livekit_signal_close(
	MatrixRtcLivekitSignal *self
);

G_GNUC_INTERNAL gboolean
matrix_rtc_livekit_signal_is_open(
	MatrixRtcLivekitSignal *self
);

G_GNUC_INTERNAL guint
matrix_rtc_livekit_signal_get_bad_frames(
	MatrixRtcLivekitSignal *self
);

G_END_DECLS

#endif /* MATRIX_RTC_LIVEKIT_PRIVATE_H */
