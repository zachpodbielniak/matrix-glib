/* matrix-rtc-bwe-private.h - receiver bandwidth estimate, sent as RTCP REMB
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_BWE_PRIVATE_H
#define MATRIX_RTC_BWE_PRIVATE_H

#include <glib.h>
#include <gst/gst.h>

G_BEGIN_DECLS

/* The estimate's bounds and start (bits per second). */
#define MATRIX_RTC_BWE_START_BPS   (3000000)
#define MATRIX_RTC_BWE_FLOOR_BPS   (300000)
#define MATRIX_RTC_BWE_CAP_BPS     (30000000)

/* Most SSRCs one REMB names (RFC draft-alvestrand-rmcat-remb: 8 bits). */
#define MATRIX_RTC_BWE_MAX_SSRCS   (255)

typedef struct _MatrixRtcBwe MatrixRtcBwe;

/*
 * matrix_rtc_bwe_new:
 * A loss-based receiver estimator starting at MATRIX_RTC_BWE_START_BPS.
 * Returns: (transfer full): the estimator, for matrix_rtc_bwe_free()
 */
G_GNUC_INTERNAL MatrixRtcBwe *
matrix_rtc_bwe_new(void);

/*
 * matrix_rtc_bwe_free:
 * Frees @self (and detaches it from its session, if attached).
 */
G_GNUC_INTERNAL void
matrix_rtc_bwe_free(
	MatrixRtcBwe *self
);

/*
 * matrix_rtc_bwe_update:
 * Feeds the receive totals at @now_us (monotonic): octets and packets
 * received and packets lost so far, over every remote sender.
 */
G_GNUC_INTERNAL void
matrix_rtc_bwe_update(
	MatrixRtcBwe *self,
	gint64        now_us,
	guint64       octets,
	guint64       packets,
	gint64        lost
);

/*
 * matrix_rtc_bwe_get_estimate:
 * Returns: the current estimate in bits per second
 */
G_GNUC_INTERNAL guint64
matrix_rtc_bwe_get_estimate(
	MatrixRtcBwe *self
);

/*
 * matrix_rtc_bwe_get_rate:
 * Returns: the smoothed receive rate in bits per second (0 before two updates)
 */
G_GNUC_INTERNAL guint64
matrix_rtc_bwe_get_rate(
	MatrixRtcBwe *self
);

/*
 * matrix_rtc_bwe_encode_bitrate:
 * Splits @bitrate into REMB's 6-bit exponent and 18-bit mantissa
 * (bitrate = mantissa << exponent, rounded down).
 */
G_GNUC_INTERNAL void
matrix_rtc_bwe_encode_bitrate(
	guint64  bitrate,
	guint   *exponent,
	guint32 *mantissa
);

/*
 * matrix_rtc_bwe_add_remb:
 * Appends a REMB (RTCP PSFB, FMT 15, "REMB") from @sender_ssrc for
 * @ssrcs to the RTCP compound in @buffer.
 * Returns: whether it fitted
 */
G_GNUC_INTERNAL gboolean
matrix_rtc_bwe_add_remb(
	GstBuffer     *buffer,
	guint32        sender_ssrc,
	guint64        bitrate,
	const guint32 *ssrcs,
	guint          n_ssrcs
);

/*
 * matrix_rtc_bwe_add_pli:
 * Appends a PLI (RTCP PSFB, FMT 1) from @sender_ssrc for @media_ssrc to
 * the RTCP compound in @buffer.
 * Returns: whether it fitted
 */
G_GNUC_INTERNAL gboolean
matrix_rtc_bwe_add_pli(
	GstBuffer *buffer,
	guint32    sender_ssrc,
	guint32    media_ssrc
);

/*
 * matrix_rtc_bwe_request_pli:
 * Asks the sender of @ssrc for a keyframe: a PLI goes with the next RTCP
 * packet, which is sent early.  Requests for one SSRC closer than 500 ms
 * are merged.  Thread-safe.
 */
G_GNUC_INTERNAL void
matrix_rtc_bwe_request_pli(
	MatrixRtcBwe *self,
	guint32       ssrc
);

/*
 * matrix_rtc_bwe_take_plis:
 * Returns: (transfer full): the SSRCs whose PLI is due (removed from the
 * pending set; at most 500 ms after the last one sent for each)
 */
G_GNUC_INTERNAL GArray *
matrix_rtc_bwe_take_plis(
	MatrixRtcBwe *self,
	gint64        now_us
);

/*
 * matrix_rtc_bwe_attach:
 * Sends @self's estimate with every RTCP of @webrtcbin's bundled RTP
 * session (session 0), updating it from that session's remote senders.
 * Returns: whether the session was found (it exists once a remote
 * description was set)
 */
G_GNUC_INTERNAL gboolean
matrix_rtc_bwe_attach(
	MatrixRtcBwe *self,
	GstElement   *webrtcbin
);

G_END_DECLS

#endif /* MATRIX_RTC_BWE_PRIVATE_H */
