/* matrix-rtc-bwe.c - receiver bandwidth estimate, sent as RTCP REMB
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * An SFU forwards video to a subscriber within the bandwidth that
 * subscriber reports.  LiveKit offers subscribers "goog-remb" (receiver
 * estimated maximum bitrate, draft-alvestrand-rmcat-remb) and, without a
 * report, forwards only what fits its default allowance: one camera, but
 * not a camera and a screen share from the same sender.  GStreamer has no
 * receiver-side estimator, so this is a small one:
 *
 *   - every RTCP interval (RTPSession::on-sending-rtcp) the remote
 *     senders' totals give the receive rate (smoothed) and the fraction
 *     of packets lost since the last interval;
 *   - loss above 10 %: the estimate drops to 85 % of the receive rate;
 *   - loss below 2 %: it grows by 8 % an interval, up to twice what is
 *     actually received (so the SFU may add a layer or a track, but an
 *     idle receiver does not claim an unbounded link), never below the
 *     start value while traffic is light;
 *   - in between it holds; it always stays within FLOOR..CAP.
 *
 * The same RTCP hook carries keyframe requests: matrix_rtc_bwe_request_pli()
 * queues a PLI for an SSRC (GStreamer's own GstForceKeyUnit handling sent
 * FIR, which LiveKit does not act on for subscribers, or nothing), and the
 * next, early, RTCP packet carries it.
 *
 * It reacts to loss, not to queueing delay (no abs-send-time analysis as
 * in Google's GCC): on a congested path it backs off only once packets
 * are lost.  The REMB goes into the same compound RTCP packet as the
 * session's own reports, naming every remote sender.
 */

#include "rtc/matrix-rtc-bwe-private.h"

#include <gst/rtp/rtp.h>
#include <string.h>

#define LOSS_HIGH        (0.10)
#define LOSS_LOW         (0.02)
#define GROWTH           (1.08)
#define BACKOFF          (0.85)
#define HEADROOM         (2.0)
#define RATE_SMOOTHING   (0.3)          /* weight of the newest sample */
#define MIN_INTERVAL_US  (200 * 1000)
#define PLI_INTERVAL_US  (500 * 1000)

struct _MatrixRtcBwe
{
	GMutex   lock;
	gboolean primed;          /* a first sample was taken */
	gint64   last_us;
	guint64  last_octets;
	guint64  last_packets;
	gint64   last_lost;
	gdouble  rate;            /* smoothed bits per second */
	gdouble  estimate;        /* bits per second */
	GObject *session;         /* RTPSession (ref) while attached */
	gulong   handler;
	GHashTable *pli_wanted;   /* ssrc -> TRUE: a PLI is due */
	GHashTable *pli_sent;     /* ssrc -> gint64*: when the last one went */
};

MatrixRtcBwe *
matrix_rtc_bwe_new(void)
{
	MatrixRtcBwe *self;

	self = g_new0(MatrixRtcBwe, 1);
	g_mutex_init(&self->lock);
	self->estimate = MATRIX_RTC_BWE_START_BPS;
	self->pli_wanted = g_hash_table_new(g_direct_hash, g_direct_equal);
	self->pli_sent = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
	return self;
}

void
matrix_rtc_bwe_free(
	MatrixRtcBwe *self
){
	if (self == NULL)
		return;
	if (self->session != NULL)
	{
		if (self->handler != 0)
			g_signal_handler_disconnect(self->session, self->handler);
		g_object_unref(self->session);
	}
	g_hash_table_unref(self->pli_wanted);
	g_hash_table_unref(self->pli_sent);
	g_mutex_clear(&self->lock);
	g_free(self);
}

/*
 * matrix_rtc_bwe_update:
 *
 * One sample of the cumulative totals.  The first sample only primes;
 * samples closer than MIN_INTERVAL_US to the last are ignored (an early
 * RTCP packet would otherwise give a noisy rate).
 */
void
matrix_rtc_bwe_update(
	MatrixRtcBwe *self,
	gint64        now_us,
	guint64       octets,
	guint64       packets,
	gint64        lost
){
	gdouble seconds;
	gdouble sample;
	gdouble loss;
	gdouble ceiling;
	guint64 received;
	gint64 missed;

	g_return_if_fail(self != NULL);
	g_mutex_lock(&self->lock);
	if (!self->primed || octets < self->last_octets || packets < self->last_packets)
	{
		/* first sample, or a sender restarted (totals went back) */
		self->primed = TRUE;
		goto remember;
	}
	if (now_us - self->last_us < MIN_INTERVAL_US)
	{
		g_mutex_unlock(&self->lock);
		return;
	}

	/* 1. The receive rate, smoothed. */
	seconds = (gdouble)(now_us - self->last_us) / G_USEC_PER_SEC;
	sample = (gdouble)(octets - self->last_octets) * 8.0 / seconds;
	self->rate = self->rate > 0.0 ? (1.0 - RATE_SMOOTHING) * self->rate + RATE_SMOOTHING * sample : sample;

	/* 2. The loss fraction of this interval (a negative "lost" is
	 * duplicates: none). */
	received = packets - self->last_packets;
	missed = lost - self->last_lost;
	if (missed < 0)
		missed = 0;
	loss = (received + (guint64)missed) > 0 ? (gdouble)missed / (gdouble)(received + (guint64)missed) : 0.0;

	/* 3. The estimate. */
	ceiling = MAX((gdouble)MATRIX_RTC_BWE_START_BPS, self->rate * HEADROOM);
	if (loss > LOSS_HIGH)
		self->estimate = self->rate * BACKOFF;
	else if (loss < LOSS_LOW)
		self->estimate = MIN(self->estimate * GROWTH, ceiling);
	if (self->estimate > ceiling)
		self->estimate = ceiling;
	self->estimate = CLAMP(self->estimate, (gdouble)MATRIX_RTC_BWE_FLOOR_BPS, (gdouble)MATRIX_RTC_BWE_CAP_BPS);

remember:
	self->last_us = now_us;
	self->last_octets = octets;
	self->last_packets = packets;
	self->last_lost = lost;
	g_mutex_unlock(&self->lock);
}

guint64
matrix_rtc_bwe_get_estimate(
	MatrixRtcBwe *self
){
	guint64 estimate;

	g_return_val_if_fail(self != NULL, 0);
	g_mutex_lock(&self->lock);
	estimate = (guint64)self->estimate;
	g_mutex_unlock(&self->lock);
	return estimate;
}

guint64
matrix_rtc_bwe_get_rate(
	MatrixRtcBwe *self
){
	guint64 rate;

	g_return_val_if_fail(self != NULL, 0);
	g_mutex_lock(&self->lock);
	rate = (guint64)self->rate;
	g_mutex_unlock(&self->lock);
	return rate;
}

/*
 * matrix_rtc_bwe_encode_bitrate:
 *
 * REMB carries the bitrate as an 18-bit mantissa and a 6-bit exponent:
 * the mantissa is shifted right until it fits, the exponent counts the
 * shifts (the value can only round down).
 */
void
matrix_rtc_bwe_encode_bitrate(
	guint64  bitrate,
	guint   *exponent,
	guint32 *mantissa
){
	guint exp;

	exp = 0;
	while (bitrate > 0x3FFFF && exp < 63)
	{
		bitrate >>= 1;
		exp++;
	}
	*exponent = exp;
	*mantissa = (guint32)(bitrate & 0x3FFFF);
}

/*
 * matrix_rtc_bwe_add_remb:
 *
 * The packet (RTCP PSFB, FMT 15 "application layer feedback"):
 *
 *   sender SSRC, media SSRC 0, then the FCI:
 *   'R' 'E' 'M' 'B' | num SSRC (8) | exp (6) | mantissa (18) | SSRC...
 */
gboolean
matrix_rtc_bwe_add_remb(
	GstBuffer     *buffer,
	guint32        sender_ssrc,
	guint64        bitrate,
	const guint32 *ssrcs,
	guint          n_ssrcs
){
	GstRTCPBuffer rtcp = GST_RTCP_BUFFER_INIT;
	GstRTCPPacket packet;
	guint8 *fci;
	guint exponent;
	guint32 mantissa;
	guint i;
	gboolean added;
	gboolean ok;

	g_return_val_if_fail(GST_IS_BUFFER(buffer), FALSE);
	if (n_ssrcs == 0 || n_ssrcs > MATRIX_RTC_BWE_MAX_SSRCS)
		return FALSE;
	if (!gst_rtcp_buffer_map(buffer, GST_MAP_READWRITE, &rtcp))
		return FALSE;
	added = gst_rtcp_buffer_add_packet(&rtcp, GST_RTCP_TYPE_PSFB, &packet);
	ok = added;
	if (ok)
	{
		gst_rtcp_packet_fb_set_type(&packet, GST_RTCP_PSFB_TYPE_AFB);
		gst_rtcp_packet_fb_set_sender_ssrc(&packet, sender_ssrc);
		gst_rtcp_packet_fb_set_media_ssrc(&packet, 0);
		/* the FCI in 32-bit words: the "REMB" word, the rate word, the SSRCs */
		ok = gst_rtcp_packet_fb_set_fci_length(&packet, (guint16)(2 + n_ssrcs));
	}
	if (ok)
	{
		fci = gst_rtcp_packet_fb_get_fci(&packet);
		matrix_rtc_bwe_encode_bitrate(bitrate, &exponent, &mantissa);
		memcpy(fci, "REMB", 4);
		fci[4] = (guint8)n_ssrcs;
		fci[5] = (guint8)((exponent << 2) | ((mantissa >> 16) & 0x03));
		fci[6] = (guint8)((mantissa >> 8) & 0xFF);
		fci[7] = (guint8)(mantissa & 0xFF);
		for (i = 0; i < n_ssrcs; i++)
			GST_WRITE_UINT32_BE(fci + 8 + 4 * i, ssrcs[i]);
	}
	else if (added)
		gst_rtcp_packet_remove(&packet);   /* it did not fit: leave the compound as it was */
	gst_rtcp_buffer_unmap(&rtcp);
	return ok;
}

/*
 * matrix_rtc_bwe_add_pli:
 *
 * RFC 4585 picture loss indication: PSFB with FMT 1, the sender, the
 * media SSRC, no FCI.
 */
gboolean
matrix_rtc_bwe_add_pli(
	GstBuffer *buffer,
	guint32    sender_ssrc,
	guint32    media_ssrc
){
	GstRTCPBuffer rtcp = GST_RTCP_BUFFER_INIT;
	GstRTCPPacket packet;
	gboolean ok;

	g_return_val_if_fail(GST_IS_BUFFER(buffer), FALSE);
	if (!gst_rtcp_buffer_map(buffer, GST_MAP_READWRITE, &rtcp))
		return FALSE;
	ok = gst_rtcp_buffer_add_packet(&rtcp, GST_RTCP_TYPE_PSFB, &packet);
	if (ok)
	{
		gst_rtcp_packet_fb_set_type(&packet, GST_RTCP_PSFB_TYPE_PLI);
		gst_rtcp_packet_fb_set_sender_ssrc(&packet, sender_ssrc);
		gst_rtcp_packet_fb_set_media_ssrc(&packet, media_ssrc);
	}
	gst_rtcp_buffer_unmap(&rtcp);
	return ok;
}

void
matrix_rtc_bwe_request_pli(
	MatrixRtcBwe *self,
	guint32       ssrc
){
	GObject *session;

	g_return_if_fail(self != NULL);
	if (ssrc == 0)
		return;
	g_mutex_lock(&self->lock);
	g_hash_table_add(self->pli_wanted, GUINT_TO_POINTER(ssrc));
	session = self->session != NULL ? g_object_ref(self->session) : NULL;
	g_mutex_unlock(&self->lock);
	/* an early RTCP packet: the PLI should not wait for the next interval */
	if (session != NULL)
	{
		g_signal_emit_by_name(session, "send-rtcp", (guint64)(20 * GST_MSECOND));
		g_object_unref(session);
	}
}

GArray *
matrix_rtc_bwe_take_plis(
	MatrixRtcBwe *self,
	gint64        now_us
){
	GArray *due;
	GHashTableIter iter;
	gpointer key;

	g_return_val_if_fail(self != NULL, NULL);
	due = g_array_new(FALSE, FALSE, sizeof(guint32));
	g_mutex_lock(&self->lock);
	g_hash_table_iter_init(&iter, self->pli_wanted);
	while (g_hash_table_iter_next(&iter, &key, NULL))
	{
		gint64 *last;
		guint32 ssrc;

		last = g_hash_table_lookup(self->pli_sent, key);
		if (last != NULL && now_us - *last < PLI_INTERVAL_US)
			continue;   /* stays pending: one per interval */
		ssrc = GPOINTER_TO_UINT(key);
		g_array_append_val(due, ssrc);
		if (last == NULL)
		{
			last = g_new(gint64, 1);
			g_hash_table_insert(self->pli_sent, key, last);
		}
		*last = now_us;
		g_hash_table_iter_remove(&iter);
	}
	g_mutex_unlock(&self->lock);
	return due;
}

/*
 * on_sending_rtcp:
 *
 * RTPSession::on-sending-rtcp (the session's RTCP thread): the remote
 * senders' totals update the estimate, which goes into the compound.
 * Returns FALSE: never asks for an early RTCP packet.
 */
static gboolean
on_sending_rtcp(
	GObject   *session,
	GstBuffer *buffer,
	gboolean   early,
	gpointer   user_data
){
	MatrixRtcBwe *self;
	GValueArray *sources;
	guint32 ssrcs[MATRIX_RTC_BWE_MAX_SSRCS];
	guint n_ssrcs;
	guint64 octets;
	guint64 packets;
	gint64 lost;
	guint sender;
	guint sources_seen;
	guint i;

	(void)early;
	self = user_data;
	sources = NULL;
	g_object_get(session, "sources", &sources, "internal-ssrc", &sender, NULL);
	if (sources == NULL)
		return FALSE;
	G_GNUC_BEGIN_IGNORE_DEPRECATIONS
	sources_seen = sources->n_values;
	G_GNUC_END_IGNORE_DEPRECATIONS
	n_ssrcs = 0;
	octets = 0;
	packets = 0;
	lost = 0;
	G_GNUC_BEGIN_IGNORE_DEPRECATIONS
	for (i = 0; i < sources->n_values; i++)
	{
		GObject *source;
		GstStructure *stats;
		gboolean internal;
		gboolean is_sender;
		guint ssrc;
		guint64 value;
		gint lost_here;

		source = g_value_get_object(g_value_array_get_nth(sources, i));
		if (source == NULL)
			continue;
		/* RTPSource has no "internal" property: its stats say all of it */
		stats = NULL;
		g_object_get(source, "stats", &stats, NULL);
		if (stats == NULL)
			continue;
		internal = TRUE;
		is_sender = FALSE;
		ssrc = 0;
		gst_structure_get_boolean(stats, "internal", &internal);
		gst_structure_get_boolean(stats, "is-sender", &is_sender);
		gst_structure_get_uint(stats, "ssrc", &ssrc);
		if (!internal && is_sender)
		{
			if (gst_structure_get_uint64(stats, "octets-received", &value))
				octets += value;
			if (gst_structure_get_uint64(stats, "packets-received", &value))
				packets += value;
			if (gst_structure_get_int(stats, "packets-lost", &lost_here))
				lost += lost_here;
			if (n_ssrcs < MATRIX_RTC_BWE_MAX_SSRCS)
				ssrcs[n_ssrcs++] = ssrc;
		}
		gst_structure_free(stats);
	}
	g_value_array_free(sources);
	G_GNUC_END_IGNORE_DEPRECATIONS
	/* keyframe requests first: they matter even before any sender counts */
	{
		g_autoptr(GArray) plis = matrix_rtc_bwe_take_plis(self, g_get_monotonic_time());

		for (i = 0; i < plis->len; i++)
		{
			guint32 media = g_array_index(plis, guint32, i);

			if (matrix_rtc_bwe_add_pli(buffer, sender, media))
				g_debug("MatrixRTC: PLI for %u", media);
		}
	}
	if (n_ssrcs == 0)
	{
		g_debug("MatrixRTC: no remote sender to estimate for yet (%u sources)", sources_seen);
		return FALSE;
	}
	matrix_rtc_bwe_update(self, g_get_monotonic_time(), octets, packets, lost);
	if (!matrix_rtc_bwe_add_remb(buffer, sender, matrix_rtc_bwe_get_estimate(self), ssrcs, n_ssrcs))
		g_debug("MatrixRTC: the bandwidth estimate did not fit into the RTCP packet");
	else
		g_debug("MatrixRTC: REMB %" G_GUINT64_FORMAT " kbit/s for %u senders (receiving %" G_GUINT64_FORMAT " kbit/s)",
		        matrix_rtc_bwe_get_estimate(self) / 1000, n_ssrcs, matrix_rtc_bwe_get_rate(self) / 1000);
	return FALSE;
}

/*
 * matrix_rtc_bwe_attach:
 *
 * webrtcbin bundles everything into RTP session 0 of its internal rtpbin
 * ("rtpbin"); rtpbin hands the RTPSession out through its
 * "get-internal-session" action signal.
 */
gboolean
matrix_rtc_bwe_attach(
	MatrixRtcBwe *self,
	GstElement   *webrtcbin
){
	GstElement *rtpbin;
	GObject *session;

	g_return_val_if_fail(self != NULL, FALSE);
	g_return_val_if_fail(GST_IS_BIN(webrtcbin), FALSE);
	if (self->session != NULL)
		return TRUE;
	rtpbin = gst_bin_get_by_name(GST_BIN(webrtcbin), "rtpbin");
	if (rtpbin == NULL)
		return FALSE;
	session = NULL;
	g_signal_emit_by_name(rtpbin, "get-internal-session", 0u, &session);
	gst_object_unref(rtpbin);
	if (session == NULL)
		return FALSE;
	self->session = session;   /* the action signal returns a reference */
	self->handler = g_signal_connect(session, "on-sending-rtcp", G_CALLBACK(on_sending_rtcp), self);
	return TRUE;
}
