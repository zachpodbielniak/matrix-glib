/* test-rtc-bwe.c - the receiver bandwidth estimate and its RTCP REMB
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Hermetic: the estimator's arithmetic on synthetic totals, the REMB
 * packet read back with GStreamer's own RTCP parser, and goog-remb in a
 * subscriber answer.  The live check (an SFU forwarding a camera and a
 * screen share at once) is in docs/rtc/index.org, "Interoperability".
 */

#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-bwe-private.h"
#include "rtc/matrix-rtc-media-private.h"

#include <gst/gst.h>
#include <gst/rtp/rtp.h>
#include <gst/sdp/sdp.h>
#include <string.h>

#define SECOND ((gint64)G_USEC_PER_SEC)

/* Feeds @seconds of traffic at @bps with @loss (fraction) to @bwe. */
static void
feed(
	MatrixRtcBwe *bwe,
	gint64       *now,
	guint64      *octets,
	guint64      *packets,
	gint64       *lost,
	guint64       bps,
	gdouble       loss,
	guint         seconds
){
	guint i;

	for (i = 0; i < seconds; i++)
	{
		guint64 got;
		guint64 missed;

		*now += SECOND;
		*octets += bps / 8;
		got = bps / 8 / 1200 + 1;                         /* 1200-byte packets */
		missed = (guint64)((gdouble)got * loss / (1.0 - loss));
		*packets += got;
		*lost += (gint64)missed;
		matrix_rtc_bwe_update(bwe, *now, *octets, *packets, *lost);
	}
}

/* REMB's 6-bit exponent, 18-bit mantissa: exact or rounded down, tight. */
static void
test_encode(void)
{
	static const guint64 values[] = {
		0, 1, 0x3FFFF, 0x40000, 300000, 3000000, 30000000, 123456789, G_GUINT64_CONSTANT(4000000000)
	};
	guint i;

	for (i = 0; i < G_N_ELEMENTS(values); i++)
	{
		guint exponent;
		guint32 mantissa;
		guint64 back;

		matrix_rtc_bwe_encode_bitrate(values[i], &exponent, &mantissa);
		g_assert_cmpuint(mantissa, <=, 0x3FFFF);
		g_assert_cmpuint(exponent, <=, 63);
		back = (guint64)mantissa << exponent;
		g_assert_cmpuint(back, <=, values[i]);
		/* rounding loses less than one part in 2^17 */
		g_assert_cmpuint(values[i] - back, <=, (values[i] >> 17) + 1);
	}
	/* 3 Mbit/s: 187500 << 4, exactly */
	{
		guint exponent;
		guint32 mantissa;

		matrix_rtc_bwe_encode_bitrate(3000000, &exponent, &mantissa);
		g_assert_cmpuint(exponent, ==, 4);
		g_assert_cmpuint(mantissa, ==, 187500);
	}
}

/* The packet, read back: PSFB, AFB, the sender, "REMB", the rate, the SSRCs. */
static void
test_remb_packet(void)
{
	static const guint32 ssrcs[] = { 0x11223344, 0xA1B2C3D4 };
	GstBuffer *buffer;
	GstRTCPBuffer rtcp = GST_RTCP_BUFFER_INIT;
	GstRTCPPacket packet;
	const guint8 *fci;
	guint exponent;
	guint32 mantissa;

	/* as in a session: the compound starts with our receiver report */
	buffer = gst_rtcp_buffer_new(1400);
	g_assert_true(gst_rtcp_buffer_map(buffer, GST_MAP_READWRITE, &rtcp));
	g_assert_true(gst_rtcp_buffer_add_packet(&rtcp, GST_RTCP_TYPE_RR, &packet));
	gst_rtcp_packet_rr_set_ssrc(&packet, 0xCAFEBABE);
	gst_rtcp_buffer_unmap(&rtcp);
	g_assert_true(matrix_rtc_bwe_add_remb(buffer, 0xCAFEBABE, 4200000, ssrcs, G_N_ELEMENTS(ssrcs)));
	g_assert_true(gst_rtcp_buffer_validate(buffer));
	g_assert_true(gst_rtcp_buffer_map(buffer, GST_MAP_READ, &rtcp));
	g_assert_true(gst_rtcp_buffer_get_first_packet(&rtcp, &packet));
	g_assert_cmpint(gst_rtcp_packet_get_type(&packet), ==, GST_RTCP_TYPE_RR);
	g_assert_true(gst_rtcp_packet_move_to_next(&packet));
	g_assert_cmpint(gst_rtcp_packet_get_type(&packet), ==, GST_RTCP_TYPE_PSFB);
	g_assert_cmpint(gst_rtcp_packet_fb_get_type(&packet), ==, GST_RTCP_PSFB_TYPE_AFB);
	g_assert_cmpuint(gst_rtcp_packet_fb_get_sender_ssrc(&packet), ==, 0xCAFEBABE);
	g_assert_cmpuint(gst_rtcp_packet_fb_get_media_ssrc(&packet), ==, 0);
	g_assert_cmpuint(gst_rtcp_packet_fb_get_fci_length(&packet), ==, 2 + G_N_ELEMENTS(ssrcs));
	fci = gst_rtcp_packet_fb_get_fci(&packet);
	g_assert_cmpmem(fci, 4, "REMB", 4);
	g_assert_cmpuint(fci[4], ==, G_N_ELEMENTS(ssrcs));
	exponent = fci[5] >> 2;
	mantissa = ((guint32)(fci[5] & 0x03) << 16) | ((guint32)fci[6] << 8) | fci[7];
	g_assert_cmpuint((guint64)mantissa << exponent, ==, 4200000);
	g_assert_cmpuint(GST_READ_UINT32_BE(fci + 8), ==, ssrcs[0]);
	g_assert_cmpuint(GST_READ_UINT32_BE(fci + 12), ==, ssrcs[1]);
	g_assert_false(gst_rtcp_packet_move_to_next(&packet));
	gst_rtcp_buffer_unmap(&rtcp);

	/* nothing to name, or too many: refused, the compound unchanged */
	g_assert_false(matrix_rtc_bwe_add_remb(buffer, 1, 1000000, ssrcs, 0));
	gst_buffer_unref(buffer);
}

/* The estimate: start, headroom, growth, back-off, floor, cap, resets. */
static void
test_estimate(void)
{
	MatrixRtcBwe *bwe;
	gint64 now;
	guint64 octets;
	guint64 packets;
	gint64 lost;
	guint64 before;

	bwe = matrix_rtc_bwe_new();
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), ==, MATRIX_RTC_BWE_START_BPS);
	now = 1000 * SECOND;
	octets = 0;
	packets = 0;
	lost = 0;
	matrix_rtc_bwe_update(bwe, now, octets, packets, lost);   /* primes */

	/* light traffic (1 Mbit/s), no loss: the start value holds (headroom
	 * is twice the rate, but never below the start) */
	feed(bwe, &now, &octets, &packets, &lost, 1000000, 0.0, 10);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), ==, MATRIX_RTC_BWE_START_BPS);
	g_assert_cmpuint(matrix_rtc_bwe_get_rate(bwe), >, 900000);

	/* 4 Mbit/s, no loss: grows 8 % an interval towards twice the rate */
	before = matrix_rtc_bwe_get_estimate(bwe);
	feed(bwe, &now, &octets, &packets, &lost, 4000000, 0.0, 2);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), >, before);
	feed(bwe, &now, &octets, &packets, &lost, 4000000, 0.0, 30);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), >, 7000000);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), <=, 8100000);

	/* 20 % loss: back to 85 % of what arrives */
	feed(bwe, &now, &octets, &packets, &lost, 4000000, 0.2, 3);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), <, 4000000);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), >, 3000000);

	/* 5 % loss: holds */
	before = matrix_rtc_bwe_get_estimate(bwe);
	feed(bwe, &now, &octets, &packets, &lost, 4000000, 0.05, 3);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), ==, before);

	/* heavy loss on a trickle: never below the floor */
	feed(bwe, &now, &octets, &packets, &lost, 50000, 0.5, 20);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), ==, MATRIX_RTC_BWE_FLOOR_BPS);

	/* a huge clean link: never above the cap */
	feed(bwe, &now, &octets, &packets, &lost, 100000000, 0.0, 60);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), ==, MATRIX_RTC_BWE_CAP_BPS);

	/* samples closer than 200 ms are ignored */
	before = matrix_rtc_bwe_get_estimate(bwe);
	matrix_rtc_bwe_update(bwe, now + 1000, octets + 100000000, packets + 1, lost + 1000);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), ==, before);

	/* totals going back (a sender restarted) only re-prime */
	matrix_rtc_bwe_update(bwe, now + 2 * SECOND, 10, 1, 0);
	g_assert_cmpuint(matrix_rtc_bwe_get_estimate(bwe), ==, before);
	matrix_rtc_bwe_free(bwe);
	matrix_rtc_bwe_free(NULL);
}

/* A PLI read back: PSFB, FMT 1, the sender and the media SSRC, no FCI. */
static void
test_pli_packet(void)
{
	GstBuffer *buffer;
	GstRTCPBuffer rtcp = GST_RTCP_BUFFER_INIT;
	GstRTCPPacket packet;

	buffer = gst_rtcp_buffer_new(1400);
	g_assert_true(gst_rtcp_buffer_map(buffer, GST_MAP_READWRITE, &rtcp));
	g_assert_true(gst_rtcp_buffer_add_packet(&rtcp, GST_RTCP_TYPE_RR, &packet));
	gst_rtcp_packet_rr_set_ssrc(&packet, 0xCAFEBABE);
	gst_rtcp_buffer_unmap(&rtcp);
	g_assert_true(matrix_rtc_bwe_add_pli(buffer, 0xCAFEBABE, 0x0BADF00D));
	g_assert_true(gst_rtcp_buffer_validate(buffer));
	g_assert_true(gst_rtcp_buffer_map(buffer, GST_MAP_READ, &rtcp));
	g_assert_true(gst_rtcp_buffer_get_first_packet(&rtcp, &packet));
	g_assert_true(gst_rtcp_packet_move_to_next(&packet));
	g_assert_cmpint(gst_rtcp_packet_get_type(&packet), ==, GST_RTCP_TYPE_PSFB);
	g_assert_cmpint(gst_rtcp_packet_fb_get_type(&packet), ==, GST_RTCP_PSFB_TYPE_PLI);
	g_assert_cmpuint(gst_rtcp_packet_fb_get_sender_ssrc(&packet), ==, 0xCAFEBABE);
	g_assert_cmpuint(gst_rtcp_packet_fb_get_media_ssrc(&packet), ==, 0x0BADF00D);
	g_assert_cmpuint(gst_rtcp_packet_fb_get_fci_length(&packet), ==, 0);
	gst_rtcp_buffer_unmap(&rtcp);
	gst_buffer_unref(buffer);
}

/* PLI requests: merged per SSRC, one per 500 ms, none for SSRC 0. */
static void
test_pli_requests(void)
{
	MatrixRtcBwe *bwe;
	GArray *due;
	gint64 now;

	bwe = matrix_rtc_bwe_new();
	now = 1000 * SECOND;
	/* not attached: requests still queue (the session comes later) */
	matrix_rtc_bwe_request_pli(bwe, 11);
	matrix_rtc_bwe_request_pli(bwe, 11);
	matrix_rtc_bwe_request_pli(bwe, 22);
	matrix_rtc_bwe_request_pli(bwe, 0);
	due = matrix_rtc_bwe_take_plis(bwe, now);
	g_assert_cmpuint(due->len, ==, 2);
	g_array_unref(due);
	/* nothing left */
	due = matrix_rtc_bwe_take_plis(bwe, now);
	g_assert_cmpuint(due->len, ==, 0);
	g_array_unref(due);
	/* again 100 ms later: stays pending until 500 ms after the last */
	matrix_rtc_bwe_request_pli(bwe, 11);
	due = matrix_rtc_bwe_take_plis(bwe, now + SECOND / 10);
	g_assert_cmpuint(due->len, ==, 0);
	g_array_unref(due);
	due = matrix_rtc_bwe_take_plis(bwe, now + SECOND / 2);
	g_assert_cmpuint(due->len, ==, 1);
	g_assert_cmpuint(g_array_index(due, guint32, 0), ==, 11);
	g_array_unref(due);
	matrix_rtc_bwe_free(bwe);
}

/* goog-remb and nack answered where offered, on video only, once. */
static void
test_answer(void)
{
	static const gchar offer_text[] =
		"v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n"
		"m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:1\r\na=rtpmap:111 opus/48000/2\r\n"
		"a=rtcp-fb:111 goog-remb\r\n"
		"m=video 9 UDP/TLS/RTP/SAVPF 96 98\r\na=mid:2\r\na=rtpmap:96 VP8/90000\r\na=rtpmap:98 VP9/90000\r\n"
		"a=rtcp-fb:96 goog-remb\r\na=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\n";
	static const gchar answer_text[] =
		"v=0\r\no=- 2 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n"
		"m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:1\r\na=rtpmap:111 OPUS/48000/2\r\n"
		"m=video 9 UDP/TLS/RTP/SAVPF 96 98\r\na=mid:2\r\na=rtpmap:96 VP8/90000\r\na=rtpmap:98 VP9/90000\r\n"
		"a=rtcp-fb:96 nack pli\r\n";
	GstSDPMessage *offer;
	GstSDPMessage *answer;
	g_autofree gchar *text = NULL;
	g_autofree gchar *again = NULL;

	g_assert_cmpint(gst_sdp_message_new_from_text(offer_text, &offer), ==, GST_SDP_OK);
	g_assert_cmpint(gst_sdp_message_new_from_text(answer_text, &answer), ==, GST_SDP_OK);
	matrix_rtc_media_accept_feedback(offer, answer);
	text = gst_sdp_message_as_text(answer);
	/* VP8 was offered goog-remb and nack: both answered */
	g_assert_nonnull(strstr(text, "a=rtcp-fb:96 goog-remb\r\n"));
	g_assert_nonnull(strstr(text, "a=rtcp-fb:96 nack\r\n"));
	g_assert_null(strstr(text, "a=rtcp-fb:98 nack\r\n"));
	/* VP9 was not offered it: not claimed */
	g_assert_null(strstr(text, "a=rtcp-fb:98 goog-remb"));
	/* audio is never given it */
	g_assert_null(strstr(text, "a=rtcp-fb:111 goog-remb"));
	/* a second pass adds nothing */
	matrix_rtc_media_accept_feedback(offer, answer);
	again = gst_sdp_message_as_text(answer);
	g_assert_cmpstr(again, ==, text);
	gst_sdp_message_free(offer);
	gst_sdp_message_free(answer);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	gst_init(&argc, &argv);
	g_test_add_func("/rtc/bwe/encode", test_encode);
	g_test_add_func("/rtc/bwe/remb-packet", test_remb_packet);
	g_test_add_func("/rtc/bwe/estimate", test_estimate);
	g_test_add_func("/rtc/bwe/answer-feedback", test_answer);
	g_test_add_func("/rtc/bwe/pli-packet", test_pli_packet);
	g_test_add_func("/rtc/bwe/pli-requests", test_pli_requests);
	return g_test_run();
}
