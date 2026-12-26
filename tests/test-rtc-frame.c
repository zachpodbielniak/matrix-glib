/* test-rtc-frame.c - LiveKit frame encryption, the keyring and the GStreamer elements
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Round trips and tamper rejection on synthetic frames, an independent
 * vector (computed with Python's `cryptography` AES-GCM and HMAC-based
 * HKDF from the documented LiveKit layout), and real GStreamer pipelines:
 * audiotestsrc/videotestsrc -> encoder -> matrixrtcencrypt -> RTP
 * payloader -> depayloader -> matrixrtcdecrypt -> decoder, proving media
 * flows encrypted end to end and that a wrong key yields nothing.  The
 * screen share send bin (the same encoder and encryptor as the camera,
 * plus scaling to 1080p and 15 fps) runs from a videotestsrc bin.  The
 * webrtcbin loopback runs only when libnice's GStreamer plugin is
 * installed (it is skipped otherwise).  No devices, display or network.
 */

#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-keyring-private.h"

#include <gst/gst.h>
#include <gst/app/gstappsink.h>
#include <gst/app/gstappsrc.h>
#define GST_USE_UNSTABLE_API
#include <gst/webrtc/webrtc.h>
#include "rtc/matrix-rtc-media-private.h"
#include <string.h>

#define ME "@alice:example.org:ALICE"

static GBytes *
key_bytes(
	guint8 seed,
	gsize  len
){
	guint8 key[32];
	gsize i;

	for (i = 0; i < len; i++)
		key[i] = (guint8)(seed + i);
	return g_bytes_new(key, len);
}

static MatrixRtcKeyring *
keyring_with(
	const gchar *identity,
	guint        index,
	guint8       seed
){
	MatrixRtcKeyring *ring;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;

	ring = matrix_rtc_keyring_new();
	key = key_bytes(seed, 32);
	g_assert_true(matrix_rtc_keyring_set_key(ring, identity, index, key, &error));
	g_assert_no_error(error);
	matrix_rtc_keyring_set_send_index(ring, identity, index);
	return ring;
}

/* ── Keyring ─────────────────────────────────────────────────────────── */

static void
test_keyring(void)
{
	g_autoptr(MatrixRtcKeyring) ring = NULL;
	g_autoptr(GBytes) good = NULL;
	g_autoptr(GBytes) bad = NULL;
	g_autoptr(GError) error = NULL;
	guint8 derived[MATRIX_RTC_FRAME_KEY_LEN];
	static const guint8 expected[16] = { 0x6d, 0x0d, 0xd7, 0xb3, 0xd6, 0xf4, 0xef, 0xde,
	                                     0x47, 0xab, 0x9a, 0x9e, 0x15, 0xab, 0xde, 0x76 };

	ring = matrix_rtc_keyring_new();
	g_assert_cmpint(matrix_rtc_keyring_get_latest_index(ring, ME), ==, -1);
	g_assert_cmpint(matrix_rtc_keyring_get_send_index(ring, ME), ==, -1);

	/* HKDF-SHA-256(key, "LKFrameEncryptionKey", 128 zero bytes) -> 16 bytes. */
	good = key_bytes(0, 32);
	g_assert_true(matrix_rtc_keyring_set_key(ring, ME, 0, good, &error));
	g_assert_true(matrix_rtc_keyring_copy_frame_key_internal(ring, ME, 0, derived));
	g_assert_cmpmem(derived, 16, expected, 16);
	g_assert_true(matrix_rtc_keyring_has_key(ring, ME, 0));
	g_assert_false(matrix_rtc_keyring_has_key(ring, ME, 1));
	g_assert_cmpint(matrix_rtc_keyring_get_latest_index(ring, ME), ==, 0);

	/* Wrong lengths and indices are refused. */
	bad = key_bytes(0, 20);
	g_assert_false(matrix_rtc_keyring_set_key(ring, ME, 1, bad, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);
	g_assert_false(matrix_rtc_keyring_set_key(ring, ME, 256, good, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);
	g_assert_false(matrix_rtc_keyring_has_key(ring, ME, 999));

	/* 16-byte (legacy) keys are fine; the last slot works. */
	g_clear_pointer(&bad, g_bytes_unref);
	bad = key_bytes(9, 16);
	g_assert_true(matrix_rtc_keyring_set_key(ring, ME, 255, bad, &error));
	g_assert_cmpint(matrix_rtc_keyring_get_latest_index(ring, ME), ==, 255);

	matrix_rtc_keyring_remove_participant(ring, ME);
	g_assert_false(matrix_rtc_keyring_has_key(ring, ME, 0));
	matrix_secure_wipe(derived, sizeof derived);
}

/* ── Frame crypto ────────────────────────────────────────────────────── */

static void
check_round_trip(
	MatrixRtcMediaKind  kind,
	const guint8       *frame,
	gsize               len,
	gsize               clear
){
	g_autoptr(MatrixRtcKeyring) ring = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) enc = NULL;
	g_autoptr(GBytes) dec = NULL;
	g_autoptr(GError) error = NULL;
	const guint8 *data;
	gsize enc_len;
	guint index;

	ring = keyring_with(ME, 3, 0x40);
	plain = g_bytes_new(frame, len);
	enc = matrix_rtc_frame_encrypt(ring, ME, kind, 0x11223344, 90000, plain, &error);
	g_assert_no_error(error);
	data = g_bytes_get_data(enc, &enc_len);
	g_assert_cmpuint(enc_len, ==, len + MATRIX_RTC_FRAME_OVERHEAD);
	/* Header in clear; trailer = IV length, key index; IV starts with SSRC. */
	g_assert_cmpmem(data, clear, frame, clear);
	g_assert_cmpuint(data[enc_len - 2], ==, 12);
	g_assert_cmpuint(data[enc_len - 1], ==, 3);
	g_assert_cmpuint(data[enc_len - 14], ==, 0x11);
	g_assert_cmpuint(data[enc_len - 11], ==, 0x44);
	if (len > clear + 4)
		g_assert_true(memcmp(data + clear, frame + clear, len - clear) != 0);
	dec = matrix_rtc_frame_decrypt(ring, ME, kind, enc, &index, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(index, ==, 3);
	g_assert_cmpmem(g_bytes_get_data(dec, NULL), g_bytes_get_size(dec), frame, len);
}

static void
test_frame_round_trip(void)
{
	guint8 opus[60];
	guint8 vp8_key[400];
	guint8 vp8_delta[200];
	guint i;

	for (i = 0; i < sizeof opus; i++)
		opus[i] = (guint8)(i * 7);
	for (i = 0; i < sizeof vp8_key; i++)
		vp8_key[i] = (guint8)(i * 13 + 1);
	vp8_key[0] = 0x10;       /* P bit clear: key frame -> 10 clear bytes */
	for (i = 0; i < sizeof vp8_delta; i++)
		vp8_delta[i] = (guint8)(i * 5 + 2);
	vp8_delta[0] = 0x31;     /* P bit set: delta frame -> 3 clear bytes */
	g_assert_cmpuint(matrix_rtc_frame_unencrypted_bytes(MATRIX_RTC_MEDIA_KIND_AUDIO, opus, sizeof opus), ==, 1);
	g_assert_cmpuint(matrix_rtc_frame_unencrypted_bytes(MATRIX_RTC_MEDIA_KIND_VIDEO, vp8_key, sizeof vp8_key), ==, 10);
	g_assert_cmpuint(matrix_rtc_frame_unencrypted_bytes(MATRIX_RTC_MEDIA_KIND_VIDEO, vp8_delta, sizeof vp8_delta), ==,
	                 3);
	check_round_trip(MATRIX_RTC_MEDIA_KIND_AUDIO, opus, sizeof opus, 1);
	check_round_trip(MATRIX_RTC_MEDIA_KIND_VIDEO, vp8_key, sizeof vp8_key, 10);
	check_round_trip(MATRIX_RTC_MEDIA_KIND_VIDEO, vp8_delta, sizeof vp8_delta, 3);
	/* Frames shorter than their header: all clear, still authenticated. */
	check_round_trip(MATRIX_RTC_MEDIA_KIND_VIDEO, vp8_key, 4, 4);
	check_round_trip(MATRIX_RTC_MEDIA_KIND_AUDIO, opus, 1, 1);
}

/* An independent vector: AES-128-GCM with the HKDF key of bytes 0..31,
 * IV 00..0b, AAD = the Opus TOC byte, key index 7. */
static void
test_frame_vector(void)
{
	static const guint8 frame[] = {
		0xfc, 0x9a, 0x3c, 0x78, 0x0f, 0x73, 0x0f, 0xb9, 0xf5, 0xa7, 0x63, 0x77, 0xc0, 0x19, 0x2d, 0xaa,
		0x4d, 0xd3, 0x22, 0xd5, 0x3e, 0x73, 0x0c, 0x2c, 0x31, 0x78, 0x2c, 0x2a, 0x3b, 0xc5, 0xca, 0x69,
		0x6b, 0xe7, 0x27, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x07
	};
	g_autoptr(MatrixRtcKeyring) ring = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) enc = NULL;
	g_autoptr(GBytes) dec = NULL;
	g_autoptr(GError) error = NULL;
	guint index;

	ring = matrix_rtc_keyring_new();
	key = key_bytes(0, 32);
	g_assert_true(matrix_rtc_keyring_set_key(ring, "peer", 7, key, NULL));
	enc = g_bytes_new_static(frame, sizeof frame);
	dec = matrix_rtc_frame_decrypt(ring, "peer", MATRIX_RTC_MEDIA_KIND_AUDIO, enc, &index, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(index, ==, 7);
	g_assert_cmpmem(g_bytes_get_data(dec, NULL), g_bytes_get_size(dec), "\xfcopus-payload-bytes", 19);
}

static void
test_frame_tamper(void)
{
	g_autoptr(MatrixRtcKeyring) ring = NULL;
	g_autoptr(MatrixRtcKeyring) other = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) enc = NULL;
	g_autoptr(GError) error = NULL;
	guint8 frame[100];
	const guint8 *data;
	gsize len;
	gsize i;

	for (i = 0; i < sizeof frame; i++)
		frame[i] = (guint8)i;
	frame[0] = 0x10;
	ring = keyring_with(ME, 0, 1);
	plain = g_bytes_new(frame, sizeof frame);
	enc = matrix_rtc_frame_encrypt(ring, ME, MATRIX_RTC_MEDIA_KIND_VIDEO, 1, 2, plain, &error);
	g_assert_no_error(error);
	data = g_bytes_get_data(enc, &len);

	/* Flip one bit anywhere but the trailer's index byte: refused
	 * (header = AAD, body, tag and IV are all authenticated). */
	for (i = 0; i < len - 2; i++)
	{
		g_autofree guint8 *copy = NULL;
		g_autoptr(GBytes) bad = NULL;
		g_autoptr(GBytes) out = NULL;
		g_autoptr(GError) local_error = NULL;

		copy = g_memdup2(data, len);
		copy[i] ^= 0x04;
		bad = g_bytes_new(copy, len);
		out = matrix_rtc_frame_decrypt(ring, ME, MATRIX_RTC_MEDIA_KIND_VIDEO, bad, NULL, &local_error);
		g_assert_null(out);
		g_assert_nonnull(local_error);
	}

	/* A wrong key, an absent index, a bad IV length, truncation. */
	other = keyring_with(ME, 0, 2);
	{
		g_autoptr(GBytes) out = NULL;

		out = matrix_rtc_frame_decrypt(other, ME, MATRIX_RTC_MEDIA_KIND_VIDEO, enc, NULL, &error);
		g_assert_null(out);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
		g_clear_error(&error);
		out = matrix_rtc_frame_decrypt(ring, "someone-else", MATRIX_RTC_MEDIA_KIND_VIDEO, enc, NULL, &error);
		g_assert_null(out);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
		g_clear_error(&error);
	}
	{
		g_autofree guint8 *copy = NULL;
		g_autoptr(GBytes) bad = NULL;
		g_autoptr(GBytes) out = NULL;

		copy = g_memdup2(data, len);
		copy[len - 1] = 9;   /* key index without a key */
		bad = g_bytes_new(copy, len);
		out = matrix_rtc_frame_decrypt(ring, ME, MATRIX_RTC_MEDIA_KIND_VIDEO, bad, NULL, &error);
		g_assert_null(out);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
		g_clear_error(&error);
		g_clear_pointer(&bad, g_bytes_unref);
		copy[len - 1] = 0;
		copy[len - 2] = 16;  /* IV length other than 12 */
		bad = g_bytes_new(copy, len);
		out = matrix_rtc_frame_decrypt(ring, ME, MATRIX_RTC_MEDIA_KIND_VIDEO, bad, NULL, &error);
		g_assert_null(out);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
		g_clear_error(&error);
	}
	for (i = 0; i < MATRIX_RTC_FRAME_OVERHEAD; i++)
	{
		g_autoptr(GBytes) bad = NULL;
		g_autoptr(GBytes) out = NULL;
		g_autoptr(GError) local_error = NULL;

		bad = g_bytes_new(data + len - i, i);
		out = matrix_rtc_frame_decrypt(ring, ME, MATRIX_RTC_MEDIA_KIND_VIDEO, bad, NULL, &local_error);
		g_assert_null(out);
		g_assert_nonnull(local_error);
	}

	/* No send key selected: nothing is encrypted (never sent clear). */
	{
		g_autoptr(MatrixRtcKeyring) empty = NULL;
		g_autoptr(GBytes) out = NULL;

		empty = matrix_rtc_keyring_new();
		out = matrix_rtc_frame_encrypt(empty, ME, MATRIX_RTC_MEDIA_KIND_AUDIO, 1, 1, plain, &error);
		g_assert_null(out);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
		g_clear_error(&error);
	}
}

/* The IV of every frame is unique under one key (the counter). */
static void
test_frame_iv_unique(void)
{
	g_autoptr(MatrixRtcKeyring) ring = NULL;
	g_autoptr(GHashTable) seen = NULL;
	g_autoptr(GBytes) plain = NULL;
	guint i;

	ring = keyring_with(ME, 0, 3);
	seen = g_hash_table_new_full(g_bytes_hash, g_bytes_equal, (GDestroyNotify)g_bytes_unref, NULL);
	plain = g_bytes_new("\x01\x02\x03\x04", 4);
	for (i = 0; i < 2000; i++)
	{
		g_autoptr(GBytes) enc = NULL;
		const guint8 *data;
		gsize len;

		/* Same SSRC and timestamp every time: only the counter differs. */
		enc = matrix_rtc_frame_encrypt(ring, ME, MATRIX_RTC_MEDIA_KIND_AUDIO, 5, 5, plain, NULL);
		data = g_bytes_get_data(enc, &len);
		g_assert_true(g_hash_table_add(seen, g_bytes_new(data + len - 14, 12)));
	}
}

/* ── GStreamer pipelines ─────────────────────────────────────────────── */

static gboolean
have_elements(
	const gchar * const *names
){
	guint i;

	for (i = 0; names[i] != NULL; i++)
	{
		GstElementFactory *factory;

		factory = gst_element_factory_find(names[i]);
		if (factory == NULL)
			return FALSE;
		gst_object_unref(factory);
	}
	return TRUE;
}

/* Runs @description to EOS; returns the decoded buffers that reached the
 * appsink "out", and the decryptor's dropped count. */
static guint
run_pipeline(
	const gchar      *description,
	MatrixRtcKeyring *send_ring,
	MatrixRtcKeyring *recv_ring,
	MatrixRtcMediaKind kind,
	guint            *dropped,
	guint            *encrypted
){
	g_autoptr(GError) error = NULL;
	GstElement *pipeline;
	GstElement *enc;
	GstElement *dec;
	GstElement *sink;
	GstBus *bus;
	GstMessage *msg;
	guint frames;

	pipeline = gst_parse_launch(description, &error);
	g_assert_no_error(error);
	enc = gst_bin_get_by_name(GST_BIN(pipeline), "enc");
	dec = gst_bin_get_by_name(GST_BIN(pipeline), "dec");
	sink = gst_bin_get_by_name(GST_BIN(pipeline), "out");
	g_object_set(enc, "keyring", send_ring, "identity", ME, "media-kind", kind, NULL);
	g_object_set(dec, "keyring", recv_ring, "identity", ME, "media-kind", kind, NULL);
	g_assert_cmpint(gst_element_set_state(pipeline, GST_STATE_PLAYING), !=, GST_STATE_CHANGE_FAILURE);
	frames = 0;
	for (;;)
	{
		GstSample *sample;

		sample = gst_app_sink_try_pull_sample(GST_APP_SINK(sink), 5 * GST_SECOND);
		if (sample == NULL)
			break;
		frames++;
		gst_sample_unref(sample);
	}
	bus = gst_element_get_bus(pipeline);
	msg = gst_bus_pop_filtered(bus, GST_MESSAGE_ERROR);
	if (msg != NULL)
	{
		GError *gerror;

		gst_message_parse_error(msg, &gerror, NULL);
		g_test_message("pipeline error: %s", gerror->message);
		g_error_free(gerror);
		gst_message_unref(msg);
	}
	gst_object_unref(bus);
	g_object_get(dec, "dropped", dropped, NULL);
	g_object_get(enc, "processed", encrypted, NULL);
	gst_element_set_state(pipeline, GST_STATE_NULL);
	gst_object_unref(enc);
	gst_object_unref(dec);
	gst_object_unref(sink);
	gst_object_unref(pipeline);
	return frames;
}

static void
test_pipeline(
	gconstpointer data
){
	static const gchar * const audio_elements[] = {
		"audiotestsrc", "opusenc", "rtpopuspay", "rtpopusdepay", "opusdec", "appsink", NULL };
	static const gchar * const video_elements[] = {
		"videotestsrc", "vp8enc", "rtpvp8pay", "rtpvp8depay", "vp8dec", "appsink", NULL };
	g_autoptr(MatrixRtcKeyring) send_ring = NULL;
	g_autoptr(MatrixRtcKeyring) recv_ring = NULL;
	g_autoptr(MatrixRtcKeyring) wrong_ring = NULL;
	gboolean video;
	const gchar *description;
	guint frames;
	guint dropped;
	guint encrypted;

	video = GPOINTER_TO_UINT(data);
	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(video ? video_elements : audio_elements))
	{
		g_test_skip("the opus/vpx GStreamer plugins are not installed");
		return;
	}
	description = video
		? "videotestsrc num-buffers=30 ! video/x-raw,width=160,height=120,framerate=30/1 ! vp8enc deadline=1 "
		  "keyframe-max-dist=10 ! matrixrtcencrypt name=enc ! matrixrtcvp8pay mtu=400 ! rtpvp8depay ! "
		  "matrixrtcdecrypt name=dec ! vp8dec ! appsink name=out sync=false"
		: "audiotestsrc num-buffers=50 samplesperbuffer=960 ! audio/x-raw,rate=48000,channels=1 ! opusenc ! "
		  "matrixrtcencrypt name=enc ! rtpopuspay ! rtpopusdepay ! matrixrtcdecrypt name=dec ! opusdec ! "
		  "appsink name=out sync=false";
	send_ring = keyring_with(ME, 1, 0x20);
	recv_ring = keyring_with(ME, 1, 0x20);

	/* Same key: media flows (every frame encrypted, none dropped). */
	frames = run_pipeline(description, send_ring, recv_ring,
	                      video ? MATRIX_RTC_MEDIA_KIND_VIDEO : MATRIX_RTC_MEDIA_KIND_AUDIO, &dropped, &encrypted);
	g_assert_cmpuint(frames, >, video ? 20 : 30);
	g_assert_cmpuint(dropped, ==, 0);
	g_assert_cmpuint(encrypted, >, 0);

	/* Another key: the decryptor lets nothing through. */
	wrong_ring = keyring_with(ME, 1, 0x21);
	frames = run_pipeline(description, send_ring, wrong_ring,
	                      video ? MATRIX_RTC_MEDIA_KIND_VIDEO : MATRIX_RTC_MEDIA_KIND_AUDIO, &dropped, &encrypted);
	g_assert_cmpuint(frames, ==, 0);
	g_assert_cmpuint(dropped, >, 0);
}

/* The element made by @factory inside @bin (no reference), or NULL. */
static GstElement *
find_by_factory(
	GstBin      *bin,
	const gchar *factory
){
	GstIterator *it;
	GValue item = G_VALUE_INIT;
	GstElement *found;

	found = NULL;
	it = gst_bin_iterate_recurse(bin);
	while (found == NULL && gst_iterator_next(it, &item) == GST_ITERATOR_OK)
	{
		GstElement *e;
		GstElementFactory *f;

		e = g_value_get_object(&item);
		f = gst_element_get_factory(e);
		if (f != NULL && g_strcmp0(gst_plugin_feature_get_name(GST_PLUGIN_FEATURE(f)), factory) == 0)
			found = e;
		g_value_reset(&item);
	}
	g_value_unset(&item);
	gst_iterator_free(it);
	return found;
}

/*
 * Runs a screen share send bin over a test pattern of @width x @height at
 * 30 fps: send bin -> rtpvp8depay -> matrixrtcdecrypt -> vp8dec -> RGBA
 * appsink.  Returns the frames decoded; out_w and out_h get the size of
 * the last one.
 */
static guint
run_screen_share(
	guint             width,
	guint             height,
	MatrixRtcKeyring *send_ring,
	MatrixRtcKeyring *recv_ring,
	guint            *out_w,
	guint            *out_h,
	guint            *dropped,
	guint            *encrypted
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *description = NULL;
	GstElement *source;
	GstElement *send;
	GstElement *pipeline;
	GstElement *receive;
	GstElement *sink;
	GstElement *dec;
	GstElement *enc;
	GstPad *src;
	GstPad *sinkpad;
	guint frames;

	/* the caller-supplied source may itself be a bin */
	description = g_strdup_printf("videotestsrc num-buffers=20 pattern=smpte ! capsfilter "
	                              "caps=video/x-raw,width=%u,height=%u,framerate=30/1", width, height);
	source = gst_parse_bin_from_description(description, TRUE, &error);
	g_assert_no_error(error);
	send = matrix_rtc_media_make_send_bin(send_ring, ME, TRUE, MATRIX_RTC_MEDIA_KIND_VIDEO,
	                                      MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE, source, &error);
	g_assert_no_error(error);
	g_assert_nonnull(send);
	/* the camera's encryptor and the encrypted VP8 payloader, plus the
	 * scaling and rate limiting of a screen share */
	enc = find_by_factory(GST_BIN(send), "matrixrtcencrypt");
	g_assert_nonnull(enc);
	g_assert_nonnull(find_by_factory(GST_BIN(send), "matrixrtcvp8pay"));
	g_assert_nonnull(find_by_factory(GST_BIN(send), "videorate"));
	receive = gst_parse_bin_from_description("rtpvp8depay ! matrixrtcdecrypt name=dec ! vp8dec ! videoconvert ! "
	                                         "video/x-raw,format=RGBA ! appsink name=out sync=false", TRUE, &error);
	g_assert_no_error(error);
	pipeline = gst_pipeline_new(NULL);
	gst_bin_add_many(GST_BIN(pipeline), send, receive, NULL);
	src = gst_element_get_static_pad(send, "src");
	sinkpad = gst_element_get_static_pad(receive, "sink");
	g_assert_cmpint(gst_pad_link(src, sinkpad), ==, GST_PAD_LINK_OK);
	gst_object_unref(src);
	gst_object_unref(sinkpad);
	dec = gst_bin_get_by_name(GST_BIN(receive), "dec");
	sink = gst_bin_get_by_name(GST_BIN(receive), "out");
	g_object_set(dec, "keyring", recv_ring, "identity", ME, "media-kind", MATRIX_RTC_MEDIA_KIND_VIDEO, NULL);
	g_assert_cmpint(gst_element_set_state(pipeline, GST_STATE_PLAYING), !=, GST_STATE_CHANGE_FAILURE);
	frames = 0;
	*out_w = *out_h = 0;
	for (;;)
	{
		GstSample *sample;
		GstStructure *st;

		sample = gst_app_sink_try_pull_sample(GST_APP_SINK(sink), 5 * GST_SECOND);
		if (sample == NULL)
			break;
		st = gst_caps_get_structure(gst_sample_get_caps(sample), 0);
		g_assert_true(gst_structure_get_int(st, "width", (gint *)out_w));
		g_assert_true(gst_structure_get_int(st, "height", (gint *)out_h));
		frames++;
		gst_sample_unref(sample);
	}
	g_object_get(dec, "dropped", dropped, NULL);
	g_object_get(enc, "processed", encrypted, NULL);
	gst_element_set_state(pipeline, GST_STATE_NULL);
	gst_object_unref(dec);
	gst_object_unref(sink);
	gst_object_unref(pipeline);
	return frames;
}

/* A live 160x120 test pattern (@pattern: "red", "blue", ...) for a camera. */
static GstElement *
camera_pattern(
	const gchar *pattern
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *description = NULL;
	GstElement *source;

	description = g_strdup_printf("videotestsrc is-live=true pattern=%s ! capsfilter "
	                              "caps=video/x-raw,width=160,height=120,framerate=30/1", pattern);
	source = gst_parse_bin_from_description(description, TRUE, &error);
	g_assert_no_error(error);
	return source;
}

/*
 * Pulls decoded RGBA frames until the centre pixel is mostly @channel
 * (0 red, 2 blue), for at most 5 s.  Returns whether it was.
 */
static gboolean
wait_for_colour(
	GstElement *sink,
	guint       channel
){
	gint64 deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;

	while (g_get_monotonic_time() < deadline)
	{
		GstSample *sample;
		GstBuffer *buffer;
		GstMapInfo map;
		GstStructure *st;
		gint w = 0;
		gint h = 0;
		gboolean hit = FALSE;

		sample = gst_app_sink_try_pull_sample(GST_APP_SINK(sink), GST_SECOND);
		if (sample == NULL)
			continue;
		st = gst_caps_get_structure(gst_sample_get_caps(sample), 0);
		gst_structure_get_int(st, "width", &w);
		gst_structure_get_int(st, "height", &h);
		buffer = gst_sample_get_buffer(sample);
		if (w > 0 && h > 0 && gst_buffer_map(buffer, &map, GST_MAP_READ))
		{
			gsize at = ((gsize)(h / 2) * (gsize)w + (gsize)(w / 2)) * 4;

			if (at + 3 < map.size)
				hit = map.data[at + channel] > 180 && map.data[at + (2 - channel)] < 80;
			gst_buffer_unmap(buffer, &map);
		}
		gst_sample_unref(sample);
		if (hit)
			return TRUE;
	}
	return FALSE;
}

/*
 * Switching a running camera: a playing, encrypted send bin decodes red;
 * its source is swapped for a blue one; frames keep coming, now blue,
 * through the same encoder, encryptor and key.  A bin that is not a send
 * bin is refused.
 */
static void
test_swap_source(void)
{
	static const gchar * const elements[] = {
		"videotestsrc", "vp8enc", "rtpvp8depay", "vp8dec", "appsink", NULL };
	g_autoptr(MatrixRtcKeyring) send_ring = NULL;
	g_autoptr(MatrixRtcKeyring) recv_ring = NULL;
	g_autoptr(GError) error = NULL;
	GstElement *send;
	GstElement *receive;
	GstElement *pipeline;
	GstElement *dec;
	GstElement *sink;
	GstPad *src;
	GstPad *sinkpad;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(elements))
	{
		g_test_skip("the vpx/videotestsrc GStreamer plugins are not installed");
		return;
	}
	send_ring = keyring_with(ME, 3, 0x50);
	recv_ring = keyring_with(ME, 3, 0x50);
	send = matrix_rtc_media_make_send_bin(send_ring, ME, TRUE, MATRIX_RTC_MEDIA_KIND_VIDEO,
	                                      MATRIX_RTC_TRACK_SOURCE_CAMERA, camera_pattern("red"), &error);
	g_assert_no_error(error);
	receive = gst_parse_bin_from_description("rtpvp8depay ! matrixrtcdecrypt name=dec ! vp8dec ! videoconvert ! "
	                                         "video/x-raw,format=RGBA ! appsink name=out sync=false max-buffers=2 "
	                                         "drop=true", TRUE, &error);
	g_assert_no_error(error);
	pipeline = gst_pipeline_new(NULL);
	gst_bin_add_many(GST_BIN(pipeline), send, receive, NULL);
	src = gst_element_get_static_pad(send, "src");
	sinkpad = gst_element_get_static_pad(receive, "sink");
	g_assert_cmpint(gst_pad_link(src, sinkpad), ==, GST_PAD_LINK_OK);
	gst_object_unref(src);
	gst_object_unref(sinkpad);
	dec = gst_bin_get_by_name(GST_BIN(receive), "dec");
	sink = gst_bin_get_by_name(GST_BIN(receive), "out");
	g_object_set(dec, "keyring", recv_ring, "identity", ME, "media-kind", MATRIX_RTC_MEDIA_KIND_VIDEO, NULL);
	g_assert_cmpint(gst_element_set_state(pipeline, GST_STATE_PLAYING), !=, GST_STATE_CHANGE_FAILURE);

	g_assert_true(wait_for_colour(sink, 0));
	g_assert_true(matrix_rtc_media_swap_source(NULL, send, MATRIX_RTC_MEDIA_KIND_VIDEO, camera_pattern("blue"),
	                                           &error));
	g_assert_no_error(error);
	g_assert_true(wait_for_colour(sink, 2));

	/* not a send bin: refused, nothing changes */
	{
		GstElement *bin = gst_bin_new(NULL);

		gst_object_ref_sink(bin);
		g_assert_false(matrix_rtc_media_swap_source(NULL, bin, MATRIX_RTC_MEDIA_KIND_VIDEO, camera_pattern("red"),
		                                            &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		gst_object_unref(bin);
	}
	gst_element_set_state(pipeline, GST_STATE_NULL);
	gst_object_unref(dec);
	gst_object_unref(sink);
	gst_object_unref(pipeline);
}

/* ── Sound and pictures a program makes ──────────────────────────────── */

#define PROGRAM_RATE  (24000)
#define PROGRAM_BLOCK (PROGRAM_RATE / 50)   /* 20 ms */

/* What a program has to say and has not said yet: 16-bit mono samples. */
typedef struct
{
	GMutex  lock;
	GArray *samples;
} Speech;

/* Each block of the silent live source leaves with the next 20 ms of the
 * speech in it, if there is any (docs/rtc/index.org, "Media from a
 * program"). */
static GstPadProbeReturn
fill_with_speech(
	GstPad          *pad,
	GstPadProbeInfo *info,
	gpointer         user_data
){
	Speech *speech;
	GstBuffer *buffer;
	GstMapInfo map;
	gsize n;

	(void)pad;
	speech = user_data;
	buffer = gst_buffer_make_writable(GST_PAD_PROBE_INFO_BUFFER(info));
	GST_PAD_PROBE_INFO_DATA(info) = buffer;
	g_mutex_lock(&speech->lock);
	if (speech->samples->len > 0 && gst_buffer_map(buffer, &map, GST_MAP_WRITE))
	{
		n = MIN(map.size / sizeof(gint16), speech->samples->len);
		memcpy(map.data, speech->samples->data, n * sizeof(gint16));
		g_array_remove_range(speech->samples, 0, (guint)n);
		gst_buffer_unmap(buffer, &map);
		GST_BUFFER_FLAG_UNSET(buffer, GST_BUFFER_FLAG_GAP);
	}
	g_mutex_unlock(&speech->lock);
	return GST_PAD_PROBE_OK;
}

/* Half a second of a loud square wave, all at once, as a speech service
 * hands it over. */
static void
say(
	Speech *speech
){
	guint i;

	g_mutex_lock(&speech->lock);
	for (i = 0; i < PROGRAM_RATE / 2; i++)
	{
		gint16 sample;

		sample = (i / 30) % 2 == 0 ? 12000 : -12000;
		g_array_append_val(speech->samples, sample);
	}
	g_mutex_unlock(&speech->lock);
}

/* Pulls 20 ms blocks until @loud (or quiet) ones made @ms in a row, for at
 * most 5 s; whether they did. */
static gboolean
hear(
	GstElement *sink,
	gboolean    loud,
	guint       ms
){
	gint64 deadline;
	guint heard;

	heard = 0;
	deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
	while (heard < ms && g_get_monotonic_time() < deadline)
	{
		GstSample *sample;
		GstMapInfo map;
		const gint16 *pcm;
		guint64 sum;
		gsize n;
		gsize i;

		sample = gst_app_sink_try_pull_sample(GST_APP_SINK(sink), GST_SECOND);
		if (sample == NULL)
			continue;
		if (gst_buffer_map(gst_sample_get_buffer(sample), &map, GST_MAP_READ))
		{
			pcm = (const gint16 *)map.data;
			n = map.size / sizeof(gint16);
			sum = 0;
			for (i = 0; i < n; i++)
				sum += (guint64)ABS((gint)pcm[i]);
			if (n > 0 && (sum / n > 4000) == loud)
				heard += (guint)(n * 1000 / 16000);
			else
				heard = 0;
			gst_buffer_unmap(gst_sample_get_buffer(sample), &map);
		}
		gst_sample_unref(sample);
	}
	return heard >= ms;
}

/* @send ! @description, playing; returns the pipeline and its "out". */
static GstElement *
play_through(
	GstElement          *send,
	const gchar         *description,
	MatrixRtcKeyring    *ring,
	MatrixRtcMediaKind   kind,
	GstElement         **sink
){
	g_autoptr(GError) error = NULL;
	GstElement *pipeline;
	GstElement *receive;
	GstElement *dec;
	GstPad *src;
	GstPad *sinkpad;

	receive = gst_parse_bin_from_description(description, TRUE, &error);
	g_assert_no_error(error);
	pipeline = gst_pipeline_new(NULL);
	gst_bin_add_many(GST_BIN(pipeline), send, receive, NULL);
	src = gst_element_get_static_pad(send, "src");
	sinkpad = gst_element_get_static_pad(receive, "sink");
	g_assert_cmpint(gst_pad_link(src, sinkpad), ==, GST_PAD_LINK_OK);
	gst_object_unref(src);
	gst_object_unref(sinkpad);
	dec = gst_bin_get_by_name(GST_BIN(receive), "dec");
	g_object_set(dec, "keyring", ring, "identity", ME, "media-kind", kind, NULL);
	gst_object_unref(dec);
	*sink = gst_bin_get_by_name(GST_BIN(receive), "out");
	g_assert_cmpint(gst_element_set_state(pipeline, GST_STATE_PLAYING), !=, GST_STATE_CHANGE_FAILURE);
	return pipeline;
}

/*
 * A microphone that is a program: silence keeps flowing while it has
 * nothing to say, speech handed over in one piece is heard at its own
 * pace, and a second sentence after a pause is heard too.  The far side
 * takes it as 16 kHz mono, as speech recognition wants it.
 */
static void
test_program_audio(void)
{
	static const gchar * const elements[] = {
		"audiotestsrc", "opusenc", "rtpopuspay", "rtpopusdepay", "opusdec", "appsink", NULL };
	g_autoptr(MatrixRtcKeyring) send_ring = NULL;
	g_autoptr(MatrixRtcKeyring) recv_ring = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *description = NULL;
	GstElement *source;
	GstElement *send;
	GstElement *pipeline;
	GstElement *sink;
	GstPad *pad;
	Speech speech;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(elements))
	{
		g_test_skip("the opus/audiotestsrc GStreamer plugins are not installed");
		return;
	}
	g_mutex_init(&speech.lock);
	speech.samples = g_array_new(FALSE, FALSE, sizeof(gint16));
	send_ring = keyring_with(ME, 3, 0x50);
	recv_ring = keyring_with(ME, 3, 0x50);
	description = g_strdup_printf("audiotestsrc is-live=true wave=silence samplesperbuffer=%d ! "
	                              "capsfilter caps=audio/x-raw,format=S16LE,rate=%d,channels=1", PROGRAM_BLOCK, PROGRAM_RATE);
	source = gst_parse_bin_from_description(description, TRUE, &error);
	g_assert_no_error(error);
	pad = gst_element_get_static_pad(source, "src");
	gst_pad_add_probe(pad, GST_PAD_PROBE_TYPE_BUFFER, fill_with_speech, &speech, NULL);
	gst_object_unref(pad);
	send = matrix_rtc_media_make_send_bin(send_ring, ME, TRUE, MATRIX_RTC_MEDIA_KIND_AUDIO,
	                                      MATRIX_RTC_TRACK_SOURCE_MICROPHONE, source, &error);
	g_assert_no_error(error);
	pipeline = play_through(send, "rtpopusdepay ! matrixrtcdecrypt name=dec ! opusdec ! audioconvert ! "
	                        "audioresample ! audio/x-raw,format=S16LE,rate=16000,channels=1 ! "
	                        "appsink name=out sync=false", recv_ring, MATRIX_RTC_MEDIA_KIND_AUDIO, &sink);

	g_assert_true(hear(sink, FALSE, 100));
	say(&speech);
	g_assert_true(hear(sink, TRUE, 400));
	g_assert_true(hear(sink, FALSE, 200));
	say(&speech);
	g_assert_true(hear(sink, TRUE, 400));
	g_assert_true(hear(sink, FALSE, 100));

	gst_element_set_state(pipeline, GST_STATE_NULL);
	gst_object_unref(sink);
	gst_object_unref(pipeline);
	g_array_unref(speech.samples);
	g_mutex_clear(&speech.lock);
}

/* One frame of a single colour, pushed when the program has one. */
static void
show(
	GstElement *source,
	guint8      red,
	guint8      blue
){
	GstBuffer *buffer;
	GstMapInfo map;
	gsize i;

	buffer = gst_buffer_new_allocate(NULL, 160 * 120 * 4, NULL);
	g_assert_true(gst_buffer_map(buffer, &map, GST_MAP_WRITE));
	for (i = 0; i < map.size; i += 4)
	{
		map.data[i] = red;
		map.data[i + 1] = 0;
		map.data[i + 2] = blue;
		map.data[i + 3] = 255;
	}
	gst_buffer_unmap(buffer, &map);
	g_assert_cmpint(gst_app_src_push_buffer(GST_APP_SRC(source), buffer), ==, GST_FLOW_OK);
}

/* A camera that is a program, and a slow one: every picture arrives when
 * it is shown, not when the next one is, however long that takes. */
static void
test_program_video(void)
{
	static const gchar * const elements[] = {
		"appsrc", "vp8enc", "rtpvp8depay", "vp8dec", "appsink", NULL };
	g_autoptr(MatrixRtcKeyring) send_ring = NULL;
	g_autoptr(MatrixRtcKeyring) recv_ring = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GstCaps) caps = NULL;
	GstElement *source;
	GstElement *send;
	GstElement *pipeline;
	GstElement *sink;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(elements))
	{
		g_test_skip("the vpx/app GStreamer plugins are not installed");
		return;
	}
	send_ring = keyring_with(ME, 3, 0x50);
	recv_ring = keyring_with(ME, 3, 0x50);
	source = gst_element_factory_make("appsrc", NULL);
	caps = gst_caps_from_string("video/x-raw,format=RGBA,width=160,height=120,framerate=0/1");
	g_object_set(source, "caps", caps, "is-live", TRUE, "do-timestamp", TRUE, "format", GST_FORMAT_TIME, NULL);
	send = matrix_rtc_media_make_send_bin(send_ring, ME, TRUE, MATRIX_RTC_MEDIA_KIND_VIDEO,
	                                      MATRIX_RTC_TRACK_SOURCE_CAMERA, source, &error);
	g_assert_no_error(error);
	pipeline = play_through(send, "rtpvp8depay ! matrixrtcdecrypt name=dec ! vp8dec ! videoconvert ! "
	                        "video/x-raw,format=RGBA ! appsink name=out sync=false", recv_ring,
	                        MATRIX_RTC_MEDIA_KIND_VIDEO, &sink);
	show(source, 255, 0);
	g_assert_true(wait_for_colour(sink, 0));
	g_usleep(300000);
	show(source, 0, 255);
	g_assert_true(wait_for_colour(sink, 2));
	gst_element_set_state(pipeline, GST_STATE_NULL);
	gst_object_unref(sink);
	gst_object_unref(pipeline);
}

/* A screen share: scaled into 1920x1080 (aspect kept, never enlarged),
 * at most 15 frames per second, encrypted like the camera. */
static void
test_screen_share_pipeline(void)
{
	static const gchar * const elements[] = {
		"videotestsrc", "vp8enc", "rtpvp8depay", "vp8dec", "videorate", "videoscale", "appsink", NULL };
	g_autoptr(MatrixRtcKeyring) send_ring = NULL;
	g_autoptr(MatrixRtcKeyring) recv_ring = NULL;
	g_autoptr(MatrixRtcKeyring) wrong_ring = NULL;
	g_autoptr(GError) error = NULL;
	guint frames;
	guint width;
	guint height;
	guint dropped;
	guint encrypted;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(elements))
	{
		g_test_skip("the vpx/videotestsrc GStreamer plugins are not installed");
		return;
	}
	send_ring = keyring_with(ME, 2, 0x40);
	recv_ring = keyring_with(ME, 2, 0x40);

	/* 1440p in: 1080p out, encrypted, about half the frames (30 -> 15 fps). */
	frames = run_screen_share(2560, 1440, send_ring, recv_ring, &width, &height, &dropped, &encrypted);
	g_assert_cmpuint(frames, >=, 5);
	g_assert_cmpuint(frames, <=, 12);
	g_assert_cmpuint(width, ==, MATRIX_RTC_SCREEN_SHARE_MAX_WIDTH);
	g_assert_cmpuint(height, ==, MATRIX_RTC_SCREEN_SHARE_MAX_HEIGHT);
	g_assert_cmpuint(dropped, ==, 0);
	g_assert_cmpuint(encrypted, >, 0);

	/* A small window is sent as it is. */
	frames = run_screen_share(800, 600, send_ring, recv_ring, &width, &height, &dropped, &encrypted);
	g_assert_cmpuint(frames, >, 0);
	g_assert_cmpuint(width, ==, 800);
	g_assert_cmpuint(height, ==, 600);

	/* Another key: nothing decodes. */
	wrong_ring = keyring_with(ME, 2, 0x41);
	frames = run_screen_share(1280, 720, send_ring, wrong_ring, &width, &height, &dropped, &encrypted);
	g_assert_cmpuint(frames, ==, 0);
	g_assert_cmpuint(dropped, >, 0);

	/* A screen share needs a video source; an encrypted one a keyring. */
	g_assert_null(matrix_rtc_media_make_send_bin(send_ring, ME, TRUE, MATRIX_RTC_MEDIA_KIND_VIDEO,
	                                             MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_rtc_media_make_send_bin(send_ring, ME, TRUE, MATRIX_RTC_MEDIA_KIND_AUDIO,
	                                             MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE,
	                                             gst_element_factory_make("audiotestsrc", NULL), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_rtc_media_make_send_bin(NULL, ME, TRUE, MATRIX_RTC_MEDIA_KIND_VIDEO,
	                                             MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE,
	                                             gst_element_factory_make("videotestsrc", NULL), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* Counts upstream GstForceKeyUnit events reaching the source pad. */
static GstPadProbeReturn
count_keyframe_requests(
	GstPad          *pad,
	GstPadProbeInfo *info,
	gpointer         user_data
){
	GstEvent *event;

	(void)pad;
	event = GST_PAD_PROBE_INFO_EVENT(info);
	if (GST_EVENT_TYPE(event) == GST_EVENT_CUSTOM_UPSTREAM &&
	    gst_event_has_name(event, "GstForceKeyUnit"))
		g_atomic_int_inc((gint *)user_data);
	return GST_PAD_PROBE_OK;
}

/* Pushes one buffer holding @frame (transfer full) into @src. */
static void
push_frame(
	GstElement *src,
	GBytes     *frame
){
	GstBuffer *buffer;

	buffer = gst_buffer_new_wrapped_bytes(frame);   /* takes its own reference */
	g_bytes_unref(frame);
	g_assert_cmpint(gst_app_src_push_buffer(GST_APP_SRC(src), buffer), ==, GST_FLOW_OK);
}

/*
 * A video decryptor that drops frames (no media key yet) asks the sender
 * for a keyframe once it decrypts again, and only once: the dropped
 * frames may have held the keyframe, and a browser sends the next one
 * only when asked (the picture stayed frozen against Element Call).
 */
static void
test_decrypt_requests_keyframe(void)
{
	static const gchar * const needed[] = { "appsrc", "fakesink", NULL };
	g_autoptr(MatrixRtcKeyring) send_ring = NULL;
	g_autoptr(MatrixRtcKeyring) recv_ring = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	GstElement *pipeline;
	GstElement *src;
	GstElement *dec;
	GstPad *srcpad;
	guint8 delta[200];
	gint requests;
	guint i;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(needed))
	{
		g_test_skip("needs appsrc and fakesink");
		return;
	}
	for (i = 0; i < sizeof delta; i++)
		delta[i] = (guint8)(i * 5 + 3);
	delta[0] = 0x11;   /* P bit set: a delta frame */
	send_ring = keyring_with(ME, 0, 0x42);
	recv_ring = matrix_rtc_keyring_new();   /* the sender's key has not arrived */
	pipeline = gst_parse_launch("appsrc name=src format=time ! matrixrtcdecrypt name=dec ! fakesink sync=false",
	                            &error);
	g_assert_no_error(error);
	src = gst_bin_get_by_name(GST_BIN(pipeline), "src");
	dec = gst_bin_get_by_name(GST_BIN(pipeline), "dec");
	g_object_set(dec, "keyring", recv_ring, "identity", ME, "media-kind", MATRIX_RTC_MEDIA_KIND_VIDEO, NULL);
	requests = 0;
	srcpad = gst_element_get_static_pad(src, "src");
	gst_pad_add_probe(srcpad, GST_PAD_PROBE_TYPE_EVENT_UPSTREAM, count_keyframe_requests, &requests, NULL);
	gst_object_unref(srcpad);
	gst_element_set_state(pipeline, GST_STATE_PLAYING);

	/* two frames before the key: dropped, nothing asked yet */
	for (i = 0; i < 2; i++)
	{
		g_autoptr(GBytes) plain = g_bytes_new(delta, sizeof delta);

		push_frame(src, matrix_rtc_frame_encrypt(send_ring, ME, MATRIX_RTC_MEDIA_KIND_VIDEO, 1, i, plain, &error));
		g_assert_no_error(error);
	}
	/* (appsrc pushes from its own thread: wait until both were dropped) */
	for (i = 0; i < 500; i++)
	{
		gint dropped;

		g_object_get(dec, "dropped", &dropped, NULL);
		if (dropped == 2)
			break;
		g_usleep(10 * 1000);
	}
	g_assert_cmpint(g_atomic_int_get(&requests), ==, 0);
	/* the key arrives; the next frames decrypt: one keyframe request */
	key = key_bytes(0x42, 32);
	g_assert_true(matrix_rtc_keyring_set_key(recv_ring, ME, 0, key, &error));
	g_assert_no_error(error);
	for (i = 2; i < 5; i++)
	{
		g_autoptr(GBytes) plain = g_bytes_new(delta, sizeof delta);

		push_frame(src, matrix_rtc_frame_encrypt(send_ring, ME, MATRIX_RTC_MEDIA_KIND_VIDEO, 1, i, plain, &error));
		g_assert_no_error(error);
	}
	for (i = 0; i < 200 && g_atomic_int_get(&requests) == 0; i++)
		g_usleep(10 * 1000);
	g_usleep(100 * 1000);
	{
		gint processed;
		gint dropped;

		g_object_get(dec, "processed", &processed, "dropped", &dropped, NULL);
		g_assert_cmpint(dropped, ==, 2);
		g_assert_cmpint(processed, ==, 3);
	}
	g_assert_cmpint(g_atomic_int_get(&requests), ==, 1);
	g_assert_cmpint(g_atomic_int_get(&requests), ==, 1);
	gst_element_set_state(pipeline, GST_STATE_NULL);
	gst_object_unref(src);
	gst_object_unref(dec);
	gst_object_unref(pipeline);
}

/* Two webrtcbin peers on loopback, media encrypted end to end. */
typedef struct
{
	GstElement *pipeline;
	GstElement *offerer;
	GstElement *answerer;
	GstElement *sink;
	MatrixRtcKeyring *recv_ring;
	gboolean late;      /* link from another thread, 500 ms after pad-added */
	gboolean hold;      /* with matrix_rtc_media_hold_pad() meanwhile */
	GThread *linker;
} Loopback;

typedef struct
{
	Loopback *l;
	GstPad   *pad;
	gulong    hold;
} LateLink;

static void
loop_candidate(
	GstElement *webrtc,
	guint       mline,
	gchar      *candidate,
	gpointer    user_data
){
	GstElement *other;

	other = user_data;
	g_signal_emit_by_name(other, "add-ice-candidate", mline, candidate);
}

/* The receiving branch: depay ! decrypt ! decode ! the test's appsink. */
static void
loop_link(
	Loopback *l,
	GstPad   *pad
){
	GstElement *depay;
	GstElement *dec;
	GstElement *decode;
	GstPad *sinkpad;

	depay = gst_element_factory_make("rtpopusdepay", NULL);
	dec = gst_element_factory_make("matrixrtcdecrypt", "dec");
	decode = gst_element_factory_make("opusdec", NULL);
	g_object_set(dec, "keyring", l->recv_ring, "identity", ME, "media-kind", MATRIX_RTC_MEDIA_KIND_AUDIO, NULL);
	gst_bin_add_many(GST_BIN(l->pipeline), depay, dec, decode, NULL);
	gst_element_link_many(depay, dec, decode, l->sink, NULL);
	gst_element_sync_state_with_parent(depay);
	gst_element_sync_state_with_parent(dec);
	gst_element_sync_state_with_parent(decode);
	sinkpad = gst_element_get_static_pad(depay, "sink");
	gst_pad_link(pad, sinkpad);
	gst_object_unref(sinkpad);
}

/* The late link, the way MatrixRtcMedia links: later, off the streaming thread. */
static gpointer
loop_link_later(
	gpointer data
){
	LateLink *late;

	late = data;
	g_usleep(500 * 1000);
	loop_link(late->l, late->pad);
	matrix_rtc_media_release_pad(late->pad, late->hold);
	gst_object_unref(late->pad);
	g_free(late);
	return NULL;
}

static void
loop_pad_added(
	GstElement *webrtc,
	GstPad     *pad,
	gpointer    user_data
){
	Loopback *l;
	LateLink *late;

	l = user_data;
	if (GST_PAD_DIRECTION(pad) != GST_PAD_SRC)
		return;
	if (!l->late)
	{
		loop_link(l, pad);
		return;
	}
	late = g_new0(LateLink, 1);
	late->l = l;
	late->pad = gst_object_ref(pad);
	late->hold = l->hold ? matrix_rtc_media_hold_pad(pad) : 0;
	l->linker = g_thread_new("late-link", loop_link_later, late);
}

/*
 * Two webrtcbin peers on loopback, media encrypted end to end.  With
 * @data, the answerer links its new pad only 500 ms after "pad-added",
 * from another thread, holding it meanwhile (matrix_rtc_media_hold_pad()),
 * as MatrixRtcMedia does: packets that arrive before the link must not
 * stop the transport (without the hold: NOT_LINKED, nothing ever plays;
 * found against a real LiveKit SFU).
 */
static void
test_webrtcbin_loopback(
	gconstpointer data
){
	static const gchar * const needed[] = {
		"webrtcbin", "nicesrc", "nicesink", "audiotestsrc", "opusenc", "rtpopuspay", "rtpopusdepay", "opusdec",
		"appsink", NULL };
	g_autoptr(MatrixRtcKeyring) send_ring = NULL;
	g_autoptr(GError) error = NULL;
	GstWebRTCSessionDescription *offer;
	GstWebRTCSessionDescription *answer;
	const GstStructure *reply;
	GstPromise *promise;
	GstElement *enc;
	Loopback l;
	guint frames;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(needed))
	{
		g_test_skip("webrtcbin loopback needs libnice's GStreamer plugin (nicesrc/nicesink)");
		return;
	}
	memset(&l, 0, sizeof l);
	l.late = GPOINTER_TO_UINT(data) != 0;
	l.hold = l.late;
	send_ring = keyring_with(ME, 0, 0x55);
	l.recv_ring = keyring_with(ME, 0, 0x55);
	l.pipeline = gst_parse_launch("audiotestsrc is-live=true num-buffers=150 ! audioconvert ! audioresample ! "
	                              "opusenc ! matrixrtcencrypt name=enc ! rtpopuspay pt=111 ! "
	                              "application/x-rtp,media=audio,encoding-name=OPUS,payload=111 ! "
	                              "webrtcbin name=offerer bundle-policy=max-bundle "
	                              "webrtcbin name=answerer bundle-policy=max-bundle "
	                              "appsink name=out sync=false", &error);
	g_assert_no_error(error);
	enc = gst_bin_get_by_name(GST_BIN(l.pipeline), "enc");
	g_object_set(enc, "keyring", send_ring, "identity", ME, "media-kind", MATRIX_RTC_MEDIA_KIND_AUDIO, NULL);
	l.offerer = gst_bin_get_by_name(GST_BIN(l.pipeline), "offerer");
	l.answerer = gst_bin_get_by_name(GST_BIN(l.pipeline), "answerer");
	matrix_rtc_media_harden_webrtcbin(l.offerer);
	matrix_rtc_media_harden_webrtcbin(l.answerer);
	l.sink = gst_bin_get_by_name(GST_BIN(l.pipeline), "out");
	g_signal_connect(l.offerer, "on-ice-candidate", G_CALLBACK(loop_candidate), l.answerer);
	g_signal_connect(l.answerer, "on-ice-candidate", G_CALLBACK(loop_candidate), l.offerer);
	g_signal_connect(l.answerer, "pad-added", G_CALLBACK(loop_pad_added), &l);
	gst_element_set_state(l.pipeline, GST_STATE_PLAYING);

	/* Offer/answer between the two peers, synchronously. */
	promise = gst_promise_new();
	g_signal_emit_by_name(l.offerer, "create-offer", NULL, promise);
	gst_promise_wait(promise);
	reply = gst_promise_get_reply(promise);
	gst_structure_get(reply, "offer", GST_TYPE_WEBRTC_SESSION_DESCRIPTION, &offer, NULL);
	gst_promise_unref(promise);
	g_signal_emit_by_name(l.offerer, "set-local-description", offer, NULL);
	promise = gst_promise_new();
	g_signal_emit_by_name(l.answerer, "set-remote-description", offer, promise);
	gst_promise_wait(promise);
	gst_promise_unref(promise);
	gst_webrtc_session_description_free(offer);
	promise = gst_promise_new();
	g_signal_emit_by_name(l.answerer, "create-answer", NULL, promise);
	gst_promise_wait(promise);
	reply = gst_promise_get_reply(promise);
	gst_structure_get(reply, "answer", GST_TYPE_WEBRTC_SESSION_DESCRIPTION, &answer, NULL);
	gst_promise_unref(promise);
	g_signal_emit_by_name(l.answerer, "set-local-description", answer, NULL);
	g_signal_emit_by_name(l.offerer, "set-remote-description", answer, NULL);
	gst_webrtc_session_description_free(answer);

	frames = 0;
	while (frames < 20)
	{
		GstSample *sample;

		sample = gst_app_sink_try_pull_sample(GST_APP_SINK(l.sink), 10 * GST_SECOND);
		if (sample == NULL)
			break;
		frames++;
		gst_sample_unref(sample);
	}
	g_assert_cmpuint(frames, >=, 20);
	if (l.linker != NULL)
		g_thread_join(l.linker);
	gst_element_set_state(l.pipeline, GST_STATE_NULL);
	gst_object_unref(enc);
	gst_object_unref(l.offerer);
	gst_object_unref(l.answerer);
	gst_object_unref(l.sink);
	gst_object_unref(l.pipeline);
	g_object_unref(l.recv_ring);
}

/* ── #485: offer and answer never block the main context ─────────────── */

#define BLOCK_MS (300)
#define BEAT_GAP_MS (150)

static gint64 nb_last;
static gint64 nb_max_gap;

static gboolean
on_nb_beat(
	gpointer user_data
){
	gint64 now = g_get_monotonic_time();

	if (now - nb_last > nb_max_gap)
		nb_max_gap = now - nb_last;
	nb_last = now;
	return G_SOURCE_CONTINUE;
}

/* A promise whose answer holds webrtcbin's operation thread BLOCK_MS. */
static void
hold_webrtcbin_thread(
	GstPromise *promise,
	gpointer    user_data
){
	g_usleep(BLOCK_MS * 1000);
}

/* Queues an operation on @webrtcbin that keeps its thread busy: every
 * later operation (ours) is answered only after it. */
static void
block_webrtcbin(
	GstElement *webrtcbin
){
	GstPromise *promise;

	promise = gst_promise_new_with_change_func(hold_webrtcbin_thread, NULL, NULL);
	g_signal_emit_by_name(webrtcbin, "create-offer", NULL, promise);
	gst_promise_unref(promise);
}

static void
on_sdp(
	GObject     *media,
	const gchar *sdp,
	gpointer     user_data
){
	gchar **slot = user_data;

	g_free(*slot);
	*slot = g_strdup(sdp);
}

static void
wait_for_sdp(
	GMainContext *context,
	gchar       **slot
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (*slot == NULL)
	{
		g_main_context_iteration(context, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

static void
on_media_started(
	MatrixRtcMedia *media,
	const GError   *error,
	gpointer        user_data
){
	g_assert_no_error(error);
	*(gboolean *)user_data = TRUE;
}

/* Starts @media and waits until its pipeline plays. */
static void
start_media(
	GMainContext   *context,
	MatrixRtcMedia *media
){
	gboolean started = FALSE;
	gint64 deadline;

	g_signal_connect(media, "started", G_CALLBACK(on_media_started), &started);
	matrix_rtc_media_start(media);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (!started)
	{
		g_main_context_iteration(context, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* Stops @media and waits until it is gone: the last reference is the
 * stop's own, on another thread. */
static void
drop_media(
	GMainContext    *context,
	MatrixRtcMedia **media
){
	gpointer alive;
	gint64 deadline;

	alive = *media;
	g_object_add_weak_pointer(alive, &alive);
	matrix_rtc_media_stop(*media);
	g_clear_object(media);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (alive != NULL)
	{
		g_main_context_iteration(context, FALSE);
		g_usleep(200);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/*
 * The publisher offer and the subscriber answer are webrtcbin promises
 * answered on its own thread.  With that thread held BLOCK_MS by an
 * operation queued first, the media engine must not wait for them on the
 * main context: a heartbeat there keeps ticking (no gap near BLOCK_MS)
 * while the offer, and then the answer to it fed back as the SFU's
 * subscriber offer, are pending, and both still arrive.  The media and
 * the heartbeat live on a context of the test's own: some GStreamer or
 * libnice thread iterates the global default context, which would keep
 * a heartbeat there ticking while the main thread itself stood still.
 */
static void
test_offer_answer_off_loop(void)
{
	static const gchar * const needed[] = { "webrtcbin", "nicesrc", "nicesink", NULL };
	g_autoptr(MatrixRtcMedia) media = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GstCaps) caps = NULL;
	g_autofree gchar *offer = NULL;
	g_autofree gchar *answer = NULL;
	g_autoptr(GMainContext) context = NULL;
	g_autoptr(GSource) beat = NULL;
	GstWebRTCRTPTransceiver *trans;
	GstElement *publisher;
	GstElement *subscriber;
	GList *children;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(needed) || !matrix_rtc_media_is_available(NULL))
	{
		g_test_skip("needs webrtcbin and libnice's GStreamer plugin");
		return;
	}
	context = g_main_context_new();
	g_main_context_push_thread_default(context);
	media = matrix_rtc_media_new(NULL, ME, FALSE, &error);
	g_assert_no_error(error);
	/* the bin lists its children newest first: subscriber, publisher */
	children = GST_BIN_CHILDREN(GST_BIN(matrix_rtc_media_get_pipeline(media)));
	g_assert_cmpuint(g_list_length(children), ==, 2);
	subscriber = children->data;
	publisher = children->next->data;
	caps = gst_caps_from_string("application/x-rtp,media=audio,encoding-name=OPUS,payload=111,clock-rate=48000");
	trans = NULL;
	g_signal_emit_by_name(publisher, "add-transceiver", GST_WEBRTC_RTP_TRANSCEIVER_DIRECTION_SENDONLY, caps, &trans);
	g_clear_object(&trans);
	g_signal_connect(media, "publisher-offer", G_CALLBACK(on_sdp), &offer);
	g_signal_connect(media, "subscriber-answer", G_CALLBACK(on_sdp), &answer);
	start_media(context, media);

	nb_last = g_get_monotonic_time();
	nb_max_gap = 0;
	beat = g_timeout_source_new(2);
	g_source_set_callback(beat, on_nb_beat, NULL, NULL);
	g_source_attach(beat, context);

	/* The offer, behind a held publisher thread. */
	block_webrtcbin(publisher);
	matrix_rtc_media_create_offer(media);
	wait_for_sdp(context, &offer);
	on_nb_beat(NULL);   /* a gap that ended with the wait counts too */
	g_assert_nonnull(strstr(offer, "m=audio"));
	g_test_message("offer: longest main-context gap %" G_GINT64_FORMAT " ms", nb_max_gap / 1000);
	g_assert_cmpint(nb_max_gap / 1000, <, BEAT_GAP_MS);

	/* The answer, behind a held subscriber thread. */
	nb_last = g_get_monotonic_time();
	nb_max_gap = 0;
	block_webrtcbin(subscriber);
	g_assert_true(matrix_rtc_media_set_subscriber_offer(media, offer, &error));
	g_assert_no_error(error);
	wait_for_sdp(context, &answer);
	on_nb_beat(NULL);
	g_assert_nonnull(strstr(answer, "m=audio"));
	g_test_message("answer: longest main-context gap %" G_GINT64_FORMAT " ms", nb_max_gap / 1000);
	g_assert_cmpint(nb_max_gap / 1000, <, BEAT_GAP_MS);

	g_source_destroy(beat);
	drop_media(context, &media);
	/* sources the media attached (idles, timeouts) go with the context */
	while (g_main_context_iteration(context, FALSE))
		;
	g_main_context_pop_thread_default(context);
}

/* ── State changes happen off the loop ───────────────────────────────── */

/* A live source that takes BLOCK_MS to start and to stop, as a device
 * that is opened, or a streaming thread that is waited for. */
#define TEST_TYPE_SLOW_SRC (test_slow_src_get_type())
G_DECLARE_FINAL_TYPE(TestSlowSrc, test_slow_src, TEST, SLOW_SRC, GstBin)

struct _TestSlowSrc
{
	GstBin parent_instance;
};

G_DEFINE_FINAL_TYPE(TestSlowSrc, test_slow_src, GST_TYPE_BIN)

static gint slow_changes;

static GstStateChangeReturn
test_slow_src_change_state(
	GstElement     *element,
	GstStateChange  transition
){
	if (transition == GST_STATE_CHANGE_READY_TO_PAUSED || transition == GST_STATE_CHANGE_PAUSED_TO_READY)
	{
		g_usleep(BLOCK_MS * 1000);
		g_atomic_int_inc(&slow_changes);
	}
	return GST_ELEMENT_CLASS(test_slow_src_parent_class)->change_state(element, transition);
}

static void
test_slow_src_class_init(
	TestSlowSrcClass *klass
){
	GST_ELEMENT_CLASS(klass)->change_state = test_slow_src_change_state;
}

static void
test_slow_src_init(
	TestSlowSrc *self
){
	GstElement *source;
	GstPad *pad;

	source = gst_element_factory_make("audiotestsrc", NULL);
	g_object_set(source, "is-live", TRUE, "volume", 0.0, NULL);
	gst_bin_add(GST_BIN(self), source);
	pad = gst_element_get_static_pad(source, "src");
	gst_element_add_pad(GST_ELEMENT(self), gst_ghost_pad_new("src", pad));
	gst_object_unref(pad);
}

/* Iterates @context until the slow source changed its state @n times. */
static void
wait_for_changes(
	GMainContext *context,
	gint          n
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (g_atomic_int_get(&slow_changes) < n)
	{
		g_main_context_iteration(context, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/*
 * Starting the media, swapping its microphone and stopping it, each with
 * a source that takes BLOCK_MS to change its state: the heartbeat of the
 * media's context goes on.  A swap to something that produces no audio is
 * refused, and the source in use stays.
 */
static void
test_states_off_loop(void)
{
	g_autoptr(MatrixRtcMedia) media = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GMainContext) context = NULL;
	g_autoptr(GSource) beat = NULL;
	GstElement *first;
	GstElement *second;

	g_assert_true(matrix_rtc_init(NULL));
	if (!matrix_rtc_media_is_available(NULL))
	{
		g_test_skip("needs webrtcbin");
		return;
	}
	context = g_main_context_new();
	g_main_context_push_thread_default(context);
	media = matrix_rtc_media_new(NULL, ME, FALSE, &error);
	g_assert_no_error(error);
	first = gst_object_ref_sink(g_object_new(TEST_TYPE_SLOW_SRC, NULL));
	second = gst_object_ref_sink(g_object_new(TEST_TYPE_SLOW_SRC, NULL));
	g_assert_true(matrix_rtc_media_add_local_track(media, MATRIX_RTC_MEDIA_KIND_AUDIO, MATRIX_RTC_TRACK_SOURCE_MICROPHONE,
	                                               "mic", first, &error));
	g_assert_no_error(error);
	g_atomic_int_set(&slow_changes, 0);
	nb_last = g_get_monotonic_time();
	nb_max_gap = 0;
	beat = g_timeout_source_new(2);
	g_source_set_callback(beat, on_nb_beat, NULL, NULL);
	g_source_attach(beat, context);

	start_media(context, media);
	g_assert_cmpint(g_atomic_int_get(&slow_changes), ==, 1);

	/* not audio: refused, nothing changes */
	g_assert_false(matrix_rtc_media_replace_source(media, MATRIX_RTC_MEDIA_KIND_AUDIO, MATRIX_RTC_TRACK_SOURCE_MICROPHONE,
	                                               gst_object_ref_sink(camera_pattern("red")), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_nonnull(GST_OBJECT_PARENT(first));

	/* the old one stops, the new one starts */
	g_assert_true(matrix_rtc_media_replace_source(media, MATRIX_RTC_MEDIA_KIND_AUDIO, MATRIX_RTC_TRACK_SOURCE_MICROPHONE,
	                                              gst_object_ref(second), &error));
	g_assert_no_error(error);
	g_assert_null(GST_OBJECT_PARENT(first));
	wait_for_changes(context, 3);

	drop_media(context, &media);
	g_assert_cmpint(g_atomic_int_get(&slow_changes), ==, 4);
	on_nb_beat(NULL);
	g_test_message("longest main-context gap %" G_GINT64_FORMAT " ms", nb_max_gap / 1000);
	g_assert_cmpint(nb_max_gap / 1000, <, BEAT_GAP_MS);
	/* the source is free for the next connection */
	g_assert_null(GST_OBJECT_PARENT(second));
	g_assert_cmpint(GST_STATE(second), ==, GST_STATE_NULL);

	g_source_destroy(beat);
	g_main_context_pop_thread_default(context);
	gst_object_unref(first);
	gst_object_unref(second);
}

static GstPadProbeReturn
block_pad(
	GstPad          *pad,
	GstPadProbeInfo *info,
	gpointer         user_data
){
	return GST_PAD_PROBE_OK;   /* of a blocking probe: stay blocked */
}

/*
 * A send bin whose data nobody takes (ICE that never completes): its queue
 * is full and the source's thread waits in it.  Taking the source to NULL
 * waits for that thread, so a swap that did it here never came back.
 */
static void
test_swap_stalled(void)
{
	static const gchar * const elements[] = { "audiotestsrc", "opusenc", "rtpopuspay", "fakesink", NULL };
	g_autoptr(GError) error = NULL;
	g_autoptr(GstPad) src = NULL;
	g_autoptr(GstPad) sinkpad = NULL;
	g_autoptr(GstElement) queue = NULL;
	GstElement *old;
	GstElement *fresh;
	GstElement *send;
	GstElement *sink;
	GstElement *pipeline;
	GstIterator *it;
	GValue item = G_VALUE_INIT;
	gulong block;
	gint64 deadline;
	gint64 before;
	guint level;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(elements))
	{
		g_test_skip("the opus GStreamer plugins are not installed");
		return;
	}
	old = gst_object_ref_sink(gst_element_factory_make("audiotestsrc", NULL));
	fresh = gst_object_ref_sink(gst_element_factory_make("audiotestsrc", NULL));
	g_object_set(old, "is-live", TRUE, NULL);
	g_object_set(fresh, "is-live", TRUE, NULL);
	send = matrix_rtc_media_make_send_bin(NULL, ME, FALSE, MATRIX_RTC_MEDIA_KIND_AUDIO, MATRIX_RTC_TRACK_SOURCE_MICROPHONE,
	                                      old, &error);
	g_assert_no_error(error);
	/* a small queue fills at once */
	it = gst_bin_iterate_all_by_element_factory_name(GST_BIN(send), "queue");
	g_assert_cmpint(gst_iterator_next(it, &item), ==, GST_ITERATOR_OK);
	queue = g_value_dup_object(&item);
	g_value_unset(&item);
	gst_iterator_free(it);
	g_object_set(queue, "max-size-buffers", 2, NULL);
	sink = gst_element_factory_make("fakesink", NULL);
	g_object_set(sink, "sync", FALSE, NULL);
	pipeline = gst_object_ref_sink(gst_pipeline_new(NULL));
	gst_bin_add_many(GST_BIN(pipeline), send, sink, NULL);
	src = gst_element_get_static_pad(send, "src");
	sinkpad = gst_element_get_static_pad(sink, "sink");
	block = gst_pad_add_probe(src, GST_PAD_PROBE_TYPE_BLOCK_DOWNSTREAM, block_pad, NULL, NULL);
	g_assert_cmpint(gst_pad_link(src, sinkpad), ==, GST_PAD_LINK_OK);
	g_assert_cmpint(gst_element_set_state(pipeline, GST_STATE_PLAYING), !=, GST_STATE_CHANGE_FAILURE);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	level = 0;
	while (level < 2)
	{
		g_usleep(1000);
		g_object_get(queue, "current-level-buffers", &level, NULL);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_usleep(50000);   /* the next packet finds it full */

	before = g_get_monotonic_time();
	g_assert_true(matrix_rtc_media_swap_source(NULL, send, MATRIX_RTC_MEDIA_KIND_AUDIO, gst_object_ref(fresh), &error));
	g_assert_no_error(error);
	g_assert_cmpint((g_get_monotonic_time() - before) / 1000, <, BEAT_GAP_MS);
	g_assert_null(GST_OBJECT_PARENT(old));

	/* data is taken again: the old source ends, the new one plays */
	gst_pad_remove_probe(src, block);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (GST_STATE(old) != GST_STATE_NULL || GST_STATE(fresh) != GST_STATE_PLAYING)
	{
		g_usleep(1000);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	gst_element_set_state(pipeline, GST_STATE_NULL);
	gst_object_unref(pipeline);
	gst_object_unref(old);
	gst_object_unref(fresh);
}

/* ── Remote tracks are resolved on the media's context (#724) ────────── */

/*
 * A transceiver and a pad of the test's own, standing in for webrtcbin's:
 * the media reads only the pad's caps, its "transceiver" and that
 * transceiver's "mid".
 */
#define TEST_TYPE_TRANS (test_trans_get_type())
G_DECLARE_FINAL_TYPE(TestTrans, test_trans, TEST, TRANS, GstObject)

struct _TestTrans
{
	GstObject  parent_instance;
	gchar     *mid;
};

G_DEFINE_FINAL_TYPE(TestTrans, test_trans, GST_TYPE_OBJECT)

static void
test_trans_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	if (prop_id == 1)
		g_value_set_string(value, TEST_TRANS(object)->mid);
	else
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
}

static void
test_trans_finalize(
	GObject *object
){
	g_free(TEST_TRANS(object)->mid);
	G_OBJECT_CLASS(test_trans_parent_class)->finalize(object);
}

static void
test_trans_class_init(
	TestTransClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->get_property = test_trans_get_property;
	object_class->finalize = test_trans_finalize;
	g_object_class_install_property(object_class, 1,
		g_param_spec_string("mid", NULL, NULL, NULL, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS));
}

static void
test_trans_init(
	TestTrans *self
){
	(void)self;
}

#define TEST_TYPE_RTP_PAD (test_rtp_pad_get_type())
G_DECLARE_FINAL_TYPE(TestRtpPad, test_rtp_pad, TEST, RTP_PAD, GstPad)

struct _TestRtpPad
{
	GstPad     parent_instance;
	TestTrans *trans;
};

G_DEFINE_FINAL_TYPE(TestRtpPad, test_rtp_pad, GST_TYPE_PAD)

static void
test_rtp_pad_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	if (prop_id == 1)
		g_value_set_object(value, TEST_RTP_PAD(object)->trans);
	else
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
}

static void
test_rtp_pad_dispose(
	GObject *object
){
	g_clear_object(&TEST_RTP_PAD(object)->trans);
	G_OBJECT_CLASS(test_rtp_pad_parent_class)->dispose(object);
}

static void
test_rtp_pad_class_init(
	TestRtpPadClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->get_property = test_rtp_pad_get_property;
	object_class->dispose = test_rtp_pad_dispose;
	g_object_class_install_property(object_class, 1,
		g_param_spec_object("transceiver", NULL, NULL, GST_TYPE_OBJECT, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS));
}

static void
test_rtp_pad_init(
	TestRtpPad *self
){
	(void)self;
}

/* How many "pad-added" the streaming thread stand-in emits. */
#define RACE_PADS (400)
/* How long the whole exchange may take before the test fails, not hangs. */
#define RACE_WATCHDOG_US (30 * G_USEC_PER_SEC)

typedef struct
{
	GThread *owner;      /* the thread iterating the media's context */
	gint     calls;      /* identity callback runs */
	gint     off_thread; /* ... on any other thread */
	gint     torn;       /* ... handed an msid that no offer carried */
	gint     errors_off_thread;
} RaceSeen;

/* The identity callback: where it runs, and whether it was handed one of
 * the two msids the offers carry, whole.  Counters only, atomically: an
 * assertion here would fire on the streaming thread. */
static gchar *
race_identity(
	const gchar *track,
	const gchar *stream,
	guint       *source,
	gpointer     user_data
){
	RaceSeen *seen;

	(void)source;
	seen = user_data;
	if (g_thread_self() != seen->owner)
		g_atomic_int_inc(&seen->off_thread);
	if (!((g_strcmp0(stream, "PA|TR_a") == 0 && g_strcmp0(track, "TR_a") == 0) ||
	      (g_strcmp0(stream, "PB|TR_b") == 0 && g_strcmp0(track, "TR_b") == 0)))
		g_atomic_int_inc(&seen->torn);
	g_atomic_int_inc(&seen->calls);
	/* nobody: the track is refused, and "error" says so */
	return NULL;
}

static void
race_error(
	GObject *media,
	GError  *error,
	gpointer user_data
){
	RaceSeen *seen;

	(void)media;
	(void)error;
	seen = user_data;
	if (g_thread_self() != seen->owner)
		g_atomic_int_inc(&seen->errors_off_thread);
}

typedef struct
{
	GstElement *subscriber;
	GstPad     *pad;
	gint        done;
} PadPusher;

/* A streaming thread's view of it: "pad-added", again and again. */
static gpointer
push_pads(
	gpointer data
){
	PadPusher *pusher;
	guint i;

	pusher = data;
	for (i = 0; i < RACE_PADS; i++)
	{
		g_signal_emit_by_name(pusher->subscriber, "pad-added", pusher->pad);
		/* a breath, so the other thread's offers interleave */
		g_usleep(50);
	}
	g_atomic_int_set(&pusher->done, TRUE);
	return NULL;
}

/* An SFU offer whose single m-line (mid 0) is sent by @who. */
static gchar *
race_offer(
	gchar who
){
	return g_strdup_printf("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n"
	                       "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n"
	                       "a=mid:0\r\na=msid:P%c|TR_%c TR_%c\r\na=recvonly\r\n"
	                       "a=rtpmap:111 OPUS/48000/2\r\n",
	                       g_ascii_toupper(who), who, who);
}

/*
 * webrtcbin announces a remote track ("pad-added") on a streaming thread.
 * Everything after holding the pad -- the msid lookup in the table
 * matrix_rtc_media_set_subscriber_offer() replaces entries of, the
 * identity callback (a call walks its participants there), "error" --
 * must happen on the media's context.  A thread emits "pad-added"
 * RACE_PADS times while this one feeds offers that move mid 0 between two
 * senders: every identity call must run on this thread and see one
 * sender's msid whole, and every "error" too.  Before #724 each ran on
 * the emitting thread (off_thread == RACE_PADS), reading strings this
 * thread was freeing.
 */
static void
test_remote_pad_on_context(void)
{
	static const gchar * const needed[] = { "webrtcbin", "nicesrc", "nicesink", NULL };
	g_autoptr(MatrixRtcMedia) media = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GMainContext) context = NULL;
	g_autoptr(GstCaps) caps = NULL;
	g_autoptr(GstPadTemplate) templ = NULL;
	g_autofree gchar *offer_a = NULL;
	g_autofree gchar *offer_b = NULL;
	GstPad *pad;
	TestTrans *trans;
	GThread *thread;
	PadPusher pusher;
	RaceSeen seen;
	gint64 deadline;
	guint offers;
	GList *children;

	g_assert_true(matrix_rtc_init(NULL));
	if (!have_elements(needed) || !matrix_rtc_media_is_available(NULL))
	{
		g_test_skip("needs webrtcbin and libnice's GStreamer plugin");
		return;
	}
	context = g_main_context_new();
	g_main_context_push_thread_default(context);
	media = matrix_rtc_media_new(NULL, ME, FALSE, &error);
	g_assert_no_error(error);
	memset(&seen, 0, sizeof(seen));
	seen.owner = g_thread_self();
	matrix_rtc_media_set_identity_func(media, race_identity, &seen);
	g_signal_connect(media, "error", G_CALLBACK(race_error), &seen);
	start_media(context, media);
	offer_a = race_offer('a');
	offer_b = race_offer('b');
	g_assert_true(matrix_rtc_media_set_subscriber_offer(media, offer_a, &error));
	g_assert_no_error(error);

	/* the bin lists its children newest first: subscriber, publisher */
	children = GST_BIN_CHILDREN(GST_BIN(matrix_rtc_media_get_pipeline(media)));
	caps = gst_caps_from_string("application/x-rtp,media=audio,encoding-name=OPUS,payload=111,clock-rate=48000");
	templ = gst_pad_template_new("src", GST_PAD_SRC, GST_PAD_ALWAYS, caps);
	pad = gst_object_ref_sink(g_object_new(TEST_TYPE_RTP_PAD, "name", "src", "direction", GST_PAD_SRC,
	                                       "template", templ, NULL));
	trans = g_object_new(TEST_TYPE_TRANS, NULL);
	trans->mid = g_strdup("0");
	TEST_RTP_PAD(pad)->trans = gst_object_ref_sink(trans);
	pusher.subscriber = children->data;
	pusher.pad = pad;
	pusher.done = FALSE;

	/* The race: pads announced there, msids replaced here. */
	thread = g_thread_new("pad-added", push_pads, &pusher);
	deadline = g_get_monotonic_time() + RACE_WATCHDOG_US;
	offers = 0;
	while (!g_atomic_int_get(&pusher.done) || g_atomic_int_get(&seen.calls) < RACE_PADS)
	{
		if (!g_atomic_int_get(&pusher.done) && offers < 2 * RACE_PADS)
		{
			g_assert_true(matrix_rtc_media_set_subscriber_offer(media, offers % 2 == 0 ? offer_b : offer_a,
			                                                    &error));
			g_assert_no_error(error);
			offers++;
		}
		g_main_context_iteration(context, FALSE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_thread_join(thread);
	g_test_message("%u offers while %d pads were resolved", offers, RACE_PADS);

	g_assert_cmpint(g_atomic_int_get(&seen.calls), ==, RACE_PADS);
	g_assert_cmpint(g_atomic_int_get(&seen.off_thread), ==, 0);
	g_assert_cmpint(g_atomic_int_get(&seen.torn), ==, 0);
	g_assert_cmpint(g_atomic_int_get(&seen.errors_off_thread), ==, 0);

	drop_media(context, &media);
	/* sources the media attached (idles, timeouts) go with the context */
	while (g_main_context_iteration(context, FALSE))
		;
	g_main_context_pop_thread_default(context);
	gst_object_unref(pad);
}

/* ── The branch of a remote track ends with it ───────────────────────── */

typedef struct
{
	gchar   *identity;    /* of the last sink */
	guint    sinks;
} BranchSeen;

/* The sender is the first character after "P" of the stream. */
static gchar *
branch_identity(
	const gchar *track,
	const gchar *stream,
	guint       *source,
	gpointer     user_data
){
	*source = MATRIX_RTC_TRACK_SOURCE_MICROPHONE;
	return *stream == 'P' ? g_strndup(stream + 1, 1) : NULL;
}

static GstElement *
branch_sink(
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	guint               source,
	gpointer            user_data
){
	GstElement *sink;

	sink = gst_element_factory_make("fakesink", NULL);
	g_object_set(sink, "async", FALSE, "sync", FALSE, NULL);
	return sink;
}

static void
on_branch_sink(
	MatrixRtcMedia     *media,
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	guint               source,
	GstElement         *sink,
	gpointer            user_data
){
	BranchSeen *seen;

	seen = user_data;
	g_free(seen->identity);
	seen->identity = g_strdup(identity);
	seen->sinks++;
}

/* Waits until @media's pipeline has @children, and @seen @sinks. */
static void
wait_for_branches(
	GMainContext   *context,
	MatrixRtcMedia *media,
	gint            children,
	BranchSeen     *seen,
	guint           sinks
){
	gint64 deadline;
	gint now;

	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	do
	{
		g_main_context_iteration(context, FALSE);
		g_usleep(500);
		GST_OBJECT_LOCK(matrix_rtc_media_get_pipeline(media));
		now = GST_BIN_NUMCHILDREN(matrix_rtc_media_get_pipeline(media));
		GST_OBJECT_UNLOCK(matrix_rtc_media_get_pipeline(media));
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	while (now != children || seen->sinks != sinks);
}

/* An RTP packet on @pad: OK whether the pad has a branch or not. */
static void
push_packet(
	GstPad *pad,
	guint8  seq
){
	guint8 packet[] = { 0x80, 111, 0, seq, 0, 0, 0, 1, 0, 0, 0, 1, 0xf8, 0xff, 0xfe };

	g_assert_cmpint(gst_pad_push(pad, gst_buffer_new_memdup(packet, sizeof packet)), ==, GST_FLOW_OK);
}

/*
 * A track that the SFU's offer no longer has loses its decoding branch,
 * and the pad (webrtcbin keeps it) swallows what still comes.  When the
 * m-line goes to somebody else, the first packet gets a branch for that
 * one: with the new sender's keys, not the old one's.
 */
static void
test_remote_branch_ends(void)
{
	g_autoptr(MatrixRtcMedia) media = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GMainContext) context = NULL;
	g_autoptr(GstCaps) caps = NULL;
	g_autoptr(GstPadTemplate) templ = NULL;
	g_autofree gchar *offer_a = NULL;
	g_autofree gchar *offer_b = NULL;
	g_autofree gchar *offer_none = NULL;
	g_auto(GStrv) parts = NULL;
	GstElement *subscriber;
	GstSegment segment;
	GstPad *pad;
	TestTrans *trans;
	BranchSeen seen = { NULL, 0 };

	g_assert_true(matrix_rtc_init(NULL));
	if (!matrix_rtc_media_is_available(NULL))
	{
		g_test_skip("needs webrtcbin");
		return;
	}
	context = g_main_context_new();
	g_main_context_push_thread_default(context);
	media = matrix_rtc_media_new(NULL, ME, FALSE, &error);
	g_assert_no_error(error);
	matrix_rtc_media_set_identity_func(media, branch_identity, NULL);
	matrix_rtc_media_set_sink_func(media, branch_sink, NULL);
	g_signal_connect(media, "remote-sink", G_CALLBACK(on_branch_sink), &seen);
	start_media(context, media);
	offer_a = race_offer('a');
	offer_b = race_offer('b');
	parts = g_strsplit(offer_a, "a=msid:PA|TR_a TR_a\r\na=recvonly", 2);
	offer_none = g_strjoinv("a=inactive", parts);
	g_assert_nonnull(strstr(offer_none, "a=inactive"));
	g_assert_true(matrix_rtc_media_set_subscriber_offer(media, offer_a, &error));
	g_assert_no_error(error);

	/* the bin lists its children newest first: subscriber, publisher */
	subscriber = GST_BIN_CHILDREN(GST_BIN(matrix_rtc_media_get_pipeline(media)))->data;
	caps = gst_caps_from_string("application/x-rtp,media=audio,encoding-name=OPUS,payload=111,clock-rate=48000");
	templ = gst_pad_template_new("src", GST_PAD_SRC, GST_PAD_ALWAYS, caps);
	pad = gst_object_ref_sink(g_object_new(TEST_TYPE_RTP_PAD, "name", "src", "direction", GST_PAD_SRC,
	                                       "template", templ, NULL));
	trans = g_object_new(TEST_TYPE_TRANS, NULL);
	trans->mid = g_strdup("0");
	TEST_RTP_PAD(pad)->trans = gst_object_ref_sink(trans);
	g_assert_true(gst_pad_set_active(pad, TRUE));
	gst_pad_push_event(pad, gst_event_new_stream_start("remote"));
	gst_pad_push_event(pad, gst_event_new_caps(caps));
	gst_segment_init(&segment, GST_FORMAT_TIME);
	gst_pad_push_event(pad, gst_event_new_segment(&segment));

	g_signal_emit_by_name(subscriber, "pad-added", pad);
	push_packet(pad, 1);
	wait_for_branches(context, media, 3, &seen, 1);
	g_assert_cmpstr(seen.identity, ==, "A");
	push_packet(pad, 2);

	/* it ends: nothing of it is left, and a late packet asks for nothing */
	g_assert_true(matrix_rtc_media_set_subscriber_offer(media, offer_none, &error));
	g_assert_no_error(error);
	wait_for_branches(context, media, 2, &seen, 1);
	g_assert_null(GST_PAD_PEER(pad));
	push_packet(pad, 3);
	while (g_main_context_iteration(context, FALSE))
		;
	g_assert_cmpuint(seen.sinks, ==, 1);

	/* somebody else's now, and handed over once more without a pause */
	g_assert_true(matrix_rtc_media_set_subscriber_offer(media, offer_b, &error));
	g_assert_no_error(error);
	push_packet(pad, 4);
	wait_for_branches(context, media, 3, &seen, 2);
	g_assert_cmpstr(seen.identity, ==, "B");
	push_packet(pad, 5);
	g_assert_true(matrix_rtc_media_set_subscriber_offer(media, offer_a, &error));
	g_assert_no_error(error);
	wait_for_branches(context, media, 2, &seen, 2);
	push_packet(pad, 6);
	wait_for_branches(context, media, 3, &seen, 3);
	g_assert_cmpstr(seen.identity, ==, "A");

	/* the pad itself goes, and nothing of ours keeps it */
	g_signal_emit_by_name(subscriber, "pad-removed", pad);
	wait_for_branches(context, media, 2, &seen, 3);
	drop_media(context, &media);
	g_main_context_pop_thread_default(context);
	g_free(seen.identity);
	g_assert_finalize_object(pad);
}

/* ── A promise's notify after its idle (#748), a stopped media (#808) ── */

/* How long a wait below may take before the test fails, not hangs. */
#define HOP_WATCHDOG_US (10 * G_USEC_PER_SEC)

typedef struct
{
	GThread *owner;     /* the thread iterating the media's context */
	gint     done;      /* the step ran */
	gint     done_off;  /* ... on another thread */
	gint     answered;  /* ... with the reply in the promise */
	gint     freed;     /* the step's data was freed */
	GMutex   lock;
	GCond    cond;
	gboolean let_go;    /* the stand-in may drop its promise now */
	GstPromise *promise;
} HopSeen;

static void
hop_done(
	gpointer data,
	gpointer user_data
){
	HopSeen *seen;
	GstPromise *promise;

	seen = data;
	promise = user_data;
	if (g_thread_self() != seen->owner)
		g_atomic_int_inc(&seen->done_off);
	if (promise != NULL && gst_promise_get_reply(promise) != NULL)
		g_atomic_int_inc(&seen->answered);
	g_atomic_int_inc(&seen->done);
}

static void
hop_data_free(
	gpointer data
){
	HopSeen *seen;

	seen = data;
	g_atomic_int_inc(&seen->freed);
}

/* webrtcbin's task, in the order _execute_op and _free_op run: reply,
 * then -- after the media's context has run the step and let go -- drop
 * the last reference to the promise, which runs its notify. */
static gpointer
hop_webrtc_task(
	gpointer data
){
	HopSeen *seen;
	gint64 deadline;

	seen = data;
	gst_promise_reply(seen->promise, gst_structure_new_empty("answer"));
	deadline = g_get_monotonic_time() + HOP_WATCHDOG_US;
	g_mutex_lock(&seen->lock);
	while (!seen->let_go)
	{
		if (!g_cond_wait_until(&seen->cond, &seen->lock, deadline))
			break;
	}
	g_mutex_unlock(&seen->lock);
	gst_promise_unref(seen->promise);
	return NULL;
}

/*
 * #748: a promise of the offer/answer chain is answered on webrtcbin's
 * thread, its step runs on the media's context, and webrtcbin drops the
 * promise only afterwards.  The step's idle used to free the hop, and the
 * promise's notify then read it (ASan: heap-use-after-free) and could
 * free it again.  The step must run once, on the context, with the reply,
 * and its data be freed exactly once.
 */
static void
test_promise_hop_outlives_idle(void)
{
	g_autoptr(MatrixRtcMedia) media = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GMainContext) context = NULL;
	GstPromise *promise;
	GThread *thread;
	HopSeen seen;
	gint64 deadline;

	g_assert_true(matrix_rtc_init(NULL));
	if (!matrix_rtc_media_is_available(NULL))
	{
		g_test_skip("needs webrtcbin");
		return;
	}
	context = g_main_context_new();
	g_main_context_push_thread_default(context);
	media = matrix_rtc_media_new(NULL, ME, FALSE, &error);
	g_assert_no_error(error);
	memset(&seen, 0, sizeof(seen));
	seen.owner = g_thread_self();
	g_mutex_init(&seen.lock);
	g_cond_init(&seen.cond);

	promise = matrix_rtc_media_promise_for_testing(media, hop_done, &seen, hop_data_free);
	seen.promise = gst_promise_ref(promise);   /* webrtcbin's reference */
	gst_promise_unref(promise);                /* ours, as the chain drops it */
	thread = g_thread_new("webrtcbin", hop_webrtc_task, &seen);

	/* the step runs here, and its idle lets go of the hop */
	deadline = g_get_monotonic_time() + HOP_WATCHDOG_US;
	while (g_atomic_int_get(&seen.freed) == 0)
	{
		g_main_context_iteration(context, FALSE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	/* only now does webrtcbin drop the promise: its notify runs last */
	g_mutex_lock(&seen.lock);
	seen.let_go = TRUE;
	g_cond_signal(&seen.cond);
	g_mutex_unlock(&seen.lock);
	g_thread_join(thread);

	g_assert_cmpint(g_atomic_int_get(&seen.done), ==, 1);
	g_assert_cmpint(g_atomic_int_get(&seen.done_off), ==, 0);
	g_assert_cmpint(g_atomic_int_get(&seen.answered), ==, 1);
	g_assert_cmpint(g_atomic_int_get(&seen.freed), ==, 1);

	g_clear_object(&media);
	while (g_main_context_iteration(context, FALSE))
		;
	g_main_context_pop_thread_default(context);
	g_cond_clear(&seen.cond);
	g_mutex_clear(&seen.lock);
}

/* An identity callback whose owner is gone: counts calls only. */
static gchar *
gone_identity(
	const gchar *track,
	const gchar *stream,
	guint       *source,
	gpointer     user_data
){
	(void)track;
	(void)stream;
	(void)source;
	g_atomic_int_inc((gint *)user_data);
	return g_strdup("@gone:example.org");
}

/* A sink callback whose owner is gone: counts calls only. */
static GstElement *
gone_sink(
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	guint               source,
	gpointer            user_data
){
	(void)identity;
	(void)kind;
	(void)source;
	g_atomic_int_inc((gint *)user_data);
	return NULL;
}

/*
 * #808: "pad-added" queues the track's resolution on the media's context
 * with a reference to the media, while the identity and sink callbacks
 * borrow their owner's pointer.  A call torn down with a track in that
 * queue freed itself, and the queued step then ran the call's
 * media_identity on freed memory.  Once the media is stopped, nothing
 * may call either callback.
 */
static void
test_stop_drops_queued_tracks(void)
{
	g_autoptr(MatrixRtcMedia) media = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GMainContext) context = NULL;
	g_autoptr(GstCaps) caps = NULL;
	g_autoptr(GstPadTemplate) templ = NULL;
	GstElement *subscriber;
	GstPad *pad;
	TestTrans *trans;
	gint identity_calls;
	gint sink_calls;
	gint64 deadline;

	g_assert_true(matrix_rtc_init(NULL));
	if (!matrix_rtc_media_is_available(NULL))
	{
		g_test_skip("needs webrtcbin");
		return;
	}
	context = g_main_context_new();
	g_main_context_push_thread_default(context);
	media = matrix_rtc_media_new(NULL, ME, FALSE, &error);
	g_assert_no_error(error);
	identity_calls = 0;
	sink_calls = 0;
	matrix_rtc_media_set_identity_func(media, gone_identity, &identity_calls);
	matrix_rtc_media_set_sink_func(media, gone_sink, &sink_calls);

	/* the bin lists its children newest first: subscriber, publisher */
	subscriber = GST_BIN_CHILDREN(GST_BIN(matrix_rtc_media_get_pipeline(media)))->data;
	caps = gst_caps_from_string("application/x-rtp,media=audio,encoding-name=OPUS,payload=111,clock-rate=48000");
	templ = gst_pad_template_new("src", GST_PAD_SRC, GST_PAD_ALWAYS, caps);
	pad = gst_object_ref_sink(g_object_new(TEST_TYPE_RTP_PAD, "name", "src", "direction", GST_PAD_SRC,
	                                       "template", templ, NULL));
	trans = g_object_new(TEST_TYPE_TRANS, NULL);
	trans->mid = g_strdup("0");
	TEST_RTP_PAD(pad)->trans = gst_object_ref_sink(trans);

	/* a track arrives, and the owner tears down before it is resolved */
	g_signal_emit_by_name(subscriber, "pad-added", pad);
	matrix_rtc_media_stop(media);
	g_clear_object(&media);

	/* the queued step runs now, and must not reach the callbacks */
	deadline = g_get_monotonic_time() + HOP_WATCHDOG_US;
	while (g_main_context_iteration(context, FALSE))
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	g_assert_cmpint(identity_calls, ==, 0);
	g_assert_cmpint(sink_calls, ==, 0);

	g_main_context_pop_thread_default(context);
	gst_object_unref(pad);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	gst_init(&argc, &argv);
	g_test_add_func("/rtc/keyring/derive-and-bounds", test_keyring);
	g_test_add_func("/rtc/frame/round-trip", test_frame_round_trip);
	g_test_add_func("/rtc/frame/independent-vector", test_frame_vector);
	g_test_add_func("/rtc/frame/tamper-rejected", test_frame_tamper);
	g_test_add_func("/rtc/frame/iv-unique", test_frame_iv_unique);
	g_test_add_data_func("/rtc/pipeline/opus-encrypted", GUINT_TO_POINTER(FALSE), test_pipeline);
	g_test_add_data_func("/rtc/pipeline/vp8-encrypted", GUINT_TO_POINTER(TRUE), test_pipeline);
	g_test_add_func("/rtc/pipeline/screen-share-encrypted", test_screen_share_pipeline);
	g_test_add_func("/rtc/pipeline/swap-source", test_swap_source);
	g_test_add_func("/rtc/pipeline/program-audio", test_program_audio);
	g_test_add_func("/rtc/pipeline/program-video", test_program_video);
	g_test_add_func("/rtc/pipeline/decrypt-requests-keyframe", test_decrypt_requests_keyframe);
	g_test_add_data_func("/rtc/pipeline/webrtcbin-loopback", GUINT_TO_POINTER(FALSE), test_webrtcbin_loopback);
	g_test_add_data_func("/rtc/pipeline/webrtcbin-late-link", GUINT_TO_POINTER(TRUE), test_webrtcbin_loopback);
	g_test_add_func("/rtc/media/offer-answer-off-loop", test_offer_answer_off_loop);
	g_test_add_func("/rtc/media/states-off-loop", test_states_off_loop);
	g_test_add_func("/rtc/pipeline/swap-source-stalled", test_swap_stalled);
	g_test_add_func("/rtc/media/remote-pad-on-context", test_remote_pad_on_context);
	g_test_add_func("/rtc/media/remote-branch-ends", test_remote_branch_ends);
	g_test_add_func("/rtc/media/promise-hop-outlives-idle", test_promise_hop_outlives_idle);
	g_test_add_func("/rtc/media/stop-drops-queued-tracks", test_stop_drops_queued_tracks);
	return g_test_run();
}
