/* matrix-rtc-frame-element.c - the matrixrtcencrypt / matrixrtcdecrypt elements
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Two small GstElements that apply LiveKit frame encryption
 * (matrix-rtc-frame-crypto.c) to encoded frames:
 *
 *   ... ! opusenc ! matrixrtcencrypt ! rtpopuspay ! webrtcbin
 *   webrtcbin ! rtpopusdepay ! matrixrtcdecrypt ! opusdec ! ...
 *
 * They sit between encoder and payloader (decrypt: between depayloader
 * and decoder) so whole frames are encrypted, as LiveKit's insertable
 * streams do.  Caps, allocation queries and events pass through.  The
 * encryptor drops frames while no send key is selected (never sends
 * clear media); the decryptor drops every frame that does not
 * authenticate and counts it.
 *
 * matrixrtcvp8pay is a minimal RFC 7741 VP8 payloader for encrypted
 * frames.  GStreamer's rtpvp8pay parses the VP8 bitstream to find
 * partitions and refuses frames it cannot parse, which an encrypted frame
 * is (only its first 3/10 bytes are in clear).  Like libwebrtc's
 * packetiser under insertable streams, this one does not look inside the
 * frame: a one-byte payload descriptor (S bit on the first packet,
 * partition 0, no picture id) and MTU-sized fragments, marker on the last.
 * rtpvp8depay reassembles them unchanged.
 */

#include "rtc/matrix-rtc-frame-element-private.h"
#include <gst/rtp/rtp.h>
#include "rtc/matrix-rtc-frame-crypto.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

#define MATRIX_RTC_TYPE_FRAME_CRYPTOR (matrix_rtc_frame_cryptor_get_type ())
G_DECLARE_FINAL_TYPE(MatrixRtcFrameCryptor, matrix_rtc_frame_cryptor, MATRIX_RTC, FRAME_CRYPTOR, GstElement)

/* The decryptor is a subclass that only flips the direction. */
#define MATRIX_RTC_TYPE_FRAME_ENCRYPT (matrix_rtc_frame_encrypt_element_get_type ())
#define MATRIX_RTC_TYPE_FRAME_DECRYPT (matrix_rtc_frame_decrypt_element_get_type ())

G_GNUC_INTERNAL GType matrix_rtc_frame_encrypt_element_get_type(void);
G_GNUC_INTERNAL GType matrix_rtc_frame_decrypt_element_get_type(void);

struct _MatrixRtcFrameCryptor
{
	GstElement          parent_instance;

	GstPad             *sinkpad;
	GstPad             *srcpad;
	GMutex              lock;
	MatrixRtcKeyring   *keyring;
	gchar              *identity;
	MatrixRtcMediaKind  kind;
	guint32             ssrc;
	gint                processed;
	gint                dropped;
	gboolean            decrypt;
	gboolean            lost_frames;   /* decrypting: frames were dropped since the last keyframe request */
};

/*
 * request_keyframe:
 *
 * Asks the sender for a keyframe: an upstream GstForceKeyUnit, which
 * rtpsession turns into an RTCP PLI.  A video decryptor sends it once
 * it decrypts again after dropping frames (no media key yet, a key that
 * rotated): the dropped frames may have held the keyframe, and a
 * browser sends the next one only when asked, so the picture would
 * stay frozen.
 */
static void
request_keyframe(
	MatrixRtcFrameCryptor *self
){
	gst_pad_push_event(self->sinkpad, gst_event_new_custom(GST_EVENT_CUSTOM_UPSTREAM,
	                   gst_structure_new("GstForceKeyUnit", "all-headers", G_TYPE_BOOLEAN, FALSE, NULL)));
}

enum
{
	PROP_0,
	PROP_KEYRING,
	PROP_IDENTITY,
	PROP_MEDIA_KIND,
	PROP_SSRC,
	PROP_PROCESSED,
	PROP_DROPPED,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

static GstStaticPadTemplate sink_template = GST_STATIC_PAD_TEMPLATE("sink", GST_PAD_SINK, GST_PAD_ALWAYS,
                                                                    GST_STATIC_CAPS_ANY);
static GstStaticPadTemplate src_template = GST_STATIC_PAD_TEMPLATE("src", GST_PAD_SRC, GST_PAD_ALWAYS,
                                                                   GST_STATIC_CAPS_ANY);

G_DEFINE_TYPE(MatrixRtcFrameCryptor, matrix_rtc_frame_cryptor, GST_TYPE_ELEMENT)

/* The subclasses carry no state of their own. */
typedef MatrixRtcFrameCryptor      MatrixRtcFrameEncryptElement;
typedef MatrixRtcFrameCryptorClass MatrixRtcFrameEncryptElementClass;
typedef MatrixRtcFrameCryptor      MatrixRtcFrameDecryptElement;
typedef MatrixRtcFrameCryptorClass MatrixRtcFrameDecryptElementClass;

G_DEFINE_FINAL_TYPE(MatrixRtcFrameEncryptElement, matrix_rtc_frame_encrypt_element, MATRIX_RTC_TYPE_FRAME_CRYPTOR)
G_DEFINE_FINAL_TYPE(MatrixRtcFrameDecryptElement, matrix_rtc_frame_decrypt_element, MATRIX_RTC_TYPE_FRAME_CRYPTOR)

/* One buffer: encrypt or decrypt the whole frame, drop it on failure. */
static GstFlowReturn
cryptor_chain(
	GstPad    *pad,
	GstObject *parent,
	GstBuffer *buffer
){
	MatrixRtcFrameCryptor *self;
	g_autoptr(MatrixRtcKeyring) keyring = NULL;
	g_autofree gchar *identity = NULL;
	g_autoptr(GBytes) in = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	GstMapInfo map;
	GstBuffer *result;
	guint32 timestamp;

	self = MATRIX_RTC_FRAME_CRYPTOR(parent);
	g_mutex_lock(&self->lock);
	keyring = self->keyring != NULL ? g_object_ref(self->keyring) : NULL;
	identity = g_strdup(self->identity);
	g_mutex_unlock(&self->lock);

	if (keyring == NULL || identity == NULL || !gst_buffer_map(buffer, &map, GST_MAP_READ))
	{
		/* Not configured: never let clear media through. */
		g_atomic_int_inc(&self->dropped);
		gst_buffer_unref(buffer);
		return GST_FLOW_OK;
	}
	in = g_bytes_new(map.data, map.size);
	gst_buffer_unmap(buffer, &map);

	if (self->decrypt)
		out = matrix_rtc_frame_decrypt(keyring, identity, self->kind, in, NULL, &error);
	else
	{
		/* The IV's timestamp word: the PTS on the RTP clock of the kind. */
		timestamp = GST_BUFFER_PTS_IS_VALID(buffer)
			? (guint32)gst_util_uint64_scale(GST_BUFFER_PTS(buffer),
			                                 self->kind == MATRIX_RTC_MEDIA_KIND_AUDIO ? 48000 : 90000, GST_SECOND)
			: 0;
		out = matrix_rtc_frame_encrypt(keyring, identity, self->kind, self->ssrc, timestamp, in, &error);
	}
	if (out == NULL)
	{
		g_atomic_int_inc(&self->dropped);
		if (self->decrypt)
			self->lost_frames = TRUE;
		GST_LOG_OBJECT(self, "dropped a frame: %s", error->message);
		gst_buffer_unref(buffer);
		return GST_FLOW_OK;
	}
	if (self->decrypt && self->lost_frames)
	{
		/* decrypting again after drops: video restarts at a keyframe */
		self->lost_frames = FALSE;
		if (self->kind == MATRIX_RTC_MEDIA_KIND_VIDEO)
			request_keyframe(self);
	}
	result = gst_buffer_new_wrapped_bytes(out);
	gst_buffer_copy_into(result, buffer, GST_BUFFER_COPY_FLAGS | GST_BUFFER_COPY_TIMESTAMPS | GST_BUFFER_COPY_META,
	                     0, -1);
	gst_buffer_unref(buffer);
	g_atomic_int_inc(&self->processed);
	return gst_pad_push(self->srcpad, result);
}

static void
matrix_rtc_frame_cryptor_finalize(
	GObject *object
){
	MatrixRtcFrameCryptor *self;

	self = MATRIX_RTC_FRAME_CRYPTOR(object);
	g_clear_object(&self->keyring);
	g_free(self->identity);
	g_mutex_clear(&self->lock);
	G_OBJECT_CLASS(matrix_rtc_frame_cryptor_parent_class)->finalize(object);
}

static void
matrix_rtc_frame_cryptor_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixRtcFrameCryptor *self;

	self = MATRIX_RTC_FRAME_CRYPTOR(object);
	g_mutex_lock(&self->lock);
	switch (prop_id)
	{
	case PROP_KEYRING:
		g_set_object(&self->keyring, g_value_get_object(value));
		break;
	case PROP_IDENTITY:
		g_free(self->identity);
		self->identity = g_value_dup_string(value);
		break;
	case PROP_MEDIA_KIND:
		self->kind = g_value_get_enum(value);
		break;
	case PROP_SSRC:
		self->ssrc = g_value_get_uint(value);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
	g_mutex_unlock(&self->lock);
}

static void
matrix_rtc_frame_cryptor_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRtcFrameCryptor *self;

	self = MATRIX_RTC_FRAME_CRYPTOR(object);
	g_mutex_lock(&self->lock);
	switch (prop_id)
	{
	case PROP_KEYRING:
		g_value_set_object(value, self->keyring);
		break;
	case PROP_IDENTITY:
		g_value_set_string(value, self->identity);
		break;
	case PROP_MEDIA_KIND:
		g_value_set_enum(value, self->kind);
		break;
	case PROP_SSRC:
		g_value_set_uint(value, self->ssrc);
		break;
	case PROP_PROCESSED:
		g_value_set_uint(value, (guint)g_atomic_int_get(&self->processed));
		break;
	case PROP_DROPPED:
		g_value_set_uint(value, (guint)g_atomic_int_get(&self->dropped));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
	g_mutex_unlock(&self->lock);
}

static void
matrix_rtc_frame_cryptor_class_init(
	MatrixRtcFrameCryptorClass *klass
){
	GObjectClass *object_class;
	GstElementClass *element_class;

	object_class = G_OBJECT_CLASS(klass);
	element_class = GST_ELEMENT_CLASS(klass);
	object_class->finalize = matrix_rtc_frame_cryptor_finalize;
	object_class->set_property = matrix_rtc_frame_cryptor_set_property;
	object_class->get_property = matrix_rtc_frame_cryptor_get_property;

	properties[PROP_KEYRING] = g_param_spec_object("keyring", NULL, NULL, MATRIX_RTC_TYPE_KEYRING,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	properties[PROP_IDENTITY] = g_param_spec_string("identity", NULL, NULL, NULL,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	properties[PROP_MEDIA_KIND] = g_param_spec_enum("media-kind", NULL, NULL, MATRIX_RTC_TYPE_MEDIA_KIND,
		MATRIX_RTC_MEDIA_KIND_AUDIO, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	properties[PROP_SSRC] = g_param_spec_uint("ssrc", NULL, NULL, 0, G_MAXUINT32, 0,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	properties[PROP_PROCESSED] = g_param_spec_uint("processed", NULL, NULL, 0, G_MAXUINT, 0,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	properties[PROP_DROPPED] = g_param_spec_uint("dropped", NULL, NULL, 0, G_MAXUINT, 0,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	gst_element_class_add_static_pad_template(element_class, &sink_template);
	gst_element_class_add_static_pad_template(element_class, &src_template);
}

static void
matrix_rtc_frame_cryptor_init(
	MatrixRtcFrameCryptor *self
){
	g_mutex_init(&self->lock);
	self->sinkpad = gst_pad_new_from_static_template(&sink_template, "sink");
	gst_pad_set_chain_function(self->sinkpad, GST_DEBUG_FUNCPTR(cryptor_chain));
	GST_PAD_SET_PROXY_CAPS(self->sinkpad);
	GST_PAD_SET_PROXY_ALLOCATION(self->sinkpad);
	gst_element_add_pad(GST_ELEMENT(self), self->sinkpad);
	self->srcpad = gst_pad_new_from_static_template(&src_template, "src");
	GST_PAD_SET_PROXY_CAPS(self->srcpad);
	GST_PAD_SET_PROXY_ALLOCATION(self->srcpad);
	gst_element_add_pad(GST_ELEMENT(self), self->srcpad);
	if (!matrix_secure_random((guint8 *)&self->ssrc, sizeof self->ssrc, NULL))
		self->ssrc = 0;
}

static void
matrix_rtc_frame_encrypt_element_class_init(
	MatrixRtcFrameEncryptElementClass *klass
){
	gst_element_class_set_static_metadata(GST_ELEMENT_CLASS(klass), "MatrixRTC frame encryptor",
		"Filter/Encoder/Crypto", "LiveKit end-to-end frame encryption (AES-GCM) with MatrixRTC media keys",
		"matrix-glib");
}

static void
matrix_rtc_frame_encrypt_element_init(
	MatrixRtcFrameEncryptElement *self
){
	self->decrypt = FALSE;
}

static void
matrix_rtc_frame_decrypt_element_class_init(
	MatrixRtcFrameDecryptElementClass *klass
){
	gst_element_class_set_static_metadata(GST_ELEMENT_CLASS(klass), "MatrixRTC frame decryptor",
		"Filter/Decoder/Crypto", "LiveKit end-to-end frame decryption (AES-GCM) with MatrixRTC media keys",
		"matrix-glib");
}

static void
matrix_rtc_frame_decrypt_element_init(
	MatrixRtcFrameDecryptElement *self
){
	self->decrypt = TRUE;
}

/* ── matrixrtcvp8pay ─────────────────────────────────────────────────── */

#define MATRIX_RTC_TYPE_VP8_PAY (matrix_rtc_vp8_pay_get_type ())
G_DECLARE_FINAL_TYPE(MatrixRtcVp8Pay, matrix_rtc_vp8_pay, MATRIX_RTC, VP8_PAY, GstRTPBasePayload)

struct _MatrixRtcVp8Pay
{
	GstRTPBasePayload parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixRtcVp8Pay, matrix_rtc_vp8_pay, GST_TYPE_RTP_BASE_PAYLOAD)

static GstStaticPadTemplate vp8_sink_template = GST_STATIC_PAD_TEMPLATE("sink", GST_PAD_SINK, GST_PAD_ALWAYS,
	GST_STATIC_CAPS("video/x-vp8"));
static GstStaticPadTemplate vp8_src_template = GST_STATIC_PAD_TEMPLATE("src", GST_PAD_SRC, GST_PAD_ALWAYS,
	GST_STATIC_CAPS("application/x-rtp, media=(string)video, clock-rate=(int)90000, "
	                "encoding-name=(string)VP8, payload=(int)[ 96, 127 ]"));

static gboolean
vp8_pay_set_caps(
	GstRTPBasePayload *payload,
	GstCaps           *caps
){
	gst_rtp_base_payload_set_options(payload, "video", TRUE, "VP8", 90000);
	return gst_rtp_base_payload_set_outcaps(payload, NULL);
}

/* Fragments one (encrypted) frame without parsing it. */
static GstFlowReturn
vp8_pay_handle_buffer(
	GstRTPBasePayload *payload,
	GstBuffer         *buffer
){
	GstBufferList *list;
	GstMapInfo map;
	gsize offset;
	guint max;

	if (!gst_buffer_map(buffer, &map, GST_MAP_READ))
	{
		gst_buffer_unref(buffer);
		return GST_FLOW_ERROR;
	}
	max = gst_rtp_buffer_calc_payload_len(GST_RTP_BASE_PAYLOAD_MTU(payload), 0, 0);
	if (max < 2)
	{
		gst_buffer_unmap(buffer, &map);
		gst_buffer_unref(buffer);
		return GST_FLOW_ERROR;
	}
	max -= 1;   /* the payload descriptor */
	list = gst_buffer_list_new();
	offset = 0;
	do
	{
		GstRTPBuffer rtp = GST_RTP_BUFFER_INIT;
		GstBuffer *out;
		guint8 *data;
		gsize chunk;

		chunk = MIN((gsize)max, map.size - offset);
		out = gst_rtp_base_payload_allocate_output_buffer(payload, (guint)(chunk + 1), 0, 0);
		gst_rtp_buffer_map(out, GST_MAP_WRITE, &rtp);
		data = gst_rtp_buffer_get_payload(&rtp);
		/* X=0 R=0 N=0 S=start-of-partition PID=0 */
		data[0] = offset == 0 ? 0x10 : 0x00;
		memcpy(data + 1, map.data + offset, chunk);
		offset += chunk;
		gst_rtp_buffer_set_marker(&rtp, offset >= map.size);
		gst_rtp_buffer_unmap(&rtp);
		GST_BUFFER_PTS(out) = GST_BUFFER_PTS(buffer);
		gst_buffer_list_add(list, out);
	} while (offset < map.size);
	gst_buffer_unmap(buffer, &map);
	gst_buffer_unref(buffer);
	return gst_rtp_base_payload_push_list(payload, list);
}

static void
matrix_rtc_vp8_pay_class_init(
	MatrixRtcVp8PayClass *klass
){
	GstElementClass *element_class;
	GstRTPBasePayloadClass *payload_class;

	element_class = GST_ELEMENT_CLASS(klass);
	payload_class = GST_RTP_BASE_PAYLOAD_CLASS(klass);
	payload_class->set_caps = vp8_pay_set_caps;
	payload_class->handle_buffer = vp8_pay_handle_buffer;
	gst_element_class_add_static_pad_template(element_class, &vp8_sink_template);
	gst_element_class_add_static_pad_template(element_class, &vp8_src_template);
	gst_element_class_set_static_metadata(element_class, "MatrixRTC VP8 payloader",
		"Codec/Payloader/Network/RTP", "RFC 7741 VP8 payloader for end-to-end encrypted frames", "matrix-glib");
}

static void
matrix_rtc_vp8_pay_init(
	MatrixRtcVp8Pay *self
){
}

/* Registers the elements with GStreamer (once). */
gboolean
matrix_rtc_frame_elements_register_internal(void)
{
	return gst_element_register(NULL, "matrixrtcencrypt", GST_RANK_NONE, MATRIX_RTC_TYPE_FRAME_ENCRYPT) &&
	       gst_element_register(NULL, "matrixrtcdecrypt", GST_RANK_NONE, MATRIX_RTC_TYPE_FRAME_DECRYPT) &&
	       gst_element_register(NULL, "matrixrtcvp8pay", GST_RANK_NONE, MATRIX_RTC_TYPE_VP8_PAY);
}
