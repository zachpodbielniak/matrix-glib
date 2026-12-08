/* matrix-rtc-media.c - the GStreamer webrtcbin media engine of a call
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * LiveKit uses two peer connections: a publisher (we offer, the SFU
 * answers) carrying our tracks, and a subscriber (the SFU offers, we
 * answer) carrying everyone else's.  Both are webrtcbin elements in one
 * pipeline:
 *
 *   publisher   src ! convert ! valve ! opusenc|vp8enc ! matrixrtcencrypt
 *               ! rtpopuspay|rtpvp8pay ! webrtcbin(publisher)
 *   subscriber  webrtcbin(subscriber) ! rtp*depay ! matrixrtcdecrypt
 *               ! opusdec|vp8dec ! convert ! <sink>
 *
 * The encrypt/decrypt elements are left out only when the call is
 * explicitly unencrypted.  Each published track's SDP msid is rewritten to
 * "<cid> <cid>" so the SFU can match it to our AddTrackRequest.  A remote
 * track's sender is found from its msid (LiveKit: "<participant sid>|<track
 * sid> <track sid>") through the call's identity function, which also
 * selects the decryption keys.  Sinks come from the call's sink function
 * or default to autoaudiosink and an RGBA appsink the frontend can pull
 * from (no GTK dependency).
 *
 * webrtcbin needs libnice's GStreamer elements (nicesrc/nicesink) for ICE;
 * without them the engine reports MATRIX_ERROR_NOT_SUPPORTED.
 */

#include "rtc/matrix-rtc-media-private.h"
#include "rtc/matrix-rtc-private.h"

#define GST_USE_UNSTABLE_API
#include <gst/webrtc/webrtc.h>
#include <gst/sdp/sdp.h>
#include <string.h>

typedef struct
{
	MatrixRtcMediaKind  kind;
	gchar              *cid;
	GstElement         *valve;
	GstPad             *webrtc_pad;
} LocalTrack;

struct _MatrixRtcMedia
{
	GObject                     parent_instance;

	GstElement                 *pipeline;
	GstElement                 *publisher;
	GstElement                 *subscriber;
	MatrixRtcKeyring           *keyring;
	gchar                      *identity;
	gboolean                    encrypted;
	GPtrArray                  *local;       /* LocalTrack */
	GHashTable                 *remote_msid; /* mid -> "stream track" */
	MatrixRtcMediaIdentityFunc  identity_func;
	gpointer                    identity_data;
	MatrixRtcMediaSinkFunc      sink_func;
	gpointer                    sink_data;
	gboolean                    muted[2];
};

enum
{
	SIGNAL_PUBLISHER_OFFER,
	SIGNAL_SUBSCRIBER_ANSWER,
	SIGNAL_ICE_CANDIDATE,
	SIGNAL_REMOTE_SINK,
	SIGNAL_ERROR,
	N_SIGNALS
};

static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcMedia, matrix_rtc_media, G_TYPE_OBJECT)

static void
local_track_free(
	gpointer data
){
	LocalTrack *t;

	t = data;
	g_free(t->cid);
	g_clear_object(&t->webrtc_pad);
	g_free(t);
}

static void
matrix_rtc_media_dispose(
	GObject *object
){
	MatrixRtcMedia *self;

	self = MATRIX_RTC_MEDIA(object);
	matrix_rtc_media_stop(self);
	g_clear_object(&self->pipeline);
	g_clear_object(&self->keyring);
	G_OBJECT_CLASS(matrix_rtc_media_parent_class)->dispose(object);
}

static void
matrix_rtc_media_finalize(
	GObject *object
){
	MatrixRtcMedia *self;

	self = MATRIX_RTC_MEDIA(object);
	g_free(self->identity);
	g_ptr_array_unref(self->local);
	g_hash_table_unref(self->remote_msid);
	G_OBJECT_CLASS(matrix_rtc_media_parent_class)->finalize(object);
}

static void
matrix_rtc_media_class_init(
	MatrixRtcMediaClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_rtc_media_dispose;
	object_class->finalize = matrix_rtc_media_finalize;

	/* publisher-offer(sdp): send as SignalRequest.offer */
	signals[SIGNAL_PUBLISHER_OFFER] = g_signal_new("publisher-offer", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST,
		0, NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_STRING);
	/* subscriber-answer(sdp): send as SignalRequest.answer */
	signals[SIGNAL_SUBSCRIBER_ANSWER] = g_signal_new("subscriber-answer", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_STRING);
	/* ice-candidate(target, candidate_init JSON): send as a trickle */
	signals[SIGNAL_ICE_CANDIDATE] = g_signal_new("ice-candidate", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_UINT, G_TYPE_STRING);
	/* remote-sink(identity, kind, sink): a remote track is playing */
	signals[SIGNAL_REMOTE_SINK] = g_signal_new("remote-sink", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 3, G_TYPE_STRING, MATRIX_RTC_TYPE_MEDIA_KIND, GST_TYPE_ELEMENT);
	/* error(GError) */
	signals[SIGNAL_ERROR] = g_signal_new("error", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_ERROR);
}

static void
matrix_rtc_media_init(
	MatrixRtcMedia *self
){
	self->local = g_ptr_array_new_with_free_func(local_track_free);
	self->remote_msid = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
}

/* webrtcbin, the codecs and libnice's elements must all be present. */
gboolean
matrix_rtc_media_is_available(
	GError **error
){
	static const gchar * const needed[] = {
		"webrtcbin", "nicesrc", "nicesink", "opusenc", "opusdec", "rtpopuspay", "rtpopusdepay",
		"vp8enc", "vp8dec", "rtpvp8pay", "rtpvp8depay", "valve", "audioconvert", "audioresample",
		"videoconvert", "appsink", NULL
	};
	guint i;

	if (!matrix_rtc_init(error))
		return FALSE;
	for (i = 0; needed[i] != NULL; i++)
	{
		g_autoptr(GstElementFactory) factory = NULL;

		factory = gst_element_factory_find(needed[i]);
		if (factory == NULL)
		{
			g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
			            "The GStreamer element %s is missing (webrtcbin needs gst-plugins-bad, "
			            "libnice's GStreamer plugin and the opus/vpx plugins)", needed[i]);
			return FALSE;
		}
	}
	return TRUE;
}

static void
emit_error(
	MatrixRtcMedia *self,
	const gchar    *message
){
	g_autoptr(GError) error = NULL;

	error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_FAILED, message);
	g_signal_emit(self, signals[SIGNAL_ERROR], 0, error);
}

/* ── ICE ─────────────────────────────────────────────────────────────── */

typedef struct
{
	MatrixRtcMedia *self;
	guint           target;
	guint           mline;
	gchar          *candidate;
} CandidateData;

static gboolean
emit_candidate_idle(
	gpointer data
){
	CandidateData *c;
	g_autoptr(JsonObject) init = NULL;
	g_autofree gchar *json = NULL;
	g_autoptr(GstWebRTCRTPTransceiver) trans = NULL;
	gchar *mid;

	c = data;
	init = json_object_new();
	json_object_set_string_member(init, "candidate", c->candidate);
	json_object_set_int_member(init, "sdpMLineIndex", c->mline);
	g_signal_emit_by_name(c->target == MATRIX_RTC_LK_TARGET_PUBLISHER ? c->self->publisher : c->self->subscriber,
	                      "get-transceiver", (gint)c->mline, &trans);
	mid = NULL;
	if (trans != NULL)
		g_object_get(trans, "mid", &mid, NULL);
	if (mid != NULL)
		json_object_set_string_member(init, "sdpMid", mid);
	g_free(mid);
	json = matrix_rtc_json_to_string(init);
	g_signal_emit(c->self, signals[SIGNAL_ICE_CANDIDATE], 0, c->target, json);
	g_object_unref(c->self);
	g_free(c->candidate);
	g_free(c);
	return G_SOURCE_REMOVE;
}

/* webrtcbin calls this from its own thread: hop to the main context. */
static void
on_ice_candidate(
	GstElement *webrtc,
	guint       mline,
	gchar      *candidate,
	gpointer    user_data
){
	MatrixRtcMedia *self;
	CandidateData *c;

	self = user_data;
	c = g_new0(CandidateData, 1);
	c->self = g_object_ref(self);
	c->target = webrtc == self->publisher ? MATRIX_RTC_LK_TARGET_PUBLISHER : MATRIX_RTC_LK_TARGET_SUBSCRIBER;
	c->mline = mline;
	c->candidate = g_strdup(candidate);
	g_main_context_invoke(NULL, emit_candidate_idle, c);
}

void
matrix_rtc_media_set_ice_servers(
	MatrixRtcMedia *self,
	GPtrArray      *servers
){
	gboolean stun_set;
	guint i;

	stun_set = FALSE;
	for (i = 0; servers != NULL && i < servers->len; i++)
	{
		MatrixRtcLkIceServer *s;
		guint u;

		s = g_ptr_array_index(servers, i);
		for (u = 0; s->urls != NULL && s->urls[u] != NULL; u++)
		{
			const gchar *url;

			url = s->urls[u];
			if (g_str_has_prefix(url, "stun:") && !stun_set)
			{
				g_autofree gchar *stun = NULL;

				stun = g_strconcat("stun://", url + 5, NULL);
				g_object_set(self->publisher, "stun-server", stun, NULL);
				g_object_set(self->subscriber, "stun-server", stun, NULL);
				stun_set = TRUE;
			}
			else if ((g_str_has_prefix(url, "turn:") || g_str_has_prefix(url, "turns:")) && s->username != NULL &&
			         s->credential != NULL)
			{
				g_autofree gchar *user = NULL;
				g_autofree gchar *pass = NULL;
				g_autofree gchar *turn = NULL;
				const gchar *rest;
				gboolean ok;

				rest = strchr(url, ':') + 1;
				user = g_uri_escape_string(s->username, NULL, FALSE);
				pass = g_uri_escape_string(s->credential, NULL, FALSE);
				turn = g_strdup_printf("%s://%s:%s@%s", g_str_has_prefix(url, "turns:") ? "turns" : "turn",
				                       user, pass, rest);
				g_signal_emit_by_name(self->publisher, "add-turn-server", turn, &ok);
				g_signal_emit_by_name(self->subscriber, "add-turn-server", turn, &ok);
				matrix_secure_wipe(turn, strlen(turn));
				matrix_secure_wipe(pass, strlen(pass));
			}
		}
	}
}

gboolean
matrix_rtc_media_add_ice_candidate(
	MatrixRtcMedia *self,
	guint           target,
	const gchar    *candidate_init,
	GError        **error
){
	g_autoptr(JsonObject) init = NULL;
	const gchar *candidate;
	gint64 mline;

	init = matrix_rtc_json_parse(candidate_init, -1, error);
	if (init == NULL)
		return FALSE;
	candidate = matrix_rtc_json_string(init, "candidate");
	if (candidate == NULL || strlen(candidate) > 2048 || target > MATRIX_RTC_LK_TARGET_SUBSCRIBER)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed ICE candidate");
		return FALSE;
	}
	if (!matrix_rtc_json_int(init, "sdpMLineIndex", &mline) || mline < 0 || mline > 255)
		mline = 0;   /* max-bundle: everything rides the first m-line */
	if (*candidate == '\0')
		return TRUE;  /* end of candidates */
	g_signal_emit_by_name(target == MATRIX_RTC_LK_TARGET_PUBLISHER ? self->publisher : self->subscriber,
	                      "add-ice-candidate", (guint)mline, candidate);
	return TRUE;
}

/* ── Remote tracks ───────────────────────────────────────────────────── */

static GstElement *
make(
	const gchar *factory
){
	return gst_element_factory_make(factory, NULL);
}

/* The default sink: speakers for audio, an RGBA appsink for video. */
static GstElement *
default_sink(
	MatrixRtcMediaKind kind
){
	GstElement *sink;

	if (kind == MATRIX_RTC_MEDIA_KIND_AUDIO)
		return make("autoaudiosink");
	sink = make("appsink");
	if (sink != NULL)
	{
		g_autoptr(GstCaps) caps = NULL;

		caps = gst_caps_new_simple("video/x-raw", "format", G_TYPE_STRING, "RGBA", NULL);
		g_object_set(sink, "caps", caps, "drop", TRUE, "max-buffers", 2, "sync", FALSE, NULL);
	}
	return sink;
}

typedef struct
{
	MatrixRtcMedia     *self;
	GstPad             *pad;
	gchar              *identity;
	MatrixRtcMediaKind  kind;
} RemoteData;

/* Builds depay ! decrypt ! decode ! convert ! sink for a new pad (main
 * context, so the identity/sink callbacks run there). */
static gboolean
attach_remote_idle(
	gpointer data
){
	RemoteData *r;
	MatrixRtcMedia *self;
	GstElement *depay;
	GstElement *decrypt;
	GstElement *decode;
	GstElement *convert;
	GstElement *resample;
	GstElement *sink;
	GstPad *sinkpad;
	gboolean audio;

	r = data;
	self = r->self;
	audio = r->kind == MATRIX_RTC_MEDIA_KIND_AUDIO;
	depay = make(audio ? "rtpopusdepay" : "rtpvp8depay");
	decode = make(audio ? "opusdec" : "vp8dec");
	convert = make(audio ? "audioconvert" : "videoconvert");
	resample = audio ? make("audioresample") : make("identity");
	decrypt = self->encrypted ? make("matrixrtcdecrypt") : make("identity");
	sink = self->sink_func != NULL ? self->sink_func(r->identity, r->kind, self->sink_data) : NULL;
	if (sink == NULL)
		sink = default_sink(r->kind);
	if (depay == NULL || decode == NULL || convert == NULL || resample == NULL || decrypt == NULL || sink == NULL)
	{
		emit_error(self, "Could not build the decoding branch of a remote track");
		goto out;
	}
	if (self->encrypted)
		g_object_set(decrypt, "keyring", self->keyring, "identity", r->identity, "media-kind", r->kind, NULL);
	gst_object_ref_sink(sink);
	gst_bin_add_many(GST_BIN(self->pipeline), depay, decrypt, decode, convert, resample, sink, NULL);
	if (!gst_element_link_many(depay, decrypt, decode, convert, resample, sink, NULL))
		emit_error(self, "Could not link the decoding branch of a remote track");
	gst_element_sync_state_with_parent(depay);
	gst_element_sync_state_with_parent(decrypt);
	gst_element_sync_state_with_parent(decode);
	gst_element_sync_state_with_parent(convert);
	gst_element_sync_state_with_parent(resample);
	gst_element_sync_state_with_parent(sink);
	sinkpad = gst_element_get_static_pad(depay, "sink");
	if (gst_pad_link(r->pad, sinkpad) != GST_PAD_LINK_OK)
		emit_error(self, "Could not link a remote track");
	gst_object_unref(sinkpad);
	g_signal_emit(self, signals[SIGNAL_REMOTE_SINK], 0, r->identity, r->kind, sink);
	gst_object_unref(sink);
	depay = decrypt = decode = convert = resample = sink = NULL;
out:
	if (depay != NULL)
	{
		/* Partial construction: drop what was made. */
		gst_object_unref(gst_object_ref_sink(depay));
	}
	if (decode != NULL)
		gst_object_unref(gst_object_ref_sink(decode));
	if (convert != NULL)
		gst_object_unref(gst_object_ref_sink(convert));
	if (resample != NULL)
		gst_object_unref(gst_object_ref_sink(resample));
	if (decrypt != NULL)
		gst_object_unref(gst_object_ref_sink(decrypt));
	if (sink != NULL)
		gst_object_unref(gst_object_ref_sink(sink));
	gst_object_unref(r->pad);
	g_free(r->identity);
	g_object_unref(r->self);
	g_free(r);
	return G_SOURCE_REMOVE;
}

static void
on_subscriber_pad(
	GstElement *webrtc,
	GstPad     *pad,
	gpointer    user_data
){
	MatrixRtcMedia *self;
	g_autoptr(GstCaps) caps = NULL;
	g_autoptr(GstWebRTCRTPTransceiver) trans = NULL;
	g_autofree gchar *mid = NULL;
	g_auto(GStrv) msid = NULL;
	GstStructure *s;
	const gchar *media;
	const gchar *encoding;
	const gchar *stream;
	const gchar *track;
	RemoteData *r;
	gchar *identity;

	self = user_data;
	if (GST_PAD_DIRECTION(pad) != GST_PAD_SRC)
		return;
	caps = gst_pad_get_current_caps(pad);
	if (caps == NULL)
		caps = gst_pad_query_caps(pad, NULL);
	s = caps != NULL && gst_caps_get_size(caps) > 0 ? gst_caps_get_structure(caps, 0) : NULL;
	media = s != NULL ? gst_structure_get_string(s, "media") : NULL;
	encoding = s != NULL ? gst_structure_get_string(s, "encoding-name") : NULL;
	if (g_strcmp0(media, "audio") == 0 && g_ascii_strcasecmp(encoding != NULL ? encoding : "", "OPUS") != 0)
		media = NULL;
	if (g_strcmp0(media, "video") == 0 && g_ascii_strcasecmp(encoding != NULL ? encoding : "", "VP8") != 0)
		media = NULL;
	if (media == NULL)
	{
		emit_error(self, "A remote track uses an unsupported codec (only Opus and VP8 are)");
		return;
	}
	g_object_get(pad, "transceiver", &trans, NULL);
	if (trans != NULL)
		g_object_get(trans, "mid", &mid, NULL);
	/* "stream track" from the offer's a=msid for this mid. */
	if (mid != NULL && g_hash_table_lookup(self->remote_msid, mid) != NULL)
		msid = g_strsplit(g_hash_table_lookup(self->remote_msid, mid), " ", 2);
	stream = msid != NULL && msid[0] != NULL ? msid[0] : "";
	track = msid != NULL && msid[0] != NULL && msid[1] != NULL ? msid[1] : "";
	identity = self->identity_func != NULL ? self->identity_func(track, stream, self->identity_data) : NULL;
	if (identity == NULL)
	{
		emit_error(self, "A remote track does not belong to a known call member");
		return;
	}
	r = g_new0(RemoteData, 1);
	r->self = g_object_ref(self);
	r->pad = gst_object_ref(pad);
	r->identity = identity;
	r->kind = strcmp(media, "audio") == 0 ? MATRIX_RTC_MEDIA_KIND_AUDIO : MATRIX_RTC_MEDIA_KIND_VIDEO;
	g_main_context_invoke(NULL, attach_remote_idle, r);
}

/* ── Construction ────────────────────────────────────────────────────── */

MatrixRtcMedia *
matrix_rtc_media_new(
	MatrixRtcKeyring *keyring,
	const gchar      *identity,
	gboolean          encrypted,
	GError          **error
){
	g_autoptr(MatrixRtcMedia) self = NULL;

	if (!matrix_rtc_media_is_available(error))
		return NULL;
	self = g_object_new(MATRIX_RTC_TYPE_MEDIA, NULL);
	self->keyring = keyring != NULL ? g_object_ref(keyring) : NULL;
	self->identity = g_strdup(identity);
	self->encrypted = encrypted;
	if (encrypted && keyring == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Encrypted media needs a keyring");
		return NULL;
	}
	self->pipeline = gst_object_ref_sink(gst_pipeline_new("matrix-rtc-call"));
	self->publisher = make("webrtcbin");
	self->subscriber = make("webrtcbin");
	if (self->publisher == NULL || self->subscriber == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "webrtcbin could not be created");
		return NULL;
	}
	matrix_rtc_media_harden_webrtcbin(self->publisher);
	matrix_rtc_media_harden_webrtcbin(self->subscriber);
	g_object_set(self->publisher, "bundle-policy", GST_WEBRTC_BUNDLE_POLICY_MAX_BUNDLE, NULL);
	g_object_set(self->subscriber, "bundle-policy", GST_WEBRTC_BUNDLE_POLICY_MAX_BUNDLE, NULL);
	gst_bin_add_many(GST_BIN(self->pipeline), self->publisher, self->subscriber, NULL);
	g_signal_connect(self->publisher, "on-ice-candidate", G_CALLBACK(on_ice_candidate), self);
	g_signal_connect(self->subscriber, "on-ice-candidate", G_CALLBACK(on_ice_candidate), self);
	g_signal_connect(self->subscriber, "pad-added", G_CALLBACK(on_subscriber_pad), self);
	return g_steal_pointer(&self);
}

void
matrix_rtc_media_set_identity_func(
	MatrixRtcMedia             *self,
	MatrixRtcMediaIdentityFunc  func,
	gpointer                    user_data
){
	self->identity_func = func;
	self->identity_data = user_data;
}

void
matrix_rtc_media_set_sink_func(
	MatrixRtcMedia         *self,
	MatrixRtcMediaSinkFunc  func,
	gpointer                user_data
){
	self->sink_func = func;
	self->sink_data = user_data;
}

GstElement *
matrix_rtc_media_get_pipeline(
	MatrixRtcMedia *self
){
	return self->pipeline;
}

/* Adds a local track: @source (or the default device source) through the
 * encoder, the encryptor and the payloader into the publisher. */
gboolean
matrix_rtc_media_add_local_track(
	MatrixRtcMedia     *self,
	MatrixRtcMediaKind  kind,
	const gchar        *cid,
	GstElement         *source,
	GError            **error
){
	GstElement *convert;
	GstElement *resample;
	GstElement *valve;
	GstElement *encode;
	GstElement *encrypt;
	GstElement *pay;
	GstElement *queue;
	GstPad *srcpad;
	GstPad *webrtc_pad;
	g_autoptr(GstWebRTCRTPTransceiver) trans = NULL;
	gboolean audio;
	LocalTrack *t;

	audio = kind == MATRIX_RTC_MEDIA_KIND_AUDIO;
	if (source == NULL)
		source = make(audio ? "autoaudiosrc" : "autovideosrc");
	convert = make(audio ? "audioconvert" : "videoconvert");
	resample = make(audio ? "audioresample" : "videoscale");
	valve = make("valve");
	encode = make(audio ? "opusenc" : "vp8enc");
	encrypt = self->encrypted ? make("matrixrtcencrypt") : make("identity");
	/* Encrypted VP8 cannot go through rtpvp8pay (it parses the frame). */
	pay = make(audio ? "rtpopuspay" : self->encrypted ? "matrixrtcvp8pay" : "rtpvp8pay");
	queue = make("queue");
	if (source == NULL || convert == NULL || resample == NULL || valve == NULL || encode == NULL || encrypt == NULL ||
	    pay == NULL || queue == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "Could not build the media source");
		return FALSE;
	}
	if (!audio)
		g_object_set(encode, "deadline", (gint64)1, "error-resilient", 1, "keyframe-max-dist", 60, NULL);
	g_object_set(pay, "pt", audio ? 111 : 96, NULL);
	g_object_set(valve, "drop", self->muted[kind], NULL);
	if (self->encrypted)
		g_object_set(encrypt, "keyring", self->keyring, "identity", self->identity, "media-kind", kind, NULL);
	gst_bin_add_many(GST_BIN(self->pipeline), source, convert, resample, valve, encode, encrypt, pay, queue, NULL);
	if (!gst_element_link_many(source, convert, resample, valve, encode, encrypt, pay, queue, NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "Could not link the media source");
		return FALSE;
	}
	webrtc_pad = gst_element_request_pad_simple(self->publisher, "sink_%u");
	srcpad = gst_element_get_static_pad(queue, "src");
	if (webrtc_pad == NULL || gst_pad_link(srcpad, webrtc_pad) != GST_PAD_LINK_OK)
	{
		g_clear_object(&srcpad);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "Could not link the media source to webrtcbin");
		return FALSE;
	}
	gst_object_unref(srcpad);
	g_object_set(webrtc_pad, "msid", cid, NULL);
	g_object_get(webrtc_pad, "transceiver", &trans, NULL);
	if (trans != NULL)
		g_object_set(trans, "direction", GST_WEBRTC_RTP_TRANSCEIVER_DIRECTION_SENDONLY, NULL);
	t = g_new0(LocalTrack, 1);
	t->kind = kind;
	t->cid = g_strdup(cid);
	t->valve = valve;
	t->webrtc_pad = webrtc_pad;
	g_ptr_array_add(self->local, t);
	return TRUE;
}

gboolean
matrix_rtc_media_start(
	MatrixRtcMedia *self,
	GError        **error
){
	if (gst_element_set_state(self->pipeline, GST_STATE_PLAYING) == GST_STATE_CHANGE_FAILURE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "The media pipeline failed to start");
		return FALSE;
	}
	return TRUE;
}

void
matrix_rtc_media_stop(
	MatrixRtcMedia *self
){
	if (self->pipeline != NULL)
		gst_element_set_state(self->pipeline, GST_STATE_NULL);
}

void
matrix_rtc_media_set_muted(
	MatrixRtcMedia     *self,
	MatrixRtcMediaKind  kind,
	gboolean            muted
){
	guint i;

	self->muted[kind] = muted;
	for (i = 0; i < self->local->len; i++)
	{
		LocalTrack *t;

		t = g_ptr_array_index(self->local, i);
		if (t->kind == kind)
			g_object_set(t->valve, "drop", muted, NULL);
	}
}

/* ── Negotiation ─────────────────────────────────────────────────────── */

/* Rewrites each published m-line's msid to "<cid> <cid>". */
static void
rewrite_msids(
	MatrixRtcMedia   *self,
	GstSDPMessage    *sdp
){
	guint m;

	for (m = 0; m < gst_sdp_message_medias_len(sdp); m++)
	{
		GstSDPMedia *media;
		g_autoptr(GstWebRTCRTPTransceiver) trans = NULL;
		g_autofree gchar *msid = NULL;
		const gchar *cid;
		guint a;
		guint i;

		media = (GstSDPMedia *)gst_sdp_message_get_media(sdp, m);
		cid = NULL;
		for (i = 0; i < self->local->len && cid == NULL; i++)
		{
			LocalTrack *t;
			g_autoptr(GstWebRTCRTPTransceiver) tt = NULL;
			guint mline;

			t = g_ptr_array_index(self->local, i);
			g_object_get(t->webrtc_pad, "transceiver", &tt, NULL);
			if (tt == NULL)
				continue;
			g_object_get(tt, "mlineindex", &mline, NULL);
			if (mline == m)
				cid = t->cid;
		}
		if (cid == NULL)
			continue;
		for (a = gst_sdp_media_attributes_len(media); a > 0; a--)
			if (g_strcmp0(gst_sdp_media_get_attribute(media, a - 1)->key, "msid") == 0)
				gst_sdp_media_remove_attribute(media, a - 1);
		msid = g_strdup_printf("%s %s", cid, cid);
		gst_sdp_media_add_attribute(media, "msid", msid);
	}
}

static void
on_offer_created(
	GstPromise *promise,
	gpointer    user_data
){
	MatrixRtcMedia *self;
	GstWebRTCSessionDescription *offer;
	const GstStructure *reply;
	g_autofree gchar *text = NULL;

	self = user_data;
	offer = NULL;
	reply = gst_promise_get_reply(promise);
	if (reply != NULL)
		gst_structure_get(reply, "offer", GST_TYPE_WEBRTC_SESSION_DESCRIPTION, &offer, NULL);
	gst_promise_unref(promise);
	if (offer == NULL)
	{
		emit_error(self, "webrtcbin could not create an offer");
		g_object_unref(self);
		return;
	}
	rewrite_msids(self, offer->sdp);
	g_signal_emit_by_name(self->publisher, "set-local-description", offer, NULL);
	text = gst_sdp_message_as_text(offer->sdp);
	gst_webrtc_session_description_free(offer);
	g_signal_emit(self, signals[SIGNAL_PUBLISHER_OFFER], 0, text);
	g_object_unref(self);
}

static gboolean
create_offer_idle(
	gpointer data
){
	MatrixRtcMedia *self;
	GstPromise *promise;

	self = data;
	/* webrtcbin answers the promise from its own thread; waiting here
	 * keeps the result on the main context. */
	promise = gst_promise_new();
	g_signal_emit_by_name(self->publisher, "create-offer", NULL, promise);
	gst_promise_wait(promise);
	on_offer_created(promise, self);
	return G_SOURCE_REMOVE;
}

/* Creates the publisher offer; "publisher-offer" is emitted with it. */
void
matrix_rtc_media_create_offer(
	MatrixRtcMedia *self
){
	g_idle_add(create_offer_idle, g_object_ref(self));
}

static GstWebRTCSessionDescription *
parse_sdp(
	GstWebRTCSDPType  type,
	const gchar      *text,
	GError          **error
){
	GstSDPMessage *sdp;

	if (text == NULL || strlen(text) > MATRIX_RTC_LK_MAX_SDP ||
	    gst_sdp_message_new_from_text(text, &sdp) != GST_SDP_OK)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed SDP");
		return NULL;
	}
	return gst_webrtc_session_description_new(type, sdp);
}

gboolean
matrix_rtc_media_set_publisher_answer(
	MatrixRtcMedia *self,
	const gchar    *sdp,
	GError        **error
){
	GstWebRTCSessionDescription *answer;

	answer = parse_sdp(GST_WEBRTC_SDP_TYPE_ANSWER, sdp, error);
	if (answer == NULL)
		return FALSE;
	g_signal_emit_by_name(self->publisher, "set-remote-description", answer, NULL);
	gst_webrtc_session_description_free(answer);
	return TRUE;
}

/* Applies the SFU's subscriber offer and answers it ("subscriber-answer"). */
gboolean
matrix_rtc_media_set_subscriber_offer(
	MatrixRtcMedia *self,
	const gchar    *sdp,
	GError        **error
){
	GstWebRTCSessionDescription *offer;
	GstWebRTCSessionDescription *answer;
	const GstStructure *reply;
	GstPromise *promise;
	g_autofree gchar *text = NULL;
	guint m;

	offer = parse_sdp(GST_WEBRTC_SDP_TYPE_OFFER, sdp, error);
	if (offer == NULL)
		return FALSE;
	/* Remember each m-line's msid (who sends it). */
	for (m = 0; m < gst_sdp_message_medias_len(offer->sdp); m++)
	{
		const GstSDPMedia *media;
		const gchar *mid;
		const gchar *msid;

		media = gst_sdp_message_get_media(offer->sdp, m);
		mid = gst_sdp_media_get_attribute_val(media, "mid");
		msid = gst_sdp_media_get_attribute_val(media, "msid");
		if (mid != NULL && msid != NULL && strlen(mid) <= 64 && strlen(msid) <= 512)
			g_hash_table_replace(self->remote_msid, g_strdup(mid), g_strdup(msid));
	}
	promise = gst_promise_new();
	g_signal_emit_by_name(self->subscriber, "set-remote-description", offer, promise);
	gst_promise_wait(promise);
	gst_promise_unref(promise);
	gst_webrtc_session_description_free(offer);

	promise = gst_promise_new();
	g_signal_emit_by_name(self->subscriber, "create-answer", NULL, promise);
	gst_promise_wait(promise);
	answer = NULL;
	reply = gst_promise_get_reply(promise);
	if (reply != NULL)
		gst_structure_get(reply, "answer", GST_TYPE_WEBRTC_SESSION_DESCRIPTION, &answer, NULL);
	gst_promise_unref(promise);
	if (answer == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "webrtcbin could not answer the SFU offer");
		return FALSE;
	}
	g_signal_emit_by_name(self->subscriber, "set-local-description", answer, NULL);
	text = gst_sdp_message_as_text(answer->sdp);
	gst_webrtc_session_description_free(answer);
	g_signal_emit(self, signals[SIGNAL_SUBSCRIBER_ANSWER], 0, text);
	return TRUE;
}

/*
 * matrix_rtc_media_harden_webrtcbin:
 *
 * webrtcbin's ICE implementation (GstWebRTCNice) exposes its NiceAgent as
 * the "agent" property; NiceAgent's "upnp" defaults to TRUE, which makes
 * libnice try to map ports on the local router (UPnP IGD) while gathering.
 * That is a needless exposure for a client that reaches an SFU, so it is
 * switched off before any candidate is gathered.  Both properties are
 * looked up rather than assumed, so another ICE implementation is left
 * untouched.
 */
void
matrix_rtc_media_harden_webrtcbin(
	GstElement *webrtcbin
){
	GObject *ice;
	GObject *agent;

	ice = NULL;
	agent = NULL;
	if (webrtcbin == NULL || g_object_class_find_property(G_OBJECT_GET_CLASS(webrtcbin), "ice-agent") == NULL)
		return;
	g_object_get(webrtcbin, "ice-agent", &ice, NULL);
	if (ice != NULL && g_object_class_find_property(G_OBJECT_GET_CLASS(ice), "agent") != NULL)
		g_object_get(ice, "agent", &agent, NULL);
	if (agent != NULL && g_object_class_find_property(G_OBJECT_GET_CLASS(agent), "upnp") != NULL)
		g_object_set(agent, "upnp", FALSE, NULL);
	g_clear_object(&agent);
	g_clear_object(&ice);
}
