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
 *   screen      src ! videoconvert ! videoscale ! capsfilter(<= 1920x1080)
 *               ! videorate(<= 15 fps) ! valve ! vp8enc ! matrixrtcencrypt
 *               ! matrixrtcvp8pay ! webrtcbin(publisher)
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
 * Each published track is one send bin (matrix_rtc_media_make_send_bin(),
 * so the camera, the microphone and a screen share are encoded and
 * encrypted by the same code).  A screen share is added and removed while
 * the call runs: its bin is linked to a new publisher transceiver, and
 * removing it stops the bin and turns the transceiver inactive; the call
 * renegotiates (a new publisher offer) either way.  Remote tracks carry
 * their LiveKit source (camera, microphone, screen share) to the call, so
 * a screen share is told apart from the camera.
 *
 * webrtcbin needs libnice's GStreamer elements (nicesrc/nicesink) for ICE;
 * without them the engine reports MATRIX_ERROR_NOT_SUPPORTED.
 */

#include "rtc/matrix-rtc-media-private.h"
#include "rtc/matrix-rtc-bwe-private.h"
#include "rtc/matrix-rtc-private.h"
#include "util/matrix-source.h"

#define GST_USE_UNSTABLE_API
#include <gst/webrtc/webrtc.h>
#include <gst/sdp/sdp.h>
#include <stdio.h>
#include <string.h>

/* At most this many publisher transceivers: a screen share that is
 * stopped leaves an inactive one behind until the next reconnection. */
#define MAX_LOCAL_TRACKS (32)
/* ICE candidates kept while webrtcbin starts. */
#define MAX_EARLY_CANDIDATES (256)

typedef struct
{
	MatrixRtcMediaKind  kind;
	guint               source;      /* LiveKit TrackSource */
	gchar              *cid;
	GstElement         *bin;         /* (ref) the send bin while active, else NULL */
	GstElement         *valve;       /* inside @bin (no reference) */
	GstPad             *webrtc_pad;
	gboolean            active;
} LocalTrack;

/*
 * A remote track: webrtcbin's source pad for one m-line, and the decoding
 * branch it feeds.  An SFU gives the m-line of an ended track to the next
 * one, and webrtcbin then uses the same pad again, without a word.
 * Reference counted (g_atomic_rc_box): the media, the jobs and the pad's
 * probe hold it.
 */
typedef struct
{
	MatrixRtcMedia *self;     /* borrowed: outlives the pipeline's threads */
	GstPad         *pad;
	/* the media's context only */
	gchar          *mid;
	gchar          *msid;     /* of the track the branch is for */
	GstElement     *branch;   /* (ref) while it has one */
	/* the serial worker only */
	gulong          hold;
	gulong          pli;
	/* atomic: another track has the m-line, its first packet asks for a
	 * branch */
	gint            wanted;
} RemoteTrack;

/* An ICE candidate that came before webrtcbin runs. */
typedef struct
{
	guint  target;
	guint  mline;
	gchar *candidate;
} EarlyCandidate;

struct _MatrixRtcMedia
{
	GObject                     parent_instance;

	GThreadPool                *states;      /* one thread: state changes, in order */
	GstElement                 *pipeline;
	GstElement                 *publisher;
	GstElement                 *subscriber;
	MatrixRtcKeyring           *keyring;
	gchar                      *identity;
	gboolean                    encrypted;
	GPtrArray                  *local;       /* LocalTrack */
	GPtrArray                  *remote;      /* RemoteTrack */
	GHashTable                 *remote_msid; /* mid -> "stream track" */
	MatrixRtcMediaIdentityFunc  identity_func;
	gpointer                    identity_data;
	MatrixRtcMediaSinkFunc      sink_func;
	gpointer                    sink_data;
	gboolean                    muted[2];
	MatrixRtcData              *data;        /* what the data channels carry, or NULL */
	GstWebRTCDataChannel       *channels[2]; /* the publisher's, by DataPacket.Kind */
	gint64                      lossy_open_since; /* the engine's thread: open, but not answered */
	MatrixRtcBwe               *bwe;         /* our REMB, on the subscriber */
	GQueue                      subscriber_offers; /* GstWebRTCSessionDescription*, waiting */
	gboolean                    subscriber_busy;   /* one negotiation in flight */
	GPtrArray                  *early;             /* EarlyCandidate, until running */
	gboolean                    start_requested;   /* matrix_rtc_media_start() ran */
	gboolean                    running;           /* ... and the pipeline plays */
	gboolean                    stopped;           /* matrix_rtc_media_stop() ran */
	gboolean                    down;              /* ... and the pipeline is at NULL */
};

enum
{
	SIGNAL_PUBLISHER_OFFER,
	SIGNAL_SUBSCRIBER_ANSWER,
	SIGNAL_ICE_CANDIDATE,
	SIGNAL_REMOTE_SINK,
	SIGNAL_ERROR,
	SIGNAL_STARTED,
	SIGNAL_STOPPED,
	N_SIGNALS
};

static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcMedia, matrix_rtc_media, G_TYPE_OBJECT)

/* ── State changes, off the loop ─────────────────────────────────────── */

/*
 * A GStreamer state change can take long: a device is opened, a sound
 * server is asked, a streaming thread is waited for -- and a thread that
 * webrtcbin holds (a stream not negotiated, ICE that never completes) is
 * waited for without end.  So no state change happens on the media's
 * context.  They are jobs:
 *
 *   self->states   one thread: starts, links of what was started, and the
 *                  stop of the whole pipeline, in the order asked for;
 *   retire_pool()  as many threads as needed: elements that left.  Such a
 *                  stop may be held up until the pipeline itself stops, so
 *                  it must not keep the first queue waiting; it is handed
 *                  over from there, after any start of the same element.
 */
typedef struct _StateJob StateJob;
typedef void (*StateFunc)(StateJob *job);

struct _StateJob
{
	StateFunc       func;
	MatrixRtcMedia *self;       /* (ref) (nullable) */
	GstElement     *element;    /* (ref) */
	GstElement     *parent;     /* (ref) (nullable): the bin @element leaves after it stopped */
	GstPad         *pad;        /* (ref) (nullable) */
	gulong          hold;       /* on @pad */
	RemoteTrack    *track;      /* (ref) (nullable) */
	GstElement     *sink;       /* (ref) (nullable) */
	gchar          *identity;
	MatrixRtcMediaKind kind;
	guint           source;
	gboolean        ok;
};

static void
remote_track_clear(
	gpointer data
){
	RemoteTrack *t;

	t = data;
	gst_clear_object(&t->pad);
	gst_clear_object(&t->branch);
	g_free(t->mid);
	g_free(t->msid);
}

static void
remote_track_unref(
	gpointer data
){
	g_atomic_rc_box_release_full(data, remote_track_clear);
}

static void
state_job_free(
	gpointer data
){
	StateJob *job;

	job = data;
	gst_clear_object(&job->element);
	gst_clear_object(&job->parent);
	gst_clear_object(&job->pad);
	gst_clear_object(&job->sink);
	g_clear_pointer(&job->track, remote_track_unref);
	g_free(job->identity);
	g_clear_object(&job->self);
	g_free(job);
}

static StateJob *
state_job_new(
	StateFunc       func,
	MatrixRtcMedia *self,
	GstElement     *element
){
	StateJob *job;

	job = g_new0(StateJob, 1);
	job->func = func;
	job->self = self != NULL ? g_object_ref(self) : NULL;
	job->element = element != NULL ? gst_object_ref(element) : NULL;
	return job;
}

/* A worker: the job's function takes the job. */
static void
run_state_job(
	gpointer data,
	gpointer user_data
){
	StateJob *job;

	(void)user_data;
	job = data;
	job->func(job);
}

/* The threads that stop what left; never freed. */
static GThreadPool *
retire_pool(void)
{
	static gsize pool = 0;

	if (g_once_init_enter(&pool))
		g_once_init_leave(&pool, (gsize)g_thread_pool_new(run_state_job, NULL, -1, FALSE, NULL));
	return (GThreadPool *)pool;
}

/* One ordered queue for send bins that belong to no media (tests). */
static GThreadPool *
default_states(void)
{
	static gsize pool = 0;

	if (g_once_init_enter(&pool))
		g_once_init_leave(&pool, (gsize)g_thread_pool_new(run_state_job, NULL, 1, FALSE, NULL));
	return (GThreadPool *)pool;
}

/* Hands @job from a worker back to the media's context. */
static void
finish_on_context(
	StateJob    *job,
	GSourceFunc  func
){
	matrix_idle_add_full(matrix_context_of(G_OBJECT(job->self)), G_PRIORITY_DEFAULT, func, job, state_job_free);
}

/* Worker: @job's element follows the bin it was added to. */
static void
start_element(
	StateJob *job
){
	if (GST_OBJECT_PARENT(job->element) != NULL && !gst_element_sync_state_with_parent(job->element))
		g_message("MatrixRTC: %s did not start", GST_OBJECT_NAME(job->element));
	state_job_free(job);
}

/* Worker: stops an element that left, however long that takes. */
static void
retire_element(
	StateJob *job
){
	gst_element_set_locked_state(job->element, TRUE);
	gst_element_set_state(job->element, GST_STATE_NULL);
	gst_element_set_locked_state(job->element, FALSE);
	if (job->hold != 0)
		gst_pad_remove_probe(job->pad, job->hold);
	if (job->parent != NULL)
		gst_bin_remove(GST_BIN(job->parent), job->element);
	else if (GST_OBJECT_PARENT(job->element) != NULL)
		/* a source that was put back meanwhile: it plays again */
		gst_element_sync_state_with_parent(job->element);
	state_job_free(job);
}

/* Serial worker: what was asked for before is done, the stop may go. */
static void
hand_over_retire(
	StateJob *job
){
	job->func = retire_element;
	g_thread_pool_push(retire_pool(), job, NULL);
}

static void
local_track_free(
	gpointer data
){
	LocalTrack *t;

	t = data;
	g_free(t->cid);
	g_clear_object(&t->webrtc_pad);
	g_clear_object(&t->bin);
	g_free(t);
}

static void release_sources(MatrixRtcMedia *self);

static void
matrix_rtc_media_dispose(
	GObject *object
){
	MatrixRtcMedia *self;

	self = MATRIX_RTC_MEDIA(object);
	matrix_rtc_media_stop(self);
	/* the stop is under way and holds a reference: until it is over, the
	 * pipeline's threads use us; the last reference comes back here */
	if (!self->down && g_atomic_int_get(&object->ref_count) > 1)
		return;
	release_sources(self);
	matrix_context_release(object);
	g_clear_pointer(&self->bwe, matrix_rtc_bwe_free);
	g_clear_pointer(&self->data, matrix_rtc_data_unref);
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
	g_thread_pool_free(self->states, FALSE, FALSE);
	g_ptr_array_unref(self->remote);
	g_ptr_array_unref(self->early);
	g_queue_clear_full(&self->subscriber_offers, (GDestroyNotify)gst_webrtc_session_description_free);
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
	/* remote-sink(identity, kind, source, sink): a remote track is playing;
	 * source is its LiveKit TrackSource */
	signals[SIGNAL_REMOTE_SINK] = g_signal_new("remote-sink", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 4, G_TYPE_STRING, MATRIX_RTC_TYPE_MEDIA_KIND, G_TYPE_UINT, GST_TYPE_ELEMENT);
	/* error(GError) */
	signals[SIGNAL_ERROR] = g_signal_new("error", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_ERROR);
	/* started(GError or NULL): matrix_rtc_media_start() worked, or not */
	signals[SIGNAL_STARTED] = g_signal_new("started", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_ERROR);
	/* stopped(): the pipeline is at NULL, the capture sources are free */
	signals[SIGNAL_STOPPED] = g_signal_new("stopped", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 0);
}

static void
early_candidate_free(
	gpointer data
){
	EarlyCandidate *c;

	c = data;
	g_free(c->candidate);
	g_free(c);
}

static void
matrix_rtc_media_init(
	MatrixRtcMedia *self
){
	matrix_context_capture(G_OBJECT(self));
	self->states = g_thread_pool_new(run_state_job, NULL, 1, FALSE, NULL);
	self->local = g_ptr_array_new_with_free_func(local_track_free);
	self->remote = g_ptr_array_new_with_free_func(remote_track_unref);
	self->early = g_ptr_array_new_with_free_func(early_candidate_free);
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
		"videoconvert", "videoscale", "videorate", "capsfilter", "appsink", NULL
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

/* webrtcbin makes data channels of these two; it says nothing useful
 * without them. */
gboolean
matrix_rtc_media_is_data_available(
	GError **error
){
	static const gchar * const needed[] = { "sctpenc", "sctpdec", NULL };
	guint i;

	if (!matrix_rtc_media_is_available(error))
		return FALSE;
	for (i = 0; needed[i] != NULL; i++)
	{
		g_autoptr(GstElementFactory) factory = NULL;

		factory = gst_element_factory_find(needed[i]);
		if (factory == NULL)
		{
			g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
			            "The GStreamer element %s is missing (data channels need gst-plugins-bad's SCTP plugin)",
			            needed[i]);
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

/* ── webrtcbin promises, answered on the media's context ─────────────── */

/*
 * A promise webrtcbin answers from its own thread (#485).  Waiting for it
 * with gst_promise_wait() on the main context blocked that context for as
 * long as webrtcbin took (SDP generation, ICE setup, and every operation
 * queued before it): sync, sends and the UI stood still meanwhile.  The
 * change func instead hands the answered promise to an idle source on
 * the context the media object captured, where @done continues the
 * offer/answer chain.
 */
typedef struct _PromiseHop PromiseHop;
typedef void (*PromiseDone)(PromiseHop *hop);

struct _PromiseHop
{
	gint            refs;       /* atomic: the promise's notify, plus the idle once handed */
	MatrixRtcMedia *self;       /* ref, dropped with the payload */
	GMainContext   *context;    /* ref: where @done runs */
	PromiseDone     done;
	GstPromise     *promise;    /* the answered promise, set by the change func */
	GstPromiseResult result;    /* how it was answered, read there too */
	gpointer        data;       /* the step's own data, freed with @data_free */
	GDestroyNotify  data_free;
	gint            handed;     /* the change func passed the hop to the idle */
};

/*
 * Drops what the hop carries: the media, the context, the step's data
 * and the answered promise.  Runs once: from the idle's destroy, on the
 * media's context, when the promise was answered; else from the
 * promise's notify.
 */
static void
promise_hop_drop_payload(
	PromiseHop *hop
){
	GstPromise *promise;

	g_clear_object(&hop->self);
	g_clear_pointer(&hop->context, g_main_context_unref);
	if (hop->data != NULL && hop->data_free != NULL)
		hop->data_free(hop->data);
	hop->data = NULL;
	/* Last: this may be the promise's last reference, and its notify
	 * then drops the notify's reference to the hop -- never the last
	 * one, since the caller still holds its own. */
	promise = g_steal_pointer(&hop->promise);
	if (promise != NULL)
		gst_promise_unref(promise);
}

static void
promise_hop_unref(
	PromiseHop *hop
){
	if (g_atomic_int_dec_and_test(&hop->refs))
		g_free(hop);
}

/*
 * The promise's own notify.  webrtcbin drops its last reference to a
 * promise after replying to it, and that can come after the idle below
 * has already run and let go: the hop used to be freed by that idle, and
 * this notify then read its "handed" flag from freed memory and could
 * free it a second time (VENTURE #748).  So the hop is counted -- the
 * notify holds one reference from creation, the idle a second from the
 * moment the change func hands it on -- and the struct goes with the
 * last of them.  A promise dropped unanswered was never handed, so its
 * notify drops the payload as well.
 */
static void
promise_hop_release(
	gpointer data
){
	PromiseHop *hop;

	hop = data;
	if (!g_atomic_int_get(&hop->handed))
		promise_hop_drop_payload(hop);
	promise_hop_unref(hop);
}

/* The idle's destroy, on the media's context: the step ran (or the
 * context is going away).  The payload goes here, where the media and
 * the step's data belong, with the idle's reference. */
static void
promise_hop_idle_done(
	gpointer data
){
	PromiseHop *hop;

	hop = data;
	promise_hop_drop_payload(hop);
	promise_hop_unref(hop);
}

/* On the media's context: continue the chain. */
static gboolean
promise_hop_dispatch(
	gpointer data
){
	PromiseHop *hop;

	hop = data;
	hop->done(hop);
	return G_SOURCE_REMOVE;
}

/* webrtcbin's thread: answered (or interrupted, expired); hop over. */
static void
promise_hop_changed(
	GstPromise *promise,
	gpointer    user_data
){
	PromiseHop *hop;

	hop = user_data;
	hop->promise = gst_promise_ref(promise);
	/* Already answered: the change func runs only once it is, so this
	 * returns at once, on webrtcbin's thread -- the one way to read the
	 * result, and never on the media's context. */
	hop->result = gst_promise_wait(promise);
	/* the idle's reference, taken before anything can run the idle */
	g_atomic_int_inc(&hop->refs);
	g_atomic_int_set(&hop->handed, TRUE);
	matrix_idle_add_full(hop->context, G_PRIORITY_DEFAULT, promise_hop_dispatch, hop, promise_hop_idle_done);
}

/*
 * A promise whose answer reaches @done on @self's context.  @data (with
 * @data_free) travels with it.  Call on @self's context.
 */
static GstPromise *
promise_to_context(
	MatrixRtcMedia *self,
	PromiseDone     done,
	gpointer        data,
	GDestroyNotify  data_free
){
	PromiseHop *hop;

	hop = g_new0(PromiseHop, 1);
	hop->refs = 1;          /* the promise's notify */
	hop->self = g_object_ref(self);
	hop->context = g_main_context_ref(matrix_context_of(G_OBJECT(self)) != NULL
	                                  ? matrix_context_of(G_OBJECT(self)) : g_main_context_default());
	hop->done = done;
	hop->data = data;
	hop->data_free = data_free;
	return gst_promise_new_with_change_func(promise_hop_changed, hop, promise_hop_release);
}

/* matrix_rtc_media_promise_for_testing()'s step: the test's callback
 * and data, carried as the hop's own data. */
typedef struct
{
	GFunc          done;
	gpointer       data;
	GDestroyNotify data_free;
} TestingStep;

static void
testing_step_free(
	gpointer data
){
	TestingStep *step;

	step = data;
	if (step->data_free != NULL)
		step->data_free(step->data);
	g_free(step);
}

static void
testing_step_done(
	PromiseHop *hop
){
	TestingStep *step;

	step = hop->data;
	step->done(step->data, hop->promise);
}

GstPromise *
matrix_rtc_media_promise_for_testing(
	MatrixRtcMedia *self,
	GFunc           done,
	gpointer        data,
	GDestroyNotify  data_free
){
	TestingStep *step;

	step = g_new0(TestingStep, 1);
	step->done = done;
	step->data = data;
	step->data_free = data_free;
	return promise_to_context(self, testing_step_done, step, testing_step_free);
}

/* The reply's @field, if webrtcbin answered with one. */
static GstWebRTCSessionDescription *
promise_description(
	PromiseHop  *hop,
	const gchar *field
){
	GstWebRTCSessionDescription *description;
	const GstStructure *reply;

	description = NULL;
	if (hop->promise == NULL || hop->result != GST_PROMISE_RESULT_REPLIED)
		return NULL;
	reply = gst_promise_get_reply(hop->promise);
	if (reply != NULL && gst_structure_has_field(reply, field))
		gst_structure_get(reply, field, GST_TYPE_WEBRTC_SESSION_DESCRIPTION, &description, NULL);
	return description;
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
	/* an idle on the captured context: g_main_context_invoke() would run
	 * it right here, on webrtcbin's thread, whenever it could acquire the
	 * context */
	matrix_idle_add(matrix_context_of(G_OBJECT(self)), emit_candidate_idle, c);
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
	if (!self->running)
	{
		EarlyCandidate *early;

		/* webrtcbin takes it once it runs (on_started()) */
		if (self->early->len >= MAX_EARLY_CANDIDATES)
			return TRUE;
		early = g_new0(EarlyCandidate, 1);
		early->target = target;
		early->mline = (guint)mline;
		early->candidate = g_strdup(candidate);
		g_ptr_array_add(self->early, early);
		return TRUE;
	}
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
	gchar              *mid;
	gchar              *msid;     /* "stream track" */
	gchar              *identity;
	MatrixRtcMediaKind  kind;
	guint               source;   /* LiveKit TrackSource */
	gulong              hold;     /* matrix_rtc_media_hold_pad() until linked */
} RemoteData;

/* The hold's probe: a buffer before the branch is linked goes nowhere. */
static GstPadProbeReturn
drop_until_linked(
	GstPad          *pad,
	GstPadProbeInfo *info,
	gpointer         user_data
){
	(void)pad;
	(void)info;
	(void)user_data;
	return GST_PAD_PROBE_DROP;
}

/*
 * matrix_rtc_media_hold_pad:
 *
 * webrtcbin announces a remote track ("pad-added") on its streaming
 * thread and goes straight on pushing that track's packets.  The decoding
 * branch is built on the main context, later; until then a push on the
 * unlinked pad returns NOT_LINKED, and a NOT_LINKED stops the transport's
 * receive thread (nicesrc): every remote track of the call, not just this
 * one, would never play.  A probe drops the buffers instead; the branch
 * asks for a keyframe once linked.  A track that is refused (codec,
 * unknown member) keeps its hold and is dropped for good.
 */
gulong
matrix_rtc_media_hold_pad(
	GstPad *pad
){
	g_return_val_if_fail(GST_IS_PAD(pad), 0);
	return gst_pad_add_probe(pad, GST_PAD_PROBE_TYPE_BUFFER | GST_PAD_PROBE_TYPE_BUFFER_LIST, drop_until_linked,
	                         NULL, NULL);
}

/*
 * matrix_rtc_media_release_pad:
 *
 * Ends matrix_rtc_media_hold_pad()'s hold on @pad (now linked).
 */
void
matrix_rtc_media_release_pad(
	GstPad *pad,
	gulong  hold
){
	g_return_if_fail(GST_IS_PAD(pad));
	if (hold != 0)
		gst_pad_remove_probe(pad, hold);
}

/* The SSRC a remote track's pad carries (its caps), or 0. */
static guint32
pad_ssrc(
	GstPad *pad
){
	g_autoptr(GstCaps) caps = NULL;
	const GstStructure *s;
	guint ssrc;

	caps = gst_pad_get_current_caps(pad);
	s = (caps != NULL && gst_caps_get_size(caps) > 0) ? gst_caps_get_structure(caps, 0) : NULL;
	ssrc = 0;
	if (s != NULL)
		gst_structure_get_uint(s, "ssrc", &ssrc);
	return ssrc;
}

/*
 * keyframe_to_pli:
 *
 * An upstream GstForceKeyUnit from a remote video branch (our own after
 * linking, the decryptor's after missing keys, the depayloader's after a
 * loss) becomes a PLI for the pad's SSRC (matrix_rtc_bwe_request_pli()),
 * and goes no further: webrtcbin's rtpsession would send a FIR, which
 * LiveKit does not act on for a subscriber, or nothing.
 *
 * Runs on a streaming thread and reads only @self->bwe: set at
 * construction, freed in dispose only after matrix_rtc_media_stop() has
 * taken the pipeline to NULL (which joins its streaming threads), and
 * locked by the estimator itself (#724 checked every streaming-thread
 * reader in this file; this is the one left there).
 */
static GstPadProbeReturn
keyframe_to_pli(
	GstPad          *pad,
	GstPadProbeInfo *info,
	gpointer         user_data
){
	MatrixRtcMedia *self;
	GstEvent *event;

	self = user_data;
	event = GST_PAD_PROBE_INFO_EVENT(info);
	if (GST_EVENT_TYPE(event) != GST_EVENT_CUSTOM_UPSTREAM || !gst_event_has_name(event, "GstForceKeyUnit"))
		return GST_PAD_PROBE_OK;
	if (self->bwe != NULL)
		matrix_rtc_bwe_request_pli(self->bwe, pad_ssrc(pad));
	return GST_PAD_PROBE_DROP;
}

/* The track of @pad, or %NULL. */
static RemoteTrack *
find_remote(
	MatrixRtcMedia *self,
	GstPad         *pad
){
	guint i;

	for (i = 0; i < self->remote->len; i++)
	{
		RemoteTrack *t;

		t = g_ptr_array_index(self->remote, i);
		if (t->pad == pad)
			return t;
	}
	return NULL;
}

static gboolean resolve_remote_idle(gpointer data);

/*
 * drop_until_wanted:
 *
 * The hold on a pad whose track ended.  When another track has got the
 * m-line (@wanted), its first packet asks for a branch: only then do the
 * pad's caps say what it is.  Streaming thread.
 */
static GstPadProbeReturn
drop_until_wanted(
	GstPad          *pad,
	GstPadProbeInfo *info,
	gpointer         user_data
){
	RemoteTrack *t;

	(void)info;
	t = user_data;
	if (g_atomic_int_compare_and_exchange(&t->wanted, TRUE, FALSE))
	{
		RemoteData *r;

		r = g_new0(RemoteData, 1);
		r->self = g_object_ref(t->self);
		r->pad = gst_object_ref(pad);
		matrix_idle_add(matrix_context_of(G_OBJECT(t->self)), resolve_remote_idle, r);
	}
	return GST_PAD_PROBE_DROP;
}

/* Serial worker: the pad of @t drops its packets, see drop_until_wanted(). */
static void
hold_remote(
	RemoteTrack *t
){
	if (t->hold == 0)
		t->hold = gst_pad_add_probe(t->pad, GST_PAD_PROBE_TYPE_BUFFER | GST_PAD_PROBE_TYPE_BUFFER_LIST,
		                            drop_until_wanted, g_atomic_rc_box_acquire(t), remote_track_unref);
}

/* Takes our probes off @t's pad: the hold owns a reference to @t, which
 * owns the pad, so neither would ever be freed. */
static void
unhold_remote(
	RemoteTrack *t
){
	if (t->hold != 0)
		gst_pad_remove_probe(t->pad, t->hold);
	if (t->pli != 0)
		gst_pad_remove_probe(t->pad, t->pli);
	t->hold = 0;
	t->pli = 0;
}

/* Serial worker: webrtcbin has removed the pad of @job->track.  Should
 * something still push on it, a hold without a reference drops it. */
static void
forget_remote(
	StateJob *job
){
	matrix_rtc_media_hold_pad(job->track->pad);
	unhold_remote(job->track);
	state_job_free(job);
}

/*
 * detach_branch:
 *
 * Serial worker: takes the branch @job->element off its pad and has it
 * stopped.  The hold comes first: a push on an unlinked pad would stop
 * the transport for every track (matrix_rtc_media_hold_pad()).
 */
static void
detach_branch(
	StateJob *job
){
	RemoteTrack *t;
	g_autoptr(GstPad) peer = NULL;

	t = job->track;
	hold_remote(t);
	if (t->pli != 0)
		gst_pad_remove_probe(t->pad, t->pli);
	t->pli = 0;
	peer = gst_pad_get_peer(t->pad);
	if (peer != NULL)
		gst_pad_unlink(t->pad, peer);
	hand_over_retire(job);
}

/* The track of @t ended: its decoder, its sink and their threads go. */
static void
end_remote(
	MatrixRtcMedia *self,
	RemoteTrack    *t
){
	StateJob *job;

	if (t->branch == NULL || self->stopped)
		return;
	job = state_job_new(detach_branch, NULL, t->branch);
	job->parent = gst_object_ref(self->pipeline);
	job->track = g_atomic_rc_box_acquire(t);
	gst_clear_object(&t->branch);
	g_clear_pointer(&t->msid, g_free);
	g_thread_pool_push(self->states, job, NULL);
}

/* The context: the branch plays (or could not be started). */
static gboolean
on_branch_started(
	gpointer data
){
	StateJob *job;
	MatrixRtcMedia *self;

	job = data;
	self = job->self;
	/* stopped, or the track ended meanwhile */
	if (self->stopped || job->track->branch != job->element)
		return G_SOURCE_REMOVE;
	if (!job->ok)
	{
		emit_error(self, "Could not start the decoding branch of a remote track");
		end_remote(self, job->track);
		return G_SOURCE_REMOVE;
	}
	g_signal_emit(self, signals[SIGNAL_REMOTE_SINK], 0, job->identity, job->kind, job->source, job->sink);
	return G_SOURCE_REMOVE;
}

/*
 * start_branch:
 *
 * Serial worker: starts the decoding branch, and links the track to it
 * once it can take data.  A branch that does not start stays unlinked and
 * the pad held: an error returned from it would stop the transport.
 */
static void
start_branch(
	StateJob *job
){
	MatrixRtcMedia *self;
	RemoteTrack *t;
	g_autoptr(GstPad) sinkpad = NULL;

	self = job->self;
	t = job->track;
	/* the first hold gives way to ours, which stays if this fails */
	hold_remote(t);
	matrix_rtc_media_release_pad(t->pad, job->hold);
	job->hold = 0;
	sinkpad = gst_element_get_static_pad(job->element, "sink");
	job->ok = gst_element_sync_state_with_parent(job->element) &&
	          gst_pad_link(t->pad, sinkpad) == GST_PAD_LINK_OK;
	if (job->ok)
	{
		/* linked: the packets go through, and video asks the sender for a
		 * keyframe (the ones dropped while unlinked may have held it);
		 * every further request of this branch leaves as a PLI too.  The
		 * probe takes no reference: we outlive the pipeline's threads. */
		if (job->kind == MATRIX_RTC_MEDIA_KIND_VIDEO)
			t->pli = gst_pad_add_probe(t->pad, GST_PAD_PROBE_TYPE_EVENT_UPSTREAM, keyframe_to_pli, self, NULL);
		matrix_rtc_media_release_pad(t->pad, t->hold);
		t->hold = 0;
		if (job->kind == MATRIX_RTC_MEDIA_KIND_VIDEO && self->bwe != NULL)
			matrix_rtc_bwe_request_pli(self->bwe, pad_ssrc(t->pad));
	}
	finish_on_context(job, on_branch_started);
}

static void
remote_data_free(
	RemoteData *r
){
	gst_object_unref(r->pad);
	g_free(r->mid);
	g_free(r->msid);
	g_free(r->identity);
	g_object_unref(r->self);
	g_free(r);
}

/* Builds the bin depay ! decrypt ! decode ! convert ! sink for @r's pad,
 * on the media's context (the sink callback runs there); start_branch()
 * starts and links it.  Takes @r. */
static void
attach_remote(
	RemoteData *r
){
	MatrixRtcMedia *self;
	GstElement *depay;
	GstElement *decrypt;
	GstElement *decode;
	GstElement *convert;
	GstElement *resample;
	GstElement *sink;
	GstElement *branch;
	GstPad *sinkpad;
	RemoteTrack *t;
	StateJob *job;
	gboolean audio;

	self = r->self;
	t = find_remote(self, r->pad);
	if (t != NULL && t->branch != NULL)
	{
		/* announced twice: it plays already */
		matrix_rtc_media_release_pad(r->pad, r->hold);
		remote_data_free(r);
		return;
	}
	audio = r->kind == MATRIX_RTC_MEDIA_KIND_AUDIO;
	depay = make(audio ? "rtpopusdepay" : "rtpvp8depay");
	decode = make(audio ? "opusdec" : "vp8dec");
	convert = make(audio ? "audioconvert" : "videoconvert");
	resample = audio ? make("audioresample") : make("identity");
	decrypt = self->encrypted ? make("matrixrtcdecrypt") : make("identity");
	sink = self->sink_func != NULL ? self->sink_func(r->identity, r->kind, r->source, self->sink_data) : NULL;
	if (sink == NULL)
		sink = default_sink(r->kind);
	if (depay == NULL || decode == NULL || convert == NULL || resample == NULL || decrypt == NULL || sink == NULL)
	{
		emit_error(self, "Could not build the decoding branch of a remote track");
		goto out;
	}
	if (self->encrypted)
		g_object_set(decrypt, "keyring", self->keyring, "identity", r->identity, "media-kind", r->kind, NULL);
	/* VP8 after a loss waits for the next keyframe and asks for one */
	if (!audio && g_object_class_find_property(G_OBJECT_GET_CLASS(depay), "request-keyframe") != NULL)
		g_object_set(depay, "request-keyframe", TRUE, "wait-for-keyframe", TRUE, NULL);
	gst_object_ref_sink(sink);
	branch = gst_object_ref_sink(gst_bin_new(NULL));
	gst_bin_add_many(GST_BIN(branch), depay, decrypt, decode, convert, resample, sink, NULL);
	if (!gst_element_link_many(depay, decrypt, decode, convert, resample, sink, NULL))
	{
		emit_error(self, "Could not link the decoding branch of a remote track");
		gst_object_unref(sink);
		gst_object_unref(branch);
		depay = decrypt = decode = convert = resample = sink = NULL;
		goto out;
	}
	sinkpad = gst_element_get_static_pad(depay, "sink");
	gst_element_add_pad(branch, gst_ghost_pad_new("sink", sinkpad));
	gst_object_unref(sinkpad);
	gst_bin_add(GST_BIN(self->pipeline), branch);
	if (t == NULL)
	{
		t = g_atomic_rc_box_new0(RemoteTrack);
		t->self = self;
		t->pad = gst_object_ref(r->pad);
		g_ptr_array_add(self->remote, t);
	}
	g_free(t->mid);
	g_free(t->msid);
	t->mid = g_steal_pointer(&r->mid);
	t->msid = g_steal_pointer(&r->msid);
	t->branch = branch;   /* our reference */
	job = state_job_new(start_branch, self, branch);
	job->track = g_atomic_rc_box_acquire(t);
	job->hold = r->hold;
	job->sink = sink;     /* our reference */
	job->identity = g_strdup(r->identity);
	job->kind = r->kind;
	job->source = r->source;
	g_thread_pool_push(self->states, job, NULL);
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
	remote_data_free(r);
}

/*
 * A new remote track, on the media's context: which codec, which call
 * member, which source, then its decoding branch.  Everything here reads
 * state the context owns -- the offers' msids (replaced by
 * matrix_rtc_media_set_subscriber_offer()), the identity and sink
 * callbacks (the call's participant list) -- and "error" is emitted
 * here, where its handlers expect it.  It ran on webrtcbin's streaming
 * thread until #724, so a lookup could read an msid string the context
 * was freeing for a newer offer, and the identity callback walked the
 * participants while the context changed them.  A track refused here
 * keeps its hold and is dropped for good.
 */
static gboolean
resolve_remote_idle(
	gpointer data
){
	RemoteData *r;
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
	const gchar *line;
	guint source;

	r = data;
	self = r->self;
	/*
	 * Stopped since the pad arrived: the owner tore the connection down,
	 * and the identity and sink callbacks it set point at state it may
	 * already have freed -- the call does exactly that when it is
	 * disposed with a track in this queue (VENTURE #808).  The track is
	 * dropped without a word; nobody listens for it any more.
	 */
	if (self->stopped)
	{
		remote_data_free(r);
		return G_SOURCE_REMOVE;
	}
	caps = gst_pad_get_current_caps(r->pad);
	if (caps == NULL)
		caps = gst_pad_query_caps(r->pad, NULL);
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
		remote_data_free(r);
		return G_SOURCE_REMOVE;
	}
	r->kind = strcmp(media, "audio") == 0 ? MATRIX_RTC_MEDIA_KIND_AUDIO : MATRIX_RTC_MEDIA_KIND_VIDEO;
	g_object_get(r->pad, "transceiver", &trans, NULL);
	if (trans != NULL)
		g_object_get(trans, "mid", &mid, NULL);
	/* "stream track" from the offer's a=msid for this mid. */
	line = mid != NULL ? g_hash_table_lookup(self->remote_msid, mid) : NULL;
	if (line != NULL)
		msid = g_strsplit(line, " ", 2);
	stream = msid != NULL && msid[0] != NULL ? msid[0] : "";
	track = msid != NULL && msid[0] != NULL && msid[1] != NULL ? msid[1] : "";
	source = MATRIX_RTC_LK_SOURCE_UNKNOWN;
	r->identity = self->identity_func != NULL ? self->identity_func(track, stream, &source, self->identity_data)
	                                          : NULL;
	if (r->identity == NULL)
	{
		emit_error(self, "A remote track does not belong to a known call member");
		remote_data_free(r);
		return G_SOURCE_REMOVE;
	}
	/* a source that does not fit the media (a screen share "audio" m-line
	 * claiming to be video, ...) is the camera's or the microphone's */
	if ((source == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE && r->kind != MATRIX_RTC_MEDIA_KIND_VIDEO) ||
	    (source == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE_AUDIO && r->kind != MATRIX_RTC_MEDIA_KIND_AUDIO) ||
	    source > MATRIX_RTC_LK_SOURCE_SCREEN_SHARE_AUDIO)
		source = MATRIX_RTC_LK_SOURCE_UNKNOWN;
	r->source = source;
	r->mid = g_steal_pointer(&mid);
	r->msid = g_strdup(line);
	attach_remote(r);
	return G_SOURCE_REMOVE;
}

/*
 * webrtcbin's "pad-added", on its streaming thread: hold the pad at once
 * (matrix_rtc_media_hold_pad()), and nothing else -- every other step
 * reads or calls into state the media's context owns, so it runs there
 * (resolve_remote_idle()).  The pad is the only thing carried over.
 */
static void
on_subscriber_pad(
	GstElement *webrtc,
	GstPad     *pad,
	gpointer    user_data
){
	MatrixRtcMedia *self;
	RemoteData *r;

	(void)webrtc;
	self = user_data;
	if (GST_PAD_DIRECTION(pad) != GST_PAD_SRC)
		return;
	r = g_new0(RemoteData, 1);
	/* first, on this streaming thread: nothing may reach the unlinked pad */
	r->hold = matrix_rtc_media_hold_pad(pad);
	r->self = g_object_ref(self);
	r->pad = gst_object_ref(pad);
	matrix_idle_add(matrix_context_of(G_OBJECT(self)), resolve_remote_idle, r);
}

/* The context: webrtcbin took the pad away. */
static gboolean
remote_gone_idle(
	gpointer data
){
	RemoteData *r;
	RemoteTrack *t;

	r = data;
	/* once stopped, release_sources() sees to all of them */
	t = !r->self->stopped ? find_remote(r->self, r->pad) : NULL;
	if (t != NULL)
	{
		StateJob *job;

		end_remote(r->self, t);
		job = state_job_new(forget_remote, NULL, NULL);
		job->track = g_atomic_rc_box_acquire(t);
		g_thread_pool_push(r->self->states, job, NULL);
		g_ptr_array_remove(r->self->remote, t);
	}
	remote_data_free(r);
	return G_SOURCE_REMOVE;
}

/* webrtcbin's "pad-removed", on whatever thread it happens. */
static void
on_subscriber_pad_gone(
	GstElement *webrtc,
	GstPad     *pad,
	gpointer    user_data
){
	MatrixRtcMedia *self;
	RemoteData *r;

	(void)webrtc;
	self = user_data;
	if (GST_PAD_DIRECTION(pad) != GST_PAD_SRC)
		return;
	r = g_new0(RemoteData, 1);
	r->self = g_object_ref(self);
	r->pad = gst_object_ref(pad);
	matrix_idle_add(matrix_context_of(G_OBJECT(self)), remote_gone_idle, r);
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
	g_signal_connect(self->subscriber, "pad-removed", G_CALLBACK(on_subscriber_pad_gone), self);
	self->bwe = matrix_rtc_bwe_new();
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

/* Drops elements made for a bin that could not be assembled. */
static void
drop_elements(
	GstElement **elements,
	guint        n
){
	guint i;

	for (i = 0; i < n; i++)
		if (elements[i] != NULL && GST_OBJECT_PARENT(elements[i]) == NULL)
			gst_object_unref(gst_object_ref_sink(elements[i]));
}

/*
 * matrix_rtc_media_make_send_bin:
 * @keyring: (nullable): the call's keyring (required when @encrypted)
 * @identity: (nullable): our LiveKit identity (picks the send key)
 * @encrypted: whether frames are encrypted (matrixrtcencrypt)
 * @kind: audio or video
 * @source_kind: the LiveKit TrackSource (CAMERA, MICROPHONE, SCREEN_SHARE)
 * @source: (nullable) (transfer floating): the element producing raw media;
 *   %NULL for autoaudiosrc/autovideosrc (not allowed for a screen share)
 * @error: return location for a #GError
 *
 * One published track as a bin whose ghost "src" pad yields RTP:
 *
 *   audio   source ! audioconvert ! audioresample ! valve ! opusenc
 *           ! matrixrtcencrypt ! rtpopuspay ! queue
 *   camera  source ! videoconvert ! videoscale ! valve ! vp8enc
 *           ! matrixrtcencrypt ! matrixrtcvp8pay ! queue ! capsfilter(NACK)
 *   screen  source ! videoconvert ! videoscale ! capsfilter(<= 1920x1080,
 *           square pixels) ! videorate(<= 15 fps) ! valve ! vp8enc
 *           ! matrixrtcencrypt ! matrixrtcvp8pay ! queue ! capsfilter(NACK)
 *
 * In an unencrypted call the encryptor is an identity and VP8 goes through
 * rtpvp8pay.  The valve (named "valve") mutes without renegotiating.
 *
 * Returns: (transfer floating) (nullable): the bin
 */
GstElement *
matrix_rtc_media_make_send_bin(
	MatrixRtcKeyring   *keyring,
	const gchar        *identity,
	gboolean            encrypted,
	MatrixRtcMediaKind  kind,
	guint               source_kind,
	GstElement         *source,
	GError            **error
){
	GstElement *e[11];
	GstElement *bin;
	GstPad *pad;
	gboolean audio;
	gboolean screen;
	guint n;
	guint i;

	audio = kind == MATRIX_RTC_MEDIA_KIND_AUDIO;
	screen = source_kind == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE;
	if (encrypted && keyring == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Encrypted media needs a keyring");
		if (source != NULL)
			gst_object_unref(gst_object_ref_sink(source));
		return NULL;
	}
	if (screen && (audio || source == NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A screen share needs a video source element");
		if (source != NULL)
			gst_object_unref(gst_object_ref_sink(source));
		return NULL;
	}

	/* 1. The elements, in link order. */
	n = 0;
	e[n++] = source != NULL ? source : make(audio ? "autoaudiosrc" : "autovideosrc");
	/* named: the source is whatever feeds it (matrix_rtc_media_swap_source()) */
	e[n++] = gst_element_factory_make(audio ? "audioconvert" : "videoconvert", "convert");
	e[n++] = make(audio ? "audioresample" : "videoscale");
	if (screen)
	{
		e[n++] = make("capsfilter");
		e[n++] = make("videorate");
	}
	e[n++] = gst_element_factory_make("valve", "valve");
	e[n++] = make(audio ? "opusenc" : "vp8enc");
	e[n++] = encrypted ? make("matrixrtcencrypt") : make("identity");
	/* Encrypted VP8 cannot go through rtpvp8pay (it parses the frame). */
	e[n++] = make(audio ? "rtpopuspay" : encrypted ? "matrixrtcvp8pay" : "rtpvp8pay");
	e[n++] = make("queue");
	for (i = 0; i < n; i++)
		if (e[i] == NULL)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "Could not build the media source");
			drop_elements(e, n);
			return NULL;
		}

	/* 2. Settings: screen geometry and rate, the encoder, the payload
	 * type, the encryptor's key selection. */
	if (screen)
	{
		g_autoptr(GstCaps) caps = NULL;

		caps = gst_caps_new_simple("video/x-raw",
		                           "width", GST_TYPE_INT_RANGE, 16, MATRIX_RTC_SCREEN_SHARE_MAX_WIDTH,
		                           "height", GST_TYPE_INT_RANGE, 16, MATRIX_RTC_SCREEN_SHARE_MAX_HEIGHT,
		                           "pixel-aspect-ratio", GST_TYPE_FRACTION, 1, 1, NULL);
		g_object_set(e[3], "caps", caps, NULL);
		g_object_set(e[4], "max-rate", MATRIX_RTC_SCREEN_SHARE_MAX_FRAMERATE, "drop-only", TRUE, NULL);
		/* text and edges: a steady rate, livekit-client's 1080p preset */
		g_object_set(e[n - 4], "deadline", (gint64)1, "error-resilient", 1, "keyframe-max-dist", 60,
		             "target-bitrate", 2500000, NULL);
	}
	else if (!audio)
		g_object_set(e[n - 4], "deadline", (gint64)1, "error-resilient", 1, "keyframe-max-dist", 60, NULL);
	g_object_set(e[n - 2], "pt", audio ? 111 : 96, NULL);
	if (encrypted)
		g_object_set(e[n - 3], "keyring", keyring, "identity", identity, "media-kind", kind, NULL);

	/* 3. The bin and its ghost pad. */
	bin = gst_bin_new(NULL);
	for (i = 0; i < n; i++)
		gst_bin_add(GST_BIN(bin), e[i]);
	for (i = 0; i + 1 < n; i++)
		if (!gst_element_link(e[i], e[i + 1]))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "Could not link the media source");
			gst_object_unref(gst_object_ref_sink(bin));
			return NULL;
		}
	/* Video asks for generic NACK: webrtcbin offers "nack" (and resends
	 * what the SFU reports lost) only when the track's RTP caps say so,
	 * and without it a lost packet of a large keyframe is never resent,
	 * so the picture never starts (a 1280x720 screen share over a real
	 * LiveKit SFU decoded nothing in 16 s; with NACK at once). */
	if (!audio)
	{
		GstElement *rtpcaps;
		g_autoptr(GstCaps) caps = NULL;

		rtpcaps = make("capsfilter");
		if (rtpcaps == NULL)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "Could not build the media source");
			gst_object_unref(gst_object_ref_sink(bin));
			return NULL;
		}
		caps = gst_caps_new_simple("application/x-rtp", "rtcp-fb-nack", G_TYPE_BOOLEAN, TRUE,
		                           "rtcp-fb-nack-pli", G_TYPE_BOOLEAN, TRUE, NULL);
		g_object_set(rtpcaps, "caps", caps, NULL);
		gst_bin_add(GST_BIN(bin), rtpcaps);
		if (!gst_element_link(e[n - 1], rtpcaps))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "Could not link the media source");
			gst_object_unref(gst_object_ref_sink(bin));
			return NULL;
		}
		pad = gst_element_get_static_pad(rtpcaps, "src");
	}
	else
		pad = gst_element_get_static_pad(e[n - 1], "src");
	gst_element_add_pad(bin, gst_ghost_pad_new("src", pad));
	gst_object_unref(pad);
	return bin;
}

static LocalTrack *
find_local(
	MatrixRtcMedia *self,
	const gchar    *cid
){
	guint i;

	for (i = 0; cid != NULL && i < self->local->len; i++)
	{
		LocalTrack *t;

		t = g_ptr_array_index(self->local, i);
		if (g_strcmp0(t->cid, cid) == 0)
			return t;
	}
	return NULL;
}

/* Adds a local track: @source (or the default device source) through the
 * send bin into a new publisher transceiver.  Works before the pipeline
 * starts (camera, microphone) and while it plays (a screen share). */
gboolean
matrix_rtc_media_add_local_track(
	MatrixRtcMedia     *self,
	MatrixRtcMediaKind  kind,
	guint               source_kind,
	const gchar        *cid,
	GstElement         *source,
	GError            **error
){
	GstElement *bin;
	GstElement *valve;
	GstPad *srcpad;
	GstPad *webrtc_pad;
	g_autoptr(GstWebRTCRTPTransceiver) trans = NULL;
	LocalTrack *t;

	if (self->local->len >= MAX_LOCAL_TRACKS)
	{
		if (source != NULL)
			gst_object_unref(gst_object_ref_sink(source));
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		                    "Too many published tracks on this connection");
		return FALSE;
	}
	bin = matrix_rtc_media_make_send_bin(self->keyring, self->identity, self->encrypted, kind, source_kind, source,
	                                     error);
	if (bin == NULL)
		return FALSE;
	valve = gst_bin_get_by_name(GST_BIN(bin), "valve");
	g_object_set(valve, "drop", source_kind == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE ? FALSE : self->muted[kind], NULL);
	gst_object_unref(valve);   /* the bin keeps it */
	gst_object_ref_sink(bin);
	gst_bin_add(GST_BIN(self->pipeline), bin);
	webrtc_pad = gst_element_request_pad_simple(self->publisher, "sink_%u");
	srcpad = gst_element_get_static_pad(bin, "src");
	if (webrtc_pad == NULL || gst_pad_link(srcpad, webrtc_pad) != GST_PAD_LINK_OK)
	{
		g_clear_object(&srcpad);
		if (webrtc_pad != NULL)
		{
			gst_element_release_request_pad(self->publisher, webrtc_pad);
			gst_object_unref(webrtc_pad);
		}
		gst_bin_remove(GST_BIN(self->pipeline), bin);
		gst_object_unref(bin);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "Could not link the media source to webrtcbin");
		return FALSE;
	}
	gst_object_unref(srcpad);
	g_object_set(webrtc_pad, "msid", cid, NULL);
	g_object_get(webrtc_pad, "transceiver", &trans, NULL);
	if (trans != NULL)
	{
		g_autoptr(GstCaps) prefs = NULL;

		g_object_set(trans, "direction", GST_WEBRTC_RTP_TRANSCEIVER_DIRECTION_SENDONLY, NULL);
		/* The codec is known before the first buffer: an offer made before
		 * the encoder's caps arrive (the SFU acknowledging the track
		 * quickly) would otherwise leave the m-line out. */
		prefs = gst_caps_from_string(kind == MATRIX_RTC_MEDIA_KIND_AUDIO
		                             ? "application/x-rtp,media=audio,encoding-name=OPUS,payload=111,"
		                               "clock-rate=48000,encoding-params=(string)2"
		                             : "application/x-rtp,media=video,encoding-name=VP8,payload=96,"
		                               "clock-rate=90000");
		g_object_set(trans, "codec-preferences", prefs, NULL);
	}
	t = g_new0(LocalTrack, 1);
	t->kind = kind;
	t->source = source_kind;
	t->cid = g_strdup(cid);
	t->bin = bin;
	t->valve = gst_bin_get_by_name(GST_BIN(bin), "valve");
	gst_object_unref(t->valve);   /* borrowed: the bin keeps it */
	t->webrtc_pad = webrtc_pad;
	t->active = TRUE;
	g_ptr_array_add(self->local, t);
	/* before the pipeline starts, it starts with it */
	if (self->start_requested)
		g_thread_pool_push(self->states, state_job_new(start_element, NULL, bin), NULL);
	return TRUE;
}

/* The source pad that feeds a send bin's converter, or %NULL. */
static GstPad *
send_bin_source_pad(
	GstElement *bin
){
	g_autoptr(GstElement) convert = NULL;
	g_autoptr(GstPad) sink = NULL;

	convert = gst_bin_get_by_name(GST_BIN(bin), "convert");
	sink = convert != NULL ? gst_element_get_static_pad(convert, "sink") : NULL;
	return sink != NULL ? gst_pad_get_peer(sink) : NULL;
}

/* Whether @source can feed @sink at all, asked before anything is undone. */
static gboolean
source_fits(
	GstElement *source,
	GstPad     *sink
){
	g_autoptr(GstPad) pad = NULL;
	g_autoptr(GstCaps) offered = NULL;
	g_autoptr(GstCaps) taken = NULL;

	pad = gst_element_get_static_pad(source, "src");
	if (pad == NULL)
		return TRUE;   /* the link says */
	offered = gst_pad_query_caps(pad, NULL);
	taken = gst_pad_get_pad_template_caps(sink);
	return gst_caps_can_intersect(offered, taken);
}

/*
 * matrix_rtc_media_swap_source:
 * @states: (nullable): the queue of the media the bin belongs to
 *
 * Replaces the capture source of a send bin (one made by
 * matrix_rtc_media_make_send_bin()) while it may be playing: the new
 * source (@source, or the default device source when %NULL) is added and
 * linked in place of the old one, which leaves the bin.  Starting the new
 * and stopping the old happen on other threads (see "State changes, off
 * the loop"): the old one's streaming thread may be held in the bin's
 * queue for as long as webrtcbin takes no data.  The encoder, the encryptor
 * and the payloader keep running, so the track, its transceiver and its
 * key stay; the new source's caps go through the converter and the scaler
 * as the old ones did.  A new source that does not fit is refused and the
 * old one goes on.  @source is taken (transfer full; a floating reference
 * is sunk first).
 */
gboolean
matrix_rtc_media_swap_source(
	GThreadPool        *states,
	GstElement         *bin,
	MatrixRtcMediaKind  kind,
	GstElement         *source,
	GError            **error
){
	g_autoptr(GstElement) convert = NULL;
	g_autoptr(GstPad) sink = NULL;
	g_autoptr(GstPad) peer = NULL;
	g_autoptr(GstElement) old = NULL;
	g_autoptr(GstElement) fresh = NULL;
	StateJob *job;
	gulong hold;

	g_return_val_if_fail(GST_IS_BIN(bin), FALSE);
	if (states == NULL)
		states = default_states();
	fresh = source != NULL ? source : make(kind == MATRIX_RTC_MEDIA_KIND_AUDIO ? "autoaudiosrc" : "autovideosrc");
	if (fresh == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "Could not build the media source");
		return FALSE;
	}
	/* @source is ours: only a floating reference becomes a real one */
	if (g_object_is_floating(fresh))
		gst_object_ref_sink(fresh);
	convert = gst_bin_get_by_name(GST_BIN(bin), "convert");
	sink = (convert != NULL) ? gst_element_get_static_pad(convert, "sink") : NULL;
	peer = send_bin_source_pad(bin);
	old = (peer != NULL) ? gst_pad_get_parent_element(peer) : NULL;
	if (old == NULL || GST_OBJECT_PARENT(old) != GST_OBJECT(bin))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not a send bin with a source");
		return FALSE;
	}
	if (fresh == old)
		return TRUE;

	/* 1. The new one comes in, or nothing changes. */
	if (!source_fits(fresh, sink))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "The new source does not produce the raw media of this track");
		return FALSE;
	}
	if (GST_OBJECT_PARENT(fresh) != NULL || !gst_bin_add(GST_BIN(bin), fresh))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "The new source is already in a bin");
		return FALSE;
	}

	/* 2. It takes the old one's place.  Held, the old one can go on
	 * pushing meanwhile: into nothing, not into an error. */
	hold = matrix_rtc_media_hold_pad(peer);
	gst_pad_unlink(peer, sink);
	if (!gst_element_link(fresh, convert))
	{
		if (gst_pad_link(peer, sink) == GST_PAD_LINK_OK)
			matrix_rtc_media_release_pad(peer, hold);
		gst_bin_remove(GST_BIN(bin), fresh);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "Could not link the new media source");
		return FALSE;
	}

	/* 3. The old one leaves and stops, the new one starts. */
	gst_bin_remove(GST_BIN(bin), old);
	job = state_job_new(hand_over_retire, NULL, old);
	job->pad = gst_object_ref(peer);
	job->hold = hold;
	g_thread_pool_push(states, job, NULL);
	g_thread_pool_push(states, state_job_new(start_element, NULL, fresh), NULL);
	return TRUE;
}

/*
 * matrix_rtc_media_replace_source:
 *
 * Swaps the capture source of the active local track of @kind and
 * LiveKit @lk_source (microphone or camera) for @source (or the default
 * device source).  FALSE with no error when no such track is active (the
 * source then applies from the next connection).
 */
gboolean
matrix_rtc_media_replace_source(
	MatrixRtcMedia     *self,
	MatrixRtcMediaKind  kind,
	guint               lk_source,
	GstElement         *source,
	GError            **error
){
	guint i;

	for (i = 0; i < self->local->len; i++)
	{
		LocalTrack *t = g_ptr_array_index(self->local, i);

		if (t->active && t->bin != NULL && t->kind == kind && t->source == lk_source)
			return matrix_rtc_media_swap_source(self->states, t->bin, kind, source, error);
	}
	if (source != NULL)
	{
		if (g_object_is_floating(source))
			gst_object_ref_sink(source);
		gst_object_unref(source);
	}
	return FALSE;
}

/*
 * retire_track:
 *
 * Worker: stops a send bin and takes it off webrtcbin's pad @job->pad.
 *
 * webrtcbin may hold the track's streaming thread in a blocking probe on
 * its sink pad (a stream not negotiated yet); taking the bin to NULL
 * then waits for that thread.  A flush-start through the bin's source pad
 * first releases it; a flush-stop after the unlink leaves webrtcbin's pad
 * ready for the m-line's next track.
 */
static void
retire_track(
	StateJob *job
){
	g_autoptr(GstPad) srcpad = NULL;

	srcpad = gst_element_get_static_pad(job->element, "src");
	if (srcpad != NULL)
		gst_pad_push_event(srcpad, gst_event_new_flush_start());
	gst_element_set_state(job->element, GST_STATE_NULL);
	if (srcpad != NULL)
		gst_pad_unlink(srcpad, job->pad);
	gst_pad_send_event(job->pad, gst_event_new_flush_stop(FALSE));
	gst_bin_remove(GST_BIN(job->parent), job->element);
	state_job_free(job);
}

/* Serial worker: as hand_over_retire(), for a send bin. */
static void
hand_over_track(
	StateJob *job
){
	job->func = retire_track;
	g_thread_pool_push(retire_pool(), job, NULL);
}

/*
 * matrix_rtc_media_remove_local_track:
 *
 * Ends the track published as @cid: its bin stops (the capture source
 * with it, on another thread, retire_track()) and leaves the pipeline, and
 * its transceiver turns inactive, so the next publisher offer withdraws
 * it.  The request pad stays (its m-line keeps its place in the SDP).
 * Returns whether the track was active.
 */
gboolean
matrix_rtc_media_remove_local_track(
	MatrixRtcMedia *self,
	const gchar    *cid
){
	LocalTrack *t;
	g_autoptr(GstWebRTCRTPTransceiver) trans = NULL;
	StateJob *job;

	t = find_local(self, cid);
	if (t == NULL || !t->active)
		return FALSE;
	t->active = FALSE;
	/* the pipeline's own state changes pass it by from now on */
	gst_element_set_locked_state(t->bin, TRUE);
	job = state_job_new(hand_over_track, NULL, t->bin);
	job->parent = gst_object_ref(self->pipeline);
	job->pad = gst_object_ref(t->webrtc_pad);
	g_thread_pool_push(self->states, job, NULL);
	g_clear_object(&t->bin);
	t->valve = NULL;
	g_object_get(t->webrtc_pad, "transceiver", &trans, NULL);
	if (trans != NULL)
		g_object_set(trans, "direction", GST_WEBRTC_RTP_TRANSCEIVER_DIRECTION_INACTIVE, NULL);
	return TRUE;
}

/* ── Data channels ───────────────────────────────────────────────────── */

/* More than this waits in the channel itself: the engine holds the rest,
 * where a lossy message can still give way to a newer one. */
#define CHANNEL_BUSY_BYTES (64 * 1024)

/* How long an open channel waits for the other side's word that it knows
 * of it, before it is used all the same. */
#define CHANNEL_ACK_US (3 * G_USEC_PER_SEC)

static void
unref_data(
	gpointer  data,
	GClosure *closure
){
	matrix_rtc_data_unref(data);
}

/*
 * Whether the SFU has answered the opening of the channel of @stream.
 *
 * webrtcbin calls a channel open once it has *sent* the message that opens
 * it.  What is sent on an unordered channel then can overtake that message,
 * and LiveKit, which finds data on a stream nobody opened, throws the
 * channel away: nothing sent on it arrives, for as long as the connection
 * lasts, and neither side says so.  webrtcbin does not say either when the
 * answer has come -- but it is the first thing the SFU sends on that
 * stream, and the SCTP decoder makes a pad for a stream then.
 */
static gboolean
stream_is_answered(
	GstElement *webrtc,
	gint        stream
){
	g_autofree gchar *key = NULL;

	key = g_strdup_printf("matrix-rtc-answered-%d", stream);
	return g_object_get_data(G_OBJECT(webrtc), key) != NULL;
}

/* webrtcbin's threads. */
static void
on_stream_pad(
	GstElement    *decoder,
	GstPad        *pad,
	MatrixRtcData *data
){
	g_autoptr(GstObject) webrtc = NULL;
	g_autofree gchar *name = NULL;
	guint stream;

	name = gst_pad_get_name(pad);
	webrtc = gst_object_get_parent(GST_OBJECT(decoder));
	if (webrtc != NULL && sscanf(name, "src_%u", &stream) == 1)
	{
		g_autofree gchar *key = NULL;

		key = g_strdup_printf("matrix-rtc-answered-%u", stream);
		g_object_set_data(G_OBJECT(webrtc), key, GINT_TO_POINTER(TRUE));
		matrix_rtc_data_wake(data);
	}
}

/* The publisher got an element: its SCTP decoder is the one to watch. */
static void
on_publisher_element(
	GstBin        *webrtc,
	GstElement    *element,
	MatrixRtcData *data
){
	GstElementFactory *factory;

	factory = gst_element_get_factory(element);
	if (factory != NULL && g_strcmp0(GST_OBJECT_NAME(factory), "sctpdec") == 0)
		g_signal_connect_data(element, "pad-added", G_CALLBACK(on_stream_pad), matrix_rtc_data_ref(data), unref_data,
		                      G_CONNECT_DEFAULT);
}

/* The engine's thread. */
static gboolean
channel_is_ready(
	guint    kind,
	gpointer user_data
){
	MatrixRtcMedia *self;
	GstWebRTCDataChannelState state;
	guint64 buffered;
	gint stream;
	gint64 now;

	self = user_data;
	g_object_get(self->channels[kind], "ready-state", &state, "buffered-amount", &buffered, "id", &stream, NULL);
	if (state != GST_WEBRTC_DATA_CHANNEL_STATE_OPEN || buffered > CHANNEL_BUSY_BYTES)
		return FALSE;
	/* what is sent in order cannot overtake anything */
	if (kind == MATRIX_RTC_LK_DATA_RELIABLE || stream_is_answered(self->publisher, stream))
		return TRUE;
	now = g_get_monotonic_time();
	if (self->lossy_open_since == 0)
		self->lossy_open_since = now;
	return now - self->lossy_open_since >= CHANNEL_ACK_US;
}

/* The engine's thread. */
static gboolean
channel_send(
	guint     kind,
	GBytes   *packet,
	gpointer  user_data
){
	MatrixRtcMedia *self;
	g_autoptr(GError) error = NULL;

	self = user_data;
	if (gst_webrtc_data_channel_send_data_full(self->channels[kind], packet, &error))
		return TRUE;
	g_debug("MatrixRTC: a data channel did not send: %s", error != NULL ? error->message : "(no reason)");
	return FALSE;
}

static const MatrixRtcDataWire channel_wire = { channel_send, channel_is_ready };

/* webrtcbin's threads: a channel opened, or drained. */
static void
on_channel_ready(
	GstWebRTCDataChannel *channel,
	MatrixRtcData        *data
){
	matrix_rtc_data_wake(data);
}

/* webrtcbin's threads. */
static void
on_channel_message(
	GstWebRTCDataChannel *channel,
	GBytes               *message,
	MatrixRtcData        *data
){
	g_autofree gchar *label = NULL;
	const guint8 *bytes;
	gsize len;

	if (message == NULL)
		return;
	g_object_get(channel, "label", &label, NULL);
	bytes = g_bytes_get_data(message, &len);
	matrix_rtc_data_receive(data, g_strcmp0(label, MATRIX_RTC_LK_RELIABLE_LABEL) == 0 ? MATRIX_RTC_LK_DATA_RELIABLE
	                                                                                  : MATRIX_RTC_LK_DATA_LOSSY,
	                        bytes, len);
}

/* A handler that may run on any thread for as long as the channel lives:
 * it holds the engine, not us. */
static void
connect_channel(
	GstWebRTCDataChannel *channel,
	const gchar          *signal,
	GCallback             handler,
	MatrixRtcData        *data
){
	g_signal_connect_data(channel, signal, handler, matrix_rtc_data_ref(data), unref_data, G_CONNECT_DEFAULT);
}

/* webrtcbin's thread: the SFU's channels, on which the others' packets
 * come.  They carry LiveKit's labels; others (its data tracks) are not
 * ours to read. */
static void
on_data_channel(
	GstElement           *webrtc,
	GstWebRTCDataChannel *channel,
	MatrixRtcData        *data
){
	g_autofree gchar *label = NULL;

	g_object_get(channel, "label", &label, NULL);
	if (g_strcmp0(label, MATRIX_RTC_LK_RELIABLE_LABEL) == 0 || g_strcmp0(label, MATRIX_RTC_LK_LOSSY_LABEL) == 0)
		connect_channel(channel, "on-message-data", G_CALLBACK(on_channel_message), data);
}

void
matrix_rtc_media_set_data(
	MatrixRtcMedia *self,
	MatrixRtcData  *data
){
	g_return_if_fail(self->data == NULL && !self->start_requested);
	self->data = matrix_rtc_data_ref(data);
	g_signal_connect_data(self->subscriber, "on-data-channel", G_CALLBACK(on_data_channel), matrix_rtc_data_ref(data),
	                      unref_data, G_CONNECT_DEFAULT);
	g_signal_connect_data(self->publisher, "element-added", G_CALLBACK(on_publisher_element), matrix_rtc_data_ref(data),
	                      unref_data, G_CONNECT_DEFAULT);
}

/* The publisher's two channels: webrtcbin makes them once it runs. */
static gboolean
create_channels(
	MatrixRtcMedia *self
){
	static const gchar * const labels[2] = { MATRIX_RTC_LK_RELIABLE_LABEL, MATRIX_RTC_LK_LOSSY_LABEL };
	guint i;

	for (i = 0; i < 2; i++)
	{
		g_autoptr(GstStructure) options = NULL;

		options = gst_structure_new("options", "ordered", G_TYPE_BOOLEAN, i == MATRIX_RTC_LK_DATA_RELIABLE, NULL);
		if (i == MATRIX_RTC_LK_DATA_LOSSY)
			gst_structure_set(options, "max-retransmits", G_TYPE_INT, 0, NULL);
		g_signal_emit_by_name(self->publisher, "create-data-channel", labels[i], options, &self->channels[i]);
		if (self->channels[i] == NULL)
			return FALSE;
		g_object_set(self->channels[i], "buffered-amount-low-threshold", (guint64)CHANNEL_BUSY_BYTES / 2, NULL);
		connect_channel(self->channels[i], "on-open", G_CALLBACK(on_channel_ready), self->data);
		connect_channel(self->channels[i], "on-buffered-amount-low", G_CALLBACK(on_channel_ready), self->data);
	}
	matrix_rtc_data_set_wire(self->data, &channel_wire, self);
	return TRUE;
}

/* The engine sends no more here; the channels go with the pipeline. */
static void
drop_channels(
	MatrixRtcMedia *self
){
	if (self->channels[0] != NULL && self->channels[1] != NULL)
		matrix_rtc_data_set_wire(self->data, NULL, NULL);
	g_clear_object(&self->channels[0]);
	g_clear_object(&self->channels[1]);
}

static void subscriber_negotiate_next(MatrixRtcMedia *self);

/* The context: webrtcbin runs, what waited for it goes on. */
static gboolean
on_started(
	gpointer data
){
	StateJob *job;
	MatrixRtcMedia *self;
	g_autoptr(GPtrArray) early = NULL;
	guint i;

	job = data;
	self = job->self;
	if (self->stopped)
		return G_SOURCE_REMOVE;
	if (!job->ok || (self->data != NULL && !create_channels(self)))
	{
		g_autoptr(GError) error = NULL;

		error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_FAILED, "The media pipeline failed to start");
		g_signal_emit(self, signals[SIGNAL_STARTED], 0, error);
		return G_SOURCE_REMOVE;
	}
	self->running = TRUE;
	subscriber_negotiate_next(self);
	early = g_steal_pointer(&self->early);
	self->early = g_ptr_array_new_with_free_func(early_candidate_free);
	for (i = 0; i < early->len; i++)
	{
		EarlyCandidate *c;

		c = g_ptr_array_index(early, i);
		g_signal_emit_by_name(c->target == MATRIX_RTC_LK_TARGET_PUBLISHER ? self->publisher : self->subscriber,
		                      "add-ice-candidate", c->mline, c->candidate);
	}
	g_signal_emit(self, signals[SIGNAL_STARTED], 0, NULL);
	return G_SOURCE_REMOVE;
}

/* Serial worker. */
static void
start_pipeline(
	StateJob *job
){
	job->ok = gst_element_set_state(job->element, GST_STATE_PLAYING) != GST_STATE_CHANGE_FAILURE;
	finish_on_context(job, on_started);
}

/*
 * matrix_rtc_media_start:
 *
 * Starts the pipeline, on another thread; "started" says when it plays, or
 * why it does not.  Offers and candidates that come before wait for it.
 */
void
matrix_rtc_media_start(
	MatrixRtcMedia *self
){
	if (self->start_requested || self->stopped)
		return;
	self->start_requested = TRUE;
	g_thread_pool_push(self->states, state_job_new(start_pipeline, self, self->pipeline), NULL);
}

/* The pipeline is at NULL: webrtcbin has nothing more to tell, and the
 * capture sources leave their bins, so that the next connection can use
 * them. */
static void
release_sources(
	MatrixRtcMedia *self
){
	guint i;

	if (self->publisher != NULL)
		g_signal_handlers_disconnect_by_data(self->publisher, self);
	if (self->subscriber != NULL)
		g_signal_handlers_disconnect_by_data(self->subscriber, self);
	for (i = 0; i < self->local->len; i++)
	{
		LocalTrack *t;
		g_autoptr(GstPad) pad = NULL;
		g_autoptr(GstElement) source = NULL;

		t = g_ptr_array_index(self->local, i);
		pad = t->bin != NULL ? send_bin_source_pad(t->bin) : NULL;
		source = pad != NULL ? gst_pad_get_parent_element(pad) : NULL;
		if (source != NULL)
			gst_bin_remove(GST_BIN(t->bin), source);
	}
	/* no job of the serial worker comes after the stop */
	for (i = 0; i < self->remote->len; i++)
		unhold_remote(g_ptr_array_index(self->remote, i));
	g_ptr_array_set_size(self->remote, 0);
	self->down = TRUE;
}

/* The context: nothing of the pipeline runs any more. */
static gboolean
on_stopped(
	gpointer data
){
	StateJob *job;

	job = data;
	release_sources(job->self);
	g_signal_emit(job->self, signals[SIGNAL_STOPPED], 0);
	return G_SOURCE_REMOVE;
}

/* Serial worker. */
static void
stop_pipeline(
	StateJob *job
){
	gst_element_set_state(job->element, GST_STATE_NULL);
	finish_on_context(job, on_stopped);
}

/*
 * matrix_rtc_media_stop:
 *
 * Stops for good.  The pipeline is taken to NULL on another thread, which
 * keeps a reference to the media until then; "stopped" follows on the
 * media's context, unless matrix_rtc_media_is_down() is %TRUE at once (a
 * media that was never started).
 */
void
matrix_rtc_media_stop(
	MatrixRtcMedia *self
){
	/*
	 * The identity and sink callbacks borrow their owner's pointer, and
	 * a remote track queued by "pad-added" (resolve_remote_idle()) holds
	 * a reference to us, not to the owner: once stopped, nothing calls
	 * them again, so the owner may be freed with a track in that queue.
	 */
	if (self->stopped)
		return;
	self->stopped = TRUE;
	self->running = FALSE;
	drop_channels(self);
	self->identity_func = NULL;
	self->identity_data = NULL;
	self->sink_func = NULL;
	self->sink_data = NULL;
	if (self->start_requested)
		g_thread_pool_push(self->states, state_job_new(stop_pipeline, self, self->pipeline), NULL);
	else
		release_sources(self);   /* it never left NULL */
}

gboolean
matrix_rtc_media_is_down(
	MatrixRtcMedia *self
){
	return self->down;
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
		/* the camera's or microphone's valve, never a screen share's */
		if (t->kind == kind && t->active && t->source != MATRIX_RTC_LK_SOURCE_SCREEN_SHARE &&
		    t->source != MATRIX_RTC_LK_SOURCE_SCREEN_SHARE_AUDIO)
			g_object_set(t->valve, "drop", muted, NULL);
	}
}

/* ── Negotiation ─────────────────────────────────────────────────────── */

/*
 * cid_of_media:
 *
 * Which local track m-line @m of our offer carries.  webrtcbin writes the
 * pad's "msid" property (our cid) into the m-line's
 * "a=ssrc:<n> msid:<cid> <track>" attributes once the encoder's caps
 * arrived.  Before that (an early offer) the m-line has no ssrc yet; the
 * publisher holds only our transceivers, made in the order of
 * self->local, and webrtcbin gives new transceivers the next m-lines in
 * that order, so the index decides.  (Transceivers get their mlineindex
 * only once the offer is set, so it cannot be used here.)
 */
static const gchar *
cid_of_media(
	MatrixRtcMedia    *self,
	const GstSDPMedia *media,
	guint              m
){
	guint a;
	guint i;

	for (a = 0; a < gst_sdp_media_attributes_len(media); a++)
	{
		const GstSDPAttribute *attr;
		const gchar *msid;

		attr = gst_sdp_media_get_attribute(media, a);
		if (g_strcmp0(attr->key, "ssrc") != 0 || attr->value == NULL)
			continue;
		msid = strstr(attr->value, " msid:");
		if (msid == NULL)
			continue;
		msid += strlen(" msid:");
		for (i = 0; i < self->local->len; i++)
		{
			LocalTrack *t;
			gsize len;

			t = g_ptr_array_index(self->local, i);
			len = strlen(t->cid);
			if (strncmp(msid, t->cid, len) == 0 && (msid[len] == ' ' || msid[len] == '\0'))
				return t->cid;
		}
	}
	if (m < self->local->len && g_strcmp0(gst_sdp_media_get_media(media), "application") != 0)
		return ((LocalTrack *)g_ptr_array_index(self->local, m))->cid;
	return NULL;
}

/* Rewrites each published m-line's msid to "<cid> <cid>" (stream and
 * track id: LiveKit matches the track to our AddTrackRequest by it). */
static void
rewrite_msids(
	MatrixRtcMedia   *self,
	GstSDPMessage    *sdp
){
	guint m;

	for (m = 0; m < gst_sdp_message_medias_len(sdp); m++)
	{
		GstSDPMedia *media;
		g_autofree gchar *msid = NULL;
		const gchar *cid;
		guint a;

		media = (GstSDPMedia *)gst_sdp_message_get_media(sdp, m);
		cid = cid_of_media(self, media, m);
		if (cid == NULL)
			continue;
		for (a = gst_sdp_media_attributes_len(media); a > 0; a--)
			if (g_strcmp0(gst_sdp_media_get_attribute(media, a - 1)->key, "msid") == 0)
				gst_sdp_media_remove_attribute(media, a - 1);
		msid = g_strdup_printf("%s %s", cid, cid);
		gst_sdp_media_add_attribute(media, "msid", msid);
	}
}

/* The offer is in (on the media's context): describe it locally, emit it. */
static void
on_offer_created(
	PromiseHop *hop
){
	MatrixRtcMedia *self;
	GstWebRTCSessionDescription *offer;
	g_autofree gchar *text = NULL;

	self = hop->self;
	offer = promise_description(hop, "offer");
	if (offer == NULL)
	{
		emit_error(self, "webrtcbin could not create an offer");
		return;
	}
	rewrite_msids(self, offer->sdp);
	g_signal_emit_by_name(self->publisher, "set-local-description", offer, NULL);
	text = gst_sdp_message_as_text(offer->sdp);
	gst_webrtc_session_description_free(offer);
	g_signal_emit(self, signals[SIGNAL_PUBLISHER_OFFER], 0, text);
}

/* How often, and how long at most, an offer waits for the tracks' SSRCs. */
#define OFFER_SSRC_POLL_MS   (20)
#define OFFER_SSRC_WAIT_US   (3 * G_USEC_PER_SEC)

typedef struct
{
	MatrixRtcMedia *self;      /* ref */
	gint64          deadline;  /* monotonic */
} OfferWait;

/*
 * tracks_have_ssrc:
 *
 * Whether every active local track's caps at webrtcbin carry the SSRC
 * it is sent with.  webrtcbin writes "a=ssrc" into an m-line only from
 * those caps; an offer made before them (a track added a moment ago:
 * the encoder has not produced anything yet) gets an m-line whose
 * declared SSRC is not the one on the wire, and an SFU drops RTP its
 * media section does not list (LiveKit: "Incoming unhandled RTP ssrc").
 */
static gboolean
tracks_have_ssrc(
	MatrixRtcMedia *self
){
	guint i;

	for (i = 0; i < self->local->len; i++)
	{
		LocalTrack *t;
		g_autoptr(GstCaps) caps = NULL;
		const GstStructure *s;

		t = g_ptr_array_index(self->local, i);
		if (!t->active || t->webrtc_pad == NULL)
			continue;
		caps = gst_pad_get_current_caps(t->webrtc_pad);
		s = (caps != NULL && gst_caps_get_size(caps) > 0) ? gst_caps_get_structure(caps, 0) : NULL;
		if (s == NULL || !gst_structure_has_field(s, "ssrc"))
			return FALSE;
	}
	return TRUE;
}

/* The offer, once every active track's SSRC is known (or after the wait). */
static gboolean
create_offer_when_ready(
	gpointer data
){
	OfferWait *wait;
	MatrixRtcMedia *self;
	GstPromise *promise;

	wait = data;
	self = wait->self;
	if (self->stopped)
	{
		g_object_unref(self);
		g_free(wait);
		return G_SOURCE_REMOVE;
	}
	if (!self->running)
	{
		/* the time for the SSRCs counts from when the encoders run */
		wait->deadline = g_get_monotonic_time() + OFFER_SSRC_WAIT_US;
		return G_SOURCE_CONTINUE;
	}
	if (!tracks_have_ssrc(self))
	{
		if (g_get_monotonic_time() < wait->deadline)
			return G_SOURCE_CONTINUE;
		g_debug("MatrixRTC: a local track has no SSRC yet; offering without it");
	}
	/* webrtcbin answers from its own thread; on_offer_created() takes
	 * the answer on this context, and nothing here waits for it (#485). */
	promise = promise_to_context(self, on_offer_created, NULL, NULL);
	g_signal_emit_by_name(self->publisher, "create-offer", NULL, promise);
	gst_promise_unref(promise);
	g_object_unref(self);
	g_free(wait);
	return G_SOURCE_REMOVE;
}

/*
 * matrix_rtc_media_create_offer:
 *
 * Creates the publisher offer; "publisher-offer" is emitted with it.
 * The offer is made once every active local track's SSRC is known
 * (tracks_have_ssrc()), at most OFFER_SSRC_WAIT_US later.
 */
void
matrix_rtc_media_create_offer(
	MatrixRtcMedia *self
){
	OfferWait *wait;

	wait = g_new0(OfferWait, 1);
	wait->self = g_object_ref(self);
	wait->deadline = g_get_monotonic_time() + OFFER_SSRC_WAIT_US;
	matrix_timeout_add(matrix_context_of(G_OBJECT(self)), OFFER_SSRC_POLL_MS, create_offer_when_ready, wait);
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
/*
 * matrix_rtc_media_accept_feedback:
 *
 * Adds "a=rtcp-fb:<pt> <kind>" to every video payload type of our
 * subscriber answer that the offer marked with it, for each kind webrtcbin
 * leaves out of its answer:
 *
 *   goog-remb  the SFU takes the REMB this side sends (matrix-rtc-bwe.c)
 *              as the subscriber's bandwidth;
 *   nack       the SFU resends what we report lost: without it a lost
 *              packet of a keyframe was never recovered, and video from a
 *              browser (which sends keyframes only when asked) did not
 *              start or froze for good.
 */
void
matrix_rtc_media_accept_feedback(
	const GstSDPMessage *offer,
	GstSDPMessage       *answer
){
	static const gchar * const kinds[] = { "goog-remb", "nack" };
	guint m;

	for (m = 0; m < gst_sdp_message_medias_len(answer) && m < gst_sdp_message_medias_len(offer); m++)
	{
		const GstSDPMedia *theirs;
		GstSDPMedia *ours;
		guint f;

		theirs = gst_sdp_message_get_media(offer, m);
		ours = (GstSDPMedia *)gst_sdp_message_get_media(answer, m);
		if (g_strcmp0(gst_sdp_media_get_media(ours), "video") != 0 || gst_sdp_media_get_port(ours) == 0)
			continue;
		for (f = 0; f < gst_sdp_media_formats_len(ours) * G_N_ELEMENTS(kinds); f++)
		{
			g_autofree gchar *wanted = NULL;
			gboolean offered;
			gboolean present;
			guint a;

			wanted = g_strdup_printf("%s %s", gst_sdp_media_get_format(ours, f / G_N_ELEMENTS(kinds)),
			                         kinds[f % G_N_ELEMENTS(kinds)]);
			offered = FALSE;
			present = FALSE;
			for (a = 0; a < gst_sdp_media_attributes_len(theirs); a++)
			{
				const GstSDPAttribute *attr = gst_sdp_media_get_attribute(theirs, a);

				if (g_strcmp0(attr->key, "rtcp-fb") == 0 && g_strcmp0(attr->value, wanted) == 0)
					offered = TRUE;
			}
			for (a = 0; a < gst_sdp_media_attributes_len(ours); a++)
			{
				const GstSDPAttribute *attr = gst_sdp_media_get_attribute(ours, a);

				if (g_strcmp0(attr->key, "rtcp-fb") == 0 && g_strcmp0(attr->value, wanted) == 0)
					present = TRUE;
			}
			if (offered && !present)
				gst_sdp_media_add_attribute(ours, "rtcp-fb", wanted);
		}
	}
}

/*
 * request_retransmission:
 *
 * Turns on NACK for the subscriber's video transceivers: the jitterbuffer
 * then asks the SFU for each lost packet (and webrtcbin maps the SFU's
 * RTX payload types), so a keyframe that lost a packet is completed
 * instead of thrown away.
 */
static void
request_retransmission(
	GstElement *webrtcbin
){
	GArray *transceivers;
	guint i;

	transceivers = NULL;
	g_signal_emit_by_name(webrtcbin, "get-transceivers", &transceivers);
	if (transceivers == NULL)
		return;
	for (i = 0; i < transceivers->len; i++)
	{
		GstWebRTCRTPTransceiver *trans;
		GstWebRTCKind kind;

		trans = g_array_index(transceivers, GstWebRTCRTPTransceiver *, i);
		kind = GST_WEBRTC_KIND_UNKNOWN;
		g_object_get(trans, "kind", &kind, NULL);
		if (kind == GST_WEBRTC_KIND_VIDEO)
			g_object_set(trans, "do-nack", TRUE, NULL);
	}
	g_array_unref(transceivers);
}

/* The answer is in (on the media's context): adjust, apply, emit. */
static void
on_answer_created(
	PromiseHop *hop
){
	MatrixRtcMedia *self;
	GstWebRTCSessionDescription *offer;
	GstWebRTCSessionDescription *answer;
	g_autofree gchar *text = NULL;

	self = hop->self;
	offer = hop->data;
	answer = promise_description(hop, "answer");
	if (answer == NULL)
		emit_error(self, "webrtcbin could not answer the SFU offer");
	else
	{
		matrix_rtc_media_accept_feedback(offer->sdp, answer->sdp);
		g_signal_emit_by_name(self->subscriber, "set-local-description", answer, NULL);
		request_retransmission(self->subscriber);
		text = gst_sdp_message_as_text(answer->sdp);
		gst_webrtc_session_description_free(answer);
		g_signal_emit(self, signals[SIGNAL_SUBSCRIBER_ANSWER], 0, text);
	}
	self->subscriber_busy = FALSE;
	subscriber_negotiate_next(self);
}

/* The SFU's offer is applied (on the media's context): answer it. */
static void
on_remote_offer_set(
	PromiseHop *hop
){
	MatrixRtcMedia *self;
	GstPromise *promise;

	self = hop->self;
	/* refused (webrtcbin replies with an "error" field) or never applied:
	 * there is nothing to answer, and the next offer may go */
	if (hop->result != GST_PROMISE_RESULT_REPLIED ||
	    (gst_promise_get_reply(hop->promise) != NULL &&
	     gst_structure_has_field(gst_promise_get_reply(hop->promise), "error")))
	{
		emit_error(self, "webrtcbin could not apply the SFU offer");
		self->subscriber_busy = FALSE;
		subscriber_negotiate_next(self);
		return;
	}
	/* the RTP session exists now: our REMB goes with its RTCP */
	if (self->bwe != NULL && !matrix_rtc_bwe_attach(self->bwe, self->subscriber))
		g_debug("MatrixRTC: no RTP session to send the bandwidth estimate with yet");
	/* the offer travels on to the answer (for its feedback attributes) */
	promise = promise_to_context(self, on_answer_created, g_steal_pointer(&hop->data),
	                             (GDestroyNotify)gst_webrtc_session_description_free);
	g_signal_emit_by_name(self->subscriber, "create-answer", NULL, promise);
	gst_promise_unref(promise);
}

/*
 * One subscriber negotiation at a time: set-remote-description, then
 * create-answer once it is applied.  A second SFU offer arriving while
 * the first is in flight waits here, so its set-remote-description cannot
 * land between the first one's and that one's create-answer (which would
 * then answer the second offer twice).
 */
static void
subscriber_negotiate_next(
	MatrixRtcMedia *self
){
	GstWebRTCSessionDescription *offer;
	GstPromise *promise;

	if (self->subscriber_busy || !self->running)
		return;
	offer = g_queue_pop_head(&self->subscriber_offers);
	if (offer == NULL)
		return;
	self->subscriber_busy = TRUE;
	promise = promise_to_context(self, on_remote_offer_set, offer,
	                             (GDestroyNotify)gst_webrtc_session_description_free);
	g_signal_emit_by_name(self->subscriber, "set-remote-description", offer, promise);
	gst_promise_unref(promise);
}

/* Whether @media is marked "a=inactive" (an attribute without a value). */
static gboolean
media_is_inactive(
	const GstSDPMedia *media
){
	guint a;

	for (a = 0; a < gst_sdp_media_attributes_len(media); a++)
		if (g_strcmp0(gst_sdp_media_get_attribute(media, a)->key, "inactive") == 0)
			return TRUE;
	return FALSE;
}

/*
 * follow_offer:
 *
 * An offer says of m-line @mid that @msid sends there now, or nobody
 * (%NULL).  The branch of a track that ended goes; when the m-line has
 * another track already, that one's first packet gets a new branch
 * (drop_until_wanted()).
 */
static void
follow_offer(
	MatrixRtcMedia *self,
	const gchar    *mid,
	const gchar    *msid
){
	guint i;

	for (i = 0; i < self->remote->len; i++)
	{
		RemoteTrack *t;

		t = g_ptr_array_index(self->remote, i);
		if (g_strcmp0(t->mid, mid) != 0)
			continue;
		if (t->branch != NULL && g_strcmp0(t->msid, msid) != 0)
			end_remote(self, t);
		g_atomic_int_set(&t->wanted, t->branch == NULL && msid != NULL);
	}
}

/*
 * matrix_rtc_media_set_subscriber_offer:
 *
 * Applies the SFU's subscriber offer and answers it: "subscriber-answer"
 * is emitted with the answer, later, on the media's context; a failure of
 * webrtcbin's is "error".  Only a malformed offer fails here.
 */
gboolean
matrix_rtc_media_set_subscriber_offer(
	MatrixRtcMedia *self,
	const gchar    *sdp,
	GError        **error
){
	GstWebRTCSessionDescription *offer;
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
		if (mid == NULL || strlen(mid) > 64)
			continue;
		if (msid != NULL && strlen(msid) > 512)
			continue;
		/* nobody sends there any more (an SFU keeps the m-line) */
		if (media_is_inactive(media))
			msid = NULL;
		if (msid != NULL)
			g_hash_table_replace(self->remote_msid, g_strdup(mid), g_strdup(msid));
		else
			g_hash_table_remove(self->remote_msid, mid);
		follow_offer(self, mid, msid);
	}
	g_queue_push_tail(&self->subscriber_offers, offer);
	subscriber_negotiate_next(self);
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
