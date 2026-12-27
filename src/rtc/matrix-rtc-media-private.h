/* matrix-rtc-media-private.h - the GStreamer webrtcbin media engine of a call
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_MEDIA_PRIVATE_H
#define MATRIX_RTC_MEDIA_PRIVATE_H

#include <gst/gst.h>
#include <gst/sdp/sdp.h>
#include "rtc/matrix-rtc-data-private.h"
#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-keyring.h"
#include "rtc/matrix-rtc-proto-private.h"

G_BEGIN_DECLS

#define MATRIX_RTC_TYPE_MEDIA (matrix_rtc_media_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcMedia, matrix_rtc_media, MATRIX_RTC, MEDIA, GObject)

/* Maps a remote track (by its SDP msid) to the sender's identity, and
 * sets *source to the track's LiveKit TrackSource when known. */
typedef gchar *(*MatrixRtcMediaIdentityFunc)(const gchar *track_sid,
                                              const gchar *stream_id,
                                              guint       *source,
                                              gpointer     user_data);

/* Creates the sink for a remote track (NULL: the default sink). */
typedef GstElement *(*MatrixRtcMediaSinkFunc)(const gchar        *identity,
                                               MatrixRtcMediaKind  kind,
                                               guint               source,
                                               gpointer            user_data);

G_GNUC_INTERNAL gboolean
matrix_rtc_media_is_available(
	GError **error
);

G_GNUC_INTERNAL MatrixRtcMedia *
matrix_rtc_media_new(
	MatrixRtcKeyring *keyring,
	const gchar      *identity,
	gboolean          encrypted,
	GError          **error
);

G_GNUC_INTERNAL void
matrix_rtc_media_set_identity_func(
	MatrixRtcMedia             *self,
	MatrixRtcMediaIdentityFunc  func,
	gpointer                    user_data
);

G_GNUC_INTERNAL void
matrix_rtc_media_set_sink_func(
	MatrixRtcMedia         *self,
	MatrixRtcMediaSinkFunc  func,
	gpointer                user_data
);

/* As matrix_rtc_media_is_available(), for data channels too. */
G_GNUC_INTERNAL gboolean
matrix_rtc_media_is_data_available(
	GError **error
);

/*
 * matrix_rtc_media_set_data:
 * Carries @data over this connection: once it runs, the publisher gets
 * LiveKit's two data channels (before "started", so that the first offer
 * has them), and what comes on the subscriber's goes to @data.  Before
 * matrix_rtc_media_start().
 */
G_GNUC_INTERNAL void
matrix_rtc_media_set_data(
	MatrixRtcMedia *self,
	MatrixRtcData  *data
);

G_GNUC_INTERNAL void
matrix_rtc_media_set_ice_servers(
	MatrixRtcMedia *self,
	GPtrArray      *servers
);

G_GNUC_INTERNAL GstElement *
matrix_rtc_media_make_send_bin(
	MatrixRtcKeyring   *keyring,
	const gchar        *identity,
	gboolean            encrypted,
	MatrixRtcMediaKind  kind,
	guint               source_kind,
	GstElement         *source,
	GError            **error
);

G_GNUC_INTERNAL gboolean
matrix_rtc_media_add_local_track(
	MatrixRtcMedia     *self,
	MatrixRtcMediaKind  kind,
	guint               source_kind,
	const gchar        *cid,
	GstElement         *source,
	GError            **error
);

G_GNUC_INTERNAL gboolean
matrix_rtc_media_swap_source(
	GThreadPool        *states,
	GstElement         *bin,
	MatrixRtcMediaKind  kind,
	GstElement         *source,
	GError            **error
);

G_GNUC_INTERNAL gboolean
matrix_rtc_media_replace_source(
	MatrixRtcMedia     *self,
	MatrixRtcMediaKind  kind,
	guint               lk_source,
	GstElement         *source,
	GError            **error
);

G_GNUC_INTERNAL gboolean
matrix_rtc_media_remove_local_track(
	MatrixRtcMedia *self,
	const gchar    *cid
);

/* Starts on another thread: "started" (GError or NULL) follows. */
G_GNUC_INTERNAL void
matrix_rtc_media_start(
	MatrixRtcMedia *self
);

/* Stops on another thread: "stopped" follows, unless it is down at once
 * (never started). */
G_GNUC_INTERNAL void
matrix_rtc_media_stop(
	MatrixRtcMedia *self
);

/* Whether a stop is over: the pipeline is at NULL, its sources are free. */
G_GNUC_INTERNAL gboolean
matrix_rtc_media_is_down(
	MatrixRtcMedia *self
);

G_GNUC_INTERNAL void
matrix_rtc_media_create_offer(
	MatrixRtcMedia *self
);

G_GNUC_INTERNAL gboolean
matrix_rtc_media_set_publisher_answer(
	MatrixRtcMedia *self,
	const gchar    *sdp,
	GError        **error
);

G_GNUC_INTERNAL gboolean
matrix_rtc_media_set_subscriber_offer(
	MatrixRtcMedia *self,
	const gchar    *sdp,
	GError        **error
);

G_GNUC_INTERNAL gboolean
matrix_rtc_media_add_ice_candidate(
	MatrixRtcMedia *self,
	guint           target,
	const gchar    *candidate_init,
	GError        **error
);

G_GNUC_INTERNAL void
matrix_rtc_media_set_muted(
	MatrixRtcMedia     *self,
	MatrixRtcMediaKind  kind,
	gboolean            muted
);

G_GNUC_INTERNAL GstElement *
matrix_rtc_media_get_pipeline(
	MatrixRtcMedia *self
);

/*
 * matrix_rtc_media_harden_webrtcbin:
 * Turns off UPnP on @webrtcbin's libnice agent: a call must never ask the
 * router to open ports on its own, and on hosts with interfaces GUPnP
 * cannot use (VPNs) it only produces warnings.
 */
G_GNUC_INTERNAL void
matrix_rtc_media_harden_webrtcbin(
	GstElement *webrtcbin
);

/*
 * matrix_rtc_media_hold_pad:
 * Drops the buffers on a new webrtcbin source @pad until
 * matrix_rtc_media_release_pad(): data pushed on an unlinked pad returns
 * NOT_LINKED, which stops the transport's receive thread for every track.
 * Returns: the hold, for matrix_rtc_media_release_pad()
 */
G_GNUC_INTERNAL gulong
matrix_rtc_media_hold_pad(
	GstPad *pad
);

/*
 * matrix_rtc_media_release_pad:
 * Lets @pad's buffers through again, once it is linked.
 */
/*
 * matrix_rtc_media_accept_feedback:
 * Adds "a=rtcp-fb:<pt> goog-remb" and "a=rtcp-fb:<pt> nack" to each video
 * payload type of @answer that @offer marked with them (webrtcbin answers
 * neither).
 */
G_GNUC_INTERNAL void
matrix_rtc_media_accept_feedback(
	const GstSDPMessage *offer,
	GstSDPMessage       *answer
);

G_GNUC_INTERNAL void
matrix_rtc_media_release_pad(
	GstPad *pad,
	gulong  hold
);

/*
 * matrix_rtc_media_promise_for_testing:
 * A promise built the way the offer/answer chain builds them: once it is
 * answered, @done runs with @data on @self's context, and @data_free
 * frees @data there (or wherever the promise is dropped, unanswered).
 * Tests only: it lets a test answer and drop the promise from another
 * thread in the order webrtcbin does.
 */
G_GNUC_INTERNAL GstPromise *
matrix_rtc_media_promise_for_testing(
	MatrixRtcMedia *self,
	GFunc           done,
	gpointer        data,
	GDestroyNotify  data_free
);

G_END_DECLS

#endif /* MATRIX_RTC_MEDIA_PRIVATE_H */
