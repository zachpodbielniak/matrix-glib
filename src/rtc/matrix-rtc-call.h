/* matrix-rtc-call.h - a MatrixRTC group call (LiveKit SFU, GStreamer webrtcbin)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_CALL_H
#define MATRIX_RTC_CALL_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <gio/gio.h>
#include <gst/gst.h>
#include <matrix-glib.h>
#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-session.h"
#include "rtc/matrix-rtc-keyring.h"
#include "rtc/matrix-rtc-key-exchange.h"
#include "rtc/matrix-rtc-participant.h"

G_BEGIN_DECLS

/**
 * MatrixRtcSinkFactory:
 * @participant: the participant whose track it is
 * @kind: audio or video
 * @user_data: data given with the factory
 *
 * Creates the element a remote track is rendered into (decoded raw audio
 * or video arrives at its sink pad), e.g. a sink wrapped for a toolkit.
 * Return %NULL for the default: `autoaudiosink` for audio, an RGBA
 * `appsink` for video (pull frames with gst_app_sink_pull_sample()).
 *
 * Returns: (transfer floating) (nullable): the sink element
 */
typedef GstElement *(*MatrixRtcSinkFactory)(MatrixRtcParticipant *participant,
                                             MatrixRtcMediaKind    kind,
                                             gpointer              user_data);

#define MATRIX_RTC_TYPE_CALL (matrix_rtc_call_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcCall, matrix_rtc_call, MATRIX_RTC, CALL, GObject)

MatrixRtcCall *
matrix_rtc_call_new(
	MatrixClient        *client,
	MatrixRoom          *room,
	MatrixCryptoMachine *machine
);

MatrixRtcSession *
matrix_rtc_call_get_session(
	MatrixRtcCall *self
);

MatrixRtcKeyExchange *
matrix_rtc_call_get_key_exchange(
	MatrixRtcCall *self
);

MatrixRtcKeyring *
matrix_rtc_call_get_keyring(
	MatrixRtcCall *self
);

MatrixRtcCallState
matrix_rtc_call_get_state(
	MatrixRtcCall *self
);

const GError *
matrix_rtc_call_get_error(
	MatrixRtcCall *self
);

GListModel *
matrix_rtc_call_get_participants(
	MatrixRtcCall *self
);

MatrixRtcParticipant *
matrix_rtc_call_get_local_participant(
	MatrixRtcCall *self
);

gboolean
matrix_rtc_call_is_encrypted(
	MatrixRtcCall *self
);

void
matrix_rtc_call_set_allow_unencrypted(
	MatrixRtcCall *self,
	gboolean       allow
);

gboolean
matrix_rtc_call_get_allow_unencrypted(
	MatrixRtcCall *self
);

void
matrix_rtc_call_set_allow_direct_media(
	MatrixRtcCall *self,
	gboolean       allow
);

gboolean
matrix_rtc_call_get_allow_direct_media(
	MatrixRtcCall *self
);

gboolean
matrix_rtc_call_needs_direct_media(
	MatrixRtcCall *self
);

void
matrix_rtc_call_set_media_enabled(
	MatrixRtcCall *self,
	gboolean       enabled
);

gboolean
matrix_rtc_call_get_media_enabled(
	MatrixRtcCall *self
);

void
matrix_rtc_call_set_audio_source(
	MatrixRtcCall *self,
	GstElement    *source
);

void
matrix_rtc_call_set_video_source(
	MatrixRtcCall *self,
	GstElement    *source
);

gboolean
matrix_rtc_call_set_audio_device(
	MatrixRtcCall *self,
	GstDevice     *device,
	GError       **error
);

gboolean
matrix_rtc_call_set_video_device(
	MatrixRtcCall *self,
	GstDevice     *device,
	GError       **error
);

void
matrix_rtc_call_set_sink_factory(
	MatrixRtcCall        *self,
	MatrixRtcSinkFactory  factory,
	gpointer              user_data,
	GDestroyNotify        destroy
);

void
matrix_rtc_call_set_microphone_muted(
	MatrixRtcCall *self,
	gboolean       muted
);

gboolean
matrix_rtc_call_get_microphone_muted(
	MatrixRtcCall *self
);

void
matrix_rtc_call_set_camera_enabled(
	MatrixRtcCall *self,
	gboolean       enabled
);

gboolean
matrix_rtc_call_get_camera_enabled(
	MatrixRtcCall *self
);

gboolean
matrix_rtc_call_start_screen_share(
	MatrixRtcCall *self,
	GstElement    *source,
	GError       **error
);

void
matrix_rtc_call_stop_screen_share(
	MatrixRtcCall *self
);

gboolean
matrix_rtc_call_get_screen_sharing(
	MatrixRtcCall *self
);

void
matrix_rtc_call_set_screen_share_sink_factory(
	MatrixRtcCall        *self,
	MatrixRtcSinkFactory  factory,
	gpointer              user_data,
	GDestroyNotify        destroy
);

void
matrix_rtc_call_join_async(
	MatrixRtcCall       *self,
	MatrixRtcCallIntent  intent,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_rtc_call_join_finish(
	MatrixRtcCall *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_rtc_call_leave_async(
	MatrixRtcCall       *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_rtc_call_leave_finish(
	MatrixRtcCall *self,
	GAsyncResult  *result,
	GError       **error
);

G_END_DECLS

#endif /* MATRIX_RTC_CALL_H */
