/* matrix-rtc-participant.h - one participant of a MatrixRTC call
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_PARTICIPANT_H
#define MATRIX_RTC_PARTICIPANT_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

#define MATRIX_RTC_TYPE_PARTICIPANT (matrix_rtc_participant_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcParticipant, matrix_rtc_participant, MATRIX_RTC, PARTICIPANT, GObject)

const gchar *
matrix_rtc_participant_get_identity(
	MatrixRtcParticipant *self
);

const gchar *
matrix_rtc_participant_get_sid(
	MatrixRtcParticipant *self
);

const gchar *
matrix_rtc_participant_get_user_id(
	MatrixRtcParticipant *self
);

const gchar *
matrix_rtc_participant_get_device_id(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_is_member(
	MatrixRtcParticipant *self
);

const gchar *
matrix_rtc_participant_get_name(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_is_local(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_has_audio(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_has_video(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_is_audio_muted(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_is_video_muted(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_is_speaking(
	MatrixRtcParticipant *self
);

gdouble
matrix_rtc_participant_get_audio_level(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_is_encrypted(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_has_screen_share(
	MatrixRtcParticipant *self
);

gboolean
matrix_rtc_participant_is_screen_share_muted(
	MatrixRtcParticipant *self
);

G_END_DECLS

#endif /* MATRIX_RTC_PARTICIPANT_H */
