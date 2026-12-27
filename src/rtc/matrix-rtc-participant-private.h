/* matrix-rtc-participant-private.h - setters the call uses
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_PARTICIPANT_PRIVATE_H
#define MATRIX_RTC_PARTICIPANT_PRIVATE_H

#include "rtc/matrix-rtc-participant.h"
#include "rtc/matrix-rtc-proto-private.h"

G_BEGIN_DECLS

G_GNUC_INTERNAL MatrixRtcParticipant *
matrix_rtc_participant_new_internal(
	const gchar *identity,
	gboolean     local
);

G_GNUC_INTERNAL void
matrix_rtc_participant_set_membership_internal(
	MatrixRtcParticipant *self,
	const gchar          *user_id,
	const gchar          *device_id
);

G_GNUC_INTERNAL void
matrix_rtc_participant_update_internal(
	MatrixRtcParticipant         *self,
	const MatrixRtcLkParticipant *info
);

G_GNUC_INTERNAL gboolean
matrix_rtc_participant_owns_track_internal(
	MatrixRtcParticipant *self,
	const gchar          *track_sid
);

G_GNUC_INTERNAL void
matrix_rtc_participant_set_track_muted_internal(
	MatrixRtcParticipant *self,
	const gchar          *track_sid,
	gboolean              muted
);

G_GNUC_INTERNAL void
matrix_rtc_participant_set_local_media_internal(
	MatrixRtcParticipant *self,
	gboolean              has_audio,
	gboolean              audio_muted,
	gboolean              has_video,
	gboolean              video_muted
);

G_GNUC_INTERNAL void
matrix_rtc_participant_set_local_screen_share_internal(
	MatrixRtcParticipant *self,
	gboolean              sharing
);

G_GNUC_INTERNAL guint
matrix_rtc_participant_get_track_source_internal(
	MatrixRtcParticipant *self,
	const gchar          *track_sid
);

G_GNUC_INTERNAL void
matrix_rtc_participant_set_speaking_internal(
	MatrixRtcParticipant *self,
	gboolean              speaking,
	gdouble               level
);

/* LiveKit's ConnectionQuality (0 poor, 1 good, 2 excellent, 3 lost), or -1. */
G_GNUC_INTERNAL void
matrix_rtc_participant_set_quality_internal(
	MatrixRtcParticipant *self,
	gint                  quality
);

G_GNUC_INTERNAL gint
matrix_rtc_participant_get_quality_internal(
	MatrixRtcParticipant *self
);

G_GNUC_INTERNAL void
matrix_rtc_participant_set_encrypted_internal(
	MatrixRtcParticipant *self,
	gboolean              encrypted
);

G_END_DECLS

#endif /* MATRIX_RTC_PARTICIPANT_PRIVATE_H */
