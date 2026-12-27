/* matrix-rtc-participant.c - one participant of a MatrixRTC call
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A read-only view for frontends: identity (and, for `user:device`
 * identities, the Matrix user and device), what the participant publishes,
 * mute and speaking state from the SFU, and whether we hold a media key
 * for them.  Every property notifies on change.  The SFU's names are
 * untrusted display data.  Tracks are told apart by their LiveKit source:
 * a screen share (SCREEN_SHARE, a video track of its own) never counts
 * as the camera, and its audio (SCREEN_SHARE_AUDIO) never as the
 * microphone.
 */

#include "rtc/matrix-rtc-participant-private.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

struct _MatrixRtcParticipant
{
	GObject    parent_instance;

	gchar     *identity;
	gchar     *sid;
	gchar     *user_id;
	gchar     *device_id;
	gchar     *name;
	gboolean   local;
	gboolean   has_audio;
	gboolean   has_video;
	gboolean   audio_muted;
	gboolean   video_muted;
	gboolean   has_screen_share;
	gboolean   screen_share_muted;
	gboolean   speaking;
	gdouble    level;
	gboolean   encrypted;
	gint       quality;  /* LiveKit's ConnectionQuality, or -1 */
	gboolean   member;   /* matched to an active call membership */
	GPtrArray *tracks;   /* MatrixRtcLkTrack */
};

enum
{
	PROP_0,
	PROP_IDENTITY,
	PROP_SID,
	PROP_NAME,
	PROP_HAS_AUDIO,
	PROP_HAS_VIDEO,
	PROP_AUDIO_MUTED,
	PROP_VIDEO_MUTED,
	PROP_SPEAKING,
	PROP_AUDIO_LEVEL,
	PROP_ENCRYPTED,
	PROP_HAS_SCREEN_SHARE,
	PROP_SCREEN_SHARE_MUTED,
	PROP_MEMBER,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

G_DEFINE_FINAL_TYPE(MatrixRtcParticipant, matrix_rtc_participant, G_TYPE_OBJECT)

static void
matrix_rtc_participant_finalize(
	GObject *object
){
	MatrixRtcParticipant *self;

	self = MATRIX_RTC_PARTICIPANT(object);
	g_free(self->identity);
	g_free(self->sid);
	g_free(self->user_id);
	g_free(self->device_id);
	g_free(self->name);
	g_ptr_array_unref(self->tracks);
	G_OBJECT_CLASS(matrix_rtc_participant_parent_class)->finalize(object);
}

static void
matrix_rtc_participant_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRtcParticipant *self;

	self = MATRIX_RTC_PARTICIPANT(object);
	switch (prop_id)
	{
	case PROP_IDENTITY: g_value_set_string(value, self->identity); break;
	case PROP_SID: g_value_set_string(value, self->sid); break;
	case PROP_NAME: g_value_set_string(value, self->name); break;
	case PROP_HAS_AUDIO: g_value_set_boolean(value, self->has_audio); break;
	case PROP_HAS_VIDEO: g_value_set_boolean(value, self->has_video); break;
	case PROP_AUDIO_MUTED: g_value_set_boolean(value, self->audio_muted); break;
	case PROP_VIDEO_MUTED: g_value_set_boolean(value, self->video_muted); break;
	case PROP_SPEAKING: g_value_set_boolean(value, self->speaking); break;
	case PROP_AUDIO_LEVEL: g_value_set_double(value, self->level); break;
	case PROP_ENCRYPTED: g_value_set_boolean(value, self->encrypted); break;
	case PROP_HAS_SCREEN_SHARE: g_value_set_boolean(value, self->has_screen_share); break;
	case PROP_SCREEN_SHARE_MUTED: g_value_set_boolean(value, self->screen_share_muted); break;
	case PROP_MEMBER: g_value_set_boolean(value, self->member); break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_participant_class_init(
	MatrixRtcParticipantClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_rtc_participant_finalize;
	object_class->get_property = matrix_rtc_participant_get_property;

#define RO (G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY)
	/**
	 * MatrixRtcParticipant:identity:
	 *
	 * The LiveKit participant identity.
	 */
	properties[PROP_IDENTITY] = g_param_spec_string("identity", NULL, NULL, NULL, RO);
	/**
	 * MatrixRtcParticipant:sid:
	 *
	 * The SFU's participant sid, once known.
	 */
	properties[PROP_SID] = g_param_spec_string("sid", NULL, NULL, NULL, RO);
	/**
	 * MatrixRtcParticipant:name:
	 *
	 * The SFU's display name (untrusted).
	 */
	properties[PROP_NAME] = g_param_spec_string("name", NULL, NULL, NULL, RO);
	/**
	 * MatrixRtcParticipant:has-audio:
	 *
	 * Whether a microphone track is published.
	 */
	properties[PROP_HAS_AUDIO] = g_param_spec_boolean("has-audio", NULL, NULL, FALSE, RO);
	/**
	 * MatrixRtcParticipant:has-video:
	 *
	 * Whether a camera track is published.
	 */
	properties[PROP_HAS_VIDEO] = g_param_spec_boolean("has-video", NULL, NULL, FALSE, RO);
	/**
	 * MatrixRtcParticipant:audio-muted:
	 *
	 * Whether the microphone track is muted.
	 */
	properties[PROP_AUDIO_MUTED] = g_param_spec_boolean("audio-muted", NULL, NULL, FALSE, RO);
	/**
	 * MatrixRtcParticipant:video-muted:
	 *
	 * Whether the camera track is muted.
	 */
	properties[PROP_VIDEO_MUTED] = g_param_spec_boolean("video-muted", NULL, NULL, FALSE, RO);
	/**
	 * MatrixRtcParticipant:speaking:
	 *
	 * Whether the SFU reports the participant as speaking.
	 */
	properties[PROP_SPEAKING] = g_param_spec_boolean("speaking", NULL, NULL, FALSE, RO);
	/**
	 * MatrixRtcParticipant:audio-level:
	 *
	 * The SFU's audio level, 0 to 1.
	 */
	properties[PROP_AUDIO_LEVEL] = g_param_spec_double("audio-level", NULL, NULL, 0.0, 1.0, 0.0, RO);
	/**
	 * MatrixRtcParticipant:encrypted:
	 *
	 * Whether we hold a media key for the participant (their media can
	 * be decrypted); always %TRUE for ourselves in an encrypted call.
	 */
	properties[PROP_ENCRYPTED] = g_param_spec_boolean("encrypted", NULL, NULL, FALSE, RO);
	/**
	 * MatrixRtcParticipant:has-screen-share:
	 *
	 * Whether a screen share track (LiveKit source `SCREEN_SHARE`) is
	 * published; for ourselves, whether we share our screen.
	 */
	properties[PROP_HAS_SCREEN_SHARE] = g_param_spec_boolean("has-screen-share", NULL, NULL, FALSE, RO);
	/**
	 * MatrixRtcParticipant:screen-share-muted:
	 *
	 * Whether the screen share track is muted (paused).
	 */
	properties[PROP_SCREEN_SHARE_MUTED] = g_param_spec_boolean("screen-share-muted", NULL, NULL, FALSE, RO);
	/**
	 * MatrixRtcParticipant:member:
	 *
	 * Whether the participant's SFU identity matches an active call
	 * membership of a joined room member (always %TRUE for ourselves).
	 * Only then are matrix_rtc_participant_get_user_id() and
	 * matrix_rtc_participant_get_device_id() set: the SFU alone cannot
	 * name a participant after a Matrix user.  Applications should hide
	 * participants that are not members, or show them as unverified.
	 */
	properties[PROP_MEMBER] = g_param_spec_boolean("member", NULL, NULL, FALSE, RO);
#undef RO
	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_rtc_participant_init(
	MatrixRtcParticipant *self
){
	self->tracks = g_ptr_array_new_with_free_func(matrix_rtc_lk_track_free);
	self->quality = -1;
}

static void set_bool(MatrixRtcParticipant *self, gboolean *field, gboolean value, guint prop);

/*
 * A participant as the SFU announced it.  The identity is the SFU's word
 * only (the JWT service and the SFU choose it), so it is not split into
 * a Matrix user and device here: the call binds the participant to the
 * active membership with the same LiveKit identity
 * (matrix_rtc_participant_set_membership_internal()).
 */
MatrixRtcParticipant *
matrix_rtc_participant_new_internal(
	const gchar *identity,
	gboolean     local
){
	MatrixRtcParticipant *self;

	self = g_object_new(MATRIX_RTC_TYPE_PARTICIPANT, NULL);
	self->identity = g_strdup(identity);
	self->local = local;
	return self;
}

/* Binds (or, with NULLs, unbinds) the participant to the Matrix user and
 * device of the call membership its identity belongs to. */
void
matrix_rtc_participant_set_membership_internal(
	MatrixRtcParticipant *self,
	const gchar          *user_id,
	const gchar          *device_id
){
	gboolean member;

	member = user_id != NULL && device_id != NULL;
	if (!member)
		user_id = device_id = NULL;
	if (g_strcmp0(self->user_id, user_id) != 0 || g_strcmp0(self->device_id, device_id) != 0)
	{
		g_free(self->user_id);
		g_free(self->device_id);
		self->user_id = g_strdup(user_id);
		self->device_id = g_strdup(device_id);
	}
	set_bool(self, &self->member, member, PROP_MEMBER);
}

static void
set_bool(
	MatrixRtcParticipant *self,
	gboolean             *field,
	gboolean              value,
	guint                 prop
){
	if (*field == value)
		return;
	*field = value;
	g_object_notify_by_pspec(G_OBJECT(self), properties[prop]);
}

/* has-audio/has-video come from the microphone and camera tracks only
 * (a track without a source counts by its type, as before LiveKit sent
 * sources); the screen share is its own flag. */
static void
recompute_tracks(
	MatrixRtcParticipant *self
){
	gboolean audio;
	gboolean video;
	gboolean screen;
	gboolean audio_muted;
	gboolean video_muted;
	gboolean screen_muted;
	guint i;

	audio = video = screen = FALSE;
	audio_muted = video_muted = screen_muted = FALSE;
	for (i = 0; i < self->tracks->len; i++)
	{
		MatrixRtcLkTrack *t;

		t = g_ptr_array_index(self->tracks, i);
		if (t->source == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE && t->type == MATRIX_RTC_LK_TRACK_VIDEO)
		{
			screen = TRUE;
			screen_muted = t->muted;
		}
		else if (t->source == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE ||
		         t->source == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE_AUDIO)
			continue;   /* the shared screen's audio (or a malformed track) */
		else if (t->type == MATRIX_RTC_LK_TRACK_AUDIO)
		{
			audio = TRUE;
			audio_muted = t->muted;
		}
		else if (t->type == MATRIX_RTC_LK_TRACK_VIDEO)
		{
			video = TRUE;
			video_muted = t->muted;
		}
	}
	set_bool(self, &self->has_audio, audio, PROP_HAS_AUDIO);
	set_bool(self, &self->has_video, video, PROP_HAS_VIDEO);
	set_bool(self, &self->audio_muted, audio_muted, PROP_AUDIO_MUTED);
	set_bool(self, &self->video_muted, video_muted, PROP_VIDEO_MUTED);
	set_bool(self, &self->has_screen_share, screen, PROP_HAS_SCREEN_SHARE);
	set_bool(self, &self->screen_share_muted, screen_muted, PROP_SCREEN_SHARE_MUTED);
}

void
matrix_rtc_participant_update_internal(
	MatrixRtcParticipant         *self,
	const MatrixRtcLkParticipant *info
){
	guint i;

	g_object_freeze_notify(G_OBJECT(self));
	if (g_strcmp0(self->sid, info->sid) != 0)
	{
		g_free(self->sid);
		self->sid = g_strdup(info->sid);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_SID]);
	}
	if (g_strcmp0(self->name, info->name) != 0)
	{
		g_free(self->name);
		self->name = g_strdup(info->name);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_NAME]);
	}
	g_ptr_array_set_size(self->tracks, 0);
	for (i = 0; i < info->tracks->len; i++)
		g_ptr_array_add(self->tracks, matrix_rtc_lk_track_copy(g_ptr_array_index(info->tracks, i)));
	if (!self->local)
		recompute_tracks(self);
	g_object_thaw_notify(G_OBJECT(self));
}

gboolean
matrix_rtc_participant_owns_track_internal(
	MatrixRtcParticipant *self,
	const gchar          *track_sid
){
	guint i;

	for (i = 0; i < self->tracks->len; i++)
		if (g_strcmp0(((MatrixRtcLkTrack *)g_ptr_array_index(self->tracks, i))->sid, track_sid) == 0)
			return TRUE;
	return FALSE;
}

void
matrix_rtc_participant_set_track_muted_internal(
	MatrixRtcParticipant *self,
	const gchar          *track_sid,
	gboolean              muted
){
	guint i;

	for (i = 0; i < self->tracks->len; i++)
	{
		MatrixRtcLkTrack *t;

		t = g_ptr_array_index(self->tracks, i);
		if (g_strcmp0(t->sid, track_sid) == 0)
			t->muted = muted;
	}
	recompute_tracks(self);
}

void
matrix_rtc_participant_set_local_media_internal(
	MatrixRtcParticipant *self,
	gboolean              has_audio,
	gboolean              audio_muted,
	gboolean              has_video,
	gboolean              video_muted
){
	set_bool(self, &self->has_audio, has_audio, PROP_HAS_AUDIO);
	set_bool(self, &self->audio_muted, audio_muted, PROP_AUDIO_MUTED);
	set_bool(self, &self->has_video, has_video, PROP_HAS_VIDEO);
	set_bool(self, &self->video_muted, video_muted, PROP_VIDEO_MUTED);
}

void
matrix_rtc_participant_set_local_screen_share_internal(
	MatrixRtcParticipant *self,
	gboolean              sharing
){
	set_bool(self, &self->has_screen_share, sharing, PROP_HAS_SCREEN_SHARE);
	set_bool(self, &self->screen_share_muted, FALSE, PROP_SCREEN_SHARE_MUTED);
}

/* The LiveKit source of one of our tracks, or UNKNOWN when we do not
 * know the track. */
guint
matrix_rtc_participant_get_track_source_internal(
	MatrixRtcParticipant *self,
	const gchar          *track_sid
){
	guint i;

	for (i = 0; track_sid != NULL && i < self->tracks->len; i++)
	{
		MatrixRtcLkTrack *t;

		t = g_ptr_array_index(self->tracks, i);
		if (g_strcmp0(t->sid, track_sid) == 0)
			return t->source;
	}
	return MATRIX_RTC_LK_SOURCE_UNKNOWN;
}

void
matrix_rtc_participant_set_speaking_internal(
	MatrixRtcParticipant *self,
	gboolean              speaking,
	gdouble               level
){
	set_bool(self, &self->speaking, speaking, PROP_SPEAKING);
	level = CLAMP(level, 0.0, 1.0);
	if (self->level != level)
	{
		self->level = level;
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_AUDIO_LEVEL]);
	}
}

void
matrix_rtc_participant_set_encrypted_internal(
	MatrixRtcParticipant *self,
	gboolean              encrypted
){
	set_bool(self, &self->encrypted, encrypted, PROP_ENCRYPTED);
}

/**
 * matrix_rtc_participant_get_identity:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: (transfer none): the LiveKit identity
 */
const gchar *
matrix_rtc_participant_get_identity(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), NULL);
	return self->identity;
}

/**
 * matrix_rtc_participant_get_sid:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: (transfer none) (nullable): the SFU participant sid
 */
const gchar *
matrix_rtc_participant_get_sid(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), NULL);
	return self->sid;
}

/**
 * matrix_rtc_participant_get_user_id:
 * @self: a #MatrixRtcParticipant
 *
 * The Matrix user of the call membership this participant's SFU identity
 * belongs to (see #MatrixRtcParticipant:member).  %NULL while no active
 * membership of a joined room member matches: the SFU's identity string
 * is never taken at its word.
 *
 * Returns: (transfer none) (nullable): the Matrix user
 */
const gchar *
matrix_rtc_participant_get_user_id(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), NULL);
	return self->user_id;
}

/**
 * matrix_rtc_participant_get_device_id:
 * @self: a #MatrixRtcParticipant
 *
 * The Matrix device of the matching call membership, like
 * matrix_rtc_participant_get_user_id().
 *
 * Returns: (transfer none) (nullable): the Matrix device
 */
const gchar *
matrix_rtc_participant_get_device_id(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), NULL);
	return self->device_id;
}

/**
 * matrix_rtc_participant_is_member:
 * @self: a #MatrixRtcParticipant
 *
 * Whether the participant matches an active call membership of a joined
 * room member (see #MatrixRtcParticipant:member).  A participant that is
 * not a member is someone the SFU let in on its own say: hide it, or
 * show it as unverified, and never attribute it to a Matrix user.
 *
 * Returns: %TRUE for a member (and always for ourselves)
 */
gboolean
matrix_rtc_participant_is_member(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->member;
}

/**
 * matrix_rtc_participant_get_name:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: (transfer none) (nullable): the SFU display name (untrusted)
 */
const gchar *
matrix_rtc_participant_get_name(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), NULL);
	return self->name;
}

/**
 * matrix_rtc_participant_is_local:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: %TRUE for ourselves
 */
gboolean
matrix_rtc_participant_is_local(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->local;
}

/**
 * matrix_rtc_participant_has_audio:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: whether a microphone track is published
 */
gboolean
matrix_rtc_participant_has_audio(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->has_audio;
}

/**
 * matrix_rtc_participant_has_video:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: whether a camera track is published
 */
gboolean
matrix_rtc_participant_has_video(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->has_video;
}

/**
 * matrix_rtc_participant_is_audio_muted:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: whether the microphone is muted
 */
gboolean
matrix_rtc_participant_is_audio_muted(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->audio_muted;
}

/**
 * matrix_rtc_participant_is_video_muted:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: whether the camera is muted
 */
gboolean
matrix_rtc_participant_is_video_muted(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->video_muted;
}

/**
 * matrix_rtc_participant_is_speaking:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: whether the participant is speaking
 */
gboolean
matrix_rtc_participant_is_speaking(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->speaking;
}

/**
 * matrix_rtc_participant_get_audio_level:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: the audio level, 0 to 1
 */
gdouble
matrix_rtc_participant_get_audio_level(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), 0.0);
	return self->level;
}

/**
 * matrix_rtc_participant_is_encrypted:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: whether we hold a media key for the participant
 */
gboolean
matrix_rtc_participant_is_encrypted(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->encrypted;
}

/**
 * matrix_rtc_participant_has_screen_share:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: whether the participant shares a screen (a track with the
 *   LiveKit source `SCREEN_SHARE`); for ourselves, whether we do
 */
gboolean
matrix_rtc_participant_has_screen_share(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->has_screen_share;
}

/**
 * matrix_rtc_participant_is_screen_share_muted:
 * @self: a #MatrixRtcParticipant
 *
 * Returns: whether the screen share track is muted (paused)
 */
gboolean
matrix_rtc_participant_is_screen_share_muted(
	MatrixRtcParticipant *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_PARTICIPANT(self), FALSE);
	return self->screen_share_muted;
}

void
matrix_rtc_participant_set_quality_internal(
	MatrixRtcParticipant *self,
	gint                  quality
){
	self->quality = quality;
}

gint
matrix_rtc_participant_get_quality_internal(
	MatrixRtcParticipant *self
){
	return self->quality;
}
