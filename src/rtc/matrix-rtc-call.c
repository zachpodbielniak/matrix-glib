/* matrix-rtc-call.c - a MatrixRTC group call (LiveKit SFU, GStreamer webrtcbin)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Ties the pieces together:
 *
 *   join      encryption check -> MatrixRtcSession join (membership +
 *             delayed leave) -> SFU credentials for the active transport
 *             -> media key exchange (encrypted calls) -> LiveKit signalling
 *             -> JoinResponse: participants, ICE servers, local tracks
 *             (AddTrackRequest, then the publisher offer once every track
 *             is acknowledged) -> CONNECTED.
 *   running   subscriber offers are answered, trickle candidates relayed,
 *             participant/speaker/mute updates applied to the participants
 *             model; keys arriving for a participant flip its `encrypted`.
 *   failure   a lost signalling connection (socket closed, ping timeout,
 *             LeaveRequest asking to reconnect) moves to RECONNECTING and
 *             retries with back-off, rebuilding the media; after the last
 *             attempt the call is FAILED (membership left).
 *   leave     LeaveRequest, close, stop media and key exchange, leave the
 *             session -> ENDED.
 *   screen    matrix_rtc_call_start_screen_share() publishes a caller-
 *             supplied source as a video track of its own (LiveKit source
 *             SCREEN_SHARE, encrypted like the camera): AddTrackRequest,
 *             then a new publisher offer on its TrackPublishedResponse;
 *             stopping removes its branch and renegotiates (the
 *             transceiver turns inactive).  Reconnecting re-publishes a
 *             running share.  Remote screen shares are told apart from
 *             cameras by their TrackInfo source and handed out through
 *             ::remote-screen-share-added.  The MatrixRTC membership
 *             carries no screen-share metadata: Element Call signals a
 *             screen share only through LiveKit (as here).
 *
 * Security: a call in an encrypted room is refused (FAILED,
 * MATRIX_ERROR_UNTRUSTED) unless media encryption can be used (a crypto
 * machine is present), or the application explicitly allowed an
 * unencrypted call.  When encrypted, every published track goes through
 * matrixrtcencrypt and every received one through matrixrtcdecrypt; frames
 * that do not authenticate are dropped.
 */

#include "rtc/matrix-rtc-call.h"
#include "rtc/matrix-rtc-call-private.h"
#include "rtc/matrix-rtc-sfu.h"
#include "rtc/matrix-rtc-private.h"
#include "rtc/matrix-rtc-participant-private.h"
#include "rtc/matrix-rtc-livekit-private.h"
#include "rtc/matrix-rtc-media-private.h"
#include "util/matrix-source.h"

#include <string.h>

/* MatrixRtcTrackSource mirrors LiveKit's TrackSource values. */
G_STATIC_ASSERT(MATRIX_RTC_TRACK_SOURCE_CAMERA == MATRIX_RTC_LK_SOURCE_CAMERA);
G_STATIC_ASSERT(MATRIX_RTC_TRACK_SOURCE_MICROPHONE == MATRIX_RTC_LK_SOURCE_MICROPHONE);
G_STATIC_ASSERT(MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE);
G_STATIC_ASSERT(MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE_AUDIO == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE_AUDIO);

/* The name LiveKit clients give a screen share track. */
#define SCREEN_SHARE_TRACK_NAME "screen_share"

/* For each step of a connection: the end of the one before, the token (of
 * a reconnection), the JoinResponse, the start of the media. */
#define JOIN_TIMEOUT_S        (15)
#define DEFAULT_RECONNECT_MS  (1000)
#define DEFAULT_MAX_ATTEMPTS  (5)

struct _MatrixRtcCall
{
	GObject                  parent_instance;

	MatrixClient            *client;
	MatrixRoom              *room;
	MatrixRtcSession        *session;
	MatrixRtcKeyring        *keyring;
	MatrixRtcKeyExchange    *keys;
	MatrixRtcCallState       state;
	GError                  *error;
	GListStore              *participants;
	MatrixRtcParticipant    *local;
	gboolean                 allow_unencrypted;
	gboolean                 allow_direct_media;
	gboolean                 encrypted;
	gboolean                 media_enabled;
	gboolean                 mic_muted;
	gboolean                 camera_enabled;
	MatrixRtcCallIntent      intent;
	GstElement              *audio_source;
	GstElement              *video_source;
	MatrixRtcSinkFactory     sink_factory;
	gpointer                 sink_data;
	GDestroyNotify           sink_destroy;
	MatrixRtcSinkFactory     screen_sink_factory;
	gpointer                 screen_sink_data;
	GDestroyNotify           screen_sink_destroy;
	GstElement              *screen_source;  /* while sharing (ref) */
	gboolean                 screen_sharing;
	gchar                   *screen_cid;     /* the share's cid on this connection */

	MatrixRtcTransport      *transport;      /* the SFU we joined on */
	MatrixRtcSfuCredentials *credentials;
	guint                    connection;     /* counts them: an answer for an older one is late */
	MatrixRtcLivekitSignal  *signal;
	gboolean                 sfu_joined;     /* the JoinResponse of @signal came */
	MatrixRtcMedia          *media;
	guint                    media_stopping; /* earlier ones that still hold the devices */
	gboolean                 connect_waiting;/* for them */
	GTask                   *join_task;
	guint                    join_timeout;
	guint                    reconnect_source;
	guint                    attempts;
	guint                    max_attempts;
	guint                    reconnect_ms;
	GHashTable              *pending_cids;   /* cid -> LiveKit TrackSource */
	GHashTable              *local_tracks;   /* LiveKit TrackSource -> track sid */
	gulong                   key_set_handler;
	gulong                   memberships_handler;
	GCancellable            *cancellable;

	/* a game session's connection (matrix-rtc-call-private.h) */
	gboolean                 game;
	gboolean                 voice;          /* it has a microphone and a speaker */
	MatrixRtcData           *data;           /* while joined */
	void                   (*data_func)(MatrixRtcData *data, gpointer user_data);
	gpointer                 data_func_data;
};

enum
{
	PROP_0,
	PROP_STATE,
	PROP_ENCRYPTED,
	PROP_MICROPHONE_MUTED,
	PROP_CAMERA_ENABLED,
	PROP_RECONNECT_DELAY_MS,
	PROP_MAX_RECONNECT_ATTEMPTS,
	PROP_SCREEN_SHARING,
	N_PROPS
};

enum
{
	SIGNAL_REMOTE_TRACK_ADDED,
	SIGNAL_REMOTE_SCREEN_SHARE_ADDED,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcCall, matrix_rtc_call, G_TYPE_OBJECT)

static void drop_data(MatrixRtcCall *self);
static void connect_signal(MatrixRtcCall *self);
static void connected(MatrixRtcCall *self);
static gboolean on_join_timeout(gpointer user_data);
static void send_mute(MatrixRtcCall *self, MatrixRtcMediaKind kind, gboolean muted);
static void teardown_connection(MatrixRtcCall *self);
static void forget_screen_share(MatrixRtcCall *self);

static void
matrix_rtc_call_dispose(
	GObject *object
){
	MatrixRtcCall *self;

	self = MATRIX_RTC_CALL(object);
	if (self->cancellable != NULL)
		g_cancellable_cancel(self->cancellable);
	self->connect_waiting = FALSE;
	teardown_connection(self);
	drop_data(self);
	self->data_func = NULL;
	g_clear_handle_id(&self->reconnect_source, matrix_source_remove);
	if (self->keyring != NULL)
		g_clear_signal_handler(&self->key_set_handler, self->keyring);
	if (self->session != NULL)
		g_clear_signal_handler(&self->memberships_handler, self->session);
	if (self->keys != NULL)
		matrix_rtc_key_exchange_stop(self->keys);
	g_clear_object(&self->keys);
	g_clear_object(&self->keyring);
	g_clear_object(&self->session);
	g_clear_object(&self->room);
	g_clear_object(&self->client);
	g_clear_object(&self->local);
	if (self->audio_source != NULL)
		gst_clear_object(&self->audio_source);
	if (self->video_source != NULL)
		gst_clear_object(&self->video_source);
	if (self->sink_destroy != NULL && self->sink_data != NULL)
		self->sink_destroy(self->sink_data);
	self->sink_destroy = NULL;
	self->sink_data = NULL;
	if (self->screen_sink_destroy != NULL && self->screen_sink_data != NULL)
		self->screen_sink_destroy(self->screen_sink_data);
	self->screen_sink_destroy = NULL;
	self->screen_sink_data = NULL;
	if (self->screen_source != NULL)
		gst_clear_object(&self->screen_source);
	g_clear_pointer(&self->screen_cid, g_free);
	g_clear_object(&self->cancellable);
	g_clear_pointer(&self->credentials, matrix_rtc_sfu_credentials_unref);
	g_clear_object(&self->transport);
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_rtc_call_parent_class)->dispose(object);
}

static void
matrix_rtc_call_finalize(
	GObject *object
){
	MatrixRtcCall *self;

	self = MATRIX_RTC_CALL(object);
	g_clear_error(&self->error);
	g_object_unref(self->participants);
	g_hash_table_unref(self->pending_cids);
	g_hash_table_unref(self->local_tracks);
	G_OBJECT_CLASS(matrix_rtc_call_parent_class)->finalize(object);
}

static void
matrix_rtc_call_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRtcCall *self;

	self = MATRIX_RTC_CALL(object);
	switch (prop_id)
	{
	case PROP_STATE: g_value_set_enum(value, self->state); break;
	case PROP_ENCRYPTED: g_value_set_boolean(value, self->encrypted); break;
	case PROP_MICROPHONE_MUTED: g_value_set_boolean(value, self->mic_muted); break;
	case PROP_CAMERA_ENABLED: g_value_set_boolean(value, self->camera_enabled); break;
	case PROP_RECONNECT_DELAY_MS: g_value_set_uint(value, self->reconnect_ms); break;
	case PROP_MAX_RECONNECT_ATTEMPTS: g_value_set_uint(value, self->max_attempts); break;
	case PROP_SCREEN_SHARING: g_value_set_boolean(value, self->screen_sharing); break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_call_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixRtcCall *self;

	self = MATRIX_RTC_CALL(object);
	switch (prop_id)
	{
	case PROP_MICROPHONE_MUTED: matrix_rtc_call_set_microphone_muted(self, g_value_get_boolean(value)); break;
	case PROP_CAMERA_ENABLED: matrix_rtc_call_set_camera_enabled(self, g_value_get_boolean(value)); break;
	case PROP_RECONNECT_DELAY_MS: self->reconnect_ms = g_value_get_uint(value); break;
	case PROP_MAX_RECONNECT_ATTEMPTS: self->max_attempts = g_value_get_uint(value); break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_call_class_init(
	MatrixRtcCallClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_rtc_call_dispose;
	object_class->finalize = matrix_rtc_call_finalize;
	object_class->get_property = matrix_rtc_call_get_property;
	object_class->set_property = matrix_rtc_call_set_property;

	/**
	 * MatrixRtcCall:state:
	 *
	 * The #MatrixRtcCallState.
	 */
	properties[PROP_STATE] = g_param_spec_enum("state", NULL, NULL, MATRIX_RTC_TYPE_CALL_STATE,
		MATRIX_RTC_CALL_STATE_IDLE, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRtcCall:encrypted:
	 *
	 * Whether media is end-to-end encrypted (decided when joining).
	 */
	properties[PROP_ENCRYPTED] = g_param_spec_boolean("encrypted", NULL, NULL, FALSE,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRtcCall:microphone-muted:
	 *
	 * Whether our microphone is muted.
	 */
	properties[PROP_MICROPHONE_MUTED] = g_param_spec_boolean("microphone-muted", NULL, NULL, FALSE,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRtcCall:camera-enabled:
	 *
	 * Whether our camera is sending (video calls).
	 */
	properties[PROP_CAMERA_ENABLED] = g_param_spec_boolean("camera-enabled", NULL, NULL, TRUE,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRtcCall:reconnect-delay-ms:
	 *
	 * The first reconnection delay; it doubles per attempt.
	 */
	properties[PROP_RECONNECT_DELAY_MS] = g_param_spec_uint("reconnect-delay-ms", NULL, NULL, 10, 60000,
		DEFAULT_RECONNECT_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcCall:max-reconnect-attempts:
	 *
	 * Reconnection attempts before the call fails.
	 */
	properties[PROP_MAX_RECONNECT_ATTEMPTS] = g_param_spec_uint("max-reconnect-attempts", NULL, NULL, 0, 100,
		DEFAULT_MAX_ATTEMPTS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcCall:screen-sharing:
	 *
	 * Whether we share a screen (matrix_rtc_call_start_screen_share()).
	 */
	properties[PROP_SCREEN_SHARING] = g_param_spec_boolean("screen-sharing", NULL, NULL, FALSE,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixRtcCall::remote-track-added:
	 * @self: the call
	 * @participant: the sender
	 * @kind: audio or video
	 * @sink: the element the decoded media is rendered into
	 *
	 * Emitted when a remote camera or microphone track starts playing
	 * (and the audio of a shared screen); a shared screen's video comes
	 * with #MatrixRtcCall::remote-screen-share-added instead.
	 */
	signals[SIGNAL_REMOTE_TRACK_ADDED] = g_signal_new("remote-track-added", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 3, MATRIX_RTC_TYPE_PARTICIPANT,
		MATRIX_RTC_TYPE_MEDIA_KIND, GST_TYPE_ELEMENT);
	/**
	 * MatrixRtcCall::remote-screen-share-added:
	 * @self: the call
	 * @participant: who shares
	 * @sink: the element the decoded screen is rendered into: an RGBA
	 *   `appsink` unless matrix_rtc_call_set_screen_share_sink_factory()
	 *   set a factory
	 *
	 * Emitted when a remote screen share (LiveKit source `SCREEN_SHARE`)
	 * starts playing.  #MatrixRtcParticipant:has-screen-share says when it
	 * stops.
	 */
	signals[SIGNAL_REMOTE_SCREEN_SHARE_ADDED] = g_signal_new("remote-screen-share-added",
		G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 2,
		MATRIX_RTC_TYPE_PARTICIPANT, GST_TYPE_ELEMENT);
}

static void
matrix_rtc_call_init(
	MatrixRtcCall *self
){
	matrix_context_capture(G_OBJECT(self));
	self->participants = g_list_store_new(MATRIX_RTC_TYPE_PARTICIPANT);
	self->media_enabled = TRUE;
	self->camera_enabled = TRUE;
	self->reconnect_ms = DEFAULT_RECONNECT_MS;
	self->max_attempts = DEFAULT_MAX_ATTEMPTS;
	self->pending_cids = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	self->local_tracks = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
	self->cancellable = g_cancellable_new();
}

/* ── State ───────────────────────────────────────────────────────────── */

static void
set_state(
	MatrixRtcCall      *self,
	MatrixRtcCallState  state
){
	if (self->state == state)
		return;
	self->state = state;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_STATE]);
}

/* ── Game data ───────────────────────────────────────────────────────── */

/* Who is heard: the session's members, under each name the SFU may give
 * them (the ones their keys are filed under). */
static void
tell_members(
	MatrixRtcCall *self
){
	g_autoptr(GPtrArray) identities = NULL;
	GListModel *memberships;
	guint i;
	guint n;

	if (self->data == NULL)
		return;
	identities = g_ptr_array_new_with_free_func(g_free);
	memberships = matrix_rtc_session_get_memberships(self->session);
	n = g_list_model_get_n_items(memberships);
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) m = NULL;

		m = g_list_model_get_item(memberships, i);
		if (matrix_rtc_membership_get_livekit_identity(m) != NULL)
			g_ptr_array_add(identities, g_strdup(matrix_rtc_membership_get_livekit_identity(m)));
		if (matrix_rtc_membership_get_hashed_livekit_identity(m) != NULL)
			g_ptr_array_add(identities, g_strdup(matrix_rtc_membership_get_hashed_livekit_identity(m)));
	}
	g_ptr_array_add(identities, NULL);
	matrix_rtc_data_set_members(self->data, (const gchar * const *)identities->pdata);
}

/* From here on: what is sent waits for the connection, and outlives one. */
static void
make_data(
	MatrixRtcCall *self
){
	if (!self->game)
		return;
	self->data = matrix_rtc_data_new(self->encrypted ? self->keyring : NULL,
	                                 matrix_rtc_session_get_own_livekit_identity(self->session), self->encrypted);
	tell_members(self);
	if (self->data_func != NULL)
		self->data_func(self->data, self->data_func_data);
}

static void
drop_data(
	MatrixRtcCall *self
){
	if (self->data != NULL)
		matrix_rtc_data_stop(self->data);
	g_clear_pointer(&self->data, matrix_rtc_data_unref);
}

static void
fail(
	MatrixRtcCall *self,
	GError        *error
){
	g_clear_error(&self->error);
	self->error = error;
	g_message("MatrixRTC: the call failed: %s", error->message);
	teardown_connection(self);
	forget_screen_share(self);
	drop_data(self);
	if (self->keys != NULL)
		matrix_rtc_key_exchange_stop(self->keys);
	if (matrix_rtc_session_is_joined(self->session))
		matrix_rtc_session_leave_async(self->session, NULL, NULL, NULL);
	if (self->join_task != NULL)
	{
		GTask *task;

		task = g_steal_pointer(&self->join_task);
		g_task_return_error(task, g_error_copy(error));
		g_object_unref(task);
	}
	set_state(self, MATRIX_RTC_CALL_STATE_FAILED);
}

/* ── Participants ────────────────────────────────────────────────────── */

static MatrixRtcParticipant *
find_participant(
	MatrixRtcCall *self,
	const gchar   *sid,
	const gchar   *identity,
	guint         *position
){
	guint i;
	guint n;

	n = g_list_model_get_n_items(G_LIST_MODEL(self->participants));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcParticipant) p = NULL;

		p = g_list_model_get_item(G_LIST_MODEL(self->participants), i);
		if ((sid != NULL && g_strcmp0(matrix_rtc_participant_get_sid(p), sid) == 0) ||
		    (identity != NULL && g_strcmp0(matrix_rtc_participant_get_identity(p), identity) == 0))
		{
			if (position != NULL)
				*position = i;
			return p;   /* the store keeps a reference */
		}
	}
	return NULL;
}

static void
refresh_encryption(
	MatrixRtcCall        *self,
	MatrixRtcParticipant *p
){
	const gchar *identity;

	identity = matrix_rtc_participant_get_identity(p);
	if (!self->encrypted || identity == NULL)
		matrix_rtc_participant_set_encrypted_internal(p, FALSE);
	else if (matrix_rtc_participant_is_local(p))
		matrix_rtc_participant_set_encrypted_internal(p, TRUE);
	else
		matrix_rtc_participant_set_encrypted_internal(p,
			matrix_rtc_keyring_get_latest_index(self->keyring, identity) >= 0);
}

/*
 * bind_membership:
 *
 * The SFU names its participants; only an active call membership (of a
 * joined room member: matrix_rtc_session_get_memberships()) says which
 * Matrix user and device an identity is.  A participant whose identity
 * matches none is kept (its media still flows, undecryptable in an
 * encrypted call since only members get keys) but is not a member and
 * has no user or device.
 */
static void
bind_membership(
	MatrixRtcCall        *self,
	MatrixRtcParticipant *p
){
	GListModel *memberships;
	const gchar *identity;
	guint i;
	guint n;

	if (matrix_rtc_participant_is_local(p))
	{
		matrix_rtc_participant_set_membership_internal(p, matrix_client_get_user_id(self->client),
		                                               matrix_client_get_device_id(self->client));
		return;
	}
	identity = matrix_rtc_participant_get_identity(p);
	memberships = matrix_rtc_session_get_memberships(self->session);
	n = g_list_model_get_n_items(memberships);
	for (i = 0; identity != NULL && i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) m = NULL;

		m = g_list_model_get_item(memberships, i);
		if (matrix_rtc_membership_has_livekit_identity(m, identity))
		{
			matrix_rtc_participant_set_membership_internal(p, matrix_rtc_membership_get_user_id(m),
			                                               matrix_rtc_membership_get_device_id(m));
			return;
		}
	}
	matrix_rtc_participant_set_membership_internal(p, NULL, NULL);
}

/* Memberships changed: re-bind every participant (a member who left the
 * call or the room is no longer one; one whose membership arrived after
 * the SFU announced them becomes one). */
static void
on_memberships_changed(
	MatrixRtcSession *session,
	gpointer          user_data
){
	MatrixRtcCall *self;
	guint i;
	guint n;

	self = MATRIX_RTC_CALL(user_data);
	n = g_list_model_get_n_items(G_LIST_MODEL(self->participants));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcParticipant) p = NULL;

		p = g_list_model_get_item(G_LIST_MODEL(self->participants), i);
		bind_membership(self, p);
	}
	tell_members(self);
}

/* Applies one ParticipantInfo (untrusted) to the model. */
static void
apply_participant(
	MatrixRtcCall                *self,
	const MatrixRtcLkParticipant *info
){
	MatrixRtcParticipant *p;
	guint position;

	if (info->identity == NULL || info->sid == NULL)
		return;
	if (self->local != NULL && g_strcmp0(info->identity, matrix_rtc_participant_get_identity(self->local)) == 0)
		return;
	p = find_participant(self, info->sid, info->identity, &position);
	if (info->state == MATRIX_RTC_LK_STATE_DISCONNECTED)
	{
		if (p != NULL)
			g_list_store_remove(self->participants, position);
		return;
	}
	if (p == NULL)
	{
		g_autoptr(MatrixRtcParticipant) fresh = NULL;

		if (g_list_model_get_n_items(G_LIST_MODEL(self->participants)) >= MATRIX_RTC_LK_MAX_PARTICIPANTS)
			return;
		fresh = matrix_rtc_participant_new_internal(info->identity, FALSE);
		matrix_rtc_participant_update_internal(fresh, info);
		bind_membership(self, fresh);
		refresh_encryption(self, fresh);
		g_list_store_append(self->participants, fresh);
		return;
	}
	matrix_rtc_participant_update_internal(p, info);
	bind_membership(self, p);
	refresh_encryption(self, p);
}

static void
on_key_set(
	MatrixRtcKeyring *keyring,
	const gchar      *identity,
	guint             index,
	gpointer          user_data
){
	MatrixRtcCall *self;
	MatrixRtcParticipant *p;

	self = user_data;
	p = find_participant(self, NULL, identity, NULL);
	if (p != NULL)
		refresh_encryption(self, p);
	/* packets may have been waiting for this key, or ours for one */
	if (self->data != NULL)
		matrix_rtc_data_wake(self->data);
}

static void
update_local_media(
	MatrixRtcCall *self
){
	gboolean video;

	if (self->local == NULL)
		return;
	video = self->intent == MATRIX_RTC_CALL_INTENT_VIDEO;
	matrix_rtc_participant_set_local_media_internal(self->local, !self->game || self->voice, self->mic_muted, video,
	                                                video && !self->camera_enabled);
	matrix_rtc_participant_set_local_screen_share_internal(self->local, self->screen_sharing);
}

/* ── Media plumbing ──────────────────────────────────────────────────── */

static gchar *
media_identity(
	const gchar *track_sid,
	const gchar *stream_id,
	guint       *source,
	gpointer     user_data
){
	MatrixRtcCall *self;
	const gchar *bar;
	guint i;
	guint n;

	self = user_data;
	n = g_list_model_get_n_items(G_LIST_MODEL(self->participants));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcParticipant) p = NULL;

		p = g_list_model_get_item(G_LIST_MODEL(self->participants), i);
		if (!matrix_rtc_participant_is_local(p) && *track_sid != '\0' &&
		    matrix_rtc_participant_owns_track_internal(p, track_sid))
		{
			*source = matrix_rtc_participant_get_track_source_internal(p, track_sid);
			return g_strdup(matrix_rtc_participant_get_identity(p));
		}
	}
	/* LiveKit stream ids are "<participant sid>|<track sid>". */
	bar = strchr(stream_id, '|');
	if (bar != NULL)
	{
		g_autofree gchar *sid = NULL;
		MatrixRtcParticipant *p;

		sid = g_strndup(stream_id, (gsize)(bar - stream_id));
		p = find_participant(self, sid, NULL, NULL);
		if (p != NULL && !matrix_rtc_participant_is_local(p))
		{
			*source = matrix_rtc_participant_get_track_source_internal(p, bar + 1);
			return g_strdup(matrix_rtc_participant_get_identity(p));
		}
	}
	return NULL;
}

static GstElement *
media_sink(
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	guint               source,
	gpointer            user_data
){
	MatrixRtcCall *self;
	MatrixRtcParticipant *p;

	self = user_data;
	p = find_participant(self, NULL, identity, NULL);
	if (p == NULL)
		return NULL;
	/* somebody else may talk; without voice no speaker is opened for it */
	if (self->game && !self->voice)
		return gst_element_factory_make("fakesink", NULL);
	/* a screen share never lands in a camera sink: its own factory, or
	 * the default appsink */
	if (source == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE)
		return self->screen_sink_factory != NULL ? self->screen_sink_factory(p, kind, self->screen_sink_data) : NULL;
	if (self->sink_factory == NULL)
		return NULL;
	return self->sink_factory(p, kind, self->sink_data);
}

static void
on_remote_sink(
	MatrixRtcMedia     *media,
	const gchar        *identity,
	MatrixRtcMediaKind  kind,
	guint               source,
	GstElement         *sink,
	gpointer            user_data
){
	MatrixRtcCall *self;
	MatrixRtcParticipant *p;

	self = user_data;
	p = find_participant(self, NULL, identity, NULL);
	if (p == NULL)
		return;
	if (source == MATRIX_RTC_LK_SOURCE_SCREEN_SHARE)
		g_signal_emit(self, signals[SIGNAL_REMOTE_SCREEN_SHARE_ADDED], 0, p, sink);
	else
		g_signal_emit(self, signals[SIGNAL_REMOTE_TRACK_ADDED], 0, p, kind, sink);
}

static void
send_sdp(
	MatrixRtcCall          *self,
	MatrixRtcLkRequestKind  kind,
	const gchar            *type,
	const gchar            *sdp
){
	g_autoptr(MatrixRtcLkRequest) request = NULL;

	request = matrix_rtc_lk_request_new(kind);
	request->sdp.type = g_strdup(type);
	request->sdp.sdp = g_strdup(sdp);
	matrix_rtc_livekit_signal_send(self->signal, request);
}

static void
on_publisher_offer(
	MatrixRtcMedia *media,
	const gchar    *sdp,
	gpointer        user_data
){
	send_sdp(MATRIX_RTC_CALL(user_data), MATRIX_RTC_LK_REQ_OFFER, "offer", sdp);
}

static void
on_subscriber_answer(
	MatrixRtcMedia *media,
	const gchar    *sdp,
	gpointer        user_data
){
	send_sdp(MATRIX_RTC_CALL(user_data), MATRIX_RTC_LK_REQ_ANSWER, "answer", sdp);
}

static void
on_local_candidate(
	MatrixRtcMedia *media,
	guint           target,
	const gchar    *candidate_init,
	gpointer        user_data
){
	MatrixRtcCall *self;
	g_autoptr(MatrixRtcLkRequest) request = NULL;

	self = user_data;
	request = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_TRICKLE);
	request->trickle.candidate_init = g_strdup(candidate_init);
	request->trickle.target = target;
	matrix_rtc_livekit_signal_send(self->signal, request);
}

/* The devices of an earlier connection are free: the next one may go. */
static void
on_media_stopped(
	MatrixRtcMedia *media,
	gpointer        user_data
){
	MatrixRtcCall *self;

	self = MATRIX_RTC_CALL(user_data);
	self->media_stopping--;
	if (self->media_stopping == 0 && self->connect_waiting)
		connect_signal(self);
}

/* The media engine plays, and with it the call; or it cannot. */
static void
on_media_started(
	MatrixRtcMedia *media,
	const GError   *error,
	gpointer        user_data
){
	MatrixRtcCall *self;

	self = user_data;
	if (error != NULL)
	{
		fail(self, g_error_copy(error));
		return;
	}
	/* with a track the offer follows TrackPublished; the data channels
	 * alone are announced by nothing */
	if (self->data != NULL && g_hash_table_size(self->pending_cids) == 0)
		matrix_rtc_media_create_offer(self->media);
	connected(self);
}

static void
on_media_error(
	MatrixRtcMedia *media,
	GError         *error,
	gpointer        user_data
){
	g_message("MatrixRTC: media: %s", error->message);
}

/*
 * publish_screen_share:
 *
 * Adds the screen share's send bin to the media (a new publisher
 * transceiver) and announces it with an AddTrackRequest: a video track
 * with the LiveKit source SCREEN_SHARE, encrypted like the camera, one
 * HIGH layer at the largest size sent.  The publisher offer follows its
 * TrackPublishedResponse.
 */
static gboolean
publish_screen_share(
	MatrixRtcCall  *self,
	GError        **error
){
	g_autoptr(MatrixRtcLkRequest) request = NULL;
	g_autofree gchar *cid = NULL;

	cid = matrix_rtc_random_hex(8);
	if (!matrix_rtc_media_add_local_track(self->media, MATRIX_RTC_MEDIA_KIND_VIDEO, MATRIX_RTC_LK_SOURCE_SCREEN_SHARE,
	                                      cid, self->screen_source, error))
		return FALSE;
	g_free(self->screen_cid);
	self->screen_cid = g_strdup(cid);
	g_hash_table_insert(self->pending_cids, g_strdup(cid), GUINT_TO_POINTER(MATRIX_RTC_LK_SOURCE_SCREEN_SHARE));
	request = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_ADD_TRACK);
	request->add_track.cid = g_strdup(cid);
	request->add_track.name = g_strdup(SCREEN_SHARE_TRACK_NAME);
	request->add_track.type = MATRIX_RTC_LK_TRACK_VIDEO;
	request->add_track.source = MATRIX_RTC_LK_SOURCE_SCREEN_SHARE;
	request->add_track.width = MATRIX_RTC_SCREEN_SHARE_MAX_WIDTH;
	request->add_track.height = MATRIX_RTC_SCREEN_SHARE_MAX_HEIGHT;
	request->add_track.encryption = self->encrypted ? MATRIX_RTC_LK_ENCRYPTION_GCM : MATRIX_RTC_LK_ENCRYPTION_NONE;
	request->add_track.layers = g_ptr_array_new_with_free_func(matrix_rtc_lk_layer_free);
	g_ptr_array_add(request->add_track.layers,
	                matrix_rtc_lk_layer_new(MATRIX_RTC_LK_QUALITY_HIGH, MATRIX_RTC_SCREEN_SHARE_MAX_WIDTH,
	                                        MATRIX_RTC_SCREEN_SHARE_MAX_HEIGHT, 2500000));
	matrix_rtc_livekit_signal_send(self->signal, request);
	return TRUE;
}

/* Builds the media engine and announces our tracks (AddTrackRequest);
 * the offer follows the last TrackPublished.  "started" of the engine
 * completes the connection. */
static gboolean
start_media(
	MatrixRtcCall   *self,
	MatrixRtcLkJoin *join,
	GError         **error
){
	const gchar *identity;
	guint kinds;
	guint k;

	if (!self->media_enabled)
		return TRUE;
	identity = matrix_rtc_session_get_own_livekit_identity(self->session);
	self->media = matrix_rtc_media_new(self->keyring, identity, self->encrypted, error);
	if (self->media != NULL)
		matrix_context_adopt(G_OBJECT(self->media), matrix_context_of(G_OBJECT(self)));
	if (self->media == NULL)
		return FALSE;
	matrix_rtc_media_set_identity_func(self->media, media_identity, self);
	matrix_rtc_media_set_sink_func(self->media, media_sink, self);
	g_signal_connect(self->media, "publisher-offer", G_CALLBACK(on_publisher_offer), self);
	g_signal_connect(self->media, "subscriber-answer", G_CALLBACK(on_subscriber_answer), self);
	g_signal_connect(self->media, "ice-candidate", G_CALLBACK(on_local_candidate), self);
	g_signal_connect(self->media, "remote-sink", G_CALLBACK(on_remote_sink), self);
	g_signal_connect(self->media, "error", G_CALLBACK(on_media_error), self);
	g_signal_connect(self->media, "started", G_CALLBACK(on_media_started), self);
	if (self->data != NULL)
		matrix_rtc_media_set_data(self->media, self->data);
	matrix_rtc_media_set_ice_servers(self->media, join->ice_servers);
	matrix_rtc_media_set_muted(self->media, MATRIX_RTC_MEDIA_KIND_AUDIO, self->mic_muted);
	matrix_rtc_media_set_muted(self->media, MATRIX_RTC_MEDIA_KIND_VIDEO, !self->camera_enabled);

	g_hash_table_remove_all(self->pending_cids);
	g_hash_table_remove_all(self->local_tracks);
	kinds = self->game && !self->voice ? 0 : self->intent == MATRIX_RTC_CALL_INTENT_VIDEO ? 2 : 1;
	for (k = 0; k < kinds; k++)
	{
		g_autoptr(MatrixRtcLkRequest) request = NULL;
		g_autofree gchar *cid = NULL;
		GstElement *source;
		MatrixRtcMediaKind kind;
		guint lk_source;

		kind = k == 0 ? MATRIX_RTC_MEDIA_KIND_AUDIO : MATRIX_RTC_MEDIA_KIND_VIDEO;
		lk_source = kind == MATRIX_RTC_MEDIA_KIND_AUDIO ? MATRIX_RTC_LK_SOURCE_MICROPHONE : MATRIX_RTC_LK_SOURCE_CAMERA;
		source = kind == MATRIX_RTC_MEDIA_KIND_AUDIO ? self->audio_source : self->video_source;
		cid = matrix_rtc_random_hex(8);
		if (!matrix_rtc_media_add_local_track(self->media, kind, lk_source, cid, source, error))
			return FALSE;
		g_hash_table_insert(self->pending_cids, g_strdup(cid), GUINT_TO_POINTER(lk_source));
		request = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_ADD_TRACK);
		request->add_track.cid = g_strdup(cid);
		request->add_track.name = g_strdup(kind == MATRIX_RTC_MEDIA_KIND_AUDIO ? "microphone" : "camera");
		request->add_track.type = kind == MATRIX_RTC_MEDIA_KIND_AUDIO ? MATRIX_RTC_LK_TRACK_AUDIO
		                                                              : MATRIX_RTC_LK_TRACK_VIDEO;
		request->add_track.source = lk_source;
		request->add_track.muted = kind == MATRIX_RTC_MEDIA_KIND_AUDIO ? self->mic_muted : !self->camera_enabled;
		request->add_track.encryption = self->encrypted ? MATRIX_RTC_LK_ENCRYPTION_GCM
		                                                : MATRIX_RTC_LK_ENCRYPTION_NONE;
		if (kind == MATRIX_RTC_MEDIA_KIND_VIDEO)
		{
			request->add_track.width = 640;
			request->add_track.height = 480;
		}
		matrix_rtc_livekit_signal_send(self->signal, request);
	}
	/* a share that was running when the connection dropped goes on */
	if (self->screen_sharing && !publish_screen_share(self, error))
		return FALSE;
	matrix_rtc_media_start(self->media);
	return TRUE;
}

/* ── Signalling ──────────────────────────────────────────────────────── */

static void
teardown_connection(
	MatrixRtcCall *self
){
	g_clear_handle_id(&self->join_timeout, matrix_source_remove);
	self->connection++;
	self->connect_waiting = FALSE;
	self->sfu_joined = FALSE;
	if (self->signal != NULL)
	{
		g_signal_handlers_disconnect_by_data(self->signal, self);
		matrix_rtc_livekit_signal_close(self->signal);
		g_clear_object(&self->signal);
	}
	if (self->media != NULL)
	{
		g_signal_handlers_disconnect_by_data(self->media, self);
		matrix_rtc_media_stop(self->media);
		if (!matrix_rtc_media_is_down(self->media))
		{
			/* it stops on another thread; the capture sources are its
			 * own until then (g_signal_connect_object(): we may go first) */
			self->media_stopping++;
			g_signal_connect_object(self->media, "stopped", G_CALLBACK(on_media_stopped), self, G_CONNECT_DEFAULT);
		}
		g_clear_object(&self->media);
	}
}

/* What a token request of a reconnection was for. */
typedef struct
{
	MatrixRtcCall *self;         /* ref */
	guint          connection;
} Renewal;

static void
on_credentials_renewed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	Renewal *renewal;
	g_autoptr(MatrixRtcCall) self = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRtcSfuCredentials *credentials;
	gboolean late;

	renewal = user_data;
	self = renewal->self;
	late = renewal->connection != self->connection;
	g_free(renewal);
	credentials = matrix_rtc_get_sfu_credentials_finish(MATRIX_RTC_SESSION(source), result, &error);
	/* left, or given up on, while the token was being fetched */
	if (late || self->state != MATRIX_RTC_CALL_STATE_RECONNECTING)
	{
		if (credentials != NULL)
			matrix_rtc_sfu_credentials_unref(credentials);
		return;
	}
	if (credentials != NULL)
	{
		g_clear_pointer(&self->credentials, matrix_rtc_sfu_credentials_unref);
		self->credentials = credentials;
	}
	else
		/* the old token may still do; else the next attempt asks again */
		g_debug("MatrixRTC: no new SFU token: %s", error->message);
	connect_signal(self);
}

/*
 * on_reconnect_due:
 *
 * The token of the join is good for a while only (an hour or so), and the
 * SFU refuses a new connection with it afterwards.  So every reconnection
 * starts with a fresh one, for the SFU we were on.
 */
static gboolean
on_reconnect_due(
	gpointer user_data
){
	MatrixRtcCall *self;
	Renewal *renewal;

	self = user_data;
	self->reconnect_source = 0;
	if (self->transport == NULL)
	{
		connect_signal(self);
		return G_SOURCE_REMOVE;
	}
	self->join_timeout = matrix_timeout_add_seconds(matrix_context_of(G_OBJECT(self)), JOIN_TIMEOUT_S, on_join_timeout, self);
	renewal = g_new0(Renewal, 1);
	renewal->self = g_object_ref(self);
	renewal->connection = self->connection;
	matrix_rtc_get_sfu_credentials_async(self->session, self->transport, self->cancellable, on_credentials_renewed,
	                                     renewal);
	return G_SOURCE_REMOVE;
}

/* The connection dropped: retry with back-off, or give up. */
static void
connection_lost(
	MatrixRtcCall *self
){
	teardown_connection(self);
	if (self->state == MATRIX_RTC_CALL_STATE_ENDED || self->state == MATRIX_RTC_CALL_STATE_FAILED)
		return;
	if (self->attempts >= self->max_attempts)
	{
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_HTTP,
		                               "Lost the connection to the SFU and could not reconnect"));
		return;
	}
	self->attempts++;
	set_state(self, MATRIX_RTC_CALL_STATE_RECONNECTING);
	g_clear_handle_id(&self->reconnect_source, matrix_source_remove);
	self->reconnect_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)),
	                                            MIN(self->reconnect_ms << MIN(self->attempts - 1, 6), 60000),
	                                            on_reconnect_due, self);
}

/*
 * forget_absent:
 *
 * A JoinResponse names everyone in the room.  Whoever left while we were
 * not connected is not in it, and nothing else would tell us.
 */
static void
forget_absent(
	MatrixRtcCall   *self,
	MatrixRtcLkJoin *join
){
	guint i;

	for (i = g_list_model_get_n_items(G_LIST_MODEL(self->participants)); i-- > 0;)
	{
		g_autoptr(MatrixRtcParticipant) p = NULL;
		gboolean present;
		guint k;

		p = g_list_model_get_item(G_LIST_MODEL(self->participants), i);
		present = matrix_rtc_participant_is_local(p);
		for (k = 0; !present && k < join->others->len; k++)
		{
			const MatrixRtcLkParticipant *info;

			info = g_ptr_array_index(join->others, k);
			present = info->identity != NULL &&
			          g_strcmp0(info->identity, matrix_rtc_participant_get_identity(p)) == 0;
		}
		if (!present)
			g_list_store_remove(self->participants, i);
	}
}

/* The connection is complete. */
static void
connected(
	MatrixRtcCall *self
){
	g_clear_handle_id(&self->join_timeout, matrix_source_remove);
	self->attempts = 0;
	set_state(self, MATRIX_RTC_CALL_STATE_CONNECTED);
	if (self->join_task != NULL)
	{
		GTask *task;

		task = g_steal_pointer(&self->join_task);
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
	}
}

static void
on_join_response(
	MatrixRtcCall   *self,
	MatrixRtcLkJoin *join
){
	g_autoptr(GError) error = NULL;
	guint i;

	g_clear_handle_id(&self->join_timeout, matrix_source_remove);
	self->sfu_joined = TRUE;
	forget_absent(self, join);
	if (self->local == NULL)
	{
		self->local = matrix_rtc_participant_new_internal(matrix_rtc_session_get_own_livekit_identity(self->session),
		                                                  TRUE);
		bind_membership(self, self->local);
		g_list_store_insert(self->participants, 0, self->local);
	}
	matrix_rtc_participant_update_internal(self->local, join->participant);
	update_local_media(self);
	refresh_encryption(self, self->local);
	for (i = 0; i < join->others->len; i++)
		apply_participant(self, g_ptr_array_index(join->others, i));
	matrix_rtc_livekit_signal_start_pings(self->signal, join->ping_interval, join->ping_timeout);
	if (!start_media(self, join, &error))
	{
		fail(self, g_steal_pointer(&error));
		return;
	}
	/* with media, once that runs (on_media_started()) */
	if (self->media == NULL)
		connected(self);
	else
		self->join_timeout = matrix_timeout_add_seconds(matrix_context_of(G_OBJECT(self)), JOIN_TIMEOUT_S,
		                                                on_join_timeout, self);
}

/*
 * mute_ours:
 *
 * The SFU says that our track of @source is @muted.  A moderator may mute
 * us (and stop a screen share); that a microphone or a camera goes on is
 * the user's decision alone, whatever a server asks for.  Then the server
 * is told how it really is.
 */
static void
mute_ours(
	MatrixRtcCall *self,
	guint          source,
	gboolean       muted
){
	switch (source)
	{
	case MATRIX_RTC_LK_SOURCE_MICROPHONE:
		if (muted)
			matrix_rtc_call_set_microphone_muted(self, TRUE);
		else if (self->mic_muted)
			send_mute(self, MATRIX_RTC_MEDIA_KIND_AUDIO, TRUE);
		break;
	case MATRIX_RTC_LK_SOURCE_CAMERA:
		if (muted)
			matrix_rtc_call_set_camera_enabled(self, FALSE);
		else if (!self->camera_enabled)
			send_mute(self, MATRIX_RTC_MEDIA_KIND_VIDEO, TRUE);
		break;
	case MATRIX_RTC_LK_SOURCE_SCREEN_SHARE:
		if (muted)
			matrix_rtc_call_stop_screen_share(self);
		break;
	default:
		break;
	}
}

static void
on_signal_response(
	MatrixRtcLivekitSignal *signal,
	gpointer                data,
	gpointer                user_data
){
	MatrixRtcCall *self;
	MatrixRtcLkResponse *response;
	g_autoptr(GError) error = NULL;
	guint i;

	self = user_data;
	response = data;
	if (!self->sfu_joined && response->kind != MATRIX_RTC_LK_RESP_JOIN && response->kind != MATRIX_RTC_LK_RESP_LEAVE)
		return;   /* nothing but a JoinResponse is valid before joining */
	switch (response->kind)
	{
	case MATRIX_RTC_LK_RESP_JOIN:
		if (!self->sfu_joined)
			on_join_response(self, response->join);
		break;
	case MATRIX_RTC_LK_RESP_OFFER:
		if (self->media != NULL && !matrix_rtc_media_set_subscriber_offer(self->media, response->sdp.sdp, &error))
			g_message("MatrixRTC: subscriber offer refused: %s", error->message);
		break;
	case MATRIX_RTC_LK_RESP_ANSWER:
		if (self->media != NULL && !matrix_rtc_media_set_publisher_answer(self->media, response->sdp.sdp, &error))
			g_message("MatrixRTC: publisher answer refused: %s", error->message);
		break;
	case MATRIX_RTC_LK_RESP_TRICKLE:
		if (self->media != NULL &&
		    !matrix_rtc_media_add_ice_candidate(self->media, response->trickle.target,
		                                        response->trickle.candidate_init, &error))
			g_debug("MatrixRTC: candidate refused: %s", error->message);
		break;
	case MATRIX_RTC_LK_RESP_UPDATE:
		for (i = 0; response->participants != NULL && i < response->participants->len; i++)
			apply_participant(self, g_ptr_array_index(response->participants, i));
		break;
	case MATRIX_RTC_LK_RESP_TRACK_PUBLISHED:
	{
		gpointer kind;

		if (!g_hash_table_lookup_extended(self->pending_cids, response->cid, NULL, &kind))
			break;   /* not a track we asked for */
		g_hash_table_replace(self->local_tracks, kind, g_strdup(response->track->sid));
		g_hash_table_remove(self->pending_cids, response->cid);
		if (g_hash_table_size(self->pending_cids) == 0 && self->media != NULL)
			matrix_rtc_media_create_offer(self->media);
		break;
	}
	case MATRIX_RTC_LK_RESP_MUTE:
	{
		/* The SFU muting one of our tracks (moderation), or a remote one. */
		gpointer key;
		gpointer value;
		GHashTableIter iter;
		guint ours;

		/* found first: a handler of what follows may change the table */
		ours = MATRIX_RTC_LK_SOURCE_UNKNOWN;
		g_hash_table_iter_init(&iter, self->local_tracks);
		while (ours == MATRIX_RTC_LK_SOURCE_UNKNOWN && g_hash_table_iter_next(&iter, &key, &value))
			if (g_strcmp0(value, response->mute.sid) == 0)
				ours = GPOINTER_TO_UINT(key);
		if (ours != MATRIX_RTC_LK_SOURCE_UNKNOWN)
			mute_ours(self, ours, response->mute.muted);
		else
		{
			guint n;

			n = g_list_model_get_n_items(G_LIST_MODEL(self->participants));
			for (i = 0; i < n; i++)
			{
				g_autoptr(MatrixRtcParticipant) p = NULL;

				p = g_list_model_get_item(G_LIST_MODEL(self->participants), i);
				if (matrix_rtc_participant_owns_track_internal(p, response->mute.sid))
					matrix_rtc_participant_set_track_muted_internal(p, response->mute.sid, response->mute.muted);
			}
		}
		break;
	}
	case MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED:
		for (i = 0; response->speakers != NULL && i < response->speakers->len; i++)
		{
			MatrixRtcLkSpeaker *s;
			MatrixRtcParticipant *p;

			s = g_ptr_array_index(response->speakers, i);
			p = find_participant(self, s->sid, NULL, NULL);
			if (p != NULL)
				matrix_rtc_participant_set_speaking_internal(p, s->active, s->level);
		}
		break;
	case MATRIX_RTC_LK_RESP_QUALITY:
		for (i = 0; response->qualities != NULL && i < response->qualities->len; i++)
		{
			MatrixRtcLkQuality *q;
			MatrixRtcParticipant *p;

			q = g_ptr_array_index(response->qualities, i);
			p = find_participant(self, q->sid, NULL, NULL);
			if (p != NULL)
				matrix_rtc_participant_set_quality_internal(p, (gint)q->quality);
		}
		break;
	case MATRIX_RTC_LK_RESP_LEAVE:
		if (response->leave.action == MATRIX_RTC_LK_LEAVE_DISCONNECT && !response->leave.can_reconnect)
		{
			fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_FAILED, "The SFU ended our participation"));
			return;
		}
		connection_lost(self);
		break;
	default:
		break;
	}
}

static void
on_signal_disconnected(
	MatrixRtcLivekitSignal *signal,
	gboolean                lost,
	gpointer                user_data
){
	MatrixRtcCall *self;

	self = user_data;
	if (self->state == MATRIX_RTC_CALL_STATE_CONNECTED || self->state == MATRIX_RTC_CALL_STATE_RECONNECTING ||
	    self->state == MATRIX_RTC_CALL_STATE_CONNECTING)
		connection_lost(self);
}

/* A step of the connection takes too long. */
static gboolean
on_join_timeout(
	gpointer user_data
){
	MatrixRtcCall *self;

	self = user_data;
	self->join_timeout = 0;
	connection_lost(self);
	return G_SOURCE_REMOVE;
}

static void
on_signal_connected(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixRtcCall *self;
	g_autoptr(GError) error = NULL;

	if (!matrix_rtc_livekit_signal_connect_finish(MATRIX_RTC_LIVEKIT_SIGNAL(source), result, &error))
	{
		if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
			return;
		self = user_data;
		if (MATRIX_RTC_LIVEKIT_SIGNAL(source) != self->signal)
			return;
		g_debug("MatrixRTC: SFU connection failed: %s", error->message);
		connection_lost(self);
		return;
	}
	self = user_data;
	if (MATRIX_RTC_LIVEKIT_SIGNAL(source) != self->signal)
		return;   /* a connection we already gave up on */
	/* Wait for the JoinResponse. */
	self->join_timeout = matrix_timeout_add_seconds(matrix_context_of(G_OBJECT(self)), JOIN_TIMEOUT_S, on_join_timeout, self);
}

/*
 * check_direct_media:
 *
 * Media is UDP (or TCP) to the SFU and the servers it names, found by ICE:
 * nothing an HTTP or SOCKS proxy could carry.  With a proxy configured it
 * would show the user's address, which is what the proxy is there to
 * prevent, so somebody has to have said yes
 * (matrix_rtc_call_set_allow_direct_media()).
 */
static gboolean
check_direct_media(
	MatrixRtcCall *self,
	GError       **error
){
	if (self->allow_direct_media || !matrix_rtc_call_needs_direct_media(self))
		return TRUE;
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
	                    "Call media cannot go through the configured proxy, and connecting directly was not allowed");
	return FALSE;
}

/* Connects to the SFU with self->credentials. */
static void
connect_signal(
	MatrixRtcCall *self
){
	GError *error;

	teardown_connection(self);
	/* a proxy may have been configured since the last connection */
	error = NULL;
	if (!check_direct_media(self, &error))
	{
		fail(self, error);
		return;
	}
	if (self->media_stopping > 0)
	{
		/* the devices are still in use by the last connection */
		self->connect_waiting = TRUE;
		self->join_timeout = matrix_timeout_add_seconds(matrix_context_of(G_OBJECT(self)), JOIN_TIMEOUT_S,
		                                                on_join_timeout, self);
		return;
	}
	self->signal = matrix_rtc_livekit_signal_new(matrix_http_get_proxy(matrix_client_get_http(self->client)));
	g_signal_connect(self->signal, "response", G_CALLBACK(on_signal_response), self);
	g_signal_connect(self->signal, "disconnected", G_CALLBACK(on_signal_disconnected), self);
	matrix_rtc_livekit_signal_connect_async(self->signal, matrix_rtc_sfu_credentials_get_url(self->credentials),
	                                        matrix_rtc_sfu_credentials_get_jwt(self->credentials), self->cancellable,
	                                        on_signal_connected, self);
}

/* ── Join ────────────────────────────────────────────────────────────── */

static void
on_credentials(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixRtcCall *self;
	GError *error;

	self = user_data;
	error = NULL;
	if (self->state != MATRIX_RTC_CALL_STATE_CONNECTING)
	{
		/* Left while the token was being fetched. */
		g_clear_pointer(&self->credentials, matrix_rtc_sfu_credentials_unref);
		{
			MatrixRtcSfuCredentials *late;

			late = matrix_rtc_get_sfu_credentials_finish(MATRIX_RTC_SESSION(source), result, NULL);
			if (late != NULL)
				matrix_rtc_sfu_credentials_unref(late);
		}
		g_object_unref(self);
		return;
	}
	g_clear_pointer(&self->credentials, matrix_rtc_sfu_credentials_unref);
	self->credentials = matrix_rtc_get_sfu_credentials_finish(MATRIX_RTC_SESSION(source), result, &error);
	if (self->credentials == NULL)
	{
		if (!g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
			fail(self, error);
		else
			g_error_free(error);
		g_object_unref(self);
		return;
	}
	if (self->encrypted && !matrix_rtc_key_exchange_start(self->keys, &error))
	{
		fail(self, error);
		g_object_unref(self);
		return;
	}
	connect_signal(self);
	g_object_unref(self);
}

static void
on_session_joined(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixRtcCall *self;
	GError *error;
	MatrixRtcTransport *transport;

	self = user_data;
	error = NULL;
	if (!matrix_rtc_session_join_finish(MATRIX_RTC_SESSION(source), result, &error))
	{
		if (self->state == MATRIX_RTC_CALL_STATE_CONNECTING)
			fail(self, error);
		else
			g_error_free(error);
		g_object_unref(self);
		return;
	}
	if (self->state != MATRIX_RTC_CALL_STATE_CONNECTING)
	{
		/* Left (or disposed) while the membership was being published. */
		matrix_rtc_session_leave_async(self->session, NULL, NULL, NULL);
		g_object_unref(self);
		return;
	}
	transport = matrix_rtc_session_get_active_transport(self->session);
	if (transport == NULL)
	{
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "No SFU to connect to"));
		g_object_unref(self);
		return;
	}
	g_set_object(&self->transport, transport);   /* reconnections ask it again */
	make_data(self);
	/* Listen for media keys now, not after the SFU token: the others send
	 * theirs as soon as they see our membership, and a key that arrived
	 * before the exchange ran was dropped (Element Call's, in about one
	 * join in five: no picture or sound from that member for the call). */
	if (self->encrypted && !matrix_rtc_key_exchange_start(self->keys, &error))
	{
		fail(self, error);
		g_object_unref(self);
		return;
	}
	matrix_rtc_get_sfu_credentials_async(self->session, transport, self->cancellable, on_credentials, self);
}

/*
 * trust_of_policy:
 *
 * The media-key trust matching a room-key policy: the devices that get
 * our room keys are the devices that get (and may send) media keys.
 */
static MatrixRtcDeviceTrust
trust_of_policy(
	MatrixCryptoMachine *machine
){
	g_autoptr(MatrixCryptoPolicy) policy = NULL;

	policy = matrix_crypto_machine_get_policy(machine);
	switch (matrix_crypto_policy_get_share_keys_with(policy))
	{
	case MATRIX_KEY_SHARE_ALL:
		return MATRIX_RTC_DEVICE_TRUST_ANY;
	case MATRIX_KEY_SHARE_CROSS_SIGNED:
		return MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED;
	case MATRIX_KEY_SHARE_VERIFIED:
	default:
		return MATRIX_RTC_DEVICE_TRUST_VERIFIED;
	}
}

/* A call on @session (transfer full). */
static MatrixRtcCall *
new_on_session(
	MatrixClient        *client,
	MatrixRoom          *room,
	MatrixCryptoMachine *machine,
	MatrixRtcSession    *session
){
	MatrixRtcCall *self;

	self = g_object_new(MATRIX_RTC_TYPE_CALL, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_client_get_main_context(client));
	self->client = g_object_ref(client);
	self->room = g_object_ref(room);
	self->session = session;
	self->keyring = matrix_rtc_keyring_new();
	self->keys = matrix_rtc_key_exchange_new(self->session, self->keyring);
	if (machine != NULL)
		matrix_rtc_key_exchange_set_device_trust(self->keys, trust_of_policy(machine));
	self->key_set_handler = g_signal_connect(self->keyring, "key-set", G_CALLBACK(on_key_set), self);
	self->memberships_handler = g_signal_connect(self->session, "memberships-changed",
	                                             G_CALLBACK(on_memberships_changed), self);
	return self;
}

MatrixRtcCall *
matrix_rtc_call_new_for_game_internal(
	MatrixRtcSession    *session,
	MatrixCryptoMachine *machine,
	gboolean             voice
){
	MatrixRtcCall *self;

	g_return_val_if_fail(matrix_rtc_session_is_game_internal(session), NULL);
	self = new_on_session(matrix_rtc_session_get_client(session), matrix_rtc_session_get_room(session), machine,
	                      g_object_ref(session));
	self->game = TRUE;
	self->voice = voice;
	return self;
}

MatrixRtcData *
matrix_rtc_call_get_data_internal(
	MatrixRtcCall *self
){
	return self->data;
}

void
matrix_rtc_call_set_data_func_internal(
	MatrixRtcCall *self,
	void         (*func)(MatrixRtcData *data, gpointer user_data),
	gpointer       user_data
){
	self->data_func = func;
	self->data_func_data = user_data;
}

/**
 * matrix_rtc_call_new:
 * @client: a logged-in #MatrixClient
 * @room: the room whose call to join
 * @machine: (nullable): the client's #MatrixCryptoMachine; required for
 *   end-to-end encrypted media (and so for calls in encrypted rooms)
 *
 * With @machine, the call's media keys follow the machine's room-key
 * policy (#MatrixCryptoPolicy:share-keys-with): a call is never looser,
 * nor stricter, than the messages in its room.
 * matrix_rtc_key_exchange_set_device_trust() on
 * matrix_rtc_call_get_key_exchange() still overrides it before joining.
 *
 * Returns: (transfer full): a new, idle call
 */
MatrixRtcCall *
matrix_rtc_call_new(
	MatrixClient        *client,
	MatrixRoom          *room,
	MatrixCryptoMachine *machine
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(client), NULL);
	g_return_val_if_fail(MATRIX_IS_ROOM(room), NULL);
	return new_on_session(client, room, machine, matrix_rtc_session_new(client, room, machine));
}

/**
 * matrix_rtc_call_join_async:
 * @self: a #MatrixRtcCall
 * @intent: audio (microphone) or video (microphone and camera)
 * @cancellable: (nullable): a #GCancellable
 * @callback: called once connected (or failed)
 * @user_data: data for @callback
 *
 * Joins the room's call.  In an encrypted room this fails with
 * %MATRIX_ERROR_UNTRUSTED when media encryption is impossible (no crypto
 * machine) unless matrix_rtc_call_set_allow_unencrypted() was called.
 * Without libnice's GStreamer plugin the media engine is unavailable and
 * the join fails with %MATRIX_ERROR_NOT_SUPPORTED (unless media was
 * disabled with matrix_rtc_call_set_media_enabled()).
 *
 * The client's proxy (matrix_http_set_proxy()) carries the token request
 * and the signalling, but cannot carry media.  With a proxy configured the
 * join fails with %MATRIX_ERROR_UNTRUSTED, before anything is sent, unless
 * matrix_rtc_call_set_allow_direct_media() was called or media is disabled.
 */
void
matrix_rtc_call_join_async(
	MatrixRtcCall       *self,
	MatrixRtcCallIntent  intent,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	GError *error;

	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_call_join_async);
	if (self->state == MATRIX_RTC_CALL_STATE_CONNECTING || self->state == MATRIX_RTC_CALL_STATE_CONNECTED ||
	    self->state == MATRIX_RTC_CALL_STATE_RECONNECTING)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Already in the call");
		g_object_unref(task);
		return;
	}
	g_clear_error(&self->error);
	error = NULL;
	if (!check_direct_media(self, &error) || !matrix_rtc_init(&error) ||
	    (self->media_enabled &&
	     !(self->game ? matrix_rtc_media_is_data_available(&error) : matrix_rtc_media_is_available(&error))))
	{
		g_task_return_error(task, g_error_copy(error));
		g_object_unref(task);
		g_clear_error(&self->error);
		self->error = error;
		set_state(self, MATRIX_RTC_CALL_STATE_FAILED);
		return;
	}

	/* Encryption: required in encrypted rooms unless explicitly waived. */
	self->encrypted = matrix_rtc_session_get_machine(self->session) != NULL && matrix_room_is_encrypted(self->room);
	if (matrix_room_is_encrypted(self->room) && !self->encrypted && !self->allow_unencrypted)
	{
		error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                            "Refusing an unencrypted call in an encrypted room");
		g_task_return_error(task, g_error_copy(error));
		g_object_unref(task);
		g_clear_error(&self->error);
		self->error = error;
		set_state(self, MATRIX_RTC_CALL_STATE_FAILED);
		return;
	}
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_ENCRYPTED]);
	self->intent = intent;
	self->attempts = 0;
	self->join_task = task;
	set_state(self, MATRIX_RTC_CALL_STATE_CONNECTING);
	matrix_rtc_session_join_async(self->session, intent, NULL, self->cancellable, on_session_joined,
	                              g_object_ref(self));
}

/**
 * matrix_rtc_call_join_finish:
 * @self: a #MatrixRtcCall
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE once connected to the SFU
 */
gboolean
matrix_rtc_call_join_finish(
	MatrixRtcCall *self,
	GAsyncResult  *result,
	GError       **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
on_session_left(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	if (!matrix_rtc_session_leave_finish(MATRIX_RTC_SESSION(source), result, &error))
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/**
 * matrix_rtc_call_leave_async:
 * @self: a #MatrixRtcCall
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Leaves the call: tells the SFU, stops media and key exchange (wiping
 * every key) and publishes our leave.
 */
void
matrix_rtc_call_leave_async(
	MatrixRtcCall       *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_call_leave_async);
	if (self->signal != NULL)
	{
		g_autoptr(MatrixRtcLkRequest) leave = NULL;

		leave = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_LEAVE);
		matrix_rtc_livekit_signal_send(self->signal, leave);
	}
	g_clear_handle_id(&self->reconnect_source, matrix_source_remove);
	teardown_connection(self);
	forget_screen_share(self);
	drop_data(self);
	matrix_rtc_key_exchange_stop(self->keys);
	if (self->join_task != NULL)
	{
		GTask *join;

		join = g_steal_pointer(&self->join_task);
		g_task_return_new_error(join, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Left before connecting");
		g_object_unref(join);
	}
	g_list_store_remove_all(self->participants);
	g_clear_object(&self->local);
	set_state(self, MATRIX_RTC_CALL_STATE_ENDED);
	matrix_rtc_session_leave_async(self->session, cancellable, on_session_left, task);
}

/**
 * matrix_rtc_call_leave_finish:
 * @self: a #MatrixRtcCall
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE once our leave is published
 */
gboolean
matrix_rtc_call_leave_finish(
	MatrixRtcCall *self,
	GAsyncResult  *result,
	GError       **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Accessors ───────────────────────────────────────────────────────── */

/**
 * matrix_rtc_call_get_session:
 * @self: a #MatrixRtcCall
 *
 * Returns: (transfer none): the call's session (memberships, ringing)
 */
MatrixRtcSession *
matrix_rtc_call_get_session(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), NULL);
	return self->session;
}

/**
 * matrix_rtc_call_get_key_exchange:
 * @self: a #MatrixRtcCall
 *
 * Returns: (transfer none): the media key exchange (trust policy,
 *   rotation timings, security warnings)
 */
MatrixRtcKeyExchange *
matrix_rtc_call_get_key_exchange(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), NULL);
	return self->keys;
}

/**
 * matrix_rtc_call_get_keyring:
 * @self: a #MatrixRtcCall
 *
 * Returns: (transfer none): the media keyring
 */
MatrixRtcKeyring *
matrix_rtc_call_get_keyring(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), NULL);
	return self->keyring;
}

/**
 * matrix_rtc_call_get_state:
 * @self: a #MatrixRtcCall
 *
 * Returns: the call state
 */
MatrixRtcCallState
matrix_rtc_call_get_state(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), MATRIX_RTC_CALL_STATE_IDLE);
	return self->state;
}

/**
 * matrix_rtc_call_get_error:
 * @self: a #MatrixRtcCall
 *
 * Returns: (transfer none) (nullable): why the call failed
 */
const GError *
matrix_rtc_call_get_error(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), NULL);
	return self->error;
}

/**
 * matrix_rtc_call_get_participants:
 * @self: a #MatrixRtcCall
 *
 * Returns: (transfer none): a #GListModel of #MatrixRtcParticipant, ours
 *   first
 */
GListModel *
matrix_rtc_call_get_participants(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), NULL);
	return G_LIST_MODEL(self->participants);
}

/**
 * matrix_rtc_call_get_local_participant:
 * @self: a #MatrixRtcCall
 *
 * Returns: (transfer none) (nullable): ourselves, once connected
 */
MatrixRtcParticipant *
matrix_rtc_call_get_local_participant(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), NULL);
	return self->local;
}

/**
 * matrix_rtc_call_is_encrypted:
 * @self: a #MatrixRtcCall
 *
 * Returns: whether media is end-to-end encrypted
 */
gboolean
matrix_rtc_call_is_encrypted(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return self->encrypted;
}

/**
 * matrix_rtc_call_set_allow_unencrypted:
 * @self: a #MatrixRtcCall
 * @allow: whether an unencrypted call in an encrypted room is acceptable
 *
 * An explicit, user-visible opt-out of the "encrypted room, encrypted
 * call" rule.  Off by default.
 */
void
matrix_rtc_call_set_allow_unencrypted(
	MatrixRtcCall *self,
	gboolean       allow
){
	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	self->allow_unencrypted = allow;
}

/**
 * matrix_rtc_call_get_allow_unencrypted:
 * @self: a #MatrixRtcCall
 *
 * Returns: whether unencrypted calls in encrypted rooms are allowed
 */
gboolean
matrix_rtc_call_get_allow_unencrypted(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return self->allow_unencrypted;
}

/**
 * matrix_rtc_call_set_allow_direct_media:
 * @self: a #MatrixRtcCall
 * @allow: whether media may connect around the configured proxy
 *
 * Call media is UDP or TCP to the SFU, which no HTTP or SOCKS proxy
 * carries: the SFU, and the STUN and TURN servers it names, see the user's
 * own address.  A client with a proxy (matrix_http_set_proxy()) therefore
 * refuses calls with media until this explicit, user-visible opt-in.  Off
 * by default; without a proxy it changes nothing.  Signalling goes through
 * the proxy either way.  Takes effect on the next connection.
 *
 * Since: 0.25
 */
void
matrix_rtc_call_set_allow_direct_media(
	MatrixRtcCall *self,
	gboolean       allow
){
	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	self->allow_direct_media = !!allow;
}

/**
 * matrix_rtc_call_get_allow_direct_media:
 * @self: a #MatrixRtcCall
 *
 * Returns: whether media may connect around the configured proxy
 *
 * Since: 0.25
 */
gboolean
matrix_rtc_call_get_allow_direct_media(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return self->allow_direct_media;
}

/**
 * matrix_rtc_call_needs_direct_media:
 * @self: a #MatrixRtcCall
 *
 * Whether the user has to be asked before joining: the client has a proxy
 * and the call has media, which would go around it.
 *
 * Returns: %TRUE if a join needs matrix_rtc_call_set_allow_direct_media()
 *
 * Since: 0.25
 */
gboolean
matrix_rtc_call_needs_direct_media(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return self->media_enabled && matrix_http_get_proxy(matrix_client_get_http(self->client)) != NULL;
}

/**
 * matrix_rtc_call_set_media_enabled:
 * @self: a #MatrixRtcCall
 * @enabled: %FALSE to join without media (signalling, membership and key
 *   exchange only)
 *
 * Without media no GStreamer pipeline is built: useful for presence in a
 * call, and for hermetic tests.  Takes effect on the next join.
 */
void
matrix_rtc_call_set_media_enabled(
	MatrixRtcCall *self,
	gboolean       enabled
){
	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	self->media_enabled = enabled;
}

/**
 * matrix_rtc_call_get_media_enabled:
 * @self: a #MatrixRtcCall
 *
 * Returns: whether media is set up on join
 */
gboolean
matrix_rtc_call_get_media_enabled(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return self->media_enabled;
}

/*
 * use_source:
 *
 * Keeps @source (sunk; %NULL: the default device) for the microphone or
 * the camera, and, while connected, swaps it into the running track at
 * once (matrix_rtc_media_replace_source()): the track, its transceiver
 * and its media key stay, so nobody has to renegotiate.  A camera that
 * is off still swaps (its track sends nothing while muted).  When the
 * swap fails the source in use stays, for later connections too.
 */
static gboolean
use_source(
	MatrixRtcCall *self,
	gboolean       video,
	GstElement    *source,
	GError       **error
){
	GstElement **slot = video ? &self->video_source : &self->audio_source;
	GError *failure;

	if (source != NULL)
		gst_object_ref_sink(source);
	/* the media layer takes a reference of its own; we keep ours for the
	 * next connection */
	failure = NULL;
	if (self->media != NULL &&
	    !matrix_rtc_media_replace_source(self->media, video ? MATRIX_RTC_MEDIA_KIND_VIDEO : MATRIX_RTC_MEDIA_KIND_AUDIO,
	                                     video ? MATRIX_RTC_LK_SOURCE_CAMERA : MATRIX_RTC_LK_SOURCE_MICROPHONE,
	                                     source != NULL ? gst_object_ref(source) : NULL, &failure) && failure != NULL)
	{
		if (source != NULL)
			gst_object_unref(source);
		g_propagate_error(error, failure);
		return FALSE;
	}
	gst_clear_object(slot);
	*slot = source;
	return TRUE;
}

/**
 * matrix_rtc_call_set_audio_source:
 * @self: a #MatrixRtcCall
 * @source: (nullable) (transfer none): the element producing raw audio
 *   (e.g. `audiotestsrc`), or %NULL for `autoaudiosrc`
 *
 * Overrides the microphone: at once in a connected call (the running
 * track's source is swapped), else from the next connection.  A swap
 * that fails is logged and the old source stays.
 */
void
matrix_rtc_call_set_audio_source(
	MatrixRtcCall *self,
	GstElement    *source
){
	g_autoptr(GError) error = NULL;

	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	if (!use_source(self, FALSE, source, &error))
		g_warning("MatrixRTC: could not switch the microphone: %s", error->message);
}

/**
 * matrix_rtc_call_set_video_source:
 * @self: a #MatrixRtcCall
 * @source: (nullable) (transfer none): the element producing raw video,
 *   or %NULL for `autovideosrc`
 *
 * Overrides the camera: at once in a connected call (the running track's
 * source is swapped), else from the next connection.  A swap that fails
 * is logged and the old source stays.
 */
void
matrix_rtc_call_set_video_source(
	MatrixRtcCall *self,
	GstElement    *source
){
	g_autoptr(GError) error = NULL;

	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	if (!use_source(self, TRUE, source, &error))
		g_warning("MatrixRTC: could not switch the camera: %s", error->message);
}

static gboolean
set_device(
	MatrixRtcCall *self,
	GstDevice     *device,
	const gchar   *klass,
	gboolean       video,
	GError       **error
){
	GstElement *source;

	if (device == NULL)
		return use_source(self, video, NULL, error);
	if (!gst_device_has_classes(device, klass))
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The device is not a %s", klass);
		return FALSE;
	}
	source = gst_device_create_element(device, NULL);
	if (source == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "The device has no source element");
		return FALSE;
	}
	return use_source(self, video, source, error);
}

/**
 * matrix_rtc_call_set_audio_device:
 * @self: a #MatrixRtcCall
 * @device: (nullable): an `Audio/Source` #GstDevice (from a
 *   #GstDeviceMonitor), or %NULL for the default
 * @error: return location for a #GError
 *
 * Selects the microphone: at once in a connected call, else from the
 * next connection.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_rtc_call_set_audio_device(
	MatrixRtcCall *self,
	GstDevice     *device,
	GError       **error
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return set_device(self, device, "Audio/Source", FALSE, error);
}

/**
 * matrix_rtc_call_set_video_device:
 * @self: a #MatrixRtcCall
 * @device: (nullable): a `Video/Source` #GstDevice, or %NULL for the default
 * @error: return location for a #GError
 *
 * Selects the camera: at once in a connected call, else from the next
 * connection.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_rtc_call_set_video_device(
	MatrixRtcCall *self,
	GstDevice     *device,
	GError       **error
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return set_device(self, device, "Video/Source", TRUE, error);
}

/**
 * matrix_rtc_call_set_sink_factory:
 * @self: a #MatrixRtcCall
 * @factory: (nullable) (scope notified) (closure user_data) (destroy destroy):
 *   creates the sink of each remote track
 * @user_data: data for @factory
 * @destroy: (nullable): frees @user_data
 *
 * Lets the frontend render remote tracks (e.g. into a toolkit video
 * sink).  Without a factory, audio plays on `autoaudiosink` and video goes
 * to an RGBA `appsink` handed out by #MatrixRtcCall::remote-track-added.
 */
void
matrix_rtc_call_set_sink_factory(
	MatrixRtcCall        *self,
	MatrixRtcSinkFactory  factory,
	gpointer              user_data,
	GDestroyNotify        destroy
){
	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	if (self->sink_destroy != NULL && self->sink_data != NULL)
		self->sink_destroy(self->sink_data);
	self->sink_factory = factory;
	self->sink_data = user_data;
	self->sink_destroy = destroy;
}

static void
send_mute(
	MatrixRtcCall      *self,
	MatrixRtcMediaKind  kind,
	gboolean            muted
){
	g_autoptr(MatrixRtcLkRequest) request = NULL;
	const gchar *sid;

	sid = g_hash_table_lookup(self->local_tracks,
	                          GUINT_TO_POINTER(kind == MATRIX_RTC_MEDIA_KIND_AUDIO ? MATRIX_RTC_LK_SOURCE_MICROPHONE
	                                                                               : MATRIX_RTC_LK_SOURCE_CAMERA));
	if (sid == NULL || self->signal == NULL)
		return;
	request = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_MUTE);
	request->mute.sid = g_strdup(sid);
	request->mute.muted = muted;
	matrix_rtc_livekit_signal_send(self->signal, request);
}

/**
 * matrix_rtc_call_set_microphone_muted:
 * @self: a #MatrixRtcCall
 * @muted: whether to mute
 *
 * Mutes or unmutes the microphone (no audio frames leave while muted) and
 * tells the SFU.
 */
void
matrix_rtc_call_set_microphone_muted(
	MatrixRtcCall *self,
	gboolean       muted
){
	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	muted = !!muted;
	if (self->mic_muted == muted)
		return;
	self->mic_muted = muted;
	if (self->media != NULL)
		matrix_rtc_media_set_muted(self->media, MATRIX_RTC_MEDIA_KIND_AUDIO, muted);
	send_mute(self, MATRIX_RTC_MEDIA_KIND_AUDIO, muted);
	update_local_media(self);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MICROPHONE_MUTED]);
}

/**
 * matrix_rtc_call_get_microphone_muted:
 * @self: a #MatrixRtcCall
 *
 * Returns: whether the microphone is muted
 */
gboolean
matrix_rtc_call_get_microphone_muted(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return self->mic_muted;
}

/**
 * matrix_rtc_call_set_camera_enabled:
 * @self: a #MatrixRtcCall
 * @enabled: whether the camera sends
 *
 * Turns the camera on or off (video calls) and tells the SFU.
 */
void
matrix_rtc_call_set_camera_enabled(
	MatrixRtcCall *self,
	gboolean       enabled
){
	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	enabled = !!enabled;
	if (self->camera_enabled == enabled)
		return;
	self->camera_enabled = enabled;
	if (self->media != NULL)
		matrix_rtc_media_set_muted(self->media, MATRIX_RTC_MEDIA_KIND_VIDEO, !enabled);
	send_mute(self, MATRIX_RTC_MEDIA_KIND_VIDEO, !enabled);
	update_local_media(self);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_CAMERA_ENABLED]);
}

/**
 * matrix_rtc_call_get_camera_enabled:
 * @self: a #MatrixRtcCall
 *
 * Returns: whether the camera sends
 */
gboolean
matrix_rtc_call_get_camera_enabled(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return self->camera_enabled;
}

/* ── Screen sharing ──────────────────────────────────────────────────── */

/* Drops the share without telling anyone (the connection is gone). */
static void
forget_screen_share(
	MatrixRtcCall *self
){
	g_clear_pointer(&self->screen_cid, g_free);
	if (self->screen_source != NULL)
		gst_clear_object(&self->screen_source);
	if (!self->screen_sharing)
		return;
	self->screen_sharing = FALSE;
	update_local_media(self);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_SCREEN_SHARING]);
}

/**
 * matrix_rtc_call_start_screen_share:
 * @self: a #MatrixRtcCall
 * @source: (transfer floating): the element producing the raw video to
 *   share, e.g. `pipewiresrc` for a screen picked through the desktop's
 *   ScreenCast portal, or `videotestsrc`
 * @error: return location for a #GError
 *
 * Publishes @source as a screen share: a video track of its own (LiveKit
 * source `SCREEN_SHARE`, named "screen_share", as Element Call publishes
 * one), scaled down to at most %MATRIX_RTC_SCREEN_SHARE_MAX_WIDTH x
 * %MATRIX_RTC_SCREEN_SHARE_MAX_HEIGHT at
 * %MATRIX_RTC_SCREEN_SHARE_MAX_FRAMERATE frames per second, VP8, and
 * frame-encrypted with our media key exactly like the camera in an
 * encrypted call.  The library never captures a screen by itself: the
 * caller picks (and asks the user for) the source.  A running share is
 * published again after a reconnection.
 *
 * Fails with %MATRIX_ERROR_INVALID_ARGUMENT when not connected or already
 * sharing, and %MATRIX_ERROR_NOT_SUPPORTED when the call has no media
 * (matrix_rtc_call_set_media_enabled()).
 *
 * Returns: %TRUE when the share is being published
 */
gboolean
matrix_rtc_call_start_screen_share(
	MatrixRtcCall *self,
	GstElement    *source,
	GError       **error
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	g_return_val_if_fail(GST_IS_ELEMENT(source), FALSE);
	gst_object_ref_sink(source);
	if (self->state != MATRIX_RTC_CALL_STATE_CONNECTED)
	{
		gst_object_unref(source);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not connected to the call");
		return FALSE;
	}
	if (self->screen_sharing)
	{
		gst_object_unref(source);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Already sharing a screen");
		return FALSE;
	}
	if (!self->media_enabled || self->media == NULL)
	{
		gst_object_unref(source);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "The call has no media to share into");
		return FALSE;
	}
	self->screen_source = source;
	if (!publish_screen_share(self, error))
	{
		gst_clear_object(&self->screen_source);
		g_clear_pointer(&self->screen_cid, g_free);
		return FALSE;
	}
	self->screen_sharing = TRUE;
	update_local_media(self);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_SCREEN_SHARING]);
	return TRUE;
}

/**
 * matrix_rtc_call_stop_screen_share:
 * @self: a #MatrixRtcCall
 *
 * Stops sharing: the source is stopped (set to %GST_STATE_NULL) and
 * released, and the publisher renegotiates so the SFU withdraws the track.
 * Not sharing is not an error.
 */
void
matrix_rtc_call_stop_screen_share(
	MatrixRtcCall *self
){
	g_autofree gchar *cid = NULL;
	gboolean removed;
	gboolean published;

	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	if (!self->screen_sharing)
		return;
	cid = g_steal_pointer(&self->screen_cid);
	removed = self->media != NULL && cid != NULL && matrix_rtc_media_remove_local_track(self->media, cid);
	if (cid != NULL)
		g_hash_table_remove(self->pending_cids, cid);
	published = g_hash_table_remove(self->local_tracks, GUINT_TO_POINTER(MATRIX_RTC_LK_SOURCE_SCREEN_SHARE));
	/* an offer carried the track: withdraw it (its transceiver is now
	 * inactive); a track the SFU never acknowledged was never offered */
	if (removed && published)
		matrix_rtc_media_create_offer(self->media);
	forget_screen_share(self);
}

/**
 * matrix_rtc_call_get_screen_sharing:
 * @self: a #MatrixRtcCall
 *
 * Returns: whether we share a screen
 */
gboolean
matrix_rtc_call_get_screen_sharing(
	MatrixRtcCall *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_CALL(self), FALSE);
	return self->screen_sharing;
}

/**
 * matrix_rtc_call_set_screen_share_sink_factory:
 * @self: a #MatrixRtcCall
 * @factory: (nullable) (scope notified) (closure user_data) (destroy destroy):
 *   creates the sink of each remote screen share (@kind is always
 *   %MATRIX_RTC_MEDIA_KIND_VIDEO)
 * @user_data: data for @factory
 * @destroy: (nullable): frees @user_data
 *
 * As matrix_rtc_call_set_sink_factory(), for remote screen shares only;
 * the camera factory is never asked for one.  Without a factory a screen
 * share goes to an RGBA `appsink` handed out by
 * #MatrixRtcCall::remote-screen-share-added.
 */
void
matrix_rtc_call_set_screen_share_sink_factory(
	MatrixRtcCall        *self,
	MatrixRtcSinkFactory  factory,
	gpointer              user_data,
	GDestroyNotify        destroy
){
	g_return_if_fail(MATRIX_RTC_IS_CALL(self));
	if (self->screen_sink_destroy != NULL && self->screen_sink_data != NULL)
		self->screen_sink_destroy(self->screen_sink_data);
	self->screen_sink_factory = factory;
	self->screen_sink_data = user_data;
	self->screen_sink_destroy = destroy;
}
