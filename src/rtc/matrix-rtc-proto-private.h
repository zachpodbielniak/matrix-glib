/* matrix-rtc-proto-private.h - hand-written protobuf for the LiveKit signalling messages
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Exactly the subset of livekit_rtc.proto / livekit_models.proto the
 * client needs.  Field numbers follow the LiveKit protocol (v1.x); they
 * were written from the protocol definition as documented upstream, not
 * generated from a local .proto (none is available in this tree): see
 * docs/rtc/index.org, "Interoperability".  Decoding treats every frame as
 * hostile: lengths are bounded, unknown fields are skipped, groups and
 * malformed varints are rejected.
 */

#ifndef MATRIX_RTC_PROTO_PRIVATE_H
#define MATRIX_RTC_PROTO_PRIVATE_H

#include <glib.h>

G_BEGIN_DECLS

#define MATRIX_RTC_LK_MAX_FRAME        (1024 * 1024)
#define MATRIX_RTC_LK_MAX_STRING       (64 * 1024)
#define MATRIX_RTC_LK_MAX_SDP          (512 * 1024)
#define MATRIX_RTC_LK_MAX_PARTICIPANTS (1024)
#define MATRIX_RTC_LK_MAX_TRACKS       (64)
#define MATRIX_RTC_LK_MAX_ICE_SERVERS  (32)
#define MATRIX_RTC_LK_MAX_URLS         (16)
#define MATRIX_RTC_LK_MAX_LAYERS       (8)

/* SignalRequest oneof fields. */
typedef enum
{
	MATRIX_RTC_LK_REQ_NONE         = 0,
	MATRIX_RTC_LK_REQ_OFFER        = 1,
	MATRIX_RTC_LK_REQ_ANSWER       = 2,
	MATRIX_RTC_LK_REQ_TRICKLE      = 3,
	MATRIX_RTC_LK_REQ_ADD_TRACK    = 4,
	MATRIX_RTC_LK_REQ_MUTE         = 5,
	MATRIX_RTC_LK_REQ_SUBSCRIPTION = 6,
	MATRIX_RTC_LK_REQ_LEAVE        = 8,
	MATRIX_RTC_LK_REQ_PING         = 14,
	MATRIX_RTC_LK_REQ_PING_REQ     = 16
} MatrixRtcLkRequestKind;

/* SignalResponse oneof fields. */
typedef enum
{
	MATRIX_RTC_LK_RESP_NONE             = 0,
	MATRIX_RTC_LK_RESP_JOIN             = 1,
	MATRIX_RTC_LK_RESP_ANSWER           = 2,
	MATRIX_RTC_LK_RESP_OFFER            = 3,
	MATRIX_RTC_LK_RESP_TRICKLE          = 4,
	MATRIX_RTC_LK_RESP_UPDATE           = 5,
	MATRIX_RTC_LK_RESP_TRACK_PUBLISHED  = 6,
	MATRIX_RTC_LK_RESP_LEAVE            = 8,
	MATRIX_RTC_LK_RESP_MUTE             = 9,
	MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED = 10,
	MATRIX_RTC_LK_RESP_QUALITY          = 12,
	MATRIX_RTC_LK_RESP_PONG             = 18,
	MATRIX_RTC_LK_RESP_PONG_RESP        = 20
} MatrixRtcLkResponseKind;

/* TrackType, TrackSource, SignalTarget, ParticipantInfo.State, Encryption.Type */
#define MATRIX_RTC_LK_TRACK_AUDIO       (0)
#define MATRIX_RTC_LK_TRACK_VIDEO       (1)
#define MATRIX_RTC_LK_SOURCE_UNKNOWN    (0)
#define MATRIX_RTC_LK_SOURCE_CAMERA     (1)
#define MATRIX_RTC_LK_SOURCE_MICROPHONE (2)
#define MATRIX_RTC_LK_SOURCE_SCREEN_SHARE       (3)
#define MATRIX_RTC_LK_SOURCE_SCREEN_SHARE_AUDIO (4)
/* VideoQuality */
#define MATRIX_RTC_LK_QUALITY_LOW       (0)
#define MATRIX_RTC_LK_QUALITY_MEDIUM    (1)
#define MATRIX_RTC_LK_QUALITY_HIGH      (2)
#define MATRIX_RTC_LK_TARGET_PUBLISHER  (0)
#define MATRIX_RTC_LK_TARGET_SUBSCRIBER (1)
#define MATRIX_RTC_LK_STATE_DISCONNECTED (3)
#define MATRIX_RTC_LK_ENCRYPTION_NONE   (0)
#define MATRIX_RTC_LK_ENCRYPTION_GCM    (1)
/* LeaveRequest.Action */
#define MATRIX_RTC_LK_LEAVE_DISCONNECT  (0)
#define MATRIX_RTC_LK_LEAVE_RESUME      (1)
#define MATRIX_RTC_LK_LEAVE_RECONNECT   (2)

/* VideoLayer: one simulcast layer of a video track. */
typedef struct
{
	guint quality;
	guint width;
	guint height;
	guint bitrate;
	guint ssrc;
} MatrixRtcLkLayer;

typedef struct
{
	gchar     *sid;
	guint      type;
	gchar     *name;
	gboolean   muted;
	guint      width;
	guint      height;
	gboolean   simulcast;
	guint      source;
	GPtrArray *layers;     /* MatrixRtcLkLayer, or NULL */
	gchar     *mime_type;
	gchar     *mid;
	guint      encryption;
	gchar     *stream;
} MatrixRtcLkTrack;

typedef struct
{
	gchar     *sid;
	gchar     *identity;
	guint      state;
	GPtrArray *tracks;     /* MatrixRtcLkTrack */
	gchar     *metadata;
	gchar     *name;
	gboolean   is_publisher;
} MatrixRtcLkParticipant;

typedef struct
{
	gchar  **urls;
	gchar   *username;
	gchar   *credential;
} MatrixRtcLkIceServer;

typedef struct
{
	gchar                  *room_sid;
	gchar                  *room_name;
	MatrixRtcLkParticipant *participant;
	GPtrArray              *others;        /* MatrixRtcLkParticipant */
	gchar                  *server_version;
	GPtrArray              *ice_servers;   /* MatrixRtcLkIceServer */
	gboolean                subscriber_primary;
	gint                    ping_timeout;
	gint                    ping_interval;
} MatrixRtcLkJoin;

typedef struct
{
	gchar *type;
	gchar *sdp;
	guint  id;
} MatrixRtcLkSdp;

typedef struct
{
	gchar   *candidate_init;   /* JSON RTCIceCandidateInit */
	guint    target;
	gboolean final;
} MatrixRtcLkTrickle;

typedef struct
{
	gchar     *cid;
	gchar     *name;
	guint      type;
	guint      width;
	guint      height;
	gboolean   muted;
	gboolean   disable_dtx;
	guint      source;
	GPtrArray *layers;     /* MatrixRtcLkLayer, or NULL */
	guint      encryption;
	gchar     *stream;
} MatrixRtcLkAddTrack;

typedef struct
{
	gchar   *sid;
	gfloat   level;
	gboolean active;
} MatrixRtcLkSpeaker;

/* ConnectionQualityInfo; @quality is a ConnectionQuality: 0 poor, 1 good,
 * 2 excellent, 3 lost. */
typedef struct
{
	gchar *sid;
	guint  quality;
	gfloat score;
} MatrixRtcLkQuality;

typedef struct
{
	gboolean can_reconnect;
	guint    reason;
	guint    action;
} MatrixRtcLkLeave;

typedef struct
{
	gchar   *sid;
	gboolean muted;
} MatrixRtcLkMute;

/* A decoded SignalRequest (only the member of @kind is set). */
typedef struct
{
	MatrixRtcLkRequestKind  kind;
	MatrixRtcLkSdp          sdp;            /* OFFER, ANSWER */
	MatrixRtcLkTrickle      trickle;
	MatrixRtcLkAddTrack     add_track;
	MatrixRtcLkMute         mute;
	gchar                 **track_sids;     /* SUBSCRIPTION */
	gboolean                subscribe;
	MatrixRtcLkLeave        leave;
	gint64                  ping;           /* PING; PING_REQ timestamp */
	gint64                  rtt;            /* PING_REQ */
} MatrixRtcLkRequest;

/* A decoded SignalResponse. */
typedef struct
{
	MatrixRtcLkResponseKind  kind;
	MatrixRtcLkJoin         *join;
	MatrixRtcLkSdp           sdp;            /* ANSWER, OFFER */
	MatrixRtcLkTrickle       trickle;
	GPtrArray               *participants;   /* UPDATE: MatrixRtcLkParticipant */
	gchar                   *cid;            /* TRACK_PUBLISHED */
	MatrixRtcLkTrack        *track;          /* TRACK_PUBLISHED */
	MatrixRtcLkLeave         leave;
	MatrixRtcLkMute          mute;
	GPtrArray               *speakers;       /* SPEAKERS_CHANGED: MatrixRtcLkSpeaker */
	GPtrArray               *qualities;      /* QUALITY: MatrixRtcLkQuality */
	gint64                   pong;           /* PONG; PONG_RESP last_ping_timestamp */
	gint64                   pong_ts;        /* PONG_RESP timestamp */
} MatrixRtcLkResponse;

G_GNUC_INTERNAL void matrix_rtc_lk_track_free(gpointer track);
G_GNUC_INTERNAL MatrixRtcLkLayer *matrix_rtc_lk_layer_new(guint quality, guint width, guint height, guint bitrate);
G_GNUC_INTERNAL void matrix_rtc_lk_layer_free(gpointer layer);
G_GNUC_INTERNAL void matrix_rtc_lk_participant_free(gpointer participant);
G_GNUC_INTERNAL void matrix_rtc_lk_ice_server_free(gpointer server);
G_GNUC_INTERNAL void matrix_rtc_lk_join_free(MatrixRtcLkJoin *join);
G_GNUC_INTERNAL void matrix_rtc_lk_speaker_free(gpointer speaker);
G_GNUC_INTERNAL void matrix_rtc_lk_quality_free(gpointer quality);
G_GNUC_INTERNAL MatrixRtcLkTrack *matrix_rtc_lk_track_copy(const MatrixRtcLkTrack *track);
G_GNUC_INTERNAL MatrixRtcLkParticipant *matrix_rtc_lk_participant_copy(const MatrixRtcLkParticipant *participant);

G_GNUC_INTERNAL MatrixRtcLkRequest *matrix_rtc_lk_request_new(MatrixRtcLkRequestKind kind);
G_GNUC_INTERNAL void matrix_rtc_lk_request_free(MatrixRtcLkRequest *request);
G_GNUC_INTERNAL MatrixRtcLkResponse *matrix_rtc_lk_response_new(MatrixRtcLkResponseKind kind);
G_GNUC_INTERNAL void matrix_rtc_lk_response_free(MatrixRtcLkResponse *response);

G_GNUC_INTERNAL GBytes *
matrix_rtc_lk_request_encode(
	const MatrixRtcLkRequest *request
);

G_GNUC_INTERNAL MatrixRtcLkRequest *
matrix_rtc_lk_request_decode(
	const guint8 *data,
	gsize         len,
	GError      **error
);

G_GNUC_INTERNAL GBytes *
matrix_rtc_lk_response_encode(
	const MatrixRtcLkResponse *response
);

G_GNUC_INTERNAL MatrixRtcLkResponse *
matrix_rtc_lk_response_decode(
	const guint8 *data,
	gsize         len,
	GError      **error
);

/* ── Data packets (LiveKit's data channels) ──────────────────────────── */

/* The labels of LiveKit's data channels. */
#define MATRIX_RTC_LK_RELIABLE_LABEL    "_reliable"
#define MATRIX_RTC_LK_LOSSY_LABEL       "_lossy"
/* DataPacket.Kind */
#define MATRIX_RTC_LK_DATA_RELIABLE     (0)
#define MATRIX_RTC_LK_DATA_LOSSY        (1)
/* A data channel message is refused above this, whoever sent it. */
#define MATRIX_RTC_LK_MAX_DATA          (64 * 1024)
#define MATRIX_RTC_LK_MAX_TOPIC         (128)
#define MATRIX_RTC_LK_MAX_NONCE         (64)

/* UserPacket (the fields in use). */
typedef struct
{
	GBytes    *payload;        /* never NULL once decoded */
	gchar     *topic;          /* or NULL */
	gchar     *identity;       /* participant_identity, or NULL */
	GPtrArray *destinations;   /* gchar *identities, or NULL: everybody */
	GBytes    *nonce;          /* or NULL */
} MatrixRtcLkUser;

/* DataPacket: a user packet in clear, or an encrypted one. */
typedef struct
{
	guint            kind;
	gchar           *identity;       /* the sender, as the SFU names it */
	gchar           *sid;
	GPtrArray       *destinations;   /* gchar *identities, or NULL: everybody */
	guint            sequence;
	MatrixRtcLkUser *user;           /* or NULL */
	/* EncryptedPacket: @value is an encrypted EncryptedPacketPayload */
	guint            encryption;     /* Encryption.Type */
	GBytes          *iv;
	guint            key_index;
	GBytes          *value;          /* or NULL */
} MatrixRtcLkData;

G_GNUC_INTERNAL MatrixRtcLkUser *matrix_rtc_lk_user_new(void);
G_GNUC_INTERNAL void matrix_rtc_lk_user_free(MatrixRtcLkUser *user);
G_GNUC_INTERNAL MatrixRtcLkData *matrix_rtc_lk_data_new(void);
G_GNUC_INTERNAL void matrix_rtc_lk_data_free(MatrixRtcLkData *data);

G_GNUC_INTERNAL GBytes *
matrix_rtc_lk_data_encode(
	const MatrixRtcLkData *data
);

G_GNUC_INTERNAL MatrixRtcLkData *
matrix_rtc_lk_data_decode(
	const guint8 *data,
	gsize         len,
	GError      **error
);

/* EncryptedPacketPayload: what is encrypted. */
G_GNUC_INTERNAL GBytes *
matrix_rtc_lk_payload_encode(
	const MatrixRtcLkUser *user
);

/* %NULL without an error for a payload of another kind than a user packet. */
G_GNUC_INTERNAL MatrixRtcLkUser *
matrix_rtc_lk_payload_decode(
	const guint8 *data,
	gsize         len,
	GError      **error
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRtcLkUser, matrix_rtc_lk_user_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRtcLkData, matrix_rtc_lk_data_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRtcLkRequest, matrix_rtc_lk_request_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRtcLkResponse, matrix_rtc_lk_response_free)

G_END_DECLS

#endif /* MATRIX_RTC_PROTO_PRIVATE_H */
