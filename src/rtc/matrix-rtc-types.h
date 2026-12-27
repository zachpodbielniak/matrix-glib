/* matrix-rtc-types.h - MatrixRTC enumerations, constants and library setup
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_TYPES_H
#define MATRIX_RTC_TYPES_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

/**
 * MATRIX_RTC_LEGACY_MEMBER_TYPE:
 *
 * The state event type of the legacy (Element Call "compatibility" mode)
 * per-device call membership.
 */
#define MATRIX_RTC_LEGACY_MEMBER_TYPE "org.matrix.msc3401.call.member"

/**
 * MATRIX_RTC_MEMBER_TYPE:
 *
 * The wire type of an MSC4143 `m.rtc.member` sticky event (MSC4354).
 */
#define MATRIX_RTC_MEMBER_TYPE "org.matrix.msc4143.rtc.member"

/**
 * MATRIX_RTC_MEMBER_TYPE_STABLE:
 *
 * The stable spelling of %MATRIX_RTC_MEMBER_TYPE, accepted on receipt.
 */
#define MATRIX_RTC_MEMBER_TYPE_STABLE "m.rtc.member"

/**
 * MATRIX_RTC_ENCRYPTION_KEYS_TYPE:
 *
 * The to-device type media keys travel under (both content formats).
 */
#define MATRIX_RTC_ENCRYPTION_KEYS_TYPE "io.element.call.encryption_keys"

/**
 * MATRIX_RTC_ENCRYPTION_KEY_TYPE_STABLE:
 *
 * The stable MSC4143 media key to-device type, accepted on receipt.
 */
#define MATRIX_RTC_ENCRYPTION_KEY_TYPE_STABLE "m.rtc.encryption_key"

/**
 * MATRIX_RTC_NOTIFICATION_TYPE:
 *
 * The wire type of an MSC4075 `m.rtc.notification` (ring or notify).
 */
#define MATRIX_RTC_NOTIFICATION_TYPE "org.matrix.msc4075.rtc.notification"

/**
 * MATRIX_RTC_DECLINE_TYPE:
 *
 * The wire type of an MSC4310 call decline.
 */
#define MATRIX_RTC_DECLINE_TYPE "org.matrix.msc4310.rtc.decline"

/**
 * MATRIX_RTC_APPLICATION_CALL:
 *
 * The MatrixRTC application of a voice/video call.
 */
#define MATRIX_RTC_APPLICATION_CALL "m.call"

/**
 * MATRIX_RTC_APPLICATION_GAME:
 *
 * The MatrixRTC application of a #MatrixRtcGameSession.  No MSC defines
 * one for games, so this is a namespaced name of our own.
 */
#define MATRIX_RTC_APPLICATION_GAME "com.podbielniak.game"

/**
 * MATRIX_RTC_GAME_ENCRYPTION_KEYS_TYPE:
 *
 * The to-device type the keys of a game session travel under.  Not
 * %MATRIX_RTC_ENCRYPTION_KEYS_TYPE: call clients do not look at the slot
 * a key is for, and would put a game's key in the place of the call's.
 */
#define MATRIX_RTC_GAME_ENCRYPTION_KEYS_TYPE "com.podbielniak.game.encryption_keys"

/**
 * MATRIX_RTC_GAME_INVITE_TYPE:
 *
 * The room event type of an invitation to a game session.  Its content is
 * that of an MSC4075 notification, but not its type: call clients show
 * every one of those as a call.
 */
#define MATRIX_RTC_GAME_INVITE_TYPE "com.podbielniak.game.notification"

/**
 * MATRIX_RTC_GAME_MAX_ID_LEN:
 *
 * The longest game id, game version or game session id, in bytes.
 */
#define MATRIX_RTC_GAME_MAX_ID_LEN (64)

/**
 * MATRIX_RTC_MEDIA_KEY_LEN:
 *
 * Length in bytes of the media keys this library generates (MSC4143
 * requires 32; legacy peers may send 16).
 */
#define MATRIX_RTC_MEDIA_KEY_LEN (32)

/**
 * MATRIX_RTC_KEYRING_SIZE:
 *
 * Number of key indices per participant (LiveKit's key ring; indices
 * wrap around modulo this).
 */
#define MATRIX_RTC_KEYRING_SIZE (256)

/**
 * MatrixRtcCallIntent:
 * @MATRIX_RTC_CALL_INTENT_AUDIO: a voice call (microphone only)
 * @MATRIX_RTC_CALL_INTENT_VIDEO: a video call (microphone and camera)
 *
 * The `m.call.intent` of a membership or notification.
 */
typedef enum
{
	MATRIX_RTC_CALL_INTENT_AUDIO,
	MATRIX_RTC_CALL_INTENT_VIDEO
} MatrixRtcCallIntent;

GType
matrix_rtc_call_intent_get_type(void) G_GNUC_CONST;
#define MATRIX_RTC_TYPE_CALL_INTENT (matrix_rtc_call_intent_get_type ())

/**
 * MatrixRtcMembershipKind:
 * @MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE: an
 *   `org.matrix.msc3401.call.member` state event (one per device)
 * @MATRIX_RTC_MEMBERSHIP_KIND_STICKY: an MSC4143 `m.rtc.member` sticky
 *   event (MSC4354)
 *
 * How a call membership is published.  Element Call calls the first
 * "compatibility" mode and the second "matrix_2_0".
 */
typedef enum
{
	MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE,
	MATRIX_RTC_MEMBERSHIP_KIND_STICKY
} MatrixRtcMembershipKind;

GType
matrix_rtc_membership_kind_get_type(void) G_GNUC_CONST;
#define MATRIX_RTC_TYPE_MEMBERSHIP_KIND (matrix_rtc_membership_kind_get_type ())

/**
 * MatrixRtcDeviceTrust:
 * @MATRIX_RTC_DEVICE_TRUST_ANY: any device that is not blocked
 * @MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED: devices signed by their owner's
 *   cross-signing key (MSC4153 "exclude insecure devices"), or verified
 * @MATRIX_RTC_DEVICE_TRUST_VERIFIED: only verified devices
 *
 * Which devices media keys are sent to and accepted from.
 */
typedef enum
{
	MATRIX_RTC_DEVICE_TRUST_ANY,
	MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED,
	MATRIX_RTC_DEVICE_TRUST_VERIFIED
} MatrixRtcDeviceTrust;

GType
matrix_rtc_device_trust_get_type(void) G_GNUC_CONST;
#define MATRIX_RTC_TYPE_DEVICE_TRUST (matrix_rtc_device_trust_get_type ())

/**
 * MatrixRtcMediaKind:
 * @MATRIX_RTC_MEDIA_KIND_AUDIO: an Opus audio track
 * @MATRIX_RTC_MEDIA_KIND_VIDEO: a VP8 video track
 *
 * The kind of a media track; it decides how many bytes of each frame stay
 * unencrypted (LiveKit frame encryption).
 */
typedef enum
{
	MATRIX_RTC_MEDIA_KIND_AUDIO,
	MATRIX_RTC_MEDIA_KIND_VIDEO
} MatrixRtcMediaKind;

GType
matrix_rtc_media_kind_get_type(void) G_GNUC_CONST;
#define MATRIX_RTC_TYPE_MEDIA_KIND (matrix_rtc_media_kind_get_type ())

/**
 * MatrixRtcTrackSource:
 * @MATRIX_RTC_TRACK_SOURCE_UNKNOWN: not said
 * @MATRIX_RTC_TRACK_SOURCE_CAMERA: a camera
 * @MATRIX_RTC_TRACK_SOURCE_MICROPHONE: a microphone
 * @MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE: a shared screen or window (video)
 * @MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE_AUDIO: the audio of a shared screen
 *
 * What a track carries: LiveKit's `TrackSource`, with the same values.  A
 * screen share is a video track of its own (%MATRIX_RTC_MEDIA_KIND_VIDEO,
 * encrypted like the camera), told apart from the camera only by this.
 */
typedef enum
{
	MATRIX_RTC_TRACK_SOURCE_UNKNOWN,
	MATRIX_RTC_TRACK_SOURCE_CAMERA,
	MATRIX_RTC_TRACK_SOURCE_MICROPHONE,
	MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE,
	MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE_AUDIO
} MatrixRtcTrackSource;

GType
matrix_rtc_track_source_get_type(void) G_GNUC_CONST;
#define MATRIX_RTC_TYPE_TRACK_SOURCE (matrix_rtc_track_source_get_type ())

/**
 * MATRIX_RTC_SCREEN_SHARE_MAX_WIDTH:
 *
 * The widest screen share frame sent, in pixels; larger captures are
 * scaled down (keeping their aspect ratio).
 */
#define MATRIX_RTC_SCREEN_SHARE_MAX_WIDTH (1920)

/**
 * MATRIX_RTC_SCREEN_SHARE_MAX_HEIGHT:
 *
 * The tallest screen share frame sent, in pixels.
 */
#define MATRIX_RTC_SCREEN_SHARE_MAX_HEIGHT (1080)

/**
 * MATRIX_RTC_SCREEN_SHARE_MAX_FRAMERATE:
 *
 * The most screen share frames sent per second (livekit-client's 1080p
 * screen share preset).
 */
#define MATRIX_RTC_SCREEN_SHARE_MAX_FRAMERATE (15)

/**
 * MatrixRtcCallState:
 * @MATRIX_RTC_CALL_STATE_IDLE: not joined
 * @MATRIX_RTC_CALL_STATE_CONNECTING: publishing the membership, fetching
 *   the SFU token, connecting to the SFU
 * @MATRIX_RTC_CALL_STATE_CONNECTED: in the call
 * @MATRIX_RTC_CALL_STATE_RECONNECTING: the SFU connection dropped; retrying
 * @MATRIX_RTC_CALL_STATE_ENDED: left the call
 * @MATRIX_RTC_CALL_STATE_FAILED: joining or reconnecting failed (see
 *   matrix_rtc_call_get_error())
 *
 * The lifecycle of a #MatrixRtcCall.
 */
typedef enum
{
	MATRIX_RTC_CALL_STATE_IDLE,
	MATRIX_RTC_CALL_STATE_CONNECTING,
	MATRIX_RTC_CALL_STATE_CONNECTED,
	MATRIX_RTC_CALL_STATE_RECONNECTING,
	MATRIX_RTC_CALL_STATE_ENDED,
	MATRIX_RTC_CALL_STATE_FAILED
} MatrixRtcCallState;

GType
matrix_rtc_call_state_get_type(void) G_GNUC_CONST;
#define MATRIX_RTC_TYPE_CALL_STATE (matrix_rtc_call_state_get_type ())

/**
 * MatrixRtcNotificationKind:
 * @MATRIX_RTC_NOTIFICATION_KIND_RING: ring the callee(s) (DMs)
 * @MATRIX_RTC_NOTIFICATION_KIND_NOTIFICATION: a passive "call started"
 *   notification (group rooms)
 *
 * The `notification_type` of an MSC4075 call notification.
 */
typedef enum
{
	MATRIX_RTC_NOTIFICATION_KIND_RING,
	MATRIX_RTC_NOTIFICATION_KIND_NOTIFICATION
} MatrixRtcNotificationKind;

GType
matrix_rtc_notification_kind_get_type(void) G_GNUC_CONST;
#define MATRIX_RTC_TYPE_NOTIFICATION_KIND (matrix_rtc_notification_kind_get_type ())

gboolean
matrix_rtc_init(
	GError **error
);

gchar *
matrix_rtc_hash_identity(
	const gchar *first,
	const gchar *second
);

const gchar *
matrix_rtc_call_intent_to_string(
	MatrixRtcCallIntent intent
);

G_END_DECLS

#endif /* MATRIX_RTC_TYPES_H */
