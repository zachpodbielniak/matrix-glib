/* matrix-rtc-types.c - MatrixRTC enumerations, identity hashing and library setup
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-private.h"
#include "rtc/matrix-rtc-frame-element-private.h"

#include <gst/gst.h>
#include <string.h>

/* Registers an enum type once (thread-safe). */
#define DEFINE_ENUM_TYPE(func, Name, values)                                   \
GType                                                                          \
func(void)                                                                     \
{                                                                              \
	static gsize type_id;                                                      \
	if (g_once_init_enter(&type_id))                                           \
		g_once_init_leave(&type_id, g_enum_register_static(Name, values));     \
	return (GType)type_id;                                                     \
}

static const GEnumValue intent_values[] = {
	{ MATRIX_RTC_CALL_INTENT_AUDIO, "MATRIX_RTC_CALL_INTENT_AUDIO", "audio" },
	{ MATRIX_RTC_CALL_INTENT_VIDEO, "MATRIX_RTC_CALL_INTENT_VIDEO", "video" },
	{ 0, NULL, NULL }
};
static const GEnumValue kind_values[] = {
	{ MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE, "MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE", "legacy-state" },
	{ MATRIX_RTC_MEMBERSHIP_KIND_STICKY, "MATRIX_RTC_MEMBERSHIP_KIND_STICKY", "sticky" },
	{ 0, NULL, NULL }
};
static const GEnumValue trust_values[] = {
	{ MATRIX_RTC_DEVICE_TRUST_ANY, "MATRIX_RTC_DEVICE_TRUST_ANY", "any" },
	{ MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED, "MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED", "cross-signed" },
	{ MATRIX_RTC_DEVICE_TRUST_VERIFIED, "MATRIX_RTC_DEVICE_TRUST_VERIFIED", "verified" },
	{ 0, NULL, NULL }
};
static const GEnumValue media_values[] = {
	{ MATRIX_RTC_MEDIA_KIND_AUDIO, "MATRIX_RTC_MEDIA_KIND_AUDIO", "audio" },
	{ MATRIX_RTC_MEDIA_KIND_VIDEO, "MATRIX_RTC_MEDIA_KIND_VIDEO", "video" },
	{ 0, NULL, NULL }
};
static const GEnumValue source_values[] = {
	{ MATRIX_RTC_TRACK_SOURCE_UNKNOWN, "MATRIX_RTC_TRACK_SOURCE_UNKNOWN", "unknown" },
	{ MATRIX_RTC_TRACK_SOURCE_CAMERA, "MATRIX_RTC_TRACK_SOURCE_CAMERA", "camera" },
	{ MATRIX_RTC_TRACK_SOURCE_MICROPHONE, "MATRIX_RTC_TRACK_SOURCE_MICROPHONE", "microphone" },
	{ MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE, "MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE", "screen-share" },
	{ MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE_AUDIO, "MATRIX_RTC_TRACK_SOURCE_SCREEN_SHARE_AUDIO", "screen-share-audio" },
	{ 0, NULL, NULL }
};
static const GEnumValue state_values[] = {
	{ MATRIX_RTC_CALL_STATE_IDLE, "MATRIX_RTC_CALL_STATE_IDLE", "idle" },
	{ MATRIX_RTC_CALL_STATE_CONNECTING, "MATRIX_RTC_CALL_STATE_CONNECTING", "connecting" },
	{ MATRIX_RTC_CALL_STATE_CONNECTED, "MATRIX_RTC_CALL_STATE_CONNECTED", "connected" },
	{ MATRIX_RTC_CALL_STATE_RECONNECTING, "MATRIX_RTC_CALL_STATE_RECONNECTING", "reconnecting" },
	{ MATRIX_RTC_CALL_STATE_ENDED, "MATRIX_RTC_CALL_STATE_ENDED", "ended" },
	{ MATRIX_RTC_CALL_STATE_FAILED, "MATRIX_RTC_CALL_STATE_FAILED", "failed" },
	{ 0, NULL, NULL }
};
static const GEnumValue notification_values[] = {
	{ MATRIX_RTC_NOTIFICATION_KIND_RING, "MATRIX_RTC_NOTIFICATION_KIND_RING", "ring" },
	{ MATRIX_RTC_NOTIFICATION_KIND_NOTIFICATION, "MATRIX_RTC_NOTIFICATION_KIND_NOTIFICATION", "notification" },
	{ 0, NULL, NULL }
};

DEFINE_ENUM_TYPE(matrix_rtc_call_intent_get_type, "MatrixRtcCallIntent", intent_values)
DEFINE_ENUM_TYPE(matrix_rtc_membership_kind_get_type, "MatrixRtcMembershipKind", kind_values)
DEFINE_ENUM_TYPE(matrix_rtc_device_trust_get_type, "MatrixRtcDeviceTrust", trust_values)
DEFINE_ENUM_TYPE(matrix_rtc_media_kind_get_type, "MatrixRtcMediaKind", media_values)
DEFINE_ENUM_TYPE(matrix_rtc_track_source_get_type, "MatrixRtcTrackSource", source_values)
DEFINE_ENUM_TYPE(matrix_rtc_call_state_get_type, "MatrixRtcCallState", state_values)
DEFINE_ENUM_TYPE(matrix_rtc_notification_kind_get_type, "MatrixRtcNotificationKind", notification_values)

/**
 * matrix_rtc_init:
 * @error: return location for a #GError
 *
 * Initialises GStreamer (if the application has not) and registers the
 * library's elements, `matrixrtcencrypt` and `matrixrtcdecrypt` (LiveKit
 * frame encryption).  Safe to call more than once; #MatrixRtcCall calls
 * it itself.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_rtc_init(
	GError **error
){
	static gsize done;
	static gboolean ok;

	if (g_once_init_enter(&done))
	{
		GError *local_error;

		local_error = NULL;
		ok = gst_is_initialized() || gst_init_check(NULL, NULL, &local_error);
		if (ok)
			ok = matrix_rtc_frame_elements_register_internal();
		else
		{
			g_warning("MatrixRTC: GStreamer initialisation failed: %s", local_error->message);
			g_error_free(local_error);
		}
		g_once_init_leave(&done, 1);
	}
	if (!ok)
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                    "GStreamer could not be initialised");
	return ok;
}

/* Unpadded base64 of SHA-256 over the canonical JSON array of @parts. */
static gchar *
hash_strings(
	const gchar * const *parts,
	guint                n
){
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *canonical = NULL;
	JsonArray *array;
	guint8 digest[32];
	guint i;

	for (i = 0; i < n; i++)
		if (!g_utf8_validate(parts[i], -1, NULL))
			return NULL;
	array = json_array_new();
	for (i = 0; i < n; i++)
		json_array_add_string_element(array, parts[i]);
	node = json_node_new(JSON_NODE_ARRAY);
	json_node_take_array(node, array);
	canonical = matrix_canonical_json_encode(node, NULL);
	if (canonical == NULL || !matrix_rtc_sha256((const guint8 *)canonical, strlen(canonical), digest))
		return NULL;
	return matrix_rtc_base64_encode(digest, sizeof digest, FALSE);
}

gchar *
matrix_rtc_hash_member_identity_internal(
	const gchar *user_id,
	const gchar *device_id,
	const gchar *member_id
){
	const gchar *parts[3];

	parts[0] = user_id;
	parts[1] = device_id;
	parts[2] = member_id;
	return hash_strings(parts, 3);
}

/**
 * matrix_rtc_hash_identity:
 * @first: the first string (a user id, or a room id)
 * @second: the second string (a member id, or a slot id)
 *
 * The MSC4195 hashed identity: unpadded standard base64 of SHA-256 over
 * the canonical JSON array `[first, second]`.  `(user_id, member_id)`
 * yields a LiveKit participant identity, `(room_id, slot_id)` a LiveKit
 * room alias.
 *
 * Returns: (transfer full) (nullable): the hash, or %NULL if either input
 *   is not valid UTF-8
 */
gchar *
matrix_rtc_hash_identity(
	const gchar *first,
	const gchar *second
){
	const gchar *parts[2];

	g_return_val_if_fail(first != NULL, NULL);
	g_return_val_if_fail(second != NULL, NULL);
	parts[0] = first;
	parts[1] = second;
	return hash_strings(parts, 2);
}

/**
 * matrix_rtc_call_intent_to_string:
 * @intent: a #MatrixRtcCallIntent
 *
 * Returns: the `m.call.intent` value: `audio` or `video`
 */
const gchar *
matrix_rtc_call_intent_to_string(
	MatrixRtcCallIntent intent
){
	return intent == MATRIX_RTC_CALL_INTENT_VIDEO ? "video" : "audio";
}
