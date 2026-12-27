/* matrix-rtc-private.h - internal helpers of the MatrixRTC library
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed.  The RTC library links the core library's *public* API
 * only (its internal helpers are hidden in the shared object), so the few
 * JSON, base64 and OpenSSL helpers it needs live here.  Like the media
 * code in the core, the RTC library keeps its own small OpenSSL wrapper
 * (AES-GCM for LiveKit frame encryption, HKDF-SHA-256, SHA-256); nothing
 * else in src/rtc calls EVP_* directly.
 */

#ifndef MATRIX_RTC_PRIVATE_H
#define MATRIX_RTC_PRIVATE_H

#include <matrix-glib.h>
#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-transport.h"
#include "rtc/matrix-rtc-membership.h"
#include "rtc/matrix-rtc-notification.h"
#include "rtc/matrix-rtc-session.h"

G_BEGIN_DECLS

/* Bounds on untrusted input. */
#define MATRIX_RTC_MAX_ID_LEN          (255)
#define MATRIX_RTC_MAX_URL_LEN         (2048)
#define MATRIX_RTC_MAX_TRANSPORTS      (16)
#define MATRIX_RTC_MAX_MEMBERSHIPS     (1024)
/* Active memberships of one user (a device each). */
#define MATRIX_RTC_MAX_USER_MEMBERSHIPS (32)
#define MATRIX_RTC_MAX_JWT_LEN         (16384)
#define MATRIX_RTC_MAX_LIFETIME_MS     (G_GINT64_CONSTANT(4) * 60 * 60 * 1000)
#define MATRIX_RTC_DEFAULT_EXPIRES_MS  (G_GINT64_CONSTANT(4) * 60 * 60 * 1000)

/* ── JSON (typed getters that never coerce) ──────────────────────────── */

G_GNUC_INTERNAL const gchar *
matrix_rtc_json_string(
	JsonObject  *object,
	const gchar *member
);

G_GNUC_INTERNAL JsonObject *
matrix_rtc_json_object(
	JsonObject  *object,
	const gchar *member
);

G_GNUC_INTERNAL JsonArray *
matrix_rtc_json_array(
	JsonObject  *object,
	const gchar *member
);

G_GNUC_INTERNAL gboolean
matrix_rtc_json_int(
	JsonObject  *object,
	const gchar *member,
	gint64      *out
);

G_GNUC_INTERNAL JsonObject *
matrix_rtc_json_copy(
	JsonObject *object
);

G_GNUC_INTERNAL JsonNode *
matrix_rtc_json_node(
	JsonObject *object
);

G_GNUC_INTERNAL gchar *
matrix_rtc_json_to_string(
	JsonObject *object
);

G_GNUC_INTERNAL JsonObject *
matrix_rtc_json_parse(
	const gchar *text,
	gssize       len,
	GError     **error
);

G_GNUC_INTERNAL void
matrix_rtc_json_wipe(
	JsonObject *object
);

G_GNUC_INTERNAL gboolean
matrix_rtc_is_bounded_string(
	const gchar *value,
	gsize        max
);

/* ── Base64 (standard alphabet, padding optional on input) ───────────── */

G_GNUC_INTERNAL guint8 *
matrix_rtc_base64_decode(
	const gchar *text,
	gsize        max_len,
	gsize       *out_len,
	GError     **error
);

G_GNUC_INTERNAL gchar *
matrix_rtc_base64_encode(
	const guint8 *data,
	gsize         len,
	gboolean      padded
);

/* ── OpenSSL wrapper ─────────────────────────────────────────────────── */

G_GNUC_INTERNAL gboolean
matrix_rtc_sha256(
	const guint8 *data,
	gsize         len,
	guint8        out[32]
);

G_GNUC_INTERNAL gboolean
matrix_rtc_hkdf_sha256(
	const guint8 *ikm,
	gsize         ikm_len,
	const guint8 *salt,
	gsize         salt_len,
	const guint8 *info,
	gsize         info_len,
	guint8       *out,
	gsize         out_len
);

G_GNUC_INTERNAL gboolean
matrix_rtc_aes_gcm_encrypt(
	const guint8 *key,
	gsize         key_len,
	const guint8 *iv,
	gsize         iv_len,
	const guint8 *aad,
	gsize         aad_len,
	const guint8 *plaintext,
	gsize         len,
	guint8       *ciphertext,
	guint8        tag[16]
);

G_GNUC_INTERNAL gboolean
matrix_rtc_aes_gcm_decrypt(
	const guint8 *key,
	gsize         key_len,
	const guint8 *iv,
	gsize         iv_len,
	const guint8 *aad,
	gsize         aad_len,
	const guint8 *ciphertext,
	gsize         len,
	const guint8  tag[16],
	guint8       *plaintext
);

/* ── Game sessions ───────────────────────────────────────────────────── */

/* What the membership of a game session says about the game. */
typedef struct
{
	gchar *game;          /* a namespaced id of the game */
	gchar *version;       /* of the game's protocol; peers must have the same */
	guint  max_players;   /* 0: no limit */
} MatrixRtcGameDetails;

G_GNUC_INTERNAL MatrixRtcGameDetails *
matrix_rtc_game_details_new(
	const gchar *game,
	const gchar *version,
	guint        max_players
);

G_GNUC_INTERNAL MatrixRtcGameDetails *
matrix_rtc_game_details_copy(
	const MatrixRtcGameDetails *details
);

G_GNUC_INTERNAL void
matrix_rtc_game_details_free(
	MatrixRtcGameDetails *details
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRtcGameDetails, matrix_rtc_game_details_free)

/* The details in @object's %MATRIX_RTC_APPLICATION_GAME member (untrusted),
 * or %NULL. */
G_GNUC_INTERNAL MatrixRtcGameDetails *
matrix_rtc_game_details_parse(
	JsonObject *object
);

G_GNUC_INTERNAL JsonObject *
matrix_rtc_game_details_to_json(
	const MatrixRtcGameDetails *details
);

/* A game id or a version: printable, without spaces, of a sane length. */
G_GNUC_INTERNAL gboolean
matrix_rtc_game_id_is_valid(
	const gchar *id
);

/* As matrix_rtc_game_id_is_valid(), and not a name of the call's slot. */
G_GNUC_INTERNAL gboolean
matrix_rtc_game_session_id_is_valid(
	const gchar *id
);

G_GNUC_INTERNAL const MatrixRtcGameDetails *
matrix_rtc_membership_get_game_details_internal(
	MatrixRtcMembership *self
);

/* The game session an invitation is to, and its game; %NULL for a call's. */
G_GNUC_INTERNAL const gchar *
matrix_rtc_notification_get_session_id_internal(
	MatrixRtcNotification *self
);

G_GNUC_INTERNAL const MatrixRtcGameDetails *
matrix_rtc_notification_get_game_details_internal(
	MatrixRtcNotification *self
);

/*
 * matrix_rtc_session_new_for_game_internal:
 * @call_id: (nullable): the id of the game session, or %NULL to follow
 *   every game session of the room (such a session cannot be joined)
 * @details: (nullable): what our membership says of the game
 */
G_GNUC_INTERNAL MatrixRtcSession *
matrix_rtc_session_new_for_game_internal(
	MatrixClient               *client,
	MatrixRoom                 *room,
	MatrixCryptoMachine        *machine,
	const gchar                *call_id,
	const MatrixRtcGameDetails *details
);

/* The session's application, call id ("" for the room's call) and slot. */
G_GNUC_INTERNAL const gchar *
matrix_rtc_session_get_application_internal(
	MatrixRtcSession *self
);

G_GNUC_INTERNAL const gchar *
matrix_rtc_session_get_call_id_internal(
	MatrixRtcSession *self
);

G_GNUC_INTERNAL const gchar *
matrix_rtc_session_get_slot_id_internal(
	MatrixRtcSession *self
);

G_GNUC_INTERNAL gboolean
matrix_rtc_session_is_game_internal(
	MatrixRtcSession *self
);

/* lk-jwt-service's identity for `/get_token`: matrix_rtc_hash_identity()
 * of three strings: user id, device id, member id. */
G_GNUC_INTERNAL gchar *
matrix_rtc_hash_member_identity_internal(
	const gchar *user_id,
	const gchar *device_id,
	const gchar *member_id
);

/* ── Misc ─────────────────────────────────────────────────────────────── */

/* Whether @user_id's current m.room.member in @room is "join" (an unknown
 * member, not loaded or never seen, is not joined). */
G_GNUC_INTERNAL gboolean
matrix_rtc_room_user_is_joined(
	MatrixRoom  *room,
	const gchar *user_id
);

/* Whether @user_id's current m.room.member is known at all. */
G_GNUC_INTERNAL gboolean
matrix_rtc_room_user_is_known(
	MatrixRoom  *room,
	const gchar *user_id
);

G_GNUC_INTERNAL gint64
matrix_rtc_now_ms(void);

G_GNUC_INTERNAL gchar *
matrix_rtc_random_hex(
	gsize bytes
);

/* A service URL: https (wss for an SFU); http (ws) only on a loopback
 * host and only when @allow_loopback (our own, configured or homeserver-
 * advertised services; never a URL taken from a room event). */
G_GNUC_INTERNAL gboolean
matrix_rtc_check_service_url(
	const gchar *url,
	gboolean     websocket,
	gboolean     allow_loopback,
	GError     **error
);

/* Whether two service URLs name the same service (trailing '/' aside). */
G_GNUC_INTERNAL gboolean
matrix_rtc_service_url_equal(
	const gchar *a,
	const gchar *b
);

/* matrix_rtc_transport_new_from_json() for a transport that came from a
 * room event (another member's membership): https/wss only, never
 * loopback. */
G_GNUC_INTERNAL MatrixRtcTransport *
matrix_rtc_transport_new_from_room_json_internal(
	JsonObject *json,
	GError    **error
);

G_END_DECLS

#endif /* MATRIX_RTC_PRIVATE_H */
