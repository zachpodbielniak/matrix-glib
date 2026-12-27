/* matrix-rtc-game-session.h - a multiplayer game's session over MatrixRTC
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_GAME_SESSION_H
#define MATRIX_RTC_GAME_SESSION_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <matrix-glib.h>
#include "rtc/matrix-rtc-call.h"

G_BEGIN_DECLS

/**
 * MATRIX_RTC_GAME_MAX_RELIABLE:
 *
 * The largest message of a reliable channel, in bytes.
 */
#define MATRIX_RTC_GAME_MAX_RELIABLE (15360)

/**
 * MATRIX_RTC_GAME_MAX_LOSSY:
 *
 * The largest message of a lossy channel, in bytes: what fits into one
 * packet with everything around it.
 */
#define MATRIX_RTC_GAME_MAX_LOSSY (1024)

/* ── Messages ────────────────────────────────────────────────────────── */

#define MATRIX_RTC_TYPE_DATA_MESSAGE (matrix_rtc_data_message_get_type ())

/**
 * MatrixRtcDataMessage:
 *
 * One message somebody sent on a #MatrixRtcDataChannel.
 */
typedef struct _MatrixRtcDataMessage MatrixRtcDataMessage;

GType
matrix_rtc_data_message_get_type(void) G_GNUC_CONST;

MatrixRtcDataMessage *
matrix_rtc_data_message_ref(
	MatrixRtcDataMessage *self
);

void
matrix_rtc_data_message_unref(
	MatrixRtcDataMessage *self
);

const gchar *
matrix_rtc_data_message_get_sender(
	MatrixRtcDataMessage *self
);

GBytes *
matrix_rtc_data_message_get_payload(
	MatrixRtcDataMessage *self
);

guint64
matrix_rtc_data_message_get_sequence(
	MatrixRtcDataMessage *self
);

gint64
matrix_rtc_data_message_get_received_time(
	MatrixRtcDataMessage *self
);

gboolean
matrix_rtc_data_message_is_reliable(
	MatrixRtcDataMessage *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRtcDataMessage, matrix_rtc_data_message_unref)

/* ── Channels ────────────────────────────────────────────────────────── */

#define MATRIX_RTC_TYPE_DATA_CHANNEL (matrix_rtc_data_channel_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcDataChannel, matrix_rtc_data_channel, MATRIX_RTC, DATA_CHANNEL, GObject)

const gchar *
matrix_rtc_data_channel_get_name(
	MatrixRtcDataChannel *self
);

gboolean
matrix_rtc_data_channel_is_reliable(
	MatrixRtcDataChannel *self
);

gboolean
matrix_rtc_data_channel_send(
	MatrixRtcDataChannel *self,
	GBytes               *payload,
	const gchar * const  *peer_ids,
	GError              **error
);

MatrixRtcDataMessage *
matrix_rtc_data_channel_pop(
	MatrixRtcDataChannel *self
);

/* ── Peers ───────────────────────────────────────────────────────────── */

#define MATRIX_RTC_TYPE_GAME_PEER (matrix_rtc_game_peer_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcGamePeer, matrix_rtc_game_peer, MATRIX_RTC, GAME_PEER, GObject)

const gchar *
matrix_rtc_game_peer_get_id(
	MatrixRtcGamePeer *self
);

const gchar *
matrix_rtc_game_peer_get_user_id(
	MatrixRtcGamePeer *self
);

const gchar *
matrix_rtc_game_peer_get_device_id(
	MatrixRtcGamePeer *self
);

gboolean
matrix_rtc_game_peer_is_local(
	MatrixRtcGamePeer *self
);

gboolean
matrix_rtc_game_peer_is_connected(
	MatrixRtcGamePeer *self
);

gint64
matrix_rtc_game_peer_get_round_trip_time(
	MatrixRtcGamePeer *self
);

gint64
matrix_rtc_game_peer_get_clock_offset(
	MatrixRtcGamePeer *self
);

gdouble
matrix_rtc_game_peer_get_loss(
	MatrixRtcGamePeer *self
);

gint
matrix_rtc_game_peer_get_quality(
	MatrixRtcGamePeer *self
);

/* ── Sessions ────────────────────────────────────────────────────────── */

#define MATRIX_RTC_TYPE_GAME_SESSION (matrix_rtc_game_session_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcGameSession, matrix_rtc_game_session, MATRIX_RTC, GAME_SESSION, GObject)

MatrixRtcGameSession *
matrix_rtc_game_session_new(
	MatrixClient        *client,
	MatrixRoom          *room,
	MatrixCryptoMachine *machine,
	const gchar         *session_id,
	const gchar         *game,
	const gchar         *version,
	guint                max_players,
	gboolean             voice,
	GError             **error
);

const gchar *
matrix_rtc_game_session_get_session_id(
	MatrixRtcGameSession *self
);

MatrixRtcCallState
matrix_rtc_game_session_get_state(
	MatrixRtcGameSession *self
);

const GError *
matrix_rtc_game_session_get_error(
	MatrixRtcGameSession *self
);

MatrixRtcCall *
matrix_rtc_game_session_get_call(
	MatrixRtcGameSession *self
);

void
matrix_rtc_game_session_join_async(
	MatrixRtcGameSession *self,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
);

gboolean
matrix_rtc_game_session_join_finish(
	MatrixRtcGameSession *self,
	GAsyncResult         *result,
	GError              **error
);

void
matrix_rtc_game_session_leave_async(
	MatrixRtcGameSession *self,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
);

gboolean
matrix_rtc_game_session_leave_finish(
	MatrixRtcGameSession *self,
	GAsyncResult         *result,
	GError              **error
);

gboolean
matrix_rtc_game_session_invite(
	MatrixRtcGameSession *self,
	const gchar * const  *user_ids,
	GError              **error
);

MatrixRtcDataChannel *
matrix_rtc_game_session_open_channel(
	MatrixRtcGameSession *self,
	const gchar          *name,
	gboolean              reliable,
	GError              **error
);

GListModel *
matrix_rtc_game_session_get_peers(
	MatrixRtcGameSession *self
);

MatrixRtcGamePeer *
matrix_rtc_game_session_find_peer(
	MatrixRtcGameSession *self,
	const gchar          *peer_id
);

MatrixRtcGamePeer *
matrix_rtc_game_session_get_host(
	MatrixRtcGameSession *self
);

gboolean
matrix_rtc_game_session_is_host(
	MatrixRtcGameSession *self
);

gint64
matrix_rtc_game_session_get_host_time(
	MatrixRtcGameSession *self
);

void
matrix_rtc_game_session_get_statistics(
	MatrixRtcGameSession *self,
	guint64              *sent,
	guint64              *received,
	guint64              *rejected,
	guint64              *undecryptable,
	guint64              *dropped
);

G_END_DECLS

#endif /* MATRIX_RTC_GAME_SESSION_H */
