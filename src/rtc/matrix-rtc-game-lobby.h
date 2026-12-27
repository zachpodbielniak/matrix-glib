/* matrix-rtc-game-lobby.h - the open game sessions of a room
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_GAME_LOBBY_H
#define MATRIX_RTC_GAME_LOBBY_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <matrix-glib.h>

G_BEGIN_DECLS

#define MATRIX_RTC_TYPE_GAME_INFO (matrix_rtc_game_info_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcGameInfo, matrix_rtc_game_info, MATRIX_RTC, GAME_INFO, GObject)

const gchar *
matrix_rtc_game_info_get_session_id(
	MatrixRtcGameInfo *self
);

const gchar *
matrix_rtc_game_info_get_game(
	MatrixRtcGameInfo *self
);

const gchar *
matrix_rtc_game_info_get_version(
	MatrixRtcGameInfo *self
);

guint
matrix_rtc_game_info_get_max_players(
	MatrixRtcGameInfo *self
);

const gchar * const *
matrix_rtc_game_info_get_players(
	MatrixRtcGameInfo *self
);

guint
matrix_rtc_game_info_get_n_players(
	MatrixRtcGameInfo *self
);

const gchar *
matrix_rtc_game_info_get_host(
	MatrixRtcGameInfo *self
);

gboolean
matrix_rtc_game_info_is_full(
	MatrixRtcGameInfo *self
);

#define MATRIX_RTC_TYPE_GAME_LOBBY (matrix_rtc_game_lobby_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcGameLobby, matrix_rtc_game_lobby, MATRIX_RTC, GAME_LOBBY, GObject)

MatrixRtcGameLobby *
matrix_rtc_game_lobby_new(
	MatrixClient *client,
	MatrixRoom   *room,
	const gchar  *game
);

GListModel *
matrix_rtc_game_lobby_get_sessions(
	MatrixRtcGameLobby *self
);

MatrixRtcGameInfo *
matrix_rtc_game_lobby_find(
	MatrixRtcGameLobby *self,
	const gchar        *session_id
);

G_END_DECLS

#endif /* MATRIX_RTC_GAME_LOBBY_H */
