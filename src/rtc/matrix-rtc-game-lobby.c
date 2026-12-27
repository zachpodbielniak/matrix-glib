/* matrix-rtc-game-lobby.c - the open game sessions of a room
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A game session is the MatrixRTC memberships with its id: it exists while
 * somebody is in it.  The lobby follows every game membership of a room
 * (matrix_rtc_session_new_for_game_internal() without an id) and groups
 * them.  What a session says of itself is what its oldest member says.
 */

#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-private.h"
#include "util/matrix-source.h"

#include <string.h>

/* ── Info ────────────────────────────────────────────────────────────── */

/**
 * MatrixRtcGameInfo:
 *
 * One game session as its members announce it: which game, which version,
 * and who is in it.  It does not change; the lobby makes a new one.
 */
struct _MatrixRtcGameInfo
{
	GObject               parent_instance;

	gchar                *session_id;
	MatrixRtcGameDetails *details;
	GPtrArray            *players;     /* user ids, oldest first, %NULL-terminated */
};

G_DEFINE_FINAL_TYPE(MatrixRtcGameInfo, matrix_rtc_game_info, G_TYPE_OBJECT)

static void
matrix_rtc_game_info_finalize(
	GObject *object
){
	MatrixRtcGameInfo *self;

	self = MATRIX_RTC_GAME_INFO(object);
	g_free(self->session_id);
	g_clear_pointer(&self->details, matrix_rtc_game_details_free);
	g_ptr_array_unref(self->players);
	G_OBJECT_CLASS(matrix_rtc_game_info_parent_class)->finalize(object);
}

static void
matrix_rtc_game_info_class_init(
	MatrixRtcGameInfoClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_rtc_game_info_finalize;
}

static void
matrix_rtc_game_info_init(
	MatrixRtcGameInfo *self
){
	self->players = g_ptr_array_new_null_terminated(4, g_free, TRUE);
}

static MatrixRtcGameInfo *
info_new(
	const gchar                *session_id,
	const MatrixRtcGameDetails *details
){
	MatrixRtcGameInfo *self;

	self = g_object_new(MATRIX_RTC_TYPE_GAME_INFO, NULL);
	self->session_id = g_strdup(session_id);
	self->details = matrix_rtc_game_details_copy(details);
	return self;
}

/**
 * matrix_rtc_game_info_get_session_id:
 * @self: a #MatrixRtcGameInfo
 *
 * Returns: (transfer none): the session's id, unique in its room
 */
const gchar *
matrix_rtc_game_info_get_session_id(
	MatrixRtcGameInfo *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_INFO(self), NULL);
	return self->session_id;
}

/**
 * matrix_rtc_game_info_get_game:
 * @self: a #MatrixRtcGameInfo
 *
 * Returns: (transfer none): the game's id (`org.example.chess`)
 */
const gchar *
matrix_rtc_game_info_get_game(
	MatrixRtcGameInfo *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_INFO(self), NULL);
	return self->details->game;
}

/**
 * matrix_rtc_game_info_get_version:
 * @self: a #MatrixRtcGameInfo
 *
 * Returns: (transfer none): the version of the game's protocol; only
 *   players with the same one can play together
 */
const gchar *
matrix_rtc_game_info_get_version(
	MatrixRtcGameInfo *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_INFO(self), NULL);
	return self->details->version;
}

/**
 * matrix_rtc_game_info_get_max_players:
 * @self: a #MatrixRtcGameInfo
 *
 * Returns: how many can play, or 0 when there is no limit
 */
guint
matrix_rtc_game_info_get_max_players(
	MatrixRtcGameInfo *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_INFO(self), 0);
	return self->details->max_players;
}

/**
 * matrix_rtc_game_info_get_players:
 * @self: a #MatrixRtcGameInfo
 *
 * Who is in the session, the longest there first.  Somebody who plays on
 * two devices is named twice.
 *
 * Returns: (transfer none) (array zero-terminated=1): their user ids
 */
const gchar * const *
matrix_rtc_game_info_get_players(
	MatrixRtcGameInfo *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_INFO(self), NULL);
	return (const gchar * const *)self->players->pdata;
}

/**
 * matrix_rtc_game_info_get_n_players:
 * @self: a #MatrixRtcGameInfo
 *
 * Returns: how many are in the session.  0 only in an invitation to a
 *   session whose members are not known here (yet)
 */
guint
matrix_rtc_game_info_get_n_players(
	MatrixRtcGameInfo *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_INFO(self), 0);
	return self->players->len;
}

/**
 * matrix_rtc_game_info_get_host:
 * @self: a #MatrixRtcGameInfo
 *
 * Returns: (transfer none) (nullable): the user id of who is in the session
 *   the longest
 */
const gchar *
matrix_rtc_game_info_get_host(
	MatrixRtcGameInfo *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_INFO(self), NULL);
	return self->players->len > 0 ? g_ptr_array_index(self->players, 0) : NULL;
}

/**
 * matrix_rtc_game_info_is_full:
 * @self: a #MatrixRtcGameInfo
 *
 * Returns: whether nobody else can join
 */
gboolean
matrix_rtc_game_info_is_full(
	MatrixRtcGameInfo *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_INFO(self), FALSE);
	return self->details->max_players > 0 && self->players->len >= self->details->max_players;
}

/* ── Lobby ───────────────────────────────────────────────────────────── */

/**
 * MatrixRtcGameLobby:
 *
 * The game sessions of a room, and the invitations to them.  Following them
 * needs no connection to a media server: they are room state.
 */
struct _MatrixRtcGameLobby
{
	GObject           parent_instance;

	MatrixRtcSession *session;     /* follows every game session */
	gchar            *game;        /* only this one, or NULL */
	GListStore       *sessions;
};

enum
{
	SIGNAL_CHANGED,
	SIGNAL_INVITED,
	N_SIGNALS
};

static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcGameLobby, matrix_rtc_game_lobby, G_TYPE_OBJECT)

static void
matrix_rtc_game_lobby_dispose(
	GObject *object
){
	MatrixRtcGameLobby *self;

	self = MATRIX_RTC_GAME_LOBBY(object);
	if (self->session != NULL)
		g_signal_handlers_disconnect_by_data(self->session, self);
	g_clear_object(&self->session);
	G_OBJECT_CLASS(matrix_rtc_game_lobby_parent_class)->dispose(object);
}

static void
matrix_rtc_game_lobby_finalize(
	GObject *object
){
	MatrixRtcGameLobby *self;

	self = MATRIX_RTC_GAME_LOBBY(object);
	g_free(self->game);
	g_object_unref(self->sessions);
	G_OBJECT_CLASS(matrix_rtc_game_lobby_parent_class)->finalize(object);
}

static void
matrix_rtc_game_lobby_class_init(
	MatrixRtcGameLobbyClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_rtc_game_lobby_dispose;
	object_class->finalize = matrix_rtc_game_lobby_finalize;

	/**
	 * MatrixRtcGameLobby::changed:
	 * @self: the lobby
	 *
	 * Emitted after a session began or ended, or somebody joined or left
	 * one.
	 */
	signals[SIGNAL_CHANGED] = g_signal_new("changed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
		NULL, G_TYPE_NONE, 0);
	/**
	 * MatrixRtcGameLobby::invited:
	 * @self: the lobby
	 * @info: the session
	 * @sender: the user id of who invites
	 * @mentioned: whether the invitation is to us by name
	 *
	 * Emitted when somebody else invites to a game session, and the
	 * invitation is not too old to answer.
	 */
	signals[SIGNAL_INVITED] = g_signal_new("invited", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
		NULL, G_TYPE_NONE, 3, MATRIX_RTC_TYPE_GAME_INFO, G_TYPE_STRING, G_TYPE_BOOLEAN);
}

static void
matrix_rtc_game_lobby_init(
	MatrixRtcGameLobby *self
){
	self->sessions = g_list_store_new(MATRIX_RTC_TYPE_GAME_INFO);
}

/* Groups the memberships (oldest first) into sessions. */
static void
rebuild(
	MatrixRtcGameLobby *self
){
	g_autoptr(GPtrArray) found = NULL;
	g_autoptr(GHashTable) by_id = NULL;
	GListModel *memberships;
	guint i;
	guint n;

	found = g_ptr_array_new_with_free_func(g_object_unref);
	by_id = g_hash_table_new(g_str_hash, g_str_equal);
	memberships = matrix_rtc_session_get_memberships(self->session);
	n = g_list_model_get_n_items(memberships);
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) m = NULL;
		const MatrixRtcGameDetails *details;
		MatrixRtcGameInfo *info;

		m = g_list_model_get_item(memberships, i);
		details = matrix_rtc_membership_get_game_details_internal(m);
		if (details == NULL || (self->game != NULL && strcmp(details->game, self->game) != 0))
			continue;
		info = g_hash_table_lookup(by_id, matrix_rtc_membership_get_call_id(m));
		if (info == NULL)
		{
			info = info_new(matrix_rtc_membership_get_call_id(m), details);
			g_ptr_array_add(found, info);
			g_hash_table_insert(by_id, info->session_id, info);
		}
		/* somebody with another game or version is in no game with them */
		if (strcmp(details->game, info->details->game) == 0 && strcmp(details->version, info->details->version) == 0)
			g_ptr_array_add(info->players, g_strdup(matrix_rtc_membership_get_user_id(m)));
	}
	g_list_store_splice(self->sessions, 0, g_list_model_get_n_items(G_LIST_MODEL(self->sessions)), found->pdata,
	                    found->len);
}

static void
on_memberships_changed(
	MatrixRtcSession *session,
	gpointer          user_data
){
	MatrixRtcGameLobby *self;

	self = user_data;
	rebuild(self);
	g_signal_emit(self, signals[SIGNAL_CHANGED], 0);
}

static void
on_notification(
	MatrixRtcSession      *session,
	MatrixRtcNotification *notification,
	gpointer               user_data
){
	MatrixRtcGameLobby *self;
	const MatrixRtcGameDetails *details;
	g_autoptr(MatrixRtcGameInfo) info = NULL;

	self = user_data;
	details = matrix_rtc_notification_get_game_details_internal(notification);
	if (details == NULL || (self->game != NULL && strcmp(details->game, self->game) != 0))
		return;
	/* the inviter's membership may come after the invitation */
	info = matrix_rtc_game_lobby_find(self, matrix_rtc_notification_get_session_id_internal(notification));
	if (info == NULL)
		info = info_new(matrix_rtc_notification_get_session_id_internal(notification), details);
	g_signal_emit(self, signals[SIGNAL_INVITED], 0, info, matrix_rtc_notification_get_sender(notification),
	              matrix_rtc_notification_mentions_user(notification,
	                                                    matrix_client_get_user_id(matrix_rtc_session_get_client(session))));
}

/**
 * matrix_rtc_game_lobby_new:
 * @client: a logged-in #MatrixClient
 * @room: the room whose game sessions to follow
 * @game: (nullable): follow only this game's, or %NULL for every game's
 *
 * Returns: (transfer full): a new lobby, already filled from what is known
 *   of the room
 */
MatrixRtcGameLobby *
matrix_rtc_game_lobby_new(
	MatrixClient *client,
	MatrixRoom   *room,
	const gchar  *game
){
	MatrixRtcGameLobby *self;

	g_return_val_if_fail(MATRIX_IS_CLIENT(client), NULL);
	g_return_val_if_fail(MATRIX_IS_ROOM(room), NULL);
	self = g_object_new(MATRIX_RTC_TYPE_GAME_LOBBY, NULL);
	self->game = g_strdup(game);
	self->session = matrix_rtc_session_new_for_game_internal(client, room, NULL, NULL, NULL);
	g_signal_connect(self->session, "memberships-changed", G_CALLBACK(on_memberships_changed), self);
	g_signal_connect(self->session, "notification-received", G_CALLBACK(on_notification), self);
	rebuild(self);
	return self;
}

/**
 * matrix_rtc_game_lobby_get_sessions:
 * @self: a #MatrixRtcGameLobby
 *
 * Returns: (transfer none): a #GListModel of #MatrixRtcGameInfo, the oldest
 *   session first
 */
GListModel *
matrix_rtc_game_lobby_get_sessions(
	MatrixRtcGameLobby *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_GAME_LOBBY(self), NULL);
	return G_LIST_MODEL(self->sessions);
}

/**
 * matrix_rtc_game_lobby_find:
 * @self: a #MatrixRtcGameLobby
 * @session_id: a session's id
 *
 * Returns: (transfer full) (nullable): the session, or %NULL when nobody is
 *   in one of that id
 */
MatrixRtcGameInfo *
matrix_rtc_game_lobby_find(
	MatrixRtcGameLobby *self,
	const gchar        *session_id
){
	guint i;
	guint n;

	g_return_val_if_fail(MATRIX_RTC_IS_GAME_LOBBY(self), NULL);
	g_return_val_if_fail(session_id != NULL, NULL);
	n = g_list_model_get_n_items(G_LIST_MODEL(self->sessions));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcGameInfo) info = NULL;

		info = g_list_model_get_item(G_LIST_MODEL(self->sessions), i);
		if (strcmp(info->session_id, session_id) == 0)
			return g_steal_pointer(&info);
	}
	return NULL;
}
