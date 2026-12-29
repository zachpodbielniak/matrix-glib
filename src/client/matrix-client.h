/* matrix-client.h - one account: the composition root of matrix-glib
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_CLIENT_H
#define MATRIX_CLIENT_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "http/matrix-http.h"
#include "core/matrix-discovery.h"
#include "auth/matrix-session.h"
#include "auth/matrix-auth-flow.h"
#include "secret/matrix-secret-store.h"
#include "store/matrix-store.h"
#include "media/matrix-media-manager.h"
#include "rooms/matrix-room.h"
#include "client/matrix-encryptor.h"
#include "client/matrix-send-queue.h"
#include "sync/matrix-sync-provider.h"
#include "sync/matrix-sync-progress.h"

G_BEGIN_DECLS

/**
 * MATRIX_CLIENT_SESSION_SECRET:
 *
 * The #MatrixSecretStore name the client keeps its session under (the
 * account is the user id).
 */
#define MATRIX_CLIENT_SESSION_SECRET "session"

/**
 * MATRIX_CLIENT_MEDIA_CACHE_SECRET:
 *
 * The #MatrixSecretStore name of the per-account media cache key.
 */
#define MATRIX_CLIENT_MEDIA_CACHE_SECRET "media-cache-key"

/**
 * MatrixPresence:
 * @MATRIX_PRESENCE_ONLINE: `online`
 * @MATRIX_PRESENCE_OFFLINE: `offline`
 * @MATRIX_PRESENCE_UNAVAILABLE: `unavailable`
 *
 * A presence state.
 */
typedef enum
{
	MATRIX_PRESENCE_ONLINE,
	MATRIX_PRESENCE_OFFLINE,
	MATRIX_PRESENCE_UNAVAILABLE
} MatrixPresence;

GType
matrix_presence_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_PRESENCE (matrix_presence_get_type ())

/**
 * MatrixRoomPreset:
 * @MATRIX_ROOM_PRESET_PRIVATE_CHAT: `private_chat`
 * @MATRIX_ROOM_PRESET_TRUSTED_PRIVATE_CHAT: `trusted_private_chat`
 * @MATRIX_ROOM_PRESET_PUBLIC_CHAT: `public_chat`
 *
 * The `preset` of `/createRoom`.
 */
typedef enum
{
	MATRIX_ROOM_PRESET_PRIVATE_CHAT,
	MATRIX_ROOM_PRESET_TRUSTED_PRIVATE_CHAT,
	MATRIX_ROOM_PRESET_PUBLIC_CHAT
} MatrixRoomPreset;

GType
matrix_room_preset_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_ROOM_PRESET (matrix_room_preset_get_type ())

#define MATRIX_TYPE_CLIENT (matrix_client_get_type ())

G_DECLARE_FINAL_TYPE(MatrixClient, matrix_client, MATRIX, CLIENT, GObject)

MatrixClient *
matrix_client_new(
	MatrixHttp        *http,
	MatrixSecretStore *secrets,
	MatrixStore       *store
);

MatrixClient *
matrix_client_new_for_homeserver(
	const gchar        *homeserver,
	MatrixSecretStore  *secrets,
	MatrixStore        *store,
	GError            **error
);

MatrixClient *
matrix_client_new_for_homeserver_with_context(
	const gchar        *homeserver,
	MatrixSecretStore  *secrets,
	MatrixStore        *store,
	GMainContext       *context,
	GError            **error
);

/* ── Components ──────────────────────────────────────────────────────── */

MatrixHttp *
matrix_client_get_http(
	MatrixClient *self
);

GMainContext *
matrix_client_get_main_context(
	MatrixClient *self
);

MatrixStore *
matrix_client_get_store(
	MatrixClient *self
);

MatrixSecretStore *
matrix_client_get_secret_store(
	MatrixClient *self
);

MatrixSendQueue *
matrix_client_get_send_queue(
	MatrixClient *self
);

MatrixMediaManager *
matrix_client_get_media_manager(
	MatrixClient *self
);

void
matrix_client_enable_media_cache_async(
	MatrixClient        *self,
	const gchar         *directory,
	guint64              max_bytes,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_enable_media_cache_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

MatrixSyncProvider *
matrix_client_get_sync_provider(
	MatrixClient *self
);

MatrixSyncProgress *
matrix_client_get_sync_progress(
	MatrixClient *self
);

MatrixSyncMode
matrix_client_get_sync_mode(
	MatrixClient *self
);

void
matrix_client_set_sync_mode(
	MatrixClient  *self,
	MatrixSyncMode mode
);

MatrixEncryptor *
matrix_client_get_encryptor(
	MatrixClient *self
);

void
matrix_client_set_encryptor(
	MatrixClient    *self,
	MatrixEncryptor *encryptor
);

gboolean
matrix_client_set_proxy(
	MatrixClient *self,
	const gchar  *proxy,
	GError      **error
);

void
matrix_client_set_request_timeout(
	MatrixClient *self,
	guint         seconds
);

MatrixServerInfo *
matrix_client_get_server_info(
	MatrixClient *self
);

void
matrix_client_set_server_info(
	MatrixClient     *self,
	MatrixServerInfo *server_info
);

/* ── Session ─────────────────────────────────────────────────────────── */

MatrixSession *
matrix_client_get_session(
	MatrixClient *self
);

gboolean
matrix_client_set_session(
	MatrixClient         *self,
	const MatrixSession  *session,
	GError              **error
);

const gchar *
matrix_client_get_user_id(
	MatrixClient *self
);

const gchar *
matrix_client_get_device_id(
	MatrixClient *self
);

void
matrix_client_login_async(
	MatrixClient        *self,
	MatrixAuthFlow      *flow,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_login_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_restore_session_async(
	MatrixClient        *self,
	const gchar         *user_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_restore_session_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_logout_async(
	MatrixClient        *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_logout_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

/* ── Sync and rooms ──────────────────────────────────────────────────── */

gboolean
matrix_client_load_from_store(
	MatrixClient  *self,
	GError       **error
);

void
matrix_client_load_from_store_async(
	MatrixClient        *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_load_from_store_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_start_sync(
	MatrixClient *self
);

void
matrix_client_stop_sync(
	MatrixClient *self
);

void
matrix_client_wake(
	MatrixClient *self
);

MatrixSyncState
matrix_client_get_sync_state(
	MatrixClient *self
);

MatrixRoom *
matrix_client_get_room(
	MatrixClient *self,
	const gchar  *room_id
);

GListModel *
matrix_client_get_rooms(
	MatrixClient *self
);

/* ── Account data, profile, presence ─────────────────────────────────── */

JsonObject *
matrix_client_get_account_data(
	MatrixClient *self,
	const gchar  *event_type
);

gchar **
matrix_client_get_direct_rooms(
	MatrixClient *self,
	const gchar  *user_id
);

gchar **
matrix_client_get_ignored_users(
	MatrixClient *self
);

gboolean
matrix_client_is_user_ignored(
	MatrixClient *self,
	const gchar  *user_id
);

JsonObject *
matrix_client_get_presence(
	MatrixClient *self,
	const gchar  *user_id
);

/**
 * MATRIX_CLIENT_PRESENCE_MAX:
 *
 * The most users whose presence a client keeps; updates about others are
 * dropped.
 */
#define MATRIX_CLIENT_PRESENCE_MAX (5000)

/**
 * MATRIX_CLIENT_STATUS_MSG_MAX:
 *
 * The most characters of a status message matrix_client_get_user_presence()
 * returns.
 */
#define MATRIX_CLIENT_STATUS_MSG_MAX (256)

gboolean
matrix_client_get_user_presence(
	MatrixClient   *self,
	const gchar    *user_id,
	MatrixPresence *presence,
	gint64         *last_active_ms,
	gboolean       *currently_active,
	gchar         **status_msg
);

void
matrix_client_set_sync_presence(
	MatrixClient   *self,
	MatrixPresence  presence
);

void
matrix_client_fetch_presence_async(
	MatrixClient        *self,
	const gchar         *user_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_fetch_presence_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_set_account_data_async(
	MatrixClient        *self,
	const gchar         *event_type,
	JsonObject          *content,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_set_account_data_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_ignore_user_async(
	MatrixClient        *self,
	const gchar         *user_id,
	gboolean             ignore,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_ignore_user_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_get_profile_async(
	MatrixClient        *self,
	const gchar         *user_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_get_profile_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	gchar        **display_name,
	gchar        **avatar_url,
	GError       **error
);

void
matrix_client_set_display_name_async(
	MatrixClient        *self,
	const gchar         *display_name,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_set_display_name_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_set_avatar_url_async(
	MatrixClient        *self,
	const gchar         *avatar_url,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_set_avatar_url_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_set_presence_async(
	MatrixClient        *self,
	MatrixPresence       presence,
	const gchar         *status_msg,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_set_presence_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

/* ── Room creation, joining and discovery ────────────────────────────── */

void
matrix_client_create_room_async(
	MatrixClient        *self,
	const gchar         *name,
	const gchar         *topic,
	MatrixRoomPreset     preset,
	gboolean             encrypted,
	const gchar * const *invite,
	gboolean             is_direct,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_client_create_room_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_create_dm_async(
	MatrixClient        *self,
	const gchar         *user_id,
	gboolean             encrypted,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_client_create_dm_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_join_room_async(
	MatrixClient        *self,
	const gchar         *room_id_or_alias,
	const gchar * const *via,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_client_join_room_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_knock_room_async(
	MatrixClient        *self,
	const gchar         *room_id_or_alias,
	const gchar         *reason,
	const gchar * const *via,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_client_knock_room_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_leave_room_async(
	MatrixClient        *self,
	const gchar         *room_id,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_leave_room_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_resolve_alias_async(
	MatrixClient        *self,
	const gchar         *alias,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_client_resolve_alias_finish(
	MatrixClient   *self,
	GAsyncResult   *result,
	gchar        ***servers,
	GError        **error
);

void
matrix_client_query_public_rooms_async(
	MatrixClient        *self,
	const gchar         *server,
	const gchar         *filter,
	guint                limit,
	const gchar         *since,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

JsonNode *
matrix_client_query_public_rooms_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

/**
 * MATRIX_CLIENT_SEARCH_MAX_ROOMS:
 *
 * The most rooms one matrix_client_search_messages_async() may name.
 */
#define MATRIX_CLIENT_SEARCH_MAX_ROOMS (100)

void
matrix_client_search_messages_async(
	MatrixClient        *self,
	const gchar         *term,
	const gchar * const *room_ids,
	guint                limit,
	const gchar         *next_batch,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

JsonNode *
matrix_client_search_messages_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_get_space_hierarchy_async(
	MatrixClient        *self,
	const gchar         *room_id,
	const gchar         *from,
	guint                limit,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

JsonNode *
matrix_client_get_space_hierarchy_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_search_user_directory_async(
	MatrixClient        *self,
	const gchar         *search_term,
	guint                limit,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

JsonNode *
matrix_client_search_user_directory_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

G_END_DECLS

#endif /* MATRIX_CLIENT_H */
