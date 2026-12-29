/* matrix-client.c - one account: the composition root of matrix-glib
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A MatrixClient wires one account together: the transport (MatrixHttp),
 * the session, the secret store (where the session lives), the local
 * store, the rooms, the sync provider, the send queue, the media manager
 * and the optional encryptor.  It owns its rooms; rooms, timelines, the
 * send queue and the sync provider hold weak references back, so
 * dropping the client tears everything down.
 *
 * Session lifetime: the session JSON (tokens included) is kept only in
 * the secret store, never in the local store.  When the homeserver
 * reports M_UNKNOWN_TOKEN (with soft_logout or without: not every server
 * says so for an expired token) and a refresh token exists,
 * the client stops syncing, refreshes (at the OAuth 2.0 issuer's token
 * endpoint for an OAuth session, with /refresh otherwise), saves the new
 * session and resumes; otherwise (or if the server refuses the refresh)
 * it emits MatrixClient::session-invalidated.  A refresh that gets no
 * answer refuses nothing: it is tried again until one comes.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-private.h"
#include "rooms/matrix-room-list-private.h"
#include "events/matrix-event-private.h"
#include "http/matrix-http-private.h"
#include "auth/matrix-auth-private.h"
#include "util/matrix-util-private.h"
#include "util/matrix-source.h"
#include "client/matrix-client-private.h"
#include "store/matrix-event-index-worker-private.h"
#include "store/matrix-store-writer-private.h"
#include "sync/matrix-sync-private.h"
#include "notifications/matrix-push-private.h"

#include <string.h>

/* Wait before a token refresh that got no answer is tried again:
 * doubled each time up to the maximum. */
#define REFRESH_RETRY_MS     (1000u)
#define REFRESH_RETRY_MAX_MS (60000u)

/* How long a refreshed session waits to be saved before it is used all
 * the same: a keyring that is locked or gone must not hold up the client. */
#define SAVE_WAIT_MS         (5000u)

struct _MatrixClient
{
	GObject             parent_instance;

	MatrixHttp         *http;
	MatrixSecretStore  *secrets;
	MatrixStore        *store;
	MatrixSession      *session;
	MatrixServerInfo   *server_info;
	MatrixRoomList     *rooms;
	MatrixSendQueue    *send_queue;
	MatrixSyncProvider *sync;
	MatrixSyncProgress *sync_progress;  /* shared by every provider */
	guint               sync_chunk_us;  /* budget of one processing chunk */
	MatrixMediaManager *media;
	MatrixEncryptor    *encryptor;
	MatrixSyncMode      sync_mode;
	gboolean            disposed;       /* no new provider after dispose */
	MatrixPushRules    *push_rules;     /* from m.push_rules */
	GHashTable         *ignored;        /* set of ignored user ids */
	GHashTable         *account_data;   /* type -> JsonObject* */
	GHashTable         *updates;        /* type -> GQueue of GTask: changes to account data, the first is under way */
	GHashTable         *presence;       /* user id -> JsonObject* */
	gint                sync_presence;  /* MatrixPresence sent with /sync, or -1 (the server's default) */
	gboolean            loaded;
	GPtrArray          *load_waiters;   /* GTask*: matrix_client_load_from_store_async() callers */
	gboolean            refreshing;
	gboolean            resume_sync;
	gboolean            refresh_soft_logout; /* what the server said when the token was refused */
	GCancellable       *refresh_cancel;   /* the attempt that is running, or NULL */
	guint               refresh_timer;    /* the next attempt, after one that got no answer */
	guint               refresh_failures; /* such attempts in a row */
	MatrixSession      *unsaved;          /* the refreshed session the secret store does not have yet, or NULL */
	gboolean            unsaved_in_use;   /* it is the session now; FALSE: it waits to be saved first */
	GCancellable       *save_cancel;      /* the attempt to save it that is running, or NULL */
	guint               save_timer;       /* the end of the wait, or the next attempt */
	guint               save_failures;    /* failed attempts in a row */
	gulong              token_invalid_id;
	gboolean            index_events;    /* keep the event index (off by default) */
	gboolean            index_encrypted; /* index decrypted messages too */
	GPtrArray          *index_queue;     /* index writes waiting for one transaction (matrix-event-indexer.c) */
	gboolean            disposed_index;  /* the queue was written at dispose */
	struct _MatrixIndexWorker *index_worker; /* the index's thread, made on first use */
	guint               index_flush_id;  /* the idle that writes them */
};

enum
{
	PROP_0,
	PROP_USER_ID,
	PROP_DEVICE_ID,
	PROP_SYNC_STATE,
	PROP_ENCRYPTOR,
	PROP_SYNC_MODE,
	PROP_SYNC_PROVIDER,
	N_PROPS
};

enum
{
	SIGNAL_SESSION_INVALIDATED,
	SIGNAL_SESSION_CHANGED,
	SIGNAL_SYNC_STATE_CHANGED,
	SIGNAL_ROOM_ADDED,
	SIGNAL_ROOM_REMOVED,
	SIGNAL_ACCOUNT_DATA_CHANGED,
	SIGNAL_PRESENCE_CHANGED,
	SIGNAL_IGNORED_USERS_CHANGED,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixClient, matrix_client, G_TYPE_OBJECT)

/**
 * matrix_presence_get_type:
 *
 * Registers #MatrixPresence.
 *
 * Returns: the #GType of #MatrixPresence
 */
GType
matrix_presence_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_PRESENCE_ONLINE, "MATRIX_PRESENCE_ONLINE", "online" },
		{ MATRIX_PRESENCE_OFFLINE, "MATRIX_PRESENCE_OFFLINE", "offline" },
		{ MATRIX_PRESENCE_UNAVAILABLE, "MATRIX_PRESENCE_UNAVAILABLE", "unavailable" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixPresence"), values));
	return (GType)type_id;
}

/**
 * matrix_room_preset_get_type:
 *
 * Registers #MatrixRoomPreset.
 *
 * Returns: the #GType of #MatrixRoomPreset
 */
GType
matrix_room_preset_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_ROOM_PRESET_PRIVATE_CHAT, "MATRIX_ROOM_PRESET_PRIVATE_CHAT", "private-chat" },
		{ MATRIX_ROOM_PRESET_TRUSTED_PRIVATE_CHAT, "MATRIX_ROOM_PRESET_TRUSTED_PRIVATE_CHAT", "trusted-private-chat" },
		{ MATRIX_ROOM_PRESET_PUBLIC_CHAT, "MATRIX_ROOM_PRESET_PUBLIC_CHAT", "public-chat" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixRoomPreset"), values));
	return (GType)type_id;
}

/* ── GObject ─────────────────────────────────────────────────────────── */

/* Forgets the refreshed session that is still to be saved: it is saved,
 * or replaced by another. */
static void
forget_unsaved(
	MatrixClient *self
){
	g_autoptr(GCancellable) running = g_steal_pointer(&self->save_cancel);

	g_clear_handle_id(&self->save_timer, matrix_source_remove);
	g_clear_pointer(&self->unsaved, matrix_session_free);
	self->unsaved_in_use = FALSE;
	self->save_failures = 0;
	if (running != NULL)
		g_cancellable_cancel(running);
}

/* Ends a refresh that runs or waits for its next attempt: the session it
 * was for is replaced (@refreshed: by one with a token), or we are
 * going.  What a running attempt still brings is dropped: it is not
 * about the session there is now. */
static void
abandon_refresh(
	MatrixClient *self,
	gboolean      refreshed
){
	g_autoptr(GCancellable) running = g_steal_pointer(&self->refresh_cancel);

	if (self->refresh_timer == 0 && running == NULL)
		return;
	if (self->refresh_timer != 0)
		matrix_source_remove(self->refresh_timer);
	self->refresh_timer = 0;
	if (running != NULL)
		g_cancellable_cancel(running);
	self->refreshing = FALSE;
	self->resume_sync = FALSE;
	matrix_http_end_token_refresh_internal(self->http, refreshed);
}

static void
matrix_client_dispose(
	GObject *object
){
	MatrixClient *self;
	guint i;

	self = MATRIX_CLIENT(object);
	self->disposed = TRUE;
	/* queued index writes reach the store before it can go */
	if (!self->disposed_index)
	{
		self->disposed_index = TRUE;
		matrix_client_flush_event_index(self, NULL);
		/* waits for the thread to finish what it was given */
		matrix_index_worker_free_internal(self->index_worker);
		self->index_worker = NULL;
	}
	g_clear_handle_id(&self->index_flush_id, matrix_source_remove);
	if (self->sync != NULL)
	{
		matrix_sync_provider_stop(self->sync);
		g_signal_handlers_disconnect_by_data(self->sync, self);
		g_clear_object(&self->sync);
	}
	if (self->send_queue != NULL)
	{
		matrix_send_queue_detach_internal(self->send_queue);
		g_clear_object(&self->send_queue);
	}
	forget_unsaved(self);
	if (self->http != NULL)
		abandon_refresh(self, FALSE);
	if (self->http != NULL && self->token_invalid_id != 0)
	{
		g_signal_handler_disconnect(self->http, self->token_invalid_id);
		self->token_invalid_id = 0;
	}
	if (self->rooms != NULL)
	{
		for (i = 0; i < g_list_model_get_n_items(G_LIST_MODEL(self->rooms)); i++)
		{
			g_autoptr(MatrixRoom) room = NULL;

			room = g_list_model_get_item(G_LIST_MODEL(self->rooms), i);
			matrix_room_detach_internal(room);
		}
		matrix_room_list_clear_internal(self->rooms);
	}
	g_clear_object(&self->media);
	g_clear_object(&self->encryptor);
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_client_parent_class)->dispose(object);
}

static void
matrix_client_finalize(
	GObject *object
){
	MatrixClient *self;

	self = MATRIX_CLIENT(object);
	g_clear_object(&self->http);
	g_clear_object(&self->secrets);
	g_clear_object(&self->store);
	g_clear_pointer(&self->index_queue, g_ptr_array_unref);
	g_clear_pointer(&self->session, matrix_session_free);
	g_clear_pointer(&self->server_info, matrix_server_info_unref);
	g_clear_object(&self->rooms);
	g_hash_table_unref(self->account_data);
	g_hash_table_unref(self->updates);   /* empty: a queued task holds the client */
	g_hash_table_unref(self->presence);
	g_hash_table_unref(self->ignored);
	g_clear_object(&self->push_rules);
	g_clear_object(&self->sync_progress);
	G_OBJECT_CLASS(matrix_client_parent_class)->finalize(object);
}

static void
matrix_client_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixClient *self;

	self = MATRIX_CLIENT(object);
	switch (prop_id)
	{
	case PROP_USER_ID:
		g_value_set_string(value, matrix_client_get_user_id(self));
		break;
	case PROP_DEVICE_ID:
		g_value_set_string(value, matrix_client_get_device_id(self));
		break;
	case PROP_SYNC_STATE:
		g_value_set_enum(value, matrix_client_get_sync_state(self));
		break;
	case PROP_ENCRYPTOR:
		g_value_set_object(value, self->encryptor);
		break;
	case PROP_SYNC_MODE:
		g_value_set_enum(value, self->sync_mode);
		break;
	case PROP_SYNC_PROVIDER:
		g_value_set_object(value, self->sync);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_client_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	switch (prop_id)
	{
	case PROP_ENCRYPTOR:
		matrix_client_set_encryptor(MATRIX_CLIENT(object), g_value_get_object(value));
		break;
	case PROP_SYNC_MODE:
		matrix_client_set_sync_mode(MATRIX_CLIENT(object), g_value_get_enum(value));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_client_class_init(
	MatrixClientClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_client_dispose;
	object_class->finalize = matrix_client_finalize;
	object_class->get_property = matrix_client_get_property;
	object_class->set_property = matrix_client_set_property;

	/**
	 * MatrixClient:user-id:
	 *
	 * The logged-in user, or %NULL.
	 */
	properties[PROP_USER_ID] = g_param_spec_string("user-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixClient:device-id:
	 *
	 * The session's device id, or %NULL.
	 */
	properties[PROP_DEVICE_ID] = g_param_spec_string("device-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixClient:sync-state:
	 *
	 * The sync provider's state.
	 */
	properties[PROP_SYNC_STATE] = g_param_spec_enum("sync-state", NULL, NULL, MATRIX_TYPE_SYNC_STATE,
		MATRIX_SYNC_STATE_STOPPED, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixClient:encryptor:
	 *
	 * The hook that encrypts events for encrypted rooms, or %NULL (then
	 * sending to encrypted rooms is refused).
	 */
	properties[PROP_ENCRYPTOR] = g_param_spec_object("encryptor", NULL, NULL, MATRIX_TYPE_ENCRYPTOR,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixClient:sync-mode:
	 *
	 * Which sync provider to use (see matrix_client_set_sync_mode()).
	 */
	properties[PROP_SYNC_MODE] = g_param_spec_enum("sync-mode", NULL, NULL, MATRIX_TYPE_SYNC_MODE,
		MATRIX_SYNC_MODE_AUTO, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixClient:sync-provider:
	 *
	 * The sync provider in use (a #MatrixSyncV2 or a #MatrixSlidingSync).
	 * It changes when the sync mode or the server's advertised features
	 * change; whoever connects to its signals listens to
	 * `notify::sync-provider` and reconnects.
	 */
	properties[PROP_SYNC_PROVIDER] = g_param_spec_object("sync-provider", NULL, NULL, MATRIX_TYPE_SYNC_PROVIDER,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixClient::session-invalidated:
	 * @self: the client
	 * @soft_logout: whether the server signalled a soft logout
	 *
	 * The access token is no longer valid and the server refused to
	 * refresh it (a refresh that gets no answer is tried again
	 * instead); sync has stopped.  Log in again (with the same device id after a
	 * soft logout, to keep the encryption state).
	 */
	signals[SIGNAL_SESSION_INVALIDATED] = g_signal_new("session-invalidated", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_BOOLEAN);
	/**
	 * MatrixClient::session-changed:
	 * @self: the client
	 *
	 * The session was set, refreshed or cleared.
	 */
	signals[SIGNAL_SESSION_CHANGED] = g_signal_new("session-changed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 0);
	/**
	 * MatrixClient::sync-state-changed:
	 * @self: the client
	 * @state: the new #MatrixSyncState
	 *
	 * The sync provider changed state.
	 */
	signals[SIGNAL_SYNC_STATE_CHANGED] = g_signal_new("sync-state-changed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, MATRIX_TYPE_SYNC_STATE);
	/**
	 * MatrixClient::room-added:
	 * @self: the client
	 * @room: the new room
	 *
	 * A room appeared (joined, invited, knocked, or restored).
	 */
	signals[SIGNAL_ROOM_ADDED] = g_signal_new("room-added", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, MATRIX_TYPE_ROOM);
	/**
	 * MatrixClient::room-removed:
	 * @self: the client
	 * @room: the room
	 *
	 * A room was left or forgotten and removed from the room list.
	 */
	signals[SIGNAL_ROOM_REMOVED] = g_signal_new("room-removed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, MATRIX_TYPE_ROOM);
	/**
	 * MatrixClient::account-data-changed:
	 * @self: the client
	 * @event_type: the global account data type that changed
	 *
	 * Global account data changed.
	 */
	signals[SIGNAL_ACCOUNT_DATA_CHANGED] = g_signal_new("account-data-changed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_STRING);
	/**
	 * MatrixClient::presence-changed:
	 * @self: the client
	 * @user_id: whose presence changed
	 *
	 * A presence update arrived.
	 */
	signals[SIGNAL_PRESENCE_CHANGED] = g_signal_new("presence-changed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_STRING);
	/**
	 * MatrixClient::ignored-users-changed:
	 * @self: the client
	 *
	 * `m.ignored_user_list` changed.  Events of newly ignored users have
	 * already been dropped from every loaded timeline; history of users
	 * no longer ignored comes back with back-pagination.
	 */
	signals[SIGNAL_IGNORED_USERS_CHANGED] = g_signal_new("ignored-users-changed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 0);
}

static void
matrix_client_init(
	MatrixClient *self
){
	matrix_context_capture(G_OBJECT(self));
	self->account_data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)json_object_unref);
	self->updates = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_queue_free);
	self->presence = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)json_object_unref);
	self->sync_presence = -1;
	self->ignored = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	self->rooms = matrix_room_list_new_internal();
	self->sync_progress = matrix_sync_progress_new_internal();
	self->sync_chunk_us = MATRIX_CLIENT_SYNC_CHUNK_US;
	self->push_rules = matrix_push_rules_new();
	self->sync_mode = MATRIX_SYNC_MODE_AUTO;
}

static void on_token_invalid(MatrixHttp *http, gboolean soft_logout, gpointer user_data);
static void select_sync_provider(MatrixClient *self);

static void
on_sync_state(
	GObject    *provider,
	GParamSpec *pspec,
	gpointer    user_data
){
	MatrixClient *self;

	self = MATRIX_CLIENT(user_data);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_SYNC_STATE]);
	g_signal_emit(self, signals[SIGNAL_SYNC_STATE_CHANGED], 0,
	              matrix_sync_provider_get_state(MATRIX_SYNC_PROVIDER(provider)));
}

/**
 * matrix_client_new:
 * @http: the transport to the homeserver
 * @secrets: (nullable): where the session is kept (none: sessions are
 *   not persisted)
 * @store: (nullable): the local store (none: an in-memory store)
 *
 * Creates a client for one account.
 *
 * The client runs on the main context of @http (#MatrixHttp:main-context,
 * matrix_client_get_main_context()), not on whatever context is
 * thread-default while it is created.  So do its components: the sync
 * provider, the send queue, the crypto machine and its verification
 * flows, the media manager, and @store, which is moved to that context
 * (its deferred work belongs to this client; do not share one store
 * between clients on different contexts).  A daemon may therefore build
 * a client on one thread and run it on another context, as long as that
 * context is thread-default whenever the client is called and iterated.
 *
 * Returns: (transfer full): a new #MatrixClient
 */
MatrixClient *
matrix_client_new(
	MatrixHttp        *http,
	MatrixSecretStore *secrets,
	MatrixStore       *store
){
	MatrixClient *self;

	g_return_val_if_fail(MATRIX_IS_HTTP(http), NULL);
	g_return_val_if_fail(secrets == NULL || MATRIX_IS_SECRET_STORE(secrets), NULL);
	g_return_val_if_fail(store == NULL || MATRIX_IS_STORE(store), NULL);

	self = g_object_new(MATRIX_TYPE_CLIENT, NULL);
	self->http = g_object_ref(http);
	/* The client and every component it holds run on the transport's
	 * main context, not on whatever is thread-default right now (see
	 * matrix_client_get_main_context()).  The store is moved there too:
	 * its idle work belongs to this client. */
	matrix_context_adopt(G_OBJECT(self), matrix_http_get_main_context(http));
	self->secrets = secrets != NULL ? g_object_ref(secrets) : NULL;
	self->store = store != NULL ? g_object_ref(store) : MATRIX_STORE(matrix_store_memory_new());
	matrix_context_adopt(G_OBJECT(self->store), matrix_http_get_main_context(http));
	self->send_queue = matrix_send_queue_new_internal(self);
	select_sync_provider(self);
	self->token_invalid_id = g_signal_connect(http, "token-invalid", G_CALLBACK(on_token_invalid), self);

	/* Sync responses are large; give them room (still bounded). */
	if (matrix_http_get_max_response_size(http) < 64 * 1024 * 1024)
		matrix_http_set_max_response_size(http, 64 * 1024 * 1024);
	return self;
}

/**
 * matrix_client_new_for_homeserver:
 * @homeserver: the homeserver base URL (https, or loopback http)
 * @secrets: (nullable): the secret store
 * @store: (nullable): the local store
 * @error: return location for a #GError
 *
 * Creates the transport and the client in one step.
 *
 * Returns: (transfer full) (nullable): a new #MatrixClient
 */
MatrixClient *
matrix_client_new_for_homeserver(
	const gchar       *homeserver,
	MatrixSecretStore *secrets,
	MatrixStore       *store,
	GError           **error
){
	g_autoptr(MatrixHttp) http = NULL;

	http = matrix_http_new(homeserver, TRUE, error);
	if (http == NULL)
		return NULL;
	return matrix_client_new(http, secrets, store);
}

/**
 * matrix_client_new_for_homeserver_with_context:
 * @homeserver: the homeserver base URL (https, or loopback http)
 * @secrets: (nullable): the secret store
 * @store: (nullable): the local store
 * @context: (nullable): the main context the client's requests run on,
 *   or %NULL for the one that is thread-default now
 * @error: return location for a #GError
 *
 * Like matrix_client_new_for_homeserver(), but the transport, the client
 * and its components (see matrix_client_new()) run on @context
 * (matrix_http_new_with_context()), whichever context is thread-default
 * while the client is created.  Every call that makes a
 * request must then be made with @context thread-default
 * (g_main_context_push_thread_default()); a call made with another
 * context thread-default is refused with a warning and
 * %MATRIX_ERROR_INVALID_ARGUMENT.  See #MatrixHttp:main-context.
 *
 * Returns: (transfer full) (nullable): a new #MatrixClient
 */
MatrixClient *
matrix_client_new_for_homeserver_with_context(
	const gchar       *homeserver,
	MatrixSecretStore *secrets,
	MatrixStore       *store,
	GMainContext      *context,
	GError           **error
){
	g_autoptr(MatrixHttp) http = NULL;

	http = matrix_http_new_with_context(homeserver, TRUE, context, error);
	if (http == NULL)
		return NULL;
	return matrix_client_new(http, secrets, store);
}

/* ── Components ──────────────────────────────────────────────────────── */

/**
 * matrix_client_get_http:
 * @self: a #MatrixClient
 *
 * Returns: (transfer none): the transport
 */
MatrixHttp *
matrix_client_get_http(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->http;
}

/**
 * matrix_client_get_main_context:
 * @self: a #MatrixClient
 *
 * Gets the main context the client's transport runs on
 * (matrix_http_get_main_context() of matrix_client_get_http()).  The
 * client's own timers and idles, and those of every component it builds
 * (sync provider, send queue, crypto machine, media manager, the store
 * given to matrix_client_new()), are attached to this context too.
 *
 * Returns: (transfer none): the client's main context
 */
GMainContext *
matrix_client_get_main_context(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return matrix_http_get_main_context(self->http);
}

/* The index writes waiting for one transaction (lazily made). */
GPtrArray *
matrix_client_get_index_queue_internal(
	MatrixClient   *self,
	GDestroyNotify  free_func
){
	if (self->index_queue == NULL)
		self->index_queue = g_ptr_array_new_with_free_func(free_func);
	return self->index_queue;
}

/* The index's thread for this client's store (made on first use); NULL
 * without a store. */
struct _MatrixIndexWorker *
matrix_client_get_index_worker_internal(
	MatrixClient *self
){
	if (self->index_worker == NULL && self->store != NULL && !self->disposed_index)
		self->index_worker = matrix_index_worker_new_internal(self->store);
	return self->index_worker;
}

/* The idle source that writes them, 0 when none is scheduled. */
guint *
matrix_client_get_index_flush_id_internal(
	MatrixClient *self
){
	return &self->index_flush_id;
}

/**
 * matrix_client_set_index_events:
 * @self: a #MatrixClient
 * @enabled: whether to keep the event index
 *
 * Turns the event index on or off (it is off until turned on).  While
 * on, every readable message that enters a timeline (live, restored or
 * paginated) gets a row in the store's event index, so
 * matrix_client_query_events() can search history across rooms.
 * Turning it off removes every row.
 */
void
matrix_client_set_index_events(
	MatrixClient *self,
	gboolean      enabled
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	enabled = enabled != FALSE;
	if (self->index_events == enabled)
		return;
	self->index_events = enabled;
	if (enabled || self->store == NULL)
		return;
	/* off: what waits is not written, and every row goes (on the
	 * index's thread), every room to be walked again when it is on */
	if (self->index_queue != NULL)
		g_ptr_array_set_size(self->index_queue, 0);
	matrix_client_index_purge_internal(self, NULL, FALSE);
}

/**
 * matrix_client_get_index_events:
 * @self: a #MatrixClient
 *
 * Returns: whether the event index is kept
 */
gboolean
matrix_client_get_index_events(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	return self->index_events;
}

/**
 * matrix_client_set_index_encrypted:
 * @self: a #MatrixClient
 * @enabled: whether decrypted messages may be indexed
 *
 * Whether the event index takes the plaintext of encrypted messages
 * (off until turned on).  The index lives only in the encrypted store,
 * but some users want no second copy of their plaintext at all: turning
 * this off removes every encrypted row.
 */
void
matrix_client_set_index_encrypted(
	MatrixClient *self,
	gboolean      enabled
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	enabled = enabled != FALSE;
	if (self->index_encrypted == enabled)
		return;
	self->index_encrypted = enabled;
	/* off: the rows of encrypted messages go (after what waits is
	 * written, so the purge takes it too), and every room is walked
	 * again when it is on */
	if (!enabled && self->store != NULL)
		matrix_client_index_purge_internal(self, NULL, TRUE);
}

/**
 * matrix_client_get_index_encrypted:
 * @self: a #MatrixClient
 *
 * Returns: whether decrypted messages are indexed
 */
gboolean
matrix_client_get_index_encrypted(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	return self->index_encrypted;
}

/**
 * matrix_client_get_store:
 * @self: a #MatrixClient
 *
 * Returns: (transfer none): the local store
 */
MatrixStore *
matrix_client_get_store(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->store;
}

/**
 * matrix_client_get_secret_store:
 * @self: a #MatrixClient
 *
 * Returns: (transfer none) (nullable): the secret store
 */
MatrixSecretStore *
matrix_client_get_secret_store(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->secrets;
}

/**
 * matrix_client_get_send_queue:
 * @self: a #MatrixClient
 *
 * Returns: (transfer none): the send queue
 */
MatrixSendQueue *
matrix_client_get_send_queue(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->send_queue;
}

/**
 * matrix_client_get_media_manager:
 * @self: a #MatrixClient
 *
 * The media manager, created on first use with the client's transport
 * and server info (set the server info first so the legacy-media policy
 * can see the server's versions).
 *
 * Returns: (transfer none): the media manager
 */
MatrixMediaManager *
matrix_client_get_media_manager(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	if (self->media == NULL)
		self->media = matrix_media_manager_new(self->http, self->server_info);
	return self->media;
}

/* ── Media cache key ─────────────────────────────────────────────────── */

typedef struct
{
	gchar   *directory;
	guint64  max_bytes;
	GBytes  *key;   /* wipe-on-free */
} CacheData;

static void
cache_data_free(
	gpointer data
){
	CacheData *cd;

	cd = data;
	g_free(cd->directory);
	g_clear_pointer(&cd->key, g_bytes_unref);
	g_free(cd);
}

static void
on_media_cache_set(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	if (!matrix_media_manager_set_cache_finish(MATRIX_MEDIA_MANAGER(source), result, &error))
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/*
 * Hands the key to the media manager and completes @task.  The cache
 * directory is created on a worker (#593): this runs on the client's
 * main context, which never touches the disk.
 */
static void
apply_cache_key(
	GTask *task
){
	MatrixClient *self;
	CacheData *cd;

	self = g_task_get_source_object(task);
	cd = g_task_get_task_data(task);
	matrix_media_manager_set_cache_async(matrix_client_get_media_manager(self), cd->directory, cd->key,
	                                     cd->max_bytes, g_task_get_cancellable(task), on_media_cache_set,
	                                     g_object_ref(task));
}

static void
on_cache_key_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	if (!matrix_secret_store_store_finish(MATRIX_SECRET_STORE(source), result, &error))
	{
		g_task_return_error(task, error);
		return;
	}
	apply_cache_key(task);
}

static void
on_cache_key_looked_up(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	MatrixClient *self;
	CacheData *cd;
	GError *error;
	guint8 raw[MATRIX_MEDIA_CACHE_KEY_LEN];
	GCancellable *cancellable;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	cd = g_task_get_task_data(task);
	error = NULL;
	cd->key = matrix_secret_store_lookup_finish(MATRIX_SECRET_STORE(source), result, &error);
	if (error != NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	if (cd->key != NULL && g_bytes_get_size(cd->key) == MATRIX_MEDIA_CACHE_KEY_LEN)
	{
		apply_cache_key(task);
		return;
	}

	/* First use (or a damaged entry): a fresh random key, stored first. */
	g_clear_pointer(&cd->key, g_bytes_unref);
	if (!matrix_secure_random(raw, sizeof(raw), &error))
	{
		g_task_return_error(task, error);
		return;
	}
	cd->key = matrix_secure_bytes_new(raw, sizeof(raw));
	matrix_secure_wipe(raw, sizeof(raw));
	cancellable = g_task_get_cancellable(task);
	matrix_secret_store_store_async(self->secrets, matrix_client_get_user_id(self), MATRIX_CLIENT_MEDIA_CACHE_SECRET,
	                                cd->key, cancellable, on_cache_key_stored, g_steal_pointer(&task));
}

/**
 * matrix_client_enable_media_cache_async:
 * @self: a #MatrixClient
 * @directory: where to keep the encrypted cache (created 0700)
 * @max_bytes: the cache size bound
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Turns on the media manager's encrypted on-disk cache with this
 * account's cache key, which lives in the secret store
 * (%MATRIX_CLIENT_MEDIA_CACHE_SECRET) and is generated on first use.
 * Needs a secret store and a session.
 */
void
matrix_client_enable_media_cache_async(
	MatrixClient       *self,
	const gchar        *directory,
	guint64             max_bytes,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;
	CacheData *cd;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(directory != NULL);

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_enable_media_cache_async);
	if (self->secrets == NULL || matrix_client_get_user_id(self) == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "The media cache needs a secret store and a session");
		g_object_unref(task);
		return;
	}
	cd = g_new0(CacheData, 1);
	cd->directory = g_strdup(directory);
	cd->max_bytes = max_bytes;
	g_task_set_task_data(task, cd, cache_data_free);
	matrix_secret_store_lookup_async(self->secrets, matrix_client_get_user_id(self), MATRIX_CLIENT_MEDIA_CACHE_SECRET,
	                                 cancellable, on_cache_key_looked_up, task);
}

/**
 * matrix_client_enable_media_cache_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the cache is enabled
 */
gboolean
matrix_client_enable_media_cache_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_client_get_sync_provider:
 * @self: a #MatrixClient
 *
 * The provider follows #MatrixClient:sync-mode and, in
 * %MATRIX_SYNC_MODE_AUTO, the server's advertised features; it can
 * change (#MatrixClient:sync-provider is notified).
 *
 * Returns: (transfer none): the sync provider (a #MatrixSyncV2 or a
 *   #MatrixSlidingSync)
 */
MatrixSyncProvider *
matrix_client_get_sync_provider(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->sync;
}

/**
 * matrix_client_get_sync_progress:
 * @self: a #MatrixClient
 *
 * How far the sync has come: the current stage and, during the first
 * sync of a session, rooms loaded out of rooms expected.  The object is
 * the same for the life of the client, whichever provider runs.
 *
 * Returns: (transfer none): the client's #MatrixSyncProgress
 */
MatrixSyncProgress *
matrix_client_get_sync_progress(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->sync_progress;
}

/* Whether the current mode (and the server's features) call for
 * simplified sliding sync. */
static gboolean
wants_sliding_sync(
	MatrixClient *self
){
	switch (self->sync_mode)
	{
	case MATRIX_SYNC_MODE_SLIDING:
		return TRUE;
	case MATRIX_SYNC_MODE_V2:
		return FALSE;
	case MATRIX_SYNC_MODE_AUTO:
	default:
		return self->server_info != NULL &&
		       matrix_server_info_has_feature(self->server_info, MATRIX_SLIDING_SYNC_FEATURE);
	}
}

/*
 * select_sync_provider:
 * Makes self->sync the provider the mode asks for.  A running provider
 * is stopped and its successor started, so switching is seamless for the
 * application (each provider keeps its own position in the store).
 */
static void
select_sync_provider(
	MatrixClient *self
){
	g_autoptr(MatrixSyncProvider) old = NULL;
	gboolean sliding;
	gboolean was_running;

	if (self->disposed)
		return;
	sliding = wants_sliding_sync(self);
	if (self->sync != NULL && sliding == MATRIX_IS_SLIDING_SYNC(self->sync))
		return;

	was_running = FALSE;
	if (self->sync != NULL)
	{
		MatrixSyncState state;

		state = matrix_sync_provider_get_state(self->sync);
		was_running = state != MATRIX_SYNC_STATE_STOPPED && state != MATRIX_SYNC_STATE_ERROR;
		old = g_steal_pointer(&self->sync);
		g_signal_handlers_disconnect_by_data(old, self);
		matrix_sync_provider_stop(old);
	}
	self->sync = sliding ? MATRIX_SYNC_PROVIDER(matrix_sliding_sync_new(self))
	                     : MATRIX_SYNC_PROVIDER(matrix_sync_v2_new(self));
	g_signal_connect(self->sync, "notify::state", G_CALLBACK(on_sync_state), self);
	if (old != NULL)
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_SYNC_PROVIDER]);
	if (was_running)
		matrix_sync_provider_start(self->sync);
}

/**
 * matrix_client_get_sync_mode:
 * @self: a #MatrixClient
 *
 * Returns: the #MatrixClient:sync-mode
 */
MatrixSyncMode
matrix_client_get_sync_mode(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), MATRIX_SYNC_MODE_AUTO);
	return self->sync_mode;
}

/**
 * matrix_client_set_sync_mode:
 * @self: a #MatrixClient
 * @mode: the #MatrixSyncMode
 *
 * Chooses the sync provider: %MATRIX_SYNC_MODE_AUTO (the default) uses
 * simplified sliding sync when the homeserver advertises
 * `org.matrix.simplified_msc3575` (from matrix_client_set_server_info())
 * and sync v2 otherwise.  If the provider changes while syncing, the old
 * one is stopped and the new one started.
 */
void
matrix_client_set_sync_mode(
	MatrixClient  *self,
	MatrixSyncMode mode
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(mode <= MATRIX_SYNC_MODE_V2);
	if (self->sync_mode == mode)
		return;
	self->sync_mode = mode;
	select_sync_provider(self);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_SYNC_MODE]);
}

/**
 * matrix_client_get_encryptor:
 * @self: a #MatrixClient
 *
 * Returns: (transfer none) (nullable): the encryptor, or %NULL
 */
MatrixEncryptor *
matrix_client_get_encryptor(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->encryptor;
}

/**
 * matrix_client_set_encryptor:
 * @self: a #MatrixClient
 * @encryptor: (nullable): the encryptor
 *
 * Sets the hook used for encrypted rooms.  Without one, sends to
 * encrypted rooms fail with %MATRIX_ERROR_UNTRUSTED.
 */
void
matrix_client_set_encryptor(
	MatrixClient    *self,
	MatrixEncryptor *encryptor
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(encryptor == NULL || MATRIX_IS_ENCRYPTOR(encryptor));
	if (g_set_object(&self->encryptor, encryptor))
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_ENCRYPTOR]);
}

/**
 * matrix_client_set_proxy:
 * @self: a #MatrixClient
 * @proxy: (nullable): `http://`, `https://` or `socks5://` proxy URI, or
 *   %NULL for the system default
 * @error: return location for a #GError
 *
 * Routes every request of this client through @proxy: the client's
 * #MatrixHttp is shared by sync, rooms, media, the send queue, the E2EE
 * machine and authentication flows.  For discovery before a client
 * exists, use matrix_discovery_resolve_with_http_async().  A failing
 * proxy never falls back to a direct connection (see
 * matrix_http_set_proxy()).
 *
 * Returns: %TRUE if the proxy was set
 */
gboolean
matrix_client_set_proxy(
	MatrixClient *self,
	const gchar  *proxy,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	return matrix_http_set_proxy(self->http, proxy, error);
}

/**
 * matrix_client_set_request_timeout:
 * @self: a #MatrixClient
 * @seconds: seconds an ordinary request may take (0: no limit)
 *
 * Sets the client transport's #MatrixHttp:timeout.  The sync long-poll
 * keeps its own, longer limit.
 */
void
matrix_client_set_request_timeout(
	MatrixClient *self,
	guint         seconds
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	matrix_http_set_timeout(self->http, seconds);
}

/**
 * matrix_client_get_server_info:
 * @self: a #MatrixClient
 *
 * Returns: (transfer none) (nullable): the server info, if set
 */
MatrixServerInfo *
matrix_client_get_server_info(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->server_info;
}

/**
 * matrix_client_set_server_info:
 * @self: a #MatrixClient
 * @server_info: (nullable): the result of discovery
 *
 * Records the homeserver's versions and features (from
 * matrix_discovery_resolve_async()).
 */
void
matrix_client_set_server_info(
	MatrixClient     *self,
	MatrixServerInfo *server_info
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (server_info != NULL)
		matrix_server_info_ref(server_info);
	g_clear_pointer(&self->server_info, matrix_server_info_unref);
	self->server_info = server_info;
	select_sync_provider(self);
}

/* ── Session ─────────────────────────────────────────────────────────── */

/**
 * matrix_client_get_session:
 * @self: a #MatrixClient
 *
 * Returns: (transfer none) (nullable): the session, or %NULL
 */
MatrixSession *
matrix_client_get_session(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->session;
}

/* matrix_client_set_session(); @refreshed: @session is the one that was
 * refreshed, and may still have to be saved. */
static gboolean
adopt_session(
	MatrixClient        *self,
	const MatrixSession *session,
	gboolean             refreshed,
	GError             **error
){
	if (session != NULL)
	{
		g_autofree gchar *a = NULL;
		g_autofree gchar *b = NULL;

		/* Compare without trailing slashes. */
		a = g_strdup(matrix_session_get_homeserver(session));
		b = g_strdup(matrix_http_get_homeserver(self->http));
		while (a != NULL && *a != '\0' && a[strlen(a) - 1] == '/')
			a[strlen(a) - 1] = '\0';
		while (b != NULL && *b != '\0' && b[strlen(b) - 1] == '/')
			b[strlen(b) - 1] = '\0';
		if (g_strcmp0(a, b) != 0)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "The session belongs to another homeserver");
			return FALSE;
		}
	}
	if (!refreshed)
		forget_unsaved(self);
	g_clear_pointer(&self->session, matrix_session_free);
	if (session != NULL)
		self->session = matrix_session_copy(session);
	matrix_http_set_access_token(self->http, session != NULL ? matrix_session_get_access_token(session) : NULL);
	abandon_refresh(self, session != NULL);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_USER_ID]);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_DEVICE_ID]);
	g_signal_emit(self, signals[SIGNAL_SESSION_CHANGED], 0);
	return TRUE;
}

/**
 * matrix_client_set_session:
 * @self: a #MatrixClient
 * @session: (nullable): the session (copied), or %NULL to clear
 * @error: return location for a #GError
 *
 * Uses @session for every request.  Its homeserver must be the client's
 * (%MATRIX_ERROR_INVALID_ARGUMENT otherwise).  Does not persist it.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_session(
	MatrixClient        *self,
	const MatrixSession *session,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);

	return adopt_session(self, session, FALSE, error);
}

/**
 * matrix_client_get_user_id:
 * @self: a #MatrixClient
 *
 * Returns: (nullable): the user id, or %NULL when logged out
 */
const gchar *
matrix_client_get_user_id(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->session != NULL ? matrix_session_get_user_id(self->session) : NULL;
}

/**
 * matrix_client_get_device_id:
 * @self: a #MatrixClient
 *
 * Returns: (nullable): the device id, or %NULL when logged out
 */
const gchar *
matrix_client_get_device_id(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->session != NULL ? matrix_session_get_device_id(self->session) : NULL;
}

static void
on_session_saved(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	if (!matrix_secret_store_store_finish(MATRIX_SECRET_STORE(source), result, &error))
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/* Persists the session to the secret store, completing @task. */
static void
save_session(
	MatrixClient *self,
	GTask        *task
){
	g_autoptr(GBytes) json = NULL;

	if (self->secrets == NULL || self->session == NULL)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	json = matrix_session_to_json(self->session);
	matrix_secret_store_store_async(self->secrets, matrix_session_get_user_id(self->session),
	                                MATRIX_CLIENT_SESSION_SECRET, json, g_task_get_cancellable(task),
	                                on_session_saved, task);
}

static void
on_logged_in(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSession) session = NULL;
	GTask *task;
	MatrixClient *self;
	GError *error;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	session = matrix_auth_flow_login_finish(MATRIX_AUTH_FLOW(source), result, &error);
	if (session == NULL || !matrix_client_set_session(self, session, &error))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	save_session(self, task);
}

/**
 * matrix_client_login_async:
 * @self: a #MatrixClient
 * @flow: a login flow (password, token, OAuth 2.0)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Logs in with @flow, adopts the session and saves it in the secret
 * store.
 */
void
matrix_client_login_async(
	MatrixClient       *self,
	MatrixAuthFlow     *flow,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(MATRIX_IS_AUTH_FLOW(flow));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_login_async);
	matrix_auth_flow_login_async(flow, self->http, cancellable, on_logged_in, task);
}

/**
 * matrix_client_login_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when logged in (and the session saved)
 */
gboolean
matrix_client_login_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
on_session_looked_up(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(GBytes) json = NULL;
	g_autoptr(MatrixSession) session = NULL;
	MatrixClient *self;
	GError *error;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	json = matrix_secret_store_lookup_finish(MATRIX_SECRET_STORE(source), result, &error);
	if (json == NULL)
	{
		if (error == NULL)
			error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "No stored session for this user");
		g_task_return_error(task, error);
		return;
	}
	session = matrix_session_new_from_json(json, &error);
	if (session == NULL || !matrix_client_set_session(self, session, &error))
	{
		g_task_return_error(task, error);
		return;
	}
	g_task_return_boolean(task, TRUE);
}

/**
 * matrix_client_restore_session_async:
 * @self: a #MatrixClient
 * @user_id: the account to restore
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Loads @user_id's session from the secret store and adopts it.
 */
void
matrix_client_restore_session_async(
	MatrixClient       *self,
	const gchar        *user_id,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(user_id != NULL);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_restore_session_async);
	if (self->secrets == NULL || !matrix_id_is_valid_user_id(user_id))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "No secret store, or an invalid user id");
		g_object_unref(task);
		return;
	}
	matrix_secret_store_lookup_async(self->secrets, user_id, MATRIX_CLIENT_SESSION_SECRET, cancellable,
	                                 on_session_looked_up, task);
}

/**
 * matrix_client_restore_session_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when a session was restored
 */
gboolean
matrix_client_restore_session_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
on_session_cleared(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(GError) error = NULL;

	task = G_TASK(user_data);
	if (!matrix_secret_store_clear_finish(MATRIX_SECRET_STORE(source), result, &error))
		g_debug("Could not clear the stored session: %s", error->message);
	g_task_return_boolean(task, TRUE);
}

static void
on_logged_out(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autofree gchar *user_id = NULL;
	MatrixClient *self;
	GError *error;
	GCancellable *cancellable;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	if (!matrix_auth_logout_finish(result, &error))
	{
		g_task_return_error(task, error);
		return;
	}
	user_id = g_strdup(matrix_client_get_user_id(self));
	matrix_client_set_session(self, NULL, NULL);
	if (self->secrets == NULL || user_id == NULL)
	{
		g_task_return_boolean(task, TRUE);
		return;
	}
	cancellable = g_task_get_cancellable(task);
	matrix_secret_store_clear_async(self->secrets, user_id, MATRIX_CLIENT_SESSION_SECRET, cancellable,
	                                on_session_cleared, g_steal_pointer(&task));
}

/**
 * matrix_client_logout_async:
 * @self: a #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Stops syncing, invalidates the access token on the server, then
 * forgets the session locally and in the secret store.
 */
void
matrix_client_logout_async(
	MatrixClient       *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_logout_async);
	matrix_client_stop_sync(self);
	matrix_auth_logout_async(self->http, cancellable, on_logged_out, task);
}

/**
 * matrix_client_logout_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_logout_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Soft logout and refresh ─────────────────────────────────────────── */

static void retry_refresh(MatrixClient *self);

/* The refresh ended without a session. */
static void
refresh_refused(
	MatrixClient *self,
	const GError *error
){
	g_warning("The session could not be renewed, and is over: %s", error != NULL ? error->message : "no session");
	self->refreshing = FALSE;
	matrix_http_end_token_refresh_internal(self->http, FALSE);
	g_signal_emit(self, signals[SIGNAL_SESSION_INVALIDATED], 0, self->refresh_soft_logout);
}

/* The refreshed session goes in use: the requests that waited go out with
 * the new token, and sync resumes. */
static void
use_refreshed(
	MatrixClient        *self,
	const MatrixSession *session
){
	g_autoptr(GError) error = NULL;
	gboolean resume = self->resume_sync;

	self->unsaved_in_use = self->unsaved != NULL;
	g_clear_object(&self->refresh_cancel);
	if (!adopt_session(self, session, TRUE, &error))
	{
		forget_unsaved(self);
		refresh_refused(self, error);
		return;
	}
	self->refreshing = FALSE;
	matrix_http_end_token_refresh_internal(self->http, TRUE);
	if (resume)
		matrix_client_start_sync(self);
}

typedef struct
{
	MatrixClient *client;
	GCancellable *cancel;
} SaveAttempt;

static void save_refreshed(MatrixClient *self);

static gboolean
on_save_retry(
	gpointer user_data
){
	MatrixClient *self = MATRIX_CLIENT(user_data);

	self->save_timer = 0;
	save_refreshed(self);
	return G_SOURCE_REMOVE;
}

static gboolean
on_save_overdue(
	gpointer user_data
){
	g_autoptr(MatrixClient) self = g_object_ref(MATRIX_CLIENT(user_data));
	g_autoptr(MatrixSession) session = NULL;

	self->save_timer = 0;
	g_warning("The secret store does not answer; the renewed session of %s is used before it is saved",
	          matrix_session_get_user_id(self->unsaved));
	session = matrix_session_copy(self->unsaved);
	use_refreshed(self, session);
	return G_SOURCE_REMOVE;
}

/*
 * on_refreshed_saved:
 * A failed save is tried again, less and less often, for as long as the
 * session is this one: the store still holds a refresh token that the
 * server no longer takes, and with it the next start is signed out.
 */
static void
on_refreshed_saved(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	SaveAttempt *attempt = user_data;
	g_autoptr(MatrixClient) self = attempt->client;
	g_autoptr(GCancellable) cancel = attempt->cancel;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GError) error = NULL;
	gboolean in_use;
	guint wait;

	g_free(attempt);
	matrix_secret_store_store_finish(MATRIX_SECRET_STORE(source), result, &error);
	/* forget_unsaved(): this is not about the session there is now */
	if (self->save_cancel != cancel)
		return;
	g_clear_object(&self->save_cancel);
	g_clear_handle_id(&self->save_timer, matrix_source_remove);
	in_use = self->unsaved_in_use;
	session = matrix_session_copy(self->unsaved);
	if (error != NULL)
	{
		wait = MIN(REFRESH_RETRY_MS << MIN(self->save_failures, 10), REFRESH_RETRY_MAX_MS);
		/* said until it is tried only once a minute */
		if (wait < REFRESH_RETRY_MAX_MS)
			g_warning("Could not save the renewed session of %s, trying again in %u s: %s",
			          matrix_session_get_user_id(self->unsaved), wait / 1000, error->message);
		self->save_failures++;
		self->save_timer = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), wait, on_save_retry, self);
	}
	else
	{
		if (self->save_failures > 0)
			g_message("The renewed session of %s is saved", matrix_session_get_user_id(session));
		forget_unsaved(self);
	}
	if (!in_use)
		use_refreshed(self, session);
}

/* One attempt to save the refreshed session.  The attempt holds the
 * client; the wait for the next one does not. */
static void
save_refreshed(
	MatrixClient *self
){
	g_autoptr(GBytes) json = matrix_session_to_json(self->unsaved);
	SaveAttempt *attempt = g_new0(SaveAttempt, 1);

	self->save_cancel = g_cancellable_new();
	attempt->client = g_object_ref(self);
	attempt->cancel = g_object_ref(self->save_cancel);
	matrix_secret_store_store_async(self->secrets, matrix_session_get_user_id(self->unsaved),
	                                MATRIX_CLIENT_SESSION_SECRET, json, self->save_cancel, on_refreshed_saved,
	                                attempt);
}

/*
 * refreshed_with:
 * The refreshed session (from either grant) is saved, and then used: the
 * server takes the old refresh token until the new access token is first
 * seen, so a process that ends in between has a session it can refresh.
 * Without one: @transient failures are tried again later; anything else
 * is the server's refusal, and the session is over.
 */
static void
refreshed_with(
	MatrixClient  *self,
	MatrixSession *session,
	GError        *error,
	gboolean       transient
){
	g_autoptr(GError) local_error = error;

	if (g_error_matches(local_error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
	{
		/* abandon_refresh(): another refresh may be running already */
		g_object_unref(self);
		return;
	}
	if (session == NULL)
		g_clear_object(&self->refresh_cancel);
	if (session == NULL && transient && !self->disposed && self->session != NULL)
	{
		g_debug("Token refresh got no answer, trying again: %s", local_error->message);
		retry_refresh(self);
		matrix_http_put_off_token_refresh_internal(self->http);
		g_object_unref(self);
		return;
	}
	if (self->disposed)
	{
		g_object_unref(self);
		return;
	}
	if (session == NULL)
	{
		refresh_refused(self, local_error);
		g_object_unref(self);
		return;
	}
	forget_unsaved(self);
	if (self->secrets == NULL)
		use_refreshed(self, session);
	else
	{
		self->unsaved = matrix_session_copy(session);
		/* refresh_cancel stays: a session set meanwhile ends this too */
		self->save_timer = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), SAVE_WAIT_MS, on_save_overdue, self);
		save_refreshed(self);
	}
	g_object_unref(self);
}

/* OAuth 2.0: the token endpoint answered the refresh_token grant. */
static void
on_oidc_refreshed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSession) session = NULL;
	GError *error = NULL;

	session = matrix_login_oidc_refresh_finish(MATRIX_LOGIN_OIDC(source), result, &error);
	refreshed_with(MATRIX_CLIENT(user_data), session, error, matrix_auth_failure_is_transient_internal(result));
}

/*
 * on_oidc_discovered:
 *
 * OAuth 2.0 sessions refresh at the issuer's token endpoint, never with
 * /refresh.  The refresh token goes only to the issuer the session was
 * created with: a homeserver now naming another issuer is refused (as a
 * failed refresh: the application asks the user to sign in again).  The
 * token endpoint itself is pinned in the session at login (or, for an
 * older session, held to the issuer's origin);
 * matrix_login_oidc_refresh_async() refuses any other, so metadata that
 * keeps the issuer but moves token_endpoint elsewhere fails the same way.
 */
static void
on_oidc_discovered(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixClient *self = MATRIX_CLIENT(user_data);
	MatrixLoginOidc *oidc = MATRIX_LOGIN_OIDC(source);
	GError *error = NULL;

	if (!matrix_login_oidc_discover_finish(oidc, result, &error))
	{
		refreshed_with(self, NULL, error, matrix_auth_failure_is_transient_internal(result));
		g_object_unref(oidc);
		return;
	}
	if (self->session == NULL ||
	    g_strcmp0(matrix_login_oidc_get_issuer(oidc), matrix_session_get_oidc_issuer(self->session)) != 0)
	{
		g_set_error_literal(&error, MATRIX_ERROR, MATRIX_ERROR_FAILED,
		                    "The homeserver's OAuth 2.0 issuer changed; not sending the refresh token");
		refreshed_with(self, NULL, error, FALSE);
		g_object_unref(oidc);
		return;
	}
	/* our reference on self passes on */
	matrix_login_oidc_refresh_async(oidc, self->http, self->session, self->refresh_cancel, on_oidc_refreshed, self);
	g_object_unref(oidc);
}

static void
on_refreshed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSession) session = NULL;
	GError *error = NULL;

	session = matrix_session_refresh_finish(result, &error);
	refreshed_with(MATRIX_CLIENT(user_data), session, error, matrix_auth_failure_is_transient_internal(result));
}

/* One attempt to refresh the session's access token. */
static void
start_refresh(
	MatrixClient *self
){
	self->refresh_cancel = g_cancellable_new();
	/* an OAuth 2.0 session refreshes at its issuer's token endpoint */
	if (matrix_session_get_oidc_issuer(self->session) != NULL)
	{
		/* a refresh uses neither the redirect nor the name; the client
		 * id comes from the session */
		MatrixLoginOidc *oidc = matrix_login_oidc_new("http://127.0.0.1/", "matrix-glib", NULL);

		matrix_login_oidc_discover_async(oidc, self->http, self->refresh_cancel, on_oidc_discovered,
		                                 g_object_ref(self));
		return;
	}
	matrix_session_refresh_async(self->session, self->http, self->refresh_cancel, on_refreshed, g_object_ref(self));
}

static gboolean
on_refresh_timer(
	gpointer user_data
){
	MatrixClient *self = MATRIX_CLIENT(user_data);

	self->refresh_timer = 0;
	start_refresh(self);
	return G_SOURCE_REMOVE;
}

/*
 * retry_refresh:
 * The last attempt could not reach the server (or it was failing): that
 * says nothing about the refresh token, so the session stands and the
 * refresh is tried again, less and less often.  The timer holds no
 * reference: a client dropped meanwhile goes (dispose abandons this).
 */
static void
retry_refresh(
	MatrixClient *self
){
	guint wait;

	wait = MIN(REFRESH_RETRY_MS << MIN(self->refresh_failures, 10), REFRESH_RETRY_MAX_MS);
	self->refresh_failures++;
	self->refresh_timer = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), wait, on_refresh_timer, self);
}

/*
 * on_token_invalid:
 * M_UNKNOWN_TOKEN on any request.  With a refresh token it is repaired in
 * place: whether the session is over is for the token endpoint to say,
 * not for a flag that servers leave out.  @soft_logout matters once that
 * is refused, or without a refresh token: the application then hears
 * whether it may keep the device.
 */
static void
on_token_invalid(
	MatrixHttp *http,
	gboolean    soft_logout,
	gpointer    user_data
){
	MatrixClient *self;
	gboolean was_syncing;

	self = MATRIX_CLIENT(user_data);
	if (self->refreshing)
		return;
	was_syncing = matrix_client_get_sync_state(self) != MATRIX_SYNC_STATE_STOPPED;
	matrix_client_stop_sync(self);
	if (self->session != NULL && matrix_session_get_refresh_token(self->session) != NULL)
	{
		self->refreshing = TRUE;
		self->refresh_soft_logout = soft_logout;
		self->resume_sync = was_syncing;
		/* the requests that hit the expired token wait for the new one */
		matrix_http_begin_token_refresh_internal(self->http);
		self->refresh_failures = 0;
		start_refresh(self);
		return;
	}
	g_signal_emit(self, signals[SIGNAL_SESSION_INVALIDATED], 0, soft_logout);
}

/* ── Rooms ───────────────────────────────────────────────────────────── */

/* Writes the room index ({room id: membership}) to the store. */
static gboolean
save_room_index(
	MatrixClient *self,
	GError      **error
){
	g_autoptr(JsonObject) index = NULL;
	g_autofree gchar *json = NULL;
	guint i;
	guint n;

	index = json_object_new();
	n = g_list_model_get_n_items(G_LIST_MODEL(self->rooms));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRoom) room = NULL;
		const gchar *membership;

		room = g_list_model_get_item(G_LIST_MODEL(self->rooms), i);
		membership = matrix_membership_to_string(matrix_room_get_membership(room));
		json_object_set_string_member(index, matrix_room_get_room_id(room), membership != NULL ? membership : "join");
	}
	json = matrix_json_object_to_string(index);
	return matrix_store_set_value(self->store, MATRIX_STORE_KEY_ROOMS, json, error);
}

static MatrixRoom *
add_room(
	MatrixClient *self,
	const gchar  *room_id
){
	g_autoptr(MatrixRoom) room = NULL;

	room = matrix_room_new_internal(self, room_id);
	matrix_room_list_add_internal(self->rooms, room);
	return room;   /* the list holds the reference */
}

/* A room we left or forgot leaves the event index with it. */
static void
purge_room_index(
	MatrixClient *self,
	MatrixRoom   *room
){
	if (self->store != NULL && self->index_events)
		matrix_client_index_purge_internal(self, matrix_room_get_room_id(room), FALSE);
}

void
matrix_client_room_left_internal(
	MatrixClient *self,
	MatrixRoom   *room
){
	g_autoptr(MatrixRoom) keep = NULL;
	g_autoptr(GError) error = NULL;

	if (matrix_room_list_lookup(self->rooms, matrix_room_get_room_id(room)) != room)
		return;
	keep = g_object_ref(room);
	matrix_room_list_remove_internal(self->rooms, room);
	purge_room_index(self, room);
	g_signal_emit(self, signals[SIGNAL_ROOM_REMOVED], 0, room);
	if (!save_room_index(self, &error))
		g_debug("Could not save the room index: %s", error->message);
}

/* Re-derives MatrixRoom:is-direct of every room from m.direct. */
static void
apply_direct(
	MatrixClient *self
){
	g_autoptr(GHashTable) direct = NULL;
	JsonObject *content;
	guint i;
	guint n;

	direct = g_hash_table_new(g_str_hash, g_str_equal);
	content = g_hash_table_lookup(self->account_data, "m.direct");
	if (content != NULL)
	{
		JsonObjectIter iter;
		const gchar *user_id;
		JsonNode *value;

		json_object_iter_init(&iter, content);
		while (json_object_iter_next(&iter, &user_id, &value))
		{
			JsonArray *rooms;
			guint j;

			if (!matrix_id_is_valid_user_id(user_id) || !JSON_NODE_HOLDS_ARRAY(value))
				continue;
			rooms = json_node_get_array(value);
			for (j = 0; j < json_array_get_length(rooms) && j < 10000; j++)
			{
				JsonNode *element;

				element = json_array_get_element(rooms, j);
				if (JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING &&
				    matrix_id_is_valid_room_id(json_node_get_string(element)))
					g_hash_table_add(direct, (gpointer)json_node_get_string(element));
			}
		}
	}
	n = g_list_model_get_n_items(G_LIST_MODEL(self->rooms));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRoom) room = NULL;

		room = g_list_model_get_item(G_LIST_MODEL(self->rooms), i);
		matrix_room_set_direct_internal(room, g_hash_table_contains(direct, matrix_room_get_room_id(room)));
	}
}

static gboolean
save_account_data_types(
	MatrixClient *self,
	GError      **error
){
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *json = NULL;
	JsonArray *types;
	GHashTableIter iter;
	gpointer key;

	types = json_array_new();
	g_hash_table_iter_init(&iter, self->account_data);
	while (g_hash_table_iter_next(&iter, &key, NULL))
		json_array_add_string_element(types, key);
	node = json_node_new(JSON_NODE_ARRAY);
	json_node_take_array(node, types);
	json = json_to_string(node, FALSE);
	return matrix_store_set_value(self->store, MATRIX_STORE_KEY_ACCOUNT_TYPES, json, error);
}

/* Rebuilds the ignored-user set from m.ignored_user_list; TRUE if it
 * changed. */
static gboolean
rebuild_ignored(
	MatrixClient *self
){
	g_autoptr(GHashTable) fresh = NULL;
	JsonObject *users;
	GHashTableIter iter;
	gpointer key;
	gboolean changed;

	fresh = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	users = matrix_json_get_object(g_hash_table_lookup(self->account_data, "m.ignored_user_list"), "ignored_users");
	if (users != NULL)
	{
		JsonObjectIter jiter;
		const gchar *user_id;
		JsonNode *value;

		json_object_iter_init(&jiter, users);
		while (json_object_iter_next(&jiter, &user_id, &value) && g_hash_table_size(fresh) < 10000)
			if (matrix_id_is_valid_user_id(user_id))
				g_hash_table_add(fresh, g_strdup(user_id));
	}
	changed = g_hash_table_size(fresh) != g_hash_table_size(self->ignored);
	g_hash_table_iter_init(&iter, fresh);
	while (!changed && g_hash_table_iter_next(&iter, &key, NULL))
		changed = !g_hash_table_contains(self->ignored, key);
	g_hash_table_unref(self->ignored);
	self->ignored = g_steal_pointer(&fresh);
	return changed;
}

/*
 * apply_derived_account_data:
 * Updates what the client derives from global account data: the push
 * rule set (m.push_rules) and the ignored users (m.ignored_user_list),
 * whose events are then dropped from every loaded timeline.
 */
static void
apply_derived_account_data(
	MatrixClient *self,
	const gchar  *type,
	gboolean      emit
){
	if (strcmp(type, "m.push_rules") == 0)
	{
		g_autoptr(GError) error = NULL;

		if (!matrix_push_rules_load_internal(self->push_rules,
		                                     g_hash_table_lookup(self->account_data, "m.push_rules"), &error))
			g_debug("Ignoring malformed m.push_rules: %s", error->message);
	}
	else if (strcmp(type, "m.ignored_user_list") == 0 && rebuild_ignored(self))
	{
		guint i;

		for (i = 0; i < g_list_model_get_n_items(G_LIST_MODEL(self->rooms)); i++)
		{
			g_autoptr(MatrixRoom) room = NULL;

			room = g_list_model_get_item(G_LIST_MODEL(self->rooms), i);
			matrix_timeline_drop_ignored_internal(matrix_room_get_timeline(room));
		}
		if (emit)
			g_signal_emit(self, signals[SIGNAL_IGNORED_USERS_CHANGED], 0);
	}
}

/* Applies global account data events (persisted first). */
static gboolean
process_account_data(
	MatrixClient *self,
	JsonArray    *events,
	GError      **error
){
	g_autoptr(GPtrArray) changed = NULL;
	gboolean direct_changed;
	guint i;

	changed = g_ptr_array_new_with_free_func(g_free);
	direct_changed = FALSE;
	for (i = 0; events != NULL && i < json_array_get_length(events) && i < 1000; i++)
	{
		JsonNode *element;
		JsonObject *object;
		JsonObject *content;
		const gchar *type;
		g_autofree gchar *json = NULL;

		element = json_array_get_element(events, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		object = json_node_get_object(element);
		type = matrix_json_object_get_string(object, "type");
		content = matrix_json_get_object(object, "content");
		if (type == NULL || *type == '\0' || strlen(type) > 255 || content == NULL)
			continue;
		json = matrix_json_object_to_string(content);
		if (strlen(json) > MATRIX_STORE_MAX_VALUE)
			continue;
		if (!matrix_store_set_account_data(self->store, NULL, type, json, error))
			return FALSE;
		g_hash_table_replace(self->account_data, g_strdup(type), matrix_json_object_copy(content));
		direct_changed |= strcmp(type, "m.direct") == 0;
		g_ptr_array_add(changed, g_strdup(type));
	}
	if (changed->len > 0 && !save_account_data_types(self, error))
		return FALSE;
	if (direct_changed)
		apply_direct(self);
	for (i = 0; i < changed->len; i++)
		apply_derived_account_data(self, g_ptr_array_index(changed, i), TRUE);
	for (i = 0; i < changed->len; i++)
		g_signal_emit(self, signals[SIGNAL_ACCOUNT_DATA_CHANGED], 0, g_ptr_array_index(changed, i));
	return TRUE;
}

static void
process_presence(
	MatrixClient *self,
	JsonArray    *events
){
	guint i;

	for (i = 0; events != NULL && i < json_array_get_length(events) && i < 10000; i++)
	{
		JsonNode *element;
		JsonObject *object;
		JsonObject *content;
		const gchar *sender;

		element = json_array_get_element(events, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		object = json_node_get_object(element);
		sender = matrix_json_object_get_string(object, "sender");
		content = matrix_json_get_object(object, "content");
		if (g_strcmp0(matrix_json_object_get_string(object, "type"), "m.presence") != 0 ||
		    !matrix_id_is_valid_user_id(sender) || content == NULL)
			continue;
		if (g_hash_table_size(self->presence) >= MATRIX_CLIENT_PRESENCE_MAX &&
		    !g_hash_table_contains(self->presence, sender))
			continue;
		g_hash_table_replace(self->presence, g_strdup(sender), matrix_json_object_copy(content));
		g_signal_emit(self, signals[SIGNAL_PRESENCE_CHANGED], 0, sender);
	}
}

/* Processes one of rooms.join / invite / leave / knock. */
/*
 * process_room_entry:
 * Applies one room of rooms.<section>: creates the room on first sight
 * (restoring whatever the store still holds), applies the entry, and
 * emits room-added / room-removed.  *@index_changed is set when the room
 * index (rooms or memberships) must be saved.  FALSE only when the store
 * failed.
 *
 * @prefetched: what the store holds for the rooms this batch sees first,
 * read on the store's thread before the batch (the chunked path; a room
 * it does not name is restored from nothing).  %NULL: read it here, on
 * the calling thread (the synchronous API).
 */
static gboolean
process_room_entry(
	MatrixClient    *self,
	MatrixMembership section,
	const gchar     *room_id,
	JsonObject      *entry,
	GHashTable      *prefetched,
	gboolean        *index_changed,
	GError         **error
){
	MatrixRoom *room;
	MatrixMembership before;
	gboolean added;

	room = matrix_room_list_lookup(self->rooms, room_id);
	added = room == NULL;
	if (added)
	{
		if (section == MATRIX_MEMBERSHIP_LEAVE)
			return TRUE;   /* never seen and already left: nothing to show */
		room = add_room(self, room_id);

		/* Anything the store still holds (a rejoined room) comes
		 * first; for a new room this settles the empty timeline. */
		if (prefetched == NULL)
		{
			if (!matrix_room_restore_internal(room, error))
				return FALSE;
		}
		else
		{
			MatrixStoredRoom *stored = g_hash_table_lookup(prefetched, room_id);

			if (stored == NULL)
				g_debug("Room %s appeared after its batch was read ahead: nothing restored", room_id);
			else if (!matrix_room_apply_stored_internal(room, stored, error))
				return FALSE;
		}
	}
	before = matrix_room_get_membership(room);
	if (!matrix_room_process_sync_internal(room, section, entry, error))
		return FALSE;
	if (added)
	{
		g_signal_emit(self, signals[SIGNAL_ROOM_ADDED], 0, room);
		*index_changed = TRUE;
	}
	if (before != matrix_room_get_membership(room))
		*index_changed = TRUE;
	if (section == MATRIX_MEMBERSHIP_LEAVE)
	{
		g_autoptr(MatrixRoom) keep = NULL;

		keep = g_object_ref(room);
		matrix_room_list_remove_internal(self->rooms, room);
		purge_room_index(self, room);
		g_signal_emit(self, signals[SIGNAL_ROOM_REMOVED], 0, room);
		*index_changed = TRUE;
	}
	return TRUE;
}

/*
 * RoomEntry:
 * One entry of a /sync response's rooms, in processing order.  Borrowed
 * from the response, which the caller keeps alive.
 */
typedef struct
{
	MatrixMembership section;
	const gchar     *room_id;
	JsonObject      *entry;
} RoomEntry;

/*
 * collect_room_entries:
 * The well-formed entries of rooms.join, .invite, .knock and .leave, in
 * that order (the order the batch is applied in); malformed ones are
 * skipped here.
 */
static GArray *
collect_room_entries(
	JsonObject *response
){
	static const struct
	{
		const gchar     *name;
		MatrixMembership section;
	} sections[] = {
		{ "join", MATRIX_MEMBERSHIP_JOIN },
		{ "invite", MATRIX_MEMBERSHIP_INVITE },
		{ "knock", MATRIX_MEMBERSHIP_KNOCK },
		{ "leave", MATRIX_MEMBERSHIP_LEAVE }
	};
	JsonObject *rooms;
	GArray *entries;
	guint i;

	entries = g_array_new(FALSE, FALSE, sizeof(RoomEntry));
	rooms = matrix_json_get_object(response, "rooms");
	for (i = 0; i < G_N_ELEMENTS(sections); i++)
	{
		JsonObject *list;
		JsonObjectIter iter;
		const gchar *room_id;
		JsonNode *value;

		list = matrix_json_get_object(rooms, sections[i].name);
		if (list == NULL)
			continue;
		json_object_iter_init(&iter, list);
		while (json_object_iter_next(&iter, &room_id, &value))
		{
			RoomEntry entry;

			if (!matrix_id_is_valid_room_id(room_id) || !JSON_NODE_HOLDS_OBJECT(value))
			{
				g_debug("Skipping a malformed room entry in rooms.%s", sections[i].name);
				continue;
			}
			entry.section = sections[i].section;
			entry.room_id = room_id;
			entry.entry = json_node_get_object(value);
			g_array_append_val(entries, entry);
		}
	}
	return entries;
}

/*
 * begin_batch:
 * Opens a store batch.  *@batched says whether one is open: a store
 * without batches (%MATRIX_ERROR_NOT_SUPPORTED) is written to directly.
 * FALSE only when the store failed.
 */
static gboolean
begin_batch(
	MatrixClient *self,
	gboolean     *batched,
	GError      **error
){
	GError *local_error;

	local_error = NULL;
	*batched = matrix_store_begin_batch(self->store, &local_error);
	if (*batched)
		return TRUE;
	if (g_error_matches(local_error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED))
	{
		g_clear_error(&local_error);
		return TRUE;
	}
	g_propagate_error(error, local_error);
	return FALSE;
}

/*
 * finish_batch:
 * The batch's last writes: the room index when it changed, then the
 * caller's commit values (the sync position), so the position is durable
 * exactly when everything it covers is.
 */
static gboolean
finish_batch(
	MatrixClient       *self,
	gboolean            index_changed,
	const gchar * const *commit_kv,
	GError            **error
){
	guint i;

	if (index_changed)
	{
		apply_direct(self);
		if (!save_room_index(self, error))
			return FALSE;
	}
	for (i = 0; commit_kv != NULL && commit_kv[i] != NULL && commit_kv[i + 1] != NULL; i += 2)
	{
		if (!matrix_store_set_value(self->store, commit_kv[i], commit_kv[i + 1], error))
			return FALSE;
	}
	return TRUE;
}

/*
 * apply_globals:
 * Global account data and presence: the start of every batch.
 */
static gboolean
apply_globals(
	MatrixClient *self,
	JsonObject   *response,
	GError      **error
){
	if (!process_account_data(self, matrix_json_get_array(matrix_json_get_object(response, "account_data"),
	                                                      "events"), error))
		return FALSE;
	process_presence(self, matrix_json_get_array(matrix_json_get_object(response, "presence"), "events"));
	return TRUE;
}

/*
 * matrix_client_process_sync_internal:
 * Applies a /sync response (everything but the E2EE sections, which the
 * provider emits) in one go, inside one store batch: everything is
 * persisted, or (FALSE) nothing is and the caller must not commit the
 * sync token.  The sync providers use the chunked
 * matrix_client_process_sync_async_internal() instead; this one is for
 * callers that need the batch applied before they return.
 */
gboolean
matrix_client_process_sync_internal(
	MatrixClient *self,
	JsonObject   *response,
	GError      **error
){
	g_autoptr(GArray) entries = NULL;
	gboolean index_changed;
	gboolean batched;
	guint i;

	if (!self->loaded && !matrix_client_load_from_store(self, error))
		return FALSE;
	if (!begin_batch(self, &batched, error))
		return FALSE;

	index_changed = FALSE;
	entries = collect_room_entries(response);
	if (!apply_globals(self, response, error))
		goto failed;
	for (i = 0; i < entries->len; i++)
	{
		RoomEntry *entry;

		entry = &g_array_index(entries, RoomEntry, i);
		if (!process_room_entry(self, entry->section, entry->room_id, entry->entry, NULL, &index_changed, error))
			goto failed;
		matrix_sync_progress_room_loaded_internal(self->sync_progress, entry->room_id);
	}
	if (!finish_batch(self, index_changed, NULL, error))
		goto failed;
	return !batched || matrix_store_commit_batch(self->store, error);

failed:
	if (batched)
		matrix_store_rollback_batch(self->store);
	return FALSE;
}

/* ── Chunked processing (the sync providers) ─────────────────────────── */

/*
 * ProcessData:
 * One matrix_client_process_sync_async_internal() run.  @response keeps
 * the borrowed @entries alive.  Each chunk is one store batch, opened and
 * committed inside a single main-loop dispatch, so nothing that runs
 * between chunks ever writes into (or is rolled back with) a batch.
 */
typedef struct
{
	JsonObject *response;
	GArray     *entries;      /* RoomEntry */
	guint       next;
	gboolean    globals_done;
	gboolean    index_changed;
	gchar     **commit_kv;
	GHashTable *prefetched;   /* room_id -> MatrixStoredRoom*: rooms seen first */
	GSource    *source;
	gint64      busy_us;      /* time spent in chunks, for the debug line */
	guint       chunks;
} ProcessData;

static void
process_data_free(
	gpointer user_data
){
	ProcessData *data;

	data = user_data;
	if (data->source != NULL)
	{
		g_source_destroy(data->source);
		g_source_unref(data->source);
	}
	g_array_unref(data->entries);
	g_clear_pointer(&data->prefetched, g_hash_table_unref);
	json_object_unref(data->response);
	g_strfreev(data->commit_kv);
	g_free(data);
}

static void
on_sync_flushed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	GError *error = NULL;

	if (!matrix_store_flush_finish(MATRIX_STORE(source), result, &error))
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/*
 * process_chunk:
 * Applies rooms for about the chunk budget (MATRIX_CLIENT_SYNC_CHUNK_US
 * unless a test changed it; at least one room), in
 * one store batch, then yields to the main loop.  The last chunk also
 * saves the room index and the caller's commit values, in the same batch.
 */
static gboolean
process_chunk(
	gpointer user_data
){
	GTask *task;
	MatrixClient *self;
	ProcessData *data;
	GError *error;
	gint64 started;
	gboolean batched;
	gboolean done;

	task = G_TASK(user_data);
	self = MATRIX_CLIENT(g_task_get_source_object(task));
	data = g_task_get_task_data(task);
	error = NULL;
	if (g_task_return_error_if_cancelled(task))
	{
		g_clear_pointer(&data->source, g_source_unref);
		return G_SOURCE_REMOVE;
	}

	started = g_get_monotonic_time();
	if (!begin_batch(self, &batched, &error))
		goto failed_unbatched;
	if (!data->globals_done)
	{
		data->globals_done = TRUE;
		if (!apply_globals(self, data->response, &error))
			goto failed;
	}
	while (data->next < data->entries->len)
	{
		RoomEntry *entry;

		entry = &g_array_index(data->entries, RoomEntry, data->next++);
		if (!process_room_entry(self, entry->section, entry->room_id, entry->entry, data->prefetched,
		                        &data->index_changed, &error))
			goto failed;
		matrix_sync_progress_room_loaded_internal(self->sync_progress, entry->room_id);
		if (g_get_monotonic_time() - started >= (gint64)self->sync_chunk_us)
			break;
	}
	done = data->next >= data->entries->len;
	if (done && !finish_batch(self, data->index_changed, (const gchar * const *)data->commit_kv, &error))
		goto failed;
	if (batched && !matrix_store_commit_batch(self->store, &error))
		goto failed_unbatched;   /* the commit rolled the batch back */
	data->busy_us += g_get_monotonic_time() - started;
	data->chunks++;
	if (!done)
		return G_SOURCE_CONTINUE;

	g_debug("sync batch applied: %u rooms in %u chunks, %.1f ms on the main loop", data->entries->len,
	        data->chunks, data->busy_us / 1000.0);
	g_clear_pointer(&data->source, g_source_unref);
	/* done when it is on disk: the provider's next request acknowledges
	 * this batch (to-device messages are then gone from the server), so
	 * the keys it brought must be stored first.  The store writes on its
	 * own thread; this waits without blocking the main loop. */
	matrix_store_flush_async(self->store, g_task_get_cancellable(task), on_sync_flushed, g_object_ref(task));
	return G_SOURCE_REMOVE;

failed:
	if (batched)
		matrix_store_rollback_batch(self->store);
failed_unbatched:
	g_clear_pointer(&data->source, g_source_unref);
	g_task_return_error(task, error);
	return G_SOURCE_REMOVE;
}

/* Applies the response in chunks from idles (the store is loaded and
 * the rooms it sees first are read). */
static void
start_chunks(
	GTask *task
){
	ProcessData *data = g_task_get_task_data(task);

	/* Below the redraw priority, so the UI paints between chunks. */
	data->source = g_idle_source_new();
	g_source_set_priority(data->source, G_PRIORITY_DEFAULT_IDLE);
	g_source_set_callback(data->source, process_chunk, g_object_ref(task), g_object_unref);
	g_source_attach(data->source, g_task_get_context(task));
}

/* The job: what the store holds for each room id in @data (a GStrv). */
static gpointer
read_new_rooms(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	gchar **room_ids = data;
	GHashTable *rooms;
	guint i;

	rooms = g_hash_table_new_full(g_str_hash, g_str_equal, g_free,
	                              (GDestroyNotify)matrix_stored_room_free_internal);
	for (i = 0; room_ids[i] != NULL; i++)
	{
		MatrixStoredRoom *stored;

		if (g_cancellable_set_error_if_cancelled(cancellable, error))
		{
			g_hash_table_unref(rooms);
			return NULL;
		}
		/* a summary that cannot be read fails the batch, as the
		 * synchronous restore did: the provider retries it */
		stored = matrix_room_read_stored_internal(handle, room_ids[i], error);
		if (stored == NULL)
		{
			g_hash_table_unref(rooms);
			return NULL;
		}
		g_hash_table_replace(rooms, g_strdup(room_ids[i]), stored);
	}
	return rooms;
}

static void
on_new_rooms_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	ProcessData *data = g_task_get_task_data(task);
	GError *error = NULL;

	data->prefetched = matrix_store_run_finish_internal(MATRIX_STORE(source), result, &error);
	if (data->prefetched == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	if (g_task_return_error_if_cancelled(task))
		return;
	start_chunks(task);
}

/*
 * read_new_rooms_then_chunks:
 * A room a batch creates is restored from whatever the store still holds
 * for it (a rejoined room).  That read happens here, for every room the
 * batch sees first, on the store's thread: never on the client's
 * context.  Then the chunks run.
 */
static void
read_new_rooms_then_chunks(
	GTask *task
){
	MatrixClient *self = MATRIX_CLIENT(g_task_get_source_object(task));
	ProcessData *data = g_task_get_task_data(task);
	g_autoptr(GPtrArray) room_ids = NULL;
	g_autoptr(GHashTable) seen = NULL;
	guint i;

	room_ids = g_ptr_array_new_with_free_func(g_free);
	seen = g_hash_table_new(g_str_hash, g_str_equal);
	for (i = 0; i < data->entries->len; i++)
	{
		RoomEntry *entry = &g_array_index(data->entries, RoomEntry, i);

		if (entry->section == MATRIX_MEMBERSHIP_LEAVE ||
		    matrix_room_list_lookup(self->rooms, entry->room_id) != NULL ||
		    !g_hash_table_add(seen, (gpointer)entry->room_id))
			continue;
		g_ptr_array_add(room_ids, g_strdup(entry->room_id));
	}
	if (room_ids->len == 0)
	{
		data->prefetched = g_hash_table_new_full(g_str_hash, g_str_equal, g_free,
		                                         (GDestroyNotify)matrix_stored_room_free_internal);
		start_chunks(task);
		return;
	}
	g_ptr_array_add(room_ids, NULL);
	matrix_store_run_async_internal(self->store, read_new_rooms, g_ptr_array_steal(room_ids, NULL),
	                                (GDestroyNotify)g_strfreev, (GDestroyNotify)g_hash_table_unref,
	                                g_task_get_cancellable(task), on_new_rooms_read, g_object_ref(task));
}

static void
on_loaded_for_sync(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	GError *error = NULL;

	if (!matrix_client_load_from_store_finish(MATRIX_CLIENT(source), result, &error))
	{
		g_task_return_error(task, error);
		return;
	}
	if (g_task_return_error_if_cancelled(task))
		return;
	read_new_rooms_then_chunks(task);
}

/*
 * matrix_client_process_sync_async_internal:
 * Applies a /sync response (everything but the E2EE sections) in chunks
 * that yield to the main loop between them, so a first sync with
 * thousands of events never freezes the application.  Every chunk is one
 * store batch; the last one also writes @commit_kv (a NULL-terminated
 * list of key, value pairs for matrix_store_set_value(): the sync
 * position), so the position becomes durable in the same commit as the
 * last of the data it covers.  A chunk that fails is rolled back and the
 * run fails: the position is never written, and the provider retries the
 * batch (applying a room again is harmless).  @cancellable stops the run
 * before its next chunk.  Each applied room is counted in the client's
 * #MatrixSyncProgress.
 */
void
matrix_client_process_sync_async_internal(
	MatrixClient        *self,
	JsonObject          *response,
	const gchar * const *commit_kv,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(GTask) task = NULL;
	ProcessData *data;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(response != NULL);

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_process_sync_async_internal);
	data = g_new0(ProcessData, 1);
	data->response = json_object_ref(response);
	data->entries = collect_room_entries(response);
	data->commit_kv = g_strdupv((gchar **)commit_kv);
	g_task_set_task_data(task, data, process_data_free);
	if (!self->loaded)
	{
		/* what the store holds comes first (read on its thread) */
		matrix_client_load_from_store_async(self, cancellable, on_loaded_for_sync, g_steal_pointer(&task));
		return;
	}
	read_new_rooms_then_chunks(task);
}

/*
 * matrix_client_set_sync_chunk_us_internal:
 * How long one chunk may apply rooms before it commits and yields (µs);
 * 0 applies one room per chunk.  For tests, so chunking does not depend
 * on the machine's speed.
 */
void
matrix_client_set_sync_chunk_us_internal(
	MatrixClient *self,
	guint         chunk_us
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	self->sync_chunk_us = chunk_us;
}

/*
 * matrix_client_process_sync_finish_internal:
 * Returns: %TRUE if every room was applied and the commit values written
 */
gboolean
matrix_client_process_sync_finish_internal(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Restoring from the store ────────────────────────────────────────── */

/*
 * StoredClient:
 * Everything the client restores from, read with store calls only (on
 * the store's thread, or on the main loop for the synchronous API).
 */
typedef struct
{
	GPtrArray *account_types;      /* gchar* */
	GPtrArray *account_contents;   /* gchar* (NULL: none), parallel */
	GPtrArray *rooms;              /* MatrixStoredRoom*, in the index's order */
	GPtrArray *unsent;             /* MatrixStorePickleRow*: the send queue's records (NULL: unreadable) */
	guint      next;               /* the next room to apply */
} StoredClient;

static void
stored_client_free(
	gpointer data
){
	StoredClient *stored = data;

	if (stored == NULL)
		return;
	g_ptr_array_unref(stored->account_types);
	g_ptr_array_unref(stored->account_contents);
	g_ptr_array_unref(stored->rooms);
	g_clear_pointer(&stored->unsent, g_ptr_array_unref);
	g_free(stored);
}

/* A room whose summary could not be read: added, with nothing restored. */
static MatrixStoredRoom *
stored_room_stub(
	const gchar *room_id,
	GError      *error
){
	MatrixStoredRoom *stored = g_new0(MatrixStoredRoom, 1);

	stored->room_id = g_strdup(room_id);
	stored->state = g_ptr_array_new_with_free_func(g_free);
	stored->account_types = g_ptr_array_new_with_free_func(g_free);
	stored->account_contents = g_ptr_array_new_with_free_func(g_free);
	stored->timeline_error = error;
	return stored;
}

/*
 * read_stored_client:
 * Global account data and every room of the room index.  Store calls
 * only.
 */
static gpointer
read_stored_client(
	MatrixStore  *store,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	g_autofree gchar *rooms_json = NULL;
	g_autofree gchar *types_json = NULL;
	g_autoptr(JsonNode) rooms_root = NULL;
	g_autoptr(JsonNode) types_root = NULL;
	StoredClient *stored;
	GError *local_error = NULL;

	types_json = matrix_store_get_value(store, MATRIX_STORE_KEY_ACCOUNT_TYPES, &local_error);
	if (local_error == NULL)
		rooms_json = matrix_store_get_value(store, MATRIX_STORE_KEY_ROOMS, &local_error);
	if (local_error != NULL)
	{
		g_propagate_error(error, local_error);
		return NULL;
	}
	stored = g_new0(StoredClient, 1);
	stored->account_types = g_ptr_array_new_with_free_func(g_free);
	stored->account_contents = g_ptr_array_new_with_free_func(g_free);
	stored->rooms = g_ptr_array_new_with_free_func((GDestroyNotify)matrix_stored_room_free_internal);

	/* Global account data. */
	if (types_json != NULL)
		types_root = json_from_string(types_json, NULL);
	if (types_root != NULL && JSON_NODE_HOLDS_ARRAY(types_root))
	{
		JsonArray *types = json_node_get_array(types_root);
		guint i;

		for (i = 0; i < json_array_get_length(types); i++)
		{
			const gchar *type = json_node_get_string(json_array_get_element(types, i));

			if (type == NULL)
				continue;
			g_ptr_array_add(stored->account_types, g_strdup(type));
			g_ptr_array_add(stored->account_contents, matrix_store_get_account_data(store, NULL, type, NULL));
		}
	}

	/* Rooms. */
	if (rooms_json != NULL)
		rooms_root = matrix_json_parse_object(rooms_json, strlen(rooms_json), NULL);
	if (rooms_root != NULL)
	{
		JsonObjectIter iter;
		const gchar *room_id;
		JsonNode *value;

		json_object_iter_init(&iter, json_node_get_object(rooms_root));
		while (json_object_iter_next(&iter, &room_id, &value))
		{
			MatrixStoredRoom *room;

			if (!matrix_id_is_valid_room_id(room_id))
				continue;
			if (cancellable != NULL && g_cancellable_is_cancelled(cancellable))
				break;
			local_error = NULL;
			room = matrix_room_read_stored_internal(store, room_id, &local_error);
			g_ptr_array_add(stored->rooms, room != NULL ? room : stored_room_stub(room_id, local_error));
		}
	}

	/* What was not sent. */
	stored->unsent = matrix_store_list_pickles_internal(store, MATRIX_SEND_QUEUE_STORE_KIND, NULL);
	return stored;
}

/* Global account data, on the main loop. */
static void
apply_stored_globals(
	MatrixClient *self,
	StoredClient *stored
){
	guint i;

	for (i = 0; i < stored->account_types->len; i++)
	{
		const gchar *content = g_ptr_array_index(stored->account_contents, i);
		g_autoptr(JsonNode) node = NULL;

		if (content != NULL)
			node = matrix_json_parse_object(content, strlen(content), NULL);
		if (node != NULL)
			g_hash_table_replace(self->account_data, g_strdup(g_ptr_array_index(stored->account_types, i)),
			                     json_object_ref(json_node_get_object(node)));
	}
	apply_derived_account_data(self, "m.push_rules", FALSE);
	apply_derived_account_data(self, "m.ignored_user_list", FALSE);
}

/* One room, on the main loop (skipped if a sync already added it). */
static void
apply_stored_room(
	MatrixClient     *self,
	MatrixStoredRoom *stored
){
	g_autoptr(GError) error = NULL;
	MatrixRoom *room;

	if (matrix_room_list_lookup(self->rooms, stored->room_id) != NULL)
		return;
	room = add_room(self, stored->room_id);
	if (!matrix_room_apply_stored_internal(room, stored, &error))
		g_debug("Could not fully restore %s: %s", stored->room_id, error->message);
	g_signal_emit(self, signals[SIGNAL_ROOM_ADDED], 0, room);
}

/**
 * matrix_client_load_from_store:
 * @self: a #MatrixClient
 * @error: return location for a #GError
 *
 * Restores rooms (state, sticky encryption, timeline), global account
 * data from the local store, so the UI is populated before the network
 * answers.  Reads on the calling thread and waits for the disk: for
 * programs and tests that need it done before going on.  Applications
 * use matrix_client_load_from_store_async() (which
 * matrix_client_start_sync() calls).  Calling it again does nothing.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_load_from_store(
	MatrixClient *self,
	GError      **error
){
	StoredClient *stored;
	guint i;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	if (self->loaded)
		return TRUE;
	self->loaded = TRUE;
	stored = read_stored_client(self->store, NULL, NULL, error);
	if (stored == NULL)
		return FALSE;
	apply_stored_globals(self, stored);
	for (i = 0; i < stored->rooms->len; i++)
		apply_stored_room(self, g_ptr_array_index(stored->rooms, i));
	apply_direct(self);
	if (stored->unsent != NULL)
		matrix_send_queue_restore_internal(self->send_queue, stored->unsent);
	stored_client_free(stored);
	return TRUE;
}

/* The load ended (@error NULL: done): every waiter learns it. */
static void
load_finished(
	MatrixClient *self,
	GError       *error
){
	g_autoptr(GPtrArray) waiters = g_steal_pointer(&self->load_waiters);
	guint i;

	for (i = 0; waiters != NULL && i < waiters->len; i++)
	{
		GTask *task = g_ptr_array_index(waiters, i);

		if (error != NULL)
			g_task_return_error(task, g_error_copy(error));
		else
			g_task_return_boolean(task, TRUE);
	}
}

typedef struct
{
	MatrixClient *client;
	StoredClient *stored;
} LoadApply;

/*
 * apply_some_rooms:
 * Applies stored rooms for a few milliseconds, then yields (the room
 * list fills while the window stays responsive).
 */
static gboolean
apply_some_rooms(
	gpointer user_data
){
	LoadApply *apply = user_data;
	MatrixClient *self = apply->client;
	StoredClient *stored = apply->stored;
	gint64 started = g_get_monotonic_time();

	while (stored->next < stored->rooms->len)
	{
		apply_stored_room(self, g_ptr_array_index(stored->rooms, stored->next++));
		if (g_get_monotonic_time() - started >= (gint64)MATRIX_CLIENT_LOAD_CHUNK_US)
			return G_SOURCE_CONTINUE;
	}
	apply_direct(self);
	self->loaded = TRUE;
	if (stored->unsent != NULL && self->send_queue != NULL)
		matrix_send_queue_restore_internal(self->send_queue, stored->unsent);
	load_finished(self, NULL);
	return G_SOURCE_REMOVE;
}

static void
load_apply_free(
	gpointer data
){
	LoadApply *apply = data;

	g_object_unref(apply->client);
	stored_client_free(apply->stored);
	g_free(apply);
}

static void
on_store_loaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixClient) self = user_data;
	g_autoptr(GError) error = NULL;
	StoredClient *stored;
	LoadApply *apply;
	GSource *idle;

	stored = matrix_store_run_finish_internal(MATRIX_STORE(source), result, &error);
	if (self->loaded)
	{
		/* the synchronous load went first */
		stored_client_free(stored);
		load_finished(self, NULL);
		return;
	}
	if (stored == NULL)
	{
		g_debug("Restoring from the store failed: %s", error->message);
		load_finished(self, error);
		return;
	}
	apply_stored_globals(self, stored);
	apply = g_new0(LoadApply, 1);
	apply->client = g_object_ref(self);
	apply->stored = stored;
	idle = g_idle_source_new();
	/* below the redraw priority: the window paints between chunks */
	g_source_set_priority(idle, G_PRIORITY_DEFAULT_IDLE);
	g_source_set_callback(idle, apply_some_rooms, apply, load_apply_free);
	g_source_attach(idle, matrix_context_of(G_OBJECT(self)));
	g_source_unref(idle);
}

/**
 * matrix_client_load_from_store_async:
 * @self: a #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when the rooms are restored
 * @user_data: data for @callback
 *
 * Restores like matrix_client_load_from_store(), without waiting for
 * the disk: the store is read on its own thread, and the rooms are
 * applied on the main loop a few at a time (#MatrixClient::room-added
 * for each), so the window paints while a large account loads.
 * Calling it again, or while it runs, completes when the load does.
 */
void
matrix_client_load_from_store_async(
	MatrixClient        *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	gboolean first;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_load_from_store_async);
	if (self->loaded)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	first = self->load_waiters == NULL;
	if (first)
		self->load_waiters = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(self->load_waiters, task);
	if (first)
		matrix_store_run_async_internal(self->store, read_stored_client, NULL, NULL, stored_client_free, NULL,
		                                on_store_loaded, g_object_ref(self));
}

/**
 * matrix_client_load_from_store_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the rooms are restored
 */
gboolean
matrix_client_load_from_store_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_client_start_sync:
 * @self: a #MatrixClient
 *
 * Restores from the store (once), then starts the sync provider.
 */
void
matrix_client_start_sync(
	MatrixClient *self
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	/* the store loads on its thread while the first request is out; a
	 * sync response waits for it (matrix_client_process_sync_async_
	 * internal()) */
	if (!self->loaded)
		matrix_client_load_from_store_async(self, NULL, NULL, NULL);
	/* the new token is about to be used: sync starts with it */
	if (self->unsaved != NULL && !self->unsaved_in_use)
	{
		self->resume_sync = TRUE;
		return;
	}
	/* nothing syncs with an expired token: once it is refreshed, which
	 * is worth trying now */
	if (self->refresh_timer != 0)
	{
		self->resume_sync = TRUE;
		matrix_source_remove(self->refresh_timer);
		self->refresh_timer = 0;
		start_refresh(self);
		return;
	}
	matrix_sync_provider_start(self->sync);
}

/**
 * matrix_client_stop_sync:
 * @self: a #MatrixClient
 *
 * Stops the sync provider.
 */
void
matrix_client_stop_sync(
	MatrixClient *self
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	self->resume_sync = FALSE;   /* also not once a running refresh is done */
	if (self->sync != NULL)
		matrix_sync_provider_stop(self->sync);
}

/**
 * matrix_client_wake:
 * @self: a #MatrixClient
 *
 * Call this when the connections to the server may be dead without
 * anybody telling: the device slept, the system froze the application, or
 * the network is another one.  The sync loop, which could wait two minutes for
 * an answer that never comes or for its next try, asks the server at once
 * on a new connection and from the same position; messages that wait for
 * their next try are sent.  Requests in flight other than the sync go on.
 *
 * It costs one request.  A stopped sync stays stopped.
 *
 * |[<!-- language="C" -->
 * static void
 * on_window_shown (GtkWidget *window, MatrixClient *client)
 * {
 *     matrix_client_wake (client);
 * }
 * ]|
 *
 * Since: 0.27.0
 */
void
matrix_client_wake(
	MatrixClient *self
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	matrix_http_renew_connections_internal(self->http);
	/* an expired token: its refresh waits for its next try */
	if (self->refresh_timer != 0)
	{
		matrix_source_remove(self->refresh_timer);
		self->refresh_timer = 0;
		start_refresh(self);
	}
	if (self->sync != NULL)
		matrix_sync_provider_wake(self->sync);
	if (self->send_queue != NULL)
		matrix_send_queue_wake_internal(self->send_queue);
}

/**
 * matrix_client_get_sync_state:
 * @self: a #MatrixClient
 *
 * Returns: the sync state
 */
MatrixSyncState
matrix_client_get_sync_state(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), MATRIX_SYNC_STATE_STOPPED);
	return self->sync != NULL ? matrix_sync_provider_get_state(self->sync) : MATRIX_SYNC_STATE_STOPPED;
}

/**
 * matrix_client_get_room:
 * @self: a #MatrixClient
 * @room_id: a room id
 *
 * Returns: (transfer none) (nullable): the room, or %NULL
 */
MatrixRoom *
matrix_client_get_room(
	MatrixClient *self,
	const gchar  *room_id
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(room_id != NULL, NULL);
	return matrix_room_list_lookup(self->rooms, room_id);
}

/**
 * matrix_client_get_rooms:
 * @self: a #MatrixClient
 *
 * Returns: (transfer none): a #GListModel of #MatrixRoom (a
 *   #MatrixRoomList)
 */
GListModel *
matrix_client_get_rooms(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return G_LIST_MODEL(self->rooms);
}

/* ── Account data, profile, presence ─────────────────────────────────── */

/**
 * matrix_client_get_account_data:
 * @self: a #MatrixClient
 * @event_type: a global account data type, e.g. `m.push_rules`
 *
 * Returns: (transfer none) (nullable): the content, or %NULL
 */
JsonObject *
matrix_client_get_account_data(
	MatrixClient *self,
	const gchar  *event_type
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(event_type != NULL, NULL);
	return g_hash_table_lookup(self->account_data, event_type);
}

/**
 * matrix_client_get_direct_rooms:
 * @self: a #MatrixClient
 * @user_id: a user id
 *
 * Returns: (transfer full) (array zero-terminated=1): the direct rooms
 *   with @user_id according to `m.direct`
 */
gchar **
matrix_client_get_direct_rooms(
	MatrixClient *self,
	const gchar  *user_id
){
	JsonObject *direct;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(user_id != NULL, NULL);
	direct = g_hash_table_lookup(self->account_data, "m.direct");
	return matrix_json_array_to_id_strv(matrix_json_get_array(direct, user_id), matrix_id_is_valid_room_id, 1000);
}

/**
 * matrix_client_get_ignored_users:
 * @self: a #MatrixClient
 *
 * Returns: (transfer full) (array zero-terminated=1): the users in
 *   `m.ignored_user_list`
 */
gchar **
matrix_client_get_ignored_users(
	MatrixClient *self
){
	JsonObject *ignored;
	JsonObject *users;
	GPtrArray *out;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	out = g_ptr_array_new();
	ignored = g_hash_table_lookup(self->account_data, "m.ignored_user_list");
	users = matrix_json_get_object(ignored, "ignored_users");
	if (users != NULL)
	{
		JsonObjectIter iter;
		const gchar *user_id;
		JsonNode *value;

		json_object_iter_init(&iter, users);
		while (json_object_iter_next(&iter, &user_id, &value) && out->len < 10000)
			if (matrix_id_is_valid_user_id(user_id))
				g_ptr_array_add(out, g_strdup(user_id));
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/**
 * matrix_client_is_user_ignored:
 * @self: a #MatrixClient
 * @user_id: a user id
 *
 * Returns: whether @user_id is in `m.ignored_user_list`
 */
gboolean
matrix_client_is_user_ignored(
	MatrixClient *self,
	const gchar  *user_id
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	return user_id != NULL && g_hash_table_contains(self->ignored, user_id);
}

/**
 * matrix_client_get_push_rules:
 * @self: a #MatrixClient
 *
 * The account's push rules, parsed from `m.push_rules` and kept current
 * by sync (the raw content is matrix_client_get_account_data()).  Until
 * the server's rules arrive, this holds the spec's server-default rules.
 *
 * Returns: (transfer none): the push rules
 */
MatrixPushRules *
matrix_client_get_push_rules(
	MatrixClient *self
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	return self->push_rules;
}

/**
 * matrix_client_get_presence:
 * @self: a #MatrixClient
 * @user_id: a user id
 *
 * Returns: (transfer none) (nullable): the last `m.presence` content
 *   seen for @user_id (`presence`, `last_active_ago`, `status_msg`, ...)
 */
JsonObject *
matrix_client_get_presence(
	MatrixClient *self,
	const gchar  *user_id
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(user_id != NULL, NULL);
	return g_hash_table_lookup(self->presence, user_id);
}

static gboolean check_logged_in(MatrixClient *self, gpointer tag, GAsyncReadyCallback callback, gpointer user_data);
static gchar *user_path(MatrixClient *self, const gchar *prefix, const gchar *user_id, const gchar *suffix);

/**
 * matrix_client_get_user_presence:
 * @self: a #MatrixClient
 * @user_id: a user id
 * @presence: (out) (optional): online, unavailable or offline
 * @last_active_ms: (out) (optional): how long ago the user was last active,
 *   as of when the update arrived, in milliseconds, or -1 when not said
 * @currently_active: (out) (optional): whether the server says the user is
 *   active right now
 * @status_msg: (out) (optional) (transfer full) (nullable): the status the
 *   user set: printable text, at most %MATRIX_CLIENT_STATUS_MSG_MAX
 *   characters, or %NULL
 *
 * The last presence seen for @user_id (from sync, or
 * matrix_client_fetch_presence_async()), read safely: an unknown
 * `presence` value is offline, a negative or absurd `last_active_ago` is
 * dropped, control characters are removed from the status.
 *
 * |[<!-- language="C" -->
 * MatrixPresence presence;
 * g_autofree gchar *status = NULL;
 *
 * if (matrix_client_get_user_presence (client, "@bob:example.org", &presence, NULL, NULL, &status))
 *   g_print ("%s %s\n", presence == MATRIX_PRESENCE_ONLINE ? "online" : "away", status ? status : "");
 * ]|
 *
 * Returns: %TRUE when a presence is known for @user_id
 */
gboolean
matrix_client_get_user_presence(
	MatrixClient   *self,
	const gchar    *user_id,
	MatrixPresence *presence,
	gint64         *last_active_ms,
	gboolean       *currently_active,
	gchar         **status_msg
){
	JsonObject *content;
	const gchar *state;
	const gchar *status;
	gint64 ago;

	if (presence != NULL)
		*presence = MATRIX_PRESENCE_OFFLINE;
	if (last_active_ms != NULL)
		*last_active_ms = -1;
	if (currently_active != NULL)
		*currently_active = FALSE;
	if (status_msg != NULL)
		*status_msg = NULL;
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	content = user_id != NULL ? g_hash_table_lookup(self->presence, user_id) : NULL;
	if (content == NULL)
		return FALSE;
	state = matrix_json_object_get_string(content, "presence");
	if (presence != NULL)
		*presence = g_strcmp0(state, "online") == 0 ? MATRIX_PRESENCE_ONLINE
		          : g_strcmp0(state, "unavailable") == 0 ? MATRIX_PRESENCE_UNAVAILABLE : MATRIX_PRESENCE_OFFLINE;
	if (last_active_ms != NULL && matrix_json_object_get_int(content, "last_active_ago", &ago) && ago >= 0 &&
	    ago < G_GINT64_CONSTANT(100) * 365 * 24 * 3600 * 1000)
		*last_active_ms = ago;
	if (currently_active != NULL)
	{
		JsonNode *node = json_object_get_member(content, "currently_active");

		*currently_active = node != NULL && JSON_NODE_HOLDS_VALUE(node) &&
		                    json_node_get_value_type(node) == G_TYPE_BOOLEAN && json_node_get_boolean(node);
	}
	status = matrix_json_object_get_string(content, "status_msg");
	if (status_msg != NULL && status != NULL && *status != '\0' && g_utf8_validate(status, -1, NULL))
	{
		GString *clean = g_string_new(NULL);
		const gchar *p;
		guint n = 0;

		for (p = status; *p != '\0' && n < MATRIX_CLIENT_STATUS_MSG_MAX; p = g_utf8_next_char(p), n++)
		{
			gunichar c = g_utf8_get_char(p);

			if (g_unichar_iscntrl(c) || c == 0x202e || c == 0x202d || c == 0x2066 || c == 0x2067 ||
			    c == 0x2068 || c == 0x2069)
				g_string_append_c(clean, ' ');
			else
				g_string_append_unichar(clean, c);
		}
		g_strstrip(clean->str);
		if (*clean->str != '\0')
			*status_msg = g_string_free(clean, FALSE);
		else
			g_string_free(clean, TRUE);
	}
	return TRUE;
}

/**
 * matrix_client_set_sync_presence:
 * @self: a #MatrixClient
 * @presence: what /sync tells the server about us (`set_presence`)
 *
 * Every `/sync` (v2) request carries `set_presence=` this value from now
 * on.  Without it a homeserver marks a syncing user online; a client that
 * must not publish its user's presence sets %MATRIX_PRESENCE_OFFLINE.
 * Simplified sliding sync (MSC4186) has no such parameter: a server may
 * still mark its users online while they sync that way.
 */
void
matrix_client_set_sync_presence(
	MatrixClient   *self,
	MatrixPresence  presence
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	self->sync_presence = (gint)presence;
}

/* The `set_presence` value for /sync, or NULL (matrix-client-private.h). */
const gchar *
matrix_client_get_sync_presence_param_internal(
	MatrixClient *self
){
	switch (self->sync_presence)
	{
	case MATRIX_PRESENCE_ONLINE:
		return "online";
	case MATRIX_PRESENCE_OFFLINE:
		return "offline";
	case MATRIX_PRESENCE_UNAVAILABLE:
		return "unavailable";
	default:
		return NULL;
	}
}

static void
on_presence_fetched(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	MatrixClient *self = g_task_get_source_object(task);
	const gchar *user_id = g_task_get_task_data(task);
	g_autoptr(JsonNode) root = NULL;
	GError *error = NULL;

	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	if (!JSON_NODE_HOLDS_OBJECT(root) || matrix_json_object_get_string(json_node_get_object(root), "presence") == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed presence");
		return;
	}
	if (g_hash_table_size(self->presence) < MATRIX_CLIENT_PRESENCE_MAX || g_hash_table_contains(self->presence, user_id))
	{
		g_hash_table_replace(self->presence, g_strdup(user_id), matrix_json_object_copy(json_node_get_object(root)));
		g_signal_emit(self, signals[SIGNAL_PRESENCE_CHANGED], 0, user_id);
	}
	g_task_return_boolean(task, TRUE);
}

/**
 * matrix_client_fetch_presence_async:
 * @self: a #MatrixClient
 * @user_id: a user id
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Asks the server for @user_id's presence (`GET /presence/{userId}/status`)
 * and keeps it like one from sync (#MatrixClient::presence-changed, then
 * matrix_client_get_user_presence()).  For servers that do not send
 * presence through sync, such as with simplified sliding sync.
 */
void
matrix_client_fetch_presence_async(
	MatrixClient        *self,
	const gchar         *user_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!check_logged_in(self, matrix_client_fetch_presence_async, callback, user_data))
		return;
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_fetch_presence_async);
	if (!matrix_id_is_valid_user_id(user_id))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id");
		g_object_unref(task);
		return;
	}
	g_task_set_task_data(task, g_strdup(user_id), g_free);
	path = user_path(self, "/_matrix/client/v3/presence/", user_id, "/status");
	matrix_http_request_async(self->http, "GET", path, NULL, NULL, MATRIX_HTTP_FLAG_NONE, cancellable,
	                          on_presence_fetched, task);
}

/**
 * matrix_client_fetch_presence_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the presence was fetched and kept
 */
gboolean
matrix_client_fetch_presence_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* Completes a client task from an HTTP response, keeping the body. */
static void
on_request_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *root;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

/* The content of an account data write on its way. */
typedef struct
{
	gchar      *type;
	JsonObject *content;
} OwnAccountData;

static void
own_account_data_free(
	gpointer data
){
	OwnAccountData *own = data;

	g_free(own->type);
	json_object_unref(own->content);
	g_free(own);
}

static void apply_direct(MatrixClient *self);
static void apply_derived_account_data(MatrixClient *self, const gchar *type, gboolean changed);

/*
 * on_account_data_done:
 *
 * The server took the account data: the local copy changes now (what
 * matrix_client_get_account_data() returns, the derived state such as
 * m.direct, and ::account-data-changed), not when it comes back through
 * sync.  The sync stores and replaces it as usual.
 */
static void
on_account_data_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	MatrixClient *self;
	OwnAccountData *own;
	JsonNode *root;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	self = MATRIX_CLIENT(g_task_get_source_object(task));
	own = g_task_get_task_data(task);
	g_hash_table_replace(self->account_data, g_strdup(own->type), matrix_json_object_copy(own->content));
	if (strcmp(own->type, "m.direct") == 0)
		apply_direct(self);
	apply_derived_account_data(self, own->type, TRUE);
	g_signal_emit(self, signals[SIGNAL_ACCOUNT_DATA_CHANGED], 0, own->type);
	g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

static void
client_request(
	MatrixClient       *self,
	gpointer            tag,
	const gchar        *method,
	const gchar        *path,
	GHashTable         *query,
	JsonObject         *body,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonNode) node = NULL;
	GTask *task;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, tag);
	if (body != NULL)
	{
		node = json_node_new(JSON_NODE_OBJECT);
		json_node_take_object(node, body);
	}
	matrix_http_request_async(self->http, method, path, query, node, MATRIX_HTTP_FLAG_NONE, cancellable,
	                          on_request_done, task);
}

static gboolean
check_logged_in(
	MatrixClient *self,
	gpointer      tag,
	GAsyncReadyCallback callback,
	gpointer      user_data
){
	if (matrix_client_get_user_id(self) != NULL)
		return TRUE;
	g_task_report_new_error(self, callback, user_data, tag, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
	                        "Not logged in");
	return FALSE;
}

static gboolean
finish_boolean(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	JsonNode *root;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	root = g_task_propagate_pointer(G_TASK(result), error);
	if (root == NULL)
		return FALSE;
	json_node_unref(root);
	return TRUE;
}

static JsonNode *
finish_node(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Internal request helpers (matrix-client-private.h) ───────────────── */

void
matrix_client_request_internal(
	MatrixClient       *self,
	gpointer            tag,
	const gchar        *method,
	const gchar        *path,
	GHashTable         *query,
	JsonObject         *body,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	client_request(self, tag, method, path, query, body, cancellable, callback, user_data);
}

JsonNode *
matrix_client_finish_node_internal(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_node(self, result, error);
}

gboolean
matrix_client_finish_boolean_internal(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, error);
}

gboolean
matrix_client_check_logged_in_internal(
	MatrixClient       *self,
	gpointer            tag,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	return check_logged_in(self, tag, callback, user_data);
}

/* A validated id member of the response, or NULL with an error. */
static gchar *
finish_id(
	MatrixClient *self,
	GAsyncResult *result,
	const gchar  *member,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	const gchar *id;

	root = finish_node(self, result, error);
	if (root == NULL)
		return NULL;
	id = matrix_json_object_get_string(json_node_get_object(root), member);
	if (!matrix_id_is_valid_room_id(id))
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Response has no valid %s", member);
		return NULL;
	}
	return g_strdup(id);
}

static gchar *
user_path(
	MatrixClient *self,
	const gchar  *prefix,
	const gchar  *user_id,
	const gchar  *suffix
){
	g_autofree gchar *user = NULL;

	user = matrix_http_escape_path_segment(user_id);
	return g_strconcat(prefix, user, suffix, NULL);
}

/**
 * matrix_client_set_account_data_async:
 * @self: a #MatrixClient
 * @event_type: the global account data type
 * @content: the content (not consumed)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets global account data with `PUT /user/{userId}/account_data/{type}`.
 * Once the server accepts it, the local copy (matrix_client_get_account_data())
 * changes and ::account-data-changed is emitted, without waiting for sync.
 */
void
matrix_client_set_account_data_async(
	MatrixClient       *self,
	const gchar        *event_type,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *type = NULL;
	g_autofree gchar *suffix = NULL;
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(event_type != NULL);
	g_return_if_fail(content != NULL);
	if (!check_logged_in(self, matrix_client_set_account_data_async, callback, user_data))
		return;
	type = matrix_http_escape_path_segment(event_type);
	suffix = g_strconcat("/account_data/", type, NULL);
	path = user_path(self, "/_matrix/client/v3/user/", matrix_client_get_user_id(self), suffix);
	{
		g_autoptr(GTask) task = g_task_new(self, cancellable, callback, user_data);
		g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
		OwnAccountData *own = g_new0(OwnAccountData, 1);

		own->type = g_strdup(event_type);
		own->content = matrix_json_object_copy(content);
		g_task_set_source_tag(task, matrix_client_set_account_data_async);
		g_task_set_task_data(task, own, own_account_data_free);
		json_node_take_object(node, matrix_json_object_copy(content));
		matrix_http_request_async(self->http, "PUT", path, NULL, node, MATRIX_HTTP_FLAG_NONE, cancellable,
		                          on_account_data_done, g_steal_pointer(&task));
	}
}

/**
 * matrix_client_set_account_data_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_account_data_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, error);
}

/* ── Changing a part of account data ─────────────────────────────────── */

/* One change, waiting for its turn or under way. */
typedef struct
{
	gchar                  *type;
	MatrixAccountDataUpdate update;
	gpointer                data;
	GDestroyNotify          data_free;
} AccountUpdate;

static void
account_update_free(
	gpointer data
){
	AccountUpdate *update = data;

	g_free(update->type);
	if (update->data_free != NULL)
		update->data_free(update->data);
	g_free(update);
}

static void start_account_update(MatrixClient *self, GTask *task);

/*
 * end_account_update:
 * The change under way (@task, a reference is taken) is over with @root
 * or @error (both taken): the next one of its type starts, then the
 * caller hears.
 */
static void
end_account_update(
	GTask    *task_in,
	JsonNode *root,
	GError   *error
){
	g_autoptr(GTask) task = task_in;
	MatrixClient *self = MATRIX_CLIENT(g_task_get_source_object(task));
	AccountUpdate *update = g_task_get_task_data(task);
	GQueue *queue;

	queue = g_hash_table_lookup(self->updates, update->type);
	g_queue_pop_head(queue);
	if (g_queue_is_empty(queue))
		g_hash_table_remove(self->updates, update->type);
	else
		start_account_update(self, g_queue_peek_head(queue));
	if (error != NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

static void
on_account_update_written(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	JsonNode *root;
	GError *error = NULL;

	root = finish_node(MATRIX_CLIENT(source), result, &error);
	end_account_update(G_TASK(user_data), root, error);
}

/* What the server has now: changed, and written back. */
static void
on_account_update_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task = G_TASK(user_data);
	MatrixClient *self = MATRIX_CLIENT(source);
	AccountUpdate *update = g_task_get_task_data(task);
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(JsonObject) content = NULL;
	GError *error = NULL;

	root = finish_node(self, result, &error);
	if (root != NULL)
		content = matrix_json_object_copy(json_node_get_object(root));
	else if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND) ||
	         g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNRECOGNIZED))
	{
		/* nothing stored (or a server that cannot say): what sync told
		 * us, if anything */
		JsonObject *current = g_hash_table_lookup(self->account_data, update->type);

		g_clear_error(&error);
		content = current != NULL ? matrix_json_object_copy(current) : json_object_new();
	}
	else
	{
		/* not known: writing would replace all of it by one entry */
		end_account_update(task, NULL, error);
		return;
	}
	update->update(content, update->data);
	matrix_client_set_account_data_async(self, update->type, content, g_task_get_cancellable(task),
	                                     on_account_update_written, task);
}

static void
start_account_update(
	MatrixClient *self,
	GTask        *task
){
	AccountUpdate *update = g_task_get_task_data(task);
	g_autofree gchar *type = NULL;
	g_autofree gchar *suffix = NULL;
	g_autofree gchar *path = NULL;

	type = matrix_http_escape_path_segment(update->type);
	suffix = g_strconcat("/account_data/", type, NULL);
	path = user_path(self, "/_matrix/client/v3/user/", matrix_client_get_user_id(self), suffix);
	client_request(self, start_account_update, "GET", path, NULL, NULL, g_task_get_cancellable(task),
	               on_account_update_read, task);
}

/*
 * matrix_client_update_account_data_internal:
 *
 * Account data is written whole, so a change of one entry needs all the
 * others.  The local copy is not good enough for that: before the first
 * sync there is none, after a start it is as old as the last session,
 * and of two changes made in quick succession the second would not know
 * the first.  So every change reads the server's copy, and the changes
 * of one type run one after the other.
 */
void
matrix_client_update_account_data_internal(
	MatrixClient           *self,
	const gchar            *event_type,
	MatrixAccountDataUpdate update,
	gpointer                data,
	GDestroyNotify          data_free,
	GCancellable           *cancellable,
	GAsyncReadyCallback     callback,
	gpointer                user_data
){
	AccountUpdate *queued;
	GQueue *queue;
	GTask *task;

	if (!check_logged_in(self, matrix_client_update_account_data_internal, callback, user_data))
	{
		if (data_free != NULL)
			data_free(data);
		return;
	}
	queued = g_new0(AccountUpdate, 1);
	queued->type = g_strdup(event_type);
	queued->update = update;
	queued->data = data;
	queued->data_free = data_free;
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_update_account_data_internal);
	g_task_set_task_data(task, queued, account_update_free);

	queue = g_hash_table_lookup(self->updates, event_type);
	if (queue == NULL)
	{
		queue = g_queue_new();
		g_hash_table_insert(self->updates, g_strdup(event_type), queue);
	}
	g_queue_push_tail(queue, task);
	if (g_queue_get_length(queue) == 1)
		start_account_update(self, task);
}

/* An ignore or its end. */
typedef struct
{
	gchar   *user_id;
	gboolean ignore;
} IgnoreUpdate;

static void
ignore_update_free(
	gpointer data
){
	g_free(((IgnoreUpdate *)data)->user_id);
	g_free(data);
}

static void
update_ignored(
	JsonObject *content,
	gpointer    data
){
	IgnoreUpdate *update = data;
	JsonObject *users;

	users = matrix_json_get_object(content, "ignored_users");
	if (users == NULL)
	{
		users = json_object_new();
		json_object_set_object_member(content, "ignored_users", users);
	}
	if (!update->ignore)
		json_object_remove_member(users, update->user_id);
	else if (!json_object_has_member(users, update->user_id))
		json_object_set_object_member(users, update->user_id, json_object_new());
}

/**
 * matrix_client_ignore_user_async:
 * @self: a #MatrixClient
 * @user_id: the user
 * @ignore: %TRUE to ignore, %FALSE to stop ignoring
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Updates `m.ignored_user_list`, starting from the server's current list.
 */
void
matrix_client_ignore_user_async(
	MatrixClient       *self,
	const gchar        *user_id,
	gboolean            ignore,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	IgnoreUpdate *update;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(user_id != NULL);
	if (!matrix_id_is_valid_user_id(user_id))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_ignore_user_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id");
		return;
	}
	update = g_new0(IgnoreUpdate, 1);
	update->user_id = g_strdup(user_id);
	update->ignore = ignore;
	matrix_client_update_account_data_internal(self, "m.ignored_user_list", update_ignored, update,
	                                           ignore_update_free, cancellable, callback, user_data);
}

/**
 * matrix_client_ignore_user_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_ignore_user_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, error);
}

/**
 * matrix_client_get_profile_async:
 * @self: a #MatrixClient
 * @user_id: whose profile
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Fetches `GET /profile/{userId}`.
 */
void
matrix_client_get_profile_async(
	MatrixClient       *self,
	const gchar        *user_id,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(user_id != NULL);
	if (!matrix_id_is_valid_user_id(user_id))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_get_profile_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id");
		return;
	}
	path = user_path(self, "/_matrix/client/v3/profile/", user_id, "");
	client_request(self, matrix_client_get_profile_async, "GET", path, NULL, NULL, cancellable, callback,
	               user_data);
}

/**
 * matrix_client_get_profile_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @display_name: (out) (optional) (nullable) (transfer full): the
 *   sanitised display name
 * @avatar_url: (out) (optional) (nullable) (transfer full): the validated
 *   avatar URI
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_get_profile_finish(
	MatrixClient *self,
	GAsyncResult *result,
	gchar       **display_name,
	gchar       **avatar_url,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	JsonObject *object;
	const gchar *name;
	const gchar *avatar;

	root = finish_node(self, result, error);
	if (root == NULL)
		return FALSE;
	object = json_node_get_object(root);
	name = matrix_json_object_get_string(object, "displayname");
	avatar = matrix_json_object_get_string(object, "avatar_url");
	if (display_name != NULL)
		*display_name = name != NULL && *name != '\0' ? matrix_sanitize_server_text(name) : NULL;
	if (avatar_url != NULL)
		*avatar_url = matrix_mxc_uri_is_valid(avatar) ? g_strdup(avatar) : NULL;
	return TRUE;
}

/**
 * matrix_client_set_display_name_async:
 * @self: a #MatrixClient
 * @display_name: (nullable): the new display name
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets the own display name.
 */
void
matrix_client_set_display_name_async(
	MatrixClient       *self,
	const gchar        *display_name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!check_logged_in(self, matrix_client_set_display_name_async, callback, user_data))
		return;
	path = user_path(self, "/_matrix/client/v3/profile/", matrix_client_get_user_id(self), "/displayname");
	body = json_object_new();
	if (display_name != NULL)
		json_object_set_string_member(body, "displayname", display_name);
	else
		json_object_set_null_member(body, "displayname");
	client_request(self, matrix_client_set_display_name_async, "PUT", path, NULL, body, cancellable, callback,
	               user_data);
}

/**
 * matrix_client_set_display_name_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_display_name_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, error);
}

/**
 * matrix_client_set_avatar_url_async:
 * @self: a #MatrixClient
 * @avatar_url: (nullable): an `mxc://` URI, or %NULL to clear
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets the own avatar.
 */
void
matrix_client_set_avatar_url_async(
	MatrixClient       *self,
	const gchar        *avatar_url,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!check_logged_in(self, matrix_client_set_avatar_url_async, callback, user_data))
		return;
	if (avatar_url != NULL && !matrix_mxc_uri_is_valid(avatar_url))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_set_avatar_url_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Not a valid mxc:// URI");
		return;
	}
	path = user_path(self, "/_matrix/client/v3/profile/", matrix_client_get_user_id(self), "/avatar_url");
	body = json_object_new();
	if (avatar_url != NULL)
		json_object_set_string_member(body, "avatar_url", avatar_url);
	else
		json_object_set_null_member(body, "avatar_url");
	client_request(self, matrix_client_set_avatar_url_async, "PUT", path, NULL, body, cancellable, callback,
	               user_data);
}

/**
 * matrix_client_set_avatar_url_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_avatar_url_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, error);
}

/**
 * matrix_client_set_presence_async:
 * @self: a #MatrixClient
 * @presence: the new presence
 * @status_msg: (nullable): a status message
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets the own presence with `PUT /presence/{userId}/status`.
 */
void
matrix_client_set_presence_async(
	MatrixClient       *self,
	MatrixPresence      presence,
	const gchar        *status_msg,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!check_logged_in(self, matrix_client_set_presence_async, callback, user_data))
		return;
	path = user_path(self, "/_matrix/client/v3/presence/", matrix_client_get_user_id(self), "/status");
	body = json_object_new();
	json_object_set_string_member(body, "presence", presence == MATRIX_PRESENCE_OFFLINE ? "offline"
	                              : presence == MATRIX_PRESENCE_UNAVAILABLE ? "unavailable" : "online");
	if (status_msg != NULL)
		json_object_set_string_member(body, "status_msg", status_msg);
	client_request(self, matrix_client_set_presence_async, "PUT", path, NULL, body, cancellable, callback,
	               user_data);
}

/**
 * matrix_client_set_presence_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_presence_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, error);
}

/* ── Room creation, joining and discovery ────────────────────────────── */

/**
 * matrix_client_create_room_async:
 * @self: a #MatrixClient
 * @name: (nullable): the room name
 * @topic: (nullable): the topic
 * @preset: the preset
 * @encrypted: whether to start encrypted (`m.room.encryption` in
 *   `initial_state`)
 * @invite: (nullable) (array zero-terminated=1): users to invite
 * @is_direct: mark the room as a direct chat (`is_direct`)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Creates a room with `POST /createRoom`.
 */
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
){
	JsonObject *body;
	guint i;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	for (i = 0; invite != NULL && invite[i] != NULL; i++)
		if (!matrix_id_is_valid_user_id(invite[i]))
		{
			g_task_report_new_error(self, callback, user_data, matrix_client_create_room_async, MATRIX_ERROR,
			                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id in the invite list");
			return;
		}

	body = json_object_new();
	if (name != NULL)
		json_object_set_string_member(body, "name", name);
	if (topic != NULL)
		json_object_set_string_member(body, "topic", topic);
	json_object_set_string_member(body, "preset", preset == MATRIX_ROOM_PRESET_PUBLIC_CHAT ? "public_chat"
	                              : preset == MATRIX_ROOM_PRESET_TRUSTED_PRIVATE_CHAT ? "trusted_private_chat"
	                              : "private_chat");
	if (invite != NULL && invite[0] != NULL)
	{
		JsonArray *list;

		list = json_array_new();
		for (i = 0; invite[i] != NULL; i++)
			json_array_add_string_element(list, invite[i]);
		json_object_set_array_member(body, "invite", list);
	}
	if (is_direct)
		json_object_set_boolean_member(body, "is_direct", TRUE);
	if (encrypted)
	{
		JsonArray *initial;
		JsonObject *event;
		JsonObject *content;

		initial = json_array_new();
		event = json_object_new();
		content = json_object_new();
		json_object_set_string_member(content, "algorithm", MATRIX_ROOM_DEFAULT_ENCRYPTION_ALGORITHM);
		json_object_set_string_member(event, "type", "m.room.encryption");
		json_object_set_string_member(event, "state_key", "");
		json_object_set_object_member(event, "content", content);
		json_array_add_object_element(initial, event);
		json_object_set_array_member(body, "initial_state", initial);
	}
	client_request(self, matrix_client_create_room_async, "POST", "/_matrix/client/v3/createRoom", NULL, body,
	               cancellable, callback, user_data);
}

/**
 * matrix_client_create_room_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the new room id
 */
gchar *
matrix_client_create_room_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_id(self, result, "room_id", error);
}

typedef struct
{
	gchar *user_id;
	gchar *room_id;
} DmData;

static void
dm_data_free(
	gpointer data
){
	DmData *dm;

	dm = data;
	g_free(dm->user_id);
	g_free(dm->room_id);
	g_free(dm);
}

static void
on_direct_updated(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	DmData *dm;
	GError *error;

	task = G_TASK(user_data);
	dm = g_task_get_task_data(task);
	error = NULL;
	if (!finish_boolean(MATRIX_CLIENT(source), result, &error))
	{
		g_task_return_error(task, error);
		return;
	}
	g_task_return_pointer(task, g_strdup(dm->room_id), g_free);
}

/* Records the room in m.direct under the other user. */
static void
update_direct(
	JsonObject *content,
	gpointer    data
){
	DmData *dm = data;
	JsonArray *rooms;

	rooms = matrix_json_get_array(content, dm->user_id);
	if (rooms == NULL)
	{
		rooms = json_array_new();
		json_object_set_array_member(content, dm->user_id, rooms);
	}
	json_array_add_string_element(rooms, dm->room_id);
}

static void
on_dm_created(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	MatrixClient *self;
	DmData *dm;
	GError *error;
	GCancellable *cancellable;

	task = G_TASK(user_data);
	self = MATRIX_CLIENT(source);
	dm = g_task_get_task_data(task);
	error = NULL;
	dm->room_id = matrix_client_create_room_finish(self, result, &error);
	if (dm->room_id == NULL)
	{
		g_task_return_error(task, error);
		return;
	}

	/* @dm lives as long as the task, which waits for the update */
	cancellable = g_task_get_cancellable(task);
	matrix_client_update_account_data_internal(self, "m.direct", update_direct, dm, NULL, cancellable,
	                                           on_direct_updated, g_steal_pointer(&task));
}

/**
 * matrix_client_create_dm_async:
 * @self: a #MatrixClient
 * @user_id: the other user
 * @encrypted: whether to encrypt (recommended)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Creates a direct chat (`trusted_private_chat`, `is_direct`, invite)
 * and adds it to `m.direct`.
 */
void
matrix_client_create_dm_async(
	MatrixClient       *self,
	const gchar        *user_id,
	gboolean            encrypted,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	const gchar *invite[2];
	DmData *dm;
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(user_id != NULL);
	if (!matrix_id_is_valid_user_id(user_id) || matrix_client_get_user_id(self) == NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_create_dm_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id or not logged in");
		return;
	}
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_create_dm_async);
	dm = g_new0(DmData, 1);
	dm->user_id = g_strdup(user_id);
	g_task_set_task_data(task, dm, dm_data_free);
	invite[0] = user_id;
	invite[1] = NULL;
	matrix_client_create_room_async(self, NULL, NULL, MATRIX_ROOM_PRESET_TRUSTED_PRIVATE_CHAT, encrypted, invite,
	                                TRUE, cancellable, on_dm_created, task);
}

/**
 * matrix_client_create_dm_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the new room id
 */
gchar *
matrix_client_create_dm_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/*
 * membership_url:
 * {homeserver}/_matrix/client/v3/<action>/{roomIdOrAlias}?via=a&via=b.
 * via is repeated, which the query table of MatrixHttp cannot express,
 * so the query is encoded here and the URL sent as an absolute URL on
 * the homeserver origin (the token is still attached only there).
 */
static gchar *
membership_url(
	MatrixClient        *self,
	const gchar         *action,
	const gchar         *target,
	const gchar * const *via,
	GError             **error
){
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *base = NULL;
	GString *url;
	guint i;

	escaped = matrix_http_escape_path_segment(target);
	path = g_strconcat("/_matrix/client/v3/", action, "/", escaped, NULL);
	base = matrix_http_build_url(self->http, path, NULL, error);
	if (base == NULL)
		return NULL;
	url = g_string_new(base);
	for (i = 0; via != NULL && via[i] != NULL; i++)
	{
		if (!matrix_id_is_valid_server_name(via[i]))
		{
			g_string_free(url, TRUE);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid via server name");
			return NULL;
		}
		g_string_append(url, i == 0 ? "?via=" : "&via=");
		g_string_append_uri_escaped(url, via[i], NULL, FALSE);
	}
	return g_string_free(url, FALSE);
}

static void
membership_request(
	MatrixClient        *self,
	gpointer             tag,
	const gchar         *action,
	const gchar         *target,
	const gchar         *reason,
	const gchar * const *via,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autofree gchar *url = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *body;
	GError *error;
	GTask *task;

	error = NULL;
	if (!matrix_id_is_valid_room_id(target) && !matrix_id_is_valid_room_alias(target))
	{
		g_task_report_new_error(self, callback, user_data, tag, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Not a room id or alias");
		return;
	}
	url = membership_url(self, action, target, via, &error);
	if (url == NULL)
	{
		g_task_report_error(self, callback, user_data, tag, error);
		return;
	}
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, tag);
	body = json_object_new();
	if (reason != NULL)
		json_object_set_string_member(body, "reason", reason);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(node, body);
	matrix_http_request_url_async(self->http, "POST", url, NULL, node, MATRIX_HTTP_FLAG_NONE, cancellable,
	                              on_request_done, task);
}

/**
 * matrix_client_join_room_async:
 * @self: a #MatrixClient
 * @room_id_or_alias: a room id or alias
 * @via: (nullable) (array zero-terminated=1): servers to join through
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Joins a room with `POST /join/{roomIdOrAlias}?via=...`.  The room
 * appears in the room list with the next sync.
 */
void
matrix_client_join_room_async(
	MatrixClient        *self,
	const gchar         *room_id_or_alias,
	const gchar * const *via,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(room_id_or_alias != NULL);
	membership_request(self, matrix_client_join_room_async, "join", room_id_or_alias, NULL, via, cancellable,
	                   callback, user_data);
}

/**
 * matrix_client_join_room_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the joined room id
 */
gchar *
matrix_client_join_room_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_id(self, result, "room_id", error);
}

/**
 * matrix_client_knock_room_async:
 * @self: a #MatrixClient
 * @room_id_or_alias: a room id or alias
 * @reason: (nullable): why you want to join
 * @via: (nullable) (array zero-terminated=1): servers to knock through
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Knocks on a room with `POST /knock/{roomIdOrAlias}`.
 */
void
matrix_client_knock_room_async(
	MatrixClient        *self,
	const gchar         *room_id_or_alias,
	const gchar         *reason,
	const gchar * const *via,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(room_id_or_alias != NULL);
	membership_request(self, matrix_client_knock_room_async, "knock", room_id_or_alias, reason, via, cancellable,
	                   callback, user_data);
}

/**
 * matrix_client_knock_room_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the room id knocked on
 */
gchar *
matrix_client_knock_room_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_id(self, result, "room_id", error);
}

/**
 * matrix_client_leave_room_async:
 * @self: a #MatrixClient
 * @room_id: a room id
 * @reason: (nullable): a reason
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Leaves a room by its id with `POST /rooms/{roomId}/leave` -- also
 * rejecting an invite or withdrawing a knock -- whether or not the client
 * has a #MatrixRoom for it yet (a room just created or joined, which
 * appears with the next sync).  matrix_room_leave_async() is the same for
 * a room the client knows.  @room_id must be a room id (not an alias);
 * anything else fails with %MATRIX_ERROR_INVALID_ARGUMENT and sends
 * nothing.  The room leaves the room list with the next sync.
 *
 * Since: 0.22.6
 */
void
matrix_client_leave_room_async(
	MatrixClient        *self,
	const gchar         *room_id,
	const gchar         *reason,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *url = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *body;
	GError *error;
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(self));

	if (!matrix_id_is_valid_room_id(room_id))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_leave_room_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Not a room id");
		return;
	}
	error = NULL;
	escaped = matrix_http_escape_path_segment(room_id);
	path = g_strconcat("/_matrix/client/v3/rooms/", escaped, "/leave", NULL);
	url = matrix_http_build_url(self->http, path, NULL, &error);
	if (url == NULL)
	{
		g_task_report_error(self, callback, user_data, matrix_client_leave_room_async, error);
		return;
	}
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_leave_room_async);
	body = json_object_new();
	if (reason != NULL)
		json_object_set_string_member(body, "reason", reason);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(node, body);
	matrix_http_request_url_async(self->http, "POST", url, NULL, node, MATRIX_HTTP_FLAG_NONE, cancellable,
	                              on_request_done, task);
}

/**
 * matrix_client_leave_room_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the homeserver took the leave
 *
 * Since: 0.22.6
 */
gboolean
matrix_client_leave_room_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, error);
}

/**
 * matrix_client_resolve_alias_async:
 * @self: a #MatrixClient
 * @alias: a room alias
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Resolves an alias with `GET /directory/room/{roomAlias}`.
 */
void
matrix_client_resolve_alias_async(
	MatrixClient       *self,
	const gchar        *alias,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(alias != NULL);
	if (!matrix_id_is_valid_room_alias(alias))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_resolve_alias_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room alias");
		return;
	}
	escaped = matrix_http_escape_path_segment(alias);
	path = g_strconcat("/_matrix/client/v3/directory/room/", escaped, NULL);
	client_request(self, matrix_client_resolve_alias_async, "GET", path, NULL, NULL, cancellable, callback,
	               user_data);
}

/**
 * matrix_client_resolve_alias_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @servers: (out) (optional) (transfer full) (array zero-terminated=1):
 *   the servers to join through
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the room id
 */
gchar *
matrix_client_resolve_alias_finish(
	MatrixClient *self,
	GAsyncResult *result,
	gchar      ***servers,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	const gchar *room_id;

	if (servers != NULL)
		*servers = NULL;
	root = finish_node(self, result, error);
	if (root == NULL)
		return NULL;
	room_id = matrix_json_object_get_string(json_node_get_object(root), "room_id");
	if (!matrix_id_is_valid_room_id(room_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Response has no valid room_id");
		return NULL;
	}
	if (servers != NULL)
		*servers = matrix_json_array_to_id_strv(matrix_json_get_array(json_node_get_object(root), "servers"),
		                                        matrix_id_is_valid_server_name, 100);
	return g_strdup(room_id);
}

/**
 * matrix_client_query_public_rooms_async:
 * @self: a #MatrixClient
 * @server: (nullable): the server whose directory to list (default: ours)
 * @filter: (nullable): a search term (`filter.generic_search_term`)
 * @limit: the page size (0 for the server default)
 * @since: (nullable): a pagination token from a previous page
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Lists the public room directory with `POST /publicRooms`.
 */
void
matrix_client_query_public_rooms_async(
	MatrixClient       *self,
	const gchar        *server,
	const gchar        *filter,
	guint               limit,
	const gchar        *since,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) query = NULL;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (server != NULL && !matrix_id_is_valid_server_name(server))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_query_public_rooms_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid server name");
		return;
	}
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (server != NULL)
		g_hash_table_insert(query, (gpointer)"server", (gpointer)server);
	body = json_object_new();
	if (limit > 0)
		json_object_set_int_member(body, "limit", limit);
	if (since != NULL)
		json_object_set_string_member(body, "since", since);
	if (filter != NULL)
	{
		JsonObject *f;

		f = json_object_new();
		json_object_set_string_member(f, "generic_search_term", filter);
		json_object_set_object_member(body, "filter", f);
	}
	client_request(self, matrix_client_query_public_rooms_async, "POST", "/_matrix/client/v3/publicRooms", query,
	               body, cancellable, callback, user_data);
}

/**
 * matrix_client_query_public_rooms_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the response (`chunk`,
 *   `next_batch`, ...); its fields are untrusted
 */
JsonNode *
matrix_client_query_public_rooms_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_node(self, result, error);
}

/**
 * matrix_client_search_messages_async:
 * @self: a #MatrixClient
 * @term: the words to search for (1 to 1024 bytes of UTF-8)
 * @room_ids: (nullable) (array zero-terminated=1): only these rooms (at
 *   most %MATRIX_CLIENT_SEARCH_MAX_ROOMS), or %NULL for every room
 * @limit: the page size (0 for the server default, at most 100)
 * @next_batch: (nullable): the `next_batch` of a previous page
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Searches message bodies on the homeserver with `POST /search`
 * (`room_events`, key `content.body`, newest first).  The homeserver
 * searches only what it can read: encrypted rooms never match.  Use it
 * for history this device never synced; the term leaves the device, so a
 * frontend should say so before calling it.  Nothing is stored.
 *
 * |[<!-- language="C" -->
 * const gchar *rooms[] = { "!abc:example.org", NULL };
 * matrix_client_search_messages_async (client, "release notes", rooms, 20, NULL,
 *                                      NULL, on_searched, self);
 * ]|
 */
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
){
	g_autoptr(GHashTable) query = NULL;
	JsonObject *body;
	JsonObject *categories;
	JsonObject *room_events;
	JsonObject *filter;
	JsonArray *keys;
	guint n;
	guint i;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!check_logged_in(self, matrix_client_search_messages_async, callback, user_data))
		return;

	/* 1. The arguments: a bounded term, valid room ids, a bounded page. */
	n = room_ids != NULL ? g_strv_length((gchar **)room_ids) : 0;
	if (term == NULL || *term == '\0' || strlen(term) > 1024 || !g_utf8_validate(term, -1, NULL) ||
	    n > MATRIX_CLIENT_SEARCH_MAX_ROOMS || limit > 100)
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_search_messages_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid search");
		return;
	}
	for (i = 0; i < n; i++)
		if (!matrix_id_is_valid_room_id(room_ids[i]))
		{
			g_task_report_new_error(self, callback, user_data, matrix_client_search_messages_async, MATRIX_ERROR,
			                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room id");
			return;
		}

	/* 2. The body: search_categories.room_events. */
	room_events = json_object_new();
	json_object_set_string_member(room_events, "search_term", term);
	keys = json_array_new();
	json_array_add_string_element(keys, "content.body");
	json_object_set_array_member(room_events, "keys", keys);
	json_object_set_string_member(room_events, "order_by", "recent");
	filter = json_object_new();
	if (limit > 0)
		json_object_set_int_member(filter, "limit", limit);
	if (n > 0)
	{
		JsonArray *rooms = json_array_new();

		for (i = 0; i < n; i++)
			json_array_add_string_element(rooms, room_ids[i]);
		json_object_set_array_member(filter, "rooms", rooms);
	}
	json_object_set_object_member(room_events, "filter", filter);
	categories = json_object_new();
	json_object_set_object_member(categories, "room_events", room_events);
	body = json_object_new();
	json_object_set_object_member(body, "search_categories", categories);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (next_batch != NULL)
		g_hash_table_insert(query, (gpointer)"next_batch", (gpointer)next_batch);
	client_request(self, matrix_client_search_messages_async, "POST", "/_matrix/client/v3/search", query, body,
	               cancellable, callback, user_data);
}

/**
 * matrix_client_search_messages_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the response
 *   (`search_categories.room_events` with `results[].result` events,
 *   `count` and `next_batch`); its fields are untrusted
 */
JsonNode *
matrix_client_search_messages_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_node(self, result, error);
}

/**
 * matrix_client_get_space_hierarchy_async:
 * @self: a #MatrixClient
 * @room_id: the space
 * @from: (nullable): a pagination token
 * @limit: the page size (0 for the server default)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Walks a space with `GET /_matrix/client/v1/rooms/{roomId}/hierarchy`.
 */
void
matrix_client_get_space_hierarchy_async(
	MatrixClient       *self,
	const gchar        *room_id,
	const gchar        *from,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *limit_str = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(room_id != NULL);
	if (!matrix_id_is_valid_room_id(room_id))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_get_space_hierarchy_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room id");
		return;
	}
	escaped = matrix_http_escape_path_segment(room_id);
	path = g_strconcat("/_matrix/client/v1/rooms/", escaped, "/hierarchy", NULL);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (from != NULL)
		g_hash_table_insert(query, (gpointer)"from", (gpointer)from);
	if (limit > 0)
	{
		limit_str = g_strdup_printf("%u", limit);
		g_hash_table_insert(query, (gpointer)"limit", limit_str);
	}
	client_request(self, matrix_client_get_space_hierarchy_async, "GET", path, query, NULL, cancellable,
	               callback, user_data);
}

/**
 * matrix_client_get_space_hierarchy_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the response (`rooms`,
 *   `next_batch`); its fields are untrusted
 */
JsonNode *
matrix_client_get_space_hierarchy_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_node(self, result, error);
}

/**
 * matrix_client_search_user_directory_async:
 * @self: a #MatrixClient
 * @search_term: what to search for
 * @limit: the most results (0 for the server default)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Searches users with `POST /user_directory/search`.
 */
void
matrix_client_search_user_directory_async(
	MatrixClient       *self,
	const gchar        *search_term,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(search_term != NULL);
	body = json_object_new();
	json_object_set_string_member(body, "search_term", search_term);
	if (limit > 0)
		json_object_set_int_member(body, "limit", limit);
	client_request(self, matrix_client_search_user_directory_async, "POST", "/_matrix/client/v3/user_directory/search",
	               NULL, body, cancellable, callback, user_data);
}

/**
 * matrix_client_search_user_directory_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the response (`results`,
 *   `limited`); its fields are untrusted
 */
JsonNode *
matrix_client_search_user_directory_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_node(self, result, error);
}
