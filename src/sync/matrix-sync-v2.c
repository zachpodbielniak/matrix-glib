/* matrix-sync-v2.c - /sync long-polling (sync v2)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The loop:
 *
 *   start -> filter (stored id, or POST /user/{userId}/filter with lazy
 *   loading) -> GET /sync (since, timeout, filter) -> process -> emit
 *   E2EE signals -> commit next_batch -> GET /sync ...
 *
 * The rooms of a batch are applied in chunks that yield to the main
 * loop (matrix_client_process_sync_async_internal()), each chunk one
 * store batch; the token is written with the last chunk, in the same
 * store batch, so it is durable exactly when everything it covers is.
 * If anything fails (a store error, a malformed
 * response), the batch is retried from the previous token after a
 * back-off, so nothing is ever skipped.  Failures back off exponentially
 * (backoff-ms doubled per failure, capped at 60 s); an invalid access
 * token stops the loop in MATRIX_SYNC_STATE_ERROR for the client to
 * handle (refresh or re-login).  stop() cancels the request in flight
 * and discards its result.
 */

#include "matrix-glib.h"
#include "client/matrix-client-private.h"
#include "http/matrix-http-private.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"
#include "util/matrix-source.h"
#include "sync/matrix-sync-private.h"
#include "store/matrix-store-writer-private.h"

#include <string.h>

/* Version of the uploaded filter's shape; bump when it changes. */
#define FILTER_VERSION_KEY "matrix.filter_version"
#define FILTER_VERSION     "2"


struct _MatrixSyncV2
{
	GObject          parent_instance;

	MatrixClient    *client;      /* weak */
	MatrixSyncState  state;
	gboolean         running;
	GCancellable    *cancellable;
	GCancellable    *request_cancel; /* the sync request in flight, or NULL */
	GSource         *backoff_source;
	gchar           *filter_id;
	gchar           *since;
	guint            timeout_ms;
	guint            initial_timeout_ms; /* first /sync (no since) */
	guint            backoff_ms;
	guint            failures;
	gboolean         catch_up;     /* started, woken or failed: the next request does not wait for news */
	gboolean         full_state;
	GError          *last_error;
};

enum
{
	PROP_0,
	PROP_STATE,
	PROP_TIMEOUT_MS,
	PROP_BACKOFF_MS,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

static void matrix_sync_v2_provider_init(MatrixSyncProviderInterface *iface);
static void request_sync(MatrixSyncV2 *self);
static void ensure_filter(MatrixSyncV2 *self);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixSyncV2, matrix_sync_v2, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_SYNC_PROVIDER, matrix_sync_v2_provider_init))

static void
set_state(
	MatrixSyncV2   *self,
	MatrixSyncState state
){
	if (self->state == state)
		return;
	self->state = state;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_STATE]);
}

static void
clear_backoff(
	MatrixSyncV2 *self
){
	if (self->backoff_source != NULL)
	{
		g_source_destroy(self->backoff_source);
		g_clear_pointer(&self->backoff_source, g_source_unref);
	}
}

/* Ends the sync request in flight; its answer is not looked at. */
static void
cancel_request(
	MatrixSyncV2 *self
){
	g_autoptr(GCancellable) request = g_steal_pointer(&self->request_cancel);

	if (request != NULL)
		g_cancellable_cancel(request);
}

static gboolean on_backoff_done(gpointer user_data);
static void request_sync(MatrixSyncV2 *self);

/* ── Provider interface ──────────────────────────────────────────────── */

/* What start reads from the store, in this order. */
static const gchar * const start_keys[] = {
	MATRIX_STORE_KEY_SYNC_TOKEN,
	FILTER_VERSION_KEY,
	MATRIX_STORE_KEY_FILTER_ID,
	NULL
};

/* The stored position and filter, read on the store's thread: resume. */
static void
on_start_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSyncV2) self = MATRIX_SYNC_V2(user_data);
	g_autoptr(GPtrArray) values = NULL;
	g_autoptr(GError) error = NULL;

	values = matrix_store_read_values_finish_internal(MATRIX_STORE(source), result, &error);
	/* stopped (or stopped and started again) meanwhile: not ours */
	if (values == NULL || !self->running || self->client == NULL || self->cancellable == NULL ||
	    g_cancellable_is_cancelled(self->cancellable))
		return;

	/* Resume from the stored token, if any. */
	g_free(self->since);
	self->since = g_strdup(g_ptr_array_index(values, 0));

	/* A filter stored by an older release lacks fields this one needs
	 * (unread_thread_notifications): upload a new one. */
	if (self->filter_id == NULL && g_strcmp0(g_ptr_array_index(values, 1), FILTER_VERSION) == 0)
		self->filter_id = g_strdup(g_ptr_array_index(values, 2));

	if (self->since == NULL)
		matrix_sync_progress_begin_load_internal(matrix_client_get_sync_progress(self->client));
	set_state(self, self->since != NULL ? MATRIX_SYNC_STATE_SYNCING : MATRIX_SYNC_STATE_INITIAL);
	ensure_filter(self);
}

static void
matrix_sync_v2_start(
	MatrixSyncProvider *provider
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(provider);
	if (self->running || self->client == NULL)
		return;
	self->running = TRUE;
	self->failures = 0;
	self->catch_up = TRUE;
	g_clear_error(&self->last_error);
	g_clear_object(&self->cancellable);
	self->cancellable = g_cancellable_new();

	/* Running from here on, and the state says so at once: SYNCING
	 * until the stored position is read (a few milliseconds), then
	 * INITIAL if there was none.  Resuming, by far the usual start, so
	 * never flashes a first sync (state or load) it is not doing. */
	set_state(self, MATRIX_SYNC_STATE_SYNCING);

	/* The stored position and filter id are read on the store's thread,
	 * never on the client's context; the loop starts when they are in. */
	matrix_store_read_values_async_internal(matrix_client_get_store(self->client), start_keys, self->cancellable,
	                                        on_start_read, g_object_ref(self));
}

static void
matrix_sync_v2_stop(
	MatrixSyncProvider *provider
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(provider);
	self->running = FALSE;
	if (self->cancellable != NULL)
		g_cancellable_cancel(self->cancellable);
	cancel_request(self);
	clear_backoff(self);
	if (self->client != NULL)
		matrix_sync_progress_stop_internal(matrix_client_get_sync_progress(self->client));
	set_state(self, MATRIX_SYNC_STATE_STOPPED);
}

static void
matrix_sync_v2_wake(
	MatrixSyncProvider *provider
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(provider);
	if (!self->running || self->client == NULL)
		return;
	/* a request on its way may be one of many that failed while nobody
	 * was there: should the next fail as well, it is tried again soon */
	self->failures = 0;
	self->catch_up = TRUE;
	if (self->backoff_source != NULL)
	{
		clear_backoff(self);
		on_backoff_done(self);
	}
	else if (self->request_cancel != NULL)
	{
		cancel_request(self);
		request_sync(self);
	}
}

static MatrixSyncState
matrix_sync_v2_get_state_impl(
	MatrixSyncProvider *provider
){
	return MATRIX_SYNC_V2(provider)->state;
}

static void
matrix_sync_v2_provider_init(
	MatrixSyncProviderInterface *iface
){
	iface->start = matrix_sync_v2_start;
	iface->stop = matrix_sync_v2_stop;
	iface->get_state = matrix_sync_v2_get_state_impl;
	iface->wake = matrix_sync_v2_wake;
}

/* ── GObject ─────────────────────────────────────────────────────────── */

static void
matrix_sync_v2_dispose(
	GObject *object
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(object);
	self->running = FALSE;
	if (self->cancellable != NULL)
		g_cancellable_cancel(self->cancellable);
	cancel_request(self);
	clear_backoff(self);
	if (self->client != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->client), (gpointer *)&self->client);
		self->client = NULL;
	}
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_sync_v2_parent_class)->dispose(object);
}

static void
matrix_sync_v2_finalize(
	GObject *object
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(object);
	g_clear_object(&self->cancellable);
	g_clear_object(&self->request_cancel);
	g_free(self->filter_id);
	g_free(self->since);
	g_clear_error(&self->last_error);
	G_OBJECT_CLASS(matrix_sync_v2_parent_class)->finalize(object);
}

static void
matrix_sync_v2_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(object);
	switch (prop_id)
	{
	case PROP_STATE:
		g_value_set_enum(value, self->state);
		break;
	case PROP_TIMEOUT_MS:
		g_value_set_uint(value, self->timeout_ms);
		break;
	case PROP_BACKOFF_MS:
		g_value_set_uint(value, self->backoff_ms);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_sync_v2_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(object);
	switch (prop_id)
	{
	case PROP_TIMEOUT_MS:
		matrix_sync_v2_set_timeout_ms(self, g_value_get_uint(value));
		break;
	case PROP_BACKOFF_MS:
		matrix_sync_v2_set_backoff_ms(self, g_value_get_uint(value));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_sync_v2_class_init(
	MatrixSyncV2Class *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_sync_v2_dispose;
	object_class->finalize = matrix_sync_v2_finalize;
	object_class->get_property = matrix_sync_v2_get_property;
	object_class->set_property = matrix_sync_v2_set_property;

	g_object_class_override_property(object_class, PROP_STATE, "state");
	properties[PROP_STATE] = g_object_class_find_property(object_class, "state");
	/**
	 * MatrixSyncV2:timeout-ms:
	 *
	 * Long-poll timeout of incremental syncs.
	 */
	properties[PROP_TIMEOUT_MS] = g_param_spec_uint("timeout-ms", NULL, NULL, 0, 600000,
		MATRIX_SYNC_V2_DEFAULT_TIMEOUT_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixSyncV2:backoff-ms:
	 *
	 * Base delay after a failed sync, doubled per consecutive failure
	 * (capped at %MATRIX_SYNC_V2_MAX_BACKOFF_MS).
	 */
	properties[PROP_BACKOFF_MS] = g_param_spec_uint("backoff-ms", NULL, NULL, 1, MATRIX_SYNC_V2_MAX_BACKOFF_MS,
		1000, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_property(object_class, PROP_TIMEOUT_MS, properties[PROP_TIMEOUT_MS]);
	g_object_class_install_property(object_class, PROP_BACKOFF_MS, properties[PROP_BACKOFF_MS]);
}

static void
matrix_sync_v2_init(
	MatrixSyncV2 *self
){
	matrix_context_capture(G_OBJECT(self));
	self->timeout_ms = MATRIX_SYNC_V2_DEFAULT_TIMEOUT_MS;
	self->initial_timeout_ms = MATRIX_SYNC_INITIAL_TIMEOUT_MS;
	self->backoff_ms = 1000;
}

/**
 * matrix_sync_v2_new:
 * @client: the client to feed
 *
 * Creates a sync v2 provider for @client (which holds only a weak
 * reference back).  #MatrixClient creates one itself; use this only to
 * drive sync by hand.
 *
 * Returns: (transfer full): a new #MatrixSyncV2
 */
MatrixSyncV2 *
matrix_sync_v2_new(
	MatrixClient *client
){
	MatrixSyncV2 *self;

	g_return_val_if_fail(MATRIX_IS_CLIENT(client), NULL);
	self = g_object_new(MATRIX_TYPE_SYNC_V2, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_client_get_main_context(client));
	self->client = client;
	g_object_add_weak_pointer(G_OBJECT(client), (gpointer *)&self->client);
	return self;
}

/* ── Failure handling ────────────────────────────────────────────────── */

static gboolean
on_backoff_done(
	gpointer user_data
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(user_data);
	g_clear_pointer(&self->backoff_source, g_source_unref);
	if (!self->running)
		return G_SOURCE_REMOVE;
	set_state(self, self->since != NULL ? MATRIX_SYNC_STATE_SYNCING : MATRIX_SYNC_STATE_INITIAL);
	ensure_filter(self);
	return G_SOURCE_REMOVE;
}

/*
 * fail:
 * Records @error.  An invalid token stops the loop (ERROR); anything
 * else backs off exponentially and retries from the same token.
 */
static void
fail(
	MatrixSyncV2 *self,
	GError       *error
){
	guint64 delay;

	g_clear_error(&self->last_error);
	self->last_error = error;
	if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNKNOWN_TOKEN) ||
	    g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_MISSING_TOKEN))
	{
		g_debug("Sync stopped: %s", error->message);
		self->running = FALSE;
		set_state(self, MATRIX_SYNC_STATE_ERROR);
		return;
	}

	self->catch_up = TRUE;
	delay = (guint64)self->backoff_ms << MIN(self->failures, 16u);
	delay = MIN(delay, (guint64)MATRIX_SYNC_V2_MAX_BACKOFF_MS);
	self->failures++;
	g_debug("Sync failed (%s); retrying in %u ms", error->message, (guint)delay);
	if (self->client != NULL)
		matrix_sync_progress_set_stage_internal(matrix_client_get_sync_progress(self->client), MATRIX_SYNC_STAGE_IDLE);
	set_state(self, MATRIX_SYNC_STATE_BACKOFF);
	clear_backoff(self);
	self->backoff_source = g_timeout_source_new((guint)delay);
	g_source_set_callback(self->backoff_source, on_backoff_done, self, NULL);
	g_source_attach(self->backoff_source, matrix_context_of(G_OBJECT(self)));
}

/* ── Filter ──────────────────────────────────────────────────────────── */

static void
on_filter_uploaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSyncV2) self = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	const gchar *filter_id;

	self = MATRIX_SYNC_V2(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED) || !self->running || self->client == NULL)
	{
		g_clear_error(&error);
		return;
	}
	if (root == NULL)
	{
		fail(self, error);
		return;
	}
	filter_id = matrix_json_object_get_string(json_node_get_object(root), "filter_id");
	if (!matrix_sync_token_is_valid_internal(filter_id) || strlen(filter_id) > 255 || strchr(filter_id, '{') != NULL)
	{
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Filter response has no valid filter_id"));
		return;
	}
	g_free(self->filter_id);
	self->filter_id = g_strdup(filter_id);
	if (!matrix_store_set_filter_id(matrix_client_get_store(self->client), filter_id, &error) ||
	    !matrix_store_set_value(matrix_client_get_store(self->client), FILTER_VERSION_KEY, FILTER_VERSION, &error))
	{
		g_debug("Could not store the filter id: %s", error->message);
		g_clear_error(&error);
	}
	request_sync(self);
}

/*
 * ensure_filter:
 * Uses the stored filter id, or uploads the filter (lazy-loaded members
 * in state and timeline) once and stores its id.
 */
static void
ensure_filter(
	MatrixSyncV2 *self
){
	g_autoptr(JsonNode) body = NULL;
	g_autofree gchar *user = NULL;
	g_autofree gchar *path = NULL;
	const gchar *user_id;

	/* start read the stored filter id (on_start_read()); without one,
	 * or after a failed upload, upload it now */
	if (self->filter_id != NULL)
	{
		request_sync(self);
		return;
	}
	user_id = matrix_client_get_user_id(self->client);
	if (user_id == NULL)
	{
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not logged in"));
		return;
	}
	body = json_from_string("{\"room\":{\"state\":{\"lazy_load_members\":true},"
	                        "\"timeline\":{\"lazy_load_members\":true,\"limit\":50,"
	                        "\"unread_thread_notifications\":true}}}", NULL);
	user = matrix_http_escape_path_segment(user_id);
	path = g_strconcat("/_matrix/client/v3/user/", user, "/filter", NULL);
	matrix_http_request_async(matrix_client_get_http(self->client), "POST", path, NULL, body,
	                          MATRIX_HTTP_FLAG_NONE, self->cancellable, on_filter_uploaded, g_object_ref(self));
}

/* ── E2EE signals ────────────────────────────────────────────────────── */

static void
emit_e2ee_signals(
	MatrixSyncV2 *self,
	JsonObject   *response
){
	matrix_sync_emit_e2ee_internal(MATRIX_SYNC_PROVIDER(self),
	                               matrix_json_get_array(matrix_json_get_object(response, "to_device"), "events"),
	                               matrix_json_get_object(response, "device_lists"),
	                               matrix_json_get_object(response, "device_one_time_keys_count"),
	                               json_object_get_member(response, "device_unused_fallback_key_types"));
}

/* ── /sync ───────────────────────────────────────────────────────────── */

/* How many rooms a /sync response carries, over all four sections. */
static guint
count_rooms(
	JsonObject *response
){
	static const gchar * const sections[] = { "join", "invite", "knock", "leave" };
	JsonObject *rooms;
	guint total;
	guint i;

	rooms = matrix_json_get_object(response, "rooms");
	total = 0;
	for (i = 0; i < G_N_ELEMENTS(sections); i++)
	{
		JsonObject *list;

		list = matrix_json_get_object(rooms, sections[i]);
		if (list != NULL)
			total += json_object_get_size(list);
	}
	return total;
}

/*
 * SyncBatch:
 * One /sync answer while its rooms are applied in chunks.
 */
typedef struct
{
	MatrixSyncV2 *self;
	JsonNode     *root;
	gchar        *next_batch;
} SyncBatch;

static void
sync_batch_free(
	SyncBatch *batch
){
	g_object_unref(batch->self);
	json_node_unref(batch->root);
	g_free(batch->next_batch);
	g_free(batch);
}

static void
on_processed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	SyncBatch *batch;
	MatrixSyncV2 *self;
	MatrixSyncProgress *progress;
	GError *error;
	gboolean initial;

	batch = user_data;
	self = batch->self;
	error = NULL;
	if (!matrix_client_process_sync_finish_internal(MATRIX_CLIENT(source), result, &error))
	{
		if (!g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED) && self->running && self->client != NULL)
			fail(self, error);
		else
			g_clear_error(&error);
		sync_batch_free(batch);
		return;
	}
	if (!self->running || self->client == NULL)
	{
		sync_batch_free(batch);
		return;
	}

	/* 3. The token was committed with the batch's last rooms. */
	initial = self->since == NULL;
	g_free(self->since);
	self->since = g_steal_pointer(&batch->next_batch);
	self->failures = 0;
	self->catch_up = FALSE;
	g_clear_error(&self->last_error);
	progress = matrix_client_get_sync_progress(self->client);
	matrix_sync_progress_finish_load_internal(progress);
	matrix_sync_progress_set_stage_internal(progress, MATRIX_SYNC_STAGE_IDLE);
	set_state(self, MATRIX_SYNC_STATE_SYNCING);
	g_signal_emit_by_name(self, "synced", initial);
	if (self->running)
		request_sync(self);
	sync_batch_free(batch);
}

static void
on_sync(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSyncV2) self = NULL;
	g_autoptr(JsonNode) root = NULL;
	MatrixSyncProgress *progress;
	JsonObject *response;
	const gchar *next_batch;
	const gchar *commit_kv[3];
	SyncBatch *batch;
	GError *error;

	self = MATRIX_SYNC_V2(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED) || !self->running || self->client == NULL)
	{
		g_clear_error(&error);
		return;
	}
	g_clear_object(&self->request_cancel);
	if (root == NULL)
	{
		fail(self, error);
		return;
	}
	response = json_node_get_object(root);
	next_batch = matrix_json_object_get_string(response, "next_batch");
	if (!matrix_sync_token_is_valid_internal(next_batch))
	{
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Sync response has no valid next_batch"));
		return;
	}
	progress = matrix_client_get_sync_progress(self->client);

	/* 1. Hand the E2EE sections to their consumer first: room keys that
	 *    arrive in this batch must be in place before its timeline is
	 *    decrypted.  (If the batch then fails, it is retried; to-device
	 *    handling tolerates seeing an event twice.) */
	matrix_sync_progress_set_stage_internal(progress, MATRIX_SYNC_STAGE_ENCRYPTION);
	emit_e2ee_signals(self, response);
	if (!self->running || self->client == NULL)
		return;

	/* 2. Rooms, presence, account data, in chunks that yield to the main
	 *    loop; the token is written with the last chunk, in its store
	 *    batch: all persisted, or the token is not committed. */
	matrix_sync_progress_set_total_internal(progress, count_rooms(response));
	matrix_sync_progress_set_stage_internal(progress, MATRIX_SYNC_STAGE_ROOMS);
	commit_kv[0] = MATRIX_STORE_KEY_SYNC_TOKEN;
	commit_kv[1] = next_batch;
	commit_kv[2] = NULL;
	batch = g_new0(SyncBatch, 1);
	batch->self = g_object_ref(self);
	batch->root = json_node_ref(root);
	batch->next_batch = g_strdup(next_batch);
	matrix_client_process_sync_async_internal(self->client, response, commit_kv, self->cancellable, on_processed,
	                                          batch);
}

static void
request_sync(
	MatrixSyncV2 *self
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *timeout = NULL;
	guint wait_ms;

	if (!self->running || self->client == NULL)
		return;
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (self->filter_id != NULL)
		g_hash_table_insert(query, (gpointer)"filter", self->filter_id);
	if (self->since != NULL)
		g_hash_table_insert(query, (gpointer)"since", self->since);
	/* The first sync returns at once; later ones long-poll.  The one
	 * after a start, a failure or matrix_client_wake() does so too: with
	 * nothing new, only an answer tells that the server is there. */
	wait_ms = self->catch_up ? 0 : self->timeout_ms;
	timeout = g_strdup_printf("%u", self->since != NULL ? wait_ms : 0);
	g_hash_table_insert(query, (gpointer)"timeout", timeout);
	/* what the server is told about our presence (matrix_client_set_sync_presence()) */
	if (matrix_client_get_sync_presence_param_internal(self->client) != NULL)
		g_hash_table_insert(query, (gpointer)"set_presence",
		                    (gpointer)matrix_client_get_sync_presence_param_internal(self->client));
	if (self->full_state)
	{
		g_hash_table_insert(query, (gpointer)"full_state", (gpointer)"true");
		self->full_state = FALSE;
	}
	/* The long-poll gets its own limit: the server's timeout plus a
	 * margin (at least the transport's own timeout, and 30 s).  The
	 * initial sync may legitimately take minutes, so it gets the
	 * generous MATRIX_SYNC_INITIAL_TIMEOUT_MS -- never none, or a
	 * connection that died during it waited for ever (#814). */
	{
		MatrixHttp *http;
		guint limit_ms;
		guint margin_ms;

		http = matrix_client_get_http(self->client);
		margin_ms = MAX(MATRIX_SYNC_V2_TIMEOUT_MARGIN_MS, matrix_http_get_timeout(http) * 1000);
		limit_ms = self->since != NULL ? self->timeout_ms + margin_ms : self->initial_timeout_ms;
		matrix_sync_progress_set_stage_internal(matrix_client_get_sync_progress(self->client),
		                                        MATRIX_SYNC_STAGE_WAITING);
		g_clear_object(&self->request_cancel);
		self->request_cancel = g_cancellable_new();
		matrix_http_request_with_timeout_internal(http, "GET", "/_matrix/client/v3/sync", query, NULL,
		                                          MATRIX_HTTP_FLAG_NO_RETRY, limit_ms, self->request_cancel, on_sync,
		                                          g_object_ref(self));
	}
}

void
matrix_sync_v2_set_initial_timeout_internal(
	MatrixSyncV2 *self,
	guint         timeout_ms
){
	g_return_if_fail(MATRIX_IS_SYNC_V2(self));
	self->initial_timeout_ms = MAX(timeout_ms, 1u);
}

/* ── Public accessors ────────────────────────────────────────────────── */

/**
 * matrix_sync_v2_get_timeout_ms:
 * @self: a #MatrixSyncV2
 *
 * Returns: the long-poll timeout in milliseconds
 */
guint
matrix_sync_v2_get_timeout_ms(
	MatrixSyncV2 *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_V2(self), 0);
	return self->timeout_ms;
}

/**
 * matrix_sync_v2_set_timeout_ms:
 * @self: a #MatrixSyncV2
 * @timeout_ms: the long-poll timeout (0..600000 ms)
 *
 * Sets #MatrixSyncV2:timeout-ms.
 */
void
matrix_sync_v2_set_timeout_ms(
	MatrixSyncV2 *self,
	guint         timeout_ms
){
	g_return_if_fail(MATRIX_IS_SYNC_V2(self));
	timeout_ms = MIN(timeout_ms, 600000u);
	if (self->timeout_ms == timeout_ms)
		return;
	self->timeout_ms = timeout_ms;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_TIMEOUT_MS]);
}

/**
 * matrix_sync_v2_get_backoff_ms:
 * @self: a #MatrixSyncV2
 *
 * Returns: the base back-off delay in milliseconds
 */
guint
matrix_sync_v2_get_backoff_ms(
	MatrixSyncV2 *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_V2(self), 0);
	return self->backoff_ms;
}

/**
 * matrix_sync_v2_set_backoff_ms:
 * @self: a #MatrixSyncV2
 * @backoff_ms: base back-off delay (1..60000 ms)
 *
 * Sets #MatrixSyncV2:backoff-ms.
 */
void
matrix_sync_v2_set_backoff_ms(
	MatrixSyncV2 *self,
	guint         backoff_ms
){
	g_return_if_fail(MATRIX_IS_SYNC_V2(self));
	backoff_ms = CLAMP(backoff_ms, 1u, (guint)MATRIX_SYNC_V2_MAX_BACKOFF_MS);
	if (self->backoff_ms == backoff_ms)
		return;
	self->backoff_ms = backoff_ms;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_BACKOFF_MS]);
}

/**
 * matrix_sync_v2_request_full_state:
 * @self: a #MatrixSyncV2
 *
 * Makes the next request carry `full_state=true`.
 */
void
matrix_sync_v2_request_full_state(
	MatrixSyncV2 *self
){
	g_return_if_fail(MATRIX_IS_SYNC_V2(self));
	self->full_state = TRUE;
}

/**
 * matrix_sync_v2_get_filter_id:
 * @self: a #MatrixSyncV2
 *
 * Returns: (nullable): the filter id in use, or %NULL before upload
 */
const gchar *
matrix_sync_v2_get_filter_id(
	MatrixSyncV2 *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_V2(self), NULL);
	return self->filter_id;
}

/**
 * matrix_sync_v2_get_since:
 * @self: a #MatrixSyncV2
 *
 * Returns: (nullable): the last committed token, or %NULL
 */
const gchar *
matrix_sync_v2_get_since(
	MatrixSyncV2 *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_V2(self), NULL);
	return self->since;
}

/**
 * matrix_sync_v2_get_last_error:
 * @self: a #MatrixSyncV2
 *
 * Returns: (transfer none) (nullable): the error behind the last
 *   %MATRIX_SYNC_STATE_BACKOFF or %MATRIX_SYNC_STATE_ERROR, or %NULL
 */
const GError *
matrix_sync_v2_get_last_error(
	MatrixSyncV2 *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_V2(self), NULL);
	return self->last_error;
}
