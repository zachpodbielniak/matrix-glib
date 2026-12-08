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
 * The token is committed to the store only after the whole batch was
 * processed and persisted; if anything fails (a store error, a malformed
 * response), the batch is retried from the previous token after a
 * back-off, so nothing is ever skipped.  Failures back off exponentially
 * (backoff-ms doubled per failure, capped at 60 s); an invalid access
 * token stops the loop in MATRIX_SYNC_STATE_ERROR for the client to
 * handle (refresh or re-login).  stop() cancels the request in flight
 * and discards its result.
 */

#include "matrix-glib.h"
#include "http/matrix-http-private.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_TOKEN_LEN      (4096)
#define MAX_TO_DEVICE      (1000)
#define MAX_DEVICE_LIST    (10000)

struct _MatrixSyncV2
{
	GObject          parent_instance;

	MatrixClient    *client;      /* weak */
	MatrixSyncState  state;
	gboolean         running;
	GCancellable    *cancellable;
	GSource         *backoff_source;
	gchar           *filter_id;
	gchar           *since;
	guint            timeout_ms;
	guint            backoff_ms;
	guint            failures;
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

/* ── Provider interface ──────────────────────────────────────────────── */

static void
matrix_sync_v2_start(
	MatrixSyncProvider *provider
){
	MatrixSyncV2 *self;
	g_autoptr(GError) error = NULL;

	self = MATRIX_SYNC_V2(provider);
	if (self->running || self->client == NULL)
		return;
	self->running = TRUE;
	self->failures = 0;
	g_clear_error(&self->last_error);
	g_clear_object(&self->cancellable);
	self->cancellable = g_cancellable_new();

	/* Resume from the stored token, if any. */
	g_free(self->since);
	self->since = matrix_store_get_sync_token(matrix_client_get_store(self->client), &error);
	set_state(self, self->since != NULL ? MATRIX_SYNC_STATE_SYNCING : MATRIX_SYNC_STATE_INITIAL);
	ensure_filter(self);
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
	clear_backoff(self);
	set_state(self, MATRIX_SYNC_STATE_STOPPED);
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
	clear_backoff(self);
	if (self->client != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->client), (gpointer *)&self->client);
		self->client = NULL;
	}
	G_OBJECT_CLASS(matrix_sync_v2_parent_class)->dispose(object);
}

static void
matrix_sync_v2_finalize(
	GObject *object
){
	MatrixSyncV2 *self;

	self = MATRIX_SYNC_V2(object);
	g_clear_object(&self->cancellable);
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
	self->timeout_ms = MATRIX_SYNC_V2_DEFAULT_TIMEOUT_MS;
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

	delay = (guint64)self->backoff_ms << MIN(self->failures, 16u);
	delay = MIN(delay, (guint64)MATRIX_SYNC_V2_MAX_BACKOFF_MS);
	self->failures++;
	g_debug("Sync failed (%s); retrying in %u ms", error->message, (guint)delay);
	set_state(self, MATRIX_SYNC_STATE_BACKOFF);
	clear_backoff(self);
	self->backoff_source = g_timeout_source_new((guint)delay);
	g_source_set_callback(self->backoff_source, on_backoff_done, self, NULL);
	g_source_attach(self->backoff_source, NULL);
}

/* ── Filter ──────────────────────────────────────────────────────────── */

static gboolean
valid_token(
	const gchar *token
){
	const gchar *p;

	if (token == NULL || *token == '\0' || strlen(token) > MAX_TOKEN_LEN)
		return FALSE;
	for (p = token; *p != '\0'; p++)
		if ((guchar)*p < 0x20 || *p == 0x7f)
			return FALSE;
	return TRUE;
}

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
	if (!valid_token(filter_id) || strlen(filter_id) > 255 || strchr(filter_id, '{') != NULL)
	{
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Filter response has no valid filter_id"));
		return;
	}
	g_free(self->filter_id);
	self->filter_id = g_strdup(filter_id);
	if (!matrix_store_set_filter_id(matrix_client_get_store(self->client), filter_id, &error))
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
	g_autoptr(GError) error = NULL;
	const gchar *user_id;

	if (self->filter_id == NULL)
		self->filter_id = matrix_store_get_filter_id(matrix_client_get_store(self->client), &error);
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
	                        "\"timeline\":{\"lazy_load_members\":true,\"limit\":50}}}", NULL);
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
	JsonArray *events;
	JsonObject *device_lists;
	JsonObject *counts;
	JsonNode *fallback_node;
	guint i;

	/* to_device: each event checked for shape, then handed on. */
	events = matrix_json_get_array(matrix_json_get_object(response, "to_device"), "events");
	for (i = 0; events != NULL && i < json_array_get_length(events) && i < MAX_TO_DEVICE; i++)
	{
		JsonNode *element;
		JsonObject *event;
		const gchar *type;

		element = json_array_get_element(events, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		event = json_node_get_object(element);
		type = matrix_json_object_get_string(event, "type");
		if (type == NULL || *type == '\0' || strlen(type) > 255 ||
		    !matrix_id_is_valid_user_id(matrix_json_object_get_string(event, "sender")) ||
		    matrix_json_get_object(event, "content") == NULL)
		{
			g_debug("Skipping a malformed to-device event");
			continue;
		}
		g_signal_emit_by_name(self, "to-device-event", event);
	}

	/* device_lists: changed / left user ids. */
	device_lists = matrix_json_get_object(response, "device_lists");
	if (device_lists != NULL)
	{
		g_auto(GStrv) changed = NULL;
		g_auto(GStrv) left = NULL;

		changed = matrix_json_array_to_id_strv(matrix_json_get_array(device_lists, "changed"),
		                                       matrix_id_is_valid_user_id, MAX_DEVICE_LIST);
		left = matrix_json_array_to_id_strv(matrix_json_get_array(device_lists, "left"),
		                                    matrix_id_is_valid_user_id, MAX_DEVICE_LIST);
		if (changed[0] != NULL || left[0] != NULL)
			g_signal_emit_by_name(self, "device-lists-changed", changed, left);
	}

	/* One-time key counts (non-negative integers only) and fallback keys. */
	counts = matrix_json_get_object(response, "device_one_time_keys_count");
	fallback_node = json_object_get_member(response, "device_unused_fallback_key_types");
	if (counts != NULL || fallback_node != NULL)
	{
		g_autoptr(JsonObject) clean = NULL;
		g_auto(GStrv) fallback = NULL;

		clean = json_object_new();
		if (counts != NULL)
		{
			JsonObjectIter iter;
			const gchar *algorithm;
			JsonNode *value;

			json_object_iter_init(&iter, counts);
			while (json_object_iter_next(&iter, &algorithm, &value))
			{
				gint64 n;

				if (strlen(algorithm) <= 255 && matrix_json_object_get_int(counts, algorithm, &n) && n >= 0)
					json_object_set_int_member(clean, algorithm, n);
			}
		}
		if (fallback_node != NULL && JSON_NODE_HOLDS_ARRAY(fallback_node))
			fallback = matrix_json_array_to_id_strv(json_node_get_array(fallback_node), NULL, 100);
		g_signal_emit_by_name(self, "one-time-keys-count", clean, fallback);
	}
}

/* ── /sync ───────────────────────────────────────────────────────────── */

static void
on_sync(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSyncV2) self = NULL;
	g_autoptr(JsonNode) root = NULL;
	JsonObject *response;
	const gchar *next_batch;
	gboolean initial;
	GError *error;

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
	response = json_node_get_object(root);
	next_batch = matrix_json_object_get_string(response, "next_batch");
	if (!valid_token(next_batch))
	{
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Sync response has no valid next_batch"));
		return;
	}

	/* 1. Hand the E2EE sections to their consumer first: room keys that
	 *    arrive in this batch must be in place before its timeline is
	 *    decrypted.  (If the batch then fails, it is retried; to-device
	 *    handling tolerates seeing an event twice.) */
	emit_e2ee_signals(self, response);
	if (!self->running || self->client == NULL)
		return;

	/* 2. Rooms, presence, account data: all persisted, or nothing is
	 *    committed. */
	if (!matrix_client_process_sync_internal(self->client, response, &error))
	{
		fail(self, error);
		return;
	}

	/* 3. Only now commit the token. */
	if (!matrix_store_set_sync_token(matrix_client_get_store(self->client), next_batch, &error))
	{
		fail(self, error);
		return;
	}
	initial = self->since == NULL;
	g_free(self->since);
	self->since = g_strdup(next_batch);
	self->failures = 0;
	g_clear_error(&self->last_error);
	set_state(self, MATRIX_SYNC_STATE_SYNCING);
	g_signal_emit_by_name(self, "synced", initial);
	if (self->running)
		request_sync(self);
}

static void
request_sync(
	MatrixSyncV2 *self
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *timeout = NULL;

	if (!self->running || self->client == NULL)
		return;
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (self->filter_id != NULL)
		g_hash_table_insert(query, (gpointer)"filter", self->filter_id);
	if (self->since != NULL)
		g_hash_table_insert(query, (gpointer)"since", self->since);
	/* The first sync returns at once; later ones long-poll. */
	timeout = g_strdup_printf("%u", self->since != NULL ? self->timeout_ms : 0);
	g_hash_table_insert(query, (gpointer)"timeout", timeout);
	if (self->full_state)
	{
		g_hash_table_insert(query, (gpointer)"full_state", (gpointer)"true");
		self->full_state = FALSE;
	}
	/* The long-poll gets its own limit: the server's timeout plus a
	 * margin (at least the transport's own timeout, and 30 s).  The
	 * initial sync may legitimately take minutes: no limit. */
	{
		MatrixHttp *http;
		guint limit_ms;
		guint margin_ms;

		http = matrix_client_get_http(self->client);
		margin_ms = MAX(MATRIX_SYNC_V2_TIMEOUT_MARGIN_MS, matrix_http_get_timeout(http) * 1000);
		limit_ms = self->since != NULL ? self->timeout_ms + margin_ms : MATRIX_HTTP_TIMEOUT_NONE;
		matrix_http_request_with_timeout_internal(http, "GET", "/_matrix/client/v3/sync", query, NULL,
		                                          MATRIX_HTTP_FLAG_NO_RETRY, limit_ms, self->cancellable, on_sync,
		                                          g_object_ref(self));
	}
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
