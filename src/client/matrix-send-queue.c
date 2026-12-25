/* matrix-send-queue.c - ordered, retrying outgoing event queue with local echo
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * One FIFO per room, one request in flight per room, so messages arrive
 * in the order they were sent.  Each entry owns a transaction id that is
 * reused across retries (the endpoint is idempotent per txn id).
 *
 * Failure handling: transport errors, HTTP 5xx and 429 are retried with
 * exponential back-off up to max-retries; anything else (and running out
 * of retries) puts the echo into MATRIX_SEND_STATE_FAILED and blocks the
 * room's queue until the application retries or cancels it, so later
 * messages never overtake a failed one.
 *
 * That holds for encrypting, too: the encryptor asks the server for
 * members, devices and keys, and a recipient's device that could not be
 * given the key because one of those requests failed would never read the
 * message.  Such an entry is encrypted again after the same back-off.
 *
 * Encryption: if the room is encrypted when an entry is about to be
 * sent, its content goes through the client's MatrixEncryptor; with no
 * encryptor the entry fails with MATRIX_ERROR_UNTRUSTED and no request
 * is made.  The encrypted content is cached so a retry re-sends the same
 * ciphertext under the same txn id.  m.relates_to stays in the clear, as
 * the spec requires for relations of encrypted events.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define MAX_BACKOFF_MS (60000)

typedef struct
{
	MatrixSendQueue *queue;      /* back pointer (the queue owns entries) */
	MatrixRoom      *room;
	gchar           *room_id;
	gchar           *event_type;
	gchar           *txn;
	JsonObject      *content;
	JsonObject      *encrypted;
	MatrixEvent     *echo;
	guint            attempts;
	GSource         *retry_source;
	gboolean         waiting;    /* back-off timer running */
} Entry;

struct _MatrixSendQueue
{
	GObject       parent_instance;

	MatrixClient *client;        /* weak */
	GHashTable   *rooms;         /* room id -> GQueue of Entry* */
	GCancellable *cancellable;
	guint         max_retries;
	guint         backoff_ms;
};

enum
{
	PROP_0,
	PROP_MAX_RETRIES,
	PROP_BACKOFF_MS,
	N_PROPS
};

enum
{
	SIGNAL_SENT,
	SIGNAL_FAILED,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixSendQueue, matrix_send_queue, G_TYPE_OBJECT)

static void process_room(MatrixSendQueue *self, const gchar *room_id);

static void
entry_free(
	gpointer data
){
	Entry *entry;

	entry = data;
	if (entry->retry_source != NULL)
	{
		g_source_destroy(entry->retry_source);
		g_source_unref(entry->retry_source);
	}
	g_clear_object(&entry->room);
	g_free(entry->room_id);
	g_free(entry->event_type);
	g_free(entry->txn);
	g_clear_pointer(&entry->content, json_object_unref);
	g_clear_pointer(&entry->encrypted, json_object_unref);
	g_clear_object(&entry->echo);
	g_free(entry);
}

static void
room_queue_free(
	gpointer data
){
	g_queue_free_full(data, entry_free);
}

static void
matrix_send_queue_dispose(
	GObject *object
){
	MatrixSendQueue *self;

	self = MATRIX_SEND_QUEUE(object);
	matrix_send_queue_detach_internal(self);
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_send_queue_parent_class)->dispose(object);
}

static void
matrix_send_queue_finalize(
	GObject *object
){
	MatrixSendQueue *self;

	self = MATRIX_SEND_QUEUE(object);
	g_hash_table_unref(self->rooms);
	g_object_unref(self->cancellable);
	G_OBJECT_CLASS(matrix_send_queue_parent_class)->finalize(object);
}

static void
matrix_send_queue_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixSendQueue *self;

	self = MATRIX_SEND_QUEUE(object);
	switch (prop_id)
	{
	case PROP_MAX_RETRIES:
		g_value_set_uint(value, self->max_retries);
		break;
	case PROP_BACKOFF_MS:
		g_value_set_uint(value, self->backoff_ms);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_send_queue_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixSendQueue *self;

	self = MATRIX_SEND_QUEUE(object);
	switch (prop_id)
	{
	case PROP_MAX_RETRIES:
		matrix_send_queue_set_max_retries(self, g_value_get_uint(value));
		break;
	case PROP_BACKOFF_MS:
		matrix_send_queue_set_backoff_ms(self, g_value_get_uint(value));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_send_queue_class_init(
	MatrixSendQueueClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_send_queue_dispose;
	object_class->finalize = matrix_send_queue_finalize;
	object_class->get_property = matrix_send_queue_get_property;
	object_class->set_property = matrix_send_queue_set_property;

	/**
	 * MatrixSendQueue:max-retries:
	 *
	 * Automatic retries after a transient failure before an echo is
	 * marked failed.
	 */
	properties[PROP_MAX_RETRIES] = g_param_spec_uint("max-retries", NULL, NULL, 0, 100,
		MATRIX_SEND_QUEUE_DEFAULT_MAX_RETRIES,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixSendQueue:backoff-ms:
	 *
	 * Base delay of the exponential retry back-off.
	 */
	properties[PROP_BACKOFF_MS] = g_param_spec_uint("backoff-ms", NULL, NULL, 1, MAX_BACKOFF_MS,
		MATRIX_SEND_QUEUE_DEFAULT_BACKOFF_MS,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixSendQueue::sent:
	 * @self: the queue
	 * @local_echo: the echo that was sent (its event id is now the real one)
	 *
	 * Emitted when the homeserver accepted an event.
	 */
	signals[SIGNAL_SENT] = g_signal_new("sent", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 1, MATRIX_TYPE_EVENT);
	/**
	 * MatrixSendQueue::failed:
	 * @self: the queue
	 * @local_echo: the echo that failed (see matrix_event_get_send_error())
	 *
	 * Emitted when an event failed for good; retry or cancel it.
	 */
	signals[SIGNAL_FAILED] = g_signal_new("failed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 1, MATRIX_TYPE_EVENT);
}

static void
matrix_send_queue_init(
	MatrixSendQueue *self
){
	matrix_context_capture(G_OBJECT(self));
	self->rooms = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, room_queue_free);
	self->cancellable = g_cancellable_new();
	self->max_retries = MATRIX_SEND_QUEUE_DEFAULT_MAX_RETRIES;
	self->backoff_ms = MATRIX_SEND_QUEUE_DEFAULT_BACKOFF_MS;
}

MatrixSendQueue *
matrix_send_queue_new_internal(
	MatrixClient *client
){
	MatrixSendQueue *self;

	self = g_object_new(MATRIX_TYPE_SEND_QUEUE, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_client_get_main_context(client));
	self->client = client;
	g_object_add_weak_pointer(G_OBJECT(client), (gpointer *)&self->client);
	return self;
}

/* Stops all sends (the client is going away). */
void
matrix_send_queue_detach_internal(
	MatrixSendQueue *self
){
	g_cancellable_cancel(self->cancellable);
	if (self->client != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->client), (gpointer *)&self->client);
		self->client = NULL;
	}
	g_hash_table_remove_all(self->rooms);
}

/* ── Enqueue ─────────────────────────────────────────────────────────── */

/* Builds the local echo the timeline shows while the event is sent. */
static MatrixEvent *
build_echo(
	MatrixSendQueue *self,
	MatrixRoom      *room,
	const gchar     *event_type,
	JsonObject      *content,
	const gchar     *txn,
	GError         **error
){
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *local_id = NULL;
	JsonObject *object;
	JsonObject *unsigned_object;
	GType gtype;

	local_id = g_strconcat("$local.", txn, NULL);
	object = json_object_new();
	json_object_set_string_member(object, "type", event_type);
	json_object_set_string_member(object, "event_id", local_id);
	json_object_set_string_member(object, "sender", matrix_client_get_user_id(self->client));
	json_object_set_string_member(object, "room_id", matrix_room_get_room_id(room));
	json_object_set_int_member(object, "origin_server_ts", g_get_real_time() / 1000);
	json_object_set_object_member(object, "content", matrix_json_object_copy(content));
	unsigned_object = json_object_new();
	json_object_set_string_member(unsigned_object, "transaction_id", txn);
	json_object_set_object_member(object, "unsigned", unsigned_object);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(node, object);

	gtype = matrix_event_registry_lookup(matrix_event_registry_get_default(), event_type, FALSE);
	return matrix_event_new_internal(gtype, node, matrix_room_get_room_id(room), TRUE, error);
}

/*
 * matrix_send_queue_enqueue_internal:
 * Adds an event to @room's queue, shows its local echo, and starts
 * sending if the room's queue was idle.
 */
MatrixEvent *
matrix_send_queue_enqueue_internal(
	MatrixSendQueue *self,
	MatrixRoom      *room,
	const gchar     *event_type,
	JsonObject      *content,
	GError         **error
){
	g_autofree gchar *txn = NULL;
	MatrixEvent *echo;
	GQueue *queue;
	Entry *entry;

	if (self->client == NULL || matrix_client_get_user_id(self->client) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not logged in");
		return NULL;
	}
	if (!matrix_room_check_event_size_internal(room, event_type, content, matrix_room_is_encrypted(room), error))
		return NULL;

	txn = matrix_http_new_transaction_id();
	echo = build_echo(self, room, event_type, content, txn, error);
	if (echo == NULL)
		return NULL;

	entry = g_new0(Entry, 1);
	entry->queue = self;
	entry->room = g_object_ref(room);
	entry->room_id = g_strdup(matrix_room_get_room_id(room));
	entry->event_type = g_strdup(event_type);
	entry->txn = g_steal_pointer(&txn);
	entry->content = matrix_json_object_copy(content);
	entry->echo = g_object_ref(echo);

	queue = g_hash_table_lookup(self->rooms, entry->room_id);
	if (queue == NULL)
	{
		queue = g_queue_new();
		g_hash_table_insert(self->rooms, g_strdup(entry->room_id), queue);
	}
	g_queue_push_tail(queue, entry);

	matrix_timeline_add_local_echo_internal(matrix_room_get_timeline(room), echo);
	process_room(self, entry->room_id);
	return echo;
}

/* ── Sending ─────────────────────────────────────────────────────────── */

static Entry *
head_of(
	MatrixSendQueue *self,
	const gchar     *room_id
){
	GQueue *queue;

	queue = g_hash_table_lookup(self->rooms, room_id);
	return queue != NULL ? g_queue_peek_head(queue) : NULL;
}

/* Removes @entry (which must be its room's head) and frees it. */
static void
pop_entry(
	MatrixSendQueue *self,
	Entry           *entry
){
	GQueue *queue;

	queue = g_hash_table_lookup(self->rooms, entry->room_id);
	if (queue == NULL)
		return;
	g_queue_remove(queue, entry);
	if (g_queue_is_empty(queue))
		g_hash_table_remove(self->rooms, entry->room_id);
	entry_free(entry);
}

static void
fail_entry(
	MatrixSendQueue *self,
	Entry           *entry,
	const GError    *error
){
	matrix_event_set_send_state_internal(entry->echo, MATRIX_SEND_STATE_FAILED, error);
	g_signal_emit(self, signals[SIGNAL_FAILED], 0, entry->echo);
}

static gboolean
on_retry_timeout(
	gpointer user_data
){
	Entry *entry;
	MatrixSendQueue *self;
	g_autofree gchar *room_id = NULL;

	entry = user_data;
	self = entry->queue;
	g_clear_pointer(&entry->retry_source, g_source_unref);
	entry->waiting = FALSE;
	room_id = g_strdup(entry->room_id);
	process_room(self, room_id);
	return G_SOURCE_REMOVE;
}

/* Transient: no response (MatrixHttp reports a failed connection or
 * read as MATRIX_ERROR_HTTP with no status), 429 or 5xx (or a
 * rate-limit errcode). */
static gboolean
is_retryable(
	const GError *error,
	guint         status
){
	if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED))
		return TRUE;
	if (error->domain == MATRIX_ERROR)
		return error->code == MATRIX_ERROR_HTTP && (status == 0 || status == 429 || status >= 500);
	return status == 429 || status >= 500;
}

/* An attempt at @entry failed: transient errors back off and retry, others
 * fail now. */
static void
attempt_failed(
	MatrixSendQueue *self,
	Entry           *entry,
	const GError    *error,
	guint            status
){
	guint64 delay;

	entry->attempts++;
	matrix_event_set_send_error_transient_internal(entry->echo, is_retryable(error, status));
	if (!is_retryable(error, status) || entry->attempts > self->max_retries)
	{
		fail_entry(self, entry, error);
		return;
	}
	delay = (guint64)self->backoff_ms << MIN(entry->attempts - 1, 16u);
	delay = MIN(delay, (guint64)MAX_BACKOFF_MS);
	matrix_event_set_send_state_internal(entry->echo, MATRIX_SEND_STATE_QUEUED, error);
	entry->waiting = TRUE;
	entry->retry_source = g_timeout_source_new((guint)delay);
	g_source_set_callback(entry->retry_source, on_retry_timeout, entry, NULL);
	g_source_attach(entry->retry_source, matrix_context_of(G_OBJECT(self)));
}

typedef struct
{
	MatrixSendQueue *self;
	gchar           *txn;
} RequestData;

static void
request_data_free(
	RequestData *data
){
	g_object_unref(data->self);
	g_free(data->txn);
	g_free(data);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(RequestData, request_data_free)

/* The head entry of whichever room queue carries @txn. */
static Entry *
find_head_by_txn(
	MatrixSendQueue *self,
	const gchar     *txn
){
	GHashTableIter iter;
	gpointer value;

	g_hash_table_iter_init(&iter, self->rooms);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		Entry *head;

		head = g_queue_peek_head(value);
		if (head != NULL && g_strcmp0(head->txn, txn) == 0)
			return head;
	}
	return NULL;
}

static void
on_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(RequestData) data = NULL;
	MatrixSendQueue *self;
	Entry *entry;
	const gchar *event_id;
	guint status;

	data = user_data;
	self = data->self;
	status = 0;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, &status, &error);
	if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		return;   /* the queue was detached */

	/* One request per room is in flight and cancel refuses entries being
	 * sent, so the entry is still its room's head.  (Its echo may already
	 * be SENT if the remote copy arrived through sync first.) */
	entry = find_head_by_txn(self, data->txn);
	if (entry == NULL)
		return;

	if (root != NULL)
	{
		event_id = matrix_json_object_get_string(json_node_get_object(root), "event_id");
		if (!matrix_id_is_valid_event_id(event_id))
		{
			g_autoptr(GError) protocol = NULL;

			protocol = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                               "Send response has no valid event_id");
			fail_entry(self, entry, protocol);
			return;
		}
		{
			g_autoptr(MatrixEvent) echo = NULL;
			g_autofree gchar *room_id = NULL;

			echo = g_object_ref(entry->echo);
			room_id = g_strdup(entry->room_id);
			matrix_timeline_local_echo_sent_internal(matrix_room_get_timeline(entry->room), echo, event_id);
			matrix_event_set_send_state_internal(echo, MATRIX_SEND_STATE_SENT, NULL);
			pop_entry(self, entry);
			g_signal_emit(self, signals[SIGNAL_SENT], 0, echo);
			process_room(self, room_id);
		}
		return;
	}

	attempt_failed(self, entry, error, status);
}

/* PUT /rooms/{roomId}/send/{eventType}/{txnId} */
static void
put_event(
	MatrixSendQueue *self,
	Entry           *entry,
	const gchar     *event_type,
	JsonObject      *content
){
	g_autofree gchar *room = NULL;
	g_autofree gchar *type = NULL;
	g_autofree gchar *txn = NULL;
	g_autofree gchar *path = NULL;
	g_autoptr(JsonNode) body = NULL;
	RequestData *data;

	room = matrix_http_escape_path_segment(entry->room_id);
	type = matrix_http_escape_path_segment(event_type);
	txn = matrix_http_escape_path_segment(entry->txn);
	path = g_strconcat("/_matrix/client/v3/rooms/", room, "/send/", type, "/", txn, NULL);
	body = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(body, content);
	data = g_new0(RequestData, 1);
	data->self = g_object_ref(self);
	data->txn = g_strdup(entry->txn);
	matrix_http_request_async(matrix_client_get_http(self->client), "PUT", path, NULL, body,
	                          MATRIX_HTTP_FLAG_NONE, self->cancellable, on_sent, data);
}

typedef struct
{
	MatrixSendQueue *self;
	gchar           *txn;
} EncryptData;

static void
on_encrypted(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixSendQueue) self = NULL;
	g_autofree gchar *txn = NULL;
	JsonObject *encrypted;
	EncryptData *data;
	Entry *entry;

	data = user_data;
	self = data->self;
	txn = data->txn;
	g_free(data);

	encrypted = matrix_encryptor_encrypt_finish(MATRIX_ENCRYPTOR(source), result, &error);
	entry = find_head_by_txn(self, txn);
	if (entry == NULL || self->client == NULL)
	{
		if (encrypted != NULL)
			json_object_unref(encrypted);
		return;
	}
	if (encrypted == NULL)
	{
		attempt_failed(self, entry, error, 0);
		return;
	}

	/* Relations stay readable by the server (spec: m.relates_to is not
	 * encrypted). */
	if (!json_object_has_member(encrypted, "m.relates_to") &&
	    matrix_json_get_object(entry->content, "m.relates_to") != NULL)
		json_object_set_object_member(encrypted, "m.relates_to",
		                              matrix_json_object_copy(matrix_json_get_object(entry->content, "m.relates_to")));
	/* The room may have been unencrypted when this was queued, and only the
	 * encryptor knows what it makes. */
	if (!matrix_room_check_event_size_internal(entry->room, "m.room.encrypted", encrypted, FALSE, &error))
	{
		json_object_unref(encrypted);
		fail_entry(self, entry, error);
		return;
	}
	entry->encrypted = encrypted;
	put_event(self, entry, "m.room.encrypted", entry->encrypted);
}

/* Starts the head of @room_id's queue if it is idle. */
static void
process_room(
	MatrixSendQueue *self,
	const gchar     *room_id
){
	Entry *entry;
	MatrixSendState state;
	MatrixEncryptor *encryptor;

	entry = head_of(self, room_id);
	if (entry == NULL || self->client == NULL || entry->waiting)
		return;
	state = matrix_event_get_send_state(entry->echo);
	if (state != MATRIX_SEND_STATE_QUEUED)
		return;   /* sending, or failed (blocks the room until retry/cancel) */

	matrix_event_set_send_error_transient_internal(entry->echo, FALSE);
	matrix_event_set_send_state_internal(entry->echo, MATRIX_SEND_STATE_SENDING, NULL);

	/* Encrypted rooms: never plaintext. */
	if (matrix_room_is_encrypted(entry->room) || entry->encrypted != NULL)
	{
		EncryptData *data;

		if (entry->encrypted != NULL)
		{
			put_event(self, entry, "m.room.encrypted", entry->encrypted);
			return;
		}
		encryptor = matrix_client_get_encryptor(self->client);
		if (encryptor == NULL)
		{
			g_autoptr(GError) error = NULL;

			error = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
			                            "The room is encrypted and no encryptor is available; not sending plaintext");
			fail_entry(self, entry, error);
			return;
		}
		data = g_new0(EncryptData, 1);
		data->self = g_object_ref(self);
		data->txn = g_strdup(entry->txn);
		matrix_encryptor_encrypt_async(encryptor, entry->room, entry->event_type, entry->content,
		                               self->cancellable, on_encrypted, data);
		return;
	}
	put_event(self, entry, entry->event_type, entry->content);
}

/* ── Public API ──────────────────────────────────────────────────────── */

static Entry *
find_entry(
	MatrixSendQueue *self,
	MatrixEvent     *echo
){
	GHashTableIter iter;
	gpointer value;

	g_hash_table_iter_init(&iter, self->rooms);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		GList *l;

		for (l = ((GQueue *)value)->head; l != NULL; l = l->next)
			if (((Entry *)l->data)->echo == echo)
				return l->data;
	}
	return NULL;
}

/**
 * matrix_send_queue_get_max_retries:
 * @self: a #MatrixSendQueue
 *
 * Returns: the automatic retry limit
 */
guint
matrix_send_queue_get_max_retries(
	MatrixSendQueue *self
){
	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), 0);
	return self->max_retries;
}

/**
 * matrix_send_queue_set_max_retries:
 * @self: a #MatrixSendQueue
 * @max_retries: automatic retries after a transient failure (0..100)
 *
 * Sets #MatrixSendQueue:max-retries.
 */
void
matrix_send_queue_set_max_retries(
	MatrixSendQueue *self,
	guint            max_retries
){
	g_return_if_fail(MATRIX_IS_SEND_QUEUE(self));
	max_retries = MIN(max_retries, 100u);
	if (self->max_retries == max_retries)
		return;
	self->max_retries = max_retries;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MAX_RETRIES]);
}

/**
 * matrix_send_queue_get_backoff_ms:
 * @self: a #MatrixSendQueue
 *
 * Returns: the base back-off delay in milliseconds
 */
guint
matrix_send_queue_get_backoff_ms(
	MatrixSendQueue *self
){
	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), 0);
	return self->backoff_ms;
}

/**
 * matrix_send_queue_set_backoff_ms:
 * @self: a #MatrixSendQueue
 * @backoff_ms: base delay (1..60000 ms), doubled per retry
 *
 * Sets #MatrixSendQueue:backoff-ms.
 */
void
matrix_send_queue_set_backoff_ms(
	MatrixSendQueue *self,
	guint            backoff_ms
){
	g_return_if_fail(MATRIX_IS_SEND_QUEUE(self));
	backoff_ms = CLAMP(backoff_ms, 1u, (guint)MAX_BACKOFF_MS);
	if (self->backoff_ms == backoff_ms)
		return;
	self->backoff_ms = backoff_ms;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_BACKOFF_MS]);
}

/**
 * matrix_send_queue_get_pending_count:
 * @self: a #MatrixSendQueue
 *
 * Returns: events not yet accepted by the server (queued, sending or
 *   failed), over all rooms
 */
guint
matrix_send_queue_get_pending_count(
	MatrixSendQueue *self
){
	GHashTableIter iter;
	gpointer value;
	guint n;

	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), 0);
	n = 0;
	g_hash_table_iter_init(&iter, self->rooms);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		n += g_queue_get_length(value);
	return n;
}

/**
 * matrix_send_queue_retry:
 * @self: a #MatrixSendQueue
 * @local_echo: a %MATRIX_SEND_STATE_FAILED local echo
 * @error: return location for a #GError
 *
 * Retries a failed event (with a fresh retry budget and the same
 * transaction id).
 *
 * Returns: %TRUE if the event was re-queued
 */
gboolean
matrix_send_queue_retry(
	MatrixSendQueue *self,
	MatrixEvent     *local_echo,
	GError         **error
){
	Entry *entry;

	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), FALSE);
	g_return_val_if_fail(MATRIX_IS_EVENT(local_echo), FALSE);

	entry = find_entry(self, local_echo);
	if (entry == NULL || matrix_event_get_send_state(local_echo) != MATRIX_SEND_STATE_FAILED)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not a failed event of this queue");
		return FALSE;
	}
	entry->attempts = 0;
	matrix_event_set_send_state_internal(local_echo, MATRIX_SEND_STATE_QUEUED, NULL);
	process_room(self, entry->room_id);
	return TRUE;
}

/**
 * matrix_send_queue_cancel:
 * @self: a #MatrixSendQueue
 * @local_echo: a queued or failed local echo
 * @error: return location for a #GError
 *
 * Cancels an event that has not been sent: it leaves the timeline, its
 * state becomes %MATRIX_SEND_STATE_CANCELLED, and the room's queue moves
 * on.  An event whose request is in flight cannot be cancelled.
 *
 * Returns: %TRUE if the event was cancelled
 */
gboolean
matrix_send_queue_cancel(
	MatrixSendQueue *self,
	MatrixEvent     *local_echo,
	GError         **error
){
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(MatrixRoom) room = NULL;
	g_autofree gchar *room_id = NULL;
	Entry *entry;

	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), FALSE);
	g_return_val_if_fail(MATRIX_IS_EVENT(local_echo), FALSE);

	entry = find_entry(self, local_echo);
	if (entry == NULL || matrix_event_get_send_state(local_echo) == MATRIX_SEND_STATE_SENDING)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "The event is not pending in this queue or is being sent");
		return FALSE;
	}
	echo = g_object_ref(entry->echo);
	room = g_object_ref(entry->room);
	room_id = g_strdup(entry->room_id);
	pop_entry(self, entry);
	matrix_timeline_remove_local_echo_internal(matrix_room_get_timeline(room), echo);
	matrix_event_set_send_state_internal(echo, MATRIX_SEND_STATE_CANCELLED, NULL);
	process_room(self, room_id);
	return TRUE;
}
