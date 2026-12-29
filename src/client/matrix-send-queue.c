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
 *
 * Unsent messages are kept in the encrypted store (one record each, kind
 * MATRIX_SEND_QUEUE_STORE_KIND) from the moment they are queued until the server has them,
 * so quitting does not lose them.  What the last run left is restored
 * with the rooms and *held*: shown as failed, never sent by itself, and
 * in nobody's way, until the application resumes or discards it.  Only
 * what a person wrote is kept (is_kept()): a stale verification or call
 * message must not come back.  Ciphertext is not kept: a resumed message
 * is encrypted anew, for whoever may read the room then.
 *
 * A message may reach the server while its answer is lost.  Then sync
 * brings it back with our transaction id, the timeline marks the echo
 * SENT, and the entry is dropped (on_echo_state()) instead of tried again.
 */

#include "matrix-glib.h"
#include "client/matrix-client-private.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"
#include "util/matrix-source.h"
#include "store/matrix-store-writer-private.h"

#include <string.h>

#define MAX_BACKOFF_MS (60000)

/* Records of another version are left alone. */
#define RECORD_VERSION (1)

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
	gboolean         in_flight;  /* being encrypted, stored or sent */
	gulong           state_handler;   /* on the echo */
	gchar           *record;     /* id of its record in the store, or NULL */
	gint64           timestamp;  /* when it was written (ms) */
	gboolean         must_encrypt;   /* the room was encrypted then */
	gboolean         attempted;  /* a request may have reached the server */
	gboolean         restored;   /* from an earlier run, held */
} Entry;

struct _MatrixSendQueue
{
	GObject       parent_instance;

	MatrixClient *client;        /* weak */
	GHashTable   *rooms;         /* room id -> GQueue of Entry* */
	GPtrArray    *held;          /* Entry*: restored, not resumed yet */
	GHashTable   *own;           /* transaction ids queued before the restore, or NULL after it */
	gint64        last_order;    /* of the newest record */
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
	if (entry->state_handler != 0)
		g_signal_handler_disconnect(entry->echo, entry->state_handler);
	if (entry->retry_source != NULL)
	{
		g_source_destroy(entry->retry_source);
		g_source_unref(entry->retry_source);
	}
	g_clear_object(&entry->room);
	g_free(entry->room_id);
	g_free(entry->event_type);
	g_free(entry->txn);
	g_free(entry->record);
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
	g_ptr_array_unref(self->held);
	g_clear_pointer(&self->own, g_hash_table_unref);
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
	self->held = g_ptr_array_new_with_free_func(entry_free);
	self->own = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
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

/* Stops all sends (the client is going away).  The records stay: what was
 * not sent is there at the next start. */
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
	g_ptr_array_set_size(self->held, 0);
}

/* ── Records ─────────────────────────────────────────────────────────── */

/*
 * Whether an unsent event of this type is kept for the next run: what a
 * person wrote and would miss.  Not reactions and beacons, and above all
 * nothing that is part of a running exchange (verification, calls, games):
 * hours later it means nothing, or carries a key nobody should store.
 */
static gboolean
is_kept(
	const gchar *event_type,
	JsonObject  *content
){
	static const gchar *const types[] = {
		"m.room.message", "m.sticker", "m.poll.start", "org.matrix.msc3381.poll.start", NULL
	};
	const gchar *msgtype;

	if (!g_strv_contains(types, event_type))
		return FALSE;
	msgtype = matrix_json_object_get_string(content, "msgtype");
	return msgtype == NULL || !g_str_has_prefix(msgtype, "m.key.verification.");
}

/* Writes (or updates) @entry's record.  Queued to the store's thread; a
 * failure costs the message only if the application ends before it is sent. */
static void
save_entry(
	MatrixSendQueue *self,
	Entry           *entry
){
	g_autoptr(JsonObject) record = NULL;
	g_autoptr(GError) error = NULL;
	MatrixStore *store;
	gchar *json;

	store = self->client != NULL ? matrix_client_get_store(self->client) : NULL;
	if (entry->record == NULL || store == NULL || matrix_client_get_user_id(self->client) == NULL)
		return;
	record = json_object_new();
	json_object_set_int_member(record, "v", RECORD_VERSION);
	json_object_set_string_member(record, "user_id", matrix_client_get_user_id(self->client));
	json_object_set_string_member(record, "device_id", matrix_client_get_device_id(self->client));
	json_object_set_string_member(record, "room_id", entry->room_id);
	json_object_set_string_member(record, "type", entry->event_type);
	json_object_set_string_member(record, "txn", entry->txn);
	json_object_set_int_member(record, "ts", entry->timestamp);
	json_object_set_boolean_member(record, "encrypted", entry->must_encrypt);
	json_object_set_boolean_member(record, "attempted", entry->attempted);
	json_object_set_object_member(record, "content", json_object_ref(entry->content));
	json = matrix_json_object_to_string(record);
	if (!matrix_store_set_pickle(store, MATRIX_SEND_QUEUE_STORE_KIND, entry->record, json, &error))
		g_debug("Could not keep an unsent message: %s", error->message);
	matrix_secure_free_string(json);
}

/* Drops the record @id: its message is sent, cancelled or unreadable. */
static void
drop_record(
	MatrixSendQueue *self,
	const gchar     *id
){
	g_autoptr(GError) error = NULL;
	MatrixStore *store;

	store = self->client != NULL ? matrix_client_get_store(self->client) : NULL;
	if (id != NULL && store != NULL &&
	    !matrix_store_set_pickle(store, MATRIX_SEND_QUEUE_STORE_KIND, id, NULL, &error))
		g_debug("Could not drop the record of a message: %s", error->message);
}

/* A new record id: they sort in the order the messages were written, also
 * when the clock went back. */
static gchar *
new_record_id(
	MatrixSendQueue *self
){
	self->last_order = MAX(self->last_order + 1, g_get_real_time());
	return g_strdup_printf("%020" G_GINT64_FORMAT, self->last_order);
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
	gint64           timestamp,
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
	json_object_set_int_member(object, "origin_server_ts", timestamp);
	json_object_set_object_member(object, "content", matrix_json_object_copy(content));
	unsigned_object = json_object_new();
	json_object_set_string_member(unsigned_object, "transaction_id", txn);
	json_object_set_object_member(object, "unsigned", unsigned_object);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(node, object);

	gtype = matrix_event_registry_lookup(matrix_event_registry_get_default(), event_type, FALSE);
	return matrix_event_new_internal(gtype, node, matrix_room_get_room_id(room), TRUE, error);
}

static void on_echo_state(MatrixEvent *echo, GParamSpec *pspec, gpointer user_data);

/* A new entry (content copied). */
static Entry *
entry_new(
	MatrixSendQueue *self,
	MatrixRoom      *room,
	const gchar     *event_type,
	JsonObject      *content,
	const gchar     *txn,
	gint64           timestamp,
	MatrixEvent     *echo
){
	Entry *entry;

	entry = g_new0(Entry, 1);
	entry->queue = self;
	entry->room = g_object_ref(room);
	entry->room_id = g_strdup(matrix_room_get_room_id(room));
	entry->event_type = g_strdup(event_type);
	entry->txn = g_strdup(txn);
	entry->content = matrix_json_object_copy(content);
	entry->timestamp = timestamp;
	entry->echo = g_object_ref(echo);
	entry->state_handler = g_signal_connect(echo, "notify::send-state", G_CALLBACK(on_echo_state), entry);
	return entry;
}

/* Puts @entry last in its room's queue (which takes it). */
static void
push_entry(
	MatrixSendQueue *self,
	Entry           *entry
){
	GQueue *queue;

	queue = g_hash_table_lookup(self->rooms, entry->room_id);
	if (queue == NULL)
	{
		queue = g_queue_new();
		g_hash_table_insert(self->rooms, g_strdup(entry->room_id), queue);
	}
	g_queue_push_tail(queue, entry);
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
	Entry *entry;
	gint64 now;

	if (self->client == NULL || matrix_client_get_user_id(self->client) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not logged in");
		return NULL;
	}
	if (!matrix_room_check_event_size_internal(room, event_type, content, matrix_room_is_encrypted(room), error))
		return NULL;

	txn = matrix_http_new_transaction_id();
	now = g_get_real_time() / 1000;
	echo = build_echo(self, room, event_type, content, txn, now, error);
	if (echo == NULL)
		return NULL;

	entry = entry_new(self, room, event_type, content, txn, now, echo);
	entry->must_encrypt = matrix_room_is_encrypted(room);
	if (is_kept(event_type, content))
	{
		entry->record = new_record_id(self);
		if (self->own != NULL)
			g_hash_table_add(self->own, g_strdup(txn));
		save_entry(self, entry);
	}
	push_entry(self, entry);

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

/* Removes @entry, with its record, and frees it. */
static void
pop_entry(
	MatrixSendQueue *self,
	Entry           *entry
){
	GQueue *queue;

	drop_record(self, entry->record);
	if (entry->restored)
	{
		g_ptr_array_remove(self->held, entry);   /* frees it */
		return;
	}
	queue = g_hash_table_lookup(self->rooms, entry->room_id);
	if (queue == NULL)
		return;
	g_queue_remove(queue, entry);
	if (g_queue_is_empty(queue))
		g_hash_table_remove(self->rooms, entry->room_id);
	entry_free(entry);
}

/* Whether the server has @entry's event: its copy came through sync. */
static gboolean
is_delivered(
	Entry *entry
){
	return matrix_event_get_send_state(entry->echo) == MATRIX_SEND_STATE_SENT;
}

/* @entry is sent: it goes, and the next of its room follows. */
static void
finish_entry(
	MatrixSendQueue *self,
	Entry           *entry
){
	g_autoptr(MatrixEvent) echo = NULL;
	g_autofree gchar *room_id = NULL;

	echo = g_object_ref(entry->echo);
	room_id = g_strdup(entry->room_id);
	pop_entry(self, entry);
	g_signal_emit(self, signals[SIGNAL_SENT], 0, echo);
	process_room(self, room_id);
}

static void
fail_entry(
	MatrixSendQueue *self,
	Entry           *entry,
	const GError    *error
){
	entry->in_flight = FALSE;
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
	if (is_delivered(entry))
	{
		finish_entry(self, entry);
		return G_SOURCE_REMOVE;
	}
	room_id = g_strdup(entry->room_id);
	process_room(self, room_id);
	return G_SOURCE_REMOVE;
}

/* The entry's next try (or, delivered, its end) comes from the main loop. */
static void
retry_now(
	Entry *entry
){
	if (entry->retry_source != NULL)
	{
		g_source_destroy(entry->retry_source);
		g_source_unref(entry->retry_source);
	}
	entry->waiting = TRUE;
	entry->retry_source = g_idle_source_new();
	g_source_set_priority(entry->retry_source, G_PRIORITY_DEFAULT);
	g_source_set_callback(entry->retry_source, on_retry_timeout, entry, NULL);
	g_source_attach(entry->retry_source, matrix_context_of(G_OBJECT(entry->queue)));
}

/*
 * on_echo_state:
 *
 * The timeline marks an echo SENT when its copy arrives through sync.  If
 * nothing is on its way for the entry (it waits for its next try, failed,
 * or is held) nobody else would notice, and it would keep the room's queue
 * blocked, or be sent again.  Dealt with from the main loop: the timeline
 * is in the middle of a batch.
 */
static void
on_echo_state(
	MatrixEvent *echo,
	GParamSpec  *pspec,
	gpointer     user_data
){
	Entry *entry = user_data;

	(void)echo;
	(void)pspec;
	if (entry->in_flight || !is_delivered(entry))
		return;
	retry_now(entry);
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

	entry->in_flight = FALSE;
	if (is_delivered(entry))
	{
		/* only the answer was lost */
		finish_entry(self, entry);
		return;
	}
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

			if (is_delivered(entry))
			{
				finish_entry(self, entry);
				return;
			}
			protocol = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                               "Send response has no valid event_id");
			fail_entry(self, entry, protocol);
			return;
		}
		/* (still in flight for on_echo_state()) */
		matrix_timeline_local_echo_sent_internal(matrix_room_get_timeline(entry->room), entry->echo, event_id);
		matrix_event_set_send_state_internal(entry->echo, MATRIX_SEND_STATE_SENT, NULL);
		finish_entry(self, entry);
		return;
	}

	attempt_failed(self, entry, error, status);
}

/* PUT /rooms/{roomId}/send/{eventType}/{txnId}: the ciphertext if there is
 * one. */
static void
put_event(
	MatrixSendQueue *self,
	Entry           *entry
){
	g_autofree gchar *room = NULL;
	g_autofree gchar *type = NULL;
	g_autofree gchar *txn = NULL;
	g_autofree gchar *path = NULL;
	g_autoptr(JsonNode) body = NULL;
	RequestData *data;

	room = matrix_http_escape_path_segment(entry->room_id);
	type = matrix_http_escape_path_segment(entry->encrypted != NULL ? "m.room.encrypted" : entry->event_type);
	txn = matrix_http_escape_path_segment(entry->txn);
	path = g_strconcat("/_matrix/client/v3/rooms/", room, "/send/", type, "/", txn, NULL);
	body = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(body, entry->encrypted != NULL ? entry->encrypted : entry->content);
	data = g_new0(RequestData, 1);
	data->self = g_object_ref(self);
	data->txn = g_strdup(entry->txn);
	matrix_http_request_async(matrix_client_get_http(self->client), "PUT", path, NULL, body,
	                          MATRIX_HTTP_FLAG_NONE, self->cancellable, on_sent, data);
}

static void
on_attempt_recorded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(RequestData) data = NULL;
	MatrixSendQueue *self;
	Entry *entry;

	data = user_data;
	self = data->self;
	if (!matrix_store_flush_finish(MATRIX_STORE(source), result, &error))
		g_debug("Could not record that a message is being sent: %s", error->message);
	entry = find_head_by_txn(self, data->txn);
	if (entry != NULL && self->client != NULL)
		put_event(self, entry);
}

/*
 * Sends @entry's event.  Before the first request of a kept message leaves,
 * the store says so: after a crash the message would pass for one that was
 * certainly never sent otherwise.  A disk that takes no writes does not
 * keep it from being sent.
 */
static void
start_put(
	MatrixSendQueue *self,
	Entry           *entry
){
	RequestData *data;

	if (entry->record == NULL || entry->attempted)
	{
		put_event(self, entry);
		return;
	}
	entry->attempted = TRUE;
	save_entry(self, entry);
	data = g_new0(RequestData, 1);
	data->self = g_object_ref(self);
	data->txn = g_strdup(entry->txn);
	matrix_store_flush_async(matrix_client_get_store(self->client), NULL, on_attempt_recorded, data);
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
	if (is_delivered(entry))
	{
		/* an earlier request did reach the server */
		json_object_unref(encrypted);
		finish_entry(self, entry);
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
	start_put(self, entry);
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

	entry->in_flight = TRUE;
	matrix_event_set_send_error_transient_internal(entry->echo, FALSE);
	matrix_event_set_send_state_internal(entry->echo, MATRIX_SEND_STATE_SENDING, NULL);

	/* Encrypted rooms: never plaintext.  Nor what was written for one. */
	if (matrix_room_is_encrypted(entry->room) || entry->must_encrypt || entry->encrypted != NULL)
	{
		EncryptData *data;

		if (entry->encrypted != NULL)
		{
			start_put(self, entry);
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
	start_put(self, entry);
}

/* ── What the last run left ──────────────────────────────────────────── */

/* Reads the boolean @name; FALSE if there is none. */
static gboolean
get_boolean(
	JsonObject  *object,
	const gchar *name,
	gboolean    *value
){
	JsonNode *node;

	node = json_object_get_member(object, name);
	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_BOOLEAN)
		return FALSE;
	*value = json_node_get_boolean(node);
	return TRUE;
}

/* The record's fields, checked; NULL if it is not one of ours. */
static JsonObject *
parse_record(
	const gchar *json
){
	g_autoptr(JsonNode) node = NULL;
	JsonObject *record;
	JsonObject *content;
	const gchar *type;
	const gchar *txn;
	gboolean flag;
	gint64 ts;

	node = matrix_json_parse_object(json, strlen(json), NULL);
	if (node == NULL)
		return NULL;
	record = json_node_get_object(node);
	content = matrix_json_get_object(record, "content");
	type = matrix_json_object_get_string(record, "type");
	txn = matrix_json_object_get_string(record, "txn");
	if (content == NULL || type == NULL || !is_kept(type, content) || txn == NULL || *txn == '\0' ||
	    strlen(txn) > 255 || !matrix_json_object_get_int(record, "ts", &ts) || ts < 0 ||
	    !matrix_id_is_valid_user_id(matrix_json_object_get_string(record, "user_id")) ||
	    !matrix_id_is_valid_room_id(matrix_json_object_get_string(record, "room_id")) ||
	    !get_boolean(record, "attempted", &flag) || !get_boolean(record, "encrypted", &flag))
		return NULL;
	return json_object_ref(record);
}

/* Holds the message of one record. */
static void
restore_record(
	MatrixSendQueue *self,
	const gchar     *id,
	const gchar     *json
){
	g_autoptr(JsonObject) record = NULL;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GError) why = NULL;
	g_autofree gchar *fresh = NULL;
	MatrixTimeline *timeline;
	MatrixRoom *room;
	JsonObject *content;
	const gchar *type;
	const gchar *txn;
	gboolean attempted = FALSE;
	gboolean encrypted = FALSE;
	gboolean same_device;
	gint64 version;
	gint64 ts;
	Entry *entry;

	record = parse_record(json);
	if (record == NULL)
	{
		g_debug("Dropping an unreadable record of an unsent message");
		drop_record(self, id);
		return;
	}
	if (!matrix_json_object_get_int(record, "v", &version) || version != RECORD_VERSION)
		return;   /* a later matrix-glib's */
	/* Never sent in another user's name; and there is no room to show it
	 * in, or to send it to, when we are not in it.  Either may change. */
	if (g_strcmp0(matrix_json_object_get_string(record, "user_id"), matrix_client_get_user_id(self->client)) != 0)
		return;
	room = matrix_client_get_room(self->client, matrix_json_object_get_string(record, "room_id"));
	if (room == NULL)
		return;
	timeline = matrix_room_get_timeline(room);
	type = matrix_json_object_get_string(record, "type");
	content = matrix_json_get_object(record, "content");
	txn = matrix_json_object_get_string(record, "txn");
	matrix_json_object_get_int(record, "ts", &ts);
	get_boolean(record, "attempted", &attempted);
	get_boolean(record, "encrypted", &encrypted);
	if (self->own != NULL && g_hash_table_contains(self->own, txn))
		return;   /* written by this run, while the store was being read */

	/* A transaction id means something for one device only. */
	same_device = g_strcmp0(matrix_json_object_get_string(record, "device_id"),
	                        matrix_client_get_device_id(self->client)) == 0;
	if (same_device && matrix_timeline_has_transaction_internal(timeline, txn))
	{
		drop_record(self, id);   /* it did arrive */
		return;
	}
	if (!same_device)
		txn = fresh = matrix_http_new_transaction_id();

	echo = build_echo(self, room, type, content, txn, ts, &error);
	if (echo == NULL)
	{
		g_debug("Dropping the record of an unsent message: %s", error->message);
		drop_record(self, id);
		return;
	}
	entry = entry_new(self, room, type, content, txn, ts, echo);
	entry->record = g_strdup(id);
	entry->must_encrypt = encrypted || matrix_room_is_encrypted(room);
	entry->attempted = attempted;
	entry->restored = TRUE;
	g_ptr_array_add(self->held, entry);
	if (!same_device)
		save_entry(self, entry);
	why = g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_FAILED, attempted ?
	                          "Whether this was sent before the application ended is not known" :
	                          "This was not sent before the application ended");
	matrix_event_set_send_state_internal(echo, MATRIX_SEND_STATE_FAILED, why);
	matrix_timeline_add_local_echo_internal(timeline, echo);
}

/*
 * matrix_send_queue_restore_internal:
 * @rows: (element-type MatrixStorePickleRow): the records, in order
 *
 * Holds what the last run did not send, once the rooms are restored.
 * Without a session nothing is: whose messages they are is not known.
 */
void
matrix_send_queue_restore_internal(
	MatrixSendQueue *self,
	GPtrArray       *rows
){
	guint i;

	if (self->client == NULL || self->own == NULL || matrix_client_get_user_id(self->client) == NULL)
		return;
	for (i = 0; i < rows->len; i++)
	{
		MatrixStorePickleRow *row = g_ptr_array_index(rows, i);

		self->last_order = MAX(self->last_order, g_ascii_strtoll(row->id, NULL, 10));
		restore_record(self, row->id, row->pickle);
	}
	g_clear_pointer(&self->own, g_hash_table_unref);
}

/* Sends a held entry after all, behind what its room is sending. */
static void
resume_entry(
	MatrixSendQueue *self,
	Entry           *entry
){
	guint index;

	if (!g_ptr_array_find(self->held, entry, &index))
		return;
	g_ptr_array_steal_index(self->held, index);
	entry->restored = FALSE;
	entry->attempts = 0;
	push_entry(self, entry);
	matrix_event_set_send_state_internal(entry->echo, MATRIX_SEND_STATE_QUEUED, NULL);
	process_room(self, entry->room_id);
}

/* ── Public API ──────────────────────────────────────────────────────── */

static Entry *
find_entry(
	MatrixSendQueue *self,
	MatrixEvent     *echo
){
	GHashTableIter iter;
	gpointer value;
	guint i;

	for (i = 0; i < self->held->len; i++)
		if (((Entry *)g_ptr_array_index(self->held, i))->echo == echo)
			return g_ptr_array_index(self->held, i);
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

/*
 * matrix_send_queue_wake_internal:
 * What waits for its next try is tried now (matrix_client_wake()).
 */
void
matrix_send_queue_wake_internal(
	MatrixSendQueue *self
){
	GHashTableIter iter;
	gpointer queue;

	g_hash_table_iter_init(&iter, self->rooms);
	while (g_hash_table_iter_next(&iter, NULL, &queue))
	{
		Entry *head = g_queue_peek_head(queue);

		if (head != NULL && head->waiting)
			retry_now(head);
	}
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
 * Returns: events not yet accepted by the server (queued, sending,
 *   failed, or held from an earlier run), over all rooms
 */
guint
matrix_send_queue_get_pending_count(
	MatrixSendQueue *self
){
	GHashTableIter iter;
	gpointer value;
	guint n;

	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), 0);
	n = self->held->len;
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
 * transaction id).  One held from an earlier run
 * (matrix_send_queue_get_held()) is sent now, after what its room is
 * sending already.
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
	if (entry->restored)
	{
		resume_entry(self, entry);
		return TRUE;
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
 * on.  An event whose request is in flight cannot be cancelled.  One held
 * from an earlier run is discarded for good.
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
	if (entry == NULL || entry->in_flight || is_delivered(entry))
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

/**
 * matrix_send_queue_get_held:
 * @self: a #MatrixSendQueue
 *
 * What an earlier run of the application did not send: messages, stickers
 * and polls that were queued, being sent or failed when it ended.  They are
 * restored with the rooms (matrix_client_load_from_store_async(), with the
 * session set), shown at the end of their timelines in state
 * %MATRIX_SEND_STATE_FAILED, and wait: nothing sends them by itself, and
 * new messages are not held up by them.  Ask the user, then send them with
 * matrix_send_queue_resume_held() (one: matrix_send_queue_retry()) or drop
 * them with matrix_send_queue_discard_held() (one:
 * matrix_send_queue_cancel()).
 *
 * One that turns out to have arrived (sync brings it back) leaves by
 * itself, with #MatrixSendQueue::sent.
 *
 * Returns: (transfer full) (element-type MatrixEvent): their local echoes,
 *   in the order they were written
 *
 * Since: 0.25.0
 */
GPtrArray *
matrix_send_queue_get_held(
	MatrixSendQueue *self
){
	GPtrArray *echoes;
	guint i;

	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), NULL);
	echoes = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; i < self->held->len; i++)
		g_ptr_array_add(echoes, g_object_ref(((Entry *)g_ptr_array_index(self->held, i))->echo));
	return echoes;
}

/**
 * matrix_send_queue_is_held:
 * @self: a #MatrixSendQueue
 * @local_echo: a local echo
 * @maybe_sent: (out) (optional): whether a request with it may have reached
 *   the server, so that sending it could show it twice
 *
 * Whether @local_echo is a message of an earlier run that waits to be
 * resumed or discarded (matrix_send_queue_get_held()).
 *
 * @maybe_sent matters when the server's answer was lost and sync has not
 * brought the message back.  Sending it again from the same session uses
 * the same transaction id, which the homeserver recognizes for as long as
 * it remembers it (often a day); from a new session it cannot.
 *
 * Returns: %TRUE if it is held
 *
 * Since: 0.25.0
 */
gboolean
matrix_send_queue_is_held(
	MatrixSendQueue *self,
	MatrixEvent     *local_echo,
	gboolean        *maybe_sent
){
	Entry *entry;

	if (maybe_sent != NULL)
		*maybe_sent = FALSE;
	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), FALSE);
	g_return_val_if_fail(MATRIX_IS_EVENT(local_echo), FALSE);
	entry = find_entry(self, local_echo);
	if (entry == NULL || !entry->restored)
		return FALSE;
	if (maybe_sent != NULL)
		*maybe_sent = entry->attempted;
	return TRUE;
}

/* Every held entry's echo, for loops that change the list. */
static guint
for_each_held(
	MatrixSendQueue *self,
	gboolean         resume
){
	g_autoptr(GPtrArray) echoes = NULL;
	guint done;
	guint i;

	echoes = matrix_send_queue_get_held(self);
	done = 0;
	for (i = 0; i < echoes->len; i++)
	{
		MatrixEvent *echo = g_ptr_array_index(echoes, i);

		if (resume ? matrix_send_queue_retry(self, echo, NULL) : matrix_send_queue_cancel(self, echo, NULL))
			done++;
	}
	return done;
}

/**
 * matrix_send_queue_resume_held:
 * @self: a #MatrixSendQueue
 *
 * Sends every message held from an earlier run
 * (matrix_send_queue_get_held()), in the order they were written.
 *
 * Returns: how many were queued
 *
 * Since: 0.25.0
 */
guint
matrix_send_queue_resume_held(
	MatrixSendQueue *self
){
	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), 0);
	return for_each_held(self, TRUE);
}

/**
 * matrix_send_queue_discard_held:
 * @self: a #MatrixSendQueue
 *
 * Drops every message held from an earlier run
 * (matrix_send_queue_get_held()), from the timelines and from the store.
 *
 * Returns: how many were dropped
 *
 * Since: 0.25.0
 */
guint
matrix_send_queue_discard_held(
	MatrixSendQueue *self
){
	g_return_val_if_fail(MATRIX_IS_SEND_QUEUE(self), 0);
	return for_each_held(self, FALSE);
}
