/* matrix-event-indexer.c - keeping and searching the event index
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Three ways rows reach the store's event index:
 *
 *   1. Timelines: every event entering a timeline (live, restored from
 *      the store, paginated), decrypted late, edited or redacted calls
 *      matrix_client_index_event() (matrix-timeline.c).
 *   2. History: matrix_client_index_history_async() walks what is
 *      already stored for rooms no timeline has opened yet, decrypting
 *      with the keys we hold.  A room done once is marked in the store
 *      and not walked again (until its rows are purged).
 *   3. Backfill: matrix_client_backfill_room_async() pages a room's
 *      history back from the homeserver (which goes through 1).
 *
 * A walk skips messages it cannot decrypt.  When keys arrive for many of
 * them at once (a key backup restored on a new device),
 * matrix_client_reindex_encrypted_history_async() walks every encrypted
 * room again without removing anything: rows are written with INSERT OR
 * REPLACE, so what was indexed stays and what became readable is added.
 *
 * No disk I/O happens on the main loop.  matrix_client_index_event()
 * only builds the row and queues it; an idle (or a full queue) hands the
 * queue to the index's thread (matrix-event-index-worker.c), which
 * writes it in one transaction with its own database connection.
 * Queries, purges and the history walk's reads run on that thread too,
 * in order, so a query sees every write queued before it.  Only
 * decryption stays on the main loop (the crypto machine lives there),
 * one chunk of a walk at a time.
 *
 * Policy lives on the client: nothing is indexed until
 * matrix_client_set_index_events(), and decrypted messages only with
 * matrix_client_set_index_encrypted().  The index is only ever in the
 * encrypted store.
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"
#include "util/matrix-source.h"
#include "events/matrix-event-private.h"
#include "client/matrix-client-private.h"
#include "store/matrix-event-index-worker-private.h"

#include <string.h>

/* The store key marking a room's stored history as indexed. */
#define HISTORY_DONE_KEY "matrix.index.history."

static gchar *
done_key(
	const gchar *room_id
){
	return g_strconcat(HISTORY_DONE_KEY, room_id, NULL);
}

/* ── The queue ───────────────────────────────────────────────────────── */

static GPtrArray *
index_queue(
	MatrixClient *self
){
	return matrix_client_get_index_queue_internal(self, matrix_index_op_free_internal);
}

/**
 * matrix_client_flush_event_index:
 * @self: a #MatrixClient
 * @error: return location for a #GError
 *
 * Hands the queued index writes to the index's thread at once (they are
 * otherwise handed over when the main loop is idle).  Never waits for
 * the disk.  Queries made after it see the writes.
 *
 * Returns: %TRUE
 */
gboolean
matrix_client_flush_event_index(
	MatrixClient *self,
	GError      **error
){
	GPtrArray *queue;
	GPtrArray *ops;
	MatrixIndexWorker *worker;
	guint i;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	(void)error;
	g_clear_handle_id(matrix_client_get_index_flush_id_internal(self), matrix_source_remove);
	queue = index_queue(self);
	if (queue->len == 0)
		return TRUE;
	worker = matrix_client_get_index_worker_internal(self);
	if (worker == NULL)
	{
		g_ptr_array_set_size(queue, 0);
		return TRUE;
	}
	/* the worker takes the ops; the queue starts over, empty */
	ops = g_ptr_array_new_full(queue->len, matrix_index_op_free_internal);
	for (i = 0; i < queue->len; i++)
		g_ptr_array_add(ops, g_ptr_array_index(queue, i));
	g_ptr_array_set_free_func(queue, NULL);
	g_ptr_array_set_size(queue, 0);
	g_ptr_array_set_free_func(queue, matrix_index_op_free_internal);
	matrix_index_worker_write_internal(worker, ops);
	return TRUE;
}

static gboolean
on_flush_idle(
	gpointer user_data
){
	MatrixClient *self = user_data;

	*matrix_client_get_index_flush_id_internal(self) = 0;
	matrix_client_flush_event_index(self, NULL);
	return G_SOURCE_REMOVE;
}

/* Queues one write; a full queue goes at once, else at the next idle. */
static void
enqueue(
	MatrixClient  *self,
	MatrixIndexOp *op
){
	GPtrArray *queue = index_queue(self);
	guint *flush_id = matrix_client_get_index_flush_id_internal(self);

	g_ptr_array_add(queue, op);
	if (queue->len >= MATRIX_EVENT_INDEXER_QUEUE_MAX)
		matrix_client_flush_event_index(self, NULL);
	else if (*flush_id == 0)
		*flush_id = matrix_idle_add_full(matrix_context_of(G_OBJECT(self)), G_PRIORITY_LOW, on_flush_idle, self, NULL);
}

/*
 * matrix_client_index_purge_internal:
 *
 * Removes rows on the index's thread (one room's, or every room's; only
 * encrypted ones if asked), after the writes queued before, and forgets
 * that those rooms' history was walked, so the next walk indexes them
 * again.
 */
void
matrix_client_index_purge_internal(
	MatrixClient *self,
	const gchar  *room_id,
	gboolean      encrypted_only
){
	g_autoptr(GPtrArray) marks = NULL;
	MatrixIndexWorker *worker;

	matrix_client_flush_event_index(self, NULL);
	worker = matrix_client_get_index_worker_internal(self);
	if (worker == NULL)
		return;
	marks = g_ptr_array_new_with_free_func(g_free);
	if (room_id != NULL)
		g_ptr_array_add(marks, done_key(room_id));
	else
	{
		GListModel *rooms = matrix_client_get_rooms(self);
		guint i;

		for (i = 0; i < g_list_model_get_n_items(rooms); i++)
		{
			g_autoptr(MatrixRoom) room = g_list_model_get_item(rooms, i);

			g_ptr_array_add(marks, done_key(matrix_room_get_room_id(room)));
		}
	}
	g_ptr_array_add(marks, NULL);
	matrix_index_worker_purge_internal(worker, room_id, encrypted_only, (const gchar * const *)marks->pdata);
}

/* ── One event ───────────────────────────────────────────────────────── */

/**
 * matrix_client_index_event:
 * @self: a #MatrixClient
 * @event: a timeline event
 * @error: return location for a #GError
 *
 * Brings the event index up to date for @event, following the client's
 * policy: a readable message gets (or replaces) its row, a redacted one
 * loses it, anything else is ignored.  Without indexing turned on, or for
 * an encrypted message while matrix_client_get_index_encrypted() is
 * %FALSE, this does nothing.
 *
 * The write is queued and done on the index's thread, so this never
 * waits for the disk (see matrix_client_flush_event_index()).
 *
 * Returns: %TRUE
 */
gboolean
matrix_client_index_event(
	MatrixClient *self,
	MatrixEvent  *event,
	GError      **error
){
	g_autoptr(MatrixIndexedEvent) row = NULL;
	const gchar *room_id;
	const gchar *event_id;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(MATRIX_IS_EVENT(event), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!matrix_client_get_index_events(self) || matrix_client_get_store(self) == NULL ||
	    matrix_event_is_local_echo(event))
		return TRUE;
	room_id = matrix_event_get_room_id(event);
	event_id = matrix_event_get_event_id(event);
	if (room_id == NULL || event_id == NULL)
		return TRUE;

	/* A redaction takes the row away (its text is gone everywhere). */
	if (matrix_event_is_redacted(event) ||
	    (MATRIX_IS_ENCRYPTED_EVENT(event) && matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)) != NULL &&
	     matrix_event_is_redacted(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)))))
	{
		enqueue(self, matrix_index_op_new_internal(NULL, room_id, event_id));
		return TRUE;
	}

	row = matrix_indexed_event_new_from_event(event);
	if (row == NULL)
		return TRUE;
	if (matrix_indexed_event_get_encrypted(row) && !matrix_client_get_index_encrypted(self))
		return TRUE;
	enqueue(self, matrix_index_op_new_internal(row, room_id, event_id));
	return TRUE;
}

/* Removes one event's row. */
void
matrix_client_unindex_event_internal(
	MatrixClient *self,
	const gchar  *room_id,
	const gchar  *event_id
){
	if (matrix_client_get_index_events(self) && matrix_client_get_store(self) != NULL)
		enqueue(self, matrix_index_op_new_internal(NULL, room_id, event_id));
}

/* ── Queries ─────────────────────────────────────────────────────────── */

/**
 * matrix_client_query_events:
 * @self: a #MatrixClient
 * @query: the question
 * @error: return location for a #GError
 *
 * Searches the event index across every room, *waiting for the answer*:
 * for tests and tools; an application uses
 * matrix_client_query_events_async().  Writes still queued are handed
 * over first; with a store that has an index thread the answer may not
 * include writes that thread has not done yet.
 *
 * Returns: (transfer full) (element-type MatrixIndexedEvent) (nullable):
 *   the matching rows, or %NULL on error
 */
GPtrArray *
matrix_client_query_events(
	MatrixClient     *self,
	MatrixEventQuery *query,
	GError          **error
){
	MatrixStore *store;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(query != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	store = matrix_client_get_store(self);
	if (store == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "The client has no store");
		return NULL;
	}
	matrix_client_flush_event_index(self, NULL);
	return matrix_store_query_index(store, query, error);
}

/* The index thread answered: hand the rows to the caller's task. */
static void
on_index_queried(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	GError *error = NULL;
	GPtrArray *rows;

	rows = matrix_index_worker_query_finish_internal(result, &error);
	if (rows == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, rows, (GDestroyNotify)g_ptr_array_unref);
}

/**
 * matrix_client_query_events_async:
 * @self: a #MatrixClient
 * @query: the question
 * @cancellable: (nullable): a #GCancellable
 * @callback: called with the answer
 * @user_data: data for @callback
 *
 * Searches the event index across every room, on the index's thread
 * (see matrix_store_query_index() for the rules): after every write
 * queued before it, and without blocking the main loop.  The index holds
 * what this client has seen since indexing was turned on, plus stored
 * history once matrix_client_index_history_async() has walked it.
 */
void
matrix_client_query_events_async(
	MatrixClient       *self,
	MatrixEventQuery   *query,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixIndexWorker *worker;
	GTask *task;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(query != NULL);
	matrix_client_flush_event_index(self, NULL);
	worker = matrix_client_get_index_worker_internal(self);
	if (worker == NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_query_events_async, MATRIX_ERROR,
		                        MATRIX_ERROR_NOT_SUPPORTED, "The client has no store");
		return;
	}
	/* The caller's task has the client as its source and lives on the
	 * main loop; the worker's own has none (a task the index thread
	 * frees must not hold the client: its dispose joins that thread). */
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_query_events_async);
	matrix_index_worker_query_async_internal(worker, query, cancellable, on_index_queried, task);
}

/**
 * matrix_client_query_events_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (element-type MatrixIndexedEvent) (nullable):
 *   the matching rows, or %NULL on error
 */
GPtrArray *
matrix_client_query_events_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Stored history ──────────────────────────────────────────────────── */

typedef struct
{
	GPtrArray  *room_ids;   /* rooms still to walk */
	guint       room;       /* index into room_ids */
	gint64      before;     /* store cursor in the current room */
	gboolean    force;      /* walk even rooms marked done */
	GHashTable *edits;      /* "target id\x1fsender" -> newest edit MatrixEvent (current room) */
	GHashTable *redactions; /* target id -> GPtrArray of its redactions (current room) */
	gint64      indexed;    /* rows queued */
} HistoryWalk;

static void
history_walk_free(
	HistoryWalk *walk
){
	g_ptr_array_unref(walk->room_ids);
	g_hash_table_unref(walk->edits);
	g_hash_table_unref(walk->redactions);
	g_free(walk);
}

/* The readable form of @event (its plaintext, if decrypted). */
static MatrixEvent *
readable(
	MatrixEvent *event
){
	if (MATRIX_IS_ENCRYPTED_EVENT(event))
		return matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
	return event;
}

/* The walk's key for the edits of @target by @sender. */
static gchar *
edit_key(
	const gchar *target,
	const gchar *sender
){
	return g_strconcat(target, "\x1f", sender != NULL ? sender : "", NULL);
}

/* Whether @a is a newer edit than @b (origin_server_ts, then event id,
 * as the timeline picks the latest edit). */
static gboolean
edit_is_newer(
	MatrixEvent *a,
	MatrixEvent *b
){
	gint64 ta;
	gint64 tb;

	ta = matrix_event_get_origin_server_ts(a);
	tb = matrix_event_get_origin_server_ts(b);
	if (ta != tb)
		return ta > tb;
	return g_strcmp0(matrix_event_get_event_id(a), matrix_event_get_event_id(b)) > 0;
}

/* Remembers a redaction: the walk goes newest first, so it comes before
 * what it redacts. */
static void
note_redaction(
	HistoryWalk *walk,
	MatrixEvent *redaction
){
	const gchar *target;
	GPtrArray *list;

	target = matrix_redaction_event_get_redacts(MATRIX_REDACTION_EVENT(redaction));
	if (target == NULL)
		return;
	list = g_hash_table_lookup(walk->redactions, target);
	if (list == NULL)
	{
		list = g_ptr_array_new_with_free_func(g_object_unref);
		g_hash_table_insert(walk->redactions, g_strdup(target), list);
	}
	g_ptr_array_add(list, g_object_ref(redaction));
}

/*
 * Redacts @event if the walk passed a redaction of it by someone who may
 * (its sender, or who may redact others): its row goes, and the store
 * keeps the stripped form.  A timeline that never loaded the event could
 * not do it.
 */
static gboolean
redact_stored(
	MatrixClient *self,
	HistoryWalk  *walk,
	MatrixRoom   *room,
	MatrixEvent  *event
){
	GPtrArray *list;
	guint i;

	list = g_hash_table_lookup(walk->redactions, matrix_event_get_event_id(event));
	for (i = 0; list != NULL && i < list->len; i++)
	{
		MatrixEvent *redaction = g_ptr_array_index(list, i);
		const gchar *sender = matrix_event_get_sender(redaction);
		g_autoptr(GError) error = NULL;
		g_autofree gchar *json = NULL;

		if (g_strcmp0(sender, matrix_event_get_sender(event)) != 0 &&
		    !matrix_room_can_user(room, sender, MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL))
			continue;
		if (!matrix_event_redact(event, redaction, matrix_room_get_room_version(room)))
			return TRUE;
		json = matrix_event_to_json_string(event);
		if (!matrix_store_add_timeline_event(matrix_client_get_store(self), matrix_room_get_room_id(room),
		                                     matrix_event_get_event_id(event), json, FALSE, NULL, &error))
			g_debug("Could not persist a redaction: %s", error->message);
		matrix_client_index_event(self, event, NULL);
		return TRUE;
	}
	return FALSE;
}

/*
 * index_stored:
 *
 * Queues the row of one stored event of the walk.  The walk goes newest
 * first, so an edit is always seen before the message it edits.  Edits
 * are kept per (target, sender), the newest of each, and only the one
 * from the target's own sender is considered when the target comes up:
 * keeping just the first edit seen per target let a later fake edit from
 * another user hide the author's real edit from the index.
 */
static void
index_stored(
	MatrixClient *self,
	HistoryWalk  *walk,
	MatrixEvent  *event
){
	g_autoptr(MatrixIndexedEvent) row = NULL;
	g_autofree gchar *key = NULL;
	MatrixEvent *eff;
	MatrixEvent *edit;
	const gchar *replaces;

	eff = readable(event);
	if (eff == NULL || matrix_event_is_redacted(event))
		return;
	if (MATRIX_IS_MESSAGE_EVENT(eff))
	{
		replaces = matrix_message_event_get_replaces(MATRIX_MESSAGE_EVENT(eff));
		if (replaces != NULL)
		{
			MatrixEvent *known;

			/* the sender the homeserver attests, as the timeline judges it */
			key = edit_key(replaces, matrix_event_get_sender(event));
			known = g_hash_table_lookup(walk->edits, key);
			if (known == NULL || edit_is_newer(event, known))
				g_hash_table_insert(walk->edits, g_steal_pointer(&key), g_object_ref(event));
			return;
		}
	}

	row = matrix_indexed_event_new_from_event(event);
	if (row == NULL)
		return;
	if (matrix_indexed_event_get_encrypted(row) && !matrix_client_get_index_encrypted(self))
		return;

	/* A valid edit (same sender, same type; encrypted if the original
	 * is) replaces the text. */
	key = edit_key(matrix_indexed_event_get_event_id(row), matrix_indexed_event_get_sender(row));
	edit = g_hash_table_lookup(walk->edits, key);
	if (edit != NULL && readable(edit) != NULL &&
	    (!matrix_indexed_event_get_encrypted(row) || MATRIX_IS_ENCRYPTED_EVENT(edit)) &&
	    g_strcmp0(matrix_event_get_sender(edit), matrix_indexed_event_get_sender(row)) == 0 &&
	    g_strcmp0(matrix_event_get_event_type(readable(edit)), matrix_indexed_event_get_event_type(row)) == 0)
	{
		JsonObject *new_content;

		new_content = matrix_message_event_get_new_content(MATRIX_MESSAGE_EVENT(readable(edit)));
		if (new_content != NULL && matrix_json_object_get_string(new_content, "body") != NULL)
		{
			matrix_indexed_event_set_body(row, matrix_json_object_get_string(new_content, "body"));
			if (matrix_json_object_get_string(new_content, "msgtype") != NULL)
				matrix_indexed_event_set_msgtype(row, matrix_json_object_get_string(new_content, "msgtype"));
			matrix_indexed_event_set_edited(row, TRUE);
		}
	}
	enqueue(self, matrix_index_op_new_internal(row, matrix_indexed_event_get_room_id(row),
	                                           matrix_indexed_event_get_event_id(row)));
	walk->indexed++;
}

static void history_next(GTask *task);

/* The current room is walked to the end: mark it, then the next one. */
static void
room_finished(
	GTask *task
){
	MatrixClient *self = g_task_get_source_object(task);
	HistoryWalk *walk = g_task_get_task_data(task);
	g_autofree gchar *key = done_key(g_ptr_array_index(walk->room_ids, walk->room));
	MatrixIndexWorker *worker = matrix_client_get_index_worker_internal(self);

	/* the rows first, then the mark: both in order on the thread */
	matrix_client_flush_event_index(self, NULL);
	if (worker != NULL)
		matrix_index_worker_set_value_internal(worker, key, "1");
	walk->room++;
	walk->before = G_MAXINT64;
	g_hash_table_remove_all(walk->edits);
	g_hash_table_remove_all(walk->redactions);
}

/*
 * on_chunk_read:
 *
 * A chunk of stored events came from the index's thread: parse it,
 * decrypt what is encrypted (main loop: the crypto machine lives here)
 * and queue the rows; then the next chunk.
 */
static void
on_chunk_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	MatrixClient *self = g_task_get_source_object(task);
	HistoryWalk *walk = g_task_get_task_data(task);
	g_auto(GStrv) rows = NULL;
	MatrixEncryptor *encryptor;
	MatrixRoom *room;
	const gchar *room_id;
	GError *error = NULL;
	gboolean done = FALSE;
	gint64 oldest = 0;
	guint n;
	guint i;

	(void)source;
	rows = matrix_index_worker_read_finish_internal(result, &oldest, &done, &error);
	if (rows == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	room_id = g_ptr_array_index(walk->room_ids, walk->room);
	room = matrix_client_get_room(self, room_id);
	if (done || room == NULL)
	{
		/* walked before (or gone): nothing to mark again */
		walk->room++;
		walk->before = G_MAXINT64;
		g_hash_table_remove_all(walk->edits);
		g_hash_table_remove_all(walk->redactions);
		history_next(g_steal_pointer(&task));
		return;
	}
	encryptor = matrix_client_get_encryptor(self);
	n = g_strv_length(rows);
	/* Newest first, so edits come before what they edit. */
	for (i = n; i > 0; i--)
	{
		g_autoptr(JsonNode) node = NULL;
		g_autoptr(MatrixEvent) event = NULL;

		node = matrix_json_parse_object(rows[i - 1], strlen(rows[i - 1]), NULL);
		if (node == NULL || matrix_event_is_gap_marker_json(json_node_get_object(node)))
			continue;
		event = matrix_event_new_from_json(node, room_id, NULL);
		if (event == NULL)
			continue;
		if (MATRIX_IS_REDACTION_EVENT(event))
		{
			note_redaction(walk, event);
			continue;
		}
		if (redact_stored(self, walk, room, event))
			continue;
		if (MATRIX_IS_ENCRYPTED_EVENT(event))
		{
			if (!matrix_client_get_index_encrypted(self) || encryptor == NULL)
				continue;
			/* Not live: decrypts with the keys we hold, never acts on
			 * in-room verification messages. */
			matrix_encryptor_process_event(encryptor, room, event, FALSE);
		}
		index_stored(self, walk, event);
	}
	if (n < MATRIX_EVENT_INDEXER_CHUNK)
		room_finished(task);
	else
		walk->before = oldest;
	history_next(g_steal_pointer(&task));
}

/* Takes @task: asks the index's thread for the next chunk, or finishes. */
static void
history_next(
	GTask *task
){
	MatrixClient *self = g_task_get_source_object(task);
	HistoryWalk *walk = g_task_get_task_data(task);
	MatrixIndexWorker *worker = matrix_client_get_index_worker_internal(self);
	g_autofree gchar *key = NULL;
	const gchar *room_id;

	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	if (walk->room >= walk->room_ids->len || worker == NULL || !matrix_client_get_index_events(self))
	{
		matrix_client_flush_event_index(self, NULL);
		g_task_return_int(task, walk->indexed);
		g_object_unref(task);
		return;
	}
	room_id = g_ptr_array_index(walk->room_ids, walk->room);
	/* the first read of a room says whether it was walked before */
	key = walk->before == G_MAXINT64 && !walk->force ? done_key(room_id) : NULL;
	matrix_index_worker_read_async_internal(worker, room_id, walk->before, MATRIX_EVENT_INDEXER_CHUNK, key,
	                                        g_task_get_cancellable(task), on_chunk_read, task);
}

/**
 * matrix_client_index_history_async:
 * @self: a #MatrixClient
 * @room_id: (nullable): one room to (re)index, or %NULL for every
 *   joined room not indexed yet
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Indexes the history already in the store, for rooms whose timeline was
 * never opened since indexing was turned on.  Encrypted messages are
 * decrypted with the keys this device holds (and indexed only while
 * matrix_client_get_index_encrypted() is %TRUE); messages whose keys are
 * missing are skipped and indexed later, when a timeline decrypts them.
 *
 * The store is read on the index's thread, %MATRIX_EVENT_INDEXER_CHUNK
 * events at a time; each chunk is decrypted on the main loop between
 * reads and its rows written on the index's thread, so the main loop is
 * never blocked on the disk.  Every room walked to the end is
 * remembered, so later calls with %NULL skip it (until its rows are
 * purged).  Naming a room walks it again from scratch: its rows are
 * removed first, then rebuilt.
 */
void
matrix_client_index_history_async(
	MatrixClient        *self,
	const gchar         *room_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	HistoryWalk *walk;

	g_return_if_fail(MATRIX_IS_CLIENT(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_index_history_async);
	if (matrix_client_get_store(self) == NULL || !matrix_client_get_index_events(self))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "The event index is turned off");
		g_object_unref(task);
		return;
	}

	walk = g_new0(HistoryWalk, 1);
	walk->room_ids = g_ptr_array_new_with_free_func(g_free);
	walk->before = G_MAXINT64;
	walk->edits = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	walk->redactions = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_ptr_array_unref);
	g_task_set_task_data(task, walk, (GDestroyNotify)history_walk_free);

	if (room_id != NULL)
	{
		if (matrix_client_get_room(self, room_id) == NULL)
		{
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown room");
			g_object_unref(task);
			return;
		}
		/* its rows go first (on the thread, before the reads) */
		matrix_client_index_purge_internal(self, room_id, FALSE);
		walk->force = TRUE;
		g_ptr_array_add(walk->room_ids, g_strdup(room_id));
	}
	else
	{
		GListModel *rooms;
		guint n;
		guint i;

		rooms = matrix_client_get_rooms(self);
		n = g_list_model_get_n_items(rooms);
		for (i = 0; i < n; i++)
		{
			g_autoptr(MatrixRoom) room = g_list_model_get_item(rooms, i);

			g_ptr_array_add(walk->room_ids, g_strdup(matrix_room_get_room_id(room)));
		}
	}
	history_next(task);
}

/**
 * matrix_client_index_history_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: the number of rows written, or -1 on error
 */
gint64
matrix_client_index_history_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), -1);
	return (gint64)g_task_propagate_int(G_TASK(result), error);
}

/**
 * matrix_client_reindex_encrypted_history_async:
 * @self: a #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Walks the stored history of every joined encrypted room again, as
 * matrix_client_index_history_async() does, even rooms walked before,
 * and without removing their rows: a row is replaced in place, so the
 * messages that could not be decrypted on the earlier walk, and can be
 * now, are added.  Call it after many keys arrived at once, typically
 * when a key backup restore finished on a new device:
 *
 * |[<!-- language="C" -->
 * static void
 * on_restored (GObject *source, GAsyncResult *result, gpointer user_data)
 * {
 *   MatrixClient *client = user_data;
 *   g_autoptr(MatrixBackupRestoreProgress) done = NULL;
 *
 *   done = matrix_crypto_machine_restore_key_backup_with_progress_finish (
 *     MATRIX_CRYPTO_MACHINE (source), result, NULL);
 *   if (done != NULL)
 *     matrix_client_reindex_encrypted_history_async (client, NULL, NULL, NULL);
 * }
 * ]|
 *
 * Nothing happens unless encrypted messages are indexed
 * (matrix_client_get_index_encrypted()); the task then returns 0.
 */
void
matrix_client_reindex_encrypted_history_async(
	MatrixClient        *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	HistoryWalk *walk;
	GListModel *rooms;
	guint n;
	guint i;

	g_return_if_fail(MATRIX_IS_CLIENT(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_reindex_encrypted_history_async);
	if (matrix_client_get_store(self) == NULL || !matrix_client_get_index_events(self))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "The event index is turned off");
		g_object_unref(task);
		return;
	}
	walk = g_new0(HistoryWalk, 1);
	walk->room_ids = g_ptr_array_new_with_free_func(g_free);
	walk->before = G_MAXINT64;
	walk->force = TRUE;
	walk->edits = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	walk->redactions = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_ptr_array_unref);
	g_task_set_task_data(task, walk, (GDestroyNotify)history_walk_free);
	if (matrix_client_get_index_encrypted(self))
	{
		rooms = matrix_client_get_rooms(self);
		n = g_list_model_get_n_items(rooms);
		for (i = 0; i < n; i++)
		{
			g_autoptr(MatrixRoom) room = g_list_model_get_item(rooms, i);

			if (matrix_room_is_encrypted(room))
				g_ptr_array_add(walk->room_ids, g_strdup(matrix_room_get_room_id(room)));
		}
	}
	history_next(task);
}

/**
 * matrix_client_reindex_encrypted_history_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: the number of rows written, or -1 on error
 */
gint64
matrix_client_reindex_encrypted_history_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), -1);
	return (gint64)g_task_propagate_int(G_TASK(result), error);
}

/* ── Backfill ────────────────────────────────────────────────────────── */

typedef struct
{
	MatrixTimeline *timeline;
	gint64          since;
	guint           max_pages;
	guint           pages;
	guint           delay;
} Backfill;

static void
backfill_free(
	Backfill *fill
){
	if (fill->delay != 0)
		matrix_source_remove(fill->delay);
	g_clear_object(&fill->timeline);
	g_free(fill);
}

/* The oldest loaded event's time, or G_MAXINT64 if none is loaded. */
static gint64
oldest_ts(
	MatrixTimeline *timeline
){
	g_autoptr(MatrixEvent) first = NULL;

	if (g_list_model_get_n_items(G_LIST_MODEL(timeline)) == 0)
		return G_MAXINT64;
	first = g_list_model_get_item(G_LIST_MODEL(timeline), 0);
	return matrix_event_get_origin_server_ts(first);
}

static void backfill_page(GTask *task);

static void
on_backfill_page(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	Backfill *fill;
	GError *error;

	fill = g_task_get_task_data(task);
	error = NULL;
	if (!matrix_timeline_paginate_backwards_finish(MATRIX_TIMELINE(source), result, &error))
	{
		g_task_return_error(task, error);
		return;
	}
	fill->pages++;
	backfill_page(g_steal_pointer(&task));
}

static gboolean
on_backfill_delay(
	gpointer user_data
){
	GTask *task;
	Backfill *fill;

	task = G_TASK(user_data);
	fill = g_task_get_task_data(task);
	fill->delay = 0;
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return G_SOURCE_REMOVE;
	}
	matrix_timeline_paginate_backwards_async(fill->timeline, 100, g_task_get_cancellable(task), on_backfill_page, task);
	return G_SOURCE_REMOVE;
}

/* Takes @task: one more page, after a pause, or the end. */
static void
backfill_page(
	GTask *task
){
	Backfill *fill;

	fill = g_task_get_task_data(task);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	if (fill->pages >= fill->max_pages || oldest_ts(fill->timeline) < fill->since ||
	    !matrix_timeline_can_paginate_backwards(fill->timeline))
	{
		g_task_return_int(task, fill->pages);
		g_object_unref(task);
		return;
	}
	/* No pause before the first page. */
	if (fill->pages == 0)
	{
		matrix_timeline_paginate_backwards_async(fill->timeline, 100, g_task_get_cancellable(task), on_backfill_page,
		                                         task);
		return;
	}
	fill->delay = matrix_timeout_add(matrix_context_of(g_task_get_source_object(task)), MATRIX_EVENT_INDEXER_PAGE_DELAY_MS, on_backfill_delay, task);
}

/**
 * matrix_client_backfill_room_async:
 * @self: a #MatrixClient
 * @room_id: the room
 * @since_ms: page back until the oldest loaded message is older than
 *   this (milliseconds since the epoch)
 * @max_pages: the most pages of 100 events to fetch (at least 1)
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Fetches older history of a room from the homeserver so the event
 * index covers it: pages of 100 events, with a pause of
 * %MATRIX_EVENT_INDEXER_PAGE_DELAY_MS between pages, until @since_ms is
 * reached, the room's history ends, or @max_pages pages were fetched.
 * Fetched events enter the room's timeline (and the store) as when
 * scrolling up.
 */
void
matrix_client_backfill_room_async(
	MatrixClient        *self,
	const gchar         *room_id,
	gint64               since_ms,
	guint                max_pages,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	Backfill *fill;
	MatrixRoom *room;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(room_id != NULL);

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_backfill_room_async);
	room = matrix_client_get_room(self, room_id);
	if (room == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown room");
		g_object_unref(task);
		return;
	}
	fill = g_new0(Backfill, 1);
	fill->timeline = g_object_ref(matrix_room_get_timeline(room));
	fill->since = since_ms;
	fill->max_pages = MAX(max_pages, 1);
	g_task_set_task_data(task, fill, (GDestroyNotify)backfill_free);
	backfill_page(task);
}

/**
 * matrix_client_backfill_room_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: the number of pages fetched (0 on error)
 */
guint
matrix_client_backfill_room_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	gssize pages;

	g_return_val_if_fail(g_task_is_valid(result, self), 0);
	pages = g_task_propagate_int(G_TASK(result), error);
	return pages > 0 ? (guint)pages : 0;
}
