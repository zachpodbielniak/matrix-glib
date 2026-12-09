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
 *      with the keys we hold, a chunk per main-loop iteration.  A room
 *      done once is marked in the store and not walked again.
 *   3. Backfill: matrix_client_backfill_room_async() pages a room's
 *      history back from the homeserver (which goes through 1).
 *
 * Policy lives on the client: nothing is indexed until
 * matrix_client_set_index_events(), and decrypted messages only with
 * matrix_client_set_index_encrypted().  The index is only ever in the
 * encrypted store.
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"
#include "events/matrix-event-private.h"

#include <string.h>

/* The store key marking a room's stored history as indexed. */
#define HISTORY_DONE_KEY "matrix.index.history."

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
 * Returns: %TRUE on success (including when there was nothing to do)
 */
gboolean
matrix_client_index_event(
	MatrixClient *self,
	MatrixEvent  *event,
	GError      **error
){
	g_autoptr(MatrixIndexedEvent) row = NULL;
	MatrixStore *store;
	const gchar *room_id;
	const gchar *event_id;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(MATRIX_IS_EVENT(event), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	store = matrix_client_get_store(self);
	if (!matrix_client_get_index_events(self) || store == NULL || matrix_event_is_local_echo(event))
		return TRUE;
	room_id = matrix_event_get_room_id(event);
	event_id = matrix_event_get_event_id(event);
	if (room_id == NULL || event_id == NULL)
		return TRUE;

	/* A redaction takes the row away (its text is gone everywhere). */
	if (matrix_event_is_redacted(event) ||
	    (MATRIX_IS_ENCRYPTED_EVENT(event) && matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)) != NULL &&
	     matrix_event_is_redacted(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)))))
		return matrix_store_unindex_event(store, room_id, event_id, error);

	row = matrix_indexed_event_new_from_event(event);
	if (row == NULL)
		return TRUE;
	if (matrix_indexed_event_get_encrypted(row) && !matrix_client_get_index_encrypted(self))
		return TRUE;
	return matrix_store_index_event(store, row, error);
}

/**
 * matrix_client_query_events:
 * @self: a #MatrixClient
 * @query: the question
 * @error: return location for a #GError
 *
 * Searches the event index across every room (see
 * matrix_store_query_index()).  The index holds what this client has
 * seen since indexing was turned on, plus stored history once
 * matrix_client_index_history_async() has walked it.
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
	return matrix_store_query_index(store, query, error);
}

/* ── Stored history ──────────────────────────────────────────────────── */

typedef struct
{
	GPtrArray  *room_ids;   /* rooms still to walk */
	guint       room;       /* index into room_ids */
	gint64      before;     /* store cursor in the current room */
	gboolean    force;      /* walk even rooms marked done */
	GHashTable *edits;      /* target id -> newest edit MatrixEvent (current room) */
	gint64      indexed;    /* rows written */
	guint       source;
} HistoryWalk;

static void
history_walk_free(
	HistoryWalk *walk
){
	if (walk->source != 0)
		g_source_remove(walk->source);
	g_ptr_array_unref(walk->room_ids);
	g_hash_table_unref(walk->edits);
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

/*
 * index_stored:
 *
 * Indexes one stored event of the walk.  The walk goes newest first, so
 * an edit is always seen before the message it edits: edits are kept
 * (the newest per target, from the target's sender) and applied when
 * their target comes up.
 */
static gboolean
index_stored(
	MatrixClient *self,
	HistoryWalk  *walk,
	MatrixEvent  *event,
	GError      **error
){
	g_autoptr(MatrixIndexedEvent) row = NULL;
	MatrixEvent *eff;
	MatrixEvent *edit;
	const gchar *replaces;

	eff = readable(event);
	if (eff == NULL || matrix_event_is_redacted(event))
		return TRUE;
	if (MATRIX_IS_MESSAGE_EVENT(eff))
	{
		replaces = matrix_message_event_get_replaces(MATRIX_MESSAGE_EVENT(eff));
		if (replaces != NULL)
		{
			if (!g_hash_table_contains(walk->edits, replaces))
				g_hash_table_insert(walk->edits, g_strdup(replaces), g_object_ref(event));
			return TRUE;
		}
	}

	row = matrix_indexed_event_new_from_event(event);
	if (row == NULL)
		return TRUE;
	if (matrix_indexed_event_get_encrypted(row) && !matrix_client_get_index_encrypted(self))
		return TRUE;

	/* A valid edit (same sender, same type) replaces the text. */
	edit = g_hash_table_lookup(walk->edits, matrix_indexed_event_get_event_id(row));
	if (edit != NULL && readable(edit) != NULL &&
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
	if (!matrix_store_index_event(matrix_client_get_store(self), row, error))
		return FALSE;
	walk->indexed++;
	return TRUE;
}

/* Moves to the next room, marking the finished one done. */
static void
next_room(
	MatrixClient *self,
	HistoryWalk  *walk,
	gboolean      finished
){
	if (finished)
	{
		g_autofree gchar *key = NULL;
		g_autoptr(GError) error = NULL;

		key = g_strconcat(HISTORY_DONE_KEY, (const gchar *)g_ptr_array_index(walk->room_ids, walk->room), NULL);
		if (!matrix_store_set_value(matrix_client_get_store(self), key, "1", &error))
			g_debug("Could not mark a room's history indexed: %s", error->message);
	}
	walk->room++;
	walk->before = G_MAXINT64;
	g_hash_table_remove_all(walk->edits);
}

/*
 * history_step:
 *
 * One main-loop iteration of the walk: skip rooms already done, else
 * read, decrypt and index one chunk of the current room.  Decryption and
 * the store are main-thread only, so the walk yields between chunks
 * instead of running on a worker.
 */
static gboolean
history_step(
	gpointer user_data
){
	GTask *task;
	MatrixClient *self;
	HistoryWalk *walk;
	MatrixStore *store;
	MatrixEncryptor *encryptor;
	MatrixRoom *room;
	g_auto(GStrv) rows = NULL;
	GError *error;
	const gchar *room_id;
	gint64 oldest;
	guint n;
	guint i;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	walk = g_task_get_task_data(task);
	store = matrix_client_get_store(self);
	error = NULL;

	if (g_task_return_error_if_cancelled(task))
	{
		walk->source = 0;
		return G_SOURCE_REMOVE;
	}

	/* Skip rooms that are done or gone. */
	while (walk->room < walk->room_ids->len)
	{
		g_autofree gchar *key = NULL;
		g_autofree gchar *done = NULL;

		room_id = g_ptr_array_index(walk->room_ids, walk->room);
		if (matrix_client_get_room(self, room_id) == NULL)
		{
			next_room(self, walk, FALSE);
			continue;
		}
		if (walk->force || walk->before != G_MAXINT64)
			break;
		key = g_strconcat(HISTORY_DONE_KEY, room_id, NULL);
		done = matrix_store_get_value(store, key, NULL);
		if (g_strcmp0(done, "1") != 0)
			break;
		next_room(self, walk, FALSE);
	}
	if (walk->room >= walk->room_ids->len)
	{
		walk->source = 0;
		g_task_return_int(task, walk->indexed);
		return G_SOURCE_REMOVE;
	}

	room_id = g_ptr_array_index(walk->room_ids, walk->room);
	room = matrix_client_get_room(self, room_id);
	encryptor = matrix_client_get_encryptor(self);
	rows = matrix_store_get_timeline(store, room_id, walk->before, MATRIX_EVENT_INDEXER_CHUNK, &oldest, &error);
	if (rows == NULL)
	{
		walk->source = 0;
		g_task_return_error(task, error);
		return G_SOURCE_REMOVE;
	}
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
		if (MATRIX_IS_ENCRYPTED_EVENT(event))
		{
			if (!matrix_client_get_index_encrypted(self) || encryptor == NULL)
				continue;
			/* Not live: decrypts with the keys we hold, never acts on
			 * in-room verification messages. */
			matrix_encryptor_process_event(encryptor, room, event, FALSE);
		}
		if (!index_stored(self, walk, event, &error))
		{
			walk->source = 0;
			g_task_return_error(task, error);
			return G_SOURCE_REMOVE;
		}
	}

	if (n < MATRIX_EVENT_INDEXER_CHUNK)
		next_room(self, walk, TRUE);
	else
		walk->before = oldest;
	return G_SOURCE_CONTINUE;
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
 * The walk runs on the main loop at low priority, one chunk of
 * %MATRIX_EVENT_INDEXER_CHUNK events per iteration.  Every room walked to
 * the end is remembered, so later calls with %NULL skip it.  Naming a
 * room walks it again from scratch: its rows are removed first, then
 * rebuilt.
 */
void
matrix_client_index_history_async(
	MatrixClient        *self,
	const gchar         *room_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(GTask) task = NULL;
	HistoryWalk *walk;
	MatrixStore *store;

	g_return_if_fail(MATRIX_IS_CLIENT(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_index_history_async);
	store = matrix_client_get_store(self);
	if (store == NULL || !matrix_client_get_index_events(self))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "The event index is turned off");
		return;
	}

	walk = g_new0(HistoryWalk, 1);
	walk->room_ids = g_ptr_array_new_with_free_func(g_free);
	walk->before = G_MAXINT64;
	walk->edits = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	g_task_set_task_data(task, walk, (GDestroyNotify)history_walk_free);

	if (room_id != NULL)
	{
		g_autoptr(GError) error = NULL;

		if (matrix_client_get_room(self, room_id) == NULL)
		{
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown room");
			return;
		}
		if (!matrix_store_purge_index(store, room_id, FALSE, &error))
		{
			g_task_return_error(task, g_steal_pointer(&error));
			return;
		}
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
	walk->source = g_idle_add_full(G_PRIORITY_LOW, history_step, g_object_ref(task), g_object_unref);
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
		g_source_remove(fill->delay);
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
	fill->delay = g_timeout_add(MATRIX_EVENT_INDEXER_PAGE_DELAY_MS, on_backfill_delay, task);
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
