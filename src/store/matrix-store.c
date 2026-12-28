/* matrix-store.c - persistent client state
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The public wrappers are the validation boundary: identifiers and
 * values that reach a backend are non-NULL (except where a NULL value
 * means "delete"), bounded and valid UTF-8.  Everything else, including
 * text shaped like SQL, is data and is stored verbatim.
 */

#include "matrix-glib.h"
#include "util/matrix-source.h"
#include "store/matrix-store-writer-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_TIMELINE_LIMIT (1000)

/**
 * MatrixStore:
 *
 * Persistent client state: the sync token and filter id, global and
 * per-room account data, room state by (room, type, state key), the
 * timeline per room in order with a back-pagination token, encrypted
 * crypto pickles by (kind, id), and a small key/value table.
 * Implementations: #MatrixStoreSql (SQLCipher, the real one) and
 * #MatrixStoreMemory (tests).
 *
 * The calls are synchronous.  On #MatrixStoreSql a write only queues
 * (the store writes on a thread of its own), but a read the queue
 * cannot answer is disk I/O: never call the getters, or
 * matrix_store_flush(), on a thread that runs a main loop.  matrix-glib
 * reads on the store's thread itself.
 */

G_DEFINE_INTERFACE(MatrixStore, matrix_store, G_TYPE_OBJECT)

static void
matrix_store_default_init(
	MatrixStoreInterface *iface
){
	(void)iface;
}

static gboolean
check_id(
	const gchar *value,
	gboolean     allow_empty,
	const gchar *what,
	GError     **error
){
	gsize len;

	len = value != NULL ? strlen(value) : 0;
	if (value == NULL || (len == 0 && !allow_empty) || len > MATRIX_STORE_MAX_KEY ||
	    !g_utf8_validate(value, (gssize)len, NULL))
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		            "Invalid %s for the store", what);
		return FALSE;
	}
	return TRUE;
}

/* NULL is allowed (it deletes); otherwise bounded UTF-8. */
static gboolean
check_value(
	const gchar *value,
	GError     **error
){
	gsize len;

	if (value == NULL)
		return TRUE;
	len = strlen(value);
	if (len > MATRIX_STORE_MAX_VALUE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Value is too large for the store");
		return FALSE;
	}
	if (!g_utf8_validate(value, (gssize)len, NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Store values must be valid UTF-8");
		return FALSE;
	}
	return TRUE;
}

#define GET_IFACE_OR_FAIL(self, vfunc, error, retval) \
	G_STMT_START { \
		if (MATRIX_STORE_GET_IFACE(self)->vfunc == NULL) \
		{ \
			g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, \
			            "%s does not implement " #vfunc, G_OBJECT_TYPE_NAME(self)); \
			return retval; \
		} \
	} G_STMT_END

/**
 * matrix_store_get_value:
 * @self: a #MatrixStore
 * @key: the key
 * @error: return location for a #GError
 *
 * Reads a key/value entry.
 *
 * Returns: (transfer full) (nullable): the value, or %NULL if absent or
 *   on error
 */
gchar *
matrix_store_get_value(
	MatrixStore *self,
	const gchar *key,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!check_id(key, FALSE, "key", error))
		return NULL;
	GET_IFACE_OR_FAIL(self, get_value, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->get_value(self, key, error);
}

/**
 * matrix_store_set_value:
 * @self: a #MatrixStore
 * @key: the key
 * @value: (nullable): the value, or %NULL to delete the entry
 * @error: return location for a #GError
 *
 * Writes or deletes a key/value entry.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_set_value(
	MatrixStore *self,
	const gchar *key,
	const gchar *value,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!check_id(key, FALSE, "key", error) || !check_value(value, error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, set_value, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->set_value(self, key, value, error);
}

/**
 * matrix_store_get_sync_token:
 * @self: a #MatrixStore
 * @error: return location for a #GError
 *
 * Reads the `next_batch` token of the last processed sync.
 *
 * Returns: (transfer full) (nullable): the token
 */
gchar *
matrix_store_get_sync_token(
	MatrixStore *self,
	GError     **error
){
	return matrix_store_get_value(self, MATRIX_STORE_KEY_SYNC_TOKEN, error);
}

/**
 * matrix_store_set_sync_token:
 * @self: a #MatrixStore
 * @token: (nullable): the new token, or %NULL to forget it
 * @error: return location for a #GError
 *
 * Saves the sync token.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_set_sync_token(
	MatrixStore *self,
	const gchar *token,
	GError     **error
){
	return matrix_store_set_value(self, MATRIX_STORE_KEY_SYNC_TOKEN, token, error);
}

/**
 * matrix_store_get_filter_id:
 * @self: a #MatrixStore
 * @error: return location for a #GError
 *
 * Reads the uploaded sync filter id.
 *
 * Returns: (transfer full) (nullable): the filter id
 */
gchar *
matrix_store_get_filter_id(
	MatrixStore *self,
	GError     **error
){
	return matrix_store_get_value(self, MATRIX_STORE_KEY_FILTER_ID, error);
}

/**
 * matrix_store_set_filter_id:
 * @self: a #MatrixStore
 * @filter_id: (nullable): the filter id, or %NULL to forget it
 * @error: return location for a #GError
 *
 * Saves the sync filter id.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_set_filter_id(
	MatrixStore *self,
	const gchar *filter_id,
	GError     **error
){
	return matrix_store_set_value(self, MATRIX_STORE_KEY_FILTER_ID, filter_id, error);
}

/**
 * matrix_store_get_account_data:
 * @self: a #MatrixStore
 * @room_id: (nullable): the room, or %NULL for global account data
 * @type: the account data type, e.g. `m.direct`
 * @error: return location for a #GError
 *
 * Reads account data content (JSON text).
 *
 * Returns: (transfer full) (nullable): the content
 */
gchar *
matrix_store_get_account_data(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if ((room_id != NULL && !check_id(room_id, FALSE, "room id", error)) ||
	    !check_id(type, FALSE, "type", error))
		return NULL;
	GET_IFACE_OR_FAIL(self, get_account_data, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->get_account_data(self, room_id != NULL ? room_id : "", type, error);
}

/**
 * matrix_store_set_account_data:
 * @self: a #MatrixStore
 * @room_id: (nullable): the room, or %NULL for global account data
 * @type: the account data type
 * @content: (nullable): the content (JSON text), or %NULL to delete
 * @error: return location for a #GError
 *
 * Writes or deletes account data.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_set_account_data(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	const gchar *content,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if ((room_id != NULL && !check_id(room_id, FALSE, "room id", error)) ||
	    !check_id(type, FALSE, "type", error) || !check_value(content, error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, set_account_data, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->set_account_data(self, room_id != NULL ? room_id : "", type,
	                                                      content, error);
}

/**
 * matrix_store_get_state_event:
 * @self: a #MatrixStore
 * @room_id: the room
 * @type: the event type
 * @state_key: the state key (may be empty)
 * @error: return location for a #GError
 *
 * Reads the current state event for (@room_id, @type, @state_key).
 *
 * Returns: (transfer full) (nullable): the event JSON
 */
gchar *
matrix_store_get_state_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	const gchar *state_key,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!check_id(room_id, FALSE, "room id", error) || !check_id(type, FALSE, "type", error) ||
	    !check_id(state_key, TRUE, "state key", error))
		return NULL;
	GET_IFACE_OR_FAIL(self, get_state_event, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->get_state_event(self, room_id, type, state_key, error);
}

/**
 * matrix_store_set_state_event:
 * @self: a #MatrixStore
 * @room_id: the room
 * @type: the event type
 * @state_key: the state key (may be empty)
 * @event: (nullable): the event JSON, or %NULL to delete
 * @error: return location for a #GError
 *
 * Replaces (or deletes) a room state entry.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_set_state_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	const gchar *state_key,
	const gchar *event,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!check_id(room_id, FALSE, "room id", error) || !check_id(type, FALSE, "type", error) ||
	    !check_id(state_key, TRUE, "state key", error) || !check_value(event, error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, set_state_event, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->set_state_event(self, room_id, type, state_key, event, error);
}

/**
 * matrix_store_get_state_events:
 * @self: a #MatrixStore
 * @room_id: the room
 * @type: (nullable): only this event type, or %NULL for all
 * @error: return location for a #GError
 *
 * Lists a room's state events, ordered by type then state key.
 *
 * Returns: (transfer full) (array zero-terminated=1) (nullable): the
 *   event JSON strings (empty if none), or %NULL on error
 */
gchar **
matrix_store_get_state_events(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *type,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!check_id(room_id, FALSE, "room id", error) ||
	    (type != NULL && !check_id(type, FALSE, "type", error)))
		return NULL;
	GET_IFACE_OR_FAIL(self, get_state_events, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->get_state_events(self, room_id, type, error);
}

/**
 * matrix_store_add_timeline_event:
 * @self: a #MatrixStore
 * @room_id: the room
 * @event_id: the event id
 * @event: the event JSON
 * @prepend: %TRUE to insert before the oldest stored event
 *   (back-pagination), %FALSE to append after the newest (sync)
 * @position: (out) (optional): the event's position in the room timeline
 * @error: return location for a #GError
 *
 * Adds an event to a room's timeline.  Positions are strictly ordered
 * per room.  An event id already present keeps its position and gets the
 * new JSON (for example after a redaction).
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_add_timeline_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *event_id,
	const gchar *event,
	gboolean     prepend,
	gint64      *position,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!check_id(room_id, FALSE, "room id", error) || !check_id(event_id, FALSE, "event id", error))
		return FALSE;
	if (event == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Timeline event is NULL");
		return FALSE;
	}
	if (!check_value(event, error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, add_timeline_event, error, FALSE);
	/* @position NULL: the caller does not need it (a store with a
	 * thread of its own then need not wait for the write) */
	return MATRIX_STORE_GET_IFACE(self)->add_timeline_event(self, room_id, event_id, event, prepend, position,
	                                                        error);
}

/**
 * matrix_store_remove_timeline_event:
 * @self: a #MatrixStore
 * @room_id: the room
 * @event_id: the event id
 * @error: return location for a #GError
 *
 * Takes an event out of a room's timeline, so that adding it again gives
 * it a new place.  The event index is not touched.  An event that is not
 * there is no error.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_remove_timeline_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!check_id(room_id, FALSE, "room id", error) || !check_id(event_id, FALSE, "event id", error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, remove_timeline_event, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->remove_timeline_event(self, room_id, event_id, error);
}

/**
 * matrix_store_get_timeline:
 * @self: a #MatrixStore
 * @room_id: the room
 * @before: return events strictly before this position; %G_MAXINT64 for
 *   the newest
 * @limit: at most this many events (capped at 1000)
 * @oldest_position: (out) (optional): the position of the oldest returned
 *   event (pass it as @before to page further back), or @before if none
 * @error: return location for a #GError
 *
 * Reads up to @limit events before @before, oldest first.
 *
 * Returns: (transfer full) (array zero-terminated=1) (nullable): the
 *   event JSON strings (empty if none), or %NULL on error
 */
gchar **
matrix_store_get_timeline(
	MatrixStore *self,
	const gchar *room_id,
	gint64       before,
	guint        limit,
	gint64      *oldest_position,
	GError     **error
){
	gint64 dummy;

	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!check_id(room_id, FALSE, "room id", error))
		return NULL;
	GET_IFACE_OR_FAIL(self, get_timeline, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->get_timeline(self, room_id, before, MIN(limit, MAX_TIMELINE_LIMIT),
	                                                  oldest_position != NULL ? oldest_position : &dummy,
	                                                  error);
}

/**
 * matrix_store_get_pagination_token:
 * @self: a #MatrixStore
 * @room_id: the room
 * @error: return location for a #GError
 *
 * Reads the token for paginating further back than the oldest stored
 * event (`prev_batch` / `/messages` `end`).
 *
 * Returns: (transfer full) (nullable): the token
 */
gchar *
matrix_store_get_pagination_token(
	MatrixStore *self,
	const gchar *room_id,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!check_id(room_id, FALSE, "room id", error))
		return NULL;
	GET_IFACE_OR_FAIL(self, get_pagination_token, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->get_pagination_token(self, room_id, error);
}

/**
 * matrix_store_set_pagination_token:
 * @self: a #MatrixStore
 * @room_id: the room
 * @token: (nullable): the token, or %NULL when the start of the room is
 *   reached
 * @error: return location for a #GError
 *
 * Saves the back-pagination token.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_set_pagination_token(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *token,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!check_id(room_id, FALSE, "room id", error) || !check_value(token, error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, set_pagination_token, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->set_pagination_token(self, room_id, token, error);
}

/**
 * matrix_store_get_pickle:
 * @self: a #MatrixStore
 * @kind: the object kind, e.g. `olm_account`, `olm_session`,
 *   `megolm_inbound`
 * @id: the object id
 * @error: return location for a #GError
 *
 * Reads an encrypted crypto pickle (opaque text).
 *
 * Returns: (transfer full) (nullable): the pickle; free it with
 *   matrix_secure_free_string()
 */
gchar *
matrix_store_get_pickle(
	MatrixStore *self,
	const gchar *kind,
	const gchar *id,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!check_id(kind, FALSE, "pickle kind", error) || !check_id(id, FALSE, "pickle id", error))
		return NULL;
	GET_IFACE_OR_FAIL(self, get_pickle, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->get_pickle(self, kind, id, error);
}

/**
 * matrix_store_set_pickle:
 * @self: a #MatrixStore
 * @kind: the object kind
 * @id: the object id
 * @pickle: (nullable): the encrypted pickle, or %NULL to delete
 * @error: return location for a #GError
 *
 * Writes (or deletes) a crypto pickle.  Pickles must already be
 * encrypted with a pickle key (%MATRIX_PICKLE_KEY_LEN bytes).  (The send
 * queue keeps unsent messages under the kind `client.outbox`: the user's
 * own text, no key material, protected by the store's encryption like the
 * event index.)
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_set_pickle(
	MatrixStore *self,
	const gchar *kind,
	const gchar *id,
	const gchar *pickle,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!check_id(kind, FALSE, "pickle kind", error) || !check_id(id, FALSE, "pickle id", error) ||
	    !check_value(pickle, error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, set_pickle, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->set_pickle(self, kind, id, pickle, error);
}

/**
 * matrix_store_list_pickle_ids:
 * @self: a #MatrixStore
 * @kind: the object kind
 * @error: return location for a #GError
 *
 * Lists the ids stored under @kind, sorted.
 *
 * Returns: (transfer full) (array zero-terminated=1) (nullable): the ids
 *   (empty if none), or %NULL on error
 */
gchar **
matrix_store_list_pickle_ids(
	MatrixStore *self,
	const gchar *kind,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (!check_id(kind, FALSE, "pickle kind", error))
		return NULL;
	GET_IFACE_OR_FAIL(self, list_pickle_ids, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->list_pickle_ids(self, kind, error);
}

/* ── Batches ─────────────────────────────────────────────────────────── */

/**
 * matrix_store_begin_batch:
 * @self: a #MatrixStore
 * @error: return location for a #GError
 *
 * Opens a batch: every write until matrix_store_commit_batch() or
 * matrix_store_rollback_batch() becomes durable together, or not at all.
 * On #MatrixStoreSql a batch is one database transaction, so a sync batch
 * that writes thousands of rows costs one commit (one fsync) instead of
 * one per row.
 *
 * A batch is for synchronous work only: open it, write, commit or roll
 * back, all without returning to the main loop.  Anything else that runs
 * while a batch is open shares it, and a rollback would undo that
 * unrelated write too.  Batches do not nest: opening a second one fails
 * with %MATRIX_ERROR_INVALID_ARGUMENT.  A store without batches fails
 * with %MATRIX_ERROR_NOT_SUPPORTED; the caller then writes without one.
 *
 * Returns: %TRUE if the batch is open
 */
gboolean
matrix_store_begin_batch(
	MatrixStore *self,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	GET_IFACE_OR_FAIL(self, begin_batch, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->begin_batch(self, error);
}

/**
 * matrix_store_commit_batch:
 * @self: a #MatrixStore
 * @error: return location for a #GError
 *
 * Makes every write of the open batch durable.  If the commit fails, the
 * batch is rolled back (none of its writes persist) and the batch is
 * closed either way.  Committing without an open batch fails with
 * %MATRIX_ERROR_INVALID_ARGUMENT.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_commit_batch(
	MatrixStore *self,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	GET_IFACE_OR_FAIL(self, commit_batch, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->commit_batch(self, error);
}

/**
 * matrix_store_rollback_batch:
 * @self: a #MatrixStore
 *
 * Discards every write of the open batch and closes it.  Does nothing
 * without an open batch.
 */
void
matrix_store_rollback_batch(
	MatrixStore *self
){
	g_return_if_fail(MATRIX_IS_STORE(self));

	if (MATRIX_STORE_GET_IFACE(self)->rollback_batch == NULL)
	{
		g_critical("%s implements no rollback_batch", G_OBJECT_TYPE_NAME(self));
		return;
	}
	MATRIX_STORE_GET_IFACE(self)->rollback_batch(self);
}

/* ── The event index ─────────────────────────────────────────────────── */

/* A row's text fields are bounded like every other store value. */
static gboolean
check_indexed_event(
	MatrixIndexedEvent *event,
	GError            **error
){
	const gchar *texts[7];
	guint i;

	if (!check_id(matrix_indexed_event_get_room_id(event), FALSE, "room id", error) ||
	    !check_id(matrix_indexed_event_get_event_id(event), FALSE, "event id", error) ||
	    !check_id(matrix_indexed_event_get_sender(event), FALSE, "sender", error) ||
	    !check_id(matrix_indexed_event_get_event_type(event), FALSE, "event type", error))
		return FALSE;
	texts[0] = matrix_indexed_event_get_msgtype(event);
	texts[1] = matrix_indexed_event_get_body(event);
	texts[2] = matrix_indexed_event_get_url(event);
	texts[3] = matrix_indexed_event_get_mimetype(event);
	texts[4] = matrix_indexed_event_get_filename(event);
	texts[5] = matrix_indexed_event_get_thread_root(event);
	texts[6] = matrix_indexed_event_get_reply_to(event);
	for (i = 0; i < G_N_ELEMENTS(texts); i++)
		if (!check_value(texts[i], error))
			return FALSE;
	return TRUE;
}

/**
 * matrix_store_index_event:
 * @self: a #MatrixStore
 * @event: the row (see matrix_indexed_event_new_from_event())
 * @error: return location for a #GError
 *
 * Adds @event to the event index, or replaces the row with the same room
 * and event id (an edit, or a late decryption).
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_index_event(
	MatrixStore        *self,
	MatrixIndexedEvent *event,
	GError            **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(event != NULL, FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!check_indexed_event(event, error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, index_event, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->index_event(self, event, error);
}

/**
 * matrix_store_unindex_event:
 * @self: a #MatrixStore
 * @room_id: the room
 * @event_id: the event
 * @error: return location for a #GError
 *
 * Removes one row from the event index (a redaction).  A missing row is
 * no error.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_unindex_event(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!check_id(room_id, FALSE, "room id", error) || !check_id(event_id, FALSE, "event id", error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, unindex_event, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->unindex_event(self, room_id, event_id, error);
}

/**
 * matrix_store_query_index:
 * @self: a #MatrixStore
 * @query: the question
 * @error: return location for a #GError
 *
 * Answers @query from the event index: every row matching all of its
 * filters (matrix_event_query_matches()), in its order (ties broken by
 * room id then event id), at most matrix_event_query_get_limit() rows.
 *
 * Returns: (transfer full) (element-type MatrixIndexedEvent) (nullable):
 *   the rows, or %NULL on error
 */
GPtrArray *
matrix_store_query_index(
	MatrixStore      *self,
	MatrixEventQuery *query,
	GError          **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(query != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	GET_IFACE_OR_FAIL(self, query_index, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->query_index(self, query, error);
}

/**
 * matrix_store_purge_index:
 * @self: a #MatrixStore
 * @room_id: (nullable): one room, or %NULL for every room
 * @encrypted_only: remove only rows of encrypted messages
 * @error: return location for a #GError
 *
 * Removes rows from the event index: when a room is left or forgotten,
 * when indexing is turned off, or when encrypted messages may no longer
 * be indexed.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_store_purge_index(
	MatrixStore *self,
	const gchar *room_id,
	gboolean     encrypted_only,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (room_id != NULL && !check_id(room_id, FALSE, "room id", error))
		return FALSE;
	GET_IFACE_OR_FAIL(self, purge_index, error, FALSE);
	return MATRIX_STORE_GET_IFACE(self)->purge_index(self, room_id, encrypted_only, error);
}

/**
 * matrix_store_count_index:
 * @self: a #MatrixStore
 * @room_id: (nullable): one room, or %NULL for every room
 * @error: return location for a #GError
 *
 * Counts the rows of the event index.
 *
 * Returns: the number of rows, or -1 on error
 */
gint64
matrix_store_count_index(
	MatrixStore *self,
	const gchar *room_id,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), -1);
	g_return_val_if_fail(error == NULL || *error == NULL, -1);

	if (room_id != NULL && !check_id(room_id, FALSE, "room id", error))
		return -1;
	GET_IFACE_OR_FAIL(self, count_index, error, -1);
	return MATRIX_STORE_GET_IFACE(self)->count_index(self, room_id, error);
}

/**
 * matrix_store_open_thread_handle:
 * @self: a #MatrixStore
 * @error: return location for a #GError
 *
 * Opens a second handle on the same store for one other thread: its own
 * database connection (store calls are synchronous; a handle lets that
 * thread make them without blocking the main loop, and without sharing
 * a connection between threads).  Use the handle from that one thread
 * only.  The in-memory store has none (%MATRIX_ERROR_NOT_SUPPORTED).
 *
 * Returns: (transfer full) (nullable): the handle, or %NULL
 */
MatrixStore *
matrix_store_open_thread_handle(
	MatrixStore *self,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	GET_IFACE_OR_FAIL(self, open_thread_handle, error, NULL);
	return MATRIX_STORE_GET_IFACE(self)->open_thread_handle(self, error);
}

/* ── The store's thread ──────────────────────────────────────────────── */

/* The thread of @self, or NULL (the in-memory store, a thread handle). */
static MatrixStoreWriter *
writer_of(
	MatrixStore *self
){
	return MATRIX_IS_STORE_SQL(self) ? matrix_store_sql_get_writer_internal(MATRIX_STORE_SQL(self)) : NULL;
}

/* Comes after every write queued before it. */
static gpointer
flush_check(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	return GINT_TO_POINTER(1);
}

/**
 * matrix_store_flush:
 * @self: a #MatrixStore
 * @error: return location for a #GError
 *
 * Waits until every write made so far is on disk.  The SQL store writes
 * through a thread of its own and returns from its calls at once; this
 * blocks, so call it only where waiting is fine (a program about to
 * exit, a test).  Applications use matrix_store_flush_async().
 *
 * A write that failed (a full disk) is held with every write after it;
 * each flush, and each batch begun, has them tried again.
 *
 * Returns: %FALSE if a write failed and still does (nothing after it was
 *   written)
 */
gboolean
matrix_store_flush(
	MatrixStore *self,
	GError     **error
){
	MatrixStoreWriter *writer;

	g_return_val_if_fail(MATRIX_IS_STORE(self), FALSE);
	writer = writer_of(self);
	if (writer == NULL)
		return TRUE;
	matrix_store_writer_retry_internal(writer);
	matrix_store_writer_wait_internal(writer, matrix_store_writer_get_seq_internal(writer));
	return matrix_store_writer_check_internal(writer, error);
}

static void
on_flushed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	GError *error = NULL;

	matrix_store_writer_run_finish_internal(result, &error);
	/* everything before has run: only a failure is left to report (asked
	 * for, not waited for: this is the main loop) */
	if (error == NULL)
		matrix_store_writer_check_internal(writer_of(g_task_get_source_object(task)), &error);
	if (error != NULL)
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/**
 * matrix_store_flush_async:
 * @self: a #MatrixStore
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when every write made so far is on disk
 * @user_data: data for @callback
 *
 * Like matrix_store_flush(), without waiting.
 */
void
matrix_store_flush_async(
	MatrixStore        *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixStoreWriter *writer;
	GTask *task;

	g_return_if_fail(MATRIX_IS_STORE(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_store_flush_async);
	writer = writer_of(self);
	if (writer == NULL)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	matrix_store_writer_retry_internal(writer);
	/* the task with the store as its source stays on this thread; the
	 * store's own has none (its dispose joins that thread) */
	matrix_store_writer_run_async_internal(writer, flush_check, NULL, NULL, NULL, cancellable, on_flushed, task);
}

/**
 * matrix_store_flush_finish:
 * @self: a #MatrixStore
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %FALSE if a write failed
 */
gboolean
matrix_store_flush_finish(
	MatrixStore  *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

typedef struct
{
	MatrixStoreThreadFunc func;
	gpointer              data;
	GDestroyNotify        data_free;
	GDestroyNotify        result_free;
} InlineRun;

static void
inline_run_free(
	InlineRun *run
){
	if (run->data != NULL && run->data_free != NULL)
		run->data_free(run->data);
	g_free(run);
}

static gboolean
run_inline(
	gpointer user_data
){
	GTask *task = G_TASK(user_data);
	InlineRun *run = g_task_get_task_data(task);
	GError *error = NULL;
	gpointer result;

	if (g_task_return_error_if_cancelled(task))
		return G_SOURCE_REMOVE;
	result = run->func(g_task_get_source_object(task), run->data, g_task_get_cancellable(task), &error);
	if (error != NULL)
	{
		if (result != NULL && run->result_free != NULL)
			run->result_free(result);
		g_task_return_error(task, error);
	}
	else
		g_task_return_pointer(task, result, run->result_free);
	return G_SOURCE_REMOVE;
}

static void
on_ran(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	GDestroyNotify result_free = g_task_get_task_data(task);
	GError *error = NULL;
	gpointer value;

	value = matrix_store_writer_run_finish_internal(result, &error);
	if (error != NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, value, result_free);
}

/*
 * matrix_store_run_async_internal:
 *
 * Runs @func with a handle on the store, off the main loop when the
 * store has a thread (after every write queued before), else (the
 * in-memory store) on the main loop from an idle.  @data is freed with
 * @data_free wherever the work ran.
 */
void
matrix_store_run_async_internal(
	MatrixStore          *self,
	MatrixStoreThreadFunc func,
	gpointer              data,
	GDestroyNotify        data_free,
	GDestroyNotify        result_free,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
){
	MatrixStoreWriter *writer;
	GTask *task;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_store_run_async_internal);
	writer = writer_of(self);
	if (writer == NULL)
	{
		InlineRun *run = g_new0(InlineRun, 1);

		run->func = func;
		run->data = data;
		run->data_free = data_free;
		run->result_free = result_free;
		g_task_set_task_data(task, run, (GDestroyNotify)inline_run_free);
		matrix_idle_add_full(matrix_context_of(G_OBJECT(self)), G_PRIORITY_DEFAULT, run_inline, task, g_object_unref);
		return;
	}
	g_task_set_task_data(task, (gpointer)result_free, NULL);
	/* the writer's task frees the result too: cancelled after @func ran
	 * (a sync stopped while its start read was on the thread), it is
	 * never propagated to on_ran(), and without @result_free it leaked */
	matrix_store_writer_run_async_internal(writer, func, data, data_free, result_free, cancellable, on_ran, task);
}

gpointer
matrix_store_run_finish_internal(
	MatrixStore  *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* The last write queued, for matrix_store_wait_written_internal(). */
guint64
matrix_store_get_write_seq_internal(
	MatrixStore *self
){
	MatrixStoreWriter *writer = writer_of(self);

	return writer != NULL ? matrix_store_writer_get_seq_internal(writer) : 0;
}

/* Blocks until write @seq is on disk (any thread but the store's). */
void
matrix_store_wait_written_internal(
	MatrixStore *self,
	guint64      seq
){
	MatrixStoreWriter *writer = writer_of(self);

	if (writer != NULL && seq > 0)
		matrix_store_writer_wait_internal(writer, seq);
}

/* ── Bulk reads (the store's thread) ─────────────────────────────────── */

void
matrix_store_pickle_row_free_internal(
	gpointer data
){
	MatrixStorePickleRow *row = data;

	g_free(row->id);
	matrix_secure_free_string(row->pickle);
	g_free(row);
}

/*
 * matrix_store_list_pickles_internal:
 * Every pickle of @kind with its id, ordered by id.  On a thread handle
 * of the SQL store (what the store's thread works with) this is one
 * query; any other store lists the ids and reads each, which also
 * answers from the queued writes.
 *
 * Returns: (transfer full) (element-type MatrixStorePickleRow) (nullable):
 *   the rows, or %NULL with @error set
 */
GPtrArray *
matrix_store_list_pickles_internal(
	MatrixStore *self,
	const gchar *kind,
	GError     **error
){
	g_auto(GStrv) ids = NULL;
	GPtrArray *out;
	guint i;

	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(kind != NULL, NULL);

	if (MATRIX_IS_STORE_SQL(self) && writer_of(self) == NULL)
		return matrix_store_sql_list_pickles_internal(MATRIX_STORE_SQL(self), kind, error);
	ids = matrix_store_list_pickle_ids(self, kind, error);
	if (ids == NULL)
		return NULL;
	out = g_ptr_array_new_with_free_func(matrix_store_pickle_row_free_internal);
	for (i = 0; ids[i] != NULL; i++)
	{
		MatrixStorePickleRow *row;
		gchar *pickle;

		pickle = matrix_store_get_pickle(self, kind, ids[i], error);
		if (pickle == NULL)
		{
			if (error != NULL && *error != NULL)
			{
				g_ptr_array_unref(out);
				return NULL;
			}
			continue;
		}
		row = g_new0(MatrixStorePickleRow, 1);
		row->id = g_strdup(ids[i]);
		row->pickle = pickle;
		g_ptr_array_add(out, row);
	}
	return out;
}

/* The job: each key's value (NULL when absent or unreadable). */
static gpointer
read_values(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	const gchar * const *keys = data;
	GPtrArray *values;
	guint i;

	values = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; keys[i] != NULL; i++)
	{
		g_autoptr(GError) local_error = NULL;
		gchar *value;

		value = matrix_store_get_value(handle, keys[i], &local_error);
		if (local_error != NULL)
			g_debug("Could not read %s from the store: %s", keys[i], local_error->message);
		g_ptr_array_add(values, value);
	}
	return values;
}

/*
 * matrix_store_read_values_async_internal:
 * @keys: the kv keys to read
 *
 * Reads the values of @keys (matrix_store_get_value()) on the store's
 * thread, after every write queued before; the callback runs on the
 * calling context.  For the few values a component needs before it can
 * start (a sync position, a filter id), so it never reads them on the
 * main loop.
 */
void
matrix_store_read_values_async_internal(
	MatrixStore         *self,
	const gchar * const *keys,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_return_if_fail(MATRIX_IS_STORE(self));
	g_return_if_fail(keys != NULL);

	matrix_store_run_async_internal(self, read_values, g_strdupv((gchar **)keys), (GDestroyNotify)g_strfreev,
	                                (GDestroyNotify)g_ptr_array_unref, cancellable, callback, user_data);
}

/*
 * matrix_store_read_values_finish_internal:
 *
 * Returns: (transfer full) (element-type utf8) (nullable): one value per
 *   key, in order (NULL entries for absent keys), or %NULL with @error set
 */
GPtrArray *
matrix_store_read_values_finish_internal(
	MatrixStore  *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_store_run_finish_internal(self, result, error);
}

/*
 * matrix_store_max_index_by_group_internal:
 * For pickle ids of the form "group|number" (the Megolm replay records:
 * session id and message index): the largest number of each group.  On
 * a thread handle of the SQL store this is one aggregate query; any
 * other store walks the ids.
 *
 * Returns: (transfer full) (nullable): group -> GUINT_TO_POINTER(max + 1),
 *   or %NULL with @error set
 */
GHashTable *
matrix_store_max_index_by_group_internal(
	MatrixStore *self,
	const gchar *kind,
	GError     **error
){
	g_auto(GStrv) ids = NULL;
	GHashTable *out;
	guint i;

	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	g_return_val_if_fail(kind != NULL, NULL);

	if (MATRIX_IS_STORE_SQL(self) && writer_of(self) == NULL)
		return matrix_store_sql_max_index_by_group_internal(MATRIX_STORE_SQL(self), kind, error);
	ids = matrix_store_list_pickle_ids(self, kind, error);
	if (ids == NULL)
		return NULL;
	out = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	for (i = 0; ids[i] != NULL; i++)
	{
		const gchar *bar = strchr(ids[i], '|');
		g_autofree gchar *group = NULL;
		guint64 n;
		gchar *end;

		if (bar == NULL || bar == ids[i] || bar[1] == '\0')
			continue;
		n = g_ascii_strtoull(bar + 1, &end, 10);
		if (*end != '\0' || n >= G_MAXUINT32)
			continue;
		group = g_strndup(ids[i], bar - ids[i]);
		if (GPOINTER_TO_UINT(g_hash_table_lookup(out, group)) < (guint)n + 1)
			g_hash_table_replace(out, g_steal_pointer(&group), GUINT_TO_POINTER((guint)n + 1));
	}
	return out;
}

/*
 * matrix_store_find_timeline_event_internal:
 * One stored timeline event of @room_id by its id (on the store's thread).
 *
 * Returns: (transfer full) (nullable): its JSON; NULL without @error: the
 *   store does not have it
 */
gchar *
matrix_store_find_timeline_event_internal(
	MatrixStore *self,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
){
	gint64 before;

	g_return_val_if_fail(MATRIX_IS_STORE(self), NULL);
	if (MATRIX_IS_STORE_SQL(self) && writer_of(self) == NULL)
		return matrix_store_sql_find_timeline_event_internal(MATRIX_STORE_SQL(self), room_id, event_id, error);

	/* another store: page through what it has */
	before = G_MAXINT64;
	for (;;)
	{
		g_auto(GStrv) rows = NULL;
		gint64 oldest;
		guint n;
		guint i;

		rows = matrix_store_get_timeline(self, room_id, before, 500, &oldest, error);
		if (rows == NULL)
			return NULL;
		n = g_strv_length(rows);
		for (i = 0; i < n; i++)
		{
			g_autoptr(JsonNode) node = NULL;

			node = matrix_json_parse_object(rows[i], strlen(rows[i]), NULL);
			if (node != NULL && g_strcmp0(matrix_json_object_get_string(json_node_get_object(node), "event_id"),
			                              event_id) == 0)
				return g_strdup(rows[i]);
		}
		if (n < 500 || oldest >= before)
			return NULL;
		before = oldest;
	}
}
