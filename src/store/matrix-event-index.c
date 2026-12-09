/* matrix-event-index.c - the searchable index of timeline messages
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The event index keeps one row per readable message (m.room.message and
 * m.sticker): its room, id, sender, time, type, text after the latest
 * edit and its attachment.  Encrypted messages are indexed only once
 * they have been decrypted, and only into the encrypted store.
 *
 * Text matching is the same everywhere: a row's "search text" is its
 * body and file name, NFKC-normalised and case-folded; a query's text
 * is folded the same way and matches as a substring.  Both store
 * implementations call matrix_event_query_matches() or reproduce it in
 * SQL exactly, so a query answers the same on either.
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"
#include "events/matrix-event-private.h"

#include <string.h>

/* ── MatrixIndexedEvent ──────────────────────────────────────────────── */

struct _MatrixIndexedEvent
{
	gatomicrefcount ref_count;

	gchar   *room_id;
	gchar   *event_id;
	gchar   *sender;
	gint64   ts;
	gchar   *type;
	gchar   *msgtype;
	gchar   *body;
	gchar   *url;
	gchar   *mimetype;
	gchar   *filename;
	gint64   size;
	gchar   *thread_root;
	gchar   *reply_to;
	gboolean edited;
	gboolean encrypted;
};

G_DEFINE_BOXED_TYPE(MatrixIndexedEvent, matrix_indexed_event, matrix_indexed_event_ref, matrix_indexed_event_unref)

/**
 * matrix_indexed_event_new:
 * @room_id: the room
 * @event_id: the event id
 * @sender: the sender's user id
 * @origin_server_ts: when it was sent, in milliseconds since the epoch
 * @event_type: the event type, e.g. `m.room.message`
 *
 * Creates an index row with no text, attachment or relations; the
 * setters add those.
 *
 * Returns: (transfer full): a new #MatrixIndexedEvent
 */
MatrixIndexedEvent *
matrix_indexed_event_new(
	const gchar *room_id,
	const gchar *event_id,
	const gchar *sender,
	gint64       origin_server_ts,
	const gchar *event_type
){
	MatrixIndexedEvent *self;

	g_return_val_if_fail(room_id != NULL, NULL);
	g_return_val_if_fail(event_id != NULL, NULL);
	g_return_val_if_fail(sender != NULL, NULL);
	g_return_val_if_fail(event_type != NULL, NULL);

	self = g_new0(MatrixIndexedEvent, 1);
	g_atomic_ref_count_init(&self->ref_count);
	self->room_id = g_strdup(room_id);
	self->event_id = g_strdup(event_id);
	self->sender = g_strdup(sender);
	self->ts = origin_server_ts;
	self->type = g_strdup(event_type);
	self->size = -1;
	return self;
}

/* The event readers see: the plaintext of a decrypted event, else itself. */
static MatrixEvent *
readable(
	MatrixEvent *event
){
	if (MATRIX_IS_ENCRYPTED_EVENT(event))
		return matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
	return event;
}

/**
 * matrix_indexed_event_new_from_event:
 * @event: a timeline event (encrypted or not)
 *
 * Builds the index row of @event: its readable form (the plaintext of
 * an encrypted event), with the text and attachment of its latest valid
 * edit (matrix_event_get_effective_content()).
 *
 * Only messages and stickers are indexed.  Returns %NULL for anything
 * else: state, reactions, redactions, edits themselves, local echoes,
 * redacted events and encrypted events that are not decrypted yet.
 *
 * Returns: (transfer full) (nullable): the row, or %NULL
 */
MatrixIndexedEvent *
matrix_indexed_event_new_from_event(
	MatrixEvent *event
){
	MatrixIndexedEvent *self;
	MatrixEvent *eff;
	JsonObject *content;
	const gchar *type;
	const gchar *event_id;
	const gchar *sender;
	const gchar *room_id;

	g_return_val_if_fail(MATRIX_IS_EVENT(event), NULL);

	if (matrix_event_is_local_echo(event) || matrix_event_is_redacted(event))
		return NULL;
	eff = readable(event);
	if (eff == NULL || matrix_event_is_redacted(eff) || !MATRIX_IS_MESSAGE_EVENT(eff))
		return NULL;
	/* An edit is folded into its target, never a row of its own. */
	if (matrix_message_event_get_replaces(MATRIX_MESSAGE_EVENT(eff)) != NULL)
		return NULL;

	type = matrix_event_get_event_type(eff);
	event_id = matrix_event_get_event_id(event);
	sender = matrix_event_get_sender(event);
	room_id = matrix_event_get_room_id(event);
	if (type == NULL || event_id == NULL || sender == NULL || room_id == NULL)
		return NULL;

	self = matrix_indexed_event_new(room_id, event_id, sender, matrix_event_get_origin_server_ts(event), type);
	self->encrypted = eff != event;
	self->edited = matrix_event_is_edited(eff);
	content = matrix_event_get_effective_content(eff);
	if (content != NULL)
	{
		g_autoptr(MatrixMediaInfo) media = NULL;

		self->msgtype = g_strdup(matrix_json_object_get_string(content, "msgtype"));
		self->body = g_strdup(matrix_json_object_get_string(content, "body"));
		/* Not every message carries media: a parse failure is no error. */
		if (matrix_json_get_object(content, "file") != NULL || matrix_json_object_get_string(content, "url") != NULL)
			media = matrix_media_info_new_from_content(content, NULL);
		if (media != NULL)
		{
			const gchar *filename;

			filename = matrix_media_info_get_filename(media);
			/* A file's name may be its body (spec: body is the name
			 * when filename is absent). */
			if (filename == NULL && g_strcmp0(self->msgtype, "m.text") != 0)
				filename = self->body;
			matrix_indexed_event_set_media(self, matrix_media_info_get_url(media),
			                               matrix_media_info_get_mimetype(media), filename,
			                               matrix_media_info_get_size(media));
		}
	}
	matrix_indexed_event_set_relations(self, matrix_message_event_get_thread_root(MATRIX_MESSAGE_EVENT(eff)),
	                                   matrix_message_event_get_in_reply_to(MATRIX_MESSAGE_EVENT(eff)));
	return self;
}

/**
 * matrix_indexed_event_ref:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer full): @self
 */
MatrixIndexedEvent *
matrix_indexed_event_ref(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_ref_count_inc(&self->ref_count);
	return self;
}

/**
 * matrix_indexed_event_unref:
 * @self: (transfer full): a #MatrixIndexedEvent
 *
 * Drops a reference; the last one frees @self.
 */
void
matrix_indexed_event_unref(
	MatrixIndexedEvent *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_ref_count_dec(&self->ref_count))
		return;
	g_free(self->room_id);
	g_free(self->event_id);
	g_free(self->sender);
	g_free(self->type);
	g_free(self->msgtype);
	g_free(self->body);
	g_free(self->url);
	g_free(self->mimetype);
	g_free(self->filename);
	g_free(self->thread_root);
	g_free(self->reply_to);
	g_free(self);
}

/**
 * matrix_indexed_event_get_room_id:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none): the room id
 */
const gchar *
matrix_indexed_event_get_room_id(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->room_id;
}

/**
 * matrix_indexed_event_get_event_id:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none): the event id
 */
const gchar *
matrix_indexed_event_get_event_id(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->event_id;
}

/**
 * matrix_indexed_event_get_sender:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none): the sender's user id
 */
const gchar *
matrix_indexed_event_get_sender(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->sender;
}

/**
 * matrix_indexed_event_get_origin_server_ts:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: when the message was sent, in milliseconds since the epoch
 */
gint64
matrix_indexed_event_get_origin_server_ts(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, 0);
	return self->ts;
}

/**
 * matrix_indexed_event_get_event_type:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none): the event type (of the plaintext, for an
 *   encrypted message)
 */
const gchar *
matrix_indexed_event_get_event_type(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->type;
}

/**
 * matrix_indexed_event_get_msgtype:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none) (nullable): the `msgtype`, e.g. `m.image`
 */
const gchar *
matrix_indexed_event_get_msgtype(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->msgtype;
}

/**
 * matrix_indexed_event_set_msgtype:
 * @self: a #MatrixIndexedEvent
 * @msgtype: (nullable): the `msgtype`
 *
 * Sets the message type.
 */
void
matrix_indexed_event_set_msgtype(
	MatrixIndexedEvent *self,
	const gchar        *msgtype
){
	g_return_if_fail(self != NULL);
	g_free(self->msgtype);
	self->msgtype = g_strdup(msgtype);
}

/**
 * matrix_indexed_event_get_body:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none) (nullable): the plain-text body, after the
 *   latest edit
 */
const gchar *
matrix_indexed_event_get_body(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->body;
}

/**
 * matrix_indexed_event_set_body:
 * @self: a #MatrixIndexedEvent
 * @body: (nullable): the plain-text body
 *
 * Sets the text.
 */
void
matrix_indexed_event_set_body(
	MatrixIndexedEvent *self,
	const gchar        *body
){
	g_return_if_fail(self != NULL);
	g_free(self->body);
	self->body = g_strdup(body);
}

/**
 * matrix_indexed_event_get_mimetype:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none) (nullable): the attachment's MIME type
 */
const gchar *
matrix_indexed_event_get_mimetype(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->mimetype;
}

/**
 * matrix_indexed_event_get_filename:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none) (nullable): the attachment's file name
 */
const gchar *
matrix_indexed_event_get_filename(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->filename;
}

/**
 * matrix_indexed_event_get_size:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: the attachment's size in bytes, or -1 if unknown
 */
gint64
matrix_indexed_event_get_size(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->size;
}

/**
 * matrix_indexed_event_get_url:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none) (nullable): the attachment's `mxc://` URI
 */
const gchar *
matrix_indexed_event_get_url(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->url;
}

/**
 * matrix_indexed_event_set_media:
 * @self: a #MatrixIndexedEvent
 * @url: (nullable): the `mxc://` URI
 * @mimetype: (nullable): the MIME type
 * @filename: (nullable): the file name
 * @size: the size in bytes, or -1 if unknown
 *
 * Sets the attachment.  A row has media when it has a URI or a MIME type.
 */
void
matrix_indexed_event_set_media(
	MatrixIndexedEvent *self,
	const gchar        *url,
	const gchar        *mimetype,
	const gchar        *filename,
	gint64              size
){
	g_return_if_fail(self != NULL);
	g_free(self->url);
	g_free(self->mimetype);
	g_free(self->filename);
	self->url = g_strdup(url);
	self->mimetype = g_strdup(mimetype);
	self->filename = g_strdup(filename);
	self->size = size >= 0 ? size : -1;
}

/**
 * matrix_indexed_event_has_media:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: whether the message carries an attachment
 */
gboolean
matrix_indexed_event_has_media(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->url != NULL || self->mimetype != NULL;
}

/**
 * matrix_indexed_event_get_thread_root:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none) (nullable): the thread the message is in
 */
const gchar *
matrix_indexed_event_get_thread_root(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->thread_root;
}

/**
 * matrix_indexed_event_get_reply_to:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: (transfer none) (nullable): the event the message replies to
 */
const gchar *
matrix_indexed_event_get_reply_to(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->reply_to;
}

/**
 * matrix_indexed_event_set_relations:
 * @self: a #MatrixIndexedEvent
 * @thread_root: (nullable): the thread root
 * @reply_to: (nullable): the replied-to event
 *
 * Sets the thread and the reply.
 */
void
matrix_indexed_event_set_relations(
	MatrixIndexedEvent *self,
	const gchar        *thread_root,
	const gchar        *reply_to
){
	g_return_if_fail(self != NULL);
	g_free(self->thread_root);
	g_free(self->reply_to);
	self->thread_root = g_strdup(thread_root);
	self->reply_to = g_strdup(reply_to);
}

/**
 * matrix_indexed_event_get_edited:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: whether the text is that of an edit
 */
gboolean
matrix_indexed_event_get_edited(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->edited;
}

/**
 * matrix_indexed_event_set_edited:
 * @self: a #MatrixIndexedEvent
 * @edited: whether the text is that of an edit
 *
 * Marks the row edited.
 */
void
matrix_indexed_event_set_edited(
	MatrixIndexedEvent *self,
	gboolean            edited
){
	g_return_if_fail(self != NULL);
	self->edited = edited != FALSE;
}

/**
 * matrix_indexed_event_get_encrypted:
 * @self: a #MatrixIndexedEvent
 *
 * Returns: whether the message was sent encrypted
 */
gboolean
matrix_indexed_event_get_encrypted(
	MatrixIndexedEvent *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->encrypted;
}

/**
 * matrix_indexed_event_set_encrypted:
 * @self: a #MatrixIndexedEvent
 * @encrypted: whether the message was sent encrypted
 *
 * Marks the row as the plaintext of an encrypted message.
 */
void
matrix_indexed_event_set_encrypted(
	MatrixIndexedEvent *self,
	gboolean            encrypted
){
	g_return_if_fail(self != NULL);
	self->encrypted = encrypted != FALSE;
}

/* NFKC then case-fold: "Straße", "STRASSE" and "strasse" all match. */
static gchar *
fold(
	const gchar *text
){
	g_autofree gchar *normal = NULL;

	if (text == NULL)
		return g_strdup("");
	normal = g_utf8_normalize(text, -1, G_NORMALIZE_ALL_COMPOSE);
	if (normal == NULL)
		return g_strdup("");
	return g_utf8_casefold(normal, -1);
}

/**
 * matrix_indexed_event_get_search_text:
 * @self: a #MatrixIndexedEvent
 *
 * The text a query's text filter is matched against: the body and the
 * file name, normalised (NFKC) and case-folded, on two lines.
 *
 * Returns: (transfer full): the folded text
 */
gchar *
matrix_indexed_event_get_search_text(
	MatrixIndexedEvent *self
){
	g_autofree gchar *body = NULL;
	g_autofree gchar *name = NULL;

	g_return_val_if_fail(self != NULL, NULL);
	body = fold(self->body);
	name = fold(self->filename);
	return g_strconcat(body, "\n", name, NULL);
}

/**
 * matrix_indexed_event_compare:
 * @a: a #MatrixIndexedEvent
 * @b: a #MatrixIndexedEvent
 *
 * Orders rows oldest first: by time, then room id, then event id (a
 * total order, so results are stable).
 *
 * Returns: negative, zero or positive, as strcmp()
 */
gint
matrix_indexed_event_compare(
	MatrixIndexedEvent *a,
	MatrixIndexedEvent *b
){
	gint c;

	if (a->ts != b->ts)
		return a->ts < b->ts ? -1 : 1;
	c = strcmp(a->room_id, b->room_id);
	if (c != 0)
		return c;
	return strcmp(a->event_id, b->event_id);
}

/* ── MatrixEventQuery ────────────────────────────────────────────────── */

struct _MatrixEventQuery
{
	gatomicrefcount ref_count;

	GPtrArray *rooms;     /* NULL-terminated */
	GPtrArray *senders;
	GPtrArray *types;
	GPtrArray *msgtypes;
	gint64     since;     /* inclusive; G_MININT64 = none */
	gint64     until;     /* exclusive; G_MAXINT64 = none */
	gchar     *mimetype;
	gboolean   mime_prefix;
	gboolean   media_only;
	gchar     *text;      /* folded */
	guint      limit;
	gboolean   newest_first;
};

G_DEFINE_BOXED_TYPE(MatrixEventQuery, matrix_event_query, matrix_event_query_ref, matrix_event_query_unref)

static GPtrArray *
new_terms(void)
{
	GPtrArray *terms;

	terms = g_ptr_array_new_with_free_func(g_free);
	g_ptr_array_add(terms, NULL);
	return terms;
}

/**
 * matrix_event_query_new:
 *
 * Creates a query that matches every row, newest first, up to
 * %MATRIX_EVENT_QUERY_MAX_LIMIT rows.
 *
 * Returns: (transfer full): a new #MatrixEventQuery
 */
MatrixEventQuery *
matrix_event_query_new(void)
{
	MatrixEventQuery *self;

	self = g_new0(MatrixEventQuery, 1);
	g_atomic_ref_count_init(&self->ref_count);
	self->rooms = new_terms();
	self->senders = new_terms();
	self->types = new_terms();
	self->msgtypes = new_terms();
	self->since = G_MININT64;
	self->until = G_MAXINT64;
	self->newest_first = TRUE;
	return self;
}

/**
 * matrix_event_query_ref:
 * @self: a #MatrixEventQuery
 *
 * Returns: (transfer full): @self
 */
MatrixEventQuery *
matrix_event_query_ref(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_ref_count_inc(&self->ref_count);
	return self;
}

/**
 * matrix_event_query_unref:
 * @self: (transfer full): a #MatrixEventQuery
 *
 * Drops a reference; the last one frees @self.
 */
void
matrix_event_query_unref(
	MatrixEventQuery *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_ref_count_dec(&self->ref_count))
		return;
	g_ptr_array_unref(self->rooms);
	g_ptr_array_unref(self->senders);
	g_ptr_array_unref(self->types);
	g_ptr_array_unref(self->msgtypes);
	g_free(self->mimetype);
	g_free(self->text);
	g_free(self);
}

/* Appends @value (bounded UTF-8, no duplicates) before the terminator. */
static gboolean
add_term(
	GPtrArray   *terms,
	const gchar *value
){
	guint i;

	if (value == NULL || *value == '\0' || strlen(value) > MATRIX_STORE_MAX_KEY || !g_utf8_validate(value, -1, NULL))
		return FALSE;
	for (i = 0; i + 1 < terms->len; i++)
		if (strcmp(g_ptr_array_index(terms, i), value) == 0)
			return TRUE;
	if (terms->len - 1 >= MATRIX_EVENT_QUERY_MAX_TERMS)
		return FALSE;
	g_ptr_array_insert(terms, (gint)terms->len - 1, g_strdup(value));
	return TRUE;
}

/**
 * matrix_event_query_add_room:
 * @self: a #MatrixEventQuery
 * @room_id: a room id
 *
 * Restricts the query to these rooms (any of them).
 *
 * Returns: %FALSE if @room_id is empty, invalid, or the list is full
 *   (%MATRIX_EVENT_QUERY_MAX_TERMS)
 */
gboolean
matrix_event_query_add_room(
	MatrixEventQuery *self,
	const gchar      *room_id
){
	g_return_val_if_fail(self != NULL, FALSE);
	return add_term(self->rooms, room_id);
}

/**
 * matrix_event_query_add_sender:
 * @self: a #MatrixEventQuery
 * @sender: a user id
 *
 * Restricts the query to these senders (any of them).
 *
 * Returns: %FALSE if @sender is empty, invalid, or the list is full
 */
gboolean
matrix_event_query_add_sender(
	MatrixEventQuery *self,
	const gchar      *sender
){
	g_return_val_if_fail(self != NULL, FALSE);
	return add_term(self->senders, sender);
}

/**
 * matrix_event_query_add_event_type:
 * @self: a #MatrixEventQuery
 * @event_type: an event type, e.g. `m.sticker`
 *
 * Restricts the query to these event types (any of them).
 *
 * Returns: %FALSE if @event_type is empty, invalid, or the list is full
 */
gboolean
matrix_event_query_add_event_type(
	MatrixEventQuery *self,
	const gchar      *event_type
){
	g_return_val_if_fail(self != NULL, FALSE);
	return add_term(self->types, event_type);
}

/**
 * matrix_event_query_add_msgtype:
 * @self: a #MatrixEventQuery
 * @msgtype: a message type, e.g. `m.image`
 *
 * Restricts the query to these message types (any of them).
 *
 * Returns: %FALSE if @msgtype is empty, invalid, or the list is full
 */
gboolean
matrix_event_query_add_msgtype(
	MatrixEventQuery *self,
	const gchar      *msgtype
){
	g_return_val_if_fail(self != NULL, FALSE);
	return add_term(self->msgtypes, msgtype);
}

/**
 * matrix_event_query_get_rooms:
 * @self: a #MatrixEventQuery
 *
 * Returns: (transfer none) (array zero-terminated=1): the rooms (empty:
 *   any room)
 */
const gchar * const *
matrix_event_query_get_rooms(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return (const gchar * const *)self->rooms->pdata;
}

/**
 * matrix_event_query_get_senders:
 * @self: a #MatrixEventQuery
 *
 * Returns: (transfer none) (array zero-terminated=1): the senders (empty:
 *   anyone)
 */
const gchar * const *
matrix_event_query_get_senders(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return (const gchar * const *)self->senders->pdata;
}

/**
 * matrix_event_query_get_event_types:
 * @self: a #MatrixEventQuery
 *
 * Returns: (transfer none) (array zero-terminated=1): the event types
 *   (empty: any)
 */
const gchar * const *
matrix_event_query_get_event_types(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return (const gchar * const *)self->types->pdata;
}

/**
 * matrix_event_query_get_msgtypes:
 * @self: a #MatrixEventQuery
 *
 * Returns: (transfer none) (array zero-terminated=1): the message types
 *   (empty: any)
 */
const gchar * const *
matrix_event_query_get_msgtypes(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return (const gchar * const *)self->msgtypes->pdata;
}

/**
 * matrix_event_query_set_since:
 * @self: a #MatrixEventQuery
 * @since_ms: the earliest time, inclusive, in milliseconds since the
 *   epoch; %G_MININT64 for no bound
 *
 * Restricts the query to messages sent at or after @since_ms.
 */
void
matrix_event_query_set_since(
	MatrixEventQuery *self,
	gint64            since_ms
){
	g_return_if_fail(self != NULL);
	self->since = since_ms;
}

/**
 * matrix_event_query_get_since:
 * @self: a #MatrixEventQuery
 *
 * Returns: the inclusive lower time bound, or %G_MININT64
 */
gint64
matrix_event_query_get_since(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, G_MININT64);
	return self->since;
}

/**
 * matrix_event_query_set_until:
 * @self: a #MatrixEventQuery
 * @until_ms: the end time, exclusive, in milliseconds since the epoch;
 *   %G_MAXINT64 for no bound
 *
 * Restricts the query to messages sent before @until_ms.
 */
void
matrix_event_query_set_until(
	MatrixEventQuery *self,
	gint64            until_ms
){
	g_return_if_fail(self != NULL);
	self->until = until_ms;
}

/**
 * matrix_event_query_get_until:
 * @self: a #MatrixEventQuery
 *
 * Returns: the exclusive upper time bound, or %G_MAXINT64
 */
gint64
matrix_event_query_get_until(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, G_MAXINT64);
	return self->until;
}

/**
 * matrix_event_query_set_mimetype:
 * @self: a #MatrixEventQuery
 * @mimetype: (nullable): a MIME type, or %NULL for any
 * @prefix: whether @mimetype is a prefix (`image/` matches every image)
 *   rather than the whole type
 *
 * Restricts the query to attachments of this MIME type.  The match is
 * exact (case-sensitive), as MIME types are sent lower-case.
 *
 * Returns: %FALSE if @mimetype is invalid or longer than 255 bytes
 */
gboolean
matrix_event_query_set_mimetype(
	MatrixEventQuery *self,
	const gchar      *mimetype,
	gboolean          prefix
){
	g_return_val_if_fail(self != NULL, FALSE);
	if (mimetype != NULL && (*mimetype == '\0' || strlen(mimetype) > 255 || !g_utf8_validate(mimetype, -1, NULL)))
		return FALSE;
	g_free(self->mimetype);
	self->mimetype = g_strdup(mimetype);
	self->mime_prefix = prefix != FALSE;
	return TRUE;
}

/**
 * matrix_event_query_get_mimetype:
 * @self: a #MatrixEventQuery
 * @prefix: (out) (optional): whether it is a prefix
 *
 * Returns: (transfer none) (nullable): the MIME type filter
 */
const gchar *
matrix_event_query_get_mimetype(
	MatrixEventQuery *self,
	gboolean         *prefix
){
	g_return_val_if_fail(self != NULL, NULL);
	if (prefix != NULL)
		*prefix = self->mime_prefix;
	return self->mimetype;
}

/**
 * matrix_event_query_set_media_only:
 * @self: a #MatrixEventQuery
 * @media_only: whether to match only messages with an attachment
 *
 * Restricts the query to attachments (images, files, audio, video,
 * stickers).
 */
void
matrix_event_query_set_media_only(
	MatrixEventQuery *self,
	gboolean          media_only
){
	g_return_if_fail(self != NULL);
	self->media_only = media_only != FALSE;
}

/**
 * matrix_event_query_get_media_only:
 * @self: a #MatrixEventQuery
 *
 * Returns: whether only attachments match
 */
gboolean
matrix_event_query_get_media_only(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->media_only;
}

/**
 * matrix_event_query_set_text:
 * @self: a #MatrixEventQuery
 * @text: (nullable): text to look for, or %NULL for any
 *
 * Restricts the query to messages whose body or file name contains
 * @text, ignoring case and Unicode normalisation differences (see
 * matrix_indexed_event_get_search_text()).
 *
 * Returns: %FALSE if @text is invalid UTF-8 or longer than
 *   %MATRIX_EVENT_QUERY_MAX_TEXT bytes
 */
gboolean
matrix_event_query_set_text(
	MatrixEventQuery *self,
	const gchar      *text
){
	g_return_val_if_fail(self != NULL, FALSE);
	if (text != NULL && (strlen(text) > MATRIX_EVENT_QUERY_MAX_TEXT || !g_utf8_validate(text, -1, NULL)))
		return FALSE;
	g_free(self->text);
	self->text = text != NULL && *text != '\0' ? fold(text) : NULL;
	return TRUE;
}

/**
 * matrix_event_query_get_text:
 * @self: a #MatrixEventQuery
 *
 * Returns: (transfer none) (nullable): the text filter, folded
 */
const gchar *
matrix_event_query_get_text(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->text;
}

/**
 * matrix_event_query_set_limit:
 * @self: a #MatrixEventQuery
 * @limit: the most rows to return; 0 (or anything above
 *   %MATRIX_EVENT_QUERY_MAX_LIMIT) for %MATRIX_EVENT_QUERY_MAX_LIMIT
 *
 * Caps the number of rows.
 */
void
matrix_event_query_set_limit(
	MatrixEventQuery *self,
	guint             limit
){
	g_return_if_fail(self != NULL);
	self->limit = limit;
}

/**
 * matrix_event_query_get_limit:
 * @self: a #MatrixEventQuery
 *
 * Returns: the effective row cap, between 1 and
 *   %MATRIX_EVENT_QUERY_MAX_LIMIT
 */
guint
matrix_event_query_get_limit(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, MATRIX_EVENT_QUERY_MAX_LIMIT);
	if (self->limit == 0 || self->limit > MATRIX_EVENT_QUERY_MAX_LIMIT)
		return MATRIX_EVENT_QUERY_MAX_LIMIT;
	return self->limit;
}

/**
 * matrix_event_query_set_newest_first:
 * @self: a #MatrixEventQuery
 * @newest_first: %TRUE (the default) for newest first, %FALSE for oldest
 *   first
 *
 * Sets the order; the limit keeps the first rows in this order.
 */
void
matrix_event_query_set_newest_first(
	MatrixEventQuery *self,
	gboolean          newest_first
){
	g_return_if_fail(self != NULL);
	self->newest_first = newest_first != FALSE;
}

/**
 * matrix_event_query_get_newest_first:
 * @self: a #MatrixEventQuery
 *
 * Returns: whether rows come newest first
 */
gboolean
matrix_event_query_get_newest_first(
	MatrixEventQuery *self
){
	g_return_val_if_fail(self != NULL, TRUE);
	return self->newest_first;
}

/* An empty list matches anything; otherwise @value must be in it. */
static gboolean
term_matches(
	GPtrArray   *terms,
	const gchar *value
){
	guint i;

	if (terms->len <= 1)
		return TRUE;
	if (value == NULL)
		return FALSE;
	for (i = 0; i + 1 < terms->len; i++)
		if (strcmp(g_ptr_array_index(terms, i), value) == 0)
			return TRUE;
	return FALSE;
}

/**
 * matrix_event_query_matches:
 * @self: a #MatrixEventQuery
 * @event: a #MatrixIndexedEvent
 *
 * Tests one row against every filter of @self (not the limit).  This is
 * the definition the SQL store reproduces.
 *
 * Returns: whether @event matches
 */
gboolean
matrix_event_query_matches(
	MatrixEventQuery   *self,
	MatrixIndexedEvent *event
){
	g_return_val_if_fail(self != NULL, FALSE);
	g_return_val_if_fail(event != NULL, FALSE);

	if (!term_matches(self->rooms, event->room_id) || !term_matches(self->senders, event->sender) ||
	    !term_matches(self->types, event->type) || !term_matches(self->msgtypes, event->msgtype))
		return FALSE;
	if (event->ts < self->since || event->ts >= self->until)
		return FALSE;
	if (self->media_only && !matrix_indexed_event_has_media(event))
		return FALSE;
	if (self->mimetype != NULL)
	{
		if (event->mimetype == NULL)
			return FALSE;
		if (self->mime_prefix ? !g_str_has_prefix(event->mimetype, self->mimetype)
		                      : strcmp(event->mimetype, self->mimetype) != 0)
			return FALSE;
	}
	if (self->text != NULL)
	{
		g_autofree gchar *haystack = NULL;

		haystack = matrix_indexed_event_get_search_text(event);
		if (strstr(haystack, self->text) == NULL)
			return FALSE;
	}
	return TRUE;
}
