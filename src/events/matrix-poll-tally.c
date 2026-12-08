/* matrix-poll-tally.c - poll results (MSC3381)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Counting rules (MSC3381 "Poll results")
 *   - Only the latest response of each user counts (by
 *     origin_server_ts; equal stamps: the one seen last).
 *   - Selections are de-duplicated, unknown answer ids dropped, and the
 *     list cut to max_selections.  A response left with no valid
 *     selection is a spoiled vote: it replaces the user's earlier vote
 *     and counts for no answer.
 *   - A poll ends with the first valid m.poll.end: sent by the poll's
 *     creator, or by someone allowed to redact other people's events.
 *     Responses sent after the end do not count.  An invalid end is
 *     ignored.
 *   - Undisclosed polls hide their results until they end
 *     (matrix_poll_tally_get_results_visible(); counts and voters read 0
 *     / empty until then).  The user's own vote is always visible.
 *   - Encrypted responses count once decrypted; a tally re-evaluates
 *     when a pending response's decryption completes.
 *
 * Sources
 *   matrix_room_get_poll_tally() seeds a tally from the loaded timeline
 *   and follows it live; matrix_poll_tally_load_async() pulls every
 *   m.reference relation of the poll from the server (bounded number of
 *   pages) for polls whose responses are not loaded.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_LOAD_PAGES (50)

typedef struct
{
	gchar  *sender;
	gchar  *event_id;
	gint64  ts;
	guint   order;      /* arrival order, breaks timestamp ties */
	gchar **selections; /* NULL for an end event */
} Entry;

static void
entry_free(
	gpointer data
){
	Entry *entry;

	entry = data;
	g_free(entry->sender);
	g_free(entry->event_id);
	g_strfreev(entry->selections);
	g_free(entry);
}

struct _MatrixPollTally
{
	GObject               parent_instance;

	MatrixPollStartEvent *start;
	MatrixRoom           *room;        /* weak */
	gchar                *own_user_id;
	gchar               **answers;     /* valid answer ids */
	guint                 max_selections;
	GHashTable           *seen;        /* event id set */
	GPtrArray            *responses;   /* Entry* */
	GPtrArray            *ends;        /* Entry* (validated) */
	guint                 order;

	/* Derived by recompute(). */
	Entry                *end;         /* the effective end, or NULL */
	GHashTable           *votes;       /* sender -> Entry* (counted vote) */
	GHashTable           *counts;      /* answer id -> GPtrArray of senders */
};

enum
{
	SIGNAL_CHANGED,
	N_SIGNALS
};

static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixPollTally, matrix_poll_tally, G_TYPE_OBJECT)

static void
matrix_poll_tally_dispose(
	GObject *object
){
	MatrixPollTally *self;

	self = MATRIX_POLL_TALLY(object);
	if (self->room != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->room), (gpointer *)&self->room);
		self->room = NULL;
	}
	G_OBJECT_CLASS(matrix_poll_tally_parent_class)->dispose(object);
}

static void
matrix_poll_tally_finalize(
	GObject *object
){
	MatrixPollTally *self;

	self = MATRIX_POLL_TALLY(object);
	g_clear_object(&self->start);
	g_free(self->own_user_id);
	g_strfreev(self->answers);
	g_hash_table_unref(self->seen);
	g_ptr_array_unref(self->responses);
	g_ptr_array_unref(self->ends);
	g_hash_table_unref(self->votes);
	g_hash_table_unref(self->counts);
	G_OBJECT_CLASS(matrix_poll_tally_parent_class)->finalize(object);
}

static void
matrix_poll_tally_class_init(
	MatrixPollTallyClass *klass
){
	G_OBJECT_CLASS(klass)->dispose = matrix_poll_tally_dispose;
	G_OBJECT_CLASS(klass)->finalize = matrix_poll_tally_finalize;

	/**
	 * MatrixPollTally::changed:
	 * @self: the tally
	 *
	 * A response or end event changed the results.
	 */
	signals[SIGNAL_CHANGED] = g_signal_new("changed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL,
	                                       NULL, G_TYPE_NONE, 0);
}

static void
matrix_poll_tally_init(
	MatrixPollTally *self
){
	self->seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	self->responses = g_ptr_array_new_with_free_func(entry_free);
	self->ends = g_ptr_array_new_with_free_func(entry_free);
	self->votes = g_hash_table_new(g_str_hash, g_str_equal);
	self->counts = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, (GDestroyNotify)g_ptr_array_unref);
}

/* @a happened after @b. */
static gboolean
later(
	Entry *a,
	Entry *b
){
	return a->ts > b->ts || (a->ts == b->ts && a->order > b->order);
}

/* Re-derives the end, the counted votes and the per-answer voters. */
static void
recompute(
	MatrixPollTally *self
){
	guint i;

	self->end = NULL;
	for (i = 0; i < self->ends->len; i++)
	{
		Entry *end;

		end = g_ptr_array_index(self->ends, i);
		if (self->end == NULL || later(self->end, end))
			self->end = end;
	}

	g_hash_table_remove_all(self->votes);
	for (i = 0; i < self->responses->len; i++)
	{
		Entry *vote;
		Entry *current;

		vote = g_ptr_array_index(self->responses, i);
		if (self->end != NULL && vote->ts > self->end->ts)
			continue;
		current = g_hash_table_lookup(self->votes, vote->sender);
		if (current == NULL || later(vote, current))
			g_hash_table_insert(self->votes, vote->sender, vote);
	}

	g_hash_table_remove_all(self->counts);
	for (i = 0; self->answers[i] != NULL; i++)
		g_hash_table_insert(self->counts, self->answers[i], g_ptr_array_new());
	{
		GHashTableIter iter;
		gpointer value;

		g_hash_table_iter_init(&iter, self->votes);
		while (g_hash_table_iter_next(&iter, NULL, &value))
		{
			Entry *vote;

			vote = value;
			for (i = 0; vote->selections[i] != NULL; i++)
				g_ptr_array_add(g_hash_table_lookup(self->counts, vote->selections[i]), vote->sender);
		}
	}
	g_signal_emit(self, signals[SIGNAL_CHANGED], 0);
}

/**
 * matrix_poll_tally_new:
 * @start: the poll
 * @room: (nullable): the poll's room (needed to accept end events from
 *   moderators, and for matrix_poll_tally_load_async())
 * @own_user_id: (nullable): the user whose vote
 *   matrix_poll_tally_get_my_selections() reports (default: the room's
 *   client's user)
 *
 * Creates an empty tally; feed it with matrix_poll_tally_add_event(), or
 * use matrix_room_get_poll_tally().
 *
 * Returns: (transfer full): a new #MatrixPollTally
 */
MatrixPollTally *
matrix_poll_tally_new(
	MatrixPollStartEvent *start,
	MatrixRoom           *room,
	const gchar          *own_user_id
){
	MatrixPollTally *self;

	g_return_val_if_fail(MATRIX_IS_POLL_START_EVENT(start), NULL);
	g_return_val_if_fail(room == NULL || MATRIX_IS_ROOM(room), NULL);
	self = g_object_new(MATRIX_TYPE_POLL_TALLY, NULL);
	self->start = g_object_ref(start);
	if (room != NULL)
	{
		self->room = room;
		g_object_add_weak_pointer(G_OBJECT(room), (gpointer *)&self->room);
	}
	self->own_user_id = g_strdup(own_user_id != NULL ? own_user_id
	                             : room != NULL ? matrix_room_get_own_user_id_internal(room) : NULL);
	self->answers = matrix_poll_start_event_get_answer_ids(start);
	self->max_selections = matrix_poll_start_event_get_max_selections(start);
	recompute(self);
	return self;
}

/**
 * matrix_poll_tally_get_start:
 * @self: a #MatrixPollTally
 *
 * Returns: (transfer none): the poll start event
 */
MatrixPollStartEvent *
matrix_poll_tally_get_start(
	MatrixPollTally *self
){
	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), NULL);
	return self->start;
}

/* Valid, unique selections, cut to max_selections. */
static gchar **
clean_selections(
	MatrixPollTally *self,
	gchar          **raw
){
	GPtrArray *out;
	guint i;

	out = g_ptr_array_new();
	for (i = 0; raw[i] != NULL && out->len < self->max_selections; i++)
	{
		guint j;
		gboolean duplicate;

		if (!g_strv_contains((const gchar * const *)self->answers, raw[i]))
			continue;
		duplicate = FALSE;
		for (j = 0; j < out->len && !duplicate; j++)
			duplicate = strcmp(g_ptr_array_index(out, j), raw[i]) == 0;
		if (!duplicate)
			g_ptr_array_add(out, g_strdup(raw[i]));
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/* Whether @sender may end the poll. */
static gboolean
may_end(
	MatrixPollTally *self,
	const gchar     *sender
){
	if (g_strcmp0(sender, matrix_event_get_sender(MATRIX_EVENT(self->start))) == 0)
		return TRUE;
	return self->room != NULL && matrix_room_can_user(self->room, sender, MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL);
}

static void
on_decrypted(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	matrix_poll_tally_add_event(MATRIX_POLL_TALLY(user_data), MATRIX_EVENT(object));
}

/**
 * matrix_poll_tally_add_event:
 * @self: a #MatrixPollTally
 * @event: any event (responses and ends of this poll are taken; an
 *   encrypted one counts once decrypted)
 *
 * Returns: %TRUE when @event changed the tally
 */
gboolean
matrix_poll_tally_add_event(
	MatrixPollTally *self,
	MatrixEvent     *event
){
	MatrixEvent *subject;
	const gchar *event_id;
	const gchar *sender;
	const gchar *target;
	Entry *entry;

	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), FALSE);
	g_return_val_if_fail(MATRIX_IS_EVENT(event), FALSE);

	/* Encrypted: the plaintext decides; wait for it if needed. */
	subject = event;
	if (MATRIX_IS_ENCRYPTED_EVENT(event))
	{
		subject = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
		if (subject == NULL)
		{
			MatrixRelation *relation;

			relation = matrix_event_get_relation(event);
			if (relation != NULL && g_strcmp0(matrix_relation_get_event_id(relation),
			                                  matrix_event_get_event_id(MATRIX_EVENT(self->start))) == 0)
				g_signal_connect_object(event, "notify::decrypted", G_CALLBACK(on_decrypted), self, 0);
			return FALSE;
		}
	}
	if (MATRIX_IS_POLL_RESPONSE_EVENT(subject))
		target = matrix_poll_response_event_get_poll_start_id(MATRIX_POLL_RESPONSE_EVENT(subject));
	else if (MATRIX_IS_POLL_END_EVENT(subject))
		target = matrix_poll_end_event_get_poll_start_id(MATRIX_POLL_END_EVENT(subject));
	else
		return FALSE;
	event_id = matrix_event_get_event_id(subject);
	sender = matrix_event_get_sender(subject);
	if (g_strcmp0(target, matrix_event_get_event_id(MATRIX_EVENT(self->start))) != 0 || event_id == NULL ||
	    sender == NULL || matrix_event_is_redacted(subject) || g_hash_table_contains(self->seen, event_id) ||
	    self->responses->len + self->ends->len >= MATRIX_POLL_TALLY_MAX_EVENTS)
		return FALSE;
	if (MATRIX_IS_POLL_END_EVENT(subject) && !may_end(self, sender))
	{
		g_debug("Ignoring a poll end from a user who may not end the poll");
		return FALSE;
	}
	g_hash_table_add(self->seen, g_strdup(event_id));

	entry = g_new0(Entry, 1);
	entry->sender = g_strdup(sender);
	entry->event_id = g_strdup(event_id);
	entry->ts = matrix_event_get_origin_server_ts(subject);
	entry->order = self->order++;
	if (MATRIX_IS_POLL_RESPONSE_EVENT(subject))
	{
		g_auto(GStrv) raw = NULL;

		raw = matrix_poll_response_event_get_selections(MATRIX_POLL_RESPONSE_EVENT(subject));
		entry->selections = clean_selections(self, raw);
		g_ptr_array_add(self->responses, entry);
	}
	else
		g_ptr_array_add(self->ends, entry);
	recompute(self);
	return TRUE;
}

/**
 * matrix_poll_tally_is_ended:
 * @self: a #MatrixPollTally
 *
 * Returns: whether a valid end event was seen
 */
gboolean
matrix_poll_tally_is_ended(
	MatrixPollTally *self
){
	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), FALSE);
	return self->end != NULL;
}

/**
 * matrix_poll_tally_get_end_event_id:
 * @self: a #MatrixPollTally
 *
 * Returns: (nullable): the effective end event, or %NULL
 */
const gchar *
matrix_poll_tally_get_end_event_id(
	MatrixPollTally *self
){
	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), NULL);
	return self->end != NULL ? self->end->event_id : NULL;
}

/**
 * matrix_poll_tally_get_results_visible:
 * @self: a #MatrixPollTally
 *
 * Returns: whether results may be shown: always for disclosed polls,
 *   only after the end for undisclosed ones
 */
gboolean
matrix_poll_tally_get_results_visible(
	MatrixPollTally *self
){
	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), FALSE);
	return self->end != NULL || matrix_poll_start_event_get_kind(self->start) == MATRIX_POLL_KIND_DISCLOSED;
}

/**
 * matrix_poll_tally_get_count:
 * @self: a #MatrixPollTally
 * @answer_id: an answer id
 *
 * Returns: the votes for @answer_id (0 while results are hidden)
 */
guint
matrix_poll_tally_get_count(
	MatrixPollTally *self,
	const gchar     *answer_id
){
	GPtrArray *voters;

	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), 0);
	g_return_val_if_fail(answer_id != NULL, 0);
	if (!matrix_poll_tally_get_results_visible(self))
		return 0;
	voters = g_hash_table_lookup(self->counts, answer_id);
	return voters != NULL ? voters->len : 0;
}

/**
 * matrix_poll_tally_get_voters:
 * @self: a #MatrixPollTally
 * @answer_id: an answer id
 *
 * Returns: (transfer full) (array zero-terminated=1): who voted for
 *   @answer_id (empty while results are hidden)
 */
gchar **
matrix_poll_tally_get_voters(
	MatrixPollTally *self,
	const gchar     *answer_id
){
	GPtrArray *voters;
	GPtrArray *out;
	guint i;

	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), NULL);
	g_return_val_if_fail(answer_id != NULL, NULL);
	out = g_ptr_array_new();
	voters = matrix_poll_tally_get_results_visible(self) ? g_hash_table_lookup(self->counts, answer_id) : NULL;
	for (i = 0; voters != NULL && i < voters->len; i++)
		g_ptr_array_add(out, g_strdup(g_ptr_array_index(voters, i)));
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/**
 * matrix_poll_tally_get_n_voters:
 * @self: a #MatrixPollTally
 *
 * Returns: how many users have a counted, non-spoiled vote (shown even
 *   for undisclosed polls, as "N votes cast")
 */
guint
matrix_poll_tally_get_n_voters(
	MatrixPollTally *self
){
	GHashTableIter iter;
	gpointer value;
	guint n;

	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), 0);
	n = 0;
	g_hash_table_iter_init(&iter, self->votes);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		n += ((Entry *)value)->selections[0] != NULL;
	return n;
}

/**
 * matrix_poll_tally_get_my_selections:
 * @self: a #MatrixPollTally
 *
 * Returns: (transfer full) (array zero-terminated=1): the user's counted
 *   selections (empty when not voted or spoiled)
 */
gchar **
matrix_poll_tally_get_my_selections(
	MatrixPollTally *self
){
	Entry *vote;

	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), NULL);
	vote = self->own_user_id != NULL ? g_hash_table_lookup(self->votes, self->own_user_id) : NULL;
	return vote != NULL ? g_strdupv(vote->selections) : g_new0(gchar *, 1);
}

/**
 * matrix_poll_tally_get_winning_answers:
 * @self: a #MatrixPollTally
 *
 * Returns: (transfer full) (array zero-terminated=1): the answers with
 *   the most votes (several on a tie; empty while hidden or without
 *   votes)
 */
gchar **
matrix_poll_tally_get_winning_answers(
	MatrixPollTally *self
){
	GPtrArray *out;
	guint best;
	guint i;

	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), NULL);
	best = 0;
	for (i = 0; self->answers[i] != NULL; i++)
		best = MAX(best, matrix_poll_tally_get_count(self, self->answers[i]));
	out = g_ptr_array_new();
	for (i = 0; best > 0 && self->answers[i] != NULL; i++)
		if (matrix_poll_tally_get_count(self, self->answers[i]) == best)
			g_ptr_array_add(out, g_strdup(self->answers[i]));
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/* ── Loading from the server ─────────────────────────────────────────── */

typedef struct
{
	guint pages;
} LoadData;

static void load_page(GTask *task, const gchar *from);

static void
on_relations(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GListModel) events = NULL;
	g_autofree gchar *next = NULL;
	GTask *task;
	MatrixPollTally *self;
	GError *error;
	guint i;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	events = matrix_room_get_relations_finish(MATRIX_ROOM(source), result, &next, &error);
	if (events == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	for (i = 0; i < g_list_model_get_n_items(events); i++)
	{
		g_autoptr(MatrixEvent) event = NULL;

		event = g_list_model_get_item(events, i);
		matrix_poll_tally_add_event(self, event);
	}
	if (next == NULL || ((LoadData *)g_task_get_task_data(task))->pages >= MAX_LOAD_PAGES)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	load_page(task, next);
}

static void
load_page(
	GTask       *task,
	const gchar *from
){
	MatrixPollTally *self;

	self = g_task_get_source_object(task);
	if (self->room == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The poll's room is gone");
		g_object_unref(task);
		return;
	}
	((LoadData *)g_task_get_task_data(task))->pages++;
	matrix_room_get_relations_async(self->room, matrix_event_get_event_id(MATRIX_EVENT(self->start)),
	                                "m.reference", NULL, from, 100, FALSE, g_task_get_cancellable(task),
	                                on_relations, task);
}

/**
 * matrix_poll_tally_load_async:
 * @self: a #MatrixPollTally
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Fetches the poll's responses and end events from the server
 * (`/relations/{poll}/m.reference`, at most 50 pages of 100) and adds
 * them.  Needs the room.
 */
void
matrix_poll_tally_load_async(
	MatrixPollTally    *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_POLL_TALLY(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_poll_tally_load_async);
	g_task_set_task_data(task, g_new0(LoadData, 1), g_free);
	load_page(task, NULL);
}

/**
 * matrix_poll_tally_load_finish:
 * @self: a #MatrixPollTally
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the relations were loaded
 */
gboolean
matrix_poll_tally_load_finish(
	MatrixPollTally *self,
	GAsyncResult    *result,
	GError         **error
){
	g_return_val_if_fail(MATRIX_IS_POLL_TALLY(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── From a room ─────────────────────────────────────────────────────── */

static void
on_timeline_changed(
	GListModel *model,
	guint       position,
	guint       removed,
	guint       added,
	gpointer    user_data
){
	MatrixPollTally *self;
	guint i;

	self = MATRIX_POLL_TALLY(user_data);
	for (i = position; i < position + added; i++)
	{
		g_autoptr(MatrixEvent) event = NULL;

		event = g_list_model_get_item(model, i);
		if (event != NULL)
			matrix_poll_tally_add_event(self, event);
	}
}

/**
 * matrix_room_get_poll_tally:
 * @self: a #MatrixRoom
 * @poll_start_id: the poll's event id (in the loaded timeline)
 *
 * A tally seeded from the room's loaded timeline that follows new
 * events as they arrive.  Use matrix_poll_tally_load_async() to pull
 * responses that are not loaded.
 *
 * Returns: (transfer full) (nullable): the tally, or %NULL when
 *   @poll_start_id is not a loaded (and decrypted) poll
 */
MatrixPollTally *
matrix_room_get_poll_tally(
	MatrixRoom  *self,
	const gchar *poll_start_id
){
	MatrixPollTally *tally;
	MatrixTimeline *timeline;
	MatrixEvent *start;
	guint i;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(poll_start_id != NULL, NULL);
	timeline = matrix_room_get_timeline(self);
	start = matrix_timeline_lookup_event(timeline, poll_start_id);
	if (start != NULL && MATRIX_IS_ENCRYPTED_EVENT(start))
		start = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(start));
	if (start == NULL || !MATRIX_IS_POLL_START_EVENT(start))
		return NULL;
	tally = matrix_poll_tally_new(MATRIX_POLL_START_EVENT(start), self, NULL);
	for (i = 0; i < g_list_model_get_n_items(G_LIST_MODEL(timeline)); i++)
	{
		g_autoptr(MatrixEvent) event = NULL;

		event = g_list_model_get_item(G_LIST_MODEL(timeline), i);
		matrix_poll_tally_add_event(tally, event);
	}
	g_signal_connect_object(timeline, "items-changed", G_CALLBACK(on_timeline_changed), tally, 0);
	return tally;
}
