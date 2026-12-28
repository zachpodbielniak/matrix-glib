/* matrix-timeline.c - a room's timeline as a GListModel of MatrixEvent
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Model
 *   The list holds the room's visible events, oldest first.  Relation
 *   events that only modify other events (reactions, edits, redactions)
 *   are not list items: they are kept in the id index and aggregated
 *   onto their targets (MatrixEvent:reactions, :edited, :redacted), and
 *   the target's item is re-announced with items-changed.  A relation
 *   whose target is not loaded yet is parked (bounded) until the target
 *   arrives, e.g. by back-pagination.
 *
 * Gaps
 *   A `limited` sync batch means events are missing between what we have
 *   and the new batch.  The timeline then resets: the old items are
 *   removed, the new batch becomes the list, and the batch's prev_batch
 *   token is where back-pagination continues.  A synthetic gap marker is
 *   persisted in the store before the batch, so a restart never shows
 *   the events on both sides of the gap as contiguous.
 *
 * Store
 *   Live events are persisted (append) before the model changes; a store
 *   failure fails the sync batch so its token is not saved.  Restoring
 *   reads the newest events back and stops at a gap marker.  Back-
 *   paginated events are prepended to the store only while the stored
 *   history is contiguous with them (no gap in between).
 *
 * Local echoes
 *   The send queue adds an echo at the end at once.  The remote copy is
 *   matched by transaction id (or by the event id the send response
 *   returned) and replaces the echo in place.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-private.h"
#include "store/matrix-store-writer-private.h"
#include "client/matrix-client-private.h"
#include "events/matrix-event-private.h"
#include "e2ee/matrix-crypto-machine-private.h"
#include "http/matrix-http-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

typedef enum
{
	STORE_READING,     /* older events may be read from the store */
	STORE_CONTIGUOUS,  /* store exhausted; network history continues it */
	STORE_BLOCKED      /* a gap or reset separates the store from us */
} StoreState;

struct _MatrixTimeline
{
	GObject      parent_instance;

	MatrixRoom  *room;           /* weak */
	gchar       *room_id;
	GPtrArray   *items;          /* visible MatrixEvent*, oldest first */
	GHashTable  *by_id;          /* event id -> MatrixEvent* (all loaded) */
	GHashTable  *by_txn;         /* txn id -> local echo */
	GHashTable  *pending;        /* target id -> GPtrArray of relations */
	guint        n_pending;
	GHashTable  *edits;          /* target id -> GPtrArray of edits */
	gchar       *prev_batch;     /* network back-pagination token */
	StoreState   store_state;
	gint64       store_before;   /* store cursor while STORE_READING */
	gboolean     paginating;
	guint        generation;     /* bumped by every reset (a gap) */
};

enum
{
	PROP_0,
	PROP_ROOM_ID,
	PROP_CAN_PAGINATE_BACKWARDS,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

static void matrix_timeline_list_model_init(GListModelInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixTimeline, matrix_timeline, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(G_TYPE_LIST_MODEL, matrix_timeline_list_model_init))

/* ── GListModel ──────────────────────────────────────────────────────── */

static GType
matrix_timeline_get_item_type(
	GListModel *list
){
	return MATRIX_TYPE_EVENT;
}

static guint
matrix_timeline_get_n_items(
	GListModel *list
){
	return MATRIX_TIMELINE(list)->items->len;
}

static gpointer
matrix_timeline_get_item(
	GListModel *list,
	guint       position
){
	MatrixTimeline *self;

	self = MATRIX_TIMELINE(list);
	if (position >= self->items->len)
		return NULL;
	return g_object_ref(g_ptr_array_index(self->items, position));
}

static void
matrix_timeline_list_model_init(
	GListModelInterface *iface
){
	iface->get_item_type = matrix_timeline_get_item_type;
	iface->get_n_items = matrix_timeline_get_n_items;
	iface->get_item = matrix_timeline_get_item;
}

/* ── GObject ─────────────────────────────────────────────────────────── */

static void
matrix_timeline_finalize(
	GObject *object
){
	MatrixTimeline *self;

	self = MATRIX_TIMELINE(object);
	matrix_timeline_detach_internal(self);
	g_ptr_array_unref(self->items);
	g_hash_table_unref(self->by_id);
	g_hash_table_unref(self->by_txn);
	g_hash_table_unref(self->pending);
	g_hash_table_unref(self->edits);
	g_free(self->prev_batch);
	g_free(self->room_id);
	G_OBJECT_CLASS(matrix_timeline_parent_class)->finalize(object);
}

static void
matrix_timeline_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixTimeline *self;

	self = MATRIX_TIMELINE(object);
	switch (prop_id)
	{
	case PROP_ROOM_ID:
		g_value_set_string(value, self->room_id);
		break;
	case PROP_CAN_PAGINATE_BACKWARDS:
		g_value_set_boolean(value, matrix_timeline_can_paginate_backwards(self));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_timeline_class_init(
	MatrixTimelineClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_timeline_finalize;
	object_class->get_property = matrix_timeline_get_property;

	/**
	 * MatrixTimeline:room-id:
	 *
	 * The room this timeline belongs to.
	 */
	properties[PROP_ROOM_ID] = g_param_spec_string("room-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixTimeline:can-paginate-backwards:
	 *
	 * Whether older events may exist (in the store or on the server).
	 */
	properties[PROP_CAN_PAGINATE_BACKWARDS] = g_param_spec_boolean("can-paginate-backwards", NULL, NULL, FALSE,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_timeline_init(
	MatrixTimeline *self
){
	self->items = g_ptr_array_new_with_free_func(g_object_unref);
	self->by_id = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	self->by_txn = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	self->pending = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_ptr_array_unref);
	self->edits = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_ptr_array_unref);
	self->store_state = STORE_READING;
	self->store_before = G_MAXINT64;
}

/* ── Internal construction ───────────────────────────────────────────── */

MatrixTimeline *
matrix_timeline_new_internal(
	MatrixRoom *room
){
	MatrixTimeline *self;

	self = g_object_new(MATRIX_TYPE_TIMELINE, NULL);
	self->room = room;
	g_object_add_weak_pointer(G_OBJECT(room), (gpointer *)&self->room);
	self->room_id = g_strdup(matrix_room_get_room_id(room));
	return self;
}

void
matrix_timeline_detach_internal(
	MatrixTimeline *self
){
	if (self->room != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->room), (gpointer *)&self->room);
		self->room = NULL;
	}
}

static MatrixStore *
timeline_store(
	MatrixTimeline *self
){
	MatrixClient *client;

	if (self->room == NULL)
		return NULL;
	client = matrix_room_get_client_internal(self->room);
	return client != NULL ? matrix_client_get_store(client) : NULL;
}

static void
notify_can_paginate(
	MatrixTimeline *self
){
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_CAN_PAGINATE_BACKWARDS]);
}

/* ── Classification ──────────────────────────────────────────────────── */

/*
 * effective:
 *
 * The event to classify and read: for an m.room.encrypted event, the
 * decrypted event once the E2EE layer attached it; otherwise the event
 * itself.  Classifying the outer wrapper instead made every encrypted
 * edit and reaction a listed message that was never applied to its
 * target (found by the Synapse integration test).
 */
static MatrixEvent *
effective(
	MatrixEvent *event
){
	MatrixEvent *decrypted;

	if (MATRIX_IS_ENCRYPTED_EVENT(event))
	{
		decrypted = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
		if (decrypted != NULL)
			return decrypted;
	}
	return event;
}

/*
 * search_index:
 *
 * Brings the client's event index up to date for @event (a new row, a
 * late decryption, an edit, a redaction); the client's policy decides
 * whether anything is written (matrix_client_index_event()).
 */
static void
search_index(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	MatrixClient *client;
	g_autoptr(GError) error = NULL;

	client = self->room != NULL ? matrix_room_get_client_internal(self->room) : NULL;
	if (client == NULL || !matrix_client_get_index_events(client))
		return;
	if (!matrix_client_index_event(client, event, &error))
		g_debug("Could not update the event index: %s", error->message);
}

/* An m.replace on a message: an edit, aggregated, not listed. */
static gboolean
is_edit(
	MatrixEvent *event
){
	MatrixEvent *eff;

	eff = effective(event);
	return MATRIX_IS_MESSAGE_EVENT(eff) &&
	       matrix_message_event_get_replaces(MATRIX_MESSAGE_EVENT(eff)) != NULL;
}

static gboolean
is_hidden(
	MatrixEvent *event
){
	MatrixEvent *eff;

	eff = effective(event);
	return MATRIX_IS_REACTION_EVENT(eff) || MATRIX_IS_REDACTION_EVENT(eff) || is_edit(event);
}

/* Whether @event comes from a user in m.ignored_user_list.  State events
 * are kept: they define the room. */
static gboolean
is_ignored(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	MatrixClient *client;

	if (self->room == NULL || matrix_event_is_state(event))
		return FALSE;
	client = matrix_room_get_client_internal(self->room);
	return client != NULL && matrix_client_is_user_ignored(client, matrix_event_get_sender(event));
}

/* The event a relation event modifies, or NULL. */
static const gchar *
relation_target(
	MatrixEvent *event
){
	MatrixEvent *eff;

	eff = effective(event);
	if (MATRIX_IS_REDACTION_EVENT(eff))
		return matrix_redaction_event_get_redacts(MATRIX_REDACTION_EVENT(eff));
	if (MATRIX_IS_REACTION_EVENT(eff))
		return matrix_reaction_event_get_target(MATRIX_REACTION_EVENT(eff));
	if (is_edit(event))
		return matrix_message_event_get_replaces(MATRIX_MESSAGE_EVENT(eff));
	return NULL;
}

static gint
item_position(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	guint index;

	if (!g_ptr_array_find(self->items, event, &index))
		return -1;
	return (gint)index;
}

/* Tells list views that an item's derived state (edit, reactions,
 * redaction) changed. */
static void
item_changed(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	gint position;

	position = item_position(self, event);
	if (position >= 0)
		g_list_model_items_changed(G_LIST_MODEL(self), (guint)position, 1, 1);
}

/* ── Relation aggregation ────────────────────────────────────────────── */

static void apply_relation(MatrixTimeline *self, MatrixEvent *event);

/* Parks a relation until its target is loaded (bounded). */
static void
park_relation(
	MatrixTimeline *self,
	const gchar    *target,
	MatrixEvent    *event
){
	GPtrArray *list;

	if (self->n_pending >= MATRIX_TIMELINE_MAX_PENDING)
		return;
	list = g_hash_table_lookup(self->pending, target);
	if (list == NULL)
	{
		list = g_ptr_array_new_with_free_func(g_object_unref);
		g_hash_table_insert(self->pending, g_strdup(target), list);
	}
	g_ptr_array_add(list, g_object_ref(event));
	self->n_pending++;
}

/* Applies relations that waited for @event to arrive. */
static void
apply_pending_for(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	GPtrArray *list;
	gpointer key;
	guint i;

	if (!g_hash_table_steal_extended(self->pending, matrix_event_get_event_id(event), &key, (gpointer *)&list))
		return;
	g_free(key);
	self->n_pending -= MIN(self->n_pending, list->len);
	for (i = 0; i < list->len; i++)
		apply_relation(self, g_ptr_array_index(list, i));
	g_ptr_array_unref(list);
}

static gboolean edit_is_valid(MatrixEvent *edit, MatrixEvent *target);

/*
 * The latest valid edit of @target: highest origin_server_ts, ties
 * broken by the lexicographically greatest event id (spec "Event
 * replacements").  Every candidate is (re)validated here: edits of a
 * target that was still undecrypted when they arrived are kept
 * unjudged (apply_relation()) and only count once the target is
 * readable and they pass edit_is_valid().
 */
static void
recompute_replacement(
	MatrixTimeline *self,
	MatrixEvent    *target
){
	GPtrArray *list;
	MatrixEvent *best;
	guint i;

	list = g_hash_table_lookup(self->edits, matrix_event_get_event_id(target));
	best = NULL;
	for (i = 0; list != NULL && i < list->len; i++)
	{
		MatrixEvent *edit;

		edit = g_ptr_array_index(list, i);
		if (matrix_event_is_redacted(edit) || !edit_is_valid(edit, target))
			continue;
		if (best == NULL ||
		    matrix_event_get_origin_server_ts(edit) > matrix_event_get_origin_server_ts(best) ||
		    (matrix_event_get_origin_server_ts(edit) == matrix_event_get_origin_server_ts(best) &&
		     g_strcmp0(matrix_event_get_event_id(edit), matrix_event_get_event_id(best)) > 0))
			best = edit;
	}

	/*
	 * The replacement lives on the event readers display (the decrypted
	 * target) and is the decrypted edit, whose m.new_content is readable.
	 */
	if (best == NULL)
	{
		if (matrix_event_get_replacement(effective(target)) != NULL)
		{
			matrix_event_set_replacement_internal(effective(target), NULL, NULL);
			item_changed(self, target);
			search_index(self, target);
		}
		return;
	}
	/* the envelope (best itself) carries the edit's own verification */
	if (effective(best) != matrix_event_get_replacement(effective(target)) ||
	    best != matrix_event_get_replacement_envelope(effective(target)))
	{
		matrix_event_set_replacement_internal(effective(target), effective(best), best);
		item_changed(self, target);
		search_index(self, target);
	}
}

/* An encrypted event the E2EE layer has not (yet) decrypted. */
static gboolean
is_undecrypted(
	MatrixEvent *event
){
	return MATRIX_IS_ENCRYPTED_EVENT(event) &&
	       matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)) == NULL;
}

/*
 * An edit is applied only if it is a valid replacement of @target (spec
 * "Validity of replacement events"): same sender, same type, neither is
 * a state event, the target is not itself an edit, and m.new_content is
 * an object with a body and a msgtype.  Stricter than the spec: an edit
 * of an encrypted event must be encrypted itself, so a cleartext
 * m.replace (which anyone with the homeserver's help could inject
 * without the sender's keys) never rewrites end-to-end encrypted text.
 * Our own local echo of an edit we are sending is exempt.
 */
static gboolean
edit_is_valid(
	MatrixEvent *edit,
	MatrixEvent *target
){
	JsonObject *new_content;

	/* (our own local echo is exempt: it never left this process) */
	if (MATRIX_IS_ENCRYPTED_EVENT(target) && !MATRIX_IS_ENCRYPTED_EVENT(edit) &&
	    !matrix_event_is_local_echo(edit))
		return FALSE;
	/* Validity is judged on what was actually sent: the decrypted events. */
	if (is_edit(target))
		return FALSE;
	edit = effective(edit);
	target = effective(target);
	if (!MATRIX_IS_MESSAGE_EVENT(edit))
		return FALSE;
	if (g_strcmp0(matrix_event_get_sender(edit), matrix_event_get_sender(target)) != 0 ||
	    g_strcmp0(matrix_event_get_event_type(edit), matrix_event_get_event_type(target)) != 0 ||
	    matrix_event_is_state(edit) || matrix_event_is_state(target) || is_edit(target) ||
	    matrix_event_is_redacted(target))
		return FALSE;
	new_content = matrix_message_event_get_new_content(MATRIX_MESSAGE_EVENT(edit));
	return new_content != NULL && matrix_json_object_get_string(new_content, "body") != NULL &&
	       matrix_json_object_get_string(new_content, "msgtype") != NULL;
}

/* Removes @reaction's annotation from the event it reacted to. */
static void
unapply_reaction(
	MatrixTimeline *self,
	MatrixEvent    *reaction
){
	MatrixEvent *target;
	const gchar *target_id;

	target_id = relation_target(reaction);
	target = target_id != NULL ? g_hash_table_lookup(self->by_id, target_id) : NULL;
	if (target == NULL || matrix_event_get_reactions(target) == NULL)
		return;
	if (matrix_reaction_summary_remove_event(matrix_event_get_reactions(target),
	                                         matrix_event_get_event_id(reaction)))
	{
		matrix_event_reactions_changed_internal(target);
		item_changed(self, target);
	}
}

/*
 * A redaction is applied only when its sender redacts their own event or
 * holds the power to redact others: from room version 3 on, servers do
 * not check this for us.
 */
static void
apply_redaction(
	MatrixTimeline *self,
	MatrixEvent    *redaction,
	MatrixEvent    *target
){
	const gchar *sender;
	const gchar *version;
	MatrixStore *store;
	gboolean target_was_edit;

	sender = matrix_event_get_sender(redaction);
	if (g_strcmp0(sender, matrix_event_get_sender(target)) != 0 &&
	    (self->room == NULL ||
	     !matrix_room_can_user(self->room, sender, MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL)))
	{
		g_debug("Ignoring redaction of %s by a user without redact power",
		        matrix_event_get_event_id(target));
		return;
	}

	/* Undo what the target contributed to other events first. */
	if (MATRIX_IS_REACTION_EVENT(effective(target)))
		unapply_reaction(self, target);
	target_was_edit = is_edit(target);

	version = self->room != NULL ? matrix_room_get_room_version(self->room) : NULL;
	if (!matrix_event_redact(target, redaction, version))
		return;

	if (target_was_edit)
	{
		/* A redacted edit no longer counts; find the original. */
		GHashTableIter iter;
		gpointer key;
		gpointer value;

		g_hash_table_iter_init(&iter, self->edits);
		while (g_hash_table_iter_next(&iter, &key, &value))
		{
			GPtrArray *list;

			list = value;
			if (g_ptr_array_find(list, target, NULL))
			{
				MatrixEvent *original;

				original = g_hash_table_lookup(self->by_id, key);
				if (original != NULL)
					recompute_replacement(self, original);
				break;
			}
		}
	}
	item_changed(self, target);
	search_index(self, target);

	/* Persist the stripped form so a restart does not resurrect it. */
	store = timeline_store(self);
	if (store != NULL && !matrix_event_is_local_echo(target))
	{
		g_autofree gchar *json = NULL;
		g_autoptr(GError) error = NULL;

		json = matrix_event_to_json_string(target);
		if (!matrix_store_add_timeline_event(store, self->room_id, matrix_event_get_event_id(target),
		                                     json, FALSE, NULL, &error))
			g_debug("Could not persist a redaction: %s", error->message);
	}
}

/* ── A redacted event that is not loaded ─────────────────────────────── */

typedef struct
{
	gchar       *room_id;
	gchar       *event_id;    /* what to look up */
	MatrixEvent *redaction;   /* NULL: only bring its index row up to date */
} FindStored;

static void
find_stored_free(
	gpointer data
){
	FindStored *find = data;

	g_free(find->room_id);
	g_free(find->event_id);
	g_clear_object(&find->redaction);
	g_free(find);
}

/* On the store's thread. */
static gpointer
find_stored(
	MatrixStore  *store,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	FindStored *find = data;

	(void)cancellable;
	return matrix_store_find_timeline_event_internal(store, find->room_id, find->event_id, error);
}

static void look_up_stored(MatrixTimeline *self, const gchar *event_id, MatrixEvent *redaction);

typedef struct
{
	MatrixTimeline *self;
	MatrixEvent    *redaction;
} StoredWait;

/*
 * on_stored_found:
 *
 * The target of a redaction came from the store: what apply_redaction()
 * does for a loaded one, so that its text is gone from the store and the
 * search index now and not when somebody scrolls back to it.
 */
static void
on_stored_found(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	StoredWait *wait = user_data;
	g_autoptr(MatrixTimeline) self = wait->self;
	g_autoptr(MatrixEvent) redaction = wait->redaction;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *json = NULL;
	g_autofree gchar *edited = NULL;
	g_autofree gchar *stripped = NULL;
	MatrixEncryptor *encryptor;
	MatrixClient *client;
	const gchar *sender;

	g_free(wait);
	json = matrix_store_run_finish_internal(MATRIX_STORE(source), result, &error);
	if (error != NULL)
		g_debug("Could not look up a redacted event: %s", error->message);
	client = self->room != NULL ? matrix_room_get_client_internal(self->room) : NULL;
	if (json == NULL || client == NULL)
		return;
	node = matrix_json_parse_object(json, strlen(json), NULL);
	event = node != NULL ? matrix_event_new_from_json(node, self->room_id, NULL) : NULL;
	if (event == NULL || g_hash_table_contains(self->by_id, matrix_event_get_event_id(event)))
		return;   /* loaded meanwhile: the parked redaction was applied to it */

	/* An edit's text is in the row of the event it edits, and only the
	 * plaintext says that it is one. */
	encryptor = matrix_client_get_encryptor(client);
	if (MATRIX_IS_ENCRYPTED_EVENT(event) && encryptor != NULL && !matrix_event_is_redacted(event))
		matrix_encryptor_process_event(encryptor, self->room, event, FALSE);
	if (redaction == NULL)
	{
		matrix_client_index_event(client, event, NULL);
		return;
	}
	sender = matrix_event_get_sender(redaction);
	if (g_strcmp0(sender, matrix_event_get_sender(event)) != 0 &&
	    !matrix_room_can_user(self->room, sender, MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL))
		return;
	edited = is_edit(event) ? g_strdup(relation_target(event)) : NULL;
	if (matrix_event_redact(event, redaction, matrix_room_get_room_version(self->room)))
	{
		stripped = matrix_event_to_json_string(event);
		if (!matrix_store_add_timeline_event(MATRIX_STORE(source), self->room_id, matrix_event_get_event_id(event),
		                                     stripped, FALSE, NULL, &error))
			g_debug("Could not persist a redaction: %s", error->message);
	}
	matrix_client_index_event(client, event, NULL);
	if (edited != NULL)
	{
		/* back to the original text (an earlier edit counts again once
		 * the timeline or an index walk sees both) */
		matrix_client_unindex_event_internal(client, self->room_id, edited);
		look_up_stored(self, edited, NULL);
	}
}

/* Looks @event_id up in the store, off the main loop, to redact it. */
static void
look_up_stored(
	MatrixTimeline *self,
	const gchar    *event_id,
	MatrixEvent    *redaction
){
	MatrixStore *store;
	FindStored *find;
	StoredWait *wait;

	store = timeline_store(self);
	if (store == NULL)
		return;
	find = g_new0(FindStored, 1);
	find->room_id = g_strdup(self->room_id);
	find->event_id = g_strdup(event_id);
	wait = g_new0(StoredWait, 1);
	wait->self = g_object_ref(self);
	wait->redaction = redaction != NULL ? g_object_ref(redaction) : NULL;
	matrix_store_run_async_internal(store, find_stored, find, find_stored_free, g_free, NULL, on_stored_found, wait);
}

/* Applies one relation event to its target (or parks it). */
static void
apply_relation(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	const gchar *target_id;
	MatrixEvent *target;

	if (matrix_event_is_redacted(event))
		return;
	target_id = relation_target(event);
	if (target_id == NULL)
		return;
	target = g_hash_table_lookup(self->by_id, target_id);
	if (target == NULL)
	{
		park_relation(self, target_id, event);
		if (MATRIX_IS_REDACTION_EVENT(effective(event)))
		{
			look_up_stored(self, target_id, effective(event));
			if (self->room != NULL)
				matrix_room_redact_state_internal(self->room, effective(event));
		}
		return;
	}

	if (MATRIX_IS_REDACTION_EVENT(effective(event)))
	{
		apply_redaction(self, effective(event), target);
		if (self->room != NULL)
			matrix_room_redact_state_internal(self->room, effective(event));
	}
	else if (MATRIX_IS_REACTION_EVENT(effective(event)))
	{
		const gchar *key;

		key = matrix_reaction_event_get_key(MATRIX_REACTION_EVENT(effective(event)));
		if (key == NULL || matrix_event_is_redacted(target))
			return;
		if (matrix_reaction_summary_add(matrix_event_ensure_reactions_internal(target),
		                                matrix_event_get_event_id(event), key,
		                                matrix_event_get_sender(event)))
		{
			matrix_event_reactions_changed_internal(target);
			item_changed(self, target);
		}
	}
	else if (is_edit(event))
	{
		GPtrArray *list;
		gboolean pending;

		/*
		 * A target that is still undecrypted cannot be judged yet (its
		 * type reads m.room.encrypted): keep the edit, bounded, and let
		 * recompute_replacement() validate it once the target decrypts
		 * (on_item_decrypted()).  Dropping it here lost the edit forever.
		 */
		pending = is_undecrypted(target);
		if (!pending && !edit_is_valid(event, target))
		{
			g_debug("Ignoring an invalid edit of %s", target_id);
			return;
		}
		list = g_hash_table_lookup(self->edits, target_id);
		if (pending && list != NULL && list->len >= MATRIX_TIMELINE_MAX_PENDING_EDITS)
		{
			g_debug("Too many edits of undecrypted %s; dropping one", target_id);
			return;
		}
		if (list == NULL)
		{
			list = g_ptr_array_new_with_free_func(g_object_unref);
			g_hash_table_insert(self->edits, g_strdup(target_id), list);
		}
		if (!g_ptr_array_find(list, event, NULL))
			g_ptr_array_add(list, g_object_ref(event));
		recompute_replacement(self, target);
	}
}

/* An encrypted item was decrypted (possibly later, when its key came):
 * tell list observers the item changed. */
static void
on_item_decrypted(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	MatrixTimeline *self;
	guint i;

	MatrixEvent *event;

	self = MATRIX_TIMELINE(user_data);
	event = MATRIX_EVENT(object);
	for (i = 0; i < self->items->len; i++)
	{
		if (g_ptr_array_index(self->items, i) != (gpointer)object)
			continue;

		/*
		 * It decrypted to a relation (edit, reaction): it was listed
		 * because it could not be classified before; drop the row and
		 * apply it to its target instead.
		 */
		if (is_hidden(event))
		{
			/* The array owns its reference; keep ours across the removal. */
			g_object_ref(event);
			g_ptr_array_remove_index(self->items, i);
			g_list_model_items_changed(G_LIST_MODEL(self), i, 1, 0);
			apply_relation(self, event);
			g_object_unref(event);
			return;
		}

		/* A target decrypting late: move any edit onto the readable event. */
		recompute_replacement(self, event);
		g_list_model_items_changed(G_LIST_MODEL(self), i, 1, 1);
		search_index(self, event);
		return;
	}

	/* Not listed (already hidden): it may now be applicable. */
	if (is_hidden(event))
		apply_relation(self, event);
}

/*
 * on_item_verification:
 *
 * A listed event's verdict changed (trust moved after it was decrypted,
 * matrix_crypto_machine_reverify_events_internal()): the row is announced
 * again so views redraw its badge.
 */
static void
on_item_verification(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	MatrixTimeline *self = MATRIX_TIMELINE(user_data);
	guint i;

	(void)pspec;
	for (i = 0; i < self->items->len; i++)
		if (g_ptr_array_index(self->items, i) == (gpointer)object)
		{
			g_list_model_items_changed(G_LIST_MODEL(self), i, 1, 1);
			return;
		}

	/* An edit in use: its target's row shows the edit's verdict. */
	if (is_edit(MATRIX_EVENT(object)))
	{
		const gchar *target_id;
		MatrixEvent *target;

		target_id = relation_target(MATRIX_EVENT(object));
		target = target_id != NULL ? g_hash_table_lookup(self->by_id, target_id) : NULL;
		if (target != NULL &&
		    matrix_event_get_replacement_envelope(effective(target)) == MATRIX_EVENT(object))
			item_changed(self, target);
	}
}

/* Lets the E2EE layer see @event (decryption, in-room verification)
 * before it becomes visible. */
static void
process_crypto(
	MatrixTimeline *self,
	MatrixEvent    *event,
	gboolean        live
){
	MatrixClient *client;
	MatrixEncryptor *encryptor;

	if (self->room == NULL)
		return;
	client = matrix_room_get_client_internal(self->room);
	encryptor = client != NULL ? matrix_client_get_encryptor(client) : NULL;
	if (MATRIX_IS_ENCRYPTED_EVENT(event))
	{
		g_signal_connect_object(event, "notify::decrypted", G_CALLBACK(on_item_decrypted), self, 0);
		g_signal_connect_object(event, "notify::verification", G_CALLBACK(on_item_verification), self, 0);
	}
	if (encryptor != NULL)
		matrix_encryptor_process_event(encryptor, self->room, event, live);
}

/* Indexes @event by id (and transaction id for echoes). */
static void
index_event(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	g_hash_table_replace(self->by_id, g_strdup(matrix_event_get_event_id(event)), g_object_ref(event));
}

/* ── Live events ─────────────────────────────────────────────────────── */

/* Finds the local echo a remote event is the copy of, if any. */
static MatrixEvent *
find_echo(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	const gchar *txn;
	MatrixEvent *found;

	txn = matrix_event_get_transaction_id(event);
	if (txn != NULL)
	{
		found = g_hash_table_lookup(self->by_txn, txn);
		if (found != NULL)
			return found;
	}
	found = g_hash_table_lookup(self->by_id, matrix_event_get_event_id(event));
	if (found != NULL && matrix_event_is_local_echo(found))
		return found;
	return NULL;
}

/* Replaces @echo by its remote copy, in place. */
static void
replace_echo(
	MatrixTimeline *self,
	MatrixEvent    *echo,
	MatrixEvent    *remote
){
	gint position;

	g_object_ref(echo);
	if (MATRIX_IS_REACTION_EVENT(echo))
		unapply_reaction(self, echo);
	if (matrix_event_get_transaction_id(echo) != NULL)
		g_hash_table_remove(self->by_txn, matrix_event_get_transaction_id(echo));
	g_hash_table_remove(self->by_id, matrix_event_get_event_id(echo));
	/* whoever holds the echo (MatrixSendQueue::sent) learns the real id */
	matrix_event_set_event_id_internal(echo, matrix_event_get_event_id(remote));
	matrix_event_set_send_state_internal(echo, MATRIX_SEND_STATE_SENT, NULL);

	index_event(self, remote);
	position = item_position(self, echo);
	if (position >= 0)
	{
		g_ptr_array_index(self->items, position) = g_object_ref(remote);
		g_object_unref(echo);
		g_list_model_items_changed(G_LIST_MODEL(self), (guint)position, 1, 1);
	}

	/* An edit echo that was the replacement gives way to the remote. */
	{
		GHashTableIter iter;
		gpointer value;

		g_hash_table_iter_init(&iter, self->edits);
		while (g_hash_table_iter_next(&iter, NULL, &value))
			g_ptr_array_remove(value, echo);
	}
	g_object_unref(echo);
}

/* Drops the local echo @event, which came as history, is the copy of: a
 * message that was sent although its answer was lost. */
static void
drop_arrived_echo(
	MatrixTimeline *self,
	MatrixEvent    *event
){
	MatrixEvent *echo;

	echo = find_echo(self, event);
	if (echo == NULL)
		return;
	g_object_ref(echo);
	matrix_timeline_remove_local_echo_internal(self, echo);
	matrix_event_set_event_id_internal(echo, matrix_event_get_event_id(event));
	matrix_event_set_send_state_internal(echo, MATRIX_SEND_STATE_SENT, NULL);
	g_object_unref(echo);
}

/* Whether a loaded event of the server's carries transaction id @txn. */
gboolean
matrix_timeline_has_transaction_internal(
	MatrixTimeline *self,
	const gchar    *txn
){
	GHashTableIter iter;
	gpointer value;

	g_hash_table_iter_init(&iter, self->by_id);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		if (!matrix_event_is_local_echo(value) && g_strcmp0(matrix_event_get_transaction_id(value), txn) == 0)
			return TRUE;
	return FALSE;
}

/* Persists one event (append), keeping its store JSON current. */
static gboolean
persist_event(
	MatrixTimeline *self,
	MatrixStore    *store,
	MatrixEvent    *event,
	gboolean        prepend,
	GError        **error
){
	g_autofree gchar *json = NULL;

	if (store == NULL)
		return TRUE;
	json = matrix_event_to_json_string(event);
	return matrix_store_add_timeline_event(store, self->room_id, matrix_event_get_event_id(event), json,
	                                       prepend, NULL, error);
}

/* Takes @event out of the stored timeline; a store that cannot (one of an
 * application's own) keeps it where it is. */
static gboolean
forget_event(
	MatrixStore *store,
	const gchar *room_id,
	MatrixEvent *event,
	GError     **error
){
	g_autoptr(GError) local_error = NULL;

	if (store == NULL ||
	    matrix_store_remove_timeline_event(store, room_id, matrix_event_get_event_id(event), &local_error) ||
	    g_error_matches(local_error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED))
		return TRUE;
	g_propagate_error(error, g_steal_pointer(&local_error));
	return FALSE;
}

/* Persists a gap marker carrying the token to fill the gap from. */
static gboolean
persist_gap(
	MatrixTimeline *self,
	MatrixStore    *store,
	const gchar    *prev_batch,
	GError        **error
){
	g_autoptr(JsonBuilder) builder = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *json = NULL;
	g_autofree gchar *random = NULL;
	g_autofree gchar *marker_id = NULL;

	if (store == NULL || prev_batch == NULL)
		return TRUE;
	random = matrix_random_token(12, error);
	if (random == NULL)
		return FALSE;
	marker_id = g_strconcat("$matrix-glib.gap.", random, NULL);
	builder = json_builder_new();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "type");
	json_builder_add_string_value(builder, MATRIX_GAP_MARKER_TYPE);
	json_builder_set_member_name(builder, "event_id");
	json_builder_add_string_value(builder, marker_id);
	json_builder_set_member_name(builder, "prev_batch");
	json_builder_add_string_value(builder, prev_batch);
	json_builder_end_object(builder);
	node = json_builder_get_root(builder);
	json = json_to_string(node, FALSE);
	return matrix_store_add_timeline_event(store, self->room_id, marker_id, json, FALSE, NULL, error);
}

/* Drops every item (a limited batch); pending local echoes survive. */
static void
reset(
	MatrixTimeline *self,
	GPtrArray      *keep_echoes
){
	guint removed;
	guint i;

	for (i = 0; i < self->items->len; i++)
	{
		MatrixEvent *event;
		MatrixSendState state;

		event = g_ptr_array_index(self->items, i);
		state = matrix_event_get_send_state(event);
		if (matrix_event_is_local_echo(event) && state != MATRIX_SEND_STATE_SENT &&
		    state != MATRIX_SEND_STATE_CANCELLED)
			g_ptr_array_add(keep_echoes, g_object_ref(event));
	}
	/* A page requested before this reset describes history that is no
	 * longer next to what we show (#807). */
	self->generation++;
	removed = self->items->len;
	g_ptr_array_set_size(self->items, 0);
	g_hash_table_remove_all(self->by_id);
	g_hash_table_remove_all(self->pending);
	g_hash_table_remove_all(self->edits);
	self->n_pending = 0;
	if (removed > 0)
		g_list_model_items_changed(G_LIST_MODEL(self), 0, removed, 0);
}

/*
 * matrix_timeline_append_live_internal:
 * Adds a sync batch (@events: MatrixEvent*, chronological).  Persists
 * first; on a store failure nothing changes and FALSE is returned.
 */
gboolean
matrix_timeline_append_live_internal(
	MatrixTimeline *self,
	GPtrArray      *events,
	gboolean        limited,
	const gchar    *prev_batch,
	GError        **error
){
	g_autoptr(GPtrArray) added = NULL;
	g_autoptr(GPtrArray) echoes = NULL;
	MatrixStore *store;
	guint old_len;
	guint i;

	store = timeline_store(self);

	/* 1. Persist: a gap marker for a limited batch, then the events. */
	if (limited && !persist_gap(self, store, prev_batch, error))
		return FALSE;
	for (i = 0; i < events->len; i++)
	{
		/* What the server sends after a gap belongs behind its marker,
		 * also what the store has already: a server that starts over (an
		 * expired position) sends the newest events again.  Kept in
		 * front of the marker they were lost at the next start: a
		 * restore stops at the marker, and its token leads to what is
		 * before them. */
		if (limited && !forget_event(store, self->room_id, g_ptr_array_index(events, i), error))
			return FALSE;
		if (!persist_event(self, store, g_ptr_array_index(events, i), FALSE, error))
			return FALSE;
	}

	/* 2. A gap resets the list; history continues from prev_batch. */
	echoes = g_ptr_array_new_with_free_func(g_object_unref);
	if (limited)
	{
		MatrixClient *client = self->room != NULL ? matrix_room_get_client_internal(self->room) : NULL;
		MatrixEncryptor *encryptor = client != NULL ? matrix_client_get_encryptor(client) : NULL;

		if (encryptor != NULL && MATRIX_IS_CRYPTO_MACHINE(encryptor))
			matrix_crypto_machine_room_gap_internal(MATRIX_CRYPTO_MACHINE(encryptor), self->room);
		reset(self, echoes);
		g_free(self->prev_batch);
		self->prev_batch = g_strdup(prev_batch);
		self->store_state = STORE_BLOCKED;
		notify_can_paginate(self);
	}
	else if (self->prev_batch == NULL && self->store_state == STORE_CONTIGUOUS && self->items->len == 0 &&
	         prev_batch != NULL)
	{
		g_autoptr(GError) local_error = NULL;

		self->prev_batch = g_strdup(prev_batch);
		if (store != NULL && !matrix_store_set_pagination_token(store, self->room_id, prev_batch, &local_error))
			g_debug("Could not store the pagination token: %s", local_error->message);
		notify_can_paginate(self);
	}

	/* 3. Add: remote echoes replace local ones, duplicates are skipped. */
	added = g_ptr_array_new();
	old_len = self->items->len;
	for (i = 0; i < events->len; i++)
	{
		MatrixEvent *event;
		MatrixEvent *echo;

		event = g_ptr_array_index(events, i);
		echo = find_echo(self, event);
		if (echo != NULL)
		{
			process_crypto(self, event, TRUE);
			replace_echo(self, echo, event);
			g_ptr_array_add(added, event);
			continue;
		}
		if (g_hash_table_contains(self->by_id, matrix_event_get_event_id(event)) || is_ignored(self, event))
			continue;
		process_crypto(self, event, TRUE);
		index_event(self, event);
		g_ptr_array_add(added, event);
		if (!is_hidden(event))
			g_ptr_array_add(self->items, g_object_ref(event));
	}

	/* Echoes still in flight stay at the end, after the new batch. */
	for (i = 0; i < echoes->len; i++)
	{
		MatrixEvent *echo;

		echo = g_ptr_array_index(echoes, i);
		index_event(self, echo);
		if (matrix_event_get_transaction_id(echo) != NULL)
			g_hash_table_replace(self->by_txn, g_strdup(matrix_event_get_transaction_id(echo)),
			                     g_object_ref(echo));
		g_ptr_array_add(self->items, g_object_ref(echo));
	}
	if (self->items->len > old_len)
		g_list_model_items_changed(G_LIST_MODEL(self), old_len, 0, self->items->len - old_len);

	/* 4. Aggregate relations now that every target is indexed. */
	for (i = 0; i < added->len; i++)
	{
		MatrixEvent *event;

		event = g_ptr_array_index(added, i);
		apply_pending_for(self, event);
		apply_relation(self, event);
		if (self->room != NULL)
			matrix_room_note_thread_event_internal(self->room, event, TRUE);
		search_index(self, event);
	}
	return TRUE;
}

/* ── Restore from the store ──────────────────────────────────────────── */

/* Prepends visible events (chronological @batch) and aggregates. */
static void
prepend_batch(
	MatrixTimeline *self,
	GPtrArray      *batch
){
	g_autoptr(GPtrArray) visible = NULL;
	guint i;

	visible = g_ptr_array_new();
	for (i = 0; i < batch->len; i++)
	{
		MatrixEvent *event;

		event = g_ptr_array_index(batch, i);
		if (!is_hidden(event) && !is_ignored(self, event))
			g_ptr_array_add(visible, event);
	}
	for (i = visible->len; i > 0; i--)
		g_ptr_array_insert(self->items, 0, g_object_ref(g_ptr_array_index(visible, i - 1)));
	if (visible->len > 0)
		g_list_model_items_changed(G_LIST_MODEL(self), 0, 0, visible->len);

	for (i = 0; i < batch->len; i++)
	{
		MatrixEvent *event;

		event = g_ptr_array_index(batch, i);
		apply_pending_for(self, event);
		if (is_ignored(self, event))
			continue;
		apply_relation(self, event);
		if (self->room != NULL)
			matrix_room_note_thread_event_internal(self->room, event, FALSE);
		search_index(self, event);
	}
}

/*
 * matrix_timeline_drop_ignored_internal:
 * Removes the visible events of ignored users after m.ignored_user_list
 * changed.  Reactions they already contributed stay until the timeline
 * reloads.
 */
void
matrix_timeline_drop_ignored_internal(
	MatrixTimeline *self
){
	guint i;

	for (i = self->items->len; i > 0; i--)
	{
		MatrixEvent *event;

		event = g_ptr_array_index(self->items, i - 1);
		if (matrix_event_is_local_echo(event) || !is_ignored(self, event))
			continue;
		g_ptr_array_remove_index(self->items, i - 1);
		g_list_model_items_changed(G_LIST_MODEL(self), i - 1, 1, 0);
	}
}

/*
 * matrix_timeline_read_stored_internal:
 *
 * Reads up to @limit stored events of @room_id older than @before (and
 * the room's pagination token when that is all of them).  Only store
 * calls: runs on the store's thread, with its handle.
 *
 * Returns: (transfer full) (nullable): what was read, or %NULL on error
 */
MatrixStoredTimeline *
matrix_timeline_read_stored_internal(
	MatrixStore *store,
	const gchar *room_id,
	gint64       before,
	guint        limit,
	GError     **error
){
	MatrixStoredTimeline *stored;
	gchar **rows;
	gint64 oldest;

	rows = matrix_store_get_timeline(store, room_id, before, limit, &oldest, error);
	if (rows == NULL)
		return NULL;
	stored = g_new0(MatrixStoredTimeline, 1);
	stored->rows = rows;
	stored->before = before;
	stored->oldest = oldest;
	stored->limit = limit;
	if (g_strv_length(rows) < limit)
		stored->token = matrix_store_get_pagination_token(store, room_id, NULL);
	return stored;
}

void
matrix_stored_timeline_free_internal(
	MatrixStoredTimeline *stored
){
	if (stored == NULL)
		return;
	g_strfreev(stored->rows);
	g_free(stored->token);
	g_free(stored);
}

/*
 * matrix_timeline_apply_stored_internal:
 *
 * Puts what matrix_timeline_read_stored_internal() read in front of the
 * timeline (on the main loop).  A read that no longer continues the
 * timeline (another read went first) is dropped.
 */
void
matrix_timeline_apply_stored_internal(
	MatrixTimeline       *self,
	MatrixStoredTimeline *stored
){
	g_autoptr(GPtrArray) batch = NULL;
	gchar **rows;
	guint n;
	guint i;
	gboolean hit_gap;

	if (self->store_state != STORE_READING || stored->before != self->store_before)
		return;
	rows = stored->rows;
	n = g_strv_length(rows);

	/* Walk newest to oldest, stopping at a gap marker. */
	batch = g_ptr_array_new_with_free_func(g_object_unref);
	hit_gap = FALSE;
	for (i = n; i > 0 && !hit_gap; i--)
	{
		g_autoptr(JsonNode) node = NULL;
		g_autoptr(GError) local_error = NULL;
		MatrixEvent *event;

		node = matrix_json_parse_object(rows[i - 1], strlen(rows[i - 1]), NULL);
		if (node == NULL)
			continue;
		if (matrix_event_is_gap_marker_json(json_node_get_object(node)))
		{
			const gchar *token;

			token = matrix_json_object_get_string(json_node_get_object(node), "prev_batch");
			g_free(self->prev_batch);
			self->prev_batch = g_strdup(token);
			hit_gap = TRUE;
			break;
		}
		event = matrix_event_new_from_json(node, self->room_id, &local_error);
		if (event == NULL)
		{
			g_debug("Skipping a stored event: %s", local_error->message);
			continue;
		}
		if (g_hash_table_contains(self->by_id, matrix_event_get_event_id(event)))
		{
			g_object_unref(event);
			continue;
		}
		drop_arrived_echo(self, event);
		process_crypto(self, event, FALSE);
		index_event(self, event);
		g_ptr_array_insert(batch, 0, event);
	}

	if (hit_gap)
		self->store_state = STORE_BLOCKED;
	else if (n < stored->limit)
	{
		self->store_state = STORE_CONTIGUOUS;
		if (self->prev_batch == NULL)
			self->prev_batch = g_strdup(stored->token);
	}
	else
		self->store_before = stored->oldest;

	prepend_batch(self, batch);
	notify_can_paginate(self);
}

/* Reads and applies at once (on the main loop: the synchronous API). */
static gboolean
read_store(
	MatrixTimeline *self,
	guint           limit,
	GError        **error
){
	MatrixStoredTimeline *stored;
	MatrixStore *store;

	store = timeline_store(self);
	if (store == NULL)
	{
		self->store_state = STORE_CONTIGUOUS;
		return TRUE;
	}
	stored = matrix_timeline_read_stored_internal(store, self->room_id, self->store_before, limit, error);
	if (stored == NULL)
		return FALSE;
	matrix_timeline_apply_stored_internal(self, stored);
	matrix_stored_timeline_free_internal(stored);
	return TRUE;
}

/* The fresh timeline's cursor: what a restore reads before. */
gint64
matrix_timeline_get_store_before_internal(
	MatrixTimeline *self
){
	return self->store_before;
}

gboolean
matrix_timeline_restore_internal(
	MatrixTimeline *self,
	guint           limit,
	GError        **error
){
	return read_store(self, limit, error);
}

/* ── Local echoes ────────────────────────────────────────────────────── */

void
matrix_timeline_add_local_echo_internal(
	MatrixTimeline *self,
	MatrixEvent    *echo
){
	index_event(self, echo);
	if (matrix_event_get_transaction_id(echo) != NULL)
		g_hash_table_replace(self->by_txn, g_strdup(matrix_event_get_transaction_id(echo)), g_object_ref(echo));
	if (is_hidden(echo))
	{
		apply_relation(self, echo);
		return;
	}
	g_ptr_array_add(self->items, g_object_ref(echo));
	g_list_model_items_changed(G_LIST_MODEL(self), self->items->len - 1, 0, 1);
}

void
matrix_timeline_remove_local_echo_internal(
	MatrixTimeline *self,
	MatrixEvent    *echo
){
	gint position;

	g_object_ref(echo);
	if (MATRIX_IS_REACTION_EVENT(echo))
		unapply_reaction(self, echo);
	if (matrix_event_get_transaction_id(echo) != NULL)
		g_hash_table_remove(self->by_txn, matrix_event_get_transaction_id(echo));
	if (g_hash_table_lookup(self->by_id, matrix_event_get_event_id(echo)) == echo)
		g_hash_table_remove(self->by_id, matrix_event_get_event_id(echo));
	position = item_position(self, echo);
	if (position >= 0)
	{
		g_ptr_array_remove_index(self->items, (guint)position);
		g_list_model_items_changed(G_LIST_MODEL(self), (guint)position, 1, 0);
	}
	g_object_unref(echo);
}

/* The server accepted @echo as @event_id: index it under the real id so
 * the remote copy (or a relation to it) finds it. */
void
matrix_timeline_local_echo_sent_internal(
	MatrixTimeline *self,
	MatrixEvent    *echo,
	const gchar    *event_id
){
	if (g_hash_table_lookup(self->by_id, matrix_event_get_event_id(echo)) == echo)
		g_hash_table_remove(self->by_id, matrix_event_get_event_id(echo));
	if (g_hash_table_contains(self->by_id, event_id))
	{
		/* The remote copy arrived first: drop the echo. */
		matrix_timeline_remove_local_echo_internal(self, echo);
		return;
	}

	/* A reaction echo: its annotation on the target carries the
	 * placeholder id; give it the real one, so un-reacting redacts the
	 * event the server knows. */
	if (MATRIX_IS_REACTION_EVENT(echo))
	{
		const gchar *target_id;
		MatrixEvent *target;

		target_id = relation_target(echo);
		target = target_id != NULL ? g_hash_table_lookup(self->by_id, target_id) : NULL;
		if (target != NULL && matrix_event_get_reactions(target) != NULL &&
		    matrix_reaction_summary_rename_event(matrix_event_get_reactions(target),
		                                         matrix_event_get_event_id(echo), event_id))
		{
			matrix_event_reactions_changed_internal(target);
			item_changed(self, target);
		}
	}
	matrix_event_set_event_id_internal(echo, event_id);
	index_event(self, echo);
}

/* ── Back-pagination ─────────────────────────────────────────────────── */

/**
 * matrix_timeline_get_room_id:
 * @self: a #MatrixTimeline
 *
 * Returns: the room id
 */
const gchar *
matrix_timeline_get_room_id(
	MatrixTimeline *self
){
	g_return_val_if_fail(MATRIX_IS_TIMELINE(self), NULL);
	return self->room_id;
}

/**
 * matrix_timeline_lookup_event:
 * @self: a #MatrixTimeline
 * @event_id: an event id
 *
 * Finds a loaded event by id, including relation events that are not
 * list items (reactions, edits, redactions).
 *
 * Returns: (transfer none) (nullable): the event, or %NULL
 */
MatrixEvent *
matrix_timeline_lookup_event(
	MatrixTimeline *self,
	const gchar    *event_id
){
	g_return_val_if_fail(MATRIX_IS_TIMELINE(self), NULL);
	g_return_val_if_fail(event_id != NULL, NULL);
	return g_hash_table_lookup(self->by_id, event_id);
}

/**
 * matrix_timeline_can_paginate_backwards:
 * @self: a #MatrixTimeline
 *
 * Returns: %TRUE if older events may exist in the store or on the server
 */
gboolean
matrix_timeline_can_paginate_backwards(
	MatrixTimeline *self
){
	g_return_val_if_fail(MATRIX_IS_TIMELINE(self), FALSE);
	return self->store_state == STORE_READING || self->prev_batch != NULL;
}

typedef struct
{
	gchar *from;
	guint  limit;
	guint  generation;   /* the timeline's when the page was asked for */
} PaginateData;

static void
paginate_data_free(
	gpointer data
){
	PaginateData *pd;

	pd = data;
	g_free(pd->from);
	g_free(pd);
}

static void
on_messages(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GPtrArray) batch = NULL;
	MatrixTimeline *self;
	PaginateData *pd;
	JsonObject *object;
	JsonArray *chunk;
	JsonArray *state;
	MatrixStore *store;
	const gchar *end;
	GError *error;
	guint i;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	pd = g_task_get_task_data(task);
	self->paginating = FALSE;
	error = NULL;

	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	object = json_node_get_object(root);

	/*
	 * A limited sync arrived while the page was in flight: it reset the
	 * list and set the gap's prev_batch.  The page continues the old
	 * history, so applying it would prepend events from before the gap
	 * to the events after it and replace the new token with the old
	 * page's end -- the gap would never be filled (VENTURE #807).  The
	 * page is dropped; the next call pages from the new token.
	 */
	if (pd->generation != self->generation)
	{
		g_debug("Dropping a back-pagination page: a gap reset the timeline while it was in flight");
		notify_can_paginate(self);
		g_task_return_boolean(task, TRUE);
		return;
	}

	/* Lazy-loaded members for the senders of this page. */
	state = matrix_json_get_array(object, "state");
	for (i = 0; self->room != NULL && state != NULL && i < json_array_get_length(state); i++)
	{
		g_autoptr(MatrixEvent) member = NULL;

		member = matrix_event_new_from_json(json_array_get_element(state, i), self->room_id, NULL);
		if (member != NULL)
			matrix_room_apply_lazy_member_internal(self->room, member);
	}

	/* chunk is newest first; build a chronological batch, skipping
	 * anything malformed or already loaded. */
	chunk = matrix_json_get_array(object, "chunk");
	batch = g_ptr_array_new_with_free_func(g_object_unref);
	store = timeline_store(self);
	for (i = 0; chunk != NULL && i < json_array_get_length(chunk); i++)
	{
		g_autoptr(GError) local_error = NULL;
		MatrixEvent *event;

		event = matrix_event_new_from_json(json_array_get_element(chunk, i), self->room_id, &local_error);
		if (event == NULL)
		{
			g_debug("Skipping a paginated event: %s", local_error->message);
			continue;
		}
		if (g_hash_table_contains(self->by_id, matrix_event_get_event_id(event)))
		{
			g_object_unref(event);
			continue;
		}
		if (self->store_state == STORE_CONTIGUOUS &&
		    !persist_event(self, store, event, TRUE, &local_error))
			g_debug("Could not persist a paginated event: %s", local_error->message);
		drop_arrived_echo(self, event);
		process_crypto(self, event, FALSE);
		index_event(self, event);
		g_ptr_array_insert(batch, 0, event);
	}

	/* The next token; none (or no progress) means the start of the room. */
	end = matrix_json_object_get_string(object, "end");
	g_free(self->prev_batch);
	self->prev_batch = (end != NULL && g_strcmp0(end, pd->from) != 0 && strlen(end) <= 4096) ? g_strdup(end) : NULL;
	if (self->store_state == STORE_CONTIGUOUS && store != NULL)
	{
		g_autoptr(GError) local_error = NULL;

		if (!matrix_store_set_pagination_token(store, self->room_id, self->prev_batch, &local_error))
			g_debug("Could not store the pagination token: %s", local_error->message);
	}

	prepend_batch(self, batch);
	notify_can_paginate(self);
	g_task_return_boolean(task, TRUE);
}

/* One back-pagination from the store, on its thread. */
typedef struct
{
	gchar  *room_id;
	gint64  before;
	guint   limit;
} StoreRead;

static void
store_read_free(
	gpointer data
){
	StoreRead *read = data;

	g_free(read->room_id);
	g_free(read);
}

static gpointer
read_stored_on_thread(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	StoreRead *read = data;

	return matrix_timeline_read_stored_internal(handle, read->room_id, read->before, read->limit, error);
}

static void
on_store_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = G_TASK(user_data);
	MatrixTimeline *self = g_task_get_source_object(task);
	MatrixStoredTimeline *stored;
	GError *error = NULL;

	self->paginating = FALSE;
	stored = matrix_store_run_finish_internal(MATRIX_STORE(source), result, &error);
	if (stored == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	matrix_timeline_apply_stored_internal(self, stored);
	matrix_stored_timeline_free_internal(stored);
	g_task_return_boolean(task, TRUE);
}

/**
 * matrix_timeline_paginate_backwards_async:
 * @self: a #MatrixTimeline
 * @limit: how many events to ask for (1..%MATRIX_TIMELINE_MAX_PAGINATION_LIMIT)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Loads older events: first from the store, then from the homeserver
 * with `GET /rooms/{roomId}/messages?dir=b`.  New items appear at the
 * front of the list.  When there is nothing older,
 * #MatrixTimeline:can-paginate-backwards becomes %FALSE and the call
 * completes successfully without changes.  A limited sync that resets
 * the timeline while a page is in flight makes the page stale: it is
 * dropped and the call completes successfully without changes, and the
 * next call pages back from the gap.
 */
void
matrix_timeline_paginate_backwards_async(
	MatrixTimeline     *self,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *room = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *limit_str = NULL;
	PaginateData *pd;
	MatrixClient *client;

	g_return_if_fail(MATRIX_IS_TIMELINE(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_timeline_paginate_backwards_async);
	limit = CLAMP(limit, 1u, (guint)MATRIX_TIMELINE_MAX_PAGINATION_LIMIT);

	if (self->paginating)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "A back-pagination is already running");
		return;
	}

	/* The store first, as long as it is contiguous with what we show:
	 * read on the store's thread, applied here. */
	if (self->store_state == STORE_READING)
	{
		MatrixStore *store = timeline_store(self);
		StoreRead *read;

		if (store == NULL)
		{
			self->store_state = STORE_CONTIGUOUS;
			g_task_return_boolean(task, TRUE);
			return;
		}
		read = g_new0(StoreRead, 1);
		read->room_id = g_strdup(self->room_id);
		read->before = self->store_before;
		read->limit = limit;
		self->paginating = TRUE;
		matrix_store_run_async_internal(store, read_stored_on_thread, read, store_read_free,
		                                (GDestroyNotify)matrix_stored_timeline_free_internal, cancellable,
		                                on_store_read, g_steal_pointer(&task));
		return;
	}
	if (self->prev_batch == NULL)
	{
		g_task_return_boolean(task, TRUE);
		return;
	}
	client = self->room != NULL ? matrix_room_get_client_internal(self->room) : NULL;
	if (client == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "The room's client is gone");
		return;
	}

	pd = g_new0(PaginateData, 1);
	pd->from = g_strdup(self->prev_batch);
	pd->limit = limit;
	pd->generation = self->generation;
	g_task_set_task_data(task, pd, paginate_data_free);

	room = matrix_http_escape_path_segment(self->room_id);
	path = g_strdup_printf("/_matrix/client/v3/rooms/%s/messages", room);
	limit_str = g_strdup_printf("%u", limit);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"dir", (gpointer)"b");
	g_hash_table_insert(query, (gpointer)"from", pd->from);
	g_hash_table_insert(query, (gpointer)"limit", limit_str);
	g_hash_table_insert(query, (gpointer)"filter", (gpointer)"{\"lazy_load_members\":true}");
	self->paginating = TRUE;
	matrix_http_request_async(matrix_client_get_http(client), "GET", path, query, NULL, MATRIX_HTTP_FLAG_NONE,
	                          cancellable, on_messages, g_steal_pointer(&task));
}

/**
 * matrix_timeline_paginate_backwards_finish:
 * @self: a #MatrixTimeline
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_timeline_paginate_backwards_async().
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_timeline_paginate_backwards_finish(
	MatrixTimeline *self,
	GAsyncResult   *result,
	GError        **error
){
	g_return_val_if_fail(MATRIX_IS_TIMELINE(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}
