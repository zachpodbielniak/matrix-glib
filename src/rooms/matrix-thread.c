/* matrix-thread.c - threads, relations and event context
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Threads ("Threading", client-server spec v1.17)
 *   A thread is a root event plus every event whose m.relates_to has
 *   rel_type m.thread and event_id = the root.  Each room keeps one
 *   MatrixThread per root it has seen, created when a reply arrives (live
 *   or from history) or when a root arrives with a bundled thread summary
 *   (unsigned.m.relations.m.thread: latest_event, count,
 *   current_user_participated).  A MatrixThread is a GListModel of the
 *   replies loaded so far, oldest first; matrix_thread_paginate_async()
 *   loads older ones with /relations/{root}/m.thread.  Replies are also
 *   items of the room's main timeline (unchanged behaviour); a client
 *   that shows threads separately filters them out by their relation.
 *   The relation is in the clear part of an encrypted event, so encrypted
 *   replies are filed before they are decrypted.
 *
 * Lists and lookups
 *   GET /rooms/{roomId}/threads lists thread roots (all or
 *   participated), /relations/{eventId}[/{relType}[/{eventType}]] pages
 *   through the children of an event (recurse for nested relations),
 *   /context/{eventId} returns an event with its surroundings for
 *   jumping to it.  Events fetched this way are handed to the encryptor
 *   for decryption like back-paginated ones.
 *
 * Untrusted input
 *   Responses are bounded (chunk sizes, tokens), event ids validated;
 *   a malformed event is skipped, never half-parsed.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "http/matrix-http-private.h"
#include "sync/matrix-sync-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_CHUNK    (1000)

/**
 * matrix_thread_include_get_type:
 *
 * Registers #MatrixThreadInclude.
 *
 * Returns: the #GType of #MatrixThreadInclude
 */
GType
matrix_thread_include_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_THREAD_INCLUDE_ALL, "MATRIX_THREAD_INCLUDE_ALL", "all" },
		{ MATRIX_THREAD_INCLUDE_PARTICIPATED, "MATRIX_THREAD_INCLUDE_PARTICIPATED", "participated" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixThreadInclude"), values));
	return (GType)type_id;
}

/* ── MatrixThread ────────────────────────────────────────────────────── */

struct _MatrixThread
{
	GObject      parent_instance;

	MatrixRoom  *room;          /* weak */
	gchar       *root_id;
	MatrixEvent *root;          /* nullable */
	GPtrArray   *replies;       /* MatrixEvent*, oldest first */
	GHashTable  *by_id;         /* event id -> MatrixEvent* (in replies) */
	MatrixEvent *bundled_latest;/* from the server's summary, nullable */
	guint        server_count;
	gboolean     participated;
	gchar       *next_batch;    /* /relations token for older replies */
	gboolean     history_done;  /* /relations said there is no more */
	gboolean     paginating;
};

enum
{
	PROP_0,
	PROP_ROOT_ID,
	PROP_COUNT,
	PROP_LATEST_EVENT,
	PROP_PARTICIPATED,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

static void matrix_thread_list_model_init(GListModelInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixThread, matrix_thread, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(G_TYPE_LIST_MODEL, matrix_thread_list_model_init))

static GType
matrix_thread_get_item_type(
	GListModel *model
){
	return MATRIX_TYPE_EVENT;
}

static guint
matrix_thread_get_n_items(
	GListModel *model
){
	return MATRIX_THREAD(model)->replies->len;
}

static gpointer
matrix_thread_get_item(
	GListModel *model,
	guint       position
){
	MatrixThread *self;

	self = MATRIX_THREAD(model);
	if (position >= self->replies->len)
		return NULL;
	return g_object_ref(g_ptr_array_index(self->replies, position));
}

static void
matrix_thread_list_model_init(
	GListModelInterface *iface
){
	iface->get_item_type = matrix_thread_get_item_type;
	iface->get_n_items = matrix_thread_get_n_items;
	iface->get_item = matrix_thread_get_item;
}

static void
matrix_thread_dispose(
	GObject *object
){
	MatrixThread *self;

	self = MATRIX_THREAD(object);
	if (self->room != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->room), (gpointer *)&self->room);
		self->room = NULL;
	}
	G_OBJECT_CLASS(matrix_thread_parent_class)->dispose(object);
}

static void
matrix_thread_finalize(
	GObject *object
){
	MatrixThread *self;

	self = MATRIX_THREAD(object);
	g_free(self->root_id);
	g_clear_object(&self->root);
	g_ptr_array_unref(self->replies);
	g_hash_table_unref(self->by_id);
	g_clear_object(&self->bundled_latest);
	g_free(self->next_batch);
	G_OBJECT_CLASS(matrix_thread_parent_class)->finalize(object);
}

static void
matrix_thread_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixThread *self;

	self = MATRIX_THREAD(object);
	switch (prop_id)
	{
	case PROP_ROOT_ID:
		g_value_set_string(value, self->root_id);
		break;
	case PROP_COUNT:
		g_value_set_uint(value, matrix_thread_get_count(self));
		break;
	case PROP_LATEST_EVENT:
		g_value_set_object(value, matrix_thread_get_latest_event(self));
		break;
	case PROP_PARTICIPATED:
		g_value_set_boolean(value, self->participated);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_thread_class_init(
	MatrixThreadClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_thread_dispose;
	object_class->finalize = matrix_thread_finalize;
	object_class->get_property = matrix_thread_get_property;

	/**
	 * MatrixThread:root-id:
	 *
	 * The thread root's event id.
	 */
	properties[PROP_ROOT_ID] = g_param_spec_string("root-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixThread:count:
	 *
	 * The number of replies (see matrix_thread_get_count()).
	 */
	properties[PROP_COUNT] = g_param_spec_uint("count", NULL, NULL, 0, G_MAXUINT, 0,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixThread:latest-event:
	 *
	 * The newest reply known, or %NULL.
	 */
	properties[PROP_LATEST_EVENT] = g_param_spec_object("latest-event", NULL, NULL, MATRIX_TYPE_EVENT,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixThread:participated:
	 *
	 * Whether the user started or replied to the thread.
	 */
	properties[PROP_PARTICIPATED] = g_param_spec_boolean("participated", NULL, NULL, FALSE,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_thread_init(
	MatrixThread *self
){
	self->replies = g_ptr_array_new_with_free_func(g_object_unref);
	self->by_id = g_hash_table_new(g_str_hash, g_str_equal);
}

/* Lets the E2EE layer decrypt @event (not live: no verification flows). */
static void
process_crypto(
	MatrixRoom  *room,
	MatrixEvent *event
){
	MatrixClient *client;
	MatrixEncryptor *encryptor;

	client = room != NULL ? matrix_room_get_client_internal(room) : NULL;
	encryptor = client != NULL ? matrix_client_get_encryptor(client) : NULL;
	if (encryptor != NULL)
		matrix_encryptor_process_event(encryptor, room, event, FALSE);
}

/* The thread root of @event, or NULL. */
static const gchar *
thread_root_of(
	MatrixEvent *event
){
	MatrixRelation *relation;

	relation = matrix_event_get_relation(event);
	if (relation == NULL || matrix_relation_get_relation_type(relation) != MATRIX_RELATION_TYPE_THREAD)
		return NULL;
	return matrix_relation_get_event_id(relation);
}

/* Whether @user_id is the room's own user. */
static gboolean
is_own(
	MatrixThread *self,
	const gchar  *user_id
){
	return self->room != NULL && user_id != NULL &&
	       g_strcmp0(matrix_room_get_own_user_id_internal(self->room), user_id) == 0;
}

static void
set_participated(
	MatrixThread *self,
	gboolean      participated
){
	if (!participated || self->participated)
		return;
	self->participated = TRUE;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_PARTICIPATED]);
}

/*
 * add_reply:
 * Inserts @event in timestamp order (oldest first; equal stamps keep
 * arrival order for live events).  Duplicates are ignored.
 */
static void
add_reply(
	MatrixThread *self,
	MatrixEvent  *event,
	gboolean      live
){
	const gchar *event_id;
	guint position;

	event_id = matrix_event_get_event_id(event);
	if (event_id == NULL || g_hash_table_contains(self->by_id, event_id))
		return;
	position = self->replies->len;
	if (!live)
		while (position > 0 && matrix_event_get_origin_server_ts(g_ptr_array_index(self->replies, position - 1)) >
		                       matrix_event_get_origin_server_ts(event))
			position--;

	/*
	 * Full: the cap keeps the newest replies.  It used to refuse
	 * whatever arrived once 10000 were loaded, so a busy thread stopped
	 * showing new replies for good (VENTURE #817).  A reply older than
	 * everything kept (a back-paginated page) is the one that goes;
	 * otherwise the oldest kept reply makes room.
	 */
	if (self->replies->len >= MATRIX_THREAD_MAX_REPLIES)
	{
		MatrixEvent *oldest;

		if (position == 0)
			return;
		oldest = g_ptr_array_index(self->replies, 0);
		g_hash_table_remove(self->by_id, matrix_event_get_event_id(oldest));
		g_ptr_array_remove_index(self->replies, 0);
		g_list_model_items_changed(G_LIST_MODEL(self), 0, 1, 0);
		position--;
	}
	g_ptr_array_insert(self->replies, (gint)position, g_object_ref(event));
	g_hash_table_insert(self->by_id, (gpointer)event_id, event);
	set_participated(self, is_own(self, matrix_event_get_sender(event)));
	g_list_model_items_changed(G_LIST_MODEL(self), position, 0, 1);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_COUNT]);
	if (position == self->replies->len - 1)
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_LATEST_EVENT]);
}

/* Takes the server's summary (unsigned.m.relations.m.thread). */
static void
apply_summary(
	MatrixThread *self,
	JsonObject   *summary
){
	JsonNode *latest;
	gint64 count;

	if (summary == NULL)
		return;
	if (matrix_json_object_get_int(summary, "count", &count) && count >= 0)
	{
		self->server_count = (guint)MIN(count, (gint64)G_MAXUINT);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_COUNT]);
	}
	set_participated(self, matrix_json_get_bool(summary, "current_user_participated", FALSE));
	latest = json_object_get_member(summary, "latest_event");
	if (latest != NULL && JSON_NODE_HOLDS_OBJECT(latest) && self->room != NULL)
	{
		g_autoptr(MatrixEvent) event = NULL;

		event = matrix_event_new_from_json(latest, matrix_room_get_room_id(self->room), NULL);
		if (event != NULL && g_strcmp0(thread_root_of(event), self->root_id) == 0)
		{
			process_crypto(self->room, event);
			g_clear_object(&self->bundled_latest);
			self->bundled_latest = g_steal_pointer(&event);
			g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_LATEST_EVENT]);
		}
	}
}

static void
set_root(
	MatrixThread *self,
	MatrixEvent  *root
){
	if (self->root == NULL)
		self->root = g_object_ref(root);
	set_participated(self, is_own(self, matrix_event_get_sender(root)));
}

/* The time of the newest thing known in @thread: its latest reply or root. */
static gint64
thread_activity(
	MatrixThread *thread
){
	MatrixEvent *latest;

	latest = matrix_thread_get_latest_event(thread);
	if (latest == NULL)
		latest = thread->root;
	return latest != NULL ? matrix_event_get_origin_server_ts(latest) : G_MININT64;
}

/*
 * evict_quietest_thread:
 * The thread table is full: drop the thread whose newest activity is
 * oldest, so a new thread can be filed.  The table used to refuse every
 * new thread once full, for the life of the room (VENTURE #817).  A
 * caller holding the evicted #MatrixThread keeps a working object; the
 * room just stops filing into it.
 */
static void
evict_quietest_thread(
	MatrixRoom *room
){
	GListStore *store;
	MatrixThread *victim;
	guint victim_position;
	gint64 victim_activity;
	guint n;
	guint i;

	store = matrix_room_get_thread_store_internal(room);
	n = g_list_model_get_n_items(G_LIST_MODEL(store));
	victim = NULL;
	victim_position = 0;
	victim_activity = G_MAXINT64;
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixThread) thread = NULL;
		gint64 activity;

		thread = g_list_model_get_item(G_LIST_MODEL(store), i);
		activity = thread_activity(thread);
		if (victim == NULL || activity < victim_activity)
		{
			victim = thread;
			victim_position = i;
			victim_activity = activity;
		}
	}
	if (victim == NULL)
		return;
	g_object_ref(victim);
	g_list_store_remove(store, victim_position);
	g_hash_table_remove(matrix_room_get_thread_table_internal(room), victim->root_id);
	g_object_unref(victim);
}

/* The room's thread for @root_id, created on first use. */
static MatrixThread *
ensure_thread(
	MatrixRoom  *room,
	const gchar *root_id
){
	GHashTable *threads;
	MatrixThread *self;

	threads = matrix_room_get_thread_table_internal(room);
	self = g_hash_table_lookup(threads, root_id);
	if (self != NULL)
		return self;
	if (g_hash_table_size(threads) >= MATRIX_THREAD_MAX_REPLIES)
		evict_quietest_thread(room);
	self = g_object_new(MATRIX_TYPE_THREAD, NULL);
	self->room = room;
	g_object_add_weak_pointer(G_OBJECT(room), (gpointer *)&self->room);
	self->root_id = g_strdup(root_id);
	g_hash_table_insert(threads, g_strdup(root_id), self);
	g_list_store_append(matrix_room_get_thread_store_internal(room), self);
	return self;
}

/* The bundled thread summary of @event, or NULL. */
static JsonObject *
bundled_summary(
	MatrixEvent *event
){
	return matrix_json_get_object(matrix_json_get_object(matrix_event_get_unsigned(event), "m.relations"),
	                              "m.thread");
}

void
matrix_room_note_thread_event_internal(
	MatrixRoom  *self,
	MatrixEvent *event,
	gboolean     live
){
	const gchar *root_id;
	JsonObject *summary;
	MatrixThread *thread;

	/* A reply: filed under its root. */
	root_id = thread_root_of(event);
	if (root_id != NULL && matrix_id_is_valid_event_id(root_id))
	{
		thread = ensure_thread(self, root_id);
		if (thread != NULL)
			add_reply(thread, event, live);
		return;
	}

	/* A root: with a summary it is a thread; if we already know the
	 * thread, attach the root event. */
	summary = bundled_summary(event);
	thread = matrix_event_get_event_id(event) != NULL
		? g_hash_table_lookup(matrix_room_get_thread_table_internal(self), matrix_event_get_event_id(event)) : NULL;
	if (thread == NULL && summary != NULL)
		thread = ensure_thread(self, matrix_event_get_event_id(event));
	if (thread == NULL)
		return;
	set_root(thread, event);
	apply_summary(thread, summary);
}

const gchar *
matrix_room_thread_latest_internal(
	MatrixRoom  *self,
	const gchar *root_id
){
	MatrixThread *thread;
	MatrixEvent *latest;

	thread = g_hash_table_lookup(matrix_room_get_thread_table_internal(self), root_id);
	latest = thread != NULL ? matrix_thread_get_latest_event(thread) : NULL;
	return latest != NULL && matrix_event_get_event_id(latest) != NULL ? matrix_event_get_event_id(latest) : root_id;
}

/**
 * matrix_thread_get_root_id:
 * @self: a #MatrixThread
 *
 * Returns: the root event id
 */
const gchar *
matrix_thread_get_root_id(
	MatrixThread *self
){
	g_return_val_if_fail(MATRIX_IS_THREAD(self), NULL);
	return self->root_id;
}

/**
 * matrix_thread_get_room:
 * @self: a #MatrixThread
 *
 * Returns: (transfer none) (nullable): the room, or %NULL once it is gone
 */
MatrixRoom *
matrix_thread_get_room(
	MatrixThread *self
){
	g_return_val_if_fail(MATRIX_IS_THREAD(self), NULL);
	return self->room;
}

/**
 * matrix_thread_get_root_event:
 * @self: a #MatrixThread
 *
 * Returns: (transfer none) (nullable): the root event, when loaded
 */
MatrixEvent *
matrix_thread_get_root_event(
	MatrixThread *self
){
	g_return_val_if_fail(MATRIX_IS_THREAD(self), NULL);
	return self->root;
}

/**
 * matrix_thread_get_latest_event:
 * @self: a #MatrixThread
 *
 * Returns: (transfer none) (nullable): the newest reply: the newest
 *   loaded one, or the server summary's `latest_event` when that is
 *   newer
 */
MatrixEvent *
matrix_thread_get_latest_event(
	MatrixThread *self
){
	MatrixEvent *loaded;

	g_return_val_if_fail(MATRIX_IS_THREAD(self), NULL);
	loaded = self->replies->len > 0 ? g_ptr_array_index(self->replies, self->replies->len - 1) : NULL;
	if (loaded == NULL)
		return self->bundled_latest;
	if (self->bundled_latest != NULL &&
	    matrix_event_get_origin_server_ts(self->bundled_latest) > matrix_event_get_origin_server_ts(loaded))
		return self->bundled_latest;
	return loaded;
}

/**
 * matrix_thread_get_count:
 * @self: a #MatrixThread
 *
 * Returns: the number of replies: the server's count, or the loaded
 *   replies when more are loaded than it reported
 */
guint
matrix_thread_get_count(
	MatrixThread *self
){
	g_return_val_if_fail(MATRIX_IS_THREAD(self), 0);
	return MAX(self->server_count, self->replies->len);
}

/**
 * matrix_thread_get_participated:
 * @self: a #MatrixThread
 *
 * Returns: whether the user started or replied to the thread
 */
gboolean
matrix_thread_get_participated(
	MatrixThread *self
){
	g_return_val_if_fail(MATRIX_IS_THREAD(self), FALSE);
	return self->participated;
}

/**
 * matrix_thread_get_unread_counts:
 * @self: a #MatrixThread
 * @notifications: (out) (optional): notifying unread replies
 * @highlights: (out) (optional): highlighting unread replies
 *
 * The thread's unread counts: computed locally with the push rules in
 * an encrypted room (see matrix_room_compute_unread_counts()), the
 * server's `unread_thread_notifications` otherwise.
 */
void
matrix_thread_get_unread_counts(
	MatrixThread *self,
	guint        *notifications,
	guint        *highlights
){
	g_return_if_fail(MATRIX_IS_THREAD(self));
	if (notifications != NULL)
		*notifications = 0;
	if (highlights != NULL)
		*highlights = 0;
	if (self->room == NULL)
		return;
	if (matrix_room_is_encrypted(self->room))
		matrix_room_compute_unread_counts(self->room, self->root_id, notifications, highlights);
	else
		matrix_room_get_thread_notification_counts(self->room, self->root_id, notifications, highlights);
}

/**
 * matrix_thread_can_paginate:
 * @self: a #MatrixThread
 *
 * Returns: whether older replies may exist on the server
 */
gboolean
matrix_thread_can_paginate(
	MatrixThread *self
){
	g_return_val_if_fail(MATRIX_IS_THREAD(self), FALSE);
	return !self->history_done;
}

static void
on_thread_page(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(GListModel) events = NULL;
	g_autofree gchar *next = NULL;
	MatrixThread *self;
	GError *error;
	guint i;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	self->paginating = FALSE;
	error = NULL;
	events = matrix_room_get_relations_finish(MATRIX_ROOM(source), result, &next, &error);
	if (events == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	for (i = 0; i < g_list_model_get_n_items(events); i++)
	{
		g_autoptr(MatrixEvent) event = NULL;

		event = g_list_model_get_item(events, i);
		if (g_strcmp0(thread_root_of(event), self->root_id) == 0)
			add_reply(self, event, FALSE);
	}
	g_free(self->next_batch);
	self->next_batch = g_steal_pointer(&next);
	self->history_done = self->next_batch == NULL;
	g_task_return_boolean(task, TRUE);
}

/**
 * matrix_thread_paginate_async:
 * @self: a #MatrixThread
 * @limit: replies per page (0 for the server default)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Loads older replies with
 * `GET /rooms/{roomId}/relations/{root}/m.thread?dir=b`.
 */
void
matrix_thread_paginate_async(
	MatrixThread       *self,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_THREAD(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_thread_paginate_async);
	if (self->room == NULL || self->paginating || self->history_done)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        self->paginating ? "A page is already loading" : "No more replies to load");
		g_object_unref(task);
		return;
	}
	self->paginating = TRUE;
	matrix_room_get_relations_async(self->room, self->root_id, "m.thread", NULL, self->next_batch, limit, FALSE,
	                                cancellable, on_thread_page, task);
}

/**
 * matrix_thread_paginate_finish:
 * @self: a #MatrixThread
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when a page was loaded
 */
gboolean
matrix_thread_paginate_finish(
	MatrixThread *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_THREAD(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Room API ────────────────────────────────────────────────────────── */

/**
 * matrix_room_get_thread:
 * @self: a #MatrixRoom
 * @root_id: the thread root's event id
 *
 * The thread rooted at @root_id; it is created (empty) if no reply has
 * been seen yet, so a UI can open it and paginate.
 *
 * Returns: (transfer none) (nullable): the thread, or %NULL for an
 *   invalid event id
 */
MatrixThread *
matrix_room_get_thread(
	MatrixRoom  *self,
	const gchar *root_id
){
	MatrixThread *thread;
	MatrixEvent *root;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(root_id != NULL, NULL);
	if (!matrix_id_is_valid_event_id(root_id))
		return NULL;
	thread = ensure_thread(self, root_id);
	if (thread != NULL && thread->root == NULL)
	{
		root = matrix_timeline_lookup_event(matrix_room_get_timeline(self), root_id);
		if (root != NULL)
			set_root(thread, root);
	}
	return thread;
}

/**
 * matrix_room_get_threads:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer none): a #GListModel of the #MatrixThread s seen so
 *   far, in discovery order
 */
GListModel *
matrix_room_get_threads(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return G_LIST_MODEL(matrix_room_get_thread_store_internal(self));
}

/**
 * matrix_room_get_thread_notification_counts:
 * @self: a #MatrixRoom
 * @thread_id: a thread root id
 * @notifications: (out) (optional): the server's notification count
 * @highlights: (out) (optional): the server's highlight count
 *
 * The server's per-thread counts (`unread_thread_notifications`; sync
 * v2 asks for them in its filter).  Zero when unknown.
 */
void
matrix_room_get_thread_notification_counts(
	MatrixRoom  *self,
	const gchar *thread_id,
	guint       *notifications,
	guint       *highlights
){
	guint *counts;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(thread_id != NULL);
	counts = g_hash_table_lookup(matrix_room_get_thread_counts_internal(self), thread_id);
	if (notifications != NULL)
		*notifications = counts != NULL ? counts[0] : 0;
	if (highlights != NULL)
		*highlights = counts != NULL ? counts[1] : 0;
}

/* Response node from a room task. */
static JsonNode *
room_finish_node(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
on_room_request(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *root;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

/* GET @path as the room's client, completing a room task tagged @tag. */
static void
room_get(
	MatrixRoom         *self,
	gpointer            tag,
	const gchar        *path,
	GHashTable         *query,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixClient *client;
	GTask *task;

	client = matrix_room_get_client_internal(self);
	if (client == NULL)
	{
		g_task_report_new_error(self, callback, user_data, tag, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "The room's client is gone");
		return;
	}
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, tag);
	matrix_http_request_async(matrix_client_get_http(client), "GET", path, query, NULL, MATRIX_HTTP_FLAG_NONE,
	                          cancellable, on_room_request, task);
}

/* Parses an array of events of this room (decrypting via the encryptor);
 * @reverse: the array is newest-first and the model should be
 * oldest-first. */
static void
append_events(
	MatrixRoom *self,
	GListStore *store,
	JsonArray  *chunk,
	gboolean    reverse
){
	guint n;
	guint i;

	n = chunk != NULL ? MIN(json_array_get_length(chunk), (guint)MAX_CHUNK) : 0;
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixEvent) event = NULL;
		JsonNode *element;

		element = json_array_get_element(chunk, reverse ? n - 1 - i : i);
		event = matrix_event_new_from_json(element, matrix_room_get_room_id(self), NULL);
		if (event == NULL)
			continue;
		process_crypto(self, event);
		g_list_store_append(store, event);
	}
}

/* A bounded pagination token from @object, or NULL. */
static gchar *
dup_token(
	JsonObject  *object,
	const gchar *member
){
	const gchar *token;

	token = matrix_json_object_get_string(object, member);
	return matrix_sync_token_is_valid_internal(token) ? g_strdup(token) : NULL;
}

static gchar *
room_path(
	MatrixRoom  *self,
	const gchar *prefix,
	const gchar *suffix
){
	g_autofree gchar *escaped = NULL;

	escaped = matrix_http_escape_path_segment(matrix_room_get_room_id(self));
	return g_strconcat(prefix, escaped, suffix, NULL);
}

/**
 * matrix_room_list_threads_async:
 * @self: a #MatrixRoom
 * @include: all threads or only participated ones
 * @from: (nullable): `next_batch` of the previous page
 * @limit: the page size (0 for the server default)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Lists the room's threads, newest activity first, with
 * `GET /_matrix/client/v1/rooms/{roomId}/threads`.
 */
void
matrix_room_list_threads_async(
	MatrixRoom         *self,
	MatrixThreadInclude include,
	const gchar        *from,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *limit_str = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	path = room_path(self, "/_matrix/client/v1/rooms/", "/threads");
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"include",
	                    (gpointer)(include == MATRIX_THREAD_INCLUDE_PARTICIPATED ? "participated" : "all"));
	if (from != NULL)
		g_hash_table_insert(query, (gpointer)"from", (gpointer)from);
	if (limit > 0)
	{
		limit_str = g_strdup_printf("%u", limit);
		g_hash_table_insert(query, (gpointer)"limit", limit_str);
	}
	room_get(self, matrix_room_list_threads_async, path, query, cancellable, callback, user_data);
}

/**
 * matrix_room_list_threads_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @next_batch: (out) (optional) (nullable) (transfer full): the token of
 *   the next page, or %NULL at the end
 * @error: return location for a #GError
 *
 * The threads are the room's own #MatrixThread objects (see
 * matrix_room_get_thread()), updated with the roots and summaries of
 * the response.
 *
 * Returns: (transfer full) (nullable): a #GListModel of #MatrixThread,
 *   newest activity first
 */
GListModel *
matrix_room_list_threads_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	gchar       **next_batch,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	GListStore *store;
	JsonArray *chunk;
	guint i;

	if (next_batch != NULL)
		*next_batch = NULL;
	root = room_finish_node(self, result, error);
	if (root == NULL)
		return NULL;
	store = g_list_store_new(MATRIX_TYPE_THREAD);
	chunk = matrix_json_get_array(json_node_get_object(root), "chunk");
	for (i = 0; chunk != NULL && i < json_array_get_length(chunk) && i < MAX_CHUNK; i++)
	{
		g_autoptr(MatrixEvent) event = NULL;
		MatrixThread *thread;

		event = matrix_event_new_from_json(json_array_get_element(chunk, i), matrix_room_get_room_id(self), NULL);
		if (event == NULL || matrix_event_get_event_id(event) == NULL)
			continue;
		process_crypto(self, event);
		thread = ensure_thread(self, matrix_event_get_event_id(event));
		if (thread == NULL)
			continue;
		set_root(thread, event);
		apply_summary(thread, bundled_summary(event));
		g_list_store_append(store, thread);
	}
	if (next_batch != NULL)
		*next_batch = dup_token(json_node_get_object(root), "next_batch");
	return G_LIST_MODEL(store);
}

/* A relation type or event type for a path segment: non-empty, bounded,
 * no '/'. */
static gboolean
valid_segment(
	const gchar *text
){
	return text != NULL && *text != '\0' && strlen(text) <= 255 && strchr(text, '/') == NULL &&
	       g_utf8_validate(text, -1, NULL);
}

/**
 * matrix_room_get_relations_async:
 * @self: a #MatrixRoom
 * @event_id: the parent event
 * @rel_type: (nullable): only this relation type (e.g. `m.thread`)
 * @event_type: (nullable): only this event type (needs @rel_type)
 * @from: (nullable): `next_batch` of the previous page
 * @limit: the page size (0 for the server default)
 * @recurse: include relations of relations (`recurse=true`)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Pages backwards through the children of @event_id with
 * `GET /_matrix/client/v1/rooms/{roomId}/relations/{eventId}[/{relType}[/{eventType}]]`.
 */
void
matrix_room_get_relations_async(
	MatrixRoom         *self,
	const gchar        *event_id,
	const gchar        *rel_type,
	const gchar        *event_type,
	const gchar        *from,
	guint               limit,
	gboolean            recurse,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *limit_str = NULL;
	g_autofree gchar *suffix = NULL;
	g_autofree gchar *escaped_event = NULL;
	g_autofree gchar *escaped_rel = NULL;
	g_autofree gchar *escaped_type = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(event_id != NULL);
	if (!matrix_id_is_valid_event_id(event_id) || (rel_type != NULL && !valid_segment(rel_type)) ||
	    (event_type != NULL && (rel_type == NULL || !valid_segment(event_type))))
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_get_relations_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid event id, relation type or event type");
		return;
	}
	escaped_event = matrix_http_escape_path_segment(event_id);
	escaped_rel = rel_type != NULL ? matrix_http_escape_path_segment(rel_type) : NULL;
	escaped_type = event_type != NULL ? matrix_http_escape_path_segment(event_type) : NULL;
	suffix = g_strconcat("/relations/", escaped_event, rel_type != NULL ? "/" : "", escaped_rel,
	                     event_type != NULL ? "/" : "", escaped_type, NULL);
	path = room_path(self, "/_matrix/client/v1/rooms/", suffix);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"dir", (gpointer)"b");
	if (from != NULL)
		g_hash_table_insert(query, (gpointer)"from", (gpointer)from);
	if (limit > 0)
	{
		limit_str = g_strdup_printf("%u", limit);
		g_hash_table_insert(query, (gpointer)"limit", limit_str);
	}
	if (recurse)
		g_hash_table_insert(query, (gpointer)"recurse", (gpointer)"true");
	room_get(self, matrix_room_get_relations_async, path, query, cancellable, callback, user_data);
}

/**
 * matrix_room_get_relations_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @next_batch: (out) (optional) (nullable) (transfer full): the token of
 *   the next (older) page, or %NULL at the end
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): a #GListModel of #MatrixEvent,
 *   oldest first (encrypted ones are being decrypted)
 */
GListModel *
matrix_room_get_relations_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	gchar       **next_batch,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	GListStore *store;

	if (next_batch != NULL)
		*next_batch = NULL;
	root = room_finish_node(self, result, error);
	if (root == NULL)
		return NULL;
	store = g_list_store_new(MATRIX_TYPE_EVENT);
	append_events(self, store, matrix_json_get_array(json_node_get_object(root), "chunk"), TRUE);
	if (next_batch != NULL)
		*next_batch = dup_token(json_node_get_object(root), "next_batch");
	return G_LIST_MODEL(store);
}

/**
 * matrix_room_get_event_context_async:
 * @self: a #MatrixRoom
 * @event_id: the event to jump to
 * @limit: events around it (0 for the server default)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Fetches @event_id with the events before and after it via
 * `GET /rooms/{roomId}/context/{eventId}`, e.g. to jump to a search
 * result, a pinned event or a reply's target.
 */
void
matrix_room_get_event_context_async(
	MatrixRoom         *self,
	const gchar        *event_id,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *suffix = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *limit_str = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(event_id != NULL);
	if (!matrix_id_is_valid_event_id(event_id))
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_get_event_context_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid event id");
		return;
	}
	escaped = matrix_http_escape_path_segment(event_id);
	suffix = g_strconcat("/context/", escaped, NULL);
	path = room_path(self, "/_matrix/client/v3/rooms/", suffix);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (limit > 0)
	{
		limit_str = g_strdup_printf("%u", limit);
		g_hash_table_insert(query, (gpointer)"limit", limit_str);
	}
	room_get(self, matrix_room_get_event_context_async, path, query, cancellable, callback, user_data);
}

/**
 * matrix_room_get_event_context_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @position: (out) (optional): index of the requested event in the model
 * @start: (out) (optional) (nullable) (transfer full): token to page
 *   backwards from the oldest event
 * @end: (out) (optional) (nullable) (transfer full): token to page
 *   forwards from the newest event
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): a #GListModel of #MatrixEvent in
 *   chronological order: the events before, the event, the events after
 *   (%MATRIX_ERROR_PROTOCOL if the response lacks the event)
 */
GListModel *
matrix_room_get_event_context_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	guint        *position,
	gchar       **start,
	gchar       **end,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(GListStore) store = NULL;
	JsonObject *response;
	JsonNode *event_node;

	if (start != NULL)
		*start = NULL;
	if (end != NULL)
		*end = NULL;
	if (position != NULL)
		*position = 0;
	root = room_finish_node(self, result, error);
	if (root == NULL)
		return NULL;
	response = json_node_get_object(root);
	event_node = json_object_get_member(response, "event");
	if (event_node != NULL && JSON_NODE_HOLDS_OBJECT(event_node))
		event = matrix_event_new_from_json(event_node, matrix_room_get_room_id(self), NULL);
	if (event == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Context response has no valid event");
		return NULL;
	}
	process_crypto(self, event);
	store = g_list_store_new(MATRIX_TYPE_EVENT);
	/* events_before is newest first. */
	append_events(self, store, matrix_json_get_array(response, "events_before"), TRUE);
	if (position != NULL)
		*position = g_list_model_get_n_items(G_LIST_MODEL(store));
	g_list_store_append(store, event);
	append_events(self, store, matrix_json_get_array(response, "events_after"), FALSE);
	if (start != NULL)
		*start = dup_token(response, "start");
	if (end != NULL)
		*end = dup_token(response, "end");
	return G_LIST_MODEL(g_steal_pointer(&store));
}

/* ── The full member list ────────────────────────────────────────────── */

/**
 * matrix_room_load_members_async:
 * @self: a #MatrixRoom
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Fetches every current member of the room (joined and invited, not
 * those who left) via `GET /rooms/{roomId}/members`.  With lazy-loaded
 * members a sync only brings the members who spoke recently; @-mention
 * completion, member lists and read receipts want everyone.  Members
 * already known are kept as they are.
 */
void
matrix_room_load_members_async(
	MatrixRoom         *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	path = room_path(self, "/_matrix/client/v3/rooms/", "/members");
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"not_membership", (gpointer)"leave");
	room_get(self, matrix_room_load_members_async, path, query, cancellable, callback, user_data);
}

/**
 * matrix_room_load_members_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: how many members were added (0 when all were known), or -1 on
 *   error
 */
gint
matrix_room_load_members_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GPtrArray) events = NULL;
	JsonArray *chunk;
	guint n;
	guint i;

	root = room_finish_node(self, result, error);
	if (root == NULL)
		return -1;
	chunk = matrix_json_get_array(json_node_get_object(root), "chunk");
	if (chunk == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Members response has no chunk");
		return -1;
	}
	n = MIN(json_array_get_length(chunk), (guint)MATRIX_ROOM_MAX_MEMBERS_LOADED);
	events = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; i < n; i++)
	{
		MatrixEvent *event;

		/* Hostile or malformed entries are skipped, never fatal. */
		event = matrix_event_new_from_json(json_array_get_element(chunk, i), matrix_room_get_room_id(self), NULL);
		if (event != NULL && g_strcmp0(matrix_event_get_event_type(event), "m.room.member") == 0 &&
		    matrix_event_get_state_key(event) != NULL)
			g_ptr_array_add(events, event);
		else if (event != NULL)
			g_object_unref(event);
	}
	return (gint)matrix_room_apply_members_internal(self, events);
}
