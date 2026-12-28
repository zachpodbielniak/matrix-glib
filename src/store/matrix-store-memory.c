/* matrix-store-memory.c - in-memory MatrixStore (tests)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "util/matrix-source.h"

#include <string.h>

/**
 * MatrixStoreMemory:
 *
 * A #MatrixStore held in memory for the life of the object, with the same
 * semantics as #MatrixStoreSql.  For tests and throwaway sessions.
 */
struct _MatrixStoreMemory
{
	GObject     parent_instance;

	GHashTable *values;        /* key -> value */
	GHashTable *account_data;  /* composite key -> content */
	GHashTable *state;         /* room id -> GTree (composite type/state key -> event) */
	GHashTable *timelines;     /* room id -> Timeline */
	GHashTable *tokens;        /* room id -> token */
	GHashTable *pickles;       /* kind -> GTree (id -> pickle) */
	GHashTable *index;         /* composite room/event key -> MatrixIndexedEvent */
};

typedef struct
{
	GTree      *by_position;   /* gint64* -> event JSON */
	GHashTable *by_event_id;   /* event id -> gint64* (borrowed from the tree) */
} Timeline;

static void matrix_store_memory_iface_init(MatrixStoreInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixStoreMemory, matrix_store_memory, G_TYPE_OBJECT,
                              G_IMPLEMENT_INTERFACE(MATRIX_TYPE_STORE, matrix_store_memory_iface_init))

/* Length-prefixed composite keys: unambiguous for any string content. */
static gchar *
composite_key(
	const gchar *a,
	const gchar *b
){
	return g_strdup_printf("%" G_GSIZE_FORMAT ":%s%" G_GSIZE_FORMAT ":%s", strlen(a), a, strlen(b), b);
}

static gint
compare_int64(
	gconstpointer a,
	gconstpointer b,
	gpointer      user_data
){
	gint64 x;
	gint64 y;

	x = *(const gint64 *)a;
	y = *(const gint64 *)b;
	return x < y ? -1 : (x > y ? 1 : 0);
}

static gint
compare_strings(
	gconstpointer a,
	gconstpointer b,
	gpointer      user_data
){
	return strcmp((const gchar *)a, (const gchar *)b);
}

/* Splits a composite key into its two length-prefixed parts. */
static void
split_composite(
	const gchar  *key,
	const gchar **a,
	gsize        *a_len,
	const gchar **b,
	gsize        *b_len
){
	gchar *end;

	*a_len = (gsize)g_ascii_strtoull(key, &end, 10);
	*a = end + 1;
	*b_len = (gsize)g_ascii_strtoull(*a + *a_len, &end, 10);
	*b = end + 1;
}

static gint
compare_parts(
	const gchar *x,
	gsize        x_len,
	const gchar *y,
	gsize        y_len
){
	gint cmp;

	cmp = memcmp(x, y, MIN(x_len, y_len));
	if (cmp != 0)
		return cmp;
	return x_len < y_len ? -1 : (x_len > y_len ? 1 : 0);
}

/* Orders (type, state key) composites by type, then state key, as the
 * SQL store's ORDER BY does. */
static gint
compare_composite(
	gconstpointer a,
	gconstpointer b,
	gpointer      user_data
){
	const gchar *a1;
	const gchar *a2;
	const gchar *b1;
	const gchar *b2;
	gsize a1_len;
	gsize a2_len;
	gsize b1_len;
	gsize b2_len;
	gint cmp;

	split_composite(a, &a1, &a1_len, &a2, &a2_len);
	split_composite(b, &b1, &b1_len, &b2, &b2_len);
	cmp = compare_parts(a1, a1_len, b1, b1_len);
	return cmp != 0 ? cmp : compare_parts(a2, a2_len, b2, b2_len);
}

static void
timeline_free(
	gpointer data
){
	Timeline *timeline;

	timeline = (Timeline *)data;
	g_hash_table_unref(timeline->by_event_id);
	g_tree_unref(timeline->by_position);
	g_free(timeline);
}

/* Replaces or removes @key in @table; the value is copied. */
static void
table_put(
	GHashTable  *table,
	gchar       *key,
	const gchar *value
){
	if (value == NULL)
	{
		g_hash_table_remove(table, key);
		g_free(key);
	}
	else
		g_hash_table_replace(table, key, g_strdup(value));
}

static gchar *
memory_get_value(
	MatrixStore *store,
	const gchar *key,
	GError     **error
){
	return g_strdup(g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->values, key));
}

static gboolean
memory_set_value(
	MatrixStore *store,
	const gchar *key,
	const gchar *value,
	GError     **error
){
	table_put(MATRIX_STORE_MEMORY(store)->values, g_strdup(key), value);
	return TRUE;
}

static gchar *
memory_get_account_data(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	GError     **error
){
	g_autofree gchar *key = NULL;

	key = composite_key(room_id, type);
	return g_strdup(g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->account_data, key));
}

static gboolean
memory_set_account_data(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	const gchar *content,
	GError     **error
){
	table_put(MATRIX_STORE_MEMORY(store)->account_data, composite_key(room_id, type), content);
	return TRUE;
}

static gchar *
memory_get_state_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	const gchar *state_key,
	GError     **error
){
	g_autofree gchar *key = NULL;
	GTree *room;

	room = g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->state, room_id);
	if (room == NULL)
		return NULL;
	key = composite_key(type, state_key);
	return g_strdup(g_tree_lookup(room, key));
}

static gboolean
memory_set_state_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	const gchar *state_key,
	const gchar *event,
	GError     **error
){
	MatrixStoreMemory *self;
	GTree *room;
	gchar *key;

	self = MATRIX_STORE_MEMORY(store);
	room = g_hash_table_lookup(self->state, room_id);
	if (room == NULL)
	{
		if (event == NULL)
			return TRUE;
		room = g_tree_new_full(compare_composite, NULL, g_free, g_free);
		g_hash_table_insert(self->state, g_strdup(room_id), room);
	}
	key = composite_key(type, state_key);
	if (event == NULL)
	{
		g_tree_remove(room, key);
		g_free(key);
	}
	else
		g_tree_replace(room, key, g_strdup(event));
	return TRUE;
}

typedef struct
{
	const gchar *prefix;
	GPtrArray   *out;
} StateCollect;

static gboolean
collect_state(
	gpointer key,
	gpointer value,
	gpointer user_data
){
	StateCollect *collect;

	collect = (StateCollect *)user_data;
	if (collect->prefix == NULL || g_str_has_prefix(key, collect->prefix))
		g_ptr_array_add(collect->out, g_strdup(value));
	return FALSE;
}

static gchar **
memory_get_state_events(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	GError     **error
){
	g_autofree gchar *prefix = NULL;
	StateCollect collect;
	GTree *room;

	collect.out = g_ptr_array_new();
	room = g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->state, room_id);
	if (room != NULL)
	{
		/* The composite key starts with the length-prefixed type. */
		if (type != NULL)
			prefix = g_strdup_printf("%" G_GSIZE_FORMAT ":%s", strlen(type), type);
		collect.prefix = prefix;
		g_tree_foreach(room, collect_state, &collect);
	}
	g_ptr_array_add(collect.out, NULL);
	return (gchar **)g_ptr_array_free(collect.out, FALSE);
}

static gboolean
memory_add_timeline_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *event_id,
	const gchar *event,
	gboolean     prepend,
	gint64      *position,
	GError     **error
){
	MatrixStoreMemory *self;
	Timeline *timeline;
	gint64 *existing;
	gint64 *key;
	gint64 where;

	if (position == NULL)
		position = &where;

	self = MATRIX_STORE_MEMORY(store);
	timeline = g_hash_table_lookup(self->timelines, room_id);
	if (timeline == NULL)
	{
		timeline = g_new0(Timeline, 1);
		timeline->by_position = g_tree_new_full(compare_int64, NULL, g_free, g_free);
		timeline->by_event_id = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
		g_hash_table_insert(self->timelines, g_strdup(room_id), timeline);
	}

	/* A known event keeps its place; only its JSON changes. */
	existing = g_hash_table_lookup(timeline->by_event_id, event_id);
	if (existing != NULL)
	{
		gint64 *tree_key;

		*position = *existing;
		tree_key = g_memdup2(existing, sizeof(gint64));
		g_tree_replace(timeline->by_position, tree_key, g_strdup(event));
		g_hash_table_replace(timeline->by_event_id, g_strdup(event_id), tree_key);
		return TRUE;
	}

	key = g_new(gint64, 1);
	if (g_tree_nnodes(timeline->by_position) == 0)
		*key = 0;
	else if (prepend)
		*key = *(gint64 *)g_tree_node_key(g_tree_node_first(timeline->by_position)) - 1;
	else
		*key = *(gint64 *)g_tree_node_key(g_tree_node_last(timeline->by_position)) + 1;
	*position = *key;
	g_tree_insert(timeline->by_position, key, g_strdup(event));
	g_hash_table_replace(timeline->by_event_id, g_strdup(event_id), key);
	return TRUE;
}

static gboolean
memory_remove_timeline_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
){
	Timeline *timeline = g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->timelines, room_id);
	gint64 *key = timeline != NULL ? g_hash_table_lookup(timeline->by_event_id, event_id) : NULL;

	(void)error;
	if (key == NULL)
		return TRUE;
	/* the key belongs to the tree: out of the table first */
	g_hash_table_remove(timeline->by_event_id, event_id);
	g_tree_remove(timeline->by_position, key);
	return TRUE;
}

static gchar **
memory_get_timeline(
	MatrixStore *store,
	const gchar *room_id,
	gint64       before,
	guint        limit,
	gint64      *oldest_position,
	GError     **error
){
	GPtrArray *out;
	Timeline *timeline;
	GTreeNode *node;
	guint i;

	out = g_ptr_array_new();
	*oldest_position = before;
	timeline = g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->timelines, room_id);
	if (timeline != NULL && limit > 0)
	{
		/* Walk backwards from the last node before @before. */
		node = g_tree_lower_bound(timeline->by_position, &before);
		node = node != NULL ? g_tree_node_previous(node) : g_tree_node_last(timeline->by_position);
		for (i = 0; node != NULL && i < limit; i++, node = g_tree_node_previous(node))
		{
			g_ptr_array_add(out, g_strdup(g_tree_node_value(node)));
			*oldest_position = *(gint64 *)g_tree_node_key(node);
		}
	}

	/* Oldest first. */
	for (i = 0; i < out->len / 2; i++)
	{
		gpointer tmp;

		tmp = out->pdata[i];
		out->pdata[i] = out->pdata[out->len - 1 - i];
		out->pdata[out->len - 1 - i] = tmp;
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

static gchar *
memory_get_pagination_token(
	MatrixStore *store,
	const gchar *room_id,
	GError     **error
){
	return g_strdup(g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->tokens, room_id));
}

static gboolean
memory_set_pagination_token(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *token,
	GError     **error
){
	table_put(MATRIX_STORE_MEMORY(store)->tokens, g_strdup(room_id), token);
	return TRUE;
}

static gchar *
memory_get_pickle(
	MatrixStore *store,
	const gchar *kind,
	const gchar *id,
	GError     **error
){
	GTree *ids;

	ids = g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->pickles, kind);
	return ids != NULL ? g_strdup(g_tree_lookup(ids, id)) : NULL;
}

static gboolean
memory_set_pickle(
	MatrixStore *store,
	const gchar *kind,
	const gchar *id,
	const gchar *pickle,
	GError     **error
){
	MatrixStoreMemory *self;
	GTree *ids;

	self = MATRIX_STORE_MEMORY(store);
	ids = g_hash_table_lookup(self->pickles, kind);
	if (ids == NULL)
	{
		if (pickle == NULL)
			return TRUE;
		ids = g_tree_new_full(compare_strings, NULL, g_free, (GDestroyNotify)matrix_secure_free_string);
		g_hash_table_insert(self->pickles, g_strdup(kind), ids);
	}
	if (pickle == NULL)
		g_tree_remove(ids, id);
	else
		g_tree_replace(ids, g_strdup(id), g_strdup(pickle));
	return TRUE;
}

static gboolean
collect_key(
	gpointer key,
	gpointer value,
	gpointer user_data
){
	g_ptr_array_add((GPtrArray *)user_data, g_strdup(key));
	return FALSE;
}

static gchar **
memory_list_pickle_ids(
	MatrixStore *store,
	const gchar *kind,
	GError     **error
){
	GPtrArray *out;
	GTree *ids;

	out = g_ptr_array_new();
	ids = g_hash_table_lookup(MATRIX_STORE_MEMORY(store)->pickles, kind);
	if (ids != NULL)
		g_tree_foreach(ids, collect_key, out);
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/* ── The event index ─────────────────────────────────────────────────── */

/* A private copy, so a caller changing its row later cannot change ours. */
static MatrixIndexedEvent *
copy_row(
	MatrixIndexedEvent *event
){
	MatrixIndexedEvent *copy;

	copy = matrix_indexed_event_new(matrix_indexed_event_get_room_id(event),
	                                matrix_indexed_event_get_event_id(event),
	                                matrix_indexed_event_get_sender(event),
	                                matrix_indexed_event_get_origin_server_ts(event),
	                                matrix_indexed_event_get_event_type(event));
	matrix_indexed_event_set_msgtype(copy, matrix_indexed_event_get_msgtype(event));
	matrix_indexed_event_set_body(copy, matrix_indexed_event_get_body(event));
	matrix_indexed_event_set_media(copy, matrix_indexed_event_get_url(event), matrix_indexed_event_get_mimetype(event),
	                               matrix_indexed_event_get_filename(event), matrix_indexed_event_get_size(event));
	matrix_indexed_event_set_relations(copy, matrix_indexed_event_get_thread_root(event),
	                                   matrix_indexed_event_get_reply_to(event));
	matrix_indexed_event_set_edited(copy, matrix_indexed_event_get_edited(event));
	matrix_indexed_event_set_encrypted(copy, matrix_indexed_event_get_encrypted(event));
	return copy;
}

static gboolean
memory_index_event(
	MatrixStore        *store,
	MatrixIndexedEvent *event,
	GError            **error
){
	(void)error;
	g_hash_table_replace(MATRIX_STORE_MEMORY(store)->index,
	                     composite_key(matrix_indexed_event_get_room_id(event), matrix_indexed_event_get_event_id(event)),
	                     copy_row(event));
	return TRUE;
}

static gboolean
memory_unindex_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
){
	g_autofree gchar *key = NULL;

	(void)error;
	key = composite_key(room_id, event_id);
	g_hash_table_remove(MATRIX_STORE_MEMORY(store)->index, key);
	return TRUE;
}

static gint
compare_rows(
	gconstpointer a,
	gconstpointer b
){
	return matrix_indexed_event_compare(*(MatrixIndexedEvent * const *)a, *(MatrixIndexedEvent * const *)b);
}

/* A linear scan through matrix_event_query_matches(): the reference
 * semantics the SQL store reproduces. */
static GPtrArray *
memory_query_index(
	MatrixStore      *store,
	MatrixEventQuery *query,
	GError          **error
){
	GHashTableIter iter;
	gpointer value;
	GPtrArray *out;
	guint limit;

	(void)error;
	out = g_ptr_array_new_with_free_func((GDestroyNotify)matrix_indexed_event_unref);
	g_hash_table_iter_init(&iter, MATRIX_STORE_MEMORY(store)->index);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		if (matrix_event_query_matches(query, value))
			g_ptr_array_add(out, copy_row(value));
	g_ptr_array_sort(out, compare_rows);
	if (matrix_event_query_get_newest_first(query))
	{
		guint i;

		for (i = 0; i < out->len / 2; i++)
		{
			gpointer tmp;

			tmp = out->pdata[i];
			out->pdata[i] = out->pdata[out->len - 1 - i];
			out->pdata[out->len - 1 - i] = tmp;
		}
	}
	limit = matrix_event_query_get_limit(query);
	if (out->len > limit)
		g_ptr_array_set_size(out, limit);
	return out;
}

static gboolean
memory_purge_index(
	MatrixStore *store,
	const gchar *room_id,
	gboolean     encrypted_only,
	GError     **error
){
	GHashTableIter iter;
	gpointer value;

	(void)error;
	g_hash_table_iter_init(&iter, MATRIX_STORE_MEMORY(store)->index);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		if (room_id != NULL && g_strcmp0(matrix_indexed_event_get_room_id(value), room_id) != 0)
			continue;
		if (encrypted_only && !matrix_indexed_event_get_encrypted(value))
			continue;
		g_hash_table_iter_remove(&iter);
	}
	return TRUE;
}

static gint64
memory_count_index(
	MatrixStore *store,
	const gchar *room_id,
	GError     **error
){
	GHashTableIter iter;
	gpointer value;
	gint64 n;

	(void)error;
	if (room_id == NULL)
		return g_hash_table_size(MATRIX_STORE_MEMORY(store)->index);
	n = 0;
	g_hash_table_iter_init(&iter, MATRIX_STORE_MEMORY(store)->index);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		if (g_strcmp0(matrix_indexed_event_get_room_id(value), room_id) == 0)
			n++;
	return n;
}

static void
matrix_store_memory_iface_init(
	MatrixStoreInterface *iface
){
	iface->get_value = memory_get_value;
	iface->set_value = memory_set_value;
	iface->get_account_data = memory_get_account_data;
	iface->set_account_data = memory_set_account_data;
	iface->get_state_event = memory_get_state_event;
	iface->set_state_event = memory_set_state_event;
	iface->get_state_events = memory_get_state_events;
	iface->add_timeline_event = memory_add_timeline_event;
	iface->get_timeline = memory_get_timeline;
	iface->get_pagination_token = memory_get_pagination_token;
	iface->set_pagination_token = memory_set_pagination_token;
	iface->get_pickle = memory_get_pickle;
	iface->set_pickle = memory_set_pickle;
	iface->list_pickle_ids = memory_list_pickle_ids;
	iface->index_event = memory_index_event;
	iface->unindex_event = memory_unindex_event;
	iface->query_index = memory_query_index;
	iface->purge_index = memory_purge_index;
	iface->count_index = memory_count_index;
	iface->remove_timeline_event = memory_remove_timeline_event;
}

static void
matrix_store_memory_finalize(
	GObject *object
){
	MatrixStoreMemory *self;

	self = MATRIX_STORE_MEMORY(object);
	matrix_context_release(object);
	g_hash_table_unref(self->values);
	g_hash_table_unref(self->account_data);
	g_hash_table_unref(self->state);
	g_hash_table_unref(self->timelines);
	g_hash_table_unref(self->tokens);
	g_hash_table_unref(self->pickles);
	g_hash_table_unref(self->index);
	G_OBJECT_CLASS(matrix_store_memory_parent_class)->finalize(object);
}

static void
matrix_store_memory_class_init(
	MatrixStoreMemoryClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_store_memory_finalize;
}

static void
matrix_store_memory_init(
	MatrixStoreMemory *self
){
	matrix_context_capture(G_OBJECT(self));
	self->values = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->account_data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->state = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_tree_unref);
	self->timelines = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, timeline_free);
	self->tokens = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->pickles = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_tree_unref);
	self->index = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)matrix_indexed_event_unref);
}

/**
 * matrix_store_memory_new:
 *
 * Creates an empty in-memory store.
 *
 * Returns: (transfer full): a new #MatrixStoreMemory
 */
MatrixStoreMemory *
matrix_store_memory_new(void)
{
	return g_object_new(MATRIX_TYPE_STORE_MEMORY, NULL);
}
