/* matrix-event-types.c - enums and boxed value types used by events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Also hosts the strict JSON accessors the event layer shares: every
 * read of server data goes through a helper that checks the JSON type
 * and returns NULL/FALSE instead of coercing or asserting.
 */

#include "matrix-glib.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

/* ── Enum registration ───────────────────────────────────────────────── */

/**
 * matrix_relation_type_get_type:
 *
 * Registers #MatrixRelationType.
 *
 * Returns: the #GType of #MatrixRelationType
 */
GType
matrix_relation_type_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_RELATION_TYPE_NONE, "MATRIX_RELATION_TYPE_NONE", "none" },
		{ MATRIX_RELATION_TYPE_ANNOTATION, "MATRIX_RELATION_TYPE_ANNOTATION", "annotation" },
		{ MATRIX_RELATION_TYPE_REPLACE, "MATRIX_RELATION_TYPE_REPLACE", "replace" },
		{ MATRIX_RELATION_TYPE_THREAD, "MATRIX_RELATION_TYPE_THREAD", "thread" },
		{ MATRIX_RELATION_TYPE_REFERENCE, "MATRIX_RELATION_TYPE_REFERENCE", "reference" },
		{ MATRIX_RELATION_TYPE_REPLY, "MATRIX_RELATION_TYPE_REPLY", "reply" },
		{ MATRIX_RELATION_TYPE_UNKNOWN, "MATRIX_RELATION_TYPE_UNKNOWN", "unknown" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixRelationType"), values));
	return (GType)type_id;
}

/**
 * matrix_send_state_get_type:
 *
 * Registers #MatrixSendState.
 *
 * Returns: the #GType of #MatrixSendState
 */
GType
matrix_send_state_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_SEND_STATE_NONE, "MATRIX_SEND_STATE_NONE", "none" },
		{ MATRIX_SEND_STATE_QUEUED, "MATRIX_SEND_STATE_QUEUED", "queued" },
		{ MATRIX_SEND_STATE_SENDING, "MATRIX_SEND_STATE_SENDING", "sending" },
		{ MATRIX_SEND_STATE_SENT, "MATRIX_SEND_STATE_SENT", "sent" },
		{ MATRIX_SEND_STATE_FAILED, "MATRIX_SEND_STATE_FAILED", "failed" },
		{ MATRIX_SEND_STATE_CANCELLED, "MATRIX_SEND_STATE_CANCELLED", "cancelled" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixSendState"), values));
	return (GType)type_id;
}

/**
 * matrix_msg_type_get_type:
 *
 * Registers #MatrixMsgType.
 *
 * Returns: the #GType of #MatrixMsgType
 */
GType
matrix_msg_type_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_MSG_TYPE_TEXT, "MATRIX_MSG_TYPE_TEXT", "text" },
		{ MATRIX_MSG_TYPE_NOTICE, "MATRIX_MSG_TYPE_NOTICE", "notice" },
		{ MATRIX_MSG_TYPE_EMOTE, "MATRIX_MSG_TYPE_EMOTE", "emote" },
		{ MATRIX_MSG_TYPE_IMAGE, "MATRIX_MSG_TYPE_IMAGE", "image" },
		{ MATRIX_MSG_TYPE_FILE, "MATRIX_MSG_TYPE_FILE", "file" },
		{ MATRIX_MSG_TYPE_AUDIO, "MATRIX_MSG_TYPE_AUDIO", "audio" },
		{ MATRIX_MSG_TYPE_VIDEO, "MATRIX_MSG_TYPE_VIDEO", "video" },
		{ MATRIX_MSG_TYPE_LOCATION, "MATRIX_MSG_TYPE_LOCATION", "location" },
		{ MATRIX_MSG_TYPE_STICKER, "MATRIX_MSG_TYPE_STICKER", "sticker" },
		{ MATRIX_MSG_TYPE_UNKNOWN, "MATRIX_MSG_TYPE_UNKNOWN", "unknown" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixMsgType"), values));
	return (GType)type_id;
}

/**
 * matrix_msg_type_to_string:
 * @msg_type: a #MatrixMsgType
 *
 * Maps a message kind to its wire `msgtype`.  %MATRIX_MSG_TYPE_STICKER
 * and %MATRIX_MSG_TYPE_UNKNOWN have none.
 *
 * Returns: (nullable): the `msgtype` string, e.g. `m.text`
 */
const gchar *
matrix_msg_type_to_string(
	MatrixMsgType msg_type
){
	switch (msg_type)
	{
	case MATRIX_MSG_TYPE_TEXT:     return "m.text";
	case MATRIX_MSG_TYPE_NOTICE:   return "m.notice";
	case MATRIX_MSG_TYPE_EMOTE:    return "m.emote";
	case MATRIX_MSG_TYPE_IMAGE:    return "m.image";
	case MATRIX_MSG_TYPE_FILE:     return "m.file";
	case MATRIX_MSG_TYPE_AUDIO:    return "m.audio";
	case MATRIX_MSG_TYPE_VIDEO:    return "m.video";
	case MATRIX_MSG_TYPE_LOCATION: return "m.location";
	case MATRIX_MSG_TYPE_STICKER:
	case MATRIX_MSG_TYPE_UNKNOWN:
	default:
		return NULL;
	}
}

/**
 * matrix_receipt_type_get_type:
 *
 * Registers #MatrixReceiptType.
 *
 * Returns: the #GType of #MatrixReceiptType
 */
GType
matrix_receipt_type_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_RECEIPT_TYPE_READ, "MATRIX_RECEIPT_TYPE_READ", "read" },
		{ MATRIX_RECEIPT_TYPE_READ_PRIVATE, "MATRIX_RECEIPT_TYPE_READ_PRIVATE", "read-private" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixReceiptType"), values));
	return (GType)type_id;
}

/* ── Strict JSON accessors ───────────────────────────────────────────── */

/* The member as an object, or NULL if absent or not an object. */
JsonObject *
matrix_json_get_object(
	JsonObject  *object,
	const gchar *member
){
	JsonNode *node;

	if (object == NULL)
		return NULL;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node))
		return NULL;
	return json_node_get_object(node);
}

/* The member as an array, or NULL if absent or not an array. */
JsonArray *
matrix_json_get_array(
	JsonObject  *object,
	const gchar *member
){
	JsonNode *node;

	if (object == NULL)
		return NULL;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_ARRAY(node))
		return NULL;
	return json_node_get_array(node);
}

/* A JSON boolean member; @fallback when absent or of another type. */
gboolean
matrix_json_get_bool(
	JsonObject  *object,
	const gchar *member,
	gboolean     fallback
){
	JsonNode *node;

	if (object == NULL)
		return fallback;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) ||
	    json_node_get_value_type(node) != G_TYPE_BOOLEAN)
		return fallback;
	return json_node_get_boolean(node);
}

/* Serialises an object compactly. */
gchar *
matrix_json_object_to_string(
	JsonObject *object
){
	g_autoptr(JsonNode) node = NULL;

	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, object);
	return json_to_string(node, FALSE);
}

static JsonNode *json_node_deep_copy(JsonNode *node);

/* A copy of @object down to its strings, members in the same order: no
 * node, value or string shared. */
static JsonObject *
json_object_deep_copy(
	JsonObject *object
){
	JsonObject *copy;
	g_autoptr(GList) names = NULL;
	GList *l;

	/* json_object_get_members() is in insertion order (an iterator is
	 * not): the copy keeps the members' order */
	copy = json_object_new();
	names = json_object_get_members(object);
	for (l = names; l != NULL; l = l->next)
		json_object_set_member(copy, l->data, json_node_deep_copy(json_object_get_member(object, l->data)));
	return copy;
}

/*
 * json_node_deep_copy:
 * json_node_copy() only takes references on objects, arrays and values,
 * so a "copy" made with it shares every string with the original, and
 * wiping one (matrix_json_wipe(), as key material is wiped) empties the
 * other.  This one rebuilds the whole tree.
 */
static JsonNode *
json_node_deep_copy(
	JsonNode *node
){
	JsonNode *copy;

	switch (json_node_get_node_type(node))
	{
	case JSON_NODE_OBJECT:
		copy = json_node_new(JSON_NODE_OBJECT);
		json_node_take_object(copy, json_object_deep_copy(json_node_get_object(node)));
		return copy;
	case JSON_NODE_ARRAY:
		{
			JsonArray *array;
			JsonArray *out;
			guint i;
			guint n;

			array = json_node_get_array(node);
			n = json_array_get_length(array);
			out = json_array_sized_new(n);
			for (i = 0; i < n; i++)
				json_array_add_element(out, json_node_deep_copy(json_array_get_element(array, i)));
			copy = json_node_new(JSON_NODE_ARRAY);
			json_node_take_array(copy, out);
			return copy;
		}
	case JSON_NODE_VALUE:
		copy = json_node_new(JSON_NODE_VALUE);
		switch (json_node_get_value_type(node))
		{
		case G_TYPE_STRING:
			json_node_set_string(copy, json_node_get_string(node));
			break;
		case G_TYPE_INT64:
			json_node_set_int(copy, json_node_get_int(node));
			break;
		case G_TYPE_DOUBLE:
			json_node_set_double(copy, json_node_get_double(node));
			break;
		case G_TYPE_BOOLEAN:
			json_node_set_boolean(copy, json_node_get_boolean(node));
			break;
		default:
			/* json-glib holds no other value type */
			json_node_free(copy);
			return json_node_new(JSON_NODE_NULL);
		}
		return copy;
	case JSON_NODE_NULL:
	default:
		return json_node_new(JSON_NODE_NULL);
	}
}

/*
 * matrix_json_object_copy:
 * A deep copy of @object: nothing is shared with it, so wiping either
 * (an attachment's key, a secret) leaves the other intact.
 */
JsonObject *
matrix_json_object_copy(
	JsonObject *object
){
	return json_object_deep_copy(object);
}

/*
 * matrix_json_array_to_id_strv:
 * Collects the string elements of @array that pass @check (e.g.
 * matrix_id_is_valid_user_id), skipping anything else, keeping at most
 * @max entries and dropping duplicates.  Never NULL.
 */
gchar **
matrix_json_array_to_id_strv(
	JsonArray *array,
	gboolean (*check)(const gchar *),
	guint      max
){
	g_autoptr(GPtrArray) out = NULL;
	guint i;
	guint n;

	out = g_ptr_array_new_with_free_func(g_free);
	n = array != NULL ? json_array_get_length(array) : 0;
	for (i = 0; i < n && out->len < max; i++)
	{
		JsonNode *element;
		const gchar *value;
		guint j;
		gboolean dup;

		element = json_array_get_element(array, i);
		if (!JSON_NODE_HOLDS_VALUE(element) || json_node_get_value_type(element) != G_TYPE_STRING)
			continue;
		value = json_node_get_string(element);
		if (check != NULL && !check(value))
			continue;
		dup = FALSE;
		for (j = 0; j < out->len && !dup; j++)
			dup = strcmp(g_ptr_array_index(out, j), value) == 0;
		if (!dup)
			g_ptr_array_add(out, g_strdup(value));
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(g_steal_pointer(&out), FALSE);
}

/* ── MatrixRelation ──────────────────────────────────────────────────── */

struct _MatrixRelation
{
	gint               ref_count;
	MatrixRelationType relation_type;
	gchar             *rel_type;
	gchar             *event_id;
	gchar             *key;
	gchar             *in_reply_to;
	gboolean           is_falling_back;
};

G_DEFINE_BOXED_TYPE(MatrixRelation, matrix_relation, matrix_relation_ref, matrix_relation_unref)

/*
 * matrix_relation_new_from_content:
 * Parses `m.relates_to` of @content.  Returns NULL when there is no
 * usable relation: a malformed relation is treated as no relation (the
 * event itself stays visible), never as a reason to crash.
 */
MatrixRelation *
matrix_relation_new_from_content(
	JsonObject *content
){
	MatrixRelation *self;
	JsonObject *relates_to;
	JsonObject *reply;
	const gchar *rel_type;
	const gchar *event_id;
	const gchar *in_reply_to;
	const gchar *key;

	relates_to = matrix_json_get_object(content, "m.relates_to");
	if (relates_to == NULL)
		return NULL;

	rel_type = matrix_json_object_get_string(relates_to, "rel_type");
	event_id = matrix_json_object_get_string(relates_to, "event_id");
	reply = matrix_json_get_object(relates_to, "m.in_reply_to");
	in_reply_to = matrix_json_object_get_string(reply, "event_id");
	key = matrix_json_object_get_string(relates_to, "key");

	if (in_reply_to != NULL && !matrix_id_is_valid_event_id(in_reply_to))
		in_reply_to = NULL;
	if (rel_type != NULL && (strlen(rel_type) > 255 || !matrix_id_is_valid_event_id(event_id)))
		rel_type = NULL;
	if (rel_type == NULL && in_reply_to == NULL)
		return NULL;
	if (key != NULL && strlen(key) > MATRIX_EVENT_MAX_KEY_LEN)
		key = NULL;

	self = g_new0(MatrixRelation, 1);
	self->ref_count = 1;
	self->in_reply_to = g_strdup(in_reply_to);
	self->is_falling_back = matrix_json_get_bool(relates_to, "is_falling_back", FALSE);
	if (rel_type == NULL)
	{
		self->relation_type = MATRIX_RELATION_TYPE_REPLY;
		return self;
	}
	self->rel_type = g_strdup(rel_type);
	self->event_id = g_strdup(event_id);
	if (strcmp(rel_type, "m.annotation") == 0)
		self->relation_type = MATRIX_RELATION_TYPE_ANNOTATION;
	else if (strcmp(rel_type, "m.replace") == 0)
		self->relation_type = MATRIX_RELATION_TYPE_REPLACE;
	else if (strcmp(rel_type, "m.thread") == 0)
		self->relation_type = MATRIX_RELATION_TYPE_THREAD;
	else if (strcmp(rel_type, "m.reference") == 0)
		self->relation_type = MATRIX_RELATION_TYPE_REFERENCE;
	else
		self->relation_type = MATRIX_RELATION_TYPE_UNKNOWN;
	if (self->relation_type == MATRIX_RELATION_TYPE_ANNOTATION)
		self->key = g_strdup(key);
	return self;
}

/**
 * matrix_relation_ref:
 * @self: a #MatrixRelation
 *
 * Takes a reference.
 *
 * Returns: (transfer full): @self
 */
MatrixRelation *
matrix_relation_ref(
	MatrixRelation *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_relation_unref:
 * @self: (transfer full): a #MatrixRelation
 *
 * Drops a reference; frees the relation when it was the last.
 */
void
matrix_relation_unref(
	MatrixRelation *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->rel_type);
	g_free(self->event_id);
	g_free(self->key);
	g_free(self->in_reply_to);
	g_free(self);
}

/**
 * matrix_relation_get_relation_type:
 * @self: a #MatrixRelation
 *
 * Returns: the relation kind; %MATRIX_RELATION_TYPE_REPLY when the
 *   event only carries `m.in_reply_to`
 */
MatrixRelationType
matrix_relation_get_relation_type(
	MatrixRelation *self
){
	g_return_val_if_fail(self != NULL, MATRIX_RELATION_TYPE_NONE);
	return self->relation_type;
}

/**
 * matrix_relation_get_rel_type:
 * @self: a #MatrixRelation
 *
 * Returns: (nullable): the raw `rel_type`, or %NULL for a plain reply
 */
const gchar *
matrix_relation_get_rel_type(
	MatrixRelation *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->rel_type;
}

/**
 * matrix_relation_get_event_id:
 * @self: a #MatrixRelation
 *
 * Returns: (nullable): the related event (validated), or %NULL for a
 *   plain reply
 */
const gchar *
matrix_relation_get_event_id(
	MatrixRelation *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->event_id;
}

/**
 * matrix_relation_get_key:
 * @self: a #MatrixRelation
 *
 * Returns: (nullable): the annotation key (reaction), or %NULL
 */
const gchar *
matrix_relation_get_key(
	MatrixRelation *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->key;
}

/**
 * matrix_relation_get_in_reply_to:
 * @self: a #MatrixRelation
 *
 * Returns: (nullable): the event this one replies to, or %NULL
 */
const gchar *
matrix_relation_get_in_reply_to(
	MatrixRelation *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->in_reply_to;
}

/**
 * matrix_relation_is_falling_back:
 * @self: a #MatrixRelation
 *
 * In a thread, whether `m.in_reply_to` is only the fallback for clients
 * without thread support (`is_falling_back`).
 *
 * Returns: %TRUE if the reply is a thread fallback
 */
gboolean
matrix_relation_is_falling_back(
	MatrixRelation *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->is_falling_back;
}

/* ── MatrixReactionSummary ───────────────────────────────────────────── */

/* One annotation: which reaction event added which key for whom. */
typedef struct
{
	gchar *event_id;
	gchar *key;
	gchar *sender;
} ReactionEntry;

struct _MatrixReactionSummary
{
	gint       ref_count;
	GPtrArray *entries;  /* of ReactionEntry*, arrival order */
};

G_DEFINE_BOXED_TYPE(MatrixReactionSummary, matrix_reaction_summary,
                    matrix_reaction_summary_ref, matrix_reaction_summary_unref)

static void
reaction_entry_free(
	gpointer data
){
	ReactionEntry *entry;

	entry = (ReactionEntry *)data;
	g_free(entry->event_id);
	g_free(entry->key);
	g_free(entry->sender);
	g_free(entry);
}

/* An empty summary; filled by the timeline. */
MatrixReactionSummary *
matrix_reaction_summary_new(void)
{
	MatrixReactionSummary *self;

	self = g_new0(MatrixReactionSummary, 1);
	self->ref_count = 1;
	self->entries = g_ptr_array_new_with_free_func(reaction_entry_free);
	return self;
}

/*
 * matrix_reaction_summary_add:
 * Records one annotation.  A second annotation with the same key by the
 * same sender, or a reaction event id seen before, is ignored (the spec
 * lets a user annotate with a given key once).
 */
gboolean
matrix_reaction_summary_add(
	MatrixReactionSummary *self,
	const gchar           *reaction_event_id,
	const gchar           *key,
	const gchar           *sender
){
	ReactionEntry *entry;
	guint i;

	for (i = 0; i < self->entries->len; i++)
	{
		ReactionEntry *other;

		other = g_ptr_array_index(self->entries, i);
		if (strcmp(other->event_id, reaction_event_id) == 0 ||
		    (strcmp(other->key, key) == 0 && strcmp(other->sender, sender) == 0))
			return FALSE;
	}
	entry = g_new0(ReactionEntry, 1);
	entry->event_id = g_strdup(reaction_event_id);
	entry->key = g_strdup(key);
	entry->sender = g_strdup(sender);
	g_ptr_array_add(self->entries, entry);
	return TRUE;
}

/* Removes the annotation added by @reaction_event_id (redaction). */
gboolean
matrix_reaction_summary_remove_event(
	MatrixReactionSummary *self,
	const gchar           *reaction_event_id
){
	guint i;

	for (i = 0; i < self->entries->len; i++)
	{
		ReactionEntry *entry;

		entry = g_ptr_array_index(self->entries, i);
		if (strcmp(entry->event_id, reaction_event_id) == 0)
		{
			g_ptr_array_remove_index(self->entries, i);
			return TRUE;
		}
	}
	return FALSE;
}

/*
 * matrix_reaction_summary_rename_event:
 * The annotation recorded under @old_id (a local echo's placeholder id)
 * now has the server-assigned @new_id, so a later redaction targets the
 * real event.  Returns TRUE if an entry was renamed.
 */
gboolean
matrix_reaction_summary_rename_event(
	MatrixReactionSummary *self,
	const gchar           *old_id,
	const gchar           *new_id
){
	guint i;

	for (i = 0; i < self->entries->len; i++)
	{
		ReactionEntry *entry;

		entry = g_ptr_array_index(self->entries, i);
		if (strcmp(entry->event_id, old_id) == 0)
		{
			g_free(entry->event_id);
			entry->event_id = g_strdup(new_id);
			return TRUE;
		}
	}
	return FALSE;
}

/**
 * matrix_reaction_summary_ref:
 * @self: a #MatrixReactionSummary
 *
 * Takes a reference.
 *
 * Returns: (transfer full): @self
 */
MatrixReactionSummary *
matrix_reaction_summary_ref(
	MatrixReactionSummary *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_reaction_summary_unref:
 * @self: (transfer full): a #MatrixReactionSummary
 *
 * Drops a reference.
 */
void
matrix_reaction_summary_unref(
	MatrixReactionSummary *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_ptr_array_unref(self->entries);
	g_free(self);
}

/**
 * matrix_reaction_summary_get_keys:
 * @self: a #MatrixReactionSummary
 *
 * Lists the distinct reaction keys in the order they first appeared.
 *
 * Returns: (transfer full) (array zero-terminated=1): the keys
 */
gchar **
matrix_reaction_summary_get_keys(
	MatrixReactionSummary *self
){
	g_autoptr(GPtrArray) keys = NULL;
	guint i;

	g_return_val_if_fail(self != NULL, NULL);
	keys = g_ptr_array_new();
	for (i = 0; i < self->entries->len; i++)
	{
		ReactionEntry *entry;
		guint j;
		gboolean seen;

		entry = g_ptr_array_index(self->entries, i);
		seen = FALSE;
		for (j = 0; j < keys->len && !seen; j++)
			seen = strcmp(g_ptr_array_index(keys, j), entry->key) == 0;
		if (!seen)
			g_ptr_array_add(keys, entry->key);
	}
	{
		gchar **out;

		out = g_new0(gchar *, keys->len + 1);
		for (i = 0; i < keys->len; i++)
			out[i] = g_strdup(g_ptr_array_index(keys, i));
		return out;
	}
}

/**
 * matrix_reaction_summary_get_count:
 * @self: a #MatrixReactionSummary
 * @key: a reaction key
 *
 * Returns: how many users reacted with @key
 */
guint
matrix_reaction_summary_get_count(
	MatrixReactionSummary *self,
	const gchar           *key
){
	guint i;
	guint n;

	g_return_val_if_fail(self != NULL, 0);
	g_return_val_if_fail(key != NULL, 0);
	n = 0;
	for (i = 0; i < self->entries->len; i++)
		if (strcmp(((ReactionEntry *)g_ptr_array_index(self->entries, i))->key, key) == 0)
			n++;
	return n;
}

/**
 * matrix_reaction_summary_get_senders:
 * @self: a #MatrixReactionSummary
 * @key: a reaction key
 *
 * Returns: (transfer full) (array zero-terminated=1): the users who
 *   reacted with @key
 */
gchar **
matrix_reaction_summary_get_senders(
	MatrixReactionSummary *self,
	const gchar           *key
){
	GPtrArray *out;
	guint i;

	g_return_val_if_fail(self != NULL, NULL);
	g_return_val_if_fail(key != NULL, NULL);
	out = g_ptr_array_new();
	for (i = 0; i < self->entries->len; i++)
	{
		ReactionEntry *entry;

		entry = g_ptr_array_index(self->entries, i);
		if (strcmp(entry->key, key) == 0)
			g_ptr_array_add(out, g_strdup(entry->sender));
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/**
 * matrix_reaction_summary_has_reacted:
 * @self: a #MatrixReactionSummary
 * @key: a reaction key
 * @user_id: a user
 *
 * Returns: %TRUE if @user_id reacted with @key
 */
gboolean
matrix_reaction_summary_has_reacted(
	MatrixReactionSummary *self,
	const gchar           *key,
	const gchar           *user_id
){
	return matrix_reaction_summary_get_reaction_event_id(self, key, user_id) != NULL;
}

/**
 * matrix_reaction_summary_get_reaction_event_id:
 * @self: a #MatrixReactionSummary
 * @key: a reaction key
 * @user_id: a user
 *
 * Finds the reaction event @user_id sent for @key, e.g. to redact it.
 *
 * Returns: (nullable): the reaction's event id, or %NULL
 */
const gchar *
matrix_reaction_summary_get_reaction_event_id(
	MatrixReactionSummary *self,
	const gchar           *key,
	const gchar           *user_id
){
	guint i;

	g_return_val_if_fail(self != NULL, NULL);
	g_return_val_if_fail(key != NULL, NULL);
	g_return_val_if_fail(user_id != NULL, NULL);
	for (i = 0; i < self->entries->len; i++)
	{
		ReactionEntry *entry;

		entry = g_ptr_array_index(self->entries, i);
		if (strcmp(entry->key, key) == 0 && strcmp(entry->sender, user_id) == 0)
			return entry->event_id;
	}
	return NULL;
}

/**
 * matrix_reaction_summary_get_total:
 * @self: a #MatrixReactionSummary
 *
 * Returns: the number of annotations over all keys
 */
guint
matrix_reaction_summary_get_total(
	MatrixReactionSummary *self
){
	g_return_val_if_fail(self != NULL, 0);
	return self->entries->len;
}

/* ── MatrixReceipt ───────────────────────────────────────────────────── */

struct _MatrixReceipt
{
	gint              ref_count;
	gchar            *user_id;
	gchar            *event_id;
	MatrixReceiptType receipt_type;
	gint64            ts;
	gchar            *thread_id;
};

G_DEFINE_BOXED_TYPE(MatrixReceipt, matrix_receipt, matrix_receipt_ref, matrix_receipt_unref)

/**
 * matrix_receipt_new:
 * @user_id: the reader
 * @event_id: the event read up to
 * @receipt_type: public or private
 * @ts: when, in milliseconds since the epoch (0 if unknown)
 * @thread_id: (nullable): the thread (`main` or a thread root), or %NULL
 *   for an unthreaded receipt
 *
 * Creates a receipt value.
 *
 * Returns: (transfer full): a new #MatrixReceipt
 */
MatrixReceipt *
matrix_receipt_new(
	const gchar      *user_id,
	const gchar      *event_id,
	MatrixReceiptType receipt_type,
	gint64            ts,
	const gchar      *thread_id
){
	MatrixReceipt *self;

	g_return_val_if_fail(user_id != NULL, NULL);
	g_return_val_if_fail(event_id != NULL, NULL);

	self = g_new0(MatrixReceipt, 1);
	self->ref_count = 1;
	self->user_id = g_strdup(user_id);
	self->event_id = g_strdup(event_id);
	self->receipt_type = receipt_type;
	self->ts = ts;
	self->thread_id = g_strdup(thread_id);
	return self;
}

/**
 * matrix_receipt_ref:
 * @self: a #MatrixReceipt
 *
 * Takes a reference.
 *
 * Returns: (transfer full): @self
 */
MatrixReceipt *
matrix_receipt_ref(
	MatrixReceipt *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_receipt_unref:
 * @self: (transfer full): a #MatrixReceipt
 *
 * Drops a reference.
 */
void
matrix_receipt_unref(
	MatrixReceipt *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->user_id);
	g_free(self->event_id);
	g_free(self->thread_id);
	g_free(self);
}

/**
 * matrix_receipt_get_user_id:
 * @self: a #MatrixReceipt
 *
 * Returns: the reader
 */
const gchar *
matrix_receipt_get_user_id(
	MatrixReceipt *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->user_id;
}

/**
 * matrix_receipt_get_event_id:
 * @self: a #MatrixReceipt
 *
 * Returns: the event read up to
 */
const gchar *
matrix_receipt_get_event_id(
	MatrixReceipt *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->event_id;
}

/**
 * matrix_receipt_get_receipt_type:
 * @self: a #MatrixReceipt
 *
 * Returns: public or private
 */
MatrixReceiptType
matrix_receipt_get_receipt_type(
	MatrixReceipt *self
){
	g_return_val_if_fail(self != NULL, MATRIX_RECEIPT_TYPE_READ);
	return self->receipt_type;
}

/**
 * matrix_receipt_get_ts:
 * @self: a #MatrixReceipt
 *
 * Returns: the receipt time in milliseconds (0 if unknown)
 */
gint64
matrix_receipt_get_ts(
	MatrixReceipt *self
){
	g_return_val_if_fail(self != NULL, 0);
	return self->ts;
}

/**
 * matrix_receipt_get_thread_id:
 * @self: a #MatrixReceipt
 *
 * Returns: (nullable): the thread id, or %NULL if unthreaded
 */
const gchar *
matrix_receipt_get_thread_id(
	MatrixReceipt *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->thread_id;
}
