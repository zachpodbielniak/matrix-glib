/* matrix-event-registry.c - maps event types to MatrixEvent subclasses
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A registry is a mutex-protected table "event type" -> GType.  The
 * default registry is created on first use with every built-in kind;
 * plugins add their own types with matrix_event_registry_register().
 * The default registry is process-global, like the GType system it maps
 * into: every MatrixClient in the process parses with it, so a kind one
 * client registers is how every client parses that type.  It is not made
 * per-client because events are parsed in many places that have no
 * client at hand (matrix_event_new_from_json() and its callers).
 * Resolution rules:
 *
 *   - a registered type wins, unless it is a MatrixStateEvent subclass
 *     and the event has no state_key (then the base MatrixEvent), or it
 *     is not a state class and the event does have a state_key (then
 *     MatrixStateEvent, so state is never mis-parsed as a message);
 *   - an unregistered event with a state_key is a MatrixStateEvent;
 *   - anything else is a plain MatrixEvent.
 */

#include "matrix-glib.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

struct _MatrixEventRegistry
{
	GObject     parent_instance;

	GMutex      lock;
	GHashTable *types;  /* event type -> GType (as pointer) */
};

G_DEFINE_FINAL_TYPE(MatrixEventRegistry, matrix_event_registry, G_TYPE_OBJECT)

static void
matrix_event_registry_finalize(
	GObject *object
){
	MatrixEventRegistry *self;

	self = MATRIX_EVENT_REGISTRY(object);
	g_hash_table_unref(self->types);
	g_mutex_clear(&self->lock);
	G_OBJECT_CLASS(matrix_event_registry_parent_class)->finalize(object);
}

static void
matrix_event_registry_class_init(
	MatrixEventRegistryClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_event_registry_finalize;
}

static void
matrix_event_registry_init(
	MatrixEventRegistry *self
){
	g_mutex_init(&self->lock);
	self->types = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
}

/* Registers every kind matrix-glib parses itself. */
static void
register_builtins(
	MatrixEventRegistry *self
){
	matrix_event_registry_register(self, "m.room.message", MATRIX_TYPE_MESSAGE_EVENT);
	matrix_event_registry_register(self, "m.sticker", MATRIX_TYPE_MESSAGE_EVENT);
	matrix_event_registry_register(self, "m.reaction", MATRIX_TYPE_REACTION_EVENT);
	matrix_event_registry_register(self, "m.room.redaction", MATRIX_TYPE_REDACTION_EVENT);
	matrix_event_registry_register(self, "m.room.encrypted", MATRIX_TYPE_ENCRYPTED_EVENT);
	matrix_event_registry_register(self, "m.poll.start", MATRIX_TYPE_POLL_START_EVENT);
	matrix_event_registry_register(self, "org.matrix.msc3381.poll.start", MATRIX_TYPE_POLL_START_EVENT);
	matrix_event_registry_register(self, "m.poll.response", MATRIX_TYPE_POLL_RESPONSE_EVENT);
	matrix_event_registry_register(self, "org.matrix.msc3381.poll.response", MATRIX_TYPE_POLL_RESPONSE_EVENT);
	matrix_event_registry_register(self, "m.poll.end", MATRIX_TYPE_POLL_END_EVENT);
	matrix_event_registry_register(self, "org.matrix.msc3381.poll.end", MATRIX_TYPE_POLL_END_EVENT);
	matrix_event_registry_register(self, "m.call.member", MATRIX_TYPE_CALL_MEMBER_EVENT);
	matrix_event_registry_register(self, "org.matrix.msc3401.call.member", MATRIX_TYPE_CALL_MEMBER_EVENT);
	matrix_event_registry_register(self, "m.beacon_info", MATRIX_TYPE_BEACON_INFO_EVENT);
	matrix_event_registry_register(self, MATRIX_BEACON_INFO_TYPE, MATRIX_TYPE_BEACON_INFO_EVENT);
	matrix_event_registry_register(self, "m.beacon", MATRIX_TYPE_BEACON_EVENT);
	matrix_event_registry_register(self, MATRIX_BEACON_TYPE, MATRIX_TYPE_BEACON_EVENT);
}

/**
 * matrix_event_registry_new:
 *
 * Creates a registry pre-filled with the built-in event kinds.  Most
 * code uses matrix_event_registry_get_default() instead.
 *
 * Returns: (transfer full): a new #MatrixEventRegistry
 */
MatrixEventRegistry *
matrix_event_registry_new(void)
{
	MatrixEventRegistry *self;

	self = g_object_new(MATRIX_TYPE_EVENT_REGISTRY, NULL);
	register_builtins(self);
	return self;
}

/**
 * matrix_event_registry_get_default:
 *
 * The process-wide registry every #MatrixClient parses with.
 *
 * It is shared by every client in the process, on every thread and
 * context: a registration made for one client applies to all of them,
 * and an unregistration removes the kind for all of them.  Register
 * process-wide kinds once, at start-up, before clients sync.  Every
 * method is safe to call from any thread (the table is under a mutex).
 *
 * Returns: (transfer none): the default registry
 */
MatrixEventRegistry *
matrix_event_registry_get_default(void)
{
	static gsize instance = 0;

	if (g_once_init_enter(&instance))
		g_once_init_leave(&instance, (gsize)matrix_event_registry_new());
	return (MatrixEventRegistry *)instance;
}

/**
 * matrix_event_registry_register:
 * @self: a #MatrixEventRegistry
 * @event_type: the event type, e.g. `com.example.widget`
 * @gtype: a #MatrixEvent subtype (instantiatable)
 *
 * Makes events of @event_type parse as @gtype, replacing any earlier
 * registration.  Subclass a #MatrixStateEvent for state event kinds.
 * On the default registry this applies to every #MatrixClient in the
 * process (see matrix_event_registry_get_default()).
 */
void
matrix_event_registry_register(
	MatrixEventRegistry *self,
	const gchar         *event_type,
	GType                gtype
){
	g_return_if_fail(MATRIX_IS_EVENT_REGISTRY(self));
	g_return_if_fail(event_type != NULL && *event_type != '\0');
	g_return_if_fail(g_type_is_a(gtype, MATRIX_TYPE_EVENT));
	g_return_if_fail(!G_TYPE_IS_ABSTRACT(gtype));

	g_mutex_lock(&self->lock);
	g_hash_table_replace(self->types, g_strdup(event_type), GSIZE_TO_POINTER(gtype));
	g_mutex_unlock(&self->lock);
}

/**
 * matrix_event_registry_unregister:
 * @self: a #MatrixEventRegistry
 * @event_type: the event type
 *
 * Removes a registration; events of @event_type parse as the fallback
 * kinds afterwards.
 */
void
matrix_event_registry_unregister(
	MatrixEventRegistry *self,
	const gchar         *event_type
){
	g_return_if_fail(MATRIX_IS_EVENT_REGISTRY(self));
	g_return_if_fail(event_type != NULL);

	g_mutex_lock(&self->lock);
	g_hash_table_remove(self->types, event_type);
	g_mutex_unlock(&self->lock);
}

/**
 * matrix_event_registry_lookup:
 * @self: a #MatrixEventRegistry
 * @event_type: the event type
 * @is_state: whether the event carries a state key
 *
 * Resolves the class an event parses as (see the rules in the module
 * documentation).
 *
 * Returns: the #GType to instantiate
 */
GType
matrix_event_registry_lookup(
	MatrixEventRegistry *self,
	const gchar         *event_type,
	gboolean             is_state
){
	gpointer found;
	GType gtype;

	g_return_val_if_fail(MATRIX_IS_EVENT_REGISTRY(self), MATRIX_TYPE_EVENT);
	g_return_val_if_fail(event_type != NULL, MATRIX_TYPE_EVENT);

	g_mutex_lock(&self->lock);
	found = g_hash_table_lookup(self->types, event_type);
	g_mutex_unlock(&self->lock);

	gtype = found != NULL ? (GType)GPOINTER_TO_SIZE(found) : G_TYPE_INVALID;
	if (gtype != G_TYPE_INVALID)
	{
		gboolean state_class;

		state_class = g_type_is_a(gtype, MATRIX_TYPE_STATE_EVENT);
		if (state_class && !is_state)
			return MATRIX_TYPE_EVENT;
		if (!state_class && is_state)
			return MATRIX_TYPE_STATE_EVENT;
		return gtype;
	}
	return is_state ? MATRIX_TYPE_STATE_EVENT : MATRIX_TYPE_EVENT;
}

/**
 * matrix_event_registry_parse:
 * @self: a #MatrixEventRegistry
 * @node: an event as JSON; not modified
 * @room_id: (nullable): the room it arrived in
 * @error: return location for a #GError
 *
 * Validates and instantiates an event as the class registered for its
 * type.  Malformed events fail with %MATRIX_ERROR_PROTOCOL, oversized
 * ones with %MATRIX_ERROR_TOO_LARGE.
 *
 * Returns: (transfer full) (nullable): the event, or %NULL
 */
MatrixEvent *
matrix_event_registry_parse(
	MatrixEventRegistry *self,
	JsonNode            *node,
	const gchar         *room_id,
	GError             **error
){
	JsonObject *object;
	const gchar *type;
	GType gtype;

	g_return_val_if_fail(MATRIX_IS_EVENT_REGISTRY(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed event: not a JSON object");
		return NULL;
	}
	object = json_node_get_object(node);
	type = matrix_json_object_get_string(object, "type");
	if (type == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed event: missing or invalid type");
		return NULL;
	}
	gtype = matrix_event_registry_lookup(self, type, json_object_has_member(object, "state_key"));
	return matrix_event_new_internal(gtype, node, room_id, FALSE, error);
}
