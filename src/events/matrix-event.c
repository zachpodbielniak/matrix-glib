/* matrix-event.c - a room or state event
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Every event matrix-glib hands to an application passed through
 * matrix_event_new_internal(): the JSON is re-serialised (which bounds
 * its size and gives the event a private, mutable copy no caller can
 * alias), then every base field is type- and format-checked before the
 * subclass validates its own content.  An event that fails is dropped by
 * the caller (sync, pagination, store restore) with a debug line, never
 * with an assertion: all of this is attacker-controlled data.
 */

#include "matrix-glib.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

typedef struct
{
	JsonNode              *root;      /* private, mutable copy of the event */
	JsonObject            *object;    /* root's object (owned by root) */
	gchar                 *event_id;
	gchar                 *type;
	gchar                 *sender;
	gchar                 *room_id;
	gchar                 *state_key;
	gint64                 ts;
	gboolean               redacted;
	MatrixRelation        *relation;
	MatrixEvent           *replacement;
	MatrixEvent           *replacement_envelope;   /* the edit as received */
	MatrixReactionSummary *reactions;
	gchar                 *txn_id;
	gboolean               local_echo;
	MatrixSendState        send_state;
	GError                *send_error;
	gboolean               send_error_transient;
} MatrixEventPrivate;

enum
{
	PROP_0,
	PROP_EVENT_ID,
	PROP_EVENT_TYPE,
	PROP_SENDER,
	PROP_ORIGIN_SERVER_TS,
	PROP_ROOM_ID,
	PROP_STATE_KEY,
	PROP_REDACTED,
	PROP_EDITED,
	PROP_REACTIONS,
	PROP_TRANSACTION_ID,
	PROP_SEND_STATE,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

G_DEFINE_TYPE_WITH_PRIVATE(MatrixEvent, matrix_event, G_TYPE_OBJECT)

static void
matrix_event_finalize(
	GObject *object
){
	MatrixEventPrivate *priv;

	priv = matrix_event_get_instance_private(MATRIX_EVENT(object));
	g_clear_pointer(&priv->root, json_node_unref);
	g_free(priv->event_id);
	g_free(priv->type);
	g_free(priv->sender);
	g_free(priv->room_id);
	g_free(priv->state_key);
	g_clear_pointer(&priv->relation, matrix_relation_unref);
	g_clear_object(&priv->replacement);
	g_clear_object(&priv->replacement_envelope);
	g_clear_pointer(&priv->reactions, matrix_reaction_summary_unref);
	g_free(priv->txn_id);
	g_clear_error(&priv->send_error);
	G_OBJECT_CLASS(matrix_event_parent_class)->finalize(object);
}

static void
matrix_event_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixEvent *self;
	MatrixEventPrivate *priv;

	self = MATRIX_EVENT(object);
	priv = matrix_event_get_instance_private(self);
	switch (prop_id)
	{
	case PROP_EVENT_ID:
		g_value_set_string(value, priv->event_id);
		break;
	case PROP_EVENT_TYPE:
		g_value_set_string(value, priv->type);
		break;
	case PROP_SENDER:
		g_value_set_string(value, priv->sender);
		break;
	case PROP_ORIGIN_SERVER_TS:
		g_value_set_int64(value, priv->ts);
		break;
	case PROP_ROOM_ID:
		g_value_set_string(value, priv->room_id);
		break;
	case PROP_STATE_KEY:
		g_value_set_string(value, priv->state_key);
		break;
	case PROP_REDACTED:
		g_value_set_boolean(value, priv->redacted);
		break;
	case PROP_EDITED:
		g_value_set_boolean(value, priv->replacement != NULL);
		break;
	case PROP_REACTIONS:
		g_value_set_boxed(value, priv->reactions);
		break;
	case PROP_TRANSACTION_ID:
		g_value_set_string(value, priv->txn_id);
		break;
	case PROP_SEND_STATE:
		g_value_set_enum(value, priv->send_state);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_event_class_init(
	MatrixEventClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_event_finalize;
	object_class->get_property = matrix_event_get_property;

	/**
	 * MatrixEvent:event-id:
	 *
	 * The event id (a local `$local.` id for an unsent local echo).
	 */
	properties[PROP_EVENT_ID] = g_param_spec_string("event-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixEvent:event-type:
	 *
	 * The event type, e.g. `m.room.message`.
	 */
	properties[PROP_EVENT_TYPE] = g_param_spec_string("event-type", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixEvent:sender:
	 *
	 * The sender's user id.
	 */
	properties[PROP_SENDER] = g_param_spec_string("sender", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixEvent:origin-server-ts:
	 *
	 * The sending server's timestamp, in milliseconds since the epoch.
	 */
	properties[PROP_ORIGIN_SERVER_TS] = g_param_spec_int64("origin-server-ts", NULL, NULL,
		0, G_MAXINT64, 0, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixEvent:room-id:
	 *
	 * The room the event belongs to, if known.
	 */
	properties[PROP_ROOM_ID] = g_param_spec_string("room-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixEvent:state-key:
	 *
	 * The state key of a state event, %NULL otherwise.
	 */
	properties[PROP_STATE_KEY] = g_param_spec_string("state-key", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixEvent:redacted:
	 *
	 * Whether the event has been redacted (its content stripped).
	 */
	properties[PROP_REDACTED] = g_param_spec_boolean("redacted", NULL, NULL, FALSE,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixEvent:edited:
	 *
	 * Whether a valid `m.replace` edit applies to the event.
	 */
	properties[PROP_EDITED] = g_param_spec_boolean("edited", NULL, NULL, FALSE,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixEvent:reactions:
	 *
	 * The aggregated reactions, or %NULL; notified on every change.
	 */
	properties[PROP_REACTIONS] = g_param_spec_boxed("reactions", NULL, NULL, MATRIX_TYPE_REACTION_SUMMARY,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixEvent:transaction-id:
	 *
	 * The transaction id of an event this client sent, or %NULL.
	 */
	properties[PROP_TRANSACTION_ID] = g_param_spec_string("transaction-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixEvent:send-state:
	 *
	 * Where a local echo is in the send queue.
	 */
	properties[PROP_SEND_STATE] = g_param_spec_enum("send-state", NULL, NULL, MATRIX_TYPE_SEND_STATE,
		MATRIX_SEND_STATE_NONE, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_event_init(
	MatrixEvent *self
){
}

/* ── Construction and validation ─────────────────────────────────────── */

static gboolean
fail(
	GError     **error,
	const gchar *what
){
	g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed event: %s", what);
	return FALSE;
}

/*
 * parse_base:
 * Validates the fields every event shares and fills @priv.  @object is
 * the event's private copy, so the stale `unsigned` fix-up below cannot
 * touch the caller's tree.
 */
static gboolean
parse_base(
	MatrixEventPrivate *priv,
	JsonObject         *object,
	const gchar        *room_id,
	gboolean            local_echo,
	GError            **error
){
	JsonNode *node;
	JsonObject *unsigned_object;
	const gchar *type;
	const gchar *event_id;
	const gchar *sender;
	const gchar *json_room_id;
	const gchar *txn;
	gint64 ts;

	/* type: a non-empty, bounded string. */
	type = matrix_json_object_get_string(object, "type");
	if (type == NULL || *type == '\0' || strlen(type) > 255)
		return fail(error, "missing or invalid type");

	/* event_id / sender: grammar-checked identifiers. */
	event_id = matrix_json_object_get_string(object, "event_id");
	if (!matrix_id_is_valid_event_id(event_id))
		return fail(error, "missing or invalid event_id");
	sender = matrix_json_object_get_string(object, "sender");
	if (!matrix_id_is_valid_user_id(sender))
		return fail(error, "missing or invalid sender");

	/* origin_server_ts: a non-negative integer. */
	if (!matrix_json_object_get_int(object, "origin_server_ts", &ts) || ts < 0)
		return fail(error, "missing or invalid origin_server_ts");

	/* content: always an object (empty after a redaction). */
	if (matrix_json_get_object(object, "content") == NULL)
		return fail(error, "missing or invalid content");

	/* state_key: optional, but a string when present. */
	node = json_object_get_member(object, "state_key");
	if (node != NULL)
	{
		if (!JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING ||
		    strlen(json_node_get_string(node)) > 255)
			return fail(error, "invalid state_key");
		priv->state_key = g_strdup(json_node_get_string(node));
	}

	/* room_id: the JSON may carry one; it must agree with the caller's. */
	node = json_object_get_member(object, "room_id");
	json_room_id = matrix_json_object_get_string(object, "room_id");
	if (node != NULL && !matrix_id_is_valid_room_id(json_room_id))
		return fail(error, "invalid room_id");
	if (room_id != NULL && json_room_id != NULL && strcmp(room_id, json_room_id) != 0)
		return fail(error, "room_id does not match the room it arrived in");
	priv->room_id = g_strdup(room_id != NULL ? room_id : json_room_id);

	/* unsigned: dropped if it is not an object. */
	node = json_object_get_member(object, "unsigned");
	if (node != NULL && !JSON_NODE_HOLDS_OBJECT(node))
		json_object_remove_member(object, "unsigned");
	unsigned_object = matrix_json_get_object(object, "unsigned");
	priv->redacted = matrix_json_get_object(unsigned_object, "redacted_because") != NULL;
	txn = matrix_json_object_get_string(unsigned_object, "transaction_id");
	if (txn != NULL && *txn != '\0' && strlen(txn) <= 255)
		priv->txn_id = g_strdup(txn);

	priv->type = g_strdup(type);
	priv->event_id = g_strdup(event_id);
	priv->sender = g_strdup(sender);
	priv->ts = ts;
	priv->local_echo = local_echo;
	priv->send_state = local_echo ? MATRIX_SEND_STATE_QUEUED : MATRIX_SEND_STATE_NONE;
	priv->relation = matrix_relation_new_from_content(matrix_json_get_object(object, "content"));
	return TRUE;
}

/*
 * unsigned_size:
 * What the `unsigned` member of @object takes in its serialised form,
 * the member's name and comma included; 0 without one.
 */
static gsize
unsigned_size(
	JsonObject *object
){
	g_autofree gchar *text = NULL;
	JsonNode *node;

	node = json_object_get_member(object, "unsigned");
	if (node == NULL)
		return 0;
	text = json_to_string(node, FALSE);
	return text != NULL ? strlen(text) + strlen("\"unsigned\":,") : 0;
}

/*
 * matrix_event_new_internal:
 * Builds an event of @type (a MatrixEvent subtype) from @node, which is
 * not modified: it is serialised (bounding the size) and re-parsed into
 * a private mutable tree.
 *
 * MATRIX_EVENT_MAX_SIZE bounds what the sender sent.  What the server
 * added (`unsigned`: prev_content, a thread's latest event, each as
 * large as an event may be) has a bound of its own: over it, those parts
 * are left out.  Counting them against the event's own limit dropped
 * valid events, a power level change or a thread's root among them.
 */
MatrixEvent *
matrix_event_new_internal(
	GType        type,
	JsonNode    *node,
	const gchar *room_id,
	gboolean     local_echo,
	GError     **error
){
	g_autoptr(MatrixEvent) self = NULL;
	g_autoptr(JsonParser) parser = NULL;
	g_autofree gchar *text = NULL;
	MatrixEventPrivate *priv;
	MatrixEventClass *klass;
	gsize len;
	gsize own;

	if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node))
	{
		fail(error, "not a JSON object");
		return NULL;
	}

	/* Bound the size before keeping anything. */
	text = json_to_string(node, FALSE);
	len = text != NULL ? strlen(text) : 0;
	own = len;
	if (len > MATRIX_EVENT_MAX_SIZE)
		own -= MIN(len, unsigned_size(json_node_get_object(node)));
	if (len == 0 || own > MATRIX_EVENT_MAX_SIZE)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		            "Event exceeds the %d-byte limit", MATRIX_EVENT_MAX_SIZE);
		return NULL;
	}

	parser = json_parser_new();
	if (!json_parser_load_from_data(parser, text, (gssize)len, NULL) ||
	    json_parser_get_root(parser) == NULL || !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
	{
		fail(error, "not a JSON object");
		return NULL;
	}

	self = g_object_new(type, NULL);
	priv = matrix_event_get_instance_private(self);
	priv->root = json_node_ref(json_parser_get_root(parser));
	priv->object = json_node_get_object(priv->root);
	if (len > MATRIX_EVENT_MAX_CLIENT_SIZE)
	{
		JsonObject *extra = matrix_json_get_object(priv->object, "unsigned");

		/* the two members that carry other events' content; what is
		 * left (an age, a transaction id, the redaction) is small
		 * unless the server is hostile */
		if (extra != NULL)
		{
			json_object_remove_member(extra, "prev_content");
			json_object_remove_member(extra, "m.relations");
		}
		if (own + unsigned_size(priv->object) > MATRIX_EVENT_MAX_CLIENT_SIZE)
			json_object_remove_member(priv->object, "unsigned");
	}

	if (!parse_base(priv, priv->object, room_id, local_echo, error))
		return NULL;

	/* The subclass checks its own content (not for stripped events). */
	klass = MATRIX_EVENT_GET_CLASS(self);
	if (!priv->redacted && klass->validate != NULL &&
	    !klass->validate(self, matrix_json_get_object(priv->object, "content"), error))
		return NULL;
	return g_steal_pointer(&self);
}

/**
 * matrix_event_new_from_json:
 * @node: an event as JSON (an object); not modified
 * @room_id: (nullable): the room it arrived in; when given, a `room_id`
 *   in the JSON must match it
 * @error: return location for a #GError
 *
 * Parses an event with the default #MatrixEventRegistry, so the result
 * is an instance of the class registered for its type (a
 * #MatrixMessageEvent for `m.room.message`, a #MatrixStateEvent for an
 * unregistered state event, a plain #MatrixEvent otherwise).
 *
 * Returns: (transfer full) (nullable): the event, or %NULL with
 *   %MATRIX_ERROR_PROTOCOL (malformed) or %MATRIX_ERROR_TOO_LARGE
 */
MatrixEvent *
matrix_event_new_from_json(
	JsonNode    *node,
	const gchar *room_id,
	GError     **error
){
	return matrix_event_registry_parse(matrix_event_registry_get_default(), node, room_id, error);
}

/**
 * matrix_event_new_from_string:
 * @json: an event as a JSON string
 * @room_id: (nullable): the room it arrived in
 * @error: return location for a #GError
 *
 * Like matrix_event_new_from_json() for serialised JSON (e.g. from the
 * store).  Input over %MATRIX_EVENT_MAX_CLIENT_SIZE is refused before
 * parsing, and an event over %MATRIX_EVENT_MAX_SIZE without its
 * `unsigned` object after it.
 *
 * Returns: (transfer full) (nullable): the event, or %NULL
 */
MatrixEvent *
matrix_event_new_from_string(
	const gchar *json,
	const gchar *room_id,
	GError     **error
){
	g_autoptr(JsonNode) root = NULL;
	gsize len;

	g_return_val_if_fail(json != NULL, NULL);

	len = strnlen(json, MATRIX_EVENT_MAX_CLIENT_SIZE + 1);
	if (len > MATRIX_EVENT_MAX_CLIENT_SIZE)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		            "Event exceeds the %d-byte limit", MATRIX_EVENT_MAX_CLIENT_SIZE);
		return NULL;
	}
	root = matrix_json_parse_object(json, len, error);
	if (root == NULL)
		return NULL;
	return matrix_event_new_from_json(root, room_id, error);
}

/* ── Accessors ───────────────────────────────────────────────────────── */

/**
 * matrix_event_get_event_id:
 * @self: a #MatrixEvent
 *
 * Returns: the event id
 */
const gchar *
matrix_event_get_event_id(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->event_id;
}

/**
 * matrix_event_get_event_type:
 * @self: a #MatrixEvent
 *
 * Returns: the event type, e.g. `m.room.message`
 */
const gchar *
matrix_event_get_event_type(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->type;
}

/**
 * matrix_event_get_sender:
 * @self: a #MatrixEvent
 *
 * Returns: the sender's user id
 */
const gchar *
matrix_event_get_sender(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->sender;
}

/**
 * matrix_event_get_origin_server_ts:
 * @self: a #MatrixEvent
 *
 * Returns: the origin server timestamp in milliseconds since the epoch
 */
gint64
matrix_event_get_origin_server_ts(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), 0);
	priv = matrix_event_get_instance_private(self);
	return priv->ts;
}

/**
 * matrix_event_get_room_id:
 * @self: a #MatrixEvent
 *
 * Returns: (nullable): the room id, if known
 */
const gchar *
matrix_event_get_room_id(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->room_id;
}

/**
 * matrix_event_get_state_key:
 * @self: a #MatrixEvent
 *
 * Returns: (nullable): the state key, or %NULL for a non-state event
 */
const gchar *
matrix_event_get_state_key(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->state_key;
}

/**
 * matrix_event_is_state:
 * @self: a #MatrixEvent
 *
 * Returns: %TRUE if the event has a state key
 */
gboolean
matrix_event_is_state(
	MatrixEvent *self
){
	return matrix_event_get_state_key(self) != NULL;
}

/**
 * matrix_event_get_content:
 * @self: a #MatrixEvent
 *
 * The event's own `content` (empty after a redaction).  The object
 * belongs to the event and is replaced if the event is redacted; do not
 * modify it.
 *
 * Returns: (transfer none): the content
 */
JsonObject *
matrix_event_get_content(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return matrix_json_get_object(priv->object, "content");
}

/**
 * matrix_event_get_effective_content:
 * @self: a #MatrixEvent
 *
 * The content to display: the `m.new_content` of the latest valid edit
 * if there is one (see matrix_event_get_replacement()), the event's own
 * content otherwise.
 *
 * Returns: (transfer none): the content to display
 */
JsonObject *
matrix_event_get_effective_content(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	if (priv->replacement != NULL && !priv->redacted)
	{
		JsonObject *new_content;

		new_content = matrix_json_get_object(matrix_event_get_content(priv->replacement), "m.new_content");
		if (new_content != NULL)
			return new_content;
	}
	return matrix_event_get_content(self);
}

/**
 * matrix_event_get_unsigned:
 * @self: a #MatrixEvent
 *
 * Returns: (transfer none) (nullable): the `unsigned` object, or %NULL
 */
JsonObject *
matrix_event_get_unsigned(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return matrix_json_get_object(priv->object, "unsigned");
}

/**
 * matrix_event_to_json_string:
 * @self: a #MatrixEvent
 *
 * Serialises the event as it currently is (after redaction, if any).
 *
 * Returns: (transfer full): the raw event JSON
 */
gchar *
matrix_event_to_json_string(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return json_to_string(priv->root, FALSE);
}

/* The private object, for the timeline and the store. */
JsonObject *
matrix_event_get_object_internal(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	priv = matrix_event_get_instance_private(self);
	return priv->object;
}

/**
 * matrix_event_is_redacted:
 * @self: a #MatrixEvent
 *
 * Returns: %TRUE if the event was redacted
 */
gboolean
matrix_event_is_redacted(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), FALSE);
	priv = matrix_event_get_instance_private(self);
	return priv->redacted;
}

/**
 * matrix_event_get_relation:
 * @self: a #MatrixEvent
 *
 * Returns: (transfer none) (nullable): the validated `m.relates_to`, or
 *   %NULL
 */
MatrixRelation *
matrix_event_get_relation(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->relation;
}

/**
 * matrix_event_get_replacement:
 * @self: a #MatrixEvent
 *
 * The latest valid `m.replace` edit of this event (same sender, same
 * type, not a state event), as aggregated by the timeline.
 *
 * Returns: (transfer none) (nullable): the edit event, or %NULL
 */
MatrixEvent *
matrix_event_get_replacement(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->replacement;
}

/**
 * matrix_event_get_replacement_envelope:
 * @self: a #MatrixEvent
 *
 * The edit returned by matrix_event_get_replacement() as it arrived in
 * the room: for an encrypted edit the #MatrixEncryptedEvent wrapping it,
 * whose matrix_encrypted_event_get_verification() (and
 * #MatrixEncryptedEvent:verification notifications) tell how far the
 * edited text can be trusted, separately from the original's verdict;
 * for an unencrypted edit the same event as the replacement.  An edit of
 * an encrypted event is only ever accepted when it is encrypted itself.
 *
 * Returns: (transfer none) (nullable): the edit as received, or %NULL
 *   when the event is not edited
 */
MatrixEvent *
matrix_event_get_replacement_envelope(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->replacement_envelope;
}

/**
 * matrix_event_is_edited:
 * @self: a #MatrixEvent
 *
 * Returns: %TRUE if an edit applies to the event
 */
gboolean
matrix_event_is_edited(
	MatrixEvent *self
){
	return matrix_event_get_replacement(self) != NULL;
}

/**
 * matrix_event_get_reactions:
 * @self: a #MatrixEvent
 *
 * Returns: (transfer none) (nullable): the aggregated reactions, or
 *   %NULL if there are none
 */
MatrixReactionSummary *
matrix_event_get_reactions(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->reactions;
}

/**
 * matrix_event_get_transaction_id:
 * @self: a #MatrixEvent
 *
 * Returns: (nullable): the transaction id this client used to send the
 *   event, or %NULL
 */
const gchar *
matrix_event_get_transaction_id(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->txn_id;
}

/**
 * matrix_event_is_local_echo:
 * @self: a #MatrixEvent
 *
 * Returns: %TRUE for a local echo created by the send queue
 */
gboolean
matrix_event_is_local_echo(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), FALSE);
	priv = matrix_event_get_instance_private(self);
	return priv->local_echo;
}

/**
 * matrix_event_get_send_state:
 * @self: a #MatrixEvent
 *
 * Returns: the send state (%MATRIX_SEND_STATE_NONE for remote events)
 */
MatrixSendState
matrix_event_get_send_state(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), MATRIX_SEND_STATE_NONE);
	priv = matrix_event_get_instance_private(self);
	return priv->send_state;
}

/**
 * matrix_event_get_send_error:
 * @self: a #MatrixEvent
 *
 * Returns: (transfer none) (nullable): why sending failed, for a
 *   %MATRIX_SEND_STATE_FAILED local echo
 */
const GError *
matrix_event_get_send_error(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), NULL);
	priv = matrix_event_get_instance_private(self);
	return priv->send_error;
}

/**
 * matrix_event_is_send_error_transient:
 * @self: a #MatrixEvent
 *
 * Whether the error of matrix_event_get_send_error() is one that may pass
 * when the event is sent again: no answer came, or the homeserver
 * answered 429 or 5xx.  The HTTP status decides, not the error code: an
 * `errcode` this library does not know is %MATRIX_SERVER_ERROR_UNKNOWN
 * under any status.  A refusal (any other 4xx) is final for the event as
 * it is.
 *
 * Returns: %TRUE if sending @self failed for a reason that may pass
 */
gboolean
matrix_event_is_send_error_transient(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), FALSE);
	priv = matrix_event_get_instance_private(self);
	return priv->send_error != NULL && priv->send_error_transient;
}

/* ── Internal mutators ───────────────────────────────────────────────── */

/* Says of the error the next matrix_event_set_send_state_internal() sets
 * whether it may pass; before it, which notifies. */
void
matrix_event_set_send_error_transient_internal(
	MatrixEvent *self,
	gboolean     transient
){
	MatrixEventPrivate *priv;

	priv = matrix_event_get_instance_private(self);
	priv->send_error_transient = transient;
}

void
matrix_event_set_send_state_internal(
	MatrixEvent    *self,
	MatrixSendState state,
	const GError   *error
){
	MatrixEventPrivate *priv;

	priv = matrix_event_get_instance_private(self);
	g_clear_error(&priv->send_error);
	if (error != NULL)
		priv->send_error = g_error_copy(error);
	if (priv->send_state == state)
		return;
	priv->send_state = state;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_SEND_STATE]);
}

void
matrix_event_set_event_id_internal(
	MatrixEvent *self,
	const gchar *event_id
){
	MatrixEventPrivate *priv;

	priv = matrix_event_get_instance_private(self);
	if (g_strcmp0(priv->event_id, event_id) == 0)
		return;
	g_free(priv->event_id);
	priv->event_id = g_strdup(event_id);
	json_object_set_string_member(priv->object, "event_id", event_id);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_EVENT_ID]);
}

void
matrix_event_set_replacement_internal(
	MatrixEvent *self,
	MatrixEvent *replacement,
	MatrixEvent *envelope
){
	MatrixEventPrivate *priv;
	gboolean was_edited;

	priv = matrix_event_get_instance_private(self);
	/* the envelope is the replacement itself for a cleartext edit */
	if (replacement != NULL && envelope == NULL)
		envelope = replacement;
	if (replacement == NULL)
		envelope = NULL;
	g_set_object(&priv->replacement_envelope, envelope);
	if (priv->replacement == replacement)
		return;
	was_edited = priv->replacement != NULL;
	g_set_object(&priv->replacement, replacement);
	if (was_edited != (replacement != NULL))
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_EDITED]);
}

MatrixReactionSummary *
matrix_event_ensure_reactions_internal(
	MatrixEvent *self
){
	MatrixEventPrivate *priv;

	priv = matrix_event_get_instance_private(self);
	if (priv->reactions == NULL)
		priv->reactions = matrix_reaction_summary_new();
	return priv->reactions;
}

void
matrix_event_reactions_changed_internal(
	MatrixEvent *self
){
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_REACTIONS]);
}

gboolean
matrix_event_is_gap_marker_json(
	JsonObject *object
){
	return g_strcmp0(matrix_json_object_get_string(object, "type"), MATRIX_GAP_MARKER_TYPE) == 0;
}

/* ── Redaction ───────────────────────────────────────────────────────── */

/*
 * Numeric room version for the redaction rules: absent means "1" (the
 * spec's default); an unknown, non-numeric version (an MSC experiment)
 * gets the newest rules matrix-glib knows.
 */
static guint
room_version_number(
	const gchar *room_version
){
	const gchar *p;

	if (room_version == NULL || *room_version == '\0')
		return 1;
	for (p = room_version; *p != '\0'; p++)
		if (!g_ascii_isdigit(*p))
			return G_MAXUINT;
	if (strlen(room_version) > 6)
		return G_MAXUINT;
	return (guint)g_ascii_strtoull(room_version, NULL, 10);
}

static void
copy_member(
	JsonObject  *from,
	JsonObject  *to,
	const gchar *name
){
	JsonNode *node;

	node = json_object_get_member(from, name);
	if (node != NULL)
		json_object_set_member(to, name, json_node_copy(node));
}

/**
 * matrix_event_strip_for_redaction:
 * @event: (transfer none): a full event object
 * @room_version: (nullable): the room version (%NULL means `1`)
 *
 * Applies the spec's redaction algorithm for @room_version: keeps only
 * the top-level keys and, per event type, the content keys that the
 * algorithm preserves (`membership`, `join_rule`, power-level keys,
 * `history_visibility`, and the version-specific additions such as
 * `redacts` in v11+ and the whole `m.room.create` content in v11+).
 * `unsigned` keeps only `transaction_id` and `redacted_because`.
 * Values may share sub-trees with @event.
 *
 * Returns: (transfer full): the stripped event
 */
JsonObject *
matrix_event_strip_for_redaction(
	JsonObject  *event,
	const gchar *room_version
){
	static const gchar * const top_level[] = {
		"event_id", "type", "room_id", "sender", "state_key", "hashes", "signatures",
		"depth", "prev_events", "auth_events", "origin_server_ts", NULL
	};
	static const gchar * const top_level_pre_v11[] = { "origin", "membership", "prev_state", NULL };
	JsonObject *out;
	JsonObject *content;
	JsonObject *new_content;
	JsonObject *unsigned_in;
	JsonObject *unsigned_out;
	const gchar *type;
	guint version;
	guint i;

	g_return_val_if_fail(event != NULL, NULL);

	version = room_version_number(room_version);
	out = json_object_new();
	for (i = 0; top_level[i] != NULL; i++)
		copy_member(event, out, top_level[i]);
	if (version < 11)
		for (i = 0; top_level_pre_v11[i] != NULL; i++)
			copy_member(event, out, top_level_pre_v11[i]);

	/* Content keys the algorithm preserves, per type and version. */
	type = matrix_json_object_get_string(event, "type");
	content = matrix_json_get_object(event, "content");
	new_content = json_object_new();
	if (content != NULL && type != NULL)
	{
		if (strcmp(type, "m.room.member") == 0)
		{
			copy_member(content, new_content, "membership");
			if (version >= 9)
				copy_member(content, new_content, "join_authorised_via_users_server");
			if (version >= 11)
			{
				JsonObject *tpi;

				tpi = matrix_json_get_object(content, "third_party_invite");
				if (tpi != NULL && json_object_has_member(tpi, "signed"))
				{
					JsonObject *kept;

					kept = json_object_new();
					copy_member(tpi, kept, "signed");
					json_object_set_object_member(new_content, "third_party_invite", kept);
				}
			}
		}
		else if (strcmp(type, "m.room.create") == 0)
		{
			if (version >= 11)
			{
				JsonObjectIter iter;
				const gchar *name;
				JsonNode *member;

				json_object_iter_init(&iter, content);
				while (json_object_iter_next(&iter, &name, &member))
					json_object_set_member(new_content, name, json_node_copy(member));
			}
			else
				copy_member(content, new_content, "creator");
		}
		else if (strcmp(type, "m.room.join_rules") == 0)
		{
			copy_member(content, new_content, "join_rule");
			if (version >= 8)
				copy_member(content, new_content, "allow");
		}
		else if (strcmp(type, "m.room.power_levels") == 0)
		{
			static const gchar * const keys[] = {
				"ban", "events", "events_default", "kick", "redact", "state_default",
				"users", "users_default", NULL
			};

			for (i = 0; keys[i] != NULL; i++)
				copy_member(content, new_content, keys[i]);
			if (version >= 11)
				copy_member(content, new_content, "invite");
		}
		else if (strcmp(type, "m.room.history_visibility") == 0)
			copy_member(content, new_content, "history_visibility");
		else if (strcmp(type, "m.room.aliases") == 0 && version <= 5)
			copy_member(content, new_content, "aliases");
		else if (strcmp(type, "m.room.redaction") == 0 && version >= 11)
			copy_member(content, new_content, "redacts");
	}
	json_object_set_object_member(out, "content", new_content);

	/* unsigned: only what the client itself needs afterwards. */
	unsigned_in = matrix_json_get_object(event, "unsigned");
	unsigned_out = json_object_new();
	if (unsigned_in != NULL)
	{
		copy_member(unsigned_in, unsigned_out, "transaction_id");
		copy_member(unsigned_in, unsigned_out, "redacted_because");
	}
	json_object_set_object_member(out, "unsigned", unsigned_out);
	return out;
}

/**
 * matrix_event_redact:
 * @self: a #MatrixEvent
 * @redaction: (nullable): the `m.room.redaction` event, recorded as
 *   `unsigned.redacted_because`
 * @room_version: (nullable): the room version, for the redaction rules
 *
 * Strips the event in place per the room version's redaction algorithm
 * (see matrix_event_strip_for_redaction()): its content, relation, edit
 * and reactions are dropped and #MatrixEvent:redacted becomes %TRUE.
 * Pointers previously returned by content accessors become invalid.
 *
 * Returns: %TRUE if the event changed (it was not already redacted)
 */
gboolean
matrix_event_redact(
	MatrixEvent *self,
	MatrixEvent *redaction,
	const gchar *room_version
){
	MatrixEventPrivate *priv;
	JsonObject *stripped;
	JsonObject *unsigned_out;
	JsonNode *root;

	g_return_val_if_fail(MATRIX_IS_EVENT(self), FALSE);
	g_return_val_if_fail(redaction == NULL || MATRIX_IS_EVENT(redaction), FALSE);

	priv = matrix_event_get_instance_private(self);
	if (priv->redacted)
		return FALSE;

	stripped = matrix_event_strip_for_redaction(priv->object, room_version);
	unsigned_out = matrix_json_get_object(stripped, "unsigned");
	if (redaction != NULL)
	{
		MatrixEventPrivate *rpriv;

		rpriv = matrix_event_get_instance_private(redaction);
		json_object_set_object_member(unsigned_out, "redacted_because", matrix_json_object_copy(rpriv->object));
	}
	else if (!json_object_has_member(unsigned_out, "redacted_because"))
		json_object_set_object_member(unsigned_out, "redacted_because", json_object_new());

	/* Swap in the stripped tree, then drop everything derived from the
	 * old content. */
	root = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(root, stripped);
	json_node_unref(priv->root);
	priv->root = root;
	priv->object = json_node_get_object(root);
	priv->redacted = TRUE;
	g_clear_pointer(&priv->relation, matrix_relation_unref);

	g_object_freeze_notify(G_OBJECT(self));
	g_clear_object(&priv->replacement_envelope);
	if (priv->replacement != NULL)
	{
		g_clear_object(&priv->replacement);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_EDITED]);
	}
	if (priv->reactions != NULL)
	{
		g_clear_pointer(&priv->reactions, matrix_reaction_summary_unref);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_REACTIONS]);
	}
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_REDACTED]);
	g_object_thaw_notify(G_OBJECT(self));
	return TRUE;
}
