/* matrix-push-rules.c - push rules: parsing, evaluation and editing
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Push rules ("Push Rules" in the client-server spec v1.17) decide, per
 * event, whether to notify, highlight and play a sound.  The server
 * evaluates them for push gateways and for its unread counts, but it
 * cannot see inside encrypted events, so its counts are wrong for
 * end-to-end-encrypted rooms ("Receiving notifications").  The client
 * therefore evaluates the same rules locally, after decryption.
 *
 * Model
 *   MatrixPushRules is a GListModel of MatrixPushRule in evaluation order
 *   (override, content, room, sender, underride; within a kind, the
 *   server's order).  It is parsed from m.push_rules; until that arrives
 *   it holds the spec's server-default rules, whose user-specific
 *   placeholders ([the user's Matrix ID], its localpart) are filled in at
 *   evaluation time.
 *
 * Evaluation
 *   The first enabled rule whose conditions all hold decides; its
 *   actions give notify / highlight / sound.  Conditions:
 *     event_match                     glob (* and ?), case-insensitive,
 *                                     whole value; for content.body a
 *                                     substring between word boundaries
 *     event_property_is               exact value (string, int, bool, null)
 *     event_property_contains         an array holding the exact value
 *     contains_display_name           own room display name in the body
 *     room_member_count               ==, <, >, <=, >= on joined members
 *     sender_notification_permission  sender power >= notifications[key]
 *   An unknown condition kind makes its rule never match, as the spec
 *   requires.  Keys are dotted paths with "\." and "\\" escapes.
 *   Actions: "notify", {"set_tweak":"highlight","value":bool},
 *   {"set_tweak":"sound","value":"..."}; the legacy "dont_notify" and
 *   "coalesce" are accepted and ignored (no notification).
 *
 * Untrusted input
 *   Rules come from our own account data, events from anyone.  Rule ids,
 *   patterns and rule counts are bounded; glob patterns become regexes
 *   with every other character escaped; event bodies longer than
 *   MAX_BODY_LEN are only matched on their first MAX_BODY_LEN bytes.
 */

#include "matrix-glib.h"
#include "notifications/matrix-push-private.h"
#include "client/matrix-client-private.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_RULE_ID_LEN   (255)
#define MAX_CONDITIONS    (32)
#define MAX_KEY_DEPTH     (16)
#define MAX_BODY_LEN      (65536)
#define USER_ID_PLACEHOLDER   "\x01user_id"
#define LOCALPART_PLACEHOLDER "\x01localpart"

/* ── Kinds ───────────────────────────────────────────────────────────── */

/**
 * matrix_push_rule_kind_get_type:
 *
 * Registers #MatrixPushRuleKind.
 *
 * Returns: the #GType of #MatrixPushRuleKind
 */
GType
matrix_push_rule_kind_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_PUSH_RULE_KIND_OVERRIDE, "MATRIX_PUSH_RULE_KIND_OVERRIDE", "override" },
		{ MATRIX_PUSH_RULE_KIND_CONTENT, "MATRIX_PUSH_RULE_KIND_CONTENT", "content" },
		{ MATRIX_PUSH_RULE_KIND_ROOM, "MATRIX_PUSH_RULE_KIND_ROOM", "room" },
		{ MATRIX_PUSH_RULE_KIND_SENDER, "MATRIX_PUSH_RULE_KIND_SENDER", "sender" },
		{ MATRIX_PUSH_RULE_KIND_UNDERRIDE, "MATRIX_PUSH_RULE_KIND_UNDERRIDE", "underride" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixPushRuleKind"), values));
	return (GType)type_id;
}

static const gchar * const kind_names[] = { "override", "content", "room", "sender", "underride" };

/**
 * matrix_push_rule_kind_to_string:
 * @kind: a #MatrixPushRuleKind
 *
 * Returns: (nullable): the wire name (`override`, `content`, ...), or
 *   %NULL for an invalid value
 */
const gchar *
matrix_push_rule_kind_to_string(
	MatrixPushRuleKind kind
){
	if ((guint)kind >= G_N_ELEMENTS(kind_names))
		return NULL;
	return kind_names[kind];
}

/* ── MatrixPushResult ────────────────────────────────────────────────── */

struct _MatrixPushResult
{
	gint               ref_count;
	gboolean           notify;
	gboolean           highlight;
	gchar             *sound;
	gchar             *rule_id;
	MatrixPushRuleKind kind;
};

G_DEFINE_BOXED_TYPE(MatrixPushResult, matrix_push_result, matrix_push_result_ref, matrix_push_result_unref)

static MatrixPushResult *
push_result_new(void)
{
	MatrixPushResult *self;

	self = g_new0(MatrixPushResult, 1);
	self->ref_count = 1;
	self->kind = MATRIX_PUSH_RULE_KIND_UNDERRIDE;
	return self;
}

/**
 * matrix_push_result_ref:
 * @self: a #MatrixPushResult
 *
 * Returns: (transfer full): @self
 */
MatrixPushResult *
matrix_push_result_ref(
	MatrixPushResult *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_push_result_unref:
 * @self: (transfer full): a #MatrixPushResult
 *
 * Drops a reference.
 */
void
matrix_push_result_unref(
	MatrixPushResult *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->sound);
	g_free(self->rule_id);
	g_free(self);
}

/**
 * matrix_push_result_get_notify:
 * @self: a #MatrixPushResult
 *
 * Returns: whether the event should notify
 */
gboolean
matrix_push_result_get_notify(
	MatrixPushResult *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->notify;
}

/**
 * matrix_push_result_get_highlight:
 * @self: a #MatrixPushResult
 *
 * Returns: whether the event should be highlighted (only ever %TRUE when
 *   it also notifies)
 */
gboolean
matrix_push_result_get_highlight(
	MatrixPushResult *self
){
	g_return_val_if_fail(self != NULL, FALSE);
	return self->highlight;
}

/**
 * matrix_push_result_get_sound:
 * @self: a #MatrixPushResult
 *
 * Returns: (nullable): the sound tweak (`default`, `ring`, ...), or %NULL
 */
const gchar *
matrix_push_result_get_sound(
	MatrixPushResult *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->sound;
}

/**
 * matrix_push_result_get_rule_id:
 * @self: a #MatrixPushResult
 *
 * Returns: (nullable): the id of the rule that matched, or %NULL when
 *   none did
 */
const gchar *
matrix_push_result_get_rule_id(
	MatrixPushResult *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->rule_id;
}

/**
 * matrix_push_result_get_kind:
 * @self: a #MatrixPushResult
 *
 * Returns: the kind of the rule that matched (meaningless when
 *   matrix_push_result_get_rule_id() is %NULL)
 */
MatrixPushRuleKind
matrix_push_result_get_kind(
	MatrixPushResult *self
){
	g_return_val_if_fail(self != NULL, MATRIX_PUSH_RULE_KIND_UNDERRIDE);
	return self->kind;
}

/* ── Conditions ──────────────────────────────────────────────────────── */

typedef enum
{
	COND_UNKNOWN,
	COND_EVENT_MATCH,
	COND_PROPERTY_IS,
	COND_PROPERTY_CONTAINS,
	COND_CONTAINS_DISPLAY_NAME,
	COND_MEMBER_COUNT,
	COND_SENDER_PERMISSION
} ConditionKind;

typedef enum
{
	CMP_EQ,
	CMP_LT,
	CMP_GT,
	CMP_LE,
	CMP_GE
} Comparison;

typedef struct
{
	ConditionKind kind;
	gchar       **path;        /* event_match / property_*: the key */
	gboolean      is_body;     /* key is exactly content.body */
	gchar        *pattern;     /* event_match */
	JsonNode     *value;       /* property_is / contains */
	Comparison    cmp;         /* room_member_count */
	gint64        count;
	gchar        *perm_key;    /* sender_notification_permission */
	gchar        *regex_src;   /* cache: the source regex was built from */
	GRegex       *regex;
} Condition;

static void
condition_free(
	gpointer data
){
	Condition *c;

	c = data;
	g_strfreev(c->path);
	g_free(c->pattern);
	if (c->value != NULL)
		json_node_unref(c->value);
	g_free(c->perm_key);
	g_free(c->regex_src);
	if (c->regex != NULL)
		g_regex_unref(c->regex);
	g_free(c);
}

/*
 * split_key:
 * Splits a dotted key into its segments.  "\." is a literal dot and
 * "\\" a literal backslash; any other backslash is kept as is (spec:
 * "other escape sequences are interpreted literally").
 */
static gchar **
split_key(
	const gchar *key
){
	GPtrArray *parts;
	GString *current;
	const gchar *p;

	parts = g_ptr_array_new();
	current = g_string_new(NULL);
	for (p = key; *p != '\0'; p++)
	{
		if (*p == '\\' && (p[1] == '.' || p[1] == '\\'))
		{
			g_string_append_c(current, p[1]);
			p++;
		}
		else if (*p == '.')
		{
			g_ptr_array_add(parts, g_string_free(current, FALSE));
			current = g_string_new(NULL);
		}
		else
			g_string_append_c(current, *p);
	}
	g_ptr_array_add(parts, g_string_free(current, FALSE));
	if (parts->len > MAX_KEY_DEPTH)
	{
		g_ptr_array_set_free_func(parts, g_free);
		g_ptr_array_unref(parts);
		return NULL;
	}
	g_ptr_array_add(parts, NULL);
	return (gchar **)g_ptr_array_free(parts, FALSE);
}

/* A JSON value usable by event_property_is/contains: string, integer,
 * boolean or null (floats are not allowed by the spec). */
static gboolean
is_exact_value(
	JsonNode *node
){
	GType type;

	if (node == NULL)
		return FALSE;
	if (JSON_NODE_HOLDS_NULL(node))
		return TRUE;
	if (!JSON_NODE_HOLDS_VALUE(node))
		return FALSE;
	type = json_node_get_value_type(node);
	return type == G_TYPE_STRING || type == G_TYPE_INT64 || type == G_TYPE_BOOLEAN;
}

/* Parses one condition; unknown or malformed ones become COND_UNKNOWN,
 * which never matches. */
static Condition *
condition_parse(
	JsonObject *object
){
	Condition *c;
	const gchar *kind;
	const gchar *key;

	c = g_new0(Condition, 1);
	c->kind = COND_UNKNOWN;
	kind = matrix_json_object_get_string(object, "kind");
	key = matrix_json_object_get_string(object, "key");
	if (kind == NULL)
		return c;

	if (strcmp(kind, "event_match") == 0)
	{
		const gchar *pattern;

		pattern = matrix_json_object_get_string(object, "pattern");
		if (key == NULL || pattern == NULL || strlen(pattern) > MATRIX_PUSH_RULES_MAX_PATTERN_LEN ||
		    strlen(key) > 1024 || (c->path = split_key(key)) == NULL)
			return c;
		c->is_body = g_strv_length(c->path) == 2 && strcmp(c->path[0], "content") == 0 &&
		             strcmp(c->path[1], "body") == 0;
		c->pattern = g_strdup(pattern);
		c->kind = COND_EVENT_MATCH;
	}
	else if (strcmp(kind, "event_property_is") == 0 || strcmp(kind, "event_property_contains") == 0)
	{
		JsonNode *value;

		value = json_object_get_member(object, "value");
		if (key == NULL || strlen(key) > 1024 || !is_exact_value(value) || (c->path = split_key(key)) == NULL)
			return c;
		c->value = json_node_copy(value);
		c->kind = strcmp(kind, "event_property_is") == 0 ? COND_PROPERTY_IS : COND_PROPERTY_CONTAINS;
	}
	else if (strcmp(kind, "contains_display_name") == 0)
		c->kind = COND_CONTAINS_DISPLAY_NAME;
	else if (strcmp(kind, "room_member_count") == 0)
	{
		const gchar *is;
		const gchar *digits;
		gchar *end;
		guint64 n;

		is = matrix_json_object_get_string(object, "is");
		if (is == NULL || strlen(is) > 32)
			return c;
		digits = is;
		c->cmp = CMP_EQ;
		if (g_str_has_prefix(is, "=="))
			digits = is + 2;
		else if (g_str_has_prefix(is, "<="))
			c->cmp = CMP_LE, digits = is + 2;
		else if (g_str_has_prefix(is, ">="))
			c->cmp = CMP_GE, digits = is + 2;
		else if (*is == '<')
			c->cmp = CMP_LT, digits = is + 1;
		else if (*is == '>')
			c->cmp = CMP_GT, digits = is + 1;
		if (*digits < '0' || *digits > '9')
			return c;
		n = g_ascii_strtoull(digits, &end, 10);
		if (*end != '\0' || n > G_MAXINT32)
			return c;
		c->count = (gint64)n;
		c->kind = COND_MEMBER_COUNT;
	}
	else if (strcmp(kind, "sender_notification_permission") == 0)
	{
		if (key == NULL || *key == '\0' || strlen(key) > 255)
			return c;
		c->perm_key = g_strdup(key);
		c->kind = COND_SENDER_PERMISSION;
	}
	return c;
}

/* ── MatrixPushRule ──────────────────────────────────────────────────── */

struct _MatrixPushRule
{
	GObject            parent_instance;

	MatrixPushRuleKind kind;
	gchar             *rule_id;
	gboolean           is_default;
	gboolean           enabled;
	gchar             *pattern;      /* content rules */
	JsonArray         *conditions_json;
	JsonArray         *actions_json;
	GPtrArray         *conditions;   /* Condition* */
	gboolean           notify;
	gboolean           highlight;
	gchar             *sound;
	gchar             *regex_src;    /* content rules: regex cache */
	GRegex            *regex;
};

G_DEFINE_FINAL_TYPE(MatrixPushRule, matrix_push_rule, G_TYPE_OBJECT)

static void
matrix_push_rule_finalize(
	GObject *object
){
	MatrixPushRule *self;

	self = MATRIX_PUSH_RULE(object);
	g_free(self->rule_id);
	g_free(self->pattern);
	if (self->conditions_json != NULL)
		json_array_unref(self->conditions_json);
	if (self->actions_json != NULL)
		json_array_unref(self->actions_json);
	g_ptr_array_unref(self->conditions);
	g_free(self->sound);
	g_free(self->regex_src);
	if (self->regex != NULL)
		g_regex_unref(self->regex);
	G_OBJECT_CLASS(matrix_push_rule_parent_class)->finalize(object);
}

static void
matrix_push_rule_class_init(
	MatrixPushRuleClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_push_rule_finalize;
}

static void
matrix_push_rule_init(
	MatrixPushRule *self
){
	self->conditions = g_ptr_array_new_with_free_func(condition_free);
}

/* A deep copy of @array (the source tree belongs to the account data). */
static JsonArray *
array_copy(
	JsonArray *array
){
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(JsonNode) copy = NULL;

	node = json_node_new(JSON_NODE_ARRAY);
	json_node_set_array(node, array);
	copy = json_node_copy(node);
	return json_array_ref(json_node_get_array(copy));
}

/* Interprets the actions: notify, highlight and sound tweaks. */
static void
parse_actions(
	MatrixPushRule *self
){
	guint i;

	for (i = 0; i < json_array_get_length(self->actions_json) && i < 64; i++)
	{
		JsonNode *element;

		element = json_array_get_element(self->actions_json, i);
		if (JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING)
		{
			/* "dont_notify" and "coalesce" are legacy no-ops. */
			if (g_strcmp0(json_node_get_string(element), "notify") == 0)
				self->notify = TRUE;
		}
		else if (JSON_NODE_HOLDS_OBJECT(element))
		{
			JsonObject *tweak;
			const gchar *name;
			JsonNode *value;

			tweak = json_node_get_object(element);
			name = matrix_json_object_get_string(tweak, "set_tweak");
			value = json_object_get_member(tweak, "value");
			if (g_strcmp0(name, "highlight") == 0)
				self->highlight = value == NULL ? TRUE : matrix_json_get_bool(tweak, "value", FALSE);
			else if (g_strcmp0(name, "sound") == 0 && value != NULL && JSON_NODE_HOLDS_VALUE(value) &&
			         json_node_get_value_type(value) == G_TYPE_STRING &&
			         strlen(json_node_get_string(value)) <= 255)
			{
				g_free(self->sound);
				self->sound = g_strdup(json_node_get_string(value));
			}
		}
	}
}

/* Builds a rule from its JSON; NULL when it is malformed. */
static MatrixPushRule *
rule_parse(
	MatrixPushRuleKind kind,
	JsonObject        *object
){
	g_autoptr(MatrixPushRule) self = NULL;
	const gchar *rule_id;
	JsonArray *actions;
	JsonArray *conditions;
	guint i;

	rule_id = matrix_json_object_get_string(object, "rule_id");
	actions = matrix_json_get_array(object, "actions");
	if (rule_id == NULL || *rule_id == '\0' || strlen(rule_id) > MAX_RULE_ID_LEN ||
	    !g_utf8_validate(rule_id, -1, NULL) || actions == NULL)
		return NULL;
	self = g_object_new(MATRIX_TYPE_PUSH_RULE, NULL);
	self->kind = kind;
	self->rule_id = g_strdup(rule_id);
	self->is_default = matrix_json_get_bool(object, "default", FALSE);
	self->enabled = matrix_json_get_bool(object, "enabled", TRUE);
	self->actions_json = array_copy(actions);
	parse_actions(self);

	if (kind == MATRIX_PUSH_RULE_KIND_CONTENT)
	{
		const gchar *pattern;

		/* A content rule without a pattern can never match. */
		pattern = matrix_json_object_get_string(object, "pattern");
		if (pattern != NULL && strlen(pattern) <= MATRIX_PUSH_RULES_MAX_PATTERN_LEN)
			self->pattern = g_strdup(pattern);
		else
			self->enabled = FALSE;
	}
	conditions = matrix_json_get_array(object, "conditions");
	if (conditions != NULL)
	{
		self->conditions_json = array_copy(conditions);
		for (i = 0; i < json_array_get_length(conditions); i++)
		{
			JsonNode *element;

			element = json_array_get_element(conditions, i);
			if (i >= MAX_CONDITIONS || !JSON_NODE_HOLDS_OBJECT(element))
			{
				/* Too many or malformed: never match. */
				Condition *never;

				never = g_new0(Condition, 1);
				never->kind = COND_UNKNOWN;
				g_ptr_array_add(self->conditions, never);
				break;
			}
			g_ptr_array_add(self->conditions, condition_parse(json_node_get_object(element)));
		}
	}
	else
		self->conditions_json = json_array_new();
	return g_steal_pointer(&self);
}

/**
 * matrix_push_rule_get_kind:
 * @self: a #MatrixPushRule
 *
 * Returns: the rule's kind
 */
MatrixPushRuleKind
matrix_push_rule_get_kind(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), MATRIX_PUSH_RULE_KIND_UNDERRIDE);
	return self->kind;
}

/**
 * matrix_push_rule_get_rule_id:
 * @self: a #MatrixPushRule
 *
 * Returns: the rule id (`.m.rule.*` for default rules, a room id for
 *   room rules, a user id for sender rules)
 */
const gchar *
matrix_push_rule_get_rule_id(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), NULL);
	return self->rule_id;
}

/**
 * matrix_push_rule_is_default:
 * @self: a #MatrixPushRule
 *
 * Returns: whether this is a server-default rule
 */
gboolean
matrix_push_rule_is_default(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), FALSE);
	return self->is_default;
}

/**
 * matrix_push_rule_is_enabled:
 * @self: a #MatrixPushRule
 *
 * Returns: whether the rule is enabled
 */
gboolean
matrix_push_rule_is_enabled(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), FALSE);
	return self->enabled;
}

/**
 * matrix_push_rule_get_pattern:
 * @self: a #MatrixPushRule
 *
 * Returns: (nullable): the glob of a content rule, or %NULL
 */
const gchar *
matrix_push_rule_get_pattern(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), NULL);
	return self->pattern;
}

/**
 * matrix_push_rule_get_conditions:
 * @self: a #MatrixPushRule
 *
 * Returns: (transfer none): the conditions as received (empty for
 *   content, room and sender rules); untrusted
 */
JsonArray *
matrix_push_rule_get_conditions(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), NULL);
	return self->conditions_json;
}

/**
 * matrix_push_rule_get_actions:
 * @self: a #MatrixPushRule
 *
 * Returns: (transfer none): the actions as received; untrusted
 */
JsonArray *
matrix_push_rule_get_actions(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), NULL);
	return self->actions_json;
}

/**
 * matrix_push_rule_get_notify:
 * @self: a #MatrixPushRule
 *
 * Returns: whether the rule's actions include `notify`
 */
gboolean
matrix_push_rule_get_notify(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), FALSE);
	return self->notify;
}

/**
 * matrix_push_rule_get_highlight:
 * @self: a #MatrixPushRule
 *
 * Returns: whether the rule sets the `highlight` tweak
 */
gboolean
matrix_push_rule_get_highlight(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), FALSE);
	return self->highlight;
}

/**
 * matrix_push_rule_get_sound:
 * @self: a #MatrixPushRule
 *
 * Returns: (nullable): the `sound` tweak, or %NULL
 */
const gchar *
matrix_push_rule_get_sound(
	MatrixPushRule *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULE(self), NULL);
	return self->sound;
}

/* ── Matching helpers ────────────────────────────────────────────────── */

/*
 * glob_to_regex:
 * A glob ('*' any run, '?' one character, everything else literal) as a
 * regex source.  @words: match a substring between word boundaries
 * (characters outside [A-Za-z0-9_]); otherwise the whole value.
 */
static gchar *
glob_to_regex(
	const gchar *glob,
	gboolean     words
){
	GString *out;
	const gchar *p;
	gboolean last_star;

	out = g_string_new(words ? "(?<![A-Za-z0-9_])" : "\\A");
	last_star = FALSE;
	for (p = glob; *p != '\0'; p = g_utf8_next_char(p))
	{
		if (*p == '*')
		{
			/* Runs of '*' collapse: fewer backtracking points. */
			if (!last_star)
				g_string_append(out, ".*");
			last_star = TRUE;
			continue;
		}
		last_star = FALSE;
		if (*p == '?')
			g_string_append_c(out, '.');
		else
		{
			g_autofree gchar *escaped = NULL;

			escaped = g_regex_escape_string(p, (gint)(g_utf8_next_char(p) - p));
			g_string_append(out, escaped);
		}
	}
	g_string_append(out, words ? "(?![A-Za-z0-9_])" : "\\z");
	return g_string_free(out, FALSE);
}

/* Compiles (or reuses) the cached regex for @src. */
static GRegex *
cached_regex(
	gchar      **cache_src,
	GRegex     **cache,
	const gchar *src
){
	if (*cache != NULL && g_strcmp0(*cache_src, src) == 0)
		return *cache;
	g_clear_pointer(cache, g_regex_unref);
	g_free(*cache_src);
	*cache_src = g_strdup(src);
	*cache = g_regex_new(src, G_REGEX_CASELESS | G_REGEX_DOTALL | G_REGEX_OPTIMIZE, 0, NULL);
	return *cache;
}

/* Whether @value matches @regex (bounded input). */
static gboolean
regex_matches(
	GRegex      *regex,
	const gchar *value
){
	gsize len;

	if (regex == NULL || value == NULL)
		return FALSE;
	len = strlen(value);
	if (len > MAX_BODY_LEN)
	{
		/* Cut at a character boundary. */
		const gchar *end;

		end = g_utf8_find_prev_char(value, value + MAX_BODY_LEN + 1);
		len = end != NULL ? (gsize)(end - value) : 0;
	}
	return g_regex_match_full(regex, value, (gssize)len, 0, 0, NULL, NULL);
}

/* Follows @path through the event JSON; NULL if absent. */
static JsonNode *
lookup_path(
	JsonObject *event,
	gchar     **path
){
	JsonObject *current;
	JsonNode *node;
	guint i;

	if (path == NULL || path[0] == NULL)
		return NULL;
	current = event;
	node = NULL;
	for (i = 0; path[i] != NULL; i++)
	{
		if (current == NULL)
			return NULL;
		node = json_object_get_member(current, path[i]);
		if (node == NULL)
			return NULL;
		current = JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
	}
	return node;
}

/* Exact equality of two scalar JSON values (string, int, bool, null). */
static gboolean
values_equal(
	JsonNode *a,
	JsonNode *b
){
	GType type;

	if (!is_exact_value(a) || !is_exact_value(b))
		return FALSE;
	if (JSON_NODE_HOLDS_NULL(a) || JSON_NODE_HOLDS_NULL(b))
		return JSON_NODE_HOLDS_NULL(a) && JSON_NODE_HOLDS_NULL(b);
	type = json_node_get_value_type(a);
	if (type != json_node_get_value_type(b))
		return FALSE;
	if (type == G_TYPE_STRING)
		return g_strcmp0(json_node_get_string(a), json_node_get_string(b)) == 0;
	if (type == G_TYPE_INT64)
		return json_node_get_int(a) == json_node_get_int(b);
	return json_node_get_boolean(a) == json_node_get_boolean(b);
}

/* The evaluation context of one event. */
typedef struct
{
	JsonObject  *event;
	MatrixRoom  *room;
	const gchar *user_id;
	gchar       *localpart;
	const gchar *sender;
	const gchar *room_id;      /* the event's room: JSON, else the room's */
	JsonNode    *room_id_node; /* owned: @room_id when the JSON lacks it */
} Context;

/*
 * ctx_lookup:
 *
 * lookup_path() over the event, except that a top-level `room_id` the
 * event JSON does not carry (every /sync timeline event: the room is the
 * key of the batch, not a field) resolves to the room's id.  Without
 * this, room-scoped override/underride rules (`event_match room_id`,
 * what a room mute is) never matched a synced event.
 */
static JsonNode *
ctx_lookup(
	Context *ctx,
	gchar  **path
){
	JsonNode *node;

	node = lookup_path(ctx->event, path);
	if (node == NULL && ctx->room_id_node != NULL && path != NULL && path[0] != NULL &&
	    strcmp(path[0], "room_id") == 0 && path[1] == NULL)
		return ctx->room_id_node;
	return node;
}

/* Substitutes the default rules' user placeholders. */
static const gchar *
fill_placeholder(
	Context     *ctx,
	const gchar *text
){
	if (g_strcmp0(text, USER_ID_PLACEHOLDER) == 0)
		return ctx->user_id;
	if (g_strcmp0(text, LOCALPART_PLACEHOLDER) == 0)
		return ctx->localpart;
	return text;
}

/* The body to match content rules and display names against. */
static const gchar *
event_body(
	Context *ctx
){
	JsonNode *node;
	gchar *path[3] = { (gchar *)"content", (gchar *)"body", NULL };

	node = lookup_path(ctx->event, path);
	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING)
		return NULL;
	return json_node_get_string(node);
}

static gboolean
condition_holds(
	Condition *c,
	Context   *ctx
){
	JsonNode *node;

	switch (c->kind)
	{
	case COND_EVENT_MATCH:
	{
		g_autofree gchar *src = NULL;
		const gchar *pattern;

		node = ctx_lookup(ctx, c->path);
		pattern = fill_placeholder(ctx, c->pattern);
		if (pattern == NULL || node == NULL || !JSON_NODE_HOLDS_VALUE(node) ||
		    json_node_get_value_type(node) != G_TYPE_STRING)
			return FALSE;
		src = glob_to_regex(pattern, c->is_body);
		return regex_matches(cached_regex(&c->regex_src, &c->regex, src), json_node_get_string(node));
	}
	case COND_PROPERTY_IS:
	{
		g_autoptr(JsonNode) filled = NULL;
		JsonNode *expected;

		node = ctx_lookup(ctx, c->path);
		expected = c->value;
		if (JSON_NODE_HOLDS_VALUE(expected) && json_node_get_value_type(expected) == G_TYPE_STRING &&
		    fill_placeholder(ctx, json_node_get_string(expected)) != json_node_get_string(expected))
		{
			const gchar *text;

			text = fill_placeholder(ctx, json_node_get_string(expected));
			if (text == NULL)
				return FALSE;
			filled = json_node_new(JSON_NODE_VALUE);
			json_node_set_string(filled, text);
			expected = filled;
		}
		return node != NULL && values_equal(node, expected);
	}
	case COND_PROPERTY_CONTAINS:
	{
		g_autoptr(JsonNode) filled = NULL;
		JsonNode *expected;
		JsonArray *array;
		guint i;

		node = ctx_lookup(ctx, c->path);
		if (node == NULL || !JSON_NODE_HOLDS_ARRAY(node))
			return FALSE;
		expected = c->value;
		if (JSON_NODE_HOLDS_VALUE(expected) && json_node_get_value_type(expected) == G_TYPE_STRING &&
		    fill_placeholder(ctx, json_node_get_string(expected)) != json_node_get_string(expected))
		{
			const gchar *text;

			text = fill_placeholder(ctx, json_node_get_string(expected));
			if (text == NULL)
				return FALSE;
			filled = json_node_new(JSON_NODE_VALUE);
			json_node_set_string(filled, text);
			expected = filled;
		}
		array = json_node_get_array(node);
		for (i = 0; i < json_array_get_length(array) && i < 10000; i++)
			if (values_equal(json_array_get_element(array, i), expected))
				return TRUE;
		return FALSE;
	}
	case COND_CONTAINS_DISPLAY_NAME:
	{
		g_autofree gchar *escaped = NULL;
		g_autofree gchar *src = NULL;
		g_autoptr(GRegex) regex = NULL;
		MatrixRoomMember *member;
		const gchar *name;

		if (ctx->room == NULL || ctx->user_id == NULL)
			return FALSE;
		member = matrix_room_get_member(ctx->room, ctx->user_id);
		name = member != NULL ? matrix_room_member_get_raw_display_name(member) : NULL;
		if (name == NULL || *name == '\0')
			return FALSE;
		escaped = g_regex_escape_string(name, -1);
		src = g_strconcat("(?<![A-Za-z0-9_])", escaped, "(?![A-Za-z0-9_])", NULL);
		regex = g_regex_new(src, G_REGEX_CASELESS | G_REGEX_DOTALL, 0, NULL);
		return regex_matches(regex, event_body(ctx));
	}
	case COND_MEMBER_COUNT:
	{
		gint64 n;

		if (ctx->room == NULL)
			return FALSE;
		n = matrix_room_get_joined_member_count(ctx->room);
		switch (c->cmp)
		{
		case CMP_LT: return n < c->count;
		case CMP_GT: return n > c->count;
		case CMP_LE: return n <= c->count;
		case CMP_GE: return n >= c->count;
		case CMP_EQ:
		default:     return n == c->count;
		}
	}
	case COND_SENDER_PERMISSION:
	{
		JsonObject *notifications;
		gint64 required;

		if (ctx->room == NULL || ctx->sender == NULL)
			return FALSE;
		required = 50;
		notifications = matrix_json_get_object(matrix_room_get_power_levels(ctx->room), "notifications");
		if (notifications != NULL && !matrix_json_object_get_int(notifications, c->perm_key, &required))
			required = 50;
		return matrix_room_get_user_power_level(ctx->room, ctx->sender) >= required;
	}
	case COND_UNKNOWN:
	default:
		return FALSE;
	}
}

static gboolean
rule_matches(
	MatrixPushRule *rule,
	Context        *ctx
){
	guint i;

	switch (rule->kind)
	{
	case MATRIX_PUSH_RULE_KIND_CONTENT:
	{
		g_autofree gchar *src = NULL;
		const gchar *pattern;

		pattern = fill_placeholder(ctx, rule->pattern);
		if (pattern == NULL)
			return FALSE;
		src = glob_to_regex(pattern, TRUE);
		return regex_matches(cached_regex(&rule->regex_src, &rule->regex, src), event_body(ctx));
	}
	case MATRIX_PUSH_RULE_KIND_ROOM:
		return g_strcmp0(ctx->room_id, rule->rule_id) == 0;
	case MATRIX_PUSH_RULE_KIND_SENDER:
		return g_strcmp0(ctx->sender, rule->rule_id) == 0;
	case MATRIX_PUSH_RULE_KIND_OVERRIDE:
	case MATRIX_PUSH_RULE_KIND_UNDERRIDE:
	default:
		for (i = 0; i < rule->conditions->len; i++)
			if (!condition_holds(g_ptr_array_index(rule->conditions, i), ctx))
				return FALSE;
		return TRUE;
	}
}

/* ── MatrixPushRules ─────────────────────────────────────────────────── */

struct _MatrixPushRules
{
	GObject    parent_instance;

	GPtrArray *rules;            /* MatrixPushRule*, evaluation order */
	gboolean   server_default;   /* the built-in defaults, not m.push_rules */
};

static void matrix_push_rules_list_model_init(GListModelInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixPushRules, matrix_push_rules, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(G_TYPE_LIST_MODEL, matrix_push_rules_list_model_init))

static GType
matrix_push_rules_get_item_type(
	GListModel *model
){
	return MATRIX_TYPE_PUSH_RULE;
}

static guint
matrix_push_rules_get_n_items(
	GListModel *model
){
	return MATRIX_PUSH_RULES(model)->rules->len;
}

static gpointer
matrix_push_rules_get_item(
	GListModel *model,
	guint       position
){
	MatrixPushRules *self;

	self = MATRIX_PUSH_RULES(model);
	if (position >= self->rules->len)
		return NULL;
	return g_object_ref(g_ptr_array_index(self->rules, position));
}

static void
matrix_push_rules_list_model_init(
	GListModelInterface *iface
){
	iface->get_item_type = matrix_push_rules_get_item_type;
	iface->get_n_items = matrix_push_rules_get_n_items;
	iface->get_item = matrix_push_rules_get_item;
}

static void
matrix_push_rules_finalize(
	GObject *object
){
	g_ptr_array_unref(MATRIX_PUSH_RULES(object)->rules);
	G_OBJECT_CLASS(matrix_push_rules_parent_class)->finalize(object);
}

static void
matrix_push_rules_class_init(
	MatrixPushRulesClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_push_rules_finalize;
}

static void
matrix_push_rules_init(
	MatrixPushRules *self
){
	self->rules = g_ptr_array_new_with_free_func(g_object_unref);
}

/*
 * The server-default rules of the client-server spec v1.17 ("Predefined
 * rules"), in order.  The two placeholders stand for the user's Matrix
 * ID and its localpart and are filled in during evaluation.
 */
static const gchar default_rules_json[] =
"{\"global\":{"
"\"override\":["
 "{\"rule_id\":\".m.rule.master\",\"default\":true,\"enabled\":false,\"conditions\":[],\"actions\":[]},"
 "{\"rule_id\":\".m.rule.suppress_notices\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"content.msgtype\",\"pattern\":\"m.notice\"}],\"actions\":[]},"
 "{\"rule_id\":\".m.rule.invite_for_me\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.member\"},"
  "{\"kind\":\"event_match\",\"key\":\"content.membership\",\"pattern\":\"invite\"},"
  "{\"kind\":\"event_match\",\"key\":\"state_key\",\"pattern\":\"\\u0001user_id\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"default\"}]},"
 "{\"rule_id\":\".m.rule.member_event\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.member\"}],\"actions\":[]},"
 "{\"rule_id\":\".m.rule.is_user_mention\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_property_contains\",\"key\":\"content.m\\\\.mentions.user_ids\",\"value\":\"\\u0001user_id\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"default\"},{\"set_tweak\":\"highlight\"}]},"
 "{\"rule_id\":\".m.rule.contains_display_name\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"contains_display_name\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"default\"},{\"set_tweak\":\"highlight\"}]},"
 "{\"rule_id\":\".m.rule.is_room_mention\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_property_is\",\"key\":\"content.m\\\\.mentions.room\",\"value\":true},"
  "{\"kind\":\"sender_notification_permission\",\"key\":\"room\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"highlight\"}]},"
 "{\"rule_id\":\".m.rule.roomnotif\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"content.body\",\"pattern\":\"@room\"},"
  "{\"kind\":\"sender_notification_permission\",\"key\":\"room\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"highlight\"}]},"
 "{\"rule_id\":\".m.rule.tombstone\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.tombstone\"},"
  "{\"kind\":\"event_match\",\"key\":\"state_key\",\"pattern\":\"\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"highlight\"}]},"
 "{\"rule_id\":\".m.rule.reaction\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.reaction\"}],\"actions\":[]},"
 "{\"rule_id\":\".m.rule.server_acl\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.server_acl\"},"
  "{\"kind\":\"event_match\",\"key\":\"state_key\",\"pattern\":\"\"}],\"actions\":[]},"
 "{\"rule_id\":\".m.rule.suppress_edits\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_property_is\",\"key\":\"content.m\\\\.relates_to.rel_type\",\"value\":\"m.replace\"}],"
  "\"actions\":[]}"
"],"
"\"content\":["
 "{\"rule_id\":\".m.rule.contains_user_name\",\"default\":true,\"enabled\":true,\"pattern\":\"\\u0001localpart\","
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"default\"},{\"set_tweak\":\"highlight\"}]}"
"],"
"\"room\":[],"
"\"sender\":[],"
"\"underride\":["
 "{\"rule_id\":\".m.rule.call\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.call.invite\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"ring\"}]},"
 "{\"rule_id\":\".m.rule.encrypted_room_one_to_one\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"room_member_count\",\"is\":\"2\"},"
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.encrypted\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"default\"}]},"
 "{\"rule_id\":\".m.rule.room_one_to_one\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"room_member_count\",\"is\":\"2\"},"
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.message\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"default\"}]},"
 "{\"rule_id\":\".m.rule.message\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.message\"}],\"actions\":[\"notify\"]},"
 "{\"rule_id\":\".m.rule.encrypted\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.encrypted\"}],\"actions\":[\"notify\"]},"
 "{\"rule_id\":\".m.rule.poll_start_one_to_one\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"room_member_count\",\"is\":\"2\"},"
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.poll.start\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"default\"}]},"
 "{\"rule_id\":\".m.rule.poll_start\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.poll.start\"}],\"actions\":[\"notify\"]},"
 "{\"rule_id\":\".m.rule.poll_end_one_to_one\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"room_member_count\",\"is\":\"2\"},"
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.poll.end\"}],"
  "\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"default\"}]},"
 "{\"rule_id\":\".m.rule.poll_end\",\"default\":true,\"enabled\":true,\"conditions\":["
  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.poll.end\"}],\"actions\":[\"notify\"]}"
"]}}";

/* Parses an m.push_rules content into a fresh rule array. */
static GPtrArray *
parse_ruleset(
	JsonObject *content,
	GError    **error
){
	g_autoptr(GPtrArray) rules = NULL;
	JsonObject *global;
	guint k;

	global = matrix_json_get_object(content, "global");
	if (global == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "m.push_rules has no global ruleset");
		return NULL;
	}
	rules = g_ptr_array_new_with_free_func(g_object_unref);
	for (k = 0; k < G_N_ELEMENTS(kind_names); k++)
	{
		JsonArray *list;
		guint i;

		list = matrix_json_get_array(global, kind_names[k]);
		for (i = 0; list != NULL && i < json_array_get_length(list); i++)
		{
			JsonNode *element;
			MatrixPushRule *rule;

			if (rules->len >= MATRIX_PUSH_RULES_MAX_RULES)
				break;
			element = json_array_get_element(list, i);
			if (!JSON_NODE_HOLDS_OBJECT(element))
				continue;
			rule = rule_parse((MatrixPushRuleKind)k, json_node_get_object(element));
			if (rule == NULL)
			{
				g_debug("Skipping a malformed %s push rule", kind_names[k]);
				continue;
			}
			g_ptr_array_add(rules, rule);
		}
	}
	return g_steal_pointer(&rules);
}

gboolean
matrix_push_rules_load_internal(
	MatrixPushRules *self,
	JsonObject      *content,
	GError         **error
){
	g_autoptr(GPtrArray) rules = NULL;
	g_autoptr(GPtrArray) old = NULL;
	guint removed;

	if (content == NULL)
	{
		g_autoptr(JsonNode) defaults = NULL;

		defaults = json_from_string(default_rules_json, NULL);
		g_assert(defaults != NULL);
		rules = parse_ruleset(json_node_get_object(defaults), NULL);
		self->server_default = TRUE;
	}
	else
	{
		rules = parse_ruleset(content, error);
		if (rules == NULL)
			return FALSE;
		self->server_default = FALSE;
	}
	old = self->rules;
	removed = old->len;
	self->rules = g_steal_pointer(&rules);
	if (removed > 0 || self->rules->len > 0)
		g_list_model_items_changed(G_LIST_MODEL(self), 0, removed, self->rules->len);
	return TRUE;
}

/**
 * matrix_push_rules_new:
 *
 * Creates a rule set holding the spec's server-default rules (what the
 * homeserver starts every account with).
 *
 * Returns: (transfer full): a new #MatrixPushRules
 */
MatrixPushRules *
matrix_push_rules_new(void)
{
	MatrixPushRules *self;

	self = g_object_new(MATRIX_TYPE_PUSH_RULES, NULL);
	matrix_push_rules_load_internal(self, NULL, NULL);
	return self;
}

/**
 * matrix_push_rules_new_from_json:
 * @content: an `m.push_rules` account data content
 * @error: return location for a #GError
 *
 * Parses @content.  Malformed rules are skipped; a content without a
 * `global` ruleset is %MATRIX_ERROR_PROTOCOL.
 *
 * Returns: (transfer full) (nullable): the rules, or %NULL
 */
MatrixPushRules *
matrix_push_rules_new_from_json(
	JsonObject *content,
	GError    **error
){
	g_autoptr(MatrixPushRules) self = NULL;

	g_return_val_if_fail(content != NULL, NULL);
	self = g_object_new(MATRIX_TYPE_PUSH_RULES, NULL);
	if (!matrix_push_rules_load_internal(self, content, error))
		return NULL;
	return g_steal_pointer(&self);
}

/**
 * matrix_push_rules_is_server_default:
 * @self: a #MatrixPushRules
 *
 * Returns: %TRUE while @self holds the built-in default rules (no
 *   `m.push_rules` seen yet)
 */
gboolean
matrix_push_rules_is_server_default(
	MatrixPushRules *self
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULES(self), FALSE);
	return self->server_default;
}

/**
 * matrix_push_rules_lookup:
 * @self: a #MatrixPushRules
 * @kind: the rule kind
 * @rule_id: the rule id
 *
 * Returns: (transfer none) (nullable): the rule, or %NULL
 */
MatrixPushRule *
matrix_push_rules_lookup(
	MatrixPushRules   *self,
	MatrixPushRuleKind kind,
	const gchar       *rule_id
){
	guint i;

	g_return_val_if_fail(MATRIX_IS_PUSH_RULES(self), NULL);
	g_return_val_if_fail(rule_id != NULL, NULL);
	for (i = 0; i < self->rules->len; i++)
	{
		MatrixPushRule *rule;

		rule = g_ptr_array_index(self->rules, i);
		if (rule->kind == kind && strcmp(rule->rule_id, rule_id) == 0)
			return rule;
	}
	return NULL;
}

/**
 * matrix_push_rules_get_keywords:
 * @self: a #MatrixPushRules
 *
 * The user's keywords: the patterns of non-default content rules.
 *
 * Returns: (transfer full) (array zero-terminated=1): the keywords
 */
gchar **
matrix_push_rules_get_keywords(
	MatrixPushRules *self
){
	GPtrArray *out;
	guint i;

	g_return_val_if_fail(MATRIX_IS_PUSH_RULES(self), NULL);
	out = g_ptr_array_new();
	for (i = 0; i < self->rules->len; i++)
	{
		MatrixPushRule *rule;

		rule = g_ptr_array_index(self->rules, i);
		if (rule->kind == MATRIX_PUSH_RULE_KIND_CONTENT && !rule->is_default && rule->pattern != NULL)
			g_ptr_array_add(out, g_strdup(rule->pattern));
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/* Whether an enabled rule of @kind / @rule_id exists that does not notify. */
static gboolean
has_silent_rule(
	MatrixPushRules   *self,
	MatrixPushRuleKind kind,
	const gchar       *rule_id
){
	guint i;

	for (i = 0; i < self->rules->len; i++)
	{
		MatrixPushRule *rule;

		rule = g_ptr_array_index(self->rules, i);
		if (rule->kind == kind && rule->enabled && !rule->notify && strcmp(rule->rule_id, rule_id) == 0)
			return TRUE;
	}
	return FALSE;
}

/**
 * matrix_push_rules_is_room_muted:
 * @self: a #MatrixPushRules
 * @room_id: a room id
 *
 * Returns: whether @room_id is muted: an enabled, non-notifying override
 *   or room rule with the room id as its rule id (what
 *   matrix_client_set_room_muted_async() creates)
 */
gboolean
matrix_push_rules_is_room_muted(
	MatrixPushRules *self,
	const gchar     *room_id
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULES(self), FALSE);
	g_return_val_if_fail(room_id != NULL, FALSE);
	return has_silent_rule(self, MATRIX_PUSH_RULE_KIND_OVERRIDE, room_id) ||
	       has_silent_rule(self, MATRIX_PUSH_RULE_KIND_ROOM, room_id);
}

/**
 * matrix_push_rules_is_user_muted:
 * @self: a #MatrixPushRules
 * @user_id: a user id
 *
 * Returns: whether an enabled, non-notifying sender rule exists for
 *   @user_id
 */
gboolean
matrix_push_rules_is_user_muted(
	MatrixPushRules *self,
	const gchar     *user_id
){
	g_return_val_if_fail(MATRIX_IS_PUSH_RULES(self), FALSE);
	g_return_val_if_fail(user_id != NULL, FALSE);
	return has_silent_rule(self, MATRIX_PUSH_RULE_KIND_SENDER, user_id);
}

/**
 * matrix_push_rules_evaluate:
 * @self: a #MatrixPushRules
 * @event: the event (an encrypted event is evaluated as its decrypted
 *   plaintext once decrypted)
 * @room: (nullable): the room it belongs to (for member counts, display
 *   names and power levels; conditions that need it fail without it)
 * @own_user_id: (nullable): the user the rules belong to (default: the
 *   room's client's user)
 *
 * Runs the rules over @event: the first enabled rule whose conditions
 * hold decides.  Without a match the result does not notify.
 *
 * Room-scoped rules (`room` kind rules, and `event_match` / property
 * conditions on the top-level `room_id`, which is how a room mute is
 * written) use the event's `room_id` when its JSON carries one, and
 * otherwise @room's id (or the room the event was parsed for): /sync
 * timeline events carry no `room_id`.
 *
 * Returns: (transfer full): the result
 */
MatrixPushResult *
matrix_push_rules_evaluate(
	MatrixPushRules *self,
	MatrixEvent     *event,
	MatrixRoom      *room,
	const gchar     *own_user_id
){
	MatrixPushResult *result;
	MatrixEvent *subject;
	Context ctx;
	guint i;

	g_return_val_if_fail(MATRIX_IS_PUSH_RULES(self), NULL);
	g_return_val_if_fail(MATRIX_IS_EVENT(event), NULL);
	g_return_val_if_fail(room == NULL || MATRIX_IS_ROOM(room), NULL);

	/* Decrypted events are judged by their plaintext. */
	subject = event;
	if (MATRIX_IS_ENCRYPTED_EVENT(event) &&
	    matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)) != NULL)
		subject = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));

	memset(&ctx, 0, sizeof(ctx));
	ctx.event = matrix_event_get_object_internal(subject);
	ctx.room = room;
	ctx.user_id = own_user_id != NULL ? own_user_id
	            : room != NULL ? matrix_room_get_own_user_id_internal(room) : NULL;
	ctx.sender = matrix_event_get_sender(subject);

	/* The room id: the event JSON's (the parser checked it agrees with
	 * the room it arrived in), else the room's, else the one the event
	 * was parsed for.  /sync timeline events carry no room_id. */
	ctx.room_id = ctx.event != NULL ? matrix_json_object_get_string(ctx.event, "room_id") : NULL;
	if (ctx.room_id == NULL)
	{
		ctx.room_id = room != NULL ? matrix_room_get_room_id(room) : NULL;
		if (ctx.room_id == NULL)
			ctx.room_id = matrix_event_get_room_id(subject);
		if (ctx.room_id == NULL)
			ctx.room_id = matrix_event_get_room_id(event);
		if (ctx.room_id != NULL)
		{
			ctx.room_id_node = json_node_new(JSON_NODE_VALUE);
			json_node_set_string(ctx.room_id_node, ctx.room_id);
		}
	}
	if (ctx.user_id != NULL && ctx.user_id[0] == '@' && strchr(ctx.user_id, ':') != NULL)
		ctx.localpart = g_strndup(ctx.user_id + 1, (gsize)(strchr(ctx.user_id, ':') - ctx.user_id - 1));

	result = push_result_new();
	for (i = 0; ctx.event != NULL && i < self->rules->len; i++)
	{
		MatrixPushRule *rule;

		rule = g_ptr_array_index(self->rules, i);
		if (!rule->enabled || !rule_matches(rule, &ctx))
			continue;
		result->notify = rule->notify;
		result->highlight = rule->notify && rule->highlight;
		result->sound = rule->notify ? g_strdup(rule->sound) : NULL;
		result->rule_id = g_strdup(rule->rule_id);
		result->kind = rule->kind;
		break;
	}
	g_free(ctx.localpart);
	g_clear_pointer(&ctx.room_id_node, json_node_unref);
	return result;
}

/* ── Unread counts ───────────────────────────────────────────────────── */

/*
 * own_position:
 *
 * The newest index in @timeline (of @n events) that the user has read in
 * the scope @wanted ("" for the main timeline, else a thread root), and
 * the time up to which the user read when a receipt's event is not
 * loaded:
 *
 * 1. every applicable receipt of ours, public or private: the unthreaded
 *    one, and the main-timeline one or the thread's own.  One whose event
 *    is loaded gives its position; one whose event is not (older than
 *    the loaded window, in a gap, or a thread reply only /relations
 *    brought) gives its timestamp instead;
 * 2. the fully-read marker, for the main timeline;
 * 3. the user's own newest non-state event in the scope: what the user
 *    sent from any device was read up to there.
 */
static gint64
own_position(
	MatrixRoom     *room,
	MatrixTimeline *timeline,
	guint           n,
	const gchar    *thread_id,
	const gchar    *wanted,
	const gchar    *user_id,
	gint64         *read_ts
){
	const gchar *markers[6];
	gint64 stamps[6];
	guint n_markers;
	gint64 start;
	guint i;
	gint t;

	/* 1. the receipts (and 2. the fully-read marker) to look for */
	n_markers = 0;
	*read_ts = -1;
	for (t = 0; t < 2; t++)
	{
		MatrixReceiptType type;
		const gchar *threads[2];
		guint j;

		type = t == 0 ? MATRIX_RECEIPT_TYPE_READ : MATRIX_RECEIPT_TYPE_READ_PRIVATE;
		threads[0] = "";                                    /* unthreaded */
		threads[1] = thread_id != NULL ? thread_id : "main";
		for (j = 0; j < 2; j++)
		{
			MatrixReceipt *receipt;

			receipt = matrix_room_get_own_receipt_internal(room, type, threads[j]);
			if (receipt == NULL || matrix_receipt_get_event_id(receipt) == NULL)
				continue;
			markers[n_markers] = matrix_receipt_get_event_id(receipt);
			stamps[n_markers] = matrix_receipt_get_ts(receipt);
			n_markers++;
		}
	}
	if (thread_id == NULL && matrix_room_get_fully_read(room) != NULL)
	{
		markers[n_markers] = matrix_room_get_fully_read(room);
		stamps[n_markers] = 0;                              /* no time of its own */
		n_markers++;
	}

	/* one pass from the newest event: the first marker or own event in
	 * scope that is met is the newest read position */
	start = -1;
	for (i = n; i > 0 && start < 0; i--)
	{
		g_autoptr(MatrixEvent) item = NULL;
		const gchar *event_id;
		guint k;

		item = g_list_model_get_item(G_LIST_MODEL(timeline), i - 1);
		if (matrix_event_is_local_echo(item))
			continue;
		event_id = matrix_event_get_event_id(item);
		for (k = 0; k < n_markers; k++)
			if (markers[k] != NULL && g_strcmp0(markers[k], event_id) == 0)
			{
				markers[k] = NULL;
				start = (gint64)(i - 1);
			}
		/* 3. our own newest event in the scope (a message, not state a
		 *    device of ours set by itself, such as a call membership) */
		if (start < 0 && !matrix_event_is_state(item) &&
		    g_strcmp0(matrix_event_get_sender(item), user_id) == 0 &&
		    strcmp(matrix_room_event_thread_internal(item), wanted) == 0)
			start = (gint64)(i - 1);
	}

	/* receipts whose event was not met: their time.  One met below the
	 * start was found too, but not reached by the pass, which stops at
	 * the newest position: look for it before taking its time. */
	for (i = 0; i < n_markers; i++)
	{
		if (markers[i] == NULL || stamps[i] <= 0)
			continue;
		if (matrix_timeline_lookup_event(timeline, markers[i]) != NULL)
			continue;
		*read_ts = MAX(*read_ts, stamps[i]);
	}
	return start;
}

/*
 * matrix_room_compute_unread_counts:
 * @room: a #MatrixRoom
 * @thread_id: (nullable): a thread root id, or %NULL for the main
 *   timeline (everything not in a thread)
 * @notifications: (out) (optional): events that notify
 * @highlights: (out) (optional): events that highlight
 *
 * Counts, over the loaded timeline, the events after the user's read
 * position that the client's push rules say notify or highlight.  The
 * read position is the newest of the user's read receipts (public or
 * private; threaded receipts for a thread, the unthreaded receipt
 * counting for every thread), the fully-read marker (main timeline) and
 * the user's own newest event in the same timeline or thread.  A receipt
 * whose event is not loaded still counts by its timestamp: events sent
 * before it are read.  The user's own events never count.  This is the
 * spec's client-side computation for encrypted rooms, whose server-side
 * counts cannot see the decrypted content; it works for any room.
 * Events before the loaded window are not seen.
 *
 * Returns: %TRUE when a read position was found (the counts are exact);
 *   %FALSE when the counts cover the whole loaded window
 */
gboolean
matrix_room_compute_unread_counts(
	MatrixRoom  *room,
	const gchar *thread_id,
	guint       *notifications,
	guint       *highlights
){
	MatrixClient *client;
	MatrixPushRules *rules;
	MatrixTimeline *timeline;
	const gchar *user_id;
	const gchar *wanted;
	gint64 start;
	gint64 read_ts;
	guint n_notify;
	guint n_highlight;
	guint n;
	guint i;

	g_return_val_if_fail(MATRIX_IS_ROOM(room), FALSE);
	if (notifications != NULL)
		*notifications = 0;
	if (highlights != NULL)
		*highlights = 0;
	client = matrix_room_get_client_internal(room);
	user_id = matrix_room_get_own_user_id_internal(room);
	if (client == NULL || user_id == NULL)
		return FALSE;
	rules = matrix_client_get_push_rules(client);
	timeline = matrix_room_get_timeline(room);
	n = g_list_model_get_n_items(G_LIST_MODEL(timeline));
	wanted = thread_id != NULL ? thread_id : "";

	/* 1. where the user read up to */
	start = own_position(room, timeline, n, thread_id, wanted, user_id, &read_ts);

	/* 2. evaluate what came after it */
	n_notify = 0;
	n_highlight = 0;
	for (i = (guint)(start + 1); i < n; i++)
	{
		g_autoptr(MatrixEvent) item = NULL;
		g_autoptr(MatrixPushResult) result = NULL;
		gint64 ts;

		item = g_list_model_get_item(G_LIST_MODEL(timeline), i);
		if (matrix_event_is_local_echo(item) || g_strcmp0(matrix_event_get_sender(item), user_id) == 0)
			continue;
		/* A thread root is part of the main timeline. */
		if (strcmp(matrix_room_event_thread_internal(item), wanted) != 0)
			continue;
		/* sent before a receipt whose event is not loaded: read */
		ts = matrix_event_get_origin_server_ts(item);
		if (read_ts > 0 && ts > 0 && ts <= read_ts)
			continue;
		result = matrix_push_rules_evaluate(rules, item, room, user_id);
		if (result->notify)
			n_notify++;
		if (result->highlight)
			n_highlight++;
	}
	if (notifications != NULL)
		*notifications = n_notify;
	if (highlights != NULL)
		*highlights = n_highlight;
	return start >= 0 || read_ts > 0;
}

/* ── Editing ─────────────────────────────────────────────────────────── */

/*
 * rule_path:
 * /_matrix/client/v3/pushrules/global/{kind}/{ruleId}[/{suffix}], or
 * NULL (with the callback already reported) for an invalid kind/rule id.
 */
static gchar *
rule_path(
	MatrixClient       *client,
	gpointer            tag,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	const gchar        *suffix,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *escaped = NULL;
	const gchar *kind_name;

	kind_name = matrix_push_rule_kind_to_string(kind);
	if (kind_name == NULL || rule_id == NULL || *rule_id == '\0' || strlen(rule_id) > MAX_RULE_ID_LEN ||
	    !g_utf8_validate(rule_id, -1, NULL))
	{
		g_task_report_new_error(client, callback, user_data, tag, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Invalid push rule kind or id");
		return NULL;
	}
	if (!matrix_client_check_logged_in_internal(client, tag, callback, user_data))
		return NULL;
	escaped = matrix_http_escape_path_segment(rule_id);
	return g_strconcat("/_matrix/client/v3/pushrules/global/", kind_name, "/", escaped,
	                   suffix != NULL ? "/" : "", suffix, NULL);
}

/**
 * matrix_client_set_push_rule_enabled_async:
 * @self: a #MatrixClient
 * @kind: the rule kind
 * @rule_id: the rule id
 * @enabled: whether the rule should be enabled
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Enables or disables a rule with
 * `PUT /pushrules/global/{kind}/{ruleId}/enabled`.  The local rule set
 * updates when `m.push_rules` comes back through sync.
 */
void
matrix_client_set_push_rule_enabled_async(
	MatrixClient       *self,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	gboolean            enabled,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	path = rule_path(self, matrix_client_set_push_rule_enabled_async, kind, rule_id, "enabled", callback,
	                 user_data);
	if (path == NULL)
		return;
	body = json_object_new();
	json_object_set_boolean_member(body, "enabled", enabled);
	matrix_client_request_internal(self, matrix_client_set_push_rule_enabled_async, "PUT", path, NULL, body,
	                               cancellable, callback, user_data);
}

/**
 * matrix_client_set_push_rule_enabled_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_push_rule_enabled_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/* Checks an actions array: strings or objects only, bounded. */
static gboolean
valid_actions(
	JsonArray *actions
){
	guint i;

	if (actions == NULL || json_array_get_length(actions) > 64)
		return FALSE;
	for (i = 0; i < json_array_get_length(actions); i++)
	{
		JsonNode *element;

		element = json_array_get_element(actions, i);
		if (!JSON_NODE_HOLDS_OBJECT(element) &&
		    !(JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING))
			return FALSE;
	}
	return TRUE;
}

/**
 * matrix_client_set_push_rule_actions_async:
 * @self: a #MatrixClient
 * @kind: the rule kind
 * @rule_id: the rule id
 * @actions: the new actions (not consumed)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Replaces a rule's actions with
 * `PUT /pushrules/global/{kind}/{ruleId}/actions`.
 */
void
matrix_client_set_push_rule_actions_async(
	MatrixClient       *self,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	JsonArray          *actions,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(actions != NULL);
	if (!valid_actions(actions))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_set_push_rule_actions_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid push rule actions");
		return;
	}
	path = rule_path(self, matrix_client_set_push_rule_actions_async, kind, rule_id, "actions", callback,
	                 user_data);
	if (path == NULL)
		return;
	body = json_object_new();
	json_object_set_array_member(body, "actions", array_copy(actions));
	matrix_client_request_internal(self, matrix_client_set_push_rule_actions_async, "PUT", path, NULL, body,
	                               cancellable, callback, user_data);
}

/**
 * matrix_client_set_push_rule_actions_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_push_rule_actions_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/* Shared body of add_push_rule and its helpers. */
static void
add_rule(
	MatrixClient       *self,
	gpointer            tag,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	JsonArray          *conditions,
	const gchar        *pattern,
	JsonArray          *actions,
	const gchar        *before,
	const gchar        *after,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	g_autoptr(GHashTable) query = NULL;
	JsonObject *body;

	if (!valid_actions(actions) || (kind == MATRIX_PUSH_RULE_KIND_CONTENT &&
	    (pattern == NULL || *pattern == '\0' || strlen(pattern) > MATRIX_PUSH_RULES_MAX_PATTERN_LEN)) ||
	    (conditions != NULL && json_array_get_length(conditions) > MAX_CONDITIONS) ||
	    (rule_id != NULL && rule_id[0] == '.'))
	{
		/* Rule ids starting with '.' are reserved for server defaults. */
		g_task_report_new_error(self, callback, user_data, tag, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Invalid push rule");
		return;
	}
	path = rule_path(self, tag, kind, rule_id, NULL, callback, user_data);
	if (path == NULL)
		return;
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (before != NULL)
		g_hash_table_insert(query, (gpointer)"before", (gpointer)before);
	if (after != NULL)
		g_hash_table_insert(query, (gpointer)"after", (gpointer)after);
	body = json_object_new();
	json_object_set_array_member(body, "actions", array_copy(actions));
	if (conditions != NULL && (kind == MATRIX_PUSH_RULE_KIND_OVERRIDE || kind == MATRIX_PUSH_RULE_KIND_UNDERRIDE))
		json_object_set_array_member(body, "conditions", array_copy(conditions));
	if (kind == MATRIX_PUSH_RULE_KIND_CONTENT)
		json_object_set_string_member(body, "pattern", pattern);
	matrix_client_request_internal(self, tag, "PUT", path, query, body, cancellable, callback, user_data);
}

/**
 * matrix_client_add_push_rule_async:
 * @self: a #MatrixClient
 * @kind: the rule kind
 * @rule_id: the new rule's id (not starting with `.`)
 * @conditions: (nullable): conditions of an override or underride rule
 * @pattern: (nullable): the glob of a content rule (required for those)
 * @actions: the actions (not consumed)
 * @before: (nullable): put the rule before this rule id
 * @after: (nullable): put the rule after this rule id
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Creates or replaces a user rule with
 * `PUT /pushrules/global/{kind}/{ruleId}`.
 */
void
matrix_client_add_push_rule_async(
	MatrixClient       *self,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	JsonArray          *conditions,
	const gchar        *pattern,
	JsonArray          *actions,
	const gchar        *before,
	const gchar        *after,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(actions != NULL);
	add_rule(self, matrix_client_add_push_rule_async, kind, rule_id, conditions, pattern, actions, before, after,
	         cancellable, callback, user_data);
}

/**
 * matrix_client_add_push_rule_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_add_push_rule_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/* Shared body of delete_push_rule and its helpers. */
static void
delete_rule(
	MatrixClient       *self,
	gpointer            tag,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;

	path = rule_path(self, tag, kind, rule_id, NULL, callback, user_data);
	if (path == NULL)
		return;
	matrix_client_request_internal(self, tag, "DELETE", path, NULL, NULL, cancellable, callback, user_data);
}

/**
 * matrix_client_delete_push_rule_async:
 * @self: a #MatrixClient
 * @kind: the rule kind
 * @rule_id: the rule id (server-default rules cannot be deleted)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Deletes a user rule with `DELETE /pushrules/global/{kind}/{ruleId}`.
 */
void
matrix_client_delete_push_rule_async(
	MatrixClient       *self,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	delete_rule(self, matrix_client_delete_push_rule_async, kind, rule_id, cancellable, callback, user_data);
}

/**
 * matrix_client_delete_push_rule_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_delete_push_rule_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/* The actions of a keyword: notify, highlight, default sound. */
static JsonArray *
keyword_actions(void)
{
	JsonArray *actions;
	JsonObject *sound;
	JsonObject *highlight;

	actions = json_array_new();
	json_array_add_string_element(actions, "notify");
	sound = json_object_new();
	json_object_set_string_member(sound, "set_tweak", "sound");
	json_object_set_string_member(sound, "value", "default");
	json_array_add_object_element(actions, sound);
	highlight = json_object_new();
	json_object_set_string_member(highlight, "set_tweak", "highlight");
	json_array_add_object_element(actions, highlight);
	return actions;
}

/**
 * matrix_client_add_push_keyword_async:
 * @self: a #MatrixClient
 * @keyword: the keyword (a glob; the rule id is the keyword itself)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Adds a content rule that notifies and highlights whenever a message
 * body contains @keyword between word boundaries.
 */
void
matrix_client_add_push_keyword_async(
	MatrixClient       *self,
	const gchar        *keyword,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonArray) actions = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(keyword != NULL);
	actions = keyword_actions();
	add_rule(self, matrix_client_add_push_keyword_async, MATRIX_PUSH_RULE_KIND_CONTENT, keyword, NULL, keyword,
	         actions, NULL, NULL, cancellable, callback, user_data);
}

/**
 * matrix_client_add_push_keyword_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_add_push_keyword_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/**
 * matrix_client_remove_push_keyword_async:
 * @self: a #MatrixClient
 * @keyword: the keyword added with matrix_client_add_push_keyword_async()
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Deletes the content rule of @keyword.
 */
void
matrix_client_remove_push_keyword_async(
	MatrixClient       *self,
	const gchar        *keyword,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(keyword != NULL);
	delete_rule(self, matrix_client_remove_push_keyword_async, MATRIX_PUSH_RULE_KIND_CONTENT, keyword, cancellable,
	            callback, user_data);
}

/**
 * matrix_client_remove_push_keyword_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_remove_push_keyword_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/**
 * matrix_client_set_room_muted_async:
 * @self: a #MatrixClient
 * @room_id: the room
 * @muted: %TRUE to mute, %FALSE to unmute
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Mutes a room with an override rule (rule id: the room id, condition:
 * `event_match room_id`, no actions), which silences even mentions, as
 * Element and FluffyChat do; unmuting deletes it.
 */
void
matrix_client_set_room_muted_async(
	MatrixClient       *self,
	const gchar        *room_id,
	gboolean            muted,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonArray) conditions = NULL;
	g_autoptr(JsonArray) actions = NULL;
	JsonObject *condition;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(room_id != NULL);
	if (!matrix_id_is_valid_room_id(room_id))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_set_room_muted_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room id");
		return;
	}
	if (!muted)
	{
		delete_rule(self, matrix_client_set_room_muted_async, MATRIX_PUSH_RULE_KIND_OVERRIDE, room_id, cancellable,
		            callback, user_data);
		return;
	}
	conditions = json_array_new();
	condition = json_object_new();
	json_object_set_string_member(condition, "kind", "event_match");
	json_object_set_string_member(condition, "key", "room_id");
	json_object_set_string_member(condition, "pattern", room_id);
	json_array_add_object_element(conditions, condition);
	actions = json_array_new();
	add_rule(self, matrix_client_set_room_muted_async, MATRIX_PUSH_RULE_KIND_OVERRIDE, room_id, conditions, NULL,
	         actions, NULL, NULL, cancellable, callback, user_data);
}

/**
 * matrix_client_set_room_muted_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_room_muted_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/**
 * matrix_client_set_user_muted_async:
 * @self: a #MatrixClient
 * @user_id: the sender to silence
 * @muted: %TRUE to mute, %FALSE to unmute
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Mutes a sender with a sender rule without actions; unmuting deletes
 * it.  Override rules (mentions, invites) still fire.
 */
void
matrix_client_set_user_muted_async(
	MatrixClient       *self,
	const gchar        *user_id,
	gboolean            muted,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonArray) actions = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(user_id != NULL);
	if (!matrix_id_is_valid_user_id(user_id))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_set_user_muted_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id");
		return;
	}
	if (!muted)
	{
		delete_rule(self, matrix_client_set_user_muted_async, MATRIX_PUSH_RULE_KIND_SENDER, user_id, cancellable,
		            callback, user_data);
		return;
	}
	actions = json_array_new();
	add_rule(self, matrix_client_set_user_muted_async, MATRIX_PUSH_RULE_KIND_SENDER, user_id, NULL, NULL, actions,
	         NULL, NULL, cancellable, callback, user_data);
}

/**
 * matrix_client_set_user_muted_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_user_muted_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}
