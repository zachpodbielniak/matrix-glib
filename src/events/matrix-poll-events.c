/* matrix-poll-events.c - polls (MSC3381, stable m.poll.* and unstable)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Two wire shapes are accepted:
 *
 *   stable    content["m.poll"] = { question: {"m.text": [{body}]},
 *             kind: "m.disclosed"|"m.undisclosed", max_selections,
 *             answers: [{"m.id", "m.text": [{body}]}] }
 *             responses: content["m.selections"] = [ids]
 *   unstable  content["org.matrix.msc3381.poll.start"] = { question:
 *             {"org.matrix.msc1767.text": "..."}, kind:
 *             "org.matrix.msc3381.poll.(un)disclosed", max_selections,
 *             answers: [{id, "org.matrix.msc1767.text"}] }
 *             responses: content["org.matrix.msc3381.poll.response"]
 *             = {answers: [ids]}
 *
 * Responses and ends point at the start with an m.reference relation.
 */

#include "matrix-glib.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define UNSTABLE_START "org.matrix.msc3381.poll.start"
#define UNSTABLE_RESPONSE "org.matrix.msc3381.poll.response"
#define UNSTABLE_END "org.matrix.msc3381.poll.end"
#define UNSTABLE_TEXT "org.matrix.msc1767.text"
#define MAX_TEXT_LEN (4096)
#define MAX_ANSWER_ID_LEN (255)

/**
 * matrix_poll_kind_get_type:
 *
 * Registers #MatrixPollKind.
 *
 * Returns: the #GType of #MatrixPollKind
 */
GType
matrix_poll_kind_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_POLL_KIND_DISCLOSED, "MATRIX_POLL_KIND_DISCLOSED", "disclosed" },
		{ MATRIX_POLL_KIND_UNDISCLOSED, "MATRIX_POLL_KIND_UNDISCLOSED", "undisclosed" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixPollKind"), values));
	return (GType)type_id;
}

/*
 * Text of an extensible-events text block: the stable form is an array
 * of {mimetype?, body}; the first plain (or untyped) body wins.  The
 * unstable form is a bare string.
 */
static const gchar *
block_text(
	JsonObject *object,
	gboolean    unstable
){
	JsonArray *blocks;
	guint i;

	if (object == NULL)
		return NULL;
	if (unstable)
	{
		const gchar *text;

		text = matrix_json_object_get_string(object, UNSTABLE_TEXT);
		return text != NULL && strlen(text) <= MAX_TEXT_LEN ? text : NULL;
	}
	blocks = matrix_json_get_array(object, "m.text");
	for (i = 0; blocks != NULL && i < json_array_get_length(blocks); i++)
	{
		JsonNode *element;
		JsonObject *block;
		const gchar *mimetype;
		const gchar *body;

		element = json_array_get_element(blocks, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		block = json_node_get_object(element);
		mimetype = matrix_json_object_get_string(block, "mimetype");
		body = matrix_json_object_get_string(block, "body");
		if (body != NULL && strlen(body) <= MAX_TEXT_LEN &&
		    (mimetype == NULL || strcmp(mimetype, "text/plain") == 0))
			return body;
	}
	return NULL;
}

/* The poll body and which shape it uses. */
static JsonObject *
poll_body(
	MatrixEvent *event,
	gboolean    *unstable
){
	JsonObject *content;
	JsonObject *body;

	content = matrix_event_get_content(event);
	body = matrix_json_get_object(content, "m.poll");
	*unstable = FALSE;
	if (body == NULL)
	{
		body = matrix_json_get_object(content, UNSTABLE_START);
		*unstable = body != NULL;
	}
	return body;
}

/* An answer's id (stable "m.id", unstable "id"), bounded. */
static const gchar *
poll_answer_id(
	JsonObject *answer,
	gboolean    unstable
){
	const gchar *id;

	id = matrix_json_object_get_string(answer, unstable ? "id" : "m.id");
	if (id == NULL || *id == '\0' || strlen(id) > MAX_ANSWER_ID_LEN)
		return NULL;
	return id;
}

/* ── Start ───────────────────────────────────────────────────────────── */

struct _MatrixPollStartEvent
{
	MatrixEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixPollStartEvent, matrix_poll_start_event, MATRIX_TYPE_EVENT)

/*
 * A poll needs a question and 1..20 answers with unique, non-empty ids
 * and text; anything else is dropped rather than shown half-parsed.
 */
static gboolean
matrix_poll_start_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	JsonObject *body;
	JsonArray *answers;
	gboolean unstable;
	guint n;
	guint i;
	guint j;

	body = poll_body(event, &unstable);
	if (body == NULL || block_text(matrix_json_get_object(body, "question"), unstable) == NULL)
		goto bad;
	answers = matrix_json_get_array(body, "answers");
	n = answers != NULL ? json_array_get_length(answers) : 0;
	if (n == 0 || n > MATRIX_POLL_MAX_ANSWERS)
		goto bad;
	for (i = 0; i < n; i++)
	{
		JsonNode *element;
		const gchar *id;

		element = json_array_get_element(answers, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			goto bad;
		id = poll_answer_id(json_node_get_object(element), unstable);
		if (id == NULL || block_text(json_node_get_object(element), unstable) == NULL)
			goto bad;
		for (j = 0; j < i; j++)
			if (g_strcmp0(poll_answer_id(json_node_get_object(json_array_get_element(answers, j)), unstable), id) == 0)
				goto bad;
	}
	return TRUE;

bad:
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
	                    "Malformed poll: needs a question and 1-20 uniquely identified answers");
	return FALSE;
}

static void
matrix_poll_start_event_class_init(
	MatrixPollStartEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = matrix_poll_start_event_validate;
}

static void
matrix_poll_start_event_init(
	MatrixPollStartEvent *self
){
}

/**
 * matrix_poll_start_event_is_unstable:
 * @self: a #MatrixPollStartEvent
 *
 * Returns: %TRUE if the poll uses the unstable MSC3381 identifiers
 */
gboolean
matrix_poll_start_event_is_unstable(
	MatrixPollStartEvent *self
){
	gboolean unstable;

	g_return_val_if_fail(MATRIX_IS_POLL_START_EVENT(self), FALSE);
	poll_body(MATRIX_EVENT(self), &unstable);
	return unstable;
}

/**
 * matrix_poll_start_event_get_question:
 * @self: a #MatrixPollStartEvent
 *
 * Returns: (nullable): the question text, or %NULL once redacted
 */
const gchar *
matrix_poll_start_event_get_question(
	MatrixPollStartEvent *self
){
	JsonObject *body;
	gboolean unstable;

	g_return_val_if_fail(MATRIX_IS_POLL_START_EVENT(self), NULL);
	body = poll_body(MATRIX_EVENT(self), &unstable);
	return block_text(matrix_json_get_object(body, "question"), unstable);
}

/**
 * matrix_poll_start_event_get_kind:
 * @self: a #MatrixPollStartEvent
 *
 * Returns: the poll kind; unknown kinds count as undisclosed (the more
 *   private interpretation)
 */
MatrixPollKind
matrix_poll_start_event_get_kind(
	MatrixPollStartEvent *self
){
	JsonObject *body;
	const gchar *kind;
	gboolean unstable;

	g_return_val_if_fail(MATRIX_IS_POLL_START_EVENT(self), MATRIX_POLL_KIND_UNDISCLOSED);
	body = poll_body(MATRIX_EVENT(self), &unstable);
	kind = matrix_json_object_get_string(body, "kind");
	if (g_strcmp0(kind, "m.disclosed") == 0 || g_strcmp0(kind, "org.matrix.msc3381.poll.disclosed") == 0)
		return MATRIX_POLL_KIND_DISCLOSED;
	return MATRIX_POLL_KIND_UNDISCLOSED;
}

/**
 * matrix_poll_start_event_get_max_selections:
 * @self: a #MatrixPollStartEvent
 *
 * Returns: how many answers a voter may pick (1 if absent or invalid,
 *   never more than the number of answers)
 */
guint
matrix_poll_start_event_get_max_selections(
	MatrixPollStartEvent *self
){
	JsonObject *body;
	JsonArray *answers;
	gboolean unstable;
	gint64 value;
	guint n;

	g_return_val_if_fail(MATRIX_IS_POLL_START_EVENT(self), 1);
	body = poll_body(MATRIX_EVENT(self), &unstable);
	answers = matrix_json_get_array(body, "answers");
	n = answers != NULL ? json_array_get_length(answers) : 1;
	if (!matrix_json_object_get_int(body, "max_selections", &value) || value < 1)
		return 1;
	return (guint)MIN((guint64)value, (guint64)MAX(n, 1u));
}

/**
 * matrix_poll_start_event_get_answer_ids:
 * @self: a #MatrixPollStartEvent
 *
 * Returns: (transfer full) (array zero-terminated=1): the answer ids in
 *   order
 */
gchar **
matrix_poll_start_event_get_answer_ids(
	MatrixPollStartEvent *self
){
	JsonObject *body;
	JsonArray *answers;
	GPtrArray *out;
	gboolean unstable;
	guint i;

	g_return_val_if_fail(MATRIX_IS_POLL_START_EVENT(self), NULL);
	body = poll_body(MATRIX_EVENT(self), &unstable);
	answers = matrix_json_get_array(body, "answers");
	out = g_ptr_array_new();
	for (i = 0; answers != NULL && i < json_array_get_length(answers) && i < MATRIX_POLL_MAX_ANSWERS; i++)
	{
		JsonNode *element;
		const gchar *id;

		element = json_array_get_element(answers, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		id = poll_answer_id(json_node_get_object(element), unstable);
		if (id != NULL)
			g_ptr_array_add(out, g_strdup(id));
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/**
 * matrix_poll_start_event_get_answer_text:
 * @self: a #MatrixPollStartEvent
 * @answer_id: an answer id
 *
 * Returns: (nullable): the answer's text, or %NULL for an unknown id
 */
const gchar *
matrix_poll_start_event_get_answer_text(
	MatrixPollStartEvent *self,
	const gchar          *answer_id
){
	JsonObject *body;
	JsonArray *answers;
	gboolean unstable;
	guint i;

	g_return_val_if_fail(MATRIX_IS_POLL_START_EVENT(self), NULL);
	g_return_val_if_fail(answer_id != NULL, NULL);
	body = poll_body(MATRIX_EVENT(self), &unstable);
	answers = matrix_json_get_array(body, "answers");
	for (i = 0; answers != NULL && i < json_array_get_length(answers); i++)
	{
		JsonNode *element;

		element = json_array_get_element(answers, i);
		if (JSON_NODE_HOLDS_OBJECT(element) &&
		    g_strcmp0(poll_answer_id(json_node_get_object(element), unstable), answer_id) == 0)
			return block_text(json_node_get_object(element), unstable);
	}
	return NULL;
}

/* ── Response ────────────────────────────────────────────────────────── */

struct _MatrixPollResponseEvent
{
	MatrixEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixPollResponseEvent, matrix_poll_response_event, MATRIX_TYPE_EVENT)

/* The m.reference target, shared by responses and ends. */
static const gchar *
reference_target(
	MatrixEvent *event
){
	MatrixRelation *relation;

	relation = matrix_event_get_relation(event);
	if (relation == NULL || matrix_relation_get_relation_type(relation) != MATRIX_RELATION_TYPE_REFERENCE)
		return NULL;
	return matrix_relation_get_event_id(relation);
}

static gboolean
validate_reference(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	if (reference_target(event) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Malformed poll event: no m.reference to the poll");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_poll_response_event_class_init(
	MatrixPollResponseEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = validate_reference;
}

static void
matrix_poll_response_event_init(
	MatrixPollResponseEvent *self
){
}

/**
 * matrix_poll_response_event_get_poll_start_id:
 * @self: a #MatrixPollResponseEvent
 *
 * Returns: (nullable): the poll this response answers
 */
const gchar *
matrix_poll_response_event_get_poll_start_id(
	MatrixPollResponseEvent *self
){
	g_return_val_if_fail(MATRIX_IS_POLL_RESPONSE_EVENT(self), NULL);
	return reference_target(MATRIX_EVENT(self));
}

static gboolean
check_answer_id(
	const gchar *id
){
	return *id != '\0' && strlen(id) <= MAX_ANSWER_ID_LEN;
}

/**
 * matrix_poll_response_event_get_selections:
 * @self: a #MatrixPollResponseEvent
 *
 * The chosen answer ids (stable `m.selections` or unstable
 * `answers`), at most %MATRIX_POLL_MAX_ANSWERS.  An empty array is a
 * spoiled vote.
 *
 * Returns: (transfer full) (array zero-terminated=1): the selections
 */
gchar **
matrix_poll_response_event_get_selections(
	MatrixPollResponseEvent *self
){
	JsonObject *content;
	JsonArray *selections;

	g_return_val_if_fail(MATRIX_IS_POLL_RESPONSE_EVENT(self), NULL);
	content = matrix_event_get_content(MATRIX_EVENT(self));
	selections = matrix_json_get_array(content, "m.selections");
	if (selections == NULL)
		selections = matrix_json_get_array(matrix_json_get_object(content, UNSTABLE_RESPONSE), "answers");
	return matrix_json_array_to_id_strv(selections, check_answer_id, MATRIX_POLL_MAX_ANSWERS);
}

/* ── End ─────────────────────────────────────────────────────────────── */

struct _MatrixPollEndEvent
{
	MatrixEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixPollEndEvent, matrix_poll_end_event, MATRIX_TYPE_EVENT)

static void
matrix_poll_end_event_class_init(
	MatrixPollEndEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = validate_reference;
}

static void
matrix_poll_end_event_init(
	MatrixPollEndEvent *self
){
}

/**
 * matrix_poll_end_event_get_poll_start_id:
 * @self: a #MatrixPollEndEvent
 *
 * Returns: (nullable): the poll this event closes
 */
const gchar *
matrix_poll_end_event_get_poll_start_id(
	MatrixPollEndEvent *self
){
	g_return_val_if_fail(MATRIX_IS_POLL_END_EVENT(self), NULL);
	return reference_target(MATRIX_EVENT(self));
}

/**
 * matrix_poll_end_event_get_text:
 * @self: a #MatrixPollEndEvent
 *
 * Returns: (nullable): the fallback text (stable `m.text` or unstable
 *   `org.matrix.msc1767.text`), or %NULL
 */
const gchar *
matrix_poll_end_event_get_text(
	MatrixPollEndEvent *self
){
	JsonObject *content;
	const gchar *text;

	g_return_val_if_fail(MATRIX_IS_POLL_END_EVENT(self), NULL);
	content = matrix_event_get_content(MATRIX_EVENT(self));
	text = block_text(content, FALSE);
	if (text == NULL)
		text = block_text(content, TRUE);
	return text;
}
