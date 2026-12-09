/* matrix-message-event.c - m.room.message and m.sticker
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Getters read the *effective* content (the latest valid edit's
 * `m.new_content`, see matrix_event_get_effective_content()) on every
 * call instead of caching fields, so an edit or a redaction applied by
 * the timeline is reflected at once and no stale copy survives a
 * redaction.  Relation getters (reply, thread, replaces) read the
 * event's own content: `m.new_content` never carries relations.
 */

#include "matrix-glib.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

struct _MatrixMessageEvent
{
	MatrixEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixMessageEvent, matrix_message_event, MATRIX_TYPE_EVENT)

/*
 * validate:
 * An m.room.message needs a string body and a string msgtype; an
 * m.sticker needs a string body.  Edits additionally need a usable
 * m.new_content (checked when the timeline applies them).
 */
static gboolean
matrix_message_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	const gchar *type;

	type = matrix_event_get_event_type(event);
	if (matrix_json_object_get_string(content, "body") == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed message: missing body");
		return FALSE;
	}
	if (g_strcmp0(type, "m.room.message") == 0 && matrix_json_object_get_string(content, "msgtype") == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed message: missing msgtype");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_message_event_class_init(
	MatrixMessageEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = matrix_message_event_validate;
}

static void
matrix_message_event_init(
	MatrixMessageEvent *self
){
}

static JsonObject *
effective(
	MatrixMessageEvent *self
){
	return matrix_event_get_effective_content(MATRIX_EVENT(self));
}

/**
 * matrix_message_event_is_sticker:
 * @self: a #MatrixMessageEvent
 *
 * Returns: %TRUE for an `m.sticker` event
 */
gboolean
matrix_message_event_is_sticker(
	MatrixMessageEvent *self
){
	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), FALSE);
	return g_strcmp0(matrix_event_get_event_type(MATRIX_EVENT(self)), "m.sticker") == 0;
}

/**
 * matrix_message_event_get_msgtype_string:
 * @self: a #MatrixMessageEvent
 *
 * Returns: (nullable): the raw `msgtype`, or %NULL (stickers, redacted)
 */
const gchar *
matrix_message_event_get_msgtype_string(
	MatrixMessageEvent *self
){
	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	return matrix_json_object_get_string(effective(self), "msgtype");
}

/**
 * matrix_message_event_get_msg_type:
 * @self: a #MatrixMessageEvent
 *
 * Returns: the message kind (%MATRIX_MSG_TYPE_STICKER for stickers,
 *   %MATRIX_MSG_TYPE_UNKNOWN for other or missing msgtypes)
 */
MatrixMsgType
matrix_message_event_get_msg_type(
	MatrixMessageEvent *self
){
	static const MatrixMsgType kinds[] = {
		MATRIX_MSG_TYPE_TEXT, MATRIX_MSG_TYPE_NOTICE, MATRIX_MSG_TYPE_EMOTE, MATRIX_MSG_TYPE_IMAGE,
		MATRIX_MSG_TYPE_FILE, MATRIX_MSG_TYPE_AUDIO, MATRIX_MSG_TYPE_VIDEO, MATRIX_MSG_TYPE_LOCATION
	};
	const gchar *msgtype;
	guint i;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), MATRIX_MSG_TYPE_UNKNOWN);
	if (matrix_message_event_is_sticker(self))
		return MATRIX_MSG_TYPE_STICKER;
	msgtype = matrix_message_event_get_msgtype_string(self);
	for (i = 0; msgtype != NULL && i < G_N_ELEMENTS(kinds); i++)
		if (strcmp(msgtype, matrix_msg_type_to_string(kinds[i])) == 0)
			return kinds[i];
	return MATRIX_MSG_TYPE_UNKNOWN;
}

/**
 * matrix_message_event_get_body:
 * @self: a #MatrixMessageEvent
 *
 * The plain-text body (of the latest edit, if edited).  Untrusted text:
 * escape it before rendering as markup.
 *
 * Returns: (nullable): the body, or %NULL when redacted
 */
const gchar *
matrix_message_event_get_body(
	MatrixMessageEvent *self
){
	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	return matrix_json_object_get_string(effective(self), "body");
}

/**
 * matrix_message_event_get_format:
 * @self: a #MatrixMessageEvent
 *
 * Returns: (nullable): the `format` (e.g. `org.matrix.custom.html`), or
 *   %NULL
 */
const gchar *
matrix_message_event_get_format(
	MatrixMessageEvent *self
){
	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	return matrix_json_object_get_string(effective(self), "format");
}

/**
 * matrix_message_event_get_formatted_body:
 * @self: a #MatrixMessageEvent
 *
 * The formatted body.  Untrusted HTML: sanitise it against the spec's
 * allow-list before rendering.
 *
 * Returns: (nullable): the `formatted_body`, or %NULL
 */
const gchar *
matrix_message_event_get_formatted_body(
	MatrixMessageEvent *self
){
	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	if (matrix_message_event_get_format(self) == NULL)
		return NULL;
	return matrix_json_object_get_string(effective(self), "formatted_body");
}

/**
 * matrix_message_event_get_media_info:
 * @self: a #MatrixMessageEvent
 *
 * Parses the media fields of an image, file, audio, video or sticker
 * message.
 *
 * Returns: (transfer full) (nullable): the media info, or %NULL when the
 *   message has no valid media source
 */
MatrixMediaInfo *
matrix_message_event_get_media_info(
	MatrixMessageEvent *self
){
	JsonObject *content;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	content = effective(self);
	if (content == NULL || (!json_object_has_member(content, "url") && !json_object_has_member(content, "file")))
		return NULL;
	return matrix_media_info_new_from_content(content, NULL);
}

/**
 * matrix_message_event_get_caption:
 * @self: a #MatrixMessageEvent
 *
 * The caption of an image, file, audio or video message (spec v1.10,
 * "Media captions"): its `body` when the content has a `filename` that
 * differs from the body.  Otherwise the body is only the file's name and
 * there is no caption.  matrix_message_event_get_formatted_body() is
 * then the formatted caption.
 *
 * Returns: (nullable): the caption, or %NULL
 */
const gchar *
matrix_message_event_get_caption(
	MatrixMessageEvent *self
){
	JsonObject *content;
	const gchar *body;
	const gchar *filename;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	switch (matrix_message_event_get_msg_type(self))
	{
	case MATRIX_MSG_TYPE_IMAGE:
	case MATRIX_MSG_TYPE_FILE:
	case MATRIX_MSG_TYPE_AUDIO:
	case MATRIX_MSG_TYPE_VIDEO:
		break;
	default:
		return NULL;
	}
	content = effective(self);
	body = matrix_json_object_get_string(content, "body");
	filename = matrix_json_object_get_string(content, "filename");
	if (body == NULL || filename == NULL || *body == '\0' || strcmp(body, filename) == 0)
		return NULL;
	return body;
}

/**
 * matrix_message_event_get_geo_uri:
 * @self: a #MatrixMessageEvent
 *
 * Returns: (nullable): the `geo_uri` of an `m.location` message (only
 *   `geo:` URIs are returned), or %NULL
 */
const gchar *
matrix_message_event_get_geo_uri(
	MatrixMessageEvent *self
){
	const gchar *geo;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	geo = matrix_json_object_get_string(effective(self), "geo_uri");
	if (geo == NULL || !g_str_has_prefix(geo, "geo:") || strlen(geo) > 1024)
		return NULL;
	return geo;
}

/**
 * matrix_message_event_get_mentioned_user_ids:
 * @self: a #MatrixMessageEvent
 *
 * The intentional mentions (`m.mentions.user_ids`), valid user ids only,
 * at most %MATRIX_MESSAGE_MAX_MENTIONS.
 *
 * Returns: (transfer full) (array zero-terminated=1): the mentioned
 *   users (possibly empty)
 */
gchar **
matrix_message_event_get_mentioned_user_ids(
	MatrixMessageEvent *self
){
	JsonObject *mentions;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	mentions = matrix_json_get_object(effective(self), "m.mentions");
	return matrix_json_array_to_id_strv(matrix_json_get_array(mentions, "user_ids"),
	                                    matrix_id_is_valid_user_id, MATRIX_MESSAGE_MAX_MENTIONS);
}

/**
 * matrix_message_event_mentions_room:
 * @self: a #MatrixMessageEvent
 *
 * Returns: %TRUE if `m.mentions.room` is %TRUE (an \@room mention)
 */
gboolean
matrix_message_event_mentions_room(
	MatrixMessageEvent *self
){
	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), FALSE);
	return matrix_json_get_bool(matrix_json_get_object(effective(self), "m.mentions"), "room", FALSE);
}

/**
 * matrix_message_event_has_mentions:
 * @self: a #MatrixMessageEvent
 *
 * Returns: %TRUE if the content carries an `m.mentions` object (so
 *   push rules must use it instead of body matching)
 */
gboolean
matrix_message_event_has_mentions(
	MatrixMessageEvent *self
){
	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), FALSE);
	return matrix_json_get_object(effective(self), "m.mentions") != NULL;
}

/**
 * matrix_message_event_get_in_reply_to:
 * @self: a #MatrixMessageEvent
 *
 * The event this message replies to.  In a thread, a reply that only
 * exists as the fallback (`is_falling_back`) is not reported.
 *
 * Returns: (nullable): the replied-to event id, or %NULL
 */
const gchar *
matrix_message_event_get_in_reply_to(
	MatrixMessageEvent *self
){
	MatrixRelation *relation;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	relation = matrix_event_get_relation(MATRIX_EVENT(self));
	if (relation == NULL)
		return NULL;
	if (matrix_relation_get_relation_type(relation) == MATRIX_RELATION_TYPE_THREAD &&
	    matrix_relation_is_falling_back(relation))
		return NULL;
	return matrix_relation_get_in_reply_to(relation);
}

/**
 * matrix_message_event_get_thread_root:
 * @self: a #MatrixMessageEvent
 *
 * Returns: (nullable): the thread root (an `m.thread` relation), or %NULL
 */
const gchar *
matrix_message_event_get_thread_root(
	MatrixMessageEvent *self
){
	MatrixRelation *relation;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	relation = matrix_event_get_relation(MATRIX_EVENT(self));
	if (relation == NULL || matrix_relation_get_relation_type(relation) != MATRIX_RELATION_TYPE_THREAD)
		return NULL;
	return matrix_relation_get_event_id(relation);
}

/**
 * matrix_message_event_get_replaces:
 * @self: a #MatrixMessageEvent
 *
 * Returns: (nullable): for an edit (`m.replace`), the edited event id
 */
const gchar *
matrix_message_event_get_replaces(
	MatrixMessageEvent *self
){
	MatrixRelation *relation;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	relation = matrix_event_get_relation(MATRIX_EVENT(self));
	if (relation == NULL || matrix_relation_get_relation_type(relation) != MATRIX_RELATION_TYPE_REPLACE)
		return NULL;
	return matrix_relation_get_event_id(relation);
}

/**
 * matrix_message_event_get_new_content:
 * @self: a #MatrixMessageEvent
 *
 * Returns: (transfer none) (nullable): for an edit, its `m.new_content`
 */
JsonObject *
matrix_message_event_get_new_content(
	MatrixMessageEvent *self
){
	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	if (matrix_message_event_get_replaces(self) == NULL)
		return NULL;
	return matrix_json_get_object(matrix_event_get_content(MATRIX_EVENT(self)), "m.new_content");
}

/* ── Voice messages (MSC3245) and extensible audio (MSC1767) ─────────── */

/**
 * matrix_message_event_is_voice:
 * @self: a #MatrixMessageEvent
 *
 * Whether this is a voice message: an `m.audio` message carrying the
 * MSC3245 marker `org.matrix.msc3245.voice` (an object).  Clients that
 * do not know voice messages show it as ordinary audio.
 *
 * Returns: %TRUE for a voice message
 */
gboolean
matrix_message_event_is_voice(
	MatrixMessageEvent *self
){
	JsonObject *content;
	JsonNode *marker;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), FALSE);
	content = effective(self);
	if (content == NULL || g_strcmp0(matrix_json_object_get_string(content, "msgtype"), "m.audio") != 0)
		return FALSE;
	marker = json_object_get_member(content, "org.matrix.msc3245.voice");
	return marker != NULL && JSON_NODE_HOLDS_OBJECT(marker);
}

/**
 * matrix_message_event_get_audio_duration:
 * @self: a #MatrixMessageEvent
 *
 * The duration of an `m.audio` message, in milliseconds: the MSC1767
 * `org.matrix.msc1767.audio.duration`, else `info.duration`.  Values
 * that are not integers in 0..%MATRIX_VOICE_MAX_DURATION_MS are
 * untrusted garbage and read as unknown.
 *
 * Returns: the duration in milliseconds, or -1 when unknown (or not an
 *   audio message)
 */
gint64
matrix_message_event_get_audio_duration(
	MatrixMessageEvent *self
){
	JsonObject *content;
	gint64 value;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), -1);
	content = effective(self);
	if (content == NULL || g_strcmp0(matrix_json_object_get_string(content, "msgtype"), "m.audio") != 0)
		return -1;
	if (matrix_json_object_get_int(matrix_json_get_object(content, "org.matrix.msc1767.audio"), "duration", &value) &&
	    value >= 0 && value <= MATRIX_VOICE_MAX_DURATION_MS)
		return value;
	if (matrix_json_object_get_int(matrix_json_get_object(content, "info"), "duration", &value) &&
	    value >= 0 && value <= MATRIX_VOICE_MAX_DURATION_MS)
		return value;
	return -1;
}

/**
 * matrix_message_event_get_audio_waveform:
 * @self: a #MatrixMessageEvent
 * @n_samples: (out): the number of samples returned
 *
 * The MSC1767 waveform of an `m.audio` message
 * (`org.matrix.msc1767.audio.waveform`): integers in
 * 0..%MATRIX_VOICE_WAVEFORM_MAX_VALUE, at most
 * %MATRIX_VOICE_WAVEFORM_MAX_SAMPLES.  The waveform is untrusted: if it
 * is too long, or any sample is not an integer in range, none is
 * returned (rather than a partly invented one).
 *
 * Returns: (transfer full) (array length=n_samples) (nullable): the
 *   samples, or %NULL (with @n_samples 0) when absent or invalid
 */
guint16 *
matrix_message_event_get_audio_waveform(
	MatrixMessageEvent *self,
	gsize              *n_samples
){
	JsonObject *content;
	JsonArray *array;
	g_autofree guint16 *samples = NULL;
	guint n;
	guint i;

	g_return_val_if_fail(MATRIX_IS_MESSAGE_EVENT(self), NULL);
	g_return_val_if_fail(n_samples != NULL, NULL);
	*n_samples = 0;
	content = effective(self);
	if (content == NULL || g_strcmp0(matrix_json_object_get_string(content, "msgtype"), "m.audio") != 0)
		return NULL;
	array = matrix_json_get_array(matrix_json_get_object(content, "org.matrix.msc1767.audio"), "waveform");
	if (array == NULL)
		return NULL;
	n = json_array_get_length(array);
	if (n == 0 || n > MATRIX_VOICE_WAVEFORM_MAX_SAMPLES)
		return NULL;
	samples = g_new(guint16, n);
	for (i = 0; i < n; i++)
	{
		JsonNode *node;
		gint64 value;

		node = json_array_get_element(array, i);
		if (!JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_INT64)
			return NULL;
		value = json_node_get_int(node);
		if (value < 0 || value > MATRIX_VOICE_WAVEFORM_MAX_VALUE)
			return NULL;
		samples[i] = (guint16)value;
	}
	*n_samples = n;
	return g_steal_pointer(&samples);
}
