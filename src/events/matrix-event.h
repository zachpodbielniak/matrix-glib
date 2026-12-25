/* matrix-event.h - a room or state event
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_EVENT_H
#define MATRIX_EVENT_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include <json-glib/json-glib.h>
#include "events/matrix-event-types.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_EVENT (matrix_event_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixEvent, matrix_event, MATRIX, EVENT, GObject)

/**
 * MatrixEventClass:
 * @parent_class: the parent class
 * @validate: checks the type-specific shape of @content after the base
 *   fields (id, type, sender, timestamp, content object) have been
 *   validated; returns %FALSE with a %MATRIX_ERROR to drop the event.  Not
 *   called for redacted events, whose content was stripped.
 *
 * The class of #MatrixEvent.  Subclasses register themselves for event
 * types with #MatrixEventRegistry.
 */
struct _MatrixEventClass
{
	GObjectClass parent_class;

	gboolean (*validate)(MatrixEvent *self, JsonObject *content, GError **error);

	/*< private >*/
	gpointer padding[8];
};

MatrixEvent *
matrix_event_new_from_json(
	JsonNode    *node,
	const gchar *room_id,
	GError     **error
);

MatrixEvent *
matrix_event_new_from_string(
	const gchar *json,
	const gchar *room_id,
	GError     **error
);

const gchar *
matrix_event_get_event_id(
	MatrixEvent *self
);

const gchar *
matrix_event_get_event_type(
	MatrixEvent *self
);

const gchar *
matrix_event_get_sender(
	MatrixEvent *self
);

gint64
matrix_event_get_origin_server_ts(
	MatrixEvent *self
);

const gchar *
matrix_event_get_room_id(
	MatrixEvent *self
);

const gchar *
matrix_event_get_state_key(
	MatrixEvent *self
);

gboolean
matrix_event_is_state(
	MatrixEvent *self
);

JsonObject *
matrix_event_get_content(
	MatrixEvent *self
);

JsonObject *
matrix_event_get_effective_content(
	MatrixEvent *self
);

JsonObject *
matrix_event_get_unsigned(
	MatrixEvent *self
);

gchar *
matrix_event_to_json_string(
	MatrixEvent *self
);

gboolean
matrix_event_is_redacted(
	MatrixEvent *self
);

gboolean
matrix_event_redact(
	MatrixEvent *self,
	MatrixEvent *redaction,
	const gchar *room_version
);

MatrixRelation *
matrix_event_get_relation(
	MatrixEvent *self
);

MatrixEvent *
matrix_event_get_replacement(
	MatrixEvent *self
);

MatrixEvent *
matrix_event_get_replacement_envelope(
	MatrixEvent *self
);

gboolean
matrix_event_is_edited(
	MatrixEvent *self
);

MatrixReactionSummary *
matrix_event_get_reactions(
	MatrixEvent *self
);

const gchar *
matrix_event_get_transaction_id(
	MatrixEvent *self
);

gboolean
matrix_event_is_local_echo(
	MatrixEvent *self
);

MatrixSendState
matrix_event_get_send_state(
	MatrixEvent *self
);

const GError *
matrix_event_get_send_error(
	MatrixEvent *self
);

gboolean
matrix_event_is_send_error_transient(
	MatrixEvent *self
);

JsonObject *
matrix_event_strip_for_redaction(
	JsonObject  *event,
	const gchar *room_version
);

G_END_DECLS

#endif /* MATRIX_EVENT_H */
