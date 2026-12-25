/* matrix-event-private.h - internal entry points of the event layer
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed; everything here is G_GNUC_INTERNAL.  The timeline, the
 * send queue and the room use these to aggregate relations and to drive
 * local echoes; consumers only ever read the results.
 */

#ifndef MATRIX_EVENT_PRIVATE_H
#define MATRIX_EVENT_PRIVATE_H

#include "events/matrix-event-types.h"
#include "events/matrix-event.h"
#include "events/matrix-room-events.h"
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/* Longest reaction key (and other short free-text keys) kept, in bytes. */
#define MATRIX_EVENT_MAX_KEY_LEN (1024)

/* Type of the synthetic gap marker the timeline persists in the store. */
#define MATRIX_GAP_MARKER_TYPE "org.matrix-glib.timeline_gap"

/* ── Strict JSON accessors (NULL / FALSE on a wrong type) ─────────────── */

G_GNUC_INTERNAL JsonObject *
matrix_json_get_object(
	JsonObject  *object,
	const gchar *member
);

G_GNUC_INTERNAL JsonArray *
matrix_json_get_array(
	JsonObject  *object,
	const gchar *member
);

G_GNUC_INTERNAL gboolean
matrix_json_get_bool(
	JsonObject  *object,
	const gchar *member,
	gboolean     fallback
);

G_GNUC_INTERNAL gchar *
matrix_json_object_to_string(
	JsonObject *object
);

G_GNUC_INTERNAL JsonObject *
matrix_json_object_copy(
	JsonObject *object
);

G_GNUC_INTERNAL gchar **
matrix_json_array_to_id_strv(
	JsonArray *array,
	gboolean (*check)(const gchar *),
	guint      max
);

/* ── Relations, reactions, receipts ──────────────────────────────────── */

G_GNUC_INTERNAL MatrixRelation *
matrix_relation_new_from_content(
	JsonObject *content
);

G_GNUC_INTERNAL MatrixReactionSummary *
matrix_reaction_summary_new(void);

G_GNUC_INTERNAL gboolean
matrix_reaction_summary_add(
	MatrixReactionSummary *self,
	const gchar           *reaction_event_id,
	const gchar           *key,
	const gchar           *sender
);

G_GNUC_INTERNAL gboolean
matrix_reaction_summary_rename_event(
	MatrixReactionSummary *self,
	const gchar           *old_id,
	const gchar           *new_id
);

G_GNUC_INTERNAL gboolean
matrix_reaction_summary_remove_event(
	MatrixReactionSummary *self,
	const gchar           *reaction_event_id
);

/* ── Event internals ─────────────────────────────────────────────────── */

G_GNUC_INTERNAL MatrixEvent *
matrix_event_new_internal(
	GType        type,
	JsonNode    *node,
	const gchar *room_id,
	gboolean     local_echo,
	GError     **error
);

G_GNUC_INTERNAL void
matrix_event_set_send_error_transient_internal(
	MatrixEvent *self,
	gboolean     transient
);

G_GNUC_INTERNAL void
matrix_event_set_send_state_internal(
	MatrixEvent    *self,
	MatrixSendState state,
	const GError   *error
);

G_GNUC_INTERNAL void
matrix_event_set_event_id_internal(
	MatrixEvent *self,
	const gchar *event_id
);

G_GNUC_INTERNAL void
matrix_event_set_replacement_internal(
	MatrixEvent *self,
	MatrixEvent *replacement,
	MatrixEvent *envelope
);

G_GNUC_INTERNAL MatrixReactionSummary *
matrix_event_ensure_reactions_internal(
	MatrixEvent *self
);

G_GNUC_INTERNAL void
matrix_event_reactions_changed_internal(
	MatrixEvent *self
);

G_GNUC_INTERNAL JsonObject *
matrix_event_get_object_internal(
	MatrixEvent *self
);

G_GNUC_INTERNAL void
matrix_encrypted_event_set_result_internal(
	MatrixEncryptedEvent   *self,
	MatrixEvent            *decrypted,
	MatrixEventVerification verification,
	const gchar            *sender_device_id,
	const GError           *error
);

G_GNUC_INTERNAL void
matrix_encrypted_event_set_sender_keys_internal(
	MatrixEncryptedEvent *self,
	const gchar          *curve25519,
	const gchar          *ed25519
);

G_GNUC_INTERNAL const gchar *
matrix_encrypted_event_get_sender_curve25519_internal(
	MatrixEncryptedEvent *self
);

G_GNUC_INTERNAL const gchar *
matrix_encrypted_event_get_sender_ed25519_internal(
	MatrixEncryptedEvent *self
);

G_GNUC_INTERNAL gboolean
matrix_event_is_gap_marker_json(
	JsonObject *object
);

G_END_DECLS

#endif /* MATRIX_EVENT_PRIVATE_H */
