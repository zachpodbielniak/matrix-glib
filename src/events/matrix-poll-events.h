/* matrix-poll-events.h - polls (MSC3381, stable m.poll.* and unstable)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_POLL_EVENTS_H
#define MATRIX_POLL_EVENTS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "events/matrix-event.h"

G_BEGIN_DECLS

/**
 * MATRIX_POLL_MAX_ANSWERS:
 *
 * Most answers a poll may have (MSC3381 caps it at 20).
 */
#define MATRIX_POLL_MAX_ANSWERS (20)

/**
 * MatrixPollKind:
 * @MATRIX_POLL_KIND_DISCLOSED: results are visible while the poll runs
 * @MATRIX_POLL_KIND_UNDISCLOSED: results are revealed when it ends
 *
 * The `kind` of a poll.
 */
typedef enum
{
	MATRIX_POLL_KIND_DISCLOSED,
	MATRIX_POLL_KIND_UNDISCLOSED
} MatrixPollKind;

GType
matrix_poll_kind_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_POLL_KIND (matrix_poll_kind_get_type ())

/* ── Start ───────────────────────────────────────────────────────────── */

#define MATRIX_TYPE_POLL_START_EVENT (matrix_poll_start_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixPollStartEvent, matrix_poll_start_event, MATRIX, POLL_START_EVENT, MatrixEvent)

gboolean
matrix_poll_start_event_is_unstable(
	MatrixPollStartEvent *self
);

const gchar *
matrix_poll_start_event_get_question(
	MatrixPollStartEvent *self
);

MatrixPollKind
matrix_poll_start_event_get_kind(
	MatrixPollStartEvent *self
);

guint
matrix_poll_start_event_get_max_selections(
	MatrixPollStartEvent *self
);

gchar **
matrix_poll_start_event_get_answer_ids(
	MatrixPollStartEvent *self
);

const gchar *
matrix_poll_start_event_get_answer_text(
	MatrixPollStartEvent *self,
	const gchar          *answer_id
);

/* ── Response ────────────────────────────────────────────────────────── */

#define MATRIX_TYPE_POLL_RESPONSE_EVENT (matrix_poll_response_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixPollResponseEvent, matrix_poll_response_event, MATRIX, POLL_RESPONSE_EVENT, MatrixEvent)

const gchar *
matrix_poll_response_event_get_poll_start_id(
	MatrixPollResponseEvent *self
);

gchar **
matrix_poll_response_event_get_selections(
	MatrixPollResponseEvent *self
);

/* ── End ─────────────────────────────────────────────────────────────── */

#define MATRIX_TYPE_POLL_END_EVENT (matrix_poll_end_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixPollEndEvent, matrix_poll_end_event, MATRIX, POLL_END_EVENT, MatrixEvent)

const gchar *
matrix_poll_end_event_get_poll_start_id(
	MatrixPollEndEvent *self
);

const gchar *
matrix_poll_end_event_get_text(
	MatrixPollEndEvent *self
);

G_END_DECLS

#endif /* MATRIX_POLL_EVENTS_H */
