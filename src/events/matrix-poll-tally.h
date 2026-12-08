/* matrix-poll-tally.h - poll results (MSC3381)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_POLL_TALLY_H
#define MATRIX_POLL_TALLY_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include "events/matrix-poll-events.h"
#include "rooms/matrix-room.h"

G_BEGIN_DECLS

/**
 * MATRIX_POLL_TALLY_MAX_EVENTS:
 *
 * The most responses and end events a tally keeps; later ones are
 * ignored.
 */
#define MATRIX_POLL_TALLY_MAX_EVENTS (50000)

#define MATRIX_TYPE_POLL_TALLY (matrix_poll_tally_get_type ())

G_DECLARE_FINAL_TYPE(MatrixPollTally, matrix_poll_tally, MATRIX, POLL_TALLY, GObject)

MatrixPollTally *
matrix_poll_tally_new(
	MatrixPollStartEvent *start,
	MatrixRoom           *room,
	const gchar          *own_user_id
);

MatrixPollStartEvent *
matrix_poll_tally_get_start(
	MatrixPollTally *self
);

gboolean
matrix_poll_tally_add_event(
	MatrixPollTally *self,
	MatrixEvent     *event
);

gboolean
matrix_poll_tally_is_ended(
	MatrixPollTally *self
);

const gchar *
matrix_poll_tally_get_end_event_id(
	MatrixPollTally *self
);

gboolean
matrix_poll_tally_get_results_visible(
	MatrixPollTally *self
);

guint
matrix_poll_tally_get_count(
	MatrixPollTally *self,
	const gchar     *answer_id
);

gchar **
matrix_poll_tally_get_voters(
	MatrixPollTally *self,
	const gchar     *answer_id
);

guint
matrix_poll_tally_get_n_voters(
	MatrixPollTally *self
);

gchar **
matrix_poll_tally_get_my_selections(
	MatrixPollTally *self
);

gchar **
matrix_poll_tally_get_winning_answers(
	MatrixPollTally *self
);

void
matrix_poll_tally_load_async(
	MatrixPollTally    *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_poll_tally_load_finish(
	MatrixPollTally *self,
	GAsyncResult    *result,
	GError         **error
);

MatrixPollTally *
matrix_room_get_poll_tally(
	MatrixRoom  *self,
	const gchar *poll_start_id
);

G_END_DECLS

#endif /* MATRIX_POLL_TALLY_H */
