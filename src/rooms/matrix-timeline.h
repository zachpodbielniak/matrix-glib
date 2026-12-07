/* matrix-timeline.h - a room's timeline as a GListModel of MatrixEvent
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_TIMELINE_H
#define MATRIX_TIMELINE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include "events/matrix-event.h"

G_BEGIN_DECLS

/**
 * MATRIX_TIMELINE_MAX_PAGINATION_LIMIT:
 *
 * Most events one back-pagination request asks for.
 */
#define MATRIX_TIMELINE_MAX_PAGINATION_LIMIT (100)

#define MATRIX_TYPE_TIMELINE (matrix_timeline_get_type ())

G_DECLARE_FINAL_TYPE(MatrixTimeline, matrix_timeline, MATRIX, TIMELINE, GObject)

const gchar *
matrix_timeline_get_room_id(
	MatrixTimeline *self
);

MatrixEvent *
matrix_timeline_lookup_event(
	MatrixTimeline *self,
	const gchar    *event_id
);

gboolean
matrix_timeline_can_paginate_backwards(
	MatrixTimeline *self
);

void
matrix_timeline_paginate_backwards_async(
	MatrixTimeline     *self,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_timeline_paginate_backwards_finish(
	MatrixTimeline *self,
	GAsyncResult   *result,
	GError        **error
);

G_END_DECLS

#endif /* MATRIX_TIMELINE_H */
