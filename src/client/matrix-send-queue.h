/* matrix-send-queue.h - ordered, retrying outgoing event queue with local echo
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SEND_QUEUE_H
#define MATRIX_SEND_QUEUE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include "events/matrix-event.h"

G_BEGIN_DECLS

/**
 * MATRIX_SEND_QUEUE_DEFAULT_MAX_RETRIES:
 *
 * Default number of automatic retries after a transient send failure: with
 * the default back-off they wait 1, 2, 4 and 8 seconds.
 */
#define MATRIX_SEND_QUEUE_DEFAULT_MAX_RETRIES (4)

/**
 * MATRIX_SEND_QUEUE_DEFAULT_BACKOFF_MS:
 *
 * Default base delay of the exponential retry back-off, in milliseconds.
 */
#define MATRIX_SEND_QUEUE_DEFAULT_BACKOFF_MS (1000)

#define MATRIX_TYPE_SEND_QUEUE (matrix_send_queue_get_type ())

G_DECLARE_FINAL_TYPE(MatrixSendQueue, matrix_send_queue, MATRIX, SEND_QUEUE, GObject)

guint
matrix_send_queue_get_max_retries(
	MatrixSendQueue *self
);

void
matrix_send_queue_set_max_retries(
	MatrixSendQueue *self,
	guint            max_retries
);

guint
matrix_send_queue_get_backoff_ms(
	MatrixSendQueue *self
);

void
matrix_send_queue_set_backoff_ms(
	MatrixSendQueue *self,
	guint            backoff_ms
);

guint
matrix_send_queue_get_pending_count(
	MatrixSendQueue *self
);

gboolean
matrix_send_queue_retry(
	MatrixSendQueue *self,
	MatrixEvent     *local_echo,
	GError         **error
);

gboolean
matrix_send_queue_cancel(
	MatrixSendQueue *self,
	MatrixEvent     *local_echo,
	GError         **error
);

GPtrArray *
matrix_send_queue_get_held(
	MatrixSendQueue *self
);

gboolean
matrix_send_queue_is_held(
	MatrixSendQueue *self,
	MatrixEvent     *local_echo,
	gboolean        *maybe_sent
);

guint
matrix_send_queue_resume_held(
	MatrixSendQueue *self
);

guint
matrix_send_queue_discard_held(
	MatrixSendQueue *self
);

G_END_DECLS

#endif /* MATRIX_SEND_QUEUE_H */
