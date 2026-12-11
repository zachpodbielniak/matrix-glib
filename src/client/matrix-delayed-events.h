/* matrix-delayed-events.h - messages sent later by the homeserver (MSC4140)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_DELAYED_EVENTS_H
#define MATRIX_DELAYED_EVENTS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "client/matrix-client.h"

G_BEGIN_DECLS

/**
 * MATRIX_DELAYED_EVENTS_FEATURE:
 *
 * The `unstable_features` flag a homeserver advertises in `/versions`
 * when it holds delayed events (MSC4140).
 */
#define MATRIX_DELAYED_EVENTS_FEATURE "org.matrix.msc4140"

/**
 * MATRIX_DELAYED_EVENTS_MAX_DELAY_MS:
 *
 * The longest delay matrix_client_send_delayed_event_async() accepts:
 * 30 days.  A homeserver may allow less; it then refuses the event
 * (`M_MAX_DELAY_EXCEEDED`).
 */
#define MATRIX_DELAYED_EVENTS_MAX_DELAY_MS (G_GUINT64_CONSTANT(30) * 24 * 60 * 60 * 1000)

/**
 * MatrixDelayedAction:
 * @MATRIX_DELAYED_ACTION_CANCEL: the event is dropped and never sent
 * @MATRIX_DELAYED_ACTION_RESTART: the delay starts again from now
 * @MATRIX_DELAYED_ACTION_SEND: the event is sent now
 *
 * What matrix_client_update_delayed_event_async() asks the homeserver to
 * do with a delayed event.
 */
typedef enum
{
	MATRIX_DELAYED_ACTION_CANCEL,
	MATRIX_DELAYED_ACTION_RESTART,
	MATRIX_DELAYED_ACTION_SEND
} MatrixDelayedAction;

GType
matrix_delayed_action_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_DELAYED_ACTION (matrix_delayed_action_get_type ())

gboolean
matrix_client_supports_delayed_events(
	MatrixClient *self
);

void
matrix_client_send_delayed_event_async(
	MatrixClient        *self,
	const gchar         *room_id,
	const gchar         *event_type,
	JsonObject          *content,
	guint64              delay_ms,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_client_send_delayed_event_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_update_delayed_event_async(
	MatrixClient        *self,
	const gchar         *delay_id,
	MatrixDelayedAction  action,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_update_delayed_event_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

void
matrix_client_get_delayed_events_async(
	MatrixClient        *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

GStrv
matrix_client_get_delayed_events_finish(
	MatrixClient  *self,
	GAsyncResult  *result,
	GError       **error
);

G_END_DECLS

#endif /* MATRIX_DELAYED_EVENTS_H */
