/* matrix-event-registry.h - maps event types to MatrixEvent subclasses
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_EVENT_REGISTRY_H
#define MATRIX_EVENT_REGISTRY_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include <json-glib/json-glib.h>
#include "events/matrix-event.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_EVENT_REGISTRY (matrix_event_registry_get_type ())

G_DECLARE_FINAL_TYPE(MatrixEventRegistry, matrix_event_registry, MATRIX, EVENT_REGISTRY, GObject)

MatrixEventRegistry *
matrix_event_registry_new(void);

MatrixEventRegistry *
matrix_event_registry_get_default(void);

void
matrix_event_registry_register(
	MatrixEventRegistry *self,
	const gchar         *event_type,
	GType                gtype
);

void
matrix_event_registry_unregister(
	MatrixEventRegistry *self,
	const gchar         *event_type
);

GType
matrix_event_registry_lookup(
	MatrixEventRegistry *self,
	const gchar         *event_type,
	gboolean             is_state
);

MatrixEvent *
matrix_event_registry_parse(
	MatrixEventRegistry *self,
	JsonNode            *node,
	const gchar         *room_id,
	GError             **error
);

G_END_DECLS

#endif /* MATRIX_EVENT_REGISTRY_H */
