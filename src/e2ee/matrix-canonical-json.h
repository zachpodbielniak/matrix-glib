/* matrix-canonical-json.h - Matrix canonical JSON serialisation
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_CANONICAL_JSON_H
#define MATRIX_CANONICAL_JSON_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/**
 * MATRIX_CANONICAL_JSON_MAX_DEPTH:
 *
 * The deepest nesting matrix_canonical_json_encode() accepts; deeper
 * (hostile) input fails with %MATRIX_ERROR_TOO_LARGE.
 */
#define MATRIX_CANONICAL_JSON_MAX_DEPTH (64)

/**
 * MATRIX_CANONICAL_JSON_MAX_INT:
 *
 * The largest magnitude of an integer in canonical JSON (2^53 - 1).
 */
#define MATRIX_CANONICAL_JSON_MAX_INT (G_GINT64_CONSTANT(9007199254740991))

gchar *
matrix_canonical_json_encode(
	JsonNode *node,
	GError  **error
);

gchar *
matrix_canonical_json_encode_object(
	JsonObject *object,
	GError    **error
);

gchar *
matrix_canonical_json_signable(
	JsonObject *object,
	GError    **error
);

G_END_DECLS

#endif /* MATRIX_CANONICAL_JSON_H */
