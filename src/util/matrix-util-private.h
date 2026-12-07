/* matrix-util-private.h - internal helpers shared across matrix-glib
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed and not part of the API: everything here is
 * G_GNUC_INTERNAL, so it never reaches the shared library's dynamic
 * symbol table or the GIR.
 */

#ifndef MATRIX_UTIL_PRIVATE_H
#define MATRIX_UTIL_PRIVATE_H

#include <glib-object.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/* Longest server-supplied error text kept in a GError message. */
#define MATRIX_SERVER_TEXT_MAX (512)

G_GNUC_INTERNAL void
matrix_json_wipe(
	JsonNode *node
);

G_GNUC_INTERNAL void
matrix_json_node_free_wiped(
	JsonNode *node
);

G_GNUC_INTERNAL GBytes *
matrix_json_to_secure_bytes(
	JsonNode *node
);

G_GNUC_INTERNAL JsonNode *
matrix_json_parse_object(
	const gchar *data,
	gsize        len,
	GError     **error
);

G_GNUC_INTERNAL const gchar *
matrix_json_object_get_string(
	JsonObject  *object,
	const gchar *member
);

G_GNUC_INTERNAL gboolean
matrix_json_object_get_int(
	JsonObject  *object,
	const gchar *member,
	gint64      *out
);

G_GNUC_INTERNAL gchar *
matrix_base64url_encode(
	const guint8 *data,
	gsize         len
);

G_GNUC_INTERNAL gchar *
matrix_random_token(
	gsize    n_bytes,
	GError **error
);

G_GNUC_INTERNAL gchar *
matrix_sanitize_server_text(
	const gchar *text
);

G_GNUC_INTERNAL gboolean
matrix_is_valid_user_id(
	const gchar *user_id
);

G_GNUC_INTERNAL gboolean
matrix_is_valid_server_name(
	const gchar *server_name
);

G_END_DECLS

#endif /* MATRIX_UTIL_PRIVATE_H */
