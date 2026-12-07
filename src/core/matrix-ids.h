/* matrix-ids.h - validation of Matrix identifiers and mxc:// URIs
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_IDS_H
#define MATRIX_IDS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib.h>

G_BEGIN_DECLS

/**
 * MATRIX_ID_MAX_LEN:
 *
 * Longest user, room, event id or room alias the spec allows, in bytes.
 */
#define MATRIX_ID_MAX_LEN (255)

/**
 * MATRIX_MXC_URI_MAX_LEN:
 *
 * Longest `mxc://` URI matrix-glib accepts, in bytes.
 */
#define MATRIX_MXC_URI_MAX_LEN (1024)

gboolean
matrix_id_is_valid_user_id(
	const gchar *user_id
);

gboolean
matrix_id_is_valid_room_id(
	const gchar *room_id
);

gboolean
matrix_id_is_valid_event_id(
	const gchar *event_id
);

gboolean
matrix_id_is_valid_room_alias(
	const gchar *alias
);

gboolean
matrix_id_is_valid_server_name(
	const gchar *server_name
);

gchar *
matrix_id_get_server_name(
	const gchar *id
);

gboolean
matrix_mxc_uri_parse(
	const gchar *uri,
	gchar      **server_name,
	gchar      **media_id,
	GError     **error
);

gboolean
matrix_mxc_uri_is_valid(
	const gchar *uri
);

G_END_DECLS

#endif /* MATRIX_IDS_H */
