/* matrix-ids.c - validation of Matrix identifiers and mxc:// URIs
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Every identifier that arrives from a homeserver goes through one of
 * these checks before matrix-glib keys a hash table, a store row or a
 * request path on it.  The grammar follows the "Appendices: Identifier
 * Grammar" section of the spec (v1.17): user ids are "@localpart:server",
 * room aliases "#alias:server"; room ids and event ids are opaque after
 * their sigil (room version 12 room ids and v3+ event ids carry no server
 * part), so only their sigil, length and character class are checked.
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"

#include <string.h>

/*
 * Opaque id body: printable ASCII without whitespace, 1..254 bytes after
 * the sigil.  Rejecting controls and non-ASCII keeps hostile ids out of
 * logs and request paths even though they are escaped there.
 */
static gboolean
check_opaque_id(
	const gchar *id,
	gchar        sigil
){
	const gchar *p;
	gsize len;

	if (id == NULL || id[0] != sigil)
		return FALSE;
	len = strnlen(id, MATRIX_ID_MAX_LEN + 1);
	if (len < 2 || len > MATRIX_ID_MAX_LEN)
		return FALSE;
	for (p = id + 1; *p != '\0'; p++)
		if ((guchar)*p <= 0x20 || (guchar)*p >= 0x7f)
			return FALSE;
	return TRUE;
}

/**
 * matrix_id_is_valid_user_id:
 * @user_id: (nullable): a candidate user id
 *
 * Checks `@localpart:server.name`: at most %MATRIX_ID_MAX_LEN bytes, a
 * non-empty printable-ASCII localpart and a valid server name.
 *
 * Returns: %TRUE if @user_id is well formed
 */
gboolean
matrix_id_is_valid_user_id(
	const gchar *user_id
){
	return matrix_is_valid_user_id(user_id);
}

/**
 * matrix_id_is_valid_room_id:
 * @room_id: (nullable): a candidate room id
 *
 * Checks `!opaque` (with or without a `:server` suffix, which room
 * version 12 dropped): at most %MATRIX_ID_MAX_LEN bytes of printable
 * ASCII without whitespace.
 *
 * Returns: %TRUE if @room_id is well formed
 */
gboolean
matrix_id_is_valid_room_id(
	const gchar *room_id
){
	return check_opaque_id(room_id, '!');
}

/**
 * matrix_id_is_valid_event_id:
 * @event_id: (nullable): a candidate event id
 *
 * Checks `$opaque` (room versions 1 and 2 add `:server`, later versions
 * use an unpadded base64 hash): at most %MATRIX_ID_MAX_LEN bytes of
 * printable ASCII without whitespace.
 *
 * Returns: %TRUE if @event_id is well formed
 */
gboolean
matrix_id_is_valid_event_id(
	const gchar *event_id
){
	return check_opaque_id(event_id, '$');
}

/**
 * matrix_id_is_valid_room_alias:
 * @alias: (nullable): a candidate room alias
 *
 * Checks `#alias:server.name` with a non-empty alias part and a valid
 * server name.
 *
 * Returns: %TRUE if @alias is well formed
 */
gboolean
matrix_id_is_valid_room_alias(
	const gchar *alias
){
	const gchar *colon;

	if (!check_opaque_id(alias, '#'))
		return FALSE;
	colon = strchr(alias, ':');
	if (colon == NULL || colon == alias + 1)
		return FALSE;
	return matrix_is_valid_server_name(colon + 1);
}

/**
 * matrix_id_is_valid_server_name:
 * @server_name: (nullable): a candidate server name
 *
 * Checks the `host[:port]` grammar of a server name (DNS name, IPv4
 * literal or bracketed IPv6 literal).
 *
 * Returns: %TRUE if @server_name is well formed
 */
gboolean
matrix_id_is_valid_server_name(
	const gchar *server_name
){
	return matrix_is_valid_server_name(server_name);
}

/**
 * matrix_id_get_server_name:
 * @id: a user id, room alias, or a room/event id that carries a server
 *
 * Extracts the server name after the first `:`.
 *
 * Returns: (transfer full) (nullable): the server name, or %NULL when
 *   @id has none or it is not a valid server name
 */
gchar *
matrix_id_get_server_name(
	const gchar *id
){
	const gchar *colon;

	if (id == NULL || strnlen(id, MATRIX_ID_MAX_LEN + 1) > MATRIX_ID_MAX_LEN)
		return NULL;
	colon = strchr(id, ':');
	if (colon == NULL || !matrix_is_valid_server_name(colon + 1))
		return NULL;
	return g_strdup(colon + 1);
}

/**
 * matrix_mxc_uri_parse:
 * @uri: (nullable): a candidate `mxc://server/media-id` URI
 * @server_name: (out) (optional) (transfer full): the server name
 * @media_id: (out) (optional) (transfer full): the media id
 * @error: return location for a #GError
 *
 * Parses a content URI.  The server must be a valid server name and the
 * media id must be 1..255 characters of `[A-Za-z0-9_-]`, as the spec
 * requires; anything else (path separators, dots, query strings,
 * percent escapes) is refused, so a hostile URI can never steer a
 * download to another path.
 *
 * Returns: %TRUE if @uri is a valid content URI; otherwise %FALSE with
 *   %MATRIX_ERROR_INVALID_ARGUMENT
 */
gboolean
matrix_mxc_uri_parse(
	const gchar *uri,
	gchar      **server_name,
	gchar      **media_id,
	GError     **error
){
	g_autofree gchar *server = NULL;
	const gchar *rest;
	const gchar *slash;
	const gchar *p;
	gsize len;

	if (server_name != NULL)
		*server_name = NULL;
	if (media_id != NULL)
		*media_id = NULL;

	if (uri == NULL || !g_str_has_prefix(uri, "mxc://") ||
	    strnlen(uri, MATRIX_MXC_URI_MAX_LEN + 1) > MATRIX_MXC_URI_MAX_LEN)
		goto invalid;

	/* Split server and media id at the single slash. */
	rest = uri + strlen("mxc://");
	slash = strchr(rest, '/');
	if (slash == NULL || slash == rest)
		goto invalid;
	server = g_strndup(rest, (gsize)(slash - rest));
	if (!matrix_is_valid_server_name(server))
		goto invalid;

	/* Media id: the spec's [A-Za-z0-9_-] alphabet, bounded. */
	len = strlen(slash + 1);
	if (len == 0 || len > 255)
		goto invalid;
	for (p = slash + 1; *p != '\0'; p++)
		if (!g_ascii_isalnum(*p) && *p != '_' && *p != '-')
			goto invalid;

	if (server_name != NULL)
		*server_name = g_steal_pointer(&server);
	if (media_id != NULL)
		*media_id = g_strdup(slash + 1);
	return TRUE;

invalid:
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
	                    "Not a valid mxc:// content URI");
	return FALSE;
}

/**
 * matrix_mxc_uri_is_valid:
 * @uri: (nullable): a candidate content URI
 *
 * Convenience wrapper over matrix_mxc_uri_parse().
 *
 * Returns: %TRUE if @uri is a valid `mxc://` URI
 */
gboolean
matrix_mxc_uri_is_valid(
	const gchar *uri
){
	return matrix_mxc_uri_parse(uri, NULL, NULL, NULL);
}
