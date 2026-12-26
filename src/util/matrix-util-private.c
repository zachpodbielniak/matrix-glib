/* matrix-util-private.c - internal helpers shared across matrix-glib
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"

#include <string.h>

/*
 * matrix_json_wipe:
 * Overwrites every string value (and object member name) reachable from
 * @node in place.  json-glib frees strings with a plain g_free(), so a
 * request body that carried a password or a response that carried an
 * access token is wiped through this before it is unreferenced.
 */
void
matrix_json_wipe(
	JsonNode *node
){
	if (node == NULL)
		return;

	switch (json_node_get_node_type(node))
	{
	case JSON_NODE_OBJECT:
		{
			JsonObject *object;
			JsonObjectIter iter;
			const gchar *name;
			JsonNode *member;

			object = json_node_get_object(node);
			if (object == NULL)
				return;
			json_object_iter_init(&iter, object);
			while (json_object_iter_next(&iter, &name, &member))
				matrix_json_wipe(member);
			break;
		}
	case JSON_NODE_ARRAY:
		{
			JsonArray *array;
			guint i;

			array = json_node_get_array(node);
			if (array == NULL)
				return;
			for (i = 0; i < json_array_get_length(array); i++)
				matrix_json_wipe(json_array_get_element(array, i));
			break;
		}
	case JSON_NODE_VALUE:
		if (json_node_get_value_type(node) == G_TYPE_STRING)
		{
			gchar *str;

			/* The node owns this heap copy; clearing it in place is safe. */
			str = (gchar *)json_node_get_string(node);
			if (str != NULL)
				matrix_secure_wipe(str, strlen(str));
		}
		break;
	case JSON_NODE_NULL:
	default:
		break;
	}
}

/*
 * matrix_json_node_free_wiped:
 * Wipes and unreferences @node (NULL-safe).
 */
void
matrix_json_node_free_wiped(
	JsonNode *node
){
	if (node == NULL)
		return;
	matrix_json_wipe(node);
	json_node_unref(node);
}

/*
 * matrix_json_to_secure_bytes:
 * Serialises @node compactly into a wipe-on-free GBytes.  The
 * intermediate string is handed over, not copied, so no unwiped copy of
 * the serialised body is left behind.
 */
GBytes *
matrix_json_to_secure_bytes(
	JsonNode *node
){
	g_autoptr(JsonGenerator) generator = NULL;
	gchar *text;
	gsize len;

	generator = json_generator_new();
	json_generator_set_root(generator, node);
	text = json_generator_to_data(generator, &len);
	return matrix_secure_bytes_new_take(text, len);
}

/*
 * matrix_json_parse_object:
 * Parses untrusted JSON that must be an object.  Not valid UTF-8, not
 * JSON, or not an object all yield MATRIX_ERROR_PROTOCOL.
 *
 * Strict, and not only on principle: without it json-glib puts several
 * values after one another ("{}{}") into an array it forgets to make
 * immutable, and json_parser_get_root() then aborts on its own assertion.
 */
JsonNode *
matrix_json_parse_object(
	const gchar *data,
	gsize        len,
	GError     **error
){
	g_autoptr(JsonParser) parser = NULL;
	g_autoptr(GError) local_error = NULL;
	JsonNode *root;

	if (data == NULL || len == 0 || len > G_MAXSSIZE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Empty response where a JSON object was expected");
		return NULL;
	}
	if (!g_utf8_validate(data, (gssize)len, NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Response is not valid UTF-8");
		return NULL;
	}

	parser = json_parser_new_immutable();
	json_parser_set_strict(parser, TRUE);
	if (!json_parser_load_from_data(parser, data, (gssize)len, &local_error))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Response is not valid JSON");
		return NULL;
	}
	root = json_parser_get_root(parser);
	if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Response is not a JSON object");
		return NULL;
	}
	return json_node_ref(root);
}

/*
 * matrix_json_object_get_string:
 * Returns the member as a string only if it exists and is a JSON string;
 * a number, null, object or array yields NULL rather than a coercion.
 */
const gchar *
matrix_json_object_get_string(
	JsonObject  *object,
	const gchar *member
){
	JsonNode *node;

	if (object == NULL)
		return NULL;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) ||
	    json_node_get_value_type(node) != G_TYPE_STRING)
		return NULL;
	return json_node_get_string(node);
}

/*
 * matrix_json_object_get_int:
 * Strictly reads an integer member (a JSON number without fraction).
 */
gboolean
matrix_json_object_get_int(
	JsonObject  *object,
	const gchar *member,
	gint64      *out
){
	JsonNode *node;

	if (object == NULL)
		return FALSE;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) ||
	    json_node_get_value_type(node) != G_TYPE_INT64)
		return FALSE;
	*out = json_node_get_int(node);
	return TRUE;
}

/*
 * matrix_base64url_encode:
 * Unpadded base64url (RFC 4648 section 5), as PKCE and OAuth require.
 */
gchar *
matrix_base64url_encode(
	const guint8 *data,
	gsize         len
){
	gchar *out;
	gchar *p;
	gsize n;

	out = g_base64_encode(data, len);
	for (p = out; *p != '\0'; p++)
	{
		if (*p == '+')
			*p = '-';
		else if (*p == '/')
			*p = '_';
	}
	n = strlen(out);
	while (n > 0 && out[n - 1] == '=')
		out[--n] = '\0';
	return out;
}

/*
 * matrix_random_token:
 * @n_bytes random bytes from the CSPRNG, base64url-encoded.  Used for
 * PKCE verifiers, OAuth state and nonce, and transaction ids.
 */
gchar *
matrix_random_token(
	gsize    n_bytes,
	GError **error
){
	guint8 buf[64];
	gchar *out;

	if (n_bytes == 0 || n_bytes > sizeof(buf))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Invalid random token length");
		return NULL;
	}
	if (!matrix_secure_random(buf, n_bytes, error))
		return NULL;
	out = matrix_base64url_encode(buf, n_bytes);
	matrix_secure_wipe(buf, sizeof(buf));
	return out;
}

/*
 * matrix_sanitize_server_text:
 * Makes server-supplied text safe to show and to log: invalid UTF-8 is
 * repaired, control and format characters (including bidi overrides)
 * are dropped, and the result is capped at MATRIX_SERVER_TEXT_MAX
 * characters.
 */
gchar *
matrix_sanitize_server_text(
	const gchar *text
){
	g_autofree gchar *valid = NULL;
	GString *out;
	const gchar *p;
	guint count;

	if (text == NULL)
		return g_strdup("");

	valid = g_utf8_make_valid(text, -1);
	out = g_string_new(NULL);
	count = 0;
	for (p = valid; *p != '\0' && count < MATRIX_SERVER_TEXT_MAX; p = g_utf8_next_char(p))
	{
		gunichar c;
		GUnicodeType type;

		c = g_utf8_get_char(p);
		type = g_unichar_type(c);
		if (type == G_UNICODE_CONTROL || type == G_UNICODE_FORMAT)
			continue;
		g_string_append_unichar(out, c);
		count++;
	}
	return g_string_free(out, FALSE);
}

/* Checks the host[:port] grammar of a Matrix server name. */
gboolean
matrix_is_valid_server_name(
	const gchar *server_name
){
	const gchar *p;
	const gchar *port;
	gsize len;

	if (server_name == NULL)
		return FALSE;
	len = strlen(server_name);
	if (len == 0 || len > 255)
		return FALSE;

	p = server_name;
	if (*p == '[')
	{
		/* IPv6 literal: hex digits, colons and dots up to ']'. */
		p++;
		if (*p == ']')
			return FALSE;
		while (*p != '\0' && *p != ']')
		{
			if (!g_ascii_isxdigit(*p) && *p != ':' && *p != '.')
				return FALSE;
			p++;
		}
		if (*p != ']')
			return FALSE;
		p++;
	}
	else
	{
		const gchar *start;

		start = p;
		while (*p != '\0' && *p != ':')
		{
			if (!g_ascii_isalnum(*p) && *p != '-' && *p != '.')
				return FALSE;
			p++;
		}
		if (p == start)
			return FALSE;
	}

	if (*p == '\0')
		return TRUE;
	if (*p != ':')
		return FALSE;
	port = p + 1;
	len = strlen(port);
	if (len == 0 || len > 5)
		return FALSE;
	for (p = port; *p != '\0'; p++)
		if (!g_ascii_isdigit(*p))
			return FALSE;
	return g_ascii_strtoull(port, NULL, 10) <= 65535;
}

/* Checks "@localpart:server.name" with the spec's 255-byte limit. */
gboolean
matrix_is_valid_user_id(
	const gchar *user_id
){
	const gchar *colon;
	const gchar *p;

	if (user_id == NULL || user_id[0] != '@' || strlen(user_id) > 255)
		return FALSE;
	colon = strchr(user_id, ':');
	if (colon == NULL || colon == user_id + 1)
		return FALSE;
	for (p = user_id + 1; p < colon; p++)
		if ((guchar)*p <= 0x20 || (guchar)*p >= 0x7f)
			return FALSE;
	return matrix_is_valid_server_name(colon + 1);
}
