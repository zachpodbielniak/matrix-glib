/* matrix-canonical-json.c - Matrix canonical JSON serialisation
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Canonical JSON (Matrix client-server spec, appendix "Canonical JSON"):
 *   - object keys sorted by Unicode code point (for UTF-8 this is plain
 *     byte order, which strcmp() gives);
 *   - no insignificant whitespace;
 *   - strings as UTF-8, escaping only '"', '\\' and control characters
 *     (\b \f \n \r \t, everything else below U+0020 as \u00xx);
 *   - numbers are integers in [-(2^53)+1, 2^53-1].  A JSON number that
 *     parsed as a double is accepted only when it is integral and in
 *     range (the spec's own vector {"a":-0,"b":1e10}); anything else is
 *     rejected rather than silently rounded.
 * Signatures are computed over this form, so a divergence from other
 * implementations is a verification failure: tests pin the spec vectors.
 */

#include "matrix-glib.h"

#include <math.h>
#include <string.h>

static gboolean encode_node(GString *out, JsonNode *node, guint depth, GError **error);

/* Appends @str as a canonical JSON string literal. */
static gboolean
encode_string(
	GString     *out,
	const gchar *str,
	GError     **error
){
	const guchar *p;

	if (!g_utf8_validate(str, -1, NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Canonical JSON string is not valid UTF-8");
		return FALSE;
	}
	g_string_append_c(out, '"');
	for (p = (const guchar *)str; *p != '\0'; p++)
	{
		switch (*p)
		{
		case '"':  g_string_append(out, "\\\""); break;
		case '\\': g_string_append(out, "\\\\"); break;
		case '\b': g_string_append(out, "\\b"); break;
		case '\f': g_string_append(out, "\\f"); break;
		case '\n': g_string_append(out, "\\n"); break;
		case '\r': g_string_append(out, "\\r"); break;
		case '\t': g_string_append(out, "\\t"); break;
		default:
			if (*p < 0x20)
				g_string_append_printf(out, "\\u%04x", (guint)*p);
			else
				g_string_append_c(out, (gchar)*p);
			break;
		}
	}
	g_string_append_c(out, '"');
	return TRUE;
}

/* Appends an integer, rejecting values outside the canonical range. */
static gboolean
encode_int(
	GString *out,
	gint64   value,
	GError **error
){
	if (value > MATRIX_CANONICAL_JSON_MAX_INT || value < -MATRIX_CANONICAL_JSON_MAX_INT)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Canonical JSON integer is out of range");
		return FALSE;
	}
	g_string_append_printf(out, "%" G_GINT64_FORMAT, value);
	return TRUE;
}

static gint
compare_keys(
	gconstpointer a,
	gconstpointer b
){
	return strcmp(*(const gchar * const *)a, *(const gchar * const *)b);
}

static gboolean
encode_object(
	GString    *out,
	JsonObject *object,
	guint       depth,
	GError    **error
){
	g_autoptr(GPtrArray) keys = NULL;
	GList *members;
	GList *l;
	guint i;

	/* Collect and sort the member names by code point. */
	keys = g_ptr_array_new();
	members = json_object_get_members(object);
	for (l = members; l != NULL; l = l->next)
		g_ptr_array_add(keys, l->data);
	g_list_free(members);
	g_ptr_array_sort(keys, compare_keys);

	g_string_append_c(out, '{');
	for (i = 0; i < keys->len; i++)
	{
		const gchar *key;

		key = g_ptr_array_index(keys, i);
		if (i > 0)
			g_string_append_c(out, ',');
		if (!encode_string(out, key, error))
			return FALSE;
		g_string_append_c(out, ':');
		if (!encode_node(out, json_object_get_member(object, key), depth + 1, error))
			return FALSE;
	}
	g_string_append_c(out, '}');
	return TRUE;
}

static gboolean
encode_array(
	GString   *out,
	JsonArray *array,
	guint      depth,
	GError   **error
){
	guint i;

	g_string_append_c(out, '[');
	for (i = 0; i < json_array_get_length(array); i++)
	{
		if (i > 0)
			g_string_append_c(out, ',');
		if (!encode_node(out, json_array_get_element(array, i), depth + 1, error))
			return FALSE;
	}
	g_string_append_c(out, ']');
	return TRUE;
}

static gboolean
encode_value(
	GString  *out,
	JsonNode *node,
	GError  **error
){
	GType type;

	type = json_node_get_value_type(node);
	if (type == G_TYPE_INT64)
		return encode_int(out, json_node_get_int(node), error);
	if (type == G_TYPE_BOOLEAN)
	{
		g_string_append(out, json_node_get_boolean(node) ? "true" : "false");
		return TRUE;
	}
	if (type == G_TYPE_STRING)
		return encode_string(out, json_node_get_string(node), error);
	if (type == G_TYPE_DOUBLE)
	{
		gdouble d;

		/* Only integral doubles in range: 1e10 and -0 are integers. */
		d = json_node_get_double(node);
		if (!isfinite(d) || d != floor(d) || fabs(d) > (gdouble)MATRIX_CANONICAL_JSON_MAX_INT)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "Canonical JSON does not allow non-integer numbers");
			return FALSE;
		}
		return encode_int(out, (gint64)d, error);
	}
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
	                    "Unsupported value type in canonical JSON");
	return FALSE;
}

static gboolean
encode_node(
	GString  *out,
	JsonNode *node,
	guint     depth,
	GError  **error
){
	if (depth > MATRIX_CANONICAL_JSON_MAX_DEPTH)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Canonical JSON is nested too deeply");
		return FALSE;
	}
	switch (JSON_NODE_TYPE(node))
	{
	case JSON_NODE_OBJECT:
		return encode_object(out, json_node_get_object(node), depth, error);
	case JSON_NODE_ARRAY:
		return encode_array(out, json_node_get_array(node), depth, error);
	case JSON_NODE_NULL:
		g_string_append(out, "null");
		return TRUE;
	case JSON_NODE_VALUE:
	default:
		return encode_value(out, node, error);
	}
}

/**
 * matrix_canonical_json_encode:
 * @node: the JSON value to serialise
 * @error: return location for a #GError
 *
 * Serialises @node as Matrix canonical JSON: keys sorted by code point,
 * no insignificant whitespace, UTF-8 strings with minimal escaping and
 * integers only.  This is the byte string Matrix signatures are
 * computed over.  Non-integral numbers, integers outside ±(2^53 - 1),
 * invalid UTF-8 and nesting deeper than %MATRIX_CANONICAL_JSON_MAX_DEPTH
 * are errors.
 *
 * Returns: (transfer full) (nullable): the canonical serialisation, or
 *   %NULL on error
 */
gchar *
matrix_canonical_json_encode(
	JsonNode *node,
	GError  **error
){
	GString *out;

	g_return_val_if_fail(node != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	out = g_string_new(NULL);
	if (!encode_node(out, node, 0, error))
	{
		matrix_secure_wipe(out->str, out->allocated_len);
		g_string_free(out, TRUE);
		return NULL;
	}
	return g_string_free(out, FALSE);
}

/**
 * matrix_canonical_json_encode_object:
 * @object: the JSON object to serialise
 * @error: return location for a #GError
 *
 * Like matrix_canonical_json_encode() for an object.
 *
 * Returns: (transfer full) (nullable): the canonical serialisation, or
 *   %NULL on error
 */
gchar *
matrix_canonical_json_encode_object(
	JsonObject *object,
	GError    **error
){
	g_autoptr(JsonNode) node = NULL;

	g_return_val_if_fail(object != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, object);
	return matrix_canonical_json_encode(node, error);
}

/**
 * matrix_canonical_json_signable:
 * @object: a signed JSON object
 * @error: return location for a #GError
 *
 * The bytes a Matrix signature over @object covers: @object without its
 * `signatures` and `unsigned` members, as canonical JSON ("Signing JSON"
 * in the spec).  @object itself is not modified.
 *
 * Returns: (transfer full) (nullable): the signable serialisation, or
 *   %NULL on error
 */
gchar *
matrix_canonical_json_signable(
	JsonObject *object,
	GError    **error
){
	g_autoptr(JsonObject) copy = NULL;
	GList *members;
	GList *l;

	g_return_val_if_fail(object != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	/* A shallow copy is enough: only top-level members are dropped. */
	copy = json_object_new();
	members = json_object_get_members(object);
	for (l = members; l != NULL; l = l->next)
	{
		const gchar *name;

		name = l->data;
		if (strcmp(name, "signatures") == 0 || strcmp(name, "unsigned") == 0)
			continue;
		json_object_set_member(copy, name, json_node_copy(json_object_get_member(object, name)));
	}
	g_list_free(members);
	return matrix_canonical_json_encode_object(copy, error);
}
