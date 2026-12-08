/* matrix-url-preview.c - parsed, sanitised URL previews (OpenGraph from /preview_url)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The homeserver fetches a web page and answers with OpenGraph keys
 * (`og:title`, `og:description`, `og:image` rewritten to an mxc:// URI,
 * `og:image:width`, ...).  Everything in that object is controlled by an
 * arbitrary web page, relayed by the homeserver, so MatrixUrlPreview
 * keeps only what it can check:
 *
 *   - text fields are repaired to valid UTF-8, stripped of control and
 *     format characters (bidi overrides included) and cut to a bounded
 *     length; text that is empty afterwards is dropped;
 *   - the image must be a valid mxc:// URI (a page-controlled http URL
 *     is never handed on, so no client fetches it and leaks the user's
 *     address to the page);
 *   - dimensions and size must be integers in range, the image type an
 *     `image/...` media type.
 *
 * Anything else reads as absent.  A preview with no title, description
 * or image is useless and fails to parse.
 */

#include "matrix-glib.h"
#include "util/matrix-util-private.h"

#include <string.h>

/* Longest accepted og:image:type, in bytes. */
#define URL_PREVIEW_MAX_MIMETYPE (255)

struct _MatrixUrlPreview
{
	gint    ref_count;
	gchar  *title;
	gchar  *description;
	gchar  *site_name;
	gchar  *image_url;
	gchar  *image_mimetype;
	gint    image_width;
	gint    image_height;
	gint64  image_size;
};

G_DEFINE_BOXED_TYPE(MatrixUrlPreview, matrix_url_preview, matrix_url_preview_ref, matrix_url_preview_unref)

/* Untrusted text: valid UTF-8, no control/format characters, at most
 * @max characters; NULL when absent, not a string, or empty after. */
static gchar *
clean_text(
	JsonObject  *og,
	const gchar *member,
	guint        max
){
	g_autofree gchar *valid = NULL;
	const gchar *text;
	const gchar *p;
	GString *out;
	guint count;

	text = matrix_json_object_get_string(og, member);
	if (text == NULL)
		return NULL;
	valid = g_utf8_make_valid(text, -1);
	out = g_string_new(NULL);
	count = 0;
	for (p = valid; *p != '\0' && count < max; p = g_utf8_next_char(p))
	{
		gunichar c;
		GUnicodeType type;

		c = g_utf8_get_char(p);
		type = g_unichar_type(c);
		if (type == G_UNICODE_CONTROL || type == G_UNICODE_FORMAT)
		{
			/* Line breaks become spaces; other controls vanish. */
			if (c == '\n' || c == '\r' || c == '\t')
				g_string_append_c(out, ' ');
			continue;
		}
		g_string_append_unichar(out, c);
		count++;
	}
	g_strstrip(out->str);
	out->len = strlen(out->str);
	if (out->len == 0)
	{
		g_string_free(out, TRUE);
		return NULL;
	}
	return g_string_free(out, FALSE);
}

/* An integer member in [@min, @max], else -1. */
static gint64
bounded(
	JsonObject  *og,
	const gchar *member,
	gint64       min,
	gint64       max
){
	gint64 value;

	if (!matrix_json_object_get_int(og, member, &value) || value < min || value > max)
		return -1;
	return value;
}

/**
 * matrix_url_preview_new_from_json:
 * @og: the OpenGraph object `/preview_url` answered with (untrusted)
 * @error: return location for a #GError
 *
 * Parses and sanitises a URL preview: `og:title`, `og:description`,
 * `og:site_name` (cleaned, cut to %MATRIX_URL_PREVIEW_MAX_TITLE /
 * %MATRIX_URL_PREVIEW_MAX_DESCRIPTION characters), `og:image` (only a
 * valid mxc:// URI), `og:image:type` (only `image/...`),
 * `og:image:width` / `og:image:height` (1..%MATRIX_URL_PREVIEW_MAX_IMAGE_DIMENSION)
 * and `matrix:image:size` (bytes).  Invalid fields read as absent.
 *
 * Returns: (transfer full) (nullable): the preview, or %NULL with
 *   %MATRIX_ERROR_PROTOCOL when it has no usable title, description or
 *   image
 */
MatrixUrlPreview *
matrix_url_preview_new_from_json(
	JsonObject  *og,
	GError     **error
){
	MatrixUrlPreview *self;
	const gchar *image;
	const gchar *type;
	gint64 value;

	g_return_val_if_fail(og != NULL, NULL);

	self = g_new0(MatrixUrlPreview, 1);
	self->ref_count = 1;

	/* 1. Text. */
	self->title = clean_text(og, "og:title", MATRIX_URL_PREVIEW_MAX_TITLE);
	self->description = clean_text(og, "og:description", MATRIX_URL_PREVIEW_MAX_DESCRIPTION);
	self->site_name = clean_text(og, "og:site_name", MATRIX_URL_PREVIEW_MAX_TITLE);

	/* 2. The image: only something the homeserver stored (mxc://). */
	image = matrix_json_object_get_string(og, "og:image");
	if (matrix_mxc_uri_is_valid(image))
		self->image_url = g_strdup(image);
	type = matrix_json_object_get_string(og, "og:image:type");
	if (self->image_url != NULL && type != NULL && g_str_has_prefix(type, "image/") &&
	    strlen(type) <= URL_PREVIEW_MAX_MIMETYPE && g_utf8_validate(type, -1, NULL) &&
	    strpbrk(type, " \t\r\n\"\\;") == NULL)
		self->image_mimetype = g_strdup(type);
	value = self->image_url != NULL ? bounded(og, "og:image:width", 1, MATRIX_URL_PREVIEW_MAX_IMAGE_DIMENSION) : -1;
	self->image_width = (gint)value;
	value = self->image_url != NULL ? bounded(og, "og:image:height", 1, MATRIX_URL_PREVIEW_MAX_IMAGE_DIMENSION) : -1;
	self->image_height = (gint)value;
	self->image_size = self->image_url != NULL ? bounded(og, "matrix:image:size", 0, G_MAXINT64) : -1;

	/* 3. Nothing to show is no preview. */
	if (self->title == NULL && self->description == NULL && self->image_url == NULL)
	{
		matrix_url_preview_unref(self);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "The URL preview has no usable title, description or image");
		return NULL;
	}
	return self;
}

/**
 * matrix_url_preview_ref:
 * @self: a #MatrixUrlPreview
 *
 * Returns: (transfer full): @self
 */
MatrixUrlPreview *
matrix_url_preview_ref(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_url_preview_unref:
 * @self: (transfer full): a #MatrixUrlPreview
 *
 * Drops a reference; frees @self with the last one.
 */
void
matrix_url_preview_unref(
	MatrixUrlPreview *self
){
	g_return_if_fail(self != NULL);
	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->title);
	g_free(self->description);
	g_free(self->site_name);
	g_free(self->image_url);
	g_free(self->image_mimetype);
	g_free(self);
}

/**
 * matrix_url_preview_get_title:
 * @self: a #MatrixUrlPreview
 *
 * Returns: (nullable): the sanitised `og:title`, or %NULL
 */
const gchar *
matrix_url_preview_get_title(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->title;
}

/**
 * matrix_url_preview_get_description:
 * @self: a #MatrixUrlPreview
 *
 * Returns: (nullable): the sanitised `og:description`, or %NULL
 */
const gchar *
matrix_url_preview_get_description(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->description;
}

/**
 * matrix_url_preview_get_site_name:
 * @self: a #MatrixUrlPreview
 *
 * Returns: (nullable): the sanitised `og:site_name`, or %NULL
 */
const gchar *
matrix_url_preview_get_site_name(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->site_name;
}

/**
 * matrix_url_preview_get_image_url:
 * @self: a #MatrixUrlPreview
 *
 * Returns: (nullable): the image as a valid `mxc://` URI (download it
 *   through #MatrixMediaManager), or %NULL
 */
const gchar *
matrix_url_preview_get_image_url(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->image_url;
}

/**
 * matrix_url_preview_get_image_mimetype:
 * @self: a #MatrixUrlPreview
 *
 * Returns: (nullable): the image's `image/...` type, or %NULL
 */
const gchar *
matrix_url_preview_get_image_mimetype(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->image_mimetype;
}

/**
 * matrix_url_preview_get_image_width:
 * @self: a #MatrixUrlPreview
 *
 * Returns: the image width in pixels, or -1 when unknown
 */
gint
matrix_url_preview_get_image_width(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->image_width;
}

/**
 * matrix_url_preview_get_image_height:
 * @self: a #MatrixUrlPreview
 *
 * Returns: the image height in pixels, or -1 when unknown
 */
gint
matrix_url_preview_get_image_height(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->image_height;
}

/**
 * matrix_url_preview_get_image_size:
 * @self: a #MatrixUrlPreview
 *
 * Returns: the image size in bytes (`matrix:image:size`), or -1 when
 *   unknown
 */
gint64
matrix_url_preview_get_image_size(
	MatrixUrlPreview *self
){
	g_return_val_if_fail(self != NULL, -1);
	return self->image_size;
}

/* ── MatrixMediaManager convenience ──────────────────────────────────── */

static void
on_preview_json(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	MatrixUrlPreview *preview;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_media_manager_preview_url_finish(MATRIX_MEDIA_MANAGER(source), result, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	if (!JSON_NODE_HOLDS_OBJECT(root))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "The URL preview is not an object");
		return;
	}
	preview = matrix_url_preview_new_from_json(json_node_get_object(root), &error);
	if (preview == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, preview, (GDestroyNotify)matrix_url_preview_unref);
}

/**
 * matrix_media_manager_get_url_preview_async:
 * @self: a #MatrixMediaManager
 * @url: the `http(s)://` URL to preview
 * @ts: the preferred point in time in milliseconds, or a negative value
 * @room_is_encrypted: whether the URL comes from an encrypted room
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * matrix_media_manager_preview_url_async() (with all its refusals: an
 * encrypted room, previews not enabled, a non-http(s) URL; no request
 * is made then), parsed with matrix_url_preview_new_from_json().
 */
void
matrix_media_manager_get_url_preview_async(
	MatrixMediaManager *self,
	const gchar        *url,
	gint64              ts,
	gboolean            room_is_encrypted,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_media_manager_get_url_preview_async);
	matrix_media_manager_preview_url_async(self, url, ts, room_is_encrypted, cancellable, on_preview_json, task);
}

/**
 * matrix_media_manager_get_url_preview_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the parsed preview
 */
MatrixUrlPreview *
matrix_media_manager_get_url_preview_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}
