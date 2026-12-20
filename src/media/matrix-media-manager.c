/* matrix-media-manager.c - content repository: upload, download, cache
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Rules this file enforces:
 *
 *   - Every mxc:// URI is validated (matrix_mxc_uri_parse()) before a
 *     request is built, and its parts are path-escaped, so a hostile URI
 *     cannot steer a request.  Media is always fetched from the user's
 *     own homeserver, never from the server named in the URI.
 *   - Downloads and thumbnails use the authenticated endpoints
 *     (/_matrix/client/v1/media, spec v1.11).  The unauthenticated legacy
 *     /_matrix/media/v3 endpoints are used only when the server is known
 *     (MatrixServerInfo) *not* to advertise v1.11 and the
 *     allow-legacy-media property permits it; legacy requests never
 *     carry the access token.  The transport attaches the token only to
 *     the homeserver origin in any case.
 *   - Uploads and downloads are size-capped before allocation (the
 *     transport stops reading at the cap).
 *   - Encrypted attachments are hash-verified before decryption (see
 *     matrix-encrypted-file.c); the cache holds only AES-GCM-wrapped
 *     blobs (see matrix-media-cache.c).
 *   - URL previews leak the URL to the homeserver, so they are off by
 *     default and always refused for encrypted rooms.
 */

#include "matrix-glib.h"
#include "http/matrix-http-private.h"
#include "media/matrix-media-cache-private.h"
#include "util/matrix-util-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define MAX_PREVIEW_URL_LEN (2048)
#define MAX_CONTENT_TYPE_LEN (255)
#define MAX_FILENAME_LEN (255)
#define MAX_THUMBNAIL_DIM (4096)

struct _MatrixMediaManager
{
	GObject           parent_instance;

	MatrixHttp       *http;
	MatrixServerInfo *server_info;
	MatrixMediaCache *cache;
	guint             cache_generation;     /* bumped by every set_cache: a later one wins */
	guint64           max_upload_size;
	guint64           max_download_size;
	gboolean          allow_legacy_media;
	gboolean          allow_url_previews;
	guint64           server_upload_limit;  /* m.upload.size, 0 = unknown */
	guint             pending_retries;      /* M_NOT_YET_UPLOADED retries */
	guint             pending_delay_ms;     /* first retry delay, doubled */
};

enum
{
	PROP_0,
	PROP_HTTP,
	PROP_SERVER_INFO,
	PROP_MAX_UPLOAD_SIZE,
	PROP_MAX_DOWNLOAD_SIZE,
	PROP_ALLOW_LEGACY_MEDIA,
	PROP_ALLOW_URL_PREVIEWS,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

G_DEFINE_FINAL_TYPE(MatrixMediaManager, matrix_media_manager, G_TYPE_OBJECT)

/**
 * matrix_thumbnail_method_get_type:
 *
 * Registers #MatrixThumbnailMethod.
 *
 * Returns: the #GType of #MatrixThumbnailMethod
 */
GType
matrix_thumbnail_method_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_THUMBNAIL_METHOD_SCALE, "MATRIX_THUMBNAIL_METHOD_SCALE", "scale" },
		{ MATRIX_THUMBNAIL_METHOD_CROP, "MATRIX_THUMBNAIL_METHOD_CROP", "crop" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
	{
		GType type;

		type = g_enum_register_static(g_intern_static_string("MatrixThumbnailMethod"), values);
		g_once_init_leave(&type_id, type);
	}
	return (GType)type_id;
}

/* ── GObject ─────────────────────────────────────────────────────────── */

static void
matrix_media_manager_finalize(
	GObject *object
){
	MatrixMediaManager *self;

	self = MATRIX_MEDIA_MANAGER(object);
	matrix_context_release(object);
	g_clear_object(&self->http);
	g_clear_pointer(&self->server_info, matrix_server_info_unref);
	g_clear_pointer(&self->cache, matrix_media_cache_unref);
	G_OBJECT_CLASS(matrix_media_manager_parent_class)->finalize(object);
}

static void
matrix_media_manager_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixMediaManager *self;

	self = MATRIX_MEDIA_MANAGER(object);
	switch (prop_id)
	{
	case PROP_HTTP:
		g_value_set_object(value, self->http);
		break;
	case PROP_SERVER_INFO:
		g_value_set_boxed(value, self->server_info);
		break;
	case PROP_MAX_UPLOAD_SIZE:
		g_value_set_uint64(value, self->max_upload_size);
		break;
	case PROP_MAX_DOWNLOAD_SIZE:
		g_value_set_uint64(value, self->max_download_size);
		break;
	case PROP_ALLOW_LEGACY_MEDIA:
		g_value_set_boolean(value, self->allow_legacy_media);
		break;
	case PROP_ALLOW_URL_PREVIEWS:
		g_value_set_boolean(value, self->allow_url_previews);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_media_manager_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixMediaManager *self;

	self = MATRIX_MEDIA_MANAGER(object);
	switch (prop_id)
	{
	case PROP_HTTP:
		self->http = g_value_dup_object(value);
		break;
	case PROP_SERVER_INFO:
		self->server_info = g_value_dup_boxed(value);
		break;
	case PROP_MAX_UPLOAD_SIZE:
		matrix_media_manager_set_max_upload_size(self, g_value_get_uint64(value));
		break;
	case PROP_MAX_DOWNLOAD_SIZE:
		matrix_media_manager_set_max_download_size(self, g_value_get_uint64(value));
		break;
	case PROP_ALLOW_LEGACY_MEDIA:
		matrix_media_manager_set_allow_legacy_media(self, g_value_get_boolean(value));
		break;
	case PROP_ALLOW_URL_PREVIEWS:
		matrix_media_manager_set_allow_url_previews(self, g_value_get_boolean(value));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_media_manager_class_init(
	MatrixMediaManagerClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_media_manager_finalize;
	object_class->get_property = matrix_media_manager_get_property;
	object_class->set_property = matrix_media_manager_set_property;

	/**
	 * MatrixMediaManager:http:
	 *
	 * The transport to the homeserver.
	 */
	properties[PROP_HTTP] =
		g_param_spec_object("http", NULL, NULL, MATRIX_TYPE_HTTP,
		                    G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixMediaManager:server-info:
	 *
	 * What the homeserver advertises, or %NULL (then v1.11 authenticated
	 * media is assumed).
	 */
	properties[PROP_SERVER_INFO] =
		g_param_spec_boxed("server-info", NULL, NULL, MATRIX_TYPE_SERVER_INFO,
		                   G_PARAM_READWRITE | G_PARAM_CONSTRUCT_ONLY | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixMediaManager:max-upload-size:
	 *
	 * Largest upload accepted, in bytes.
	 */
	properties[PROP_MAX_UPLOAD_SIZE] =
		g_param_spec_uint64("max-upload-size", NULL, NULL, 1, G_MAXUINT64,
		                    MATRIX_MEDIA_DEFAULT_MAX_SIZE,
		                    G_PARAM_READWRITE | G_PARAM_EXPLICIT_NOTIFY | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixMediaManager:max-download-size:
	 *
	 * Largest download accepted, in bytes; the transport stops reading at
	 * this cap.
	 */
	properties[PROP_MAX_DOWNLOAD_SIZE] =
		g_param_spec_uint64("max-download-size", NULL, NULL, 1, G_MAXUINT64,
		                    MATRIX_MEDIA_DEFAULT_MAX_SIZE,
		                    G_PARAM_READWRITE | G_PARAM_EXPLICIT_NOTIFY | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixMediaManager:allow-legacy-media:
	 *
	 * Whether the unauthenticated `/_matrix/media/v3` endpoints may be
	 * used for servers that do not advertise v1.11.  Never used for
	 * servers that do, nor when no #MatrixServerInfo is known.
	 */
	properties[PROP_ALLOW_LEGACY_MEDIA] =
		g_param_spec_boolean("allow-legacy-media", NULL, NULL, TRUE,
		                     G_PARAM_READWRITE | G_PARAM_EXPLICIT_NOTIFY | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixMediaManager:allow-url-previews:
	 *
	 * Whether URL previews may be requested (they reveal the URL to the
	 * homeserver).  Even when %TRUE, previews are refused for encrypted
	 * rooms.
	 */
	properties[PROP_ALLOW_URL_PREVIEWS] =
		g_param_spec_boolean("allow-url-previews", NULL, NULL, FALSE,
		                     G_PARAM_READWRITE | G_PARAM_EXPLICIT_NOTIFY | G_PARAM_STATIC_STRINGS);

	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_media_manager_init(
	MatrixMediaManager *self
){
	matrix_context_capture(G_OBJECT(self));
	self->max_upload_size = MATRIX_MEDIA_DEFAULT_MAX_SIZE;
	self->max_download_size = MATRIX_MEDIA_DEFAULT_MAX_SIZE;
	self->allow_legacy_media = TRUE;
	self->allow_url_previews = FALSE;
	self->pending_retries = MATRIX_MEDIA_PENDING_RETRIES;
	self->pending_delay_ms = MATRIX_MEDIA_PENDING_DELAY_MS;
}

/**
 * matrix_media_manager_new:
 * @http: the transport to the homeserver
 * @server_info: (nullable): what the homeserver advertises; decides
 *   whether the legacy media endpoints may be used
 *
 * Creates a media manager.
 *
 * Returns: (transfer full): a new #MatrixMediaManager
 */
MatrixMediaManager *
matrix_media_manager_new(
	MatrixHttp       *http,
	MatrixServerInfo *server_info
){
	MatrixMediaManager *self;

	g_return_val_if_fail(MATRIX_IS_HTTP(http), NULL);

	self = g_object_new(MATRIX_TYPE_MEDIA_MANAGER, "http", http, "server-info", server_info, NULL);
	/* Retries run where the transport runs. */
	matrix_context_adopt(G_OBJECT(self), matrix_http_get_main_context(http));
	return self;
}

/* ── properties ──────────────────────────────────────────────────────── */

/**
 * matrix_media_manager_get_max_upload_size:
 * @self: a #MatrixMediaManager
 *
 * Returns: the upload cap in bytes
 */
guint64
matrix_media_manager_get_max_upload_size(
	MatrixMediaManager *self
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), 0);
	return self->max_upload_size;
}

/**
 * matrix_media_manager_set_max_upload_size:
 * @self: a #MatrixMediaManager
 * @max_upload_size: the cap in bytes (at least 1)
 *
 * Sets #MatrixMediaManager:max-upload-size.
 */
void
matrix_media_manager_set_max_upload_size(
	MatrixMediaManager *self,
	guint64             max_upload_size
){
	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	g_return_if_fail(max_upload_size > 0);

	if (self->max_upload_size == max_upload_size)
		return;
	self->max_upload_size = max_upload_size;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MAX_UPLOAD_SIZE]);
}

/**
 * matrix_media_manager_get_max_download_size:
 * @self: a #MatrixMediaManager
 *
 * Returns: the download cap in bytes
 */
guint64
matrix_media_manager_get_max_download_size(
	MatrixMediaManager *self
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), 0);
	return self->max_download_size;
}

/**
 * matrix_media_manager_set_max_download_size:
 * @self: a #MatrixMediaManager
 * @max_download_size: the cap in bytes (at least 1)
 *
 * Sets #MatrixMediaManager:max-download-size.
 */
void
matrix_media_manager_set_max_download_size(
	MatrixMediaManager *self,
	guint64             max_download_size
){
	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	g_return_if_fail(max_download_size > 0);

	if (self->max_download_size == max_download_size)
		return;
	self->max_download_size = max_download_size;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MAX_DOWNLOAD_SIZE]);
}

/**
 * matrix_media_manager_get_allow_legacy_media:
 * @self: a #MatrixMediaManager
 *
 * Returns: whether legacy media may be used for pre-v1.11 servers
 */
gboolean
matrix_media_manager_get_allow_legacy_media(
	MatrixMediaManager *self
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), FALSE);
	return self->allow_legacy_media;
}

/**
 * matrix_media_manager_set_allow_legacy_media:
 * @self: a #MatrixMediaManager
 * @allow_legacy_media: the new value
 *
 * Sets #MatrixMediaManager:allow-legacy-media.
 */
void
matrix_media_manager_set_allow_legacy_media(
	MatrixMediaManager *self,
	gboolean            allow_legacy_media
){
	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));

	allow_legacy_media = !!allow_legacy_media;
	if (self->allow_legacy_media == allow_legacy_media)
		return;
	self->allow_legacy_media = allow_legacy_media;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_ALLOW_LEGACY_MEDIA]);
}

/**
 * matrix_media_manager_get_allow_url_previews:
 * @self: a #MatrixMediaManager
 *
 * Returns: whether URL previews may be requested
 */
gboolean
matrix_media_manager_get_allow_url_previews(
	MatrixMediaManager *self
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), FALSE);
	return self->allow_url_previews;
}

/**
 * matrix_media_manager_set_allow_url_previews:
 * @self: a #MatrixMediaManager
 * @allow_url_previews: the new value
 *
 * Sets #MatrixMediaManager:allow-url-previews.
 */
void
matrix_media_manager_set_allow_url_previews(
	MatrixMediaManager *self,
	gboolean            allow_url_previews
){
	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));

	allow_url_previews = !!allow_url_previews;
	if (self->allow_url_previews == allow_url_previews)
		return;
	self->allow_url_previews = allow_url_previews;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_ALLOW_URL_PREVIEWS]);
}

/* Does the server advertise spec v1.11 or later? */
static gboolean
server_has_authenticated_media(
	MatrixServerInfo *info
){
	const gchar * const *versions;
	guint i;

	versions = matrix_server_info_get_versions(info);
	for (i = 0; versions != NULL && versions[i] != NULL; i++)
	{
		guint64 major;
		guint64 minor;
		gchar *end;

		if (versions[i][0] != 'v' || !g_ascii_isdigit(versions[i][1]))
			continue;
		major = g_ascii_strtoull(versions[i] + 1, &end, 10);
		if (*end != '.' || !g_ascii_isdigit(end[1]))
			continue;
		minor = g_ascii_strtoull(end + 1, &end, 10);
		if (*end != '\0')
			continue;
		if (major > 1 || (major == 1 && minor >= 11))
			return TRUE;
	}
	return matrix_server_info_has_feature(info, "org.matrix.msc3916.stable");
}

/**
 * matrix_media_manager_uses_legacy_media:
 * @self: a #MatrixMediaManager
 *
 * Tells whether downloads go to the unauthenticated legacy endpoints:
 * only when a #MatrixServerInfo is known, it does not advertise v1.11 (or
 * `org.matrix.msc3916.stable`), and #MatrixMediaManager:allow-legacy-media
 * is %TRUE.
 *
 * Returns: %TRUE if legacy media endpoints are used
 */
gboolean
matrix_media_manager_uses_legacy_media(
	MatrixMediaManager *self
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), FALSE);

	return self->allow_legacy_media && self->server_info != NULL &&
	       !server_has_authenticated_media(self->server_info);
}

/* ── cache ───────────────────────────────────────────────────────────── */

/**
 * matrix_media_manager_set_cache:
 * @self: a #MatrixMediaManager
 * @directory: (type filename): the cache directory (created 0700)
 * @cache_key: exactly %MATRIX_MEDIA_CACHE_KEY_LEN bytes of secret key
 *   material, kept per account in the secret store
 * @max_bytes: size bound of the cache; least recently used entries are
 *   evicted beyond it
 * @error: return location for a #GError
 *
 * Enables the on-disk cache.  Entries are named by an HMAC of the mxc URI
 * and stored AES-256-GCM encrypted, never in plaintext; a tampered entry
 * is discarded and refetched.  Replaces any previous cache.
 *
 * This creates the directory: blocking disk I/O, so never call it on a
 * thread that runs a main loop.  Use matrix_media_manager_set_cache_async()
 * there.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_media_manager_set_cache(
	MatrixMediaManager *self,
	const gchar        *directory,
	GBytes             *cache_key,
	guint64             max_bytes,
	GError            **error
){
	MatrixMediaCache *cache;

	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	cache = matrix_media_cache_new(directory, cache_key, max_bytes, error);
	if (cache == NULL)
		return FALSE;
	self->cache_generation++;
	g_clear_pointer(&self->cache, matrix_media_cache_unref);
	self->cache = cache;
	return TRUE;
}

/* What a set_cache_async() worker needs: copies, nothing of the manager. */
typedef struct
{
	gchar            *directory;
	GBytes           *key;          /* the caller's (wipe-on-free if theirs was) */
	guint64           max_bytes;
	guint             generation;
} SetCacheJob;

static void
set_cache_job_free(
	gpointer data
){
	SetCacheJob *job;

	job = data;
	g_free(job->directory);
	g_clear_pointer(&job->key, g_bytes_unref);
	g_free(job);
}

/* Worker thread: creates the directory and derives the subkeys. */
static void
set_cache_thread(
	GTask        *task,
	gpointer      source_object,
	gpointer      task_data,
	GCancellable *cancellable
){
	SetCacheJob *job;
	MatrixMediaCache *cache;
	GError *error;

	job = task_data;
	error = NULL;
	cache = matrix_media_cache_new(job->directory, job->key, job->max_bytes, &error);
	if (cache == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, cache, (GDestroyNotify)matrix_media_cache_unref);
}

/**
 * matrix_media_manager_set_cache_async:
 * @self: a #MatrixMediaManager
 * @directory: (type filename): the cache directory (created 0700)
 * @cache_key: exactly %MATRIX_MEDIA_CACHE_KEY_LEN bytes of secret key
 *   material, kept per account in the secret store
 * @max_bytes: size bound of the cache
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * matrix_media_manager_set_cache() with the directory created on a
 * worker thread; the cache is installed, and @callback called, on the
 * thread-default context of the caller.  When several are in flight the
 * one called last wins (an earlier one that finishes later is not
 * installed, and reports success).
 *
 * Since: 0.22.7
 */
void
matrix_media_manager_set_cache_async(
	MatrixMediaManager *self,
	const gchar        *directory,
	GBytes             *cache_key,
	guint64             max_bytes,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GTask) task = NULL;
	SetCacheJob *job;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_media_manager_set_cache_async);
	job = g_new0(SetCacheJob, 1);
	job->directory = g_strdup(directory);
	job->key = cache_key != NULL ? g_bytes_ref(cache_key) : NULL;
	job->max_bytes = max_bytes;
	job->generation = ++self->cache_generation;
	g_task_set_task_data(task, job, set_cache_job_free);
	g_task_run_in_thread(task, set_cache_thread);
}

/**
 * matrix_media_manager_set_cache_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Installs the cache the worker made, unless a later set_cache call
 * superseded it.
 *
 * Returns: %TRUE on success
 *
 * Since: 0.22.7
 */
gboolean
matrix_media_manager_set_cache_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	MatrixMediaCache *cache;
	SetCacheJob *job;

	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);

	cache = g_task_propagate_pointer(G_TASK(result), error);
	if (cache == NULL)
		return FALSE;
	job = g_task_get_task_data(G_TASK(result));
	if (job->generation != self->cache_generation)
	{
		/* superseded: the later call's cache stands */
		matrix_media_cache_unref(cache);
		return TRUE;
	}
	g_clear_pointer(&self->cache, matrix_media_cache_unref);
	self->cache = cache;
	return TRUE;
}

/**
 * matrix_media_manager_clear_cache:
 * @self: a #MatrixMediaManager
 * @error: return location for a #GError
 *
 * Deletes every cache entry.  Without a cache this does nothing.
 *
 * This walks and unlinks files: blocking disk I/O, so never call it on a
 * thread that runs a main loop.  Use
 * matrix_media_manager_clear_cache_async() there.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_media_manager_clear_cache(
	MatrixMediaManager *self,
	GError            **error
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), FALSE);

	if (self->cache == NULL)
		return TRUE;
	return matrix_media_cache_clear(self->cache, error);
}

/* Worker thread: empties the cache the task holds a reference on. */
static void
clear_cache_thread(
	GTask        *task,
	gpointer      source_object,
	gpointer      task_data,
	GCancellable *cancellable
){
	GError *error;

	error = NULL;
	if (task_data == NULL || matrix_media_cache_clear(task_data, &error))
		g_task_return_boolean(task, TRUE);
	else
		g_task_return_error(task, error);
}

/**
 * matrix_media_manager_clear_cache_async:
 * @self: a #MatrixMediaManager
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * matrix_media_manager_clear_cache() on a worker thread: the cache in use
 * when this is called is emptied; @callback is called on the
 * thread-default context of the caller.
 *
 * Since: 0.22.7
 */
void
matrix_media_manager_clear_cache_async(
	MatrixMediaManager *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GTask) task = NULL;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_media_manager_clear_cache_async);
	if (self->cache != NULL)
		g_task_set_task_data(task, matrix_media_cache_ref(self->cache), (GDestroyNotify)matrix_media_cache_unref);
	g_task_run_in_thread(task, clear_cache_thread);
}

/**
 * matrix_media_manager_clear_cache_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 *
 * Since: 0.22.7
 */
gboolean
matrix_media_manager_clear_cache_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── upload ──────────────────────────────────────────────────────────── */

/* A caller-supplied header-ish value: bounded printable ASCII/UTF-8. */
static gboolean
check_text(
	const gchar *text,
	gsize        max_len
){
	const gchar *p;

	if (text == NULL || *text == '\0' || strlen(text) > max_len ||
	    !g_utf8_validate(text, -1, NULL))
		return FALSE;
	for (p = text; *p != '\0'; p++)
		if ((guchar)*p < 0x20 || (guchar)*p == 0x7f)
			return FALSE;
	return TRUE;
}

typedef struct
{
	MatrixEncryptedFile *file;      /* encrypted upload/download */
	gchar               *cache_name;
	gchar               *url;       /* download: for M_NOT_YET_UPLOADED retries */
	MatrixHttpFlags      flags;
	guint                attempts;
	guint64              max_bytes; /* download: this request's cap (0: the manager's) */
	GBytes              *plain;     /* encrypted download: verified plaintext */
	gboolean             refetched; /* a cache hit failed its hash; now from the network */
} MediaTaskData;

static void
media_task_data_free(
	gpointer user_data
){
	MediaTaskData *data;

	data = (MediaTaskData *)user_data;
	g_clear_pointer(&data->file, matrix_encrypted_file_unref);
	g_clear_pointer(&data->plain, g_bytes_unref);
	g_free(data->cache_name);
	g_free(data->url);
	g_free(data);
}

static GTask *
media_task_new(
	MatrixMediaManager *self,
	gpointer            source_tag,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, source_tag);
	g_task_set_task_data(task, g_new0(MediaTaskData, 1), media_task_data_free);
	return task;
}

static void
on_uploaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	MediaTaskData *data;
	GError *error;
	const gchar *uri;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}

	/* The server's answer is untrusted: it must be a valid mxc URI. */
	uri = matrix_json_object_get_string(json_node_get_object(root), "content_uri");
	if (!matrix_mxc_uri_is_valid(uri))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "Upload response lacks a valid content_uri");
		return;
	}
	if (data->file != NULL)
	{
		matrix_encrypted_file_set_url(data->file, uri, NULL);
		g_task_return_pointer(task, matrix_encrypted_file_ref(data->file),
		                      (GDestroyNotify)matrix_encrypted_file_unref);
		return;
	}
	g_task_return_pointer(task, g_strdup(uri), g_free);
}

/* The upload cap in force: ours, and the server's m.upload.size once
 * known (matrix_media_manager_get_config_async()). */
static guint64
upload_limit(
	MatrixMediaManager *self
){
	if (self->server_upload_limit > 0)
		return MIN(self->max_upload_size, self->server_upload_limit);
	return self->max_upload_size;
}

/* FALSE (and @task completed and dropped) when @body is too large. */
static gboolean
check_upload_size(
	MatrixMediaManager *self,
	GTask              *task,
	GBytes             *body
){
	if ((guint64)g_bytes_get_size(body) <= upload_limit(self))
		return TRUE;
	g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
	                        "Upload exceeds the %" G_GUINT64_FORMAT "-byte limit", upload_limit(self));
	g_object_unref(task);
	return FALSE;
}

/* POST /_matrix/media/v3/upload?filename=... for @task. */
static void
upload_start(
	MatrixMediaManager *self,
	GTask              *task,
	GBytes             *body,
	const gchar        *content_type,
	const gchar        *filename
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *url = NULL;
	GError *error;

	if (!check_upload_size(self, task, body))
		return;
	if (content_type == NULL)
		content_type = "application/octet-stream";
	if (!check_text(content_type, MAX_CONTENT_TYPE_LEN) ||
	    (filename != NULL && !check_text(filename, MAX_FILENAME_LEN)))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Invalid content type or file name");
		g_object_unref(task);
		return;
	}

	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (filename != NULL)
		g_hash_table_insert(query, (gpointer)"filename", (gpointer)filename);
	error = NULL;
	url = matrix_http_build_url(self->http, "/_matrix/media/v3/upload", query, &error);
	if (url == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_http_send_internal(self->http, "POST", url, body, content_type, MATRIX_HTTP_FLAG_NONE,
	                          NULL, g_task_get_cancellable(task), on_uploaded, task);
}

/**
 * matrix_media_manager_upload_async:
 * @self: a #MatrixMediaManager
 * @data: the bytes to upload
 * @content_type: (nullable): the MIME type (default
 *   `application/octet-stream`)
 * @filename: (nullable): the file name to record
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Uploads to the content repository (`POST /_matrix/media/v3/upload`).
 * Data over #MatrixMediaManager:max-upload-size is refused with
 * %MATRIX_ERROR_TOO_LARGE before any request.  Do not upload plaintext
 * for an encrypted room; use matrix_media_manager_upload_encrypted_async().
 */
void
matrix_media_manager_upload_async(
	MatrixMediaManager *self,
	GBytes             *data,
	const gchar        *content_type,
	const gchar        *filename,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	g_return_if_fail(data != NULL);

	task = media_task_new(self, matrix_media_manager_upload_async, cancellable, callback, user_data);
	upload_start(self, task, data, content_type, filename);
}

/**
 * matrix_media_manager_upload_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the validated `mxc://` URI
 */
gchar *
matrix_media_manager_upload_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_media_manager_upload_encrypted_async:
 * @self: a #MatrixMediaManager
 * @plaintext: the attachment
 * @filename: (nullable): ignored for privacy (the ciphertext is uploaded
 *   without a name); kept for API symmetry
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Encrypts @plaintext as an encrypted attachment (AES-256-CTR, SHA-256)
 * and uploads the ciphertext as `application/octet-stream`.
 */
void
matrix_media_manager_upload_encrypted_async(
	MatrixMediaManager *self,
	GBytes             *plaintext,
	const gchar        *filename,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GBytes) ciphertext = NULL;
	MediaTaskData *data;
	GError *error;
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	g_return_if_fail(plaintext != NULL);

	task = media_task_new(self, matrix_media_manager_upload_encrypted_async, cancellable,
	                      callback, user_data);
	data = g_task_get_task_data(task);
	error = NULL;
	data->file = matrix_encrypted_file_encrypt(plaintext, &ciphertext, &error);
	if (data->file == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	upload_start(self, task, ciphertext, "application/octet-stream", NULL);
}

/**
 * matrix_media_manager_upload_encrypted_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the encrypted-file description
 *   with its URL set; put it (matrix_encrypted_file_to_json()) only in an
 *   encrypted event
 */
MatrixEncryptedFile *
matrix_media_manager_upload_encrypted_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── asynchronous upload (spec v1.7+: /create, then PUT) ─────────────── */

static void
on_created(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	JsonObject *response;
	const gchar *uri;
	gint64 expires;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	response = json_node_get_object(root);
	uri = matrix_json_object_get_string(response, "content_uri");
	if (!matrix_mxc_uri_is_valid(uri))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Create response lacks a valid content_uri");
		return;
	}
	if (!matrix_json_object_get_int(response, "unused_expires_at", &expires) || expires < 0)
		expires = 0;
	/* The task data now carries the expiry for the finish function. */
	g_task_set_task_data(task, g_memdup2(&expires, sizeof(expires)), g_free);
	g_task_return_pointer(task, g_strdup(uri), g_free);
}

/**
 * matrix_media_manager_create_content_async:
 * @self: a #MatrixMediaManager
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Reserves an `mxc://` URI before the data exists
 * (`POST /_matrix/media/v1/create`), so an event can reference media
 * that is still uploading.  Upload the bytes with
 * matrix_media_manager_upload_to_async() before the reservation expires;
 * until then downloads answer `M_NOT_YET_UPLOADED`, which
 * matrix_media_manager_download_async() waits out.
 */
void
matrix_media_manager_create_content_async(
	MatrixMediaManager *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	task = media_task_new(self, matrix_media_manager_create_content_async, cancellable, callback, user_data);
	matrix_http_request_async(self->http, "POST", "/_matrix/media/v1/create", NULL, NULL, MATRIX_HTTP_FLAG_NONE,
	                          cancellable, on_created, task);
}

/**
 * matrix_media_manager_create_content_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @unused_expires_at: (out) (optional): when the reservation lapses if
 *   nothing is uploaded (ms since the epoch; 0 if the server did not say)
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the validated `mxc://` URI
 */
gchar *
matrix_media_manager_create_content_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	gint64             *unused_expires_at,
	GError            **error
){
	gchar *uri;

	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	if (unused_expires_at != NULL)
		*unused_expires_at = 0;
	uri = g_task_propagate_pointer(G_TASK(result), error);
	if (uri != NULL && unused_expires_at != NULL && g_task_get_task_data(G_TASK(result)) != NULL)
		*unused_expires_at = *(gint64 *)g_task_get_task_data(G_TASK(result));
	return uri;
}

static void
on_uploaded_to(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/**
 * matrix_media_manager_upload_to_async:
 * @self: a #MatrixMediaManager
 * @mxc_uri: a URI reserved with matrix_media_manager_create_content_async()
 * @data: the bytes
 * @content_type: (nullable): the MIME type (default
 *   `application/octet-stream`)
 * @filename: (nullable): the file name to record
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Uploads to a reserved URI with
 * `PUT /_matrix/media/v3/upload/{serverName}/{mediaId}`.  The size limit
 * (ours and the server's) is enforced first; a URI that already has
 * content fails with %MATRIX_SERVER_ERROR_CANNOT_OVERWRITE_MEDIA.
 */
void
matrix_media_manager_upload_to_async(
	MatrixMediaManager *self,
	const gchar        *mxc_uri,
	GBytes             *data,
	const gchar        *content_type,
	const gchar        *filename,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *server = NULL;
	g_autofree gchar *media_id = NULL;
	g_autofree gchar *server_escaped = NULL;
	g_autofree gchar *media_escaped = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *url = NULL;
	g_autoptr(GHashTable) query = NULL;
	GError *error;
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	g_return_if_fail(data != NULL);
	task = media_task_new(self, matrix_media_manager_upload_to_async, cancellable, callback, user_data);
	error = NULL;
	if (!matrix_mxc_uri_parse(mxc_uri, &server, &media_id, &error))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (!check_upload_size(self, task, data))
		return;
	if (content_type == NULL)
		content_type = "application/octet-stream";
	if (!check_text(content_type, MAX_CONTENT_TYPE_LEN) || (filename != NULL && !check_text(filename, MAX_FILENAME_LEN)))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid content type or file name");
		g_object_unref(task);
		return;
	}
	server_escaped = matrix_http_escape_path_segment(server);
	media_escaped = matrix_http_escape_path_segment(media_id);
	path = g_strdup_printf("/_matrix/media/v3/upload/%s/%s", server_escaped, media_escaped);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (filename != NULL)
		g_hash_table_insert(query, (gpointer)"filename", (gpointer)filename);
	url = matrix_http_build_url(self->http, path, query, &error);
	if (url == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_http_send_internal(self->http, "PUT", url, data, content_type, MATRIX_HTTP_FLAG_ALLOW_EMPTY_BODY, NULL,
	                          cancellable, on_uploaded_to, task);
}

/**
 * matrix_media_manager_upload_to_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_media_manager_upload_to_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── configuration ───────────────────────────────────────────────────── */

static void
on_config(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	MatrixMediaManager *self;
	GError *error;
	gint64 size;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	/* Absent or nonsensical: no server limit known. */
	if (matrix_json_object_get_int(json_node_get_object(root), "m.upload.size", &size) && size > 0)
		self->server_upload_limit = (guint64)size;
	else
		self->server_upload_limit = 0;
	g_task_return_boolean(task, TRUE);
}

/**
 * matrix_media_manager_get_config_async:
 * @self: a #MatrixMediaManager
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Fetches the content repository's configuration
 * (`GET /_matrix/client/v1/media/config`, or the legacy endpoint per
 * matrix_media_manager_uses_legacy_media()).  Its `m.upload.size` is
 * then enforced on every upload before any request, in addition to
 * #MatrixMediaManager:max-upload-size (the smaller wins).
 */
void
matrix_media_manager_get_config_async(
	MatrixMediaManager *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;
	gboolean legacy;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	task = media_task_new(self, matrix_media_manager_get_config_async, cancellable, callback, user_data);
	legacy = matrix_media_manager_uses_legacy_media(self);
	matrix_http_request_async(self->http, "GET", legacy ? "/_matrix/media/v3/config" : "/_matrix/client/v1/media/config",
	                          NULL, NULL, MATRIX_HTTP_FLAG_NONE, cancellable, on_config, task);
}

/**
 * matrix_media_manager_get_config_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the configuration was read
 */
gboolean
matrix_media_manager_get_config_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_media_manager_get_server_upload_limit:
 * @self: a #MatrixMediaManager
 *
 * Returns: the server's `m.upload.size` in bytes, or 0 when unknown
 */
guint64
matrix_media_manager_get_server_upload_limit(
	MatrixMediaManager *self
){
	g_return_val_if_fail(MATRIX_IS_MEDIA_MANAGER(self), 0);
	return self->server_upload_limit;
}

/**
 * matrix_media_manager_set_pending_retry:
 * @self: a #MatrixMediaManager
 * @retries: how often a download answered `M_NOT_YET_UPLOADED` is
 *   retried (0 disables)
 * @delay_ms: the first wait, doubled per retry (at least 1 ms)
 *
 * Tunes the wait for media that was reserved but not uploaded yet
 * (default %MATRIX_MEDIA_PENDING_RETRIES retries from
 * %MATRIX_MEDIA_PENDING_DELAY_MS).
 */
void
matrix_media_manager_set_pending_retry(
	MatrixMediaManager *self,
	guint               retries,
	guint               delay_ms
){
	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	self->pending_retries = MIN(retries, 20u);
	self->pending_delay_ms = CLAMP(delay_ms, 1u, 60000u);
}

/* ── download ────────────────────────────────────────────────────────── */

/* Completes @task with @bytes, decrypting first for encrypted files. */
static void
return_media(
	GTask  *task,
	GBytes *bytes
){
	MediaTaskData *data;

	data = g_task_get_task_data(task);
	if (data->plain != NULL)
	{
		/* Already verified and decrypted before it was cached. */
		g_task_return_pointer(task, g_steal_pointer(&data->plain), (GDestroyNotify)g_bytes_unref);
		return;
	}
	if (data->file != NULL)
	{
		GError *error;
		GBytes *plain;

		error = NULL;
		plain = matrix_encrypted_file_decrypt(data->file, bytes, &error);
		if (plain == NULL)
			g_task_return_error(task, error);
		else
			g_task_return_pointer(task, plain, (GDestroyNotify)g_bytes_unref);
		return;
	}
	g_task_return_pointer(task, g_bytes_ref(bytes), (GDestroyNotify)g_bytes_unref);
}

static void on_downloaded(GObject *source, GAsyncResult *result, gpointer user_data);

/* ── cache jobs (worker threads) ─────────────────────────────────────── */

/*
 * A cache lookup or store, run with g_task_run_in_thread(): the cache
 * reads and decrypts whole files, writes and fsyncs new ones and stats
 * every entry to evict, none of which may block the main loop.  The job
 * holds its own reference on the cache (the manager may replace or drop
 * it meanwhile) and the bytes; it completes on the context the media
 * task was created in.
 */
typedef struct
{
	MatrixMediaCache *cache;
	gchar            *name;
	GBytes           *bytes;   /* store: what to write */
} CacheJob;

static void
cache_job_free(
	gpointer user_data
){
	CacheJob *job;

	job = (CacheJob *)user_data;
	matrix_media_cache_unref(job->cache);
	g_free(job->name);
	g_clear_pointer(&job->bytes, g_bytes_unref);
	g_free(job);
}

static GTask *
cache_job_new(
	MatrixMediaManager  *self,
	const gchar         *name,
	GBytes              *bytes,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	CacheJob *job;

	job = g_new0(CacheJob, 1);
	job->cache = matrix_media_cache_ref(self->cache);
	job->name = g_strdup(name);
	job->bytes = bytes != NULL ? g_bytes_ref(bytes) : NULL;
	task = g_task_new(self, NULL, callback, user_data);
	g_task_set_task_data(task, job, cache_job_free);
	return task;
}

static void
cache_lookup_thread(
	GTask        *task,
	gpointer      source_object,
	gpointer      task_data,
	GCancellable *cancellable
){
	CacheJob *job;

	job = (CacheJob *)task_data;
	/* NULL is a miss (absent, or discarded as corrupt) */
	g_task_return_pointer(task, matrix_media_cache_lookup(job->cache, job->name),
	                      (GDestroyNotify)g_bytes_unref);
}

static void
cache_store_thread(
	GTask        *task,
	gpointer      source_object,
	gpointer      task_data,
	GCancellable *cancellable
){
	g_autoptr(GError) error = NULL;
	CacheJob *job;

	job = (CacheJob *)task_data;
	if (!matrix_media_cache_store(job->cache, job->name, job->bytes, &error))
		g_debug("media cache: store failed: %s", error->message);
	g_task_return_boolean(task, TRUE);
}

static void
cache_remove_thread(
	GTask        *task,
	gpointer      source_object,
	gpointer      task_data,
	GCancellable *cancellable
){
	CacheJob *job;

	job = (CacheJob *)task_data;
	matrix_media_cache_remove(job->cache, job->name);
	g_task_return_boolean(task, TRUE);
}

/*
 * The cap for one download: the request's own limit when it has one,
 * never above #MatrixMediaManager:max-download-size.  A per-request
 * limit can only lower the client-wide one: a caller asking for more
 * than the manager allows would otherwise lift a cap somebody else set.
 */
static guint64
download_limit(
	MatrixMediaManager *self,
	MediaTaskData      *data
){
	if (data->max_bytes > 0 && data->max_bytes < self->max_download_size)
		return data->max_bytes;
	return self->max_download_size;
}

/*
 * Sends the download request prepared in the task data (owns @task).
 * The transport enforces the cap on the bytes as they arrive (and on an
 * announced Content-Length before reading), closing the stream at the
 * first chunk that crosses it, so a limited download never reads the
 * rest of an oversized body.
 */
static void
send_download(
	GTask *task
){
	MatrixMediaManager *self;
	MediaTaskData *data;

	self = g_task_get_source_object(task);
	data = g_task_get_task_data(task);
	matrix_http_send_raw_internal(self->http, "GET", data->url, NULL, NULL, data->flags,
	                              download_limit(self, data), g_task_get_cancellable(task),
	                              on_downloaded, task);
}

/*
 * Fails @task with %MATRIX_ERROR_TOO_LARGE when @bytes is over the
 * request's own limit (the same error the transport gives for a body
 * that crosses it).  Returns TRUE when it did.
 */
static gboolean
data_max_bytes_exceeded(
	GTask  *task,
	GBytes *bytes
){
	MediaTaskData *data;

	data = g_task_get_task_data(task);
	if (data->max_bytes == 0 || (guint64)g_bytes_get_size(bytes) <= data->max_bytes)
		return FALSE;
	g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
	                        "Media exceeds the %" G_GUINT64_FORMAT "-byte limit", data->max_bytes);
	return TRUE;
}

static void on_cache_removed(GObject *source, GAsyncResult *result, gpointer user_data);

/* TRUE when @task downloads an encrypted attachment. */
static gboolean
data_encrypted(
	GTask *task
){
	MediaTaskData *data;

	data = g_task_get_task_data(task);
	return data->file != NULL;
}

/* The cache answered a lookup: serve the hit, else go to the network. */
static void
on_cache_looked_up(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GBytes) cached = NULL;
	GTask *task;

	task = G_TASK(user_data);
	cached = g_task_propagate_pointer(G_TASK(result), NULL);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	/* A cached entry is held to the request's own limit too: the cache
	 * may hold it from an earlier, unlimited download.  Only a request
	 * with a limit of its own is checked, so the plain calls behave as
	 * they always did. */
	if (cached != NULL && data_max_bytes_exceeded(task, cached))
	{
		g_object_unref(task);
		return;
	}
	if (cached != NULL && data_encrypted(task))
	{
		MatrixMediaManager *self;
		MediaTaskData *data;
		GError *error;

		/*
		 * The attachment hash is checked here, not by the cache: the
		 * cache only proves the entry is what it wrote.  An entry that
		 * fails the hash is removed and the file fetched again; serving
		 * the error would repeat it on every later request for good
		 * (VENTURE #831).
		 */
		self = g_task_get_source_object(task);
		data = g_task_get_task_data(task);
		error = NULL;
		data->plain = matrix_encrypted_file_decrypt(data->file, cached, &error);
		if (data->plain == NULL)
		{
			GTask *job;

			if (!g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE) || data->refetched)
			{
				g_task_return_error(task, error);
				g_object_unref(task);
				return;
			}
			g_clear_error(&error);
			data->refetched = TRUE;
			g_debug("media cache: an entry failed its attachment hash; refetching");
			job = cache_job_new(self, data->cache_name, NULL, on_cache_removed, task);
			g_task_run_in_thread(job, cache_remove_thread);
			g_object_unref(job);
			return;
		}
		return_media(task, cached);
		g_object_unref(task);
		return;
	}
	if (cached != NULL)
	{
		return_media(task, cached);
		g_object_unref(task);
		return;
	}
	send_download(task);
}

/* A cache entry that failed its hash is gone: fetch it again. */
static void
on_cache_removed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;

	task = G_TASK(user_data);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	send_download(task);
}

/* The download was written to the cache: hand it to the caller now, so
 * a finished download is always in the cache (for the next request). */
static void
on_cache_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	CacheJob *job;

	task = G_TASK(user_data);
	job = g_task_get_task_data(G_TASK(result));
	return_media(task, job->bytes);
	g_object_unref(task);
}

/* Re-sends a pending download (owns @user_data, the task). */
static void
retry_download(
	gpointer user_data
){
	GTask *task;

	task = G_TASK(user_data);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	send_download(task);
}

static void
on_downloaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(GBytes) bytes = NULL;
	MatrixMediaManager *self;
	MediaTaskData *data;
	GError *error;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	data = g_task_get_task_data(task);
	error = NULL;
	bytes = matrix_http_raw_finish(MATRIX_HTTP(source), result, NULL, NULL, &error);
	if (bytes == NULL)
	{
		/* Created with /create but not uploaded yet: wait and retry
		 * (bounded), as the spec suggests. */
		if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_YET_UPLOADED) &&
		    data->attempts < self->pending_retries && data->url != NULL)
		{
			guint delay;

			delay = self->pending_delay_ms << MIN(data->attempts, 10u);
			data->attempts++;
			g_debug("Media not uploaded yet; retrying in %u ms", delay);
			g_clear_error(&error);
			matrix_timeout_add_once(matrix_context_of(G_OBJECT(self)), delay, retry_download, g_steal_pointer(&task));
			return;
		}
		g_task_return_error(task, error);
		return;
	}

	/*
	 * An encrypted attachment is verified (and decrypted) before it is
	 * cached.  It used to be cached first and checked on the way out, so
	 * corrupt ciphertext -- a truncated transfer, a hostile server --
	 * stayed in the cache and every later request failed the same hash
	 * without going back to the network (VENTURE #831).
	 */
	if (data->file != NULL)
	{
		data->plain = matrix_encrypted_file_decrypt(data->file, bytes, &error);
		if (data->plain == NULL)
		{
			g_task_return_error(task, error);
			return;
		}
	}

	/* Cache what came over the wire (ciphertext for encrypted files), on
	 * a worker thread; the caller gets it once it is written. */
	if (self->cache != NULL)
	{
		GTask *job;

		job = cache_job_new(self, data->cache_name, bytes, on_cache_stored, g_steal_pointer(&task));
		g_task_run_in_thread(job, cache_store_thread);
		g_object_unref(job);
		return;
	}
	return_media(task, bytes);
}

/*
 * Fetches @mxc_uri (a thumbnail when @width > 0) for @task: cache first
 * (looked up on a worker thread), then the authenticated (or, per policy,
 * legacy) endpoint.
 */
static void
fetch_start(
	MatrixMediaManager   *self,
	GTask                *task,
	const gchar          *mxc_uri,
	guint                 width,
	guint                 height,
	MatrixThumbnailMethod method
){
	g_autofree gchar *server = NULL;
	g_autofree gchar *media_id = NULL;
	g_autofree gchar *server_escaped = NULL;
	g_autofree gchar *media_escaped = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *url = NULL;
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *width_str = NULL;
	g_autofree gchar *height_str = NULL;
	MediaTaskData *data;
	MatrixHttpFlags flags;
	gboolean legacy;
	GError *error;

	data = g_task_get_task_data(task);
	error = NULL;
	if (!matrix_mxc_uri_parse(mxc_uri, &server, &media_id, &error))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* Cache name: the URI plus the thumbnail parameters. */
	if (width > 0)
		data->cache_name = g_strdup_printf("thumbnail:%u:%u:%d:%s", width, height, (gint)method, mxc_uri);
	else
		data->cache_name = g_strdup_printf("download:%s", mxc_uri);

	/* Build the request: authenticated v1 unless policy says legacy. */
	legacy = matrix_media_manager_uses_legacy_media(self);
	server_escaped = matrix_http_escape_path_segment(server);
	media_escaped = matrix_http_escape_path_segment(media_id);
	path = g_strdup_printf("%s/%s/%s/%s",
	                       legacy ? "/_matrix/media/v3" : "/_matrix/client/v1/media",
	                       width > 0 ? "thumbnail" : "download", server_escaped, media_escaped);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (width > 0)
	{
		width_str = g_strdup_printf("%u", width);
		height_str = g_strdup_printf("%u", height);
		g_hash_table_insert(query, (gpointer)"width", width_str);
		g_hash_table_insert(query, (gpointer)"height", height_str);
		g_hash_table_insert(query, (gpointer)"method",
		                    (gpointer)(method == MATRIX_THUMBNAIL_METHOD_CROP ? "crop" : "scale"));
	}
	if (legacy)
		g_hash_table_insert(query, (gpointer)"allow_redirect", (gpointer)"false");
	url = matrix_http_build_url(self->http, path, query, &error);
	if (url == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* Legacy media is unauthenticated by definition: no token, ever. */
	flags = legacy ? MATRIX_HTTP_FLAG_NO_AUTH : MATRIX_HTTP_FLAG_NONE;
	data->url = g_strdup(url);
	data->flags = flags;

	/* The cache first, on a worker thread (it reads and decrypts a whole
	 * file); a miss continues with the request in on_cache_looked_up(). */
	if (self->cache != NULL)
	{
		GTask *job;

		job = cache_job_new(self, data->cache_name, NULL, on_cache_looked_up, task);
		g_task_run_in_thread(job, cache_lookup_thread);
		g_object_unref(job);
		return;
	}
	send_download(task);
}

/**
 * matrix_media_manager_download_async:
 * @self: a #MatrixMediaManager
 * @mxc_uri: the content URI
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Downloads media from the user's homeserver, authenticated
 * (`GET /_matrix/client/v1/media/download/{serverName}/{mediaId}`), or
 * from the legacy endpoint per matrix_media_manager_uses_legacy_media().
 * The URI is validated first (%MATRIX_ERROR_INVALID_ARGUMENT, no
 * request); bodies over #MatrixMediaManager:max-download-size fail with
 * %MATRIX_ERROR_TOO_LARGE.  The cache, if set, is consulted first.
 * matrix_media_manager_download_full_async() adds a limit of the
 * request's own.
 */
void
matrix_media_manager_download_async(
	MatrixMediaManager *self,
	const gchar        *mxc_uri,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));

	task = media_task_new(self, matrix_media_manager_download_async, cancellable, callback, user_data);
	fetch_start(self, task, mxc_uri, 0, 0, MATRIX_THUMBNAIL_METHOD_SCALE);
}

/**
 * matrix_media_manager_download_full_async:
 * @self: a #MatrixMediaManager
 * @mxc_uri: the content URI
 * @max_bytes: the largest body this request accepts, in bytes; 0 for
 *   no limit beyond #MatrixMediaManager:max-download-size
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Like matrix_media_manager_download_async(), with a byte limit for this
 * request alone.  The effective cap is the smaller of @max_bytes and
 * #MatrixMediaManager:max-download-size: a request can lower the
 * client-wide cap, never raise it.  The transport stops reading as soon
 * as the body passes the cap (an announced `Content-Length` over it
 * fails before any of the body is read), and the download fails with
 * %MATRIX_ERROR_TOO_LARGE.  A cached copy larger than @max_bytes fails
 * the same way, without a request.
 *
 * Since: 0.22.9
 */
void
matrix_media_manager_download_full_async(
	MatrixMediaManager *self,
	const gchar        *mxc_uri,
	guint64             max_bytes,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MediaTaskData *data;
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));

	task = media_task_new(self, matrix_media_manager_download_full_async, cancellable, callback, user_data);
	data = g_task_get_task_data(task);
	data->max_bytes = max_bytes;
	fetch_start(self, task, mxc_uri, 0, 0, MATRIX_THUMBNAIL_METHOD_SCALE);
}

/**
 * matrix_media_manager_download_full_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Completes matrix_media_manager_download_full_async().  A body over
 * the limit is %MATRIX_ERROR_TOO_LARGE.
 *
 * Returns: (transfer full) (nullable): the media bytes
 *
 * Since: 0.22.9
 */
GBytes *
matrix_media_manager_download_full_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_media_manager_download_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the media bytes
 */
GBytes *
matrix_media_manager_download_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_media_manager_thumbnail_async:
 * @self: a #MatrixMediaManager
 * @mxc_uri: the content URI
 * @width: desired width in pixels (1..4096)
 * @height: desired height in pixels (1..4096)
 * @method: how to fit the thumbnail
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Fetches a server-generated thumbnail
 * (`GET /_matrix/client/v1/media/thumbnail/...`), with the same
 * validation, policy, cap and cache as
 * matrix_media_manager_download_async().  Encrypted media has no server
 * thumbnails; use the event's encrypted `thumbnail_file` instead.
 */
void
matrix_media_manager_thumbnail_async(
	MatrixMediaManager   *self,
	const gchar          *mxc_uri,
	guint                 width,
	guint                 height,
	MatrixThumbnailMethod method,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));

	task = media_task_new(self, matrix_media_manager_thumbnail_async, cancellable, callback, user_data);
	if (width == 0 || height == 0 || width > MAX_THUMBNAIL_DIM || height > MAX_THUMBNAIL_DIM ||
	    (method != MATRIX_THUMBNAIL_METHOD_SCALE && method != MATRIX_THUMBNAIL_METHOD_CROP))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Invalid thumbnail size or method");
		g_object_unref(task);
		return;
	}
	fetch_start(self, task, mxc_uri, width, height, method);
}

/**
 * matrix_media_manager_thumbnail_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the thumbnail bytes
 */
GBytes *
matrix_media_manager_thumbnail_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_media_manager_download_encrypted_async:
 * @self: a #MatrixMediaManager
 * @file: the encrypted-file description from the (decrypted) event
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Downloads the ciphertext at the file's URL, verifies its SHA-256 hash
 * and only then decrypts.  The cache, if set, stores the ciphertext
 * (itself wrapped in AES-GCM), never the plaintext.
 * matrix_media_manager_download_encrypted_full_async() adds a limit of
 * the request's own.
 */
void
matrix_media_manager_download_encrypted_async(
	MatrixMediaManager  *self,
	MatrixEncryptedFile *file,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	MediaTaskData *data;
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	g_return_if_fail(file != NULL);

	task = media_task_new(self, matrix_media_manager_download_encrypted_async, cancellable,
	                      callback, user_data);
	data = g_task_get_task_data(task);
	data->file = matrix_encrypted_file_ref(file);
	fetch_start(self, task, matrix_encrypted_file_get_url(file), 0, 0, MATRIX_THUMBNAIL_METHOD_SCALE);
}

/**
 * matrix_media_manager_download_encrypted_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Errors include %MATRIX_ERROR_SIGNATURE when the ciphertext does not
 * match its hash.
 *
 * Returns: (transfer full) (nullable): the plaintext (wipe-on-free)
 */
GBytes *
matrix_media_manager_download_encrypted_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_media_manager_download_encrypted_full_async:
 * @self: a #MatrixMediaManager
 * @file: the encrypted-file description from the (decrypted) event
 * @max_bytes: the largest ciphertext this request accepts, in bytes; 0
 *   for no limit beyond #MatrixMediaManager:max-download-size
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Like matrix_media_manager_download_encrypted_async(), with a byte
 * limit for this request alone.  Attachments are AES-CTR, so the
 * plaintext is exactly as long as the ciphertext the limit is applied
 * to.  The effective cap is the smaller of @max_bytes and
 * #MatrixMediaManager:max-download-size; the transport stops reading as
 * soon as the body passes it and the download fails with
 * %MATRIX_ERROR_TOO_LARGE, before anything is hashed or decrypted.  A
 * cached ciphertext larger than @max_bytes fails the same way.
 *
 * Since: 0.22.9
 */
void
matrix_media_manager_download_encrypted_full_async(
	MatrixMediaManager  *self,
	MatrixEncryptedFile *file,
	guint64              max_bytes,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	MediaTaskData *data;
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));
	g_return_if_fail(file != NULL);

	task = media_task_new(self, matrix_media_manager_download_encrypted_full_async, cancellable,
	                      callback, user_data);
	data = g_task_get_task_data(task);
	data->file = matrix_encrypted_file_ref(file);
	data->max_bytes = max_bytes;
	fetch_start(self, task, matrix_encrypted_file_get_url(file), 0, 0, MATRIX_THUMBNAIL_METHOD_SCALE);
}

/**
 * matrix_media_manager_download_encrypted_full_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Completes matrix_media_manager_download_encrypted_full_async().
 * Errors include %MATRIX_ERROR_TOO_LARGE for a ciphertext over the
 * limit and %MATRIX_ERROR_SIGNATURE when it does not match its hash.
 *
 * Returns: (transfer full) (nullable): the plaintext (wipe-on-free)
 *
 * Since: 0.22.9
 */
GBytes *
matrix_media_manager_download_encrypted_full_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── URL previews ────────────────────────────────────────────────────── */

static void
on_preview(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *root;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

/**
 * matrix_media_manager_preview_url_async:
 * @self: a #MatrixMediaManager
 * @url: the `http(s)://` URL to preview
 * @ts: the preferred point in time in milliseconds, or a negative value
 * @room_is_encrypted: whether the URL comes from an encrypted room
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Requests OpenGraph data (`GET /_matrix/client/v1/media/preview_url`).
 * Previews reveal the URL to the homeserver, so this fails with
 * %MATRIX_ERROR_NOT_SUPPORTED unless #MatrixMediaManager:allow-url-previews
 * is %TRUE, and always with %MATRIX_ERROR_UNTRUSTED for an encrypted
 * room, without any request.
 */
void
matrix_media_manager_preview_url_async(
	MatrixMediaManager *self,
	const gchar        *url,
	gint64              ts,
	gboolean            room_is_encrypted,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *request_url = NULL;
	g_autofree gchar *ts_str = NULL;
	GError *error;
	GTask *task;

	g_return_if_fail(MATRIX_IS_MEDIA_MANAGER(self));

	task = media_task_new(self, matrix_media_manager_preview_url_async, cancellable, callback, user_data);
	if (room_is_encrypted)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "URL previews are never requested for encrypted rooms");
		g_object_unref(task);
		return;
	}
	if (!self->allow_url_previews)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "URL previews are disabled");
		g_object_unref(task);
		return;
	}
	if (url == NULL || !check_text(url, MAX_PREVIEW_URL_LEN) ||
	    (!g_str_has_prefix(url, "https://") && !g_str_has_prefix(url, "http://")))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Only http(s) URLs can be previewed");
		g_object_unref(task);
		return;
	}

	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"url", (gpointer)url);
	if (ts >= 0)
	{
		ts_str = g_strdup_printf("%" G_GINT64_FORMAT, ts);
		g_hash_table_insert(query, (gpointer)"ts", ts_str);
	}
	error = NULL;
	request_url = matrix_http_build_url(self->http, "/_matrix/client/v1/media/preview_url", query, &error);
	if (request_url == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_http_send_internal(self->http, "GET", request_url, NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL,
	                          cancellable, on_preview, task);
}

/**
 * matrix_media_manager_preview_url_finish:
 * @self: a #MatrixMediaManager
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the OpenGraph object as returned
 *   by the server (untrusted; validate what you display)
 */
JsonNode *
matrix_media_manager_preview_url_finish(
	MatrixMediaManager *self,
	GAsyncResult       *result,
	GError            **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}
