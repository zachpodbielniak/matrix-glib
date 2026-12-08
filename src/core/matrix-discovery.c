/* matrix-discovery.c - homeserver discovery and spec version negotiation
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Implements the client-server "Server discovery" algorithm:
 *
 *   1. Take the server name (from a bare name or a user id).
 *   2. GET https://<server>/.well-known/matrix/client (size-limited, at
 *      most one unauthenticated redirect).  404 means "use the server
 *      name"; any other failure or a malformed document is fatal
 *      (FAIL_PROMPT in the spec's terms).
 *   3. Validate m.homeserver.base_url: https only (http only for an
 *      allowed loopback host), no credentials, no query.
 *   4. GET <base_url>/_matrix/client/versions; failure is fatal
 *      (FAIL_ERROR).  The result is a MatrixServerInfo.
 */

#include "matrix-glib.h"
#include "http/matrix-http-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_VERSIONS          (256)
#define MAX_VERSION_LEN       (64)
#define MAX_UNSTABLE_FEATURES (4096)
#define MAX_FEATURE_LEN       (256)

/**
 * MatrixServerInfo:
 *
 * What a homeserver told us about itself: its client-server base URL,
 * the spec versions it supports and its `unstable_features` flags.
 * Reference counted and immutable.
 */
struct _MatrixServerInfo
{
	gint        ref_count;
	gchar      *base_url;
	gchar     **versions;
	GHashTable *unstable_features;
};

G_DEFINE_BOXED_TYPE(MatrixServerInfo, matrix_server_info,
                    matrix_server_info_ref, matrix_server_info_unref)

/**
 * matrix_server_info_new_from_versions:
 * @base_url: the homeserver base URL the response came from
 * @versions: the `/_matrix/client/versions` response body
 * @error: return location for a #GError
 *
 * Parses and validates a `/versions` response.  `versions` must be an
 * array of strings; `unstable_features`, if present, an object whose
 * boolean members are kept (other members are ignored).  Oversized or
 * malformed input fails with %MATRIX_ERROR_PROTOCOL.
 *
 * Returns: (transfer full) (nullable): a new #MatrixServerInfo
 */
MatrixServerInfo *
matrix_server_info_new_from_versions(
	const gchar *base_url,
	JsonNode    *versions,
	GError     **error
){
	MatrixServerInfo *self;
	JsonObject *object;
	JsonNode *member;
	JsonArray *array;
	GPtrArray *list;
	guint i;

	g_return_val_if_fail(base_url != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (versions == NULL || !JSON_NODE_HOLDS_OBJECT(versions))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "/versions response is not a JSON object");
		return NULL;
	}
	object = json_node_get_object(versions);

	/* versions: a bounded array of short strings. */
	member = json_object_get_member(object, "versions");
	if (member == NULL || !JSON_NODE_HOLDS_ARRAY(member))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "/versions response has no versions array");
		return NULL;
	}
	array = json_node_get_array(member);
	if (json_array_get_length(array) > MAX_VERSIONS)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "/versions response lists too many versions");
		return NULL;
	}
	list = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i < json_array_get_length(array); i++)
	{
		JsonNode *element;
		const gchar *version;

		element = json_array_get_element(array, i);
		if (!JSON_NODE_HOLDS_VALUE(element) || json_node_get_value_type(element) != G_TYPE_STRING)
		{
			g_ptr_array_unref(list);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                    "/versions response has a non-string version");
			return NULL;
		}
		version = json_node_get_string(element);
		if (strlen(version) == 0 || strlen(version) > MAX_VERSION_LEN)
		{
			g_ptr_array_unref(list);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                    "/versions response has an invalid version string");
			return NULL;
		}
		g_ptr_array_add(list, g_strdup(version));
	}
	g_ptr_array_add(list, NULL);

	self = g_new0(MatrixServerInfo, 1);
	self->ref_count = 1;
	self->base_url = g_strdup(base_url);
	self->versions = (gchar **)g_ptr_array_free(list, FALSE);
	self->unstable_features = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);

	/* unstable_features: optional; only boolean members count. */
	member = json_object_get_member(object, "unstable_features");
	if (member != NULL && JSON_NODE_HOLDS_OBJECT(member))
	{
		JsonObjectIter iter;
		const gchar *name;
		JsonNode *value;

		if (json_object_get_size(json_node_get_object(member)) > MAX_UNSTABLE_FEATURES)
		{
			matrix_server_info_unref(self);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                    "/versions response lists too many unstable features");
			return NULL;
		}
		json_object_iter_init(&iter, json_node_get_object(member));
		while (json_object_iter_next(&iter, &name, &value))
		{
			if (strlen(name) == 0 || strlen(name) > MAX_FEATURE_LEN)
				continue;
			if (!JSON_NODE_HOLDS_VALUE(value) || json_node_get_value_type(value) != G_TYPE_BOOLEAN)
				continue;
			g_hash_table_replace(self->unstable_features, g_strdup(name),
			                     GINT_TO_POINTER(json_node_get_boolean(value) ? TRUE : FALSE));
		}
	}
	return self;
}

/**
 * matrix_server_info_ref:
 * @self: a #MatrixServerInfo
 *
 * Takes a reference.
 *
 * Returns: (transfer full): @self
 */
MatrixServerInfo *
matrix_server_info_ref(
	MatrixServerInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	g_atomic_int_inc(&self->ref_count);
	return self;
}

/**
 * matrix_server_info_unref:
 * @self: (transfer full): a #MatrixServerInfo
 *
 * Drops a reference; frees @self when it was the last.
 */
void
matrix_server_info_unref(
	MatrixServerInfo *self
){
	g_return_if_fail(self != NULL);

	if (!g_atomic_int_dec_and_test(&self->ref_count))
		return;
	g_free(self->base_url);
	g_strfreev(self->versions);
	g_hash_table_unref(self->unstable_features);
	g_free(self);
}

/**
 * matrix_server_info_get_base_url:
 * @self: a #MatrixServerInfo
 *
 * Gets the validated client-server base URL (no trailing slash).
 *
 * Returns: (transfer none): the base URL
 */
const gchar *
matrix_server_info_get_base_url(
	MatrixServerInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->base_url;
}

/**
 * matrix_server_info_get_versions:
 * @self: a #MatrixServerInfo
 *
 * Gets the spec versions the server advertises, in server order.
 *
 * Returns: (transfer none) (array zero-terminated=1): the versions
 */
const gchar * const *
matrix_server_info_get_versions(
	MatrixServerInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return (const gchar * const *)self->versions;
}

/**
 * matrix_server_info_get_unstable_features:
 * @self: a #MatrixServerInfo
 *
 * Gets the advertised `unstable_features`.
 *
 * Returns: (transfer none) (element-type utf8 gboolean): feature name to
 *   enabled flag
 */
GHashTable *
matrix_server_info_get_unstable_features(
	MatrixServerInfo *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->unstable_features;
}

/**
 * matrix_server_info_supports:
 * @self: a #MatrixServerInfo
 * @version: a spec version such as `v1.17`
 *
 * Tells whether the server advertises exactly @version.
 *
 * Returns: %TRUE if @version is listed
 */
gboolean
matrix_server_info_supports(
	MatrixServerInfo *self,
	const gchar      *version
){
	g_return_val_if_fail(self != NULL, FALSE);

	if (version == NULL)
		return FALSE;
	return g_strv_contains((const gchar * const *)self->versions, version);
}

/**
 * matrix_server_info_has_feature:
 * @self: a #MatrixServerInfo
 * @feature: an unstable feature name, e.g. `org.matrix.msc4186`
 *
 * Tells whether @feature is advertised and enabled (`true`).
 *
 * Returns: %TRUE if the feature is enabled
 */
gboolean
matrix_server_info_has_feature(
	MatrixServerInfo *self,
	const gchar      *feature
){
	g_return_val_if_fail(self != NULL, FALSE);

	if (feature == NULL)
		return FALSE;
	return GPOINTER_TO_INT(g_hash_table_lookup(self->unstable_features, feature)) != 0;
}

/**
 * matrix_discovery_server_name_from_input:
 * @server_or_user_id: a server name (`example.org`, `example.org:8448`) or
 *   a user id (`@alice:example.org`)
 * @error: return location for a #GError
 *
 * Extracts and validates the server name discovery starts from.
 *
 * Returns: (transfer full) (nullable): the server name
 */
gchar *
matrix_discovery_server_name_from_input(
	const gchar *server_or_user_id,
	GError     **error
){
	const gchar *server;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (server_or_user_id == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "No server name given");
		return NULL;
	}
	if (server_or_user_id[0] == '@')
	{
		if (!matrix_is_valid_user_id(server_or_user_id))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "Not a valid Matrix user id");
			return NULL;
		}
		server = strchr(server_or_user_id, ':') + 1;
	}
	else
		server = server_or_user_id;

	if (!matrix_is_valid_server_name(server))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Not a valid Matrix server name");
		return NULL;
	}
	return g_ascii_strdown(server, -1);
}

/* ── The async algorithm ─────────────────────────────────────────────── */

typedef struct
{
	gboolean    allow_insecure_loopback;
	gchar      *fallback_url;
	MatrixHttp *http;
	gchar      *base_url;
	MatrixHttp *settings;   /* proxy/timeout template, or NULL */
} DiscoveryData;

static void
discovery_data_free(
	gpointer user_data
){
	DiscoveryData *data;

	data = (DiscoveryData *)user_data;
	g_free(data->fallback_url);
	g_clear_object(&data->http);
	g_clear_object(&data->settings);
	g_free(data->base_url);
	g_free(data);
}

static void
on_versions(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) node = NULL;
	DiscoveryData *data;
	MatrixServerInfo *info;
	GError *error;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;

	node = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (node == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	info = matrix_server_info_new_from_versions(data->base_url, node, &error);
	if (info == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	g_task_return_pointer(task, info, (GDestroyNotify)matrix_server_info_unref);
}

static void
query_versions(
	GTask       *task,
	const gchar *base_url
){
	DiscoveryData *data;
	GError *error;
	gsize len;

	data = g_task_get_task_data(task);
	error = NULL;

	/* Normalise once; the same string goes into the result. */
	g_free(data->base_url);
	data->base_url = g_strdup(base_url);
	len = strlen(data->base_url);
	while (len > 0 && data->base_url[len - 1] == '/')
		data->base_url[--len] = '\0';

	g_clear_object(&data->http);
	data->http = matrix_http_new(data->base_url, data->allow_insecure_loopback, &error);
	if (data->http == NULL)
	{
		g_prefix_error(&error, "Homeserver base URL refused: ");
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (data->settings != NULL && !matrix_http_copy_settings_internal(data->http, data->settings, &error))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_http_set_max_response_size(data->http, MATRIX_DISCOVERY_MAX_VERSIONS_SIZE);
	matrix_http_request_async(data->http, "GET", "/_matrix/client/versions", NULL, NULL,
	                          MATRIX_HTTP_FLAG_NO_AUTH, g_task_get_cancellable(task),
	                          on_versions, task);
}

static void
on_well_known(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	g_autoptr(JsonNode) node = NULL;
	DiscoveryData *data;
	JsonNode *homeserver;
	const gchar *base_url;
	GError *error;
	guint status;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;

	node = matrix_http_request_finish(MATRIX_HTTP(source), result, &status, &error);
	if (node == NULL)
	{
		/* 404: no delegation, the server name is the homeserver. */
		if (status == 404 && !g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		{
			g_error_free(error);
			query_versions(task, data->fallback_url);
			return;
		}
		g_prefix_error(&error, "Server discovery failed: ");
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	homeserver = json_object_get_member(json_node_get_object(node), "m.homeserver");
	base_url = homeserver != NULL && JSON_NODE_HOLDS_OBJECT(homeserver)
		? matrix_json_object_get_string(json_node_get_object(homeserver), "base_url") : NULL;
	if (base_url == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "Server discovery failed: .well-known has no m.homeserver.base_url");
		g_object_unref(task);
		return;
	}
	if (!matrix_http_check_url(base_url, data->allow_insecure_loopback, &error))
	{
		GError *wrapped;

		wrapped = g_error_new(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                      "Server discovery failed: m.homeserver.base_url refused (%s)",
		                      error->message);
		g_error_free(error);
		g_task_return_error(task, wrapped);
		g_object_unref(task);
		return;
	}
	query_versions(task, base_url);
}

/**
 * matrix_discovery_resolve_async:
 * @server_or_user_id: a server name or a user id
 * @allow_insecure_loopback: allow `http://` for loopback hosts (tests,
 *   local development); `.well-known` is then fetched over plain http
 *   when the server name is a loopback host
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when discovery completes
 * @user_data: data for @callback
 *
 * Runs client server discovery: `/.well-known/matrix/client` (at most one
 * unauthenticated redirect, %MATRIX_DISCOVERY_MAX_WELL_KNOWN_SIZE cap),
 * validation of `m.homeserver.base_url` (https only), then
 * `/_matrix/client/versions`.
 */
void
matrix_discovery_resolve_async(
	const gchar        *server_or_user_id,
	gboolean            allow_insecure_loopback,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	matrix_discovery_resolve_with_http_async(server_or_user_id, allow_insecure_loopback, NULL, cancellable,
	                                         callback, user_data);
}

/**
 * matrix_discovery_resolve_with_http_async:
 * @server_or_user_id: a server name or a user id
 * @allow_insecure_loopback: as for matrix_discovery_resolve_async()
 * @settings: (nullable): a #MatrixHttp whose proxy, timeout and user
 *   agent discovery's own requests use (e.g. the client's), so discovery
 *   never bypasses a configured proxy
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when discovery completes
 * @user_data: data for @callback
 *
 * Like matrix_discovery_resolve_async(), honouring @settings.  Finish
 * with matrix_discovery_resolve_finish().
 */
void
matrix_discovery_resolve_with_http_async(
	const gchar        *server_or_user_id,
	gboolean            allow_insecure_loopback,
	MatrixHttp         *settings,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;
	DiscoveryData *data;
	g_autofree gchar *server = NULL;
	g_autofree gchar *host = NULL;
	const gchar *scheme;
	GError *error;

	task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_discovery_resolve_async);
	data = g_new0(DiscoveryData, 1);
	data->allow_insecure_loopback = allow_insecure_loopback;
	data->settings = settings != NULL ? g_object_ref(settings) : NULL;
	g_task_set_task_data(task, data, discovery_data_free);

	error = NULL;
	server = matrix_discovery_server_name_from_input(server_or_user_id, &error);
	if (server == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}

	/* Plain http only where the transport policy would allow it anyway. */
	if (server[0] == '[')
		host = g_strndup(server, (gsize)(strchr(server, ']') - server + 1));
	else
		host = g_strndup(server, strcspn(server, ":"));
	scheme = allow_insecure_loopback && matrix_http_host_is_loopback(host) ? "http" : "https";
	data->fallback_url = g_strdup_printf("%s://%s", scheme, server);

	data->http = matrix_http_new(data->fallback_url, allow_insecure_loopback, &error);
	if (data->http == NULL ||
	    (data->settings != NULL && !matrix_http_copy_settings_internal(data->http, data->settings, &error)))
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_http_set_max_response_size(data->http, MATRIX_DISCOVERY_MAX_WELL_KNOWN_SIZE);
	matrix_http_request_async(data->http, "GET", "/.well-known/matrix/client", NULL, NULL,
	                          MATRIX_HTTP_FLAG_NO_AUTH | MATRIX_HTTP_FLAG_FOLLOW_REDIRECT |
	                          MATRIX_HTTP_FLAG_NO_RETRY,
	                          cancellable, on_well_known, task);
}

/**
 * matrix_discovery_resolve_finish:
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_discovery_resolve_async().
 *
 * Returns: (transfer full) (nullable): the server information
 */
MatrixServerInfo *
matrix_discovery_resolve_finish(
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, NULL), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	return g_task_propagate_pointer(G_TASK(result), error);
}
