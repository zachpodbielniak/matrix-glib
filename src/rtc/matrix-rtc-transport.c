/* matrix-rtc-transport.c - MatrixRTC transports (LiveKit foci) and their discovery
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A transport says where a member's media goes.  Two shapes exist on the
 * wire: the legacy `{"type":"livekit","livekit_service_url":...}` (a JWT
 * service answering `/sfu/get`) and MSC4143's
 * `{"type":"m.livekit","url":"wss://..."}` (an SFU whose token the
 * homeserver mints).  Discovery asks the homeserver (v1, then the
 * unstable MSC4143 endpoint) and falls back to the client .well-known
 * `org.matrix.msc4143.rtc_foci` list.
 */

#include "rtc/matrix-rtc-transport.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

struct _MatrixRtcTransport
{
	GObject  parent_instance;

	gchar   *type;
	gchar   *livekit_service_url;
	gchar   *url;
	gchar   *server_name;
};

enum
{
	PROP_0,
	PROP_TRANSPORT_TYPE,
	PROP_LIVEKIT_SERVICE_URL,
	PROP_URL,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

G_DEFINE_FINAL_TYPE(MatrixRtcTransport, matrix_rtc_transport, G_TYPE_OBJECT)

static void
matrix_rtc_transport_finalize(
	GObject *object
){
	MatrixRtcTransport *self;

	self = MATRIX_RTC_TRANSPORT(object);
	g_free(self->type);
	g_free(self->livekit_service_url);
	g_free(self->url);
	g_free(self->server_name);
	G_OBJECT_CLASS(matrix_rtc_transport_parent_class)->finalize(object);
}

static void
matrix_rtc_transport_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRtcTransport *self;

	self = MATRIX_RTC_TRANSPORT(object);
	switch (prop_id)
	{
	case PROP_TRANSPORT_TYPE:
		g_value_set_string(value, self->type);
		break;
	case PROP_LIVEKIT_SERVICE_URL:
		g_value_set_string(value, self->livekit_service_url);
		break;
	case PROP_URL:
		g_value_set_string(value, self->url);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_transport_class_init(
	MatrixRtcTransportClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_rtc_transport_finalize;
	object_class->get_property = matrix_rtc_transport_get_property;

	/**
	 * MatrixRtcTransport:transport-type:
	 *
	 * %MATRIX_RTC_TRANSPORT_LIVEKIT or %MATRIX_RTC_TRANSPORT_M_LIVEKIT.
	 */
	properties[PROP_TRANSPORT_TYPE] = g_param_spec_string("transport-type", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcTransport:livekit-service-url:
	 *
	 * The JWT service URL of a legacy transport, or %NULL.
	 */
	properties[PROP_LIVEKIT_SERVICE_URL] = g_param_spec_string("livekit-service-url", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcTransport:url:
	 *
	 * The SFU WebSocket URL of an MSC4143 transport, or %NULL.
	 */
	properties[PROP_URL] = g_param_spec_string("url", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_rtc_transport_init(
	MatrixRtcTransport *self
){
}

/**
 * matrix_rtc_transport_new_livekit:
 * @livekit_service_url: the MatrixRTC authorisation service (JWT service)
 *   URL, `https://` (or `http://` on loopback)
 *
 * Returns: (transfer full) (nullable): a legacy `livekit` transport, or
 *   %NULL if the URL is refused by the transport policy
 */
MatrixRtcTransport *
matrix_rtc_transport_new_livekit(
	const gchar *livekit_service_url
){
	MatrixRtcTransport *self;

	g_return_val_if_fail(livekit_service_url != NULL, NULL);
	if (!matrix_rtc_check_service_url(livekit_service_url, FALSE, TRUE, NULL))
		return NULL;
	self = g_object_new(MATRIX_RTC_TYPE_TRANSPORT, NULL);
	self->type = g_strdup(MATRIX_RTC_TRANSPORT_LIVEKIT);
	self->livekit_service_url = g_strdup(livekit_service_url);
	return self;
}

/**
 * matrix_rtc_transport_new_m_livekit:
 * @url: the SFU URL, `wss://` (or `ws://` on loopback)
 *
 * Returns: (transfer full) (nullable): an MSC4143 `m.livekit` transport,
 *   or %NULL if the URL is refused
 */
MatrixRtcTransport *
matrix_rtc_transport_new_m_livekit(
	const gchar *url
){
	MatrixRtcTransport *self;

	g_return_val_if_fail(url != NULL, NULL);
	if (!matrix_rtc_check_service_url(url, TRUE, TRUE, NULL))
		return NULL;
	self = g_object_new(MATRIX_RTC_TYPE_TRANSPORT, NULL);
	self->type = g_strdup(MATRIX_RTC_TRANSPORT_M_LIVEKIT);
	self->url = g_strdup(url);
	return self;
}

/**
 * matrix_rtc_transport_new_from_json:
 * @json: a transport object from the network (untrusted)
 * @error: return location for a #GError
 *
 * Parses `{"type":"livekit","livekit_service_url":...}` or
 * `{"type":"m.livekit","url":...}`.  A legacy entry that also names a
 * `url` keeps both.  Unknown types fail with %MATRIX_ERROR_NOT_SUPPORTED;
 * a URL that is not https/wss (or http/ws on loopback) with
 * %MATRIX_ERROR_PROTOCOL or %MATRIX_ERROR_INVALID_ARGUMENT.  This is the
 * parser for our own homeserver's advertised transports; transports in
 * other members' call memberships are parsed by the library itself with
 * a stricter policy (https/wss only, never loopback).
 *
 * Returns: (transfer full) (nullable): the transport
 */
static MatrixRtcTransport *transport_from_json(JsonObject *json, gboolean allow_loopback, GError **error);

MatrixRtcTransport *
matrix_rtc_transport_new_from_json(
	JsonObject *json,
	GError    **error
){
	g_return_val_if_fail(json != NULL, NULL);
	return transport_from_json(json, TRUE, error);
}

MatrixRtcTransport *
matrix_rtc_transport_new_from_room_json_internal(
	JsonObject *json,
	GError    **error
){
	return transport_from_json(json, FALSE, error);
}

static MatrixRtcTransport *
transport_from_json(
	JsonObject *json,
	gboolean    allow_loopback,
	GError    **error
){
	g_autoptr(MatrixRtcTransport) self = NULL;
	const gchar *type;
	const gchar *service;
	const gchar *url;

	type = matrix_rtc_json_string(json, "type");
	service = matrix_rtc_json_string(json, "livekit_service_url");
	url = matrix_rtc_json_string(json, "url");
	if (g_strcmp0(type, MATRIX_RTC_TRANSPORT_LIVEKIT) != 0 && g_strcmp0(type, MATRIX_RTC_TRANSPORT_M_LIVEKIT) != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "Unsupported MatrixRTC transport type");
		return NULL;
	}
	self = g_object_new(MATRIX_RTC_TYPE_TRANSPORT, NULL);
	self->type = g_strdup(type);
	if (strcmp(type, MATRIX_RTC_TRANSPORT_LIVEKIT) == 0)
	{
		if (!matrix_rtc_check_service_url(service, FALSE, allow_loopback, error))
			return NULL;
		self->livekit_service_url = g_strdup(service);
		if (url != NULL && matrix_rtc_check_service_url(url, TRUE, allow_loopback, NULL))
			self->url = g_strdup(url);
	}
	else
	{
		if (!matrix_rtc_check_service_url(url, TRUE, allow_loopback, error))
			return NULL;
		self->url = g_strdup(url);
	}
	return g_steal_pointer(&self);
}

/**
 * matrix_rtc_transport_get_transport_type:
 * @self: a #MatrixRtcTransport
 *
 * Returns: (transfer none): the transport type
 */
const gchar *
matrix_rtc_transport_get_transport_type(
	MatrixRtcTransport *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(self), NULL);
	return self->type;
}

/**
 * matrix_rtc_transport_get_livekit_service_url:
 * @self: a #MatrixRtcTransport
 *
 * Returns: (transfer none) (nullable): the JWT service URL
 */
const gchar *
matrix_rtc_transport_get_livekit_service_url(
	MatrixRtcTransport *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(self), NULL);
	return self->livekit_service_url;
}

/**
 * matrix_rtc_transport_get_url:
 * @self: a #MatrixRtcTransport
 *
 * Returns: (transfer none) (nullable): the SFU URL
 */
const gchar *
matrix_rtc_transport_get_url(
	MatrixRtcTransport *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(self), NULL);
	return self->url;
}

/**
 * matrix_rtc_transport_uses_hashed_identity:
 * @self: a #MatrixRtcTransport
 *
 * Whether tokens for this transport come from the homeserver's MSC4195
 * `get_token` endpoint (hashed LiveKit identities) rather than the legacy
 * `/sfu/get` service.
 *
 * Returns: %TRUE for an `m.livekit` transport
 */
gboolean
matrix_rtc_transport_uses_hashed_identity(
	MatrixRtcTransport *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(self), FALSE);
	return g_strcmp0(self->type, MATRIX_RTC_TRANSPORT_M_LIVEKIT) == 0;
}

/**
 * matrix_rtc_transport_to_json:
 * @self: a #MatrixRtcTransport
 *
 * Returns: (transfer full): the wire form of the transport
 */
JsonObject *
matrix_rtc_transport_to_json(
	MatrixRtcTransport *self
){
	JsonObject *json;

	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(self), NULL);
	json = json_object_new();
	json_object_set_string_member(json, "type", self->type);
	if (self->livekit_service_url != NULL)
		json_object_set_string_member(json, "livekit_service_url", self->livekit_service_url);
	if (self->url != NULL)
		json_object_set_string_member(json, "url", self->url);
	return json;
}

/**
 * matrix_rtc_transport_equal:
 * @a: a #MatrixRtcTransport
 * @b: another #MatrixRtcTransport
 *
 * Returns: %TRUE if both name the same type and URLs
 */
gboolean
matrix_rtc_transport_equal(
	MatrixRtcTransport *a,
	MatrixRtcTransport *b
){
	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(a), FALSE);
	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(b), FALSE);
	return g_strcmp0(a->type, b->type) == 0 && g_strcmp0(a->livekit_service_url, b->livekit_service_url) == 0 &&
	       g_strcmp0(a->url, b->url) == 0;
}

/* ── Discovery ───────────────────────────────────────────────────────── */

typedef enum
{
	STEP_V1,
	STEP_UNSTABLE,
	STEP_WELL_KNOWN,
	STEP_DONE
} DiscoveryStep;

typedef struct
{
	MatrixClient  *client;
	DiscoveryStep  step;
} DiscoveryData;

static void
discovery_data_free(
	gpointer data
){
	DiscoveryData *d;

	d = data;
	g_clear_object(&d->client);
	g_free(d);
}

/* Parses a list of transport objects; bad entries are skipped. */
static GPtrArray *
parse_transport_list(
	JsonArray *array
){
	GPtrArray *out;
	guint i;

	out = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; array != NULL && i < json_array_get_length(array) && out->len < MATRIX_RTC_MAX_TRANSPORTS; i++)
	{
		JsonNode *element;
		MatrixRtcTransport *transport;

		element = json_array_get_element(array, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		transport = matrix_rtc_transport_new_from_json(json_node_get_object(element), NULL);
		if (transport != NULL)
			g_ptr_array_add(out, transport);
	}
	return out;
}

static void
discovery_next(
	GTask *task
);

static void
on_discovery_response(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	DiscoveryData *d;
	JsonObject *body;
	JsonArray *list;

	task = user_data;
	d = g_task_get_task_data(task);
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
	{
		g_task_return_error(task, g_steal_pointer(&error));
		return;
	}
	list = NULL;
	if (root != NULL && JSON_NODE_HOLDS_OBJECT(root))
	{
		body = json_node_get_object(root);
		switch (d->step)
		{
		case STEP_V1:
			list = matrix_rtc_json_array(body, "transports");
			break;
		case STEP_UNSTABLE:
			list = matrix_rtc_json_array(body, "rtc_transports");
			break;
		case STEP_WELL_KNOWN:
			list = matrix_rtc_json_array(body, "org.matrix.msc4143.rtc_foci");
			if (list == NULL && matrix_rtc_json_object(body, "org.matrix.msc4143.rtc_foci") != NULL)
			{
				/* A single object (seen in the wild): wrap it. */
				JsonArray *one;

				one = json_array_new();
				json_array_add_object_element(one,
					json_object_ref(matrix_rtc_json_object(body, "org.matrix.msc4143.rtc_foci")));
				transports = parse_transport_list(one);
				json_array_unref(one);
			}
			break;
		default:
			break;
		}
	}
	if (transports == NULL)
		transports = parse_transport_list(list);
	if (transports->len > 0)
	{
		g_task_return_pointer(task, g_steal_pointer(&transports), (GDestroyNotify)g_ptr_array_unref);
		return;
	}
	/* An error, a 404/M_UNRECOGNIZED or an empty list: try the next source. */
	d->step++;
	discovery_next(g_steal_pointer(&task));
}

static void
discovery_next(
	GTask *task
){
	DiscoveryData *d;
	MatrixHttp *http;
	const gchar *path;

	d = g_task_get_task_data(task);
	http = matrix_client_get_http(d->client);
	switch (d->step)
	{
	case STEP_V1:
		path = "/_matrix/client/v1/rtc/transports";
		break;
	case STEP_UNSTABLE:
		path = "/_matrix/client/unstable/org.matrix.msc4143/rtc/transports";
		break;
	case STEP_WELL_KNOWN:
		path = "/.well-known/matrix/client";
		break;
	default:
		g_task_return_pointer(task, g_ptr_array_new_with_free_func(g_object_unref),
		                      (GDestroyNotify)g_ptr_array_unref);
		g_object_unref(task);
		return;
	}
	matrix_http_request_async(http, "GET", path, NULL, NULL,
	                          (d->step == STEP_WELL_KNOWN ? MATRIX_HTTP_FLAG_NO_AUTH : MATRIX_HTTP_FLAG_NONE) |
	                          MATRIX_HTTP_FLAG_NO_RETRY,
	                          g_task_get_cancellable(task), on_discovery_response, task);
}

/**
 * matrix_rtc_discover_transports_async:
 * @client: a logged-in #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Finds the homeserver's MatrixRTC transports: `GET
 * /_matrix/client/v1/rtc/transports` (`transports`), then the unstable
 * MSC4143 endpoint (`rtc_transports`), then the client .well-known
 * `org.matrix.msc4143.rtc_foci`.  The first source with a usable entry
 * wins; malformed or insecure entries are skipped.
 */
void
matrix_rtc_discover_transports_async(
	MatrixClient        *client,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	DiscoveryData *d;

	g_return_if_fail(MATRIX_IS_CLIENT(client));
	task = g_task_new(client, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_discover_transports_async);
	d = g_new0(DiscoveryData, 1);
	d->client = g_object_ref(client);
	d->step = STEP_V1;
	g_task_set_task_data(task, d, discovery_data_free);
	discovery_next(task);
}

/**
 * matrix_rtc_discover_transports_finish:
 * @client: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (element-type MatrixRtcTransport): the
 *   transports, possibly empty; %NULL only on cancellation
 */
GPtrArray *
matrix_rtc_discover_transports_finish(
	MatrixClient *client,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, client), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}
