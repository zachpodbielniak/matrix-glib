/* matrix-account.c - account management: devices, 3PIDs, password, deactivation, login flows
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Endpoints ("Client Config"/"Device Management"/"Adding Account
 * Administrative Contact Information"/"Account deactivation" in the
 * client-server spec v1.17):
 *
 *   GET  /devices, PUT /devices/{id}, POST /delete_devices (UIA)
 *   GET  /account/3pid, POST /account/3pid/email/requestToken,
 *   POST /account/3pid/add (UIA), POST /account/3pid/delete
 *   POST /account/password (UIA), POST /account/deactivate (UIA)
 *   POST /users/{userId}/report
 *   GET  /login (identity providers of m.login.sso)
 *
 * UIA-protected calls go through matrix_uia_request_async(): the caller
 * supplies the stage function that answers each stage (password, SSO
 * fallback, ...).  The new password is a secret: the request body that
 * carries it is wiped once handed to the UIA driver (which keeps and
 * wipes its own copy), and it is never logged.  Deactivation is
 * irreversible and needs an explicit confirm argument.
 *
 * Everything read back from the server is bounded and validated; a
 * malformed entry is skipped.
 */

#include "matrix-glib.h"
#include "client/matrix-client-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_TEXT_LEN     (1024)
#define MAX_DEVICES      (10000)
#define MAX_3PIDS        (1000)
#define MAX_IDPS         (100)
#define MAX_SECRET_LEN   (255)

/* A bounded string member (valid UTF-8), or NULL. */
static gchar *
dup_text(
	JsonObject  *object,
	const gchar *member,
	gsize        max
){
	const gchar *value;

	value = matrix_json_object_get_string(object, member);
	if (value == NULL || strlen(value) > max || !g_utf8_validate(value, -1, NULL))
		return NULL;
	return g_strdup(value);
}

static gint64
get_ts(
	JsonObject  *object,
	const gchar *member
){
	gint64 value;

	if (!matrix_json_object_get_int(object, member, &value) || value < 0)
		return 0;
	return value;
}

/* ── MatrixDeviceInfo ────────────────────────────────────────────────── */

struct _MatrixDeviceInfo
{
	GObject   parent_instance;

	gchar    *device_id;
	gchar    *display_name;
	gchar    *last_seen_ip;
	gint64    last_seen_ts;
	gchar    *last_seen_user_agent;
	gboolean  current;
};

G_DEFINE_FINAL_TYPE(MatrixDeviceInfo, matrix_device_info, G_TYPE_OBJECT)

static void
matrix_device_info_finalize(
	GObject *object
){
	MatrixDeviceInfo *self;

	self = MATRIX_DEVICE_INFO(object);
	g_free(self->device_id);
	g_free(self->display_name);
	g_free(self->last_seen_ip);
	g_free(self->last_seen_user_agent);
	G_OBJECT_CLASS(matrix_device_info_parent_class)->finalize(object);
}

static void
matrix_device_info_class_init(
	MatrixDeviceInfoClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_device_info_finalize;
}

static void
matrix_device_info_init(
	MatrixDeviceInfo *self
){
}

/**
 * matrix_device_info_get_device_id:
 * @self: a #MatrixDeviceInfo
 *
 * Returns: the device id
 */
const gchar *
matrix_device_info_get_device_id(
	MatrixDeviceInfo *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE_INFO(self), NULL);
	return self->device_id;
}

/**
 * matrix_device_info_get_display_name:
 * @self: a #MatrixDeviceInfo
 *
 * Returns: (nullable): the device's name (visible to other users)
 */
const gchar *
matrix_device_info_get_display_name(
	MatrixDeviceInfo *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE_INFO(self), NULL);
	return self->display_name;
}

/**
 * matrix_device_info_get_last_seen_ip:
 * @self: a #MatrixDeviceInfo
 *
 * Returns: (nullable): the IP address the device was last seen from
 */
const gchar *
matrix_device_info_get_last_seen_ip(
	MatrixDeviceInfo *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE_INFO(self), NULL);
	return self->last_seen_ip;
}

/**
 * matrix_device_info_get_last_seen_ts:
 * @self: a #MatrixDeviceInfo
 *
 * Returns: when the device was last seen (ms since the epoch), or 0
 */
gint64
matrix_device_info_get_last_seen_ts(
	MatrixDeviceInfo *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE_INFO(self), 0);
	return self->last_seen_ts;
}

/**
 * matrix_device_info_get_last_seen_user_agent:
 * @self: a #MatrixDeviceInfo
 *
 * Returns: (nullable): the device's last user agent (v1.15+, or the
 *   MSC3852 unstable field)
 */
const gchar *
matrix_device_info_get_last_seen_user_agent(
	MatrixDeviceInfo *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE_INFO(self), NULL);
	return self->last_seen_user_agent;
}

/**
 * matrix_device_info_is_current:
 * @self: a #MatrixDeviceInfo
 *
 * Returns: whether this is the client's own device
 */
gboolean
matrix_device_info_is_current(
	MatrixDeviceInfo *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE_INFO(self), FALSE);
	return self->current;
}

/* ── MatrixThirdPartyId ──────────────────────────────────────────────── */

struct _MatrixThirdPartyId
{
	GObject  parent_instance;

	gchar   *medium;
	gchar   *address;
	gint64   validated_at;
	gint64   added_at;
};

G_DEFINE_FINAL_TYPE(MatrixThirdPartyId, matrix_third_party_id, G_TYPE_OBJECT)

static void
matrix_third_party_id_finalize(
	GObject *object
){
	MatrixThirdPartyId *self;

	self = MATRIX_THIRD_PARTY_ID(object);
	g_free(self->medium);
	g_free(self->address);
	G_OBJECT_CLASS(matrix_third_party_id_parent_class)->finalize(object);
}

static void
matrix_third_party_id_class_init(
	MatrixThirdPartyIdClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_third_party_id_finalize;
}

static void
matrix_third_party_id_init(
	MatrixThirdPartyId *self
){
}

/**
 * matrix_third_party_id_get_medium:
 * @self: a #MatrixThirdPartyId
 *
 * Returns: the medium (`email` or `msisdn`)
 */
const gchar *
matrix_third_party_id_get_medium(
	MatrixThirdPartyId *self
){
	g_return_val_if_fail(MATRIX_IS_THIRD_PARTY_ID(self), NULL);
	return self->medium;
}

/**
 * matrix_third_party_id_get_address:
 * @self: a #MatrixThirdPartyId
 *
 * Returns: the address
 */
const gchar *
matrix_third_party_id_get_address(
	MatrixThirdPartyId *self
){
	g_return_val_if_fail(MATRIX_IS_THIRD_PARTY_ID(self), NULL);
	return self->address;
}

/**
 * matrix_third_party_id_get_validated_at:
 * @self: a #MatrixThirdPartyId
 *
 * Returns: when it was validated (ms since the epoch), or 0
 */
gint64
matrix_third_party_id_get_validated_at(
	MatrixThirdPartyId *self
){
	g_return_val_if_fail(MATRIX_IS_THIRD_PARTY_ID(self), 0);
	return self->validated_at;
}

/**
 * matrix_third_party_id_get_added_at:
 * @self: a #MatrixThirdPartyId
 *
 * Returns: when it was added (ms since the epoch), or 0
 */
gint64
matrix_third_party_id_get_added_at(
	MatrixThirdPartyId *self
){
	g_return_val_if_fail(MATRIX_IS_THIRD_PARTY_ID(self), 0);
	return self->added_at;
}

/* ── MatrixIdentityProvider ──────────────────────────────────────────── */

struct _MatrixIdentityProvider
{
	GObject  parent_instance;

	gchar   *id;
	gchar   *name;
	gchar   *icon;
	gchar   *brand;
};

G_DEFINE_FINAL_TYPE(MatrixIdentityProvider, matrix_identity_provider, G_TYPE_OBJECT)

static void
matrix_identity_provider_finalize(
	GObject *object
){
	MatrixIdentityProvider *self;

	self = MATRIX_IDENTITY_PROVIDER(object);
	g_free(self->id);
	g_free(self->name);
	g_free(self->icon);
	g_free(self->brand);
	G_OBJECT_CLASS(matrix_identity_provider_parent_class)->finalize(object);
}

static void
matrix_identity_provider_class_init(
	MatrixIdentityProviderClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_identity_provider_finalize;
}

static void
matrix_identity_provider_init(
	MatrixIdentityProvider *self
){
}

/**
 * matrix_identity_provider_get_id:
 * @self: a #MatrixIdentityProvider
 *
 * Returns: the id to pass to matrix_sso_get_redirect_url()
 */
const gchar *
matrix_identity_provider_get_id(
	MatrixIdentityProvider *self
){
	g_return_val_if_fail(MATRIX_IS_IDENTITY_PROVIDER(self), NULL);
	return self->id;
}

/**
 * matrix_identity_provider_get_name:
 * @self: a #MatrixIdentityProvider
 *
 * Returns: the provider's display name
 */
const gchar *
matrix_identity_provider_get_name(
	MatrixIdentityProvider *self
){
	g_return_val_if_fail(MATRIX_IS_IDENTITY_PROVIDER(self), NULL);
	return self->name;
}

/**
 * matrix_identity_provider_get_icon:
 * @self: a #MatrixIdentityProvider
 *
 * Returns: (nullable): an `mxc://` icon, or %NULL
 */
const gchar *
matrix_identity_provider_get_icon(
	MatrixIdentityProvider *self
){
	g_return_val_if_fail(MATRIX_IS_IDENTITY_PROVIDER(self), NULL);
	return self->icon;
}

/**
 * matrix_identity_provider_get_brand:
 * @self: a #MatrixIdentityProvider
 *
 * Returns: (nullable): a brand hint (`github`, `gitlab`, ...), or %NULL
 */
const gchar *
matrix_identity_provider_get_brand(
	MatrixIdentityProvider *self
){
	g_return_val_if_fail(MATRIX_IS_IDENTITY_PROVIDER(self), NULL);
	return self->brand;
}

static void
on_login_flows(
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
 * matrix_login_flows_fetch_async:
 * @http: the transport to the homeserver (no login needed)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Reads the server's login flows (`GET /_matrix/client/v3/login`,
 * unauthenticated) and the identity providers of its `m.login.sso` flow,
 * for a login screen.
 */
void
matrix_login_flows_fetch_async(
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_IS_HTTP(http));
	task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_login_flows_fetch_async);
	matrix_http_request_async(http, "GET", "/_matrix/client/v3/login", NULL, NULL, MATRIX_HTTP_FLAG_NO_AUTH,
	                          cancellable, on_login_flows, task);
}

/**
 * matrix_login_flows_fetch_finish:
 * @result: the #GAsyncResult
 * @flow_types: (out) (optional) (transfer full) (array zero-terminated=1):
 *   the flow types (`m.login.password`, `m.login.sso`, ...)
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): a #GListModel of
 *   #MatrixIdentityProvider (empty without SSO); malformed providers are
 *   skipped
 */
GListModel *
matrix_login_flows_fetch_finish(
	GAsyncResult *result,
	gchar      ***flow_types,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GPtrArray) types = NULL;
	GListStore *store;
	JsonArray *flows;
	guint i;

	if (flow_types != NULL)
		*flow_types = NULL;
	g_return_val_if_fail(g_task_is_valid(result, NULL), NULL);
	root = g_task_propagate_pointer(G_TASK(result), error);
	if (root == NULL)
		return NULL;
	store = g_list_store_new(MATRIX_TYPE_IDENTITY_PROVIDER);
	types = g_ptr_array_new_with_free_func(g_free);
	flows = matrix_json_get_array(json_node_get_object(root), "flows");
	for (i = 0; flows != NULL && i < json_array_get_length(flows) && i < 64; i++)
	{
		JsonNode *element;
		JsonObject *flow;
		JsonArray *idps;
		gchar *type;
		guint j;

		element = json_array_get_element(flows, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		flow = json_node_get_object(element);
		type = dup_text(flow, "type", 255);
		if (type == NULL)
			continue;
		g_ptr_array_add(types, type);
		if (strcmp(type, "m.login.sso") != 0)
			continue;
		idps = matrix_json_get_array(flow, "identity_providers");
		for (j = 0; idps != NULL && j < json_array_get_length(idps) && j < MAX_IDPS; j++)
		{
			g_autoptr(MatrixIdentityProvider) idp = NULL;
			JsonObject *object;
			const gchar *icon;

			if (!JSON_NODE_HOLDS_OBJECT(json_array_get_element(idps, j)))
				continue;
			object = json_node_get_object(json_array_get_element(idps, j));
			idp = g_object_new(MATRIX_TYPE_IDENTITY_PROVIDER, NULL);
			idp->id = dup_text(object, "id", 255);
			idp->name = dup_text(object, "name", MAX_TEXT_LEN);
			idp->brand = dup_text(object, "brand", 255);
			icon = matrix_json_object_get_string(object, "icon");
			idp->icon = matrix_mxc_uri_is_valid(icon) ? g_strdup(icon) : NULL;
			if (idp->id == NULL || *idp->id == '\0' || idp->name == NULL)
				continue;
			g_list_store_append(store, idp);
		}
	}
	if (flow_types != NULL)
	{
		g_ptr_array_add(types, NULL);
		*flow_types = (gchar **)g_ptr_array_steal(types, NULL);
	}
	return G_LIST_MODEL(store);
}

/* ── Devices ─────────────────────────────────────────────────────────── */

/**
 * matrix_client_get_devices_async:
 * @self: a #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Lists the account's devices with `GET /devices`.
 */
void
matrix_client_get_devices_async(
	MatrixClient       *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!matrix_client_check_logged_in_internal(self, matrix_client_get_devices_async, callback, user_data))
		return;
	matrix_client_request_internal(self, matrix_client_get_devices_async, "GET", "/_matrix/client/v3/devices", NULL,
	                               NULL, cancellable, callback, user_data);
}

/**
 * matrix_client_get_devices_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): a #GListModel of
 *   #MatrixDeviceInfo, most recently seen first
 */
GListModel *
matrix_client_get_devices_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GPtrArray) devices = NULL;
	GListStore *store;
	JsonArray *list;
	guint i;

	root = matrix_client_finish_node_internal(self, result, error);
	if (root == NULL)
		return NULL;
	devices = g_ptr_array_new_with_free_func(g_object_unref);
	list = matrix_json_get_array(json_node_get_object(root), "devices");
	for (i = 0; list != NULL && i < json_array_get_length(list) && i < MAX_DEVICES; i++)
	{
		MatrixDeviceInfo *device;
		JsonObject *object;

		if (!JSON_NODE_HOLDS_OBJECT(json_array_get_element(list, i)))
			continue;
		object = json_node_get_object(json_array_get_element(list, i));
		device = g_object_new(MATRIX_TYPE_DEVICE_INFO, NULL);
		device->device_id = dup_text(object, "device_id", 255);
		if (device->device_id == NULL || *device->device_id == '\0')
		{
			g_object_unref(device);
			continue;
		}
		device->display_name = dup_text(object, "display_name", MAX_TEXT_LEN);
		device->last_seen_ip = dup_text(object, "last_seen_ip", 255);
		device->last_seen_ts = get_ts(object, "last_seen_ts");
		device->last_seen_user_agent = dup_text(object, "last_seen_user_agent", MAX_TEXT_LEN);
		if (device->last_seen_user_agent == NULL)
			device->last_seen_user_agent = dup_text(object, "org.matrix.msc3852.last_seen_user_agent", MAX_TEXT_LEN);
		device->current = g_strcmp0(device->device_id, matrix_client_get_device_id(self)) == 0;
		g_ptr_array_add(devices, device);
	}

	/* Most recently seen first, the current device on top. */
	store = g_list_store_new(MATRIX_TYPE_DEVICE_INFO);
	for (i = 0; i < devices->len; i++)
	{
		MatrixDeviceInfo *device;
		guint position;

		device = g_ptr_array_index(devices, i);
		for (position = 0; position < g_list_model_get_n_items(G_LIST_MODEL(store)); position++)
		{
			g_autoptr(MatrixDeviceInfo) other = NULL;

			other = g_list_model_get_item(G_LIST_MODEL(store), position);
			if ((device->current && !other->current) ||
			    (device->current == other->current && device->last_seen_ts > other->last_seen_ts))
				break;
		}
		g_list_store_insert(store, position, device);
	}
	return G_LIST_MODEL(store);
}

/* A device id for a path: bounded, printable, no '/'. */
static gboolean
valid_device_id(
	const gchar *device_id
){
	const gchar *p;

	if (device_id == NULL || *device_id == '\0' || strlen(device_id) > 255)
		return FALSE;
	for (p = device_id; *p != '\0'; p++)
		if ((guchar)*p <= 0x20 || *p == 0x7f || *p == '/')
			return FALSE;
	return TRUE;
}

/**
 * matrix_client_rename_device_async:
 * @self: a #MatrixClient
 * @device_id: the device
 * @display_name: its new name (visible to other users)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Renames a device with `PUT /devices/{deviceId}`.
 */
void
matrix_client_rename_device_async(
	MatrixClient       *self,
	const gchar        *device_id,
	const gchar        *display_name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(display_name != NULL);
	if (!valid_device_id(device_id) || strlen(display_name) > MAX_TEXT_LEN || !g_utf8_validate(display_name, -1, NULL))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_rename_device_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid device id or name");
		return;
	}
	if (!matrix_client_check_logged_in_internal(self, matrix_client_rename_device_async, callback, user_data))
		return;
	escaped = matrix_http_escape_path_segment(device_id);
	path = g_strconcat("/_matrix/client/v3/devices/", escaped, NULL);
	body = json_object_new();
	json_object_set_string_member(body, "display_name", display_name);
	matrix_client_request_internal(self, matrix_client_rename_device_async, "PUT", path, NULL, body, cancellable,
	                               callback, user_data);
}

/**
 * matrix_client_rename_device_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_rename_device_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

static void
on_uia_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *root;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_uia_request_finish(result, &error);
	if (root == NULL)
		g_task_return_error(task, error);
	else
	{
		json_node_unref(root);
		g_task_return_boolean(task, TRUE);
	}
}

/*
 * uia_request:
 * Runs a UIA-protected request as @self; @body is consumed and wiped
 * (it may hold a password).
 */
static void
uia_request(
	MatrixClient       *self,
	gpointer            tag,
	const gchar        *path,
	JsonObject         *body,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonNode *node;
	GTask *task;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, tag);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(node, body);
	matrix_uia_request_async(matrix_client_get_http(self), "POST", path, node, stage_func, stage_data, stage_destroy,
	                         cancellable, on_uia_done, task);
	matrix_json_node_free_wiped(node);
}

static gboolean
finish_task_boolean(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_CLIENT(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* Reports @tag's callback with INVALID_ARGUMENT and drops the stage data. */
static void
report_invalid(
	MatrixClient       *self,
	gpointer            tag,
	const gchar        *message,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	if (stage_destroy != NULL)
		stage_destroy(stage_data);
	g_task_report_new_error(self, callback, user_data, tag, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "%s",
	                        message);
}

/**
 * matrix_client_delete_devices_async:
 * @self: a #MatrixClient
 * @device_ids: (array zero-terminated=1): the devices to delete (1-1000)
 * @stage_func: (scope notified) (closure stage_data) (destroy stage_destroy):
 *   answers each user-interactive authentication stage
 * @stage_data: data for @stage_func
 * @stage_destroy: (nullable): frees @stage_data
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Deletes devices (logging them out) with `POST /delete_devices`, which
 * requires user-interactive authentication.
 */
void
matrix_client_delete_devices_async(
	MatrixClient        *self,
	const gchar * const *device_ids,
	MatrixUiaStageFunc   stage_func,
	gpointer             stage_data,
	GDestroyNotify       stage_destroy,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	JsonObject *body;
	JsonArray *devices;
	guint i;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(device_ids != NULL);
	g_return_if_fail(stage_func != NULL);
	for (i = 0; device_ids[i] != NULL; i++)
		if (!valid_device_id(device_ids[i]) || i >= 1000)
			break;
	if (i == 0 || device_ids[i] != NULL)
	{
		report_invalid(self, matrix_client_delete_devices_async, "Invalid device id list", stage_data, stage_destroy,
		               callback, user_data);
		return;
	}
	if (matrix_client_get_user_id(self) == NULL)
	{
		report_invalid(self, matrix_client_delete_devices_async, "Not logged in", stage_data, stage_destroy, callback,
		               user_data);
		return;
	}
	body = json_object_new();
	devices = json_array_new();
	for (i = 0; device_ids[i] != NULL; i++)
		json_array_add_string_element(devices, device_ids[i]);
	json_object_set_array_member(body, "devices", devices);
	uia_request(self, matrix_client_delete_devices_async, "/_matrix/client/v3/delete_devices", body, stage_func,
	            stage_data, stage_destroy, cancellable, callback, user_data);
}

/**
 * matrix_client_delete_devices_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_delete_devices_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_task_boolean(self, result, error);
}

/* ── Third-party identifiers ─────────────────────────────────────────── */

/* A client secret: [0-9a-zA-Z.=_-]{1,255} (spec "client_secret"). */
static gboolean
valid_client_secret(
	const gchar *secret
){
	const gchar *p;

	if (secret == NULL || *secret == '\0' || strlen(secret) > MAX_SECRET_LEN)
		return FALSE;
	for (p = secret; *p != '\0'; p++)
		if (!g_ascii_isalnum(*p) && strchr(".=_-", *p) == NULL)
			return FALSE;
	return TRUE;
}

/**
 * matrix_client_generate_client_secret:
 * @error: return location for a #GError
 *
 * A fresh `client_secret` for a 3PID validation session: 32 bytes from
 * the CSPRNG, base64url.
 *
 * Returns: (transfer full) (nullable): the secret; free it with
 *   matrix_secure_free_string()
 */
gchar *
matrix_client_generate_client_secret(
	GError **error
){
	return matrix_random_token(32, error);
}

/**
 * matrix_client_get_3pids_async:
 * @self: a #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Lists the account's third-party identifiers (`GET /account/3pid`).
 */
void
matrix_client_get_3pids_async(
	MatrixClient       *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!matrix_client_check_logged_in_internal(self, matrix_client_get_3pids_async, callback, user_data))
		return;
	matrix_client_request_internal(self, matrix_client_get_3pids_async, "GET", "/_matrix/client/v3/account/3pid",
	                               NULL, NULL, cancellable, callback, user_data);
}

/**
 * matrix_client_get_3pids_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): a #GListModel of
 *   #MatrixThirdPartyId
 */
GListModel *
matrix_client_get_3pids_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	GListStore *store;
	JsonArray *list;
	guint i;

	root = matrix_client_finish_node_internal(self, result, error);
	if (root == NULL)
		return NULL;
	store = g_list_store_new(MATRIX_TYPE_THIRD_PARTY_ID);
	list = matrix_json_get_array(json_node_get_object(root), "threepids");
	for (i = 0; list != NULL && i < json_array_get_length(list) && i < MAX_3PIDS; i++)
	{
		g_autoptr(MatrixThirdPartyId) id = NULL;
		JsonObject *object;

		if (!JSON_NODE_HOLDS_OBJECT(json_array_get_element(list, i)))
			continue;
		object = json_node_get_object(json_array_get_element(list, i));
		id = g_object_new(MATRIX_TYPE_THIRD_PARTY_ID, NULL);
		id->medium = dup_text(object, "medium", 64);
		id->address = dup_text(object, "address", MAX_TEXT_LEN);
		id->validated_at = get_ts(object, "validated_at");
		id->added_at = get_ts(object, "added_at");
		if (id->medium != NULL && id->address != NULL)
			g_list_store_append(store, id);
	}
	return G_LIST_MODEL(store);
}

/**
 * matrix_client_request_email_token_async:
 * @self: a #MatrixClient
 * @email: the address to validate
 * @client_secret: from matrix_client_generate_client_secret()
 * @send_attempt: increment to make the server re-send the email
 * @next_link: (nullable): where the validation link leads afterwards
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Starts validating an email address for the account
 * (`POST /account/3pid/email/requestToken`).
 */
void
matrix_client_request_email_token_async(
	MatrixClient       *self,
	const gchar        *email,
	const gchar        *client_secret,
	guint               send_attempt,
	const gchar        *next_link,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(email != NULL);
	g_return_if_fail(client_secret != NULL);
	if (*email == '\0' || strlen(email) > 254 || strchr(email, '@') == NULL || !g_utf8_validate(email, -1, NULL) ||
	    !valid_client_secret(client_secret) || (next_link != NULL && !g_str_has_prefix(next_link, "https://")))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_request_email_token_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid email, client secret or next link");
		return;
	}
	body = json_object_new();
	json_object_set_string_member(body, "email", email);
	json_object_set_string_member(body, "client_secret", client_secret);
	json_object_set_int_member(body, "send_attempt", MAX(send_attempt, 1u));
	if (next_link != NULL)
		json_object_set_string_member(body, "next_link", next_link);
	matrix_client_request_internal(self, matrix_client_request_email_token_async, "POST",
	                               "/_matrix/client/v3/account/3pid/email/requestToken", NULL, body, cancellable,
	                               callback, user_data);
}

/**
 * matrix_client_request_email_token_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the session id (`sid`) for
 *   matrix_client_add_3pid_async()
 */
gchar *
matrix_client_request_email_token_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	gchar *sid;

	root = matrix_client_finish_node_internal(self, result, error);
	if (root == NULL)
		return NULL;
	sid = dup_text(json_node_get_object(root), "sid", 255);
	if (sid == NULL || !valid_client_secret(sid))
	{
		g_free(sid);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Response has no valid sid");
		return NULL;
	}
	return sid;
}

/**
 * matrix_client_add_3pid_async:
 * @self: a #MatrixClient
 * @client_secret: the validation session's client secret
 * @sid: the validation session id
 * @stage_func: (scope notified) (closure stage_data) (destroy stage_destroy):
 *   answers each user-interactive authentication stage
 * @stage_data: data for @stage_func
 * @stage_destroy: (nullable): frees @stage_data
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Binds a validated identifier to the account
 * (`POST /account/3pid/add`, user-interactive authentication).
 */
void
matrix_client_add_3pid_async(
	MatrixClient       *self,
	const gchar        *client_secret,
	const gchar        *sid,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(stage_func != NULL);
	if (!valid_client_secret(client_secret) || !valid_client_secret(sid))
	{
		report_invalid(self, matrix_client_add_3pid_async, "Invalid client secret or session id", stage_data,
		               stage_destroy, callback, user_data);
		return;
	}
	body = json_object_new();
	json_object_set_string_member(body, "client_secret", client_secret);
	json_object_set_string_member(body, "sid", sid);
	uia_request(self, matrix_client_add_3pid_async, "/_matrix/client/v3/account/3pid/add", body, stage_func,
	            stage_data, stage_destroy, cancellable, callback, user_data);
}

/**
 * matrix_client_add_3pid_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_add_3pid_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_task_boolean(self, result, error);
}

/**
 * matrix_client_delete_3pid_async:
 * @self: a #MatrixClient
 * @medium: `email` or `msisdn`
 * @address: the identifier
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Removes an identifier from the account (`POST /account/3pid/delete`).
 */
void
matrix_client_delete_3pid_async(
	MatrixClient       *self,
	const gchar        *medium,
	const gchar        *address,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(medium != NULL);
	g_return_if_fail(address != NULL);
	if ((strcmp(medium, "email") != 0 && strcmp(medium, "msisdn") != 0) || *address == '\0' ||
	    strlen(address) > MAX_TEXT_LEN || !g_utf8_validate(address, -1, NULL))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_delete_3pid_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid medium or address");
		return;
	}
	if (!matrix_client_check_logged_in_internal(self, matrix_client_delete_3pid_async, callback, user_data))
		return;
	body = json_object_new();
	json_object_set_string_member(body, "medium", medium);
	json_object_set_string_member(body, "address", address);
	matrix_client_request_internal(self, matrix_client_delete_3pid_async, "POST",
	                               "/_matrix/client/v3/account/3pid/delete", NULL, body, cancellable, callback,
	                               user_data);
}

/**
 * matrix_client_delete_3pid_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_delete_3pid_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/* ── Password and deactivation ───────────────────────────────────────── */

/**
 * matrix_client_change_password_async:
 * @self: a #MatrixClient
 * @new_password: the new password (never logged; the request copy is
 *   wiped)
 * @logout_devices: log out every other device (the server's default)
 * @stage_func: (scope notified) (closure stage_data) (destroy stage_destroy):
 *   answers each user-interactive authentication stage (usually the old
 *   password)
 * @stage_data: data for @stage_func
 * @stage_destroy: (nullable): frees @stage_data
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Changes the account password (`POST /account/password`).  Not
 * available on servers that delegate authentication (OAuth 2.0); use
 * the provider's account page there.
 */
void
matrix_client_change_password_async(
	MatrixClient       *self,
	const gchar        *new_password,
	gboolean            logout_devices,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(new_password != NULL);
	g_return_if_fail(stage_func != NULL);
	if (*new_password == '\0' || strlen(new_password) > 1024 || !g_utf8_validate(new_password, -1, NULL))
	{
		report_invalid(self, matrix_client_change_password_async, "Invalid new password", stage_data, stage_destroy,
		               callback, user_data);
		return;
	}
	if (matrix_client_get_user_id(self) == NULL)
	{
		report_invalid(self, matrix_client_change_password_async, "Not logged in", stage_data, stage_destroy,
		               callback, user_data);
		return;
	}
	body = json_object_new();
	json_object_set_string_member(body, "new_password", new_password);
	json_object_set_boolean_member(body, "logout_devices", logout_devices);
	uia_request(self, matrix_client_change_password_async, "/_matrix/client/v3/account/password", body, stage_func,
	            stage_data, stage_destroy, cancellable, callback, user_data);
}

/**
 * matrix_client_change_password_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_change_password_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_task_boolean(self, result, error);
}

/**
 * matrix_client_deactivate_account_async:
 * @self: a #MatrixClient
 * @erase: also ask the server to forget the user's messages (GDPR erasure)
 * @confirm: must be %TRUE: deactivation is permanent and cannot be
 *   undone; %FALSE fails with %MATRIX_ERROR_INVALID_ARGUMENT without a
 *   request
 * @stage_func: (scope notified) (closure stage_data) (destroy stage_destroy):
 *   answers each user-interactive authentication stage
 * @stage_data: data for @stage_func
 * @stage_destroy: (nullable): frees @stage_data
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Permanently deactivates the account (`POST /account/deactivate`).
 * The session is invalid afterwards.
 */
void
matrix_client_deactivate_account_async(
	MatrixClient       *self,
	gboolean            erase,
	gboolean            confirm,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(stage_func != NULL);
	if (!confirm)
	{
		report_invalid(self, matrix_client_deactivate_account_async,
		               "Deactivation is permanent and must be confirmed explicitly", stage_data, stage_destroy,
		               callback, user_data);
		return;
	}
	if (matrix_client_get_user_id(self) == NULL)
	{
		report_invalid(self, matrix_client_deactivate_account_async, "Not logged in", stage_data, stage_destroy,
		               callback, user_data);
		return;
	}
	body = json_object_new();
	json_object_set_boolean_member(body, "erase", erase);
	uia_request(self, matrix_client_deactivate_account_async, "/_matrix/client/v3/account/deactivate", body,
	            stage_func, stage_data, stage_destroy, cancellable, callback, user_data);
}

/**
 * matrix_client_deactivate_account_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the account was deactivated
 */
gboolean
matrix_client_deactivate_account_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_task_boolean(self, result, error);
}

/* ── Reporting users ─────────────────────────────────────────────────── */

/**
 * matrix_client_report_user_async:
 * @self: a #MatrixClient
 * @user_id: the user to report
 * @reason: why (shown to the server's administrators)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Reports a user to the homeserver's administrators
 * (`POST /users/{userId}/report`, v1.14).
 */
void
matrix_client_report_user_async(
	MatrixClient       *self,
	const gchar        *user_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(user_id != NULL);
	g_return_if_fail(reason != NULL);
	if (!matrix_id_is_valid_user_id(user_id) || strlen(reason) > 4096 || !g_utf8_validate(reason, -1, NULL))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_report_user_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id or reason");
		return;
	}
	if (!matrix_client_check_logged_in_internal(self, matrix_client_report_user_async, callback, user_data))
		return;
	escaped = matrix_http_escape_path_segment(user_id);
	path = g_strconcat("/_matrix/client/v3/users/", escaped, "/report", NULL);
	body = json_object_new();
	json_object_set_string_member(body, "reason", reason);
	matrix_client_request_internal(self, matrix_client_report_user_async, "POST", path, NULL, body, cancellable,
	                               callback, user_data);
}

/**
 * matrix_client_report_user_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_report_user_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}
