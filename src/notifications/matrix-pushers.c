/* matrix-pushers.c - pushers (/pushers) and the notifications list (/notifications)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A pusher tells the homeserver where to send push notifications for
 * this device ("Push Notifications", client-server spec v1.17).  Only
 * HTTP pushers are created here; their URL is the push gateway's
 * /_matrix/push/v1/notify endpoint, which is also what UnifiedPush
 * Matrix gateways (ntfy, the UnifiedPush common-proxies) expose, so a
 * UnifiedPush distributor's endpoint is registered by passing its
 * gateway URL and the distributor endpoint as the pushkey.
 *
 * The gateway URL is checked before it is sent: https only (http only to
 * a loopback host, for development), no credentials, and the spec's
 * fixed path.  Pushers and notifications read back from the server are
 * untrusted: every field is type-checked and bounded.
 */

#include "matrix-glib.h"
#include "client/matrix-client-private.h"
#include "http/matrix-http-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_PUSHKEY_LEN   (512)
#define MAX_APP_ID_LEN    (64)
#define MAX_TEXT_LEN      (1024)
#define MAX_URL_LEN       (2048)
#define MAX_PUSHERS       (1000)
#define MAX_NOTIFICATIONS (1000)

/* ── MatrixPusher ────────────────────────────────────────────────────── */

struct _MatrixPusher
{
	GObject  parent_instance;

	gchar   *pushkey;
	gchar   *kind;
	gchar   *app_id;
	gchar   *app_display_name;
	gchar   *device_display_name;
	gchar   *profile_tag;
	gchar   *lang;
	gchar   *url;
	gchar   *format;
};

G_DEFINE_FINAL_TYPE(MatrixPusher, matrix_pusher, G_TYPE_OBJECT)

static void
matrix_pusher_finalize(
	GObject *object
){
	MatrixPusher *self;

	self = MATRIX_PUSHER(object);
	g_free(self->pushkey);
	g_free(self->kind);
	g_free(self->app_id);
	g_free(self->app_display_name);
	g_free(self->device_display_name);
	g_free(self->profile_tag);
	g_free(self->lang);
	g_free(self->url);
	g_free(self->format);
	G_OBJECT_CLASS(matrix_pusher_parent_class)->finalize(object);
}

static void
matrix_pusher_class_init(
	MatrixPusherClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_pusher_finalize;
}

static void
matrix_pusher_init(
	MatrixPusher *self
){
}

/* A bounded, valid UTF-8 string without control characters. */
static gboolean
valid_text(
	const gchar *text,
	gsize        max
){
	const gchar *p;

	if (text == NULL || strlen(text) > max || !g_utf8_validate(text, -1, NULL))
		return FALSE;
	for (p = text; *p != '\0'; p++)
		if ((guchar)*p < 0x20)
			return FALSE;
	return TRUE;
}

/*
 * valid_gateway_url:
 * https://host[:port]/..../_matrix/push/v1/notify, without userinfo or
 * fragment; plain http only for a loopback host.
 */
static gboolean
valid_gateway_url(
	const gchar *url
){
	g_autoptr(GUri) uri = NULL;
	const gchar *scheme;
	const gchar *host;

	if (!valid_text(url, MAX_URL_LEN))
		return FALSE;
	uri = g_uri_parse(url, G_URI_FLAGS_NONE, NULL);
	if (uri == NULL)
		return FALSE;
	scheme = g_uri_get_scheme(uri);
	host = g_uri_get_host(uri);
	if (host == NULL || *host == '\0' || g_uri_get_userinfo(uri) != NULL || g_uri_get_fragment(uri) != NULL)
		return FALSE;
	if (g_ascii_strcasecmp(scheme, "https") != 0 &&
	    !(g_ascii_strcasecmp(scheme, "http") == 0 && matrix_http_host_is_loopback(host)))
		return FALSE;
	return g_str_has_suffix(g_uri_get_path(uri), MATRIX_PUSH_GATEWAY_PATH);
}

/**
 * matrix_pusher_new_http:
 * @pushkey: the device's push token (for UnifiedPush: the distributor
 *   endpoint), at most 512 bytes
 * @app_id: reverse-DNS application id, at most 64 bytes
 * @app_display_name: the application's name
 * @device_display_name: this device's name
 * @lang: (nullable): the preferred language (default `en`)
 * @url: the push gateway URL: https, ending in
 *   %MATRIX_PUSH_GATEWAY_PATH (http only to a loopback host)
 * @format: (nullable): `event_id_only`, or %NULL for full events
 * @error: return location for a #GError
 *
 * Describes an HTTP pusher for matrix_client_set_pusher_async().
 *
 * Returns: (transfer full) (nullable): the pusher, or %NULL with
 *   %MATRIX_ERROR_INVALID_ARGUMENT
 */
MatrixPusher *
matrix_pusher_new_http(
	const gchar *pushkey,
	const gchar *app_id,
	const gchar *app_display_name,
	const gchar *device_display_name,
	const gchar *lang,
	const gchar *url,
	const gchar *format,
	GError     **error
){
	MatrixPusher *self;

	if (pushkey == NULL || *pushkey == '\0' || !valid_text(pushkey, MAX_PUSHKEY_LEN) ||
	    app_id == NULL || *app_id == '\0' || !valid_text(app_id, MAX_APP_ID_LEN) ||
	    !valid_text(app_display_name, MAX_TEXT_LEN) || !valid_text(device_display_name, MAX_TEXT_LEN) ||
	    (lang != NULL && !valid_text(lang, 64)) ||
	    (format != NULL && strcmp(format, "event_id_only") != 0))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid pusher description");
		return NULL;
	}
	if (!valid_gateway_url(url))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Push gateway URL must be https and end in /_matrix/push/v1/notify");
		return NULL;
	}
	self = g_object_new(MATRIX_TYPE_PUSHER, NULL);
	self->pushkey = g_strdup(pushkey);
	self->kind = g_strdup("http");
	self->app_id = g_strdup(app_id);
	self->app_display_name = g_strdup(app_display_name);
	self->device_display_name = g_strdup(device_display_name);
	self->lang = g_strdup(lang != NULL ? lang : "en");
	self->url = g_strdup(url);
	self->format = g_strdup(format);
	return self;
}

/* A bounded string member, or NULL. */
static gchar *
dup_member(
	JsonObject  *object,
	const gchar *member,
	gsize        max
){
	const gchar *value;

	value = matrix_json_object_get_string(object, member);
	return valid_text(value, max) ? g_strdup(value) : NULL;
}

/**
 * matrix_pusher_new_from_json:
 * @object: a pusher as `GET /pushers` lists it (untrusted)
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the pusher, or %NULL with
 *   %MATRIX_ERROR_PROTOCOL when required fields are missing
 */
MatrixPusher *
matrix_pusher_new_from_json(
	JsonObject *object,
	GError    **error
){
	g_autoptr(MatrixPusher) self = NULL;
	JsonObject *data;

	g_return_val_if_fail(object != NULL, NULL);
	self = g_object_new(MATRIX_TYPE_PUSHER, NULL);
	self->pushkey = dup_member(object, "pushkey", MAX_PUSHKEY_LEN);
	self->kind = dup_member(object, "kind", 64);
	self->app_id = dup_member(object, "app_id", MAX_APP_ID_LEN);
	self->app_display_name = dup_member(object, "app_display_name", MAX_TEXT_LEN);
	self->device_display_name = dup_member(object, "device_display_name", MAX_TEXT_LEN);
	self->profile_tag = dup_member(object, "profile_tag", MAX_TEXT_LEN);
	self->lang = dup_member(object, "lang", 64);
	data = matrix_json_get_object(object, "data");
	self->url = dup_member(data, "url", MAX_URL_LEN);
	self->format = dup_member(data, "format", 64);
	if (self->pushkey == NULL || self->kind == NULL || self->app_id == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Pusher lacks pushkey, kind or app_id");
		return NULL;
	}
	return g_steal_pointer(&self);
}

/**
 * matrix_pusher_to_json:
 * @self: a #MatrixPusher
 *
 * Returns: (transfer full): the `POST /pushers/set` body for @self
 *   (without `append`)
 */
JsonObject *
matrix_pusher_to_json(
	MatrixPusher *self
){
	JsonObject *object;
	JsonObject *data;

	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	object = json_object_new();
	json_object_set_string_member(object, "pushkey", self->pushkey);
	json_object_set_string_member(object, "kind", self->kind);
	json_object_set_string_member(object, "app_id", self->app_id);
	if (self->app_display_name != NULL)
		json_object_set_string_member(object, "app_display_name", self->app_display_name);
	if (self->device_display_name != NULL)
		json_object_set_string_member(object, "device_display_name", self->device_display_name);
	if (self->profile_tag != NULL)
		json_object_set_string_member(object, "profile_tag", self->profile_tag);
	json_object_set_string_member(object, "lang", self->lang != NULL ? self->lang : "en");
	data = json_object_new();
	if (self->url != NULL)
		json_object_set_string_member(data, "url", self->url);
	if (self->format != NULL)
		json_object_set_string_member(data, "format", self->format);
	json_object_set_object_member(object, "data", data);
	return object;
}

/**
 * matrix_pusher_get_pushkey:
 * @self: a #MatrixPusher
 *
 * Returns: the push key
 */
const gchar *
matrix_pusher_get_pushkey(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->pushkey;
}

/**
 * matrix_pusher_get_kind:
 * @self: a #MatrixPusher
 *
 * Returns: `http` (or `email` for pushers listed by the server)
 */
const gchar *
matrix_pusher_get_kind(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->kind;
}

/**
 * matrix_pusher_get_app_id:
 * @self: a #MatrixPusher
 *
 * Returns: the application id
 */
const gchar *
matrix_pusher_get_app_id(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->app_id;
}

/**
 * matrix_pusher_get_app_display_name:
 * @self: a #MatrixPusher
 *
 * Returns: (nullable): the application's name
 */
const gchar *
matrix_pusher_get_app_display_name(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->app_display_name;
}

/**
 * matrix_pusher_get_device_display_name:
 * @self: a #MatrixPusher
 *
 * Returns: (nullable): the device's name
 */
const gchar *
matrix_pusher_get_device_display_name(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->device_display_name;
}

/**
 * matrix_pusher_get_profile_tag:
 * @self: a #MatrixPusher
 *
 * Returns: (nullable): the profile tag, or %NULL
 */
const gchar *
matrix_pusher_get_profile_tag(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->profile_tag;
}

/**
 * matrix_pusher_set_profile_tag:
 * @self: a #MatrixPusher
 * @profile_tag: (nullable): the profile tag (at most 1024 bytes)
 *
 * Sets the profile tag sent with matrix_client_set_pusher_async().
 */
void
matrix_pusher_set_profile_tag(
	MatrixPusher *self,
	const gchar  *profile_tag
){
	g_return_if_fail(MATRIX_IS_PUSHER(self));
	g_free(self->profile_tag);
	self->profile_tag = valid_text(profile_tag, MAX_TEXT_LEN) ? g_strdup(profile_tag) : NULL;
}

/**
 * matrix_pusher_get_lang:
 * @self: a #MatrixPusher
 *
 * Returns: (nullable): the language
 */
const gchar *
matrix_pusher_get_lang(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->lang;
}

/**
 * matrix_pusher_get_url:
 * @self: a #MatrixPusher
 *
 * Returns: (nullable): the push gateway URL (`data.url`)
 */
const gchar *
matrix_pusher_get_url(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->url;
}

/**
 * matrix_pusher_get_format:
 * @self: a #MatrixPusher
 *
 * Returns: (nullable): `event_id_only`, or %NULL for full events
 */
const gchar *
matrix_pusher_get_format(
	MatrixPusher *self
){
	g_return_val_if_fail(MATRIX_IS_PUSHER(self), NULL);
	return self->format;
}

/* ── MatrixNotification ──────────────────────────────────────────────── */

struct _MatrixNotification
{
	GObject      parent_instance;

	MatrixEvent *event;
	gchar       *room_id;
	gboolean     read;
	gint64       ts;
	gchar       *profile_tag;
	gboolean     highlight;
	gchar       *sound;
};

G_DEFINE_FINAL_TYPE(MatrixNotification, matrix_notification, G_TYPE_OBJECT)

static void
matrix_notification_finalize(
	GObject *object
){
	MatrixNotification *self;

	self = MATRIX_NOTIFICATION(object);
	g_clear_object(&self->event);
	g_free(self->room_id);
	g_free(self->profile_tag);
	g_free(self->sound);
	G_OBJECT_CLASS(matrix_notification_parent_class)->finalize(object);
}

static void
matrix_notification_class_init(
	MatrixNotificationClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_notification_finalize;
}

static void
matrix_notification_init(
	MatrixNotification *self
){
}

/* Parses one entry of GET /notifications; NULL when malformed. */
static MatrixNotification *
notification_parse(
	JsonObject *object
){
	g_autoptr(MatrixNotification) self = NULL;
	g_autoptr(GError) error = NULL;
	JsonNode *event_node;
	JsonArray *actions;
	const gchar *room_id;
	guint i;

	room_id = matrix_json_object_get_string(object, "room_id");
	event_node = json_object_get_member(object, "event");
	if (!matrix_id_is_valid_room_id(room_id) || event_node == NULL || !JSON_NODE_HOLDS_OBJECT(event_node))
		return NULL;
	self = g_object_new(MATRIX_TYPE_NOTIFICATION, NULL);
	self->event = matrix_event_new_from_json(event_node, room_id, &error);
	if (self->event == NULL)
		return NULL;
	self->room_id = g_strdup(room_id);
	self->read = matrix_json_get_bool(object, "read", FALSE);
	if (!matrix_json_object_get_int(object, "ts", &self->ts) || self->ts < 0)
		self->ts = 0;
	self->profile_tag = dup_member(object, "profile_tag", MAX_TEXT_LEN);
	actions = matrix_json_get_array(object, "actions");
	for (i = 0; actions != NULL && i < json_array_get_length(actions) && i < 64; i++)
	{
		JsonNode *element;
		JsonObject *tweak;
		const gchar *name;

		element = json_array_get_element(actions, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		tweak = json_node_get_object(element);
		name = matrix_json_object_get_string(tweak, "set_tweak");
		if (g_strcmp0(name, "highlight") == 0)
			self->highlight = json_object_get_member(tweak, "value") == NULL ||
			                  matrix_json_get_bool(tweak, "value", FALSE);
		else if (g_strcmp0(name, "sound") == 0 && self->sound == NULL)
			self->sound = dup_member(tweak, "value", 255);
	}
	return g_steal_pointer(&self);
}

/**
 * matrix_notification_get_event:
 * @self: a #MatrixNotification
 *
 * Returns: (transfer none): the event that notified
 */
MatrixEvent *
matrix_notification_get_event(
	MatrixNotification *self
){
	g_return_val_if_fail(MATRIX_IS_NOTIFICATION(self), NULL);
	return self->event;
}

/**
 * matrix_notification_get_room_id:
 * @self: a #MatrixNotification
 *
 * Returns: the room the event is in
 */
const gchar *
matrix_notification_get_room_id(
	MatrixNotification *self
){
	g_return_val_if_fail(MATRIX_IS_NOTIFICATION(self), NULL);
	return self->room_id;
}

/**
 * matrix_notification_is_read:
 * @self: a #MatrixNotification
 *
 * Returns: whether a read receipt covers the event
 */
gboolean
matrix_notification_is_read(
	MatrixNotification *self
){
	g_return_val_if_fail(MATRIX_IS_NOTIFICATION(self), FALSE);
	return self->read;
}

/**
 * matrix_notification_get_ts:
 * @self: a #MatrixNotification
 *
 * Returns: when the notification was generated (ms since the epoch)
 */
gint64
matrix_notification_get_ts(
	MatrixNotification *self
){
	g_return_val_if_fail(MATRIX_IS_NOTIFICATION(self), 0);
	return self->ts;
}

/**
 * matrix_notification_get_profile_tag:
 * @self: a #MatrixNotification
 *
 * Returns: (nullable): the profile tag of the rule that matched
 */
const gchar *
matrix_notification_get_profile_tag(
	MatrixNotification *self
){
	g_return_val_if_fail(MATRIX_IS_NOTIFICATION(self), NULL);
	return self->profile_tag;
}

/**
 * matrix_notification_get_highlight:
 * @self: a #MatrixNotification
 *
 * Returns: whether the server's actions highlight the event
 */
gboolean
matrix_notification_get_highlight(
	MatrixNotification *self
){
	g_return_val_if_fail(MATRIX_IS_NOTIFICATION(self), FALSE);
	return self->highlight;
}

/**
 * matrix_notification_get_sound:
 * @self: a #MatrixNotification
 *
 * Returns: (nullable): the sound tweak, or %NULL
 */
const gchar *
matrix_notification_get_sound(
	MatrixNotification *self
){
	g_return_val_if_fail(MATRIX_IS_NOTIFICATION(self), NULL);
	return self->sound;
}

/* ── Client API ──────────────────────────────────────────────────────── */

/**
 * matrix_client_get_pushers_async:
 * @self: a #MatrixClient
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Lists the account's pushers with `GET /pushers`.
 */
void
matrix_client_get_pushers_async(
	MatrixClient       *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!matrix_client_check_logged_in_internal(self, matrix_client_get_pushers_async, callback, user_data))
		return;
	matrix_client_request_internal(self, matrix_client_get_pushers_async, "GET", "/_matrix/client/v3/pushers",
	                               NULL, NULL, cancellable, callback, user_data);
}

/**
 * matrix_client_get_pushers_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Malformed entries are skipped.
 *
 * Returns: (transfer full) (nullable): a #GListModel of #MatrixPusher
 */
GListModel *
matrix_client_get_pushers_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	GListStore *store;
	JsonArray *pushers;
	guint i;

	root = matrix_client_finish_node_internal(self, result, error);
	if (root == NULL)
		return NULL;
	store = g_list_store_new(MATRIX_TYPE_PUSHER);
	pushers = matrix_json_get_array(json_node_get_object(root), "pushers");
	for (i = 0; pushers != NULL && i < json_array_get_length(pushers) && i < MAX_PUSHERS; i++)
	{
		g_autoptr(MatrixPusher) pusher = NULL;
		JsonNode *element;

		element = json_array_get_element(pushers, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		pusher = matrix_pusher_new_from_json(json_node_get_object(element), NULL);
		if (pusher != NULL)
			g_list_store_append(store, pusher);
	}
	return G_LIST_MODEL(store);
}

/**
 * matrix_client_set_pusher_async:
 * @self: a #MatrixClient
 * @pusher: the pusher (from matrix_pusher_new_http())
 * @append: %FALSE to replace pushers with the same pushkey for other
 *   users (the usual), %TRUE to keep them
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Creates or updates a pusher with `POST /pushers/set`.
 */
void
matrix_client_set_pusher_async(
	MatrixClient       *self,
	MatrixPusher       *pusher,
	gboolean            append,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(MATRIX_IS_PUSHER(pusher));
	if (g_strcmp0(pusher->kind, "http") == 0 && !valid_gateway_url(pusher->url))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_set_pusher_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid push gateway URL");
		return;
	}
	if (!matrix_client_check_logged_in_internal(self, matrix_client_set_pusher_async, callback, user_data))
		return;
	body = matrix_pusher_to_json(pusher);
	json_object_set_boolean_member(body, "append", append);
	matrix_client_request_internal(self, matrix_client_set_pusher_async, "POST", "/_matrix/client/v3/pushers/set",
	                               NULL, body, cancellable, callback, user_data);
}

/**
 * matrix_client_set_pusher_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_set_pusher_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/**
 * matrix_client_remove_pusher_async:
 * @self: a #MatrixClient
 * @app_id: the pusher's application id
 * @pushkey: the pusher's push key
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Deletes a pusher (`POST /pushers/set` with `kind: null`).
 */
void
matrix_client_remove_pusher_async(
	MatrixClient       *self,
	const gchar        *app_id,
	const gchar        *pushkey,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(app_id != NULL);
	g_return_if_fail(pushkey != NULL);
	if (!valid_text(app_id, MAX_APP_ID_LEN) || !valid_text(pushkey, MAX_PUSHKEY_LEN))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_remove_pusher_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid pusher");
		return;
	}
	if (!matrix_client_check_logged_in_internal(self, matrix_client_remove_pusher_async, callback, user_data))
		return;
	body = json_object_new();
	json_object_set_string_member(body, "app_id", app_id);
	json_object_set_string_member(body, "pushkey", pushkey);
	json_object_set_null_member(body, "kind");
	matrix_client_request_internal(self, matrix_client_remove_pusher_async, "POST",
	                               "/_matrix/client/v3/pushers/set", NULL, body, cancellable, callback, user_data);
}

/**
 * matrix_client_remove_pusher_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_client_remove_pusher_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	return matrix_client_finish_boolean_internal(self, result, error);
}

/**
 * matrix_client_get_notifications_async:
 * @self: a #MatrixClient
 * @from: (nullable): `next_token` of the previous page
 * @limit: the page size (0 for the server default)
 * @only_highlight: list only highlights (`only=highlight`)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Lists past notifications with `GET /notifications`.  Encrypted events
 * arrive encrypted; the server's actions for them are its guess.
 */
void
matrix_client_get_notifications_async(
	MatrixClient       *self,
	const gchar        *from,
	guint               limit,
	gboolean            only_highlight,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GHashTable) query = NULL;
	g_autofree gchar *limit_str = NULL;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	if (!matrix_client_check_logged_in_internal(self, matrix_client_get_notifications_async, callback, user_data))
		return;
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (from != NULL)
		g_hash_table_insert(query, (gpointer)"from", (gpointer)from);
	if (limit > 0)
	{
		limit_str = g_strdup_printf("%u", limit);
		g_hash_table_insert(query, (gpointer)"limit", limit_str);
	}
	if (only_highlight)
		g_hash_table_insert(query, (gpointer)"only", (gpointer)"highlight");
	matrix_client_request_internal(self, matrix_client_get_notifications_async, "GET",
	                               "/_matrix/client/v3/notifications", query, NULL, cancellable, callback, user_data);
}

/**
 * matrix_client_get_notifications_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @next_token: (out) (optional) (nullable) (transfer full): the token of
 *   the next page, or %NULL at the end
 * @error: return location for a #GError
 *
 * Malformed entries are skipped.
 *
 * Returns: (transfer full) (nullable): a #GListModel of
 *   #MatrixNotification
 */
GListModel *
matrix_client_get_notifications_finish(
	MatrixClient *self,
	GAsyncResult *result,
	gchar       **next_token,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	GListStore *store;
	JsonArray *list;
	const gchar *token;
	guint i;

	if (next_token != NULL)
		*next_token = NULL;
	root = matrix_client_finish_node_internal(self, result, error);
	if (root == NULL)
		return NULL;
	store = g_list_store_new(MATRIX_TYPE_NOTIFICATION);
	list = matrix_json_get_array(json_node_get_object(root), "notifications");
	for (i = 0; list != NULL && i < json_array_get_length(list) && i < MAX_NOTIFICATIONS; i++)
	{
		g_autoptr(MatrixNotification) notification = NULL;
		JsonNode *element;

		element = json_array_get_element(list, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		notification = notification_parse(json_node_get_object(element));
		if (notification != NULL)
			g_list_store_append(store, notification);
	}
	token = matrix_json_object_get_string(json_node_get_object(root), "next_token");
	if (next_token != NULL && valid_text(token, 4096) && *token != '\0')
		*next_token = g_strdup(token);
	return G_LIST_MODEL(store);
}
