/* matrix-room-settings.c - room previews, reporting, server ACLs, restricted joins, upgrades
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Previews (MSC3266, stable as /v1/room_summary in v1.15)
 *   What a client can show before joining a room it was invited to,
 *   knocks on, or found by alias.  The stable endpoint is tried first;
 *   on M_UNRECOGNIZED (or a plain 404 without errcode) the recommended
 *   unstable im.nheko.summary path is tried.  Every field is untrusted
 *   and bounded.
 *
 * Reporting rooms (MSC4151, v1.13): POST /rooms/{roomId}/report.
 *
 * Server ACLs (m.room.server_acl)
 *   Parsed into allow/deny glob lists and allow_ip_literals;
 *   matrix_room_is_server_allowed() applies the spec's order (IP
 *   literals, deny, allow, default deny) to a server name's host.
 *   Setting an ACL that would deny the user's own server is refused
 *   locally: it would cut the user's server off the room (stricter than
 *   spec, see docs/security/stricter-than-spec.org).
 *
 * Restricted join rules (room v8+; knock_restricted v10+)
 *   The allow list of m.room.join_rules (type m.room_membership) is read
 *   and written; room versions known not to support the rule are refused
 *   before sending.
 *
 * Upgrades
 *   The predecessor comes from m.room.create (content.predecessor), the
 *   successor from m.room.tombstone.  A link is followed only when both
 *   ends agree (the successor names this room as its predecessor, the
 *   predecessor's tombstone names this room), so a room cannot claim to
 *   replace, or to be replaced by, an unrelated room (stricter than spec).
 */

#include "matrix-glib.h"
#include "client/matrix-client-private.h"
#include "rooms/matrix-room-private.h"
#include "http/matrix-http-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_TEXT_LEN  (4096)
#define MAX_ALLOW     (100)

/* ── MatrixRoomPreview ───────────────────────────────────────────────── */

struct _MatrixRoomPreview
{
	GObject          parent_instance;

	gchar           *room_id;
	gchar           *name;
	gchar           *topic;
	gchar           *avatar_url;
	gchar           *canonical_alias;
	guint            num_joined_members;
	MatrixJoinRule   join_rule;
	gchar           *room_type;
	gchar           *room_version;
	gboolean         encrypted;
	gboolean         world_readable;
	gboolean         guest_can_join;
	MatrixMembership membership;
};

G_DEFINE_FINAL_TYPE(MatrixRoomPreview, matrix_room_preview, G_TYPE_OBJECT)

static void
matrix_room_preview_finalize(
	GObject *object
){
	MatrixRoomPreview *self;

	self = MATRIX_ROOM_PREVIEW(object);
	g_free(self->room_id);
	g_free(self->name);
	g_free(self->topic);
	g_free(self->avatar_url);
	g_free(self->canonical_alias);
	g_free(self->room_type);
	g_free(self->room_version);
	G_OBJECT_CLASS(matrix_room_preview_parent_class)->finalize(object);
}

static void
matrix_room_preview_class_init(
	MatrixRoomPreviewClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_room_preview_finalize;
}

static void
matrix_room_preview_init(
	MatrixRoomPreview *self
){
}

/* A bounded, sanitized string member, or NULL. */
static gchar *
dup_text(
	JsonObject  *object,
	const gchar *member,
	gsize        max
){
	const gchar *value;

	value = matrix_json_object_get_string(object, member);
	if (value == NULL || strlen(value) > max)
		return NULL;
	return matrix_sanitize_server_text(value);
}

static MatrixJoinRule
parse_join_rule(
	const gchar *rule
){
	if (g_strcmp0(rule, "public") == 0)
		return MATRIX_JOIN_RULE_PUBLIC;
	if (g_strcmp0(rule, "invite") == 0)
		return MATRIX_JOIN_RULE_INVITE;
	if (g_strcmp0(rule, "knock") == 0)
		return MATRIX_JOIN_RULE_KNOCK;
	if (g_strcmp0(rule, "restricted") == 0)
		return MATRIX_JOIN_RULE_RESTRICTED;
	if (g_strcmp0(rule, "knock_restricted") == 0)
		return MATRIX_JOIN_RULE_KNOCK_RESTRICTED;
	if (g_strcmp0(rule, "private") == 0)
		return MATRIX_JOIN_RULE_PRIVATE;
	return MATRIX_JOIN_RULE_UNKNOWN;
}

/* Builds a preview from a summary response; NULL without a room id. */
static MatrixRoomPreview *
preview_parse(
	JsonObject *object
){
	g_autoptr(MatrixRoomPreview) self = NULL;
	const gchar *room_id;
	const gchar *avatar;
	const gchar *alias;
	const gchar *encryption;
	gint64 n;

	room_id = matrix_json_object_get_string(object, "room_id");
	if (!matrix_id_is_valid_room_id(room_id))
		return NULL;
	self = g_object_new(MATRIX_TYPE_ROOM_PREVIEW, NULL);
	self->room_id = g_strdup(room_id);
	self->name = dup_text(object, "name", 255 * 4);
	self->topic = dup_text(object, "topic", MAX_TEXT_LEN);
	avatar = matrix_json_object_get_string(object, "avatar_url");
	self->avatar_url = matrix_mxc_uri_is_valid(avatar) ? g_strdup(avatar) : NULL;
	alias = matrix_json_object_get_string(object, "canonical_alias");
	self->canonical_alias = matrix_id_is_valid_room_alias(alias) ? g_strdup(alias) : NULL;
	if (matrix_json_object_get_int(object, "num_joined_members", &n) && n >= 0)
		self->num_joined_members = (guint)MIN(n, (gint64)G_MAXUINT);
	self->join_rule = parse_join_rule(matrix_json_object_get_string(object, "join_rule"));
	self->room_type = dup_text(object, "room_type", 255);
	self->room_version = dup_text(object, "room_version", 64);
	if (self->room_version == NULL)
		self->room_version = dup_text(object, "im.nheko.summary.room_version", 64);
	encryption = matrix_json_object_get_string(object, "encryption");
	if (encryption == NULL)
		encryption = matrix_json_object_get_string(object, "im.nheko.summary.encryption");
	self->encrypted = encryption != NULL && *encryption != '\0';
	self->world_readable = matrix_json_get_bool(object, "world_readable", FALSE);
	self->guest_can_join = matrix_json_get_bool(object, "guest_can_join", FALSE);
	self->membership = matrix_membership_from_string(matrix_json_object_get_string(object, "membership"));
	return g_steal_pointer(&self);
}

/**
 * matrix_room_preview_get_room_id:
 * @self: a #MatrixRoomPreview
 *
 * Returns: the room id
 */
const gchar *
matrix_room_preview_get_room_id(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), NULL);
	return self->room_id;
}

/**
 * matrix_room_preview_get_name:
 * @self: a #MatrixRoomPreview
 *
 * Returns: (nullable): the room name (sanitized)
 */
const gchar *
matrix_room_preview_get_name(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), NULL);
	return self->name;
}

/**
 * matrix_room_preview_get_topic:
 * @self: a #MatrixRoomPreview
 *
 * Returns: (nullable): the topic (sanitized)
 */
const gchar *
matrix_room_preview_get_topic(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), NULL);
	return self->topic;
}

/**
 * matrix_room_preview_get_avatar_url:
 * @self: a #MatrixRoomPreview
 *
 * Returns: (nullable): the avatar's `mxc://` URI
 */
const gchar *
matrix_room_preview_get_avatar_url(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), NULL);
	return self->avatar_url;
}

/**
 * matrix_room_preview_get_canonical_alias:
 * @self: a #MatrixRoomPreview
 *
 * Returns: (nullable): the canonical alias
 */
const gchar *
matrix_room_preview_get_canonical_alias(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), NULL);
	return self->canonical_alias;
}

/**
 * matrix_room_preview_get_num_joined_members:
 * @self: a #MatrixRoomPreview
 *
 * Returns: the number of joined members
 */
guint
matrix_room_preview_get_num_joined_members(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), 0);
	return self->num_joined_members;
}

/**
 * matrix_room_preview_get_join_rule:
 * @self: a #MatrixRoomPreview
 *
 * Returns: the join rule (decides between join and knock)
 */
MatrixJoinRule
matrix_room_preview_get_join_rule(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), MATRIX_JOIN_RULE_UNKNOWN);
	return self->join_rule;
}

/**
 * matrix_room_preview_get_room_type:
 * @self: a #MatrixRoomPreview
 *
 * Returns: (nullable): the room type (`m.space`), or %NULL
 */
const gchar *
matrix_room_preview_get_room_type(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), NULL);
	return self->room_type;
}

/**
 * matrix_room_preview_get_room_version:
 * @self: a #MatrixRoomPreview
 *
 * Returns: (nullable): the room version
 */
const gchar *
matrix_room_preview_get_room_version(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), NULL);
	return self->room_version;
}

/**
 * matrix_room_preview_is_encrypted:
 * @self: a #MatrixRoomPreview
 *
 * Returns: whether the room is encrypted
 */
gboolean
matrix_room_preview_is_encrypted(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), FALSE);
	return self->encrypted;
}

/**
 * matrix_room_preview_is_world_readable:
 * @self: a #MatrixRoomPreview
 *
 * Returns: whether history is readable without joining
 */
gboolean
matrix_room_preview_is_world_readable(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), FALSE);
	return self->world_readable;
}

/**
 * matrix_room_preview_get_guest_can_join:
 * @self: a #MatrixRoomPreview
 *
 * Returns: whether guests may join
 */
gboolean
matrix_room_preview_get_guest_can_join(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), FALSE);
	return self->guest_can_join;
}

/**
 * matrix_room_preview_get_membership:
 * @self: a #MatrixRoomPreview
 *
 * Returns: the user's membership, when the server said
 */
MatrixMembership
matrix_room_preview_get_membership(
	MatrixRoomPreview *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM_PREVIEW(self), MATRIX_MEMBERSHIP_NONE);
	return self->membership;
}

/* ── Summary request ─────────────────────────────────────────────────── */

typedef struct
{
	gchar  *target;
	gchar **via;
	gboolean unstable;
} SummaryData;

static void
summary_data_free(
	gpointer data
){
	SummaryData *summary;

	summary = data;
	g_free(summary->target);
	g_strfreev(summary->via);
	g_free(summary);
}

/* {homeserver}{prefix}{escaped target}{suffix}?via=a&via=b */
static gchar *
summary_url(
	MatrixClient *client,
	SummaryData  *data,
	GError      **error
){
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *base = NULL;
	GString *url;
	guint i;

	escaped = matrix_http_escape_path_segment(data->target);
	path = data->unstable ? g_strconcat("/_matrix/client/unstable/im.nheko.summary/summary/", escaped, NULL)
	                      : g_strconcat("/_matrix/client/v1/room_summary/", escaped, NULL);
	base = matrix_http_build_url(matrix_client_get_http(client), path, NULL, error);
	if (base == NULL)
		return NULL;
	url = g_string_new(base);
	for (i = 0; data->via != NULL && data->via[i] != NULL; i++)
	{
		g_string_append(url, i == 0 ? "?via=" : "&via=");
		g_string_append_uri_escaped(url, data->via[i], NULL, FALSE);
	}
	return g_string_free(url, FALSE);
}

static void send_summary(GTask *task);

static void
on_summary(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	SummaryData *data;
	JsonNode *root;
	GError *error;
	guint status;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;
	status = 0;
	root = matrix_http_request_url_finish(MATRIX_HTTP(source), result, &status, &error);
	if (root == NULL && !data->unstable &&
	    (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNRECOGNIZED) || status == 404 ||
	     status == 405))
	{
		/* Older servers: the unstable MSC3266 path. */
		g_clear_error(&error);
		data->unstable = TRUE;
		send_summary(task);
		return;
	}
	if (root == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
	g_object_unref(task);
}

static void
send_summary(
	GTask *task
){
	g_autofree gchar *url = NULL;
	MatrixClient *client;
	GError *error;

	client = g_task_get_source_object(task);
	error = NULL;
	url = summary_url(client, g_task_get_task_data(task), &error);
	if (url == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	matrix_http_request_url_async(matrix_client_get_http(client), "GET", url, NULL, NULL, MATRIX_HTTP_FLAG_NONE,
	                              g_task_get_cancellable(task), on_summary, task);
}

/**
 * matrix_client_get_room_summary_async:
 * @self: a #MatrixClient
 * @room_id_or_alias: a room id or alias
 * @via: (nullable) (array zero-terminated=1): servers that know the room
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Previews a room before joining (invites, knocks, links) with
 * `GET /_matrix/client/v1/room_summary/{roomIdOrAlias}` (MSC3266),
 * falling back to the unstable endpoint on older servers.
 */
void
matrix_client_get_room_summary_async(
	MatrixClient        *self,
	const gchar         *room_id_or_alias,
	const gchar * const *via,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	SummaryData *data;
	GTask *task;
	guint i;

	g_return_if_fail(MATRIX_IS_CLIENT(self));
	g_return_if_fail(room_id_or_alias != NULL);
	if (!matrix_id_is_valid_room_id(room_id_or_alias) && !matrix_id_is_valid_room_alias(room_id_or_alias))
	{
		g_task_report_new_error(self, callback, user_data, matrix_client_get_room_summary_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Not a room id or alias");
		return;
	}
	for (i = 0; via != NULL && via[i] != NULL; i++)
	{
		if (!matrix_id_is_valid_server_name(via[i]) || i >= 50)
		{
			g_task_report_new_error(self, callback, user_data, matrix_client_get_room_summary_async, MATRIX_ERROR,
			                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid via server name");
			return;
		}
	}
	data = g_new0(SummaryData, 1);
	data->target = g_strdup(room_id_or_alias);
	data->via = g_strdupv((gchar **)via);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_client_get_room_summary_async);
	g_task_set_task_data(task, data, summary_data_free);
	send_summary(task);
}

/**
 * matrix_client_get_room_summary_finish:
 * @self: a #MatrixClient
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the preview
 *   (%MATRIX_ERROR_PROTOCOL when the response lacks a valid room id)
 */
MatrixRoomPreview *
matrix_client_get_room_summary_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	MatrixRoomPreview *preview;

	g_return_val_if_fail(MATRIX_IS_CLIENT(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	root = g_task_propagate_pointer(G_TASK(result), error);
	if (root == NULL)
		return NULL;
	preview = preview_parse(json_node_get_object(root));
	if (preview == NULL)
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Room summary has no valid room_id");
	return preview;
}

/* ── Room requests ───────────────────────────────────────────────────── */

static void
on_room_request(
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
	{
		json_node_unref(root);
		g_task_return_boolean(task, TRUE);
	}
}

static gboolean
room_finish_boolean(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
on_state_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autofree gchar *event_id = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	event_id = matrix_room_send_state_event_finish(MATRIX_ROOM(source), result, &error);
	if (event_id == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/**
 * matrix_room_report_async:
 * @self: a #MatrixRoom
 * @reason: why (shown to the server's administrators)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Reports the whole room to the homeserver's administrators
 * (`POST /rooms/{roomId}/report`, MSC4151, v1.13).  For single events
 * see matrix_room_report_event_async().
 */
void
matrix_room_report_async(
	MatrixRoom         *self,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *escaped = NULL;
	g_autofree gchar *path = NULL;
	MatrixClient *client;
	JsonObject *body;
	GTask *task;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(reason != NULL);
	client = matrix_room_get_client_internal(self);
	if (client == NULL || strlen(reason) > MAX_TEXT_LEN || !g_utf8_validate(reason, -1, NULL))
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_report_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid reason, or the room's client is gone");
		return;
	}
	escaped = matrix_http_escape_path_segment(matrix_room_get_room_id(self));
	path = g_strconcat("/_matrix/client/v3/rooms/", escaped, "/report", NULL);
	body = json_object_new();
	json_object_set_string_member(body, "reason", reason);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(node, body);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_room_report_async);
	matrix_http_request_async(matrix_client_get_http(client), "POST", path, NULL, node, MATRIX_HTTP_FLAG_NONE,
	                          cancellable, on_room_request, task);
}

/**
 * matrix_room_report_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_report_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return room_finish_boolean(self, result, error);
}

/* ── Server ACLs ─────────────────────────────────────────────────────── */

/* A glob entry: bounded printable ASCII without spaces. */
static gboolean
valid_acl_entry(
	const gchar *entry
){
	const gchar *p;

	if (entry == NULL || *entry == '\0' || strlen(entry) > 255)
		return FALSE;
	for (p = entry; *p != '\0'; p++)
		if ((guchar)*p <= 0x20 || (guchar)*p >= 0x7f)
			return FALSE;
	return TRUE;
}

static gchar **
acl_list(
	JsonObject  *content,
	const gchar *member
){
	return matrix_json_array_to_id_strv(matrix_json_get_array(content, member), valid_acl_entry,
	                                    MATRIX_SERVER_ACL_MAX_ENTRIES);
}

/**
 * matrix_room_get_server_acl:
 * @self: a #MatrixRoom
 * @allow: (out) (optional) (transfer full) (array zero-terminated=1):
 *   the allow globs
 * @deny: (out) (optional) (transfer full) (array zero-terminated=1):
 *   the deny globs
 * @allow_ip_literals: (out) (optional): whether IP-literal server names
 *   are allowed (default %TRUE)
 *
 * Reads `m.room.server_acl`.
 *
 * Returns: %TRUE when the room has an ACL
 */
gboolean
matrix_room_get_server_acl(
	MatrixRoom *self,
	gchar    ***allow,
	gchar    ***deny,
	gboolean   *allow_ip_literals
){
	MatrixEvent *event;
	JsonObject *content;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	event = matrix_room_get_state_event(self, "m.room.server_acl", "");
	content = event != NULL ? matrix_event_get_content(event) : NULL;
	if (allow != NULL)
		*allow = acl_list(content, "allow");
	if (deny != NULL)
		*deny = acl_list(content, "deny");
	if (allow_ip_literals != NULL)
		*allow_ip_literals = matrix_json_get_bool(content, "allow_ip_literals", TRUE);
	return content != NULL;
}

/* The host of a server name (port and IPv6 brackets dropped). */
static gchar *
server_host(
	const gchar *server_name,
	gboolean    *is_ip
){
	const gchar *colon;

	*is_ip = FALSE;
	if (server_name[0] == '[')
	{
		const gchar *end;

		end = strchr(server_name, ']');
		*is_ip = TRUE;
		return end != NULL ? g_strndup(server_name, (gsize)(end - server_name + 1)) : g_strdup(server_name);
	}
	colon = strrchr(server_name, ':');
	{
		gchar *host;

		host = colon != NULL ? g_strndup(server_name, (gsize)(colon - server_name)) : g_strdup(server_name);
		*is_ip = g_hostname_is_ip_address(host);
		return host;
	}
}

/* ACL decision for @server_name under these lists. */
static gboolean
acl_allows(
	gchar      **allow,
	gchar      **deny,
	gboolean     allow_ip_literals,
	const gchar *server_name
){
	g_autofree gchar *host = NULL;
	g_autofree gchar *lower = NULL;
	gboolean is_ip;
	guint i;

	host = server_host(server_name, &is_ip);
	lower = g_ascii_strdown(host, -1);
	if (is_ip && !allow_ip_literals)
		return FALSE;
	for (i = 0; deny[i] != NULL; i++)
	{
		g_autofree gchar *pattern = NULL;

		pattern = g_ascii_strdown(deny[i], -1);
		if (g_pattern_match_simple(pattern, lower))
			return FALSE;
	}
	for (i = 0; allow[i] != NULL; i++)
	{
		g_autofree gchar *pattern = NULL;

		pattern = g_ascii_strdown(allow[i], -1);
		if (g_pattern_match_simple(pattern, lower))
			return TRUE;
	}
	return FALSE;
}

/**
 * matrix_room_is_server_allowed:
 * @self: a #MatrixRoom
 * @server_name: a server name (port ignored)
 *
 * Applies the room's ACL: IP literals (if disallowed), then `deny`,
 * then `allow`; anything unmatched is denied.  Without an ACL every
 * server is allowed.
 *
 * Returns: whether @server_name may participate
 */
gboolean
matrix_room_is_server_allowed(
	MatrixRoom  *self,
	const gchar *server_name
){
	g_auto(GStrv) allow = NULL;
	g_auto(GStrv) deny = NULL;
	gboolean ip;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(server_name != NULL, FALSE);
	if (!matrix_id_is_valid_server_name(server_name))
		return FALSE;
	if (!matrix_room_get_server_acl(self, &allow, &deny, &ip))
		return TRUE;
	return acl_allows(allow, deny, ip, server_name);
}

static gboolean
check_entries(
	const gchar * const *list
){
	guint i;

	for (i = 0; list != NULL && list[i] != NULL; i++)
		if (!valid_acl_entry(list[i]) || i >= MATRIX_SERVER_ACL_MAX_ENTRIES)
			return FALSE;
	return TRUE;
}

static JsonArray *
strv_array(
	const gchar * const *list
){
	JsonArray *array;
	guint i;

	array = json_array_new();
	for (i = 0; list != NULL && list[i] != NULL; i++)
		json_array_add_string_element(array, list[i]);
	return array;
}

/**
 * matrix_room_set_server_acl_async:
 * @self: a #MatrixRoom
 * @allow: (nullable) (array zero-terminated=1): allowed server globs
 *   (%NULL: none, which denies everyone not listed)
 * @deny: (nullable) (array zero-terminated=1): denied server globs
 * @allow_ip_literals: allow IP-literal server names
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets `m.room.server_acl`.  An ACL that would deny the user's own
 * homeserver is refused with %MATRIX_ERROR_INVALID_ARGUMENT before
 * anything is sent.
 */
void
matrix_room_set_server_acl_async(
	MatrixRoom          *self,
	const gchar * const *allow,
	const gchar * const *deny,
	gboolean             allow_ip_literals,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(JsonObject) content = NULL;
	g_auto(GStrv) allow_copy = NULL;
	g_auto(GStrv) deny_copy = NULL;
	const gchar *user_id;
	const gchar *own_server;
	GTask *task;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	if (!check_entries(allow) || !check_entries(deny))
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_set_server_acl_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid server ACL entry");
		return;
	}
	user_id = matrix_room_get_own_user_id_internal(self);
	own_server = user_id != NULL ? strchr(user_id, ':') : NULL;
	allow_copy = allow != NULL ? g_strdupv((gchar **)allow) : g_new0(gchar *, 1);
	deny_copy = deny != NULL ? g_strdupv((gchar **)deny) : g_new0(gchar *, 1);
	if (own_server == NULL || !acl_allows(allow_copy, deny_copy, allow_ip_literals, own_server + 1))
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_set_server_acl_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "The ACL would deny your own homeserver");
		return;
	}
	content = json_object_new();
	json_object_set_array_member(content, "allow", strv_array(allow));
	json_object_set_array_member(content, "deny", strv_array(deny));
	json_object_set_boolean_member(content, "allow_ip_literals", allow_ip_literals);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_room_set_server_acl_async);
	matrix_room_send_state_event_async(self, "m.room.server_acl", "", content, cancellable, on_state_sent, task);
}

/**
 * matrix_room_set_server_acl_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_server_acl_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return room_finish_boolean(self, result, error);
}

/* ── Restricted join rules ───────────────────────────────────────────── */

/**
 * matrix_room_get_join_rule_allow_rooms:
 * @self: a #MatrixRoom
 *
 * The rooms whose members may join a `restricted` or `knock_restricted`
 * room (the `m.room_membership` entries of its `allow` list).
 *
 * Returns: (transfer full) (array zero-terminated=1): room ids (empty
 *   for other join rules)
 */
gchar **
matrix_room_get_join_rule_allow_rooms(
	MatrixRoom *self
){
	MatrixEvent *event;
	JsonArray *allow;
	GPtrArray *out;
	guint i;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	out = g_ptr_array_new();
	event = matrix_room_get_state_event(self, "m.room.join_rules", "");
	allow = event != NULL ? matrix_json_get_array(matrix_event_get_content(event), "allow") : NULL;
	for (i = 0; allow != NULL && i < json_array_get_length(allow) && out->len < MAX_ALLOW; i++)
	{
		JsonNode *element;
		JsonObject *entry;
		const gchar *room_id;

		element = json_array_get_element(allow, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		entry = json_node_get_object(element);
		room_id = matrix_json_object_get_string(entry, "room_id");
		if (g_strcmp0(matrix_json_object_get_string(entry, "type"), "m.room_membership") == 0 &&
		    matrix_id_is_valid_room_id(room_id))
			g_ptr_array_add(out, g_strdup(room_id));
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/* The numeric room version, or -1 for an unknown/non-numeric one. */
static gint
numeric_version(
	MatrixRoom *self
){
	const gchar *version;
	gchar *end;
	guint64 n;

	version = matrix_room_get_room_version(self);
	if (version == NULL || !g_ascii_isdigit(*version))
		return -1;
	n = g_ascii_strtoull(version, &end, 10);
	return *end == '\0' && n < 1000 ? (gint)n : -1;
}

/**
 * matrix_room_set_restricted_join_rule_async:
 * @self: a #MatrixRoom
 * @allow_rooms: (array zero-terminated=1): rooms (e.g. the parent
 *   spaces) whose members may join (1-100)
 * @allow_knock: also let anyone else knock (`knock_restricted`, room
 *   v10+) instead of `restricted` (room v8+)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets a restricted join rule.  Room versions known not to support it
 * are refused with %MATRIX_ERROR_NOT_SUPPORTED before sending.
 */
void
matrix_room_set_restricted_join_rule_async(
	MatrixRoom          *self,
	const gchar * const *allow_rooms,
	gboolean             allow_knock,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(JsonObject) content = NULL;
	JsonArray *allow;
	GTask *task;
	gint version;
	guint i;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(allow_rooms != NULL);
	for (i = 0; allow_rooms[i] != NULL; i++)
		if (!matrix_id_is_valid_room_id(allow_rooms[i]) || i >= MAX_ALLOW)
			break;
	if (i == 0 || allow_rooms[i] != NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_set_restricted_join_rule_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid allow room list");
		return;
	}
	version = numeric_version(self);
	if (version >= 0 && version < (allow_knock ? 10 : 8))
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_set_restricted_join_rule_async, MATRIX_ERROR,
		                        MATRIX_ERROR_NOT_SUPPORTED, "The room version does not support this join rule");
		return;
	}
	content = json_object_new();
	json_object_set_string_member(content, "join_rule", allow_knock ? "knock_restricted" : "restricted");
	allow = json_array_new();
	for (i = 0; allow_rooms[i] != NULL; i++)
	{
		JsonObject *entry;

		entry = json_object_new();
		json_object_set_string_member(entry, "type", "m.room_membership");
		json_object_set_string_member(entry, "room_id", allow_rooms[i]);
		json_array_add_object_element(allow, entry);
	}
	json_object_set_array_member(content, "allow", allow);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_room_set_restricted_join_rule_async);
	matrix_room_send_state_event_async(self, "m.room.join_rules", "", content, cancellable, on_state_sent, task);
}

/**
 * matrix_room_set_restricted_join_rule_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_restricted_join_rule_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return room_finish_boolean(self, result, error);
}

/* ── Upgrades ────────────────────────────────────────────────────────── */

/**
 * matrix_room_get_predecessor_id:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the room this one replaced
 *   (`m.room.create` `predecessor.room_id`), or %NULL
 */
const gchar *
matrix_room_get_predecessor_id(
	MatrixRoom *self
){
	MatrixEvent *create;
	const gchar *room_id;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	create = matrix_room_get_state_event(self, "m.room.create", "");
	if (create == NULL)
		return NULL;
	room_id = matrix_json_object_get_string(matrix_json_get_object(matrix_event_get_content(create), "predecessor"),
	                                        "room_id");
	return matrix_id_is_valid_room_id(room_id) &&
	       g_strcmp0(room_id, matrix_room_get_room_id(self)) != 0 ? room_id : NULL;
}

/**
 * matrix_room_get_predecessor_room:
 * @self: a #MatrixRoom
 *
 * The room this one upgraded, if the client knows it and its tombstone
 * points back here (a predecessor without that tombstone is not
 * trusted).
 *
 * Returns: (transfer none) (nullable): the predecessor, or %NULL
 */
MatrixRoom *
matrix_room_get_predecessor_room(
	MatrixRoom *self
){
	MatrixClient *client;
	MatrixRoom *predecessor;
	const gchar *id;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	id = matrix_room_get_predecessor_id(self);
	client = matrix_room_get_client_internal(self);
	predecessor = id != NULL && client != NULL ? matrix_client_get_room(client, id) : NULL;
	if (predecessor == NULL ||
	    g_strcmp0(matrix_room_get_tombstone_replacement(predecessor), matrix_room_get_room_id(self)) != 0)
		return NULL;
	return predecessor;
}

/**
 * matrix_room_get_successor_room:
 * @self: a #MatrixRoom
 *
 * The room that replaced this one (`m.room.tombstone`), if the client
 * knows it and it names this room as its predecessor.
 *
 * Returns: (transfer none) (nullable): the successor, or %NULL
 */
MatrixRoom *
matrix_room_get_successor_room(
	MatrixRoom *self
){
	MatrixClient *client;
	MatrixRoom *successor;
	const gchar *id;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	id = matrix_room_get_tombstone_replacement(self);
	client = matrix_room_get_client_internal(self);
	successor = id != NULL && client != NULL ? matrix_client_get_room(client, id) : NULL;
	if (successor == NULL || g_strcmp0(matrix_room_get_predecessor_id(successor), matrix_room_get_room_id(self)) != 0)
		return NULL;
	return successor;
}
