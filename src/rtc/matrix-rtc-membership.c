/* matrix-rtc-membership.c - one device's membership of a MatrixRTC session
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Parses the two wire forms of a call membership (both untrusted):
 *
 *   legacy  org.matrix.msc3401.call.member state event, one per device,
 *           state key `_@user:server_DEVICE_m.call`; `{}` is a leave.
 *           The state key is not parsed (two spellings exist); the sender
 *           and the content's `device_id` are used.  joined_at is
 *           min(created_ts, origin_server_ts); dead at joined_at + expires.
 *   sticky  MSC4143 m.rtc.member sticky event (MSC4354): member.id,
 *           member.membership join/leave, slot_id, application.type,
 *           transports.published; alive for its sticky duration.  The
 *           Element Call 2025 shape (rtc_transports, member.device_id) is
 *           read too.
 *
 * The device of a sticky membership is only known when the event was
 * Megolm-encrypted (the session's sender device): the caller passes it as
 * @authenticated_device_id.  A cleartext sticky membership has no
 * attributable device, so media keys are never accepted for it.
 */

#include "rtc/matrix-rtc-membership.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

/* An expiry further out than this is clamped (refreshes keep long calls
 * alive; a hostile one cannot keep a member forever). */
#define MAX_EXPIRES_MS   (G_GINT64_CONSTANT(7) * 24 * 60 * 60 * 1000)
#define STICKY_MAX_MS    (G_GINT64_CONSTANT(3600000))

struct _MatrixRtcMembership
{
	GObject                  parent_instance;

	MatrixRtcMembershipKind  kind;
	gboolean                 joined;
	gchar                   *user_id;
	gchar                   *device_id;
	gboolean                 device_authenticated;
	gchar                   *member_id;
	gchar                   *slot_id;
	gchar                   *application;
	gchar                   *call_id;
	MatrixRtcCallIntent      intent;
	GPtrArray               *foci;
	gchar                   *focus_type;
	gchar                   *focus_selection;
	gint64                   joined_ts;
	gint64                   expires_ts;
	gchar                   *event_id;
	gchar                   *key;
	gchar                   *identity;
	gchar                   *hashed_identity;   /* a legacy membership's second name */
	MatrixRtcGameDetails    *game;              /* of a game session, if it says */
};

G_DEFINE_FINAL_TYPE(MatrixRtcMembership, matrix_rtc_membership, G_TYPE_OBJECT)

static void
matrix_rtc_membership_finalize(
	GObject *object
){
	MatrixRtcMembership *self;

	self = MATRIX_RTC_MEMBERSHIP(object);
	g_free(self->user_id);
	g_free(self->device_id);
	g_free(self->member_id);
	g_free(self->slot_id);
	g_free(self->application);
	g_free(self->call_id);
	g_ptr_array_unref(self->foci);
	g_free(self->focus_type);
	g_free(self->focus_selection);
	g_free(self->event_id);
	g_free(self->key);
	g_free(self->identity);
	g_free(self->hashed_identity);
	matrix_rtc_game_details_free(self->game);
	G_OBJECT_CLASS(matrix_rtc_membership_parent_class)->finalize(object);
}

static void
matrix_rtc_membership_class_init(
	MatrixRtcMembershipClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_rtc_membership_finalize;
}

static void
matrix_rtc_membership_init(
	MatrixRtcMembership *self
){
	self->foci = g_ptr_array_new_with_free_func(g_object_unref);
	self->intent = MATRIX_RTC_CALL_INTENT_VIDEO;
}

/* Collects up to MATRIX_RTC_MAX_TRANSPORTS valid transports. */
static void
add_transports(
	MatrixRtcMembership *self,
	JsonArray           *array
){
	guint i;

	for (i = 0; array != NULL && i < json_array_get_length(array) && self->foci->len < MATRIX_RTC_MAX_TRANSPORTS;
	     i++)
	{
		JsonNode *element;
		MatrixRtcTransport *transport;

		element = json_array_get_element(array, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		/* another member's transport: https/wss only, never loopback */
		transport = matrix_rtc_transport_new_from_room_json_internal(json_node_get_object(element), NULL);
		if (transport != NULL)
			g_ptr_array_add(self->foci, transport);
	}
}

static void
parse_intent(
	MatrixRtcMembership *self,
	JsonObject          *object
){
	const gchar *intent;

	intent = matrix_rtc_json_string(object, "m.call.intent");
	if (g_strcmp0(intent, "audio") == 0)
		self->intent = MATRIX_RTC_CALL_INTENT_AUDIO;
	else if (g_strcmp0(intent, "video") == 0)
		self->intent = MATRIX_RTC_CALL_INTENT_VIDEO;
}

/* A bounded identifier (or NULL). */
static gboolean
ok_id(
	const gchar *value
){
	return matrix_rtc_is_bounded_string(value, MATRIX_RTC_MAX_ID_LEN);
}

/* org.matrix.msc3401.call.member */
static gboolean
parse_legacy(
	MatrixRtcMembership *self,
	MatrixEvent         *event,
	JsonObject          *content,
	GError             **error
){
	const gchar *application;
	const gchar *device_id;
	const gchar *call_id;
	const gchar *membership_id;
	JsonObject *focus;
	gint64 created;
	gint64 expires;
	gint64 origin;
	guint i;

	self->kind = MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE;
	self->key = g_strdup(matrix_event_get_state_key(event));
	if (json_object_get_size(content) == 0)
	{
		/* `{}`: this device left. */
		self->joined = FALSE;
		return TRUE;
	}
	application = matrix_rtc_json_string(content, "application");
	device_id = matrix_rtc_json_string(content, "device_id");
	call_id = matrix_rtc_json_string(content, "call_id");
	if (!ok_id(application) || !ok_id(device_id) || (call_id != NULL && strlen(call_id) > MATRIX_RTC_MAX_ID_LEN))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "A call membership lacks a valid application or device_id");
		return FALSE;
	}
	self->application = g_strdup(application);
	self->device_id = g_strdup(device_id);
	/* The device id of a state membership is a claim by its (server-
	 * authenticated) sender, not a cryptographic attribution. */
	self->device_authenticated = FALSE;
	self->call_id = g_strdup(call_id != NULL ? call_id : "");
	self->slot_id = g_strconcat(application, "#", *self->call_id == '\0' ? "room" : self->call_id, NULL);
	membership_id = matrix_rtc_json_string(content, "membershipID");
	self->member_id = ok_id(membership_id) ? g_strdup(membership_id)
	                                       : g_strconcat(self->user_id, ":", device_id, NULL);
	add_transports(self, matrix_rtc_json_array(content, "foci_preferred"));
	focus = matrix_rtc_json_object(content, "focus_active");
	if (ok_id(matrix_rtc_json_string(focus, "type")))
		self->focus_type = g_strdup(matrix_rtc_json_string(focus, "type"));
	if (ok_id(matrix_rtc_json_string(focus, "focus_selection")))
		self->focus_selection = g_strdup(matrix_rtc_json_string(focus, "focus_selection"));
	parse_intent(self, content);

	/* joined_at = min(created_ts, origin_server_ts); a future or missing
	 * created_ts does not move it. */
	origin = matrix_event_get_origin_server_ts(event);
	self->joined_ts = origin;
	if (matrix_rtc_json_int(content, "created_ts", &created) && created > 0 && created < origin)
		self->joined_ts = created;
	if (!matrix_rtc_json_int(content, "expires", &expires) || expires <= 0)
		expires = MATRIX_RTC_DEFAULT_EXPIRES_MS;
	expires = MIN(expires, MAX_EXPIRES_MS);
	self->expires_ts = self->joined_ts + expires;
	self->joined = TRUE;
	if (strcmp(application, MATRIX_RTC_APPLICATION_GAME) == 0)
	{
		/* its token came from /get_token, which has one name for a member */
		self->game = matrix_rtc_game_details_parse(content);
		self->identity = matrix_rtc_hash_member_identity_internal(self->user_id, device_id, self->member_id);
		return TRUE;
	}
	self->identity = g_strconcat(self->user_id, ":", device_id, NULL);
	/*
	 * The event does not say where its device got the SFU token.  Element
	 * Call publishes this shape with `livekit_service_url` and `url` in one
	 * transport and, when the homeserver has the MSC4195 endpoint, joins
	 * the SFU under the hash of [sender, member id] instead of
	 * user:device.  A transport with a `url` therefore gives the member
	 * that second name too; the hash covers the (server-authenticated)
	 * sender, so no one else can be given it.
	 */
	for (i = 0; i < self->foci->len; i++)
		if (matrix_rtc_transport_get_url(g_ptr_array_index(self->foci, i)) != NULL)
		{
			self->hashed_identity = matrix_rtc_hash_identity(self->user_id, self->member_id);
			break;
		}
	return TRUE;
}

/* The `msc4354_sticky.duration_ms` of the raw event (capped), or the cap. */
static gint64
sticky_duration(
	MatrixEvent *event
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonObject) raw = NULL;
	gint64 duration;

	json = matrix_event_to_json_string(event);
	raw = matrix_rtc_json_parse(json, -1, NULL);
	if (raw == NULL || !matrix_rtc_json_int(matrix_rtc_json_object(raw, "msc4354_sticky"), "duration_ms", &duration) ||
	    duration <= 0)
		return STICKY_MAX_MS;
	return MIN(duration, STICKY_MAX_MS);
}

/* m.rtc.member (MSC4143 + MSC4354), and Element Call's 2025 shape. */
static gboolean
parse_sticky(
	MatrixRtcMembership *self,
	MatrixEvent         *event,
	JsonObject          *content,
	const gchar         *authenticated_device_id,
	GError             **error
){
	JsonObject *member;
	JsonObject *application;
	JsonObject *transports;
	const gchar *sticky_unstable;
	const gchar *sticky_stable;
	const gchar *sticky_key;
	const gchar *member_id;
	const gchar *membership;
	const gchar *slot;
	const gchar *app_type;
	gint64 origin;

	self->kind = MATRIX_RTC_MEMBERSHIP_KIND_STICKY;
	sticky_unstable = matrix_rtc_json_string(content, "msc4354_sticky_key");
	sticky_stable = matrix_rtc_json_string(content, "sticky_key");
	if (sticky_unstable != NULL && sticky_stable != NULL && strcmp(sticky_unstable, sticky_stable) != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "A sticky membership names two different sticky keys");
		return FALSE;
	}
	sticky_key = sticky_unstable != NULL ? sticky_unstable : sticky_stable;
	member = matrix_rtc_json_object(content, "member");
	member_id = matrix_rtc_json_string(member, "id");
	if (member_id == NULL)
		member_id = sticky_key;
	if (!ok_id(member_id) || (sticky_key != NULL && strcmp(sticky_key, member_id) != 0))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "A sticky membership lacks a member id matching its sticky key");
		return FALSE;
	}
	self->member_id = g_strdup(member_id);
	self->key = g_strconcat(self->user_id, "\x1f", member_id, NULL);

	membership = matrix_rtc_json_string(member, "membership");
	application = matrix_rtc_json_object(content, "application");
	app_type = matrix_rtc_json_string(application, "type");
	slot = matrix_rtc_json_string(content, "slot_id");
	/* Joined: an explicit join, or (Element Call 2025) a member object
	 * with an application; a bare sticky key is a leave. */
	self->joined = ok_id(app_type) && g_strcmp0(membership, "leave") != 0 &&
	               (g_strcmp0(membership, "join") == 0 || (membership == NULL && member != NULL));
	if (!self->joined)
		return TRUE;
	self->application = g_strdup(app_type);
	if (ok_id(slot))
		self->slot_id = g_str_has_suffix(slot, "#ROOM") ? g_strconcat(app_type, "#room", NULL) : g_strdup(slot);
	else
		self->slot_id = g_strconcat(app_type, "#room", NULL);
	{
		const gchar *hash;

		hash = strchr(self->slot_id, '#');
		self->call_id = g_strdup(hash != NULL && strcmp(hash + 1, "room") != 0 ? hash + 1 : "");
	}
	parse_intent(self, application);
	if (strcmp(app_type, MATRIX_RTC_APPLICATION_GAME) == 0)
		self->game = matrix_rtc_game_details_parse(application);
	transports = matrix_rtc_json_object(content, "transports");
	add_transports(self, matrix_rtc_json_array(transports, "published"));
	add_transports(self, matrix_rtc_json_array(content, "rtc_transports"));
	self->focus_type = g_strdup(self->foci->len > 0 ?
		matrix_rtc_transport_get_transport_type(g_ptr_array_index(self->foci, 0)) : MATRIX_RTC_TRANSPORT_M_LIVEKIT);
	self->focus_selection = g_strdup("multi_sfu");

	/* Only a decryption result attributes the event to a device. */
	if (ok_id(authenticated_device_id))
	{
		self->device_id = g_strdup(authenticated_device_id);
		self->device_authenticated = TRUE;
	}
	origin = MIN(matrix_event_get_origin_server_ts(event), matrix_rtc_now_ms());
	self->joined_ts = origin;
	self->expires_ts = origin + sticky_duration(event);

	/* The LiveKit identity follows the published transport: hashed for
	 * m.livekit (MSC4195), user:device for a legacy JWT service. */
	if (self->foci->len > 0 && !matrix_rtc_transport_uses_hashed_identity(g_ptr_array_index(self->foci, 0)) &&
	    self->device_id != NULL)
		self->identity = strcmp(app_type, MATRIX_RTC_APPLICATION_GAME) == 0
			? matrix_rtc_hash_member_identity_internal(self->user_id, self->device_id, member_id)
			: g_strconcat(self->user_id, ":", self->device_id, NULL);
	else
		self->identity = matrix_rtc_hash_identity(self->user_id, member_id);
	return TRUE;
}

/**
 * matrix_rtc_membership_new_from_event:
 * @event: an `org.matrix.msc3401.call.member` state event or a (decrypted)
 *   `m.rtc.member` sticky event
 * @authenticated_device_id: (nullable): the sending device as established
 *   by decryption (the Megolm session's device), or %NULL
 * @error: return location for a #GError
 *
 * Parses a call membership (untrusted).  A leave parses into a membership
 * that is not joined.  Malformed content fails with
 * %MATRIX_ERROR_PROTOCOL; another event type with
 * %MATRIX_ERROR_INVALID_ARGUMENT.
 *
 * Returns: (transfer full) (nullable): the membership
 */
MatrixRtcMembership *
matrix_rtc_membership_new_from_event(
	MatrixEvent *event,
	const gchar *authenticated_device_id,
	GError     **error
){
	g_autoptr(MatrixRtcMembership) self = NULL;
	const gchar *type;
	const gchar *sender;
	JsonObject *content;
	gboolean ok;

	g_return_val_if_fail(MATRIX_IS_EVENT(event), NULL);
	type = matrix_event_get_event_type(event);
	sender = matrix_event_get_sender(event);
	content = matrix_event_get_content(event);
	if (!matrix_id_is_valid_user_id(sender) || content == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "A call membership has no valid sender");
		return NULL;
	}
	self = g_object_new(MATRIX_RTC_TYPE_MEMBERSHIP, NULL);
	self->user_id = g_strdup(sender);
	self->event_id = g_strdup(matrix_event_get_event_id(event));
	if (g_strcmp0(type, MATRIX_RTC_LEGACY_MEMBER_TYPE) == 0 && matrix_event_get_state_key(event) != NULL)
		ok = parse_legacy(self, event, content, error);
	else if (g_strcmp0(type, MATRIX_RTC_MEMBER_TYPE) == 0 || g_strcmp0(type, MATRIX_RTC_MEMBER_TYPE_STABLE) == 0)
		ok = parse_sticky(self, event, content, authenticated_device_id, error);
	else
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not a call membership event");
		return NULL;
	}
	return ok ? g_steal_pointer(&self) : NULL;
}

/* What the member says about its game (%NULL: it is no game session, or
 * does not say). */
const MatrixRtcGameDetails *
matrix_rtc_membership_get_game_details_internal(
	MatrixRtcMembership *self
){
	return self->game;
}

/**
 * matrix_rtc_membership_get_kind:
 * @self: a #MatrixRtcMembership
 *
 * Returns: how the membership was published
 */
MatrixRtcMembershipKind
matrix_rtc_membership_get_kind(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE);
	return self->kind;
}

/**
 * matrix_rtc_membership_is_joined:
 * @self: a #MatrixRtcMembership
 *
 * Returns: %FALSE for a leave
 */
gboolean
matrix_rtc_membership_is_joined(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), FALSE);
	return self->joined;
}

/**
 * matrix_rtc_membership_get_user_id:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none): the member's user id (the event sender)
 */
const gchar *
matrix_rtc_membership_get_user_id(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->user_id;
}

/**
 * matrix_rtc_membership_get_device_id:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (nullable): the member's device: claimed by
 *   the sender for a state membership, established by decryption for a
 *   sticky one, %NULL when unknown
 */
const gchar *
matrix_rtc_membership_get_device_id(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->device_id;
}

/**
 * matrix_rtc_membership_is_device_authenticated:
 * @self: a #MatrixRtcMembership
 *
 * Returns: %TRUE if the device id came from decryption rather than from
 *   the content
 */
gboolean
matrix_rtc_membership_is_device_authenticated(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), FALSE);
	return self->device_authenticated;
}

/**
 * matrix_rtc_membership_get_member_id:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (nullable): the member id (`member.id`, or the
 *   legacy `membershipID` / `user:device`)
 */
const gchar *
matrix_rtc_membership_get_member_id(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->member_id;
}

/**
 * matrix_rtc_membership_get_slot_id:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (nullable): the slot, e.g. `m.call#room`
 */
const gchar *
matrix_rtc_membership_get_slot_id(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->slot_id;
}

/**
 * matrix_rtc_membership_get_application:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (nullable): the application, e.g. `m.call`
 */
const gchar *
matrix_rtc_membership_get_application(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->application;
}

/**
 * matrix_rtc_membership_get_call_id:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (nullable): the call id (`""` for the room call)
 */
const gchar *
matrix_rtc_membership_get_call_id(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->call_id;
}

/**
 * matrix_rtc_membership_get_intent:
 * @self: a #MatrixRtcMembership
 *
 * Returns: the `m.call.intent` (video when unstated)
 */
MatrixRtcCallIntent
matrix_rtc_membership_get_intent(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), MATRIX_RTC_CALL_INTENT_VIDEO);
	return self->intent;
}

/**
 * matrix_rtc_membership_get_foci_preferred:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (element-type MatrixRtcTransport): the
 *   member's published transports (legacy `foci_preferred`)
 */
GPtrArray *
matrix_rtc_membership_get_foci_preferred(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->foci;
}

/**
 * matrix_rtc_membership_get_focus_active_type:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (nullable): `focus_active.type`
 */
const gchar *
matrix_rtc_membership_get_focus_active_type(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->focus_type;
}

/**
 * matrix_rtc_membership_get_focus_selection:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (nullable): `focus_active.focus_selection`
 *   (`oldest_membership` or `multi_sfu`)
 */
const gchar *
matrix_rtc_membership_get_focus_selection(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->focus_selection;
}

/**
 * matrix_rtc_membership_get_joined_ts:
 * @self: a #MatrixRtcMembership
 *
 * Returns: when the member joined (ms since the epoch)
 */
gint64
matrix_rtc_membership_get_joined_ts(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), 0);
	return self->joined_ts;
}

/**
 * matrix_rtc_membership_get_expires_ts:
 * @self: a #MatrixRtcMembership
 *
 * Returns: when the membership expires unless refreshed (ms since the epoch)
 */
gint64
matrix_rtc_membership_get_expires_ts(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), 0);
	return self->expires_ts;
}

/**
 * matrix_rtc_membership_is_expired:
 * @self: a #MatrixRtcMembership
 * @now_ms: the current time (ms since the epoch)
 *
 * Returns: %TRUE if the membership is a leave or has expired
 */
gboolean
matrix_rtc_membership_is_expired(
	MatrixRtcMembership *self,
	gint64               now_ms
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), TRUE);
	return !self->joined || self->expires_ts <= now_ms;
}

/**
 * matrix_rtc_membership_get_event_id:
 * @self: a #MatrixRtcMembership
 *
 * Returns: (transfer none) (nullable): the event the membership came from
 */
const gchar *
matrix_rtc_membership_get_event_id(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->event_id;
}

/**
 * matrix_rtc_membership_get_key:
 * @self: a #MatrixRtcMembership
 *
 * The identity of the participation slot: the state key of a legacy
 * membership, sender and member id of a sticky one.  A later event with
 * the same key replaces this one.
 *
 * Returns: (transfer none): the key
 */
const gchar *
matrix_rtc_membership_get_key(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->key;
}

/**
 * matrix_rtc_membership_get_livekit_identity:
 * @self: a #MatrixRtcMembership
 *
 * The LiveKit participant identity this member appears under: `user:device`
 * for the legacy JWT service, the MSC4195 hash of `[user, member_id]` for
 * an `m.livekit` transport.  A legacy state membership may be in the call
 * under a second one (matrix_rtc_membership_get_hashed_livekit_identity());
 * to ask whether an SFU participant is this member, use
 * matrix_rtc_membership_has_livekit_identity().
 *
 * Returns: (transfer none) (nullable): the identity, %NULL for a leave
 */
const gchar *
matrix_rtc_membership_get_livekit_identity(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->identity;
}

/**
 * matrix_rtc_membership_get_hashed_livekit_identity:
 * @self: a #MatrixRtcMembership
 *
 * The second LiveKit identity of a legacy state membership whose transport
 * names an SFU `url`: the MSC4195 hash of `[user, member_id]`, which is the
 * name its device has when the homeserver minted its token (Element Call
 * on a homeserver with the MSC4195 endpoint).  The event does not say
 * which of the two the device uses.
 *
 * Returns: (transfer none) (nullable): the identity, %NULL when the
 *   membership has only matrix_rtc_membership_get_livekit_identity()
 */
const gchar *
matrix_rtc_membership_get_hashed_livekit_identity(
	MatrixRtcMembership *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), NULL);
	return self->hashed_identity;
}

/**
 * matrix_rtc_membership_has_livekit_identity:
 * @self: a #MatrixRtcMembership
 * @identity: (nullable): an SFU participant's identity (untrusted)
 *
 * Whether @identity is one this member may be in the call under.
 *
 * Returns: %TRUE when it is; %FALSE for %NULL and for a leave
 */
gboolean
matrix_rtc_membership_has_livekit_identity(
	MatrixRtcMembership *self,
	const gchar         *identity
){
	g_return_val_if_fail(MATRIX_RTC_IS_MEMBERSHIP(self), FALSE);
	if (identity == NULL)
		return FALSE;
	return (self->identity != NULL && strcmp(self->identity, identity) == 0) ||
	       (self->hashed_identity != NULL && strcmp(self->hashed_identity, identity) == 0);
}
