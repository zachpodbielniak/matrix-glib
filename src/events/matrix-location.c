/* matrix-location.c - geo URIs, location assets and live location (MSC3488, MSC3489)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Static location
 *   m.location messages carry geo_uri, and since MSC3488 a location
 *   block ({uri, description}), an asset ({type: m.self | m.pin}) and a
 *   timestamp, under the unstable org.matrix.msc3488.* keys (sent) or the
 *   stable m.location / m.asset / m.ts (parsed too).
 *
 * Live location (MSC3489)
 *   A share is a state event beacon_info whose state key is the sharer's
 *   user id: {description, live, timeout, ts, asset}.  It is live while
 *   live is true and now < ts + timeout.  Position updates are beacon
 *   events that reference the beacon_info event (m.reference) and carry
 *   a location block and a timestamp.  Stopping re-sends beacon_info with
 *   live: false.  Both the unstable org.matrix.msc3672.* types (sent)
 *   and the stable m.beacon_info / m.beacon (parsed) are handled.
 *
 * Geo URIs (RFC 5870)
 *   Every URI read from an event or given to a send function is parsed
 *   strictly: "geo:" lat "," lon ["," alt] [";crs=wgs84"] [";u=" n]
 *   [";" param...]; latitude in [-90, 90], longitude in [-180, 180]; a
 *   different CRS is rejected.  A URI that fails is treated as absent.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <math.h>
#include <string.h>

#define MAX_GEO_URI_LEN     (1024)
#define MAX_DESCRIPTION_LEN (4096)
#define UNSTABLE_LOCATION   "org.matrix.msc3488.location"
#define UNSTABLE_ASSET      "org.matrix.msc3488.asset"
#define UNSTABLE_TS         "org.matrix.msc3488.ts"
#define STABLE_BEACON_INFO  "m.beacon_info"

/**
 * matrix_location_asset_get_type:
 *
 * Registers #MatrixLocationAsset.
 *
 * Returns: the #GType of #MatrixLocationAsset
 */
GType
matrix_location_asset_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_LOCATION_ASSET_SELF, "MATRIX_LOCATION_ASSET_SELF", "self" },
		{ MATRIX_LOCATION_ASSET_PIN, "MATRIX_LOCATION_ASSET_PIN", "pin" },
		{ MATRIX_LOCATION_ASSET_UNKNOWN, "MATRIX_LOCATION_ASSET_UNKNOWN", "unknown" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixLocationAsset"), values));
	return (GType)type_id;
}

/* ── Geo URIs ────────────────────────────────────────────────────────── */

/*
 * parse_number:
 * RFC 5870 num: ["-"] 1*DIGIT ["." 1*DIGIT].  Advances *p past it.
 */
static gboolean
parse_number(
	const gchar **p,
	gdouble      *out
){
	const gchar *start;
	const gchar *q;
	g_autofree gchar *copy = NULL;

	start = *p;
	q = start;
	if (*q == '-')
		q++;
	if (!g_ascii_isdigit(*q))
		return FALSE;
	while (g_ascii_isdigit(*q))
		q++;
	if (*q == '.')
	{
		q++;
		if (!g_ascii_isdigit(*q))
			return FALSE;
		while (g_ascii_isdigit(*q))
			q++;
	}
	if (q - start > 64)
		return FALSE;
	copy = g_strndup(start, (gsize)(q - start));
	*out = g_ascii_strtod(copy, NULL);
	*p = q;
	return TRUE;
}

/* A parameter name or value character (RFC 5870 paramchar, loosely:
 * unreserved, percent-encoded, and the few sub-delims allowed). */
static gboolean
is_paramchar(
	gchar c
){
	/* NUL must be excluded explicitly: strchr() finds the terminator. */
	return c != '\0' && (g_ascii_isalnum(c) || strchr("-_.!~*'()[]:&+$%", c) != NULL);
}

/**
 * matrix_geo_uri_parse:
 * @uri: a `geo:` URI
 * @latitude: (out) (optional): degrees north, -90..90
 * @longitude: (out) (optional): degrees east, -180..180
 * @altitude: (out) (optional): metres, or NaN when absent
 * @uncertainty: (out) (optional): the `u=` radius in metres, or NaN
 * @error: return location for a #GError
 *
 * Parses and validates an RFC 5870 URI (WGS-84 only).
 *
 * Returns: %TRUE when @uri is valid (else %MATRIX_ERROR_INVALID_ARGUMENT)
 */
gboolean
matrix_geo_uri_parse(
	const gchar *uri,
	gdouble     *latitude,
	gdouble     *longitude,
	gdouble     *altitude,
	gdouble     *uncertainty,
	GError     **error
){
	const gchar *p;
	gdouble lat;
	gdouble lon;
	gdouble alt;
	gdouble u;

	alt = NAN;
	u = NAN;
	if (uri == NULL || strlen(uri) > MAX_GEO_URI_LEN || g_ascii_strncasecmp(uri, "geo:", 4) != 0)
		goto bad;
	p = uri + 4;
	if (!parse_number(&p, &lat) || *p++ != ',' || !parse_number(&p, &lon))
		goto bad;
	if (*p == ',')
	{
		p++;
		if (!parse_number(&p, &alt))
			goto bad;
	}
	if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0)
		goto bad;

	/* Parameters: crs must be wgs84; u a non-negative number. */
	while (*p == ';')
	{
		const gchar *name;
		gsize name_len;

		p++;
		name = p;
		while (is_paramchar(*p))
			p++;
		name_len = (gsize)(p - name);
		if (name_len == 0)
			goto bad;
		if (name_len == 3 && g_ascii_strncasecmp(name, "crs", 3) == 0)
		{
			if (*p++ != '=' || g_ascii_strncasecmp(p, "wgs84", 5) != 0)
				goto bad;
			p += 5;
		}
		else if (name_len == 1 && g_ascii_tolower(*name) == 'u')
		{
			if (*p++ != '=' || *p == '-' || !parse_number(&p, &u))
				goto bad;
		}
		else if (*p == '=')
		{
			p++;
			while (is_paramchar(*p))
				p++;
		}
	}
	if (*p != '\0')
		goto bad;
	if (latitude != NULL)
		*latitude = lat;
	if (longitude != NULL)
		*longitude = lon;
	if (altitude != NULL)
		*altitude = alt;
	if (uncertainty != NULL)
		*uncertainty = u;
	return TRUE;

bad:
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid geo: URI");
	return FALSE;
}

/**
 * matrix_geo_uri_build:
 * @latitude: degrees north, -90..90
 * @longitude: degrees east, -180..180
 * @uncertainty: radius in metres, or a negative value / NaN for none
 *
 * Returns: (transfer full) (nullable): `geo:lat,lon[;u=n]` with six
 *   decimals, or %NULL for out-of-range coordinates
 */
gchar *
matrix_geo_uri_build(
	gdouble latitude,
	gdouble longitude,
	gdouble uncertainty
){
	gchar lat[G_ASCII_DTOSTR_BUF_SIZE];
	gchar lon[G_ASCII_DTOSTR_BUF_SIZE];
	gchar u[G_ASCII_DTOSTR_BUF_SIZE];

	if (!(latitude >= -90.0 && latitude <= 90.0) || !(longitude >= -180.0 && longitude <= 180.0))
		return NULL;
	g_ascii_formatd(lat, sizeof(lat), "%.6f", latitude);
	g_ascii_formatd(lon, sizeof(lon), "%.6f", longitude);
	if (uncertainty >= 0.0)
	{
		g_ascii_formatd(u, sizeof(u), "%.0f", uncertainty);
		return g_strdup_printf("geo:%s,%s;u=%s", lat, lon, u);
	}
	return g_strdup_printf("geo:%s,%s", lat, lon);
}

/* A valid geo URI or NULL. */
static const gchar *
checked_uri(
	const gchar *uri
){
	return matrix_geo_uri_parse(uri, NULL, NULL, NULL, NULL, NULL) ? uri : NULL;
}

/* The location block of @content (stable or unstable). */
static JsonObject *
location_block(
	JsonObject *content
){
	JsonObject *block;

	block = matrix_json_get_object(content, "m.location");
	return block != NULL ? block : matrix_json_get_object(content, UNSTABLE_LOCATION);
}

static MatrixLocationAsset
asset_of(
	JsonObject *content
){
	JsonObject *asset;
	const gchar *type;

	asset = matrix_json_get_object(content, "m.asset");
	if (asset == NULL)
		asset = matrix_json_get_object(content, UNSTABLE_ASSET);
	if (asset == NULL)
		return MATRIX_LOCATION_ASSET_SELF;
	type = matrix_json_object_get_string(asset, "type");
	if (g_strcmp0(type, "m.self") == 0)
		return MATRIX_LOCATION_ASSET_SELF;
	if (g_strcmp0(type, "m.pin") == 0)
		return MATRIX_LOCATION_ASSET_PIN;
	return MATRIX_LOCATION_ASSET_UNKNOWN;
}

static gint64
ts_of(
	JsonObject *content
){
	gint64 ts;

	if (matrix_json_object_get_int(content, "m.ts", &ts) && ts >= 0)
		return ts;
	if (matrix_json_object_get_int(content, UNSTABLE_TS, &ts) && ts >= 0)
		return ts;
	return 0;
}

/* The content to read: the plaintext of a decrypted event. */
static JsonObject *
readable_content(
	MatrixEvent *event
){
	if (MATRIX_IS_ENCRYPTED_EVENT(event) &&
	    matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)) != NULL)
		event = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
	return matrix_event_get_effective_content(event);
}

/**
 * matrix_event_get_location_uri:
 * @event: an `m.location` message, a beacon, or any event with an
 *   MSC3488 location block
 *
 * Returns: (nullable): the validated geo URI (location block first,
 *   then `geo_uri`), or %NULL
 */
const gchar *
matrix_event_get_location_uri(
	MatrixEvent *event
){
	JsonObject *content;
	const gchar *uri;

	g_return_val_if_fail(MATRIX_IS_EVENT(event), NULL);
	content = readable_content(event);
	uri = checked_uri(matrix_json_object_get_string(location_block(content), "uri"));
	if (uri == NULL)
		uri = checked_uri(matrix_json_object_get_string(content, "geo_uri"));
	return uri;
}

/**
 * matrix_event_get_location_asset:
 * @event: a location-carrying event
 *
 * Returns: what the location describes (`m.self` when unspecified)
 */
MatrixLocationAsset
matrix_event_get_location_asset(
	MatrixEvent *event
){
	g_return_val_if_fail(MATRIX_IS_EVENT(event), MATRIX_LOCATION_ASSET_SELF);
	return asset_of(readable_content(event));
}

/**
 * matrix_event_get_location_ts:
 * @event: a location-carrying event
 *
 * Returns: when the location was taken (ms since the epoch), or 0
 */
gint64
matrix_event_get_location_ts(
	MatrixEvent *event
){
	g_return_val_if_fail(MATRIX_IS_EVENT(event), 0);
	return ts_of(readable_content(event));
}

/* ── MatrixBeaconInfoEvent ───────────────────────────────────────────── */

struct _MatrixBeaconInfoEvent
{
	MatrixStateEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixBeaconInfoEvent, matrix_beacon_info_event, MATRIX_TYPE_STATE_EVENT)

/* live must be a boolean and timeout a non-negative integer; the state
 * key must be a user id (whose share it is). */
static gboolean
matrix_beacon_info_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	JsonNode *live;
	gint64 timeout;

	live = json_object_get_member(content, "live");
	if (live == NULL || !JSON_NODE_HOLDS_VALUE(live) || json_node_get_value_type(live) != G_TYPE_BOOLEAN ||
	    !matrix_json_object_get_int(content, "timeout", &timeout) || timeout < 0 ||
	    !matrix_id_is_valid_user_id(matrix_event_get_state_key(event)))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Malformed beacon_info: needs live, a timeout and a user id state key");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_beacon_info_event_class_init(
	MatrixBeaconInfoEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = matrix_beacon_info_event_validate;
}

static void
matrix_beacon_info_event_init(
	MatrixBeaconInfoEvent *self
){
}

/**
 * matrix_beacon_info_event_get_description:
 * @self: a #MatrixBeaconInfoEvent
 *
 * Returns: (nullable): the share's description
 */
const gchar *
matrix_beacon_info_event_get_description(
	MatrixBeaconInfoEvent *self
){
	const gchar *description;

	g_return_val_if_fail(MATRIX_IS_BEACON_INFO_EVENT(self), NULL);
	description = matrix_json_object_get_string(matrix_event_get_content(MATRIX_EVENT(self)), "description");
	return description != NULL && strlen(description) <= MAX_DESCRIPTION_LEN ? description : NULL;
}

/**
 * matrix_beacon_info_event_get_live:
 * @self: a #MatrixBeaconInfoEvent
 *
 * Returns: the `live` flag (see matrix_beacon_info_event_is_live_at()
 *   for whether the share is still running)
 */
gboolean
matrix_beacon_info_event_get_live(
	MatrixBeaconInfoEvent *self
){
	g_return_val_if_fail(MATRIX_IS_BEACON_INFO_EVENT(self), FALSE);
	return matrix_json_get_bool(matrix_event_get_content(MATRIX_EVENT(self)), "live", FALSE);
}

/**
 * matrix_beacon_info_event_get_timeout:
 * @self: a #MatrixBeaconInfoEvent
 *
 * Returns: how long the share lasts, in milliseconds
 */
gint64
matrix_beacon_info_event_get_timeout(
	MatrixBeaconInfoEvent *self
){
	gint64 timeout;

	g_return_val_if_fail(MATRIX_IS_BEACON_INFO_EVENT(self), 0);
	if (!matrix_json_object_get_int(matrix_event_get_content(MATRIX_EVENT(self)), "timeout", &timeout) ||
	    timeout < 0)
		return 0;
	return timeout;
}

/**
 * matrix_beacon_info_event_get_start_ts:
 * @self: a #MatrixBeaconInfoEvent
 *
 * Returns: when the share started (its `ts`, else the event's
 *   origin_server_ts), ms since the epoch
 */
gint64
matrix_beacon_info_event_get_start_ts(
	MatrixBeaconInfoEvent *self
){
	gint64 ts;

	g_return_val_if_fail(MATRIX_IS_BEACON_INFO_EVENT(self), 0);
	ts = ts_of(matrix_event_get_content(MATRIX_EVENT(self)));
	return ts > 0 ? ts : matrix_event_get_origin_server_ts(MATRIX_EVENT(self));
}

/**
 * matrix_beacon_info_event_get_asset:
 * @self: a #MatrixBeaconInfoEvent
 *
 * Returns: what is being shared (`m.self` when unspecified)
 */
MatrixLocationAsset
matrix_beacon_info_event_get_asset(
	MatrixBeaconInfoEvent *self
){
	g_return_val_if_fail(MATRIX_IS_BEACON_INFO_EVENT(self), MATRIX_LOCATION_ASSET_SELF);
	return asset_of(matrix_event_get_content(MATRIX_EVENT(self)));
}

/**
 * matrix_beacon_info_event_is_live_at:
 * @self: a #MatrixBeaconInfoEvent
 * @now_ms: the current time (ms since the epoch)
 *
 * Returns: whether the share is running at @now_ms: `live` and not yet
 *   expired (start + timeout)
 */
gboolean
matrix_beacon_info_event_is_live_at(
	MatrixBeaconInfoEvent *self,
	gint64                 now_ms
){
	gint64 start;
	gint64 timeout;

	g_return_val_if_fail(MATRIX_IS_BEACON_INFO_EVENT(self), FALSE);
	if (!matrix_beacon_info_event_get_live(self))
		return FALSE;
	start = matrix_beacon_info_event_get_start_ts(self);
	timeout = matrix_beacon_info_event_get_timeout(self);
	if (start > G_MAXINT64 - timeout)
		return TRUE;
	return now_ms < start + timeout;
}

/* ── MatrixBeaconEvent ───────────────────────────────────────────────── */

struct _MatrixBeaconEvent
{
	MatrixEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixBeaconEvent, matrix_beacon_event, MATRIX_TYPE_EVENT)

static const gchar *
beacon_target(
	MatrixEvent *event
){
	MatrixRelation *relation;

	relation = matrix_event_get_relation(event);
	if (relation == NULL || matrix_relation_get_relation_type(relation) != MATRIX_RELATION_TYPE_REFERENCE)
		return NULL;
	return matrix_relation_get_event_id(relation);
}

/* A beacon references its beacon_info and carries a valid location. */
static gboolean
matrix_beacon_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	if (beacon_target(event) == NULL ||
	    checked_uri(matrix_json_object_get_string(location_block(content), "uri")) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Malformed beacon: needs an m.reference and a valid location");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_beacon_event_class_init(
	MatrixBeaconEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = matrix_beacon_event_validate;
}

static void
matrix_beacon_event_init(
	MatrixBeaconEvent *self
){
}

/**
 * matrix_beacon_event_get_beacon_info_id:
 * @self: a #MatrixBeaconEvent
 *
 * Returns: (nullable): the beacon_info event this update belongs to
 */
const gchar *
matrix_beacon_event_get_beacon_info_id(
	MatrixBeaconEvent *self
){
	g_return_val_if_fail(MATRIX_IS_BEACON_EVENT(self), NULL);
	return beacon_target(MATRIX_EVENT(self));
}

/**
 * matrix_beacon_event_get_geo_uri:
 * @self: a #MatrixBeaconEvent
 *
 * Returns: (nullable): the validated position
 */
const gchar *
matrix_beacon_event_get_geo_uri(
	MatrixBeaconEvent *self
){
	g_return_val_if_fail(MATRIX_IS_BEACON_EVENT(self), NULL);
	return checked_uri(matrix_json_object_get_string(location_block(matrix_event_get_content(MATRIX_EVENT(self))),
	                                                 "uri"));
}

/**
 * matrix_beacon_event_get_ts:
 * @self: a #MatrixBeaconEvent
 *
 * Returns: when the position was taken (ms since the epoch), or 0
 */
gint64
matrix_beacon_event_get_ts(
	MatrixBeaconEvent *self
){
	g_return_val_if_fail(MATRIX_IS_BEACON_EVENT(self), 0);
	return ts_of(matrix_event_get_content(MATRIX_EVENT(self)));
}

/* ── Room API ────────────────────────────────────────────────────────── */

static const gchar *
asset_name(
	MatrixLocationAsset asset
){
	return asset == MATRIX_LOCATION_ASSET_PIN ? "m.pin" : "m.self";
}

/* The MSC3488 blocks: location {uri, description}, asset, ts. */
static void
add_location_blocks(
	JsonObject         *content,
	const gchar        *geo_uri,
	const gchar        *description,
	MatrixLocationAsset asset
){
	JsonObject *location;
	JsonObject *asset_block;

	location = json_object_new();
	json_object_set_string_member(location, "uri", geo_uri);
	if (description != NULL)
		json_object_set_string_member(location, "description", description);
	json_object_set_object_member(content, UNSTABLE_LOCATION, location);
	asset_block = json_object_new();
	json_object_set_string_member(asset_block, "type", asset_name(asset));
	json_object_set_object_member(content, UNSTABLE_ASSET, asset_block);
	json_object_set_int_member(content, UNSTABLE_TS, g_get_real_time() / 1000);
}

/**
 * matrix_room_send_location_asset:
 * @self: a #MatrixRoom
 * @body: a description
 * @geo_uri: an RFC 5870 `geo:` URI (validated)
 * @asset: what the location is (own position or a pin)
 * @error: return location for a #GError
 *
 * Sends a static `m.location` message with the MSC3488 location, asset
 * and timestamp blocks.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_location_asset(
	MatrixRoom          *self,
	const gchar         *body,
	const gchar         *geo_uri,
	MatrixLocationAsset  asset,
	GError             **error
){
	g_autoptr(JsonObject) content = NULL;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	if (!matrix_geo_uri_parse(geo_uri, NULL, NULL, NULL, NULL, error))
		return NULL;
	if (asset == MATRIX_LOCATION_ASSET_UNKNOWN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown location asset");
		return NULL;
	}
	content = json_object_new();
	json_object_set_string_member(content, "msgtype", "m.location");
	json_object_set_string_member(content, "body", body);
	json_object_set_string_member(content, "geo_uri", geo_uri);
	add_location_blocks(content, geo_uri, body, asset);
	return matrix_room_send_event(self, "m.room.message", content, error);
}

static void
on_state_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	gchar *event_id;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	event_id = matrix_room_send_state_event_finish(MATRIX_ROOM(source), result, &error);
	if (event_id == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, event_id, g_free);
}

/**
 * matrix_room_start_live_location_async:
 * @self: a #MatrixRoom
 * @description: (nullable): what is shared (e.g. "Alice's location")
 * @timeout_ms: how long the share lasts (1 ms .. 24 h)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Starts a live-location share: a `beacon_info` state event with the
 * user's id as state key, `live: true`, the timeout and the start time.
 * Follow up with matrix_room_send_beacon() for each position.
 */
void
matrix_room_start_live_location_async(
	MatrixRoom         *self,
	const gchar        *description,
	gint64              timeout_ms,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonObject) content = NULL;
	JsonObject *asset;
	const gchar *user_id;
	GTask *task;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	user_id = matrix_room_get_own_user_id_internal(self);
	if (timeout_ms <= 0 || timeout_ms > MATRIX_BEACON_MAX_TIMEOUT_MS || user_id == NULL ||
	    (description != NULL && strlen(description) > MAX_DESCRIPTION_LEN))
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_start_live_location_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "Invalid live-location share");
		return;
	}
	content = json_object_new();
	if (description != NULL)
		json_object_set_string_member(content, "description", description);
	json_object_set_boolean_member(content, "live", TRUE);
	json_object_set_int_member(content, "timeout", timeout_ms);
	json_object_set_int_member(content, UNSTABLE_TS, g_get_real_time() / 1000);
	asset = json_object_new();
	json_object_set_string_member(asset, "type", "m.self");
	json_object_set_object_member(content, UNSTABLE_ASSET, asset);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_room_start_live_location_async);
	matrix_room_send_state_event_async(self, MATRIX_BEACON_INFO_TYPE, user_id, content, cancellable, on_state_sent,
	                                   task);
}

/**
 * matrix_room_start_live_location_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the beacon_info event id, to pass
 *   to matrix_room_send_beacon()
 */
gchar *
matrix_room_start_live_location_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_room_send_beacon:
 * @self: a #MatrixRoom
 * @beacon_info_id: the share (from matrix_room_start_live_location_finish())
 * @geo_uri: the current position (validated)
 * @error: return location for a #GError
 *
 * Sends one live-location update (a `beacon` event referencing the
 * share).  Encrypted like any message in an encrypted room.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_beacon(
	MatrixRoom  *self,
	const gchar *beacon_info_id,
	const gchar *geo_uri,
	GError     **error
){
	g_autoptr(JsonObject) content = NULL;
	JsonObject *relates_to;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(beacon_info_id != NULL, NULL);
	if (!matrix_id_is_valid_event_id(beacon_info_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid beacon_info event id");
		return NULL;
	}
	if (!matrix_geo_uri_parse(geo_uri, NULL, NULL, NULL, NULL, error))
		return NULL;
	content = json_object_new();
	relates_to = json_object_new();
	json_object_set_string_member(relates_to, "rel_type", "m.reference");
	json_object_set_string_member(relates_to, "event_id", beacon_info_id);
	json_object_set_object_member(content, "m.relates_to", relates_to);
	add_location_blocks(content, geo_uri, NULL, MATRIX_LOCATION_ASSET_SELF);
	json_object_remove_member(content, UNSTABLE_ASSET);
	return matrix_room_send_event(self, MATRIX_BEACON_TYPE, content, error);
}

/* Our own current beacon_info (unstable first), or NULL. */
static MatrixEvent *
own_beacon_info(
	MatrixRoom *self
){
	const gchar *user_id;
	MatrixEvent *event;

	user_id = matrix_room_get_own_user_id_internal(self);
	if (user_id == NULL)
		return NULL;
	event = matrix_room_get_state_event(self, MATRIX_BEACON_INFO_TYPE, user_id);
	if (event == NULL)
		event = matrix_room_get_state_event(self, STABLE_BEACON_INFO, user_id);
	return event;
}

static void
on_stop_sent(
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
 * matrix_room_stop_live_location_async:
 * @self: a #MatrixRoom
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Stops the user's live-location share: re-sends its beacon_info with
 * `live: false` (same type, description, timeout and start).
 * %MATRIX_ERROR_INVALID_ARGUMENT when there is no share.
 */
void
matrix_room_stop_live_location_async(
	MatrixRoom         *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(JsonObject) content = NULL;
	MatrixEvent *current;
	GTask *task;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	current = own_beacon_info(self);
	if (current == NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_room_stop_live_location_async, MATRIX_ERROR,
		                        MATRIX_ERROR_INVALID_ARGUMENT, "No live-location share to stop");
		return;
	}
	content = matrix_json_object_copy(matrix_event_get_content(current));
	json_object_set_boolean_member(content, "live", FALSE);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_room_stop_live_location_async);
	matrix_room_send_state_event_async(self, matrix_event_get_event_type(current), matrix_event_get_state_key(current),
	                                   content, cancellable, on_stop_sent, task);
}

/**
 * matrix_room_stop_live_location_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE when the share was stopped
 */
gboolean
matrix_room_stop_live_location_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_room_get_live_locations:
 * @self: a #MatrixRoom
 *
 * The live-location shares running now (both beacon_info types).
 *
 * Returns: (transfer full): a #GListModel of #MatrixBeaconInfoEvent
 */
GListModel *
matrix_room_get_live_locations(
	MatrixRoom *self
){
	static const gchar * const types[] = { MATRIX_BEACON_INFO_TYPE, STABLE_BEACON_INFO };
	GListStore *store;
	gint64 now;
	guint t;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	store = g_list_store_new(MATRIX_TYPE_BEACON_INFO_EVENT);
	now = g_get_real_time() / 1000;
	for (t = 0; t < G_N_ELEMENTS(types); t++)
	{
		g_autoptr(GListModel) events = NULL;
		guint i;

		events = matrix_room_get_state_events(self, types[t]);
		for (i = 0; i < g_list_model_get_n_items(events); i++)
		{
			g_autoptr(MatrixEvent) event = NULL;

			event = g_list_model_get_item(events, i);
			if (MATRIX_IS_BEACON_INFO_EVENT(event) &&
			    matrix_beacon_info_event_is_live_at(MATRIX_BEACON_INFO_EVENT(event), now))
				g_list_store_append(store, event);
		}
	}
	return G_LIST_MODEL(store);
}
