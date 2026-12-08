/* matrix-location.h - geo URIs, location assets and live location (MSC3488, MSC3489)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_LOCATION_H
#define MATRIX_LOCATION_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include "events/matrix-event.h"
#include "events/matrix-room-events.h"
#include "rooms/matrix-room.h"

G_BEGIN_DECLS

/**
 * MATRIX_BEACON_INFO_TYPE:
 *
 * The live-location state event type sent (unstable MSC3672 name, what
 * deployed clients use; the stable `m.beacon_info` is parsed too).
 */
#define MATRIX_BEACON_INFO_TYPE "org.matrix.msc3672.beacon_info"

/**
 * MATRIX_BEACON_TYPE:
 *
 * The live-location update event type sent (unstable; `m.beacon` is
 * parsed too).
 */
#define MATRIX_BEACON_TYPE "org.matrix.msc3672.beacon"

/**
 * MATRIX_BEACON_MAX_TIMEOUT_MS:
 *
 * Longest live-location share accepted when sending (24 hours).
 */
#define MATRIX_BEACON_MAX_TIMEOUT_MS (G_GINT64_CONSTANT(86400000))

/**
 * MatrixLocationAsset:
 * @MATRIX_LOCATION_ASSET_SELF: the sender's own location (`m.self`, the
 *   default)
 * @MATRIX_LOCATION_ASSET_PIN: a dropped pin (`m.pin`)
 * @MATRIX_LOCATION_ASSET_UNKNOWN: another asset type
 *
 * What a location describes (MSC3488 `m.asset`).
 */
typedef enum
{
	MATRIX_LOCATION_ASSET_SELF,
	MATRIX_LOCATION_ASSET_PIN,
	MATRIX_LOCATION_ASSET_UNKNOWN
} MatrixLocationAsset;

GType
matrix_location_asset_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_LOCATION_ASSET (matrix_location_asset_get_type ())

gboolean
matrix_geo_uri_parse(
	const gchar *uri,
	gdouble     *latitude,
	gdouble     *longitude,
	gdouble     *altitude,
	gdouble     *uncertainty,
	GError     **error
);

gchar *
matrix_geo_uri_build(
	gdouble latitude,
	gdouble longitude,
	gdouble uncertainty
);

const gchar *
matrix_event_get_location_uri(
	MatrixEvent *event
);

MatrixLocationAsset
matrix_event_get_location_asset(
	MatrixEvent *event
);

gint64
matrix_event_get_location_ts(
	MatrixEvent *event
);

/* ── Live location ───────────────────────────────────────────────────── */

#define MATRIX_TYPE_BEACON_INFO_EVENT (matrix_beacon_info_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixBeaconInfoEvent, matrix_beacon_info_event, MATRIX, BEACON_INFO_EVENT, MatrixStateEvent)

const gchar *
matrix_beacon_info_event_get_description(
	MatrixBeaconInfoEvent *self
);

gboolean
matrix_beacon_info_event_get_live(
	MatrixBeaconInfoEvent *self
);

gint64
matrix_beacon_info_event_get_timeout(
	MatrixBeaconInfoEvent *self
);

gint64
matrix_beacon_info_event_get_start_ts(
	MatrixBeaconInfoEvent *self
);

MatrixLocationAsset
matrix_beacon_info_event_get_asset(
	MatrixBeaconInfoEvent *self
);

gboolean
matrix_beacon_info_event_is_live_at(
	MatrixBeaconInfoEvent *self,
	gint64                 now_ms
);

#define MATRIX_TYPE_BEACON_EVENT (matrix_beacon_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixBeaconEvent, matrix_beacon_event, MATRIX, BEACON_EVENT, MatrixEvent)

const gchar *
matrix_beacon_event_get_beacon_info_id(
	MatrixBeaconEvent *self
);

const gchar *
matrix_beacon_event_get_geo_uri(
	MatrixBeaconEvent *self
);

gint64
matrix_beacon_event_get_ts(
	MatrixBeaconEvent *self
);

/* ── Room API ────────────────────────────────────────────────────────── */

MatrixEvent *
matrix_room_send_location_asset(
	MatrixRoom          *self,
	const gchar         *body,
	const gchar         *geo_uri,
	MatrixLocationAsset  asset,
	GError             **error
);

void
matrix_room_start_live_location_async(
	MatrixRoom         *self,
	const gchar        *description,
	gint64              timeout_ms,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gchar *
matrix_room_start_live_location_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
);

MatrixEvent *
matrix_room_send_beacon(
	MatrixRoom  *self,
	const gchar *beacon_info_id,
	const gchar *geo_uri,
	GError     **error
);

void
matrix_room_stop_live_location_async(
	MatrixRoom         *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_room_stop_live_location_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
);

GListModel *
matrix_room_get_live_locations(
	MatrixRoom *self
);

G_END_DECLS

#endif /* MATRIX_LOCATION_H */
