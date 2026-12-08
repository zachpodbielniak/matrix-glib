/* matrix-rtc-transport.h - MatrixRTC transports (LiveKit foci) and their discovery
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_TRANSPORT_H
#define MATRIX_RTC_TRANSPORT_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include <matrix-glib.h>

G_BEGIN_DECLS

/**
 * MATRIX_RTC_TRANSPORT_LIVEKIT:
 *
 * The legacy transport type: a LiveKit SFU reached through a MatrixRTC
 * authorisation service (`livekit_service_url`, `/sfu/get`).
 */
#define MATRIX_RTC_TRANSPORT_LIVEKIT "livekit"

/**
 * MATRIX_RTC_TRANSPORT_M_LIVEKIT:
 *
 * The MSC4143 transport type: a LiveKit SFU `url` whose token the
 * homeserver mints (MSC4195 `get_token`, hashed identities).
 */
#define MATRIX_RTC_TRANSPORT_M_LIVEKIT "m.livekit"

#define MATRIX_RTC_TYPE_TRANSPORT (matrix_rtc_transport_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcTransport, matrix_rtc_transport, MATRIX_RTC, TRANSPORT, GObject)

MatrixRtcTransport *
matrix_rtc_transport_new_livekit(
	const gchar *livekit_service_url
);

MatrixRtcTransport *
matrix_rtc_transport_new_m_livekit(
	const gchar *url
);

MatrixRtcTransport *
matrix_rtc_transport_new_from_json(
	JsonObject *json,
	GError    **error
);

const gchar *
matrix_rtc_transport_get_transport_type(
	MatrixRtcTransport *self
);

const gchar *
matrix_rtc_transport_get_livekit_service_url(
	MatrixRtcTransport *self
);

const gchar *
matrix_rtc_transport_get_url(
	MatrixRtcTransport *self
);

gboolean
matrix_rtc_transport_uses_hashed_identity(
	MatrixRtcTransport *self
);

JsonObject *
matrix_rtc_transport_to_json(
	MatrixRtcTransport *self
);

gboolean
matrix_rtc_transport_equal(
	MatrixRtcTransport *a,
	MatrixRtcTransport *b
);

void
matrix_rtc_discover_transports_async(
	MatrixClient        *client,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

GPtrArray *
matrix_rtc_discover_transports_finish(
	MatrixClient *client,
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_RTC_TRANSPORT_H */
