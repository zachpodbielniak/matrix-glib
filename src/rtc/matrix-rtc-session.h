/* matrix-rtc-session.h - a room's MatrixRTC session: memberships, joining, leaving, ringing
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_SESSION_H
#define MATRIX_RTC_SESSION_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <gio/gio.h>
#include <matrix-glib.h>
#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-transport.h"
#include "rtc/matrix-rtc-membership.h"
#include "rtc/matrix-rtc-notification.h"

G_BEGIN_DECLS

#define MATRIX_RTC_TYPE_SESSION (matrix_rtc_session_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcSession, matrix_rtc_session, MATRIX_RTC, SESSION, GObject)

MatrixRtcSession *
matrix_rtc_session_new(
	MatrixClient        *client,
	MatrixRoom          *room,
	MatrixCryptoMachine *machine
);

MatrixClient *
matrix_rtc_session_get_client(
	MatrixRtcSession *self
);

MatrixRoom *
matrix_rtc_session_get_room(
	MatrixRtcSession *self
);

MatrixCryptoMachine *
matrix_rtc_session_get_machine(
	MatrixRtcSession *self
);

GListModel *
matrix_rtc_session_get_memberships(
	MatrixRtcSession *self
);

MatrixRtcMembership *
matrix_rtc_session_find_membership(
	MatrixRtcSession *self,
	const gchar      *user_id,
	const gchar      *device_id
);

void
matrix_rtc_session_refresh(
	MatrixRtcSession *self
);

MatrixRtcMembershipKind
matrix_rtc_session_get_membership_kind(
	MatrixRtcSession *self
);

void
matrix_rtc_session_set_membership_kind(
	MatrixRtcSession        *self,
	MatrixRtcMembershipKind  kind
);

gboolean
matrix_rtc_session_is_joined(
	MatrixRtcSession *self
);

const gchar *
matrix_rtc_session_get_own_member_id(
	MatrixRtcSession *self
);

const gchar *
matrix_rtc_session_get_own_event_id(
	MatrixRtcSession *self
);

const gchar *
matrix_rtc_session_get_own_livekit_identity(
	MatrixRtcSession *self
);

MatrixRtcTransport *
matrix_rtc_session_get_own_transport(
	MatrixRtcSession *self
);

MatrixRtcTransport *
matrix_rtc_session_get_active_transport(
	MatrixRtcSession *self
);

MatrixRtcTransport *
matrix_rtc_session_get_proposed_transport(
	MatrixRtcSession *self
);

gboolean
matrix_rtc_session_is_transport_trusted(
	MatrixRtcSession   *self,
	MatrixRtcTransport *transport
);

gboolean
matrix_rtc_session_trust_transport(
	MatrixRtcSession   *self,
	MatrixRtcTransport *transport,
	GError            **error
);

const gchar *
matrix_rtc_session_get_delayed_leave_id(
	MatrixRtcSession *self
);

void
matrix_rtc_session_join_async(
	MatrixRtcSession    *self,
	MatrixRtcCallIntent  intent,
	GPtrArray           *transports,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_rtc_session_join_finish(
	MatrixRtcSession *self,
	GAsyncResult     *result,
	GError          **error
);

void
matrix_rtc_session_leave_async(
	MatrixRtcSession    *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_rtc_session_leave_finish(
	MatrixRtcSession *self,
	GAsyncResult     *result,
	GError          **error
);

MatrixEvent *
matrix_rtc_session_send_notification(
	MatrixRtcSession          *self,
	MatrixRtcNotificationKind  kind,
	const gchar * const       *mention_user_ids,
	GError                   **error
);

MatrixEvent *
matrix_rtc_session_send_decline(
	MatrixRtcSession *self,
	const gchar      *notification_event_id,
	GError          **error
);

G_END_DECLS

#endif /* MATRIX_RTC_SESSION_H */
