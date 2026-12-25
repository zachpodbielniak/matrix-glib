/* matrix-rtc-membership.h - one device's membership of a MatrixRTC session
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_MEMBERSHIP_H
#define MATRIX_RTC_MEMBERSHIP_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <gio/gio.h>
#include <matrix-glib.h>
#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-transport.h"

G_BEGIN_DECLS

#define MATRIX_RTC_TYPE_MEMBERSHIP (matrix_rtc_membership_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcMembership, matrix_rtc_membership, MATRIX_RTC, MEMBERSHIP, GObject)

MatrixRtcMembership *
matrix_rtc_membership_new_from_event(
	MatrixEvent *event,
	const gchar *authenticated_device_id,
	GError     **error
);

MatrixRtcMembershipKind
matrix_rtc_membership_get_kind(
	MatrixRtcMembership *self
);

gboolean
matrix_rtc_membership_is_joined(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_user_id(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_device_id(
	MatrixRtcMembership *self
);

gboolean
matrix_rtc_membership_is_device_authenticated(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_member_id(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_slot_id(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_application(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_call_id(
	MatrixRtcMembership *self
);

MatrixRtcCallIntent
matrix_rtc_membership_get_intent(
	MatrixRtcMembership *self
);

GPtrArray *
matrix_rtc_membership_get_foci_preferred(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_focus_active_type(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_focus_selection(
	MatrixRtcMembership *self
);

gint64
matrix_rtc_membership_get_joined_ts(
	MatrixRtcMembership *self
);

gint64
matrix_rtc_membership_get_expires_ts(
	MatrixRtcMembership *self
);

gboolean
matrix_rtc_membership_is_expired(
	MatrixRtcMembership *self,
	gint64               now_ms
);

const gchar *
matrix_rtc_membership_get_event_id(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_key(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_livekit_identity(
	MatrixRtcMembership *self
);

const gchar *
matrix_rtc_membership_get_hashed_livekit_identity(
	MatrixRtcMembership *self
);

gboolean
matrix_rtc_membership_has_livekit_identity(
	MatrixRtcMembership *self,
	const gchar         *identity
);

G_END_DECLS

#endif /* MATRIX_RTC_MEMBERSHIP_H */
