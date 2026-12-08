/* matrix-rtc-notification.h - MSC4075 call notifications (ringing) and MSC4310 declines
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_NOTIFICATION_H
#define MATRIX_RTC_NOTIFICATION_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <json-glib/json-glib.h>
#include <matrix-glib.h>
#include "rtc/matrix-rtc-types.h"

G_BEGIN_DECLS

/**
 * MATRIX_RTC_NOTIFICATION_DEFAULT_LIFETIME_MS:
 *
 * How long a ring lasts unless the sender says otherwise (90 s).
 */
#define MATRIX_RTC_NOTIFICATION_DEFAULT_LIFETIME_MS (90000)

/**
 * MATRIX_RTC_NOTIFICATION_MAX_LIFETIME_MS:
 *
 * The longest ring honoured, whatever the sender says (120 s).
 */
#define MATRIX_RTC_NOTIFICATION_MAX_LIFETIME_MS (120000)

#define MATRIX_RTC_TYPE_NOTIFICATION (matrix_rtc_notification_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcNotification, matrix_rtc_notification, MATRIX_RTC, NOTIFICATION, GObject)

MatrixRtcNotification *
matrix_rtc_notification_new_from_event(
	MatrixEvent *event,
	GError     **error
);

JsonObject *
matrix_rtc_notification_build_content(
	MatrixRtcNotificationKind  kind,
	MatrixRtcCallIntent        intent,
	const gchar               *member_event_id,
	const gchar * const       *mention_user_ids,
	gboolean                   mention_room,
	gint64                     lifetime_ms
);

JsonObject *
matrix_rtc_decline_build_content(
	const gchar *notification_event_id
);

const gchar *
matrix_rtc_notification_get_sender(
	MatrixRtcNotification *self
);

const gchar *
matrix_rtc_notification_get_event_id(
	MatrixRtcNotification *self
);

MatrixRtcNotificationKind
matrix_rtc_notification_get_kind(
	MatrixRtcNotification *self
);

MatrixRtcCallIntent
matrix_rtc_notification_get_intent(
	MatrixRtcNotification *self
);

const gchar *
matrix_rtc_notification_get_member_event_id(
	MatrixRtcNotification *self
);

gint64
matrix_rtc_notification_get_expires_ts(
	MatrixRtcNotification *self
);

gboolean
matrix_rtc_notification_mentions_user(
	MatrixRtcNotification *self,
	const gchar           *user_id
);

gboolean
matrix_rtc_notification_is_expired(
	MatrixRtcNotification *self,
	gint64                 now_ms
);

G_END_DECLS

#endif /* MATRIX_RTC_NOTIFICATION_H */
