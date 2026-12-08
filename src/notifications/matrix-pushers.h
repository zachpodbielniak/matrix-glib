/* matrix-pushers.h - pushers (/pushers) and the notifications list (/notifications)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_PUSHERS_H
#define MATRIX_PUSHERS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "client/matrix-client.h"
#include "notifications/matrix-push-rules.h"

G_BEGIN_DECLS

/**
 * MATRIX_PUSH_GATEWAY_PATH:
 *
 * The path every HTTP pusher URL must end in (push gateway API
 * `/_matrix/push/v1/notify`); UnifiedPush Matrix gateways use it too.
 */
#define MATRIX_PUSH_GATEWAY_PATH "/_matrix/push/v1/notify"

/* ── MatrixPusher ────────────────────────────────────────────────────── */

#define MATRIX_TYPE_PUSHER (matrix_pusher_get_type ())

G_DECLARE_FINAL_TYPE(MatrixPusher, matrix_pusher, MATRIX, PUSHER, GObject)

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
);

MatrixPusher *
matrix_pusher_new_from_json(
	JsonObject *object,
	GError    **error
);

JsonObject *
matrix_pusher_to_json(
	MatrixPusher *self
);

const gchar *
matrix_pusher_get_pushkey(
	MatrixPusher *self
);

const gchar *
matrix_pusher_get_kind(
	MatrixPusher *self
);

const gchar *
matrix_pusher_get_app_id(
	MatrixPusher *self
);

const gchar *
matrix_pusher_get_app_display_name(
	MatrixPusher *self
);

const gchar *
matrix_pusher_get_device_display_name(
	MatrixPusher *self
);

const gchar *
matrix_pusher_get_profile_tag(
	MatrixPusher *self
);

void
matrix_pusher_set_profile_tag(
	MatrixPusher *self,
	const gchar  *profile_tag
);

const gchar *
matrix_pusher_get_lang(
	MatrixPusher *self
);

const gchar *
matrix_pusher_get_url(
	MatrixPusher *self
);

const gchar *
matrix_pusher_get_format(
	MatrixPusher *self
);

/* ── MatrixNotification ──────────────────────────────────────────────── */

#define MATRIX_TYPE_NOTIFICATION (matrix_notification_get_type ())

G_DECLARE_FINAL_TYPE(MatrixNotification, matrix_notification, MATRIX, NOTIFICATION, GObject)

MatrixEvent *
matrix_notification_get_event(
	MatrixNotification *self
);

const gchar *
matrix_notification_get_room_id(
	MatrixNotification *self
);

gboolean
matrix_notification_is_read(
	MatrixNotification *self
);

gint64
matrix_notification_get_ts(
	MatrixNotification *self
);

const gchar *
matrix_notification_get_profile_tag(
	MatrixNotification *self
);

gboolean
matrix_notification_get_highlight(
	MatrixNotification *self
);

const gchar *
matrix_notification_get_sound(
	MatrixNotification *self
);

/* ── Client API ──────────────────────────────────────────────────────── */

void
matrix_client_get_pushers_async(
	MatrixClient       *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GListModel *
matrix_client_get_pushers_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_set_pusher_async(
	MatrixClient       *self,
	MatrixPusher       *pusher,
	gboolean            append,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_set_pusher_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_remove_pusher_async(
	MatrixClient       *self,
	const gchar        *app_id,
	const gchar        *pushkey,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_remove_pusher_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_get_notifications_async(
	MatrixClient       *self,
	const gchar        *from,
	guint               limit,
	gboolean            only_highlight,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GListModel *
matrix_client_get_notifications_finish(
	MatrixClient *self,
	GAsyncResult *result,
	gchar       **next_token,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_PUSHERS_H */
