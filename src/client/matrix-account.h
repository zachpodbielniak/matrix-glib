/* matrix-account.h - account management: devices, 3PIDs, password, deactivation, login flows
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ACCOUNT_H
#define MATRIX_ACCOUNT_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "auth/matrix-uia.h"
#include "client/matrix-client.h"

G_BEGIN_DECLS

/* ── MatrixDeviceInfo ────────────────────────────────────────────────── */

#define MATRIX_TYPE_DEVICE_INFO (matrix_device_info_get_type ())

G_DECLARE_FINAL_TYPE(MatrixDeviceInfo, matrix_device_info, MATRIX, DEVICE_INFO, GObject)

const gchar *
matrix_device_info_get_device_id(
	MatrixDeviceInfo *self
);

const gchar *
matrix_device_info_get_display_name(
	MatrixDeviceInfo *self
);

const gchar *
matrix_device_info_get_last_seen_ip(
	MatrixDeviceInfo *self
);

gint64
matrix_device_info_get_last_seen_ts(
	MatrixDeviceInfo *self
);

const gchar *
matrix_device_info_get_last_seen_user_agent(
	MatrixDeviceInfo *self
);

gboolean
matrix_device_info_is_current(
	MatrixDeviceInfo *self
);

/* ── MatrixThirdPartyId ──────────────────────────────────────────────── */

#define MATRIX_TYPE_THIRD_PARTY_ID (matrix_third_party_id_get_type ())

G_DECLARE_FINAL_TYPE(MatrixThirdPartyId, matrix_third_party_id, MATRIX, THIRD_PARTY_ID, GObject)

const gchar *
matrix_third_party_id_get_medium(
	MatrixThirdPartyId *self
);

const gchar *
matrix_third_party_id_get_address(
	MatrixThirdPartyId *self
);

gint64
matrix_third_party_id_get_validated_at(
	MatrixThirdPartyId *self
);

gint64
matrix_third_party_id_get_added_at(
	MatrixThirdPartyId *self
);

/* ── MatrixIdentityProvider ──────────────────────────────────────────── */

#define MATRIX_TYPE_IDENTITY_PROVIDER (matrix_identity_provider_get_type ())

G_DECLARE_FINAL_TYPE(MatrixIdentityProvider, matrix_identity_provider, MATRIX, IDENTITY_PROVIDER, GObject)

const gchar *
matrix_identity_provider_get_id(
	MatrixIdentityProvider *self
);

const gchar *
matrix_identity_provider_get_name(
	MatrixIdentityProvider *self
);

const gchar *
matrix_identity_provider_get_icon(
	MatrixIdentityProvider *self
);

const gchar *
matrix_identity_provider_get_brand(
	MatrixIdentityProvider *self
);

void
matrix_login_flows_fetch_async(
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GListModel *
matrix_login_flows_fetch_finish(
	GAsyncResult *result,
	gchar      ***flow_types,
	GError      **error
);

/* ── Devices ─────────────────────────────────────────────────────────── */

void
matrix_client_get_devices_async(
	MatrixClient       *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GListModel *
matrix_client_get_devices_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_rename_device_async(
	MatrixClient       *self,
	const gchar        *device_id,
	const gchar        *display_name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_rename_device_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_delete_devices_async(
	MatrixClient        *self,
	const gchar * const *device_ids,
	MatrixUiaStageFunc   stage_func,
	gpointer             stage_data,
	GDestroyNotify       stage_destroy,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_client_delete_devices_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

/* ── Third-party identifiers ─────────────────────────────────────────── */

gchar *
matrix_client_generate_client_secret(
	GError **error
);

void
matrix_client_get_3pids_async(
	MatrixClient       *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GListModel *
matrix_client_get_3pids_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_request_email_token_async(
	MatrixClient       *self,
	const gchar        *email,
	const gchar        *client_secret,
	guint               send_attempt,
	const gchar        *next_link,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gchar *
matrix_client_request_email_token_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_add_3pid_async(
	MatrixClient       *self,
	const gchar        *client_secret,
	const gchar        *sid,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_add_3pid_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_delete_3pid_async(
	MatrixClient       *self,
	const gchar        *medium,
	const gchar        *address,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_delete_3pid_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

/* ── Password and deactivation ───────────────────────────────────────── */

void
matrix_client_change_password_async(
	MatrixClient       *self,
	const gchar        *new_password,
	gboolean            logout_devices,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_change_password_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_deactivate_account_async(
	MatrixClient       *self,
	gboolean            erase,
	gboolean            confirm,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_deactivate_account_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

/* ── Reporting users ─────────────────────────────────────────────────── */

void
matrix_client_report_user_async(
	MatrixClient       *self,
	const gchar        *user_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_report_user_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_ACCOUNT_H */
