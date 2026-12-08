/* matrix-rtc-sfu.h - OpenID tokens and LiveKit SFU credentials (JWT)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_SFU_H
#define MATRIX_RTC_SFU_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include <matrix-glib.h>
#include "rtc/matrix-rtc-transport.h"
#include "rtc/matrix-rtc-session.h"

G_BEGIN_DECLS

/**
 * MatrixRtcSfuCredentials:
 *
 * Where and how to connect to a LiveKit SFU: its WebSocket URL, the
 * access token (a JWT, secret: wiped when the last reference goes) and
 * the participant identity the token was minted for.
 */
typedef struct _MatrixRtcSfuCredentials MatrixRtcSfuCredentials;

GType
matrix_rtc_sfu_credentials_get_type(void) G_GNUC_CONST;
#define MATRIX_RTC_TYPE_SFU_CREDENTIALS (matrix_rtc_sfu_credentials_get_type ())

MatrixRtcSfuCredentials *
matrix_rtc_sfu_credentials_new(
	const gchar *url,
	const gchar *jwt,
	const gchar *identity
);

MatrixRtcSfuCredentials *
matrix_rtc_sfu_credentials_ref(
	MatrixRtcSfuCredentials *self
);

void
matrix_rtc_sfu_credentials_unref(
	MatrixRtcSfuCredentials *self
);

const gchar *
matrix_rtc_sfu_credentials_get_url(
	MatrixRtcSfuCredentials *self
);

const gchar *
matrix_rtc_sfu_credentials_get_jwt(
	MatrixRtcSfuCredentials *self
);

const gchar *
matrix_rtc_sfu_credentials_get_identity(
	MatrixRtcSfuCredentials *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRtcSfuCredentials, matrix_rtc_sfu_credentials_unref)

void
matrix_rtc_request_openid_token_async(
	MatrixClient        *client,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

JsonObject *
matrix_rtc_request_openid_token_finish(
	MatrixClient *client,
	GAsyncResult *result,
	GError      **error
);

void
matrix_rtc_get_sfu_credentials_async(
	MatrixRtcSession    *session,
	MatrixRtcTransport  *transport,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

MatrixRtcSfuCredentials *
matrix_rtc_get_sfu_credentials_finish(
	MatrixRtcSession *session,
	GAsyncResult     *result,
	GError          **error
);

G_END_DECLS

#endif /* MATRIX_RTC_SFU_H */
