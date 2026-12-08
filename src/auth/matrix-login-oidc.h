/* matrix-login-oidc.h - OAuth 2.0 / OIDC-native login (next-gen auth)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_LOGIN_OIDC_H
#define MATRIX_LOGIN_OIDC_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "auth/matrix-auth-flow.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_LOGIN_OIDC (matrix_login_oidc_get_type ())

G_DECLARE_FINAL_TYPE(MatrixLoginOidc, matrix_login_oidc, MATRIX, LOGIN_OIDC, GObject)

MatrixLoginOidc *
matrix_login_oidc_new(
	const gchar *redirect_uri,
	const gchar *client_name,
	const gchar *client_uri
);

void
matrix_login_oidc_discover_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_login_oidc_discover_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
);

void
matrix_login_oidc_register_client_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_login_oidc_register_client_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
);

const gchar *
matrix_login_oidc_get_issuer(
	MatrixLoginOidc *self
);

const gchar *
matrix_login_oidc_get_account_management_uri(
	MatrixLoginOidc *self
);

const gchar *
matrix_login_oidc_get_client_id(
	MatrixLoginOidc *self
);

void
matrix_login_oidc_set_client_id(
	MatrixLoginOidc *self,
	const gchar     *client_id
);

gboolean
matrix_login_oidc_set_client_registration(
	MatrixLoginOidc *self,
	const gchar     *client_id,
	const gchar     *issuer,
	GError         **error
);

gboolean
matrix_login_oidc_get_client_registration(
	MatrixLoginOidc *self,
	gchar          **client_id,
	gchar          **issuer
);

const gchar *
matrix_login_oidc_get_device_id(
	MatrixLoginOidc *self
);

gchar *
matrix_login_oidc_build_authorization_url(
	MatrixLoginOidc *self,
	const gchar     *device_id,
	GError         **error
);

gboolean
matrix_login_oidc_set_redirect_response(
	MatrixLoginOidc *self,
	const gchar     *redirect,
	GError         **error
);

void
matrix_login_oidc_refresh_async(
	MatrixLoginOidc     *self,
	MatrixHttp          *http,
	const MatrixSession *session,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

MatrixSession *
matrix_login_oidc_refresh_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
);

void
matrix_login_oidc_revoke_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	const gchar        *token,
	const gchar        *token_type_hint,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_login_oidc_revoke_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
);

gchar *
matrix_oidc_compute_code_challenge(
	const gchar *code_verifier
);

gboolean
matrix_oidc_parse_redirect(
	const gchar *redirect,
	const gchar *expected_state,
	gchar      **code,
	GError     **error
);

gboolean
matrix_login_oidc_supports_device_authorization(
	MatrixLoginOidc *self
);

void
matrix_login_oidc_request_device_authorization_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	const gchar        *device_id,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_login_oidc_request_device_authorization_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
);

const gchar *
matrix_login_oidc_get_user_code(
	MatrixLoginOidc *self
);

const gchar *
matrix_login_oidc_get_verification_uri(
	MatrixLoginOidc *self
);

const gchar *
matrix_login_oidc_get_verification_uri_complete(
	MatrixLoginOidc *self
);

void
matrix_login_oidc_poll_device_token_async(
	MatrixLoginOidc    *self,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

MatrixSession *
matrix_login_oidc_poll_device_token_finish(
	MatrixLoginOidc *self,
	GAsyncResult    *result,
	GError         **error
);

G_END_DECLS

#endif /* MATRIX_LOGIN_OIDC_H */
