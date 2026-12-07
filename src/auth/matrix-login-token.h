/* matrix-login-token.h - m.login.token and the SSO redirect URL
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_LOGIN_TOKEN_H
#define MATRIX_LOGIN_TOKEN_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "auth/matrix-auth-flow.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_LOGIN_TOKEN (matrix_login_token_get_type ())

G_DECLARE_FINAL_TYPE(MatrixLoginToken, matrix_login_token, MATRIX, LOGIN_TOKEN, GObject)

MatrixLoginToken *
matrix_login_token_new(
	const gchar *token
);

void
matrix_login_token_set_device_display_name(
	MatrixLoginToken *self,
	const gchar      *device_display_name
);

void
matrix_login_token_set_device_id(
	MatrixLoginToken *self,
	const gchar      *device_id
);

gchar *
matrix_sso_get_redirect_url(
	const gchar *homeserver,
	const gchar *redirect_url,
	const gchar *idp_id,
	GError     **error
);

gchar *
matrix_sso_parse_login_token(
	const gchar *callback_url,
	GError     **error
);

G_END_DECLS

#endif /* MATRIX_LOGIN_TOKEN_H */
