/* matrix-login-password.h - m.login.password
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_LOGIN_PASSWORD_H
#define MATRIX_LOGIN_PASSWORD_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "auth/matrix-auth-flow.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_LOGIN_PASSWORD (matrix_login_password_get_type ())

G_DECLARE_FINAL_TYPE(MatrixLoginPassword, matrix_login_password, MATRIX, LOGIN_PASSWORD, GObject)

MatrixLoginPassword *
matrix_login_password_new(
	const gchar *user,
	const gchar *password
);

void
matrix_login_password_set_device_display_name(
	MatrixLoginPassword *self,
	const gchar         *device_display_name
);

void
matrix_login_password_set_device_id(
	MatrixLoginPassword *self,
	const gchar         *device_id
);

G_END_DECLS

#endif /* MATRIX_LOGIN_PASSWORD_H */
