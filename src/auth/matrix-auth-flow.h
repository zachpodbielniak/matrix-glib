/* matrix-auth-flow.h - login flow interface and account-level calls
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_AUTH_FLOW_H
#define MATRIX_AUTH_FLOW_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include "http/matrix-http.h"
#include "auth/matrix-session.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_AUTH_FLOW (matrix_auth_flow_get_type ())

G_DECLARE_INTERFACE(MatrixAuthFlow, matrix_auth_flow, MATRIX, AUTH_FLOW, GObject)

/**
 * MatrixAuthFlowInterface:
 * @parent_iface: the parent interface
 * @get_name: implements matrix_auth_flow_get_name()
 * @login_async: implements matrix_auth_flow_login_async()
 * @login_finish: implements matrix_auth_flow_login_finish()
 *
 * A way of obtaining a #MatrixSession from a homeserver: password, login
 * token (SSO) or OAuth 2.0.  Callers drive every flow the same way, so a
 * client can offer whatever `/login` advertises without special cases.
 */
struct _MatrixAuthFlowInterface
{
	GTypeInterface parent_iface;

	const gchar *(*get_name)(MatrixAuthFlow *self);
	void (*login_async)(MatrixAuthFlow *self, MatrixHttp *http, GCancellable *cancellable,
	                    GAsyncReadyCallback callback, gpointer user_data);
	MatrixSession *(*login_finish)(MatrixAuthFlow *self, GAsyncResult *result, GError **error);
};

const gchar *
matrix_auth_flow_get_name(
	MatrixAuthFlow *self
);

void
matrix_auth_flow_login_async(
	MatrixAuthFlow     *self,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

MatrixSession *
matrix_auth_flow_login_finish(
	MatrixAuthFlow *self,
	GAsyncResult   *result,
	GError        **error
);

void
matrix_auth_get_login_flows_async(
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gchar **
matrix_auth_get_login_flows_finish(
	GAsyncResult *result,
	GError      **error
);

void
matrix_auth_logout_async(
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_auth_logout_finish(
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_AUTH_FLOW_H */
