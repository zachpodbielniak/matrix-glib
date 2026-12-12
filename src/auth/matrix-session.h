/* matrix-session.h - an authenticated session (tokens and identity)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SESSION_H
#define MATRIX_SESSION_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "http/matrix-http.h"

G_BEGIN_DECLS

typedef struct _MatrixSession MatrixSession;

#define MATRIX_TYPE_SESSION (matrix_session_get_type ())

GType
matrix_session_get_type(void) G_GNUC_CONST;

MatrixSession *
matrix_session_new(
	const gchar *homeserver,
	const gchar *user_id,
	const gchar *device_id,
	const gchar *access_token
);

MatrixSession *
matrix_session_new_from_login_response(
	const gchar *homeserver,
	JsonNode    *response,
	GError     **error
);

MatrixSession *
matrix_session_copy(
	const MatrixSession *self
);

void
matrix_session_free(
	MatrixSession *self
);

const gchar *
matrix_session_get_homeserver(
	const MatrixSession *self
);

const gchar *
matrix_session_get_user_id(
	const MatrixSession *self
);

const gchar *
matrix_session_get_device_id(
	const MatrixSession *self
);

const gchar *
matrix_session_get_access_token(
	const MatrixSession *self
);

void
matrix_session_set_access_token(
	MatrixSession *self,
	const gchar   *access_token
);

const gchar *
matrix_session_get_refresh_token(
	const MatrixSession *self
);

void
matrix_session_set_refresh_token(
	MatrixSession *self,
	const gchar   *refresh_token
);

gint64
matrix_session_get_expires_in_ms(
	const MatrixSession *self
);

void
matrix_session_set_expires_in_ms(
	MatrixSession *self,
	gint64         expires_in_ms
);

const gchar *
matrix_session_get_oidc_issuer(
	const MatrixSession *self
);

const gchar *
matrix_session_get_oidc_client_id(
	const MatrixSession *self
);

void
matrix_session_set_oidc(
	MatrixSession *self,
	const gchar   *issuer,
	const gchar   *client_id
);

const gchar *
matrix_session_get_oidc_token_endpoint(
	const MatrixSession *self
);

void
matrix_session_set_oidc_token_endpoint(
	MatrixSession *self,
	const gchar   *token_endpoint
);

GBytes *
matrix_session_to_json(
	const MatrixSession *self
);

MatrixSession *
matrix_session_new_from_json(
	GBytes  *json,
	GError **error
);

void
matrix_session_refresh_async(
	const MatrixSession *self,
	MatrixHttp          *http,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

MatrixSession *
matrix_session_refresh_finish(
	GAsyncResult *result,
	GError      **error
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixSession, matrix_session_free)

G_END_DECLS

#endif /* MATRIX_SESSION_H */
