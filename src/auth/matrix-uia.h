/* matrix-uia.h - user-interactive authentication
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_UIA_H
#define MATRIX_UIA_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "http/matrix-http.h"

G_BEGIN_DECLS

/**
 * MATRIX_UIA_MAX_ROUNDS:
 *
 * Most challenge/response rounds matrix_uia_request_async() performs
 * before giving up with %MATRIX_ERROR_PROTOCOL.
 */
#define MATRIX_UIA_MAX_ROUNDS (8)

#define MATRIX_TYPE_UIA (matrix_uia_get_type ())

G_DECLARE_FINAL_TYPE(MatrixUia, matrix_uia, MATRIX, UIA, GObject)

/**
 * MatrixUiaStageFunc:
 * @uia: the current challenge
 * @stage: the next stage to complete, e.g. `m.login.password`
 * @user_data: user data
 *
 * Supplies the `auth` dictionary for @stage, typically built with
 * matrix_uia_build_password_auth() or matrix_uia_build_dummy_auth().
 * Returning %NULL abandons the request.
 *
 * Returns: (transfer full) (nullable): the auth dictionary
 */
typedef JsonNode *(*MatrixUiaStageFunc)(MatrixUia   *uia,
                                        const gchar *stage,
                                        gpointer     user_data);

MatrixUia *
matrix_uia_new_from_response(
	JsonNode *response,
	GError  **error
);

const gchar *
matrix_uia_get_session(
	MatrixUia *self
);

guint
matrix_uia_get_n_flows(
	MatrixUia *self
);

const gchar * const *
matrix_uia_get_flow(
	MatrixUia *self,
	guint      index
);

const gchar * const *
matrix_uia_get_completed(
	MatrixUia *self
);

JsonNode *
matrix_uia_get_params(
	MatrixUia   *self,
	const gchar *stage
);

const gchar *
matrix_uia_get_errcode(
	MatrixUia *self
);

const gchar *
matrix_uia_get_next_stage(
	MatrixUia *self
);

JsonNode *
matrix_uia_build_password_auth(
	MatrixUia   *self,
	const gchar *user,
	const gchar *password
);

JsonNode *
matrix_uia_build_dummy_auth(
	MatrixUia *self
);

void
matrix_uia_request_async(
	MatrixHttp         *http,
	const gchar        *method,
	const gchar        *path,
	JsonNode           *body,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

JsonNode *
matrix_uia_request_finish(
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_UIA_H */
