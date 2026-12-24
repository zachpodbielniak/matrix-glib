/* matrix-auth-private.h - helpers shared by the login flows
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_AUTH_PRIVATE_H
#define MATRIX_AUTH_PRIVATE_H

#include "auth/matrix-auth-flow.h"

G_BEGIN_DECLS

/*
 * POSTs @body (which is wiped and consumed) to /_matrix/client/v3/login
 * and completes @source's task with a validated MatrixSession, tagged
 * with @source_tag.  Finish with g_task_propagate_pointer().
 */
G_GNUC_INTERNAL void
matrix_auth_post_login(
	gpointer            source,
	gpointer            source_tag,
	MatrixHttp         *http,
	JsonNode           *body,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

/* Common /login body members: type, refresh_token: true, device fields. */
G_GNUC_INTERNAL void
matrix_auth_add_device_members(
	JsonBuilder *builder,
	const gchar *device_id,
	const gchar *device_display_name
);

/* A user-supplied identifier string: non-empty, bounded, no controls. */
G_GNUC_INTERNAL gboolean
matrix_auth_check_text(
	const gchar *text,
	gsize        max_len
);

/*
 * Records on @task, whose request failed with @error and HTTP @status,
 * whether that says anything about the credentials: no answer at all, one
 * cut off or not the server's (no 4xx), a rate limit or a server failure
 * (408, 429, 5xx) does not.
 */
G_GNUC_INTERNAL void
matrix_auth_note_failure_internal(
	GTask        *task,
	const GError *error,
	guint         status
);

/* Whether a failed @result was only a passing failure: worth asking
 * again with the same credentials. */
G_GNUC_INTERNAL gboolean
matrix_auth_failure_is_transient_internal(
	GAsyncResult *result
);

/* Tests: fixed device-grant poll interval in ms (0 = the server's). */
G_GNUC_INTERNAL void
matrix_login_oidc_set_poll_interval_for_testing(
	MatrixLoginOidc *self,
	guint            ms
);

G_END_DECLS

#endif /* MATRIX_AUTH_PRIVATE_H */
