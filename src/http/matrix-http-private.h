/* matrix-http-private.h - internal entry points of MatrixHttp
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_HTTP_PRIVATE_H
#define MATRIX_HTTP_PRIVATE_H

#include "http/matrix-http.h"

G_BEGIN_DECLS

/*
 * Sends a request to an absolute, already validated @url.  @body is the
 * raw request body (ideally a wipe-on-free GBytes) with @content_type.
 * @token_override, when non-NULL, is sent instead of the configured
 * access token (still only to the homeserver origin).
 */
G_GNUC_INTERNAL void
matrix_http_send_internal(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *url,
	GBytes             *body,
	const gchar        *content_type,
	MatrixHttpFlags     flags,
	const gchar        *token_override,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

/*
 * Raw variant: a successful body comes back as a wipe-on-free GBytes
 * (matrix_http_raw_finish()); @max_size caps it (0: the object's cap).
 */
G_GNUC_INTERNAL void
matrix_http_send_raw_internal(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *url,
	GBytes             *body,
	const gchar        *content_type,
	MatrixHttpFlags     flags,
	guint64             max_size,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

G_GNUC_INTERNAL GBytes *
matrix_http_raw_finish(
	MatrixHttp   *self,
	GAsyncResult *result,
	guint        *status,
	gchar       **content_type,
	GError      **error
);

/* Builds homeserver + @path (+ encoded @query); NULL with an error if
 * @path is malformed. */
G_GNUC_INTERNAL gchar *
matrix_http_build_url(
	MatrixHttp  *self,
	const gchar *path,
	GHashTable  *query,
	GError     **error
);

/* A request without any time limit (the initial sync). */
#define MATRIX_HTTP_TIMEOUT_NONE (G_MAXUINT)

G_GNUC_INTERNAL void
matrix_http_request_with_timeout_internal(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *path,
	GHashTable         *query,
	JsonNode           *body,
	MatrixHttpFlags     flags,
	guint               timeout_ms,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

G_GNUC_INTERNAL void
matrix_http_renew_connections_internal(
	MatrixHttp *self
);

G_GNUC_INTERNAL gboolean
matrix_http_copy_settings_internal(
	MatrixHttp *dst,
	MatrixHttp *src,
	GError    **error
);

G_GNUC_INTERNAL gboolean
matrix_http_host_is_loopback(
	const gchar *host
);

G_GNUC_INTERNAL void
matrix_http_begin_token_refresh_internal(
	MatrixHttp *self
);

G_GNUC_INTERNAL void
matrix_http_put_off_token_refresh_internal(
	MatrixHttp *self
);

G_GNUC_INTERNAL void
matrix_http_end_token_refresh_internal(
	MatrixHttp *self,
	gboolean    refreshed
);

G_END_DECLS

#endif /* MATRIX_HTTP_PRIVATE_H */
