/* matrix-http.h - client-server API transport on libsoup 3
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_HTTP_H
#define MATRIX_HTTP_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/**
 * MATRIX_HTTP_DEFAULT_MAX_RESPONSE_SIZE:
 *
 * Default cap on a response body, in bytes (16 MiB).
 */
#define MATRIX_HTTP_DEFAULT_MAX_RESPONSE_SIZE (16 * 1024 * 1024)

/**
 * MATRIX_HTTP_DEFAULT_MAX_RETRIES:
 *
 * Default number of retries after a rate-limited (HTTP 429 /
 * `M_LIMIT_EXCEEDED`) response.
 */
#define MATRIX_HTTP_DEFAULT_MAX_RETRIES (3)

/**
 * MATRIX_HTTP_MAX_RETRY_DELAY_MS:
 *
 * Upper bound on any single rate-limit back-off, whatever the server
 * asks for (60 seconds).
 */
#define MATRIX_HTTP_MAX_RETRY_DELAY_MS (60000)

/**
 * MATRIX_HTTP_MAX_TIMEOUT:
 *
 * The largest per-request timeout, in seconds (one hour).
 */
#define MATRIX_HTTP_MAX_TIMEOUT (3600)

/**
 * MatrixHttpFlags:
 * @MATRIX_HTTP_FLAG_NONE: default behaviour: send the access token (to the
 *   homeserver origin only), expect a JSON object back.
 * @MATRIX_HTTP_FLAG_NO_AUTH: never send an `Authorization` header.
 * @MATRIX_HTTP_FLAG_ACCEPT_UIA: an HTTP 401 whose body carries a `flows`
 *   array (a user-interactive authentication challenge) is returned as a
 *   successful result instead of an error; check the status out-argument.
 * @MATRIX_HTTP_FLAG_FOLLOW_REDIRECT: follow at most one redirect to an
 *   allowed (https, or permitted loopback) URL.  Implies
 *   %MATRIX_HTTP_FLAG_NO_AUTH: credentials never travel with a redirect.
 * @MATRIX_HTTP_FLAG_NO_RETRY: do not retry rate-limited requests.
 * @MATRIX_HTTP_FLAG_ALLOW_EMPTY_BODY: a successful response with an empty
 *   body (RFC 7009 token revocation, for example) yields an empty JSON
 *   object instead of %MATRIX_ERROR_PROTOCOL.
 *
 * Per-request behaviour for matrix_http_request_async() and
 * matrix_http_request_url_async().
 */
typedef enum
{
	MATRIX_HTTP_FLAG_NONE            = 0,
	MATRIX_HTTP_FLAG_NO_AUTH         = 1 << 0,
	MATRIX_HTTP_FLAG_ACCEPT_UIA      = 1 << 1,
	MATRIX_HTTP_FLAG_FOLLOW_REDIRECT = 1 << 2,
	MATRIX_HTTP_FLAG_NO_RETRY        = 1 << 3,
	MATRIX_HTTP_FLAG_ALLOW_EMPTY_BODY = 1 << 4
} MatrixHttpFlags;

GType
matrix_http_flags_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_HTTP_FLAGS (matrix_http_flags_get_type ())

#define MATRIX_TYPE_HTTP (matrix_http_get_type ())

G_DECLARE_FINAL_TYPE(MatrixHttp, matrix_http, MATRIX, HTTP, GObject)

MatrixHttp *
matrix_http_new(
	const gchar *homeserver,
	gboolean     allow_insecure_loopback,
	GError     **error
);

MatrixHttp *
matrix_http_new_with_context(
	const gchar  *homeserver,
	gboolean      allow_insecure_loopback,
	GMainContext *context,
	GError      **error
);

GMainContext *
matrix_http_get_main_context(
	MatrixHttp *self
);

gboolean
matrix_http_check_url(
	const gchar *url,
	gboolean     allow_insecure_loopback,
	GError     **error
);

const gchar *
matrix_http_get_homeserver(
	MatrixHttp *self
);

gboolean
matrix_http_get_allow_insecure_loopback(
	MatrixHttp *self
);

void
matrix_http_set_access_token(
	MatrixHttp  *self,
	const gchar *access_token
);

gboolean
matrix_http_has_access_token(
	MatrixHttp *self
);

const gchar *
matrix_http_get_user_agent(
	MatrixHttp *self
);

void
matrix_http_set_user_agent(
	MatrixHttp  *self,
	const gchar *user_agent
);

guint64
matrix_http_get_max_response_size(
	MatrixHttp *self
);

void
matrix_http_set_max_response_size(
	MatrixHttp *self,
	guint64     max_response_size
);

guint
matrix_http_get_max_retries(
	MatrixHttp *self
);

void
matrix_http_set_max_retries(
	MatrixHttp *self,
	guint       max_retries
);

gboolean
matrix_http_set_proxy(
	MatrixHttp  *self,
	const gchar *proxy,
	GError     **error
);

const gchar *
matrix_http_get_proxy(
	MatrixHttp *self
);

void
matrix_http_set_timeout(
	MatrixHttp *self,
	guint       seconds
);

guint
matrix_http_get_timeout(
	MatrixHttp *self
);

void
matrix_http_request_async(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *path,
	GHashTable         *query,
	JsonNode           *body,
	MatrixHttpFlags     flags,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

void
matrix_http_request_url_async(
	MatrixHttp         *self,
	const gchar        *method,
	const gchar        *url,
	GHashTable         *form,
	JsonNode           *body,
	MatrixHttpFlags     flags,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

JsonNode *
matrix_http_request_finish(
	MatrixHttp   *self,
	GAsyncResult *result,
	guint        *status,
	GError      **error
);

JsonNode *
matrix_http_request_url_finish(
	MatrixHttp   *self,
	GAsyncResult *result,
	guint        *status,
	GError      **error
);

gchar *
matrix_http_escape_path_segment(
	const gchar *segment
);

gchar *
matrix_http_new_transaction_id(void);

guint
matrix_http_compute_backoff_ms(
	guint   attempt,
	gint64  server_retry_after_ms
);

G_END_DECLS

#endif /* MATRIX_HTTP_H */
