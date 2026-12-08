/* matrix-discovery.h - homeserver discovery and spec version negotiation
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_DISCOVERY_H
#define MATRIX_DISCOVERY_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "http/matrix-http.h"

G_BEGIN_DECLS

/**
 * MATRIX_DISCOVERY_MAX_WELL_KNOWN_SIZE:
 *
 * Size cap, in bytes, for a `/.well-known/matrix/client` document (64 KiB).
 */
#define MATRIX_DISCOVERY_MAX_WELL_KNOWN_SIZE (64 * 1024)

/**
 * MATRIX_DISCOVERY_MAX_VERSIONS_SIZE:
 *
 * Size cap, in bytes, for a `/_matrix/client/versions` response (256 KiB).
 */
#define MATRIX_DISCOVERY_MAX_VERSIONS_SIZE (256 * 1024)

typedef struct _MatrixServerInfo MatrixServerInfo;

#define MATRIX_TYPE_SERVER_INFO (matrix_server_info_get_type ())

GType
matrix_server_info_get_type(void) G_GNUC_CONST;

MatrixServerInfo *
matrix_server_info_new_from_versions(
	const gchar *base_url,
	JsonNode    *versions,
	GError     **error
);

MatrixServerInfo *
matrix_server_info_ref(
	MatrixServerInfo *self
);

void
matrix_server_info_unref(
	MatrixServerInfo *self
);

const gchar *
matrix_server_info_get_base_url(
	MatrixServerInfo *self
);

const gchar * const *
matrix_server_info_get_versions(
	MatrixServerInfo *self
);

GHashTable *
matrix_server_info_get_unstable_features(
	MatrixServerInfo *self
);

gboolean
matrix_server_info_supports(
	MatrixServerInfo *self,
	const gchar      *version
);

gboolean
matrix_server_info_has_feature(
	MatrixServerInfo *self,
	const gchar      *feature
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixServerInfo, matrix_server_info_unref)

gchar *
matrix_discovery_server_name_from_input(
	const gchar *server_or_user_id,
	GError     **error
);

void
matrix_discovery_resolve_async(
	const gchar        *server_or_user_id,
	gboolean            allow_insecure_loopback,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

void
matrix_discovery_resolve_with_http_async(
	const gchar        *server_or_user_id,
	gboolean            allow_insecure_loopback,
	MatrixHttp         *settings,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

MatrixServerInfo *
matrix_discovery_resolve_finish(
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_DISCOVERY_H */
