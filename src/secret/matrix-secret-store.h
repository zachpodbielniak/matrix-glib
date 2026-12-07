/* matrix-secret-store.h - storage for tokens and keys
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SECRET_STORE_H
#define MATRIX_SECRET_STORE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>

G_BEGIN_DECLS

/**
 * MATRIX_SECRET_STORE_MAX_VALUE:
 *
 * Largest secret value accepted by any #MatrixSecretStore (1 MiB).
 */
#define MATRIX_SECRET_STORE_MAX_VALUE (1024 * 1024)

/**
 * MATRIX_SECRET_STORE_MAX_KEY_LEN:
 *
 * Longest account id or secret name accepted, in bytes.
 */
#define MATRIX_SECRET_STORE_MAX_KEY_LEN (255)

#define MATRIX_TYPE_SECRET_STORE (matrix_secret_store_get_type ())

G_DECLARE_INTERFACE(MatrixSecretStore, matrix_secret_store, MATRIX, SECRET_STORE, GObject)

/**
 * MatrixSecretStoreInterface:
 * @parent_iface: the parent interface
 * @store_async: implements matrix_secret_store_store_async()
 * @store_finish: implements matrix_secret_store_store_finish()
 * @lookup_async: implements matrix_secret_store_lookup_async()
 * @lookup_finish: implements matrix_secret_store_lookup_finish()
 * @clear_async: implements matrix_secret_store_clear_async()
 * @clear_finish: implements matrix_secret_store_clear_finish()
 *
 * Stores secrets (access and refresh tokens, the local store key, pickle
 * keys) keyed by an account id and a secret name.  Values are opaque
 * bytes.  Implementations never log values.  The wrappers validate the
 * keys and the value size before an implementation sees them.
 */
struct _MatrixSecretStoreInterface
{
	GTypeInterface parent_iface;

	void (*store_async)(MatrixSecretStore *self, const gchar *account, const gchar *name, GBytes *value,
	                    GCancellable *cancellable, GAsyncReadyCallback callback, gpointer user_data);
	gboolean (*store_finish)(MatrixSecretStore *self, GAsyncResult *result, GError **error);
	void (*lookup_async)(MatrixSecretStore *self, const gchar *account, const gchar *name,
	                     GCancellable *cancellable, GAsyncReadyCallback callback, gpointer user_data);
	GBytes *(*lookup_finish)(MatrixSecretStore *self, GAsyncResult *result, GError **error);
	void (*clear_async)(MatrixSecretStore *self, const gchar *account, const gchar *name,
	                    GCancellable *cancellable, GAsyncReadyCallback callback, gpointer user_data);
	gboolean (*clear_finish)(MatrixSecretStore *self, GAsyncResult *result, GError **error);
};

void
matrix_secret_store_store_async(
	MatrixSecretStore  *self,
	const gchar        *account,
	const gchar        *name,
	GBytes             *value,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_secret_store_store_finish(
	MatrixSecretStore *self,
	GAsyncResult      *result,
	GError           **error
);

void
matrix_secret_store_lookup_async(
	MatrixSecretStore  *self,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GBytes *
matrix_secret_store_lookup_finish(
	MatrixSecretStore *self,
	GAsyncResult      *result,
	GError           **error
);

void
matrix_secret_store_clear_async(
	MatrixSecretStore  *self,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_secret_store_clear_finish(
	MatrixSecretStore *self,
	GAsyncResult      *result,
	GError           **error
);

gboolean
matrix_secret_store_check_key(
	const gchar *account,
	const gchar *name,
	GError     **error
);

G_END_DECLS

#endif /* MATRIX_SECRET_STORE_H */
