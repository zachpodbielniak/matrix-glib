/* matrix-secret-store.c - storage for tokens and keys
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

#include <string.h>

/**
 * MatrixSecretStore:
 *
 * Where matrix-glib keeps secrets that must survive a restart: access
 * and refresh tokens, the SQLCipher store key, pickle keys.  Backends:
 * #MatrixSecretStoreLibsecret (the desktop keyring, the default),
 * #MatrixSecretStorePassphrase (an encrypted file, for systems without a
 * keyring) and #MatrixSecretStoreMemory (tests).
 */

G_DEFINE_INTERFACE(MatrixSecretStore, matrix_secret_store, G_TYPE_OBJECT)

static void
matrix_secret_store_default_init(
	MatrixSecretStoreInterface *iface
){
	(void)iface;
}

/**
 * matrix_secret_store_check_key:
 * @account: an account id, e.g. a user id
 * @name: a secret name, e.g. `access_token`
 * @error: return location for a #GError
 *
 * Validates a (account, name) key: both non-empty, at most
 * %MATRIX_SECRET_STORE_MAX_KEY_LEN bytes of valid UTF-8 without control
 * characters.
 *
 * Returns: %TRUE if the key is acceptable
 */
gboolean
matrix_secret_store_check_key(
	const gchar *account,
	const gchar *name,
	GError     **error
){
	const gchar *parts[2];
	guint i;

	parts[0] = account;
	parts[1] = name;
	for (i = 0; i < 2; i++)
	{
		const gchar *p;
		gsize len;

		if (parts[i] == NULL)
			goto invalid;
		len = strlen(parts[i]);
		if (len == 0 || len > MATRIX_SECRET_STORE_MAX_KEY_LEN || !g_utf8_validate(parts[i], (gssize)len, NULL))
			goto invalid;
		for (p = parts[i]; *p != '\0'; p++)
			if ((guchar)*p < 0x20 || (guchar)*p == 0x7f)
				goto invalid;
	}
	return TRUE;

invalid:
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
	                    "Secret account and name must be non-empty printable UTF-8 of at most 255 bytes");
	return FALSE;
}

/**
 * matrix_secret_store_store_async:
 * @self: a #MatrixSecretStore
 * @account: the account id
 * @name: the secret name
 * @value: the secret (at most %MATRIX_SECRET_STORE_MAX_VALUE bytes)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the secret is stored
 * @user_data: data for @callback
 *
 * Stores (or replaces) a secret.
 */
void
matrix_secret_store_store_async(
	MatrixSecretStore  *self,
	const gchar        *account,
	const gchar        *name,
	GBytes             *value,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixSecretStoreInterface *iface;
	GError *error;

	g_return_if_fail(MATRIX_IS_SECRET_STORE(self));
	g_return_if_fail(value != NULL);

	error = NULL;
	if (!matrix_secret_store_check_key(account, name, &error))
	{
		g_task_report_error(self, callback, user_data, matrix_secret_store_store_async, error);
		return;
	}
	if (g_bytes_get_size(value) > MATRIX_SECRET_STORE_MAX_VALUE)
	{
		g_task_report_new_error(self, callback, user_data, matrix_secret_store_store_async,
		                        MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Secret value is too large");
		return;
	}
	iface = MATRIX_SECRET_STORE_GET_IFACE(self);
	if (iface->store_async == NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_secret_store_store_async,
		                        MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "%s does not implement store", G_OBJECT_TYPE_NAME(self));
		return;
	}
	iface->store_async(self, account, name, value, cancellable, callback, user_data);
}

/**
 * matrix_secret_store_store_finish:
 * @self: a #MatrixSecretStore
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_secret_store_store_async().
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_secret_store_store_finish(
	MatrixSecretStore *self,
	GAsyncResult      *result,
	GError           **error
){
	MatrixSecretStoreInterface *iface;

	g_return_val_if_fail(MATRIX_IS_SECRET_STORE(self), FALSE);
	if (g_async_result_is_tagged(result, matrix_secret_store_store_async))
		return g_task_propagate_boolean(G_TASK(result), error);
	iface = MATRIX_SECRET_STORE_GET_IFACE(self);
	return iface->store_finish(self, result, error);
}

/**
 * matrix_secret_store_lookup_async:
 * @self: a #MatrixSecretStore
 * @account: the account id
 * @name: the secret name
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the lookup completes
 * @user_data: data for @callback
 *
 * Looks a secret up.
 */
void
matrix_secret_store_lookup_async(
	MatrixSecretStore  *self,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixSecretStoreInterface *iface;
	GError *error;

	g_return_if_fail(MATRIX_IS_SECRET_STORE(self));

	error = NULL;
	if (!matrix_secret_store_check_key(account, name, &error))
	{
		g_task_report_error(self, callback, user_data, matrix_secret_store_lookup_async, error);
		return;
	}
	iface = MATRIX_SECRET_STORE_GET_IFACE(self);
	if (iface->lookup_async == NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_secret_store_lookup_async,
		                        MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "%s does not implement lookup", G_OBJECT_TYPE_NAME(self));
		return;
	}
	iface->lookup_async(self, account, name, cancellable, callback, user_data);
}

/**
 * matrix_secret_store_lookup_finish:
 * @self: a #MatrixSecretStore
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_secret_store_lookup_async().  A missing secret is not an
 * error: the result is %NULL with @error unset.
 *
 * Returns: (transfer full) (nullable): the secret as a wipe-on-free
 *   #GBytes, or %NULL if absent or on error
 */
GBytes *
matrix_secret_store_lookup_finish(
	MatrixSecretStore *self,
	GAsyncResult      *result,
	GError           **error
){
	MatrixSecretStoreInterface *iface;

	g_return_val_if_fail(MATRIX_IS_SECRET_STORE(self), NULL);
	if (g_async_result_is_tagged(result, matrix_secret_store_lookup_async))
		return g_task_propagate_pointer(G_TASK(result), error);
	iface = MATRIX_SECRET_STORE_GET_IFACE(self);
	return iface->lookup_finish(self, result, error);
}

/**
 * matrix_secret_store_clear_async:
 * @self: a #MatrixSecretStore
 * @account: the account id
 * @name: the secret name
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the secret is removed
 * @user_data: data for @callback
 *
 * Removes a secret.  Removing a missing secret succeeds.
 */
void
matrix_secret_store_clear_async(
	MatrixSecretStore  *self,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixSecretStoreInterface *iface;
	GError *error;

	g_return_if_fail(MATRIX_IS_SECRET_STORE(self));

	error = NULL;
	if (!matrix_secret_store_check_key(account, name, &error))
	{
		g_task_report_error(self, callback, user_data, matrix_secret_store_clear_async, error);
		return;
	}
	iface = MATRIX_SECRET_STORE_GET_IFACE(self);
	if (iface->clear_async == NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_secret_store_clear_async,
		                        MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "%s does not implement clear", G_OBJECT_TYPE_NAME(self));
		return;
	}
	iface->clear_async(self, account, name, cancellable, callback, user_data);
}

/**
 * matrix_secret_store_clear_finish:
 * @self: a #MatrixSecretStore
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_secret_store_clear_async().
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_secret_store_clear_finish(
	MatrixSecretStore *self,
	GAsyncResult      *result,
	GError           **error
){
	MatrixSecretStoreInterface *iface;

	g_return_val_if_fail(MATRIX_IS_SECRET_STORE(self), FALSE);
	if (g_async_result_is_tagged(result, matrix_secret_store_clear_async))
		return g_task_propagate_boolean(G_TASK(result), error);
	iface = MATRIX_SECRET_STORE_GET_IFACE(self);
	return iface->clear_finish(self, result, error);
}
