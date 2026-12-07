/* matrix-secret-store-libsecret.c - secret store on the desktop keyring
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Secrets go to the Secret Service (GNOME Keyring, KeePassXC, ...) under
 * the "org.lattice.Matrix" schema.  Values travel as SecretValue (which
 * libsecret keeps in non-pageable memory) and come back as wipe-on-free
 * GBytes.  Errors from the Secret Service are reported without the
 * value, which never reaches a log.
 */

#include "matrix-glib.h"

#include <libsecret/secret.h>

/**
 * MatrixSecretStoreLibsecret:
 *
 * The default #MatrixSecretStore: the user's Secret Service keyring via
 * libsecret, schema %MATRIX_SECRET_SCHEMA_NAME with the attributes
 * `account` and `name`.
 */
struct _MatrixSecretStoreLibsecret
{
	GObject parent_instance;
};

static void matrix_secret_store_libsecret_iface_init(MatrixSecretStoreInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixSecretStoreLibsecret, matrix_secret_store_libsecret, G_TYPE_OBJECT,
                              G_IMPLEMENT_INTERFACE(MATRIX_TYPE_SECRET_STORE,
                                                    matrix_secret_store_libsecret_iface_init))

static const SecretSchema *
get_schema(void)
{
	static const SecretSchema schema = {
		MATRIX_SECRET_SCHEMA_NAME, SECRET_SCHEMA_NONE,
		{
			{ "account", SECRET_SCHEMA_ATTRIBUTE_STRING },
			{ "name", SECRET_SCHEMA_ATTRIBUTE_STRING },
			{ NULL, 0 }
		},
		0, NULL, NULL, NULL, NULL, NULL, NULL, NULL
	};

	return &schema;
}

/* Wraps a libsecret error without leaking anything but its message. */
static GError *
wrap_error(
	GError      *error,
	const gchar *what
){
	GError *wrapped;

	if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		return error;
	wrapped = g_error_new(MATRIX_ERROR, MATRIX_ERROR_STORE, "Keyring %s failed: %s", what, error->message);
	g_error_free(error);
	return wrapped;
}

static void
on_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	if (!secret_password_store_finish(result, &error))
		g_task_return_error(task, wrap_error(error, "store"));
	else
		g_task_return_boolean(task, TRUE);
}

static void
libsecret_store_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GBytes             *value,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;
	SecretValue *secret;
	g_autofree gchar *label = NULL;
	gconstpointer data;
	gsize len;

	task = g_task_new(store, cancellable, callback, user_data);
	g_task_set_source_tag(task, libsecret_store_async);
	data = g_bytes_get_data(value, &len);
	secret = secret_value_new(data != NULL ? data : "", (gssize)len, "application/octet-stream");
	label = g_strdup_printf("Matrix secret %s for %s", name, account);
	secret_password_store_binary(get_schema(), SECRET_COLLECTION_DEFAULT, label, secret, cancellable,
	                             on_stored, task, "account", account, "name", name, NULL);
	secret_value_unref(secret);
}

static gboolean
libsecret_store_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
on_looked_up(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	SecretValue *secret;
	GError *error;
	const gchar *data;
	gsize len;

	task = G_TASK(user_data);
	error = NULL;
	secret = secret_password_lookup_binary_finish(result, &error);
	if (secret == NULL)
	{
		if (error != NULL)
			g_task_return_error(task, wrap_error(error, "lookup"));
		else
			g_task_return_pointer(task, NULL, NULL);
		return;
	}
	data = secret_value_get(secret, &len);
	if (len > MATRIX_SECRET_STORE_MAX_VALUE)
	{
		secret_value_unref(secret);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
		                        "Keyring item is larger than any secret matrix-glib stores");
		return;
	}
	g_task_return_pointer(task, matrix_secure_bytes_new(data, len), (GDestroyNotify)g_bytes_unref);
	secret_value_unref(secret);
}

static void
libsecret_lookup_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	task = g_task_new(store, cancellable, callback, user_data);
	g_task_set_source_tag(task, libsecret_lookup_async);
	secret_password_lookup(get_schema(), cancellable, on_looked_up, task,
	                       "account", account, "name", name, NULL);
}

static GBytes *
libsecret_lookup_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
on_cleared(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	/* FALSE without an error means "nothing to remove": success. */
	if (!secret_password_clear_finish(result, &error) && error != NULL)
		g_task_return_error(task, wrap_error(error, "clear"));
	else
		g_task_return_boolean(task, TRUE);
}

static void
libsecret_clear_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;

	task = g_task_new(store, cancellable, callback, user_data);
	g_task_set_source_tag(task, libsecret_clear_async);
	secret_password_clear(get_schema(), cancellable, on_cleared, task,
	                      "account", account, "name", name, NULL);
}

static gboolean
libsecret_clear_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
matrix_secret_store_libsecret_iface_init(
	MatrixSecretStoreInterface *iface
){
	iface->store_async = libsecret_store_async;
	iface->store_finish = libsecret_store_finish;
	iface->lookup_async = libsecret_lookup_async;
	iface->lookup_finish = libsecret_lookup_finish;
	iface->clear_async = libsecret_clear_async;
	iface->clear_finish = libsecret_clear_finish;
}

static void
matrix_secret_store_libsecret_class_init(
	MatrixSecretStoreLibsecretClass *klass
){
	(void)klass;
}

static void
matrix_secret_store_libsecret_init(
	MatrixSecretStoreLibsecret *self
){
	(void)self;
}

/**
 * matrix_secret_store_libsecret_new:
 *
 * Creates a store backed by the user's Secret Service keyring.  Nothing
 * is contacted until the first operation.
 *
 * Returns: (transfer full): a new #MatrixSecretStoreLibsecret
 */
MatrixSecretStoreLibsecret *
matrix_secret_store_libsecret_new(void)
{
	return g_object_new(MATRIX_TYPE_SECRET_STORE_LIBSECRET, NULL);
}
