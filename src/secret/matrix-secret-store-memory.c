/* matrix-secret-store-memory.c - in-memory secret store (tests)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

/**
 * MatrixSecretStoreMemory:
 *
 * A #MatrixSecretStore that keeps secrets in wipe-on-free memory for the
 * life of the object.  Nothing persists; meant for tests and ephemeral
 * sessions.
 */
struct _MatrixSecretStoreMemory
{
	GObject     parent_instance;

	GHashTable *secrets;  /* "account\x1fname" -> wipe-on-free GBytes */
};

static void matrix_secret_store_memory_iface_init(MatrixSecretStoreInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixSecretStoreMemory, matrix_secret_store_memory, G_TYPE_OBJECT,
                              G_IMPLEMENT_INTERFACE(MATRIX_TYPE_SECRET_STORE,
                                                    matrix_secret_store_memory_iface_init))

/* Keys cannot contain control characters, so the separator is unambiguous. */
static gchar *
make_key(
	const gchar *account,
	const gchar *name
){
	return g_strconcat(account, "\x1f", name, NULL);
}

static void
memory_store_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GBytes             *value,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixSecretStoreMemory *self;
	g_autoptr(GTask) task = NULL;
	gconstpointer data;
	gsize len;

	self = MATRIX_SECRET_STORE_MEMORY(store);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, memory_store_async);
	data = g_bytes_get_data(value, &len);
	g_hash_table_replace(self->secrets, make_key(account, name), matrix_secure_bytes_new(data, len));
	g_task_return_boolean(task, TRUE);
}

static gboolean
memory_store_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
memory_lookup_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixSecretStoreMemory *self;
	g_autoptr(GTask) task = NULL;
	g_autofree gchar *key = NULL;
	GBytes *value;

	self = MATRIX_SECRET_STORE_MEMORY(store);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, memory_lookup_async);
	key = make_key(account, name);
	value = g_hash_table_lookup(self->secrets, key);

	/* Hand out a copy: the caller's unref must not touch our copy. */
	if (value != NULL)
	{
		gconstpointer data;
		gsize len;

		data = g_bytes_get_data(value, &len);
		g_task_return_pointer(task, matrix_secure_bytes_new(data, len), (GDestroyNotify)g_bytes_unref);
	}
	else
		g_task_return_pointer(task, NULL, NULL);
}

static GBytes *
memory_lookup_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
memory_clear_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixSecretStoreMemory *self;
	g_autoptr(GTask) task = NULL;
	g_autofree gchar *key = NULL;

	self = MATRIX_SECRET_STORE_MEMORY(store);
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, memory_clear_async);
	key = make_key(account, name);
	g_hash_table_remove(self->secrets, key);
	g_task_return_boolean(task, TRUE);
}

static gboolean
memory_clear_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
matrix_secret_store_memory_iface_init(
	MatrixSecretStoreInterface *iface
){
	iface->store_async = memory_store_async;
	iface->store_finish = memory_store_finish;
	iface->lookup_async = memory_lookup_async;
	iface->lookup_finish = memory_lookup_finish;
	iface->clear_async = memory_clear_async;
	iface->clear_finish = memory_clear_finish;
}

static void
matrix_secret_store_memory_finalize(
	GObject *object
){
	MatrixSecretStoreMemory *self;

	self = MATRIX_SECRET_STORE_MEMORY(object);
	g_hash_table_unref(self->secrets);
	G_OBJECT_CLASS(matrix_secret_store_memory_parent_class)->finalize(object);
}

static void
matrix_secret_store_memory_class_init(
	MatrixSecretStoreMemoryClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_secret_store_memory_finalize;
}

static void
matrix_secret_store_memory_init(
	MatrixSecretStoreMemory *self
){
	self->secrets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_bytes_unref);
}

/**
 * matrix_secret_store_memory_new:
 *
 * Creates an empty in-memory secret store.
 *
 * Returns: (transfer full): a new #MatrixSecretStoreMemory
 */
MatrixSecretStoreMemory *
matrix_secret_store_memory_new(void)
{
	return g_object_new(MATRIX_TYPE_SECRET_STORE_MEMORY, NULL);
}
