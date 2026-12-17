/* matrix-source.c - timers on the context an object was created under
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * g_timeout_add() and g_source_remove() both assume the global default
 * main context. A source attached to any other context is invisible to
 * g_source_remove(), and a GLib source id is only unique inside one
 * context, so the same integer names a different source on the default
 * context. The token below is process-wide. The table holds one
 * reference; matrix_source_remove() drops it after g_source_destroy().
 *
 * The lock is never held across g_source_unref(). Finalising the source
 * runs the wrap's destroy notify, and that notify may remove another
 * source. Holding the lock there deadlocks.
 */

#include "util/matrix-source.h"

typedef struct
{
	GSourceFunc    function;
	gpointer       data;
	GDestroyNotify notify;
	guint          token;
} MatrixSourceWrap;

typedef struct
{
	GSourceOnceFunc function;
	gpointer        data;
	guint           token;
} MatrixSourceOnce;

static GHashTable *live_sources; /* token -> GSource* (owned, no destroy notify) */
static guint       next_token = 1;
static GMutex      source_lock;

static GQuark
context_quark(
	void
){
	return g_quark_from_static_string("matrix-glib-main-context");
}

static void
unref_context(
	gpointer data
){
	g_main_context_unref((GMainContext *)data);
}

static guint
claim_token(
	GSource *source
){
	guint token;

	g_mutex_lock(&source_lock);
	if (live_sources == NULL)
		live_sources = g_hash_table_new(g_direct_hash, g_direct_equal);
	token = next_token++;
	while (token == 0 || g_hash_table_contains(live_sources, GUINT_TO_POINTER(token)))
		token = next_token++;
	g_hash_table_insert(live_sources, GUINT_TO_POINTER(token), source);
	g_mutex_unlock(&source_lock);
	return token;
}

/* Drops the table's reference. Does not destroy: a callback that
 * returned FALSE is destroyed by GLib, which still holds the reference
 * it took for the dispatch. */
static GSource *
steal_source(
	guint source_id
){
	GSource *source;

	source = NULL;
	if (source_id == 0)
		return NULL;
	g_mutex_lock(&source_lock);
	if (live_sources != NULL)
	{
		source = g_hash_table_lookup(live_sources, GUINT_TO_POINTER(source_id));
		if (source != NULL)
			g_hash_table_steal(live_sources, GUINT_TO_POINTER(source_id));
	}
	g_mutex_unlock(&source_lock);
	return source;
}

static void
drop_token(
	guint source_id
){
	GSource *source;

	source = steal_source(source_id);
	if (source != NULL)
		g_source_unref(source);
}

static void
wrap_free(
	gpointer user_data
){
	MatrixSourceWrap *wrap;

	wrap = user_data;
	if (wrap->notify != NULL)
		wrap->notify(wrap->data);
	g_free(wrap);
}

static gboolean
dispatch_repeat(
	gpointer user_data
){
	MatrixSourceWrap *wrap;
	guint token;
	gboolean again;

	wrap = user_data;
	token = wrap->token;
	again = wrap->function(wrap->data);
	/* The callback may have freed its own data, and it may have
	 * removed this token. Do not touch the wrap after a FALSE return:
	 * dropping the table reference can be the last one when this
	 * source was not dispatched with an extra reference. */
	if (!again)
		drop_token(token);
	return again;
}

static void
once_free(
	gpointer user_data
){
	g_free(user_data);
}

static gboolean
dispatch_once(
	gpointer user_data
){
	MatrixSourceOnce *once;
	guint token;

	once = user_data;
	token = once->token;
	once->function(once->data);
	drop_token(token);
	return G_SOURCE_REMOVE;
}

static guint
attach_repeat(
	GMainContext  *context,
	GSource       *source,
	gint           priority,
	GSourceFunc    function,
	gpointer       data,
	GDestroyNotify notify
){
	MatrixSourceWrap *wrap;
	guint token;

	wrap = g_new0(MatrixSourceWrap, 1);
	wrap->function = function;
	wrap->data = data;
	wrap->notify = notify;
	g_source_set_priority(source, priority);
	g_source_set_callback(source, dispatch_repeat, wrap, wrap_free);
	/* The token is stored before attach. Another thread can iterate
	 * this context as soon as the source is attached. */
	token = claim_token(source);
	wrap->token = token;
	g_source_attach(source, context);
	return token;
}

void
matrix_context_capture(
	GObject *object
){
	GMainContext *context;

	g_return_if_fail(G_IS_OBJECT(object));
	context = g_main_context_ref_thread_default();
	g_object_set_qdata_full(object, context_quark(), context, unref_context);
}

void
matrix_context_release(
	GObject *object
){
	GMainContext *context;

	g_return_if_fail(G_IS_OBJECT(object));
	context = g_object_steal_qdata(object, context_quark());
	if (context != NULL)
		g_main_context_unref(context);
}

/*
 * matrix_context_adopt:
 * Points @object at @context instead of the context it captured.  Used by
 * the constructors of objects that belong to a MatrixClient, so they
 * schedule on the client's context whichever context was thread-default
 * while they were made.  Call it before anything is scheduled for @object.
 */
void
matrix_context_adopt(
	GObject      *object,
	GMainContext *context
){
	g_return_if_fail(G_IS_OBJECT(object));
	if (context == NULL)
		context = g_main_context_default();
	g_object_set_qdata_full(object, context_quark(), g_main_context_ref(context), unref_context);
}

GMainContext *
matrix_context_of(
	GObject *object
){
	GMainContext *context;

	if (!G_IS_OBJECT(object))
		return g_main_context_get_thread_default();
	context = g_object_get_qdata(object, context_quark());
	if (context != NULL)
		return context;
	return g_main_context_get_thread_default();
}

guint
matrix_timeout_add(
	GMainContext *context,
	guint         interval_ms,
	GSourceFunc   function,
	gpointer      data
){
	g_return_val_if_fail(function != NULL, 0);
	return attach_repeat(context, g_timeout_source_new(interval_ms), G_PRIORITY_DEFAULT, function, data, NULL);
}

guint
matrix_timeout_add_seconds(
	GMainContext *context,
	guint         interval,
	GSourceFunc   function,
	gpointer      data
){
	g_return_val_if_fail(function != NULL, 0);
	return attach_repeat(context, g_timeout_source_new_seconds(interval), G_PRIORITY_DEFAULT, function, data, NULL);
}

guint
matrix_timeout_add_once(
	GMainContext   *context,
	guint           interval_ms,
	GSourceOnceFunc function,
	gpointer        data
){
	MatrixSourceOnce *once;
	GSource *source;
	guint token;

	g_return_val_if_fail(function != NULL, 0);
	once = g_new0(MatrixSourceOnce, 1);
	once->function = function;
	once->data = data;
	source = g_timeout_source_new(interval_ms);
	g_source_set_callback(source, dispatch_once, once, once_free);
	token = claim_token(source);
	once->token = token;
	g_source_attach(source, context);
	return token;
}

guint
matrix_idle_add(
	GMainContext *context,
	GSourceFunc   function,
	gpointer      data
){
	g_return_val_if_fail(function != NULL, 0);
	return attach_repeat(context, g_idle_source_new(), G_PRIORITY_DEFAULT_IDLE, function, data, NULL);
}

guint
matrix_idle_add_full(
	GMainContext  *context,
	gint           priority,
	GSourceFunc    function,
	gpointer       data,
	GDestroyNotify notify
){
	g_return_val_if_fail(function != NULL, 0);
	return attach_repeat(context, g_idle_source_new(), priority, function, data, notify);
}

gboolean
matrix_source_remove(
	guint source_id
){
	GSource *source;

	source = steal_source(source_id);
	if (source == NULL)
		return FALSE;
	g_source_destroy(source);
	g_source_unref(source);
	return TRUE;
}
