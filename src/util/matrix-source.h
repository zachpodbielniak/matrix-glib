/* matrix-source.h - timers on the context an object was created under
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed. Declared without G_GNUC_INTERNAL because the MatrixRTC
 * library calls these from its own shared object, the same way it calls
 * matrix_client_update_delayed_event_internal().
 *
 * g_timeout_add(), g_idle_add() and g_source_attach(source, NULL) attach
 * to the global default main context. Pushing a thread-default context
 * does not redirect them. An embedder that iterates only its own context
 * never sees those sources: sync never retries, a send never retries, a
 * verification never times out.
 *
 * Each object calls matrix_context_capture() from its instance init
 * (g_main_context_ref_thread_default()) and matrix_context_release() from
 * dispose, after its sources are gone. Scheduling passes
 * matrix_context_of(). The helpers return a token for
 * matrix_source_remove(), not a GLib source id: ids restart at 1 in
 * every context, and g_source_remove() searches the global default only.
 */

#ifndef MATRIX_SOURCE_H
#define MATRIX_SOURCE_H

#include <glib-object.h>

G_BEGIN_DECLS

void matrix_context_capture(GObject *object);
void matrix_context_release(GObject *object);

/* Replaces what matrix_context_capture() recorded for @object with
 * @context (NULL: the global default). A MatrixClient and everything
 * built from it run on the client's main context (its MatrixHttp's
 * main-context), which need not be thread-default while they are
 * constructed: their constructors call this right after g_object_new(),
 * before anything is scheduled. */
void matrix_context_adopt(GObject *object, GMainContext *context);

/* The context captured for @object, or the thread-default when @object
 * never captured one (NULL means the global default, as g_source_attach
 * uses it). The pointer is not a new reference. */
GMainContext *matrix_context_of(GObject *object);

guint matrix_timeout_add(GMainContext *context, guint interval_ms,
                          GSourceFunc function, gpointer data);
guint matrix_timeout_add_seconds(GMainContext *context, guint interval,
                                 GSourceFunc function, gpointer data);
guint matrix_timeout_add_once(GMainContext *context, guint interval_ms,
                              GSourceOnceFunc function, gpointer data);
guint matrix_idle_add(GMainContext *context, GSourceFunc function,
                      gpointer data);
guint matrix_idle_add_full(GMainContext *context, gint priority,
                           GSourceFunc function, gpointer data,
                           GDestroyNotify notify);

/* Destroys the source a helper returned. Zero is a no-op, so
 * g_clear_handle_id(&id, matrix_source_remove) is safe. Returns TRUE
 * when a source was found. */
gboolean matrix_source_remove(guint source_id);

G_END_DECLS

#endif /* MATRIX_SOURCE_H */
