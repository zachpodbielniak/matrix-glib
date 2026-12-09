/* matrix-thread.h - threads, relations and event context
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_THREAD_H
#define MATRIX_THREAD_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "rooms/matrix-room.h"

G_BEGIN_DECLS

/**
 * MATRIX_THREAD_MAX_REPLIES:
 *
 * The most replies a #MatrixThread keeps loaded.
 */
#define MATRIX_THREAD_MAX_REPLIES (10000)

/**
 * MatrixThreadInclude:
 * @MATRIX_THREAD_INCLUDE_ALL: every thread of the room
 * @MATRIX_THREAD_INCLUDE_PARTICIPATED: threads the user started or
 *   replied to
 *
 * Which threads `GET /rooms/{roomId}/threads` lists.
 */
typedef enum
{
	MATRIX_THREAD_INCLUDE_ALL,
	MATRIX_THREAD_INCLUDE_PARTICIPATED
} MatrixThreadInclude;

GType
matrix_thread_include_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_THREAD_INCLUDE (matrix_thread_include_get_type ())

#define MATRIX_TYPE_THREAD (matrix_thread_get_type ())

G_DECLARE_FINAL_TYPE(MatrixThread, matrix_thread, MATRIX, THREAD, GObject)

const gchar *
matrix_thread_get_root_id(
	MatrixThread *self
);

MatrixRoom *
matrix_thread_get_room(
	MatrixThread *self
);

MatrixEvent *
matrix_thread_get_root_event(
	MatrixThread *self
);

MatrixEvent *
matrix_thread_get_latest_event(
	MatrixThread *self
);

guint
matrix_thread_get_count(
	MatrixThread *self
);

gboolean
matrix_thread_get_participated(
	MatrixThread *self
);

void
matrix_thread_get_unread_counts(
	MatrixThread *self,
	guint        *notifications,
	guint        *highlights
);

gboolean
matrix_thread_can_paginate(
	MatrixThread *self
);

void
matrix_thread_paginate_async(
	MatrixThread       *self,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_thread_paginate_finish(
	MatrixThread *self,
	GAsyncResult *result,
	GError      **error
);

/* ── Room API ────────────────────────────────────────────────────────── */

MatrixThread *
matrix_room_get_thread(
	MatrixRoom  *self,
	const gchar *root_id
);

GListModel *
matrix_room_get_threads(
	MatrixRoom *self
);

void
matrix_room_get_thread_notification_counts(
	MatrixRoom  *self,
	const gchar *thread_id,
	guint       *notifications,
	guint       *highlights
);

void
matrix_room_list_threads_async(
	MatrixRoom         *self,
	MatrixThreadInclude include,
	const gchar        *from,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GListModel *
matrix_room_list_threads_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	gchar       **next_batch,
	GError      **error
);

void
matrix_room_get_relations_async(
	MatrixRoom         *self,
	const gchar        *event_id,
	const gchar        *rel_type,
	const gchar        *event_type,
	const gchar        *from,
	guint               limit,
	gboolean            recurse,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GListModel *
matrix_room_get_relations_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	gchar       **next_batch,
	GError      **error
);

void
matrix_room_get_event_context_async(
	MatrixRoom         *self,
	const gchar        *event_id,
	guint               limit,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

GListModel *
matrix_room_get_event_context_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	guint        *position,
	gchar       **start,
	gchar       **end,
	GError      **error
);

/**
 * MATRIX_ROOM_MAX_MEMBERS_LOADED:
 *
 * The most member events matrix_room_load_members_async() takes from
 * one answer.
 */
#define MATRIX_ROOM_MAX_MEMBERS_LOADED (100000)

void
matrix_room_load_members_async(
	MatrixRoom         *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gint
matrix_room_load_members_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_THREAD_H */
