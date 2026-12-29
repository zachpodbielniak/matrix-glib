/* matrix-client-private.h - internal request helpers of MatrixClient
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed; everything here is G_GNUC_INTERNAL.  The client API is
 * spread over several source files (account management, push rules,
 * threads, emote packs, ...); they share the client's task plumbing
 * through these functions: a GTask on the client whose result is the
 * response JsonNode (or an error).
 */

#ifndef MATRIX_CLIENT_PRIVATE_H
#define MATRIX_CLIENT_PRIVATE_H

#include "matrix-glib.h"

G_BEGIN_DECLS

/* Sends @method @path (+ @query, + @body, consumed) as the client and
 * completes a task tagged @tag with the response node. */
G_GNUC_INTERNAL void
matrix_client_request_internal(
	MatrixClient       *self,
	gpointer            tag,
	const gchar        *method,
	const gchar        *path,
	GHashTable         *query,
	JsonObject         *body,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

/* The set_presence value /sync carries, or NULL (matrix_client_set_sync_presence()). */
G_GNUC_INTERNAL const gchar *
matrix_client_get_sync_presence_param_internal(
	MatrixClient *self
);

/* The response node of a task started by matrix_client_request_internal(). */
G_GNUC_INTERNAL JsonNode *
matrix_client_finish_node_internal(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

/* TRUE when the request of matrix_client_request_internal() succeeded. */
G_GNUC_INTERNAL gboolean
matrix_client_finish_boolean_internal(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

/* Changes @content, account data as the server has it, in place. */
typedef void (*MatrixAccountDataUpdate)(JsonObject *content, gpointer data);

/* Changes one global account data type: reads it from the server, runs
 * @update on it and writes it back, one update of a type after another.
 * Completes a task like matrix_client_set_account_data_async(). */
G_GNUC_INTERNAL void
matrix_client_update_account_data_internal(
	MatrixClient           *self,
	const gchar            *event_type,
	MatrixAccountDataUpdate update,
	gpointer                data,
	GDestroyNotify          data_free,
	GCancellable           *cancellable,
	GAsyncReadyCallback     callback,
	gpointer                user_data
);

/* FALSE (and the callback reported with an error) when not logged in. */
G_GNUC_INTERNAL gboolean
matrix_client_check_logged_in_internal(
	MatrixClient       *self,
	gpointer            tag,
	GAsyncReadyCallback callback,
	gpointer            user_data
);


G_GNUC_INTERNAL GPtrArray *
matrix_client_get_index_queue_internal(
	MatrixClient   *self,
	GDestroyNotify  free_func
);

G_GNUC_INTERNAL guint *
matrix_client_get_index_flush_id_internal(
	MatrixClient *self
);

G_GNUC_INTERNAL struct _MatrixIndexWorker *
matrix_client_get_index_worker_internal(
	MatrixClient *self
);

G_GNUC_INTERNAL void
matrix_client_index_purge_internal(
	MatrixClient *self,
	const gchar  *room_id,
	gboolean      encrypted_only
);

/*
 * matrix_client_update_delayed_event_internal:
 *
 * matrix_client_update_delayed_event_async() with the HTTP flags given
 * (the RTC session's upkeep passes %MATRIX_HTTP_FLAG_NO_RETRY: a
 * restart every few seconds must not queue behind a rate limit).  An
 * HTTP 404 fails with %MATRIX_SERVER_ERROR_NOT_FOUND even without an
 * `errcode`.  Finish with matrix_client_update_delayed_event_finish().
 */
void matrix_client_update_delayed_event_internal(MatrixClient *self, const gchar *delay_id,
                                                 MatrixDelayedAction action, MatrixHttpFlags flags,
                                                 GCancellable *cancellable, GAsyncReadyCallback callback,
                                                 gpointer user_data);

G_GNUC_INTERNAL void
matrix_client_unindex_event_internal(
	MatrixClient *self,
	const gchar  *room_id,
	const gchar  *event_id
);

G_GNUC_INTERNAL void
matrix_send_queue_wake_internal(
	MatrixSendQueue *self
);

G_END_DECLS

#endif /* MATRIX_CLIENT_PRIVATE_H */
