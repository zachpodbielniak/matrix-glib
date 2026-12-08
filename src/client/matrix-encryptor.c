/* matrix-encryptor.c - the hook that encrypts outgoing room events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

G_DEFINE_INTERFACE(MatrixEncryptor, matrix_encryptor, G_TYPE_OBJECT)

static void
matrix_encryptor_default_init(
	MatrixEncryptorInterface *iface
){
}

/**
 * matrix_encryptor_encrypt_async:
 * @self: a #MatrixEncryptor
 * @room: the encrypted room
 * @event_type: the plaintext event type
 * @content: the plaintext content (do not modify)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Encrypts @content for @room.  Complete with
 * matrix_encryptor_encrypt_finish().
 */
void
matrix_encryptor_encrypt_async(
	MatrixEncryptor    *self,
	MatrixRoom         *room,
	const gchar        *event_type,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixEncryptorInterface *iface;

	g_return_if_fail(MATRIX_IS_ENCRYPTOR(self));
	g_return_if_fail(MATRIX_IS_ROOM(room));
	g_return_if_fail(event_type != NULL);
	g_return_if_fail(content != NULL);

	iface = MATRIX_ENCRYPTOR_GET_IFACE(self);
	if (iface->encrypt_async == NULL)
	{
		g_task_report_new_error(self, callback, user_data, matrix_encryptor_encrypt_async, MATRIX_ERROR,
		                        MATRIX_ERROR_NOT_SUPPORTED, "The encryptor does not implement encrypt");
		return;
	}
	iface->encrypt_async(self, room, event_type, content, cancellable, callback, user_data);
}

/**
 * matrix_encryptor_encrypt_finish:
 * @self: a #MatrixEncryptor
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_encryptor_encrypt_async().
 *
 * Returns: (transfer full) (nullable): the `m.room.encrypted` content,
 *   or %NULL with @error set
 */
JsonObject *
matrix_encryptor_encrypt_finish(
	MatrixEncryptor *self,
	GAsyncResult    *result,
	GError         **error
){
	MatrixEncryptorInterface *iface;

	g_return_val_if_fail(MATRIX_IS_ENCRYPTOR(self), NULL);
	g_return_val_if_fail(G_IS_ASYNC_RESULT(result), NULL);

	if (g_async_result_is_tagged(result, matrix_encryptor_encrypt_async))
		return g_task_propagate_pointer(G_TASK(result), error);
	iface = MATRIX_ENCRYPTOR_GET_IFACE(self);
	if (iface->encrypt_finish == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                    "The encryptor does not implement encrypt_finish");
		return NULL;
	}
	return iface->encrypt_finish(self, result, error);
}

/**
 * matrix_encryptor_process_event:
 * @self: a #MatrixEncryptor
 * @room: the room @event belongs to
 * @event: a timeline event as it enters the timeline (live, restored or
 *   paginated); untrusted
 * @live: whether @event arrived through sync (as opposed to the store or
 *   back-pagination)
 *
 * Lets the E2EE layer see every timeline event before frontends do: it
 * decrypts each #MatrixEncryptedEvent (attaching the plaintext and its
 * verification status) and picks up in-room verification messages.  An
 * encryptor without this hook ignores the call.
 */
void
matrix_encryptor_process_event(
	MatrixEncryptor *self,
	MatrixRoom      *room,
	MatrixEvent     *event,
	gboolean         live
){
	MatrixEncryptorInterface *iface;

	g_return_if_fail(MATRIX_IS_ENCRYPTOR(self));
	g_return_if_fail(MATRIX_IS_ROOM(room));
	g_return_if_fail(MATRIX_IS_EVENT(event));

	iface = MATRIX_ENCRYPTOR_GET_IFACE(self);
	if (iface->process_event != NULL)
		iface->process_event(self, room, event, live);
}
