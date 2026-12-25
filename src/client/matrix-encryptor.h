/* matrix-encryptor.h - the hook that encrypts outgoing room events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ENCRYPTOR_H
#define MATRIX_ENCRYPTOR_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "rooms/matrix-room.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_ENCRYPTOR (matrix_encryptor_get_type ())

G_DECLARE_INTERFACE(MatrixEncryptor, matrix_encryptor, MATRIX, ENCRYPTOR, GObject)

/**
 * MatrixEncryptorInterface:
 * @parent_iface: the parent interface
 * @encrypt_async: implements matrix_encryptor_encrypt_async()
 * @encrypt_finish: implements matrix_encryptor_encrypt_finish()
 * @process_event: implements matrix_encryptor_process_event() (optional)
 *
 * Encrypts the content of an outgoing room event for an encrypted room.
 * The E2EE layer (Megolm sessions, key sharing) implements this; the
 * send queue never sends plaintext to an encrypted room, so without an
 * encryptor such sends fail with %MATRIX_ERROR_UNTRUSTED.
 *
 * An implementation never returns ciphertext a recipient could have been
 * given the key for but was not because a request failed: it fails, with
 * %MATRIX_ERROR_HTTP (or the server's
 * %MATRIX_SERVER_ERROR_LIMIT_EXCEEDED) if trying again may help.  The send
 * queue tries those again; every other error fails the event at once.
 */
struct _MatrixEncryptorInterface
{
	GTypeInterface parent_iface;

	void (*encrypt_async)(MatrixEncryptor *self, MatrixRoom *room, const gchar *event_type,
	                      JsonObject *content, GCancellable *cancellable,
	                      GAsyncReadyCallback callback, gpointer user_data);
	JsonObject *(*encrypt_finish)(MatrixEncryptor *self, GAsyncResult *result, GError **error);
	void (*process_event)(MatrixEncryptor *self, MatrixRoom *room, MatrixEvent *event, gboolean live);
};

void
matrix_encryptor_encrypt_async(
	MatrixEncryptor    *self,
	MatrixRoom         *room,
	const gchar        *event_type,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

JsonObject *
matrix_encryptor_encrypt_finish(
	MatrixEncryptor *self,
	GAsyncResult    *result,
	GError         **error
);

void
matrix_encryptor_process_event(
	MatrixEncryptor *self,
	MatrixRoom      *room,
	MatrixEvent     *event,
	gboolean         live
);

G_END_DECLS

#endif /* MATRIX_ENCRYPTOR_H */
