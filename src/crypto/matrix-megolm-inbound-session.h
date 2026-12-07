/* matrix-megolm-inbound-session.h - abstract inbound Megolm session
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MATRIX_MEGOLM_INBOUND_SESSION_H
#define MATRIX_MEGOLM_INBOUND_SESSION_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "core/matrix-types.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_MEGOLM_INBOUND_SESSION (matrix_megolm_inbound_session_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixMegolmInboundSession, matrix_megolm_inbound_session, MATRIX, MEGOLM_INBOUND_SESSION, GObject)

/**
 * MatrixMegolmInboundSessionClass:
 * @parent_class: the parent class
 * @get_session_id: implements matrix_megolm_inbound_session_get_session_id()
 * @get_first_known_index: implements matrix_megolm_inbound_session_get_first_known_index()
 * @decrypt: implements matrix_megolm_inbound_session_decrypt()
 * @export_at: implements matrix_megolm_inbound_session_export_at()
 * @pickle: implements matrix_megolm_inbound_session_pickle()
 *
 * An inbound Megolm group session: decrypts room messages from one sender device.  Callers enforce replay protection using the message index returned by decryption.
 */
struct _MatrixMegolmInboundSessionClass
{
	GObjectClass parent_class;

	gchar *(*get_session_id)(MatrixMegolmInboundSession *self);
	guint32 (*get_first_known_index)(MatrixMegolmInboundSession *self);
	GBytes *(*decrypt)(MatrixMegolmInboundSession *self, const gchar *ciphertext, guint32 *message_index, GError **error);
	gchar *(*export_at)(MatrixMegolmInboundSession *self, guint32 index, GError **error);
	gchar *(*pickle)(MatrixMegolmInboundSession *self, GBytes *pickle_key, GError **error);

	/*< private >*/
	gpointer padding[8];
};

gchar *
matrix_megolm_inbound_session_get_session_id(
	MatrixMegolmInboundSession *self
);

guint32
matrix_megolm_inbound_session_get_first_known_index(
	MatrixMegolmInboundSession *self
);

GBytes *
matrix_megolm_inbound_session_decrypt(
	MatrixMegolmInboundSession *self,
	const gchar                *ciphertext,
	guint32                    *message_index,
	GError                     **error
);

gchar *
matrix_megolm_inbound_session_export_at(
	MatrixMegolmInboundSession *self,
	guint32                    index,
	GError                     **error
);

gchar *
matrix_megolm_inbound_session_pickle(
	MatrixMegolmInboundSession *self,
	GBytes                     *pickle_key,
	GError                     **error
);

G_END_DECLS

#endif /* MATRIX_MEGOLM_INBOUND_SESSION_H */
