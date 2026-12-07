/* matrix-megolm-session.h - abstract outbound Megolm session
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MATRIX_MEGOLM_SESSION_H
#define MATRIX_MEGOLM_SESSION_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "core/matrix-types.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_MEGOLM_SESSION (matrix_megolm_session_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixMegolmSession, matrix_megolm_session, MATRIX, MEGOLM_SESSION, GObject)

/**
 * MatrixMegolmSessionClass:
 * @parent_class: the parent class
 * @get_session_id: implements matrix_megolm_session_get_session_id()
 * @get_message_index: implements matrix_megolm_session_get_message_index()
 * @get_session_key: implements matrix_megolm_session_get_session_key()
 * @encrypt: implements matrix_megolm_session_encrypt()
 * @pickle: implements matrix_megolm_session_pickle()
 *
 * An outbound Megolm group session: encrypts room messages.  Its session key is shared with recipients over Olm.
 */
struct _MatrixMegolmSessionClass
{
	GObjectClass parent_class;

	gchar *(*get_session_id)(MatrixMegolmSession *self);
	guint32 (*get_message_index)(MatrixMegolmSession *self);
	gchar *(*get_session_key)(MatrixMegolmSession *self, GError **error);
	gchar *(*encrypt)(MatrixMegolmSession *self, GBytes *plaintext, GError **error);
	gchar *(*pickle)(MatrixMegolmSession *self, GBytes *pickle_key, GError **error);

	/*< private >*/
	gpointer padding[8];
};

gchar *
matrix_megolm_session_get_session_id(
	MatrixMegolmSession *self
);

guint32
matrix_megolm_session_get_message_index(
	MatrixMegolmSession *self
);

gchar *
matrix_megolm_session_get_session_key(
	MatrixMegolmSession *self,
	GError              **error
);

gchar *
matrix_megolm_session_encrypt(
	MatrixMegolmSession *self,
	GBytes              *plaintext,
	GError              **error
);

gchar *
matrix_megolm_session_pickle(
	MatrixMegolmSession *self,
	GBytes              *pickle_key,
	GError              **error
);

G_END_DECLS

#endif /* MATRIX_MEGOLM_SESSION_H */
