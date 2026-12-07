/* matrix-olm-session.h - abstract Olm 1:1 session
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MATRIX_OLM_SESSION_H
#define MATRIX_OLM_SESSION_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "core/matrix-types.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_OLM_SESSION (matrix_olm_session_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixOlmSession, matrix_olm_session, MATRIX, OLM_SESSION, GObject)

/**
 * MatrixOlmSessionClass:
 * @parent_class: the parent class
 * @get_session_id: implements matrix_olm_session_get_session_id()
 * @matches_prekey: implements matrix_olm_session_matches_prekey()
 * @encrypt: implements matrix_olm_session_encrypt()
 * @decrypt: implements matrix_olm_session_decrypt()
 * @pickle: implements matrix_olm_session_pickle()
 *
 * A pairwise Olm (double ratchet) session with one other device, used for to-device messages such as m.room_key.
 */
struct _MatrixOlmSessionClass
{
	GObjectClass parent_class;

	gchar *(*get_session_id)(MatrixOlmSession *self);
	gboolean (*matches_prekey)(MatrixOlmSession *self, const gchar *prekey_message, gboolean *matches, GError **error);
	gchar *(*encrypt)(MatrixOlmSession *self, GBytes *plaintext, guint *message_type, GError **error);
	GBytes *(*decrypt)(MatrixOlmSession *self, guint message_type, const gchar *ciphertext, GError **error);
	gchar *(*pickle)(MatrixOlmSession *self, GBytes *pickle_key, GError **error);

	/*< private >*/
	gpointer padding[8];
};

gchar *
matrix_olm_session_get_session_id(
	MatrixOlmSession *self
);

gboolean
matrix_olm_session_matches_prekey(
	MatrixOlmSession *self,
	const gchar      *prekey_message,
	gboolean         *matches,
	GError           **error
);

gchar *
matrix_olm_session_encrypt(
	MatrixOlmSession *self,
	GBytes           *plaintext,
	guint            *message_type,
	GError           **error
);

GBytes *
matrix_olm_session_decrypt(
	MatrixOlmSession *self,
	guint            message_type,
	const gchar      *ciphertext,
	GError           **error
);

gchar *
matrix_olm_session_pickle(
	MatrixOlmSession *self,
	GBytes           *pickle_key,
	GError           **error
);

G_END_DECLS

#endif /* MATRIX_OLM_SESSION_H */
