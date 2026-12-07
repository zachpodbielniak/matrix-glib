/* matrix-sas.h - abstract SAS key agreement
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MATRIX_SAS_H
#define MATRIX_SAS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "core/matrix-types.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_SAS (matrix_sas_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixSas, matrix_sas, MATRIX, SAS, GObject)

/**
 * MatrixSasClass:
 * @parent_class: the parent class
 * @get_public_key: implements matrix_sas_get_public_key()
 * @set_their_public_key: implements matrix_sas_set_their_public_key()
 * @is_established: implements matrix_sas_is_established()
 * @get_emoji_indices: implements matrix_sas_get_emoji_indices()
 * @get_decimals: implements matrix_sas_get_decimals()
 * @calculate_mac: implements matrix_sas_calculate_mac()
 * @verify_mac: implements matrix_sas_verify_mac()
 *
 * Short Authentication String key agreement for interactive device verification (m.sas.v1).  Call matrix_sas_set_their_public_key() once, then derive emoji or decimals and MACs.
 */
struct _MatrixSasClass
{
	GObjectClass parent_class;

	gchar *(*get_public_key)(MatrixSas *self);
	gboolean (*set_their_public_key)(MatrixSas *self, const gchar *public_key, GError **error);
	gboolean (*is_established)(MatrixSas *self);
	gboolean (*get_emoji_indices)(MatrixSas *self, const gchar *info, guint8 *indices, GError **error);
	gboolean (*get_decimals)(MatrixSas *self, const gchar *info, guint16 *decimals, GError **error);
	gchar *(*calculate_mac)(MatrixSas *self, const gchar *input, const gchar *info, GError **error);
	gboolean (*verify_mac)(MatrixSas *self, const gchar *input, const gchar *info, const gchar *mac, GError **error);

	/*< private >*/
	gpointer padding[8];
};

gchar *
matrix_sas_get_public_key(
	MatrixSas *self
);

gboolean
matrix_sas_set_their_public_key(
	MatrixSas   *self,
	const gchar *public_key,
	GError      **error
);

gboolean
matrix_sas_is_established(
	MatrixSas *self
);

gboolean
matrix_sas_get_emoji_indices(
	MatrixSas   *self,
	const gchar *info,
	guint8      *indices,
	GError      **error
);

gboolean
matrix_sas_get_decimals(
	MatrixSas   *self,
	const gchar *info,
	guint16     *decimals,
	GError      **error
);

gchar *
matrix_sas_calculate_mac(
	MatrixSas   *self,
	const gchar *input,
	const gchar *info,
	GError      **error
);

gboolean
matrix_sas_verify_mac(
	MatrixSas   *self,
	const gchar *input,
	const gchar *info,
	const gchar *mac,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_SAS_H */
