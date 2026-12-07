/* matrix-secure.h - helpers for handling secret material
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SECURE_H
#define MATRIX_SECURE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

void
matrix_secure_wipe(
	gpointer data,
	gsize    len
);

gboolean
matrix_secure_equal(
	gconstpointer a,
	gconstpointer b,
	gsize         len
);

gboolean
matrix_secure_random(
	guint8  *buf,
	gsize    len,
	GError **error
);

GBytes *
matrix_secure_bytes_new(
	gconstpointer data,
	gsize         len
);

GBytes *
matrix_secure_bytes_new_take(
	gpointer data,
	gsize    len
);

void
matrix_secure_free_string(
	gchar *str
);

G_END_DECLS

#endif /* MATRIX_SECURE_H */
