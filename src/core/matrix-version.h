/* matrix-version.h - compile- and run-time version information
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_VERSION_H
#define MATRIX_VERSION_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib.h>
#include "matrix-version-generated.h"

G_BEGIN_DECLS

/**
 * MATRIX_GLIB_CHECK_VERSION:
 * @major: required major version
 * @minor: required minor version
 * @micro: required micro version
 *
 * Compile-time check that the headers are at least the given version.
 */
#define MATRIX_GLIB_CHECK_VERSION(major,minor,micro) \
	(MATRIX_GLIB_MAJOR_VERSION > (major) || \
	 (MATRIX_GLIB_MAJOR_VERSION == (major) && MATRIX_GLIB_MINOR_VERSION > (minor)) || \
	 (MATRIX_GLIB_MAJOR_VERSION == (major) && MATRIX_GLIB_MINOR_VERSION == (minor) && \
	  MATRIX_GLIB_MICRO_VERSION >= (micro)))

const gchar *
matrix_glib_get_version(void);

G_END_DECLS

#endif /* MATRIX_VERSION_H */
