/* matrix-version.c - run-time version information
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

/**
 * matrix_glib_get_version:
 *
 * Returns the version of the library the program is running against,
 * which can differ from %MATRIX_GLIB_VERSION_STRING in the headers it was
 * compiled with.
 *
 * Returns: (transfer none): the version string, e.g. "0.0.1"
 */
const gchar *
matrix_glib_get_version(void)
{
	return MATRIX_GLIB_VERSION_STRING;
}
