/* test-error.c - error domains and errcode mapping
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

/* Every enum value maps to its errcode and back; the GEnum agrees. */
static void
test_errcode_roundtrip(void)
{
	GEnumClass *klass;
	guint i;

	klass = g_type_class_ref(MATRIX_TYPE_SERVER_ERROR);
	for (i = 0; i < klass->n_values; i++)
	{
		MatrixServerError code;
		const gchar *errcode;

		code = (MatrixServerError)klass->values[i].value;
		errcode = matrix_server_error_to_errcode(code);
		g_assert_true(g_str_has_prefix(errcode, "M_"));
		g_assert_cmpint(matrix_server_error_from_errcode(errcode), ==, code);
	}
	g_type_class_unref(klass);
}

/* Unknown, custom, NULL, empty and near-miss errcodes map to UNKNOWN. */
static void
test_errcode_edge_cases(void)
{
	g_assert_cmpint(matrix_server_error_from_errcode(NULL), ==, MATRIX_SERVER_ERROR_UNKNOWN);
	g_assert_cmpint(matrix_server_error_from_errcode(""), ==, MATRIX_SERVER_ERROR_UNKNOWN);
	g_assert_cmpint(matrix_server_error_from_errcode("M_FORBIDDEN "), ==, MATRIX_SERVER_ERROR_UNKNOWN);
	g_assert_cmpint(matrix_server_error_from_errcode("m_forbidden"), ==, MATRIX_SERVER_ERROR_UNKNOWN);
	g_assert_cmpint(matrix_server_error_from_errcode("IO.EXAMPLE.CUSTOM"), ==, MATRIX_SERVER_ERROR_UNKNOWN);
	g_assert_cmpint(matrix_server_error_from_errcode("M_LIMIT_EXCEEDED"), ==, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED);
	g_assert_cmpstr(matrix_server_error_to_errcode((MatrixServerError)9999), ==, "M_UNKNOWN");
}

/* Domains are distinct and the MatrixError GEnum covers every code. */
static void
test_domains(void)
{
	GEnumClass *klass;

	g_assert_cmpuint(MATRIX_ERROR, !=, MATRIX_SERVER_ERROR);
	klass = g_type_class_ref(MATRIX_TYPE_ERROR);
	g_assert_cmpuint(klass->n_values, ==, MATRIX_ERROR_TOO_LARGE + 1);
	g_assert_nonnull(g_enum_get_value_by_nick(klass, "unknown-message-index"));
	g_type_class_unref(klass);
}

/* Header and runtime version agree. */
static void
test_version(void)
{
	g_assert_cmpstr(matrix_glib_get_version(), ==, MATRIX_GLIB_VERSION_STRING);
	g_assert_true(MATRIX_GLIB_CHECK_VERSION(0, 0, 0));
	g_assert_false(MATRIX_GLIB_CHECK_VERSION(999, 0, 0));
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/error/errcode-roundtrip", test_errcode_roundtrip);
	g_test_add_func("/error/errcode-edge-cases", test_errcode_edge_cases);
	g_test_add_func("/error/domains", test_domains);
	g_test_add_func("/error/version", test_version);
	return g_test_run();
}
