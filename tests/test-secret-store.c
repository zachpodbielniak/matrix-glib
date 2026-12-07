/* test-secret-store.c - MatrixSecretStore backends
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

#include <string.h>
#include <sys/stat.h>
#include <glib/gstdio.h>

static GAsyncResult *
await_result(
	GAsyncResult **slot
){
	while (*slot == NULL)
		g_main_context_iteration(NULL, TRUE);
	return *slot;
}

static void
store_result(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	*(GAsyncResult **)user_data = g_object_ref(result);
}

static gboolean
do_store(
	MatrixSecretStore *store,
	const gchar       *account,
	const gchar       *name,
	const gchar       *value,
	GError           **error
){
	g_autoptr(GBytes) bytes = NULL;
	GAsyncResult *result;
	gboolean ok;

	bytes = g_bytes_new(value, strlen(value));
	result = NULL;
	matrix_secret_store_store_async(store, account, name, bytes, NULL, store_result, &result);
	ok = matrix_secret_store_store_finish(store, await_result(&result), error);
	g_object_unref(result);
	return ok;
}

static gchar *
do_lookup(
	MatrixSecretStore *store,
	const gchar       *account,
	const gchar       *name,
	GError           **error
){
	g_autoptr(GBytes) bytes = NULL;
	GAsyncResult *result;
	gsize len;
	gconstpointer data;

	result = NULL;
	matrix_secret_store_lookup_async(store, account, name, NULL, store_result, &result);
	bytes = matrix_secret_store_lookup_finish(store, await_result(&result), error);
	g_object_unref(result);
	if (bytes == NULL)
		return NULL;
	data = g_bytes_get_data(bytes, &len);
	return g_strndup(data, len);
}

static gboolean
do_clear(
	MatrixSecretStore *store,
	const gchar       *account,
	const gchar       *name,
	GError           **error
){
	GAsyncResult *result;
	gboolean ok;

	result = NULL;
	matrix_secret_store_clear_async(store, account, name, NULL, store_result, &result);
	ok = matrix_secret_store_clear_finish(store, await_result(&result), error);
	g_object_unref(result);
	return ok;
}

/* The behaviour every backend must share. */
static void
check_contract(
	MatrixSecretStore *store
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *value = NULL;

	/* Missing: NULL without an error. */
	value = do_lookup(store, "@alice:example.org", "access_token", &error);
	g_assert_no_error(error);
	g_assert_null(value);

	g_assert_true(do_store(store, "@alice:example.org", "access_token", "tok-1", &error));
	g_assert_no_error(error);
	value = do_lookup(store, "@alice:example.org", "access_token", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(value, ==, "tok-1");
	g_clear_pointer(&value, g_free);

	/* Overwrite; keys are isolated per account and name. */
	g_assert_true(do_store(store, "@alice:example.org", "access_token", "tok-2", &error));
	g_assert_true(do_store(store, "@bob:example.org", "access_token", "bob-tok", &error));
	g_assert_no_error(error);
	value = do_lookup(store, "@alice:example.org", "access_token", &error);
	g_assert_cmpstr(value, ==, "tok-2");
	g_clear_pointer(&value, g_free);
	value = do_lookup(store, "@alice:example.org", "refresh_token", &error);
	g_assert_no_error(error);
	g_assert_null(value);
	value = do_lookup(store, "@bob:example.org", "access_token", &error);
	g_assert_cmpstr(value, ==, "bob-tok");
	g_clear_pointer(&value, g_free);

	/* Clear, and clearing twice is fine. */
	g_assert_true(do_clear(store, "@alice:example.org", "access_token", &error));
	g_assert_true(do_clear(store, "@alice:example.org", "access_token", &error));
	g_assert_no_error(error);
	value = do_lookup(store, "@alice:example.org", "access_token", &error);
	g_assert_no_error(error);
	g_assert_null(value);

	/* Bad keys and oversized values are refused before the backend. */
	{
		static const gchar * const bad[] = { "", "a\nb", "a\x1f" "b", NULL };
		g_autofree gchar *long_key = g_strnfill(256, 'k');
		guint i;

		for (i = 0; bad[i] != NULL; i++)
		{
			g_assert_false(do_store(store, bad[i], "n", "v", &error));
			g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
			g_clear_error(&error);
			g_assert_null(do_lookup(store, "a", bad[i], &error));
			g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
			g_clear_error(&error);
		}
		g_assert_false(do_clear(store, long_key, "n", &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
	}
	{
		g_autoptr(GBytes) big = NULL;
		GAsyncResult *result;

		big = g_bytes_new_take(g_malloc0(MATRIX_SECRET_STORE_MAX_VALUE + 1), MATRIX_SECRET_STORE_MAX_VALUE + 1);
		result = NULL;
		matrix_secret_store_store_async(store, "a", "n", big, NULL, store_result, &result);
		g_assert_false(matrix_secret_store_store_finish(store, await_result(&result), &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
		g_object_unref(result);
	}
}

static void
test_memory(void)
{
	g_autoptr(MatrixSecretStoreMemory) store = NULL;

	store = matrix_secret_store_memory_new();
	check_contract(MATRIX_SECRET_STORE(store));
}

static gchar *
make_dir(void)
{
	g_autofree gchar *base = NULL;

	base = g_dir_make_tmp("matrix-secret-XXXXXX", NULL);
	g_assert_nonnull(base);
	return g_build_filename(base, "secrets", NULL);
}

static void
test_passphrase_contract(void)
{
	g_autoptr(MatrixSecretStorePassphrase) store = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *dir = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *contents = NULL;
	GStatBuf st;
	gsize len;

	dir = make_dir();
	store = matrix_secret_store_passphrase_new(dir, "correct horse battery staple", &error);
	g_assert_no_error(error);
	check_contract(MATRIX_SECRET_STORE(store));

	/* Directory 0700, file 0600, no plaintext on disk, name reveals nothing. */
	g_assert_true(do_store(MATRIX_SECRET_STORE(store), "@carol:example.org", "store_key",
	                       "PLAINTEXT-MARKER", &error));
	g_assert_cmpint(g_stat(dir, &st), ==, 0);
	g_assert_cmpint(st.st_mode & 0777, ==, 0700);
	path = matrix_secret_store_passphrase_get_path(store, "@carol:example.org", "store_key");
	g_assert_null(strstr(path, "carol"));
	g_assert_cmpint(g_stat(path, &st), ==, 0);
	g_assert_cmpint(st.st_mode & 0777, ==, 0600);
	g_assert_true(g_file_get_contents(path, &contents, &len, NULL));
	g_assert_cmpuint(len, ==, 36 + strlen("PLAINTEXT-MARKER") + 16);
	g_assert_cmpmem(contents, 4, "MXSS", 4);
	g_assert_null(g_strstr_len(contents, (gssize)len, "PLAINTEXT"));

	/* Empty passphrase refused. */
	g_assert_null(matrix_secret_store_passphrase_new(dir, "", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* Rewrites the file for (account, name) with one byte flipped. */
static void
tamper(
	const gchar *path,
	gsize        offset,
	guint8       xor_mask,
	gssize       truncate_to
){
	g_autofree gchar *contents = NULL;
	gsize len;

	g_assert_true(g_file_get_contents(path, &contents, &len, NULL));
	if (truncate_to >= 0)
		len = (gsize)truncate_to;
	else
		contents[offset] ^= (gchar)xor_mask;
	g_assert_true(g_file_set_contents(path, contents, (gssize)len, NULL));
}

static void
test_passphrase_negative(void)
{
	g_autoptr(MatrixSecretStorePassphrase) store = NULL;
	g_autoptr(MatrixSecretStorePassphrase) wrong = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *dir = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *original = NULL;
	g_autofree gchar *value = NULL;
	gsize original_len;
	MatrixSecretStore *s;
	static const struct
	{
		gsize  offset;
		gssize truncate_to;
		gint   code;
	} cases[] = {
		{ 40, -1, MATRIX_ERROR_CRYPTO },   /* ciphertext */
		{ 50, -1, MATRIX_ERROR_CRYPTO },   /* tag */
		{ 10, -1, MATRIX_ERROR_CRYPTO },   /* salt */
		{ 30, -1, MATRIX_ERROR_CRYPTO },   /* nonce */
		{ 0, -1, MATRIX_ERROR_DECODE },    /* magic */
		{ 4, -1, MATRIX_ERROR_DECODE },    /* version */
		{ 5, -1, MATRIX_ERROR_DECODE },    /* scrypt N: never honoured */
		{ 0, 20, MATRIX_ERROR_DECODE },    /* truncated */
		{ 0, 0, MATRIX_ERROR_DECODE },     /* empty */
	};
	guint i;

	dir = make_dir();
	store = matrix_secret_store_passphrase_new(dir, "right passphrase", &error);
	g_assert_no_error(error);
	s = MATRIX_SECRET_STORE(store);
	g_assert_true(do_store(s, "@a:example.org", "pickle_key", "0123456789abcdef", &error));
	path = matrix_secret_store_passphrase_get_path(store, "@a:example.org", "pickle_key");
	g_assert_true(g_file_get_contents(path, &original, &original_len, NULL));

	/* Wrong passphrase. */
	wrong = matrix_secret_store_passphrase_new(dir, "wrong passphrase", &error);
	g_assert_no_error(error);
	value = do_lookup(MATRIX_SECRET_STORE(wrong), "@a:example.org", "pickle_key", &error);
	g_assert_null(value);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
	g_clear_error(&error);

	/* Every tampering is caught. */
	for (i = 0; i < G_N_ELEMENTS(cases); i++)
	{
		g_assert_true(g_file_set_contents(path, original, (gssize)original_len, NULL));
		tamper(path, cases[i].offset, 0x01, cases[i].truncate_to);
		value = do_lookup(s, "@a:example.org", "pickle_key", &error);
		g_assert_null(value);
		g_assert_error(error, MATRIX_ERROR, cases[i].code);
		g_clear_error(&error);
	}

	/* A valid file moved to another secret's name fails (AAD binding). */
	g_assert_true(g_file_set_contents(path, original, (gssize)original_len, NULL));
	{
		g_autofree gchar *other = NULL;

		other = matrix_secret_store_passphrase_get_path(store, "@a:example.org", "access_token");
		g_assert_true(g_file_set_contents(other, original, (gssize)original_len, NULL));
		value = do_lookup(s, "@a:example.org", "access_token", &error);
		g_assert_null(value);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
		g_clear_error(&error);
	}

	/* The untouched original still decrypts. */
	value = do_lookup(s, "@a:example.org", "pickle_key", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(value, ==, "0123456789abcdef");
}

/* No keyring in the sandbox: construction works and operations fail
 * cleanly with a typed error instead of hanging or touching a real
 * keyring. */
static void
test_libsecret_offline(void)
{
	g_autoptr(MatrixSecretStoreLibsecret) store = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *value = NULL;

	store = matrix_secret_store_libsecret_new();
	g_assert_true(MATRIX_IS_SECRET_STORE(store));
	g_assert_cmpstr(MATRIX_SECRET_SCHEMA_NAME, ==, "org.lattice.Matrix");

	/* Argument validation happens before libsecret is involved. */
	g_assert_null(do_lookup(MATRIX_SECRET_STORE(store), "", "n", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	if (g_getenv("DBUS_SESSION_BUS_ADDRESS") != NULL || g_getenv("DISPLAY") != NULL ||
	    g_getenv("WAYLAND_DISPLAY") != NULL)
	{
		g_test_skip("a session bus may be reachable; refusing to touch a real keyring");
		return;
	}
	value = do_lookup(MATRIX_SECRET_STORE(store), "@a:example.org", "access_token", &error);
	g_assert_null(value);
	g_assert_nonnull(error);
	g_assert_true(error->domain == MATRIX_ERROR || error->domain == G_IO_ERROR);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/secret-store/memory", test_memory);
	g_test_add_func("/secret-store/passphrase/contract", test_passphrase_contract);
	g_test_add_func("/secret-store/passphrase/negative", test_passphrase_negative);
	g_test_add_func("/secret-store/libsecret/offline", test_libsecret_offline);
	return g_test_run();
}
