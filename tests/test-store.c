/* test-store.c - MatrixStore contract, memory and SQLCipher backends
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "store/matrix-store-writer-private.h"

#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <glib/gstdio.h>
#include <orm.h>

/* SQL-injection-shaped identifiers: stored and returned verbatim. */
#define EVIL_ROOM  "!r'; DROP TABLE kv; --:example.org"
#define EVIL_TYPE  "m.\" OR 1=1 --"
#define EVIL_KEY   "') OR ('1'='1"

static GBytes *
test_key(
	guint8 fill
){
	guint8 key[MATRIX_STORE_KEY_LEN];

	memset(key, fill, sizeof(key));
	return matrix_secure_bytes_new(key, sizeof(key));
}

static void
assert_strv(
	gchar      **got,
	const gchar *first,
	...
){
	va_list ap;
	const gchar *expected;
	guint i;

	g_assert_nonnull(got);
	va_start(ap, first);
	for (i = 0, expected = first; expected != NULL; i++, expected = va_arg(ap, const gchar *))
		g_assert_cmpstr(got[i], ==, expected);
	va_end(ap);
	g_assert_null(got[i]);
	g_strfreev(got);
}

static void
check_kv(
	MatrixStore *store
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *value = NULL;

	value = matrix_store_get_sync_token(store, &error);
	g_assert_no_error(error);
	g_assert_null(value);
	g_assert_true(matrix_store_set_sync_token(store, "s72594_4483_1934", &error));
	g_assert_true(matrix_store_set_filter_id(store, "filter-1", &error));
	g_assert_no_error(error);
	value = matrix_store_get_sync_token(store, &error);
	g_assert_cmpstr(value, ==, "s72594_4483_1934");
	g_clear_pointer(&value, g_free);
	value = matrix_store_get_filter_id(store, &error);
	g_assert_cmpstr(value, ==, "filter-1");
	g_clear_pointer(&value, g_free);
	g_assert_true(matrix_store_set_sync_token(store, "s2", &error));
	value = matrix_store_get_sync_token(store, &error);
	g_assert_cmpstr(value, ==, "s2");
	g_clear_pointer(&value, g_free);
	g_assert_true(matrix_store_set_sync_token(store, NULL, &error));
	value = matrix_store_get_sync_token(store, &error);
	g_assert_no_error(error);
	g_assert_null(value);

	g_assert_true(matrix_store_set_value(store, EVIL_KEY, "v'\"; --", &error));
	value = matrix_store_get_value(store, EVIL_KEY, &error);
	g_assert_cmpstr(value, ==, "v'\"; --");
}

static void
check_account_data(
	MatrixStore *store
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *value = NULL;

	g_assert_true(matrix_store_set_account_data(store, NULL, "m.direct", "{\"global\":1}", &error));
	g_assert_true(matrix_store_set_account_data(store, EVIL_ROOM, "m.direct", "{\"room\":1}", &error));
	g_assert_no_error(error);
	value = matrix_store_get_account_data(store, NULL, "m.direct", &error);
	g_assert_cmpstr(value, ==, "{\"global\":1}");
	g_clear_pointer(&value, g_free);
	value = matrix_store_get_account_data(store, EVIL_ROOM, "m.direct", &error);
	g_assert_cmpstr(value, ==, "{\"room\":1}");
	g_clear_pointer(&value, g_free);
	g_assert_true(matrix_store_set_account_data(store, NULL, "m.direct", NULL, &error));
	value = matrix_store_get_account_data(store, NULL, "m.direct", &error);
	g_assert_null(value);
	value = matrix_store_get_account_data(store, EVIL_ROOM, "m.direct", &error);
	g_assert_cmpstr(value, ==, "{\"room\":1}");
}

static void
check_state(
	MatrixStore *store
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *value = NULL;

	g_assert_true(matrix_store_set_state_event(store, EVIL_ROOM, "m.room.name", "", "{\"n\":1}", &error));
	g_assert_true(matrix_store_set_state_event(store, EVIL_ROOM, "m.room.member", "@b:x", "{\"b\":1}", &error));
	g_assert_true(matrix_store_set_state_event(store, EVIL_ROOM, "m.room.member", "@a:x", "{\"a\":1}", &error));
	g_assert_true(matrix_store_set_state_event(store, EVIL_ROOM, EVIL_TYPE, EVIL_KEY, "{\"evil\":1}", &error));
	g_assert_true(matrix_store_set_state_event(store, "!other:x", "m.room.name", "", "{\"o\":1}", &error));
	g_assert_no_error(error);

	value = matrix_store_get_state_event(store, EVIL_ROOM, "m.room.name", "", &error);
	g_assert_cmpstr(value, ==, "{\"n\":1}");
	g_clear_pointer(&value, g_free);
	value = matrix_store_get_state_event(store, EVIL_ROOM, EVIL_TYPE, EVIL_KEY, &error);
	g_assert_cmpstr(value, ==, "{\"evil\":1}");
	g_clear_pointer(&value, g_free);

	/* Replace, then list (ordered by type, state key). */
	g_assert_true(matrix_store_set_state_event(store, EVIL_ROOM, "m.room.name", "", "{\"n\":2}", &error));
	assert_strv(matrix_store_get_state_events(store, EVIL_ROOM, "m.room.member", &error),
	            "{\"a\":1}", "{\"b\":1}", NULL);
	assert_strv(matrix_store_get_state_events(store, EVIL_ROOM, NULL, &error),
	            "{\"evil\":1}", "{\"a\":1}", "{\"b\":1}", "{\"n\":2}", NULL);
	assert_strv(matrix_store_get_state_events(store, "!empty:x", NULL, &error), NULL);

	g_assert_true(matrix_store_set_state_event(store, EVIL_ROOM, "m.room.member", "@a:x", NULL, &error));
	assert_strv(matrix_store_get_state_events(store, EVIL_ROOM, "m.room.member", &error), "{\"b\":1}", NULL);
	g_assert_no_error(error);
}

static void
check_timeline(
	MatrixStore *store
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *token = NULL;
	gint64 pos;
	gint64 oldest;
	gint64 first;

	g_assert_true(matrix_store_add_timeline_event(store, EVIL_ROOM, "$1", "e1", FALSE, &first, &error));
	g_assert_true(matrix_store_add_timeline_event(store, EVIL_ROOM, "$2", "e2", FALSE, &pos, &error));
	g_assert_cmpint(pos, ==, first + 1);
	g_assert_true(matrix_store_add_timeline_event(store, EVIL_ROOM, "$3'--", "e3", FALSE, &pos, &error));
	g_assert_true(matrix_store_add_timeline_event(store, EVIL_ROOM, "$0", "e0", TRUE, &pos, &error));
	g_assert_cmpint(pos, ==, first - 1);
	g_assert_true(matrix_store_add_timeline_event(store, EVIL_ROOM, "$-1", "e-1", TRUE, NULL, &error));
	g_assert_true(matrix_store_add_timeline_event(store, "!other:x", "$x", "ox", FALSE, NULL, &error));
	g_assert_no_error(error);

	/* Newest three, oldest first; then page back from the oldest. */
	assert_strv(matrix_store_get_timeline(store, EVIL_ROOM, G_MAXINT64, 3, &oldest, &error),
	            "e1", "e2", "e3", NULL);
	g_assert_cmpint(oldest, ==, first);
	assert_strv(matrix_store_get_timeline(store, EVIL_ROOM, oldest, 3, &oldest, &error),
	            "e-1", "e0", NULL);
	assert_strv(matrix_store_get_timeline(store, EVIL_ROOM, oldest, 3, &oldest, &error), NULL);
	assert_strv(matrix_store_get_timeline(store, EVIL_ROOM, G_MAXINT64, 0, NULL, &error), NULL);

	/* Re-adding an event updates it in place (e.g. redaction). */
	g_assert_true(matrix_store_add_timeline_event(store, EVIL_ROOM, "$2", "e2-redacted", FALSE, &pos, &error));
	g_assert_cmpint(pos, ==, first + 1);
	assert_strv(matrix_store_get_timeline(store, EVIL_ROOM, G_MAXINT64, 100, NULL, &error),
	            "e-1", "e0", "e1", "e2-redacted", "e3", NULL);
	assert_strv(matrix_store_get_timeline(store, "!other:x", G_MAXINT64, 100, NULL, &error), "ox", NULL);
	/* removed, then added again: at the end; an unknown id is no error,
	 * and the same id in another room stays */
	g_assert_true(matrix_store_add_timeline_event(store, "!other:x", "$2", "o2", FALSE, NULL, &error));
	g_assert_true(matrix_store_remove_timeline_event(store, EVIL_ROOM, "$2", &error));
	g_assert_true(matrix_store_remove_timeline_event(store, EVIL_ROOM, "$2", &error));
	g_assert_true(matrix_store_remove_timeline_event(store, "!never:x", "$2", &error));
	g_assert_no_error(error);
	assert_strv(matrix_store_get_timeline(store, EVIL_ROOM, G_MAXINT64, 100, NULL, &error),
	            "e-1", "e0", "e1", "e3", NULL);
	g_assert_true(matrix_store_add_timeline_event(store, EVIL_ROOM, "$2", "e2-again", FALSE, NULL, &error));
	assert_strv(matrix_store_get_timeline(store, EVIL_ROOM, G_MAXINT64, 100, NULL, &error),
	            "e-1", "e0", "e1", "e3", "e2-again", NULL);
	assert_strv(matrix_store_get_timeline(store, "!other:x", G_MAXINT64, 100, NULL, &error), "ox", "o2", NULL);

	g_assert_true(matrix_store_set_pagination_token(store, EVIL_ROOM, "t_prev", &error));
	token = matrix_store_get_pagination_token(store, EVIL_ROOM, &error);
	g_assert_cmpstr(token, ==, "t_prev");
	g_clear_pointer(&token, g_free);
	g_assert_true(matrix_store_set_pagination_token(store, EVIL_ROOM, NULL, &error));
	token = matrix_store_get_pagination_token(store, EVIL_ROOM, &error);
	g_assert_null(token);
	g_assert_no_error(error);
}

static void
check_pickles(
	MatrixStore *store
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *pickle = NULL;

	g_assert_true(matrix_store_set_pickle(store, "olm_session", "b", "PICKLE-B", &error));
	g_assert_true(matrix_store_set_pickle(store, "olm_session", "a", "PICKLE-A", &error));
	g_assert_true(matrix_store_set_pickle(store, "olm_account", "me", "ACCOUNT", &error));
	g_assert_true(matrix_store_set_pickle(store, EVIL_TYPE, EVIL_KEY, "X", &error));
	g_assert_no_error(error);
	pickle = matrix_store_get_pickle(store, "olm_session", "a", &error);
	g_assert_cmpstr(pickle, ==, "PICKLE-A");
	g_clear_pointer(&pickle, g_free);
	pickle = matrix_store_get_pickle(store, EVIL_TYPE, EVIL_KEY, &error);
	g_assert_cmpstr(pickle, ==, "X");
	g_clear_pointer(&pickle, g_free);
	assert_strv(matrix_store_list_pickle_ids(store, "olm_session", &error), "a", "b", NULL);
	g_assert_true(matrix_store_set_pickle(store, "olm_session", "a", NULL, &error));
	assert_strv(matrix_store_list_pickle_ids(store, "olm_session", &error), "b", NULL);
	assert_strv(matrix_store_list_pickle_ids(store, "none", &error), NULL);
	g_assert_no_error(error);
}

static void
check_invalid(
	MatrixStore *store
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *big = NULL;

	g_assert_null(matrix_store_get_value(store, "", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_store_set_state_event(store, "", "t", "", "{}", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_store_set_account_data(store, "", "t", "{}", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_store_set_value(store, "k", "bad \xff utf8", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_store_add_timeline_event(store, "!r:x", "$e", NULL, FALSE, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_store_get_state_event(store, "!r:x", "t", NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	big = g_strnfill(MATRIX_STORE_MAX_VALUE + 1, 'x');
	g_assert_false(matrix_store_set_pickle(store, "k", "i", big, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
}

static void
check_contract(
	MatrixStore *store
){
	check_kv(store);
	check_account_data(store);
	check_state(store);
	check_timeline(store);
	check_pickles(store);
	check_invalid(store);
}

static void
test_memory(void)
{
	g_autoptr(MatrixStoreMemory) store = NULL;

	store = matrix_store_memory_new();
	check_contract(MATRIX_STORE(store));
}

static gchar *
db_path(void)
{
	g_autofree gchar *base = NULL;

	base = g_dir_make_tmp("matrix-store-XXXXXX", NULL);
	g_assert_nonnull(base);
	return g_build_filename(base, "state", "store.db", NULL);
}

/*
 * An event removed and added again inside a batch, as a limited sync does
 * with one the store knows: rolled back it is in its old place, committed
 * it is at the end, also for the next start.
 */
static void
test_sql_batch_move(void)
{
	g_autoptr(MatrixStoreSql) sql = NULL;
	g_autoptr(GBytes) key = test_key(0x44);
	g_autoptr(GError) error = NULL;
	g_autofree gchar *path = db_path();
	MatrixStore *store;
	guint round;

	sql = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	store = MATRIX_STORE(sql);
	g_assert_true(matrix_store_add_timeline_event(store, "!r:x", "$1", "e1", FALSE, NULL, &error));
	g_assert_true(matrix_store_add_timeline_event(store, "!r:x", "$2", "e2", FALSE, NULL, &error));
	g_assert_true(matrix_store_add_timeline_event(store, "!r:x", "$3", "e3", FALSE, NULL, &error));
	for (round = 0; round < 2; round++)
	{
		g_assert_true(matrix_store_begin_batch(store, &error));
		g_assert_true(matrix_store_remove_timeline_event(store, "!r:x", "$2", &error));
		g_assert_true(matrix_store_add_timeline_event(store, "!r:x", "$2", "e2-again", FALSE, NULL, &error));
		g_assert_no_error(error);
		if (round == 0)
		{
			matrix_store_rollback_batch(store);
			assert_strv(matrix_store_get_timeline(store, "!r:x", G_MAXINT64, 10, NULL, &error),
			            "e1", "e2", "e3", NULL);
		}
		else
			g_assert_true(matrix_store_commit_batch(store, &error));
		g_assert_no_error(error);
	}
	assert_strv(matrix_store_get_timeline(store, "!r:x", G_MAXINT64, 10, NULL, &error),
	            "e1", "e3", "e2-again", NULL);

	g_clear_object(&sql);
	matrix_store_sql_wait_closed_internal(path);
	sql = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	assert_strv(matrix_store_get_timeline(MATRIX_STORE(sql), "!r:x", G_MAXINT64, 10, NULL, &error),
	            "e1", "e3", "e2-again", NULL);
}

/*
 * Batches: everything written inside one is durable together or not at
 * all; they do not nest; the memory store has none (NOT_SUPPORTED, and
 * its writes apply at once).
 */
static void
test_sql_batch(void)
{
	g_autoptr(MatrixStoreSql) store = NULL;
	g_autoptr(MatrixStoreMemory) memory = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *value = NULL;
	g_auto(GStrv) timeline = NULL;
	gint64 position;

	path = db_path();
	key = test_key(0x43);
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);

	/* rolled back: neither the value nor the timeline event persists */
	g_assert_true(matrix_store_begin_batch(MATRIX_STORE(store), &error));
	g_assert_no_error(error);
	g_assert_true(matrix_store_set_value(MATRIX_STORE(store), "k", "rolled back", &error));
	g_assert_true(matrix_store_add_timeline_event(MATRIX_STORE(store), "!r:x", "$a", "{\"a\":1}", FALSE, NULL,
	                                              &error));
	g_assert_no_error(error);
	/* the store writes on its own thread: a position is not known
	 * inside a batch */
	g_assert_false(matrix_store_add_timeline_event(MATRIX_STORE(store), "!r:x", "$z", "{\"z\":1}", FALSE, &position,
	                                               &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	/* inside the batch the writes read back */
	value = matrix_store_get_value(MATRIX_STORE(store), "k", NULL);
	g_assert_cmpstr(value, ==, "rolled back");
	g_clear_pointer(&value, g_free);
	matrix_store_rollback_batch(MATRIX_STORE(store));
	value = matrix_store_get_value(MATRIX_STORE(store), "k", &error);
	g_assert_no_error(error);
	g_assert_null(value);
	timeline = matrix_store_get_timeline(MATRIX_STORE(store), "!r:x", G_MAXINT64, 10, NULL, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(g_strv_length(timeline), ==, 0);
	g_clear_pointer(&timeline, g_strfreev);

	/* committed: both persist, and survive a reopen */
	g_assert_true(matrix_store_begin_batch(MATRIX_STORE(store), &error));
	g_assert_true(matrix_store_set_value(MATRIX_STORE(store), "k", "kept", &error));
	g_assert_true(matrix_store_add_timeline_event(MATRIX_STORE(store), "!r:x", "$a", "{\"a\":1}", FALSE, NULL,
	                                              &error));
	g_assert_true(matrix_store_add_timeline_event(MATRIX_STORE(store), "!r:x", "$b", "{\"b\":2}", FALSE, NULL,
	                                              &error));
	g_assert_true(matrix_store_commit_batch(MATRIX_STORE(store), &error));
	g_assert_no_error(error);
	/* outside a batch the position is known (once written) */
	g_assert_true(matrix_store_add_timeline_event(MATRIX_STORE(store), "!r:x", "$b", "{\"b\":3}", FALSE, &position,
	                                              &error));
	g_assert_no_error(error);
	g_assert_cmpint(position, ==, 1);
	g_clear_object(&store);
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	value = matrix_store_get_value(MATRIX_STORE(store), "k", &error);
	g_assert_cmpstr(value, ==, "kept");
	timeline = matrix_store_get_timeline(MATRIX_STORE(store), "!r:x", G_MAXINT64, 10, NULL, &error);
	g_assert_cmpuint(g_strv_length(timeline), ==, 2);

	/* misuse: nesting, committing nothing; rolling back nothing is a no-op */
	g_assert_true(matrix_store_begin_batch(MATRIX_STORE(store), &error));
	g_assert_false(matrix_store_begin_batch(MATRIX_STORE(store), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_true(matrix_store_commit_batch(MATRIX_STORE(store), &error));
	g_assert_false(matrix_store_commit_batch(MATRIX_STORE(store), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	matrix_store_rollback_batch(MATRIX_STORE(store));

	/* a batch left open when the store closes is rolled back */
	g_assert_true(matrix_store_begin_batch(MATRIX_STORE(store), &error));
	g_assert_true(matrix_store_set_value(MATRIX_STORE(store), "k", "never committed", &error));
	g_clear_object(&store);
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	g_clear_pointer(&value, g_free);
	value = matrix_store_get_value(MATRIX_STORE(store), "k", &error);
	g_assert_cmpstr(value, ==, "kept");

	/* the memory store has no batches; writes apply at once */
	memory = matrix_store_memory_new();
	g_assert_false(matrix_store_begin_batch(MATRIX_STORE(memory), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_assert_false(matrix_store_commit_batch(MATRIX_STORE(memory), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
}

static void
test_sql_contract(void)
{
	g_autoptr(MatrixStoreSql) store = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *dir = NULL;
	g_autofree gchar *contents = NULL;
	gsize len;
	GStatBuf st;

	path = db_path();
	key = test_key(0x42);
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	g_assert_nonnull(store);
	check_contract(MATRIX_STORE(store));
	g_clear_object(&store);

	/* Permissions and encryption at rest. */
	dir = g_path_get_dirname(path);
	g_assert_cmpint(g_stat(dir, &st), ==, 0);
	g_assert_cmpint(st.st_mode & 0777, ==, 0700);
	g_assert_cmpint(g_stat(path, &st), ==, 0);
	g_assert_cmpint(st.st_mode & 0777, ==, 0600);
	g_assert_true(g_file_get_contents(path, &contents, &len, NULL));
	g_assert_cmpuint(len, >=, 16);
	g_assert_false(memcmp(contents, "SQLite format 3", 16) == 0);
	g_assert_null(g_strstr_len(contents, (gssize)len, "PICKLE-B"));
	g_assert_null(g_strstr_len(contents, (gssize)len, "s72594"));
}

static void
test_sql_reopen_and_migrations(void)
{
	g_autoptr(MatrixStoreSql) store = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *value = NULL;
	guint i;

	path = db_path();
	key = test_key(0x07);
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	g_assert_cmpint(matrix_store_sql_get_schema_version(store, &error), ==, MATRIX_STORE_SQL_SCHEMA_VERSION);
	g_assert_true(matrix_store_set_sync_token(MATRIX_STORE(store), "persisted", &error));
	g_assert_true(matrix_store_add_timeline_event(MATRIX_STORE(store), "!r:x", "$e", "{}", FALSE, NULL, &error));
	g_clear_object(&store);

	/* Opening again re-runs the migrator: nothing to do, nothing lost. */
	for (i = 0; i < 3; i++)
	{
		store = matrix_store_sql_new(path, key, &error);
		g_assert_no_error(error);
		g_assert_cmpint(matrix_store_sql_get_schema_version(store, &error), ==, MATRIX_STORE_SQL_SCHEMA_VERSION);
		value = matrix_store_get_sync_token(MATRIX_STORE(store), &error);
		g_assert_cmpstr(value, ==, "persisted");
		g_clear_pointer(&value, g_free);
		assert_strv(matrix_store_get_timeline(MATRIX_STORE(store), "!r:x", G_MAXINT64, 10, NULL, &error),
		            "{}", NULL);
		g_clear_object(&store);
	}
}

static void
test_sql_keys(void)
{
	g_autoptr(MatrixStoreSql) store = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) wrong = NULL;
	g_autoptr(GBytes) short_key = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *path = NULL;

	path = db_path();

	/* Never unencrypted: no key, short key. */
	g_assert_null(matrix_store_sql_new(path, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	short_key = g_bytes_new("0123456789", 10);
	g_assert_null(matrix_store_sql_new(path, short_key, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	key = test_key(0x11);
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_store_set_pickle(MATRIX_STORE(store), "olm_account", "me", "P", &error));
	g_clear_object(&store);

	/* The wrong key does not open the database. */
	wrong = test_key(0x12);
	g_assert_null(matrix_store_sql_new(path, wrong, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);

	/* A file that is not a store at all. */
	g_assert_true(g_file_set_contents(path, "definitely not a database, just some bytes here", -1, NULL));
	g_assert_null(matrix_store_sql_new(path, key, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
}

/*
 * The database and the files SQLite keeps beside it are never opened
 * through a symbolic link: a link planted as the database, its
 * write-ahead log, shared-memory index or journal is refused before
 * SQLite opens anything, and the link's target is left untouched.
 */
static void
test_sql_symlinks(void)
{
	static const gchar * const suffixes[] = { "", "-wal", "-shm", "-journal", NULL };
	g_autoptr(GBytes) key = test_key(0x21);
	guint i;

	for (i = 0; suffixes[i] != NULL; i++)
	{
		g_autoptr(MatrixStoreSql) store = NULL;
		g_autoptr(GError) error = NULL;
		g_autofree gchar *path = db_path();
		g_autofree gchar *dir = g_path_get_dirname(path);
		g_autofree gchar *target = g_build_filename(dir, "elsewhere", NULL);
		g_autofree gchar *link = g_strconcat(path, suffixes[i], NULL);
		g_autofree gchar *contents = NULL;

		g_assert_cmpint(g_mkdir_with_parents(dir, 0700), ==, 0);
		g_assert_true(g_file_set_contents(target, "untouched", -1, NULL));
		g_assert_cmpint(symlink(target, link), ==, 0);
		store = matrix_store_sql_new(path, key, &error);
		g_assert_null(store);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
		g_assert_true(g_file_get_contents(target, &contents, NULL, NULL));
		g_assert_cmpstr(contents, ==, "untouched");
		g_remove(link);
		g_remove(target);
	}
}

/* swap_hook() replaces this path with a link to swap_target at "open" */
static gchar *swap_path;
static gchar *swap_target;

static void
swap_hook(
	const gchar *what
){
	if (g_strcmp0(what, "open") != 0 || swap_path == NULL)
		return;
	g_assert_cmpint(g_remove(swap_path), ==, 0);
	g_assert_cmpint(symlink(swap_target, swap_path), ==, 0);
}

/*
 * The database file is checked (opened O_NOFOLLOW) before SQLite opens
 * it, and a process of the same user could swap a link in between: SQLite
 * must refuse the link itself (VENTURE #594).  An empty target is what a
 * following SQLite would happily turn into a fresh store, so the open
 * succeeding and the target growing are what the fix prevents.
 */
static void
test_sql_symlink_swapped_in(void)
{
	g_autoptr(MatrixStoreSql) store = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) key = test_key(0x23);
	g_autofree gchar *path = db_path();
	g_autofree gchar *dir = g_path_get_dirname(path);
	g_autofree gchar *target = g_build_filename(dir, "elsewhere", NULL);
	GStatBuf st;

	g_assert_cmpint(g_mkdir_with_parents(dir, 0700), ==, 0);
	g_assert_true(g_file_set_contents(target, "", 0, NULL));
	swap_path = path;
	swap_target = target;
	matrix_store_sql_set_io_hook_for_testing(swap_hook);
	store = matrix_store_sql_new(path, key, &error);
	matrix_store_sql_set_io_hook_for_testing(NULL);
	swap_path = NULL;
	swap_target = NULL;
	g_assert_null(store);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_assert_cmpint(g_stat(target, &st), ==, 0);
	g_assert_cmpint(st.st_size, ==, 0);
	g_remove(path);
	g_remove(target);
}

/*
 * A link in the directories above the store is not the store being a
 * link: a home reached through /home -> var/home (ostree systems) opens,
 * closes and opens again with the same key, and its data is there.
 */
static void
test_sql_linked_parent(void)
{
	g_autoptr(GBytes) key = test_key(0x24);
	g_autoptr(GError) error = NULL;
	g_autofree gchar *base = NULL;
	g_autofree gchar *real = NULL;
	g_autofree gchar *link = NULL;
	g_autofree gchar *path = NULL;
	MatrixStoreSql *store;
	g_autofree gchar *got = NULL;

	base = g_dir_make_tmp("matrix-store-XXXXXX", NULL);
	g_assert_nonnull(base);
	real = g_build_filename(base, "var-home", NULL);
	link = g_build_filename(base, "home", NULL);
	g_assert_cmpint(g_mkdir_with_parents(real, 0700), ==, 0);
	g_assert_cmpint(symlink("var-home", link), ==, 0);
	path = g_build_filename(link, "state", "store.db", NULL);

	/* first open creates it through the link */
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	g_assert_nonnull(store);
	g_assert_true(matrix_store_set_account_data(MATRIX_STORE(store), NULL, "m.test", "{\"a\":1}", &error));
	g_assert_no_error(error);
	g_object_unref(store);
	matrix_store_sql_wait_closed_internal(path);

	/* second open finds the same database, through the link again */
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	g_assert_nonnull(store);
	got = matrix_store_get_account_data(MATRIX_STORE(store), NULL, "m.test", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(got, ==, "{\"a\":1}");
	g_object_unref(store);
}

/* The connection's thread stops in here until the test lets it go on. */
static gint hold;

static void
hold_io(
	const gchar *what
){
	(void)what;
	while (g_atomic_int_get(&hold))
		g_usleep(1000);
}

/* A program that ends waits for the stores it dropped, but not for ever. */
static void
test_sql_wait_all_closed(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) key = test_key(0x37);
	g_autofree gchar *base = g_dir_make_tmp("matrix-store-XXXXXX", NULL);
	g_autofree gchar *path = g_build_filename(base, "store.db", NULL);
	g_autofree gchar *got = NULL;
	MatrixStoreSql *store;

	/* what the tests before this one dropped, then nothing: at once */
	g_assert_true(matrix_store_sql_wait_all_closed(10000));
	g_assert_true(matrix_store_sql_wait_all_closed(0));

	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	g_atomic_int_set(&hold, TRUE);
	matrix_store_sql_set_io_hook_for_testing(hold_io);
	g_assert_true(matrix_store_set_account_data(MATRIX_STORE(store), NULL, "m.last", "{\"b\":2}", &error));
	g_assert_no_error(error);
	g_object_unref(store);

	/* its last write is under way: the time is up first */
	g_assert_false(matrix_store_sql_wait_all_closed(20));
	g_atomic_int_set(&hold, FALSE);
	g_assert_true(matrix_store_sql_wait_all_closed(10000));
	matrix_store_sql_set_io_hook_for_testing(NULL);

	/* and that write is there */
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	got = matrix_store_get_account_data(MATRIX_STORE(store), NULL, "m.last", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(got, ==, "{\"b\":2}");
	g_object_unref(store);
	g_assert_true(matrix_store_sql_wait_all_closed(10000));
}

static void
on_opened(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	*(GAsyncResult **)user_data = g_object_ref(result);
}

/*
 * matrix_store_sql_new_async() opens on a worker thread and answers on
 * the caller's context; it fails the way the synchronous open does.
 */
static void
test_sql_new_async(void)
{
	g_autoptr(MatrixStoreSql) store = NULL;
	g_autoptr(GBytes) key = test_key(0x31);
	g_autoptr(GBytes) wrong = test_key(0x32);
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *path = db_path();
	g_autofree gchar *value = NULL;

	matrix_store_sql_new_async(path, key, NULL, on_opened, &result);
	while (result == NULL)
		g_main_context_iteration(NULL, TRUE);
	store = matrix_store_sql_new_finish(result, &error);
	g_assert_no_error(error);
	g_assert_nonnull(store);
	g_assert_true(matrix_store_set_value(MATRIX_STORE(store), "k", "v", &error));
	g_assert_true(matrix_store_flush(MATRIX_STORE(store), &error));
	g_clear_object(&store);
	g_clear_object(&result);

	/* the wrong key: MATRIX_ERROR_KEY, as matrix_store_sql_new() */
	matrix_store_sql_new_async(path, wrong, NULL, on_opened, &result);
	while (result == NULL)
		g_main_context_iteration(NULL, TRUE);
	g_assert_null(matrix_store_sql_new_finish(result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);
	g_clear_object(&result);

	/* no key at all */
	matrix_store_sql_new_async(path, NULL, NULL, on_opened, &result);
	while (result == NULL)
		g_main_context_iteration(NULL, TRUE);
	g_assert_null(matrix_store_sql_new_finish(result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);

	/* the right key again: what was written is there */
	matrix_store_sql_new_async(path, key, NULL, on_opened, &result);
	while (result == NULL)
		g_main_context_iteration(NULL, TRUE);
	store = matrix_store_sql_new_finish(result, &error);
	g_assert_no_error(error);
	value = matrix_store_get_value(MATRIX_STORE(store), "k", &error);
	g_assert_cmpstr(value, ==, "v");
}

/*
 * Runs @sql on the closed store file at @path through orm-glib directly,
 * with the store's key (SQLCipher).
 */
static void
run_on_file(
	const gchar *path,
	GBytes      *key,
	const gchar *sql
){
	g_autoptr(OrmEngine) engine = NULL;
	g_autoptr(OrmConnection) connection = NULL;
	g_autoptr(GError) error = NULL;
	gconstpointer data;
	gsize len;

	matrix_store_sql_wait_closed_internal(path);
	engine = orm_engine_new_sqlite(path, &error);
	g_assert_no_error(error);
	data = g_bytes_get_data(key, &len);
	g_assert_true(orm_engine_set_encryption_key(engine, data, len, &error));
	g_assert_no_error(error);
	connection = orm_engine_connect(engine, &error);
	g_assert_no_error(error);
	g_assert_true(orm_connection_execute(connection, sql, &error));
	g_assert_no_error(error);
	orm_connection_close(connection);
}

/*
 * A table replaced by a view of it that fails when stepped: the read
 * prepares fine and SQLite reports the failure at the first step, the
 * way an I/O error, SQLITE_BUSY or a corrupt page does.
 */
#define BREAK_TABLE(t) \
	"ALTER TABLE " t " RENAME TO " t "_real; " \
	"CREATE VIEW " t " AS SELECT * FROM " t "_real WHERE abs(-9223372036854775807 - 1) IS NOT NULL"

/*
 * VENTURE #747: orm_result_next() answers FALSE at the end of the rows
 * and when a step fails, with the error left on the result.  Read as
 * "no row", a failed read of the Olm account looked like no account and
 * restore made a new one; lists came back short as success.  Every read
 * must report the failure.
 */
static void
test_sql_step_error(void)
{
	g_autoptr(MatrixStoreSql) store = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GPtrArray) rows = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *value = NULL;
	g_auto(GStrv) strv = NULL;
	gint64 oldest;

	path = db_path();
	key = test_key(0x47);
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_store_set_pickle(MATRIX_STORE(store), "e2ee.account", "account", "{\"p\":1}", &error));
	g_assert_true(matrix_store_set_pickle(MATRIX_STORE(store), "e2ee.olm", "k|1", "{\"p\":2}", &error));
	g_assert_true(matrix_store_set_value(MATRIX_STORE(store), "k", "v", &error));
	g_assert_true(matrix_store_add_timeline_event(MATRIX_STORE(store), "!r:x", "$a", "{\"a\":1}", FALSE, NULL,
	                                              &error));
	g_assert_true(matrix_store_set_state_event(MATRIX_STORE(store), "!r:x", "m.room.name", "", "{\"n\":1}",
	                                           &error));
	g_assert_no_error(error);
	g_clear_object(&store);

	run_on_file(path, key, BREAK_TABLE("pickles") "; " BREAK_TABLE("kv") "; " BREAK_TABLE("timeline") "; "
	            BREAK_TABLE("state_events"));
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);

	/* one row: an error, not "none" */
	value = matrix_store_get_pickle(MATRIX_STORE(store), "e2ee.account", "account", &error);
	g_assert_null(value);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_clear_error(&error);
	value = matrix_store_get_value(MATRIX_STORE(store), "k", &error);
	g_assert_null(value);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_clear_error(&error);

	/* lists: an error, not a short or empty list */
	rows = matrix_store_list_pickles_internal(MATRIX_STORE(store), "e2ee.olm", &error);
	g_assert_null(rows);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_clear_error(&error);
	strv = matrix_store_list_pickle_ids(MATRIX_STORE(store), "e2ee.olm", &error);
	g_assert_null(strv);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_clear_error(&error);
	strv = matrix_store_get_timeline(MATRIX_STORE(store), "!r:x", G_MAXINT64, 10, &oldest, &error);
	g_assert_null(strv);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_clear_error(&error);
	strv = matrix_store_get_state_events(MATRIX_STORE(store), "!r:x", NULL, &error);
	g_assert_null(strv);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE);
	g_clear_error(&error);
	g_clear_object(&store);

	/* mended, everything reads back: the failure was the read's */
	run_on_file(path, key,
	            "DROP VIEW pickles; ALTER TABLE pickles_real RENAME TO pickles; "
	            "DROP VIEW kv; ALTER TABLE kv_real RENAME TO kv; "
	            "DROP VIEW timeline; ALTER TABLE timeline_real RENAME TO timeline; "
	            "DROP VIEW state_events; ALTER TABLE state_events_real RENAME TO state_events");
	store = matrix_store_sql_new(path, key, &error);
	g_assert_no_error(error);
	value = matrix_store_get_pickle(MATRIX_STORE(store), "e2ee.account", "account", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(value, ==, "{\"p\":1}");
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/store/memory", test_memory);
	g_test_add_func("/store/sql/contract", test_sql_contract);
	g_test_add_func("/store/sql/reopen-and-migrations", test_sql_reopen_and_migrations);
	g_test_add_func("/store/sql/keys", test_sql_keys);
	g_test_add_func("/store/sql/batch", test_sql_batch);
	g_test_add_func("/store/sql/wait-all-closed", test_sql_wait_all_closed);
	g_test_add_func("/store/sql/batch-move", test_sql_batch_move);
	g_test_add_func("/store/sql/symlinks", test_sql_symlinks);
	g_test_add_func("/store/sql/symlink-swapped-in", test_sql_symlink_swapped_in);
	g_test_add_func("/store/sql/linked-parent", test_sql_linked_parent);
	g_test_add_func("/store/sql/new-async", test_sql_new_async);
	g_test_add_func("/store/sql/step-error", test_sql_step_error);
	return g_test_run();
}
