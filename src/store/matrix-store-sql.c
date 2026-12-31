/* matrix-store-sql.c - MatrixStore on SQLCipher (orm-glib)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The local store is always encrypted: opening requires a 32-byte raw
 * SQLCipher key (from the secret store), and there is no unencrypted
 * mode.  The database file is created 0600 inside a 0700 directory.  The
 * schema is owned by orm-glib's OrmMigrator: versioned, checksummed
 * migrations with up and down SQL, applied idempotently on every open.
 * Every statement with data in it is parameterised; no value is ever
 * spliced into SQL text.
 */

#include "matrix-glib.h"

#include <errno.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <glib/gstdio.h>
#include <orm.h>

#include "store/matrix-event-index-worker-private.h"
#include "store/matrix-store-writer-private.h"
#include "util/matrix-source.h"

/**
 * MatrixStoreSql:
 *
 * The persistent #MatrixStore: an SQLCipher database through orm-glib,
 * keyed with a 32-byte key, schema managed by versioned migrations.
 */
struct _MatrixStoreSql
{
	GObject        parent_instance;

	OrmEngine      *engine;
	OrmConnection  *connection;
	gboolean        batch;      /* a matrix_store_begin_batch() is open */
	gboolean        handle;     /* a thread handle: shares the engine, owns no key */
	MatrixStoreWriter *writer;  /* the store's thread (never a handle's): every write goes there */
	gchar          *path;       /* the database file, canonical (not for handles) */
};

static void matrix_store_sql_iface_init(MatrixStoreInterface *iface);
static MatrixStore *sql_open_thread_handle(MatrixStore *store, GError **error);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixStoreSql, matrix_store_sql, G_TYPE_OBJECT,
                              G_IMPLEMENT_INTERFACE(MATRIX_TYPE_STORE, matrix_store_sql_iface_init))

/* ── Schema ──────────────────────────────────────────────────────────── */

/*
 * One statement per migration (orm_migration_new() runs exactly one).
 * Append only: never edit a shipped migration, its checksum is recorded.
 */
static const struct
{
	gint64       version;
	const gchar *name;
	const gchar *up;
	const gchar *down;
} schema[] = {
	{ 1, "kv",
	  "CREATE TABLE kv (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)",
	  "DROP TABLE kv" },
	{ 2, "account_data",
	  "CREATE TABLE account_data (room_id TEXT NOT NULL, type TEXT NOT NULL, content TEXT NOT NULL, "
	  "PRIMARY KEY (room_id, type))",
	  "DROP TABLE account_data" },
	{ 3, "state_events",
	  "CREATE TABLE state_events (room_id TEXT NOT NULL, type TEXT NOT NULL, state_key TEXT NOT NULL, "
	  "event TEXT NOT NULL, PRIMARY KEY (room_id, type, state_key))",
	  "DROP TABLE state_events" },
	{ 4, "timeline",
	  "CREATE TABLE timeline (room_id TEXT NOT NULL, position INTEGER NOT NULL, event_id TEXT NOT NULL, "
	  "event TEXT NOT NULL, PRIMARY KEY (room_id, position), UNIQUE (room_id, event_id))",
	  "DROP TABLE timeline" },
	{ 5, "room_tokens",
	  "CREATE TABLE room_tokens (room_id TEXT PRIMARY KEY NOT NULL, prev_batch TEXT NOT NULL)",
	  "DROP TABLE room_tokens" },
	{ 6, "pickles",
	  "CREATE TABLE pickles (kind TEXT NOT NULL, id TEXT NOT NULL, pickle TEXT NOT NULL, "
	  "PRIMARY KEY (kind, id))",
	  "DROP TABLE pickles" },
	/* The event index (matrix-event-index.c): one row per readable
	 * message, plaintext included, so only ever inside this encrypted
	 * database. */
	{ 7, "event_index",
	  "CREATE TABLE event_index (room_id TEXT NOT NULL, event_id TEXT NOT NULL, sender TEXT NOT NULL, "
	  "ts INTEGER NOT NULL, type TEXT NOT NULL, msgtype TEXT, body TEXT, url TEXT, mimetype TEXT, "
	  "filename TEXT, size INTEGER, thread_root TEXT, reply_to TEXT, edited INTEGER NOT NULL DEFAULT 0, "
	  "encrypted INTEGER NOT NULL DEFAULT 0, search_text TEXT NOT NULL DEFAULT '', "
	  "PRIMARY KEY (room_id, event_id))",
	  "DROP TABLE event_index" },
	{ 8, "event_index_ts",
	  "CREATE INDEX event_index_ts ON event_index (ts)",
	  "DROP INDEX event_index_ts" },
	{ 9, "event_index_room_ts",
	  "CREATE INDEX event_index_room_ts ON event_index (room_id, ts)",
	  "DROP INDEX event_index_room_ts" },
	{ 10, "event_index_sender_ts",
	  "CREATE INDEX event_index_sender_ts ON event_index (sender, ts)",
	  "DROP INDEX event_index_sender_ts" },
	{ 11, "event_index_mimetype",
	  "CREATE INDEX event_index_mimetype ON event_index (mimetype)",
	  "DROP INDEX event_index_mimetype" },
};

G_STATIC_ASSERT(G_N_ELEMENTS(schema) == MATRIX_STORE_SQL_SCHEMA_VERSION);

static OrmMigrator *
new_migrator(
	OrmConnection *connection,
	GError       **error
){
	OrmMigration *migrations[G_N_ELEMENTS(schema)];
	OrmMigrator *migrator;
	guint i;

	for (i = 0; i < G_N_ELEMENTS(schema); i++)
		migrations[i] = orm_migration_new(schema[i].version, schema[i].name, schema[i].up, schema[i].down);
	migrator = orm_migrator_new(connection, (OrmMigration * const *)migrations, G_N_ELEMENTS(schema), error);
	for (i = 0; i < G_N_ELEMENTS(schema); i++)
		orm_migration_free(migrations[i]);
	/* every pending step in one transaction: one durable sync for a new
	 * store instead of one per step (about 150 ms to 45 ms on a real
	 * disk), and an upgrade either completes or leaves the old schema */
	if (migrator != NULL)
		orm_migrator_set_single_transaction(migrator, TRUE);
	return migrator;
}

/* ── Helpers ─────────────────────────────────────────────────────────── */

static gpointer io_hook;   /* MatrixStoreIoHook, atomic */

/*
 * matrix_store_sql_set_io_hook_for_testing:
 * @hook: (nullable): called before every statement any SQL store or
 *   thread handle runs, on the thread that runs it; NULL removes it
 *
 * For tests: a hook that stalls shows whether the main loop keeps
 * ticking while the disk is slow, and one that looks at the calling
 * thread shows where the store's I/O happens.
 */
void
matrix_store_sql_set_io_hook_for_testing(
	MatrixStoreIoHook hook
){
	g_atomic_pointer_set(&io_hook, (gpointer)hook);
}

/* Tells the test hook, if any, that @what is about to touch the disk. */
static void
call_io_hook(
	const gchar *what
){
	MatrixStoreIoHook hook;

	hook = (MatrixStoreIoHook)g_atomic_pointer_get(&io_hook);
	if (hook != NULL)
		hook(what);
}

/* orm-glib errors become MATRIX_ERROR_STORE (no values in them: every
 * statement is parameterised). */
static void
store_error(
	GError     **error,
	GError      *orm_error,
	const gchar *what
){
	g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Store %s failed: %s", what,
	            orm_error != NULL ? orm_error->message : "unknown error");
	g_clear_error(&orm_error);
}

/*
 * Write transactions start IMMEDIATE: they take the write lock first.
 * With the event index's thread writing through its own connection, a
 * deferred transaction that read first could find its snapshot stale
 * when it came to write, and fail at once; an immediate one waits its
 * turn (busy_timeout) instead.  orm-glib's transactions are deferred, so
 * the store runs these statements itself.
 */
static gboolean
tx_begin(
	OrmConnection *connection,
	GError       **error
){
	call_io_hook("BEGIN IMMEDIATE");
	return orm_connection_execute(connection, "BEGIN IMMEDIATE", error);
}

static gboolean
tx_commit(
	OrmConnection *connection,
	GError       **error
){
	call_io_hook("COMMIT");
	if (orm_connection_execute(connection, "COMMIT", error))
		return TRUE;
	/* SQLite may leave the transaction open after a failed COMMIT
	 * (SQLITE_BUSY): end it, so nothing of it persists. */
	orm_connection_execute(connection, "ROLLBACK", NULL);
	return FALSE;
}

static void
tx_rollback(
	OrmConnection *connection
){
	call_io_hook("ROLLBACK");
	orm_connection_execute(connection, "ROLLBACK", NULL);
}

static GList *
param_str(
	GList       *params,
	const gchar *value
){
	return g_list_append(params, orm_value_new_string(value));
}

/* A string or SQL NULL. */
static GList *
param_opt(
	GList       *params,
	const gchar *value
){
	return g_list_append(params, value != NULL ? orm_value_new_string(value) : orm_value_new_null());
}

static GList *
param_int(
	GList  *params,
	gint64  value
){
	return g_list_append(params, orm_value_new_integer(value));
}

/* Runs a parameterised statement; consumes @params. */
static gboolean
sql_exec(
	MatrixStoreSql *self,
	const gchar    *sql,
	GList          *params,
	const gchar    *what,
	GError        **error
){
	GError *local_error;
	gboolean ok;

	call_io_hook(sql);
	local_error = NULL;
	ok = orm_connection_execute_with_params(self->connection, sql, params, &local_error);
	g_list_free_full(params, (GDestroyNotify)orm_value_free);
	if (!ok)
		store_error(error, local_error, what);
	return ok;
}

/* Runs a parameterised query; consumes @params. */
static OrmResult *
sql_query(
	MatrixStoreSql *self,
	const gchar    *sql,
	GList          *params,
	const gchar    *what,
	GError        **error
){
	GError *local_error;
	OrmResult *result;

	call_io_hook(sql);
	local_error = NULL;
	result = orm_connection_query_prepared(self->connection, sql, params, &local_error);
	g_list_free_full(params, (GDestroyNotify)orm_value_free);
	if (result == NULL)
		store_error(error, local_error, what);
	return result;
}

/*
 * Steps @result.  orm_result_next() answers FALSE both at the end of the
 * rows and when SQLite fails a step (an I/O error, SQLITE_BUSY past the
 * timeout, out of memory, a corrupt page), with the error kept on the
 * result only: read as "no row", a failed read of the Olm account
 * looked like a device with no account, and restore made a new one --
 * new identity keys, every Olm session lost (VENTURE #747).  Every loop
 * here steps through this, so a failure is an error and never a short
 * list.  Returns TRUE for a row; FALSE at the end or on an error, with
 * *failed TRUE and @error set for the latter.
 */
static gboolean
sql_next(
	OrmResult   *result,
	const gchar *what,
	gboolean    *failed,
	GError     **error
){
	const GError *step_error;

	if (orm_result_next(result))
		return TRUE;
	step_error = orm_result_get_error(result);
	if (step_error != NULL && !*failed)
	{
		*failed = TRUE;
		store_error(error, g_error_copy(step_error), what);
	}
	return FALSE;
}

/* First column of the first row as a string; NULL if none (no error) or
 * if the read failed (@error set). */
static gchar *
sql_query_string(
	MatrixStoreSql *self,
	const gchar    *sql,
	GList          *params,
	const gchar    *what,
	GError        **error
){
	g_autoptr(OrmResult) result = NULL;
	OrmRow *row;
	gboolean failed;

	failed = FALSE;
	result = sql_query(self, sql, params, what, error);
	if (result == NULL || !sql_next(result, what, &failed, error))
		return NULL;
	row = orm_result_get_row(result);
	if (row == NULL || orm_row_is_null(row, 0))
		return NULL;
	return g_strdup(orm_row_get_string(row, 0));
}

/* All values of the first column, as a NULL-terminated array. */
static gchar **
sql_query_strv(
	MatrixStoreSql *self,
	const gchar    *sql,
	GList          *params,
	const gchar    *what,
	GError        **error
){
	g_autoptr(OrmResult) result = NULL;
	GPtrArray *out;
	gboolean failed;

	failed = FALSE;
	result = sql_query(self, sql, params, what, error);
	if (result == NULL)
		return NULL;
	out = g_ptr_array_new_with_free_func(g_free);
	while (sql_next(result, what, &failed, error))
	{
		OrmRow *row;

		row = orm_result_get_row(result);
		if (row != NULL && !orm_row_is_null(row, 0))
			g_ptr_array_add(out, g_strdup(orm_row_get_string(row, 0)));
	}
	if (failed)
	{
		g_ptr_array_unref(out);
		return NULL;
	}
	g_ptr_array_set_free_func(out, NULL);
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/* ── Closing ─────────────────────────────────────────────────────────── */

/*
 * Stores still closing, by database file: dropping a store hands the
 * closing to its thread and returns at once, so a store opened again on
 * the same file in this process first waits for that (opening is never
 * done on a main loop: matrix_store_sql_new() blocks anyway).  Without
 * it, a reopen could read before the old store's queue is written.
 */
static GMutex      closing_lock;
static GCond       closing_cond;
static GHashTable *closing;   /* canonical path -> count, under closing_lock */

static void
closing_add(
	const gchar *path
){
	g_mutex_lock(&closing_lock);
	if (closing == NULL)
		closing = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	g_hash_table_replace(closing, g_strdup(path),
	                     GUINT_TO_POINTER(GPOINTER_TO_UINT(g_hash_table_lookup(closing, path)) + 1));
	g_mutex_unlock(&closing_lock);
}

static void
closing_remove(
	const gchar *path
){
	guint n;

	g_mutex_lock(&closing_lock);
	n = GPOINTER_TO_UINT(g_hash_table_lookup(closing, path));
	if (n <= 1)
		g_hash_table_remove(closing, path);
	else
		g_hash_table_replace(closing, g_strdup(path), GUINT_TO_POINTER(n - 1));
	g_cond_broadcast(&closing_cond);
	g_mutex_unlock(&closing_lock);
}

/*
 * matrix_store_sql_wait_closed_internal:
 * @path: a database file
 *
 * Blocks until no store on @path is still closing.  Never on a main
 * loop: matrix_store_sql_new() calls it, and tests.
 */
void
matrix_store_sql_wait_closed_internal(
	const gchar *path
){
	g_autofree gchar *canonical = g_canonicalize_filename(path, NULL);

	g_mutex_lock(&closing_lock);
	while (closing != NULL && g_hash_table_contains(closing, canonical))
		g_cond_wait(&closing_cond, &closing_lock);
	g_mutex_unlock(&closing_lock);
}

/**
 * matrix_store_sql_wait_all_closed:
 * @timeout_ms: how long to wait at most, in milliseconds
 *
 * Waits until the stores and message indexes that were dropped are closed:
 * dropping one only tells its thread to write what is queued and to close,
 * and a program that ends in the middle of it loses those writes.  It can
 * crash, too: SQLCipher 4.7 and later free their memory in an exit handler,
 * under the threads.
 *
 * The last thing a program does, after it dropped its #MatrixClient and
 * stores and before it returns from main().  It blocks, so never on a main
 * loop that still runs.  A store somebody still holds is not waited for.
 *
 * Returns: %TRUE when all are closed, %FALSE when the time was up
 */
gboolean
matrix_store_sql_wait_all_closed(
	guint timeout_ms
){
	gint64 until = g_get_monotonic_time() + (gint64)timeout_ms * G_TIME_SPAN_MILLISECOND;
	gboolean closed;

	g_mutex_lock(&closing_lock);
	while (closing != NULL && g_hash_table_size(closing) > 0 && g_cond_wait_until(&closing_cond, &closing_lock, until))
		;
	closed = closing == NULL || g_hash_table_size(closing) == 0;
	g_mutex_unlock(&closing_lock);
	return matrix_index_worker_wait_stopped_until_internal(until) && closed;
}

/* What the store's thread closes for the store, after its last write. */
typedef struct
{
	OrmConnection *connection;
	OrmEngine     *engine;
	gchar         *path;
} Closing;

/* On the store's thread: the store's own connection, then its key. */
static void
close_on_thread(
	gpointer data
){
	Closing *c = data;

	if (c->connection != NULL)
	{
		call_io_hook("close");
		orm_connection_close(c->connection);
		g_object_unref(c->connection);
	}
	if (c->engine != NULL)
	{
		orm_engine_clear_encryption_key(c->engine);
		g_object_unref(c->engine);
	}
	if (c->path != NULL)
		closing_remove(c->path);
	g_free(c->path);
	g_free(c);
}

static void
matrix_store_sql_dispose(
	GObject *object
){
	MatrixStoreSql *self;

	self = MATRIX_STORE_SQL(object);
	if (self->writer != NULL)
	{
		Closing *c = g_new0(Closing, 1);

		/* Everything queued is written first (an open batch is not),
		 * then the connections close, the store's own last (it holds
		 * the key): all on the store's thread, which ends by itself.
		 * Dropping a store never waits for the disk. */
		c->connection = g_steal_pointer(&self->connection);
		c->engine = g_steal_pointer(&self->engine);
		c->path = g_strdup(self->path);
		if (c->path != NULL)
			closing_add(c->path);
		matrix_store_writer_free_internal(g_steal_pointer(&self->writer), close_on_thread, c);
	}
	/* An unfinished batch is not committed: closing rolls it back. */
	if (self->batch && self->connection != NULL)
	{
		tx_rollback(self->connection);
		self->batch = FALSE;
	}
	/* A thread handle closes on the thread that drops it (its own). */
	if (self->connection != NULL)
	{
		call_io_hook("close");
		orm_connection_close(self->connection);
		g_clear_object(&self->connection);
	}
	if (self->engine != NULL)
	{
		/* the store wipes the key; a thread handle only lets go */
		if (!self->handle)
			orm_engine_clear_encryption_key(self->engine);
		g_clear_object(&self->engine);
	}
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_store_sql_parent_class)->dispose(object);
}

static void
matrix_store_sql_finalize(
	GObject *object
){
	g_free(MATRIX_STORE_SQL(object)->path);
	G_OBJECT_CLASS(matrix_store_sql_parent_class)->finalize(object);
}

/* ── Opening ─────────────────────────────────────────────────────────── */

static void
matrix_store_sql_class_init(
	MatrixStoreSqlClass *klass
){
	G_OBJECT_CLASS(klass)->dispose = matrix_store_sql_dispose;
	G_OBJECT_CLASS(klass)->finalize = matrix_store_sql_finalize;
}

static void
matrix_store_sql_init(
	MatrixStoreSql *self
){
	matrix_context_capture(G_OBJECT(self));
}

/*
 * configure_connection:
 *
 * Every connection: deleted rows (tokens, pickles, index rows) are
 * overwritten, not left in free pages; a connection that finds the
 * database locked by the other one waits a little instead of failing.
 * The store's own connection also puts the database in write-ahead
 * logging with synchronous FULL: every commit is still durable (the log
 * is synced), and readers (the event index's thread) never block a
 * writer (sync) or the other way round.
 */
static gboolean
configure_connection(
	OrmConnection *connection,
	gboolean       owner,
	GError       **error
){
	call_io_hook("configure");
	if (!orm_connection_execute(connection, "PRAGMA secure_delete = ON", error) ||
	    !orm_connection_execute(connection, "PRAGMA busy_timeout = 5000", error))
		return FALSE;
	if (owner)
	{
		g_autoptr(OrmResult) mode = orm_connection_query(connection, "PRAGMA journal_mode = WAL", error);
		OrmRow *row;

		/* the pragma runs when its row is read; it answers the mode */
		if (mode == NULL)
			return FALSE;
		row = orm_result_next(mode) ? orm_result_get_row(mode) : NULL;
		if (row == NULL && orm_result_get_error(mode) != NULL)
		{
			g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Store open failed: %s",
			            orm_result_get_error(mode)->message);
			return FALSE;
		}
		if (row == NULL || orm_row_is_null(row, 0) || g_ascii_strcasecmp(orm_row_get_string(row, 0), "wal") != 0)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Write-ahead logging could not be turned on");
			return FALSE;
		}
	}
	return orm_connection_execute(connection, "PRAGMA synchronous = FULL", error);
}

/* The files SQLite opens beside the database: never through a link. */
static const gchar * const companion_suffixes[] = { "-wal", "-shm", "-journal", NULL };

/*
 * 0700 parent directory and a 0600 database file before SQLite opens it.
 * Neither the database nor its write-ahead log, shared-memory index or
 * rollback journal may be a symbolic link: a link planted beside the
 * store would send the log (encrypted, but holding recent pages) or a
 * fresh database somewhere else.  The database file is opened
 * O_NOFOLLOW here and again by SQLite itself (ORM_OPEN_FLAGS_NOFOLLOW,
 * set in matrix_store_sql_new()), which closes the window between this
 * check and SQLite's open; the companions, which SQLite creates itself
 * and which SQLITE_OPEN_NOFOLLOW does not cover, are checked with
 * lstat().
 */
static gboolean
prepare_paths(
	const gchar *path,
	gboolean    *existed,
	GError     **error
){
	g_autofree gchar *dir = NULL;
	GStatBuf st;
	gint fd;
	guint i;

	dir = g_path_get_dirname(path);
	if (g_mkdir_with_parents(dir, 0700) != 0 || g_chmod(dir, 0700) != 0)
	{
		gint saved;

		saved = errno;
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Cannot prepare the store directory: %s",
		            g_strerror(saved));
		return FALSE;
	}

	for (i = 0; companion_suffixes[i] != NULL; i++)
	{
		g_autofree gchar *companion = g_strconcat(path, companion_suffixes[i], NULL);

		if (g_lstat(companion, &st) == 0 && S_ISLNK(st.st_mode))
		{
			g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE,
			            "Refusing to open the store: its %s file is a symbolic link", companion_suffixes[i] + 1);
			return FALSE;
		}
	}

	*existed = g_stat(path, &st) == 0 && st.st_size > 0;
	fd = g_open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0 || fchmod(fd, 0600) != 0)
	{
		gint saved;

		saved = errno;
		if (fd >= 0)
			close(fd);
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Cannot create the store file: %s",
		            g_strerror(saved));
		return FALSE;
	}
	close(fd);
	return TRUE;
}

/*
 * resolve_store_path:
 * @path: the database file; its directory exists (prepare_paths())
 * @error: return location for a #GError
 *
 * The path SQLite is given: the directory's real path (every symbolic
 * link in it resolved) and the file's own name, unresolved.
 * SQLITE_OPEN_NOFOLLOW refuses a link anywhere in the path, not only
 * the database file, so a home under a linked directory (/home ->
 * var/home on ostree systems) would never open.  Resolving the
 * directory keeps NOFOLLOW guarding the one component it is meant to:
 * a link planted as the database file is still refused.
 *
 * Returns: (transfer full) (nullable): the path to open, or %NULL
 */
static gchar *
resolve_store_path(
	const gchar *path,
	GError     **error
){
	g_autofree gchar *dir = NULL;
	g_autofree gchar *base = NULL;
	gchar *real_dir;
	gchar *resolved;

	dir = g_path_get_dirname(path);
	base = g_path_get_basename(path);
	real_dir = realpath(dir, NULL);
	if (real_dir == NULL)
	{
		gint saved;

		saved = errno;
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Cannot resolve the store directory %s: %s", dir,
		            g_strerror(saved));
		return NULL;
	}
	resolved = g_build_filename(real_dir, base, NULL);
	free(real_dir);
	return resolved;
}

/**
 * matrix_store_sql_new:
 * @path: the database file (its directory is created 0700 if needed)
 * @key: the %MATRIX_STORE_KEY_LEN-byte SQLCipher key, typically from a
 *   #MatrixSecretStore
 * @error: return location for a #GError
 *
 * Opens (or creates) the encrypted store and brings its schema up to
 * %MATRIX_STORE_SQL_SCHEMA_VERSION.  There is no unencrypted mode: a
 * missing or wrong-sized key fails with %MATRIX_ERROR_INVALID_ARGUMENT,
 * a build without SQLCipher with %MATRIX_ERROR_NOT_SUPPORTED.  An
 * existing database that does not open with @key (wrong key, or not a
 * store) fails with %MATRIX_ERROR_KEY.  The database file and the files
 * SQLite keeps beside it ("-wal", "-shm", "-journal") must not be
 * symbolic links (%MATRIX_ERROR_STORE); the directories above them may
 * be (a home under /home -> var/home opens).
 *
 * This blocks on disk I/O (opening, key check, migrations): never call
 * it on a thread that runs a main loop.  Use matrix_store_sql_new_async()
 * there.
 *
 * Returns: (transfer full) (nullable): the open store
 */
MatrixStoreSql *
matrix_store_sql_new(
	const gchar *path,
	GBytes      *key,
	GError     **error
){
	g_autoptr(MatrixStoreSql) self = NULL;
	g_autoptr(OrmMigrator) migrator = NULL;
	GError *local_error;
	gconstpointer key_data;
	gsize key_len;
	gboolean existed;
	g_autofree gchar *open_path = NULL;

	g_return_val_if_fail(path != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	key_data = key != NULL ? g_bytes_get_data(key, &key_len) : NULL;
	if (key_data == NULL || key_len != MATRIX_STORE_KEY_LEN)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		            "The store needs a %d-byte encryption key; it is never opened unencrypted",
		            MATRIX_STORE_KEY_LEN);
		return NULL;
	}
	if (!orm_engine_supports_encryption())
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                    "orm-glib was built without SQLCipher; refusing an unencrypted store");
		return NULL;
	}
	/* a store on this file dropped a moment ago finishes writing first */
	matrix_store_sql_wait_closed_internal(path);
	if (!prepare_paths(path, &existed, error))
		return NULL;
	/* SQLite sees the directory's real path: NOFOLLOW is for the file */
	open_path = resolve_store_path(path, error);
	if (open_path == NULL)
		return NULL;

	self = g_object_new(MATRIX_TYPE_STORE_SQL, NULL);
	self->path = g_canonicalize_filename(path, NULL);
	local_error = NULL;
	self->engine = orm_engine_new_sqlite(open_path, &local_error);
	/*
	 * prepare_paths() opened the file O_NOFOLLOW, but a process of the
	 * same user could swap a link in before SQLite opens it, and SQLite
	 * would follow it: a fresh store written wherever the link points.
	 * SQLite refuses the link itself with NOFOLLOW (VENTURE #594).  The
	 * flag sits on the engine, so the store thread's own connection
	 * (sql_open_thread_handle()) opens the same way.
	 */
	if (self->engine == NULL ||
	    !orm_engine_set_open_flags(self->engine, ORM_OPEN_FLAGS_NOFOLLOW, &local_error) ||
	    !orm_engine_set_encryption_key(self->engine, key_data, key_len, &local_error))
	{
		store_error(error, local_error, "open");
		return NULL;
	}

	/* SQLCipher verifies the key when the connection opens. */
	call_io_hook("open");
	self->connection = orm_engine_connect(self->engine, &local_error);
	if (self->connection == NULL)
	{
		GStatBuf st;

		/* a link swapped in after prepare_paths() is not a wrong key */
		if (g_lstat(open_path, &st) == 0 && S_ISLNK(st.st_mode))
		{
			g_clear_error(&local_error);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE,
			                    "Refusing to open the store: its database file is a symbolic link");
		}
		else if (existed)
		{
			g_clear_error(&local_error);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY,
			                    "Cannot open the store: wrong key, or not a matrix-glib store");
		}
		else
			store_error(error, local_error, "open");
		return NULL;
	}

	if (!configure_connection(self->connection, TRUE, &local_error))
	{
		store_error(error, local_error, "configuration");
		return NULL;
	}

	migrator = new_migrator(self->connection, &local_error);
	if (migrator == NULL || !orm_migrator_up(migrator, 0, &local_error))
	{
		store_error(error, local_error, "schema migration");
		return NULL;
	}

	/* Writes go through the store's own thread (matrix-store-writer.c):
	 * the main loop never waits for a commit. */
	{
		MatrixStore *handle = sql_open_thread_handle(MATRIX_STORE(self), error);

		if (handle == NULL)
			return NULL;
		self->writer = matrix_store_writer_new_internal(handle);
	}
	return g_steal_pointer(&self);
}

/* What matrix_store_sql_new_async() opens. */
typedef struct
{
	gchar  *path;
	GBytes *key;
} OpenData;

static void
open_data_free(
	gpointer data
){
	OpenData *open_data = data;

	g_free(open_data->path);
	g_bytes_unref(open_data->key);
	g_free(open_data);
}

/* On a worker thread: the synchronous open, then the caller's context. */
static void
open_in_thread(
	GTask        *task,
	gpointer      source_object,
	gpointer      task_data,
	GCancellable *cancellable
){
	OpenData *open_data = task_data;
	MatrixStoreSql *store;
	GError *error = NULL;

	if (g_task_return_error_if_cancelled(task))
		return;
	store = matrix_store_sql_new(open_data->path, open_data->key, &error);
	if (store == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	/* the store belongs to the caller's context, not this thread's */
	matrix_context_adopt(G_OBJECT(store), g_task_get_context(task));
	g_task_return_pointer(task, store, g_object_unref);
}

/**
 * matrix_store_sql_new_async:
 * @path: the database file (its directory is created 0700 if needed)
 * @key: the %MATRIX_STORE_KEY_LEN-byte SQLCipher key
 * @cancellable: (nullable): a #GCancellable
 * @callback: called with the open store
 * @user_data: data for @callback
 *
 * Opens the store like matrix_store_sql_new(), on a worker thread:
 * opening keys the SQLCipher connection, reads and decrypts the database
 * header and may run migrations, which is disk I/O and must never run on
 * a main loop.  @callback runs on the thread-default main context of the
 * caller, which the store then belongs to.
 */
void
matrix_store_sql_new_async(
	const gchar         *path,
	GBytes              *key,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(GTask) task = NULL;
	OpenData *open_data;

	g_return_if_fail(path != NULL);

	task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_store_sql_new_async);
	open_data = g_new0(OpenData, 1);
	open_data->path = g_strdup(path);
	open_data->key = key != NULL ? g_bytes_ref(key) : g_bytes_new(NULL, 0);
	g_task_set_task_data(task, open_data, open_data_free);
	g_task_run_in_thread(task, open_in_thread);
}

/**
 * matrix_store_sql_new_finish:
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_store_sql_new_async(); fails as matrix_store_sql_new()
 * does.
 *
 * Returns: (transfer full) (nullable): the open store
 */
MatrixStoreSql *
matrix_store_sql_new_finish(
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, NULL), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/**
 * matrix_store_sql_get_schema_version:
 * @self: a #MatrixStoreSql
 * @error: return location for a #GError
 *
 * Gets the highest applied migration, after validating every applied
 * migration's checksum.
 *
 * Returns: the schema version, or -1 on error
 */
gint64
matrix_store_sql_get_schema_version(
	MatrixStoreSql *self,
	GError        **error
){
	g_autoptr(OrmMigrator) migrator = NULL;
	g_autoptr(GArray) applied = NULL;
	g_autoptr(GArray) pending = NULL;
	GError *local_error;
	gint64 version;
	guint i;

	g_return_val_if_fail(MATRIX_IS_STORE_SQL(self), -1);
	g_return_val_if_fail(error == NULL || *error == NULL, -1);

	local_error = NULL;
	migrator = new_migrator(self->connection, &local_error);
	if (migrator == NULL || !orm_migrator_status(migrator, &applied, &pending, &local_error))
	{
		store_error(error, local_error, "schema status");
		return -1;
	}
	version = 0;
	for (i = 0; i < applied->len; i++)
		version = MAX(version, g_array_index(applied, gint64, i));
	return version;
}

/*
 * matrix_store_sql_get_writer_internal:
 *
 * The store's thread, or NULL (a thread handle).
 */
MatrixStoreWriter *
matrix_store_sql_get_writer_internal(
	MatrixStoreSql *self
){
	return self->writer;
}

/* The queued value of an item, if a write of it is queued (*@value then
 * answers, NULL for deleted). */
static gboolean
queued(
	MatrixStore      *store,
	MatrixStoreOpKind kind,
	const gchar      *a,
	const gchar      *b,
	const gchar      *c,
	gchar           **value
){
	MatrixStoreWriter *writer = MATRIX_STORE_SQL(store)->writer;
	g_autofree gchar *key = NULL;

	if (writer == NULL)
		return FALSE;
	key = matrix_store_writer_key_internal(kind, a, b, c);
	return matrix_store_writer_lookup_internal(writer, key, value);
}

/* ── MatrixStore ─────────────────────────────────────────────────────── */

static gchar *
sql_get_value(
	MatrixStore *store,
	const gchar *key,
	GError     **error
){
	gchar *value;

	if (queued(store, MATRIX_STORE_OP_VALUE, key, NULL, NULL, &value))
		return value;
	return sql_query_string(MATRIX_STORE_SQL(store), "SELECT value FROM kv WHERE key = ?",
	                        param_str(NULL, key), "read", error);
}

static gboolean
sql_set_value(
	MatrixStore *store,
	const gchar *key,
	const gchar *value,
	GError     **error
){
	if (MATRIX_STORE_SQL(store)->writer != NULL)
		return matrix_store_writer_record_internal(MATRIX_STORE_SQL(store)->writer, MATRIX_STORE_OP_VALUE, key,
		                                           value, NULL, NULL, FALSE, error);
	if (value == NULL)
		return sql_exec(MATRIX_STORE_SQL(store), "DELETE FROM kv WHERE key = ?",
		                param_str(NULL, key), "write", error);
	return sql_exec(MATRIX_STORE_SQL(store),
	                "INSERT INTO kv (key, value) VALUES (?, ?) "
	                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
	                param_str(param_str(NULL, key), value), "write", error);
}

static gchar *
sql_get_account_data(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	GError     **error
){
	gchar *value;

	if (queued(store, MATRIX_STORE_OP_ACCOUNT_DATA, room_id, type, NULL, &value))
		return value;
	return sql_query_string(MATRIX_STORE_SQL(store),
	                        "SELECT content FROM account_data WHERE room_id = ? AND type = ?",
	                        param_str(param_str(NULL, room_id), type), "read", error);
}

static gboolean
sql_set_account_data(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	const gchar *content,
	GError     **error
){
	GList *params;

	if (MATRIX_STORE_SQL(store)->writer != NULL)
		return matrix_store_writer_record_internal(MATRIX_STORE_SQL(store)->writer, MATRIX_STORE_OP_ACCOUNT_DATA,
		                                           room_id, type, content, NULL, FALSE, error);
	params = param_str(param_str(NULL, room_id), type);
	if (content == NULL)
		return sql_exec(MATRIX_STORE_SQL(store), "DELETE FROM account_data WHERE room_id = ? AND type = ?",
		                params, "write", error);
	return sql_exec(MATRIX_STORE_SQL(store),
	                "INSERT INTO account_data (room_id, type, content) VALUES (?, ?, ?) "
	                "ON CONFLICT (room_id, type) DO UPDATE SET content = excluded.content",
	                param_str(params, content), "write", error);
}

static gchar *
sql_get_state_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	const gchar *state_key,
	GError     **error
){
	gchar *value;

	if (queued(store, MATRIX_STORE_OP_STATE, room_id, type, state_key, &value))
		return value;
	return sql_query_string(MATRIX_STORE_SQL(store),
	                        "SELECT event FROM state_events WHERE room_id = ? AND type = ? AND state_key = ?",
	                        param_str(param_str(param_str(NULL, room_id), type), state_key), "read", error);
}

static gboolean
sql_set_state_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	const gchar *state_key,
	const gchar *event,
	GError     **error
){
	GList *params;

	if (MATRIX_STORE_SQL(store)->writer != NULL)
		return matrix_store_writer_record_internal(MATRIX_STORE_SQL(store)->writer, MATRIX_STORE_OP_STATE, room_id,
		                                           type, state_key, event, FALSE, error);
	params = param_str(param_str(param_str(NULL, room_id), type), state_key);
	if (event == NULL)
		return sql_exec(MATRIX_STORE_SQL(store),
		                "DELETE FROM state_events WHERE room_id = ? AND type = ? AND state_key = ?",
		                params, "write", error);
	return sql_exec(MATRIX_STORE_SQL(store),
	                "INSERT INTO state_events (room_id, type, state_key, event) VALUES (?, ?, ?, ?) "
	                "ON CONFLICT (room_id, type, state_key) DO UPDATE SET event = excluded.event",
	                param_str(params, event), "write", error);
}

static gint
compare_ids(
	gconstpointer a,
	gconstpointer b,
	gpointer      data
){
	return g_strcmp0(a, b);
}

/* The rows of a GTree (key order) as a NULL-terminated array. */
static gboolean
tree_value_to_array(
	gpointer key,
	gpointer value,
	gpointer data
){
	g_ptr_array_add(data, g_strdup(value));
	return FALSE;
}

/*
 * sql_get_state_events:
 *
 * A room's state events (of @type, or all), ordered by type and state
 * key, with queued writes merged in.
 */
static gchar **
sql_get_state_events(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *type,
	GError     **error
){
	MatrixStoreSql *self = MATRIX_STORE_SQL(store);
	g_autoptr(GHashTable) pending = NULL;
	g_autoptr(GTree) rows = NULL;
	g_autoptr(OrmResult) result = NULL;
	g_autofree gchar *prefix = NULL;
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	GPtrArray *out;
	gboolean failed;

	failed = FALSE;
	if (self->writer != NULL)
	{
		prefix = g_strconcat("s\x1f", room_id, "\x1f", type != NULL ? type : "", type != NULL ? "\x1f" : "", NULL);
		pending = matrix_store_writer_collect_internal(self->writer, prefix);
	}
	if (pending == NULL || g_hash_table_size(pending) == 0)
	{
		if (type == NULL)
			return sql_query_strv(self, "SELECT event FROM state_events WHERE room_id = ? ORDER BY type, state_key",
			                      param_str(NULL, room_id), "read", error);
		return sql_query_strv(self,
		                      "SELECT event FROM state_events WHERE room_id = ? AND type = ? ORDER BY state_key",
		                      param_str(param_str(NULL, room_id), type), "read", error);
	}

	/* type U+001F state key -> event, in the database's order */
	rows = g_tree_new_full(compare_ids, NULL, g_free, g_free);
	result = type == NULL
	         ? sql_query(self, "SELECT type, state_key, event FROM state_events WHERE room_id = ?",
	                     param_str(NULL, room_id), "read", error)
	         : sql_query(self, "SELECT type, state_key, event FROM state_events WHERE room_id = ? AND type = ?",
	                     param_str(param_str(NULL, room_id), type), "read", error);
	if (result == NULL)
		return NULL;
	while (sql_next(result, "read", &failed, error))
	{
		OrmRow *row = orm_result_get_row(result);

		if (row == NULL || orm_row_is_null(row, 2))
			continue;
		g_tree_replace(rows, g_strconcat(orm_row_get_string(row, 0), "\x1f", orm_row_get_string(row, 1), NULL),
		               g_strdup(orm_row_get_string(row, 2)));
	}
	if (failed)
		return NULL;
	g_hash_table_iter_init(&iter, pending);
	while (g_hash_table_iter_next(&iter, &key, &value))
	{
		/* with a type, the pending key is the state key alone */
		gchar *full = type != NULL ? g_strconcat(type, "\x1f", key, NULL) : g_strdup(key);

		if (value == NULL)
		{
			g_tree_remove(rows, full);
			g_free(full);
		}
		else
			g_tree_replace(rows, full, g_strdup(value));
	}
	out = g_ptr_array_new();
	g_tree_foreach(rows, tree_value_to_array, out);
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/* Position lookup helper: first column as an integer; FALSE if no row. */
static gboolean
sql_query_int(
	MatrixStoreSql *self,
	const gchar    *sql,
	GList          *params,
	gint64         *out,
	gboolean       *failed,
	GError        **error
){
	g_autoptr(OrmResult) result = NULL;
	OrmRow *row;

	*failed = FALSE;
	result = sql_query(self, sql, params, "read", error);
	if (result == NULL)
	{
		*failed = TRUE;
		return FALSE;
	}
	if (!sql_next(result, "read", failed, error))
		return FALSE;
	row = orm_result_get_row(result);
	if (row == NULL || orm_row_is_null(row, 0))
		return FALSE;
	*out = orm_row_get_integer(row, 0);
	return TRUE;
}

static gboolean
sql_add_timeline_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *event_id,
	const gchar *event,
	gboolean     prepend,
	gint64      *position,
	GError     **error
){
	MatrixStoreSql *self;
	gboolean own_tx;
	GError *local_error;
	gboolean failed;
	gboolean ok;
	gint64 edge;
	gint64 where;

	self = MATRIX_STORE_SQL(store);
	local_error = NULL;

	if (self->writer != NULL)
	{
		if (!matrix_store_writer_record_internal(self->writer, MATRIX_STORE_OP_TIMELINE, room_id, event_id, event,
		                                         NULL, prepend, error))
			return FALSE;
		if (position == NULL)
			return TRUE;
		/* the caller wants the place: only outside a batch, once written */
		if (matrix_store_writer_in_batch_internal(self->writer))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
			                    "A timeline position is not known inside a batch");
			return FALSE;
		}
		matrix_store_writer_wait_internal(self->writer, matrix_store_writer_get_seq_internal(self->writer));
		if (!sql_query_int(self, "SELECT position FROM timeline WHERE room_id = ? AND event_id = ?",
		                   param_str(param_str(NULL, room_id), event_id), position, &failed, error))
		{
			if (!failed)
				g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "The event was not written");
			return FALSE;
		}
		return TRUE;
	}

	if (position == NULL)
		position = &where;

	/* Read the edge and insert atomically: in the open batch if there is
	 * one (its commit or rollback covers this event too), else in a
	 * transaction of our own. */
	own_tx = !self->batch;
	if (own_tx && !tx_begin(self->connection, &local_error))
	{
		store_error(error, local_error, "transaction");
		return FALSE;
	}

	if (sql_query_int(self, "SELECT position FROM timeline WHERE room_id = ? AND event_id = ?",
	                  param_str(param_str(NULL, room_id), event_id), position, &failed, error))
	{
		/* Known event: new JSON, same place. */
		ok = sql_exec(self, "UPDATE timeline SET event = ? WHERE room_id = ? AND event_id = ?",
		              param_str(param_str(param_str(NULL, event), room_id), event_id), "write", error);
	}
	else if (failed)
		ok = FALSE;
	else
	{
		if (sql_query_int(self, prepend ? "SELECT MIN(position) FROM timeline WHERE room_id = ?"
		                                : "SELECT MAX(position) FROM timeline WHERE room_id = ?",
		                  param_str(NULL, room_id), &edge, &failed, error))
			*position = prepend ? edge - 1 : edge + 1;
		else
			*position = 0;
		ok = !failed &&
		     sql_exec(self, "INSERT INTO timeline (room_id, position, event_id, event) VALUES (?, ?, ?, ?)",
		              param_str(param_str(param_int(param_str(NULL, room_id), *position), event_id), event),
		              "write", error);
	}

	if (!own_tx)
		return ok;
	if (!ok)
	{
		tx_rollback(self->connection);
		return FALSE;
	}
	if (!tx_commit(self->connection, &local_error))
	{
		store_error(error, local_error, "commit");
		return FALSE;
	}
	return TRUE;
}

static gboolean
sql_remove_timeline_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
){
	MatrixStoreSql *self = MATRIX_STORE_SQL(store);

	if (self->writer != NULL)
		return matrix_store_writer_record_internal(self->writer, MATRIX_STORE_OP_TIMELINE_REMOVE, room_id, event_id,
		                                           NULL, NULL, FALSE, error);
	return sql_exec(self, "DELETE FROM timeline WHERE room_id = ? AND event_id = ?",
	                param_str(param_str(NULL, room_id), event_id), "write", error);
}

static gchar **
sql_get_timeline(
	MatrixStore *store,
	const gchar *room_id,
	gint64       before,
	guint        limit,
	gint64      *oldest_position,
	GError     **error
){
	g_autoptr(OrmResult) result = NULL;
	GPtrArray *out;
	guint i;
	gboolean failed;

	failed = FALSE;
	*oldest_position = before;
	/* the room's queued writes first (the store's own reads run on its
	 * thread, after them; this waits only for a direct caller) */
	if (MATRIX_STORE_SQL(store)->writer != NULL)
		matrix_store_writer_wait_room_internal(MATRIX_STORE_SQL(store)->writer, room_id);
	result = sql_query(MATRIX_STORE_SQL(store),
	                   "SELECT event, position FROM timeline WHERE room_id = ? AND position < ? "
	                   "ORDER BY position DESC LIMIT ?",
	                   param_int(param_int(param_str(NULL, room_id), before), limit), "read", error);
	if (result == NULL)
		return NULL;

	out = g_ptr_array_new_with_free_func(g_free);
	while (sql_next(result, "read", &failed, error))
	{
		OrmRow *row;

		row = orm_result_get_row(result);
		if (row == NULL || orm_row_is_null(row, 0))
			continue;
		g_ptr_array_add(out, g_strdup(orm_row_get_string(row, 0)));
		*oldest_position = orm_row_get_integer(row, 1);
	}
	if (failed)
	{
		/* a partial page would read as the start of the room */
		*oldest_position = before;
		g_ptr_array_unref(out);
		return NULL;
	}
	g_ptr_array_set_free_func(out, NULL);

	/* Newest-first from SQL; callers get oldest first. */
	for (i = 0; i < out->len / 2; i++)
	{
		gpointer tmp;

		tmp = out->pdata[i];
		out->pdata[i] = out->pdata[out->len - 1 - i];
		out->pdata[out->len - 1 - i] = tmp;
	}
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

static gchar *
sql_get_pagination_token(
	MatrixStore *store,
	const gchar *room_id,
	GError     **error
){
	gchar *value;

	if (queued(store, MATRIX_STORE_OP_TOKEN, room_id, NULL, NULL, &value))
		return value;
	return sql_query_string(MATRIX_STORE_SQL(store), "SELECT prev_batch FROM room_tokens WHERE room_id = ?",
	                        param_str(NULL, room_id), "read", error);
}

static gboolean
sql_set_pagination_token(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *token,
	GError     **error
){
	if (MATRIX_STORE_SQL(store)->writer != NULL)
		return matrix_store_writer_record_internal(MATRIX_STORE_SQL(store)->writer, MATRIX_STORE_OP_TOKEN, room_id,
		                                           token, NULL, NULL, FALSE, error);
	if (token == NULL)
		return sql_exec(MATRIX_STORE_SQL(store), "DELETE FROM room_tokens WHERE room_id = ?",
		                param_str(NULL, room_id), "write", error);
	return sql_exec(MATRIX_STORE_SQL(store),
	                "INSERT INTO room_tokens (room_id, prev_batch) VALUES (?, ?) "
	                "ON CONFLICT (room_id) DO UPDATE SET prev_batch = excluded.prev_batch",
	                param_str(param_str(NULL, room_id), token), "write", error);
}

static gchar *
sql_get_pickle(
	MatrixStore *store,
	const gchar *kind,
	const gchar *id,
	GError     **error
){
	gchar *value;

	if (queued(store, MATRIX_STORE_OP_PICKLE, kind, id, NULL, &value))
		return value;
	return sql_query_string(MATRIX_STORE_SQL(store), "SELECT pickle FROM pickles WHERE kind = ? AND id = ?",
	                        param_str(param_str(NULL, kind), id), "read", error);
}

static gboolean
sql_set_pickle(
	MatrixStore *store,
	const gchar *kind,
	const gchar *id,
	const gchar *pickle,
	GError     **error
){
	GList *params;

	if (MATRIX_STORE_SQL(store)->writer != NULL)
		return matrix_store_writer_record_internal(MATRIX_STORE_SQL(store)->writer, MATRIX_STORE_OP_PICKLE, kind, id,
		                                           pickle, NULL, FALSE, error);
	params = param_str(param_str(NULL, kind), id);
	if (pickle == NULL)
		return sql_exec(MATRIX_STORE_SQL(store), "DELETE FROM pickles WHERE kind = ? AND id = ?",
		                params, "write", error);
	return sql_exec(MATRIX_STORE_SQL(store),
	                "INSERT INTO pickles (kind, id, pickle) VALUES (?, ?, ?) "
	                "ON CONFLICT (kind, id) DO UPDATE SET pickle = excluded.pickle",
	                param_str(params, pickle), "write", error);
}

static gboolean
tree_key_to_array(
	gpointer key,
	gpointer value,
	gpointer data
){
	g_ptr_array_add(data, g_strdup(key));
	return FALSE;
}

/* The ids of every pickle of @kind, in order, with queued writes merged. */
static gchar **
sql_list_pickle_ids(
	MatrixStore *store,
	const gchar *kind,
	GError     **error
){
	MatrixStoreSql *self = MATRIX_STORE_SQL(store);
	g_autoptr(GHashTable) pending = NULL;
	g_autoptr(GTree) ids = NULL;
	g_auto(GStrv) stored = NULL;
	g_autofree gchar *prefix = NULL;
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	GPtrArray *out;
	guint i;

	/* the queue first: a write the thread finishes between the two reads
	 * is then in both, never in neither */
	if (self->writer != NULL)
	{
		prefix = g_strconcat("p\x1f", kind, "\x1f", NULL);
		pending = matrix_store_writer_collect_internal(self->writer, prefix);
	}
	stored = sql_query_strv(self, "SELECT id FROM pickles WHERE kind = ? ORDER BY id",
	                        param_str(NULL, kind), "read", error);
	if (stored == NULL || pending == NULL || g_hash_table_size(pending) == 0)
		return g_steal_pointer(&stored);
	ids = g_tree_new_full(compare_ids, NULL, g_free, NULL);
	for (i = 0; stored[i] != NULL; i++)
		g_tree_insert(ids, g_strdup(stored[i]), GINT_TO_POINTER(1));
	g_hash_table_iter_init(&iter, pending);
	while (g_hash_table_iter_next(&iter, &key, &value))
	{
		if (value == NULL)
			g_tree_remove(ids, key);
		else
			g_tree_insert(ids, g_strdup(key), GINT_TO_POINTER(1));
	}
	out = g_ptr_array_new();
	g_tree_foreach(ids, tree_key_to_array, out);
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/*
 * matrix_store_sql_list_pickles_internal:
 * Every pickle of @kind with its id, ordered by id, in one query.  Only
 * for a store without queued writes (a thread handle, on its thread):
 * matrix_store_list_pickles_internal() merges the queue otherwise.
 *
 * Returns: (transfer full) (element-type MatrixStorePickleRow) (nullable):
 *   the rows, or %NULL with @error set
 */
GPtrArray *
matrix_store_sql_list_pickles_internal(
	MatrixStoreSql *self,
	const gchar    *kind,
	GError        **error
){
	g_autoptr(OrmResult) result = NULL;
	GPtrArray *out;
	gboolean failed;

	failed = FALSE;
	result = sql_query(self, "SELECT id, pickle FROM pickles WHERE kind = ? ORDER BY id",
	                   param_str(NULL, kind), "read", error);
	if (result == NULL)
		return NULL;
	out = g_ptr_array_new_with_free_func(matrix_store_pickle_row_free_internal);
	while (sql_next(result, "read", &failed, error))
	{
		MatrixStorePickleRow *row;
		OrmRow *orm_row;

		orm_row = orm_result_get_row(result);
		if (orm_row == NULL || orm_row_is_null(orm_row, 0) || orm_row_is_null(orm_row, 1))
			continue;
		row = g_new0(MatrixStorePickleRow, 1);
		row->id = g_strdup(orm_row_get_string(orm_row, 0));
		row->pickle = g_strdup(orm_row_get_string(orm_row, 1));
		g_ptr_array_add(out, row);
	}
	if (failed)
	{
		/* a partial list would restore as if the rest never existed */
		g_ptr_array_unref(out);
		return NULL;
	}
	return out;
}

/* One timeline event by its id.  Only for a store without queued writes,
 * see matrix_store_find_timeline_event_internal(). */
gchar *
matrix_store_sql_find_timeline_event_internal(
	MatrixStoreSql *self,
	const gchar    *room_id,
	const gchar    *event_id,
	GError        **error
){
	return sql_query_string(self, "SELECT event FROM timeline WHERE room_id = ? AND event_id = ?",
	                        param_str(param_str(NULL, room_id), event_id), "read", error);
}

/*
 * matrix_store_sql_max_index_by_group_internal:
 * For pickle ids of the form "group|number": the largest number of each
 * group, in one aggregate query (no row is held in memory; the result is
 * one entry per group).  Thread handles only, as
 * matrix_store_sql_list_pickles_internal().
 *
 * Returns: (transfer full) (nullable): group -> GUINT_TO_POINTER(max + 1)
 */
GHashTable *
matrix_store_sql_max_index_by_group_internal(
	MatrixStoreSql *self,
	const gchar    *kind,
	GError        **error
){
	g_autoptr(OrmResult) result = NULL;
	GHashTable *out;
	gboolean failed;

	failed = FALSE;
	result = sql_query(self,
	                   "SELECT substr(id, 1, instr(id, '|') - 1), "
	                   "max(CAST(substr(id, instr(id, '|') + 1) AS INTEGER)) "
	                   "FROM pickles WHERE kind = ? AND instr(id, '|') > 1 GROUP BY 1",
	                   param_str(NULL, kind), "read", error);
	if (result == NULL)
		return NULL;
	out = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	while (sql_next(result, "read", &failed, error))
	{
		OrmRow *row = orm_result_get_row(result);
		gint64 max;

		if (row == NULL || orm_row_is_null(row, 0) || orm_row_is_null(row, 1))
			continue;
		max = orm_row_get_integer(row, 1);
		if (max < 0 || max >= G_MAXUINT32)
			continue;
		g_hash_table_replace(out, g_strdup(orm_row_get_string(row, 0)), GUINT_TO_POINTER((guint)max + 1));
	}
	if (failed)
	{
		g_hash_table_unref(out);
		return NULL;
	}
	return out;
}

/* ── Batches ─────────────────────────────────────────────────────────── */

static gboolean
sql_begin_batch(
	MatrixStore *store,
	GError     **error
){
	MatrixStoreSql *self;
	GError *local_error;

	self = MATRIX_STORE_SQL(store);
	if (self->writer != NULL)
		return matrix_store_writer_begin_internal(self->writer, error);
	if (self->batch || orm_connection_in_transaction(self->connection))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A store batch is already open; batches do not nest");
		return FALSE;
	}
	local_error = NULL;
	if (!tx_begin(self->connection, &local_error))
	{
		store_error(error, local_error, "batch");
		return FALSE;
	}
	self->batch = TRUE;
	return TRUE;
}

static gboolean
sql_commit_batch(
	MatrixStore *store,
	GError     **error
){
	MatrixStoreSql *self;
	GError *local_error;

	self = MATRIX_STORE_SQL(store);
	if (self->writer != NULL)
		return matrix_store_writer_commit_internal(self->writer, error);
	if (!self->batch)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "No store batch is open");
		return FALSE;
	}
	self->batch = FALSE;
	local_error = NULL;
	if (!tx_commit(self->connection, &local_error))
	{
		store_error(error, local_error, "commit");
		return FALSE;
	}
	return TRUE;
}

static void
sql_rollback_batch(
	MatrixStore *store
){
	MatrixStoreSql *self;

	self = MATRIX_STORE_SQL(store);
	if (self->writer != NULL)
	{
		matrix_store_writer_rollback_internal(self->writer);
		return;
	}
	if (!self->batch)
		return;
	self->batch = FALSE;
	tx_rollback(self->connection);
}

/* ── The event index ─────────────────────────────────────────────────── */

#define INDEX_COLUMNS \
	"room_id, event_id, sender, ts, type, msgtype, body, url, mimetype, filename, size, " \
	"thread_root, reply_to, edited, encrypted"

static gboolean
sql_index_event(
	MatrixStore        *store,
	MatrixIndexedEvent *event,
	GError            **error
){
	g_autofree gchar *search = NULL;
	GList *params;
	gint64 size;

	search = matrix_indexed_event_get_search_text(event);
	size = matrix_indexed_event_get_size(event);
	params = param_str(NULL, matrix_indexed_event_get_room_id(event));
	params = param_str(params, matrix_indexed_event_get_event_id(event));
	params = param_str(params, matrix_indexed_event_get_sender(event));
	params = param_int(params, matrix_indexed_event_get_origin_server_ts(event));
	params = param_str(params, matrix_indexed_event_get_event_type(event));
	params = param_opt(params, matrix_indexed_event_get_msgtype(event));
	params = param_opt(params, matrix_indexed_event_get_body(event));
	params = param_opt(params, matrix_indexed_event_get_url(event));
	params = param_opt(params, matrix_indexed_event_get_mimetype(event));
	params = param_opt(params, matrix_indexed_event_get_filename(event));
	params = g_list_append(params, size >= 0 ? orm_value_new_integer(size) : orm_value_new_null());
	params = param_opt(params, matrix_indexed_event_get_thread_root(event));
	params = param_opt(params, matrix_indexed_event_get_reply_to(event));
	params = param_int(params, matrix_indexed_event_get_edited(event) ? 1 : 0);
	params = param_int(params, matrix_indexed_event_get_encrypted(event) ? 1 : 0);
	params = param_str(params, search);
	return sql_exec(MATRIX_STORE_SQL(store),
	                "INSERT OR REPLACE INTO event_index (" INDEX_COLUMNS ", search_text) "
	                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	                params, "index", error);
}

static gboolean
sql_unindex_event(
	MatrixStore *store,
	const gchar *room_id,
	const gchar *event_id,
	GError     **error
){
	return sql_exec(MATRIX_STORE_SQL(store), "DELETE FROM event_index WHERE room_id = ? AND event_id = ?",
	                param_str(param_str(NULL, room_id), event_id), "index", error);
}

/* Appends "AND column IN (?, ...)" for a non-empty term list. */
static GList *
where_in(
	GString             *sql,
	GList               *params,
	const gchar         *column,
	const gchar * const *terms
){
	guint i;

	if (terms == NULL || terms[0] == NULL)
		return params;
	g_string_append_printf(sql, " AND %s IN (", column);
	for (i = 0; terms[i] != NULL; i++)
	{
		g_string_append(sql, i == 0 ? "?" : ", ?");
		params = param_str(params, terms[i]);
	}
	g_string_append_c(sql, ')');
	return params;
}

/* Reads one result row in INDEX_COLUMNS order. */
static MatrixIndexedEvent *
row_to_event(
	OrmRow *row
){
	MatrixIndexedEvent *event;

#define COL(i) (orm_row_is_null(row, (i)) ? NULL : orm_row_get_string(row, (i)))
	event = matrix_indexed_event_new(COL(0), COL(1), COL(2), orm_row_get_integer(row, 3), COL(4));
	matrix_indexed_event_set_msgtype(event, COL(5));
	matrix_indexed_event_set_body(event, COL(6));
	matrix_indexed_event_set_media(event, COL(7), COL(8), COL(9),
	                               orm_row_is_null(row, 10) ? -1 : orm_row_get_integer(row, 10));
	matrix_indexed_event_set_relations(event, COL(11), COL(12));
	matrix_indexed_event_set_edited(event, orm_row_get_integer(row, 13) != 0);
	matrix_indexed_event_set_encrypted(event, orm_row_get_integer(row, 14) != 0);
#undef COL
	return event;
}

/*
 * sql_query_index:
 *
 * Builds one parameterised SELECT reproducing
 * matrix_event_query_matches(): only placeholders carry the query's
 * values; column names and operators are fixed strings.
 */
static GPtrArray *
sql_query_index(
	MatrixStore      *store,
	MatrixEventQuery *query,
	GError          **error
){
	g_autoptr(GString) sql = NULL;
	g_autoptr(OrmResult) result = NULL;
	GPtrArray *out;
	GList *params;
	const gchar *mimetype;
	const gchar *text;
	const gchar *dir;
	gboolean prefix;
	gboolean failed;

	failed = FALSE;
	sql = g_string_new("SELECT " INDEX_COLUMNS " FROM event_index WHERE 1");
	params = NULL;
	params = where_in(sql, params, "room_id", matrix_event_query_get_rooms(query));
	params = where_in(sql, params, "sender", matrix_event_query_get_senders(query));
	params = where_in(sql, params, "type", matrix_event_query_get_event_types(query));
	params = where_in(sql, params, "msgtype", matrix_event_query_get_msgtypes(query));
	if (matrix_event_query_get_since(query) != G_MININT64)
	{
		g_string_append(sql, " AND ts >= ?");
		params = param_int(params, matrix_event_query_get_since(query));
	}
	if (matrix_event_query_get_until(query) != G_MAXINT64)
	{
		g_string_append(sql, " AND ts < ?");
		params = param_int(params, matrix_event_query_get_until(query));
	}
	if (matrix_event_query_get_media_only(query))
		g_string_append(sql, " AND (url IS NOT NULL OR mimetype IS NOT NULL)");
	mimetype = matrix_event_query_get_mimetype(query, &prefix);
	if (mimetype != NULL && prefix)
	{
		/* substr() rather than LIKE: no wildcard in the value can widen
		 * the match.  SQLite counts characters, so pass a char count. */
		g_string_append(sql, " AND substr(mimetype, 1, ?) = ?");
		params = param_int(params, g_utf8_strlen(mimetype, -1));
		params = param_str(params, mimetype);
	}
	else if (mimetype != NULL)
	{
		g_string_append(sql, " AND mimetype = ?");
		params = param_str(params, mimetype);
	}
	text = matrix_event_query_get_text(query);
	if (text != NULL)
	{
		g_string_append(sql, " AND instr(search_text, ?) > 0");
		params = param_str(params, text);
	}
	dir = matrix_event_query_get_newest_first(query) ? "DESC" : "ASC";
	g_string_append_printf(sql, " ORDER BY ts %s, room_id %s, event_id %s LIMIT ?", dir, dir, dir);
	params = param_int(params, matrix_event_query_get_limit(query));

	result = sql_query(MATRIX_STORE_SQL(store), sql->str, params, "index query", error);
	if (result == NULL)
		return NULL;
	out = g_ptr_array_new_with_free_func((GDestroyNotify)matrix_indexed_event_unref);
	while (sql_next(result, "index query", &failed, error))
	{
		OrmRow *row;

		row = orm_result_get_row(result);
		if (row != NULL)
			g_ptr_array_add(out, row_to_event(row));
	}
	if (failed)
	{
		g_ptr_array_unref(out);
		return NULL;
	}
	return out;
}

static gboolean
sql_purge_index(
	MatrixStore *store,
	const gchar *room_id,
	gboolean     encrypted_only,
	GError     **error
){
	const gchar *sql;

	if (room_id != NULL)
	{
		sql = encrypted_only ? "DELETE FROM event_index WHERE room_id = ? AND encrypted = 1"
		                     : "DELETE FROM event_index WHERE room_id = ?";
		return sql_exec(MATRIX_STORE_SQL(store), sql, param_str(NULL, room_id), "index purge", error);
	}
	sql = encrypted_only ? "DELETE FROM event_index WHERE encrypted = 1" : "DELETE FROM event_index";
	return sql_exec(MATRIX_STORE_SQL(store), sql, NULL, "index purge", error);
}

static gint64
sql_count_index(
	MatrixStore *store,
	const gchar *room_id,
	GError     **error
){
	gboolean failed;
	gint64 n;

	n = 0;
	if (room_id != NULL)
		sql_query_int(MATRIX_STORE_SQL(store), "SELECT COUNT(*) FROM event_index WHERE room_id = ?",
		              param_str(NULL, room_id), &n, &failed, error);
	else
		sql_query_int(MATRIX_STORE_SQL(store), "SELECT COUNT(*) FROM event_index", NULL, &n, &failed, error);
	return failed ? -1 : n;
}

/*
 * sql_open_thread_handle:
 *
 * A second connection to the same database through the same keyed
 * engine, for one other thread (the event index's): SQLite connections
 * are never shared between threads.  No migrations: the store ran them.
 */
static MatrixStore *
sql_open_thread_handle(
	MatrixStore *store,
	GError     **error
){
	MatrixStoreSql *self = MATRIX_STORE_SQL(store);
	g_autoptr(MatrixStoreSql) handle = NULL;
	GError *local_error = NULL;

	handle = g_object_new(MATRIX_TYPE_STORE_SQL, NULL);
	handle->handle = TRUE;
	handle->engine = g_object_ref(self->engine);
	handle->connection = orm_engine_connect(self->engine, &local_error);
	if (handle->connection == NULL || !configure_connection(handle->connection, FALSE, &local_error))
	{
		store_error(error, local_error, "open");
		return NULL;
	}
	return MATRIX_STORE(g_steal_pointer(&handle));
}

static void
matrix_store_sql_iface_init(
	MatrixStoreInterface *iface
){
	iface->get_value = sql_get_value;
	iface->set_value = sql_set_value;
	iface->get_account_data = sql_get_account_data;
	iface->set_account_data = sql_set_account_data;
	iface->get_state_event = sql_get_state_event;
	iface->set_state_event = sql_set_state_event;
	iface->get_state_events = sql_get_state_events;
	iface->add_timeline_event = sql_add_timeline_event;
	iface->get_timeline = sql_get_timeline;
	iface->get_pagination_token = sql_get_pagination_token;
	iface->set_pagination_token = sql_set_pagination_token;
	iface->get_pickle = sql_get_pickle;
	iface->set_pickle = sql_set_pickle;
	iface->list_pickle_ids = sql_list_pickle_ids;
	iface->begin_batch = sql_begin_batch;
	iface->commit_batch = sql_commit_batch;
	iface->rollback_batch = sql_rollback_batch;
	iface->index_event = sql_index_event;
	iface->unindex_event = sql_unindex_event;
	iface->query_index = sql_query_index;
	iface->purge_index = sql_purge_index;
	iface->count_index = sql_count_index;
	iface->open_thread_handle = sql_open_thread_handle;
	iface->remove_timeline_event = sql_remove_timeline_event;
}
