/* matrix-event-index-worker.c - the event index's own thread
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Everything the event index does on disk happens on one thread of its
 * own, never on the main loop: writing rows (each batch in one
 * transaction), removing them, answering queries, reading stored history
 * for the history walk.  The thread has its own database connection
 * (matrix_store_open_thread_handle()), which it opens itself: opening
 * one keys an SQLCipher connection and reads the database header, so it
 * is not done on the main loop either.  With the store in write-ahead
 * logging, its reads and writes do not block the main loop's sync
 * writes, nor the other way round.
 *
 * Jobs run one at a time, in the order they were given: a query given
 * after a write sees that write.  Writes and purges are fire-and-forget;
 * queries and reads answer through a GTask, whose callback runs in the
 * caller's main context.
 *
 * A store without thread handles (MatrixStoreMemory, the tests') has no
 * disk to wait for: its jobs run at once, in the caller's thread, with
 * the same answers.
 */

#include "matrix-glib.h"
#include "store/matrix-event-index-worker-private.h"
#include "store/matrix-store-writer-private.h"

#include <string.h>

typedef enum
{
	JOB_WRITE,
	JOB_PURGE,
	JOB_SET_VALUE,
	JOB_QUERY,
	JOB_READ,
	JOB_STOP
} JobKind;

typedef struct
{
	JobKind           kind;
	GPtrArray        *ops;          /* JOB_WRITE: MatrixIndexOp* */
	gchar            *room_id;      /* JOB_PURGE (NULL: all), JOB_READ */
	gboolean          encrypted_only;
	GStrv             walked;       /* JOB_PURGE: rooms whose walk marks go */
	gchar            *key;          /* JOB_SET_VALUE, JOB_READ (the done mark) */
	gchar            *value;
	MatrixEventQuery *query;        /* JOB_QUERY */
	gint64            before;       /* JOB_READ */
	guint             limit;
	GTask            *task;         /* JOB_QUERY, JOB_READ */
	guint64           written;      /* the store's writes queued before this job */
} Job;

struct _MatrixIndexWorker
{
	MatrixStore *store;     /* the store (ref): inline jobs */
	MatrixStore *handle;    /* the thread's own handle (opened and used on the thread) */
	GThread     *thread;
	GAsyncQueue *jobs;
};

/* Index threads told to stop that have not ended (they finish alone). */
static GMutex stopping_lock;
static GCond  stopping_cond;
static guint  stopping;   /* threads told to stop that have not ended */

/* What a read answers. */
typedef struct
{
	gchar  **rows;
	gint64   oldest;
	gboolean done;
} ReadResult;

static void
read_result_free(
	gpointer data
){
	ReadResult *read = data;

	g_strfreev(read->rows);
	g_free(read);
}

MatrixIndexOp *
matrix_index_op_new_internal(
	MatrixIndexedEvent *row,
	const gchar        *room_id,
	const gchar        *event_id
){
	MatrixIndexOp *op;

	op = g_new0(MatrixIndexOp, 1);
	op->row = row != NULL ? matrix_indexed_event_ref(row) : NULL;
	op->room_id = g_strdup(room_id);
	op->event_id = g_strdup(event_id);
	return op;
}

void
matrix_index_op_free_internal(
	gpointer data
){
	MatrixIndexOp *op = data;

	if (op->row != NULL)
		matrix_indexed_event_unref(op->row);
	g_free(op->room_id);
	g_free(op->event_id);
	g_free(op);
}

static void
job_free(
	Job *job
){
	if (job->ops != NULL)
		g_ptr_array_unref(job->ops);
	g_free(job->room_id);
	g_strfreev(job->walked);
	g_free(job->key);
	g_free(job->value);
	if (job->query != NULL)
		matrix_event_query_unref(job->query);
	g_clear_object(&job->task);
	g_free(job);
}

/* ── running a job (on the thread, or inline) ────────────────────────── */

/* Every write of a batch in one transaction (when the store has them). */
static void
run_write(
	MatrixStore *store,
	GPtrArray   *ops
){
	g_autoptr(GError) error = NULL;
	gboolean own;
	guint i;

	own = matrix_store_begin_batch(store, NULL);
	for (i = 0; i < ops->len; i++)
	{
		MatrixIndexOp *op = g_ptr_array_index(ops, i);
		gboolean ok;

		ok = op->row != NULL ? matrix_store_index_event(store, op->row, &error)
		                     : matrix_store_unindex_event(store, op->room_id, op->event_id, &error);
		if (!ok)
		{
			g_debug("Could not update the event index: %s", error->message);
			g_clear_error(&error);
		}
	}
	if (own && !matrix_store_commit_batch(store, &error))
		g_warning("Could not write the event index: %s", error->message);
}

static void
run_job(
	MatrixStore *store,
	Job         *job
){
	g_autoptr(GError) error = NULL;

	switch (job->kind)
	{
	case JOB_WRITE:
		run_write(store, job->ops);
		break;
	case JOB_PURGE:
	{
		guint i;

		if (!matrix_store_purge_index(store, job->room_id, job->encrypted_only, &error) &&
		    !g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED))
			g_warning("Could not clear the event index: %s", error->message);
		g_clear_error(&error);
		/* what went must be walked again: the rooms forget they were */
		for (i = 0; job->walked != NULL && job->walked[i] != NULL; i++)
			if (!matrix_store_set_value(store, job->walked[i], NULL, &error))
			{
				g_debug("Could not reset a history walk: %s", error->message);
				g_clear_error(&error);
			}
		break;
	}
	case JOB_SET_VALUE:
		if (!matrix_store_set_value(store, job->key, job->value, &error))
			g_debug("Could not store an index mark: %s", error->message);
		break;
	case JOB_QUERY:
	{
		GPtrArray *rows;

		if (g_task_return_error_if_cancelled(job->task))
			break;
		rows = matrix_store_query_index(store, job->query, &error);
		if (rows == NULL)
			g_task_return_error(job->task, g_steal_pointer(&error));
		else
			g_task_return_pointer(job->task, rows, (GDestroyNotify)g_ptr_array_unref);
		break;
	}
	case JOB_READ:
	{
		ReadResult *read;

		if (g_task_return_error_if_cancelled(job->task))
			break;
		read = g_new0(ReadResult, 1);
		read->oldest = job->before;
		/* the walk's first read says when the room was walked before */
		if (job->key != NULL)
		{
			g_autofree gchar *mark = matrix_store_get_value(store, job->key, NULL);

			read->done = g_strcmp0(mark, "1") == 0;
		}
		if (!read->done)
		{
			read->rows = matrix_store_get_timeline(store, job->room_id, job->before, job->limit, &read->oldest,
			                                       &error);
			if (read->rows == NULL)
			{
				read_result_free(read);
				g_task_return_error(job->task, g_steal_pointer(&error));
				break;
			}
		}
		g_task_return_pointer(job->task, read, read_result_free);
		break;
	}
	case JOB_STOP:
	default:
		break;
	}
}

/* Without a connection: a job that answers fails, writes are dropped. */
static void
fail_job(
	Job          *job,
	const GError *error
){
	if (job->task != NULL && !g_task_return_error_if_cancelled(job->task))
		g_task_return_error(job->task, g_error_copy(error));
}

static gpointer
worker_main(
	gpointer data
){
	MatrixIndexWorker *self = data;
	g_autoptr(GError) error = NULL;

	/* the thread's own connection, opened here and not by the caller */
	self->handle = matrix_store_open_thread_handle(self->store, &error);
	if (self->handle == NULL)
		g_warning("The event index cannot open its connection: %s", error->message);

	for (;;)
	{
		Job *job = g_async_queue_pop(self->jobs);
		gboolean stop = job->kind == JOB_STOP;

		/* reads see the store's writes queued before them: the store
		 * writes through a thread of its own, on another connection */
		if (job->kind == JOB_READ || job->kind == JOB_QUERY)
			matrix_store_wait_written_internal(self->store, job->written);
		if (self->handle != NULL)
			run_job(self->handle, job);
		else
			fail_job(job, error);
		job_free(job);
		if (stop)
			break;
	}
	/* closed here too (closing checkpoints the log), and the worker
	 * freed: whoever stopped it did not wait (worker_free_internal()) */
	g_clear_object(&self->handle);
	g_async_queue_unref(self->jobs);
	g_clear_object(&self->store);
	g_free(self);
	g_mutex_lock(&stopping_lock);
	stopping--;
	g_cond_broadcast(&stopping_cond);
	g_mutex_unlock(&stopping_lock);
	return NULL;
}

/* Gives @job to the thread, or runs it now without one. */
static void
submit(
	MatrixIndexWorker *self,
	Job               *job
){
	if (self->thread != NULL)
	{
		job->written = matrix_store_get_write_seq_internal(self->store);
		g_async_queue_push(self->jobs, job);
		return;
	}
	run_job(self->store, job);
	job_free(job);
}

/* ── stopped threads still finishing ─────────────────────────────────── */

/*
 * Blocks until every stopped index thread has ended, or @until
 * (g_get_monotonic_time()) has come.  FALSE when one is still at it.
 */
gboolean
matrix_index_worker_wait_stopped_until_internal(
	gint64 until
){
	gboolean ended;

	g_mutex_lock(&stopping_lock);
	while (stopping > 0 && g_cond_wait_until(&stopping_cond, &stopping_lock, until))
		;
	ended = stopping == 0;
	g_mutex_unlock(&stopping_lock);
	return ended;
}

/* Blocks until every stopped index thread has ended.  Tests only. */
void
matrix_index_worker_wait_stopped_for_testing(void)
{
	g_mutex_lock(&stopping_lock);
	while (stopping > 0)
		g_cond_wait(&stopping_cond, &stopping_lock);
	g_mutex_unlock(&stopping_lock);
}

/* ── the API ─────────────────────────────────────────────────────────── */

/*
 * matrix_index_worker_new_internal:
 *
 * The worker for @store: a thread (which opens its own handle) when the
 * store has handles, else inline.  Nothing here touches the disk.
 */
MatrixIndexWorker *
matrix_index_worker_new_internal(
	MatrixStore *store
){
	MatrixIndexWorker *self;

	self = g_new0(MatrixIndexWorker, 1);
	self->store = g_object_ref(store);
	if (MATRIX_STORE_GET_IFACE(store)->open_thread_handle == NULL)
		return self;
	self->jobs = g_async_queue_new();
	self->thread = g_thread_new("matrix-index", worker_main, self);
	return self;
}

/*
 * matrix_index_worker_free_internal:
 *
 * Lets the thread finish what it was given (writes are not lost), then
 * ends it.  Nothing here waits: the thread is detached, finishes its
 * queue, closes its connection and frees the worker by itself (the
 * caller must not touch it again).
 */
void
matrix_index_worker_free_internal(
	MatrixIndexWorker *self
){
	if (self == NULL)
		return;
	if (self->thread != NULL)
	{
		Job *stop = g_new0(Job, 1);

		stop->kind = JOB_STOP;
		g_mutex_lock(&stopping_lock);
		stopping++;
		g_mutex_unlock(&stopping_lock);
		g_thread_unref(g_steal_pointer(&self->thread));
		g_async_queue_push(self->jobs, stop);
		return;
	}
	g_clear_object(&self->handle);
	g_clear_object(&self->store);
	g_free(self);
}

/* Writes @ops (MatrixIndexOp*, taken) in one transaction. */
void
matrix_index_worker_write_internal(
	MatrixIndexWorker *self,
	GPtrArray         *ops
){
	Job *job;

	if (ops->len == 0)
	{
		g_ptr_array_unref(ops);
		return;
	}
	job = g_new0(Job, 1);
	job->kind = JOB_WRITE;
	job->ops = ops;
	submit(self, job);
}

/*
 * Removes rows (one room's or all; only encrypted ones if asked) and
 * the walk marks of @walked_rooms (store keys), so those rooms are
 * walked again.
 */
void
matrix_index_worker_purge_internal(
	MatrixIndexWorker   *self,
	const gchar         *room_id,
	gboolean             encrypted_only,
	const gchar * const *walked_rooms
){
	Job *job;

	job = g_new0(Job, 1);
	job->kind = JOB_PURGE;
	job->room_id = g_strdup(room_id);
	job->encrypted_only = encrypted_only;
	job->walked = g_strdupv((gchar **)walked_rooms);
	submit(self, job);
}

/* Sets (or with @value NULL removes) a store value, in order with the rest. */
void
matrix_index_worker_set_value_internal(
	MatrixIndexWorker *self,
	const gchar       *key,
	const gchar       *value
){
	Job *job;

	job = g_new0(Job, 1);
	job->kind = JOB_SET_VALUE;
	job->key = g_strdup(key);
	job->value = g_strdup(value);
	submit(self, job);
}

void
matrix_index_worker_query_async_internal(
	MatrixIndexWorker  *self,
	MatrixEventQuery   *query,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	Job *job;

	job = g_new0(Job, 1);
	job->kind = JOB_QUERY;
	job->query = matrix_event_query_ref(query);
	job->task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(job->task, matrix_index_worker_query_async_internal);
	submit(self, job);
}

GPtrArray *
matrix_index_worker_query_finish_internal(
	GAsyncResult *result,
	GError      **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

/*
 * Reads up to @limit stored events of @room_id before @before (the
 * history walk); with @done_key, first checks whether the room was
 * walked already (then no rows, *done TRUE).
 */
void
matrix_index_worker_read_async_internal(
	MatrixIndexWorker  *self,
	const gchar        *room_id,
	gint64              before,
	guint               limit,
	const gchar        *done_key,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	Job *job;

	job = g_new0(Job, 1);
	job->kind = JOB_READ;
	job->room_id = g_strdup(room_id);
	job->before = before;
	job->limit = limit;
	job->key = g_strdup(done_key);
	job->task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(job->task, matrix_index_worker_read_async_internal);
	submit(self, job);
}

gchar **
matrix_index_worker_read_finish_internal(
	GAsyncResult *result,
	gint64       *oldest,
	gboolean     *done,
	GError      **error
){
	ReadResult *read;
	gchar **rows;

	read = g_task_propagate_pointer(G_TASK(result), error);
	if (read == NULL)
		return NULL;
	*oldest = read->oldest;
	*done = read->done;
	rows = read->rows != NULL ? g_steal_pointer(&read->rows) : g_new0(gchar *, 1);
	read_result_free(read);
	return rows;
}
