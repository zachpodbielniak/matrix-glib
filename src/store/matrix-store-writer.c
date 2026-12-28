/* matrix-store-writer.c - the SQL store's own thread
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A MatrixStoreSql writes through a thread of its own, so the main loop
 * never waits for the disk (a commit syncs the write-ahead log: a few
 * milliseconds on a fast disk, much more on a slow or busy one, once per
 * sync batch and once per write outside one).
 *
 * The main loop records writes; a batch (or a single write outside one)
 * becomes one job, and the thread runs the jobs in order, each in one
 * transaction on its own connection (matrix_store_open_thread_handle()).
 * Every job has a sequence number; the thread publishes the last one it
 * finished, so anybody can wait for a write to be on disk.
 *
 * Reads on the main loop must see what is queued: an overlay holds the
 * newest queued value of every keyed item (kv, account data, a state
 * event, a pagination token, a pickle) until the thread has written it,
 * and the store answers from it first.  Lists (the state events of a
 * room, pickle ids) are merged with it.  A timeline read waits for the
 * room's queued writes (the store's own reads of the timeline, restore
 * and back-pagination, run on the thread instead, after the writes).
 *
 * Reads can also run on the thread (matrix_store_writer_run_async_
 * internal()): they come after every write queued before them.
 *
 * If a job fails, nothing after it is written before it (a later sync
 * position must never be on disk without the data before it): the job
 * and every write queued after it are held, in order.  Batches and
 * flushes report the failure and ask the thread to try the held jobs
 * again, so once the disk takes writes everything lands in its order and
 * the store works on by itself; nothing needs the process to restart.
 * Until then the overlay keeps answering reads of what is held.
 */

#include "store/matrix-store-writer-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

/* Jobs queued since the last one that reached the disk, while writes
 * fail: past it single writes are refused, so a disk that stays full
 * does not fill the memory instead. */
#define MAX_HELD (4096)

/* One queued write. */
typedef struct
{
	MatrixStoreOpKind kind;
	gchar            *a;
	gchar            *b;
	gchar            *c;
	gchar            *d;
	gboolean          prepend;
} StoreOp;

/* The newest queued value of one keyed item. */
typedef struct
{
	gchar    *value;    /* NULL: deleted */
	guint64   seq;      /* the job writing it; 0 while in an open batch */
	gboolean  secret;   /* a pickle: wiped when freed */
} Pending;

typedef enum
{
	JOB_WRITE,
	JOB_RUN,
	JOB_RETRY,      /* only the held writes */
	JOB_STOP
} JobKind;

typedef struct
{
	JobKind                kind;
	guint64                seq;
	GPtrArray             *ops;         /* StoreOp*: JOB_WRITE */
	MatrixStoreThreadFunc  func;        /* JOB_RUN */
	gpointer               data;
	GDestroyNotify         data_free;
	GDestroyNotify         result_free;
	GTask                 *task;        /* no source object: it may be freed on the thread */
	GDestroyNotify         last;        /* JOB_STOP: run on the thread once it is done */
	gpointer               last_data;
} Job;

/* (seq, key): the overlay entries in the order they were queued. */
typedef struct
{
	guint64  seq;
	gchar   *key;
	gchar   *room;      /* or NULL */
} Written;

struct _MatrixStoreWriter
{
	MatrixStore  *handle;       /* the thread's connection */
	GThread      *thread;
	GAsyncQueue  *jobs;

	GMutex        lock;
	GCond         cond;
	guint64       done_seq;     /* under lock: the last job finished */
	guint64       written_seq;  /* under lock: every write up to it is on disk */
	GError       *failed;       /* under lock: why writes are held, or NULL */

	/* the thread only */
	GQueue        held;         /* Job*: the write that failed and those after it */

	/* main loop only */
	guint64       enqueued_seq;
	guint64       retry_seq;    /* the last JOB_RETRY queued */
	GHashTable   *overlay;      /* key -> Pending* */
	GHashTable   *rooms;        /* room id -> guint64* (its last queued timeline/state job) */
	GQueue        written;      /* Written*, oldest first: what to prune */
	gboolean      batch;
	GPtrArray    *batch_ops;    /* StoreOp* */
	GHashTable   *batch_overlay;/* key -> Pending* */
	GHashTable   *batch_rooms;  /* room id set */
};

/* ── Small things ────────────────────────────────────────────────────── */

static void
store_op_free(
	gpointer data
){
	StoreOp *op = data;

	/* a pickle (encrypted, but key material all the same) does not
	 * linger in freed memory */
	if (op->kind == MATRIX_STORE_OP_PICKLE && op->c != NULL)
		matrix_secure_wipe(op->c, strlen(op->c));
	g_free(op->a);
	g_free(op->b);
	g_free(op->c);
	g_free(op->d);
	g_free(op);
}

static void
pending_free(
	gpointer data
){
	Pending *pending = data;

	if (pending->secret && pending->value != NULL)
		matrix_secure_wipe(pending->value, strlen(pending->value));
	g_free(pending->value);
	g_free(pending);
}

static void
written_free(
	gpointer data
){
	Written *written = data;

	g_free(written->key);
	g_free(written->room);
	g_free(written);
}

static void
job_free(
	Job *job
){
	if (job->ops != NULL)
		g_ptr_array_unref(job->ops);
	if (job->data != NULL && job->data_free != NULL)
		job->data_free(job->data);
	g_clear_object(&job->task);
	g_free(job);
}

/*
 * matrix_store_writer_key_internal:
 *
 * The overlay key of one keyed item; NULL for timeline events (a
 * timeline read waits for the room's writes instead).  Fields are
 * separated by U+001F, which no Matrix id or type contains.
 */
gchar *
matrix_store_writer_key_internal(
	MatrixStoreOpKind kind,
	const gchar      *a,
	const gchar      *b,
	const gchar      *c
){
	switch (kind)
	{
	case MATRIX_STORE_OP_VALUE:
		return g_strconcat("v\x1f", a, NULL);
	case MATRIX_STORE_OP_ACCOUNT_DATA:
		return g_strconcat("a\x1f", a != NULL ? a : "", "\x1f", b, NULL);
	case MATRIX_STORE_OP_STATE:
		return g_strconcat("s\x1f", a, "\x1f", b, "\x1f", c, NULL);
	case MATRIX_STORE_OP_TOKEN:
		return g_strconcat("t\x1f", a, NULL);
	case MATRIX_STORE_OP_PICKLE:
		return g_strconcat("p\x1f", a, "\x1f", b, NULL);
	case MATRIX_STORE_OP_TIMELINE:
	case MATRIX_STORE_OP_TIMELINE_REMOVE:
	default:
		return NULL;
	}
}

/* The value an op leaves for its key (NULL: deleted). */
static const gchar *
op_value(
	const StoreOp *op
){
	switch (op->kind)
	{
	case MATRIX_STORE_OP_VALUE:
	case MATRIX_STORE_OP_TOKEN:
		return op->b;
	case MATRIX_STORE_OP_ACCOUNT_DATA:
	case MATRIX_STORE_OP_PICKLE:
		return op->c;
	case MATRIX_STORE_OP_STATE:
		return op->d;
	case MATRIX_STORE_OP_TIMELINE:
	case MATRIX_STORE_OP_TIMELINE_REMOVE:
	default:
		return NULL;
	}
}

/* The room an op touches the timeline or state of, or NULL. */
static const gchar *
op_room(
	const StoreOp *op
){
	return op->kind == MATRIX_STORE_OP_TIMELINE || op->kind == MATRIX_STORE_OP_TIMELINE_REMOVE ||
	       op->kind == MATRIX_STORE_OP_STATE ? op->a : NULL;
}

/* The last job up to which every write is on disk. */
static guint64
written_seq(
	MatrixStoreWriter *self
){
	guint64 seq;

	g_mutex_lock(&self->lock);
	seq = self->written_seq;
	g_mutex_unlock(&self->lock);
	return seq;
}

/*
 * matrix_store_writer_check_internal:
 *
 * Whether every write the thread has run is on disk; the failure that
 * holds them up as an error for the caller (FALSE) otherwise.
 */
gboolean
matrix_store_writer_check_internal(
	MatrixStoreWriter *self,
	GError           **error
){
	gboolean ok = TRUE;

	g_mutex_lock(&self->lock);
	if (self->failed != NULL)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "An earlier store write failed: %s",
		            self->failed->message);
		ok = FALSE;
	}
	g_mutex_unlock(&self->lock);
	return ok;
}

/* ── The thread ──────────────────────────────────────────────────────── */

/* One op on the thread's connection. */
static gboolean
apply_op(
	MatrixStore *handle,
	StoreOp     *op,
	GError     **error
){
	switch (op->kind)
	{
	case MATRIX_STORE_OP_VALUE:
		return matrix_store_set_value(handle, op->a, op->b, error);
	case MATRIX_STORE_OP_ACCOUNT_DATA:
		/* global account data is room "" inside the store */
		return matrix_store_set_account_data(handle, op->a != NULL && *op->a != '\0' ? op->a : NULL, op->b, op->c,
		                                     error);
	case MATRIX_STORE_OP_STATE:
		return matrix_store_set_state_event(handle, op->a, op->b, op->c, op->d, error);
	case MATRIX_STORE_OP_TIMELINE:
		return matrix_store_add_timeline_event(handle, op->a, op->b, op->c, op->prepend, NULL, error);
	case MATRIX_STORE_OP_TIMELINE_REMOVE:
		return matrix_store_remove_timeline_event(handle, op->a, op->b, error);
	case MATRIX_STORE_OP_TOKEN:
		return matrix_store_set_pagination_token(handle, op->a, op->b, error);
	case MATRIX_STORE_OP_PICKLE:
		return matrix_store_set_pickle(handle, op->a, op->b, op->c, error);
	default:
		g_return_val_if_reached(FALSE);
	}
}

/* Every op of a write job in one transaction, or none of them. */
static gboolean
write_ops(
	MatrixStoreWriter *self,
	Job               *job,
	GError           **error
){
	guint i;

	if (!matrix_store_begin_batch(self->handle, error))
		return FALSE;
	for (i = 0; i < job->ops->len; i++)
	{
		if (!apply_op(self->handle, g_ptr_array_index(job->ops, i), error))
		{
			matrix_store_rollback_batch(self->handle);
			return FALSE;
		}
	}
	return matrix_store_commit_batch(self->handle, error);
}

/*
 * run_write:
 * One write job (taken).  Behind a failed one it is held, unwritten: a
 * later write never lands before an earlier one.
 */
static void
run_write(
	MatrixStoreWriter *self,
	Job               *job
){
	g_autoptr(GError) error = NULL;

	if (!g_queue_is_empty(&self->held))
	{
		g_queue_push_tail(&self->held, job);
		return;
	}
	if (write_ops(self, job, &error))
	{
		job_free(job);
		return;
	}
	g_warning("A store write failed; it and the writes after it are held and tried again: %s", error->message);
	g_queue_push_tail(&self->held, job);
	g_mutex_lock(&self->lock);
	self->failed = g_steal_pointer(&error);
	g_mutex_unlock(&self->lock);
}

/* Tries the held writes again, in order, as far as they go. */
static void
run_held(
	MatrixStoreWriter *self
){
	guint written = 0;
	Job *job;

	while ((job = g_queue_peek_head(&self->held)) != NULL)
	{
		g_autoptr(GError) error = NULL;

		if (!write_ops(self, job, &error))
		{
			g_debug("The held store writes still fail: %s", error->message);
			g_mutex_lock(&self->lock);
			g_clear_error(&self->failed);
			self->failed = g_steal_pointer(&error);
			g_mutex_unlock(&self->lock);
			return;
		}
		g_queue_pop_head(&self->held);
		job_free(job);
		written++;
	}
	if (written == 0)
		return;
	g_message("The store takes writes again; %u held jobs are on disk", written);
	g_mutex_lock(&self->lock);
	g_clear_error(&self->failed);
	g_mutex_unlock(&self->lock);
}

/* A job of work: run, answered on the caller's main context. */
static void
run_func(
	MatrixStoreWriter *self,
	Job               *job
){
	GCancellable *cancellable = g_task_get_cancellable(job->task);
	GError *error = NULL;
	gpointer result;

	if (g_task_return_error_if_cancelled(job->task))
		return;
	result = job->func(self->handle, job->data, cancellable, &error);
	if (error != NULL)
	{
		if (result != NULL && job->result_free != NULL)
			job->result_free(result);
		g_task_return_error(job->task, error);
	}
	else
		g_task_return_pointer(job->task, result, job->result_free);
}

static void writer_destroy(MatrixStoreWriter *self);

/*
 * writer_thread:
 * Runs the jobs in order until JOB_STOP.  The stop job owns the writer:
 * once everything queued before it is written, the thread closes its
 * connection, runs the stop job's @last (the store closing its own
 * connection) and frees the writer, all here, so whoever dropped the
 * store never waits for any of it.
 */
static gpointer
writer_thread(
	gpointer data
){
	MatrixStoreWriter *self = data;
	GDestroyNotify last = NULL;
	gpointer last_data = NULL;

	for (;;)
	{
		Job *job = g_async_queue_pop(self->jobs);
		JobKind kind = job->kind;
		guint64 seq = job->seq;
		Job *first;

		if (kind == JOB_WRITE)
			run_write(self, g_steal_pointer(&job));
		else if (kind == JOB_RUN)
			run_func(self, job);
		else
			run_held(self);   /* JOB_STOP: the last chance */
		first = g_queue_peek_head(&self->held);
		g_mutex_lock(&self->lock);
		if (seq > self->done_seq)
			self->done_seq = seq;
		self->written_seq = first != NULL ? first->seq - 1 : self->done_seq;
		g_cond_broadcast(&self->cond);
		g_mutex_unlock(&self->lock);
		if (kind == JOB_STOP)
		{
			last = job->last;
			last_data = job->last_data;
		}
		if (job != NULL)
			job_free(job);
		if (kind == JOB_STOP)
			break;
	}
	writer_destroy(self);
	if (last != NULL)
		last(last_data);
	return NULL;
}

/* ── Life ────────────────────────────────────────────────────────────── */

/*
 * matrix_store_writer_new_internal:
 * @handle: (transfer full): the thread's connection
 */
MatrixStoreWriter *
matrix_store_writer_new_internal(
	MatrixStore *handle
){
	MatrixStoreWriter *self;

	self = g_new0(MatrixStoreWriter, 1);
	self->handle = handle;
	self->jobs = g_async_queue_new();
	g_mutex_init(&self->lock);
	g_cond_init(&self->cond);
	self->overlay = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, pending_free);
	self->rooms = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	g_queue_init(&self->written);
	g_queue_init(&self->held);
	self->thread = g_thread_new("matrix-store", writer_thread, self);
	return self;
}

/* On the thread, after its last job: its connection and the writer. */
static void
writer_destroy(
	MatrixStoreWriter *self
){
	g_async_queue_unref(self->jobs);
	if (!g_queue_is_empty(&self->held))
		g_warning("The store closes with %u writes it could not make", g_queue_get_length(&self->held));
	g_queue_clear_full(&self->held, (GDestroyNotify)job_free);
	g_object_unref(self->handle);   /* closes the thread's connection here */
	g_clear_error(&self->failed);
	g_hash_table_unref(self->overlay);
	g_hash_table_unref(self->rooms);
	g_queue_clear_full(&self->written, written_free);
	g_mutex_clear(&self->lock);
	g_cond_clear(&self->cond);
	g_free(self);
}

/*
 * matrix_store_writer_free_internal:
 * @last: (nullable): run on the thread once everything is written and
 *   the thread's connection is closed
 * @last_data: data for @last
 *
 * Writes everything queued (an open batch is not committed: rolled
 * back, as closing a database does), then stops the thread.  Nothing
 * here waits: the thread does the rest on its own and frees the writer
 * (the caller must not touch it again).  The thread is detached.
 */
void
matrix_store_writer_free_internal(
	MatrixStoreWriter *self,
	GDestroyNotify     last,
	gpointer           last_data
){
	Job *stop;

	if (self == NULL)
	{
		if (last != NULL)
			last(last_data);
		return;
	}
	matrix_store_writer_rollback_internal(self);
	stop = g_new0(Job, 1);
	stop->kind = JOB_STOP;
	stop->seq = ++self->enqueued_seq;
	stop->last = last;
	stop->last_data = last_data;
	/* detach: the thread ends (and frees everything) by itself */
	g_thread_unref(self->thread);
	self->thread = NULL;
	g_async_queue_push(self->jobs, stop);
}

/* ── Queueing (main loop) ────────────────────────────────────────────── */

/* Forgets overlay entries the thread has written. */
static void
prune(
	MatrixStoreWriter *self
){
	guint64 done = written_seq(self);
	Written *written;

	while ((written = g_queue_peek_head(&self->written)) != NULL && written->seq <= done)
	{
		g_queue_pop_head(&self->written);
		if (written->key != NULL)
		{
			Pending *pending = g_hash_table_lookup(self->overlay, written->key);

			/* only when no later job wrote it again */
			if (pending != NULL && pending->seq <= done)
				g_hash_table_remove(self->overlay, written->key);
		}
		if (written->room != NULL)
		{
			guint64 *seq = g_hash_table_lookup(self->rooms, written->room);

			if (seq != NULL && *seq <= done)
				g_hash_table_remove(self->rooms, written->room);
		}
		written_free(written);
	}
}

/* Makes @key (or @room) pending under @seq. */
static void
note_written(
	MatrixStoreWriter *self,
	const gchar       *key,
	const gchar       *value,
	const gchar       *room,
	guint64            seq
){
	Written *written;

	if (key != NULL)
	{
		Pending *pending = g_new0(Pending, 1);

		pending->value = g_strdup(value);
		pending->seq = seq;
		pending->secret = g_str_has_prefix(key, "p\x1f");
		g_hash_table_replace(self->overlay, g_strdup(key), pending);
	}
	if (room != NULL)
	{
		guint64 *at = g_new(guint64, 1);

		*at = seq;
		g_hash_table_replace(self->rooms, g_strdup(room), at);
	}
	written = g_new0(Written, 1);
	written->seq = seq;
	written->key = g_strdup(key);
	written->room = g_strdup(room);
	g_queue_push_tail(&self->written, written);
}

static void
push_write(
	MatrixStoreWriter *self,
	GPtrArray         *ops,
	guint64            seq
){
	Job *job = g_new0(Job, 1);

	job->kind = JOB_WRITE;
	job->seq = seq;
	job->ops = ops;
	g_async_queue_push(self->jobs, job);
}

/*
 * matrix_store_writer_retry_internal:
 *
 * When writes are held after a failure, has the thread try them again
 * (one attempt at a time however often it is called).  Never waits.
 */
void
matrix_store_writer_retry_internal(
	MatrixStoreWriter *self
){
	gboolean wanted;
	Job *job;

	g_mutex_lock(&self->lock);
	wanted = self->failed != NULL && self->retry_seq <= self->done_seq;
	g_mutex_unlock(&self->lock);
	if (!wanted)
		return;
	job = g_new0(Job, 1);
	job->kind = JOB_RETRY;
	job->seq = self->retry_seq = ++self->enqueued_seq;
	g_async_queue_push(self->jobs, job);
}

/* Opens a batch.  While writes are held it fails, and has them tried
 * again: the caller's next attempt finds out. */
gboolean
matrix_store_writer_begin_internal(
	MatrixStoreWriter *self,
	GError           **error
){
	if (self->batch)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A store batch is already open; batches do not nest");
		return FALSE;
	}
	if (!matrix_store_writer_check_internal(self, error))
	{
		matrix_store_writer_retry_internal(self);
		return FALSE;
	}
	self->batch = TRUE;
	self->batch_ops = g_ptr_array_new_with_free_func(store_op_free);
	self->batch_overlay = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, pending_free);
	self->batch_rooms = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	return TRUE;
}

gboolean
matrix_store_writer_in_batch_internal(
	MatrixStoreWriter *self
){
	return self->batch;
}

/*
 * matrix_store_writer_record_internal:
 *
 * Queues one write: into the open batch, or as a job of its own.  A
 * failure is on the thread, after this returned: a flush reports it.  A
 * single write made while earlier ones are held is queued behind them
 * (what it says -- a session key, a ratchet -- may exist nowhere else);
 * only a batch, whose caller starts it over, and a queue grown past
 * %MAX_HELD are refused here.
 */
gboolean
matrix_store_writer_record_internal(
	MatrixStoreWriter *self,
	MatrixStoreOpKind  kind,
	const gchar       *a,
	const gchar       *b,
	const gchar       *c,
	const gchar       *d,
	gboolean           prepend,
	GError           **error
){
	g_autofree gchar *key = NULL;
	StoreOp *op;

	if ((self->batch || self->enqueued_seq - written_seq(self) > MAX_HELD) &&
	    !matrix_store_writer_check_internal(self, error))
		return FALSE;
	op = g_new0(StoreOp, 1);
	op->kind = kind;
	op->a = g_strdup(a);
	op->b = g_strdup(b);
	op->c = g_strdup(c);
	op->d = g_strdup(d);
	op->prepend = prepend;
	key = matrix_store_writer_key_internal(kind, a, b, c);
	if (self->batch)
	{
		if (key != NULL)
		{
			Pending *pending = g_new0(Pending, 1);

			pending->value = g_strdup(op_value(op));
			pending->secret = kind == MATRIX_STORE_OP_PICKLE;
			g_hash_table_replace(self->batch_overlay, g_steal_pointer(&key), pending);
		}
		if (op_room(op) != NULL)
			g_hash_table_add(self->batch_rooms, g_strdup(op_room(op)));
		g_ptr_array_add(self->batch_ops, op);
		return TRUE;
	}
	{
		GPtrArray *ops = g_ptr_array_new_with_free_func(store_op_free);
		guint64 seq = ++self->enqueued_seq;

		prune(self);
		note_written(self, key, op_value(op), op_room(op), seq);
		g_ptr_array_add(ops, op);
		push_write(self, ops, seq);
	}
	return TRUE;
}

/* Ends the open batch: its writes become one job (none: no job). */
gboolean
matrix_store_writer_commit_internal(
	MatrixStoreWriter *self,
	GError           **error
){
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	guint64 seq;

	if (!self->batch)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "No store batch is open");
		return FALSE;
	}
	self->batch = FALSE;
	if (!matrix_store_writer_check_internal(self, error))
	{
		matrix_store_writer_rollback_internal(self);
		return FALSE;
	}
	if (self->batch_ops->len == 0)
	{
		matrix_store_writer_rollback_internal(self);
		return TRUE;
	}
	prune(self);
	seq = ++self->enqueued_seq;
	g_hash_table_iter_init(&iter, self->batch_overlay);
	while (g_hash_table_iter_next(&iter, &key, &value))
		note_written(self, key, ((Pending *)value)->value, NULL, seq);
	g_hash_table_iter_init(&iter, self->batch_rooms);
	while (g_hash_table_iter_next(&iter, &key, NULL))
		note_written(self, NULL, NULL, key, seq);
	push_write(self, g_steal_pointer(&self->batch_ops), seq);
	g_clear_pointer(&self->batch_overlay, g_hash_table_unref);
	g_clear_pointer(&self->batch_rooms, g_hash_table_unref);
	return TRUE;
}

void
matrix_store_writer_rollback_internal(
	MatrixStoreWriter *self
){
	self->batch = FALSE;
	g_clear_pointer(&self->batch_ops, g_ptr_array_unref);
	g_clear_pointer(&self->batch_overlay, g_hash_table_unref);
	g_clear_pointer(&self->batch_rooms, g_hash_table_unref);
}

/* ── Reading what is queued (main loop) ──────────────────────────────── */

/*
 * matrix_store_writer_lookup_internal:
 * @value: (out) (transfer full) (nullable): the queued value (NULL:
 *   deleted)
 *
 * Returns: whether a write of @key is queued (then @value answers)
 */
gboolean
matrix_store_writer_lookup_internal(
	MatrixStoreWriter *self,
	const gchar       *key,
	gchar            **value
){
	Pending *pending;

	if (self->batch && (pending = g_hash_table_lookup(self->batch_overlay, key)) != NULL)
	{
		*value = g_strdup(pending->value);
		return TRUE;
	}
	prune(self);
	pending = g_hash_table_lookup(self->overlay, key);
	if (pending == NULL)
		return FALSE;
	*value = g_strdup(pending->value);
	return TRUE;
}

/*
 * matrix_store_writer_collect_internal:
 *
 * Every queued item whose key starts with @prefix, for merging into a
 * list read from the database: the rest of the key -> the queued value
 * (NULL: deleted).  The open batch's writes win over earlier jobs'.
 *
 * Returns: (transfer full): the table
 */
GHashTable *
matrix_store_writer_collect_internal(
	MatrixStoreWriter *self,
	const gchar       *prefix
){
	GHashTable *out;
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	gsize len = strlen(prefix);

	out = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	prune(self);
	g_hash_table_iter_init(&iter, self->overlay);
	while (g_hash_table_iter_next(&iter, &key, &value))
		if (g_str_has_prefix(key, prefix))
			g_hash_table_replace(out, g_strdup((const gchar *)key + len), g_strdup(((Pending *)value)->value));
	if (self->batch)
	{
		g_hash_table_iter_init(&iter, self->batch_overlay);
		while (g_hash_table_iter_next(&iter, &key, &value))
			if (g_str_has_prefix(key, prefix))
				g_hash_table_replace(out, g_strdup((const gchar *)key + len),
				                     g_strdup(((Pending *)value)->value));
	}
	return out;
}

/* Waits until every queued write of @room_id's timeline and state is on
 * disk (rarely anything: the store's own timeline reads run on the
 * thread). */
void
matrix_store_writer_wait_room_internal(
	MatrixStoreWriter *self,
	const gchar       *room_id
){
	guint64 *seq;

	prune(self);
	seq = g_hash_table_lookup(self->rooms, room_id);
	if (seq != NULL)
		matrix_store_writer_wait_internal(self, *seq);
}

/* The last job queued: wait for it to have everything queued so far. */
guint64
matrix_store_writer_get_seq_internal(
	MatrixStoreWriter *self
){
	return self->enqueued_seq;
}

/* Blocks until job @seq is finished (any thread but the store's own). */
void
matrix_store_writer_wait_internal(
	MatrixStoreWriter *self,
	guint64            seq
){
	g_mutex_lock(&self->lock);
	while (self->done_seq < seq)
		g_cond_wait(&self->cond, &self->lock);
	g_mutex_unlock(&self->lock);
}

/* ── Work on the thread ──────────────────────────────────────────────── */

/*
 * matrix_store_writer_run_async_internal:
 *
 * Runs @func on the store's thread, after every write queued before;
 * @callback comes on the caller's thread-default main context.  Its
 * source object is NULL: wrap it in a task of your own.
 */
void
matrix_store_writer_run_async_internal(
	MatrixStoreWriter    *self,
	MatrixStoreThreadFunc func,
	gpointer              data,
	GDestroyNotify        data_free,
	GDestroyNotify        result_free,
	GCancellable         *cancellable,
	GAsyncReadyCallback   callback,
	gpointer              user_data
){
	Job *job;

	job = g_new0(Job, 1);
	job->kind = JOB_RUN;
	job->seq = ++self->enqueued_seq;
	job->func = func;
	job->data = data;
	job->data_free = data_free;
	job->result_free = result_free;
	job->task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(job->task, matrix_store_writer_run_async_internal);
	g_async_queue_push(self->jobs, job);
}

gpointer
matrix_store_writer_run_finish_internal(
	GAsyncResult *result,
	GError      **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}
