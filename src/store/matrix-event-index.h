/* matrix-event-index.h - the searchable index of timeline messages
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_EVENT_INDEX_H
#define MATRIX_EVENT_INDEX_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "events/matrix-event.h"

G_BEGIN_DECLS

/**
 * MATRIX_EVENT_QUERY_MAX_LIMIT:
 *
 * The most rows one matrix_store_query_index() returns, whatever the
 * query's limit says.
 */
#define MATRIX_EVENT_QUERY_MAX_LIMIT (100000)

/**
 * MATRIX_EVENT_QUERY_MAX_TERMS:
 *
 * The most values one list filter of a #MatrixEventQuery holds (rooms,
 * senders, types, message types).
 */
#define MATRIX_EVENT_QUERY_MAX_TERMS (256)

/**
 * MATRIX_EVENT_QUERY_MAX_TEXT:
 *
 * The longest text filter of a #MatrixEventQuery, in bytes.
 */
#define MATRIX_EVENT_QUERY_MAX_TEXT (1024)

/* ── MatrixIndexedEvent ──────────────────────────────────────────────── */

#define MATRIX_TYPE_INDEXED_EVENT (matrix_indexed_event_get_type ())

/**
 * MatrixIndexedEvent:
 *
 * One message as the event index holds it: who sent what, where and
 * when, its text after the latest edit, and its attachment.  An opaque,
 * reference-counted value.
 */
typedef struct _MatrixIndexedEvent MatrixIndexedEvent;

GType
matrix_indexed_event_get_type(void) G_GNUC_CONST;

MatrixIndexedEvent *
matrix_indexed_event_new(
	const gchar *room_id,
	const gchar *event_id,
	const gchar *sender,
	gint64       origin_server_ts,
	const gchar *event_type
);

MatrixIndexedEvent *
matrix_indexed_event_new_from_event(
	MatrixEvent *event
);

MatrixIndexedEvent *
matrix_indexed_event_ref(
	MatrixIndexedEvent *self
);

void
matrix_indexed_event_unref(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_room_id(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_event_id(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_sender(
	MatrixIndexedEvent *self
);

gint64
matrix_indexed_event_get_origin_server_ts(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_event_type(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_msgtype(
	MatrixIndexedEvent *self
);

void
matrix_indexed_event_set_msgtype(
	MatrixIndexedEvent *self,
	const gchar        *msgtype
);

const gchar *
matrix_indexed_event_get_body(
	MatrixIndexedEvent *self
);

void
matrix_indexed_event_set_body(
	MatrixIndexedEvent *self,
	const gchar        *body
);

const gchar *
matrix_indexed_event_get_mimetype(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_filename(
	MatrixIndexedEvent *self
);

gint64
matrix_indexed_event_get_size(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_url(
	MatrixIndexedEvent *self
);

void
matrix_indexed_event_set_media(
	MatrixIndexedEvent *self,
	const gchar        *url,
	const gchar        *mimetype,
	const gchar        *filename,
	gint64              size
);

gboolean
matrix_indexed_event_has_media(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_thread_root(
	MatrixIndexedEvent *self
);

const gchar *
matrix_indexed_event_get_reply_to(
	MatrixIndexedEvent *self
);

void
matrix_indexed_event_set_relations(
	MatrixIndexedEvent *self,
	const gchar        *thread_root,
	const gchar        *reply_to
);

gboolean
matrix_indexed_event_get_edited(
	MatrixIndexedEvent *self
);

void
matrix_indexed_event_set_edited(
	MatrixIndexedEvent *self,
	gboolean            edited
);

gboolean
matrix_indexed_event_get_encrypted(
	MatrixIndexedEvent *self
);

void
matrix_indexed_event_set_encrypted(
	MatrixIndexedEvent *self,
	gboolean            encrypted
);

gchar *
matrix_indexed_event_get_search_text(
	MatrixIndexedEvent *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixIndexedEvent, matrix_indexed_event_unref)

/* ── MatrixEventQuery ────────────────────────────────────────────────── */

#define MATRIX_TYPE_EVENT_QUERY (matrix_event_query_get_type ())

/**
 * MatrixEventQuery:
 *
 * A question for the event index: filters that all have to hold (each
 * list filter matches any of its values), an order and a limit.  An
 * opaque, reference-counted value; build it with the setters, then pass
 * it to matrix_store_query_index().
 */
typedef struct _MatrixEventQuery MatrixEventQuery;

GType
matrix_event_query_get_type(void) G_GNUC_CONST;

MatrixEventQuery *
matrix_event_query_new(void);

MatrixEventQuery *
matrix_event_query_ref(
	MatrixEventQuery *self
);

void
matrix_event_query_unref(
	MatrixEventQuery *self
);

gboolean
matrix_event_query_add_room(
	MatrixEventQuery *self,
	const gchar      *room_id
);

gboolean
matrix_event_query_add_sender(
	MatrixEventQuery *self,
	const gchar      *sender
);

gboolean
matrix_event_query_add_event_type(
	MatrixEventQuery *self,
	const gchar      *event_type
);

gboolean
matrix_event_query_add_msgtype(
	MatrixEventQuery *self,
	const gchar      *msgtype
);

const gchar * const *
matrix_event_query_get_rooms(
	MatrixEventQuery *self
);

const gchar * const *
matrix_event_query_get_senders(
	MatrixEventQuery *self
);

const gchar * const *
matrix_event_query_get_event_types(
	MatrixEventQuery *self
);

const gchar * const *
matrix_event_query_get_msgtypes(
	MatrixEventQuery *self
);

void
matrix_event_query_set_since(
	MatrixEventQuery *self,
	gint64            since_ms
);

gint64
matrix_event_query_get_since(
	MatrixEventQuery *self
);

void
matrix_event_query_set_until(
	MatrixEventQuery *self,
	gint64            until_ms
);

gint64
matrix_event_query_get_until(
	MatrixEventQuery *self
);

gboolean
matrix_event_query_set_mimetype(
	MatrixEventQuery *self,
	const gchar      *mimetype,
	gboolean          prefix
);

const gchar *
matrix_event_query_get_mimetype(
	MatrixEventQuery *self,
	gboolean         *prefix
);

void
matrix_event_query_set_media_only(
	MatrixEventQuery *self,
	gboolean          media_only
);

gboolean
matrix_event_query_get_media_only(
	MatrixEventQuery *self
);

gboolean
matrix_event_query_set_text(
	MatrixEventQuery *self,
	const gchar      *text
);

const gchar *
matrix_event_query_get_text(
	MatrixEventQuery *self
);

void
matrix_event_query_set_limit(
	MatrixEventQuery *self,
	guint             limit
);

guint
matrix_event_query_get_limit(
	MatrixEventQuery *self
);

void
matrix_event_query_set_newest_first(
	MatrixEventQuery *self,
	gboolean          newest_first
);

gboolean
matrix_event_query_get_newest_first(
	MatrixEventQuery *self
);

gboolean
matrix_event_query_matches(
	MatrixEventQuery   *self,
	MatrixIndexedEvent *event
);

gint
matrix_indexed_event_compare(
	MatrixIndexedEvent *a,
	MatrixIndexedEvent *b
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixEventQuery, matrix_event_query_unref)

G_END_DECLS

#endif /* MATRIX_EVENT_INDEX_H */
