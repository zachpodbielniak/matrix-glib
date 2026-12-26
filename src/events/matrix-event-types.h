/* matrix-event-types.h - enums and boxed value types used by events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_EVENT_TYPES_H
#define MATRIX_EVENT_TYPES_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

/**
 * MATRIX_EVENT_MAX_SIZE:
 *
 * Largest serialised event matrix-glib accepts, in bytes (64 KiB, the
 * spec's PDU size limit).  Larger events are dropped as hostile.  The
 * `unsigned` object, which servers add to what was sent, does not count;
 * see %MATRIX_EVENT_MAX_CLIENT_SIZE.
 */
#define MATRIX_EVENT_MAX_SIZE (65536)

/**
 * MATRIX_EVENT_MAX_CLIENT_SIZE:
 *
 * Largest serialised event matrix-glib keeps with its `unsigned` object,
 * in bytes.  A server may put whole events there (`prev_content`, the
 * latest event of a thread, the redaction); past this size
 * `prev_content` and `m.relations` are dropped from it, not the event.
 *
 * Since: 0.25
 */
#define MATRIX_EVENT_MAX_CLIENT_SIZE (4 * MATRIX_EVENT_MAX_SIZE)

/**
 * MatrixRelationType:
 * @MATRIX_RELATION_TYPE_NONE: no `m.relates_to`
 * @MATRIX_RELATION_TYPE_ANNOTATION: `m.annotation` (reactions)
 * @MATRIX_RELATION_TYPE_REPLACE: `m.replace` (edits)
 * @MATRIX_RELATION_TYPE_THREAD: `m.thread`
 * @MATRIX_RELATION_TYPE_REFERENCE: `m.reference` (poll responses, ...)
 * @MATRIX_RELATION_TYPE_REPLY: only `m.in_reply_to` (a rich reply)
 * @MATRIX_RELATION_TYPE_UNKNOWN: another `rel_type`
 *
 * The kind of relation an event carries.
 */
typedef enum
{
	MATRIX_RELATION_TYPE_NONE,
	MATRIX_RELATION_TYPE_ANNOTATION,
	MATRIX_RELATION_TYPE_REPLACE,
	MATRIX_RELATION_TYPE_THREAD,
	MATRIX_RELATION_TYPE_REFERENCE,
	MATRIX_RELATION_TYPE_REPLY,
	MATRIX_RELATION_TYPE_UNKNOWN
} MatrixRelationType;

GType
matrix_relation_type_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_RELATION_TYPE (matrix_relation_type_get_type ())

/**
 * MatrixSendState:
 * @MATRIX_SEND_STATE_NONE: a remote event (not sent by this client)
 * @MATRIX_SEND_STATE_QUEUED: a local echo waiting in the send queue
 * @MATRIX_SEND_STATE_SENDING: the request is in flight
 * @MATRIX_SEND_STATE_SENT: the homeserver accepted it (event id known)
 * @MATRIX_SEND_STATE_FAILED: sending failed; retry or cancel it
 * @MATRIX_SEND_STATE_CANCELLED: cancelled before it was sent
 *
 * Where a local echo is in its life.
 */
typedef enum
{
	MATRIX_SEND_STATE_NONE,
	MATRIX_SEND_STATE_QUEUED,
	MATRIX_SEND_STATE_SENDING,
	MATRIX_SEND_STATE_SENT,
	MATRIX_SEND_STATE_FAILED,
	MATRIX_SEND_STATE_CANCELLED
} MatrixSendState;

GType
matrix_send_state_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_SEND_STATE (matrix_send_state_get_type ())

/**
 * MatrixMsgType:
 * @MATRIX_MSG_TYPE_TEXT: `m.text`
 * @MATRIX_MSG_TYPE_NOTICE: `m.notice`
 * @MATRIX_MSG_TYPE_EMOTE: `m.emote`
 * @MATRIX_MSG_TYPE_IMAGE: `m.image`
 * @MATRIX_MSG_TYPE_FILE: `m.file`
 * @MATRIX_MSG_TYPE_AUDIO: `m.audio`
 * @MATRIX_MSG_TYPE_VIDEO: `m.video`
 * @MATRIX_MSG_TYPE_LOCATION: `m.location`
 * @MATRIX_MSG_TYPE_STICKER: an `m.sticker` event (not a msgtype)
 * @MATRIX_MSG_TYPE_UNKNOWN: any other msgtype
 *
 * The message kind of a #MatrixMessageEvent.
 */
typedef enum
{
	MATRIX_MSG_TYPE_TEXT,
	MATRIX_MSG_TYPE_NOTICE,
	MATRIX_MSG_TYPE_EMOTE,
	MATRIX_MSG_TYPE_IMAGE,
	MATRIX_MSG_TYPE_FILE,
	MATRIX_MSG_TYPE_AUDIO,
	MATRIX_MSG_TYPE_VIDEO,
	MATRIX_MSG_TYPE_LOCATION,
	MATRIX_MSG_TYPE_STICKER,
	MATRIX_MSG_TYPE_UNKNOWN
} MatrixMsgType;

GType
matrix_msg_type_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_MSG_TYPE (matrix_msg_type_get_type ())

const gchar *
matrix_msg_type_to_string(
	MatrixMsgType msg_type
);

/**
 * MatrixReceiptType:
 * @MATRIX_RECEIPT_TYPE_READ: `m.read` (public)
 * @MATRIX_RECEIPT_TYPE_READ_PRIVATE: `m.read.private`
 *
 * The kind of a read receipt.
 */
typedef enum
{
	MATRIX_RECEIPT_TYPE_READ,
	MATRIX_RECEIPT_TYPE_READ_PRIVATE
} MatrixReceiptType;

GType
matrix_receipt_type_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_RECEIPT_TYPE (matrix_receipt_type_get_type ())

/* ── MatrixRelation ──────────────────────────────────────────────────── */

typedef struct _MatrixRelation MatrixRelation;

#define MATRIX_TYPE_RELATION (matrix_relation_get_type ())

GType
matrix_relation_get_type(void) G_GNUC_CONST;

MatrixRelation *
matrix_relation_ref(
	MatrixRelation *self
);

void
matrix_relation_unref(
	MatrixRelation *self
);

MatrixRelationType
matrix_relation_get_relation_type(
	MatrixRelation *self
);

const gchar *
matrix_relation_get_rel_type(
	MatrixRelation *self
);

const gchar *
matrix_relation_get_event_id(
	MatrixRelation *self
);

const gchar *
matrix_relation_get_key(
	MatrixRelation *self
);

const gchar *
matrix_relation_get_in_reply_to(
	MatrixRelation *self
);

gboolean
matrix_relation_is_falling_back(
	MatrixRelation *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixRelation, matrix_relation_unref)

/* ── MatrixReactionSummary ───────────────────────────────────────────── */

typedef struct _MatrixReactionSummary MatrixReactionSummary;

#define MATRIX_TYPE_REACTION_SUMMARY (matrix_reaction_summary_get_type ())

GType
matrix_reaction_summary_get_type(void) G_GNUC_CONST;

MatrixReactionSummary *
matrix_reaction_summary_ref(
	MatrixReactionSummary *self
);

void
matrix_reaction_summary_unref(
	MatrixReactionSummary *self
);

gchar **
matrix_reaction_summary_get_keys(
	MatrixReactionSummary *self
);

guint
matrix_reaction_summary_get_count(
	MatrixReactionSummary *self,
	const gchar           *key
);

gchar **
matrix_reaction_summary_get_senders(
	MatrixReactionSummary *self,
	const gchar           *key
);

gboolean
matrix_reaction_summary_has_reacted(
	MatrixReactionSummary *self,
	const gchar           *key,
	const gchar           *user_id
);

const gchar *
matrix_reaction_summary_get_reaction_event_id(
	MatrixReactionSummary *self,
	const gchar           *key,
	const gchar           *user_id
);

guint
matrix_reaction_summary_get_total(
	MatrixReactionSummary *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixReactionSummary, matrix_reaction_summary_unref)

/* ── MatrixReceipt ───────────────────────────────────────────────────── */

typedef struct _MatrixReceipt MatrixReceipt;

#define MATRIX_TYPE_RECEIPT (matrix_receipt_get_type ())

GType
matrix_receipt_get_type(void) G_GNUC_CONST;

MatrixReceipt *
matrix_receipt_new(
	const gchar      *user_id,
	const gchar      *event_id,
	MatrixReceiptType receipt_type,
	gint64            ts,
	const gchar      *thread_id
);

MatrixReceipt *
matrix_receipt_ref(
	MatrixReceipt *self
);

void
matrix_receipt_unref(
	MatrixReceipt *self
);

const gchar *
matrix_receipt_get_user_id(
	MatrixReceipt *self
);

const gchar *
matrix_receipt_get_event_id(
	MatrixReceipt *self
);

MatrixReceiptType
matrix_receipt_get_receipt_type(
	MatrixReceipt *self
);

gint64
matrix_receipt_get_ts(
	MatrixReceipt *self
);

const gchar *
matrix_receipt_get_thread_id(
	MatrixReceipt *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixReceipt, matrix_receipt_unref)

G_END_DECLS

#endif /* MATRIX_EVENT_TYPES_H */
