/* matrix-message-event.h - m.room.message and m.sticker
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_MESSAGE_EVENT_H
#define MATRIX_MESSAGE_EVENT_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "events/matrix-event.h"
#include "events/matrix-media-info.h"

G_BEGIN_DECLS

/**
 * MATRIX_MESSAGE_MAX_MENTIONS:
 *
 * Most `m.mentions.user_ids` entries kept per message.
 */
#define MATRIX_MESSAGE_MAX_MENTIONS (100)

/**
 * MATRIX_VOICE_WAVEFORM_MAX_SAMPLES:
 *
 * Most waveform samples a voice message may carry (MSC1767 audio
 * `waveform`); a longer waveform is refused when sending and ignored
 * when received.
 */
#define MATRIX_VOICE_WAVEFORM_MAX_SAMPLES (1024)

/**
 * MATRIX_VOICE_WAVEFORM_MAX_VALUE:
 *
 * Largest waveform sample value (MSC1767: integers 0..1024).
 */
#define MATRIX_VOICE_WAVEFORM_MAX_VALUE (1024)

/**
 * MATRIX_VOICE_MAX_DURATION_MS:
 *
 * Longest audio duration accepted, in milliseconds (24 hours); larger
 * values are refused when sending and read as unknown when received.
 */
#define MATRIX_VOICE_MAX_DURATION_MS (G_GINT64_CONSTANT(86400000))

#define MATRIX_TYPE_MESSAGE_EVENT (matrix_message_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixMessageEvent, matrix_message_event, MATRIX, MESSAGE_EVENT, MatrixEvent)

MatrixMsgType
matrix_message_event_get_msg_type(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_msgtype_string(
	MatrixMessageEvent *self
);

gboolean
matrix_message_event_is_sticker(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_body(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_format(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_formatted_body(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_caption(
	MatrixMessageEvent *self
);

MatrixMediaInfo *
matrix_message_event_get_media_info(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_geo_uri(
	MatrixMessageEvent *self
);

gchar **
matrix_message_event_get_mentioned_user_ids(
	MatrixMessageEvent *self
);

gboolean
matrix_message_event_mentions_room(
	MatrixMessageEvent *self
);

gboolean
matrix_message_event_has_mentions(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_in_reply_to(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_thread_root(
	MatrixMessageEvent *self
);

const gchar *
matrix_message_event_get_replaces(
	MatrixMessageEvent *self
);

JsonObject *
matrix_message_event_get_new_content(
	MatrixMessageEvent *self
);

gboolean
matrix_message_event_is_voice(
	MatrixMessageEvent *self
);

gint64
matrix_message_event_get_audio_duration(
	MatrixMessageEvent *self
);

guint16 *
matrix_message_event_get_audio_waveform(
	MatrixMessageEvent *self,
	gsize              *n_samples
);

G_END_DECLS

#endif /* MATRIX_MESSAGE_EVENT_H */
