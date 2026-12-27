/* matrix-rtc-proto.c - hand-written protobuf for the LiveKit signalling messages
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Wire format (protobuf): each field is a varint tag (field << 3 | wire
 * type) and a value: 0 varint, 1 fixed64, 2 length-delimited, 5 fixed32.
 * Wire types 3/4 (groups) are never valid in these messages and are
 * rejected.  The reader never reads past its bounds, caps varints at 10
 * bytes, caps every string and repeated field, and skips fields it does
 * not know (forward compatibility with newer servers).  Strings must be
 * valid UTF-8.  Proto3 defaults (0, "", false) are not written.
 */

#include "rtc/matrix-rtc-proto-private.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

/* ── Writer ──────────────────────────────────────────────────────────── */

static void
put_varint(
	GByteArray *out,
	guint64     value
){
	guint8 byte;

	do
	{
		byte = value & 0x7f;
		value >>= 7;
		if (value != 0)
			byte |= 0x80;
		g_byte_array_append(out, &byte, 1);
	} while (value != 0);
}

static void
put_tag(
	GByteArray *out,
	guint       field,
	guint       wire
){
	put_varint(out, ((guint64)field << 3) | wire);
}

static void
put_uint(
	GByteArray *out,
	guint       field,
	guint64     value
){
	if (value == 0)
		return;
	put_tag(out, field, 0);
	put_varint(out, value);
}

/* int32/int64: negative values are ten-byte two's complement varints. */
static void
put_int(
	GByteArray *out,
	guint       field,
	gint64      value
){
	if (value == 0)
		return;
	put_tag(out, field, 0);
	put_varint(out, (guint64)value);
}

static void
put_bool(
	GByteArray *out,
	guint       field,
	gboolean    value
){
	put_uint(out, field, value ? 1 : 0);
}

static void
put_bytes(
	GByteArray   *out,
	guint         field,
	const guint8 *data,
	gsize         len
){
	put_tag(out, field, 2);
	put_varint(out, len);
	if (len > 0)
		g_byte_array_append(out, data, (guint)len);
}

static void
put_string(
	GByteArray  *out,
	guint        field,
	const gchar *value
){
	if (value == NULL || *value == '\0')
		return;
	put_bytes(out, field, (const guint8 *)value, strlen(value));
}

/* Embeds @sub (consumed) as field @field, even when empty. */
static void
put_message(
	GByteArray *out,
	guint       field,
	GByteArray *sub
){
	put_bytes(out, field, sub->data, sub->len);
	g_byte_array_unref(sub);
}

static void
put_float(
	GByteArray *out,
	guint       field,
	gfloat      value
){
	union { gfloat f; guint32 u; } conv;
	guint32 le;

	if (value == 0.0f)
		return;
	conv.f = value;
	le = GUINT32_TO_LE(conv.u);
	put_tag(out, field, 5);
	g_byte_array_append(out, (const guint8 *)&le, 4);
}

/* ── Reader ──────────────────────────────────────────────────────────── */

typedef struct
{
	const guint8 *data;
	gsize         len;
	gsize         pos;
} Reader;

static gboolean
fail(
	GError     **error,
	const gchar *what
){
	g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed LiveKit message: %s", what);
	return FALSE;
}

static gboolean
read_varint(
	Reader   *r,
	guint64  *value,
	GError  **error
){
	guint64 result;
	guint shift;
	guint i;

	result = 0;
	shift = 0;
	for (i = 0; i < 10; i++)
	{
		guint8 byte;

		if (r->pos >= r->len)
			return fail(error, "truncated varint");
		byte = r->data[r->pos++];
		if (i == 9 && byte > 1)
			return fail(error, "varint overflow");
		result |= (guint64)(byte & 0x7f) << shift;
		if ((byte & 0x80) == 0)
		{
			*value = result;
			return TRUE;
		}
		shift += 7;
	}
	return fail(error, "varint too long");
}

/* Reads the next tag; FALSE at the end (no error) or on error. */
static gboolean
read_tag(
	Reader  *r,
	guint   *field,
	guint   *wire,
	GError **error
){
	guint64 tag;

	if (r->pos >= r->len)
		return FALSE;
	if (!read_varint(r, &tag, error))
		return FALSE;
	*field = (guint)(tag >> 3);
	*wire = (guint)(tag & 7);
	if (tag >> 3 == 0 || tag >> 3 > 536870911)
		return fail(error, "invalid field number");
	if (*wire != 0 && *wire != 1 && *wire != 2 && *wire != 5)
		return fail(error, "unsupported wire type");
	return TRUE;
}

static gboolean
read_len(
	Reader        *r,
	const guint8 **data,
	gsize         *len,
	GError       **error
){
	guint64 n;

	if (!read_varint(r, &n, error))
		return FALSE;
	if (n > r->len - r->pos)
		return fail(error, "length exceeds the message");
	*data = r->data + r->pos;
	*len = (gsize)n;
	r->pos += (gsize)n;
	return TRUE;
}

static gboolean
skip_field(
	Reader  *r,
	guint    wire,
	GError **error
){
	guint64 ignored;
	const guint8 *data;
	gsize len;

	switch (wire)
	{
	case 0:
		return read_varint(r, &ignored, error);
	case 1:
		if (r->len - r->pos < 8)
			return fail(error, "truncated fixed64");
		r->pos += 8;
		return TRUE;
	case 2:
		return read_len(r, &data, &len, error);
	case 5:
		if (r->len - r->pos < 4)
			return fail(error, "truncated fixed32");
		r->pos += 4;
		return TRUE;
	default:
		return fail(error, "unsupported wire type");
	}
}

/* A string field (wire type 2), bounded, UTF-8; replaces *out. */
static gboolean
read_string(
	Reader  *r,
	guint    wire,
	gsize    max,
	gchar  **out,
	GError **error
){
	const guint8 *data;
	gsize len;

	if (wire != 2)
		return fail(error, "string field with a wrong wire type");
	if (!read_len(r, &data, &len, error))
		return FALSE;
	if (len > max)
		return fail(error, "string too long");
	if (!g_utf8_validate((const gchar *)data, (gssize)len, NULL) || memchr(data, '\0', len) != NULL)
		return fail(error, "string is not UTF-8");
	g_free(*out);
	*out = g_strndup((const gchar *)data, len);
	return TRUE;
}

static gboolean
read_uint(
	Reader  *r,
	guint    wire,
	guint64 *out,
	GError **error
){
	if (wire != 0)
		return fail(error, "integer field with a wrong wire type");
	return read_varint(r, out, error);
}

static gboolean
read_u32(
	Reader  *r,
	guint    wire,
	guint   *out,
	GError **error
){
	guint64 v;

	if (!read_uint(r, wire, &v, error))
		return FALSE;
	*out = (guint)MIN(v, (guint64)G_MAXUINT32);
	return TRUE;
}

static gboolean
read_i32(
	Reader  *r,
	guint    wire,
	gint    *out,
	GError **error
){
	guint64 v;

	if (!read_uint(r, wire, &v, error))
		return FALSE;
	*out = (gint)(gint32)(guint32)v;
	return TRUE;
}

static gboolean
read_bool(
	Reader   *r,
	guint     wire,
	gboolean *out,
	GError  **error
){
	guint64 v;

	if (!read_uint(r, wire, &v, error))
		return FALSE;
	*out = v != 0;
	return TRUE;
}

static gboolean
read_sub(
	Reader  *r,
	guint    wire,
	Reader  *sub,
	GError **error
){
	if (wire != 2)
		return fail(error, "message field with a wrong wire type");
	sub->pos = 0;
	return read_len(r, &sub->data, &sub->len, error);
}

/* A float from 0 to @max; NaN, infinities and the rest are clamped. */
static gboolean
read_level(
	Reader  *r,
	guint    wire,
	gfloat   max,
	gfloat  *out,
	GError **error
){
	union { gfloat f; guint32 u; } conv;
	guint32 le;

	if (wire != 5 || r->len - r->pos < 4)
		return fail(error, "bad float");
	memcpy(&le, r->data + r->pos, 4);
	r->pos += 4;
	conv.u = GUINT32_FROM_LE(le);
	*out = conv.f >= 0.0f && conv.f <= max ? conv.f : (conv.f > max ? max : 0.0f);
	return TRUE;
}

/* A bytes field, bounded; replaces *out. */
static gboolean
read_bytes(
	Reader  *r,
	guint    wire,
	gsize    max,
	GBytes **out,
	GError **error
){
	const guint8 *data;
	gsize len;

	if (wire != 2)
		return fail(error, "bytes field with a wrong wire type");
	if (!read_len(r, &data, &len, error))
		return FALSE;
	if (len > max)
		return fail(error, "bytes too long");
	g_clear_pointer(out, g_bytes_unref);
	*out = g_bytes_new(data, len);
	return TRUE;
}

/* One more of a repeated string field. */
static gboolean
read_repeated(
	Reader     *r,
	guint       wire,
	guint       max,
	GPtrArray **out,
	GError    **error
){
	gchar *one;

	one = NULL;
	if (!read_string(r, wire, 256, &one, error))
		return FALSE;
	if (*out == NULL)
		*out = g_ptr_array_new_with_free_func(g_free);
	if ((*out)->len >= max)
	{
		g_free(one);
		return fail(error, "too many strings");
	}
	g_ptr_array_add(*out, one);
	return TRUE;
}

/* Walks the fields of @r: @handle returns TRUE if it consumed the field,
 * FALSE with *error set on failure, or FALSE without error to skip. */
#define FOR_EACH_FIELD(r, field, wire, error)                                  \
	for (;;)                                                                   \
		if (!read_tag((r), &(field), &(wire), (error)))                        \
		{                                                                      \
			if ((error) != NULL && *(error) != NULL)                           \
				goto failed;                                                   \
			break;                                                             \
		}                                                                      \
		else

/* ── Models ──────────────────────────────────────────────────────────── */

void
matrix_rtc_lk_track_free(
	gpointer data
){
	MatrixRtcLkTrack *track;

	track = data;
	if (track == NULL)
		return;
	g_free(track->sid);
	g_free(track->name);
	g_free(track->mime_type);
	g_free(track->mid);
	g_free(track->stream);
	if (track->layers != NULL)
		g_ptr_array_unref(track->layers);
	g_free(track);
}

/* A VideoLayer (ssrc 0: the SFU learns it from the SDP). */
MatrixRtcLkLayer *
matrix_rtc_lk_layer_new(
	guint quality,
	guint width,
	guint height,
	guint bitrate
){
	MatrixRtcLkLayer *layer;

	layer = g_new0(MatrixRtcLkLayer, 1);
	layer->quality = quality;
	layer->width = width;
	layer->height = height;
	layer->bitrate = bitrate;
	return layer;
}

void
matrix_rtc_lk_layer_free(
	gpointer layer
){
	g_free(layer);
}

/* A deep copy of a layer list (NULL stays NULL). */
static GPtrArray *
layers_copy(
	const GPtrArray *layers
){
	GPtrArray *copy;
	guint i;

	if (layers == NULL)
		return NULL;
	copy = g_ptr_array_new_with_free_func(matrix_rtc_lk_layer_free);
	for (i = 0; i < layers->len; i++)
		g_ptr_array_add(copy, g_memdup2(g_ptr_array_index((GPtrArray *)layers, i), sizeof(MatrixRtcLkLayer)));
	return copy;
}

/* VideoLayer { quality = 1; width = 2; height = 3; bitrate = 4; ssrc = 5; } */
static GByteArray *
encode_layer(
	const MatrixRtcLkLayer *layer
){
	GByteArray *out;

	out = g_byte_array_new();
	put_uint(out, 1, layer->quality);
	put_uint(out, 2, layer->width);
	put_uint(out, 3, layer->height);
	put_uint(out, 4, layer->bitrate);
	put_uint(out, 5, layer->ssrc);
	return out;
}

static void
put_layers(
	GByteArray      *out,
	guint            field,
	const GPtrArray *layers
){
	guint i;

	for (i = 0; layers != NULL && i < layers->len; i++)
		put_message(out, field, encode_layer(g_ptr_array_index((GPtrArray *)layers, i)));
}

/* Decodes one embedded VideoLayer into *@layers (made on first use; at
 * most MATRIX_RTC_LK_MAX_LAYERS). */
static gboolean
append_layer(
	Reader     *r,
	guint       wire,
	GPtrArray **layers,
	GError    **error
){
	Reader sub;
	MatrixRtcLkLayer *layer;
	guint field;
	guint w;
	gboolean ok;

	if (!read_sub(r, wire, &sub, error))
		return FALSE;
	if (*layers == NULL)
		*layers = g_ptr_array_new_with_free_func(matrix_rtc_lk_layer_free);
	if ((*layers)->len >= MATRIX_RTC_LK_MAX_LAYERS)
		return fail(error, "too many video layers");
	layer = g_new0(MatrixRtcLkLayer, 1);
	FOR_EACH_FIELD(&sub, field, w, error)
	{
		switch (field)
		{
		case 1: ok = read_u32(&sub, w, &layer->quality, error); break;
		case 2: ok = read_u32(&sub, w, &layer->width, error); break;
		case 3: ok = read_u32(&sub, w, &layer->height, error); break;
		case 4: ok = read_u32(&sub, w, &layer->bitrate, error); break;
		case 5: ok = read_u32(&sub, w, &layer->ssrc, error); break;
		default: ok = skip_field(&sub, w, error); break;
		}
		if (!ok)
			goto failed;
	}
	g_ptr_array_add(*layers, layer);
	return TRUE;
failed:
	g_free(layer);
	return FALSE;
}

MatrixRtcLkTrack *
matrix_rtc_lk_track_copy(
	const MatrixRtcLkTrack *track
){
	MatrixRtcLkTrack *copy;

	copy = g_memdup2(track, sizeof *track);
	copy->sid = g_strdup(track->sid);
	copy->name = g_strdup(track->name);
	copy->mime_type = g_strdup(track->mime_type);
	copy->mid = g_strdup(track->mid);
	copy->stream = g_strdup(track->stream);
	copy->layers = layers_copy(track->layers);
	return copy;
}

void
matrix_rtc_lk_participant_free(
	gpointer data
){
	MatrixRtcLkParticipant *p;

	p = data;
	if (p == NULL)
		return;
	g_free(p->sid);
	g_free(p->identity);
	g_ptr_array_unref(p->tracks);
	g_free(p->metadata);
	g_free(p->name);
	g_free(p);
}

static MatrixRtcLkParticipant *
participant_new(void)
{
	MatrixRtcLkParticipant *p;

	p = g_new0(MatrixRtcLkParticipant, 1);
	p->tracks = g_ptr_array_new_with_free_func(matrix_rtc_lk_track_free);
	return p;
}

MatrixRtcLkParticipant *
matrix_rtc_lk_participant_copy(
	const MatrixRtcLkParticipant *participant
){
	MatrixRtcLkParticipant *copy;
	guint i;

	copy = participant_new();
	copy->sid = g_strdup(participant->sid);
	copy->identity = g_strdup(participant->identity);
	copy->state = participant->state;
	copy->metadata = g_strdup(participant->metadata);
	copy->name = g_strdup(participant->name);
	copy->is_publisher = participant->is_publisher;
	for (i = 0; i < participant->tracks->len; i++)
		g_ptr_array_add(copy->tracks, matrix_rtc_lk_track_copy(g_ptr_array_index(participant->tracks, i)));
	return copy;
}

void
matrix_rtc_lk_ice_server_free(
	gpointer data
){
	MatrixRtcLkIceServer *s;

	s = data;
	if (s == NULL)
		return;
	g_strfreev(s->urls);
	g_free(s->username);
	matrix_secure_free_string(s->credential);
	g_free(s);
}

void
matrix_rtc_lk_quality_free(
	gpointer data
){
	MatrixRtcLkQuality *quality;

	quality = data;
	if (quality == NULL)
		return;
	g_free(quality->sid);
	g_free(quality);
}

void
matrix_rtc_lk_speaker_free(
	gpointer data
){
	MatrixRtcLkSpeaker *s;

	s = data;
	if (s == NULL)
		return;
	g_free(s->sid);
	g_free(s);
}

void
matrix_rtc_lk_join_free(
	MatrixRtcLkJoin *join
){
	if (join == NULL)
		return;
	g_free(join->room_sid);
	g_free(join->room_name);
	matrix_rtc_lk_participant_free(join->participant);
	g_ptr_array_unref(join->others);
	g_free(join->server_version);
	g_ptr_array_unref(join->ice_servers);
	g_free(join);
}

static GByteArray *
encode_track(
	const MatrixRtcLkTrack *t
){
	GByteArray *out;

	out = g_byte_array_new();
	put_string(out, 1, t->sid);
	put_uint(out, 2, t->type);
	put_string(out, 3, t->name);
	put_bool(out, 4, t->muted);
	put_uint(out, 5, t->width);
	put_uint(out, 6, t->height);
	put_bool(out, 7, t->simulcast);
	put_uint(out, 9, t->source);
	put_layers(out, 10, t->layers);
	put_string(out, 11, t->mime_type);
	put_string(out, 12, t->mid);
	put_uint(out, 16, t->encryption);
	put_string(out, 17, t->stream);
	return out;
}

static MatrixRtcLkTrack *
decode_track(
	Reader  *r,
	GError **error
){
	MatrixRtcLkTrack *t;
	guint field;
	guint wire;
	gboolean ok;

	t = g_new0(MatrixRtcLkTrack, 1);
	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_string(r, wire, 256, &t->sid, error); break;
		case 2: ok = read_u32(r, wire, &t->type, error); break;
		case 3: ok = read_string(r, wire, MATRIX_RTC_LK_MAX_STRING, &t->name, error); break;
		case 4: ok = read_bool(r, wire, &t->muted, error); break;
		case 5: ok = read_u32(r, wire, &t->width, error); break;
		case 6: ok = read_u32(r, wire, &t->height, error); break;
		case 7: ok = read_bool(r, wire, &t->simulcast, error); break;
		case 9: ok = read_u32(r, wire, &t->source, error); break;
		case 10: ok = append_layer(r, wire, &t->layers, error); break;
		case 11: ok = read_string(r, wire, 256, &t->mime_type, error); break;
		case 12: ok = read_string(r, wire, 256, &t->mid, error); break;
		case 16: ok = read_u32(r, wire, &t->encryption, error); break;
		case 17: ok = read_string(r, wire, 256, &t->stream, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	return t;
failed:
	matrix_rtc_lk_track_free(t);
	return NULL;
}

static GByteArray *
encode_participant(
	const MatrixRtcLkParticipant *p
){
	GByteArray *out;
	guint i;

	out = g_byte_array_new();
	put_string(out, 1, p->sid);
	put_string(out, 2, p->identity);
	put_uint(out, 3, p->state);
	for (i = 0; p->tracks != NULL && i < p->tracks->len; i++)
		put_message(out, 4, encode_track(g_ptr_array_index(p->tracks, i)));
	put_string(out, 5, p->metadata);
	put_string(out, 9, p->name);
	put_bool(out, 13, p->is_publisher);
	return out;
}

static MatrixRtcLkParticipant *
decode_participant(
	Reader  *r,
	GError **error
){
	MatrixRtcLkParticipant *p;
	guint field;
	guint wire;
	gboolean ok;

	p = participant_new();
	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_string(r, wire, 256, &p->sid, error); break;
		case 2: ok = read_string(r, wire, 1024, &p->identity, error); break;
		case 3: ok = read_u32(r, wire, &p->state, error); break;
		case 4:
		{
			Reader sub;
			MatrixRtcLkTrack *t;

			ok = read_sub(r, wire, &sub, error);
			if (!ok)
				break;
			if (p->tracks->len >= MATRIX_RTC_LK_MAX_TRACKS)
			{
				ok = fail(error, "too many tracks");
				break;
			}
			t = decode_track(&sub, error);
			ok = t != NULL;
			if (ok)
				g_ptr_array_add(p->tracks, t);
			break;
		}
		case 5: ok = read_string(r, wire, MATRIX_RTC_LK_MAX_STRING, &p->metadata, error); break;
		case 9: ok = read_string(r, wire, 1024, &p->name, error); break;
		case 13: ok = read_bool(r, wire, &p->is_publisher, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	return p;
failed:
	matrix_rtc_lk_participant_free(p);
	return NULL;
}

/* Decodes one embedded participant and appends it to @list (bounded). */
static gboolean
append_participant(
	Reader    *r,
	guint      wire,
	GPtrArray *list,
	GError   **error
){
	Reader sub;
	MatrixRtcLkParticipant *p;

	if (!read_sub(r, wire, &sub, error))
		return FALSE;
	if (list->len >= MATRIX_RTC_LK_MAX_PARTICIPANTS)
		return fail(error, "too many participants");
	p = decode_participant(&sub, error);
	if (p == NULL)
		return FALSE;
	g_ptr_array_add(list, p);
	return TRUE;
}

static GByteArray *
encode_sdp(
	const MatrixRtcLkSdp *sdp
){
	GByteArray *out;

	out = g_byte_array_new();
	put_string(out, 1, sdp->type);
	put_string(out, 2, sdp->sdp);
	put_uint(out, 3, sdp->id);
	return out;
}

static gboolean
decode_sdp(
	Reader         *r,
	MatrixRtcLkSdp *sdp,
	GError        **error
){
	guint field;
	guint wire;
	gboolean ok;

	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_string(r, wire, 32, &sdp->type, error); break;
		case 2: ok = read_string(r, wire, MATRIX_RTC_LK_MAX_SDP, &sdp->sdp, error); break;
		case 3: ok = read_u32(r, wire, &sdp->id, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	if (sdp->type == NULL || sdp->sdp == NULL)
		return fail(error, "session description without type or sdp");
	return TRUE;
failed:
	return FALSE;
}

static GByteArray *
encode_trickle(
	const MatrixRtcLkTrickle *t
){
	GByteArray *out;

	out = g_byte_array_new();
	put_string(out, 1, t->candidate_init);
	put_uint(out, 2, t->target);
	put_bool(out, 3, t->final);
	return out;
}

static gboolean
decode_trickle(
	Reader             *r,
	MatrixRtcLkTrickle *t,
	GError            **error
){
	guint field;
	guint wire;
	gboolean ok;

	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_string(r, wire, 4096, &t->candidate_init, error); break;
		case 2: ok = read_u32(r, wire, &t->target, error); break;
		case 3: ok = read_bool(r, wire, &t->final, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	if (t->candidate_init == NULL || t->target > MATRIX_RTC_LK_TARGET_SUBSCRIBER)
		return fail(error, "trickle without a candidate or with an unknown target");
	return TRUE;
failed:
	return FALSE;
}

static GByteArray *
encode_leave(
	const MatrixRtcLkLeave *l
){
	GByteArray *out;

	out = g_byte_array_new();
	put_bool(out, 1, l->can_reconnect);
	put_uint(out, 2, l->reason);
	put_uint(out, 3, l->action);
	return out;
}

static gboolean
decode_leave(
	Reader           *r,
	MatrixRtcLkLeave *l,
	GError          **error
){
	guint field;
	guint wire;
	gboolean ok;

	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_bool(r, wire, &l->can_reconnect, error); break;
		case 2: ok = read_u32(r, wire, &l->reason, error); break;
		case 3: ok = read_u32(r, wire, &l->action, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	return TRUE;
failed:
	return FALSE;
}

static GByteArray *
encode_mute(
	const MatrixRtcLkMute *m
){
	GByteArray *out;

	out = g_byte_array_new();
	put_string(out, 1, m->sid);
	put_bool(out, 2, m->muted);
	return out;
}

static gboolean
decode_mute(
	Reader          *r,
	MatrixRtcLkMute *m,
	GError         **error
){
	guint field;
	guint wire;
	gboolean ok;

	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_string(r, wire, 256, &m->sid, error); break;
		case 2: ok = read_bool(r, wire, &m->muted, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	if (m->sid == NULL)
		return fail(error, "mute without a track sid");
	return TRUE;
failed:
	return FALSE;
}

/* UpdateSubscription { track_sids (1, repeated), subscribe (2) }. */
static gboolean
decode_subscription(
	Reader             *r,
	MatrixRtcLkRequest *request,
	GError            **error
){
	GPtrArray *sids;
	guint field;
	guint wire;
	gboolean ok;

	sids = g_ptr_array_new_with_free_func(g_free);
	FOR_EACH_FIELD(r, field, wire, error)
	{
		gchar *sid;

		sid = NULL;
		if (field == 1)
		{
			ok = sids->len < MATRIX_RTC_LK_MAX_PARTICIPANTS * MATRIX_RTC_LK_MAX_TRACKS
				? read_string(r, wire, 256, &sid, error) : fail(error, "too many track sids");
			if (ok)
				g_ptr_array_add(sids, sid);
		}
		else if (field == 2)
			ok = read_bool(r, wire, &request->subscribe, error);
		else
			ok = skip_field(r, wire, error);
		if (!ok)
			goto failed;
	}
	g_ptr_array_set_free_func(sids, NULL);
	g_ptr_array_add(sids, NULL);
	g_strfreev(request->track_sids);
	request->track_sids = (gchar **)g_ptr_array_free(sids, FALSE);
	return TRUE;
failed:
	g_ptr_array_unref(sids);
	return FALSE;
}

/* ── SignalRequest ───────────────────────────────────────────────────── */

MatrixRtcLkRequest *
matrix_rtc_lk_request_new(
	MatrixRtcLkRequestKind kind
){
	MatrixRtcLkRequest *request;

	request = g_new0(MatrixRtcLkRequest, 1);
	request->kind = kind;
	return request;
}

void
matrix_rtc_lk_request_free(
	MatrixRtcLkRequest *request
){
	if (request == NULL)
		return;
	g_free(request->sdp.type);
	g_free(request->sdp.sdp);
	g_free(request->trickle.candidate_init);
	g_free(request->add_track.cid);
	g_free(request->add_track.name);
	g_free(request->add_track.stream);
	if (request->add_track.layers != NULL)
		g_ptr_array_unref(request->add_track.layers);
	g_free(request->mute.sid);
	g_strfreev(request->track_sids);
	g_free(request);
}

GBytes *
matrix_rtc_lk_request_encode(
	const MatrixRtcLkRequest *request
){
	GByteArray *out;
	GByteArray *sub;
	guint i;

	out = g_byte_array_new();
	switch (request->kind)
	{
	case MATRIX_RTC_LK_REQ_OFFER:
	case MATRIX_RTC_LK_REQ_ANSWER:
		put_message(out, request->kind, encode_sdp(&request->sdp));
		break;
	case MATRIX_RTC_LK_REQ_TRICKLE:
		put_message(out, request->kind, encode_trickle(&request->trickle));
		break;
	case MATRIX_RTC_LK_REQ_ADD_TRACK:
		sub = g_byte_array_new();
		put_string(sub, 1, request->add_track.cid);
		put_string(sub, 2, request->add_track.name);
		put_uint(sub, 3, request->add_track.type);
		put_uint(sub, 4, request->add_track.width);
		put_uint(sub, 5, request->add_track.height);
		put_bool(sub, 6, request->add_track.muted);
		put_bool(sub, 7, request->add_track.disable_dtx);
		put_uint(sub, 8, request->add_track.source);
		put_layers(sub, 9, request->add_track.layers);
		put_uint(sub, 14, request->add_track.encryption);
		put_string(sub, 15, request->add_track.stream);
		put_message(out, request->kind, sub);
		break;
	case MATRIX_RTC_LK_REQ_MUTE:
		put_message(out, request->kind, encode_mute(&request->mute));
		break;
	case MATRIX_RTC_LK_REQ_SUBSCRIPTION:
		sub = g_byte_array_new();
		for (i = 0; request->track_sids != NULL && request->track_sids[i] != NULL; i++)
			put_bytes(sub, 1, (const guint8 *)request->track_sids[i], strlen(request->track_sids[i]));
		put_bool(sub, 2, request->subscribe);
		put_message(out, request->kind, sub);
		break;
	case MATRIX_RTC_LK_REQ_LEAVE:
		put_message(out, request->kind, encode_leave(&request->leave));
		break;
	case MATRIX_RTC_LK_REQ_PING:
		/* An int64 oneof member is written even when zero. */
		put_tag(out, request->kind, 0);
		put_varint(out, (guint64)request->ping);
		break;
	case MATRIX_RTC_LK_REQ_PING_REQ:
		sub = g_byte_array_new();
		put_int(sub, 1, request->ping);
		put_int(sub, 2, request->rtt);
		put_message(out, request->kind, sub);
		break;
	default:
		break;
	}
	return g_byte_array_free_to_bytes(out);
}

MatrixRtcLkRequest *
matrix_rtc_lk_request_decode(
	const guint8 *data,
	gsize         len,
	GError      **error_out
){
	GError *local_error = NULL;
	GError **error = &local_error;
	MatrixRtcLkRequest *request;
	Reader top;
	Reader sub;
	guint field;
	guint wire;
	gboolean ok;
	guint64 v;

	if (len > MATRIX_RTC_LK_MAX_FRAME)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "LiveKit message too large");
		g_propagate_error(error_out, local_error);
		return NULL;
	}
	top.data = data;
	top.len = len;
	top.pos = 0;
	request = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_NONE);
	FOR_EACH_FIELD(&top, field, wire, error)
	{
		ok = TRUE;
		switch (field)
		{
		case MATRIX_RTC_LK_REQ_OFFER:
		case MATRIX_RTC_LK_REQ_ANSWER:
			ok = read_sub(&top, wire, &sub, error) && decode_sdp(&sub, &request->sdp, error);
			break;
		case MATRIX_RTC_LK_REQ_TRICKLE:
			ok = read_sub(&top, wire, &sub, error) && decode_trickle(&sub, &request->trickle, error);
			break;
		case MATRIX_RTC_LK_REQ_ADD_TRACK:
		{
			guint f;
			guint w;

			ok = read_sub(&top, wire, &sub, error);
			if (!ok)
				break;
			FOR_EACH_FIELD(&sub, f, w, error)
			{
				switch (f)
				{
				case 1: ok = read_string(&sub, w, 256, &request->add_track.cid, error); break;
				case 2: ok = read_string(&sub, w, 1024, &request->add_track.name, error); break;
				case 3: ok = read_u32(&sub, w, &request->add_track.type, error); break;
				case 4: ok = read_u32(&sub, w, &request->add_track.width, error); break;
				case 5: ok = read_u32(&sub, w, &request->add_track.height, error); break;
				case 6: ok = read_bool(&sub, w, &request->add_track.muted, error); break;
				case 7: ok = read_bool(&sub, w, &request->add_track.disable_dtx, error); break;
				case 8: ok = read_u32(&sub, w, &request->add_track.source, error); break;
				case 9: ok = append_layer(&sub, w, &request->add_track.layers, error); break;
				case 14: ok = read_u32(&sub, w, &request->add_track.encryption, error); break;
				case 15: ok = read_string(&sub, w, 256, &request->add_track.stream, error); break;
				default: ok = skip_field(&sub, w, error); break;
				}
				if (!ok)
					goto failed;
			}
			if (request->add_track.cid == NULL)
				ok = fail(error, "add track without a cid");
			break;
		}
		case MATRIX_RTC_LK_REQ_MUTE:
			ok = read_sub(&top, wire, &sub, error) && decode_mute(&sub, &request->mute, error);
			break;
		case MATRIX_RTC_LK_REQ_SUBSCRIPTION:
			ok = read_sub(&top, wire, &sub, error) && decode_subscription(&sub, request, error);
			break;
		case MATRIX_RTC_LK_REQ_LEAVE:
			ok = read_sub(&top, wire, &sub, error) && decode_leave(&sub, &request->leave, error);
			break;
		case MATRIX_RTC_LK_REQ_PING:
			ok = read_uint(&top, wire, &v, error);
			request->ping = (gint64)v;
			break;
		case MATRIX_RTC_LK_REQ_PING_REQ:
		{
			guint f;
			guint w;

			ok = read_sub(&top, wire, &sub, error);
			if (!ok)
				break;
			FOR_EACH_FIELD(&sub, f, w, error)
			{
				if (f == 1 || f == 2)
				{
					ok = read_uint(&sub, w, &v, error);
					if (ok && f == 1)
						request->ping = (gint64)v;
					else if (ok)
						request->rtt = (gint64)v;
				}
				else
					ok = skip_field(&sub, w, error);
				if (!ok)
					goto failed;
			}
			break;
		}
		default:
			ok = skip_field(&top, wire, error);
			field = MATRIX_RTC_LK_REQ_NONE;
			break;
		}
		if (!ok)
			goto failed;
		if (field != MATRIX_RTC_LK_REQ_NONE)
			request->kind = field;
	}
	if (request->kind == MATRIX_RTC_LK_REQ_NONE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED, "Unknown LiveKit request");
		matrix_rtc_lk_request_free(request);
		g_propagate_error(error_out, local_error);
		return NULL;
	}
	return request;
failed:
	matrix_rtc_lk_request_free(request);
	g_propagate_error(error_out, local_error);
	return NULL;
}

/* ── SignalResponse ──────────────────────────────────────────────────── */

MatrixRtcLkResponse *
matrix_rtc_lk_response_new(
	MatrixRtcLkResponseKind kind
){
	MatrixRtcLkResponse *response;

	response = g_new0(MatrixRtcLkResponse, 1);
	response->kind = kind;
	return response;
}

void
matrix_rtc_lk_response_free(
	MatrixRtcLkResponse *response
){
	if (response == NULL)
		return;
	matrix_rtc_lk_join_free(response->join);
	g_free(response->sdp.type);
	g_free(response->sdp.sdp);
	g_free(response->trickle.candidate_init);
	g_clear_pointer(&response->participants, g_ptr_array_unref);
	g_free(response->cid);
	matrix_rtc_lk_track_free(response->track);
	g_free(response->mute.sid);
	g_clear_pointer(&response->speakers, g_ptr_array_unref);
	g_clear_pointer(&response->qualities, g_ptr_array_unref);
	g_free(response);
}

static GByteArray *
encode_join(
	const MatrixRtcLkJoin *join
){
	GByteArray *out;
	GByteArray *room;
	guint i;

	out = g_byte_array_new();
	room = g_byte_array_new();
	put_string(room, 1, join->room_sid);
	put_string(room, 2, join->room_name);
	put_message(out, 1, room);
	if (join->participant != NULL)
		put_message(out, 2, encode_participant(join->participant));
	for (i = 0; join->others != NULL && i < join->others->len; i++)
		put_message(out, 3, encode_participant(g_ptr_array_index(join->others, i)));
	put_string(out, 4, join->server_version);
	for (i = 0; join->ice_servers != NULL && i < join->ice_servers->len; i++)
	{
		MatrixRtcLkIceServer *s;
		GByteArray *sub;
		guint u;

		s = g_ptr_array_index(join->ice_servers, i);
		sub = g_byte_array_new();
		for (u = 0; s->urls != NULL && s->urls[u] != NULL; u++)
			put_bytes(sub, 1, (const guint8 *)s->urls[u], strlen(s->urls[u]));
		put_string(sub, 2, s->username);
		put_string(sub, 3, s->credential);
		put_message(out, 5, sub);
	}
	put_bool(out, 6, join->subscriber_primary);
	put_int(out, 10, join->ping_timeout);
	put_int(out, 11, join->ping_interval);
	return out;
}

static MatrixRtcLkIceServer *
decode_ice_server(
	Reader  *r,
	GError **error
){
	MatrixRtcLkIceServer *s;
	GPtrArray *urls;
	guint field;
	guint wire;
	gboolean ok;

	s = g_new0(MatrixRtcLkIceServer, 1);
	urls = g_ptr_array_new_with_free_func(g_free);
	FOR_EACH_FIELD(r, field, wire, error)
	{
		gchar *url;

		url = NULL;
		switch (field)
		{
		case 1:
			ok = urls->len < MATRIX_RTC_LK_MAX_URLS ? read_string(r, wire, 2048, &url, error)
			                                        : fail(error, "too many ICE URLs");
			if (ok)
				g_ptr_array_add(urls, url);
			break;
		case 2: ok = read_string(r, wire, 1024, &s->username, error); break;
		case 3: ok = read_string(r, wire, 1024, &s->credential, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	g_ptr_array_set_free_func(urls, NULL);
	g_ptr_array_add(urls, NULL);
	s->urls = (gchar **)g_ptr_array_free(urls, FALSE);
	return s;
failed:
	g_ptr_array_unref(urls);
	matrix_rtc_lk_ice_server_free(s);
	return NULL;
}

static MatrixRtcLkJoin *
decode_join(
	Reader  *r,
	GError **error
){
	MatrixRtcLkJoin *join;
	Reader sub;
	guint field;
	guint wire;
	gboolean ok;

	join = g_new0(MatrixRtcLkJoin, 1);
	join->others = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
	join->ice_servers = g_ptr_array_new_with_free_func(matrix_rtc_lk_ice_server_free);
	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1:
		{
			guint f;
			guint w;

			ok = read_sub(r, wire, &sub, error);
			if (!ok)
				break;
			FOR_EACH_FIELD(&sub, f, w, error)
			{
				if (f == 1)
					ok = read_string(&sub, w, 256, &join->room_sid, error);
				else if (f == 2)
					ok = read_string(&sub, w, 1024, &join->room_name, error);
				else
					ok = skip_field(&sub, w, error);
				if (!ok)
					goto failed;
			}
			break;
		}
		case 2:
			ok = read_sub(r, wire, &sub, error);
			if (ok)
			{
				matrix_rtc_lk_participant_free(join->participant);
				join->participant = decode_participant(&sub, error);
				ok = join->participant != NULL;
			}
			break;
		case 3:
			ok = append_participant(r, wire, join->others, error);
			break;
		case 4: ok = read_string(r, wire, 256, &join->server_version, error); break;
		case 5:
			ok = read_sub(r, wire, &sub, error);
			if (ok)
			{
				MatrixRtcLkIceServer *s;

				if (join->ice_servers->len >= MATRIX_RTC_LK_MAX_ICE_SERVERS)
				{
					ok = fail(error, "too many ICE servers");
					break;
				}
				s = decode_ice_server(&sub, error);
				ok = s != NULL;
				if (ok)
					g_ptr_array_add(join->ice_servers, s);
			}
			break;
		case 6: ok = read_bool(r, wire, &join->subscriber_primary, error); break;
		case 10: ok = read_i32(r, wire, &join->ping_timeout, error); break;
		case 11: ok = read_i32(r, wire, &join->ping_interval, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	if (join->participant == NULL)
	{
		fail(error, "join response without our participant");
		goto failed;
	}
	return join;
failed:
	matrix_rtc_lk_join_free(join);
	return NULL;
}

GBytes *
matrix_rtc_lk_response_encode(
	const MatrixRtcLkResponse *response
){
	GByteArray *out;
	GByteArray *sub;
	guint i;

	out = g_byte_array_new();
	switch (response->kind)
	{
	case MATRIX_RTC_LK_RESP_JOIN:
		if (response->join != NULL)
			put_message(out, response->kind, encode_join(response->join));
		break;
	case MATRIX_RTC_LK_RESP_ANSWER:
	case MATRIX_RTC_LK_RESP_OFFER:
		put_message(out, response->kind, encode_sdp(&response->sdp));
		break;
	case MATRIX_RTC_LK_RESP_TRICKLE:
		put_message(out, response->kind, encode_trickle(&response->trickle));
		break;
	case MATRIX_RTC_LK_RESP_UPDATE:
		sub = g_byte_array_new();
		for (i = 0; response->participants != NULL && i < response->participants->len; i++)
			put_message(sub, 1, encode_participant(g_ptr_array_index(response->participants, i)));
		put_message(out, response->kind, sub);
		break;
	case MATRIX_RTC_LK_RESP_TRACK_PUBLISHED:
		sub = g_byte_array_new();
		put_string(sub, 1, response->cid);
		if (response->track != NULL)
			put_message(sub, 2, encode_track(response->track));
		put_message(out, response->kind, sub);
		break;
	case MATRIX_RTC_LK_RESP_LEAVE:
		put_message(out, response->kind, encode_leave(&response->leave));
		break;
	case MATRIX_RTC_LK_RESP_MUTE:
		put_message(out, response->kind, encode_mute(&response->mute));
		break;
	case MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED:
		sub = g_byte_array_new();
		for (i = 0; response->speakers != NULL && i < response->speakers->len; i++)
		{
			MatrixRtcLkSpeaker *s;
			GByteArray *speaker;

			s = g_ptr_array_index(response->speakers, i);
			speaker = g_byte_array_new();
			put_string(speaker, 1, s->sid);
			put_float(speaker, 2, s->level);
			put_bool(speaker, 3, s->active);
			put_message(sub, 1, speaker);
		}
		put_message(out, response->kind, sub);
		break;
	case MATRIX_RTC_LK_RESP_PONG:
		put_tag(out, response->kind, 0);
		put_varint(out, (guint64)response->pong);
		break;
	case MATRIX_RTC_LK_RESP_QUALITY:
		sub = g_byte_array_new();
		for (i = 0; response->qualities != NULL && i < response->qualities->len; i++)
		{
			const MatrixRtcLkQuality *q;
			GByteArray *one;

			q = g_ptr_array_index(response->qualities, i);
			one = g_byte_array_new();
			put_string(one, 1, q->sid);
			put_uint(one, 2, q->quality);
			put_float(one, 3, q->score);
			put_message(sub, 1, one);
		}
		put_message(out, response->kind, sub);
		break;
	case MATRIX_RTC_LK_RESP_PONG_RESP:
		sub = g_byte_array_new();
		put_int(sub, 1, response->pong);
		put_int(sub, 2, response->pong_ts);
		put_message(out, response->kind, sub);
		break;
	default:
		break;
	}
	return g_byte_array_free_to_bytes(out);
}

static MatrixRtcLkQuality *
decode_quality(
	Reader  *r,
	GError **error
){
	MatrixRtcLkQuality *q;
	guint field;
	guint wire;
	gboolean ok;

	q = g_new0(MatrixRtcLkQuality, 1);
	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_string(r, wire, 256, &q->sid, error); break;
		case 2: ok = read_u32(r, wire, &q->quality, error); break;
		case 3: ok = read_level(r, wire, 5.0f, &q->score, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	return q;
failed:
	matrix_rtc_lk_quality_free(q);
	return NULL;
}

static MatrixRtcLkSpeaker *
decode_speaker(
	Reader  *r,
	GError **error
){
	MatrixRtcLkSpeaker *s;
	guint field;
	guint wire;
	gboolean ok;

	s = g_new0(MatrixRtcLkSpeaker, 1);
	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_string(r, wire, 256, &s->sid, error); break;
		case 2: ok = read_level(r, wire, 1.0f, &s->level, error); break;
		case 3: ok = read_bool(r, wire, &s->active, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	return s;
failed:
	matrix_rtc_lk_speaker_free(s);
	return NULL;
}

MatrixRtcLkResponse *
matrix_rtc_lk_response_decode(
	const guint8 *data,
	gsize         len,
	GError      **error_out
){
	GError *local_error = NULL;
	GError **error = &local_error;
	MatrixRtcLkResponse *response;
	Reader top;
	Reader sub;
	guint field;
	guint wire;
	gboolean ok;
	guint64 v;

	if (len > MATRIX_RTC_LK_MAX_FRAME)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "LiveKit message too large");
		g_propagate_error(error_out, local_error);
		return NULL;
	}
	top.data = data;
	top.len = len;
	top.pos = 0;
	response = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_NONE);
	FOR_EACH_FIELD(&top, field, wire, error)
	{
		/* A oneof: a later member replaces an earlier one. */
		switch (field)
		{
		case MATRIX_RTC_LK_RESP_JOIN:
			ok = read_sub(&top, wire, &sub, error);
			if (ok)
			{
				matrix_rtc_lk_join_free(response->join);
				response->join = decode_join(&sub, error);
				ok = response->join != NULL;
			}
			break;
		case MATRIX_RTC_LK_RESP_ANSWER:
		case MATRIX_RTC_LK_RESP_OFFER:
			ok = read_sub(&top, wire, &sub, error) && decode_sdp(&sub, &response->sdp, error);
			break;
		case MATRIX_RTC_LK_RESP_TRICKLE:
			ok = read_sub(&top, wire, &sub, error) && decode_trickle(&sub, &response->trickle, error);
			break;
		case MATRIX_RTC_LK_RESP_UPDATE:
		{
			guint f;
			guint w;

			ok = read_sub(&top, wire, &sub, error);
			if (!ok)
				break;
			if (response->participants == NULL)
				response->participants = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
			FOR_EACH_FIELD(&sub, f, w, error)
			{
				ok = f == 1 ? append_participant(&sub, w, response->participants, error) : skip_field(&sub, w, error);
				if (!ok)
					goto failed;
			}
			break;
		}
		case MATRIX_RTC_LK_RESP_TRACK_PUBLISHED:
		{
			guint f;
			guint w;

			ok = read_sub(&top, wire, &sub, error);
			if (!ok)
				break;
			FOR_EACH_FIELD(&sub, f, w, error)
			{
				if (f == 1)
					ok = read_string(&sub, w, 256, &response->cid, error);
				else if (f == 2)
				{
					Reader t;

					ok = read_sub(&sub, w, &t, error);
					if (ok)
					{
						matrix_rtc_lk_track_free(response->track);
						response->track = decode_track(&t, error);
						ok = response->track != NULL;
					}
				}
				else
					ok = skip_field(&sub, w, error);
				if (!ok)
					goto failed;
			}
			if (response->cid == NULL || response->track == NULL || response->track->sid == NULL)
				ok = fail(error, "track published without cid or track");
			break;
		}
		case MATRIX_RTC_LK_RESP_LEAVE:
			ok = read_sub(&top, wire, &sub, error) && decode_leave(&sub, &response->leave, error);
			break;
		case MATRIX_RTC_LK_RESP_MUTE:
			ok = read_sub(&top, wire, &sub, error) && decode_mute(&sub, &response->mute, error);
			break;
		case MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED:
		{
			guint f;
			guint w;

			ok = read_sub(&top, wire, &sub, error);
			if (!ok)
				break;
			if (response->speakers == NULL)
				response->speakers = g_ptr_array_new_with_free_func(matrix_rtc_lk_speaker_free);
			FOR_EACH_FIELD(&sub, f, w, error)
			{
				if (f == 1)
				{
					Reader s;
					MatrixRtcLkSpeaker *speaker;

					ok = read_sub(&sub, w, &s, error);
					if (ok && response->speakers->len >= MATRIX_RTC_LK_MAX_PARTICIPANTS)
						ok = fail(error, "too many speakers");
					if (ok)
					{
						speaker = decode_speaker(&s, error);
						ok = speaker != NULL;
						if (ok)
							g_ptr_array_add(response->speakers, speaker);
					}
				}
				else
					ok = skip_field(&sub, w, error);
				if (!ok)
					goto failed;
			}
			break;
		}
		case MATRIX_RTC_LK_RESP_QUALITY:
		{
			guint f;
			guint w;

			ok = read_sub(&top, wire, &sub, error);
			if (!ok)
				break;
			if (response->qualities == NULL)
				response->qualities = g_ptr_array_new_with_free_func(matrix_rtc_lk_quality_free);
			FOR_EACH_FIELD(&sub, f, w, error)
			{
				Reader one;
				MatrixRtcLkQuality *quality;

				if (f != 1)
					ok = skip_field(&sub, w, error);
				else if (response->qualities->len >= MATRIX_RTC_LK_MAX_PARTICIPANTS)
					ok = fail(error, "too many qualities");
				else
				{
					ok = read_sub(&sub, w, &one, error);
					quality = ok ? decode_quality(&one, error) : NULL;
					ok = quality != NULL;
					if (ok)
						g_ptr_array_add(response->qualities, quality);
				}
				if (!ok)
					goto failed;
			}
			break;
		}
		case MATRIX_RTC_LK_RESP_PONG:
			ok = read_uint(&top, wire, &v, error);
			response->pong = (gint64)v;
			break;
		case MATRIX_RTC_LK_RESP_PONG_RESP:
		{
			guint f;
			guint w;

			ok = read_sub(&top, wire, &sub, error);
			if (!ok)
				break;
			FOR_EACH_FIELD(&sub, f, w, error)
			{
				if (f == 1 || f == 2)
				{
					ok = read_uint(&sub, w, &v, error);
					if (ok && f == 1)
						response->pong = (gint64)v;
					else if (ok)
						response->pong_ts = (gint64)v;
				}
				else
					ok = skip_field(&sub, w, error);
				if (!ok)
					goto failed;
			}
			break;
		}
		default:
			/* A message this client does not handle (room update, ...): skipped, but well-formed. */
			ok = skip_field(&top, wire, error);
			field = MATRIX_RTC_LK_RESP_NONE;
			break;
		}
		if (!ok)
			goto failed;
		if (field != MATRIX_RTC_LK_RESP_NONE)
			response->kind = field;
	}
	return response;
failed:
	matrix_rtc_lk_response_free(response);
	g_propagate_error(error_out, local_error);
	return NULL;
}

/* ── Data packets ────────────────────────────────────────────────────── */

MatrixRtcLkUser *
matrix_rtc_lk_user_new(void)
{
	return g_new0(MatrixRtcLkUser, 1);
}

void
matrix_rtc_lk_user_free(
	MatrixRtcLkUser *user
){
	if (user == NULL)
		return;
	g_clear_pointer(&user->payload, g_bytes_unref);
	g_clear_pointer(&user->nonce, g_bytes_unref);
	g_clear_pointer(&user->destinations, g_ptr_array_unref);
	g_free(user->topic);
	g_free(user->identity);
	g_free(user);
}

MatrixRtcLkData *
matrix_rtc_lk_data_new(void)
{
	return g_new0(MatrixRtcLkData, 1);
}

void
matrix_rtc_lk_data_free(
	MatrixRtcLkData *data
){
	if (data == NULL)
		return;
	matrix_rtc_lk_user_free(data->user);
	g_clear_pointer(&data->destinations, g_ptr_array_unref);
	g_clear_pointer(&data->iv, g_bytes_unref);
	g_clear_pointer(&data->value, g_bytes_unref);
	g_free(data->identity);
	g_free(data->sid);
	g_free(data);
}

static void
put_gbytes(
	GByteArray *out,
	guint       field,
	GBytes     *value
){
	const guint8 *data;
	gsize len;

	if (value == NULL)
		return;
	data = g_bytes_get_data(value, &len);
	put_bytes(out, field, data, len);
}

static void
put_strings(
	GByteArray      *out,
	guint            field,
	const GPtrArray *values
){
	guint i;

	for (i = 0; values != NULL && i < values->len; i++)
		put_string(out, field, g_ptr_array_index(values, i));
}

static GByteArray *
encode_user(
	const MatrixRtcLkUser *user
){
	GByteArray *out;

	out = g_byte_array_new();
	put_gbytes(out, 2, user->payload);
	put_string(out, 4, user->topic);
	put_string(out, 5, user->identity);
	put_strings(out, 6, user->destinations);
	put_gbytes(out, 11, user->nonce);
	return out;
}

static MatrixRtcLkUser *
decode_user(
	Reader  *r,
	GError **error
){
	MatrixRtcLkUser *user;
	guint field;
	guint wire;
	gboolean ok;

	user = matrix_rtc_lk_user_new();
	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 2: ok = read_bytes(r, wire, MATRIX_RTC_LK_MAX_DATA, &user->payload, error); break;
		case 4: ok = read_string(r, wire, MATRIX_RTC_LK_MAX_TOPIC, &user->topic, error); break;
		case 5: ok = read_string(r, wire, 256, &user->identity, error); break;
		case 6: ok = read_repeated(r, wire, MATRIX_RTC_LK_MAX_PARTICIPANTS, &user->destinations, error); break;
		case 11: ok = read_bytes(r, wire, MATRIX_RTC_LK_MAX_NONCE, &user->nonce, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	/* an empty one is not on the wire */
	if (user->payload == NULL)
		user->payload = g_bytes_new(NULL, 0);
	return user;
failed:
	matrix_rtc_lk_user_free(user);
	return NULL;
}

GBytes *
matrix_rtc_lk_payload_encode(
	const MatrixRtcLkUser *user
){
	GByteArray *out;

	out = g_byte_array_new();
	put_message(out, 1, encode_user(user));
	return g_byte_array_free_to_bytes(out);
}

MatrixRtcLkUser *
matrix_rtc_lk_payload_decode(
	const guint8 *data,
	gsize         len,
	GError      **error_out
){
	GError *local_error = NULL;
	GError **error = &local_error;
	MatrixRtcLkUser *user;
	Reader top;
	Reader sub;
	guint field;
	guint wire;

	user = NULL;
	top.data = data;
	top.len = len;
	top.pos = 0;
	FOR_EACH_FIELD(&top, field, wire, error)
	{
		if (field != 1)
		{
			if (!skip_field(&top, wire, error))
				goto failed;
			continue;
		}
		matrix_rtc_lk_user_free(user);
		user = read_sub(&top, wire, &sub, error) ? decode_user(&sub, error) : NULL;
		if (user == NULL)
			goto failed;
	}
	return user;
failed:
	matrix_rtc_lk_user_free(user);
	g_propagate_error(error_out, local_error);
	return NULL;
}

GBytes *
matrix_rtc_lk_data_encode(
	const MatrixRtcLkData *data
){
	GByteArray *out;

	out = g_byte_array_new();
	put_uint(out, 1, data->kind);
	if (data->user != NULL)
		put_message(out, 2, encode_user(data->user));
	put_string(out, 4, data->identity);
	put_strings(out, 5, data->destinations);
	put_uint(out, 16, data->sequence);
	put_string(out, 17, data->sid);
	if (data->value != NULL)
	{
		GByteArray *sub;

		sub = g_byte_array_new();
		put_uint(sub, 1, data->encryption);
		put_gbytes(sub, 2, data->iv);
		put_uint(sub, 3, data->key_index);
		put_gbytes(sub, 4, data->value);
		put_message(out, 18, sub);
	}
	return g_byte_array_free_to_bytes(out);
}

/* The EncryptedPacket @r into @data. */
static gboolean
decode_encrypted(
	Reader           *r,
	MatrixRtcLkData  *data,
	GError          **error
){
	guint field;
	guint wire;
	gboolean ok;

	FOR_EACH_FIELD(r, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_u32(r, wire, &data->encryption, error); break;
		case 2: ok = read_bytes(r, wire, MATRIX_RTC_LK_MAX_NONCE, &data->iv, error); break;
		case 3: ok = read_u32(r, wire, &data->key_index, error); break;
		case 4: ok = read_bytes(r, wire, MATRIX_RTC_LK_MAX_DATA, &data->value, error); break;
		default: ok = skip_field(r, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	if (data->value == NULL || data->iv == NULL)
		return fail(error, "an encrypted packet without a value or an iv");
	return TRUE;
failed:
	return FALSE;
}

MatrixRtcLkData *
matrix_rtc_lk_data_decode(
	const guint8 *bytes,
	gsize         len,
	GError      **error_out
){
	GError *local_error = NULL;
	GError **error = &local_error;
	MatrixRtcLkData *data;
	Reader top;
	Reader sub;
	guint field;
	guint wire;
	gboolean ok;

	if (len > MATRIX_RTC_LK_MAX_DATA)
	{
		g_set_error_literal(error_out, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "LiveKit data packet too large");
		return NULL;
	}
	data = matrix_rtc_lk_data_new();
	top.data = bytes;
	top.len = len;
	top.pos = 0;
	FOR_EACH_FIELD(&top, field, wire, error)
	{
		switch (field)
		{
		case 1: ok = read_u32(&top, wire, &data->kind, error); break;
		case 2:
			matrix_rtc_lk_user_free(data->user);
			data->user = read_sub(&top, wire, &sub, error) ? decode_user(&sub, error) : NULL;
			ok = data->user != NULL;
			break;
		case 4: ok = read_string(&top, wire, 256, &data->identity, error); break;
		case 5: ok = read_repeated(&top, wire, MATRIX_RTC_LK_MAX_PARTICIPANTS, &data->destinations, error); break;
		case 16: ok = read_u32(&top, wire, &data->sequence, error); break;
		case 17: ok = read_string(&top, wire, 256, &data->sid, error); break;
		case 18: ok = read_sub(&top, wire, &sub, error) && decode_encrypted(&sub, data, error); break;
		default: ok = skip_field(&top, wire, error); break;
		}
		if (!ok)
			goto failed;
	}
	return data;
failed:
	matrix_rtc_lk_data_free(data);
	g_propagate_error(error_out, local_error);
	return NULL;
}
