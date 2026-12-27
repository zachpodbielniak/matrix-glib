/* test-rtc-proto.c - the hand-written LiveKit protobuf codec
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Round trips of every request and response kind the client uses, wire
 * bytes pinned for a few messages (the protobuf encoding of the field
 * numbers), unknown fields skipped, and the negative space: truncation,
 * overlong varints, lengths past the end, group wire types, bad UTF-8,
 * oversized strings, frames and repeated fields, and random garbage.
 * The screen share fields (TrackSource SCREEN_SHARE, VideoLayer lists,
 * TrackInfo.simulcast, the stream name) have their own round trips,
 * pinned bytes and malformed inputs, and so have the data packets.
 */

#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-proto-private.h"

#include <string.h>

static MatrixRtcLkRequest *
request_round_trip(
	MatrixRtcLkRequest *request
){
	g_autoptr(GBytes) bytes = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRtcLkRequest *decoded;
	const guint8 *data;
	gsize len;

	bytes = matrix_rtc_lk_request_encode(request);
	data = g_bytes_get_data(bytes, &len);
	decoded = matrix_rtc_lk_request_decode(data, len, &error);
	g_assert_no_error(error);
	g_assert_nonnull(decoded);
	g_assert_cmpint(decoded->kind, ==, request->kind);
	return decoded;
}

static MatrixRtcLkResponse *
response_round_trip(
	MatrixRtcLkResponse *response
){
	g_autoptr(GBytes) bytes = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRtcLkResponse *decoded;
	const guint8 *data;
	gsize len;

	bytes = matrix_rtc_lk_response_encode(response);
	data = g_bytes_get_data(bytes, &len);
	decoded = matrix_rtc_lk_response_decode(data, len, &error);
	g_assert_no_error(error);
	g_assert_nonnull(decoded);
	g_assert_cmpint(decoded->kind, ==, response->kind);
	return decoded;
}

static MatrixRtcLkTrack *
make_track(
	const gchar *sid,
	guint        type
){
	MatrixRtcLkTrack *t;

	t = g_new0(MatrixRtcLkTrack, 1);
	t->sid = g_strdup(sid);
	t->type = type;
	t->name = g_strdup("microphone");
	t->muted = TRUE;
	t->source = MATRIX_RTC_LK_SOURCE_MICROPHONE;
	t->mid = g_strdup("1");
	t->mime_type = g_strdup("audio/opus");
	t->encryption = MATRIX_RTC_LK_ENCRYPTION_GCM;
	t->width = 640;
	t->height = 480;
	return t;
}

static MatrixRtcLkParticipant *
make_participant(
	const gchar *sid,
	const gchar *identity
){
	MatrixRtcLkParticipant *p;

	p = g_new0(MatrixRtcLkParticipant, 1);
	p->tracks = g_ptr_array_new_with_free_func(matrix_rtc_lk_track_free);
	p->sid = g_strdup(sid);
	p->identity = g_strdup(identity);
	p->name = g_strdup("Bob ✓");
	p->state = 2;
	p->is_publisher = TRUE;
	g_ptr_array_add(p->tracks, make_track("TR_a", MATRIX_RTC_LK_TRACK_AUDIO));
	return p;
}

static void
test_requests(void)
{
	MatrixRtcLkRequestKind kinds[] = {
		MATRIX_RTC_LK_REQ_OFFER, MATRIX_RTC_LK_REQ_ANSWER, MATRIX_RTC_LK_REQ_TRICKLE,
		MATRIX_RTC_LK_REQ_ADD_TRACK, MATRIX_RTC_LK_REQ_MUTE, MATRIX_RTC_LK_REQ_SUBSCRIPTION,
		MATRIX_RTC_LK_REQ_LEAVE, MATRIX_RTC_LK_REQ_PING, MATRIX_RTC_LK_REQ_PING_REQ
	};
	guint i;

	for (i = 0; i < G_N_ELEMENTS(kinds); i++)
	{
		g_autoptr(MatrixRtcLkRequest) request = NULL;
		g_autoptr(MatrixRtcLkRequest) back = NULL;

		request = matrix_rtc_lk_request_new(kinds[i]);
		request->sdp.type = g_strdup("offer");
		request->sdp.sdp = g_strdup("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\n");
		request->sdp.id = 7;
		request->trickle.candidate_init = g_strdup("{\"candidate\":\"candidate:1 1 udp 1 127.0.0.1 9 typ host\"}");
		request->trickle.target = MATRIX_RTC_LK_TARGET_SUBSCRIBER;
		request->trickle.final = TRUE;
		request->add_track.cid = g_strdup("cid1");
		request->add_track.name = g_strdup("camera");
		request->add_track.type = MATRIX_RTC_LK_TRACK_VIDEO;
		request->add_track.width = 640;
		request->add_track.height = 480;
		request->add_track.muted = TRUE;
		request->add_track.source = MATRIX_RTC_LK_SOURCE_CAMERA;
		request->add_track.encryption = MATRIX_RTC_LK_ENCRYPTION_GCM;
		request->mute.sid = g_strdup("TR_x");
		request->mute.muted = TRUE;
		request->track_sids = g_strsplit("TR_1,TR_2", ",", -1);
		request->subscribe = TRUE;
		request->leave.can_reconnect = TRUE;
		request->leave.reason = 3;
		request->leave.action = MATRIX_RTC_LK_LEAVE_RECONNECT;
		request->ping = -5;   /* negative int64: ten-byte varint */
		request->rtt = 42;
		back = request_round_trip(request);
		switch (kinds[i])
		{
		case MATRIX_RTC_LK_REQ_OFFER:
		case MATRIX_RTC_LK_REQ_ANSWER:
			g_assert_cmpstr(back->sdp.type, ==, "offer");
			g_assert_cmpstr(back->sdp.sdp, ==, request->sdp.sdp);
			g_assert_cmpuint(back->sdp.id, ==, 7);
			break;
		case MATRIX_RTC_LK_REQ_TRICKLE:
			g_assert_cmpstr(back->trickle.candidate_init, ==, request->trickle.candidate_init);
			g_assert_cmpuint(back->trickle.target, ==, 1);
			g_assert_true(back->trickle.final);
			break;
		case MATRIX_RTC_LK_REQ_ADD_TRACK:
			g_assert_cmpstr(back->add_track.cid, ==, "cid1");
			g_assert_cmpstr(back->add_track.name, ==, "camera");
			g_assert_cmpuint(back->add_track.type, ==, MATRIX_RTC_LK_TRACK_VIDEO);
			g_assert_cmpuint(back->add_track.width, ==, 640);
			g_assert_cmpuint(back->add_track.height, ==, 480);
			g_assert_true(back->add_track.muted);
			g_assert_cmpuint(back->add_track.source, ==, MATRIX_RTC_LK_SOURCE_CAMERA);
			g_assert_cmpuint(back->add_track.encryption, ==, MATRIX_RTC_LK_ENCRYPTION_GCM);
			break;
		case MATRIX_RTC_LK_REQ_MUTE:
			g_assert_cmpstr(back->mute.sid, ==, "TR_x");
			g_assert_true(back->mute.muted);
			break;
		case MATRIX_RTC_LK_REQ_SUBSCRIPTION:
			g_assert_cmpuint(g_strv_length(back->track_sids), ==, 2);
			g_assert_cmpstr(back->track_sids[1], ==, "TR_2");
			g_assert_true(back->subscribe);
			break;
		case MATRIX_RTC_LK_REQ_LEAVE:
			g_assert_true(back->leave.can_reconnect);
			g_assert_cmpuint(back->leave.reason, ==, 3);
			g_assert_cmpuint(back->leave.action, ==, MATRIX_RTC_LK_LEAVE_RECONNECT);
			break;
		case MATRIX_RTC_LK_REQ_PING:
			g_assert_cmpint(back->ping, ==, -5);
			break;
		case MATRIX_RTC_LK_REQ_PING_REQ:
			g_assert_cmpint(back->ping, ==, -5);
			g_assert_cmpint(back->rtt, ==, 42);
			break;
		default:
			g_assert_not_reached();
		}
	}
}

/* The exact bytes of two small messages (field numbers on the wire). */
static void
test_wire_bytes(void)
{
	g_autoptr(MatrixRtcLkRequest) mute = NULL;
	g_autoptr(MatrixRtcLkRequest) ping = NULL;
	g_autoptr(GBytes) bytes = NULL;
	static const guint8 mute_wire[] = { 0x2a, 0x06, 0x0a, 0x02, 'T', 'R', 0x10, 0x01 };
	static const guint8 ping_wire[] = { 0x70, 0x96, 0x01 };

	/* SignalRequest.mute (5) { sid (1) = "TR", muted (2) = true } */
	mute = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_MUTE);
	mute->mute.sid = g_strdup("TR");
	mute->mute.muted = TRUE;
	bytes = matrix_rtc_lk_request_encode(mute);
	g_assert_cmpmem(g_bytes_get_data(bytes, NULL), g_bytes_get_size(bytes), mute_wire, sizeof mute_wire);
	g_clear_pointer(&bytes, g_bytes_unref);
	/* SignalRequest.ping (14) = 150 */
	ping = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_PING);
	ping->ping = 150;
	bytes = matrix_rtc_lk_request_encode(ping);
	g_assert_cmpmem(g_bytes_get_data(bytes, NULL), g_bytes_get_size(bytes), ping_wire, sizeof ping_wire);
}

static void
test_responses(void)
{
	MatrixRtcLkResponseKind kinds[] = {
		MATRIX_RTC_LK_RESP_JOIN, MATRIX_RTC_LK_RESP_ANSWER, MATRIX_RTC_LK_RESP_OFFER, MATRIX_RTC_LK_RESP_TRICKLE,
		MATRIX_RTC_LK_RESP_UPDATE, MATRIX_RTC_LK_RESP_TRACK_PUBLISHED, MATRIX_RTC_LK_RESP_LEAVE,
		MATRIX_RTC_LK_RESP_MUTE, MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED, MATRIX_RTC_LK_RESP_PONG,
		MATRIX_RTC_LK_RESP_PONG_RESP
	};
	guint i;

	for (i = 0; i < G_N_ELEMENTS(kinds); i++)
	{
		g_autoptr(MatrixRtcLkResponse) response = NULL;
		g_autoptr(MatrixRtcLkResponse) back = NULL;
		MatrixRtcLkIceServer *ice;
		MatrixRtcLkSpeaker *speaker;

		response = matrix_rtc_lk_response_new(kinds[i]);
		response->join = g_new0(MatrixRtcLkJoin, 1);
		response->join->room_sid = g_strdup("RM_1");
		response->join->room_name = g_strdup("!room:example.org");
		response->join->participant = make_participant("PA_me", "@alice:example.org:ALICE");
		response->join->others = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
		g_ptr_array_add(response->join->others, make_participant("PA_bob", "@bob:example.org:BOB"));
		response->join->ice_servers = g_ptr_array_new_with_free_func(matrix_rtc_lk_ice_server_free);
		ice = g_new0(MatrixRtcLkIceServer, 1);
		ice->urls = g_strsplit("turn:turn.example.org:3478?transport=udp,stun:stun.example.org:3478", ",", -1);
		ice->username = g_strdup("u");
		ice->credential = g_strdup("p");
		g_ptr_array_add(response->join->ice_servers, ice);
		response->join->subscriber_primary = TRUE;
		response->join->ping_interval = 5;
		response->join->ping_timeout = 15;
		response->join->server_version = g_strdup("1.9.0");
		response->sdp.type = g_strdup("answer");
		response->sdp.sdp = g_strdup("v=0\r\n");
		response->trickle.candidate_init = g_strdup("{}");
		response->trickle.target = 0;
		response->participants = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
		g_ptr_array_add(response->participants, make_participant("PA_bob", "@bob:example.org:BOB"));
		g_ptr_array_add(response->participants, make_participant("PA_c", "@carol:example.org:C"));
		response->cid = g_strdup("cid1");
		response->track = make_track("TR_pub", MATRIX_RTC_LK_TRACK_VIDEO);
		response->leave.action = MATRIX_RTC_LK_LEAVE_RESUME;
		response->mute.sid = g_strdup("TR_m");
		response->mute.muted = TRUE;
		response->speakers = g_ptr_array_new_with_free_func(matrix_rtc_lk_speaker_free);
		speaker = g_new0(MatrixRtcLkSpeaker, 1);
		speaker->sid = g_strdup("PA_bob");
		speaker->level = 0.5f;
		speaker->active = TRUE;
		g_ptr_array_add(response->speakers, speaker);
		response->pong = 1234567890123;
		response->pong_ts = 99;
		back = response_round_trip(response);
		switch (kinds[i])
		{
		case MATRIX_RTC_LK_RESP_JOIN:
		{
			MatrixRtcLkParticipant *other;
			MatrixRtcLkTrack *track;

			g_assert_cmpstr(back->join->room_sid, ==, "RM_1");
			g_assert_cmpstr(back->join->room_name, ==, "!room:example.org");
			g_assert_cmpstr(back->join->participant->identity, ==, "@alice:example.org:ALICE");
			g_assert_cmpuint(back->join->others->len, ==, 1);
			other = g_ptr_array_index(back->join->others, 0);
			g_assert_cmpstr(other->sid, ==, "PA_bob");
			g_assert_cmpstr(other->name, ==, "Bob ✓");
			g_assert_cmpuint(other->state, ==, 2);
			g_assert_true(other->is_publisher);
			track = g_ptr_array_index(other->tracks, 0);
			g_assert_cmpstr(track->sid, ==, "TR_a");
			g_assert_cmpstr(track->mid, ==, "1");
			g_assert_cmpstr(track->mime_type, ==, "audio/opus");
			g_assert_true(track->muted);
			g_assert_cmpuint(track->encryption, ==, MATRIX_RTC_LK_ENCRYPTION_GCM);
			g_assert_cmpuint(track->width, ==, 640);
			ice = g_ptr_array_index(back->join->ice_servers, 0);
			g_assert_cmpuint(g_strv_length(ice->urls), ==, 2);
			g_assert_cmpstr(ice->credential, ==, "p");
			g_assert_true(back->join->subscriber_primary);
			g_assert_cmpint(back->join->ping_interval, ==, 5);
			g_assert_cmpint(back->join->ping_timeout, ==, 15);
			g_assert_cmpstr(back->join->server_version, ==, "1.9.0");
			break;
		}
		case MATRIX_RTC_LK_RESP_ANSWER:
		case MATRIX_RTC_LK_RESP_OFFER:
			g_assert_cmpstr(back->sdp.sdp, ==, "v=0\r\n");
			break;
		case MATRIX_RTC_LK_RESP_TRICKLE:
			g_assert_cmpstr(back->trickle.candidate_init, ==, "{}");
			break;
		case MATRIX_RTC_LK_RESP_UPDATE:
			g_assert_cmpuint(back->participants->len, ==, 2);
			break;
		case MATRIX_RTC_LK_RESP_TRACK_PUBLISHED:
			g_assert_cmpstr(back->cid, ==, "cid1");
			g_assert_cmpstr(back->track->sid, ==, "TR_pub");
			break;
		case MATRIX_RTC_LK_RESP_LEAVE:
			g_assert_cmpuint(back->leave.action, ==, MATRIX_RTC_LK_LEAVE_RESUME);
			break;
		case MATRIX_RTC_LK_RESP_MUTE:
			g_assert_cmpstr(back->mute.sid, ==, "TR_m");
			break;
		case MATRIX_RTC_LK_RESP_SPEAKERS_CHANGED:
			speaker = g_ptr_array_index(back->speakers, 0);
			g_assert_cmpstr(speaker->sid, ==, "PA_bob");
			g_assert_cmpfloat(speaker->level, ==, 0.5f);
			g_assert_true(speaker->active);
			break;
		case MATRIX_RTC_LK_RESP_PONG:
			g_assert_cmpint(back->pong, ==, 1234567890123);
			break;
		case MATRIX_RTC_LK_RESP_PONG_RESP:
			g_assert_cmpint(back->pong, ==, 1234567890123);
			g_assert_cmpint(back->pong_ts, ==, 99);
			break;
		default:
			g_assert_not_reached();
		}
	}
}

/* Unknown fields of every wire type are skipped, at both levels. */
static void
test_unknown_fields(void)
{
	g_autoptr(MatrixRtcLkResponse) response = NULL;
	g_autoptr(GError) error = NULL;
	/* SignalResponse { field 99 varint; field 98 fixed64; field 97 bytes;
	 * field 96 fixed32; mute (9) { sid "T", field 50 bytes "zz", muted } } */
	static const guint8 wire[] = {
		0x98, 0x06, 0x01,
		0x91, 0x06, 1, 2, 3, 4, 5, 6, 7, 8,
		0x8a, 0x06, 0x02, 'h', 'i',
		0x85, 0x06, 1, 2, 3, 4,
		0x4a, 0x0a, 0x0a, 0x01, 'T', 0x92, 0x03, 0x02, 'z', 'z', 0x10, 0x01
	};
	/* SignalResponse { room_update (11) {...} }: a message we do not handle. */
	static const guint8 unhandled[] = { 0x5a, 0x02, 0x08, 0x01 };

	response = matrix_rtc_lk_response_decode(wire, sizeof wire, &error);
	g_assert_no_error(error);
	g_assert_cmpint(response->kind, ==, MATRIX_RTC_LK_RESP_MUTE);
	g_assert_cmpstr(response->mute.sid, ==, "T");
	g_assert_true(response->mute.muted);
	g_clear_pointer(&response, matrix_rtc_lk_response_free);
	response = matrix_rtc_lk_response_decode(unhandled, sizeof unhandled, &error);
	g_assert_no_error(error);
	g_assert_cmpint(response->kind, ==, MATRIX_RTC_LK_RESP_NONE);
}

static void
expect_bad_response(
	const guint8 *data,
	gsize         len
){
	g_autoptr(GError) error = NULL;
	MatrixRtcLkResponse *response;

	response = matrix_rtc_lk_response_decode(data, len, &error);
	g_assert_null(response);
	g_assert_nonnull(error);
	g_assert_true(error->domain == MATRIX_ERROR);
}

static void
test_malformed(void)
{
	/* A truncated varint tag, an 11-byte varint, a length past the end,
	 * group wire types (3, 4), wire types 6 and 7, field number 0, a
	 * string with bad UTF-8, a string with a NUL, a wrong wire type for
	 * a string, a join without our participant, a trickle without a
	 * candidate, a truncated fixed64. */
	static const guint8 truncated[] = { 0x80 };
	static const guint8 long_varint[] = { 0x70, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
	static const guint8 past_end[] = { 0x4a, 0x7f, 0x0a };
	static const guint8 group_start[] = { 0x4b };
	static const guint8 group_end[] = { 0x4c };
	static const guint8 wire6[] = { 0x4e };
	static const guint8 wire7[] = { 0x4f };
	static const guint8 field0[] = { 0x00, 0x00 };
	static const guint8 bad_utf8[] = { 0x4a, 0x05, 0x0a, 0x03, 0xff, 0xfe, 0xfd };
	static const guint8 nul[] = { 0x4a, 0x05, 0x0a, 0x03, 'a', 0x00, 'b' };
	static const guint8 wrong_wire[] = { 0x4a, 0x02, 0x08, 0x01 };
	static const guint8 join_no_participant[] = { 0x0a, 0x04, 0x22, 0x02, '1', '0' };
	static const guint8 trickle_empty[] = { 0x22, 0x02, 0x10, 0x01 };
	static const guint8 short_fixed64[] = { 0x91, 0x06, 1, 2, 3 };
	g_autofree guint8 *huge = NULL;
	g_autoptr(GError) error = NULL;
	GByteArray *many;
	guint i;

	expect_bad_response(truncated, sizeof truncated);
	expect_bad_response(long_varint, sizeof long_varint);
	expect_bad_response(past_end, sizeof past_end);
	expect_bad_response(group_start, sizeof group_start);
	expect_bad_response(group_end, sizeof group_end);
	expect_bad_response(wire6, sizeof wire6);
	expect_bad_response(wire7, sizeof wire7);
	expect_bad_response(field0, sizeof field0);
	expect_bad_response(bad_utf8, sizeof bad_utf8);
	expect_bad_response(nul, sizeof nul);
	expect_bad_response(wrong_wire, sizeof wrong_wire);
	expect_bad_response(join_no_participant, sizeof join_no_participant);
	expect_bad_response(trickle_empty, sizeof trickle_empty);
	expect_bad_response(short_fixed64, sizeof short_fixed64);

	/* An oversized frame is refused before parsing. */
	huge = g_malloc0(MATRIX_RTC_LK_MAX_FRAME + 1);
	g_assert_null(matrix_rtc_lk_response_decode(huge, MATRIX_RTC_LK_MAX_FRAME + 1, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);

	/* An oversized string (a track sid over 256 bytes). */
	{
		guint8 buf[300 + 8];

		buf[0] = 0x4a;           /* mute (9) */
		buf[1] = 0xb0;           /* len 0x130 = 304 (two-byte varint) */
		buf[2] = 0x02;
		buf[3] = 0x0a;           /* sid (1) */
		buf[4] = 0xac;           /* len 300 */
		buf[5] = 0x02;
		memset(buf + 6, 'a', 300);
		expect_bad_response(buf, 306);
	}

	/* More participants than allowed in one update. */
	many = g_byte_array_new();
	{
		GByteArray *update;
		guint8 tag;

		update = g_byte_array_new();
		for (i = 0; i < MATRIX_RTC_LK_MAX_PARTICIPANTS + 1; i++)
		{
			static const guint8 entry[] = { 0x0a, 0x04, 0x0a, 0x02, 'P', 'A' };

			g_byte_array_append(update, entry, sizeof entry);
		}
		tag = 0x2a;              /* update (5) */
		g_byte_array_append(many, &tag, 1);
		{
			guint64 n;

			n = update->len;
			while (n >= 0x80)
			{
				guint8 b;

				b = (guint8)(n | 0x80);
				g_byte_array_append(many, &b, 1);
				n >>= 7;
			}
			tag = (guint8)n;
			g_byte_array_append(many, &tag, 1);
		}
		g_byte_array_append(many, update->data, update->len);
		g_byte_array_unref(update);
	}
	expect_bad_response(many->data, many->len);
	g_byte_array_unref(many);

	/* Requests: unknown kinds and garbage are refused. */
	{
		static const guint8 unknown_request[] = { 0x98, 0x06, 0x01 };
		MatrixRtcLkRequest *request;

		request = matrix_rtc_lk_request_decode(unknown_request, sizeof unknown_request, &error);
		g_assert_null(request);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
		g_clear_error(&error);
		request = matrix_rtc_lk_request_decode(past_end, sizeof past_end, &error);
		g_assert_null(request);
		g_assert_nonnull(error);
		g_clear_error(&error);
		/* A NULL error location is fine too. */
		g_assert_null(matrix_rtc_lk_request_decode(group_start, sizeof group_start, NULL));
	}
}

/* A request frame: SignalRequest.add_track (4) around @inner. */
static GByteArray *
add_track_frame(
	const guint8 *inner,
	gsize         len
){
	GByteArray *out;
	guint8 head[2];

	g_assert_cmpuint(len, <, 0x80);
	out = g_byte_array_new();
	head[0] = 0x22;
	head[1] = (guint8)len;
	g_byte_array_append(out, head, 2);
	g_byte_array_append(out, inner, (guint)len);
	return out;
}

static void
expect_bad_request(
	const guint8 *data,
	gsize         len
){
	g_autoptr(GError) error = NULL;

	g_assert_null(matrix_rtc_lk_request_decode(data, len, &error));
	g_assert_nonnull(error);
	g_assert_true(error->domain == MATRIX_ERROR);
}

static void
test_screen_share(void)
{
	/* SignalRequest.add_track (4) { cid (1) = "c", source (8) =
	 * SCREEN_SHARE (3), layers (9) = { quality (1) = HIGH (2), width (2)
	 * = 1920, height (3) = 1080 }, stream (15) = "s" } */
	static const guint8 wire[] = {
		0x22, 0x12, 0x0a, 0x01, 'c', 0x40, 0x03, 0x4a, 0x08, 0x08, 0x02, 0x10, 0x80, 0x0f, 0x18, 0xb8, 0x08,
		0x7a, 0x01, 's'
	};
	g_autoptr(MatrixRtcLkRequest) request = NULL;
	g_autoptr(MatrixRtcLkRequest) back = NULL;
	g_autoptr(MatrixRtcLkResponse) published = NULL;
	g_autoptr(MatrixRtcLkResponse) rback = NULL;
	g_autoptr(GBytes) bytes = NULL;
	MatrixRtcLkLayer *layer;
	MatrixRtcLkTrack *t;
	GByteArray *frame;
	guint i;

	/* 1. AddTrackRequest for a screen share: round trip. */
	request = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_ADD_TRACK);
	request->add_track.cid = g_strdup("cid-screen");
	request->add_track.name = g_strdup("screen_share");
	request->add_track.type = MATRIX_RTC_LK_TRACK_VIDEO;
	request->add_track.source = MATRIX_RTC_LK_SOURCE_SCREEN_SHARE;
	request->add_track.width = 1920;
	request->add_track.height = 1080;
	request->add_track.encryption = MATRIX_RTC_LK_ENCRYPTION_GCM;
	request->add_track.stream = g_strdup("screen");
	request->add_track.layers = g_ptr_array_new_with_free_func(matrix_rtc_lk_layer_free);
	g_ptr_array_add(request->add_track.layers, matrix_rtc_lk_layer_new(MATRIX_RTC_LK_QUALITY_HIGH, 1920, 1080, 2500000));
	layer = matrix_rtc_lk_layer_new(MATRIX_RTC_LK_QUALITY_LOW, 640, 360, 300000);
	layer->ssrc = 0xdeadbeef;
	g_ptr_array_add(request->add_track.layers, layer);
	back = request_round_trip(request);
	g_assert_cmpstr(back->add_track.cid, ==, "cid-screen");
	g_assert_cmpstr(back->add_track.name, ==, "screen_share");
	g_assert_cmpuint(back->add_track.type, ==, MATRIX_RTC_LK_TRACK_VIDEO);
	g_assert_cmpuint(back->add_track.source, ==, MATRIX_RTC_LK_SOURCE_SCREEN_SHARE);
	g_assert_cmpuint(back->add_track.encryption, ==, MATRIX_RTC_LK_ENCRYPTION_GCM);
	g_assert_cmpstr(back->add_track.stream, ==, "screen");
	g_assert_nonnull(back->add_track.layers);
	g_assert_cmpuint(back->add_track.layers->len, ==, 2);
	layer = g_ptr_array_index(back->add_track.layers, 0);
	g_assert_cmpuint(layer->quality, ==, MATRIX_RTC_LK_QUALITY_HIGH);
	g_assert_cmpuint(layer->width, ==, 1920);
	g_assert_cmpuint(layer->height, ==, 1080);
	g_assert_cmpuint(layer->bitrate, ==, 2500000);
	g_assert_cmpuint(layer->ssrc, ==, 0);
	layer = g_ptr_array_index(back->add_track.layers, 1);
	g_assert_cmpuint(layer->quality, ==, MATRIX_RTC_LK_QUALITY_LOW);
	g_assert_cmpuint(layer->ssrc, ==, 0xdeadbeef);

	/* 2. Pinned bytes (LiveKit's field numbers for source, layers,
	 * stream and VideoLayer). */
	g_clear_pointer(&request, matrix_rtc_lk_request_free);
	request = matrix_rtc_lk_request_new(MATRIX_RTC_LK_REQ_ADD_TRACK);
	request->add_track.cid = g_strdup("c");
	request->add_track.source = MATRIX_RTC_LK_SOURCE_SCREEN_SHARE;
	request->add_track.stream = g_strdup("s");
	request->add_track.layers = g_ptr_array_new_with_free_func(matrix_rtc_lk_layer_free);
	g_ptr_array_add(request->add_track.layers, matrix_rtc_lk_layer_new(MATRIX_RTC_LK_QUALITY_HIGH, 1920, 1080, 0));
	bytes = matrix_rtc_lk_request_encode(request);
	g_assert_cmpmem(g_bytes_get_data(bytes, NULL), g_bytes_get_size(bytes), wire, sizeof wire);

	/* 3. TrackInfo (TrackPublishedResponse): source, simulcast, layers,
	 * stream; and a deep copy of a participant holding it. */
	published = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_TRACK_PUBLISHED);
	published->cid = g_strdup("cid-screen");
	published->track = make_track("TR_screen", MATRIX_RTC_LK_TRACK_VIDEO);
	published->track->source = MATRIX_RTC_LK_SOURCE_SCREEN_SHARE;
	published->track->simulcast = TRUE;
	published->track->stream = g_strdup("screen");
	published->track->layers = g_ptr_array_new_with_free_func(matrix_rtc_lk_layer_free);
	g_ptr_array_add(published->track->layers, matrix_rtc_lk_layer_new(MATRIX_RTC_LK_QUALITY_HIGH, 1920, 1080, 1));
	g_ptr_array_add(published->track->layers, matrix_rtc_lk_layer_new(MATRIX_RTC_LK_QUALITY_MEDIUM, 960, 540, 2));
	rback = response_round_trip(published);
	t = rback->track;
	g_assert_nonnull(t);
	g_assert_cmpstr(rback->cid, ==, "cid-screen");
	g_assert_cmpuint(t->source, ==, MATRIX_RTC_LK_SOURCE_SCREEN_SHARE);
	g_assert_true(t->simulcast);
	g_assert_cmpstr(t->stream, ==, "screen");
	g_assert_cmpuint(t->layers->len, ==, 2);
	g_assert_cmpuint(((MatrixRtcLkLayer *)g_ptr_array_index(t->layers, 1))->width, ==, 960);
	{
		MatrixRtcLkTrack *copy;

		copy = matrix_rtc_lk_track_copy(t);
		g_assert_true(copy->layers != t->layers);
		g_assert_cmpuint(copy->layers->len, ==, 2);
		g_assert_cmpstr(copy->stream, ==, "screen");
		g_assert_cmpuint(((MatrixRtcLkLayer *)g_ptr_array_index(copy->layers, 0))->bitrate, ==, 1);
		matrix_rtc_lk_track_free(copy);
	}

	/* 4. Malformed: too many layers, a layer with a wrong wire type, a
	 * layer running past the end, a layer field with a string, a stream
	 * over its bound. */
	{
		guint8 inner[0x7f];
		gsize n;

		n = 0;
		inner[n++] = 0x0a;
		inner[n++] = 0x01;
		inner[n++] = 'c';
		for (i = 0; i < MATRIX_RTC_LK_MAX_LAYERS + 1; i++)
		{
			inner[n++] = 0x4a;   /* layers (9) */
			inner[n++] = 0x02;
			inner[n++] = 0x08;   /* quality (1) = 1 */
			inner[n++] = 0x01;
		}
		frame = add_track_frame(inner, n);
		expect_bad_request(frame->data, frame->len);
		g_byte_array_unref(frame);
		/* exactly the limit is fine */
		frame = add_track_frame(inner, n - 4);
		{
			g_autoptr(MatrixRtcLkRequest) ok = NULL;

			ok = matrix_rtc_lk_request_decode(frame->data, frame->len, NULL);
			g_assert_nonnull(ok);
			g_assert_cmpuint(ok->add_track.layers->len, ==, MATRIX_RTC_LK_MAX_LAYERS);
		}
		g_byte_array_unref(frame);
	}
	{
		static const guint8 layer_varint[] = { 0x0a, 0x01, 'c', 0x48, 0x01 };
		static const guint8 layer_past_end[] = { 0x0a, 0x01, 'c', 0x4a, 0x09, 0x08, 0x01 };
		static const guint8 layer_string[] = { 0x0a, 0x01, 'c', 0x4a, 0x03, 0x12, 0x01, 'x' };
		static const guint8 layer_group[] = { 0x0a, 0x01, 'c', 0x4a, 0x01, 0x0b };
		guint8 long_stream[3 + 3 + 300];

		frame = add_track_frame(layer_varint, sizeof layer_varint);
		expect_bad_request(frame->data, frame->len);
		g_byte_array_unref(frame);
		frame = add_track_frame(layer_past_end, sizeof layer_past_end);
		expect_bad_request(frame->data, frame->len);
		g_byte_array_unref(frame);
		frame = add_track_frame(layer_string, sizeof layer_string);
		expect_bad_request(frame->data, frame->len);
		g_byte_array_unref(frame);
		frame = add_track_frame(layer_group, sizeof layer_group);
		expect_bad_request(frame->data, frame->len);
		g_byte_array_unref(frame);
		/* a 300-byte stream name (bound 256), as a two-byte length frame */
		long_stream[0] = 0x0a;
		long_stream[1] = 0x01;
		long_stream[2] = 'c';
		long_stream[3] = 0x7a;   /* stream (15) */
		long_stream[4] = 0xac;   /* 300 */
		long_stream[5] = 0x02;
		memset(long_stream + 6, 's', 300);
		frame = g_byte_array_new();
		{
			static const guint8 head[] = { 0x22, 0xb2, 0x02 };   /* add_track, len 306 */

			g_byte_array_append(frame, head, sizeof head);
		}
		g_byte_array_append(frame, long_stream, sizeof long_stream);
		expect_bad_request(frame->data, frame->len);
		g_byte_array_unref(frame);
	}
	/* a TrackInfo with too many layers in a TrackPublishedResponse */
	{
		GByteArray *track;
		GByteArray *pub;
		guint8 b;

		track = g_byte_array_new();
		for (i = 0; i < MATRIX_RTC_LK_MAX_LAYERS + 1; i++)
		{
			static const guint8 entry[] = { 0x52, 0x02, 0x08, 0x02 };   /* layers (10) */

			g_byte_array_append(track, entry, sizeof entry);
		}
		pub = g_byte_array_new();
		{
			static const guint8 cid[] = { 0x0a, 0x01, 'c' };   /* cid (1) */

			g_byte_array_append(pub, cid, sizeof cid);
		}
		b = 0x12;                    /* track (2) */
		g_byte_array_append(pub, &b, 1);
		b = (guint8)track->len;
		g_byte_array_append(pub, &b, 1);
		g_byte_array_append(pub, track->data, track->len);
		frame = g_byte_array_new();
		b = 0x32;                    /* track_published (6) */
		g_byte_array_append(frame, &b, 1);
		b = (guint8)pub->len;
		g_byte_array_append(frame, &b, 1);
		g_byte_array_append(frame, pub->data, pub->len);
		expect_bad_response(frame->data, frame->len);
		g_byte_array_unref(frame);
		g_byte_array_unref(pub);
		g_byte_array_unref(track);
	}
}

/* Random bytes, and random mutations of valid frames, never crash
 * (sanitizer builds check memory safety). */
static void
test_fuzz(void)
{
	g_autoptr(MatrixRtcLkResponse) seed = NULL;
	g_autoptr(GBytes) valid = NULL;
	const guint8 *valid_data;
	gsize valid_len;
	GRand *rand;
	guint i;

	seed = matrix_rtc_lk_response_new(MATRIX_RTC_LK_RESP_JOIN);
	seed->join = g_new0(MatrixRtcLkJoin, 1);
	seed->join->participant = make_participant("PA_me", "@alice:example.org:A");
	seed->join->others = g_ptr_array_new_with_free_func(matrix_rtc_lk_participant_free);
	g_ptr_array_add(seed->join->others, make_participant("PA_b", "@bob:example.org:B"));
	seed->join->ice_servers = g_ptr_array_new_with_free_func(matrix_rtc_lk_ice_server_free);
	valid = matrix_rtc_lk_response_encode(seed);
	valid_data = g_bytes_get_data(valid, &valid_len);
	/* GRand is fine here: test input, not a secret. */
	rand = g_rand_new_with_seed(4143);
	for (i = 0; i < 20000; i++)
	{
		guint8 buf[256];
		gsize len;
		gsize j;
		MatrixRtcLkResponse *r;
		MatrixRtcLkRequest *q;

		if (i % 2 == 0)
		{
			len = (gsize)g_rand_int_range(rand, 0, sizeof buf);
			for (j = 0; j < len; j++)
				buf[j] = (guint8)g_rand_int_range(rand, 0, 256);
		}
		else
		{
			len = MIN(valid_len, sizeof buf);
			memcpy(buf, valid_data, len);
			for (j = 0; j < 3; j++)
				buf[g_rand_int_range(rand, 0, (gint32)len)] = (guint8)g_rand_int_range(rand, 0, 256);
			len = (gsize)g_rand_int_range(rand, 1, (gint32)len + 1);
		}
		r = matrix_rtc_lk_response_decode(buf, len, NULL);
		matrix_rtc_lk_response_free(r);
		q = matrix_rtc_lk_request_decode(buf, len, NULL);
		matrix_rtc_lk_request_free(q);
	}
	g_rand_free(rand);
}

/* ── Data packets ────────────────────────────────────────────────────── */

static MatrixRtcLkUser *
make_user(
	const gchar *payload
){
	MatrixRtcLkUser *user;

	user = matrix_rtc_lk_user_new();
	user->payload = g_bytes_new(payload, strlen(payload));
	user->topic = g_strdup("t");
	user->identity = g_strdup("me");
	user->destinations = g_ptr_array_new_with_free_func(g_free);
	g_ptr_array_add(user->destinations, g_strdup("bob"));
	g_ptr_array_add(user->destinations, g_strdup("eve"));
	user->nonce = g_bytes_new("\x01\x02", 2);
	return user;
}

static void
assert_bytes(
	GBytes      *bytes,
	const gchar *expected,
	gsize        len
){
	const guint8 *data;
	gsize n;

	g_assert_nonnull(bytes);
	data = g_bytes_get_data(bytes, &n);
	g_assert_cmpmem(data, n, expected, len);
}

static void
test_data(void)
{
	/* DataPacket { kind LOSSY, user { payload "hi", topic "t",
	 * participant_identity "me", destination_identities "bob" "eve",
	 * nonce 0102 }, participant_identity "me", sequence 7,
	 * participant_sid "PA" } */
	static const guint8 clear[] = {
		0x08, 0x01,
		0x12, 0x19, 0x12, 2, 'h', 'i', 0x22, 1, 't', 0x2a, 2, 'm', 'e', 0x32, 3, 'b', 'o', 'b', 0x32, 3, 'e', 'v', 'e',
		0x5a, 2, 1, 2,
		0x22, 2, 'm', 'e',
		0x80, 0x01, 7,
		0x8a, 0x01, 2, 'P', 'A'
	};
	/* DataPacket { destination_identities "bob", encrypted_packet { GCM,
	 * iv "iv", key_index 3, value "v" } } */
	static const guint8 encrypted[] = {
		0x2a, 3, 'b', 'o', 'b',
		0x92, 0x01, 11, 0x08, 1, 0x12, 2, 'i', 'v', 0x18, 3, 0x22, 1, 'v'
	};
	g_autoptr(MatrixRtcLkData) out = NULL;
	g_autoptr(MatrixRtcLkData) in = NULL;
	g_autoptr(MatrixRtcLkUser) user = NULL;
	g_autoptr(GBytes) bytes = NULL;
	g_autoptr(GError) error = NULL;

	out = matrix_rtc_lk_data_new();
	out->kind = MATRIX_RTC_LK_DATA_LOSSY;
	out->identity = g_strdup("me");
	out->sid = g_strdup("PA");
	out->sequence = 7;
	out->user = make_user("hi");
	bytes = matrix_rtc_lk_data_encode(out);
	assert_bytes(bytes, (const gchar *)clear, sizeof clear);
	in = matrix_rtc_lk_data_decode(clear, sizeof clear, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(in->kind, ==, MATRIX_RTC_LK_DATA_LOSSY);
	g_assert_cmpuint(in->sequence, ==, 7);
	g_assert_cmpstr(in->identity, ==, "me");
	g_assert_cmpstr(in->sid, ==, "PA");
	g_assert_null(in->value);
	assert_bytes(in->user->payload, "hi", 2);
	assert_bytes(in->user->nonce, "\x01\x02", 2);
	g_assert_cmpstr(in->user->topic, ==, "t");
	g_assert_cmpstr(in->user->identity, ==, "me");
	g_assert_cmpuint(in->user->destinations->len, ==, 2);
	g_assert_cmpstr(g_ptr_array_index(in->user->destinations, 1), ==, "eve");
	g_clear_pointer(&bytes, g_bytes_unref);
	g_clear_pointer(&in, matrix_rtc_lk_data_free);
	g_clear_pointer(&out, matrix_rtc_lk_data_free);

	out = matrix_rtc_lk_data_new();
	out->destinations = g_ptr_array_new_with_free_func(g_free);
	g_ptr_array_add(out->destinations, g_strdup("bob"));
	out->encryption = MATRIX_RTC_LK_ENCRYPTION_GCM;
	out->iv = g_bytes_new("iv", 2);
	out->key_index = 3;
	out->value = g_bytes_new("v", 1);
	bytes = matrix_rtc_lk_data_encode(out);
	assert_bytes(bytes, (const gchar *)encrypted, sizeof encrypted);
	in = matrix_rtc_lk_data_decode(encrypted, sizeof encrypted, &error);
	g_assert_no_error(error);
	g_assert_null(in->user);
	g_assert_cmpuint(in->encryption, ==, MATRIX_RTC_LK_ENCRYPTION_GCM);
	g_assert_cmpuint(in->key_index, ==, 3);
	assert_bytes(in->iv, "iv", 2);
	assert_bytes(in->value, "v", 1);
	g_clear_pointer(&bytes, g_bytes_unref);

	/* what is encrypted: EncryptedPacketPayload { user = 1 } */
	user = make_user("");
	bytes = matrix_rtc_lk_payload_encode(user);
	g_clear_pointer(&user, matrix_rtc_lk_user_free);
	user = matrix_rtc_lk_payload_decode(g_bytes_get_data(bytes, NULL), g_bytes_get_size(bytes), &error);
	g_assert_no_error(error);
	g_assert_cmpuint(g_bytes_get_size(user->payload), ==, 0);
	g_assert_cmpstr(user->topic, ==, "t");
	/* a payload of another kind is nobody's error */
	g_assert_null(matrix_rtc_lk_payload_decode((const guint8 *)"\x1a\x00", 2, &error));
	g_assert_no_error(error);
}

static void
expect_bad_data(
	const gchar *data,
	gsize        len
){
	g_autoptr(GError) error = NULL;

	g_assert_null(matrix_rtc_lk_data_decode((const guint8 *)data, len, &error));
	g_assert_nonnull(error);
	g_assert_true(error->domain == MATRIX_ERROR);
}

static void
test_data_malformed(void)
{
	g_autoptr(MatrixRtcLkData) out = NULL;
	g_autoptr(GBytes) bytes = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *huge = NULL;
	guint i;

	expect_bad_data("\x12\x7f", 2);                      /* user: past the end */
	expect_bad_data("\x12\x02\x10\x01", 4);              /* payload as a varint */
	expect_bad_data("\x12\x03\x22\x01\xff", 5);          /* topic is not UTF-8 */
	expect_bad_data("\x12\x03\x32\x01\x00", 5);          /* a NUL in a destination */
	expect_bad_data("\x0a\x00", 2);                      /* kind as bytes */
	expect_bad_data("\x92\x01\x02\x08\x01", 5);          /* encrypted, but no iv and no value */
	expect_bad_data("\x92\x01\x03\x22\x01v", 6);         /* encrypted without an iv */
	huge = g_malloc0(MATRIX_RTC_LK_MAX_DATA + 1);
	g_assert_null(matrix_rtc_lk_data_decode((const guint8 *)huge, MATRIX_RTC_LK_MAX_DATA + 1, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);

	/* a topic, a nonce and a destination list too long */
	out = matrix_rtc_lk_data_new();
	out->user = matrix_rtc_lk_user_new();
	out->user->topic = g_strnfill(MATRIX_RTC_LK_MAX_TOPIC + 1, 'x');
	bytes = matrix_rtc_lk_data_encode(out);
	expect_bad_data(g_bytes_get_data(bytes, NULL), g_bytes_get_size(bytes));
	g_clear_pointer(&bytes, g_bytes_unref);
	g_clear_pointer(&out->user->topic, g_free);
	out->user->nonce = g_bytes_new(huge, MATRIX_RTC_LK_MAX_NONCE + 1);
	bytes = matrix_rtc_lk_data_encode(out);
	expect_bad_data(g_bytes_get_data(bytes, NULL), g_bytes_get_size(bytes));
	g_clear_pointer(&bytes, g_bytes_unref);
	g_clear_pointer(&out->user->nonce, g_bytes_unref);
	out->destinations = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i <= MATRIX_RTC_LK_MAX_PARTICIPANTS; i++)
		g_ptr_array_add(out->destinations, g_strdup("x"));
	bytes = matrix_rtc_lk_data_encode(out);
	expect_bad_data(g_bytes_get_data(bytes, NULL), g_bytes_get_size(bytes));
}

static void
test_quality(void)
{
	/* SignalResponse { connection_quality (12) { updates { "PA", LOST,
	 * NaN }, updates { "PB", EXCELLENT, 4.5 } } } */
	static const guint8 wire[] = {
		0x62, 24, 0x0a, 11, 0x0a, 2, 'P', 'A', 0x10, 3, 0x1d, 0, 0, 0xc0, 0x7f,
		0x0a, 9, 0x0a, 2, 'P', 'B', 0x1d, 0, 0, 0x90, 0x40
	};
	g_autoptr(MatrixRtcLkResponse) response = NULL;
	g_autoptr(MatrixRtcLkResponse) again = NULL;
	g_autoptr(GError) error = NULL;
	const MatrixRtcLkQuality *q;

	response = matrix_rtc_lk_response_decode(wire, sizeof wire, &error);
	g_assert_no_error(error);
	g_assert_cmpint(response->kind, ==, MATRIX_RTC_LK_RESP_QUALITY);
	again = response_round_trip(response);
	g_assert_cmpuint(again->qualities->len, ==, 2);
	q = g_ptr_array_index(again->qualities, 0);
	g_assert_cmpstr(q->sid, ==, "PA");
	g_assert_cmpuint(q->quality, ==, 3);
	g_assert_cmpfloat(q->score, ==, 0.0f);
	q = g_ptr_array_index(again->qualities, 1);
	g_assert_cmpfloat(q->score, ==, 4.5f);
}

/* As test_fuzz(), for data packets: these come from the SFU at 60 a second
 * and more, and are decoded on a streaming thread. */
static void
test_data_fuzz(void)
{
	g_autoptr(MatrixRtcLkData) seed = NULL;
	g_autoptr(GBytes) valid = NULL;
	const guint8 *valid_data;
	gsize valid_len;
	GRand *rand;
	guint i;

	seed = matrix_rtc_lk_data_new();
	seed->identity = g_strdup("me");
	seed->user = make_user("payload");
	seed->iv = g_bytes_new("123456789012", 12);
	seed->value = g_bytes_new("abcdefghijklmnopqrstuvwxyz", 26);
	valid = matrix_rtc_lk_data_encode(seed);
	valid_data = g_bytes_get_data(valid, &valid_len);
	rand = g_rand_new_with_seed(1071);
	for (i = 0; i < 20000; i++)
	{
		guint8 buf[256];
		gsize len;
		gsize j;

		len = i % 2 == 0 ? (gsize)g_rand_int_range(rand, 0, sizeof buf) : valid_len;
		g_assert_cmpuint(len, <=, sizeof buf);
		if (i % 2 == 0)
			for (j = 0; j < len; j++)
				buf[j] = (guint8)g_rand_int_range(rand, 0, 256);
		else
		{
			memcpy(buf, valid_data, len);
			for (j = 0; j < 3; j++)
				buf[g_rand_int_range(rand, 0, (gint32)len)] = (guint8)g_rand_int_range(rand, 0, 256);
			len = (gsize)g_rand_int_range(rand, 1, (gint32)len + 1);
		}
		matrix_rtc_lk_data_free(matrix_rtc_lk_data_decode(buf, len, NULL));
		matrix_rtc_lk_user_free(matrix_rtc_lk_payload_decode(buf, len, NULL));
	}
	g_rand_free(rand);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/rtc/proto/requests", test_requests);
	g_test_add_func("/rtc/proto/wire-bytes", test_wire_bytes);
	g_test_add_func("/rtc/proto/responses", test_responses);
	g_test_add_func("/rtc/proto/unknown-fields", test_unknown_fields);
	g_test_add_func("/rtc/proto/malformed", test_malformed);
	g_test_add_func("/rtc/proto/fuzz", test_fuzz);
	g_test_add_func("/rtc/proto/screen-share", test_screen_share);
	g_test_add_func("/rtc/proto/data", test_data);
	g_test_add_func("/rtc/proto/data-malformed", test_data_malformed);
	g_test_add_func("/rtc/proto/data-fuzz", test_data_fuzz);
	g_test_add_func("/rtc/proto/quality", test_quality);
	return g_test_run();
}
