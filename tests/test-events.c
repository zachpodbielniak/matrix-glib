/* test-events.c - event parsing, hostile input, registry, redaction rules
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "events/matrix-event-private.h"

#include <string.h>

/* Parses @json as an event of room !r:example.org, asserting success. */
static MatrixEvent *
parse_ok(
	const gchar *json
){
	g_autoptr(GError) error = NULL;
	MatrixEvent *event;

	event = matrix_event_new_from_string(json, "!r:example.org", &error);
	g_assert_no_error(error);
	g_assert_nonnull(event);
	return event;
}

/* Asserts @json is rejected with @code, without crashing. */
static void
parse_bad(
	const gchar *json,
	gint         code
){
	g_autoptr(GError) error = NULL;
	MatrixEvent *event;

	event = matrix_event_new_from_string(json, "!r:example.org", &error);
	if (event != NULL)
		g_error("accepted hostile event: %s", json);
	g_assert_error(error, MATRIX_ERROR, code);
}

#define BASE(type, content) \
	"{\"type\":\"" type "\",\"event_id\":\"$e1\",\"sender\":\"@alice:example.org\"," \
	"\"origin_server_ts\":1700000000000,\"content\":" content "}"

/* ── Identifiers ─────────────────────────────────────────────────────── */

static void
test_ids(void)
{
	g_autofree gchar *server = NULL;
	g_autofree gchar *media = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *long_id = NULL;

	g_assert_true(matrix_id_is_valid_user_id("@alice:example.org"));
	g_assert_true(matrix_id_is_valid_user_id("@a:[::1]:8448"));
	g_assert_false(matrix_id_is_valid_user_id("alice:example.org"));
	g_assert_false(matrix_id_is_valid_user_id("@:example.org"));
	g_assert_false(matrix_id_is_valid_user_id("@a b:example.org"));
	g_assert_false(matrix_id_is_valid_user_id("@a:exa mple.org"));
	g_assert_false(matrix_id_is_valid_user_id(NULL));
	g_assert_true(matrix_id_is_valid_room_id("!abc:example.org"));
	g_assert_true(matrix_id_is_valid_room_id("!Ab0_-hashonlyv12"));
	g_assert_false(matrix_id_is_valid_room_id("!"));
	g_assert_false(matrix_id_is_valid_room_id("#a:example.org"));
	g_assert_false(matrix_id_is_valid_room_id("!a\nb"));
	g_assert_true(matrix_id_is_valid_event_id("$abc"));
	g_assert_false(matrix_id_is_valid_event_id("$a b"));
	g_assert_false(matrix_id_is_valid_event_id("abc"));
	g_assert_true(matrix_id_is_valid_room_alias("#room:example.org"));
	g_assert_false(matrix_id_is_valid_room_alias("#room"));
	g_assert_false(matrix_id_is_valid_room_alias("#:example.org"));

	long_id = g_strnfill(300, 'a');
	long_id[0] = '$';
	g_assert_false(matrix_id_is_valid_event_id(long_id));

	g_assert_true(matrix_mxc_uri_parse("mxc://example.org/AbC_-1", &server, &media, &error));
	g_assert_no_error(error);
	g_assert_cmpstr(server, ==, "example.org");
	g_assert_cmpstr(media, ==, "AbC_-1");
	g_assert_false(matrix_mxc_uri_is_valid("mxc://example.org/../etc"));
	g_assert_false(matrix_mxc_uri_is_valid("https://example.org/a"));
	g_assert_false(matrix_mxc_uri_is_valid("mxc:///abc"));

	{
		g_autofree gchar *s = NULL;

		s = matrix_id_get_server_name("@bob:matrix.org");
		g_assert_cmpstr(s, ==, "matrix.org");
		g_clear_pointer(&s, g_free);
		s = matrix_id_get_server_name("!opaque");
		g_assert_null(s);
	}
}

/* ── Kinds ───────────────────────────────────────────────────────────── */

static void
test_message(void)
{
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixMediaInfo) info = NULL;
	g_auto(GStrv) mentions = NULL;
	MatrixMessageEvent *message;

	event = parse_ok(BASE("m.room.message",
		"{\"msgtype\":\"m.text\",\"body\":\"hello\",\"format\":\"org.matrix.custom.html\","
		"\"formatted_body\":\"<b>hello</b>\",\"m.mentions\":{\"user_ids\":[\"@bob:example.org\",5,\"bad\"],"
		"\"room\":true},\"m.relates_to\":{\"m.in_reply_to\":{\"event_id\":\"$parent\"}}}"));
	g_assert_true(MATRIX_IS_MESSAGE_EVENT(event));
	message = MATRIX_MESSAGE_EVENT(event);
	g_assert_cmpint(matrix_message_event_get_msg_type(message), ==, MATRIX_MSG_TYPE_TEXT);
	g_assert_cmpstr(matrix_message_event_get_body(message), ==, "hello");
	g_assert_cmpstr(matrix_message_event_get_formatted_body(message), ==, "<b>hello</b>");
	g_assert_cmpstr(matrix_message_event_get_in_reply_to(message), ==, "$parent");
	g_assert_null(matrix_message_event_get_thread_root(message));
	mentions = matrix_message_event_get_mentioned_user_ids(message);
	g_assert_cmpuint(g_strv_length(mentions), ==, 1);
	g_assert_cmpstr(mentions[0], ==, "@bob:example.org");
	g_assert_true(matrix_message_event_mentions_room(message));
	g_assert_cmpstr(matrix_event_get_room_id(event), ==, "!r:example.org");
	g_assert_cmpint(matrix_event_get_origin_server_ts(event), ==, 1700000000000);
	g_assert_cmpint(matrix_relation_get_relation_type(matrix_event_get_relation(event)), ==,
	                MATRIX_RELATION_TYPE_REPLY);
	g_clear_object(&event);

	/* Thread with a fallback reply: the fallback is not a real reply. */
	event = parse_ok(BASE("m.room.message",
		"{\"msgtype\":\"m.text\",\"body\":\"t\",\"m.relates_to\":{\"rel_type\":\"m.thread\","
		"\"event_id\":\"$root\",\"is_falling_back\":true,\"m.in_reply_to\":{\"event_id\":\"$root\"}}}"));
	g_assert_cmpstr(matrix_message_event_get_thread_root(MATRIX_MESSAGE_EVENT(event)), ==, "$root");
	g_assert_null(matrix_message_event_get_in_reply_to(MATRIX_MESSAGE_EVENT(event)));
	g_clear_object(&event);

	/* Image with thumbnail and blurhash. */
	event = parse_ok(BASE("m.room.message",
		"{\"msgtype\":\"m.image\",\"body\":\"cat.png\",\"url\":\"mxc://example.org/cat\","
		"\"info\":{\"mimetype\":\"image/png\",\"size\":1234,\"w\":640,\"h\":480,"
		"\"xyz.amorgan.blurhash\":\"LKO2?U%2Tw=w]~RBVZRi};RPxuwH\",\"thumbnail_url\":\"mxc://example.org/thumb\","
		"\"thumbnail_info\":{\"w\":64,\"h\":48,\"mimetype\":\"image/jpeg\"}}}"));
	info = matrix_message_event_get_media_info(MATRIX_MESSAGE_EVENT(event));
	g_assert_nonnull(info);
	g_assert_cmpint(matrix_message_event_get_msg_type(MATRIX_MESSAGE_EVENT(event)), ==, MATRIX_MSG_TYPE_IMAGE);
	g_assert_cmpstr(matrix_media_info_get_url(info), ==, "mxc://example.org/cat");
	g_assert_cmpstr(matrix_media_info_get_mimetype(info), ==, "image/png");
	g_assert_cmpint(matrix_media_info_get_size(info), ==, 1234);
	g_assert_cmpint(matrix_media_info_get_width(info), ==, 640);
	g_assert_cmpint(matrix_media_info_get_height(info), ==, 480);
	g_assert_cmpstr(matrix_media_info_get_blurhash(info), ==, "LKO2?U%2Tw=w]~RBVZRi};RPxuwH");
	g_assert_nonnull(matrix_media_info_get_thumbnail(info));
	g_assert_cmpint(matrix_media_info_get_width(matrix_media_info_get_thumbnail(info)), ==, 64);
	g_assert_false(matrix_media_info_is_encrypted(info));
	g_clear_object(&event);
	g_clear_pointer(&info, matrix_media_info_unref);

	/* Hostile media fields: invalid url means no media info; wrong
	 * types in info are simply unknown. */
	event = parse_ok(BASE("m.room.message",
		"{\"msgtype\":\"m.image\",\"body\":\"x\",\"url\":\"https://evil.example/x\"}"));
	g_assert_null(matrix_message_event_get_media_info(MATRIX_MESSAGE_EVENT(event)));
	g_clear_object(&event);
	event = parse_ok(BASE("m.room.message",
		"{\"msgtype\":\"m.file\",\"body\":\"x\",\"url\":\"mxc://example.org/f\","
		"\"info\":{\"size\":\"big\",\"w\":-5,\"mimetype\":7}}"));
	info = matrix_message_event_get_media_info(MATRIX_MESSAGE_EVENT(event));
	g_assert_nonnull(info);
	g_assert_cmpint(matrix_media_info_get_size(info), ==, -1);
	g_assert_cmpint(matrix_media_info_get_width(info), ==, -1);
	g_assert_null(matrix_media_info_get_mimetype(info));
	g_clear_object(&event);

	/* Location and sticker. */
	event = parse_ok(BASE("m.room.message",
		"{\"msgtype\":\"m.location\",\"body\":\"here\",\"geo_uri\":\"geo:51.5,-0.1\"}"));
	g_assert_cmpint(matrix_message_event_get_msg_type(MATRIX_MESSAGE_EVENT(event)), ==, MATRIX_MSG_TYPE_LOCATION);
	g_assert_cmpstr(matrix_message_event_get_geo_uri(MATRIX_MESSAGE_EVENT(event)), ==, "geo:51.5,-0.1");
	g_clear_object(&event);
	event = parse_ok(BASE("m.sticker", "{\"body\":\"wave\",\"url\":\"mxc://example.org/st\",\"info\":{}}"));
	g_assert_true(MATRIX_IS_MESSAGE_EVENT(event));
	g_assert_true(matrix_message_event_is_sticker(MATRIX_MESSAGE_EVENT(event)));
	g_assert_cmpint(matrix_message_event_get_msg_type(MATRIX_MESSAGE_EVENT(event)), ==, MATRIX_MSG_TYPE_STICKER);
	g_clear_object(&event);

	/* Unknown msgtype is kept, flagged unknown. */
	event = parse_ok(BASE("m.room.message", "{\"msgtype\":\"com.example.custom\",\"body\":\"?\"}"));
	g_assert_cmpint(matrix_message_event_get_msg_type(MATRIX_MESSAGE_EVENT(event)), ==, MATRIX_MSG_TYPE_UNKNOWN);
	g_assert_cmpstr(matrix_message_event_get_msgtype_string(MATRIX_MESSAGE_EVENT(event)), ==, "com.example.custom");
}

static void
test_edit_shape(void)
{
	g_autoptr(MatrixEvent) event = NULL;
	MatrixMessageEvent *message;

	event = parse_ok(BASE("m.room.message",
		"{\"msgtype\":\"m.text\",\"body\":\"* fixed\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"fixed\"},"
		"\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$orig\"}}"));
	message = MATRIX_MESSAGE_EVENT(event);
	g_assert_cmpstr(matrix_message_event_get_replaces(message), ==, "$orig");
	g_assert_cmpstr(json_object_get_string_member(matrix_message_event_get_new_content(message), "body"),
	                ==, "fixed");
}

static void
test_other_kinds(void)
{
	g_autoptr(MatrixEvent) event = NULL;
	g_auto(GStrv) answers = NULL;
	g_auto(GStrv) selections = NULL;

	/* Reaction. */
	event = parse_ok(BASE("m.reaction",
		"{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$t\",\"key\":\"👍\"}}"));
	g_assert_true(MATRIX_IS_REACTION_EVENT(event));
	g_assert_cmpstr(matrix_reaction_event_get_key(MATRIX_REACTION_EVENT(event)), ==, "👍");
	g_assert_cmpstr(matrix_reaction_event_get_target(MATRIX_REACTION_EVENT(event)), ==, "$t");
	g_clear_object(&event);

	/* Redaction, v11 (content) and older (top level). */
	event = parse_ok(BASE("m.room.redaction", "{\"redacts\":\"$x\",\"reason\":\"spam\"}"));
	g_assert_cmpstr(matrix_redaction_event_get_redacts(MATRIX_REDACTION_EVENT(event)), ==, "$x");
	g_assert_cmpstr(matrix_redaction_event_get_reason(MATRIX_REDACTION_EVENT(event)), ==, "spam");
	g_clear_object(&event);
	event = parse_ok("{\"type\":\"m.room.redaction\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\","
	                 "\"origin_server_ts\":1,\"redacts\":\"$old\",\"content\":{}}");
	g_assert_cmpstr(matrix_redaction_event_get_redacts(MATRIX_REDACTION_EVENT(event)), ==, "$old");
	g_clear_object(&event);

	/* Encrypted, with a slot for the decrypted event. */
	event = parse_ok(BASE("m.room.encrypted",
		"{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"sender_key\":\"sk\",\"session_id\":\"sid\","
		"\"ciphertext\":\"AwgA\",\"device_id\":\"DEV\"}"));
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(event));
	g_assert_cmpstr(matrix_encrypted_event_get_algorithm(MATRIX_ENCRYPTED_EVENT(event)), ==, "m.megolm.v1.aes-sha2");
	g_assert_cmpstr(matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(event)), ==, "sid");
	g_assert_cmpstr(matrix_encrypted_event_get_ciphertext(MATRIX_ENCRYPTED_EVENT(event)), ==, "AwgA");
	g_assert_null(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)));
	{
		g_autoptr(MatrixEvent) plain = NULL;

		plain = parse_ok(BASE("m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"secret\"}"));
		matrix_encrypted_event_set_decrypted(MATRIX_ENCRYPTED_EVENT(event), plain);
		g_assert_true(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)) == plain);
	}
	g_clear_object(&event);

	/* State events: generic and call member (both identifiers). */
	event = parse_ok("{\"type\":\"m.room.topic\",\"state_key\":\"\",\"event_id\":\"$s\",\"sender\":\"@a:example.org\","
	                 "\"origin_server_ts\":1,\"content\":{\"topic\":\"t\"},\"unsigned\":{\"prev_content\":{\"topic\":\"old\"}}}");
	g_assert_true(MATRIX_IS_STATE_EVENT(event));
	g_assert_true(matrix_event_is_state(event));
	g_assert_cmpstr(json_object_get_string_member(
		matrix_state_event_get_prev_content(MATRIX_STATE_EVENT(event)), "topic"), ==, "old");
	g_clear_object(&event);
	event = parse_ok("{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@a:example.org_DEV\","
	                 "\"event_id\":\"$c\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,"
	                 "\"content\":{\"application\":\"m.call\",\"call_id\":\"\",\"scope\":\"m.room\","
	                 "\"device_id\":\"DEV\",\"expires\":14400000,\"focus_active\":{\"type\":\"livekit\"}}}");
	g_assert_true(MATRIX_IS_CALL_MEMBER_EVENT(event));
	g_assert_true(matrix_call_member_event_is_active(MATRIX_CALL_MEMBER_EVENT(event)));
	g_assert_cmpstr(matrix_call_member_event_get_application(MATRIX_CALL_MEMBER_EVENT(event)), ==, "m.call");
	g_assert_cmpstr(matrix_call_member_event_get_device_id(MATRIX_CALL_MEMBER_EVENT(event)), ==, "DEV");
	g_assert_cmpint(matrix_call_member_event_get_expires(MATRIX_CALL_MEMBER_EVENT(event)), ==, 14400000);
	g_assert_nonnull(matrix_call_member_event_get_focus_active(MATRIX_CALL_MEMBER_EVENT(event)));
	g_clear_object(&event);
	event = parse_ok("{\"type\":\"m.call.member\",\"state_key\":\"_@a:example.org_DEV\",\"event_id\":\"$c2\","
	                 "\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{}}");
	g_assert_false(matrix_call_member_event_is_active(MATRIX_CALL_MEMBER_EVENT(event)));
	g_clear_object(&event);

	/* Polls: unstable and stable. */
	event = parse_ok(BASE("org.matrix.msc3381.poll.start",
		"{\"org.matrix.msc3381.poll.start\":{\"question\":{\"org.matrix.msc1767.text\":\"Lunch?\"},"
		"\"kind\":\"org.matrix.msc3381.poll.disclosed\",\"max_selections\":9,\"answers\":["
		"{\"id\":\"a\",\"org.matrix.msc1767.text\":\"Steak\"},{\"id\":\"b\",\"org.matrix.msc1767.text\":\"Bacon\"}]}}"));
	g_assert_true(MATRIX_IS_POLL_START_EVENT(event));
	g_assert_true(matrix_poll_start_event_is_unstable(MATRIX_POLL_START_EVENT(event)));
	g_assert_cmpstr(matrix_poll_start_event_get_question(MATRIX_POLL_START_EVENT(event)), ==, "Lunch?");
	g_assert_cmpint(matrix_poll_start_event_get_kind(MATRIX_POLL_START_EVENT(event)), ==, MATRIX_POLL_KIND_DISCLOSED);
	g_assert_cmpuint(matrix_poll_start_event_get_max_selections(MATRIX_POLL_START_EVENT(event)), ==, 2);
	answers = matrix_poll_start_event_get_answer_ids(MATRIX_POLL_START_EVENT(event));
	g_assert_cmpuint(g_strv_length(answers), ==, 2);
	g_assert_cmpstr(matrix_poll_start_event_get_answer_text(MATRIX_POLL_START_EVENT(event), "b"), ==, "Bacon");
	g_clear_object(&event);
	g_clear_pointer(&answers, g_strfreev);
	event = parse_ok(BASE("m.poll.start",
		"{\"m.poll\":{\"question\":{\"m.text\":[{\"body\":\"Q\"}]},\"kind\":\"m.undisclosed\","
		"\"answers\":[{\"m.id\":\"x\",\"m.text\":[{\"body\":\"X\"}]}]}}"));
	g_assert_false(matrix_poll_start_event_is_unstable(MATRIX_POLL_START_EVENT(event)));
	g_assert_cmpint(matrix_poll_start_event_get_kind(MATRIX_POLL_START_EVENT(event)), ==, MATRIX_POLL_KIND_UNDISCLOSED);
	g_assert_cmpstr(matrix_poll_start_event_get_answer_text(MATRIX_POLL_START_EVENT(event), "x"), ==, "X");
	g_clear_object(&event);
	event = parse_ok(BASE("m.poll.response",
		"{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$poll\"},\"m.selections\":[\"x\",\"\",3]}"));
	g_assert_cmpstr(matrix_poll_response_event_get_poll_start_id(MATRIX_POLL_RESPONSE_EVENT(event)), ==, "$poll");
	selections = matrix_poll_response_event_get_selections(MATRIX_POLL_RESPONSE_EVENT(event));
	g_assert_cmpuint(g_strv_length(selections), ==, 1);
	g_clear_object(&event);
	event = parse_ok(BASE("org.matrix.msc3381.poll.end",
		"{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$poll\"},"
		"\"org.matrix.msc3381.poll.end\":{},\"org.matrix.msc1767.text\":\"Ended\"}"));
	g_assert_cmpstr(matrix_poll_end_event_get_text(MATRIX_POLL_END_EVENT(event)), ==, "Ended");

	/* Unknown non-state type: base class. */
	g_clear_object(&event);
	event = parse_ok(BASE("com.example.thing", "{}"));
	g_assert_true(G_OBJECT_TYPE(event) == MATRIX_TYPE_EVENT);
}

/* ── Hostile input ───────────────────────────────────────────────────── */

static void
test_hostile(void)
{
	g_autofree gchar *giant_body = NULL;
	g_autofree gchar *giant_event = NULL;
	g_autofree gchar *giant_type = NULL;
	g_autofree gchar *long_type_event = NULL;
	guint i;
	static const gchar * const malformed[] = {
		/* not JSON / not an object */
		"", "nope", "[]", "42", "{\"type\":",
		/* missing or mistyped base fields */
		"{\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{}}",
		"{\"type\":5,\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{}}",
		"{\"type\":\"\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{}}",
		"{\"type\":\"m.x\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":\"e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":[\"$e\"],\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"alice\",\"origin_server_ts\":1,\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":null,\"origin_server_ts\":1,\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":\"1\",\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":-1,\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1.5,\"content\":{}}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":[]}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{},\"state_key\":7}",
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{},\"room_id\":\"nope\"}",
		/* room_id of another room */
		"{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{},\"room_id\":\"!other:example.org\"}",
		/* kind-specific requirements */
		BASE("m.room.message", "{\"msgtype\":\"m.text\"}"),
		BASE("m.room.message", "{\"msgtype\":\"m.text\",\"body\":5}"),
		BASE("m.room.message", "{\"body\":\"no msgtype\"}"),
		BASE("m.reaction", "{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$t\"}}"),
		BASE("m.reaction", "{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"bad\",\"key\":\"x\"}}"),
		BASE("m.reaction", "{}"),
		BASE("m.room.redaction", "{\"redacts\":\"not-an-id\"}"),
		BASE("m.room.encrypted", "{\"ciphertext\":\"x\"}"),
		BASE("m.poll.start", "{\"m.poll\":{\"question\":{\"m.text\":[{\"body\":\"Q\"}]},\"answers\":[]}}"),
		BASE("org.matrix.msc3381.poll.start", "{\"org.matrix.msc3381.poll.start\":{\"question\":{\"org.matrix.msc1767.text\":\"Q\"},"
		     "\"answers\":[{\"id\":\"a\",\"org.matrix.msc1767.text\":\"A\"},{\"id\":\"a\",\"org.matrix.msc1767.text\":\"B\"}]}}"),
		BASE("m.poll.response", "{\"m.selections\":[\"a\"]}"),
		NULL
	};

	for (i = 0; malformed[i] != NULL; i++)
	{
		g_autoptr(GError) error = NULL;
		MatrixEvent *event;

		event = matrix_event_new_from_string(malformed[i], "!r:example.org", &error);
		if (event != NULL)
			g_error("accepted malformed event #%u: %s", i, malformed[i]);
		g_assert_nonnull(error);
		g_assert_true(error->domain == MATRIX_ERROR);
	}

	/* Oversized: rejected before parsing / after serialisation. */
	giant_body = g_strnfill(MATRIX_EVENT_MAX_SIZE + 10, 'A');
	giant_event = g_strdup_printf(BASE("m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"%s\"}"), giant_body);
	parse_bad(giant_event, MATRIX_ERROR_TOO_LARGE);

	/* An over-long type is refused; a hostile unsigned is dropped. */
	giant_type = g_strnfill(300, 't');
	long_type_event = g_strdup_printf(BASE("%s", "{}"), giant_type);
	parse_bad(long_type_event, MATRIX_ERROR_PROTOCOL);
	{
		g_autoptr(MatrixEvent) event = NULL;

		event = parse_ok("{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,"
		                 "\"content\":{},\"unsigned\":\"garbage\"}");
		g_assert_null(matrix_event_get_unsigned(event));
		g_assert_false(matrix_event_is_redacted(event));
	}

	/* Hostile relation shapes: the relation is ignored, the event kept. */
	{
		g_autoptr(MatrixEvent) event = NULL;

		event = parse_ok(BASE("m.room.message",
			"{\"msgtype\":\"m.text\",\"body\":\"x\",\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":5}}"));
		g_assert_null(matrix_event_get_relation(event));
		g_assert_null(matrix_message_event_get_replaces(MATRIX_MESSAGE_EVENT(event)));
		g_clear_object(&event);
		event = parse_ok(BASE("m.room.message",
			"{\"msgtype\":\"m.text\",\"body\":\"x\",\"m.relates_to\":[1,2],\"m.mentions\":\"all\"}"));
		g_assert_null(matrix_event_get_relation(event));
		g_assert_false(matrix_message_event_mentions_room(MATRIX_MESSAGE_EVENT(event)));
	}
}

/* ── Registry ────────────────────────────────────────────────────────── */

#define TEST_TYPE_WIDGET_EVENT (test_widget_event_get_type())
G_DECLARE_FINAL_TYPE(TestWidgetEvent, test_widget_event, TEST, WIDGET_EVENT, MatrixEvent)

struct _TestWidgetEvent
{
	MatrixEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(TestWidgetEvent, test_widget_event, MATRIX_TYPE_EVENT)

static gboolean
test_widget_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	if (!json_object_has_member(content, "url"))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "widget needs a url");
		return FALSE;
	}
	return TRUE;
}

static void
test_widget_event_class_init(
	TestWidgetEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = test_widget_event_validate;
}

static void
test_widget_event_init(
	TestWidgetEvent *self
){
}

static void
test_registry(void)
{
	g_autoptr(MatrixEventRegistry) registry = NULL;
	g_autoptr(JsonNode) good = NULL;
	g_autoptr(JsonNode) bad = NULL;
	g_autoptr(JsonNode) state = NULL;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(GError) error = NULL;

	registry = matrix_event_registry_new();
	g_assert_true(matrix_event_registry_lookup(registry, "m.room.message", FALSE) == MATRIX_TYPE_MESSAGE_EVENT);
	g_assert_true(matrix_event_registry_lookup(registry, "com.example.widget", FALSE) == MATRIX_TYPE_EVENT);
	g_assert_true(matrix_event_registry_lookup(registry, "com.example.widget", TRUE) == MATRIX_TYPE_STATE_EVENT);
	/* A message type arriving with a state_key is state, never a message. */
	g_assert_true(matrix_event_registry_lookup(registry, "m.room.message", TRUE) == MATRIX_TYPE_STATE_EVENT);
	/* A state class without a state_key falls back to the base class. */
	g_assert_true(matrix_event_registry_lookup(registry, "m.call.member", FALSE) == MATRIX_TYPE_EVENT);

	matrix_event_registry_register(registry, "com.example.widget", TEST_TYPE_WIDGET_EVENT);
	good = json_from_string(BASE("com.example.widget", "{\"url\":\"https://w.example\"}"), NULL);
	event = matrix_event_registry_parse(registry, good, NULL, &error);
	g_assert_no_error(error);
	g_assert_true(G_OBJECT_TYPE(event) == TEST_TYPE_WIDGET_EVENT);
	g_clear_object(&event);

	/* The plugin's own validation applies. */
	bad = json_from_string(BASE("com.example.widget", "{}"), NULL);
	event = matrix_event_registry_parse(registry, bad, NULL, &error);
	g_assert_null(event);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	/* The default registry is unaffected by a private one. */
	event = matrix_event_new_from_json(good, NULL, &error);
	g_assert_no_error(error);
	g_assert_true(G_OBJECT_TYPE(event) == MATRIX_TYPE_EVENT);
	g_clear_object(&event);

	matrix_event_registry_unregister(registry, "com.example.widget");
	event = matrix_event_registry_parse(registry, bad, NULL, &error);
	g_assert_no_error(error);
	g_assert_true(G_OBJECT_TYPE(event) == MATRIX_TYPE_EVENT);
	g_clear_object(&event);

	state = json_from_string("{\"type\":\"com.example.widget\",\"state_key\":\"w\",\"event_id\":\"$s\","
	                         "\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{}}", NULL);
	event = matrix_event_registry_parse(registry, state, NULL, &error);
	g_assert_no_error(error);
	g_assert_true(MATRIX_IS_STATE_EVENT(event));
}

/* ── Redaction ───────────────────────────────────────────────────────── */

static void
test_redaction_rules(void)
{
	g_autoptr(JsonNode) member = NULL;
	g_autoptr(JsonNode) create = NULL;
	g_autoptr(JsonNode) power = NULL;
	g_autoptr(JsonNode) redaction = NULL;
	JsonObject *out;
	JsonObject *content;

	member = json_from_string("{\"type\":\"m.room.member\",\"state_key\":\"@a:example.org\",\"event_id\":\"$m\","
	                          "\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"origin\":\"example.org\","
	                          "\"content\":{\"membership\":\"join\",\"displayname\":\"Alice\","
	                          "\"join_authorised_via_users_server\":\"@x:example.org\"},"
	                          "\"unsigned\":{\"age\":5,\"transaction_id\":\"t1\"}}", NULL);
	out = matrix_event_strip_for_redaction(json_node_get_object(member), "8");
	content = json_object_get_object_member(out, "content");
	g_assert_true(json_object_has_member(content, "membership"));
	g_assert_false(json_object_has_member(content, "displayname"));
	g_assert_false(json_object_has_member(content, "join_authorised_via_users_server"));
	g_assert_true(json_object_has_member(out, "origin"));
	g_assert_false(json_object_has_member(json_object_get_object_member(out, "unsigned"), "age"));
	g_assert_true(json_object_has_member(json_object_get_object_member(out, "unsigned"), "transaction_id"));
	json_object_unref(out);
	out = matrix_event_strip_for_redaction(json_node_get_object(member), "11");
	content = json_object_get_object_member(out, "content");
	g_assert_true(json_object_has_member(content, "join_authorised_via_users_server"));
	g_assert_false(json_object_has_member(out, "origin"));
	json_object_unref(out);

	create = json_from_string("{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$c\","
	                          "\"sender\":\"@a:example.org\",\"origin_server_ts\":1,"
	                          "\"content\":{\"creator\":\"@a:example.org\",\"room_version\":\"11\",\"type\":\"m.space\"}}", NULL);
	out = matrix_event_strip_for_redaction(json_node_get_object(create), "10");
	content = json_object_get_object_member(out, "content");
	g_assert_true(json_object_has_member(content, "creator"));
	g_assert_false(json_object_has_member(content, "type"));
	json_object_unref(out);
	out = matrix_event_strip_for_redaction(json_node_get_object(create), "11");
	g_assert_true(json_object_has_member(json_object_get_object_member(out, "content"), "type"));
	json_object_unref(out);

	power = json_from_string("{\"type\":\"m.room.power_levels\",\"state_key\":\"\",\"event_id\":\"$p\","
	                         "\"sender\":\"@a:example.org\",\"origin_server_ts\":1,"
	                         "\"content\":{\"ban\":50,\"invite\":0,\"users\":{},\"notifications\":{\"room\":50}}}", NULL);
	out = matrix_event_strip_for_redaction(json_node_get_object(power), "10");
	content = json_object_get_object_member(out, "content");
	g_assert_true(json_object_has_member(content, "ban"));
	g_assert_false(json_object_has_member(content, "invite"));
	g_assert_false(json_object_has_member(content, "notifications"));
	json_object_unref(out);

	redaction = json_from_string(BASE("m.room.redaction", "{\"redacts\":\"$x\",\"reason\":\"r\"}"), NULL);
	out = matrix_event_strip_for_redaction(json_node_get_object(redaction), "11");
	content = json_object_get_object_member(out, "content");
	g_assert_true(json_object_has_member(content, "redacts"));
	g_assert_false(json_object_has_member(content, "reason"));
	json_object_unref(out);
	out = matrix_event_strip_for_redaction(json_node_get_object(redaction), "10");
	g_assert_false(json_object_has_member(json_object_get_object_member(out, "content"), "redacts"));
	json_object_unref(out);
}

static void
count_notify(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	(*(guint *)user_data)++;
}

static void
test_redact_in_place(void)
{
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixEvent) redaction = NULL;
	g_autofree gchar *json = NULL;
	guint notified;

	event = parse_ok(BASE("m.room.message",
		"{\"msgtype\":\"m.text\",\"body\":\"TOPSECRET\",\"m.relates_to\":{\"m.in_reply_to\":{\"event_id\":\"$p\"}}}"));
	redaction = parse_ok("{\"type\":\"m.room.redaction\",\"event_id\":\"$red\",\"sender\":\"@alice:example.org\","
	                     "\"origin_server_ts\":2,\"content\":{\"redacts\":\"$e1\"}}");
	notified = 0;
	g_signal_connect(event, "notify::redacted", G_CALLBACK(count_notify), &notified);
	g_assert_true(matrix_event_redact(event, redaction, "11"));
	g_assert_true(matrix_event_is_redacted(event));
	g_assert_null(matrix_message_event_get_body(MATRIX_MESSAGE_EVENT(event)));
	g_assert_null(matrix_event_get_relation(event));
	g_assert_cmpuint(json_object_get_size(matrix_event_get_content(event)), ==, 0);
	json = matrix_event_to_json_string(event);
	g_assert_null(strstr(json, "TOPSECRET"));
	g_assert_nonnull(strstr(json, "redacted_because"));
	g_assert_cmpuint(notified, ==, 1);
	g_assert_false(matrix_event_redact(event, redaction, "11"));

	/* A stored redacted event re-parses as redacted (no validation). */
	{
		g_autoptr(MatrixEvent) again = NULL;

		again = parse_ok(json);
		g_assert_true(matrix_event_is_redacted(again));
		g_assert_true(MATRIX_IS_MESSAGE_EVENT(again));
	}
}

/*
 * The size limit is the event's own: what the server adds in `unsigned`
 * does not count, is bounded apart, and is trimmed instead of losing the
 * event.  What is kept survives the store's string form.
 */
static void
test_unsigned_not_counted(void)
{
	static const struct { gsize body; gsize extra; gboolean kept; } cases[] = {
		{ 60000, 60000, TRUE },                                /* a thread root with a big reply */
		{ 60000, 2 * MATRIX_EVENT_MAX_CLIENT_SIZE, FALSE }     /* trimmed */
	};
	guint i;

	for (i = 0; i < G_N_ELEMENTS(cases); i++)
	{
		g_autofree gchar *body = g_strnfill(cases[i].body, 'b');
		g_autofree gchar *extra = g_strnfill(cases[i].extra, 'x');
		g_autofree gchar *json = NULL;
		g_autofree gchar *again_json = NULL;
		g_autoptr(JsonNode) node = NULL;
		g_autoptr(MatrixEvent) event = NULL;
		g_autoptr(MatrixEvent) again = NULL;
		g_autoptr(GError) error = NULL;
		JsonObject *added;

		json = g_strdup_printf("{\"type\":\"m.room.message\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\","
		                       "\"origin_server_ts\":1,\"content\":{\"msgtype\":\"m.text\",\"body\":\"%s\"},"
		                       "\"unsigned\":{\"transaction_id\":\"t1\",\"prev_content\":{\"x\":\"%s\"},"
		                       "\"m.relations\":{}}}", body, extra);
		node = json_from_string(json, NULL);
		event = matrix_event_new_from_json(node, "!r:example.org", &error);
		g_assert_no_error(error);
		g_assert_nonnull(event);
		added = matrix_event_get_unsigned(event);
		g_assert_nonnull(added);
		g_assert_cmpint(json_object_has_member(added, "prev_content"), ==, cases[i].kept);
		g_assert_cmpstr(json_object_get_string_member(added, "transaction_id"), ==, "t1");

		again_json = matrix_event_to_json_string(event);
		g_assert_cmpuint(strlen(again_json), <=, MATRIX_EVENT_MAX_CLIENT_SIZE);
		again = matrix_event_new_from_string(again_json, "!r:example.org", &error);
		g_assert_no_error(error);
		g_assert_nonnull(again);
	}

	/* a hostile rest of `unsigned` goes as a whole */
	{
		g_autofree gchar *extra = g_strnfill(MATRIX_EVENT_MAX_CLIENT_SIZE, 'x');
		g_autofree gchar *json = NULL;
		g_autoptr(JsonNode) node = NULL;
		g_autoptr(MatrixEvent) event = NULL;

		json = g_strdup_printf("{\"type\":\"m.x\",\"event_id\":\"$e\",\"sender\":\"@a:example.org\","
		                       "\"origin_server_ts\":1,\"content\":{},\"unsigned\":{\"junk\":\"%s\"}}", extra);
		node = json_from_string(json, NULL);
		event = matrix_event_new_from_json(node, NULL, NULL);
		g_assert_nonnull(event);
		g_assert_null(matrix_event_get_unsigned(event));
	}
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/events/ids", test_ids);
	g_test_add_func("/events/message", test_message);
	g_test_add_func("/events/edit-shape", test_edit_shape);
	g_test_add_func("/events/other-kinds", test_other_kinds);
	g_test_add_func("/events/hostile", test_hostile);
	g_test_add_func("/events/unsigned-not-counted", test_unsigned_not_counted);
	g_test_add_func("/events/registry", test_registry);
	g_test_add_func("/events/redaction-rules", test_redaction_rules);
	g_test_add_func("/events/redact-in-place", test_redact_in_place);
	return g_test_run();
}
