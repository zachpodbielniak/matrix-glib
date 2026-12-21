/* test-push-rules.c - push rule parsing, evaluation, editing, pushers, notifications, local unread counts
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"

#include <string.h>

#define ROOM "!r:example.org"
#define ME   "@alice:example.org"

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
} Fixture;

static void
setup(
	Fixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;

	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	f->client = matrix_client_new(http, NULL, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), ME, "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
}

static void
teardown(
	Fixture *f
){
	g_clear_object(&f->client);
	mock_homeserver_free(f->mock);
}

static void
feed(
	Fixture     *f,
	const gchar *json
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

static MatrixEvent *
event_new(
	const gchar *json
){
	g_autoptr(GError) error = NULL;
	MatrixEvent *event;

	event = matrix_event_new_from_string(json, ROOM, &error);
	g_assert_no_error(error);
	g_assert_nonnull(event);
	return event;
}

#define MEMBER(user, name, id) \
	"{\"type\":\"m.room.member\",\"state_key\":\"" user "\",\"event_id\":\"" id "\",\"sender\":\"" user "\"," \
	"\"origin_server_ts\":1,\"content\":{\"membership\":\"join\",\"displayname\":\"" name "\"}}"
#define MSG(id, sender, content) \
	"{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":5," \
	"\"room_id\":\"" ROOM "\",\"content\":" content "}"
#define POWER \
	"{\"type\":\"m.room.power_levels\",\"state_key\":\"\",\"event_id\":\"$pl\",\"sender\":\"" ME "\"," \
	"\"origin_server_ts\":1,\"content\":{\"users\":{\"" ME "\":100,\"@mod:example.org\":50}," \
	"\"notifications\":{\"room\":50}}}"

/* A room with alice ("Alice Liddell"), bob and (optionally) carol. */
static MatrixRoom *
make_room(
	Fixture *f,
	gboolean three
){
	g_autofree gchar *json = NULL;

	json = g_strdup_printf("{\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":[" POWER ","
	                       MEMBER(ME, "Alice Liddell", "$m1") "," MEMBER("@bob:example.org", "Bob", "$m2") "%s]},"
	                       "\"timeline\":{\"events\":[]}}}}}",
	                       three ? "," MEMBER("@carol:example.org", "Carol", "$m3") : "");
	feed(f, json);
	return matrix_client_get_room(f->client, ROOM);
}

/* Evaluates @json with the client's rules in @room. */
static MatrixPushResult *
eval(
	Fixture     *f,
	MatrixRoom  *room,
	const gchar *json
){
	g_autoptr(MatrixEvent) event = NULL;

	event = event_new(json);
	return matrix_push_rules_evaluate(matrix_client_get_push_rules(f->client), event, room, NULL);
}

#define ASSERT_PUSH(f, room, json, notify, highlight, rule) G_STMT_START { \
	g_autoptr(MatrixPushResult) _r = eval(f, room, json); \
	g_assert_cmpint(matrix_push_result_get_notify(_r), ==, notify); \
	g_assert_cmpint(matrix_push_result_get_highlight(_r), ==, highlight); \
	g_assert_cmpstr(matrix_push_result_get_rule_id(_r), ==, rule); \
} G_STMT_END

/* ── Server-default rules ────────────────────────────────────────────── */

static void
test_defaults(void)
{
	Fixture f;
	MatrixRoom *room;
	MatrixPushRules *rules;

	setup(&f);
	rules = matrix_client_get_push_rules(f.client);
	g_assert_true(matrix_push_rules_is_server_default(rules));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(rules)), >, 15);
	g_assert_nonnull(matrix_push_rules_lookup(rules, MATRIX_PUSH_RULE_KIND_OVERRIDE, ".m.rule.master"));
	g_assert_false(matrix_push_rule_is_enabled(matrix_push_rules_lookup(rules, MATRIX_PUSH_RULE_KIND_OVERRIDE,
	                                                                    ".m.rule.master")));

	/* 1:1 room (2 members): every message notifies with sound. */
	room = make_room(&f, FALSE);
	{
		g_autoptr(MatrixPushResult) r = eval(&f, room, MSG("$e1", "@bob:example.org",
		                                                   "{\"msgtype\":\"m.text\",\"body\":\"hi\"}"));
		g_assert_true(matrix_push_result_get_notify(r));
		g_assert_false(matrix_push_result_get_highlight(r));
		g_assert_cmpstr(matrix_push_result_get_sound(r), ==, "default");
		g_assert_cmpstr(matrix_push_result_get_rule_id(r), ==, ".m.rule.room_one_to_one");
		g_assert_cmpint(matrix_push_result_get_kind(r), ==, MATRIX_PUSH_RULE_KIND_UNDERRIDE);
	}

	/* Group room: plain message notifies silently; notices never. */
	room = make_room(&f, TRUE);
	ASSERT_PUSH(&f, room, MSG("$e2", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"hi\"}"), TRUE, FALSE,
	            ".m.rule.message");
	ASSERT_PUSH(&f, room, MSG("$e3", "@bob:example.org", "{\"msgtype\":\"m.notice\",\"body\":\"bot\"}"), FALSE, FALSE,
	            ".m.rule.suppress_notices");

	/* Intentional mention (escaped dot in the key), display name and
	 * user name (word boundaries, case-insensitive). */
	ASSERT_PUSH(&f, room, MSG("$e4", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"x\","
	            "\"m.mentions\":{\"user_ids\":[\"" ME "\"]}}"), TRUE, TRUE, ".m.rule.is_user_mention");
	ASSERT_PUSH(&f, room, MSG("$e5", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"hey alice liddell!\"}"),
	            TRUE, TRUE, ".m.rule.contains_display_name");
	ASSERT_PUSH(&f, room, MSG("$e6", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"ping ALICE.\"}"), TRUE,
	            TRUE, ".m.rule.contains_user_name");
	ASSERT_PUSH(&f, room, MSG("$e7", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"malice aforethought\"}"),
	            TRUE, FALSE, ".m.rule.message");

	/* @room: only with notification power (bob has 0, mod has 50). */
	ASSERT_PUSH(&f, room, MSG("$e8", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"@room look\"}"), TRUE,
	            FALSE, ".m.rule.message");
	ASSERT_PUSH(&f, room, MSG("$e9", "@mod:example.org", "{\"msgtype\":\"m.text\",\"body\":\"@room look\"}"), TRUE,
	            TRUE, ".m.rule.roomnotif");
	ASSERT_PUSH(&f, room, MSG("$e10", "@mod:example.org", "{\"msgtype\":\"m.text\",\"body\":\"x\","
	            "\"m.mentions\":{\"room\":true}}"), TRUE, TRUE, ".m.rule.is_room_mention");

	/* Edits and reactions are silent; invites for me notify. */
	ASSERT_PUSH(&f, room, MSG("$e11", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"* alice\","
	            "\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$e5\"}}"), FALSE, FALSE,
	            ".m.rule.suppress_edits");
	ASSERT_PUSH(&f, room, "{\"type\":\"m.reaction\",\"event_id\":\"$e12\",\"sender\":\"@bob:example.org\","
	            "\"origin_server_ts\":5,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\","
	            "\"event_id\":\"$e5\",\"key\":\"x\"}}}", FALSE, FALSE, ".m.rule.reaction");
	ASSERT_PUSH(&f, room, "{\"type\":\"m.room.member\",\"state_key\":\"" ME "\",\"event_id\":\"$e13\","
	            "\"sender\":\"@bob:example.org\",\"origin_server_ts\":5,\"content\":{\"membership\":\"invite\"}}",
	            TRUE, FALSE, ".m.rule.invite_for_me");
	ASSERT_PUSH(&f, room, "{\"type\":\"m.room.tombstone\",\"state_key\":\"\",\"event_id\":\"$e14\","
	            "\"sender\":\"@bob:example.org\",\"origin_server_ts\":5,\"content\":{\"replacement_room\":"
	            "\"!n:example.org\",\"body\":\"moved\"}}", TRUE, TRUE, ".m.rule.tombstone");

	/* Without a room, room-dependent conditions fail but others work. */
	ASSERT_PUSH(&f, NULL, MSG("$e15", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"hi\"}"), TRUE, FALSE,
	            ".m.rule.message");
	teardown(&f);
}

/* ── Custom rules, conditions, malformed input ───────────────────────── */

static const gchar custom_rules[] =
	"{\"type\":\"m.push_rules\",\"content\":{\"global\":{"
	 "\"override\":["
	  "{\"rule_id\":\"glob\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"content.body\","
	   "\"pattern\":\"st?ak*\"}],\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"moo\"}]},"
	  "{\"rule_id\":\"whole\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"content.msgtype\","
	   "\"pattern\":\"M.IMAGE\"}],\"actions\":[\"notify\",{\"set_tweak\":\"highlight\",\"value\":true}]},"
	  "{\"rule_id\":\"prop\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_property_is\","
	   "\"key\":\"content.x\\\\.y.z\",\"value\":7}],\"actions\":[\"notify\",{\"set_tweak\":\"highlight\"}]},"
	  "{\"rule_id\":\"contains\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_property_contains\","
	   "\"key\":\"content.tags\",\"value\":null}],\"actions\":[\"notify\"]},"
	  "{\"rule_id\":\"unknown\",\"enabled\":true,\"conditions\":[{\"kind\":\"org.future.condition\"}],"
	   "\"actions\":[\"notify\"]},"
	  "{\"rule_id\":\"floaty\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_property_is\",\"key\":\"content.f\","
	   "\"value\":1.5}],\"actions\":[\"notify\"]},"
	  "{\"rule_id\":\"legacy\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"content.body\","
	   "\"pattern\":\"quiet\"}],\"actions\":[\"dont_notify\",\"coalesce\"]},"
	  "{\"rule_id\":\"count\",\"enabled\":true,\"conditions\":[{\"kind\":\"room_member_count\",\"is\":\">=3\"},"
	   "{\"kind\":\"event_match\",\"key\":\"content.body\",\"pattern\":\"crowd\"}],\"actions\":[\"notify\"]},"
	  "{\"rule_id\":\"badcount\",\"enabled\":true,\"conditions\":[{\"kind\":\"room_member_count\",\"is\":\"=~2\"}],"
	   "\"actions\":[\"notify\"]},"
	  "{\"rule_id\":\"disabled\",\"enabled\":false,\"conditions\":[],\"actions\":[\"notify\"]},"
	  "{\"rule_id\":\"" ROOM "\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"room_id\","
	   "\"pattern\":\"!muted:example.org\"}],\"actions\":[]},"
	  "{\"no_rule_id\":true,\"actions\":[]},"
	  "{\"rule_id\":\"no_actions\"},"
	  "42"
	 "],"
	 "\"content\":[{\"rule_id\":\"carnivore\",\"enabled\":true,\"pattern\":\"carnivore\","
	  "\"actions\":[\"notify\",{\"set_tweak\":\"highlight\"}]}],"
	 "\"room\":[{\"rule_id\":\"!quiet:example.org\",\"enabled\":true,\"actions\":[]}],"
	 "\"sender\":[{\"rule_id\":\"@spam:example.org\",\"enabled\":true,\"actions\":[]}],"
	 "\"underride\":[{\"rule_id\":\".m.rule.message\",\"default\":true,\"enabled\":true,\"conditions\":["
	  "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.message\"}],\"actions\":[\"notify\"]}]"
	"}}}";

static void
test_custom_rules(void)
{
	Fixture f;
	g_autofree gchar *sync = NULL;
	g_auto(GStrv) keywords = NULL;
	MatrixPushRules *rules;
	MatrixRoom *room;
	guint changed;

	setup(&f);
	room = make_room(&f, TRUE);
	rules = matrix_client_get_push_rules(f.client);
	sync = g_strdup_printf("{\"account_data\":{\"events\":[%s]}}", custom_rules);
	feed(&f, sync);
	g_assert_false(matrix_push_rules_is_server_default(rules));

	/* Malformed rules skipped (no id, no actions, not an object). */
	changed = g_list_model_get_n_items(G_LIST_MODEL(rules));
	g_assert_cmpuint(changed, ==, 11 + 1 + 1 + 1 + 1);
	keywords = matrix_push_rules_get_keywords(rules);
	g_assert_cmpstr(keywords[0], ==, "carnivore");
	g_assert_null(keywords[1]);

	/* Globs: ? and *, whole value vs word boundaries; case-insensitive. */
	{
		g_autoptr(MatrixPushResult) r = eval(&f, room, MSG("$g1", "@bob:example.org",
		                                                   "{\"msgtype\":\"m.text\",\"body\":\"I love STEAKS.\"}"));
		g_assert_cmpstr(matrix_push_result_get_rule_id(r), ==, "glob");
		g_assert_cmpstr(matrix_push_result_get_sound(r), ==, "moo");
	}
	ASSERT_PUSH(&f, room, MSG("$g2", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"misteak\"}"), TRUE,
	            FALSE, ".m.rule.message");
	ASSERT_PUSH(&f, room, MSG("$g3", "@bob:example.org", "{\"msgtype\":\"m.image\",\"body\":\"pic\"}"), TRUE, TRUE,
	            "whole");
	ASSERT_PUSH(&f, room, MSG("$g4", "@bob:example.org", "{\"msgtype\":\"m.images\",\"body\":\"pic\"}"), TRUE, FALSE,
	            ".m.rule.message");

	/* Dotted keys with escapes; exact values (types must match). */
	ASSERT_PUSH(&f, room, MSG("$p1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"a\",\"x.y\":{\"z\":7}}"), TRUE, TRUE, "prop");
	ASSERT_PUSH(&f, room, MSG("$p2", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"a\",\"x.y\":{\"z\":\"7\"}}"), TRUE, FALSE,
	            ".m.rule.message");
	ASSERT_PUSH(&f, room, MSG("$p3", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"a\",\"x\":{\"y\":{\"z\":7}}}"), TRUE, FALSE,
	            ".m.rule.message");
	ASSERT_PUSH(&f, room, MSG("$p4", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"a\",\"tags\":[1,null]}"), TRUE, FALSE,
	            "contains");
	ASSERT_PUSH(&f, room, MSG("$p5", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"a\",\"f\":1.5}"), TRUE, FALSE,
	            ".m.rule.message");

	/* Legacy actions do not notify; member counts; content rules; room
	 * and sender rules; disabled rules never match. */
	ASSERT_PUSH(&f, room, MSG("$l1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"be quiet\"}"), FALSE, FALSE, "legacy");
	ASSERT_PUSH(&f, room, MSG("$c1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"crowd\"}"), TRUE, FALSE, "count");
	ASSERT_PUSH(&f, room, MSG("$k1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"a carnivore!\"}"), TRUE, TRUE, "carnivore");
	ASSERT_PUSH(&f, room, MSG("$s1", "@spam:example.org", "{\"msgtype\":\"m.text\",\"body\":\"buy\"}"), FALSE, FALSE, "@spam:example.org");
	g_assert_true(matrix_push_rules_is_user_muted(rules, "@spam:example.org"));
	g_assert_true(matrix_push_rules_is_room_muted(rules, "!quiet:example.org"));
	g_assert_true(matrix_push_rules_is_room_muted(rules, ROOM));
	g_assert_false(matrix_push_rules_is_room_muted(rules, "!other:example.org"));

	/* Broken m.push_rules keeps the previous rules. */
	feed(&f, "{\"account_data\":{\"events\":[{\"type\":\"m.push_rules\",\"content\":{\"no_global\":1}}]}}");
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(rules)), ==, changed);
	teardown(&f);
}

static void
test_rules_from_json_negative(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(MatrixPushRules) rules = NULL;
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(MatrixPushResult) result = NULL;
	g_autofree gchar *long_pattern = NULL;
	g_autofree gchar *json = NULL;

	node = json_from_string("{\"global\":\"nope\"}", NULL);
	g_assert_null(matrix_push_rules_new_from_json(json_node_get_object(node), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);

	/* An oversized pattern disables its rule instead of matching. */
	long_pattern = g_strnfill(MATRIX_PUSH_RULES_MAX_PATTERN_LEN + 1, 'a');
	json = g_strdup_printf("{\"global\":{\"content\":[{\"rule_id\":\"big\",\"pattern\":\"%s\","
	                       "\"actions\":[\"notify\"]}],\"override\":[{\"rule_id\":\"glob\",\"conditions\":["
	                       "{\"kind\":\"event_match\",\"key\":\"content.body\",\"pattern\":\"%s\"}],"
	                       "\"actions\":[\"notify\"]}]}}", long_pattern, long_pattern);
	g_clear_pointer(&node, json_node_unref);
	node = json_from_string(json, NULL);
	rules = matrix_push_rules_new_from_json(json_node_get_object(node), NULL);
	g_assert_nonnull(rules);
	g_assert_false(matrix_push_rule_is_enabled(matrix_push_rules_lookup(rules, MATRIX_PUSH_RULE_KIND_CONTENT, "big")));
	g_free(json);
	json = g_strdup_printf(MSG("$x", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"%s\"}"), long_pattern);
	event = event_new(json);
	result = matrix_push_rules_evaluate(rules, event, NULL, ME);
	g_assert_false(matrix_push_result_get_notify(result));
	g_assert_null(matrix_push_result_get_rule_id(result));
}

/* Decrypted events are judged by their plaintext. */
static void
test_encrypted_after_decryption(void)
{
	Fixture f;
	g_autoptr(MatrixEvent) encrypted = NULL;
	g_autoptr(MatrixEvent) plain = NULL;
	g_autoptr(MatrixPushResult) before = NULL;
	g_autoptr(MatrixPushResult) after = NULL;
	MatrixRoom *room;

	setup(&f);
	room = make_room(&f, TRUE);
	encrypted = event_new("{\"type\":\"m.room.encrypted\",\"event_id\":\"$enc\",\"sender\":\"@bob:example.org\","
	                      "\"origin_server_ts\":5,\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\","
	                      "\"ciphertext\":\"AAAA\",\"session_id\":\"s\",\"sender_key\":\"k\",\"device_id\":\"D\"}}");
	before = matrix_push_rules_evaluate(matrix_client_get_push_rules(f.client), encrypted, room, NULL);
	g_assert_cmpstr(matrix_push_result_get_rule_id(before), ==, ".m.rule.encrypted");
	g_assert_false(matrix_push_result_get_highlight(before));

	plain = event_new(MSG("$enc", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"hello Alice Liddell\"}"));
	matrix_encrypted_event_set_decrypted(MATRIX_ENCRYPTED_EVENT(encrypted), plain);
	after = matrix_push_rules_evaluate(matrix_client_get_push_rules(f.client), encrypted, room, NULL);
	g_assert_cmpstr(matrix_push_result_get_rule_id(after), ==, ".m.rule.contains_display_name");
	g_assert_true(matrix_push_result_get_highlight(after));
	teardown(&f);
}

/* A /sync-shaped message: no room_id (the room is the key of the batch). */
#define SYNC_MSG(id, sender, content) \
	"{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":5," \
	"\"content\":" content "}"

/* Evaluates the room's timeline item @event_id with the client's rules. */
static MatrixPushResult *
eval_item(
	Fixture     *f,
	MatrixRoom  *room,
	const gchar *event_id
){
	g_autofree gchar *json = NULL;
	MatrixEvent *event;

	event = matrix_timeline_lookup_event(matrix_room_get_timeline(room), event_id);
	g_assert_nonnull(event);
	json = matrix_event_to_json_string(event);
	g_assert_null(strstr(json, "\"room_id\""));
	return matrix_push_rules_evaluate(matrix_client_get_push_rules(f->client), event, room, NULL);
}

/*
 * Room-scoped rules apply to /sync events, which carry no room_id.
 * Regression: room rules and override rules with an event_match room_id
 * condition (room mutes) were matched against the missing JSON field and
 * never applied.
 */
static void
test_room_scoped_without_room_id(void)
{
	Fixture f;
	g_autoptr(MatrixEvent) detached = NULL;
	g_autoptr(MatrixPushResult) r1 = NULL;
	g_autoptr(MatrixPushResult) r2 = NULL;
	g_autoptr(MatrixPushResult) r3 = NULL;
	g_autoptr(MatrixPushResult) r4 = NULL;
	g_autoptr(MatrixPushResult) r5 = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRoom *room;
	guint n;
	guint h;

	setup(&f);
	room = make_room(&f, TRUE);

	/* 1. A room rule (notify + sound) for this room. */
	feed(&f, "{\"account_data\":{\"events\":[{\"type\":\"m.push_rules\",\"content\":{\"global\":{"
	         "\"room\":[{\"rule_id\":\"" ROOM "\",\"enabled\":true,\"actions\":[\"notify\","
	         "{\"set_tweak\":\"sound\",\"value\":\"ding\"}]}],"
	         "\"underride\":[{\"rule_id\":\".m.rule.message\",\"default\":true,\"enabled\":true,\"conditions\":["
	         "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.message\"}],\"actions\":[\"notify\"]}]"
	         "}}}]}}");
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         SYNC_MSG("$r1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"hi\"}") "]}}}}}");
	r1 = eval_item(&f, room, "$r1");
	g_assert_cmpstr(matrix_push_result_get_rule_id(r1), ==, ROOM);
	g_assert_cmpstr(matrix_push_result_get_sound(r1), ==, "ding");

	/* An event parsed without any room: the room passed in decides. */
	detached = matrix_event_new_from_string(SYNC_MSG("$r2", "@bob:example.org",
	                                                 "{\"msgtype\":\"m.text\",\"body\":\"hi\"}"), NULL, &error);
	g_assert_no_error(error);
	r2 = matrix_push_rules_evaluate(matrix_client_get_push_rules(f.client), detached, room, NULL);
	g_assert_cmpstr(matrix_push_result_get_rule_id(r2), ==, ROOM);
	/* ... and without a room nothing room-scoped matches. */
	r3 = matrix_push_rules_evaluate(matrix_client_get_push_rules(f.client), detached, NULL, ME);
	g_assert_cmpstr(matrix_push_result_get_rule_id(r3), ==, ".m.rule.message");

	/* 2. A room mute (override, event_match room_id) silences synced events. */
	feed(&f, "{\"account_data\":{\"events\":[{\"type\":\"m.push_rules\",\"content\":{\"global\":{\"override\":["
	         "{\"rule_id\":\"" ROOM "\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"room_id\","
	         "\"pattern\":\"" ROOM "\"}],\"actions\":[]},"
	         "{\"rule_id\":\"other\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_property_is\","
	         "\"key\":\"room_id\",\"value\":\"!other:example.org\"}],\"actions\":[\"notify\"]}],"
	         "\"underride\":[{\"rule_id\":\".m.rule.message\",\"default\":true,\"enabled\":true,\"conditions\":["
	         "{\"kind\":\"event_match\",\"key\":\"type\",\"pattern\":\"m.room.message\"}],\"actions\":[\"notify\"]}]"
	         "}}}]}}");
	g_assert_true(matrix_push_rules_is_room_muted(matrix_client_get_push_rules(f.client), ROOM));
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         SYNC_MSG("$r3", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"hey Alice Liddell\"}") "]}}}}}");
	r4 = eval_item(&f, room, "$r3");
	g_assert_cmpstr(matrix_push_result_get_rule_id(r4), ==, ROOM);
	g_assert_false(matrix_push_result_get_notify(r4));
	g_assert_false(matrix_push_result_get_highlight(r4));
	/* No receipt yet: the counts cover the whole loaded window. */
	g_assert_false(matrix_room_compute_unread_counts(room, NULL, &n, &h));
	g_assert_cmpuint(n, ==, 0);
	g_assert_cmpuint(h, ==, 0);

	/* The fallback never invents a different room: a rule for another
	 * room does not match. */
	r5 = matrix_push_rules_evaluate(matrix_client_get_push_rules(f.client), detached, NULL, ME);
	g_assert_cmpstr(matrix_push_result_get_rule_id(r5), ==, ".m.rule.message");
	teardown(&f);
}

/* ── Local unread counts ─────────────────────────────────────────────── */

static void
test_unread_counts(void)
{
	Fixture f;
	MatrixRoom *room;
	guint n;
	guint h;

	setup(&f);
	room = make_room(&f, TRUE);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         MSG("$u1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"old\"}") ","
	         MSG("$u2", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"new\"}") ","
	         MSG("$u3", ME, "{\"msgtype\":\"m.text\",\"body\":\"mine\"}") ","
	         MSG("$u4", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"hey alice\"}") ","
	         MSG("$u5", "@bob:example.org", "{\"msgtype\":\"m.notice\",\"body\":\"bot\"}") ","
	         MSG("$t1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"in thread alice\","
	             "\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$u1\"}}") "]},"
	         "\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{"
	          "\"$u1\":{\"m.read\":{\"" ME "\":{\"ts\":1}}}}}]}}}}}");

	/* Main timeline after $u1: our own $u3 reads up to it, so only $u4
	 * (highlight) counts; the notice doesn't; the thread reply is not
	 * main timeline. */
	g_assert_true(matrix_room_compute_unread_counts(room, NULL, &n, &h));
	g_assert_cmpuint(n, ==, 1);
	g_assert_cmpuint(h, ==, 1);
	g_assert_true(matrix_room_compute_unread_counts(room, "$u1", &n, &h));
	g_assert_cmpuint(n, ==, 1);
	g_assert_cmpuint(h, ==, 1);

	/* A newer private receipt wins; a thread receipt clears the thread. */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{"
	         "\"$u4\":{\"m.read.private\":{\"" ME "\":{\"ts\":2}}},"
	         "\"$t1\":{\"m.read\":{\"" ME "\":{\"ts\":3,\"thread_id\":\"$u1\"}}}}}]}}}}}");
	g_assert_true(matrix_room_compute_unread_counts(room, NULL, &n, &h));
	g_assert_cmpuint(n, ==, 0);
	g_assert_true(matrix_room_compute_unread_counts(room, "$u1", &n, &h));
	g_assert_cmpuint(n, ==, 0);

	/* Muting the room (override rule) silences everything. */
	feed(&f, "{\"account_data\":{\"events\":[{\"type\":\"m.push_rules\",\"content\":{\"global\":{\"override\":["
	         "{\"rule_id\":\"" ROOM "\",\"enabled\":true,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"room_id\","
	         "\"pattern\":\"" ROOM "\"}],\"actions\":[]}],\"underride\":[{\"rule_id\":\".m.rule.message\","
	         "\"default\":true,\"enabled\":true,\"conditions\":[{\"kind\":\"event_match\",\"key\":\"type\","
	         "\"pattern\":\"m.room.message\"}],\"actions\":[\"notify\"]}]}}}]}}");
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         MSG("$u6", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"later\"}") "]}}}}}");
	g_assert_true(matrix_room_compute_unread_counts(room, NULL, &n, &h));
	g_assert_cmpuint(n, ==, 0);
	teardown(&f);
}

#define MSG_AT(id, sender, ts, content) \
	"{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":" ts "," \
	"\"room_id\":\"" ROOM "\",\"content\":" content "}"
#define PLAIN "{\"msgtype\":\"m.text\",\"body\":\"hello\"}"

/*
 * Where the local counts start: the newest of our receipts, the
 * fully-read marker and our own newest message; a receipt whose event is
 * not loaded counts by its time.  Without any, the whole window counts.
 */
static void
test_unread_read_position(void)
{
	Fixture f;
	MatrixRoom *room;
	guint n;

	setup(&f);
	room = make_room(&f, TRUE);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         MSG_AT("$p1", "@bob:example.org", "100", PLAIN) ","
	         MSG_AT("$p2", "@bob:example.org", "200", PLAIN) ","
	         MSG_AT("$p3", "@bob:example.org", "300", PLAIN) "]}}}}}");
	/* nothing to start from: everything loaded is unread */
	g_assert_false(matrix_room_compute_unread_counts(room, NULL, &n, NULL));
	g_assert_cmpuint(n, ==, 3);

	/* a receipt on an event not loaded (a gap, older history): what was
	 * sent before it is read */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{"
	         "\"$gone\":{\"m.read\":{\"" ME "\":{\"ts\":250}}}}}]}}}}}");
	g_assert_true(matrix_room_compute_unread_counts(room, NULL, &n, NULL));
	g_assert_cmpuint(n, ==, 1);

	/* the fully-read marker (another client moved only it) */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"account_data\":{\"events\":[{\"type\":\"m.fully_read\","
	         "\"content\":{\"event_id\":\"$p3\"}}]}}}}}");
	g_assert_true(matrix_room_compute_unread_counts(room, NULL, &n, NULL));
	g_assert_cmpuint(n, ==, 0);

	/* our own message from another device: read up to it; a thread
	 * reply of ours reads the thread, not the main timeline */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         MSG_AT("$p4", "@bob:example.org", "400", PLAIN) ","
	         MSG_AT("$p5", "@bob:example.org", "500", "{\"msgtype\":\"m.text\",\"body\":\"t\","
	                "\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$p1\"}}") ","
	         MSG_AT("$p6", ME, "600", PLAIN) ","
	         MSG_AT("$p7", ME, "700", "{\"msgtype\":\"m.text\",\"body\":\"t\","
	                "\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$p1\"}}") ","
	         MSG_AT("$p8", "@bob:example.org", "800", PLAIN) "]}}}}}");
	g_assert_true(matrix_room_compute_unread_counts(room, NULL, &n, NULL));
	g_assert_cmpuint(n, ==, 1);                              /* $p8 */
	g_assert_true(matrix_room_compute_unread_counts(room, "$p1", &n, NULL));
	g_assert_cmpuint(n, ==, 0);                              /* $p5 before $p7 */

	/* the unthreaded receipt is not the fully-read marker's: a newer
	 * receipt moves past it */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{"
	         "\"$p8\":{\"m.read\":{\"" ME "\":{\"ts\":900}}}}}]}}}}}");
	g_assert_true(matrix_room_compute_unread_counts(room, NULL, &n, NULL));
	g_assert_cmpuint(n, ==, 0);

	/* a receipt without a time, on an event not loaded, says nothing */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         MSG_AT("$p9", "@bob:example.org", "1000", PLAIN) "]},"
	         "\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{"
	         "\"$gone2\":{\"m.read.private\":{\"" ME "\":{}}}}}]}}}}}");
	g_assert_true(matrix_room_compute_unread_counts(room, NULL, &n, NULL));
	g_assert_cmpuint(n, ==, 1);
	teardown(&f);
}

/* ── Ignored users ───────────────────────────────────────────────────── */

static void
on_ignored_changed(
	MatrixClient *client,
	gpointer      user_data
){
	(*(guint *)user_data)++;
}

static void
test_ignored_users_filtered(void)
{
	Fixture f;
	MatrixRoom *room;
	MatrixTimeline *timeline;
	guint changes;

	setup(&f);
	changes = 0;
	g_signal_connect(f.client, "ignored-users-changed", G_CALLBACK(on_ignored_changed), &changes);
	room = make_room(&f, TRUE);
	timeline = matrix_room_get_timeline(room);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         MSG("$i1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"1\"}") ","
	         MSG("$i2", "@carol:example.org", "{\"msgtype\":\"m.text\",\"body\":\"2\"}") "]}}}}}");
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 2);

	/* Ignoring carol drops her loaded event and filters new ones; her
	 * state events stay. */
	feed(&f, "{\"account_data\":{\"events\":[{\"type\":\"m.ignored_user_list\",\"content\":{\"ignored_users\":"
	         "{\"@carol:example.org\":{},\"not-a-user\":{}}}}]}}");
	g_assert_cmpuint(changes, ==, 1);
	g_assert_true(matrix_client_is_user_ignored(f.client, "@carol:example.org"));
	g_assert_false(matrix_client_is_user_ignored(f.client, "not-a-user"));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 1);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         MSG("$i3", "@carol:example.org", "{\"msgtype\":\"m.text\",\"body\":\"3\"}") ","
	         "{\"type\":\"m.room.member\",\"state_key\":\"@carol:example.org\",\"event_id\":\"$i4\","
	         "\"sender\":\"@carol:example.org\",\"origin_server_ts\":6,\"content\":{\"membership\":\"join\","
	         "\"displayname\":\"Carol 2\"}}]}}}}}");
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 2);
	g_assert_null(matrix_timeline_lookup_event(timeline, "$i3"));
	g_assert_cmpstr(matrix_room_member_get_display_name(matrix_room_get_member(room, "@carol:example.org")), ==,
	                "Carol 2");

	/* Same list again: no change signal. */
	feed(&f, "{\"account_data\":{\"events\":[{\"type\":\"m.ignored_user_list\",\"content\":{\"ignored_users\":"
	         "{\"@carol:example.org\":{}}}}]}}");
	g_assert_cmpuint(changes, ==, 1);
	teardown(&f);
}

/* ── Editing ─────────────────────────────────────────────────────────── */

static gboolean
run_bool(
	Fixture  *f,
	gboolean (*finish)(MatrixClient *, GAsyncResult *, GError **),
	GAsyncResult **slot,
	GError  **error
){
	mock_await(slot);
	return finish(f->client, *slot, error);
}

static void
test_editing(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonArray) actions = NULL;
	g_autoptr(JsonArray) conditions = NULL;
	const MockRequest *request;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/pushrules/global/*", 200, "{}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "DELETE", "/_matrix/client/v3/pushrules/global/*", 200, "{}", NULL, NULL);

	/* Enable/disable. */
	result = NULL;
	matrix_client_set_push_rule_enabled_async(f.client, MATRIX_PUSH_RULE_KIND_OVERRIDE, ".m.rule.master", TRUE, NULL,
	                                          mock_store_result, &result);
	g_assert_true(run_bool(&f, matrix_client_set_push_rule_enabled_finish, &result, &error));
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v3/pushrules/global/override/.m.rule.master/enabled");
	g_assert_cmpstr(request->body, ==, "{\"enabled\":true}");

	/* Keywords: content rule with highlight; removal deletes it. */
	matrix_client_add_push_keyword_async(f.client, "steak", NULL, mock_store_result, &result);
	g_assert_true(run_bool(&f, matrix_client_add_push_keyword_finish, &result, &error));
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, NULL);
	g_assert_cmpstr(request->method, ==, "PUT");
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v3/pushrules/global/content/steak");
	g_assert_nonnull(strstr(request->body, "\"pattern\":\"steak\""));
	g_assert_nonnull(strstr(request->body, "highlight"));
	matrix_client_remove_push_keyword_async(f.client, "steak", NULL, mock_store_result, &result);
	g_assert_true(run_bool(&f, matrix_client_remove_push_keyword_finish, &result, &error));
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->method, ==, "DELETE");

	/* Mute a room (override with room_id condition), a user (sender). */
	matrix_client_set_room_muted_async(f.client, ROOM, TRUE, NULL, mock_store_result, &result);
	g_assert_true(run_bool(&f, matrix_client_set_room_muted_finish, &result, &error));
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v3/pushrules/global/override/" ROOM);
	g_assert_nonnull(strstr(request->body, "\"key\":\"room_id\""));
	g_assert_nonnull(strstr(request->body, "\"actions\":[]"));
	matrix_client_set_user_muted_async(f.client, "@spam:example.org", TRUE, NULL, mock_store_result, &result);
	g_assert_true(run_bool(&f, matrix_client_set_user_muted_finish, &result, &error));
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->path, ==,
	                "/_matrix/client/v3/pushrules/global/sender/@spam:example.org");

	/* Custom rule with position; actions replaced. */
	conditions = json_array_new();
	actions = json_array_new();
	json_array_add_string_element(actions, "notify");
	matrix_client_add_push_rule_async(f.client, MATRIX_PUSH_RULE_KIND_UNDERRIDE, "mine", conditions, NULL, actions,
	                                  ".m.rule.message", NULL, NULL, mock_store_result, &result);
	g_assert_true(run_bool(&f, matrix_client_add_push_rule_finish, &result, &error));
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->query, ==, "before=.m.rule.message");
	matrix_client_set_push_rule_actions_async(f.client, MATRIX_PUSH_RULE_KIND_UNDERRIDE, "mine", actions, NULL,
	                                          mock_store_result, &result);
	g_assert_true(run_bool(&f, matrix_client_set_push_rule_actions_finish, &result, &error));
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->body, ==, "{\"actions\":[\"notify\"]}");

	/* Negative: invalid kind, reserved id, bad ids, bad actions: no
	 * request. */
	{
		guint before;
		g_autoptr(JsonArray) bad = NULL;

		before = mock_homeserver_count(f.mock, NULL);
		matrix_client_delete_push_rule_async(f.client, (MatrixPushRuleKind)42, "x", NULL, mock_store_result, &result);
		g_assert_false(run_bool(&f, matrix_client_delete_push_rule_finish, &result, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
		g_clear_object(&result);
		matrix_client_add_push_rule_async(f.client, MATRIX_PUSH_RULE_KIND_OVERRIDE, ".m.rule.fake", NULL, NULL,
		                                  actions, NULL, NULL, NULL, mock_store_result, &result);
		g_assert_false(run_bool(&f, matrix_client_add_push_rule_finish, &result, &error));
		g_clear_error(&error);
		g_clear_object(&result);
		matrix_client_add_push_rule_async(f.client, MATRIX_PUSH_RULE_KIND_CONTENT, "nopattern", NULL, NULL, actions,
		                                  NULL, NULL, NULL, mock_store_result, &result);
		g_assert_false(run_bool(&f, matrix_client_add_push_rule_finish, &result, &error));
		g_clear_error(&error);
		g_clear_object(&result);
		matrix_client_set_room_muted_async(f.client, "not-a-room", TRUE, NULL, mock_store_result, &result);
		g_assert_false(run_bool(&f, matrix_client_set_room_muted_finish, &result, &error));
		g_clear_error(&error);
		g_clear_object(&result);
		bad = json_array_new();
		json_array_add_int_element(bad, 3);
		matrix_client_set_push_rule_actions_async(f.client, MATRIX_PUSH_RULE_KIND_UNDERRIDE, "mine", bad, NULL,
		                                          mock_store_result, &result);
		g_assert_false(run_bool(&f, matrix_client_set_push_rule_actions_finish, &result, &error));
		g_clear_error(&error);
		g_clear_object(&result);
		g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);
	}
	teardown(&f);
}

/* ── Pushers and notifications ───────────────────────────────────────── */

static void
test_pushers(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixPusher) pusher = NULL;
	g_autoptr(GListModel) list = NULL;
	g_autoptr(MatrixPusher) first = NULL;
	const MockRequest *request;
	static const gchar *const bad_urls[] = {
		"http://push.example.org/_matrix/push/v1/notify",      /* not https */
		"https://push.example.org/notify",                     /* wrong path */
		"https://user:pw@push.example.org/_matrix/push/v1/notify",
		"https://push.example.org/_matrix/push/v1/notify#x",
		"not a url",
		NULL
	};
	guint i;

	setup(&f);

	/* Validation. */
	for (i = 0; bad_urls[i] != NULL; i++)
	{
		g_assert_null(matrix_pusher_new_http("key", "org.example.app", "App", "Phone", NULL, bad_urls[i], NULL,
		                                     &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
	}
	g_assert_null(matrix_pusher_new_http("key", "org.example.app", "App", "Phone", NULL,
	                                     "https://push.example.org/_matrix/push/v1/notify", "html", &error));
	g_clear_error(&error);
	g_assert_null(matrix_pusher_new_http("", "org.example.app", "App", "Phone", NULL,
	                                     "https://push.example.org/_matrix/push/v1/notify", NULL, &error));
	g_clear_error(&error);

	/* A UnifiedPush gateway (loopback http allowed for development). */
	pusher = matrix_pusher_new_http("https://ntfy.example.org/upABC", "org.example.app", "App", "Phone", "de",
	                                "https://ntfy.example.org/_matrix/push/v1/notify", "event_id_only", &error);
	g_assert_no_error(error);
	{
		g_autoptr(MatrixPusher) loopback = NULL;

		loopback = matrix_pusher_new_http("k", "a", "A", "D", NULL, "http://127.0.0.1:8080/_matrix/push/v1/notify",
		                                  NULL, NULL);
		g_assert_nonnull(loopback);
	}
	matrix_pusher_set_profile_tag(pusher, "tag");
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/pushers/set", 200, "{}", NULL, NULL);
	result = NULL;
	matrix_client_set_pusher_async(f.client, pusher, FALSE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_set_pusher_finish(f.client, result, &error));
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, "/_matrix/client/v3/pushers/set");
	g_assert_nonnull(strstr(request->body, "\"url\":\"https://ntfy.example.org/_matrix/push/v1/notify\""));
	g_assert_nonnull(strstr(request->body, "\"append\":false"));
	g_assert_nonnull(strstr(request->body, "\"format\":\"event_id_only\""));
	g_assert_nonnull(strstr(request->body, "\"lang\":\"de\""));

	/* Removal: kind null. */
	matrix_client_remove_pusher_async(f.client, "org.example.app", "https://ntfy.example.org/upABC", NULL,
	                                  mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_remove_pusher_finish(f.client, result, &error));
	g_clear_object(&result);
	g_assert_nonnull(strstr(mock_homeserver_last(f.mock, NULL)->body, "\"kind\":null"));

	/* Listing: malformed entries skipped. */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/pushers", 200,
		"{\"pushers\":[{\"pushkey\":\"k1\",\"kind\":\"http\",\"app_id\":\"a\",\"app_display_name\":\"A\","
		"\"device_display_name\":\"D\",\"lang\":\"en\",\"data\":{\"url\":\"https://p.example.org/_matrix/push/v1/notify\"}},"
		"{\"kind\":\"http\"},42,{\"pushkey\":\"k2\",\"kind\":\"email\",\"app_id\":\"m.email\",\"data\":{}}]}",
		NULL, NULL);
	matrix_client_get_pushers_async(f.client, NULL, mock_store_result, &result);
	mock_await(&result);
	list = matrix_client_get_pushers_finish(f.client, result, &error);
	g_clear_object(&result);
	g_assert_no_error(error);
	g_assert_cmpuint(g_list_model_get_n_items(list), ==, 2);
	first = g_list_model_get_item(list, 0);
	g_assert_cmpstr(matrix_pusher_get_url(first), ==, "https://p.example.org/_matrix/push/v1/notify");
	teardown(&f);
}

static void
test_notifications(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(GListModel) list = NULL;
	g_autoptr(MatrixNotification) first = NULL;
	g_autofree gchar *next = NULL;

	setup(&f);
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/notifications", 200,
		"{\"next_token\":\"n2\",\"notifications\":["
		 "{\"room_id\":\"" ROOM "\",\"read\":false,\"ts\":99,\"profile_tag\":\"t\",\"actions\":[\"notify\","
		  "{\"set_tweak\":\"highlight\"},{\"set_tweak\":\"sound\",\"value\":\"default\"}],"
		  "\"event\":" MSG("$n1", "@bob:example.org", "{\"msgtype\":\"m.text\",\"body\":\"x\"}") "},"
		 "{\"room_id\":\"bad\",\"event\":{}},"
		 "{\"room_id\":\"" ROOM "\",\"event\":{\"type\":42}}"
		"]}", NULL, NULL);
	result = NULL;
	matrix_client_get_notifications_async(f.client, "n1", 10, TRUE, NULL, mock_store_result, &result);
	mock_await(&result);
	list = matrix_client_get_notifications_finish(f.client, result, &next, &error);
	g_clear_object(&result);
	g_assert_no_error(error);
	g_assert_cmpstr(next, ==, "n2");
	g_assert_cmpuint(g_list_model_get_n_items(list), ==, 1);
	first = g_list_model_get_item(list, 0);
	g_assert_true(matrix_notification_get_highlight(first));
	g_assert_cmpstr(matrix_notification_get_sound(first), ==, "default");
	g_assert_cmpint(matrix_notification_get_ts(first), ==, 99);
	g_assert_cmpstr(matrix_event_get_event_id(matrix_notification_get_event(first)), ==, "$n1");
	g_assert_nonnull(strstr(mock_homeserver_last(f.mock, NULL)->query, "only=highlight"));
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/push-rules/defaults", test_defaults);
	g_test_add_func("/push-rules/custom", test_custom_rules);
	g_test_add_func("/push-rules/from-json-negative", test_rules_from_json_negative);
	g_test_add_func("/push-rules/encrypted-after-decryption", test_encrypted_after_decryption);
	g_test_add_func("/push-rules/unread-counts", test_unread_counts);
	g_test_add_func("/push-rules/unread-read-position", test_unread_read_position);
	g_test_add_func("/push-rules/room-scoped-without-room-id", test_room_scoped_without_room_id);
	g_test_add_func("/push-rules/ignored-users", test_ignored_users_filtered);
	g_test_add_func("/push-rules/editing", test_editing);
	g_test_add_func("/push-rules/pushers", test_pushers);
	g_test_add_func("/push-rules/notifications", test_notifications);
	return g_test_run();
}
