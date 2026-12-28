/* test-room.c - room state, names, power levels, sticky encryption, relations, pagination
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "store/matrix-store-writer-private.h"

#include <string.h>

#define ROOM "!r:example.org"

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
	MatrixStore    *store;
} RoomFixture;

static void
setup(
	RoomFixture *f,
	MatrixStore *store
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;

	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	f->store = store != NULL ? g_object_ref(store) : MATRIX_STORE(matrix_store_memory_new());
	f->client = matrix_client_new(http, NULL, f->store);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
}

static void
teardown(
	RoomFixture *f
){
	g_clear_object(&f->client);
	g_clear_object(&f->store);
	mock_homeserver_free(f->mock);
}

/* Feeds a /sync response given as JSON text. */
static void
feed(
	RoomFixture *f,
	const gchar *json
){
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(f->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

/* A joined-room sync with the given state and timeline event arrays. */
static void
feed_room(
	RoomFixture *f,
	const gchar *summary,
	const gchar *state,
	const gchar *timeline
){
	g_autofree gchar *json = NULL;

	json = g_strdup_printf("{\"next_batch\":\"x\",\"rooms\":{\"join\":{\"" ROOM "\":{%s%s\"state\":{\"events\":[%s]},"
	                       "\"timeline\":{\"events\":[%s]}}}}}",
	                       summary != NULL ? summary : "", summary != NULL ? "," : "",
	                       state != NULL ? state : "", timeline != NULL ? timeline : "");
	feed(f, json);
}

static MatrixRoom *
room(
	RoomFixture *f
){
	MatrixRoom *r;

	r = matrix_client_get_room(f->client, ROOM);
	g_assert_nonnull(r);
	return r;
}

#define MEMBER(user, name, membership, id) \
	"{\"type\":\"m.room.member\",\"state_key\":\"" user "\",\"event_id\":\"" id "\",\"sender\":\"" user "\"," \
	"\"origin_server_ts\":1,\"content\":{\"membership\":\"" membership "\"" name "}}"
#define NAMED(n) ",\"displayname\":\"" n "\""
#define STATE(type, key, id, sender, content) \
	"{\"type\":\"" type "\",\"state_key\":\"" key "\",\"event_id\":\"" id "\",\"sender\":\"" sender "\"," \
	"\"origin_server_ts\":1,\"content\":" content "}"
#define MSG(id, sender, ts, content) \
	"{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":" ts \
	",\"content\":" content "}"
#define TEXT(body) "{\"msgtype\":\"m.text\",\"body\":\"" body "\"}"

/* ── Room names ──────────────────────────────────────────────────────── */

static void
test_room_names(void)
{
	RoomFixture f;

	/* No state at all. */
	setup(&f, NULL);
	feed_room(&f, NULL, MEMBER("@alice:example.org", "", "join", "$a"), NULL);
	g_assert_cmpstr(matrix_room_get_display_name(room(&f)), ==, "Empty Room");

	/* Members only (no summary): sorted heroes, disambiguation. */
	feed_room(&f, NULL, MEMBER("@carol:example.org", NAMED("Carol"), "join", "$c") ","
	                    MEMBER("@bob:example.org", NAMED("Bob"), "join", "$b"), NULL);
	g_assert_cmpstr(matrix_room_get_display_name(room(&f)), ==, "Bob and Carol");
	feed_room(&f, NULL, MEMBER("@bob2:example.org", NAMED("Bob"), "invite", "$b2"), NULL);
	g_assert_cmpstr(matrix_room_member_get_display_name(matrix_room_get_member(room(&f), "@bob:example.org")), ==,
	                "Bob (@bob:example.org)");
	g_assert_cmpstr(matrix_room_get_display_name(room(&f)), ==,
	                "Bob (@bob2:example.org), Bob (@bob:example.org) and Carol");
	/* A display name that looks like a user id is disambiguated too. */
	feed_room(&f, NULL, MEMBER("@dave:example.org", NAMED("@carol:example.org"), "leave", "$d"), NULL);
	feed_room(&f, NULL, MEMBER("@dave:example.org", NAMED("@carol:example.org"), "join", "$d2"), NULL);
	g_assert_cmpstr(matrix_room_member_get_display_name(matrix_room_get_member(room(&f), "@dave:example.org")), ==,
	                "@carol:example.org (@dave:example.org)");

	/* Summary heroes and counts win over computed ones. */
	feed_room(&f, "\"summary\":{\"m.heroes\":[\"@carol:example.org\",\"@bob:example.org\",\"@eve:example.org\"],"
	              "\"m.joined_member_count\":5,\"m.invited_member_count\":1}", NULL, NULL);
	g_assert_cmpstr(matrix_room_get_display_name(room(&f)), ==,
	                "Carol, Bob (@bob:example.org), @eve:example.org and 2 others");

	/* Everyone else left: "Empty Room (was ...)". */
	feed_room(&f, "\"summary\":{\"m.heroes\":[\"@carol:example.org\"],\"m.joined_member_count\":1,"
	              "\"m.invited_member_count\":0}", NULL, NULL);
	g_assert_cmpstr(matrix_room_get_display_name(room(&f)), ==, "Empty Room (was Carol)");

	/* Canonical alias, then the name (sanitised; empty means none). */
	feed_room(&f, NULL, STATE("m.room.canonical_alias", "", "$al", "@alice:example.org",
	                          "{\"alias\":\"#steak:example.org\"}"), NULL);
	g_assert_cmpstr(matrix_room_get_display_name(room(&f)), ==, "#steak:example.org");
	feed_room(&f, NULL, STATE("m.room.name", "", "$n", "@alice:example.org", "{\"name\":\"\\u0007\\u202e\"}"), NULL);
	g_assert_null(matrix_room_get_name(room(&f)));
	g_assert_cmpstr(matrix_room_get_display_name(room(&f)), ==, "#steak:example.org");
	feed_room(&f, NULL, STATE("m.room.name", "", "$n2", "@alice:example.org", "{\"name\":\"Butter\"}"), NULL);
	g_assert_cmpstr(matrix_room_get_display_name(room(&f)), ==, "Butter");
	feed_room(&f, NULL, STATE("m.room.canonical_alias", "", "$al2", "@alice:example.org", "{\"alias\":\"bogus\"}"), NULL);
	g_assert_null(matrix_room_get_canonical_alias(room(&f)));
	teardown(&f);
}

/* ── Power levels ────────────────────────────────────────────────────── */

#define REDACT(id, sender, target) \
	"{\"type\":\"m.room.redaction\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":9," \
	"\"redacts\":\"" target "\",\"content\":{\"redacts\":\"" target "\"}}"

/*
 * Redacted state is not shown any more: the room's name, a member's
 * display name.  Not when the sender may not redact it, encryption never
 * goes away, and a restart does not bring the text back.
 */
static void
test_state_redacted(void)
{
	RoomFixture f;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixClient) restored = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRoom *r;

	setup(&f, NULL);
	feed_room(&f, NULL,
	          STATE("m.room.create", "", "$c", "@alice:example.org", "{\"room_version\":\"10\"}") ","
	          STATE("m.room.power_levels", "", "$pl", "@alice:example.org",
	                "{\"users\":{\"@alice:example.org\":100},\"redact\":50}") ","
	          STATE("m.room.encryption", "", "$enc", "@alice:example.org", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}") ","
	          STATE("m.room.name", "", "$n", "@alice:example.org", "{\"name\":\"Rude name\"}") ","
	          MEMBER("@alice:example.org", "", "join", "$a") ","
	          MEMBER("@bob:example.org", NAMED("Rude Bob"), "join", "$b"), NULL);
	r = room(&f);
	(void)matrix_room_get_timeline(r);
	g_assert_cmpstr(matrix_room_get_name(r), ==, "Rude name");

	feed_room(&f, NULL, NULL, REDACT("$r0", "@bob:example.org", "$n"));
	g_assert_cmpstr(matrix_room_get_name(r), ==, "Rude name");

	feed_room(&f, NULL, NULL, REDACT("$r1", "@alice:example.org", "$n") ","
	                          REDACT("$r2", "@alice:example.org", "$b") ","
	                          REDACT("$r3", "@alice:example.org", "$enc"));
	g_assert_null(matrix_room_get_name(r));
	g_assert_cmpstr(matrix_room_get_display_name(r), ==, "@bob:example.org");
	g_assert_cmpstr(matrix_room_member_get_display_name(matrix_room_get_member(r, "@bob:example.org")), ==,
	                "@bob:example.org");
	g_assert_cmpint(matrix_room_member_get_membership(matrix_room_get_member(r, "@bob:example.org")), ==,
	                MATRIX_MEMBERSHIP_JOIN);
	g_assert_true(matrix_room_is_encrypted(r));

	/* a name that came in the timeline, so both hold the same event */
	feed_room(&f, NULL, NULL, STATE("m.room.name", "", "$n2", "@alice:example.org", "{\"name\":\"Again\"}"));
	g_assert_cmpstr(matrix_room_get_name(r), ==, "Again");
	feed_room(&f, NULL, NULL, REDACT("$r4", "@alice:example.org", "$n2"));
	g_assert_null(matrix_room_get_name(r));

	http = mock_http_new(f.mock);
	restored = matrix_client_new(http, NULL, f.store);
	g_assert_true(matrix_client_load_from_store(restored, &error));
	g_assert_no_error(error);
	r = matrix_client_get_room(restored, ROOM);
	g_assert_nonnull(r);
	g_assert_null(matrix_room_get_name(r));
	g_assert_cmpstr(matrix_room_member_get_display_name(matrix_room_get_member(r, "@bob:example.org")), ==,
	                "@bob:example.org");
	g_assert_true(matrix_room_is_encrypted(r));
	g_clear_object(&restored);
	teardown(&f);
}

static void
test_power_levels(void)
{
	RoomFixture f;
	MatrixRoom *r;

	setup(&f, NULL);

	/* No power-levels event: the creator has 100, state_default is 0. */
	feed_room(&f, NULL, STATE("m.room.create", "", "$c", "@alice:example.org", "{\"room_version\":\"10\",\"creator\":\"@alice:example.org\"}"),
	          NULL);
	r = room(&f);
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@alice:example.org"), ==, 100);
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@bob:example.org"), ==, 0);
	g_assert_true(matrix_room_can_user(r, "@bob:example.org", MATRIX_ROOM_ACTION_SEND_STATE, "m.room.topic"));
	g_assert_false(matrix_room_can_user(r, "@bob:example.org", MATRIX_ROOM_ACTION_KICK, NULL));

	/* With levels (string values allowed before room v10). */
	feed_room(&f, NULL, STATE("m.room.power_levels", "", "$pl", "@alice:example.org",
		"{\"users\":{\"@alice:example.org\":100,\"@mod:example.org\":\"50\",\"@weird:example.org\":\"x\"},"
		"\"users_default\":10,\"events\":{\"m.room.name\":75,\"m.room.message\":5},\"events_default\":20,"
		"\"state_default\":50,\"kick\":20,\"ban\":60,\"redact\":40,\"invite\":15,\"notifications\":{\"room\":30}}"),
		MEMBER("@bob:example.org", "", "join", "$b"));
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@mod:example.org"), ==, 50);
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@weird:example.org"), ==, 10);
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@bob:example.org"), ==, 10);
	g_assert_cmpint(matrix_room_member_get_power_level(matrix_room_get_member(r, "@bob:example.org")), ==, 10);
	g_assert_true(matrix_room_can_user(r, "@bob:example.org", MATRIX_ROOM_ACTION_SEND_MESSAGE, "m.room.message"));
	g_assert_false(matrix_room_can_user(r, "@bob:example.org", MATRIX_ROOM_ACTION_SEND_MESSAGE, "m.reaction"));
	g_assert_false(matrix_room_can_user(r, "@mod:example.org", MATRIX_ROOM_ACTION_SEND_STATE, "m.room.name"));
	g_assert_true(matrix_room_can_user(r, "@mod:example.org", MATRIX_ROOM_ACTION_SEND_STATE, "m.room.topic"));
	g_assert_true(matrix_room_can_user(r, "@mod:example.org", MATRIX_ROOM_ACTION_KICK, NULL));
	g_assert_false(matrix_room_can_user(r, "@mod:example.org", MATRIX_ROOM_ACTION_BAN, NULL));
	g_assert_true(matrix_room_can_user(r, "@mod:example.org", MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL));
	g_assert_false(matrix_room_can_user(r, "@bob:example.org", MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL));
	g_assert_false(matrix_room_can_user(r, "@bob:example.org", MATRIX_ROOM_ACTION_INVITE, NULL));
	g_assert_true(matrix_room_can_user(r, "@mod:example.org", MATRIX_ROOM_ACTION_NOTIFY_ROOM, NULL));
	g_assert_false(matrix_room_can_user(r, "@bob:example.org", MATRIX_ROOM_ACTION_NOTIFY_ROOM, NULL));
	teardown(&f);

	/* Room version 12: creators are above every power level. */
	setup(&f, NULL);
	feed_room(&f, NULL,
		STATE("m.room.create", "", "$c", "@alice:example.org", "{\"room_version\":\"12\",\"additional_creators\":[\"@carol:example.org\",5]}") ","
		STATE("m.room.power_levels", "", "$pl", "@alice:example.org", "{\"users\":{\"@carol:example.org\":0},\"ban\":100}"),
		NULL);
	r = room(&f);
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@alice:example.org"), ==, G_MAXINT64);
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@carol:example.org"), ==, G_MAXINT64);
	g_assert_true(matrix_room_can_user(r, "@carol:example.org", MATRIX_ROOM_ACTION_BAN, NULL));
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@bob:example.org"), ==, 0);
	teardown(&f);
}

/* ── Encryption is sticky ────────────────────────────────────────────── */

static void
count_warnings(
	MatrixRoom *r,
	GError     *error,
	gpointer    user_data
){
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	(*(guint *)user_data)++;
}

static void
test_encryption_sticky(void)
{
	RoomFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) disable = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	MatrixRoom *r;
	guint warnings;

	setup(&f, NULL);
	feed_room(&f, NULL, STATE("m.room.create", "", "$c", "@alice:example.org", "{\"room_version\":\"11\"}"), NULL);
	r = room(&f);
	warnings = 0;
	g_signal_connect(r, "security-warning", G_CALLBACK(count_warnings), &warnings);
	g_assert_false(matrix_room_is_encrypted(r));

	/* An encryption event without an algorithm does not enable anything. */
	feed_room(&f, NULL, NULL, STATE("m.room.encryption", "", "$e0", "@bob:example.org", "{}"));
	g_assert_false(matrix_room_is_encrypted(r));
	g_assert_cmpuint(warnings, ==, 0);

	feed_room(&f, NULL, NULL, STATE("m.room.encryption", "", "$enc", "@alice:example.org",
	                                "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_ms\":604800000}"));
	g_assert_true(matrix_room_is_encrypted(r));
	g_assert_cmpstr(matrix_room_get_encryption_algorithm(r), ==, "m.megolm.v1.aes-sha2");

	/* Removal, empty content, other algorithms, wrong types: all refused. */
	feed_room(&f, NULL, NULL, STATE("m.room.encryption", "", "$x1", "@bob:example.org", "{}"));
	feed_room(&f, NULL, STATE("m.room.encryption", "", "$x2", "@bob:example.org", "{\"algorithm\":\"m.none\"}"), NULL);
	feed_room(&f, NULL, NULL, STATE("m.room.encryption", "", "$x3", "@bob:example.org", "{\"algorithm\":null}"));
	feed_room(&f, NULL, NULL, STATE("m.room.encryption", "", "$x4", "@bob:example.org", "{\"algorithm\":\"\"}"));
	g_assert_cmpuint(warnings, ==, 4);
	g_assert_true(matrix_room_is_encrypted(r));
	g_assert_cmpstr(matrix_room_get_encryption_algorithm(r), ==, "m.megolm.v1.aes-sha2");
	g_assert_cmpstr(matrix_event_get_event_id(matrix_room_get_state_event(r, "m.room.encryption", "")), ==, "$enc");

	/* Redacting the encryption event strips it but leaves the room encrypted. */
	feed_room(&f, NULL, NULL,
		"{\"type\":\"m.room.redaction\",\"event_id\":\"$red\",\"sender\":\"@alice:example.org\","
		"\"origin_server_ts\":5,\"content\":{\"redacts\":\"$enc\"}}");
	g_assert_true(matrix_room_is_encrypted(r));

	/* The persisted state stays the original event (refusals never
	 * reach the store), and a restored room is encrypted. */
	{
		g_autofree gchar *stored = NULL;
		g_autoptr(MatrixHttp) http = NULL;
		g_autoptr(MatrixClient) restored = NULL;

		stored = matrix_store_get_state_event(f.store, ROOM, "m.room.encryption", "", &error);
		g_assert_no_error(error);
		g_assert_nonnull(strstr(stored, "$enc"));
		http = mock_http_new(f.mock);
		restored = matrix_client_new(http, NULL, f.store);
		g_assert_true(matrix_client_load_from_store(restored, &error));
		g_assert_true(matrix_room_is_encrypted(matrix_client_get_room(restored, ROOM)));
	}

	/* The API refuses to disable or change it: no request is made. */
	disable = json_object_new();
	matrix_room_send_state_event_async(r, "m.room.encryption", "", disable, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_room_send_state_event_finish(r, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, 0);
	g_clear_error(&error);
	g_clear_object(&result);

	/* Enabling again is a no-op success. */
	matrix_room_enable_encryption_async(r, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_enable_encryption_finish(r, result, &error));
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, 0);
	teardown(&f);
}

/* ── Relations ───────────────────────────────────────────────────────── */

static void
test_relations(void)
{
	RoomFixture f;
	MatrixTimeline *timeline;
	MatrixEvent *orig;
	MatrixEvent *other;
	MatrixReactionSummary *reactions;
	g_auto(GStrv) keys = NULL;

	setup(&f, NULL);
	feed_room(&f, NULL,
		STATE("m.room.create", "", "$c", "@alice:example.org", "{\"room_version\":\"11\"}") ","
		STATE("m.room.power_levels", "", "$pl", "@alice:example.org", "{\"users\":{\"@mod:example.org\":50},\"redact\":50}"),
		MSG("$orig", "@bob:example.org", "100", TEXT("original")) ","
		MSG("$other", "@carol:example.org", "101", TEXT("carol says")) ","
		/* Edits: a valid one, a later valid one, one by an impostor, one
		 * without usable new content. */
		MSG("$e1", "@bob:example.org", "110", "{\"msgtype\":\"m.text\",\"body\":\"* v1\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"v1\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$orig\"}}") ","
		MSG("$e2", "@bob:example.org", "120", "{\"msgtype\":\"m.text\",\"body\":\"* v2\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"v2\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$orig\"}}") ","
		MSG("$e3", "@mallory:example.org", "130", "{\"msgtype\":\"m.text\",\"body\":\"* pwned\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"pwned\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$orig\"}}") ","
		MSG("$e4", "@bob:example.org", "140", "{\"msgtype\":\"m.text\",\"body\":\"* bad\",\"m.new_content\":\"nope\",\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$orig\"}}") ","
		/* Reactions: two users, one duplicate. */
		"{\"type\":\"m.reaction\",\"event_id\":\"$r1\",\"sender\":\"@carol:example.org\",\"origin_server_ts\":150,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$orig\",\"key\":\"🥓\"}}},"
		"{\"type\":\"m.reaction\",\"event_id\":\"$r2\",\"sender\":\"@dave:example.org\",\"origin_server_ts\":151,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$orig\",\"key\":\"🥓\"}}},"
		"{\"type\":\"m.reaction\",\"event_id\":\"$r3\",\"sender\":\"@dave:example.org\",\"origin_server_ts\":152,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$orig\",\"key\":\"🥓\"}}},"
		"{\"type\":\"m.reaction\",\"event_id\":\"$r4\",\"sender\":\"@dave:example.org\",\"origin_server_ts\":153,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$orig\",\"key\":\"🧈\"}}}");

	timeline = matrix_room_get_timeline(room(&f));
	/* Only $orig and $other are list items. */
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 2);
	orig = matrix_timeline_lookup_event(timeline, "$orig");
	other = matrix_timeline_lookup_event(timeline, "$other");
	g_assert_cmpstr(matrix_event_get_event_id(matrix_event_get_replacement(orig)), ==, "$e2");
	g_assert_cmpstr(matrix_message_event_get_body(MATRIX_MESSAGE_EVENT(orig)), ==, "v2");
	reactions = matrix_event_get_reactions(orig);
	g_assert_cmpuint(matrix_reaction_summary_get_count(reactions, "🥓"), ==, 2);
	g_assert_cmpuint(matrix_reaction_summary_get_count(reactions, "🧈"), ==, 1);
	g_assert_true(matrix_reaction_summary_has_reacted(reactions, "🥓", "@carol:example.org"));
	g_assert_cmpstr(matrix_reaction_summary_get_reaction_event_id(reactions, "🧈", "@dave:example.org"), ==, "$r4");
	keys = matrix_reaction_summary_get_keys(reactions);
	g_assert_cmpuint(g_strv_length(keys), ==, 2);
	g_assert_cmpstr(keys[0], ==, "🥓");

	/* Redactions: the latest edit (falls back to the earlier one), a
	 * reaction (count drops), and an unauthorised redaction (ignored). */
	feed_room(&f, NULL, NULL,
		"{\"type\":\"m.room.redaction\",\"event_id\":\"$x1\",\"sender\":\"@bob:example.org\",\"origin_server_ts\":200,\"content\":{\"redacts\":\"$e2\"}},"
		"{\"type\":\"m.room.redaction\",\"event_id\":\"$x2\",\"sender\":\"@dave:example.org\",\"origin_server_ts\":201,\"content\":{\"redacts\":\"$r2\"}},"
		"{\"type\":\"m.room.redaction\",\"event_id\":\"$x3\",\"sender\":\"@mallory:example.org\",\"origin_server_ts\":202,\"content\":{\"redacts\":\"$other\"}}");
	g_assert_cmpstr(matrix_message_event_get_body(MATRIX_MESSAGE_EVENT(orig)), ==, "v1");
	g_assert_cmpuint(matrix_reaction_summary_get_count(matrix_event_get_reactions(orig), "🥓"), ==, 1);
	g_assert_false(matrix_event_is_redacted(other));

	/* A moderator may redact others; the content is stripped. */
	feed_room(&f, NULL, NULL,
		"{\"type\":\"m.room.redaction\",\"event_id\":\"$x4\",\"sender\":\"@mod:example.org\",\"origin_server_ts\":203,\"content\":{\"redacts\":\"$orig\"}}");
	g_assert_true(matrix_event_is_redacted(orig));
	g_assert_null(matrix_message_event_get_body(MATRIX_MESSAGE_EVENT(orig)));
	g_assert_null(matrix_event_get_reactions(orig));
	g_assert_false(matrix_event_is_edited(orig));
	g_assert_cmpuint(json_object_get_size(matrix_event_get_content(orig)), ==, 0);

	/* The stored copy is stripped too. */
	{
		g_auto(GStrv) rows = NULL;
		guint i;

		rows = matrix_store_get_timeline(f.store, ROOM, G_MAXINT64, 100, NULL, NULL);
		for (i = 0; rows[i] != NULL; i++)
			if (strstr(rows[i], "\"$orig\"") != NULL && strstr(rows[i], "\"m.room.message\"") != NULL)
				g_assert_null(strstr(rows[i], "original"));
	}
	teardown(&f);
}

/* ── Edits of encrypted events ───────────────────────────────────────── */

#define ENCRYPTED(id, sender, ts) \
	"{\"type\":\"m.room.encrypted\",\"event_id\":\"" id "\",\"sender\":\"" sender "\",\"origin_server_ts\":" ts \
	",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"sender_key\":\"sk\",\"session_id\":\"sid\"," \
	"\"ciphertext\":\"AwgA\",\"device_id\":\"BOBDEV\"}}"
#define EDIT_CONTENT(body, target) \
	"{\"msgtype\":\"m.text\",\"body\":\"* " body "\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"" body \
	"\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"" target "\"}}"

/* Attaches a plaintext to an encrypted timeline event, as the E2EE layer
 * does when its key arrives. */
static void
decrypt_as(
	MatrixTimeline *timeline,
	const gchar    *event_id,
	const gchar    *plain_json
){
	g_autoptr(MatrixEvent) plain = NULL;
	g_autoptr(GError) error = NULL;
	MatrixEvent *event;

	event = matrix_timeline_lookup_event(timeline, event_id);
	g_assert_nonnull(event);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(event));
	plain = matrix_event_new_from_string(plain_json, ROOM, &error);
	g_assert_no_error(error);
	matrix_encrypted_event_set_decrypted(MATRIX_ENCRYPTED_EVENT(event), plain);
}

/*
 * An edit of an encrypted message must be encrypted itself (a cleartext
 * m.replace is ignored, however new), and an encrypted edit that
 * decrypts before its target is kept until the target decrypts, then
 * applied; the replacement's envelope is the encrypted edit, which
 * carries the edit's own verification.
 */
static void
test_edits_encrypted(void)
{
	RoomFixture f;
	MatrixTimeline *timeline;
	MatrixEvent *target;
	MatrixEvent *envelope;

	setup(&f, NULL);
	feed_room(&f, NULL,
		STATE("m.room.create", "", "$c", "@alice:example.org", "{\"room_version\":\"11\"}"),
		ENCRYPTED("$enc", "@bob:example.org", "100") ","
		/* a cleartext "edit" of the encrypted message, while it is unreadable */
		MSG("$pe1", "@bob:example.org", "110", EDIT_CONTENT("forged early", "$enc")) ","
		ENCRYPTED("$ee", "@bob:example.org", "120"));
	timeline = matrix_room_get_timeline(room(&f));
	target = matrix_timeline_lookup_event(timeline, "$enc");

	/* The edit decrypts first: its target is still unreadable. */
	decrypt_as(timeline, "$ee",
		MSG("$ee", "@bob:example.org", "120", EDIT_CONTENT("real edit", "$enc")));
	g_assert_null(matrix_event_get_replacement(target));

	/* The target decrypts late: the kept edit applies now. */
	decrypt_as(timeline, "$enc", MSG("$enc", "@bob:example.org", "100", TEXT("original")));
	g_assert_nonnull(matrix_event_get_replacement(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(target))));
	g_assert_cmpstr(matrix_message_event_get_body(
		MATRIX_MESSAGE_EVENT(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(target)))), ==, "real edit");
	envelope = matrix_event_get_replacement_envelope(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(target)));
	g_assert_nonnull(envelope);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(envelope));
	g_assert_cmpstr(matrix_event_get_event_id(envelope), ==, "$ee");

	/* A newer cleartext edit from the same sender is still refused. */
	feed_room(&f, NULL, NULL, MSG("$pe2", "@bob:example.org", "300", EDIT_CONTENT("forged late", "$enc")));
	g_assert_cmpstr(matrix_message_event_get_body(
		MATRIX_MESSAGE_EVENT(matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(target)))), ==, "real edit");
	g_assert_true(matrix_event_get_replacement_envelope(
		matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(target))) == envelope);
	teardown(&f);
}

/* ── Ephemeral, tags, receipts and invites ───────────────────────────── */

static void
test_misc_state(void)
{
	RoomFixture f;
	MatrixRoom *r;
	g_auto(GStrv) children = NULL;
	g_auto(GStrv) parents = NULL;

	setup(&f, NULL);
	feed_room(&f, NULL,
		STATE("m.room.create", "", "$c", "@alice:example.org", "{\"type\":\"m.space\"}") ","
		STATE("m.space.child", "!child1:example.org", "$sc1", "@alice:example.org", "{\"via\":[\"example.org\"]}") ","
		STATE("m.space.child", "!child2:example.org", "$sc2", "@alice:example.org", "{\"via\":[]}") ","
		STATE("m.space.child", "not-a-room", "$sc3", "@alice:example.org", "{\"via\":[\"example.org\"]}") ","
		STATE("m.space.parent", "!parent:example.org", "$sp", "@alice:example.org", "{\"via\":[\"example.org\"]}") ","
		STATE("m.room.tombstone", "", "$t", "@alice:example.org", "{\"replacement_room\":\"!new:example.org\",\"body\":\"moved\"}") ","
		STATE("m.room.history_visibility", "", "$hv", "@alice:example.org", "{\"history_visibility\":\"joined\"}") ","
		STATE("m.room.guest_access", "", "$ga", "@alice:example.org", "{\"guest_access\":\"can_join\"}") ","
		STATE("m.room.avatar", "", "$av", "@alice:example.org", "{\"url\":\"javascript:alert(1)\"}"),
		NULL);
	r = room(&f);
	g_assert_true(matrix_room_is_space(r));
	children = matrix_room_get_space_children(r);
	g_assert_cmpuint(g_strv_length(children), ==, 1);
	g_assert_cmpstr(children[0], ==, "!child1:example.org");
	parents = matrix_room_get_space_parents(r);
	g_assert_cmpstr(parents[0], ==, "!parent:example.org");
	g_assert_cmpstr(matrix_room_get_tombstone_replacement(r), ==, "!new:example.org");
	g_assert_cmpstr(matrix_room_get_tombstone_body(r), ==, "moved");
	g_assert_cmpint(matrix_room_get_history_visibility(r), ==, MATRIX_HISTORY_VISIBILITY_JOINED);
	g_assert_cmpint(matrix_room_get_guest_access(r), ==, MATRIX_GUEST_ACCESS_CAN_JOIN);
	g_assert_null(matrix_room_get_avatar_url(r));

	/* Removing a child (empty via). */
	feed_room(&f, NULL, STATE("m.space.child", "!child1:example.org", "$sc4", "@alice:example.org", "{}"), NULL);
	g_clear_pointer(&children, g_strfreev);
	children = matrix_room_get_space_children(r);
	g_assert_cmpuint(g_strv_length(children), ==, 0);

	/* Tags with hostile shapes, low priority, receipts replacing older ones. */
	feed(&f, "{\"next_batch\":\"y\",\"rooms\":{\"join\":{\"" ROOM "\":{"
	         "\"account_data\":{\"events\":[{\"type\":\"m.tag\",\"content\":{\"tags\":{\"m.lowpriority\":{},\"u.work\":{\"order\":\"x\"}}}}]},"
	         "\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{\"$a\":{\"m.read\":{\"@bob:example.org\":{\"ts\":1}}}}},"
	         "{\"type\":\"m.receipt\",\"content\":{\"$b\":{\"m.read\":{\"@bob:example.org\":{\"ts\":2,\"thread_id\":\"main\"}}}}},"
	         "{\"type\":\"m.typing\",\"content\":{\"user_ids\":\"everyone\"}}]}}}}}");
	g_assert_true(matrix_room_is_low_priority(r));
	g_assert_true(matrix_room_has_tag(r, "u.work"));
	g_assert_false(matrix_room_is_favourite(r));
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@bob:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$a");
	{
		g_auto(GStrv) typing = NULL;

		typing = matrix_room_get_typing_user_ids(r);
		g_assert_cmpuint(g_strv_length(typing), ==, 0);
	}
	teardown(&f);
}

/*
 * VENTURE #815: with 20000 receipts held, the sync path broke out of its
 * loop before it looked the key up, so a user already in the table could
 * never move their receipt again.  A full table refuses new keys only.
 */
static void
test_receipt_cap_updates(void)
{
	RoomFixture f;
	MatrixRoom *r;
	GString *json;
	guint i;

	setup(&f, NULL);
	feed_room(&f, NULL, STATE("m.room.create", "", "$c", "@alice:example.org", "{}"), NULL);
	r = room(&f);

	/* bob plus 19999 others: the table is exactly full. */
	json = g_string_new("{\"next_batch\":\"y\",\"rooms\":{\"join\":{\"" ROOM "\":{"
	                    "\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{\"$a\":{\"m.read\":{"
	                    "\"@bob:example.org\":{\"ts\":1}");
	for (i = 1; i < 20000; i++)
		g_string_append_printf(json, ",\"@u%u:example.org\":{\"ts\":1}", i);
	g_string_append(json, "}}}}]}}}}}");
	feed(&f, json->str);
	g_string_free(json, TRUE);
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@bob:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$a");

	/* bob moves on; a newcomer is refused. */
	feed(&f, "{\"next_batch\":\"z\",\"rooms\":{\"join\":{\"" ROOM "\":{"
	         "\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{\"$b\":{\"m.read\":{"
	         "\"@new:example.org\":{\"ts\":2},\"@bob:example.org\":{\"ts\":2}}}}}]}}}}}");
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@bob:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$b");
	g_assert_null(matrix_room_get_user_receipt(r, "@new:example.org", MATRIX_RECEIPT_TYPE_READ));

	/* our own receipts are never refused, even a new kind: the unread
	 * counts start at them */
	feed(&f, "{\"next_batch\":\"zz\",\"rooms\":{\"join\":{\"" ROOM "\":{"
	         "\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{\"$b\":{\"m.read.private\":{"
	         "\"@alice:example.org\":{\"ts\":3}}}}}]}}}}}");
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ_PRIVATE), ==,
	                "$b");
	teardown(&f);
}

/* ── Pagination ──────────────────────────────────────────────────────── */

#define MESSAGES_PATH "/_matrix/client/v3/rooms/" ROOM "/messages"

static void
test_pagination(void)
{
	RoomFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	MatrixTimeline *timeline;
	g_autoptr(MatrixEvent) first = NULL;
	const MockRequest *request;
	MatrixRoom *r;

	setup(&f, NULL);
	feed(&f, "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":true,\"prev_batch\":\"p1\","
	         "\"events\":[" MSG("$m3", "@bob:example.org", "300", TEXT("three")) ","
	         "{\"type\":\"m.room.redaction\",\"event_id\":\"$red\",\"sender\":\"@bob:example.org\",\"origin_server_ts\":301,\"content\":{\"redacts\":\"$m1\"}}]}}}}}");
	r = room(&f);
	timeline = matrix_room_get_timeline(r);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 1);
	g_assert_true(matrix_timeline_can_paginate_backwards(timeline));

	/* Page 1: newest first, with a lazy-loaded member and a malformed
	 * event; the redaction parked earlier applies to $m1 on arrival. */
	mock_homeserver_add_response(f.mock, "GET", MESSAGES_PATH, 200,
		"{\"start\":\"p1\",\"end\":\"p0\",\"chunk\":["
		MSG("$m2", "@zed:example.org", "200", TEXT("two")) ","
		"{\"type\":\"m.room.message\",\"event_id\":\"$bad\"},"
		MSG("$m1", "@bob:example.org", "100", TEXT("one secret")) ","
		MSG("$m3", "@bob:example.org", "300", TEXT("dup")) "],"
		"\"state\":[" MEMBER("@zed:example.org", NAMED("Zed"), "join", "$zm") "]}", NULL, NULL);
	matrix_timeline_paginate_backwards_async(timeline, 20, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_timeline_paginate_backwards_finish(timeline, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, MESSAGES_PATH);
	g_assert_nonnull(strstr(request->query, "dir=b"));
	g_assert_nonnull(strstr(request->query, "from=p1"));
	g_assert_nonnull(strstr(request->query, "limit=20"));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 3);
	first = g_list_model_get_item(G_LIST_MODEL(timeline), 0);
	g_assert_cmpstr(matrix_event_get_event_id(first), ==, "$m1");
	g_assert_true(matrix_event_is_redacted(first));
	g_assert_cmpstr(matrix_room_member_get_display_name(matrix_room_get_member(r, "@zed:example.org")), ==, "Zed");
	g_assert_true(matrix_timeline_can_paginate_backwards(timeline));

	/* Page 2: no end token means the start of the room. */
	mock_homeserver_add_response(f.mock, "GET", MESSAGES_PATH, 200, "{\"start\":\"p0\",\"chunk\":[]}", NULL, NULL);
	matrix_timeline_paginate_backwards_async(timeline, 20, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_timeline_paginate_backwards_finish(timeline, result, &error));
	g_clear_object(&result);
	g_assert_false(matrix_timeline_can_paginate_backwards(timeline));

	/* Nothing older: a no-op success without a request. */
	matrix_timeline_paginate_backwards_async(timeline, 20, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_timeline_paginate_backwards_finish(timeline, result, &error));
	g_assert_cmpuint(mock_homeserver_count(f.mock, MESSAGES_PATH), ==, 2);
	teardown(&f);
}

/* Holds the first request open for the test to answer; later ones get an empty page. */
typedef struct
{
	SoupServerMessage *held;
	guint              seen;
} HoldOnce;

static void
hold_first_request(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	HoldOnce *hold = user_data;
	static const gchar empty[] = "{\"chunk\":[]}";

	(void)mock;
	(void)request;
	if (hold->seen++ == 0)
	{
		soup_server_message_pause(msg);
		hold->held = g_object_ref(msg);
		return;
	}
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, empty, strlen(empty));
}

/*
 * A server that starts over (an expired sliding sync position) sends the
 * newest events again, as a limited batch.  The store knew them and kept
 * them in front of the new gap marker, so the next start, which reads
 * back from the newest entry to the marker, showed none of them, and
 * the gap's token continues before them: they were nowhere.
 */
static void
check_resent_after_gap(
	const gchar *path
){
	RoomFixture f;
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(MatrixClient) restored = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(GError) error = NULL;
	MatrixTimeline *timeline;
	const gchar *ids[] = { "$m2", "$m3", "$m4" };
	guint i;

	if (path != NULL)
	{
		guint8 bytes[MATRIX_STORE_KEY_LEN];

		memset(bytes, 0x51, sizeof(bytes));
		key = matrix_secure_bytes_new(bytes, sizeof(bytes));
		store = MATRIX_STORE(matrix_store_sql_new(path, key, &error));
		g_assert_no_error(error);
	}
	setup(&f, store);
	feed_room(&f, NULL, MEMBER("@alice:example.org", "", "join", "$a"),
	          MSG("$m1", "@bob:example.org", "100", TEXT("1")) "," MSG("$m2", "@bob:example.org", "200", TEXT("2")) ","
	          MSG("$m3", "@bob:example.org", "300", TEXT("3")));
	/* two known events and one that is new; and the same once more, when
	 * all are known */
	for (i = 0; i < 2; i++)
		feed(&f, "{\"next_batch\":\"t\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":true,\"prev_batch\":\"p\","
	         "\"events\":[" MSG("$m2", "@bob:example.org", "200", TEXT("2")) ","
	         MSG("$m3", "@bob:example.org", "300", TEXT("3")) "," MSG("$m4", "@bob:example.org", "400", TEXT("4"))
	         "]}}}}}");

	if (path != NULL)
	{
		/* a real restart: the store is closed, and read from the disk */
		g_clear_object(&f.client);
		g_clear_object(&f.store);
		g_clear_object(&store);
		matrix_store_sql_wait_closed_internal(path);
		f.store = MATRIX_STORE(matrix_store_sql_new(path, key, &error));
		g_assert_no_error(error);
	}
	http = mock_http_new(f.mock);
	restored = matrix_client_new(http, NULL, f.store);
	session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "tok");
	matrix_client_set_session(restored, session, NULL);
	g_assert_true(matrix_client_load_from_store(restored, &error));
	g_assert_no_error(error);
	timeline = matrix_room_get_timeline(matrix_client_get_room(restored, ROOM));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, G_N_ELEMENTS(ids));
	for (i = 0; i < G_N_ELEMENTS(ids); i++)
	{
		g_autoptr(MatrixEvent) event = g_list_model_get_item(G_LIST_MODEL(timeline), i);

		g_assert_cmpstr(matrix_event_get_event_id(event), ==, ids[i]);
	}
	teardown(&f);
}

static void
test_resent_after_gap(void)
{
	check_resent_after_gap(NULL);
}

/* The store clients use: batches, and a writer thread. */
static void
test_resent_after_gap_sql(void)
{
	g_autofree gchar *base = g_dir_make_tmp("matrix-room-XXXXXX", NULL);
	g_autofree gchar *path = NULL;

	g_assert_nonnull(base);
	path = g_build_filename(base, "state", "store.db", NULL);
	check_resent_after_gap(path);
}

/*
 * A store of the application's own may lack remove_timeline_event(): a
 * limited batch is applied all the same, and its events keep their old
 * places in the store.
 */
static void
test_resent_without_remove(void)
{
	RoomFixture f;
	g_autoptr(GError) error = NULL;
	g_auto(GStrv) stored = NULL;
	MatrixStoreInterface *iface;
	MatrixStoreInterface saved;
	MatrixTimeline *timeline;
	const gchar *ids[] = { "$m1", "$m2" };
	guint i;

	setup(&f, NULL);
	iface = MATRIX_STORE_GET_IFACE(f.store);
	saved = *iface;
	iface->remove_timeline_event = NULL;
	g_assert_false(matrix_store_remove_timeline_event(f.store, ROOM, "$m1", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);

	feed_room(&f, NULL, MEMBER("@alice:example.org", "", "join", "$a"),
	          MSG("$m1", "@bob:example.org", "100", TEXT("1")));
	/* feed() asserts that the sync is processed without an error */
	feed(&f, "{\"next_batch\":\"t\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":true,\"prev_batch\":\"p\","
	         "\"events\":[" MSG("$m1", "@bob:example.org", "100", TEXT("1")) ","
	         MSG("$m2", "@bob:example.org", "200", TEXT("2")) "]}}}}}");
	*iface = saved;

	timeline = matrix_room_get_timeline(room(&f));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, G_N_ELEMENTS(ids));
	for (i = 0; i < G_N_ELEMENTS(ids); i++)
	{
		g_autoptr(MatrixEvent) event = g_list_model_get_item(G_LIST_MODEL(timeline), i);

		g_assert_cmpstr(matrix_event_get_event_id(event), ==, ids[i]);
	}
	/* $m1, the gap marker, $m2 */
	stored = matrix_store_get_timeline(f.store, ROOM, G_MAXINT64, 10, NULL, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(g_strv_length(stored), ==, 3);
	g_assert_nonnull(strstr(stored[0], "$m1"));
	g_assert_nonnull(strstr(stored[1], "org.matrix-glib.timeline_gap"));
	g_assert_nonnull(strstr(stored[2], "$m2"));
	teardown(&f);
}

/*
 * VENTURE #807: a back-pagination in flight across a limited sync.  The
 * sync reset the list and set the gap's prev_batch; the old page then
 * prepended events from before the gap and replaced the token with its
 * own end, so the gap was never filled.  The stale page is dropped.
 */
static void
test_pagination_across_gap(void)
{
	RoomFixture f;
	g_autoptr(GError) error = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(MatrixEvent) first = NULL;
	HoldOnce hold = { NULL, 0 };
	MatrixTimeline *timeline;
	const MockRequest *request;
	gint64 until;
	const gchar *page;

	setup(&f, NULL);
	feed(&f, "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":true,\"prev_batch\":\"old\","
	         "\"events\":[" MSG("$a2", "@bob:example.org", "200", TEXT("a2")) "]}}}}}");
	timeline = matrix_room_get_timeline(room(&f));

	/* The page from "old" is held until a new gap has arrived. */
	mock_homeserver_add_handler(f.mock, "GET", MESSAGES_PATH, hold_first_request, &hold);
	matrix_timeline_paginate_backwards_async(timeline, 20, NULL, mock_store_result, &result);
	until = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (hold.held == NULL && g_get_monotonic_time() < until)
		g_main_context_iteration(NULL, TRUE);
	g_assert_nonnull(hold.held);

	feed(&f, "{\"next_batch\":\"t\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":true,\"prev_batch\":\"gap\","
	         "\"events\":[" MSG("$b2", "@bob:example.org", "900", TEXT("b2")) "]}}}}}");

	page = "{\"start\":\"old\",\"end\":\"older\",\"chunk\":[" MSG("$a1", "@bob:example.org", "100", TEXT("a1")) "]}";
	soup_server_message_set_status(hold.held, 200, NULL);
	soup_server_message_set_response(hold.held, "application/json", SOUP_MEMORY_COPY, page, strlen(page));
	soup_server_message_unpause(hold.held);
	g_clear_object(&hold.held);
	mock_await(&result);
	g_assert_true(matrix_timeline_paginate_backwards_finish(timeline, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);

	/* Only the post-gap event; nothing from before the gap. */
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 1);
	first = g_list_model_get_item(G_LIST_MODEL(timeline), 0);
	g_assert_cmpstr(matrix_event_get_event_id(first), ==, "$b2");
	g_assert_null(matrix_timeline_lookup_event(timeline, "$a1"));

	/* The next page continues from the new gap, not the old page's end. */
	matrix_timeline_paginate_backwards_async(timeline, 20, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_timeline_paginate_backwards_finish(timeline, result, &error));
	g_assert_no_error(error);
	request = mock_homeserver_last(f.mock, MESSAGES_PATH);
	g_assert_nonnull(strstr(request->query, "from=gap"));
	g_assert_cmpuint(hold.seen, ==, 2);
	teardown(&f);
}

/* A restored client with the same session over @store. */
static MatrixClient *
restore_client(
	RoomFixture *f
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GError) error = NULL;
	MatrixClient *restored;

	http = mock_http_new(f->mock);
	restored = matrix_client_new(http, NULL, f->store);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(restored, session, NULL));
	g_assert_true(matrix_client_load_from_store(restored, &error));
	g_assert_no_error(error);
	return restored;
}

#define BOB_MSG(id, ts) "{\"type\":\"m.room.message\",\"event_id\":\"" id "\",\"sender\":\"@bob:example.org\"," \
	"\"origin_server_ts\":" ts ",\"content\":{\"msgtype\":\"m.text\",\"body\":\"hi\"}}"

/*
 * Our own read receipts survive a restart: an incremental sync never
 * sends an old receipt again, and an encrypted room counts its unread
 * messages locally from the receipt.  Without it, every message in the
 * restored timeline came back unread.  The receipt is stored as soon as
 * the server takes it (the user may quit before the next sync) and when
 * a sync brings one; other users' receipts are not stored.
 */
static void
test_own_receipts_restored(void)
{
	RoomFixture f;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixClient) first = NULL;
	g_autoptr(MatrixClient) second = NULL;
	MatrixRoom *r;
	guint notifications = 99;

	setup(&f, NULL);
	feed(&f, "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	         "{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$c\",\"sender\":\"@alice:example.org\","
	         "\"origin_server_ts\":1,\"content\":{\"room_version\":\"11\"}},"
	         "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$enc\",\"sender\":\"@alice:example.org\","
	         "\"origin_server_ts\":1,\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}]},"
	         "\"timeline\":{\"events\":[" BOB_MSG("$b1", "2") "," BOB_MSG("$b2", "3") "]},"
	         "\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{\"$b1\":{\"m.read\":{"
	         "\"@bob:example.org\":{\"ts\":5}}}}}]}}}}}");
	r = matrix_client_get_room(f.client, ROOM);
	g_assert_true(matrix_room_is_encrypted(r));
	g_assert_true(matrix_room_compute_unread_counts(r, NULL, &notifications, NULL) == FALSE);
	g_assert_cmpuint(notifications, ==, 2);

	/* 1. the read markers the server took: stored before any sync */
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/rooms/" ROOM "/read_markers", 200, "{}",
	                             NULL, NULL);
	matrix_room_set_fully_read_async(r, "$b2", "$b2", MATRIX_RECEIPT_TYPE_READ_PRIVATE, NULL, mock_store_result,
	                                 &result);
	mock_await(&result);
	g_assert_true(matrix_room_set_fully_read_finish(r, result, &error));
	g_assert_no_error(error);
	first = restore_client(&f);
	r = matrix_client_get_room(first, ROOM);
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ_PRIVATE), ==,
	                "$b2");
	notifications = 99;
	g_assert_true(matrix_room_compute_unread_counts(r, NULL, &notifications, NULL));
	g_assert_cmpuint(notifications, ==, 0);
	/* other users' receipts are not kept */
	g_assert_null(matrix_room_get_user_receipt(r, "@bob:example.org", MATRIX_RECEIPT_TYPE_READ));

	/* 2. a receipt a sync brings (read on another device) is stored too;
	 *    what came after it is still unread after a restart */
	feed(&f, "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"" ROOM "\":{"
	         "\"timeline\":{\"events\":[" BOB_MSG("$b3", "6") "," BOB_MSG("$b4", "7") "]},"
	         "\"ephemeral\":{\"events\":[{\"type\":\"m.receipt\",\"content\":{\"$b3\":{\"m.read\":{"
	         "\"@alice:example.org\":{\"ts\":8}}}}}]}}}}}");
	second = restore_client(&f);
	r = matrix_client_get_room(second, ROOM);
	g_assert_cmpstr(matrix_room_get_user_receipt(r, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$b3");
	notifications = 99;
	g_assert_true(matrix_room_compute_unread_counts(r, NULL, &notifications, NULL));
	g_assert_cmpuint(notifications, ==, 1);
	teardown(&f);
}

/*
 * A room with more state event types than one store value could list:
 * the sync still commits (it was refused, and came back for ever, for
 * every room), and a restart reads all of the state back.
 */
static void
test_state_types_unbounded(void)
{
	RoomFixture f;
	g_autoptr(GString) sync = NULL;
	g_autoptr(MatrixClient) restored = NULL;
	g_autofree gchar *summary = NULL;
	g_autofree gchar *last_type = NULL;
	g_autofree gchar *filler = NULL;
	MatrixRoom *r;
	guint n;
	guint i;

	/* each type costs six bytes per control character once serialised */
	n = MATRIX_STORE_MAX_VALUE / (200 * 6) + 10;
	filler = g_malloc(200 * 6 + 1);
	for (i = 0; i < 200; i++)
		memcpy(filler + i * 6, "\\u0001", 6);
	filler[200 * 6] = '\0';
	sync = g_string_new("{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":["
	                    STATE("m.room.name", "", "$n", "@alice:example.org", "{\"name\":\"Big\"}"));
	for (i = 0; i < n; i++)
		g_string_append_printf(sync, ",{\"type\":\"t%u.%s\",\"state_key\":\"\",\"event_id\":\"$s%u\","
		                       "\"sender\":\"@bob:example.org\",\"origin_server_ts\":1,\"content\":{}}", i, filler, i);
	g_string_append(sync, "]}}}}}");

	setup(&f, NULL);
	feed(&f, sync->str);   /* asserts success */
	r = room(&f);
	g_assert_cmpstr(matrix_room_get_display_name(r), ==, "Big");
	summary = matrix_store_get_value(f.store, MATRIX_STORE_KEY_ROOM_PREFIX ROOM, NULL);
	g_assert_nonnull(summary);
	g_assert_cmpuint(strlen(summary), <, 4096);

	restored = restore_client(&f);
	r = matrix_client_get_room(restored, ROOM);
	g_assert_cmpstr(matrix_room_get_display_name(r), ==, "Big");
	{
		g_autofree gchar *raw = g_strnfill(200, '\x01');

		last_type = g_strdup_printf("t%u.%s", n - 1, raw);
	}
	g_assert_nonnull(matrix_room_get_state_event(r, last_type, ""));
	teardown(&f);
}

/* An invite's stripped state, as rooms.invite.ROOM gives it. */
#define INVITE_SYNC(batch, events) \
	"{\"next_batch\":\"" batch "\",\"rooms\":{\"invite\":{\"" ROOM "\":{\"invite_state\":{\"events\":[" \
	events "]}}}}}"
#define STRIPPED(type, key, sender, content) \
	"{\"type\":\"" type "\",\"state_key\":\"" key "\",\"sender\":\"" sender "\",\"content\":" content "}"

/*
 * matrix_room_get_invite_sender(): the sender of the own user's invite in
 * the stripped state -- not another member's, not a malformed sender --
 * the same after a restart, and gone once the room is joined.
 */
static void
test_invite_sender(void)
{
	RoomFixture f;
	g_autoptr(MatrixClient) restored = NULL;
	MatrixRoom *r;

	setup(&f, NULL);

	/* Somebody else's invite first, then ours: ours counts. */
	feed(&f, INVITE_SYNC("s1",
		STRIPPED("m.room.name", "", "@mallory:evil.example", "{\"name\":\"Party\"}") ","
		STRIPPED("m.room.member", "@bob:example.org", "@mallory:evil.example", "{\"membership\":\"invite\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}")));
	r = room(&f);
	g_assert_cmpint(matrix_room_get_membership(r), ==, MATRIX_MEMBERSHIP_INVITE);
	g_assert_cmpstr(matrix_room_get_invite_sender(r), ==, "@carol:example.org");

	/* Restored from the store, before any network: the same. */
	restored = restore_client(&f);
	g_assert_cmpstr(matrix_room_get_invite_sender(matrix_client_get_room(restored, ROOM)), ==,
	                "@carol:example.org");

	/* An invite whose own member event has no valid sender names nobody;
	 * one with only another user's member event neither. */
	feed(&f, INVITE_SYNC("s2",
		STRIPPED("m.room.member", "@alice:example.org", "not a user", "{\"membership\":\"invite\"}")));
	g_assert_null(matrix_room_get_invite_sender(r));
	feed(&f, INVITE_SYNC("s3",
		STRIPPED("m.room.member", "@bob:example.org", "@carol:example.org", "{\"membership\":\"invite\"}")));
	g_assert_null(matrix_room_get_invite_sender(r));
	/* The own member event says something other than invite. */
	feed(&f, INVITE_SYNC("s4",
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"join\"}")));
	g_assert_null(matrix_room_get_invite_sender(r));

	/*
	 * #705: the inviting server planted an own-user invite naming a
	 * listed user; the invite the homeserver authenticated comes last and
	 * names somebody else.  Only the last element is read: the real one.
	 */
	feed(&f, INVITE_SYNC("s4a",
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@mallory:evil.example", "{\"membership\":\"invite\"}")));
	g_assert_cmpstr(matrix_room_get_invite_sender(r), ==, "@mallory:evil.example");
	feed(&f, INVITE_SYNC("s4b",
		STRIPPED("m.room.member", "@alice:example.org", "@mallory:evil.example", "{\"membership\":\"invite\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}")));
	g_assert_cmpstr(matrix_room_get_invite_sender(r), ==, "@carol:example.org");
	/* The last element is the own user's, but not an invite: nobody. */
	feed(&f, INVITE_SYNC("s4d",
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"leave\"}")));
	g_assert_null(matrix_room_get_invite_sender(r));
	/* The last element is not a member event at all: nobody. */
	feed(&f, INVITE_SYNC("s4e",
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}") ","
		STRIPPED("m.room.name", "", "@carol:example.org", "{\"name\":\"Last\"}")));
	g_assert_null(matrix_room_get_invite_sender(r));

	/*
	 * #705, the bypass of a capped scan: 1001 forged own-user invites
	 * from a listed user, then the real one from somebody else.  The real
	 * one is the answer, and again after a restore.
	 */
	{
		g_autoptr(GString) json = g_string_new("{\"next_batch\":\"s4f\",\"rooms\":{\"invite\":{\"" ROOM
		                                       "\":{\"invite_state\":{\"events\":[");
		g_autoptr(MatrixClient) again = NULL;
		guint i;

		for (i = 0; i < 1001; i++)
			g_string_append(json, STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org",
			                               "{\"membership\":\"invite\"}") ",");
		g_string_append(json, STRIPPED("m.room.member", "@alice:example.org", "@mallory:evil.example",
		                               "{\"membership\":\"invite\"}") "]}}}}}");
		feed(&f, json->str);
		g_assert_cmpstr(matrix_room_get_invite_sender(r), ==, "@mallory:evil.example");
		again = restore_client(&f);
		g_assert_cmpstr(matrix_room_get_invite_sender(matrix_client_get_room(again, ROOM)), ==,
		                "@mallory:evil.example");
	}

	/* Joined: no longer an invite. */
	feed(&f, INVITE_SYNC("s5",
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}")));
	g_assert_cmpstr(matrix_room_get_invite_sender(r), ==, "@carol:example.org");
	feed_room(&f, NULL, MEMBER("@alice:example.org", "", "join", "$aj"), NULL);
	g_assert_cmpint(matrix_room_get_membership(r), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_null(matrix_room_get_invite_sender(r));
	teardown(&f);
}

/*
 * #706: a room's tombstone is its m.room.tombstone with state_key ""
 * only; one under another key replaces nothing (keyed state is stored
 * only).  Stripped state -- unsigned, the inviting server's word -- sets
 * no tombstone, creator or power levels; joined into a room whose full
 * state has no tombstone, there is none -- after a restart too.
 */
static void
test_tombstone_full_state(void)
{
	RoomFixture f;
	g_autoptr(MatrixClient) restored = NULL;
	MatrixRoom *r;

	setup(&f, NULL);
	feed_room(&f, NULL,
		STATE("m.room.tombstone", "x", "$tx", "@alice:example.org", "{\"replacement_room\":\"!new:example.org\"}"),
		NULL);
	r = room(&f);
	g_assert_null(matrix_room_get_tombstone_replacement(r));
	feed_room(&f, NULL,
		STATE("m.room.tombstone", "", "$t", "@alice:example.org", "{\"replacement_room\":\"!new:example.org\"}"),
		NULL);
	g_assert_cmpstr(matrix_room_get_tombstone_replacement(r), ==, "!new:example.org");
	/* Another key afterwards changes nothing. */
	feed_room(&f, NULL,
		STATE("m.room.tombstone", "y", "$ty", "@alice:example.org", "{\"replacement_room\":\"!other:example.org\"}"),
		NULL);
	g_assert_cmpstr(matrix_room_get_tombstone_replacement(r), ==, "!new:example.org");
	teardown(&f);

	/*
	 * An invite whose stripped state carries a tombstone, a create event
	 * and power levels from a forging server: none of it is the room's
	 * (the invite's display stays: its name).  Joined into a room with no
	 * real tombstone, there is none.
	 */
	setup(&f, NULL);
	feed(&f, INVITE_SYNC("s1",
		STRIPPED("m.room.create", "", "@mallory:evil.example", "{\"room_version\":\"11\"}") ","
		STRIPPED("m.room.power_levels", "", "@mallory:evil.example",
		         "{\"users\":{\"@mallory:evil.example\":100},\"invite\":0}") ","
		STRIPPED("m.room.tombstone", "", "@mallory:evil.example", "{\"replacement_room\":\"!evil:evil.example\"}") ","
		STRIPPED("m.room.name", "", "@mallory:evil.example", "{\"name\":\"Party\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}")));
	r = room(&f);
	g_assert_cmpstr(matrix_room_get_display_name(r), ==, "Party");
	g_assert_null(matrix_room_get_tombstone_replacement(r));
	g_assert_null(matrix_room_get_power_levels(r));
	g_assert_cmpint(matrix_room_get_user_power_level(r, "@mallory:evil.example"), ==, 0);
	feed_room(&f, NULL, MEMBER("@alice:example.org", "", "join", "$aj"), NULL);
	g_assert_cmpint(matrix_room_get_membership(r), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_null(matrix_room_get_tombstone_replacement(r));
	g_assert_null(matrix_room_get_tombstone_body(r));
	restored = restore_client(&f);
	g_assert_null(matrix_room_get_tombstone_replacement(matrix_client_get_room(restored, ROOM)));
	teardown(&f);

	/*
	 * A stripped create event's room_version is not the room's either: it
	 * would decide whether the (real) creators hold unlimited power.
	 */
	setup(&f, NULL);
	feed(&f, INVITE_SYNC("s1",
		STRIPPED("m.room.create", "", "@mallory:evil.example", "{\"room_version\":\"12\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}")));
	g_assert_null(matrix_room_get_room_version(room(&f)));
	teardown(&f);
}

/*
 * #706, the other way: a room joined with a real tombstone and power
 * levels, left, invited to again, and joined with a sync that does not
 * repeat those events.  They are the room's state still, and stay
 * derived: the tombstone names its replacement, the power levels hold.
 */
static void
test_rederive_after_invite(void)
{
	RoomFixture f;
	MatrixRoom *r;

	setup(&f, NULL);
	feed_room(&f, NULL,
		STATE("m.room.create", "", "$c", "@bob:example.org", "{\"room_version\":\"11\"}") ","
		MEMBER("@alice:example.org", "", "join", "$a1") ","
		STATE("m.room.power_levels", "", "$pl", "@bob:example.org",
		      "{\"users\":{\"@bob:example.org\":100,\"@alice:example.org\":50},\"redact\":50}") ","
		STATE("m.room.tombstone", "", "$t", "@bob:example.org", "{\"replacement_room\":\"!new:example.org\"}"),
		NULL);
	r = room(&f);
	g_assert_cmpstr(matrix_room_get_tombstone_replacement(r), ==, "!new:example.org");
	g_assert_true(matrix_room_can_user(r, "@alice:example.org", MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL));

	feed(&f, "{\"next_batch\":\"l\",\"rooms\":{\"leave\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         MEMBER("@alice:example.org", "", "leave", "$a2") "]}}}}}");
	feed(&f, INVITE_SYNC("i",
		STRIPPED("m.room.member", "@alice:example.org", "@bob:example.org", "{\"membership\":\"invite\"}")));
	feed_room(&f, NULL, MEMBER("@alice:example.org", "", "join", "$a3"), NULL);

	r = room(&f);
	g_assert_cmpint(matrix_room_get_membership(r), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_cmpstr(matrix_room_get_tombstone_replacement(r), ==, "!new:example.org");
	g_assert_nonnull(matrix_room_get_power_levels(r));
	g_assert_true(matrix_room_can_user(r, "@alice:example.org", MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL));
	g_assert_cmpstr(matrix_room_get_room_version(r), ==, "11");
	teardown(&f);
}

/* Whether @r's member list (what Megolm shares with: the joined and
 * invited members, matrix-crypto-megolm.c collect_members()) holds @user_id. */
static gboolean
member_listed(
	MatrixRoom  *r,
	const gchar *user_id
){
	GListModel *members = matrix_room_get_members(r);
	guint i;

	for (i = 0; i < g_list_model_get_n_items(members); i++)
	{
		g_autoptr(MatrixRoomMember) member = g_list_model_get_item(members, i);

		if (g_strcmp0(matrix_room_member_get_user_id(member), user_id) == 0)
			return TRUE;
	}
	return FALSE;
}

/*
 * #708: an invite's stripped state names a forged joined member (and
 * calls the room a space, and says a real member left).  Joined with a
 * lazy-loading sync that names only some members, the forged one is
 * gone -- from matrix_room_get_member() and from the member list Megolm
 * shares with -- the real member is as its own event says, and the room
 * is no space; the same after a restore.
 */
static void
test_stripped_members_dropped(void)
{
	RoomFixture f;
	g_autoptr(MatrixClient) restored = NULL;
	MatrixRoom *r;
	MatrixRoomMember *bob;

	setup(&f, NULL);
	feed(&f, INVITE_SYNC("i",
		STRIPPED("m.room.create", "", "@mallory:evil.example", "{\"type\":\"m.space\"}") ","
		STRIPPED("m.room.member", "@mallory:evil.example", "@mallory:evil.example", "{\"membership\":\"join\"}") ","
		STRIPPED("m.room.member", "@bob:example.org", "@mallory:evil.example", "{\"membership\":\"leave\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org", "{\"membership\":\"invite\"}")));
	r = room(&f);
	/* Shown for the invite. */
	g_assert_nonnull(matrix_room_get_member(r, "@mallory:evil.example"));
	g_assert_true(matrix_room_is_space(r));

	/* Lazy loading: the join names Alice and Bob, nobody else. */
	feed_room(&f, NULL,
		MEMBER("@bob:example.org", NAMED("Bob"), "join", "$bj") ","
		MEMBER("@alice:example.org", "", "join", "$aj"),
		NULL);
	g_assert_cmpint(matrix_room_get_membership(r), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_null(matrix_room_get_member(r, "@mallory:evil.example"));
	g_assert_false(member_listed(r, "@mallory:evil.example"));
	bob = matrix_room_get_member(r, "@bob:example.org");
	g_assert_nonnull(bob);
	g_assert_cmpint(matrix_room_member_get_membership(bob), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_false(matrix_room_is_space(r));

	restored = restore_client(&f);
	r = matrix_client_get_room(restored, ROOM);
	g_assert_null(matrix_room_get_member(r, "@mallory:evil.example"));
	g_assert_false(member_listed(r, "@mallory:evil.example"));
	g_assert_false(matrix_room_is_space(r));
	teardown(&f);
}

/*
 * #708: an invite_state of several megabytes (over the store's
 * MATRIX_STORE_MAX_VALUE) no longer fails the sync: the kept stripped
 * state is capped, the last element -- the real invite -- included, so
 * the inviter is still answered, also after a restore.
 */
static void
test_stripped_capped(void)
{
	RoomFixture f;
	g_autoptr(MatrixClient) restored = NULL;
	g_autoptr(GString) json = NULL;
	g_autofree gchar *filler = NULL;
	guint i;

	setup(&f, NULL);
	filler = g_strnfill(8000, 'x');
	json = g_string_new("{\"next_batch\":\"big\",\"rooms\":{\"invite\":{\"" ROOM "\":{\"invite_state\":{\"events\":[");
	for (i = 0; i < 600; i++)
		g_string_append_printf(json,
			"{\"type\":\"m.room.topic\",\"state_key\":\"k%u\",\"sender\":\"@mallory:evil.example\","
			"\"content\":{\"topic\":\"%s\"}},", i, filler);
	g_string_append(json, STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org",
	                               "{\"membership\":\"invite\"}") "]}}}}}");
	g_assert_cmpuint(json->len, >, 4 * 1024 * 1024);
	feed(&f, json->str);
	g_assert_cmpstr(matrix_room_get_invite_sender(room(&f)), ==, "@carol:example.org");
	restored = restore_client(&f);
	g_assert_cmpstr(matrix_room_get_invite_sender(matrix_client_get_room(restored, ROOM)), ==,
	                "@carol:example.org");
	teardown(&f);
}

/*
 * #709: the last element counts against the budget too.  One own-user
 * invite whose display name is ~4.2 MB used to be kept whole, put the
 * room summary over MATRIX_STORE_MAX_VALUE and fail every sync; it is cut
 * down to a minimal member event (the inviter still answered, the name
 * gone), also beside 600 large filler events, and also after a restore.
 * A huge last element that is no member event is dropped.
 */
static void
test_stripped_last_capped(void)
{
	RoomFixture f;
	g_autoptr(MatrixClient) restored = NULL;
	g_autoptr(GString) json = NULL;
	g_autofree gchar *huge = NULL;
	g_autofree gchar *filler = NULL;
	MatrixRoomMember *alice;
	guint i;

	setup(&f, NULL);
	huge = g_strnfill(4400 * 1024, 'n');
	filler = g_strnfill(8000, 'x');
	json = g_string_new("{\"next_batch\":\"big\",\"rooms\":{\"invite\":{\"" ROOM "\":{\"invite_state\":{\"events\":[");
	for (i = 0; i < 600; i++)
		g_string_append_printf(json,
			"{\"type\":\"m.room.topic\",\"state_key\":\"k%u\",\"sender\":\"@mallory:evil.example\","
			"\"content\":{\"topic\":\"%s\"}},", i, filler);
	g_string_append_printf(json,
		"{\"type\":\"m.room.member\",\"state_key\":\"@alice:example.org\",\"sender\":\"@carol:example.org\","
		"\"content\":{\"membership\":\"invite\",\"displayname\":\"%s\"}}]}}}}}", huge);
	g_assert_cmpuint(json->len, >, MATRIX_STORE_MAX_VALUE);
	feed(&f, json->str);
	g_assert_cmpstr(matrix_room_get_invite_sender(room(&f)), ==, "@carol:example.org");
	alice = matrix_room_get_member(room(&f), "@alice:example.org");
	g_assert_nonnull(alice);
	g_assert_cmpint(matrix_room_member_get_membership(alice), ==, MATRIX_MEMBERSHIP_INVITE);
	g_assert_cmpstr(matrix_room_member_get_display_name(alice), ==, "@alice:example.org");
	restored = restore_client(&f);
	g_assert_cmpstr(matrix_room_get_invite_sender(matrix_client_get_room(restored, ROOM)), ==,
	                "@carol:example.org");

	/* The last element alone, and no member event: dropped, not stored. */
	g_string_truncate(json, 0);
	g_string_append_printf(json,
		"{\"next_batch\":\"big2\",\"rooms\":{\"invite\":{\"" ROOM "\":{\"invite_state\":{\"events\":["
		STRIPPED("m.room.name", "", "@mallory:evil.example", "{\"name\":\"Party\"}") ","
		"{\"type\":\"m.room.topic\",\"state_key\":\"\",\"sender\":\"@mallory:evil.example\","
		"\"content\":{\"topic\":\"%s\"}}]}}}}}", huge);
	feed(&f, json->str);
	g_assert_null(matrix_room_get_invite_sender(room(&f)));
	g_assert_cmpstr(matrix_room_get_name(room(&f)), ==, "Party");
	teardown(&f);
}

/*
 * #709: a join sync that does not carry our own m.room.member (lazy
 * loading, or a server that sends it later) keeps the own member, as
 * joined -- not the stripped state's word about us, and not missing
 * until the event arrives.  Leaving the invite by rejecting it does the
 * same with leave.
 */
static void
test_stripped_own_member_kept(void)
{
	RoomFixture f;
	MatrixRoomMember *alice;
	MatrixRoom *r;

	setup(&f, NULL);
	feed(&f, INVITE_SYNC("i",
		STRIPPED("m.room.member", "@mallory:evil.example", "@mallory:evil.example", "{\"membership\":\"join\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@carol:example.org",
		         "{\"membership\":\"invite\",\"displayname\":\"Forged Alice\"}")));
	r = room(&f);
	g_assert_nonnull(matrix_room_get_member(r, "@alice:example.org"));

	/* The join names Bob only. */
	feed_room(&f, NULL, MEMBER("@bob:example.org", NAMED("Bob"), "join", "$bj"), NULL);
	g_assert_cmpint(matrix_room_get_membership(r), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_null(matrix_room_get_member(r, "@mallory:evil.example"));
	alice = matrix_room_get_member(r, "@alice:example.org");
	g_assert_nonnull(alice);
	g_assert_true(member_listed(r, "@alice:example.org"));
	g_assert_cmpint(matrix_room_member_get_membership(alice), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_cmpstr(matrix_room_member_get_display_name(alice), ==, "@alice:example.org");

	/* The real event, when it comes, is what counts. */
	feed_room(&f, NULL, MEMBER("@alice:example.org", NAMED("Alice"), "join", "$aj"), NULL);
	g_assert_cmpstr(matrix_room_member_get_display_name(alice), ==, "Alice");
	teardown(&f);
}

#define KNOCK_SYNC(batch, events) \
	"{\"next_batch\":\"" batch "\",\"rooms\":{\"knock\":{\"" ROOM "\":{\"knock_state\":{\"events\":[" \
	events "]}}}}}"

/*
 * #709: the knock -> join variant of /room/stripped-members-dropped.  A
 * knock's stripped state names a forged joined member and calls the room
 * a space; once the knock is accepted and the room joined, the forged
 * member is gone, the real one is as its own event says, and the room is
 * no space -- the same after a restore.
 */
static void
test_stripped_members_dropped_knock(void)
{
	RoomFixture f;
	g_autoptr(MatrixClient) restored = NULL;
	MatrixRoom *r;
	MatrixRoomMember *bob;

	setup(&f, NULL);
	feed(&f, KNOCK_SYNC("k",
		STRIPPED("m.room.create", "", "@mallory:evil.example", "{\"type\":\"m.space\"}") ","
		STRIPPED("m.room.member", "@mallory:evil.example", "@mallory:evil.example", "{\"membership\":\"join\"}") ","
		STRIPPED("m.room.member", "@bob:example.org", "@mallory:evil.example", "{\"membership\":\"leave\"}") ","
		STRIPPED("m.room.member", "@alice:example.org", "@alice:example.org", "{\"membership\":\"knock\"}")));
	r = room(&f);
	g_assert_cmpint(matrix_room_get_membership(r), ==, MATRIX_MEMBERSHIP_KNOCK);
	g_assert_nonnull(matrix_room_get_member(r, "@mallory:evil.example"));
	g_assert_true(matrix_room_is_space(r));

	feed_room(&f, NULL,
		MEMBER("@bob:example.org", NAMED("Bob"), "join", "$bj") ","
		MEMBER("@alice:example.org", "", "join", "$aj"),
		NULL);
	g_assert_cmpint(matrix_room_get_membership(r), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_null(matrix_room_get_member(r, "@mallory:evil.example"));
	g_assert_false(member_listed(r, "@mallory:evil.example"));
	bob = matrix_room_get_member(r, "@bob:example.org");
	g_assert_nonnull(bob);
	g_assert_cmpint(matrix_room_member_get_membership(bob), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_false(matrix_room_is_space(r));

	restored = restore_client(&f);
	r = matrix_client_get_room(restored, ROOM);
	g_assert_null(matrix_room_get_member(r, "@mallory:evil.example"));
	g_assert_false(member_listed(r, "@mallory:evil.example"));
	g_assert_false(matrix_room_is_space(r));
	teardown(&f);
}

/* Restored history beyond the first page is read from the store. */
static void
test_pagination_from_store(void)
{
	RoomFixture f;
	g_autoptr(GString) events = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixClient) restored = NULL;
	g_autofree gchar *json = NULL;
	MatrixTimeline *timeline;
	guint i;

	setup(&f, NULL);
	events = g_string_new(NULL);
	for (i = 0; i < 60; i++)
		g_string_append_printf(events, "%s{\"type\":\"m.room.message\",\"event_id\":\"$m%u\",\"sender\":\"@bob:example.org\","
		                       "\"origin_server_ts\":%u,\"content\":{\"msgtype\":\"m.text\",\"body\":\"n%u\"}}",
		                       i > 0 ? "," : "", i, 1000 + i, i);
	json = g_strdup_printf("{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"limited\":false,"
	                       "\"prev_batch\":\"pstart\",\"events\":[%s]}}}}}", events->str);
	feed(&f, json);

	http = mock_http_new(f.mock);
	restored = matrix_client_new(http, NULL, f.store);
	g_assert_true(matrix_client_load_from_store(restored, &error));
	timeline = matrix_room_get_timeline(matrix_client_get_room(restored, ROOM));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, MATRIX_TIMELINE_RESTORE_LIMIT);
	g_assert_true(matrix_timeline_can_paginate_backwards(timeline));

	matrix_timeline_paginate_backwards_async(timeline, 50, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_timeline_paginate_backwards_finish(timeline, result, &error));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 60);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, 0);
	{
		g_autoptr(MatrixEvent) oldest = NULL;

		oldest = g_list_model_get_item(G_LIST_MODEL(timeline), 0);
		g_assert_cmpstr(matrix_event_get_event_id(oldest), ==, "$m0");
	}
	/* Beyond the store, the network continues from the stored token. */
	g_assert_true(matrix_timeline_can_paginate_backwards(timeline));
	teardown(&f);
}

/* MSC4354 sticky events and state enumeration by type. */
static void
on_sticky(
	MatrixRoom  *r,
	MatrixEvent *event,
	gpointer     user_data
){
	(*(guint *)user_data)++;
}

static void
test_sticky_events(void)
{
	RoomFixture f;
	g_autoptr(GListModel) members = NULL;
	g_autoptr(GListModel) sticky = NULL;
	g_autofree gchar *json = NULL;
	gint64 now;
	guint emitted;

	setup(&f, NULL);
	now = g_get_real_time() / 1000;
	emitted = 0;
	feed_room(&f, NULL,
	          "{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":\"@alice:example.org\","
	          "\"event_id\":\"$c\",\"origin_server_ts\":1,\"content\":{\"room_version\":\"11\"}},"
	          "{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@alice:example.org_A_m.call\","
	          "\"sender\":\"@alice:example.org\",\"event_id\":\"$m1\",\"origin_server_ts\":2,\"content\":{}},"
	          "{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_@bob:example.org_B_m.call\","
	          "\"sender\":\"@bob:example.org\",\"event_id\":\"$m2\",\"origin_server_ts\":3,\"content\":{}}",
	          NULL);
	members = matrix_room_get_state_events(room(&f), "org.matrix.msc3401.call.member");
	g_assert_cmpuint(g_list_model_get_n_items(members), ==, 2);
	g_clear_object(&members);
	members = matrix_room_get_state_events(room(&f), "org.matrix.msc3401.call");
	g_assert_cmpuint(g_list_model_get_n_items(members), ==, 0);

	g_signal_connect(room(&f), "sticky-event", G_CALLBACK(on_sticky), &emitted);
	/* One live sticky event in the sticky section, one in the timeline,
	 * one expired, one without a duration and one with a bogus one. */
	json = g_strdup_printf("{\"next_batch\":\"y\",\"rooms\":{\"join\":{\"" ROOM "\":{"
	                       "\"msc4354_sticky\":{\"events\":["
	                       "{\"type\":\"org.matrix.msc4143.rtc.member\",\"sender\":\"@bob:example.org\","
	                       "\"event_id\":\"$s1\",\"origin_server_ts\":%" G_GINT64_FORMAT ","
	                       "\"msc4354_sticky\":{\"duration_ms\":60000},\"content\":{}},"
	                       "{\"type\":\"org.matrix.msc4143.rtc.member\",\"sender\":\"@bob:example.org\","
	                       "\"event_id\":\"$s2\",\"origin_server_ts\":1,"
	                       "\"msc4354_sticky\":{\"duration_ms\":60000},\"content\":{}},"
	                       "{\"type\":\"org.matrix.msc4143.rtc.member\",\"sender\":\"@bob:example.org\","
	                       "\"event_id\":\"$s3\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{}},"
	                       "{\"type\":\"org.matrix.msc4143.rtc.member\",\"sender\":\"@bob:example.org\","
	                       "\"event_id\":\"$s4\",\"origin_server_ts\":%" G_GINT64_FORMAT ","
	                       "\"msc4354_sticky\":{\"duration_ms\":\"forever\"},\"content\":{}}]},"
	                       "\"timeline\":{\"events\":["
	                       "{\"type\":\"org.matrix.msc4143.rtc.member\",\"sender\":\"@carol:example.org\","
	                       "\"event_id\":\"$s5\",\"origin_server_ts\":%" G_GINT64_FORMAT ","
	                       "\"msc4354_sticky\":{\"duration_ms\":99999999},\"content\":{}}]}}}}}",
	                       now, now, now, now);
	feed(&f, json);
	g_assert_cmpuint(emitted, ==, 2);
	sticky = matrix_room_get_sticky_events(room(&f));
	g_assert_cmpuint(g_list_model_get_n_items(sticky), ==, 2);
	teardown(&f);
}

/*
 * The full member list: lazy loading brought only the members who spoke;
 * /members adds the rest (joined and invited), keeps the known ones as
 * they are, and skips malformed entries.
 */
static void
test_load_members(void)
{
	RoomFixture f;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	const MockRequest *request;
	MatrixRoom *r;

	setup(&f, NULL);
	feed_room(&f, NULL, MEMBER("@alice:example.org", NAMED("Alice"), "join", "$ma") ","
	                    MEMBER("@bob:example.org", NAMED("Bob"), "join", "$mb"),
	          MSG("$m", "@bob:example.org", "5", TEXT("hi")));
	r = room(&f);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_room_get_members(r)), ==, 2);
	g_assert_null(matrix_room_get_member(r, "@quiet:example.org"));

	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/rooms/" ROOM "/members", 200,
		"{\"chunk\":["
		MEMBER("@bob:example.org", NAMED("Bobby Renamed Old"), "join", "$old") ","
		MEMBER("@quiet:example.org", NAMED("Quiet Person"), "join", "$mq") ","
		MEMBER("@guest:example.org", NAMED("Guest"), "invite", "$mg") ","
		"{\"type\":\"m.room.member\",\"event_id\":\"$bad\"},"
		"{\"type\":\"m.room.message\",\"event_id\":\"$x\",\"sender\":\"@z:example.org\",\"origin_server_ts\":1,\"content\":{}}"
		"]}", NULL, NULL);
	matrix_room_load_members_async(r, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_cmpint(matrix_room_load_members_finish(r, result, &error), ==, 2);
	g_assert_no_error(error);
	request = mock_homeserver_last(f.mock, "/_matrix/client/v3/rooms/" ROOM "/members");
	g_assert_nonnull(strstr(request->query, "not_membership=leave"));
	g_assert_cmpstr(matrix_room_member_get_display_name(matrix_room_get_member(r, "@quiet:example.org")), ==,
	                "Quiet Person");
	g_assert_nonnull(matrix_room_get_member(r, "@guest:example.org"));
	/* the known member keeps its current state */
	g_assert_cmpstr(matrix_room_member_get_display_name(matrix_room_get_member(r, "@bob:example.org")), ==, "Bob");
	g_clear_object(&result);

	/* a broken answer is an error, nothing changes */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v3/rooms/" ROOM "/members", 200, "{}", NULL, NULL);
	matrix_room_load_members_async(r, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_cmpint(matrix_room_load_members_finish(r, result, &error), ==, -1);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/room/names", test_room_names);
	g_test_add_func("/room/state-redacted", test_state_redacted);
	g_test_add_func("/room/power-levels", test_power_levels);
	g_test_add_func("/room/encryption-sticky", test_encryption_sticky);
	g_test_add_func("/room/relations", test_relations);
	g_test_add_func("/room/edits-encrypted", test_edits_encrypted);
	g_test_add_func("/room/misc-state", test_misc_state);
	g_test_add_func("/room/receipt-cap-updates", test_receipt_cap_updates);
	g_test_add_func("/room/sticky-events", test_sticky_events);
	g_test_add_func("/room/pagination", test_pagination);
	g_test_add_func("/room/pagination-across-gap", test_pagination_across_gap);
	g_test_add_func("/room/resent-after-gap", test_resent_after_gap);
	g_test_add_func("/room/resent-after-gap-sql", test_resent_after_gap_sql);
	g_test_add_func("/room/resent-without-remove", test_resent_without_remove);
	g_test_add_func("/room/pagination-from-store", test_pagination_from_store);
	g_test_add_func("/room/own-receipts-restored", test_own_receipts_restored);
	g_test_add_func("/room/state-types-unbounded", test_state_types_unbounded);
	g_test_add_func("/room/invite-sender", test_invite_sender);
	g_test_add_func("/room/tombstone-full-state", test_tombstone_full_state);
	g_test_add_func("/room/rederive-after-invite", test_rederive_after_invite);
	g_test_add_func("/room/stripped-members-dropped", test_stripped_members_dropped);
	g_test_add_func("/room/stripped-capped", test_stripped_capped);
	g_test_add_func("/room/stripped-last-capped", test_stripped_last_capped);
	g_test_add_func("/room/stripped-own-member-kept", test_stripped_own_member_kept);
	g_test_add_func("/room/stripped-members-dropped-knock", test_stripped_members_dropped_knock);
	g_test_add_func("/room/load-members", test_load_members);
	return g_test_run();
}
