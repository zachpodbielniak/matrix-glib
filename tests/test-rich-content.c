/* test-rich-content.c - poll tallies, geo URIs and live location, emote and sticker packs
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"

#include <math.h>
#include <string.h>

#define ROOM "!r:example.org"
#define ME   "@alice:example.org"

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
	MatrixRoom     *room;
} Fixture;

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

#define MEMBER(user, id) \
	"{\"type\":\"m.room.member\",\"state_key\":\"" user "\",\"event_id\":\"" id "\",\"sender\":\"" user "\"," \
	"\"origin_server_ts\":1,\"content\":{\"membership\":\"join\"}}"
#define POWER(mod_level) \
	"{\"type\":\"m.room.power_levels\",\"state_key\":\"\",\"event_id\":\"$pl\",\"sender\":\"" ME "\"," \
	"\"origin_server_ts\":1,\"content\":{\"users\":{\"" ME "\":100,\"@mod:example.org\":" mod_level "}," \
	"\"redact\":50,\"state_default\":50,\"events_default\":0}}"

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
	feed(f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"state\":{\"events\":[" POWER("50") "," MEMBER(ME, "$m1") ","
	        MEMBER("@bob:example.org", "$m2") "]},\"timeline\":{\"events\":[]}}}}}");
	f->room = matrix_client_get_room(f->client, ROOM);
}

static void
teardown(
	Fixture *f
){
	g_clear_object(&f->client);
	mock_homeserver_free(f->mock);
}

/* ── Polls ───────────────────────────────────────────────────────────── */

#define POLL(id, sender, kind) \
	"{\"type\":\"org.matrix.msc3381.poll.start\",\"event_id\":\"" id "\",\"sender\":\"" sender "\"," \
	"\"origin_server_ts\":10,\"content\":{\"org.matrix.msc3381.poll.start\":{\"question\":" \
	"{\"org.matrix.msc1767.text\":\"Steak or bacon?\"},\"kind\":\"" kind "\",\"max_selections\":1," \
	"\"answers\":[{\"id\":\"steak\",\"org.matrix.msc1767.text\":\"Steak\"},{\"id\":\"bacon\"," \
	"\"org.matrix.msc1767.text\":\"Bacon\"}]}}}"
#define VOTE(id, sender, ts, answers) \
	"{\"type\":\"org.matrix.msc3381.poll.response\",\"event_id\":\"" id "\",\"sender\":\"" sender "\"," \
	"\"origin_server_ts\":" ts ",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$poll\"}," \
	"\"org.matrix.msc3381.poll.response\":{\"answers\":" answers "}}}"
#define END(id, sender, ts) \
	"{\"type\":\"org.matrix.msc3381.poll.end\",\"event_id\":\"" id "\",\"sender\":\"" sender "\"," \
	"\"origin_server_ts\":" ts ",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$poll\"}," \
	"\"org.matrix.msc1767.text\":\"ended\"}}"

static void
test_poll_tally(void)
{
	Fixture f;
	g_autoptr(MatrixPollTally) tally = NULL;
	g_auto(GStrv) mine = NULL;
	g_auto(GStrv) winners = NULL;
	g_auto(GStrv) voters = NULL;

	setup(&f);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":[" POLL("$poll", "@bob:example.org",
	         "org.matrix.msc3381.poll.disclosed") ","
	         VOTE("$v1", ME, "20", "[\"bacon\"]") ","
	         VOTE("$v2", ME, "30", "[\"steak\",\"bacon\"]") ","           /* latest wins, cut to max 1 */
	         VOTE("$v3", "@carol:example.org", "25", "[\"steak\"]") ","
	         VOTE("$v4", "@dave:example.org", "26", "[\"steak\"]") ","
	         VOTE("$v5", "@dave:example.org", "27", "[\"nonsense\"]") ","  /* spoiled: replaces */
	         VOTE("$v6", "@erin:example.org", "28", "[\"bacon\",\"bacon\"]") "]}}}}}");
	tally = matrix_room_get_poll_tally(f.room, "$poll");
	g_assert_nonnull(tally);
	g_assert_true(matrix_poll_tally_get_results_visible(tally));
	g_assert_cmpuint(matrix_poll_tally_get_count(tally, "steak"), ==, 2);   /* alice, carol */
	g_assert_cmpuint(matrix_poll_tally_get_count(tally, "bacon"), ==, 1);   /* erin */
	g_assert_cmpuint(matrix_poll_tally_get_n_voters(tally), ==, 3);
	mine = matrix_poll_tally_get_my_selections(tally);
	g_assert_cmpstr(mine[0], ==, "steak");
	g_assert_null(mine[1]);
	winners = matrix_poll_tally_get_winning_answers(tally);
	g_assert_cmpstr(winners[0], ==, "steak");
	g_assert_null(winners[1]);
	voters = matrix_poll_tally_get_voters(tally, "bacon");
	g_assert_cmpstr(voters[0], ==, "@erin:example.org");

	/* An end from someone without redact power is ignored; the creator's
	 * end counts; later votes are ignored. Arriving live. */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         END("$e1", "@carol:example.org", "40") ","
	         VOTE("$v7", "@carol:example.org", "45", "[\"bacon\"]") ","
	         END("$e2", "@bob:example.org", "50") ","
	         VOTE("$v8", "@erin:example.org", "60", "[\"steak\"]") "]}}}}}");
	g_assert_true(matrix_poll_tally_is_ended(tally));
	g_assert_cmpstr(matrix_poll_tally_get_end_event_id(tally), ==, "$e2");
	g_assert_cmpuint(matrix_poll_tally_get_count(tally, "steak"), ==, 1);   /* carol switched at 45 */
	g_assert_cmpuint(matrix_poll_tally_get_count(tally, "bacon"), ==, 2);
	g_assert_null(matrix_room_get_poll_tally(f.room, "$v1"));
	g_assert_null(matrix_room_get_poll_tally(f.room, "$missing"));
	teardown(&f);
}

static void
test_poll_undisclosed_and_moderator(void)
{
	Fixture f;
	g_autoptr(MatrixPollTally) tally = NULL;
	g_auto(GStrv) voters = NULL;
	g_auto(GStrv) mine = NULL;

	setup(&f);
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":[" POLL("$poll", "@bob:example.org",
	         "org.matrix.msc3381.poll.undisclosed") "," VOTE("$v1", ME, "20", "[\"bacon\"]") ","
	         VOTE("$v2", "@carol:example.org", "21", "[\"bacon\"]") "]}}}}}");
	tally = matrix_room_get_poll_tally(f.room, "$poll");

	/* Hidden until the end; the own vote and the voter count show. */
	g_assert_false(matrix_poll_tally_get_results_visible(tally));
	g_assert_cmpuint(matrix_poll_tally_get_count(tally, "bacon"), ==, 0);
	voters = matrix_poll_tally_get_voters(tally, "bacon");
	g_assert_null(voters[0]);
	mine = matrix_poll_tally_get_my_selections(tally);
	g_assert_cmpstr(mine[0], ==, "bacon");
	g_assert_cmpuint(matrix_poll_tally_get_n_voters(tally), ==, 2);

	/* A moderator (redact power) may end it. */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":[" END("$e", "@mod:example.org", "30")
	         "]}}}}}");
	g_assert_true(matrix_poll_tally_is_ended(tally));
	g_assert_cmpuint(matrix_poll_tally_get_count(tally, "bacon"), ==, 2);
	teardown(&f);
}

static void
test_poll_encrypted_and_load(void)
{
	Fixture f;
	g_autoptr(MatrixEvent) start = NULL;
	g_autoptr(MatrixEvent) encrypted = NULL;
	g_autoptr(MatrixEvent) plain = NULL;
	g_autoptr(MatrixPollTally) tally = NULL;
	g_autoptr(GError) error = NULL;
	GAsyncResult *result;

	setup(&f);
	start = matrix_event_new_from_string(POLL("$poll", "@bob:example.org", "org.matrix.msc3381.poll.disclosed"), ROOM,
	                                     &error);
	g_assert_no_error(error);
	tally = matrix_poll_tally_new(MATRIX_POLL_START_EVENT(start), f.room, NULL);

	/* An encrypted response counts once decrypted. */
	encrypted = matrix_event_new_from_string("{\"type\":\"m.room.encrypted\",\"event_id\":\"$ev\",\"sender\":"
	                                         "\"@bob:example.org\",\"origin_server_ts\":20,\"content\":{\"algorithm\":"
	                                         "\"m.megolm.v1.aes-sha2\",\"ciphertext\":\"AA\",\"session_id\":\"s\","
	                                         "\"sender_key\":\"k\",\"device_id\":\"D\",\"m.relates_to\":{\"rel_type\":"
	                                         "\"m.reference\",\"event_id\":\"$poll\"}}}", ROOM, &error);
	g_assert_no_error(error);
	g_assert_false(matrix_poll_tally_add_event(tally, encrypted));
	plain = matrix_event_new_from_string(VOTE("$ev", "@bob:example.org", "20", "[\"steak\"]"), ROOM, &error);
	g_assert_no_error(error);
	matrix_encrypted_event_set_decrypted(MATRIX_ENCRYPTED_EVENT(encrypted), plain);
	g_assert_cmpuint(matrix_poll_tally_get_count(tally, "steak"), ==, 1);
	g_assert_false(matrix_poll_tally_add_event(tally, plain));   /* duplicate */

	/* Loading pulls the m.reference relations. */
	mock_homeserver_add_response(f.mock, "GET", "/_matrix/client/v1/rooms/" ROOM "/relations/$poll/m.reference", 200,
	                             "{\"chunk\":[" VOTE("$l1", "@carol:example.org", "21", "[\"bacon\"]") "]}", NULL, NULL);
	result = NULL;
	matrix_poll_tally_load_async(tally, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_poll_tally_load_finish(tally, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpuint(matrix_poll_tally_get_count(tally, "bacon"), ==, 1);
	teardown(&f);
}

/* ── Location ────────────────────────────────────────────────────────── */

static void
test_geo_uri(void)
{
	static const gchar *const bad[] = {
		"geo:91,0", "geo:0,181", "geo:-90.5,0", "geo:1,2;crs=EPSG:4326", "geo:1,2;u=-5", "geo:1", "geo:a,b",
		"geo:1.,2", "geo:1,2 ", "http://x", "geo:1,2;=x", "geo:1,2;u=", NULL
	};
	g_autofree gchar *built = NULL;
	g_autoptr(GError) error = NULL;
	gdouble lat;
	gdouble lon;
	gdouble alt;
	gdouble u;
	guint i;

	g_assert_true(matrix_geo_uri_parse("geo:51.5008,0.1247;u=35", &lat, &lon, &alt, &u, &error));
	g_assert_no_error(error);
	g_assert_cmpfloat_with_epsilon(lat, 51.5008, 1e-9);
	g_assert_cmpfloat_with_epsilon(lon, 0.1247, 1e-9);
	g_assert_true(isnan(alt));
	g_assert_cmpfloat_with_epsilon(u, 35, 1e-9);
	g_assert_true(matrix_geo_uri_parse("GEO:-33.8,151.2,12.5;crs=wgs84;foo=bar", NULL, NULL, &alt, NULL, NULL));
	g_assert_cmpfloat_with_epsilon(alt, 12.5, 1e-9);
	for (i = 0; bad[i] != NULL; i++)
	{
		g_assert_false(matrix_geo_uri_parse(bad[i], NULL, NULL, NULL, NULL, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
		g_clear_error(&error);
	}
	built = matrix_geo_uri_build(51.5, -0.12, 10);
	g_assert_cmpstr(built, ==, "geo:51.500000,-0.120000;u=10");
	g_assert_null(matrix_geo_uri_build(100, 0, -1));
}

static void
test_location_send_and_parse(void)
{
	Fixture f;
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(MatrixEvent) pin = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *content;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/send/*", 200,
	                             "{\"event_id\":\"$s\"}", NULL, NULL);
	echo = matrix_room_send_location(f.room, "Here", "geo:51.5,0.12;u=10", &error);
	g_assert_no_error(error);
	content = matrix_event_get_content(echo);
	g_assert_cmpstr(json_object_get_string_member(content, "geo_uri"), ==, "geo:51.5,0.12;u=10");
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(content,
		"org.matrix.msc3488.asset"), "type"), ==, "m.self");
	g_assert_cmpstr(matrix_event_get_location_uri(echo), ==, "geo:51.5,0.12;u=10");
	g_assert_cmpint(matrix_event_get_location_asset(echo), ==, MATRIX_LOCATION_ASSET_SELF);
	g_assert_cmpint(matrix_event_get_location_ts(echo), >, 0);
	pin = matrix_room_send_location_asset(f.room, "Pin", "geo:1,2", MATRIX_LOCATION_ASSET_PIN, &error);
	g_assert_no_error(error);
	g_assert_cmpint(matrix_event_get_location_asset(pin), ==, MATRIX_LOCATION_ASSET_PIN);

	/* Invalid URIs: nothing queued. */
	g_assert_null(matrix_room_send_location(f.room, "Bad", "geo:200,0", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_null(matrix_room_send_location_asset(f.room, "Bad", "geo:1,2", MATRIX_LOCATION_ASSET_UNKNOWN, &error));
	g_clear_error(&error);
	teardown(&f);
}

static void
test_live_location(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *beacon_id = NULL;
	g_autoptr(MatrixEvent) beacon = NULL;
	g_autoptr(GListModel) live = NULL;
	g_autoptr(MatrixEvent) share = NULL;
	g_autofree gchar *json = NULL;
	const MockRequest *request;
	gint64 now;

	setup(&f);
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/state/*", 200,
	                             "{\"event_id\":\"$beacon_info\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/send/*", 200,
	                             "{\"event_id\":\"$b1\"}", NULL, NULL);

	/* Start: state event keyed by our user id, live, with timeout. */
	result = NULL;
	matrix_room_start_live_location_async(f.room, "Alice's location", 60000, NULL, mock_store_result, &result);
	mock_await(&result);
	beacon_id = matrix_room_start_live_location_finish(f.room, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(beacon_id, ==, "$beacon_info");
	request = mock_homeserver_last(f.mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v3/rooms/" ROOM "/state/org.matrix.msc3672.beacon_info/" ME);
	g_assert_nonnull(strstr(request->body, "\"live\":true"));
	g_assert_nonnull(strstr(request->body, "\"timeout\":60000"));

	/* Updates reference the share. */
	beacon = matrix_room_send_beacon(f.room, beacon_id, "geo:51.5,0.1", &error);
	g_assert_no_error(error);
	g_assert_true(MATRIX_IS_BEACON_EVENT(beacon));
	g_assert_cmpstr(matrix_beacon_event_get_beacon_info_id(MATRIX_BEACON_EVENT(beacon)), ==, "$beacon_info");
	g_assert_cmpstr(matrix_beacon_event_get_geo_uri(MATRIX_BEACON_EVENT(beacon)), ==, "geo:51.5,0.1");
	g_assert_null(matrix_room_send_beacon(f.room, "nope", "geo:1,1", &error));
	g_clear_error(&error);
	g_assert_null(matrix_room_send_beacon(f.room, beacon_id, "geo:x", &error));
	g_clear_error(&error);

	/* Invalid shares refused before sending. */
	matrix_room_start_live_location_async(f.room, NULL, 0, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_room_start_live_location_finish(f.room, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_clear_object(&result);

	/* Shares from state: bob's is live; carol's expired; a malformed one
	 * (no timeout) is dropped at parse time. */
	now = g_get_real_time() / 1000;
	json = g_strdup_printf("{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
		"{\"type\":\"m.beacon_info\",\"state_key\":\"@bob:example.org\",\"event_id\":\"$bi\",\"sender\":"
		"\"@bob:example.org\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"description\":\"Bob\","
		"\"live\":true,\"timeout\":600000,\"m.ts\":%" G_GINT64_FORMAT ",\"m.asset\":{\"type\":\"m.self\"}}},"
		"{\"type\":\"org.matrix.msc3672.beacon_info\",\"state_key\":\"@carol:example.org\",\"event_id\":\"$ci\","
		"\"sender\":\"@carol:example.org\",\"origin_server_ts\":1,\"content\":{\"live\":true,\"timeout\":1000,"
		"\"org.matrix.msc3488.ts\":1}},"
		"{\"type\":\"m.beacon_info\",\"state_key\":\"@dave:example.org\",\"event_id\":\"$di\","
		"\"sender\":\"@dave:example.org\",\"origin_server_ts\":1,\"content\":{\"live\":true}},"
		"{\"type\":\"org.matrix.msc3672.beacon_info\",\"state_key\":\"" ME "\",\"event_id\":\"$beacon_info\","
		"\"sender\":\"" ME "\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"description\":\"Mine\","
		"\"live\":true,\"timeout\":60000,\"org.matrix.msc3488.ts\":%" G_GINT64_FORMAT "}}"
		"]}}}}}", now, now, now, now);
	feed(&f, json);
	live = matrix_room_get_live_locations(f.room);
	g_assert_cmpuint(g_list_model_get_n_items(live), ==, 2);
	share = g_list_model_get_item(live, 0);
	g_assert_cmpstr(matrix_beacon_info_event_get_description(MATRIX_BEACON_INFO_EVENT(share)), ==, "Mine");
	g_assert_cmpint(matrix_beacon_info_event_get_timeout(MATRIX_BEACON_INFO_EVENT(share)), ==, 60000);
	g_assert_false(matrix_beacon_info_event_is_live_at(MATRIX_BEACON_INFO_EVENT(share), now + 61000));

	/* Stop: same type and key, live false. */
	matrix_room_stop_live_location_async(f.room, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_stop_live_location_finish(f.room, result, &error));
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v3/rooms/" ROOM "/state/org.matrix.msc3672.beacon_info/" ME);
	g_assert_nonnull(strstr(request->body, "\"live\":false"));
	g_assert_nonnull(strstr(request->body, "\"description\":\"Mine\""));
	teardown(&f);
}

/* ── Emote packs ─────────────────────────────────────────────────────── */

static void
test_emote_pack_parse(void)
{
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(MatrixEmotePack) pack = NULL;
	g_autoptr(JsonObject) round = NULL;
	g_autoptr(MatrixEmotePack) again = NULL;
	g_autoptr(GError) error = NULL;
	MatrixEmote *steak;

	node = json_from_string("{\"pack\":{\"display_name\":\"Meat\",\"usage\":[\"emoticon\"],\"avatar_url\":\"https://x\"},"
	                        "\"images\":{"
	                        "\"steak\":{\"url\":\"mxc://example.org/steak\",\"body\":\"A steak\"},"
	                        "\"bacon\":{\"url\":\"mxc://example.org/bacon\",\"usage\":[\"sticker\",\"unknown\"]},"
	                        "\"bad code\":{\"url\":\"mxc://example.org/x\"},"
	                        "\"a:b\":{\"url\":\"mxc://example.org/x\"},"
	                        "\"nourl\":{\"body\":\"x\"},"
	                        "\"badurl\":{\"url\":\"https://example.org/x\"},"
	                        "\"num\":42}}", NULL);
	pack = matrix_emote_pack_new_from_json(json_node_get_object(node), &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_emote_pack_get_display_name(pack), ==, "Meat");
	g_assert_null(matrix_emote_pack_get_avatar_url(pack));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(pack)), ==, 2);
	steak = matrix_emote_pack_lookup(pack, "steak");
	g_assert_nonnull(steak);
	g_assert_cmpint(matrix_emote_get_usage(steak), ==, MATRIX_EMOTE_USAGE_EMOTICON);
	g_assert_cmpint(matrix_emote_get_usage(matrix_emote_pack_lookup(pack, "bacon")), ==, MATRIX_EMOTE_USAGE_STICKER);

	/* Editing and the round trip. */
	g_assert_false(matrix_emote_pack_add_emote(pack, "", "mxc://example.org/a", NULL, NULL, 0, &error));
	g_clear_error(&error);
	g_assert_false(matrix_emote_pack_add_emote(pack, "ok", "not-mxc", NULL, NULL, 0, &error));
	g_clear_error(&error);
	g_assert_true(matrix_emote_pack_add_emote(pack, "steak", "mxc://example.org/steak2", "Ribeye", NULL,
	                                          MATRIX_EMOTE_USAGE_NONE, &error));
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(pack)), ==, 2);
	g_assert_true(matrix_emote_pack_remove_emote(pack, "bacon"));
	g_assert_false(matrix_emote_pack_remove_emote(pack, "bacon"));
	g_assert_false(matrix_emote_pack_set_avatar_url(pack, "http://x", &error));
	g_clear_error(&error);
	round = matrix_emote_pack_to_json(pack);
	again = matrix_emote_pack_new_from_json(round, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_emote_get_url(matrix_emote_pack_lookup(again, "steak")), ==, "mxc://example.org/steak2");
	g_assert_cmpint(matrix_emote_pack_get_usage(again), ==, MATRIX_EMOTE_USAGE_EMOTICON);

	/* No images object: refused. */
	g_clear_pointer(&node, json_node_unref);
	node = json_from_string("{\"pack\":{}}", NULL);
	g_assert_null(matrix_emote_pack_new_from_json(json_node_get_object(node), &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
}

static void
test_emote_pack_sources(void)
{
	Fixture f;
	g_autoptr(GListModel) room_packs = NULL;
	g_autoptr(GListModel) all = NULL;
	g_autoptr(GListModel) stickers = NULL;
	g_autoptr(MatrixEmotePack) user_pack = NULL;
	g_autoptr(MatrixEmotePack) first = NULL;

	setup(&f);
	feed(&f, "{\"account_data\":{\"events\":["
	         "{\"type\":\"im.ponies.user_emotes\",\"content\":{\"images\":{\"me\":{\"url\":\"mxc://example.org/me\"}},"
	          "\"pack\":{\"usage\":[\"emoticon\"]}}},"
	         "{\"type\":\"im.ponies.emote_rooms\",\"content\":{\"rooms\":{\"!other:example.org\":{\"\":{}},"
	          "\"" ROOM "\":{\"extra\":{}},\"bogus\":{}}}}]},"
	         "\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         "{\"type\":\"im.ponies.room_emotes\",\"state_key\":\"\",\"event_id\":\"$e1\",\"sender\":\"" ME "\","
	          "\"origin_server_ts\":1,\"content\":{\"images\":{\"room\":{\"url\":\"mxc://example.org/room\"}},"
	          "\"pack\":{\"display_name\":\"Room\",\"usage\":[\"sticker\"]}}},"
	         "{\"type\":\"im.ponies.room_emotes\",\"state_key\":\"extra\",\"event_id\":\"$e2\",\"sender\":\"" ME "\","
	          "\"origin_server_ts\":1,\"content\":{\"images\":{\"x\":{\"url\":\"mxc://example.org/x\"}}}},"
	         "{\"type\":\"im.ponies.room_emotes\",\"state_key\":\"deleted\",\"event_id\":\"$e3\",\"sender\":\"" ME "\","
	          "\"origin_server_ts\":1,\"content\":{}}]}}}}}");
	user_pack = matrix_client_get_user_emote_pack(f.client);
	g_assert_nonnull(user_pack);
	g_assert_null(matrix_emote_pack_get_room_id(user_pack));
	room_packs = matrix_room_get_emote_packs(f.room);
	g_assert_cmpuint(g_list_model_get_n_items(room_packs), ==, 2);
	first = g_list_model_get_item(room_packs, 0);
	g_assert_cmpstr(matrix_emote_pack_get_room_id(first), ==, ROOM);
	g_assert_cmpstr(matrix_emote_pack_get_state_key(first), ==, "");

	/* All packs for a picker: user, room (the enabled-everywhere room pack
	 * is the same one: no duplicate; the unknown room is skipped). */
	all = matrix_client_get_emote_packs(f.client, f.room, MATRIX_EMOTE_USAGE_NONE);
	g_assert_cmpuint(g_list_model_get_n_items(all), ==, 3);
	stickers = matrix_client_get_emote_packs(f.client, f.room, MATRIX_EMOTE_USAGE_STICKER);
	g_assert_cmpuint(g_list_model_get_n_items(stickers), ==, 2);
	teardown(&f);
}

static void
test_emote_pack_publish(void)
{
	Fixture f;
	GAsyncResult *result;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEmotePack) pack = NULL;
	const MockRequest *request;
	guint before;

	setup(&f);
	pack = matrix_emote_pack_new("Mine");
	g_assert_true(matrix_emote_pack_add_emote(pack, "steak", "mxc://example.org/s", NULL, NULL,
	                                          MATRIX_EMOTE_USAGE_STICKER, NULL));
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/user/*", 200, "{}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "PUT", "/_matrix/client/v3/rooms/" ROOM "/state/*", 200,
	                             "{\"event_id\":\"$p\"}", NULL, NULL);

	result = NULL;
	matrix_client_set_user_emote_pack_async(f.client, pack, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_set_user_emote_pack_finish(f.client, result, &error));
	g_clear_object(&result);
	request = mock_homeserver_last(f.mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v3/user/" ME "/account_data/im.ponies.user_emotes");
	g_assert_nonnull(strstr(request->body, "mxc://example.org/s"));

	matrix_client_set_emote_room_enabled_async(f.client, ROOM, "", TRUE, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_client_set_emote_room_enabled_finish(f.client, result, &error));
	g_clear_object(&result);
	g_assert_nonnull(strstr(mock_homeserver_last(f.mock, NULL)->body, ROOM));

	/* Room pack: alice has power (100). */
	matrix_room_set_emote_pack_async(f.room, "meat", pack, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_set_emote_pack_finish(f.room, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->path, ==,
	                "/_matrix/client/v3/rooms/" ROOM "/state/im.ponies.room_emotes/meat");
	matrix_room_delete_emote_pack_async(f.room, "meat", NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_room_delete_emote_pack_finish(f.room, result, &error));
	g_clear_object(&result);
	g_assert_cmpstr(mock_homeserver_last(f.mock, NULL)->body, ==, "{}");

	/* Without power: refused locally. */
	feed(&f, "{\"rooms\":{\"join\":{\"" ROOM "\":{\"timeline\":{\"events\":["
	         "{\"type\":\"m.room.power_levels\",\"state_key\":\"\",\"event_id\":\"$pl2\",\"sender\":\"" ME "\","
	         "\"origin_server_ts\":2,\"content\":{\"users\":{\"@bob:example.org\":100},\"state_default\":50}}]}}}}}");
	before = mock_homeserver_count(f.mock, NULL);
	matrix_room_set_emote_pack_async(f.room, "meat", pack, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_false(matrix_room_set_emote_pack_finish(f.room, result, &error));
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_FORBIDDEN);
	g_clear_object(&result);
	g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);
	teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/polls/tally", test_poll_tally);
	g_test_add_func("/polls/undisclosed-and-moderator", test_poll_undisclosed_and_moderator);
	g_test_add_func("/polls/encrypted-and-load", test_poll_encrypted_and_load);
	g_test_add_func("/location/geo-uri", test_geo_uri);
	g_test_add_func("/location/send-and-parse", test_location_send_and_parse);
	g_test_add_func("/location/live", test_live_location);
	g_test_add_func("/emotes/parse", test_emote_pack_parse);
	g_test_add_func("/emotes/sources", test_emote_pack_sources);
	g_test_add_func("/emotes/publish", test_emote_pack_publish);
	return g_test_run();
}
