/* game-positions.c - a multiplayer game without the game
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Every player walks in a circle and tells the others where they are, sixty
 * times a second, on a lossy channel; and counts up on a reliable one, ten
 * times a second, which shows that nothing is lost or repeated there.  It
 * prints what a game would react to:
 *
 *   ROOM ID, JOINED SESSION           the room is known, and we are in
 *   PEER USER ID, LEFT USER, HOST USER, RECONNECTED
 *   GAP USER N after M                something reliable is missing
 *   CALL N [hears]                    with --with-call: who is in the call
 *   AT USER X Y                       now and then: where somebody is
 *   PLAYER USER lossy=.. reliable=.. gaps=.. rtt=.. rtt_min=.. rtt_p95=..
 *   TOTALS sent=.. received=.. rejected=.. undecryptable=.. dropped=..
 *
 * It keeps nothing on disk: a new device's keys every run, so give each run
 * an access token of its own.
 *
 * Build: make examples; then for two players, in two terminals:
 *   build/release/examples/game-positions --homeserver https://example.org \
 *       --token-file alice.token --room '!room:example.org' --any-device
 */

#include <matrix-glib-rtc.h>

#include <glib-unix.h>
#include <math.h>
#include <string.h>

#define GAME    "org.example.positions"
#define VERSION "1"

/* What we know of another player. */
typedef struct
{
	gchar   *user_id;
	guint64  newest;           /* of the positions */
	guint    positions;
	guint    counts;
	guint32  last_count;
	guint    gaps;
	gdouble  x;
	gdouble  y;
	GArray  *rtts;             /* gint64 us */
} Player;

typedef struct
{
	GMainLoop            *loop;
	MatrixHttp           *http;
	MatrixClient         *client;
	MatrixCryptoMachine  *machine;
	MatrixRtcGameLobby   *lobby;
	MatrixRtcGameSession *session;
	MatrixRtcDataChannel *positions;
	MatrixRtcDataChannel *counts;
	GHashTable           *players;     /* peer id -> Player */
	guint32               count;
	guint                 frame;
	gboolean              joining;
	gboolean              leaving;
	MatrixRtcCall        *call;        /* the room's, beside the game */
	gboolean              heard;
	const gchar          *token;
	gint                  exit_code;
} Game;

static gchar *homeserver;
static gchar *token_file;
static gchar *room_id;
static gchar *session_id;
static gint seconds;
static gint max_players;
static gint rate = 60;
static gboolean any_device;
static gboolean no_encryption;
static gboolean direct_media;
static gboolean with_call;
static gboolean show_license;

static const GOptionEntry entries[] = {
	{ "homeserver", 0, 0, G_OPTION_ARG_STRING, &homeserver, "The homeserver", "URL" },
	{ "token-file", 0, 0, G_OPTION_ARG_FILENAME, &token_file, "A file with an access token", "FILE" },
	{ "room", 0, 0, G_OPTION_ARG_STRING, &room_id, "The room to play in", "ID" },
	{ "session", 0, 0, G_OPTION_ARG_STRING, &session_id, "The session to join (else the room's open one, or a new one)", "ID" },
	{ "seconds", 0, 0, G_OPTION_ARG_INT, &seconds, "Leave after this long (else on Ctrl-C)", "N" },
	{ "max-players", 0, 0, G_OPTION_ARG_INT, &max_players, "How many can play (0: no limit)", "N" },
	{ "rate", 0, 0, G_OPTION_ARG_INT, &rate, "Positions per second (default 60)", "N" },
	{ "any-device", 0, 0, G_OPTION_ARG_NONE, &any_device, "Play with devices nobody verified", NULL },
	{ "no-encryption", 0, 0, G_OPTION_ARG_NONE, &no_encryption, "Join without keys: such a player hears nobody", NULL },
	{ "direct-media", 0, 0, G_OPTION_ARG_NONE, &direct_media, "Connect past a configured proxy", NULL },
	{ "with-call", 0, 0, G_OPTION_ARG_NONE, &with_call, "Join the room's call too, with a tone for a voice", NULL },
	{ "license", 0, 0, G_OPTION_ARG_NONE, &show_license, "Show the license", NULL },
	{ NULL }
};

static void
quit(
	Game *game,
	gint  code
){
	if (game->exit_code == 0)
		game->exit_code = code;
	g_main_loop_quit(game->loop);
}

static void
give_up(
	Game         *game,
	const gchar  *what,
	const GError *error
){
	g_print("ERROR %s: %s\n", what, error != NULL ? error->message : "(no reason)");
	quit(game, 1);
}

static void
player_free(
	gpointer data
){
	Player *player;

	player = data;
	g_free(player->user_id);
	g_array_unref(player->rtts);
	g_free(player);
}

static Player *
player_of(
	Game        *game,
	const gchar *peer_id
){
	Player *player;
	g_autoptr(MatrixRtcGamePeer) peer = NULL;

	player = g_hash_table_lookup(game->players, peer_id);
	if (player != NULL)
		return player;
	peer = matrix_rtc_game_session_find_peer(game->session, peer_id);
	player = g_new0(Player, 1);
	player->user_id = g_strdup(peer != NULL ? matrix_rtc_game_peer_get_user_id(peer) : peer_id);
	player->rtts = g_array_new(FALSE, FALSE, sizeof(gint64));
	g_hash_table_insert(game->players, g_strdup(peer_id), player);
	return player;
}

/* ── The game's loop ─────────────────────────────────────────────────── */

/* What the others sent since the last frame. */
static void
receive(
	Game *game
){
	MatrixRtcDataMessage *message;

	while ((message = matrix_rtc_data_channel_pop(game->positions)) != NULL)
	{
		Player *player;
		gint32 at[2];

		player = player_of(game, matrix_rtc_data_message_get_sender(message));
		/* only the newest counts; an overtaken one is out of date.  And what
		 * another player sent may be anything: check it */
		if (g_bytes_get_size(matrix_rtc_data_message_get_payload(message)) == sizeof at)
		{
			player->positions++;
			if (matrix_rtc_data_message_get_sequence(message) > player->newest)
			{
				memcpy(at, g_bytes_get_data(matrix_rtc_data_message_get_payload(message), NULL), sizeof at);
				player->newest = matrix_rtc_data_message_get_sequence(message);
				player->x = GINT32_FROM_LE(at[0]) / 1000.0;
				player->y = GINT32_FROM_LE(at[1]) / 1000.0;
			}
		}
		matrix_rtc_data_message_unref(message);
	}
	while ((message = matrix_rtc_data_channel_pop(game->counts)) != NULL)
	{
		Player *player;
		guint32 count;

		player = player_of(game, matrix_rtc_data_message_get_sender(message));
		if (g_bytes_get_size(matrix_rtc_data_message_get_payload(message)) == sizeof count)
		{
			memcpy(&count, g_bytes_get_data(matrix_rtc_data_message_get_payload(message), NULL), sizeof count);
			count = GUINT32_FROM_LE(count);
			/* somebody who was here before us does not begin at one */
			if (player->counts > 0 && count != player->last_count + 1)
			{
				player->gaps++;
				g_print("GAP %s %u after %u\n", player->user_id, count, player->last_count);
			}
			player->counts++;
			player->last_count = count;
		}
		matrix_rtc_data_message_unref(message);
	}
}

static gboolean
on_frame(
	gpointer user_data
){
	Game *game;
	g_autoptr(GBytes) payload = NULL;
	gint32 at[2];
	gdouble angle;

	game = user_data;
	receive(game);
	if (game->leaving || matrix_rtc_game_session_get_state(game->session) == MATRIX_RTC_CALL_STATE_IDLE)
		return G_SOURCE_CONTINUE;
	angle = game->frame * 2.0 * G_PI / (rate * 4);
	at[0] = GINT32_TO_LE((gint32)(cos(angle) * 1000.0));
	at[1] = GINT32_TO_LE((gint32)(sin(angle) * 1000.0));
	payload = g_bytes_new(at, sizeof at);
	matrix_rtc_data_channel_send(game->positions, payload, NULL, NULL);
	if (game->frame % MAX(rate / 10, 1) == 0)
	{
		g_autoptr(GBytes) counted = NULL;
		guint32 next;

		next = GUINT32_TO_LE(game->count + 1);
		counted = g_bytes_new(&next, sizeof next);
		/* full: say it again in a while */
		if (matrix_rtc_data_channel_send(game->counts, counted, NULL, NULL))
			game->count++;
	}
	if (game->frame % (rate * 5) == 0)
	{
		GHashTableIter iter;
		gpointer value;

		g_hash_table_iter_init(&iter, game->players);
		while (g_hash_table_iter_next(&iter, NULL, &value))
			g_print("AT %s %.2f %.2f\n", ((Player *)value)->user_id, ((Player *)value)->x, ((Player *)value)->y);
	}
	game->frame++;
	return G_SOURCE_CONTINUE;
}

/* ── Who plays ───────────────────────────────────────────────────────── */

static void
on_rtt(
	MatrixRtcGamePeer *peer,
	GParamSpec        *pspec,
	gpointer           user_data
){
	Player *player;
	gint64 rtt;

	(void)pspec;
	player = player_of(user_data, matrix_rtc_game_peer_get_id(peer));
	rtt = matrix_rtc_game_peer_get_round_trip_time(peer);
	g_array_append_val(player->rtts, rtt);
}

static void
on_peer_joined(
	MatrixRtcGameSession *session,
	MatrixRtcGamePeer    *peer,
	gpointer              user_data
){
	(void)session;
	player_of(user_data, matrix_rtc_game_peer_get_id(peer));
	g_signal_connect(peer, "notify::round-trip-time", G_CALLBACK(on_rtt), user_data);
	g_print("PEER %s %s\n", matrix_rtc_game_peer_get_user_id(peer), matrix_rtc_game_peer_get_id(peer));
}

static void
on_peer_left(
	MatrixRtcGameSession *session,
	MatrixRtcGamePeer    *peer,
	gpointer              user_data
){
	(void)session;
	g_signal_handlers_disconnect_by_data(peer, user_data);
	g_print("LEFT %s\n", matrix_rtc_game_peer_get_user_id(peer));
}

static void
on_host_changed(
	MatrixRtcGameSession *session,
	MatrixRtcGamePeer    *host,
	gpointer              user_data
){
	(void)session;
	(void)user_data;
	g_print("HOST %s\n", host != NULL ? matrix_rtc_game_peer_get_user_id(host) : "-");
}

static void
on_reconnected(
	MatrixRtcGameSession *session,
	gpointer              user_data
){
	(void)session;
	(void)user_data;
	g_print("RECONNECTED\n");
}

static void
on_state(
	MatrixRtcGameSession *session,
	GParamSpec           *pspec,
	gpointer              user_data
){
	Game *game;

	(void)pspec;
	game = user_data;
	if (matrix_rtc_game_session_get_state(session) == MATRIX_RTC_CALL_STATE_FAILED && !game->leaving)
		give_up(game, "the session", matrix_rtc_game_session_get_error(session));
}

/* ── Joining and leaving ─────────────────────────────────────────────── */

static gint
compare_times(
	gconstpointer a,
	gconstpointer b
){
	gint64 ta;
	gint64 tb;

	ta = *(const gint64 *)a;
	tb = *(const gint64 *)b;
	return (ta > tb) - (ta < tb);
}

static void
print_results(
	Game *game
){
	GHashTableIter iter;
	gpointer value;
	guint64 sent;
	guint64 received;
	guint64 rejected;
	guint64 undecryptable;
	guint64 dropped;

	g_hash_table_iter_init(&iter, game->players);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		Player *player;
		GArray *rtts;

		player = value;
		rtts = player->rtts;
		g_array_sort(rtts, compare_times);
		g_print("PLAYER %s lossy=%u reliable=%u gaps=%u rtt=%.2fms rtt_min=%.2fms rtt_p95=%.2fms\n", player->user_id,
		        player->positions, player->counts, player->gaps,
		        rtts->len > 0 ? g_array_index(rtts, gint64, rtts->len / 2) / 1000.0 : -1.0,
		        rtts->len > 0 ? g_array_index(rtts, gint64, 0) / 1000.0 : -1.0,
		        rtts->len > 0 ? g_array_index(rtts, gint64, rtts->len * 95 / 100) / 1000.0 : -1.0);
	}
	matrix_rtc_game_session_get_statistics(game->session, &sent, &received, &rejected, &undecryptable, &dropped);
	g_print("TOTALS sent=%" G_GUINT64_FORMAT " received=%" G_GUINT64_FORMAT " rejected=%" G_GUINT64_FORMAT
	        " undecryptable=%" G_GUINT64_FORMAT " dropped=%" G_GUINT64_FORMAT "\n", sent, received, rejected,
	        undecryptable, dropped);
}

static void
on_left(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	matrix_rtc_game_session_leave_finish(MATRIX_RTC_GAME_SESSION(source), result, NULL);
	quit(user_data, 0);
}

static gboolean
on_enough(
	gpointer user_data
){
	Game *game;

	game = user_data;
	if (game->session == NULL || game->leaving)
	{
		quit(game, 0);
		return G_SOURCE_CONTINUE;
	}
	receive(game);
	print_results(game);
	game->leaving = TRUE;
	matrix_rtc_game_session_leave_async(game->session, NULL, on_left, game);
	return G_SOURCE_CONTINUE;
}

static void
on_joined(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	Game *game;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixRtcGamePeer) host = NULL;

	game = user_data;
	if (!matrix_rtc_game_session_join_finish(MATRIX_RTC_GAME_SESSION(source), result, &error))
	{
		give_up(game, "joining", error);
		return;
	}
	g_print("JOINED %s\n", matrix_rtc_game_session_get_session_id(game->session));
	host = matrix_rtc_game_session_get_host(game->session);
	if (host != NULL)
		g_print("HOST %s\n", matrix_rtc_game_peer_get_user_id(host));
	if (seconds > 0)
		g_timeout_add_seconds((guint)seconds, on_enough, game);
}

/* ── A call beside the game ──────────────────────────────────────────── */

static void
print_call(
	Game *game
){
	g_print("CALL %u%s\n", g_list_model_get_n_items(matrix_rtc_call_get_participants(game->call)),
	        game->heard ? " hears" : "");
}

static void
on_call_changed(
	GListModel *participants,
	guint       position,
	guint       removed,
	guint       added,
	gpointer    user_data
){
	(void)participants;
	(void)position;
	(void)removed;
	(void)added;
	print_call(user_data);
}

static gboolean
on_heard(
	gpointer user_data
){
	Game *game;

	game = user_data;
	if (!game->heard)
	{
		game->heard = TRUE;
		print_call(game);
	}
	return G_SOURCE_REMOVE;
}

/* GStreamer's thread: a piece of somebody's voice, decrypted and decoded. */
static void
on_voice(
	GstElement *sink,
	GstBuffer  *buffer,
	GstPad     *pad,
	gpointer    user_data
){
	(void)buffer;
	(void)pad;
	g_signal_handlers_disconnect_by_data(sink, user_data);
	g_idle_add(on_heard, user_data);
}

/* Where the others' voices go: nowhere, there is no speaker. */
static GstElement *
make_sink(
	MatrixRtcParticipant *participant,
	MatrixRtcMediaKind    kind,
	gpointer              user_data
){
	GstElement *sink;

	(void)participant;
	(void)kind;
	sink = gst_element_factory_make("fakesink", NULL);
	g_object_set(sink, "signal-handoffs", TRUE, NULL);
	g_signal_connect(sink, "handoff", G_CALLBACK(on_voice), user_data);
	return sink;
}

static void
join_call(
	Game       *game,
	MatrixRoom *room
){
	GstElement *tone;

	game->call = matrix_rtc_call_new(game->client, room, no_encryption ? NULL : game->machine);
	tone = gst_element_factory_make("audiotestsrc", NULL);
	g_object_set(tone, "is-live", TRUE, "volume", 0.1, NULL);
	matrix_rtc_call_set_audio_source(game->call, tone);
	matrix_rtc_call_set_allow_unencrypted(game->call, no_encryption);
	matrix_rtc_call_set_allow_direct_media(game->call, direct_media);
	if (any_device)
		matrix_rtc_key_exchange_set_device_trust(matrix_rtc_call_get_key_exchange(game->call),
		                                         MATRIX_RTC_DEVICE_TRUST_ANY);
	matrix_rtc_call_set_sink_factory(game->call, make_sink, game, NULL);
	g_signal_connect(matrix_rtc_call_get_participants(game->call), "items-changed", G_CALLBACK(on_call_changed), game);
	matrix_rtc_call_join_async(game->call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, NULL, NULL);
}

/* The room is known: the session somebody opened in it, or one of ours. */
static void
play(
	Game       *game,
	MatrixRoom *room
){
	g_autoptr(MatrixRtcGameInfo) info = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRtcCall *call;
	const gchar *id;

	game->joining = TRUE;
	game->lobby = matrix_rtc_game_lobby_new(game->client, room, GAME);
	info = g_list_model_get_item(matrix_rtc_game_lobby_get_sessions(game->lobby), 0);
	id = session_id != NULL ? session_id : info != NULL ? matrix_rtc_game_info_get_session_id(info) : NULL;
	game->session = matrix_rtc_game_session_new(game->client, room, no_encryption ? NULL : game->machine, id, GAME,
	                                            VERSION, (guint)MAX(max_players, 0), FALSE, &error);
	if (game->session == NULL)
	{
		give_up(game, "making the session", error);
		return;
	}
	call = matrix_rtc_game_session_get_call(game->session);
	matrix_rtc_call_set_allow_unencrypted(call, no_encryption);
	matrix_rtc_call_set_allow_direct_media(call, direct_media);
	if (any_device)
		matrix_rtc_key_exchange_set_device_trust(matrix_rtc_call_get_key_exchange(call), MATRIX_RTC_DEVICE_TRUST_ANY);
	/* before joining: what comes for a channel nobody opened is dropped */
	game->positions = matrix_rtc_game_session_open_channel(game->session, "positions", FALSE, NULL);
	game->counts = matrix_rtc_game_session_open_channel(game->session, "counts", TRUE, NULL);
	g_signal_connect(game->session, "peer-joined", G_CALLBACK(on_peer_joined), game);
	g_signal_connect(game->session, "peer-left", G_CALLBACK(on_peer_left), game);
	g_signal_connect(game->session, "host-changed", G_CALLBACK(on_host_changed), game);
	g_signal_connect(game->session, "reconnected", G_CALLBACK(on_reconnected), game);
	g_signal_connect(game->session, "notify::state", G_CALLBACK(on_state), game);
	matrix_rtc_game_session_join_async(game->session, NULL, on_joined, game);
	g_timeout_add(1000 / (guint)rate, on_frame, game);
	if (with_call)
		join_call(game, room);
}

/* ── Signing in ──────────────────────────────────────────────────────── */

static void
on_synced(
	MatrixSyncProvider *provider,
	gboolean            initial,
	gpointer            user_data
){
	Game *game;
	MatrixRoom *room;

	(void)provider;
	(void)initial;
	game = user_data;
	room = matrix_client_get_room(game->client, room_id);
	if (room != NULL && !game->joining)
		play(game, room);
}

static void
on_machine_started(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	Game *game;
	g_autoptr(GError) error = NULL;

	game = user_data;
	if (!matrix_crypto_machine_start_finish(MATRIX_CRYPTO_MACHINE(source), result, &error))
	{
		give_up(game, "starting encryption", error);
		return;
	}
	g_signal_connect(matrix_client_get_sync_provider(game->client), "synced", G_CALLBACK(on_synced), game);
	matrix_client_start_sync(game->client);
}

static void
on_loaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	Game *game;
	g_autoptr(GError) error = NULL;

	game = user_data;
	if (!matrix_client_load_from_store_finish(MATRIX_CLIENT(source), result, &error))
	{
		give_up(game, "loading", error);
		return;
	}
	game->machine = matrix_crypto_machine_new(game->client, NULL);
	matrix_crypto_machine_start_async(game->machine, NULL, on_machine_started, game);
}

/* The token's user and device; then the client, on memory stores. */
static void
on_whoami(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	Game *game;
	g_autoptr(JsonNode) reply = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(MatrixSecretStore) secrets = NULL;
	JsonObject *who;

	game = user_data;
	reply = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (reply == NULL || !JSON_NODE_HOLDS_OBJECT(reply))
	{
		give_up(game, "signing in", error);
		return;
	}
	who = json_node_get_object(reply);
	session = matrix_session_new(homeserver, json_object_get_string_member_with_default(who, "user_id", ""),
	                             json_object_get_string_member_with_default(who, "device_id", ""),
	                             game->token);
	store = MATRIX_STORE(matrix_store_memory_new());
	secrets = MATRIX_SECRET_STORE(matrix_secret_store_memory_new());
	game->client = matrix_client_new(game->http, secrets, store);
	if (!matrix_client_set_session(game->client, session, &error))
	{
		give_up(game, "signing in", error);
		return;
	}
	matrix_client_load_from_store_async(game->client, NULL, on_loaded, game);
}

int
main(
	int    argc,
	char **argv
){
	Game game;
	g_autoptr(GOptionContext) options = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *token = NULL;

	options = g_option_context_new("- players who tell each other where they are");
	g_option_context_add_main_entries(options, entries, NULL);
	g_option_context_set_description(options,
		"Examples:\n"
		"  game-positions --homeserver https://example.org --token-file alice.token \\\n"
		"      --room '!room:example.org' --any-device\n"
		"  game-positions --homeserver https://example.org --token-file bob.token \\\n"
		"      --room '!room:example.org' --any-device --seconds 30\n");
	if (!g_option_context_parse(options, &argc, &argv, &error))
	{
		g_printerr("%s\n", error->message);
		return 2;
	}
	if (show_license)
	{
		g_print("AGPL-3.0-or-later\n");
		return 0;
	}
	if (homeserver == NULL || token_file == NULL || room_id == NULL || rate < 1 || rate > 1000)
	{
		g_printerr("--homeserver, --token-file and --room are needed, and a --rate from 1 to 1000\n");
		return 2;
	}
	if (!g_file_get_contents(token_file, &token, NULL, &error))
	{
		g_printerr("%s\n", error->message);
		return 2;
	}
	g_strstrip(token);

	memset(&game, 0, sizeof game);
	game.loop = g_main_loop_new(NULL, FALSE);
	game.players = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, player_free);
	game.http = matrix_http_new(homeserver, TRUE, &error);
	if (game.http == NULL)
	{
		g_printerr("%s\n", error->message);
		return 2;
	}
	matrix_http_set_access_token(game.http, token);
	game.token = token;
	setlinebuf(stdout);
	g_unix_signal_add(SIGINT, on_enough, &game);
	g_unix_signal_add(SIGTERM, on_enough, &game);
	matrix_http_request_async(game.http, "GET", "/_matrix/client/v3/account/whoami", NULL, NULL,
	                          MATRIX_HTTP_FLAG_NONE, NULL, on_whoami, &game);
	g_main_loop_run(game.loop);

	if (game.session != NULL)
		g_signal_handlers_disconnect_by_data(game.session, &game);
	if (game.call != NULL)
		g_signal_handlers_disconnect_by_data(matrix_rtc_call_get_participants(game.call), &game);
	g_clear_object(&game.call);
	g_clear_object(&game.positions);
	g_clear_object(&game.counts);
	g_clear_object(&game.session);
	g_clear_object(&game.lobby);
	if (game.client != NULL)
		matrix_client_stop_sync(game.client);
	if (game.machine != NULL)
		matrix_crypto_machine_stop(game.machine);
	g_clear_object(&game.machine);
	g_clear_object(&game.client);
	g_clear_object(&game.http);
	g_hash_table_unref(game.players);
	g_main_loop_unref(game.loop);
	return game.exit_code;
}
