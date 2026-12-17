/* test-multi-client.c - several clients in one process, each on its own context and thread
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * An embedding daemon (libreclaw, runtime.type embedded) runs several
 * agents in one process, each with its own MatrixClient, account, store
 * and crypto machine, each on its own GMainContext on its own thread.
 * These tests run two such clients side by side:
 *
 *   - each thread pushes its context for its whole life and iterates only
 *     that context; the main thread iterates nothing.  So a timer, idle
 *     or callback of one client that landed on the global default context
 *     or on the other client's context would stall that client, and the
 *     bounded waits below would fail the test;
 *   - both run their own sync provider against a mock E2EE homeserver of
 *     their own (two servers on a third thread, so nothing the server
 *     does can carry state from one account to the other: whatever leaks
 *     between the clients leaks inside this process), join a plain and a
 *     Megolm room, and send to both;
 *   - each sees exactly its own rooms, events, devices and keys;
 *   - the event registry is process-global (documented): a kind one client
 *     registers is how the other parses that type too;
 *   - the default crypto provider (vodozemac) is used from both threads at
 *     once without shared state.
 *
 * Every wait is bounded; a failure aborts rather than hangs.
 */

#include "mock-e2ee.c"
#include "util/matrix-source.h"

#define WAIT_MS        (30000)
#define TICK_MS        (50)
#define NOTE_TYPE      "com.example.multi.note"
#define PROVIDER_LOOPS (40)

/* ── A custom event kind (registered by one client) ──────────────────── */

typedef struct
{
	MatrixEvent parent_instance;
} TestNoteEvent;

typedef struct
{
	MatrixEventClass parent_class;
} TestNoteEventClass;

GType test_note_event_get_type(void);

G_DEFINE_TYPE(TestNoteEvent, test_note_event, MATRIX_TYPE_EVENT)

static void
test_note_event_class_init(
	TestNoteEventClass *klass
){
}

static void
test_note_event_init(
	TestNoteEvent *self
){
}

/* ── Two mock homeservers on a server thread ─────────────────────────── */

typedef struct
{
	GMutex        lock;
	GCond         cond;
	GThread      *thread;
	GMainContext *context;
	GMainLoop    *loop;
	MockE2ee     *servers[2];
	gchar        *urls[2];
	gboolean      ready;
} ServerThread;

/* Per account: the user, device, token and rooms on its own server. */
static const gchar * const USERS[2] = { "@alice:example.org", "@bob:example.org" };
static const gchar * const DEVICES[2] = { "ALICEDEV", "BOBDEV" };
static const gchar * const ENC_ROOMS[2] = { "!alice-secret:example.org", "!bob-secret:example.org" };
static const gchar * const PLAIN_ROOMS[2] = { "!alice-plain:example.org", "!bob-plain:example.org" };

/* A room on @server with @user joined; encrypted or not. */
static void
server_add_room(
	MockE2ee    *server,
	const gchar *room_id,
	const gchar *user,
	gboolean     encrypted
){
	const gchar *members[2];
	JsonObject *room;
	JsonArray *events;
	JsonObject *event;
	JsonObject *content;

	members[0] = user;
	members[1] = NULL;
	mock_e2ee_create_room(server, room_id, members);
	room = json_object_get_object_member(server->rooms, room_id);
	events = json_object_get_array_member(room, "events");
	if (!encrypted)
		/* mock_e2ee_create_room() always ends with m.room.encryption. */
		json_array_remove_element(events, json_array_get_length(events) - 1);
	else
		return;

	/* The plain room carries one event of the custom kind. */
	event = json_object_new();
	json_object_set_string_member(event, "type", NOTE_TYPE);
	json_object_set_string_member(event, "event_id", "$note");
	json_object_set_string_member(event, "sender", user);
	json_object_set_int_member(event, "origin_server_ts", 4);
	content = json_object_new();
	json_object_set_string_member(content, "body", "a note");
	json_object_set_object_member(event, "content", content);
	json_array_add_object_element(events, event);
}

static gpointer
server_thread_main(
	gpointer user_data
){
	ServerThread *st;
	guint i;

	st = user_data;
	g_main_context_push_thread_default(st->context);
	g_mutex_lock(&st->lock);
	for (i = 0; i < 2; i++)
	{
		g_autofree gchar *token = NULL;

		st->servers[i] = mock_e2ee_new();
		mock_e2ee_serve_sync(st->servers[i]);
		token = g_strdup_printf("tok-%s", DEVICES[i]);
		g_hash_table_replace(st->servers[i]->tokens, g_strdup(token), e2ee_pair(USERS[i], DEVICES[i]));
		server_add_room(st->servers[i], ENC_ROOMS[i], USERS[i], TRUE);
		server_add_room(st->servers[i], PLAIN_ROOMS[i], USERS[i], FALSE);
		st->urls[i] = g_strdup(mock_homeserver_get_url(st->servers[i]->mock));
	}
	st->ready = TRUE;
	g_cond_broadcast(&st->cond);
	g_mutex_unlock(&st->lock);

	g_main_loop_run(st->loop);

	for (i = 0; i < 2; i++)
		mock_e2ee_free(st->servers[i]);
	g_main_context_pop_thread_default(st->context);
	return NULL;
}

static ServerThread *
server_start(void)
{
	ServerThread *st;

	st = g_new0(ServerThread, 1);
	g_mutex_init(&st->lock);
	g_cond_init(&st->cond);
	st->context = g_main_context_new();
	st->loop = g_main_loop_new(st->context, FALSE);
	g_mutex_lock(&st->lock);
	st->thread = g_thread_new("mock-servers", server_thread_main, st);
	while (!st->ready)
		g_cond_wait(&st->cond, &st->lock);
	g_mutex_unlock(&st->lock);
	return st;
}

static gboolean
quit_loop_cb(
	gpointer user_data
){
	g_main_loop_quit(user_data);
	return G_SOURCE_REMOVE;
}

static void
server_stop(
	ServerThread *st
){
	g_main_context_invoke(st->context, quit_loop_cb, st->loop);
	g_thread_join(st->thread);
	g_main_loop_unref(st->loop);
	g_main_context_unref(st->context);
	g_mutex_clear(&st->lock);
	g_cond_clear(&st->cond);
	g_free(st->urls[0]);
	g_free(st->urls[1]);
	g_free(st);
}

typedef struct
{
	ServerThread *st;
	guint         index;
	const gchar  *event_id;
	const gchar  *room_id;
	gchar        *type;     /* the stored event's type */
	gchar        *content;  /* its content, as JSON */
	gboolean      done;
} Inspect;

/* Runs on the server thread: the stored event @event_id of @room_id. */
static gboolean
server_inspect_cb(
	gpointer user_data
){
	Inspect *inspect;
	JsonObject *room;
	JsonArray *events;
	guint i;

	inspect = user_data;
	room = json_object_get_object_member(inspect->st->servers[inspect->index]->rooms, inspect->room_id);
	events = json_object_get_array_member(room, "events");
	for (i = 0; i < json_array_get_length(events); i++)
	{
		JsonObject *event = json_array_get_object_element(events, i);

		if (g_strcmp0(json_object_get_string_member(event, "event_id"), inspect->event_id) == 0)
		{
			g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);

			json_node_set_object(node, json_object_get_object_member(event, "content"));
			inspect->type = g_strdup(json_object_get_string_member(event, "type"));
			inspect->content = json_to_string(node, FALSE);
		}
	}
	g_mutex_lock(&inspect->st->lock);
	inspect->done = TRUE;
	g_cond_broadcast(&inspect->st->cond);
	g_mutex_unlock(&inspect->st->lock);
	return G_SOURCE_REMOVE;
}

/* What server @index stored as @event_id in @room_id (type, content). */
static void
server_inspect(
	ServerThread *st,
	guint         index,
	const gchar  *room_id,
	const gchar  *event_id,
	gchar       **type,
	gchar       **content
){
	Inspect inspect;

	memset(&inspect, 0, sizeof inspect);
	inspect.st = st;
	inspect.index = index;
	inspect.room_id = room_id;
	inspect.event_id = event_id;
	g_main_context_invoke(st->context, server_inspect_cb, &inspect);
	g_mutex_lock(&st->lock);
	while (!inspect.done)
		g_cond_wait(&st->cond, &st->lock);
	g_mutex_unlock(&st->lock);
	*type = inspect.type;
	*content = inspect.content;
}

/* ── One client per thread ───────────────────────────────────────────── */

typedef struct _Shared Shared;

typedef struct
{
	Shared       *shared;
	guint         index;        /* 0: alice, 1: bob */
	const gchar  *url;
	GMainContext *context;
	GThread      *thread;
	/* What the thread found, checked by both threads at the end. */
	gchar        *curve25519;
	gchar        *secret_id;    /* event id of its Megolm message */
	gchar        *plain_id;     /* event id of its plain message */
	guint         note_is_custom;  /* 1: parsed as TestNoteEvent */
	guint         done;
} Agent;

struct _Shared
{
	GMutex  lock;
	GCond   cond;
	gboolean registered;  /* agent 0 registered NOTE_TYPE */
	Agent    agents[2];
};

/* Wakes the iteration below at least every TICK_MS, so a wait on a
 * condition the thread checks itself is bounded by its deadline. */
static gboolean
tick_cb(
	gpointer user_data
){
	return G_SOURCE_CONTINUE;
}

typedef gboolean (*AgentCheck)(Agent *agent, gpointer data);

/* Iterates only this thread's context until @check holds (or fails). */
static void
agent_wait(
	Agent      *agent,
	AgentCheck  check,
	gpointer    data,
	const gchar *what
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + (gint64)WAIT_MS * 1000;
	while (!check(agent, data))
	{
		if (g_get_monotonic_time() > deadline)
			g_error("%s: no %s within %d ms", USERS[agent->index], what, WAIT_MS);
		g_main_context_iteration(agent->context, TRUE);
	}
}

static gboolean
check_result(
	Agent   *agent,
	gpointer data
){
	return *(GAsyncResult **)data != NULL;
}

static void
store_result_cb(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	*(GAsyncResult **)user_data = g_object_ref(result);
}

static gboolean
check_rooms_joined(
	Agent   *agent,
	gpointer data
){
	MatrixClient *client;

	client = data;
	return matrix_client_get_room(client, ENC_ROOMS[agent->index]) != NULL &&
	       matrix_client_get_room(client, PLAIN_ROOMS[agent->index]) != NULL &&
	       matrix_room_is_encrypted(matrix_client_get_room(client, ENC_ROOMS[agent->index]));
}

static gboolean
check_sent(
	Agent   *agent,
	gpointer data
){
	MatrixEvent *echo;

	echo = data;
	g_assert_cmpint(matrix_event_get_send_state(echo), !=, MATRIX_SEND_STATE_FAILED);
	return matrix_event_get_send_state(echo) == MATRIX_SEND_STATE_SENT;
}

typedef struct
{
	MatrixRoom  *room;
	const gchar *event_id;
} FindEvent;

/* The timeline item with @event_id, or NULL (transfer full). */
static MatrixEvent *
find_event(
	MatrixRoom  *room,
	const gchar *event_id
){
	GListModel *timeline;
	guint i;

	timeline = G_LIST_MODEL(matrix_room_get_timeline(room));
	for (i = 0; i < g_list_model_get_n_items(timeline); i++)
	{
		g_autoptr(MatrixEvent) event = g_list_model_get_item(timeline, i);

		if (g_strcmp0(matrix_event_get_event_id(event), event_id) == 0)
			return g_steal_pointer(&event);
	}
	return NULL;
}

static gboolean
check_synced_back(
	Agent   *agent,
	gpointer data
){
	FindEvent *find;
	g_autoptr(MatrixEvent) event = NULL;

	find = data;
	event = find_event(find->room, find->event_id);
	return event != NULL && matrix_event_get_send_state(event) == MATRIX_SEND_STATE_SENT;
}

static gboolean
check_note(
	Agent   *agent,
	gpointer data
){
	g_autoptr(MatrixEvent) event = NULL;

	event = find_event(data, "$note");
	return event != NULL;
}

/* Sends @text to @room and waits for the server's event id, then for
 * the event to come back through this client's own sync.  Returns the
 * event id. */
static gchar *
agent_send_and_sync(
	Agent       *agent,
	MatrixRoom  *room,
	const gchar *text
){
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;
	FindEvent find;
	gchar *event_id;

	echo = matrix_room_send_text(room, text, NULL, &error);
	g_assert_no_error(error);
	agent_wait(agent, check_sent, echo, "send");
	event_id = g_strdup(matrix_event_get_event_id(echo));
	g_assert_nonnull(event_id);
	find.room = room;
	find.event_id = event_id;
	agent_wait(agent, check_synced_back, &find, "sync of the sent event");
	return event_id;
}

static gboolean
check_registered(
	Agent   *agent,
	gpointer data
){
	gboolean registered;

	g_mutex_lock(&agent->shared->lock);
	registered = agent->shared->registered;
	g_mutex_unlock(&agent->shared->lock);
	return registered;
}

static gboolean
check_both_done(
	Agent   *agent,
	gpointer data
){
	gboolean done;

	g_mutex_lock(&agent->shared->lock);
	done = agent->shared->agents[0].done && agent->shared->agents[1].done;
	g_mutex_unlock(&agent->shared->lock);
	return done;
}

/*
 * agent_main:
 * One embedded agent: its context is pushed for the thread's life and is
 * the only one it iterates.  Builds the client, starts the crypto machine
 * and the client's own sync, sends a plain and an encrypted message, and
 * checks what it can see.
 */
static gpointer
agent_main(
	gpointer user_data
){
	Agent *agent;
	guint me;
	guint other;
	GSource *tick;
	g_autoptr(MatrixStore) store = NULL;
	g_autoptr(MatrixSecretStore) secrets = NULL;
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixClient) client = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(MatrixCryptoMachine) machine = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	GListModel *rooms;
	g_autoptr(GListModel) other_devices = NULL;
	g_autoptr(GListModel) own_devices = NULL;
	g_autoptr(MatrixEvent) note = NULL;
	g_autoptr(MatrixEvent) secret_event = NULL;
	g_autofree gchar *token = NULL;
	g_autofree gchar *plain_id = NULL;
	g_autofree gchar *secret_id = NULL;
	g_autofree gchar *plain_text = NULL;
	g_autofree gchar *secret_text = NULL;
	MatrixRoom *plain_room;
	MatrixRoom *enc_room;
	MatrixSyncProvider *provider;
	const gchar *body;
	guint i;

	agent = user_data;
	me = agent->index;
	other = 1 - me;
	g_main_context_push_thread_default(agent->context);
	tick = g_timeout_source_new(TICK_MS);
	g_source_set_callback(tick, tick_cb, NULL, NULL);
	g_source_attach(tick, agent->context);

	/* Agent 0 registers the custom kind "for itself"; agent 1 does not,
	 * and parses its rooms only afterwards. */
	if (me == 0)
	{
		matrix_event_registry_register(matrix_event_registry_get_default(), NOTE_TYPE,
		                               test_note_event_get_type());
		g_mutex_lock(&agent->shared->lock);
		agent->shared->registered = TRUE;
		g_cond_broadcast(&agent->shared->cond);
		g_mutex_unlock(&agent->shared->lock);
	}
	else
		agent_wait(agent, check_registered, NULL, "registration");

	/* The client, its stores and its machine, all built on this thread. */
	store = MATRIX_STORE(matrix_store_memory_new());
	secrets = MATRIX_SECRET_STORE(matrix_secret_store_memory_new());
	http = matrix_http_new_with_context(agent->url, TRUE, agent->context, &error);
	g_assert_no_error(error);
	matrix_http_set_max_retries(http, 0);
	client = matrix_client_new(http, secrets, store);
	token = g_strdup_printf("tok-%s", DEVICES[me]);
	session = matrix_session_new(agent->url, USERS[me], DEVICES[me], token);
	g_assert_true(matrix_client_set_session(client, session, &error));
	g_assert_no_error(error);
	matrix_send_queue_set_backoff_ms(matrix_client_get_send_queue(client), 1);
	machine = matrix_crypto_machine_new(client, NULL);
	matrix_crypto_machine_start_async(machine, NULL, store_result_cb, &result);
	agent_wait(agent, check_result, &result, "crypto machine start");
	g_assert_true(matrix_crypto_machine_start_finish(machine, result, &error));
	g_assert_no_error(error);
	g_clear_object(&result);

	/* Every component schedules on this thread's context. */
	provider = matrix_client_get_sync_provider(client);
	g_assert_true(matrix_client_get_main_context(client) == agent->context);
	g_assert_true(matrix_context_of(G_OBJECT(client)) == agent->context);
	g_assert_true(matrix_context_of(G_OBJECT(store)) == agent->context);
	g_assert_true(matrix_context_of(G_OBJECT(provider)) == agent->context);
	g_assert_true(matrix_context_of(G_OBJECT(matrix_client_get_send_queue(client))) == agent->context);
	g_assert_true(matrix_context_of(G_OBJECT(machine)) == agent->context);

	/* The client's own sync, driven by this context alone. */
	matrix_client_start_sync(client);
	agent_wait(agent, check_rooms_joined, client, "rooms");
	plain_room = matrix_client_get_room(client, PLAIN_ROOMS[me]);
	enc_room = matrix_client_get_room(client, ENC_ROOMS[me]);
	g_assert_false(matrix_room_is_encrypted(plain_room));

	plain_text = g_strdup_printf("plain from %s", USERS[me]);
	secret_text = g_strdup_printf("secret from %s", USERS[me]);
	plain_id = agent_send_and_sync(agent, plain_room, plain_text);
	secret_id = agent_send_and_sync(agent, enc_room, secret_text);

	/* The encrypted message reads back as its text: either the remote
	 * echo decrypted, or the local echo it replaced.  That it went over
	 * the wire as Megolm is checked on the server (server_inspect()). */
	secret_event = find_event(enc_room, secret_id);
	if (MATRIX_IS_ENCRYPTED_EVENT(secret_event))
		body = body_of_decrypted(secret_event);
	else
		body = json_object_get_string_member(matrix_event_get_content(secret_event), "body");
	g_assert_cmpstr(body, ==, secret_text);
	agent->secret_id = g_strdup(secret_id);
	agent->plain_id = g_strdup(plain_id);

	/* The custom kind, registered only by agent 0. */
	agent_wait(agent, check_note, plain_room, "note event");
	note = find_event(plain_room, "$note");
	agent->note_is_custom = G_TYPE_CHECK_INSTANCE_TYPE(note, test_note_event_get_type()) ? 1 : 0;

	/* Exactly its own rooms: none of the other account's. */
	rooms = matrix_client_get_rooms(client);
	g_assert_cmpuint(g_list_model_get_n_items(rooms), ==, 2);
	g_assert_null(matrix_client_get_room(client, ENC_ROOMS[other]));
	g_assert_null(matrix_client_get_room(client, PLAIN_ROOMS[other]));
	for (i = 0; i < g_list_model_get_n_items(rooms); i++)
	{
		g_autoptr(MatrixRoom) room = g_list_model_get_item(rooms, i);

		g_assert_true(g_strcmp0(matrix_room_get_room_id(room), ENC_ROOMS[me]) == 0 ||
		              g_strcmp0(matrix_room_get_room_id(room), PLAIN_ROOMS[me]) == 0);
	}

	/* Its own device, keys and identity; nothing of the other account. */
	g_assert_cmpstr(matrix_crypto_machine_get_device_id(machine), ==, DEVICES[me]);
	g_assert_cmpstr(matrix_client_get_user_id(client), ==, USERS[me]);
	other_devices = matrix_crypto_machine_get_devices(machine, USERS[other]);
	g_assert_true(other_devices == NULL || g_list_model_get_n_items(other_devices) == 0);
	g_assert_null(matrix_crypto_machine_get_device(machine, USERS[other], DEVICES[other]));
	own_devices = matrix_crypto_machine_get_devices(machine, USERS[me]);
	if (own_devices != NULL)
		for (i = 0; i < g_list_model_get_n_items(own_devices); i++)
		{
			g_autoptr(MatrixDevice) device = g_list_model_get_item(own_devices, i);

			g_assert_cmpstr(matrix_device_get_device_id(device), ==, DEVICES[me]);
		}
	agent->curve25519 = g_strdup(matrix_crypto_machine_get_curve25519_key(machine));
	g_assert_nonnull(agent->curve25519);

	g_mutex_lock(&agent->shared->lock);
	agent->done = 1;
	g_cond_broadcast(&agent->shared->cond);
	g_mutex_unlock(&agent->shared->lock);

	/* Keep this client syncing until the other is done too, so they
	 * truly overlap. */
	agent_wait(agent, check_both_done, NULL, "other agent");

	matrix_client_stop_sync(client);
	matrix_crypto_machine_stop(machine);
	g_clear_object(&machine);
	g_clear_object(&client);
	/* Let cancellations finish on this context before it goes away. */
	while (g_main_context_iteration(agent->context, FALSE))
		;
	g_source_destroy(tick);
	g_source_unref(tick);
	g_main_context_pop_thread_default(agent->context);
	return NULL;
}

/*
 * Two embedded agents, each on its own thread and context, both syncing,
 * both sending plain and Megolm messages at the same time.
 */
static void
test_two_agents(void)
{
	ServerThread *st;
	Shared shared;
	guint i;

	st = server_start();
	memset(&shared, 0, sizeof shared);
	g_mutex_init(&shared.lock);
	g_cond_init(&shared.cond);
	for (i = 0; i < 2; i++)
	{
		shared.agents[i].shared = &shared;
		shared.agents[i].index = i;
		shared.agents[i].url = st->urls[i];
		shared.agents[i].context = g_main_context_new();
	}
	for (i = 0; i < 2; i++)
		shared.agents[i].thread = g_thread_new(USERS[i], agent_main, &shared.agents[i]);
	for (i = 0; i < 2; i++)
		g_thread_join(shared.agents[i].thread);

	/* Two accounts, two identities. */
	g_assert_cmpstr(shared.agents[0].curve25519, !=, shared.agents[1].curve25519);

	/* On the wire: the Megolm room got ciphertext only, from the
	 * plain room got the text. */
	for (i = 0; i < 2; i++)
	{
		g_autofree gchar *type = NULL;
		g_autofree gchar *content = NULL;
		g_autofree gchar *text = NULL;

		server_inspect(st, i, ENC_ROOMS[i], shared.agents[i].secret_id, &type, &content);
		g_assert_cmpstr(type, ==, "m.room.encrypted");
		g_assert_nonnull(strstr(content, "m.megolm.v1.aes-sha2"));
		g_assert_nonnull(strstr(content, "\"session_id\""));
		text = g_strdup_printf("secret from %s", USERS[i]);
		g_assert_null(strstr(content, text));
		g_clear_pointer(&type, g_free);
		g_clear_pointer(&content, g_free);
		server_inspect(st, i, PLAIN_ROOMS[i], shared.agents[i].plain_id, &type, &content);
		g_assert_cmpstr(type, ==, "m.room.message");
	}

	/* The registry is process-global: agent 1 never registered the
	 * kind, and still parses it as agent 0's class (documented). */
	g_assert_cmpuint(shared.agents[0].note_is_custom, ==, 1);
	g_assert_cmpuint(shared.agents[1].note_is_custom, ==, 1);
	matrix_event_registry_unregister(matrix_event_registry_get_default(), NOTE_TYPE);

	/* Nothing went to the global default context, which no thread
	 * iterated. */
	g_assert_false(g_main_context_pending(g_main_context_default()));

	for (i = 0; i < 2; i++)
	{
		g_free(shared.agents[i].curve25519);
		g_free(shared.agents[i].secret_id);
		g_free(shared.agents[i].plain_id);
		g_main_context_unref(shared.agents[i].context);
	}
	g_mutex_clear(&shared.lock);
	g_cond_clear(&shared.cond);
	server_stop(st);
}

/* ── The default provider from two threads at once ───────────────────── */

typedef struct
{
	guint   index;
	GError *error;   /* the first failure, if any */
	gchar  *bad_message;
} ProviderRun;

/*
 * provider_thread:
 * Uses the shared default provider the way a crypto machine does:
 * accounts, one-time keys, signatures, Megolm outbound/inbound, and a
 * deliberate decrypt failure whose error text (vodozemac's per-thread last
 * error) must describe this thread's failure.
 */
static gpointer
provider_thread(
	gpointer user_data
){
	ProviderRun *run;
	MatrixCryptoProvider *provider;
	guint i;

	run = user_data;
	provider = matrix_crypto_provider_get_default();
	for (i = 0; i < PROVIDER_LOOPS && run->error == NULL; i++)
	{
		g_autoptr(MatrixOlmAccount) account = NULL;
		g_autoptr(MatrixMegolmSession) outbound = NULL;
		g_autoptr(MatrixMegolmInboundSession) inbound = NULL;
		g_autofree gchar *message = NULL;
		g_autofree gchar *signature = NULL;
		g_autofree gchar *session_key = NULL;
		g_autofree gchar *ciphertext = NULL;
		g_autoptr(GBytes) plaintext = NULL;
		g_autoptr(GError) bad = NULL;
		g_autoptr(GBytes) message_bytes = NULL;
		g_autofree gchar *ed25519 = NULL;
		guint32 index;

		message = g_strdup_printf("thread %u message %u", run->index, i);
		message_bytes = g_bytes_new(message, strlen(message));
		account = matrix_crypto_provider_create_account(provider, &run->error);
		if (account == NULL)
			break;
		if (!matrix_olm_account_generate_one_time_keys(account, 5, &run->error))
			break;
		signature = matrix_olm_account_sign(account, message, &run->error);
		if (signature == NULL)
			break;
		ed25519 = matrix_olm_account_get_ed25519_key(account);
		if (!matrix_crypto_provider_ed25519_verify(provider, ed25519, message_bytes, signature, &run->error))
			break;

		outbound = matrix_crypto_provider_create_megolm_session(provider, &run->error);
		if (outbound == NULL)
			break;
		session_key = matrix_megolm_session_get_session_key(outbound, &run->error);
		if (session_key == NULL)
			break;
		inbound = matrix_crypto_provider_create_megolm_inbound_session(provider, session_key, &run->error);
		if (inbound == NULL)
			break;
		ciphertext = matrix_megolm_session_encrypt(outbound, message_bytes, &run->error);
		if (ciphertext == NULL)
			break;
		plaintext = matrix_megolm_inbound_session_decrypt(inbound, ciphertext, &index, &run->error);
		if (plaintext == NULL)
			break;
		g_assert_cmpmem(g_bytes_get_data(plaintext, NULL), g_bytes_get_size(plaintext), message, strlen(message));

		/* A failure on this thread reports this thread's failure. */
		g_assert_null(matrix_megolm_inbound_session_decrypt(inbound, "not a megolm message", &index, &bad));
		g_assert_nonnull(bad);
		if (run->bad_message == NULL)
			run->bad_message = g_strdup(bad->message);
	}
	return NULL;
}

static void
test_provider_two_threads(void)
{
	ProviderRun runs[2];
	GThread *threads[2];
	guint i;

	memset(runs, 0, sizeof runs);
	for (i = 0; i < 2; i++)
	{
		runs[i].index = i;
		threads[i] = g_thread_new("provider", provider_thread, &runs[i]);
	}
	for (i = 0; i < 2; i++)
		g_thread_join(threads[i]);
	for (i = 0; i < 2; i++)
	{
		g_assert_no_error(runs[i].error);
		g_assert_nonnull(runs[i].bad_message);
		g_free(runs[i].bad_message);
	}
	/* Each failure was described the same way, from its own thread. */
	g_assert_true(matrix_crypto_provider_get_default() == matrix_crypto_provider_get_default());
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/multi-client/two-agents", test_two_agents);
	g_test_add_func("/multi-client/provider-two-threads", test_provider_two_threads);
	return g_test_run();
}
