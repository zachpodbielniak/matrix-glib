/* mock-e2ee.c - a stateful in-process homeserver for end-to-end encryption tests
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * #included by the E2EE suites (after mock-homeserver.c).  It implements,
 * on top of MockHomeserver, just enough of a homeserver for several
 * clients/devices (told apart by access token) to talk to each other:
 * key upload/query/claim with fallback keys, cross-signing upload (with a
 * dummy UIA stage) and signature merging, to-device inboxes, rooms with a
 * shared timeline, /members, account data and key backup.  Nothing leaves
 * the process.
 *
 * Syncing is driven by the test: e2ee_sync() builds a /sync-shaped
 * response for one device from the server state and feeds it through the
 * same entry points the sync provider uses, then e2ee_settle() runs the
 * main loop until no device has an operation in flight.
 */

#include "mock-homeserver.c"
#include "rooms/matrix-room-private.h"
#include "e2ee/matrix-crypto-machine-private.h"

#include <string.h>

#define E2EE_USER_A "@alice:example.org"
#define E2EE_USER_B "@bob:example.org"
#define E2EE_ROOM   "!secret:example.org"

typedef struct
{
	MockHomeserver *mock;
	GHashTable     *tokens;        /* token -> "user|device" */
	JsonObject     *device_keys;   /* user -> {device -> keys} */
	JsonObject     *otks;          /* "user|device" -> {key_id -> key} */
	JsonObject     *fallbacks;     /* "user|device" -> {key_id -> key} */
	JsonObject     *xsign;         /* user -> {master, self_signing, user_signing} */
	JsonObject     *inbox;         /* "user|device" -> [to-device events] */
	JsonObject     *changed;       /* "user|device" -> {user -> true} */
	JsonObject     *rooms;         /* room -> {members: [...], events: [...]} */
	JsonObject     *cursors;       /* "user|device|room" -> delivered count */
	JsonObject     *account_data;  /* user -> {type -> content} */
	JsonObject     *backup;        /* current version info, or NULL */
	JsonObject     *backup_keys;   /* {rooms: ...} */
	guint           backup_session_gets; /* GET /room_keys/keys/{room}/{session} served */
	guint           next_event;
	guint           next_backup;
	guint           next_batch;
	gboolean        require_uia;
	gboolean        hold_to_device; /* tests that tamper with messages */
	JsonObject     *dehydrated;    /* user -> {device_id, device_data} (MSC3814) */
	gboolean        limited;       /* the next syncs say "limited" (a gap) */
	const gchar    *query_failing; /* /keys/query: this user's server does not answer */
	guint           fail_queries;  /* this many /keys/query get a 502 */
	guint           fail_to_device; /* this many PUT /sendToDevice get a 502 */
	guint           fail_signatures; /* this many /keys/signatures/upload are refused */
	guint           fail_claims;   /* this many /keys/claim get a 502 */
	const gchar    *claim_failing; /* /keys/claim: this user's server does not answer */
	guint           dehydrated_page; /* events per /events page (paging tests) */
} MockE2ee;

typedef struct
{
	MockE2ee            *server;
	gchar               *user_id;
	gchar               *device_id;
	gchar               *token;
	MatrixStore         *store;
	MatrixSecretStore   *secrets;
	MatrixClient        *client;
	MatrixCryptoMachine *machine;
	guint                warnings;
} E2eeDevice;

/* Provider for the next e2ee_device_start() (NULL = the default). */
static MatrixCryptoProvider *e2ee_next_provider = NULL;

/* ── Server helpers ──────────────────────────────────────────────────── */

G_GNUC_UNUSED static gchar *
e2ee_pair(
	const gchar *a,
	const gchar *b
){
	return g_strconcat(a, "|", b, NULL);
}

G_GNUC_UNUSED static JsonObject *
e2ee_child(
	JsonObject  *parent,
	const gchar *name
){
	JsonObject *child;

	if (json_object_has_member(parent, name))
		return json_object_get_object_member(parent, name);
	child = json_object_new();
	json_object_set_object_member(parent, name, child);
	return child;
}

G_GNUC_UNUSED static JsonArray *
e2ee_array(
	JsonObject  *parent,
	const gchar *name
){
	JsonArray *array;

	if (json_object_has_member(parent, name))
		return json_object_get_array_member(parent, name);
	array = json_array_new();
	json_object_set_array_member(parent, name, array);
	return array;
}

/* A deep, mutable copy of a JSON object. */
G_GNUC_UNUSED static JsonObject *
e2ee_copy(
	JsonObject *object
){
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *text = NULL;
	g_autoptr(JsonParser) parser = NULL;

	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, object);
	text = json_to_string(node, FALSE);
	parser = json_parser_new();
	g_assert_true(json_parser_load_from_data(parser, text, -1, NULL));
	return json_object_ref(json_node_get_object(json_parser_get_root(parser)));
}

G_GNUC_UNUSED static JsonObject *
e2ee_parse(
	const gchar *text
){
	g_autoptr(JsonParser) parser = NULL;

	parser = json_parser_new();
	if (text == NULL || !json_parser_load_from_data(parser, text, -1, NULL) ||
	    !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
		return json_object_new();
	return json_object_ref(json_node_get_object(json_parser_get_root(parser)));
}

G_GNUC_UNUSED static void
e2ee_reply(
	SoupServerMessage *msg,
	guint              status,
	JsonObject        *body
){
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *text = NULL;

	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	text = json_to_string(node, FALSE);
	soup_server_message_set_status(msg, status, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, text, strlen(text));
}

G_GNUC_UNUSED static void
e2ee_reply_text(
	SoupServerMessage *msg,
	guint              status,
	const gchar       *text
){
	soup_server_message_set_status(msg, status, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_COPY, text, strlen(text));
}

/* Who sent @request: "user|device", or NULL. */
G_GNUC_UNUSED static const gchar *
e2ee_caller(
	MockE2ee          *server,
	const MockRequest *request
){
	if (request->authorization == NULL || !g_str_has_prefix(request->authorization, "Bearer "))
		return NULL;
	return g_hash_table_lookup(server->tokens, request->authorization + 7);
}

G_GNUC_UNUSED static gchar *
e2ee_caller_user(
	MockE2ee          *server,
	const MockRequest *request
){
	const gchar *pair;
	const gchar *bar;

	pair = e2ee_caller(server, request);
	g_assert_nonnull(pair);
	bar = strchr(pair, '|');
	return g_strndup(pair, bar - pair);
}

/* Every known device hears that @user's keys changed. */
G_GNUC_UNUSED static void
e2ee_mark_changed(
	MockE2ee    *server,
	const gchar *user
){
	GHashTableIter iter;
	gpointer value;

	g_hash_table_iter_init(&iter, server->tokens);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		json_object_set_boolean_member(e2ee_child(server->changed, value), user, TRUE);
}

/* ── Handlers ────────────────────────────────────────────────────────── */

G_GNUC_UNUSED static void
h_keys_upload(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonObject) reply = NULL;
	JsonObject *counts;
	const gchar *pair;
	JsonObject *otks;
	JsonObject *mine;
	GList *members;
	GList *l;

	server = user_data;
	pair = e2ee_caller(server, request);
	g_assert_nonnull(pair);
	body = e2ee_parse(request->body);
	if (json_object_has_member(body, "device_keys"))
	{
		JsonObject *keys;
		const gchar *user;
		const gchar *device;

		keys = json_object_get_object_member(body, "device_keys");
		user = json_object_get_string_member(keys, "user_id");
		device = json_object_get_string_member(keys, "device_id");
		json_object_set_object_member(e2ee_child(server->device_keys, user), device, e2ee_copy(keys));
		e2ee_mark_changed(server, user);
	}
	mine = e2ee_child(server->otks, pair);
	otks = json_object_has_member(body, "one_time_keys") ? json_object_get_object_member(body, "one_time_keys") : NULL;
	members = otks != NULL ? json_object_get_members(otks) : NULL;
	for (l = members; l != NULL; l = l->next)
		json_object_set_object_member(mine, l->data, e2ee_copy(json_object_get_object_member(otks, l->data)));
	g_list_free(members);
	if (json_object_has_member(body, "fallback_keys"))
		json_object_set_object_member(server->fallbacks, pair,
		                              e2ee_copy(json_object_get_object_member(body, "fallback_keys")));
	reply = json_object_new();
	counts = json_object_new();
	json_object_set_int_member(counts, "signed_curve25519", json_object_get_size(mine));
	json_object_set_object_member(reply, "one_time_key_counts", counts);
	e2ee_reply(msg, 200, reply);
}

G_GNUC_UNUSED static void
h_keys_query(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonObject) reply = NULL;
	g_autofree gchar *caller = NULL;
	JsonObject *wanted;
	JsonObject *devices;
	GList *users;
	GList *l;
	static const gchar *const kinds[] = { "master", "self_signing", "user_signing" };
	static const gchar *const outs[] = { "master_keys", "self_signing_keys", "user_signing_keys" };

	server = user_data;
	if (server->fail_queries > 0)
	{
		server->fail_queries--;
		e2ee_reply_text(msg, 502, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"bad gateway\"}");
		return;
	}
	caller = e2ee_caller_user(server, request);
	body = e2ee_parse(request->body);
	wanted = json_object_get_object_member(body, "device_keys");
	reply = json_object_new();
	devices = e2ee_child(reply, "device_keys");
	users = json_object_get_members(wanted);
	for (l = users; l != NULL; l = l->next)
	{
		const gchar *user;
		guint k;

		user = l->data;
		if (g_strcmp0(user, server->query_failing) == 0)
		{
			json_object_set_object_member(e2ee_child(reply, "failures"), strchr(user, ':') + 1,
			                              json_object_new());
			continue;
		}
		json_object_set_object_member(devices, user, json_object_has_member(server->device_keys, user) ?
		                              e2ee_copy(json_object_get_object_member(server->device_keys, user)) :
		                              json_object_new());
		for (k = 0; k < 3; k++)
		{
			JsonObject *xs;

			if (!json_object_has_member(server->xsign, user))
				continue;
			xs = json_object_get_object_member(server->xsign, user);
			if (!json_object_has_member(xs, kinds[k]) || (k == 2 && g_strcmp0(user, caller) != 0))
				continue;
			json_object_set_object_member(e2ee_child(reply, outs[k]), user,
			                              e2ee_copy(json_object_get_object_member(xs, kinds[k])));
		}
	}
	g_list_free(users);
	e2ee_child(reply, "failures");
	e2ee_reply(msg, 200, reply);
}

G_GNUC_UNUSED static void
h_keys_claim(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonObject) reply = NULL;
	JsonObject *wanted;
	JsonObject *out;
	GList *users;
	GList *l;

	server = user_data;
	if (server->fail_claims > 0)
	{
		server->fail_claims--;
		e2ee_reply_text(msg, 502, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"bad gateway\"}");
		return;
	}
	body = e2ee_parse(request->body);
	wanted = json_object_get_object_member(body, "one_time_keys");
	reply = json_object_new();
	out = e2ee_child(reply, "one_time_keys");
	e2ee_child(reply, "failures");
	users = json_object_get_members(wanted);
	for (l = users; l != NULL; l = l->next)
	{
		GList *devices;
		GList *d;

		if (g_strcmp0(l->data, server->claim_failing) == 0)
		{
			e2ee_child(e2ee_child(reply, "failures"), strchr(l->data, ':') + 1);
			continue;
		}
		devices = json_object_get_members(json_object_get_object_member(wanted, l->data));
		for (d = devices; d != NULL; d = d->next)
		{
			g_autofree gchar *pair = NULL;
			JsonObject *pool;
			GList *ids;

			pair = e2ee_pair(l->data, d->data);
			pool = json_object_has_member(server->otks, pair) ? json_object_get_object_member(server->otks, pair) :
			       NULL;
			ids = pool != NULL ? json_object_get_members(pool) : NULL;
			if (ids != NULL)
			{
				JsonObject *claimed;

				claimed = json_object_new();
				json_object_set_object_member(claimed, ids->data,
				                              e2ee_copy(json_object_get_object_member(pool, ids->data)));
				json_object_remove_member(pool, ids->data);
				json_object_set_object_member(e2ee_child(out, l->data), d->data, claimed);
			}
			else if (json_object_has_member(server->fallbacks, pair))
				json_object_set_object_member(e2ee_child(out, l->data), d->data,
				                              e2ee_copy(json_object_get_object_member(server->fallbacks, pair)));
			g_list_free(ids);
		}
		g_list_free(devices);
	}
	g_list_free(users);
	e2ee_reply(msg, 200, reply);
}

G_GNUC_UNUSED static void
h_send_to_device(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autoptr(JsonObject) body = NULL;
	g_autofree gchar *sender = NULL;
	g_auto(GStrv) parts = NULL;
	JsonObject *messages;
	GList *users;
	GList *l;

	server = user_data;
	sender = e2ee_caller_user(server, request);
	if (server->fail_to_device > 0)
	{
		server->fail_to_device--;
		e2ee_reply_text(msg, 502, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"bad gateway\"}");
		return;
	}
	/* /_matrix/client/v3/sendToDevice/{type}/{txn} */
	parts = g_strsplit(request->path, "/", -1);
	body = e2ee_parse(request->body);
	messages = json_object_get_object_member(body, "messages");
	users = json_object_get_members(messages);
	for (l = users; l != NULL; l = l->next)
	{
		JsonObject *per_user;
		GList *devices;
		GList *d;

		per_user = json_object_get_object_member(messages, l->data);
		devices = json_object_get_members(per_user);
		for (d = devices; d != NULL; d = d->next)
		{
			JsonObject *event;
			JsonObject *targets;
			GList *all;
			GList *t;

			/* "*" fans out to every device of the user. */
			targets = json_object_has_member(server->device_keys, l->data) ?
			          json_object_get_object_member(server->device_keys, l->data) : NULL;
			all = strcmp(d->data, "*") == 0 && targets != NULL ? json_object_get_members(targets) :
			      g_list_prepend(NULL, d->data);
			for (t = all; t != NULL; t = t->next)
			{
				g_autofree gchar *pair = NULL;

				pair = e2ee_pair(l->data, t->data);
				event = json_object_new();
				json_object_set_string_member(event, "type", parts[5]);
				json_object_set_string_member(event, "sender", sender);
				json_object_set_object_member(event, "content",
				                              e2ee_copy(json_object_get_object_member(per_user, d->data)));
				json_array_add_object_element(e2ee_array(server->inbox, pair), event);
			}
			g_list_free(all);
		}
		g_list_free(devices);
	}
	g_list_free(users);
	e2ee_reply_text(msg, 200, "{}");
}

G_GNUC_UNUSED static void
h_device_signing(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autoptr(JsonObject) body = NULL;
	g_autofree gchar *user = NULL;
	JsonObject *xs;

	server = user_data;
	user = e2ee_caller_user(server, request);
	body = e2ee_parse(request->body);
	if (server->require_uia && !json_object_has_member(body, "auth"))
	{
		e2ee_reply_text(msg, 401, "{\"flows\":[{\"stages\":[\"m.login.dummy\"]}],\"params\":{},\"session\":\"uia1\"}");
		return;
	}
	xs = json_object_new();
	json_object_set_object_member(xs, "master", e2ee_copy(json_object_get_object_member(body, "master_key")));
	json_object_set_object_member(xs, "self_signing",
	                              e2ee_copy(json_object_get_object_member(body, "self_signing_key")));
	json_object_set_object_member(xs, "user_signing",
	                              e2ee_copy(json_object_get_object_member(body, "user_signing_key")));
	json_object_set_object_member(server->xsign, user, xs);
	e2ee_mark_changed(server, user);
	e2ee_reply_text(msg, 200, "{}");
}

/* Merges the signatures of @signed into @stored. */
G_GNUC_UNUSED static void
e2ee_merge_signatures(
	JsonObject *stored,
	JsonObject *signed_object
){
	JsonObject *from;
	JsonObject *into;
	GList *users;
	GList *l;

	if (!json_object_has_member(signed_object, "signatures"))
		return;
	from = json_object_get_object_member(signed_object, "signatures");
	into = e2ee_child(stored, "signatures");
	users = json_object_get_members(from);
	for (l = users; l != NULL; l = l->next)
	{
		JsonObject *src;
		JsonObject *dst;
		GList *keys;
		GList *k;

		src = json_object_get_object_member(from, l->data);
		dst = e2ee_child(into, l->data);
		keys = json_object_get_members(src);
		for (k = keys; k != NULL; k = k->next)
			json_object_set_string_member(dst, k->data, json_object_get_string_member(src, k->data));
		g_list_free(keys);
	}
	g_list_free(users);
}

G_GNUC_UNUSED static void
h_signatures_upload(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autoptr(JsonObject) body = NULL;
	GList *users;
	GList *l;

	server = user_data;
	if (server->fail_signatures > 0)
	{
		server->fail_signatures--;
		e2ee_reply_text(msg, 403, "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"not now\"}");
		return;
	}
	body = e2ee_parse(request->body);
	users = json_object_get_members(body);
	for (l = users; l != NULL; l = l->next)
	{
		JsonObject *targets;
		GList *ids;
		GList *i;

		targets = json_object_get_object_member(body, l->data);
		ids = json_object_get_members(targets);
		for (i = ids; i != NULL; i = i->next)
		{
			JsonObject *stored;
			JsonObject *xs;

			stored = NULL;
			if (json_object_has_member(server->device_keys, l->data) &&
			    json_object_has_member(json_object_get_object_member(server->device_keys, l->data), i->data))
				stored = json_object_get_object_member(json_object_get_object_member(server->device_keys, l->data),
				                                       i->data);
			xs = json_object_has_member(server->xsign, l->data) ? json_object_get_object_member(server->xsign, l->data)
			                                                   : NULL;
			if (stored == NULL && xs != NULL)
			{
				g_autofree gchar *key_id = NULL;
				JsonObject *master;

				master = json_object_get_object_member(xs, "master");
				key_id = g_strconcat("ed25519:", (const gchar *)i->data, NULL);
				if (json_object_has_member(json_object_get_object_member(master, "keys"), key_id))
					stored = master;
			}
			if (stored != NULL)
				e2ee_merge_signatures(stored, json_object_get_object_member(targets, i->data));
		}
		g_list_free(ids);
		e2ee_mark_changed(server, l->data);
	}
	g_list_free(users);
	e2ee_reply_text(msg, 200, "{\"failures\":{}}");
}

G_GNUC_UNUSED static void
h_account_data(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_auto(GStrv) parts = NULL;
	JsonObject *mine;

	server = user_data;
	/* /_matrix/client/v3/user/{user}/account_data/{type} */
	parts = g_strsplit(request->path, "/", -1);
	g_assert_cmpuint(g_strv_length(parts), ==, 8);
	mine = e2ee_child(server->account_data, parts[5]);
	if (strcmp(request->method, "PUT") == 0)
	{
		json_object_set_object_member(mine, parts[7], e2ee_parse(request->body));
		e2ee_reply_text(msg, 200, "{}");
		return;
	}
	if (!json_object_has_member(mine, parts[7]))
	{
		e2ee_reply_text(msg, 404, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"no such account data\"}");
		return;
	}
	e2ee_reply(msg, 200, json_object_get_object_member(mine, parts[7]));
}

G_GNUC_UNUSED static void
h_room_send(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_auto(GStrv) parts = NULL;
	g_autofree gchar *sender = NULL;
	g_autofree gchar *event_id = NULL;
	g_autofree gchar *reply = NULL;
	JsonObject *room;
	JsonObject *event;

	server = user_data;
	sender = e2ee_caller_user(server, request);
	/* /_matrix/client/v3/rooms/{room}/send/{type}/{txn} */
	parts = g_strsplit(request->path, "/", -1);
	room = e2ee_child(server->rooms, parts[5]);
	event_id = g_strdup_printf("$ev%u", ++server->next_event);
	event = json_object_new();
	json_object_set_string_member(event, "event_id", event_id);
	json_object_set_string_member(event, "type", parts[7]);
	json_object_set_string_member(event, "sender", sender);
	json_object_set_int_member(event, "origin_server_ts", g_get_real_time() / 1000);
	json_object_set_object_member(event, "content", e2ee_parse(request->body));
	json_array_add_object_element(e2ee_array(room, "events"), event);
	reply = g_strdup_printf("{\"event_id\":\"%s\"}", event_id);
	e2ee_reply_text(msg, 200, reply);
}

G_GNUC_UNUSED static void
h_members(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_auto(GStrv) parts = NULL;
	g_autoptr(JsonObject) reply = NULL;
	JsonArray *chunk;
	JsonArray *members;
	guint i;

	server = user_data;
	parts = g_strsplit(request->path, "/", -1);
	members = e2ee_array(e2ee_child(server->rooms, parts[5]), "members");
	reply = json_object_new();
	chunk = json_array_new();
	for (i = 0; i < json_array_get_length(members); i++)
	{
		JsonObject *event;
		JsonObject *content;

		event = json_object_new();
		json_object_set_string_member(event, "type", "m.room.member");
		json_object_set_string_member(event, "state_key", json_array_get_string_element(members, i));
		json_object_set_string_member(event, "sender", json_array_get_string_element(members, i));
		json_object_set_string_member(event, "event_id", "$member");
		json_object_set_int_member(event, "origin_server_ts", 4);
		content = json_object_new();
		json_object_set_string_member(content, "membership", "join");
		json_object_set_object_member(event, "content", content);
		json_array_add_object_element(chunk, event);
	}
	json_object_set_array_member(reply, "chunk", chunk);
	e2ee_reply(msg, 200, reply);
}

G_GNUC_UNUSED static void
h_backup_version(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autoptr(JsonObject) body = NULL;
	g_autofree gchar *version = NULL;
	g_autofree gchar *reply = NULL;

	server = user_data;
	if (strcmp(request->method, "GET") == 0)
	{
		if (server->backup == NULL)
			e2ee_reply_text(msg, 404, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"no backup\"}");
		else
			e2ee_reply(msg, 200, server->backup);
		return;
	}
	body = e2ee_parse(request->body);
	version = g_strdup_printf("%u", ++server->next_backup);
	g_clear_pointer(&server->backup, json_object_unref);
	server->backup = e2ee_copy(body);
	json_object_set_string_member(server->backup, "version", version);
	g_clear_pointer(&server->backup_keys, json_object_unref);
	server->backup_keys = json_object_new();
	reply = g_strdup_printf("{\"version\":\"%s\"}", version);
	e2ee_reply_text(msg, 200, reply);
}

G_GNUC_UNUSED /* GET /room_keys/keys/{roomId}/{sessionId}: one backed-up session.  Room
 * ids hold no '/', so the first segment is the room and the rest (a
 * base64 session id may hold '/') the session. */
static void
h_backup_session(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autofree gchar *expected = NULL;
	g_autofree gchar *room = NULL;
	const gchar *rest;
	const gchar *slash;
	JsonObject *sessions;

	(void)mock;
	server = user_data;
	server->backup_session_gets++;
	if (server->backup == NULL)
	{
		e2ee_reply_text(msg, 404, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"no backup\"}");
		return;
	}
	expected = g_strconcat("version=", json_object_get_string_member(server->backup, "version"), NULL);
	if (g_strcmp0(request->query, expected) != 0)
	{
		e2ee_reply_text(msg, 403, "{\"errcode\":\"M_WRONG_ROOM_KEYS_VERSION\",\"error\":\"wrong version\"}");
		return;
	}
	rest = request->path + strlen("/_matrix/client/v3/room_keys/keys/");
	slash = strchr(rest, '/');
	if (slash == NULL)
	{
		e2ee_reply_text(msg, 400, "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"bad path\"}");
		return;
	}
	room = g_strndup(rest, (gsize)(slash - rest));
	sessions = NULL;
	if (server->backup_keys != NULL && json_object_has_member(server->backup_keys, "rooms"))
	{
		JsonObject *rooms = json_object_get_object_member(server->backup_keys, "rooms");

		if (json_object_has_member(rooms, room))
			sessions = json_object_get_object_member(json_object_get_object_member(rooms, room), "sessions");
	}
	if (sessions == NULL || !json_object_has_member(sessions, slash + 1))
	{
		e2ee_reply_text(msg, 404, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"no such session\"}");
		return;
	}
	e2ee_reply(msg, 200, json_object_get_object_member(sessions, slash + 1));
}

static void
h_backup_keys(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autoptr(JsonObject) body = NULL;
	g_autofree gchar *expected = NULL;
	JsonObject *rooms;
	GList *ids;
	GList *l;

	server = user_data;
	if (server->backup == NULL)
	{
		e2ee_reply_text(msg, 404, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"no backup\"}");
		return;
	}
	expected = g_strconcat("version=", json_object_get_string_member(server->backup, "version"), NULL);
	if (g_strcmp0(request->query, expected) != 0)
	{
		e2ee_reply_text(msg, 403, "{\"errcode\":\"M_WRONG_ROOM_KEYS_VERSION\",\"error\":\"wrong version\"}");
		return;
	}
	if (strcmp(request->method, "GET") == 0)
	{
		e2ee_reply(msg, 200, server->backup_keys);
		return;
	}
	body = e2ee_parse(request->body);
	rooms = json_object_get_object_member(body, "rooms");
	ids = json_object_get_members(rooms);
	for (l = ids; l != NULL; l = l->next)
	{
		JsonObject *sessions;
		JsonObject *stored;
		GList *s;
		GList *sl;

		sessions = json_object_get_object_member(json_object_get_object_member(rooms, l->data), "sessions");
		stored = e2ee_child(e2ee_child(e2ee_child(server->backup_keys, "rooms"), l->data), "sessions");
		s = json_object_get_members(sessions);
		for (sl = s; sl != NULL; sl = sl->next)
			json_object_set_object_member(stored, sl->data, e2ee_copy(json_object_get_object_member(sessions,
			                                                                                       sl->data)));
		g_list_free(s);
	}
	g_list_free(ids);
	e2ee_reply_text(msg, 200, "{\"etag\":\"1\",\"count\":1}");
}

/* ── Dehydrated devices (MSC3814) ────────────────────────────────────── */

#define E2EE_DEHYDRATED_PATH "/_matrix/client/unstable/org.matrix.msc3814.v1/dehydrated_device"

/* Forgets @user's dehydrated device: record, keys, OTKs and inbox. */
G_GNUC_UNUSED static void
e2ee_drop_dehydrated(
	MockE2ee    *server,
	const gchar *user
){
	g_autofree gchar *pair = NULL;
	JsonObject *record;
	const gchar *device_id;

	if (!json_object_has_member(server->dehydrated, user))
		return;
	record = json_object_get_object_member(server->dehydrated, user);
	device_id = json_object_get_string_member(record, "device_id");
	pair = e2ee_pair(user, device_id);
	if (json_object_has_member(server->device_keys, user))
		json_object_remove_member(json_object_get_object_member(server->device_keys, user), device_id);
	if (json_object_has_member(server->otks, pair))
		json_object_remove_member(server->otks, pair);
	if (json_object_has_member(server->fallbacks, pair))
		json_object_remove_member(server->fallbacks, pair);
	if (json_object_has_member(server->inbox, pair))
		json_object_remove_member(server->inbox, pair);
	json_object_remove_member(server->dehydrated, user);
	e2ee_mark_changed(server, user);
}

G_GNUC_UNUSED static void
h_dehydrated(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autofree gchar *user = NULL;
	g_autofree gchar *reply = NULL;
	g_autoptr(JsonObject) body = NULL;
	g_autofree gchar *pair = NULL;
	JsonObject *record;
	JsonObject *mine;
	JsonObject *otks;
	const gchar *device_id;
	GList *members;
	GList *l;

	server = user_data;
	user = e2ee_caller_user(server, request);
	if (strcmp(request->method, "GET") == 0 || strcmp(request->method, "DELETE") == 0)
	{
		if (!json_object_has_member(server->dehydrated, user))
		{
			e2ee_reply_text(msg, 404, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No dehydrated device\"}");
			return;
		}
		record = json_object_get_object_member(server->dehydrated, user);
		if (strcmp(request->method, "GET") == 0)
		{
			e2ee_reply(msg, 200, record);
			return;
		}
		reply = g_strdup_printf("{\"device_id\":\"%s\"}", json_object_get_string_member(record, "device_id"));
		e2ee_drop_dehydrated(server, user);
		e2ee_reply_text(msg, 200, reply);
		return;
	}

	/* PUT: replaces any previous one, publishes keys like /keys/upload. */
	body = e2ee_parse(request->body);
	if (!json_object_has_member(body, "device_keys") || !json_object_has_member(body, "device_data"))
	{
		e2ee_reply_text(msg, 400, "{\"errcode\":\"M_BAD_JSON\",\"error\":\"missing fields\"}");
		return;
	}
	e2ee_drop_dehydrated(server, user);
	device_id = json_object_get_string_member(body, "device_id");
	record = json_object_new();
	json_object_set_string_member(record, "device_id", device_id);
	json_object_set_object_member(record, "device_data",
	                              e2ee_copy(json_object_get_object_member(body, "device_data")));
	json_object_set_object_member(server->dehydrated, user, record);
	json_object_set_object_member(e2ee_child(server->device_keys, user), device_id,
	                              e2ee_copy(json_object_get_object_member(body, "device_keys")));
	pair = e2ee_pair(user, device_id);
	mine = e2ee_child(server->otks, pair);
	otks = json_object_has_member(body, "one_time_keys") ? json_object_get_object_member(body, "one_time_keys") :
	       NULL;
	members = otks != NULL ? json_object_get_members(otks) : NULL;
	for (l = members; l != NULL; l = l->next)
		json_object_set_object_member(mine, l->data, e2ee_copy(json_object_get_object_member(otks, l->data)));
	g_list_free(members);
	if (json_object_has_member(body, "fallback_keys"))
		json_object_set_object_member(server->fallbacks, pair,
		                              e2ee_copy(json_object_get_object_member(body, "fallback_keys")));
	e2ee_mark_changed(server, user);
	reply = g_strdup_printf("{\"device_id\":\"%s\"}", device_id);
	e2ee_reply_text(msg, 200, reply);
}

/* GET .../dehydrated_device/{id}/events?from=N: pages of the inbox. */
G_GNUC_UNUSED static void
h_dehydrated_events(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	g_autofree gchar *user = NULL;
	g_autofree gchar *raw_id = NULL;
	g_autofree gchar *device_id = NULL;
	g_autofree gchar *pair = NULL;
	g_autoptr(JsonObject) reply = NULL;
	JsonArray *inbox;
	JsonArray *page;
	const gchar *rest;
	guint from;
	guint i;
	guint size;

	server = user_data;
	user = e2ee_caller_user(server, request);
	rest = request->path + strlen(E2EE_DEHYDRATED_PATH "/");
	g_assert_true(g_str_has_suffix(rest, "/events"));
	raw_id = g_strndup(rest, strlen(rest) - strlen("/events"));
	device_id = g_uri_unescape_string(raw_id, NULL);
	if (!json_object_has_member(server->dehydrated, user) ||
	    g_strcmp0(json_object_get_string_member(json_object_get_object_member(server->dehydrated, user),
	                                            "device_id"), device_id) != 0)
	{
		e2ee_reply_text(msg, 403, "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"not your dehydrated device\"}");
		return;
	}
	pair = e2ee_pair(user, device_id);
	inbox = json_object_has_member(server->inbox, pair) ? json_object_get_array_member(server->inbox, pair) : NULL;
	from = request->query != NULL && g_str_has_prefix(request->query, "from=d") ?
	       (guint)g_ascii_strtoull(request->query + 6, NULL, 10) : 0;
	size = server->dehydrated_page > 0 ? server->dehydrated_page : 100;
	reply = json_object_new();
	page = json_array_new();
	for (i = from; inbox != NULL && i < json_array_get_length(inbox) && i < from + size; i++)
		json_array_add_object_element(page, e2ee_copy(json_array_get_object_element(inbox, i)));
	json_object_set_array_member(reply, "events", page);
	if (inbox != NULL && from + size < json_array_get_length(inbox))
	{
		g_autofree gchar *next = g_strdup_printf("d%u", from + size);

		json_object_set_string_member(reply, "next_batch", next);
	}
	e2ee_reply(msg, 200, reply);
}

/* ── Lifecycle ───────────────────────────────────────────────────────── */

G_GNUC_UNUSED static MockE2ee *
mock_e2ee_new(void)
{
	MockE2ee *server;

	server = g_new0(MockE2ee, 1);
	server->mock = mock_homeserver_new();
	server->tokens = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	server->device_keys = json_object_new();
	server->otks = json_object_new();
	server->fallbacks = json_object_new();
	server->xsign = json_object_new();
	server->inbox = json_object_new();
	server->changed = json_object_new();
	server->rooms = json_object_new();
	server->cursors = json_object_new();
	server->account_data = json_object_new();
	server->require_uia = TRUE;
	server->dehydrated = json_object_new();
	mock_homeserver_add_handler(server->mock, "PUT", E2EE_DEHYDRATED_PATH, h_dehydrated, server);
	mock_homeserver_add_handler(server->mock, "GET", E2EE_DEHYDRATED_PATH, h_dehydrated, server);
	mock_homeserver_add_handler(server->mock, "DELETE", E2EE_DEHYDRATED_PATH, h_dehydrated, server);
	mock_homeserver_add_handler(server->mock, "GET", E2EE_DEHYDRATED_PATH "/*", h_dehydrated_events, server);
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/keys/upload", h_keys_upload, server);
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/keys/query", h_keys_query, server);
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/keys/claim", h_keys_claim, server);
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/sendToDevice/*", h_send_to_device, server);
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/keys/device_signing/upload",
	                            h_device_signing, server);
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/keys/signatures/upload",
	                            h_signatures_upload, server);
	mock_homeserver_add_handler(server->mock, "GET", "/_matrix/client/v3/user/*", h_account_data, server);
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/user/*", h_account_data, server);
	mock_homeserver_add_handler(server->mock, "GET", "/_matrix/client/v3/room_keys/version", h_backup_version,
	                            server);
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/room_keys/version", h_backup_version,
	                            server);
	mock_homeserver_add_handler(server->mock, "PUT", "/_matrix/client/v3/room_keys/keys", h_backup_keys, server);
	mock_homeserver_add_handler(server->mock, "GET", "/_matrix/client/v3/room_keys/keys", h_backup_keys, server);
	mock_homeserver_add_handler(server->mock, "GET", "/_matrix/client/v3/room_keys/keys/*", h_backup_session,
	                            server);
	return server;
}

G_GNUC_UNUSED static void
mock_e2ee_free(
	MockE2ee *server
){
	mock_homeserver_free(server->mock);
	g_hash_table_unref(server->tokens);
	json_object_unref(server->device_keys);
	json_object_unref(server->otks);
	json_object_unref(server->fallbacks);
	json_object_unref(server->xsign);
	json_object_unref(server->inbox);
	json_object_unref(server->changed);
	json_object_unref(server->rooms);
	json_object_unref(server->cursors);
	json_object_unref(server->account_data);
	json_object_unref(server->dehydrated);
	g_clear_pointer(&server->backup, json_object_unref);
	g_clear_pointer(&server->backup_keys, json_object_unref);
	g_free(server);
}

/* Creates a room with @members (all joined), encrypted if @encrypted. */
G_GNUC_UNUSED static void
mock_e2ee_create_room_full(
	MockE2ee            *server,
	const gchar         *room_id,
	const gchar * const *members,
	gboolean             encrypted
){
	g_autofree gchar *rooms_prefix = NULL;
	JsonObject *room;
	JsonArray *list;
	JsonArray *events;
	JsonObject *event;
	JsonObject *content;
	guint i;

	room = e2ee_child(server->rooms, room_id);
	list = e2ee_array(room, "members");
	events = e2ee_array(room, "events");
	event = json_object_new();
	json_object_set_string_member(event, "type", "m.room.create");
	json_object_set_string_member(event, "state_key", "");
	json_object_set_string_member(event, "event_id", "$create");
	json_object_set_string_member(event, "sender", members[0]);
	json_object_set_int_member(event, "origin_server_ts", 1);
	content = json_object_new();
	json_object_set_string_member(content, "room_version", "11");
	json_object_set_object_member(event, "content", content);
	json_array_add_object_element(events, event);
	for (i = 0; members[i] != NULL; i++)
	{
		g_autofree gchar *id = NULL;

		json_array_add_string_element(list, members[i]);
		id = g_strdup_printf("$join%u", i);
		event = json_object_new();
		json_object_set_string_member(event, "type", "m.room.member");
		json_object_set_string_member(event, "state_key", members[i]);
		json_object_set_string_member(event, "event_id", id);
		json_object_set_string_member(event, "sender", members[i]);
		json_object_set_int_member(event, "origin_server_ts", 2);
		content = json_object_new();
		json_object_set_string_member(content, "membership", "join");
		json_object_set_object_member(event, "content", content);
		json_array_add_object_element(events, event);
	}
	if (encrypted)
	{
		event = json_object_new();
		json_object_set_string_member(event, "type", "m.room.encryption");
		json_object_set_string_member(event, "state_key", "");
		json_object_set_string_member(event, "event_id", "$enc");
		json_object_set_string_member(event, "sender", members[0]);
		json_object_set_int_member(event, "origin_server_ts", 3);
		content = json_object_new();
		json_object_set_string_member(content, "algorithm", "m.megolm.v1.aes-sha2");
		json_object_set_object_member(event, "content", content);
		json_array_add_object_element(events, event);
	}

	/* Route the room's endpoints (once per room). */
	rooms_prefix = g_strconcat("/_matrix/client/v3/rooms/", room_id, "/send/*", NULL);
	mock_homeserver_add_handler(server->mock, "PUT", rooms_prefix, h_room_send, server);
	g_free(rooms_prefix);
	rooms_prefix = g_strconcat("/_matrix/client/v3/rooms/", room_id, "/members", NULL);
	mock_homeserver_add_handler(server->mock, "GET", rooms_prefix, h_members, server);
}

/* Creates an encrypted room with @members (all joined). */
G_GNUC_UNUSED static void
mock_e2ee_create_room(
	MockE2ee            *server,
	const gchar         *room_id,
	const gchar * const *members
){
	mock_e2ee_create_room_full(server, room_id, members, TRUE);
}

/* ── Devices ─────────────────────────────────────────────────────────── */

G_GNUC_UNUSED static void
e2ee_on_warning(
	MatrixCryptoMachine *machine,
	GError              *error,
	gpointer             user_data
){
	((E2eeDevice *)user_data)->warnings++;
}

G_GNUC_UNUSED static void
e2ee_settle_one(
	E2eeDevice *device
);

/* Builds client + machine on the device's stores and starts it. */
G_GNUC_UNUSED static void
e2ee_device_start(
	E2eeDevice *device
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	http = mock_http_new(device->server->mock);
	matrix_http_set_max_retries(http, 0);
	device->client = matrix_client_new(http, device->secrets, device->store);
	session = matrix_session_new(mock_homeserver_get_url(device->server->mock), device->user_id,
	                             device->device_id, device->token);
	g_assert_true(matrix_client_set_session(device->client, session, &error));
	g_assert_no_error(error);
	matrix_send_queue_set_backoff_ms(matrix_client_get_send_queue(device->client), 1);
	device->machine = matrix_crypto_machine_new(device->client, e2ee_next_provider);
	g_signal_connect(device->machine, "security-warning", G_CALLBACK(e2ee_on_warning), device);
	matrix_crypto_machine_start_async(device->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_start_finish(device->machine, result, &error));
	g_assert_no_error(error);
	g_assert_true(MATRIX_ENCRYPTOR(device->machine) == matrix_client_get_encryptor(device->client));
	e2ee_settle_one(device);
}

G_GNUC_UNUSED static E2eeDevice *
e2ee_device_new(
	MockE2ee    *server,
	const gchar *user_id,
	const gchar *device_id
){
	E2eeDevice *device;

	device = g_new0(E2eeDevice, 1);
	device->server = server;
	device->user_id = g_strdup(user_id);
	device->device_id = g_strdup(device_id);
	device->token = g_strdup_printf("tok-%s", device_id);
	device->store = MATRIX_STORE(matrix_store_memory_new());
	device->secrets = MATRIX_SECRET_STORE(matrix_secret_store_memory_new());
	g_hash_table_replace(server->tokens, g_strdup(device->token), e2ee_pair(user_id, device_id));
	e2ee_device_start(device);
	return device;
}

/* Drops client and machine, keeping the stores (a restart). */
G_GNUC_UNUSED static void
e2ee_device_stop(
	E2eeDevice *device
){
	g_clear_object(&device->machine);
	g_clear_object(&device->client);
}

G_GNUC_UNUSED static void
e2ee_device_free(
	E2eeDevice *device
){
	e2ee_device_stop(device);
	g_clear_object(&device->store);
	g_clear_object(&device->secrets);
	g_free(device->user_id);
	g_free(device->device_id);
	g_free(device->token);
	g_free(device);
}

/* Runs the main loop until @device has nothing in flight. */
G_GNUC_UNUSED static void
e2ee_settle_one(
	E2eeDevice *device
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 60 * G_USEC_PER_SEC;
	while (matrix_crypto_machine_get_pending_ops_internal(device->machine) > 0 ||
	       g_main_context_pending(NULL))
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* Runs until every device in the NULL-terminated list is idle. */
G_GNUC_UNUSED static void
e2ee_settle(
	E2eeDevice *first,
	...
){
	va_list ap;
	gboolean busy;
	gint64 deadline;

	deadline = g_get_monotonic_time() + 60 * G_USEC_PER_SEC;
	do
	{
		E2eeDevice *device;

		busy = g_main_context_pending(NULL);
		va_start(ap, first);
		for (device = first; device != NULL; device = va_arg(ap, E2eeDevice *))
			if (device->machine != NULL && matrix_crypto_machine_get_pending_ops_internal(device->machine) > 0)
				busy = TRUE;
		va_end(ap);
		if (busy)
			g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	} while (busy);
}

/*
 * e2ee_sync_response:
 * Builds the /sync-shaped batch of everything pending for one device of
 * @server (its to-device inbox, device-list changes, key counts and the
 * new events of the rooms its user is in) and marks it delivered.
 */
G_GNUC_UNUSED static JsonObject *
e2ee_sync_response(
	MockE2ee    *server,
	const gchar *user_id,
	const gchar *device_id
){
	JsonObject *response;
	g_autofree gchar *pair = NULL;
	JsonObject *to_device;
	JsonObject *lists;
	JsonObject *counts;
	JsonObject *join;
	JsonArray *changed;
	JsonArray *fallback;
	GList *rooms;
	GList *l;
	g_autofree gchar *next_batch = NULL;

	pair = e2ee_pair(user_id, device_id);
	response = json_object_new();
	next_batch = g_strdup_printf("s%u", ++server->next_batch);
	json_object_set_string_member(response, "next_batch", next_batch);
	/* to_device: the inbox, emptied. */
	to_device = json_object_new();
	json_object_set_array_member(to_device, "events",
	                             json_object_has_member(server->inbox, pair) && !server->hold_to_device ?
	                             json_array_ref(json_object_get_array_member(server->inbox, pair)) : json_array_new());
	if (!server->hold_to_device)
		json_object_remove_member(server->inbox, pair);
	json_object_set_object_member(response, "to_device", to_device);

	/* device_lists.changed */
	lists = json_object_new();
	changed = json_array_new();
	if (json_object_has_member(server->changed, pair))
	{
		GList *users;
		GList *u;

		users = json_object_get_members(json_object_get_object_member(server->changed, pair));
		for (u = users; u != NULL; u = u->next)
			json_array_add_string_element(changed, u->data);
		g_list_free(users);
		json_object_remove_member(server->changed, pair);
	}
	json_object_set_array_member(lists, "changed", changed);
	json_object_set_object_member(response, "device_lists", lists);

	/* Key counts. */
	counts = json_object_new();
	json_object_set_int_member(counts, "signed_curve25519",
	                           json_object_has_member(server->otks, pair) ?
	                           json_object_get_size(json_object_get_object_member(server->otks, pair)) : 0);
	json_object_set_object_member(response, "device_one_time_keys_count", counts);
	fallback = json_array_new();
	if (json_object_has_member(server->fallbacks, pair))
		json_array_add_string_element(fallback, "signed_curve25519");
	json_object_set_array_member(response, "device_unused_fallback_key_types", fallback);

	/* Rooms the user is in: new timeline events. */
	join = json_object_new();
	rooms = json_object_get_members(server->rooms);
	for (l = rooms; l != NULL; l = l->next)
	{
		JsonObject *room;
		JsonArray *events;
		JsonArray *members;
		JsonArray *out;
		JsonObject *entry;
		JsonObject *timeline;
		g_autofree gchar *cursor_key = NULL;
		gboolean member;
		gint64 from;
		guint i;

		room = json_object_get_object_member(server->rooms, l->data);
		members = e2ee_array(room, "members");
		member = FALSE;
		for (i = 0; i < json_array_get_length(members); i++)
			if (g_strcmp0(json_array_get_string_element(members, i), user_id) == 0)
				member = TRUE;
		if (!member)
			continue;
		events = e2ee_array(room, "events");
		cursor_key = g_strconcat(pair, "|", (const gchar *)l->data, NULL);
		from = json_object_has_member(server->cursors, cursor_key) ?
		       json_object_get_int_member(server->cursors, cursor_key) : 0;
		out = json_array_new();
		for (i = (guint)from; i < json_array_get_length(events); i++)
			json_array_add_object_element(out, e2ee_copy(json_array_get_object_element(events, i)));
		json_object_set_int_member(server->cursors, cursor_key, json_array_get_length(events));
		entry = json_object_new();
		timeline = json_object_new();
		json_object_set_array_member(timeline, "events", out);
		json_object_set_boolean_member(timeline, "limited", server->limited);
		json_object_set_object_member(entry, "timeline", timeline);
		json_object_set_object_member(join, l->data, entry);
	}
	g_list_free(rooms);
	json_object_set_object_member(e2ee_child(response, "rooms"), "join", join);

	return response;
}

/* Delivers everything pending for @device as one sync batch. */
G_GNUC_UNUSED static void
e2ee_sync(
	E2eeDevice *device
){
	g_autoptr(JsonObject) response = NULL;
	g_autoptr(GError) error = NULL;

	response = e2ee_sync_response(device->server, device->user_id, device->device_id);
	json_object_set_string_member(response, "next_batch", "s1");  /* as it always was */
	/* Exactly the order the sync provider uses. */
	matrix_crypto_machine_handle_sync_internal(device->machine, response);
	g_assert_true(matrix_client_process_sync_internal(device->client, response, &error));
	g_assert_no_error(error);
	matrix_crypto_machine_after_sync_internal(device->machine);
}

/* ── A real /sync endpoint (for clients that run their own sync) ────── */

#define E2EE_SYNC_DELAY_MS (20)

typedef struct
{
	MockE2ee          *server;
	SoupServerMessage *msg;
	gchar             *pair;  /* "user|device" */
} E2eeHeldSync;

/* Answers a held /sync with whatever is pending by now. */
static gboolean
e2ee_held_sync_answer(
	gpointer user_data
){
	E2eeHeldSync *held;
	g_autoptr(JsonObject) response = NULL;
	g_autofree gchar *user = NULL;
	const gchar *bar;

	held = user_data;
	bar = strchr(held->pair, '|');
	user = g_strndup(held->pair, bar - held->pair);
	response = e2ee_sync_response(held->server, user, bar + 1);
	e2ee_reply(held->msg, 200, response);
	soup_server_message_unpause(held->msg);
	return G_SOURCE_REMOVE;
}

static void
e2ee_held_sync_free(
	gpointer user_data
){
	E2eeHeldSync *held;

	held = user_data;
	g_object_unref(held->msg);
	g_free(held->pair);
	g_free(held);
}

/*
 * h_sync:
 * GET /sync for a client whose own sync provider runs.  The answer is held
 * for E2EE_SYNC_DELAY_MS (a short long-poll, so a client does not spin) on
 * the context that is thread-default where the server runs, then built
 * from the server state like e2ee_sync().
 */
G_GNUC_UNUSED static void
h_sync(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	MockE2ee *server;
	E2eeHeldSync *held;
	const gchar *pair;
	GSource *source;

	server = user_data;
	pair = e2ee_caller(server, request);
	if (pair == NULL)
	{
		e2ee_reply_text(msg, 401, "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"unknown token\"}");
		return;
	}
	held = g_new0(E2eeHeldSync, 1);
	held->server = server;
	held->msg = g_object_ref(msg);
	held->pair = g_strdup(pair);
	soup_server_message_pause(msg);
	source = g_timeout_source_new(E2EE_SYNC_DELAY_MS);
	g_source_set_callback(source, e2ee_held_sync_answer, held, e2ee_held_sync_free);
	g_source_attach(source, g_main_context_get_thread_default());
	g_source_unref(source);
}

/* POST /user/{id}/filter: any filter is accepted. */
G_GNUC_UNUSED static void
h_filter(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	e2ee_reply_text(msg, 200, "{\"filter_id\":\"f1\"}");
}

/* Routes /sync and filter upload to @server, for clients that sync on
 * their own instead of through e2ee_sync(). */
G_GNUC_UNUSED static void
mock_e2ee_serve_sync(
	MockE2ee *server
){
	mock_homeserver_add_handler(server->mock, "GET", "/_matrix/client/v3/sync", h_sync, server);
	mock_homeserver_add_handler(server->mock, "POST", "/_matrix/client/v3/user/*", h_filter, server);
}

/* A UIA stage function answering m.login.dummy. */
G_GNUC_UNUSED static JsonNode *
e2ee_dummy_stage(
	MatrixUia   *uia,
	const gchar *stage,
	gpointer     user_data
){
	if (g_strcmp0(stage, "m.login.dummy") != 0)
		return NULL;
	return matrix_uia_build_dummy_auth(uia);
}

/* Bootstraps cross-signing on @device (dummy UIA). */
G_GNUC_UNUSED static void
e2ee_bootstrap(
	E2eeDevice *device
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	matrix_crypto_machine_bootstrap_cross_signing_async(device->machine, e2ee_dummy_stage, NULL, NULL, NULL,
	                                                    mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_bootstrap_cross_signing_finish(device->machine, result, &error));
	g_assert_no_error(error);
	e2ee_settle_one(device);
}

/* Marks @other's device verified on @device (after fetching its keys). */
G_GNUC_UNUSED static void
e2ee_trust(
	E2eeDevice *device,
	E2eeDevice *other
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *users[2];

	users[0] = other->user_id;
	users[1] = NULL;
	matrix_crypto_machine_query_keys_async(device->machine, users, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_query_keys_finish(device->machine, result, &error));
	g_assert_no_error(error);
	g_assert_true(matrix_crypto_machine_set_device_local_trust(device->machine, other->user_id, other->device_id,
	                                                           MATRIX_DEVICE_LOCAL_TRUST_VERIFIED, &error));
	g_assert_no_error(error);
}

/* ── room message helpers (shared by the E2EE suites) ─────────────────── */

/* Sends @text from @device to the room and waits until it left. */
G_GNUC_UNUSED static void
send_text(
	E2eeDevice  *device,
	const gchar *text
){
	g_autoptr(MatrixEvent) echo = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRoom *room;
	gint64 deadline;

	room = matrix_client_get_room(device->client, E2EE_ROOM);
	g_assert_nonnull(room);
	g_assert_true(matrix_room_is_encrypted(room));
	echo = matrix_room_send_text(room, text, NULL, &error);
	g_assert_no_error(error);
	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_event_get_send_state(echo) != MATRIX_SEND_STATE_SENT)
	{
		g_assert_cmpint(matrix_event_get_send_state(echo), !=, MATRIX_SEND_STATE_FAILED);
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	e2ee_settle_one(device);
}

/* The newest event of @device's room timeline. */
G_GNUC_UNUSED static MatrixEvent *
last_event(
	E2eeDevice *device
){
	MatrixTimeline *timeline;
	guint n;

	timeline = matrix_room_get_timeline(matrix_client_get_room(device->client, E2EE_ROOM));
	n = g_list_model_get_n_items(G_LIST_MODEL(timeline));
	g_assert_cmpuint(n, >, 0);
	return g_list_model_get_item(G_LIST_MODEL(timeline), n - 1);
}

/* The body of a decrypted text event. */
G_GNUC_UNUSED static const gchar *
body_of_decrypted(
	MatrixEvent *event
){
	MatrixEvent *decrypted;

	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(event));
	decrypted = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
	if (decrypted == NULL)
		return NULL;
	return json_object_get_string_member(matrix_event_get_content(decrypted), "body");
}
