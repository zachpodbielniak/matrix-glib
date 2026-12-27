/* test-rtc-keys.c - MatrixRTC media key exchange over Olm (security-critical)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Real clients and real Olm (vodozemac) through the stateful mock
 * homeserver of mock-e2ee.c.  Pinned rules: keys are exchanged only
 * Olm-encrypted, only with devices that hold an active call membership,
 * only with devices the trust policy admits; plaintext keys, keys naming
 * another room or another device, malformed keys are refused; a key that
 * arrives before its membership is held and checked later; departures
 * rotate (and the leaver never receives the new key); a stable key
 * rotates for a newcomer; indices wrap around at 256.  The keys that
 * arrive decrypt real frames encrypted with the sender's keyring.
 */

#include "mock-e2ee.c"
#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-private.h"

#define E2EE_USER_C "@carol:example.org"

typedef struct
{
	E2eeDevice           *device;
	MatrixRtcSession     *session;
	MatrixRtcKeyring     *keyring;
	MatrixRtcKeyExchange *keys;
	guint                 warnings;
	guint                 received;
} Member;

typedef struct
{
	MockE2ee *server;
	Member    alice;
	Member    bob;
	Member    carol;
} Call;

static void
on_rtc_warning(
	MatrixRtcKeyExchange *keys,
	GError               *error,
	gpointer              user_data
){
	((Member *)user_data)->warnings++;
}

static void
on_rtc_key(
	MatrixRtcKeyExchange *keys,
	const gchar          *identity,
	guint                 index,
	gpointer              user_data
){
	((Member *)user_data)->received++;
}

static gchar *
identity_of(
	Member *m
){
	return g_strconcat(m->device->user_id, ":", m->device->device_id, NULL);
}

/* A call.member state event for @m (or {} when @leave). */
static gchar *
membership_json(
	Member  *m,
	gboolean leave,
	gint64   ts
){
	if (leave)
		return g_strdup_printf("{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_%s_%s_m.call\","
		                       "\"sender\":\"%s\",\"event_id\":\"$leave-%s-%" G_GINT64_FORMAT "\","
		                       "\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{}}",
		                       m->device->user_id, m->device->device_id, m->device->user_id, m->device->device_id,
		                       ts, ts);
	return g_strdup_printf("{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_%s_%s_m.call\","
	                       "\"sender\":\"%s\",\"event_id\":\"$join-%s-%" G_GINT64_FORMAT "\","
	                       "\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"application\":\"m.call\","
	                       "\"call_id\":\"\",\"scope\":\"m.room\",\"device_id\":\"%s\",\"expires\":3600000,"
	                       "\"foci_preferred\":[{\"type\":\"livekit\",\"livekit_service_url\":"
	                       "\"https://jwt.example.org\",\"url\":\"wss://sfu.example.org\"}],"
	                       "\"focus_active\":{\"type\":\"livekit\","
	                       "\"focus_selection\":\"oldest_membership\"}}}",
	                       m->device->user_id, m->device->device_id, m->device->user_id, m->device->device_id, ts, ts,
	                       m->device->device_id);
}

/* Delivers membership state events to @to's room. */
static void
deliver_state(
	Member      *to,
	const gchar *events
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	json = g_strdup_printf("{\"next_batch\":\"m\",\"rooms\":{\"join\":{\"" E2EE_ROOM "\":{\"state\":{\"events\":[%s]},"
	                       "\"timeline\":{\"events\":[]}}}}}", events);
	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(to->device->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

static void
member_start(
	Call   *c,
	Member *m
){
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	MatrixRoom *room;

	room = matrix_client_get_room(m->device->client, E2EE_ROOM);
	g_assert_nonnull(room);
	m->session = matrix_rtc_session_new(m->device->client, room, m->device->machine);
	transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(transports, matrix_rtc_transport_new_livekit("https://jwt.example.org"));
	matrix_rtc_session_join_async(m->session, MATRIX_RTC_CALL_INTENT_AUDIO, transports, NULL, mock_store_result,
	                              &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_session_join_finish(m->session, result, &error));
	g_assert_no_error(error);
	m->keyring = matrix_rtc_keyring_new();
	m->keys = matrix_rtc_key_exchange_new(m->session, m->keyring);
	/* Fast timings for the tests. */
	g_object_set(m->keys, "delay-before-use-ms", 50, "grace-period-ms", 300, "max-key-lifetime-ms", 3600000, NULL);
	g_signal_connect(m->keys, "security-warning", G_CALLBACK(on_rtc_warning), m);
	g_signal_connect(m->keys, "key-received", G_CALLBACK(on_rtc_key), m);
}

static void
member_free(
	Member *m
){
	if (m->keys != NULL)
		matrix_rtc_key_exchange_stop(m->keys);
	g_clear_object(&m->keys);
	g_clear_object(&m->keyring);
	g_clear_object(&m->session);
	if (m->device != NULL)
		e2ee_device_free(m->device);
}

/* alice, bob (and carol): devices, a shared encrypted room, sessions. */
static void
call_setup(
	Call    *c,
	gboolean verified,
	gboolean with_carol
){
	static const gchar *const two[] = { E2EE_USER_A, E2EE_USER_B, NULL };
	static const gchar *const three[] = { E2EE_USER_A, E2EE_USER_B, E2EE_USER_C, NULL };

	memset(c, 0, sizeof *c);
	c->server = mock_e2ee_new();
	c->alice.device = e2ee_device_new(c->server, E2EE_USER_A, "ALICE1");
	c->bob.device = e2ee_device_new(c->server, E2EE_USER_B, "BOB1");
	if (with_carol)
		c->carol.device = e2ee_device_new(c->server, E2EE_USER_C, "CAROL1");
	mock_e2ee_create_room(c->server, E2EE_ROOM, with_carol ? three : two);
	mock_homeserver_add_response(c->server->mock, "PUT", "/_matrix/client/v3/rooms/" E2EE_ROOM "/state/*", 200,
	                             "{\"event_id\":\"$state\"}", NULL, NULL);
	e2ee_sync(c->alice.device);
	e2ee_sync(c->bob.device);
	if (with_carol)
		e2ee_sync(c->carol.device);
	e2ee_settle(c->alice.device, c->bob.device, c->carol.device, NULL);
	if (verified)
	{
		e2ee_trust(c->alice.device, c->bob.device);
		e2ee_trust(c->bob.device, c->alice.device);
		if (with_carol)
		{
			e2ee_trust(c->alice.device, c->carol.device);
			e2ee_trust(c->carol.device, c->alice.device);
			e2ee_trust(c->bob.device, c->carol.device);
			e2ee_trust(c->carol.device, c->bob.device);
		}
	}
	member_start(c, &c->alice);
	member_start(c, &c->bob);
	if (with_carol)
		member_start(c, &c->carol);
}

static void
call_teardown(
	Call *c
){
	member_free(&c->alice);
	member_free(&c->bob);
	member_free(&c->carol);
	mock_e2ee_free(c->server);
}

/* Everyone learns every listed membership. */
static void
share_memberships(
	Call    *c,
	Member **joined,
	guint    n
){
	GString *events;
	Member *all[3];
	guint i;

	events = g_string_new(NULL);
	for (i = 0; i < n; i++)
	{
		g_autofree gchar *json = NULL;

		json = membership_json(joined[i], FALSE, g_get_real_time() / 1000 - 100 + i);
		if (i > 0)
			g_string_append_c(events, ',');
		g_string_append(events, json);
	}
	all[0] = &c->alice;
	all[1] = &c->bob;
	all[2] = &c->carol;
	for (i = 0; i < 3; i++)
		if (all[i]->device != NULL)
			deliver_state(all[i], events->str);
	g_string_free(events, TRUE);
}

static void
sync_all(
	Call *c
){
	guint round;

	/* Two rounds: Olm session establishment can take a reply. */
	for (round = 0; round < 2; round++)
	{
		e2ee_settle(c->alice.device, c->bob.device, c->carol.device, NULL);
		e2ee_sync(c->alice.device);
		e2ee_sync(c->bob.device);
		if (c->carol.device != NULL)
			e2ee_sync(c->carol.device);
		e2ee_settle(c->alice.device, c->bob.device, c->carol.device, NULL);
	}
}

static void
start_keys(
	Member *m
){
	g_autoptr(GError) error = NULL;

	g_assert_true(matrix_rtc_key_exchange_start(m->keys, &error));
	g_assert_no_error(error);
}

static void
spin_ms(
	guint ms
){
	gint64 until;

	until = g_get_monotonic_time() + (gint64)ms * 1000;
	while (g_get_monotonic_time() < until)
		g_main_context_iteration(NULL, FALSE);
}

/* Frames encrypted by @from decrypt with @to's copy of @from's key. */
static void
assert_can_decrypt(
	Member  *from,
	Member  *to,
	gboolean expected
){
	g_autofree gchar *identity = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) enc = NULL;
	g_autoptr(GBytes) dec = NULL;
	g_autoptr(GError) error = NULL;

	identity = identity_of(from);
	plain = g_bytes_new_static("\x7c" "voice frame", 12);
	enc = matrix_rtc_frame_encrypt(from->keyring, identity, MATRIX_RTC_MEDIA_KIND_AUDIO, 1, 1, plain, &error);
	g_assert_no_error(error);
	dec = matrix_rtc_frame_decrypt(to->keyring, identity, MATRIX_RTC_MEDIA_KIND_AUDIO, enc, NULL, NULL);
	if (expected)
	{
		g_assert_nonnull(dec);
		g_assert_true(g_bytes_equal(dec, plain));
	}
	else
		g_assert_null(dec);
}

/* ── Happy path ──────────────────────────────────────────────────────── */

static void
test_exchange(void)
{
	Call c;
	Member *joined[2];
	g_autofree gchar *alice_id = NULL;
	g_autofree gchar *bob_id = NULL;

	call_setup(&c, TRUE, FALSE);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	start_keys(&c.alice);
	start_keys(&c.bob);
	sync_all(&c);

	alice_id = identity_of(&c.alice);
	bob_id = identity_of(&c.bob);
	/* Each holds the other's key at index 0, and its own in use. */
	g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 0));
	g_assert_true(matrix_rtc_keyring_has_key(c.alice.keyring, bob_id, 0));
	g_assert_cmpint(matrix_rtc_keyring_get_send_index(c.alice.keyring, alice_id), ==, 0);
	g_assert_cmpuint(c.alice.warnings, ==, 0);
	g_assert_cmpuint(c.bob.warnings, ==, 0);
	assert_can_decrypt(&c.alice, &c.bob, TRUE);
	assert_can_decrypt(&c.bob, &c.alice, TRUE);
	call_teardown(&c);
}

/* ── Who may send keys ───────────────────────────────────────────────── */

/* Sends a crafted key message from @from to @to's device. */
static void
send_crafted(
	Member      *from,
	Member      *to,
	JsonObject  *content
){
	g_autoptr(GPtrArray) devices = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	MatrixDevice *device;

	device = matrix_crypto_machine_get_device(from->device->machine, to->device->user_id, to->device->device_id);
	g_assert_nonnull(device);
	devices = g_ptr_array_new();
	g_ptr_array_add(devices, device);
	matrix_crypto_machine_send_encrypted_to_device_async(from->device->machine, devices,
	                                                     MATRIX_RTC_ENCRYPTION_KEYS_TYPE, content, NULL,
	                                                     mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_send_encrypted_to_device_finish(from->device->machine, result, &error));
	g_assert_no_error(error);
}

static JsonObject *
legacy_key_content(
	const gchar *room,
	const gchar *member_id,
	const gchar *device_id,
	gint64       index,
	const gchar *key
){
	JsonObject *content;
	JsonObject *keys;
	JsonObject *member;

	content = json_object_new();
	keys = json_object_new();
	json_object_set_int_member(keys, "index", index);
	json_object_set_string_member(keys, "key", key);
	json_object_set_object_member(content, "keys", keys);
	member = json_object_new();
	json_object_set_string_member(member, "id", member_id);
	json_object_set_string_member(member, "claimed_device_id", device_id);
	json_object_set_object_member(content, "member", member);
	json_object_set_string_member(content, "device_id", device_id);
	json_object_set_string_member(content, "room_id", room);
	json_object_set_string_member(content, "call_id", "");
	return content;
}

#define KEY16 "AAECAwQFBgcICQoLDA0ODw=="

static void
test_reject_non_members(void)
{
	Call c;
	Member *joined[2];
	g_autofree gchar *carol_id = NULL;
	g_autofree gchar *bob_id = NULL;
	guint warnings;

	call_setup(&c, TRUE, TRUE);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	start_keys(&c.bob);
	carol_id = identity_of(&c.carol);
	bob_id = identity_of(&c.bob);

	/* carol is in the room but not in the call: her key is held, not used. */
	{
		g_autoptr(JsonObject) content = NULL;

		content = legacy_key_content(E2EE_ROOM, "@carol:example.org:CAROL1", "CAROL1", 4, KEY16);
		send_crafted(&c.carol, &c.bob, content);
		sync_all(&c);
		g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, carol_id, 4));
	}
	/* Once carol's membership shows up, the held key is checked and taken. */
	{
		Member *three[3];

		three[0] = &c.alice;
		three[1] = &c.bob;
		three[2] = &c.carol;
		share_memberships(&c, three, 3);
		g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, carol_id, 4));
	}

	/* alice (a member) sending a key that names another room, another
	 * device, a call id, bad base64, a wrong length or index. */
	warnings = c.bob.warnings;
	{
		const gchar *rooms[] = { "!other:example.org", E2EE_ROOM, E2EE_ROOM, E2EE_ROOM, E2EE_ROOM, E2EE_ROOM };
		const gchar *devices[] = { "ALICE1", "ALICE2", "ALICE1", "ALICE1", "ALICE1", "ALICE1" };
		const gchar *keys[] = { KEY16, KEY16, "not*base64", "AAECAwQFBgcICQoLDA0ODxAREhM=", KEY16, KEY16 };
		gint64 indices[] = { 5, 6, 7, 8, 300, -1 };
		g_autofree gchar *alice_id = NULL;
		guint i;

		alice_id = identity_of(&c.alice);
		for (i = 0; i < G_N_ELEMENTS(rooms); i++)
		{
			g_autoptr(JsonObject) content = NULL;

			content = legacy_key_content(rooms[i], "@alice:example.org:ALICE1", devices[i], indices[i], keys[i]);
			send_crafted(&c.alice, &c.bob, content);
			sync_all(&c);
			if (indices[i] >= 0 && indices[i] < 256)
				g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, (guint)indices[i]));
		}
		g_assert_cmpuint(c.bob.warnings, >=, warnings + G_N_ELEMENTS(rooms));
		/* A call id other than the room call. */
		{
			g_autoptr(JsonObject) content = NULL;

			content = legacy_key_content(E2EE_ROOM, "@alice:example.org:ALICE1", "ALICE1", 9, KEY16);
			json_object_set_string_member(content, "call_id", "elsewhere");
			send_crafted(&c.alice, &c.bob, content);
			sync_all(&c);
			g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 9));
		}
		/* And the same message done right is accepted. */
		{
			g_autoptr(JsonObject) content = NULL;

			content = legacy_key_content(E2EE_ROOM, "@alice:example.org:ALICE1", "ALICE1", 10, KEY16);
			send_crafted(&c.alice, &c.bob, content);
			sync_all(&c);
			g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 10));
		}
	}
	g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, bob_id, 10));
	call_teardown(&c);
}

/* A plaintext key (straight from sync) is never used. */
static void
test_reject_cleartext(void)
{
	Call c;
	Member *joined[2];
	g_autoptr(JsonObject) event = NULL;
	g_autofree gchar *alice_id = NULL;
	guint warnings;

	call_setup(&c, TRUE, FALSE);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	start_keys(&c.bob);
	alice_id = identity_of(&c.alice);
	warnings = c.bob.warnings;
	event = json_object_new();
	json_object_set_string_member(event, "type", MATRIX_RTC_ENCRYPTION_KEYS_TYPE);
	json_object_set_string_member(event, "sender", E2EE_USER_A);
	json_object_set_object_member(event, "content",
	                              legacy_key_content(E2EE_ROOM, "@alice:example.org:ALICE1", "ALICE1", 3, KEY16));
	/* Through the sync provider (what a real sync does) and the machine. */
	g_signal_emit_by_name(matrix_client_get_sync_provider(c.bob.device->client), "to-device-event", event);
	matrix_crypto_machine_handle_to_device_internal(c.bob.device->machine, event);
	e2ee_settle(c.alice.device, c.bob.device, NULL);
	g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 3));
	g_assert_cmpuint(c.bob.warnings, ==, warnings + 1);
	call_teardown(&c);
}

/* The SFU token request: records whether the call already listens for
 * media keys, then refuses (the test needs no SFU). */
typedef struct
{
	MatrixRtcCall *call;
	gboolean       asked;
	gboolean       listening;
} TokenProbe;

static void
h_token_probe(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	TokenProbe *probe;

	(void)mock;
	(void)request;
	probe = user_data;
	probe->asked = TRUE;
	probe->listening = matrix_rtc_key_exchange_is_running(matrix_rtc_call_get_key_exchange(probe->call));
	soup_server_message_set_status(msg, 503, NULL);
}

/*
 * An encrypted call listens for media keys from the moment its membership
 * is published, before the SFU token: the others send their keys as soon
 * as they see the membership, and a key that arrived before the exchange
 * ran was dropped (Element Call's, in about one join in five: no picture
 * or sound from that member for the whole call).
 */
static void
test_listen_before_token(void)
{
	Call c;
	MockHomeserver *jwt;
	TokenProbe probe = { 0 };
	g_autofree gchar *transports = NULL;
	gint64 deadline;

	call_setup(&c, FALSE, FALSE);
	jwt = mock_homeserver_new();
	transports = g_strdup_printf("{\"transports\":[{\"type\":\"livekit\",\"livekit_service_url\":\"%s/jwt\"}]}",
	                             mock_homeserver_get_url(jwt));
	mock_homeserver_add_response(c.server->mock, "GET", "/_matrix/client/v1/rtc/transports", 200, transports, NULL,
	                             NULL);
	mock_homeserver_add_response(c.server->mock, "POST", "/_matrix/client/v3/user/" E2EE_USER_A "/openid/request_token",
		200, "{\"access_token\":\"o\",\"token_type\":\"Bearer\",\"matrix_server_name\":\"example.org\","
		"\"expires_in\":60}", NULL, NULL);
	probe.call = matrix_rtc_call_new(c.alice.device->client,
	                                 matrix_client_get_room(c.alice.device->client, E2EE_ROOM),
	                                 c.alice.device->machine);
	matrix_rtc_call_set_media_enabled(probe.call, FALSE);
	mock_homeserver_add_handler(jwt, "POST", "/jwt/sfu/get", h_token_probe, &probe);
	matrix_rtc_call_join_async(probe.call, MATRIX_RTC_CALL_INTENT_AUDIO, NULL, NULL, NULL);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (!probe.asked && g_get_monotonic_time() < deadline)
		g_main_context_iteration(NULL, TRUE);
	g_assert_true(probe.asked);
	g_assert_true(probe.listening);
	g_clear_object(&probe.call);
	mock_homeserver_free(jwt);
	call_teardown(&c);
}

/* A call's media keys follow the crypto machine's room-key policy:
 * verified, cross-signed or every device; without a machine the key
 * exchange keeps its own default.  An explicit setting still wins. */
static void
test_call_follows_policy(void)
{
	static const struct
	{
		MatrixKeyShareMode   share;
		MatrixRtcDeviceTrust trust;
	} cases[] = {
		{ MATRIX_KEY_SHARE_VERIFIED, MATRIX_RTC_DEVICE_TRUST_VERIFIED },
		{ MATRIX_KEY_SHARE_CROSS_SIGNED, MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED },
		{ MATRIX_KEY_SHARE_ALL, MATRIX_RTC_DEVICE_TRUST_ANY },
	};
	Call c;
	MatrixClient *client;
	MatrixCryptoMachine *machine;
	MatrixRoom *room;
	guint i;

	call_setup(&c, FALSE, FALSE);
	client = c.alice.device->client;
	machine = c.alice.device->machine;
	room = matrix_client_get_room(client, E2EE_ROOM);
	for (i = 0; i < G_N_ELEMENTS(cases); i++)
	{
		g_autoptr(MatrixCryptoPolicy) policy = matrix_crypto_policy_new();
		g_autoptr(MatrixRtcCall) call = NULL;

		matrix_crypto_policy_set_share_keys_with(policy, cases[i].share);
		matrix_crypto_machine_set_policy(machine, policy);
		call = matrix_rtc_call_new(client, room, machine);
		g_assert_cmpint(matrix_rtc_key_exchange_get_device_trust(matrix_rtc_call_get_key_exchange(call)), ==,
		                cases[i].trust);
	}

	/* no machine: the key exchange's own default (cross-signed) */
	{
		g_autoptr(MatrixRtcCall) call = matrix_rtc_call_new(client, room, NULL);

		g_assert_cmpint(matrix_rtc_key_exchange_get_device_trust(matrix_rtc_call_get_key_exchange(call)), ==,
		                MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED);
	}

	/* an explicit setting after creation overrides the policy */
	{
		g_autoptr(MatrixRtcCall) call = matrix_rtc_call_new(client, room, machine);

		matrix_rtc_key_exchange_set_device_trust(matrix_rtc_call_get_key_exchange(call),
		                                         MATRIX_RTC_DEVICE_TRUST_VERIFIED);
		g_assert_cmpint(matrix_rtc_key_exchange_get_device_trust(matrix_rtc_call_get_key_exchange(call)), ==,
		                MATRIX_RTC_DEVICE_TRUST_VERIFIED);
	}
	call_teardown(&c);
}

/* Unverified devices: the default policy (cross-signed or verified)
 * neither sends to nor accepts from them; ANY does. */
static void
test_trust_policy(void)
{
	Call c;
	Member *joined[2];
	g_autofree gchar *alice_id = NULL;
	g_autofree gchar *bob_id = NULL;

	call_setup(&c, FALSE, FALSE);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	g_assert_cmpint(matrix_rtc_key_exchange_get_device_trust(c.alice.keys), ==, MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED);
	start_keys(&c.alice);
	start_keys(&c.bob);
	sync_all(&c);
	alice_id = identity_of(&c.alice);
	bob_id = identity_of(&c.bob);
	g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 0));
	g_assert_false(matrix_rtc_keyring_has_key(c.alice.keyring, bob_id, 0));
	g_assert_cmpuint(c.alice.warnings, >, 0);

	/* Received anyway (crafted): still refused under the policy. */
	{
		g_autoptr(JsonObject) content = NULL;

		content = legacy_key_content(E2EE_ROOM, "@alice:example.org:ALICE1", "ALICE1", 2, KEY16);
		send_crafted(&c.alice, &c.bob, content);
		sync_all(&c);
		g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 2));
	}

	/* An explicit downgrade to ANY exchanges keys. */
	matrix_rtc_key_exchange_set_device_trust(c.alice.keys, MATRIX_RTC_DEVICE_TRUST_ANY);
	matrix_rtc_key_exchange_set_device_trust(c.bob.keys, MATRIX_RTC_DEVICE_TRUST_ANY);
	matrix_rtc_key_exchange_rotate(c.alice.keys);
	sync_all(&c);
	g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 1));
	call_teardown(&c);
}

static void
on_key_sent_count(
	MatrixRtcKeyExchange *keys,
	guint                 index,
	guint                 devices,
	gpointer              user_data
){
	*(guint *)user_data += devices;
}

/* A key that did not get out (the server fails the send)
 * is sent again, and only a send that worked is announced. */
static void
test_send_retried(void)
{
	Call c;
	Member *joined[2];
	g_autofree gchar *alice_id = NULL;
	gint64 deadline;
	guint sent;

	call_setup(&c, TRUE, FALSE);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	alice_id = identity_of(&c.alice);
	sent = 0;
	g_signal_connect(c.alice.keys, "key-sent", G_CALLBACK(on_key_sent_count), &sent);
	c.server->fail_to_device = 1;
	start_keys(&c.alice);
	while (c.server->fail_to_device > 0)
		g_main_context_iteration(NULL, TRUE);
	spin_ms(100);
	g_assert_cmpuint(sent, ==, 0);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (sent == 0)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_assert_cmpuint(sent, ==, 1);
	g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, 0);
	start_keys(&c.bob);
	sync_all(&c);
	g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 0));
	/* it has arrived: no more tries */
	spin_ms(2500);
	g_assert_cmpuint(sent, ==, 1);
	call_teardown(&c);
}

/* Starts @member's keys alone, so that the @failures the server has for
 * to-device messages are all hers, and waits for the last of them. */
static void
start_failing(
	Call   *c,
	Member *member,
	guint   failures
){
	gint64 deadline;

	c->server->fail_to_device = failures;
	start_keys(member);
	deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
	while (c->server->fail_to_device > 0 && g_get_monotonic_time() < deadline)
		spin_ms(5);
	g_assert_cmpuint(c->server->fail_to_device, ==, 0);
}

/* Runs until @to holds @from's key @index, syncing @to; whether it does. */
static gboolean
key_arrives(
	Call   *c,
	Member *from,
	Member *to,
	guint   index
){
	g_autofree gchar *identity = NULL;
	gint64 deadline;

	identity = identity_of(from);
	deadline = g_get_monotonic_time() + 5 * G_USEC_PER_SEC;
	while (!matrix_rtc_keyring_has_key(to->keyring, identity, index) && g_get_monotonic_time() < deadline)
	{
		spin_ms(20);
		sync_all(c);
	}
	return matrix_rtc_keyring_has_key(to->keyring, identity, index);
}

/*
 * A key whose send fails is sent again until it is there (#1038): the
 * member was recorded as having it, and heard nothing for 90 minutes.  The
 * same key, at the same index: a retry is no rotation.
 */
static void
test_failed_send_again(void)
{
	Call c;
	Member *joined[2];
	g_autofree gchar *alice_id = NULL;

	call_setup(&c, TRUE, FALSE);
	alice_id = identity_of(&c.alice);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	g_object_set(c.alice.keys, "retry-interval-ms", 50, NULL);
	start_failing(&c, &c.alice, 3);
	start_keys(&c.bob);
	g_assert_true(key_arrives(&c, &c.alice, &c.bob, 0));
	g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, 0);
	assert_can_decrypt(&c.alice, &c.bob, TRUE);
	call_teardown(&c);
}

/* One of two cannot be reached: only that one is tried again. */
static void
test_unreached_again(void)
{
	Call c;
	Member *joined[3];
	guint puts;

	call_setup(&c, TRUE, TRUE);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	joined[2] = &c.carol;
	share_memberships(&c, joined, 3);
	g_object_set(c.alice.keys, "retry-interval-ms", 50, NULL);
	c.server->claim_failing = E2EE_USER_C;
	start_keys(&c.bob);
	start_keys(&c.carol);
	start_keys(&c.alice);
	g_assert_true(key_arrives(&c, &c.alice, &c.bob, 0));
	c.server->claim_failing = NULL;
	c.bob.received = 0;
	puts = matrix_rtc_key_exchange_get_rotation_count(c.alice.keys);
	g_assert_true(key_arrives(&c, &c.alice, &c.carol, 0));
	g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, puts);
	g_assert_cmpuint(c.bob.received, ==, 0);
	call_teardown(&c);
}

/* A member who left while owed a key is not sent it. */
static void
test_leaver_not_owed(void)
{
	Call c;
	Member *joined[2];
	g_autofree gchar *leave = NULL;
	g_autofree gchar *alice_id = NULL;

	call_setup(&c, TRUE, FALSE);
	alice_id = identity_of(&c.alice);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	g_object_set(c.alice.keys, "retry-interval-ms", 400, NULL);
	start_failing(&c, &c.alice, 1);
	start_keys(&c.bob);
	spin_ms(20);   /* the failure reaches her: the key is owed */
	leave = membership_json(&c.bob, TRUE, g_get_real_time() / 1000);
	deliver_state(&c.alice, leave);
	spin_ms(700);
	sync_all(&c);
	g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 0));
	call_teardown(&c);
}

/*
 * Verifying each other during the call is enough: what was withheld is
 * sent, and what was held is used, without waiting for a rotation.
 */
static void
test_verified_during_call(void)
{
	Call c;
	Member *joined[2];
	g_autofree gchar *alice_id = NULL;
	g_autofree gchar *bob_id = NULL;
	guint warned;

	call_setup(&c, FALSE, FALSE);
	alice_id = identity_of(&c.alice);
	bob_id = identity_of(&c.bob);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	start_keys(&c.alice);
	start_keys(&c.bob);
	sync_all(&c);
	g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 0));

	/* Alice trusts Bob: he is sent her key, and holds it unused. */
	warned = c.alice.warnings;
	e2ee_trust(c.alice.device, c.bob.device);
	sync_all(&c);
	g_assert_cmpuint(c.alice.warnings, ==, warned);
	g_assert_cmpuint(c.bob.warnings, >, 0);
	g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 0));
	assert_can_decrypt(&c.alice, &c.bob, FALSE);

	/* Bob trusts Alice: he uses it, and she gets his. */
	e2ee_trust(c.bob.device, c.alice.device);
	g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 0));
	sync_all(&c);
	g_assert_true(matrix_rtc_keyring_has_key(c.alice.keyring, bob_id, 0));
	assert_can_decrypt(&c.alice, &c.bob, TRUE);
	assert_can_decrypt(&c.bob, &c.alice, TRUE);
	call_teardown(&c);
}

/* ── Rotation ────────────────────────────────────────────────────────── */

static void
test_rotate_on_leave(void)
{
	Call c;
	Member *three[3];
	g_autofree gchar *alice_id = NULL;
	g_autofree gchar *carol_id = NULL;
	g_autofree gchar *carol_hashed = NULL;
	g_autofree gchar *leave = NULL;

	call_setup(&c, TRUE, TRUE);
	three[0] = &c.alice;
	three[1] = &c.bob;
	three[2] = &c.carol;
	share_memberships(&c, three, 3);
	start_keys(&c.alice);
	start_keys(&c.bob);
	start_keys(&c.carol);
	sync_all(&c);
	alice_id = identity_of(&c.alice);
	carol_id = identity_of(&c.carol);
	g_assert_true(matrix_rtc_keyring_has_key(c.carol.keyring, alice_id, 0));
	g_assert_true(matrix_rtc_keyring_has_key(c.alice.keyring, carol_id, 0));
	/* carol's transport names the SFU: her device may be there under the
	 * hash of [user, member id], so her key is kept under that name too */
	carol_hashed = matrix_rtc_hash_identity(c.carol.device->user_id, carol_id);
	g_assert_true(matrix_rtc_keyring_has_key(c.alice.keyring, carol_hashed, 0));
	g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, 0);

	/* Let the key settle (older than the grace period), then carol leaves. */
	spin_ms(400);
	leave = membership_json(&c.carol, TRUE, g_get_real_time() / 1000);
	deliver_state(&c.alice, leave);
	deliver_state(&c.bob, leave);
	/* The departure rotates at once (the key was stable) ... */
	g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, 1);
	g_assert_cmpint(matrix_rtc_key_exchange_get_own_key_index(c.alice.keys), ==, 1);
	/* ... carol's keys are dropped ... */
	g_assert_false(matrix_rtc_keyring_has_key(c.alice.keyring, carol_id, 0));
	g_assert_false(matrix_rtc_keyring_has_key(c.alice.keyring, carol_hashed, 0));
	sync_all(&c);
	/* ... bob gets index 1, carol never does. */
	g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 1));
	g_assert_false(matrix_rtc_keyring_has_key(c.carol.keyring, alice_id, 1));
	/* The new key comes into use after delay-before-use. */
	g_assert_cmpint(matrix_rtc_keyring_get_send_index(c.alice.keyring, alice_id), ==, 0);
	spin_ms(150);
	g_assert_cmpint(matrix_rtc_keyring_get_send_index(c.alice.keyring, alice_id), ==, 1);
	assert_can_decrypt(&c.alice, &c.bob, TRUE);
	assert_can_decrypt(&c.alice, &c.carol, FALSE);
	call_teardown(&c);
}

/*
 * A membership event updated during the call (same created_ts, so the same
 * participation: nobody joined, nothing rotates) may only now name the SFU,
 * or no longer.  The member's keys follow the names it has, and none is
 * left behind when it goes.
 */
static void
test_transport_changes(void)
{
	Call c;
	Member *two[2];
	g_autofree gchar *bob_id = NULL;
	g_autofree gchar *bob_hashed = NULL;
	g_autofree gchar *leave = NULL;
	gint64 joined;
	guint rotations = 0;
	guint i;

	call_setup(&c, TRUE, TRUE);
	two[0] = &c.alice;
	two[1] = &c.bob;
	share_memberships(&c, two, 2);
	start_keys(&c.alice);
	start_keys(&c.bob);
	sync_all(&c);
	bob_id = identity_of(&c.bob);
	bob_hashed = matrix_rtc_hash_identity(c.bob.device->user_id, bob_id);
	joined = g_get_real_time() / 1000;

	/* a new participation without an SFU url, then with one, without, and with again */
	for (i = 0; i < 4; i++)
	{
		g_autofree gchar *event = NULL;

		event = g_strdup_printf(
			"{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":\"_%s_%s_m.call\",\"sender\":\"%s\","
			"\"event_id\":\"$update-%u\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{"
			"\"application\":\"m.call\",\"call_id\":\"\",\"scope\":\"m.room\",\"device_id\":\"%s\","
			"\"created_ts\":%" G_GINT64_FORMAT ",\"expires\":3600000,\"foci_preferred\":[{\"type\":\"livekit\","
			"\"livekit_service_url\":\"https://jwt.example.org\"%s}],\"focus_active\":{\"type\":\"livekit\","
			"\"focus_selection\":\"oldest_membership\"}}}",
			c.bob.device->user_id, c.bob.device->device_id, c.bob.device->user_id, i,
			joined + 1 + (gint64)i, c.bob.device->device_id, joined,
			i % 2 == 1 ? ",\"url\":\"wss://sfu.example.org\"" : "");
		deliver_state(&c.alice, event);
		if (i == 0)
		{
			g_autoptr(GBytes) key = NULL;

			/* the new participation's key, as bob would send it */
			key = g_bytes_new_static("0123456789abcdef", 16);
			g_assert_true(matrix_rtc_keyring_set_key(c.alice.keyring, bob_id, 3, key, NULL));
			rotations = matrix_rtc_key_exchange_get_rotation_count(c.alice.keys);
		}
		g_assert_true(matrix_rtc_keyring_has_key(c.alice.keyring, bob_id, 3));
		g_assert_cmpint(matrix_rtc_keyring_has_key(c.alice.keyring, bob_hashed, 3), ==, i % 2 == 1);
		g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, rotations);
	}
	g_assert_cmpint(matrix_rtc_keyring_get_latest_index(c.alice.keyring, bob_hashed), ==, 3);

	leave = membership_json(&c.bob, TRUE, joined + 10);
	deliver_state(&c.alice, leave);
	g_assert_false(matrix_rtc_keyring_has_key(c.alice.keyring, bob_id, 3));
	g_assert_false(matrix_rtc_keyring_has_key(c.alice.keyring, bob_hashed, 3));
	call_teardown(&c);
}

/*
 * A kicked (or banned, or departed) user keeps a live-looking call.member
 * state event, which can say it expires days later.  Once their room
 * membership is no longer "join" they are out of the call: our key
 * rotates past them, their keys are dropped, and a key they send later
 * is not accepted.
 */
static void
test_rotate_on_kick(void)
{
	Call c;
	Member *three[3];
	g_autofree gchar *alice_id = NULL;
	g_autofree gchar *carol_id = NULL;
	g_autofree gchar *kick = NULL;

	call_setup(&c, TRUE, TRUE);
	three[0] = &c.alice;
	three[1] = &c.bob;
	three[2] = &c.carol;
	share_memberships(&c, three, 3);
	start_keys(&c.alice);
	start_keys(&c.bob);
	start_keys(&c.carol);
	sync_all(&c);
	alice_id = identity_of(&c.alice);
	carol_id = identity_of(&c.carol);
	g_assert_true(matrix_rtc_keyring_has_key(c.alice.keyring, carol_id, 0));
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_session_get_memberships(c.alice.session)), ==, 3);

	/* carol is kicked; her call.member state stays as it was. */
	spin_ms(400);
	kick = g_strdup_printf("{\"type\":\"m.room.member\",\"state_key\":\"" E2EE_USER_C "\",\"sender\":\""
	                       E2EE_USER_A "\",\"event_id\":\"$kick\",\"origin_server_ts\":%" G_GINT64_FORMAT ","
	                       "\"content\":{\"membership\":\"leave\"}}", g_get_real_time() / 1000);
	deliver_state(&c.alice, kick);
	deliver_state(&c.bob, kick);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_rtc_session_get_memberships(c.alice.session)), ==, 2);
	g_assert_null(matrix_rtc_session_find_membership(c.alice.session, E2EE_USER_C, "CAROL1"));
	/* alice rotated past carol and dropped her keys ... */
	g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, 1);
	g_assert_false(matrix_rtc_keyring_has_key(c.alice.keyring, carol_id, 0));
	sync_all(&c);
	/* ... bob gets the new key, carol never does ... */
	g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 1));
	g_assert_false(matrix_rtc_keyring_has_key(c.carol.keyring, alice_id, 1));

	/* ... and a key carol sends after the kick is refused. */
	matrix_rtc_key_exchange_rotate(c.carol.keys);
	sync_all(&c);
	spin_ms(100);
	sync_all(&c);
	g_assert_false(matrix_rtc_keyring_has_key(c.alice.keyring, carol_id, 1));
	g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, carol_id, 1));
	call_teardown(&c);
}

static void
test_rotate_on_join(void)
{
	Call c;
	Member *two[2];
	Member *three[3];
	g_autofree gchar *alice_id = NULL;

	call_setup(&c, TRUE, TRUE);
	two[0] = &c.alice;
	two[1] = &c.bob;
	share_memberships(&c, two, 2);
	start_keys(&c.alice);
	start_keys(&c.bob);
	sync_all(&c);
	alice_id = identity_of(&c.alice);

	/* carol arrives once alice's key is stable: alice rotates, and carol
	 * only ever gets the new key (never the one that protected the past). */
	spin_ms(400);
	three[0] = &c.alice;
	three[1] = &c.bob;
	three[2] = &c.carol;
	share_memberships(&c, three, 3);
	start_keys(&c.carol);
	g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, 1);
	sync_all(&c);
	g_assert_true(matrix_rtc_keyring_has_key(c.carol.keyring, alice_id, 1));
	g_assert_false(matrix_rtc_keyring_has_key(c.carol.keyring, alice_id, 0));
	g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, alice_id, 1));
	call_teardown(&c);
}

/* A newcomer meeting a fresh key just gets it (no rotation). */
static void
test_fresh_key_shared(void)
{
	Call c;
	Member *two[2];
	Member *three[3];
	g_autofree gchar *alice_id = NULL;

	call_setup(&c, TRUE, TRUE);
	g_object_set(c.alice.keys, "grace-period-ms", 60000, NULL);
	two[0] = &c.alice;
	two[1] = &c.bob;
	share_memberships(&c, two, 2);
	start_keys(&c.alice);
	three[0] = &c.alice;
	three[1] = &c.bob;
	three[2] = &c.carol;
	share_memberships(&c, three, 3);
	start_keys(&c.carol);
	sync_all(&c);
	alice_id = identity_of(&c.alice);
	g_assert_cmpuint(matrix_rtc_key_exchange_get_rotation_count(c.alice.keys), ==, 0);
	g_assert_true(matrix_rtc_keyring_has_key(c.carol.keyring, alice_id, 0));
	call_teardown(&c);
}

/* 256 rotations bring the index back to 0. */
static void
test_index_wraparound(void)
{
	Call c;
	Member *one[1];
	g_autofree gchar *alice_id = NULL;
	guint i;

	call_setup(&c, TRUE, FALSE);
	one[0] = &c.alice;
	share_memberships(&c, one, 1);
	start_keys(&c.alice);
	alice_id = identity_of(&c.alice);
	for (i = 0; i < 255; i++)
		matrix_rtc_key_exchange_rotate(c.alice.keys);
	g_assert_cmpint(matrix_rtc_key_exchange_get_own_key_index(c.alice.keys), ==, 255);
	matrix_rtc_key_exchange_rotate(c.alice.keys);
	g_assert_cmpint(matrix_rtc_key_exchange_get_own_key_index(c.alice.keys), ==, 0);
	g_assert_cmpint(matrix_rtc_keyring_get_latest_index(c.alice.keyring, alice_id), ==, 0);
	g_assert_true(matrix_rtc_keyring_has_key(c.alice.keyring, alice_id, 255));

	/* Stopping wipes everything. */
	matrix_rtc_key_exchange_stop(c.alice.keys);
	g_assert_false(matrix_rtc_keyring_has_key(c.alice.keyring, alice_id, 0));
	g_assert_cmpint(matrix_rtc_key_exchange_get_own_key_index(c.alice.keys), ==, -1);
	call_teardown(&c);
}

/* Without a machine (or without joining) there is no key exchange. */
static void
test_requirements(void)
{
	Call c;
	g_autoptr(MatrixRtcSession) bare = NULL;
	g_autoptr(MatrixRtcKeyring) ring = NULL;
	g_autoptr(MatrixRtcKeyExchange) keys = NULL;
	g_autoptr(GError) error = NULL;

	call_setup(&c, TRUE, FALSE);
	ring = matrix_rtc_keyring_new();
	bare = matrix_rtc_session_new(c.alice.device->client, matrix_client_get_room(c.alice.device->client, E2EE_ROOM),
	                              NULL);
	keys = matrix_rtc_key_exchange_new(bare, ring);
	g_assert_false(matrix_rtc_key_exchange_start(keys, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_clear_object(&keys);
	g_clear_object(&bare);
	bare = matrix_rtc_session_new(c.alice.device->client, matrix_client_get_room(c.alice.device->client, E2EE_ROOM),
	                              c.alice.device->machine);
	keys = matrix_rtc_key_exchange_new(bare, ring);
	g_assert_false(matrix_rtc_key_exchange_start(keys, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	call_teardown(&c);
}

/* ── #593: a sticky membership at an old Megolm index ────────────────── */

/* Whether @m's session lists a membership of @user_id. */
static gboolean
session_lists(
	Member      *m,
	const gchar *user_id
){
	GListModel *list;
	guint i;

	list = matrix_rtc_session_get_memberships(m->session);
	for (i = 0; i < g_list_model_get_n_items(list); i++)
	{
		g_autoptr(MatrixRtcMembership) membership = g_list_model_get_item(list, i);

		if (g_strcmp0(matrix_rtc_membership_get_user_id(membership), user_id) == 0)
			return TRUE;
	}
	return FALSE;
}

/* Delivers one sticky event (JSON) to @to's room. */
static void
deliver_sticky(
	Member      *to,
	const gchar *event
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	json = g_strdup_printf("{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"" E2EE_ROOM "\":{\"msc4354_sticky\":"
	                       "{\"events\":[%s]}}}}}", event);
	root = json_from_string(json, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_client_process_sync_internal(to->device->client, json_node_get_object(root), &error));
	g_assert_no_error(error);
}

/*
 * Bob's call membership is an encrypted MSC4354 sticky event.  Alice
 * decrypts it once (a first sighting) and lists him.  Then her replay
 * cache loses the index (a restart, an eviction) and the same event is
 * delivered again: its decryption answers G_IO_ERROR_PENDING while the
 * replay record is read on the store's thread, and the event decrypts by
 * itself afterwards.  The session must apply it then: Bob is listed again
 * once the read finishes, without any other change to the room.
 */
static void
test_sticky_old_index_pending(void)
{
	Call c;
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(JsonObject) encrypted = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *ciphertext = NULL;
	g_autofree gchar *event = NULL;
	JsonObject *application;
	JsonObject *member;
	MatrixRoom *room;
	gint64 now;

	call_setup(&c, TRUE, FALSE);
	now = g_get_real_time() / 1000;

	/* Bob's sticky m.rtc.member, Megolm-encrypted for the room. */
	content = json_object_new();
	json_object_set_string_member(content, "slot_id", "m.call#ROOM");
	application = json_object_new();
	json_object_set_string_member(application, "type", "m.call");
	json_object_set_object_member(content, "application", application);
	member = json_object_new();
	json_object_set_string_member(member, "id", "bobsticky");
	json_object_set_string_member(member, "membership", "join");
	json_object_set_string_member(member, "device_id", "BOB1");
	json_object_set_object_member(content, "member", member);
	json_object_set_string_member(content, "msc4354_sticky_key", "bobsticky");
	room = matrix_client_get_room(c.bob.device->client, E2EE_ROOM);
	matrix_crypto_machine_encrypt_async_internal(c.bob.device->machine, room, MATRIX_RTC_MEMBER_TYPE, content, NULL,
	                                            mock_store_result, &result);
	mock_await(&result);
	encrypted = matrix_crypto_machine_encrypt_finish_internal(c.bob.device->machine, result, &error);
	g_assert_no_error(error);
	g_assert_nonnull(encrypted);
	sync_all(&c);   /* the room key reaches alice */
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, encrypted);
	ciphertext = json_to_string(node, FALSE);
	event = g_strdup_printf("{\"type\":\"m.room.encrypted\",\"sender\":\"" E2EE_USER_B "\",\"event_id\":"
	                        "\"$bobsticky\",\"origin_server_ts\":%" G_GINT64_FORMAT ",\"msc4354_sticky\":"
	                        "{\"duration_ms\":600000},\"content\":%s}", now, ciphertext);

	/* A first sighting: decrypted at once, Bob is listed. */
	g_assert_false(session_lists(&c.alice, E2EE_USER_B));
	deliver_sticky(&c.alice, event);
	g_assert_true(session_lists(&c.alice, E2EE_USER_B));

	/* The index again, with the replay cache empty: pending, then in. */
	g_hash_table_remove_all(c.alice.device->machine->replay);
	deliver_sticky(&c.alice, event);
	g_assert_false(session_lists(&c.alice, E2EE_USER_B));
	e2ee_settle(c.alice.device, NULL);
	g_assert_true(session_lists(&c.alice, E2EE_USER_B));
	call_teardown(&c);
}

/* ── Games ───────────────────────────────────────────────────────────── */

/* @m's part in one game session. */
typedef struct
{
	Member               *m;
	MatrixRtcSession     *session;
	MatrixRtcKeyring     *keyring;
	MatrixRtcKeyExchange *keys;
	const gchar          *identity;
} Player;

static void
player_start(
	Player      *p,
	Member      *m,
	const gchar *session_id
){
	g_autoptr(MatrixRtcGameDetails) details = NULL;
	g_autoptr(GPtrArray) transports = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;

	details = matrix_rtc_game_details_new("org.example.chess", "1", 0);
	p->m = m;
	p->session = matrix_rtc_session_new_for_game_internal(m->device->client,
		matrix_client_get_room(m->device->client, E2EE_ROOM), m->device->machine, session_id, details);
	transports = g_ptr_array_new_with_free_func(g_object_unref);
	g_ptr_array_add(transports, matrix_rtc_transport_new_livekit("https://jwt.example.org"));
	matrix_rtc_session_join_async(p->session, MATRIX_RTC_CALL_INTENT_AUDIO, transports, NULL, mock_store_result,
	                              &result);
	mock_await(&result);
	g_assert_true(matrix_rtc_session_join_finish(p->session, result, &error));
	g_assert_no_error(error);
	p->identity = matrix_rtc_session_get_own_livekit_identity(p->session);
	p->keyring = matrix_rtc_keyring_new();
	p->keys = matrix_rtc_key_exchange_new(p->session, p->keyring);
	g_object_set(p->keys, "delay-before-use-ms", 50, "grace-period-ms", 300, NULL);
}

static void
player_free(
	Player *p
){
	matrix_rtc_key_exchange_stop(p->keys);
	g_clear_object(&p->keys);
	g_clear_object(&p->keyring);
	g_clear_object(&p->session);
}

/* A key of @from for the game session @call_id, sent to @to. */
static void
send_game_key(
	Player      *from,
	Member      *to,
	const gchar *type,
	const gchar *call_id,
	gint64       index
){
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(GPtrArray) devices = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	E2eeDevice *device;

	device = from->m->device;
	content = legacy_key_content(E2EE_ROOM, matrix_rtc_session_get_own_member_id(from->session), device->device_id,
	                             index, KEY16);
	json_object_set_string_member(content, "call_id", call_id);
	devices = g_ptr_array_new();
	g_ptr_array_add(devices, matrix_crypto_machine_get_device(device->machine, to->device->user_id,
	                                                          to->device->device_id));
	matrix_crypto_machine_send_encrypted_to_device_async(device->machine, devices, type, content, NULL,
	                                                     mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_send_encrypted_to_device_finish(device->machine, result, &error));
	g_assert_no_error(error);
}

/* Two devices in a call and two games of one room at once: every key goes
 * to its own session, and a key for another one is not taken. */
static void
test_games_apart(void)
{
	static const gchar * const ids[] = { "match1", "match2" };
	Call c;
	Member *joined[2];
	Player alice[2];
	Player bob[2];
	g_autofree gchar *call_id = NULL;
	GString *events;
	guint i;

	call_setup(&c, TRUE, FALSE);
	joined[0] = &c.alice;
	joined[1] = &c.bob;
	share_memberships(&c, joined, 2);
	events = g_string_new(NULL);
	for (i = 0; i < 2; i++)
	{
		Player *both[2];
		guint k;

		player_start(&alice[i], &c.alice, ids[i]);
		player_start(&bob[i], &c.bob, ids[i]);
		both[0] = &alice[i];
		both[1] = &bob[i];
		for (k = 0; k < 2; k++)
		{
			E2eeDevice *d;

			d = both[k]->m->device;
			g_string_append_printf(events, "%s{\"type\":\"org.matrix.msc3401.call.member\",\"state_key\":"
				"\"_%s_%s_com.podbielniak.game_%s\",\"sender\":\"%s\",\"event_id\":\"$g%u%u\","
				"\"origin_server_ts\":%" G_GINT64_FORMAT ",\"content\":{\"application\":\"com.podbielniak.game\","
				"\"call_id\":\"%s\",\"device_id\":\"%s\",\"membershipID\":\"%s\",\"expires\":3600000,"
				"\"com.podbielniak.game\":{\"game_id\":\"org.example.chess\",\"version\":\"1\"},"
				"\"foci_preferred\":[{\"type\":\"livekit\",\"livekit_service_url\":\"https://jwt.example.org\"}],"
				"\"focus_active\":{\"type\":\"livekit\",\"focus_selection\":\"oldest_membership\"}}}",
				events->len > 0 ? "," : "", d->user_id, d->device_id, ids[i], d->user_id, i, k,
				g_get_real_time() / 1000 - 100, ids[i], d->device_id,
				matrix_rtc_session_get_own_member_id(both[k]->session));
		}
	}
	deliver_state(&c.alice, events->str);
	deliver_state(&c.bob, events->str);
	g_string_free(events, TRUE);
	start_keys(&c.alice);
	start_keys(&c.bob);
	for (i = 0; i < 2; i++)
	{
		g_assert_true(matrix_rtc_key_exchange_start(alice[i].keys, NULL));
		g_assert_true(matrix_rtc_key_exchange_start(bob[i].keys, NULL));
	}
	sync_all(&c);
	call_id = identity_of(&c.alice);
	for (i = 0; i < 2; i++)
	{
		g_assert_true(matrix_rtc_keyring_has_key(bob[i].keyring, alice[i].identity, 0));
		g_assert_true(matrix_rtc_keyring_has_key(alice[i].keyring, bob[i].identity, 0));
		g_assert_false(matrix_rtc_keyring_has_key(bob[i].keyring, alice[1 - i].identity, 0));
		g_assert_false(matrix_rtc_keyring_has_key(bob[i].keyring, call_id, 0));
		g_assert_false(matrix_rtc_keyring_has_key(c.bob.keyring, alice[i].identity, 0));
	}
	g_assert_true(matrix_rtc_keyring_has_key(c.bob.keyring, call_id, 0));
	g_assert_cmpuint(c.bob.warnings, ==, 0);

	/* for the other game; as a call's key; and right */
	send_game_key(&alice[0], &c.bob, MATRIX_RTC_GAME_ENCRYPTION_KEYS_TYPE, "match2", 7);
	send_game_key(&alice[0], &c.bob, MATRIX_RTC_ENCRYPTION_KEYS_TYPE, "match1", 8);
	send_game_key(&alice[0], &c.bob, MATRIX_RTC_GAME_ENCRYPTION_KEYS_TYPE, "match1", 9);
	sync_all(&c);
	g_assert_false(matrix_rtc_keyring_has_key(bob[0].keyring, alice[0].identity, 7));
	g_assert_false(matrix_rtc_keyring_has_key(bob[1].keyring, alice[0].identity, 7));
	g_assert_false(matrix_rtc_keyring_has_key(bob[0].keyring, alice[0].identity, 8));
	g_assert_true(matrix_rtc_keyring_has_key(bob[0].keyring, alice[0].identity, 9));
	for (i = 0; i < 2; i++)
	{
		player_free(&alice[i]);
		player_free(&bob[i]);
	}
	call_teardown(&c);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/rtc/keys/exchange", test_exchange);
	g_test_add_func("/rtc/keys/only-members", test_reject_non_members);
	g_test_add_func("/rtc/keys/cleartext-rejected", test_reject_cleartext);
	g_test_add_func("/rtc/keys/trust-policy", test_trust_policy);
	g_test_add_func("/rtc/keys/send-retried", test_send_retried);
	g_test_add_func("/rtc/keys/failed-send-again", test_failed_send_again);
	g_test_add_func("/rtc/keys/unreached-again", test_unreached_again);
	g_test_add_func("/rtc/keys/leaver-not-owed", test_leaver_not_owed);
	g_test_add_func("/rtc/keys/verified-during-call", test_verified_during_call);
	g_test_add_func("/rtc/keys/call-follows-policy", test_call_follows_policy);
	g_test_add_func("/rtc/keys/listen-before-token", test_listen_before_token);
	g_test_add_func("/rtc/keys/rotate-on-leave", test_rotate_on_leave);
	g_test_add_func("/rtc/keys/transport-changes", test_transport_changes);
	g_test_add_func("/rtc/keys/rotate-on-kick", test_rotate_on_kick);
	g_test_add_func("/rtc/keys/rotate-on-join", test_rotate_on_join);
	g_test_add_func("/rtc/keys/fresh-key-shared", test_fresh_key_shared);
	g_test_add_func("/rtc/keys/index-wraparound", test_index_wraparound);
	g_test_add_func("/rtc/keys/requirements", test_requirements);
	g_test_add_func("/rtc/keys/sticky-old-index-pending", test_sticky_old_index_pending);
	g_test_add_func("/rtc/keys/games-apart", test_games_apart);
	return g_test_run();
}
