/* test-e2ee-verification.c - SAS verification flows (to-device and in-room), cancellations, timeout
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-e2ee.c"

typedef struct
{
	MockE2ee                  *server;
	E2eeDevice                *alice;
	E2eeDevice                *bob;
	MatrixVerificationRequest *outgoing;   /* alice's */
	MatrixVerificationRequest *incoming;   /* bob's */
} Flow;

static void
on_request(
	MatrixCryptoMachine       *machine,
	MatrixVerificationRequest *request,
	gpointer                   user_data
){
	Flow *f;

	f = user_data;
	g_clear_object(&f->incoming);
	f->incoming = g_object_ref(request);
}

/* Delivers pending messages both ways until nothing moves. */
static void
exchange(
	Flow *f
){
	guint i;

	for (i = 0; i < 6; i++)
	{
		e2ee_sync(f->bob);
		e2ee_settle(f->alice, f->bob, NULL);
		e2ee_sync(f->alice);
		e2ee_settle(f->alice, f->bob, NULL);
	}
}

static void
flow_setup(
	Flow    *f,
	gboolean cross_signing
){
	static const gchar *const members[] = { E2EE_USER_A, E2EE_USER_B, NULL };
	const gchar *users_a[] = { E2EE_USER_B, NULL };
	const gchar *users_b[] = { E2EE_USER_A, NULL };
	g_autoptr(GAsyncResult) r1 = NULL;
	g_autoptr(GAsyncResult) r2 = NULL;

	memset(f, 0, sizeof(*f));
	f->server = mock_e2ee_new();
	f->alice = e2ee_device_new(f->server, E2EE_USER_A, "ALICE1");
	f->bob = e2ee_device_new(f->server, E2EE_USER_B, "BOB1");
	mock_e2ee_create_room(f->server, E2EE_ROOM, members);
	if (cross_signing)
	{
		e2ee_bootstrap(f->alice);
		e2ee_bootstrap(f->bob);
	}
	e2ee_sync(f->alice);
	e2ee_sync(f->bob);
	e2ee_settle(f->alice, f->bob, NULL);
	matrix_crypto_machine_query_keys_async(f->alice->machine, users_a, NULL, mock_store_result, &r1);
	matrix_crypto_machine_query_keys_async(f->bob->machine, users_b, NULL, mock_store_result, &r2);
	mock_await(&r1);
	mock_await(&r2);
	e2ee_settle(f->alice, f->bob, NULL);
	g_signal_connect(f->bob->machine, "verification-request", G_CALLBACK(on_request), f);
}

static void
flow_teardown(
	Flow *f
){
	g_clear_object(&f->outgoing);
	g_clear_object(&f->incoming);
	e2ee_device_free(f->alice);
	e2ee_device_free(f->bob);
	mock_e2ee_free(f->server);
}

/* Request, accept, start: both sides reach KEYS_EXCHANGED. */
static void
run_to_sas(
	Flow *f
){
	g_autoptr(GError) error = NULL;

	f->outgoing = matrix_crypto_machine_request_device_verification(f->alice->machine, E2EE_USER_B, "BOB1", &error);
	g_assert_no_error(error);
	g_assert_nonnull(f->outgoing);
	e2ee_settle(f->alice, f->bob, NULL);
	e2ee_sync(f->bob);
	e2ee_settle(f->alice, f->bob, NULL);
	g_assert_nonnull(f->incoming);
	g_assert_cmpint(matrix_verification_request_get_state(f->incoming), ==, MATRIX_VERIFICATION_STATE_REQUESTED);
	g_assert_cmpstr(matrix_verification_request_get_other_device_id(f->incoming), ==, "ALICE1");
	g_assert_true(matrix_verification_request_accept(f->incoming, &error));
	e2ee_settle(f->alice, f->bob, NULL);
	e2ee_sync(f->alice);
	e2ee_settle(f->alice, f->bob, NULL);
	g_assert_cmpint(matrix_verification_request_get_state(f->outgoing), ==, MATRIX_VERIFICATION_STATE_READY);
	g_assert_true(matrix_verification_request_start_sas(f->outgoing, &error));
	g_assert_no_error(error);
	exchange(f);
	g_assert_cmpint(matrix_verification_request_get_state(f->outgoing), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
	g_assert_cmpint(matrix_verification_request_get_state(f->incoming), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
}

static void
test_sas_full(void)
{
	Flow f;
	g_auto(GStrv) emoji_a = NULL;
	g_auto(GStrv) emoji_b = NULL;
	g_auto(GStrv) names = NULL;
	g_autoptr(GError) error = NULL;
	guint16 a1;
	guint16 a2;
	guint16 a3;
	guint16 b1;
	guint16 b2;
	guint16 b3;
	guint8 indices[7];
	MatrixDevice *device;

	flow_setup(&f, TRUE);
	g_assert_false(matrix_device_is_verified(matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_B,
	                                                                          "BOB1")));
	run_to_sas(&f);

	/* Both sides show the same seven emoji and three numbers. */
	emoji_a = matrix_verification_request_get_sas_emoji(f.outgoing);
	emoji_b = matrix_verification_request_get_sas_emoji(f.incoming);
	g_assert_nonnull(emoji_a);
	g_assert_cmpuint(g_strv_length(emoji_a), ==, 7);
	g_assert_true(g_strv_equal((const gchar * const *)emoji_a, (const gchar * const *)emoji_b));
	names = matrix_verification_request_get_sas_emoji_descriptions(f.outgoing);
	g_assert_true(matrix_verification_request_get_sas_emoji_indices(f.outgoing, indices));
	g_assert_cmpstr(names[0], ==, matrix_sas_emoji_get_description(indices[0]));
	g_assert_true(matrix_verification_request_get_sas_decimals(f.outgoing, &a1, &a2, &a3));
	g_assert_true(matrix_verification_request_get_sas_decimals(f.incoming, &b1, &b2, &b3));
	g_assert_cmpuint(a1, ==, b1);
	g_assert_cmpuint(a2, ==, b2);
	g_assert_cmpuint(a3, ==, b3);
	g_assert_cmpuint(a1, >=, 1000);
	g_assert_cmpuint(a1, <=, 9191);

	/* Nothing is verified before both MACs check out. */
	g_assert_true(matrix_verification_request_confirm_sas(f.incoming, &error));
	g_assert_no_error(error);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.alice);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_false(matrix_device_is_verified(matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_B,
	                                                                          "BOB1")));
	g_assert_true(matrix_verification_request_confirm_sas(f.outgoing, &error));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_DONE);

	/* Each side now trusts the other's device and master key. */
	device = matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_B, "BOB1");
	g_assert_cmpint(matrix_device_get_local_trust(device), ==, MATRIX_DEVICE_LOCAL_TRUST_VERIFIED);
	device = matrix_crypto_machine_get_device(f.bob->machine, E2EE_USER_A, "ALICE1");
	g_assert_true(matrix_device_is_verified(device));
	g_assert_true(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.alice->machine,
	                                                                                       E2EE_USER_B)));
	g_assert_true(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.bob->machine,
	                                                                                       E2EE_USER_A)));
	flow_teardown(&f);
}

/* Finds the newest to-device event of @type in @device's inbox. */
static JsonObject *
inbox_find(
	Flow        *f,
	const gchar *pair,
	const gchar *type
){
	JsonArray *events;
	guint i;

	if (!json_object_has_member(f->server->inbox, pair))
		return NULL;
	events = json_object_get_array_member(f->server->inbox, pair);
	for (i = json_array_get_length(events); i > 0; i--)
	{
		JsonObject *event;

		event = json_array_get_object_element(events, i - 1);
		if (g_strcmp0(json_object_get_string_member(event, "type"), type) == 0)
			return json_object_get_object_member(event, "content");
	}
	return NULL;
}

static void
test_sas_mac_mismatch(void)
{
	Flow f;
	JsonObject *mac;
	g_autofree gchar *keys = NULL;

	flow_setup(&f, FALSE);
	run_to_sas(&f);

	/* Bob confirms; his MAC is tampered with on the way to alice. */
	g_assert_true(matrix_verification_request_confirm_sas(f.incoming, NULL));
	e2ee_settle(f.alice, f.bob, NULL);
	mac = inbox_find(&f, E2EE_USER_A "|ALICE1", "m.key.verification.mac");
	g_assert_nonnull(mac);
	keys = g_strdup(json_object_get_string_member(mac, "keys"));
	keys[0] = keys[0] == 'A' ? 'B' : 'A';
	json_object_set_string_member(mac, "keys", keys);
	e2ee_sync(f.alice);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_false(matrix_verification_request_confirm_sas(f.outgoing, NULL));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==, "m.key_mismatch");
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_false(matrix_device_is_verified(matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_B,
	                                                                          "BOB1")));
	g_assert_false(matrix_device_is_verified(matrix_crypto_machine_get_device(f.bob->machine, E2EE_USER_A,
	                                                                          "ALICE1")));
	flow_teardown(&f);
}

static void
test_sas_commitment_mismatch(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	JsonObject *accept;
	g_autofree gchar *commitment = NULL;

	flow_setup(&f, FALSE);
	f.outgoing = matrix_crypto_machine_request_device_verification(f.alice->machine, E2EE_USER_B, "BOB1", &error);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_true(matrix_verification_request_accept(f.incoming, NULL));
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.alice);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_true(matrix_verification_request_start_sas(f.outgoing, NULL));
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);

	/* Bob's accept: its commitment is altered in transit. */
	accept = inbox_find(&f, E2EE_USER_A "|ALICE1", "m.key.verification.accept");
	g_assert_nonnull(accept);
	commitment = g_strdup(json_object_get_string_member(accept, "commitment"));
	commitment[0] = commitment[0] == 'A' ? 'B' : 'A';
	json_object_set_string_member(accept, "commitment", commitment);
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==, "m.mismatched_commitment");
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	flow_teardown(&f);
}

static void
test_sas_mismatched_sas(void)
{
	Flow f;

	flow_setup(&f, FALSE);
	run_to_sas(&f);
	matrix_verification_request_mismatch_sas(f.incoming);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.incoming), ==, "m.mismatched_sas");
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==, "m.mismatched_sas");
	g_assert_false(matrix_verification_request_confirm_sas(f.outgoing, NULL));
	g_assert_false(matrix_device_is_verified(matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_B,
	                                                                          "BOB1")));
	flow_teardown(&f);
}

static void
test_sas_unexpected_message(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) event = NULL;
	JsonObject *content;

	flow_setup(&f, FALSE);
	f.outgoing = matrix_crypto_machine_request_device_verification(f.alice->machine, E2EE_USER_B, "BOB1", &error);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_true(matrix_verification_request_accept(f.incoming, NULL));
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.alice);
	e2ee_settle(f.alice, f.bob, NULL);

	/* A key before any start: cancelled. */
	content = json_object_new();
	json_object_set_string_member(content, "transaction_id", matrix_verification_request_get_flow_id(f.outgoing));
	json_object_set_string_member(content, "key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	event = json_object_new();
	json_object_set_string_member(event, "type", "m.key.verification.key");
	json_object_set_string_member(event, "sender", E2EE_USER_B);
	json_object_set_object_member(event, "content", content);
	matrix_crypto_machine_handle_to_device_internal(f.alice->machine, event);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==, "m.unexpected_message");
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_CANCELLED);

	/* A message from a third party for the flow is ignored. */
	{
		g_autoptr(MatrixVerificationRequest) other = NULL;

		other = matrix_crypto_machine_request_device_verification(f.alice->machine, E2EE_USER_B, "BOB1", &error);
		json_object_set_string_member(event, "sender", "@mallory:example.org");
		json_object_set_string_member(json_object_get_object_member(event, "content"), "transaction_id",
		                              matrix_verification_request_get_flow_id(other));
		matrix_crypto_machine_handle_to_device_internal(f.alice->machine, event);
		g_assert_cmpint(matrix_verification_request_get_state(other), ==, MATRIX_VERIFICATION_STATE_REQUESTED);
		matrix_verification_request_cancel(other);
		g_assert_cmpstr(matrix_verification_request_get_cancel_code(other), ==, "m.user");
	}
	flow_teardown(&f);
}

static void
test_sas_timeout(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	gint64 deadline;

	flow_setup(&f, FALSE);
	matrix_verification_set_timeout_for_testing(50);
	f.outgoing = matrix_crypto_machine_request_device_verification(f.alice->machine, E2EE_USER_B, "BOB1", &error);
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (matrix_verification_request_get_state(f.outgoing) != MATRIX_VERIFICATION_STATE_CANCELLED)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	matrix_verification_set_timeout_for_testing(0);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==, "m.timeout");
	e2ee_settle(f.alice, f.bob, NULL);

	/* A stale request (older than 10 minutes) is ignored outright. */
	{
		g_autoptr(JsonObject) event = NULL;
		JsonObject *content;
		JsonArray *methods;

		content = json_object_new();
		json_object_set_string_member(content, "transaction_id", "stale-flow");
		json_object_set_string_member(content, "from_device", "ALICE1");
		json_object_set_int_member(content, "timestamp", g_get_real_time() / 1000 - 11 * 60 * 1000);
		methods = json_array_new();
		json_array_add_string_element(methods, "m.sas.v1");
		json_object_set_array_member(content, "methods", methods);
		event = json_object_new();
		json_object_set_string_member(event, "type", "m.key.verification.request");
		json_object_set_string_member(event, "sender", E2EE_USER_A);
		json_object_set_object_member(event, "content", content);
		g_clear_object(&f.incoming);
		matrix_crypto_machine_handle_to_device_internal(f.bob->machine, event);
		g_assert_null(f.incoming);
	}
	flow_teardown(&f);
}

static void
test_sas_in_room(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixCryptoPolicy) policy = NULL;
	MatrixRoom *room;

	/* In an encrypted room the request itself is a Megolm message:
	 * both sides must be willing to share with unverified devices. */
	flow_setup(&f, TRUE);
	policy = matrix_crypto_policy_new();
	matrix_crypto_policy_set_share_keys_with(policy, MATRIX_KEY_SHARE_ALL);
	matrix_crypto_machine_set_policy(f.alice->machine, policy);
	matrix_crypto_machine_set_policy(f.bob->machine, policy);

	room = matrix_client_get_room(f.alice->client, E2EE_ROOM);
	f.outgoing = matrix_crypto_machine_request_user_verification(f.alice->machine, room, E2EE_USER_B, &error);
	g_assert_no_error(error);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_true(g_str_has_prefix(matrix_verification_request_get_flow_id(f.outgoing), "$"));
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_nonnull(f.incoming);
	g_assert_cmpstr(matrix_verification_request_get_room_id(f.incoming), ==, E2EE_ROOM);
	g_assert_true(matrix_verification_request_accept(f.incoming, &error));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_READY);
	g_assert_true(matrix_verification_request_start_sas(f.outgoing, &error));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
	g_assert_true(matrix_verification_request_confirm_sas(f.outgoing, NULL));
	g_assert_true(matrix_verification_request_confirm_sas(f.incoming, NULL));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_true(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.alice->machine,
	                                                                                       E2EE_USER_B)));
	flow_teardown(&f);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/e2ee/verification/sas-full", test_sas_full);
	g_test_add_func("/e2ee/verification/mac-mismatch", test_sas_mac_mismatch);
	g_test_add_func("/e2ee/verification/commitment-mismatch", test_sas_commitment_mismatch);
	g_test_add_func("/e2ee/verification/mismatched-sas", test_sas_mismatched_sas);
	g_test_add_func("/e2ee/verification/unexpected-message", test_sas_unexpected_message);
	g_test_add_func("/e2ee/verification/timeout", test_sas_timeout);
	g_test_add_func("/e2ee/verification/in-room", test_sas_in_room);
	return g_test_run();
}
