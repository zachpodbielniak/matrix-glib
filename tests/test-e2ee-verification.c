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
	guint                      requests;   /* verification-request signals bob saw */
} Flow;

static void
on_request(
	MatrixCryptoMachine       *machine,
	MatrixVerificationRequest *request,
	gpointer                   user_data
){
	Flow *f;

	f = user_data;
	f->requests++;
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

/* Delivers pending messages both ways between two devices. */
static void
sync_pair(
	E2eeDevice *a,
	E2eeDevice *b
){
	guint i;

	for (i = 0; i < 6; i++)
	{
		e2ee_sync(b);
		e2ee_settle(a, b, NULL);
		e2ee_sync(a);
		e2ee_settle(a, b, NULL);
	}
}

/* Keeps the newest verification request a machine announced. */
static void
on_alice_request_slot(
	MatrixCryptoMachine       *machine,
	MatrixVerificationRequest *request,
	gpointer                   user_data
){
	MatrixVerificationRequest **slot = user_data;

	g_clear_object(slot);
	*slot = g_object_ref(request);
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
	/* the to-device flows here run in the clear, as Element sends them:
	 * that needs verification-allow-plaintext (off by default) and both
	 * sides sending in the clear (matrix-glib itself sends Olm since
	 * 0.22.7: flow_olm() and the olm-* tests); the in-room tests turn
	 * allow-plaintext off again */
	matrix_crypto_machine_set_verification_allow_plaintext(f->alice->machine, TRUE);
	matrix_crypto_machine_set_verification_allow_plaintext(f->bob->machine, TRUE);
	matrix_crypto_machine_set_verification_send_plaintext_for_testing(f->alice->machine, TRUE);
	matrix_crypto_machine_set_verification_send_plaintext_for_testing(f->bob->machine, TRUE);
}

/* Both sides as shipped: Olm-encrypted sends, plaintext refused. */
static void
flow_olm(
	Flow *f
){
	matrix_crypto_machine_set_verification_send_plaintext_for_testing(f->alice->machine, FALSE);
	matrix_crypto_machine_set_verification_send_plaintext_for_testing(f->bob->machine, FALSE);
	matrix_crypto_machine_set_verification_allow_plaintext(f->alice->machine, FALSE);
	matrix_crypto_machine_set_verification_allow_plaintext(f->bob->machine, FALSE);
}

/* Whether @pair's to-device inbox holds any plaintext verification step. */
static gboolean
inbox_has_plain_verification(
	Flow        *f,
	const gchar *pair
){
	JsonArray *events;
	guint i;

	if (!json_object_has_member(f->server->inbox, pair))
		return FALSE;
	events = json_object_get_array_member(f->server->inbox, pair);
	for (i = 0; i < json_array_get_length(events); i++)
	{
		const gchar *type;

		type = json_object_get_string_member(json_array_get_object_element(events, i), "type");
		if (g_str_has_prefix(type, "m.key.verification."))
			return TRUE;
	}
	return FALSE;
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

/* Sets verification-allow-plaintext on both sides. */
static void
flow_allow_plaintext(
	Flow     *f,
	gboolean  allow
){
	matrix_crypto_machine_set_verification_allow_plaintext(f->alice->machine, allow);
	matrix_crypto_machine_set_verification_allow_plaintext(f->bob->machine, allow);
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

/*
 * #603: two matrix-glib devices, both with the default policy
 * (verification-allow-plaintext off), verify each other over to-device
 * SAS: every step goes Olm-encrypted to the pinned device (no plaintext
 * m.key.verification.* in either inbox), the flow is never marked
 * plaintext-refused, and both end DONE with each other verified.
 */
static void
test_olm_to_device_default_policy(void)
{
	Flow f;

	flow_setup(&f, TRUE);
	flow_olm(&f);
	run_to_sas(&f);
	g_assert_true(matrix_verification_request_confirm_sas(f.incoming, NULL));
	g_assert_true(matrix_verification_request_confirm_sas(f.outgoing, NULL));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_false(matrix_verification_request_get_plaintext_refused(f.outgoing));
	g_assert_false(matrix_verification_request_get_plaintext_refused(f.incoming));
	g_assert_false(inbox_has_plain_verification(&f, E2EE_USER_B "|BOB1"));
	g_assert_false(inbox_has_plain_verification(&f, E2EE_USER_A "|ALICE1"));
	g_assert_cmpint(matrix_device_get_local_trust(matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_B,
	                                                                               "BOB1")),
	                ==, MATRIX_DEVICE_LOCAL_TRUST_VERIFIED);
	g_assert_true(matrix_device_is_verified(matrix_crypto_machine_get_device(f.bob->machine, E2EE_USER_A,
	                                                                         "ALICE1")));
	flow_teardown(&f);
}

/* Self-verification: two of alice's own devices, default policy. */
static void
test_olm_to_device_self(void)
{
	Flow f;
	E2eeDevice *alice2;
	E2eeDevice *alice3;
	MatrixDevice *mine;
	MatrixVerificationRequest *alices2 = NULL;
	g_autoptr(GAsyncResult) r1 = NULL;
	g_autoptr(GAsyncResult) r2 = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *users[] = { E2EE_USER_A, NULL };
	guint i;

	flow_setup(&f, FALSE);
	flow_olm(&f);
	alice2 = e2ee_device_new(f.server, E2EE_USER_A, "ALICE2");
	matrix_crypto_machine_set_verification_allow_plaintext(alice2->machine, FALSE);
	g_signal_connect(alice2->machine, "verification-request", G_CALLBACK(on_alice_request_slot), &alices2);
	e2ee_sync(alice2);
	matrix_crypto_machine_query_keys_async(f.alice->machine, users, NULL, mock_store_result, &r1);
	matrix_crypto_machine_query_keys_async(alice2->machine, users, NULL, mock_store_result, &r2);
	mock_await(&r1);
	mock_await(&r2);
	e2ee_settle(f.alice, alice2, NULL);

	f.outgoing = matrix_crypto_machine_request_device_verification(f.alice->machine, E2EE_USER_A, "ALICE2", &error);
	g_assert_no_error(error);
	e2ee_settle(f.alice, alice2, NULL);
	e2ee_sync(alice2);
	e2ee_settle(f.alice, alice2, NULL);
	g_assert_nonnull(alices2);
	g_assert_true(matrix_verification_request_accept(alices2, &error));
	e2ee_settle(f.alice, alice2, NULL);
	e2ee_sync(f.alice);
	e2ee_settle(f.alice, alice2, NULL);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_READY);
	g_assert_true(matrix_verification_request_start_sas(f.outgoing, &error));
	g_assert_no_error(error);
	sync_pair(f.alice, alice2);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
	g_assert_cmpint(matrix_verification_request_get_state(alices2), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
	g_assert_true(matrix_verification_request_confirm_sas(f.outgoing, NULL));
	g_assert_true(matrix_verification_request_confirm_sas(alices2, NULL));
	sync_pair(f.alice, alice2);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(alices2), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_false(inbox_has_plain_verification(&f, E2EE_USER_A "|ALICE2"));
	g_assert_false(inbox_has_plain_verification(&f, E2EE_USER_A "|ALICE1"));
	g_assert_cmpint(matrix_device_get_local_trust(matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_A,
	                                                                               "ALICE2")),
	                ==, MATRIX_DEVICE_LOCAL_TRUST_VERIFIED);

	/* there was no key to sign it with: remembered, and signed as soon as
	 * there is (it stayed "verified" here and unverified to all others) */
	mine = matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_A, "ALICE2");
	g_assert_cmpstr(mine->sign_for, ==, "");
	g_assert_false(matrix_device_is_signed_by_owner(mine));
	e2ee_bootstrap(f.alice);
	for (i = 0; i < 2; i++)
	{
		g_autoptr(GAsyncResult) again = NULL;

		matrix_crypto_machine_query_keys_async(f.alice->machine, users, NULL, mock_store_result, &again);
		mock_await(&again);
		e2ee_settle(f.alice, alice2, NULL);
	}
	g_assert_true(matrix_device_is_signed_by_owner(mine));
	g_assert_null(mine->sign_for);

	/* meant for an identity that was reset since: never signed */
	alice3 = e2ee_device_new(f.server, E2EE_USER_A, "ALICE3");
	for (i = 0; i < 2; i++)
	{
		g_autoptr(GAsyncResult) again = NULL;

		matrix_crypto_machine_query_keys_async(f.alice->machine, users, NULL, mock_store_result, &again);
		mock_await(&again);
		e2ee_settle(f.alice, alice3, NULL);
		mine = matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_A, "ALICE3");
		if (i == 0)
		{
			g_assert_true(matrix_crypto_machine_set_device_local_trust(f.alice->machine, E2EE_USER_A, "ALICE3",
			                                                           MATRIX_DEVICE_LOCAL_TRUST_VERIFIED, NULL));
			mine->sign_for = g_strdup("the-master-key-before-the-reset");
		}
	}
	g_assert_null(mine->sign_for);
	g_assert_false(matrix_device_is_signed_by_owner(mine));
	g_clear_object(&alices2);
	e2ee_device_free(alice3);
	e2ee_device_free(alice2);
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

/* ── Ordering ────────────────────────────────────────────────────────── */

typedef struct
{
	MockE2ee          *server;
	gboolean           hold_mac;   /* pause the response to the next MAC */
	SoupServerMessage *held;
	GPtrArray         *types;      /* event types, as the server got them */
} Order;

/* sendToDevice, recording the order and holding a MAC's response. */
static void
h_ordered_to_device(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	Order *order = user_data;
	g_auto(GStrv) parts = g_strsplit(request->path, "/", -1);
	const gchar *type = g_strv_length(parts) > 5 ? parts[5] : "";

	g_ptr_array_add(order->types, g_strdup(type));
	h_send_to_device(mock, msg, request, order->server);
	if (order->hold_mac && strcmp(type, "m.key.verification.mac") == 0)
	{
		order->hold_mac = FALSE;
		order->held = msg;
		soup_server_message_pause(msg);
	}
}

static gboolean
on_spin_done(
	gpointer user_data
){
	*(gboolean *)user_data = TRUE;
	return G_SOURCE_REMOVE;
}

/* Runs the main loop for @ms, whatever comes. */
static void
spin(
	guint ms
){
	gboolean done = FALSE;

	g_timeout_add(ms, on_spin_done, &done);
	while (!done)
		g_main_context_iteration(NULL, TRUE);
}

static gboolean
order_has(
	Order       *order,
	const gchar *type
){
	guint i;

	for (i = 0; i < order->types->len; i++)
		if (strcmp(g_ptr_array_index(order->types, i), type) == 0)
			return TRUE;
	return FALSE;
}

/*
 * A flow's messages leave one at a time: the side that confirms last
 * sends its MAC and its done at once, and a done that overtook the MAC
 * made Element cancel with m.unexpected_message.  While the server holds
 * the MAC's response, the done must not have been sent.
 */
static void
test_sas_ordered_sends(void)
{
	Flow f;
	Order order = { NULL };
	g_autoptr(GError) error = NULL;
	guint mac_at;
	guint done_at;
	guint i;

	flow_setup(&f, TRUE);
	order.server = f.server;
	order.types = g_ptr_array_new_with_free_func(g_free);
	mock_homeserver_add_handler(f.server->mock, "PUT", "/_matrix/client/v3/sendToDevice/*", h_ordered_to_device,
	                            &order);
	run_to_sas(&f);

	/* Alice confirms first: her MAC waits on Bob's side. */
	g_assert_true(matrix_verification_request_confirm_sas(f.outgoing, &error));
	g_assert_no_error(error);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);

	/* Bob confirms: MAC, then done.  The MAC's answer is held. */
	order.hold_mac = TRUE;
	g_ptr_array_set_size(order.types, 0);
	g_assert_true(matrix_verification_request_confirm_sas(f.incoming, &error));
	g_assert_no_error(error);
	spin(300);
	g_assert_nonnull(order.held);
	g_assert_true(order_has(&order, "m.key.verification.mac"));
	g_assert_false(order_has(&order, "m.key.verification.done"));

	/* Released: the done follows, and both sides finish. */
	soup_server_message_unpause(order.held);
	exchange(&f);
	mac_at = done_at = G_MAXUINT;
	for (i = 0; i < order.types->len; i++)
	{
		const gchar *type = g_ptr_array_index(order.types, i);

		if (mac_at == G_MAXUINT && strcmp(type, "m.key.verification.mac") == 0)
			mac_at = i;
		if (done_at == G_MAXUINT && strcmp(type, "m.key.verification.done") == 0)
			done_at = i;
	}
	g_assert_cmpuint(mac_at, <, done_at);
	g_assert_cmpuint(done_at, !=, G_MAXUINT);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_ptr_array_unref(order.types);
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

	/* In an encrypted room the request itself is a Megolm message.  This
	 * variant runs with both sides sharing room keys with every device;
	 * in-room-default-policy runs the strict default, where only the
	 * verification messages' own sessions reach the unverified peer. */
	flow_setup(&f, TRUE);
	flow_allow_plaintext(&f, FALSE);   /* Megolm: works with the default */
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

/*
 * The same flow under the default policy (room keys only to verified
 * devices) on both sides, as a real client meets it.  The verification
 * messages used to be encrypted with the room's session, withheld from
 * the other party's still-unverified device, so neither side could read
 * the other's ready/start/key/mac and the flow never left READY (found
 * verifying lattice from Element).  Each one now gets a session of its
 * own that the other party's devices receive.
 */
static void
test_sas_in_room_default_policy(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixCryptoPolicy) policy = NULL;
	MatrixRoom *room;

	flow_setup(&f, TRUE);
	flow_allow_plaintext(&f, FALSE);   /* Megolm: works with the default */
	policy = matrix_crypto_policy_new();
	g_assert_cmpint(matrix_crypto_policy_get_share_keys_with(policy), ==, MATRIX_KEY_SHARE_VERIFIED);
	matrix_crypto_machine_set_policy(f.alice->machine, policy);
	matrix_crypto_machine_set_policy(f.bob->machine, policy);

	room = matrix_client_get_room(f.alice->client, E2EE_ROOM);
	f.outgoing = matrix_crypto_machine_request_user_verification(f.alice->machine, room, E2EE_USER_B, &error);
	g_assert_no_error(error);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_nonnull(f.incoming);

	/* The request went out in a session of its own: the room still has no
	 * outbound session, in memory or in the store. */
	g_assert_null(g_hash_table_lookup(f.alice->machine->outbound, E2EE_ROOM));

	/* A normal message sent now, while bob is still unverified, uses the
	 * room's session and stays withheld from him: the verification
	 * exception does not leak into the room. */
	{
		g_autoptr(MatrixEvent) event = NULL;
		const GError *withheld;
		MatrixOutboundEntry *entry;

		send_text(f.alice, "not for unverified devices");
		e2ee_sync(f.bob);
		e2ee_settle(f.alice, f.bob, NULL);
		event = last_event(f.bob);
		g_assert_null(body_of_decrypted(event));
		withheld = matrix_encrypted_event_get_decryption_error(MATRIX_ENCRYPTED_EVENT(event));
		g_assert_nonnull(withheld);
		g_assert_true(g_error_matches(withheld, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED));
		g_assert_nonnull(strstr(withheld->message, "m.unverified"));
		entry = g_hash_table_lookup(f.alice->machine->outbound, E2EE_ROOM);
		g_assert_nonnull(entry);
		g_assert_false(entry->dedicated);
		{
			g_autofree gchar *pair = g_strdup_printf("%s|%s", E2EE_USER_B, f.bob->device_id);

			g_assert_false(g_hash_table_contains(entry->shared, pair));
		}
	}

	g_assert_true(matrix_verification_request_accept(f.incoming, &error));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_READY);
	g_assert_true(matrix_verification_request_start_sas(f.outgoing, &error));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);

	/* bob's side sent ready/key/mac in dedicated sessions too: no room
	 * session of his appeared, and none of these became the room's */
	g_assert_null(g_hash_table_lookup(f.bob->machine->outbound, E2EE_ROOM));
	g_assert_true(matrix_verification_request_confirm_sas(f.outgoing, NULL));
	g_assert_true(matrix_verification_request_confirm_sas(f.incoming, NULL));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_true(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.alice->machine,
	                                                                                       E2EE_USER_B)));
	flow_teardown(&f);
}

/* ── QR codes ────────────────────────────────────────────────────────── */

/* Request from alice, accepted by bob: both READY. */
static void
run_to_ready(
	Flow *f
){
	g_autoptr(GError) error = NULL;

	f->outgoing = matrix_crypto_machine_request_device_verification(f->alice->machine, f->bob->user_id,
	                                                                f->bob->device_id, &error);
	g_assert_no_error(error);
	e2ee_settle(f->alice, f->bob, NULL);
	e2ee_sync(f->bob);
	e2ee_settle(f->alice, f->bob, NULL);
	g_assert_nonnull(f->incoming);
	g_assert_true(matrix_verification_request_accept(f->incoming, &error));
	e2ee_settle(f->alice, f->bob, NULL);
	e2ee_sync(f->alice);
	e2ee_settle(f->alice, f->bob, NULL);
	g_assert_cmpint(matrix_verification_request_get_state(f->outgoing), ==, MATRIX_VERIFICATION_STATE_READY);
	g_assert_true(matrix_verification_request_can_show_qr_code(f->incoming));
	g_assert_true(matrix_verification_request_can_scan_qr_code(f->outgoing));
}

static GBytes *
shown_bytes(
	MatrixVerificationRequest *shower,
	MatrixQrCodeMode           expected
){
	g_autoptr(MatrixQrCode) code = NULL;
	g_autoptr(GError) error = NULL;

	code = matrix_verification_request_get_qr_code(shower, &error);
	g_assert_no_error(error);
	g_assert_nonnull(code);
	g_assert_cmpint(matrix_qr_code_get_mode(code), ==, expected);
	g_assert_cmpstr(matrix_qr_code_get_flow_id(code), ==, matrix_verification_request_get_flow_id(shower));
	return matrix_qr_code_encode(code);
}

static void
test_qr_other_user(void)
{
	Flow f;
	g_autoptr(GBytes) bytes = NULL;
	g_autoptr(GError) error = NULL;

	flow_setup(&f, TRUE);
	run_to_ready(&f);

	/* Bob shows (mode 0x00), alice scans and reciprocates. */
	bytes = shown_bytes(f.incoming, MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER);
	g_assert_true(matrix_verification_request_scan_qr_code(f.outgoing, bytes, &error));
	g_assert_no_error(error);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_RECIPROCATED);

	/* Nothing is trusted until bob confirms the scan. */
	g_assert_false(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.alice->machine,
	                                                                                        E2EE_USER_B)));
	g_assert_true(matrix_verification_request_confirm_reciprocation(f.incoming, &error));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_true(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.alice->machine,
	                                                                                       E2EE_USER_B)));
	g_assert_true(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.bob->machine,
	                                                                                       E2EE_USER_A)));
	flow_teardown(&f);
}

static void
test_qr_self_trusted(void)
{
	Flow f;
	g_autoptr(GBytes) bytes = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GAsyncResult) r1 = NULL;
	g_autoptr(GAsyncResult) r2 = NULL;
	const gchar *users[] = { E2EE_USER_A, NULL };
	MatrixVerificationRequest *swap;

	/* ALICE1 trusts the master key (it created it); ALICE2 is new. */
	memset(&f, 0, sizeof(f));
	f.server = mock_e2ee_new();
	f.alice = e2ee_device_new(f.server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(f.alice);
	f.bob = e2ee_device_new(f.server, E2EE_USER_A, "ALICE2");
	matrix_crypto_machine_query_keys_async(f.alice->machine, users, NULL, mock_store_result, &r1);
	matrix_crypto_machine_query_keys_async(f.bob->machine, users, NULL, mock_store_result, &r2);
	mock_await(&r1);
	mock_await(&r2);
	e2ee_settle(f.alice, f.bob, NULL);
	flow_allow_plaintext(&f, TRUE);   /* to-device in the clear */
	g_assert_false(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.bob->machine,
	                                                                                        E2EE_USER_A)));
	g_signal_connect(f.bob->machine, "verification-request", G_CALLBACK(on_request), &f);
	run_to_ready(&f);

	/* ALICE1 shows (mode 0x01): the master key and ALICE2's key. */
	swap = f.outgoing;
	bytes = shown_bytes(swap, MATRIX_QR_CODE_MODE_SELF_VERIFY_TRUSTED);
	g_assert_true(matrix_verification_request_scan_qr_code(f.incoming, bytes, &error));
	g_assert_no_error(error);
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_RECIPROCATED);
	g_assert_true(matrix_verification_request_confirm_reciprocation(f.outgoing, &error));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_DONE);

	/* ALICE1 vouched for ALICE2; ALICE2 now trusts the master key. */
	g_assert_true(matrix_device_is_verified(matrix_crypto_machine_get_device(f.alice->machine, E2EE_USER_A,
	                                                                         "ALICE2")));
	g_assert_true(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.bob->machine,
	                                                                                       E2EE_USER_A)));
	g_assert_true(matrix_device_is_cross_signing_trusted(matrix_crypto_machine_get_device(f.bob->machine,
	                                                                                      E2EE_USER_A, "ALICE1")));
	flow_teardown(&f);
}

static void
test_qr_wrong_secret(void)
{
	Flow f;
	g_autoptr(GBytes) bytes = NULL;
	JsonObject *start;

	flow_setup(&f, TRUE);
	run_to_ready(&f);
	bytes = shown_bytes(f.incoming, MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER);
	g_assert_true(matrix_verification_request_scan_qr_code(f.outgoing, bytes, NULL));
	e2ee_settle(f.alice, f.bob, NULL);

	/* The secret is altered in transit: bob refuses. */
	start = inbox_find(&f, E2EE_USER_B "|BOB1", "m.key.verification.start");
	g_assert_nonnull(start);
	json_object_set_string_member(start, "secret", "AAAAAAAAAAAAAAAAAAAAAA");
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.incoming), ==, "m.key_mismatch");
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_false(matrix_verification_request_confirm_reciprocation(f.incoming, NULL));
	g_assert_false(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.alice->machine,
	                                                                                        E2EE_USER_B)));
	g_assert_false(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.bob->machine,
	                                                                                        E2EE_USER_A)));
	flow_teardown(&f);
}

static void
test_qr_wrong_key_and_stale(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) seed = NULL;
	g_autoptr(GBytes) secret = NULL;
	g_autoptr(GBytes) bytes = NULL;
	g_autoptr(GBytes) stale_bytes = NULL;
	g_autoptr(MatrixQrCode) forged = NULL;
	g_autoptr(MatrixQrCode) stale = NULL;
	g_autofree gchar *rogue = NULL;
	MatrixUserIdentity *mine;
	guint8 raw[32];

	flow_setup(&f, TRUE);
	run_to_ready(&f);
	g_assert_true(matrix_secure_random(raw, sizeof(raw), NULL));
	seed = g_bytes_new(raw, sizeof(raw));
	rogue = matrix_crypto_provider_ed25519_public_key(matrix_crypto_provider_get_default(), seed, NULL);
	secret = g_bytes_new_static("0123456789abcdef", 16);
	mine = matrix_crypto_machine_get_user_identity(f.alice->machine, E2EE_USER_A);

	/* A replayed code from another flow: refused, flow cancelled. */
	stale = matrix_qr_code_new(MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER, "an-old-transaction",
	                           matrix_user_identity_get_master_key(
	                               matrix_crypto_machine_get_user_identity(f.alice->machine, E2EE_USER_B)),
	                           matrix_user_identity_get_master_key(mine), secret, NULL);
	stale_bytes = matrix_qr_code_encode(stale);
	g_assert_false(matrix_verification_request_scan_qr_code(f.outgoing, stale_bytes, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==, "m.unknown_transaction");
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_clear_object(&f.outgoing);
	g_clear_object(&f.incoming);

	/* A code showing a key other than bob's master key: refused. */
	run_to_ready(&f);
	forged = matrix_qr_code_new(MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER,
	                            matrix_verification_request_get_flow_id(f.outgoing), rogue,
	                            matrix_user_identity_get_master_key(mine), secret, NULL);
	bytes = matrix_qr_code_encode(forged);
	g_assert_false(matrix_verification_request_scan_qr_code(f.outgoing, bytes, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==, "m.key_mismatch");
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_false(matrix_user_identity_is_verified(matrix_crypto_machine_get_user_identity(f.alice->machine,
	                                                                                        E2EE_USER_B)));

	/* A reciprocation for a code nobody showed: unexpected. */
	g_clear_object(&f.outgoing);
	g_clear_object(&f.incoming);
	run_to_ready(&f);
	{
		g_autoptr(JsonObject) event = NULL;
		JsonObject *content;

		content = json_object_new();
		json_object_set_string_member(content, "transaction_id", matrix_verification_request_get_flow_id(f.outgoing));
		json_object_set_string_member(content, "from_device", "BOB1");
		json_object_set_string_member(content, "method", "m.reciprocate.v1");
		json_object_set_string_member(content, "secret", "AAAAAAAAAAAAAAAAAAAAAA");
		event = json_object_new();
		json_object_set_string_member(event, "type", "m.key.verification.start");
		json_object_set_string_member(event, "sender", E2EE_USER_B);
		json_object_set_object_member(event, "content", content);
		matrix_crypto_machine_handle_to_device_internal(f.alice->machine, event);
		g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==, "m.unexpected_message");
	}
	flow_teardown(&f);
}

/* ── Device binding and request checks (security review) ────────────── */

/* Feeds @device a plaintext to-device event from @sender. */
static void
inject_plain(
	E2eeDevice  *device,
	const gchar *sender,
	const gchar *type,
	JsonObject  *content
){
	g_autoptr(JsonObject) event = NULL;

	event = json_object_new();
	json_object_set_string_member(event, "type", type);
	json_object_set_string_member(event, "sender", sender);
	json_object_set_object_member(event, "content", json_object_ref(content));
	matrix_crypto_machine_handle_to_device_internal(device->machine, event);
}

/* Sends @content Olm-encrypted from @from to @to's device, and syncs @to. */
static void
inject_olm(
	E2eeDevice  *from,
	E2eeDevice  *to,
	const gchar *type,
	JsonObject  *content
){
	g_autoptr(GPtrArray) targets = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	MatrixDevice *target;

	target = matrix_crypto_machine_get_device(from->machine, to->user_id, to->device_id);
	g_assert_nonnull(target);
	targets = g_ptr_array_new();
	g_ptr_array_add(targets, target);
	matrix_crypto_machine_send_olm_async_internal(from->machine, targets, type, content, mock_store_result, &result);
	mock_await(&result);
	g_assert_true(matrix_crypto_machine_send_olm_finish_internal(from->machine, result, &error));
	g_assert_no_error(error);
	e2ee_settle(from, to, NULL);
	e2ee_sync(to);
	e2ee_settle(from, to, NULL);
}

/* Feeds @device a cleartext room event, as an unencrypted room (or a
 * homeserver making one up) delivers it. */
static void
inject_room_event(
	E2eeDevice  *device,
	const gchar *room_id,
	const gchar *sender,
	const gchar *type,
	JsonObject  *content
){
	static guint serial = 0;
	g_autoptr(JsonObject) event = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(MatrixEvent) parsed = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *event_id = NULL;
	MatrixRoom *room;

	event_id = g_strdup_printf("$injected%u:example.org", ++serial);
	event = json_object_new();
	json_object_set_string_member(event, "type", type);
	json_object_set_string_member(event, "sender", sender);
	json_object_set_string_member(event, "event_id", event_id);
	json_object_set_string_member(event, "room_id", room_id);
	json_object_set_int_member(event, "origin_server_ts", g_get_real_time() / 1000);
	json_object_set_object_member(event, "content", json_object_ref(content));
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, event);
	parsed = matrix_event_new_from_json(node, room_id, &error);
	g_assert_no_error(error);
	room = matrix_client_get_room(device->client, room_id);
	g_assert_nonnull(room);
	matrix_crypto_machine_process_room_event_internal(device->machine, room, parsed, TRUE);
}

/* Adds an m.reference to @flow_id (in-room) or its transaction id. */
static void
relate(
	JsonObject  *content,
	const gchar *room_id,
	const gchar *flow_id
){
	JsonObject *relates;

	if (room_id == NULL)
	{
		json_object_set_string_member(content, "transaction_id", flow_id);
		return;
	}
	relates = json_object_new();
	json_object_set_string_member(relates, "rel_type", "m.reference");
	json_object_set_string_member(relates, "event_id", flow_id);
	json_object_set_object_member(content, "m.relates_to", relates);
}

/* A second device of alice's (the attacker), known to bob and knowing bob. */
static E2eeDevice *
second_alice(
	Flow *f
){
	E2eeDevice *alice2;
	const gchar *users[] = { E2EE_USER_B, NULL };
	g_autoptr(GAsyncResult) result = NULL;

	alice2 = e2ee_device_new(f->server, E2EE_USER_A, "ALICE2");
	matrix_crypto_machine_query_keys_async(alice2->machine, users, NULL, mock_store_result, &result);
	mock_await(&result);
	e2ee_sync(f->bob);
	e2ee_sync(f->alice);
	e2ee_settle(f->alice, f->bob, alice2, NULL);
	g_assert_nonnull(matrix_crypto_machine_get_device(f->bob->machine, E2EE_USER_A, "ALICE2"));
	return alice2;
}

/* Alice requests, bob accepts, alice starts: bob has the start (and, if
 * he took it, answered with accept), the flow pinned to ALICE1. */
static void
run_plain_to_start(
	Flow *f
){
	g_autoptr(GError) error = NULL;

	f->outgoing = matrix_crypto_machine_request_device_verification(f->alice->machine, E2EE_USER_B, "BOB1", &error);
	g_assert_no_error(error);
	e2ee_settle(f->alice, f->bob, NULL);
	e2ee_sync(f->bob);
	e2ee_settle(f->alice, f->bob, NULL);
	g_assert_nonnull(f->incoming);
	g_assert_true(matrix_verification_request_accept(f->incoming, &error));
	e2ee_settle(f->alice, f->bob, NULL);
	e2ee_sync(f->alice);
	e2ee_settle(f->alice, f->bob, NULL);
	g_assert_true(matrix_verification_request_start_sas(f->outgoing, &error));
	e2ee_settle(f->alice, f->bob, NULL);
	e2ee_sync(f->bob);
	e2ee_settle(f->alice, f->bob, NULL);
	g_assert_cmpstr(matrix_verification_request_get_other_device_id(f->incoming), ==, "ALICE1");
}

/* The same with plaintext allowed: bob accepted the start. */
static void
run_to_bob_accept(
	Flow *f
){
	run_plain_to_start(f);
	g_assert_cmpint(matrix_verification_request_get_state(f->incoming), ==, MATRIX_VERIFICATION_STATE_STARTED);
}

/*
 * The attack on bob's flow (pinned to ALICE1): another device (or the
 * homeserver) answers bob's accept with a key of its own, then MACs
 * ALICE1's published ed25519 key with the SAS secret it shares with bob,
 * and the user, shown a SAS, confirms it.  @olm_from sends both messages
 * Olm-encrypted; NULL sends them in the clear, to-device or, with
 * @room_id, as cleartext room events.  @claimed is the from_device they
 * carry (NULL: none, as the spec has it).  Bob's answer is read wherever
 * it went: ALICE1's to-device inbox or the room.
 */
static void
attack_flow(
	Flow        *f,
	E2eeDevice  *olm_from,
	const gchar *room_id,
	const gchar *claimed
){
	g_autoptr(MatrixSas) sas = NULL;
	g_autoptr(JsonObject) key = NULL;
	g_autoptr(JsonObject) mac = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *ours = NULL;
	g_autofree gchar *info = NULL;
	g_autofree gchar *keys_info = NULL;
	g_autofree gchar *key_mac = NULL;
	g_autofree gchar *keys_mac = NULL;
	JsonObject *bob_key;
	JsonObject *macs;
	MatrixDevice *alice1;
	const gchar *flow_id;

	flow_id = matrix_verification_request_get_flow_id(f->incoming);
	sas = matrix_crypto_provider_create_sas(f->bob->machine->provider, &error);
	g_assert_no_error(error);
	ours = matrix_sas_get_public_key(sas);
	key = json_object_new();
	relate(key, room_id, flow_id);
	json_object_set_string_member(key, "key", ours);
	if (claimed != NULL)
		json_object_set_string_member(key, "from_device", claimed);
	if (olm_from != NULL)
		inject_olm(olm_from, f->bob, "m.key.verification.key", key);
	else if (room_id != NULL)
		inject_room_event(f->bob, room_id, E2EE_USER_A, "m.key.verification.key", key);
	else
		inject_plain(f->bob, E2EE_USER_A, "m.key.verification.key", key);
	e2ee_settle(f->alice, f->bob, NULL);

	/* Bob's answer: the homeserver (or a device that reads it) completes
	 * the key agreement. */
	bob_key = NULL;
	if (room_id == NULL)
		bob_key = inbox_find(f, E2EE_USER_A "|ALICE1", "m.key.verification.key");
	else
	{
		JsonArray *events;
		guint i;

		events = json_object_get_array_member(json_object_get_object_member(f->server->rooms, room_id), "events");
		for (i = json_array_get_length(events); i > 0 && bob_key == NULL; i--)
		{
			JsonObject *event = json_array_get_object_element(events, i - 1);

			if (g_strcmp0(json_object_get_string_member(event, "type"), "m.key.verification.key") == 0 &&
			    g_strcmp0(json_object_get_string_member(event, "sender"), E2EE_USER_B) == 0)
				bob_key = json_object_get_object_member(event, "content");
		}
	}
	alice1 = matrix_crypto_machine_get_device(f->bob->machine, E2EE_USER_A, "ALICE1");
	g_assert_nonnull(alice1);
	mac = json_object_new();
	relate(mac, room_id, flow_id);
	macs = json_object_new();
	if (bob_key != NULL &&
	    matrix_sas_set_their_public_key(sas, json_object_get_string_member(bob_key, "key"), NULL))
	{
		info = g_strconcat("MATRIX_KEY_VERIFICATION_MAC", E2EE_USER_A, "ALICE1", E2EE_USER_B, "BOB1", flow_id,
		                   "ed25519:ALICE1", NULL);
		keys_info = g_strconcat("MATRIX_KEY_VERIFICATION_MAC", E2EE_USER_A, "ALICE1", E2EE_USER_B, "BOB1",
		                        flow_id, "KEY_IDS", NULL);
		key_mac = matrix_sas_calculate_mac(sas, alice1->ed25519, info, NULL);
		keys_mac = matrix_sas_calculate_mac(sas, "ed25519:ALICE1", keys_info, NULL);
	}
	json_object_set_string_member(macs, "ed25519:ALICE1", key_mac != NULL ? key_mac : "AAAA");
	json_object_set_object_member(mac, "mac", macs);
	json_object_set_string_member(mac, "keys", keys_mac != NULL ? keys_mac : "AAAA");
	if (claimed != NULL)
		json_object_set_string_member(mac, "from_device", claimed);
	if (olm_from != NULL)
		inject_olm(olm_from, f->bob, "m.key.verification.mac", mac);
	else if (room_id != NULL)
		inject_room_event(f->bob, room_id, E2EE_USER_A, "m.key.verification.mac", mac);
	else
		inject_plain(f->bob, E2EE_USER_A, "m.key.verification.mac", mac);

	/* The user, shown a SAS, confirms it. */
	matrix_verification_request_confirm_sas(f->incoming, NULL);
	e2ee_settle(f->alice, f->bob, NULL);
}

/* ALICE1 is not verified on bob's side. */
static void
assert_alice1_unverified(
	Flow *f
){
	MatrixDevice *alice1;

	alice1 = matrix_crypto_machine_get_device(f->bob->machine, E2EE_USER_A, "ALICE1");
	g_assert_false(matrix_device_is_verified(alice1));
	g_assert_cmpint(matrix_device_get_local_trust(alice1), !=, MATRIX_DEVICE_LOCAL_TRUST_VERIFIED);
}

/* After an injection was dropped, the real flow goes on to DONE. */
static void
finish_normally(
	Flow *f
){
	exchange(f);
	g_assert_cmpint(matrix_verification_request_get_state(f->outgoing), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
	g_assert_cmpint(matrix_verification_request_get_state(f->incoming), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
	g_assert_true(matrix_verification_request_confirm_sas(f->outgoing, NULL));
	g_assert_true(matrix_verification_request_confirm_sas(f->incoming, NULL));
	exchange(f);
	g_assert_cmpint(matrix_verification_request_get_state(f->outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f->incoming), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_device_get_local_trust(matrix_crypto_machine_get_device(f->bob->machine, E2EE_USER_A,
	                                                                               "ALICE1")),
	                ==, MATRIX_DEVICE_LOCAL_TRUST_VERIFIED);
}

/* Another device of the same user injects key and mac naming itself:
 * dropped without cancelling, ALICE1 not verified by it, and the real
 * flow still completes. */
static void
test_bound_other_device_key_and_mac(void)
{
	Flow f;

	flow_setup(&f, FALSE);
	run_to_bob_accept(&f);
	attack_flow(&f, NULL, NULL, "ALICE2");
	assert_alice1_unverified(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_STARTED);
	finish_normally(&f);
	flow_teardown(&f);
}

/* The same through Olm from ALICE2 without any from_device: the Olm
 * sender is the binding. */
static void
test_bound_olm_sender_of_another_device(void)
{
	Flow f;
	E2eeDevice *alice2;

	flow_setup(&f, FALSE);
	alice2 = second_alice(&f);
	run_to_bob_accept(&f);
	attack_flow(&f, alice2, NULL, NULL);
	assert_alice1_unverified(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_STARTED);
	finish_normally(&f);
	e2ee_device_free(alice2);
	flow_teardown(&f);
}

/* A mac naming another device after the keys were exchanged: dropped,
 * and the real MACs still finish the flow. */
static void
test_bound_mac_wrong_from_device(void)
{
	Flow f;
	g_autoptr(JsonObject) mac = NULL;
	JsonObject *macs;

	flow_setup(&f, FALSE);
	run_to_sas(&f);
	mac = json_object_new();
	json_object_set_string_member(mac, "transaction_id", matrix_verification_request_get_flow_id(f.incoming));
	json_object_set_string_member(mac, "from_device", "ALICE2");
	macs = json_object_new();
	json_object_set_string_member(macs, "ed25519:ALICE1", "AAAA");
	json_object_set_object_member(mac, "mac", macs);
	json_object_set_string_member(mac, "keys", "AAAA");
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.mac", mac);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
	finish_normally(&f);
	flow_teardown(&f);
}

/* A flow that came in over Olm takes no plaintext message any more, even
 * with plaintext allowed: a plaintext cancel or accept is dropped. */
static void
test_bound_no_plaintext_after_olm(void)
{
	Flow f;
	g_autoptr(JsonObject) request = NULL;
	g_autoptr(JsonObject) cancel = NULL;
	g_autoptr(JsonObject) accept = NULL;
	JsonArray *methods;

	flow_setup(&f, FALSE);
	request = json_object_new();
	json_object_set_string_member(request, "transaction_id", "olm-flow");
	json_object_set_string_member(request, "from_device", "ALICE1");
	json_object_set_int_member(request, "timestamp", g_get_real_time() / 1000);
	methods = json_array_new();
	json_array_add_string_element(methods, "m.sas.v1");
	json_object_set_array_member(request, "methods", methods);
	inject_olm(f.alice, f.bob, "m.key.verification.request", request);
	g_assert_nonnull(f.incoming);
	g_assert_cmpstr(matrix_verification_request_get_flow_id(f.incoming), ==, "olm-flow");

	cancel = json_object_new();
	json_object_set_string_member(cancel, "transaction_id", "olm-flow");
	json_object_set_string_member(cancel, "code", "m.user");
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.cancel", cancel);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_REQUESTED);

	accept = json_object_new();
	json_object_set_string_member(accept, "transaction_id", "olm-flow");
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.accept", accept);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_REQUESTED);
	flow_teardown(&f);
}

static void on_notify_count(GObject *object, GParamSpec *pspec, gpointer user_data);

/* A flow bound by Olm is never marked plaintext-refused by a plaintext
 * step injected into it (sandcat, v0.22.3 re-review): the mark would tell
 * the operator to turn verification-allow-plaintext on, which reopens the
 * flow to exactly that injection. */
static void
test_bound_plaintext_not_marked_refused(void)
{
	Flow f;
	g_autoptr(JsonObject) request = NULL;
	g_autoptr(JsonObject) key = NULL;
	JsonArray *methods;

	flow_setup(&f, FALSE);
	matrix_crypto_machine_set_verification_allow_plaintext(f.bob->machine, FALSE);
	request = json_object_new();
	json_object_set_string_member(request, "transaction_id", "olm-marked");
	json_object_set_string_member(request, "from_device", "ALICE1");
	json_object_set_int_member(request, "timestamp", g_get_real_time() / 1000);
	methods = json_array_new();
	json_array_add_string_element(methods, "m.sas.v1");
	json_object_set_array_member(request, "methods", methods);
	inject_olm(f.alice, f.bob, "m.key.verification.request", request);
	g_assert_nonnull(f.incoming);

	key = json_object_new();
	json_object_set_string_member(key, "transaction_id", "olm-marked");
	json_object_set_string_member(key, "key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.key", key);
	g_assert_false(matrix_verification_request_get_plaintext_refused(f.incoming));
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_REQUESTED);
	flow_teardown(&f);
}

/* A plaintext step marks an unbound flow; the first Olm-bound message
 * from the flow's device clears the mark, so when that device then
 * cancels, the flow ends with the device's own code, not
 * matrix_glib.plaintext_refused. */
static void
test_bind_clears_plaintext_refused(void)
{
	Flow f;
	g_autoptr(JsonObject) request = NULL;
	g_autoptr(JsonObject) accept = NULL;
	g_autoptr(JsonObject) cancel = NULL;
	JsonArray *methods;
	guint notified;

	flow_setup(&f, FALSE);
	matrix_crypto_machine_set_verification_allow_plaintext(f.bob->machine, FALSE);
	request = json_object_new();
	json_object_set_string_member(request, "transaction_id", "plain-then-olm");
	json_object_set_string_member(request, "from_device", "ALICE1");
	json_object_set_int_member(request, "timestamp", g_get_real_time() / 1000);
	methods = json_array_new();
	json_array_add_string_element(methods, "m.sas.v1");
	json_object_set_array_member(request, "methods", methods);
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.request", request);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_nonnull(f.incoming);
	notified = 0;
	g_signal_connect(f.incoming, "notify::plaintext-refused", G_CALLBACK(on_notify_count), &notified);

	/* Unbound: a plaintext step is dropped and marks the flow. */
	accept = json_object_new();
	json_object_set_string_member(accept, "transaction_id", "plain-then-olm");
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.accept", accept);
	g_assert_true(matrix_verification_request_get_plaintext_refused(f.incoming));
	g_assert_cmpuint(notified, ==, 1);

	/* ALICE1 then cancels over Olm: bound, the mark is cleared, and the
	 * flow ends with her code, not the local plaintext one. */
	cancel = json_object_new();
	json_object_set_string_member(cancel, "transaction_id", "plain-then-olm");
	json_object_set_string_member(cancel, "code", "m.user");
	json_object_set_string_member(cancel, "reason", "the user said no");
	inject_olm(f.alice, f.bob, "m.key.verification.cancel", cancel);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_false(matrix_verification_request_get_plaintext_refused(f.incoming));
	g_assert_cmpuint(notified, ==, 2);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.incoming), ==, "m.user");
	flow_teardown(&f);
}

/* In an encrypted room, a foreign cleartext key (the homeserver can make
 * one up) into a flow whose messages came Megolm-bound to BOB1: dropped,
 * the flow stays open and completes.  Plaintext is allowed here, so it is
 * the binding, not the default, that drops it. */
static void
test_bound_in_room_plaintext_injection(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixCryptoPolicy) policy = NULL;
	g_autoptr(JsonObject) key = NULL;
	MatrixRoom *room;

	flow_setup(&f, TRUE);
	policy = matrix_crypto_policy_new();
	matrix_crypto_policy_set_share_keys_with(policy, MATRIX_KEY_SHARE_ALL);
	matrix_crypto_machine_set_policy(f.alice->machine, policy);
	matrix_crypto_machine_set_policy(f.bob->machine, policy);
	room = matrix_client_get_room(f.alice->client, E2EE_ROOM);
	f.outgoing = matrix_crypto_machine_request_user_verification(f.alice->machine, room, E2EE_USER_B, &error);
	g_assert_no_error(error);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_true(matrix_verification_request_accept(f.incoming, &error));
	exchange(&f);
	g_assert_true(matrix_verification_request_start_sas(f.outgoing, &error));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);

	key = json_object_new();
	relate(key, E2EE_ROOM, matrix_verification_request_get_flow_id(f.outgoing));
	json_object_set_string_member(key, "key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	inject_room_event(f.alice, E2EE_ROOM, E2EE_USER_B, "m.key.verification.key", key);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);

	g_assert_true(matrix_verification_request_confirm_sas(f.outgoing, NULL));
	g_assert_true(matrix_verification_request_confirm_sas(f.incoming, NULL));
	exchange(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_DONE);
	flow_teardown(&f);
}

/* The property: off by default, settable, notifies. */
static void
on_notify_count(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	(*(guint *)user_data)++;
}

static void
test_allow_plaintext_property(void)
{
	Flow f;
	gboolean value;
	guint notified;

	flow_setup(&f, FALSE);
	g_assert_nonnull(g_object_class_find_property(G_OBJECT_GET_CLASS(f.alice->machine),
	                                              "verification-allow-plaintext"));
	/* flow_setup() turned it on for alice and bob */
	g_assert_true(matrix_crypto_machine_get_verification_allow_plaintext(f.alice->machine));
	{
		E2eeDevice *fresh;

		fresh = e2ee_device_new(f.server, "@carol:example.org", "CAROL1");
		g_object_get(fresh->machine, "verification-allow-plaintext", &value, NULL);
		g_assert_false(value);
		g_assert_false(matrix_crypto_machine_get_verification_allow_plaintext(fresh->machine));
		notified = 0;
		g_signal_connect(fresh->machine, "notify::verification-allow-plaintext", G_CALLBACK(on_notify_count),
		                 &notified);
		g_object_set(fresh->machine, "verification-allow-plaintext", TRUE, NULL);
		g_assert_true(matrix_crypto_machine_get_verification_allow_plaintext(fresh->machine));
		g_assert_cmpuint(notified, ==, 1);
		matrix_crypto_machine_set_verification_allow_plaintext(fresh->machine, TRUE);
		g_assert_cmpuint(notified, ==, 1);
		matrix_crypto_machine_set_verification_allow_plaintext(fresh->machine, FALSE);
		g_assert_cmpuint(notified, ==, 2);
		e2ee_device_free(fresh);
	}
	flow_teardown(&f);
}

/* Default (plaintext off) on bob: a sibling device's plaintext key and
 * mac without from_device cannot verify ALICE1; nothing is cancelled. */
static void
test_default_plaintext_sibling_injection(void)
{
	Flow f;

	flow_setup(&f, FALSE);
	matrix_crypto_machine_set_verification_allow_plaintext(f.bob->machine, FALSE);
	run_plain_to_start(&f);
	attack_flow(&f, NULL, NULL, NULL);
	assert_alice1_unverified(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), !=, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), !=, MATRIX_VERIFICATION_STATE_CANCELLED);
	flow_teardown(&f);
}

/* The same in an unencrypted room: cleartext events prove no device. */
static void
test_default_unencrypted_room_injection(void)
{
	static const gchar *const members[] = { E2EE_USER_A, E2EE_USER_B, NULL };
	Flow f;
	g_autoptr(GError) error = NULL;
	MatrixRoom *room;

	flow_setup(&f, FALSE);
	mock_e2ee_create_room_full(f.server, "!plain:example.org", members, FALSE);
	e2ee_sync(f.alice);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);
	matrix_crypto_machine_set_verification_allow_plaintext(f.bob->machine, FALSE);
	room = matrix_client_get_room(f.alice->client, "!plain:example.org");
	g_assert_nonnull(room);
	g_assert_false(matrix_room_is_encrypted(room));
	f.outgoing = matrix_crypto_machine_request_user_verification(f.alice->machine, room, E2EE_USER_B, &error);
	g_assert_no_error(error);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_nonnull(f.incoming);
	g_assert_true(matrix_verification_request_accept(f.incoming, &error));
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.alice);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_READY);
	g_assert_true(matrix_verification_request_start_sas(f.outgoing, &error));
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);

	attack_flow(&f, NULL, "!plain:example.org", NULL);
	assert_alice1_unverified(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), !=, MATRIX_VERIFICATION_STATE_DONE);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), !=, MATRIX_VERIFICATION_STATE_CANCELLED);
	flow_teardown(&f);
}

/* Counts the "verification-allow-plaintext is off" log lines. */
static guint plaintext_log_lines = 0;

static void
count_plaintext_log(
	const gchar    *log_domain,
	GLogLevelFlags  log_level,
	const gchar    *message,
	gpointer        user_data
){
	if (strstr(message, "verifying in plaintext") != NULL &&
	    strstr(message, "verification-allow-plaintext is off") != NULL)
		plaintext_log_lines++;
}

/* Alice's side of a flow bob started. */
static void
on_alice_request(
	MatrixCryptoMachine       *machine,
	MatrixVerificationRequest *request,
	gpointer                   user_data
){
	MatrixVerificationRequest **slot = user_data;

	g_clear_object(slot);
	*slot = g_object_ref(request);
}

/*
 * Bob (the default) asks ALICE1; alice answers ready in the clear.  The
 * flow is marked plaintext-refused once (property, notify, one log line),
 * never cancels for it, and its timeout ends it with the local code
 * MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED while alice is told
 * m.timeout.
 */
static void
test_default_plaintext_refused_is_reported(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixVerificationRequest) bobs = NULL;
	g_autoptr(MatrixVerificationRequest) alices = NULL;
	g_autoptr(JsonObject) again = NULL;
	JsonObject *cancel;
	JsonArray *methods;
	gboolean refused;
	guint notified;
	guint handler;
	gint64 deadline;

	flow_setup(&f, FALSE);
	matrix_crypto_machine_set_verification_allow_plaintext(f.bob->machine, FALSE);
	g_signal_connect(f.alice->machine, "verification-request", G_CALLBACK(on_alice_request), &alices);
	handler = g_log_set_handler("Matrix", G_LOG_LEVEL_MESSAGE, count_plaintext_log, NULL);
	plaintext_log_lines = 0;
	matrix_verification_set_timeout_for_testing(1500);

	bobs = matrix_crypto_machine_request_device_verification(f.bob->machine, E2EE_USER_A, "ALICE1", &error);
	g_assert_no_error(error);
	g_assert_false(matrix_verification_request_get_plaintext_refused(bobs));
	notified = 0;
	g_signal_connect(bobs, "notify::plaintext-refused", G_CALLBACK(on_notify_count), &notified);
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.alice);
	e2ee_settle(f.alice, f.bob, NULL);
	g_assert_nonnull(alices);
	g_assert_true(matrix_verification_request_accept(alices, &error));
	e2ee_settle(f.alice, f.bob, NULL);
	e2ee_sync(f.bob);
	e2ee_settle(f.alice, f.bob, NULL);

	/* The ready was dropped: marked, not cancelled. */
	g_assert_cmpint(matrix_verification_request_get_state(bobs), ==, MATRIX_VERIFICATION_STATE_REQUESTED);
	g_assert_true(matrix_verification_request_get_plaintext_refused(bobs));
	g_object_get(bobs, "plaintext-refused", &refused, NULL);
	g_assert_true(refused);
	g_assert_cmpuint(notified, ==, 1);
	g_assert_cmpuint(plaintext_log_lines, ==, 1);

	/* Another plaintext ready: still one notify, one line. */
	again = json_object_new();
	json_object_set_string_member(again, "transaction_id", matrix_verification_request_get_flow_id(bobs));
	json_object_set_string_member(again, "from_device", "ALICE1");
	methods = json_array_new();
	json_array_add_string_element(methods, "m.sas.v1");
	json_object_set_array_member(again, "methods", methods);
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.ready", again);
	g_assert_cmpuint(notified, ==, 1);
	g_assert_cmpuint(plaintext_log_lines, ==, 1);
	g_assert_false(matrix_verification_request_get_state(bobs) == MATRIX_VERIFICATION_STATE_CANCELLED);

	/* It times out with the local code; alice is told m.timeout. */
	deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;
	while (matrix_verification_request_get_state(bobs) != MATRIX_VERIFICATION_STATE_CANCELLED)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	matrix_verification_set_timeout_for_testing(0);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(bobs), ==,
	                MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED);
	g_assert_nonnull(strstr(matrix_verification_request_get_cancel_reason(bobs), "verification-allow-plaintext"));
	e2ee_settle(f.alice, f.bob, NULL);
	cancel = inbox_find(&f, E2EE_USER_A "|ALICE1", "m.key.verification.cancel");
	g_assert_nonnull(cancel);
	g_assert_cmpstr(json_object_get_string_member(cancel, "code"), ==, "m.timeout");
	g_assert_cmpuint(plaintext_log_lines, ==, 1);
	g_log_remove_handler("Matrix", handler);
	g_clear_object(&alices);
	flow_teardown(&f);
}


/* Feeds bob a plaintext to-device request from @sender's @from_device. */
static void
inject_request(
	Flow        *f,
	const gchar *sender,
	const gchar *from_device,
	const gchar *flow_id,
	gint64       timestamp
){
	g_autoptr(JsonObject) content = NULL;
	JsonArray *methods;

	content = json_object_new();
	json_object_set_string_member(content, "transaction_id", flow_id);
	json_object_set_string_member(content, "from_device", from_device);
	json_object_set_int_member(content, "timestamp", timestamp);
	methods = json_array_new();
	json_array_add_string_element(methods, "m.sas.v1");
	json_object_set_array_member(content, "methods", methods);
	inject_plain(f->bob, sender, "m.key.verification.request", content);
	e2ee_settle(f->alice, f->bob, NULL);
}

/* A device id with control characters, a space, a non-ASCII byte or 256
 * bytes never becomes a flow (and nothing is sent back to it). */
static void
test_request_device_id_control_chars(void)
{
	Flow f;
	g_autofree gchar *long_id = NULL;
	const gchar *bad[5];
	gint64 now;
	guint i;

	flow_setup(&f, FALSE);
	long_id = g_strnfill(256, 'A');
	bad[0] = "\r\x1b[2K@zach:example.org (device PHONE";
	bad[1] = "PHONE\n";
	bad[2] = "MY PHONE";
	bad[3] = "PH\xc3\x96NE";
	bad[4] = long_id;
	now = g_get_real_time() / 1000;
	for (i = 0; i < G_N_ELEMENTS(bad); i++)
	{
		g_autofree gchar *flow_id = g_strdup_printf("bad-device-%u", i);

		inject_request(&f, E2EE_USER_A, bad[i], flow_id, now);
		g_assert_cmpuint(f.requests, ==, 0);
		g_assert_false(g_hash_table_contains(f.bob->machine->verifications, flow_id));
	}
	g_assert_true(matrix_verification_device_id_is_valid("ALICE1"));
	g_assert_true(matrix_verification_device_id_is_valid("a~!_-.Z9"));
	g_assert_false(matrix_verification_device_id_is_valid(""));
	g_assert_false(matrix_verification_device_id_is_valid(NULL));
	g_assert_false(matrix_verification_device_id_is_valid("A\x7f"));

	/* A well-formed one still works. */
	inject_request(&f, E2EE_USER_A, "ALICE1", "good-device", now);
	g_assert_cmpuint(f.requests, ==, 1);
	flow_teardown(&f);
}

/* A device the sender does not list is cancelled, never shown: from the
 * cached list at once, or after a keys/query when the list is unknown. */
static void
test_request_unlisted_device(void)
{
	Flow f;
	E2eeDevice *carol;
	JsonObject *cancel;
	gint64 now;

	flow_setup(&f, FALSE);
	now = g_get_real_time() / 1000;

	/* alice's list is cached and current: GHOST is not on it. */
	inject_request(&f, E2EE_USER_A, "GHOST", "ghost-flow", now);
	g_assert_cmpuint(f.requests, ==, 0);
	cancel = inbox_find(&f, E2EE_USER_A "|GHOST", "m.key.verification.cancel");
	g_assert_nonnull(cancel);
	g_assert_cmpstr(json_object_get_string_member(cancel, "code"), ==, "m.user_mismatch");
	g_assert_cmpstr(json_object_get_string_member(cancel, "transaction_id"), ==, "ghost-flow");

	/* carol's list was never fetched: bob asks the server first. */
	carol = e2ee_device_new(f.server, "@carol:example.org", "CAROL1");
	g_assert_null(matrix_crypto_machine_lookup_user_internal(f.bob->machine, "@carol:example.org"));
	inject_request(&f, "@carol:example.org", "GHOST", "carol-ghost", now);
	e2ee_settle(f.alice, f.bob, carol, NULL);
	g_assert_cmpuint(f.requests, ==, 0);
	g_assert_nonnull(inbox_find(&f, "@carol:example.org|GHOST", "m.key.verification.cancel"));
	inject_request(&f, "@carol:example.org", "CAROL1", "carol-real", now);
	e2ee_settle(f.alice, f.bob, carol, NULL);
	g_assert_cmpuint(f.requests, ==, 1);
	g_assert_cmpstr(matrix_verification_request_get_other_device_id(f.incoming), ==, "CAROL1");
	e2ee_device_free(carol);
	flow_teardown(&f);
}

/* A third open request from one user is cancelled; once one closes, a new
 * one is taken again. */
static void
test_request_cap_per_sender(void)
{
	Flow f;
	JsonObject *cancel;
	g_autoptr(MatrixVerificationRequest) first = NULL;
	gint64 now;

	flow_setup(&f, FALSE);
	now = g_get_real_time() / 1000;
	inject_request(&f, E2EE_USER_A, "ALICE1", "cap-1", now);
	first = g_object_ref(f.incoming);
	inject_request(&f, E2EE_USER_A, "ALICE1", "cap-2", now);
	g_assert_cmpuint(f.requests, ==, MATRIX_VERIFICATION_MAX_OPEN_PER_SENDER);
	inject_request(&f, E2EE_USER_A, "ALICE1", "cap-3", now);
	g_assert_cmpuint(f.requests, ==, MATRIX_VERIFICATION_MAX_OPEN_PER_SENDER);
	cancel = inbox_find(&f, E2EE_USER_A "|ALICE1", "m.key.verification.cancel");
	g_assert_nonnull(cancel);
	g_assert_cmpstr(json_object_get_string_member(cancel, "transaction_id"), ==, "cap-3");
	g_assert_false(g_hash_table_contains(f.bob->machine->verifications, "cap-3"));

	matrix_verification_request_cancel(first);
	inject_request(&f, E2EE_USER_A, "ALICE1", "cap-4", now);
	g_assert_cmpuint(f.requests, ==, MATRIX_VERIFICATION_MAX_OPEN_PER_SENDER + 1);
	g_assert_cmpstr(matrix_verification_request_get_flow_id(f.incoming), ==, "cap-4");
	flow_teardown(&f);
}

/*
 * VENTURE #810: a flow stayed in the machine's table for good once it
 * began, so a peer that sent request after request and cancelled each
 * grew it without end.  Ended flows are removed now; their ids are
 * remembered, so the same request replayed is still not a new flow.
 */
static void
test_request_ended_flows_removed(void)
{
	Flow f;
	gint64 now;
	guint requests;
	guint i;

	flow_setup(&f, FALSE);
	now = g_get_real_time() / 1000;
	for (i = 0; i < 40; i++)
	{
		g_autofree gchar *flow_id = g_strdup_printf("spam-%u", i);
		g_autoptr(JsonObject) cancel = NULL;

		inject_request(&f, E2EE_USER_A, "ALICE1", flow_id, now);
		cancel = json_object_new();
		json_object_set_string_member(cancel, "transaction_id", flow_id);
		json_object_set_string_member(cancel, "code", "m.user");
		json_object_set_string_member(cancel, "reason", "never mind");
		inject_plain(f.bob, E2EE_USER_A, "m.key.verification.cancel", cancel);
		e2ee_settle(f.alice, f.bob, NULL);
		g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==,
		                MATRIX_VERIFICATION_STATE_CANCELLED);
	}
	g_assert_cmpuint(f.requests, ==, 40);
	/* at most the last one waits for the next message to be pruned */
	g_assert_cmpuint(g_hash_table_size(f.bob->machine->verifications), <=, 1);

	/* A replay of an ended request is not a new flow. */
	requests = f.requests;
	inject_request(&f, E2EE_USER_A, "ALICE1", "spam-3", now);
	g_assert_cmpuint(f.requests, ==, requests);
	g_assert_cmpuint(g_hash_table_size(f.bob->machine->verifications), ==, 0);

	/* A fresh one is still taken, and the ended one the application
	 * holds is detached, not freed. */
	inject_request(&f, E2EE_USER_A, "ALICE1", "after-spam", now);
	g_assert_cmpuint(f.requests, ==, requests + 1);
	g_assert_cmpstr(matrix_verification_request_get_flow_id(f.incoming), ==, "after-spam");
	flow_teardown(&f);
}

/* Over 5 minutes in the future: ignored.  Within: taken. */
static void
test_request_future_timestamp(void)
{
	Flow f;
	gint64 now;

	flow_setup(&f, FALSE);
	now = g_get_real_time() / 1000;
	inject_request(&f, E2EE_USER_A, "ALICE1", "future-far", now + MATRIX_VERIFICATION_FUTURE_SKEW_MS + 60 * 1000);
	g_assert_cmpuint(f.requests, ==, 0);
	g_assert_false(g_hash_table_contains(f.bob->machine->verifications, "future-far"));
	inject_request(&f, E2EE_USER_A, "ALICE1", "future-near", now + MATRIX_VERIFICATION_FUTURE_SKEW_MS - 60 * 1000);
	g_assert_cmpuint(f.requests, ==, 1);
	flow_teardown(&f);
}

/* Takes BOB1's one-time and fallback keys off the server: no claim works. */
static void
drain_bob_keys(
	Flow *f
){
	if (json_object_has_member(f->server->otks, E2EE_USER_B "|BOB1"))
		json_object_remove_member(f->server->otks, E2EE_USER_B "|BOB1");
	if (json_object_has_member(f->server->fallbacks, E2EE_USER_B "|BOB1"))
		json_object_remove_member(f->server->fallbacks, E2EE_USER_B "|BOB1");
}

/* Whether @pair's inbox holds a plaintext event of @type. */
static gboolean
inbox_has(
	Flow        *f,
	const gchar *pair,
	const gchar *type
){
	return inbox_find(f, pair, type) != NULL;
}

/*
 * #603: no Olm session with the pinned device can be had (its one-time
 * and fallback keys are gone).  With the default the request is never
 * sent in the clear: the flow ends at once with the local code
 * MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED, and the only plaintext
 * step on the wire is the cancel.  With verification-allow-plaintext on,
 * the request falls back to plaintext.
 */
static void
test_olm_no_session(void)
{
	Flow f;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixVerificationRequest) second = NULL;

	flow_setup(&f, FALSE);
	flow_olm(&f);
	drain_bob_keys(&f);
	f.outgoing = matrix_crypto_machine_request_device_verification(f.alice->machine, E2EE_USER_B, "BOB1", &error);
	g_assert_no_error(error);
	e2ee_settle(f.alice, NULL);
	g_assert_cmpint(matrix_verification_request_get_state(f.outgoing), ==, MATRIX_VERIFICATION_STATE_CANCELLED);
	g_assert_cmpstr(matrix_verification_request_get_cancel_code(f.outgoing), ==,
	                MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED);
	g_assert_false(inbox_has(&f, E2EE_USER_B "|BOB1", "m.key.verification.request"));
	g_assert_true(inbox_has(&f, E2EE_USER_B "|BOB1", "m.key.verification.cancel"));

	/* Plaintext allowed: the same request goes in the clear. */
	matrix_crypto_machine_set_verification_allow_plaintext(f.alice->machine, TRUE);
	drain_bob_keys(&f);
	second = matrix_crypto_machine_request_device_verification(f.alice->machine, E2EE_USER_B, "BOB1", &error);
	g_assert_no_error(error);
	e2ee_settle(f.alice, NULL);
	g_assert_cmpint(matrix_verification_request_get_state(second), ==, MATRIX_VERIFICATION_STATE_REQUESTED);
	g_assert_true(inbox_has(&f, E2EE_USER_B "|BOB1", "m.key.verification.request"));
	flow_teardown(&f);
}

/*
 * #603: in a flow that runs over Olm with the default policy, a sibling
 * device of alice's (or the homeserver) answering in plaintext with a key
 * and a MAC is dropped, and so is an Olm-encrypted key from another of
 * alice's devices; neither verifies anything nor cancels, and the real
 * flow completes.
 */
static void
test_olm_sibling_injection(void)
{
	Flow f;
	E2eeDevice *alice2;
	g_autoptr(JsonObject) key = NULL;
	g_autoptr(JsonObject) mac = NULL;
	g_autoptr(JsonObject) olm_key = NULL;
	g_autoptr(GAsyncResult) r1 = NULL;
	const gchar *users[] = { E2EE_USER_B, NULL };
	const gchar *flow_id;

	flow_setup(&f, FALSE);
	flow_olm(&f);
	run_plain_to_start(&f);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_STARTED);
	flow_id = matrix_verification_request_get_flow_id(f.incoming);

	key = json_object_new();
	json_object_set_string_member(key, "transaction_id", flow_id);
	json_object_set_string_member(key, "key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.key", key);
	mac = json_object_new();
	json_object_set_string_member(mac, "transaction_id", flow_id);
	json_object_set_string_member(mac, "keys", "AAAA");
	json_object_set_object_member(mac, "mac", json_object_new());
	inject_plain(f.bob, E2EE_USER_A, "m.key.verification.mac", mac);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_STARTED);

	alice2 = e2ee_device_new(f.server, E2EE_USER_A, "ALICE2");
	matrix_crypto_machine_query_keys_async(alice2->machine, users, NULL, mock_store_result, &r1);
	mock_await(&r1);
	e2ee_settle(alice2, NULL);
	olm_key = json_object_new();
	json_object_set_string_member(olm_key, "transaction_id", flow_id);
	json_object_set_string_member(olm_key, "key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	inject_olm(alice2, f.bob, "m.key.verification.key", olm_key);
	g_assert_cmpint(matrix_verification_request_get_state(f.incoming), ==, MATRIX_VERIFICATION_STATE_STARTED);
	assert_alice1_unverified(&f);
	g_assert_false(matrix_verification_request_get_plaintext_refused(f.incoming));

	finish_normally(&f);
	g_assert_false(inbox_has_plain_verification(&f, E2EE_USER_B "|BOB1"));
	e2ee_device_free(alice2);
	flow_teardown(&f);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/e2ee/verification/sas-full", test_sas_full);
	g_test_add_func("/e2ee/verification/olm-to-device-default-policy", test_olm_to_device_default_policy);
	g_test_add_func("/e2ee/verification/olm-to-device-self", test_olm_to_device_self);
	g_test_add_func("/e2ee/verification/olm-no-session", test_olm_no_session);
	g_test_add_func("/e2ee/verification/olm-sibling-injection", test_olm_sibling_injection);
	g_test_add_func("/e2ee/verification/mac-mismatch", test_sas_mac_mismatch);
	g_test_add_func("/e2ee/verification/commitment-mismatch", test_sas_commitment_mismatch);
	g_test_add_func("/e2ee/verification/mismatched-sas", test_sas_mismatched_sas);
	g_test_add_func("/e2ee/verification/unexpected-message", test_sas_unexpected_message);
	g_test_add_func("/e2ee/verification/ordered-sends", test_sas_ordered_sends);
	g_test_add_func("/e2ee/verification/timeout", test_sas_timeout);
	g_test_add_func("/e2ee/verification/in-room", test_sas_in_room);
	g_test_add_func("/e2ee/verification/in-room-default-policy", test_sas_in_room_default_policy);
	g_test_add_func("/e2ee/verification/qr-other-user", test_qr_other_user);
	g_test_add_func("/e2ee/verification/qr-self-trusted", test_qr_self_trusted);
	g_test_add_func("/e2ee/verification/qr-wrong-secret", test_qr_wrong_secret);
	g_test_add_func("/e2ee/verification/qr-wrong-key-and-stale", test_qr_wrong_key_and_stale);
	g_test_add_func("/e2ee/verification/bound-other-device-key-and-mac", test_bound_other_device_key_and_mac);
	g_test_add_func("/e2ee/verification/bound-olm-sender-of-another-device", test_bound_olm_sender_of_another_device);
	g_test_add_func("/e2ee/verification/bound-mac-wrong-from-device", test_bound_mac_wrong_from_device);
	g_test_add_func("/e2ee/verification/bound-no-plaintext-after-olm", test_bound_no_plaintext_after_olm);
	g_test_add_func("/e2ee/verification/bound-in-room-plaintext-injection", test_bound_in_room_plaintext_injection);
	g_test_add_func("/e2ee/verification/bound-plaintext-not-marked-refused", test_bound_plaintext_not_marked_refused);
	g_test_add_func("/e2ee/verification/bind-clears-plaintext-refused", test_bind_clears_plaintext_refused);
	g_test_add_func("/e2ee/verification/request-device-id-control-chars", test_request_device_id_control_chars);
	g_test_add_func("/e2ee/verification/request-unlisted-device", test_request_unlisted_device);
	g_test_add_func("/e2ee/verification/request-cap-per-sender", test_request_cap_per_sender);
	g_test_add_func("/e2ee/verification/ended-flows-removed", test_request_ended_flows_removed);
	g_test_add_func("/e2ee/verification/request-future-timestamp", test_request_future_timestamp);
	g_test_add_func("/e2ee/verification/allow-plaintext-property", test_allow_plaintext_property);
	g_test_add_func("/e2ee/verification/default-plaintext-sibling-injection",
	                test_default_plaintext_sibling_injection);
	g_test_add_func("/e2ee/verification/default-unencrypted-room-injection",
	                test_default_unencrypted_room_injection);
	g_test_add_func("/e2ee/verification/default-plaintext-refused-is-reported",
	                test_default_plaintext_refused_is_reported);
	return g_test_run();
}
