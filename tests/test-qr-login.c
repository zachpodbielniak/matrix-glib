/* test-qr-login.c - sign in with QR (MSC4108 over MSC4388)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Two clients meet through an in-process MSC4388 rendezvous server added
 * to the E2EE mock homeserver, together with a minimal OAuth 2.0 server
 * offering the RFC 8628 device authorization grant.  The existing device
 * is Alice with cross-signing and key backup; the new device signs in,
 * receives the secrets and imports them.  Negative cases: a tampered
 * channel message, a wrong check code, an expired rendezvous, a declined
 * consent, a server without device authorization, and malformed or
 * misdirected QR codes.
 */

#include "mock-e2ee.c"
#include "auth/matrix-auth-private.h"

#define RV_PATH MATRIX_QR_LOGIN_RENDEZVOUS_PATH

typedef struct
{
	gchar  *data;
	guint   token;
	gint64  expires_us;
	GHashTable *txns;   /* txn -> token string */
} RvSession;

typedef struct
{
	MockE2ee   *server;
	GHashTable *sessions;      /* id -> RvSession* */
	guint       next;
	gint64      ttl_ms;
	gint        tamper;        /* > 0: flip a byte of the Nth next non-empty PUT */
	gint        consent;       /* 0 pending, 1 approved, -1 denied */
	gboolean    device_grant;  /* advertise device_authorization_endpoint */
	gchar      *device_id;     /* from the device authorization scope */
	guint       consent_asks;
} QrMock;

static void
rv_session_free(
	gpointer data
){
	RvSession *rv;

	rv = data;
	g_free(rv->data);
	g_hash_table_unref(rv->txns);
	g_free(rv);
}

static RvSession *
rv_lookup(
	QrMock      *qr,
	const gchar *id
){
	RvSession *rv;

	rv = g_hash_table_lookup(qr->sessions, id);
	if (rv != NULL && g_get_monotonic_time() >= rv->expires_us)
	{
		g_hash_table_remove(qr->sessions, id);
		rv = NULL;
	}
	return rv;
}

static void
rv_reply(
	SoupServerMessage *msg,
	RvSession         *rv,
	gboolean           with_data,
	const gchar       *id
){
	g_autoptr(JsonObject) body = NULL;
	g_autofree gchar *token = NULL;

	body = json_object_new();
	token = g_strdup_printf("%u", rv->token);
	if (id != NULL)
		json_object_set_string_member(body, "id", id);
	if (with_data)
		json_object_set_string_member(body, "data", rv->data);
	json_object_set_string_member(body, "sequence_token", token);
	json_object_set_int_member(body, "expires_in_ms", MAX((rv->expires_us - g_get_monotonic_time()) / 1000, 0));
	e2ee_reply(msg, 200, body);
}

static void
h_rv_create(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	QrMock *qr;
	RvSession *rv;
	g_autoptr(JsonObject) body = NULL;
	gchar *id;

	qr = user_data;
	body = e2ee_parse(request->body);
	if (!json_object_has_member(body, "data"))
	{
		e2ee_reply_text(msg, 400, "{\"errcode\":\"M_BAD_JSON\",\"error\":\"data\"}");
		return;
	}
	rv = g_new0(RvSession, 1);
	rv->data = g_strdup(json_object_get_string_member(body, "data"));
	rv->token = 1;
	rv->expires_us = g_get_monotonic_time() + qr->ttl_ms * 1000;
	rv->txns = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	id = g_strdup_printf("rv-%u", ++qr->next);
	g_hash_table_insert(qr->sessions, id, rv);
	rv_reply(msg, rv, FALSE, id);
}

static void
h_rv_session(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	QrMock *qr;
	RvSession *rv;
	g_auto(GStrv) parts = NULL;
	const gchar *rest;

	qr = user_data;
	rest = request->path + strlen(RV_PATH "/");
	parts = g_strsplit(rest, "/", 2);
	rv = rv_lookup(qr, parts[0]);
	if (rv == NULL)
	{
		e2ee_reply_text(msg, 404, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"no session\"}");
		return;
	}
	if (strcmp(request->method, "GET") == 0)
	{
		rv_reply(msg, rv, TRUE, NULL);
		return;
	}
	if (strcmp(request->method, "DELETE") == 0)
	{
		g_hash_table_remove(qr->sessions, parts[0]);
		e2ee_reply_text(msg, 200, "{}");
		return;
	}

	/* PUT /{id}/{txn}: compare-and-swap. */
	{
		g_autoptr(JsonObject) body = NULL;
		g_autofree gchar *current = NULL;
		const gchar *seen;
		gchar *data;

		g_assert_nonnull(parts[1]);
		seen = g_hash_table_lookup(rv->txns, parts[1]);
		if (seen != NULL)
		{
			g_autofree gchar *reply = g_strdup_printf("{\"sequence_token\":\"%s\"}", seen);

			e2ee_reply_text(msg, 200, reply);
			return;
		}
		body = e2ee_parse(request->body);
		current = g_strdup_printf("%u", rv->token);
		if (g_strcmp0(json_object_get_string_member(body, "sequence_token"), current) != 0)
		{
			e2ee_reply_text(msg, 409, "{\"errcode\":\"M_CONCURRENT_WRITE\",\"error\":\"token\"}");
			return;
		}
		data = g_strdup(json_object_get_string_member(body, "data"));
		if (qr->tamper > 0 && data[0] != '\0' && --qr->tamper == 0)
			data[strlen(data) / 2] = data[strlen(data) / 2] == 'A' ? 'B' : 'A';
		g_free(rv->data);
		rv->data = data;
		rv->token++;
		g_free(current);
		current = g_strdup_printf("%u", rv->token);
		g_hash_table_insert(rv->txns, g_strdup(parts[1]), g_strdup(current));
		{
			g_autofree gchar *reply = g_strdup_printf("{\"sequence_token\":\"%s\"}", current);

			e2ee_reply_text(msg, 200, reply);
		}
	}
}

/* ── OAuth 2.0 ───────────────────────────────────────────────────────── */

static void
h_auth_metadata(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	QrMock *qr;
	const gchar *base;
	g_autofree gchar *text = NULL;
	g_autofree gchar *device = NULL;

	qr = user_data;
	base = mock_homeserver_get_url(mock);
	device = qr->device_grant ? g_strdup_printf("\"device_authorization_endpoint\":\"%s/oauth/device\",", base) :
	         g_strdup("");
	text = g_strdup_printf("{\"issuer\":\"%s/\",\"authorization_endpoint\":\"%s/oauth/authorize\","
	                       "\"token_endpoint\":\"%s/oauth/token\",\"registration_endpoint\":\"%s/oauth/register\",%s"
	                       "\"response_types_supported\":[\"code\"],\"code_challenge_methods_supported\":[\"S256\"],"
	                       "\"grant_types_supported\":[\"authorization_code\",\"refresh_token\","
	                       "\"urn:ietf:params:oauth:grant-type:device_code\"]}",
	                       base, base, base, base, device);
	e2ee_reply_text(msg, 200, text);
}

static void
h_device_authorization(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	QrMock *qr;
	g_autoptr(GHashTable) form = NULL;
	const gchar *scope;
	const gchar *found;
	const gchar *base;
	g_autofree gchar *text = NULL;

	qr = user_data;
	form = soup_form_decode(request->body);
	scope = g_hash_table_lookup(form, "scope");
	g_assert_cmpstr(g_hash_table_lookup(form, "client_id"), ==, "qr-client");
	found = scope != NULL ? strstr(scope, "urn:matrix:client:device:") : NULL;
	g_assert_nonnull(found);
	g_free(qr->device_id);
	qr->device_id = g_strdup(found + strlen("urn:matrix:client:device:"));
	base = mock_homeserver_get_url(mock);
	text = g_strdup_printf("{\"device_code\":\"dc-secret\",\"user_code\":\"WXYZ-1234\","
	                       "\"verification_uri\":\"%s/oauth/verify\","
	                       "\"verification_uri_complete\":\"%s/oauth/verify?code=WXYZ-1234\","
	                       "\"expires_in\":600,\"interval\":1}", base, base);
	e2ee_reply_text(msg, 200, text);
}

static void
h_token(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	QrMock *qr;
	g_autoptr(GHashTable) form = NULL;
	g_autofree gchar *token = NULL;
	g_autofree gchar *text = NULL;

	qr = user_data;
	form = soup_form_decode(request->body);
	g_assert_cmpstr(g_hash_table_lookup(form, "grant_type"), ==, "urn:ietf:params:oauth:grant-type:device_code");
	g_assert_cmpstr(g_hash_table_lookup(form, "device_code"), ==, "dc-secret");
	if (qr->consent == 0)
	{
		e2ee_reply_text(msg, 400, "{\"error\":\"authorization_pending\"}");
		return;
	}
	if (qr->consent < 0)
	{
		e2ee_reply_text(msg, 400, "{\"error\":\"access_denied\"}");
		return;
	}
	token = g_strdup_printf("tok-%s", qr->device_id);
	g_hash_table_replace(qr->server->tokens, g_strdup(token), e2ee_pair(E2EE_USER_A, qr->device_id));
	text = g_strdup_printf("{\"access_token\":\"%s\",\"token_type\":\"Bearer\",\"expires_in\":300}", token);
	e2ee_reply_text(msg, 200, text);
}

static void
h_whoami(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	QrMock *qr;
	const gchar *pair;
	g_auto(GStrv) parts = NULL;
	g_autofree gchar *text = NULL;

	qr = user_data;
	pair = e2ee_caller(qr->server, request);
	g_assert_nonnull(pair);
	parts = g_strsplit(pair, "|", 2);
	text = g_strdup_printf("{\"user_id\":\"%s\",\"device_id\":\"%s\"}", parts[0], parts[1]);
	e2ee_reply_text(msg, 200, text);
}

/* GET /devices/{id}: a device exists once a token was issued for it. */
static void
h_device(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	QrMock *qr;
	g_autofree gchar *user = NULL;
	g_autofree gchar *id = NULL;
	GHashTableIter iter;
	gpointer value;

	qr = user_data;
	user = e2ee_caller_user(qr->server, request);
	id = g_uri_unescape_string(request->path + strlen("/_matrix/client/v3/devices/"), NULL);
	g_hash_table_iter_init(&iter, qr->server->tokens);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		g_autofree gchar *wanted = e2ee_pair(user, id);

		if (g_strcmp0(value, wanted) == 0)
		{
			g_autofree gchar *text = g_strdup_printf("{\"device_id\":\"%s\"}", id);

			e2ee_reply_text(msg, 200, text);
			return;
		}
	}
	e2ee_reply_text(msg, 404, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"no device\"}");
}

static QrMock *
qr_mock_new(void)
{
	QrMock *qr;

	qr = g_new0(QrMock, 1);
	qr->server = mock_e2ee_new();
	qr->sessions = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, rv_session_free);
	qr->ttl_ms = 120000;
	qr->device_grant = TRUE;
	mock_homeserver_add_handler(qr->server->mock, "POST", RV_PATH, h_rv_create, qr);
	mock_homeserver_add_handler(qr->server->mock, "GET", RV_PATH "/*", h_rv_session, qr);
	mock_homeserver_add_handler(qr->server->mock, "PUT", RV_PATH "/*", h_rv_session, qr);
	mock_homeserver_add_handler(qr->server->mock, "DELETE", RV_PATH "/*", h_rv_session, qr);
	mock_homeserver_add_handler(qr->server->mock, "GET", "/_matrix/client/v1/auth_metadata", h_auth_metadata, qr);
	mock_homeserver_add_response(qr->server->mock, "POST", "/oauth/register", 201, "{\"client_id\":\"qr-client\"}",
	                             NULL, NULL);
	mock_homeserver_add_handler(qr->server->mock, "POST", "/oauth/device", h_device_authorization, qr);
	mock_homeserver_add_handler(qr->server->mock, "POST", "/oauth/token", h_token, qr);
	mock_homeserver_add_handler(qr->server->mock, "GET", "/_matrix/client/v3/account/whoami", h_whoami, qr);
	mock_homeserver_add_handler(qr->server->mock, "GET", "/_matrix/client/v3/devices/*", h_device, qr);
	return qr;
}

static void
qr_mock_free(
	QrMock *qr
){
	g_hash_table_unref(qr->sessions);
	mock_e2ee_free(qr->server);
	g_free(qr->device_id);
	g_free(qr);
}

/* ── Harness ─────────────────────────────────────────────────────────── */

typedef struct
{
	QrMock          *qr;
	E2eeDevice      *alice;
	MatrixQrLogin   *existing;
	MatrixQrLogin   *fresh;
	MatrixLoginOidc *oidc;
	gchar           *user_code;
} Pair;

/* The existing device's browser: "opens" the URI = consents. */
static gboolean
on_verification_uri(
	MatrixQrLogin *login,
	const gchar   *uri,
	gpointer       user_data
){
	Pair *p;

	p = user_data;
	g_assert_true(g_str_has_suffix(uri, "/oauth/verify?code=WXYZ-1234"));
	p->qr->consent_asks++;
	if (p->qr->consent == 0)
		p->qr->consent = 1;
	return TRUE;
}

static void
on_user_code(
	MatrixQrLogin *login,
	const gchar   *code,
	gpointer       user_data
){
	Pair *p;

	p = user_data;
	g_free(p->user_code);
	p->user_code = g_strdup(code);
}

/* Alice (cross-signing, backup) plus both QR sides.  The new device gets
 * its homeserver only if it is going to show the QR code. */
static void
pair_setup(
	Pair    *p,
	gboolean new_device_knows_server
){
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixHttp) http = NULL;
	g_autofree gchar *version = NULL;

	memset(p, 0, sizeof(*p));
	p->qr = qr_mock_new();
	p->alice = e2ee_device_new(p->qr->server, E2EE_USER_A, "ALICE1");
	e2ee_bootstrap(p->alice);
	matrix_crypto_machine_create_key_backup_async(p->alice->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	version = matrix_crypto_machine_create_key_backup_finish(p->alice->machine, result, &error);
	g_assert_no_error(error);
	e2ee_settle_one(p->alice);

	p->existing = matrix_qr_login_new_for_existing_device(p->alice->client, p->alice->machine);
	matrix_qr_login_set_poll_interval_for_testing(p->existing, 5);
	g_signal_connect(p->existing, "verification-uri", G_CALLBACK(on_verification_uri), p);
	p->oidc = matrix_login_oidc_new("http://127.0.0.1:1/cb", "qr test", NULL);
	matrix_login_oidc_set_poll_interval_for_testing(p->oidc, 5);
	if (new_device_knows_server)
		http = mock_http_new(p->qr->server->mock);
	p->fresh = matrix_qr_login_new_for_new_device(p->oidc, http);
	matrix_qr_login_set_allow_insecure_loopback(p->fresh, TRUE);
	matrix_qr_login_set_poll_interval_for_testing(p->fresh, 5);
	g_signal_connect(p->fresh, "user-code", G_CALLBACK(on_user_code), p);
}

static void
pair_teardown(
	Pair *p
){
	g_clear_object(&p->existing);
	g_clear_object(&p->fresh);
	g_clear_object(&p->oidc);
	g_free(p->user_code);
	e2ee_device_free(p->alice);
	/* Let cancelled requests unwind before the server goes away. */
	while (g_main_context_pending(NULL))
		g_main_context_iteration(NULL, FALSE);
	qr_mock_free(p->qr);
}

static void
store_result(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	*(GAsyncResult **)user_data = g_object_ref(result);
}

/* Runs the loop until both results are in. */
static void
await_both(
	GAsyncResult **a,
	GAsyncResult **b
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (*a == NULL || *b == NULL)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

/* Shows the QR on @generator and connects both sides. */
static void
connect_pair(
	MatrixQrLogin *generator,
	MatrixQrLogin *scanner,
	GError       **gen_error,
	GError       **scan_error,
	gboolean      *gen_ok,
	gboolean      *scan_ok
){
	g_autoptr(GAsyncResult) shown = NULL;
	g_autoptr(GAsyncResult) a = NULL;
	g_autoptr(GAsyncResult) b = NULL;
	g_autoptr(GBytes) qr = NULL;
	g_autoptr(GError) error = NULL;

	matrix_qr_login_show_async(generator, NULL, store_result, &shown);
	mock_await(&shown);
	qr = matrix_qr_login_show_finish(generator, shown, &error);
	g_assert_no_error(error);
	g_assert_nonnull(qr);
	matrix_qr_login_connect_async(generator, NULL, NULL, store_result, &a);
	matrix_qr_login_connect_async(scanner, qr, NULL, store_result, &b);
	await_both(&a, &b);
	*gen_ok = matrix_qr_login_connect_finish(generator, a, gen_error);
	*scan_ok = matrix_qr_login_connect_finish(scanner, b, scan_error);
}

/* Runs both sides to completion. */
static void
run_pair(
	Pair     *p,
	gboolean *existing_ok,
	gboolean *fresh_ok,
	GError  **existing_error,
	GError  **fresh_error
){
	g_autoptr(GAsyncResult) a = NULL;
	g_autoptr(GAsyncResult) b = NULL;

	matrix_qr_login_run_async(p->existing, NULL, store_result, &a);
	matrix_qr_login_run_async(p->fresh, NULL, store_result, &b);
	await_both(&a, &b);
	*existing_ok = matrix_qr_login_run_finish(p->existing, a, existing_error);
	*fresh_ok = matrix_qr_login_run_finish(p->fresh, b, fresh_error);
}

/* Connects with the check code compared and confirmed on the generator. */
static void
connect_confirmed(
	Pair    *p,
	gboolean existing_shows
){
	g_autoptr(GError) gen_error = NULL;
	g_autoptr(GError) scan_error = NULL;
	MatrixQrLogin *generator;
	MatrixQrLogin *scanner;
	gboolean gen_ok;
	gboolean scan_ok;
	guint code;

	generator = existing_shows ? p->existing : p->fresh;
	scanner = existing_shows ? p->fresh : p->existing;
	g_assert_cmpuint(matrix_qr_login_get_check_code(scanner), ==, 0);
	connect_pair(generator, scanner, &gen_error, &scan_error, &gen_ok, &scan_ok);
	g_assert_no_error(gen_error);
	g_assert_no_error(scan_error);
	g_assert_true(gen_ok && scan_ok);
	code = matrix_qr_login_get_check_code(scanner);
	g_assert_cmpuint(code, >=, 10);
	g_assert_cmpuint(code, <=, 99);
	g_assert_cmpuint(code, ==, matrix_qr_login_get_check_code(generator));
	g_assert_true(matrix_qr_login_confirm_check_code(generator, code, NULL));
}

/* ── Tests ───────────────────────────────────────────────────────────── */

/* The full flow; the new device then imports the secrets. */
static void
happy_path(
	gboolean existing_shows
){
	Pair p;
	g_autoptr(GError) e_error = NULL;
	g_autoptr(GError) n_error = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	E2eeDevice *fresh;
	MatrixSession *session;
	MatrixDevice *self_device;
	gboolean e_ok;
	gboolean n_ok;
	guint imported;

	pair_setup(&p, !existing_shows);
	connect_confirmed(&p, existing_shows);
	run_pair(&p, &e_ok, &n_ok, &e_error, &n_error);
	g_assert_no_error(e_error);
	g_assert_no_error(n_error);
	g_assert_true(e_ok && n_ok);
	g_assert_cmpuint(p.qr->consent_asks, ==, 1);
	g_assert_cmpstr(p.user_code, ==, "WXYZ-1234");

	/* The new session is Alice's, on the device id the consent covered. */
	session = matrix_qr_login_get_session(p.fresh);
	g_assert_nonnull(session);
	g_assert_cmpstr(matrix_session_get_user_id(session), ==, E2EE_USER_A);
	g_assert_cmpstr(matrix_session_get_device_id(session), ==, p.qr->device_id);
	/* The new device closes the rendezvous after reading the secrets. */
	{
		gint64 deadline = g_get_monotonic_time() + 10 * G_USEC_PER_SEC;

		while (g_hash_table_size(p.qr->sessions) > 0)
		{
			g_main_context_iteration(NULL, TRUE);
			g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		}
	}

	/* Start the new device's machine and import the secrets. */
	fresh = e2ee_device_new(p.qr->server, E2EE_USER_A, p.qr->device_id);
	matrix_qr_login_import_secrets_async(p.fresh, fresh->machine, NULL, store_result, &result);
	mock_await(&result);
	imported = matrix_qr_login_import_secrets_finish(p.fresh, result, &n_error);
	g_assert_no_error(n_error);
	g_assert_cmpuint(imported, ==, 4);
	e2ee_settle_one(fresh);
	g_assert_true(matrix_crypto_machine_has_cross_signing_keys(fresh->machine));
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(fresh->machine), ==, MATRIX_KEY_BACKUP_STATE_ENABLED);

	/* It cross-signed itself; Alice's old device sees it as verified. */
	e2ee_sync(p.alice);
	e2ee_settle(p.alice, fresh, NULL);
	{
		const gchar *users[2] = { E2EE_USER_A, NULL };
		g_autoptr(GAsyncResult) q = NULL;

		matrix_crypto_machine_query_keys_async(p.alice->machine, users, NULL, store_result, &q);
		mock_await(&q);
		g_assert_true(matrix_crypto_machine_query_keys_finish(p.alice->machine, q, NULL));
	}
	self_device = matrix_crypto_machine_get_device(p.alice->machine, E2EE_USER_A, p.qr->device_id);
	g_assert_nonnull(self_device);
	g_assert_true(matrix_device_is_signed_by_owner(self_device));
	g_assert_true(matrix_device_is_verified(self_device));

	e2ee_device_free(fresh);
	pair_teardown(&p);
}

static void
test_happy_existing_shows(void)
{
	happy_path(TRUE);
}

static void
test_happy_new_device_shows(void)
{
	happy_path(FALSE);
}

/* A bit flipped in a channel message is rejected; nothing is shared. */
static void
test_tampered_message(void)
{
	Pair p;
	g_autoptr(GError) e_error = NULL;
	g_autoptr(GError) n_error = NULL;
	g_autoptr(GAsyncResult) a = NULL;
	g_autoptr(GAsyncResult) b = NULL;

	pair_setup(&p, FALSE);
	connect_confirmed(&p, TRUE);
	p.qr->tamper = 1;   /* the existing device's m.login.protocols */
	matrix_qr_login_run_async(p.fresh, NULL, store_result, &b);
	matrix_qr_login_run_async(p.existing, NULL, store_result, &a);
	mock_await(&b);
	g_assert_false(matrix_qr_login_run_finish(p.fresh, b, &n_error));
	g_assert_nonnull(n_error);
	g_assert_true(n_error->domain == MATRIX_ERROR &&
	              (n_error->code == MATRIX_ERROR_CRYPTO || n_error->code == MATRIX_ERROR_DECODE));
	g_assert_cmpuint(p.qr->consent_asks, ==, 0);
	/* The existing device is left waiting: the user cancels it. */
	matrix_qr_login_cancel(p.existing);
	mock_await(&a);
	g_assert_false(matrix_qr_login_run_finish(p.existing, a, &e_error));
	g_assert_error(e_error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	pair_teardown(&p);
}

/* A tampered handshake never establishes a channel. */
static void
test_tampered_handshake(void)
{
	Pair p;
	g_autoptr(GError) gen_error = NULL;
	g_autoptr(GError) scan_error = NULL;
	gboolean gen_ok;
	gboolean scan_ok;

	pair_setup(&p, FALSE);
	p.qr->ttl_ms = 2000;
	p.qr->tamper = 1;   /* the scanner's INITIATE */
	connect_pair(p.existing, p.fresh, &gen_error, &scan_error, &gen_ok, &scan_ok);
	g_assert_false(gen_ok);
	g_assert_error(gen_error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
	/* The generator closed the session: the scanner sees it vanish. */
	g_assert_false(scan_ok);
	g_assert_error(scan_error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT);
	g_assert_cmpuint(matrix_qr_login_get_check_code(p.existing), ==, 0);
	pair_teardown(&p);
}

/* A wrong check code on the generator cancels both sides. */
static void
test_wrong_check_code(void)
{
	Pair p;
	g_autoptr(GError) gen_error = NULL;
	g_autoptr(GError) scan_error = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GAsyncResult) a = NULL;
	g_autoptr(GAsyncResult) b = NULL;
	gboolean gen_ok;
	gboolean scan_ok;
	guint code;

	pair_setup(&p, TRUE);
	/* The new device shows, the existing device scans and displays. */
	connect_pair(p.fresh, p.existing, &gen_error, &scan_error, &gen_ok, &scan_ok);
	g_assert_true(gen_ok && scan_ok);
	code = matrix_qr_login_get_check_code(p.existing);
	g_assert_false(matrix_qr_login_confirm_check_code(p.existing, code, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_false(matrix_qr_login_confirm_check_code(p.fresh, code == 99 ? 10 : code + 1, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	/* No retry with the right code. */
	g_assert_false(matrix_qr_login_confirm_check_code(p.fresh, code, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);

	matrix_qr_login_run_async(p.fresh, NULL, store_result, &b);
	mock_await(&b);
	g_assert_false(matrix_qr_login_run_finish(p.fresh, b, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	/* The existing device's first write finds the session gone. */
	matrix_qr_login_run_async(p.existing, NULL, store_result, &a);
	mock_await(&a);
	g_assert_false(matrix_qr_login_run_finish(p.existing, a, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT);
	g_assert_cmpuint(p.qr->consent_asks, ==, 0);
	pair_teardown(&p);
}

/* Running before confirming the check code is refused. */
static void
test_unconfirmed_refused(void)
{
	Pair p;
	g_autoptr(GError) gen_error = NULL;
	g_autoptr(GError) scan_error = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GAsyncResult) a = NULL;
	gboolean gen_ok;
	gboolean scan_ok;

	pair_setup(&p, FALSE);
	connect_pair(p.existing, p.fresh, &gen_error, &scan_error, &gen_ok, &scan_ok);
	g_assert_true(gen_ok && scan_ok);
	matrix_qr_login_run_async(p.existing, NULL, store_result, &a);
	mock_await(&a);
	g_assert_false(matrix_qr_login_run_finish(p.existing, a, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	pair_teardown(&p);
}

/* An expired rendezvous cancels: nobody scanned in time, and a scan of
 * an expired code fails. */
static void
test_expired(void)
{
	Pair p;
	g_autoptr(GAsyncResult) shown = NULL;
	g_autoptr(GAsyncResult) a = NULL;
	g_autoptr(GAsyncResult) b = NULL;
	g_autoptr(GBytes) qr = NULL;
	g_autoptr(GError) error = NULL;

	pair_setup(&p, FALSE);
	p.qr->ttl_ms = 150;
	matrix_qr_login_show_async(p.existing, NULL, store_result, &shown);
	mock_await(&shown);
	qr = matrix_qr_login_show_finish(p.existing, shown, &error);
	g_assert_no_error(error);
	matrix_qr_login_connect_async(p.existing, NULL, NULL, store_result, &a);
	mock_await(&a);
	g_assert_false(matrix_qr_login_connect_finish(p.existing, a, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT);
	g_clear_error(&error);

	matrix_qr_login_connect_async(p.fresh, qr, NULL, store_result, &b);
	mock_await(&b);
	g_assert_false(matrix_qr_login_connect_finish(p.fresh, b, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT);
	pair_teardown(&p);
}

/* The user declines on the consent page. */
static void
test_declined(void)
{
	Pair p;
	g_autoptr(GError) e_error = NULL;
	g_autoptr(GError) n_error = NULL;
	gboolean e_ok;
	gboolean n_ok;

	pair_setup(&p, FALSE);
	p.qr->consent = -1;
	connect_confirmed(&p, TRUE);
	run_pair(&p, &e_ok, &n_ok, &e_error, &n_error);
	g_assert_false(n_ok);
	g_assert_error(n_error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
	g_assert_false(e_ok);
	g_assert_error(e_error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
	g_assert_null(matrix_qr_login_get_session(p.fresh));
	pair_teardown(&p);
}

/* Without the device authorization grant, QR login is unsupported. */
static void
test_no_device_grant(void)
{
	Pair p;
	g_autoptr(GError) e_error = NULL;
	g_autoptr(GError) n_error = NULL;
	gboolean e_ok;
	gboolean n_ok;

	pair_setup(&p, FALSE);
	p.qr->device_grant = FALSE;
	connect_confirmed(&p, TRUE);
	run_pair(&p, &e_ok, &n_ok, &e_error, &n_error);
	g_assert_false(n_ok);
	g_assert_error(n_error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_assert_false(e_ok);
	g_assert_error(e_error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_assert_cmpuint(p.qr->consent_asks, ==, 0);
	pair_teardown(&p);
}

/* QR payload round trip and malformed or misdirected codes. */
static void
test_qr_payload(void)
{
	Pair p;
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) qr = NULL;
	g_autoptr(GBytes) other = NULL;
	g_autoptr(GAsyncResult) b = NULL;
	MatrixQrLoginIntent intent;
	gchar *key = NULL;
	gchar *id = NULL;
	gchar *url = NULL;
	const gchar *pub = "2IZoarIZe3gOMAqdSiFHSAcA15KfOasxueUUNwJI7Ws";
	GByteArray *bad;
	const guint8 *raw;
	gsize len;

	qr = matrix_qr_login_encode_qr(MATRIX_QR_LOGIN_INTENT_NEW_DEVICE, pub, "e8da6355-550b-4a32-a193-1619d9830668",
	                               "https://matrix-client.matrix.org", &error);
	g_assert_no_error(error);
	raw = g_bytes_get_data(qr, &len);
	g_assert_cmpuint(len, ==, 18 + 2 + 32 + 1 + 36 + 1 + 32);
	g_assert_cmpmem(raw, 18, "IO_ELEMENT_MSC4388", 18);
	g_assert_cmpuint(raw[18], ==, 0x03);
	g_assert_cmpuint(raw[19], ==, 0x00);
	g_assert_true(matrix_qr_login_parse_qr(qr, &intent, &key, &id, &url, &error));
	g_assert_cmpint(intent, ==, MATRIX_QR_LOGIN_INTENT_NEW_DEVICE);
	g_assert_cmpstr(key, ==, pub);
	g_assert_cmpstr(id, ==, "e8da6355-550b-4a32-a193-1619d9830668");
	g_assert_cmpstr(url, ==, "https://matrix-client.matrix.org");
	g_free(key);
	g_free(id);
	g_free(url);

	/* The stable prefix parses too. */
	bad = g_byte_array_new();
	g_byte_array_append(bad, (const guint8 *)"MATRIX", 6);
	g_byte_array_append(bad, raw + 18, len - 18);
	other = g_byte_array_free_to_bytes(bad);
	g_assert_true(matrix_qr_login_parse_qr(other, &intent, &key, &id, &url, &error));
	g_free(key);
	g_free(id);
	g_free(url);
	g_clear_pointer(&other, g_bytes_unref);

	/* Verification QR type, trailing byte, truncation, http URL, garbage. */
	{
		struct { gsize at; guint8 value; gboolean append; gsize cut; } cases[] = {
			{ 18, 0x02, FALSE, 0 },
			{ 19, 0x07, FALSE, 0 },
			{ 0, 0, TRUE, 0 },
			{ 0, 0, FALSE, 10 },
		};
		guint i;

		for (i = 0; i < G_N_ELEMENTS(cases); i++)
		{
			GByteArray *copy;
			g_autoptr(GBytes) mangled = NULL;

			copy = g_byte_array_new();
			g_byte_array_append(copy, raw, len - cases[i].cut);
			if (cases[i].append)
				g_byte_array_append(copy, (const guint8 *)"x", 1);
			else if (cases[i].cut == 0)
				copy->data[cases[i].at] = cases[i].value;
			mangled = g_byte_array_free_to_bytes(copy);
			g_assert_false(matrix_qr_login_parse_qr(mangled, &intent, &key, &id, &url, &error));
			g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
			g_clear_error(&error);
		}
	}
	other = matrix_qr_login_encode_qr(MATRIX_QR_LOGIN_INTENT_NEW_DEVICE, pub, "rv", "http://evil.example.org",
	                                  &error);
	g_assert_no_error(error);
	g_assert_false(matrix_qr_login_parse_qr(other, &intent, &key, &id, &url, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_clear_pointer(&other, g_bytes_unref);
	other = g_bytes_new_static("garbage", 7);
	g_assert_false(matrix_qr_login_parse_qr(other, &intent, &key, &id, &url, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_clear_pointer(&other, g_bytes_unref);
	g_assert_null(matrix_qr_login_encode_qr(MATRIX_QR_LOGIN_INTENT_NEW_DEVICE, "short", "rv", "https://x", &error));
	g_assert_nonnull(error);
	g_clear_error(&error);

	/* The existing device refuses a code for another homeserver, and a
	 * code generated by an existing device. */
	pair_setup(&p, FALSE);
	other = matrix_qr_login_encode_qr(MATRIX_QR_LOGIN_INTENT_NEW_DEVICE, pub, "rv-1", "https://elsewhere.example",
	                                  &error);
	matrix_qr_login_connect_async(p.existing, other, NULL, store_result, &b);
	mock_await(&b);
	g_assert_false(matrix_qr_login_connect_finish(p.existing, b, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_clear_object(&b);
	g_clear_pointer(&other, g_bytes_unref);
	other = matrix_qr_login_encode_qr(MATRIX_QR_LOGIN_INTENT_EXISTING_DEVICE, pub, "rv-1",
	                                  mock_homeserver_get_url(p.qr->server->mock), &error);
	matrix_qr_login_connect_async(p.existing, other, NULL, store_result, &b);
	mock_await(&b);
	g_assert_false(matrix_qr_login_connect_finish(p.existing, b, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_pointer(&other, g_bytes_unref);
	pair_teardown(&p);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);

	g_test_add_func("/qr-login/happy/existing-device-shows", test_happy_existing_shows);
	g_test_add_func("/qr-login/happy/new-device-shows", test_happy_new_device_shows);
	g_test_add_func("/qr-login/tampered-message", test_tampered_message);
	g_test_add_func("/qr-login/tampered-handshake", test_tampered_handshake);
	g_test_add_func("/qr-login/wrong-check-code", test_wrong_check_code);
	g_test_add_func("/qr-login/unconfirmed-refused", test_unconfirmed_refused);
	g_test_add_func("/qr-login/expired", test_expired);
	g_test_add_func("/qr-login/declined", test_declined);
	g_test_add_func("/qr-login/no-device-grant", test_no_device_grant);
	g_test_add_func("/qr-login/qr-payload", test_qr_payload);

	return g_test_run();
}
