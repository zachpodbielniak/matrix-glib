/* test-e2ee-backup-restore.c - key backup restore: progress, cancellation, hostile pages
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Alice bootstraps cross-signing and creates a key backup on the
 * stateful mock homeserver; the tests then fill the server's backup with
 * sessions encrypted to the backup's public key (exactly as an upload
 * would) and restore them with
 * matrix_crypto_machine_restore_key_backup_with_progress_async().
 *
 * Covered: the order and monotonicity of progress reports, that no
 * report runs inside the _async call, cancellation midway (keys imported
 * until then stay, nothing after), a cancellable that already fired, a
 * malformed page (every kind of broken entry counts as failed, the good
 * ones still import), a `rooms` member that is not an object, an empty
 * backup, and oversized pages (too many entries, and a reply over the
 * HTTP response cap).
 */

#include "mock-e2ee.c"

static const gchar *const MEMBERS[] = { E2EE_USER_A, NULL };

/* ── Fixture ─────────────────────────────────────────────────────────── */

typedef struct
{
	GPtrArray *reports;   /* MatrixBackupRestoreProgress copies, in order */
	guint      destroyed; /* calls of the destroy notify */
	gboolean   in_call;   /* TRUE while the _async call runs */
	guint      cancel_at; /* cancel once imported >= this (0 = never) */
	GCancellable *cancellable;
} Recorder;

static void
recorder_init(
	Recorder *rec
){
	memset(rec, 0, sizeof(*rec));
	rec->reports = g_ptr_array_new_with_free_func((GDestroyNotify)matrix_backup_restore_progress_free);
	rec->cancellable = g_cancellable_new();
}

static void
recorder_clear(
	Recorder *rec
){
	g_ptr_array_unref(rec->reports);
	g_object_unref(rec->cancellable);
}

/* The progress function: records a copy, never reentrant from _async,
 * and cancels when asked to. */
static void
on_progress(
	MatrixBackupRestoreProgress *progress,
	gpointer                     user_data
){
	Recorder *rec;

	rec = user_data;
	g_assert_false(rec->in_call);
	g_ptr_array_add(rec->reports, matrix_backup_restore_progress_copy(progress));
	if (rec->cancel_at > 0 && matrix_backup_restore_progress_get_imported(progress) >= rec->cancel_at)
		g_cancellable_cancel(rec->cancellable);
}

static void
on_destroy(
	gpointer user_data
){
	((Recorder *)user_data)->destroyed++;
}

/* Runs a restore with @rec; returns the final progress or NULL with
 * @error set. */
static MatrixBackupRestoreProgress *
run_restore(
	E2eeDevice  *device,
	Recorder    *rec,
	GError     **error
){
	g_autoptr(GAsyncResult) result = NULL;

	rec->in_call = TRUE;
	matrix_crypto_machine_restore_key_backup_with_progress_async(device->machine, NULL, on_progress, rec,
	                                                             on_destroy, rec->cancellable,
	                                                             mock_store_result, &result);
	rec->in_call = FALSE;
	/* nothing is reported from inside the call */
	g_assert_cmpuint(rec->reports->len, ==, 0);
	mock_await(&result);
	return matrix_crypto_machine_restore_key_backup_with_progress_finish(device->machine, result, error);
}

/* Alice with cross-signing and an enabled backup. */
static E2eeDevice *
setup(
	MockE2ee *server
){
	E2eeDevice *alice;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *version = NULL;

	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	mock_e2ee_create_room(server, E2EE_ROOM, MEMBERS);
	e2ee_sync(alice);
	e2ee_settle_one(alice);
	e2ee_bootstrap(alice);
	matrix_crypto_machine_create_key_backup_async(alice->machine, NULL, mock_store_result, &result);
	mock_await(&result);
	version = matrix_crypto_machine_create_key_backup_finish(alice->machine, result, &error);
	g_assert_no_error(error);
	g_assert_nonnull(version);
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(alice->machine), ==, MATRIX_KEY_BACKUP_STATE_ENABLED);
	return alice;
}

/* The server's `sessions` object for @room_id, created on demand. */
static JsonObject *
backup_sessions(
	MockE2ee    *server,
	const gchar *room_id
){
	if (server->backup_keys == NULL)
		server->backup_keys = json_object_new();
	return e2ee_child(e2ee_child(e2ee_child(server->backup_keys, "rooms"), room_id), "sessions");
}

/* @plain encrypted to the backup's public key, as `session_data`. */
static JsonObject *
encrypt_to_backup(
	E2eeDevice  *device,
	const gchar *plain
){
	g_autoptr(GBytes) bytes = NULL;
	g_autofree gchar *ciphertext = NULL;
	g_autofree gchar *mac = NULL;
	g_autofree gchar *ephemeral = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *data;

	bytes = g_bytes_new(plain, strlen(plain));
	g_assert_true(matrix_crypto_provider_pk_encrypt(device->machine->provider, device->machine->backup_public_key,
	                                                bytes, &ciphertext, &mac, &ephemeral, &error));
	g_assert_no_error(error);
	data = json_object_new();
	json_object_set_string_member(data, "ciphertext", ciphertext);
	json_object_set_string_member(data, "mac", mac);
	json_object_set_string_member(data, "ephemeral", ephemeral);
	return data;
}

/* A backup entry around @session_data. */
static JsonObject *
backup_entry(
	JsonObject *session_data
){
	JsonObject *entry;

	entry = json_object_new();
	json_object_set_int_member(entry, "first_message_index", 0);
	json_object_set_int_member(entry, "forwarded_count", 0);
	json_object_set_boolean_member(entry, "is_verified", FALSE);
	json_object_set_object_member(entry, "session_data", session_data);
	return entry;
}

/* A fresh Megolm session exported for the backup; returns its session
 * id and sets @plain to the session_data plaintext (algorithm as given). */
static gchar *
fake_session(
	E2eeDevice   *device,
	const gchar  *algorithm,
	gchar       **plain
){
	g_autoptr(MatrixMegolmSession) outbound = NULL;
	g_autoptr(MatrixMegolmInboundSession) inbound = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) object = NULL;
	gchar *session_key;
	gchar *exported;
	JsonObject *claimed;

	outbound = matrix_crypto_provider_create_megolm_session(device->machine->provider, &error);
	g_assert_no_error(error);
	session_key = matrix_megolm_session_get_session_key(outbound, &error);
	g_assert_no_error(error);
	inbound = matrix_crypto_provider_create_megolm_inbound_session(device->machine->provider, session_key, &error);
	g_assert_no_error(error);
	matrix_secure_free_string(session_key);
	exported = matrix_megolm_inbound_session_export_at(inbound, 0, &error);
	g_assert_no_error(error);
	object = json_object_new();
	json_object_set_string_member(object, "algorithm", algorithm);
	json_object_set_string_member(object, "sender_key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	claimed = json_object_new();
	json_object_set_string_member(claimed, "ed25519", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
	json_object_set_object_member(object, "sender_claimed_keys", claimed);
	json_object_set_array_member(object, "forwarding_curve25519_key_chain", json_array_new());
	json_object_set_string_member(object, "session_key", exported);
	matrix_secure_free_string(exported);
	*plain = matrix_json_object_to_string(object);
	return matrix_megolm_session_get_session_id(outbound);
}

/* Adds @n good sessions in @room_id; returns their ids (in order). */
static GPtrArray *
add_good_sessions(
	MockE2ee    *server,
	E2eeDevice  *device,
	const gchar *room_id,
	guint        n
){
	GPtrArray *ids;
	guint i;

	ids = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i < n; i++)
	{
		g_autofree gchar *plain = NULL;
		gchar *id;

		id = fake_session(device, MATRIX_MEGOLM_ALGORITHM, &plain);
		json_object_set_object_member(backup_sessions(server, room_id), id,
		                              backup_entry(encrypt_to_backup(device, plain)));
		g_ptr_array_add(ids, id);
	}
	return ids;
}

/* ── Tests ───────────────────────────────────────────────────────────── */

static void
test_restore_progress(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GPtrArray) ids = NULL;
	g_autoptr(MatrixBackupRestoreProgress) final = NULL;
	g_autoptr(GError) error = NULL;
	MatrixBackupRestoreProgress *p;
	Recorder rec;
	guint last_handled;
	guint i;

	server = mock_e2ee_new();
	alice = setup(server);
	ids = add_good_sessions(server, alice, E2EE_ROOM, 150);
	recorder_init(&rec);

	final = run_restore(alice, &rec, &error);
	g_assert_no_error(error);
	g_assert_nonnull(final);
	g_assert_cmpint(matrix_backup_restore_progress_get_stage(final), ==, MATRIX_BACKUP_RESTORE_STAGE_DONE);
	g_assert_cmpuint(matrix_backup_restore_progress_get_total(final), ==, 150);
	g_assert_cmpuint(matrix_backup_restore_progress_get_imported(final), ==, 150);
	g_assert_cmpuint(matrix_backup_restore_progress_get_failed(final), ==, 0);
	g_assert_cmpfloat(matrix_backup_restore_progress_get_fraction(final), ==, 1.0);

	/* DOWNLOADING, IMPORTING 0/150, three batches (64, 64, 22), DONE */
	g_assert_cmpuint(rec.reports->len, ==, 6);
	p = g_ptr_array_index(rec.reports, 0);
	g_assert_cmpint(matrix_backup_restore_progress_get_stage(p), ==, MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING);
	g_assert_cmpuint(matrix_backup_restore_progress_get_total(p), ==, 0);
	g_assert_cmpfloat(matrix_backup_restore_progress_get_fraction(p), ==, 0.0);
	p = g_ptr_array_index(rec.reports, 1);
	g_assert_cmpint(matrix_backup_restore_progress_get_stage(p), ==, MATRIX_BACKUP_RESTORE_STAGE_IMPORTING);
	g_assert_cmpuint(matrix_backup_restore_progress_get_total(p), ==, 150);
	g_assert_cmpuint(matrix_backup_restore_progress_get_imported(p), ==, 0);
	g_assert_cmpuint(matrix_backup_restore_progress_get_failed(p), ==, 0);
	last_handled = 0;
	for (i = 2; i < 5; i++)
	{
		guint handled;

		p = g_ptr_array_index(rec.reports, i);
		g_assert_cmpint(matrix_backup_restore_progress_get_stage(p), ==, MATRIX_BACKUP_RESTORE_STAGE_IMPORTING);
		handled = matrix_backup_restore_progress_get_imported(p) + matrix_backup_restore_progress_get_failed(p);
		g_assert_cmpuint(handled, >, last_handled);
		g_assert_cmpuint(handled, <=, 150);
		last_handled = handled;
	}
	g_assert_cmpuint(matrix_backup_restore_progress_get_imported(g_ptr_array_index(rec.reports, 2)), ==, 64);
	g_assert_cmpuint(matrix_backup_restore_progress_get_imported(g_ptr_array_index(rec.reports, 4)), ==, 150);
	g_assert_cmpint(matrix_backup_restore_progress_get_stage(g_ptr_array_index(rec.reports, 5)), ==,
	                MATRIX_BACKUP_RESTORE_STAGE_DONE);
	g_assert_cmpuint(rec.destroyed, ==, 1);

	/* every listed session is known now, marked as from the backup */
	for (i = 0; i < ids->len; i++)
		g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(alice->machine, E2EE_ROOM,
		                                                                g_ptr_array_index(ids, i)));
	recorder_clear(&rec);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

static void
test_restore_cancel(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GPtrArray) ids = NULL;
	g_autoptr(MatrixBackupRestoreProgress) final = NULL;
	g_autoptr(GError) error = NULL;
	MatrixBackupRestoreProgress *last;
	Recorder rec;
	guint known;
	guint i;

	server = mock_e2ee_new();
	alice = setup(server);
	ids = add_good_sessions(server, alice, E2EE_ROOM, 200);

	/* 1. Cancelled from the first batch report: 64 in, the rest not. */
	recorder_init(&rec);
	rec.cancel_at = 1;
	final = run_restore(alice, &rec, &error);
	g_assert_null(final);
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	g_clear_error(&error);
	last = g_ptr_array_index(rec.reports, rec.reports->len - 1);
	g_assert_cmpint(matrix_backup_restore_progress_get_stage(last), ==, MATRIX_BACKUP_RESTORE_STAGE_IMPORTING);
	g_assert_cmpuint(matrix_backup_restore_progress_get_imported(last), ==, 64);
	for (i = 0; i < rec.reports->len; i++)
		g_assert_cmpint(matrix_backup_restore_progress_get_stage(g_ptr_array_index(rec.reports, i)), !=,
		                MATRIX_BACKUP_RESTORE_STAGE_DONE);
	g_assert_cmpuint(rec.destroyed, ==, 1);
	known = 0;
	for (i = 0; i < ids->len; i++)
		if (matrix_crypto_machine_lookup_inbound_internal(alice->machine, E2EE_ROOM, g_ptr_array_index(ids, i)))
			known++;
	g_assert_cmpuint(known, ==, 64);
	recorder_clear(&rec);

	/* 2. A cancellable that already fired: nothing reported, nothing in. */
	recorder_init(&rec);
	g_cancellable_cancel(rec.cancellable);
	final = run_restore(alice, &rec, &error);
	g_assert_null(final);
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
	g_clear_error(&error);
	g_assert_cmpuint(rec.reports->len, ==, 0);
	g_assert_cmpuint(rec.destroyed, ==, 1);
	recorder_clear(&rec);

	/* 3. The legacy API on the same backup still restores the rest. */
	{
		g_autoptr(GAsyncResult) result = NULL;

		matrix_crypto_machine_restore_key_backup_async(alice->machine, NULL, NULL, mock_store_result, &result);
		mock_await(&result);
		(void)matrix_crypto_machine_restore_key_backup_finish(alice->machine, result, &error);
		g_assert_no_error(error);
	}
	for (i = 0; i < ids->len; i++)
		g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(alice->machine, E2EE_ROOM,
		                                                                g_ptr_array_index(ids, i)));
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

static void
test_restore_malformed(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GPtrArray) ids = NULL;
	g_autoptr(MatrixBackupRestoreProgress) final = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *sessions;
	JsonObject *rooms;
	JsonObject *data;
	Recorder rec;
	guint warnings;

	server = mock_e2ee_new();
	alice = setup(server);
	ids = add_good_sessions(server, alice, E2EE_ROOM, 3);
	sessions = backup_sessions(server, E2EE_ROOM);

	/* an entry that is not an object; one without session_data */
	json_object_set_int_member(sessions, "number", 42);
	json_object_set_object_member(sessions, "no-data", json_object_new());
	/* garbage ciphertext and MAC */
	data = json_object_new();
	json_object_set_string_member(data, "ciphertext", "!!!not base64!!!");
	json_object_set_string_member(data, "mac", "AAAA");
	json_object_set_string_member(data, "ephemeral", "AAAA");
	json_object_set_object_member(sessions, "garbage", backup_entry(data));
	/* a plaintext that is not JSON */
	json_object_set_object_member(sessions, "not-json", backup_entry(encrypt_to_backup(alice, "\x01\x02 {[")));
	/* a valid export of another algorithm */
	{
		g_autofree gchar *plain = NULL;
		g_autofree gchar *id = fake_session(alice, "m.olm.v1.curve25519-aes-sha2", &plain);

		json_object_set_object_member(sessions, id, backup_entry(encrypt_to_backup(alice, plain)));
	}
	/* a valid export listed under another session id (security warning) */
	{
		g_autofree gchar *plain = NULL;
		g_autofree gchar *id = fake_session(alice, MATRIX_MEGOLM_ALGORITHM, &plain);

		json_object_set_object_member(sessions, "someone-elses-id", backup_entry(encrypt_to_backup(alice, plain)));
	}
	/* a valid export in a room with an invalid id */
	{
		g_autofree gchar *plain = NULL;
		g_autofree gchar *id = fake_session(alice, MATRIX_MEGOLM_ALGORITHM, &plain);

		json_object_set_object_member(backup_sessions(server, "not-a-room-id"), id,
		                              backup_entry(encrypt_to_backup(alice, plain)));
	}
	/* rooms whose value is not an object, or whose sessions is not one */
	rooms = json_object_get_object_member(server->backup_keys, "rooms");
	json_object_set_string_member(rooms, "!string:example.org", "nope");
	{
		JsonObject *room;

		room = json_object_new();
		json_object_set_array_member(room, "sessions", json_array_new());
		json_object_set_object_member(rooms, "!array:example.org", room);
	}

	/* 1. The page: 3 imported, 9 failed, success. */
	recorder_init(&rec);
	warnings = alice->warnings;
	final = run_restore(alice, &rec, &error);
	g_assert_no_error(error);
	g_assert_nonnull(final);
	g_assert_cmpuint(matrix_backup_restore_progress_get_total(final), ==, 12);
	g_assert_cmpuint(matrix_backup_restore_progress_get_imported(final), ==, 3);
	g_assert_cmpuint(matrix_backup_restore_progress_get_failed(final), ==, 9);
	g_assert_cmpuint(alice->warnings, >, warnings);
	g_assert_null(matrix_crypto_machine_lookup_inbound_internal(alice->machine, E2EE_ROOM, "someone-elses-id"));
	recorder_clear(&rec);
	g_clear_pointer(&final, matrix_backup_restore_progress_free);

	/* 2. `rooms` that is not an object: a protocol error, nothing imported. */
	json_object_set_string_member(server->backup_keys, "rooms", "not an object");
	recorder_init(&rec);
	final = run_restore(alice, &rec, &error);
	g_assert_null(final);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);
	g_assert_cmpuint(rec.reports->len, ==, 1);
	g_assert_cmpint(matrix_backup_restore_progress_get_stage(g_ptr_array_index(rec.reports, 0)), ==,
	                MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING);
	g_assert_cmpuint(rec.destroyed, ==, 1);
	recorder_clear(&rec);

	/* 3. No `rooms` at all: an empty backup, done at once. */
	json_object_remove_member(server->backup_keys, "rooms");
	recorder_init(&rec);
	final = run_restore(alice, &rec, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(matrix_backup_restore_progress_get_total(final), ==, 0);
	g_assert_cmpuint(matrix_backup_restore_progress_get_imported(final), ==, 0);
	g_assert_cmpfloat(matrix_backup_restore_progress_get_fraction(final), ==, 1.0);
	recorder_clear(&rec);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

static void
test_restore_oversized(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GPtrArray) ids = NULL;
	g_autoptr(MatrixBackupRestoreProgress) final = NULL;
	g_autoptr(GError) error = NULL;
	MatrixHttp *http;
	guint64 cap;
	Recorder rec;
	guint i;

	server = mock_e2ee_new();
	alice = setup(server);
	ids = add_good_sessions(server, alice, E2EE_ROOM, 40);

	/* 1. More entries than allowed: refused before anything is imported. */
	alice->machine->restore_max_sessions = 39;
	recorder_init(&rec);
	final = run_restore(alice, &rec, &error);
	g_assert_null(final);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);
	for (i = 0; i < rec.reports->len; i++)
		g_assert_cmpint(matrix_backup_restore_progress_get_stage(g_ptr_array_index(rec.reports, i)), ==,
		                MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING);
	for (i = 0; i < ids->len; i++)
		g_assert_null(matrix_crypto_machine_lookup_inbound_internal(alice->machine, E2EE_ROOM,
		                                                             g_ptr_array_index(ids, i)));
	recorder_clear(&rec);
	alice->machine->restore_max_sessions = 0;

	/* 2. A reply over the HTTP response cap: refused by the transport. */
	http = matrix_client_get_http(alice->client);
	cap = matrix_http_get_max_response_size(http);
	matrix_http_set_max_response_size(http, 4096);
	recorder_init(&rec);
	final = run_restore(alice, &rec, &error);
	g_assert_null(final);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);
	recorder_clear(&rec);
	matrix_http_set_max_response_size(http, cap);
	for (i = 0; i < ids->len; i++)
		g_assert_null(matrix_crypto_machine_lookup_inbound_internal(alice->machine, E2EE_ROOM,
		                                                             g_ptr_array_index(ids, i)));

	/* 3. Within both limits it goes through. */
	recorder_init(&rec);
	final = run_restore(alice, &rec, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(matrix_backup_restore_progress_get_imported(final), ==, 40);
	recorder_clear(&rec);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* ── Per-session lookup ──────────────────────────────────────────────── */

/* counts MatrixCryptoMachine::backup-lookup-changed and ::backup-key-received */
static void
on_lookup_changed(
	MatrixCryptoMachine *machine,
	const gchar         *room_id,
	const gchar         *session_id,
	gpointer             user_data
){
	(void)machine;
	(void)room_id;
	(void)session_id;
	(*(guint *)user_data)++;
}

static void
on_key_received(
	MatrixCryptoMachine *machine,
	gpointer             user_data
){
	(void)machine;
	(*(guint *)user_data)++;
}

/* the main loop until the lookup for @session_id is no longer PENDING */
static MatrixBackupLookup
await_lookup(
	E2eeDevice  *device,
	const gchar *session_id
){
	gint64 deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;

	while (matrix_crypto_machine_get_backup_lookup(device->machine, E2EE_ROOM, session_id) ==
	       MATRIX_BACKUP_LOOKUP_PENDING)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	return matrix_crypto_machine_get_backup_lookup(device->machine, E2EE_ROOM, session_id);
}

/* An encrypted event in E2EE_ROOM for @session_id (garbage ciphertext:
 * only the session lookup matters). */
static MatrixEncryptedEvent *
encrypted_event_for(
	const gchar *session_id
){
	g_autofree gchar *json = NULL;
	g_autoptr(JsonNode) node = NULL;
	MatrixEvent *event;

	json = g_strdup_printf("{\"type\":\"m.room.encrypted\",\"event_id\":\"$utd1\",\"sender\":\"%s\","
	                       "\"origin_server_ts\":1000,\"content\":{\"algorithm\":\"%s\",\"ciphertext\":\"AAAA\","
	                       "\"session_id\":\"%s\",\"sender_key\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\","
	                       "\"device_id\":\"OTHER\"}}",
	                       E2EE_USER_A, MATRIX_MEGOLM_ALGORITHM, session_id);
	node = matrix_json_parse_object(json, strlen(json), NULL);
	g_assert_nonnull(node);
	event = matrix_event_new_from_json(node, E2EE_ROOM, NULL);
	g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(event));
	return MATRIX_ENCRYPTED_EVENT(event);
}

/* An undecryptable message whose session is in the backup: decrypting it
 * asks the backup for that one session, imports it as a backed-up key,
 * and the lookup ends; asking again needs nothing from the server. */
static void
test_lookup_found(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GPtrArray) ids = NULL;
	g_autoptr(MatrixEncryptedEvent) event = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *session_id;
	guint changes = 0;

	server = mock_e2ee_new();
	alice = setup(server);
	ids = add_good_sessions(server, alice, E2EE_ROOM, 1);
	session_id = g_ptr_array_index(ids, 0);
	g_signal_connect(alice->machine, "backup-lookup-changed", G_CALLBACK(on_lookup_changed), &changes);

	event = encrypted_event_for(session_id);
	g_assert_false(matrix_crypto_machine_decrypt_room_event(alice->machine, event, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_assert_cmpint(matrix_crypto_machine_get_backup_lookup(alice->machine, E2EE_ROOM, session_id), ==,
	                MATRIX_BACKUP_LOOKUP_PENDING);
	g_assert_cmpint(await_lookup(alice, session_id), ==, MATRIX_BACKUP_LOOKUP_NONE);
	g_assert_cmpuint(server->backup_session_gets, ==, 1);
	g_assert_cmpuint(changes, ==, 2);
	g_assert_nonnull(matrix_crypto_machine_lookup_inbound_internal(alice->machine, E2EE_ROOM, session_id));
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* A session the backup does not hold: asked once, remembered, not asked
 * again by later decryptions; a retry asks again. */
static void
test_lookup_not_found(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(MatrixEncryptedEvent) event = NULL;
	const gchar *session_id = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
	guint i;

	server = mock_e2ee_new();
	alice = setup(server);
	event = encrypted_event_for(session_id);
	for (i = 0; i < 3; i++)
	{
		g_autoptr(GError) error = NULL;

		g_assert_false(matrix_crypto_machine_decrypt_room_event(alice->machine, event, &error));
		await_lookup(alice, session_id);
	}
	g_assert_cmpint(matrix_crypto_machine_get_backup_lookup(alice->machine, E2EE_ROOM, session_id), ==,
	                MATRIX_BACKUP_LOOKUP_NOT_FOUND);
	g_assert_cmpuint(server->backup_session_gets, ==, 1);
	g_assert_true(matrix_crypto_machine_retry_backup_lookup(alice->machine, E2EE_ROOM, session_id));
	g_assert_cmpint(await_lookup(alice, session_id), ==, MATRIX_BACKUP_LOOKUP_NOT_FOUND);
	g_assert_cmpuint(server->backup_session_gets, ==, 2);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* Without the backup key nothing is asked; at most
 * MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT lookups run at once. */
static void
test_lookup_bounds(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GBytes) key = NULL;
	guint pending = 0;
	guint i;

	server = mock_e2ee_new();
	alice = setup(server);
	g_assert_true(matrix_crypto_machine_has_backup_key(alice->machine));

	/* no key: nothing */
	key = g_bytes_ref(alice->machine->backup_key);
	g_clear_pointer(&alice->machine->backup_key, g_bytes_unref);
	g_assert_false(matrix_crypto_machine_has_backup_key(alice->machine));
	g_assert_false(matrix_crypto_machine_retry_backup_lookup(alice->machine, E2EE_ROOM, "AAAA"));
	g_assert_cmpuint(server->backup_session_gets, ==, 0);
	alice->machine->backup_key = g_steal_pointer(&key);

	/* in flight: bounded */
	for (i = 0; i < MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT + 4; i++)
	{
		g_autofree gchar *id = g_strdup_printf("S%042u", i);

		if (matrix_crypto_machine_retry_backup_lookup(alice->machine, E2EE_ROOM, id))
			pending++;
	}
	g_assert_cmpuint(pending, ==, MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT);
	g_assert_cmpuint(alice->machine->backup_lookups_in_flight, ==, MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT);
	while (alice->machine->backup_lookups_in_flight > 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(server->backup_session_gets, ==, MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* backup-key-received: once for a key this device did not hold, not for
 * the same key again; it also forgets NOT_FOUND lookups. */
static void
test_backup_key_received(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *session_id = "YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY";
	guint received = 0;

	server = mock_e2ee_new();
	alice = setup(server);
	g_signal_connect(alice->machine, "backup-key-received", G_CALLBACK(on_key_received), &received);
	g_assert_true(matrix_crypto_machine_retry_backup_lookup(alice->machine, E2EE_ROOM, session_id));
	g_assert_cmpint(await_lookup(alice, session_id), ==, MATRIX_BACKUP_LOOKUP_NOT_FOUND);

	key = g_bytes_ref(alice->machine->backup_key);
	g_assert_true(matrix_crypto_machine_import_backup_key_internal(alice->machine, key, &error));
	g_assert_no_error(error);
	g_assert_cmpuint(received, ==, 0);
	g_assert_cmpint(matrix_crypto_machine_get_backup_lookup(alice->machine, E2EE_ROOM, session_id), ==,
	                MATRIX_BACKUP_LOOKUP_NOT_FOUND);

	g_clear_pointer(&alice->machine->backup_key, g_bytes_unref);
	g_assert_true(matrix_crypto_machine_import_backup_key_internal(alice->machine, key, &error));
	g_assert_no_error(error);
	g_assert_cmpuint(received, ==, 1);
	g_assert_cmpint(matrix_crypto_machine_get_backup_lookup(alice->machine, E2EE_ROOM, session_id), ==,
	                MATRIX_BACKUP_LOOKUP_NONE);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

/* A backup key shared before this device checked the server's backup (a
 * new session, verified by another): held, the backup checked, then
 * imported, and backup-key-received emitted. */
static void
test_backup_key_before_check(void)
{
	MockE2ee *server;
	E2eeDevice *alice;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	gint64 deadline;
	guint received = 0;

	server = mock_e2ee_new();
	alice = setup(server);
	g_signal_connect(alice->machine, "backup-key-received", G_CALLBACK(on_key_received), &received);
	key = g_bytes_ref(alice->machine->backup_key);
	g_clear_pointer(&alice->machine->backup_key, g_bytes_unref);
	g_clear_pointer(&alice->machine->backup_public_key, g_free);
	g_clear_pointer(&alice->machine->backup_version, g_free);
	alice->machine->backup_state = MATRIX_KEY_BACKUP_STATE_UNKNOWN;

	g_assert_true(matrix_crypto_machine_import_backup_key_internal(alice->machine, key, &error));
	g_assert_no_error(error);
	g_assert_false(matrix_crypto_machine_has_backup_key(alice->machine));
	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (!matrix_crypto_machine_has_backup_key(alice->machine))
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_assert_cmpuint(received, ==, 1);
	g_assert_cmpint(matrix_crypto_machine_get_key_backup_state(alice->machine), ==, MATRIX_KEY_BACKUP_STATE_ENABLED);
	e2ee_device_free(alice);
	mock_e2ee_free(server);
}

static void
test_progress_boxed(void)
{
	g_assert_true(G_TYPE_IS_BOXED(MATRIX_TYPE_BACKUP_RESTORE_PROGRESS));
	g_assert_true(G_TYPE_IS_ENUM(MATRIX_TYPE_BACKUP_RESTORE_STAGE));
	matrix_backup_restore_progress_free(NULL);
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/e2ee/backup/restore-progress-boxed", test_progress_boxed);
	g_test_add_func("/e2ee/backup/restore-progress", test_restore_progress);
	g_test_add_func("/e2ee/backup/restore-cancel", test_restore_cancel);
	g_test_add_func("/e2ee/backup/restore-malformed", test_restore_malformed);
	g_test_add_func("/e2ee/backup/restore-oversized", test_restore_oversized);
	g_test_add_func("/e2ee/backup/lookup-found", test_lookup_found);
	g_test_add_func("/e2ee/backup/lookup-not-found", test_lookup_not_found);
	g_test_add_func("/e2ee/backup/lookup-bounds", test_lookup_bounds);
	g_test_add_func("/e2ee/backup/key-received", test_backup_key_received);
	g_test_add_func("/e2ee/backup/key-before-check", test_backup_key_before_check);
	return g_test_run();
}
