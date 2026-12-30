/* test-sync.c - sync v2 against the mock homeserver: processing, persistence, back-off, restore
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "sync/matrix-sync-private.h"

#include <string.h>

#define FILTER_PATH "/_matrix/client/v3/user/@alice:example.org/filter"
#define SYNC_PATH   "/_matrix/client/v3/sync"

static gchar *
load_fixture(
	const gchar *name
){
	g_autofree gchar *path = NULL;
	g_autoptr(GError) error = NULL;
	gchar *contents;

	path = g_build_filename(MATRIX_TEST_FIXTURES, name, NULL);
	g_assert_true(g_file_get_contents(path, &contents, NULL, &error));
	g_assert_no_error(error);
	return contents;
}

/* ── A store that can be told to fail (simulates a crash mid-batch) ──── */

#define TEST_TYPE_FAILING_STORE (test_failing_store_get_type())
G_DECLARE_FINAL_TYPE(TestFailingStore, test_failing_store, TEST, FAILING_STORE, GObject)

struct _TestFailingStore
{
	GObject      parent_instance;
	MatrixStore *inner;
	gboolean     fail_state;
};

static void test_failing_store_iface_init(MatrixStoreInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(TestFailingStore, test_failing_store, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_STORE, test_failing_store_iface_init))

#define INNER(s) (MATRIX_STORE_GET_IFACE(TEST_FAILING_STORE(s)->inner))
#define IN(s) (TEST_FAILING_STORE(s)->inner)

static gchar *fs_get_value(MatrixStore *s, const gchar *k, GError **e) { return INNER(s)->get_value(IN(s), k, e); }
static gboolean fs_set_value(MatrixStore *s, const gchar *k, const gchar *v, GError **e) { return INNER(s)->set_value(IN(s), k, v, e); }
static gchar *fs_get_ad(MatrixStore *s, const gchar *r, const gchar *t, GError **e) { return INNER(s)->get_account_data(IN(s), r, t, e); }
static gboolean fs_set_ad(MatrixStore *s, const gchar *r, const gchar *t, const gchar *c, GError **e) { return INNER(s)->set_account_data(IN(s), r, t, c, e); }
static gchar *fs_get_state(MatrixStore *s, const gchar *r, const gchar *t, const gchar *k, GError **e) { return INNER(s)->get_state_event(IN(s), r, t, k, e); }
static gchar **fs_get_states(MatrixStore *s, const gchar *r, const gchar *t, GError **e) { return INNER(s)->get_state_events(IN(s), r, t, e); }
static gboolean fs_add_tl(MatrixStore *s, const gchar *r, const gchar *i, const gchar *ev, gboolean p, gint64 *pos, GError **e) { return INNER(s)->add_timeline_event(IN(s), r, i, ev, p, pos, e); }
static gchar **fs_get_tl(MatrixStore *s, const gchar *r, gint64 b, guint l, gint64 *o, GError **e) { return INNER(s)->get_timeline(IN(s), r, b, l, o, e); }
static gchar *fs_get_pt(MatrixStore *s, const gchar *r, GError **e) { return INNER(s)->get_pagination_token(IN(s), r, e); }
static gboolean fs_set_pt(MatrixStore *s, const gchar *r, const gchar *t, GError **e) { return INNER(s)->set_pagination_token(IN(s), r, t, e); }
static gchar *fs_get_pickle(MatrixStore *s, const gchar *k, const gchar *i, GError **e) { return INNER(s)->get_pickle(IN(s), k, i, e); }
static gboolean fs_set_pickle(MatrixStore *s, const gchar *k, const gchar *i, const gchar *p, GError **e) { return INNER(s)->set_pickle(IN(s), k, i, p, e); }
static gchar **fs_list_pickles(MatrixStore *s, const gchar *k, GError **e) { return INNER(s)->list_pickle_ids(IN(s), k, e); }

/* The failure point: writing room state in the middle of a batch. */
static gboolean
fs_set_state(
	MatrixStore *s,
	const gchar *r,
	const gchar *t,
	const gchar *k,
	const gchar *ev,
	GError     **e
){
	if (TEST_FAILING_STORE(s)->fail_state)
	{
		g_set_error_literal(e, MATRIX_ERROR, MATRIX_ERROR_STORE, "simulated disk failure");
		return FALSE;
	}
	return INNER(s)->set_state_event(IN(s), r, t, k, ev, e);
}

static void
test_failing_store_iface_init(
	MatrixStoreInterface *iface
){
	iface->get_value = fs_get_value;
	iface->set_value = fs_set_value;
	iface->get_account_data = fs_get_ad;
	iface->set_account_data = fs_set_ad;
	iface->get_state_event = fs_get_state;
	iface->set_state_event = fs_set_state;
	iface->get_state_events = fs_get_states;
	iface->add_timeline_event = fs_add_tl;
	iface->get_timeline = fs_get_tl;
	iface->get_pagination_token = fs_get_pt;
	iface->set_pagination_token = fs_set_pt;
	iface->get_pickle = fs_get_pickle;
	iface->set_pickle = fs_set_pickle;
	iface->list_pickle_ids = fs_list_pickles;
}

static void
test_failing_store_finalize(
	GObject *object
){
	g_clear_object(&TEST_FAILING_STORE(object)->inner);
	G_OBJECT_CLASS(test_failing_store_parent_class)->finalize(object);
}

static void
test_failing_store_class_init(
	TestFailingStoreClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = test_failing_store_finalize;
}

static void
test_failing_store_init(
	TestFailingStore *self
){
	self->inner = MATRIX_STORE(matrix_store_memory_new());
}

/* ── A secret store that fails, or does not answer ───────────────────── */

#define TEST_TYPE_BAD_SECRETS (test_bad_secrets_get_type())
G_DECLARE_FINAL_TYPE(TestBadSecrets, test_bad_secrets, TEST, BAD_SECRETS, GObject)

struct _TestBadSecrets
{
	GObject    parent_instance;
	GBytes    *value;       /* what a restart would read */
	guint      fail;        /* the next so many stores fail */
	gboolean   hold;        /* stores wait in @held */
	GPtrArray *held;        /* GTask* */
	guint      stores;
};

static void test_bad_secrets_iface_init(MatrixSecretStoreInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(TestBadSecrets, test_bad_secrets, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_SECRET_STORE, test_bad_secrets_iface_init))

static void
bs_store_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GBytes             *value,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	TestBadSecrets *self = TEST_BAD_SECRETS(store);
	GTask *task = g_task_new(store, cancellable, callback, user_data);

	(void)account;
	(void)name;
	self->stores++;
	if (self->hold)
	{
		g_ptr_array_add(self->held, task);
		return;
	}
	if (self->fail > 0)
	{
		self->fail--;
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_FAILED, "the keyring is gone");
	}
	else
	{
		g_clear_pointer(&self->value, g_bytes_unref);
		self->value = g_bytes_ref(value);
		g_task_return_boolean(task, TRUE);
	}
	g_object_unref(task);
}

static gboolean
bs_store_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	(void)store;
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
test_bad_secrets_iface_init(
	MatrixSecretStoreInterface *iface
){
	iface->store_async = bs_store_async;
	iface->store_finish = bs_store_finish;
}

static void
test_bad_secrets_finalize(
	GObject *object
){
	g_clear_pointer(&TEST_BAD_SECRETS(object)->value, g_bytes_unref);
	g_clear_pointer(&TEST_BAD_SECRETS(object)->held, g_ptr_array_unref);
	G_OBJECT_CLASS(test_bad_secrets_parent_class)->finalize(object);
}

static void
test_bad_secrets_class_init(
	TestBadSecretsClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = test_bad_secrets_finalize;
}

static void
test_bad_secrets_init(
	TestBadSecrets *self
){
	self->held = g_ptr_array_new_with_free_func(g_object_unref);
}

/* ── Fixture: a logged-in client on the mock ─────────────────────────── */

typedef struct
{
	MockHomeserver *mock;
	MatrixClient   *client;
	MatrixStore    *store;
	guint           synced;
	guint           stop_after;
	guint           to_device;
	gchar         **changed;
	gboolean        lists_first; /* the last to-device event came after them */
	gchar         **left;
	gint64          otk;
	gchar         **fallback;
	guint           rooms_added;
	guint           rooms_removed;
	guint           warnings;
	GArray         *states;
	guint           invalidated;
} SyncFixture;

static void
on_synced(
	MatrixSyncProvider *provider,
	gboolean            initial,
	gpointer            user_data
){
	SyncFixture *f;

	f = user_data;
	f->synced++;
	if (f->synced >= f->stop_after)
		matrix_sync_provider_stop(provider);
}

static void
on_to_device(
	MatrixSyncProvider *provider,
	JsonObject         *event,
	gpointer            user_data
){
	SyncFixture *f;

	f = user_data;
	g_assert_cmpstr(json_object_get_string_member(event, "sender"), ==, "@bob:example.org");
	/* the batch's news of devices came first: the event may be from one */
	f->lists_first = f->changed != NULL;
	f->to_device++;
}

static void
on_device_lists(
	MatrixSyncProvider *provider,
	gchar             **changed,
	gchar             **left,
	gpointer            user_data
){
	SyncFixture *f;

	f = user_data;
	g_strfreev(f->changed);
	g_strfreev(f->left);
	f->changed = g_strdupv(changed);
	f->left = g_strdupv(left);
}

static void
on_otk(
	MatrixSyncProvider *provider,
	JsonObject         *counts,
	gchar             **fallback,
	gpointer            user_data
){
	SyncFixture *f;

	f = user_data;
	g_assert_false(json_object_has_member(counts, "evil"));
	f->otk = json_object_get_int_member(counts, "signed_curve25519");
	g_strfreev(f->fallback);
	f->fallback = g_strdupv(fallback);
}

static void
on_room_added(
	MatrixClient *client,
	MatrixRoom   *room,
	gpointer      user_data
){
	SyncFixture *f;

	f = user_data;
	f->rooms_added++;
}

static void
on_room_removed(
	MatrixClient *client,
	MatrixRoom   *room,
	gpointer      user_data
){
	((SyncFixture *)user_data)->rooms_removed++;
}

static void
on_state_changed(
	MatrixClient   *client,
	MatrixSyncState state,
	gpointer        user_data
){
	g_array_append_val(((SyncFixture *)user_data)->states, state);
}

static void
on_invalidated(
	MatrixClient *client,
	gboolean      soft,
	gpointer      user_data
){
	((SyncFixture *)user_data)->invalidated++;
}

/* what the application is told about the logout */
static void
on_invalidated_flag(
	MatrixClient *client,
	gboolean      soft,
	gpointer      user_data
){
	(void)client;
	*(gint *)user_data = soft;
}

/* the client's secret store in the next fixture_setup(), or NULL */
static MatrixSecretStore *fixture_secrets;

static void
fixture_setup(
	SyncFixture *f,
	MatrixStore *store
){
	g_autoptr(MatrixHttp) http = NULL;
	g_autoptr(MatrixSession) session = NULL;
	MatrixSyncProvider *provider;

	memset(f, 0, sizeof(*f));
	f->mock = mock_homeserver_new();
	http = mock_http_new(f->mock);
	f->store = store != NULL ? g_object_ref(store) : MATRIX_STORE(matrix_store_memory_new());
	f->client = matrix_client_new(http, fixture_secrets, f->store);
	session = matrix_session_new(mock_homeserver_get_url(f->mock), "@alice:example.org", "DEV", "tok");
	g_assert_true(matrix_client_set_session(f->client, session, NULL));
	f->states = g_array_new(FALSE, FALSE, sizeof(MatrixSyncState));
	f->stop_after = 1;

	provider = matrix_client_get_sync_provider(f->client);
	matrix_sync_v2_set_backoff_ms(MATRIX_SYNC_V2(provider), 5);
	g_signal_connect(provider, "synced", G_CALLBACK(on_synced), f);
	g_signal_connect(provider, "to-device-event", G_CALLBACK(on_to_device), f);
	g_signal_connect(provider, "device-lists-changed", G_CALLBACK(on_device_lists), f);
	g_signal_connect(provider, "one-time-keys-count", G_CALLBACK(on_otk), f);
	g_signal_connect(f->client, "room-added", G_CALLBACK(on_room_added), f);
	g_signal_connect(f->client, "room-removed", G_CALLBACK(on_room_removed), f);
	g_signal_connect(f->client, "sync-state-changed", G_CALLBACK(on_state_changed), f);
	g_signal_connect(f->client, "session-invalidated", G_CALLBACK(on_invalidated), f);
	mock_homeserver_add_response(f->mock, "POST", FILTER_PATH, 200, "{\"filter_id\":\"f1\"}", NULL, NULL);
}

static void
fixture_teardown(
	SyncFixture *f
){
	g_clear_object(&f->client);
	g_clear_object(&f->store);
	mock_homeserver_free(f->mock);
	g_strfreev(f->changed);
	g_strfreev(f->left);
	g_strfreev(f->fallback);
	g_array_unref(f->states);
}

/* Spins until the provider stopped (or errored) or @cond holds. */
static void
run_until_stopped(
	SyncFixture *f
){
	gint64 deadline;

	deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
	while (matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_STOPPED &&
	       matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_ERROR)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
}

static guint
count_state(
	SyncFixture    *f,
	MatrixSyncState state
){
	guint i;
	guint n;

	n = 0;
	for (i = 0; i < f->states->len; i++)
		n += g_array_index(f->states, MatrixSyncState, i) == state;
	return n;
}

static guint
security_warnings;

static void
count_warning(
	MatrixRoom *room,
	GError     *error,
	gpointer    user_data
){
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	security_warnings++;
}

/* ── Tests ───────────────────────────────────────────────────────────── */

static void
assert_initial_state(
	SyncFixture *f
){
	g_autoptr(GError) error = NULL;
	g_auto(GStrv) direct = NULL;
	g_auto(GStrv) ignored = NULL;
	g_auto(GStrv) typing = NULL;
	g_auto(GStrv) pinned = NULL;
	g_autofree gchar *token = NULL;
	MatrixRoom *main_room;
	MatrixRoom *dm;
	MatrixRoom *invite;
	MatrixTimeline *timeline;
	MatrixEvent *msg1;
	MatrixReceipt **receipts;
	guint i;

	/* Rooms: hostile ids and the never-seen left room are skipped. */
	g_assert_cmpuint(g_list_model_get_n_items(matrix_client_get_rooms(f->client)), ==, 3);
	main_room = matrix_client_get_room(f->client, "!main:example.org");
	dm = matrix_client_get_room(f->client, "!dm:example.org");
	invite = matrix_client_get_room(f->client, "!invite:example.org");
	g_assert_nonnull(main_room);
	g_assert_nonnull(dm);
	g_assert_nonnull(invite);
	g_assert_null(matrix_client_get_room(f->client, "!never-seen:example.org"));

	/* State: the bidi override in the name is stripped. */
	g_assert_cmpstr(matrix_room_get_name(main_room), ==, "Carnivore HQ");
	g_assert_cmpstr(matrix_room_get_display_name(main_room), ==, "Carnivore HQ");
	g_assert_cmpstr(matrix_room_get_topic(main_room), ==, "steak");
	g_assert_cmpstr(matrix_room_get_room_version(main_room), ==, "11");
	g_assert_cmpint(matrix_room_get_join_rule(main_room), ==, MATRIX_JOIN_RULE_INVITE);
	g_assert_cmpint(matrix_room_get_membership(main_room), ==, MATRIX_MEMBERSHIP_JOIN);
	g_assert_false(matrix_room_is_encrypted(main_room));
	pinned = matrix_room_get_pinned_events(main_room);
	g_assert_cmpuint(g_strv_length(pinned), ==, 1);
	g_assert_cmpuint(g_list_model_get_n_items(matrix_room_get_members(main_room)), ==, 2);
	g_assert_cmpstr(matrix_room_member_get_avatar_url(matrix_room_get_member(main_room, "@bob:example.org")), ==,
	                "mxc://example.org/bob");
	g_assert_cmpint(matrix_room_member_get_power_level(matrix_room_get_member(main_room, "@alice:example.org")), ==, 100);
	g_assert_false(matrix_room_can_user(main_room, "@bob:example.org", MATRIX_ROOM_ACTION_SEND_STATE, "m.room.name"));
	g_assert_true(matrix_room_can_user(main_room, "@alice:example.org", MATRIX_ROOM_ACTION_SEND_STATE, "m.room.name"));

	/* Ephemeral and room account data. */
	typing = matrix_room_get_typing_user_ids(main_room);
	g_assert_cmpuint(g_strv_length(typing), ==, 1);
	g_assert_cmpstr(typing[0], ==, "@bob:example.org");
	receipts = matrix_room_get_receipts(main_room, "$msg2");
	for (i = 0; receipts[i] != NULL; i++)
		matrix_receipt_unref(receipts[i]);
	g_free(receipts);
	g_assert_cmpuint(i, ==, 2);
	g_assert_cmpstr(matrix_room_get_user_receipt(main_room, "@bob:example.org", MATRIX_RECEIPT_TYPE_READ), ==, "$msg2");
	g_assert_cmpstr(matrix_room_get_user_receipt(main_room, "@alice:example.org", MATRIX_RECEIPT_TYPE_READ_PRIVATE), ==,
	                "$msg2");
	g_assert_true(matrix_room_is_favourite(main_room));
	g_assert_cmpstr(matrix_room_get_fully_read(main_room), ==, "$msg2");
	g_assert_cmpuint(matrix_room_get_notification_count(main_room), ==, 3);
	g_assert_cmpuint(matrix_room_get_highlight_count(main_room), ==, 1);

	/* Timeline: relations aggregated and hidden, the malformed event
	 * dropped, the redacted one stripped. */
	timeline = matrix_room_get_timeline(main_room);
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 3);
	msg1 = matrix_timeline_lookup_event(timeline, "$msg1");
	g_assert_true(matrix_event_is_edited(msg1));
	g_assert_cmpstr(matrix_message_event_get_body(MATRIX_MESSAGE_EVENT(msg1)), ==, "hello there");
	g_assert_cmpuint(matrix_reaction_summary_get_count(matrix_event_get_reactions(msg1), "🥩"), ==, 2);
	g_assert_true(matrix_event_is_redacted(matrix_timeline_lookup_event(timeline, "$msg3")));
	g_assert_null(matrix_timeline_lookup_event(timeline, "$evil"));
	g_assert_true(matrix_timeline_can_paginate_backwards(timeline));

	/* The DM: encrypted, direct, named after the hero. */
	g_assert_true(matrix_room_is_encrypted(dm));
	g_assert_true(matrix_room_is_direct(dm));
	g_assert_false(matrix_room_is_direct(main_room));
	g_assert_cmpstr(matrix_room_get_display_name(dm), ==, "Bob");

	/* The invite: stripped state. */
	g_assert_cmpint(matrix_room_get_membership(invite), ==, MATRIX_MEMBERSHIP_INVITE);
	g_assert_cmpstr(matrix_room_get_display_name(invite), ==, "Secret Society");

	/* Global account data and presence. */
	direct = matrix_client_get_direct_rooms(f->client, "@bob:example.org");
	g_assert_cmpstr(direct[0], ==, "!dm:example.org");
	ignored = matrix_client_get_ignored_users(f->client);
	g_assert_cmpstr(ignored[0], ==, "@spam:evil.example");
	g_assert_nonnull(matrix_client_get_push_rules(f->client));
	g_assert_cmpstr(json_object_get_string_member(matrix_client_get_presence(f->client, "@bob:example.org"),
	                                              "presence"), ==, "online");

	/* E2EE signals. */
	g_assert_cmpuint(f->to_device, ==, 1);
	g_assert_cmpstr(f->changed[0], ==, "@bob:example.org");
	g_assert_true(f->lists_first);
	g_assert_null(f->changed[1]);
	g_assert_cmpstr(f->left[0], ==, "@carol:example.org");
	g_assert_cmpint(f->otk, ==, 42);
	g_assert_cmpstr(f->fallback[0], ==, "signed_curve25519");

	token = matrix_store_get_sync_token(f->store, &error);
	g_assert_no_error(error);
	g_assert_nonnull(token);
}

static void
test_sync_full(void)
{
	SyncFixture f;
	g_autofree gchar *initial = NULL;
	g_autofree gchar *incremental = NULL;
	g_autofree gchar *token = NULL;
	const MockRequest *request;
	MatrixRoom *main_room;
	MatrixRoom *dm;
	MatrixRoom *knock;

	fixture_setup(&f, NULL);
	initial = load_fixture("sync-initial.json");
	incremental = load_fixture("sync-incremental.json");
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, initial, NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, incremental, NULL, NULL);

	/* Initial sync. */
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	g_assert_cmpuint(f.synced, ==, 1);
	assert_initial_state(&f);
	g_assert_cmpuint(f.rooms_added, ==, 3);

	/* The filter: lazy-loaded members; the first sync does not wait. */
	request = mock_homeserver_last(f.mock, FILTER_PATH);
	g_assert_nonnull(strstr(request->body, "\"lazy_load_members\":true"));
	g_assert_nonnull(strstr(request->body, "\"unread_thread_notifications\":true"));
	request = mock_homeserver_last(f.mock, SYNC_PATH);
	g_assert_nonnull(strstr(request->query, "timeout=0"));
	g_assert_nonnull(strstr(request->query, "filter=f1"));
	g_assert_null(strstr(request->query, "since="));
	/* no presence chosen: the server's default, nothing sent */
	g_assert_null(strstr(request->query, "set_presence="));
	g_assert_cmpstr(request->authorization, ==, "Bearer tok");
	token = matrix_store_get_sync_token(f.store, NULL);
	g_assert_cmpstr(token, ==, "s1");

	/* Incremental: gap, encryption downgrade attempt, knock, leave. */
	security_warnings = 0;
	dm = matrix_client_get_room(f.client, "!dm:example.org");
	g_signal_connect(dm, "security-warning", G_CALLBACK(count_warning), NULL);
	f.synced = 0;
	/* a client that must not publish its presence */
	matrix_client_set_sync_presence(f.client, MATRIX_PRESENCE_OFFLINE);
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	g_assert_cmpuint(f.synced, ==, 1);
	request = mock_homeserver_last(f.mock, SYNC_PATH);
	g_assert_nonnull(strstr(request->query, "set_presence=offline"));
	g_assert_nonnull(strstr(request->query, "since=s1"));
	g_assert_nonnull(strstr(request->query, "timeout=0"));   /* the first after a start; then /sync/long-poll */
	g_assert_cmpuint(mock_homeserver_count(f.mock, FILTER_PATH), ==, 1);

	g_clear_pointer(&token, g_free);
	token = matrix_store_get_sync_token(f.store, NULL);
	g_assert_cmpstr(token, ==, "s2");

	main_room = matrix_client_get_room(f.client, "!main:example.org");
	g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(matrix_room_get_timeline(main_room))), ==, 1);
	g_assert_null(matrix_timeline_lookup_event(matrix_room_get_timeline(main_room), "$msg1"));
	g_assert_true(matrix_room_is_encrypted(dm));
	g_assert_cmpuint(security_warnings, ==, 1);
	/* The refused event is not the room's state. */
	g_assert_cmpstr(matrix_event_get_event_id(matrix_room_get_state_event(dm, "m.room.encryption", "")), ==, "$enc");
	knock = matrix_client_get_room(f.client, "!knock:example.org");
	g_assert_nonnull(knock);
	g_assert_cmpint(matrix_room_get_membership(knock), ==, MATRIX_MEMBERSHIP_KNOCK);
	g_assert_cmpstr(matrix_room_get_display_name(knock), ==, "Knock Knock");
	g_assert_null(matrix_client_get_room(f.client, "!invite:example.org"));
	g_assert_cmpuint(f.rooms_removed, ==, 1);

	/* Restore: a second client on the same store, before any network. */
	{
		g_autoptr(MatrixHttp) http = NULL;
		g_autoptr(MatrixClient) restored = NULL;
		g_autoptr(MatrixSession) session = NULL;
		g_autoptr(GError) error = NULL;
		MatrixRoom *room;
		MatrixTimeline *timeline;
		guint before;

		before = mock_homeserver_count(f.mock, NULL);
		http = mock_http_new(f.mock);
		restored = matrix_client_new(http, NULL, f.store);
		session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "tok");
		matrix_client_set_session(restored, session, NULL);
		g_assert_true(matrix_client_load_from_store(restored, &error));
		g_assert_no_error(error);
		g_assert_cmpuint(mock_homeserver_count(f.mock, NULL), ==, before);
		g_assert_cmpuint(g_list_model_get_n_items(matrix_client_get_rooms(restored)), ==, 3);

		room = matrix_client_get_room(restored, "!dm:example.org");
		g_assert_true(matrix_room_is_encrypted(room));
		g_assert_true(matrix_room_is_direct(room));
		g_assert_cmpstr(matrix_room_get_display_name(room), ==, "Bob");

		/* The timeline stops at the persisted gap marker. */
		room = matrix_client_get_room(restored, "!main:example.org");
		g_assert_cmpstr(matrix_room_get_name(room), ==, "Carnivore HQ");
		g_assert_true(matrix_room_is_favourite(room));
		timeline = matrix_room_get_timeline(room);
		g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(timeline)), ==, 1);
		g_assert_nonnull(matrix_timeline_lookup_event(timeline, "$msg9"));
		g_assert_true(matrix_timeline_can_paginate_backwards(timeline));

		room = matrix_client_get_room(restored, "!knock:example.org");
		g_assert_cmpint(matrix_room_get_membership(room), ==, MATRIX_MEMBERSHIP_KNOCK);
	}
	/* A filter id stored by an older release (no shape version) is not
	 * reused: the current filter is uploaded again. */
	{
		MatrixSyncProvider *fresh;

		g_assert_true(matrix_store_set_value(f.store, "matrix.filter_version", NULL, NULL));
		fresh = MATRIX_SYNC_PROVIDER(matrix_sync_v2_new(f.client));
		g_signal_connect(fresh, "synced", G_CALLBACK(on_synced), &f);
		f.synced = 0;
		matrix_sync_provider_start(fresh);
		while (matrix_sync_provider_get_state(fresh) != MATRIX_SYNC_STATE_STOPPED)
			g_main_context_iteration(NULL, TRUE);
		g_assert_cmpuint(mock_homeserver_count(f.mock, FILTER_PATH), ==, 2);
		g_object_unref(fresh);
	}

	fixture_teardown(&f);
}

/* The token of a batch whose processing failed is never committed. */
static void
test_sync_commit_after_processing(void)
{
	SyncFixture f;
	g_autoptr(TestFailingStore) store = NULL;
	g_autofree gchar *initial = NULL;
	g_autofree gchar *token = NULL;
	guint i;

	store = g_object_new(TEST_TYPE_FAILING_STORE, NULL);
	store->fail_state = TRUE;
	fixture_setup(&f, MATRIX_STORE(store));
	initial = load_fixture("sync-initial.json");
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, initial, NULL, NULL);

	/* Let it fail twice, then heal the store. */
	matrix_client_start_sync(f.client);
	while (count_state(&f, MATRIX_SYNC_STATE_BACKOFF) < 2)
		g_main_context_iteration(NULL, TRUE);
	token = matrix_store_get_sync_token(MATRIX_STORE(store), NULL);
	g_assert_null(token);
	g_assert_nonnull(matrix_sync_v2_get_last_error(MATRIX_SYNC_V2(matrix_client_get_sync_provider(f.client))));
	store->fail_state = FALSE;
	run_until_stopped(&f);

	/* Every retry restarted from scratch (no since), then committed. */
	for (i = 0; i < f.mock->requests->len; i++)
	{
		MockRequest *request;

		request = g_ptr_array_index(f.mock->requests, i);
		if (g_strcmp0(request->path, SYNC_PATH) == 0)
			g_assert_null(strstr(request->query, "since="));
	}
	g_assert_cmpuint(mock_homeserver_count(f.mock, SYNC_PATH), >=, 3);
	token = matrix_store_get_sync_token(MATRIX_STORE(store), NULL);
	g_assert_cmpstr(token, ==, "s1");
	fixture_teardown(&f);
}

static void
test_sync_backoff(void)
{
	SyncFixture f;

	fixture_setup(&f, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 500, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"boom\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 429,
	                             "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"retry_after_ms\":1}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 502, NULL, NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"ok1\"}", NULL, NULL);

	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	g_assert_cmpuint(f.synced, ==, 1);
	g_assert_cmpuint(count_state(&f, MATRIX_SYNC_STATE_BACKOFF), ==, 3);
	g_assert_cmpuint(mock_homeserver_count(f.mock, SYNC_PATH), ==, 4);

	/* A malformed success (no next_batch) also backs off. */
	f.synced = 0;
	g_array_set_size(f.states, 0);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"rooms\":{}}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"ok2\"}", NULL, NULL);
	matrix_client_start_sync(f.client);
	run_until_stopped(&f);
	g_assert_cmpuint(count_state(&f, MATRIX_SYNC_STATE_BACKOFF), ==, 1);
	fixture_teardown(&f);
}

/* Holds the first request (a dead path); answers the rest with @answer. */
typedef struct
{
	SoupServerMessage *held;
	guint              seen;
	const gchar       *answer;
} HoldFirst;

static void
hold_first(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	HoldFirst *hold = user_data;

	(void)mock;
	(void)request;
	if (hold->seen++ == 0)
	{
		soup_server_message_pause(msg);
		hold->held = g_object_ref(msg);
		return;
	}
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, hold->answer,
	                                 strlen(hold->answer));
}

/* Lets go of a held request after the test is done with it. */
static void
release_held(
	HoldFirst *hold
){
	if (hold->held == NULL)
		return;
	soup_server_message_set_status(hold->held, 500, NULL);
	soup_server_message_unpause(hold->held);
	g_clear_object(&hold->held);
}

static gboolean
keep_ticking(
	gpointer user_data
){
	(void)user_data;
	return G_SOURCE_CONTINUE;
}

/* Spins until the provider stopped or errored, failing after @seconds. */
static void
run_until_stopped_within(
	SyncFixture *f,
	gint64       seconds
){
	gint64 deadline;
	GSource *tick;

	/* A tick wakes the loop, so a request that never ends cannot block
	 * an iteration past the watchdog. */
	tick = g_timeout_source_new(100);
	g_source_set_callback(tick, keep_ticking, NULL, NULL);
	g_source_attach(tick, NULL);
	deadline = g_get_monotonic_time() + seconds * G_USEC_PER_SEC;
	while (matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_STOPPED &&
	       matrix_client_get_sync_state(f->client) != MATRIX_SYNC_STATE_ERROR)
	{
		g_main_context_iteration(NULL, TRUE);
		g_assert_cmpint(g_get_monotonic_time(), <, deadline);
	}
	g_source_destroy(tick);
	g_source_unref(tick);
}

/* sync v2, woken: a request on a dead connection is made anew at once. */
static void
test_sync_wake(void)
{
	SyncFixture f;
	HoldFirst hold = { NULL, 0, "{\"next_batch\":\"w1\"}" };

	fixture_setup(&f, NULL);
	mock_homeserver_add_handler(f.mock, "GET", SYNC_PATH, hold_first, &hold);
	matrix_client_start_sync(f.client);
	while (hold.seen == 0)
		g_main_context_iteration(NULL, TRUE);
	matrix_client_wake(f.client);
	run_until_stopped_within(&f, 5);
	g_assert_cmpuint(f.synced, ==, 1);
	g_assert_cmpuint(hold.seen, ==, 2);
	g_assert_cmpuint(count_state(&f, MATRIX_SYNC_STATE_BACKOFF), ==, 0);
	release_held(&hold);
	fixture_teardown(&f);
}

/* Fails four times, then never answers, fails once more, and answers. */
typedef struct
{
	SoupServerMessage *held;
	guint              seen;
} LongAway;

static void
long_away(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	LongAway *away = user_data;
	const gchar *answer = "{\"next_batch\":\"w1\"}";

	(void)mock;
	(void)request;
	away->seen++;
	if (away->seen == 5)
	{
		soup_server_message_pause(msg);
		away->held = g_object_ref(msg);
	}
	else if (away->seen < 7)
		soup_server_message_set_status(msg, 502, NULL);
	else
	{
		soup_server_message_set_status(msg, 200, NULL);
		soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, answer, strlen(answer));
	}
}

/* Woken with a request on its way after many failures: should the next one
 * fail too (the network is not quite back), it is made again after the
 * first wait of the schedule, 100 ms, and not after the fifth, 1.6 s. */
static void
test_sync_wake_starts_schedule_over(void)
{
	SyncFixture f;
	LongAway away = { NULL, 0 };
	gint64 woken;

	fixture_setup(&f, NULL);
	matrix_sync_v2_set_backoff_ms(MATRIX_SYNC_V2(matrix_client_get_sync_provider(f.client)), 100);
	mock_homeserver_add_handler(f.mock, "GET", SYNC_PATH, long_away, &away);
	matrix_client_start_sync(f.client);
	while (away.seen < 5)
		g_main_context_iteration(NULL, TRUE);
	matrix_client_wake(f.client);
	woken = g_get_monotonic_time();
	run_until_stopped_within(&f, 10);
	g_assert_cmpint(g_get_monotonic_time() - woken, <, G_USEC_PER_SEC);
	g_assert_cmpuint(f.synced, ==, 1);
	g_assert_cmpuint(away.seen, ==, 7);
	soup_server_message_set_status(away.held, 500, NULL);
	soup_server_message_unpause(away.held);
	g_clear_object(&away.held);
	fixture_teardown(&f);
}

/* Notes how long every request lets the server wait; answers at once. */
static void
note_timeout(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	GString *seen = user_data;
	const gchar *answer = "{\"next_batch\":\"n1\"}";
	const gchar *timeout = strstr(request->query, "timeout=");

	(void)mock;
	g_assert_nonnull(timeout);
	g_string_append_printf(seen, "%u ", (guint)g_ascii_strtoull(timeout + strlen("timeout="), NULL, 10));
	soup_server_message_set_status(msg, seen->len == strlen("0 ") + strlen("30000 ") + strlen("30000 ") ? 502 : 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, answer, strlen(answer));
}

/* An answer at once after the start and after a failure, news or none, and
 * a long-poll after every answer. */
static void
test_sync_long_poll(void)
{
	SyncFixture f;
	g_autoptr(GString) seen = g_string_new(NULL);

	fixture_setup(&f, NULL);
	f.stop_after = 4;
	matrix_sync_v2_set_backoff_ms(MATRIX_SYNC_V2(matrix_client_get_sync_provider(f.client)), 1);
	mock_homeserver_add_handler(f.mock, "GET", SYNC_PATH, note_timeout, seen);
	matrix_client_start_sync(f.client);
	run_until_stopped_within(&f, 10);
	g_assert_cmpstr(seen->str, ==, "0 30000 30000 0 30000 ");
	fixture_teardown(&f);
}

/*
 * VENTURE #814: the first /sync had no timeout at all, so a connection
 * that died during it waited for ever: no BACKOFF, no retry, no SYNCING.
 * It now has a generous limit (shortened here); a timed-out first sync
 * backs off and asks again.
 */
static void
test_sync_initial_timeout(void)
{
	SyncFixture f;
	HoldFirst hold = { NULL, 0, "{\"next_batch\":\"after-timeout\"}" };

	fixture_setup(&f, NULL);
	matrix_sync_v2_set_initial_timeout_internal(MATRIX_SYNC_V2(matrix_client_get_sync_provider(f.client)), 200);
	mock_homeserver_add_handler(f.mock, "GET", SYNC_PATH, hold_first, &hold);
	matrix_client_start_sync(f.client);
	run_until_stopped_within(&f, 10);
	g_assert_cmpuint(f.synced, ==, 1);
	g_assert_cmpuint(hold.seen, ==, 2);
	g_assert_cmpuint(count_state(&f, MATRIX_SYNC_STATE_BACKOFF), ==, 1);
	release_held(&hold);
	fixture_teardown(&f);
}

/*
 * VENTURE #831 item 6: to-device events past the 1000th of a batch were
 * skipped while the batch's token committed, and the server deletes what
 * an acknowledged batch carried -- so they were lost.  Every one is
 * handed on.
 */
static void
test_sync_to_device_all(void)
{
	SyncFixture f;
	GString *json;
	g_autofree gchar *token = NULL;
	guint i;

	fixture_setup(&f, NULL);
	json = g_string_new("{\"next_batch\":\"td\",\"to_device\":{\"events\":[");
	for (i = 0; i < 1500; i++)
		g_string_append_printf(json, "%s{\"type\":\"m.dummy\",\"sender\":\"@bob:example.org\",\"content\":{\"n\":%u}}",
		                       i > 0 ? "," : "", i);
	g_string_append(json, "]}}");
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, json->str, NULL, NULL);
	g_string_free(json, TRUE);
	matrix_client_start_sync(f.client);
	run_until_stopped_within(&f, 30);
	g_assert_cmpuint(f.synced, ==, 1);
	g_assert_cmpuint(f.to_device, ==, 1500);
	token = matrix_store_get_sync_token(f.store, NULL);
	g_assert_cmpstr(token, ==, "td");
	fixture_teardown(&f);
}

static void
test_sync_stop_cancels(void)
{
	SyncFixture f;

	fixture_setup(&f, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"x\"}", NULL, NULL);
	matrix_client_start_sync(f.client);
	/* running at once; INITIAL vs SYNCING is known only once the store's
	 * thread has read the stored token, so stop before it has */
	g_assert_cmpint(matrix_client_get_sync_state(f.client), !=, MATRIX_SYNC_STATE_STOPPED);
	matrix_client_stop_sync(f.client);
	g_assert_cmpint(matrix_client_get_sync_state(f.client), ==, MATRIX_SYNC_STATE_STOPPED);
	/* Let anything in flight finish: nothing may be committed. */
	{
		gint64 until;

		until = g_get_monotonic_time() + G_USEC_PER_SEC / 5;
		while (g_get_monotonic_time() < until)
			g_main_context_iteration(NULL, FALSE);
	}
	g_assert_cmpuint(f.synced, ==, 0);
	g_assert_null(matrix_store_get_sync_token(f.store, NULL));
	fixture_teardown(&f);
}

/* Soft logout with a refresh token: refresh, then resume syncing. */
static void
test_sync_soft_logout_refresh(void)
{
	SyncFixture f;
	g_autoptr(MatrixSession) session = NULL;
	const MockRequest *request;

	fixture_setup(&f, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
	matrix_session_set_refresh_token(session, "r1");
	matrix_client_set_session(f.client, session, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\",\"soft_logout\":true}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"after\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/refresh", 200,
	                             "{\"access_token\":\"fresh\",\"refresh_token\":\"r2\",\"expires_in_ms\":60000}", NULL, NULL);

	matrix_client_start_sync(f.client);
	while (f.synced == 0)
		g_main_context_iteration(NULL, TRUE);
	run_until_stopped(&f);
	g_assert_cmpuint(f.invalidated, ==, 0);
	g_assert_cmpstr(matrix_session_get_access_token(matrix_client_get_session(f.client)), ==, "fresh");
	request = mock_homeserver_last(f.mock, SYNC_PATH);
	g_assert_cmpstr(request->authorization, ==, "Bearer fresh");
	fixture_teardown(&f);
}

#define WHOAMI_PATH "/_matrix/client/v3/account/whoami"

/*
 * An ordinary request that hits an expired access token does not fail:
 * it waits for the refresh and goes out again with the new token (once).
 * When the refresh fails it fails with the M_UNKNOWN_TOKEN it got, and
 * the application is told.  It used to fail at once (the app showed
 * "Access token has expired" and the user pressed Retry).
 */
static void
test_request_waits_for_refresh(void)
{
	SyncFixture f;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonNode) root = NULL;
	MatrixHttp *http;

	/* 1. refreshed: the request succeeds with the new token */
	fixture_setup(&f, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
	matrix_session_set_refresh_token(session, "r1");
	matrix_client_set_session(f.client, session, NULL);
	mock_homeserver_add_response(f.mock, "GET", WHOAMI_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Access token has expired\","
	                             "\"soft_logout\":true}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/refresh", 200,
	                             "{\"access_token\":\"fresh\",\"refresh_token\":\"r2\",\"expires_in_ms\":60000}",
	                             NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", WHOAMI_PATH, 200, "{\"user_id\":\"@alice:example.org\"}", NULL,
	                             NULL);
	http = matrix_client_get_http(f.client);
	matrix_http_request_async(http, "GET", WHOAMI_PATH, NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, mock_store_result,
	                          &result);
	mock_await(&result);
	root = matrix_http_request_finish(http, result, NULL, &error);
	g_assert_no_error(error);
	g_assert_nonnull(root);
	g_assert_cmpuint(mock_homeserver_count(f.mock, WHOAMI_PATH), ==, 2);
	g_assert_cmpstr(mock_homeserver_last(f.mock, WHOAMI_PATH)->authorization, ==, "Bearer fresh");
	g_assert_cmpuint(f.invalidated, ==, 0);
	fixture_teardown(&f);
	g_clear_pointer(&session, matrix_session_free);
	g_clear_object(&result);
	g_clear_pointer(&root, json_node_unref);

	/* 2. the refresh fails: the request fails with its own error */
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*session could not be renewed*");
	fixture_setup(&f, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
	matrix_session_set_refresh_token(session, "r1");
	matrix_client_set_session(f.client, session, NULL);
	mock_homeserver_add_response(f.mock, "GET", WHOAMI_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Access token has expired\","
	                             "\"soft_logout\":true}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/_matrix/client/v3/refresh", 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"refresh token gone\"}", NULL, NULL);
	http = matrix_client_get_http(f.client);
	matrix_http_request_async(http, "GET", WHOAMI_PATH, NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, mock_store_result,
	                          &result);
	mock_await(&result);
	root = matrix_http_request_finish(http, result, NULL, &error);
	g_assert_null(root);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNKNOWN_TOKEN);
	g_assert_nonnull(strstr(error->message, "Access token has expired"));
	g_assert_cmpuint(mock_homeserver_count(f.mock, WHOAMI_PATH), ==, 1);
	g_assert_cmpuint(f.invalidated, ==, 1);
	fixture_teardown(&f);
}

#define REFRESH_PATH "/_matrix/client/v3/refresh"

/*
 * A refresh the server could not answer (here a proxy's 502) refuses
 * nothing: the session stands, the application is not told to log in
 * again, a request that waited fails as if there were no connection, and
 * the refresh is tried again and sync resumes.
 */
static void
test_soft_logout_refresh_retried(void)
{
	SyncFixture f;
	g_autoptr(MatrixSession) session = NULL;
	g_autoptr(GAsyncResult) result = NULL;
	g_autoptr(GError) error = NULL;
	MatrixHttp *http;
	guint status = 1;

	fixture_setup(&f, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
	matrix_session_set_refresh_token(session, "r1");
	matrix_client_set_session(f.client, session, NULL);
	http = matrix_client_get_http(f.client);
	matrix_http_set_max_retries(http, 0);
	mock_homeserver_add_response(f.mock, "GET", WHOAMI_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\",\"soft_logout\":true}",
	                             NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"after\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", REFRESH_PATH, 502, "<html>bad gateway</html>", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", REFRESH_PATH, 200,
	                             "{\"access_token\":\"fresh\",\"refresh_token\":\"r2\",\"expires_in_ms\":60000}",
	                             NULL, NULL);
	matrix_http_request_async(http, "GET", WHOAMI_PATH, NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL, mock_store_result,
	                          &result);
	mock_await(&result);
	g_assert_null(matrix_http_request_finish(http, result, &status, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
	g_assert_cmpuint(status, ==, 0);
	g_assert_cmpuint(f.invalidated, ==, 0);
	g_assert_cmpuint(mock_homeserver_count(f.mock, REFRESH_PATH), ==, 1);

	/* sync asked for meanwhile starts with the new token */
	matrix_client_start_sync(f.client);
	while (f.synced == 0 && f.invalidated == 0)
		g_main_context_iteration(NULL, TRUE);
	run_until_stopped(&f);
	g_assert_cmpuint(f.invalidated, ==, 0);
	g_assert_cmpuint(mock_homeserver_count(f.mock, REFRESH_PATH), ==, 2);
	g_assert_cmpstr(mock_homeserver_last(f.mock, SYNC_PATH)->authorization, ==, "Bearer fresh");
	fixture_teardown(&f);
}

/* The same with sync running and nobody asking: it resumes by itself.
 * A client dropped while it waits for the next attempt goes. */
static void
test_soft_logout_refresh_retried_alone(void)
{
	SyncFixture f;
	g_autoptr(MatrixSession) session = NULL;
	gpointer weak;
	guint round;

	for (round = 0; round < 2; round++)
	{
		fixture_setup(&f, NULL);
		g_clear_pointer(&session, matrix_session_free);
		session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
		matrix_session_set_refresh_token(session, "r1");
		matrix_client_set_session(f.client, session, NULL);
		matrix_http_set_max_retries(matrix_client_get_http(f.client), 0);
		mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 401,
		                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\","
		                             "\"soft_logout\":true}", NULL, NULL);
		mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"after\"}", NULL, NULL);
		mock_homeserver_add_response(f.mock, "POST", REFRESH_PATH, 500,
		                             "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Internal server error\"}", NULL,
		                             NULL);
		mock_homeserver_add_response(f.mock, "POST", REFRESH_PATH, 200, "{\"access_token\":\"fresh\"}", NULL,
		                             NULL);
		matrix_client_start_sync(f.client);
		if (round == 0)
		{
			while (f.synced == 0 && f.invalidated == 0)
				g_main_context_iteration(NULL, TRUE);
			run_until_stopped(&f);
			g_assert_cmpuint(f.invalidated, ==, 0);
			g_assert_cmpstr(mock_homeserver_last(f.mock, SYNC_PATH)->authorization, ==, "Bearer fresh");
			fixture_teardown(&f);
			continue;
		}
		while (mock_homeserver_count(f.mock, REFRESH_PATH) == 0)
			g_main_context_iteration(NULL, TRUE);
		{
			gint64 until = g_get_monotonic_time() + G_USEC_PER_SEC / 5;

			while (g_get_monotonic_time() < until)
				g_main_context_iteration(NULL, FALSE);
		}
		weak = f.client;
		g_object_add_weak_pointer(G_OBJECT(f.client), &weak);
		g_clear_object(&f.client);
		while (weak != NULL)
			g_main_context_iteration(NULL, FALSE);
		fixture_teardown(&f);
	}
}

/* A refresh answered by something that is not the homeserver (a page with
 * a 200) refuses nothing either: only a 4xx does. */
static void
test_soft_logout_refresh_no_answer(void)
{
	SyncFixture f;
	g_autoptr(MatrixSession) session = NULL;

	fixture_setup(&f, NULL);
	session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
	matrix_session_set_refresh_token(session, "r1");
	matrix_client_set_session(f.client, session, NULL);
	matrix_http_set_max_retries(matrix_client_get_http(f.client), 0);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\",\"soft_logout\":true}",
	                             NULL, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"after\"}", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", REFRESH_PATH, 200, "<html>log in to the hotel</html>", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", REFRESH_PATH, 200, "{\"access_token\":\"fresh\"}", NULL, NULL);
	matrix_client_start_sync(f.client);
	while (f.synced == 0 && f.invalidated == 0)
		g_main_context_iteration(NULL, TRUE);
	run_until_stopped(&f);
	g_assert_cmpuint(f.invalidated, ==, 0);
	g_assert_cmpstr(mock_homeserver_last(f.mock, SYNC_PATH)->authorization, ==, "Bearer fresh");
	fixture_teardown(&f);
}

/* holds the request it is given (the test answers it later) */
static void
hold_refresh(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	(void)mock;
	(void)request;
	soup_server_message_pause(msg);
	*(SoupServerMessage **)user_data = g_object_ref(msg);
}

/* A client on @secrets whose token has expired; its refresh succeeds. */
static void
unsaved_setup(
	SyncFixture     *f,
	TestBadSecrets **secrets
){
	g_autoptr(MatrixSession) session = NULL;
	const gchar *url;

	*secrets = g_object_new(TEST_TYPE_BAD_SECRETS, NULL);
	fixture_secrets = MATRIX_SECRET_STORE(*secrets);
	fixture_setup(f, NULL);
	fixture_secrets = NULL;
	url = mock_homeserver_get_url(f->mock);
	session = matrix_session_new(url, "@alice:example.org", "DEV", "old");
	matrix_session_set_refresh_token(session, "r1");
	(*secrets)->value = matrix_session_to_json(session);
	matrix_client_set_session(f->client, session, NULL);
	mock_homeserver_add_response(f->mock, "GET", SYNC_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\",\"soft_logout\":true}",
	                             NULL, NULL);
	mock_homeserver_add_response(f->mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"after\"}", NULL, NULL);
	mock_homeserver_add_response(f->mock, "POST", REFRESH_PATH, 200,
	                             "{\"access_token\":\"fresh\",\"refresh_token\":\"r2\",\"expires_in_ms\":60000}",
	                             NULL, NULL);
}

/* Answers the store that waits.  Dropped from the list, too: a task holds
 * its store, which holds the list. */
static void
answer_held(
	TestBadSecrets *secrets
){
	g_task_return_boolean(g_ptr_array_index(secrets->held, 0), TRUE);
	g_ptr_array_set_size(secrets->held, 0);
}

/* The refresh token a restarted client would find. */
static void
assert_saved(
	TestBadSecrets *secrets,
	const gchar    *refresh_token
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixSession) session = matrix_session_new_from_json(secrets->value, &error);

	g_assert_no_error(error);
	g_assert_cmpstr(matrix_session_get_refresh_token(session), ==, refresh_token);
}

/* The renewed session is in the secret store before the server sees its
 * token: until then the server still takes the old refresh token. */
static void
test_refreshed_saved_before_use(void)
{
	SyncFixture f;
	g_autoptr(TestBadSecrets) secrets = NULL;
	gint64 until;

	unsaved_setup(&f, &secrets);
	secrets->hold = TRUE;
	matrix_client_start_sync(f.client);
	while (secrets->held->len == 0)
		g_main_context_iteration(NULL, TRUE);
	/* asked to sync meanwhile: with the new token, once it is saved */
	matrix_client_start_sync(f.client);
	until = g_get_monotonic_time() + G_USEC_PER_SEC / 5;
	while (g_get_monotonic_time() < until)
		g_main_context_iteration(NULL, FALSE);
	g_assert_cmpuint(mock_homeserver_count(f.mock, SYNC_PATH), ==, 1);
	g_assert_cmpstr(matrix_session_get_access_token(matrix_client_get_session(f.client)), ==, "old");

	answer_held(secrets);
	while (f.synced == 0)
		g_main_context_iteration(NULL, TRUE);
	run_until_stopped(&f);
	g_assert_cmpstr(mock_homeserver_last(f.mock, SYNC_PATH)->authorization, ==, "Bearer fresh");
	g_assert_cmpuint(secrets->stores, ==, 1);
	fixture_teardown(&f);
}

/* A save that fails is said, does not stop the client, and is tried again
 * until a restart finds the renewed session. */
static void
test_refreshed_save_retried(void)
{
	SyncFixture f;
	g_autoptr(TestBadSecrets) secrets = NULL;

	unsaved_setup(&f, &secrets);
	secrets->fail = 2;
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*Could not save the renewed session*the keyring is gone*");
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*Could not save the renewed session*the keyring is gone*");
	g_test_expect_message("Matrix", G_LOG_LEVEL_MESSAGE, "*renewed session*is saved*");
	matrix_client_start_sync(f.client);
	while (f.synced == 0)
		g_main_context_iteration(NULL, TRUE);
	matrix_client_stop_sync(f.client);
	assert_saved(secrets, "r1");
	while (secrets->stores < 3)
		g_main_context_iteration(NULL, TRUE);
	while (g_main_context_iteration(NULL, FALSE))
		;
	g_test_assert_expected_messages();
	assert_saved(secrets, "r2");
	g_assert_cmpuint(f.invalidated, ==, 0);
	fixture_teardown(&f);
}

/* A store that never answers does not hold the client up for ever, and a
 * session set while the renewed one waits ends the wait. */
static void
test_refreshed_save_unanswered(void)
{
	SyncFixture f;
	g_autoptr(TestBadSecrets) secrets = NULL;
	g_autoptr(TestBadSecrets) other = NULL;
	g_autoptr(MatrixSession) fresh = NULL;

	unsaved_setup(&f, &secrets);
	secrets->hold = TRUE;
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*secret store does not answer*");
	matrix_client_start_sync(f.client);
	while (f.synced == 0)
		g_main_context_iteration(NULL, TRUE);
	g_test_assert_expected_messages();
	matrix_client_stop_sync(f.client);
	g_assert_cmpstr(mock_homeserver_last(f.mock, SYNC_PATH)->authorization, ==, "Bearer fresh");
	answer_held(secrets);
	while (g_main_context_iteration(NULL, FALSE))
		;
	fixture_teardown(&f);

	unsaved_setup(&f, &other);
	other->hold = TRUE;
	matrix_client_start_sync(f.client);
	while (other->held->len == 0)
		g_main_context_iteration(NULL, TRUE);
	fresh = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV2", "new");
	g_assert_true(matrix_client_set_session(f.client, fresh, NULL));
	answer_held(other);
	while (g_main_context_iteration(NULL, FALSE))
		;
	g_assert_cmpstr(matrix_session_get_access_token(matrix_client_get_session(f.client)), ==, "new");
	matrix_client_start_sync(f.client);
	while (f.synced == 0)
		g_main_context_iteration(NULL, TRUE);
	matrix_client_stop_sync(f.client);
	g_assert_cmpstr(mock_homeserver_last(f.mock, SYNC_PATH)->authorization, ==, "Bearer new");
	fixture_teardown(&f);
}

/*
 * A new session set while the old one's refresh is under way stands: the
 * old one's answer, good or bad, neither replaces it nor ends it.
 */
static void
test_session_replaced_during_refresh(void)
{
	static const guint statuses[] = { 200, 401, 502 };
	guint i;

	for (i = 0; i < G_N_ELEMENTS(statuses); i++)
	{
		SyncFixture f;
		g_autoptr(MatrixSession) old = NULL;
		g_autoptr(MatrixSession) fresh = NULL;
		SoupServerMessage *held = NULL;
		const gchar *body = statuses[i] == 200 ? "{\"access_token\":\"stale\"}"
		                                       : "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"gone\"}";
		gint64 until;

		fixture_setup(&f, NULL);
		old = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
		matrix_session_set_refresh_token(old, "r1");
		matrix_client_set_session(f.client, old, NULL);
		mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 401,
		                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\","
		                             "\"soft_logout\":true}", NULL, NULL);
		mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"after\"}", NULL, NULL);
		mock_homeserver_add_handler(f.mock, "POST", REFRESH_PATH, hold_refresh, &held);
		matrix_client_start_sync(f.client);
		while (held == NULL)
			g_main_context_iteration(NULL, TRUE);

		fresh = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV2", "new");
		g_assert_true(matrix_client_set_session(f.client, fresh, NULL));
		soup_server_message_set_status(held, statuses[i], NULL);
		soup_server_message_set_response(held, "application/json", SOUP_MEMORY_COPY, body, strlen(body));
		soup_server_message_unpause(held);
		g_clear_object(&held);
		until = g_get_monotonic_time() + G_USEC_PER_SEC / 5;
		while (g_get_monotonic_time() < until)
			g_main_context_iteration(NULL, FALSE);
		g_assert_cmpuint(f.invalidated, ==, 0);
		g_assert_cmpstr(matrix_session_get_access_token(matrix_client_get_session(f.client)), ==, "new");
		matrix_client_start_sync(f.client);
		while (f.synced == 0)
			g_main_context_iteration(NULL, TRUE);
		run_until_stopped(&f);
		g_assert_cmpstr(mock_homeserver_last(f.mock, SYNC_PATH)->authorization, ==, "Bearer new");
		fixture_teardown(&f);
	}
}

/* An OAuth 2.0 session: the same when the issuer fails, while its
 * refusal of the refresh token ends the session. */
static void
oidc_session_fixture(SyncFixture *f, const gchar *issuer_suffix, const gchar *token_endpoint, const gchar *pinned);

static void
test_soft_logout_oidc_retried(void)
{
	SyncFixture f;

	oidc_session_fixture(&f, "", NULL, NULL);
	matrix_http_set_max_retries(matrix_client_get_http(f.client), 0);
	/* only the answers scripted here */
	g_queue_clear_full(&mock_find_route(f.mock, "POST", "/token")->responses, canned_response_free);
	mock_homeserver_add_response(f.mock, "POST", "/token", 503, "busy", NULL, NULL);
	mock_homeserver_add_response(f.mock, "POST", "/token", 400, "{\"error\":\"invalid_grant\"}", NULL, NULL);
	matrix_client_start_sync(f.client);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*session could not be renewed*");
	while (mock_homeserver_count(f.mock, "/token") < 2)
	{
		g_assert_cmpuint(f.invalidated, ==, 0);
		g_main_context_iteration(NULL, TRUE);
	}
	while (f.invalidated == 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(f.synced, ==, 0);
	fixture_teardown(&f);
}

/*
 * An OAuth 2.0 session that soft-logs-out refreshes at its issuer's token
 * endpoint (never /refresh), then sync resumes with the new token; a
 * homeserver that now names another issuer never gets the refresh token,
 * and the application is told.
 */
static void
oidc_session_fixture(
	SyncFixture *f,
	const gchar *issuer_suffix,
	const gchar *token_endpoint,
	const gchar *pinned
){
	g_autoptr(MatrixSession) session = NULL;
	g_autofree gchar *issuer = NULL;
	g_autofree gchar *metadata = NULL;
	g_autofree gchar *own_token = NULL;
	const gchar *base;

	fixture_setup(f, NULL);
	base = mock_homeserver_get_url(f->mock);
	issuer = g_strdup_printf("%s/", base);
	own_token = g_strdup_printf("%s/token", base);
	session = matrix_session_new(base, "@alice:example.org", "DEV", "old");
	matrix_session_set_refresh_token(session, "r1");
	matrix_session_set_oidc(session, issuer, "client123");
	/* NULL: a session saved before the token endpoint was pinned */
	matrix_session_set_oidc_token_endpoint(session, pinned);
	matrix_client_set_session(f->client, session, NULL);
	/* the server's metadata: its issuer, or another one; its token
	 * endpoint, or one elsewhere */
	metadata = g_strdup_printf("{\"issuer\":\"%s/%s\",\"authorization_endpoint\":\"%s/authorize\","
	                           "\"token_endpoint\":\"%s\",\"response_types_supported\":[\"code\"],"
	                           "\"code_challenge_methods_supported\":[\"S256\"]}",
	                           base, issuer_suffix, base, token_endpoint != NULL ? token_endpoint : own_token);
	mock_homeserver_add_response(f->mock, "GET", "/_matrix/client/v1/auth_metadata", 200, metadata, NULL, NULL);
	mock_homeserver_add_response(f->mock, "POST", "/token", 200,
	                             "{\"access_token\":\"fresh\",\"token_type\":\"Bearer\",\"refresh_token\":\"r2\","
	                             "\"expires_in\":300}", NULL, NULL);
	mock_homeserver_add_response(f->mock, "GET", SYNC_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\",\"soft_logout\":true}", NULL, NULL);
	mock_homeserver_add_response(f->mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"after\"}", NULL, NULL);
}

static void
test_sync_soft_logout_oidc(void)
{
	SyncFixture f;
	const MockRequest *request;

	oidc_session_fixture(&f, "", NULL, NULL);
	matrix_client_start_sync(f.client);
	while (f.synced == 0)
		g_main_context_iteration(NULL, TRUE);
	run_until_stopped(&f);
	g_assert_cmpuint(f.invalidated, ==, 0);
	g_assert_cmpuint(mock_homeserver_count(f.mock, "/token"), ==, 1);
	g_assert_cmpuint(mock_homeserver_count(f.mock, "/_matrix/client/v3/refresh"), ==, 0);
	g_assert_cmpstr(matrix_session_get_access_token(matrix_client_get_session(f.client)), ==, "fresh");
	g_assert_cmpstr(matrix_session_get_refresh_token(matrix_client_get_session(f.client)), ==, "r2");
	/* an older, unpinned session pins the endpoint it refreshed at */
	g_assert_nonnull(matrix_session_get_oidc_token_endpoint(matrix_client_get_session(f.client)));
	g_assert_true(g_str_has_suffix(matrix_session_get_oidc_token_endpoint(matrix_client_get_session(f.client)),
	                               "/token"));
	request = mock_homeserver_last(f.mock, SYNC_PATH);
	g_assert_cmpstr(request->authorization, ==, "Bearer fresh");
	fixture_teardown(&f);
}

/*
 * Same issuer, but the metadata moves token_endpoint: to another origin
 * (an unpinned session holds it to the issuer's origin), or anywhere
 * but the endpoint pinned at login.  The refresh token is never sent.
 */
static void
test_sync_soft_logout_oidc_token_endpoint_moved(void)
{
	SyncFixture f;
	g_autofree gchar *pinned = NULL;

	oidc_session_fixture(&f, "", "https://evil.example.org/token", NULL);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*session could not be renewed*");
	matrix_client_start_sync(f.client);
	while (f.invalidated == 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(f.invalidated, ==, 1);
	g_assert_cmpuint(mock_homeserver_count(f.mock, "/token"), ==, 0);
	g_assert_cmpuint(f.synced, ==, 0);
	fixture_teardown(&f);

	/* pinned at login: even a same-origin move is refused */
	pinned = g_strdup("http://127.0.0.1:1/token");
	oidc_session_fixture(&f, "", NULL, pinned);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*session could not be renewed*");
	matrix_client_start_sync(f.client);
	while (f.invalidated == 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(f.invalidated, ==, 1);
	g_assert_cmpuint(mock_homeserver_count(f.mock, "/token"), ==, 0);
	fixture_teardown(&f);
}

static void
test_sync_soft_logout_oidc_issuer_changed(void)
{
	SyncFixture f;

	oidc_session_fixture(&f, "elsewhere/", NULL, NULL);
	g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*session could not be renewed*");
	matrix_client_start_sync(f.client);
	while (f.invalidated == 0)
		g_main_context_iteration(NULL, TRUE);
	g_assert_cmpuint(f.invalidated, ==, 1);
	g_assert_cmpuint(mock_homeserver_count(f.mock, "/token"), ==, 0);
	g_assert_cmpuint(f.synced, ==, 0);
	fixture_teardown(&f);
}

/* answers a held message */
static gboolean
unpause_later(
	gpointer user_data
){
	soup_server_message_unpause(SOUP_SERVER_MESSAGE(user_data));
	return G_SOURCE_REMOVE;
}

/* Answers after 600 ms: the expired token once, then as @user_data says:
 * %TRUE succeeds, %FALSE drops the connection. */
static void
slow_whoami(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	static const gchar refusal[] = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\",\"soft_logout\":true}";
	static const gchar ok[] = "{\"user_id\":\"@alice:example.org\"}";

	(void)mock;
	if (g_strcmp0(request->authorization, "Bearer fresh") != 0)
	{
		soup_server_message_set_status(msg, 401, NULL);
		soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, refusal, strlen(refusal));
		soup_server_message_pause(msg);
		g_timeout_add_full(G_PRIORITY_DEFAULT, 600, unpause_later, g_object_ref(msg), g_object_unref);
	}
	else if (*(gboolean *)user_data)
	{
		soup_server_message_set_status(msg, 200, NULL);
		soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, ok, strlen(ok));
	}
	else
	{
		g_autoptr(GIOStream) io = soup_server_message_steal_connection(msg);

		g_io_stream_close(io, NULL, NULL);
	}
}

/* The refresh, answered after 600 ms. */
static void
slow_refresh(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	static const gchar body[] = "{\"access_token\":\"fresh\",\"refresh_token\":\"r2\"}";

	(void)mock;
	(void)request;
	(void)user_data;
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, body, strlen(body));
	soup_server_message_pause(msg);
	g_timeout_add_full(G_PRIORITY_DEFAULT, 600, unpause_later, g_object_ref(msg), g_object_unref);
}

/*
 * A request that waited for a token refresh starts afresh: the deadline
 * of its first attempt (here it passes during the wait) does not cut the
 * second, and when the second gets no answer the result says so (status
 * 0, worth a retry) and not the 401 of the first.
 */
static void
test_resend_starts_afresh(void)
{
	guint i;

	for (i = 0; i < 2; i++)
	{
		SyncFixture f;
		g_autoptr(MatrixSession) session = NULL;
		g_autoptr(GAsyncResult) result = NULL;
		g_autoptr(GError) error = NULL;
		g_autoptr(JsonNode) root = NULL;
		gboolean answers = i == 0;
		guint status = 999;
		MatrixHttp *http;

		fixture_setup(&f, NULL);
		session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
		matrix_session_set_refresh_token(session, "r1");
		matrix_client_set_session(f.client, session, NULL);
		mock_homeserver_add_handler(f.mock, "GET", WHOAMI_PATH, slow_whoami, &answers);
		mock_homeserver_add_handler(f.mock, "POST", REFRESH_PATH, slow_refresh, NULL);
		http = matrix_client_get_http(f.client);
		matrix_http_set_timeout(http, 1);
		matrix_http_request_async(http, "GET", WHOAMI_PATH, NULL, NULL, MATRIX_HTTP_FLAG_NONE, NULL,
		                          mock_store_result, &result);
		mock_await(&result);
		root = matrix_http_request_finish(http, result, &status, &error);
		if (answers)
		{
			g_assert_no_error(error);
			g_assert_nonnull(root);
			g_assert_cmpuint(status, ==, 200);
		}
		else
		{
			g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_HTTP);
			g_assert_cmpuint(status, ==, 0);
		}
		g_assert_cmpuint(f.invalidated, ==, 0);
		fixture_teardown(&f);
	}
}

/*
 * M_UNKNOWN_TOKEN without soft_logout, but we hold a refresh token: it is
 * tried (a server may leave the flag out for a token that expired).  Only
 * its refusal ends the session, and the application hears the flag as the
 * server gave it.
 */
static void
test_sync_refresh_without_soft_logout(void)
{
	guint i;

	for (i = 0; i < 2; i++)
	{
		SyncFixture f;
		g_autoptr(MatrixSession) session = NULL;
		gint soft = -1;

		fixture_setup(&f, NULL);
		g_signal_connect(f.client, "session-invalidated", G_CALLBACK(on_invalidated_flag), &soft);
		session = matrix_session_new(mock_homeserver_get_url(f.mock), "@alice:example.org", "DEV", "old");
		matrix_session_set_refresh_token(session, "r1");
		matrix_client_set_session(f.client, session, NULL);
		mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 401,
		                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\"}", NULL, NULL);
		mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 200, "{\"next_batch\":\"after\"}", NULL, NULL);
		if (i == 0)
			mock_homeserver_add_response(f.mock, "POST", REFRESH_PATH, 200, "{\"access_token\":\"fresh\"}",
			                             NULL, NULL);
		else
			mock_homeserver_add_response(f.mock, "POST", REFRESH_PATH, 401,
			                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"gone\"}", NULL, NULL);
		if (i == 1)
			g_test_expect_message("Matrix", G_LOG_LEVEL_WARNING, "*session could not be renewed*");
		matrix_client_start_sync(f.client);
		while (f.synced == 0 && f.invalidated == 0)
			g_main_context_iteration(NULL, TRUE);
		run_until_stopped(&f);
		g_assert_cmpuint(f.invalidated, ==, i);
		g_assert_cmpint(soft, ==, i == 0 ? -1 : 0);
		g_assert_cmpuint(mock_homeserver_count(f.mock, REFRESH_PATH), ==, 1);
		fixture_teardown(&f);
	}
}

/* A hard logout stops sync in ERROR and tells the application. */
static void
test_sync_hard_logout(void)
{
	SyncFixture f;

	fixture_setup(&f, NULL);
	mock_homeserver_add_response(f.mock, "GET", SYNC_PATH, 401,
	                             "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"gone\"}", NULL, NULL);
	matrix_client_start_sync(f.client);
	while (f.invalidated == 0)
		g_main_context_iteration(NULL, TRUE);
	run_until_stopped(&f);
	g_assert_cmpuint(f.invalidated, ==, 1);
	g_assert_cmpuint(f.synced, ==, 0);
	fixture_teardown(&f);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_func("/sync/full", test_sync_full);
	g_test_add_func("/sync/commit-after-processing", test_sync_commit_after_processing);
	g_test_add_func("/sync/backoff", test_sync_backoff);
	g_test_add_func("/sync/stop-cancels", test_sync_stop_cancels);
	g_test_add_func("/sync/wake", test_sync_wake);
	g_test_add_func("/sync/long-poll", test_sync_long_poll);
	g_test_add_func("/sync/wake-starts-schedule-over", test_sync_wake_starts_schedule_over);
	g_test_add_func("/sync/initial-timeout", test_sync_initial_timeout);
	g_test_add_func("/sync/to-device-all", test_sync_to_device_all);
	g_test_add_func("/sync/soft-logout-refresh", test_sync_soft_logout_refresh);
	g_test_add_func("/sync/request-waits-for-refresh", test_request_waits_for_refresh);
	g_test_add_func("/sync/soft-logout-refresh-retried", test_soft_logout_refresh_retried);
	g_test_add_func("/sync/soft-logout-refresh-retried-alone", test_soft_logout_refresh_retried_alone);
	g_test_add_func("/sync/soft-logout-refresh-no-answer", test_soft_logout_refresh_no_answer);
	g_test_add_func("/sync/session-replaced-during-refresh", test_session_replaced_during_refresh);
	g_test_add_func("/sync/refreshed-saved-before-use", test_refreshed_saved_before_use);
	g_test_add_func("/sync/refreshed-save-retried", test_refreshed_save_retried);
	g_test_add_func("/sync/refreshed-save-unanswered", test_refreshed_save_unanswered);
	g_test_add_func("/sync/soft-logout-oidc-retried", test_soft_logout_oidc_retried);
	g_test_add_func("/sync/soft-logout-oidc", test_sync_soft_logout_oidc);
	g_test_add_func("/sync/soft-logout-oidc-issuer-changed", test_sync_soft_logout_oidc_issuer_changed);
	g_test_add_func("/sync/soft-logout-oidc-token-endpoint-moved", test_sync_soft_logout_oidc_token_endpoint_moved);
	g_test_add_func("/sync/hard-logout", test_sync_hard_logout);
	g_test_add_func("/sync/resend-starts-afresh", test_resend_starts_afresh);
	g_test_add_func("/sync/refresh-without-soft-logout", test_sync_refresh_without_soft_logout);
	return g_test_run();
}
