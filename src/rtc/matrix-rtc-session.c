/* matrix-rtc-session.c - a room's MatrixRTC session: memberships, joining, leaving, ringing
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The session is the signalling half of a call and needs no media:
 *
 *   memberships  rebuilt from the room's org.matrix.msc3401.call.member
 *                state and its MSC4354 sticky m.rtc.member events
 *                (decrypted through the crypto machine when encrypted),
 *                newest per participation, expired ones dropped, sorted
 *                oldest first.  A timer re-checks at the next expiry.
 *   joining      transports are discovered unless given; an MSC4140
 *                delayed leave is scheduled first (so the server sends our
 *                leave if we vanish), then the join is published.  The
 *                delayed leave is restarted every few seconds and the
 *                membership refreshed before it expires.  If a restart
 *                finds the delayed event gone (it fired), the membership
 *                is published again.
 *   leaving      a refresh on its way is waited for (not for long), then
 *                the leave is published (`{}` for state, member.membership
 *                "leave" for sticky) and the delayed leave cancelled.
 *   ringing      MSC4075 notifications and MSC4310 declines are sent as
 *                ordinary (encrypted when the room is) room events and
 *                announced when they arrive in the timeline.
 */

#include "rtc/matrix-rtc-session.h"
#include "rtc/matrix-rtc-private.h"
#include "client/matrix-client-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define DEFAULT_LIFETIME_MS      MATRIX_RTC_DEFAULT_EXPIRES_MS
#define DEFAULT_STICKY_MS        (G_GINT64_CONSTANT(3600000))
#define DEFAULT_DELAY_MS         (18000)
#define DEFAULT_RESTART_MS       (4000)
#define DELAYED_PREFIX           "/_matrix/client/unstable/org.matrix.msc4140"
#define DELAY_PARAM              "org.matrix.msc4140.delay"
#define STICKY_PARAM             "org.matrix.msc4354.sticky_duration_ms"
#define MAX_STATE_KEY_LEN  (255)   /* bytes: a homeserver refuses more */
#define SLOT_ROOM                "m.call#room"

struct _MatrixRtcSession
{
	GObject                  parent_instance;

	MatrixClient            *client;
	MatrixRoom              *room;
	MatrixCryptoMachine     *machine;
	const gchar             *application;       /* static */
	gchar                   *call_id;           /* "" is the room's call; NULL: every session of @application */
	gchar                   *slot_id;           /* NULL with @call_id */
	MatrixRtcGameDetails    *game;              /* of a game session we may join */
	GListStore              *memberships;
	MatrixRtcMembershipKind  kind;
	gint64                   lifetime_ms;
	gint64                   sticky_ms;
	guint                    delay_ms;
	guint                    restart_ms;
	gulong                   state_handler;
	gulong                   sticky_handler;
	gulong                   timeline_handler;
	guint                    expiry_source;
	GCancellable            *cancellable;
	GHashTable              *candidates;        /* senders of any membership seen */
	GPtrArray               *trusted_services;  /* JWT service URLs the user accepted */
	gboolean                 members_requested; /* the full member list was asked for */
	GHashTable              *awaiting;          /* MatrixEncryptedEvent* -> AwaitEntry* (#593) */

	/* Our own participation. */
	gboolean                 joined;
	MatrixRtcCallIntent      intent;
	MatrixRtcTransport      *own_transport;
	gchar                   *member_id;
	gchar                   *state_key;
	gchar                   *own_event_id;
	gchar                   *identity;
	gint64                   created_ts;
	gchar                   *delay_id;          /* our delayed leave, until it is known to be gone */
	guint                    restart_source;
	guint                    refresh_source;
	gboolean                 own_seen;          /* the room showed our membership of this join */
	gboolean                 own_wiped;         /* and then showed it ended, though we did not leave */
	gboolean                 republishing;
	gint64                   refresh_again_us;  /* monotonic: when to repeat a refresh that failed, or 0 */
	GCancellable            *upkeep;            /* of this join's upkeep: cancelled when we leave */
	gboolean                 upkeep_sending;    /* a request of a republish is on the wire */
	GTask                   *leave_waiting;     /* a leave that goes after that request */
	GSource                 *leave_wait;        /* its limit, and its cancellable */
	gboolean                 leaving;           /* until the leave is published */
	GQueue                   joins;             /* GTask*: joins that go after it */
};

enum
{
	PROP_0,
	PROP_JOINED,
	PROP_MEMBERSHIP_KIND,
	PROP_MEMBERSHIP_LIFETIME_MS,
	PROP_DELAYED_LEAVE_MS,
	PROP_DELAYED_LEAVE_RESTART_MS,
	N_PROPS
};

enum
{
	SIGNAL_MEMBERSHIPS_CHANGED,
	SIGNAL_NOTIFICATION_RECEIVED,
	SIGNAL_DECLINED,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcSession, matrix_rtc_session, G_TYPE_OBJECT)

/*
 * AwaitEntry:
 * A sticky event the session waits on (#593) and its late-decryption
 * handler, which goes with it: when it decrypted, left the room's sticky
 * set, or the session went away.
 */
typedef struct
{
	MatrixEncryptedEvent *event;
	gulong                handler;
} AwaitEntry;

static void
await_entry_free(
	gpointer data
){
	AwaitEntry *entry;

	entry = data;
	g_clear_signal_handler(&entry->handler, entry->event);
	g_object_unref(entry->event);
	g_free(entry);
}

static void
stop_timers(
	MatrixRtcSession *self
){
	g_clear_handle_id(&self->restart_source, matrix_source_remove);
	g_clear_handle_id(&self->refresh_source, matrix_source_remove);
}

static void
matrix_rtc_session_dispose(
	GObject *object
){
	MatrixRtcSession *self;

	self = MATRIX_RTC_SESSION(object);
	stop_timers(self);
	g_clear_handle_id(&self->expiry_source, matrix_source_remove);
	g_hash_table_remove_all(self->awaiting);
	if (self->cancellable != NULL)
		g_cancellable_cancel(self->cancellable);
	if (self->upkeep != NULL)
		g_cancellable_cancel(self->upkeep);
	if (self->room != NULL)
	{
		g_clear_signal_handler(&self->state_handler, self->room);
		g_clear_signal_handler(&self->sticky_handler, self->room);
		if (self->timeline_handler != 0)
			g_clear_signal_handler(&self->timeline_handler, matrix_room_get_timeline(self->room));
	}
	g_clear_object(&self->cancellable);
	g_clear_object(&self->upkeep);
	g_clear_object(&self->room);
	g_clear_object(&self->machine);
	g_clear_object(&self->client);
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_rtc_session_parent_class)->dispose(object);
}

static void
matrix_rtc_session_finalize(
	GObject *object
){
	MatrixRtcSession *self;

	self = MATRIX_RTC_SESSION(object);
	g_object_unref(self->memberships);
	g_free(self->call_id);
	g_free(self->slot_id);
	matrix_rtc_game_details_free(self->game);
	g_hash_table_unref(self->candidates);
	g_hash_table_unref(self->awaiting);
	g_ptr_array_unref(self->trusted_services);
	g_clear_object(&self->own_transport);
	g_free(self->member_id);
	g_free(self->state_key);
	g_free(self->own_event_id);
	g_free(self->identity);
	g_free(self->delay_id);
	G_OBJECT_CLASS(matrix_rtc_session_parent_class)->finalize(object);
}

static void
matrix_rtc_session_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRtcSession *self;

	self = MATRIX_RTC_SESSION(object);
	switch (prop_id)
	{
	case PROP_JOINED:
		g_value_set_boolean(value, self->joined);
		break;
	case PROP_MEMBERSHIP_KIND:
		g_value_set_enum(value, self->kind);
		break;
	case PROP_MEMBERSHIP_LIFETIME_MS:
		g_value_set_int64(value, self->kind == MATRIX_RTC_MEMBERSHIP_KIND_STICKY ? self->sticky_ms : self->lifetime_ms);
		break;
	case PROP_DELAYED_LEAVE_MS:
		g_value_set_uint(value, self->delay_ms);
		break;
	case PROP_DELAYED_LEAVE_RESTART_MS:
		g_value_set_uint(value, self->restart_ms);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_session_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixRtcSession *self;

	self = MATRIX_RTC_SESSION(object);
	switch (prop_id)
	{
	case PROP_MEMBERSHIP_KIND:
		matrix_rtc_session_set_membership_kind(self, g_value_get_enum(value));
		break;
	case PROP_MEMBERSHIP_LIFETIME_MS:
		if (self->kind == MATRIX_RTC_MEMBERSHIP_KIND_STICKY)
			self->sticky_ms = MIN(g_value_get_int64(value), DEFAULT_STICKY_MS);
		else
			self->lifetime_ms = MIN(g_value_get_int64(value), MATRIX_RTC_MAX_LIFETIME_MS);
		break;
	case PROP_DELAYED_LEAVE_MS:
		self->delay_ms = g_value_get_uint(value);
		break;
	case PROP_DELAYED_LEAVE_RESTART_MS:
		self->restart_ms = g_value_get_uint(value);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_session_class_init(
	MatrixRtcSessionClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_rtc_session_dispose;
	object_class->finalize = matrix_rtc_session_finalize;
	object_class->get_property = matrix_rtc_session_get_property;
	object_class->set_property = matrix_rtc_session_set_property;

	/**
	 * MatrixRtcSession:joined:
	 *
	 * Whether our own membership is published.
	 */
	properties[PROP_JOINED] = g_param_spec_boolean("joined", NULL, NULL, FALSE,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixRtcSession:membership-kind:
	 *
	 * How our membership is published: legacy state events (Element Call
	 * "compatibility", the default) or MSC4354 sticky events.  Changing it
	 * while joined takes effect on the next join.
	 */
	properties[PROP_MEMBERSHIP_KIND] = g_param_spec_enum("membership-kind", NULL, NULL,
		MATRIX_RTC_TYPE_MEMBERSHIP_KIND, MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE,
		G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcSession:membership-lifetime-ms:
	 *
	 * How long a published membership lives without a refresh: the
	 * legacy `expires` (default and maximum 4 h) or the sticky duration
	 * (default and maximum 1 h).  Refreshes happen well before.
	 */
	properties[PROP_MEMBERSHIP_LIFETIME_MS] = g_param_spec_int64("membership-lifetime-ms", NULL, NULL,
		1000, MATRIX_RTC_MAX_LIFETIME_MS, DEFAULT_LIFETIME_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcSession:delayed-leave-ms:
	 *
	 * The MSC4140 delay after which the server publishes our leave unless
	 * we restart it (default 18 s, as Element Call).
	 */
	properties[PROP_DELAYED_LEAVE_MS] = g_param_spec_uint("delayed-leave-ms", NULL, NULL,
		100, 3600000, DEFAULT_DELAY_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcSession:delayed-leave-restart-ms:
	 *
	 * How often the delayed leave is restarted (default 4 s).
	 */
	properties[PROP_DELAYED_LEAVE_RESTART_MS] = g_param_spec_uint("delayed-leave-restart-ms", NULL, NULL,
		50, 3600000, DEFAULT_RESTART_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixRtcSession::memberships-changed:
	 * @self: the session
	 *
	 * Emitted after the set of active memberships changed.
	 */
	signals[SIGNAL_MEMBERSHIPS_CHANGED] = g_signal_new("memberships-changed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 0);
	/**
	 * MatrixRtcSession::notification-received:
	 * @self: the session
	 * @notification: the live #MatrixRtcNotification
	 *
	 * Emitted when another user's call notification (ring) arrives in the
	 * timeline and has not expired.
	 */
	signals[SIGNAL_NOTIFICATION_RECEIVED] = g_signal_new("notification-received", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, MATRIX_RTC_TYPE_NOTIFICATION);
	/**
	 * MatrixRtcSession::declined:
	 * @self: the session
	 * @sender: who declined
	 * @notification_event_id: the declined notification
	 *
	 * Emitted when an MSC4310 decline arrives in the timeline.
	 */
	signals[SIGNAL_DECLINED] = g_signal_new("declined", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRING, G_TYPE_STRING);
}

static void
matrix_rtc_session_init(
	MatrixRtcSession *self
){
	matrix_context_capture(G_OBJECT(self));
	self->application = MATRIX_RTC_APPLICATION_CALL;
	self->call_id = g_strdup("");
	self->slot_id = g_strdup(SLOT_ROOM);
	self->memberships = g_list_store_new(MATRIX_RTC_TYPE_MEMBERSHIP);
	self->kind = MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE;
	self->lifetime_ms = DEFAULT_LIFETIME_MS;
	self->sticky_ms = DEFAULT_STICKY_MS;
	self->delay_ms = DEFAULT_DELAY_MS;
	self->restart_ms = DEFAULT_RESTART_MS;
	self->cancellable = g_cancellable_new();
	self->candidates = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	self->trusted_services = g_ptr_array_new_with_free_func(g_free);
	self->awaiting = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, await_entry_free);
}

/* ── Memberships ─────────────────────────────────────────────────────── */

static gint
compare_memberships(
	gconstpointer a,
	gconstpointer b
){
	MatrixRtcMembership *ma;
	MatrixRtcMembership *mb;
	gint64 ta;
	gint64 tb;

	ma = *(MatrixRtcMembership * const *)a;
	mb = *(MatrixRtcMembership * const *)b;
	ta = matrix_rtc_membership_get_joined_ts(ma);
	tb = matrix_rtc_membership_get_joined_ts(mb);
	if (ta != tb)
		return ta < tb ? -1 : 1;
	return g_strcmp0(matrix_rtc_membership_get_key(ma), matrix_rtc_membership_get_key(mb));
}

/* Keeps @membership if it is newer than what @latest holds for its key. */
static void
consider(
	GHashTable          *latest,
	GHashTable          *latest_ts,
	MatrixRtcMembership *membership,
	gint64               origin_ts
){
	const gchar *key;
	gint64 *seen;

	key = matrix_rtc_membership_get_key(membership);
	if (key == NULL)
		return;
	seen = g_hash_table_lookup(latest_ts, key);
	if (seen != NULL && *seen > origin_ts)
		return;
	seen = g_new(gint64, 1);
	*seen = origin_ts;
	g_hash_table_replace(latest_ts, g_strdup(key), seen);
	g_hash_table_replace(latest, g_strdup(key), g_object_ref(membership));
}

/* An awaited sticky event decrypted: stop waiting, rebuild the list. */
static void
on_sticky_decrypted(
	GObject    *object,
	GParamSpec *pspec,
	gpointer    user_data
){
	MatrixRtcSession *self;

	self = MATRIX_RTC_SESSION(user_data);
	if (matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(object)) == NULL)
		return;
	g_hash_table_remove(self->awaiting, object);
	matrix_rtc_session_refresh(self);
}

/*
 * Waits for @encrypted to decrypt by itself (#593).  An old Megolm index
 * whose replay record is not cached answers G_IO_ERROR_PENDING: the record
 * is read on the store's thread and the event decrypts later, notifying
 * MatrixEncryptedEvent:decrypted.  Nothing else would refresh the session
 * then (the room announces a sticky event once, on arrival), so a call
 * member restored or redelivered after a restart stayed out of the list,
 * and media keys with it, until some unrelated change.  Bounded like the
 * membership list.
 */
static void
await_decryption(
	MatrixRtcSession     *self,
	MatrixEncryptedEvent *encrypted
){
	AwaitEntry *entry;

	if (g_hash_table_contains(self->awaiting, encrypted) ||
	    g_hash_table_size(self->awaiting) >= MATRIX_RTC_MAX_MEMBERSHIPS)
		return;
	entry = g_new0(AwaitEntry, 1);
	entry->event = g_object_ref(encrypted);
	entry->handler = g_signal_connect(encrypted, "notify::decrypted", G_CALLBACK(on_sticky_decrypted), self);
	g_hash_table_insert(self->awaiting, encrypted, entry);
}

/* A sticky event's plaintext and authenticated device (decrypting it
 * when needed and possible). */
static MatrixEvent *
sticky_plaintext(
	MatrixRtcSession *self,
	MatrixEvent      *event,
	const gchar     **device_id
){
	MatrixEncryptedEvent *encrypted;
	MatrixEvent *decrypted;

	*device_id = NULL;
	if (!MATRIX_IS_ENCRYPTED_EVENT(event))
		return event;
	encrypted = MATRIX_ENCRYPTED_EVENT(event);
	decrypted = matrix_encrypted_event_get_decrypted(encrypted);
	if (decrypted == NULL && self->machine != NULL)
	{
		g_autoptr(GError) error = NULL;

		if (!matrix_crypto_machine_decrypt_room_event(self->machine, encrypted, &error))
		{
			if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_PENDING))
				await_decryption(self, encrypted);
			else
				g_debug("MatrixRTC: could not decrypt a sticky event: %s", error->message);
		}
		decrypted = matrix_encrypted_event_get_decrypted(encrypted);
	}
	if (decrypted == NULL)
		return NULL;
	*device_id = matrix_encrypted_event_get_sender_device_id(encrypted);
	return decrypted;
}

static gboolean on_expiry(gpointer user_data);

/* Whether @membership is of the session we follow. */
static gboolean
is_ours(
	MatrixRtcSession    *self,
	MatrixRtcMembership *membership
){
	if (g_strcmp0(matrix_rtc_membership_get_application(membership), self->application) != 0)
		return FALSE;
	if (self->slot_id == NULL)
		return matrix_rtc_game_session_id_is_valid(matrix_rtc_membership_get_call_id(membership));
	return g_strcmp0(matrix_rtc_membership_get_slot_id(membership), self->slot_id) == 0;
}

/*
 * limit_active:
 * @active: the active memberships, oldest first
 *
 * Keeps the list in bounds: of one user the newest
 * MATRIX_RTC_MAX_USER_MEMBERSHIPS, so that nobody fills it alone, and the
 * oldest MATRIX_RTC_MAX_MEMBERSHIPS of what is left.
 */
static void
limit_active(
	GPtrArray *active
){
	g_autoptr(GHashTable) per_user = NULL;
	guint i;

	per_user = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	for (i = active->len; i-- > 0;)
	{
		const gchar *user;
		guint count;

		user = matrix_rtc_membership_get_user_id(g_ptr_array_index(active, i));
		count = GPOINTER_TO_UINT(g_hash_table_lookup(per_user, user));
		if (count >= MATRIX_RTC_MAX_USER_MEMBERSHIPS)
			g_ptr_array_remove_index(active, i);
		else
			g_hash_table_replace(per_user, g_strdup(user), GUINT_TO_POINTER(count + 1));
	}
	if (active->len > MATRIX_RTC_MAX_MEMBERSHIPS)
		g_ptr_array_set_size(active, MATRIX_RTC_MAX_MEMBERSHIPS);
}

/* The full member list arrived (members it added emitted state-changed,
 * which refreshed the session already). */
static void
on_members_loaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (matrix_room_load_members_finish(MATRIX_ROOM(source), result, &error) < 0 &&
	    !g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		g_debug("MatrixRTC: could not load the room's members: %s", error->message);
}

/**
 * matrix_rtc_session_refresh:
 * @self: a #MatrixRtcSession
 *
 * Rebuilds the membership list from the room's state and sticky events.
 * Called automatically when they change and at each membership's expiry.
 */
void
matrix_rtc_session_refresh(
	MatrixRtcSession *self
){
	g_autoptr(GHashTable) latest = NULL;
	g_autoptr(GHashTable) latest_ts = NULL;
	g_autoptr(GListModel) events = NULL;
	g_autoptr(GPtrArray) active = NULL;
	GHashTableIter iter;
	gpointer value;
	gint64 now;
	gint64 next_expiry;
	gboolean changed;
	gboolean unknown;
	guint i;
	guint n;

	g_return_if_fail(MATRIX_RTC_IS_SESSION(self));
	if (self->room == NULL)
		return;
	unknown = FALSE;
	g_hash_table_remove_all(self->candidates);
	now = matrix_rtc_now_ms();
	latest = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	latest_ts = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);

	/* Legacy state memberships.  All of them are looked at: ended ones
	 * stay in the room's state for ever, and a limit on how many events
	 * are read would let those hide the people who are in the call.  What
	 * is limited is the list of active ones, limit_active(). */
	events = matrix_room_get_state_events(self->room, MATRIX_RTC_LEGACY_MEMBER_TYPE);
	n = g_list_model_get_n_items(events);
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) membership = NULL;
		g_autoptr(MatrixEvent) event = NULL;

		event = g_list_model_get_item(events, i);
		membership = matrix_rtc_membership_new_from_event(event, NULL, NULL);
		if (membership != NULL)
			consider(latest, latest_ts, membership, matrix_event_get_origin_server_ts(event));
	}
	g_clear_object(&events);

	/* Sticky memberships.  An awaited event (#593) that is no longer
	 * among them is not waited on any more. */
	events = matrix_room_get_sticky_events(self->room);
	n = g_list_model_get_n_items(events);
	if (g_hash_table_size(self->awaiting) > 0)
	{
		g_autoptr(GHashTable) present = NULL;
		GHashTableIter await_iter;
		gpointer key;

		present = g_hash_table_new(g_direct_hash, g_direct_equal);
		for (i = 0; i < n; i++)
		{
			g_autoptr(MatrixEvent) item = g_list_model_get_item(events, i);

			g_hash_table_add(present, item);
		}
		g_hash_table_iter_init(&await_iter, self->awaiting);
		while (g_hash_table_iter_next(&await_iter, &key, NULL))
			if (!g_hash_table_contains(present, key))
				g_hash_table_iter_remove(&await_iter);
	}
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) membership = NULL;
		g_autoptr(MatrixEvent) event = NULL;
		MatrixEvent *plain;
		const gchar *device_id;
		const gchar *type;

		event = g_list_model_get_item(events, i);
		plain = sticky_plaintext(self, event, &device_id);
		if (plain == NULL)
			continue;
		type = matrix_event_get_event_type(plain);
		if (g_strcmp0(type, MATRIX_RTC_MEMBER_TYPE) != 0 && g_strcmp0(type, MATRIX_RTC_MEMBER_TYPE_STABLE) != 0)
			continue;
		/* The decrypted event must come from the envelope's sender. */
		if (g_strcmp0(matrix_event_get_sender(plain), matrix_event_get_sender(event)) != 0)
			continue;
		membership = matrix_rtc_membership_new_from_event(plain, device_id, NULL);
		if (membership != NULL)
			consider(latest, latest_ts, membership, matrix_event_get_origin_server_ts(event));
	}

	/*
	 * Active ones in our slot, oldest first.  A membership counts only
	 * while its sender is joined to the room: legacy state survives a
	 * leave, kick or ban (with an expiry of up to days), and media keys
	 * follow this list, so a removed user would otherwise keep getting
	 * (and sending) keys.  Members we do not know yet (lazy loading) are
	 * left out until the full member list says otherwise.
	 */
	active = g_ptr_array_new_with_free_func(g_object_unref);
	next_expiry = G_MAXINT64;
	g_hash_table_iter_init(&iter, latest);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixRtcMembership *membership;
		const gchar *user;

		membership = value;
		user = matrix_rtc_membership_get_user_id(membership);
		if (matrix_rtc_membership_is_expired(membership, now) || !is_ours(self, membership))
			continue;
		/* an ended one says nothing whoever its sender is */
		if (user != NULL)
			g_hash_table_add(self->candidates, g_strdup(user));
		if (!matrix_rtc_room_user_is_joined(self->room, user))
		{
			unknown |= !matrix_rtc_room_user_is_known(self->room, user);
			continue;
		}
		next_expiry = MIN(next_expiry, matrix_rtc_membership_get_expires_ts(membership));
		g_ptr_array_add(active, g_object_ref(membership));
	}
	g_ptr_array_sort(active, compare_memberships);
	limit_active(active);

	/* Some sender's room membership is unknown: ask for the member list
	 * once; what it adds refreshes us through state-changed. */
	if (unknown && !self->members_requested)
	{
		self->members_requested = TRUE;
		matrix_room_load_members_async(self->room, self->cancellable, on_members_loaded, NULL);
	}

	/* Changed if the (key, event) sequence differs. */
	n = g_list_model_get_n_items(G_LIST_MODEL(self->memberships));
	changed = n != active->len;
	for (i = 0; !changed && i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) old = NULL;
		MatrixRtcMembership *cur;

		old = g_list_model_get_item(G_LIST_MODEL(self->memberships), i);
		cur = g_ptr_array_index(active, i);
		changed = g_strcmp0(matrix_rtc_membership_get_key(old), matrix_rtc_membership_get_key(cur)) != 0 ||
		          g_strcmp0(matrix_rtc_membership_get_event_id(old), matrix_rtc_membership_get_event_id(cur)) != 0;
	}
	if (changed)
	{
		g_list_store_splice(self->memberships, 0, n, active->pdata, active->len);
		g_signal_emit(self, signals[SIGNAL_MEMBERSHIPS_CHANGED], 0);
	}

	/* Wake up at the next expiry (at most hourly). */
	g_clear_handle_id(&self->expiry_source, matrix_source_remove);
	if (next_expiry != G_MAXINT64)
		self->expiry_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), (guint)CLAMP(next_expiry - now + 50, 50, 3600000), on_expiry, self);
}

static gboolean
on_expiry(
	gpointer user_data
){
	MatrixRtcSession *self;

	self = user_data;
	self->expiry_source = 0;
	matrix_rtc_session_refresh(self);
	return G_SOURCE_REMOVE;
}

static void republish(MatrixRtcSession *self);

/*
 * watch_own_state:
 *
 * An earlier run of this session that ended without leaving (a crash, a
 * phone that ended the app) left a delayed leave behind.  It fires for the
 * same state key, so it ends the membership of the call we are in by now:
 * the others see us go, though our media goes on.  Seen in the room, our
 * membership is published again.  Only a leave of our own account counts:
 * someone with the power to remove us from the call is not argued with.
 */
static void
watch_own_state(
	MatrixRtcSession *self
){
	MatrixEvent *event;
	JsonObject *content;

	event = matrix_room_get_state_event(self->room, MATRIX_RTC_LEGACY_MEMBER_TYPE, self->state_key);
	if (event == NULL || g_strcmp0(matrix_event_get_sender(event), matrix_client_get_user_id(self->client)) != 0)
		return;
	content = matrix_event_get_content(event);
	if (content != NULL && json_object_get_size(content) > 0)
	{
		self->own_seen = TRUE;
		self->own_wiped = FALSE;
		return;
	}
	if (!self->own_seen)
		return;
	self->own_seen = FALSE;
	self->own_wiped = TRUE;   /* seen by on_join_published() if the join's answer is still on its way */
	if (!self->joined)
		return;
	self->own_wiped = FALSE;
	self->refresh_again_us = 1;   /* if a republish is under way, after it */
	republish(self);
}

static void
on_state_changed(
	MatrixRoom  *room,
	const gchar *event_type,
	const gchar *state_key,
	gpointer     user_data
){
	MatrixRtcSession *self;

	self = MATRIX_RTC_SESSION(user_data);
	if (g_strcmp0(event_type, MATRIX_RTC_LEGACY_MEMBER_TYPE) == 0)
	{
		if (self->state_key != NULL && g_strcmp0(state_key, self->state_key) == 0)
			watch_own_state(self);
		matrix_rtc_session_refresh(self);
	}
	/* a call member joined, left, was kicked or banned */
	else if (g_strcmp0(event_type, "m.room.member") == 0 && state_key != NULL &&
	         g_hash_table_contains(self->candidates, state_key))
		matrix_rtc_session_refresh(self);
}

static void
on_sticky_event(
	MatrixRoom  *room,
	MatrixEvent *event,
	gpointer     user_data
){
	matrix_rtc_session_refresh(MATRIX_RTC_SESSION(user_data));
}

/* New timeline items: rings and declines. */
static void
on_timeline_changed(
	GListModel *model,
	guint       position,
	guint       removed,
	guint       added,
	gpointer    user_data
){
	MatrixRtcSession *self;
	const gchar *own;
	guint i;

	self = user_data;
	own = matrix_client_get_user_id(self->client);
	for (i = 0; i < added && i < 256; i++)
	{
		g_autoptr(MatrixEvent) event = NULL;
		MatrixEvent *plain;
		const gchar *type;

		event = g_list_model_get_item(model, position + i);
		if (event == NULL || matrix_event_is_local_echo(event))
			continue;
		plain = event;
		if (MATRIX_IS_ENCRYPTED_EVENT(event))
			plain = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
		if (plain == NULL || g_strcmp0(matrix_event_get_sender(plain), own) == 0)
			continue;
		type = matrix_event_get_event_type(plain);
		/* an invitation to a game never rings as a call, nor the other way */
		if (matrix_rtc_session_is_game_internal(self)
			? g_strcmp0(type, MATRIX_RTC_GAME_INVITE_TYPE) == 0
			: g_strcmp0(type, MATRIX_RTC_NOTIFICATION_TYPE) == 0 || g_strcmp0(type, "m.rtc.notification") == 0)
		{
			g_autoptr(MatrixRtcNotification) notification = NULL;

			notification = matrix_rtc_notification_new_from_event(plain, NULL);
			if (notification != NULL && !matrix_rtc_notification_is_expired(notification, matrix_rtc_now_ms()))
				g_signal_emit(self, signals[SIGNAL_NOTIFICATION_RECEIVED], 0, notification);
		}
		else if (g_strcmp0(type, MATRIX_RTC_DECLINE_TYPE) == 0 || g_strcmp0(type, "m.rtc.decline") == 0)
		{
			JsonObject *relates;
			const gchar *target;

			relates = matrix_rtc_json_object(matrix_event_get_content(plain), "m.relates_to");
			target = matrix_rtc_json_string(relates, "event_id");
			if (g_strcmp0(matrix_rtc_json_string(relates, "rel_type"), "m.reference") == 0 &&
			    matrix_id_is_valid_event_id(target))
				g_signal_emit(self, signals[SIGNAL_DECLINED], 0, matrix_event_get_sender(plain), target);
		}
	}
}

/* Follows what @room says about our session. */
static void
follow_room(
	MatrixRtcSession    *self,
	MatrixClient        *client,
	MatrixRoom          *room,
	MatrixCryptoMachine *machine
){
	self->client = g_object_ref(client);
	self->room = g_object_ref(room);
	self->machine = machine != NULL ? g_object_ref(machine) : NULL;
	self->state_handler = g_signal_connect(room, "state-changed", G_CALLBACK(on_state_changed), self);
	self->sticky_handler = g_signal_connect(room, "sticky-event", G_CALLBACK(on_sticky_event), self);
	self->timeline_handler = g_signal_connect(matrix_room_get_timeline(room), "items-changed",
	                                          G_CALLBACK(on_timeline_changed), self);
	matrix_rtc_session_refresh(self);
}

/**
 * matrix_rtc_session_new:
 * @client: a logged-in #MatrixClient
 * @room: the room whose call this is
 * @machine: (nullable): the client's #MatrixCryptoMachine, needed to read
 *   encrypted sticky memberships and for media key exchange
 *
 * Returns: (transfer full): a new #MatrixRtcSession tracking @room's call
 */
MatrixRtcSession *
matrix_rtc_session_new(
	MatrixClient        *client,
	MatrixRoom          *room,
	MatrixCryptoMachine *machine
){
	MatrixRtcSession *self;

	g_return_val_if_fail(MATRIX_IS_CLIENT(client), NULL);
	g_return_val_if_fail(MATRIX_IS_ROOM(room), NULL);
	g_return_val_if_fail(machine == NULL || MATRIX_IS_CRYPTO_MACHINE(machine), NULL);
	self = g_object_new(MATRIX_RTC_TYPE_SESSION, NULL);
	follow_room(self, client, room, machine);
	return self;
}

MatrixRtcSession *
matrix_rtc_session_new_for_game_internal(
	MatrixClient               *client,
	MatrixRoom                 *room,
	MatrixCryptoMachine        *machine,
	const gchar                *call_id,
	const MatrixRtcGameDetails *details
){
	MatrixRtcSession *self;

	self = g_object_new(MATRIX_RTC_TYPE_SESSION, NULL);
	self->application = MATRIX_RTC_APPLICATION_GAME;
	g_free(self->call_id);
	g_free(self->slot_id);
	self->call_id = g_strdup(call_id);
	self->slot_id = call_id != NULL ? g_strconcat(MATRIX_RTC_APPLICATION_GAME, "#", call_id, NULL) : NULL;
	self->game = matrix_rtc_game_details_copy(details);
	follow_room(self, client, room, machine);
	return self;
}

const gchar *
matrix_rtc_session_get_application_internal(
	MatrixRtcSession *self
){
	return self->application;
}

const gchar *
matrix_rtc_session_get_call_id_internal(
	MatrixRtcSession *self
){
	return self->call_id;
}

const gchar *
matrix_rtc_session_get_slot_id_internal(
	MatrixRtcSession *self
){
	return self->slot_id;
}

gboolean
matrix_rtc_session_is_game_internal(
	MatrixRtcSession *self
){
	return strcmp(self->application, MATRIX_RTC_APPLICATION_GAME) == 0;
}

/**
 * matrix_rtc_session_get_client:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none): the client
 */
MatrixClient *
matrix_rtc_session_get_client(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return self->client;
}

/**
 * matrix_rtc_session_get_room:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none): the room
 */
MatrixRoom *
matrix_rtc_session_get_room(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return self->room;
}

/**
 * matrix_rtc_session_get_machine:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none) (nullable): the crypto machine
 */
MatrixCryptoMachine *
matrix_rtc_session_get_machine(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return self->machine;
}

/**
 * matrix_rtc_session_get_memberships:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none): a #GListModel of the active
 *   #MatrixRtcMembership objects, oldest first (ours included once the
 *   server echoes it)
 */
GListModel *
matrix_rtc_session_get_memberships(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return G_LIST_MODEL(self->memberships);
}

/**
 * matrix_rtc_session_find_membership:
 * @self: a #MatrixRtcSession
 * @user_id: a user id
 * @device_id: a device id
 *
 * Returns: (transfer none) (nullable): the active membership of that
 *   device, if any
 */
MatrixRtcMembership *
matrix_rtc_session_find_membership(
	MatrixRtcSession *self,
	const gchar      *user_id,
	const gchar      *device_id
){
	guint i;
	guint n;

	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	g_return_val_if_fail(user_id != NULL, NULL);
	g_return_val_if_fail(device_id != NULL, NULL);
	n = g_list_model_get_n_items(G_LIST_MODEL(self->memberships));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) membership = NULL;

		membership = g_list_model_get_item(G_LIST_MODEL(self->memberships), i);
		if (g_strcmp0(matrix_rtc_membership_get_user_id(membership), user_id) == 0 &&
		    g_strcmp0(matrix_rtc_membership_get_device_id(membership), device_id) == 0)
			return membership;   /* the store keeps a reference */
	}
	return NULL;
}

/**
 * matrix_rtc_session_get_membership_kind:
 * @self: a #MatrixRtcSession
 *
 * Returns: how our membership is published
 */
MatrixRtcMembershipKind
matrix_rtc_session_get_membership_kind(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE);
	return self->kind;
}

/**
 * matrix_rtc_session_set_membership_kind:
 * @self: a #MatrixRtcSession
 * @kind: the #MatrixRtcMembershipKind to publish with
 *
 * Selects state (default) or sticky memberships for the next join.
 */
void
matrix_rtc_session_set_membership_kind(
	MatrixRtcSession        *self,
	MatrixRtcMembershipKind  kind
){
	g_return_if_fail(MATRIX_RTC_IS_SESSION(self));
	if (self->kind == kind)
		return;
	self->kind = kind;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MEMBERSHIP_KIND]);
}

/**
 * matrix_rtc_session_is_joined:
 * @self: a #MatrixRtcSession
 *
 * Returns: whether our membership is published
 */
gboolean
matrix_rtc_session_is_joined(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), FALSE);
	return self->joined;
}

/**
 * matrix_rtc_session_get_own_member_id:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none) (nullable): our member id while joined
 */
const gchar *
matrix_rtc_session_get_own_member_id(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return self->member_id;
}

/**
 * matrix_rtc_session_get_own_event_id:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none) (nullable): the event id of our latest
 *   published membership
 */
const gchar *
matrix_rtc_session_get_own_event_id(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return self->own_event_id;
}

/**
 * matrix_rtc_session_get_own_livekit_identity:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none) (nullable): the LiveKit identity we appear
 *   under while joined
 */
const gchar *
matrix_rtc_session_get_own_livekit_identity(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return self->identity;
}

/**
 * matrix_rtc_session_get_own_transport:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none) (nullable): the transport we published
 */
MatrixRtcTransport *
matrix_rtc_session_get_own_transport(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return self->own_transport;
}

/**
 * matrix_rtc_session_get_proposed_transport:
 * @self: a #MatrixRtcSession
 *
 * The transport the call's other members propose.  With legacy
 * memberships this is `oldest_membership` focus selection: the first
 * preferred transport of the oldest live member that names one
 * (ourselves if we are the oldest).  Any room member chooses what their
 * membership names (and can backdate it to look oldest), so this is only
 * a proposal: matrix_rtc_session_get_active_transport() uses it only if
 * matrix_rtc_session_is_transport_trusted() says so.  A transport from a
 * room event is https only (never plain http, never loopback).
 *
 * Returns: (transfer none) (nullable): the proposed transport, or %NULL
 *   (sticky memberships, or no member names one)
 */
MatrixRtcTransport *
matrix_rtc_session_get_proposed_transport(
	MatrixRtcSession *self
){
	guint i;
	guint n;

	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	if (self->kind != MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE)
		return NULL;
	n = g_list_model_get_n_items(G_LIST_MODEL(self->memberships));
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRtcMembership) membership = NULL;
		GPtrArray *foci;

		membership = g_list_model_get_item(G_LIST_MODEL(self->memberships), i);
		foci = matrix_rtc_membership_get_foci_preferred(membership);
		if (matrix_rtc_membership_get_kind(membership) == MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE &&
		    g_strcmp0(matrix_rtc_membership_get_focus_selection(membership), "multi_sfu") != 0 &&
		    foci->len > 0 &&
		    g_strcmp0(matrix_rtc_transport_get_transport_type(g_ptr_array_index(foci, 0)),
		              MATRIX_RTC_TRANSPORT_LIVEKIT) == 0)
			return g_ptr_array_index(foci, 0);   /* the membership keeps a reference */
	}
	return NULL;
}

/**
 * matrix_rtc_session_is_transport_trusted:
 * @self: a #MatrixRtcSession
 * @transport: a transport
 *
 * Whether our OpenID token (legacy `livekit`) may be sent to @transport
 * and its SFU used: it is our own transport (the one we joined with,
 * from the application or our homeserver), names the same JWT service
 * or SFU, or its JWT service was accepted with
 * matrix_rtc_session_trust_transport().
 *
 * Returns: %TRUE if @transport is trusted
 */
gboolean
matrix_rtc_session_is_transport_trusted(
	MatrixRtcSession   *self,
	MatrixRtcTransport *transport
){
	const gchar *service;
	guint i;

	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), FALSE);
	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(transport), FALSE);
	if (transport == self->own_transport)
		return TRUE;
	service = matrix_rtc_transport_get_livekit_service_url(transport);
	if (self->own_transport != NULL)
	{
		if (service != NULL)
		{
			if (matrix_rtc_service_url_equal(service,
			                                 matrix_rtc_transport_get_livekit_service_url(self->own_transport)))
				return TRUE;
		}
		else if (matrix_rtc_service_url_equal(matrix_rtc_transport_get_url(transport),
		                                      matrix_rtc_transport_get_url(self->own_transport)))
			return TRUE;
	}
	for (i = 0; service != NULL && i < self->trusted_services->len; i++)
		if (matrix_rtc_service_url_equal(service, g_ptr_array_index(self->trusted_services, i)))
			return TRUE;
	return FALSE;
}

/**
 * matrix_rtc_session_trust_transport:
 * @self: a #MatrixRtcSession
 * @transport: a legacy `livekit` transport, typically
 *   matrix_rtc_session_get_proposed_transport()
 * @error: return location for a #GError
 *
 * Accepts @transport's JWT service for this session, after asking the
 * user: joining then sends our OpenID token (which proves our Matrix id
 * to whoever holds it) to that service and connects to the SFU it names.
 * Only an `https://` service that is not on a loopback host can be
 * accepted (%MATRIX_ERROR_INVALID_ARGUMENT otherwise).  Takes effect for
 * the next join (leave and join again to move a running call).
 *
 * Returns: %TRUE if the service is now trusted
 */
gboolean
matrix_rtc_session_trust_transport(
	MatrixRtcSession   *self,
	MatrixRtcTransport *transport,
	GError            **error
){
	const gchar *service;

	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), FALSE);
	g_return_val_if_fail(MATRIX_RTC_IS_TRANSPORT(transport), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	service = matrix_rtc_transport_get_livekit_service_url(transport);
	if (service == NULL || !matrix_rtc_check_service_url(service, FALSE, FALSE, NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Only an https JWT service on a public host can be trusted");
		return FALSE;
	}
	if (!matrix_rtc_session_is_transport_trusted(self, transport))
		g_ptr_array_add(self->trusted_services, g_strdup(service));
	return TRUE;
}

/**
 * matrix_rtc_session_get_active_transport:
 * @self: a #MatrixRtcSession
 *
 * The SFU the call uses.  With legacy memberships: the proposed transport
 * (matrix_rtc_session_get_proposed_transport(), `oldest_membership`) when
 * it is trusted (matrix_rtc_session_is_transport_trusted(): ours, the
 * same service as ours, or accepted by the user), else our own.  A room
 * member's transport is never used automatically: it would receive our
 * OpenID token, and its SFU decides who we hear.  With sticky
 * memberships every member publishes to its own transport; this library
 * connects to ours and documents the multi-SFU subscription gap.
 *
 * Returns: (transfer none) (nullable): the transport to connect to
 */
MatrixRtcTransport *
matrix_rtc_session_get_active_transport(
	MatrixRtcSession *self
){
	MatrixRtcTransport *proposed;

	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	proposed = matrix_rtc_session_get_proposed_transport(self);
	if (proposed == NULL || !matrix_rtc_session_is_transport_trusted(self, proposed))
		return self->own_transport;
	/* the same service as ours: keep our own object (and its origin) */
	if (self->own_transport != NULL &&
	    matrix_rtc_service_url_equal(matrix_rtc_transport_get_livekit_service_url(proposed),
	                                 matrix_rtc_transport_get_livekit_service_url(self->own_transport)))
		return self->own_transport;
	return proposed;
}

/**
 * matrix_rtc_session_get_delayed_leave_id:
 * @self: a #MatrixRtcSession
 *
 * Returns: (transfer none) (nullable): the MSC4140 delay id of our
 *   scheduled leave, or %NULL if the server does not support delayed
 *   events (or we are not joined)
 */
const gchar *
matrix_rtc_session_get_delayed_leave_id(
	MatrixRtcSession *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	return self->joined ? self->delay_id : NULL;
}

/* ── Building our membership ─────────────────────────────────────────── */

/* The join content in the session's format. */
static JsonObject *
build_join_content(
	MatrixRtcSession *self
){
	JsonObject *content;
	JsonObject *transport;

	content = json_object_new();
	transport = matrix_rtc_transport_to_json(self->own_transport);
	if (self->kind == MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE)
	{
		JsonObject *focus;
		JsonArray *foci;
		gint64 now;

		now = matrix_rtc_now_ms();
		json_object_set_string_member(content, "application", self->application);
		json_object_set_string_member(content, "call_id", self->call_id);
		json_object_set_string_member(content, "scope", "m.room");
		json_object_set_string_member(content, "device_id", matrix_client_get_device_id(self->client));
		json_object_set_string_member(content, "membershipID", self->member_id);
		/* created_ts stays pinned to the first join (oldest_membership
		 * order); expires grows so the membership outlives the call. */
		json_object_set_int_member(content, "created_ts", self->created_ts);
		json_object_set_int_member(content, "expires", (now - self->created_ts) + self->lifetime_ms);
		if (self->game != NULL)
			json_object_set_object_member(content, MATRIX_RTC_APPLICATION_GAME,
			                              matrix_rtc_game_details_to_json(self->game));
		else
			json_object_set_string_member(content, "m.call.intent", matrix_rtc_call_intent_to_string(self->intent));
		focus = json_object_new();
		json_object_set_string_member(focus, "type", MATRIX_RTC_TRANSPORT_LIVEKIT);
		json_object_set_string_member(focus, "focus_selection", "oldest_membership");
		json_object_set_object_member(content, "focus_active", focus);
		json_object_set_string_member(transport, "livekit_alias", matrix_room_get_room_id(self->room));
		foci = json_array_new();
		json_array_add_object_element(foci, transport);
		json_object_set_array_member(content, "foci_preferred", foci);
	}
	else
	{
		JsonObject *application;
		JsonObject *member;
		JsonObject *transports;
		JsonArray *published;
		JsonArray *can;

		json_object_set_string_member(content, "slot_id", self->slot_id);
		application = json_object_new();
		json_object_set_string_member(application, "type", self->application);
		if (self->game != NULL)
			json_object_set_object_member(application, MATRIX_RTC_APPLICATION_GAME,
			                              matrix_rtc_game_details_to_json(self->game));
		else
			json_object_set_string_member(application, "m.call.intent", matrix_rtc_call_intent_to_string(self->intent));
		json_object_set_object_member(content, "application", application);
		member = json_object_new();
		json_object_set_string_member(member, "id", self->member_id);
		json_object_set_string_member(member, "membership", "join");
		json_object_set_object_member(content, "member", member);
		json_object_set_string_member(content, "msc4354_sticky_key", self->member_id);
		transports = json_object_new();
		published = json_array_new();
		json_array_add_object_element(published, transport);
		json_object_set_array_member(transports, "published", published);
		can = json_array_new();
		json_array_add_string_element(can, MATRIX_RTC_TRANSPORT_M_LIVEKIT);
		json_array_add_string_element(can, MATRIX_RTC_TRANSPORT_LIVEKIT);
		json_object_set_array_member(transports, "can_subscribe", can);
		json_object_set_object_member(content, "transports", transports);
	}
	return content;
}

/* The leave content; @code is the sticky leave_reason. */
static JsonObject *
build_leave_content(
	MatrixRtcSession *self,
	const gchar      *code
){
	JsonObject *content;
	JsonObject *member;
	JsonObject *reason;

	content = json_object_new();
	if (self->kind == MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE)
		return content;   /* {} */
	json_object_set_string_member(content, "slot_id", self->slot_id);
	member = json_object_new();
	json_object_set_string_member(member, "id", self->member_id);
	json_object_set_string_member(member, "membership", "leave");
	json_object_set_object_member(content, "member", member);
	json_object_set_string_member(content, "msc4354_sticky_key", self->member_id);
	reason = json_object_new();
	json_object_set_string_member(reason, "code", code);
	json_object_set_object_member(content, "leave_reason", reason);
	return content;
}

/* ── Publishing ──────────────────────────────────────────────────────── */

/* A publish that failed for a moment: tried again after 1, 2, 4 and 8
 * seconds, as a send queue would. */
#define PUBLISH_RETRIES   (4)
#define PUBLISH_RETRY_MS  (1000u)

typedef enum
{
	PUBLISH_JOIN,
	PUBLISH_LEAVE,
	PUBLISH_DELAYED_LEAVE
} PublishWhat;

typedef struct
{
	MatrixRtcSession *self;
	PublishWhat       what;
	gchar            *type;      /* wire type (m.room.encrypted if encrypted) */
	JsonObject       *content;   /* wire content */
	gchar            *txn;       /* the same for every try */
	guint             tries;     /* failed ones */
	gboolean          encrypt;   /* still to be encrypted */
	gboolean          upkeep;    /* of a republish: not sent once we leave */
	gboolean          perhaps;   /* sent, and not known to be refused: the server may act on it */
} PublishData;

static void
publish_data_free(
	gpointer data
){
	PublishData *p;

	p = data;
	g_free(p->type);
	g_free(p->txn);
	g_clear_pointer(&p->content, json_object_unref);
	g_free(p);
}

static void publish_again(GTask *task);

/* Whether a publish that failed with @error is tried again: nothing else
 * would (no send queue is behind it), and a join that fails is a call
 * that does not start. */
static gboolean
may_try_again(
	PublishData  *p,
	const GError *error
){
	return p->tries < PUBLISH_RETRIES &&
	       (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED) ||
	        (p->encrypt && g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_HTTP)));
}

static void
on_published(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	PublishData *p;
	JsonObject *body;
	guint status;

	task = user_data;
	p = g_task_get_task_data(task);
	error = NULL;
	status = 0;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, &status, &error);
	p->perhaps = status < 400 || status >= 500;
	if (root == NULL)
	{
		/* Behind a rate limit the transport would try again by itself,
		 * whether we left meanwhile or not. */
		if (p->upkeep && g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_LIMIT_EXCEEDED) &&
		    may_try_again(p, error) && !g_cancellable_is_cancelled(g_task_get_cancellable(task)))
		{
			g_error_free(error);
			publish_again(g_steal_pointer(&task));
			return;
		}
		g_task_return_error(task, error);
		return;
	}
	body = JSON_NODE_HOLDS_OBJECT(root) ? json_node_get_object(root) : NULL;
	if (p->what == PUBLISH_DELAYED_LEAVE)
	{
		const gchar *delay_id;

		delay_id = matrix_rtc_json_string(body, "delay_id");
		if (!matrix_rtc_is_bounded_string(delay_id, MATRIX_RTC_MAX_ID_LEN))
		{
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
			                        "The server answered a delayed event without a delay_id");
			return;
		}
		g_task_return_pointer(task, g_strdup(delay_id), g_free);
		return;
	}
	g_task_return_pointer(task, g_strdup(matrix_id_is_valid_event_id(matrix_rtc_json_string(body, "event_id")) ?
	                                     matrix_rtc_json_string(body, "event_id") : NULL), g_free);
}

/* Sends the prepared (possibly encrypted) event. */
static void
publish_send(
	GTask *task
){
	g_autoptr(GHashTable) query = NULL;
	g_autoptr(JsonNode) body = NULL;
	g_autofree gchar *room = NULL;
	g_autofree gchar *type = NULL;
	g_autofree gchar *path = NULL;
	PublishData *p;
	MatrixRtcSession *self;

	p = g_task_get_task_data(task);
	self = p->self;
	if (p->upkeep && g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	if (p->txn == NULL)
		p->txn = matrix_http_new_transaction_id();
	query = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, g_free);
	room = matrix_http_escape_path_segment(matrix_room_get_room_id(self->room));
	type = matrix_http_escape_path_segment(p->type);
	if (self->kind == MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE)
	{
		g_autofree gchar *key = NULL;

		key = matrix_http_escape_path_segment(self->state_key);
		path = g_strconcat("/_matrix/client/v3/rooms/", room, "/state/", type, "/", key, NULL);
		if (p->what == PUBLISH_DELAYED_LEAVE)
			g_hash_table_insert(query, (gpointer)DELAY_PARAM, g_strdup_printf("%u", self->delay_ms));
		body = matrix_rtc_json_node(p->content);
	}
	else if (p->what == PUBLISH_DELAYED_LEAVE)
	{
		/* A delayed sticky event needs the body-based MSC4140 endpoint. */
		JsonObject *wrapper;

		path = g_strconcat(DELAYED_PREFIX "/rooms/", room, "/delayed_event/", type, "/", p->txn, NULL);
		wrapper = json_object_new();
		json_object_set_int_member(wrapper, "delay_ms", self->delay_ms);
		json_object_set_object_member(wrapper, "content", json_object_ref(p->content));
		json_object_set_int_member(wrapper, STICKY_PARAM, self->sticky_ms);
		body = json_node_new(JSON_NODE_OBJECT);
		json_node_take_object(body, wrapper);
	}
	else
	{
		path = g_strconcat("/_matrix/client/v3/rooms/", room, "/send/", type, "/", p->txn, NULL);
		g_hash_table_insert(query, (gpointer)STICKY_PARAM, g_strdup_printf("%" G_GINT64_FORMAT, self->sticky_ms));
		body = matrix_rtc_json_node(p->content);
	}
	/* A request of the upkeep is not cancelled: the server may have it
	 * already, and act on it after the leave.  The leave waits for it. */
	self->upkeep_sending = self->upkeep_sending || p->upkeep;
	p->perhaps = TRUE;
	matrix_http_request_async(matrix_client_get_http(self->client), "PUT", path, query, body,
	                          p->upkeep ? MATRIX_HTTP_FLAG_NO_RETRY : MATRIX_HTTP_FLAG_NONE,
	                          p->upkeep ? NULL : g_task_get_cancellable(task), on_published, task);
}

static void publish_encrypt(GTask *task);

static gboolean
on_publish_again(
	gpointer user_data
){
	GTask *task = user_data;
	PublishData *p = g_task_get_task_data(task);

	if (g_task_return_error_if_cancelled(task))
		g_object_unref(task);
	else if (p->encrypt)
		publish_encrypt(task);
	else
		publish_send(task);
	return G_SOURCE_REMOVE;
}

/* Tries @task (taken) again: after a second, then two, four and eight. */
static void
publish_again(
	GTask *task
){
	PublishData *p = g_task_get_task_data(task);

	if (p->upkeep)
		p->self->upkeep_sending = FALSE;
	matrix_timeout_add(matrix_context_of(G_OBJECT(p->self)), PUBLISH_RETRY_MS << p->tries, on_publish_again, task);
	p->tries++;
}

static void
on_encrypted(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	GError *error;
	PublishData *p;
	JsonObject *encrypted;

	task = user_data;
	p = g_task_get_task_data(task);
	error = NULL;
	encrypted = matrix_encryptor_encrypt_finish(MATRIX_ENCRYPTOR(source), result, &error);
	if (encrypted == NULL && may_try_again(p, error))
	{
		g_debug("MatrixRTC: could not encrypt our membership yet: %s", error->message);
		g_error_free(error);
		publish_again(task);
		return;
	}
	if (encrypted == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	g_free(p->type);
	p->type = g_strdup("m.room.encrypted");
	json_object_unref(p->content);
	p->content = encrypted;
	p->encrypt = FALSE;
	publish_send(task);
}

/* Encrypts the event of @task, then sends it. */
static void
publish_encrypt(
	GTask *task
){
	PublishData *p = g_task_get_task_data(task);
	MatrixEncryptor *encryptor;

	encryptor = matrix_client_get_encryptor(p->self->client);
	if (encryptor == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "The room is encrypted but the client has no encryptor");
		g_object_unref(task);
		return;
	}
	matrix_encryptor_encrypt_async(encryptor, p->self->room, p->type, p->content, g_task_get_cancellable(task),
	                               on_encrypted, task);
}

/* Publishes @content (taken) as our join/leave/delayed leave.  Sticky
 * events in an encrypted room are Megolm-encrypted first; state events
 * cannot be encrypted.  A publish on self->upkeep is a republish. */
static void
publish(
	MatrixRtcSession    *self,
	PublishWhat          what,
	JsonObject          *content,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	PublishData *p;

	task = g_task_new(self, cancellable, callback, user_data);
	p = g_new0(PublishData, 1);
	p->self = self;
	p->what = what;
	p->type = g_strdup(self->kind == MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE ? MATRIX_RTC_LEGACY_MEMBER_TYPE
	                                                                          : MATRIX_RTC_MEMBER_TYPE);
	p->content = content;
	p->upkeep = cancellable != NULL && cancellable == self->upkeep;
	p->encrypt = self->kind == MATRIX_RTC_MEMBERSHIP_KIND_STICKY && matrix_room_is_encrypted(self->room);
	g_task_set_task_data(task, p, publish_data_free);
	/* a delay_id that came although we left is needed, to cancel it */
	g_task_set_check_cancellable(task, !p->upkeep);
	if (p->encrypt)
		publish_encrypt(task);
	else
		publish_send(task);
}

static gchar *
publish_finish(
	MatrixRtcSession *self,
	GAsyncResult     *result,
	GError          **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Delayed leave upkeep ────────────────────────────────────────────── */

/* A refresh that failed for good is repeated after this. */
#define REFRESH_AGAIN_US (G_GINT64_CONSTANT(30) * G_USEC_PER_SEC)

static void schedule_upkeep(MatrixRtcSession *self);
static void leave_now(MatrixRtcSession *self, GTask *task);
static void forget_delayed_leave(MatrixRtcSession *self, const gchar *delay_id);

/* A step of a republish ended with @result.  Returns whether the
 * republish goes on; else we left, and the leave that waited for this
 * step goes out now. */
static gboolean
upkeep_goes_on(
	MatrixRtcSession *self,
	GAsyncResult     *result
){
	/* of an earlier join, given up when we left it */
	if (g_task_get_cancellable(G_TASK(result)) != self->upkeep)
		return FALSE;
	self->upkeep_sending = FALSE;
	if (!g_cancellable_is_cancelled(self->upkeep))
		return TRUE;
	if (self->leave_waiting != NULL)
	{
		g_source_destroy(self->leave_wait);
		g_clear_pointer(&self->leave_wait, g_source_unref);
		leave_now(self, g_steal_pointer(&self->leave_waiting));
	}
	return FALSE;
}

static void
on_republished(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixRtcSession *self;
	g_autoptr(GError) error = NULL;
	gchar *event_id;

	self = MATRIX_RTC_SESSION(source);
	event_id = publish_finish(self, result, &error);
	if (!upkeep_goes_on(self, result))
	{
		g_free(event_id);
		return;
	}
	self->republishing = FALSE;
	if (error != NULL)
	{
		g_debug("MatrixRTC: could not refresh our membership: %s", error->message);
		self->refresh_again_us = g_get_monotonic_time() + REFRESH_AGAIN_US;
		g_free(event_id);
		return;
	}
	if (event_id != NULL)
	{
		g_free(self->own_event_id);
		self->own_event_id = event_id;
	}
}

/* The new delayed leave of a republish is in place (or not supported):
 * now the join. */
static void
on_republish_delay(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixRtcSession *self;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *delay_id = NULL;

	self = MATRIX_RTC_SESSION(source);
	delay_id = publish_finish(self, result, &error);
	/* also when we left: the leave cancels it, unless it is over */
	if (g_task_get_cancellable(G_TASK(result)) != self->upkeep)
		forget_delayed_leave(self, delay_id);
	else if (self->delay_id == NULL)
		self->delay_id = g_steal_pointer(&delay_id);
	if (!upkeep_goes_on(self, result))
		return;
	if (error != NULL)
		g_debug("MatrixRTC: could not schedule the delayed leave: %s", error->message);
	publish(self, PUBLISH_JOIN, build_join_content(self), self->upkeep, on_republished, NULL);
}

/* Publishes our join again (refresh, or after the delayed leave fired),
 * first scheduling a new delayed leave when we have none; one at a time. */
static void
republish(
	MatrixRtcSession *self
){
	if (!self->joined || self->republishing)
		return;
	self->republishing = TRUE;
	self->refresh_again_us = 0;
	if (self->delay_id == NULL)
		publish(self, PUBLISH_DELAYED_LEAVE, build_leave_content(self, "delayed_leave"), self->upkeep,
		        on_republish_delay, NULL);
	else
		publish(self, PUBLISH_JOIN, build_join_content(self), self->upkeep, on_republished, NULL);
}

static void
on_restarted(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixRtcSession *self;
	g_autoptr(GError) error = NULL;

	if (matrix_client_update_delayed_event_finish(MATRIX_CLIENT(source), result, &error) ||
	    g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
		return;
	self = MATRIX_RTC_SESSION(user_data);
	if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		/* The delayed leave already fired: we look gone to everyone.
		 * Publish again with a fresh delayed leave. */
		g_clear_pointer(&self->delay_id, g_free);
		self->refresh_again_us = 1;   /* if one is under way, after it */
		republish(self);
	}
	else
		g_debug("MatrixRTC: restarting the delayed leave failed: %s", error->message);
}

/* Restarts or cancels our delayed leave (the shared MSC4140 management
 * call, matrix-delayed-events.c), never retried behind a rate limit:
 * the upkeep timer tries again in a few seconds anyway. */
static void
delayed_action(
	MatrixRtcSession    *self,
	MatrixDelayedAction  action,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	matrix_client_update_delayed_event_internal(self->client, self->delay_id, action, MATRIX_HTTP_FLAG_NO_RETRY,
	                                            cancellable, callback, user_data);
}

/* Lets go of @delay_id, the delayed leave of a membership that is over.
 * It ends what may be left of that one, so it stays on the server; but
 * for a state event it would end the next membership too. */
static void
forget_delayed_leave(
	MatrixRtcSession *self,
	const gchar      *delay_id
){
	if (delay_id != NULL && self->kind == MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE)
		matrix_client_update_delayed_event_internal(self->client, delay_id, MATRIX_DELAYED_ACTION_CANCEL,
		                                            MATRIX_HTTP_FLAG_NONE, NULL, NULL, NULL);
}

static gboolean
on_restart_timer(
	gpointer user_data
){
	MatrixRtcSession *self;

	self = user_data;
	/* Without a delayed leave (unsupported) only the refresh runs. */
	if (self->delay_id != NULL && !self->republishing)
		delayed_action(self, MATRIX_DELAYED_ACTION_RESTART, self->upkeep, on_restarted, self);
	if (self->refresh_again_us != 0 && g_get_monotonic_time() >= self->refresh_again_us)
		republish(self);
	return G_SOURCE_CONTINUE;
}

static gboolean
on_refresh_timer(
	gpointer user_data
){
	republish(MATRIX_RTC_SESSION(user_data));
	return G_SOURCE_CONTINUE;
}

static void
schedule_upkeep(
	MatrixRtcSession *self
){
	gint64 lifetime;

	stop_timers(self);
	self->restart_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), self->restart_ms, on_restart_timer, self);
	/* Refresh at a third of a sticky duration, three quarters of a state
	 * membership's lifetime. */
	lifetime = self->kind == MATRIX_RTC_MEMBERSHIP_KIND_STICKY ? self->sticky_ms / 3 : self->lifetime_ms * 3 / 4;
	self->refresh_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), (guint)CLAMP(lifetime, 100, G_MAXINT), on_refresh_timer, self);
}

/* ── Join ────────────────────────────────────────────────────────────── */

typedef struct
{
	MatrixRtcCallIntent  intent;
	GPtrArray           *transports;   /* nullable: to be discovered */
} JoinData;

static void
join_data_free(
	gpointer data
){
	JoinData *j;

	j = data;
	g_clear_pointer(&j->transports, g_ptr_array_unref);
	g_free(j);
}

/*
 * take_back_join:
 *
 * A join we gave up on, or got no clear answer to, may be in the room, and
 * no delayed leave is there to end it (a server without MSC4140): we would
 * be shown in the call until the membership expires, in hours.  So our
 * leave is sent, once.  A join that comes meanwhile waits for it, as after
 * any leave.
 */
static void
take_back_join(
	MatrixRtcSession *self
){
	self->leaving = TRUE;
	leave_now(self, g_task_new(self, NULL, NULL, NULL));
}

static void
on_join_published(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	MatrixRtcSession *self;
	GError *error;
	gchar *event_id;

	task = user_data;
	self = MATRIX_RTC_SESSION(source);
	error = NULL;
	event_id = publish_finish(self, result, &error);
	if (error != NULL)
	{
		/* Refused, there is nothing to leave.  Else (cancelled, the answer
		 * lost, a 5xx) the server may show us as joined: the delayed leave,
		 * no longer restarted, ends that. */
		if (((PublishData *)g_task_get_task_data(G_TASK(result)))->perhaps)
		{
			if (self->delay_id == NULL)
				take_back_join(self);
		}
		else if (self->delay_id != NULL)
		{
			delayed_action(self, MATRIX_DELAYED_ACTION_CANCEL, NULL, NULL, NULL);
			g_clear_pointer(&self->delay_id, g_free);
		}
		g_free(event_id);
		g_task_return_error(task, error);
		return;
	}
	g_free(self->own_event_id);
	self->own_event_id = event_id;
	self->joined = TRUE;
	/* its own: what an earlier join left behind stays cancelled */
	if (self->upkeep != NULL)
		g_cancellable_cancel(self->upkeep);
	g_clear_object(&self->upkeep);
	self->upkeep = g_cancellable_new();
	self->republishing = FALSE;
	self->refresh_again_us = 0;
	schedule_upkeep(self);
	if (self->own_wiped)
	{
		self->own_wiped = FALSE;
		republish(self);
	}
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_JOINED]);
	matrix_rtc_session_refresh(self);
	g_task_return_boolean(task, TRUE);
}

static void
on_join_delay_scheduled(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixRtcSession *self;
	g_autoptr(GError) error = NULL;
	gchar *delay_id;

	task = user_data;
	self = MATRIX_RTC_SESSION(source);
	delay_id = publish_finish(self, result, &error);
	if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
	{
		g_task_return_error(task, g_steal_pointer(&error));
		g_object_unref(task);
		return;
	}
	/* No delayed events on this server: join anyway (the membership's
	 * expiry is then the only cleanup if we vanish). */
	if (delay_id == NULL)
		g_debug("MatrixRTC: no delayed leave: %s", error->message);
	forget_delayed_leave(self, self->delay_id);
	g_free(self->delay_id);
	self->delay_id = delay_id;
	publish(self, PUBLISH_JOIN, build_join_content(self), g_task_get_cancellable(task), on_join_published, task);
}

/* Picks our transport and identity, then schedules the delayed leave. */
static void
join_with_transports(
	GTask     *task,
	GPtrArray *transports
){
	MatrixRtcSession *self;
	JoinData *j;
	MatrixRtcTransport *chosen;
	guint i;

	self = g_task_get_source_object(task);
	j = g_task_get_task_data(task);
	chosen = NULL;
	/* Legacy memberships need a JWT-service transport; sticky ones
	 * prefer an m.livekit one. */
	for (i = 0; transports != NULL && i < transports->len && chosen == NULL; i++)
	{
		MatrixRtcTransport *t;

		t = g_ptr_array_index(transports, i);
		if (self->kind == MATRIX_RTC_MEMBERSHIP_KIND_STICKY ? matrix_rtc_transport_uses_hashed_identity(t)
		                                                    : !matrix_rtc_transport_uses_hashed_identity(t))
			chosen = t;
	}
	if (chosen == NULL && self->kind == MATRIX_RTC_MEMBERSHIP_KIND_STICKY && transports != NULL &&
	    transports->len > 0)
		chosen = g_ptr_array_index(transports, 0);
	if (chosen == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "The homeserver advertises no usable MatrixRTC transport");
		g_object_unref(task);
		return;
	}
	if (self->call_id == NULL || (matrix_rtc_session_is_game_internal(self) && self->game == NULL))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not one session to join");
		g_object_unref(task);
		return;
	}
	g_set_object(&self->own_transport, chosen);
	self->intent = j->intent;
	self->created_ts = matrix_rtc_now_ms();
	self->own_seen = FALSE;
	self->own_wiped = FALSE;
	g_free(self->member_id);
	g_free(self->identity);
	g_free(self->state_key);
	if (self->kind == MATRIX_RTC_MEMBERSHIP_KIND_LEGACY_STATE)
	{
		self->member_id = g_strconcat(matrix_client_get_user_id(self->client), ":",
		                              matrix_client_get_device_id(self->client), NULL);
		self->identity = g_strdup(self->member_id);
		self->state_key = g_strconcat("_", matrix_client_get_user_id(self->client), "_",
		                              matrix_client_get_device_id(self->client), "_", self->application, NULL);
		if (matrix_rtc_session_is_game_internal(self))
		{
			g_autofree gchar *prefix = g_steal_pointer(&self->state_key);

			/* a new name on the SFU each time: nobody takes what we send
			 * now for a part of what we sent before */
			g_free(self->member_id);
			g_free(self->identity);
			self->member_id = matrix_rtc_random_hex(16);
			self->identity = matrix_rtc_hash_member_identity_internal(matrix_client_get_user_id(self->client),
				matrix_client_get_device_id(self->client), self->member_id);
			self->state_key = g_strconcat(prefix, "_", self->call_id, NULL);
			if (strlen(self->state_key) > MAX_STATE_KEY_LEN)
			{
				g_clear_pointer(&self->state_key, g_free);
				g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
				                        "The id of the game session is too long for this account's name");
				g_object_unref(task);
				return;
			}
		}
	}
	else
	{
		/* A fresh member id per join (MSC4143). */
		self->member_id = matrix_rtc_random_hex(16);
		self->state_key = NULL;
		self->identity = matrix_rtc_transport_uses_hashed_identity(chosen)
			? matrix_rtc_hash_identity(matrix_client_get_user_id(self->client), self->member_id)
			: matrix_rtc_session_is_game_internal(self)
			? matrix_rtc_hash_member_identity_internal(matrix_client_get_user_id(self->client),
			                                           matrix_client_get_device_id(self->client), self->member_id)
			: g_strconcat(matrix_client_get_user_id(self->client), ":", matrix_client_get_device_id(self->client),
			              NULL);
	}
	publish(self, PUBLISH_DELAYED_LEAVE, build_leave_content(self, "delayed_leave"), g_task_get_cancellable(task),
	        on_join_delay_scheduled, task);
}

static void
on_join_discovered(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	g_autoptr(GPtrArray) transports = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	transports = matrix_rtc_discover_transports_finish(MATRIX_CLIENT(source), result, &error);
	if (transports == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	join_with_transports(task, transports);
}

/* Starts the join @task (taken). */
static void
start_join(
	GTask *task
){
	MatrixRtcSession *self = g_task_get_source_object(task);
	JoinData *j = g_task_get_task_data(task);

	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	if (self->joined)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Already joined");
		g_object_unref(task);
		return;
	}
	if (matrix_client_get_user_id(self->client) == NULL || matrix_client_get_device_id(self->client) == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The client is not logged in");
		g_object_unref(task);
		return;
	}
	if (j->transports != NULL)
		join_with_transports(task, j->transports);
	else
		matrix_rtc_discover_transports_async(self->client, g_task_get_cancellable(task), on_join_discovered, task);
}

/**
 * matrix_rtc_session_join_async:
 * @self: a #MatrixRtcSession
 * @intent: audio or video
 * @transports: (nullable) (element-type MatrixRtcTransport): the
 *   transports to choose ours from, or %NULL to discover the homeserver's
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Publishes our membership: schedules an MSC4140 delayed leave (if the
 * server supports it), then sends the join in the session's
 * #MatrixRtcSession:membership-kind.  While joined the delayed leave is
 * restarted and the membership refreshed automatically.  A join while an
 * earlier leave is still being published starts after it.
 */
void
matrix_rtc_session_join_async(
	MatrixRtcSession    *self,
	MatrixRtcCallIntent  intent,
	GPtrArray           *transports,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	JoinData *j;

	g_return_if_fail(MATRIX_RTC_IS_SESSION(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_session_join_async);
	j = g_new0(JoinData, 1);
	j->intent = intent;
	j->transports = transports != NULL ? g_ptr_array_ref(transports) : NULL;
	g_task_set_task_data(task, j, join_data_free);
	/* Our leave names the membership it ends, and for a state event that
	 * is the one we are about to publish: first the one, then the other. */
	if (self->leaving)
		g_queue_push_tail(&self->joins, task);
	else
		start_join(task);
}

/**
 * matrix_rtc_session_join_finish:
 * @self: a #MatrixRtcSession
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE once our membership is published
 */
gboolean
matrix_rtc_session_join_finish(
	MatrixRtcSession *self,
	GAsyncResult     *result,
	GError          **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Leave ───────────────────────────────────────────────────────────── */

/* The leave of @task (taken) is over, with @error (taken) or without. */
static void
leave_done(
	MatrixRtcSession *self,
	GTask            *task,
	GError           *error
){
	self->leaving = FALSE;
	if (error != NULL)
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
	g_object_unref(task);
	/* the joins that came meanwhile; the callback may have left again */
	while (!self->leaving && !g_queue_is_empty(&self->joins))
		start_join(g_queue_pop_head(&self->joins));
}

static void
on_delay_cancelled(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixRtcSession *self;
	g_autoptr(GError) error = NULL;

	task = user_data;
	self = g_task_get_source_object(task);
	/* if it is still there, the next join has to know it */
	if (matrix_client_update_delayed_event_finish(MATRIX_CLIENT(source), result, &error) ||
	    g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
		g_clear_pointer(&self->delay_id, g_free);
	else
		g_debug("MatrixRTC: cancelling the delayed leave failed: %s", error->message);
	leave_done(self, task, NULL);
}

static void
on_leave_published(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixRtcSession *self;
	GTask *task;
	GError *error;

	self = MATRIX_RTC_SESSION(source);
	task = user_data;
	error = NULL;
	g_free(publish_finish(self, result, &error));
	/* The delayed leave stays when our leave is not (cancelled, or
	 * failed), or a refresh nobody waits for any more (self->upkeep is
	 * gone) may come after it: then it ends our membership. */
	if (error != NULL || self->delay_id == NULL || self->upkeep == NULL)
	{
		leave_done(self, task, error);
		return;
	}
	delayed_action(self, MATRIX_DELAYED_ACTION_CANCEL, g_task_get_cancellable(task), on_delay_cancelled, task);
}

/* Publishes the leave of @task (taken), then cancels the delayed one. */
static void
leave_now(
	MatrixRtcSession *self,
	GTask            *task
){
	publish(self, PUBLISH_LEAVE, build_leave_content(self, "leave"), g_task_get_cancellable(task),
	        on_leave_published, task);
}

/* A refresh on its way holds up a leave for at most this. */
#define LEAVE_WAIT_MS (3000)

/* The refresh the leave waits for takes too long, or the leave was
 * cancelled. */
static gboolean
on_leave_waited(
	gpointer user_data
){
	MatrixRtcSession *self;

	self = user_data;
	g_clear_pointer(&self->leave_wait, g_source_unref);
	self->upkeep_sending = FALSE;
	g_clear_object(&self->upkeep);   /* what still comes of it is of no use */
	leave_now(self, g_steal_pointer(&self->leave_waiting));
	return G_SOURCE_REMOVE;
}

/* Lets the leave @task (taken) wait for the refresh on the wire. */
static void
leave_wait(
	MatrixRtcSession *self,
	GTask            *task
){
	self->leave_waiting = task;
	self->leave_wait = g_timeout_source_new(LEAVE_WAIT_MS);
	g_source_set_callback(self->leave_wait, on_leave_waited, self, NULL);
	if (g_task_get_cancellable(task) != NULL)
	{
		g_autoptr(GSource) cancelled = NULL;

		cancelled = g_cancellable_source_new(g_task_get_cancellable(task));
		g_source_set_dummy_callback(cancelled);
		g_source_add_child_source(self->leave_wait, cancelled);
	}
	g_source_attach(self->leave_wait, matrix_context_of(G_OBJECT(self)));
}

/**
 * matrix_rtc_session_leave_async:
 * @self: a #MatrixRtcSession
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Leaves cleanly: stops the upkeep, publishes our leave and cancels the
 * delayed one.  A refresh of our membership that is on its way to the
 * server is waited for first (for a few seconds at most), so that the
 * leave is the last word; one that has not been sent yet is dropped.  When
 * the leave is cancelled or fails, the delayed leave stays on the server
 * and ends our membership soon.  A no-op success when not joined.
 */
void
matrix_rtc_session_leave_async(
	MatrixRtcSession    *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	g_return_if_fail(MATRIX_RTC_IS_SESSION(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_rtc_session_leave_async);
	if (!self->joined)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	stop_timers(self);
	self->leaving = TRUE;
	g_cancellable_cancel(self->upkeep);
	self->joined = FALSE;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_JOINED]);
	if (self->upkeep_sending)
		leave_wait(self, task);
	else
		leave_now(self, task);
}

/**
 * matrix_rtc_session_leave_finish:
 * @self: a #MatrixRtcSession
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE once the leave is published
 */
gboolean
matrix_rtc_session_leave_finish(
	MatrixRtcSession *self,
	GAsyncResult     *result,
	GError          **error
){
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Ringing ─────────────────────────────────────────────────────────── */

/**
 * matrix_rtc_session_send_notification:
 * @self: a #MatrixRtcSession
 * @kind: ring (DMs) or notification (group rooms)
 * @mention_user_ids: (nullable) (array zero-terminated=1): users to ring;
 *   %NULL mentions the whole room
 * @error: return location for a #GError
 *
 * Sends an MSC4075 call notification referencing our membership (join
 * first).  It goes through the room's send queue, encrypted when the
 * room is.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_rtc_session_send_notification(
	MatrixRtcSession          *self,
	MatrixRtcNotificationKind  kind,
	const gchar * const       *mention_user_ids,
	GError                   **error
){
	g_autoptr(JsonObject) content = NULL;

	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	if (!self->joined)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Join the call before ringing");
		return NULL;
	}
	content = matrix_rtc_notification_build_content(kind, self->intent, self->own_event_id, mention_user_ids,
	                                                mention_user_ids == NULL, 0);
	if (matrix_rtc_session_is_game_internal(self))
	{
		json_object_set_string_member(content, "m.call.intent", "game");
		json_object_set_string_member(content, "session_id", self->call_id);
		json_object_set_object_member(content, MATRIX_RTC_APPLICATION_GAME, matrix_rtc_game_details_to_json(self->game));
		return matrix_room_send_event(self->room, MATRIX_RTC_GAME_INVITE_TYPE, content, error);
	}
	return matrix_room_send_event(self->room, MATRIX_RTC_NOTIFICATION_TYPE, content, error);
}

/**
 * matrix_rtc_session_send_decline:
 * @self: a #MatrixRtcSession
 * @notification_event_id: the ring to decline
 * @error: return location for a #GError
 *
 * Sends an MSC4310 decline of a ring.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_rtc_session_send_decline(
	MatrixRtcSession *self,
	const gchar      *notification_event_id,
	GError          **error
){
	g_autoptr(JsonObject) content = NULL;

	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(self), NULL);
	if (!matrix_id_is_valid_event_id(notification_event_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid notification event id");
		return NULL;
	}
	content = matrix_rtc_decline_build_content(notification_event_id);
	return matrix_room_send_event(self->room, MATRIX_RTC_DECLINE_TYPE, content, error);
}
