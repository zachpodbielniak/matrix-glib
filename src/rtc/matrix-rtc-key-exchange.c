/* matrix-rtc-key-exchange.c - MatrixRTC media key distribution over Olm
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Every participant encrypts its media with its own key and hands that
 * key to the other participants' devices as an Olm-encrypted to-device
 * message (`io.element.call.encryption_keys`).  The rules, all enforced
 * here (security-critical; each has a test in tests/test-rtc-keys.c):
 *
 *   sending    only to devices with an active membership of the session,
 *              never to our own device, only Olm-encrypted (the core
 *              machine's application to-device API), only to devices the
 *              trust policy admits (default: cross-signed by their owner
 *              or verified; blocked devices never).
 *   receiving  only through the machine's to-device-decrypted signal (so
 *              only Olm-encrypted keys, with an authenticated sender
 *              device).  A plaintext key is refused and reported.  The
 *              sender and its Olm device must match an active membership:
 *              user and (claimed, for state memberships; decryption-
 *              established, for sticky ones) device; the content must name
 *              our room (and the membership's member id); the key must be
 *              well-formed base64 of 16/32 bytes (32 for MSC4143) at index
 *              0-255; the device must pass the trust policy.  A key that
 *              arrives before its membership is held (bounded, 60 s) and
 *              checked when memberships change, never accepted blindly.
 *   rotation   KEY_ROTATION.md's model: a key expires at creation +
 *              max lifetime; a departure pulls the expiry in to
 *              creation + grace; an arrival while the key is fresh just
 *              gets the key, an arrival once it is stable rotates at once.
 *              A rotation mints index (i + 1) mod 256, sends it to everyone
 *              present and switches our encryption to it after
 *              delay-before-use; the previous key is never handed to a
 *              newcomer.
 *
 * Content formats follow our membership kind: legacy
 * `{keys:{index,key}, member:{id,claimed_device_id}, device_id, room_id,
 * call_id, sent_ts, session}` (16-byte keys, padded base64) or MSC4143
 * `{room_id, member_id, media_key:{index,key}}` (32 bytes, unpadded).
 */

#include "rtc/matrix-rtc-key-exchange.h"
#include "rtc/matrix-rtc-keyring-private.h"
#include "rtc/matrix-rtc-private.h"
#include "e2ee/matrix-crypto-machine-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define DEFAULT_DELAY_BEFORE_USE_MS (5000)
#define DEFAULT_GRACE_MS            (10000)
#define DEFAULT_MAX_LIFETIME_MS     (90 * 60 * 1000)
#define MAX_PENDING                 (64)
#define PENDING_TTL_US              (G_GINT64_CONSTANT(60) * G_USEC_PER_SEC)
/* A key that did not reach a member is sent again after 1, 2, 4, ... and
 * at most 60 seconds, this many times. */
#define RESEND_FIRST_MS             (1000u)
#define RESEND_MAX_MS               (60000u)
#define RESEND_TRIES                (8)

typedef struct
{
	gchar      *sender;
	gchar      *device_id;
	JsonObject *content;    /* private copy; wiped */
	gint64      received;   /* monotonic us */
} Pending;

struct _MatrixRtcKeyExchange
{
	GObject               parent_instance;

	MatrixRtcSession     *session;
	MatrixRtcKeyring     *keyring;
	MatrixRtcDeviceTrust  trust;
	guint                 delay_before_use_ms;
	guint                 grace_ms;
	guint                 max_lifetime_ms;
	gulong                memberships_handler;
	gulong                to_device_handler;
	gulong                cleartext_handler;
	gboolean              running;

	/* Our key. */
	guint8                key[MATRIX_RTC_MEDIA_KEY_LEN];
	gsize                 key_len;
	gint                  index;
	gint64                created;    /* monotonic ms */
	gint64                expiry;     /* monotonic ms */
	guint                 rotations;
	guint                 rotation_source;
	guint                 use_source;
	guint                 serial;        /* counts our keys; a send names the one it carries */
	GHashTable           *owed;          /* participation: members our key has not reached */
	guint                 resend_source;
	guint                 resends;       /* tries since the last new key or member */
	GHashTable           *shared_with;   /* participation -> identity: members we know */
	GHashTable           *also_known;    /* participation -> a legacy member's hashed identity */
	GQueue                pending;
	gboolean              querying;
};

enum
{
	PROP_0,
	PROP_DEVICE_TRUST,
	PROP_DELAY_BEFORE_USE_MS,
	PROP_GRACE_PERIOD_MS,
	PROP_MAX_KEY_LIFETIME_MS,
	N_PROPS
};

enum
{
	SIGNAL_KEY_RECEIVED,
	SIGNAL_KEY_SENT,
	SIGNAL_SECURITY_WARNING,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcKeyExchange, matrix_rtc_key_exchange, G_TYPE_OBJECT)

static void
pending_free(
	gpointer data
){
	Pending *p;

	p = data;
	g_free(p->sender);
	g_free(p->device_id);
	matrix_rtc_json_wipe(p->content);
	json_object_unref(p->content);
	g_free(p);
}

static void
warn(
	MatrixRtcKeyExchange *self,
	gint                  code,
	const gchar          *message
){
	g_autoptr(GError) error = NULL;

	error = g_error_new_literal(MATRIX_ERROR, code, message);
	g_debug("MatrixRTC: %s", message);
	g_signal_emit(self, signals[SIGNAL_SECURITY_WARNING], 0, error);
}

static void
matrix_rtc_key_exchange_dispose(
	GObject *object
){
	MatrixRtcKeyExchange *self;

	self = MATRIX_RTC_KEY_EXCHANGE(object);
	matrix_rtc_key_exchange_stop(self);
	matrix_context_release(object);
	g_clear_object(&self->session);
	g_clear_object(&self->keyring);
	G_OBJECT_CLASS(matrix_rtc_key_exchange_parent_class)->dispose(object);
}

static void
matrix_rtc_key_exchange_finalize(
	GObject *object
){
	MatrixRtcKeyExchange *self;

	self = MATRIX_RTC_KEY_EXCHANGE(object);
	matrix_secure_wipe(self->key, sizeof self->key);
	g_hash_table_unref(self->shared_with);
	g_hash_table_unref(self->also_known);
	g_hash_table_unref(self->owed);
	g_queue_clear_full(&self->pending, pending_free);
	G_OBJECT_CLASS(matrix_rtc_key_exchange_parent_class)->finalize(object);
}

static void
matrix_rtc_key_exchange_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRtcKeyExchange *self;

	self = MATRIX_RTC_KEY_EXCHANGE(object);
	switch (prop_id)
	{
	case PROP_DEVICE_TRUST:
		g_value_set_enum(value, self->trust);
		break;
	case PROP_DELAY_BEFORE_USE_MS:
		g_value_set_uint(value, self->delay_before_use_ms);
		break;
	case PROP_GRACE_PERIOD_MS:
		g_value_set_uint(value, self->grace_ms);
		break;
	case PROP_MAX_KEY_LIFETIME_MS:
		g_value_set_uint(value, self->max_lifetime_ms);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_rtc_key_exchange_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixRtcKeyExchange *self;

	self = MATRIX_RTC_KEY_EXCHANGE(object);
	switch (prop_id)
	{
	case PROP_DEVICE_TRUST:
		self->trust = g_value_get_enum(value);
		break;
	case PROP_DELAY_BEFORE_USE_MS:
		self->delay_before_use_ms = g_value_get_uint(value);
		break;
	case PROP_GRACE_PERIOD_MS:
		self->grace_ms = g_value_get_uint(value);
		break;
	case PROP_MAX_KEY_LIFETIME_MS:
		self->max_lifetime_ms = g_value_get_uint(value);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
	/* The floors KEY_ROTATION.md enforces: grace >= delay, life >= grace. */
	self->grace_ms = MAX(self->grace_ms, self->delay_before_use_ms);
	self->max_lifetime_ms = MAX(self->max_lifetime_ms, self->grace_ms);
}

static void
matrix_rtc_key_exchange_class_init(
	MatrixRtcKeyExchangeClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_rtc_key_exchange_dispose;
	object_class->finalize = matrix_rtc_key_exchange_finalize;
	object_class->get_property = matrix_rtc_key_exchange_get_property;
	object_class->set_property = matrix_rtc_key_exchange_set_property;

	/**
	 * MatrixRtcKeyExchange:device-trust:
	 *
	 * Which devices media keys are sent to and accepted from (default:
	 * cross-signed by their owner, or verified).
	 */
	properties[PROP_DEVICE_TRUST] = g_param_spec_enum("device-trust", NULL, NULL, MATRIX_RTC_TYPE_DEVICE_TRUST,
		MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcKeyExchange:delay-before-use-ms:
	 *
	 * How long a new key is distributed before our frames use it (5 s).
	 */
	properties[PROP_DELAY_BEFORE_USE_MS] = g_param_spec_uint("delay-before-use-ms", NULL, NULL, 0, 600000,
		DEFAULT_DELAY_BEFORE_USE_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcKeyExchange:grace-period-ms:
	 *
	 * How long a key counts as fresh: handed to joiners as is, and a
	 * window in which departures coalesce into one rotation (10 s).
	 */
	properties[PROP_GRACE_PERIOD_MS] = g_param_spec_uint("grace-period-ms", NULL, NULL, 0, 3600000,
		DEFAULT_GRACE_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRtcKeyExchange:max-key-lifetime-ms:
	 *
	 * The longest one key is used (90 min).
	 */
	properties[PROP_MAX_KEY_LIFETIME_MS] = g_param_spec_uint("max-key-lifetime-ms", NULL, NULL, 0, G_MAXINT,
		DEFAULT_MAX_LIFETIME_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixRtcKeyExchange::key-received:
	 * @self: the key exchange
	 * @identity: the participant's LiveKit identity
	 * @index: the key index
	 *
	 * Emitted after a remote media key passed every check and was
	 * installed in the keyring.
	 */
	signals[SIGNAL_KEY_RECEIVED] = g_signal_new("key-received", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRING, G_TYPE_UINT);
	/**
	 * MatrixRtcKeyExchange::key-sent:
	 * @self: the key exchange
	 * @index: our key index
	 * @devices: how many devices it was sent to
	 *
	 * Emitted after the server took our key for these devices.
	 */
	signals[SIGNAL_KEY_SENT] = g_signal_new("key-sent", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_UINT, G_TYPE_UINT);
	/**
	 * MatrixRtcKeyExchange::security-warning:
	 * @self: the key exchange
	 * @error: what was refused (%MATRIX_ERROR_UNTRUSTED, %MATRIX_ERROR_KEY, ...)
	 *
	 * Emitted when a key was refused: plaintext, from a device without a
	 * matching membership, for another room, malformed or untrusted.
	 */
	signals[SIGNAL_SECURITY_WARNING] = g_signal_new("security-warning", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_ERROR);
}

static void
matrix_rtc_key_exchange_init(
	MatrixRtcKeyExchange *self
){
	matrix_context_capture(G_OBJECT(self));
	self->trust = MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED;
	self->delay_before_use_ms = DEFAULT_DELAY_BEFORE_USE_MS;
	self->grace_ms = DEFAULT_GRACE_MS;
	self->max_lifetime_ms = DEFAULT_MAX_LIFETIME_MS;
	self->index = -1;
	self->shared_with = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->also_known = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->owed = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	g_queue_init(&self->pending);
}

/* ── Helpers ─────────────────────────────────────────────────────────── */

static gint64
now_ms(void)
{
	return g_get_monotonic_time() / 1000;
}

/* A participation: the same membership slot joined at the same time. */
static gchar *
participation(
	MatrixRtcMembership *membership
){
	return g_strdup_printf("%s\x1f%" G_GINT64_FORMAT, matrix_rtc_membership_get_key(membership),
	                       matrix_rtc_membership_get_joined_ts(membership));
}

/* Notes that @membership is one we share our key with, and the identities
 * its keys are kept under (dropped again when it leaves).  Whether our key
 * reached it is another matter: self->owed. */
static void
remember(
	MatrixRtcKeyExchange *self,
	MatrixRtcMembership  *membership
){
	const gchar *hashed;

	hashed = matrix_rtc_membership_get_hashed_livekit_identity(membership);
	g_hash_table_replace(self->shared_with, participation(membership),
	                     g_strdup(matrix_rtc_membership_get_livekit_identity(membership)));
	if (hashed != NULL)
		g_hash_table_replace(self->also_known, participation(membership), g_strdup(hashed));
	else
	{
		g_autofree gchar *p = participation(membership);

		g_hash_table_remove(self->also_known, p);
	}
}

/*
 * follow_names:
 *
 * A member we know may update its event during the call, and its transport
 * then names an SFU `url` that it did not before, or no longer does.  The
 * keys we hold follow: under the new second name at once (the next key may
 * be an hour away), and no longer under one the member has given up, which
 * nothing would drop when it leaves.
 */
static void
follow_names(
	MatrixRtcKeyExchange *self,
	MatrixRtcMembership  *membership
){
	g_autofree gchar *p = NULL;
	const gchar *before;
	const gchar *hashed;

	p = participation(membership);
	before = g_hash_table_lookup(self->also_known, p);
	hashed = matrix_rtc_membership_get_hashed_livekit_identity(membership);
	if (g_strcmp0(before, hashed) == 0)
		return;
	if (before != NULL)
		matrix_rtc_keyring_remove_participant(self->keyring, before);
	if (hashed != NULL)
		matrix_rtc_keyring_copy_participant_internal(self->keyring,
		                                             matrix_rtc_membership_get_livekit_identity(membership), hashed);
	remember(self, membership);
}

static gboolean
is_own(
	MatrixRtcKeyExchange *self,
	MatrixRtcMembership  *membership
){
	MatrixClient *client;

	client = matrix_rtc_session_get_client(self->session);
	if (g_strcmp0(matrix_rtc_membership_get_user_id(membership), matrix_client_get_user_id(client)) != 0)
		return FALSE;
	return g_strcmp0(matrix_rtc_membership_get_device_id(membership), matrix_client_get_device_id(client)) == 0 ||
	       g_strcmp0(matrix_rtc_membership_get_member_id(membership),
	                 matrix_rtc_session_get_own_member_id(self->session)) == 0;
}

static gboolean
device_admitted(
	MatrixRtcKeyExchange *self,
	MatrixDevice         *device
){
	if (device == NULL || matrix_device_is_blocked(device) || matrix_device_is_deleted(device))
		return FALSE;
	switch (self->trust)
	{
	case MATRIX_RTC_DEVICE_TRUST_ANY:
		return TRUE;
	case MATRIX_RTC_DEVICE_TRUST_CROSS_SIGNED:
		return matrix_device_is_signed_by_owner(device) || matrix_device_is_verified(device);
	default:
		return matrix_device_is_verified(device);
	}
}

/* The remote memberships (with a device) we share keys with. */
static GPtrArray *
remote_memberships(
	MatrixRtcKeyExchange *self
){
	GListModel *model;
	GPtrArray *out;
	guint i;
	guint n;

	out = g_ptr_array_new_with_free_func(g_object_unref);
	model = matrix_rtc_session_get_memberships(self->session);
	n = g_list_model_get_n_items(model);
	for (i = 0; i < n; i++)
	{
		MatrixRtcMembership *membership;

		membership = g_list_model_get_item(model, i);
		/* (the session lists only joined senders; checked again here,
		 * as media keys must never reach someone no longer in the room) */
		if (is_own(self, membership) || matrix_rtc_membership_get_device_id(membership) == NULL ||
		    matrix_rtc_membership_get_livekit_identity(membership) == NULL ||
		    !matrix_rtc_room_user_is_joined(matrix_rtc_session_get_room(self->session),
		                                    matrix_rtc_membership_get_user_id(membership)))
		{
			g_object_unref(membership);
			continue;
		}
		g_ptr_array_add(out, membership);
	}
	return out;
}

/* ── Sending ─────────────────────────────────────────────────────────── */

/* The to-device content carrying our current key (secret: wipe it). */
static JsonObject *
build_key_content(
	MatrixRtcKeyExchange *self
){
	g_autofree gchar *encoded = NULL;
	MatrixClient *client;
	MatrixRtcSession *session;
	JsonObject *content;
	JsonObject *key;

	session = self->session;
	client = matrix_rtc_session_get_client(session);
	content = json_object_new();
	key = json_object_new();
	json_object_set_int_member(key, "index", self->index);
	if (matrix_rtc_session_get_membership_kind(session) == MATRIX_RTC_MEMBERSHIP_KIND_STICKY)
	{
		encoded = matrix_rtc_base64_encode(self->key, self->key_len, FALSE);
		json_object_set_string_member(key, "key", encoded);
		json_object_set_string_member(content, "room_id", matrix_room_get_room_id(matrix_rtc_session_get_room(session)));
		json_object_set_string_member(content, "member_id", matrix_rtc_session_get_own_member_id(session));
		json_object_set_object_member(content, "media_key", key);
	}
	else
	{
		JsonObject *member;
		JsonObject *app;

		encoded = matrix_rtc_base64_encode(self->key, self->key_len, TRUE);
		json_object_set_string_member(key, "key", encoded);
		json_object_set_object_member(content, "keys", key);
		member = json_object_new();
		json_object_set_string_member(member, "id", matrix_rtc_session_get_own_member_id(session));
		json_object_set_string_member(member, "claimed_device_id", matrix_client_get_device_id(client));
		json_object_set_object_member(content, "member", member);
		json_object_set_string_member(content, "device_id", matrix_client_get_device_id(client));
		json_object_set_string_member(content, "room_id", matrix_room_get_room_id(matrix_rtc_session_get_room(session)));
		json_object_set_string_member(content, "call_id", "");
		json_object_set_int_member(content, "sent_ts", matrix_rtc_now_ms());
		app = json_object_new();
		json_object_set_string_member(app, "application", MATRIX_RTC_APPLICATION_CALL);
		json_object_set_string_member(app, "call_id", "");
		json_object_set_string_member(app, "scope", "m.room");
		json_object_set_object_member(content, "session", app);
	}
	matrix_secure_wipe(encoded, strlen(encoded));
	return content;
}

typedef struct
{
	MatrixRtcKeyExchange *self;
	GPtrArray            *memberships;   /* MatrixRtcMembership */
	guint                 serial;        /* of the key to send */
	guint                 index;
	gboolean              queried;
} SendData;

static void
send_data_free(
	SendData *d
){
	g_object_unref(d->self);
	g_ptr_array_unref(d->memberships);
	g_free(d);
}

static void send_key(SendData *d);
static void send_to(MatrixRtcKeyExchange *self, GPtrArray *memberships);
static GPtrArray *remote_memberships(MatrixRtcKeyExchange *self);

/* Another try for the members our key has not reached. */
static gboolean
on_resend_due(
	gpointer user_data
){
	MatrixRtcKeyExchange *self;
	g_autoptr(GPtrArray) members = NULL;
	guint i;

	self = user_data;
	self->resend_source = 0;
	members = remote_memberships(self);
	for (i = members->len; i-- > 0;)
	{
		g_autofree gchar *p = participation(g_ptr_array_index(members, i));

		if (!g_hash_table_contains(self->owed, p))
			g_ptr_array_remove_index(members, i);
	}
	self->resends++;
	send_to(self, members);
	return G_SOURCE_REMOVE;
}

/* After a send: whoever still has no key gets another try, later and
 * later, unless everyone has it. */
static void
schedule_resend(
	MatrixRtcKeyExchange *self
){
	if (g_hash_table_size(self->owed) == 0)
	{
		g_clear_handle_id(&self->resend_source, matrix_source_remove);
		return;
	}
	if (self->resend_source != 0)
		return;
	if (self->resends >= RESEND_TRIES)
	{
		g_message("MatrixRTC: our media key does not reach %u of the call's members; they get the next one",
		          g_hash_table_size(self->owed));
		return;
	}
	self->resend_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)),
	                                         MIN(RESEND_FIRST_MS << self->resends, RESEND_MAX_MS), on_resend_due, self);
}

/* The server took the key for the devices of @d->memberships, or not.  A
 * device left out for want of an Olm session (nobody could give us a
 * one-time key of it) did not get it either way. */
static void
on_key_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *machine;
	MatrixRtcKeyExchange *self;
	SendData *d;
	g_autoptr(GError) error = NULL;
	guint reached;
	guint i;

	d = user_data;
	self = d->self;
	machine = MATRIX_CRYPTO_MACHINE(source);
	if (!matrix_crypto_machine_send_encrypted_to_device_finish(machine, result, &error))
		g_debug("MatrixRTC: sending a media key failed: %s", error->message);
	/* another key since, or stopped: nothing of this one matters */
	if (!self->running || self->serial != d->serial)
	{
		send_data_free(d);
		return;
	}
	reached = 0;
	for (i = 0; error == NULL && i < d->memberships->len; i++)
	{
		MatrixRtcMembership *m;
		MatrixDevice *device;
		g_autofree gchar *p = NULL;

		m = g_ptr_array_index(d->memberships, i);
		device = matrix_crypto_machine_get_device(machine, matrix_rtc_membership_get_user_id(m),
		                                          matrix_rtc_membership_get_device_id(m));
		if (device == NULL || !matrix_crypto_machine_has_olm_session_internal(machine, matrix_device_get_curve25519_key(device)))
			continue;
		p = participation(m);
		g_hash_table_remove(self->owed, p);
		reached++;
	}
	if (reached > 0)
		g_signal_emit(self, signals[SIGNAL_KEY_SENT], 0, d->index, reached);
	if (self->running && self->serial == d->serial)
		schedule_resend(self);
	send_data_free(d);
}

static void
on_devices_queried(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	SendData *d;
	g_autoptr(GError) error = NULL;

	d = user_data;
	if (!matrix_crypto_machine_query_keys_finish(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("MatrixRTC: querying member devices failed: %s", error->message);
	d->queried = TRUE;
	if (d->self->running)
		send_key(d);
	else
		send_data_free(d);
}

/* Sends the current key to each membership's device (querying unknown
 * devices once).  Consumes @d.  What does not arrive is tried again. */
static void
send_key(
	SendData *d
){
	MatrixRtcKeyExchange *self;
	MatrixCryptoMachine *machine;
	g_autoptr(GPtrArray) devices = NULL;
	g_autoptr(GPtrArray) unknown = NULL;
	g_autoptr(GPtrArray) served = NULL;
	g_autoptr(GPtrArray) missing = NULL;
	g_autoptr(JsonObject) content = NULL;
	SendData *sent;
	guint i;

	self = d->self;
	machine = matrix_rtc_session_get_machine(self->session);
	if (self->serial != d->serial)
	{
		/* Superseded by a rotation; that one goes to everyone. */
		send_data_free(d);
		return;
	}
	devices = g_ptr_array_new();
	unknown = g_ptr_array_new_with_free_func(g_free);
	served = g_ptr_array_new_with_free_func(g_object_unref);
	missing = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; i < d->memberships->len; i++)
	{
		MatrixRtcMembership *membership;
		MatrixDevice *device;
		const gchar *user;

		membership = g_ptr_array_index(d->memberships, i);
		user = matrix_rtc_membership_get_user_id(membership);
		device = matrix_crypto_machine_get_device(machine, user, matrix_rtc_membership_get_device_id(membership));
		if (device == NULL)
		{
			if (!g_ptr_array_find_with_equal_func(unknown, user, g_str_equal, NULL))
				g_ptr_array_add(unknown, g_strdup(user));
			g_ptr_array_add(missing, g_object_ref(membership));
			continue;
		}
		if (!device_admitted(self, device))
		{
			g_autofree gchar *p = participation(membership);

			/* meant: the next key asks again, no retry does */
			g_hash_table_remove(self->owed, p);
			warn(self, MATRIX_ERROR_UNTRUSTED, "Not sending our media key to a device the trust policy excludes");
			continue;
		}
		g_ptr_array_add(served, g_object_ref(membership));
		if (!g_ptr_array_find(devices, device, NULL))
			g_ptr_array_add(devices, device);
	}
	/* Known devices are served now; the query serves the rest. */
	if (devices->len > 0)
	{
		sent = g_new0(SendData, 1);
		sent->self = g_object_ref(self);
		sent->memberships = g_ptr_array_ref(served);
		sent->serial = d->serial;
		sent->index = d->index;
		content = build_key_content(self);
		matrix_crypto_machine_send_encrypted_to_device_async(machine, devices, MATRIX_RTC_ENCRYPTION_KEYS_TYPE,
		                                                     content, NULL, on_key_sent, sent);
		matrix_rtc_json_wipe(content);
	}
	if (unknown->len > 0 && !d->queried)
	{
		g_ptr_array_unref(d->memberships);
		d->memberships = g_ptr_array_ref(missing);
		g_ptr_array_add(unknown, NULL);
		matrix_crypto_machine_query_keys_async(machine, (const gchar * const *)unknown->pdata, NULL,
		                                       on_devices_queried, d);
		return;
	}
	if (devices->len == 0)
		schedule_resend(self);   /* the devices of @missing do not exist, or not yet */
	send_data_free(d);
}

static void
send_to(
	MatrixRtcKeyExchange *self,
	GPtrArray            *memberships
){
	SendData *d;

	if (memberships->len == 0)
		return;
	d = g_new0(SendData, 1);
	d->self = g_object_ref(self);
	d->memberships = g_ptr_array_ref(memberships);
	d->index = (guint)self->index;
	d->serial = self->serial;
	send_key(d);
}

/* ── Rotation ────────────────────────────────────────────────────────── */

static void schedule_rotation(MatrixRtcKeyExchange *self);

static gboolean
on_use_new_key(
	gpointer user_data
){
	MatrixRtcKeyExchange *self;
	const gchar *identity;

	self = user_data;
	self->use_source = 0;
	identity = matrix_rtc_session_get_own_livekit_identity(self->session);
	if (self->running && identity != NULL)
		matrix_rtc_keyring_set_send_index(self->keyring, identity, (guint)self->index);
	return G_SOURCE_REMOVE;
}

/* Mints a key at the next index, installs it, and (unless @immediate)
 * switches to it after delay-before-use. */
static gboolean
mint_key(
	MatrixRtcKeyExchange *self,
	gboolean              immediate,
	GError              **error
){
	g_autoptr(GBytes) key = NULL;
	const gchar *identity;

	identity = matrix_rtc_session_get_own_livekit_identity(self->session);
	if (identity == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Join the session first");
		return FALSE;
	}
	self->key_len = matrix_rtc_session_get_membership_kind(self->session) == MATRIX_RTC_MEMBERSHIP_KIND_STICKY
		? MATRIX_RTC_MEDIA_KEY_LEN : 16;
	matrix_secure_wipe(self->key, sizeof self->key);
	if (!matrix_secure_random(self->key, self->key_len, error))
		return FALSE;
	/* The index wraps around the 256-slot ring. */
	self->index = (self->index + 1) % MATRIX_RTC_KEYRING_SIZE;
	self->serial++;
	key = matrix_secure_bytes_new(self->key, self->key_len);
	if (!matrix_rtc_keyring_set_key(self->keyring, identity, (guint)self->index, key, error))
		return FALSE;
	self->created = now_ms();
	self->expiry = self->created + self->max_lifetime_ms;
	g_clear_handle_id(&self->use_source, matrix_source_remove);
	if (immediate || self->delay_before_use_ms == 0)
		matrix_rtc_keyring_set_send_index(self->keyring, identity, (guint)self->index);
	else
		self->use_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), self->delay_before_use_ms, on_use_new_key, self);
	return TRUE;
}

/* Rotates: a new key for everyone present. */
static void
rotate_now(
	MatrixRtcKeyExchange *self
){
	g_autoptr(GPtrArray) members = NULL;
	g_autoptr(GError) error = NULL;
	guint i;

	if (!mint_key(self, FALSE, &error))
	{
		g_warning("MatrixRTC: could not mint a media key: %s", error->message);
		return;
	}
	self->rotations++;
	members = remote_memberships(self);
	g_hash_table_remove_all(self->shared_with);
	g_hash_table_remove_all(self->also_known);
	g_hash_table_remove_all(self->owed);
	g_clear_handle_id(&self->resend_source, matrix_source_remove);
	self->resends = 0;
	for (i = 0; i < members->len; i++)
	{
		MatrixRtcMembership *m;

		m = g_ptr_array_index(members, i);
		remember(self, m);
		g_hash_table_add(self->owed, participation(m));
	}
	send_to(self, members);
	schedule_rotation(self);
}

static gboolean
on_rotation_due(
	gpointer user_data
){
	MatrixRtcKeyExchange *self;

	self = user_data;
	self->rotation_source = 0;
	if (!self->running)
		return G_SOURCE_REMOVE;
	if (now_ms() >= self->expiry)
		rotate_now(self);
	else
		schedule_rotation(self);
	return G_SOURCE_REMOVE;
}

static void
schedule_rotation(
	MatrixRtcKeyExchange *self
){
	gint64 wait;

	g_clear_handle_id(&self->rotation_source, matrix_source_remove);
	wait = MAX(self->expiry - now_ms(), 0);
	self->rotation_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), (guint)MIN(wait, (gint64)G_MAXINT), on_rotation_due, self);
}

/* ── Receiving ───────────────────────────────────────────────────────── */

/* The active membership the key message must belong to. */
static MatrixRtcMembership *
membership_for(
	MatrixRtcKeyExchange *self,
	const gchar          *sender,
	const gchar          *device_id,
	JsonObject           *content
){
	MatrixRtcMembership *membership;
	const gchar *member_id;

	membership = matrix_rtc_session_find_membership(self->session, sender, device_id);
	if (membership == NULL)
		return NULL;
	/* a sender who left (or was removed) has no say in our media */
	if (!matrix_rtc_room_user_is_joined(matrix_rtc_session_get_room(self->session), sender))
		return NULL;
	if (matrix_rtc_membership_get_kind(membership) == MATRIX_RTC_MEMBERSHIP_KIND_STICKY)
	{
		/* MSC4143: the device must have been established by decryption,
		 * and the key must name the member id. */
		member_id = matrix_rtc_json_string(content, "member_id");
		if (!matrix_rtc_membership_is_device_authenticated(membership) ||
		    g_strcmp0(member_id, matrix_rtc_membership_get_member_id(membership)) != 0)
			return NULL;
	}
	return membership;
}

typedef enum
{
	VERDICT_ACCEPTED,
	VERDICT_REJECTED,
	VERDICT_NO_MEMBERSHIP
} Verdict;

/* Validates and installs one decrypted key message (untrusted). */
static Verdict
process_key(
	MatrixRtcKeyExchange *self,
	const gchar          *sender,
	const gchar          *device_id,
	JsonObject           *content
){
	g_autofree guint8 *raw = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	MatrixCryptoMachine *machine;
	MatrixRtcMembership *membership;
	MatrixDevice *device;
	JsonObject *key_object;
	JsonNode *keys_node;
	const gchar *room;
	const gchar *claimed;
	gint64 index;
	gsize len;

	machine = matrix_rtc_session_get_machine(self->session);
	room = matrix_rtc_json_string(content, "room_id");
	if (g_strcmp0(room, matrix_room_get_room_id(matrix_rtc_session_get_room(self->session))) != 0)
	{
		warn(self, MATRIX_ERROR_UNTRUSTED, "Refused a media key for another room");
		return VERDICT_REJECTED;
	}
	membership = membership_for(self, sender, device_id, content);
	if (membership == NULL)
		return VERDICT_NO_MEMBERSHIP;

	/* Content shape must match the membership kind. */
	if (matrix_rtc_membership_get_kind(membership) == MATRIX_RTC_MEMBERSHIP_KIND_STICKY)
		key_object = matrix_rtc_json_object(content, "media_key");
	else
	{
		/* Legacy: a claimed device that differs from the Olm one is a lie. */
		claimed = matrix_rtc_json_string(matrix_rtc_json_object(content, "member"), "claimed_device_id");
		if ((claimed != NULL && strcmp(claimed, device_id) != 0) ||
		    (matrix_rtc_json_string(content, "device_id") != NULL &&
		     strcmp(matrix_rtc_json_string(content, "device_id"), device_id) != 0) ||
		    (matrix_rtc_json_string(content, "call_id") != NULL && *matrix_rtc_json_string(content, "call_id") != '\0'))
		{
			warn(self, MATRIX_ERROR_UNTRUSTED, "Refused a media key whose claimed device or call differs");
			return VERDICT_REJECTED;
		}
		keys_node = json_object_get_member(content, "keys");
		key_object = NULL;
		if (keys_node != NULL && JSON_NODE_HOLDS_OBJECT(keys_node))
			key_object = json_node_get_object(keys_node);
		else if (keys_node != NULL && JSON_NODE_HOLDS_ARRAY(keys_node))
		{
			/* An array form: the highest index wins. */
			JsonArray *array;
			gint64 best;
			guint i;

			array = json_node_get_array(keys_node);
			best = -1;
			for (i = 0; i < json_array_get_length(array) && i < MATRIX_RTC_KEYRING_SIZE; i++)
			{
				JsonNode *element;
				gint64 candidate;

				element = json_array_get_element(array, i);
				if (JSON_NODE_HOLDS_OBJECT(element) &&
				    matrix_rtc_json_int(json_node_get_object(element), "index", &candidate) && candidate > best)
				{
					best = candidate;
					key_object = json_node_get_object(element);
				}
			}
		}
	}
	if (key_object == NULL || !matrix_rtc_json_int(key_object, "index", &index) || index < 0 ||
	    index >= MATRIX_RTC_KEYRING_SIZE)
	{
		warn(self, MATRIX_ERROR_DECODE, "Refused a malformed media key message");
		return VERDICT_REJECTED;
	}
	raw = matrix_rtc_base64_decode(matrix_rtc_json_string(key_object, "key"), MATRIX_RTC_MEDIA_KEY_LEN, &len, &error);
	if (raw == NULL || (len != 16 && len != 32) ||
	    (matrix_rtc_membership_get_kind(membership) == MATRIX_RTC_MEMBERSHIP_KIND_STICKY && len != 32))
	{
		if (raw != NULL)
			matrix_secure_wipe(raw, len);
		warn(self, MATRIX_ERROR_KEY, "Refused a media key of the wrong length or encoding");
		return VERDICT_REJECTED;
	}
	key = matrix_secure_bytes_new_take(g_steal_pointer(&raw), len);

	/* The sending device must pass our trust policy. */
	device = matrix_crypto_machine_get_device(machine, sender, device_id);
	if (!device_admitted(self, device))
	{
		warn(self, MATRIX_ERROR_UNTRUSTED, "Refused a media key from a device the trust policy excludes");
		return VERDICT_REJECTED;
	}
	if (!matrix_rtc_keyring_set_key(self->keyring, matrix_rtc_membership_get_livekit_identity(membership),
	                                (guint)index, key, &error))
	{
		warn(self, MATRIX_ERROR_KEY, "Refused a media key the keyring would not take");
		return VERDICT_REJECTED;
	}
	/* A legacy member may be on the SFU under its hashed identity; the
	 * frames are looked up by the name the SFU gives, so the key is kept
	 * under both (the same checks passed; both names are this member's). */
	if (matrix_rtc_membership_get_hashed_livekit_identity(membership) != NULL)
		(void)matrix_rtc_keyring_set_key(self->keyring,
		                                 matrix_rtc_membership_get_hashed_livekit_identity(membership),
		                                 (guint)index, key, NULL);
	g_debug("MatrixRTC: media key %" G_GINT64_FORMAT " from %s's device %s", index, sender, device_id);
	g_signal_emit(self, signals[SIGNAL_KEY_RECEIVED], 0, matrix_rtc_membership_get_livekit_identity(membership),
	              (guint)index);
	return VERDICT_ACCEPTED;
}

static gboolean
is_key_type(
	const gchar *type
){
	return g_strcmp0(type, MATRIX_RTC_ENCRYPTION_KEYS_TYPE) == 0 ||
	       g_strcmp0(type, MATRIX_RTC_ENCRYPTION_KEY_TYPE_STABLE) == 0;
}

/* Olm-decrypted to-device message (sender device authenticated). */
static void
on_to_device_decrypted(
	MatrixCryptoMachine *machine,
	const gchar         *sender,
	MatrixDevice        *device,
	const gchar         *event_type,
	JsonObject          *content,
	gpointer             user_data
){
	MatrixRtcKeyExchange *self;
	const gchar *device_id;
	Pending *p;

	self = user_data;
	if (!self->running || !is_key_type(event_type) || content == NULL)
		return;
	device_id = matrix_device_get_device_id(device);
	if (g_strcmp0(matrix_device_get_user_id(device), sender) != 0)
		return;   /* the machine guarantees this; belt and braces */
	if (process_key(self, sender, device_id, content) != VERDICT_NO_MEMBERSHIP)
		return;

	/* No membership yet: hold it (with its authenticated origin) until
	 * the membership shows up; drop the oldest when full. */
	while (g_queue_get_length(&self->pending) >= MAX_PENDING)
		pending_free(g_queue_pop_head(&self->pending));
	p = g_new0(Pending, 1);
	p->sender = g_strdup(sender);
	p->device_id = g_strdup(device_id);
	p->content = matrix_rtc_json_copy(content);
	p->received = g_get_monotonic_time();
	g_queue_push_tail(&self->pending, p);
}

/* A plaintext to-device event straight from sync: a key here was never
 * encrypted and is never trusted. */
static void
on_cleartext_to_device(
	MatrixSyncProvider *sync,
	JsonObject         *event,
	gpointer            user_data
){
	MatrixRtcKeyExchange *self;

	self = user_data;
	if (self->running && is_key_type(matrix_rtc_json_string(event, "type")))
		warn(self, MATRIX_ERROR_UNTRUSTED, "Refused a media key sent without Olm encryption");
}

/* Retries held keys; drops expired ones. */
static void
process_pending(
	MatrixRtcKeyExchange *self
){
	GQueue still;
	Pending *p;
	gint64 now;

	g_queue_init(&still);
	now = g_get_monotonic_time();
	while ((p = g_queue_pop_head(&self->pending)) != NULL)
	{
		if (now - p->received > PENDING_TTL_US)
		{
			warn(self, MATRIX_ERROR_UNTRUSTED, "Dropped a media key whose sender never became a call member");
			pending_free(p);
			continue;
		}
		if (process_key(self, p->sender, p->device_id, p->content) == VERDICT_NO_MEMBERSHIP)
			g_queue_push_tail(&still, p);
		else
			pending_free(p);
	}
	self->pending = still;
}

/* ── Membership changes ──────────────────────────────────────────────── */

static void
on_memberships_changed(
	MatrixRtcSession *session,
	gpointer          user_data
){
	MatrixRtcKeyExchange *self;
	g_autoptr(GPtrArray) members = NULL;
	g_autoptr(GPtrArray) arrivals = NULL;
	g_autoptr(GHashTable) current = NULL;
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	const gchar *hashed;
	gboolean departed;
	gboolean fresh;
	gint64 now;
	guint i;

	self = user_data;
	if (!self->running)
		return;
	process_pending(self);
	now = now_ms();
	members = remote_memberships(self);
	current = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	arrivals = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; i < members->len; i++)
	{
		MatrixRtcMembership *m;
		gchar *p;

		m = g_ptr_array_index(members, i);
		p = participation(m);
		if (!g_hash_table_contains(self->shared_with, p))
			g_ptr_array_add(arrivals, g_object_ref(m));
		else
			follow_names(self, m);
		g_hash_table_add(current, p);
	}

	/* Departures: their keys go; our key's expiry is pulled in. */
	departed = FALSE;
	g_hash_table_iter_init(&iter, self->shared_with);
	while (g_hash_table_iter_next(&iter, &key, &value))
	{
		if (g_hash_table_contains(current, key))
			continue;
		departed = TRUE;
		matrix_rtc_keyring_remove_participant(self->keyring, value);
		hashed = g_hash_table_lookup(self->also_known, key);
		if (hashed != NULL)
			matrix_rtc_keyring_remove_participant(self->keyring, hashed);
		g_hash_table_remove(self->also_known, key);
		g_hash_table_remove(self->owed, key);
		g_hash_table_iter_remove(&iter);
	}
	if (departed)
		self->expiry = MIN(self->expiry, self->created + self->grace_ms);

	/* Arrivals: a fresh key is simply handed over; a stable one rotates
	 * now (the newcomer never gets a key that protected the past). */
	fresh = now - self->created < self->grace_ms;
	if (arrivals->len > 0 && !fresh)
		self->expiry = now;
	if (self->expiry <= now)
	{
		rotate_now(self);
		return;
	}
	if (arrivals->len > 0)
	{
		for (i = 0; i < arrivals->len; i++)
		{
			MatrixRtcMembership *m;

			m = g_ptr_array_index(arrivals, i);
			remember(self, m);
			g_hash_table_add(self->owed, participation(m));
		}
		self->resends = 0;
		send_to(self, arrivals);
	}
	schedule_rotation(self);
}

/* ── Public API ──────────────────────────────────────────────────────── */

/**
 * matrix_rtc_key_exchange_new:
 * @session: the call's #MatrixRtcSession (it must have a crypto machine)
 * @keyring: the keyring the frame cryptors read
 *
 * Returns: (transfer full): a new, stopped key exchange
 */
MatrixRtcKeyExchange *
matrix_rtc_key_exchange_new(
	MatrixRtcSession *session,
	MatrixRtcKeyring *keyring
){
	MatrixRtcKeyExchange *self;

	g_return_val_if_fail(MATRIX_RTC_IS_SESSION(session), NULL);
	g_return_val_if_fail(MATRIX_RTC_IS_KEYRING(keyring), NULL);
	self = g_object_new(MATRIX_RTC_TYPE_KEY_EXCHANGE, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_client_get_main_context(matrix_rtc_session_get_client(session)));
	self->session = g_object_ref(session);
	self->keyring = g_object_ref(keyring);
	return self;
}

/**
 * matrix_rtc_key_exchange_get_keyring:
 * @self: a #MatrixRtcKeyExchange
 *
 * Returns: (transfer none): the keyring
 */
MatrixRtcKeyring *
matrix_rtc_key_exchange_get_keyring(
	MatrixRtcKeyExchange *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self), NULL);
	return self->keyring;
}

/**
 * matrix_rtc_key_exchange_get_device_trust:
 * @self: a #MatrixRtcKeyExchange
 *
 * Returns: the device trust policy
 */
MatrixRtcDeviceTrust
matrix_rtc_key_exchange_get_device_trust(
	MatrixRtcKeyExchange *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self), MATRIX_RTC_DEVICE_TRUST_VERIFIED);
	return self->trust;
}

/**
 * matrix_rtc_key_exchange_set_device_trust:
 * @self: a #MatrixRtcKeyExchange
 * @trust: which devices keys are exchanged with
 *
 * Sets the device trust policy.  %MATRIX_RTC_DEVICE_TRUST_ANY is an
 * explicit, user-visible downgrade (unverified devices then receive and
 * supply keys).
 */
void
matrix_rtc_key_exchange_set_device_trust(
	MatrixRtcKeyExchange *self,
	MatrixRtcDeviceTrust  trust
){
	g_return_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self));
	self->trust = trust;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_DEVICE_TRUST]);
}

/**
 * matrix_rtc_key_exchange_start:
 * @self: a #MatrixRtcKeyExchange
 * @error: return location for a #GError
 *
 * Starts exchanging keys for the joined session: mints our first key (in
 * use at once: nobody can have seen media under it), hands it to every
 * current member and listens for theirs.
 *
 * Returns: %TRUE on success; %MATRIX_ERROR_NOT_SUPPORTED without a crypto
 *   machine, %MATRIX_ERROR_INVALID_ARGUMENT when not joined
 */
gboolean
matrix_rtc_key_exchange_start(
	MatrixRtcKeyExchange *self,
	GError              **error
){
	MatrixCryptoMachine *machine;
	MatrixSyncProvider *sync;

	g_return_val_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self), FALSE);
	if (self->running)
		return TRUE;
	machine = matrix_rtc_session_get_machine(self->session);
	if (machine == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                    "Media key exchange needs the client's crypto machine");
		return FALSE;
	}
	if (!matrix_rtc_session_is_joined(self->session))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Join the session first");
		return FALSE;
	}
	self->index = -1;
	if (!mint_key(self, TRUE, error))
		return FALSE;
	self->running = TRUE;
	self->to_device_handler = g_signal_connect(machine, "to-device-decrypted", G_CALLBACK(on_to_device_decrypted),
	                                           self);
	sync = matrix_client_get_sync_provider(matrix_rtc_session_get_client(self->session));
	if (sync != NULL)
		self->cleartext_handler = g_signal_connect(sync, "to-device-event", G_CALLBACK(on_cleartext_to_device),
		                                           self);
	self->memberships_handler = g_signal_connect(self->session, "memberships-changed",
	                                             G_CALLBACK(on_memberships_changed), self);
	on_memberships_changed(self->session, self);
	return TRUE;
}

/**
 * matrix_rtc_key_exchange_stop:
 * @self: a #MatrixRtcKeyExchange
 *
 * Stops: wipes our key, clears the keyring and drops held keys.
 */
void
matrix_rtc_key_exchange_stop(
	MatrixRtcKeyExchange *self
){
	MatrixCryptoMachine *machine;
	MatrixSyncProvider *sync;

	g_return_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self));
	g_clear_handle_id(&self->rotation_source, matrix_source_remove);
	g_clear_handle_id(&self->use_source, matrix_source_remove);
	g_clear_handle_id(&self->resend_source, matrix_source_remove);
	self->serial++;
	if (self->session != NULL)
	{
		machine = matrix_rtc_session_get_machine(self->session);
		if (machine != NULL)
			g_clear_signal_handler(&self->to_device_handler, machine);
		sync = matrix_client_get_sync_provider(matrix_rtc_session_get_client(self->session));
		if (sync != NULL)
			g_clear_signal_handler(&self->cleartext_handler, sync);
		g_clear_signal_handler(&self->memberships_handler, self->session);
	}
	self->running = FALSE;
	matrix_secure_wipe(self->key, sizeof self->key);
	self->index = -1;
	g_hash_table_remove_all(self->shared_with);
	g_hash_table_remove_all(self->also_known);
	g_hash_table_remove_all(self->owed);
	g_queue_clear_full(&self->pending, pending_free);
	g_queue_init(&self->pending);
	if (self->keyring != NULL)
		matrix_rtc_keyring_clear(self->keyring);
}

/**
 * matrix_rtc_key_exchange_is_running:
 * @self: a #MatrixRtcKeyExchange
 *
 * Returns: whether keys are being exchanged
 */
gboolean
matrix_rtc_key_exchange_is_running(
	MatrixRtcKeyExchange *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self), FALSE);
	return self->running;
}

/**
 * matrix_rtc_key_exchange_get_own_key_index:
 * @self: a #MatrixRtcKeyExchange
 *
 * Returns: the index of our newest key, or -1 when stopped
 */
gint
matrix_rtc_key_exchange_get_own_key_index(
	MatrixRtcKeyExchange *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self), -1);
	return self->index;
}

/**
 * matrix_rtc_key_exchange_rotate:
 * @self: a #MatrixRtcKeyExchange
 *
 * Rotates our key now (a new index for everyone present).
 */
void
matrix_rtc_key_exchange_rotate(
	MatrixRtcKeyExchange *self
){
	g_return_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self));
	if (self->running)
		rotate_now(self);
}

/**
 * matrix_rtc_key_exchange_get_rotation_count:
 * @self: a #MatrixRtcKeyExchange
 *
 * Returns: how many times our key was rotated since start
 */
guint
matrix_rtc_key_exchange_get_rotation_count(
	MatrixRtcKeyExchange *self
){
	g_return_val_if_fail(MATRIX_RTC_IS_KEY_EXCHANGE(self), 0);
	return self->rotations;
}
