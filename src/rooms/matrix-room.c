/* matrix-room.c - a room: state, members, timeline and actions
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * A MatrixRoom is fed by the client from /sync (and restored from the
 * store at start-up).  State arrives as events (joined/left rooms) or as
 * stripped state (invites, knocks); both funnel into apply_state(), the
 * single place derived properties are updated.  Everything read from an
 * event is type-checked and bounded; a field that fails is treated as
 * absent.
 *
 * Encryption is sticky.  Once m.room.encryption with an algorithm has
 * been seen (or restored), a later encryption event without an algorithm
 * or with a different one is not applied, not stored and not persisted:
 * it is logged and reported through MatrixRoom::security-warning with
 * MATRIX_ERROR_UNTRUSTED.  There is no code path that sets encrypted
 * back to FALSE.
 */

#include "matrix-glib.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "http/matrix-http-private.h"
#include "util/matrix-util-private.h"

/* the most addresses read from a room or a server, or published */
#define ALIASES_MAX (200)

#include <string.h>

#define MAX_TOPIC_LEN       (16384)

/* The stripped state kept for an invite or a knock (#708): at most this
 * many events and about this many bytes of them, the last element (the
 * invite itself, see matrix_room_get_invite_sender()) always included.
 * An inviting server can send megabytes; the store refuses a value over
 * MATRIX_STORE_MAX_VALUE, which would fail the whole sync. */
#define MAX_STRIPPED_EVENTS (256)
#define MAX_STRIPPED_BYTES  (1024 * 1024)
/* The last element counts against MAX_STRIPPED_BYTES like the rest, and
 * past the spec's 64 KiB event limit it is cut down (#709): a 4 MB last
 * element alone was over MATRIX_STORE_MAX_VALUE and wedged the sync. */
#define MAX_STRIPPED_LAST_BYTES     (64 * 1024)
#define MAX_STRIPPED_DISPLAYNAME    (256)
#define MAX_RECEIPTS        (20000)
#define STATE_KEY_SEP       "\x1f"
/* MSC4354 sticky events: at most this many are kept per room (the server
 * sends at most 100 per sync), and none longer than the MSC's one-hour cap. */
#define MAX_STICKY_EVENTS   (512)
#define MAX_STICKY_MS       (G_GINT64_CONSTANT(3600000))

struct _MatrixRoom
{
	GObject                 parent_instance;

	MatrixClient           *client;        /* weak */
	gchar                  *room_id;
	MatrixTimeline         *timeline;
	GHashTable             *state;         /* "type\x1fstate_key" -> MatrixEvent* */
	GHashTable             *members;       /* user id -> MatrixRoomMember* */
	GListStore             *member_list;
	GHashTable             *account_data;  /* type -> JsonObject* */
	GHashTable             *receipts;      /* "user\x1ftype\x1fthread" -> MatrixReceipt* */
	JsonArray              *stripped;      /* invite/knock state, or NULL */
	GHashTable             *sticky;        /* event id -> MatrixEvent* (MSC4354) */
	GHashTable             *sticky_expiry; /* event id -> gint64* expiry (ms since epoch) */

	gchar                  *display_name;
	gchar                  *name;
	gchar                  *topic;
	gchar                  *avatar_url;
	gchar                  *canonical_alias;
	gchar                  *room_version;
	gchar                  *creator;
	gchar                 **additional_creators;
	MatrixJoinRule          join_rule;
	MatrixHistoryVisibility history_visibility;
	MatrixGuestAccess       guest_access;
	gboolean                encrypted;
	gchar                  *encryption_algorithm;
	JsonObject             *power_levels;
	MatrixMembership        membership;
	gboolean                is_direct;
	gboolean                is_space;
	guint                   notification_count;
	guint                   highlight_count;
	gint64                  joined_count;   /* -1: compute from members */
	gint64                  invited_count;
	gchar                 **heroes;         /* NULL: compute from members */
	gchar                 **tags;
	gchar                 **space_children;
	gchar                 **space_parents;
	gchar                  *tombstone_replacement;
	gchar                  *tombstone_body;
	gchar                 **pinned;
	gchar                 **typing;
	gchar                  *fully_read;
	GHashTable             *threads;       /* root id -> MatrixThread* */
	GListStore             *thread_list;   /* MatrixThread, as discovered */
	GHashTable             *thread_counts; /* root id -> guint[2] (server) */

	gboolean                restoring;      /* do not re-persist restored state */
	gboolean                names_dirty;
};

enum
{
	PROP_0,
	PROP_ROOM_ID,
	PROP_DISPLAY_NAME,
	PROP_NAME,
	PROP_TOPIC,
	PROP_AVATAR_URL,
	PROP_CANONICAL_ALIAS,
	PROP_JOIN_RULE,
	PROP_HISTORY_VISIBILITY,
	PROP_GUEST_ACCESS,
	PROP_ENCRYPTED,
	PROP_MEMBERSHIP,
	PROP_IS_DIRECT,
	PROP_IS_SPACE,
	PROP_NOTIFICATION_COUNT,
	PROP_HIGHLIGHT_COUNT,
	PROP_TOMBSTONE_REPLACEMENT,
	PROP_TYPING_USER_IDS,
	PROP_FULLY_READ,
	PROP_TAGS,
	PROP_PINNED_EVENTS,
	N_PROPS
};

enum
{
	SIGNAL_SECURITY_WARNING,
	SIGNAL_RECEIPTS_CHANGED,
	SIGNAL_STATE_CHANGED,
	SIGNAL_STICKY_EVENT,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRoom, matrix_room, G_TYPE_OBJECT)

/* ── Enums ───────────────────────────────────────────────────────────── */

/**
 * matrix_join_rule_get_type:
 *
 * Registers #MatrixJoinRule.
 *
 * Returns: the #GType of #MatrixJoinRule
 */
GType
matrix_join_rule_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_JOIN_RULE_UNKNOWN, "MATRIX_JOIN_RULE_UNKNOWN", "unknown" },
		{ MATRIX_JOIN_RULE_PUBLIC, "MATRIX_JOIN_RULE_PUBLIC", "public" },
		{ MATRIX_JOIN_RULE_INVITE, "MATRIX_JOIN_RULE_INVITE", "invite" },
		{ MATRIX_JOIN_RULE_KNOCK, "MATRIX_JOIN_RULE_KNOCK", "knock" },
		{ MATRIX_JOIN_RULE_RESTRICTED, "MATRIX_JOIN_RULE_RESTRICTED", "restricted" },
		{ MATRIX_JOIN_RULE_KNOCK_RESTRICTED, "MATRIX_JOIN_RULE_KNOCK_RESTRICTED", "knock-restricted" },
		{ MATRIX_JOIN_RULE_PRIVATE, "MATRIX_JOIN_RULE_PRIVATE", "private" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixJoinRule"), values));
	return (GType)type_id;
}

/**
 * matrix_history_visibility_get_type:
 *
 * Registers #MatrixHistoryVisibility.
 *
 * Returns: the #GType of #MatrixHistoryVisibility
 */
GType
matrix_history_visibility_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_HISTORY_VISIBILITY_SHARED, "MATRIX_HISTORY_VISIBILITY_SHARED", "shared" },
		{ MATRIX_HISTORY_VISIBILITY_INVITED, "MATRIX_HISTORY_VISIBILITY_INVITED", "invited" },
		{ MATRIX_HISTORY_VISIBILITY_JOINED, "MATRIX_HISTORY_VISIBILITY_JOINED", "joined" },
		{ MATRIX_HISTORY_VISIBILITY_WORLD_READABLE, "MATRIX_HISTORY_VISIBILITY_WORLD_READABLE", "world-readable" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixHistoryVisibility"), values));
	return (GType)type_id;
}

/**
 * matrix_guest_access_get_type:
 *
 * Registers #MatrixGuestAccess.
 *
 * Returns: the #GType of #MatrixGuestAccess
 */
GType
matrix_guest_access_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_GUEST_ACCESS_FORBIDDEN, "MATRIX_GUEST_ACCESS_FORBIDDEN", "forbidden" },
		{ MATRIX_GUEST_ACCESS_CAN_JOIN, "MATRIX_GUEST_ACCESS_CAN_JOIN", "can-join" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixGuestAccess"), values));
	return (GType)type_id;
}

/**
 * matrix_room_action_get_type:
 *
 * Registers #MatrixRoomAction.
 *
 * Returns: the #GType of #MatrixRoomAction
 */
GType
matrix_room_action_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_ROOM_ACTION_SEND_MESSAGE, "MATRIX_ROOM_ACTION_SEND_MESSAGE", "send-message" },
		{ MATRIX_ROOM_ACTION_SEND_STATE, "MATRIX_ROOM_ACTION_SEND_STATE", "send-state" },
		{ MATRIX_ROOM_ACTION_INVITE, "MATRIX_ROOM_ACTION_INVITE", "invite" },
		{ MATRIX_ROOM_ACTION_KICK, "MATRIX_ROOM_ACTION_KICK", "kick" },
		{ MATRIX_ROOM_ACTION_BAN, "MATRIX_ROOM_ACTION_BAN", "ban" },
		{ MATRIX_ROOM_ACTION_REDACT_OWN, "MATRIX_ROOM_ACTION_REDACT_OWN", "redact-own" },
		{ MATRIX_ROOM_ACTION_REDACT_OTHERS, "MATRIX_ROOM_ACTION_REDACT_OTHERS", "redact-others" },
		{ MATRIX_ROOM_ACTION_NOTIFY_ROOM, "MATRIX_ROOM_ACTION_NOTIFY_ROOM", "notify-room" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixRoomAction"), values));
	return (GType)type_id;
}

static const gchar *
join_rule_to_string(
	MatrixJoinRule rule
){
	switch (rule)
	{
	case MATRIX_JOIN_RULE_PUBLIC:           return "public";
	case MATRIX_JOIN_RULE_INVITE:           return "invite";
	case MATRIX_JOIN_RULE_KNOCK:            return "knock";
	case MATRIX_JOIN_RULE_RESTRICTED:       return "restricted";
	case MATRIX_JOIN_RULE_KNOCK_RESTRICTED: return "knock_restricted";
	case MATRIX_JOIN_RULE_PRIVATE:          return "private";
	case MATRIX_JOIN_RULE_UNKNOWN:
	default:
		return NULL;
	}
}

static MatrixJoinRule
join_rule_from_string(
	const gchar *rule
){
	MatrixJoinRule r;

	for (r = MATRIX_JOIN_RULE_PUBLIC; r <= MATRIX_JOIN_RULE_PRIVATE; r++)
		if (g_strcmp0(rule, join_rule_to_string(r)) == 0)
			return r;
	return MATRIX_JOIN_RULE_UNKNOWN;
}

static const gchar *
history_visibility_to_string(
	MatrixHistoryVisibility v
){
	switch (v)
	{
	case MATRIX_HISTORY_VISIBILITY_INVITED:        return "invited";
	case MATRIX_HISTORY_VISIBILITY_JOINED:         return "joined";
	case MATRIX_HISTORY_VISIBILITY_WORLD_READABLE: return "world_readable";
	case MATRIX_HISTORY_VISIBILITY_SHARED:
	default:
		return "shared";
	}
}

/* ── GObject ─────────────────────────────────────────────────────────── */

static void
matrix_room_dispose(
	GObject *object
){
	MatrixRoom *self;

	self = MATRIX_ROOM(object);
	matrix_room_detach_internal(self);
	if (self->timeline != NULL)
		matrix_timeline_detach_internal(self->timeline);
	g_clear_object(&self->timeline);
	G_OBJECT_CLASS(matrix_room_parent_class)->dispose(object);
}

static void
matrix_room_finalize(
	GObject *object
){
	MatrixRoom *self;

	self = MATRIX_ROOM(object);
	g_free(self->room_id);
	g_hash_table_unref(self->state);
	g_hash_table_unref(self->sticky);
	g_hash_table_unref(self->sticky_expiry);
	g_hash_table_unref(self->members);
	g_object_unref(self->member_list);
	g_hash_table_unref(self->account_data);
	g_hash_table_unref(self->receipts);
	g_clear_pointer(&self->stripped, json_array_unref);
	g_free(self->display_name);
	g_free(self->name);
	g_free(self->topic);
	g_free(self->avatar_url);
	g_free(self->canonical_alias);
	g_free(self->room_version);
	g_free(self->creator);
	g_strfreev(self->additional_creators);
	g_free(self->encryption_algorithm);
	g_clear_pointer(&self->power_levels, json_object_unref);
	g_strfreev(self->heroes);
	g_strfreev(self->tags);
	g_strfreev(self->space_children);
	g_strfreev(self->space_parents);
	g_free(self->tombstone_replacement);
	g_free(self->tombstone_body);
	g_strfreev(self->pinned);
	g_strfreev(self->typing);
	g_free(self->fully_read);
	g_hash_table_unref(self->threads);
	g_object_unref(self->thread_list);
	g_hash_table_unref(self->thread_counts);
	G_OBJECT_CLASS(matrix_room_parent_class)->finalize(object);
}

static void
matrix_room_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixRoom *self;

	self = MATRIX_ROOM(object);
	switch (prop_id)
	{
	case PROP_ROOM_ID:               g_value_set_string(value, self->room_id); break;
	case PROP_DISPLAY_NAME:          g_value_set_string(value, matrix_room_get_display_name(self)); break;
	case PROP_NAME:                  g_value_set_string(value, self->name); break;
	case PROP_TOPIC:                 g_value_set_string(value, self->topic); break;
	case PROP_AVATAR_URL:            g_value_set_string(value, self->avatar_url); break;
	case PROP_CANONICAL_ALIAS:       g_value_set_string(value, self->canonical_alias); break;
	case PROP_JOIN_RULE:             g_value_set_enum(value, self->join_rule); break;
	case PROP_HISTORY_VISIBILITY:    g_value_set_enum(value, self->history_visibility); break;
	case PROP_GUEST_ACCESS:          g_value_set_enum(value, self->guest_access); break;
	case PROP_ENCRYPTED:             g_value_set_boolean(value, self->encrypted); break;
	case PROP_MEMBERSHIP:            g_value_set_enum(value, self->membership); break;
	case PROP_IS_DIRECT:             g_value_set_boolean(value, self->is_direct); break;
	case PROP_IS_SPACE:              g_value_set_boolean(value, self->is_space); break;
	case PROP_NOTIFICATION_COUNT:    g_value_set_uint(value, self->notification_count); break;
	case PROP_HIGHLIGHT_COUNT:       g_value_set_uint(value, self->highlight_count); break;
	case PROP_TOMBSTONE_REPLACEMENT: g_value_set_string(value, self->tombstone_replacement); break;
	case PROP_TYPING_USER_IDS:       g_value_set_boxed(value, self->typing); break;
	case PROP_FULLY_READ:            g_value_set_string(value, self->fully_read); break;
	case PROP_TAGS:                  g_value_set_boxed(value, self->tags); break;
	case PROP_PINNED_EVENTS:         g_value_set_boxed(value, self->pinned); break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

#define RO_NOTIFY (G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY)

static void
matrix_room_class_init(
	MatrixRoomClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_room_dispose;
	object_class->finalize = matrix_room_finalize;
	object_class->get_property = matrix_room_get_property;

	/**
	 * MatrixRoom:room-id:
	 *
	 * The room id.
	 */
	properties[PROP_ROOM_ID] = g_param_spec_string("room-id", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixRoom:display-name:
	 *
	 * The computed display name (spec "Calculating the display name for
	 * a room").
	 */
	properties[PROP_DISPLAY_NAME] = g_param_spec_string("display-name", NULL, NULL, NULL, RO_NOTIFY);
	/**
	 * MatrixRoom:name:
	 *
	 * The sanitised `m.room.name`, or %NULL.
	 */
	properties[PROP_NAME] = g_param_spec_string("name", NULL, NULL, NULL, RO_NOTIFY);
	/**
	 * MatrixRoom:topic:
	 *
	 * The `m.room.topic`, or %NULL (untrusted text).
	 */
	properties[PROP_TOPIC] = g_param_spec_string("topic", NULL, NULL, NULL, RO_NOTIFY);
	/**
	 * MatrixRoom:avatar-url:
	 *
	 * The validated `mxc://` room avatar, or %NULL.
	 */
	properties[PROP_AVATAR_URL] = g_param_spec_string("avatar-url", NULL, NULL, NULL, RO_NOTIFY);
	/**
	 * MatrixRoom:canonical-alias:
	 *
	 * The validated canonical alias, or %NULL.
	 */
	properties[PROP_CANONICAL_ALIAS] = g_param_spec_string("canonical-alias", NULL, NULL, NULL, RO_NOTIFY);
	/**
	 * MatrixRoom:join-rule:
	 *
	 * The join rule.
	 */
	properties[PROP_JOIN_RULE] = g_param_spec_enum("join-rule", NULL, NULL, MATRIX_TYPE_JOIN_RULE,
		MATRIX_JOIN_RULE_UNKNOWN, RO_NOTIFY);
	/**
	 * MatrixRoom:history-visibility:
	 *
	 * The history visibility.
	 */
	properties[PROP_HISTORY_VISIBILITY] = g_param_spec_enum("history-visibility", NULL, NULL,
		MATRIX_TYPE_HISTORY_VISIBILITY, MATRIX_HISTORY_VISIBILITY_SHARED, RO_NOTIFY);
	/**
	 * MatrixRoom:guest-access:
	 *
	 * The guest access setting.
	 */
	properties[PROP_GUEST_ACCESS] = g_param_spec_enum("guest-access", NULL, NULL, MATRIX_TYPE_GUEST_ACCESS,
		MATRIX_GUEST_ACCESS_FORBIDDEN, RO_NOTIFY);
	/**
	 * MatrixRoom:encrypted:
	 *
	 * Whether the room is encrypted.  Once %TRUE it never becomes %FALSE.
	 */
	properties[PROP_ENCRYPTED] = g_param_spec_boolean("encrypted", NULL, NULL, FALSE, RO_NOTIFY);
	/**
	 * MatrixRoom:membership:
	 *
	 * The own user's membership.
	 */
	properties[PROP_MEMBERSHIP] = g_param_spec_enum("membership", NULL, NULL, MATRIX_TYPE_MEMBERSHIP,
		MATRIX_MEMBERSHIP_NONE, RO_NOTIFY);
	/**
	 * MatrixRoom:is-direct:
	 *
	 * Whether `m.direct` account data lists this room.
	 */
	properties[PROP_IS_DIRECT] = g_param_spec_boolean("is-direct", NULL, NULL, FALSE, RO_NOTIFY);
	/**
	 * MatrixRoom:is-space:
	 *
	 * Whether the room is a space (`m.room.create` type `m.space`).
	 */
	properties[PROP_IS_SPACE] = g_param_spec_boolean("is-space", NULL, NULL, FALSE, RO_NOTIFY);
	/**
	 * MatrixRoom:notification-count:
	 *
	 * Unread notifications reported by the server.
	 */
	properties[PROP_NOTIFICATION_COUNT] = g_param_spec_uint("notification-count", NULL, NULL, 0, G_MAXUINT, 0,
		RO_NOTIFY);
	/**
	 * MatrixRoom:highlight-count:
	 *
	 * Unread highlights reported by the server.
	 */
	properties[PROP_HIGHLIGHT_COUNT] = g_param_spec_uint("highlight-count", NULL, NULL, 0, G_MAXUINT, 0,
		RO_NOTIFY);
	/**
	 * MatrixRoom:tombstone-replacement:
	 *
	 * The room that replaced this one (`m.room.tombstone`), or %NULL.
	 */
	properties[PROP_TOMBSTONE_REPLACEMENT] = g_param_spec_string("tombstone-replacement", NULL, NULL, NULL,
		RO_NOTIFY);
	/**
	 * MatrixRoom:typing-user-ids:
	 *
	 * The users currently typing.
	 */
	properties[PROP_TYPING_USER_IDS] = g_param_spec_boxed("typing-user-ids", NULL, NULL, G_TYPE_STRV, RO_NOTIFY);
	/**
	 * MatrixRoom:fully-read:
	 *
	 * The own fully-read marker (`m.fully_read`), or %NULL.
	 */
	properties[PROP_FULLY_READ] = g_param_spec_string("fully-read", NULL, NULL, NULL, RO_NOTIFY);
	/**
	 * MatrixRoom:tags:
	 *
	 * The room's tags (`m.tag`).
	 */
	properties[PROP_TAGS] = g_param_spec_boxed("tags", NULL, NULL, G_TYPE_STRV, RO_NOTIFY);
	/**
	 * MatrixRoom:pinned-events:
	 *
	 * The pinned event ids (`m.room.pinned_events`).
	 */
	properties[PROP_PINNED_EVENTS] = g_param_spec_boxed("pinned-events", NULL, NULL, G_TYPE_STRV, RO_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixRoom::security-warning:
	 * @self: the room
	 * @error: what was refused (%MATRIX_ERROR_UNTRUSTED)
	 *
	 * Emitted when the room refuses data on security grounds, e.g. an
	 * attempt to disable or downgrade encryption.
	 */
	signals[SIGNAL_SECURITY_WARNING] = g_signal_new("security-warning", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_ERROR);
	/**
	 * MatrixRoom::receipts-changed:
	 * @self: the room
	 *
	 * Emitted after read receipts changed.
	 */
	signals[SIGNAL_RECEIPTS_CHANGED] = g_signal_new("receipts-changed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 0);
	/**
	 * MatrixRoom::state-changed:
	 * @self: the room
	 * @event_type: the state event type that changed
	 * @state_key: its state key
	 *
	 * Emitted after a state event was applied.
	 */
	signals[SIGNAL_STATE_CHANGED] = g_signal_new("state-changed", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRING, G_TYPE_STRING);
	/**
	 * MatrixRoom::sticky-event:
	 * @self: the room
	 * @event: the sticky #MatrixEvent (possibly `m.room.encrypted`)
	 *
	 * Emitted for each MSC4354 sticky event a sync delivers, from the
	 * room's `msc4354_sticky` section or its timeline (an event carrying a
	 * `msc4354_sticky` duration).  MatrixRTC call memberships travel this
	 * way.  The event is untrusted; see matrix_room_get_sticky_events().
	 */
	signals[SIGNAL_STICKY_EVENT] = g_signal_new("sticky-event", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, MATRIX_TYPE_EVENT);
}

static void
matrix_room_init(
	MatrixRoom *self
){
	self->state = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	self->sticky = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	self->sticky_expiry = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->members = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	self->member_list = g_list_store_new(MATRIX_TYPE_ROOM_MEMBER);
	self->account_data = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)json_object_unref);
	self->receipts = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)matrix_receipt_unref);
	self->joined_count = -1;
	self->invited_count = -1;
	self->tags = g_new0(gchar *, 1);
	self->space_children = g_new0(gchar *, 1);
	self->space_parents = g_new0(gchar *, 1);
	self->pinned = g_new0(gchar *, 1);
	self->typing = g_new0(gchar *, 1);
	self->threads = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	self->thread_list = g_list_store_new(MATRIX_TYPE_THREAD);
	self->thread_counts = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
}

/* ── Thread internals (matrix-thread.c) ──────────────────────────────── */

GHashTable *
matrix_room_get_thread_table_internal(
	MatrixRoom *self
){
	return self->threads;
}

GListStore *
matrix_room_get_thread_store_internal(
	MatrixRoom *self
){
	return self->thread_list;
}

GHashTable *
matrix_room_get_thread_counts_internal(
	MatrixRoom *self
){
	return self->thread_counts;
}

/* ── Internal construction ───────────────────────────────────────────── */

MatrixRoom *
matrix_room_new_internal(
	MatrixClient *client,
	const gchar  *room_id
){
	MatrixRoom *self;

	self = g_object_new(MATRIX_TYPE_ROOM, NULL);
	self->client = client;
	g_object_add_weak_pointer(G_OBJECT(client), (gpointer *)&self->client);
	self->room_id = g_strdup(room_id);
	self->timeline = matrix_timeline_new_internal(self);
	self->display_name = g_strdup("Empty Room");
	return self;
}

void
matrix_room_detach_internal(
	MatrixRoom *self
){
	if (self->client != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->client), (gpointer *)&self->client);
		self->client = NULL;
	}
}

MatrixClient *
matrix_room_get_client_internal(
	MatrixRoom *self
){
	return self->client;
}

const gchar *
matrix_room_get_own_user_id_internal(
	MatrixRoom *self
){
	return self->client != NULL ? matrix_client_get_user_id(self->client) : NULL;
}

static MatrixStore *
room_store(
	MatrixRoom *self
){
	return self->client != NULL ? matrix_client_get_store(self->client) : NULL;
}

/* ── Small helpers ───────────────────────────────────────────────────── */

/* Replaces a string field and notifies if it changed. */
static void
set_string(
	MatrixRoom  *self,
	gchar      **field,
	const gchar *value,
	guint        prop
){
	if (g_strcmp0(*field, value) == 0)
		return;
	g_free(*field);
	*field = g_strdup(value);
	if (prop != PROP_0)
		g_object_notify_by_pspec(G_OBJECT(self), properties[prop]);
}

static void
set_strv(
	MatrixRoom *self,
	gchar    ***field,
	gchar     **value,
	guint       prop
){
	if (g_strv_equal((const gchar * const *)*field, (const gchar * const *)value))
	{
		g_strfreev(value);
		return;
	}
	g_strfreev(*field);
	*field = value;
	if (prop != PROP_0)
		g_object_notify_by_pspec(G_OBJECT(self), properties[prop]);
}

static guint
room_version_number(
	const gchar *room_version
){
	const gchar *p;

	if (room_version == NULL || *room_version == '\0')
		return 1;
	for (p = room_version; *p != '\0'; p++)
		if (!g_ascii_isdigit(*p))
			return G_MAXUINT;
	if (strlen(room_version) > 6)
		return G_MAXUINT;
	return (guint)g_ascii_strtoull(room_version, NULL, 10);
}

/* A power-level value: an integer, or (rooms v1-9) a numeric string. */
static gboolean
pl_value(
	JsonObject  *object,
	const gchar *member,
	gint64      *out
){
	const gchar *text;
	gchar *end;
	gint64 value;

	if (object == NULL)
		return FALSE;
	if (matrix_json_object_get_int(object, member, out))
		return TRUE;
	text = matrix_json_object_get_string(object, member);
	if (text == NULL || *text == '\0' || strlen(text) > 20)
		return FALSE;
	value = g_ascii_strtoll(text, &end, 10);
	if (*end != '\0')
		return FALSE;
	*out = value;
	return TRUE;
}

static gint64
pl_get(
	JsonObject  *object,
	const gchar *member,
	gint64       fallback
){
	gint64 value;

	return pl_value(object, member, &value) ? value : fallback;
}

/* "A", "A and B", "A, B and C" */
static gchar *
join_names(
	GPtrArray *names
){
	GString *out;
	guint i;

	out = g_string_new(NULL);
	for (i = 0; i < names->len; i++)
	{
		if (i > 0)
			g_string_append(out, i == names->len - 1 ? " and " : ", ");
		g_string_append(out, g_ptr_array_index(names, i));
	}
	return g_string_free(out, FALSE);
}

/* ── Names ───────────────────────────────────────────────────────────── */

static gboolean
member_is_present(
	MatrixRoomMember *member
){
	MatrixMembership m;

	m = matrix_room_member_get_membership(member);
	return m == MATRIX_MEMBERSHIP_JOIN || m == MATRIX_MEMBERSHIP_INVITE;
}

/*
 * recompute_member_names:
 * Disambiguates display names: a name shared by two present (joined or
 * invited) members, or one that looks like a user id, is shown as
 * "name (@user:server)".
 */
static void
recompute_member_names(
	MatrixRoom *self
){
	g_autoptr(GHashTable) counts = NULL;
	GHashTableIter iter;
	gpointer value;

	counts = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_iter_init(&iter, self->members);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		const gchar *raw;

		raw = matrix_room_member_get_raw_display_name(value);
		if (raw != NULL && member_is_present(value))
			g_hash_table_insert(counts, (gpointer)raw,
			                    GUINT_TO_POINTER(GPOINTER_TO_UINT(g_hash_table_lookup(counts, raw)) + 1));
	}

	g_hash_table_iter_init(&iter, self->members);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixRoomMember *member;
		const gchar *raw;
		g_autofree gchar *name = NULL;

		member = value;
		raw = matrix_room_member_get_raw_display_name(member);
		if (raw != NULL && (GPOINTER_TO_UINT(g_hash_table_lookup(counts, raw)) > 1 ||
		                    (raw[0] == '@' && strchr(raw, ':') != NULL)))
			name = g_strdup_printf("%s (%s)", raw, matrix_room_member_get_user_id(member));
		matrix_room_member_set_display_name_internal(member, name);
	}
}

static gint
compare_user_ids(
	gconstpointer a,
	gconstpointer b
){
	return g_strcmp0(*(const gchar * const *)a, *(const gchar * const *)b);
}

/*
 * recompute_display_name:
 * The spec algorithm: m.room.name, then the canonical alias, then the
 * heroes ("Alice, Bob and 3 others"), then "Empty Room" (with "(was
 * ...)" when the heroes have all left).
 */
static void
recompute_display_name(
	MatrixRoom *self
){
	g_autoptr(GPtrArray) hero_ids = NULL;
	g_autoptr(GPtrArray) names = NULL;
	g_autofree gchar *result = NULL;
	const gchar *own;
	gint64 joined;
	gint64 invited;
	gint64 others;
	guint i;

	if (self->name != NULL)
	{
		set_string(self, &self->display_name, self->name, PROP_DISPLAY_NAME);
		return;
	}
	if (self->canonical_alias != NULL)
	{
		set_string(self, &self->display_name, self->canonical_alias, PROP_DISPLAY_NAME);
		return;
	}

	own = matrix_room_get_own_user_id_internal(self);
	hero_ids = g_ptr_array_new();
	joined = self->joined_count;
	invited = self->invited_count;
	if (joined < 0 || invited < 0)
	{
		GHashTableIter iter;
		gpointer value;

		joined = 0;
		invited = 0;
		g_hash_table_iter_init(&iter, self->members);
		while (g_hash_table_iter_next(&iter, NULL, &value))
		{
			MatrixMembership m;

			m = matrix_room_member_get_membership(value);
			joined += m == MATRIX_MEMBERSHIP_JOIN;
			invited += m == MATRIX_MEMBERSHIP_INVITE;
		}
	}

	/* Heroes: the server's summary, else present members but ourselves. */
	if (self->heroes != NULL)
	{
		for (i = 0; self->heroes[i] != NULL; i++)
			if (g_strcmp0(self->heroes[i], own) != 0)
				g_ptr_array_add(hero_ids, self->heroes[i]);
	}
	else
	{
		GHashTableIter iter;
		gpointer key;
		gpointer value;

		g_hash_table_iter_init(&iter, self->members);
		while (g_hash_table_iter_next(&iter, &key, &value))
			if (g_strcmp0(key, own) != 0 && member_is_present(value))
				g_ptr_array_add(hero_ids, key);
		g_ptr_array_sort(hero_ids, compare_user_ids);
		if (hero_ids->len > MATRIX_ROOM_MAX_HEROES)
			g_ptr_array_set_size(hero_ids, MATRIX_ROOM_MAX_HEROES);
	}

	names = g_ptr_array_new();
	for (i = 0; i < hero_ids->len; i++)
	{
		MatrixRoomMember *member;

		member = g_hash_table_lookup(self->members, g_ptr_array_index(hero_ids, i));
		g_ptr_array_add(names, (gpointer)(member != NULL ? matrix_room_member_get_display_name(member)
		                                                 : g_ptr_array_index(hero_ids, i)));
	}

	others = joined + invited;
	if (self->membership == MATRIX_MEMBERSHIP_JOIN || self->membership == MATRIX_MEMBERSHIP_INVITE)
		others--;

	if (names->len == 0)
		result = g_strdup("Empty Room");
	else if (others <= 0)
	{
		g_autofree gchar *was = NULL;

		was = join_names(names);
		result = g_strdup_printf("Empty Room (was %s)", was);
	}
	else if ((gint64)names->len < others)
	{
		GString *out;

		/* "A, B, C and N others" */
		out = g_string_new(NULL);
		for (i = 0; i < names->len; i++)
		{
			if (i > 0)
				g_string_append(out, ", ");
			g_string_append(out, g_ptr_array_index(names, i));
		}
		g_string_append_printf(out, " and %" G_GINT64_FORMAT " other%s", others - (gint64)hero_ids->len,
		                       others - (gint64)hero_ids->len == 1 ? "" : "s");
		result = g_string_free(out, FALSE);
	}
	else
		result = join_names(names);
	set_string(self, &self->display_name, result, PROP_DISPLAY_NAME);
}

/* ── Power levels ────────────────────────────────────────────────────── */

static gboolean
is_creator(
	MatrixRoom  *self,
	const gchar *user_id
){
	if (g_strcmp0(user_id, self->creator) == 0)
		return TRUE;
	return self->additional_creators != NULL &&
	       g_strv_contains((const gchar * const *)self->additional_creators, user_id);
}

/**
 * matrix_room_get_user_power_level:
 * @self: a #MatrixRoom
 * @user_id: a user id
 *
 * The user's power level: `users[user_id]`, else `users_default`; with no
 * power-levels event, 100 for the creator and 0 for everyone else.  In
 * room version 12 and later, creators have unlimited power
 * (%G_MAXINT64).
 *
 * Returns: the power level
 */
gint64
matrix_room_get_user_power_level(
	MatrixRoom  *self,
	const gchar *user_id
){
	JsonObject *users;
	gint64 level;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), 0);
	g_return_val_if_fail(user_id != NULL, 0);

	if (room_version_number(self->room_version) >= 12 && is_creator(self, user_id))
		return G_MAXINT64;
	if (self->power_levels == NULL)
		return g_strcmp0(user_id, self->creator) == 0 ? 100 : 0;
	users = matrix_json_get_object(self->power_levels, "users");
	if (pl_value(users, user_id, &level))
		return level;
	return pl_get(self->power_levels, "users_default", 0);
}

/**
 * matrix_room_can_user:
 * @self: a #MatrixRoom
 * @user_id: a user id
 * @action: what to check
 * @event_type: (nullable): the event type for %MATRIX_ROOM_ACTION_SEND_MESSAGE
 *   and %MATRIX_ROOM_ACTION_SEND_STATE
 *
 * Evaluates the power levels for @action, with the spec defaults
 * (`state_default` 50 with a power-levels event and 0 without, `ban`,
 * `kick`, `redact` and `notifications.room` 50, `invite` 0,
 * `events_default` 0).  This is a UI model: the server enforces the
 * authoritative rules.
 *
 * Returns: %TRUE if @user_id may perform @action
 */
gboolean
matrix_room_can_user(
	MatrixRoom      *self,
	const gchar     *user_id,
	MatrixRoomAction action,
	const gchar     *event_type
){
	JsonObject *pl;
	JsonObject *events;
	gint64 user_level;
	gint64 required;
	gint64 redaction_level;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(user_id != NULL, FALSE);

	pl = self->power_levels;
	events = matrix_json_get_object(pl, "events");
	user_level = matrix_room_get_user_power_level(self, user_id);
	redaction_level = pl_get(events, "m.room.redaction", pl_get(pl, "events_default", 0));

	switch (action)
	{
	case MATRIX_ROOM_ACTION_SEND_MESSAGE:
		required = event_type != NULL ? pl_get(events, event_type, pl_get(pl, "events_default", 0))
		                              : pl_get(pl, "events_default", 0);
		break;
	case MATRIX_ROOM_ACTION_SEND_STATE:
		required = pl_get(pl, "state_default", pl != NULL ? 50 : 0);
		if (event_type != NULL)
			required = pl_get(events, event_type, required);
		break;
	case MATRIX_ROOM_ACTION_INVITE:
		required = pl_get(pl, "invite", 0);
		break;
	case MATRIX_ROOM_ACTION_KICK:
		required = pl_get(pl, "kick", 50);
		break;
	case MATRIX_ROOM_ACTION_BAN:
		required = pl_get(pl, "ban", 50);
		break;
	case MATRIX_ROOM_ACTION_REDACT_OWN:
		required = redaction_level;
		break;
	case MATRIX_ROOM_ACTION_REDACT_OTHERS:
		required = MAX(pl_get(pl, "redact", 50), redaction_level);
		break;
	case MATRIX_ROOM_ACTION_NOTIFY_ROOM:
		required = pl_get(matrix_json_get_object(pl, "notifications"), "room", 50);
		break;
	default:
		return FALSE;
	}
	return user_level >= required;
}

static void
update_member_power_levels(
	MatrixRoom *self
){
	GHashTableIter iter;
	gpointer key;
	gpointer value;

	g_hash_table_iter_init(&iter, self->members);
	while (g_hash_table_iter_next(&iter, &key, &value))
		matrix_room_member_set_power_level_internal(value, matrix_room_get_user_power_level(self, key));
}

/* ── State application ───────────────────────────────────────────────── */

static void
security_warning(
	MatrixRoom  *self,
	const gchar *what
){
	g_autoptr(GError) error = NULL;

	error = g_error_new(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED, "%s in %s", what, self->room_id);
	g_message("Refused: %s", error->message);
	g_signal_emit(self, signals[SIGNAL_SECURITY_WARNING], 0, error);
}

/*
 * apply_encryption:
 * Returns FALSE when the event must not replace the current state (a
 * downgrade or removal attempt on an encrypted room).
 */
static gboolean
apply_encryption(
	MatrixRoom *self,
	JsonObject *content
){
	const gchar *algorithm;

	algorithm = matrix_json_object_get_string(content, "algorithm");
	if (algorithm != NULL && (*algorithm == '\0' || strlen(algorithm) > 255))
		algorithm = NULL;

	if (!self->encrypted)
	{
		if (algorithm == NULL)
			return TRUE;   /* nothing to enable; harmless */
		self->encrypted = TRUE;
		set_string(self, &self->encryption_algorithm, algorithm, PROP_0);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_ENCRYPTED]);
		return TRUE;
	}
	if (algorithm == NULL || g_strcmp0(algorithm, self->encryption_algorithm) != 0)
	{
		security_warning(self, "an m.room.encryption event that disables or changes encryption");
		return FALSE;
	}
	return TRUE;
}

static void
apply_member(
	MatrixRoom  *self,
	const gchar *user_id,
	JsonObject  *content
){
	MatrixRoomMember *member;
	MatrixMembership membership;

	if (!matrix_id_is_valid_user_id(user_id))
		return;
	membership = matrix_membership_from_string(matrix_json_object_get_string(content, "membership"));
	member = g_hash_table_lookup(self->members, user_id);
	if (member == NULL)
	{
		member = matrix_room_member_new_internal(user_id);
		g_hash_table_insert(self->members, g_strdup(user_id), member);
		g_list_store_append(self->member_list, member);
		matrix_room_member_set_power_level_internal(member, matrix_room_get_user_power_level(self, user_id));
	}
	matrix_room_member_update_internal(member, membership,
	                                   matrix_json_object_get_string(content, "displayname"),
	                                   matrix_json_object_get_string(content, "avatar_url"));
	self->names_dirty = TRUE;

	/* Our own member event refines leave vs ban. */
	if (g_strcmp0(user_id, matrix_room_get_own_user_id_internal(self)) == 0 &&
	    membership == MATRIX_MEMBERSHIP_BAN && self->membership == MATRIX_MEMBERSHIP_LEAVE)
		matrix_room_set_membership_internal(self, MATRIX_MEMBERSHIP_BAN);
}

/* Adds or removes @room_id in a space-link list (children or parents). */
static void
apply_space_link(
	MatrixRoom  *self,
	gchar     ***field,
	const gchar *room_id,
	JsonObject  *content
){
	g_autoptr(GPtrArray) list = NULL;
	JsonArray *via;
	gboolean present;
	guint i;

	if (!matrix_id_is_valid_room_id(room_id))
		return;
	via = matrix_json_get_array(content, "via");
	present = via != NULL && json_array_get_length(via) > 0;
	list = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; (*field)[i] != NULL; i++)
		if (strcmp((*field)[i], room_id) != 0)
			g_ptr_array_add(list, g_strdup((*field)[i]));
	if (present && list->len < MATRIX_ROOM_MAX_SPACE_LINKS)
		g_ptr_array_add(list, g_strdup(room_id));
	g_ptr_array_add(list, NULL);
	set_strv(self, field, (gchar **)g_ptr_array_free(g_steal_pointer(&list), FALSE), PROP_0);
}

/*
 * apply_state:
 * The single place room state changes.  @event is NULL for stripped
 * state (invites, knocks).  Returns FALSE when the event was refused (it
 * must then not be stored or persisted).
 */
static gboolean
apply_state(
	MatrixRoom  *self,
	const gchar *type,
	const gchar *state_key,
	const gchar *sender,
	JsonObject  *content,
	MatrixEvent *event
){
	if (type == NULL || state_key == NULL || content == NULL)
		return FALSE;

	if (strcmp(type, "m.room.encryption") == 0)
	{
		if (*state_key != '\0' || !apply_encryption(self, content))
			return FALSE;
	}
	else if (strcmp(type, "m.room.member") == 0)
		apply_member(self, state_key, content);
	else if (*state_key != '\0' && strcmp(type, "m.space.child") != 0 && strcmp(type, "m.space.parent") != 0)
		;   /* other keyed state: stored only */
	else if (strcmp(type, "m.room.create") == 0)
	{
		const gchar *version;
		const gchar *creator;

		version = matrix_json_object_get_string(content, "room_version");
		if (version == NULL || *version == '\0' || strlen(version) > 32)
			version = "1";
		/* The version (which decides whether creators hold unlimited
		 * power) and who the creators are come from the real create
		 * event only: stripped state is unsigned (#706).  is_space,
		 * below, may come from an invite's, for display. */
		if (event != NULL)
		{
			set_string(self, &self->room_version, version, PROP_0);
			creator = room_version_number(version) < 11 ? matrix_json_object_get_string(content, "creator") : sender;
			if (!matrix_id_is_valid_user_id(creator))
				creator = sender;
			set_string(self, &self->creator, matrix_id_is_valid_user_id(creator) ? creator : NULL, PROP_0);
			g_strfreev(self->additional_creators);
			self->additional_creators = matrix_json_array_to_id_strv(
				matrix_json_get_array(content, "additional_creators"), matrix_id_is_valid_user_id, 100);
		}
		if (self->is_space != (g_strcmp0(matrix_json_object_get_string(content, "type"), "m.space") == 0))
		{
			self->is_space = !self->is_space;
			g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_IS_SPACE]);
		}
		update_member_power_levels(self);
	}
	else if (strcmp(type, "m.room.name") == 0)
	{
		const gchar *raw;
		g_autofree gchar *clean = NULL;

		raw = matrix_json_object_get_string(content, "name");
		if (raw != NULL && *raw != '\0')
			clean = matrix_sanitize_server_text(raw);
		set_string(self, &self->name, clean != NULL && *clean != '\0' ? clean : NULL, PROP_NAME);
	}
	else if (strcmp(type, "m.room.topic") == 0)
	{
		const gchar *topic;

		topic = matrix_json_object_get_string(content, "topic");
		if (topic != NULL && (*topic == '\0' || strlen(topic) > MAX_TOPIC_LEN))
			topic = NULL;
		set_string(self, &self->topic, topic, PROP_TOPIC);
	}
	else if (strcmp(type, "m.room.avatar") == 0)
	{
		const gchar *url;

		url = matrix_json_object_get_string(content, "url");
		set_string(self, &self->avatar_url, matrix_mxc_uri_is_valid(url) ? url : NULL, PROP_AVATAR_URL);
	}
	else if (strcmp(type, "m.room.canonical_alias") == 0)
	{
		const gchar *alias;

		alias = matrix_json_object_get_string(content, "alias");
		set_string(self, &self->canonical_alias, matrix_id_is_valid_room_alias(alias) ? alias : NULL,
		           PROP_CANONICAL_ALIAS);
	}
	else if (strcmp(type, "m.room.join_rules") == 0)
	{
		MatrixJoinRule rule;

		rule = join_rule_from_string(matrix_json_object_get_string(content, "join_rule"));
		if (rule != self->join_rule)
		{
			self->join_rule = rule;
			g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_JOIN_RULE]);
		}
	}
	else if (strcmp(type, "m.room.history_visibility") == 0)
	{
		const gchar *value;
		MatrixHistoryVisibility v;

		value = matrix_json_object_get_string(content, "history_visibility");
		v = g_strcmp0(value, "invited") == 0 ? MATRIX_HISTORY_VISIBILITY_INVITED
		  : g_strcmp0(value, "joined") == 0 ? MATRIX_HISTORY_VISIBILITY_JOINED
		  : g_strcmp0(value, "world_readable") == 0 ? MATRIX_HISTORY_VISIBILITY_WORLD_READABLE
		  : MATRIX_HISTORY_VISIBILITY_SHARED;
		if (v != self->history_visibility)
		{
			self->history_visibility = v;
			g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_HISTORY_VISIBILITY]);
		}
	}
	else if (strcmp(type, "m.room.guest_access") == 0)
	{
		MatrixGuestAccess g;

		g = g_strcmp0(matrix_json_object_get_string(content, "guest_access"), "can_join") == 0
			? MATRIX_GUEST_ACCESS_CAN_JOIN : MATRIX_GUEST_ACCESS_FORBIDDEN;
		if (g != self->guest_access)
		{
			self->guest_access = g;
			g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_GUEST_ACCESS]);
		}
	}
	else if (strcmp(type, "m.room.power_levels") == 0 && event != NULL)
	{
		/* Power levels from the real event only: stripped state is
		 * unsigned (#706). */
		g_clear_pointer(&self->power_levels, json_object_unref);
		self->power_levels = matrix_json_object_copy(content);
		update_member_power_levels(self);
	}
	else if (strcmp(type, "m.room.tombstone") == 0 && event != NULL)
	{
		/* A keyed tombstone never gets here (keyed state is stored only,
		 * above).  Stripped state (event == NULL) is the inviting
		 * server's word, unsigned: it names no replacement (#706). */
		const gchar *replacement;
		const gchar *body;

		replacement = matrix_json_object_get_string(content, "replacement_room");
		body = matrix_json_object_get_string(content, "body");
		set_string(self, &self->tombstone_body, body != NULL && strlen(body) <= MAX_TOPIC_LEN ? body : NULL, PROP_0);
		set_string(self, &self->tombstone_replacement,
		           matrix_id_is_valid_room_id(replacement) ? replacement : NULL, PROP_TOMBSTONE_REPLACEMENT);
	}
	else if (strcmp(type, "m.room.pinned_events") == 0)
		set_strv(self, &self->pinned,
		         matrix_json_array_to_id_strv(matrix_json_get_array(content, "pinned"),
		                                      matrix_id_is_valid_event_id, MATRIX_ROOM_MAX_PINNED),
		         PROP_PINNED_EVENTS);
	else if (strcmp(type, "m.space.child") == 0)
		apply_space_link(self, &self->space_children, state_key, content);
	else if (strcmp(type, "m.space.parent") == 0)
		apply_space_link(self, &self->space_parents, state_key, content);

	/* Keep the event (stripped state has none to keep). */
	if (event != NULL)
		g_hash_table_replace(self->state, g_strconcat(type, STATE_KEY_SEP, state_key, NULL), g_object_ref(event));
	g_signal_emit(self, signals[SIGNAL_STATE_CHANGED], 0, type, state_key);
	return TRUE;
}

/* Applies and (unless restoring) persists one state event. */
static gboolean
apply_state_event(
	MatrixRoom  *self,
	MatrixEvent *event,
	GError     **error
){
	MatrixStore *store;
	g_autofree gchar *json = NULL;

	if (!apply_state(self, matrix_event_get_event_type(event), matrix_event_get_state_key(event),
	                 matrix_event_get_sender(event), matrix_event_get_content(event), event))
		return TRUE;   /* refused: nothing to persist, not an error */
	store = room_store(self);
	if (self->restoring || store == NULL)
		return TRUE;
	json = matrix_event_to_json_string(event);
	return matrix_store_set_state_event(store, self->room_id, matrix_event_get_event_type(event),
	                                    matrix_event_get_state_key(event), json, error);
}

/*
 * matrix_room_redact_state_internal:
 *
 * Applies @redaction to the current state: when its target is the current
 * event of some type and state key, the room goes by what is left of it (a
 * redacted name, topic, avatar or display name is not shown any more), and
 * that is what is stored.  The sender must be allowed to, as for messages.
 * m.room.encryption is left alone: encryption never goes away, and its
 * parameters stay those we saw.
 */
void
matrix_room_redact_state_internal(
	MatrixRoom  *self,
	MatrixEvent *redaction
){
	g_autoptr(MatrixEvent) target = NULL;
	g_autoptr(GError) error = NULL;
	GHashTableIter iter;
	gpointer value;
	const gchar *target_id;
	const gchar *sender;

	target_id = matrix_redaction_event_get_redacts(MATRIX_REDACTION_EVENT(redaction));
	sender = matrix_event_get_sender(redaction);
	if (target_id == NULL)
		return;
	g_hash_table_iter_init(&iter, self->state);
	while (target == NULL && g_hash_table_iter_next(&iter, NULL, &value))
		if (g_strcmp0(matrix_event_get_event_id(value), target_id) == 0)
			target = g_object_ref(value);
	if (target == NULL || g_strcmp0(matrix_event_get_event_type(target), "m.room.encryption") == 0 ||
	    (g_strcmp0(sender, matrix_event_get_sender(target)) != 0 &&
	     !matrix_room_can_user(self, sender, MATRIX_ROOM_ACTION_REDACT_OTHERS, NULL)))
		return;
	/* (redacted already if it is the timeline's own object) */
	matrix_event_redact(target, redaction, self->room_version);
	if (!apply_state_event(self, target, &error))
		g_debug("Could not store a redacted state event: %s", error->message);
	if (g_strcmp0(matrix_event_get_event_type(target), "m.room.member") == 0)
		recompute_member_names(self);
	recompute_display_name(self);
}

/* Stripped state (invite/knock): applied without event objects. */
static void
apply_stripped_state(
	MatrixRoom *self,
	JsonArray  *events
){
	guint i;

	for (i = 0; events != NULL && i < json_array_get_length(events) && i < 1000; i++)
	{
		JsonNode *element;
		JsonObject *object;
		const gchar *type;
		const gchar *state_key;
		const gchar *sender;

		element = json_array_get_element(events, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		object = json_node_get_object(element);
		type = matrix_json_object_get_string(object, "type");
		state_key = matrix_json_object_get_string(object, "state_key");
		sender = matrix_json_object_get_string(object, "sender");
		if (type == NULL || strlen(type) > 255 || state_key == NULL || strlen(state_key) > 255 ||
		    !matrix_id_is_valid_user_id(sender))
			continue;
		apply_state(self, type, state_key, sender, matrix_json_get_object(object, "content"), NULL);
	}
}

void
matrix_room_apply_lazy_member_internal(
	MatrixRoom  *self,
	MatrixEvent *event
){
	const gchar *user_id;

	if (g_strcmp0(matrix_event_get_event_type(event), "m.room.member") != 0)
		return;
	user_id = matrix_event_get_state_key(event);
	if (user_id == NULL || g_hash_table_contains(self->members, user_id))
		return;   /* never let historical state override current state */
	apply_state(self, "m.room.member", user_id, matrix_event_get_sender(event),
	            matrix_event_get_content(event), event);
	recompute_member_names(self);
	recompute_display_name(self);
}

/*
 * matrix_room_apply_members_internal:
 * Adds the members of a full member list (m.room.member events, the
 * answer of /members) that lazy loading left out, then recomputes names
 * once (not once per member: a big room has thousands).  Members already
 * known keep their state, which is as current as the list.
 * Returns how many members were added.
 */
guint
matrix_room_apply_members_internal(
	MatrixRoom *self,
	GPtrArray  *events
){
	guint added;
	guint i;

	added = 0;
	for (i = 0; i < events->len; i++)
	{
		MatrixEvent *event;
		const gchar *user_id;

		event = g_ptr_array_index(events, i);
		if (g_strcmp0(matrix_event_get_event_type(event), "m.room.member") != 0)
			continue;
		user_id = matrix_event_get_state_key(event);
		if (user_id == NULL || g_hash_table_contains(self->members, user_id))
			continue;
		apply_state(self, "m.room.member", user_id, matrix_event_get_sender(event),
		            matrix_event_get_content(event), event);
		added++;
	}
	if (added > 0)
	{
		recompute_member_names(self);
		recompute_display_name(self);
	}
	return added;
}

/*
 * matrix_room_members_changed_internal:
 * Members a full member list newer than what we know has with another
 * membership (@events: MatrixEvent*, their m.room.member events).  Not
 * persisted, like all the list says.
 */
void
matrix_room_members_changed_internal(
	MatrixRoom *self,
	GPtrArray  *events
){
	guint i;

	for (i = 0; i < events->len; i++)
	{
		MatrixEvent *event = g_ptr_array_index(events, i);

		if (g_strcmp0(matrix_event_get_event_type(event), "m.room.member") == 0)
			apply_state(self, "m.room.member", matrix_event_get_state_key(event), matrix_event_get_sender(event),
			            matrix_event_get_content(event), event);
	}
	if (events->len > 0)
	{
		recompute_member_names(self);
		recompute_display_name(self);
	}
}

/*
 * matrix_room_members_left_internal:
 * Members (@user_ids: gchar*) a full member list newer than what we know
 * no longer has: they left in a part of the timeline sync skipped.  Not
 * persisted (there is no event to store): a restart finds out again.
 */
void
matrix_room_members_left_internal(
	MatrixRoom *self,
	GPtrArray  *user_ids
){
	guint left;
	guint i;

	left = 0;
	for (i = 0; i < user_ids->len; i++)
	{
		MatrixRoomMember *member;

		member = g_hash_table_lookup(self->members, g_ptr_array_index(user_ids, i));
		if (member == NULL)
			continue;
		matrix_room_member_update_internal(member, MATRIX_MEMBERSHIP_LEAVE,
		                                   matrix_room_member_get_raw_display_name(member),
		                                   matrix_room_member_get_avatar_url(member));
		self->names_dirty = TRUE;
		left++;
	}
	if (left > 0)
	{
		recompute_member_names(self);
		recompute_display_name(self);
	}
}

void
matrix_room_set_membership_internal(
	MatrixRoom      *self,
	MatrixMembership membership
){
	if (membership == self->membership)
		return;
	self->membership = membership;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_MEMBERSHIP]);
}

void
matrix_room_set_direct_internal(
	MatrixRoom *self,
	gboolean    is_direct
){
	if (is_direct == self->is_direct)
		return;
	self->is_direct = is_direct;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_IS_DIRECT]);
}

/* ── Ephemeral events and account data ───────────────────────────────── */

static void
apply_receipts(
	MatrixRoom *self,
	JsonObject *content
){
	JsonObjectIter events_iter;
	const gchar *event_id;
	JsonNode *by_type_node;
	gboolean changed;

	changed = FALSE;
	json_object_iter_init(&events_iter, content);
	while (json_object_iter_next(&events_iter, &event_id, &by_type_node))
	{
		JsonObjectIter type_iter;
		const gchar *receipt_type;
		JsonNode *users_node;

		if (!matrix_id_is_valid_event_id(event_id) || !JSON_NODE_HOLDS_OBJECT(by_type_node))
			continue;
		json_object_iter_init(&type_iter, json_node_get_object(by_type_node));
		while (json_object_iter_next(&type_iter, &receipt_type, &users_node))
		{
			JsonObjectIter user_iter;
			const gchar *user_id;
			JsonNode *data_node;
			MatrixReceiptType rtype;

			if (strcmp(receipt_type, "m.read") == 0)
				rtype = MATRIX_RECEIPT_TYPE_READ;
			else if (strcmp(receipt_type, "m.read.private") == 0)
				rtype = MATRIX_RECEIPT_TYPE_READ_PRIVATE;
			else
				continue;
			if (!JSON_NODE_HOLDS_OBJECT(users_node))
				continue;
			json_object_iter_init(&user_iter, json_node_get_object(users_node));
			while (json_object_iter_next(&user_iter, &user_id, &data_node))
			{
				JsonObject *data;
				const gchar *thread;
				gint64 ts;
				gchar *key;

				if (!matrix_id_is_valid_user_id(user_id) || !JSON_NODE_HOLDS_OBJECT(data_node))
					continue;
				data = json_node_get_object(data_node);
				if (!matrix_json_object_get_int(data, "ts", &ts) || ts < 0)
					ts = 0;
				thread = matrix_json_object_get_string(data, "thread_id");
				if (thread != NULL && strlen(thread) > 255)
					thread = NULL;
				key = g_strdup_printf("%s" STATE_KEY_SEP "%d" STATE_KEY_SEP "%s", user_id, (gint)rtype,
				                      thread != NULL ? thread : "");
				/*
				 * The cap bounds how many receipts are kept, not which
				 * ones may move: a full table still updates a key it
				 * holds and only refuses a new one.  Checked before the
				 * key was built, the cap froze every receipt in the room
				 * once 20000 were held (VENTURE #815).  Our own
				 * receipts are never refused: they are a handful (one
				 * per kind and thread) and the unread counts start at
				 * them.
				 */
				if (g_hash_table_size(self->receipts) >= MAX_RECEIPTS &&
				    !g_hash_table_contains(self->receipts, key) &&
				    g_strcmp0(user_id, matrix_room_get_own_user_id_internal(self)) != 0)
				{
					g_free(key);
					continue;
				}
				g_hash_table_replace(self->receipts, key,
				                     matrix_receipt_new(user_id, event_id, rtype, ts, thread));
				changed = TRUE;
			}
		}
	}
	if (changed)
		g_signal_emit(self, signals[SIGNAL_RECEIPTS_CHANGED], 0);
}

static void
apply_ephemeral(
	MatrixRoom *self,
	JsonArray  *events
){
	guint i;

	for (i = 0; events != NULL && i < json_array_get_length(events) && i < 100; i++)
	{
		JsonNode *element;
		JsonObject *object;
		JsonObject *content;
		const gchar *type;

		element = json_array_get_element(events, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		object = json_node_get_object(element);
		type = matrix_json_object_get_string(object, "type");
		content = matrix_json_get_object(object, "content");
		if (content == NULL)
			continue;
		if (g_strcmp0(type, "m.typing") == 0)
			set_strv(self, &self->typing,
			         matrix_json_array_to_id_strv(matrix_json_get_array(content, "user_ids"),
			                                      matrix_id_is_valid_user_id, MATRIX_ROOM_MAX_TYPING),
			         PROP_TYPING_USER_IDS);
		else if (g_strcmp0(type, "m.receipt") == 0)
			apply_receipts(self, content);
	}
}

/* Applies one room account-data entry (tags, fully-read marker, ...). */
static void
apply_account_data(
	MatrixRoom  *self,
	const gchar *type,
	JsonObject  *content
){
	g_hash_table_replace(self->account_data, g_strdup(type), matrix_json_object_copy(content));

	if (strcmp(type, "m.tag") == 0)
	{
		JsonObject *tags;
		GPtrArray *list;
		JsonObjectIter iter;
		const gchar *tag;
		JsonNode *value;

		tags = matrix_json_get_object(content, "tags");
		list = g_ptr_array_new();
		if (tags != NULL)
		{
			json_object_iter_init(&iter, tags);
			while (json_object_iter_next(&iter, &tag, &value) && list->len < MATRIX_ROOM_MAX_TAGS)
				if (*tag != '\0' && strlen(tag) <= 255)
					g_ptr_array_add(list, g_strdup(tag));
		}
		g_ptr_array_add(list, NULL);
		set_strv(self, &self->tags, (gchar **)g_ptr_array_free(list, FALSE), PROP_TAGS);
	}
	else if (strcmp(type, "m.fully_read") == 0)
	{
		const gchar *event_id;

		event_id = matrix_json_object_get_string(content, "event_id");
		set_string(self, &self->fully_read, matrix_id_is_valid_event_id(event_id) ? event_id : NULL,
		           PROP_FULLY_READ);
	}
}

static gboolean
process_account_data(
	MatrixRoom *self,
	JsonArray  *events,
	GError    **error
){
	MatrixStore *store;
	guint i;

	store = room_store(self);
	for (i = 0; events != NULL && i < json_array_get_length(events) && i < 1000; i++)
	{
		JsonNode *element;
		JsonObject *object;
		JsonObject *content;
		const gchar *type;

		element = json_array_get_element(events, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		object = json_node_get_object(element);
		type = matrix_json_object_get_string(object, "type");
		content = matrix_json_get_object(object, "content");
		if (type == NULL || *type == '\0' || strlen(type) > 255 || content == NULL)
			continue;
		if (store != NULL)
		{
			g_autofree gchar *json = NULL;

			json = matrix_json_object_to_string(content);
			if (strlen(json) > MATRIX_EVENT_MAX_SIZE)
				continue;
			if (!matrix_store_set_account_data(store, self->room_id, type, json, error))
				return FALSE;
		}
		apply_account_data(self, type, content);
	}
	return TRUE;
}

/* ── Persistence of the room summary ─────────────────────────────────── */

static JsonArray *
strv_to_array(
	gchar **strv
){
	JsonArray *array;
	guint i;

	array = json_array_new();
	for (i = 0; strv != NULL && strv[i] != NULL; i++)
		json_array_add_string_element(array, strv[i]);
	return array;
}

static JsonArray *
set_to_array(
	GHashTable *set
){
	JsonArray *array;
	GHashTableIter iter;
	gpointer key;

	array = json_array_new();
	g_hash_table_iter_init(&iter, set);
	while (g_hash_table_iter_next(&iter, &key, NULL))
		json_array_add_string_element(array, key);
	return array;
}

/*
 * own_receipts_content:
 *
 * Our own read receipts, shaped as an m.receipt event's content
 * ({event_id: {type: {user_id: {ts, thread_id}}}}), so restoring them is
 * apply_receipts().  An incremental sync never sends an old receipt
 * again, so without them a restart forgets where the user read up to,
 * and the local unread counts of an encrypted room
 * (matrix_room_compute_unread_counts()) start from the beginning of the
 * loaded timeline.  Only ours: other users' receipts are many (a large
 * room has thousands) and come back as they move.
 *
 * Returns: (transfer full) (nullable): the content, NULL with none
 */
static JsonObject *
own_receipts_content(
	MatrixRoom *self
){
	JsonObject *content = NULL;
	GHashTableIter iter;
	gpointer value;
	const gchar *user_id;

	user_id = matrix_room_get_own_user_id_internal(self);
	if (user_id == NULL)
		return NULL;
	g_hash_table_iter_init(&iter, self->receipts);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixReceipt *receipt = value;
		const gchar *type_name;
		JsonObject *by_type;
		JsonObject *users;
		JsonObject *data;

		if (g_strcmp0(matrix_receipt_get_user_id(receipt), user_id) != 0)
			continue;
		switch (matrix_receipt_get_receipt_type(receipt))
		{
		case MATRIX_RECEIPT_TYPE_READ:         type_name = "m.read"; break;
		case MATRIX_RECEIPT_TYPE_READ_PRIVATE: type_name = "m.read.private"; break;
		default:                               continue;
		}
		if (content == NULL)
			content = json_object_new();
		by_type = matrix_json_get_object(content, matrix_receipt_get_event_id(receipt));
		if (by_type == NULL)
		{
			by_type = json_object_new();
			json_object_set_object_member(content, matrix_receipt_get_event_id(receipt), by_type);
		}
		users = matrix_json_get_object(by_type, type_name);
		if (users == NULL)
		{
			users = json_object_new();
			json_object_set_object_member(by_type, type_name, users);
		}
		data = json_object_new();
		json_object_set_int_member(data, "ts", matrix_receipt_get_ts(receipt));
		if (matrix_receipt_get_thread_id(receipt) != NULL)
			json_object_set_string_member(data, "thread_id", matrix_receipt_get_thread_id(receipt));
		/* one per user and type in a content: a threaded receipt and an
		 * unthreaded one on the same event keep the unthreaded one,
		 * which covers more */
		if (!json_object_has_member(users, user_id) || matrix_receipt_get_thread_id(receipt) == NULL)
			json_object_set_object_member(users, user_id, data);
		else
			json_object_unref(data);
	}
	return content;
}

/*
 * save_summary:
 * The room's non-event state (membership, sticky encryption, counts,
 * heroes, our own read receipts, the account-data types to reload,
 * stripped state) as one store value.
 *
 * Nothing in it may grow with what the members of a room send: a value
 * the store refuses fails the whole sync batch, and the same batch comes
 * back for ever.  So the state events are not listed here (they are read
 * by room); a list of their types was, and a room with enough distinct
 * types stopped sync for every room.  The lists that remain are the
 * server's word about our own account; should they be too much, the
 * summary is stored without them.
 */
static gboolean
save_summary(
	MatrixRoom *self,
	GError    **error
){
	g_autoptr(JsonObject) summary = NULL;
	g_autofree gchar *json = NULL;
	g_autofree gchar *key = NULL;
	g_autoptr(GHashTable) account_types = NULL;
	MatrixStore *store;
	GHashTableIter iter;
	gpointer type;
	GError *local_error = NULL;

	store = room_store(self);
	if (store == NULL)
		return TRUE;

	summary = json_object_new();
	json_object_set_int_member(summary, "version", 1);
	if (matrix_membership_to_string(self->membership) != NULL)
		json_object_set_string_member(summary, "membership", matrix_membership_to_string(self->membership));
	json_object_set_boolean_member(summary, "encrypted", self->encrypted);
	if (self->encryption_algorithm != NULL)
		json_object_set_string_member(summary, "algorithm", self->encryption_algorithm);
	json_object_set_int_member(summary, "notification_count", self->notification_count);
	json_object_set_int_member(summary, "highlight_count", self->highlight_count);
	json_object_set_int_member(summary, "joined", self->joined_count);
	json_object_set_int_member(summary, "invited", self->invited_count);
	if (self->heroes != NULL)
		json_object_set_array_member(summary, "heroes", strv_to_array(self->heroes));
	account_types = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_iter_init(&iter, self->account_data);
	while (g_hash_table_iter_next(&iter, &type, NULL))
		g_hash_table_add(account_types, type);
	json_object_set_array_member(summary, "account_data_types", set_to_array(account_types));
	if (self->stripped != NULL)
		json_object_set_array_member(summary, "stripped_state", json_array_ref(self->stripped));
	{
		JsonObject *receipts = own_receipts_content(self);

		if (receipts != NULL)
			json_object_set_object_member(summary, "own_receipts", receipts);
	}

	json = matrix_json_object_to_string(summary);
	key = g_strconcat(MATRIX_STORE_KEY_ROOM_PREFIX, self->room_id, NULL);
	if (matrix_store_set_value(store, key, json, &local_error))
		return TRUE;
	if (g_error_matches(local_error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE))
	{
		g_debug("The summary of %s is too large; stored without its receipts and account data types",
		        self->room_id);
		g_clear_error(&local_error);
		json_object_remove_member(summary, "own_receipts");
		json_object_remove_member(summary, "account_data_types");
		g_free(json);
		json = matrix_json_object_to_string(summary);
		return matrix_store_set_value(store, key, json, error);
	}
	g_propagate_error(error, local_error);
	return FALSE;
}

/* Parses sync timeline/state arrays into events, skipping bad ones. */
static GPtrArray *
parse_events(
	MatrixRoom *self,
	JsonArray  *events
){
	GPtrArray *out;
	guint i;

	out = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; events != NULL && i < json_array_get_length(events); i++)
	{
		g_autoptr(GError) error = NULL;
		MatrixEvent *event;

		event = matrix_event_new_from_json(json_array_get_element(events, i), self->room_id, &error);
		if (event == NULL)
		{
			g_debug("Skipping an event in %s: %s", self->room_id, error->message);
			continue;
		}
		g_ptr_array_add(out, event);
	}
	return out;
}

static void
finish_batch(
	MatrixRoom *self
){
	if (self->names_dirty)
	{
		recompute_member_names(self);
		self->names_dirty = FALSE;
	}
	recompute_display_name(self);
}

/* Drops sticky events whose stickiness has run out. */
static void
prune_sticky(
	MatrixRoom *self
){
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	gint64 now;

	now = g_get_real_time() / 1000;
	g_hash_table_iter_init(&iter, self->sticky_expiry);
	while (g_hash_table_iter_next(&iter, &key, &value))
		if (*(gint64 *)value <= now)
		{
			g_hash_table_remove(self->sticky, key);
			g_hash_table_iter_remove(&iter);
		}
}

/* Records one sticky event (untrusted JSON) and announces it.  The
 * duration is the server's `msc4354_sticky.duration_ms`, capped at an hour;
 * the stickiness is counted from the event's origin_server_ts, capped at
 * our clock so a future timestamp cannot keep an event alive. */
static void
add_sticky_event(
	MatrixRoom *self,
	JsonNode   *node
){
	g_autoptr(MatrixEvent) event = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *object;
	JsonObject *sticky;
	const gchar *event_id;
	gint64 duration;
	gint64 origin;
	gint64 now;
	gint64 *expiry;

	if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node))
		return;
	object = json_node_get_object(node);
	sticky = matrix_json_get_object(object, "msc4354_sticky");
	if (sticky == NULL || !matrix_json_object_get_int(sticky, "duration_ms", &duration) || duration <= 0)
		return;
	duration = MIN(duration, MAX_STICKY_MS);
	event = matrix_event_new_from_json(node, self->room_id, &error);
	if (event == NULL)
		return;
	event_id = matrix_event_get_event_id(event);
	if (event_id == NULL || matrix_event_is_state(event))
		return;
	now = g_get_real_time() / 1000;
	origin = MIN(matrix_event_get_origin_server_ts(event), now);
	if (origin + duration <= now)
		return;

	prune_sticky(self);
	if (!g_hash_table_contains(self->sticky, event_id) && g_hash_table_size(self->sticky) >= MAX_STICKY_EVENTS)
	{
		/* Full: evict the entry that expires first. */
		GHashTableIter iter;
		gpointer key;
		gpointer value;
		gchar *oldest;
		gint64 oldest_expiry;

		oldest = NULL;
		oldest_expiry = G_MAXINT64;
		g_hash_table_iter_init(&iter, self->sticky_expiry);
		while (g_hash_table_iter_next(&iter, &key, &value))
			if (*(gint64 *)value < oldest_expiry)
			{
				oldest_expiry = *(gint64 *)value;
				oldest = key;
			}
		if (oldest != NULL)
		{
			g_hash_table_remove(self->sticky, oldest);
			g_hash_table_remove(self->sticky_expiry, oldest);
		}
	}
	expiry = g_new(gint64, 1);
	*expiry = origin + duration;
	g_hash_table_replace(self->sticky_expiry, g_strdup(event_id), expiry);
	g_hash_table_replace(self->sticky, g_strdup(event_id), g_object_ref(event));
	g_signal_emit(self, signals[SIGNAL_STICKY_EVENT], 0, event);
}

/* The sticky events of one sync batch: the `msc4354_sticky` section and
 * any timeline event that carries a sticky duration. */
static void
process_sticky(
	MatrixRoom *self,
	JsonObject *room_json
){
	JsonArray *events;
	guint i;

	events = matrix_json_get_array(matrix_json_get_object(room_json, "msc4354_sticky"), "events");
	for (i = 0; events != NULL && i < json_array_get_length(events) && i < MAX_STICKY_EVENTS; i++)
		add_sticky_event(self, json_array_get_element(events, i));
	events = matrix_json_get_array(matrix_json_get_object(room_json, "timeline"), "events");
	for (i = 0; events != NULL && i < json_array_get_length(events); i++)
	{
		JsonNode *element;

		element = json_array_get_element(events, i);
		if (JSON_NODE_HOLDS_OBJECT(element) &&
		    json_object_has_member(json_node_get_object(element), "msc4354_sticky"))
			add_sticky_event(self, element);
	}
}

/*
 * rederive_from_state:
 * The fields only real state may set -- the room version, the creators,
 * the power levels and the tombstone -- derived again from the room's
 * own state (self->state): each from its event with state key "", or
 * cleared when the room has none.  With @reapply the events present are
 * applied again (leaving an invite or a knock: whatever the stripped
 * state of an older matrix-glib set goes, and what the real state said
 * before -- a join, a leave, an invite, a join whose sync does not repeat
 * those events -- comes back); without, only the absent ones are cleared
 * (after a sync's full state, which applied the present ones already).
 * Stripped state never reaches self->state, so nothing it said survives
 * (#706).
 */
static void
rederive_from_state(
	MatrixRoom *self,
	gboolean    reapply
){
	static const gchar * const types[] = { "m.room.create", "m.room.power_levels", "m.room.tombstone" };
	guint i;

	for (i = 0; i < G_N_ELEMENTS(types); i++)
	{
		g_autofree gchar *key = NULL;
		MatrixEvent *event;

		key = g_strconcat(types[i], STATE_KEY_SEP, "", NULL);
		event = g_hash_table_lookup(self->state, key);
		if (event != NULL)
		{
			/* apply_state() replaces the stored event with itself: take
			 * a reference across the call. */
			g_autoptr(MatrixEvent) hold = g_object_ref(event);

			if (reapply)
				apply_state(self, types[i], "", matrix_event_get_sender(hold),
				            matrix_event_get_content(hold), hold);
			continue;
		}
		if (i == 0)
		{
			set_string(self, &self->room_version, NULL, PROP_0);
			set_string(self, &self->creator, NULL, PROP_0);
			g_clear_pointer(&self->additional_creators, g_strfreev);
			/* An invite's stripped create may have said "space" (#708). */
			if (self->is_space)
			{
				self->is_space = FALSE;
				g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_IS_SPACE]);
			}
			update_member_power_levels(self);
		}
		else if (i == 1)
		{
			g_clear_pointer(&self->power_levels, json_object_unref);
			update_member_power_levels(self);
		}
		else
		{
			set_string(self, &self->tombstone_body, NULL, PROP_0);
			set_string(self, &self->tombstone_replacement, NULL, PROP_TOMBSTONE_REPLACEMENT);
		}
	}
}

/*
 * drop_stripped_members:
 * Leaving an invite or a knock (#708): every member the room knows only
 * from the invite's stripped state -- unsigned, the inviting server's
 * word -- goes, and every member with a real m.room.member in the room's
 * state is applied from that event again, so a stripped entry that
 * overwrote it is gone too.  Real members always come through
 * apply_state() with their event (sync, lazy members, /members), so a
 * member with no stored event is one only stripped state named.  Left in
 * place, a lazy-loading sync never corrects it, and Megolm's share set
 * (the joined and invited members) would include it.
 */
static void
drop_stripped_members(
	MatrixRoom      *self,
	MatrixMembership section
){
	g_autoptr(GPtrArray) gone = NULL;
	GHashTableIter iter;
	const gchar *own;
	gpointer key;
	gpointer value;
	guint i;

	own = matrix_room_get_own_user_id_internal(self);
	gone = g_ptr_array_new_with_free_func(g_free);
	g_hash_table_iter_init(&iter, self->members);
	while (g_hash_table_iter_next(&iter, &key, &value))
	{
		g_autofree gchar *state_key = NULL;
		MatrixEvent *event;

		state_key = g_strconcat("m.room.member", STATE_KEY_SEP, (const gchar *)key, NULL);
		event = g_hash_table_lookup(self->state, state_key);
		if (event != NULL)
			apply_member(self, key, matrix_event_get_content(event));
		else if (own == NULL || g_strcmp0(key, own) != 0)
			g_ptr_array_add(gone, g_strdup(key));
	}

	/*
	 * Our own member (#709): the sync this section came from is our word
	 * on our membership, so with no real event yet (a join sync that
	 * omits it) the member stays, rebuilt from the section alone -- what
	 * the stripped state said about us (a display name, an avatar from
	 * the inviting server) does not survive.  Dropping it left the own
	 * member NULL until the event arrived.
	 */
	if (own != NULL)
	{
		g_autofree gchar *state_key = NULL;

		state_key = g_strconcat("m.room.member", STATE_KEY_SEP, own, NULL);
		if (g_hash_table_lookup(self->state, state_key) == NULL &&
		    g_hash_table_lookup(self->members, own) != NULL)
		{
			g_autoptr(JsonObject) content = NULL;

			content = json_object_new();
			json_object_set_string_member(content, "membership", matrix_membership_to_string(section));
			apply_member(self, own, content);
		}
	}
	for (i = 0; i < gone->len; i++)
	{
		const gchar *user_id = g_ptr_array_index(gone, i);
		MatrixRoomMember *member;
		guint position;

		member = g_hash_table_lookup(self->members, user_id);
		if (member != NULL && g_list_store_find(self->member_list, member, &position))
			g_list_store_remove(self->member_list, position);
		g_hash_table_remove(self->members, user_id);
	}
	if (gone->len > 0)
		self->names_dirty = TRUE;
}

/*
 * minimal_stripped_member:
 * An oversized last element cut down to what is read from it: the type,
 * state key, sender, membership and a short display name of an
 * m.room.member (matrix_room_get_invite_sender(), the invite's member
 * row).  NULL when it is no member event or is still too large (a huge
 * sender or state key): then it is dropped, and the inviter is unknown,
 * which beats a sync that can never commit (#709).
 */
static JsonNode *
minimal_stripped_member(
	JsonNode *element
){
	g_autoptr(JsonObject) rebuilt = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *text = NULL;
	JsonObject *object;
	JsonObject *content;
	JsonObject *new_content;
	const gchar *type;
	const gchar *state_key;
	const gchar *sender;
	const gchar *membership;
	const gchar *displayname;

	if (!JSON_NODE_HOLDS_OBJECT(element))
		return NULL;
	object = json_node_get_object(element);
	type = matrix_json_object_get_string(object, "type");
	state_key = matrix_json_object_get_string(object, "state_key");
	sender = matrix_json_object_get_string(object, "sender");
	content = matrix_json_get_object(object, "content");
	membership = matrix_json_object_get_string(content, "membership");
	if (g_strcmp0(type, "m.room.member") != 0 || state_key == NULL || sender == NULL || membership == NULL)
		return NULL;

	rebuilt = json_object_new();
	json_object_set_string_member(rebuilt, "type", type);
	json_object_set_string_member(rebuilt, "state_key", state_key);
	json_object_set_string_member(rebuilt, "sender", sender);
	new_content = json_object_new();
	json_object_set_string_member(new_content, "membership", membership);
	displayname = matrix_json_object_get_string(content, "displayname");
	if (displayname != NULL && strlen(displayname) <= MAX_STRIPPED_DISPLAYNAME)
		json_object_set_string_member(new_content, "displayname", displayname);
	json_object_set_object_member(rebuilt, "content", new_content);

	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, rebuilt);
	text = json_to_string(node, FALSE);
	if (strlen(text) > MAX_STRIPPED_LAST_BYTES)
		return NULL;
	return g_steal_pointer(&node);
}

/*
 * cap_stripped:
 * The stripped events kept for an invite or a knock: the first ones up to
 * MAX_STRIPPED_EVENTS - 1, then the last element (#708), all within
 * MAX_STRIPPED_BYTES.  The last element is sized first and its bytes are
 * reserved, so the whole is bounded; past MAX_STRIPPED_LAST_BYTES it is
 * cut down to a minimal member event or dropped (#709).  Shared nodes,
 * not copies: the caller copies the result.
 */
static JsonArray *
cap_stripped(
	JsonArray *events
){
	JsonArray *kept;
	g_autoptr(JsonNode) last = NULL;
	g_autofree gchar *last_text = NULL;
	gsize bytes;
	guint n;
	guint i;

	kept = json_array_new();
	n = json_array_get_length(events);
	if (n == 0)
		return kept;

	/* The last element first: its bytes come off the budget. */
	last = json_node_copy(json_array_get_element(events, n - 1));
	last_text = json_to_string(last, FALSE);
	if (strlen(last_text) > MAX_STRIPPED_LAST_BYTES)
	{
		g_clear_pointer(&last, json_node_unref);
		g_clear_pointer(&last_text, g_free);
		last = minimal_stripped_member(json_array_get_element(events, n - 1));
		if (last != NULL)
			last_text = json_to_string(last, FALSE);
	}
	bytes = last_text != NULL ? strlen(last_text) : 0;

	for (i = 0; i + 1 < n && i + 1 < MAX_STRIPPED_EVENTS; i++)
	{
		JsonNode *element = json_array_get_element(events, i);
		g_autofree gchar *text = NULL;

		text = json_to_string(element, FALSE);
		if (bytes + strlen(text) > MAX_STRIPPED_BYTES)
			break;
		bytes += strlen(text);
		json_array_add_element(kept, json_node_copy(element));
	}
	if (last != NULL)
		json_array_add_element(kept, g_steal_pointer(&last));
	return kept;
}

/*
 * matrix_room_process_sync_internal:
 * Applies one room entry of a /sync response.  @section is the list it
 * came from (join, invite, leave or knock).  Returns FALSE only when the
 * store failed, so the caller does not commit the sync token.
 */
gboolean
matrix_room_process_sync_internal(
	MatrixRoom      *self,
	MatrixMembership section,
	JsonObject      *room_json,
	GError         **error
){
	g_autoptr(GPtrArray) state = NULL;
	g_autoptr(GPtrArray) timeline = NULL;
	JsonObject *summary;
	JsonObject *timeline_json;
	JsonObject *unread;
	guint i;

	g_object_freeze_notify(G_OBJECT(self));

	/* Invites and knocks carry only stripped state. */
	if (section == MATRIX_MEMBERSHIP_INVITE || section == MATRIX_MEMBERSHIP_KNOCK)
	{
		JsonArray *events;

		events = matrix_json_get_array(matrix_json_get_object(room_json,
			section == MATRIX_MEMBERSHIP_INVITE ? "invite_state" : "knock_state"), "events");
		g_clear_pointer(&self->stripped, json_array_unref);
		if (events != NULL)
		{
			g_autoptr(JsonNode) node = NULL;
			g_autoptr(JsonNode) copy = NULL;
			g_autoptr(JsonArray) kept = NULL;
			g_autofree gchar *text = NULL;

			/* A private deep copy (the response tree is not ours) of
			 * what is kept: capped, the last element included (#708). */
			kept = cap_stripped(events);
			node = json_node_new(JSON_NODE_ARRAY);
			json_node_set_array(node, kept);
			text = json_to_string(node, FALSE);
			copy = json_from_string(text, NULL);
			if (copy != NULL && JSON_NODE_HOLDS_ARRAY(copy))
				self->stripped = json_array_ref(json_node_get_array(copy));
		}
		apply_stripped_state(self, self->stripped);
		matrix_room_set_membership_internal(self, section);
		finish_batch(self);
		g_object_thaw_notify(G_OBJECT(self));
		return save_summary(self, error);
	}
	g_clear_pointer(&self->stripped, json_array_unref);

	/*
	 * Leaving an invite or a knock: the fields only real state may set
	 * are derived again from the room's own state, so nothing an
	 * invite's stripped state said outlives it, and what the real state
	 * said before the invite is back even when this sync does not repeat
	 * it (#706).
	 */
	if (self->membership == MATRIX_MEMBERSHIP_INVITE || self->membership == MATRIX_MEMBERSHIP_KNOCK)
	{
		rederive_from_state(self, TRUE);
		drop_stripped_members(self, section);
	}

	/* Summary: heroes and member counts. */
	summary = matrix_json_get_object(room_json, "summary");
	if (summary != NULL)
	{
		JsonArray *heroes;
		gint64 count;

		heroes = matrix_json_get_array(summary, "m.heroes");
		if (heroes != NULL)
		{
			g_strfreev(self->heroes);
			self->heroes = matrix_json_array_to_id_strv(heroes, matrix_id_is_valid_user_id, MATRIX_ROOM_MAX_HEROES);
		}
		if (matrix_json_object_get_int(summary, "m.joined_member_count", &count) && count >= 0)
			self->joined_count = count;
		if (matrix_json_object_get_int(summary, "m.invited_member_count", &count) && count >= 0)
			self->invited_count = count;
	}

	/* State (the state before the timeline), then the timeline, whose
	 * state events also update the room. */
	state = parse_events(self, matrix_json_get_array(matrix_json_get_object(room_json, "state"), "events"));
	for (i = 0; i < state->len; i++)
	{
		MatrixEvent *event;

		event = g_ptr_array_index(state, i);
		if (matrix_event_is_state(event) && !apply_state_event(self, event, error))
			goto failed;
	}
	timeline_json = matrix_json_get_object(room_json, "timeline");
	timeline = parse_events(self, matrix_json_get_array(timeline_json, "events"));
	for (i = 0; i < timeline->len; i++)
	{
		MatrixEvent *event;

		event = g_ptr_array_index(timeline, i);
		if (matrix_event_is_state(event) && !apply_state_event(self, event, error))
			goto failed;
	}
	if (timeline_json != NULL || timeline->len > 0)
	{
		const gchar *prev_batch;

		prev_batch = matrix_json_object_get_string(timeline_json, "prev_batch");
		if (prev_batch != NULL && strlen(prev_batch) > 4096)
			prev_batch = NULL;
		if (!matrix_timeline_append_live_internal(self->timeline, timeline,
		                                          matrix_json_get_bool(timeline_json, "limited", FALSE),
		                                          prev_batch, error))
			goto failed;
	}

	/* MSC4354 sticky events (MatrixRTC memberships). */
	process_sticky(self, room_json);

	/* Typing, receipts, room account data, unread counts. */
	apply_ephemeral(self, matrix_json_get_array(matrix_json_get_object(room_json, "ephemeral"), "events"));
	if (!process_account_data(self, matrix_json_get_array(matrix_json_get_object(room_json, "account_data"),
	                                                       "events"), error))
		goto failed;
	unread = matrix_json_get_object(room_json, "unread_notifications");
	if (unread != NULL)
	{
		gint64 count;

		if (matrix_json_object_get_int(unread, "notification_count", &count) && count >= 0 &&
		    (guint)MIN(count, (gint64)G_MAXUINT) != self->notification_count)
		{
			self->notification_count = (guint)MIN(count, (gint64)G_MAXUINT);
			g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_NOTIFICATION_COUNT]);
		}
		if (matrix_json_object_get_int(unread, "highlight_count", &count) && count >= 0 &&
		    (guint)MIN(count, (gint64)G_MAXUINT) != self->highlight_count)
		{
			self->highlight_count = (guint)MIN(count, (gint64)G_MAXUINT);
			g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_HIGHLIGHT_COUNT]);
		}
	}

	/*
	 * Per-thread server counts (filter unread_thread_notifications).  The
	 * server lists only threads that have notifications, and leaves the
	 * object out when none has: an entry that carries the room's counts
	 * (unread_notifications) replaces every thread's, so a thread read
	 * here or elsewhere is no longer kept unread for the rest of the
	 * session by its last nonzero count.
	 */
	{
		JsonObject *by_thread;

		by_thread = matrix_json_get_object(room_json, "unread_thread_notifications");
		if ((unread != NULL || by_thread != NULL) && g_hash_table_size(self->thread_counts) > 0)
			g_hash_table_remove_all(self->thread_counts);
		if (by_thread != NULL)
		{
			JsonObjectIter iter;
			const gchar *root_id;
			JsonNode *value;

			json_object_iter_init(&iter, by_thread);
			while (json_object_iter_next(&iter, &root_id, &value))
			{
				guint *counts;
				gint64 n;

				/* Full: a thread already counted still updates (#815, #817). */
				if (!matrix_id_is_valid_event_id(root_id) || !JSON_NODE_HOLDS_OBJECT(value) ||
				    (g_hash_table_size(self->thread_counts) >= MATRIX_THREAD_MAX_REPLIES &&
				     !g_hash_table_contains(self->thread_counts, root_id)))
					continue;
				counts = g_new0(guint, 2);
				if (matrix_json_object_get_int(json_node_get_object(value), "notification_count", &n) && n >= 0)
					counts[0] = (guint)MIN(n, (gint64)G_MAXUINT);
				if (matrix_json_object_get_int(json_node_get_object(value), "highlight_count", &n) && n >= 0)
					counts[1] = (guint)MIN(n, (gint64)G_MAXUINT);
				g_hash_table_replace(self->thread_counts, g_strdup(root_id), counts);
			}
		}
	}

	/* Full state now: what it does not name goes (#706). */
	rederive_from_state(self, FALSE);

	/* Membership: the section, refined to ban by our own member event. */
	if (section == MATRIX_MEMBERSHIP_LEAVE)
	{
		MatrixRoomMember *own;

		own = matrix_room_get_own_user_id_internal(self) != NULL
			? g_hash_table_lookup(self->members, matrix_room_get_own_user_id_internal(self)) : NULL;
		matrix_room_set_membership_internal(self, own != NULL &&
			matrix_room_member_get_membership(own) == MATRIX_MEMBERSHIP_BAN ? MATRIX_MEMBERSHIP_BAN
			                                                               : MATRIX_MEMBERSHIP_LEAVE);
	}
	else
		matrix_room_set_membership_internal(self, section);

	finish_batch(self);
	g_object_thaw_notify(G_OBJECT(self));
	return save_summary(self, error);

failed:
	finish_batch(self);
	g_object_thaw_notify(G_OBJECT(self));
	return FALSE;
}

/*
 * matrix_room_read_stored_internal:
 *
 * Reads what the room restores from (store calls only: runs on the
 * store's thread with its handle, or on the main loop for the
 * synchronous API).  A failed timeline read is kept in the result, as
 * the synchronous restore reported it after applying the rest.
 *
 * Returns: (transfer full) (nullable): what was read, or %NULL when the
 *   summary could not be read
 */
MatrixStoredRoom *
matrix_room_read_stored_internal(
	MatrixStore *store,
	const gchar *room_id,
	GError     **error
){
	g_autofree gchar *key = NULL;
	g_autoptr(JsonNode) root = NULL;
	MatrixStoredRoom *stored;
	GError *local_error = NULL;
	JsonArray *types;
	guint i;

	key = g_strconcat(MATRIX_STORE_KEY_ROOM_PREFIX, room_id, NULL);
	stored = g_new0(MatrixStoredRoom, 1);
	stored->room_id = g_strdup(room_id);
	stored->state = g_ptr_array_new_with_free_func(g_free);
	stored->account_types = g_ptr_array_new_with_free_func(g_free);
	stored->account_contents = g_ptr_array_new_with_free_func(g_free);
	stored->summary = matrix_store_get_value(store, key, &local_error);
	if (local_error != NULL)
	{
		g_propagate_error(error, local_error);
		matrix_stored_room_free_internal(stored);
		return NULL;
	}
	if (stored->summary != NULL)
		root = matrix_json_parse_object(stored->summary, strlen(stored->summary), NULL);
	if (root != NULL)
	{
		JsonObject *summary = json_node_get_object(root);
		g_autofree gchar **rows = NULL;

		/* State events: all the room has (a summary of an older version
		 * lists their types, which is not needed). */
		rows = matrix_store_get_state_events(store, room_id, NULL, &local_error);
		if (rows == NULL)
		{
			g_debug("Could not read the state of %s: %s", room_id, local_error->message);
			g_clear_error(&local_error);
		}
		for (i = 0; rows != NULL && rows[i] != NULL; i++)
			g_ptr_array_add(stored->state, rows[i]);   /* takes the string */

		/* Room account data. */
		types = matrix_json_get_array(summary, "account_data_types");
		for (i = 0; types != NULL && i < json_array_get_length(types); i++)
		{
			const gchar *type;

			type = json_node_get_string(json_array_get_element(types, i));
			if (type == NULL)
				continue;
			g_ptr_array_add(stored->account_types, g_strdup(type));
			g_ptr_array_add(stored->account_contents, matrix_store_get_account_data(store, room_id, type, NULL));
		}
	}
	else
		g_clear_pointer(&stored->summary, g_free);
	stored->timeline = matrix_timeline_read_stored_internal(store, room_id, G_MAXINT64,
	                                                        MATRIX_TIMELINE_RESTORE_LIMIT, &stored->timeline_error);
	return stored;
}

void
matrix_stored_room_free_internal(
	MatrixStoredRoom *stored
){
	if (stored == NULL)
		return;
	g_free(stored->room_id);
	g_free(stored->summary);
	g_ptr_array_unref(stored->state);
	g_ptr_array_unref(stored->account_types);
	g_ptr_array_unref(stored->account_contents);
	matrix_stored_timeline_free_internal(stored->timeline);
	g_clear_error(&stored->timeline_error);
	g_free(stored);
}

/*
 * matrix_room_apply_stored_internal:
 * Rebuilds the room from what was read (main loop): summary (with the
 * sticky encryption flag), state events, account data, stripped state
 * and the newest timeline events.
 */
gboolean
matrix_room_apply_stored_internal(
	MatrixRoom       *self,
	MatrixStoredRoom *stored,
	GError          **error
){
	g_autoptr(JsonNode) root = NULL;
	JsonObject *summary;
	const gchar *algorithm;
	gint64 value;
	guint i;

	if (stored->summary != NULL)
		root = matrix_json_parse_object(stored->summary, strlen(stored->summary), NULL);
	if (root != NULL)
	{
		summary = json_node_get_object(root);
		self->restoring = TRUE;
		g_object_freeze_notify(G_OBJECT(self));

		/* Sticky encryption first: nothing restored after it can undo it. */
		algorithm = matrix_json_object_get_string(summary, "algorithm");
		if (matrix_json_get_bool(summary, "encrypted", FALSE))
		{
			self->encrypted = TRUE;
			set_string(self, &self->encryption_algorithm,
			           algorithm != NULL ? algorithm : MATRIX_ROOM_DEFAULT_ENCRYPTION_ALGORITHM, PROP_0);
		}
		if (matrix_json_object_get_int(summary, "notification_count", &value) && value >= 0)
			self->notification_count = (guint)MIN(value, (gint64)G_MAXUINT);
		if (matrix_json_object_get_int(summary, "highlight_count", &value) && value >= 0)
			self->highlight_count = (guint)MIN(value, (gint64)G_MAXUINT);
		if (matrix_json_object_get_int(summary, "joined", &value))
			self->joined_count = value;
		if (matrix_json_object_get_int(summary, "invited", &value))
			self->invited_count = value;
		if (matrix_json_get_array(summary, "heroes") != NULL)
			self->heroes = matrix_json_array_to_id_strv(matrix_json_get_array(summary, "heroes"),
			                                            matrix_id_is_valid_user_id, MATRIX_ROOM_MAX_HEROES);
		self->membership = matrix_membership_from_string(matrix_json_object_get_string(summary, "membership"));
		/* our own read receipts (own_receipts_content()), validated as a
		 * sync's are */
		if (matrix_json_get_object(summary, "own_receipts") != NULL)
			apply_receipts(self, matrix_json_get_object(summary, "own_receipts"));

		/* State events. */
		for (i = 0; i < stored->state->len; i++)
		{
			g_autoptr(MatrixEvent) event = NULL;

			event = matrix_event_new_from_string(g_ptr_array_index(stored->state, i), self->room_id, NULL);
			if (event != NULL && matrix_event_is_state(event))
				apply_state_event(self, event, NULL);
		}

		/* Room account data. */
		for (i = 0; i < stored->account_types->len; i++)
		{
			const gchar *content_json = g_ptr_array_index(stored->account_contents, i);
			g_autoptr(JsonNode) content = NULL;

			if (content_json == NULL)
				continue;
			content = matrix_json_parse_object(content_json, strlen(content_json), NULL);
			if (content != NULL)
				apply_account_data(self, g_ptr_array_index(stored->account_types, i), json_node_get_object(content));
		}

		/* Stripped state of an invite or knock; otherwise the room's
		 * full state alone says whether it was replaced (#706). */
		if (matrix_json_get_array(summary, "stripped_state") != NULL)
		{
			self->stripped = json_array_ref(matrix_json_get_array(summary, "stripped_state"));
			apply_stripped_state(self, self->stripped);
		}
		else
			rederive_from_state(self, FALSE);

		self->restoring = FALSE;
		finish_batch(self);
		g_object_thaw_notify(G_OBJECT(self));
	}

	/* The newest stored timeline events. */
	if (stored->timeline == NULL)
	{
		if (stored->timeline_error != NULL)
		{
			g_propagate_error(error, g_steal_pointer(&stored->timeline_error));
			return FALSE;
		}
		return TRUE;
	}
	matrix_timeline_apply_stored_internal(self->timeline, stored->timeline);
	return TRUE;
}

/*
 * matrix_room_restore_internal:
 * Rebuilds the room from the store at once (reads on the main loop: for
 * a room that appears during a sync, and the synchronous API).  The
 * client restores at start-up with matrix_client_load_from_store_async(),
 * which reads on the store's thread.
 */
gboolean
matrix_room_restore_internal(
	MatrixRoom *self,
	GError    **error
){
	MatrixStoredRoom *stored;
	MatrixStore *store;
	gboolean ok;

	store = room_store(self);
	if (store == NULL)
		return TRUE;
	stored = matrix_room_read_stored_internal(store, self->room_id, error);
	if (stored == NULL)
		return FALSE;
	ok = matrix_room_apply_stored_internal(self, stored, error);
	matrix_stored_room_free_internal(stored);
	return ok;
}

/* ── Public accessors ────────────────────────────────────────────────── */

/**
 * matrix_room_get_room_id:
 * @self: a #MatrixRoom
 *
 * Returns: the room id
 */
const gchar *
matrix_room_get_room_id(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->room_id;
}

/**
 * matrix_room_get_display_name:
 * @self: a #MatrixRoom
 *
 * Returns: the computed display name (never %NULL)
 */
const gchar *
matrix_room_get_display_name(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->display_name;
}

/**
 * matrix_room_get_name:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the `m.room.name`, or %NULL
 */
const gchar *
matrix_room_get_name(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->name;
}

/**
 * matrix_room_get_topic:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the topic, or %NULL
 */
const gchar *
matrix_room_get_topic(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->topic;
}

/**
 * matrix_room_get_avatar_url:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the `mxc://` avatar, or %NULL
 */
const gchar *
matrix_room_get_avatar_url(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->avatar_url;
}

/**
 * matrix_room_get_canonical_alias:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the canonical alias, or %NULL
 */
const gchar *
matrix_room_get_canonical_alias(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->canonical_alias;
}

/**
 * matrix_room_get_alt_aliases:
 * @self: a #MatrixRoom
 *
 * The room's other published addresses (`alt_aliases` of
 * `m.room.canonical_alias`), without those that are no valid alias.  Like
 * the canonical alias they are the room's claim: resolve one before
 * trusting it.
 *
 * Returns: (transfer full) (array zero-terminated=1): the aliases, empty
 *   when there are none
 *
 * Since: 0.27.1
 */
gchar **
matrix_room_get_alt_aliases(
	MatrixRoom *self
){
	MatrixEvent *event;
	gchar **aliases = NULL;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	event = matrix_room_get_state_event(self, "m.room.canonical_alias", "");
	if (event != NULL)
		aliases = matrix_json_array_to_id_strv(matrix_json_get_array(matrix_event_get_content(event), "alt_aliases"),
		                                       matrix_id_is_valid_room_alias, ALIASES_MAX);
	return aliases != NULL ? aliases : g_new0(gchar *, 1);
}

/**
 * matrix_room_get_room_version:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the room version from `m.room.create`, or %NULL
 *   while unknown
 */
const gchar *
matrix_room_get_room_version(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->room_version;
}

/**
 * matrix_room_get_join_rule:
 * @self: a #MatrixRoom
 *
 * Returns: the join rule
 */
MatrixJoinRule
matrix_room_get_join_rule(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), MATRIX_JOIN_RULE_UNKNOWN);
	return self->join_rule;
}

/**
 * matrix_room_get_history_visibility:
 * @self: a #MatrixRoom
 *
 * Returns: the history visibility
 */
MatrixHistoryVisibility
matrix_room_get_history_visibility(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), MATRIX_HISTORY_VISIBILITY_SHARED);
	return self->history_visibility;
}

/**
 * matrix_room_get_guest_access:
 * @self: a #MatrixRoom
 *
 * Returns: the guest access setting
 */
MatrixGuestAccess
matrix_room_get_guest_access(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), MATRIX_GUEST_ACCESS_FORBIDDEN);
	return self->guest_access;
}

/**
 * matrix_room_is_encrypted:
 * @self: a #MatrixRoom
 *
 * Returns: %TRUE if the room is encrypted (sticky; see the security
 *   documentation)
 */
gboolean
matrix_room_is_encrypted(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	return self->encrypted;
}

/**
 * matrix_room_get_encryption_algorithm:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the encryption algorithm, or %NULL
 */
const gchar *
matrix_room_get_encryption_algorithm(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->encryption_algorithm;
}

/**
 * matrix_room_get_membership:
 * @self: a #MatrixRoom
 *
 * Returns: the own user's membership
 */
MatrixMembership
matrix_room_get_membership(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), MATRIX_MEMBERSHIP_NONE);
	return self->membership;
}

/**
 * matrix_room_is_direct:
 * @self: a #MatrixRoom
 *
 * Returns: %TRUE if `m.direct` lists the room
 */
gboolean
matrix_room_is_direct(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	return self->is_direct;
}

/**
 * matrix_room_is_space:
 * @self: a #MatrixRoom
 *
 * Returns: %TRUE for a space
 */
gboolean
matrix_room_is_space(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	return self->is_space;
}

/**
 * matrix_room_get_notification_count:
 * @self: a #MatrixRoom
 *
 * Returns: the unread notification count
 */
guint
matrix_room_get_notification_count(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), 0);
	return self->notification_count;
}

/**
 * matrix_room_get_highlight_count:
 * @self: a #MatrixRoom
 *
 * Returns: the unread highlight count
 */
guint
matrix_room_get_highlight_count(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), 0);
	return self->highlight_count;
}

static guint
count_members(
	MatrixRoom      *self,
	MatrixMembership membership
){
	GHashTableIter iter;
	gpointer value;
	guint n;

	n = 0;
	g_hash_table_iter_init(&iter, self->members);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		n += matrix_room_member_get_membership(value) == membership;
	return n;
}

/**
 * matrix_room_get_joined_member_count:
 * @self: a #MatrixRoom
 *
 * Returns: the joined member count (the server's summary, else counted)
 */
guint
matrix_room_get_joined_member_count(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), 0);
	if (self->joined_count >= 0)
		return (guint)MIN(self->joined_count, (gint64)G_MAXUINT);
	return count_members(self, MATRIX_MEMBERSHIP_JOIN);
}

/**
 * matrix_room_get_invited_member_count:
 * @self: a #MatrixRoom
 *
 * Returns: the invited member count (the server's summary, else counted)
 */
guint
matrix_room_get_invited_member_count(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), 0);
	if (self->invited_count >= 0)
		return (guint)MIN(self->invited_count, (gint64)G_MAXUINT);
	return count_members(self, MATRIX_MEMBERSHIP_INVITE);
}

/**
 * matrix_room_get_heroes:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer full) (array zero-terminated=1) (nullable): the
 *   server's `m.heroes`, or %NULL if it sent none
 */
gchar **
matrix_room_get_heroes(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return g_strdupv(self->heroes);
}

/**
 * matrix_room_get_tags:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer full) (array zero-terminated=1): the tags
 */
gchar **
matrix_room_get_tags(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return g_strdupv(self->tags);
}

/**
 * matrix_room_has_tag:
 * @self: a #MatrixRoom
 * @tag: a tag, e.g. `m.favourite`
 *
 * Returns: %TRUE if the room has @tag
 */
gboolean
matrix_room_has_tag(
	MatrixRoom  *self,
	const gchar *tag
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(tag != NULL, FALSE);
	return g_strv_contains((const gchar * const *)self->tags, tag);
}

/**
 * matrix_room_is_favourite:
 * @self: a #MatrixRoom
 *
 * Returns: %TRUE if tagged `m.favourite`
 */
gboolean
matrix_room_is_favourite(
	MatrixRoom *self
){
	return matrix_room_has_tag(self, "m.favourite");
}

/**
 * matrix_room_is_low_priority:
 * @self: a #MatrixRoom
 *
 * Returns: %TRUE if tagged `m.lowpriority`
 */
gboolean
matrix_room_is_low_priority(
	MatrixRoom *self
){
	return matrix_room_has_tag(self, "m.lowpriority");
}

/**
 * matrix_room_get_space_children:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer full) (array zero-terminated=1): child rooms of a
 *   space (`m.space.child` with a non-empty `via`)
 */
gchar **
matrix_room_get_space_children(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return g_strdupv(self->space_children);
}

/**
 * matrix_room_get_space_parents:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer full) (array zero-terminated=1): parent spaces
 *   claimed by `m.space.parent`
 */
gchar **
matrix_room_get_space_parents(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return g_strdupv(self->space_parents);
}

/**
 * matrix_room_get_tombstone_replacement:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the replacement room of an upgraded room, or %NULL
 */
const gchar *
matrix_room_get_tombstone_replacement(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->tombstone_replacement;
}

/**
 * matrix_room_get_tombstone_body:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the tombstone message, or %NULL
 */
const gchar *
matrix_room_get_tombstone_body(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->tombstone_body;
}

/**
 * matrix_room_get_invite_sender:
 * @self: a #MatrixRoom
 *
 * Who invited the client's own user, while the room is an invite: the
 * `sender` of the invite event itself, which is the LAST element of the
 * invite's stripped state.
 *
 * Only that element is vouched for by the homeserver.  The rest is the
 * inviting server's unsigned `invite_room_state`, which can hold any
 * number of forged own-user invites naming anybody (#705).  Synapse
 * (encode_invited), Dendrite and Conduit append the invite they
 * authenticated after it; the spec does not promise that order, so a
 * homeserver that put it elsewhere would make this answer NULL or wrong
 * -- this relies on the order those servers use.
 *
 * The last element must be an `m.room.member` whose `state_key` is the
 * own user, whose `membership` is `invite` and whose sender is a valid
 * user id; anything else is %NULL.  No other element is read.  %NULL too
 * unless the membership is %MATRIX_MEMBERSHIP_INVITE.  Read from the
 * stripped state the room keeps (and restores from the store), so it is
 * the same after a restart.  The string belongs to that state: copy it
 * to keep it past the next sync.
 *
 * Returns: (transfer none) (nullable): the inviter's user id, or %NULL
 *
 * Since: 0.22.5
 */
const gchar *
matrix_room_get_invite_sender(
	MatrixRoom *self
){
	const gchar *own;
	const gchar *sender;
	JsonNode *element;
	JsonObject *object;
	guint n;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);

	if (self->membership != MATRIX_MEMBERSHIP_INVITE || self->stripped == NULL)
		return NULL;
	own = matrix_room_get_own_user_id_internal(self);
	n = json_array_get_length(self->stripped);
	if (own == NULL || n == 0)
		return NULL;

	/* The last element, whatever the length: no cap a forger can fill. */
	element = json_array_get_element(self->stripped, n - 1);
	if (!JSON_NODE_HOLDS_OBJECT(element))
		return NULL;
	object = json_node_get_object(element);
	if (g_strcmp0(matrix_json_object_get_string(object, "type"), "m.room.member") != 0 ||
	    g_strcmp0(matrix_json_object_get_string(object, "state_key"), own) != 0 ||
	    g_strcmp0(matrix_json_object_get_string(matrix_json_get_object(object, "content"), "membership"),
	              "invite") != 0)
		return NULL;
	sender = matrix_json_object_get_string(object, "sender");
	return matrix_id_is_valid_user_id(sender) ? sender : NULL;
}

/**
 * matrix_room_get_pinned_events:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer full) (array zero-terminated=1): pinned event ids
 */
gchar **
matrix_room_get_pinned_events(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return g_strdupv(self->pinned);
}

/**
 * matrix_room_get_typing_user_ids:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer full) (array zero-terminated=1): users typing now
 */
gchar **
matrix_room_get_typing_user_ids(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return g_strdupv(self->typing);
}

/**
 * matrix_room_get_fully_read:
 * @self: a #MatrixRoom
 *
 * Returns: (nullable): the fully-read marker, or %NULL
 */
const gchar *
matrix_room_get_fully_read(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->fully_read;
}

/**
 * matrix_room_get_receipts:
 * @self: a #MatrixRoom
 * @event_id: an event id
 *
 * Lists the latest public and private receipts that point at @event_id.
 *
 * Returns: (transfer full) (array zero-terminated=1): the receipts
 */
MatrixReceipt **
matrix_room_get_receipts(
	MatrixRoom  *self,
	const gchar *event_id
){
	GPtrArray *out;
	GHashTableIter iter;
	gpointer value;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(event_id != NULL, NULL);

	out = g_ptr_array_new();
	g_hash_table_iter_init(&iter, self->receipts);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		if (g_strcmp0(matrix_receipt_get_event_id(value), event_id) == 0)
			g_ptr_array_add(out, matrix_receipt_ref(value));
	g_ptr_array_add(out, NULL);
	return (MatrixReceipt **)g_ptr_array_free(out, FALSE);
}

/**
 * matrix_room_get_user_receipt:
 * @self: a #MatrixRoom
 * @user_id: a user id
 * @receipt_type: public or private
 *
 * Returns: (nullable): the event @user_id's latest unthreaded (or main
 *   thread) receipt of @receipt_type points at, or %NULL
 */
const gchar *
matrix_room_get_user_receipt(
	MatrixRoom       *self,
	const gchar      *user_id,
	MatrixReceiptType receipt_type
){
	g_autofree gchar *key = NULL;
	MatrixReceipt *receipt;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(user_id != NULL, NULL);

	key = g_strdup_printf("%s" STATE_KEY_SEP "%d" STATE_KEY_SEP, user_id, (gint)receipt_type);
	receipt = g_hash_table_lookup(self->receipts, key);
	if (receipt == NULL)
	{
		g_free(key);
		key = g_strdup_printf("%s" STATE_KEY_SEP "%d" STATE_KEY_SEP "main", user_id, (gint)receipt_type);
		receipt = g_hash_table_lookup(self->receipts, key);
	}
	return receipt != NULL ? matrix_receipt_get_event_id(receipt) : NULL;
}

/**
 * matrix_room_get_user_thread_receipt:
 * @self: a #MatrixRoom
 * @user_id: a user id
 * @receipt_type: public or private
 * @thread_id: (nullable): `""` or %NULL for the unthreaded receipt,
 *   `main` for the main timeline, or a thread root event id
 *
 * Unlike matrix_room_get_user_receipt(), which falls back from the
 * unthreaded receipt to the main-thread one, this returns exactly the
 * receipt of @thread_id (threaded read receipts, spec "Threaded read
 * receipts").
 *
 * Returns: (nullable): the event the receipt points at, or %NULL
 */
const gchar *
matrix_room_get_user_thread_receipt(
	MatrixRoom       *self,
	const gchar      *user_id,
	MatrixReceiptType receipt_type,
	const gchar      *thread_id
){
	g_autofree gchar *key = NULL;
	MatrixReceipt *receipt;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(user_id != NULL, NULL);
	key = g_strdup_printf("%s" STATE_KEY_SEP "%d" STATE_KEY_SEP "%s", user_id, (gint)receipt_type,
	                      thread_id != NULL ? thread_id : "");
	receipt = g_hash_table_lookup(self->receipts, key);
	return receipt != NULL ? matrix_receipt_get_event_id(receipt) : NULL;
}

/**
 * matrix_room_get_timeline:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer none): the room's timeline
 */
MatrixTimeline *
matrix_room_get_timeline(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->timeline;
}

/**
 * matrix_room_get_members:
 * @self: a #MatrixRoom
 *
 * The members known so far (lazy loading means not every member is
 * loaded), in arrival order.
 *
 * Returns: (transfer none): a #GListModel of #MatrixRoomMember
 */
GListModel *
matrix_room_get_members(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return G_LIST_MODEL(self->member_list);
}

/**
 * matrix_room_get_member:
 * @self: a #MatrixRoom
 * @user_id: a user id
 *
 * Returns: (transfer none) (nullable): the member, or %NULL if unknown
 */
MatrixRoomMember *
matrix_room_get_member(
	MatrixRoom  *self,
	const gchar *user_id
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(user_id != NULL, NULL);
	return g_hash_table_lookup(self->members, user_id);
}

/**
 * matrix_room_get_state_event:
 * @self: a #MatrixRoom
 * @event_type: a state event type
 * @state_key: the state key (`""` for most room state)
 *
 * Returns: (transfer none) (nullable): the current state event, or %NULL
 */
MatrixEvent *
matrix_room_get_state_event(
	MatrixRoom  *self,
	const gchar *event_type,
	const gchar *state_key
){
	g_autofree gchar *key = NULL;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(event_type != NULL, NULL);
	g_return_val_if_fail(state_key != NULL, NULL);
	key = g_strconcat(event_type, STATE_KEY_SEP, state_key, NULL);
	return g_hash_table_lookup(self->state, key);
}

static gint
compare_state_keys(
	gconstpointer a,
	gconstpointer b,
	gpointer      user_data
){
	return g_strcmp0(matrix_event_get_state_key((MatrixEvent *)a), matrix_event_get_state_key((MatrixEvent *)b));
}

/**
 * matrix_room_get_state_events:
 * @self: a #MatrixRoom
 * @event_type: a state event type
 *
 * Every current state event of @event_type, whatever its state key
 * (e.g. `m.space.child`, `im.ponies.room_emotes`, live-location
 * `beacon_info`).
 *
 * Returns: (transfer full): a #GListModel of #MatrixEvent, ordered by
 *   state key
 */
GListModel *
matrix_room_get_state_events(
	MatrixRoom  *self,
	const gchar *event_type
){
	g_autofree gchar *prefix = NULL;
	GListStore *store;
	GHashTableIter iter;
	gpointer key;
	gpointer value;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(event_type != NULL, NULL);
	store = g_list_store_new(MATRIX_TYPE_EVENT);
	prefix = g_strconcat(event_type, STATE_KEY_SEP, NULL);
	g_hash_table_iter_init(&iter, self->state);
	while (g_hash_table_iter_next(&iter, &key, &value))
		if (g_str_has_prefix(key, prefix))
			g_list_store_insert_sorted(store, value, compare_state_keys, NULL);
	return G_LIST_MODEL(store);
}

/**
 * matrix_room_get_sticky_events:
 * @self: a #MatrixRoom
 *
 * Returns the MSC4354 sticky events seen since the room was loaded whose
 * stickiness has not run out (at most an hour each), in no particular
 * order.  They are not persisted: a client that restarts learns them again
 * from its next sync.  Encrypted ones are returned as received.
 *
 * A #GListModel rather than an array: unambiguous ownership for
 * language bindings (a GPtrArray with an element free function is
 * double-unreffed by PyGObject).
 *
 * Returns: (transfer full): a #GListModel of #MatrixEvent
 */
GListModel *
matrix_room_get_sticky_events(
	MatrixRoom *self
){
	GHashTableIter iter;
	gpointer value;
	GListStore *out;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	prune_sticky(self);
	out = g_list_store_new(MATRIX_TYPE_EVENT);
	g_hash_table_iter_init(&iter, self->sticky);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		g_list_store_append(out, value);
	return G_LIST_MODEL(out);
}

/**
 * matrix_room_get_account_data:
 * @self: a #MatrixRoom
 * @event_type: an account data type, e.g. `m.tag`
 *
 * Returns: (transfer none) (nullable): the room account data content
 */
JsonObject *
matrix_room_get_account_data(
	MatrixRoom  *self,
	const gchar *event_type
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(event_type != NULL, NULL);
	return g_hash_table_lookup(self->account_data, event_type);
}

/**
 * matrix_room_get_power_levels:
 * @self: a #MatrixRoom
 *
 * Returns: (transfer none) (nullable): the `m.room.power_levels`
 *   content, or %NULL
 */
JsonObject *
matrix_room_get_power_levels(
	MatrixRoom *self
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	return self->power_levels;
}

/* ── Sending ─────────────────────────────────────────────────────────── */

static gboolean
check_sendable(
	MatrixRoom *self,
	GError    **error
){
	if (self->client == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The room's client is gone");
		return FALSE;
	}
	/* Never leak plaintext: an encrypted room needs an encryptor. */
	if (self->encrypted && matrix_client_get_encryptor(self->client) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "The room is encrypted and no encryptor is available; refusing to send plaintext");
		return FALSE;
	}
	return TRUE;
}

/*
 * What the homeserver adds to an event before it measures it: hashes, a
 * signature, the auth and previous events (up to 10 and 20 ids), depth,
 * times and member names.  An estimate from above.
 */
#define EVENT_OVERHEAD    (2048)
/* An encrypted content without ciphertext, device id and relation. */
#define MEGOLM_ENVELOPE   (256)
/* A Megolm message around its padded text: version, field tags and
 * lengths, MAC and signature. */
#define MEGOLM_FRAMING    (96)

/* The size of @content as a string. */
static gsize
json_size(
	JsonObject *content
){
	g_autofree gchar *json = NULL;

	json = matrix_json_object_to_string(content);
	return strlen(json);
}

/* The size of an event of @self, as matrix_room_measure_event(), encrypted
 * by Megolm when @encrypt. */
static gsize
event_size(
	MatrixRoom  *self,
	const gchar *event_type,
	JsonObject  *content,
	gboolean     encrypt
){
	const gchar *user_id;
	gsize size;

	size = json_size(content);
	if (encrypt)
	{
		JsonObject *relates;
		const gchar *device_id;

		/* {"type":...,"content":...,"room_id":...} in whole AES blocks,
		 * then base64 */
		size += strlen(event_type) + strlen(self->room_id) + strlen("{\"type\":\"\",\"content\":,\"room_id\":\"\"}");
		size = (size / 16 + 1) * 16 + MEGOLM_FRAMING;
		size = (size * 4 + 2) / 3 + MEGOLM_ENVELOPE;
		device_id = self->client != NULL ? matrix_client_get_device_id(self->client) : NULL;
		size += device_id != NULL ? strlen(device_id) : 0;
		/* a relation is in both */
		relates = matrix_json_get_object(content, "m.relates_to");
		size += relates != NULL ? json_size(relates) : 0;
		event_type = "m.room.encrypted";
	}
	user_id = self->client != NULL ? matrix_client_get_user_id(self->client) : NULL;
	return size + strlen(event_type) + strlen(self->room_id) + (user_id != NULL ? strlen(user_id) : 0) + EVENT_OVERHEAD;
}

/**
 * matrix_room_measure_event:
 * @self: a #MatrixRoom
 * @event_type: a message event type
 * @content: the content
 *
 * How large an event would be as the homeserver measures it: encrypted if
 * the room is (which adds about a third), with the members every event
 * has.  An estimate that is never too low, so matrix_room_send_event()
 * accepts an event if, and only if, this is at most
 * %MATRIX_EVENT_MAX_SIZE.
 *
 * It is for splitting what may be too long before sending it:
 *
 * |[<!-- language="C" -->
 * if (matrix_room_measure_event (room, "m.room.message", content) > MATRIX_EVENT_MAX_SIZE)
 *   json_object_remove_member (content, "formatted_body");
 * ]|
 *
 * Returns: the size in bytes
 */
gsize
matrix_room_measure_event(
	MatrixRoom  *self,
	const gchar *event_type,
	JsonObject  *content
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), 0);
	g_return_val_if_fail(event_type != NULL, 0);
	g_return_val_if_fail(content != NULL, 0);

	return event_size(self, event_type, content, matrix_room_is_encrypted(self));
}

/*
 * matrix_room_check_event_size_internal:
 *
 * Whether the homeserver can take the event, which is still to be encrypted
 * if @encrypt; %MATRIX_ERROR_TOO_LARGE otherwise.
 */
gboolean
matrix_room_check_event_size_internal(
	MatrixRoom   *self,
	const gchar  *event_type,
	JsonObject   *content,
	gboolean      encrypt,
	GError      **error
){
	gsize size;

	size = event_size(self, event_type, content, encrypt);
	if (size <= MATRIX_EVENT_MAX_SIZE)
		return TRUE;
	g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE,
	            "The event is too large: %" G_GSIZE_FORMAT " bytes as sent%s, the limit is %d", size,
	            encrypt || strcmp(event_type, "m.room.encrypted") == 0 ? " (encrypted)" : "", MATRIX_EVENT_MAX_SIZE);
	return FALSE;
}

/**
 * matrix_room_send_event:
 * @self: a #MatrixRoom
 * @event_type: a message event type
 * @content: the content (copied)
 * @error: return location for a #GError
 *
 * Queues an event for sending and adds its local echo to the timeline.
 * In an encrypted room the event is encrypted by the client's
 * #MatrixEncryptor; without one the call fails with
 * %MATRIX_ERROR_UNTRUSTED and nothing is sent.
 *
 * An event that would be over %MATRIX_EVENT_MAX_SIZE as sent
 * (matrix_room_measure_event()) fails with %MATRIX_ERROR_TOO_LARGE, and
 * nothing is queued: send less, or several events.
 *
 * Returns: (transfer full) (nullable): the local echo, whose
 *   #MatrixEvent:send-state follows the send
 */
MatrixEvent *
matrix_room_send_event(
	MatrixRoom  *self,
	const gchar *event_type,
	JsonObject  *content,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(event_type != NULL, NULL);
	g_return_val_if_fail(content != NULL, NULL);

	if (*event_type == '\0' || strlen(event_type) > 255)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid event type");
		return NULL;
	}
	if (!check_sendable(self, error))
		return NULL;
	return matrix_send_queue_enqueue_internal(matrix_client_get_send_queue(self->client), self, event_type,
	                                          content, error);
}

/* {msgtype, body, [format, formatted_body], m.mentions} */
static JsonObject *
text_content(
	const gchar *msgtype,
	const gchar *body,
	const gchar *formatted_body
){
	JsonObject *content;

	content = json_object_new();
	json_object_set_string_member(content, "msgtype", msgtype);
	json_object_set_string_member(content, "body", body);
	if (formatted_body != NULL)
	{
		json_object_set_string_member(content, "format", "org.matrix.custom.html");
		json_object_set_string_member(content, "formatted_body", formatted_body);
	}
	json_object_set_object_member(content, "m.mentions", json_object_new());
	return content;
}

static MatrixEvent *
send_content(
	MatrixRoom  *self,
	const gchar *type,
	JsonObject  *content,
	GError     **error
){
	MatrixEvent *echo;

	echo = matrix_room_send_event(self, type, content, error);
	json_object_unref(content);
	return echo;
}

/**
 * matrix_room_send_text:
 * @self: a #MatrixRoom
 * @body: the plain-text body
 * @formatted_body: (nullable): an HTML body (`org.matrix.custom.html`)
 * @error: return location for a #GError
 *
 * Sends an `m.text` message (with an empty `m.mentions`).
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_text(
	MatrixRoom  *self,
	const gchar *body,
	const gchar *formatted_body,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	return send_content(self, "m.room.message", text_content("m.text", body, formatted_body), error);
}

/**
 * matrix_room_send_emote:
 * @self: a #MatrixRoom
 * @body: the plain-text body
 * @formatted_body: (nullable): an HTML body
 * @error: return location for a #GError
 *
 * Sends an `m.emote` message.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_emote(
	MatrixRoom  *self,
	const gchar *body,
	const gchar *formatted_body,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	return send_content(self, "m.room.message", text_content("m.emote", body, formatted_body), error);
}

/**
 * matrix_room_send_notice:
 * @self: a #MatrixRoom
 * @body: the plain-text body
 * @formatted_body: (nullable): an HTML body
 * @error: return location for a #GError
 *
 * Sends an `m.notice` message.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_notice(
	MatrixRoom  *self,
	const gchar *body,
	const gchar *formatted_body,
	GError     **error
){
	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	return send_content(self, "m.room.message", text_content("m.notice", body, formatted_body), error);
}

static gboolean
check_event_id(
	const gchar *event_id,
	GError     **error
){
	if (!matrix_id_is_valid_event_id(event_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid event id");
		return FALSE;
	}
	return TRUE;
}

/* Adds the sender of @event_id (if known and not us) to m.mentions. */
static void
mention_sender_of(
	MatrixRoom  *self,
	JsonObject  *content,
	const gchar *event_id
){
	MatrixEvent *target;
	JsonArray *users;

	target = matrix_timeline_lookup_event(self->timeline, event_id);
	if (target == NULL || g_strcmp0(matrix_event_get_sender(target), matrix_room_get_own_user_id_internal(self)) == 0)
		return;
	users = json_array_new();
	json_array_add_string_element(users, matrix_event_get_sender(target));
	json_object_set_array_member(matrix_json_get_object(content, "m.mentions"), "user_ids", users);
}

/**
 * matrix_room_send_reply:
 * @self: a #MatrixRoom
 * @in_reply_to: the event to reply to
 * @body: the plain-text body
 * @formatted_body: (nullable): an HTML body
 * @error: return location for a #GError
 *
 * Sends a rich reply (`m.relates_to.m.in_reply_to`).  Per spec v1.13 and
 * later no reply fallback is added: neither the body nor the formatted
 * body quotes the original.  The original's sender is mentioned.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_reply(
	MatrixRoom  *self,
	const gchar *in_reply_to,
	const gchar *body,
	const gchar *formatted_body,
	GError     **error
){
	JsonObject *content;
	JsonObject *relates_to;
	JsonObject *reply;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	if (!check_event_id(in_reply_to, error))
		return NULL;

	content = text_content("m.text", body, formatted_body);
	relates_to = json_object_new();
	reply = json_object_new();
	json_object_set_string_member(reply, "event_id", in_reply_to);
	json_object_set_object_member(relates_to, "m.in_reply_to", reply);
	json_object_set_object_member(content, "m.relates_to", relates_to);
	mention_sender_of(self, content, in_reply_to);
	return send_content(self, "m.room.message", content, error);
}

/**
 * matrix_room_send_thread_reply:
 * @self: a #MatrixRoom
 * @thread_root: the thread's root event
 * @in_reply_to: (nullable): the event in the thread to reply to, or
 *   %NULL to post to the thread (then the reply points at the root as a
 *   fallback, `is_falling_back`)
 * @body: the plain-text body
 * @formatted_body: (nullable): an HTML body
 * @error: return location for a #GError
 *
 * Sends a message in a thread (`rel_type` `m.thread`).
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_thread_reply(
	MatrixRoom  *self,
	const gchar *thread_root,
	const gchar *in_reply_to,
	const gchar *body,
	const gchar *formatted_body,
	GError     **error
){
	JsonObject *content;
	JsonObject *relates_to;
	JsonObject *reply;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	if (!check_event_id(thread_root, error) || (in_reply_to != NULL && !check_event_id(in_reply_to, error)))
		return NULL;

	content = text_content("m.text", body, formatted_body);
	relates_to = json_object_new();
	json_object_set_string_member(relates_to, "rel_type", "m.thread");
	json_object_set_string_member(relates_to, "event_id", thread_root);
	json_object_set_boolean_member(relates_to, "is_falling_back", in_reply_to == NULL);
	reply = json_object_new();
	/* Without an explicit reply, the fallback points at the newest event
	 * of the thread (spec "Threading": fallback for clients without
	 * thread support), or at the root when no reply is known. */
	json_object_set_string_member(reply, "event_id", in_reply_to != NULL ? in_reply_to
	                              : matrix_room_thread_latest_internal(self, thread_root));
	json_object_set_object_member(relates_to, "m.in_reply_to", reply);
	json_object_set_object_member(content, "m.relates_to", relates_to);
	if (in_reply_to != NULL)
		mention_sender_of(self, content, in_reply_to);
	return send_content(self, "m.room.message", content, error);
}

/**
 * matrix_room_send_edit:
 * @self: a #MatrixRoom
 * @event_id: the message to edit (one of ours)
 * @body: the new plain-text body
 * @formatted_body: (nullable): the new HTML body
 * @error: return location for a #GError
 *
 * Sends an edit (`m.replace` with `m.new_content`); the fallback body is
 * the new body prefixed with `* `.  Editing another user's message (when
 * the original is loaded) fails with %MATRIX_ERROR_INVALID_ARGUMENT,
 * since receivers would ignore it.
 *
 * In an encrypted room the original is judged by its decrypted event
 * (once the server copy, an `m.room.encrypted` event, replaced the local
 * echo): its sender, its type (`m.room.message`) and the msgtype of its
 * effective (latest edited) content.  An original that is not decrypted
 * yet is judged by its sender only.  The edit itself is sent like any
 * message, so it goes out encrypted in an encrypted room.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_edit(
	MatrixRoom  *self,
	const gchar *event_id,
	const gchar *body,
	const gchar *formatted_body,
	GError     **error
){
	g_autofree gchar *fallback = NULL;
	g_autofree gchar *fallback_html = NULL;
	MatrixEvent *original;
	MatrixEvent *subject;
	JsonObject *content;
	JsonObject *relates_to;
	const gchar *msgtype;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	if (!check_event_id(event_id, error))
		return NULL;

	/* Keep the original's text msgtype (notice, emote); default m.text. */
	msgtype = "m.text";
	original = matrix_timeline_lookup_event(self->timeline, event_id);
	if (original != NULL)
	{
		const gchar *orig_type;

		/* The sender is checked on the outer event: the homeserver
		 * attests it, and the E2EE layer only attaches a plaintext whose
		 * sender matches.  Everything else is read from the decrypted
		 * event; an encrypted original not decrypted (yet) cannot be
		 * inspected further and is judged by its sender alone. */
		if (g_strcmp0(matrix_event_get_sender(original), matrix_room_get_own_user_id_internal(self)) != 0)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "Only your own messages can be edited");
			return NULL;
		}
		subject = original;
		if (MATRIX_IS_ENCRYPTED_EVENT(original))
			subject = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(original));
		if (subject != NULL)
		{
			if (!MATRIX_IS_MESSAGE_EVENT(subject) ||
			    g_strcmp0(matrix_event_get_sender(subject), matrix_event_get_sender(original)) != 0)
			{
				g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
				                    "Only your own messages can be edited");
				return NULL;
			}
			/* The effective content: an edited emote stays an emote. */
			orig_type = matrix_json_object_get_string(matrix_event_get_effective_content(subject), "msgtype");
			if (g_strcmp0(orig_type, "m.notice") == 0 || g_strcmp0(orig_type, "m.emote") == 0)
				msgtype = orig_type;
		}
	}

	fallback = g_strconcat("* ", body, NULL);
	fallback_html = formatted_body != NULL ? g_strconcat("* ", formatted_body, NULL) : NULL;
	content = text_content(msgtype, fallback, fallback_html);
	json_object_set_object_member(content, "m.new_content", text_content(msgtype, body, formatted_body));
	relates_to = json_object_new();
	json_object_set_string_member(relates_to, "rel_type", "m.replace");
	json_object_set_string_member(relates_to, "event_id", event_id);
	json_object_set_object_member(content, "m.relates_to", relates_to);
	return send_content(self, "m.room.message", content, error);
}

/**
 * matrix_room_send_reaction:
 * @self: a #MatrixRoom
 * @event_id: the event to react to
 * @key: the reaction key (usually one emoji)
 * @error: return location for a #GError
 *
 * Sends an `m.reaction` (`m.annotation`).
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_reaction(
	MatrixRoom  *self,
	const gchar *event_id,
	const gchar *key,
	GError     **error
){
	JsonObject *content;
	JsonObject *relates_to;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(key != NULL, NULL);
	if (!check_event_id(event_id, error))
		return NULL;
	if (*key == '\0' || strlen(key) > MATRIX_EVENT_MAX_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid reaction key");
		return NULL;
	}
	content = json_object_new();
	relates_to = json_object_new();
	json_object_set_string_member(relates_to, "rel_type", "m.annotation");
	json_object_set_string_member(relates_to, "event_id", event_id);
	json_object_set_string_member(relates_to, "key", key);
	json_object_set_object_member(content, "m.relates_to", relates_to);
	return send_content(self, "m.reaction", content, error);
}

/**
 * matrix_room_send_media:
 * @self: a #MatrixRoom
 * @msg_type: %MATRIX_MSG_TYPE_IMAGE, _FILE, _AUDIO or _VIDEO
 * @body: the body (usually the file name)
 * @info: the uploaded media (plain or encrypted)
 * @error: return location for a #GError
 *
 * Sends a media message.  In an encrypted room, @info must describe an
 * encrypted attachment (%MATRIX_ERROR_UNTRUSTED otherwise).
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_media(
	MatrixRoom      *self,
	MatrixMsgType    msg_type,
	const gchar     *body,
	MatrixMediaInfo *info,
	GError         **error
){
	JsonObject *content;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	g_return_val_if_fail(info != NULL, NULL);

	if (msg_type != MATRIX_MSG_TYPE_IMAGE && msg_type != MATRIX_MSG_TYPE_FILE &&
	    msg_type != MATRIX_MSG_TYPE_AUDIO && msg_type != MATRIX_MSG_TYPE_VIDEO)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not a media message type");
		return NULL;
	}
	if (self->encrypted && !matrix_media_info_is_encrypted(info))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "Refusing to send an unencrypted attachment to an encrypted room");
		return NULL;
	}
	content = json_object_new();
	json_object_set_string_member(content, "msgtype", matrix_msg_type_to_string(msg_type));
	json_object_set_string_member(content, "body", body);
	matrix_media_info_write_to_content(info, content);
	json_object_set_object_member(content, "m.mentions", json_object_new());
	return send_content(self, "m.room.message", content, error);
}

/**
 * matrix_room_send_media_with_caption:
 * @self: a #MatrixRoom
 * @msg_type: %MATRIX_MSG_TYPE_IMAGE, _FILE, _AUDIO or _VIDEO
 * @info: the uploaded media (plain or encrypted), with its file name
 *   (matrix_media_info_set_filename())
 * @caption: the caption, plain text (not empty)
 * @formatted_caption: (nullable): the caption as HTML
 *   (`org.matrix.custom.html`)
 * @error: return location for a #GError
 *
 * Sends a media message with a caption (spec v1.10, "Media captions"):
 * `body` is the caption, `filename` the file's name, and
 * `format`/`formatted_body` the formatted caption.  A client that knows
 * no captions shows the caption as the file's name.  The checks of
 * matrix_room_send_media() apply; %MATRIX_ERROR_INVALID_ARGUMENT when
 * @info has no file name or the caption is empty.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_media_with_caption(
	MatrixRoom      *self,
	MatrixMsgType    msg_type,
	MatrixMediaInfo *info,
	const gchar     *caption,
	const gchar     *formatted_caption,
	GError         **error
){
	JsonObject *content;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(info != NULL, NULL);
	g_return_val_if_fail(caption != NULL, NULL);

	if (msg_type != MATRIX_MSG_TYPE_IMAGE && msg_type != MATRIX_MSG_TYPE_FILE &&
	    msg_type != MATRIX_MSG_TYPE_AUDIO && msg_type != MATRIX_MSG_TYPE_VIDEO)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not a media message type");
		return NULL;
	}
	/* without a file name the caption would be read as the name */
	if (matrix_media_info_get_filename(info) == NULL || *caption == '\0')
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A caption needs a file name and some text");
		return NULL;
	}
	if (self->encrypted && !matrix_media_info_is_encrypted(info))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "Refusing to send an unencrypted attachment to an encrypted room");
		return NULL;
	}
	content = text_content(matrix_msg_type_to_string(msg_type), caption, formatted_caption);
	matrix_media_info_write_to_content(info, content);
	return send_content(self, "m.room.message", content, error);
}

/**
 * matrix_room_send_voice_message:
 * @self: a #MatrixRoom
 * @info: the uploaded recording (plain or encrypted); its mimetype must
 *   be `audio/...` (`audio/ogg` with Opus, as Element records)
 * @duration_ms: the duration in milliseconds, 0..%MATRIX_VOICE_MAX_DURATION_MS
 * @waveform: (array length=n_samples) (nullable): the waveform, samples
 *   in 0..%MATRIX_VOICE_WAVEFORM_MAX_VALUE
 * @n_samples: the number of samples (0..%MATRIX_VOICE_WAVEFORM_MAX_SAMPLES)
 * @body: (nullable): the fallback text (default "Voice message")
 * @error: return location for a #GError
 *
 * Sends a voice message (MSC3245): an `m.audio` message (so clients
 * without voice support play it as audio) with the media fields of
 * @info, `info.duration`, the MSC1767 extensible-event blocks
 * `org.matrix.msc1767.text` and `org.matrix.msc1767.audio` (`duration`,
 * `waveform`) and the marker `org.matrix.msc3245.voice` (`{}`).  In an
 * encrypted room, @info must describe an encrypted attachment
 * (%MATRIX_ERROR_UNTRUSTED otherwise), exactly as for
 * matrix_room_send_media(); the whole content, waveform included, is
 * then encrypted.  An out-of-range duration or sample, too many
 * samples, or a non-audio mimetype is %MATRIX_ERROR_INVALID_ARGUMENT.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_voice_message(
	MatrixRoom      *self,
	MatrixMediaInfo *info,
	gint64           duration_ms,
	const guint16   *waveform,
	gsize            n_samples,
	const gchar     *body,
	GError         **error
){
	JsonObject *content;
	JsonObject *media;
	JsonObject *audio;
	JsonArray *samples;
	const gchar *mimetype;
	gsize i;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(info != NULL, NULL);
	g_return_val_if_fail(waveform != NULL || n_samples == 0, NULL);

	/* 1. Validate the caller's data before anything is queued. */
	mimetype = matrix_media_info_get_mimetype(info);
	if (mimetype == NULL || !g_str_has_prefix(mimetype, "audio/"))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A voice message needs an audio/* mimetype");
		return NULL;
	}
	if (duration_ms < 0 || duration_ms > MATRIX_VOICE_MAX_DURATION_MS)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Voice message duration out of range");
		return NULL;
	}
	if (n_samples > MATRIX_VOICE_WAVEFORM_MAX_SAMPLES)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Voice message waveform too long");
		return NULL;
	}
	for (i = 0; i < n_samples; i++)
	{
		if (waveform[i] > MATRIX_VOICE_WAVEFORM_MAX_VALUE)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "Voice message waveform sample out of range");
			return NULL;
		}
	}
	if (self->encrypted && !matrix_media_info_is_encrypted(info))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "Refusing to send an unencrypted attachment to an encrypted room");
		return NULL;
	}
	if (body == NULL)
		body = "Voice message";

	/* 2. The m.audio message, with info.duration set. */
	content = json_object_new();
	json_object_set_string_member(content, "msgtype", matrix_msg_type_to_string(MATRIX_MSG_TYPE_AUDIO));
	json_object_set_string_member(content, "body", body);
	matrix_media_info_write_to_content(info, content);
	media = matrix_json_get_object(content, "info");
	if (media != NULL)
		json_object_set_int_member(media, "duration", duration_ms);

	/* 3. MSC1767 extensible blocks and the MSC3245 voice marker. */
	json_object_set_string_member(content, "org.matrix.msc1767.text", body);
	audio = json_object_new();
	json_object_set_int_member(audio, "duration", duration_ms);
	samples = json_array_new();
	for (i = 0; i < n_samples; i++)
		json_array_add_int_element(samples, waveform[i]);
	json_object_set_array_member(audio, "waveform", samples);
	json_object_set_object_member(content, "org.matrix.msc1767.audio", audio);
	json_object_set_object_member(content, "org.matrix.msc3245.voice", json_object_new());
	json_object_set_object_member(content, "m.mentions", json_object_new());
	return send_content(self, "m.room.message", content, error);
}

/**
 * matrix_room_send_sticker:
 * @self: a #MatrixRoom
 * @body: the sticker's description
 * @info: the sticker image
 * @error: return location for a #GError
 *
 * Sends an `m.sticker` event.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_sticker(
	MatrixRoom      *self,
	const gchar     *body,
	MatrixMediaInfo *info,
	GError         **error
){
	JsonObject *content;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(body != NULL, NULL);
	g_return_val_if_fail(info != NULL, NULL);

	content = json_object_new();
	json_object_set_string_member(content, "body", body);
	matrix_media_info_write_to_content(info, content);
	return send_content(self, "m.sticker", content, error);
}

/**
 * matrix_room_send_location:
 * @self: a #MatrixRoom
 * @body: a description
 * @geo_uri: a `geo:` URI (RFC 5870)
 * @error: return location for a #GError
 *
 * Sends a static `m.location` message (with the MSC3488 location, asset
 * and timestamp blocks) of the sender's own position; @geo_uri is
 * validated strictly (RFC 5870, see matrix_geo_uri_parse()).  See
 * matrix_room_send_location_asset() for pins.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_location(
	MatrixRoom  *self,
	const gchar *body,
	const gchar *geo_uri,
	GError     **error
){
	return matrix_room_send_location_asset(self, body, geo_uri, MATRIX_LOCATION_ASSET_SELF, error);
}

/**
 * matrix_room_send_poll_start:
 * @self: a #MatrixRoom
 * @question: the question
 * @answers: (array zero-terminated=1): 1..%MATRIX_POLL_MAX_ANSWERS answers
 * @kind: disclosed or undisclosed
 * @max_selections: how many answers a voter may pick (at least 1)
 * @error: return location for a #GError
 *
 * Starts a poll.  The widely deployed unstable MSC3381 identifiers are
 * sent (`org.matrix.msc3381.poll.start`); answer ids are `answer-<n>`.
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_poll_start(
	MatrixRoom         *self,
	const gchar        *question,
	const gchar * const *answers,
	MatrixPollKind      kind,
	guint               max_selections,
	GError            **error
){
	JsonObject *content;
	JsonObject *poll;
	JsonObject *q;
	JsonArray *list;
	GString *fallback;
	guint n;
	guint i;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(question != NULL, NULL);
	g_return_val_if_fail(answers != NULL, NULL);

	n = g_strv_length((gchar **)answers);
	if (n == 0 || n > MATRIX_POLL_MAX_ANSWERS || *question == '\0')
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A poll needs a question and 1-20 answers");
		return NULL;
	}
	fallback = g_string_new(question);
	poll = json_object_new();
	q = json_object_new();
	json_object_set_string_member(q, "org.matrix.msc1767.text", question);
	json_object_set_object_member(poll, "question", q);
	json_object_set_string_member(poll, "kind", kind == MATRIX_POLL_KIND_DISCLOSED
		? "org.matrix.msc3381.poll.disclosed" : "org.matrix.msc3381.poll.undisclosed");
	json_object_set_int_member(poll, "max_selections", CLAMP(max_selections, 1u, n));
	list = json_array_new();
	for (i = 0; i < n; i++)
	{
		JsonObject *answer;
		g_autofree gchar *id = NULL;

		id = g_strdup_printf("answer-%u", i + 1);
		answer = json_object_new();
		json_object_set_string_member(answer, "id", id);
		json_object_set_string_member(answer, "org.matrix.msc1767.text", answers[i]);
		json_array_add_object_element(list, answer);
		g_string_append_printf(fallback, "\n%u. %s", i + 1, answers[i]);
	}
	json_object_set_array_member(poll, "answers", list);
	content = json_object_new();
	json_object_set_object_member(content, "org.matrix.msc3381.poll.start", poll);
	json_object_set_string_member(content, "org.matrix.msc1767.text", fallback->str);
	g_string_free(fallback, TRUE);
	return send_content(self, "org.matrix.msc3381.poll.start", content, error);
}

static JsonObject *
reference_content(
	const gchar *event_id
){
	JsonObject *content;
	JsonObject *relates_to;

	content = json_object_new();
	relates_to = json_object_new();
	json_object_set_string_member(relates_to, "rel_type", "m.reference");
	json_object_set_string_member(relates_to, "event_id", event_id);
	json_object_set_object_member(content, "m.relates_to", relates_to);
	return content;
}

/**
 * matrix_room_send_poll_response:
 * @self: a #MatrixRoom
 * @poll_start_id: the poll
 * @answer_ids: (array zero-terminated=1): the chosen answers (empty to
 *   spoil the vote)
 * @error: return location for a #GError
 *
 * Votes in a poll (`org.matrix.msc3381.poll.response`).
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_poll_response(
	MatrixRoom         *self,
	const gchar        *poll_start_id,
	const gchar * const *answer_ids,
	GError            **error
){
	JsonObject *content;
	JsonObject *response;
	JsonArray *list;
	guint i;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(answer_ids != NULL, NULL);
	if (!check_event_id(poll_start_id, error))
		return NULL;
	if (g_strv_length((gchar **)answer_ids) > MATRIX_POLL_MAX_ANSWERS)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Too many selections");
		return NULL;
	}
	content = reference_content(poll_start_id);
	response = json_object_new();
	list = json_array_new();
	for (i = 0; answer_ids[i] != NULL; i++)
		json_array_add_string_element(list, answer_ids[i]);
	json_object_set_array_member(response, "answers", list);
	json_object_set_object_member(content, "org.matrix.msc3381.poll.response", response);
	return send_content(self, "org.matrix.msc3381.poll.response", content, error);
}

/**
 * matrix_room_send_poll_end:
 * @self: a #MatrixRoom
 * @poll_start_id: the poll
 * @text: (nullable): fallback text, e.g. the results
 * @error: return location for a #GError
 *
 * Closes a poll (`org.matrix.msc3381.poll.end`).
 *
 * Returns: (transfer full) (nullable): the local echo
 */
MatrixEvent *
matrix_room_send_poll_end(
	MatrixRoom  *self,
	const gchar *poll_start_id,
	const gchar *text,
	GError     **error
){
	JsonObject *content;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	if (!check_event_id(poll_start_id, error))
		return NULL;
	content = reference_content(poll_start_id);
	json_object_set_object_member(content, "org.matrix.msc3381.poll.end", json_object_new());
	json_object_set_string_member(content, "org.matrix.msc1767.text", text != NULL ? text : "The poll has ended.");
	return send_content(self, "org.matrix.msc3381.poll.end", content, error);
}

/* ── Asynchronous actions ────────────────────────────────────────────── */

/* Completes an action task from the HTTP response (JsonNode kept). */
static void
on_action_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *root;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

/*
 * room_request_full:
 * Sends @method @path with @body (consumed, may be NULL) for an action
 * tagged @tag; @done (on_action_done() or a variant of it) completes the
 * task, which carries @task_data (freed with @task_data_free; both may
 * be NULL).  Fails at once when the client is gone.
 */
static void
room_request_full(
	MatrixRoom         *self,
	gpointer            tag,
	const gchar        *method,
	const gchar        *path,
	JsonObject         *body,
	GCancellable       *cancellable,
	GAsyncReadyCallback done,
	gpointer            task_data,
	GDestroyNotify      task_data_free,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) node = NULL;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, tag);
	if (task_data != NULL)
		g_task_set_task_data(task, task_data, task_data_free);
	if (body != NULL)
	{
		node = json_node_new(JSON_NODE_OBJECT);
		json_node_take_object(node, body);
	}
	if (self->client == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The room's client is gone");
		return;
	}
	matrix_http_request_async(matrix_client_get_http(self->client), method, path, NULL, node,
	                          MATRIX_HTTP_FLAG_NONE, cancellable, done, g_steal_pointer(&task));
}

/*
 * room_request:
 * room_request_full() completed by on_action_done(), without task data.
 */
static void
room_request(
	MatrixRoom         *self,
	gpointer            tag,
	const gchar        *method,
	const gchar        *path,
	JsonObject         *body,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	room_request_full(self, tag, method, path, body, cancellable, on_action_done, NULL, NULL, callback, user_data);
}

/* ── Our own read receipts ───────────────────────────────────────────── */

/*
 * What the server accepted from matrix_room_send_read_receipt_async() or
 * matrix_room_set_fully_read_async(): the receipt (event, kind, thread)
 * and, for the read markers, the fully-read marker.
 */
typedef struct
{
	gchar             *event_id;     /* the receipt's event, or NULL */
	MatrixReceiptType  type;
	gchar             *thread_id;    /* NULL: unthreaded */
	gchar             *fully_read;   /* the new m.fully_read, or NULL */
} OwnReceipt;

static void
own_receipt_free(
	gpointer data
){
	OwnReceipt *receipt;

	receipt = data;
	g_free(receipt->event_id);
	g_free(receipt->thread_id);
	g_free(receipt->fully_read);
	g_free(receipt);
}

/* The position of @event_id in the loaded timeline, or -1. */
static gint64
timeline_position(
	MatrixRoom  *self,
	const gchar *event_id
){
	guint i;

	if (event_id == NULL || self->timeline == NULL)
		return -1;
	for (i = g_list_model_get_n_items(G_LIST_MODEL(self->timeline)); i > 0; i--)
	{
		g_autoptr(MatrixEvent) item = NULL;

		item = g_list_model_get_item(G_LIST_MODEL(self->timeline), i - 1);
		if (g_strcmp0(matrix_event_get_event_id(item), event_id) == 0)
			return (gint64)(i - 1);
	}
	return -1;
}

/*
 * matrix_room_event_thread_internal:
 *
 * The thread @event belongs to: the root id of a thread reply, read from
 * the decrypted content when there is one (megolm keeps m.relates_to in
 * the clear, and decryption copies it in), else "" for the main timeline.
 * A thread root is part of the main timeline.
 */
const gchar *
matrix_room_event_thread_internal(
	MatrixEvent *event
){
	MatrixEvent *subject;
	MatrixRelation *relation;

	subject = event;
	if (MATRIX_IS_ENCRYPTED_EVENT(event) &&
	    matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)) != NULL)
		subject = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
	relation = matrix_event_get_relation(subject);
	if (relation != NULL && matrix_relation_get_relation_type(relation) == MATRIX_RELATION_TYPE_THREAD &&
	    matrix_relation_get_event_id(relation) != NULL)
		return matrix_relation_get_event_id(relation);
	return "";
}

/*
 * matrix_room_get_own_receipt_internal:
 *
 * Our own receipt of @receipt_type for @thread_id (NULL or "" for the
 * unthreaded one, "main", or a thread root), with its timestamp, which
 * the unread counts fall back to when its event is not loaded.
 *
 * Returns: (transfer none) (nullable): the receipt
 */
MatrixReceipt *
matrix_room_get_own_receipt_internal(
	MatrixRoom        *self,
	MatrixReceiptType  receipt_type,
	const gchar       *thread_id
){
	g_autofree gchar *key = NULL;
	const gchar *user_id;

	user_id = matrix_room_get_own_user_id_internal(self);
	if (user_id == NULL)
		return NULL;
	key = g_strdup_printf("%s" STATE_KEY_SEP "%d" STATE_KEY_SEP "%s", user_id, (gint)receipt_type,
	                      thread_id != NULL ? thread_id : "");
	return g_hash_table_lookup(self->receipts, key);
}

/*
 * newer_from_others:
 *
 * Whether anyone but @user_id sent an event after @position that a
 * receipt for @scope does not cover: every event for an unthreaded
 * receipt (@scope NULL), the main timeline's for a main-timeline one
 * (""), the thread's replies for a thread receipt (its root id).  Local
 * echoes are ours and do not count.  Scoped, a thread just read is not
 * kept unread by a later message in the main timeline (or another
 * thread), which its receipt never covered.
 */
static gboolean
newer_from_others(
	MatrixRoom  *self,
	gint64       position,
	const gchar *user_id,
	const gchar *scope
){
	guint n;
	guint i;

	n = g_list_model_get_n_items(G_LIST_MODEL(self->timeline));
	for (i = (guint)(position + 1); i < n; i++)
	{
		g_autoptr(MatrixEvent) item = NULL;

		item = g_list_model_get_item(G_LIST_MODEL(self->timeline), i);
		if (matrix_event_is_local_echo(item) || g_strcmp0(matrix_event_get_sender(item), user_id) == 0)
			continue;
		if (scope == NULL || strcmp(matrix_room_event_thread_internal(item), scope) == 0)
			return TRUE;
	}
	return FALSE;
}

/*
 * apply_own_receipt:
 *
 * The server accepted our receipt: apply it here at once instead of
 * waiting for /sync to bring it back, which can take long (sliding sync
 * sends a room again only when something else in it changes), so a room
 * just read kept its unread badge.
 *
 * 1. The receipt goes into the room's receipts, as a sync would put it,
 *    but never backwards: a receipt already on a later loaded event
 *    stays (servers ignore a receipt older than the current one).
 * 2. When nothing from anyone else that the receipt covers (everything
 *    for an unthreaded receipt, the main timeline for a main one, the
 *    thread's replies for a thread one) came after the receipt's event
 *    in the loaded timeline, the server's counts for what the receipt
 *    covers are zero, and are set so: the room's notification and
 *    highlight counts for an unthreaded or main-timeline receipt, every
 *    thread's for an unthreaded one, the thread's own for a thread
 *    receipt.  An event the timeline does not hold leaves the counts to
 *    the server, except a thread receipt on the thread's newest reply.
 * 3. The fully-read marker the read markers moved.
 *
 * receipts-changed is emitted once the counts are cleared, so a handler
 * that recounts on it sees them as they now are.  The next sync still
 * replaces all of it with what the server says.
 */
static void
apply_own_receipt(
	MatrixRoom       *self,
	const OwnReceipt *receipt
){
	const gchar *user_id;
	const gchar *scope;
	gint64 position;
	gboolean stored;

	user_id = matrix_room_get_own_user_id_internal(self);
	if (user_id == NULL)
		return;
	if (receipt->fully_read != NULL)
		set_string(self, &self->fully_read, receipt->fully_read, PROP_FULLY_READ);
	if (receipt->event_id == NULL)
		return;
	position = timeline_position(self, receipt->event_id);

	/* 1. the receipt, never backwards */
	stored = FALSE;
	{
		g_autofree gchar *key = NULL;
		MatrixReceipt *existing;
		gboolean store;

		key = g_strdup_printf("%s" STATE_KEY_SEP "%d" STATE_KEY_SEP "%s", user_id, (gint)receipt->type,
		                      receipt->thread_id != NULL ? receipt->thread_id : "");
		existing = g_hash_table_lookup(self->receipts, key);
		store = TRUE;
		if (existing != NULL)
		{
			gint64 old;

			if (g_strcmp0(matrix_receipt_get_event_id(existing), receipt->event_id) == 0)
				store = FALSE;
			else
			{
				old = timeline_position(self, matrix_receipt_get_event_id(existing));
				if (old >= 0 && position < old)
					return;
			}
		}
		/* never refused for a full table: the unread counts start at
		 * our own receipts (see apply_receipts()) */
		if (store)
		{
			g_hash_table_replace(self->receipts, g_steal_pointer(&key),
			                     matrix_receipt_new(user_id, receipt->event_id, receipt->type,
			                                        g_get_real_time() / 1000, receipt->thread_id));
			stored = TRUE;
		}
	}

	/* 2. the counts it clears.  A thread receipt on the thread's newest
	 *    reply clears the thread even when the room's timeline does not
	 *    hold that reply (it came from /relations): nothing can be newer. */
	scope = receipt->thread_id == NULL ? NULL
	      : strcmp(receipt->thread_id, "main") == 0 ? "" : receipt->thread_id;
	if (position < 0)
	{
		if (scope != NULL && *scope != '\0' &&
		    g_strcmp0(matrix_room_thread_latest_internal(self, scope), receipt->event_id) == 0)
			g_hash_table_remove(self->thread_counts, scope);
	}
	else if (!newer_from_others(self, position, user_id, scope))
	{
		if (scope == NULL || *scope == '\0')
		{
			if (self->notification_count != 0)
			{
				self->notification_count = 0;
				g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_NOTIFICATION_COUNT]);
			}
			if (self->highlight_count != 0)
			{
				self->highlight_count = 0;
				g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_HIGHLIGHT_COUNT]);
			}
		}
		if (scope == NULL)
			g_hash_table_remove_all(self->thread_counts);
		else if (*scope != '\0')
			g_hash_table_remove(self->thread_counts, scope);
	}

	/* 3. receipts-changed last: a handler recounting the threads (or the
	 *    local counts) on it sees the counts this receipt cleared, not
	 *    the ones from before it */
	if (stored)
		g_signal_emit(self, signals[SIGNAL_RECEIPTS_CHANGED], 0);
}

/* ── Our own tags ────────────────────────────────────────────────────── */

/* A tag change on its way: the tag, and whether it is added. */
typedef struct
{
	gchar    *tag;
	gboolean  add;
} OwnTag;

static void
own_tag_free(
	gpointer data
){
	OwnTag *own = data;

	g_free(own->tag);
	g_free(own);
}

/*
 * on_tag_done:
 *
 * The server took the tag change: the room's tags change now, as the
 * m.tag account data the next sync brings would change them (a room
 * moved to another group did not move until then; sliding sync sends a
 * room's account data only when the room comes back).  The sync still
 * replaces the tags with the server's.
 */
static void
on_tag_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	MatrixRoom *self;
	OwnTag *own;
	JsonNode *root;
	GError *error;
	GPtrArray *tags;
	guint i;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	self = MATRIX_ROOM(g_task_get_source_object(task));
	own = g_task_get_task_data(task);
	tags = g_ptr_array_new();
	for (i = 0; self->tags != NULL && self->tags[i] != NULL; i++)
		if (strcmp(self->tags[i], own->tag) != 0)
			g_ptr_array_add(tags, g_strdup(self->tags[i]));
	if (own->add)
		g_ptr_array_add(tags, g_strdup(own->tag));
	g_ptr_array_add(tags, NULL);
	set_strv(self, &self->tags, (gchar **)g_ptr_array_free(tags, FALSE), PROP_TAGS);
	g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

/* on_action_done() for a receipt: applies it locally once accepted. */
static void
on_receipt_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	JsonNode *root;
	GError *error;

	task = G_TASK(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	apply_own_receipt(MATRIX_ROOM(g_task_get_source_object(task)), g_task_get_task_data(task));
	/* stored now, not at the next sync: the user may quit before it */
	{
		g_autoptr(GError) save_error = NULL;

		if (!save_summary(MATRIX_ROOM(g_task_get_source_object(task)), &save_error) && save_error != NULL)
			g_warning("Could not store the read receipt: %s", save_error->message);
	}
	g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

/* Fails an action before any request is sent. */
static void
room_fail(
	MatrixRoom         *self,
	gpointer            tag,
	GError             *error,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_task_report_error(self, callback, user_data, tag, error);
}

/* /_matrix/client/v3/rooms/{roomId}/<suffix...> with each extra segment
 * escaped. */
static gchar *
room_path(
	MatrixRoom  *self,
	const gchar *action,
	const gchar *segment1,
	const gchar *segment2
){
	g_autofree gchar *room = NULL;
	g_autofree gchar *s1 = NULL;
	g_autofree gchar *s2 = NULL;

	room = matrix_http_escape_path_segment(self->room_id);
	s1 = segment1 != NULL ? matrix_http_escape_path_segment(segment1) : NULL;
	s2 = segment2 != NULL ? matrix_http_escape_path_segment(segment2) : NULL;
	return g_strconcat("/_matrix/client/v3/rooms/", room, "/", action,
	                   s1 != NULL ? "/" : "", s1 != NULL ? s1 : "",
	                   s2 != NULL ? "/" : "", s2 != NULL ? s2 : "", NULL);
}

static gboolean
finish_boolean(
	MatrixRoom   *self,
	GAsyncResult *result,
	gpointer      tag,
	GError      **error
){
	JsonNode *root;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	g_return_val_if_fail(g_task_get_source_tag(G_TASK(result)) == tag, FALSE);
	if (g_task_had_error(G_TASK(result)))
		return g_task_propagate_pointer(G_TASK(result), error) != NULL;
	root = g_task_propagate_pointer(G_TASK(result), error);
	if (root != NULL)
		json_node_unref(root);
	return TRUE;
}

/**
 * matrix_room_redact_async:
 * @self: a #MatrixRoom
 * @event_id: the event to redact
 * @reason: (nullable): a reason
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Redacts an event with `PUT /rooms/{roomId}/redact/{eventId}/{txnId}`.
 */
void
matrix_room_redact_async(
	MatrixRoom         *self,
	const gchar        *event_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *txn = NULL;
	g_autofree gchar *path = NULL;
	JsonObject *body;
	GError *error;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	error = NULL;
	if (!check_event_id(event_id, &error))
	{
		room_fail(self, matrix_room_redact_async, error, callback, user_data);
		return;
	}
	txn = matrix_http_new_transaction_id();
	path = room_path(self, "redact", event_id, txn);
	body = json_object_new();
	if (reason != NULL)
		json_object_set_string_member(body, "reason", reason);
	room_request(self, matrix_room_redact_async, "PUT", path, body, cancellable, callback, user_data);
}

/**
 * matrix_room_redact_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_redact_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_redact_async, error);
}

/**
 * matrix_room_send_read_receipt_async:
 * @self: a #MatrixRoom
 * @event_id: the event read up to
 * @receipt_type: %MATRIX_RECEIPT_TYPE_READ or
 *   %MATRIX_RECEIPT_TYPE_READ_PRIVATE
 * @thread_id: (nullable): `main`, a thread root, or %NULL for unthreaded
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sends a receipt with `POST /rooms/{roomId}/receipt/{type}/{eventId}`.
 */
void
matrix_room_send_read_receipt_async(
	MatrixRoom         *self,
	const gchar        *event_id,
	MatrixReceiptType   receipt_type,
	const gchar        *thread_id,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	JsonObject *body;
	OwnReceipt *own;
	GError *error;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	error = NULL;
	if (!check_event_id(event_id, &error))
	{
		room_fail(self, matrix_room_send_read_receipt_async, error, callback, user_data);
		return;
	}
	path = room_path(self, "receipt",
	                 receipt_type == MATRIX_RECEIPT_TYPE_READ_PRIVATE ? "m.read.private" : "m.read", event_id);
	body = json_object_new();
	if (thread_id != NULL)
		json_object_set_string_member(body, "thread_id", thread_id);
	own = g_new0(OwnReceipt, 1);
	own->event_id = g_strdup(event_id);
	own->type = receipt_type;
	own->thread_id = g_strdup(thread_id);
	room_request_full(self, matrix_room_send_read_receipt_async, "POST", path, body, cancellable,
	                  on_receipt_done, own, own_receipt_free, callback, user_data);
}

/**
 * matrix_room_send_read_receipt_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_send_read_receipt_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_send_read_receipt_async, error);
}

/**
 * matrix_room_set_fully_read_async:
 * @self: a #MatrixRoom
 * @fully_read: the new fully-read marker
 * @read_receipt: (nullable): also move the read receipt to this event
 * @receipt_type: the kind of receipt for @read_receipt
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Moves the read markers with `POST /rooms/{roomId}/read_markers`.
 */
void
matrix_room_set_fully_read_async(
	MatrixRoom         *self,
	const gchar        *fully_read,
	const gchar        *read_receipt,
	MatrixReceiptType   receipt_type,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	JsonObject *body;
	OwnReceipt *own;
	GError *error;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	error = NULL;
	if (!check_event_id(fully_read, &error) || (read_receipt != NULL && !check_event_id(read_receipt, &error)))
	{
		room_fail(self, matrix_room_set_fully_read_async, error, callback, user_data);
		return;
	}
	path = room_path(self, "read_markers", NULL, NULL);
	body = json_object_new();
	json_object_set_string_member(body, "m.fully_read", fully_read);
	if (read_receipt != NULL)
		json_object_set_string_member(body, receipt_type == MATRIX_RECEIPT_TYPE_READ_PRIVATE
		                              ? "m.read.private" : "m.read", read_receipt);
	own = g_new0(OwnReceipt, 1);
	own->event_id = g_strdup(read_receipt);
	own->type = receipt_type;
	own->fully_read = g_strdup(fully_read);
	room_request_full(self, matrix_room_set_fully_read_async, "POST", path, body, cancellable,
	                  on_receipt_done, own, own_receipt_free, callback, user_data);
}

/**
 * matrix_room_set_fully_read_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_fully_read_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_fully_read_async, error);
}

/**
 * matrix_room_set_typing_async:
 * @self: a #MatrixRoom
 * @typing: whether we are typing
 * @timeout_ms: how long the typing state lasts (ignored when stopping)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets the typing notification with `PUT /rooms/{roomId}/typing/{userId}`.
 */
void
matrix_room_set_typing_async(
	MatrixRoom         *self,
	gboolean            typing,
	guint               timeout_ms,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	const gchar *own;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	own = matrix_room_get_own_user_id_internal(self);
	if (own == NULL)
	{
		room_fail(self, matrix_room_set_typing_async,
		          g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not logged in"),
		          callback, user_data);
		return;
	}
	path = room_path(self, "typing", own, NULL);
	body = json_object_new();
	json_object_set_boolean_member(body, "typing", typing);
	if (typing)
		json_object_set_int_member(body, "timeout", timeout_ms > 0 ? timeout_ms : 30000);
	room_request(self, matrix_room_set_typing_async, "PUT", path, body, cancellable, callback, user_data);
}

/**
 * matrix_room_set_typing_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_typing_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_typing_async, error);
}

/* POST /rooms/{id}/<action> {user_id?, reason?} */
static void
membership_action(
	MatrixRoom         *self,
	gpointer            tag,
	const gchar        *action,
	const gchar        *user_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	JsonObject *body;

	if (user_id != NULL && !matrix_id_is_valid_user_id(user_id))
	{
		room_fail(self, tag, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id"),
		          callback, user_data);
		return;
	}
	path = room_path(self, action, NULL, NULL);
	body = json_object_new();
	if (user_id != NULL)
		json_object_set_string_member(body, "user_id", user_id);
	if (reason != NULL)
		json_object_set_string_member(body, "reason", reason);
	room_request(self, tag, "POST", path, body, cancellable, callback, user_data);
}

/**
 * matrix_room_leave_async:
 * @self: a #MatrixRoom
 * @reason: (nullable): a reason
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Leaves the room (or rejects an invite, or withdraws a knock).
 */
void
matrix_room_leave_async(
	MatrixRoom         *self,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	membership_action(self, matrix_room_leave_async, "leave", NULL, reason, cancellable, callback, user_data);
}

/**
 * matrix_room_leave_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_leave_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_leave_async, error);
}

static void
on_forgot(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	MatrixRoom *self;
	JsonNode *root;
	GError *error;

	task = G_TASK(user_data);
	self = g_task_get_source_object(task);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	if (self->client != NULL)
		matrix_client_room_left_internal(self->client, self);
	g_task_return_pointer(task, root, (GDestroyNotify)json_node_unref);
}

/**
 * matrix_room_forget_async:
 * @self: a #MatrixRoom
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Forgets a left room; on success it disappears from the client's room
 * list.
 */
void
matrix_room_forget_async(
	MatrixRoom         *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_room_forget_async);
	if (self->client == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The room's client is gone");
		return;
	}
	path = room_path(self, "forget", NULL, NULL);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(node, json_object_new());
	matrix_http_request_async(matrix_client_get_http(self->client), "POST", path, NULL, node,
	                          MATRIX_HTTP_FLAG_NONE, cancellable, on_forgot, g_steal_pointer(&task));
}

/**
 * matrix_room_forget_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_forget_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_forget_async, error);
}

/**
 * matrix_room_invite_async:
 * @self: a #MatrixRoom
 * @user_id: the user to invite
 * @reason: (nullable): a reason
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Invites a user.
 */
void
matrix_room_invite_async(
	MatrixRoom         *self,
	const gchar        *user_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(user_id != NULL);
	membership_action(self, matrix_room_invite_async, "invite", user_id, reason, cancellable, callback, user_data);
}

/**
 * matrix_room_invite_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_invite_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_invite_async, error);
}

/**
 * matrix_room_kick_async:
 * @self: a #MatrixRoom
 * @user_id: the user to kick
 * @reason: (nullable): a reason
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Kicks a user.
 */
void
matrix_room_kick_async(
	MatrixRoom         *self,
	const gchar        *user_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(user_id != NULL);
	membership_action(self, matrix_room_kick_async, "kick", user_id, reason, cancellable, callback, user_data);
}

/**
 * matrix_room_kick_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_kick_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_kick_async, error);
}

/**
 * matrix_room_ban_async:
 * @self: a #MatrixRoom
 * @user_id: the user to ban
 * @reason: (nullable): a reason
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Bans a user.
 */
void
matrix_room_ban_async(
	MatrixRoom         *self,
	const gchar        *user_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(user_id != NULL);
	membership_action(self, matrix_room_ban_async, "ban", user_id, reason, cancellable, callback, user_data);
}

/**
 * matrix_room_ban_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_ban_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_ban_async, error);
}

/**
 * matrix_room_unban_async:
 * @self: a #MatrixRoom
 * @user_id: the user to unban
 * @reason: (nullable): a reason
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Unbans a user.
 */
void
matrix_room_unban_async(
	MatrixRoom         *self,
	const gchar        *user_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(user_id != NULL);
	membership_action(self, matrix_room_unban_async, "unban", user_id, reason, cancellable, callback, user_data);
}

/**
 * matrix_room_unban_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_unban_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_unban_async, error);
}

/*
 * state_request:
 * PUT /rooms/{id}/state/{type}/{stateKey} for action @tag.  An
 * m.room.encryption event that would disable or change encryption of an
 * encrypted room is refused before any request.
 */
static void
state_request(
	MatrixRoom         *self,
	gpointer            tag,
	const gchar        *event_type,
	const gchar        *state_key,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *room = NULL;
	g_autofree gchar *type = NULL;
	g_autofree gchar *key = NULL;
	g_autofree gchar *path = NULL;

	if (*event_type == '\0' || strlen(event_type) > 255 || strlen(state_key) > 255)
	{
		json_object_unref(content);
		room_fail(self, tag, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                                         "Invalid state event type or key"), callback, user_data);
		return;
	}
	if (strcmp(event_type, "m.room.encryption") == 0 && self->encrypted &&
	    g_strcmp0(matrix_json_object_get_string(content, "algorithm"), self->encryption_algorithm) != 0)
	{
		json_object_unref(content);
		room_fail(self, tag, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                                         "Refusing to disable or change the encryption of an encrypted room"),
		          callback, user_data);
		return;
	}
	room = matrix_http_escape_path_segment(self->room_id);
	type = matrix_http_escape_path_segment(event_type);
	key = matrix_http_escape_path_segment(state_key);
	path = g_strconcat("/_matrix/client/v3/rooms/", room, "/state/", type, "/", key, NULL);
	room_request(self, tag, "PUT", path, content, cancellable, callback, user_data);
}

/**
 * matrix_room_send_state_event_async:
 * @self: a #MatrixRoom
 * @event_type: the state event type
 * @state_key: the state key (`""` for most room state)
 * @content: the content (not consumed)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sends a state event.  Disabling or changing the encryption of an
 * encrypted room is refused with %MATRIX_ERROR_UNTRUSTED.
 */
void
matrix_room_send_state_event_async(
	MatrixRoom         *self,
	const gchar        *event_type,
	const gchar        *state_key,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(event_type != NULL);
	g_return_if_fail(state_key != NULL);
	g_return_if_fail(content != NULL);
	state_request(self, matrix_room_send_state_event_async, event_type, state_key,
	              matrix_json_object_copy(content), cancellable, callback, user_data);
}

/**
 * matrix_room_send_state_event_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the new event id, or %NULL
 */
gchar *
matrix_room_send_state_event_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	const gchar *event_id;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	root = g_task_propagate_pointer(G_TASK(result), error);
	if (root == NULL)
		return NULL;
	event_id = matrix_json_object_get_string(json_node_get_object(root), "event_id");
	if (!matrix_id_is_valid_event_id(event_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Response has no valid event_id");
		return NULL;
	}
	return g_strdup(event_id);
}

/* One-member state content helper. */
static JsonObject *
single_string(
	const gchar *member,
	const gchar *value
){
	JsonObject *content;

	content = json_object_new();
	if (value != NULL)
		json_object_set_string_member(content, member, value);
	return content;
}

/**
 * matrix_room_set_name_async:
 * @self: a #MatrixRoom
 * @name: (nullable): the new name, or %NULL to clear it
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets `m.room.name`.
 */
void
matrix_room_set_name_async(
	MatrixRoom         *self,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	state_request(self, matrix_room_set_name_async, "m.room.name", "", single_string("name", name),
	              cancellable, callback, user_data);
}

/**
 * matrix_room_set_name_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_name_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_name_async, error);
}

/**
 * matrix_room_set_topic_async:
 * @self: a #MatrixRoom
 * @topic: (nullable): the new topic
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets `m.room.topic`.
 */
void
matrix_room_set_topic_async(
	MatrixRoom         *self,
	const gchar        *topic,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	state_request(self, matrix_room_set_topic_async, "m.room.topic", "", single_string("topic", topic),
	              cancellable, callback, user_data);
}

/**
 * matrix_room_set_topic_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_topic_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_topic_async, error);
}

/**
 * matrix_room_set_avatar_async:
 * @self: a #MatrixRoom
 * @avatar_url: (nullable): an `mxc://` URI, or %NULL to clear
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets `m.room.avatar`.
 */
void
matrix_room_set_avatar_async(
	MatrixRoom         *self,
	const gchar        *avatar_url,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GError *error;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	error = NULL;
	if (avatar_url != NULL && !matrix_mxc_uri_parse(avatar_url, NULL, NULL, &error))
	{
		room_fail(self, matrix_room_set_avatar_async, error, callback, user_data);
		return;
	}
	state_request(self, matrix_room_set_avatar_async, "m.room.avatar", "", single_string("url", avatar_url),
	              cancellable, callback, user_data);
}

/**
 * matrix_room_set_avatar_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_avatar_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_avatar_async, error);
}

/**
 * matrix_room_set_power_levels_async:
 * @self: a #MatrixRoom
 * @content: the complete new `m.room.power_levels` content (not consumed)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Replaces the power levels.
 */
void
matrix_room_set_power_levels_async(
	MatrixRoom         *self,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(content != NULL);
	state_request(self, matrix_room_set_power_levels_async, "m.room.power_levels", "",
	              matrix_json_object_copy(content), cancellable, callback, user_data);
}

/**
 * matrix_room_set_power_levels_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_power_levels_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_power_levels_async, error);
}

/**
 * matrix_room_set_user_power_level_async:
 * @self: a #MatrixRoom
 * @user_id: the user
 * @level: the new level
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Copies the current power levels, sets `users[user_id]` and sends them.
 */
void
matrix_room_set_user_power_level_async(
	MatrixRoom         *self,
	const gchar        *user_id,
	gint64              level,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *content;
	JsonObject *users;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(user_id != NULL);
	if (!matrix_id_is_valid_user_id(user_id))
	{
		room_fail(self, matrix_room_set_user_power_level_async,
		          g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid user id"),
		          callback, user_data);
		return;
	}
	content = self->power_levels != NULL ? matrix_json_object_copy(self->power_levels) : json_object_new();
	users = matrix_json_get_object(content, "users");
	if (users == NULL)
	{
		users = json_object_new();
		json_object_set_object_member(content, "users", users);
	}
	json_object_set_int_member(users, user_id, level);
	state_request(self, matrix_room_set_user_power_level_async, "m.room.power_levels", "", content,
	              cancellable, callback, user_data);
}

/**
 * matrix_room_set_user_power_level_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_user_power_level_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_user_power_level_async, error);
}

/**
 * matrix_room_enable_encryption_async:
 * @self: a #MatrixRoom
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Enables `m.megolm.v1.aes-sha2` encryption.  A no-op success for an
 * already encrypted room.  There is no way to disable encryption.
 */
void
matrix_room_enable_encryption_async(
	MatrixRoom         *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	if (self->encrypted)
	{
		g_autoptr(GTask) task = NULL;

		task = g_task_new(self, cancellable, callback, user_data);
		g_task_set_source_tag(task, matrix_room_enable_encryption_async);
		g_task_return_pointer(task, json_node_new(JSON_NODE_NULL), (GDestroyNotify)json_node_unref);
		return;
	}
	state_request(self, matrix_room_enable_encryption_async, "m.room.encryption", "",
	              single_string("algorithm", MATRIX_ROOM_DEFAULT_ENCRYPTION_ALGORITHM),
	              cancellable, callback, user_data);
}

/**
 * matrix_room_enable_encryption_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_enable_encryption_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_enable_encryption_async, error);
}

/**
 * matrix_room_set_join_rule_async:
 * @self: a #MatrixRoom
 * @join_rule: the new rule (not %MATRIX_JOIN_RULE_UNKNOWN)
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets `m.room.join_rules` (without an `allow` list).
 */
void
matrix_room_set_join_rule_async(
	MatrixRoom         *self,
	MatrixJoinRule      join_rule,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	if (join_rule_to_string(join_rule) == NULL)
	{
		room_fail(self, matrix_room_set_join_rule_async,
		          g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid join rule"),
		          callback, user_data);
		return;
	}
	state_request(self, matrix_room_set_join_rule_async, "m.room.join_rules", "",
	              single_string("join_rule", join_rule_to_string(join_rule)), cancellable, callback, user_data);
}

/**
 * matrix_room_set_join_rule_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_join_rule_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_join_rule_async, error);
}

/**
 * matrix_room_set_history_visibility_async:
 * @self: a #MatrixRoom
 * @visibility: the new visibility
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets `m.room.history_visibility`.
 */
void
matrix_room_set_history_visibility_async(
	MatrixRoom             *self,
	MatrixHistoryVisibility visibility,
	GCancellable           *cancellable,
	GAsyncReadyCallback     callback,
	gpointer                user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	state_request(self, matrix_room_set_history_visibility_async, "m.room.history_visibility", "",
	              single_string("history_visibility", history_visibility_to_string(visibility)),
	              cancellable, callback, user_data);
}

/**
 * matrix_room_set_history_visibility_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_history_visibility_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_history_visibility_async, error);
}

/* ── Addresses ───────────────────────────────────────────────────────── */

/* An alias from the caller, refused before any request when it is none. */
static gboolean
check_alias(
	MatrixRoom         *self,
	gpointer            tag,
	const gchar        *alias,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	if (matrix_id_is_valid_room_alias(alias))
		return TRUE;
	room_fail(self, tag, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room alias"),
	          callback, user_data);
	return FALSE;
}

/**
 * matrix_room_set_canonical_alias_async:
 * @self: a #MatrixRoom
 * @alias: (nullable): the main address, or %NULL for none
 * @alt_aliases: (nullable) (array zero-terminated=1): the other published
 *   addresses, or %NULL for none
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Publishes the room's addresses (`m.room.canonical_alias`): both are
 * replaced, and what else the event holds is kept.  The server refuses an
 * alias that does not lead to this room.
 *
 * Since: 0.27.1
 */
void
matrix_room_set_canonical_alias_async(
	MatrixRoom          *self,
	const gchar         *alias,
	const gchar * const *alt_aliases,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	MatrixEvent *event;
	JsonObject *content;
	JsonArray *alts;
	guint i;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	if (alias != NULL && !check_alias(self, matrix_room_set_canonical_alias_async, alias, callback, user_data))
		return;
	for (i = 0; alt_aliases != NULL && alt_aliases[i] != NULL; i++)
		if (!check_alias(self, matrix_room_set_canonical_alias_async, alt_aliases[i], callback, user_data))
			return;
	if (i > ALIASES_MAX)
	{
		room_fail(self, matrix_room_set_canonical_alias_async,
		          g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Too many addresses"), callback,
		          user_data);
		return;
	}
	event = matrix_room_get_state_event(self, "m.room.canonical_alias", "");
	content = event != NULL && matrix_event_get_content(event) != NULL
	          ? matrix_json_object_copy(matrix_event_get_content(event)) : json_object_new();
	if (json_object_has_member(content, "alias"))
		json_object_remove_member(content, "alias");
	if (json_object_has_member(content, "alt_aliases"))
		json_object_remove_member(content, "alt_aliases");
	if (alias != NULL)
		json_object_set_string_member(content, "alias", alias);
	if (i > 0)
	{
		alts = json_array_new();
		for (i = 0; alt_aliases[i] != NULL; i++)
			json_array_add_string_element(alts, alt_aliases[i]);
		json_object_set_array_member(content, "alt_aliases", alts);
	}
	state_request(self, matrix_room_set_canonical_alias_async, "m.room.canonical_alias", "", content, cancellable,
	              callback, user_data);
}

/**
 * matrix_room_set_canonical_alias_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 *
 * Since: 0.27.1
 */
gboolean
matrix_room_set_canonical_alias_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_canonical_alias_async, error);
}

/* /directory/room/{alias} */
static gchar *
alias_path(
	const gchar *alias
){
	g_autofree gchar *escaped = matrix_http_escape_path_segment(alias);

	return g_strconcat("/_matrix/client/v3/directory/room/", escaped, NULL);
}

/**
 * matrix_room_add_alias_async:
 * @self: a #MatrixRoom
 * @alias: an alias on the user's own homeserver
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Makes @alias lead to the room (`PUT /directory/room/{roomAlias}`).  The
 * server refuses one that is taken, or of another server.
 *
 * Since: 0.27.1
 */
void
matrix_room_add_alias_async(
	MatrixRoom         *self,
	const gchar        *alias,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	if (!check_alias(self, matrix_room_add_alias_async, alias, callback, user_data))
		return;
	path = alias_path(alias);
	room_request(self, matrix_room_add_alias_async, "PUT", path, single_string("room_id", self->room_id), cancellable,
	             callback, user_data);
}

/**
 * matrix_room_add_alias_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 *
 * Since: 0.27.1
 */
gboolean
matrix_room_add_alias_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_add_alias_async, error);
}

/**
 * matrix_room_remove_alias_async:
 * @self: a #MatrixRoom
 * @alias: an alias on the user's own homeserver
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Takes @alias away (`DELETE /directory/room/{roomAlias}`).
 *
 * Since: 0.27.1
 */
void
matrix_room_remove_alias_async(
	MatrixRoom         *self,
	const gchar        *alias,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	if (!check_alias(self, matrix_room_remove_alias_async, alias, callback, user_data))
		return;
	path = alias_path(alias);
	room_request(self, matrix_room_remove_alias_async, "DELETE", path, NULL, cancellable, callback, user_data);
}

/**
 * matrix_room_remove_alias_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 *
 * Since: 0.27.1
 */
gboolean
matrix_room_remove_alias_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_remove_alias_async, error);
}

/**
 * matrix_room_load_aliases_async:
 * @self: a #MatrixRoom
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Asks for the aliases the user's homeserver has for the room
 * (`GET /rooms/{roomId}/aliases`), published or not.
 *
 * Since: 0.27.1
 */
void
matrix_room_load_aliases_async(
	MatrixRoom         *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	path = room_path(self, "aliases", NULL, NULL);
	room_request(self, matrix_room_load_aliases_async, "GET", path, NULL, cancellable, callback, user_data);
}

/**
 * matrix_room_load_aliases_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable) (array zero-terminated=1): the
 *   aliases, those that are none left out, or %NULL on error
 *
 * Since: 0.27.1
 */
gchar **
matrix_room_load_aliases_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	gchar **aliases;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	root = g_task_propagate_pointer(G_TASK(result), error);
	if (root == NULL)
		return NULL;
	aliases = matrix_json_array_to_id_strv(matrix_json_get_array(json_node_get_object(root), "aliases"),
	                                       matrix_id_is_valid_room_alias, ALIASES_MAX);
	return aliases != NULL ? aliases : g_new0(gchar *, 1);
}

/* /directory/list/room/{roomId} */
static gchar *
directory_path(
	MatrixRoom *self
){
	g_autofree gchar *escaped = matrix_http_escape_path_segment(self->room_id);

	return g_strconcat("/_matrix/client/v3/directory/list/room/", escaped, NULL);
}

/**
 * matrix_room_load_directory_listed_async:
 * @self: a #MatrixRoom
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Asks whether the user's homeserver lists the room in its public
 * directory (`GET /directory/list/room/{roomId}`).
 *
 * Since: 0.27.1
 */
void
matrix_room_load_directory_listed_async(
	MatrixRoom         *self,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	path = directory_path(self);
	room_request(self, matrix_room_load_directory_listed_async, "GET", path, NULL, cancellable, callback, user_data);
}

/**
 * matrix_room_load_directory_listed_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @listed: (out) (optional): whether the directory lists the room
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 *
 * Since: 0.27.1
 */
gboolean
matrix_room_load_directory_listed_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	gboolean     *listed,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	const gchar *visibility;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	if (listed != NULL)
		*listed = FALSE;
	root = g_task_propagate_pointer(G_TASK(result), error);
	if (root == NULL)
		return FALSE;
	visibility = matrix_json_object_get_string(json_node_get_object(root), "visibility");
	if (g_strcmp0(visibility, "public") != 0 && g_strcmp0(visibility, "private") != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Response has no valid visibility");
		return FALSE;
	}
	if (listed != NULL)
		*listed = strcmp(visibility, "public") == 0;
	return TRUE;
}

/**
 * matrix_room_set_directory_listed_async:
 * @self: a #MatrixRoom
 * @listed: whether the directory lists the room
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Lists the room in the homeserver's public directory, or no longer
 * (`PUT /directory/list/room/{roomId}`).  It changes nobody's right to
 * join (matrix_room_set_join_rule_async()).
 *
 * Since: 0.27.1
 */
void
matrix_room_set_directory_listed_async(
	MatrixRoom         *self,
	gboolean            listed,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	path = directory_path(self);
	room_request(self, matrix_room_set_directory_listed_async, "PUT", path,
	             single_string("visibility", listed ? "public" : "private"), cancellable, callback, user_data);
}

/**
 * matrix_room_set_directory_listed_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 *
 * Since: 0.27.1
 */
gboolean
matrix_room_set_directory_listed_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_directory_listed_async, error);
}

/**
 * matrix_room_set_guest_access_async:
 * @self: a #MatrixRoom
 * @guest_access: the new setting
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets `m.room.guest_access`.
 */
void
matrix_room_set_guest_access_async(
	MatrixRoom         *self,
	MatrixGuestAccess   guest_access,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_return_if_fail(MATRIX_IS_ROOM(self));
	state_request(self, matrix_room_set_guest_access_async, "m.room.guest_access", "",
	              single_string("guest_access", guest_access == MATRIX_GUEST_ACCESS_CAN_JOIN ? "can_join" : "forbidden"),
	              cancellable, callback, user_data);
}

/**
 * matrix_room_set_guest_access_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_guest_access_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_guest_access_async, error);
}

/**
 * matrix_room_set_pinned_events_async:
 * @self: a #MatrixRoom
 * @event_ids: (array zero-terminated=1): the pinned events, in order
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Sets `m.room.pinned_events`.
 */
void
matrix_room_set_pinned_events_async(
	MatrixRoom         *self,
	const gchar * const *event_ids,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	JsonObject *content;
	JsonArray *pinned;
	guint i;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(event_ids != NULL);
	pinned = json_array_new();
	for (i = 0; event_ids[i] != NULL; i++)
	{
		if (!matrix_id_is_valid_event_id(event_ids[i]) || i >= MATRIX_ROOM_MAX_PINNED)
		{
			json_array_unref(pinned);
			room_fail(self, matrix_room_set_pinned_events_async,
			          g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid pinned event list"),
			          callback, user_data);
			return;
		}
		json_array_add_string_element(pinned, event_ids[i]);
	}
	content = json_object_new();
	json_object_set_array_member(content, "pinned", pinned);
	state_request(self, matrix_room_set_pinned_events_async, "m.room.pinned_events", "", content,
	              cancellable, callback, user_data);
}

/**
 * matrix_room_set_pinned_events_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_pinned_events_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_pinned_events_async, error);
}

/**
 * matrix_room_upgrade_async:
 * @self: a #MatrixRoom
 * @new_version: the room version to upgrade to
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Upgrades the room with `POST /rooms/{roomId}/upgrade`.
 */
void
matrix_room_upgrade_async(
	MatrixRoom         *self,
	const gchar        *new_version,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(new_version != NULL);
	if (*new_version == '\0' || strlen(new_version) > 32)
	{
		room_fail(self, matrix_room_upgrade_async,
		          g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid room version"),
		          callback, user_data);
		return;
	}
	path = room_path(self, "upgrade", NULL, NULL);
	room_request(self, matrix_room_upgrade_async, "POST", path, single_string("new_version", new_version),
	             cancellable, callback, user_data);
}

/**
 * matrix_room_upgrade_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the replacement room id
 */
gchar *
matrix_room_upgrade_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	g_autoptr(JsonNode) root = NULL;
	const gchar *room_id;

	g_return_val_if_fail(MATRIX_IS_ROOM(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	root = g_task_propagate_pointer(G_TASK(result), error);
	if (root == NULL)
		return NULL;
	room_id = matrix_json_object_get_string(json_node_get_object(root), "replacement_room");
	if (!matrix_id_is_valid_room_id(room_id))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Response has no valid replacement_room");
		return NULL;
	}
	return g_strdup(room_id);
}

/**
 * matrix_room_report_event_async:
 * @self: a #MatrixRoom
 * @event_id: the event to report
 * @reason: (nullable): why
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Reports an event to the homeserver administrators.
 */
void
matrix_room_report_event_async(
	MatrixRoom         *self,
	const gchar        *event_id,
	const gchar        *reason,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	GError *error;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	error = NULL;
	if (!check_event_id(event_id, &error))
	{
		room_fail(self, matrix_room_report_event_async, error, callback, user_data);
		return;
	}
	path = room_path(self, "report", event_id, NULL);
	room_request(self, matrix_room_report_event_async, "POST", path, single_string("reason", reason),
	             cancellable, callback, user_data);
}

/**
 * matrix_room_report_event_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_report_event_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_report_event_async, error);
}

/* /user/{userId}/rooms/{roomId}/tags/{tag} */
static gchar *
tag_path(
	MatrixRoom  *self,
	const gchar *tag
){
	g_autofree gchar *user = NULL;
	g_autofree gchar *room = NULL;
	g_autofree gchar *t = NULL;

	user = matrix_http_escape_path_segment(matrix_room_get_own_user_id_internal(self));
	room = matrix_http_escape_path_segment(self->room_id);
	t = matrix_http_escape_path_segment(tag);
	return g_strconcat("/_matrix/client/v3/user/", user, "/rooms/", room, "/tags/", t, NULL);
}

/**
 * matrix_room_set_tag_async:
 * @self: a #MatrixRoom
 * @tag: the tag, e.g. `m.favourite`
 * @order: the order (0..1), or a negative value for none
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Adds a tag to the room.  Once the server accepts it, the room's
 * #MatrixRoom:tags include it at once (the next sync still brings the
 * server's tags).
 */
void
matrix_room_set_tag_async(
	MatrixRoom         *self,
	const gchar        *tag,
	gdouble             order,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	OwnTag *own;
	JsonObject *body;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(tag != NULL);
	if (*tag == '\0' || strlen(tag) > 255 || matrix_room_get_own_user_id_internal(self) == NULL)
	{
		room_fail(self, matrix_room_set_tag_async,
		          g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid tag or not logged in"),
		          callback, user_data);
		return;
	}
	path = tag_path(self, tag);
	body = json_object_new();
	if (order >= 0)
		json_object_set_double_member(body, "order", order);
	own = g_new0(OwnTag, 1);
	own->tag = g_strdup(tag);
	own->add = TRUE;
	room_request_full(self, matrix_room_set_tag_async, "PUT", path, body, cancellable, on_tag_done, own,
	                  own_tag_free, callback, user_data);
}

/**
 * matrix_room_set_tag_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_set_tag_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_set_tag_async, error);
}

/**
 * matrix_room_remove_tag_async:
 * @self: a #MatrixRoom
 * @tag: the tag to remove
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when done
 * @user_data: data for @callback
 *
 * Removes a tag from the room.
 */
void
matrix_room_remove_tag_async(
	MatrixRoom         *self,
	const gchar        *tag,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autofree gchar *path = NULL;
	OwnTag *own;

	g_return_if_fail(MATRIX_IS_ROOM(self));
	g_return_if_fail(tag != NULL);
	if (*tag == '\0' || strlen(tag) > 255 || matrix_room_get_own_user_id_internal(self) == NULL)
	{
		room_fail(self, matrix_room_remove_tag_async,
		          g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Invalid tag or not logged in"),
		          callback, user_data);
		return;
	}
	path = tag_path(self, tag);
	own = g_new0(OwnTag, 1);
	own->tag = g_strdup(tag);
	own->add = FALSE;
	room_request_full(self, matrix_room_remove_tag_async, "DELETE", path, NULL, cancellable, on_tag_done, own,
	                  own_tag_free, callback, user_data);
}

/**
 * matrix_room_remove_tag_finish:
 * @self: a #MatrixRoom
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_room_remove_tag_finish(
	MatrixRoom   *self,
	GAsyncResult *result,
	GError      **error
){
	return finish_boolean(self, result, matrix_room_remove_tag_async, error);
}
