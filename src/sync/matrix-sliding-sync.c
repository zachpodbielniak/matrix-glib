/* matrix-sliding-sync.c - simplified sliding sync (MSC4186)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The loop:
 *
 *   start -> POST .../org.matrix.simplified_msc3575/sync?pos=&timeout=
 *   (lists, room subscriptions, extensions) -> E2EE extensions to the
 *   provider signals -> rooms converted to the sync v2 shape and fed to
 *   the client -> lists updated -> commit pos (+ to-device since) -> ...
 *
 * Same machinery as v2
 *   A sliding sync room entry carries the room's required state, its
 *   newest timeline events, counts and (for invites) stripped state.
 *   Each is rewritten into a v2 rooms.join/invite/knock/leave entry
 *   (state.events, timeline.events/limited/prev_batch, summary,
 *   unread_notifications, ephemeral and account_data from the receipts,
 *   typing and account_data extensions) and the whole batch goes through
 *   matrix_client_process_sync_async_internal() (in chunks that yield to
 *   the main loop), exactly like /sync.  The
 *   to_device and e2ee extensions go to matrix_sync_emit_e2ee_internal()
 *   first, before any room, so room keys are in place before timelines
 *   are decrypted.  End-to-end encryption therefore works unchanged.
 *
 * Membership
 *   Sliding sync has no join/invite/leave sections.  A room with
 *   invite_state is an invite (a knock when our own stripped member
 *   event says so); otherwise our own m.room.member event (newest in the
 *   timeline, else in required_state, which always asks for $ME) says
 *   leave/ban (-> leave), knock or invite; anything else is a join.
 *
 * Positions
 *   pos and the to-device since token are written with the last chunk of
 *   the batch's rooms, in that chunk's store batch, so they become durable
 *   exactly when everything they cover is.  A failed batch is
 *   retried from the previous pos after a back-off; to-device handling
 *   tolerates seeing an event twice.  M_UNKNOWN_POS (the server expired
 *   our connection) drops pos and starts over (the to-device token is
 *   kept: to-device messages are a separate stream that must not be
 *   replayed or skipped).
 */

#include "matrix-glib.h"
#include "sync/matrix-sync-private.h"
#include "store/matrix-store-writer-private.h"
#include "http/matrix-http-private.h"
#include "rooms/matrix-room-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define MAX_RANGES          (16)
#define MAX_REQUIRED_STATE  (64)
#define MAX_SUBSCRIPTIONS   (1000)
#define MAX_ROOMS           (10000)
#define MAX_LIST_ROOMS      (10000)
#define MAX_FILTER_ITEMS    (100)
#define THREAD_SUBS_KEY     "io.element.msc4308.thread_subscriptions"
#define DEFAULT_RANGE_END   (499)
#define DEFAULT_TIMELINE    (20)

/* ── Enums ───────────────────────────────────────────────────────────── */

/**
 * matrix_tristate_get_type:
 *
 * Registers #MatrixTristate.
 *
 * Returns: the #GType of #MatrixTristate
 */
GType
matrix_tristate_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_TRISTATE_UNSET, "MATRIX_TRISTATE_UNSET", "unset" },
		{ MATRIX_TRISTATE_TRUE, "MATRIX_TRISTATE_TRUE", "true" },
		{ MATRIX_TRISTATE_FALSE, "MATRIX_TRISTATE_FALSE", "false" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixTristate"), values));
	return (GType)type_id;
}

/**
 * matrix_sliding_sync_extensions_get_type:
 *
 * Registers #MatrixSlidingSyncExtensions.
 *
 * Returns: the #GType of #MatrixSlidingSyncExtensions
 */
GType
matrix_sliding_sync_extensions_get_type(void)
{
	static gsize type_id = 0;
	static const GFlagsValue values[] = {
		{ MATRIX_SLIDING_SYNC_EXTENSION_NONE, "MATRIX_SLIDING_SYNC_EXTENSION_NONE", "none" },
		{ MATRIX_SLIDING_SYNC_EXTENSION_TO_DEVICE, "MATRIX_SLIDING_SYNC_EXTENSION_TO_DEVICE", "to-device" },
		{ MATRIX_SLIDING_SYNC_EXTENSION_E2EE, "MATRIX_SLIDING_SYNC_EXTENSION_E2EE", "e2ee" },
		{ MATRIX_SLIDING_SYNC_EXTENSION_ACCOUNT_DATA, "MATRIX_SLIDING_SYNC_EXTENSION_ACCOUNT_DATA", "account-data" },
		{ MATRIX_SLIDING_SYNC_EXTENSION_RECEIPTS, "MATRIX_SLIDING_SYNC_EXTENSION_RECEIPTS", "receipts" },
		{ MATRIX_SLIDING_SYNC_EXTENSION_TYPING, "MATRIX_SLIDING_SYNC_EXTENSION_TYPING", "typing" },
		{ MATRIX_SLIDING_SYNC_EXTENSION_THREAD_SUBSCRIPTIONS, "MATRIX_SLIDING_SYNC_EXTENSION_THREAD_SUBSCRIPTIONS",
		  "thread-subscriptions" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id,
		                  g_flags_register_static(g_intern_static_string("MatrixSlidingSyncExtensions"), values));
	return (GType)type_id;
}

/* The state every room needs for the room model: names, avatar,
 * encryption (sticky downgrade refusal depends on seeing it), power,
 * tombstones and predecessors, spaces, pins, our own membership and the
 * members of the timeline's senders. */
static const gchar * const default_required_state[][2] = {
	{ "m.room.create", "" },
	{ "m.room.name", "" },
	{ "m.room.topic", "" },
	{ "m.room.avatar", "" },
	{ "m.room.canonical_alias", "" },
	{ "m.room.join_rules", "" },
	{ "m.room.history_visibility", "" },
	{ "m.room.guest_access", "" },
	{ "m.room.power_levels", "" },
	{ "m.room.encryption", "" },
	{ "m.room.tombstone", "" },
	{ "m.room.pinned_events", "" },
	{ "m.room.server_acl", "" },
	{ "m.space.child", "*" },
	{ "m.space.parent", "*" },
	{ "m.room.member", "$ME" },
	{ "m.room.member", "$LAZY" },
	{ "im.ponies.room_emotes", "*" },
	{ "org.matrix.msc3672.beacon_info", "*" },
	{ "m.beacon_info", "*" }
};

/* ── MatrixSlidingSyncList ───────────────────────────────────────────── */

struct _MatrixSlidingSyncList
{
	GObject         parent_instance;

	gchar          *name;
	GArray         *ranges;          /* guint pairs */
	guint           timeline_limit;
	GPtrArray      *required_state;  /* gchar* pairs, flattened */
	MatrixTristate  is_dm;
	MatrixTristate  is_invite;
	MatrixTristate  is_encrypted;
	gchar         **spaces;
	gchar         **room_types;
	gchar         **not_room_types;
	gboolean        not_tombstoned;
	guint           count;
	gboolean        count_known;     /* a response carried the count */
	GPtrArray      *room_ids;        /* gchar*, server order */
	GListStore     *rooms;           /* MatrixRoom */
	guint           grow_first;      /* growing: rooms in the first request (0: static) */
	guint           grow_batch;      /* growing: rooms added per request */
	guint           grow_end;        /* growing: the window's current last index */
	gboolean        grown;           /* growing: the window covers everything wanted */
};

enum
{
	LIST_PROP_0,
	LIST_PROP_NAME,
	LIST_PROP_COUNT,
	LIST_N_PROPS
};

static GParamSpec *list_properties[LIST_N_PROPS];

G_DEFINE_FINAL_TYPE(MatrixSlidingSyncList, matrix_sliding_sync_list, G_TYPE_OBJECT)

static void list_reset_growth(MatrixSlidingSyncList *self);

static void
matrix_sliding_sync_list_finalize(
	GObject *object
){
	MatrixSlidingSyncList *self;

	self = MATRIX_SLIDING_SYNC_LIST(object);
	g_free(self->name);
	g_array_unref(self->ranges);
	g_ptr_array_unref(self->required_state);
	g_strfreev(self->spaces);
	g_strfreev(self->room_types);
	g_strfreev(self->not_room_types);
	g_ptr_array_unref(self->room_ids);
	g_object_unref(self->rooms);
	G_OBJECT_CLASS(matrix_sliding_sync_list_parent_class)->finalize(object);
}

static void
matrix_sliding_sync_list_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixSlidingSyncList *self;

	self = MATRIX_SLIDING_SYNC_LIST(object);
	switch (prop_id)
	{
	case LIST_PROP_NAME:
		g_value_set_string(value, self->name);
		break;
	case LIST_PROP_COUNT:
		g_value_set_uint(value, self->count);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_sliding_sync_list_class_init(
	MatrixSlidingSyncListClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_sliding_sync_list_finalize;
	object_class->get_property = matrix_sliding_sync_list_get_property;

	/**
	 * MatrixSlidingSyncList:name:
	 *
	 * The list's key in requests and responses.
	 */
	list_properties[LIST_PROP_NAME] = g_param_spec_string("name", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS);
	/**
	 * MatrixSlidingSyncList:count:
	 *
	 * How many rooms match the list on the server (not only the window).
	 */
	list_properties[LIST_PROP_COUNT] = g_param_spec_uint("count", NULL, NULL, 0, G_MAXUINT, 0,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, LIST_N_PROPS, list_properties);
}

static void
matrix_sliding_sync_list_init(
	MatrixSlidingSyncList *self
){
	guint i;

	self->ranges = g_array_new(FALSE, FALSE, sizeof(guint));
	self->required_state = g_ptr_array_new_with_free_func(g_free);
	self->room_ids = g_ptr_array_new_with_free_func(g_free);
	self->rooms = g_list_store_new(MATRIX_TYPE_ROOM);
	self->timeline_limit = DEFAULT_TIMELINE;
	self->grown = TRUE;
	for (i = 0; i < G_N_ELEMENTS(default_required_state); i++)
	{
		g_ptr_array_add(self->required_state, g_strdup(default_required_state[i][0]));
		g_ptr_array_add(self->required_state, g_strdup(default_required_state[i][1]));
	}
}

/**
 * matrix_sliding_sync_list_new:
 * @name: the list's key (1-64 bytes)
 *
 * Creates a list without ranges (add one with
 * matrix_sliding_sync_list_add_range()), a timeline limit of 20 and the
 * default required state (room metadata, encryption, power levels,
 * tombstone, spaces, pins, emote packs, live location, our own member
 * event and lazily loaded members).
 *
 * Returns: (transfer full): a new #MatrixSlidingSyncList
 */
MatrixSlidingSyncList *
matrix_sliding_sync_list_new(
	const gchar *name
){
	MatrixSlidingSyncList *self;

	g_return_val_if_fail(name != NULL && *name != '\0' && strlen(name) <= 64, NULL);
	self = g_object_new(MATRIX_TYPE_SLIDING_SYNC_LIST, NULL);
	self->name = g_strdup(name);
	return self;
}

/**
 * matrix_sliding_sync_list_get_name:
 * @self: a #MatrixSlidingSyncList
 *
 * Returns: the list's name
 */
const gchar *
matrix_sliding_sync_list_get_name(
	MatrixSlidingSyncList *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self), NULL);
	return self->name;
}

/**
 * matrix_sliding_sync_list_add_range:
 * @self: a #MatrixSlidingSyncList
 * @start: first index (inclusive)
 * @end: last index (inclusive, >= @start)
 *
 * Adds a window of the sorted room list to sync.  At most 16 ranges.
 */
void
matrix_sliding_sync_list_add_range(
	MatrixSlidingSyncList *self,
	guint                  start,
	guint                  end
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	g_return_if_fail(start <= end);
	if (self->ranges->len / 2 >= MAX_RANGES)
		return;
	g_array_append_val(self->ranges, start);
	g_array_append_val(self->ranges, end);
}

/**
 * matrix_sliding_sync_list_clear_ranges:
 * @self: a #MatrixSlidingSyncList
 *
 * Removes every range.
 */
void
matrix_sliding_sync_list_clear_ranges(
	MatrixSlidingSyncList *self
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	g_array_set_size(self->ranges, 0);
}

/**
 * matrix_sliding_sync_list_set_timeline_limit:
 * @self: a #MatrixSlidingSyncList
 * @limit: timeline events per room (1..1000)
 *
 * Sets how many of the newest timeline events each room of the list
 * carries.
 */
void
matrix_sliding_sync_list_set_timeline_limit(
	MatrixSlidingSyncList *self,
	guint                  limit
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	self->timeline_limit = CLAMP(limit, 1u, 1000u);
}

/**
 * matrix_sliding_sync_list_get_timeline_limit:
 * @self: a #MatrixSlidingSyncList
 *
 * Returns: the timeline limit
 */
guint
matrix_sliding_sync_list_get_timeline_limit(
	MatrixSlidingSyncList *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self), 0);
	return self->timeline_limit;
}

/**
 * matrix_sliding_sync_list_add_required_state:
 * @self: a #MatrixSlidingSyncList
 * @event_type: a state event type, or `*`
 * @state_key: a state key, `*`, `$ME` or `$LAZY` (for `m.room.member`)
 *
 * Adds a `[type, state_key]` pair to the list's required state.
 */
void
matrix_sliding_sync_list_add_required_state(
	MatrixSlidingSyncList *self,
	const gchar           *event_type,
	const gchar           *state_key
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	g_return_if_fail(event_type != NULL && state_key != NULL);
	if (self->required_state->len / 2 >= MAX_REQUIRED_STATE)
		return;
	g_ptr_array_add(self->required_state, g_strdup(event_type));
	g_ptr_array_add(self->required_state, g_strdup(state_key));
}

/**
 * matrix_sliding_sync_list_clear_required_state:
 * @self: a #MatrixSlidingSyncList
 *
 * Removes every required-state pair, the defaults included.  Without
 * `m.room.encryption` and `m.room.member`/`$ME` the room model is
 * incomplete; add what the application needs.
 */
void
matrix_sliding_sync_list_clear_required_state(
	MatrixSlidingSyncList *self
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	g_ptr_array_set_size(self->required_state, 0);
}

/**
 * matrix_sliding_sync_list_set_filter_is_dm:
 * @self: a #MatrixSlidingSyncList
 * @value: only DMs, only non-DMs, or both
 *
 * Sets `filters.is_dm`.
 */
void
matrix_sliding_sync_list_set_filter_is_dm(
	MatrixSlidingSyncList *self,
	MatrixTristate         value
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	self->is_dm = value;
}

/**
 * matrix_sliding_sync_list_set_filter_is_invite:
 * @self: a #MatrixSlidingSyncList
 * @value: only invites, no invites, or both
 *
 * Sets `filters.is_invite`.
 */
void
matrix_sliding_sync_list_set_filter_is_invite(
	MatrixSlidingSyncList *self,
	MatrixTristate         value
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	self->is_invite = value;
}

/**
 * matrix_sliding_sync_list_set_filter_is_encrypted:
 * @self: a #MatrixSlidingSyncList
 * @value: only encrypted rooms, only unencrypted ones, or both
 *
 * Sets `filters.is_encrypted`.
 */
void
matrix_sliding_sync_list_set_filter_is_encrypted(
	MatrixSlidingSyncList *self,
	MatrixTristate         value
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	self->is_encrypted = value;
}

/* A bounded copy of @strv, keeping only entries accepted by @check. */
static gchar **
copy_filter(
	const gchar * const *strv,
	gboolean (*check)(const gchar *)
){
	GPtrArray *out;
	guint i;

	if (strv == NULL)
		return NULL;
	out = g_ptr_array_new();
	for (i = 0; strv[i] != NULL && out->len < MAX_FILTER_ITEMS; i++)
		if (check == NULL || check(strv[i]))
			g_ptr_array_add(out, g_strdup(strv[i]));
	g_ptr_array_add(out, NULL);
	return (gchar **)g_ptr_array_free(out, FALSE);
}

/**
 * matrix_sliding_sync_list_set_filter_spaces:
 * @self: a #MatrixSlidingSyncList
 * @spaces: (nullable) (array zero-terminated=1): space room ids, or
 *   %NULL for no filter
 *
 * Sets `filters.spaces`: only direct children of these spaces.
 */
void
matrix_sliding_sync_list_set_filter_spaces(
	MatrixSlidingSyncList *self,
	const gchar * const   *spaces
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	g_strfreev(self->spaces);
	self->spaces = copy_filter(spaces, matrix_id_is_valid_room_id);
}

/**
 * matrix_sliding_sync_list_set_filter_room_types:
 * @self: a #MatrixSlidingSyncList
 * @room_types: (nullable) (array zero-terminated=1): room types (`""`
 *   stands for rooms without a type), or %NULL for no filter
 *
 * Sets `filters.room_types`.
 */
void
matrix_sliding_sync_list_set_filter_room_types(
	MatrixSlidingSyncList *self,
	const gchar * const   *room_types
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	g_strfreev(self->room_types);
	self->room_types = copy_filter(room_types, NULL);
}

/**
 * matrix_sliding_sync_list_set_filter_not_room_types:
 * @self: a #MatrixSlidingSyncList
 * @room_types: (nullable) (array zero-terminated=1): room types to
 *   exclude (`""` for untyped rooms), or %NULL
 *
 * Sets `filters.not_room_types` (e.g. `m.space` to hide spaces).
 */
void
matrix_sliding_sync_list_set_filter_not_room_types(
	MatrixSlidingSyncList *self,
	const gchar * const   *room_types
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	g_strfreev(self->not_room_types);
	self->not_room_types = copy_filter(room_types, NULL);
}

/**
 * matrix_sliding_sync_list_set_filter_not_tombstoned:
 * @self: a #MatrixSlidingSyncList
 * @not_tombstoned: hide upgraded (tombstoned) rooms
 *
 * MSC4186 has no server-side tombstone filter; this one is applied by
 * the client to matrix_sliding_sync_list_get_rooms() (the server's count
 * still includes them).
 */
void
matrix_sliding_sync_list_set_filter_not_tombstoned(
	MatrixSlidingSyncList *self,
	gboolean               not_tombstoned
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	self->not_tombstoned = not_tombstoned;
}

/**
 * matrix_sliding_sync_list_get_count:
 * @self: a #MatrixSlidingSyncList
 *
 * Returns: the #MatrixSlidingSyncList:count
 */
guint
matrix_sliding_sync_list_get_count(
	MatrixSlidingSyncList *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self), 0);
	return self->count;
}

/**
 * matrix_sliding_sync_list_get_rooms:
 * @self: a #MatrixSlidingSyncList
 *
 * The rooms of the list's window in the server's order (by recency),
 * as far as the client knows them.
 *
 * Returns: (transfer none): a #GListModel of #MatrixRoom
 */
GListModel *
matrix_sliding_sync_list_get_rooms(
	MatrixSlidingSyncList *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self), NULL);
	return G_LIST_MODEL(self->rooms);
}

/**
 * matrix_sliding_sync_list_set_growing:
 * @self: a #MatrixSlidingSyncList
 * @first: rooms in the first request of a load (at least 1), or 0 with
 *   @batch 0 to turn growing off
 * @batch: rooms added to the window by every following request (at
 *   least 1), or 0
 *
 * Makes the list load in steps, as Element X does: the first request of
 * a session asks for the first @first rooms only (a small, fast answer:
 * the room list paints at once), and every answer widens the window by
 * @batch rooms, without long-polling, until it covers min(count, the
 * ranges) rooms.  From then on the list's own ranges are requested and
 * the loop long-polls as usual.  The window starts at the first range's
 * start and ends at the last index any range asks for.  A sync that
 * resumes from a stored position starts fully loaded.  Static (the
 * default): every request carries the ranges as added.
 */
void
matrix_sliding_sync_list_set_growing(
	MatrixSlidingSyncList *self,
	guint                  first,
	guint                  batch
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self));
	g_return_if_fail((first == 0) == (batch == 0));
	self->grow_first = first;
	self->grow_batch = batch;
	list_reset_growth(self);
}

/**
 * matrix_sliding_sync_list_get_growing:
 * @self: a #MatrixSlidingSyncList
 *
 * Returns: whether the list loads in steps
 *   (matrix_sliding_sync_list_set_growing())
 */
gboolean
matrix_sliding_sync_list_get_growing(
	MatrixSlidingSyncList *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self), FALSE);
	return self->grow_batch > 0;
}

/**
 * matrix_sliding_sync_list_get_fully_loaded:
 * @self: a #MatrixSlidingSyncList
 *
 * Returns: whether the list's window covers every room it wants (always
 *   %TRUE for a static list)
 */
gboolean
matrix_sliding_sync_list_get_fully_loaded(
	MatrixSlidingSyncList *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self), TRUE);
	return self->grow_batch == 0 || self->grown;
}

/* A JSON array of strings; "" becomes null (room types). */
static JsonArray *
strv_to_array(
	gchar  **strv,
	gboolean empty_is_null
){
	JsonArray *array;
	guint i;

	array = json_array_new();
	for (i = 0; strv[i] != NULL; i++)
	{
		if (empty_is_null && *strv[i] == '\0')
			json_array_add_null_element(array);
		else
			json_array_add_string_element(array, strv[i]);
	}
	return array;
}

static JsonArray *
required_state_to_array(
	GPtrArray *pairs
){
	JsonArray *array;
	guint i;

	array = json_array_new();
	for (i = 0; i + 1 < pairs->len; i += 2)
	{
		JsonArray *pair;

		pair = json_array_new();
		json_array_add_string_element(pair, g_ptr_array_index(pairs, i));
		json_array_add_string_element(pair, g_ptr_array_index(pairs, i + 1));
		json_array_add_array_element(array, pair);
	}
	return array;
}

/* The last index any range of @self asks for (0 without ranges). */
static guint
list_max_end(
	MatrixSlidingSyncList *self
){
	guint end;
	guint i;

	end = 0;
	for (i = 0; i + 1 < self->ranges->len; i += 2)
		end = MAX(end, g_array_index(self->ranges, guint, i + 1));
	return end;
}

/* A load starts over: the window is the first batch again. */
static void
list_reset_growth(
	MatrixSlidingSyncList *self
){
	self->count_known = FALSE;
	self->grown = self->grow_batch == 0;
	if (self->grow_batch > 0)
		self->grow_end = (self->ranges->len >= 2 ? g_array_index(self->ranges, guint, 0) : 0) + self->grow_first - 1;
}

/*
 * list_grow:
 * After a response to the current window: if the window already covered
 * every room wanted (the count, capped by the ranges), the list is fully
 * loaded; otherwise it widens by one batch for the next request.
 */
static void
list_grow(
	MatrixSlidingSyncList *self
){
	guint start;
	guint wanted_end;

	if (self->grow_batch == 0 || self->grown || self->ranges->len < 2)
	{
		self->grown = TRUE;
		return;
	}
	start = g_array_index(self->ranges, guint, 0);
	wanted_end = list_max_end(self);
	if (self->count_known)
		wanted_end = self->count == 0 ? start : MIN(wanted_end, start + self->count - 1);
	if (self->grow_end >= wanted_end)
	{
		self->grown = TRUE;
		return;
	}
	self->grow_end = MIN(self->grow_end + self->grow_batch, list_max_end(self));
}

static void
set_tristate(
	JsonObject    *object,
	const gchar   *member,
	MatrixTristate value
){
	if (value != MATRIX_TRISTATE_UNSET)
		json_object_set_boolean_member(object, member, value == MATRIX_TRISTATE_TRUE);
}

/**
 * matrix_sliding_sync_list_to_json:
 * @self: a #MatrixSlidingSyncList
 *
 * Returns: (transfer full): the list's request object (`ranges`,
 *   `timeline_limit`, `required_state`, `filters`)
 */
JsonObject *
matrix_sliding_sync_list_to_json(
	MatrixSlidingSyncList *self
){
	JsonObject *object;
	JsonObject *filters;
	JsonArray *ranges;
	gboolean windowed;
	guint i;

	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(self), NULL);
	object = json_object_new();
	ranges = json_array_new();
	windowed = self->grow_batch > 0 && !self->grown && self->ranges->len >= 2;
	if (windowed)
	{
		JsonArray *range;
		guint start;

		/* Growing: one window from the first range's start, widened
		 * after every response until it covers the ranges' end. */
		start = g_array_index(self->ranges, guint, 0);
		range = json_array_new();
		json_array_add_int_element(range, start);
		json_array_add_int_element(range, MAX(start, MIN(self->grow_end, list_max_end(self))));
		json_array_add_array_element(ranges, range);
	}
	for (i = 0; !windowed && i + 1 < self->ranges->len; i += 2)
	{
		JsonArray *range;

		range = json_array_new();
		json_array_add_int_element(range, g_array_index(self->ranges, guint, i));
		json_array_add_int_element(range, g_array_index(self->ranges, guint, i + 1));
		json_array_add_array_element(ranges, range);
	}
	json_object_set_array_member(object, "ranges", ranges);
	json_object_set_int_member(object, "timeline_limit", self->timeline_limit);
	json_object_set_array_member(object, "required_state", required_state_to_array(self->required_state));

	filters = json_object_new();
	set_tristate(filters, "is_dm", self->is_dm);
	set_tristate(filters, "is_invite", self->is_invite);
	set_tristate(filters, "is_encrypted", self->is_encrypted);
	if (self->spaces != NULL)
		json_object_set_array_member(filters, "spaces", strv_to_array(self->spaces, FALSE));
	if (self->room_types != NULL)
		json_object_set_array_member(filters, "room_types", strv_to_array(self->room_types, TRUE));
	if (self->not_room_types != NULL)
		json_object_set_array_member(filters, "not_room_types", strv_to_array(self->not_room_types, TRUE));
	if (json_object_get_size(filters) > 0)
		json_object_set_object_member(object, "filters", filters);
	else
		json_object_unref(filters);
	return object;
}

/*
 * list_apply_response:
 * Takes the list's `count` and its `ops` (SYNC/INSERT/DELETE/INVALIDATE
 * over ranges; MSC4186 servers send at most a SYNC of each range).
 */
static void
list_apply_response(
	MatrixSlidingSyncList *self,
	JsonObject            *object
){
	JsonArray *ops;
	gint64 count;
	guint i;

	if (matrix_json_object_get_int(object, "count", &count) && count >= 0)
	{
		self->count_known = TRUE;
		if ((guint)MIN(count, (gint64)G_MAXUINT) != self->count)
		{
			self->count = (guint)MIN(count, (gint64)G_MAXUINT);
			g_object_notify_by_pspec(G_OBJECT(self), list_properties[LIST_PROP_COUNT]);
		}
	}
	ops = matrix_json_get_array(object, "ops");
	for (i = 0; ops != NULL && i < json_array_get_length(ops) && i < 100; i++)
	{
		JsonNode *element;
		JsonObject *op;
		JsonArray *range;
		JsonArray *ids;
		const gchar *name;
		gint64 start;
		gint64 end;
		guint j;

		element = json_array_get_element(ops, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		op = json_node_get_object(element);
		name = matrix_json_object_get_string(op, "op");
		range = matrix_json_get_array(op, "range");
		if (g_strcmp0(name, "SYNC") != 0 && g_strcmp0(name, "INVALIDATE") != 0)
			continue;
		if (range == NULL || json_array_get_length(range) != 2 ||
		    !JSON_NODE_HOLDS_VALUE(json_array_get_element(range, 0)) ||
		    !JSON_NODE_HOLDS_VALUE(json_array_get_element(range, 1)) ||
		    json_node_get_value_type(json_array_get_element(range, 0)) != G_TYPE_INT64 ||
		    json_node_get_value_type(json_array_get_element(range, 1)) != G_TYPE_INT64)
			continue;
		start = json_array_get_int_element(range, 0);
		end = json_array_get_int_element(range, 1);
		if (start < 0 || end < start || end >= MAX_LIST_ROOMS)
			continue;
		if (self->room_ids->len < (guint)end + 1)
			g_ptr_array_set_size(self->room_ids, (guint)end + 1);
		for (j = (guint)start; j <= (guint)end; j++)
		{
			g_free(g_ptr_array_index(self->room_ids, j));
			g_ptr_array_index(self->room_ids, j) = NULL;
		}
		if (strcmp(name, "INVALIDATE") == 0)
			continue;
		ids = matrix_json_get_array(op, "room_ids");
		for (j = 0; ids != NULL && j < json_array_get_length(ids) && (gint64)j <= end - start; j++)
		{
			const gchar *room_id;

			room_id = json_node_get_string(json_array_get_element(ids, j));
			if (JSON_NODE_HOLDS_VALUE(json_array_get_element(ids, j)) && matrix_id_is_valid_room_id(room_id))
				g_ptr_array_index(self->room_ids, (guint)start + j) = g_strdup(room_id);
		}
	}
}

/* Rebuilds the room model from the ids (rooms the client knows). */
static void
list_rebuild_rooms(
	MatrixSlidingSyncList *self,
	MatrixClient          *client
){
	g_autoptr(GPtrArray) rooms = NULL;
	guint i;

	rooms = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; i < self->room_ids->len; i++)
	{
		const gchar *room_id;
		MatrixRoom *room;

		room_id = g_ptr_array_index(self->room_ids, i);
		room = room_id != NULL ? matrix_client_get_room(client, room_id) : NULL;
		if (room == NULL || g_ptr_array_find(rooms, room, NULL))
			continue;
		if (self->not_tombstoned && matrix_room_get_tombstone_replacement(room) != NULL)
			continue;
		g_ptr_array_add(rooms, g_object_ref(room));
	}
	g_list_store_splice(self->rooms, 0, g_list_model_get_n_items(G_LIST_MODEL(self->rooms)),
	                    rooms->pdata, rooms->len);
}

/* ── MatrixSlidingSync ───────────────────────────────────────────────── */

typedef struct
{
	guint      timeline_limit;
} Subscription;

struct _MatrixSlidingSync
{
	GObject                     parent_instance;

	MatrixClient               *client;        /* weak */
	MatrixSyncState             state;
	gboolean                    running;
	GCancellable               *cancellable;
	GCancellable    *request_cancel; /* the sync request in flight, or NULL */
	GSource                    *backoff_source;
	GPtrArray                  *lists;         /* MatrixSlidingSyncList* */
	GHashTable                 *subscriptions; /* room id -> Subscription* */
	MatrixSlidingSyncExtensions extensions;
	gchar                      *pos;
	gchar                      *to_device_since;
	guint                       timeout_ms;
	guint                       initial_timeout_ms; /* requests that do not long-poll */
	guint                       backoff_ms;
	guint                       failures;
	gboolean                    catch_up;    /* started, woken or failed: the next request does not wait for news */
	GError                     *last_error;
	gint64                      request_sent_us; /* monotonic, for the stage timings */
};

enum
{
	PROP_0,
	PROP_STATE,
	PROP_TIMEOUT_MS,
	PROP_BACKOFF_MS,
	PROP_POS,
	N_PROPS
};

enum
{
	SIGNAL_LISTS_UPDATED,
	SIGNAL_THREAD_SUBSCRIPTIONS,
	N_SIGNALS
};

static GParamSpec *properties[N_PROPS];
static guint signals[N_SIGNALS];

static void matrix_sliding_sync_provider_init(MatrixSyncProviderInterface *iface);
static void request_sync(MatrixSlidingSync *self);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixSlidingSync, matrix_sliding_sync, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_SYNC_PROVIDER, matrix_sliding_sync_provider_init))

static void
set_state(
	MatrixSlidingSync *self,
	MatrixSyncState    state
){
	if (self->state == state)
		return;
	self->state = state;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_STATE]);
}

static void
clear_backoff(
	MatrixSlidingSync *self
){
	if (self->backoff_source != NULL)
	{
		g_source_destroy(self->backoff_source);
		g_clear_pointer(&self->backoff_source, g_source_unref);
	}
}

/* Ends the sync request in flight; its answer is not looked at. */
static void
cancel_request(
	MatrixSlidingSync *self
){
	g_autoptr(GCancellable) request = g_steal_pointer(&self->request_cancel);

	if (request != NULL)
		g_cancellable_cancel(request);
}

static gboolean on_backoff_done(gpointer user_data);
static void request_sync(MatrixSlidingSync *self);

/* ── Provider interface ──────────────────────────────────────────────── */

/* What start reads from the store, in this order. */
static const gchar * const start_keys[] = {
	MATRIX_STORE_KEY_SLIDING_SYNC_POS,
	MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE,
	NULL
};

/* The committed positions, read on the store's thread: resume. */
static void
on_start_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSlidingSync) self = MATRIX_SLIDING_SYNC(user_data);
	g_autoptr(GPtrArray) values = NULL;
	g_autoptr(GError) error = NULL;
	guint i;

	values = matrix_store_read_values_finish_internal(MATRIX_STORE(source), result, &error);
	/* stopped (or stopped and started again) meanwhile: not ours */
	if (values == NULL || !self->running || self->client == NULL || self->cancellable == NULL ||
	    g_cancellable_is_cancelled(self->cancellable))
		return;

	/* Resume from the committed positions, if any. */
	g_free(self->pos);
	self->pos = g_strdup(g_ptr_array_index(values, 0));
	if (self->pos != NULL && !matrix_sync_token_is_valid_internal(self->pos))
		g_clear_pointer(&self->pos, g_free);
	g_free(self->to_device_since);
	self->to_device_since = g_strdup(g_ptr_array_index(values, 1));
	if (self->to_device_since != NULL && !matrix_sync_token_is_valid_internal(self->to_device_since))
		g_clear_pointer(&self->to_device_since, g_free);
	/* Without a position this is a session's first sync: a load, with
	 * growing lists back at their first batch.  Resuming from a position,
	 * every list asks for its full ranges at once. */
	for (i = 0; i < self->lists->len; i++)
	{
		MatrixSlidingSyncList *list;

		list = g_ptr_array_index(self->lists, i);
		list_reset_growth(list);
		if (self->pos != NULL)
			list->grown = TRUE;
	}
	if (self->pos == NULL)
		matrix_sync_progress_begin_load_internal(matrix_client_get_sync_progress(self->client));
	set_state(self, self->pos != NULL ? MATRIX_SYNC_STATE_SYNCING : MATRIX_SYNC_STATE_INITIAL);
	request_sync(self);
}

static void
matrix_sliding_sync_start(
	MatrixSyncProvider *provider
){
	MatrixSlidingSync *self;

	self = MATRIX_SLIDING_SYNC(provider);
	if (self->running || self->client == NULL)
		return;
	self->running = TRUE;
	self->failures = 0;
	self->catch_up = TRUE;
	g_clear_error(&self->last_error);
	g_clear_object(&self->cancellable);
	g_clear_object(&self->request_cancel);
	self->cancellable = g_cancellable_new();

	/* Running from here on, and the state says so at once: SYNCING
	 * until the stored position is read (a few milliseconds), then
	 * INITIAL if there was none.  Resuming, by far the usual start, so
	 * never flashes a first sync (state or load) it is not doing. */
	set_state(self, MATRIX_SYNC_STATE_SYNCING);

	/* The committed positions are read on the store's thread, never on
	 * the client's context; the loop starts when they are in. */
	matrix_store_read_values_async_internal(matrix_client_get_store(self->client), start_keys, self->cancellable,
	                                        on_start_read, g_object_ref(self));
}

static void
matrix_sliding_sync_stop(
	MatrixSyncProvider *provider
){
	MatrixSlidingSync *self;

	self = MATRIX_SLIDING_SYNC(provider);
	self->running = FALSE;
	if (self->cancellable != NULL)
		g_cancellable_cancel(self->cancellable);
	cancel_request(self);
	clear_backoff(self);
	if (self->client != NULL)
		matrix_sync_progress_stop_internal(matrix_client_get_sync_progress(self->client));
	set_state(self, MATRIX_SYNC_STATE_STOPPED);
}

static void
matrix_sliding_sync_wake(
	MatrixSyncProvider *provider
){
	MatrixSlidingSync *self;

	self = MATRIX_SLIDING_SYNC(provider);
	if (!self->running || self->client == NULL)
		return;
	/* a request on its way may be one of many that failed while nobody
	 * was there: should the next fail as well, it is tried again soon */
	self->failures = 0;
	self->catch_up = TRUE;
	if (self->backoff_source != NULL)
	{
		clear_backoff(self);
		on_backoff_done(self);
	}
	else if (self->request_cancel != NULL)
	{
		cancel_request(self);
		request_sync(self);
	}
}

static MatrixSyncState
matrix_sliding_sync_get_state_impl(
	MatrixSyncProvider *provider
){
	return MATRIX_SLIDING_SYNC(provider)->state;
}

static void
matrix_sliding_sync_provider_init(
	MatrixSyncProviderInterface *iface
){
	iface->start = matrix_sliding_sync_start;
	iface->stop = matrix_sliding_sync_stop;
	iface->get_state = matrix_sliding_sync_get_state_impl;
	iface->wake = matrix_sliding_sync_wake;
}

/* ── GObject ─────────────────────────────────────────────────────────── */

static void
matrix_sliding_sync_dispose(
	GObject *object
){
	MatrixSlidingSync *self;

	self = MATRIX_SLIDING_SYNC(object);
	self->running = FALSE;
	if (self->cancellable != NULL)
		g_cancellable_cancel(self->cancellable);
	cancel_request(self);
	clear_backoff(self);
	if (self->client != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->client), (gpointer *)&self->client);
		self->client = NULL;
	}
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_sliding_sync_parent_class)->dispose(object);
}

static void
matrix_sliding_sync_finalize(
	GObject *object
){
	MatrixSlidingSync *self;

	self = MATRIX_SLIDING_SYNC(object);
	g_clear_object(&self->cancellable);
	g_ptr_array_unref(self->lists);
	g_hash_table_unref(self->subscriptions);
	g_free(self->pos);
	g_free(self->to_device_since);
	g_clear_error(&self->last_error);
	G_OBJECT_CLASS(matrix_sliding_sync_parent_class)->finalize(object);
}

static void
matrix_sliding_sync_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixSlidingSync *self;

	self = MATRIX_SLIDING_SYNC(object);
	switch (prop_id)
	{
	case PROP_STATE:
		g_value_set_enum(value, self->state);
		break;
	case PROP_TIMEOUT_MS:
		g_value_set_uint(value, self->timeout_ms);
		break;
	case PROP_BACKOFF_MS:
		g_value_set_uint(value, self->backoff_ms);
		break;
	case PROP_POS:
		g_value_set_string(value, self->pos);
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_sliding_sync_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixSlidingSync *self;

	self = MATRIX_SLIDING_SYNC(object);
	switch (prop_id)
	{
	case PROP_TIMEOUT_MS:
		matrix_sliding_sync_set_timeout_ms(self, g_value_get_uint(value));
		break;
	case PROP_BACKOFF_MS:
		matrix_sliding_sync_set_backoff_ms(self, g_value_get_uint(value));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
	}
}

static void
matrix_sliding_sync_class_init(
	MatrixSlidingSyncClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_sliding_sync_dispose;
	object_class->finalize = matrix_sliding_sync_finalize;
	object_class->get_property = matrix_sliding_sync_get_property;
	object_class->set_property = matrix_sliding_sync_set_property;

	g_object_class_override_property(object_class, PROP_STATE, "state");
	properties[PROP_STATE] = g_object_class_find_property(object_class, "state");
	/**
	 * MatrixSlidingSync:timeout-ms:
	 *
	 * Long-poll timeout of requests that carry a `pos`.
	 */
	properties[PROP_TIMEOUT_MS] = g_param_spec_uint("timeout-ms", NULL, NULL, 0, 600000,
		MATRIX_SLIDING_SYNC_DEFAULT_TIMEOUT_MS, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixSlidingSync:backoff-ms:
	 *
	 * Base delay after a failed request, doubled per consecutive failure
	 * (capped at %MATRIX_SLIDING_SYNC_MAX_BACKOFF_MS).
	 */
	properties[PROP_BACKOFF_MS] = g_param_spec_uint("backoff-ms", NULL, NULL, 1, MATRIX_SLIDING_SYNC_MAX_BACKOFF_MS,
		1000, G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	/**
	 * MatrixSlidingSync:pos:
	 *
	 * The last committed position, or %NULL.
	 */
	properties[PROP_POS] = g_param_spec_string("pos", NULL, NULL, NULL,
		G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_property(object_class, PROP_TIMEOUT_MS, properties[PROP_TIMEOUT_MS]);
	g_object_class_install_property(object_class, PROP_BACKOFF_MS, properties[PROP_BACKOFF_MS]);
	g_object_class_install_property(object_class, PROP_POS, properties[PROP_POS]);

	/**
	 * MatrixSlidingSync::lists-updated:
	 * @self: the provider
	 *
	 * A response updated the lists' counts and rooms (emitted after the
	 * rooms were processed, before #MatrixSyncProvider::synced).
	 */
	signals[SIGNAL_LISTS_UPDATED] = g_signal_new("lists-updated", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST,
		0, NULL, NULL, NULL, G_TYPE_NONE, 0);
	/**
	 * MatrixSlidingSync::thread-subscriptions:
	 * @self: the provider
	 * @extension: the MSC4308 extension response (`subscribed`,
	 *   `unsubscribed`: room id to thread root id to details); untrusted
	 *
	 * Thread subscriptions changed (only when the extension is enabled
	 * and advertised).
	 */
	signals[SIGNAL_THREAD_SUBSCRIPTIONS] = g_signal_new("thread-subscriptions", G_TYPE_FROM_CLASS(klass),
		G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 1, JSON_TYPE_OBJECT);
}

static void
matrix_sliding_sync_init(
	MatrixSlidingSync *self
){
	matrix_context_capture(G_OBJECT(self));
	self->lists = g_ptr_array_new_with_free_func(g_object_unref);
	self->subscriptions = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->timeout_ms = MATRIX_SLIDING_SYNC_DEFAULT_TIMEOUT_MS;
	self->initial_timeout_ms = MATRIX_SYNC_INITIAL_TIMEOUT_MS;
	self->backoff_ms = 1000;
	self->extensions = MATRIX_SLIDING_SYNC_EXTENSION_TO_DEVICE | MATRIX_SLIDING_SYNC_EXTENSION_E2EE |
	                   MATRIX_SLIDING_SYNC_EXTENSION_ACCOUNT_DATA | MATRIX_SLIDING_SYNC_EXTENSION_RECEIPTS |
	                   MATRIX_SLIDING_SYNC_EXTENSION_TYPING | MATRIX_SLIDING_SYNC_EXTENSION_THREAD_SUBSCRIPTIONS;
}

/**
 * matrix_sliding_sync_new:
 * @client: the client to feed
 *
 * Creates a simplified sliding sync provider for @client (which holds
 * only a weak reference back) with one list, `all`: rooms 0-499 by
 * recency, 20 timeline events each, the default required state.  Every
 * extension is enabled (thread subscriptions only when advertised).
 * #MatrixClient creates one itself (see matrix_client_set_sync_mode()).
 *
 * Returns: (transfer full): a new #MatrixSlidingSync
 */
MatrixSlidingSync *
matrix_sliding_sync_new(
	MatrixClient *client
){
	g_autoptr(MatrixSlidingSyncList) all = NULL;
	MatrixSlidingSync *self;

	g_return_val_if_fail(MATRIX_IS_CLIENT(client), NULL);
	self = g_object_new(MATRIX_TYPE_SLIDING_SYNC, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_client_get_main_context(client));
	self->client = client;
	g_object_add_weak_pointer(G_OBJECT(client), (gpointer *)&self->client);
	all = matrix_sliding_sync_list_new(MATRIX_SLIDING_SYNC_DEFAULT_LIST);
	matrix_sliding_sync_list_add_range(all, 0, DEFAULT_RANGE_END);
	matrix_sliding_sync_add_list(self, all);
	return self;
}

/* ── Lists and subscriptions ─────────────────────────────────────────── */

/**
 * matrix_sliding_sync_add_list:
 * @self: a #MatrixSlidingSync
 * @list: the list; one with the same name is replaced
 *
 * Adds @list to every following request (at most
 * %MATRIX_SLIDING_SYNC_MAX_LISTS).
 */
void
matrix_sliding_sync_add_list(
	MatrixSlidingSync     *self,
	MatrixSlidingSyncList *list
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC(self));
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC_LIST(list));
	matrix_sliding_sync_remove_list(self, list->name);
	if (self->lists->len >= MATRIX_SLIDING_SYNC_MAX_LISTS)
		return;
	g_ptr_array_add(self->lists, g_object_ref(list));
}

/**
 * matrix_sliding_sync_remove_list:
 * @self: a #MatrixSlidingSync
 * @name: a list name
 *
 * Returns: whether a list was removed
 */
gboolean
matrix_sliding_sync_remove_list(
	MatrixSlidingSync *self,
	const gchar       *name
){
	guint i;

	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC(self), FALSE);
	g_return_val_if_fail(name != NULL, FALSE);
	for (i = 0; i < self->lists->len; i++)
	{
		if (strcmp(MATRIX_SLIDING_SYNC_LIST(g_ptr_array_index(self->lists, i))->name, name) == 0)
		{
			g_ptr_array_remove_index(self->lists, i);
			return TRUE;
		}
	}
	return FALSE;
}

/**
 * matrix_sliding_sync_get_list:
 * @self: a #MatrixSlidingSync
 * @name: a list name
 *
 * Returns: (transfer none) (nullable): the list, or %NULL
 */
MatrixSlidingSyncList *
matrix_sliding_sync_get_list(
	MatrixSlidingSync *self,
	const gchar       *name
){
	guint i;

	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC(self), NULL);
	g_return_val_if_fail(name != NULL, NULL);
	for (i = 0; i < self->lists->len; i++)
		if (strcmp(MATRIX_SLIDING_SYNC_LIST(g_ptr_array_index(self->lists, i))->name, name) == 0)
			return g_ptr_array_index(self->lists, i);
	return NULL;
}

/**
 * matrix_sliding_sync_subscribe_room:
 * @self: a #MatrixSlidingSync
 * @room_id: a room id
 * @timeline_limit: timeline events to carry (1..1000)
 *
 * Subscribes to @room_id regardless of the lists' windows (e.g. the room
 * on screen), with the default required state.
 */
void
matrix_sliding_sync_subscribe_room(
	MatrixSlidingSync *self,
	const gchar       *room_id,
	guint              timeline_limit
){
	Subscription *sub;

	g_return_if_fail(MATRIX_IS_SLIDING_SYNC(self));
	g_return_if_fail(room_id != NULL);
	if (!matrix_id_is_valid_room_id(room_id) || g_hash_table_size(self->subscriptions) >= MAX_SUBSCRIPTIONS)
		return;
	sub = g_new0(Subscription, 1);
	sub->timeline_limit = CLAMP(timeline_limit, 1u, 1000u);
	g_hash_table_replace(self->subscriptions, g_strdup(room_id), sub);
}

/**
 * matrix_sliding_sync_unsubscribe_room:
 * @self: a #MatrixSlidingSync
 * @room_id: a room id
 *
 * Drops a room subscription.
 */
void
matrix_sliding_sync_unsubscribe_room(
	MatrixSlidingSync *self,
	const gchar       *room_id
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC(self));
	g_return_if_fail(room_id != NULL);
	g_hash_table_remove(self->subscriptions, room_id);
}

/**
 * matrix_sliding_sync_set_extensions:
 * @self: a #MatrixSlidingSync
 * @extensions: the extensions to request
 *
 * Without %MATRIX_SLIDING_SYNC_EXTENSION_TO_DEVICE and
 * %MATRIX_SLIDING_SYNC_EXTENSION_E2EE, end-to-end encryption cannot work.
 */
void
matrix_sliding_sync_set_extensions(
	MatrixSlidingSync          *self,
	MatrixSlidingSyncExtensions extensions
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC(self));
	self->extensions = extensions;
}

/**
 * matrix_sliding_sync_get_extensions:
 * @self: a #MatrixSlidingSync
 *
 * Returns: the requested extensions
 */
MatrixSlidingSyncExtensions
matrix_sliding_sync_get_extensions(
	MatrixSlidingSync *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC(self), MATRIX_SLIDING_SYNC_EXTENSION_NONE);
	return self->extensions;
}

/* Whether the server advertises @feature (unknown: no). */
static gboolean
server_has(
	MatrixSlidingSync *self,
	const gchar       *feature
){
	MatrixServerInfo *info;

	info = self->client != NULL ? matrix_client_get_server_info(self->client) : NULL;
	return info != NULL && matrix_server_info_has_feature(info, feature);
}

static JsonObject *
enabled_extension(void)
{
	JsonObject *object;

	object = json_object_new();
	json_object_set_boolean_member(object, "enabled", TRUE);
	return object;
}

/**
 * matrix_sliding_sync_build_request:
 * @self: a #MatrixSlidingSync
 *
 * The body of the next request: lists, room subscriptions and
 * extensions (with the to-device `since` token).
 *
 * Returns: (transfer full): the request body
 */
JsonObject *
matrix_sliding_sync_build_request(
	MatrixSlidingSync *self
){
	JsonObject *body;
	JsonObject *lists;
	JsonObject *extensions;
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	guint i;

	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC(self), NULL);
	body = json_object_new();

	lists = json_object_new();
	for (i = 0; i < self->lists->len; i++)
	{
		MatrixSlidingSyncList *list;

		list = g_ptr_array_index(self->lists, i);
		json_object_set_object_member(lists, list->name, matrix_sliding_sync_list_to_json(list));
	}
	json_object_set_object_member(body, "lists", lists);

	if (g_hash_table_size(self->subscriptions) > 0)
	{
		g_autoptr(GPtrArray) pairs = NULL;
		JsonObject *subs;

		pairs = g_ptr_array_new();
		for (i = 0; i < G_N_ELEMENTS(default_required_state); i++)
		{
			g_ptr_array_add(pairs, (gpointer)default_required_state[i][0]);
			g_ptr_array_add(pairs, (gpointer)default_required_state[i][1]);
		}
		subs = json_object_new();
		g_hash_table_iter_init(&iter, self->subscriptions);
		while (g_hash_table_iter_next(&iter, &key, &value))
		{
			JsonObject *sub;

			sub = json_object_new();
			json_object_set_int_member(sub, "timeline_limit", ((Subscription *)value)->timeline_limit);
			json_object_set_array_member(sub, "required_state", required_state_to_array(pairs));
			json_object_set_object_member(subs, key, sub);
		}
		json_object_set_object_member(body, "room_subscriptions", subs);
	}

	extensions = json_object_new();
	if (self->extensions & MATRIX_SLIDING_SYNC_EXTENSION_TO_DEVICE)
	{
		JsonObject *to_device;

		to_device = enabled_extension();
		json_object_set_int_member(to_device, "limit", MATRIX_SYNC_MAX_TO_DEVICE);
		if (self->to_device_since != NULL)
			json_object_set_string_member(to_device, "since", self->to_device_since);
		json_object_set_object_member(extensions, "to_device", to_device);
	}
	if (self->extensions & MATRIX_SLIDING_SYNC_EXTENSION_E2EE)
		json_object_set_object_member(extensions, "e2ee", enabled_extension());
	if (self->extensions & MATRIX_SLIDING_SYNC_EXTENSION_ACCOUNT_DATA)
		json_object_set_object_member(extensions, "account_data", enabled_extension());
	if (self->extensions & MATRIX_SLIDING_SYNC_EXTENSION_RECEIPTS)
		json_object_set_object_member(extensions, "receipts", enabled_extension());
	if (self->extensions & MATRIX_SLIDING_SYNC_EXTENSION_TYPING)
		json_object_set_object_member(extensions, "typing", enabled_extension());
	if ((self->extensions & MATRIX_SLIDING_SYNC_EXTENSION_THREAD_SUBSCRIPTIONS) &&
	    server_has(self, MATRIX_SLIDING_SYNC_THREAD_SUBSCRIPTIONS_FEATURE))
	{
		JsonObject *threads;

		threads = enabled_extension();
		json_object_set_int_member(threads, "limit", 100);
		json_object_set_object_member(extensions, THREAD_SUBS_KEY, threads);
	}
	json_object_set_object_member(body, "extensions", extensions);
	return body;
}

/* ── Failure handling ────────────────────────────────────────────────── */

static gboolean
on_backoff_done(
	gpointer user_data
){
	MatrixSlidingSync *self;

	self = MATRIX_SLIDING_SYNC(user_data);
	g_clear_pointer(&self->backoff_source, g_source_unref);
	if (!self->running)
		return G_SOURCE_REMOVE;
	set_state(self, self->pos != NULL ? MATRIX_SYNC_STATE_SYNCING : MATRIX_SYNC_STATE_INITIAL);
	request_sync(self);
	return G_SOURCE_REMOVE;
}

/*
 * fail:
 * An invalid access token stops the loop (ERROR); M_UNKNOWN_POS drops
 * the position and restarts at once; anything else backs off
 * exponentially and retries from the same position.
 */
static void
fail(
	MatrixSlidingSync *self,
	GError            *error
){
	guint64 delay;

	g_clear_error(&self->last_error);
	self->last_error = error;
	if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNKNOWN_TOKEN) ||
	    g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_MISSING_TOKEN))
	{
		g_debug("Sliding sync stopped: %s", error->message);
		self->running = FALSE;
		set_state(self, MATRIX_SYNC_STATE_ERROR);
		return;
	}
	if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_UNKNOWN_POS))
	{
		g_autoptr(GError) local_error = NULL;

		/* The connection expired server-side: start over without pos.
		 * Lists and rooms are re-sent in full; the client applies them
		 * like an initial sync. */
		g_debug("Sliding sync position expired; starting over");
		g_clear_pointer(&self->pos, g_free);
		if (self->client != NULL &&
		    !matrix_store_set_value(matrix_client_get_store(self->client), MATRIX_STORE_KEY_SLIDING_SYNC_POS, NULL,
		                            &local_error))
			g_debug("Could not clear the sliding sync position: %s", local_error->message);
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_POS]);
		if (self->client != NULL)
		{
			guint i;

			for (i = 0; i < self->lists->len; i++)
				list_reset_growth(g_ptr_array_index(self->lists, i));
			matrix_sync_progress_begin_load_internal(matrix_client_get_sync_progress(self->client));
		}
		set_state(self, MATRIX_SYNC_STATE_INITIAL);
		if (self->failures++ < 3)
		{
			request_sync(self);
			return;
		}
	}

	self->catch_up = TRUE;
	delay = (guint64)self->backoff_ms << MIN(self->failures, 16u);
	delay = MIN(delay, (guint64)MATRIX_SLIDING_SYNC_MAX_BACKOFF_MS);
	self->failures++;
	g_debug("Sliding sync failed (%s); retrying in %u ms", error->message, (guint)delay);
	if (self->client != NULL)
		matrix_sync_progress_set_stage_internal(matrix_client_get_sync_progress(self->client), MATRIX_SYNC_STAGE_IDLE);
	set_state(self, MATRIX_SYNC_STATE_BACKOFF);
	clear_backoff(self);
	self->backoff_source = g_timeout_source_new((guint)delay);
	g_source_set_callback(self->backoff_source, on_backoff_done, self, NULL);
	g_source_attach(self->backoff_source, matrix_context_of(G_OBJECT(self)));
}

/*
 * Growing lists
 *   A list with matrix_sliding_sync_list_set_growing() asks for a small
 *   window first and widens it after every answer until it covers what it
 *   wants; until every list does, requests do not long-poll.  The client's
 *   MatrixSyncProgress follows the load: its total comes from the lists'
 *   counts in each answer, before the rooms are applied.
 */

/* ── Response conversion ─────────────────────────────────────────────── */

/* A deep copy of member @name of @object (if it has the wanted type). */
static JsonNode *
copy_member(
	JsonObject  *object,
	const gchar *name,
	JsonNodeType type
){
	JsonNode *node;

	node = object != NULL ? json_object_get_member(object, name) : NULL;
	if (node == NULL || json_node_get_node_type(node) != type)
		return NULL;
	return json_node_copy(node);
}

/* {"events": <copy of @array_node>} or NULL. */
static JsonObject *
wrap_events(
	JsonNode *array_node
){
	JsonObject *object;

	if (array_node == NULL)
		return NULL;
	object = json_object_new();
	json_object_set_member(object, "events", array_node);
	return object;
}

/* Our own membership from @events (newest wins), or NULL. */
static const gchar *
own_membership(
	JsonArray   *events,
	const gchar *user_id
){
	const gchar *membership;
	guint i;

	membership = NULL;
	for (i = 0; events != NULL && user_id != NULL && i < json_array_get_length(events); i++)
	{
		JsonNode *element;
		JsonObject *event;

		element = json_array_get_element(events, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		event = json_node_get_object(element);
		if (g_strcmp0(matrix_json_object_get_string(event, "type"), "m.room.member") != 0 ||
		    g_strcmp0(matrix_json_object_get_string(event, "state_key"), user_id) != 0)
			continue;
		membership = matrix_json_object_get_string(matrix_json_get_object(event, "content"), "membership");
	}
	return membership;
}

/* Appends @event (a copy) to the ephemeral events of @room_v2. */
static void
add_ephemeral(
	JsonObject *room_v2,
	JsonNode   *event
){
	JsonObject *ephemeral;
	JsonArray *events;

	if (event == NULL || !JSON_NODE_HOLDS_OBJECT(event))
		return;
	ephemeral = matrix_json_get_object(room_v2, "ephemeral");
	if (ephemeral == NULL)
	{
		ephemeral = json_object_new();
		json_object_set_array_member(ephemeral, "events", json_array_new());
		json_object_set_object_member(room_v2, "ephemeral", ephemeral);
	}
	events = matrix_json_get_array(ephemeral, "events");
	json_array_add_element(events, json_node_copy(event));
}

/*
 * convert_room:
 * One sliding sync room entry as a v2 room entry; @section says where it
 * goes (join, invite, knock or leave).
 */
static JsonObject *
convert_room(
	MatrixSlidingSync *self,
	JsonObject        *room,
	const gchar      **section
){
	JsonObject *v2;
	JsonArray *invite_state;
	JsonArray *timeline;
	JsonArray *required;
	const gchar *user_id;
	const gchar *membership;
	JsonObject *summary;
	JsonObject *unread;
	JsonArray *heroes;
	gint64 n;

	v2 = json_object_new();
	user_id = matrix_client_get_user_id(self->client);
	invite_state = matrix_json_get_array(room, "invite_state");
	if (invite_state != NULL)
	{
		membership = own_membership(invite_state, user_id);
		*section = g_strcmp0(membership, "knock") == 0 ? "knock" : "invite";
		json_object_set_object_member(v2, strcmp(*section, "knock") == 0 ? "knock_state" : "invite_state",
		                              wrap_events(copy_member(room, "invite_state", JSON_NODE_ARRAY)));
		return v2;
	}

	timeline = matrix_json_get_array(room, "timeline");
	required = matrix_json_get_array(room, "required_state");
	membership = own_membership(timeline, user_id);
	if (membership == NULL)
		membership = own_membership(required, user_id);
	if (g_strcmp0(membership, "leave") == 0 || g_strcmp0(membership, "ban") == 0)
		*section = "leave";
	else
		*section = "join";

	/* State, timeline (with its gap flag and back-pagination token). */
	if (required != NULL)
		json_object_set_object_member(v2, "state", wrap_events(copy_member(room, "required_state", JSON_NODE_ARRAY)));
	{
		JsonObject *tl;
		const gchar *prev_batch;

		tl = json_object_new();
		if (timeline != NULL)
			json_object_set_member(tl, "events", copy_member(room, "timeline", JSON_NODE_ARRAY));
		else
			json_object_set_array_member(tl, "events", json_array_new());
		json_object_set_boolean_member(tl, "limited", matrix_json_get_bool(room, "limited", FALSE));
		prev_batch = matrix_json_object_get_string(room, "prev_batch");
		if (matrix_sync_token_is_valid_internal(prev_batch))
			json_object_set_string_member(tl, "prev_batch", prev_batch);
		json_object_set_object_member(v2, "timeline", tl);
	}

	/* Summary: heroes and counts. */
	summary = json_object_new();
	heroes = matrix_json_get_array(room, "heroes");
	if (heroes != NULL)
	{
		JsonArray *ids;
		guint i;

		ids = json_array_new();
		for (i = 0; i < json_array_get_length(heroes) && i < 5; i++)
		{
			JsonNode *element;
			const gchar *hero;

			element = json_array_get_element(heroes, i);
			hero = JSON_NODE_HOLDS_OBJECT(element)
				? matrix_json_object_get_string(json_node_get_object(element), "user_id") : NULL;
			if (matrix_id_is_valid_user_id(hero))
				json_array_add_string_element(ids, hero);
		}
		json_object_set_array_member(summary, "m.heroes", ids);
	}
	if (matrix_json_object_get_int(room, "joined_count", &n) && n >= 0)
		json_object_set_int_member(summary, "m.joined_member_count", n);
	if (matrix_json_object_get_int(room, "invited_count", &n) && n >= 0)
		json_object_set_int_member(summary, "m.invited_member_count", n);
	json_object_set_object_member(v2, "summary", summary);

	/* Server-side unread counts (wrong for encrypted rooms; the client
	 * recomputes those with matrix_room_compute_unread_counts()). */
	unread = json_object_new();
	if (matrix_json_object_get_int(room, "notification_count", &n) && n >= 0)
		json_object_set_int_member(unread, "notification_count", n);
	if (matrix_json_object_get_int(room, "highlight_count", &n) && n >= 0)
		json_object_set_int_member(unread, "highlight_count", n);
	json_object_set_object_member(v2, "unread_notifications", unread);
	return v2;
}

/* The v2 entry of @room_id in @sections (whichever section holds it). */
static JsonObject *
find_v2_room(
	JsonObject  *sections,
	const gchar *room_id
){
	static const gchar * const names[] = { "join", "invite", "knock", "leave" };
	guint i;

	for (i = 0; i < G_N_ELEMENTS(names); i++)
	{
		JsonObject *room;

		room = matrix_json_get_object(matrix_json_get_object(sections, names[i]), room_id);
		if (room != NULL)
			return room;
	}
	return NULL;
}

/*
 * room_for_extension:
 * The v2 entry extension data for @room_id goes into: the room's own
 * entry when the response carries it, else a new join entry for a room
 * we have already joined, else NULL (unknown rooms are not created from
 * extension data alone).
 */
static JsonObject *
room_for_extension(
	MatrixSlidingSync *self,
	JsonObject        *sections,
	const gchar       *room_id
){
	JsonObject *room;
	MatrixRoom *known;
	JsonObject *join;

	if (!matrix_id_is_valid_room_id(room_id))
		return NULL;
	room = find_v2_room(sections, room_id);
	if (room != NULL)
		return room;
	known = matrix_client_get_room(self->client, room_id);
	if (known == NULL || matrix_room_get_membership(known) != MATRIX_MEMBERSHIP_JOIN)
		return NULL;
	join = matrix_json_get_object(sections, "join");
	room = json_object_new();
	json_object_set_object_member(join, room_id, room);
	return room;
}

/*
 * convert_response:
 * The sliding sync response as a v2 /sync response (without the E2EE
 * sections, which were emitted already).
 */
static JsonObject *
convert_response(
	MatrixSlidingSync *self,
	JsonObject        *response
){
	JsonObject *v2;
	JsonObject *sections;
	JsonObject *rooms;
	JsonObject *extensions;
	JsonObject *account_data;
	JsonObject *receipts;
	JsonObject *typing;
	static const gchar * const names[] = { "join", "invite", "knock", "leave" };
	guint i;

	v2 = json_object_new();
	sections = json_object_new();
	for (i = 0; i < G_N_ELEMENTS(names); i++)
		json_object_set_object_member(sections, names[i], json_object_new());
	json_object_set_object_member(v2, "rooms", sections);

	/* Rooms. */
	rooms = matrix_json_get_object(response, "rooms");
	if (rooms != NULL)
	{
		JsonObjectIter iter;
		const gchar *room_id;
		JsonNode *value;
		guint n;

		n = 0;
		json_object_iter_init(&iter, rooms);
		while (json_object_iter_next(&iter, &room_id, &value) && n++ < MAX_ROOMS)
		{
			JsonObject *converted;
			const gchar *section;

			if (!matrix_id_is_valid_room_id(room_id) || !JSON_NODE_HOLDS_OBJECT(value))
			{
				g_debug("Skipping a malformed sliding sync room entry");
				continue;
			}
			converted = convert_room(self, json_node_get_object(value), &section);
			json_object_set_object_member(matrix_json_get_object(sections, section), room_id, converted);
		}
	}

	/* Extensions: account data, receipts, typing. */
	extensions = matrix_json_get_object(response, "extensions");
	account_data = matrix_json_get_object(extensions, "account_data");
	if (account_data != NULL)
	{
		JsonObject *by_room;
		JsonNode *global;

		global = copy_member(account_data, "global", JSON_NODE_ARRAY);
		if (global != NULL)
			json_object_set_object_member(v2, "account_data", wrap_events(global));
		by_room = matrix_json_get_object(account_data, "rooms");
		if (by_room != NULL)
		{
			JsonObjectIter iter;
			const gchar *room_id;
			JsonNode *value;

			json_object_iter_init(&iter, by_room);
			while (json_object_iter_next(&iter, &room_id, &value))
			{
				JsonObject *room;

				if (!JSON_NODE_HOLDS_ARRAY(value) || (room = room_for_extension(self, sections, room_id)) == NULL)
					continue;
				json_object_set_object_member(room, "account_data", wrap_events(json_node_copy(value)));
			}
		}
	}
	receipts = matrix_json_get_object(matrix_json_get_object(extensions, "receipts"), "rooms");
	if (receipts != NULL)
	{
		JsonObjectIter iter;
		const gchar *room_id;
		JsonNode *value;

		json_object_iter_init(&iter, receipts);
		while (json_object_iter_next(&iter, &room_id, &value))
		{
			JsonObject *room;

			if ((room = room_for_extension(self, sections, room_id)) != NULL)
				add_ephemeral(room, value);
		}
	}
	typing = matrix_json_get_object(matrix_json_get_object(extensions, "typing"), "rooms");
	if (typing != NULL)
	{
		JsonObjectIter iter;
		const gchar *room_id;
		JsonNode *value;

		json_object_iter_init(&iter, typing);
		while (json_object_iter_next(&iter, &room_id, &value))
		{
			JsonObject *room;

			if ((room = room_for_extension(self, sections, room_id)) != NULL)
				add_ephemeral(room, value);
		}
	}
	return v2;
}

/* ── The request ─────────────────────────────────────────────────────── */

/*
 * SyncBatch:
 * One answered request while its rooms are applied (asynchronously, in
 * chunks): the response it came from, and the positions it commits.
 */
typedef struct
{
	MatrixSlidingSync *self;
	JsonNode          *root;
	gchar             *pos;
	gchar             *to_device_next;
	gint64             t_start;
	gint64             t_e2ee;
	gint64             t_convert;
} SyncBatch;

static void
sync_batch_free(
	SyncBatch *batch
){
	g_object_unref(batch->self);
	json_node_unref(batch->root);
	g_free(batch->pos);
	g_free(batch->to_device_next);
	g_free(batch);
}

/* Every list covers what it wants: the load (if any) is complete. */
static gboolean
lists_fully_loaded(
	MatrixSlidingSync *self
){
	guint i;

	for (i = 0; i < self->lists->len; i++)
	{
		if (!matrix_sliding_sync_list_get_fully_loaded(g_ptr_array_index(self->lists, i)))
			return FALSE;
	}
	return TRUE;
}

/*
 * expected_rooms:
 * How many rooms the load fetches as far as @lists_json (a response's
 * lists) says: the largest list's count, capped by its ranges.  Read
 * before the rooms are applied, so the progress has a total from the
 * first answer on.
 */
static guint
expected_rooms(
	MatrixSlidingSync *self,
	JsonObject        *lists_json
){
	guint total;
	guint i;

	total = 0;
	for (i = 0; i < self->lists->len; i++)
	{
		MatrixSlidingSyncList *list;
		gint64 count;
		guint start;

		list = g_ptr_array_index(self->lists, i);
		if (!matrix_json_object_get_int(matrix_json_get_object(lists_json, list->name), "count", &count) ||
		    count < 0 || list->ranges->len < 2)
			continue;
		start = g_array_index(list->ranges, guint, 0);
		total = MAX(total, (guint)MIN(count, (gint64)(list_max_end(list) - start + 1)));
	}
	return total;
}

static void
on_processed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	SyncBatch *batch;
	MatrixSlidingSync *self;
	MatrixSyncProgress *progress;
	JsonObject *response;
	JsonObject *extensions;
	JsonObject *lists;
	GError *error;
	gboolean initial;
	gint64 t_process;
	guint i;

	batch = user_data;
	self = batch->self;
	error = NULL;
	if (!matrix_client_process_sync_finish_internal(MATRIX_CLIENT(source), result, &error))
	{
		/* Cancelled: stopped (or restarted) meanwhile; nothing to do. */
		if (!g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED) && self->running && self->client != NULL)
			fail(self, error);
		else
			g_clear_error(&error);
		sync_batch_free(batch);
		return;
	}
	if (!self->running || self->client == NULL)
	{
		sync_batch_free(batch);
		return;
	}
	t_process = g_get_monotonic_time();
	response = json_node_get_object(batch->root);
	extensions = matrix_json_get_object(response, "extensions");

	/* 3. Lists (after the rooms, so their models can resolve ids); a
	 *    growing list widens its window for the next request. */
	lists = matrix_json_get_object(response, "lists");
	for (i = 0; i < self->lists->len; i++)
	{
		MatrixSlidingSyncList *list;
		JsonObject *list_json;

		list = g_ptr_array_index(self->lists, i);
		list_json = matrix_json_get_object(lists, list->name);
		if (list_json != NULL)
			list_apply_response(list, list_json);
		list_grow(list);
		list_rebuild_rooms(list, self->client);
	}
	g_signal_emit(self, signals[SIGNAL_LISTS_UPDATED], 0);
	if (matrix_json_get_object(extensions, THREAD_SUBS_KEY) != NULL)
		g_signal_emit(self, signals[SIGNAL_THREAD_SUBSCRIPTIONS], 0, matrix_json_get_object(extensions, THREAD_SUBS_KEY));
	if (!self->running || self->client == NULL)
	{
		sync_batch_free(batch);
		return;
	}

	/* 4. The positions were committed with the batch's last rooms. */
	if (batch->to_device_next != NULL)
	{
		g_free(self->to_device_since);
		self->to_device_since = g_steal_pointer(&batch->to_device_next);
	}
	initial = self->pos == NULL;
	g_free(self->pos);
	self->pos = g_steal_pointer(&batch->pos);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_POS]);
	self->failures = 0;
	self->catch_up = FALSE;
	g_clear_error(&self->last_error);
	progress = matrix_client_get_sync_progress(self->client);
	if (lists_fully_loaded(self))
		matrix_sync_progress_finish_load_internal(progress);
	matrix_sync_progress_set_stage_internal(progress, MATRIX_SYNC_STAGE_IDLE);
	set_state(self, MATRIX_SYNC_STATE_SYNCING);
	g_debug("sliding sync batch: %u rooms; server %.1f ms, e2ee %.1f ms, convert %.1f ms, apply+save %.1f ms "
	        "(chunked), lists %.1f ms",
	        matrix_json_get_object(response, "rooms") != NULL
	        ? json_object_get_size(matrix_json_get_object(response, "rooms")) : 0,
	        (batch->t_start - self->request_sent_us) / 1000.0, (batch->t_e2ee - batch->t_start) / 1000.0,
	        (batch->t_convert - batch->t_e2ee) / 1000.0, (t_process - batch->t_convert) / 1000.0,
	        (g_get_monotonic_time() - t_process) / 1000.0);
	g_signal_emit_by_name(self, "synced", initial);
	if (self->running)
		request_sync(self);
	sync_batch_free(batch);
}

static void
on_sync(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixSlidingSync) self = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(JsonObject) v2 = NULL;
	MatrixSyncProgress *progress;
	JsonObject *response;
	JsonObject *extensions;
	JsonObject *to_device;
	JsonObject *e2ee;
	const gchar *pos;
	const gchar *next_batch;
	const gchar *commit_kv[5];
	SyncBatch *batch;
	GError *error;
	guint n;

	self = MATRIX_SLIDING_SYNC(user_data);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED) || !self->running || self->client == NULL)
	{
		g_clear_error(&error);
		return;
	}
	g_clear_object(&self->request_cancel);
	if (root == NULL)
	{
		fail(self, error);
		return;
	}
	batch = g_new0(SyncBatch, 1);
	batch->t_start = g_get_monotonic_time();
	response = json_node_get_object(root);
	pos = matrix_json_object_get_string(response, "pos");
	if (!matrix_sync_token_is_valid_internal(pos))
	{
		g_free(batch);
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Sliding sync response has no valid pos"));
		return;
	}
	extensions = matrix_json_get_object(response, "extensions");
	to_device = matrix_json_get_object(extensions, "to_device");
	next_batch = matrix_json_object_get_string(to_device, "next_batch");
	if (next_batch != NULL && !matrix_sync_token_is_valid_internal(next_batch))
	{
		g_free(batch);
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                               "Sliding sync to-device token is malformed"));
		return;
	}
	progress = matrix_client_get_sync_progress(self->client);

	/* 1. E2EE first: room keys must be in place before the batch's
	 *    timelines are decrypted. */
	matrix_sync_progress_set_stage_internal(progress, MATRIX_SYNC_STAGE_ENCRYPTION);
	e2ee = matrix_json_get_object(extensions, "e2ee");
	matrix_sync_emit_e2ee_internal(MATRIX_SYNC_PROVIDER(self), matrix_json_get_array(to_device, "events"),
	                               matrix_json_get_object(e2ee, "device_lists"),
	                               matrix_json_get_object(e2ee, "device_one_time_keys_count"),
	                               e2ee != NULL ? json_object_get_member(e2ee, "device_unused_fallback_key_types")
	                                            : NULL);
	if (!self->running || self->client == NULL)
	{
		g_free(batch);
		return;
	}
	batch->t_e2ee = g_get_monotonic_time();

	/* 2. Rooms and account data through the v2 machinery, in chunks that
	 *    yield to the main loop.  The positions are written with the last
	 *    chunk, in its store batch: all of the batch is durable, or the
	 *    positions are not.  (to_device_next first: the pairs stop at the
	 *    first NULL.) */
	n = expected_rooms(self, matrix_json_get_object(response, "lists"));
	if (n > 0)   /* an answer without counts keeps the total it had */
		matrix_sync_progress_set_total_internal(progress, n);
	matrix_sync_progress_set_stage_internal(progress, MATRIX_SYNC_STAGE_ROOMS);
	v2 = convert_response(self, response);
	batch->t_convert = g_get_monotonic_time();
	n = 0;
	commit_kv[n++] = MATRIX_STORE_KEY_SLIDING_SYNC_POS;
	commit_kv[n++] = pos;
	if (next_batch != NULL)
	{
		commit_kv[n++] = MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE;
		commit_kv[n++] = next_batch;
	}
	commit_kv[n] = NULL;
	batch->self = g_object_ref(self);
	batch->root = json_node_ref(root);
	batch->pos = g_strdup(pos);
	batch->to_device_next = g_strdup(next_batch);
	matrix_client_process_sync_async_internal(self->client, v2, commit_kv, self->cancellable, on_processed, batch);
}

static void
request_sync(
	MatrixSlidingSync *self
){
	g_autoptr(GHashTable) query = NULL;
	g_autoptr(JsonNode) body = NULL;
	g_autofree gchar *timeout = NULL;
	MatrixHttp *http;
	guint margin_ms;
	guint limit_ms;
	guint wait_ms;
	gboolean poll;

	if (!self->running || self->client == NULL)
		return;
	if (matrix_client_get_user_id(self->client) == NULL)
	{
		fail(self, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Not logged in"));
		return;
	}
	query = g_hash_table_new(g_str_hash, g_str_equal);
	if (self->pos != NULL)
		g_hash_table_insert(query, (gpointer)"pos", self->pos);
	/* The first request returns at once, and so does every request of a
	 * load that is still growing its windows; later ones long-poll.  The
	 * one after a start, a failure or matrix_client_wake() does so too:
	 * with nothing new, only an answer tells that the server is there. */
	poll = self->pos != NULL && lists_fully_loaded(self);
	wait_ms = self->catch_up ? 0 : self->timeout_ms;
	timeout = g_strdup_printf("%u", poll ? wait_ms : 0);
	g_hash_table_insert(query, (gpointer)"timeout", timeout);
	body = json_node_new(JSON_NODE_OBJECT);
	json_node_take_object(body, matrix_sliding_sync_build_request(self));

	/* The long-poll gets the server's timeout plus a margin; the first
	 * request may legitimately take minutes, so it gets the generous
	 * MATRIX_SYNC_INITIAL_TIMEOUT_MS -- never none, or a connection that
	 * died during it waited for ever (#814). */
	http = matrix_client_get_http(self->client);
	margin_ms = MAX(MATRIX_SYNC_V2_TIMEOUT_MARGIN_MS, matrix_http_get_timeout(http) * 1000);
	limit_ms = poll ? self->timeout_ms + margin_ms : self->initial_timeout_ms;
	matrix_sync_progress_set_stage_internal(matrix_client_get_sync_progress(self->client), MATRIX_SYNC_STAGE_WAITING);
	self->request_sent_us = g_get_monotonic_time();
	g_clear_object(&self->request_cancel);
	self->request_cancel = g_cancellable_new();
	matrix_http_request_with_timeout_internal(http, "POST", MATRIX_SLIDING_SYNC_PATH, query, body,
	                                          MATRIX_HTTP_FLAG_NO_RETRY, limit_ms, self->request_cancel, on_sync,
	                                          g_object_ref(self));
}

void
matrix_sliding_sync_set_initial_timeout_internal(
	MatrixSlidingSync *self,
	guint              timeout_ms
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC(self));
	self->initial_timeout_ms = MAX(timeout_ms, 1u);
}

/* ── Public accessors ────────────────────────────────────────────────── */

/**
 * matrix_sliding_sync_get_timeout_ms:
 * @self: a #MatrixSlidingSync
 *
 * Returns: the long-poll timeout in milliseconds
 */
guint
matrix_sliding_sync_get_timeout_ms(
	MatrixSlidingSync *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC(self), 0);
	return self->timeout_ms;
}

/**
 * matrix_sliding_sync_set_timeout_ms:
 * @self: a #MatrixSlidingSync
 * @timeout_ms: the long-poll timeout (0..600000 ms)
 *
 * Sets #MatrixSlidingSync:timeout-ms.
 */
void
matrix_sliding_sync_set_timeout_ms(
	MatrixSlidingSync *self,
	guint              timeout_ms
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC(self));
	timeout_ms = MIN(timeout_ms, 600000u);
	if (self->timeout_ms == timeout_ms)
		return;
	self->timeout_ms = timeout_ms;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_TIMEOUT_MS]);
}

/**
 * matrix_sliding_sync_get_backoff_ms:
 * @self: a #MatrixSlidingSync
 *
 * Returns: the base back-off delay in milliseconds
 */
guint
matrix_sliding_sync_get_backoff_ms(
	MatrixSlidingSync *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC(self), 0);
	return self->backoff_ms;
}

/**
 * matrix_sliding_sync_set_backoff_ms:
 * @self: a #MatrixSlidingSync
 * @backoff_ms: base back-off delay (1..60000 ms)
 *
 * Sets #MatrixSlidingSync:backoff-ms.
 */
void
matrix_sliding_sync_set_backoff_ms(
	MatrixSlidingSync *self,
	guint              backoff_ms
){
	g_return_if_fail(MATRIX_IS_SLIDING_SYNC(self));
	backoff_ms = CLAMP(backoff_ms, 1u, (guint)MATRIX_SLIDING_SYNC_MAX_BACKOFF_MS);
	if (self->backoff_ms == backoff_ms)
		return;
	self->backoff_ms = backoff_ms;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_BACKOFF_MS]);
}

/**
 * matrix_sliding_sync_get_pos:
 * @self: a #MatrixSlidingSync
 *
 * Returns: (nullable): the last committed position, or %NULL
 */
const gchar *
matrix_sliding_sync_get_pos(
	MatrixSlidingSync *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC(self), NULL);
	return self->pos;
}

/**
 * matrix_sliding_sync_get_last_error:
 * @self: a #MatrixSlidingSync
 *
 * Returns: (transfer none) (nullable): the error behind the last
 *   %MATRIX_SYNC_STATE_BACKOFF or %MATRIX_SYNC_STATE_ERROR, or %NULL
 */
const GError *
matrix_sliding_sync_get_last_error(
	MatrixSlidingSync *self
){
	g_return_val_if_fail(MATRIX_IS_SLIDING_SYNC(self), NULL);
	return self->last_error;
}
