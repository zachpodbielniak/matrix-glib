/* matrix-sync-progress.c - how far the first sync has come
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * One MatrixSyncProgress per MatrixClient (matrix_client_get_sync_progress()),
 * written by whichever sync provider runs and read by the UI.  It exists for
 * the first sync of a session, which can be long: thousands of events to
 * apply and save.  The provider opens a load (matrix_sync_progress_begin_load_internal())
 * when it starts without a position, tells it how many rooms to expect as
 * soon as the server says (the sliding sync list count, or the rooms in a
 * /sync v2 response), and the client counts every distinct room it applies.
 * The load ends when every room the provider meant to fetch is applied and
 * saved.  Stage changes go through the same object, at every batch.
 *
 * Everything runs on the thread that owns the client (the main context);
 * the object is not locked.
 */

#include "matrix-glib.h"
#include "sync/matrix-sync-private.h"

/**
 * MatrixSyncProgress:
 *
 * Progress of a #MatrixClient's sync: the current #MatrixSyncStage and,
 * while the first sync of a session loads, how many rooms are loaded out
 * of how many are expected.  Read-only to consumers; connect to
 * #GObject::notify to follow it.
 */
struct _MatrixSyncProgress
{
	GObject          parent_instance;

	MatrixSyncStage  stage;
	gboolean         loading;
	guint            loaded;
	guint            total;
	GHashTable      *seen;      /* room ids counted in this load */
};

enum
{
	PROP_0,
	PROP_STAGE,
	PROP_LOADING,
	PROP_ROOMS_LOADED,
	PROP_ROOMS_TOTAL,
	PROP_FRACTION,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

G_DEFINE_FINAL_TYPE(MatrixSyncProgress, matrix_sync_progress, G_TYPE_OBJECT)

/**
 * matrix_sync_stage_get_type:
 *
 * Returns: the #GType of #MatrixSyncStage
 */
GType
matrix_sync_stage_get_type(void)
{
	static gsize type_id = 0;

	if (g_once_init_enter(&type_id))
	{
		static const GEnumValue values[] = {
			{ MATRIX_SYNC_STAGE_IDLE, "MATRIX_SYNC_STAGE_IDLE", "idle" },
			{ MATRIX_SYNC_STAGE_WAITING, "MATRIX_SYNC_STAGE_WAITING", "waiting" },
			{ MATRIX_SYNC_STAGE_ENCRYPTION, "MATRIX_SYNC_STAGE_ENCRYPTION", "encryption" },
			{ MATRIX_SYNC_STAGE_ROOMS, "MATRIX_SYNC_STAGE_ROOMS", "rooms" },
			{ 0, NULL, NULL }
		};

		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixSyncStage"), values));
	}
	return type_id;
}

static void
matrix_sync_progress_finalize(
	GObject *object
){
	MatrixSyncProgress *self;

	self = MATRIX_SYNC_PROGRESS(object);
	g_hash_table_unref(self->seen);
	G_OBJECT_CLASS(matrix_sync_progress_parent_class)->finalize(object);
}

static void
matrix_sync_progress_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixSyncProgress *self;

	self = MATRIX_SYNC_PROGRESS(object);
	switch (prop_id)
	{
	case PROP_STAGE:
		g_value_set_enum(value, self->stage);
		break;
	case PROP_LOADING:
		g_value_set_boolean(value, self->loading);
		break;
	case PROP_ROOMS_LOADED:
		g_value_set_uint(value, self->loaded);
		break;
	case PROP_ROOMS_TOTAL:
		g_value_set_uint(value, self->total);
		break;
	case PROP_FRACTION:
		g_value_set_double(value, matrix_sync_progress_get_fraction(self));
		break;
	default:
		G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec);
		break;
	}
}

static void
matrix_sync_progress_class_init(
	MatrixSyncProgressClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_sync_progress_finalize;
	object_class->get_property = matrix_sync_progress_get_property;

	/**
	 * MatrixSyncProgress:stage:
	 *
	 * What the sync loop is doing right now.
	 */
	properties[PROP_STAGE] = g_param_spec_enum("stage", NULL, NULL, MATRIX_TYPE_SYNC_STAGE, MATRIX_SYNC_STAGE_IDLE,
	                                           G_PARAM_READABLE | G_PARAM_EXPLICIT_NOTIFY | G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixSyncProgress:loading:
	 *
	 * Whether the first sync of the session is still loading rooms.
	 * #MatrixSyncProgress:rooms-loaded and #MatrixSyncProgress:rooms-total
	 * describe that load; they keep their last values once it ends.
	 */
	properties[PROP_LOADING] = g_param_spec_boolean("loading", NULL, NULL, FALSE,
	                                                G_PARAM_READABLE | G_PARAM_EXPLICIT_NOTIFY |
	                                                G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixSyncProgress:rooms-loaded:
	 *
	 * Distinct rooms applied and saved during the current (or last) load.
	 */
	properties[PROP_ROOMS_LOADED] = g_param_spec_uint("rooms-loaded", NULL, NULL, 0, G_MAXUINT, 0,
	                                                  G_PARAM_READABLE | G_PARAM_EXPLICIT_NOTIFY |
	                                                  G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixSyncProgress:rooms-total:
	 *
	 * Rooms the load will fetch, as far as the server has said (0 while
	 * unknown): the sliding sync list count, capped at the list's range,
	 * or the rooms of the first /sync v2 response.
	 */
	properties[PROP_ROOMS_TOTAL] = g_param_spec_uint("rooms-total", NULL, NULL, 0, G_MAXUINT, 0,
	                                                 G_PARAM_READABLE | G_PARAM_EXPLICIT_NOTIFY |
	                                                 G_PARAM_STATIC_STRINGS);

	/**
	 * MatrixSyncProgress:fraction:
	 *
	 * #MatrixSyncProgress:rooms-loaded over #MatrixSyncProgress:rooms-total,
	 * from 0.0 to 1.0 (0.0 while the total is unknown).
	 */
	properties[PROP_FRACTION] = g_param_spec_double("fraction", NULL, NULL, 0.0, 1.0, 0.0,
	                                                G_PARAM_READABLE | G_PARAM_EXPLICIT_NOTIFY |
	                                                G_PARAM_STATIC_STRINGS);

	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_sync_progress_init(
	MatrixSyncProgress *self
){
	self->seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
}

/* ── Internal API (the client and the providers) ─────────────────────── */

/*
 * matrix_sync_progress_new_internal:
 * A progress object for a client: idle, not loading.
 */
MatrixSyncProgress *
matrix_sync_progress_new_internal(void)
{
	return g_object_new(MATRIX_TYPE_SYNC_PROGRESS, NULL);
}

/* Sets the counters, notifying what changed (fraction with them). */
static void
set_counts(
	MatrixSyncProgress *self,
	guint               loaded,
	guint               total
){
	gboolean changed;

	changed = FALSE;
	if (self->loaded != loaded)
	{
		self->loaded = loaded;
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_ROOMS_LOADED]);
		changed = TRUE;
	}
	if (self->total != total)
	{
		self->total = total;
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_ROOMS_TOTAL]);
		changed = TRUE;
	}
	if (changed)
		g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_FRACTION]);
}

static void
set_loading(
	MatrixSyncProgress *self,
	gboolean            loading
){
	if (self->loading == loading)
		return;
	self->loading = loading;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_LOADING]);
}

/*
 * matrix_sync_progress_set_stage_internal:
 * The sync loop moved on to @stage.
 */
void
matrix_sync_progress_set_stage_internal(
	MatrixSyncProgress *self,
	MatrixSyncStage     stage
){
	g_return_if_fail(MATRIX_IS_SYNC_PROGRESS(self));
	if (self->stage == stage)
		return;
	self->stage = stage;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_STAGE]);
}

/*
 * matrix_sync_progress_begin_load_internal:
 * A first sync starts (no position): zero counters, loading.
 */
void
matrix_sync_progress_begin_load_internal(
	MatrixSyncProgress *self
){
	g_return_if_fail(MATRIX_IS_SYNC_PROGRESS(self));
	g_object_freeze_notify(G_OBJECT(self));
	g_hash_table_remove_all(self->seen);
	set_counts(self, 0, 0);
	set_loading(self, TRUE);
	g_object_thaw_notify(G_OBJECT(self));
}

/*
 * matrix_sync_progress_set_total_internal:
 * The server said how many rooms the load fetches.  Ignored once the
 * load ended.
 */
void
matrix_sync_progress_set_total_internal(
	MatrixSyncProgress *self,
	guint               total
){
	g_return_if_fail(MATRIX_IS_SYNC_PROGRESS(self));
	if (!self->loading)
		return;
	set_counts(self, self->loaded, total);
}

/*
 * matrix_sync_progress_room_loaded_internal:
 * The client applied (and saved) @room_id.  Counted once per load;
 * ignored outside a load.  At most MATRIX_SYNC_PROGRESS_MAX_ROOMS ids are
 * remembered, so a hostile server cannot grow the set without bound.
 */
void
matrix_sync_progress_room_loaded_internal(
	MatrixSyncProgress *self,
	const gchar        *room_id
){
	g_return_if_fail(MATRIX_IS_SYNC_PROGRESS(self));
	if (!self->loading || room_id == NULL || g_hash_table_size(self->seen) >= MATRIX_SYNC_PROGRESS_MAX_ROOMS ||
	    g_hash_table_contains(self->seen, room_id))
		return;
	g_hash_table_add(self->seen, g_strdup(room_id));
	set_counts(self, self->loaded + 1, self->total);
}

/*
 * matrix_sync_progress_finish_load_internal:
 * Every room the load meant to fetch is in.  The total becomes at least
 * the loaded count, so a finished load reads "N of N".
 */
void
matrix_sync_progress_finish_load_internal(
	MatrixSyncProgress *self
){
	g_return_if_fail(MATRIX_IS_SYNC_PROGRESS(self));
	if (!self->loading)
		return;
	g_object_freeze_notify(G_OBJECT(self));
	set_counts(self, self->loaded, MAX(self->total, self->loaded));
	set_loading(self, FALSE);
	g_hash_table_remove_all(self->seen);
	g_object_thaw_notify(G_OBJECT(self));
}

/*
 * matrix_sync_progress_stop_internal:
 * The provider stopped: idle, and an unfinished load is abandoned (it
 * begins again with the next start without a position).
 */
void
matrix_sync_progress_stop_internal(
	MatrixSyncProgress *self
){
	g_return_if_fail(MATRIX_IS_SYNC_PROGRESS(self));
	g_object_freeze_notify(G_OBJECT(self));
	matrix_sync_progress_set_stage_internal(self, MATRIX_SYNC_STAGE_IDLE);
	set_loading(self, FALSE);
	g_hash_table_remove_all(self->seen);
	g_object_thaw_notify(G_OBJECT(self));
}

/* ── Public accessors ────────────────────────────────────────────────── */

/**
 * matrix_sync_progress_get_stage:
 * @self: a #MatrixSyncProgress
 *
 * Returns: what the sync loop is doing right now
 */
MatrixSyncStage
matrix_sync_progress_get_stage(
	MatrixSyncProgress *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_PROGRESS(self), MATRIX_SYNC_STAGE_IDLE);
	return self->stage;
}

/**
 * matrix_sync_progress_get_loading:
 * @self: a #MatrixSyncProgress
 *
 * Returns: whether the first sync of the session is still loading rooms
 */
gboolean
matrix_sync_progress_get_loading(
	MatrixSyncProgress *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_PROGRESS(self), FALSE);
	return self->loading;
}

/**
 * matrix_sync_progress_get_rooms_loaded:
 * @self: a #MatrixSyncProgress
 *
 * Returns: distinct rooms applied and saved during the current (or last)
 *   load
 */
guint
matrix_sync_progress_get_rooms_loaded(
	MatrixSyncProgress *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_PROGRESS(self), 0);
	return self->loaded;
}

/**
 * matrix_sync_progress_get_rooms_total:
 * @self: a #MatrixSyncProgress
 *
 * Returns: rooms the load fetches, as far as the server has said, or 0
 *   while unknown
 */
guint
matrix_sync_progress_get_rooms_total(
	MatrixSyncProgress *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_PROGRESS(self), 0);
	return self->total;
}

/**
 * matrix_sync_progress_get_fraction:
 * @self: a #MatrixSyncProgress
 *
 * Returns: rooms loaded over rooms expected, from 0.0 to 1.0; 0.0 while
 *   the total is unknown
 */
gdouble
matrix_sync_progress_get_fraction(
	MatrixSyncProgress *self
){
	g_return_val_if_fail(MATRIX_IS_SYNC_PROGRESS(self), 0.0);
	if (self->total == 0)
		return 0.0;
	return (gdouble)MIN(self->loaded, self->total) / (gdouble)self->total;
}
