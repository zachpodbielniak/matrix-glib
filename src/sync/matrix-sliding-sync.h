/* matrix-sliding-sync.h - simplified sliding sync (MSC4186)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SLIDING_SYNC_H
#define MATRIX_SLIDING_SYNC_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "sync/matrix-sync-provider.h"
#include "client/matrix-client.h"

G_BEGIN_DECLS

/**
 * MATRIX_SLIDING_SYNC_FEATURE:
 *
 * The `/versions` unstable feature that advertises simplified sliding
 * sync.
 */
#define MATRIX_SLIDING_SYNC_FEATURE "org.matrix.simplified_msc3575"

/**
 * MATRIX_SLIDING_SYNC_THREAD_SUBSCRIPTIONS_FEATURE:
 *
 * The `/versions` unstable feature that advertises thread subscriptions
 * (MSC4306); only then is the MSC4308 extension requested.
 */
#define MATRIX_SLIDING_SYNC_THREAD_SUBSCRIPTIONS_FEATURE "org.matrix.msc4306"

/**
 * MATRIX_SLIDING_SYNC_PATH:
 *
 * The endpoint.
 */
#define MATRIX_SLIDING_SYNC_PATH "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync"

/**
 * MATRIX_SLIDING_SYNC_DEFAULT_TIMEOUT_MS:
 *
 * Default long-poll timeout (30 s).
 */
#define MATRIX_SLIDING_SYNC_DEFAULT_TIMEOUT_MS (30000)

/**
 * MATRIX_SLIDING_SYNC_MAX_BACKOFF_MS:
 *
 * Longest wait between failed requests (60 s).
 */
#define MATRIX_SLIDING_SYNC_MAX_BACKOFF_MS (60000)

/**
 * MATRIX_SLIDING_SYNC_MAX_LISTS:
 *
 * Most lists per connection (the server's own limit is 100).
 */
#define MATRIX_SLIDING_SYNC_MAX_LISTS (100)

/**
 * MATRIX_SLIDING_SYNC_DEFAULT_LIST:
 *
 * The name of the list matrix_sliding_sync_new() creates: every room by
 * recency, rooms 0-499.
 */
#define MATRIX_SLIDING_SYNC_DEFAULT_LIST "all"

/**
 * MATRIX_STORE_KEY_SLIDING_SYNC_POS:
 *
 * Store key of the committed `pos`.  The name changed once: the stores of
 * older releases can hold a room's newest events in front of a gap marker,
 * where a restore does not find them, and without a position the server
 * sends them again.
 */
#define MATRIX_STORE_KEY_SLIDING_SYNC_POS "matrix.sliding_sync.pos.2"

/**
 * MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE:
 *
 * Store key of the committed to-device `since` token.
 */
#define MATRIX_STORE_KEY_SLIDING_SYNC_TO_DEVICE "matrix.sliding_sync.to_device_since"

/**
 * MatrixTristate:
 * @MATRIX_TRISTATE_UNSET: no filter on this criterion
 * @MATRIX_TRISTATE_TRUE: only rooms that match
 * @MATRIX_TRISTATE_FALSE: only rooms that do not match
 *
 * A filter flag of a sliding sync list.
 */
typedef enum
{
	MATRIX_TRISTATE_UNSET,
	MATRIX_TRISTATE_TRUE,
	MATRIX_TRISTATE_FALSE
} MatrixTristate;

GType
matrix_tristate_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_TRISTATE (matrix_tristate_get_type ())

/**
 * MatrixSlidingSyncExtensions:
 * @MATRIX_SLIDING_SYNC_EXTENSION_NONE: no extension
 * @MATRIX_SLIDING_SYNC_EXTENSION_TO_DEVICE: to-device messages
 * @MATRIX_SLIDING_SYNC_EXTENSION_E2EE: device lists, one-time-key counts,
 *   fallback key types
 * @MATRIX_SLIDING_SYNC_EXTENSION_ACCOUNT_DATA: global and room account data
 * @MATRIX_SLIDING_SYNC_EXTENSION_RECEIPTS: read receipts
 * @MATRIX_SLIDING_SYNC_EXTENSION_TYPING: typing notifications
 * @MATRIX_SLIDING_SYNC_EXTENSION_THREAD_SUBSCRIPTIONS: thread
 *   subscriptions (MSC4308), requested only when the server advertises
 *   %MATRIX_SLIDING_SYNC_THREAD_SUBSCRIPTIONS_FEATURE
 *
 * Extensions requested on every sliding sync request.
 */
typedef enum
{
	MATRIX_SLIDING_SYNC_EXTENSION_NONE                 = 0,
	MATRIX_SLIDING_SYNC_EXTENSION_TO_DEVICE            = 1 << 0,
	MATRIX_SLIDING_SYNC_EXTENSION_E2EE                 = 1 << 1,
	MATRIX_SLIDING_SYNC_EXTENSION_ACCOUNT_DATA         = 1 << 2,
	MATRIX_SLIDING_SYNC_EXTENSION_RECEIPTS             = 1 << 3,
	MATRIX_SLIDING_SYNC_EXTENSION_TYPING               = 1 << 4,
	MATRIX_SLIDING_SYNC_EXTENSION_THREAD_SUBSCRIPTIONS = 1 << 5
} MatrixSlidingSyncExtensions;

GType
matrix_sliding_sync_extensions_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_SLIDING_SYNC_EXTENSIONS (matrix_sliding_sync_extensions_get_type ())

/* ── MatrixSlidingSyncList ───────────────────────────────────────────── */

#define MATRIX_TYPE_SLIDING_SYNC_LIST (matrix_sliding_sync_list_get_type ())

G_DECLARE_FINAL_TYPE(MatrixSlidingSyncList, matrix_sliding_sync_list, MATRIX, SLIDING_SYNC_LIST, GObject)

MatrixSlidingSyncList *
matrix_sliding_sync_list_new(
	const gchar *name
);

const gchar *
matrix_sliding_sync_list_get_name(
	MatrixSlidingSyncList *self
);

void
matrix_sliding_sync_list_add_range(
	MatrixSlidingSyncList *self,
	guint                  start,
	guint                  end
);

void
matrix_sliding_sync_list_clear_ranges(
	MatrixSlidingSyncList *self
);

void
matrix_sliding_sync_list_set_timeline_limit(
	MatrixSlidingSyncList *self,
	guint                  limit
);

guint
matrix_sliding_sync_list_get_timeline_limit(
	MatrixSlidingSyncList *self
);

void
matrix_sliding_sync_list_add_required_state(
	MatrixSlidingSyncList *self,
	const gchar           *event_type,
	const gchar           *state_key
);

void
matrix_sliding_sync_list_clear_required_state(
	MatrixSlidingSyncList *self
);

void
matrix_sliding_sync_list_set_filter_is_dm(
	MatrixSlidingSyncList *self,
	MatrixTristate         value
);

void
matrix_sliding_sync_list_set_filter_is_invite(
	MatrixSlidingSyncList *self,
	MatrixTristate         value
);

void
matrix_sliding_sync_list_set_filter_is_encrypted(
	MatrixSlidingSyncList *self,
	MatrixTristate         value
);

void
matrix_sliding_sync_list_set_filter_spaces(
	MatrixSlidingSyncList *self,
	const gchar * const   *spaces
);

void
matrix_sliding_sync_list_set_filter_room_types(
	MatrixSlidingSyncList *self,
	const gchar * const   *room_types
);

void
matrix_sliding_sync_list_set_filter_not_room_types(
	MatrixSlidingSyncList *self,
	const gchar * const   *room_types
);

void
matrix_sliding_sync_list_set_filter_not_tombstoned(
	MatrixSlidingSyncList *self,
	gboolean               not_tombstoned
);

guint
matrix_sliding_sync_list_get_count(
	MatrixSlidingSyncList *self
);

GListModel *
matrix_sliding_sync_list_get_rooms(
	MatrixSlidingSyncList *self
);

void
matrix_sliding_sync_list_set_growing(
	MatrixSlidingSyncList *self,
	guint                  first,
	guint                  batch
);

gboolean
matrix_sliding_sync_list_get_growing(
	MatrixSlidingSyncList *self
);

gboolean
matrix_sliding_sync_list_get_fully_loaded(
	MatrixSlidingSyncList *self
);

JsonObject *
matrix_sliding_sync_list_to_json(
	MatrixSlidingSyncList *self
);

/* ── MatrixSlidingSync ───────────────────────────────────────────────── */

#define MATRIX_TYPE_SLIDING_SYNC (matrix_sliding_sync_get_type ())

G_DECLARE_FINAL_TYPE(MatrixSlidingSync, matrix_sliding_sync, MATRIX, SLIDING_SYNC, GObject)

MatrixSlidingSync *
matrix_sliding_sync_new(
	MatrixClient *client
);

void
matrix_sliding_sync_add_list(
	MatrixSlidingSync     *self,
	MatrixSlidingSyncList *list
);

gboolean
matrix_sliding_sync_remove_list(
	MatrixSlidingSync *self,
	const gchar       *name
);

MatrixSlidingSyncList *
matrix_sliding_sync_get_list(
	MatrixSlidingSync *self,
	const gchar       *name
);

void
matrix_sliding_sync_subscribe_room(
	MatrixSlidingSync *self,
	const gchar       *room_id,
	guint              timeline_limit
);

void
matrix_sliding_sync_unsubscribe_room(
	MatrixSlidingSync *self,
	const gchar       *room_id
);

void
matrix_sliding_sync_set_extensions(
	MatrixSlidingSync          *self,
	MatrixSlidingSyncExtensions extensions
);

MatrixSlidingSyncExtensions
matrix_sliding_sync_get_extensions(
	MatrixSlidingSync *self
);

guint
matrix_sliding_sync_get_timeout_ms(
	MatrixSlidingSync *self
);

void
matrix_sliding_sync_set_timeout_ms(
	MatrixSlidingSync *self,
	guint              timeout_ms
);

guint
matrix_sliding_sync_get_backoff_ms(
	MatrixSlidingSync *self
);

void
matrix_sliding_sync_set_backoff_ms(
	MatrixSlidingSync *self,
	guint              backoff_ms
);

const gchar *
matrix_sliding_sync_get_pos(
	MatrixSlidingSync *self
);

const GError *
matrix_sliding_sync_get_last_error(
	MatrixSlidingSync *self
);

JsonObject *
matrix_sliding_sync_build_request(
	MatrixSlidingSync *self
);

G_END_DECLS

#endif /* MATRIX_SLIDING_SYNC_H */
