/* matrix-sync-provider.h - the interface every sync implementation provides
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_SYNC_PROVIDER_H
#define MATRIX_SYNC_PROVIDER_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/**
 * MatrixSyncState:
 * @MATRIX_SYNC_STATE_STOPPED: not syncing
 * @MATRIX_SYNC_STATE_INITIAL: the first sync (no stored token) is running
 * @MATRIX_SYNC_STATE_SYNCING: incremental syncs are running
 * @MATRIX_SYNC_STATE_ERROR: stopped by an error that needs the
 *   application (e.g. an invalid access token)
 * @MATRIX_SYNC_STATE_BACKOFF: waiting before retrying after a failure
 *
 * The state of a #MatrixSyncProvider.
 */
typedef enum
{
	MATRIX_SYNC_STATE_STOPPED,
	MATRIX_SYNC_STATE_INITIAL,
	MATRIX_SYNC_STATE_SYNCING,
	MATRIX_SYNC_STATE_ERROR,
	MATRIX_SYNC_STATE_BACKOFF
} MatrixSyncState;

GType
matrix_sync_state_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_SYNC_STATE (matrix_sync_state_get_type ())

/**
 * MatrixSyncMode:
 * @MATRIX_SYNC_MODE_AUTO: simplified sliding sync (MSC4186) when the
 *   homeserver advertises `org.matrix.simplified_msc3575` in
 *   `/versions`, sync v2 otherwise (and while the server's features are
 *   unknown)
 * @MATRIX_SYNC_MODE_SLIDING: always simplified sliding sync
 *   (#MatrixSlidingSync)
 * @MATRIX_SYNC_MODE_V2: always sync v2 (#MatrixSyncV2)
 *
 * Which #MatrixSyncProvider a #MatrixClient uses; see
 * matrix_client_set_sync_mode().
 */
typedef enum
{
	MATRIX_SYNC_MODE_AUTO,
	MATRIX_SYNC_MODE_SLIDING,
	MATRIX_SYNC_MODE_V2
} MatrixSyncMode;

GType
matrix_sync_mode_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_SYNC_MODE (matrix_sync_mode_get_type ())

#define MATRIX_TYPE_SYNC_PROVIDER (matrix_sync_provider_get_type ())

G_DECLARE_INTERFACE(MatrixSyncProvider, matrix_sync_provider, MATRIX, SYNC_PROVIDER, GObject)

/**
 * MatrixSyncProviderInterface:
 * @parent_iface: the parent interface
 * @start: implements matrix_sync_provider_start()
 * @stop: implements matrix_sync_provider_stop()
 * @get_state: implements matrix_sync_provider_get_state()
 * @wake: implements matrix_sync_provider_wake() (optional)
 *
 * A way of keeping the client in sync with the homeserver: sync v2
 * (#MatrixSyncV2) or simplified sliding sync (#MatrixSlidingSync, MSC4186).  Every
 * implementation feeds room data into the client and emits the
 * end-to-end-encryption signals (#MatrixSyncProvider::to-device-event,
 * #MatrixSyncProvider::device-lists-changed,
 * #MatrixSyncProvider::one-time-keys-count) before it commits a batch's
 * token, so the E2EE layer never loses a to-device message to a crash.
 */
struct _MatrixSyncProviderInterface
{
	GTypeInterface parent_iface;

	void (*start)(MatrixSyncProvider *self);
	void (*stop)(MatrixSyncProvider *self);
	MatrixSyncState (*get_state)(MatrixSyncProvider *self);
	void (*wake)(MatrixSyncProvider *self);
};

void
matrix_sync_provider_start(
	MatrixSyncProvider *self
);

void
matrix_sync_provider_stop(
	MatrixSyncProvider *self
);

void
matrix_sync_provider_wake(
	MatrixSyncProvider *self
);

MatrixSyncState
matrix_sync_provider_get_state(
	MatrixSyncProvider *self
);

G_END_DECLS

#endif /* MATRIX_SYNC_PROVIDER_H */
