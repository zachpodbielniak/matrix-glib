/* matrix-sync-provider.c - the interface every sync implementation provides
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

/**
 * matrix_sync_state_get_type:
 *
 * Registers #MatrixSyncState.
 *
 * Returns: the #GType of #MatrixSyncState
 */
GType
matrix_sync_state_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_SYNC_STATE_STOPPED, "MATRIX_SYNC_STATE_STOPPED", "stopped" },
		{ MATRIX_SYNC_STATE_INITIAL, "MATRIX_SYNC_STATE_INITIAL", "initial" },
		{ MATRIX_SYNC_STATE_SYNCING, "MATRIX_SYNC_STATE_SYNCING", "syncing" },
		{ MATRIX_SYNC_STATE_ERROR, "MATRIX_SYNC_STATE_ERROR", "error" },
		{ MATRIX_SYNC_STATE_BACKOFF, "MATRIX_SYNC_STATE_BACKOFF", "backoff" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixSyncState"), values));
	return (GType)type_id;
}

G_DEFINE_INTERFACE(MatrixSyncProvider, matrix_sync_provider, G_TYPE_OBJECT)

static void
matrix_sync_provider_default_init(
	MatrixSyncProviderInterface *iface
){
	/**
	 * MatrixSyncProvider:state:
	 *
	 * The current #MatrixSyncState.
	 */
	g_object_interface_install_property(iface,
		g_param_spec_enum("state", NULL, NULL, MATRIX_TYPE_SYNC_STATE, MATRIX_SYNC_STATE_STOPPED,
		                  G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY));

	/**
	 * MatrixSyncProvider::to-device-event:
	 * @self: the provider
	 * @event: the to-device event (`type`, `sender`, `content`); untrusted
	 *
	 * Emitted for every to-device event of a batch, before the batch's
	 * token is committed.  Encrypted ones are for the E2EE layer.
	 */
	g_signal_new("to-device-event", G_TYPE_FROM_INTERFACE(iface), G_SIGNAL_RUN_LAST, 0,
	             NULL, NULL, NULL, G_TYPE_NONE, 1, JSON_TYPE_OBJECT);

	/**
	 * MatrixSyncProvider::device-lists-changed:
	 * @self: the provider
	 * @changed: users whose device lists changed
	 * @left: users we no longer share an encrypted room with
	 *
	 * Emitted with the batch's `device_lists`.
	 */
	g_signal_new("device-lists-changed", G_TYPE_FROM_INTERFACE(iface), G_SIGNAL_RUN_LAST, 0,
	             NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRV, G_TYPE_STRV);

	/**
	 * MatrixSyncProvider::one-time-keys-count:
	 * @self: the provider
	 * @counts: `device_one_time_keys_count` (algorithm to count)
	 * @unused_fallback_key_types: (nullable): the unused fallback key
	 *   algorithms, or %NULL when the server did not say
	 *
	 * Emitted when a batch reports key counts.
	 */
	g_signal_new("one-time-keys-count", G_TYPE_FROM_INTERFACE(iface), G_SIGNAL_RUN_LAST, 0,
	             NULL, NULL, NULL, G_TYPE_NONE, 2, JSON_TYPE_OBJECT, G_TYPE_STRV);

	/**
	 * MatrixSyncProvider::synced:
	 * @self: the provider
	 * @initial: whether this was the initial sync
	 *
	 * Emitted after a batch was processed and its token committed.
	 */
	g_signal_new("synced", G_TYPE_FROM_INTERFACE(iface), G_SIGNAL_RUN_LAST, 0,
	             NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_BOOLEAN);
}

/**
 * matrix_sync_provider_start:
 * @self: a #MatrixSyncProvider
 *
 * Starts syncing (a no-op if already running).
 */
void
matrix_sync_provider_start(
	MatrixSyncProvider *self
){
	MatrixSyncProviderInterface *iface;

	g_return_if_fail(MATRIX_IS_SYNC_PROVIDER(self));
	iface = MATRIX_SYNC_PROVIDER_GET_IFACE(self);
	if (iface->start == NULL)
	{
		g_critical("%s does not implement MatrixSyncProvider.start", G_OBJECT_TYPE_NAME(self));
		return;
	}
	iface->start(self);
}

/**
 * matrix_sync_provider_stop:
 * @self: a #MatrixSyncProvider
 *
 * Stops syncing; a request in flight is cancelled and its result
 * discarded (its token is not committed).
 */
void
matrix_sync_provider_stop(
	MatrixSyncProvider *self
){
	MatrixSyncProviderInterface *iface;

	g_return_if_fail(MATRIX_IS_SYNC_PROVIDER(self));
	iface = MATRIX_SYNC_PROVIDER_GET_IFACE(self);
	if (iface->stop == NULL)
	{
		g_critical("%s does not implement MatrixSyncProvider.stop", G_OBJECT_TYPE_NAME(self));
		return;
	}
	iface->stop(self);
}

/**
 * matrix_sync_provider_get_state:
 * @self: a #MatrixSyncProvider
 *
 * Returns: the current state
 */
MatrixSyncState
matrix_sync_provider_get_state(
	MatrixSyncProvider *self
){
	MatrixSyncProviderInterface *iface;

	g_return_val_if_fail(MATRIX_IS_SYNC_PROVIDER(self), MATRIX_SYNC_STATE_STOPPED);
	iface = MATRIX_SYNC_PROVIDER_GET_IFACE(self);
	if (iface->get_state == NULL)
	{
		g_critical("%s does not implement MatrixSyncProvider.get_state", G_OBJECT_TYPE_NAME(self));
		return MATRIX_SYNC_STATE_STOPPED;
	}
	return iface->get_state(self);
}
