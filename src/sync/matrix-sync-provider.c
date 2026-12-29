/* matrix-sync-provider.c - the interface every sync implementation provides
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "sync/matrix-sync-private.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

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

/**
 * matrix_sync_mode_get_type:
 *
 * Registers #MatrixSyncMode.
 *
 * Returns: the #GType of #MatrixSyncMode
 */
GType
matrix_sync_mode_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_SYNC_MODE_AUTO, "MATRIX_SYNC_MODE_AUTO", "auto" },
		{ MATRIX_SYNC_MODE_SLIDING, "MATRIX_SYNC_MODE_SLIDING", "sliding" },
		{ MATRIX_SYNC_MODE_V2, "MATRIX_SYNC_MODE_V2", "v2" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixSyncMode"), values));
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
 * matrix_sync_provider_wake:
 * @self: a #MatrixSyncProvider
 *
 * Asks the server again now, from the same position: a request that waits
 * for news is made anew, and a wait after a failure ends.  Does nothing
 * while the provider is stopped, or while it works on an answer.
 * matrix_client_wake() does this and more; applications call that.
 */
void
matrix_sync_provider_wake(
	MatrixSyncProvider *self
){
	MatrixSyncProviderInterface *iface;

	g_return_if_fail(MATRIX_IS_SYNC_PROVIDER(self));
	iface = MATRIX_SYNC_PROVIDER_GET_IFACE(self);
	if (iface->wake != NULL)
		iface->wake(self);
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

/* ── Shared internals ────────────────────────────────────────────────── */

/*
 * matrix_sync_token_is_valid_internal:
 * A sync token from the network: non-empty, bounded, no control bytes
 * (it is echoed back in a query string and persisted).
 */
gboolean
matrix_sync_token_is_valid_internal(
	const gchar *token
){
	const gchar *p;

	if (token == NULL || *token == '\0' || strlen(token) > MATRIX_SYNC_MAX_TOKEN_LEN)
		return FALSE;
	for (p = token; *p != '\0'; p++)
		if ((guchar)*p < 0x20 || *p == 0x7f)
			return FALSE;
	return TRUE;
}

/*
 * matrix_sync_emit_e2ee_internal:
 * Hands a batch's end-to-end-encryption sections to the provider's
 * signals, in the order the E2EE layer needs them: device-list changes
 * (a batch may bring a new device's first message together with the news
 * of that device: with the message first, the list still passed for up
 * to date and the message for one from a device that does not exist),
 * to-device events (room keys must be in place before the batch's
 * timeline is decrypted), then one-time-key counts.  Every section is
 * optional and untrusted: malformed to-device events are skipped, user
 * ids are validated, counts must be non-negative integers.
 */
void
matrix_sync_emit_e2ee_internal(
	MatrixSyncProvider *provider,
	JsonArray          *to_device,
	JsonObject         *device_lists,
	JsonObject         *otk_counts,
	JsonNode           *fallback_types
){
	guint i;

	/* device_lists: changed / left user ids. */
	if (device_lists != NULL)
	{
		g_auto(GStrv) changed = NULL;
		g_auto(GStrv) left = NULL;

		changed = matrix_json_array_to_id_strv(matrix_json_get_array(device_lists, "changed"),
		                                       matrix_id_is_valid_user_id, MATRIX_SYNC_MAX_DEVICE_LIST);
		left = matrix_json_array_to_id_strv(matrix_json_get_array(device_lists, "left"),
		                                    matrix_id_is_valid_user_id, MATRIX_SYNC_MAX_DEVICE_LIST);
		if (changed[0] != NULL || left[0] != NULL)
			g_signal_emit_by_name(provider, "device-lists-changed", changed, left);
	}

	/*
	 * to_device: each event checked for shape, then handed on -- every
	 * one of them.  The server deletes what a batch carried once the
	 * batch's token is acknowledged, so an event skipped here is gone:
	 * a cap of 1000 lost the room keys and verification messages past it
	 * while the token committed (VENTURE #831).  The number is bounded
	 * by the response body cap; sliding sync also asks for at most
	 * MATRIX_SYNC_MAX_TO_DEVICE per batch.
	 */
	for (i = 0; to_device != NULL && i < json_array_get_length(to_device); i++)
	{
		JsonNode *element;
		JsonObject *event;
		const gchar *type;

		element = json_array_get_element(to_device, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		event = json_node_get_object(element);
		type = matrix_json_object_get_string(event, "type");
		if (type == NULL || *type == '\0' || strlen(type) > 255 ||
		    !matrix_id_is_valid_user_id(matrix_json_object_get_string(event, "sender")) ||
		    matrix_json_get_object(event, "content") == NULL)
		{
			g_debug("Skipping a malformed to-device event");
			continue;
		}
		g_signal_emit_by_name(provider, "to-device-event", event);
	}

	/* One-time key counts (non-negative integers only) and fallback keys. */
	if (otk_counts != NULL || fallback_types != NULL)
	{
		g_autoptr(JsonObject) clean = NULL;
		g_auto(GStrv) fallback = NULL;

		clean = json_object_new();
		if (otk_counts != NULL)
		{
			JsonObjectIter iter;
			const gchar *algorithm;
			JsonNode *value;

			json_object_iter_init(&iter, otk_counts);
			while (json_object_iter_next(&iter, &algorithm, &value))
			{
				gint64 n;

				if (strlen(algorithm) <= 255 && matrix_json_object_get_int(otk_counts, algorithm, &n) && n >= 0)
					json_object_set_int_member(clean, algorithm, n);
			}
		}
		if (fallback_types != NULL && JSON_NODE_HOLDS_ARRAY(fallback_types))
			fallback = matrix_json_array_to_id_strv(json_node_get_array(fallback_types), NULL, 100);
		g_signal_emit_by_name(provider, "one-time-keys-count", clean, fallback);
	}
}
