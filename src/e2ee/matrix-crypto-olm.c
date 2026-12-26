/* matrix-crypto-olm.c - Olm sessions and encrypted to-device messages
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Outbound: a device without an Olm session gets one from a claimed
 * one-time (or fallback) key, but only after the claimed key's signature
 * verifies against the device's Ed25519 key, which itself came from a
 * signature-checked /keys/query.  The plaintext of every Olm message
 * carries sender, recipient, recipient_keys.ed25519 and keys.ed25519.
 *
 * Inbound (m.olm.v1.curve25519-aes-sha2):
 *   1. the envelope must hold a ciphertext for our Curve25519 key;
 *   2. existing sessions with the sender key are tried (a pre-key message
 *      that matches a session goes to that session only, so a replayed
 *      pre-key message cannot mint a second session); a pre-key message
 *      matching none creates an inbound session (consuming the one-time
 *      key, so the same pre-key message fails the second time);
 *   3. the decrypted payload must name the envelope's sender, us as
 *      recipient, our Ed25519 key as recipient_keys.ed25519, and an
 *      Ed25519 key in keys.ed25519 that equals the Ed25519 key of the
 *      device whose Curve25519 key established the session.  Any mismatch
 *      drops the message with a security warning;
 *   4. if the sender's device is not known, the (already decrypted)
 *      payload is held until the sender's device list has been fetched
 *      anew: a query sent after the message came.  A device that still
 *      does not appear is never trusted.
 * Decrypting uses up a key (a one-time key, a ratchet step) and the server
 * forgets the message once the sync that brought it is acknowledged, so
 * the payload is stored, sealed, in the same batch as the keys, and
 * removed once it has been acted on ("Held payloads" below).
 *
 * A normal message no session can decrypt, or a pre-key message for a
 * one-time key we no longer have, means the session is wedged: we start a
 * new session and send m.dummy, at most once an hour per sender key.
 */

#include "e2ee/matrix-crypto-machine-private.h"

#include <string.h>

void
matrix_olm_entry_free(
	gpointer data
){
	MatrixOlmEntry *entry;

	entry = data;
	g_clear_object(&entry->session);
	g_free(entry->session_id);
	g_free(entry->sender_key);
	g_free(entry);
}

/* ── Persistence ─────────────────────────────────────────────────────── */

static void
save_olm(
	MatrixCryptoMachine *self,
	MatrixOlmEntry      *entry
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) record = NULL;
	g_autofree gchar *id = NULL;
	gchar *pickle;

	/* A provisional session is stored once its device is known. */
	if (entry->provisional)
		return;
	pickle = matrix_olm_session_pickle(entry->session, self->pickle_key, &error);
	if (pickle == NULL)
	{
		g_warning("E2EE: could not pickle an Olm session: %s", error->message);
		return;
	}
	record = json_object_new();
	json_object_set_string_member(record, "pickle", pickle);
	matrix_secure_free_string(pickle);
	json_object_set_int_member(record, "created", entry->created_ms);
	json_object_set_int_member(record, "last_used", entry->last_used_ms);
	id = matrix_e2ee_pair_key(entry->sender_key, entry->session_id);
	matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_OLM, id, record);
}

static gint
compare_last_used(
	gconstpointer a,
	gconstpointer b
){
	const MatrixOlmEntry *ea;
	const MatrixOlmEntry *eb;

	/* Most recently used first. */
	ea = *(const MatrixOlmEntry * const *)a;
	eb = *(const MatrixOlmEntry * const *)b;
	if (ea->last_used_ms != eb->last_used_ms)
		return ea->last_used_ms > eb->last_used_ms ? -1 : 1;
	if (ea->created_ms != eb->created_ms)
		return ea->created_ms > eb->created_ms ? -1 : 1;
	return 0;
}

/*
 * The time of a use that happens now, of a session with @list's sender:
 * later than every other in it, whatever the clock says.  A clock set
 * back made the session just used the oldest one, the first to go.
 */
static gint64
use_time(
	GPtrArray *list
){
	gint64 now;
	guint i;

	now = g_get_real_time() / 1000;
	for (i = 0; list != NULL && i < list->len; i++)
	{
		const MatrixOlmEntry *entry = g_ptr_array_index(list, i);

		if (entry->last_used_ms >= now && entry->last_used_ms < G_MAXINT64)
			now = entry->last_used_ms + 1;
	}
	return now;
}

/* Adds a session (taking @session); evicts the least recently used one
 * beyond the per-sender cap. */
static MatrixOlmEntry *
add_session(
	MatrixCryptoMachine *self,
	const gchar         *sender_key,
	MatrixOlmSession    *session,
	gboolean             persist
){
	GPtrArray *list;
	MatrixOlmEntry *entry;
	gint64 now;

	list = g_hash_table_lookup(self->olm, sender_key);
	if (list == NULL)
	{
		list = g_ptr_array_new_with_free_func(matrix_olm_entry_free);
		g_hash_table_insert(self->olm, g_strdup(sender_key), list);
	}
	now = use_time(list);
	entry = g_new0(MatrixOlmEntry, 1);
	entry->session = session;
	entry->session_id = matrix_olm_session_get_session_id(session);
	entry->sender_key = g_strdup(sender_key);
	entry->created_ms = now;
	entry->last_used_ms = now;
	g_ptr_array_add(list, entry);
	g_ptr_array_sort(list, compare_last_used);
	while (list->len > MATRIX_E2EE_MAX_OLM_PER_SENDER)
	{
		MatrixOlmEntry *old;
		g_autofree gchar *id = NULL;

		old = g_ptr_array_index(list, list->len - 1);
		id = matrix_e2ee_pair_key(old->sender_key, old->session_id);
		matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_OLM, id, NULL);
		g_ptr_array_remove_index(list, list->len - 1);
	}
	if (persist)
		save_olm(self, entry);
	return entry;
}

/*
 * Provisional sessions (VENTURE #831).  A pre-key message makes a new
 * inbound session before anything says who sent it: the sender key in
 * the envelope is the sender's word, and the fallback key can be used
 * any number of times.  Every such message used to create a session and
 * persist it, so a flood of pre-key messages under made-up sender keys
 * grew the session table and the store without bound.  A session whose
 * sender key belongs to no device we know is now provisional: kept in
 * memory, stored only with the payloads held for it (which are bounded
 * and go when the payload does), and at most
 * MATRIX_E2EE_MAX_PROVISIONAL_OLM sender keys of them (the oldest goes
 * first).  It becomes an ordinary, stored session the moment a payload
 * over it is bound to a known device (olm_promote()), and is dropped at
 * once when its sender says the device does not exist.
 */

/* Forgets @sender_key's provisional sessions. */
static void
olm_drop_provisional(
	MatrixCryptoMachine *self,
	const gchar         *sender_key
){
	GPtrArray *list;
	GList *link;
	guint i;

	link = g_queue_find_custom(&self->olm_provisional, sender_key, (GCompareFunc)g_strcmp0);
	if (link != NULL)
	{
		g_free(link->data);
		g_queue_delete_link(&self->olm_provisional, link);
	}
	list = g_hash_table_lookup(self->olm, sender_key);
	if (list == NULL)
		return;
	for (i = list->len; i > 0; i--)
	{
		MatrixOlmEntry *entry;

		entry = g_ptr_array_index(list, i - 1);
		if (entry->provisional)
			g_ptr_array_remove_index(list, i - 1);
	}
	if (list->len == 0)
		g_hash_table_remove(self->olm, sender_key);
}

/* Records @sender_key as holding provisional sessions, evicting the oldest
 * such key past the bound. */
static void
olm_note_provisional(
	MatrixCryptoMachine *self,
	const gchar         *sender_key
){
	if (g_queue_find_custom(&self->olm_provisional, sender_key, (GCompareFunc)g_strcmp0) != NULL)
		return;
	g_queue_push_tail(&self->olm_provisional, g_strdup(sender_key));
	while (g_queue_get_length(&self->olm_provisional) > MATRIX_E2EE_MAX_PROVISIONAL_OLM)
	{
		g_autofree gchar *oldest = NULL;

		oldest = g_strdup(g_queue_peek_head(&self->olm_provisional));
		olm_drop_provisional(self, oldest);
	}
}

/* A payload over @sender_key was bound to a known device: its
 * provisional sessions become ordinary ones and are stored. */
static void
olm_promote(
	MatrixCryptoMachine *self,
	const gchar         *sender_key
){
	GPtrArray *list;
	GList *link;
	guint i;

	link = g_queue_find_custom(&self->olm_provisional, sender_key, (GCompareFunc)g_strcmp0);
	if (link == NULL)
		return;
	g_free(link->data);
	g_queue_delete_link(&self->olm_provisional, link);
	list = g_hash_table_lookup(self->olm, sender_key);
	for (i = 0; list != NULL && i < list->len; i++)
	{
		MatrixOlmEntry *entry;

		entry = g_ptr_array_index(list, i);
		if (!entry->provisional)
			continue;
		entry->provisional = FALSE;
		save_olm(self, entry);
	}
}

/* Installs every persisted Olm session, read and unpickled on the
 * store's thread (matrix-crypto-restore.c). */
void
matrix_crypto_machine_restore_olm_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *olm
){
	guint i;

	for (i = 0; olm != NULL && i < olm->len; i++)
	{
		MatrixCryptoLoaded *loaded = g_ptr_array_index(olm, i);
		JsonObject *record = loaded->record;
		g_auto(GStrv) parts = NULL;
		MatrixOlmEntry *entry;
		gint64 ts;

		parts = g_strsplit(loaded->id, "|", 2);
		if (parts[0] == NULL || parts[1] == NULL || loaded->session == NULL)
			continue;
		entry = add_session(self, parts[0], MATRIX_OLM_SESSION(g_steal_pointer(&loaded->session)), FALSE);
		if (matrix_json_object_get_int(record, "created", &ts))
			entry->created_ms = ts;
		if (matrix_json_object_get_int(record, "last_used", &ts))
			entry->last_used_ms = ts;
		g_ptr_array_sort(g_hash_table_lookup(self->olm, parts[0]), compare_last_used);
	}
}

gboolean
matrix_crypto_machine_has_olm_session_internal(
	MatrixCryptoMachine *self,
	const gchar         *curve25519
){
	GPtrArray *list;

	list = g_hash_table_lookup(self->olm, curve25519);
	return list != NULL && list->len > 0;
}

/* ── Claiming one-time keys ──────────────────────────────────────────── */

typedef struct
{
	GPtrArray *devices;   /* MatrixDevice* (refs) this task claims for */
	gboolean   force;     /* even if a session exists (unwedging) */
	guint      waiting;   /* own request + claims of others awaited */
	GError    *error;     /* of the first request that failed */
} ClaimData;

static void
claim_data_free(
	gpointer data
){
	ClaimData *cd;

	cd = data;
	g_ptr_array_unref(cd->devices);
	g_clear_error(&cd->error);
	g_free(cd);
}

/* One awaited claim finished, with @error when its request failed: whoever
 * waited for somebody else's claim has no session either, and must not take
 * it for a device without keys.  Completes @task when nothing is left.
 * Consumes one reference to @task. */
static void
claim_release(
	GTask        *task,
	const GError *error
){
	ClaimData *cd;

	cd = g_task_get_task_data(task);
	if (error != NULL && cd->error == NULL)
		cd->error = g_error_copy(error);
	if (cd->waiting > 0 && --cd->waiting == 0)
	{
		if (cd->error != NULL)
			g_task_return_error(task, g_steal_pointer(&cd->error));
		else
			g_task_return_boolean(task, TRUE);
	}
	g_object_unref(task);
}

/* Creates an outbound session from one claimed key object, after
 * verifying its signature by @device. */
static gboolean
session_from_claimed_key(
	MatrixCryptoMachine *self,
	MatrixDevice        *device,
	const gchar         *key_id,
	JsonObject          *key_object,
	GError             **error
){
	g_autofree gchar *ed_id = NULL;
	MatrixOlmSession *session;
	const gchar *key;

	if (!g_str_has_prefix(key_id, MATRIX_SIGNED_CURVE25519 ":"))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Claimed key of the wrong algorithm");
		return FALSE;
	}
	key = matrix_json_object_get_string(key_object, "key");
	if (key == NULL || strlen(key) != 43)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed claimed key");
		return FALSE;
	}

	/* The one-time key must be signed by the device we claimed it for. */
	ed_id = g_strconcat("ed25519:", device->device_id, NULL);
	if (!matrix_e2ee_verify_json_signature(self->provider, key_object, device->user_id, ed_id, device->ed25519,
	                                       error))
	{
		g_prefix_error(error, "One-time key signature: ");
		return FALSE;
	}
	session = matrix_olm_account_create_outbound_session(self->account, device->curve25519, key, error);
	if (session == NULL)
		return FALSE;
	add_session(self, device->curve25519, session, TRUE);
	return TRUE;
}

/* Notes for each server of @cd's devices whether it answered the claim.
 * Whether one is silent is kept with its users. */
static void
note_claimed_servers(
	MatrixCryptoMachine *self,
	ClaimData           *cd,
	JsonObject          *response,
	JsonObject          *otks
){
	g_autoptr(GHashTable) failed = g_hash_table_new(NULL, NULL);
	g_autoptr(GHashTable) seen = g_hash_table_new(g_str_hash, g_str_equal);
	guint pass;
	guint i;

	/* 1. a server failed when it did for one of them; 2. note it once,
	 * and save every user whose record says otherwise */
	for (pass = 0; pass < 2; pass++)
	{
		g_autoptr(GHashTable) was = g_hash_table_new(NULL, NULL);

		g_hash_table_remove_all(seen);
		for (i = 0; i < cd->devices->len; i++)
		{
			MatrixDevice *device = g_ptr_array_index(cd->devices, i);
			MatrixUserDevices *user;

			user = matrix_crypto_machine_lookup_user_internal(self, device->user_id);
			if (user == NULL || !g_hash_table_add(seen, device->user_id))
				continue;
			if (pass == 0)
			{
				if (matrix_e2ee_server_failed(response, device->user_id) &&
				    matrix_json_get_object(otks, device->user_id) == NULL)
					g_hash_table_add(failed, user->server);
				continue;
			}
			if (!g_hash_table_contains(was, user->server))
			{
				g_hash_table_insert(was, user->server, GINT_TO_POINTER(user->server->silent));
				matrix_server_state_claimed_internal(user->server,
				                                     !g_hash_table_contains(failed, user->server));
				if (!user->server->silent)
					matrix_crypto_machine_server_alive_internal(self, device->user_id);
			}
			if (GPOINTER_TO_INT(g_hash_table_lookup(was, user->server)) != user->server->silent)
				matrix_crypto_machine_save_user_internal(self, user);
		}
	}
}

/* Notes which devices of @cd were not given a key although their server
 * answered: they are known to have none to give.  They are claimed from
 * with every message all the same (they may have uploaded some since),
 * but a claim that fails does not hold up the room for them. */
static void
note_keyless_devices(
	MatrixCryptoMachine *self,
	ClaimData           *cd
){
	guint i;

	for (i = 0; i < cd->devices->len; i++)
	{
		MatrixDevice *device = g_ptr_array_index(cd->devices, i);
		MatrixUserDevices *user;
		gboolean keyless;

		user = matrix_crypto_machine_lookup_user_internal(self, device->user_id);
		if (user == NULL)
			continue;
		keyless = !matrix_crypto_machine_has_olm_session_internal(self, device->curve25519);
		if (keyless == device->keyless || (keyless && user->server->silent))
			continue;
		device->keyless = keyless;
		matrix_crypto_machine_save_user_internal(self, user);
	}
}

static void
on_keys_claimed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GPtrArray) waiters = NULL;
	GError *error;
	ClaimData *cd;
	JsonObject *otks;
	guint i;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	cd = g_task_get_task_data(task);
	error = NULL;

	/* Whoever waits on these devices is released after we are done. */
	waiters = g_ptr_array_new();
	for (i = 0; i < cd->devices->len; i++)
	{
		MatrixDevice *device;
		g_autofree gchar *pair = NULL;
		gpointer stolen_key;
		gpointer stolen;

		device = g_ptr_array_index(cd->devices, i);
		pair = matrix_e2ee_pair_key(device->user_id, device->device_id);
		if (g_hash_table_steal_extended(self->claiming, pair, &stolen_key, &stolen))
		{
			GPtrArray *list;
			guint j;

			g_free(stolen_key);
			list = stolen;
			for (j = 0; j < list->len; j++)
				g_ptr_array_add(waiters, g_ptr_array_index(list, j));
			g_ptr_array_free(list, TRUE);
		}
	}
	root = matrix_crypto_machine_request_finish_passing_internal(self, result, &error);
	if (root == NULL)
		goto done;

	otks = matrix_json_get_object(json_node_get_object(root), "one_time_keys");
	note_claimed_servers(self, cd, json_node_get_object(root), otks);
	for (i = 0; otks != NULL && i < cd->devices->len; i++)
	{
		MatrixDevice *device;
		JsonObject *keys;
		JsonObjectIter iter;
		const gchar *key_id;
		JsonNode *value;

		device = g_ptr_array_index(cd->devices, i);
		keys = matrix_json_get_object(matrix_json_get_object(otks, device->user_id), device->device_id);
		if (keys == NULL)
			continue;
		json_object_iter_init(&iter, keys);
		while (json_object_iter_next(&iter, &key_id, &value))
		{
			g_autoptr(GError) local_error = NULL;

			if (!JSON_NODE_HOLDS_OBJECT(value))
				continue;
			if (!session_from_claimed_key(self, device, key_id, json_node_get_object(value), &local_error))
			{
				g_autofree gchar *msg = NULL;

				msg = g_strdup_printf("Refused a one-time key of %s/%s: %s", device->user_id, device->device_id,
				                      local_error->message);
				matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_SIGNATURE, msg);
			}
			else
			{
				MatrixUserDevices *user;

				user = matrix_crypto_machine_lookup_user_internal(self, device->user_id);
				if (user != NULL)
					user->server->useful = TRUE;
			}
			break;   /* exactly one key per device was asked for */
		}
	}
	note_keyless_devices(self, cd);

done:
	for (i = 0; i < waiters->len; i++)
		claim_release(g_ptr_array_index(waiters, i), error);
	claim_release(task, error);
	g_clear_error(&error);
}

/* Claims keys and creates sessions for @devices (refs taken).  Fails when
 * a request failed: then nobody knows whether a device without a session
 * has keys.  After a success such a device has none to give
 * (MatrixDevice.keyless), or its server did not answer
 * (MatrixServerState), and is left out until it is due again. */
static void
claim_sessions(
	MatrixCryptoMachine *self,
	GPtrArray           *devices,
	gboolean             force,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	ClaimData *cd;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *wanted;
	guint i;

	task = g_task_new(self, cancellable, callback, user_data);
	cd = g_new0(ClaimData, 1);
	cd->devices = g_ptr_array_new_with_free_func(g_object_unref);
	cd->force = force;
	g_task_set_task_data(task, cd, claim_data_free);

	wanted = json_object_new();
	for (i = 0; devices != NULL && i < devices->len; i++)
	{
		MatrixDevice *device;
		MatrixUserDevices *user;
		JsonObject *per_user;
		g_autofree gchar *pair = NULL;

		device = g_ptr_array_index(devices, i);
		if (device->deleted || device->curve25519 == NULL ||
		    (g_strcmp0(device->user_id, self->user_id) == 0 && g_strcmp0(device->device_id, self->device_id) == 0))
			continue;
		if (!force && matrix_crypto_machine_has_olm_session_internal(self, device->curve25519))
		{
			device->keyless = FALSE;   /* it wrote to us: reachable */
			continue;
		}
		user = matrix_crypto_machine_lookup_user_internal(self, device->user_id);
		if (!force && user != NULL && !matrix_server_state_claim_due_internal(user->server))
			continue;
		pair = matrix_e2ee_pair_key(device->user_id, device->device_id);
		if (g_hash_table_contains(self->claiming, pair))
		{
			/* Already being claimed: wait for that claim instead of
			 * using a second one-time key. */
			GPtrArray *list;

			list = g_hash_table_lookup(self->claiming, pair);
			g_ptr_array_add(list, g_object_ref(task));
			cd->waiting++;
			continue;
		}
		g_hash_table_insert(self->claiming, g_steal_pointer(&pair), g_ptr_array_new());
		per_user = matrix_json_get_object(wanted, device->user_id);
		if (per_user == NULL)
		{
			per_user = json_object_new();
			json_object_set_object_member(wanted, device->user_id, per_user);
		}
		json_object_set_string_member(per_user, device->device_id, MATRIX_SIGNED_CURVE25519);
		g_ptr_array_add(cd->devices, g_object_ref(device));
	}
	if (cd->devices->len == 0)
	{
		json_object_unref(wanted);
		if (cd->waiting == 0)
			g_task_return_boolean(task, TRUE);
		/* Else the claims we wait on hold their own references. */
		g_object_unref(task);
		return;
	}
	cd->waiting++;
	body = json_object_new();
	json_object_set_object_member(body, "one_time_keys", wanted);
	json_object_set_int_member(body, "timeout", 10000);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	matrix_crypto_machine_request_internal(self, "POST", "/_matrix/client/v3/keys/claim", NULL, node,
	                                       on_keys_claimed, task);
}

/* Makes sure every device in @devices has an Olm session, where there is a
 * key to make one from (see claim_sessions()). */
void
matrix_crypto_machine_ensure_olm_async_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *devices,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	claim_sessions(self, devices, FALSE, cancellable, callback, user_data);
}

gboolean
matrix_crypto_machine_ensure_olm_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Encrypting ──────────────────────────────────────────────────────── */

/* Olm-encrypts {type, content} for @device; returns the m.room.encrypted
 * to-device content.  Needs an existing session. */
JsonObject *
matrix_crypto_machine_olm_encrypt_internal(
	MatrixCryptoMachine *self,
	MatrixDevice        *device,
	const gchar         *event_type,
	JsonObject          *content,
	GError             **error
){
	g_autoptr(JsonObject) payload = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autofree gchar *json = NULL;
	JsonObject *keys;
	JsonObject *ciphertext;
	JsonObject *entry_json;
	JsonObject *out;
	MatrixOlmEntry *entry;
	GPtrArray *list;
	gchar *body;
	guint message_type;

	list = g_hash_table_lookup(self->olm, device->curve25519);
	if (list == NULL || list->len == 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "No Olm session with the device");
		return NULL;
	}
	entry = g_ptr_array_index(list, 0);

	/* The payload binds sender, recipient and both Ed25519 keys. */
	payload = json_object_new();
	json_object_set_string_member(payload, "type", event_type);
	json_object_set_object_member(payload, "content", json_object_ref(content));
	json_object_set_string_member(payload, "sender", self->user_id);
	json_object_set_string_member(payload, "sender_device", self->device_id);
	keys = json_object_new();
	json_object_set_string_member(keys, "ed25519", self->ed25519);
	json_object_set_object_member(payload, "keys", keys);
	json_object_set_string_member(payload, "recipient", device->user_id);
	keys = json_object_new();
	json_object_set_string_member(keys, "ed25519", device->ed25519);
	json_object_set_object_member(payload, "recipient_keys", keys);
	json = matrix_json_object_to_string(payload);
	plaintext = matrix_secure_bytes_new(json, strlen(json));
	matrix_secure_wipe(json, strlen(json));

	body = matrix_olm_session_encrypt(entry->session, plaintext, &message_type, error);
	if (body == NULL)
		return NULL;
	entry->last_used_ms = use_time(g_hash_table_lookup(self->olm, entry->sender_key));
	save_olm(self, entry);

	out = json_object_new();
	json_object_set_string_member(out, "algorithm", MATRIX_OLM_ALGORITHM);
	json_object_set_string_member(out, "sender_key", self->curve25519);
	ciphertext = json_object_new();
	entry_json = json_object_new();
	json_object_set_int_member(entry_json, "type", message_type);
	json_object_set_string_member(entry_json, "body", body);
	g_free(body);
	json_object_set_object_member(ciphertext, device->curve25519, entry_json);
	json_object_set_object_member(out, "ciphertext", ciphertext);
	return out;
}

typedef struct
{
	GPtrArray  *devices;
	GPtrArray  *unreached;   /* those there was no session with */
	gchar      *event_type;
	JsonObject *content;
} SendOlmData;

static void
send_olm_data_free(
	gpointer data
){
	SendOlmData *sd;

	sd = data;
	g_ptr_array_unref(sd->devices);
	g_ptr_array_unref(sd->unreached);
	g_free(sd->event_type);
	matrix_e2ee_json_wipe_object(sd->content);
	json_object_unref(sd->content);
	g_free(sd);
}

static void
on_olm_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	if (matrix_crypto_machine_send_to_device_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_task_return_boolean(task, TRUE);
	else
		g_task_return_error(task, error);
}

static void
on_olm_ready_for_send(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	SendOlmData *sd;
	g_autoptr(JsonObject) messages = NULL;
	g_autoptr(GError) error = NULL;
	guint i;
	guint sent;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	sd = g_task_get_task_data(task);
	if (!matrix_crypto_machine_ensure_olm_finish_internal(self, result, &error))
		g_debug("E2EE: claiming one-time keys failed: %s", error->message);

	messages = json_object_new();
	sent = 0;
	for (i = 0; i < sd->devices->len; i++)
	{
		g_autoptr(GError) local_error = NULL;
		MatrixDevice *device;
		JsonObject *encrypted;
		JsonObject *per_user;

		device = g_ptr_array_index(sd->devices, i);
		encrypted = matrix_crypto_machine_olm_encrypt_internal(self, device, sd->event_type, sd->content,
		                                                       &local_error);
		if (encrypted == NULL)
		{
			g_ptr_array_add(sd->unreached, g_object_ref(device));
			continue;
		}
		per_user = matrix_json_get_object(messages, device->user_id);
		if (per_user == NULL)
		{
			per_user = json_object_new();
			json_object_set_object_member(messages, device->user_id, per_user);
		}
		json_object_set_object_member(per_user, device->device_id, encrypted);
		sent++;
	}
	if (sent == 0)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY, "No Olm session with any target device%s%s",
		                        error != NULL ? ": " : "", error != NULL ? error->message : "");
		g_object_unref(task);
		return;
	}
	matrix_crypto_machine_send_to_device_internal(self, "m.room.encrypted", messages, on_olm_sent, task);
}

/* Sends {type, content} Olm-encrypted to each of @devices, establishing
 * sessions where needed. */
void
matrix_crypto_machine_send_olm_async_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *devices,
	const gchar         *event_type,
	JsonObject          *content,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	SendOlmData *sd;
	guint i;

	task = g_task_new(self, NULL, callback, user_data);
	sd = g_new0(SendOlmData, 1);
	sd->devices = g_ptr_array_new_with_free_func(g_object_unref);
	sd->unreached = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; i < devices->len; i++)
		g_ptr_array_add(sd->devices, g_object_ref(g_ptr_array_index(devices, i)));
	sd->event_type = g_strdup(event_type);
	/* A private copy: callers may wipe theirs at once. */
	sd->content = matrix_e2ee_json_deep_copy(content);
	g_task_set_task_data(task, sd, send_olm_data_free);
	matrix_crypto_machine_ensure_olm_async_internal(self, sd->devices, NULL, on_olm_ready_for_send, task);
}

/* The devices the message of @result did not go to, of a send that
 * succeeded for the others: there was no session with them. */
GPtrArray *
matrix_crypto_machine_send_olm_unreached_internal(
	GAsyncResult *result
){
	SendOlmData *sd;

	sd = g_task_get_task_data(G_TASK(result));
	return sd->unreached;
}

gboolean
matrix_crypto_machine_send_olm_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Unwedging ───────────────────────────────────────────────────────── */

/* The unwedging of @sender_key did not go out: the next message that does
 * not decrypt may try again soon, not in an hour. */
static void
unwedge_failed(
	MatrixCryptoMachine *self,
	const gchar         *sender_key
){
	gint64 *last;

	last = g_hash_table_lookup(self->unwedged, sender_key);
	if (last != NULL)
		*last = g_get_real_time() / 1000 - MATRIX_E2EE_UNWEDGE_INTERVAL_MS + MATRIX_E2EE_UNWEDGE_RETRY_MS;
}

static void
on_dummy_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixDevice) device = NULL;
	g_autoptr(GError) error = NULL;

	device = user_data;
	if (!matrix_crypto_machine_send_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
	{
		g_debug("E2EE: could not send m.dummy: %s", error->message);
		unwedge_failed(MATRIX_CRYPTO_MACHINE(source), device->curve25519);
	}
}

static void
on_unwedge_claimed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(MatrixDevice) device = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GPtrArray) devices = NULL;
	g_autoptr(JsonObject) content = NULL;

	self = MATRIX_CRYPTO_MACHINE(source);
	device = user_data;
	if (!g_task_propagate_boolean(G_TASK(result), &error))
	{
		g_debug("E2EE: could not claim a key to unwedge a session: %s", error->message);
		unwedge_failed(self, device->curve25519);
		return;
	}
	devices = g_ptr_array_new();
	g_ptr_array_add(devices, device);
	content = json_object_new();
	matrix_crypto_machine_send_olm_async_internal(self, devices, "m.dummy", content, on_dummy_sent,
	                                              g_object_ref(device));
}

/* A session with @sender/@sender_key is wedged: start a fresh one and
 * send m.dummy, at most once per interval per sender key. */
static void
unwedge(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key
){
	MatrixDevice *device;
	gint64 *last;
	gint64 now;
	g_autoptr(GPtrArray) devices = NULL;

	now = g_get_real_time() / 1000;
	last = g_hash_table_lookup(self->unwedged, sender_key);
	if (last != NULL && now - *last < MATRIX_E2EE_UNWEDGE_INTERVAL_MS)
		return;
	device = matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key);
	if (device == NULL)
		return;
	last = g_new(gint64, 1);
	*last = now;
	g_hash_table_replace(self->unwedged, g_strdup(sender_key), last);
	devices = g_ptr_array_new();
	g_ptr_array_add(devices, device);
	claim_sessions(self, devices, TRUE, NULL, on_unwedge_claimed, g_object_ref(device));
}

/* ── Decrypting ──────────────────────────────────────────────────────── */

/* Tries every session with @sender_key; creates one from a pre-key
 * message that matches none.  Returns the plaintext or NULL.  @wedged: the
 * sender uses a session we do not have, so it has to be given another.
 * @used: the entry it came over (owned by the table). */
static GBytes *
olm_decrypt(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key,
	guint                message_type,
	const gchar         *body,
	gboolean            *wedged,
	MatrixOlmEntry     **used,
	GError             **error
){
	GPtrArray *list;
	MatrixOlmSession *session;
	MatrixOlmEntry *created;
	GBytes *plaintext;
	gboolean provisional;
	guint i;

	*wedged = FALSE;
	*used = NULL;
	list = g_hash_table_lookup(self->olm, sender_key);

	/* 1. A pre-key message belongs to the one session it matches. */
	if (message_type == 0 && list != NULL)
	{
		for (i = 0; i < list->len; i++)
		{
			MatrixOlmEntry *entry;
			gboolean matches;

			entry = g_ptr_array_index(list, i);
			matches = FALSE;
			if (!matrix_olm_session_matches_prekey(entry->session, body, &matches, NULL) || !matches)
				continue;
			plaintext = matrix_olm_session_decrypt(entry->session, message_type, body, error);
			if (plaintext != NULL)
			{
				*used = entry;
				entry->last_used_ms = use_time(list);
				save_olm(self, entry);
				g_ptr_array_sort(list, compare_last_used);
			}
			return plaintext;
		}
	}

	/* 2. A normal message: any existing session may hold its chain. */
	if (message_type == 1)
	{
		for (i = 0; list != NULL && i < list->len; i++)
		{
			MatrixOlmEntry *entry;

			entry = g_ptr_array_index(list, i);
			plaintext = matrix_olm_session_decrypt(entry->session, message_type, body, NULL);
			if (plaintext != NULL)
			{
				*used = entry;
				entry->last_used_ms = use_time(list);
				save_olm(self, entry);
				g_ptr_array_sort(list, compare_last_used);
				return plaintext;
			}
		}
		*wedged = TRUE;
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "No Olm session could decrypt the message");
		return NULL;
	}

	/* 3. A new pre-key message: new inbound session (consumes the OTK). */
	session = matrix_olm_account_create_inbound_session(self->account, sender_key, body, &plaintext, error);
	if (session == NULL)
	{
		/* The sender goes on with this session, for a one-time key we no
		 * longer have (a store put back from a copy, a crash before the
		 * key was used here), and its later messages are pre-key messages
		 * too until it hears from us: only a new session ends that. */
		*wedged = TRUE;
		return NULL;
	}
	provisional = matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key) == NULL;
	created = add_session(self, sender_key, session, !provisional);
	created->provisional = provisional;
	if (provisional)
		olm_note_provisional(self, sender_key);
	*used = created;
	if (!matrix_crypto_machine_save_account_internal(self, NULL))
		g_warning("E2EE: could not persist the account after using a one-time key");
	return plaintext;
}

/* Dispatches a verified Olm payload. */
static void
dispatch_payload(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	MatrixDevice        *device,
	const gchar         *sender_key,
	JsonObject          *payload
){
	const gchar *type;
	JsonObject *content;

	type = matrix_json_object_get_string(payload, "type");
	content = matrix_json_get_object(payload, "content");
	if (strcmp(type, "m.room_key") == 0 || strcmp(type, "m.forwarded_room_key") == 0)
		matrix_crypto_machine_handle_room_key_internal(self, sender, device, sender_key, type, content);
	else if (strcmp(type, "m.secret.send") == 0)
		matrix_crypto_machine_handle_secret_send_internal(self, sender, device, content);
	else if (g_str_has_prefix(type, "m.key.verification."))
		/* bound to the Olm sender: a flow pinned to another device
		 * refuses it */
		matrix_crypto_machine_handle_verification_internal(self, sender, device->device_id, type, content,
		                                                   NULL, NULL, 0);
	else if (content != NULL && strcmp(type, "m.dummy") != 0 && strcmp(type, "m.room_key_request") != 0 &&
	         strcmp(type, "m.room_key.withheld") != 0 && strcmp(type, "m.secret.request") != 0 &&
	         strcmp(type, "m.room.encrypted") != 0 && strlen(type) <= 255)
		/* An application message (MatrixRTC media keys, ...): surfaced
		 * with the checked sender device. */
		matrix_crypto_machine_emit_to_device_decrypted_internal(self, sender, device, type, content);
	/* m.dummy: nothing to do. */
}

/* Checks the payload's claimed Ed25519 key against @device and
 * dispatches; anything that does not match is dropped. */
static void
check_and_dispatch(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key,
	JsonObject          *payload,
	MatrixDevice        *device
){
	const gchar *claimed_ed25519;

	claimed_ed25519 = matrix_json_object_get_string(matrix_json_get_object(payload, "keys"), "ed25519");
	/* Public keys: a plain comparison is fine (and length-safe). */
	if (device->ed25519 == NULL || claimed_ed25519 == NULL || g_strcmp0(device->ed25519, claimed_ed25519) != 0 ||
	    g_strcmp0(device->curve25519, sender_key) != 0)
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "Dropped an Olm message whose Ed25519 key does not "
		                                                "match the sending device");
		return;
	}
	/* MSC3814: a dehydrated device never sends; anything claiming to come
	 * from one is dropped. */
	if (device->dehydrated)
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "Dropped an Olm message from a dehydrated device");
		return;
	}
	olm_promote(self, sender_key);
	dispatch_payload(self, sender, device, sender_key, payload);
}

/* ── Held payloads ───────────────────────────────────────────────────── */

/*
 * Every decrypted payload is held from the moment it is decrypted until it
 * has been acted on: at once when its device is known, after the sender's
 * list was fetched when it is not.  The record in memory:
 *
 *   sender, sender_key   as in the envelope (checked against the payload)
 *   payload              the decrypted payload; absent when the message did
 *                        not decrypt and the session with a device not known
 *                        yet needs unwedging
 *   asked                self->query_seq when it came: only a later query
 *                        can say that the device does not exist
 *   received             when it came (ms): it is not held for ever
 *   id                   its MATRIX_E2EE_KIND_HELD record, when it has one
 *
 * The stored record is {sender, sender_key, received, sealed[, pickle]}: the payload
 * sealed with the pickle key (AES-CTR and HMAC, bound to the id, sender and
 * sender key) and, for a payload over a provisional session, that session's
 * pickle.  Ids are numbers of one length, so they list oldest first.
 */

/* What a sealed payload is bound to. */
static gchar *
held_name(
	const gchar *id,
	const gchar *sender,
	const gchar *sender_key
){
	return g_strjoin("|", MATRIX_E2EE_KIND_HELD, id, sender, sender_key, NULL);
}

/* Removes @held's stored record, then wipes and frees it. */
static void
held_free(
	MatrixCryptoMachine *self,
	JsonObject          *held
){
	const gchar *id;

	id = matrix_json_object_get_string(held, "id");
	if (id != NULL)
		matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_HELD, id, NULL);
	matrix_e2ee_json_wipe_object(held);
	json_object_unref(held);
}

/* Stores @held, whose payload is @plaintext and came over @entry (NULL: over
 * a session that is not ours, see matrix_crypto_machine_hold_payload_internal()). */
static void
held_save(
	MatrixCryptoMachine *self,
	JsonObject          *held,
	GBytes              *plaintext,
	MatrixOlmEntry      *entry
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) record = NULL;
	g_autofree gchar *id = NULL;
	g_autofree gchar *name = NULL;
	const gchar *sender;
	const gchar *sender_key;
	JsonObject *sealed;

	if (matrix_crypto_machine_get_store_internal(self) == NULL)
		return;
	sender = matrix_json_object_get_string(held, "sender");
	sender_key = matrix_json_object_get_string(held, "sender_key");
	id = g_strdup_printf("%020" G_GUINT64_FORMAT, self->held_seq + 1);
	name = held_name(id, sender, sender_key);
	sealed = matrix_secret_storage_encrypt(self->pickle_key, name, plaintext, &error);
	if (sealed == NULL)
	{
		g_warning("E2EE: could not seal a held message: %s", error->message);
		return;
	}
	record = json_object_new();
	json_object_set_string_member(record, "sender", sender);
	json_object_set_string_member(record, "sender_key", sender_key);
	json_object_set_int_member(record, "received", json_object_get_int_member(held, "received"));
	json_object_set_object_member(record, "sealed", sealed);
	if (entry != NULL && entry->provisional)
	{
		gchar *pickle;

		pickle = matrix_olm_session_pickle(entry->session, self->pickle_key, &error);
		if (pickle == NULL)
		{
			g_warning("E2EE: could not pickle an Olm session: %s", error->message);
			return;
		}
		json_object_set_string_member(record, "pickle", pickle);
		matrix_secure_free_string(pickle);
	}
	if (!matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_HELD, id, record))
		return;
	self->held_seq++;
	json_object_set_string_member(held, "id", id);
}

/*
 * matrix_crypto_held_open_internal:
 *
 * Opens the payload of the stored held record @id.  Works on nothing but
 * its arguments: it runs on the store's thread.
 *
 * Returns: (transfer full) (nullable): the payload, or %NULL with @error
 *   set for a record that was changed or does not belong to @pickle_key
 */
JsonObject *
matrix_crypto_held_open_internal(
	GBytes      *pickle_key,
	const gchar *id,
	JsonObject  *record,
	GError     **error
){
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *name = NULL;
	const gchar *sender;
	const gchar *sender_key;
	JsonObject *sealed;
	JsonObject *payload;
	gconstpointer data;
	gsize len;

	sender = matrix_json_object_get_string(record, "sender");
	sender_key = matrix_json_object_get_string(record, "sender_key");
	sealed = matrix_json_get_object(record, "sealed");
	if (sender == NULL || sender_key == NULL || sealed == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed held message");
		return NULL;
	}
	name = held_name(id, sender, sender_key);
	plaintext = matrix_secret_storage_decrypt(pickle_key, name, sealed, error);
	if (plaintext == NULL)
		return NULL;
	data = g_bytes_get_data(plaintext, &len);
	node = matrix_json_parse_object(data, len, error);
	if (node == NULL)
		return NULL;
	payload = json_node_get_object(node);
	/* checked before it was stored; dispatching relies on them */
	if (matrix_json_object_get_string(payload, "type") == NULL || matrix_json_get_object(payload, "content") == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed held message");
		return NULL;
	}
	return json_object_ref(payload);
}

/* Installs the payloads (and provisional sessions) that were not acted on
 * when the process ended; they are looked at once the machine is ready. */
void
matrix_crypto_machine_restore_held_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *held
){
	guint i;

	for (i = 0; held != NULL && i < held->len; i++)
	{
		MatrixCryptoLoaded *loaded = g_ptr_array_index(held, i);
		g_autofree gchar *session_id = NULL;
		const gchar *sender_key;
		JsonObject *record;
		GPtrArray *list;
		gboolean known;
		gint64 received;
		guint64 seq;
		guint j;

		sender_key = matrix_json_object_get_string(loaded->record, "sender_key");
		seq = g_ascii_strtoull(loaded->id, NULL, 10);
		self->held_seq = MAX(self->held_seq, seq);
		record = json_object_new();
		json_object_set_string_member(record, "sender", matrix_json_object_get_string(loaded->record, "sender"));
		json_object_set_string_member(record, "sender_key", sender_key);
		json_object_set_object_member(record, "payload",
		                              json_object_ref(matrix_json_get_object(loaded->record, "payload")));
		json_object_remove_member(loaded->record, "payload");
		json_object_set_int_member(record, "asked", 0);
		if (!matrix_json_object_get_int(loaded->record, "received", &received))
			received = 0;
		json_object_set_int_member(record, "received", received);
		json_object_set_string_member(record, "id", loaded->id);
		g_queue_push_tail(&self->pending_to_device, record);

		if (loaded->session == NULL)
			continue;
		/* The session as it was when this payload came: a later record of
		 * it is newer, and one stored for good is newer than them all. */
		session_id = matrix_olm_session_get_session_id(MATRIX_OLM_SESSION(loaded->session));
		list = g_hash_table_lookup(self->olm, sender_key);
		known = FALSE;
		for (j = 0; list != NULL && j < list->len; j++)
		{
			MatrixOlmEntry *entry = g_ptr_array_index(list, j);

			if (g_strcmp0(entry->session_id, session_id) != 0)
				continue;
			known = TRUE;
			if (entry->provisional)
				g_set_object(&entry->session, MATRIX_OLM_SESSION(loaded->session));
			break;
		}
		if (known)
			continue;
		add_session(self, sender_key, MATRIX_OLM_SESSION(g_steal_pointer(&loaded->session)),
		            FALSE)->provisional = TRUE;
		olm_note_provisional(self, sender_key);
	}
}

/*
 * Marks @sender's device list, which may pass for up to date, as one to
 * ask for: a device of theirs we have never heard of wrote to us.  The
 * server may have told us about it in the same sync, or not yet.  Anybody
 * can send such messages, any number of them, so nothing is sent here:
 * after the sync batch one query names everybody who is due.  A list is
 * due this way at most once per MATRIX_E2EE_QUERY_RETRY_US, and not while
 * a query about it is on its way; what that one brings is looked at, and
 * when it may have been sent before the device existed another follows.
 *
 * @arrived: a message just came, so their server is there and is not
 * waited for much longer.  A payload that is only still held says nothing
 * of the kind.
 */
static void
want_fresh_list(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	gboolean             arrived
){
	const gchar *users[2];
	MatrixUserDevices *user;
	gint64 now;

	users[0] = sender;
	users[1] = NULL;
	matrix_crypto_machine_track_users_internal(self, users);
	user = matrix_crypto_machine_lookup_user_internal(self, sender);
	if (user == NULL || user->querying > 0)
		return;
	now = matrix_e2ee_monotonic_us();
	if (!user->outdated)
	{
		user->outdated = TRUE;
		user->serial++;
		if (user->unlisted_us != 0 && now - user->unlisted_us < MATRIX_E2EE_QUERY_RETRY_US)
			user->query_retry_us = user->unlisted_us + MATRIX_E2EE_QUERY_RETRY_US;
		else
			user->unlisted_us = now;
	}
	else if (arrived)
		user->query_retry_us = MIN(user->query_retry_us, now + MATRIX_E2EE_QUERY_RETRY_US);
}

/* A record of @sender and @sender_key, @payload (nullable) with it. */
static JsonObject *
held_new(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key,
	JsonObject          *payload
){
	JsonObject *held;

	held = json_object_new();
	json_object_set_string_member(held, "sender", sender);
	json_object_set_string_member(held, "sender_key", sender_key);
	json_object_set_int_member(held, "asked", (gint64)self->query_seq);
	json_object_set_int_member(held, "received", matrix_e2ee_real_ms());
	if (payload != NULL)
		json_object_set_object_member(held, "payload", json_object_ref(payload));
	return held;
}

/* The number of entries @held (a record of ours) has in @counts by @name. */
static guint
count_of(
	GHashTable  *counts,
	const gchar *name
){
	return GPOINTER_TO_UINT(g_hash_table_lookup(counts, name));
}

/* The server part of @user_id. */
static const gchar *
server_of(
	const gchar *user_id
){
	const gchar *colon = strchr(user_id, ':');

	return colon != NULL ? colon + 1 : "";
}

/*
 * Makes room for one more entry of @sender.  Holding costs a sender
 * nothing, so nobody may push out what somebody else sent by sending more:
 * a sender has at most half the room, and when all of it is taken the
 * oldest entry goes of the sender with the most, on the server with the
 * most (users of a server of one's own cost nothing either).
 */
static void
make_room(
	MatrixCryptoMachine *self,
	const gchar         *sender
){
	for (;;)
	{
		g_autoptr(GHashTable) senders = g_hash_table_new(g_str_hash, g_str_equal);
		g_autoptr(GHashTable) servers = g_hash_table_new(g_str_hash, g_str_equal);
		GList *victim = NULL;
		GList *link;
		gboolean own;

		for (link = self->pending_to_device.head; link != NULL; link = link->next)
		{
			const gchar *user = matrix_json_object_get_string(link->data, "sender");
			const gchar *server = server_of(user);

			g_hash_table_insert(senders, (gpointer)user, GUINT_TO_POINTER(count_of(senders, user) + 1));
			g_hash_table_insert(servers, (gpointer)server, GUINT_TO_POINTER(count_of(servers, server) + 1));
		}
		own = count_of(senders, sender) >= MATRIX_E2EE_MAX_PENDING_TO_DEVICE / 2;
		if (!own && g_queue_get_length(&self->pending_to_device) < MATRIX_E2EE_MAX_PENDING_TO_DEVICE)
			return;
		for (link = self->pending_to_device.head; link != NULL; link = link->next)
		{
			const gchar *user = matrix_json_object_get_string(link->data, "sender");
			const gchar *most;

			if (own && strcmp(user, sender) != 0)
				continue;
			if (victim == NULL)
			{
				victim = link;
				continue;
			}
			most = matrix_json_object_get_string(victim->data, "sender");
			if (count_of(servers, server_of(user)) > count_of(servers, server_of(most)) ||
			    (strcmp(server_of(user), server_of(most)) == 0 &&
			     count_of(senders, user) > count_of(senders, most)))
				victim = link;
		}
		if (victim == NULL)
			return;   /* nothing is held */
		held_free(self, victim->data);
		g_queue_delete_link(&self->pending_to_device, victim);
	}
}

/* Queues @held (taken) until its sender's devices are known. */
static void
hold(
	MatrixCryptoMachine *self,
	JsonObject          *held
){
	const gchar *sender = matrix_json_object_get_string(held, "sender");

	make_room(self, sender);
	g_queue_push_tail(&self->pending_to_device, held);
	want_fresh_list(self, sender, TRUE);
}

/*
 * matrix_crypto_machine_hold_payload_internal:
 *
 * Holds the checked @payload of a message to our dehydrated device, which
 * @sender_key of @sender sent, until that device is known, and stores it:
 * it is treated as one that came over sync from then on.
 */
void
matrix_crypto_machine_hold_payload_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key,
	JsonObject          *payload
){
	g_autoptr(GBytes) plaintext = NULL;
	JsonObject *copy;
	JsonObject *held;
	gchar *json;

	json = matrix_json_object_to_string(payload);
	plaintext = matrix_secure_bytes_new(json, strlen(json));
	matrix_secure_free_string(json);
	/* the caller wipes its own */
	copy = matrix_e2ee_json_deep_copy(payload);
	held = held_new(self, sender, sender_key, copy);
	json_object_unref(copy);
	held_save(self, held, plaintext, NULL);
	hold(self, held);
}

/* A message of @sender_key did not decrypt: gives the device a new session,
 * now or once it is known. */
static void
unwedge_or_hold(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key
){
	GList *link;
	guint n = 0;

	if (matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key) != NULL)
	{
		unwedge(self, sender, sender_key);
		return;
	}
	/* These cost their sender nothing: they never push out a payload, one
	 * per key does, and nobody has many. */
	if (g_queue_get_length(&self->pending_to_device) >= MATRIX_E2EE_MAX_PENDING_TO_DEVICE / 2)
		return;
	for (link = self->pending_to_device.head; link != NULL; link = link->next)
	{
		if (json_object_has_member(link->data, "payload") ||
		    g_strcmp0(matrix_json_object_get_string(link->data, "sender"), sender) != 0)
			continue;
		if (++n >= MATRIX_E2EE_MAX_PENDING_WEDGED ||
		    g_strcmp0(matrix_json_object_get_string(link->data, "sender_key"), sender_key) == 0)
			return;
	}
	hold(self, held_new(self, sender, sender_key, NULL));
}

/* Whether @held was asked about: a query sent after it came brought its
 * sender's list. */
static gboolean
held_answered(
	MatrixCryptoMachine *self,
	JsonObject          *held
){
	MatrixUserDevices *user;
	gint64 asked;

	user = matrix_crypto_machine_lookup_user_internal(self, matrix_json_object_get_string(held, "sender"));
	if (!matrix_json_object_get_int(held, "asked", &asked))
		asked = 0;
	return user != NULL && user->listed_seq > (guint64)asked;
}

/*
 * Whether @held was held long enough.  A list without the device is no
 * proof that there is none: the server may have answered from an old copy
 * and says "changed" a moment later.  So it is kept a little longer, and
 * looked at when the next list comes.  One whose sender's server never
 * answers goes after a day.
 */
static gboolean
held_expired(
	MatrixCryptoMachine *self,
	JsonObject          *held
){
	gint64 received;
	gint64 age;

	if (!matrix_json_object_get_int(held, "received", &received))
		received = 0;
	age = matrix_e2ee_real_ms() - received;
	if (age < 0)
	{
		/* the clock was set back: counted from now */
		json_object_set_int_member(held, "received", matrix_e2ee_real_ms());
		return FALSE;
	}
	return age >= (held_answered(self, held) ? MATRIX_E2EE_HELD_UNLISTED_MS : MATRIX_E2EE_HELD_MAX_MS);
}

/* Gives up on @held (taken). */
static void
held_drop(
	MatrixCryptoMachine *self,
	JsonObject          *held
){
	if (json_object_has_member(held, "payload"))
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                held_answered(self, held) ?
		                                                "Dropped an Olm message from a device its sender "
		                                                "does not list" :
		                                                "Dropped an Olm message whose sender's devices could "
		                                                "not be asked for");
		olm_drop_provisional(self, matrix_json_object_get_string(held, "sender_key"));
	}
	held_free(self, held);
}

/* Drops what was held long enough (after a sync batch). */
void
matrix_crypto_machine_expire_held_internal(
	MatrixCryptoMachine *self
){
	GQueue still;
	JsonObject *held;

	/* a warning runs the application's code, which may come back here */
	g_queue_init(&still);
	while ((held = g_queue_pop_head(&self->pending_to_device)) != NULL)
	{
		if (held_expired(self, held))
			held_drop(self, held);
		else
			g_queue_push_tail(&still, held);
	}
	while ((held = g_queue_pop_tail(&still)) != NULL)
		g_queue_push_head(&self->pending_to_device, held);
}

/* Looks at what is held again, after a device list update. */
void
matrix_crypto_machine_process_pending_to_device_internal(
	MatrixCryptoMachine *self
){
	g_autoptr(GPtrArray) ask = NULL;
	GQueue still;
	JsonObject *held;
	guint i;

	ask = g_ptr_array_new_with_free_func(g_free);
	g_queue_init(&still);
	while ((held = g_queue_pop_head(&self->pending_to_device)) != NULL)
	{
		const gchar *sender;
		const gchar *sender_key;
		JsonObject *payload;
		MatrixDevice *device;

		sender = matrix_json_object_get_string(held, "sender");
		sender_key = matrix_json_object_get_string(held, "sender_key");
		payload = matrix_json_get_object(held, "payload");
		device = matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key);
		if (device == NULL && !held_expired(self, held))
		{
			g_queue_push_tail(&still, held);
			if (!held_answered(self, held))
				g_ptr_array_add(ask, g_strdup(sender));
			continue;
		}
		if (device == NULL)
		{
			held_drop(self, held);
			continue;
		}
		if (payload != NULL)
			check_and_dispatch(self, sender, sender_key, payload, device);
		else
			unwedge(self, sender, sender_key);
		held_free(self, held);
	}
	while ((held = g_queue_pop_tail(&still)) != NULL)
		g_queue_push_head(&self->pending_to_device, held);
	for (i = 0; i < ask->len; i++)
		want_fresh_list(self, g_ptr_array_index(ask, i), FALSE);
	if (ask->len > 0)
		matrix_crypto_machine_query_outdated_internal(self);
}

/*
 * Decrypts an Olm message and checks what it says about itself.
 *
 * Returns: (transfer full) (nullable): the held record of the payload,
 *   stored together with the keys that decrypting it used up; or %NULL,
 *   with @wedged telling whether the sender needs a new session, and
 *   @warning set to what is wrong with a message that did decrypt
 */
static JsonObject *
open_olm_message(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key,
	guint                message_type,
	const gchar         *body,
	gboolean            *wedged,
	const gchar        **warning,
	MatrixError         *warning_code
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *payload;
	JsonObject *held;
	MatrixOlmEntry *entry;
	const gchar *recipient_ed25519;
	gconstpointer data;
	gsize len;

	*warning = NULL;
	plaintext = olm_decrypt(self, sender, sender_key, message_type, body, wedged, &entry, &error);
	if (plaintext == NULL)
	{
		g_debug("E2EE: Olm decryption failed: %s", error->message);
		return NULL;
	}
	data = g_bytes_get_data(plaintext, &len);
	if (len > MATRIX_E2EE_MAX_PLAINTEXT)
		return NULL;
	node = matrix_json_parse_object(data, len, &error);
	if (node == NULL)
	{
		*warning = "Dropped an Olm message with a malformed payload";
		*warning_code = MATRIX_ERROR_PROTOCOL;
		return NULL;
	}
	payload = json_node_get_object(node);

	/* The payload must bind exactly this sender and us. */
	recipient_ed25519 = matrix_json_object_get_string(matrix_json_get_object(payload, "recipient_keys"), "ed25519");
	if (g_strcmp0(matrix_json_object_get_string(payload, "sender"), sender) != 0 ||
	    g_strcmp0(matrix_json_object_get_string(payload, "recipient"), self->user_id) != 0 ||
	    recipient_ed25519 == NULL || g_strcmp0(recipient_ed25519, self->ed25519) != 0 ||
	    matrix_json_object_get_string(matrix_json_get_object(payload, "keys"), "ed25519") == NULL ||
	    matrix_json_object_get_string(payload, "type") == NULL || matrix_json_get_object(payload, "content") == NULL)
	{
		*warning = "Dropped an Olm message whose sender, recipient or keys do not match";
		*warning_code = MATRIX_ERROR_UNTRUSTED;
		matrix_json_wipe(node);
		return NULL;
	}
	held = held_new(self, sender, sender_key, payload);
	held_save(self, held, plaintext, entry);
	return held;
}

/* Handles an m.room.encrypted to-device event. */
void
matrix_crypto_machine_handle_olm_event_internal(
	MatrixCryptoMachine *self,
	JsonObject          *event
){
	JsonObject *content;
	JsonObject *mine;
	JsonObject *held;
	const gchar *sender;
	const gchar *sender_key;
	const gchar *body;
	const gchar *warning;
	MatrixError warning_code;
	gint64 message_type;
	gboolean batched;
	gboolean wedged;
	MatrixDevice *device;

	sender = matrix_json_object_get_string(event, "sender");
	content = matrix_json_get_object(event, "content");

	/* 1. Envelope. */
	if (g_strcmp0(matrix_json_object_get_string(content, "algorithm"), MATRIX_OLM_ALGORITHM) != 0)
		return;
	sender_key = matrix_json_object_get_string(content, "sender_key");
	mine = matrix_json_get_object(matrix_json_get_object(content, "ciphertext"), self->curve25519);
	body = mine != NULL ? matrix_json_object_get_string(mine, "body") : NULL;
	if (sender_key == NULL || strlen(sender_key) != 43 || body == NULL ||
	    strlen(body) > MATRIX_E2EE_MAX_PLAINTEXT * 2 || !matrix_json_object_get_int(mine, "type", &message_type) ||
	    (message_type != 0 && message_type != 1))
	{
		g_debug("E2EE: ignoring a malformed or foreign Olm message");
		return;
	}
	if (strcmp(sender_key, self->curve25519) == 0)
		return;
	matrix_crypto_machine_server_alive_internal(self, sender);

	/* 2. and 3. Decrypt and check, everything that writes in one batch:
	 * the used one-time key, the session and the payload are on disk
	 * together or not at all, and then the server still has the message.
	 * A store without batches, or one in a batch already, writes them in
	 * this order.  Nothing here runs anybody else's code. */
	batched = matrix_crypto_machine_begin_batch_internal(self);
	warning_code = MATRIX_ERROR_FAILED;
	held = open_olm_message(self, sender, sender_key, (guint)message_type, body, &wedged, &warning, &warning_code);
	if (batched)
		matrix_crypto_machine_commit_batch_internal(self);
	if (held == NULL)
	{
		if (warning != NULL)
			matrix_crypto_machine_security_warning_internal(self, warning_code, warning);
		if (wedged)
			unwedge_or_hold(self, sender, sender_key);
		return;
	}

	/* 4. Bind to the sender's device; wait for it if it is not known. */
	device = matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key);
	if (device == NULL)
	{
		hold(self, held);
		return;
	}
	check_and_dispatch(self, sender, sender_key, matrix_json_get_object(held, "payload"), device);
	held_free(self, held);
}
