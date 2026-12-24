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
 *   4. if the sender's device is not known yet, the (already decrypted)
 *      payload is held in memory until the device list is fetched; a
 *      device that still does not appear is never trusted.
 * A normal message no session can decrypt means the session is wedged:
 * we start a new session and send m.dummy, at most once an hour per
 * sender key.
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
 * memory, never stored, and at most MATRIX_E2EE_MAX_PROVISIONAL_OLM
 * sender keys of them (the oldest goes first).  It becomes an ordinary,
 * stored session the moment a payload over it is bound to a known
 * device (olm_promote()), and is dropped at once when its sender says
 * the device does not exist.
 */

/* Forgets @sender_key's provisional sessions (never stored, so memory only). */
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
	GError    *error;     /* of the own request */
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

/* One awaited claim finished; completes @task when nothing is left.
 * Consumes one reference to @task. */
static void
claim_release(
	GTask *task
){
	ClaimData *cd;

	cd = g_task_get_task_data(task);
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
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		cd->error = error;
		goto done;
	}

	otks = matrix_json_get_object(json_node_get_object(root), "one_time_keys");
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
			break;   /* exactly one key per device was asked for */
		}
	}

done:
	for (i = 0; i < waiters->len; i++)
		claim_release(g_ptr_array_index(waiters, i));
	claim_release(task);
}

/* Claims keys and creates sessions for @devices (refs taken).  Devices
 * that end up without a session are simply skipped by the callers. */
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
		JsonObject *per_user;
		g_autofree gchar *pair = NULL;

		device = g_ptr_array_index(devices, i);
		if (device->deleted || device->curve25519 == NULL ||
		    (g_strcmp0(device->user_id, self->user_id) == 0 && g_strcmp0(device->device_id, self->device_id) == 0))
			continue;
		if (!force && matrix_crypto_machine_has_olm_session_internal(self, device->curve25519))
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

/* Makes sure every device in @devices has an Olm session (best effort). */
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
			continue;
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
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY, "No Olm session with any target device");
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
	for (i = 0; i < devices->len; i++)
		g_ptr_array_add(sd->devices, g_object_ref(g_ptr_array_index(devices, i)));
	sd->event_type = g_strdup(event_type);
	/* A private copy: callers may wipe theirs at once. */
	sd->content = matrix_e2ee_json_deep_copy(content);
	g_task_set_task_data(task, sd, send_olm_data_free);
	matrix_crypto_machine_ensure_olm_async_internal(self, sd->devices, NULL, on_olm_ready_for_send, task);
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

static void
on_dummy_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_send_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: could not send m.dummy: %s", error->message);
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
		return;
	devices = g_ptr_array_new();
	g_ptr_array_add(devices, device);
	content = json_object_new();
	matrix_crypto_machine_send_olm_async_internal(self, devices, "m.dummy", content, on_dummy_sent, NULL);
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
 * message that matches none.  Returns the plaintext or NULL. */
static GBytes *
olm_decrypt(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key,
	guint                message_type,
	const gchar         *body,
	gboolean            *wedged,
	GError             **error
){
	GPtrArray *list;
	MatrixOlmSession *session;
	MatrixOlmEntry *created;
	GBytes *plaintext;
	gboolean provisional;
	guint i;

	*wedged = FALSE;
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
		return NULL;
	provisional = matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key) == NULL;
	created = add_session(self, sender_key, session, !provisional);
	created->provisional = provisional;
	if (provisional)
		olm_note_provisional(self, sender_key);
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

/* Holds a decrypted payload until the sender's devices are known. */
static void
hold_payload(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key,
	JsonObject          *payload
){
	JsonObject *held;
	const gchar *users[2];
	MatrixUserDevices *user;

	while (g_queue_get_length(&self->pending_to_device) >= MATRIX_E2EE_MAX_PENDING_TO_DEVICE)
	{
		JsonObject *dropped;

		dropped = g_queue_pop_head(&self->pending_to_device);
		matrix_e2ee_json_wipe_object(dropped);
		json_object_unref(dropped);
	}
	held = json_object_new();
	json_object_set_string_member(held, "sender", sender);
	json_object_set_string_member(held, "sender_key", sender_key);
	json_object_set_object_member(held, "payload", json_object_ref(payload));
	g_queue_push_tail(&self->pending_to_device, held);

	/* Make sure the sender is queried. */
	users[0] = sender;
	users[1] = NULL;
	matrix_crypto_machine_track_users_internal(self, users);
	/* they were just heard from: no long wait for their server */
	user = matrix_crypto_machine_lookup_user_internal(self, sender);
	if (user != NULL)
		user->query_retry_us = MIN(user->query_retry_us, g_get_monotonic_time() + MATRIX_E2EE_QUERY_RETRY_US);
	matrix_crypto_machine_query_outdated_internal(self);
}

/* Re-checks held payloads after a device list update. */
void
matrix_crypto_machine_process_pending_to_device_internal(
	MatrixCryptoMachine *self
){
	GQueue still;
	JsonObject *held;

	g_queue_init(&still);
	while ((held = g_queue_pop_head(&self->pending_to_device)) != NULL)
	{
		const gchar *sender;
		const gchar *sender_key;
		MatrixDevice *device;
		MatrixUserDevices *user;

		sender = matrix_json_object_get_string(held, "sender");
		sender_key = matrix_json_object_get_string(held, "sender_key");
		device = matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key);
		user = matrix_crypto_machine_lookup_user_internal(self, sender);
		if (device != NULL)
			check_and_dispatch(self, sender, sender_key, matrix_json_get_object(held, "payload"), device);
		else if (user != NULL && user->outdated)
		{
			g_queue_push_tail(&still, held);
			continue;
		}
		else
			matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
			                                                "Dropped an Olm message from a device its sender "
			                                                "does not list");
		matrix_e2ee_json_wipe_object(held);
		json_object_unref(held);
	}
	self->pending_to_device = still;
}

/* Handles an m.room.encrypted to-device event. */
void
matrix_crypto_machine_handle_olm_event_internal(
	MatrixCryptoMachine *self,
	JsonObject          *event
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *content;
	JsonObject *mine;
	JsonObject *payload;
	const gchar *sender;
	const gchar *sender_key;
	const gchar *body;
	const gchar *recipient_ed25519;
	gconstpointer data;
	gsize len;
	gint64 message_type;
	gboolean wedged;
	MatrixDevice *device;
	MatrixUserDevices *user;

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

	/* 2. Decrypt. */
	plaintext = olm_decrypt(self, sender, sender_key, (guint)message_type, body, &wedged, &error);
	if (plaintext == NULL)
	{
		g_debug("E2EE: Olm decryption failed: %s", error->message);
		if (wedged)
			unwedge(self, sender, sender_key);
		return;
	}
	data = g_bytes_get_data(plaintext, &len);
	if (len > MATRIX_E2EE_MAX_PLAINTEXT)
		return;
	node = matrix_json_parse_object(data, len, &error);
	if (node == NULL)
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_PROTOCOL,
		                                                "Dropped an Olm message with a malformed payload");
		return;
	}
	payload = json_node_get_object(node);

	/* 3. The payload must bind exactly this sender and us. */
	recipient_ed25519 = matrix_json_object_get_string(matrix_json_get_object(payload, "recipient_keys"), "ed25519");
	if (g_strcmp0(matrix_json_object_get_string(payload, "sender"), sender) != 0 ||
	    g_strcmp0(matrix_json_object_get_string(payload, "recipient"), self->user_id) != 0 ||
	    recipient_ed25519 == NULL || g_strcmp0(recipient_ed25519, self->ed25519) != 0 ||
	    matrix_json_object_get_string(matrix_json_get_object(payload, "keys"), "ed25519") == NULL ||
	    matrix_json_object_get_string(payload, "type") == NULL || matrix_json_get_object(payload, "content") == NULL)
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "Dropped an Olm message whose sender, recipient or keys "
		                                                "do not match");
		matrix_json_wipe(node);
		return;
	}

	/* 4. Bind to the sender's device; hold if it is not known yet. */
	device = matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key);
	user = matrix_crypto_machine_lookup_user_internal(self, sender);
	if (device != NULL)
		check_and_dispatch(self, sender, sender_key, payload, device);
	else if (user == NULL || user->outdated || !user->tracked)
	{
		/* The held copy keeps the payload alive: no wipe here; it is
		 * wiped by its last owner (json-glib frees it). */
		hold_payload(self, sender, sender_key, payload);
		return;
	}
	else
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "Dropped an Olm message from a device its sender does "
		                                                "not list");
		olm_drop_provisional(self, sender_key);
	}
	matrix_json_wipe(node);
}
