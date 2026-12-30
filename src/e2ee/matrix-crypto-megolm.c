/* matrix-crypto-megolm.c - Megolm room encryption, key sharing and decryption
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Sending (MatrixEncryptor): one encrypt job per room at a time.
 *   1. the room's members (joined and invited; fetched once with /members
 *      so lazy loading cannot hide anyone, then followed live) are
 *      tracked and their device lists brought up to date;
 *   2. each device is classified by the MatrixCryptoPolicy: verified
 *      devices receive the room key; blocked ones get m.blacklisted,
 *      unverified ones (by default) m.unverified, devices we cannot reach
 *      over Olm m.no_olm, as m.room_key.withheld notices;
 *   3. the outbound session rotates when it is too old or has encrypted
 *      too many messages (the room's rotation_period_ms/msgs, clamped to
 *      a week / 100 messages), when a device that held it leaves the
 *      recipient set (member left, device deleted or blocked, identity
 *      changed), or when the policy changed;
 *   4. m.room_key goes Olm-encrypted only to devices that do not have
 *      this session yet; then the event (type, content, room_id) is
 *      Megolm-encrypted.  m.relates_to stays in the clear.
 *
 * Receiving:
 *   - m.room_key over Olm from the session's creator is "trusted"; a
 *     forwarded key (only from our own verified devices, only for a
 *     session we requested) or a backup key is stored as untrusted and
 *     never upgraded;
 *   - decryption checks that the plaintext's room_id is this room, keeps
 *     (session_id, message_index) -> (event_id, origin_server_ts)
 *     persistently and refuses a different event at a used index
 *     (MATRIX_ERROR_REPLAY), and attributes the event to a device only if
 *     the session's Curve25519/Ed25519 keys belong to a device of the
 *     event's sender;
 *   - undecryptable events are remembered (weakly) and retried when a key
 *     for their session arrives; key requests go only to our own
 *     verified devices.
 */

#include "e2ee/matrix-crypto-machine-private.h"
#include "rooms/matrix-room-private.h"
#include "store/matrix-store-writer-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define DEFAULT_ROTATION_MS   MATRIX_MEGOLM_MAX_ROTATION_MS
#define DEFAULT_ROTATION_MSGS MATRIX_MEGOLM_MAX_ROTATION_MSGS

void
matrix_inbound_entry_free(
	gpointer data
){
	MatrixInboundEntry *entry;

	entry = data;
	g_clear_object(&entry->session);
	g_free(entry->room_id);
	g_free(entry->session_id);
	g_free(entry->sender_key);
	g_free(entry->sender_ed25519);
	g_strfreev(entry->forwarding_chain);
	g_free(entry);
}

void
matrix_outbound_entry_free(
	gpointer data
){
	MatrixOutboundEntry *entry;

	entry = data;
	g_clear_object(&entry->session);
	g_free(entry->room_id);
	g_free(entry->session_id);
	g_hash_table_unref(entry->shared);
	g_hash_table_unref(entry->addressed);
	g_hash_table_unref(entry->withheld);
	g_free(entry);
}

void
matrix_key_request_free(
	gpointer data
){
	MatrixKeyRequest *request;

	request = data;
	g_free(request->request_id);
	g_free(request->room_id);
	g_free(request->session_id);
	g_free(request->sender_key);
	g_free(request);
}

void
matrix_withheld_notice_free(
	gpointer data
){
	MatrixWithheldNotice *notice;

	notice = data;
	g_free(notice->sender);
	g_free(notice->sender_key);
	g_free(notice->code);
	g_free(notice);
}

/* ── Inbound sessions ────────────────────────────────────────────────── */

static const gchar *
source_name(
	MatrixKeySource source
){
	switch (source)
	{
	case MATRIX_KEY_SOURCE_FORWARDED: return "forwarded";
	case MATRIX_KEY_SOURCE_BACKUP:    return "backup";
	case MATRIX_KEY_SOURCE_OWN:       return "own";
	case MATRIX_KEY_SOURCE_DIRECT:
	default:                          return "direct";
	}
}

static MatrixKeySource
source_from_name(
	const gchar *name
){
	if (g_strcmp0(name, "forwarded") == 0)
		return MATRIX_KEY_SOURCE_FORWARDED;
	if (g_strcmp0(name, "backup") == 0)
		return MATRIX_KEY_SOURCE_BACKUP;
	if (g_strcmp0(name, "own") == 0)
		return MATRIX_KEY_SOURCE_OWN;
	return MATRIX_KEY_SOURCE_DIRECT;
}

/* Persists an inbound session record. */
gboolean
matrix_crypto_machine_save_inbound_internal(
	MatrixCryptoMachine *self,
	MatrixInboundEntry  *entry
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) record = NULL;
	g_autofree gchar *id = NULL;
	JsonArray *chain;
	gchar *pickle;
	guint i;

	pickle = matrix_megolm_inbound_session_pickle(entry->session, self->pickle_key, &error);
	if (pickle == NULL)
	{
		g_warning("E2EE: could not pickle an inbound session: %s", error->message);
		return FALSE;
	}
	record = json_object_new();
	json_object_set_string_member(record, "pickle", pickle);
	matrix_secure_free_string(pickle);
	json_object_set_string_member(record, "room_id", entry->room_id);
	json_object_set_string_member(record, "sender_key", entry->sender_key);
	if (entry->sender_ed25519 != NULL)
		json_object_set_string_member(record, "sender_ed25519", entry->sender_ed25519);
	chain = json_array_new();
	for (i = 0; entry->forwarding_chain != NULL && entry->forwarding_chain[i] != NULL; i++)
		json_array_add_string_element(chain, entry->forwarding_chain[i]);
	json_object_set_array_member(record, "forwarding_chain", chain);
	json_object_set_string_member(record, "source", source_name(entry->source));
	json_object_set_boolean_member(record, "trusted", entry->trusted);
	json_object_set_boolean_member(record, "backed_up", entry->backed_up);
	id = matrix_e2ee_pair_key(entry->session_id, entry->room_id);
	return matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_INBOUND, id, record);
}

MatrixInboundEntry *
matrix_crypto_machine_lookup_inbound_internal(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
){
	g_autofree gchar *id = NULL;

	if (room_id == NULL || session_id == NULL)
		return NULL;
	id = matrix_e2ee_pair_key(session_id, room_id);
	return g_hash_table_lookup(self->inbound, id);
}

/* How well a room key's origin is attested: what we made or got over Olm
 * from its creator, then a key one of our own verified devices forwarded
 * on request, then a server-side backup entry (unauthenticated). */
static guint
key_source_rank(
	MatrixKeySource source
){
	switch (source)
	{
	case MATRIX_KEY_SOURCE_DIRECT:
	case MATRIX_KEY_SOURCE_OWN:
		return 2;
	case MATRIX_KEY_SOURCE_FORWARDED:
		return 1;
	case MATRIX_KEY_SOURCE_BACKUP:
		return 0;
	}
	return 0;
}

/* TRUE when @a and @b hold the same ratchet at @index (constant-time
 * comparison of the exports); FALSE when either cannot export it. */
static gboolean
sessions_agree(
	MatrixMegolmInboundSession *a,
	MatrixMegolmInboundSession *b,
	guint32                     index
){
	gchar *ea;
	gchar *eb;
	gboolean same;

	ea = matrix_megolm_inbound_session_export_at(a, index, NULL);
	eb = matrix_megolm_inbound_session_export_at(b, index, NULL);
	same = ea != NULL && eb != NULL && strlen(ea) == strlen(eb) && matrix_secure_equal(ea, eb, strlen(ea));
	if (ea != NULL)
		matrix_secure_free_string(ea);
	if (eb != NULL)
		matrix_secure_free_string(eb);
	return same;
}

static void
reverify_event(
	MatrixCryptoMachine  *self,
	MatrixEncryptedEvent *event
);

/*
 * upgrade_events:
 *
 * The messages already shown that a backed-up or forwarded copy of
 * @entry's session decrypted were "untrusted".  Now that its sender gave
 * us the key, they get the verdict decryption would give them.
 */
static void
upgrade_events(
	MatrixCryptoMachine *self,
	MatrixInboundEntry  *entry
){
	g_autoptr(GPtrArray) events = NULL;
	MatrixRoom *room;
	GListModel *timeline;
	guint i;

	if (self->client == NULL || (room = matrix_client_get_room(self->client, entry->room_id)) == NULL)
		return;
	/* a verdict that moves re-announces the event: collect them first */
	events = g_ptr_array_new_with_free_func(g_object_unref);
	timeline = G_LIST_MODEL(matrix_room_get_timeline(room));
	for (i = 0; i < g_list_model_get_n_items(timeline); i++)
	{
		g_autoptr(MatrixEvent) event = g_list_model_get_item(timeline, i);

		if (MATRIX_IS_ENCRYPTED_EVENT(event) &&
		    matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event)) ==
		    MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED &&
		    g_strcmp0(matrix_encrypted_event_get_session_id(MATRIX_ENCRYPTED_EVENT(event)), entry->session_id) == 0)
			g_ptr_array_add(events, g_steal_pointer(&event));
	}
	for (i = 0; i < events->len; i++)
	{
		MatrixEncryptedEvent *event = g_ptr_array_index(events, i);

		matrix_encrypted_event_set_sender_keys_internal(event, entry->sender_key, entry->sender_ed25519);
		reverify_event(self, event);
	}
}

/* Stores a new inbound session (taking a ref to @session).  An existing
 * session with the same id is replaced only by a strictly better one
 * (lower first index without losing trust, or more trust without losing
 * history).  Two copies of different strength that agree, one starting
 * earlier and the other better attested, become one with both virtues.
 * A different sender key for a known session id is refused,
 * unless what is stored is a weaker claim with another ratchet: junk. */
gboolean
matrix_crypto_machine_add_inbound_internal(
	MatrixCryptoMachine        *self,
	MatrixMegolmInboundSession *session,
	const gchar                *room_id,
	const gchar                *sender_key,
	const gchar                *sender_ed25519,
	const gchar * const        *forwarding_chain,
	MatrixKeySource             source,
	gboolean                    backed_up,
	GError                    **error
){
	g_autofree gchar *session_id = NULL;
	MatrixInboundEntry *existing;
	MatrixInboundEntry *entry;
	gboolean trusted;
	gboolean upgraded = FALSE;
	guint32 first;
	guint rank;
	guint old_rank;

	session_id = matrix_megolm_inbound_session_get_session_id(session);
	if (session_id == NULL || !matrix_id_is_valid_room_id(room_id) || sender_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed room key");
		return FALSE;
	}
	trusted = source == MATRIX_KEY_SOURCE_DIRECT || source == MATRIX_KEY_SOURCE_OWN;
	first = matrix_megolm_inbound_session_get_first_known_index(session);
	existing = matrix_crypto_machine_lookup_inbound_internal(self, room_id, session_id);
	if (existing != NULL)
	{
		guint32 old_first;
		gboolean better;

		old_first = matrix_megolm_inbound_session_get_first_known_index(existing->session);
		rank = key_source_rank(source);
		old_rank = key_source_rank(existing->source);
		/*
		 * The sender key of a backup entry is as unauthenticated as the
		 * rest of it, so a forged one must not lock out the genuine key
		 * either: a stronger claim with another ratchet replaces it.  When
		 * the ratchets agree the stored one is no forgery, and the sender
		 * key alone proves nothing (any member of the room can send on a
		 * key they were given, from a later index): it stays.
		 */
		if (g_strcmp0(existing->sender_key, sender_key) != 0 &&
		    (rank <= old_rank || sessions_agree(existing->session, session, MAX(first, old_first))))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
			                    "A room key reuses a known session id with another sender key");
			return FALSE;
		}
		better = (trusted >= existing->trusted && first < old_first) ||
		         (rank > old_rank && first <= old_first);
		/*
		 * A backup entry is the weakest claim: anyone holding the
		 * backup's public key -- the homeserver -- can write one, and an
		 * exported key carries no signature, so the genuine session id
		 * can be paired with a ratchet that decrypts nothing.  Such an
		 * entry at index 0 used to block the genuine key from our own
		 * device (same trust, same or later index) for good.  When two
		 * claims of different strength meet, they must agree at the
		 * later of their first indexes; if they do not, the stronger
		 * one wins whichever index it starts at (VENTURE #831).
		 */
		if (rank != old_rank)
		{
			gboolean agree;

			agree = sessions_agree(existing->session, session, MAX(first, old_first));
			if (!agree && rank < old_rank)
			{
				matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
				                                                "Refused a room key that contradicts a "
				                                                "better-attested copy of the session");
				return TRUE;
			}
			if (!agree)
				better = TRUE;
			else if (!better && first < old_first)
			{
				/*
				 * An earlier start from a weaker source.  A ratchet
				 * cannot be run backwards, so the copy that reaches
				 * the attested one is the same session: the earlier
				 * start, on the word of the better source.
				 */
				sender_key = existing->sender_key;
				sender_ed25519 = existing->sender_ed25519;
				forwarding_chain = (const gchar * const *)existing->forwarding_chain;
				source = existing->source;
				trusted = existing->trusted;
				better = TRUE;
			}
			else if (!better && rank > old_rank)
			{
				/*
				 * The other way round: a new session restores its
				 * backup, then the sender's client hands it the key
				 * from today's message on.  Refusing that left every
				 * message "untrusted" until the sender changed keys.
				 */
				session = existing->session;
				backed_up = existing->backed_up;
				better = TRUE;
			}
		}
		if (!better)
		{
			if (backed_up && !existing->backed_up)
			{
				existing->backed_up = TRUE;
				matrix_crypto_machine_save_inbound_internal(self, existing);
			}
			return TRUE;
		}
		upgraded = trusted && !existing->trusted;
	}

	/* @existing is freed only when the new entry takes its place */
	entry = g_new0(MatrixInboundEntry, 1);
	entry->session = g_object_ref(session);
	entry->room_id = g_strdup(room_id);
	entry->session_id = g_strdup(session_id);
	entry->sender_key = g_strdup(sender_key);
	entry->sender_ed25519 = g_strdup(sender_ed25519);
	entry->forwarding_chain = g_strdupv((gchar **)forwarding_chain);
	entry->source = source;
	entry->trusted = trusted;
	entry->backed_up = backed_up;
	g_hash_table_replace(self->inbound, matrix_e2ee_pair_key(session_id, room_id), entry);
	if (!matrix_crypto_machine_save_inbound_internal(self, entry))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Could not persist the room key");
		return FALSE;
	}
	matrix_crypto_machine_emit_room_key_internal(self, room_id, session_id);
	if (!backed_up)
		matrix_crypto_machine_schedule_backup_internal(self);
	matrix_crypto_machine_retry_utd_internal(self, session_id);
	/* looked up again: the signals above may have changed the table */
	entry = matrix_crypto_machine_lookup_inbound_internal(self, room_id, session_id);
	if (upgraded && entry != NULL)
		upgrade_events(self, entry);
	return TRUE;
}

/* ── Outbound persistence ────────────────────────────────────────────── */

static void
save_outbound(
	MatrixCryptoMachine *self,
	MatrixOutboundEntry *entry
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) record = NULL;
	JsonObject *map;
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	gchar *pickle;

	/* a verification message's session lives for that one message */
	if (entry->dedicated)
		return;

	pickle = matrix_megolm_session_pickle(entry->session, self->pickle_key, &error);
	if (pickle == NULL)
	{
		g_warning("E2EE: could not pickle an outbound session: %s", error->message);
		return;
	}
	record = json_object_new();
	json_object_set_string_member(record, "pickle", pickle);
	matrix_secure_free_string(pickle);
	json_object_set_int_member(record, "created", entry->created_ms);
	json_object_set_int_member(record, "message_count", entry->message_count);
	json_object_set_int_member(record, "rotation_ms", entry->rotation_ms);
	json_object_set_int_member(record, "rotation_msgs", entry->rotation_msgs);
	json_object_set_boolean_member(record, "invalidated", entry->invalidated);
	map = json_object_new();
	g_hash_table_iter_init(&iter, entry->shared);
	while (g_hash_table_iter_next(&iter, &key, &value))
		json_object_set_string_member(map, key, value);
	json_object_set_object_member(record, "shared", map);
	map = json_object_new();
	g_hash_table_iter_init(&iter, entry->addressed);
	while (g_hash_table_iter_next(&iter, &key, &value))
		json_object_set_string_member(map, key, value);
	json_object_set_object_member(record, "addressed", map);
	map = json_object_new();
	g_hash_table_iter_init(&iter, entry->withheld);
	while (g_hash_table_iter_next(&iter, &key, &value))
		json_object_set_string_member(map, key, value);
	json_object_set_object_member(record, "withheld", map);
	matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_OUTBOUND, entry->room_id, record);
}

static GHashTable *
string_map(
	JsonObject *object
){
	GHashTable *map;
	JsonObjectIter iter;
	const gchar *key;
	JsonNode *value;

	map = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	if (object == NULL)
		return map;
	json_object_iter_init(&iter, object);
	while (json_object_iter_next(&iter, &key, &value))
		if (JSON_NODE_HOLDS_VALUE(value) && json_node_get_value_type(value) == G_TYPE_STRING)
			g_hash_table_insert(map, g_strdup(key), g_strdup(json_node_get_string(value)));
	return map;
}

/* Installs the inbound and outbound sessions and the replay records,
 * read and unpickled on the store's thread (matrix-crypto-restore.c). */
void
matrix_crypto_machine_restore_megolm_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *inbound,
	GPtrArray           *outbound,
	GHashTable          *replay_max
){
	GHashTableIter hiter;
	gpointer hkey;
	gpointer hvalue;
	guint i;

	/* Inbound. */
	for (i = 0; inbound != NULL && i < inbound->len; i++)
	{
		MatrixCryptoLoaded *loaded = g_ptr_array_index(inbound, i);
		JsonObject *record = loaded->record;
		MatrixInboundEntry *entry;
		g_auto(GStrv) parts = NULL;

		parts = g_strsplit(loaded->id, "|", 2);
		if (parts[0] == NULL || parts[1] == NULL || loaded->session == NULL)
			continue;
		entry = g_new0(MatrixInboundEntry, 1);
		entry->session = MATRIX_MEGOLM_INBOUND_SESSION(g_steal_pointer(&loaded->session));
		entry->session_id = g_strdup(parts[0]);
		entry->room_id = g_strdup(parts[1]);
		entry->sender_key = g_strdup(matrix_json_object_get_string(record, "sender_key"));
		entry->sender_ed25519 = g_strdup(matrix_json_object_get_string(record, "sender_ed25519"));
		entry->forwarding_chain = matrix_json_array_to_id_strv(matrix_json_get_array(record, "forwarding_chain"),
		                                                       NULL, MATRIX_E2EE_MAX_FORWARDING_CHAIN);
		entry->source = source_from_name(matrix_json_object_get_string(record, "source"));
		/* Trust is derived from the source, never read back as such. */
		entry->trusted = (entry->source == MATRIX_KEY_SOURCE_DIRECT || entry->source == MATRIX_KEY_SOURCE_OWN) &&
		                 matrix_json_get_bool(record, "trusted", FALSE);
		entry->backed_up = matrix_json_get_bool(record, "backed_up", FALSE);
		g_hash_table_replace(self->inbound, g_strdup(loaded->id), entry);
	}

	/* Outbound. */
	for (i = 0; outbound != NULL && i < outbound->len; i++)
	{
		MatrixCryptoLoaded *loaded = g_ptr_array_index(outbound, i);
		JsonObject *record = loaded->record;
		MatrixMegolmSession *session;
		MatrixOutboundEntry *entry;
		gint64 n;

		if (loaded->session == NULL)
			continue;
		session = MATRIX_MEGOLM_SESSION(g_steal_pointer(&loaded->session));
		entry = g_new0(MatrixOutboundEntry, 1);
		entry->session = session;
		entry->room_id = g_strdup(loaded->id);
		entry->session_id = matrix_megolm_session_get_session_id(session);
		entry->created_ms = matrix_json_object_get_int(record, "created", &n) ? n : 0;
		entry->message_count = matrix_json_object_get_int(record, "message_count", &n) && n >= 0 ? (guint32)n : 0;
		entry->rotation_ms = matrix_json_object_get_int(record, "rotation_ms", &n) ? n : DEFAULT_ROTATION_MS;
		entry->rotation_msgs = matrix_json_object_get_int(record, "rotation_msgs", &n) && n > 0 ? (guint32)n :
		                       DEFAULT_ROTATION_MSGS;
		entry->invalidated = matrix_json_get_bool(record, "invalidated", FALSE);
		entry->shared = string_map(matrix_json_get_object(record, "shared"));
		entry->addressed = string_map(matrix_json_get_object(record, "addressed"));
		entry->withheld = string_map(matrix_json_get_object(record, "withheld"));
		g_hash_table_replace(self->outbound, g_strdup(loaded->id), entry);
	}

	/* Replay bounds: the largest index recorded per session (the
	 * records themselves stay on disk; see check_replay()). */
	if (replay_max != NULL)
	{
		g_hash_table_iter_init(&hiter, replay_max);
		while (g_hash_table_iter_next(&hiter, &hkey, &hvalue))
			if (GPOINTER_TO_UINT(g_hash_table_lookup(self->replay_max, hkey)) < GPOINTER_TO_UINT(hvalue))
				g_hash_table_replace(self->replay_max, g_strdup(hkey), hvalue);
	}
}

/* Whether @table (device pairs) names a device whose pair key starts with
 * @prefix. */
static gboolean
names_user(
	GHashTable  *table,
	const gchar *prefix
){
	GHashTableIter iter;
	gpointer key;

	g_hash_table_iter_init(&iter, table);
	while (g_hash_table_iter_next(&iter, &key, NULL))
		if (g_str_has_prefix(key, prefix))
			return TRUE;
	return FALSE;
}

/* Marks outbound sessions shared with @user_id (or all, for NULL), or that
 * may have been, for rotation before their next use. */
void
matrix_crypto_machine_invalidate_outbound_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	GHashTableIter iter;
	gpointer value;
	g_autofree gchar *prefix = NULL;

	prefix = user_id != NULL ? g_strconcat(user_id, "|", NULL) : NULL;
	g_hash_table_iter_init(&iter, self->outbound);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixOutboundEntry *entry;
		gboolean hit;

		entry = value;
		hit = prefix == NULL || names_user(entry->shared, prefix) || names_user(entry->addressed, prefix);
		if (hit && !entry->invalidated)
		{
			entry->invalidated = TRUE;
			save_outbound(self, entry);
		}
	}
}

/* ── Room keys received ──────────────────────────────────────────────── */

static void key_request_cancel(MatrixCryptoMachine *self, MatrixKeyRequest *request);

/* Handles a decrypted, sender-verified m.room_key or m.forwarded_room_key.
 * @device is the Olm sender's device (its keys matched the payload). */
void
matrix_crypto_machine_handle_room_key_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	MatrixDevice        *device,
	const gchar         *sender_key,
	const gchar         *event_type,
	JsonObject          *content
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixMegolmInboundSession) session = NULL;
	g_autofree gchar *session_id = NULL;
	const gchar *room_id;
	const gchar *claimed_session_id;
	const gchar *session_key;

	room_id = matrix_json_object_get_string(content, "room_id");
	claimed_session_id = matrix_json_object_get_string(content, "session_id");
	session_key = matrix_json_object_get_string(content, "session_key");
	if (g_strcmp0(matrix_json_object_get_string(content, "algorithm"), MATRIX_MEGOLM_ALGORITHM) != 0 ||
	    !matrix_id_is_valid_room_id(room_id) || claimed_session_id == NULL || session_key == NULL ||
	    strlen(session_key) > 4096)
	{
		g_debug("E2EE: ignoring a malformed room key");
		return;
	}

	if (strcmp(event_type, "m.room_key") == 0)
	{
		/* Direct from the session's creator: the Olm channel binds it to
		 * the creator's device keys. */
		session = matrix_crypto_provider_create_megolm_inbound_session(self->provider, session_key, &error);
		if (session == NULL)
			return;
		session_id = matrix_megolm_inbound_session_get_session_id(session);
		if (g_strcmp0(session_id, claimed_session_id) != 0)
		{
			matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
			                                                "Dropped a room key whose session id is wrong");
			return;
		}
		if (!matrix_crypto_machine_add_inbound_internal(self, session, room_id, sender_key, device->ed25519, NULL,
		                                                MATRIX_KEY_SOURCE_DIRECT, FALSE, &error))
			matrix_crypto_machine_security_warning_internal(self, error->code, error->message);
		return;
	}

	/* m.forwarded_room_key: only from our own verified devices, only for
	 * a session we asked for, and never trusted. */
	{
		g_autofree gchar *pair = NULL;
		g_autoptr(GPtrArray) chain = NULL;
		const gchar *request_id;
		const gchar *original_sender_key;
		const gchar *claimed_ed25519;
		JsonArray *given;
		MatrixKeyRequest *request;
		guint i;

		pair = matrix_e2ee_pair_key(claimed_session_id, room_id);
		request_id = g_hash_table_lookup(self->requested, pair);
		if (matrix_crypto_policy_get_accept_forwarded(self->policy) == MATRIX_FORWARDED_KEYS_NONE ||
		    g_strcmp0(sender, self->user_id) != 0 || !matrix_device_is_verified(device) || request_id == NULL)
		{
			matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
			                                                "Refused a forwarded room key that was not "
			                                                "requested from one of our own verified devices");
			return;
		}
		original_sender_key = matrix_json_object_get_string(content, "sender_key");
		claimed_ed25519 = matrix_json_object_get_string(content, "sender_claimed_ed25519_key");
		given = matrix_json_get_array(content, "forwarding_curve25519_key_chain");
		if (original_sender_key == NULL || strlen(original_sender_key) != 43 || claimed_ed25519 == NULL ||
		    (given != NULL && json_array_get_length(given) >= MATRIX_E2EE_MAX_FORWARDING_CHAIN))
		{
			g_debug("E2EE: ignoring a malformed forwarded room key");
			return;
		}
		session = matrix_crypto_provider_import_megolm_inbound_session(self->provider, session_key, &error);
		if (session == NULL)
			return;
		session_id = matrix_megolm_inbound_session_get_session_id(session);
		if (g_strcmp0(session_id, claimed_session_id) != 0)
		{
			matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
			                                                "Dropped a forwarded key whose session id is wrong");
			return;
		}
		chain = g_ptr_array_new_with_free_func(g_free);
		for (i = 0; given != NULL && i < json_array_get_length(given); i++)
		{
			JsonNode *element;

			element = json_array_get_element(given, i);
			if (JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING)
				g_ptr_array_add(chain, g_strdup(json_node_get_string(element)));
		}
		g_ptr_array_add(chain, g_strdup(sender_key));
		g_ptr_array_add(chain, NULL);
		if (!matrix_crypto_machine_add_inbound_internal(self, session, room_id, original_sender_key,
		                                                claimed_ed25519, (const gchar * const *)chain->pdata,
		                                                MATRIX_KEY_SOURCE_FORWARDED, FALSE, &error))
		{
			matrix_crypto_machine_security_warning_internal(self, error->code, error->message);
			return;
		}
		request = g_hash_table_lookup(self->key_requests, request_id);
		if (request != NULL)
			key_request_cancel(self, request);
	}
}

/*
 * Records an m.room_key.withheld notice.
 *
 * The notice travels in the clear, so its content proves nothing; the
 * to-device sender is the homeserver's word for which user sent it.  It
 * used to be stored for any sender with any (or no) sender_key, keyed
 * only by session and room, so anybody could mark anyone's session as
 * withheld -- and a withheld session was never requested from our own
 * devices or looked up in the backup, so a forged notice made a message
 * permanently unreadable.  The table also grew without bound
 * (VENTURE #809).
 *
 * Now: the sender_key must be the Curve25519 key of a known device of
 * the sending user; the notice is kept with that sender and key, and
 * explains an undecryptable event only when the event comes from the
 * same user and key (decrypt_room_event()).  It never stops the key
 * request or the backup lookup.  At most MATRIX_E2EE_MAX_WITHHELD are
 * kept, the oldest evicted first.
 */
void
matrix_crypto_machine_handle_withheld_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	JsonObject          *content
){
	const gchar *room_id;
	const gchar *session_id;
	const gchar *code;
	const gchar *sender_key;
	MatrixWithheldNotice *notice;
	g_autofree gchar *pair = NULL;

	room_id = matrix_json_object_get_string(content, "room_id");
	session_id = matrix_json_object_get_string(content, "session_id");
	code = matrix_json_object_get_string(content, "code");
	sender_key = matrix_json_object_get_string(content, "sender_key");
	if (!matrix_id_is_valid_room_id(room_id) || session_id == NULL || strlen(session_id) > 128 || code == NULL ||
	    strlen(code) > 64 || sender_key == NULL || strlen(sender_key) != 43)
		return;
	if (matrix_crypto_machine_device_by_curve_internal(self, sender, sender_key) == NULL)
	{
		g_debug("E2EE: ignoring a withheld notice from a device the sender does not have");
		return;
	}

	notice = g_new0(MatrixWithheldNotice, 1);
	notice->sender = g_strdup(sender);
	notice->sender_key = g_strdup(sender_key);
	notice->code = matrix_sanitize_server_text(code);
	pair = matrix_e2ee_pair_key(session_id, room_id);
	if (!g_hash_table_contains(self->withheld_in, pair))
		g_queue_push_tail(&self->withheld_order, g_strdup(pair));
	g_hash_table_replace(self->withheld_in, g_steal_pointer(&pair), notice);
	while (g_queue_get_length(&self->withheld_order) > MATRIX_E2EE_MAX_WITHHELD)
	{
		g_autofree gchar *oldest = g_queue_pop_head(&self->withheld_order);

		g_hash_table_remove(self->withheld_in, oldest);
	}
	matrix_crypto_machine_retry_utd_internal(self, session_id);
}

/* ── Decryption ──────────────────────────────────────────────────────── */

/*
 * Replay protection: one event per (session, message index), forever.
 *
 * Every first sighting is recorded on disk ("e2ee.megolm_index", one
 * record per message: unbounded, so never all in memory).  In memory:
 *
 *   - a bounded cache of records (MATRIX_E2EE_REPLAY_CACHE entries, the
 *     oldest evicted first): the recent sightings, and records read back;
 *     "" marks an index known to have no record;
 *   - per session, the largest index ever recorded (+1), persisted as a
 *     small record of its own ("e2ee.megolm_index_max") *before* the
 *     index record, so a crash between the two leaves the bound high
 *     (a needless lookup), never low (a missed replay).
 *
 * An index above its session's bound has no record: a first sighting,
 * answered at once (the usual case: every new message).  One at or
 * below the bound that the cache does not hold (an old message seen
 * again: a restore, back-pagination, a redelivery after a restart) is
 * looked up on the store's thread; the event waits, still PENDING, and
 * is decrypted again when the record is in (decrypt_room_event() fails
 * it with G_IO_ERROR_PENDING meanwhile).  Nothing reads the store on the
 * client's context.
 */

typedef enum
{
	REPLAY_OK,
	REPLAY_REUSED,
	REPLAY_PENDING
} ReplayVerdict;

/* Caches @value for @key, evicting the oldest beyond the bound. */
static void
replay_cache(
	MatrixCryptoMachine *self,
	const gchar         *key,
	const gchar         *value
){
	if (!g_hash_table_contains(self->replay, key))
		g_queue_push_tail(&self->replay_order, g_strdup(key));
	g_hash_table_replace(self->replay, g_strdup(key), g_strdup(value));
	while (g_queue_get_length(&self->replay_order) > MATRIX_E2EE_REPLAY_CACHE)
	{
		g_autofree gchar *oldest = g_queue_pop_head(&self->replay_order);

		g_hash_table_remove(self->replay, oldest);
	}
}

/* What a replay lookup carries back. */
typedef struct
{
	GWeakRef  machine;
	gchar    *key;
	gchar    *session_id;
} ReplayLookup;

static void
replay_lookup_free(
	gpointer data
){
	ReplayLookup *lookup = data;

	g_weak_ref_clear(&lookup->machine);
	g_free(lookup->key);
	g_free(lookup->session_id);
	g_free(lookup);
}

/* On the store's thread: one record, as "event_id|ts" ("" if none). */
static gpointer
read_replay_record(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	const gchar *key = data;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *json = NULL;
	JsonObject *record;
	gint64 ts;

	json = matrix_store_get_pickle(handle, MATRIX_E2EE_KIND_INDEX, key, error);
	if (json == NULL)
		return (error != NULL && *error != NULL) ? NULL : g_strdup("");
	node = *json != '\0' ? matrix_json_parse_object(json, strlen(json), NULL) : NULL;
	if (node == NULL)
		return g_strdup("");
	record = json_node_get_object(node);
	ts = 0;
	matrix_json_object_get_int(record, "ts", &ts);
	return g_strdup_printf("%s|%" G_GINT64_FORMAT,
	                       matrix_json_object_get_string(record, "event_id") != NULL ?
	                       matrix_json_object_get_string(record, "event_id") : "", ts);
}

/* The record is in (on the client's context): cache it, then decrypt
 * the events that waited for it. */
static void
on_replay_record(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	ReplayLookup *lookup = user_data;
	g_autoptr(MatrixCryptoMachine) self = g_weak_ref_get(&lookup->machine);
	g_autoptr(GError) error = NULL;
	g_autofree gchar *value = NULL;
	g_autoptr(GPtrArray) waiting = NULL;
	gpointer stolen_key;
	gpointer stolen_value;
	guint i;

	value = matrix_store_run_finish_internal(MATRIX_STORE(source), result, &error);
	if (self == NULL)
	{
		replay_lookup_free(lookup);
		return;
	}
	matrix_crypto_machine_op_end_internal(self);
	if (g_hash_table_steal_extended(self->replay_lookups, lookup->key, &stolen_key, &stolen_value))
	{
		g_free(stolen_key);
		waiting = stolen_value;
		self->replay_waiting = self->replay_waiting >= waiting->len ? self->replay_waiting - waiting->len : 0;
	}
	if (value == NULL)
	{
		/* the store failed: the events stay undecrypted (PENDING) and
		 * are tried again the next time they are processed */
		g_warning("E2EE: could not read a Megolm replay record: %s", error->message);
		replay_lookup_free(lookup);
		return;
	}
	/* a sighting recorded meanwhile wins over what the disk said */
	if (!g_hash_table_contains(self->replay, lookup->key))
		replay_cache(self, lookup->key, value);
	for (i = 0; waiting != NULL && i < waiting->len; i++)
	{
		g_autoptr(GObject) event = g_weak_ref_get(g_ptr_array_index(waiting, i));

		if (event != NULL)
			matrix_crypto_machine_decrypt_room_event(self, MATRIX_ENCRYPTED_EVENT(event), NULL);
	}
	replay_lookup_free(lookup);
}

/* Queues @event behind the store read of @key (one read per key). */
static void
replay_wait(
	MatrixCryptoMachine  *self,
	MatrixEncryptedEvent *event,
	const gchar          *session_id,
	const gchar          *key
){
	GPtrArray *waiting;
	GWeakRef *ref;
	guint i;

	waiting = g_hash_table_lookup(self->replay_lookups, key);
	if (waiting == NULL)
	{
		ReplayLookup *lookup = g_new0(ReplayLookup, 1);

		waiting = g_ptr_array_new_with_free_func((GDestroyNotify)matrix_e2ee_weak_ref_free);
		g_hash_table_insert(self->replay_lookups, g_strdup(key), waiting);
		g_weak_ref_init(&lookup->machine, self);
		lookup->key = g_strdup(key);
		lookup->session_id = g_strdup(session_id);
		matrix_crypto_machine_op_begin_internal(self);
		matrix_store_run_async_internal(matrix_crypto_machine_get_store_internal(self), read_replay_record,
		                                g_strdup(key), g_free, g_free, NULL, on_replay_record, lookup);
	}
	for (i = 0; i < waiting->len; i++)
	{
		g_autoptr(GObject) alive = g_weak_ref_get(g_ptr_array_index(waiting, i));

		if (alive == G_OBJECT(event))
			return;
	}
	/* bounded like the undecryptable list: past it, the event is not
	 * remembered and is decrypted the next time it is processed */
	if (self->replay_waiting >= MATRIX_E2EE_MAX_UTD)
		return;
	ref = g_new0(GWeakRef, 1);
	g_weak_ref_init(ref, event);
	g_ptr_array_add(waiting, ref);
	self->replay_waiting++;
}

/* Replay check and record: (session, index) -> (event id, ts). */
static ReplayVerdict
check_replay(
	MatrixCryptoMachine  *self,
	MatrixEncryptedEvent *event,
	const gchar          *session_id,
	guint32              index,
	const gchar          *event_id,
	gint64               ts,
	GError             **error
){
	g_autofree gchar *key = NULL;
	g_autofree gchar *expected = NULL;
	const gchar *seen;
	guint bound;

	key = g_strdup_printf("%s|%u", session_id, index);
	expected = g_strdup_printf("%s|%" G_GINT64_FORMAT, event_id, ts);
	seen = g_hash_table_lookup(self->replay, key);
	bound = GPOINTER_TO_UINT(g_hash_table_lookup(self->replay_max, session_id));
	if (seen == NULL && index < bound)
	{
		/* recorded once, perhaps: ask the disk, off the main loop */
		replay_wait(self, event, session_id, key);
		g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_PENDING,
		                    "The replay record of this Megolm message index is being read");
		return REPLAY_PENDING;
	}
	if (seen != NULL && *seen != '\0')
	{
		if (strcmp(seen, expected) != 0)
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_REPLAY,
			                    "A different event reused this Megolm message index (replay)");
			return REPLAY_REUSED;
		}
		return REPLAY_OK;
	}

	/* First sighting: remember it persistently, the session's bound
	 * first (see above). */
	{
		g_autoptr(JsonObject) record = NULL;

		if (index >= bound)
		{
			g_autoptr(JsonObject) max = json_object_new();

			json_object_set_int_member(max, "max", index);
			matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_INDEX_MAX, session_id, max);
			g_hash_table_replace(self->replay_max, g_strdup(session_id), GUINT_TO_POINTER(index + 1));
		}
		record = json_object_new();
		json_object_set_string_member(record, "event_id", event_id);
		json_object_set_int_member(record, "ts", ts);
		matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_INDEX, key, record);
		replay_cache(self, key, expected);
	}
	return REPLAY_OK;
}

/**
 * matrix_crypto_machine_export_next_room_key:
 * @self: a #MatrixCryptoMachine
 * @room_id: the room of the session
 * @session_id: the Megolm session id
 * @error: return location for a #GError
 *
 * Exports a room key as it is after the newest message decrypted with it:
 * whoever has the export reads the messages of the session that come from
 * now on, and none of those before.  It is for a helper process that shows
 * what a notification says while the client is not running, and that must
 * not hold more than that.  Import it with
 * matrix_crypto_provider_import_megolm_inbound_session().
 *
 * %G_IO_ERROR_NOT_FOUND when this device does not have the session, and also
 * when it has decrypted nothing with it yet, as after a restore of the key
 * backup: there is no newest message then, and an export would open every
 * message the key is for.
 *
 * Returns: (transfer full) (nullable): the exported key, a secret; free it
 *   with matrix_secure_free_string()
 */
gchar *
matrix_crypto_machine_export_next_room_key(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id,
	GError             **error
){
	MatrixInboundEntry *entry;
	guint32 next;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	entry = matrix_crypto_machine_lookup_inbound_internal(self, room_id, session_id);
	if (entry == NULL)
	{
		g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "This device does not have the room key");
		return NULL;
	}
	/* one past the newest index read; 0 is "nothing read", and then the
	 * first index the session knows would hand out its whole history */
	next = GPOINTER_TO_UINT(g_hash_table_lookup(self->replay_max, session_id));
	if (next == 0)
	{
		g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "No message was decrypted with this room key yet");
		return NULL;
	}
	return matrix_megolm_inbound_session_export_at(
		entry->session, MAX(next, matrix_megolm_inbound_session_get_first_known_index(entry->session)), error);
}

/* Frees a #MatrixUtdEntry that is in no list any more. */
void
matrix_utd_entry_free(
	gpointer data
){
	MatrixUtdEntry *entry = data;

	g_weak_ref_clear(&entry->event);
	g_free(entry->session_id);
	g_free(entry);
}

/* Forgets the event remembered longest. */
static void
evict_oldest_utd(
	MatrixCryptoMachine *self
){
	MatrixUtdEntry *oldest;
	GPtrArray *list;

	oldest = g_queue_pop_head_link(&self->utd_order)->data;
	list = g_hash_table_lookup(self->utd, oldest->session_id);
	if (list != NULL && g_ptr_array_remove(list, oldest) && list->len == 0)
		g_hash_table_remove(self->utd, oldest->session_id);
	matrix_utd_entry_free(oldest);
}

/* Remembers an undecryptable event for a retry when its key arrives.
 * At the cap the oldest one makes room: the newest is the likeliest to
 * get its key, and the one somebody waits for. */
static void
remember_utd(
	MatrixCryptoMachine  *self,
	MatrixEncryptedEvent *event,
	const gchar          *session_id
){
	GPtrArray *list;
	MatrixUtdEntry *entry;
	guint i;

	list = g_hash_table_lookup(self->utd, session_id);
	for (i = 0; list != NULL && i < list->len; i++)
	{
		g_autoptr(GObject) alive = NULL;

		entry = g_ptr_array_index(list, i);
		alive = g_weak_ref_get(&entry->event);
		if (alive == G_OBJECT(event))
			return;
	}
	while (self->utd_order.length >= MATRIX_E2EE_MAX_UTD)
		evict_oldest_utd(self);
	/* again: the eviction may have emptied (and dropped) the list */
	list = g_hash_table_lookup(self->utd, session_id);
	if (list == NULL)
	{
		list = g_ptr_array_new();
		g_hash_table_insert(self->utd, g_strdup(session_id), list);
	}
	entry = g_new0(MatrixUtdEntry, 1);
	entry->session_id = g_strdup(session_id);
	g_weak_ref_init(&entry->event, event);
	entry->link.data = entry;
	g_queue_push_tail_link(&self->utd_order, &entry->link);
	g_ptr_array_add(list, entry);
}

static void request_room_key(MatrixCryptoMachine *self, const gchar *room_id, const gchar *session_id,
                             const gchar *sender_key);

/* Records a failure on @event. */
static gboolean
fail_event(
	MatrixEncryptedEvent *event,
	GError               *error,
	GError              **out
){
	matrix_encrypted_event_set_result_internal(event, NULL, MATRIX_EVENT_VERIFICATION_UNDECRYPTABLE, NULL, error);
	g_propagate_error(out, error);
	return FALSE;
}

/**
 * matrix_crypto_machine_decrypt_room_event:
 * @self: a #MatrixCryptoMachine
 * @event: an `m.room.encrypted` room event
 * @error: return location for a #GError
 *
 * Decrypts @event and attaches the plaintext event and its
 * #MatrixEventVerification (see matrix_encrypted_event_get_decrypted()).
 * The timeline does this automatically; call it to retry by hand.
 * Failures are also recorded on @event: %MATRIX_ERROR_KEY (no key yet; a
 * key request may have been sent to our own verified devices and the
 * event is retried when the key arrives), %MATRIX_ERROR_UNTRUSTED (key
 * withheld), %MATRIX_ERROR_REPLAY, %MATRIX_ERROR_PROTOCOL (malformed, or
 * the plaintext names another room), %MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX
 * or %MATRIX_ERROR_NOT_SUPPORTED.
 *
 * %G_IO_ERROR_PENDING is not a failure and is not recorded on @event:
 * the message is an old one (its Megolm index was seen before), and the
 * replay record that says whether it is this very event is being read
 * from the store, off the main loop.  @event stays
 * %MATRIX_EVENT_VERIFICATION_PENDING and is decrypted again, by itself,
 * when the record is in.
 *
 * Returns: %TRUE if @event was decrypted
 */
gboolean
matrix_crypto_machine_decrypt_room_event(
	MatrixCryptoMachine  *self,
	MatrixEncryptedEvent *event,
	GError              **error
){
	GError *local_error;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(JsonObject) decrypted_json = NULL;
	g_autoptr(JsonNode) decrypted_node = NULL;
	g_autoptr(MatrixEvent) decrypted = NULL;
	MatrixInboundEntry *entry;
	MatrixEventVerification verification;
	MatrixDevice *device;
	JsonObject *payload;
	JsonObject *inner_content;
	JsonObject *outer_content;
	JsonObject *relates;
	JsonObject *unsigned_obj;
	const gchar *room_id;
	const gchar *session_id;
	const gchar *ciphertext;
	const gchar *inner_type;
	const gchar *event_id;
	const gchar *sender;
	gconstpointer data;
	gsize len;
	guint32 index;
	gint64 ts;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(event), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	local_error = NULL;
	room_id = matrix_event_get_room_id(MATRIX_EVENT(event));
	event_id = matrix_event_get_event_id(MATRIX_EVENT(event));
	sender = matrix_event_get_sender(MATRIX_EVENT(event));
	ts = matrix_event_get_origin_server_ts(MATRIX_EVENT(event));
	session_id = matrix_encrypted_event_get_session_id(event);
	ciphertext = matrix_encrypted_event_get_ciphertext(event);

	/* 1. Shape. */
	if (!self->ready)
		return fail_event(event, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                                             "The crypto machine is not started"), error);
	if (g_strcmp0(matrix_encrypted_event_get_algorithm(event), MATRIX_MEGOLM_ALGORITHM) != 0)
		return fail_event(event, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                                             "Unsupported room encryption algorithm"), error);
	if (room_id == NULL || session_id == NULL || ciphertext == NULL || event_id == NULL || sender == NULL)
		return fail_event(event, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                                             "Malformed encrypted event"), error);

	/* 2. The session. */
	entry = matrix_crypto_machine_lookup_inbound_internal(self, room_id, session_id);
	if (entry == NULL)
	{
		g_autofree gchar *pair = NULL;
		const gchar *event_sender_key;
		MatrixWithheldNotice *withheld;

		remember_utd(self, event, session_id);
		event_sender_key = matrix_encrypted_event_get_sender_key(event);

		/* Our own devices and the backup may still hold the key, whatever
		 * the sender said: a withheld notice never stops either. */
		request_room_key(self, room_id, session_id, event_sender_key);
		matrix_crypto_machine_lookup_backup_session_internal(self, room_id, session_id);

		/* A notice explains this event only if it came from the event's
		 * own sender, and from its device key when the event names one
		 * (newer senders omit the deprecated field; the notice's key was
		 * checked against the sender's devices when it arrived). */
		pair = matrix_e2ee_pair_key(session_id, room_id);
		withheld = g_hash_table_lookup(self->withheld_in, pair);
		if (withheld != NULL && g_strcmp0(withheld->sender, sender) == 0 &&
		    (event_sender_key == NULL || g_strcmp0(withheld->sender_key, event_sender_key) == 0))
			return fail_event(event, g_error_new(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
			                                     "The sender withheld the key (%s)", withheld->code), error);
		return fail_event(event, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_KEY,
		                                             "The room key for this message is not available"), error);
	}

	/* 3. Decrypt. */
	plaintext = matrix_megolm_inbound_session_decrypt(entry->session, ciphertext, &index, &local_error);
	if (plaintext == NULL)
	{
		if (g_error_matches(local_error, MATRIX_ERROR, MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX))
		{
			remember_utd(self, event, session_id);
			request_room_key(self, room_id, session_id, entry->sender_key);
			matrix_crypto_machine_lookup_backup_session_internal(self, room_id, session_id);
		}
		else if (entry->source == MATRIX_KEY_SOURCE_BACKUP &&
		         !g_error_matches(local_error, MATRIX_ERROR, MATRIX_ERROR_DECODE))
		{
			/* A backup entry that cannot decrypt a well-formed message
			 * may be a forged ratchet under the genuine session id:
			 * ask our own devices, whose answer outranks it (#831). */
			remember_utd(self, event, session_id);
			request_room_key(self, room_id, session_id, entry->sender_key);
		}
		return fail_event(event, local_error, error);
	}

	/* 4. The plaintext: an object naming this room (checked before the
	 *    replay record, so an event moved to another room cannot claim
	 *    the message index). */
	data = g_bytes_get_data(plaintext, &len);
	node = len <= MATRIX_E2EE_MAX_PLAINTEXT ? matrix_json_parse_object(data, len, NULL) : NULL;
	payload = node != NULL ? json_node_get_object(node) : NULL;
	inner_type = payload != NULL ? matrix_json_object_get_string(payload, "type") : NULL;
	inner_content = payload != NULL ? matrix_json_get_object(payload, "content") : NULL;
	if (inner_type == NULL || inner_content == NULL || strcmp(inner_type, "m.room.encrypted") == 0)
		return fail_event(event, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                                             "Malformed decrypted payload"), error);
	if (g_strcmp0(matrix_json_object_get_string(payload, "room_id"), room_id) != 0)
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_PROTOCOL,
		                                                "A decrypted event names another room");
		return fail_event(event, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                                             "The decrypted event belongs to another room"), error);
	}

	/* 5. Replay protection: one event per (session, message index).
	 *    An old index whose record is not in memory is read on the
	 *    store's thread first: the event stays PENDING meanwhile and is
	 *    decrypted again when the record is in. */
	switch (check_replay(self, event, session_id, index, event_id, ts, &local_error))
	{
	case REPLAY_PENDING:
		g_propagate_error(error, local_error);
		return FALSE;
	case REPLAY_REUSED:
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_REPLAY, local_error->message);
		return fail_event(event, local_error, error);
	case REPLAY_OK:
	default:
		break;
	}

	/* 6. Who sent it, as far as the key can tell. */
	device = NULL;
	if (entry->source == MATRIX_KEY_SOURCE_FORWARDED || entry->source == MATRIX_KEY_SOURCE_BACKUP || !entry->trusted)
		verification = MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED;
	else
	{
		device = matrix_crypto_machine_device_by_curve_internal(self, sender, entry->sender_key);
		if (device == NULL || g_strcmp0(device->ed25519, entry->sender_ed25519) != 0)
		{
			device = NULL;
			verification = MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE;
		}
		else if (matrix_device_is_verified(device))
			verification = MATRIX_EVENT_VERIFICATION_VERIFIED;
		else
			verification = MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE;
	}

	/* 7. Build the plaintext event: outer metadata, inner type/content;
	 *    m.relates_to is authoritative from the clear outer content. */
	decrypted_json = json_object_new();
	json_object_set_string_member(decrypted_json, "event_id", event_id);
	json_object_set_string_member(decrypted_json, "sender", sender);
	json_object_set_string_member(decrypted_json, "room_id", room_id);
	json_object_set_int_member(decrypted_json, "origin_server_ts", ts);
	json_object_set_string_member(decrypted_json, "type", inner_type);
	inner_content = matrix_json_object_copy(inner_content);
	outer_content = matrix_event_get_content(MATRIX_EVENT(event));
	relates = matrix_json_get_object(outer_content, "m.relates_to");
	if (relates != NULL && json_object_get_member(inner_content, "m.relates_to") == NULL)
	{
		JsonObject *mutable_content;

		mutable_content = matrix_e2ee_json_deep_copy(inner_content);
		json_object_unref(inner_content);
		inner_content = mutable_content;
		json_object_set_object_member(inner_content, "m.relates_to", matrix_e2ee_json_deep_copy(relates));
	}
	json_object_set_object_member(decrypted_json, "content", inner_content);
	unsigned_obj = matrix_event_get_unsigned(MATRIX_EVENT(event));
	if (unsigned_obj != NULL)
		json_object_set_object_member(decrypted_json, "unsigned", json_object_ref(unsigned_obj));
	decrypted_node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(decrypted_node, decrypted_json);
	decrypted = matrix_event_new_from_json(decrypted_node, room_id, &local_error);
	if (decrypted == NULL)
		return fail_event(event, local_error, error);

	matrix_encrypted_event_set_result_internal(event, decrypted, verification,
	                                           device != NULL ? device->device_id : NULL, NULL);
	/* the keys behind the verdict, to check it again when trust changes
	 * (a forwarded or backed-up key's changes only with the key) */
	if (verification == MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED)
		matrix_encrypted_event_set_sender_keys_internal(event, NULL, NULL);
	else
		matrix_encrypted_event_set_sender_keys_internal(event, entry->sender_key, entry->sender_ed25519);
	return TRUE;
}

/*
 * reverify_event:
 *
 * The verdict of a decrypted event, checked again against what is known
 * now, exactly as decryption decided it (step 6): the device the
 * session's keys belong to, verified or not.  Only verdicts that depend
 * on trust move (verified, unverified device, unknown device); an event
 * of a forwarded or backed-up key has no sender keys and stays as it is
 * until its sender's own key arrives (upgrade_events()).
 */
static void
reverify_event(
	MatrixCryptoMachine  *self,
	MatrixEncryptedEvent *event
){
	const gchar *curve = matrix_encrypted_event_get_sender_curve25519_internal(event);
	const gchar *ed25519 = matrix_encrypted_event_get_sender_ed25519_internal(event);
	MatrixEventVerification before = matrix_encrypted_event_get_verification(event);
	MatrixEventVerification now;
	MatrixDevice *device;

	if (curve == NULL || matrix_encrypted_event_get_decrypted(event) == NULL ||
	    (before != MATRIX_EVENT_VERIFICATION_VERIFIED && before != MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE &&
	     before != MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE &&
	     before != MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED))
		return;
	device = matrix_crypto_machine_device_by_curve_internal(self, matrix_event_get_sender(MATRIX_EVENT(event)), curve);
	if (device == NULL || g_strcmp0(device->ed25519, ed25519) != 0)
	{
		device = NULL;
		now = MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE;
	}
	else if (matrix_device_is_verified(device))
		now = MATRIX_EVENT_VERIFICATION_VERIFIED;
	else
		now = MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE;
	if (now != before)
		matrix_encrypted_event_set_result_internal(event, matrix_encrypted_event_get_decrypted(event), now,
		                                           device != NULL ? device->device_id : NULL, NULL);
}

/*
 * matrix_crypto_machine_reverify_events_internal:
 * @user_id: (nullable): whose events, or %NULL for everyone's
 *
 * A message's verdict ("verified", "unverified session") was decided
 * when it was decrypted.  When trust changes afterwards (a verification
 * finished, a session was marked verified or not, cross-signing changed)
 * the decrypted events in the loaded timelines are checked again, and
 * those whose verdict moved notify MatrixEncryptedEvent:verification
 * (the timeline re-announces them).  Without this an old message kept
 * "unverified session" after a successful verification.
 */
void
matrix_crypto_machine_reverify_events_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	GListModel *rooms;
	guint r;

	if (self->client == NULL || (rooms = matrix_client_get_rooms(self->client)) == NULL)
		return;
	for (r = 0; r < g_list_model_get_n_items(rooms); r++)
	{
		g_autoptr(MatrixRoom) room = g_list_model_get_item(rooms, r);
		GListModel *timeline;
		guint i;

		if (!matrix_room_is_encrypted(room))
			continue;
		timeline = G_LIST_MODEL(matrix_room_get_timeline(room));
		for (i = 0; i < g_list_model_get_n_items(timeline); i++)
		{
			g_autoptr(MatrixEvent) event = g_list_model_get_item(timeline, i);

			if (MATRIX_IS_ENCRYPTED_EVENT(event) &&
			    (user_id == NULL || g_strcmp0(matrix_event_get_sender(event), user_id) == 0))
				reverify_event(self, MATRIX_ENCRYPTED_EVENT(event));
		}
	}
}

/* Re-attempts every remembered event of @session_id. */
void
matrix_crypto_machine_retry_utd_internal(
	MatrixCryptoMachine *self,
	const gchar         *session_id
){
	g_autoptr(GPtrArray) list = NULL;
	g_autoptr(GPtrArray) events = NULL;
	gpointer stolen_key;
	gpointer stolen_value;
	guint i;

	if (!g_hash_table_steal_extended(self->utd, session_id, &stolen_key, &stolen_value))
		return;
	g_free(stolen_key);
	list = stolen_value;
	events = g_ptr_array_new_with_free_func(g_object_unref);
	for (i = 0; i < list->len; i++)
	{
		MatrixUtdEntry *entry = g_ptr_array_index(list, i);
		gpointer event = g_weak_ref_get(&entry->event);

		if (event != NULL)
			g_ptr_array_add(events, event);
		g_queue_unlink(&self->utd_order, &entry->link);
		matrix_utd_entry_free(entry);
	}
	for (i = 0; i < events->len; i++)
	{
		MatrixEvent *event = g_ptr_array_index(events, i);

		matrix_crypto_machine_decrypt_room_event(self, MATRIX_ENCRYPTED_EVENT(event), NULL);
	}
}

/* ── Key requests ────────────────────────────────────────────────────── */

/* Our own devices that may receive requests and answer them. */
static GPtrArray *
own_verified_devices(
	MatrixCryptoMachine *self
){
	MatrixUserDevices *own;
	GPtrArray *out;
	GHashTableIter iter;
	gpointer value;

	out = g_ptr_array_new();
	own = matrix_crypto_machine_lookup_user_internal(self, self->user_id);
	if (own == NULL)
		return out;
	g_hash_table_iter_init(&iter, own->devices);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixDevice *device;

		device = value;
		if (g_strcmp0(device->device_id, self->device_id) != 0 && matrix_device_is_verified(device))
			g_ptr_array_add(out, device);
	}
	return out;
}

static void
on_plain_to_device_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_send_to_device_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: a to-device message failed: %s", error->message);
}

/* Sends the same plaintext @content to each of @devices. */
static void
send_plain(
	MatrixCryptoMachine *self,
	GPtrArray           *devices,
	const gchar         *event_type,
	JsonObject          *content
){
	g_autoptr(JsonObject) messages = NULL;
	guint i;

	messages = json_object_new();
	for (i = 0; i < devices->len; i++)
	{
		MatrixDevice *device;
		JsonObject *per_user;

		device = g_ptr_array_index(devices, i);
		per_user = matrix_json_get_object(messages, device->user_id);
		if (per_user == NULL)
		{
			per_user = json_object_new();
			json_object_set_object_member(messages, device->user_id, per_user);
		}
		json_object_set_object_member(per_user, device->device_id, json_object_ref(content));
	}
	matrix_crypto_machine_send_to_device_internal(self, event_type, messages, on_plain_to_device_sent, NULL);
}

static void key_request_cancel(MatrixCryptoMachine *self, MatrixKeyRequest *request);

/*
 * Makes room for one more key request; FALSE when all of them are out.
 * At the cap the oldest one is withdrawn if nobody answered it for
 * MATRIX_E2EE_KEY_REQUEST_EXPIRY_MS: the age bounds how many requests
 * events nobody has a key for can make us send.
 */
static gboolean
key_request_make_room(
	MatrixCryptoMachine *self
){
	MatrixKeyRequest *oldest;
	GHashTableIter iter;
	gpointer value;
	gint64 age;

	if (g_hash_table_size(self->key_requests) < MATRIX_E2EE_MAX_KEY_REQUESTS)
		return TRUE;
	oldest = NULL;
	g_hash_table_iter_init(&iter, self->key_requests);
	while (g_hash_table_iter_next(&iter, NULL, &value))
		if (oldest == NULL || ((MatrixKeyRequest *)value)->sent_ms < oldest->sent_ms)
			oldest = value;
	age = g_get_real_time() / 1000 - oldest->sent_ms;
	/* negative: the clock was set back, so the age says nothing */
	if (age >= 0 && age < MATRIX_E2EE_KEY_REQUEST_EXPIRY_MS)
		return FALSE;
	key_request_cancel(self, oldest);
	return TRUE;
}

/* Asks our own verified devices for a missing session (once). */
static void
request_room_key(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id,
	const gchar         *sender_key
){
	g_autoptr(GPtrArray) devices = NULL;
	g_autoptr(JsonObject) content = NULL;
	g_autofree gchar *pair = NULL;
	JsonObject *body;
	MatrixKeyRequest *request;

	if (matrix_crypto_policy_get_accept_forwarded(self->policy) == MATRIX_FORWARDED_KEYS_NONE)
		return;
	pair = matrix_e2ee_pair_key(session_id, room_id);
	if (g_hash_table_contains(self->requested, pair))
		return;
	devices = own_verified_devices(self);
	if (devices->len == 0 || !key_request_make_room(self))
		return;

	request = g_new0(MatrixKeyRequest, 1);
	request->request_id = matrix_http_new_transaction_id();
	request->room_id = g_strdup(room_id);
	request->session_id = g_strdup(session_id);
	request->sender_key = g_strdup(sender_key);
	request->sent_ms = g_get_real_time() / 1000;
	g_hash_table_insert(self->key_requests, request->request_id, request);
	g_hash_table_insert(self->requested, g_steal_pointer(&pair), g_strdup(request->request_id));

	content = json_object_new();
	json_object_set_string_member(content, "action", "request");
	json_object_set_string_member(content, "request_id", request->request_id);
	json_object_set_string_member(content, "requesting_device_id", self->device_id);
	body = json_object_new();
	json_object_set_string_member(body, "algorithm", MATRIX_MEGOLM_ALGORITHM);
	json_object_set_string_member(body, "room_id", room_id);
	json_object_set_string_member(body, "session_id", session_id);
	if (sender_key != NULL)
		json_object_set_string_member(body, "sender_key", sender_key);
	json_object_set_object_member(content, "body", body);
	send_plain(self, devices, "m.room_key_request", content);
}

/* Withdraws a fulfilled or expired request and forgets it. */
static void
key_request_cancel(
	MatrixCryptoMachine *self,
	MatrixKeyRequest    *request
){
	g_autoptr(GPtrArray) devices = NULL;
	g_autoptr(JsonObject) content = NULL;
	g_autofree gchar *pair = NULL;

	devices = own_verified_devices(self);
	content = json_object_new();
	json_object_set_string_member(content, "action", "request_cancellation");
	json_object_set_string_member(content, "request_id", request->request_id);
	json_object_set_string_member(content, "requesting_device_id", self->device_id);
	if (devices->len > 0)
		send_plain(self, devices, "m.room_key_request", content);
	pair = matrix_e2ee_pair_key(request->session_id, request->room_id);
	g_hash_table_remove(self->requested, pair);
	g_hash_table_remove(self->key_requests, request->request_id);
}

static void
on_forward_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_send_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: could not forward a room key: %s", error->message);
}

/* Answers an m.room_key_request, only for our own verified devices. */
void
matrix_crypto_machine_handle_key_request_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	JsonObject          *content
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) forward = NULL;
	g_autoptr(GPtrArray) devices = NULL;
	MatrixInboundEntry *entry;
	MatrixDevice *device;
	JsonObject *body;
	JsonArray *chain;
	const gchar *requesting;
	gchar *exported;
	guint i;

	if (g_strcmp0(matrix_json_object_get_string(content, "action"), "request") != 0)
		return;
	requesting = matrix_json_object_get_string(content, "requesting_device_id");
	if (g_strcmp0(sender, self->user_id) != 0 || requesting == NULL || g_strcmp0(requesting, self->device_id) == 0)
		return;
	device = matrix_crypto_machine_get_device(self, sender, requesting);
	if (device == NULL || !matrix_device_is_verified(device))
	{
		g_debug("E2EE: ignoring a key request from an unverified device");
		return;
	}
	body = matrix_json_get_object(content, "body");
	entry = body != NULL ? matrix_crypto_machine_lookup_inbound_internal(
		self, matrix_json_object_get_string(body, "room_id"), matrix_json_object_get_string(body, "session_id")) :
		NULL;
	if (entry == NULL)
		return;

	exported = matrix_megolm_inbound_session_export_at(
		entry->session, matrix_megolm_inbound_session_get_first_known_index(entry->session), &error);
	if (exported == NULL)
		return;
	forward = json_object_new();
	json_object_set_string_member(forward, "algorithm", MATRIX_MEGOLM_ALGORITHM);
	json_object_set_string_member(forward, "room_id", entry->room_id);
	json_object_set_string_member(forward, "sender_key", entry->sender_key);
	json_object_set_string_member(forward, "session_id", entry->session_id);
	json_object_set_string_member(forward, "session_key", exported);
	matrix_secure_free_string(exported);
	json_object_set_string_member(forward, "sender_claimed_ed25519_key",
	                              entry->sender_ed25519 != NULL ? entry->sender_ed25519 : "");
	chain = json_array_new();
	for (i = 0; entry->forwarding_chain != NULL && entry->forwarding_chain[i] != NULL; i++)
		json_array_add_string_element(chain, entry->forwarding_chain[i]);
	json_object_set_array_member(forward, "forwarding_curve25519_key_chain", chain);
	devices = g_ptr_array_new();
	g_ptr_array_add(devices, device);
	matrix_crypto_machine_send_olm_async_internal(self, devices, "m.forwarded_room_key", forward,
	                                              on_forward_sent, NULL);
	/* The send keeps a private copy; this one holds the exported session
	 * key and was freed unwiped (VENTURE #831), unlike the m.room_key and
	 * m.secret.send paths beside it. */
	matrix_e2ee_json_wipe_object(forward);
}

/* ── Encryption jobs ─────────────────────────────────────────────────── */

typedef struct
{
	MatrixRoom  *room;
	gchar       *room_id;
	gchar       *event_type;
	JsonObject  *content;
	GHashTable  *users;      /* recipients' user ids */
	GPtrArray   *share;      /* MatrixDevice* refs that may receive the key */
	GHashTable  *withhold;   /* MatrixDevice* -> code */
	gchar       *verification_peer;   /* in-room verification: the other user */
	MatrixOutboundEntry *dedicated;  /* its one-message session (owned) */
	JsonObject  *encrypted;  /* the result, while the ratchet is being stored */
	GHashTable  *asked;      /* members (user id -> MatrixMembership) as of the running /members request, or NULL */
	GHashTable  *lists_asked;/* recipients whose device lists were asked for */
	gint64       deadline_us;/* monotonic: until when the job waits for silent servers; 0: did not yet */
	guint        waits;      /* how often it did */
} EncryptJob;

static void
encrypt_job_free(
	gpointer data
){
	EncryptJob *job;

	job = data;
	g_clear_object(&job->room);
	g_free(job->room_id);
	g_free(job->event_type);
	g_clear_pointer(&job->content, json_object_unref);
	g_clear_pointer(&job->users, g_hash_table_unref);
	g_clear_pointer(&job->asked, g_hash_table_unref);
	g_clear_pointer(&job->lists_asked, g_hash_table_unref);
	g_clear_pointer(&job->share, g_ptr_array_unref);
	g_clear_pointer(&job->withhold, g_hash_table_unref);
	g_free(job->verification_peer);
	g_clear_pointer(&job->dedicated, matrix_outbound_entry_free);
	g_clear_pointer(&job->encrypted, json_object_unref);
	g_free(job);
}

static void run_next_job(MatrixCryptoMachine *self, const gchar *room_id);

/* The session @job encrypts with: its own for a verification message,
 * else the room's. */
static MatrixOutboundEntry *
job_entry(
	MatrixCryptoMachine *self,
	EncryptJob          *job
){
	if (job->dedicated != NULL)
		return job->dedicated;
	return g_hash_table_lookup(self->outbound, job->room_id);
}

/* Completes @task (the head of its room's queue) and starts the next. */
static void
finish_job(
	MatrixCryptoMachine *self,
	GTask               *task,
	JsonObject          *result,
	GError              *error
){
	g_autofree gchar *room_id = NULL;
	GQueue *queue;

	room_id = g_strdup(((EncryptJob *)g_task_get_task_data(task))->room_id);
	queue = g_hash_table_lookup(self->room_jobs, room_id);
	if (queue != NULL && g_queue_peek_head(queue) == task)
		g_queue_pop_head(queue);
	if (error != NULL)
		g_task_return_error(task, error);
	else
		g_task_return_pointer(task, result, (GDestroyNotify)json_object_unref);
	g_object_unref(task);
	run_next_job(self, room_id);
}

/* The classification of one device under the policy. */
static const gchar *
withheld_code_for(
	MatrixCryptoMachine *self,
	MatrixDevice        *device
){
	MatrixKeyShareMode mode;

	if (matrix_device_is_blocked(device))
		return "m.blacklisted";
	/* MSC3814: never encrypt to a dehydrated device its owner has not
	 * cross-signed, whatever the local trust or policy says. */
	if (device->dehydrated && !matrix_device_is_signed_by_owner(device))
		return "m.unverified";
	if (matrix_device_is_verified(device))
		return NULL;
	if (matrix_crypto_policy_get_blacklist_unverified(self->policy))
		return "m.unverified";
	mode = matrix_crypto_policy_get_share_keys_with(self->policy);
	if (mode == MATRIX_KEY_SHARE_ALL)
		return NULL;
	if (mode == MATRIX_KEY_SHARE_CROSS_SIGNED && matrix_device_is_signed_by_owner(device))
		return NULL;
	return "m.unverified";
}

/*
 * verification_peer_code:
 *
 * The classification of the other party's devices for an in-room
 * verification message.  Verifying is how an unverified device becomes
 * trusted, so the share policy cannot apply here: under the default
 * "verified" policy the other party could never read our ready/start/key
 * messages and the flow deadlocked (found against Element).  This is safe
 * because the message gets a one-message session of its own
 * (new_outbound(dedicated)), never the room's, so nothing else in the
 * room becomes readable; the flow's security rests on the SAS comparison,
 * not on the secrecy of these messages.  Blocked devices and dehydrated
 * devices their owner did not sign stay excluded.
 */
static const gchar *
verification_peer_code(
	MatrixDevice *device
){
	if (matrix_device_is_blocked(device))
		return "m.blacklisted";
	if (device->dehydrated && !matrix_device_is_signed_by_owner(device))
		return "m.unverified";
	return NULL;
}

/* Rotation parameters from m.room.encryption, clamped. */
static void
rotation_params(
	MatrixRoom *room,
	gint64     *ms,
	guint32    *msgs
){
	MatrixEvent *state;
	JsonObject *content;
	gint64 value;

	*ms = DEFAULT_ROTATION_MS;
	*msgs = DEFAULT_ROTATION_MSGS;
	state = matrix_room_get_state_event(room, "m.room.encryption", "");
	content = state != NULL ? matrix_event_get_content(state) : NULL;
	if (content == NULL)
		return;
	if (matrix_json_object_get_int(content, "rotation_period_ms", &value) && value > 0)
		*ms = MIN(value, MATRIX_MEGOLM_MAX_ROTATION_MS);
	if (matrix_json_object_get_int(content, "rotation_period_msgs", &value) && value > 0)
		*msgs = (guint32)MIN(value, MATRIX_MEGOLM_MAX_ROTATION_MSGS);
}

/* Creates a fresh outbound session for the room, keeping our own
 * inbound copy so we can read our messages. */
static MatrixOutboundEntry *
new_outbound(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	gboolean             dedicated,
	GError             **error
){
	g_autoptr(MatrixMegolmSession) session = NULL;
	g_autoptr(MatrixMegolmInboundSession) inbound = NULL;
	MatrixOutboundEntry *entry;
	gchar *key;

	session = matrix_crypto_provider_create_megolm_session(self->provider, error);
	if (session == NULL)
		return NULL;
	key = matrix_megolm_session_get_session_key(session, error);
	if (key == NULL)
		return NULL;
	inbound = matrix_crypto_provider_create_megolm_inbound_session(self->provider, key, error);
	matrix_secure_free_string(key);
	if (inbound == NULL ||
	    !matrix_crypto_machine_add_inbound_internal(self, inbound, matrix_room_get_room_id(room), self->curve25519,
	                                                self->ed25519, NULL, MATRIX_KEY_SOURCE_OWN, FALSE, error))
		return NULL;

	entry = g_new0(MatrixOutboundEntry, 1);
	entry->session = g_steal_pointer(&session);
	entry->room_id = g_strdup(matrix_room_get_room_id(room));
	entry->session_id = matrix_megolm_session_get_session_id(entry->session);
	entry->created_ms = g_get_real_time() / 1000;
	rotation_params(room, &entry->rotation_ms, &entry->rotation_msgs);
	entry->shared = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	entry->addressed = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	entry->withheld = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	entry->dedicated = dedicated;
	/* a dedicated session belongs to its job, not to the room */
	if (dedicated)
		return entry;
	g_hash_table_replace(self->outbound, g_strdup(entry->room_id), entry);
	save_outbound(self, entry);
	return entry;
}

/* Whether every device in @holders ("user|device" -> curve25519) is still in
 * @allowed ("user|device" -> MatrixDevice*), with the same identity key. */
static gboolean
all_allowed(
	GHashTable *holders,
	GHashTable *allowed
){
	GHashTableIter iter;
	gpointer key;
	gpointer value;

	g_hash_table_iter_init(&iter, holders);
	while (g_hash_table_iter_next(&iter, &key, &value))
	{
		MatrixDevice *device;

		device = g_hash_table_lookup(allowed, key);
		if (device == NULL || g_strcmp0(device->curve25519, value) != 0)
			return FALSE;
	}
	return TRUE;
}

/* Whether @entry must rotate before sharing with @job's recipients. */
static gboolean
needs_rotation(
	MatrixCryptoMachine *self,
	MatrixOutboundEntry *entry,
	EncryptJob          *job
){
	g_autoptr(GHashTable) allowed = NULL;
	gint64 now;
	guint i;

	now = g_get_real_time() / 1000;
	if (entry->invalidated || entry->message_count >= entry->rotation_msgs ||
	    now - entry->created_ms >= entry->rotation_ms || now < entry->created_ms)
		return TRUE;

	/* Everyone who holds the key, or may hold it (a request nobody
	 * confirmed can have been delivered), must still be an allowed
	 * recipient, with the same identity key. */
	allowed = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	for (i = 0; i < job->share->len; i++)
	{
		MatrixDevice *device;

		device = g_ptr_array_index(job->share, i);
		g_hash_table_insert(allowed, matrix_e2ee_pair_key(device->user_id, device->device_id), device);
	}
	return !all_allowed(entry->shared, allowed) || !all_allowed(entry->addressed, allowed);
}

static void
on_withheld_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_send_to_device_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: could not send withheld notices: %s", error->message);
}

/* Sends m.room_key.withheld to excluded devices not yet told. */
static void
send_withheld(
	MatrixCryptoMachine *self,
	MatrixOutboundEntry *entry,
	EncryptJob          *job
){
	g_autoptr(JsonObject) messages = NULL;
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	gboolean any;

	messages = json_object_new();
	any = FALSE;
	g_hash_table_iter_init(&iter, job->withhold);
	while (g_hash_table_iter_next(&iter, &key, &value))
	{
		MatrixDevice *device;
		JsonObject *content;
		JsonObject *per_user;
		g_autofree gchar *pair = NULL;
		const gchar *code;

		device = key;
		code = value;
		pair = matrix_e2ee_pair_key(device->user_id, device->device_id);
		if (g_strcmp0(g_hash_table_lookup(entry->withheld, pair), code) == 0)
			continue;
		content = json_object_new();
		json_object_set_string_member(content, "algorithm", MATRIX_MEGOLM_ALGORITHM);
		json_object_set_string_member(content, "code", code);
		json_object_set_string_member(content, "reason",
		                              strcmp(code, "m.blacklisted") == 0 ? "The sender has blocked you." :
		                              strcmp(code, "m.no_olm") == 0 ? "Unable to establish a secure channel." :
		                              "The sender only shares keys with verified devices.");
		json_object_set_string_member(content, "room_id", entry->room_id);
		json_object_set_string_member(content, "session_id", entry->session_id);
		json_object_set_string_member(content, "sender_key", self->curve25519);
		json_object_set_string_member(content, "from_device", self->device_id);
		per_user = matrix_json_get_object(messages, device->user_id);
		if (per_user == NULL)
		{
			per_user = json_object_new();
			json_object_set_object_member(messages, device->user_id, per_user);
		}
		json_object_set_object_member(per_user, device->device_id, content);
		g_hash_table_replace(entry->withheld, g_steal_pointer(&pair), g_strdup(code));
		any = TRUE;
	}
	if (!any)
		return;
	save_outbound(self, entry);
	matrix_crypto_machine_send_to_device_internal(self, "m.room_key.withheld", messages, on_withheld_sent, NULL);
}

/* The advanced ratchet is on disk (or is not): the event may be sent. */
static void
on_ratchet_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	EncryptJob *job;
	GError *error;

	task = user_data;
	self = g_object_ref(g_task_get_source_object(task));
	job = g_task_get_task_data(task);
	error = NULL;
	if (matrix_store_flush_finish(MATRIX_STORE(source), result, &error))
		finish_job(self, task, g_steal_pointer(&job->encrypted), NULL);
	else
	{
		g_warning("E2EE: not sending an event whose session could not be stored: %s", error->message);
		finish_job(self, task, NULL, error);
	}
	matrix_crypto_machine_op_end_internal(self);
	g_object_unref(self);
}

/* Megolm-encrypts the job's event and finishes the job once the session
 * that did is stored: were the event sent first, a crash in between would
 * bring back the session as it was, and the next message would use the
 * same message key again. */
static void
encrypt_and_finish(
	MatrixCryptoMachine *self,
	GTask               *task,
	MatrixOutboundEntry *entry
){
	EncryptJob *job;
	MatrixStore *store;
	g_autoptr(JsonObject) payload = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autofree gchar *json = NULL;
	JsonObject *result;
	JsonObject *relates;
	GError *error;
	gchar *ciphertext;

	job = g_task_get_task_data(task);
	error = NULL;
	payload = json_object_new();
	json_object_set_string_member(payload, "type", job->event_type);
	json_object_set_object_member(payload, "content", json_object_ref(job->content));
	json_object_set_string_member(payload, "room_id", job->room_id);
	json = matrix_json_object_to_string(payload);
	plaintext = matrix_secure_bytes_new(json, strlen(json));
	matrix_secure_wipe(json, strlen(json));
	ciphertext = matrix_megolm_session_encrypt(entry->session, plaintext, &error);
	if (ciphertext == NULL)
	{
		finish_job(self, task, NULL, error);
		return;
	}
	entry->message_count++;
	save_outbound(self, entry);

	result = json_object_new();
	json_object_set_string_member(result, "algorithm", MATRIX_MEGOLM_ALGORITHM);
	json_object_set_string_member(result, "ciphertext", ciphertext);
	g_free(ciphertext);
	json_object_set_string_member(result, "session_id", entry->session_id);
	json_object_set_string_member(result, "sender_key", self->curve25519);
	json_object_set_string_member(result, "device_id", self->device_id);
	relates = matrix_json_get_object(job->content, "m.relates_to");
	if (relates != NULL)
		json_object_set_object_member(result, "m.relates_to", matrix_e2ee_json_deep_copy(relates));
	store = matrix_crypto_machine_get_store_internal(self);
	if (entry->dedicated || store == NULL)
	{
		/* a dedicated session is never used again */
		finish_job(self, task, result, NULL);
		return;
	}
	job->encrypted = result;
	matrix_crypto_machine_op_begin_internal(self);
	matrix_store_flush_async(store, NULL, on_ratchet_stored, task);
}

static void
on_room_keys_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	GError *error;
	MatrixOutboundEntry *entry;
	JsonObject *sent;
	EncryptJob *job;
	guint i;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	job = g_task_get_task_data(task);
	sent = g_object_get_data(G_OBJECT(task), "sent");
	error = NULL;
	entry = job_entry(self, job);
	if (!matrix_crypto_machine_send_to_device_finish_internal(self, result, &error))
	{
		finish_job(self, task, NULL, error);
		return;
	}
	if (entry == NULL)
	{
		finish_job(self, task, NULL, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_FAILED,
		                                                 "The outbound session disappeared"));
		return;
	}

	/* Only now do these devices hold the key for certain: they are not
	 * sent it again. */
	for (i = 0; i < job->share->len; i++)
	{
		MatrixDevice *device;
		g_autofree gchar *pair = NULL;

		device = g_ptr_array_index(job->share, i);
		pair = matrix_e2ee_pair_key(device->user_id, device->device_id);
		if (sent != NULL && json_object_has_member(sent, pair))
		{
			g_hash_table_remove(entry->addressed, pair);
			g_hash_table_replace(entry->shared, g_steal_pointer(&pair), g_strdup(device->curve25519));
		}
	}
	save_outbound(self, entry);
	send_withheld(self, entry, job);
	encrypt_and_finish(self, task, entry);
}

/* ── Waiting for a server that does not answer ───────────────────────── */

static gboolean
on_servers_waited(
	gpointer user_data
){
	GTask *task = user_data;
	EncryptJob *job = g_task_get_task_data(task);
	g_autoptr(MatrixCryptoMachine) self = g_object_ref(g_task_get_source_object(task));

	/* From the start: members and devices may have changed. */
	g_clear_pointer(&job->users, g_hash_table_unref);
	g_clear_pointer(&job->lists_asked, g_hash_table_unref);
	g_ptr_array_set_size(job->share, 0);
	g_hash_table_remove_all(job->withhold);
	if (g_cancellable_is_cancelled(self->cancellable))
		finish_job(self, task, NULL, g_error_new_literal(G_IO_ERROR, G_IO_ERROR_CANCELLED,
		                                                 "The crypto machine was stopped"));
	else
		run_next_job(self, job->room_id);
	matrix_crypto_machine_op_end_internal(self);
	return G_SOURCE_REMOVE;
}

/*
 * wait_for_servers:
 *
 * Has the job at the head of its room's queue wait, and start over, while
 * a server it needs something from does not answer but may in a moment
 * (matrix_server_state_awaited_internal()).  The job waits itself: whoever
 * asked for the encryption would have to know how long to go on trying,
 * and a send queue that gives up first leaves the room blocked behind a
 * failed message.  Bounded for the job as a whole, whatever servers there
 * are.
 *
 * Returns: %FALSE when the job waited long enough: it goes on without them
 */
static gboolean
wait_for_servers(
	MatrixCryptoMachine *self,
	GTask               *task
){
	EncryptJob *job = g_task_get_task_data(task);
	gint64 now = matrix_e2ee_monotonic_us();
	gint64 left;

	if (job->deadline_us == 0)
		job->deadline_us = now + MATRIX_E2EE_GRACE_MS * 1000;
	left = (job->deadline_us - now) / 1000;
	if (left <= 0)
		return FALSE;
	matrix_crypto_machine_op_begin_internal(self);
	matrix_timeout_add(matrix_context_of(G_OBJECT(self)), (guint)MIN(G_GINT64_CONSTANT(1000) << job->waits, left + 1),
	                   on_servers_waited, task);
	job->waits++;
	return TRUE;
}

/*
 * keyless_error:
 *
 * After the claim: whether a device that has to get the key has no Olm
 * session because of a failure that may pass, a claim that failed
 * (@claim_error) or one its server did not answer (@wait).  Sent now, the
 * message would be unreadable there for good, although it counts as sent.
 * A device known to have no key to give does not count: it is told
 * (m.no_olm), or was already, and does not hold up the room.
 *
 * Returns: (transfer full) (nullable): the error, or %NULL to go on
 */
static GError *
keyless_error(
	MatrixCryptoMachine *self,
	EncryptJob          *job,
	MatrixOutboundEntry *entry,
	const GError        *claim_error,
	gboolean            *wait
){
	guint i;

	*wait = FALSE;
	for (i = 0; i < job->share->len; i++)
	{
		g_autofree gchar *pair = NULL;
		MatrixDevice *device;
		MatrixUserDevices *user;

		device = g_ptr_array_index(job->share, i);
		pair = matrix_e2ee_pair_key(device->user_id, device->device_id);
		if (g_hash_table_contains(entry->shared, pair) || device->curve25519 == NULL || device->keyless ||
		    g_strcmp0(g_hash_table_lookup(entry->withheld, pair), "m.no_olm") == 0 ||
		    matrix_crypto_machine_has_olm_session_internal(self, device->curve25519))
			continue;
		if (claim_error != NULL)
		{
			GError *error = g_error_copy(claim_error);

			g_prefix_error(&error, "Could not give device %s of %s the key: ", device->device_id, device->user_id);
			return error;
		}
		user = matrix_crypto_machine_lookup_user_internal(self, device->user_id);
		if (user != NULL && user->server->silent && matrix_server_state_awaited_internal(user->server))
			*wait = TRUE;
	}
	return NULL;
}

static void
on_job_olm_ready(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	EncryptJob *job;
	MatrixOutboundEntry *entry;
	g_autoptr(GError) olm_error = NULL;
	g_autoptr(JsonObject) messages = NULL;
	g_autoptr(JsonObject) room_key = NULL;
	JsonObject *sent;
	GError *error;
	gchar *session_key;
	gboolean wait;
	guint i;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	job = g_task_get_task_data(task);
	error = NULL;
	matrix_crypto_machine_ensure_olm_finish_internal(self, result, &olm_error);
	entry = job_entry(self, job);
	if (entry == NULL)
	{
		finish_job(self, task, NULL, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_FAILED,
		                                                 "The outbound session disappeared"));
		return;
	}
	error = keyless_error(self, job, entry, olm_error, &wait);
	if (error != NULL)
	{
		finish_job(self, task, NULL, error);
		return;
	}
	if (wait && wait_for_servers(self, task))
		return;

	/* The current ratchet state is what new recipients get. */
	session_key = matrix_megolm_session_get_session_key(entry->session, &error);
	if (session_key == NULL)
	{
		finish_job(self, task, NULL, error);
		return;
	}
	room_key = json_object_new();
	json_object_set_string_member(room_key, "algorithm", MATRIX_MEGOLM_ALGORITHM);
	json_object_set_string_member(room_key, "room_id", job->room_id);
	json_object_set_string_member(room_key, "session_id", entry->session_id);
	json_object_set_string_member(room_key, "session_key", session_key);
	matrix_secure_free_string(session_key);

	messages = json_object_new();
	sent = json_object_new();
	g_object_set_data_full(G_OBJECT(task), "sent", sent, (GDestroyNotify)json_object_unref);
	for (i = 0; i < job->share->len; i++)
	{
		g_autoptr(GError) local_error = NULL;
		g_autofree gchar *pair = NULL;
		MatrixDevice *device;
		JsonObject *encrypted;
		JsonObject *per_user;

		device = g_ptr_array_index(job->share, i);
		pair = matrix_e2ee_pair_key(device->user_id, device->device_id);
		if (g_hash_table_contains(entry->shared, pair))
			continue;
		encrypted = matrix_crypto_machine_olm_encrypt_internal(self, device, "m.room_key", room_key, &local_error);
		if (encrypted == NULL)
		{
			/* No Olm channel: tell the device instead of silently
			 * leaving it out. */
			g_hash_table_replace(job->withhold, g_object_ref(device), g_strdup("m.no_olm"));
			continue;
		}
		per_user = matrix_json_get_object(messages, device->user_id);
		if (per_user == NULL)
		{
			per_user = json_object_new();
			json_object_set_object_member(messages, device->user_id, per_user);
		}
		json_object_set_object_member(per_user, device->device_id, encrypted);
		json_object_set_boolean_member(sent, pair, TRUE);
		g_hash_table_replace(entry->addressed, g_steal_pointer(&pair), g_strdup(device->curve25519));
	}
	matrix_e2ee_json_wipe_object(room_key);
	/* On disk before the request leaves (sending waits for the store): the
	 * answer may be lost, or withheld by the server, after the key was
	 * delivered, and the session has to end when one of them leaves. */
	if (json_object_get_size(sent) > 0)
		save_outbound(self, entry);
	matrix_crypto_machine_send_to_device_internal(self, "m.room.encrypted", messages, on_room_keys_sent, task);
}

/* Classifies devices, rotates if needed and shares the key. */
static void
share_and_encrypt(
	MatrixCryptoMachine *self,
	GTask               *task
){
	EncryptJob *job;
	MatrixOutboundEntry *entry;
	GHashTableIter iter;
	gpointer key;
	GError *error;

	job = g_task_get_task_data(task);
	error = NULL;

	/* 1. Classify every device of every recipient.  A verification message
	 *    goes to our own devices (by policy) and the other party's only. */
	g_hash_table_iter_init(&iter, job->users);
	while (g_hash_table_iter_next(&iter, &key, NULL))
	{
		MatrixUserDevices *user;
		GHashTableIter diter;
		gpointer dvalue;
		gboolean peer;

		/* our own devices never count as "the peer": a verification with
		 * another of our sessions (or a request injected under our own user
		 * id) must not widen sharing to our unverified devices */
		peer = job->verification_peer != NULL && g_strcmp0(job->verification_peer, self->user_id) != 0 &&
		       g_strcmp0(key, job->verification_peer) == 0;
		if (job->verification_peer != NULL && !peer && g_strcmp0(key, self->user_id) != 0)
			continue;
		user = matrix_crypto_machine_lookup_user_internal(self, key);
		if (user == NULL)
			continue;
		g_hash_table_iter_init(&diter, user->devices);
		while (g_hash_table_iter_next(&diter, NULL, &dvalue))
		{
			MatrixDevice *device;
			const gchar *code;

			device = dvalue;
			if (device->deleted ||
			    (g_strcmp0(device->user_id, self->user_id) == 0 && g_strcmp0(device->device_id, self->device_id) == 0))
				continue;
			code = peer ? verification_peer_code(device) : withheld_code_for(self, device);
			if (code == NULL)
				g_ptr_array_add(job->share, g_object_ref(device));
			else
				g_hash_table_replace(job->withhold, g_object_ref(device), g_strdup(code));
		}
	}

	/* 2. Rotate if needed; a verification message gets a session of its own. */
	if (job->verification_peer != NULL)
	{
		if (job->dedicated == NULL)   /* else from before a wait */
			job->dedicated = new_outbound(self, job->room, TRUE, &error);
		if (job->dedicated == NULL)
		{
			finish_job(self, task, NULL, error);
			return;
		}
		matrix_crypto_machine_ensure_olm_async_internal(self, job->share, NULL, on_job_olm_ready, task);
		return;
	}
	entry = g_hash_table_lookup(self->outbound, job->room_id);
	if (entry == NULL || needs_rotation(self, entry, job))
	{
		entry = new_outbound(self, job->room, FALSE, &error);
		if (entry == NULL)
		{
			finish_job(self, task, NULL, error);
			return;
		}
	}

	/* 3. Olm channels for devices that do not have the key yet. */
	matrix_crypto_machine_ensure_olm_async_internal(self, job->share, NULL, on_job_olm_ready, task);
}

static void query_job_devices(MatrixCryptoMachine *self, GTask *task);

/* Whether nobody ever told us the devices of some recipient, not counting
 * those whose own server does not answer (#1001: it cannot hold up the
 * room; they are asked for again on its back-off).  @wait: whether one of
 * those servers may still answer in a moment. */
static gboolean
unlisted_recipient(
	MatrixCryptoMachine *self,
	EncryptJob          *job,
	gboolean            *wait
){
	GHashTableIter iter;
	gpointer key;
	gboolean unlisted = FALSE;

	*wait = FALSE;
	g_hash_table_iter_init(&iter, job->users);
	while (g_hash_table_iter_next(&iter, &key, NULL))
	{
		MatrixUserDevices *user;

		user = matrix_crypto_machine_lookup_user_internal(self, key);
		if (user == NULL || user->listed)
			continue;
		if (user->query_failures == 0)
			unlisted = TRUE;
		else if (matrix_server_state_awaited_internal(user->server))
			*wait = TRUE;
	}
	return unlisted;
}

static void
on_job_devices(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	GError *error;
	gboolean wait;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	error = NULL;
	if (matrix_crypto_machine_ensure_devices_finish_internal(self, result, &error))
	{
		/* one query names MATRIX_E2EE_MAX_QUERY_USERS users at most */
		query_job_devices(self, task);
		return;
	}
	if (unlisted_recipient(self, g_task_get_task_data(task), &wait))
	{
		/* Their devices would neither get the key nor be told. */
		g_prefix_error(&error, "Could not ask for the devices of a recipient: ");
		finish_job(self, task, NULL, error);
		return;
	}
	/* Stale lists only mean fewer recipients; never more. */
	g_debug("E2EE: device query before sending failed: %s", error->message);
	g_error_free(error);
	share_and_encrypt(self, task);
}

/*
 * Refreshes the device lists of the job's recipients, as many queries as
 * that takes, each list once; then shares the key.  A list of a server
 * that just failed to answer is left out until it is due again, but not
 * the first one of somebody whose server is still waited for.
 */
static void
query_job_devices(
	MatrixCryptoMachine *self,
	GTask               *task
){
	EncryptJob *job;
	g_autoptr(GPtrArray) ids = NULL;
	GHashTableIter iter;
	gpointer key;
	gboolean wait;
	gint64 now;

	job = g_task_get_task_data(task);
	now = matrix_e2ee_monotonic_us();
	ids = g_ptr_array_new();
	if (job->lists_asked == NULL)
	{
		job->lists_asked = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
		g_hash_table_iter_init(&iter, job->users);
		while (g_hash_table_iter_next(&iter, &key, NULL))
			g_ptr_array_add(ids, key);
		g_ptr_array_add(ids, NULL);
		matrix_crypto_machine_track_users_internal(self, (const gchar * const *)ids->pdata);
		g_ptr_array_set_size(ids, 0);
	}
	g_hash_table_iter_init(&iter, job->users);
	while (ids->len < MATRIX_E2EE_MAX_QUERY_USERS && g_hash_table_iter_next(&iter, &key, NULL))
	{
		MatrixUserDevices *user = matrix_crypto_machine_lookup_user_internal(self, key);

		if (user == NULL || !user->outdated || g_hash_table_contains(job->lists_asked, key))
			continue;
		/* asked once more right after the wait, as a claim is */
		if (!user->listed && (user->query_passed || matrix_server_state_awaited_internal(user->server)))
			user->query_retry_us = 0;
		if (user->query_retry_us > now && (user->listed || user->query_failures > 0))
			continue;
		user->query_retry_us = 0;
		g_hash_table_add(job->lists_asked, g_strdup(key));
		g_ptr_array_add(ids, key);
	}
	if (ids->len > 0)
	{
		g_ptr_array_add(ids, NULL);
		matrix_crypto_machine_ensure_devices_async_internal(self, (const gchar * const *)ids->pdata, NULL,
		                                                    on_job_devices, task);
		return;
	}
	unlisted_recipient(self, job, &wait);
	if (wait && wait_for_servers(self, task))
		return;
	share_and_encrypt(self, task);
}

/* The job at the head of @room_id's queue: the only one that runs. */
static EncryptJob *
running_job(
	MatrixCryptoMachine *self,
	const gchar         *room_id
){
	GQueue *queue;

	queue = room_id != NULL ? g_hash_table_lookup(self->room_jobs, room_id) : NULL;
	return queue != NULL && !g_queue_is_empty(queue) ? g_task_get_task_data(g_queue_peek_head(queue)) : NULL;
}

/*
 * matrix_crypto_machine_room_gap_internal:
 * Sync skipped part of @room's timeline (a limited batch).  With lazy
 * loading it names only the members it needs, so somebody may have left
 * in the part that was skipped: the member list is asked for again
 * before the next message, and a list on its way may be too old to use.
 */
void
matrix_crypto_machine_room_gap_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room
){
	const gchar *room_id = matrix_room_get_room_id(room);
	EncryptJob *job;

	g_hash_table_remove(self->members_loaded, room_id);
	job = running_job(self, room_id);
	if (job != NULL)
		g_clear_pointer(&job->asked, g_hash_table_unref);
}

/* Every member we know of @room: user id -> MatrixMembership. */
static GHashTable *
known_members(
	MatrixRoom *room
){
	GHashTable *set;
	GListModel *members;
	guint i;
	guint n;

	set = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	members = matrix_room_get_members(room);
	n = members != NULL ? g_list_model_get_n_items(members) : 0;
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRoomMember) member = g_list_model_get_item(members, i);

		g_hash_table_insert(set, g_strdup(matrix_room_member_get_user_id(member)),
		                    GINT_TO_POINTER((gint)matrix_room_member_get_membership(member)));
	}
	return set;
}

/* Collects the recipients (joined and invited) and refreshes devices. */
static void
collect_members(
	MatrixCryptoMachine *self,
	GTask               *task
){
	EncryptJob *job;
	GHashTable *fetched;
	GListModel *members;
	GHashTableIter iter;
	gpointer key;
	guint i;
	guint n;

	job = g_task_get_task_data(task);
	job->users = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	fetched = g_hash_table_lookup(self->members_loaded, job->room_id);
	if (fetched != NULL)
	{
		g_hash_table_iter_init(&iter, fetched);
		while (g_hash_table_iter_next(&iter, &key, NULL))
			g_hash_table_add(job->users, g_strdup(key));
	}

	/* Live membership wins over the snapshot. */
	members = matrix_room_get_members(job->room);
	n = members != NULL ? g_list_model_get_n_items(members) : 0;
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRoomMember) member = NULL;
		MatrixMembership membership;
		const gchar *user_id;

		member = g_list_model_get_item(members, i);
		user_id = matrix_room_member_get_user_id(member);
		membership = matrix_room_member_get_membership(member);
		if (membership == MATRIX_MEMBERSHIP_JOIN || membership == MATRIX_MEMBERSHIP_INVITE)
			g_hash_table_add(job->users, g_strdup(user_id));
		else
			g_hash_table_remove(job->users, user_id);
	}
	g_hash_table_add(job->users, g_strdup(self->user_id));
	query_job_devices(self, task);
}

static void
on_members_fetched(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	EncryptJob *job;
	GHashTable *set;
	g_autoptr(GPtrArray) changed = NULL;
	JsonArray *chunk;
	guint i;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	job = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_passing_internal(self, result, &error);
	if (root == NULL)
	{
		/* Without the full member list members could silently miss the
		 * key; fail the send so the user can retry instead. */
		finish_job(self, task, NULL, error);
		return;
	}
	if (job->asked == NULL)
	{
		/* a gap since the request: ask again */
		run_next_job(self, job->room_id);
		return;
	}
	set = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	changed = g_ptr_array_new_with_free_func(g_object_unref);
	chunk = matrix_json_get_array(json_node_get_object(root), "chunk");
	for (i = 0; chunk != NULL && i < json_array_get_length(chunk) && i < 100000; i++)
	{
		JsonNode *element;
		JsonObject *event;
		const gchar *state_key;
		const gchar *membership;
		gpointer was;

		element = json_array_get_element(chunk, i);
		if (!JSON_NODE_HOLDS_OBJECT(element))
			continue;
		event = json_node_get_object(element);
		state_key = matrix_json_object_get_string(event, "state_key");
		membership = matrix_json_object_get_string(matrix_json_get_object(event, "content"), "membership");
		if (g_strcmp0(matrix_json_object_get_string(event, "type"), "m.room.member") != 0 ||
		    !matrix_id_is_valid_user_id(state_key))
			continue;
		if (g_strcmp0(membership, "join") == 0 || g_strcmp0(membership, "invite") == 0)
			g_hash_table_add(set, g_strdup(state_key));
		/* the list is newer than what we had of somebody we heard
		 * nothing of since we asked: one who left and came back in a
		 * gap would be left out for good, as what we have wins below */
		if (membership != NULL && g_strcmp0(state_key, self->user_id) != 0 &&
		    g_hash_table_lookup_extended(job->asked, state_key, NULL, &was) &&
		    matrix_membership_from_string(membership) != (MatrixMembership)GPOINTER_TO_INT(was))
		{
			MatrixEvent *member = matrix_event_new_from_json(element, job->room_id, NULL);

			if (member == NULL)
				continue;   /* malformed: left, if it is a member's */
			g_ptr_array_add(changed, member);
		}
		g_hash_table_remove(job->asked, state_key);   /* listed: left are those who are not */
	}
	matrix_room_members_changed_internal(job->room, changed);
	/*
	 * Somebody we had as a member before we asked, of whom we heard
	 * nothing since and who is not in the list, left while we did not
	 * see it (a gap in sync, or before a restart).  Only a whole list
	 * that has ourselves in it says so.
	 */
	if (i > 0 && i == json_array_get_length(chunk) && g_hash_table_contains(set, self->user_id))
	{
		g_autoptr(GPtrArray) left = g_ptr_array_new();
		GHashTableIter iter;
		gpointer key;
		gpointer was;

		g_hash_table_iter_init(&iter, job->asked);
		while (g_hash_table_iter_next(&iter, &key, &was))
			if (GPOINTER_TO_INT(was) == MATRIX_MEMBERSHIP_JOIN ||
			    GPOINTER_TO_INT(was) == MATRIX_MEMBERSHIP_INVITE)
				g_ptr_array_add(left, key);
		matrix_room_members_left_internal(job->room, left);
	}
	g_clear_pointer(&job->asked, g_hash_table_unref);
	g_hash_table_replace(self->members_loaded, g_strdup(job->room_id), set);
	collect_members(self, task);
}

/* Starts the job at the head of @room_id's queue, if any. */
static void
run_next_job(
	MatrixCryptoMachine *self,
	const gchar         *room_id
){
	GQueue *queue;
	GTask *task;
	EncryptJob *job;
	g_autofree gchar *path = NULL;
	g_autofree gchar *escaped = NULL;
	g_autoptr(GHashTable) query = NULL;

	queue = g_hash_table_lookup(self->room_jobs, room_id);
	if (queue == NULL || g_queue_is_empty(queue))
	{
		g_hash_table_remove(self->room_jobs, room_id);
		return;
	}
	task = g_queue_peek_head(queue);
	job = g_task_get_task_data(task);
	if (g_task_return_error_if_cancelled(task))
	{
		g_autofree gchar *id = g_strdup(room_id);   /* may be the job's own */

		g_queue_pop_head(queue);
		g_object_unref(task);
		run_next_job(self, id);
		return;
	}
	if (g_hash_table_contains(self->members_loaded, room_id))
	{
		collect_members(self, task);
		return;
	}
	escaped = matrix_http_escape_path_segment(room_id);
	path = g_strconcat("/_matrix/client/v3/rooms/", escaped, "/members", NULL);
	query = g_hash_table_new(g_str_hash, g_str_equal);
	g_hash_table_insert(query, (gpointer)"not_membership", (gpointer)"leave");
	g_clear_pointer(&job->asked, g_hash_table_unref);
	job->asked = known_members(job->room);
	matrix_crypto_machine_request_internal(self, "GET", path, query, NULL, on_members_fetched, task);
}

static void encrypt_start(MatrixCryptoMachine *self, MatrixRoom *room, const gchar *event_type, JsonObject *content,
                          const gchar *peer, GCancellable *cancellable, GAsyncReadyCallback callback,
                          gpointer user_data);

/* MatrixEncryptor::encrypt_async */
void
matrix_crypto_machine_encrypt_async_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	const gchar         *event_type,
	JsonObject          *content,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	encrypt_start(self, room, event_type, content, NULL, cancellable, callback, user_data);
}

/*
 * matrix_crypto_machine_encrypt_verification_async_internal:
 *
 * Encrypts one in-room verification message (m.key.verification.*) for
 * @peer_user_id: a fresh session of its own, shared with our devices by
 * policy and with every non-blocked device of @peer_user_id, never the
 * room's session (see verification_peer_code()).  Finished with
 * matrix_crypto_machine_encrypt_finish_internal().
 */
void
matrix_crypto_machine_encrypt_verification_async_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	const gchar         *event_type,
	JsonObject          *content,
	const gchar         *peer_user_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_return_if_fail(peer_user_id != NULL);
	encrypt_start(self, room, event_type, content, peer_user_id, cancellable, callback, user_data);
}

/* Queues one encryption job for @room (@peer non-NULL: a verification message). */
static void
encrypt_start(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	const gchar         *event_type,
	JsonObject          *content,
	const gchar         *peer,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	EncryptJob *job;
	GQueue *queue;
	gboolean idle;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_encrypt_async_internal);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                        "The crypto machine is not started; refusing to send");
		g_object_unref(task);
		return;
	}
	if (g_strcmp0(matrix_room_get_encryption_algorithm(room), MATRIX_MEGOLM_ALGORITHM) != 0)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                        "The room uses an unsupported encryption algorithm");
		g_object_unref(task);
		return;
	}
	job = g_new0(EncryptJob, 1);
	job->room = g_object_ref(room);
	job->room_id = g_strdup(matrix_room_get_room_id(room));
	job->event_type = g_strdup(event_type);
	job->content = matrix_e2ee_json_deep_copy(content);
	job->share = g_ptr_array_new_with_free_func(g_object_unref);
	job->withhold = g_hash_table_new_full(g_direct_hash, g_direct_equal, g_object_unref, g_free);
	job->verification_peer = g_strdup(peer);
	g_task_set_task_data(task, job, encrypt_job_free);

	/* One job per room at a time: sessions and sharing are stateful. */
	queue = g_hash_table_lookup(self->room_jobs, job->room_id);
	if (queue == NULL)
	{
		queue = g_queue_new();
		g_hash_table_insert(self->room_jobs, g_strdup(job->room_id), queue);
	}
	idle = g_queue_is_empty(queue);
	g_queue_push_tail(queue, task);
	if (idle)
		run_next_job(self, job->room_id);
}

/* MatrixEncryptor::encrypt_finish */
JsonObject *
matrix_crypto_machine_encrypt_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* Tracks the joined and invited members of an encrypted room, so their
 * device lists are known before they are needed (incoming attribution,
 * outgoing sharing). */
void
matrix_crypto_machine_track_room_members_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room
){
	g_autoptr(GPtrArray) ids = NULL;
	GListModel *members;
	guint n;
	guint i;

	if (!matrix_room_is_encrypted(room))
		return;
	members = matrix_room_get_members(room);
	n = members != NULL ? g_list_model_get_n_items(members) : 0;
	ids = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i < n; i++)
	{
		g_autoptr(MatrixRoomMember) member = NULL;
		MatrixMembership membership;

		member = g_list_model_get_item(members, i);
		membership = matrix_room_member_get_membership(member);
		if (membership == MATRIX_MEMBERSHIP_JOIN || membership == MATRIX_MEMBERSHIP_INVITE)
			g_ptr_array_add(ids, g_strdup(matrix_room_member_get_user_id(member)));
	}
	g_ptr_array_add(ids, NULL);
	matrix_crypto_machine_track_users_internal(self, (const gchar * const *)ids->pdata);
}

/* MatrixEncryptor::process_event: decrypt, track members, route
 * verification. */
void
matrix_crypto_machine_process_room_event_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	MatrixEvent         *event,
	gboolean             live
){
	MatrixEvent *effective;
	const gchar *type;
	const gchar *sender_device;
	JsonObject *content;

	if (!self->ready)
		return;
	if (live)
		matrix_crypto_machine_server_alive_internal(self, matrix_event_get_sender(event));

	/* New members of an encrypted room (and the encryption event
	 * itself) bring device lists to track. */
	type = matrix_event_get_event_type(event);
	if (g_strcmp0(type, "m.room.member") == 0 && matrix_room_is_encrypted(room))
	{
		const gchar *membership;
		const gchar *users[2];
		EncryptJob *job;

		/* newer than a member list on its way */
		job = live ? running_job(self, matrix_room_get_room_id(room)) : NULL;
		if (job != NULL && job->asked != NULL && matrix_event_get_state_key(event) != NULL)
			g_hash_table_remove(job->asked, matrix_event_get_state_key(event));

		membership = matrix_json_object_get_string(matrix_event_get_content(event), "membership");
		users[0] = matrix_event_get_state_key(event);
		users[1] = NULL;
		if (g_strcmp0(membership, "join") == 0 || g_strcmp0(membership, "invite") == 0)
			matrix_crypto_machine_track_users_internal(self, users);
	}
	else if (g_strcmp0(type, "m.room.encryption") == 0)
		matrix_crypto_machine_track_room_members_internal(self, room);

	effective = event;
	sender_device = NULL;
	if (MATRIX_IS_ENCRYPTED_EVENT(event))
	{
		MatrixEventVerification verification;

		if (matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event)) == NULL)
			matrix_crypto_machine_decrypt_room_event(self, MATRIX_ENCRYPTED_EVENT(event), NULL);
		effective = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(event));
		verification = matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(event));
		/* Verification messages must come from the sender's own device. */
		if (effective == NULL || (verification != MATRIX_EVENT_VERIFICATION_VERIFIED &&
		                          verification != MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE))
			return;
		/* the device the Megolm session belongs to: a flow pinned to
		 * another device refuses the message */
		sender_device = matrix_encrypted_event_get_sender_device_id(MATRIX_ENCRYPTED_EVENT(event));
	}
	if (!live)
		return;

	/* In-room verification. */
	type = matrix_event_get_event_type(effective);
	content = matrix_event_get_content(effective);
	if (type == NULL || content == NULL)
		return;
	if (g_str_has_prefix(type, "m.key.verification.") ||
	    (strcmp(type, "m.room.message") == 0 &&
	     g_strcmp0(matrix_json_object_get_string(content, "msgtype"), "m.key.verification.request") == 0))
		matrix_crypto_machine_handle_verification_internal(self, matrix_event_get_sender(effective), sender_device,
		                                                   type, content,
		                                                   matrix_room_get_room_id(room),
		                                                   matrix_event_get_event_id(effective),
		                                                   matrix_event_get_origin_server_ts(effective));
}
