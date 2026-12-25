/* matrix-crypto-restore.c - reading the machine's persisted state off the main loop
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * matrix_crypto_machine_start_async() restores everything the machine
 * persisted: the Olm account, tracked users and their devices, Olm and
 * Megolm sessions, the Megolm replay bounds and the key backup state.
 * Reading that is disk I/O (and SQLCipher page decryption), and turning
 * it into objects is JSON parsing plus one pickle decryption per
 * session: thousands of them on a long-lived account.  None of it runs
 * on the client's main context.
 *
 * The Megolm replay records are not read here: there is one per message
 * ever decrypted.  Only each session's largest recorded index is (see
 * read_replay_max()); check_replay() reads single records on demand.
 *
 * The read runs on the store's thread (matrix_store_run_async_internal()),
 * after every write queued before it, through the thread's own handle.
 * The same job parses the records and unpickles the sessions with the
 * machine's provider (providers are stateless; see crypto-provider.org).
 * The result, a MatrixCryptoStored, is handed back to the client's
 * context, where the machine only installs it (hash table inserts and the
 * device signature checks it always made on stored devices).
 *
 * Everything read is secret-bearing (encrypted pickles, records holding
 * them): strings are wiped as soon as they are parsed.
 */

#include "matrix-glib.h"
#include "e2ee/matrix-crypto-machine-private.h"
#include "store/matrix-store-writer-private.h"

#include <string.h>

/* What the job needs: never the machine itself (it is not thread-safe). */
typedef struct
{
	MatrixCryptoProvider *provider;
	GBytes               *pickle_key;   /* NULL: read the account record only */
	gchar                *user_id;
	gchar                *device_id;
} ReadRequest;

static void
read_request_free(
	gpointer data
){
	ReadRequest *request = data;

	g_clear_object(&request->provider);
	g_clear_pointer(&request->pickle_key, g_bytes_unref);
	g_free(request->user_id);
	g_free(request->device_id);
	g_free(request);
}

void
matrix_crypto_loaded_free_internal(
	gpointer data
){
	MatrixCryptoLoaded *loaded = data;

	g_free(loaded->id);
	g_clear_pointer(&loaded->record, json_object_unref);
	g_clear_object(&loaded->session);
	g_free(loaded);
}

void
matrix_crypto_stored_free_internal(
	gpointer data
){
	MatrixCryptoStored *stored = data;

	if (stored == NULL)
		return;
	g_clear_pointer(&stored->account, json_object_unref);
	g_clear_object(&stored->olm_account);
	g_clear_error(&stored->account_error);
	g_clear_pointer(&stored->users, g_ptr_array_unref);
	g_clear_pointer(&stored->olm, g_ptr_array_unref);
	g_clear_pointer(&stored->inbound, g_ptr_array_unref);
	g_clear_pointer(&stored->outbound, g_ptr_array_unref);
	g_clear_pointer(&stored->held, g_ptr_array_unref);
	g_clear_pointer(&stored->backup, json_object_unref);
	g_clear_pointer(&stored->replay_max, g_hash_table_unref);
	g_free(stored);
}

/* Parses one stored record, wiping the text; NULL for empty or corrupt. */
static JsonObject *
parse_record(
	const gchar *kind,
	gchar       *json
){
	g_autoptr(JsonNode) node = NULL;
	gsize len;

	if (json == NULL || *json == '\0')
		return NULL;
	len = strlen(json);
	node = matrix_json_parse_object(json, len, NULL);
	matrix_secure_wipe(json, len);
	if (node == NULL)
	{
		g_warning("E2EE: ignoring a corrupt %s record", kind);
		return NULL;
	}
	return json_object_ref(json_node_get_object(node));
}

/* Unpickles the session a record of @kind carries; NULL (and a warning
 * where the synchronous restore gave one) when it does not open. */
static GObject *
unpickle(
	ReadRequest *request,
	const gchar *kind,
	JsonObject  *record
){
	g_autoptr(GError) error = NULL;
	const gchar *pickle;
	gpointer session;

	pickle = matrix_json_object_get_string(record, "pickle");
	session = NULL;
	if (g_strcmp0(kind, MATRIX_E2EE_KIND_OLM) == 0)
	{
		session = matrix_crypto_provider_unpickle_olm_session(request->provider, pickle, request->pickle_key, &error);
		if (session == NULL)
			g_warning("E2EE: dropping an unreadable Olm session: %s", error->message);
	}
	else if (g_strcmp0(kind, MATRIX_E2EE_KIND_INBOUND) == 0)
	{
		session = matrix_crypto_provider_unpickle_megolm_inbound_session(request->provider, pickle,
		                                                                 request->pickle_key, &error);
		if (session == NULL)
			g_warning("E2EE: dropping an unreadable inbound session: %s", error->message);
	}
	else if (g_strcmp0(kind, MATRIX_E2EE_KIND_OUTBOUND) == 0)
		session = matrix_crypto_provider_unpickle_megolm_session(request->provider, pickle, request->pickle_key,
		                                                         NULL);
	return session != NULL ? G_OBJECT(session) : NULL;
}

/*
 * read_kind:
 * Every record of @kind, parsed.  @split_id: the id must be a "a|b" pair
 * (Olm: sender key and session id; inbound: session and room), checked
 * before anything is unpickled.  @sessions: unpickle each record's
 * session, dropping records whose session does not open.
 *
 * Returns: (transfer full) (nullable): the records, or %NULL with @error
 *   set when the store could not be read.  A failed read is never an
 *   empty list: the machine would start without those sessions and
 *   devices and write new ones over them (VENTURE #747).
 */
static GPtrArray *
read_kind(
	MatrixStore  *handle,
	ReadRequest  *request,
	const gchar  *kind,
	gboolean      split_id,
	gboolean      sessions,
	GCancellable *cancellable,
	GError      **error
){
	g_autoptr(GPtrArray) rows = NULL;
	GPtrArray *out;
	guint i;

	rows = matrix_store_list_pickles_internal(handle, kind, error);
	if (rows == NULL)
	{
		g_prefix_error(error, "Could not read the stored %s records: ", kind);
		return NULL;
	}
	out = g_ptr_array_new_with_free_func(matrix_crypto_loaded_free_internal);
	for (i = 0; i < rows->len; i++)
	{
		MatrixStorePickleRow *row = g_ptr_array_index(rows, i);
		MatrixCryptoLoaded *loaded;
		const gchar *bar;
		JsonObject *record;

		if (g_cancellable_is_cancelled(cancellable))
			break;
		bar = strchr(row->id, '|');
		if (split_id && (bar == NULL || bar == row->id || bar[1] == '\0'))
			continue;
		record = parse_record(kind, row->pickle);
		if (record == NULL)
			continue;
		loaded = g_new0(MatrixCryptoLoaded, 1);
		loaded->id = g_strdup(row->id);
		loaded->record = record;
		if (sessions)
		{
			loaded->session = unpickle(request, kind, record);
			if (loaded->session == NULL)
			{
				matrix_crypto_loaded_free_internal(loaded);
				continue;
			}
		}
		g_ptr_array_add(out, loaded);
	}
	return out;
}

/*
 * read_held:
 * The payloads received but not acted on when the process ended
 * (matrix-crypto-olm.c), oldest first (their ids are numbers of one
 * length): each record's "payload" is the opened payload, its session the
 * provisional Olm session it came over, if it came over one.
 */
static GPtrArray *
read_held(
	MatrixStore  *handle,
	ReadRequest  *request,
	GCancellable *cancellable,
	GError      **error
){
	GPtrArray *held;
	guint i;

	held = read_kind(handle, request, MATRIX_E2EE_KIND_HELD, FALSE, FALSE, cancellable, error);
	for (i = 0; held != NULL && i < held->len; )
	{
		MatrixCryptoLoaded *loaded = g_ptr_array_index(held, i);
		g_autoptr(GError) open_error = NULL;
		JsonObject *payload;

		payload = matrix_crypto_held_open_internal(request->pickle_key, loaded->id, loaded->record, &open_error);
		if (payload == NULL)
		{
			g_warning("E2EE: dropping an unreadable held message: %s", open_error->message);
			g_ptr_array_remove_index(held, i);
			continue;
		}
		json_object_set_object_member(loaded->record, "payload", payload);
		if (json_object_has_member(loaded->record, "pickle"))
			loaded->session = unpickle(request, MATRIX_E2EE_KIND_OLM, loaded->record);
		i++;
	}
	return held;
}

/*
 * read_replay_max:
 * The largest Megolm message index recorded for each session, one small
 * record per session ("e2ee.megolm_index_max").  The replay records
 * themselves stay on disk (one per message ever decrypted: unbounded);
 * an index above its session's largest cannot have one, so it needs no
 * lookup.  A store written before these records existed has replay
 * records and none of these: they are derived once, here, with one
 * aggregate query, and written.
 */
static GHashTable *
read_replay_max(
	MatrixStore  *handle,
	GCancellable *cancellable,
	GError      **read_error
){
	g_autoptr(GPtrArray) rows = NULL;
	g_autoptr(GError) error = NULL;
	GHashTable *max;
	guint i;

	/* A failed read is an error, not "no bounds": with none, every index
	 * looks above its session's largest and replay detection never looks
	 * up a record (VENTURE #747). */
	rows = matrix_store_list_pickles_internal(handle, MATRIX_E2EE_KIND_INDEX_MAX, read_error);
	if (rows == NULL)
	{
		g_prefix_error(read_error, "Could not read the Megolm replay bounds: ");
		return NULL;
	}
	max = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	for (i = 0; i < rows->len && !g_cancellable_is_cancelled(cancellable); i++)
	{
		MatrixStorePickleRow *row = g_ptr_array_index(rows, i);
		g_autoptr(JsonObject) record = NULL;
		gint64 n;

		record = parse_record(MATRIX_E2EE_KIND_INDEX_MAX, row->pickle);
		if (record != NULL && matrix_json_object_get_int(record, "max", &n) && n >= 0 && n < G_MAXUINT32)
			g_hash_table_replace(max, g_strdup(row->id), GUINT_TO_POINTER((guint)n + 1));
	}
	if (rows->len > 0)
		return max;

	/* none yet: derive them from the replay records, once */
	{
		g_autoptr(GHashTable) derived = NULL;
		GHashTableIter iter;
		gpointer key;
		gpointer value;
		gboolean batched;

		derived = matrix_store_max_index_by_group_internal(handle, MATRIX_E2EE_KIND_INDEX, read_error);
		if (derived == NULL)
		{
			g_prefix_error(read_error, "Could not derive the Megolm replay bounds: ");
			g_hash_table_unref(max);
			return NULL;
		}
		if (g_hash_table_size(derived) == 0)
			return max;
		batched = matrix_store_begin_batch(handle, NULL);
		g_hash_table_iter_init(&iter, derived);
		while (g_hash_table_iter_next(&iter, &key, &value))
		{
			g_autofree gchar *json = g_strdup_printf("{\"max\":%u}", GPOINTER_TO_UINT(value) - 1);

			if (!matrix_store_set_pickle(handle, MATRIX_E2EE_KIND_INDEX_MAX, key, json, &error))
			{
				g_warning("E2EE: could not store a Megolm replay bound: %s", error->message);
				g_clear_error(&error);
			}
			g_hash_table_replace(max, g_strdup(key), value);
		}
		if (batched && !matrix_store_commit_batch(handle, &error))
			g_warning("E2EE: could not store the Megolm replay bounds: %s", error->message);
	}
	return max;
}

/* The account record, and the account itself when the record is this
 * very device's and the pickle key is known.  FALSE with @error set when
 * the store could not be read: that is not "no account", and treating it
 * as one made start create a new Olm account over this device's
 * identity -- new keys, every Olm session lost (VENTURE #747). */
static gboolean
read_account(
	MatrixStore        *handle,
	ReadRequest        *request,
	MatrixCryptoStored *stored,
	GError            **error
){
	GError *local_error;
	gchar *json;

	local_error = NULL;
	json = matrix_store_get_pickle(handle, MATRIX_E2EE_KIND_ACCOUNT, "account", &local_error);
	if (local_error != NULL)
	{
		g_free(json);
		g_propagate_prefixed_error(error, local_error, "Could not read the stored Olm account: ");
		return FALSE;
	}
	stored->account = parse_record(MATRIX_E2EE_KIND_ACCOUNT, json);
	g_free(json);
	if (stored->account == NULL || request->pickle_key == NULL ||
	    g_strcmp0(matrix_json_object_get_string(stored->account, "user_id"), request->user_id) != 0 ||
	    g_strcmp0(matrix_json_object_get_string(stored->account, "device_id"), request->device_id) != 0 ||
	    matrix_json_object_get_string(stored->account, "pickle") == NULL)
		return TRUE;
	stored->olm_account = matrix_crypto_provider_unpickle_account(request->provider,
	                                                              matrix_json_object_get_string(stored->account,
	                                                                                            "pickle"),
	                                                              request->pickle_key, &stored->account_error);
	return TRUE;
}

/*
 * drop_sessions_of_another:
 * The sessions we send with belong to the Olm account that made them: a
 * peer binds each to that account's Curve25519 key.  When the stored
 * account is not this device's (a store used again after a new login) a
 * new one is made, and with the old sessions beside it every message
 * would leave under keys nobody ties to this device.  They are deleted
 * before the new account is written, so that no later start finds them
 * next to an account that matches.  Inbound sessions stay: they read the
 * history whatever device is reading.
 */
static gboolean
drop_sessions_of_another(
	MatrixStore *handle,
	GError     **error
){
	static const gchar *const kinds[] = { MATRIX_E2EE_KIND_OLM, MATRIX_E2EE_KIND_OUTBOUND, MATRIX_E2EE_KIND_HELD };
	guint i;

	for (i = 0; i < G_N_ELEMENTS(kinds); i++)
	{
		g_auto(GStrv) ids = NULL;
		guint j;

		ids = matrix_store_list_pickle_ids(handle, kinds[i], error);
		if (ids == NULL)
			return FALSE;
		for (j = 0; ids[j] != NULL; j++)
			if (!matrix_store_set_pickle(handle, kinds[i], ids[j], NULL, error))
				return FALSE;
	}
	return TRUE;
}

/* The job, on the store's thread with its handle. */
static gpointer
read_stored(
	MatrixStore  *handle,
	gpointer      data,
	GCancellable *cancellable,
	GError      **error
){
	ReadRequest *request = data;
	MatrixCryptoStored *stored;
	GError *local_error;

	/*
	 * Every read below either succeeds or fails the whole restore: start
	 * then fails with the store's error instead of carrying on with what
	 * it could read, because carrying on writes over the rest -- a new
	 * Olm account over this device's, new sessions over the old, no
	 * replay bounds (VENTURE #747).
	 */
	local_error = NULL;
	stored = g_new0(MatrixCryptoStored, 1);
	if (!read_account(handle, request, stored, &local_error))
		goto failed;
	/* without a key, or with one that does not open our own account (a
	 * wrong key: start refuses it), nothing else is read or unpickled */
	if (request->pickle_key == NULL || stored->account_error != NULL)
		return stored;

	if (stored->olm_account == NULL && !drop_sessions_of_another(handle, &local_error))
	{
		g_prefix_error(&local_error, "Could not delete the sessions of another device: ");
		goto failed;
	}
	stored->full = TRUE;
	if ((stored->users = read_kind(handle, request, MATRIX_E2EE_KIND_USER, FALSE, FALSE, cancellable,
	                               &local_error)) == NULL ||
	    (stored->olm = read_kind(handle, request, MATRIX_E2EE_KIND_OLM, TRUE, TRUE, cancellable,
	                             &local_error)) == NULL ||
	    (stored->inbound = read_kind(handle, request, MATRIX_E2EE_KIND_INBOUND, TRUE, TRUE, cancellable,
	                                 &local_error)) == NULL ||
	    (stored->outbound = read_kind(handle, request, MATRIX_E2EE_KIND_OUTBOUND, FALSE, TRUE, cancellable,
	                                  &local_error)) == NULL ||
	    (stored->held = read_held(handle, request, cancellable, &local_error)) == NULL ||
	    (stored->replay_max = read_replay_max(handle, cancellable, &local_error)) == NULL)
		goto failed;
	{
		g_autofree gchar *json = NULL;

		json = matrix_store_get_value(handle, MATRIX_E2EE_KEY_BACKUP, &local_error);
		if (local_error != NULL)
		{
			g_prefix_error(&local_error, "Could not read the key backup state: ");
			goto failed;
		}
		stored->backup = parse_record("backup", json);
	}
	if (g_cancellable_set_error_if_cancelled(cancellable, error))
	{
		matrix_crypto_stored_free_internal(stored);
		return NULL;
	}
	return stored;

failed:
	matrix_crypto_stored_free_internal(stored);
	g_propagate_error(error, local_error);
	return NULL;
}

/*
 * matrix_crypto_machine_read_stored_async_internal:
 * @pickle_key: (nullable): the pickle key; %NULL reads the account
 *   record only (to decide whether a missing key is acceptable)
 *
 * Reads, parses and unpickles the machine's persisted state on the
 * store's thread; the callback runs on the calling (the client's)
 * context.  Needs the machine's user and device ids to be set.
 */
void
matrix_crypto_machine_read_stored_async_internal(
	MatrixCryptoMachine *self,
	GBytes              *pickle_key,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	ReadRequest *request;

	request = g_new0(ReadRequest, 1);
	request->provider = g_object_ref(self->provider);
	request->pickle_key = pickle_key != NULL ? g_bytes_ref(pickle_key) : NULL;
	request->user_id = g_strdup(self->user_id);
	request->device_id = g_strdup(self->device_id);
	matrix_store_run_async_internal(matrix_crypto_machine_get_store_internal(self), read_stored, request,
	                                read_request_free, matrix_crypto_stored_free_internal, cancellable, callback,
	                                user_data);
}

/*
 * matrix_crypto_machine_read_stored_finish_internal:
 *
 * Returns: (transfer full) (nullable): what was read, or %NULL with
 *   @error set (cancelled, or the store failed)
 */
MatrixCryptoStored *
matrix_crypto_machine_read_stored_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_autoptr(GObject) store = NULL;

	/* the store that ran it, even if the client let go of it meanwhile */
	store = g_async_result_get_source_object(result);
	return matrix_store_run_finish_internal(MATRIX_STORE(store), result, error);
}
