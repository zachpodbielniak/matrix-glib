/* matrix-crypto-machine.c - the end-to-end encryption state machine of one client
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * This file holds the machine's lifecycle and plumbing:
 *
 *   start      pickle key from the secret store (generated on first use),
 *              Olm account restored from its encrypted pickle (or created),
 *              devices, sessions, cross-signing keys and backup state
 *              loaded, then the machine installs itself as the client's
 *              MatrixEncryptor, hooks the sync provider and publishes the
 *              device keys plus one-time and fallback keys.
 *   sync       to-device events are dispatched (Olm-encrypted ones are
 *              decrypted and checked in matrix-crypto-olm.c), device list
 *              changes mark users outdated, one-time key counts drive
 *              replenishment; after each batch outdated users are queried.
 *   keys       one-time keys are kept at about half of what the account
 *              can hold; a fallback key is always published and rotated
 *              once the server reports it used.
 *   persistence every record is JSON in the MatrixStore "pickles" table;
 *              every secret inside is an encrypted pickle under the
 *              32-byte pickle key, which itself lives only in the secret
 *              store.
 */

#include "e2ee/matrix-crypto-machine-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define OTK_DEFAULT_MAX (50)

static void matrix_crypto_machine_encryptor_init(MatrixEncryptorInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixCryptoMachine, matrix_crypto_machine, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_ENCRYPTOR, matrix_crypto_machine_encryptor_init))

enum
{
	PROP_0,
	PROP_READY,
	PROP_KEY_BACKUP_STATE,
	PROP_VERIFICATION_ALLOW_PLAINTEXT,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

enum
{
	SIGNAL_VERIFICATION_REQUEST,
	SIGNAL_DEVICES_CHANGED,
	SIGNAL_IDENTITY_CHANGED,
	SIGNAL_ROOM_KEY_RECEIVED,
	SIGNAL_SECURITY_WARNING,
	SIGNAL_TO_DEVICE_DECRYPTED,
	SIGNAL_BACKUP_LOOKUP_CHANGED,
	SIGNAL_BACKUP_KEY_RECEIVED,
	N_SIGNALS
};

static guint signals[N_SIGNALS];

/**
 * matrix_key_backup_state_get_type:
 *
 * Registers #MatrixKeyBackupState.
 *
 * Returns: the #GType of #MatrixKeyBackupState
 */
GType
matrix_key_backup_state_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_KEY_BACKUP_STATE_UNKNOWN, "MATRIX_KEY_BACKUP_STATE_UNKNOWN", "unknown" },
		{ MATRIX_KEY_BACKUP_STATE_NONE, "MATRIX_KEY_BACKUP_STATE_NONE", "none" },
		{ MATRIX_KEY_BACKUP_STATE_UNTRUSTED, "MATRIX_KEY_BACKUP_STATE_UNTRUSTED", "untrusted" },
		{ MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY, "MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY", "trusted-no-key" },
		{ MATRIX_KEY_BACKUP_STATE_ENABLED, "MATRIX_KEY_BACKUP_STATE_ENABLED", "enabled" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixKeyBackupState"), values));
	return (GType)type_id;
}

/**
 * matrix_backup_lookup_get_type:
 *
 * Registers #MatrixBackupLookup.
 *
 * Returns: the #GType of #MatrixBackupLookup
 */
GType
matrix_backup_lookup_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_BACKUP_LOOKUP_NONE, "MATRIX_BACKUP_LOOKUP_NONE", "none" },
		{ MATRIX_BACKUP_LOOKUP_PENDING, "MATRIX_BACKUP_LOOKUP_PENDING", "pending" },
		{ MATRIX_BACKUP_LOOKUP_NOT_FOUND, "MATRIX_BACKUP_LOOKUP_NOT_FOUND", "not-found" },
		{ MATRIX_BACKUP_LOOKUP_FAILED, "MATRIX_BACKUP_LOOKUP_FAILED", "failed" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixBackupLookup"), values));
	return (GType)type_id;
}

/* ── GObject ─────────────────────────────────────────────────────────── */

static void
disconnect_sync(
	MatrixCryptoMachine *self
){
	MatrixSyncProvider *sync;
	guint i;

	sync = self->sync_connected;
	for (i = 0; i < G_N_ELEMENTS(self->sync_handlers); i++)
	{
		if (self->sync_handlers[i] != 0 && sync != NULL)
			g_signal_handler_disconnect(sync, self->sync_handlers[i]);
		self->sync_handlers[i] = 0;
	}
	g_clear_object(&self->sync_connected);
	if (self->client != NULL && self->provider_changed_id != 0)
		g_signal_handler_disconnect(self->client, self->provider_changed_id);
	self->provider_changed_id = 0;
}

static void
pending_free(
	gpointer data
){
	matrix_e2ee_json_wipe_object((JsonObject *)data);
	json_object_unref((JsonObject *)data);
}

static void
matrix_crypto_machine_dispose(
	GObject *object
){
	MatrixCryptoMachine *self;

	self = MATRIX_CRYPTO_MACHINE(object);
	g_cancellable_cancel(self->cancellable);
	disconnect_sync(self);
	if (self->backup_timer != 0)
	{
		matrix_source_remove(self->backup_timer);
		self->backup_timer = 0;
	}
	matrix_crypto_machine_stop_dehydration_internal(self);
	if (self->verifications != NULL)
	{
		GHashTableIter iter;
		gpointer value;

		g_hash_table_iter_init(&iter, self->verifications);
		while (g_hash_table_iter_next(&iter, NULL, &value))
			matrix_verification_request_detach_internal(MATRIX_VERIFICATION_REQUEST(value));
		g_hash_table_remove_all(self->verifications);
	}
	if (self->client != NULL)
	{
		g_object_remove_weak_pointer(G_OBJECT(self->client), (gpointer *)&self->client);
		self->client = NULL;
	}
	g_clear_object(&self->account);
	matrix_context_release(object);
	G_OBJECT_CLASS(matrix_crypto_machine_parent_class)->dispose(object);
}

static void
matrix_crypto_machine_finalize(
	GObject *object
){
	MatrixCryptoMachine *self;

	self = MATRIX_CRYPTO_MACHINE(object);
	g_clear_object(&self->cancellable);
	g_clear_object(&self->http);
	g_clear_object(&self->provider);
	g_clear_pointer(&self->policy, matrix_crypto_policy_free);
	g_free(self->user_id);
	g_free(self->device_id);
	g_free(self->ed25519);
	g_free(self->curve25519);
	g_clear_pointer(&self->pickle_key, g_bytes_unref);
	g_clear_pointer(&self->users, g_hash_table_unref);
	g_clear_pointer(&self->servers, g_hash_table_unref);
	g_clear_pointer(&self->batch, g_ptr_array_unref);
	g_clear_pointer(&self->unsaved, g_ptr_array_unref);
	g_clear_pointer(&self->query_waiters, g_ptr_array_unref);
	g_queue_clear_full(&self->pending_to_device, pending_free);
	g_queue_clear_full(&self->olm_provisional, g_free);
	g_clear_pointer(&self->olm, g_hash_table_unref);
	g_clear_pointer(&self->unwedged, g_hash_table_unref);
	g_clear_pointer(&self->claiming, g_hash_table_unref);
	g_clear_pointer(&self->inbound, g_hash_table_unref);
	g_clear_pointer(&self->outbound, g_hash_table_unref);
	g_clear_pointer(&self->replay, g_hash_table_unref);
	g_queue_clear_full(&self->replay_order, g_free);
	g_clear_pointer(&self->replay_max, g_hash_table_unref);
	g_clear_pointer(&self->replay_lookups, g_hash_table_unref);
	g_clear_pointer(&self->utd, g_hash_table_unref);
	while (!g_queue_is_empty(&self->utd_order))
		matrix_utd_entry_free(g_queue_pop_head_link(&self->utd_order)->data);
	g_clear_pointer(&self->withheld_in, g_hash_table_unref);
	g_queue_clear_full(&self->withheld_order, g_free);
	g_clear_pointer(&self->room_jobs, g_hash_table_unref);
	g_clear_pointer(&self->members_loaded, g_hash_table_unref);
	g_clear_pointer(&self->key_requests, g_hash_table_unref);
	g_clear_pointer(&self->requested, g_hash_table_unref);
	g_clear_pointer(&self->pending_backup_key, g_bytes_unref);
	g_clear_pointer(&self->backup_lookups, g_hash_table_unref);
	g_clear_pointer(&self->master_seed, g_bytes_unref);
	g_clear_pointer(&self->self_signing_seed, g_bytes_unref);
	g_clear_pointer(&self->user_signing_seed, g_bytes_unref);
	g_clear_pointer(&self->dehydration_key, g_bytes_unref);
	g_free(self->dehydrated_device_id);
	g_clear_pointer(&self->secret_requests, g_hash_table_unref);
	g_clear_pointer(&self->ssss_key, g_bytes_unref);
	g_free(self->ssss_key_id);
	g_free(self->backup_version);
	g_free(self->backup_public_key);
	g_clear_pointer(&self->backup_key, g_bytes_unref);
	g_clear_pointer(&self->verifications, g_hash_table_unref);
	g_clear_pointer(&self->verifications_ended, g_hash_table_unref);
	G_OBJECT_CLASS(matrix_crypto_machine_parent_class)->finalize(object);
}

static void
matrix_crypto_machine_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixCryptoMachine *self;

	self = MATRIX_CRYPTO_MACHINE(object);
	switch (prop_id)
	{
	case PROP_READY:            g_value_set_boolean(value, self->ready); break;
	case PROP_KEY_BACKUP_STATE: g_value_set_enum(value, self->backup_state); break;
	case PROP_VERIFICATION_ALLOW_PLAINTEXT:
		g_value_set_boolean(value, self->verification_allow_plaintext);
		break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec); break;
	}
}

static void
matrix_crypto_machine_set_property(
	GObject      *object,
	guint         prop_id,
	const GValue *value,
	GParamSpec   *pspec
){
	MatrixCryptoMachine *self;

	self = MATRIX_CRYPTO_MACHINE(object);
	switch (prop_id)
	{
	case PROP_VERIFICATION_ALLOW_PLAINTEXT:
		matrix_crypto_machine_set_verification_allow_plaintext(self, g_value_get_boolean(value));
		break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec); break;
	}
}

static void
utd_list_free(
	gpointer data
){
	g_ptr_array_unref((GPtrArray *)data);
}

static void
job_queue_free(
	gpointer data
){
	GQueue *queue;

	queue = data;
	g_queue_free_full(queue, g_object_unref);
}

static void
matrix_crypto_machine_init(
	MatrixCryptoMachine *self
){
	matrix_context_capture(G_OBJECT(self));
	self->cancellable = g_cancellable_new();
	self->policy = matrix_crypto_policy_new();
	self->server_otk_count = -1;
	self->dehydrated_state = MATRIX_DEHYDRATED_DEVICE_STATE_UNKNOWN;
	self->dehydration_rotation_s = MATRIX_DEHYDRATED_DEVICE_ROTATION_S;
	self->users = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, matrix_user_devices_free);
	self->query_waiters = g_ptr_array_new_with_free_func(g_object_unref);
	g_queue_init(&self->pending_to_device);
	self->servers = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, matrix_server_state_free_internal);
	g_queue_init(&self->olm_provisional);
	self->olm = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_ptr_array_unref);
	self->unwedged = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->claiming = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_ptr_array_unref);
	self->inbound = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, matrix_inbound_entry_free);
	self->outbound = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, matrix_outbound_entry_free);
	self->replay = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	g_queue_init(&self->replay_order);
	self->replay_max = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	self->replay_lookups = g_hash_table_new_full(g_str_hash, g_str_equal, g_free,
	                                             (GDestroyNotify)g_ptr_array_unref);
	self->utd = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, utd_list_free);
	self->withheld_in = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, matrix_withheld_notice_free);
	g_queue_init(&self->withheld_order);
	self->room_jobs = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, job_queue_free);
	self->members_loaded = g_hash_table_new_full(g_str_hash, g_str_equal, g_free,
	                                             (GDestroyNotify)g_hash_table_unref);
	self->key_requests = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, matrix_key_request_free);
	self->requested = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->backup_lookups = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	self->secret_requests = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->verifications = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
	self->verifications_ended = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	self->backup_state = MATRIX_KEY_BACKUP_STATE_UNKNOWN;
}

static void
matrix_crypto_machine_class_init(
	MatrixCryptoMachineClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_crypto_machine_dispose;
	object_class->finalize = matrix_crypto_machine_finalize;
	object_class->get_property = matrix_crypto_machine_get_property;
	object_class->set_property = matrix_crypto_machine_set_property;

	/**
	 * MatrixCryptoMachine:ready:
	 *
	 * Whether matrix_crypto_machine_start_async() completed.
	 */
	properties[PROP_READY] =
		g_param_spec_boolean("ready", NULL, NULL, FALSE,
		                     G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);

	/**
	 * MatrixCryptoMachine:key-backup-state:
	 *
	 * The #MatrixKeyBackupState.
	 */
	properties[PROP_KEY_BACKUP_STATE] =
		g_param_spec_enum("key-backup-state", NULL, NULL, MATRIX_TYPE_KEY_BACKUP_STATE,
		                  MATRIX_KEY_BACKUP_STATE_UNKNOWN,
		                  G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);

	/**
	 * MatrixCryptoMachine:verification-allow-plaintext:
	 *
	 * Whether interactive verification (SAS, QR) takes messages that no
	 * Olm or Megolm session ties to a device: plaintext to-device
	 * messages and events in unencrypted rooms.  %FALSE (the default)
	 * drops an unauthenticated ready, start, accept, key, mac or done, so
	 * another device of the user, or the homeserver, cannot answer a flow
	 * in place of the device it is pinned to.  Requests and cancels are
	 * taken either way.  Set it to %TRUE to verify with a client that
	 * sends verification messages in the clear (to-device SAS from
	 * Element, or from a matrix-glib before 0.22.7); in-room verification
	 * in an encrypted room is Megolm and works with the default.  Our own
	 * to-device steps go Olm-encrypted; this property also decides
	 * whether one may go in the clear when no Olm session with the
	 * device can be had (a cancel always may).
	 *
	 * Since: 0.22.3
	 */
	properties[PROP_VERIFICATION_ALLOW_PLAINTEXT] =
		g_param_spec_boolean("verification-allow-plaintext", NULL, NULL, FALSE,
		                     G_PARAM_READWRITE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);

	/**
	 * MatrixCryptoMachine::verification-request:
	 * @self: the machine
	 * @request: the incoming #MatrixVerificationRequest
	 *
	 * Emitted when another device asks us to verify (to-device or in a
	 * room).  Accept it with matrix_verification_request_accept() or
	 * cancel it.  Emitted only for a request that passed its checks: a
	 * device id of printable ASCII without spaces, at most
	 * %MATRIX_VERIFICATION_MAX_OPEN_PER_SENDER flows open from the
	 * sender, and a device the sender lists (which may take an
	 * asynchronous device list query first).
	 */
	signals[SIGNAL_VERIFICATION_REQUEST] =
		g_signal_new("verification-request", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             NULL, NULL, NULL, G_TYPE_NONE, 1, MATRIX_TYPE_VERIFICATION_REQUEST);

	/**
	 * MatrixCryptoMachine::devices-changed:
	 * @self: the machine
	 * @user_id: the user whose devices or identity changed
	 *
	 * Emitted after a device list or trust update for @user_id.
	 */
	signals[SIGNAL_DEVICES_CHANGED] =
		g_signal_new("devices-changed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_STRING);

	/**
	 * MatrixCryptoMachine::identity-changed:
	 * @self: the machine
	 * @user_id: the user whose master key changed
	 * @was_verified: whether a previous identity of the user was verified
	 *
	 * Emitted when a user's cross-signing master key changes (an
	 * "identity reset").  The new identity is untrusted; if
	 * @was_verified the frontend must warn prominently.
	 */
	signals[SIGNAL_IDENTITY_CHANGED] =
		g_signal_new("identity-changed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRING, G_TYPE_BOOLEAN);

	/**
	 * MatrixCryptoMachine::room-key-received:
	 * @self: the machine
	 * @room_id: the room
	 * @session_id: the Megolm session id
	 *
	 * Emitted when a new inbound Megolm session was stored (directly,
	 * forwarded or restored).
	 */
	signals[SIGNAL_ROOM_KEY_RECEIVED] =
		g_signal_new("room-key-received", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRING, G_TYPE_STRING);

	/**
	 * MatrixCryptoMachine::security-warning:
	 * @self: the machine
	 * @error: what was refused (%MATRIX_ERROR_UNTRUSTED, %MATRIX_ERROR_REPLAY,
	 *   %MATRIX_ERROR_SIGNATURE, ...)
	 *
	 * Emitted when the machine refused something hostile or suspicious:
	 * a to-device payload whose keys do not match its sender, a forwarded
	 * key from an untrusted device, a replayed Megolm message, a device
	 * whose keys fail their signature.
	 */
	signals[SIGNAL_SECURITY_WARNING] =
		g_signal_new("security-warning", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             NULL, NULL, NULL, G_TYPE_NONE, 1, G_TYPE_ERROR);

	/**
	 * MatrixCryptoMachine::to-device-decrypted:
	 * @self: the machine
	 * @sender: the sending user (authenticated by Olm)
	 * @device: the sending #MatrixDevice: its Curve25519 key is the Olm
	 *   sender key and its Ed25519 key matches the one in the payload
	 * @event_type: the decrypted event type
	 * @content: the decrypted content (untrusted shape; may hold secrets)
	 *
	 * Emitted for an Olm-encrypted to-device message of a type the machine
	 * does not consume itself (room keys, secrets, verification and
	 * `m.dummy` are never surfaced), after the sender device was checked.
	 * Applications such as MatrixRTC media key exchange use it.  Only a
	 * message delivered through this signal was encrypted; a plaintext
	 * to-device event of the same type is never trustworthy.  @content is
	 * wiped after emission: copy what you keep, and wipe your copies.
	 *
	 * After a crash a message may be emitted a second time: it is stored
	 * until it was acted on, because one that is lost never comes again.
	 * A handler that must act once compares an id in @content.
	 */
	signals[SIGNAL_TO_DEVICE_DECRYPTED] =
		g_signal_new("to-device-decrypted", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             NULL, NULL, NULL, G_TYPE_NONE, 4, G_TYPE_STRING, MATRIX_TYPE_DEVICE, G_TYPE_STRING,
		             JSON_TYPE_OBJECT);

	/**
	 * MatrixCryptoMachine::backup-lookup-changed:
	 * @self: the machine
	 * @room_id: the room of the session
	 * @session_id: the Megolm session asked for
	 *
	 * Emitted when the per-session key backup lookup for an undecryptable
	 * message changes (matrix_crypto_machine_get_backup_lookup()): it
	 * started, the backup does not hold the session, or it failed.  When
	 * the session was found, #MatrixCryptoMachine::room-key-received is
	 * emitted as well and the waiting messages decrypt by themselves.
	 * Frontends use it to update what they say about the message ("Looking
	 * in your key backup", "Not in your key backup").
	 */
	signals[SIGNAL_BACKUP_LOOKUP_CHANGED] =
		g_signal_new("backup-lookup-changed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRING, G_TYPE_STRING);

	/**
	 * MatrixCryptoMachine::backup-key-received:
	 * @self: the machine
	 *
	 * Emitted when this device starts holding the key backup's decryption
	 * key it did not hold before: unlocked from secret storage, or sent by
	 * another of the user's verified sessions after verification.  An
	 * application typically restores the backup then
	 * (matrix_crypto_machine_restore_key_backup_with_progress_async() with
	 * a %NULL recovery key), so messages from before this device can be
	 * read.  Not emitted again for the same key.
	 */
	signals[SIGNAL_BACKUP_KEY_RECEIVED] =
		g_signal_new("backup-key-received", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             NULL, NULL, NULL, G_TYPE_NONE, 0);
}

/**
 * matrix_crypto_machine_new:
 * @client: the #MatrixClient this machine serves (not referenced: the
 *   client holds the machine once started)
 * @provider: (nullable): the crypto provider, or %NULL for the default
 *   (vodozemac)
 *
 * Creates the E2EE machine for @client.  Call
 * matrix_crypto_machine_start_async() once the client is logged in; the
 * machine then installs itself as the client's #MatrixEncryptor.  The
 * client must have a #MatrixStore and a #MatrixSecretStore.
 *
 * Returns: (transfer full): a new #MatrixCryptoMachine
 */
MatrixCryptoMachine *
matrix_crypto_machine_new(
	MatrixClient         *client,
	MatrixCryptoProvider *provider
){
	MatrixCryptoMachine *self;

	g_return_val_if_fail(MATRIX_IS_CLIENT(client), NULL);
	g_return_val_if_fail(provider == NULL || MATRIX_IS_CRYPTO_PROVIDER(provider), NULL);

	self = g_object_new(MATRIX_TYPE_CRYPTO_MACHINE, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_client_get_main_context(client));
	self->client = client;
	g_object_add_weak_pointer(G_OBJECT(client), (gpointer *)&self->client);
	self->http = g_object_ref(matrix_client_get_http(client));
	self->provider = g_object_ref(provider != NULL ? provider : matrix_crypto_provider_get_default());
	return self;
}

/* ── Small helpers ───────────────────────────────────────────────────── */

/* Begins one tracked asynchronous operation (tests wait for none). */
void
matrix_crypto_machine_op_begin_internal(
	MatrixCryptoMachine *self
){
	self->pending_ops++;
}

/* Ends one tracked asynchronous operation. */
void
matrix_crypto_machine_op_end_internal(
	MatrixCryptoMachine *self
){
	g_warn_if_fail(self->pending_ops > 0);
	if (self->pending_ops > 0)
		self->pending_ops--;
}

/* How many tracked operations are in flight. */
guint
matrix_crypto_machine_get_pending_ops_internal(
	MatrixCryptoMachine *self
){
	return self->pending_ops;
}

/* The client's store, or NULL once the client is gone. */
MatrixStore *
matrix_crypto_machine_get_store_internal(
	MatrixCryptoMachine *self
){
	if (self->client == NULL)
		return NULL;
	return matrix_client_get_store(self->client);
}

/* Reports something refused to the application. */
void
matrix_crypto_machine_security_warning_internal(
	MatrixCryptoMachine *self,
	gint                 code,
	const gchar         *message
){
	g_autoptr(GError) error = NULL;

	g_message("E2EE: %s", message);
	error = g_error_new_literal(MATRIX_ERROR, code, message);
	g_signal_emit(self, signals[SIGNAL_SECURITY_WARNING], 0, error);
}

/* Emits ::devices-changed. */
static void
emit_devices_changed(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	/* messages already decrypted take the new trust first, so whoever
	 * hears ::devices-changed sees them current */
	matrix_crypto_machine_reverify_events_internal(self, user_id);
	g_signal_emit(self, signals[SIGNAL_DEVICES_CHANGED], 0, user_id);
}

/* ── HTTP ────────────────────────────────────────────────────────────── */

typedef struct
{
	MatrixCryptoMachine *self;
	GAsyncReadyCallback  callback;
	gpointer             user_data;
	gchar               *method;    /* held while the store flushes */
	gchar               *path;
	GHashTable          *query;
	JsonNode            *body;
} RequestData;

static void
request_data_free(
	RequestData *rd
){
	g_object_unref(rd->self);
	g_free(rd->method);
	g_free(rd->path);
	g_clear_pointer(&rd->query, g_hash_table_unref);
	if (rd->body != NULL && JSON_NODE_HOLDS_OBJECT(rd->body))
		matrix_e2ee_json_wipe_object(json_node_get_object(rd->body));
	g_clear_pointer(&rd->body, json_node_unref);
	g_free(rd);
}

static void
on_request_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	RequestData *rd;

	rd = user_data;
	rd->callback(G_OBJECT(rd->self), result, rd->user_data);
	matrix_crypto_machine_op_end_internal(rd->self);
	request_data_free(rd);
}

/* A copy sharing nothing with @node (json_node_copy() shares objects). */
static JsonNode *
deep_copy_node(
	JsonNode *node
){
	JsonNode *copy;

	if (JSON_NODE_HOLDS_OBJECT(node))
	{
		g_autoptr(JsonObject) object = matrix_e2ee_json_deep_copy(json_node_get_object(node));

		copy = json_node_new(JSON_NODE_OBJECT);
		json_node_set_object(copy, object);
		return copy;
	}
	{
		g_autofree gchar *text = json_to_string(node, FALSE);

		copy = json_from_string(text, NULL);
		return copy != NULL ? copy : json_node_new(JSON_NODE_NULL);
	}
}

static GHashTable *
copy_query(
	GHashTable *query
){
	GHashTable *copy = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	GHashTableIter iter;
	gpointer key;
	gpointer value;

	g_hash_table_iter_init(&iter, query);
	while (g_hash_table_iter_next(&iter, &key, &value))
		g_hash_table_replace(copy, g_strdup(key), g_strdup(value));
	return copy;
}

/* What was saved before the request is on disk: send it now. */
static void
on_saved_send(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	RequestData *rd = user_data;
	GError *error = NULL;

	if (!matrix_store_flush_finish(MATRIX_STORE(source), result, &error))
	{
		/* nothing may leave that the store could not keep (published
		 * keys whose private halves are lost) */
		GTask *failed = g_task_new(rd->self, NULL, NULL, NULL);

		g_warning("E2EE: not sending %s %s: %s", rd->method, rd->path, error->message);
		g_task_set_source_tag(failed, matrix_crypto_machine_request_internal);
		g_task_return_error(failed, error);
		rd->callback(G_OBJECT(rd->self), G_ASYNC_RESULT(failed), rd->user_data);
		g_object_unref(failed);
		matrix_crypto_machine_op_end_internal(rd->self);
		request_data_free(rd);
		return;
	}
	matrix_http_request_async(rd->self->http, rd->method, rd->path, rd->query, rd->body, MATRIX_HTTP_FLAG_NONE,
	                          rd->self->cancellable, on_request_done, rd);
}

/* Sends an authenticated request on the client's transport.  @callback
 * is invoked with the machine as source; finish with
 * matrix_crypto_machine_request_finish_internal(). */
void
matrix_crypto_machine_request_internal(
	MatrixCryptoMachine *self,
	const gchar         *method,
	const gchar         *path,
	GHashTable          *query,
	JsonNode            *body,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	RequestData *rd;

	MatrixStore *store;

	rd = g_new0(RequestData, 1);
	rd->self = g_object_ref(self);
	rd->callback = callback;
	rd->user_data = user_data;
	matrix_crypto_machine_op_begin_internal(self);
	store = matrix_crypto_machine_get_store_internal(self);
	if (store != NULL && g_strcmp0(method, "GET") != 0)
	{
		/* Everything saved before a request that changes something is on
		 * disk before it leaves: keys whose private halves (an account,
		 * a session) could be lost in a crash are never published.  The
		 * store writes on its own thread; this waits without blocking. */
		rd->method = g_strdup(method);
		rd->path = g_strdup(path);
		/* copies: callers wipe or reuse what they passed once this
		 * returns (a QR secret, a key), as they could when it was sent
		 * at once */
		rd->query = query != NULL ? copy_query(query) : NULL;
		rd->body = body != NULL ? deep_copy_node(body) : NULL;
		matrix_store_flush_async(store, NULL, on_saved_send, rd);
		return;
	}
	matrix_http_request_async(self->http, method, path, query, body, MATRIX_HTTP_FLAG_NONE, self->cancellable,
	                          on_request_done, rd);
}

/* Finishes matrix_crypto_machine_request_internal(); the result is an
 * untrusted JSON object. */
JsonNode *
matrix_crypto_machine_request_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	/* a request the store could not make safe never left */
	if (g_async_result_is_tagged(result, matrix_crypto_machine_request_internal))
		return g_task_propagate_pointer(G_TASK(result), error);
	return matrix_http_request_finish(self->http, result, NULL, error);
}

/*
 * matrix_crypto_machine_request_finish_passing_internal:
 *
 * As matrix_crypto_machine_request_finish_internal(), for the requests a
 * message waits for before it can be encrypted.  A failure that may pass
 * (no answer, HTTP 429 or 5xx, whatever errcode came with it) is
 * reported as %MATRIX_ERROR_HTTP, or kept when it is the server's
 * %MATRIX_SERVER_ERROR_LIMIT_EXCEEDED: what the send queue tries again,
 * as it only sees the error and not the status.  Any other status without
 * an errcode is %MATRIX_ERROR_FAILED.
 */
JsonNode *
matrix_crypto_machine_request_finish_passing_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	GError *local_error;
	JsonNode *root;
	guint status;

	if (g_async_result_is_tagged(result, matrix_crypto_machine_request_internal))
		return g_task_propagate_pointer(G_TASK(result), error);
	local_error = NULL;
	status = 0;
	root = matrix_http_request_finish(self->http, result, &status, &local_error);
	if (root != NULL)
		return root;
	if (local_error->domain == MATRIX_SERVER_ERROR && (status == 429 || status >= 500) &&
	    local_error->code != MATRIX_SERVER_ERROR_LIMIT_EXCEEDED)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_HTTP, local_error->message);
		g_error_free(local_error);
	}
	else if (g_error_matches(local_error, MATRIX_ERROR, MATRIX_ERROR_HTTP) && status != 0 && status != 429 &&
	         status < 500)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, local_error->message);
		g_error_free(local_error);
	}
	else
		g_propagate_error(error, local_error);
	return NULL;
}

/* ── Persistence ─────────────────────────────────────────────────────── */

/*
 * A received Olm message uses up a one-time key and moves a session on:
 * those writes and the message itself are one batch.  When the store does
 * not take the batch, none of them is written, and nothing would write
 * the account or an idle session again: after a restart the used key is
 * back and the session is not.  So what a batch wrote is remembered until
 * it is committed, and a batch that failed is written again, at once and
 * after every sync until it is.  (A batch the store took and cannot write
 * to disk yet is the store's own to repeat.)
 */
typedef struct
{
	gchar *kind;
	gchar *id;
	gchar *json;   /* NULL: removed */
} SavedRecord;

static void
saved_record_free(
	gpointer data
){
	SavedRecord *saved = data;

	g_free(saved->kind);
	g_free(saved->id);
	if (saved->json != NULL)
		matrix_secure_free_string(saved->json);
	g_free(saved);
}

/* Forgets what @records says of (@kind, @id): something newer is there. */
static void
forget_saved(
	GPtrArray   *records,
	const gchar *kind,
	const gchar *id
){
	guint i;

	for (i = records != NULL ? records->len : 0; i > 0; i--)
	{
		SavedRecord *saved = g_ptr_array_index(records, i - 1);

		if (g_strcmp0(saved->kind, kind) == 0 && g_strcmp0(saved->id, id) == 0)
			g_ptr_array_remove_index(records, i - 1);
	}
}

/* Opens a batch; %FALSE when the store has none, or one is open. */
gboolean
matrix_crypto_machine_begin_batch_internal(
	MatrixCryptoMachine *self
){
	MatrixStore *store;

	store = matrix_crypto_machine_get_store_internal(self);
	if (store == NULL || self->batch != NULL || !matrix_store_begin_batch(store, NULL))
		return FALSE;
	self->batch = g_ptr_array_new_with_free_func(saved_record_free);
	return TRUE;
}

/* Commits the batch; what it wrote is written again if that fails. */
void
matrix_crypto_machine_commit_batch_internal(
	MatrixCryptoMachine *self
){
	g_autoptr(GPtrArray) batch = g_steal_pointer(&self->batch);
	g_autoptr(GError) error = NULL;
	guint i;

	if (matrix_store_commit_batch(matrix_crypto_machine_get_store_internal(self), &error))
		return;
	g_warning("E2EE: could not persist a received Olm message, trying again: %s", error->message);
	if (self->unsaved == NULL)
		self->unsaved = g_ptr_array_new_with_free_func(saved_record_free);
	for (i = 0; i < batch->len; i++)
	{
		SavedRecord *saved = g_ptr_array_index(batch, i);

		forget_saved(self->unsaved, saved->kind, saved->id);
	}
	g_ptr_array_extend_and_steal(self->unsaved, g_steal_pointer(&batch));
	matrix_crypto_machine_save_unsaved_internal(self);
}

/* Writes what a failed batch held, all of it or nothing. */
void
matrix_crypto_machine_save_unsaved_internal(
	MatrixCryptoMachine *self
){
	g_autoptr(GError) error = NULL;
	MatrixStore *store;
	gboolean batched;
	gboolean ok;
	guint i;

	store = matrix_crypto_machine_get_store_internal(self);
	if (self->unsaved == NULL || self->unsaved->len == 0 || store == NULL)
		return;
	batched = matrix_store_begin_batch(store, NULL);
	ok = TRUE;
	for (i = 0; ok && i < self->unsaved->len; i++)
	{
		SavedRecord *saved = g_ptr_array_index(self->unsaved, i);

		ok = matrix_store_set_pickle(store, saved->kind, saved->id, saved->json, &error);
	}
	if (batched && ok)
		ok = matrix_store_commit_batch(store, &error);
	else if (batched)
		matrix_store_rollback_batch(store);
	if (ok)
		g_ptr_array_set_size(self->unsaved, 0);
	else
		g_debug("E2EE: %u records still not persisted: %s", self->unsaved->len, error->message);
}

/* Stores @record (serialised) under (@kind, @id), or removes what is there
 * (%NULL).  The record may carry encrypted pickles, never raw keys. */
gboolean
matrix_crypto_machine_save_internal(
	MatrixCryptoMachine *self,
	const gchar         *kind,
	const gchar         *id,
	JsonObject          *record
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *json = NULL;
	MatrixStore *store;
	gboolean ok;

	store = matrix_crypto_machine_get_store_internal(self);
	if (store == NULL)
		return FALSE;
	json = record != NULL ? matrix_json_object_to_string(record) : NULL;
	ok = matrix_store_set_pickle(store, kind, id, json, &error);
	if (ok)
		forget_saved(self->unsaved, kind, id);
	if (ok && self->batch != NULL)
	{
		SavedRecord *saved = g_new0(SavedRecord, 1);

		forget_saved(self->batch, kind, id);
		saved->kind = g_strdup(kind);
		saved->id = g_strdup(id);
		saved->json = g_strdup(json);
		g_ptr_array_add(self->batch, saved);
	}
	if (json != NULL)
		matrix_secure_wipe(json, strlen(json));
	if (!ok)
		g_warning("E2EE: could not persist a %s record: %s", kind, error->message);
	return ok;
}

/* Persists the Olm account (encrypted pickle). */
gboolean
matrix_crypto_machine_save_account_internal(
	MatrixCryptoMachine *self,
	GError             **error
){
	g_autoptr(JsonObject) record = NULL;
	gchar *pickle;

	pickle = matrix_olm_account_pickle(self->account, self->pickle_key, error);
	if (pickle == NULL)
		return FALSE;
	record = json_object_new();
	json_object_set_string_member(record, "pickle", pickle);
	matrix_secure_free_string(pickle);
	json_object_set_string_member(record, "user_id", self->user_id);
	json_object_set_string_member(record, "device_id", self->device_id);
	json_object_set_boolean_member(record, "device_keys_uploaded", self->device_keys_uploaded);
	if (!matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_ACCOUNT, "account", record))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Could not persist the Olm account");
		return FALSE;
	}
	return TRUE;
}

/* ── Signing ─────────────────────────────────────────────────────────── */

/* Signs @object in place with this device's Ed25519 key. */
gboolean
matrix_crypto_machine_sign_json_internal(
	MatrixCryptoMachine *self,
	JsonObject          *object,
	GError             **error
){
	g_autofree gchar *canonical = NULL;
	g_autofree gchar *signature = NULL;
	g_autofree gchar *key_id = NULL;

	canonical = matrix_canonical_json_signable(object, error);
	if (canonical == NULL)
		return FALSE;
	signature = matrix_olm_account_sign(self->account, canonical, error);
	if (signature == NULL)
		return FALSE;
	key_id = g_strconcat("ed25519:", self->device_id, NULL);
	matrix_e2ee_add_signature(object, self->user_id, key_id, signature);
	return TRUE;
}

/* ── Key upload ──────────────────────────────────────────────────────── */

/* The signed device_keys object of this device. */
static JsonObject *
build_device_keys(
	MatrixCryptoMachine *self,
	GError             **error
){
	JsonObject *keys;
	JsonObject *key_map;
	JsonArray *algorithms;
	g_autofree gchar *ed_id = NULL;
	g_autofree gchar *curve_id = NULL;

	keys = json_object_new();
	json_object_set_string_member(keys, "user_id", self->user_id);
	json_object_set_string_member(keys, "device_id", self->device_id);
	algorithms = json_array_new();
	json_array_add_string_element(algorithms, MATRIX_OLM_ALGORITHM);
	json_array_add_string_element(algorithms, MATRIX_MEGOLM_ALGORITHM);
	json_object_set_array_member(keys, "algorithms", algorithms);
	key_map = json_object_new();
	ed_id = g_strconcat("ed25519:", self->device_id, NULL);
	curve_id = g_strconcat("curve25519:", self->device_id, NULL);
	json_object_set_string_member(key_map, ed_id, self->ed25519);
	json_object_set_string_member(key_map, curve_id, self->curve25519);
	json_object_set_object_member(keys, "keys", key_map);
	if (!matrix_crypto_machine_sign_json_internal(self, keys, error))
	{
		json_object_unref(keys);
		return NULL;
	}
	return keys;
}

/* Signs each key of a {key_id: public_key} map as signed_curve25519. */
static JsonObject *
build_signed_keys(
	MatrixCryptoMachine *self,
	GHashTable          *keys,
	gboolean             fallback,
	GError             **error
){
	g_autoptr(JsonObject) out = NULL;
	GHashTableIter iter;
	gpointer key_id;
	gpointer public_key;

	out = json_object_new();
	g_hash_table_iter_init(&iter, keys);
	while (g_hash_table_iter_next(&iter, &key_id, &public_key))
	{
		JsonObject *signed_key;
		g_autofree gchar *id = NULL;

		signed_key = json_object_new();
		json_object_set_string_member(signed_key, "key", public_key);
		if (fallback)
			json_object_set_boolean_member(signed_key, "fallback", TRUE);
		if (!matrix_crypto_machine_sign_json_internal(self, signed_key, error))
		{
			json_object_unref(signed_key);
			return NULL;
		}
		id = g_strconcat(MATRIX_SIGNED_CURVE25519 ":", (const gchar *)key_id, NULL);
		json_object_set_object_member(out, id, signed_key);
	}
	return g_steal_pointer(&out);
}

static void
on_keys_uploaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *counts;
	gint64 count;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	self->uploading_keys = FALSE;
	root = matrix_crypto_machine_request_finish_internal(self, result, &error);
	if (root == NULL)
	{
		/* stopped (matrix_crypto_machine_stop()): not a failure */
		if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
			g_debug("E2EE: key upload cancelled");
		else
			g_warning("E2EE: key upload failed: %s", error->message);
		if (task != NULL)
			g_task_return_error(task, g_steal_pointer(&error));
		return;
	}

	/* The keys are on the server: mark them published and persist. */
	self->device_keys_uploaded = TRUE;
	if (!matrix_olm_account_mark_keys_as_published(self->account, &error) ||
	    !matrix_crypto_machine_save_account_internal(self, &error))
	{
		if (task != NULL)
			g_task_return_error(task, g_steal_pointer(&error));
		return;
	}
	counts = matrix_json_get_object(json_node_get_object(root), "one_time_key_counts");
	if (counts != NULL && matrix_json_object_get_int(counts, MATRIX_SIGNED_CURVE25519, &count) && count >= 0)
		self->server_otk_count = count;
	else
		self->server_otk_count = 0;   /* servers omit zero counts */
	/* the count probe of a fresh session: now top up from it (once; a
	 * top-up that leaves the count short waits for sync to ask again) */
	if (self->otk_probe)
	{
		gsize max = matrix_olm_account_get_max_one_time_keys(self->account);

		self->otk_probe = FALSE;
		if (max == 0)
			max = OTK_DEFAULT_MAX;
		if (self->server_otk_count < (gint64)(max / MATRIX_E2EE_OTK_TARGET_DIVISOR))
			self->otk_upload_needed = TRUE;
	}
	if (task != NULL)
		g_task_return_boolean(task, TRUE);

	/* Another round if replenishment was requested meanwhile. */
	if (self->otk_upload_needed || self->fallback_needed)
		matrix_crypto_machine_upload_keys_internal(self);
}

/* Uploads device keys (once), missing one-time keys and a fallback key
 * as needed; with @task, completes it when the upload finished. */
static void
upload_keys(
	MatrixCryptoMachine *self,
	GTask               *task
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	gsize max;
	gint64 target;

	if (self->uploading_keys)
	{
		/* One upload at a time; the running one re-checks at the end. */
		self->otk_upload_needed = TRUE;
		if (task != NULL)
			g_task_return_boolean(task, TRUE);
		return;
	}
	body = json_object_new();

	/* 1. Device keys, signed by the device itself. */
	if (!self->device_keys_uploaded)
	{
		JsonObject *keys;

		keys = build_device_keys(self, &error);
		if (keys == NULL)
			goto fail;
		json_object_set_object_member(body, "device_keys", keys);
	}

	/*
	 * 2. One-time keys: top up to half of what the account can hold, by
	 * the server's count only.  Until the server reported it (a session
	 * that just started: sync has not run), nothing is added: this
	 * upload, even empty, answers with one_time_key_counts and a second
	 * round tops up.  Topping up from an assumed zero added a batch per
	 * start that nobody claimed, until the server refused any more (a
	 * device holding the server's maximum: no encryption at all).  Keys
	 * generated but never published (an upload that failed) count too.
	 */
	if (self->server_otk_count < 0 && !self->device_keys_uploaded)
		self->server_otk_count = 0;   /* a device the server does not know yet holds none */
	max = matrix_olm_account_get_max_one_time_keys(self->account);
	if (max == 0)
		max = OTK_DEFAULT_MAX;
	target = (gint64)(max / MATRIX_E2EE_OTK_TARGET_DIVISOR);
	if (self->server_otk_count >= 0 && self->server_otk_count < target)
	{
		g_autoptr(GHashTable) otks = NULL;
		JsonObject *signed_otks;
		gint64 unpublished;

		otks = matrix_olm_account_get_one_time_keys(self->account, &error);
		if (otks == NULL)
			goto fail;
		unpublished = (gint64)g_hash_table_size(otks);
		g_clear_pointer(&otks, g_hash_table_unref);
		if (self->server_otk_count + unpublished < target &&
		    !matrix_olm_account_generate_one_time_keys(self->account,
		                                                (guint)(target - self->server_otk_count - unpublished),
		                                                &error))
			goto fail;
		otks = matrix_olm_account_get_one_time_keys(self->account, &error);
		if (otks == NULL)
			goto fail;
		signed_otks = build_signed_keys(self, otks, FALSE, &error);
		if (signed_otks == NULL)
			goto fail;
		json_object_set_object_member(body, "one_time_keys", signed_otks);
	}
	self->otk_upload_needed = FALSE;

	/*
	 * 3. A fallback key when the server has none unused.  One from an
	 * upload that failed goes again: the account keeps the current and
	 * the previous key only, so a new one per attempt dropped the private
	 * half of the key the server still hands out.
	 */
	{
		g_autoptr(GHashTable) fallback = NULL;
		JsonObject *signed_fallback;

		fallback = matrix_olm_account_get_fallback_key(self->account, &error);
		if (fallback == NULL)
			goto fail;
		if (g_hash_table_size(fallback) == 0)
		{
			if (!self->fallback_needed && self->device_keys_uploaded)
				goto no_fallback;
			g_clear_pointer(&fallback, g_hash_table_unref);
			if (!matrix_olm_account_generate_fallback_key(self->account, &error))
				goto fail;
			fallback = matrix_olm_account_get_fallback_key(self->account, &error);
			if (fallback == NULL)
				goto fail;
		}
		signed_fallback = build_signed_keys(self, fallback, TRUE, &error);
		if (signed_fallback == NULL)
			goto fail;
		json_object_set_object_member(body, "fallback_keys", signed_fallback);
		self->fallback_needed = FALSE;
	}
no_fallback:

	/* an empty upload still asks the server how many keys it holds */
	if (json_object_get_size(body) == 0 && self->server_otk_count >= 0)
	{
		if (task != NULL)
			g_task_return_boolean(task, TRUE);
		return;
	}

	/* Persist the generated keys before they leave, so a crash cannot
	 * publish keys whose private halves were lost. */
	if (!matrix_crypto_machine_save_account_internal(self, &error))
		goto fail;
	self->uploading_keys = TRUE;
	self->otk_probe = self->server_otk_count < 0;
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	matrix_crypto_machine_request_internal(self, "POST", "/_matrix/client/v3/keys/upload", NULL, node,
	                                       on_keys_uploaded, task != NULL ? g_object_ref(task) : NULL);
	return;

fail:
	g_warning("E2EE: could not prepare the key upload: %s", error->message);
	if (task != NULL)
		g_task_return_error(task, g_steal_pointer(&error));
}

/* Publishes whatever keys are missing. */
void
matrix_crypto_machine_upload_keys_internal(
	MatrixCryptoMachine *self
){
	if (self->account != NULL)
		upload_keys(self, NULL);
}

/* ── To-device sending ───────────────────────────────────────────────── */

static void
on_to_device_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	root = matrix_crypto_machine_request_finish_passing_internal(MATRIX_CRYPTO_MACHINE(source), result, &error);
	if (root == NULL)
		g_task_return_error(task, error);
	else
		g_task_return_boolean(task, TRUE);
}

/* PUT /sendToDevice/{type}/{txn} with @messages
 * ({user_id: {device_id: content}}). */
void
matrix_crypto_machine_send_to_device_internal(
	MatrixCryptoMachine *self,
	const gchar         *event_type,
	JsonObject          *messages,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *type = NULL;
	g_autofree gchar *txn = NULL;
	g_autofree gchar *path = NULL;
	GTask *task;

	task = g_task_new(self, NULL, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_send_to_device_internal);
	if (json_object_get_size(messages) == 0)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	body = json_object_new();
	json_object_set_object_member(body, "messages", json_object_ref(messages));
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	type = matrix_http_escape_path_segment(event_type);
	txn = matrix_http_new_transaction_id();
	path = g_strconcat("/_matrix/client/v3/sendToDevice/", type, "/", txn, NULL);
	matrix_crypto_machine_request_internal(self, "PUT", path, NULL, node, on_to_device_sent, task);
}

/* Finishes matrix_crypto_machine_send_to_device_internal(). */
gboolean
matrix_crypto_machine_send_to_device_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* Event types an application may not send through
 * matrix_crypto_machine_send_encrypted_to_device_async(): the machine's
 * own protocol messages.  Letting a caller forge them would let it
 * inject room keys, secrets or verification steps in our name. */
static gboolean
is_reserved_to_device_type(
	const gchar *event_type
){
	static const gchar * const reserved[] = {
		"m.room_key", "m.forwarded_room_key", "m.room_key_request", "m.room_key.withheld",
		"m.secret.request", "m.secret.send", "m.dummy", "m.room.encrypted", NULL
	};

	return g_strv_contains(reserved, event_type) || g_str_has_prefix(event_type, "m.key.verification.");
}

static void
on_encrypted_to_device_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	if (matrix_crypto_machine_send_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
	{
		g_task_set_task_data(task, g_ptr_array_ref(matrix_crypto_machine_send_olm_unreached_internal(result)),
		                     (GDestroyNotify)g_ptr_array_unref);
		g_task_return_boolean(task, TRUE);
	}
	else
		g_task_return_error(task, error);
}

/**
 * matrix_crypto_machine_send_encrypted_to_device_async:
 * @self: a #MatrixCryptoMachine
 * @devices: (element-type MatrixDevice): the recipient devices
 * @event_type: the inner event type, e.g. `io.element.call.encryption_keys`
 * @content: the inner content (copied; the caller may wipe its own at once)
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Sends {@event_type, @content} Olm-encrypted to each of @devices,
 * claiming one-time keys and creating Olm sessions where needed.  The
 * payload binds our user, device and Ed25519 key and the recipient's, so
 * the recipient learns exactly which device sent it.  Blocked and deleted
 * devices are skipped; choosing which (verified, cross-signed) devices may
 * receive the content is the caller's policy.  The machine's own protocol
 * types (room keys, secrets, verification, `m.dummy`) are refused with
 * %MATRIX_ERROR_INVALID_ARGUMENT.  Fails with %MATRIX_ERROR_KEY when no
 * device could be reached.
 */
void
matrix_crypto_machine_send_encrypted_to_device_async(
	MatrixCryptoMachine *self,
	GPtrArray           *devices,
	const gchar         *event_type,
	JsonObject          *content,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	g_autoptr(GPtrArray) targets = NULL;
	GTask *task;
	guint i;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	g_return_if_fail(devices != NULL);
	g_return_if_fail(event_type != NULL);
	g_return_if_fail(content != NULL);

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_send_encrypted_to_device_async);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_FAILED, "The crypto machine is not started");
		g_object_unref(task);
		return;
	}
	if (*event_type == '\0' || strlen(event_type) > 255 || is_reserved_to_device_type(event_type))
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "This to-device event type cannot be sent by an application");
		g_object_unref(task);
		return;
	}

	/* Never encrypt to a blocked or deleted device. */
	targets = g_ptr_array_new();
	for (i = 0; i < devices->len; i++)
	{
		MatrixDevice *device;

		device = g_ptr_array_index(devices, i);
		if (MATRIX_IS_DEVICE(device) && !matrix_device_is_blocked(device) && !matrix_device_is_deleted(device))
			g_ptr_array_add(targets, device);
	}
	if (targets->len == 0)
	{
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	matrix_crypto_machine_send_olm_async_internal(self, targets, event_type, content,
	                                              on_encrypted_to_device_sent, task);
}

/**
 * matrix_crypto_machine_send_encrypted_to_device_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE if the message was sent to at least one device (or there
 *   was no eligible device); see
 *   matrix_crypto_machine_send_encrypted_to_device_finish_full() for which
 */
gboolean
matrix_crypto_machine_send_encrypted_to_device_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	return matrix_crypto_machine_send_encrypted_to_device_finish_full(self, result, NULL, error);
}

/**
 * matrix_crypto_machine_send_encrypted_to_device_finish_full:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @unreached: (out) (optional) (transfer container) (element-type MatrixDevice):
 *   return location for the devices the message did not go to though the
 *   others got it: their server gave no key to make a session from.  Empty
 *   when it went to all of them; %NULL when this returns %FALSE, as then it
 *   went to none.  Blocked and deleted devices are not in it: they are
 *   never sent anything.
 * @error: return location for a #GError
 *
 * As matrix_crypto_machine_send_encrypted_to_device_finish(), and says who
 * was left out, for a caller that has to try them again.
 *
 * Returns: %TRUE if the message was sent to at least one device (or there
 *   was no eligible device)
 *
 * Since: 0.24.1
 */
gboolean
matrix_crypto_machine_send_encrypted_to_device_finish_full(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GPtrArray          **unreached,
	GError             **error
){
	GPtrArray *missed;

	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	if (unreached != NULL)
		*unreached = NULL;
	missed = g_task_get_task_data(G_TASK(result));
	if (!g_task_propagate_boolean(G_TASK(result), error))
		return FALSE;
	if (unreached != NULL)
		*unreached = missed != NULL ? g_ptr_array_ref(missed) : g_ptr_array_new_with_free_func(g_object_unref);
	return TRUE;
}

/**
 * matrix_crypto_machine_get_verification_allow_plaintext:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: the #MatrixCryptoMachine:verification-allow-plaintext property
 *
 * Since: 0.22.3
 */
gboolean
matrix_crypto_machine_get_verification_allow_plaintext(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	return self->verification_allow_plaintext;
}

/**
 * matrix_crypto_machine_set_verification_allow_plaintext:
 * @self: a #MatrixCryptoMachine
 * @allow: %TRUE to take verification messages no Olm or Megolm session
 *   ties to a device
 *
 * Sets #MatrixCryptoMachine:verification-allow-plaintext.  It applies to
 * every message handled from then on, flows already open included.
 *
 * Since: 0.22.3
 */
void
matrix_crypto_machine_set_verification_allow_plaintext(
	MatrixCryptoMachine *self,
	gboolean             allow
){
	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	allow = allow != FALSE;
	if (self->verification_allow_plaintext == allow)
		return;
	self->verification_allow_plaintext = allow;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_VERIFICATION_ALLOW_PLAINTEXT]);
}

/* ── Sync hooks ──────────────────────────────────────────────────────── */

/* Dispatches one to-device event (untrusted). */
void
matrix_crypto_machine_handle_to_device_internal(
	MatrixCryptoMachine *self,
	JsonObject          *event
){
	const gchar *type;
	const gchar *sender;
	JsonObject *content;

	if (!self->ready)
		return;
	type = matrix_json_object_get_string(event, "type");
	sender = matrix_json_object_get_string(event, "sender");
	content = matrix_json_get_object(event, "content");
	if (type == NULL || content == NULL || !matrix_id_is_valid_user_id(sender))
		return;

	if (strcmp(type, "m.room.encrypted") == 0)
		matrix_crypto_machine_handle_olm_event_internal(self, event);
	else if (strcmp(type, "m.room_key_request") == 0)
		matrix_crypto_machine_handle_key_request_internal(self, sender, content);
	else if (strcmp(type, "m.room_key.withheld") == 0)
		matrix_crypto_machine_handle_withheld_internal(self, sender, content);
	else if (strcmp(type, "m.secret.request") == 0)
		matrix_crypto_machine_handle_secret_request_internal(self, sender, content);
	else if (g_str_has_prefix(type, "m.key.verification."))
		matrix_crypto_machine_handle_verification_internal(self, sender, NULL, type, content, NULL, NULL, 0);
	else if (strcmp(type, "m.room_key") == 0 || strcmp(type, "m.forwarded_room_key") == 0 ||
	         strcmp(type, "m.secret.send") == 0)
		/* These are only ever valid inside Olm: a plaintext one is an
		 * attempt to inject keys or secrets. */
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
		                                                "Ignored an unencrypted key or secret to-device message");
}

/* The one-time key count / fallback key report of a sync batch. */
static void
handle_key_counts(
	MatrixCryptoMachine *self,
	JsonObject          *counts,
	const gchar * const *unused_fallback
){
	gint64 count;
	gsize max;

	if (counts != NULL && matrix_json_object_get_int(counts, MATRIX_SIGNED_CURVE25519, &count) && count >= 0)
	{
		self->server_otk_count = count;
		max = matrix_olm_account_get_max_one_time_keys(self->account);
		if (max == 0)
			max = OTK_DEFAULT_MAX;
		if (count < (gint64)(max / MATRIX_E2EE_OTK_TARGET_DIVISOR))
			self->otk_upload_needed = TRUE;
	}
	else if (counts != NULL && json_object_get_size(counts) == 0)
	{
		/* Servers omit zero counts. */
		self->server_otk_count = 0;
		self->otk_upload_needed = TRUE;
	}
	if (unused_fallback != NULL && !g_strv_contains(unused_fallback, MATRIX_SIGNED_CURVE25519))
		self->fallback_needed = TRUE;
}

/* Handles the E2EE sections of a sync response in the order the sync
 * providers do (matrix_sync_emit_e2ee_internal()): device list changes,
 * to-device events, key counts, all before the batch's timeline.  Used by
 * tests. */
void
matrix_crypto_machine_handle_sync_internal(
	MatrixCryptoMachine *self,
	JsonObject          *response
){
	JsonArray *events;
	JsonObject *lists;
	JsonObject *counts;
	JsonNode *fallback_node;
	guint i;

	if (!self->ready)
		return;
	lists = matrix_json_get_object(response, "device_lists");
	if (lists != NULL)
	{
		g_auto(GStrv) changed = NULL;
		g_auto(GStrv) left = NULL;

		changed = matrix_json_array_to_id_strv(matrix_json_get_array(lists, "changed"),
		                                       matrix_id_is_valid_user_id, MATRIX_E2EE_MAX_QUERY_USERS);
		left = matrix_json_array_to_id_strv(matrix_json_get_array(lists, "left"),
		                                    matrix_id_is_valid_user_id, MATRIX_E2EE_MAX_QUERY_USERS);
		matrix_crypto_machine_mark_outdated_internal(self, (const gchar * const *)changed,
		                                             (const gchar * const *)left);
	}

	events = matrix_json_get_array(matrix_json_get_object(response, "to_device"), "events");
	for (i = 0; events != NULL && i < json_array_get_length(events); i++)
	{
		JsonNode *element;

		element = json_array_get_element(events, i);
		if (JSON_NODE_HOLDS_OBJECT(element))
			matrix_crypto_machine_handle_to_device_internal(self, json_node_get_object(element));
	}

	counts = matrix_json_get_object(response, "device_one_time_keys_count");
	fallback_node = json_object_get_member(response, "device_unused_fallback_key_types");
	if (counts != NULL || fallback_node != NULL)
	{
		g_auto(GStrv) fallback = NULL;

		if (fallback_node != NULL && JSON_NODE_HOLDS_ARRAY(fallback_node))
			fallback = matrix_json_array_to_id_strv(json_node_get_array(fallback_node), NULL, 100);
		handle_key_counts(self, counts, (const gchar * const *)fallback);
	}
}

/* Work after each sync batch: refresh outdated device lists, publish
 * keys, retry held to-device payloads and a failed key backup. */
void
matrix_crypto_machine_after_sync_internal(
	MatrixCryptoMachine *self
){
	if (!self->ready)
		return;
	matrix_crypto_machine_save_unsaved_internal(self);
	matrix_crypto_machine_expire_held_internal(self);
	matrix_crypto_machine_query_outdated_internal(self);
	if (self->otk_upload_needed || self->fallback_needed)
		matrix_crypto_machine_upload_keys_internal(self);
	if (self->own_sign_retry_us != 0 && matrix_e2ee_monotonic_us() >= self->own_sign_retry_us)
	{
		self->own_sign_retry_us = 0;
		self->own_device_repaired = FALSE;
		matrix_crypto_machine_repair_own_device_internal(self);
	}
	if (self->backup_retry_us != 0 && g_get_monotonic_time() >= self->backup_retry_us)
	{
		self->backup_retry_us = 0;
		if (self->backup_recheck)
			matrix_crypto_machine_recheck_backup_internal(self);
		else
			matrix_crypto_machine_schedule_backup_internal(self);
	}
}

static void
on_sync_to_device(
	MatrixSyncProvider *sync,
	JsonObject         *event,
	gpointer            user_data
){
	matrix_crypto_machine_handle_to_device_internal(MATRIX_CRYPTO_MACHINE(user_data), event);
}

static void
on_sync_device_lists(
	MatrixSyncProvider *sync,
	GStrv               changed,
	GStrv               left,
	gpointer            user_data
){
	MatrixCryptoMachine *self;

	self = MATRIX_CRYPTO_MACHINE(user_data);
	if (self->ready)
		matrix_crypto_machine_mark_outdated_internal(self, (const gchar * const *)changed,
		                                             (const gchar * const *)left);
}

static void
on_sync_key_counts(
	MatrixSyncProvider *sync,
	JsonObject         *counts,
	GStrv               fallback,
	gpointer            user_data
){
	MatrixCryptoMachine *self;

	self = MATRIX_CRYPTO_MACHINE(user_data);
	if (self->ready)
		handle_key_counts(self, counts, (const gchar * const *)fallback);
}

static void
on_synced(
	MatrixSyncProvider *sync,
	gboolean            initial,
	gpointer            user_data
){
	matrix_crypto_machine_after_sync_internal(MATRIX_CRYPTO_MACHINE(user_data));
}

/* ── MatrixEncryptor ─────────────────────────────────────────────────── */

static void
machine_encrypt_async(
	MatrixEncryptor    *encryptor,
	MatrixRoom         *room,
	const gchar        *event_type,
	JsonObject         *content,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	matrix_crypto_machine_encrypt_async_internal(MATRIX_CRYPTO_MACHINE(encryptor), room, event_type, content,
	                                             cancellable, callback, user_data);
}

static JsonObject *
machine_encrypt_finish(
	MatrixEncryptor *encryptor,
	GAsyncResult    *result,
	GError         **error
){
	return matrix_crypto_machine_encrypt_finish_internal(MATRIX_CRYPTO_MACHINE(encryptor), result, error);
}

static void
machine_process_event(
	MatrixEncryptor *encryptor,
	MatrixRoom      *room,
	MatrixEvent     *event,
	gboolean         live
){
	matrix_crypto_machine_process_room_event_internal(MATRIX_CRYPTO_MACHINE(encryptor), room, event, live);
}

static void
matrix_crypto_machine_encryptor_init(
	MatrixEncryptorInterface *iface
){
	iface->encrypt_async = machine_encrypt_async;
	iface->encrypt_finish = machine_encrypt_finish;
	iface->process_event = machine_process_event;
}

/* ── Start ───────────────────────────────────────────────────────────── */

static void start_with_pickle_key(GTask *task, GBytes *key);

/* Connects the E2EE hooks to the client's current sync provider (sync v2
 * or sliding sync: both emit the same signals). */
static void
connect_sync(
	MatrixCryptoMachine *self
){
	MatrixSyncProvider *sync;
	guint i;

	if (self->sync_connected != NULL)
		for (i = 0; i < G_N_ELEMENTS(self->sync_handlers); i++)
		{
			if (self->sync_handlers[i] != 0)
				g_signal_handler_disconnect(self->sync_connected, self->sync_handlers[i]);
			self->sync_handlers[i] = 0;
		}
	g_clear_object(&self->sync_connected);
	sync = self->client != NULL ? matrix_client_get_sync_provider(self->client) : NULL;
	if (sync == NULL)
		return;
	self->sync_connected = g_object_ref(sync);
	self->sync_handlers[0] = g_signal_connect(sync, "to-device-event", G_CALLBACK(on_sync_to_device), self);
	self->sync_handlers[1] = g_signal_connect(sync, "device-lists-changed", G_CALLBACK(on_sync_device_lists), self);
	self->sync_handlers[2] = g_signal_connect(sync, "one-time-keys-count", G_CALLBACK(on_sync_key_counts), self);
	self->sync_handlers[3] = g_signal_connect(sync, "synced", G_CALLBACK(on_synced), self);
}

/* The client switched sync providers (sync mode or server features). */
static void
on_sync_provider_changed(
	GObject    *client,
	GParamSpec *pspec,
	gpointer    user_data
){
	connect_sync(MATRIX_CRYPTO_MACHINE(user_data));
}

static void
on_cross_signing_loaded(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GTask) task = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *own[2];

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	if (!matrix_crypto_machine_load_cross_signing_finish_internal(self, result, &error))
		g_warning("E2EE: could not load cross-signing keys: %s", error->message);
	if (self->client == NULL || g_task_return_error_if_cancelled(task))
	{
		if (!g_task_had_error(task))
			g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "The client is gone");
		return;
	}

	/* Install: encryptor, sync hooks. */
	self->ready = TRUE;
	matrix_client_set_encryptor(self->client, MATRIX_ENCRYPTOR(self));
	connect_sync(self);
	self->provider_changed_id = g_signal_connect(self->client, "notify::sync-provider",
	                                             G_CALLBACK(on_sync_provider_changed), self);

	/* Our own devices are always tracked, and so are the members of
	 * every encrypted room we know. */
	own[0] = self->user_id;
	own[1] = NULL;
	matrix_crypto_machine_track_users_internal(self, own);
	{
		GListModel *rooms;
		guint i;

		rooms = matrix_client_get_rooms(self->client);
		for (i = 0; rooms != NULL && i < g_list_model_get_n_items(rooms); i++)
		{
			g_autoptr(MatrixRoom) room = NULL;

			room = g_list_model_get_item(rooms, i);
			matrix_crypto_machine_track_room_members_internal(self, room);
		}
	}
	matrix_crypto_machine_recompute_trust_internal(self);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_READY]);

	/* Payloads received before the restart and not acted on yet: those
	 * whose device is known now, the others once it is. */
	matrix_crypto_machine_process_pending_to_device_internal(self);

	/* Publish keys; start completes once they are on the server. */
	upload_keys(self, task);
}

/* The persisted state was read (on the store's thread): restore or
 * create the account and install everything else. */
static void
on_stored_read(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	MatrixCryptoStored *stored;
	GError *error;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	stored = matrix_crypto_machine_read_stored_finish_internal(self, result, &error);
	if (stored == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (self->client == NULL || g_task_return_error_if_cancelled(task))
	{
		if (!g_task_had_error(task))
			g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "The client is gone");
		matrix_crypto_stored_free_internal(stored);
		g_object_unref(task);
		return;
	}

	/* 1. The account: only a pickle written for this very device. */
	if (stored->account_error != NULL)
	{
		/* A wrong pickle key or corrupt pickle: refuse rather than
		 * silently creating a new identity for an existing device. */
		error = g_steal_pointer(&stored->account_error);
		g_prefix_error(&error, "Could not restore the Olm account: ");
		matrix_crypto_stored_free_internal(stored);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (stored->olm_account != NULL)
	{
		self->account = g_steal_pointer(&stored->olm_account);
		self->device_keys_uploaded = matrix_json_get_bool(stored->account, "device_keys_uploaded", FALSE);
	}
	else
	{
		self->account = matrix_crypto_provider_create_account(self->provider, &error);
		if (self->account == NULL)
		{
			matrix_crypto_stored_free_internal(stored);
			g_task_return_error(task, error);
			g_object_unref(task);
			return;
		}
		self->device_keys_uploaded = FALSE;
		if (!matrix_crypto_machine_save_account_internal(self, &error))
		{
			matrix_crypto_stored_free_internal(stored);
			g_task_return_error(task, error);
			g_object_unref(task);
			return;
		}
	}
	self->ed25519 = matrix_olm_account_get_ed25519_key(self->account);
	self->curve25519 = matrix_olm_account_get_curve25519_key(self->account);
	if (self->ed25519 == NULL || self->curve25519 == NULL)
	{
		matrix_crypto_stored_free_internal(stored);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "The Olm account has no identity keys");
		g_object_unref(task);
		return;
	}

	/* 2. Everything else persisted, already parsed and unpickled. */
	matrix_crypto_machine_restore_users_internal(self, stored->users);
	matrix_crypto_machine_restore_olm_internal(self, stored->olm);
	matrix_crypto_machine_restore_megolm_internal(self, stored->inbound, stored->outbound, stored->replay_max);
	matrix_crypto_machine_restore_held_internal(self, stored->held);
	matrix_crypto_machine_restore_backup_internal(self, stored->backup);
	matrix_crypto_stored_free_internal(stored);

	/* 3. Cross-signing and backup keys from the secret store. */
	matrix_crypto_machine_load_cross_signing_async_internal(self, g_task_get_cancellable(task),
	                                                        on_cross_signing_loaded, task);
}

/* Restores or creates the account and loads all persisted state: the
 * store is read on its own thread, never on the client's context. */
static void
start_with_pickle_key(
	GTask  *task,
	GBytes *key
){
	MatrixCryptoMachine *self;

	self = g_task_get_source_object(task);
	self->pickle_key = g_bytes_ref(key);
	matrix_crypto_machine_read_stored_async_internal(self, self->pickle_key, g_task_get_cancellable(task),
	                                                 on_stored_read, task);
}

static void
on_pickle_key_stored(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	GBytes *key;
	GError *error;

	task = user_data;
	error = NULL;
	key = g_object_get_data(G_OBJECT(task), "pickle-key");
	if (!matrix_secret_store_store_finish(MATRIX_SECRET_STORE(source), result, &error))
	{
		g_prefix_error(&error, "Could not store the E2EE pickle key: ");
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	start_with_pickle_key(task, key);
}

static void on_account_checked(GObject *source, GAsyncResult *result, gpointer user_data);

static void
on_pickle_key_looked_up(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	g_autoptr(GBytes) key = NULL;
	GError *error;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	key = matrix_secret_store_lookup_finish(MATRIX_SECRET_STORE(source), result, &error);
	if (key == NULL && error != NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (key != NULL)
	{
		if (g_bytes_get_size(key) != MATRIX_PICKLE_KEY_LEN)
		{
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY, "The stored E2EE pickle key is malformed");
			g_object_unref(task);
			return;
		}
		start_with_pickle_key(task, key);
		return;
	}

	/* No key: only acceptable when there is no encrypted state yet,
	 * which the store's thread tells (on_account_checked()). */
	matrix_crypto_machine_read_stored_async_internal(self, NULL, g_task_get_cancellable(task), on_account_checked,
	                                                 task);
}

/* No pickle key was stored: the account record (read on the store's
 * thread) says whether that is a first start or lost state. */
static void
on_account_checked(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	GTask *task;
	MatrixCryptoStored *stored;
	g_autoptr(GBytes) key = NULL;
	GError *error;
	gboolean ours;
	guint8 *raw;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	stored = matrix_crypto_machine_read_stored_finish_internal(self, result, &error);
	if (stored == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	ours = stored->account != NULL &&
	       g_strcmp0(matrix_json_object_get_string(stored->account, "device_id"), self->device_id) == 0;
	matrix_crypto_stored_free_internal(stored);
	if (self->client == NULL || g_task_return_error_if_cancelled(task))
	{
		if (!g_task_had_error(task))
			g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "The client is gone");
		g_object_unref(task);
		return;
	}
	if (ours)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                        "The E2EE pickle key is missing from the secret store");
		g_object_unref(task);
		return;
	}
	raw = g_malloc(MATRIX_PICKLE_KEY_LEN);
	if (!matrix_secure_random(raw, MATRIX_PICKLE_KEY_LEN, &error))
	{
		g_free(raw);
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	key = matrix_secure_bytes_new_take(raw, MATRIX_PICKLE_KEY_LEN);
	g_object_set_data_full(G_OBJECT(task), "pickle-key", g_bytes_ref(key), (GDestroyNotify)g_bytes_unref);
	matrix_secret_store_store_async(matrix_client_get_secret_store(self->client), self->user_id,
	                                MATRIX_CRYPTO_MACHINE_PICKLE_KEY_SECRET, key, g_task_get_cancellable(task),
	                                on_pickle_key_stored, task);
}

/**
 * matrix_crypto_machine_start_async:
 * @self: a #MatrixCryptoMachine
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when the machine is ready
 * @user_data: data for @callback
 *
 * Starts end-to-end encryption for the logged-in client: loads (or
 * creates, on first use) the device's Olm account and all persisted
 * crypto state, installs the machine as the client's #MatrixEncryptor,
 * hooks the sync provider and publishes device, one-time and fallback
 * keys.  The pickle key protecting the persisted state is generated on
 * first use and kept only in the client's #MatrixSecretStore; if it is
 * missing while state exists, start fails with %MATRIX_ERROR_KEY rather
 * than silently creating a new identity.
 */
void
matrix_crypto_machine_start_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	MatrixSecretStore *secrets;
	const gchar *user_id;
	const gchar *device_id;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_start_async);
	if (self->account != NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine was already started");
		g_object_unref(task);
		return;
	}
	if (self->client == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The client is gone");
		g_object_unref(task);
		return;
	}
	user_id = matrix_client_get_user_id(self->client);
	device_id = matrix_client_get_device_id(self->client);
	secrets = matrix_client_get_secret_store(self->client);
	if (user_id == NULL || device_id == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "End-to-end encryption needs a logged-in client with a device id");
		g_object_unref(task);
		return;
	}
	if (secrets == NULL || matrix_client_get_store(self->client) == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "End-to-end encryption needs a secret store and a local store");
		g_object_unref(task);
		return;
	}
	self->user_id = g_strdup(user_id);
	self->device_id = g_strdup(device_id);
	matrix_secret_store_lookup_async(secrets, self->user_id, MATRIX_CRYPTO_MACHINE_PICKLE_KEY_SECRET, cancellable,
	                                 on_pickle_key_looked_up, task);
}

/**
 * matrix_crypto_machine_start_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_start_async().
 *
 * Returns: %TRUE when the machine is ready and its keys are published
 */
gboolean
matrix_crypto_machine_start_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Accessors ───────────────────────────────────────────────────────── */

/**
 * matrix_crypto_machine_stop:
 * @self: a #MatrixCryptoMachine
 *
 * Stops the machine for good, when its account signs out or the
 * application drops it: every request still in flight (a key upload, a
 * key query, a backup) is cancelled, the machine stops following the
 * client's sync, and the backup timer stops.  A cancelled request ends
 * quietly, never as a warning.  The keys already stored stay stored;
 * a new #MatrixCryptoMachine for the same store picks up where this one
 * left off.
 *
 * Call it before dropping the last reference: a request in flight holds
 * the machine, so without it the request would still be sent, and fail
 * against a server that is gone.  Calling it twice is harmless.
 *
 * |[<!-- language="C" -->
 * matrix_crypto_machine_stop (machine);
 * g_clear_object (&machine);
 * ]|
 */
void
matrix_crypto_machine_stop(
	MatrixCryptoMachine *self
){
	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	g_cancellable_cancel(self->cancellable);
	disconnect_sync(self);
	if (self->backup_timer != 0)
	{
		matrix_source_remove(self->backup_timer);
		self->backup_timer = 0;
	}
}

/**
 * matrix_crypto_machine_is_ready:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: %TRUE once started
 */
gboolean
matrix_crypto_machine_is_ready(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	return self->ready;
}

/**
 * matrix_crypto_machine_get_user_id:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: (nullable): our user id (once started)
 */
const gchar *
matrix_crypto_machine_get_user_id(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	return self->user_id;
}

/**
 * matrix_crypto_machine_get_device_id:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: (nullable): our device id (once started)
 */
const gchar *
matrix_crypto_machine_get_device_id(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	return self->device_id;
}

/**
 * matrix_crypto_machine_get_ed25519_key:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: (nullable): this device's Ed25519 fingerprint key (once
 *   started)
 */
const gchar *
matrix_crypto_machine_get_ed25519_key(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	return self->ed25519;
}

/**
 * matrix_crypto_machine_get_curve25519_key:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: (nullable): this device's Curve25519 identity key (once
 *   started)
 */
const gchar *
matrix_crypto_machine_get_curve25519_key(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	return self->curve25519;
}

/**
 * matrix_crypto_machine_get_policy:
 * @self: a #MatrixCryptoMachine
 *
 * Returns: (transfer full): a copy of the current policy
 */
MatrixCryptoPolicy *
matrix_crypto_machine_get_policy(
	MatrixCryptoMachine *self
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	return matrix_crypto_policy_copy(self->policy);
}

/**
 * matrix_crypto_machine_set_policy:
 * @self: a #MatrixCryptoMachine
 * @policy: the new policy
 *
 * Replaces the trust policy.  Outbound sessions are rotated, so a
 * stricter policy takes effect on the next message (devices that may no
 * longer receive keys never see the new session).
 */
void
matrix_crypto_machine_set_policy(
	MatrixCryptoMachine      *self,
	const MatrixCryptoPolicy *policy
){
	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	g_return_if_fail(policy != NULL);
	matrix_crypto_policy_free(self->policy);
	self->policy = matrix_crypto_policy_copy(policy);
	matrix_crypto_machine_invalidate_outbound_internal(self, NULL);
}

/* ── Devices (public API wrappers) ───────────────────────────────────── */

/**
 * matrix_crypto_machine_get_devices:
 * @self: a #MatrixCryptoMachine
 * @user_id: a user id
 *
 * A snapshot of the known, non-deleted devices of @user_id.  Devices
 * appear only after their signed keys were fetched and verified.
 *
 * Returns: (transfer full): a #GListModel of #MatrixDevice
 */
GListModel *
matrix_crypto_machine_get_devices(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	GListStore *store;
	MatrixUserDevices *user;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(user_id != NULL, NULL);

	store = g_list_store_new(MATRIX_TYPE_DEVICE);
	user = matrix_crypto_machine_lookup_user_internal(self, user_id);
	if (user != NULL)
	{
		GHashTableIter iter;
		gpointer value;

		g_hash_table_iter_init(&iter, user->devices);
		while (g_hash_table_iter_next(&iter, NULL, &value))
			if (!MATRIX_DEVICE(value)->deleted)
				g_list_store_append(store, value);
	}
	return G_LIST_MODEL(store);
}

/**
 * matrix_crypto_machine_get_device:
 * @self: a #MatrixCryptoMachine
 * @user_id: a user id
 * @device_id: a device id
 *
 * Returns: (transfer none) (nullable): the device, or %NULL if unknown
 */
MatrixDevice *
matrix_crypto_machine_get_device(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *device_id
){
	MatrixUserDevices *user;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(user_id != NULL && device_id != NULL, NULL);
	user = matrix_crypto_machine_lookup_user_internal(self, user_id);
	return user != NULL ? g_hash_table_lookup(user->devices, device_id) : NULL;
}

/**
 * matrix_crypto_machine_get_user_identity:
 * @self: a #MatrixCryptoMachine
 * @user_id: a user id
 *
 * Returns: (transfer none) (nullable): the user's cross-signing identity,
 *   or %NULL if they have none (or it was not fetched)
 */
MatrixUserIdentity *
matrix_crypto_machine_get_user_identity(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	MatrixUserDevices *user;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(user_id != NULL, NULL);
	user = matrix_crypto_machine_lookup_user_internal(self, user_id);
	return user != NULL ? user->identity : NULL;
}

/**
 * matrix_crypto_machine_set_device_local_trust:
 * @self: a #MatrixCryptoMachine
 * @user_id: the device's owner
 * @device_id: the device
 * @trust: the new local trust decision
 * @error: return location for a #GError
 *
 * Records a local trust decision (persisted, never uploaded).  Blocking
 * a device rotates every outbound session it may hold.  Marking a device
 * verified by hand is a deliberate user decision; prefer interactive
 * verification.
 *
 * Returns: %TRUE on success; %MATRIX_ERROR_INVALID_ARGUMENT for an
 *   unknown device
 */
gboolean
matrix_crypto_machine_set_device_local_trust(
	MatrixCryptoMachine    *self,
	const gchar            *user_id,
	const gchar            *device_id,
	MatrixDeviceLocalTrust  trust,
	GError                **error
){
	MatrixUserDevices *user;
	MatrixDevice *device;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	user = user_id != NULL ? matrix_crypto_machine_lookup_user_internal(self, user_id) : NULL;
	device = user != NULL && device_id != NULL ? g_hash_table_lookup(user->devices, device_id) : NULL;
	if (device == NULL || trust > MATRIX_DEVICE_LOCAL_TRUST_BLOCKED)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown device");
		return FALSE;
	}
	matrix_device_set_local_trust_internal(device, trust);
	if (trust == MATRIX_DEVICE_LOCAL_TRUST_BLOCKED)
		matrix_crypto_machine_invalidate_outbound_internal(self, user_id);
	if (!matrix_crypto_machine_save_user_internal(self, user))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Could not persist the trust decision");
		return FALSE;
	}
	emit_devices_changed(self, user_id);
	return TRUE;
}

/**
 * matrix_crypto_machine_acknowledge_identity_change:
 * @self: a #MatrixCryptoMachine
 * @user_id: the user whose identity change the user acknowledged
 * @error: return location for a #GError
 *
 * Clears the "identity changed" flag after the user saw the warning.
 * The new identity stays unverified until verified again.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_crypto_machine_acknowledge_identity_change(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	GError             **error
){
	MatrixUserDevices *user;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	user = user_id != NULL ? matrix_crypto_machine_lookup_user_internal(self, user_id) : NULL;
	if (user == NULL || user->identity == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown identity");
		return FALSE;
	}
	user->identity->changed = FALSE;
	if (!matrix_crypto_machine_save_user_internal(self, user))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Could not persist the identity");
		return FALSE;
	}
	emit_devices_changed(self, user_id);
	return TRUE;
}

static void
on_query_done(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GTask) task = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	if (matrix_crypto_machine_ensure_devices_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_task_return_boolean(task, TRUE);
	else
		g_task_return_error(task, error);
}

/**
 * matrix_crypto_machine_query_keys_async:
 * @self: a #MatrixCryptoMachine
 * @user_ids: (array zero-terminated=1): users to (re)fetch
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Starts tracking @user_ids and fetches their device lists and
 * cross-signing keys now (`/keys/query`).
 */
void
matrix_crypto_machine_query_keys_async(
	MatrixCryptoMachine *self,
	const gchar * const *user_ids,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	guint i;

	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(self));
	g_return_if_fail(user_ids != NULL);

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_crypto_machine_query_keys_async);
	if (!self->ready)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The machine is not started");
		g_object_unref(task);
		return;
	}
	matrix_crypto_machine_track_users_internal(self, user_ids);
	for (i = 0; user_ids[i] != NULL; i++)
	{
		MatrixUserDevices *user;

		user = matrix_crypto_machine_lookup_user_internal(self, user_ids[i]);
		if (user != NULL)
			user->outdated = TRUE;
	}
	matrix_crypto_machine_ensure_devices_async_internal(self, user_ids, cancellable, on_query_done, task);
}

/**
 * matrix_crypto_machine_query_keys_finish:
 * @self: a #MatrixCryptoMachine
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_crypto_machine_query_keys_async().
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_crypto_machine_query_keys_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/* ── Signal helpers for the other sources ────────────────────────────── */

void
matrix_crypto_machine_emit_devices_changed_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	emit_devices_changed(self, user_id);
}

void
matrix_crypto_machine_emit_identity_changed_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	gboolean             was_verified
){
	g_signal_emit(self, signals[SIGNAL_IDENTITY_CHANGED], 0, user_id, was_verified);
}

/* Announces a change of a per-session key backup lookup. */
void
matrix_crypto_machine_backup_lookup_changed_internal(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
){
	g_signal_emit(self, signals[SIGNAL_BACKUP_LOOKUP_CHANGED], 0, room_id, session_id);
}

/* Announces a backup decryption key this device did not hold before. */
void
matrix_crypto_machine_backup_key_received_internal(
	MatrixCryptoMachine *self
){
	g_signal_emit(self, signals[SIGNAL_BACKUP_KEY_RECEIVED], 0);
}

void
matrix_crypto_machine_emit_room_key_internal(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
){
	g_signal_emit(self, signals[SIGNAL_ROOM_KEY_RECEIVED], 0, room_id, session_id);
}

void
matrix_crypto_machine_emit_to_device_decrypted_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	MatrixDevice        *device,
	const gchar         *event_type,
	JsonObject          *content
){
	g_signal_emit(self, signals[SIGNAL_TO_DEVICE_DECRYPTED], 0, sender, device, event_type, content);
}

void
matrix_crypto_machine_emit_verification_request_internal(
	MatrixCryptoMachine       *self,
	MatrixVerificationRequest *request
){
	g_signal_emit(self, signals[SIGNAL_VERIFICATION_REQUEST], 0, request);
}

void
matrix_crypto_machine_set_backup_state_internal(
	MatrixCryptoMachine  *self,
	MatrixKeyBackupState  state
){
	if (self->backup_state == state)
		return;
	self->backup_state = state;
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_KEY_BACKUP_STATE]);
}
