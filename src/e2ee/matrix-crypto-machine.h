/* matrix-crypto-machine.h - the end-to-end encryption state machine of one client
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_CRYPTO_MACHINE_H
#define MATRIX_CRYPTO_MACHINE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "core/matrix-types.h"
#include "client/matrix-client.h"
#include "auth/matrix-uia.h"
#include "events/matrix-room-events.h"
#include "e2ee/matrix-crypto-policy.h"
#include "e2ee/matrix-device.h"
#include "e2ee/matrix-verification-request.h"

G_BEGIN_DECLS

/**
 * MATRIX_CRYPTO_MACHINE_PICKLE_KEY_SECRET:
 *
 * The secret store name under which the 32-byte pickle key of the
 * account's crypto state is kept.
 */
#define MATRIX_CRYPTO_MACHINE_PICKLE_KEY_SECRET "e2ee-pickle-key"

/**
 * MATRIX_MEGOLM_MAX_ROTATION_MS:
 *
 * The longest Megolm session lifetime honoured, whatever the room's
 * `rotation_period_ms` says (one week, the spec's default).
 */
#define MATRIX_MEGOLM_MAX_ROTATION_MS (G_GINT64_CONSTANT(7) * 24 * 60 * 60 * 1000)

/**
 * MATRIX_MEGOLM_MAX_ROTATION_MSGS:
 *
 * The most messages encrypted with one Megolm session, whatever the
 * room's `rotation_period_msgs` says (100, the spec's default).
 */
#define MATRIX_MEGOLM_MAX_ROTATION_MSGS (100)

/**
 * MatrixKeyBackupState:
 * @MATRIX_KEY_BACKUP_STATE_UNKNOWN: not checked yet
 * @MATRIX_KEY_BACKUP_STATE_NONE: the server has no backup
 * @MATRIX_KEY_BACKUP_STATE_UNTRUSTED: a backup exists but its `auth_data`
 *   is not signed by a trusted device or our master key; nothing is ever
 *   uploaded to it
 * @MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY: a trusted backup exists but
 *   this device does not hold its decryption key (restore needs the
 *   recovery key); keys are still uploaded
 * @MATRIX_KEY_BACKUP_STATE_ENABLED: a trusted backup exists and this
 *   device holds the matching decryption key
 *
 * The state of server-side key backup as this device sees it.
 */
typedef enum
{
	MATRIX_KEY_BACKUP_STATE_UNKNOWN,
	MATRIX_KEY_BACKUP_STATE_NONE,
	MATRIX_KEY_BACKUP_STATE_UNTRUSTED,
	MATRIX_KEY_BACKUP_STATE_TRUSTED_NO_KEY,
	MATRIX_KEY_BACKUP_STATE_ENABLED
} MatrixKeyBackupState;

GType
matrix_key_backup_state_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_KEY_BACKUP_STATE (matrix_key_backup_state_get_type ())

/**
 * MATRIX_BACKUP_RESTORE_MAX_SESSIONS:
 *
 * The most entries (backed-up sessions, plus one per unreadable room) a
 * key backup restore accepts from one download.  A larger reply is
 * refused with %MATRIX_ERROR_TOO_LARGE before anything is imported.  The
 * HTTP response cap (#MatrixHttp:max-response-size) bounds the download
 * itself.
 */
#define MATRIX_BACKUP_RESTORE_MAX_SESSIONS (500000)

/**
 * MatrixBackupLookup:
 * @MATRIX_BACKUP_LOOKUP_NONE: nothing asked: the session was never
 *   missing, this device holds no backup key, or the lookup was dropped
 * @MATRIX_BACKUP_LOOKUP_PENDING: the backup is being asked for the session
 * @MATRIX_BACKUP_LOOKUP_NOT_FOUND: the backup does not hold the session
 *   (it is not asked again until matrix_crypto_machine_retry_backup_lookup())
 * @MATRIX_BACKUP_LOOKUP_FAILED: the lookup failed (network, server, or the
 *   backed-up key did not open); it is asked again the next time the
 *   message is decrypted
 *
 * Where the per-session key backup lookup for an undecryptable message is
 * (matrix_crypto_machine_get_backup_lookup()).  When a message cannot be
 * decrypted because its Megolm session is missing (or starts after the
 * message), and this device holds the backup decryption key, the machine
 * asks the backup for that one session (`GET
 * /room_keys/keys/{roomId}/{sessionId}`).  A found session is imported
 * like a restored one and the message decrypts by itself.
 */
typedef enum
{
	MATRIX_BACKUP_LOOKUP_NONE,
	MATRIX_BACKUP_LOOKUP_PENDING,
	MATRIX_BACKUP_LOOKUP_NOT_FOUND,
	MATRIX_BACKUP_LOOKUP_FAILED
} MatrixBackupLookup;

GType
matrix_backup_lookup_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_BACKUP_LOOKUP (matrix_backup_lookup_get_type ())

/**
 * MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT:
 *
 * The most per-session key backup lookups in flight at once.  A message
 * that needs one while this many are running is looked up the next time
 * it is decrypted.
 */
#define MATRIX_BACKUP_LOOKUP_MAX_IN_FLIGHT (8)

/**
 * MatrixBackupRestoreStage:
 * @MATRIX_BACKUP_RESTORE_STAGE_CHECKING: reading the backup version and
 *   checking that the key opens it
 * @MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING: downloading the backed-up
 *   keys; the total is not known yet
 * @MATRIX_BACKUP_RESTORE_STAGE_IMPORTING: decrypting and importing; the
 *   total is known and the counts grow
 * @MATRIX_BACKUP_RESTORE_STAGE_DONE: every entry was handled (reported
 *   once, only on success)
 *
 * Where a key backup restore is (#MatrixBackupRestoreProgress).
 */
typedef enum
{
	MATRIX_BACKUP_RESTORE_STAGE_CHECKING,
	MATRIX_BACKUP_RESTORE_STAGE_DOWNLOADING,
	MATRIX_BACKUP_RESTORE_STAGE_IMPORTING,
	MATRIX_BACKUP_RESTORE_STAGE_DONE
} MatrixBackupRestoreStage;

GType
matrix_backup_restore_stage_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_BACKUP_RESTORE_STAGE (matrix_backup_restore_stage_get_type ())

/**
 * MatrixBackupRestoreProgress:
 *
 * An opaque, copyable snapshot of a key backup restore: the stage, how
 * many entries the backup listed, how many were imported and how many
 * could not be (malformed, undecryptable, or not matching their session
 * id).  imported + failed never exceeds the total.
 */
typedef struct _MatrixBackupRestoreProgress MatrixBackupRestoreProgress;

GType
matrix_backup_restore_progress_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_BACKUP_RESTORE_PROGRESS (matrix_backup_restore_progress_get_type ())

MatrixBackupRestoreProgress *
matrix_backup_restore_progress_copy(
	const MatrixBackupRestoreProgress *self
);

void
matrix_backup_restore_progress_free(
	MatrixBackupRestoreProgress *self
);

MatrixBackupRestoreStage
matrix_backup_restore_progress_get_stage(
	const MatrixBackupRestoreProgress *self
);

guint
matrix_backup_restore_progress_get_total(
	const MatrixBackupRestoreProgress *self
);

guint
matrix_backup_restore_progress_get_imported(
	const MatrixBackupRestoreProgress *self
);

guint
matrix_backup_restore_progress_get_failed(
	const MatrixBackupRestoreProgress *self
);

gdouble
matrix_backup_restore_progress_get_fraction(
	const MatrixBackupRestoreProgress *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixBackupRestoreProgress, matrix_backup_restore_progress_free)

/**
 * MatrixBackupRestoreProgressFunc:
 * @progress: (transfer none): the restore so far; copy it to keep it
 * @user_data: (closure): the data given with the function
 *
 * Called on the restore's main context as a key backup restore moves:
 * once per stage change and after every batch of imported entries.
 */
typedef void (*MatrixBackupRestoreProgressFunc)(MatrixBackupRestoreProgress *progress, gpointer user_data);

/**
 * MATRIX_DEHYDRATED_DEVICE_ROTATION_S:
 *
 * Default interval, in seconds, after which a dehydrated device this machine created is replaced by a fresh one (one week), so its one-time keys are not exhausted and old keys do not linger on the server.
 */
#define MATRIX_DEHYDRATED_DEVICE_ROTATION_S (7 * 24 * 60 * 60)

/**
 * MatrixDehydratedDeviceState:
 * @MATRIX_DEHYDRATED_DEVICE_STATE_UNKNOWN: not checked yet
 * @MATRIX_DEHYDRATED_DEVICE_STATE_NONE: the server holds no dehydrated
 *   device for this user
 * @MATRIX_DEHYDRATED_DEVICE_STATE_NO_KEY: a dehydrated device may exist
 *   but this device does not hold the dehydration key (unlock secret
 *   storage first)
 * @MATRIX_DEHYDRATED_DEVICE_STATE_ACTIVE: this machine created the
 *   current dehydrated device and rotates it
 * @MATRIX_DEHYDRATED_DEVICE_STATE_REHYDRATED: the dehydrated device's
 *   messages were imported and the device was replaced or removed
 *
 * The state of MSC3814 device dehydration as this device sees it.
 */
typedef enum
{
	MATRIX_DEHYDRATED_DEVICE_STATE_UNKNOWN,
	MATRIX_DEHYDRATED_DEVICE_STATE_NONE,
	MATRIX_DEHYDRATED_DEVICE_STATE_NO_KEY,
	MATRIX_DEHYDRATED_DEVICE_STATE_ACTIVE,
	MATRIX_DEHYDRATED_DEVICE_STATE_REHYDRATED
} MatrixDehydratedDeviceState;

GType
matrix_dehydrated_device_state_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_DEHYDRATED_DEVICE_STATE (matrix_dehydrated_device_state_get_type ())

#define MATRIX_TYPE_CRYPTO_MACHINE (matrix_crypto_machine_get_type ())

G_DECLARE_FINAL_TYPE(MatrixCryptoMachine, matrix_crypto_machine, MATRIX, CRYPTO_MACHINE, GObject)

MatrixCryptoMachine *
matrix_crypto_machine_new(
	MatrixClient         *client,
	MatrixCryptoProvider *provider
);

/* ── Lifecycle ───────────────────────────────────────────────────────── */

void
matrix_crypto_machine_start_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_crypto_machine_start_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_stop(
	MatrixCryptoMachine *self
);

gboolean
matrix_crypto_machine_is_ready(
	MatrixCryptoMachine *self
);

const gchar *
matrix_crypto_machine_get_user_id(
	MatrixCryptoMachine *self
);

const gchar *
matrix_crypto_machine_get_device_id(
	MatrixCryptoMachine *self
);

const gchar *
matrix_crypto_machine_get_ed25519_key(
	MatrixCryptoMachine *self
);

const gchar *
matrix_crypto_machine_get_curve25519_key(
	MatrixCryptoMachine *self
);

MatrixCryptoPolicy *
matrix_crypto_machine_get_policy(
	MatrixCryptoMachine *self
);

void
matrix_crypto_machine_set_policy(
	MatrixCryptoMachine      *self,
	const MatrixCryptoPolicy *policy
);

gboolean
matrix_crypto_machine_get_verification_allow_plaintext(
	MatrixCryptoMachine *self
);

void
matrix_crypto_machine_set_verification_allow_plaintext(
	MatrixCryptoMachine *self,
	gboolean             allow
);

/* ── Devices and identities ──────────────────────────────────────────── */

GListModel *
matrix_crypto_machine_get_devices(
	MatrixCryptoMachine *self,
	const gchar         *user_id
);

MatrixDevice *
matrix_crypto_machine_get_device(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *device_id
);

MatrixUserIdentity *
matrix_crypto_machine_get_user_identity(
	MatrixCryptoMachine *self,
	const gchar         *user_id
);

gboolean
matrix_crypto_machine_set_device_local_trust(
	MatrixCryptoMachine    *self,
	const gchar            *user_id,
	const gchar            *device_id,
	MatrixDeviceLocalTrust  trust,
	GError                **error
);

gboolean
matrix_crypto_machine_acknowledge_identity_change(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	GError             **error
);

void
matrix_crypto_machine_query_keys_async(
	MatrixCryptoMachine *self,
	const gchar * const *user_ids,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_crypto_machine_query_keys_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

/* ── Application to-device messages ──────────────────────────────────── */

void
matrix_crypto_machine_send_encrypted_to_device_async(
	MatrixCryptoMachine *self,
	GPtrArray           *devices,
	const gchar         *event_type,
	JsonObject          *content,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_crypto_machine_send_encrypted_to_device_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

gboolean
matrix_crypto_machine_send_encrypted_to_device_finish_full(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GPtrArray          **unreached,
	GError             **error
);

/* ── Decryption ──────────────────────────────────────────────────────── */

gboolean
matrix_crypto_machine_decrypt_room_event(
	MatrixCryptoMachine  *self,
	MatrixEncryptedEvent *event,
	GError              **error
);

/* ── Cross-signing ───────────────────────────────────────────────────── */

void
matrix_crypto_machine_bootstrap_cross_signing_async(
	MatrixCryptoMachine *self,
	MatrixUiaStageFunc   stage_func,
	gpointer             stage_data,
	GDestroyNotify       stage_destroy,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_crypto_machine_bootstrap_cross_signing_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

gboolean
matrix_crypto_machine_has_cross_signing_keys(
	MatrixCryptoMachine *self
);

void
matrix_crypto_machine_verify_user_async(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_crypto_machine_verify_user_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

/* ── Secret storage and sharing ──────────────────────────────────────── */

void
matrix_crypto_machine_create_secret_storage_async(
	MatrixCryptoMachine *self,
	const gchar         *passphrase,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_crypto_machine_create_secret_storage_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_unlock_secret_storage_async(
	MatrixCryptoMachine *self,
	const gchar         *recovery_key,
	const gchar         *passphrase,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_crypto_machine_unlock_secret_storage_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

gboolean
matrix_crypto_machine_is_secret_storage_open(
	MatrixCryptoMachine *self
);

gboolean
matrix_crypto_machine_request_secrets(
	MatrixCryptoMachine *self,
	GError             **error
);

/* ── Key backup ──────────────────────────────────────────────────────── */

MatrixKeyBackupState
matrix_crypto_machine_get_key_backup_state(
	MatrixCryptoMachine *self
);

const gchar *
matrix_crypto_machine_get_key_backup_version(
	MatrixCryptoMachine *self
);

void
matrix_crypto_machine_check_key_backup_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

MatrixKeyBackupState
matrix_crypto_machine_check_key_backup_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_create_key_backup_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_crypto_machine_create_key_backup_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_create_key_backup_stored_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_crypto_machine_create_key_backup_stored_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	gboolean            *key_stored,
	GError             **error
);

void
matrix_crypto_machine_store_backup_key_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_crypto_machine_store_backup_key_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_upload_room_keys_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

guint
matrix_crypto_machine_upload_room_keys_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_restore_key_backup_async(
	MatrixCryptoMachine *self,
	const gchar         *recovery_key,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

guint
matrix_crypto_machine_restore_key_backup_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_restore_key_backup_with_progress_async(
	MatrixCryptoMachine             *self,
	const gchar                     *recovery_key,
	MatrixBackupRestoreProgressFunc  progress_func,
	gpointer                         progress_data,
	GDestroyNotify                   progress_destroy,
	GCancellable                    *cancellable,
	GAsyncReadyCallback              callback,
	gpointer                         user_data
);

MatrixBackupRestoreProgress *
matrix_crypto_machine_restore_key_backup_with_progress_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

MatrixBackupLookup
matrix_crypto_machine_get_backup_lookup(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
);

gboolean
matrix_crypto_machine_retry_backup_lookup(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
);

gboolean
matrix_crypto_machine_has_backup_key(
	MatrixCryptoMachine *self
);

gchar *
matrix_crypto_machine_export_next_room_key(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id,
	GError             **error
);

/* ── Dehydrated device (MSC3814) ─────────────────────────────────────── */

void
matrix_crypto_machine_create_dehydrated_device_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gchar *
matrix_crypto_machine_create_dehydrated_device_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_rehydrate_async(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

guint
matrix_crypto_machine_rehydrate_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

void
matrix_crypto_machine_delete_dehydrated_device_async(
	MatrixCryptoMachine *self,
	gboolean             clear_secret,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

gboolean
matrix_crypto_machine_delete_dehydrated_device_finish(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

MatrixDehydratedDeviceState
matrix_crypto_machine_get_dehydrated_device_state(
	MatrixCryptoMachine *self
);

const gchar *
matrix_crypto_machine_get_dehydrated_device_id(
	MatrixCryptoMachine *self
);

void
matrix_crypto_machine_set_dehydrated_device_rotation(
	MatrixCryptoMachine *self,
	guint                seconds
);

/* ── Verification ────────────────────────────────────────────────────── */

MatrixVerificationRequest *
matrix_crypto_machine_request_device_verification(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *device_id,
	GError             **error
);

MatrixVerificationRequest *
matrix_crypto_machine_request_user_verification(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	const gchar         *user_id,
	GError             **error
);

G_END_DECLS

#endif /* MATRIX_CRYPTO_MACHINE_H */
