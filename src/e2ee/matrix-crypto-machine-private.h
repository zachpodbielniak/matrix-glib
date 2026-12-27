/* matrix-crypto-machine-private.h - internal state shared by the E2EE machine's sources
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * MatrixCryptoMachine is one final GObject whose implementation is split
 * by concern:
 *   matrix-crypto-machine.c        lifecycle, account, key upload, OTKs,
 *                                  sync hooks, to-device dispatch,
 *                                  persistence and HTTP helpers
 *   matrix-crypto-devices.c        device tracking, /keys/query, device
 *                                  and identity signature checks, trust
 *   matrix-crypto-olm.c            Olm sessions, /keys/claim, to-device
 *                                  encryption and decryption, unwedging
 *   matrix-crypto-megolm.c         outbound/inbound Megolm, key sharing,
 *                                  withheld, decryption, replay, UTD,
 *                                  key requests and forwarding,
 *                                  MatrixEncryptor implementation
 *   matrix-crypto-cross-signing.c  cross-signing keys, signatures upload
 *   matrix-crypto-ssss.c           secret storage and secret sharing
 *   matrix-crypto-backup.c         server-side key backup
 *   matrix-crypto-restore.c        reading the persisted state at start,
 *                                  on the store's thread
 *   matrix-verification-request.c  SAS verification flows
 * This header holds the struct and the internal entry points between
 * them.  Nothing here is installed or introspected.
 */

#ifndef MATRIX_CRYPTO_MACHINE_PRIVATE_H
#define MATRIX_CRYPTO_MACHINE_PRIVATE_H

#include "matrix-glib.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"
#include "e2ee/matrix-crypto-symmetric-private.h"

G_BEGIN_DECLS

/* ── Protocol constants ──────────────────────────────────────────────── */

#define MATRIX_OLM_ALGORITHM        "m.olm.v1.curve25519-aes-sha2"
#define MATRIX_MEGOLM_ALGORITHM     "m.megolm.v1.aes-sha2"
#define MATRIX_BACKUP_ALGORITHM     "m.megolm_backup.v1.curve25519-aes-sha2"
#define MATRIX_SIGNED_CURVE25519    "signed_curve25519"

/* Store kinds (MatrixStore pickles API) and value keys. */
#define MATRIX_E2EE_KIND_ACCOUNT    "e2ee.account"
#define MATRIX_E2EE_KIND_OLM        "e2ee.olm"
#define MATRIX_E2EE_KIND_INBOUND    "e2ee.inbound"
#define MATRIX_E2EE_KIND_OUTBOUND   "e2ee.outbound"
#define MATRIX_E2EE_KIND_INDEX      "e2ee.megolm_index"
#define MATRIX_E2EE_KIND_INDEX_MAX  "e2ee.megolm_index_max"
#define MATRIX_E2EE_KIND_USER       "e2ee.user"
#define MATRIX_E2EE_KIND_HELD       "e2ee.held"
#define MATRIX_E2EE_KEY_BACKUP      "e2ee.backup"

/* Secret store names (besides the pickle key). */
#define MATRIX_E2EE_SECRET_MASTER        "e2ee-cross-signing-master"
#define MATRIX_E2EE_SECRET_SELF_SIGNING  "e2ee-cross-signing-self-signing"
#define MATRIX_E2EE_SECRET_USER_SIGNING  "e2ee-cross-signing-user-signing"
#define MATRIX_E2EE_SECRET_BACKUP        "e2ee-megolm-backup"
#define MATRIX_E2EE_SECRET_DEHYDRATED    "e2ee-dehydrated-device-key"

/* Bounds on state derived from the network. */
/* Ended verification flow ids remembered (so a replayed request is not
 * a new flow) until the request could no longer be fresh. */
#define MATRIX_E2EE_MAX_ENDED_FLOWS        (1024)
#define MATRIX_E2EE_MAX_DEVICES_PER_USER   (1000)
#define MATRIX_E2EE_MAX_QUERY_USERS        (1000)
/* Wait before users of a server that did not answer a device query are
 * asked about again: doubled each time up to the maximum. */
#define MATRIX_E2EE_QUERY_RETRY_US         (G_GINT64_CONSTANT(10) * G_USEC_PER_SEC)
#define MATRIX_E2EE_QUERY_RETRY_MAX_US     (G_GINT64_CONSTANT(600) * G_USEC_PER_SEC)
/* A server that does not answer a key claim, or the first query about a
 * user: this long, a message for its users waits for it (inside the
 * encryption job, asking again after 1, 2, 4 ... seconds); after that it
 * goes out without them, and the devices known are told (m.no_olm).  A
 * server gets another such wait only after it was of use, and at most one
 * in MATRIX_E2EE_GRACE_INTERVAL_MS, or it could hold up a room for ever. */
#define MATRIX_E2EE_GRACE_MS               (G_GINT64_CONSTANT(10) * 1000)
#define MATRIX_E2EE_GRACE_INTERVAL_MS      (G_GINT64_CONSTANT(60) * 60 * 1000)
/* What fails during that wait earns no pause, nor does the last try of the
 * message that waited, which fails when the wait is over.  So this many
 * failures are let pass, counted from the last one during the wait. */
#define MATRIX_E2EE_LEEWAY                 (2)
/* A server that shows it is alive is asked again at once, not when its
 * pause is over; at most this often, or one that sends events but answers
 * nothing would have every message wait for it. */
#define MATRIX_E2EE_ALIVE_INTERVAL_US      (G_GINT64_CONSTANT(30) * G_USEC_PER_SEC)
#define MATRIX_E2EE_MAX_OLM_PER_SENDER     (10)
#define MATRIX_E2EE_MAX_PROVISIONAL_OLM    (64)
#define MATRIX_E2EE_MAX_UTD                (2000)
/* Megolm replay records kept in memory (most recent sightings and
 * lookups); older ones are read from the store when needed. */
#define MATRIX_E2EE_REPLAY_CACHE           (4096)
/* Payloads held until their sender's device is known; one sender may have
 * half of them, and ten entries that are not payloads. */
#define MATRIX_E2EE_MAX_PENDING_TO_DEVICE  (500)
#define MATRIX_E2EE_MAX_PENDING_WEDGED     (10)
/* How long: after the sender's list came without the device (that answer
 * may have been an old copy), and when it never came. */
#define MATRIX_E2EE_HELD_UNLISTED_MS       (G_GINT64_CONSTANT(5) * 60 * 1000)
#define MATRIX_E2EE_HELD_MAX_MS            (G_GINT64_CONSTANT(24) * 60 * 60 * 1000)
#define MATRIX_E2EE_MAX_FORWARDING_CHAIN   (16)
/* After a failed automatic key backup: the first wait, doubled up to the last. */
#define MATRIX_E2EE_BACKUP_RETRY_MIN_S     (60)
#define MATRIX_E2EE_BACKUP_RETRY_MAX_S     (3600)
/* A secret written to secret storage: tries after a failure that may pass,
 * and the first wait, doubled each time. */
#define MATRIX_E2EE_STORE_SECRET_RETRIES   (3)
#define MATRIX_E2EE_STORE_SECRET_RETRY_MS  (1000)
#define MATRIX_E2EE_MAX_KEY_REQUESTS       (500)
/* With that many out, one unanswered this long makes room for another. */
#define MATRIX_E2EE_KEY_REQUEST_EXPIRY_MS  (G_GINT64_CONSTANT(10) * 60 * 1000)
/* m.room_key.withheld notices remembered (oldest evicted first). */
#define MATRIX_E2EE_MAX_WITHHELD           (2000)
#define MATRIX_E2EE_MAX_PLAINTEXT          (64 * 1024)
#define MATRIX_E2EE_UNWEDGE_INTERVAL_MS    (G_GINT64_CONSTANT(60) * 60 * 1000)
/* After an unwedging that could not be sent. */
#define MATRIX_E2EE_UNWEDGE_RETRY_MS       (G_GINT64_CONSTANT(60) * 1000)
#define MATRIX_E2EE_OTK_TARGET_DIVISOR     (2)
#define MATRIX_E2EE_TO_DEVICE_BATCH        (100)

/*
 * An m.room_key.withheld notice we accepted: who sent it and from which
 * device key.  It explains an undecryptable event only when the event
 * comes from that same user and Curve25519 key (VENTURE #809).
 */
typedef struct
{
	gchar *sender;
	gchar *sender_key;
	gchar *code;
} MatrixWithheldNotice;

/* ── Devices and identities ──────────────────────────────────────────── */

struct _MatrixDevice
{
	GObject                 parent_instance;

	gchar                  *user_id;
	gchar                  *device_id;
	gchar                  *display_name;
	gchar                  *ed25519;
	gchar                  *curve25519;
	gchar                 **algorithms;
	JsonObject             *keys;               /* the verified signed object */
	MatrixDeviceLocalTrust  local_trust;
	gboolean                cross_signing_trusted;  /* computed */
	gboolean                signed_by_owner;        /* computed */
	gboolean                deleted;
	gboolean                dehydrated;         /* MSC3814 "dehydrated": true */
	gboolean                keyless;            /* its server answered the last claim without a key for it */
	gchar                  *sign_for;           /* persisted: an own session verified here (emoji, QR) that is to
	                                             * be signed once the key is: the master key then, or "" */
	gint64                  sign_next_us;       /* not again before this */
};

struct _MatrixUserIdentity
{
	GObject     parent_instance;

	gchar      *user_id;
	gchar      *master_key;
	gchar      *self_signing_key;
	gchar      *user_signing_key;
	JsonObject *master;
	JsonObject *self_signing;
	JsonObject *user_signing;
	gchar      *verified_master;       /* persisted: master key we verified (SAS/own) */
	gboolean    verified;              /* computed */
	gboolean    previously_verified;   /* persisted */
	gboolean    changed;               /* persisted: reset not acknowledged */
};

/* What we know of one homeserver's answers, for all its users. */
typedef struct
{
	gchar    *name;
	gint64    grace_ms;       /* real: when messages last began to wait for it (persisted), or 0 */
	gboolean  useful;         /* it gave a key or a list since */
	gboolean  silent;         /* it did not answer the last claim */
	guint     claim_failures; /* claims in a row it did not answer, but for those of a wait */
	guint     claim_leeway;   /* failures still to be let pass, see MATRIX_E2EE_LEEWAY */
	gint64    claim_retry_us; /* monotonic: once given up on, not claimed from before this */
	gboolean  query_paused;   /* a query about one of its users was put off */
	gint64    alive_us;       /* monotonic: when its pauses were last cut short, or 0 */
} MatrixServerState;

/* All we know about one user's devices. */
typedef struct
{
	MatrixServerState  *server;     /* theirs (owned by the machine) */
	gchar              *user_id;
	GHashTable         *devices;    /* device_id -> MatrixDevice* */
	MatrixUserIdentity *identity;   /* nullable */
	gboolean            tracked;
	gboolean            outdated;
	guint               serial;     /* bumped on every "changed" notice */
	guint               query_failures; /* queries in a row their server did not answer */
	guint               query_leeway;   /* failures still to be let pass, see MATRIX_E2EE_LEEWAY */
	gboolean            query_passed;   /* the last was: a message asks again at once */
	gint64              query_retry_us; /* monotonic: not asked again before this */
	gboolean            listed;     /* their server ever answered a query (persisted) */
	guint               querying;   /* queries about them on their way */
	guint64             listed_seq; /* MatrixCryptoMachine.query_seq of the last one answered */
	gint64              unlisted_us; /* monotonic: last asked about because of a device not listed */
} MatrixUserDevices;

G_GNUC_INTERNAL MatrixDevice *
matrix_device_new_internal(
	const gchar *user_id,
	const gchar *device_id
);

G_GNUC_INTERNAL void
matrix_device_set_trust_internal(
	MatrixDevice *self,
	gboolean      cross_signing_trusted,
	gboolean      signed_by_owner
);

G_GNUC_INTERNAL void
matrix_device_set_local_trust_internal(
	MatrixDevice           *self,
	MatrixDeviceLocalTrust  trust
);

G_GNUC_INTERNAL MatrixUserIdentity *
matrix_user_identity_new_internal(
	const gchar *user_id
);

G_GNUC_INTERNAL void
matrix_user_identity_set_verified_internal(
	MatrixUserIdentity *self,
	gboolean            verified
);

/* ── Olm and Megolm session records ──────────────────────────────────── */

typedef struct
{
	MatrixOlmSession *session;
	gchar            *session_id;
	gchar            *sender_key;     /* their Curve25519 key */
	gint64            created_ms;
	gint64            last_used_ms;
	gboolean          provisional;    /* from a sender key no known device has: memory only */
} MatrixOlmEntry;

typedef enum
{
	MATRIX_KEY_SOURCE_DIRECT,      /* m.room_key over Olm from the creator */
	MATRIX_KEY_SOURCE_FORWARDED,   /* m.forwarded_room_key */
	MATRIX_KEY_SOURCE_BACKUP,      /* restored from server-side backup */
	MATRIX_KEY_SOURCE_OWN          /* we created it (outbound) */
} MatrixKeySource;

typedef struct
{
	MatrixMegolmInboundSession *session;
	gchar                      *room_id;
	gchar                      *session_id;
	gchar                      *sender_key;      /* creator's Curve25519 */
	gchar                      *sender_ed25519;  /* claimed by the creator */
	gchar                     **forwarding_chain;
	MatrixKeySource             source;
	gboolean                    trusted;         /* direct from creator */
	gboolean                    backed_up;
} MatrixInboundEntry;

typedef struct
{
	MatrixMegolmSession *session;
	gchar               *room_id;
	gchar               *session_id;
	gint64               created_ms;
	guint32              message_count;
	gint64               rotation_ms;
	guint32              rotation_msgs;
	GHashTable          *shared;     /* "user|device" -> curve25519 at share time */
	GHashTable          *addressed;  /* the same, for a share nobody confirmed: may hold the key or not */
	GHashTable          *withheld;   /* "user|device" -> withheld code sent */
	gboolean             invalidated;
	gboolean             dedicated;  /* one in-room verification message: never stored or saved */
} MatrixOutboundEntry;

/* An undecryptable event to try again when its key arrives. */
typedef struct
{
	gchar    *session_id;
	GWeakRef  event;
	GList     link;         /* in MatrixCryptoMachine.utd_order */
} MatrixUtdEntry;

/* An outgoing m.room_key_request we are waiting on. */
typedef struct
{
	gchar *request_id;
	gchar *room_id;
	gchar *session_id;
	gchar *sender_key;
	gint64 sent_ms;
} MatrixKeyRequest;

/* ── The machine ─────────────────────────────────────────────────────── */

struct _MatrixCryptoMachine
{
	GObject               parent_instance;

	MatrixClient         *client;        /* weak: the client owns us */
	MatrixHttp           *http;          /* strong: outlives a detached client */
	MatrixCryptoProvider *provider;
	MatrixCryptoPolicy   *policy;
	gchar                *user_id;
	gchar                *device_id;
	GCancellable         *cancellable;
	gboolean              ready;
	gulong                sync_handlers[4];
	MatrixSyncProvider   *sync_connected;   /* the provider the handlers are on */
	gulong                provider_changed_id;
	guint                 pending_ops;   /* in-flight requests (tests wait on 0) */

	/* Account. */
	GBytes               *pickle_key;    /* wipe-on-free */
	MatrixOlmAccount     *account;
	gchar                *ed25519;
	gchar                *curve25519;
	gboolean              device_keys_uploaded;
	gboolean              uploading_keys;
	gboolean              otk_upload_needed;
	gint64                server_otk_count;   /* -1: not reported by the server yet */
	gboolean              otk_probe;          /* the running upload only asks for the count */
	gboolean              fallback_needed;

	/* Devices. */
	GHashTable           *users;         /* user_id -> MatrixUserDevices* */
	GHashTable           *servers;       /* name -> MatrixServerState* */
	gboolean              querying;
	GPtrArray            *query_waiters; /* GTask* waiting for up-to-date lists */
	GQueue                pending_to_device; /* JsonObject*, waiting on a query (matrix-crypto-olm.c) */
	guint64               query_seq;     /* the last /keys/query sent */
	guint64               held_seq;      /* the last MATRIX_E2EE_KIND_HELD record */

	/* Writes that have to be on disk together (matrix-crypto-machine.c). */
	GPtrArray            *batch;         /* SavedRecord* written in the open batch, or NULL */
	GPtrArray            *unsaved;       /* SavedRecord* of a batch that failed, to be written again */

	/* Olm. */
	GHashTable           *olm;           /* sender curve25519 -> GPtrArray<MatrixOlmEntry*> */
	GHashTable           *unwedged;      /* sender curve25519 -> gint64* last attempt */
	GQueue                olm_provisional; /* sender curve25519 (owned), oldest first: sessions no known device has */
	GHashTable           *claiming;      /* "user|device" -> GPtrArray<GTask*> waiting on that claim */

	/* Megolm. */
	GHashTable           *inbound;       /* "session_id|room_id" -> MatrixInboundEntry* */
	GHashTable           *outbound;      /* room_id -> MatrixOutboundEntry* */
	GHashTable           *replay;        /* bounded cache: "session_id|index" -> "event_id|ts", "" known absent */
	GQueue                replay_order;  /* its keys, oldest first (eviction) */
	GHashTable           *replay_max;    /* session_id -> GUINT_TO_POINTER(largest recorded index + 1) */
	GHashTable           *replay_lookups;/* key -> GPtrArray of GWeakRef: events waiting for a store read */
	guint                 replay_waiting;/* events in replay_lookups */
	GHashTable           *utd;           /* session_id -> GPtrArray<MatrixUtdEntry*>, owned by utd_order */
	GQueue                utd_order;     /* MatrixUtdEntry*, oldest first (eviction) */
	GHashTable           *withheld_in;   /* "session_id|room_id" -> MatrixWithheldNotice* */
	GQueue                withheld_order;/* its keys, oldest first (eviction) */
	GHashTable           *room_jobs;     /* room_id -> GQueue<GTask*> of encrypt jobs */
	GHashTable           *members_loaded;/* room_id -> GHashTable of user ids from /members */
	GHashTable           *key_requests;  /* request_id -> MatrixKeyRequest* */
	GHashTable           *requested;     /* "session_id|room_id" -> request_id */

	/* Cross-signing private keys (32-byte seeds, wipe-on-free). */
	GBytes               *master_seed;
	GBytes               *self_signing_seed;
	GBytes               *user_signing_seed;
	gboolean              own_device_repaired; /* repair_own_device tried this run */
	gint64                own_sign_retry_us;   /* when a failed own signature is due again, or 0 */

	/* Secret storage (the default key, once created or unlocked). */
	GBytes               *ssss_key;      /* wipe-on-free */
	gchar                *ssss_key_id;

	/* Secret sharing. */
	GHashTable           *secret_requests; /* request_id -> secret name */

	/* Key backup. */
	MatrixKeyBackupState  backup_state;
	gchar                *backup_version;
	gchar                *backup_public_key;
	GBytes               *backup_key;    /* 32-byte decryption key or NULL */
	GBytes               *pending_backup_key; /* received before the backup was checked; wipe-on-free */
	gboolean              backup_uploading;
	guint                 backup_timer;
	gint64                backup_retry_us; /* monotonic: when a failed automatic upload goes again; 0 = none did */
	guint                 backup_retry_s;  /* the last wait */
	gboolean              backup_recheck;  /* the version went under an upload: ask for the current one */
	guint                 restore_max_sessions; /* tests: overrides MATRIX_BACKUP_RESTORE_MAX_SESSIONS when non-zero */
	GHashTable           *backup_lookups; /* "session_id|room_id" -> MatrixBackupLookup (not NONE) */
	guint                 backup_lookups_in_flight;

	/* Verification. */
	GHashTable           *verifications; /* flow id -> MatrixVerificationRequest* (open or just ended) */
	GHashTable           *verifications_ended; /* flow id -> gint64* ms it ended: refused if seen again */
	gboolean              verification_allow_plaintext; /* :verification-allow-plaintext */
	gboolean              verification_send_plaintext;  /* tests: send to-device steps in the clear, as Element does */

	/* Dehydrated device (MSC3814). */
	GBytes               *dehydration_key;     /* 32 bytes, wipe-on-free, or NULL */
	gint                  dehydrated_state;    /* MatrixDehydratedDeviceState */
	gchar                *dehydrated_device_id;
	gboolean              dehydrating;         /* a create is in flight */
	guint                 dehydration_timer;   /* rotation source, or 0 */
	guint                 dehydration_rotation_s;
	guint                 dehydration_rotation_ms; /* tests: overrides _s when non-zero */
};

/* ── Machine core (matrix-crypto-machine.c) ──────────────────────────── */

G_GNUC_INTERNAL void
matrix_crypto_machine_request_internal(
	MatrixCryptoMachine *self,
	const gchar         *method,
	const gchar         *path,
	GHashTable          *query,
	JsonNode            *body,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL JsonNode *
matrix_crypto_machine_request_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL JsonNode *
matrix_crypto_machine_request_finish_passing_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_op_begin_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_op_end_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL MatrixStore *
matrix_crypto_machine_get_store_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_begin_batch_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_commit_batch_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_save_unsaved_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_save_internal(
	MatrixCryptoMachine *self,
	const gchar         *kind,
	const gchar         *id,
	JsonObject          *record
);

/* ── Restoring at start (matrix-crypto-restore.c) ────────────────────── */

/*
 * MatrixCryptoLoaded:
 * One persisted record, read and parsed on the store's thread, with the
 * session it carries already unpickled (Olm and Megolm kinds).
 */
typedef struct
{
	gchar      *id;
	JsonObject *record;
	GObject    *session;    /* MatrixOlmSession, MatrixMegolm(Inbound)Session or NULL */
} MatrixCryptoLoaded;

/*
 * MatrixCryptoStored:
 * Everything the machine restores at start, read off the main loop.
 * Without a pickle key only @account is read (@full FALSE).
 */
typedef struct
{
	JsonObject       *account;        /* the stored account record, any device, or NULL */
	MatrixOlmAccount *olm_account;    /* unpickled: the record is this device's and the key known */
	GError           *account_error;  /* the record is ours but did not unpickle */
	gboolean          full;
	GPtrArray        *users;          /* MatrixCryptoLoaded*, no session */
	GPtrArray        *olm;            /* MatrixCryptoLoaded*, id "sender_key|session_id" */
	GPtrArray        *inbound;        /* MatrixCryptoLoaded*, id "session_id|room_id" */
	GPtrArray        *outbound;       /* MatrixCryptoLoaded*, id room_id */
	GPtrArray        *held;           /* MatrixCryptoLoaded*, payloads not acted on yet, oldest first;
	                                   * session: the provisional one it came over, or NULL */
	JsonObject       *backup;         /* the key backup state, or NULL */
	GHashTable       *replay_max;     /* session_id -> GUINT_TO_POINTER(largest recorded index + 1) */
} MatrixCryptoStored;

G_GNUC_INTERNAL void
matrix_crypto_loaded_free_internal(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_crypto_stored_free_internal(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_crypto_machine_read_stored_async_internal(
	MatrixCryptoMachine *self,
	GBytes              *pickle_key,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL MatrixCryptoStored *
matrix_crypto_machine_read_stored_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_save_account_internal(
	MatrixCryptoMachine *self,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_send_to_device_internal(
	MatrixCryptoMachine *self,
	const gchar         *event_type,
	JsonObject          *messages,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_send_to_device_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_handle_sync_internal(
	MatrixCryptoMachine *self,
	JsonObject          *response
);

G_GNUC_INTERNAL void
matrix_crypto_machine_handle_to_device_internal(
	MatrixCryptoMachine *self,
	JsonObject          *event
);

G_GNUC_INTERNAL void
matrix_crypto_machine_after_sync_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_upload_keys_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_sign_json_internal(
	MatrixCryptoMachine *self,
	JsonObject          *object,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_security_warning_internal(
	MatrixCryptoMachine *self,
	gint                 code,
	const gchar         *message
);

G_GNUC_INTERNAL guint
matrix_crypto_machine_get_pending_ops_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_emit_devices_changed_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
);

G_GNUC_INTERNAL void
matrix_crypto_machine_emit_identity_changed_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	gboolean             was_verified
);

G_GNUC_INTERNAL void
matrix_crypto_machine_emit_room_key_internal(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
);

G_GNUC_INTERNAL void
matrix_crypto_machine_emit_to_device_decrypted_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	MatrixDevice        *device,
	const gchar         *event_type,
	JsonObject          *content
);

G_GNUC_INTERNAL void
matrix_crypto_machine_emit_verification_request_internal(
	MatrixCryptoMachine       *self,
	MatrixVerificationRequest *request
);

G_GNUC_INTERNAL void
matrix_crypto_machine_set_backup_state_internal(
	MatrixCryptoMachine  *self,
	MatrixKeyBackupState  state
);

/* ── JSON signing (matrix-crypto-devices.c) ──────────────────────────── */

G_GNUC_INTERNAL gboolean
matrix_e2ee_verify_json_signature(
	MatrixCryptoProvider *provider,
	JsonObject           *object,
	const gchar          *signer_user_id,
	const gchar          *key_id,
	const gchar          *public_key,
	GError              **error
);

G_GNUC_INTERNAL void
matrix_e2ee_add_signature(
	JsonObject  *object,
	const gchar *user_id,
	const gchar *key_id,
	const gchar *signature
);

G_GNUC_INTERNAL gchar *
matrix_e2ee_sign_with_seed(
	MatrixCryptoProvider *provider,
	GBytes               *seed,
	JsonObject           *object,
	GError              **error
);

G_GNUC_INTERNAL JsonObject *
matrix_e2ee_json_deep_copy(
	JsonObject *object
);

G_GNUC_INTERNAL void
matrix_e2ee_json_wipe_object(
	JsonObject *object
);

G_GNUC_INTERNAL void
matrix_e2ee_weak_ref_free(
	gpointer data
);

G_GNUC_INTERNAL gchar *
matrix_e2ee_pair_key(
	const gchar *a,
	const gchar *b
);

G_GNUC_INTERNAL gchar *
matrix_e2ee_cross_signing_key(
	JsonObject  *key,
	const gchar *user_id,
	const gchar *usage,
	GError     **error
);

/* ── Devices (matrix-crypto-devices.c) ───────────────────────────────── */

G_GNUC_INTERNAL void
matrix_user_devices_free(
	gpointer data
);

G_GNUC_INTERNAL MatrixUserDevices *
matrix_crypto_machine_lookup_user_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
);

G_GNUC_INTERNAL MatrixUserDevices *
matrix_crypto_machine_ensure_user_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
);

G_GNUC_INTERNAL void
matrix_crypto_machine_reverify_events_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
);

G_GNUC_INTERNAL MatrixDevice *
matrix_crypto_machine_device_by_curve_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *curve25519
);

G_GNUC_INTERNAL void
matrix_crypto_machine_track_users_internal(
	MatrixCryptoMachine *self,
	const gchar * const *user_ids
);

G_GNUC_INTERNAL void
matrix_crypto_machine_mark_outdated_internal(
	MatrixCryptoMachine *self,
	const gchar * const *changed,
	const gchar * const *left
);

G_GNUC_INTERNAL gboolean
matrix_e2ee_server_failed(
	JsonObject  *response,
	const gchar *user_id
);

/* The clocks of the waits above; tests move them on. */
extern G_GNUC_INTERNAL gint64 matrix_e2ee_clock_skew_us;

G_GNUC_INTERNAL gint64
matrix_e2ee_monotonic_us(void);

G_GNUC_INTERNAL gint64
matrix_e2ee_real_ms(void);

G_GNUC_INTERNAL void
matrix_server_state_free_internal(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_server_state_claimed_internal(
	MatrixServerState *server,
	gboolean           answered
);

G_GNUC_INTERNAL gboolean
matrix_server_state_awaited_internal(
	MatrixServerState *server
);

G_GNUC_INTERNAL void
matrix_crypto_machine_server_alive_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
);

G_GNUC_INTERNAL gboolean
matrix_server_state_claim_due_internal(
	MatrixServerState *server
);

G_GNUC_INTERNAL void
matrix_crypto_machine_ensure_devices_async_internal(
	MatrixCryptoMachine *self,
	const gchar * const *user_ids,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_ensure_devices_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_query_outdated_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_process_keys_query_internal(
	MatrixCryptoMachine *self,
	JsonObject          *response,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_recompute_trust_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_save_user_internal(
	MatrixCryptoMachine *self,
	MatrixUserDevices   *user
);

G_GNUC_INTERNAL void
matrix_crypto_machine_restore_users_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *users
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_device_is_verified_internal(
	MatrixCryptoMachine *self,
	MatrixDevice        *device
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_own_identity_trusted_internal(
	MatrixCryptoMachine *self
);

/* ── Olm (matrix-crypto-olm.c) ───────────────────────────────────────── */

G_GNUC_INTERNAL void
matrix_olm_entry_free(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_crypto_machine_restore_olm_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *olm
);

G_GNUC_INTERNAL void
matrix_crypto_machine_restore_held_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *held
);

G_GNUC_INTERNAL void
matrix_crypto_machine_hold_payload_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_key,
	JsonObject          *payload
);

G_GNUC_INTERNAL JsonObject *
matrix_crypto_held_open_internal(
	GBytes      *pickle_key,
	const gchar *id,
	JsonObject  *record,
	GError     **error
);

/* Not hidden: the separate MatrixRTC library uses it. */
gboolean
matrix_crypto_machine_has_olm_session_internal(
	MatrixCryptoMachine *self,
	const gchar         *curve25519
);

G_GNUC_INTERNAL void
matrix_crypto_machine_ensure_olm_async_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *devices,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_ensure_olm_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL JsonObject *
matrix_crypto_machine_olm_encrypt_internal(
	MatrixCryptoMachine *self,
	MatrixDevice        *device,
	const gchar         *event_type,
	JsonObject          *content,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_send_olm_async_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *devices,
	const gchar         *event_type,
	JsonObject          *content,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL GPtrArray *
matrix_crypto_machine_send_olm_unreached_internal(
	GAsyncResult *result
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_send_olm_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_handle_olm_event_internal(
	MatrixCryptoMachine *self,
	JsonObject          *event
);

G_GNUC_INTERNAL void
matrix_crypto_machine_expire_held_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_process_pending_to_device_internal(
	MatrixCryptoMachine *self
);

/* ── Megolm (matrix-crypto-megolm.c) ─────────────────────────────────── */

G_GNUC_INTERNAL void
matrix_inbound_entry_free(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_outbound_entry_free(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_key_request_free(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_withheld_notice_free(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_crypto_machine_restore_megolm_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *inbound,
	GPtrArray           *outbound,
	GHashTable          *replay_max
);

G_GNUC_INTERNAL MatrixInboundEntry *
matrix_crypto_machine_lookup_inbound_internal(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
);

G_GNUC_INTERNAL gboolean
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
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_save_inbound_internal(
	MatrixCryptoMachine *self,
	MatrixInboundEntry  *entry
);

G_GNUC_INTERNAL void
matrix_crypto_machine_handle_room_key_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	MatrixDevice        *device,
	const gchar         *sender_key,
	const gchar         *event_type,
	JsonObject          *content
);

G_GNUC_INTERNAL void
matrix_crypto_machine_handle_withheld_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	JsonObject          *content
);

G_GNUC_INTERNAL void
matrix_crypto_machine_handle_key_request_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	JsonObject          *content
);

G_GNUC_INTERNAL void
matrix_crypto_machine_invalidate_outbound_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
);

G_GNUC_INTERNAL void
matrix_utd_entry_free(
	gpointer data
);

G_GNUC_INTERNAL void
matrix_crypto_machine_retry_utd_internal(
	MatrixCryptoMachine *self,
	const gchar         *session_id
);

G_GNUC_INTERNAL void
matrix_crypto_machine_encrypt_async_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	const gchar         *event_type,
	JsonObject          *content,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

/* one in-room verification message for @peer_user_id, in a session of its own */
G_GNUC_INTERNAL void
matrix_crypto_machine_encrypt_verification_async_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	const gchar         *event_type,
	JsonObject          *content,
	const gchar         *peer_user_id,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL JsonObject *
matrix_crypto_machine_encrypt_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_track_room_members_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room
);

G_GNUC_INTERNAL void
matrix_crypto_machine_room_gap_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room
);

G_GNUC_INTERNAL void
matrix_crypto_machine_process_room_event_internal(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	MatrixEvent         *event,
	gboolean             live
);

/* ── Cross-signing (matrix-crypto-cross-signing.c) ───────────────────── */

G_GNUC_INTERNAL void
matrix_crypto_machine_load_cross_signing_async_internal(
	MatrixCryptoMachine *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_load_cross_signing_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_import_cross_signing_seed_internal(
	MatrixCryptoMachine *self,
	const gchar         *secret_name,
	GBytes              *seed,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_sign_own_device_internal(
	MatrixCryptoMachine *self,
	const gchar         *device_id
);

G_GNUC_INTERNAL void
matrix_crypto_machine_vouch_for_session_internal(
	MatrixCryptoMachine *self,
	const gchar         *device_id
);

void
matrix_crypto_machine_repair_own_device_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_store_secret_internal(
	MatrixCryptoMachine *self,
	const gchar         *name,
	GBytes              *value
);

/* ── Secret storage (matrix-crypto-ssss.c) ───────────────────────────── */

G_GNUC_INTERNAL void
matrix_crypto_machine_handle_secret_request_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	JsonObject          *content
);

G_GNUC_INTERNAL void
matrix_crypto_machine_handle_secret_send_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	MatrixDevice        *device,
	JsonObject          *content
);

G_GNUC_INTERNAL void
matrix_crypto_machine_store_secret_async_internal(
	MatrixCryptoMachine *self,
	const gchar         *name,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_store_secret_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
);

/* /_matrix/client/v3/user/{our id}/account_data/{type}, escaped. */
G_GNUC_INTERNAL gchar *
matrix_crypto_machine_account_data_path_internal(
	MatrixCryptoMachine *self,
	const gchar         *type
);

G_GNUC_INTERNAL GBytes *
matrix_crypto_machine_get_local_secret_internal(
	MatrixCryptoMachine *self,
	const gchar         *spec_name
);

/* ── Dehydrated device (matrix-crypto-dehydrated.c) ──────────────────── */

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_import_dehydration_key_internal(
	MatrixCryptoMachine *self,
	GBytes              *key,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_stop_dehydration_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_set_dehydration_rotation_ms_for_testing(
	MatrixCryptoMachine *self,
	guint                ms
);

/* ── Sign in with QR (matrix-qr-login.c) ─────────────────────────────── */

G_GNUC_INTERNAL void
matrix_qr_login_set_poll_interval_for_testing(
	MatrixQrLogin *self,
	guint          ms
);

/* ── Key backup (matrix-crypto-backup.c) ─────────────────────────────── */

G_GNUC_INTERNAL void
matrix_crypto_machine_restore_backup_internal(
	MatrixCryptoMachine *self,
	JsonObject          *record
);

G_GNUC_INTERNAL void
matrix_crypto_machine_schedule_backup_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_recheck_backup_internal(
	MatrixCryptoMachine *self
);

G_GNUC_INTERNAL gboolean
matrix_crypto_machine_import_backup_key_internal(
	MatrixCryptoMachine *self,
	GBytes              *key,
	GError             **error
);

G_GNUC_INTERNAL void
matrix_crypto_machine_lookup_backup_session_internal(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
);

G_GNUC_INTERNAL void
matrix_crypto_machine_backup_lookup_changed_internal(
	MatrixCryptoMachine *self,
	const gchar         *room_id,
	const gchar         *session_id
);

G_GNUC_INTERNAL void
matrix_crypto_machine_backup_key_received_internal(
	MatrixCryptoMachine *self
);

/* ── Verification (matrix-verification-request.c) ────────────────────── */

G_GNUC_INTERNAL MatrixVerificationRequest *
matrix_verification_request_new_internal(
	MatrixCryptoMachine *machine,
	const gchar         *flow_id,
	const gchar         *room_id,
	const gchar         *other_user_id,
	const gchar         *other_device_id,
	gboolean             we_started,
	gint64               started_ms
);

G_GNUC_INTERNAL void
matrix_verification_set_timeout_for_testing(
	guint ms
);

G_GNUC_INTERNAL void
matrix_crypto_machine_set_verification_send_plaintext_for_testing(
	MatrixCryptoMachine *self,
	gboolean             plaintext
);

G_GNUC_INTERNAL void
matrix_verification_request_detach_internal(
	MatrixVerificationRequest *self
);

G_GNUC_INTERNAL void
matrix_crypto_machine_prune_verifications_internal(
	MatrixCryptoMachine *self
);

/*
 * @sender_device: the device the message is cryptographically bound to
 * (the Olm sender of a to-device message, the Megolm session's device of
 * an in-room one), or %NULL for a plaintext message.
 */
G_GNUC_INTERNAL void
matrix_crypto_machine_handle_verification_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_device,
	const gchar         *event_type,
	JsonObject          *content,
	const gchar         *room_id,
	const gchar         *event_id,
	gint64               origin_server_ts
);

G_GNUC_INTERNAL gboolean
matrix_verification_device_id_is_valid(
	const gchar *device_id
);

G_END_DECLS

#endif /* MATRIX_CRYPTO_MACHINE_PRIVATE_H */
