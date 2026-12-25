/* matrix-rtc-keyring.c - per-participant media keys for LiveKit frame encryption
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * One ring of MATRIX_RTC_KEYRING_SIZE slots per LiveKit participant
 * identity.  A media key (16 or 32 random bytes, as exchanged over Olm) is
 * never stored: it is run through LiveKit's derivation at once and only
 * the derived AES-128-GCM key is kept:
 *
 *   frame_key = HKDF-SHA-256(ikm = media key, salt = "LKFrameEncryptionKey",
 *                            info = 128 zero bytes, L = 16)
 *
 * (livekit-client's createKeyMaterialFromBuffer + deriveKeys with the
 * default ratchet salt; see docs/rtc/index.org for what was and was not
 * verified against it.)  The ring is read from GStreamer streaming
 * threads, so every access holds the mutex; derived keys are wiped when
 * replaced or dropped.
 */

#include "rtc/matrix-rtc-keyring.h"
#include "rtc/matrix-rtc-keyring-private.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

#define FRAME_SALT "LKFrameEncryptionKey"

typedef struct
{
	guint8   keys[MATRIX_RTC_KEYRING_SIZE][MATRIX_RTC_FRAME_KEY_LEN];
	gboolean present[MATRIX_RTC_KEYRING_SIZE];
	gint     latest;
	gint     send_index;
	guint32  counter;
} Ring;

struct _MatrixRtcKeyring
{
	GObject     parent_instance;

	GMutex      lock;
	GHashTable *rings;   /* identity -> Ring* */
};

enum
{
	SIGNAL_KEY_SET,
	N_SIGNALS
};

static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixRtcKeyring, matrix_rtc_keyring, G_TYPE_OBJECT)

static void
ring_free(
	gpointer data
){
	matrix_secure_wipe(data, sizeof(Ring));
	g_free(data);
}

static void
matrix_rtc_keyring_finalize(
	GObject *object
){
	MatrixRtcKeyring *self;

	self = MATRIX_RTC_KEYRING(object);
	g_hash_table_unref(self->rings);
	g_mutex_clear(&self->lock);
	G_OBJECT_CLASS(matrix_rtc_keyring_parent_class)->finalize(object);
}

static void
matrix_rtc_keyring_class_init(
	MatrixRtcKeyringClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_rtc_keyring_finalize;

	/**
	 * MatrixRtcKeyring::key-set:
	 * @self: the keyring
	 * @identity: the participant identity
	 * @index: the key index
	 *
	 * Emitted (in the thread that set it) after a key was installed.
	 */
	signals[SIGNAL_KEY_SET] = g_signal_new("key-set", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		NULL, NULL, NULL, G_TYPE_NONE, 2, G_TYPE_STRING, G_TYPE_UINT);
}

static void
matrix_rtc_keyring_init(
	MatrixRtcKeyring *self
){
	g_mutex_init(&self->lock);
	self->rings = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, ring_free);
}

/**
 * matrix_rtc_keyring_new:
 *
 * Returns: (transfer full): an empty keyring
 */
MatrixRtcKeyring *
matrix_rtc_keyring_new(void)
{
	return g_object_new(MATRIX_RTC_TYPE_KEYRING, NULL);
}

/* The ring of @identity, created on demand (lock held). */
static Ring *
ring_for(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	gboolean          create
){
	Ring *ring;

	ring = g_hash_table_lookup(self->rings, identity);
	if (ring == NULL && create)
	{
		ring = g_new0(Ring, 1);
		ring->latest = -1;
		ring->send_index = -1;
		/* A random start for the IV counter, as LiveKit does. */
		if (!matrix_secure_random((guint8 *)&ring->counter, sizeof ring->counter, NULL))
			g_error("MatrixRTC: the system CSPRNG failed");
		g_hash_table_insert(self->rings, g_strdup(identity), ring);
	}
	return ring;
}

/**
 * matrix_rtc_keyring_set_key:
 * @self: a #MatrixRtcKeyring
 * @identity: the LiveKit participant identity the key belongs to
 * @index: the key index, below %MATRIX_RTC_KEYRING_SIZE
 * @key: the media key (16 or 32 bytes)
 * @error: return location for a #GError
 *
 * Derives the frame key from @key and installs it at @index, replacing
 * (and wiping) whatever was there.  The media key itself is not kept.
 *
 * Returns: %TRUE on success; %MATRIX_ERROR_KEY for a key of another length
 *   or an index out of range
 */
gboolean
matrix_rtc_keyring_set_key(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint             index,
	GBytes           *key,
	GError          **error
){
	static const guint8 info[128] = { 0 };
	guint8 derived[MATRIX_RTC_FRAME_KEY_LEN];
	const guint8 *raw;
	gsize len;
	Ring *ring;

	g_return_val_if_fail(MATRIX_RTC_IS_KEYRING(self), FALSE);
	g_return_val_if_fail(identity != NULL, FALSE);
	g_return_val_if_fail(key != NULL, FALSE);
	raw = g_bytes_get_data(key, &len);
	if ((len != 16 && len != 32) || index >= MATRIX_RTC_KEYRING_SIZE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "A media key must be 16 or 32 bytes at index 0-255");
		return FALSE;
	}
	if (!matrix_rtc_hkdf_sha256(raw, len, (const guint8 *)FRAME_SALT, strlen(FRAME_SALT), info, sizeof info,
	                            derived, sizeof derived))
	{
		matrix_secure_wipe(derived, sizeof derived);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Frame key derivation failed");
		return FALSE;
	}
	g_mutex_lock(&self->lock);
	ring = ring_for(self, identity, TRUE);
	memcpy(ring->keys[index], derived, sizeof derived);
	ring->present[index] = TRUE;
	ring->latest = (gint)index;
	g_mutex_unlock(&self->lock);
	matrix_secure_wipe(derived, sizeof derived);
	g_signal_emit(self, signals[SIGNAL_KEY_SET], 0, identity, index);
	return TRUE;
}

/**
 * matrix_rtc_keyring_has_key:
 * @self: a #MatrixRtcKeyring
 * @identity: a participant identity
 * @index: a key index
 *
 * Returns: %TRUE if a key is installed there
 */
gboolean
matrix_rtc_keyring_has_key(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint             index
){
	Ring *ring;
	gboolean present;

	g_return_val_if_fail(MATRIX_RTC_IS_KEYRING(self), FALSE);
	g_return_val_if_fail(identity != NULL, FALSE);
	if (index >= MATRIX_RTC_KEYRING_SIZE)
		return FALSE;
	g_mutex_lock(&self->lock);
	ring = ring_for(self, identity, FALSE);
	present = ring != NULL && ring->present[index];
	g_mutex_unlock(&self->lock);
	return present;
}

/**
 * matrix_rtc_keyring_get_latest_index:
 * @self: a #MatrixRtcKeyring
 * @identity: a participant identity
 *
 * Returns: the index most recently installed for @identity, or -1
 */
gint
matrix_rtc_keyring_get_latest_index(
	MatrixRtcKeyring *self,
	const gchar      *identity
){
	Ring *ring;
	gint latest;

	g_return_val_if_fail(MATRIX_RTC_IS_KEYRING(self), -1);
	g_return_val_if_fail(identity != NULL, -1);
	g_mutex_lock(&self->lock);
	ring = ring_for(self, identity, FALSE);
	latest = ring != NULL ? ring->latest : -1;
	g_mutex_unlock(&self->lock);
	return latest;
}

/**
 * matrix_rtc_keyring_set_send_index:
 * @self: a #MatrixRtcKeyring
 * @identity: our own participant identity
 * @index: the key index to encrypt outgoing frames with
 *
 * Selects the key our frames are encrypted with (after the key was given
 * time to reach the other members).
 */
void
matrix_rtc_keyring_set_send_index(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint             index
){
	Ring *ring;

	g_return_if_fail(MATRIX_RTC_IS_KEYRING(self));
	g_return_if_fail(identity != NULL);
	g_return_if_fail(index < MATRIX_RTC_KEYRING_SIZE);
	g_mutex_lock(&self->lock);
	ring = ring_for(self, identity, TRUE);
	ring->send_index = (gint)index;
	g_mutex_unlock(&self->lock);
}

/**
 * matrix_rtc_keyring_get_send_index:
 * @self: a #MatrixRtcKeyring
 * @identity: our own participant identity
 *
 * Returns: the index outgoing frames are encrypted with, or -1
 */
gint
matrix_rtc_keyring_get_send_index(
	MatrixRtcKeyring *self,
	const gchar      *identity
){
	Ring *ring;
	gint index;

	g_return_val_if_fail(MATRIX_RTC_IS_KEYRING(self), -1);
	g_return_val_if_fail(identity != NULL, -1);
	g_mutex_lock(&self->lock);
	ring = ring_for(self, identity, FALSE);
	index = ring != NULL ? ring->send_index : -1;
	g_mutex_unlock(&self->lock);
	return index;
}

/**
 * matrix_rtc_keyring_remove_participant:
 * @self: a #MatrixRtcKeyring
 * @identity: a participant identity
 *
 * Wipes and drops every key of @identity.
 */
void
matrix_rtc_keyring_remove_participant(
	MatrixRtcKeyring *self,
	const gchar      *identity
){
	g_return_if_fail(MATRIX_RTC_IS_KEYRING(self));
	g_return_if_fail(identity != NULL);
	g_mutex_lock(&self->lock);
	g_hash_table_remove(self->rings, identity);
	g_mutex_unlock(&self->lock);
}

/**
 * matrix_rtc_keyring_clear:
 * @self: a #MatrixRtcKeyring
 *
 * Wipes and drops every key.
 */
void
matrix_rtc_keyring_clear(
	MatrixRtcKeyring *self
){
	g_return_if_fail(MATRIX_RTC_IS_KEYRING(self));
	g_mutex_lock(&self->lock);
	g_hash_table_remove_all(self->rings);
	g_mutex_unlock(&self->lock);
}

/*
 * matrix_rtc_keyring_copy_participant_internal:
 *
 * Installs every key of @from under @to as well: a call member whose
 * second name became known after its keys arrived.  @to's own keys are
 * replaced where @from has one.  Emits #MatrixRtcKeyring::key-set once,
 * for the latest index.
 */
void
matrix_rtc_keyring_copy_participant_internal(
	MatrixRtcKeyring *self,
	const gchar      *from,
	const gchar      *to
){
	Ring *source;
	Ring *target;
	gint latest;
	guint i;

	latest = -1;
	g_mutex_lock(&self->lock);
	source = ring_for(self, from, FALSE);
	if (source != NULL && source->latest >= 0)
	{
		target = ring_for(self, to, TRUE);
		for (i = 0; i < MATRIX_RTC_KEYRING_SIZE; i++)
			if (source->present[i])
			{
				memcpy(target->keys[i], source->keys[i], sizeof target->keys[i]);
				target->present[i] = TRUE;
			}
		latest = target->latest = source->latest;
	}
	g_mutex_unlock(&self->lock);
	if (latest >= 0)
		g_signal_emit(self, signals[SIGNAL_KEY_SET], 0, to, (guint)latest);
}

/* Copies the frame key at (@identity, @index); the caller wipes it. */
gboolean
matrix_rtc_keyring_copy_frame_key_internal(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint             index,
	guint8            out[MATRIX_RTC_FRAME_KEY_LEN]
){
	Ring *ring;
	gboolean ok;

	if (index >= MATRIX_RTC_KEYRING_SIZE)
		return FALSE;
	g_mutex_lock(&self->lock);
	ring = ring_for(self, identity, FALSE);
	ok = ring != NULL && ring->present[index];
	if (ok)
		memcpy(out, ring->keys[index], MATRIX_RTC_FRAME_KEY_LEN);
	g_mutex_unlock(&self->lock);
	return ok;
}

/* The key and a fresh IV counter value to encrypt one frame with. */
gboolean
matrix_rtc_keyring_next_send_internal(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint            *index,
	guint32          *counter,
	guint8            out[MATRIX_RTC_FRAME_KEY_LEN]
){
	Ring *ring;
	gboolean ok;

	g_mutex_lock(&self->lock);
	ring = ring_for(self, identity, FALSE);
	ok = ring != NULL && ring->send_index >= 0 && ring->present[ring->send_index];
	if (ok)
	{
		*index = (guint)ring->send_index;
		*counter = ring->counter++;
		memcpy(out, ring->keys[ring->send_index], MATRIX_RTC_FRAME_KEY_LEN);
	}
	g_mutex_unlock(&self->lock);
	return ok;
}
