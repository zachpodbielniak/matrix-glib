/* matrix-rtc-data.c - game data over LiveKit's data channels
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * One packet, from the inside out:
 *
 *   UserPacket              the message, its topic, who it is for, and in
 *                           @nonce our own ten bytes: a version, a stream
 *                           and a 64-bit sequence number
 *   EncryptedPacketPayload  AES-128-GCM with the sender's media key, a
 *   EncryptedPacket         random IV and the key's index beside it
 *   DataPacket              what the SFU reads: reliable or lossy, for whom
 *
 * This is LiveKit's own format, so its servers forward it.  What LiveKit's
 * clients do not do, and a game played for something needs, is done here:
 *
 *   - in an encrypted session a packet in clear is refused;
 *   - every packet is good once: a sequence number seen before (or older
 *     than the window) is refused, per sender, key and stream.  The number,
 *     the stream and who the packet is for are inside the encryption: the
 *     SFU can drop a packet, but not repeat, alter or redirect one;
 *   - who sent a packet is the SFU's word (DataPacket.participant_identity),
 *     and it must be the one whose key opens it.
 *
 * What this cannot stop: every member has every member's key (that is how
 * MatrixRTC keys work), so a member who works with the SFU can send in the
 * name of another member.  docs/rtc/game-data.org says so.
 *
 * Locks: @lock guards everything but the wire; @wire_lock is held while the
 * wire is called, so matrix_rtc_data_set_wire() returns only when the old
 * wire is out of use, and @notify_lock while the notify function is.  Never
 * take either with @lock held.
 */

#include "rtc/matrix-rtc-data-private.h"
#include "rtc/matrix-rtc-frame-crypto.h"
#include "rtc/matrix-rtc-keyring-private.h"
#include "rtc/matrix-rtc-private.h"
#include "util/matrix-secure.h"

#include <string.h>

#define NONCE_VERSION      (1)
#define NONCE_LEN          (10)      /* version, stream, sequence (big endian) */
#define IV_LEN             (12)
#define TAG_LEN            (16)

#define MAX_LOSSY_OUT      (64)
#define MAX_RELIABLE_OUT   (1024)
#define MAX_RELIABLE_BYTES (1024 * 1024)
#define MAX_INBOX          (4096)    /* messages of one topic nobody reads */
#define MAX_INBOX_BYTES    (8 * 1024 * 1024)
#define MAX_HELD           (128)     /* reliable packets waiting for a key or a member */
#define MAX_HELD_BYTES     (256 * 1024)
#define HELD_US            (10 * G_USEC_PER_SEC)
#define WINDOW             (1024)    /* lossy packets may come this much out of order */
#define WINDOW_WORDS       (WINDOW / 64)
/* a wire that is busy says when it is not; this is for one that forgot */
#define BUSY_RETRY_US      (100 * G_TIME_SPAN_MILLISECOND)

/* The topic of our pings: no channel can have it (a control character). */
#define PING_TOPIC         "\001ping"
#define PING_LEN           (9)       /* 'P', our time */
#define PONG_LEN           (25)      /* 'Q', that time, when it came, when this went */
#define RTT_SAMPLES        (8)

/* The number series of one sender. */
typedef enum
{
	STREAM_RELIABLE,
	STREAM_LOSSY,
	/* apart, so that a gap in STREAM_LOSSY is a loss and not somebody
	 * else's packet */
	STREAM_DIRECT,
	N_STREAMS
} Stream;

typedef struct
{
	gchar     *topic;
	GPtrArray *destinations;   /* gchar *, or NULL */
	GBytes    *payload;
	guint64    sequence;       /* 0 until it is first sent */
} Outgoing;

typedef struct
{
	GQueue items;              /* MatrixRtcDataMessage */
	gsize  bytes;
} Inbox;

/* What was seen of one stream under one key. */
typedef struct
{
	guint64 highest;           /* 0: nothing yet */
	guint64 bits[WINDOW_WORDS];/* bit n: highest - n */
} Window;

/* One key of a sender. */
typedef struct
{
	guint8 mark[8];            /* which key: a hash's first bytes */
	Window windows[N_STREAMS];
} KeyState;

typedef struct
{
	GHashTable        *keys;       /* index -> KeyState */
	gint               current;    /* index in use, or -1 */
	gint64             since;      /* when that one was first used */
	MatrixRtcDataPeer  peer;
	guint64            first_lossy;
	guint64            top_lossy;
	guint64            count_lossy;
	gint64             rtts[RTT_SAMPLES];
	gint64             offsets[RTT_SAMPLES];
	guint              samples;
} Sender;

typedef struct
{
	gchar           *sender;
	MatrixRtcLkData *packet;
	gsize            len;
	gint64           deadline;
} Held;

struct _MatrixRtcData
{
	gatomicrefcount          ref_count;
	MatrixRtcKeyring        *keyring;
	gchar                   *identity;
	gboolean                 encrypted;

	GMutex                   lock;
	GCond                    cond;
	GThread                 *thread;
	gboolean                 stopping;
	gboolean                 wired;       /* there is a wire */
	guint                    changes;     /* counts matrix_rtc_data_wake() */
	GQueue                   lossy;       /* Outgoing */
	GQueue                   reliable;    /* Outgoing */
	gsize                    reliable_bytes;
	guint64                  sequences[N_STREAMS];
	guint32                  packet_sequence;
	guint                    ping_ms;
	gint64                   next_ping;
	GHashTable              *members;     /* identities */
	GHashTable              *senders;     /* identity -> Sender */
	GHashTable              *inboxes;     /* topic -> Inbox */
	GQueue                   held;        /* Held, in the order they came */
	gsize                    held_bytes;
	MatrixRtcDataTotals      totals;

	GMutex                   notify_lock;
	void                   (*notify)(const gchar *topic, gpointer user_data);
	gpointer                 notify_data;

	GMutex                   wire_lock;
	const MatrixRtcDataWire *wire;
	gpointer                 wire_data;
};

/* ── Small things ────────────────────────────────────────────────────── */

static void
outgoing_free(
	gpointer data
){
	Outgoing *out;

	out = data;
	if (out == NULL)
		return;
	g_free(out->topic);
	g_clear_pointer(&out->destinations, g_ptr_array_unref);
	g_bytes_unref(out->payload);
	g_free(out);
}

static Outgoing *
outgoing_new(
	const gchar         *topic,
	const gchar * const *destinations,
	GBytes              *payload
){
	Outgoing *out;
	guint i;

	out = g_new0(Outgoing, 1);
	out->topic = g_strdup(topic);
	out->payload = g_bytes_ref(payload);
	if (destinations != NULL)
	{
		out->destinations = g_ptr_array_new_with_free_func(g_free);
		for (i = 0; destinations[i] != NULL; i++)
			g_ptr_array_add(out->destinations, g_strdup(destinations[i]));
	}
	return out;
}

static void
inbox_free(
	gpointer data
){
	Inbox *inbox;

	inbox = data;
	g_queue_clear_full(&inbox->items, (GDestroyNotify)matrix_rtc_data_message_unref);
	g_free(inbox);
}

static void
sender_free(
	gpointer data
){
	Sender *sender;

	sender = data;
	g_hash_table_unref(sender->keys);
	g_free(sender);
}

static void
held_free(
	gpointer data
){
	Held *held;

	held = data;
	g_free(held->sender);
	matrix_rtc_lk_data_free(held->packet);
	g_free(held);
}

static void
put_be64(
	guint8 *to,
	guint64 value
){
	guint64 be;

	be = GUINT64_TO_BE(value);
	memcpy(to, &be, sizeof be);
}

static guint64
get_be64(
	const guint8 *from
){
	guint64 be;

	memcpy(&be, from, sizeof be);
	return GUINT64_FROM_BE(be);
}

static gboolean
names(
	const GPtrArray *list,
	const gchar     *identity
){
	guint i;

	for (i = 0; list != NULL && i < list->len; i++)
		if (strcmp(g_ptr_array_index(list, i), identity) == 0)
			return TRUE;
	return FALSE;
}

/* ── Sending (the engine's thread) ───────────────────────────────────── */

/* The packet of @out on the wire, or %NULL without a key to send with. */
static GBytes *
seal(
	MatrixRtcData *self,
	guint          kind,
	Outgoing      *out,
	guint32        packet_sequence
){
	g_autoptr(MatrixRtcLkData) packet = NULL;
	g_autoptr(MatrixRtcLkUser) user = NULL;
	g_autoptr(GBytes) plain = NULL;
	guint8 nonce[NONCE_LEN];
	guint8 key[MATRIX_RTC_FRAME_KEY_LEN];
	guint8 iv[IV_LEN];
	const guint8 *in;
	guint8 *cipher;
	gsize len;
	guint index;
	guint32 counter;
	gboolean ok;

	user = matrix_rtc_lk_user_new();
	user->payload = g_bytes_ref(out->payload);
	user->topic = g_strdup(out->topic);
	user->identity = g_strdup(self->identity);
	user->destinations = out->destinations != NULL ? g_ptr_array_ref(out->destinations) : NULL;
	nonce[0] = NONCE_VERSION;
	nonce[1] = kind == MATRIX_RTC_LK_DATA_RELIABLE ? STREAM_RELIABLE
	                                               : out->destinations != NULL ? STREAM_DIRECT : STREAM_LOSSY;
	put_be64(nonce + 2, out->sequence);
	user->nonce = g_bytes_new(nonce, sizeof nonce);

	packet = matrix_rtc_lk_data_new();
	packet->kind = kind;
	packet->identity = g_strdup(self->identity);
	packet->destinations = out->destinations != NULL ? g_ptr_array_ref(out->destinations) : NULL;
	packet->sequence = kind == MATRIX_RTC_LK_DATA_RELIABLE ? packet_sequence : 0;
	if (!self->encrypted)
	{
		packet->user = g_steal_pointer(&user);
		return matrix_rtc_lk_data_encode(packet);
	}
	if (!matrix_rtc_keyring_next_send_internal(self->keyring, self->identity, &index, &counter, key))
		return NULL;
	plain = matrix_rtc_lk_payload_encode(user);
	in = g_bytes_get_data(plain, &len);
	cipher = g_malloc(len + TAG_LEN);
	/* random, not the counter: that one is the media frames' */
	ok = matrix_secure_random(iv, sizeof iv, NULL) &&
	     matrix_rtc_aes_gcm_encrypt(key, sizeof key, iv, sizeof iv, NULL, 0, in, len, cipher, cipher + len);
	matrix_secure_wipe(key, sizeof key);
	if (!ok)
	{
		g_free(cipher);
		return NULL;
	}
	packet->encryption = MATRIX_RTC_LK_ENCRYPTION_GCM;
	packet->iv = g_bytes_new(iv, sizeof iv);
	packet->key_index = index;
	packet->value = g_bytes_new_take(cipher, len + TAG_LEN);
	return matrix_rtc_lk_data_encode(packet);
}

/* Queues our ping (lock held): everybody answers it to us alone. */
static void
queue_ping(
	MatrixRtcData *self,
	gint64         now
){
	g_autoptr(GBytes) payload = NULL;
	guint8 ping[PING_LEN];

	ping[0] = 'P';
	put_be64(ping + 1, (guint64)now);
	payload = g_bytes_new(ping, sizeof ping);
	g_queue_push_tail(&self->lossy, outgoing_new(PING_TOPIC, NULL, payload));
}

/* Takes the next message to send on a ready channel (lock held). */
static Outgoing *
take_next(
	MatrixRtcData *self,
	const gboolean ready[2],
	guint         *kind
){
	Outgoing *out;
	Stream stream;

	/* the lossy one first: it is worth less with every millisecond */
	*kind = ready[MATRIX_RTC_LK_DATA_LOSSY] && !g_queue_is_empty(&self->lossy) ? MATRIX_RTC_LK_DATA_LOSSY
	                                                                           : MATRIX_RTC_LK_DATA_RELIABLE;
	if (!ready[*kind])
		return NULL;
	out = g_queue_pop_head(*kind == MATRIX_RTC_LK_DATA_LOSSY ? &self->lossy : &self->reliable);
	if (out == NULL)
		return NULL;
	if (*kind == MATRIX_RTC_LK_DATA_RELIABLE)
		self->reliable_bytes -= g_bytes_get_size(out->payload);
	stream = *kind == MATRIX_RTC_LK_DATA_RELIABLE ? STREAM_RELIABLE
	                                              : out->destinations != NULL ? STREAM_DIRECT : STREAM_LOSSY;
	if (out->sequence == 0)
		out->sequence = ++self->sequences[stream];
	return out;
}

static gpointer
send_thread(
	gpointer data
){
	MatrixRtcData *self;

	self = data;
	g_mutex_lock(&self->lock);
	while (!self->stopping)
	{
		gboolean ready[2];
		Outgoing *out;
		guint kind;
		guint changes;
		gint64 now;
		gint64 until;
		gboolean pending;

		now = g_get_monotonic_time();
		if (self->ping_ms > 0 && self->wired && now >= self->next_ping)
		{
			queue_ping(self, now);
			self->next_ping = now + self->ping_ms * G_TIME_SPAN_MILLISECOND;
		}
		pending = !g_queue_is_empty(&self->lossy) || !g_queue_is_empty(&self->reliable);
		changes = self->changes;
		out = NULL;
		if (pending)
		{
			g_mutex_unlock(&self->lock);
			g_mutex_lock(&self->wire_lock);
			for (kind = 0; kind < 2; kind++)
				ready[kind] = self->wire != NULL && self->wire->is_ready(kind, self->wire_data);
			g_mutex_unlock(&self->wire_lock);
			g_mutex_lock(&self->lock);
			if (self->stopping)
				break;
			out = take_next(self, ready, &kind);
		}
		if (out != NULL)
		{
			g_autoptr(GBytes) packet = NULL;
			guint32 packet_sequence;
			gboolean sent;

			packet_sequence = kind == MATRIX_RTC_LK_DATA_RELIABLE ? ++self->packet_sequence : 0;
			g_mutex_unlock(&self->lock);
			packet = seal(self, kind, out, packet_sequence);
			g_mutex_lock(&self->wire_lock);
			sent = packet != NULL && self->wire != NULL && self->wire->send(kind, packet, self->wire_data);
			g_mutex_unlock(&self->wire_lock);
			g_mutex_lock(&self->lock);
			if (sent)
				self->totals.sent++;
			else if (kind == MATRIX_RTC_LK_DATA_RELIABLE)
			{
				/* no key yet, or the connection went: it is still the next */
				self->reliable_bytes += g_bytes_get_size(out->payload);
				g_queue_push_head(&self->reliable, g_steal_pointer(&out));
				ready[kind] = FALSE;
			}
			outgoing_free(out);
			if (sent || kind == MATRIX_RTC_LK_DATA_LOSSY)
				continue;
		}
		/* nothing to do until something changes */
		until = self->ping_ms > 0 && self->wired ? self->next_ping : G_MAXINT64;
		if (pending)
			until = MIN(until, g_get_monotonic_time() + BUSY_RETRY_US);
		if (self->changes == changes && !self->stopping)
		{
			if (until == G_MAXINT64)
				g_cond_wait(&self->cond, &self->lock);
			else
				g_cond_wait_until(&self->cond, &self->lock, until);
		}
	}
	g_mutex_unlock(&self->lock);
	return NULL;
}

gboolean
matrix_rtc_data_send(
	MatrixRtcData       *self,
	gboolean             reliable,
	const gchar         *topic,
	const gchar * const *destinations,
	GBytes              *payload,
	GError             **error
){
	gsize len;
	gboolean full;

	len = g_bytes_get_size(payload);
	if (len > (reliable ? MATRIX_RTC_DATA_MAX_RELIABLE : MATRIX_RTC_DATA_MAX_LOSSY))
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "A %s message has at most %d bytes, not %" G_GSIZE_FORMAT,
		            reliable ? "reliable" : "lossy",
		            reliable ? MATRIX_RTC_DATA_MAX_RELIABLE : MATRIX_RTC_DATA_MAX_LOSSY, len);
		return FALSE;
	}
	g_mutex_lock(&self->lock);
	full = FALSE;
	if (self->stopping)
		full = TRUE;
	else if (!reliable && !self->wired)
		self->totals.dropped++;   /* it would be old by the time there is a connection */
	else if (!reliable)
	{
		while (g_queue_get_length(&self->lossy) >= MAX_LOSSY_OUT)
		{
			outgoing_free(g_queue_pop_head(&self->lossy));
			self->totals.dropped++;
		}
		g_queue_push_tail(&self->lossy, outgoing_new(topic, destinations, payload));
	}
	else if (g_queue_get_length(&self->reliable) >= MAX_RELIABLE_OUT || self->reliable_bytes + len > MAX_RELIABLE_BYTES)
		full = TRUE;
	else
	{
		self->reliable_bytes += len;
		g_queue_push_tail(&self->reliable, outgoing_new(topic, destinations, payload));
	}
	if (!full)
	{
		self->changes++;
		g_cond_signal(&self->cond);
	}
	g_mutex_unlock(&self->lock);
	if (full)
		g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK, "Too many messages wait to be sent");
	return !full;
}

/* ── Receiving ───────────────────────────────────────────────────────── */

static Sender *
sender_for(
	MatrixRtcData *self,
	const gchar   *identity
){
	Sender *sender;

	sender = g_hash_table_lookup(self->senders, identity);
	if (sender == NULL)
	{
		sender = g_new0(Sender, 1);
		sender->keys = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
		sender->current = -1;
		sender->peer.rtt = -1;
		g_hash_table_insert(self->senders, g_strdup(identity), sender);
	}
	return sender;
}

/* Whether @sequence is new in @w, which then remembers it.  In order only:
 * one lower than the highest is old. */
static gboolean
window_take(
	Window  *w,
	guint64  sequence,
	gboolean ordered
){
	guint64 behind;

	if (sequence == 0)
		return FALSE;
	if (sequence > w->highest)
	{
		guint64 by;
		guint words;
		guint bits;
		gint i;

		by = sequence - w->highest;
		if (by >= WINDOW)
			memset(w->bits, 0, sizeof w->bits);
		else
		{
			words = (guint)(by / 64);
			bits = (guint)(by % 64);
			for (i = WINDOW_WORDS - 1; i >= 0; i--)
			{
				guint64 v;

				v = i >= (gint)words ? w->bits[i - words] << bits : 0;
				if (bits > 0 && i > (gint)words)
					v |= w->bits[i - words - 1] >> (64 - bits);
				w->bits[i] = v;
			}
		}
		w->highest = sequence;
		w->bits[0] |= 1;
		return TRUE;
	}
	behind = w->highest - sequence;
	if (ordered || behind >= WINDOW || (w->bits[behind / 64] >> (behind % 64) & 1) != 0)
		return FALSE;
	w->bits[behind / 64] |= G_GUINT64_CONSTANT(1) << (behind % 64);
	return TRUE;
}

/* Which key @key is, without keeping it. */
static void
mark_key(
	const guint8 *key,
	gsize         len,
	guint8        mark[8]
){
	g_autoptr(GChecksum) sum = NULL;
	guint8 digest[32];
	gsize n;

	n = sizeof digest;
	sum = g_checksum_new(G_CHECKSUM_SHA256);
	g_checksum_update(sum, key, (gssize)len);
	g_checksum_get_digest(sum, digest, &n);
	memcpy(mark, digest, 8);
	matrix_secure_wipe(digest, sizeof digest);
}

/*
 * key_state_for:
 *
 * The replay state of @sender's key at @index; NULL when that key is one the
 * sender gave up a while ago.  A new key at an index starts afresh: numbers
 * seen under the old one say nothing about it, and nothing sealed with the
 * old one opens any more.  @latest is the index of the key that came last
 * (not the highest: somebody who joins again starts over at 0).
 */
static KeyState *
key_state_for(
	Sender       *sender,
	guint         index,
	gint          latest,
	const guint8  mark[8],
	gint64        now
){
	KeyState *state;
	gboolean fresh;

	state = g_hash_table_lookup(sender->keys, GUINT_TO_POINTER(index));
	fresh = state == NULL || memcmp(state->mark, mark, 8) != 0;
	if (fresh)
	{
		state = g_new0(KeyState, 1);
		memcpy(state->mark, mark, 8);
		g_hash_table_replace(sender->keys, GUINT_TO_POINTER(index), state);
	}
	if ((gint)index == latest)
	{
		if (fresh || sender->current != latest)
		{
			sender->current = latest;
			sender->since = now;
		}
	}
	else if (sender->current == latest && now - sender->since > MATRIX_RTC_DATA_OLD_KEY_MS * G_TIME_SPAN_MILLISECOND)
		return NULL;
	return state;
}

/* A pong (lock held): the round trip, and how far the clocks are apart. */
static void
take_pong(
	Sender       *sender,
	const guint8 *pong,
	gint64        now
){
	gint64 sent;
	gint64 came;
	gint64 went;
	gint64 rtt;
	guint n;
	guint i;
	guint best;

	sent = (gint64)get_be64(pong + 1);
	came = (gint64)get_be64(pong + 9);
	went = (gint64)get_be64(pong + 17);
	/* any member can answer nonsense */
	if (sent <= 0 || sent > now || now - sent > 60 * G_USEC_PER_SEC || came < 0 || went < came ||
	    went - came > now - sent)
		return;
	rtt = (now - sent) - (went - came);
	i = sender->samples % RTT_SAMPLES;
	sender->rtts[i] = rtt;
	/* from the time in the middle: both ways are taken to be as long */
	sender->offsets[i] = came - sent - rtt / 2;
	sender->samples++;
	n = MIN(sender->samples, RTT_SAMPLES);
	best = 0;
	for (i = 1; i < n; i++)
		if (sender->rtts[i] < sender->rtts[best])
			best = i;
	/* the quickest one was held up least */
	sender->peer.rtt = rtt;
	sender->peer.offset = sender->offsets[best];
	sender->peer.last_pong = now;
}

/* A message on our own topic (lock held). */
static void
take_ping(
	MatrixRtcData   *self,
	const gchar     *identity,
	Sender          *sender,
	MatrixRtcLkUser *user,
	gint64           now
){
	const guint8 *data;
	gsize len;

	data = g_bytes_get_data(user->payload, &len);
	if (len == PONG_LEN && data[0] == 'Q')
		take_pong(sender, data, now);
	else if (len == PING_LEN && data[0] == 'P' && g_queue_get_length(&self->lossy) < MAX_LOSSY_OUT)
	{
		const gchar *to[2];
		g_autoptr(GBytes) payload = NULL;
		guint8 pong[PONG_LEN];

		pong[0] = 'Q';
		memcpy(pong + 1, data + 1, 8);
		put_be64(pong + 9, (guint64)now);
		put_be64(pong + 17, (guint64)g_get_monotonic_time());
		payload = g_bytes_new(pong, sizeof pong);
		to[0] = identity;
		to[1] = NULL;
		g_queue_push_tail(&self->lossy, outgoing_new(PING_TOPIC, to, payload));
		self->changes++;
		g_cond_signal(&self->cond);
	}
}

typedef enum
{
	TAKEN,
	REJECTED,
	NO_KEY
} Verdict;

/*
 * open_packet:
 *
 * Opens and checks @packet of @identity (lock held), and gives what is in it
 * to its inbox.  @wake is the topic whose inbox was empty.
 */
static Verdict
open_packet(
	MatrixRtcData   *self,
	guint            kind,
	const gchar     *identity,
	MatrixRtcLkData *packet,
	gchar          **wake
){
	g_autoptr(MatrixRtcLkUser) opened = NULL;
	MatrixRtcLkUser *user;
	MatrixRtcDataMessage *item;
	KeyState *state;
	Sender *sender;
	Inbox *inbox;
	const guint8 *nonce;
	guint8 mark[8] = { 0 };
	gsize len;
	guint index;
	guint64 sequence;
	Stream stream;
	gint64 now;

	/* 1. What the sender sealed, with the key that is the sender's. */
	index = 0;
	user = packet->user;
	if (self->encrypted)
	{
		guint8 key[MATRIX_RTC_FRAME_KEY_LEN];
		const guint8 *cipher;
		g_autofree guint8 *plain = NULL;
		gsize body;
		gboolean ok;

		if (packet->value == NULL || packet->encryption != MATRIX_RTC_LK_ENCRYPTION_GCM ||
		    g_bytes_get_size(packet->iv) != IV_LEN || g_bytes_get_size(packet->value) < TAG_LEN)
			return REJECTED;
		index = packet->key_index;
		if (index >= MATRIX_RTC_KEYRING_SIZE)
			return REJECTED;
		if (!matrix_rtc_keyring_copy_frame_key_internal(self->keyring, identity, index, key))
			return NO_KEY;
		cipher = g_bytes_get_data(packet->value, &len);
		body = len - TAG_LEN;
		plain = g_malloc(MAX(body, 1));
		ok = matrix_rtc_aes_gcm_decrypt(key, sizeof key, g_bytes_get_data(packet->iv, NULL), IV_LEN, NULL, 0, cipher, body,
		                                cipher + body, plain);
		if (ok)
			mark_key(key, sizeof key, mark);
		matrix_secure_wipe(key, sizeof key);
		if (!ok)
			return REJECTED;
		opened = matrix_rtc_lk_payload_decode(plain, body, NULL);
		matrix_secure_wipe(plain, body);
		user = opened;
	}
	else if (packet->value != NULL)
		return REJECTED;
	if (user == NULL || user->topic == NULL || user->nonce == NULL)
		return REJECTED;

	/* 2. Its number: of this way of sending, and for us. */
	nonce = g_bytes_get_data(user->nonce, &len);
	if (len != NONCE_LEN || nonce[0] != NONCE_VERSION || nonce[1] >= N_STREAMS)
		return REJECTED;
	stream = nonce[1];
	sequence = get_be64(nonce + 2);
	if (g_strcmp0(user->identity, identity) != 0 ||
	    (stream == STREAM_RELIABLE) != (kind == MATRIX_RTC_LK_DATA_RELIABLE) ||
	    (stream == STREAM_LOSSY && user->destinations != NULL) ||
	    (stream == STREAM_DIRECT && user->destinations == NULL) ||
	    (user->destinations != NULL && !names(user->destinations, self->identity)))
		return REJECTED;
	now = g_get_monotonic_time();
	sender = sender_for(self, identity);
	state = key_state_for(sender, index, self->encrypted ? matrix_rtc_keyring_get_latest_index(self->keyring, identity) : 0,
	                      mark, now);
	if (state == NULL || !window_take(&state->windows[stream], sequence, stream == STREAM_RELIABLE))
		return REJECTED;

	/* 3. It is good. */
	self->totals.received++;
	sender->peer.received++;
	sender->peer.last_heard = now;
	if (stream == STREAM_LOSSY)
	{
		if (sender->count_lossy == 0 || sequence < sender->first_lossy)
			sender->first_lossy = sequence;
		sender->top_lossy = MAX(sender->top_lossy, sequence);
		sender->count_lossy++;
	}
	if (strcmp(user->topic, PING_TOPIC) == 0)
	{
		take_ping(self, identity, sender, user, now);
		return TAKEN;
	}
	inbox = g_hash_table_lookup(self->inboxes, user->topic);
	if (inbox == NULL)
	{
		self->totals.dropped++;
		return TAKEN;
	}
	/* nobody reads: the oldest goes, it is worth least */
	while (g_queue_get_length(&inbox->items) >= MAX_INBOX ||
	       (inbox->bytes > 0 && inbox->bytes + g_bytes_get_size(user->payload) > MAX_INBOX_BYTES))
	{
		item = g_queue_pop_head(&inbox->items);
		inbox->bytes -= g_bytes_get_size(item->payload);
		matrix_rtc_data_message_unref(item);
		self->totals.dropped++;
	}
	if (g_queue_is_empty(&inbox->items) && *wake == NULL)
		*wake = g_strdup(user->topic);
	item = g_new0(MatrixRtcDataMessage, 1);
	g_atomic_ref_count_init(&item->ref_count);
	item->sender = g_strdup(identity);
	item->payload = g_bytes_ref(user->payload);
	item->sequence = sequence;
	item->received = now;
	item->reliable = stream == STREAM_RELIABLE;
	inbox->bytes += g_bytes_get_size(item->payload);
	g_queue_push_tail(&inbox->items, item);
	return TAKEN;
}

static void
count_verdict(
	MatrixRtcData *self,
	Verdict        verdict
){
	if (verdict == REJECTED)
		self->totals.rejected++;
	else if (verdict == NO_KEY)
		self->totals.undecryptable++;
}

/* Calls the notify function for @topics (no lock held). */
static void
tell(
	MatrixRtcData *self,
	GPtrArray     *topics
){
	guint i;

	if (topics->len == 0)
		return;
	g_mutex_lock(&self->notify_lock);
	for (i = 0; self->notify != NULL && i < topics->len; i++)
		self->notify(g_ptr_array_index(topics, i), self->notify_data);
	g_mutex_unlock(&self->notify_lock);
}

/*
 * retry_held:
 *
 * Looks again at what waited for a key or a membership (lock held), in the
 * order it came: a reliable packet never overtakes another of its sender.
 */
static void
retry_held(
	MatrixRtcData *self,
	GPtrArray     *topics
){
	g_autoptr(GHashTable) waiting = NULL;
	GList *link;
	GList *next;
	gint64 now;

	waiting = g_hash_table_new(g_str_hash, g_str_equal);
	now = g_get_monotonic_time();
	for (link = self->held.head; link != NULL; link = next)
	{
		g_autofree gchar *wake = NULL;
		Held *held;
		Verdict verdict;

		next = link->next;
		held = link->data;
		verdict = NO_KEY;
		if (now < held->deadline)
		{
			if (g_hash_table_contains(waiting, held->sender))
				continue;
			if (g_hash_table_contains(self->members, held->sender))
				verdict = open_packet(self, MATRIX_RTC_LK_DATA_RELIABLE, held->sender, held->packet, &wake);
			if (verdict == NO_KEY)
			{
				g_hash_table_add(waiting, held->sender);
				continue;
			}
		}
		count_verdict(self, verdict);
		if (wake != NULL)
			g_ptr_array_add(topics, g_steal_pointer(&wake));
		self->held_bytes -= held->len;
		g_queue_delete_link(&self->held, link);
		held_free(held);
	}
}

static gboolean
has_held(
	MatrixRtcData *self,
	const gchar   *identity
){
	const GList *link;

	for (link = self->held.head; link != NULL; link = link->next)
		if (strcmp(((const Held *)link->data)->sender, identity) == 0)
			return TRUE;
	return FALSE;
}

void
matrix_rtc_data_receive(
	MatrixRtcData *self,
	guint          kind,
	const guint8  *packet,
	gsize          len
){
	g_autoptr(MatrixRtcLkData) data = NULL;
	g_autoptr(GPtrArray) topics = NULL;
	g_autofree gchar *wake = NULL;
	Verdict verdict;
	gboolean known;

	data = matrix_rtc_lk_data_decode(packet, len, NULL);
	topics = g_ptr_array_new_with_free_func(g_free);
	g_mutex_lock(&self->lock);
	if (self->stopping)
	{
		g_mutex_unlock(&self->lock);
		return;
	}
	if (data == NULL)
		self->totals.rejected++;
	/* the SFU's own packets (speakers, metrics) are of other kinds */
	else if (data->user != NULL || data->value != NULL)
	{
		if (data->identity == NULL || strcmp(data->identity, self->identity) == 0)
			self->totals.rejected++;
		else
		{
			known = g_hash_table_contains(self->members, data->identity);
			verdict = NO_KEY;
			if (known && (kind != MATRIX_RTC_LK_DATA_RELIABLE || !has_held(self, data->identity)))
				verdict = open_packet(self, kind, data->identity, data, &wake);
			/* a reliable one may be ahead of its key, or of its sender's
			 * membership: those come through Matrix */
			if (verdict == NO_KEY && kind == MATRIX_RTC_LK_DATA_RELIABLE && (self->encrypted ? data->value != NULL : TRUE) &&
			    g_queue_get_length(&self->held) < MAX_HELD && self->held_bytes + len <= MAX_HELD_BYTES)
			{
				Held *held;

				held = g_new0(Held, 1);
				held->sender = g_strdup(data->identity);
				held->packet = g_steal_pointer(&data);
				held->len = len;
				held->deadline = g_get_monotonic_time() + HELD_US;
				self->held_bytes += len;
				g_queue_push_tail(&self->held, held);
			}
			else
				count_verdict(self, verdict);
		}
	}
	if (wake != NULL)
		g_ptr_array_add(topics, g_steal_pointer(&wake));
	/* time passes for them too */
	if (!g_queue_is_empty(&self->held) &&
	    g_get_monotonic_time() >= ((Held *)g_queue_peek_head(&self->held))->deadline)
		retry_held(self, topics);
	g_mutex_unlock(&self->lock);
	tell(self, topics);
}

MatrixRtcDataMessage *
matrix_rtc_data_pop(
	MatrixRtcData *self,
	const gchar   *topic
){
	MatrixRtcDataMessage *item;
	Inbox *inbox;

	g_mutex_lock(&self->lock);
	inbox = g_hash_table_lookup(self->inboxes, topic);
	item = inbox != NULL ? g_queue_pop_head(&inbox->items) : NULL;
	if (item != NULL)
		inbox->bytes -= g_bytes_get_size(item->payload);
	g_mutex_unlock(&self->lock);
	return item;
}

/* ── Settings ────────────────────────────────────────────────────────── */

void
matrix_rtc_data_wake(
	MatrixRtcData *self
){
	g_autoptr(GPtrArray) topics = NULL;

	topics = g_ptr_array_new_with_free_func(g_free);
	g_mutex_lock(&self->lock);
	self->changes++;
	if (!g_queue_is_empty(&self->held) && !self->stopping)
		retry_held(self, topics);
	g_cond_signal(&self->cond);
	g_mutex_unlock(&self->lock);
	tell(self, topics);
}

void
matrix_rtc_data_set_wire(
	MatrixRtcData           *self,
	const MatrixRtcDataWire *wire,
	gpointer                 user_data
){
	g_mutex_lock(&self->wire_lock);
	self->wire = wire;
	self->wire_data = user_data;
	g_mutex_unlock(&self->wire_lock);
	g_mutex_lock(&self->lock);
	self->wired = wire != NULL;
	self->next_ping = 0;
	if (wire == NULL)
		g_queue_clear_full(&self->lossy, outgoing_free);
	g_mutex_unlock(&self->lock);
	matrix_rtc_data_wake(self);
}

void
matrix_rtc_data_set_members(
	MatrixRtcData       *self,
	const gchar * const *identities
){
	guint i;

	g_mutex_lock(&self->lock);
	g_hash_table_remove_all(self->members);
	for (i = 0; identities[i] != NULL; i++)
		g_hash_table_add(self->members, g_strdup(identities[i]));
	/* without keys nothing tells somebody who comes back, and counts from
	 * one again, from a replay */
	if (!self->encrypted)
	{
		GHashTableIter iter;
		gpointer identity;

		g_hash_table_iter_init(&iter, self->senders);
		while (g_hash_table_iter_next(&iter, &identity, NULL))
			if (!g_hash_table_contains(self->members, identity))
				g_hash_table_iter_remove(&iter);
	}
	g_mutex_unlock(&self->lock);
	matrix_rtc_data_wake(self);
}

void
matrix_rtc_data_set_ping(
	MatrixRtcData *self,
	guint          interval_ms
){
	g_mutex_lock(&self->lock);
	self->ping_ms = interval_ms;
	self->next_ping = 0;
	g_mutex_unlock(&self->lock);
	matrix_rtc_data_wake(self);
}

void
matrix_rtc_data_open(
	MatrixRtcData *self,
	const gchar   *topic
){
	g_mutex_lock(&self->lock);
	if (!g_hash_table_contains(self->inboxes, topic))
		g_hash_table_insert(self->inboxes, g_strdup(topic), g_new0(Inbox, 1));
	g_mutex_unlock(&self->lock);
}

void
matrix_rtc_data_close(
	MatrixRtcData *self,
	const gchar   *topic
){
	g_mutex_lock(&self->lock);
	g_hash_table_remove(self->inboxes, topic);
	g_mutex_unlock(&self->lock);
}

void
matrix_rtc_data_set_notify(
	MatrixRtcData *self,
	void         (*func)(const gchar *topic, gpointer user_data),
	gpointer       user_data
){
	g_mutex_lock(&self->notify_lock);
	self->notify = func;
	self->notify_data = user_data;
	g_mutex_unlock(&self->notify_lock);
}

void
matrix_rtc_data_get_totals(
	MatrixRtcData       *self,
	MatrixRtcDataTotals *totals
){
	g_mutex_lock(&self->lock);
	*totals = self->totals;
	g_mutex_unlock(&self->lock);
}

gboolean
matrix_rtc_data_get_peer(
	MatrixRtcData     *self,
	const gchar       *identity,
	MatrixRtcDataPeer *peer
){
	Sender *sender;

	g_mutex_lock(&self->lock);
	sender = g_hash_table_lookup(self->senders, identity);
	if (sender != NULL)
	{
		guint64 expected;

		*peer = sender->peer;
		expected = sender->count_lossy > 0 ? sender->top_lossy - sender->first_lossy + 1 : 0;
		peer->loss = expected > sender->count_lossy ? 1.0 - (gdouble)sender->count_lossy / (gdouble)expected : 0.0;
	}
	g_mutex_unlock(&self->lock);
	return sender != NULL;
}

/* ── Life ────────────────────────────────────────────────────────────── */

MatrixRtcData *
matrix_rtc_data_new(
	MatrixRtcKeyring *keyring,
	const gchar      *identity,
	gboolean          encrypted
){
	MatrixRtcData *self;

	g_return_val_if_fail(identity != NULL, NULL);
	g_return_val_if_fail(!encrypted || keyring != NULL, NULL);
	self = g_new0(MatrixRtcData, 1);
	g_atomic_ref_count_init(&self->ref_count);
	self->keyring = keyring != NULL ? g_object_ref(keyring) : NULL;
	self->identity = g_strdup(identity);
	self->encrypted = encrypted;
	g_mutex_init(&self->lock);
	g_mutex_init(&self->wire_lock);
	g_mutex_init(&self->notify_lock);
	g_cond_init(&self->cond);
	self->members = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	self->senders = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, sender_free);
	self->inboxes = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, inbox_free);
	self->thread = g_thread_new("matrix-rtc-data", send_thread, self);
	return self;
}

MatrixRtcData *
matrix_rtc_data_ref(
	MatrixRtcData *self
){
	g_atomic_ref_count_inc(&self->ref_count);
	return self;
}

void
matrix_rtc_data_stop(
	MatrixRtcData *self
){
	GThread *thread;

	g_mutex_lock(&self->lock);
	self->stopping = TRUE;
	thread = g_steal_pointer(&self->thread);
	g_cond_signal(&self->cond);
	g_mutex_unlock(&self->lock);
	if (thread != NULL)
		g_thread_join(thread);
	g_mutex_lock(&self->wire_lock);
	self->wire = NULL;
	g_mutex_unlock(&self->wire_lock);
	matrix_rtc_data_set_notify(self, NULL, NULL);
}

void
matrix_rtc_data_unref(
	MatrixRtcData *self
){
	if (!g_atomic_ref_count_dec(&self->ref_count))
		return;
	matrix_rtc_data_stop(self);
	g_queue_clear_full(&self->lossy, outgoing_free);
	g_queue_clear_full(&self->reliable, outgoing_free);
	g_queue_clear_full(&self->held, held_free);
	g_hash_table_unref(self->members);
	g_hash_table_unref(self->senders);
	g_hash_table_unref(self->inboxes);
	g_clear_object(&self->keyring);
	g_free(self->identity);
	g_mutex_clear(&self->lock);
	g_mutex_clear(&self->wire_lock);
	g_mutex_clear(&self->notify_lock);
	g_cond_clear(&self->cond);
	g_free(self);
}
