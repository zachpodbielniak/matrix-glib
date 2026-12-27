/* test-rtc-data.c - game data packets: order, loss, keys, forgeries
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Two (and three) data engines joined by a wire of the test's own, which
 * keeps every packet: it is the SFU, and as a hostile one it repeats,
 * alters, renames, redirects and holds back what it carries.
 */

#include "matrix-glib-rtc.h"
#include "rtc/matrix-rtc-data-private.h"
#include "rtc/matrix-rtc-keyring-private.h"
#include "rtc/matrix-rtc-private.h"

#include <string.h>

typedef struct
{
	MatrixRtcData    *data;
	MatrixRtcKeyring *keyring;
	const gchar      *name;
	GMutex            lock;
	GCond             cond;
	GPtrArray        *sent[2];     /* GBytes, by kind */
	gboolean          blocked;
	gboolean          broken;
	GString          *told;        /* the topics the engine told of */
} Side;

static gboolean
wire_send(
	guint     kind,
	GBytes   *packet,
	gpointer  user_data
){
	Side *side;
	gboolean ok;

	side = user_data;
	g_mutex_lock(&side->lock);
	ok = !side->broken;
	if (ok)
		g_ptr_array_add(side->sent[kind], g_bytes_ref(packet));
	g_cond_signal(&side->cond);
	g_mutex_unlock(&side->lock);
	return ok;
}

static gboolean
wire_is_ready(
	guint    kind,
	gpointer user_data
){
	Side *side;
	gboolean ready;

	(void)kind;
	side = user_data;
	g_mutex_lock(&side->lock);
	ready = !side->blocked;
	g_mutex_unlock(&side->lock);
	return ready;
}

static const MatrixRtcDataWire wire = { wire_send, wire_is_ready };

static void
on_told(
	const gchar *topic,
	gpointer     user_data
){
	Side *side;

	side = user_data;
	g_mutex_lock(&side->lock);
	g_string_append_printf(side->told, "%s ", topic);
	g_mutex_unlock(&side->lock);
}

/* @key: a byte the 16 of the key are made of. */
static void
set_key(
	Side        *side,
	const gchar *identity,
	guint        index,
	guint8       key
){
	g_autoptr(GBytes) bytes = NULL;
	guint8 raw[16];

	memset(raw, key, sizeof raw);
	bytes = g_bytes_new(raw, sizeof raw);
	g_assert_true(matrix_rtc_keyring_set_key(side->keyring, identity, index, bytes, NULL));
}

static void
side_init(
	Side        *side,
	const gchar *name,
	gboolean     encrypted
){
	static const gchar * const everybody[] = { "alice", "bob", "carol", NULL };
	guint i;

	memset(side, 0, sizeof *side);
	g_mutex_init(&side->lock);
	g_cond_init(&side->cond);
	side->name = name;
	side->told = g_string_new(NULL);
	side->keyring = matrix_rtc_keyring_new();
	for (i = 0; i < 2; i++)
		side->sent[i] = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
	for (i = 0; everybody[i] != NULL; i++)
		set_key(side, everybody[i], 0, (guint8)everybody[i][0]);
	matrix_rtc_keyring_set_send_index(side->keyring, name, 0);
	side->data = matrix_rtc_data_new(encrypted ? side->keyring : NULL, name, encrypted);
	matrix_rtc_data_set_members(side->data, everybody);
	matrix_rtc_data_set_notify(side->data, on_told, side);
	matrix_rtc_data_open(side->data, "t");
	matrix_rtc_data_set_wire(side->data, &wire, side);
}

static void
side_clear(
	Side *side
){
	guint i;

	matrix_rtc_data_unref(side->data);
	g_object_unref(side->keyring);
	for (i = 0; i < 2; i++)
		g_ptr_array_unref(side->sent[i]);
	g_string_free(side->told, TRUE);
	g_mutex_clear(&side->lock);
	g_cond_clear(&side->cond);
}

/* The @n-th packet @side sent on @kind, once it was sent. */
static GBytes *
packet_nth(
	Side *side,
	guint kind,
	guint n
){
	GBytes *packet;
	gint64 until;

	until = g_get_monotonic_time() + 20 * G_USEC_PER_SEC;
	g_mutex_lock(&side->lock);
	while (side->sent[kind]->len <= n)
		g_assert_true(g_cond_wait_until(&side->cond, &side->lock, until));
	packet = g_ptr_array_index(side->sent[kind], n);
	g_mutex_unlock(&side->lock);
	return packet;
}

static void
say(
	Side        *side,
	gboolean     reliable,
	const gchar *to,
	const gchar *text
){
	g_autoptr(GBytes) payload = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *destinations[2];

	destinations[0] = to;
	destinations[1] = NULL;
	payload = g_bytes_new(text, strlen(text));
	g_assert_true(matrix_rtc_data_send(side->data, reliable, "t", to != NULL ? destinations : NULL, payload, &error));
	g_assert_no_error(error);
}

static void
give(
	Side   *to,
	guint   kind,
	GBytes *packet
){
	gsize len;
	const guint8 *data;

	data = g_bytes_get_data(packet, &len);
	matrix_rtc_data_receive(to->data, kind, data, len);
}

/* @text is next in the inbox (%NULL: nothing is). */
static void
assert_next(
	Side        *side,
	const gchar *text
){
	g_autoptr(MatrixRtcDataMessage) item = NULL;

	item = matrix_rtc_data_pop(side->data, "t");
	if (text == NULL)
	{
		g_assert_null(item);
		return;
	}
	g_assert_nonnull(item);
	g_assert_cmpmem(g_bytes_get_data(item->payload, NULL), g_bytes_get_size(item->payload), text, strlen(text));
}

static guint64
rejected(
	Side *side
){
	MatrixRtcDataTotals totals;

	matrix_rtc_data_get_totals(side->data, &totals);
	return totals.rejected;
}

#define RELIABLE MATRIX_RTC_LK_DATA_RELIABLE
#define LOSSY    MATRIX_RTC_LK_DATA_LOSSY

/* ── Delivery ────────────────────────────────────────────────────────── */

static void
test_exchange(
	gconstpointer user_data
){
	gboolean encrypted;
	Side alice;
	Side bob;
	Side carol;
	g_autoptr(MatrixRtcDataMessage) item = NULL;
	guint i;

	encrypted = GPOINTER_TO_INT(user_data);
	side_init(&alice, "alice", encrypted);
	side_init(&bob, "bob", encrypted);
	side_init(&carol, "carol", encrypted);
	say(&alice, TRUE, NULL, "one");
	say(&alice, TRUE, NULL, "two");
	say(&alice, FALSE, NULL, "fast");
	say(&alice, TRUE, "bob", "for bob");
	for (i = 0; i < 3; i++)
	{
		give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, i));
		give(&carol, RELIABLE, packet_nth(&alice, RELIABLE, i));
	}
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 0));
	item = matrix_rtc_data_pop(bob.data, "t");
	g_assert_cmpstr(item->sender, ==, "alice");
	g_assert_true(item->reliable);
	g_assert_cmpuint(item->sequence, ==, 1);
	assert_next(&bob, "two");
	assert_next(&bob, "for bob");
	assert_next(&bob, "fast");
	assert_next(&bob, NULL);
	/* told once: the inbox was empty once */
	g_assert_cmpstr(bob.told->str, ==, "t ");
	/* carol was sent what is for bob, and does not take it */
	assert_next(&carol, "one");
	assert_next(&carol, "two");
	assert_next(&carol, NULL);
	g_assert_cmpuint(rejected(&carol), ==, 1);
	side_clear(&alice);
	side_clear(&bob);
	side_clear(&carol);
}

/* Lossy packets out of order, twice, and one lost. */
static void
test_window(void)
{
	Side alice;
	Side bob;
	MatrixRtcDataPeer peer;
	guint i;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	for (i = 0; i < 1200; i++)
	{
		say(&alice, FALSE, NULL, "x");
		packet_nth(&alice, LOSSY, i);
	}
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 0));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 3));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 1));
	g_assert_cmpuint(rejected(&bob), ==, 0);
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 1));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 3));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 0));
	g_assert_cmpuint(rejected(&bob), ==, 3);
	g_assert_true(matrix_rtc_data_get_peer(bob.data, "alice", &peer));
	g_assert_cmpfloat(peer.loss, ==, 0.25);
	/* across a word of the window, and across all of it */
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 130));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 3));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 130));
	g_assert_cmpuint(rejected(&bob), ==, 5);
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 2));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 66));
	g_assert_cmpuint(rejected(&bob), ==, 5);
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 1199));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 176));   /* the oldest still told apart */
	g_assert_cmpuint(rejected(&bob), ==, 5);
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 176));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 175));   /* too old to say */
	g_assert_cmpuint(rejected(&bob), ==, 7);
	side_clear(&alice);
	side_clear(&bob);
}

/* ── A hostile SFU ───────────────────────────────────────────────────── */

typedef void (*Tamper)(MatrixRtcLkData *packet);

static void
rename_sender(
	MatrixRtcLkData *packet
){
	g_free(packet->identity);
	packet->identity = g_strdup("carol");
}

static void
as_ourselves(
	MatrixRtcLkData *packet
){
	g_free(packet->identity);
	packet->identity = g_strdup("bob");
}

static void
no_sender(
	MatrixRtcLkData *packet
){
	g_clear_pointer(&packet->identity, g_free);
}

static void
flip(
	GBytes **bytes,
	gsize    at
){
	gsize len;
	guint8 *copy;

	copy = g_bytes_unref_to_data(g_steal_pointer(bytes), &len);
	copy[at % len] ^= 1;
	*bytes = g_bytes_new_take(copy, len);
}

static void
flip_value(
	MatrixRtcLkData *packet
){
	flip(&packet->value, 3);
}

static void
flip_tag(
	MatrixRtcLkData *packet
){
	flip(&packet->value, g_bytes_get_size(packet->value) - 1);
}

static void
flip_iv(
	MatrixRtcLkData *packet
){
	flip(&packet->iv, 0);
}

static void
short_value(
	MatrixRtcLkData *packet
){
	g_bytes_unref(packet->value);
	packet->value = g_bytes_new("short", 5);
}

static void
wrong_index(
	MatrixRtcLkData *packet
){
	packet->key_index = 256;
}

static void
not_gcm(
	MatrixRtcLkData *packet
){
	packet->encryption = MATRIX_RTC_LK_ENCRYPTION_NONE;
}

/* In clear, as LiveKit's own clients would still take it. */
static void
in_clear(
	MatrixRtcLkData *packet
){
	guint8 nonce[10] = { 1, 0, 0, 0, 0, 0, 0, 0, 0, 9 };

	g_clear_pointer(&packet->value, g_bytes_unref);
	g_clear_pointer(&packet->iv, g_bytes_unref);
	packet->user = matrix_rtc_lk_user_new();
	packet->user->payload = g_bytes_new("forged", 6);
	packet->user->topic = g_strdup("t");
	packet->user->identity = g_strdup("alice");
	packet->user->nonce = g_bytes_new(nonce, sizeof nonce);
}

/* Seals a user packet of our own making with alice's key. */
static void
reseal(
	MatrixRtcLkData *packet,
	MatrixRtcLkUser *user
){
	g_autoptr(MatrixRtcKeyring) keyring = NULL;
	g_autoptr(GBytes) raw = NULL;
	g_autoptr(GBytes) plain = NULL;
	guint8 bytes[16];
	guint8 key[16];
	guint8 *cipher;
	gsize len;
	const guint8 *in;

	memset(bytes, 'a', sizeof bytes);
	raw = g_bytes_new(bytes, sizeof bytes);
	keyring = matrix_rtc_keyring_new();
	g_assert_true(matrix_rtc_keyring_set_key(keyring, "alice", 0, raw, NULL));
	g_assert_true(matrix_rtc_keyring_copy_frame_key_internal(keyring, "alice", 0, key));
	plain = matrix_rtc_lk_payload_encode(user);
	in = g_bytes_get_data(plain, &len);
	cipher = g_malloc(len + 16);
	g_assert_true(matrix_rtc_aes_gcm_encrypt(key, sizeof key, g_bytes_get_data(packet->iv, NULL), 12, NULL, 0, in, len,
	                                         cipher, cipher + len));
	g_bytes_unref(packet->value);
	packet->value = g_bytes_new_take(cipher, len + 16);
}

static MatrixRtcLkUser *
crafted(
	guint8 version,
	guint8 stream,
	guint8 sequence
){
	MatrixRtcLkUser *user;
	guint8 nonce[10] = { 0 };

	nonce[0] = version;
	nonce[1] = stream;
	nonce[9] = sequence;
	user = matrix_rtc_lk_user_new();
	user->payload = g_bytes_new("crafted", 7);
	user->topic = g_strdup("t");
	user->identity = g_strdup("alice");
	user->nonce = g_bytes_new(nonce, sizeof nonce);
	return user;
}

/* Right in every way: the ones below are each this one with a fault. */
static void
sealed_right(
	MatrixRtcLkData *packet
){
	g_autoptr(MatrixRtcLkUser) user = crafted(1, 0, 9);

	reseal(packet, user);
}

static void
sealed_without_nonce(
	MatrixRtcLkData *packet
){
	g_autoptr(MatrixRtcLkUser) user = crafted(1, 0, 9);

	g_clear_pointer(&user->nonce, g_bytes_unref);
	reseal(packet, user);
}

static void
sealed_other_version(
	MatrixRtcLkData *packet
){
	g_autoptr(MatrixRtcLkUser) user = crafted(2, 0, 9);

	reseal(packet, user);
}

static void
sealed_lossy(
	MatrixRtcLkData *packet
){
	g_autoptr(MatrixRtcLkUser) user = crafted(1, 1, 9);

	reseal(packet, user);
}

static void
sealed_no_stream(
	MatrixRtcLkData *packet
){
	g_autoptr(MatrixRtcLkUser) user = crafted(1, 3, 9);

	reseal(packet, user);
}

static void
sealed_zero(
	MatrixRtcLkData *packet
){
	g_autoptr(MatrixRtcLkUser) user = crafted(1, 0, 0);

	reseal(packet, user);
}

static void
sealed_for_carol(
	MatrixRtcLkData *packet
){
	g_autoptr(MatrixRtcLkUser) user = crafted(1, 0, 9);

	user->destinations = g_ptr_array_new_with_free_func(g_free);
	g_ptr_array_add(user->destinations, g_strdup("carol"));
	reseal(packet, user);
}

static void
sealed_by_carol(
	MatrixRtcLkData *packet
){
	g_autoptr(MatrixRtcLkUser) user = crafted(1, 0, 9);

	g_free(user->identity);
	user->identity = g_strdup("carol");
	reseal(packet, user);
}

static GBytes *
tampered(
	GBytes *packet,
	Tamper  tamper
){
	g_autoptr(MatrixRtcLkData) data = NULL;
	gsize len;
	const guint8 *bytes;

	bytes = g_bytes_get_data(packet, &len);
	data = matrix_rtc_lk_data_decode(bytes, len, NULL);
	g_assert_nonnull(data);
	/* the SFU reads who and how, and nothing of what */
	g_assert_null(data->user);
	tamper(data);
	return matrix_rtc_lk_data_encode(data);
}

static void
test_hostile(void)
{
	static const Tamper tampers[] = {
		rename_sender, as_ourselves, no_sender, flip_value, flip_tag, flip_iv, short_value, wrong_index, not_gcm,
		in_clear, sealed_without_nonce, sealed_other_version, sealed_lossy, sealed_no_stream, sealed_zero,
		sealed_for_carol, sealed_by_carol
	};
	g_autoptr(GBytes) right = NULL;
	Side alice;
	Side bob;
	GBytes *packet;
	guint i;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	say(&alice, TRUE, NULL, "secret");
	packet = packet_nth(&alice, RELIABLE, 0);
	/* nothing of it in clear, not even the topic's length or the name's */
	g_assert_null(memmem(g_bytes_get_data(packet, NULL), g_bytes_get_size(packet), "secret", 6));
	for (i = 0; i < G_N_ELEMENTS(tampers); i++)
	{
		g_autoptr(GBytes) bad = NULL;

		bad = tampered(packet, tampers[i]);
		give(&bob, RELIABLE, bad);
		assert_next(&bob, NULL);
		g_assert_cmpuint(rejected(&bob), ==, i + 1);
	}
	/* on the other channel */
	give(&bob, LOSSY, packet);
	assert_next(&bob, NULL);
	/* the packet itself, once */
	give(&bob, RELIABLE, packet);
	assert_next(&bob, "secret");
	give(&bob, RELIABLE, packet);
	assert_next(&bob, NULL);
	g_assert_cmpuint(rejected(&bob), ==, G_N_ELEMENTS(tampers) + 2);
	/* and what the crafted ones were built on is good */
	right = tampered(packet, sealed_right);
	give(&bob, RELIABLE, right);
	assert_next(&bob, "crafted");
	/* garbage */
	matrix_rtc_data_receive(bob.data, RELIABLE, (const guint8 *)"\xff\xff", 2);
	g_assert_cmpuint(rejected(&bob), ==, G_N_ELEMENTS(tampers) + 3);
	/* a sealed packet in a session that seals nothing */
	{
		Side open;

		side_init(&open, "bob", FALSE);
		give(&open, RELIABLE, packet);
		assert_next(&open, NULL);
		g_assert_cmpuint(rejected(&open), ==, 1);
		side_clear(&open);
	}
	side_clear(&alice);
	side_clear(&bob);
}

/* ── Keys and members ────────────────────────────────────────────────── */

/* A key given up: good for a little, then no more, and a new key at an old
 * index forgets the numbers of the one before. */
static void
test_rotation(void)
{
	Side alice;
	Side bob;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	say(&alice, TRUE, NULL, "a");
	packet_nth(&alice, RELIABLE, 0);
	say(&alice, FALSE, NULL, "late");
	packet_nth(&alice, LOSSY, 0);
	set_key(&alice, "alice", 1, 'n');
	matrix_rtc_keyring_set_send_index(alice.keyring, "alice", 1);
	say(&alice, TRUE, NULL, "b");
	packet_nth(&alice, RELIABLE, 1);
	set_key(&bob, "alice", 1, 'n');
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 0));
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 1));
	/* a moment later: still on its way */
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 0));
	assert_next(&bob, "a");
	assert_next(&bob, "b");
	assert_next(&bob, "late");
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 0));
	assert_next(&bob, NULL);
	side_clear(&alice);

	/* somebody who comes back under the same name with a new key */
	side_init(&alice, "alice", TRUE);
	set_key(&alice, "alice", 1, 'm');
	set_key(&bob, "alice", 1, 'm');
	matrix_rtc_keyring_set_send_index(alice.keyring, "alice", 1);
	say(&alice, TRUE, NULL, "again");
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 0));
	assert_next(&bob, "again");
	side_clear(&alice);
	side_clear(&bob);
}

/* An old key long after: whoever left with it cannot speak with it. */
static void
test_old_key(void)
{
	Side alice;
	Side bob;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	say(&alice, FALSE, NULL, "old");
	packet_nth(&alice, LOSSY, 0);
	set_key(&alice, "alice", 1, 'n');
	set_key(&bob, "alice", 1, 'n');
	matrix_rtc_keyring_set_send_index(alice.keyring, "alice", 1);
	say(&alice, FALSE, NULL, "new");
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 1));
	assert_next(&bob, "new");
	g_usleep((MATRIX_RTC_DATA_OLD_KEY_MS + 200) * 1000);
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 0));
	assert_next(&bob, NULL);
	g_assert_cmpuint(rejected(&bob), ==, 1);
	side_clear(&alice);
	side_clear(&bob);
}

/* Reliable packets that come before their key, or before their sender's
 * membership, wait, in order; lossy ones do not. */
static void
test_held(void)
{
	static const gchar * const without[] = { "carol", NULL };
	static const gchar * const with[] = { "carol", "alice", NULL };
	Side alice;
	Side bob;
	MatrixRtcDataTotals totals;
	guint i;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	set_key(&alice, "alice", 1, 'n');
	matrix_rtc_keyring_set_send_index(alice.keyring, "alice", 1);
	say(&alice, TRUE, NULL, "one");
	say(&alice, FALSE, NULL, "lossy");
	packet_nth(&alice, RELIABLE, 0);
	packet_nth(&alice, LOSSY, 0);
	/* the next with a key bob does have: it may not overtake */
	matrix_rtc_keyring_set_send_index(alice.keyring, "alice", 0);
	say(&alice, TRUE, NULL, "two");
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 0));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 0));
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 1));
	assert_next(&bob, NULL);
	matrix_rtc_data_get_totals(bob.data, &totals);
	g_assert_cmpuint(totals.undecryptable, ==, 1);
	set_key(&bob, "alice", 1, 'n');
	matrix_rtc_data_wake(bob.data);
	assert_next(&bob, "one");
	assert_next(&bob, "two");
	g_assert_cmpstr(bob.told->str, ==, "t ");

	/* no member: nothing is taken, until she is one */
	matrix_rtc_data_set_members(bob.data, without);
	say(&alice, TRUE, NULL, "three");
	say(&alice, FALSE, NULL, "four");
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 2));
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 1));
	matrix_rtc_data_wake(bob.data);
	assert_next(&bob, NULL);
	matrix_rtc_data_set_members(bob.data, with);
	assert_next(&bob, "three");
	assert_next(&bob, NULL);

	/* only so much waits */
	matrix_rtc_data_set_members(bob.data, without);
	for (i = 0; i < 200; i++)
	{
		say(&alice, TRUE, NULL, "m");
		give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 3 + i));
	}
	matrix_rtc_data_set_members(bob.data, with);
	for (i = 0; i < 128; i++)
		assert_next(&bob, "m");
	assert_next(&bob, NULL);
	side_clear(&alice);
	side_clear(&bob);
}

/* ── Queues ──────────────────────────────────────────────────────────── */

static void
test_queues(void)
{
	Side alice;
	Side bob;
	g_autoptr(GBytes) big = NULL;
	g_autoptr(GBytes) small = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree guint8 *zeros = NULL;
	MatrixRtcDataTotals totals;
	guint i;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	zeros = g_malloc0(MATRIX_RTC_DATA_MAX_RELIABLE + 1);
	big = g_bytes_new(zeros, MATRIX_RTC_DATA_MAX_RELIABLE + 1);
	g_assert_false(matrix_rtc_data_send(alice.data, TRUE, "t", NULL, big, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);
	small = g_bytes_new(zeros, MATRIX_RTC_DATA_MAX_LOSSY + 1);
	g_assert_false(matrix_rtc_data_send(alice.data, FALSE, "t", NULL, small, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);

	/* a channel that takes nothing: the newest lossy messages are kept,
	 * the reliable ones are refused in time */
	alice.blocked = TRUE;
	for (i = 0; i < 100; i++)
	{
		g_autofree gchar *text = g_strdup_printf("%u", i);

		say(&alice, FALSE, NULL, text);
	}
	matrix_rtc_data_get_totals(alice.data, &totals);
	g_assert_cmpuint(totals.dropped, ==, 36);
	for (i = 0; i < 1024; i++)
		say(&alice, TRUE, NULL, "r");
	g_clear_pointer(&small, g_bytes_unref);
	small = g_bytes_new("r", 1);
	g_assert_false(matrix_rtc_data_send(alice.data, TRUE, "t", NULL, small, &error));
	g_assert_error(error, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK);
	g_clear_error(&error);
	g_mutex_lock(&alice.lock);
	alice.blocked = FALSE;
	g_mutex_unlock(&alice.lock);
	matrix_rtc_data_wake(alice.data);
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 0));
	assert_next(&bob, "36");
	packet_nth(&alice, LOSSY, 63);
	packet_nth(&alice, RELIABLE, 1023);

	/* a connection that breaks: the reliable message goes out on the next
	 * one, a lossy one said meanwhile does not */
	g_mutex_lock(&alice.lock);
	alice.broken = TRUE;
	g_mutex_unlock(&alice.lock);
	say(&alice, TRUE, NULL, "kept");
	matrix_rtc_data_set_wire(alice.data, NULL, NULL);
	say(&alice, FALSE, NULL, "gone");
	alice.broken = FALSE;
	matrix_rtc_data_set_wire(alice.data, &wire, &alice);
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 1024));
	assert_next(&bob, "kept");
	say(&alice, FALSE, NULL, "fresh");
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 64));
	assert_next(&bob, "fresh");

	/* no topic of that name here */
	matrix_rtc_data_close(bob.data, "t");
	say(&alice, TRUE, NULL, "nobody");
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 1025));
	matrix_rtc_data_get_totals(bob.data, &totals);
	g_assert_cmpuint(totals.dropped, ==, 1);

	/* stopped: nothing hangs and nothing is taken */
	matrix_rtc_data_stop(alice.data);
	g_assert_false(matrix_rtc_data_send(alice.data, TRUE, "t", NULL, small, NULL));
	side_clear(&alice);
	side_clear(&bob);
}

/* Without a key to send with, a reliable message waits for one. */
static void
test_key_to_send(void)
{
	Side alice;
	Side bob;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	matrix_rtc_keyring_remove_participant(alice.keyring, "alice");
	say(&alice, TRUE, NULL, "early");
	g_usleep(20000);
	set_key(&alice, "alice", 0, 'a');
	matrix_rtc_keyring_set_send_index(alice.keyring, "alice", 0);
	matrix_rtc_data_wake(alice.data);
	give(&bob, RELIABLE, packet_nth(&alice, RELIABLE, 0));
	assert_next(&bob, "early");
	side_clear(&alice);
	side_clear(&bob);
}

/* A ping there, a pong back, and what they say about the way. */
static void
test_ping(void)
{
	Side alice;
	Side bob;
	MatrixRtcDataPeer peer;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	g_assert_false(matrix_rtc_data_get_peer(alice.data, "bob", &peer));
	matrix_rtc_data_set_ping(alice.data, 20);
	packet_nth(&alice, LOSSY, 2);   /* they go on */
	give(&bob, LOSSY, packet_nth(&alice, LOSSY, 2));
	give(&alice, LOSSY, packet_nth(&bob, LOSSY, 0));
	g_assert_true(matrix_rtc_data_get_peer(alice.data, "bob", &peer));
	g_assert_cmpint(peer.rtt, >=, 0);
	g_assert_cmpint(peer.rtt, <, 5 * G_USEC_PER_SEC);
	/* one machine, one clock */
	g_assert_cmpint(ABS(peer.offset), <=, peer.rtt / 2 + 1);
	g_assert_cmpint(peer.last_pong, >, 0);
	assert_next(&alice, NULL);
	assert_next(&bob, NULL);
	side_clear(&alice);
	side_clear(&bob);
}

/* Random bytes and damaged packets, straight into the engine. */
static void
test_fuzz(void)
{
	Side alice;
	Side bob;
	GBytes *packet;
	GRand *rand;
	guint i;
	gsize len;

	side_init(&alice, "alice", TRUE);
	side_init(&bob, "bob", TRUE);
	say(&alice, TRUE, NULL, "seed");
	packet = packet_nth(&alice, RELIABLE, 0);
	len = g_bytes_get_size(packet);
	rand = g_rand_new_with_seed(1071);
	for (i = 0; i < 20000; i++)
	{
		g_autofree guint8 *copy = NULL;
		guint k;

		copy = g_memdup2(g_bytes_get_data(packet, NULL), len);
		for (k = 0; k < 1 + i % 4; k++)
			copy[g_rand_int_range(rand, 0, (gint32)len)] ^= (guint8)g_rand_int_range(rand, 1, 256);
		matrix_rtc_data_receive(bob.data, i % 2, copy, i % 3 == 0 ? (gsize)g_rand_int_range(rand, 0, (gint32)len) : len);
	}
	g_rand_free(rand);
	/* the SFU may damage what is outside the seal; nothing comes out that
	 * alice did not say */
	for (;;)
	{
		g_autoptr(MatrixRtcDataMessage) item = matrix_rtc_data_pop(bob.data, "t");

		if (item == NULL)
			break;
		g_assert_cmpmem(g_bytes_get_data(item->payload, NULL), g_bytes_get_size(item->payload), "seed", 4);
	}
	side_clear(&alice);
	side_clear(&bob);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);
	g_test_add_data_func("/rtc/data/exchange/encrypted", GINT_TO_POINTER(TRUE), test_exchange);
	g_test_add_data_func("/rtc/data/exchange/clear", GINT_TO_POINTER(FALSE), test_exchange);
	g_test_add_func("/rtc/data/window", test_window);
	g_test_add_func("/rtc/data/hostile-sfu", test_hostile);
	g_test_add_func("/rtc/data/rotation", test_rotation);
	g_test_add_func("/rtc/data/old-key", test_old_key);
	g_test_add_func("/rtc/data/held", test_held);
	g_test_add_func("/rtc/data/queues", test_queues);
	g_test_add_func("/rtc/data/key-to-send", test_key_to_send);
	g_test_add_func("/rtc/data/ping", test_ping);
	g_test_add_func("/rtc/data/fuzz", test_fuzz);
	return g_test_run();
}
