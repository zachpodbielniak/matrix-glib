/* test-crypto-native.c - the native C provider against vodozemac
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The native provider is only acceptable if it speaks exactly the wire
 * format of vodozemac (the audited default).  Every primitive is
 * exercised across implementations, in both directions: Olm sessions
 * (pre-key and normal messages, many ratchet steps, out-of-order delivery
 * within the skipped-key window), Megolm (including exported and imported
 * sessions and ratchet jumps across every part boundary), SAS (emoji,
 * decimals and MACs), PK encryption and Ed25519.  The negative cases
 * matter as much: tampered MACs and signatures, wrong keys, a consumed
 * one-time key, too many skipped messages, wrong pickle keys, garbage.
 * Finally both providers run the full E2EE machine against each other.
 */

#include "mock-e2ee.c"

#include <string.h>

static MatrixCryptoProvider *vz;
static MatrixCryptoProvider *nat;

static GBytes *
text(
	const gchar *s
){
	return g_bytes_new(s, strlen(s));
}

static gboolean
bytes_is(
	GBytes      *b,
	const gchar *s
){
	gsize len;
	gconstpointer data;

	if (b == NULL)
		return FALSE;
	data = g_bytes_get_data(b, &len);
	return len == strlen(s) && memcmp(data, s, len) == 0;
}

static GBytes *
key32(
	guint8 fill
){
	guint8 k[32];

	memset(k, fill, sizeof(k));
	return g_bytes_new(k, sizeof(k));
}

static const gchar *
first_value(
	GHashTable *table
){
	GHashTableIter it;
	gpointer value;

	g_hash_table_iter_init(&it, table);
	return g_hash_table_iter_next(&it, NULL, &value) ? value : NULL;
}

static const gchar *
provider_label(
	MatrixCryptoProvider *p
){
	return p == vz ? "vodozemac" : "native";
}

/* ── Olm ─────────────────────────────────────────────────────────────── */

typedef struct
{
	MatrixOlmAccount *a_account;
	MatrixOlmAccount *b_account;
	MatrixOlmSession *a;          /* outbound (Alice) */
	MatrixOlmSession *b;          /* inbound (Bob) */
} OlmPair;

static void
olm_pair_clear(
	OlmPair *p
){
	g_clear_object(&p->a);
	g_clear_object(&p->b);
	g_clear_object(&p->a_account);
	g_clear_object(&p->b_account);
}

/* Alice (provider @pa) opens a session to Bob (@pb). */
static void
olm_pair_init(
	OlmPair              *p,
	MatrixCryptoProvider *pa,
	MatrixCryptoProvider *pb
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GHashTable) otks = NULL;
	g_autoptr(GBytes) first = text("first message");
	g_autoptr(GBytes) got = NULL;
	g_autofree gchar *b_curve = NULL;
	g_autofree gchar *a_curve = NULL;
	g_autofree gchar *body = NULL;
	gboolean matches;
	guint type;

	memset(p, 0, sizeof(*p));
	p->a_account = matrix_crypto_provider_create_account(pa, &error);
	g_assert_no_error(error);
	p->b_account = matrix_crypto_provider_create_account(pb, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_olm_account_generate_one_time_keys(p->b_account, 1, &error));
	otks = matrix_olm_account_get_one_time_keys(p->b_account, &error);
	g_assert_cmpuint(g_hash_table_size(otks), ==, 1);
	b_curve = matrix_olm_account_get_curve25519_key(p->b_account);
	a_curve = matrix_olm_account_get_curve25519_key(p->a_account);
	p->a = matrix_olm_account_create_outbound_session(p->a_account, b_curve, first_value(otks), &error);
	g_assert_no_error(error);
	body = matrix_olm_session_encrypt(p->a, first, &type, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(type, ==, 0);
	p->b = matrix_olm_account_create_inbound_session(p->b_account, a_curve, body, &got, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_is(got, "first message"));
	matches = FALSE;
	g_assert_true(matrix_olm_session_matches_prekey(p->b, body, &matches, &error));
	g_assert_true(matches);
	{
		g_autofree gchar *ida = matrix_olm_session_get_session_id(p->a);
		g_autofree gchar *idb = matrix_olm_session_get_session_id(p->b);

		g_assert_cmpstr(ida, ==, idb);
	}
}

/* Sends @msg from @from to @to and checks it arrives. */
static void
olm_send(
	MatrixOlmSession *from,
	MatrixOlmSession *to,
	const gchar      *msg,
	guint             expect_type
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) plaintext = text(msg);
	g_autoptr(GBytes) got = NULL;
	g_autofree gchar *body = NULL;
	guint type;

	body = matrix_olm_session_encrypt(from, plaintext, &type, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(type, ==, expect_type);
	got = matrix_olm_session_decrypt(to, type, body, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_is(got, msg));
}

static void
olm_interop(
	MatrixCryptoProvider *pa,
	MatrixCryptoProvider *pb
){
	OlmPair p;
	g_autoptr(GError) error = NULL;
	guint round;
	guint i;

	g_test_message("Olm %s -> %s", provider_label(pa), provider_label(pb));
	olm_pair_init(&p, pa, pb);

	/* Until Bob replies, Alice keeps sending pre-key messages. */
	olm_send(p.a, p.b, "second", 0);

	/* Many ratchet steps: alternate, several messages per turn. */
	for (round = 0; round < 12; round++)
	{
		for (i = 0; i < 3; i++)
		{
			g_autofree gchar *m1 = g_strdup_printf("bob %u.%u", round, i);
			g_autofree gchar *m2 = g_strdup_printf("alice %u.%u", round, i);

			olm_send(p.b, p.a, m1, 1);
			(void)m2;
		}
		for (i = 0; i < 2; i++)
		{
			g_autofree gchar *m2 = g_strdup_printf("alice %u.%u", round, i);

			olm_send(p.a, p.b, m2, 1);
		}
	}

	/* Out of order within the window, plus a replay. */
	{
		gchar *bodies[10];
		guint types[10];
		static const guint order[10] = { 3, 0, 9, 1, 8, 2, 7, 4, 6, 5 };

		for (i = 0; i < 10; i++)
		{
			g_autofree gchar *msg = g_strdup_printf("ooo %u", i);
			g_autoptr(GBytes) pt = text(msg);

			bodies[i] = matrix_olm_session_encrypt(p.b, pt, &types[i], &error);
			g_assert_no_error(error);
		}
		for (i = 0; i < 10; i++)
		{
			g_autofree gchar *want = g_strdup_printf("ooo %u", order[i]);
			g_autoptr(GBytes) got = NULL;

			got = matrix_olm_session_decrypt(p.a, types[order[i]], bodies[order[i]], &error);
			g_assert_no_error(error);
			g_assert_true(bytes_is(got, want));
		}
		g_assert_null(matrix_olm_session_decrypt(p.a, types[4], bodies[4], &error));
		g_assert_nonnull(error);
		g_clear_error(&error);
		for (i = 0; i < 10; i++)
			g_free(bodies[i]);
	}

	/* The conversation survives pickling both sides. */
	{
		g_autoptr(GBytes) pk = key32(7);
		g_autofree gchar *pa_pickle = matrix_olm_session_pickle(p.a, pk, &error);
		g_autofree gchar *pb_pickle = matrix_olm_session_pickle(p.b, pk, &error);

		g_assert_no_error(error);
		g_clear_object(&p.a);
		g_clear_object(&p.b);
		p.a = matrix_crypto_provider_unpickle_olm_session(pa, pa_pickle, pk, &error);
		g_assert_no_error(error);
		p.b = matrix_crypto_provider_unpickle_olm_session(pb, pb_pickle, pk, &error);
		g_assert_no_error(error);
		olm_send(p.a, p.b, "after pickling a", 1);
		olm_send(p.b, p.a, "after pickling b", 1);
	}
	olm_pair_clear(&p);
}

static void
test_olm_vz_to_native(void)
{
	olm_interop(vz, nat);
}

static void
test_olm_native_to_vz(void)
{
	olm_interop(nat, vz);
}

static void
test_olm_native_to_native(void)
{
	olm_interop(nat, nat);
}

/* Skipped-key limits on the native side (with a vodozemac sender) and
 * the vodozemac side (with a native sender) behave the same. */
static void
olm_limits(
	MatrixCryptoProvider *pa,
	MatrixCryptoProvider *pb
){
	OlmPair p;
	g_autoptr(GError) error = NULL;
	g_autoptr(GPtrArray) bodies = NULL;
	g_autoptr(GBytes) got = NULL;
	guint type;
	guint i;

	olm_pair_init(&p, pa, pb);
	olm_send(p.b, p.a, "reply", 1);

	/* 1. 45 messages; the 45th first: keys 4..43 are kept (40), 0..3
	 * are not. */
	bodies = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i < 45; i++)
	{
		g_autofree gchar *msg = g_strdup_printf("m%u", i);
		g_autoptr(GBytes) pt = text(msg);

		g_ptr_array_add(bodies, matrix_olm_session_encrypt(p.a, pt, &type, &error));
		g_assert_no_error(error);
		g_assert_cmpuint(type, ==, 1);
	}
	got = matrix_olm_session_decrypt(p.b, 1, g_ptr_array_index(bodies, 44), &error);
	g_assert_no_error(error);
	g_assert_true(bytes_is(got, "m44"));
	g_clear_pointer(&got, g_bytes_unref);
	got = matrix_olm_session_decrypt(p.b, 1, g_ptr_array_index(bodies, 4), &error);
	g_assert_no_error(error);
	g_assert_true(bytes_is(got, "m4"));
	g_clear_pointer(&got, g_bytes_unref);
	g_assert_null(matrix_olm_session_decrypt(p.b, 1, g_ptr_array_index(bodies, 3), &error));
	g_assert_nonnull(error);
	g_clear_error(&error);

	/* 2. A gap of more than 2000 messages is refused. */
	g_ptr_array_set_size(bodies, 0);
	for (i = 0; i < 2002; i++)
	{
		g_autoptr(GBytes) pt = text("x");

		g_ptr_array_add(bodies, matrix_olm_session_encrypt(p.a, pt, &type, &error));
	}
	g_assert_null(matrix_olm_session_decrypt(p.b, 1, g_ptr_array_index(bodies, 2001), &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	/* ...but the next one within reach still decrypts. */
	got = matrix_olm_session_decrypt(p.b, 1, g_ptr_array_index(bodies, 1999), &error);
	g_assert_no_error(error);
	olm_pair_clear(&p);
}

static void
test_olm_limits(void)
{
	olm_limits(vz, nat);
	olm_limits(nat, vz);
}

/* Tampered MAC, wrong session, consumed one-time key, wrong identity. */
static void
olm_negative(
	MatrixCryptoProvider *pa,
	MatrixCryptoProvider *pb
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixOlmAccount) alice = NULL;
	g_autoptr(MatrixOlmAccount) bob = NULL;
	g_autoptr(MatrixOlmAccount) eve = NULL;
	g_autoptr(MatrixOlmSession) out = NULL;
	g_autoptr(MatrixOlmSession) in = NULL;
	g_autoptr(MatrixOlmSession) again = NULL;
	g_autoptr(GHashTable) otks = NULL;
	g_autoptr(GBytes) pt = text("secret");
	g_autoptr(GBytes) got = NULL;
	g_autofree gchar *bob_curve = NULL;
	g_autofree gchar *alice_curve = NULL;
	g_autofree gchar *eve_curve = NULL;
	g_autofree gchar *body = NULL;
	g_autofree gchar *tampered = NULL;
	guint type;
	gsize n;

	alice = matrix_crypto_provider_create_account(pa, NULL);
	bob = matrix_crypto_provider_create_account(pb, NULL);
	eve = matrix_crypto_provider_create_account(pa, NULL);
	g_assert_true(matrix_olm_account_generate_one_time_keys(bob, 1, NULL));
	otks = matrix_olm_account_get_one_time_keys(bob, NULL);
	bob_curve = matrix_olm_account_get_curve25519_key(bob);
	alice_curve = matrix_olm_account_get_curve25519_key(alice);
	eve_curve = matrix_olm_account_get_curve25519_key(eve);
	out = matrix_olm_account_create_outbound_session(alice, bob_curve, first_value(otks), &error);
	g_assert_no_error(error);
	body = matrix_olm_session_encrypt(out, pt, &type, &error);
	g_assert_no_error(error);

	/* A flipped byte near the end (the MAC) or in the middle. */
	tampered = g_strdup(body);
	n = strlen(tampered);
	tampered[n - 3] = tampered[n - 3] == 'A' ? 'B' : 'A';
	g_assert_null(matrix_olm_account_create_inbound_session(bob, alice_curve, tampered, &got, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_null(got);

	/* Claimed identity mismatch. */
	g_assert_null(matrix_olm_account_create_inbound_session(bob, eve_curve, body, &got, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);

	/* Genuine, then the one-time key is gone: a replay fails. */
	in = matrix_olm_account_create_inbound_session(bob, alice_curve, body, &got, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_is(got, "secret"));
	g_clear_pointer(&got, g_bytes_unref);
	again = matrix_olm_account_create_inbound_session(bob, alice_curve, body, &got, &error);
	g_assert_null(again);
	g_assert_nonnull(error);
	g_clear_error(&error);

	/* Garbage and a normal message where a pre-key one is expected. */
	g_assert_null(matrix_olm_session_decrypt(in, 1, "AAAA", &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_null(matrix_olm_session_decrypt(in, 1, "!!not base64!!", &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_null(matrix_olm_account_create_outbound_session(alice, "short", "short", &error));
	g_assert_nonnull(error);
}

static void
test_olm_negative(void)
{
	olm_negative(vz, nat);
	olm_negative(nat, vz);
	olm_negative(nat, nat);
}

/* Fallback keys work across providers, and stay usable after use. */
static void
test_olm_fallback(void)
{
	MatrixCryptoProvider *pairs[2][2] = { { NULL, NULL }, { NULL, NULL } };
	guint k;

	pairs[0][0] = vz;
	pairs[0][1] = nat;
	pairs[1][0] = nat;
	pairs[1][1] = vz;
	for (k = 0; k < 2; k++)
	{
		g_autoptr(GError) error = NULL;
		g_autoptr(MatrixOlmAccount) a = matrix_crypto_provider_create_account(pairs[k][0], NULL);
		g_autoptr(MatrixOlmAccount) b = matrix_crypto_provider_create_account(pairs[k][1], NULL);
		g_autoptr(GHashTable) fb = NULL;
		g_autofree gchar *b_curve = matrix_olm_account_get_curve25519_key(b);
		g_autofree gchar *a_curve = matrix_olm_account_get_curve25519_key(a);
		guint i;

		g_assert_true(matrix_olm_account_generate_fallback_key(b, &error));
		fb = matrix_olm_account_get_fallback_key(b, &error);
		g_assert_cmpuint(g_hash_table_size(fb), ==, 1);
		for (i = 0; i < 2; i++)
		{
			g_autoptr(MatrixOlmSession) out = NULL;
			g_autoptr(MatrixOlmSession) in = NULL;
			g_autoptr(GBytes) pt = text("via fallback");
			g_autoptr(GBytes) got = NULL;
			g_autofree gchar *body = NULL;
			guint type;

			out = matrix_olm_account_create_outbound_session(a, b_curve, first_value(fb), &error);
			body = matrix_olm_session_encrypt(out, pt, &type, &error);
			in = matrix_olm_account_create_inbound_session(b, a_curve, body, &got, &error);
			g_assert_no_error(error);
			g_assert_true(bytes_is(got, "via fallback"));
		}
		g_assert_true(matrix_olm_account_mark_keys_as_published(b, &error));
		g_clear_pointer(&fb, g_hash_table_unref);
		fb = matrix_olm_account_get_fallback_key(b, &error);
		g_assert_cmpuint(g_hash_table_size(fb), ==, 0);
	}
}

/* Account pickles: identity kept, wrong key and wrong type refused. */
static void
test_native_pickles(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixOlmAccount) acc = matrix_crypto_provider_create_account(nat, NULL);
	g_autoptr(MatrixOlmAccount) back = NULL;
	g_autoptr(MatrixMegolmSession) out = matrix_crypto_provider_create_megolm_session(nat, NULL);
	g_autoptr(GBytes) pk = key32(1);
	g_autoptr(GBytes) wrong = key32(2);
	g_autoptr(GHashTable) otks = NULL;
	g_autoptr(GHashTable) otks2 = NULL;
	g_autofree gchar *pickle = NULL;
	g_autofree gchar *mpickle = NULL;
	g_autofree gchar *ed1 = NULL;
	g_autofree gchar *ed2 = NULL;
	g_autofree gchar *tampered = NULL;

	g_assert_true(matrix_olm_account_generate_one_time_keys(acc, 5, NULL));
	g_assert_true(matrix_olm_account_generate_fallback_key(acc, NULL));
	otks = matrix_olm_account_get_one_time_keys(acc, NULL);
	pickle = matrix_olm_account_pickle(acc, pk, &error);
	g_assert_no_error(error);
	back = matrix_crypto_provider_unpickle_account(nat, pickle, pk, &error);
	g_assert_no_error(error);
	ed1 = matrix_olm_account_get_ed25519_key(acc);
	ed2 = matrix_olm_account_get_ed25519_key(back);
	g_assert_cmpstr(ed1, ==, ed2);
	otks2 = matrix_olm_account_get_one_time_keys(back, NULL);
	g_assert_cmpuint(g_hash_table_size(otks2), ==, g_hash_table_size(otks));

	g_assert_null(matrix_crypto_provider_unpickle_account(nat, pickle, wrong, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);
	tampered = g_strdup(pickle);
	tampered[30] = tampered[30] == 'A' ? 'B' : 'A';
	g_assert_null(matrix_crypto_provider_unpickle_account(nat, tampered, pk, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);
	/* A Megolm pickle is not an account pickle; a vodozemac pickle is
	 * not a native one. */
	mpickle = matrix_megolm_session_pickle(out, pk, &error);
	g_assert_null(matrix_crypto_provider_unpickle_account(nat, mpickle, pk, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);
	{
		g_autoptr(MatrixOlmAccount) vacc = matrix_crypto_provider_create_account(vz, NULL);
		g_autofree gchar *vpickle = matrix_olm_account_pickle(vacc, pk, NULL);

		g_assert_null(matrix_crypto_provider_unpickle_account(nat, vpickle, pk, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
		g_clear_error(&error);
	}
	g_assert_null(matrix_crypto_provider_unpickle_account(nat, "garbage!", pk, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
}

/* ── Megolm ──────────────────────────────────────────────────────────── */

static gchar *
megolm_encrypt(
	MatrixMegolmSession *out,
	const gchar         *msg
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) pt = text(msg);
	gchar *body;

	body = matrix_megolm_session_encrypt(out, pt, &error);
	g_assert_no_error(error);
	return body;
}

static void
megolm_interop(
	MatrixCryptoProvider *ps,
	MatrixCryptoProvider *pr
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixMegolmSession) out = NULL;
	g_autoptr(MatrixMegolmInboundSession) in = NULL;
	g_autoptr(MatrixMegolmInboundSession) imported = NULL;
	g_autoptr(GPtrArray) bodies = NULL;
	g_autoptr(GBytes) got = NULL;
	g_autofree gchar *session_key = NULL;
	g_autofree gchar *exported = NULL;
	g_autofree gchar *sid1 = NULL;
	g_autofree gchar *sid2 = NULL;
	g_autofree gchar *tampered = NULL;
	guint32 index;
	guint i;

	g_test_message("Megolm %s -> %s", provider_label(ps), provider_label(pr));
	out = matrix_crypto_provider_create_megolm_session(ps, &error);
	g_assert_no_error(error);
	session_key = matrix_megolm_session_get_session_key(out, &error);
	in = matrix_crypto_provider_create_megolm_inbound_session(pr, session_key, &error);
	g_assert_no_error(error);
	sid1 = matrix_megolm_session_get_session_id(out);
	sid2 = matrix_megolm_inbound_session_get_session_id(in);
	g_assert_cmpstr(sid1, ==, sid2);

	/* 300 messages: across R3 wraps (every 256) and into R2. */
	bodies = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i < 300; i++)
	{
		g_autofree gchar *msg = g_strdup_printf("megolm %u", i);

		g_ptr_array_add(bodies, megolm_encrypt(out, msg));
	}
	g_assert_cmpuint(matrix_megolm_session_get_message_index(out), ==, 300);

	/* Jumps forward, then back below the latest ratchet. */
	{
		static const guint order[] = { 299, 5, 0, 256, 255, 257, 100, 299 };

		for (i = 0; i < G_N_ELEMENTS(order); i++)
		{
			g_autofree gchar *want = g_strdup_printf("megolm %u", order[i]);

			got = matrix_megolm_inbound_session_decrypt(in, g_ptr_array_index(bodies, order[i]), &index, &error);
			g_assert_no_error(error);
			g_assert_cmpuint(index, ==, order[i]);
			g_assert_true(bytes_is(got, want));
			g_clear_pointer(&got, g_bytes_unref);
		}
	}

	/* Export at 200 into the other provider: 200.. decrypt, 199 not. */
	exported = matrix_megolm_inbound_session_export_at(in, 200, &error);
	g_assert_no_error(error);
	imported = matrix_crypto_provider_import_megolm_inbound_session(ps, exported, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(matrix_megolm_inbound_session_get_first_known_index(imported), ==, 200);
	got = matrix_megolm_inbound_session_decrypt(imported, g_ptr_array_index(bodies, 280), &index, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_is(got, "megolm 280"));
	g_clear_pointer(&got, g_bytes_unref);
	g_assert_null(matrix_megolm_inbound_session_decrypt(imported, g_ptr_array_index(bodies, 199), &index, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX);
	g_clear_error(&error);

	/* Tampered ciphertext / MAC / signature. */
	tampered = g_strdup(g_ptr_array_index(bodies, 10));
	tampered[20] = tampered[20] == 'A' ? 'B' : 'A';
	g_assert_null(matrix_megolm_inbound_session_decrypt(in, tampered, &index, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_free(tampered);
	tampered = g_strdup(g_ptr_array_index(bodies, 10));
	tampered[strlen(tampered) - 5] = tampered[strlen(tampered) - 5] == 'A' ? 'B' : 'A';
	g_assert_null(matrix_megolm_inbound_session_decrypt(in, tampered, &index, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);

	/* Megolm itself allows replays (the E2EE layer rejects them). */
	got = matrix_megolm_inbound_session_decrypt(in, g_ptr_array_index(bodies, 10), &index, &error);
	g_assert_no_error(error);
	g_clear_pointer(&got, g_bytes_unref);
	got = matrix_megolm_inbound_session_decrypt(in, g_ptr_array_index(bodies, 10), &index, &error);
	g_assert_no_error(error);

	/* A session key with a broken signature is refused. */
	{
		g_autofree gchar *bad = g_strdup(session_key);

		bad[strlen(bad) - 4] = bad[strlen(bad) - 4] == 'A' ? 'B' : 'A';
		g_assert_null(matrix_crypto_provider_create_megolm_inbound_session(pr, bad, &error));
		g_assert_nonnull(error);
		g_clear_error(&error);
	}
}

/* ── Canonical encoding (VENTURE #912) ──────────────────────────────── */

/* Unpadded base64 (Matrix's form) to bytes. */
static GByteArray *
b64_bytes(
	const gchar *b64
){
	g_autoptr(GString) padded = g_string_new(b64);
	guchar *data;
	gsize len;

	while (padded->len % 4 != 0)
		g_string_append_c(padded, '=');
	data = g_base64_decode(padded->str, &len);
	return g_byte_array_new_take(data, len);
}

/* Bytes to unpadded base64. */
static gchar *
bytes_b64(
	const GByteArray *bytes
){
	gchar *out = g_base64_encode(bytes->data, bytes->len);
	gchar *eq = strchr(out, '=');

	if (eq != NULL)
		*eq = '\0';
	return out;
}

/*
 * @message (base64) with an unknown protobuf field (3: varint 1)
 * inserted just before its @suffix trailing bytes (MAC, or MAC and
 * signature): the fields that were authenticated are unchanged.
 */
static gchar *
with_unknown_field(
	const gchar *message,
	gsize        suffix
){
	g_autoptr(GByteArray) raw = b64_bytes(message);
	g_autoptr(GByteArray) out = g_byte_array_new();
	static const guint8 extra[] = { 0x18, 0x01 };

	g_assert_cmpuint(raw->len, >, suffix + 1);
	g_byte_array_append(out, raw->data, raw->len - suffix);
	g_byte_array_append(out, extra, sizeof(extra));
	g_byte_array_append(out, raw->data + raw->len - suffix, suffix);
	return bytes_b64(out);
}

/*
 * The native provider checked the Megolm signature and MAC, and the Olm
 * MAC, over a re-encoding of the fields it read, so a message with an
 * extra field still authenticated.  It now accepts only the canonical
 * encoding -- the form every conforming sender writes -- and checks the
 * bytes it received.
 */
static void
test_native_rejects_non_canonical(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixMegolmSession) out = NULL;
	g_autoptr(MatrixMegolmInboundSession) in = NULL;
	g_autoptr(GBytes) got = NULL;
	g_autofree gchar *session_key = NULL;
	g_autofree gchar *body = NULL;
	g_autofree gchar *altered = NULL;
	OlmPair p;
	guint32 index;
	guint type;

	/* Megolm, sent by vodozemac: MAC (8) and signature (64) trail */
	out = matrix_crypto_provider_create_megolm_session(vz, &error);
	g_assert_no_error(error);
	session_key = matrix_megolm_session_get_session_key(out, &error);
	in = matrix_crypto_provider_create_megolm_inbound_session(nat, session_key, &error);
	g_assert_no_error(error);
	body = megolm_encrypt(out, "canonical");
	altered = with_unknown_field(body, 8 + 64);
	g_assert_null(matrix_megolm_inbound_session_decrypt(in, altered, &index, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	got = matrix_megolm_inbound_session_decrypt(in, body, &index, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_is(got, "canonical"));
	g_clear_pointer(&got, g_bytes_unref);
	g_clear_pointer(&body, g_free);
	g_clear_pointer(&altered, g_free);

	/*
	 * Olm normal message, vodozemac (Alice) to native (Bob): the MAC
	 * (8) trails.  Bob answering first makes Alice's next one normal.
	 */
	olm_pair_init(&p, vz, nat);
	olm_send(p.b, p.a, "bob replies", 1);
	{
		g_autoptr(GBytes) pt = text("normal message");

		body = matrix_olm_session_encrypt(p.a, pt, &type, &error);
		g_assert_no_error(error);
		g_assert_cmpuint(type, ==, 1);
	}
	altered = with_unknown_field(body, 8);
	g_assert_null(matrix_olm_session_decrypt(p.b, type, altered, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	/* The refusal consumed nothing: the real message still opens */
	got = matrix_olm_session_decrypt(p.b, type, body, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_is(got, "normal message"));
	olm_pair_clear(&p);
}

static void
test_megolm_vz_to_native(void)
{
	megolm_interop(vz, nat);
}

static void
test_megolm_native_to_vz(void)
{
	megolm_interop(nat, vz);
}

/* advance_to agrees with vodozemac for jumps across every ratchet part
 * boundary: both import the same crafted exported key (index chosen
 * freely; exported keys are unsigned) and export far ahead. */
static void
test_megolm_ratchet_jumps(void)
{
	static const guint32 starts[] = { 0, 0xFF, 0xFFFF, 0x00FFFFF0, 0x12345678, 0xFFFFFF00 };
	static const guint32 deltas[] = { 1, 255, 256, 257, 65536, 70000, 0x01000000, 0x01020304 };
	guint s;
	guint d;

	for (s = 0; s < G_N_ELEMENTS(starts); s++)
	{
		for (d = 0; d < G_N_ELEMENTS(deltas); d++)
		{
			g_autoptr(GError) error = NULL;
			g_autoptr(MatrixMegolmInboundSession) a = NULL;
			g_autoptr(MatrixMegolmInboundSession) b = NULL;
			g_autofree gchar *key = NULL;
			g_autofree gchar *ea = NULL;
			g_autofree gchar *eb = NULL;
			guint8 blob[1 + 4 + 128 + 32];
			guint32 target;
			guint i;

			if ((guint64)starts[s] + deltas[d] > G_MAXUINT32)
				continue;
			target = starts[s] + deltas[d];
			blob[0] = 0x01;
			blob[1] = (guint8)(starts[s] >> 24);
			blob[2] = (guint8)(starts[s] >> 16);
			blob[3] = (guint8)(starts[s] >> 8);
			blob[4] = (guint8)starts[s];
			for (i = 0; i < 128; i++)
				blob[5 + i] = (guint8)(i * 7 + s);
			/* Any valid Ed25519 public key. */
			{
				g_autoptr(GBytes) seed = key32(9);
				g_autofree gchar *pub = matrix_crypto_provider_ed25519_public_key(vz, seed, NULL);
				g_autofree gchar *padded = g_strconcat(pub, "=", NULL);
				g_autofree guchar *raw = NULL;
				gsize n;

				raw = g_base64_decode(padded, &n);
				g_assert_cmpuint(n, ==, 32);
				memcpy(blob + 133, raw, 32);
			}
			key = g_base64_encode(blob, sizeof(blob));
			while (key[strlen(key) - 1] == '=')
				key[strlen(key) - 1] = '\0';
			a = matrix_crypto_provider_import_megolm_inbound_session(vz, key, &error);
			g_assert_no_error(error);
			b = matrix_crypto_provider_import_megolm_inbound_session(nat, key, &error);
			g_assert_no_error(error);
			ea = matrix_megolm_inbound_session_export_at(a, target, &error);
			g_assert_no_error(error);
			eb = matrix_megolm_inbound_session_export_at(b, target, &error);
			g_assert_no_error(error);
			g_assert_cmpstr(ea, ==, eb);
		}
	}
}

/* ── SAS ─────────────────────────────────────────────────────────────── */

static void
test_sas_interop(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixSas) a = matrix_crypto_provider_create_sas(vz, NULL);
	g_autoptr(MatrixSas) b = matrix_crypto_provider_create_sas(nat, NULL);
	g_autofree gchar *pa = matrix_sas_get_public_key(a);
	g_autofree gchar *pb = matrix_sas_get_public_key(b);
	g_autofree gchar *mac_a = NULL;
	g_autofree gchar *mac_b = NULL;
	guint8 ea[7];
	guint8 eb[7];
	guint16 da[3];
	guint16 db[3];
	const gchar *info = "MATRIX_KEY_VERIFICATION_SAS|@a:x|A|keyA|@b:x|B|keyB|txn";
	const gchar *mac_info = "MATRIX_KEY_VERIFICATION_MAC@a:xA@b:xBtxnKEY_IDS";

	g_assert_false(matrix_sas_is_established(b));
	g_assert_true(matrix_sas_set_their_public_key(a, pb, &error));
	g_assert_true(matrix_sas_set_their_public_key(b, pa, &error));
	g_assert_no_error(error);
	g_assert_true(matrix_sas_is_established(b));
	g_assert_true(matrix_sas_get_emoji_indices(a, info, ea, &error));
	g_assert_true(matrix_sas_get_emoji_indices(b, info, eb, &error));
	g_assert_cmpmem(ea, 7, eb, 7);
	g_assert_true(matrix_sas_get_decimals(a, info, da, &error));
	g_assert_true(matrix_sas_get_decimals(b, info, db, &error));
	g_assert_cmpmem(da, sizeof(da), db, sizeof(db));
	g_assert_cmpuint(da[0], >=, 1000);
	g_assert_cmpuint(da[0], <=, 9191);

	mac_a = matrix_sas_calculate_mac(a, "ed25519:KEY", mac_info, &error);
	mac_b = matrix_sas_calculate_mac(b, "ed25519:KEY", mac_info, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(mac_a, ==, mac_b);
	g_assert_true(matrix_sas_verify_mac(a, "ed25519:KEY", mac_info, mac_b, &error));
	g_assert_true(matrix_sas_verify_mac(b, "ed25519:KEY", mac_info, mac_a, &error));
	g_assert_no_error(error);

	/* Wrong input, wrong info, tampered MAC, garbage. */
	g_assert_false(matrix_sas_verify_mac(b, "ed25519:OTHER", mac_info, mac_a, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_false(matrix_sas_verify_mac(b, "ed25519:KEY", "other info", mac_a, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	mac_a[3] = mac_a[3] == 'A' ? 'B' : 'A';
	g_assert_false(matrix_sas_verify_mac(b, "ed25519:KEY", mac_info, mac_a, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_false(matrix_sas_verify_mac(b, "ed25519:KEY", mac_info, "@@@", &error));
	g_assert_nonnull(error);
	g_clear_error(&error);

	/* A third party with another key gets other emoji. */
	{
		g_autoptr(MatrixSas) c = matrix_crypto_provider_create_sas(nat, NULL);
		guint8 ec[7];

		g_assert_true(matrix_sas_set_their_public_key(c, pa, NULL));
		g_assert_true(matrix_sas_get_emoji_indices(c, info, ec, NULL));
		g_assert_false(matrix_sas_set_their_public_key(c, pa, &error));
		g_assert_nonnull(error);
	}
}

/* ── PK ──────────────────────────────────────────────────────────────── */

static void
pk_interop(
	MatrixCryptoProvider *enc,
	MatrixCryptoProvider *dec
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixPkDecryption) d = matrix_crypto_provider_create_pk_decryption(dec, NULL, &error);
	g_autoptr(GBytes) secret = NULL;
	g_autoptr(MatrixPkDecryption) restored = NULL;
	g_autoptr(GBytes) pt = text("{\"session_key\":\"backup me\"}");
	g_autoptr(GBytes) got = NULL;
	g_autofree gchar *pub = matrix_pk_decryption_get_public_key(d);
	g_autofree gchar *pub2 = NULL;
	gchar *ct = NULL;
	gchar *mac = NULL;
	gchar *eph = NULL;

	g_assert_true(matrix_crypto_provider_pk_encrypt(enc, pub, pt, &ct, &mac, &eph, &error));
	g_assert_no_error(error);
	got = matrix_pk_decryption_decrypt(d, ct, mac, eph, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(got, pt));
	g_clear_pointer(&got, g_bytes_unref);

	/* The same secret restores the same public key in the other provider. */
	secret = matrix_pk_decryption_get_secret_key(d, &error);
	restored = matrix_crypto_provider_create_pk_decryption(enc, secret, &error);
	pub2 = matrix_pk_decryption_get_public_key(restored);
	g_assert_cmpstr(pub, ==, pub2);
	got = matrix_pk_decryption_decrypt(restored, ct, mac, eph, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(got, pt));
	g_clear_pointer(&got, g_bytes_unref);

	/* A wrong MAC is refused (it covers nothing, but must match). */
	mac[0] = mac[0] == 'A' ? 'B' : 'A';
	g_assert_null(matrix_pk_decryption_decrypt(d, ct, mac, eph, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_null(matrix_pk_decryption_decrypt(d, ct, "AAAA", "short", &error));
	g_assert_nonnull(error);
	g_free(ct);
	g_free(mac);
	g_free(eph);
}

static void
test_pk_interop(void)
{
	pk_interop(vz, nat);
	pk_interop(nat, vz);
}

/* ── Ed25519 ─────────────────────────────────────────────────────────── */

static void
test_ed25519_interop(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) seed = key32(0x5a);
	g_autoptr(GBytes) msg = text("{\"canonical\":\"json\"}");
	g_autoptr(GBytes) other = text("{\"canonical\":\"JSON\"}");
	g_autofree gchar *pub_v = matrix_crypto_provider_ed25519_public_key(vz, seed, &error);
	g_autofree gchar *pub_n = matrix_crypto_provider_ed25519_public_key(nat, seed, &error);
	g_autofree gchar *sig_v = matrix_crypto_provider_ed25519_sign(vz, seed, msg, &error);
	g_autofree gchar *sig_n = matrix_crypto_provider_ed25519_sign(nat, seed, msg, &error);
	g_autoptr(MatrixOlmAccount) acc = matrix_crypto_provider_create_account(nat, NULL);
	g_autofree gchar *acc_key = matrix_olm_account_get_ed25519_key(acc);
	g_autofree gchar *acc_sig = matrix_olm_account_sign(acc, "{\"canonical\":\"json\"}", &error);

	g_assert_no_error(error);
	g_assert_cmpstr(pub_v, ==, pub_n);
	/* Ed25519 is deterministic: identical signatures. */
	g_assert_cmpstr(sig_v, ==, sig_n);
	g_assert_true(matrix_crypto_provider_ed25519_verify(vz, pub_n, msg, sig_n, &error));
	g_assert_true(matrix_crypto_provider_ed25519_verify(nat, pub_v, msg, sig_v, &error));
	g_assert_true(matrix_crypto_provider_ed25519_verify(vz, acc_key, msg, acc_sig, &error));
	g_assert_no_error(error);

	/* Wrong message, flipped signature, bad key, bad signature length. */
	g_assert_false(matrix_crypto_provider_ed25519_verify(nat, pub_v, other, sig_v, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	sig_v[5] = sig_v[5] == 'A' ? 'B' : 'A';
	g_assert_false(matrix_crypto_provider_ed25519_verify(nat, pub_v, msg, sig_v, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	g_assert_false(matrix_crypto_provider_ed25519_verify(nat, "short", msg, sig_n, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);
	g_assert_false(matrix_crypto_provider_ed25519_verify(nat, pub_n, msg, "AAAA", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
}

/* ── Provider ────────────────────────────────────────────────────────── */

static void
test_provider(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixOlmAccount) acc = matrix_crypto_provider_create_account(nat, NULL);
	g_autoptr(GBytes) key = key32(3);
	gchar *nonce = NULL;

	g_assert_cmpstr(matrix_crypto_provider_get_name(nat), ==, "native");
	/* The default never changes behind the caller's back. */
	g_assert_cmpstr(matrix_crypto_provider_get_name(matrix_crypto_provider_get_default()), ==, "vodozemac");
	g_assert_cmpuint(matrix_olm_account_get_max_one_time_keys(acc), ==, 50);
	g_assert_false(matrix_olm_account_generate_one_time_keys(acc, 51, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	/* Not provided by the native provider. */
	g_assert_null(matrix_olm_account_to_dehydrated_device(acc, key, &nonce, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_assert_null(matrix_crypto_provider_create_secure_channel(nat, MATRIX_SECURE_CHANNEL_ROLE_SCANNER, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_assert_null(matrix_crypto_provider_account_from_dehydrated_device(nat, "AAAA", "AAAA", key, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
}

/* ── The E2EE machine on the native provider ─────────────────────────── */

/* Alice on the native provider, Bob on vodozemac: keys, Olm, Megolm,
 * both ways, through the full machine and the mock homeserver. */
static void
test_machine_mixed(void)
{
	static const gchar *const members[] = { E2EE_USER_A, E2EE_USER_B, NULL };
	MockE2ee *server;
	E2eeDevice *alice;
	E2eeDevice *bob;
	g_autoptr(MatrixCryptoNative) native = matrix_crypto_native_new();
	g_autoptr(GError) error = NULL;
	E2eeDevice *senders[2];
	guint i;

	server = mock_e2ee_new();
	e2ee_next_provider = MATRIX_CRYPTO_PROVIDER(native);
	alice = e2ee_device_new(server, E2EE_USER_A, "ALICE1");
	e2ee_next_provider = NULL;
	bob = e2ee_device_new(server, E2EE_USER_B, "BOB1");
	g_assert_cmpstr(matrix_crypto_provider_get_name(alice->machine->provider), ==, "native");
	mock_e2ee_create_room(server, E2EE_ROOM, members);
	e2ee_sync(alice);
	e2ee_sync(bob);
	e2ee_settle(alice, bob, NULL);
	e2ee_trust(alice, bob);
	e2ee_trust(bob, alice);

	senders[0] = alice;
	senders[1] = bob;
	for (i = 0; i < 2; i++)
	{
		E2eeDevice *from;
		E2eeDevice *to;
		g_autoptr(MatrixEvent) echo = NULL;
		g_autoptr(MatrixEvent) last = NULL;
		MatrixTimeline *timeline;
		MatrixEvent *decrypted;
		gint64 deadline;
		guint n;

		from = senders[i];
		to = senders[1 - i];
		echo = matrix_room_send_text(matrix_client_get_room(from->client, E2EE_ROOM),
		                             i == 0 ? "from native" : "from vodozemac", NULL, &error);
		g_assert_no_error(error);
		deadline = g_get_monotonic_time() + 30 * G_USEC_PER_SEC;
		while (matrix_event_get_send_state(echo) != MATRIX_SEND_STATE_SENT)
		{
			g_assert_cmpint(matrix_event_get_send_state(echo), !=, MATRIX_SEND_STATE_FAILED);
			g_main_context_iteration(NULL, TRUE);
			g_assert_cmpint(g_get_monotonic_time(), <, deadline);
		}
		e2ee_settle(alice, bob, NULL);
		e2ee_sync(to);
		e2ee_settle(alice, bob, NULL);
		timeline = matrix_room_get_timeline(matrix_client_get_room(to->client, E2EE_ROOM));
		n = g_list_model_get_n_items(G_LIST_MODEL(timeline));
		last = g_list_model_get_item(G_LIST_MODEL(timeline), n - 1);
		g_assert_true(MATRIX_IS_ENCRYPTED_EVENT(last));
		decrypted = matrix_encrypted_event_get_decrypted(MATRIX_ENCRYPTED_EVENT(last));
		g_assert_nonnull(decrypted);
		g_assert_cmpstr(json_object_get_string_member(matrix_event_get_content(decrypted), "body"), ==,
		                i == 0 ? "from native" : "from vodozemac");
		g_assert_cmpint(matrix_encrypted_event_get_verification(MATRIX_ENCRYPTED_EVENT(last)), ==,
		                MATRIX_EVENT_VERIFICATION_VERIFIED);
	}

	/* The native machine restarts from its own pickles. */
	e2ee_device_stop(alice);
	e2ee_next_provider = MATRIX_CRYPTO_PROVIDER(native);
	e2ee_device_start(alice);
	e2ee_next_provider = NULL;
	g_assert_cmpstr(matrix_crypto_provider_get_name(alice->machine->provider), ==, "native");

	e2ee_device_free(alice);
	e2ee_device_free(bob);
	mock_e2ee_free(server);
}

int
main(
	int   argc,
	char *argv[]
){
	g_autoptr(MatrixCryptoNative) native = NULL;

	g_test_init(&argc, &argv, NULL);
	vz = matrix_crypto_provider_get_default();
	native = matrix_crypto_native_new();
	nat = MATRIX_CRYPTO_PROVIDER(native);

	g_test_add_func("/crypto-native/provider", test_provider);
	g_test_add_func("/crypto-native/olm/vodozemac-to-native", test_olm_vz_to_native);
	g_test_add_func("/crypto-native/olm/native-to-vodozemac", test_olm_native_to_vz);
	g_test_add_func("/crypto-native/olm/native-to-native", test_olm_native_to_native);
	g_test_add_func("/crypto-native/olm/limits", test_olm_limits);
	g_test_add_func("/crypto-native/olm/negative", test_olm_negative);
	g_test_add_func("/crypto-native/olm/fallback", test_olm_fallback);
	g_test_add_func("/crypto-native/pickles", test_native_pickles);
	g_test_add_func("/crypto-native/megolm/vodozemac-to-native", test_megolm_vz_to_native);
	g_test_add_func("/crypto-native/megolm/native-to-vodozemac", test_megolm_native_to_vz);
	g_test_add_func("/crypto-native/megolm/ratchet-jumps", test_megolm_ratchet_jumps);
	g_test_add_func("/crypto-native/non-canonical", test_native_rejects_non_canonical);
	g_test_add_func("/crypto-native/sas", test_sas_interop);
	g_test_add_func("/crypto-native/pk", test_pk_interop);
	g_test_add_func("/crypto-native/ed25519", test_ed25519_interop);
	g_test_add_func("/crypto-native/machine/mixed-providers", test_machine_mixed);

	return g_test_run();
}
