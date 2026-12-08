/* test-crypto-vodozemac.c - MatrixCryptoProvider contract tests (vodozemac)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Exercises every primitive through the public abstract API, the way the
 * E2EE layer will: two devices establish Olm, share a Megolm key, verify
 * each other with SAS, and back up keys.  The negative cases matter more
 * than the happy paths: tampered ciphertexts, wrong pickle keys, garbage
 * input and NULLs from "the network" must all fail cleanly with the right
 * error code and never crash.
 */

#include <string.h>
#include "matrix-glib.h"

static GBytes *
make_key(
	guint8 fill
){
	guint8 key[MATRIX_PICKLE_KEY_LEN];

	memset(key, fill, sizeof(key));
	return g_bytes_new(key, sizeof(key));
}

static GBytes *
text(
	const gchar *s
){
	return g_bytes_new(s, strlen(s));
}

static gboolean
bytes_equal_str(
	GBytes      *b,
	const gchar *s
){
	gsize len;
	gconstpointer data;

	data = g_bytes_get_data(b, &len);
	return len == strlen(s) && memcmp(data, s, len) == 0;
}

/*
 * first_value:
 *
 * Returns (transfer none) any value from a one-entry key table.
 */
static const gchar *
first_value(
	GHashTable *table
){
	GHashTableIter it;
	gpointer value;

	g_hash_table_iter_init(&it, table);
	if (!g_hash_table_iter_next(&it, NULL, &value))
		return NULL;
	return (const gchar *)value;
}

typedef struct
{
	MatrixCryptoProvider *provider;
	MatrixOlmAccount     *alice;
	MatrixOlmAccount     *bob;
} Fixture;

static void
fixture_setup(
	Fixture       *f,
	gconstpointer  data
){
	g_autoptr(GError) error = NULL;

	(void)data;
	f->provider = matrix_crypto_provider_get_default();
	f->alice = matrix_crypto_provider_create_account(f->provider, &error);
	g_assert_no_error(error);
	f->bob = matrix_crypto_provider_create_account(f->provider, &error);
	g_assert_no_error(error);
}

static void
fixture_teardown(
	Fixture       *f,
	gconstpointer  data
){
	(void)data;
	g_clear_object(&f->alice);
	g_clear_object(&f->bob);
}

/* Provider identity and the singleton. */
static void
test_provider_basics(void)
{
	MatrixCryptoProvider *p;

	p = matrix_crypto_provider_get_default();
	g_assert_true(MATRIX_IS_CRYPTO_PROVIDER(p));
	g_assert_true(p == matrix_crypto_provider_get_default());
	g_assert_cmpstr(matrix_crypto_provider_get_name(p), ==, "vodozemac");
}

/* Identity keys are 43-char unpadded base64 and signatures verify. */
static void
test_account_keys_and_signing(
	Fixture       *f,
	gconstpointer  data
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *ed = NULL;
	g_autofree gchar *curve = NULL;
	g_autofree gchar *sig = NULL;
	g_autoptr(GBytes) msg = NULL;
	g_autoptr(GBytes) tampered = NULL;

	(void)data;
	ed = matrix_olm_account_get_ed25519_key(f->alice);
	curve = matrix_olm_account_get_curve25519_key(f->alice);
	g_assert_cmpuint(strlen(ed), ==, 43);
	g_assert_cmpuint(strlen(curve), ==, 43);
	g_assert_null(strchr(ed, '='));

	sig = matrix_olm_account_sign(f->alice, "{\"a\":1}", &error);
	g_assert_no_error(error);
	msg = text("{\"a\":1}");
	g_assert_true(matrix_crypto_provider_ed25519_verify(f->provider, ed, msg, sig, &error));
	g_assert_no_error(error);

	/* One changed byte must fail, with the SIGNATURE code. */
	tampered = text("{\"a\":2}");
	g_assert_false(matrix_crypto_provider_ed25519_verify(f->provider, ed, tampered, sig, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);

	/* Someone else's key must not verify Alice's signature. */
	{
		g_autofree gchar *bob_ed = matrix_olm_account_get_ed25519_key(f->bob);

		g_assert_false(matrix_crypto_provider_ed25519_verify(f->provider, bob_ed, msg, sig, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
		g_clear_error(&error);
	}

	/* Garbage key / signature are decode or key errors, not crashes. */
	g_assert_false(matrix_crypto_provider_ed25519_verify(f->provider, "!!notbase64", msg, sig, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_false(matrix_crypto_provider_ed25519_verify(f->provider, ed, msg, "AAAA", &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_false(matrix_crypto_provider_ed25519_verify(f->provider, NULL, msg, sig, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* One-time keys: generate, list, publish, bounds. */
static void
test_account_one_time_keys(
	Fixture       *f,
	gconstpointer  data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GHashTable) otks = NULL;
	g_autoptr(GHashTable) after = NULL;
	g_autoptr(GHashTable) fallback = NULL;
	gsize max;

	(void)data;
	max = matrix_olm_account_get_max_one_time_keys(f->alice);
	g_assert_cmpuint(max, >, 10);

	g_assert_true(matrix_olm_account_generate_one_time_keys(f->alice, 5, &error));
	otks = matrix_olm_account_get_one_time_keys(f->alice, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(g_hash_table_size(otks), ==, 5);

	g_assert_true(matrix_olm_account_mark_keys_as_published(f->alice, &error));
	after = matrix_olm_account_get_one_time_keys(f->alice, &error);
	g_assert_cmpuint(g_hash_table_size(after), ==, 0);

	/* More than the account can hold is refused, not truncated. */
	g_assert_false(matrix_olm_account_generate_one_time_keys(f->alice, (guint)max + 1, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	g_assert_true(matrix_olm_account_generate_fallback_key(f->alice, &error));
	fallback = matrix_olm_account_get_fallback_key(f->alice, &error);
	g_assert_cmpuint(g_hash_table_size(fallback), ==, 1);
	g_assert_true(matrix_olm_account_forget_fallback_key(f->alice, &error));
	g_assert_no_error(error);
}

/*
 * establish:
 *
 * Alice opens a session to Bob with one of Bob's one-time keys, sends a
 * pre-key message, Bob creates the inbound session.  Returns both ends.
 */
static void
establish(
	Fixture           *f,
	MatrixOlmSession **alice_out,
	MatrixOlmSession **bob_out
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GHashTable) otks = NULL;
	g_autofree gchar *bob_curve = NULL;
	g_autofree gchar *alice_curve = NULL;
	g_autofree gchar *ct = NULL;
	g_autoptr(GBytes) msg = NULL;
	g_autoptr(GBytes) plain = NULL;
	guint type;

	g_assert_true(matrix_olm_account_generate_one_time_keys(f->bob, 1, &error));
	otks = matrix_olm_account_get_one_time_keys(f->bob, &error);
	bob_curve = matrix_olm_account_get_curve25519_key(f->bob);
	alice_curve = matrix_olm_account_get_curve25519_key(f->alice);

	*alice_out = matrix_olm_account_create_outbound_session(f->alice, bob_curve, first_value(otks), &error);
	g_assert_no_error(error);

	msg = text("hello bob");
	ct = matrix_olm_session_encrypt(*alice_out, msg, &type, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(type, ==, 0);

	*bob_out = matrix_olm_account_create_inbound_session(f->bob, alice_curve, ct, &plain, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_equal_str(plain, "hello bob"));
}

/* Olm round-trip in both directions, prekey matching, tamper detection. */
static void
test_olm_roundtrip(
	Fixture       *f,
	gconstpointer  data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixOlmSession) a = NULL;
	g_autoptr(MatrixOlmSession) b = NULL;
	g_autoptr(GBytes) msg = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autofree gchar *ct = NULL;
	g_autofree gchar *id_a = NULL;
	g_autofree gchar *id_b = NULL;
	guint type;

	(void)data;
	establish(f, &a, &b);
	id_a = matrix_olm_session_get_session_id(a);
	id_b = matrix_olm_session_get_session_id(b);
	g_assert_cmpstr(id_a, ==, id_b);

	/* Bob replies: a normal (type 1) message. */
	msg = text("hi alice");
	ct = matrix_olm_session_encrypt(b, msg, &type, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(type, ==, 1);
	plain = matrix_olm_session_decrypt(a, type, ct, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_equal_str(plain, "hi alice"));

	/* Replaying the same normal message fails (ratchet moved on). */
	g_assert_null(matrix_olm_session_decrypt(a, type, ct, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
	g_clear_error(&error);

	/* Garbage, wrong type and NULL are rejected cleanly. */
	g_assert_null(matrix_olm_session_decrypt(a, 1, "not-base64!!", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_null(matrix_olm_session_decrypt(a, 7, ct, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	g_clear_error(&error);
	g_assert_null(matrix_olm_session_decrypt(a, 1, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* A pre-key message identifies its session; another session says no. */
static void
test_olm_matches_prekey(
	Fixture       *f,
	gconstpointer  data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixOlmSession) a = NULL;
	g_autoptr(MatrixOlmSession) b = NULL;
	g_autoptr(MatrixOlmSession) a2 = NULL;
	g_autoptr(MatrixOlmSession) b2 = NULL;
	g_autoptr(GBytes) msg = NULL;
	g_autofree gchar *ct = NULL;
	gboolean matches;
	guint type;

	(void)data;
	establish(f, &a, &b);
	establish(f, &a2, &b2);
	msg = text("again");
	ct = matrix_olm_session_encrypt(a, msg, &type, &error);
	g_assert_cmpuint(type, ==, 0); /* still pre-key until Bob replies */

	matches = FALSE;
	g_assert_true(matrix_olm_session_matches_prekey(b, ct, &matches, &error));
	g_assert_true(matches);
	g_assert_true(matrix_olm_session_matches_prekey(b2, ct, &matches, &error));
	g_assert_false(matches);
	g_assert_false(matrix_olm_session_matches_prekey(b, "garbage", &matches, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
}

/* A pre-key message from a different identity than claimed is refused. */
static void
test_olm_inbound_wrong_identity(
	Fixture       *f,
	gconstpointer  data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GHashTable) otks = NULL;
	g_autoptr(MatrixOlmSession) a = NULL;
	g_autoptr(MatrixOlmSession) forged = NULL;
	g_autoptr(GBytes) msg = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autofree gchar *bob_curve = NULL;
	g_autofree gchar *ct = NULL;
	guint type;

	(void)data;
	matrix_olm_account_generate_one_time_keys(f->bob, 1, &error);
	otks = matrix_olm_account_get_one_time_keys(f->bob, &error);
	bob_curve = matrix_olm_account_get_curve25519_key(f->bob);
	a = matrix_olm_account_create_outbound_session(f->alice, bob_curve, first_value(otks), &error);
	msg = text("x");
	ct = matrix_olm_session_encrypt(a, msg, &type, &error);

	/* Bob is told it came from Bob's own key: must not create a session. */
	forged = matrix_olm_account_create_inbound_session(f->bob, bob_curve, ct, &plain, &error);
	g_assert_null(forged);
	g_assert_null(plain);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
}

/* Pickles round-trip; a wrong or short key is refused. */
static void
test_pickles(
	Fixture       *f,
	gconstpointer  data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) key = make_key(0x42);
	g_autoptr(GBytes) wrong = make_key(0x43);
	g_autoptr(GBytes) shortkey = g_bytes_new("short", 5);
	g_autoptr(MatrixOlmAccount) restored = NULL;
	g_autoptr(MatrixOlmAccount) bad = NULL;
	g_autofree gchar *ed_before = NULL;
	g_autofree gchar *ed_after = NULL;
	gchar *pickle;

	(void)data;
	pickle = matrix_olm_account_pickle(f->alice, key, &error);
	g_assert_no_error(error);
	/* The pickle must not contain the public key in clear (it is encrypted). */
	ed_before = matrix_olm_account_get_ed25519_key(f->alice);
	g_assert_null(strstr(pickle, ed_before));

	restored = matrix_crypto_provider_unpickle_account(f->provider, pickle, key, &error);
	g_assert_no_error(error);
	ed_after = matrix_olm_account_get_ed25519_key(restored);
	g_assert_cmpstr(ed_before, ==, ed_after);

	bad = matrix_crypto_provider_unpickle_account(f->provider, pickle, wrong, &error);
	g_assert_null(bad);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);

	g_assert_null(matrix_crypto_provider_unpickle_account(f->provider, pickle, shortkey, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	g_assert_null(matrix_olm_account_pickle(f->alice, shortkey, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	g_assert_null(matrix_crypto_provider_unpickle_account(f->provider, "garbage", key, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	matrix_secure_free_string(pickle);
}

/* Megolm: share, decrypt, index tracking, replay index, unknown index. */
static void
test_megolm(void)
{
	g_autoptr(GError) error = NULL;
	MatrixCryptoProvider *p = matrix_crypto_provider_get_default();
	g_autoptr(MatrixMegolmSession) out = NULL;
	g_autoptr(MatrixMegolmInboundSession) in = NULL;
	g_autoptr(MatrixMegolmInboundSession) late = NULL;
	g_autoptr(GBytes) m0 = text("{\"body\":\"zero\"}");
	g_autoptr(GBytes) m1 = text("{\"body\":\"one\"}");
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) again = NULL;
	g_autofree gchar *out_id = NULL;
	g_autofree gchar *in_id = NULL;
	gchar *session_key;
	g_autofree gchar *ct0 = NULL;
	g_autofree gchar *ct1 = NULL;
	guint32 index;

	out = matrix_crypto_provider_create_megolm_session(p, &error);
	g_assert_cmpuint(matrix_megolm_session_get_message_index(out), ==, 0);
	session_key = matrix_megolm_session_get_session_key(out, &error);
	g_assert_no_error(error);

	in = matrix_crypto_provider_create_megolm_inbound_session(p, session_key, &error);
	g_assert_no_error(error);
	out_id = matrix_megolm_session_get_session_id(out);
	in_id = matrix_megolm_inbound_session_get_session_id(in);
	g_assert_cmpstr(out_id, ==, in_id);

	ct0 = matrix_megolm_session_encrypt(out, m0, &error);
	ct1 = matrix_megolm_session_encrypt(out, m1, &error);
	g_assert_cmpuint(matrix_megolm_session_get_message_index(out), ==, 2);

	plain = matrix_megolm_inbound_session_decrypt(in, ct1, &index, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(index, ==, 1);
	g_assert_true(bytes_equal_str(plain, "{\"body\":\"one\"}"));

	/*
	 * Decrypting the same ciphertext again yields the same index: Megolm
	 * itself does not stop replays.  The E2EE layer must reject a second
	 * event id at an already-seen index; this test pins that contract.
	 */
	again = matrix_megolm_inbound_session_decrypt(in, ct1, &index, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(index, ==, 1);

	/* A session imported from index 1 cannot read index 0. */
	{
		gchar *exported = matrix_megolm_inbound_session_export_at(in, 1, &error);

		g_assert_no_error(error);
		late = matrix_crypto_provider_import_megolm_inbound_session(p, exported, &error);
		g_assert_no_error(error);
		g_assert_cmpuint(matrix_megolm_inbound_session_get_first_known_index(late), ==, 1);
		g_assert_null(matrix_megolm_inbound_session_decrypt(late, ct0, &index, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX);
		g_clear_error(&error);
		matrix_secure_free_string(exported);
	}

	/* Tampering with the ciphertext breaks the MAC/signature. */
	{
		g_autofree gchar *bad = g_strdup(ct0);
		gsize mid = strlen(bad) / 2;

		bad[mid] = (bad[mid] == 'A') ? 'B' : 'A';
		g_assert_null(matrix_megolm_inbound_session_decrypt(in, bad, &index, &error));
		g_assert_nonnull(error);
		g_clear_error(&error);
	}

	g_assert_null(matrix_crypto_provider_create_megolm_inbound_session(p, "nonsense", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	matrix_secure_free_string(session_key);
}

/* SAS: both sides derive identical emoji/decimals and accept each other's MAC. */
static void
test_sas(void)
{
	g_autoptr(GError) error = NULL;
	MatrixCryptoProvider *p = matrix_crypto_provider_get_default();
	g_autoptr(MatrixSas) a = matrix_crypto_provider_create_sas(p, &error);
	g_autoptr(MatrixSas) b = matrix_crypto_provider_create_sas(p, &error);
	g_autofree gchar *ka = matrix_sas_get_public_key(a);
	g_autofree gchar *kb = matrix_sas_get_public_key(b);
	g_autofree gchar *mac = NULL;
	guint8 ea[7];
	guint8 eb[7];
	guint16 da[3];
	guint16 db[3];
	guint i;

	/* Derivation before agreement is refused. */
	g_assert_false(matrix_sas_get_emoji_indices(a, "info", ea, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	g_assert_true(matrix_sas_set_their_public_key(a, kb, &error));
	g_assert_true(matrix_sas_set_their_public_key(b, ka, &error));
	g_assert_true(matrix_sas_is_established(a));

	/* A second agreement on the same object is refused. */
	g_assert_false(matrix_sas_set_their_public_key(a, kb, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	g_assert_true(matrix_sas_get_emoji_indices(a, "MATRIX_KEY_VERIFICATION_SAS|x", ea, &error));
	g_assert_true(matrix_sas_get_emoji_indices(b, "MATRIX_KEY_VERIFICATION_SAS|x", eb, &error));
	g_assert_cmpmem(ea, sizeof(ea), eb, sizeof(eb));
	for (i = 0; i < 7; i++)
		g_assert_cmpuint(ea[i], <, 64);

	g_assert_true(matrix_sas_get_decimals(a, "MATRIX_KEY_VERIFICATION_SAS|x", da, &error));
	g_assert_true(matrix_sas_get_decimals(b, "MATRIX_KEY_VERIFICATION_SAS|x", db, &error));
	g_assert_cmpmem(da, sizeof(da), db, sizeof(db));
	for (i = 0; i < 3; i++)
	{
		g_assert_cmpuint(da[i], >=, 1000);
		g_assert_cmpuint(da[i], <=, 9191);
	}

	mac = matrix_sas_calculate_mac(a, "ed25519:DEVICE", "MATRIX_KEY_VERIFICATION_MAC|y", &error);
	g_assert_no_error(error);
	g_assert_true(matrix_sas_verify_mac(b, "ed25519:DEVICE", "MATRIX_KEY_VERIFICATION_MAC|y", mac, &error));
	g_assert_false(matrix_sas_verify_mac(b, "ed25519:OTHER", "MATRIX_KEY_VERIFICATION_MAC|y", mac, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
}

/* A MITM key yields different emoji: the comparison catches it. */
static void
test_sas_mitm_detected(void)
{
	g_autoptr(GError) error = NULL;
	MatrixCryptoProvider *p = matrix_crypto_provider_get_default();
	g_autoptr(MatrixSas) a = matrix_crypto_provider_create_sas(p, &error);
	g_autoptr(MatrixSas) b = matrix_crypto_provider_create_sas(p, &error);
	g_autoptr(MatrixSas) m1 = matrix_crypto_provider_create_sas(p, &error);
	g_autoptr(MatrixSas) m2 = matrix_crypto_provider_create_sas(p, &error);
	g_autofree gchar *ka = matrix_sas_get_public_key(a);
	g_autofree gchar *kb = matrix_sas_get_public_key(b);
	g_autofree gchar *km1 = matrix_sas_get_public_key(m1);
	g_autofree gchar *km2 = matrix_sas_get_public_key(m2);
	guint8 ea[7];
	guint8 eb[7];

	/* Mallory sits in the middle: each side agrees with Mallory instead. */
	matrix_sas_set_their_public_key(a, km1, &error);
	matrix_sas_set_their_public_key(m1, ka, &error);
	matrix_sas_set_their_public_key(b, km2, &error);
	matrix_sas_set_their_public_key(m2, kb, &error);
	g_assert_no_error(error);
	matrix_sas_get_emoji_indices(a, "i", ea, &error);
	matrix_sas_get_emoji_indices(b, "i", eb, &error);
	g_assert_true(memcmp(ea, eb, sizeof(ea)) != 0);
}

/* Backup PK: encrypt to the public key, decrypt, restore from secret key. */
static void
test_pk_backup(void)
{
	g_autoptr(GError) error = NULL;
	MatrixCryptoProvider *p = matrix_crypto_provider_get_default();
	g_autoptr(MatrixPkDecryption) dec = matrix_crypto_provider_create_pk_decryption(p, NULL, &error);
	g_autoptr(MatrixPkDecryption) restored = NULL;
	g_autoptr(GBytes) secret = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) msg = text("{\"session_key\":\"...\"}");
	g_autoptr(GBytes) shortkey = g_bytes_new("x", 1);
	g_autofree gchar *pub = NULL;
	g_autofree gchar *pub2 = NULL;
	g_autofree gchar *ct = NULL;
	g_autofree gchar *mac = NULL;
	g_autofree gchar *eph = NULL;

	g_assert_no_error(error);
	pub = matrix_pk_decryption_get_public_key(dec);
	g_assert_true(matrix_crypto_provider_pk_encrypt(p, pub, msg, &ct, &mac, &eph, &error));
	plain = matrix_pk_decryption_decrypt(dec, ct, mac, eph, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_equal_str(plain, "{\"session_key\":\"...\"}"));

	secret = matrix_pk_decryption_get_secret_key(dec, &error);
	g_assert_cmpuint(g_bytes_get_size(secret), ==, 32);
	restored = matrix_crypto_provider_create_pk_decryption(p, secret, &error);
	pub2 = matrix_pk_decryption_get_public_key(restored);
	g_assert_cmpstr(pub, ==, pub2);

	g_assert_null(matrix_crypto_provider_create_pk_decryption(p, shortkey, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	g_assert_null(matrix_pk_decryption_decrypt(dec, ct, "AAAA", eph, &error));
	g_assert_nonnull(error);
}

/* A subclass that implements nothing must report NOT_SUPPORTED, not succeed. */
#define TEST_TYPE_EMPTY_SESSION (test_empty_session_get_type ())
G_DECLARE_FINAL_TYPE(TestEmptySession, test_empty_session, TEST, EMPTY_SESSION, MatrixMegolmSession)
struct _TestEmptySession { MatrixMegolmSession parent_instance; };
G_DEFINE_FINAL_TYPE(TestEmptySession, test_empty_session, MATRIX_TYPE_MEGOLM_SESSION)
static void test_empty_session_class_init(TestEmptySessionClass *k) { (void)k; }
static void test_empty_session_init(TestEmptySession *s) { (void)s; }

static void
test_missing_vfunc(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(TestEmptySession) s = g_object_new(TEST_TYPE_EMPTY_SESSION, NULL);
	g_autoptr(GBytes) msg = text("x");

	g_assert_null(matrix_megolm_session_encrypt(MATRIX_MEGOLM_SESSION(s), msg, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
}

/* Secure helpers. */
static void
test_secure_helpers(void)
{
	g_autoptr(GError) error = NULL;
	guint8 a[32];
	guint8 b[32];
	g_autoptr(GBytes) sb = NULL;

	g_assert_true(matrix_secure_random(a, sizeof(a), &error));
	memcpy(b, a, sizeof(b));
	g_assert_true(matrix_secure_equal(a, b, sizeof(a)));
	b[31] ^= 1;
	g_assert_false(matrix_secure_equal(a, b, sizeof(a)));
	matrix_secure_wipe(a, sizeof(a));
	memset(b, 0, sizeof(b));
	g_assert_true(matrix_secure_equal(a, b, sizeof(a)));
	sb = matrix_secure_bytes_new("secret", 6);
	g_assert_cmpuint(g_bytes_get_size(sb), ==, 6);
	matrix_secure_free_string(NULL);
	matrix_secure_free_string(g_strdup("pw"));
}

/* MSC3814: an account survives dehydration only under the right key. */
static void
test_dehydrated_device(
	Fixture       *f,
	gconstpointer  data
){
	g_autoptr(GError) error = NULL;
	g_autoptr(GBytes) key = make_key(0x42);
	g_autoptr(GBytes) wrong = make_key(0x43);
	g_autoptr(GBytes) short_key = g_bytes_new("short", 5);
	g_autoptr(MatrixOlmAccount) back = NULL;
	g_autoptr(MatrixOlmAccount) none = NULL;
	g_autoptr(GHashTable) otks = NULL;
	g_autoptr(MatrixOlmSession) outbound = NULL;
	g_autoptr(MatrixOlmSession) inbound = NULL;
	g_autoptr(GBytes) msg = text("to the dehydrated device");
	g_autoptr(GBytes) plaintext = NULL;
	g_autofree gchar *nonce = NULL;
	g_autofree gchar *ct = NULL;
	g_autofree gchar *ed1 = NULL;
	g_autofree gchar *ed2 = NULL;
	g_autofree gchar *curve = NULL;
	g_autofree gchar *body = NULL;
	g_autofree gchar *tampered = NULL;
	guint type;

	(void)data;
	g_assert_true(matrix_olm_account_generate_one_time_keys(f->alice, 3, &error));
	otks = matrix_olm_account_get_one_time_keys(f->alice, &error);
	g_assert_no_error(error);
	ct = matrix_olm_account_to_dehydrated_device(f->alice, key, &nonce, &error);
	g_assert_no_error(error);
	g_assert_nonnull(ct);
	g_assert_nonnull(nonce);

	/* Wrong-size key is refused before the provider sees it. */
	{
		gchar *unused = NULL;

		g_assert_null(matrix_olm_account_to_dehydrated_device(f->alice, short_key, &unused, &error));
		g_assert_null(unused);
	}
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);

	/* Round trip: same identity, and the one-time keys still work. */
	back = matrix_crypto_provider_account_from_dehydrated_device(f->provider, ct, nonce, key, &error);
	g_assert_no_error(error);
	ed1 = matrix_olm_account_get_ed25519_key(f->alice);
	ed2 = matrix_olm_account_get_ed25519_key(back);
	g_assert_cmpstr(ed1, ==, ed2);
	curve = matrix_olm_account_get_curve25519_key(back);
	outbound = matrix_olm_account_create_outbound_session(f->bob, curve, first_value(otks), &error);
	g_assert_no_error(error);
	body = matrix_olm_session_encrypt(outbound, msg, &type, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(type, ==, 0);
	{
		g_autofree gchar *bob_curve = matrix_olm_account_get_curve25519_key(f->bob);

		inbound = matrix_olm_account_create_inbound_session(back, bob_curve, body, &plaintext, &error);
	}
	g_assert_no_error(error);
	g_assert_true(bytes_equal_str(plaintext, "to the dehydrated device"));

	/* Wrong key, tampered ciphertext, bad nonce, garbage: all PICKLE. */
	none = matrix_crypto_provider_account_from_dehydrated_device(f->provider, ct, nonce, wrong, &error);
	g_assert_null(none);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);
	tampered = g_strdup(ct);
	tampered[10] = tampered[10] == 'A' ? 'B' : 'A';
	g_assert_null(matrix_crypto_provider_account_from_dehydrated_device(f->provider, tampered, nonce, key, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);
	g_assert_null(matrix_crypto_provider_account_from_dehydrated_device(f->provider, ct, "AAAA", key, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);
	g_assert_null(matrix_crypto_provider_account_from_dehydrated_device(f->provider, "!!!", "%%", key, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PICKLE);
	g_clear_error(&error);
	g_assert_null(matrix_crypto_provider_account_from_dehydrated_device(f->provider, ct, nonce, NULL, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
}

/* Builds the MSC4388 AAD for (base_url, id, token). */
static GBytes *
qr_aad(
	const gchar *token
){
	GByteArray *a;
	const gchar *parts[3];
	guint i;

	parts[0] = "https://hs.example.org";
	parts[1] = "rv1";
	parts[2] = token;
	a = g_byte_array_new();
	for (i = 0; i < 3; i++)
	{
		guint8 len;

		len = (guint8)strlen(parts[i]);
		g_byte_array_append(a, &len, 1);
		g_byte_array_append(a, (const guint8 *)parts[i], len);
	}
	return g_byte_array_free_to_bytes(a);
}

/* Runs the MSC4388 handshake between two fresh channels. */
static void
channel_pair(
	MatrixCryptoProvider  *provider,
	MatrixSecureChannel  **generator_out,
	MatrixSecureChannel  **scanner_out
){
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixSecureChannel) g = NULL;
	g_autoptr(MatrixSecureChannel) sc = NULL;
	g_autoptr(GBytes) initiate = text("MATRIX_QR_CODE_LOGIN_INITIATE");
	g_autoptr(GBytes) ok = text("MATRIX_QR_CODE_LOGIN_OK");
	g_autoptr(GBytes) aad1 = qr_aad("1");
	g_autoptr(GBytes) aad2 = qr_aad("2");
	g_autoptr(GBytes) got1 = NULL;
	g_autoptr(GBytes) got2 = NULL;
	g_autofree gchar *gp = NULL;
	g_autofree gchar *m1 = NULL;
	g_autofree gchar *m2 = NULL;

	g = matrix_crypto_provider_create_secure_channel(provider, MATRIX_SECURE_CHANNEL_ROLE_GENERATOR, &error);
	g_assert_no_error(error);
	sc = matrix_crypto_provider_create_secure_channel(provider, MATRIX_SECURE_CHANNEL_ROLE_SCANNER, &error);
	g_assert_no_error(error);
	g_assert_cmpint(matrix_secure_channel_get_role(g), ==, MATRIX_SECURE_CHANNEL_ROLE_GENERATOR);
	gp = matrix_secure_channel_get_public_key(g, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(strlen(gp), ==, 43);
	m1 = matrix_secure_channel_initiate(sc, gp, initiate, aad1, &error);
	g_assert_no_error(error);
	got1 = matrix_secure_channel_accept(g, m1, aad1, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_equal_str(got1, "MATRIX_QR_CODE_LOGIN_INITIATE"));
	m2 = matrix_secure_channel_respond(g, ok, aad2, &error);
	g_assert_no_error(error);
	got2 = matrix_secure_channel_finish(sc, m2, aad2, &error);
	g_assert_no_error(error);
	g_assert_true(bytes_equal_str(got2, "MATRIX_QR_CODE_LOGIN_OK"));
	*generator_out = g_steal_pointer(&g);
	*scanner_out = g_steal_pointer(&sc);
}

/* MSC4388: handshake, matching check codes, both directions, ordering. */
static void
test_secure_channel(void)
{
	MatrixCryptoProvider *p;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixSecureChannel) g = NULL;
	g_autoptr(MatrixSecureChannel) sc = NULL;
	g_autoptr(GBytes) aad = qr_aad("3");
	g_autoptr(GBytes) other_aad = qr_aad("4");
	g_autoptr(GBytes) hello = text("{\"type\":\"m.login.protocols\"}");
	g_autoptr(GBytes) out = NULL;
	g_autofree gchar *c1 = NULL;
	g_autofree gchar *c2 = NULL;
	g_autofree gchar *c3 = NULL;
	g_autofree gchar *tampered = NULL;
	guint8 code_g[2];
	guint8 code_s[2];
	guint digits;

	p = matrix_crypto_provider_get_default();
	channel_pair(p, &g, &sc);
	g_assert_true(matrix_secure_channel_get_check_code(g, code_g, &error));
	g_assert_true(matrix_secure_channel_get_check_code(sc, code_s, &error));
	g_assert_no_error(error);
	g_assert_cmpmem(code_g, 2, code_s, 2);
	digits = matrix_secure_channel_get_check_code_digits(g, &error);
	g_assert_cmpuint(digits, >=, 10);
	g_assert_cmpuint(digits, <=, 99);
	g_assert_cmpuint(digits, ==, matrix_secure_channel_get_check_code_digits(sc, NULL));

	/* G -> S and S -> G. */
	c1 = matrix_secure_channel_seal(g, hello, aad, &error);
	g_assert_no_error(error);
	out = matrix_secure_channel_open(sc, c1, aad, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, hello));
	g_clear_pointer(&out, g_bytes_unref);
	c2 = matrix_secure_channel_seal(sc, hello, aad, &error);
	g_assert_no_error(error);

	/* Wrong AAD and a flipped bit fail; the genuine message still opens
	 * afterwards (a failed open does not advance the sequence). */
	g_assert_null(matrix_secure_channel_open(g, c2, other_aad, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
	g_clear_error(&error);
	tampered = g_strdup(c2);
	tampered[5] = tampered[5] == 'A' ? 'B' : 'A';
	g_assert_null(matrix_secure_channel_open(g, tampered, aad, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	out = matrix_secure_channel_open(g, c2, aad, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, hello));
	g_clear_pointer(&out, g_bytes_unref);

	/* Replay of an already-opened message fails (sequence advanced). */
	g_assert_null(matrix_secure_channel_open(g, c2, aad, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
	g_clear_error(&error);

	/* Garbage and oversize input. */
	g_assert_null(matrix_secure_channel_open(g, "not base64 !!", aad, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	c3 = g_strnfill(20000, 'A');
	g_assert_null(matrix_secure_channel_open(g, c3, aad, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
}

/* MSC4388: a MITM / wrong AAD during establishment aborts; out-of-order
 * calls fail without crashing. */
static void
test_secure_channel_negative(void)
{
	MatrixCryptoProvider *p;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixSecureChannel) g = NULL;
	g_autoptr(MatrixSecureChannel) sc = NULL;
	g_autoptr(MatrixSecureChannel) mitm = NULL;
	g_autoptr(GBytes) initiate = text("MATRIX_QR_CODE_LOGIN_INITIATE");
	g_autoptr(GBytes) aad1 = qr_aad("1");
	g_autoptr(GBytes) aad9 = qr_aad("9");
	g_autofree gchar *gp = NULL;
	g_autofree gchar *mp = NULL;
	g_autofree gchar *m1 = NULL;
	guint8 code[2];

	p = matrix_crypto_provider_get_default();
	g = matrix_crypto_provider_create_secure_channel(p, MATRIX_SECURE_CHANNEL_ROLE_GENERATOR, NULL);
	sc = matrix_crypto_provider_create_secure_channel(p, MATRIX_SECURE_CHANNEL_ROLE_SCANNER, NULL);
	mitm = matrix_crypto_provider_create_secure_channel(p, MATRIX_SECURE_CHANNEL_ROLE_GENERATOR, NULL);
	gp = matrix_secure_channel_get_public_key(g, NULL);
	mp = matrix_secure_channel_get_public_key(mitm, NULL);

	/* Not established yet: no check code, no seal, scanner has no key. */
	g_assert_false(matrix_secure_channel_get_check_code(g, code, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_null(matrix_secure_channel_seal(sc, initiate, aad1, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_null(matrix_secure_channel_get_public_key(sc, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);
	g_assert_null(matrix_secure_channel_initiate(sc, "short", initiate, aad1, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
	g_clear_error(&error);

	/* The scanner encrypted to the attacker's key: G cannot open it. */
	m1 = matrix_secure_channel_initiate(sc, mp, initiate, aad1, &error);
	g_assert_no_error(error);
	g_assert_null(matrix_secure_channel_accept(g, m1, aad1, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
	g_clear_error(&error);
	/* ...and G's channel is now spent. */
	g_assert_null(matrix_secure_channel_respond(g, initiate, aad1, &error));
	g_assert_nonnull(error);
	g_clear_error(&error);

	/* A message bound to a different sequence token is rejected. */
	g_assert_null(matrix_secure_channel_accept(mitm, m1, aad9, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO);
	g_clear_error(&error);
	(void)gp;
}

int
main(
	int   argc,
	char *argv[]
){
	g_test_init(&argc, &argv, NULL);

	g_test_add_func("/crypto/provider/basics", test_provider_basics);
	g_test_add("/crypto/account/keys-and-signing", Fixture, NULL, fixture_setup,
	           test_account_keys_and_signing, fixture_teardown);
	g_test_add("/crypto/account/one-time-keys", Fixture, NULL, fixture_setup,
	           test_account_one_time_keys, fixture_teardown);
	g_test_add("/crypto/olm/roundtrip", Fixture, NULL, fixture_setup,
	           test_olm_roundtrip, fixture_teardown);
	g_test_add("/crypto/olm/matches-prekey", Fixture, NULL, fixture_setup,
	           test_olm_matches_prekey, fixture_teardown);
	g_test_add("/crypto/olm/inbound-wrong-identity", Fixture, NULL, fixture_setup,
	           test_olm_inbound_wrong_identity, fixture_teardown);
	g_test_add("/crypto/pickles", Fixture, NULL, fixture_setup, test_pickles, fixture_teardown);
	g_test_add_func("/crypto/megolm", test_megolm);
	g_test_add_func("/crypto/sas/agreement", test_sas);
	g_test_add_func("/crypto/sas/mitm-detected", test_sas_mitm_detected);
	g_test_add_func("/crypto/pk/backup", test_pk_backup);
	g_test_add_func("/crypto/abstract/missing-vfunc", test_missing_vfunc);
	g_test_add_func("/crypto/secure/helpers", test_secure_helpers);
	g_test_add("/crypto/account/dehydrated-device", Fixture, NULL, fixture_setup,
	           test_dehydrated_device, fixture_teardown);
	g_test_add_func("/crypto/secure-channel/handshake", test_secure_channel);
	g_test_add_func("/crypto/secure-channel/negative", test_secure_channel_negative);

	return g_test_run();
}
