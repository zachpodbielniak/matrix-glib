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

	return g_test_run();
}
