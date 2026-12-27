/* matrix-rtc-util.c - JSON, base64 and OpenSSL helpers of the MatrixRTC library
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Everything here handles untrusted data or secrets: getters never coerce
 * types, the base64 decoder is strict about its alphabet and bounded, and
 * the OpenSSL wrappers wipe their contexts (EVP_*_CTX_free does).
 */

#include "rtc/matrix-rtc-private.h"

#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

/* ── JSON ────────────────────────────────────────────────────────────── */

/* The member as a string, or NULL if absent or of another type. */
const gchar *
matrix_rtc_json_string(
	JsonObject  *object,
	const gchar *member
){
	JsonNode *node;

	if (object == NULL)
		return NULL;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING)
		return NULL;
	return json_node_get_string(node);
}

/* The member as an object, or NULL. */
JsonObject *
matrix_rtc_json_object(
	JsonObject  *object,
	const gchar *member
){
	JsonNode *node;

	if (object == NULL)
		return NULL;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_OBJECT(node))
		return NULL;
	return json_node_get_object(node);
}

/* The member as an array, or NULL. */
JsonArray *
matrix_rtc_json_array(
	JsonObject  *object,
	const gchar *member
){
	JsonNode *node;

	if (object == NULL)
		return NULL;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_ARRAY(node))
		return NULL;
	return json_node_get_array(node);
}

/* The member as an integer (JSON integers only, no doubles or strings). */
gboolean
matrix_rtc_json_int(
	JsonObject  *object,
	const gchar *member,
	gint64      *out
){
	JsonNode *node;

	if (object == NULL)
		return FALSE;
	node = json_object_get_member(object, member);
	if (node == NULL || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_INT64)
		return FALSE;
	*out = json_node_get_int(node);
	return TRUE;
}

/* A new node holding a reference to @object. */
JsonNode *
matrix_rtc_json_node(
	JsonObject *object
){
	JsonNode *node;

	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, object);
	return node;
}

/* Compact serialisation. */
gchar *
matrix_rtc_json_to_string(
	JsonObject *object
){
	g_autoptr(JsonNode) node = NULL;

	node = matrix_rtc_json_node(object);
	return json_to_string(node, FALSE);
}

/* Parses a JSON object; anything else is MATRIX_ERROR_DECODE. */
JsonObject *
matrix_rtc_json_parse(
	const gchar *text,
	gssize       len,
	GError     **error
){
	g_autoptr(JsonParser) parser = NULL;
	JsonNode *root;

	/* strict: several values in a row abort json-glib otherwise, see
	 * matrix_json_parse_object() */
	parser = json_parser_new_immutable();
	json_parser_set_strict(parser, TRUE);
	if (text == NULL || !json_parser_load_from_data(parser, text, len, NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed JSON");
		return NULL;
	}
	root = json_parser_get_root(parser);
	if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Expected a JSON object");
		return NULL;
	}
	return json_object_ref(json_node_get_object(root));
}

/* A private, mutable deep copy (json_node_copy() shares nested objects,
 * so it would not survive the original being wiped).  The intermediate
 * text may hold a key: it is wiped. */
JsonObject *
matrix_rtc_json_copy(
	JsonObject *object
){
	g_autoptr(JsonParser) parser = NULL;
	gchar *text;
	JsonObject *copy;

	text = matrix_rtc_json_to_string(object);
	parser = json_parser_new();
	copy = NULL;
	if (json_parser_load_from_data(parser, text, -1, NULL) && JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
		copy = json_object_ref(json_node_get_object(json_parser_get_root(parser)));
	matrix_secure_free_string(text);
	return copy != NULL ? copy : json_object_new();
}

static void
wipe_node(
	JsonNode *node
);

static void
wipe_object_member(
	JsonObject  *object,
	const gchar *member,
	JsonNode    *node,
	gpointer     user_data
){
	wipe_node(node);
}

static void
wipe_array_element(
	JsonArray *array,
	guint      index,
	JsonNode  *node,
	gpointer   user_data
){
	wipe_node(node);
}

static void
wipe_node(
	JsonNode *node
){
	if (JSON_NODE_HOLDS_OBJECT(node))
		json_object_foreach_member(json_node_get_object(node), wipe_object_member, NULL);
	else if (JSON_NODE_HOLDS_ARRAY(node))
		json_array_foreach_element(json_node_get_array(node), wipe_array_element, NULL);
	else if (JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING)
	{
		gchar *text;

		/* json-glib owns the string; wiping it in place before the tree
		 * is freed is the only way to clear a key held in JSON. */
		text = (gchar *)json_node_get_string(node);
		if (text != NULL)
			matrix_secure_wipe(text, strlen(text));
	}
}

/* Wipes every string in @object (media keys travel in JSON). */
void
matrix_rtc_json_wipe(
	JsonObject *object
){
	if (object != NULL)
		json_object_foreach_member(object, wipe_object_member, NULL);
}

/* Non-empty, valid UTF-8, at most @max bytes. */
gboolean
matrix_rtc_is_bounded_string(
	const gchar *value,
	gsize        max
){
	gsize len;

	if (value == NULL || *value == '\0')
		return FALSE;
	len = strnlen(value, max + 1);
	return len <= max && g_utf8_validate(value, (gssize)len, NULL);
}

/* ── Base64 ──────────────────────────────────────────────────────────── */

static gint
b64_value(
	gchar c
){
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

/* Strict standard-alphabet base64 (padding optional, nothing else
 * accepted); decodes at most @max_len bytes.  The result may be a key:
 * the caller wipes it. */
guint8 *
matrix_rtc_base64_decode(
	const gchar *text,
	gsize        max_len,
	gsize       *out_len,
	GError     **error
){
	g_autofree guint8 *out = NULL;
	gsize total;
	gsize len;
	gsize i;
	gsize n;
	guint32 acc;
	guint bits;

	*out_len = 0;
	if (text == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Missing base64");
		return NULL;
	}
	total = strnlen(text, max_len * 2 + 8);
	if (total > max_len * 4 / 3 + 4)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Base64 value too long");
		return NULL;
	}
	/* Up to two '=' at the end, and only to complete a 4-char group. */
	len = total;
	while (len > 0 && text[len - 1] == '=')
		len--;
	if (total - len > 2 || (total != len && total % 4 != 0) || len % 4 == 1)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed base64");
		return NULL;
	}
	out = g_malloc0(len * 3 / 4 + 1);
	acc = 0;
	bits = 0;
	n = 0;
	for (i = 0; i < len; i++)
	{
		gint v;

		v = b64_value(text[i]);
		if (v < 0)
		{
			matrix_secure_wipe(out, len * 3 / 4 + 1);
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed base64");
			return NULL;
		}
		acc = (acc << 6) | (guint32)v;
		bits += 6;
		if (bits >= 8)
		{
			bits -= 8;
			out[n++] = (guint8)((acc >> bits) & 0xff);
		}
	}
	/* Leftover bits must be zero (canonical encoding). */
	if (bits > 0 && (acc & ((1u << bits) - 1)) != 0)
	{
		matrix_secure_wipe(out, len * 3 / 4 + 1);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Non-canonical base64");
		return NULL;
	}
	acc = 0;
	if (n > max_len)
	{
		matrix_secure_wipe(out, len * 3 / 4 + 1);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Base64 value too long");
		return NULL;
	}
	*out_len = n;
	return g_steal_pointer(&out);
}

/* Standard-alphabet base64, with or without '=' padding. */
gchar *
matrix_rtc_base64_encode(
	const guint8 *data,
	gsize         len,
	gboolean      padded
){
	gchar *text;
	gsize n;

	text = g_base64_encode(data, len);
	if (!padded)
	{
		n = strlen(text);
		while (n > 0 && text[n - 1] == '=')
			text[--n] = '\0';
	}
	return text;
}

/* ── OpenSSL ─────────────────────────────────────────────────────────── */

gboolean
matrix_rtc_sha256(
	const guint8 *data,
	gsize         len,
	guint8        out[32]
){
	unsigned int out_len;

	out_len = 32;
	return EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) == 1 && out_len == 32;
}

/* RFC 5869 HKDF with SHA-256 (extract and expand). */
gboolean
matrix_rtc_hkdf_sha256(
	const guint8 *ikm,
	gsize         ikm_len,
	const guint8 *salt,
	gsize         salt_len,
	const guint8 *info,
	gsize         info_len,
	guint8       *out,
	gsize         out_len
){
	EVP_KDF *kdf;
	EVP_KDF_CTX *ctx;
	OSSL_PARAM params[5];
	gboolean ok;

	kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
	if (kdf == NULL)
		return FALSE;
	ctx = EVP_KDF_CTX_new(kdf);
	EVP_KDF_free(kdf);
	if (ctx == NULL)
		return FALSE;
	params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
	params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
	params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
	params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, info_len);
	params[4] = OSSL_PARAM_construct_end();
	ok = EVP_KDF_derive(ctx, out, out_len, params) == 1;
	EVP_KDF_CTX_free(ctx);
	return ok;
}

static const EVP_CIPHER *
gcm_cipher(
	gsize key_len
){
	if (key_len == 16)
		return EVP_aes_128_gcm();
	if (key_len == 32)
		return EVP_aes_256_gcm();
	return NULL;
}

/* AES-GCM with a 16-byte tag.  @ciphertext has room for @len bytes. */
gboolean
matrix_rtc_aes_gcm_encrypt(
	const guint8 *key,
	gsize         key_len,
	const guint8 *iv,
	gsize         iv_len,
	const guint8 *aad,
	gsize         aad_len,
	const guint8 *plaintext,
	gsize         len,
	guint8       *ciphertext,
	guint8        tag[16]
){
	EVP_CIPHER_CTX *ctx;
	const EVP_CIPHER *cipher;
	int out_len;
	gboolean ok;

	cipher = gcm_cipher(key_len);
	if (cipher == NULL || len > G_MAXINT || aad_len > G_MAXINT || iv_len == 0 || iv_len > 16)
		return FALSE;
	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
		return FALSE;
	ok = EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) == 1 &&
	     EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1;
	if (ok && aad_len > 0)
		ok = EVP_EncryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len) == 1;
	if (ok && len > 0)
		ok = EVP_EncryptUpdate(ctx, ciphertext, &out_len, plaintext, (int)len) == 1 && (gsize)out_len == len;
	if (ok)
		ok = EVP_EncryptFinal_ex(ctx, ciphertext + len, &out_len) == 1 && out_len == 0;
	if (ok)
		ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok;
}

/* AES-GCM decryption; FALSE (and nothing usable in @plaintext, which the
 * caller discards) when the tag does not verify. */
gboolean
matrix_rtc_aes_gcm_decrypt(
	const guint8 *key,
	gsize         key_len,
	const guint8 *iv,
	gsize         iv_len,
	const guint8 *aad,
	gsize         aad_len,
	const guint8 *ciphertext,
	gsize         len,
	const guint8  tag[16],
	guint8       *plaintext
){
	EVP_CIPHER_CTX *ctx;
	const EVP_CIPHER *cipher;
	guint8 tag_copy[16];
	int out_len;
	gboolean ok;

	cipher = gcm_cipher(key_len);
	if (cipher == NULL || len > G_MAXINT || aad_len > G_MAXINT || iv_len == 0 || iv_len > 16)
		return FALSE;
	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
		return FALSE;
	memcpy(tag_copy, tag, 16);
	ok = EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) == 1 &&
	     EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1;
	if (ok && aad_len > 0)
		ok = EVP_DecryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len) == 1;
	if (ok && len > 0)
		ok = EVP_DecryptUpdate(ctx, plaintext, &out_len, ciphertext, (int)len) == 1 && (gsize)out_len == len;
	if (ok)
		ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_copy) == 1;
	/* The tag is checked here, in constant time, by OpenSSL. */
	if (ok)
		ok = EVP_DecryptFinal_ex(ctx, plaintext + len, &out_len) == 1;
	EVP_CIPHER_CTX_free(ctx);
	if (!ok && len > 0)
		matrix_secure_wipe(plaintext, len);
	return ok;
}

/* ── Misc ─────────────────────────────────────────────────────────────── */

gint64
matrix_rtc_now_ms(void)
{
	return g_get_real_time() / 1000;
}

/* @bytes random bytes from the CSPRNG as lowercase hex. */
gchar *
matrix_rtc_random_hex(
	gsize bytes
){
	g_autofree guint8 *buf = NULL;
	gchar *out;
	gsize i;

	buf = g_malloc(bytes);
	if (!matrix_secure_random(buf, bytes, NULL))
		g_error("MatrixRTC: the system CSPRNG failed");
	out = g_malloc(bytes * 2 + 1);
	for (i = 0; i < bytes; i++)
		g_snprintf(out + i * 2, 3, "%02x", buf[i]);
	return out;
}

/* A service URL: https (wss for an SFU), or http (ws) on a loopback host
 * only, and only when @allow_loopback.  Never a URL with credentials.
 * URLs from room events (other members' transports) pass FALSE: a room
 * member must not be able to point our OpenID token or our media at a
 * service on this machine. */
gboolean
matrix_rtc_check_service_url(
	const gchar *url,
	gboolean     websocket,
	gboolean     allow_loopback,
	GError     **error
){
	g_autoptr(GUri) uri = NULL;
	g_autofree gchar *as_http = NULL;
	const gchar *scheme;

	if (!matrix_rtc_is_bounded_string(url, MATRIX_RTC_MAX_URL_LEN))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Missing or oversized service URL");
		return FALSE;
	}
	uri = g_uri_parse(url, G_URI_FLAGS_NONE, NULL);
	if (uri == NULL || g_uri_get_host(uri) == NULL || g_uri_get_userinfo(uri) != NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Invalid service URL");
		return FALSE;
	}
	scheme = g_uri_get_scheme(uri);
	if (websocket)
	{
		if (g_ascii_strcasecmp(scheme, "wss") == 0)
			as_http = g_strconcat("https", url + strlen(scheme), NULL);
		else if (g_ascii_strcasecmp(scheme, "ws") == 0)
			as_http = g_strconcat("http", url + strlen(scheme), NULL);
		else
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "The SFU URL is not a WebSocket URL");
			return FALSE;
		}
		return matrix_http_check_url(as_http, allow_loopback, error);
	}
	return matrix_http_check_url(url, allow_loopback, error);
}

gboolean
matrix_rtc_service_url_equal(
	const gchar *a,
	const gchar *b
){
	gsize la;
	gsize lb;

	if (a == NULL || b == NULL)
		return FALSE;
	la = strlen(a);
	lb = strlen(b);
	while (la > 0 && a[la - 1] == '/')
		la--;
	while (lb > 0 && b[lb - 1] == '/')
		lb--;
	return la == lb && strncmp(a, b, la) == 0;
}

/*
 * matrix_rtc_room_user_is_joined:
 *
 * Call memberships (legacy state lives up to days, sticky events an
 * hour) say nothing about whether their sender is still in the room: a
 * user who left, was kicked or banned keeps a live-looking membership.
 * Media keys and SFU participants are tied to the sender's *current*
 * room membership through this check.
 */
gboolean
matrix_rtc_room_user_is_joined(
	MatrixRoom  *room,
	const gchar *user_id
){
	MatrixRoomMember *member;

	if (room == NULL || user_id == NULL)
		return FALSE;
	member = matrix_room_get_member(room, user_id);
	return member != NULL && matrix_room_member_get_membership(member) == MATRIX_MEMBERSHIP_JOIN;
}

gboolean
matrix_rtc_room_user_is_known(
	MatrixRoom  *room,
	const gchar *user_id
){
	return room != NULL && user_id != NULL && matrix_room_get_member(room, user_id) != NULL;
}

/* ── Game sessions ───────────────────────────────────────────────────── */

/* More players than this nobody means; the SFU has a limit of its own. */
#define MAX_PLAYERS (1024)

gboolean
matrix_rtc_game_id_is_valid(
	const gchar *id
){
	const gchar *p;

	if (!matrix_rtc_is_bounded_string(id, MATRIX_RTC_GAME_MAX_ID_LEN))
		return FALSE;
	/* no '#': it divides a slot id (MSC4143) */
	for (p = id; *p != '\0'; p++)
		if (!g_ascii_isgraph(*p) || *p == '#')
			return FALSE;
	return TRUE;
}

gboolean
matrix_rtc_game_session_id_is_valid(
	const gchar *id
){
	/* "room" is how a slot id spells an empty call id, and Element Call's
	 * SDK compares that id alone, without the application: a game called
	 * "ROOM" would be shown as people in the room's call */
	return matrix_rtc_game_id_is_valid(id) && g_ascii_strcasecmp(id, "room") != 0;
}

MatrixRtcGameDetails *
matrix_rtc_game_details_new(
	const gchar *game,
	const gchar *version,
	guint        max_players
){
	MatrixRtcGameDetails *details;

	details = g_new0(MatrixRtcGameDetails, 1);
	details->game = g_strdup(game);
	details->version = g_strdup(version);
	details->max_players = max_players;
	return details;
}

MatrixRtcGameDetails *
matrix_rtc_game_details_copy(
	const MatrixRtcGameDetails *details
){
	return details != NULL ? matrix_rtc_game_details_new(details->game, details->version, details->max_players) : NULL;
}

void
matrix_rtc_game_details_free(
	MatrixRtcGameDetails *details
){
	if (details == NULL)
		return;
	g_free(details->game);
	g_free(details->version);
	g_free(details);
}

MatrixRtcGameDetails *
matrix_rtc_game_details_parse(
	JsonObject *object
){
	JsonObject *game;
	gint64 max;

	game = matrix_rtc_json_object(object, MATRIX_RTC_APPLICATION_GAME);
	if (!matrix_rtc_game_id_is_valid(matrix_rtc_json_string(game, "game_id")) ||
	    !matrix_rtc_game_id_is_valid(matrix_rtc_json_string(game, "version")))
		return NULL;
	if (!matrix_rtc_json_int(game, "max_players", &max) || max < 0)
		max = 0;
	return matrix_rtc_game_details_new(matrix_rtc_json_string(game, "game_id"), matrix_rtc_json_string(game, "version"),
	                                   (guint)MIN(max, MAX_PLAYERS));
}

JsonObject *
matrix_rtc_game_details_to_json(
	const MatrixRtcGameDetails *details
){
	JsonObject *object;

	object = json_object_new();
	json_object_set_string_member(object, "game_id", details->game);
	json_object_set_string_member(object, "version", details->version);
	if (details->max_players > 0)
		json_object_set_int_member(object, "max_players", details->max_players);
	return object;
}
