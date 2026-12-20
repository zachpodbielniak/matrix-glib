/* test-media.c - encrypted attachments, media manager, encrypted cache
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "mock-homeserver.c"
#include "media/matrix-media-cache-private.h"

#include <string.h>
#include <sys/stat.h>
#include <glib/gstdio.h>

#define MARKER "PLAINTEXT-MARKER-7d1f4c"

/* ── helpers ─────────────────────────────────────────────────────────── */

/* Serves a fixed binary body (user_data: GBytes) as octet-stream. */
static void
serve_bytes(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	GBytes *bytes;
	gsize len;
	gconstpointer data;

	bytes = (GBytes *)user_data;
	data = g_bytes_get_data(bytes, &len);
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/octet-stream", SOUP_MEMORY_COPY, data, len);
}

/* Captures the raw upload body (user_data: GBytes **) and answers with a
 * content URI. */
static void
capture_upload(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	static const gchar reply[] = "{\"content_uri\":\"mxc://example.org/enc1\"}";
	GBytes **slot;

	slot = (GBytes **)user_data;
	g_clear_pointer(slot, g_bytes_unref);
	*slot = soup_message_body_flatten(soup_server_message_get_request_body(msg));
	soup_server_message_set_status(msg, 200, NULL);
	soup_server_message_set_response(msg, "application/json", SOUP_MEMORY_STATIC, reply, strlen(reply));
}

static MatrixMediaManager *
manager_new(
	MockHomeserver   *mock,
	MatrixServerInfo *info
){
	g_autoptr(MatrixHttp) http = NULL;

	http = mock_http_new(mock);
	matrix_http_set_access_token(http, "tok");
	return matrix_media_manager_new(http, info);
}

static GBytes *
run_download(
	MatrixMediaManager *manager,
	const gchar        *mxc,
	GError            **error
){
	GAsyncResult *result;
	GBytes *bytes;

	result = NULL;
	matrix_media_manager_download_async(manager, mxc, NULL, mock_store_result, &result);
	mock_await(&result);
	bytes = matrix_media_manager_download_finish(manager, result, error);
	g_object_unref(result);
	return bytes;
}

static GBytes *
run_download_encrypted(
	MatrixMediaManager  *manager,
	MatrixEncryptedFile *file,
	GError             **error
){
	GAsyncResult *result;
	GBytes *bytes;

	result = NULL;
	matrix_media_manager_download_encrypted_async(manager, file, NULL, mock_store_result, &result);
	mock_await(&result);
	bytes = matrix_media_manager_download_encrypted_finish(manager, result, error);
	g_object_unref(result);
	return bytes;
}

static MatrixServerInfo *
server_info_new(
	const gchar *version
){
	g_autoptr(JsonNode) node = NULL;
	g_autofree gchar *json = NULL;
	MatrixServerInfo *info;
	GError *error;

	json = g_strdup_printf("{\"versions\":[\"r0.6.1\",\"%s\"]}", version);
	node = json_from_string(json, NULL);
	error = NULL;
	info = matrix_server_info_new_from_versions("https://example.org", node, &error);
	g_assert_no_error(error);
	return info;
}

static GBytes *
bytes_from_string(
	const gchar *text
){
	return g_bytes_new(text, strlen(text));
}

/* Scans every file under @dir for @needle. */
static gboolean
dir_contains(
	const gchar *dir_path,
	const gchar *needle
){
	g_autoptr(GDir) dir = NULL;
	const gchar *name;

	dir = g_dir_open(dir_path, 0, NULL);
	g_assert_nonnull(dir);
	while ((name = g_dir_read_name(dir)) != NULL)
	{
		g_autofree gchar *path = NULL;
		g_autofree gchar *contents = NULL;
		gsize len;

		path = g_build_filename(dir_path, name, NULL);
		g_assert_true(g_file_get_contents(path, &contents, &len, NULL));
		if (memmem(contents, len, needle, strlen(needle)) != NULL)
			return TRUE;
	}
	return FALSE;
}

/* Whether any file under @dir_path holds the @len bytes at @needle (binary
 * safe: a ciphertext prefix may hold NUL bytes). */
static gboolean
dir_contains_bytes(
	const gchar   *dir_path,
	gconstpointer  needle,
	gsize          len
){
	g_autoptr(GDir) dir = NULL;
	const gchar *name;

	g_assert_cmpuint(len, >, 0);
	dir = g_dir_open(dir_path, 0, NULL);
	g_assert_nonnull(dir);
	while ((name = g_dir_read_name(dir)) != NULL)
	{
		g_autofree gchar *path = NULL;
		g_autofree gchar *contents = NULL;
		gsize n;

		path = g_build_filename(dir_path, name, NULL);
		g_assert_true(g_file_get_contents(path, &contents, &n, NULL));
		if (memmem(contents, n, needle, len) != NULL)
			return TRUE;
	}
	return FALSE;
}

static guint64
dir_total_size(
	const gchar *dir_path,
	guint       *n_files
){
	g_autoptr(GDir) dir = NULL;
	const gchar *name;
	guint64 total;

	dir = g_dir_open(dir_path, 0, NULL);
	g_assert_nonnull(dir);
	total = 0;
	*n_files = 0;
	while ((name = g_dir_read_name(dir)) != NULL)
	{
		g_autofree gchar *path = NULL;
		GStatBuf st;

		path = g_build_filename(dir_path, name, NULL);
		g_assert_cmpint(g_stat(path, &st), ==, 0);
		g_assert_cmpint(st.st_mode & 0777, ==, 0600);
		total += (guint64)st.st_size;
		(*n_files)++;
	}
	return total;
}

static void
remove_dir(
	const gchar *dir_path
){
	g_autoptr(GDir) dir = NULL;
	const gchar *name;

	dir = g_dir_open(dir_path, 0, NULL);
	if (dir == NULL)
		return;
	while ((name = g_dir_read_name(dir)) != NULL)
	{
		g_autofree gchar *path = NULL;

		path = g_build_filename(dir_path, name, NULL);
		g_unlink(path);
	}
	g_rmdir(dir_path);
}

static GBytes *
cache_key_new(void)
{
	guint8 key[MATRIX_MEDIA_CACHE_KEY_LEN];

	g_assert_true(matrix_secure_random(key, sizeof(key), NULL));
	return g_bytes_new(key, sizeof(key));
}

/* ── encrypted attachments ───────────────────────────────────────────── */

static void
test_encrypted_roundtrip(void)
{
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) cipher = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(MatrixEncryptedFile) parsed = NULL;
	g_autoptr(JsonObject) json = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree guchar *iv = NULL;
	JsonObject *key;
	const gchar *iv_text;
	gsize iv_len;
	guint i;

	plain = bytes_from_string("hello " MARKER " attachment");
	file = matrix_encrypted_file_encrypt(plain, &cipher, &error);
	g_assert_no_error(error);
	g_assert_nonnull(file);
	g_assert_null(matrix_encrypted_file_get_url(file));
	g_assert_cmpuint(g_bytes_get_size(cipher), ==, g_bytes_get_size(plain));
	g_assert_null(memmem(g_bytes_get_data(cipher, NULL), g_bytes_get_size(cipher), MARKER, strlen(MARKER)));

	/* set_url validates. */
	g_assert_false(matrix_encrypted_file_set_url(file, "https://example.org/x", &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/abc", &error));
	g_assert_no_error(error);

	/* JSON shape per spec. */
	json = matrix_encrypted_file_to_json(file);
	g_assert_cmpstr(json_object_get_string_member(json, "v"), ==, "v2");
	g_assert_cmpstr(json_object_get_string_member(json, "url"), ==, "mxc://example.org/abc");
	key = json_object_get_object_member(json, "key");
	g_assert_cmpstr(json_object_get_string_member(key, "kty"), ==, "oct");
	g_assert_cmpstr(json_object_get_string_member(key, "alg"), ==, "A256CTR");
	g_assert_true(json_object_get_boolean_member(key, "ext"));
	g_assert_cmpuint(json_array_get_length(json_object_get_array_member(key, "key_ops")), ==, 2);
	g_assert_null(strchr(json_object_get_string_member(key, "k"), '='));
	g_assert_null(strchr(json_object_get_string_member(key, "k"), '+'));

	/* IV: low 64 bits are zero. */
	iv_text = json_object_get_string_member(json, "iv");
	g_assert_null(strchr(iv_text, '='));
	{
		g_autofree gchar *padded = g_strconcat(iv_text, "==", NULL);

		iv = g_base64_decode(padded, &iv_len);
	}
	g_assert_cmpuint(iv_len, ==, 16);
	for (i = 8; i < 16; i++)
		g_assert_cmpuint(iv[i], ==, 0);

	parsed = matrix_encrypted_file_new_from_json(json, &error);
	g_assert_no_error(error);
	out = matrix_encrypted_file_decrypt(parsed, cipher, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, plain));

	/* Empty attachments work too. */
	{
		g_autoptr(GBytes) empty = g_bytes_new(NULL, 0);
		g_autoptr(GBytes) empty_cipher = NULL;
		g_autoptr(GBytes) empty_out = NULL;
		g_autoptr(MatrixEncryptedFile) empty_file = NULL;

		empty_file = matrix_encrypted_file_encrypt(empty, &empty_cipher, &error);
		g_assert_no_error(error);
		empty_out = matrix_encrypted_file_decrypt(empty_file, empty_cipher, &error);
		g_assert_no_error(error);
		g_assert_cmpuint(g_bytes_get_size(empty_out), ==, 0);
	}
}

static void
test_encrypted_tampered(void)
{
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) cipher = NULL;
	g_autoptr(GBytes) tampered = NULL;
	g_autoptr(GBytes) truncated = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(GError) error = NULL;
	guint8 *copy;
	gsize len;

	plain = bytes_from_string("some attachment body " MARKER);
	file = matrix_encrypted_file_encrypt(plain, &cipher, &error);
	g_assert_no_error(error);

	/* One flipped bit: the hash check fails before any decryption. */
	copy = g_bytes_unref_to_data(g_bytes_ref(cipher), &len);
	copy[3] ^= 0x01;
	tampered = g_bytes_new_take(copy, len);
	g_assert_null(matrix_encrypted_file_decrypt(file, tampered, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);

	truncated = g_bytes_new_from_bytes(cipher, 0, len - 1);
	g_assert_null(matrix_encrypted_file_decrypt(file, truncated, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
}

/*
 * A well-formed but different key cannot be detected by the format: the
 * hash binds the ciphertext only.  Decryption "succeeds" with garbage, so
 * the key must come from an authenticated (encrypted) event.
 */
static void
test_encrypted_wrong_key(void)
{
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) cipher = NULL;
	g_autoptr(GBytes) other_cipher = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(MatrixEncryptedFile) other = NULL;
	g_autoptr(MatrixEncryptedFile) mixed = NULL;
	g_autoptr(JsonObject) json = NULL;
	g_autoptr(JsonObject) other_json = NULL;
	g_autoptr(GError) error = NULL;
	JsonObject *key;

	plain = bytes_from_string("wrong key test " MARKER);
	file = matrix_encrypted_file_encrypt(plain, &cipher, &error);
	g_assert_no_error(error);
	other = matrix_encrypted_file_encrypt(plain, &other_cipher, &error);
	g_assert_no_error(error);
	matrix_encrypted_file_set_url(file, "mxc://example.org/a", NULL);
	matrix_encrypted_file_set_url(other, "mxc://example.org/b", NULL);

	/* Take file's hash and iv, but other's key. */
	json = matrix_encrypted_file_to_json(file);
	other_json = matrix_encrypted_file_to_json(other);
	key = json_object_get_object_member(other_json, "key");
	json_object_set_object_member(json, "key", json_object_ref(key));
	mixed = matrix_encrypted_file_new_from_json(json, &error);
	g_assert_no_error(error);
	out = matrix_encrypted_file_decrypt(mixed, cipher, &error);
	g_assert_no_error(error);
	g_assert_false(g_bytes_equal(out, plain));
	g_assert_null(memmem(g_bytes_get_data(out, NULL), g_bytes_get_size(out), MARKER, strlen(MARKER)));

	/* The other file's ciphertext under this description: hash mismatch. */
	g_clear_pointer(&out, g_bytes_unref);
	out = matrix_encrypted_file_decrypt(file, other_cipher, &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
}

static void
test_encrypted_malformed(void)
{
	static const struct
	{
		const gchar *json;
		gint         code;
	} cases[] = {
#define KEY_OK "{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"ext\":true}"
#define IV_OK "\"AAECAwQFBgcAAAAAAAAAAA\""
#define HASH_OK "{\"sha256\":\"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\"}"
		/* Valid baseline is case 0. */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", 0 },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v1\"}", MATRIX_ERROR_NOT_SUPPORTED },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"hashes\":" HASH_OK "}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"https://e.org/a\",\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_INVALID_ARGUMENT },
		{ "{\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_INVALID_ARGUMENT },
		/* kty */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"RSA\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		/* alg */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A128CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_NOT_SUPPORTED },
		/* key_ops missing / incomplete / wrong type */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",5],\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		/* ext false / missing */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"ext\":false},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\"},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		/* k: bad base64, short, standard alphabet characters, wrong type */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"!!!notbase64!!!\",\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\",\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+\",\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],\"alg\":\"A256CTR\",\"k\":32,\"ext\":true},\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		/* key not an object */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":\"secret\",\"iv\":" IV_OK ",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		/* iv wrong length / garbage */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":\"AAECAwQFBgc\",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":\"AAEC*wQFBgcAAAAAAAAAAA\",\"hashes\":" HASH_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		/* hashes missing / wrong length / not an object */
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"hashes\":{\"sha256\":\"AAAA\"},\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"hashes\":{\"sha512\":\"AAAA\"},\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
		{ "{\"url\":\"mxc://e.org/a\",\"key\":" KEY_OK ",\"iv\":" IV_OK ",\"hashes\":[],\"v\":\"v2\"}", MATRIX_ERROR_DECODE },
#undef KEY_OK
#undef IV_OK
#undef HASH_OK
	};
	guint i;

	for (i = 0; i < G_N_ELEMENTS(cases); i++)
	{
		g_autoptr(JsonNode) node = NULL;
		g_autoptr(GError) error = NULL;
		g_autoptr(MatrixEncryptedFile) file = NULL;

		node = json_from_string(cases[i].json, NULL);
		g_assert_nonnull(node);
		file = matrix_encrypted_file_new_from_json(json_node_get_object(node), &error);
		if (cases[i].code == 0)
		{
			g_assert_no_error(error);
			g_assert_nonnull(file);
		}
		else
		{
			if (file != NULL || error == NULL || error->code != cases[i].code)
				g_error("case %u: expected error %d, got %s", i, cases[i].code,
				        error != NULL ? error->message : "success");
			g_assert_error(error, MATRIX_ERROR, cases[i].code);
		}
	}
	{
		g_autoptr(GError) error = NULL;

		g_assert_null(matrix_encrypted_file_new_from_json(NULL, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE);
	}
}

/* ── uploads ─────────────────────────────────────────────────────────── */

static void
test_upload(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) data = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *uri = NULL;
	const MockRequest *request;
	GAsyncResult *result;

	mock = mock_homeserver_new();
	manager = manager_new(mock, NULL);
	mock_homeserver_add_response(mock, "POST", "/_matrix/media/v3/upload", 200,
	                             "{\"content_uri\":\"mxc://example.org/AbC_-1\"}", NULL, NULL);
	data = bytes_from_string("png bytes");

	result = NULL;
	matrix_media_manager_upload_async(manager, data, "image/png", "a b.png", NULL, mock_store_result, &result);
	mock_await(&result);
	uri = matrix_media_manager_upload_finish(manager, result, &error);
	g_clear_object(&result);
	g_assert_no_error(error);
	g_assert_cmpstr(uri, ==, "mxc://example.org/AbC_-1");
	request = mock_homeserver_last(mock, "/_matrix/media/v3/upload");
	g_assert_cmpstr(request->method, ==, "POST");
	g_assert_cmpstr(request->content_type, ==, "image/png");
	g_assert_cmpstr(request->authorization, ==, "Bearer tok");
	g_assert_cmpstr(request->body, ==, "png bytes");
	g_assert_nonnull(strstr(request->query, "filename=a%20b.png"));

	/* A hostile content_uri in the answer is a protocol error. */
	mock_homeserver_add_response(mock, "POST", "/_matrix/media/v3/upload", 200,
	                             "{\"content_uri\":\"mxc://example.org/../../etc\"}", NULL, NULL);
	g_clear_pointer(&uri, g_free);
	matrix_media_manager_upload_async(manager, data, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	uri = matrix_media_manager_upload_finish(manager, result, &error);
	g_clear_object(&result);
	g_assert_null(uri);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_error(&error);

	/* Over the cap: refused without a request. */
	matrix_media_manager_set_max_upload_size(manager, 4);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 2);
	matrix_media_manager_upload_async(manager, data, NULL, NULL, NULL, mock_store_result, &result);
	mock_await(&result);
	uri = matrix_media_manager_upload_finish(manager, result, &error);
	g_clear_object(&result);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_clear_error(&error);

	/* Header-injection attempts in the content type are refused. */
	matrix_media_manager_set_max_upload_size(manager, 1024);
	matrix_media_manager_upload_async(manager, data, "text/plain\r\nX-Evil: 1", NULL, NULL,
	                                  mock_store_result, &result);
	mock_await(&result);
	uri = matrix_media_manager_upload_finish(manager, result, &error);
	g_clear_object(&result);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 2);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
}

/* ── downloads ───────────────────────────────────────────────────────── */

static void
test_download_authenticated(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(MatrixServerInfo) info = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	const MockRequest *request;

	mock = mock_homeserver_new();
	body = g_bytes_new("\x89PNG\0\x01\x02", 7);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/abc",
	                            serve_bytes, body);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/evil.example/abc",
	                            serve_bytes, body);

	/* No server info: v1.11 assumed. */
	manager = manager_new(mock, NULL);
	g_assert_false(matrix_media_manager_uses_legacy_media(manager));
	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, body));
	request = mock_homeserver_last(mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v1/media/download/example.org/abc");
	g_assert_cmpstr(request->authorization, ==, "Bearer tok");

	/* Media of a foreign server is still fetched from our homeserver. */
	g_clear_pointer(&out, g_bytes_unref);
	out = run_download(manager, "mxc://evil.example/abc", &error);
	g_assert_no_error(error);
	request = mock_homeserver_last(mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v1/media/download/evil.example/abc");
	g_clear_object(&manager);

	/* A v1.11 server: authenticated even with legacy allowed. */
	info = server_info_new("v1.11");
	manager = manager_new(mock, info);
	g_assert_false(matrix_media_manager_uses_legacy_media(manager));
	g_clear_object(&manager);
	g_clear_pointer(&info, matrix_server_info_unref);
	info = server_info_new("v1.17");
	manager = manager_new(mock, info);
	g_assert_false(matrix_media_manager_uses_legacy_media(manager));

	g_clear_object(&manager);
	mock_homeserver_free(mock);
}

static void
test_download_legacy(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(MatrixServerInfo) info = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	const MockRequest *request;

	mock = mock_homeserver_new();
	body = bytes_from_string("legacy");
	mock_homeserver_add_handler(mock, "GET", "/_matrix/media/v3/download/example.org/abc", serve_bytes, body);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/abc",
	                            serve_bytes, body);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/media/v3/thumbnail/example.org/abc", serve_bytes, body);

	/* A pre-1.11 server: legacy, and without credentials. */
	info = server_info_new("v1.10");
	manager = manager_new(mock, info);
	g_assert_true(matrix_media_manager_uses_legacy_media(manager));
	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, body));
	request = mock_homeserver_last(mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/media/v3/download/example.org/abc");
	g_assert_null(request->authorization);
	g_assert_nonnull(strstr(request->query, "allow_redirect=false"));

	{
		GAsyncResult *result = NULL;
		g_autoptr(GBytes) thumb = NULL;

		matrix_media_manager_thumbnail_async(manager, "mxc://example.org/abc", 32, 32,
		                                     MATRIX_THUMBNAIL_METHOD_SCALE, NULL, mock_store_result, &result);
		mock_await(&result);
		thumb = matrix_media_manager_thumbnail_finish(manager, result, &error);
		g_object_unref(result);
		g_assert_no_error(error);
		request = mock_homeserver_last(mock, NULL);
		g_assert_cmpstr(request->path, ==, "/_matrix/media/v3/thumbnail/example.org/abc");
		g_assert_null(request->authorization);
	}

	/* Legacy disabled: the authenticated endpoint is tried instead. */
	matrix_media_manager_set_allow_legacy_media(manager, FALSE);
	g_assert_false(matrix_media_manager_uses_legacy_media(manager));
	g_clear_pointer(&out, g_bytes_unref);
	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	request = mock_homeserver_last(mock, NULL);
	g_assert_cmpstr(request->path, ==, "/_matrix/client/v1/media/download/example.org/abc");
	g_assert_cmpstr(request->authorization, ==, "Bearer tok");

	g_clear_object(&manager);
	mock_homeserver_free(mock);
}

static void
test_download_hostile_mxc(void)
{
	static const gchar * const bad[] = {
		NULL, "", "mxc://", "mxc://example.org", "mxc://example.org/", "mxc:///abc",
		"mxc://example.org/../../_matrix/client/v3/account/whoami", "mxc://example.org/a/b",
		"mxc://example.org/abc?x=1", "mxc://example.org/abc#frag", "mxc://example.org/a%2Fb",
		"https://example.org/abc", "MXC://example.org/abc", "mxc://exa mple.org/abc",
		"mxc://user@example.org/abc", "mxc://example.org/ab.c",
	};
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autofree gchar *huge = NULL;
	guint i;

	mock = mock_homeserver_new();
	manager = manager_new(mock, NULL);
	for (i = 0; i < G_N_ELEMENTS(bad); i++)
	{
		g_autoptr(GError) error = NULL;
		g_autoptr(GBytes) out = NULL;

		out = run_download(manager, bad[i], &error);
		g_assert_null(out);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	}
	{
		g_autoptr(GError) error = NULL;
		g_autoptr(GBytes) out = NULL;
		gchar *id;

		id = g_strnfill(300, 'a');
		huge = g_strconcat("mxc://example.org/", id, NULL);
		g_free(id);
		out = run_download(manager, huge, &error);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	}
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 0);
	g_assert_true(matrix_mxc_uri_is_valid("mxc://example.org:8448/AbC-_9"));
	g_assert_true(matrix_mxc_uri_is_valid("mxc://[::1]:8448/a"));

	g_clear_object(&manager);
	mock_homeserver_free(mock);
}

static void
test_download_too_large(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	gchar *big;

	mock = mock_homeserver_new();
	big = g_strnfill(4096, 'x');
	body = g_bytes_new_take(big, 4096);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/big",
	                            serve_bytes, body);
	manager = manager_new(mock, NULL);
	matrix_media_manager_set_max_download_size(manager, 100);
	out = run_download(manager, "mxc://example.org/big", &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);

	/* Matrix error bodies still map to server errors. */
	g_clear_error(&error);
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/v1/media/download/example.org/gone", 404,
	                             "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"nope\"}", NULL, NULL);
	out = run_download(manager, "mxc://example.org/gone", &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
}

static void
test_thumbnail(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	const MockRequest *request;
	GAsyncResult *result;

	mock = mock_homeserver_new();
	body = bytes_from_string("thumb");
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/thumbnail/example.org/abc",
	                            serve_bytes, body);
	manager = manager_new(mock, NULL);

	result = NULL;
	matrix_media_manager_thumbnail_async(manager, "mxc://example.org/abc", 64, 32,
	                                     MATRIX_THUMBNAIL_METHOD_CROP, NULL, mock_store_result, &result);
	mock_await(&result);
	out = matrix_media_manager_thumbnail_finish(manager, result, &error);
	g_clear_object(&result);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, body));
	request = mock_homeserver_last(mock, NULL);
	g_assert_cmpstr(request->authorization, ==, "Bearer tok");
	g_assert_nonnull(strstr(request->query, "width=64"));
	g_assert_nonnull(strstr(request->query, "height=32"));
	g_assert_nonnull(strstr(request->query, "method=crop"));

	/* Invalid sizes: refused without a request. */
	matrix_media_manager_thumbnail_async(manager, "mxc://example.org/abc", 0, 32,
	                                     MATRIX_THUMBNAIL_METHOD_CROP, NULL, mock_store_result, &result);
	mock_await(&result);
	g_assert_null(matrix_media_manager_thumbnail_finish(manager, result, &error));
	g_clear_object(&result);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 1);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
}

/* ── encrypted upload and download ───────────────────────────────────── */

static void
test_encrypted_upload_download(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GBytes) tampered = NULL;
	g_autoptr(GError) error = NULL;
	GBytes *uploaded;
	const MockRequest *request;
	GAsyncResult *result;
	guint8 *copy;
	gsize len;

	mock = mock_homeserver_new();
	uploaded = NULL;
	mock_homeserver_add_handler(mock, "POST", "/_matrix/media/v3/upload", capture_upload, &uploaded);
	manager = manager_new(mock, NULL);
	plain = bytes_from_string("secret picture " MARKER);

	result = NULL;
	matrix_media_manager_upload_encrypted_async(manager, plain, "pic.png", NULL, mock_store_result, &result);
	mock_await(&result);
	file = matrix_media_manager_upload_encrypted_finish(manager, result, &error);
	g_clear_object(&result);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_encrypted_file_get_url(file), ==, "mxc://example.org/enc1");
	request = mock_homeserver_last(mock, "/_matrix/media/v3/upload");
	g_assert_cmpstr(request->content_type, ==, "application/octet-stream");
	g_assert_true(request->query == NULL || strstr(request->query, "filename") == NULL);
	g_assert_nonnull(uploaded);
	g_assert_null(memmem(g_bytes_get_data(uploaded, NULL), g_bytes_get_size(uploaded), MARKER, strlen(MARKER)));

	/* Download the uploaded ciphertext and decrypt. */
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/enc1",
	                            serve_bytes, uploaded);
	out = run_download_encrypted(manager, file, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, plain));

	/* The server returns altered ciphertext: rejected before decryption. */
	copy = g_bytes_unref_to_data(g_bytes_ref(uploaded), &len);
	copy[0] ^= 0x80;
	tampered = g_bytes_new_take(copy, len);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/enc1",
	                            serve_bytes, tampered);
	g_clear_pointer(&out, g_bytes_unref);
	out = run_download_encrypted(manager, file, &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	g_bytes_unref(uploaded);
}

/* ── cache ───────────────────────────────────────────────────────────── */

static void
test_cache_hit_no_plaintext(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(GBytes) cipher = NULL;
	g_autoptr(GBytes) secret = NULL;
	g_autofree gchar *base = NULL;
	g_autofree gchar *dir = NULL;
	GStatBuf st;
	guint n_files;
	guint i;

	mock = mock_homeserver_new();
	body = bytes_from_string("public image " MARKER);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/abc",
	                            serve_bytes, body);
	manager = manager_new(mock, NULL);

	/* Bad keys are refused. */
	base = g_dir_make_tmp("media-cache-XXXXXX", &error);
	g_assert_no_error(error);
	dir = g_build_filename(base, "cache", NULL);
	{
		g_autoptr(GBytes) short_key = g_bytes_new("0123456789abcdef", 16);

		g_assert_false(matrix_media_manager_set_cache(manager, dir, short_key, 1 << 20, &error));
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_KEY);
		g_clear_error(&error);
	}

	key = cache_key_new();
	g_assert_true(matrix_media_manager_set_cache(manager, dir, key, 1 << 20, &error));
	g_assert_no_error(error);
	g_assert_cmpint(g_stat(dir, &st), ==, 0);
	g_assert_cmpint(st.st_mode & 0777, ==, 0700);

	/* First download fetches; the next ones are served from the cache. */
	for (i = 0; i < 3; i++)
	{
		g_autoptr(GBytes) out = NULL;

		out = run_download(manager, "mxc://example.org/abc", &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, body));
	}
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 1);

	/* Encrypted attachment through the cache: ciphertext only, wrapped. */
	secret = bytes_from_string("e2ee " MARKER " e2ee");
	file = matrix_encrypted_file_encrypt(secret, &cipher, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/enc", &error));
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/enc",
	                            serve_bytes, cipher);
	for (i = 0; i < 2; i++)
	{
		g_autoptr(GBytes) out = NULL;

		out = run_download_encrypted(manager, file, &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, secret));
	}
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 2);

	/* Nothing on disk reveals the plaintext, the ciphertext or the URI. */
	dir_total_size(dir, &n_files);
	g_assert_cmpuint(n_files, ==, 2);
	g_assert_false(dir_contains(dir, MARKER));
	g_assert_false(dir_contains(dir, "example.org"));
	/* the first 12 ciphertext bytes, compared as bytes: copied as a C
	 * string they stopped at a NUL, and a ciphertext starting with 0x00
	 * (1 in 256) gave an empty needle that every file "contains" */
	g_assert_cmpuint(g_bytes_get_size(cipher), >=, 12);
	g_assert_false(dir_contains_bytes(dir, g_bytes_get_data(cipher, NULL), 12));

	/* A second manager with another key cannot read the entries. */
	{
		g_autoptr(MatrixMediaManager) other = NULL;
		g_autoptr(GBytes) other_key = cache_key_new();
		g_autoptr(GBytes) out = NULL;

		other = manager_new(mock, NULL);
		g_assert_true(matrix_media_manager_set_cache(other, dir, other_key, 1 << 20, &error));
		out = run_download(other, "mxc://example.org/abc", &error);
		g_assert_no_error(error);
		g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 3);
	}

	g_assert_true(matrix_media_manager_clear_cache(manager, &error));
	dir_total_size(dir, &n_files);
	g_assert_cmpuint(n_files, ==, 0);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	remove_dir(dir);
	g_rmdir(base);
}

/*
 * VENTURE #831 item 1: an encrypted attachment's ciphertext was cached
 * before its hash was checked, and a cache hit that failed the hash was
 * served as the error for good -- the cache never went back to the
 * network.  A download that fails the hash must leave nothing behind, and
 * an entry already in the cache that fails it (cached by an earlier
 * version, or by a plain download of the same URI) must be removed and
 * the file fetched again.
 */
static void
test_cache_hash_mismatch_evicted(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) secret = NULL;
	g_autoptr(GBytes) cipher = NULL;
	g_autoptr(GBytes) tampered = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *base = NULL;
	g_autofree gchar *dir = NULL;
	const gchar *path;
	guint8 *copy;
	gsize len;
	guint n_files;

	mock = mock_homeserver_new();
	manager = manager_new(mock, NULL);
	base = g_dir_make_tmp("media-cache-XXXXXX", &error);
	g_assert_no_error(error);
	dir = g_build_filename(base, "cache", NULL);
	key = cache_key_new();
	g_assert_true(matrix_media_manager_set_cache(manager, dir, key, 1 << 20, &error));
	g_assert_no_error(error);

	secret = bytes_from_string("e2ee " MARKER " e2ee");
	file = matrix_encrypted_file_encrypt(secret, &cipher, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/enc", &error));
	copy = g_bytes_unref_to_data(g_bytes_ref(cipher), &len);
	copy[0] ^= 0x80;
	tampered = g_bytes_new_take(copy, len);
	path = "/_matrix/client/v1/media/download/example.org/enc";

	/* Bad ciphertext from the server: refused, and not cached. */
	mock_homeserver_add_handler(mock, "GET", path, serve_bytes, tampered);
	out = run_download_encrypted(manager, file, &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE);
	g_clear_error(&error);
	dir_total_size(dir, &n_files);
	g_assert_cmpuint(n_files, ==, 0);

	/* The server now has the right bytes: the next request fetches them. */
	mock_homeserver_add_handler(mock, "GET", path, serve_bytes, cipher);
	out = run_download_encrypted(manager, file, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, secret));
	g_assert_cmpuint(mock_homeserver_count(mock, path), ==, 2);
	g_clear_pointer(&out, g_bytes_unref);

	/* A bad entry already in the cache (a plain download of the same URI
	 * stores what it got, unchecked): removed, and the file refetched. */
	g_assert_true(matrix_media_manager_clear_cache(manager, &error));
	g_assert_no_error(error);
	mock_homeserver_add_handler(mock, "GET", path, serve_bytes, tampered);
	out = run_download(manager, "mxc://example.org/enc", &error);
	g_assert_no_error(error);
	g_clear_pointer(&out, g_bytes_unref);
	dir_total_size(dir, &n_files);
	g_assert_cmpuint(n_files, ==, 1);

	mock_homeserver_add_handler(mock, "GET", path, serve_bytes, cipher);
	out = run_download_encrypted(manager, file, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, secret));
	g_assert_cmpuint(mock_homeserver_count(mock, path), ==, 4);
	g_clear_pointer(&out, g_bytes_unref);

	/* And the good copy is what the cache holds now: no further request. */
	out = run_download_encrypted(manager, file, &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, secret));
	g_assert_cmpuint(mock_homeserver_count(mock, path), ==, 4);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	remove_dir(dir);
	g_rmdir(base);
}

static void
test_cache_tampered(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GDir) listing = NULL;
	g_autofree gchar *dir = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *contents = NULL;
	gsize len;

	mock = mock_homeserver_new();
	body = bytes_from_string("tamper me " MARKER);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/abc",
	                            serve_bytes, body);
	manager = manager_new(mock, NULL);
	dir = g_dir_make_tmp("media-cache-XXXXXX", &error);
	g_assert_no_error(error);
	key = cache_key_new();
	g_assert_true(matrix_media_manager_set_cache(manager, dir, key, 1 << 20, &error));

	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 1);

	/* Flip a ciphertext byte in the single entry. */
	listing = g_dir_open(dir, 0, NULL);
	path = g_build_filename(dir, g_dir_read_name(listing), NULL);
	g_assert_true(g_file_get_contents(path, &contents, &len, NULL));
	contents[len / 2] ^= 0x01;
	g_assert_true(g_file_set_contents(path, contents, (gssize)len, NULL));

	/* The tag check fails: the entry is dropped and refetched. */
	g_clear_pointer(&out, g_bytes_unref);
	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, body));
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 2);

	/* Truncated garbage: same. */
	g_assert_true(g_file_set_contents(path, "MMC1", 4, NULL));
	g_clear_pointer(&out, g_bytes_unref);
	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, body));
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 3);

	/* And the refreshed entry is served from cache again. */
	g_clear_pointer(&out, g_bytes_unref);
	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 3);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	remove_dir(dir);
}

/* Where the cache did its disk I/O: counted by the test hook. */
static GThread *io_main_thread;
static gint io_on_main;
static gint io_total;

static void
count_cache_io(
	const gchar *operation
){
	(void)operation;
	g_atomic_int_inc(&io_total);
	if (g_thread_self() == io_main_thread)
		g_atomic_int_inc(&io_on_main);
}

/*
 * The cache reads and decrypts whole files, writes and fsyncs new ones
 * and scans the directory to evict: none of it may run on the main loop.
 * A miss (lookup + store) and a hit (lookup) all happen on worker
 * threads, and the results are the same as before.
 */
static void
test_cache_off_main_thread(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *dir = NULL;
	guint i;

	mock = mock_homeserver_new();
	body = bytes_from_string("threaded " MARKER);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/abc",
	                            serve_bytes, body);
	manager = manager_new(mock, NULL);
	dir = g_dir_make_tmp("media-cache-XXXXXX", &error);
	g_assert_no_error(error);
	key = cache_key_new();
	g_assert_true(matrix_media_manager_set_cache(manager, dir, key, 1 << 20, &error));

	io_main_thread = g_thread_self();
	g_atomic_int_set(&io_on_main, 0);
	g_atomic_int_set(&io_total, 0);
	matrix_media_cache_set_io_hook_for_testing(count_cache_io);
	for (i = 0; i < 2; i++)
	{
		g_autoptr(GBytes) out = NULL;

		out = run_download(manager, "mxc://example.org/abc", &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, body));
	}
	matrix_media_cache_set_io_hook_for_testing(NULL);
	/* one fetch: the second download was a cache hit */
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 1);
	g_assert_cmpint(g_atomic_int_get(&io_total), ==, 3);
	g_assert_cmpint(g_atomic_int_get(&io_on_main), ==, 0);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	remove_dir(dir);
}

static void
test_cache_eviction(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autoptr(GPtrArray) bodies = NULL;
	g_autofree gchar *dir = NULL;
	guint64 total;
	guint n_files;
	guint i;

	mock = mock_homeserver_new();
	bodies = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
	for (i = 0; i < 6; i++)
	{
		g_autofree gchar *path = g_strdup_printf("/_matrix/client/v1/media/download/example.org/m%u", i);
		GBytes *body;

		body = g_bytes_new_take(g_strnfill(1000, (gchar)('a' + i)), 1000);
		g_ptr_array_add(bodies, body);
		mock_homeserver_add_handler(mock, "GET", path, serve_bytes, body);
	}
	manager = manager_new(mock, NULL);
	dir = g_dir_make_tmp("media-cache-XXXXXX", &error);
	g_assert_no_error(error);
	key = cache_key_new();
	g_assert_true(matrix_media_manager_set_cache(manager, dir, key, 3200, &error));

	for (i = 0; i < 6; i++)
	{
		g_autofree gchar *mxc = g_strdup_printf("mxc://example.org/m%u", i);
		g_autoptr(GBytes) out = NULL;

		out = run_download(manager, mxc, &error);
		g_assert_no_error(error);
		total = dir_total_size(dir, &n_files);
		g_assert_cmpuint(total, <=, 3200);
	}
	g_assert_cmpuint(n_files, ==, 3);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 6);

	/* The most recent entry is still cached, the oldest was evicted. */
	{
		g_autoptr(GBytes) out = NULL;

		out = run_download(manager, "mxc://example.org/m5", &error);
		g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 6);
		g_clear_pointer(&out, g_bytes_unref);
		out = run_download(manager, "mxc://example.org/m0", &error);
		g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 7);
	}

	/* An entry larger than the whole cache is not stored. */
	matrix_media_manager_set_cache(manager, dir, key, 500, &error);
	g_assert_no_error(error);
	matrix_media_manager_clear_cache(manager, NULL);
	{
		g_autoptr(GBytes) out = run_download(manager, "mxc://example.org/m1", &error);

		g_assert_no_error(error);
	}
	dir_total_size(dir, &n_files);
	g_assert_cmpuint(n_files, ==, 0);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	remove_dir(dir);
}

/* ── URL previews ────────────────────────────────────────────────────── */

static JsonNode *
run_preview(
	MatrixMediaManager *manager,
	const gchar        *url,
	gboolean            encrypted,
	GError            **error
){
	GAsyncResult *result;
	JsonNode *node;

	result = NULL;
	matrix_media_manager_preview_url_async(manager, url, 1234, encrypted, NULL, mock_store_result, &result);
	mock_await(&result);
	node = matrix_media_manager_preview_url_finish(manager, result, error);
	g_object_unref(result);
	return node;
}

static void
test_preview_url(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;
	const MockRequest *request;

	mock = mock_homeserver_new();
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/v1/media/preview_url", 200,
	                             "{\"og:title\":\"Example\"}", NULL, NULL);
	manager = manager_new(mock, NULL);

	/* Off by default. */
	node = run_preview(manager, "https://example.com/", FALSE, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);

	/* Never for encrypted rooms, even when enabled. */
	matrix_media_manager_set_allow_url_previews(manager, TRUE);
	node = run_preview(manager, "https://example.com/", TRUE, &error);
	g_assert_null(node);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);

	/* Only http(s). */
	node = run_preview(manager, "file:///etc/passwd", FALSE, &error);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT);
	g_clear_error(&error);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 0);

	node = run_preview(manager, "https://example.com/a?b=c", FALSE, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(json_object_get_string_member(json_node_get_object(node), "og:title"), ==, "Example");
	request = mock_homeserver_last(mock, NULL);
	g_assert_cmpstr(request->authorization, ==, "Bearer tok");
	g_assert_nonnull(strstr(request->query, "url=https"));
	g_assert_nonnull(strstr(request->query, "ts=1234"));

	g_clear_object(&manager);
	mock_homeserver_free(mock);
}

static MatrixUrlPreview *
parse_preview(
	const gchar *json,
	GError     **error
){
	g_autoptr(JsonNode) node = NULL;

	node = json_from_string(json, NULL);
	g_assert_nonnull(node);
	return matrix_url_preview_new_from_json(json_node_get_object(node), error);
}

/* MatrixUrlPreview: sanitised text, mxc-only images, bounded numbers. */
static void
test_url_preview_parse(void)
{
	g_autoptr(MatrixUrlPreview) preview = NULL;
	g_autoptr(MatrixUrlPreview) hostile = NULL;
	g_autoptr(MatrixUrlPreview) none = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *long_json = NULL;
	g_autofree gchar *long_title = NULL;

	preview = parse_preview("{\"og:title\":\"  Steak \\n& Eggs  \",\"og:description\":\"Tallow-fried\","
	                        "\"og:site_name\":\"Grill\",\"og:image\":\"mxc://example.org/img\","
	                        "\"og:image:type\":\"image/png\",\"og:image:width\":640,\"og:image:height\":480,"
	                        "\"matrix:image:size\":12345}", &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_url_preview_get_title(preview), ==, "Steak  & Eggs");
	g_assert_cmpstr(matrix_url_preview_get_description(preview), ==, "Tallow-fried");
	g_assert_cmpstr(matrix_url_preview_get_site_name(preview), ==, "Grill");
	g_assert_cmpstr(matrix_url_preview_get_image_url(preview), ==, "mxc://example.org/img");
	g_assert_cmpstr(matrix_url_preview_get_image_mimetype(preview), ==, "image/png");
	g_assert_cmpint(matrix_url_preview_get_image_width(preview), ==, 640);
	g_assert_cmpint(matrix_url_preview_get_image_height(preview), ==, 480);
	g_assert_cmpint(matrix_url_preview_get_image_size(preview), ==, 12345);

	/* Hostile: bidi override and controls stripped, invalid UTF-8
	 * repaired, an http image never handed on (no fetch leaks the user
	 * to the page), wrong types and out-of-range numbers dropped. */
	hostile = parse_preview("{\"og:title\":\"evil\\u202egnp.exe\\u0007\",\"og:description\":42,"
	                        "\"og:image\":\"https://tracker.example/pixel.png\",\"og:image:type\":\"text/html\","
	                        "\"og:image:width\":-1,\"og:image:height\":1000000,\"matrix:image:size\":\"9\"}",
	                        &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_url_preview_get_title(hostile), ==, "evilgnp.exe");
	g_assert_null(matrix_url_preview_get_description(hostile));
	g_assert_null(matrix_url_preview_get_image_url(hostile));
	g_assert_null(matrix_url_preview_get_image_mimetype(hostile));
	g_assert_cmpint(matrix_url_preview_get_image_width(hostile), ==, -1);
	g_assert_cmpint(matrix_url_preview_get_image_height(hostile), ==, -1);
	g_assert_cmpint(matrix_url_preview_get_image_size(hostile), ==, -1);

	/* Over-long text is cut to the bound, in characters. */
	long_title = g_strnfill(MATRIX_URL_PREVIEW_MAX_TITLE * 4, 'x');
	long_json = g_strdup_printf("{\"og:title\":\"%s\"}", long_title);
	g_clear_pointer(&preview, matrix_url_preview_unref);
	preview = parse_preview(long_json, &error);
	g_assert_no_error(error);
	g_assert_cmpuint(g_utf8_strlen(matrix_url_preview_get_title(preview), -1), ==, MATRIX_URL_PREVIEW_MAX_TITLE);

	/* Nothing usable: no preview. */
	none = parse_preview("{\"og:title\":\"\\u200e \\u0001\",\"og:image\":\"mxc://bad/../x\",\"og:site_name\":\"s\"}",
	                     &error);
	g_assert_null(none);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
}

/* The parsed convenience keeps every refusal of preview_url_async(). */
static void
test_url_preview_async(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(MatrixUrlPreview) preview = NULL;
	g_autoptr(GError) error = NULL;
	GAsyncResult *result;

	mock = mock_homeserver_new();
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/v1/media/preview_url", 200,
	                             "{\"og:title\":\"Example\",\"og:image\":\"mxc://example.org/i\"}", NULL, NULL);
	manager = manager_new(mock, NULL);

	/* Off by default, never for encrypted rooms: no request. */
	result = NULL;
	matrix_media_manager_get_url_preview_async(manager, "https://example.com/", -1, FALSE, NULL, mock_store_result,
	                                           &result);
	mock_await(&result);
	g_assert_null(matrix_media_manager_get_url_preview_finish(manager, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED);
	g_clear_error(&error);
	g_clear_object(&result);
	matrix_media_manager_set_allow_url_previews(manager, TRUE);
	matrix_media_manager_get_url_preview_async(manager, "https://example.com/", -1, TRUE, NULL, mock_store_result,
	                                           &result);
	mock_await(&result);
	g_assert_null(matrix_media_manager_get_url_preview_finish(manager, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED);
	g_clear_error(&error);
	g_clear_object(&result);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 0);

	/* Enabled, unencrypted: the authenticated v1 endpoint, parsed. */
	matrix_media_manager_get_url_preview_async(manager, "https://example.com/", -1, FALSE, NULL, mock_store_result,
	                                           &result);
	mock_await(&result);
	preview = matrix_media_manager_get_url_preview_finish(manager, result, &error);
	g_assert_no_error(error);
	g_clear_object(&result);
	g_assert_cmpstr(matrix_url_preview_get_title(preview), ==, "Example");
	g_assert_cmpstr(matrix_url_preview_get_image_url(preview), ==, "mxc://example.org/i");
	g_assert_cmpstr(mock_homeserver_last(mock, NULL)->authorization, ==, "Bearer tok");
	g_assert_cmpstr(mock_homeserver_last(mock, NULL)->path, ==, "/_matrix/client/v1/media/preview_url");

	/* A non-object answer is a protocol error. */
	mock_homeserver_add_response(mock, "GET", "/_matrix/client/v1/media/preview_url", 200, "[1]", NULL, NULL);
	matrix_media_manager_get_url_preview_async(manager, "https://example.com/", -1, FALSE, NULL, mock_store_result,
	                                           &result);
	mock_await(&result);
	g_assert_null(matrix_media_manager_get_url_preview_finish(manager, result, &error));
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL);
	g_clear_object(&result);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
}

/*
 * The content an encrypted attachment's info writes keeps its file
 * (url, key, iv, hashes) after the info is dropped: dropping it wipes the
 * info's own copy of the key, never the content's.  The content is sent
 * later, encrypted only when the room's session is ready, so a shared
 * copy went out emptied ("url":"", "iv":"") and showed as a blank image.
 */
static void
test_media_info_content_outlives_info(void)
{
	g_autoptr(GBytes) plain = g_bytes_new_static("attachment bytes", 16);
	g_autoptr(GBytes) cipher = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(JsonObject) json = NULL;
	g_autoptr(JsonObject) content = json_object_new();
	g_autoptr(MatrixMediaInfo) parsed = NULL;
	g_autoptr(GError) error = NULL;
	MatrixMediaInfo *info;
	JsonObject *written;
	g_autofree gchar *iv = NULL;
	g_autofree gchar *k = NULL;

	file = matrix_encrypted_file_encrypt(plain, &cipher, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/enc1", &error));
	json = matrix_encrypted_file_to_json(file);
	iv = g_strdup(json_object_get_string_member(json, "iv"));
	k = g_strdup(json_object_get_string_member(json_object_get_object_member(json, "key"), "k"));
	info = matrix_media_info_new_encrypted(json, "image/png", &error);
	g_assert_no_error(error);
	matrix_media_info_set_size(info, 16);
	matrix_media_info_write_to_content(info, content);
	json_object_set_string_member(content, "msgtype", "m.image");
	json_object_set_string_member(content, "body", "a.png");
	matrix_media_info_unref(info);

	written = json_object_get_object_member(content, "file");
	g_assert_nonnull(written);
	g_assert_cmpstr(json_object_get_string_member(written, "url"), ==, "mxc://example.org/enc1");
	g_assert_cmpstr(json_object_get_string_member(written, "iv"), ==, iv);
	g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(written, "key"), "k"), ==, k);
	parsed = matrix_media_info_new_from_content(content, &error);
	g_assert_no_error(error);
	g_assert_cmpstr(matrix_media_info_get_url(parsed), ==, "mxc://example.org/enc1");
}

/* A copied event content keeps its members in their order (a client that
 * compares the text of what it wrote with what came back must see the
 * same text). */
static void
test_media_info_copy_keeps_order(void)
{
	g_autoptr(GError) error = NULL;
	g_autoptr(MatrixMediaInfo) info = NULL;
	g_autoptr(JsonObject) content = json_object_new();
	g_autoptr(JsonParser) parser = json_parser_new();
	g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
	g_autofree gchar *text = NULL;
	static const gchar file[] =
		"{\"v\":\"v2\",\"url\":\"mxc://example.org/enc1\",\"key\":{\"kty\":\"oct\",\"key_ops\":[\"encrypt\",\"decrypt\"],"
		"\"alg\":\"A256CTR\",\"k\":\"qcHVMSgYg-71CauWBezXI5qkaRb0LuIy-Wx5kIaHMIA\",\"ext\":true},"
		"\"iv\":\"X85+XgHN+HEAAAAAAAAAAA\",\"hashes\":{\"sha256\":\"0gDNhmz5wDiIqqcNdbP9JvtXyNcO4yTLv6jF2cm7Pag\"}}";

	g_assert_true(json_parser_load_from_data(parser, file, -1, &error));
	info = matrix_media_info_new_encrypted(json_node_get_object(json_parser_get_root(parser)), "image/png", &error);
	g_assert_no_error(error);
	matrix_media_info_write_to_content(info, content);
	json_node_set_object(node, json_object_get_object_member(content, "file"));
	text = json_to_string(node, FALSE);
	/* the order matrix_encrypted_file_to_json() writes, kept by the copy */
	{
		g_autoptr(JsonObject) direct = NULL;
		g_autoptr(JsonNode) direct_node = json_node_new(JSON_NODE_OBJECT);
		g_autofree gchar *expected = NULL;
		g_autoptr(MatrixEncryptedFile) parsed = NULL;

		parsed = matrix_encrypted_file_new_from_json(json_node_get_object(json_parser_get_root(parser)), &error);
		g_assert_no_error(error);
		direct = matrix_encrypted_file_to_json(parsed);
		json_node_set_object(direct_node, direct);
		expected = json_to_string(direct_node, FALSE);
		g_assert_cmpstr(text, ==, expected);
	}
}

/* ── #593: cache setup and clear off the main loop ───────────────────── */

#define SETUP_STALL_MS (150)
#define SETUP_GAP_MS   (120)

static gint    setup_stall_ms;
static gint    setup_creates;
static gint    setup_clears;
static gint64  beat_last;
static gint64  beat_max_gap;

/* Stalls cache creation and clearing (on whatever thread runs them),
 * counting the ones that ran on the main thread as io_on_main. */
static void
stall_cache_io(
	const gchar *operation
){
	if (g_strcmp0(operation, "create") == 0)
		g_atomic_int_inc(&setup_creates);
	else if (g_strcmp0(operation, "clear") == 0)
		g_atomic_int_inc(&setup_clears);
	if (g_thread_self() == io_main_thread)
		g_atomic_int_inc(&io_on_main);
	if (g_atomic_int_get(&setup_stall_ms) > 0)
		g_usleep((gulong)g_atomic_int_get(&setup_stall_ms) * 1000);
}

static gboolean
on_setup_beat(
	gpointer user_data
){
	gint64 now = g_get_monotonic_time();

	if (now - beat_last > beat_max_gap)
		beat_max_gap = now - beat_last;
	beat_last = now;
	return G_SOURCE_CONTINUE;
}

/*
 * Enabling the cache creates its directory and clearing it walks and
 * unlinks every entry: with the hook stalling both, the async calls run
 * them on a worker, never on the main thread, and a heartbeat on the
 * main context keeps ticking.  Two set_cache_async() in a row: the later
 * call's cache is the one installed, whichever finishes first.
 */
static void
test_cache_setup_off_main_thread(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GAsyncResult) first = NULL;
	g_autoptr(GAsyncResult) second = NULL;
	g_autoptr(GAsyncResult) cleared = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *dir = NULL;
	g_autofree gchar *other = NULL;
	g_autofree gchar *nested = NULL;
	guint beat;

	mock = mock_homeserver_new();
	body = bytes_from_string("setup " MARKER);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/abc",
	                            serve_bytes, body);
	manager = manager_new(mock, NULL);
	dir = g_dir_make_tmp("media-cache-XXXXXX", &error);
	g_assert_no_error(error);
	other = g_dir_make_tmp("media-cache-XXXXXX", &error);
	g_assert_no_error(error);
	nested = g_build_filename(dir, "nested", NULL);
	key = cache_key_new();

	io_main_thread = g_thread_self();
	g_atomic_int_set(&io_on_main, 0);
	g_atomic_int_set(&setup_creates, 0);
	g_atomic_int_set(&setup_clears, 0);
	g_atomic_int_set(&setup_stall_ms, SETUP_STALL_MS);
	matrix_media_cache_set_io_hook_for_testing(stall_cache_io);
	beat_last = g_get_monotonic_time();
	beat_max_gap = 0;
	beat = g_timeout_add(2, on_setup_beat, NULL);

	/* the first call is superseded by the second */
	matrix_media_manager_set_cache_async(manager, other, key, 1 << 20, NULL, mock_store_result, &first);
	matrix_media_manager_set_cache_async(manager, nested, key, 1 << 20, NULL, mock_store_result, &second);
	mock_await(&first);
	mock_await(&second);
	g_assert_true(matrix_media_manager_set_cache_finish(manager, first, &error));
	g_assert_no_error(error);
	g_assert_true(matrix_media_manager_set_cache_finish(manager, second, &error));
	g_assert_no_error(error);
	g_assert_true(g_file_test(nested, G_FILE_TEST_IS_DIR));

	/* a download lands in the cache under "nested", then it is cleared */
	g_atomic_int_set(&setup_stall_ms, 0);
	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	g_assert_true(g_bytes_equal(out, body));
	g_atomic_int_set(&setup_stall_ms, SETUP_STALL_MS);
	matrix_media_manager_clear_cache_async(manager, NULL, mock_store_result, &cleared);
	mock_await(&cleared);
	g_assert_true(matrix_media_manager_clear_cache_finish(manager, cleared, &error));
	g_assert_no_error(error);

	g_atomic_int_set(&setup_stall_ms, 0);
	on_setup_beat(NULL);
	g_source_remove(beat);
	matrix_media_cache_set_io_hook_for_testing(NULL);
	g_assert_cmpint(g_atomic_int_get(&setup_creates), ==, 2);
	g_assert_cmpint(g_atomic_int_get(&setup_clears), ==, 1);
	g_assert_cmpint(g_atomic_int_get(&io_on_main), ==, 0);
	g_assert_cmpint(beat_max_gap / 1000, <, SETUP_GAP_MS);
	{
		g_autoptr(GDir) listing = g_dir_open(nested, 0, NULL);

		g_assert_nonnull(listing);
		g_assert_null(g_dir_read_name(listing));
	}

	/* a refetch: the cache was emptied, so the server is asked again */
	g_clear_pointer(&out, g_bytes_unref);
	out = run_download(manager, "mxc://example.org/abc", &error);
	g_assert_no_error(error);
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 2);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	remove_dir(nested);
	remove_dir(dir);
	remove_dir(other);
}

/* ── #737: a byte limit per download request ─────────────────────────── */

#define LIMIT_BYTES  (256 * 1024)          /* the request's own limit */
#define STREAM_TOTAL (16 * 1024 * 1024)    /* what the hostile server would send */
#define STREAM_CHUNK (64 * 1024)           /* one paced write */
#define STREAM_SLACK (1024 * 1024)         /* overshoot allowed past a limit */
#define WATCHDOG_S   (60)

/*
 * A server that streams @body in paced chunks with chunked transfer
 * encoding, so nothing in the headers can be used to refuse it early:
 * the only `Content-Length` it sends (when @declared is set) names a
 * size smaller than the body, and chunked framing overrides it.  One
 * chunk goes out per millisecond, which keeps the socket buffers from
 * soaking up megabytes the client never read: what the server counts as
 * written is, within a chunk or two, what the client received.
 */
typedef struct
{
	GBytes            *body;
	gsize              offset;     /* next byte to append */
	guint64            declared;   /* a lying Content-Length, or 0 */
	SoupServerMessage *msg;        /* the response in flight */
	GSource           *pace;
	guint64            written;    /* body bytes the server put on the wire */
	gboolean           finished;   /* the response ended (done or aborted) */
	guint              requests;
} StreamServe;

static void
stream_serve_stop(
	StreamServe *serve
){
	if (serve->pace != NULL)
	{
		g_source_destroy(serve->pace);
		g_clear_pointer(&serve->pace, g_source_unref);
	}
	g_clear_object(&serve->msg);
}

static void
on_stream_wrote_body_data(
	SoupServerMessage *msg,
	guint              chunk_size,
	gpointer           user_data
){
	((StreamServe *)user_data)->written += chunk_size;
}

static void
on_stream_finished(
	SoupServerMessage *msg,
	gpointer           user_data
){
	StreamServe *serve;

	serve = (StreamServe *)user_data;
	serve->finished = TRUE;
	g_signal_handlers_disconnect_by_data(msg, serve);
	stream_serve_stop(serve);
}

/* Appends the next chunk (or ends the body) and wakes the writer. */
static gboolean
on_stream_pace(
	gpointer user_data
){
	StreamServe *serve;
	SoupMessageBody *response;
	gsize total;

	serve = (StreamServe *)user_data;
	if (serve->msg == NULL)
		return G_SOURCE_REMOVE;
	response = soup_server_message_get_response_body(serve->msg);
	total = g_bytes_get_size(serve->body);
	if (serve->offset < total)
	{
		g_autoptr(GBytes) chunk = NULL;
		gsize len;

		len = MIN((gsize)STREAM_CHUNK, total - serve->offset);
		chunk = g_bytes_new_from_bytes(serve->body, serve->offset, len);
		serve->offset += len;
		soup_message_body_append_bytes(response, chunk);
	}
	if (serve->offset >= total)
		soup_message_body_complete(response);
	soup_server_message_unpause(serve->msg);
	if (serve->offset >= total)
	{
		/* the body is complete: nothing more to pace */
		g_clear_pointer(&serve->pace, g_source_unref);
		return G_SOURCE_REMOVE;
	}
	return G_SOURCE_CONTINUE;
}

static void
serve_stream(
	MockHomeserver    *mock,
	SoupServerMessage *msg,
	const MockRequest *request,
	gpointer           user_data
){
	StreamServe *serve;
	SoupMessageHeaders *headers;

	serve = (StreamServe *)user_data;
	stream_serve_stop(serve);
	serve->requests++;
	serve->offset = 0;
	serve->written = 0;
	serve->finished = FALSE;
	serve->msg = g_object_ref(msg);

	soup_server_message_set_status(msg, 200, NULL);
	headers = soup_server_message_get_response_headers(msg);
	soup_message_headers_set_content_type(headers, "application/octet-stream", NULL);
	soup_message_headers_set_encoding(headers, SOUP_ENCODING_CHUNKED);
	if (serve->declared > 0)
	{
		g_autofree gchar *value = g_strdup_printf("%" G_GUINT64_FORMAT, serve->declared);

		soup_message_headers_append(headers, "Content-Length", value);
	}
	g_signal_connect(msg, "wrote-body-data", G_CALLBACK(on_stream_wrote_body_data), serve);
	g_signal_connect(msg, "finished", G_CALLBACK(on_stream_finished), serve);
	soup_server_message_pause(msg);

	serve->pace = g_timeout_source_new(1);
	g_source_set_callback(serve->pace, on_stream_pace, serve, NULL);
	g_source_attach(serve->pace, NULL);
}

/* @len bytes of a non-repeating-looking pattern (no compression games). */
static GBytes *
pattern_bytes(
	gsize len
){
	guint8 *data;
	gsize i;

	data = g_malloc(len);
	for (i = 0; i < len; i++)
		data[i] = (guint8)((i * 2654435761u) >> 13);
	return g_bytes_new_take(data, len);
}

static gboolean
on_watchdog(
	gpointer user_data
){
	g_error("watchdog: %s did not finish within %d s", (const gchar *)user_data, WATCHDOG_S);
	return G_SOURCE_REMOVE;
}

/* Iterates the default context until *@done (or the watchdog fails the
 * test: no wait in this suite can hang the run). */
static void
wait_watched(
	const gboolean *done,
	const gchar    *what
){
	GSource *watchdog;

	watchdog = g_timeout_source_new_seconds(WATCHDOG_S);
	g_source_set_callback(watchdog, on_watchdog, (gpointer)what, NULL);
	g_source_attach(watchdog, NULL);
	while (!*done)
		g_main_context_iteration(NULL, TRUE);
	g_source_destroy(watchdog);
	g_source_unref(watchdog);
}

typedef struct
{
	GAsyncResult *result;
	gboolean      done;
} Await;

static void
await_store(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	Await *await;

	await = (Await *)user_data;
	await->result = g_object_ref(result);
	await->done = TRUE;
}

/* Runs one download: plain when @file is NULL, else encrypted; through
 * the _full calls when @full, else the original ones.  Waits for the
 * server side too, so @serve->written is final when this returns. */
static GBytes *
run_limited(
	MatrixMediaManager  *manager,
	StreamServe         *serve,
	const gchar         *mxc,
	MatrixEncryptedFile *file,
	gboolean             full,
	guint64              max_bytes,
	GError             **error
){
	Await await;
	GBytes *bytes;

	memset(&await, 0, sizeof(await));
	if (file == NULL && full)
		matrix_media_manager_download_full_async(manager, mxc, max_bytes, NULL, await_store, &await);
	else if (file == NULL)
		matrix_media_manager_download_async(manager, mxc, NULL, await_store, &await);
	else if (full)
		matrix_media_manager_download_encrypted_full_async(manager, file, max_bytes, NULL, await_store, &await);
	else
		matrix_media_manager_download_encrypted_async(manager, file, NULL, await_store, &await);
	wait_watched(&await.done, "the download");

	if (file == NULL && full)
		bytes = matrix_media_manager_download_full_finish(manager, await.result, error);
	else if (file == NULL)
		bytes = matrix_media_manager_download_finish(manager, await.result, error);
	else if (full)
		bytes = matrix_media_manager_download_encrypted_full_finish(manager, await.result, error);
	else
		bytes = matrix_media_manager_download_encrypted_finish(manager, await.result, error);
	g_object_unref(await.result);

	/* a request that reached the server: let its side of the response
	 * end (aborted by the client's close, or complete) before counting */
	if (serve != NULL && serve->requests > 0)
		wait_watched(&serve->finished, "the server's response");
	return bytes;
}

/*
 * A plain download with a 256 KiB limit against a server streaming
 * 16 MiB and declaring less: the transfer stops just past the limit,
 * not after the body, and fails with MATRIX_ERROR_TOO_LARGE.  Before
 * #737 the only cap was the client's (100 MiB), so all 16 MiB arrived.
 */
static void
test_download_limit_plain(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	StreamServe serve;

	memset(&serve, 0, sizeof(serve));
	serve.body = pattern_bytes(STREAM_TOTAL);
	serve.declared = LIMIT_BYTES / 2;
	mock = mock_homeserver_new();
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/huge",
	                            serve_stream, &serve);
	manager = manager_new(mock, NULL);
	g_assert_cmpuint(matrix_media_manager_get_max_download_size(manager), ==, MATRIX_MEDIA_DEFAULT_MAX_SIZE);

	out = run_limited(manager, &serve, "mxc://example.org/huge", NULL, TRUE, LIMIT_BYTES, &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_assert_cmpuint(serve.requests, ==, 1);
	g_test_message("plain: %" G_GUINT64_FORMAT " of %d bytes written for a %d-byte limit",
	               serve.written, STREAM_TOTAL, LIMIT_BYTES);
	/* it did read past the limit (the cap is on what arrives, the lying
	 * header refused nothing), and stopped close to it */
	g_assert_cmpuint(serve.written, >, LIMIT_BYTES);
	g_assert_cmpuint(serve.written, <=, LIMIT_BYTES + STREAM_SLACK);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	stream_serve_stop(&serve);
	g_bytes_unref(serve.body);
}

/*
 * The same for an encrypted attachment whose ciphertext is genuine
 * (16 MiB that would hash and decrypt fine): the limit stops the
 * transfer before anything is hashed or decrypted.
 */
static void
test_download_limit_encrypted(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	StreamServe serve;

	memset(&serve, 0, sizeof(serve));
	plain = pattern_bytes(STREAM_TOTAL);
	file = matrix_encrypted_file_encrypt(plain, &serve.body, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/huge-enc", &error));
	serve.declared = LIMIT_BYTES / 2;
	mock = mock_homeserver_new();
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/huge-enc",
	                            serve_stream, &serve);
	manager = manager_new(mock, NULL);

	out = run_limited(manager, &serve, NULL, file, TRUE, LIMIT_BYTES, &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_assert_cmpuint(serve.requests, ==, 1);
	g_test_message("encrypted: %" G_GUINT64_FORMAT " of %d bytes written for a %d-byte limit",
	               serve.written, STREAM_TOTAL, LIMIT_BYTES);
	g_assert_cmpuint(serve.written, >, LIMIT_BYTES);
	g_assert_cmpuint(serve.written, <=, LIMIT_BYTES + STREAM_SLACK);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	stream_serve_stop(&serve);
	g_bytes_unref(serve.body);
}

/*
 * The boundary and the old calls: a body exactly at the limit arrives
 * whole, plain and encrypted; download_async() and
 * download_encrypted_async() still read a body far over that limit in
 * full, as does a _full call with 0 (no limit of its own).
 */
static void
test_download_limit_compat(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GError) error = NULL;
	StreamServe serve;
	StreamServe serve_enc;
	guint i;

	memset(&serve, 0, sizeof(serve));
	memset(&serve_enc, 0, sizeof(serve_enc));
	body = pattern_bytes(4 * LIMIT_BYTES);
	plain = pattern_bytes(4 * LIMIT_BYTES);
	file = matrix_encrypted_file_encrypt(plain, &serve_enc.body, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/enc", &error));
	mock = mock_homeserver_new();
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/big",
	                            serve_stream, &serve);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/enc",
	                            serve_stream, &serve_enc);
	manager = manager_new(mock, NULL);

	/* exactly at the limit: accepted */
	serve.body = g_bytes_ref(body);
	{
		g_autoptr(GBytes) out = NULL;

		out = run_limited(manager, &serve, "mxc://example.org/big", NULL, TRUE, 4 * LIMIT_BYTES, &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, body));
		g_clear_pointer(&out, g_bytes_unref);
		out = run_limited(manager, &serve_enc, NULL, file, TRUE, 4 * LIMIT_BYTES, &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, plain));
	}

	/* the old calls and max_bytes 0: whole bodies, four times the limit */
	for (i = 0; i < 2; i++)
	{
		g_autoptr(GBytes) out = NULL;
		gboolean full;

		full = (i == 1);
		out = run_limited(manager, &serve, "mxc://example.org/big", NULL, full, 0, &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, body));
		g_assert_cmpuint(serve.written, ==, 4 * LIMIT_BYTES);
		g_clear_pointer(&out, g_bytes_unref);
		out = run_limited(manager, &serve_enc, NULL, file, full, 0, &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, plain));
		g_assert_cmpuint(serve_enc.written, ==, 4 * LIMIT_BYTES);
	}
	g_assert_cmpuint(serve.requests, ==, 3);
	g_assert_cmpuint(serve_enc.requests, ==, 3);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	stream_serve_stop(&serve);
	stream_serve_stop(&serve_enc);
	g_bytes_unref(serve.body);
	g_bytes_unref(serve_enc.body);
}

/*
 * A request's limit lowers the client-wide cap and never raises it:
 * with max-download-size at 256 KiB, a _full call allowing 16 MiB still
 * stops at 256 KiB.
 */
static void
test_download_limit_client_cap_wins(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(GBytes) out = NULL;
	g_autoptr(GError) error = NULL;
	StreamServe serve;

	memset(&serve, 0, sizeof(serve));
	serve.body = pattern_bytes(STREAM_TOTAL);
	mock = mock_homeserver_new();
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/huge",
	                            serve_stream, &serve);
	manager = manager_new(mock, NULL);
	matrix_media_manager_set_max_download_size(manager, LIMIT_BYTES);

	out = run_limited(manager, &serve, "mxc://example.org/huge", NULL, TRUE, STREAM_TOTAL, &error);
	g_assert_null(out);
	g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
	g_assert_cmpuint(serve.written, <=, LIMIT_BYTES + STREAM_SLACK);

	g_clear_object(&manager);
	mock_homeserver_free(mock);
	stream_serve_stop(&serve);
	g_bytes_unref(serve.body);
}

/*
 * A cached copy is held to the request's limit as well: media cached by
 * an unlimited download is refused to a request with a smaller limit,
 * with the same error and without a request, plain and encrypted; the
 * old calls and a large enough limit are still served from the cache.
 */
static void
test_download_limit_cache_hit(void)
{
	MockHomeserver *mock;
	g_autoptr(MatrixMediaManager) manager = NULL;
	g_autoptr(MatrixEncryptedFile) file = NULL;
	g_autoptr(GBytes) body = NULL;
	g_autoptr(GBytes) plain = NULL;
	g_autoptr(GBytes) cipher = NULL;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *base = NULL;
	g_autofree gchar *dir = NULL;
	guint i;

	mock = mock_homeserver_new();
	body = pattern_bytes(2 * LIMIT_BYTES);
	plain = pattern_bytes(2 * LIMIT_BYTES);
	file = matrix_encrypted_file_encrypt(plain, &cipher, &error);
	g_assert_no_error(error);
	g_assert_true(matrix_encrypted_file_set_url(file, "mxc://example.org/enc", &error));
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/abc",
	                            serve_bytes, body);
	mock_homeserver_add_handler(mock, "GET", "/_matrix/client/v1/media/download/example.org/enc",
	                            serve_bytes, cipher);
	manager = manager_new(mock, NULL);
	base = g_dir_make_tmp("media-limit-XXXXXX", &error);
	g_assert_no_error(error);
	dir = g_build_filename(base, "cache", NULL);
	key = cache_key_new();
	g_assert_true(matrix_media_manager_set_cache(manager, dir, key, 16 << 20, &error));
	g_assert_no_error(error);

	/* fill the cache with unlimited downloads */
	{
		g_autoptr(GBytes) out = NULL;

		out = run_limited(manager, NULL, "mxc://example.org/abc", NULL, FALSE, 0, &error);
		g_assert_no_error(error);
		g_clear_pointer(&out, g_bytes_unref);
		out = run_limited(manager, NULL, NULL, file, FALSE, 0, &error);
		g_assert_no_error(error);
	}
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 2);

	/* over the limit: refused from the cache, no request */
	for (i = 0; i < 2; i++)
	{
		g_autoptr(GBytes) out = NULL;

		out = run_limited(manager, NULL, "mxc://example.org/abc", i == 0 ? NULL : file, TRUE,
		                  LIMIT_BYTES, &error);
		g_assert_null(out);
		g_assert_error(error, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE);
		g_clear_error(&error);
	}

	/* within the limit, and the old calls: served from the cache */
	for (i = 0; i < 2; i++)
	{
		g_autoptr(GBytes) out = NULL;

		out = run_limited(manager, NULL, "mxc://example.org/abc", NULL, i == 0, 2 * LIMIT_BYTES, &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, body));
		g_clear_pointer(&out, g_bytes_unref);
		out = run_limited(manager, NULL, NULL, file, i == 0, 2 * LIMIT_BYTES, &error);
		g_assert_no_error(error);
		g_assert_true(g_bytes_equal(out, plain));
	}
	g_assert_cmpuint(mock_homeserver_count(mock, NULL), ==, 2);

	g_assert_true(matrix_media_manager_clear_cache(manager, &error));
	g_clear_object(&manager);
	mock_homeserver_free(mock);
	remove_dir(dir);
	g_rmdir(base);
}

int
main(
	int    argc,
	char **argv
){
	g_test_init(&argc, &argv, NULL);

	g_test_add_func("/media/encrypted-file/roundtrip", test_encrypted_roundtrip);
	g_test_add_func("/media/encrypted-file/tampered", test_encrypted_tampered);
	g_test_add_func("/media/encrypted-file/wrong-key", test_encrypted_wrong_key);
	g_test_add_func("/media/encrypted-file/malformed", test_encrypted_malformed);
	g_test_add_func("/media/upload", test_upload);
	g_test_add_func("/media/download/authenticated", test_download_authenticated);
	g_test_add_func("/media/download/legacy", test_download_legacy);
	g_test_add_func("/media/download/hostile-mxc", test_download_hostile_mxc);
	g_test_add_func("/media/download/too-large", test_download_too_large);
	g_test_add_func("/media/thumbnail", test_thumbnail);
	g_test_add_func("/media/encrypted/upload-download", test_encrypted_upload_download);
	g_test_add_func("/media/cache/hit-no-plaintext", test_cache_hit_no_plaintext);
	g_test_add_func("/media/cache/tampered", test_cache_tampered);
	g_test_add_func("/media/cache/hash-mismatch-evicted", test_cache_hash_mismatch_evicted);
	g_test_add_func("/media/cache/eviction", test_cache_eviction);
	g_test_add_func("/media/cache/off-main-thread", test_cache_off_main_thread);
	g_test_add_func("/media/preview-url", test_preview_url);

	g_test_add_func("/media/url-preview/parse", test_url_preview_parse);
	g_test_add_func("/media/url-preview/async", test_url_preview_async);
	g_test_add_func("/media/info/content-outlives-info", test_media_info_content_outlives_info);
	g_test_add_func("/media/info/copy-keeps-order", test_media_info_copy_keeps_order);
	g_test_add_func("/media/cache-setup-off-main-thread", test_cache_setup_off_main_thread);
	g_test_add_func("/media/download/limit/plain", test_download_limit_plain);
	g_test_add_func("/media/download/limit/encrypted", test_download_limit_encrypted);
	g_test_add_func("/media/download/limit/compat", test_download_limit_compat);
	g_test_add_func("/media/download/limit/client-cap-wins", test_download_limit_client_cap_wins);
	g_test_add_func("/media/download/limit/cache-hit", test_download_limit_cache_hit);

	return g_test_run();
}
