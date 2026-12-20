/* matrix-media-cache.c - encrypted on-disk media cache
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Media from encrypted rooms is sensitive even when it was fetched as
 * ciphertext, and media from any room is sensitive metadata.  The cache
 * therefore never writes plaintext, nor the mxc URI, to disk:
 *
 *   - two subkeys are derived from the caller's 32-byte cache key with
 *     HKDF-SHA-256 (separate labels for naming and for encryption);
 *   - an entry's file name is the hex HMAC-SHA-256 of its logical name
 *     (the mxc URI, plus thumbnail parameters), so the directory listing
 *     reveals nothing about which media was viewed;
 *   - an entry's contents are AES-256-GCM with a fresh random 96-bit
 *     nonce: "MMC1" || nonce || ciphertext || tag, with the magic and the
 *     file name as associated data, so a file cannot be swapped for
 *     another entry or altered without the tag check failing;
 *   - a corrupt or tampered entry is deleted and reported as a miss;
 *   - the directory is 0700, files 0600; total size is bounded and the
 *     least recently used entries (oldest mtime, bumped on every hit)
 *     are evicted first.
 */

#include "matrix-glib.h"
#include "media/matrix-media-cache-private.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <glib/gstdio.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>

#define CACHE_KEY_LEN  (32)
#define NONCE_LEN      (12)
#define TAG_LEN        (16)
#define MAGIC          "MMC1"
#define MAGIC_LEN      (4)
#define OVERHEAD       (MAGIC_LEN + NONCE_LEN + TAG_LEN)
#define NAME_HEX_LEN   (64)

/*
 * Lookups and stores run on worker threads (matrix-media-manager.c never
 * touches the disk on the main loop): the cache is reference counted so
 * a job outlives a replaced or finalized manager cache, and @lock
 * serialises the operations on the directory (a lookup discarding a
 * corrupt file never races a store writing that name, an eviction never
 * races another's directory scan).  Everything else is immutable after
 * matrix_media_cache_new().
 */
struct _MatrixMediaCache
{
	grefcount  ref_count;
	GMutex     lock;
	gchar     *directory;
	guint8     mac_key[CACHE_KEY_LEN];  /* secret: wiped */
	guint8     enc_key[CACHE_KEY_LEN];  /* secret: wiped */
	guint64    max_bytes;
};

/* HKDF-SHA-256(@ikm, info=@label) -> 32 bytes. */
static gboolean
derive_key(
	const guint8 *ikm,
	const gchar  *label,
	guint8       *out,
	GError      **error
){
	EVP_KDF *kdf;
	EVP_KDF_CTX *ctx;
	OSSL_PARAM params[4];
	gboolean ok;

	kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
	ctx = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
	EVP_KDF_free(kdf);
	if (ctx == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "HKDF is unavailable");
		return FALSE;
	}
	params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
	params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, CACHE_KEY_LEN);
	params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)label, strlen(label));
	params[3] = OSSL_PARAM_construct_end();
	ok = EVP_KDF_derive(ctx, out, CACHE_KEY_LEN, params) == 1;
	EVP_KDF_CTX_free(ctx);
	if (!ok)
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "HKDF derivation failed");
	return ok;
}

/* The on-disk name of @name: hex HMAC-SHA-256 under the naming key. */
static gchar *
entry_file_name(
	MatrixMediaCache *cache,
	const gchar      *name
){
	guint8 mac[32];
	unsigned int mac_len;
	GString *hex;
	guint i;

	mac_len = 0;
	if (HMAC(EVP_sha256(), cache->mac_key, CACHE_KEY_LEN, (const guchar *)name, strlen(name),
	         mac, &mac_len) == NULL || mac_len != sizeof(mac))
		return NULL;
	hex = g_string_sized_new(NAME_HEX_LEN);
	for (i = 0; i < sizeof(mac); i++)
		g_string_append_printf(hex, "%02x", mac[i]);
	return g_string_free(hex, FALSE);
}

static gboolean
is_entry_name(
	const gchar *name
){
	const gchar *p;

	if (strlen(name) != NAME_HEX_LEN)
		return FALSE;
	for (p = name; *p != '\0'; p++)
		if (!g_ascii_isxdigit(*p))
			return FALSE;
	return TRUE;
}

static void call_io_hook(const gchar *operation);

/*
 * matrix_media_cache_new:
 * Creates the directory (0700) if needed and derives the subkeys.
 * Blocking disk I/O: call it from a worker thread.
 */
MatrixMediaCache *
matrix_media_cache_new(
	const gchar *directory,
	GBytes      *cache_key,
	guint64      max_bytes,
	GError     **error
){
	g_autoptr(MatrixMediaCache) cache = NULL;
	const guint8 *key;
	gsize key_len;

	if (directory == NULL || *directory == '\0' || cache_key == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "A cache directory and key are required");
		return NULL;
	}
	key = g_bytes_get_data(cache_key, &key_len);
	if (key == NULL || key_len != CACHE_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                    "The media cache key must be exactly 32 bytes");
		return NULL;
	}
	call_io_hook("create");
	if (g_mkdir_with_parents(directory, 0700) != 0 || g_chmod(directory, 0700) != 0)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE,
		            "Cannot create the media cache directory: %s", g_strerror(errno));
		return NULL;
	}

	cache = g_new0(MatrixMediaCache, 1);
	g_ref_count_init(&cache->ref_count);
	g_mutex_init(&cache->lock);
	cache->directory = g_strdup(directory);
	cache->max_bytes = max_bytes;
	if (!derive_key(key, "matrix-glib media cache v1: names", cache->mac_key, error) ||
	    !derive_key(key, "matrix-glib media cache v1: contents", cache->enc_key, error))
		return NULL;
	return g_steal_pointer(&cache);
}

MatrixMediaCache *
matrix_media_cache_ref(
	MatrixMediaCache *cache
){
	g_ref_count_inc(&cache->ref_count);
	return cache;
}

void
matrix_media_cache_unref(
	MatrixMediaCache *cache
){
	if (cache == NULL || !g_ref_count_dec(&cache->ref_count))
		return;
	g_mutex_clear(&cache->lock);
	g_free(cache->directory);
	matrix_secure_wipe(cache->mac_key, sizeof(cache->mac_key));
	matrix_secure_wipe(cache->enc_key, sizeof(cache->enc_key));
	g_free(cache);
}

/* AES-256-GCM seal/open with AAD = magic || file name. */
static gboolean
gcm(
	MatrixMediaCache *cache,
	gboolean          encrypt,
	const gchar      *file_name,
	const guint8     *nonce,
	const guint8     *in,
	gsize             len,
	guint8           *out,
	guint8           *tag
){
	EVP_CIPHER_CTX *ctx;
	gint n;
	gboolean ok;

	if (len > G_MAXINT)
		return FALSE;
	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
		return FALSE;
	n = 0;
	ok = EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL, encrypt ? 1 : 0) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) == 1 &&
	     EVP_CipherInit_ex(ctx, NULL, NULL, cache->enc_key, nonce, -1) == 1 &&
	     EVP_CipherUpdate(ctx, NULL, &n, (const guchar *)MAGIC, MAGIC_LEN) == 1 &&
	     EVP_CipherUpdate(ctx, NULL, &n, (const guchar *)file_name, (gint)strlen(file_name)) == 1;
	if (ok && len > 0)
		ok = EVP_CipherUpdate(ctx, out, &n, in, (gint)len) == 1 && (gsize)n == len;
	if (ok && !encrypt)
		ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) == 1;
	if (ok)
		ok = EVP_CipherFinal_ex(ctx, out + len, &n) == 1;
	if (ok && encrypt)
		ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok;
}

/* Bumps the entry's mtime: the LRU clock. */
static void
touch(
	const gchar *path
){
	if (utimensat(AT_FDCWD, path, NULL, 0) != 0)
		g_debug("media cache: cannot update an entry's timestamp: %s", g_strerror(errno));
}

static GBytes *lookup_locked(MatrixMediaCache *cache, const gchar *name);

/* Test hook: told about every lookup and store (and from which thread). */
static gpointer io_hook;   /* MatrixMediaCacheIoHook, atomic */

void
matrix_media_cache_set_io_hook_for_testing(
	MatrixMediaCacheIoHook hook
){
	g_atomic_pointer_set(&io_hook, (gpointer)hook);
}

static void
call_io_hook(
	const gchar *operation
){
	MatrixMediaCacheIoHook hook;

	hook = (MatrixMediaCacheIoHook)g_atomic_pointer_get(&io_hook);
	if (hook != NULL)
		hook(operation);
}

/*
 * matrix_media_cache_lookup:
 * Reads, authenticates and decrypts an entry.  A file that fails the tag
 * check (or is malformed) is removed, so a tampered entry is refetched.
 * Blocking disk I/O: call it from a worker thread.
 */
GBytes *
matrix_media_cache_lookup(
	MatrixMediaCache *cache,
	const gchar      *name
){
	GBytes *bytes;

	call_io_hook("lookup");
	g_mutex_lock(&cache->lock);
	bytes = lookup_locked(cache, name);
	g_mutex_unlock(&cache->lock);
	return bytes;
}

static GBytes *
lookup_locked(
	MatrixMediaCache *cache,
	const gchar      *name
){
	g_autofree gchar *file_name = NULL;
	g_autofree gchar *path = NULL;
	g_autofree gchar *contents = NULL;
	guint8 *plain;
	gsize len;
	gsize plain_len;
	GStatBuf st;

	file_name = entry_file_name(cache, name);
	if (file_name == NULL)
		return NULL;
	path = g_build_filename(cache->directory, file_name, NULL);

	/* Bound the read before allocating. */
	if (g_stat(path, &st) != 0)
		return NULL;
	if (!S_ISREG(st.st_mode) || (guint64)st.st_size < OVERHEAD ||
	    (guint64)st.st_size > cache->max_bytes + OVERHEAD)
		goto discard;
	if (!g_file_get_contents(path, &contents, &len, NULL))
		return NULL;
	if (len < OVERHEAD || memcmp(contents, MAGIC, MAGIC_LEN) != 0)
		goto discard;

	plain_len = len - OVERHEAD;
	plain = g_malloc(plain_len + 16);
	if (!gcm(cache, FALSE, file_name, (const guint8 *)contents + MAGIC_LEN,
	         (const guint8 *)contents + MAGIC_LEN + NONCE_LEN, plain_len, plain,
	         (guint8 *)contents + len - TAG_LEN))
	{
		matrix_secure_wipe(plain, plain_len + 16);
		g_free(plain);
		goto discard;
	}
	touch(path);
	return matrix_secure_bytes_new_take(plain, plain_len);

discard:
	g_debug("media cache: discarding a corrupt entry");
	g_unlink(path);
	return NULL;
}

typedef struct
{
	gchar   *path;
	guint64  size;
	gint64   mtime_ns;
} CacheEntry;

static void
cache_entry_free(
	gpointer data
){
	CacheEntry *entry;

	entry = (CacheEntry *)data;
	g_free(entry->path);
	g_free(entry);
}

static gint
compare_entries(
	gconstpointer a,
	gconstpointer b
){
	const CacheEntry *x;
	const CacheEntry *y;

	x = *(const CacheEntry * const *)a;
	y = *(const CacheEntry * const *)b;
	if (x->mtime_ns != y->mtime_ns)
		return x->mtime_ns < y->mtime_ns ? -1 : 1;
	return g_strcmp0(x->path, y->path);
}

/* Deletes least recently used entries until the total fits the bound. */
static void
evict(
	MatrixMediaCache *cache
){
	g_autoptr(GDir) dir = NULL;
	g_autoptr(GPtrArray) entries = NULL;
	const gchar *name;
	guint64 total;
	guint i;

	dir = g_dir_open(cache->directory, 0, NULL);
	if (dir == NULL)
		return;
	entries = g_ptr_array_new_with_free_func(cache_entry_free);
	total = 0;
	while ((name = g_dir_read_name(dir)) != NULL)
	{
		CacheEntry *entry;
		struct stat st;
		gchar *path;

		if (!is_entry_name(name))
			continue;
		path = g_build_filename(cache->directory, name, NULL);
		if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
		{
			g_free(path);
			continue;
		}
		entry = g_new0(CacheEntry, 1);
		entry->path = path;
		entry->size = (guint64)st.st_size;
		entry->mtime_ns = (gint64)st.st_mtim.tv_sec * G_GINT64_CONSTANT(1000000000) + st.st_mtim.tv_nsec;
		total += entry->size;
		g_ptr_array_add(entries, entry);
	}

	g_ptr_array_sort(entries, compare_entries);
	for (i = 0; i < entries->len && total > cache->max_bytes; i++)
	{
		CacheEntry *entry;

		entry = g_ptr_array_index(entries, i);
		if (g_unlink(entry->path) == 0)
			total -= entry->size;
	}
}

static gboolean store_locked(MatrixMediaCache *cache, const gchar *name, GBytes *data, GError **error);

/*
 * matrix_media_cache_store:
 * Encrypts @data into a new 0600 file.  An entry larger than the whole
 * cache is simply not cached.  Blocking disk I/O (write, fsync and the
 * eviction scan): call it from a worker thread.
 */
gboolean
matrix_media_cache_store(
	MatrixMediaCache *cache,
	const gchar      *name,
	GBytes           *data,
	GError          **error
){
	gboolean ok;

	call_io_hook("store");
	g_mutex_lock(&cache->lock);
	ok = store_locked(cache, name, data, error);
	g_mutex_unlock(&cache->lock);
	return ok;
}

static gboolean
store_locked(
	MatrixMediaCache *cache,
	const gchar      *name,
	GBytes           *data,
	GError          **error
){
	g_autofree gchar *file_name = NULL;
	g_autofree gchar *path = NULL;
	const guint8 *plain;
	guint8 *blob;
	gsize len;
	gsize blob_len;
	gboolean ok;

	plain = g_bytes_get_data(data, &len);
	if ((guint64)len + OVERHEAD > cache->max_bytes || len > G_MAXINT - OVERHEAD)
		return TRUE;
	file_name = entry_file_name(cache, name);
	if (file_name == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Cannot name a cache entry");
		return FALSE;
	}
	path = g_build_filename(cache->directory, file_name, NULL);

	blob_len = len + OVERHEAD;
	blob = g_malloc(blob_len + 16);
	memcpy(blob, MAGIC, MAGIC_LEN);
	if (!matrix_secure_random(blob + MAGIC_LEN, NONCE_LEN, error))
	{
		g_free(blob);
		return FALSE;
	}
	if (!gcm(cache, TRUE, file_name, blob + MAGIC_LEN, plain != NULL ? plain : (const guint8 *)"", len,
	         blob + MAGIC_LEN + NONCE_LEN, blob + MAGIC_LEN + NONCE_LEN + len))
	{
		g_free(blob);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Cannot encrypt a cache entry");
		return FALSE;
	}

	ok = g_file_set_contents_full(path, (const gchar *)blob, (gssize)blob_len,
	                              G_FILE_SET_CONTENTS_CONSISTENT, 0600, error);
	g_free(blob);
	if (!ok)
		return FALSE;
	evict(cache);
	return TRUE;
}

/*
 * matrix_media_cache_remove:
 * The cache authenticates its own encryption only; whether the bytes are
 * the right bytes (an attachment's SHA-256) is the caller's question, and
 * an entry that fails it must go, or every later lookup serves the same
 * bad bytes and never refetches (VENTURE #831).
 */
void
matrix_media_cache_remove(
	MatrixMediaCache *cache,
	const gchar      *name
){
	g_autofree gchar *file_name = NULL;
	g_autofree gchar *path = NULL;

	call_io_hook("remove");
	g_mutex_lock(&cache->lock);
	file_name = entry_file_name(cache, name);
	if (file_name != NULL)
	{
		path = g_build_filename(cache->directory, file_name, NULL);
		g_unlink(path);
	}
	g_mutex_unlock(&cache->lock);
}

/*
 * matrix_media_cache_clear:
 * Removes every entry (and leftover temporary file) from the directory.
 * Blocking disk I/O: call it from a worker thread.
 */
gboolean
matrix_media_cache_clear(
	MatrixMediaCache *cache,
	GError          **error
){
	g_autoptr(GDir) dir = NULL;
	g_autoptr(GMutexLocker) locker = NULL;
	const gchar *name;

	call_io_hook("clear");
	locker = g_mutex_locker_new(&cache->lock);
	dir = g_dir_open(cache->directory, 0, error);
	if (dir == NULL)
		return FALSE;
	while ((name = g_dir_read_name(dir)) != NULL)
	{
		g_autofree gchar *path = NULL;
		g_autofree gchar *prefix = NULL;

		/* Only our entries ("<hex>") and their temporaries ("<hex>.XXXXXX"). */
		prefix = g_strndup(name, NAME_HEX_LEN);
		if (!is_entry_name(prefix) || (name[NAME_HEX_LEN] != '\0' && name[NAME_HEX_LEN] != '.'))
			continue;
		path = g_build_filename(cache->directory, name, NULL);
		g_unlink(path);
	}
	return TRUE;
}
