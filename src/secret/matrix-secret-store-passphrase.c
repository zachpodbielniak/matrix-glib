/* matrix-secret-store-passphrase.c - passphrase-encrypted file secret store
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * For systems without a Secret Service.  One file per secret, named by
 * the SHA-256 of (account, name) so file names reveal nothing, in a 0700
 * directory, each file 0600 and replaced atomically.  File format v1:
 *
 *   offset  size  field
 *        0     4  magic "MXSS"
 *        4     1  version (1)
 *        5     1  scrypt log2(N) (17)
 *        6     1  scrypt r (8)
 *        7     1  scrypt p (1)
 *        8    16  salt (CSPRNG, fresh per write)
 *       24    12  AES-GCM nonce (CSPRNG, fresh per write)
 *       36     n  ciphertext
 *     36+n    16  GCM tag
 *
 * key = scrypt(passphrase, salt, N, r, p, 32); AES-256-GCM with the
 * 36-byte header plus "account\0name" as additional data, so a file
 * cannot be swapped for another secret's or have its parameters edited.
 * Only the exact v1 parameters are accepted on read (a tampered header
 * cannot make us burn gigabytes on scrypt).  OpenSSL's GCM tag check is
 * constant time.  A wrong passphrase and a tampered file both fail with
 * MATRIX_ERROR_CRYPTO; a structurally broken file with MATRIX_ERROR_DECODE.
 * Key derivation runs on a worker thread.
 */

#include "matrix-glib.h"

#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <glib/gstdio.h>
#include <openssl/evp.h>

#define FILE_MAGIC        "MXSS"
#define HEADER_LEN        (36)
#define SALT_LEN          (16)
#define NONCE_LEN         (12)
#define TAG_LEN           (16)
#define KEY_LEN           (32)
#define SCRYPT_R          (8)
#define SCRYPT_P          (1)
#define SCRYPT_MAXMEM     (G_GUINT64_CONSTANT(256) * 1024 * 1024)
#define MAX_FILE_LEN      (HEADER_LEN + MATRIX_SECRET_STORE_MAX_VALUE + TAG_LEN)

/**
 * MatrixSecretStorePassphrase:
 *
 * A #MatrixSecretStore that encrypts each secret into its own file with a
 * key derived from a passphrase (scrypt N=2^17, r=8, p=1, then
 * AES-256-GCM).  A wrong passphrase fails with %MATRIX_ERROR_CRYPTO.
 */
struct _MatrixSecretStorePassphrase
{
	GObject  parent_instance;

	gchar   *directory;
	gchar   *passphrase;  /* secret: wiped */
};

static void matrix_secret_store_passphrase_iface_init(MatrixSecretStoreInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixSecretStorePassphrase, matrix_secret_store_passphrase, G_TYPE_OBJECT,
                              G_IMPLEMENT_INTERFACE(MATRIX_TYPE_SECRET_STORE,
                                                    matrix_secret_store_passphrase_iface_init))

static void
matrix_secret_store_passphrase_finalize(
	GObject *object
){
	MatrixSecretStorePassphrase *self;

	self = MATRIX_SECRET_STORE_PASSPHRASE(object);
	g_free(self->directory);
	matrix_secure_free_string(self->passphrase);
	G_OBJECT_CLASS(matrix_secret_store_passphrase_parent_class)->finalize(object);
}

static void
matrix_secret_store_passphrase_class_init(
	MatrixSecretStorePassphraseClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_secret_store_passphrase_finalize;
}

static void
matrix_secret_store_passphrase_init(
	MatrixSecretStorePassphrase *self
){
	(void)self;
}

/* Creates @path as a 0700 directory, or tightens an existing one. */
static gboolean
ensure_private_dir(
	const gchar *path,
	GError     **error
){
	if (g_mkdir_with_parents(path, 0700) != 0 || g_chmod(path, 0700) != 0)
	{
		gint saved;

		saved = errno;
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE,
		            "Cannot create private directory: %s", g_strerror(saved));
		return FALSE;
	}
	return TRUE;
}

/**
 * matrix_secret_store_passphrase_new:
 * @directory: where the secret files live (created 0700 if missing)
 * @passphrase: the passphrase (copied; wiped when the store is finalised)
 * @error: return location for a #GError
 *
 * Creates a passphrase-protected file store.
 *
 * Returns: (transfer full) (nullable): a new #MatrixSecretStorePassphrase
 */
MatrixSecretStorePassphrase *
matrix_secret_store_passphrase_new(
	const gchar *directory,
	const gchar *passphrase,
	GError     **error
){
	MatrixSecretStorePassphrase *self;

	g_return_val_if_fail(directory != NULL, NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (passphrase == NULL || *passphrase == '\0')
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Passphrase must not be empty");
		return NULL;
	}
	if (!ensure_private_dir(directory, error))
		return NULL;

	self = g_object_new(MATRIX_TYPE_SECRET_STORE_PASSPHRASE, NULL);
	self->directory = g_strdup(directory);
	self->passphrase = g_strdup(passphrase);
	return self;
}

/**
 * matrix_secret_store_passphrase_get_path:
 * @self: a #MatrixSecretStorePassphrase
 * @account: the account id
 * @name: the secret name
 *
 * Gets the file that holds (or would hold) a secret: the hex SHA-256 of
 * the key, with a `.secret` suffix.
 *
 * Returns: (transfer full): the file path
 */
gchar *
matrix_secret_store_passphrase_get_path(
	MatrixSecretStorePassphrase *self,
	const gchar                 *account,
	const gchar                 *name
){
	g_autoptr(GChecksum) checksum = NULL;
	g_autofree gchar *file = NULL;

	g_return_val_if_fail(MATRIX_IS_SECRET_STORE_PASSPHRASE(self), NULL);
	g_return_val_if_fail(account != NULL && name != NULL, NULL);

	checksum = g_checksum_new(G_CHECKSUM_SHA256);
	g_checksum_update(checksum, (const guchar *)MATRIX_SECRET_SCHEMA_NAME, sizeof(MATRIX_SECRET_SCHEMA_NAME));
	g_checksum_update(checksum, (const guchar *)account, (gssize)strlen(account) + 1);
	g_checksum_update(checksum, (const guchar *)name, (gssize)strlen(name));
	file = g_strconcat(g_checksum_get_string(checksum), ".secret", NULL);
	return g_build_filename(self->directory, file, NULL);
}

/* ── Crypto ──────────────────────────────────────────────────────────── */

static gboolean
derive_key(
	const gchar  *passphrase,
	const guint8 *salt,
	guint8       *key,
	GError      **error
){
	if (EVP_PBE_scrypt(passphrase, strlen(passphrase), salt, SALT_LEN,
	                   (guint64)1 << MATRIX_SECRET_FILE_SCRYPT_LOG2_N, SCRYPT_R, SCRYPT_P,
	                   SCRYPT_MAXMEM, key, KEY_LEN) != 1)
	{
		matrix_secure_wipe(key, KEY_LEN);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Key derivation failed");
		return FALSE;
	}
	return TRUE;
}

/* Header plus the (account, name) binding. */
static GByteArray *
build_aad(
	const guint8 *header,
	const gchar  *account,
	const gchar  *name
){
	GByteArray *aad;

	aad = g_byte_array_new();
	g_byte_array_append(aad, header, HEADER_LEN);
	g_byte_array_append(aad, (const guint8 *)account, (guint)strlen(account) + 1);
	g_byte_array_append(aad, (const guint8 *)name, (guint)strlen(name));
	return aad;
}

/*
 * One AES-256-GCM pass.  Encrypting writes the tag into @tag; decrypting
 * checks it (inside OpenSSL, in constant time).
 */
static gboolean
gcm_crypt(
	gboolean      encrypt,
	const guint8 *key,
	const guint8 *nonce,
	GByteArray   *aad,
	const guint8 *in,
	gsize         in_len,
	guint8       *out,
	guint8       *tag
){
	EVP_CIPHER_CTX *ctx;
	gboolean ok;
	gint len;
	gint final_len;

	ctx = EVP_CIPHER_CTX_new();
	if (ctx == NULL)
		return FALSE;
	ok = EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL, encrypt ? 1 : 0) == 1 &&
	     EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) == 1 &&
	     EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, encrypt ? 1 : 0) == 1 &&
	     EVP_CipherUpdate(ctx, NULL, &len, aad->data, (gint)aad->len) == 1 &&
	     (in_len == 0 || EVP_CipherUpdate(ctx, out, &len, in, (gint)in_len) == 1);
	if (ok && !encrypt)
		ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) == 1;
	if (ok)
		ok = EVP_CipherFinal_ex(ctx, out + (in_len > 0 ? (gsize)len : 0), &final_len) == 1;
	if (ok && encrypt)
		ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok;
}

/* ── File I/O ────────────────────────────────────────────────────────── */

/* Writes @data to @path atomically with mode 0600. */
static gboolean
write_private_file(
	const gchar  *path,
	const guint8 *data,
	gsize         len,
	GError      **error
){
	g_autofree gchar *tmp = NULL;
	gsize done;
	gint fd;

	tmp = g_strconcat(path, ".tmp-XXXXXX", NULL);
	fd = g_mkstemp_full(tmp, O_WRONLY | O_CLOEXEC, 0600);
	if (fd < 0)
		goto fail;
	for (done = 0; done < len;)
	{
		gssize n;

		n = write(fd, data + done, len - done);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
		{
			close(fd);
			goto fail_unlink;
		}
		done += (gsize)n;
	}
	if (fsync(fd) != 0)
	{
		close(fd);
		goto fail_unlink;
	}
	if (close(fd) != 0 || g_rename(tmp, path) != 0)
		goto fail_unlink;
	return TRUE;

fail_unlink:
	{
		gint saved;

		saved = errno;
		g_unlink(tmp);
		errno = saved;
	}
fail:
	{
		gint saved;

		saved = errno;
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Cannot write secret file: %s",
		            g_strerror(saved));
	}
	return FALSE;
}

/* ── Worker-thread operations ────────────────────────────────────────── */

typedef enum
{
	OP_STORE,
	OP_LOOKUP,
	OP_CLEAR
} Operation;

typedef struct
{
	Operation  op;
	gchar     *account;
	gchar     *name;
	GBytes    *value;
} OpData;

static void
op_data_free(
	gpointer user_data
){
	OpData *data;

	data = (OpData *)user_data;
	g_free(data->account);
	g_free(data->name);
	g_clear_pointer(&data->value, g_bytes_unref);
	g_free(data);
}

static gboolean
do_store(
	MatrixSecretStorePassphrase *self,
	OpData                      *data,
	GError                     **error
){
	g_autofree gchar *path = NULL;
	g_autoptr(GByteArray) aad = NULL;
	guint8 key[KEY_LEN];
	guint8 *file;
	gsize plain_len;
	gsize file_len;
	gconstpointer plain;
	gboolean ok;

	plain = g_bytes_get_data(data->value, &plain_len);
	file_len = HEADER_LEN + plain_len + TAG_LEN;
	file = g_malloc0(file_len);

	/* Header with fresh salt and nonce. */
	memcpy(file, FILE_MAGIC, 4);
	file[4] = MATRIX_SECRET_FILE_VERSION;
	file[5] = MATRIX_SECRET_FILE_SCRYPT_LOG2_N;
	file[6] = SCRYPT_R;
	file[7] = SCRYPT_P;
	if (!matrix_secure_random(file + 8, SALT_LEN + NONCE_LEN, error) ||
	    !derive_key(self->passphrase, file + 8, key, error))
	{
		g_free(file);
		return FALSE;
	}

	aad = build_aad(file, data->account, data->name);
	ok = gcm_crypt(TRUE, key, file + 8 + SALT_LEN, aad, plain, plain_len,
	               file + HEADER_LEN, file + HEADER_LEN + plain_len);
	matrix_secure_wipe(key, sizeof(key));
	if (!ok)
	{
		g_free(file);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO, "Encryption failed");
		return FALSE;
	}

	path = matrix_secret_store_passphrase_get_path(self, data->account, data->name);
	ok = ensure_private_dir(self->directory, error) && write_private_file(path, file, file_len, error);
	g_free(file);
	return ok;
}

static GBytes *
do_lookup(
	MatrixSecretStorePassphrase *self,
	OpData                      *data,
	gboolean                    *found,
	GError                     **error
){
	g_autofree gchar *path = NULL;
	g_autofree gchar *contents = NULL;
	g_autoptr(GByteArray) aad = NULL;
	g_autoptr(GError) local_error = NULL;
	guint8 key[KEY_LEN];
	guint8 *plain;
	gsize len;
	gsize plain_len;
	gboolean ok;
	const guint8 *file;

	*found = FALSE;
	path = matrix_secret_store_passphrase_get_path(self, data->account, data->name);
	if (!g_file_get_contents(path, &contents, &len, &local_error))
	{
		if (g_error_matches(local_error, G_FILE_ERROR, G_FILE_ERROR_NOENT))
			return NULL;
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_STORE, "Cannot read secret file: %s",
		            local_error->message);
		return NULL;
	}
	*found = TRUE;
	file = (const guint8 *)contents;

	/* Structure first: magic, version, exactly the v1 parameters, size. */
	if (len < HEADER_LEN + TAG_LEN || len > MAX_FILE_LEN || memcmp(file, FILE_MAGIC, 4) != 0 ||
	    file[4] != MATRIX_SECRET_FILE_VERSION || file[5] != MATRIX_SECRET_FILE_SCRYPT_LOG2_N ||
	    file[6] != SCRYPT_R || file[7] != SCRYPT_P)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE,
		                    "Secret file is not a valid version 1 secret file");
		return NULL;
	}

	if (!derive_key(self->passphrase, file + 8, key, error))
		return NULL;
	plain_len = len - HEADER_LEN - TAG_LEN;
	plain = g_malloc0(plain_len + 1);
	aad = build_aad(file, data->account, data->name);
	ok = gcm_crypt(FALSE, key, file + 8 + SALT_LEN, aad, file + HEADER_LEN, plain_len, plain,
	               (guint8 *)contents + HEADER_LEN + plain_len);
	matrix_secure_wipe(key, sizeof(key));
	if (!ok)
	{
		matrix_secure_wipe(plain, plain_len + 1);
		g_free(plain);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_CRYPTO,
		                    "Secret could not be decrypted (wrong passphrase or tampered file)");
		return NULL;
	}
	return matrix_secure_bytes_new_take(plain, plain_len);
}

static void
run_operation(
	GTask        *task,
	gpointer      source_object,
	gpointer      task_data,
	GCancellable *cancellable
){
	MatrixSecretStorePassphrase *self;
	OpData *data;
	GError *error;

	self = MATRIX_SECRET_STORE_PASSPHRASE(source_object);
	data = (OpData *)task_data;
	error = NULL;
	if (g_task_return_error_if_cancelled(task))
		return;

	switch (data->op)
	{
	case OP_STORE:
		if (do_store(self, data, &error))
			g_task_return_boolean(task, TRUE);
		else
			g_task_return_error(task, error);
		break;
	case OP_LOOKUP:
		{
			GBytes *value;
			gboolean found;

			value = do_lookup(self, data, &found, &error);
			if (error != NULL)
				g_task_return_error(task, error);
			else
				g_task_return_pointer(task, value, (GDestroyNotify)g_bytes_unref);
			break;
		}
	case OP_CLEAR:
	default:
		{
			g_autofree gchar *path = NULL;

			path = matrix_secret_store_passphrase_get_path(self, data->account, data->name);
			if (g_unlink(path) != 0 && errno != ENOENT)
			{
				gint saved;

				saved = errno;
				g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_STORE,
				                        "Cannot remove secret file: %s", g_strerror(saved));
			}
			else
				g_task_return_boolean(task, TRUE);
			break;
		}
	}
}

static void
start_operation(
	MatrixSecretStore  *store,
	Operation           op,
	const gchar        *account,
	const gchar        *name,
	GBytes             *value,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	g_autoptr(GTask) task = NULL;
	OpData *data;

	task = g_task_new(store, cancellable, callback, user_data);
	g_task_set_source_tag(task, start_operation);
	data = g_new0(OpData, 1);
	data->op = op;
	data->account = g_strdup(account);
	data->name = g_strdup(name);
	data->value = value != NULL ? g_bytes_ref(value) : NULL;
	g_task_set_task_data(task, data, op_data_free);
	g_task_run_in_thread(task, run_operation);
}

static void
passphrase_store_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GBytes             *value,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	start_operation(store, OP_STORE, account, name, value, cancellable, callback, user_data);
}

static void
passphrase_lookup_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	start_operation(store, OP_LOOKUP, account, name, NULL, cancellable, callback, user_data);
}

static void
passphrase_clear_async(
	MatrixSecretStore  *store,
	const gchar        *account,
	const gchar        *name,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	start_operation(store, OP_CLEAR, account, name, NULL, cancellable, callback, user_data);
}

static gboolean
passphrase_boolean_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

static GBytes *
passphrase_lookup_finish(
	MatrixSecretStore *store,
	GAsyncResult      *result,
	GError           **error
){
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
matrix_secret_store_passphrase_iface_init(
	MatrixSecretStoreInterface *iface
){
	iface->store_async = passphrase_store_async;
	iface->store_finish = passphrase_boolean_finish;
	iface->lookup_async = passphrase_lookup_async;
	iface->lookup_finish = passphrase_lookup_finish;
	iface->clear_async = passphrase_clear_async;
	iface->clear_finish = passphrase_boolean_finish;
}
