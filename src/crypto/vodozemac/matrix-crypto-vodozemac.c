/* matrix-crypto-vodozemac.c - MatrixCryptoProvider backed by vodozemac
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The only file in matrix-glib that includes <mvz.h>.  It adapts the C ABI
 * of crypto-shim (vodozemac 0.12, audited by Least Authority) to the
 * abstract crypto types, so nothing above the MatrixCryptoProvider
 * interface knows which implementation is in use.
 *
 * Secret handling rules applied throughout:
 *  - every string the shim returns is copied and the shim copy released
 *    with mvz_string_free() (which wipes); secret copies handed to callers
 *    are documented "free with matrix_secure_free_string()";
 *  - every plaintext crosses into a wipe-on-free GBytes;
 *  - error messages come from mvz_last_error(), which never contains key
 *    material.
 */

#include "matrix-glib.h"

#include <string.h>
#include <json-glib/json-glib.h>
#include <mvz.h>

/* ---------------------------------------------------------- helpers -- */

/*
 * set_mvz_error:
 *
 * Translates an MVZ_ERR_* status into a MATRIX_ERROR, carrying the shim's
 * thread-local reason text.
 */
static void
set_mvz_error(
	GError      **error,
	gint32        status,
	const gchar  *what
){
	MatrixError code;

	switch (status)
	{
	case MVZ_ERR_INVALID_ARG:   code = MATRIX_ERROR_INVALID_ARGUMENT; break;
	case MVZ_ERR_DECODE:        code = MATRIX_ERROR_DECODE; break;
	case MVZ_ERR_CRYPTO:        code = MATRIX_ERROR_CRYPTO; break;
	case MVZ_ERR_PICKLE:        code = MATRIX_ERROR_PICKLE; break;
	case MVZ_ERR_KEY:           code = MATRIX_ERROR_KEY; break;
	case MVZ_ERR_UNKNOWN_INDEX: code = MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX; break;
	case MVZ_ERR_SIGNATURE:     code = MATRIX_ERROR_SIGNATURE; break;
	default:                    code = MATRIX_ERROR_FAILED; break;
	}
	g_set_error(error, MATRIX_ERROR, code, "%s: %s", what, mvz_last_error());
}

/*
 * take_string:
 *
 * Moves a shim-allocated string into GLib's allocator and wipes the shim
 * copy.  Returns NULL for NULL.
 */
static gchar *
take_string(
	char *s
){
	gchar *copy;

	if (s == NULL)
		return NULL;
	copy = g_strdup(s);
	mvz_string_free(s);
	return copy;
}

/*
 * take_bytes:
 *
 * Moves a shim-allocated plaintext into a wipe-on-free GBytes.
 */
static GBytes *
take_bytes(
	uint8_t *p,
	size_t   len
){
	GBytes *out;

	out = matrix_secure_bytes_new(p, len);
	mvz_bytes_free(p, len);
	return out;
}

/*
 * key_json_to_table:
 *
 * Parses the shim's {key_id: key} JSON into a GHashTable.  The shim
 * produced the JSON, so failure here is an internal error, not untrusted
 * input.
 */
static GHashTable *
key_json_to_table(
	const gchar  *json,
	GError      **error
){
	g_autoptr(JsonParser) parser = NULL;
	GHashTable *table;
	JsonObject *obj;
	GList *members;
	GList *l;

	parser = json_parser_new();
	if (!json_parser_load_from_data(parser, json, -1, error))
		return NULL;
	if (!JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_FAILED, "key list is not a JSON object");
		return NULL;
	}
	obj = json_node_get_object(json_parser_get_root(parser));
	table = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
	members = json_object_get_members(obj);
	for (l = members; l != NULL; l = l->next)
	{
		const gchar *key_id;

		key_id = (const gchar *)l->data;
		g_hash_table_insert(table, g_strdup(key_id),
		                    g_strdup(json_object_get_string_member(obj, key_id)));
	}
	g_list_free(members);
	return table;
}

/* --------------------------------------------------------- Olm session -- */

#define MATRIX_TYPE_VZ_OLM_SESSION (matrix_vz_olm_session_get_type ())
G_DECLARE_FINAL_TYPE(MatrixVzOlmSession, matrix_vz_olm_session, MATRIX, VZ_OLM_SESSION, MatrixOlmSession)

struct _MatrixVzOlmSession
{
	MatrixOlmSession  parent_instance;
	MvzSession       *session;
};

G_DEFINE_FINAL_TYPE(MatrixVzOlmSession, matrix_vz_olm_session, MATRIX_TYPE_OLM_SESSION)

static MatrixOlmSession *
vz_olm_session_wrap(
	MvzSession *session
){
	MatrixVzOlmSession *self;

	self = g_object_new(MATRIX_TYPE_VZ_OLM_SESSION, NULL);
	self->session = session;
	return MATRIX_OLM_SESSION(self);
}

static gchar *
vz_olm_session_get_session_id(
	MatrixOlmSession *session
){
	MatrixVzOlmSession *self;
	char *id;

	self = MATRIX_VZ_OLM_SESSION(session);
	id = NULL;
	if (mvz_session_id(self->session, &id) != MVZ_OK)
		return NULL;
	return take_string(id);
}

static gboolean
vz_olm_session_matches_prekey(
	MatrixOlmSession  *session,
	const gchar       *prekey_message,
	gboolean          *matches,
	GError           **error
){
	MatrixVzOlmSession *self;
	gint32 rc;

	self = MATRIX_VZ_OLM_SESSION(session);
	rc = mvz_session_matches_prekey(self->session, prekey_message);
	if (rc < 0)
	{
		set_mvz_error(error, rc, "Olm pre-key check");
		return FALSE;
	}
	*matches = (rc == 1);
	return TRUE;
}

static gchar *
vz_olm_session_encrypt(
	MatrixOlmSession  *session,
	GBytes            *plaintext,
	guint             *message_type,
	GError           **error
){
	MatrixVzOlmSession *self;
	gconstpointer data;
	gsize len;
	uint32_t type;
	char *ct;
	gint32 rc;

	self = MATRIX_VZ_OLM_SESSION(session);
	data = g_bytes_get_data(plaintext, &len);
	ct = NULL;
	type = 0;
	rc = mvz_session_encrypt(self->session, (const uint8_t *)data, len, &type, &ct);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Olm encrypt");
		return NULL;
	}
	*message_type = (guint)type;
	return take_string(ct);
}

static GBytes *
vz_olm_session_decrypt(
	MatrixOlmSession  *session,
	guint              message_type,
	const gchar       *ciphertext,
	GError           **error
){
	MatrixVzOlmSession *self;
	uint8_t *pt;
	size_t pt_len;
	gint32 rc;

	self = MATRIX_VZ_OLM_SESSION(session);
	if (message_type > 1)
	{
		g_set_error(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Unknown Olm message type %u", message_type);
		return NULL;
	}
	pt = NULL;
	pt_len = 0;
	rc = mvz_session_decrypt(self->session, message_type, ciphertext, &pt, &pt_len);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Olm decrypt");
		return NULL;
	}
	return take_bytes(pt, pt_len);
}

static gchar *
vz_olm_session_pickle(
	MatrixOlmSession  *session,
	GBytes            *pickle_key,
	GError           **error
){
	MatrixVzOlmSession *self;
	char *out;
	gint32 rc;

	self = MATRIX_VZ_OLM_SESSION(session);
	out = NULL;
	rc = mvz_session_pickle(self->session, g_bytes_get_data(pickle_key, NULL), &out);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Olm session pickle");
		return NULL;
	}
	return take_string(out);
}

static void
matrix_vz_olm_session_finalize(
	GObject *object
){
	MatrixVzOlmSession *self;

	self = MATRIX_VZ_OLM_SESSION(object);
	g_clear_pointer(&self->session, mvz_session_free);
	G_OBJECT_CLASS(matrix_vz_olm_session_parent_class)->finalize(object);
}

static void
matrix_vz_olm_session_class_init(
	MatrixVzOlmSessionClass *klass
){
	MatrixOlmSessionClass *session_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_vz_olm_session_finalize;
	session_class = MATRIX_OLM_SESSION_CLASS(klass);
	session_class->get_session_id = vz_olm_session_get_session_id;
	session_class->matches_prekey = vz_olm_session_matches_prekey;
	session_class->encrypt = vz_olm_session_encrypt;
	session_class->decrypt = vz_olm_session_decrypt;
	session_class->pickle = vz_olm_session_pickle;
}

static void
matrix_vz_olm_session_init(
	MatrixVzOlmSession *self
){
	(void)self;
}

/* --------------------------------------------------------- Olm account -- */

#define MATRIX_TYPE_VZ_OLM_ACCOUNT (matrix_vz_olm_account_get_type ())
G_DECLARE_FINAL_TYPE(MatrixVzOlmAccount, matrix_vz_olm_account, MATRIX, VZ_OLM_ACCOUNT, MatrixOlmAccount)

struct _MatrixVzOlmAccount
{
	MatrixOlmAccount  parent_instance;
	MvzAccount       *account;
};

G_DEFINE_FINAL_TYPE(MatrixVzOlmAccount, matrix_vz_olm_account, MATRIX_TYPE_OLM_ACCOUNT)

static MatrixOlmAccount *
vz_olm_account_wrap(
	MvzAccount *account
){
	MatrixVzOlmAccount *self;

	self = g_object_new(MATRIX_TYPE_VZ_OLM_ACCOUNT, NULL);
	self->account = account;
	return MATRIX_OLM_ACCOUNT(self);
}

/*
 * vz_identity_key:
 *
 * Fetches one of the two identity keys; @want_ed25519 picks which.
 */
static gchar *
vz_identity_key(
	MatrixOlmAccount *account,
	gboolean          want_ed25519
){
	MatrixVzOlmAccount *self;
	char *ed;
	char *curve;

	self = MATRIX_VZ_OLM_ACCOUNT(account);
	ed = NULL;
	curve = NULL;
	if (mvz_account_identity_keys(self->account, &ed, &curve) != MVZ_OK)
		return NULL;
	if (want_ed25519)
	{
		mvz_string_free(curve);
		return take_string(ed);
	}
	mvz_string_free(ed);
	return take_string(curve);
}

static gchar *
vz_olm_account_get_ed25519_key(
	MatrixOlmAccount *account
){
	return vz_identity_key(account, TRUE);
}

static gchar *
vz_olm_account_get_curve25519_key(
	MatrixOlmAccount *account
){
	return vz_identity_key(account, FALSE);
}

static gchar *
vz_olm_account_sign(
	MatrixOlmAccount  *account,
	const gchar       *message,
	GError           **error
){
	MatrixVzOlmAccount *self;
	char *sig;
	gint32 rc;

	self = MATRIX_VZ_OLM_ACCOUNT(account);
	sig = NULL;
	rc = mvz_account_sign(self->account, (const uint8_t *)message, strlen(message), &sig);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Olm sign");
		return NULL;
	}
	return take_string(sig);
}

static gsize
vz_olm_account_get_max_one_time_keys(
	MatrixOlmAccount *account
){
	return mvz_account_max_one_time_keys(MATRIX_VZ_OLM_ACCOUNT(account)->account);
}

static gboolean
vz_olm_account_generate_one_time_keys(
	MatrixOlmAccount  *account,
	guint              count,
	GError           **error
){
	gint32 rc;

	rc = mvz_account_generate_one_time_keys(MATRIX_VZ_OLM_ACCOUNT(account)->account, count);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Generate one-time keys");
		return FALSE;
	}
	return TRUE;
}

static GHashTable *
vz_olm_account_get_one_time_keys(
	MatrixOlmAccount  *account,
	GError           **error
){
	char *json;
	gint32 rc;
	GHashTable *table;

	json = NULL;
	rc = mvz_account_one_time_keys(MATRIX_VZ_OLM_ACCOUNT(account)->account, &json);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "One-time keys");
		return NULL;
	}
	table = key_json_to_table(json, error);
	mvz_string_free(json);
	return table;
}

static gboolean
vz_olm_account_generate_fallback_key(
	MatrixOlmAccount  *account,
	GError           **error
){
	gint32 rc;

	rc = mvz_account_generate_fallback_key(MATRIX_VZ_OLM_ACCOUNT(account)->account);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Generate fallback key");
		return FALSE;
	}
	return TRUE;
}

static GHashTable *
vz_olm_account_get_fallback_key(
	MatrixOlmAccount  *account,
	GError           **error
){
	char *json;
	gint32 rc;
	GHashTable *table;

	json = NULL;
	rc = mvz_account_fallback_key(MATRIX_VZ_OLM_ACCOUNT(account)->account, &json);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Fallback key");
		return NULL;
	}
	table = key_json_to_table(json, error);
	mvz_string_free(json);
	return table;
}

static gboolean
vz_olm_account_forget_fallback_key(
	MatrixOlmAccount  *account,
	GError           **error
){
	gint32 rc;

	rc = mvz_account_forget_fallback_key(MATRIX_VZ_OLM_ACCOUNT(account)->account);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Forget fallback key");
		return FALSE;
	}
	return TRUE;
}

static gboolean
vz_olm_account_mark_keys_as_published(
	MatrixOlmAccount  *account,
	GError           **error
){
	gint32 rc;

	rc = mvz_account_mark_keys_as_published(MATRIX_VZ_OLM_ACCOUNT(account)->account);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Mark keys published");
		return FALSE;
	}
	return TRUE;
}

static gchar *
vz_olm_account_pickle(
	MatrixOlmAccount  *account,
	GBytes            *pickle_key,
	GError           **error
){
	char *out;
	gint32 rc;

	out = NULL;
	rc = mvz_account_pickle(MATRIX_VZ_OLM_ACCOUNT(account)->account,
	                        g_bytes_get_data(pickle_key, NULL), &out);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Account pickle");
		return NULL;
	}
	return take_string(out);
}

static MatrixOlmSession *
vz_olm_account_create_outbound_session(
	MatrixOlmAccount  *account,
	const gchar       *identity_key,
	const gchar       *one_time_key,
	GError           **error
){
	MvzSession *session;

	session = mvz_account_create_outbound_session(MATRIX_VZ_OLM_ACCOUNT(account)->account,
	                                              identity_key, one_time_key);
	if (session == NULL)
	{
		set_mvz_error(error, MVZ_ERR_CRYPTO, "Create outbound Olm session");
		return NULL;
	}
	return vz_olm_session_wrap(session);
}

static MatrixOlmSession *
vz_olm_account_create_inbound_session(
	MatrixOlmAccount  *account,
	const gchar       *identity_key,
	const gchar       *prekey_message,
	GBytes           **plaintext,
	GError           **error
){
	MvzSession *session;
	uint8_t *pt;
	size_t pt_len;

	pt = NULL;
	pt_len = 0;
	session = mvz_account_create_inbound_session(MATRIX_VZ_OLM_ACCOUNT(account)->account,
	                                             identity_key, prekey_message, &pt, &pt_len);
	if (session == NULL)
	{
		set_mvz_error(error, MVZ_ERR_CRYPTO, "Create inbound Olm session");
		return NULL;
	}
	*plaintext = take_bytes(pt, pt_len);
	return vz_olm_session_wrap(session);
}

static gchar *
vz_olm_account_to_dehydrated_device(
	MatrixOlmAccount  *account,
	GBytes            *key,
	gchar            **nonce,
	GError           **error
){
	MatrixVzOlmAccount *self;
	char *ct;
	char *n;
	gint32 rc;

	self = MATRIX_VZ_OLM_ACCOUNT(account);
	ct = NULL;
	n = NULL;
	rc = mvz_account_to_dehydrated_device(self->account, g_bytes_get_data(key, NULL), &ct, &n);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Dehydrate account");
		return NULL;
	}
	*nonce = take_string(n);
	return take_string(ct);
}

static void
matrix_vz_olm_account_finalize(
	GObject *object
){
	MatrixVzOlmAccount *self;

	self = MATRIX_VZ_OLM_ACCOUNT(object);
	g_clear_pointer(&self->account, mvz_account_free);
	G_OBJECT_CLASS(matrix_vz_olm_account_parent_class)->finalize(object);
}

static void
matrix_vz_olm_account_class_init(
	MatrixVzOlmAccountClass *klass
){
	MatrixOlmAccountClass *account_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_vz_olm_account_finalize;
	account_class = MATRIX_OLM_ACCOUNT_CLASS(klass);
	account_class->get_ed25519_key = vz_olm_account_get_ed25519_key;
	account_class->get_curve25519_key = vz_olm_account_get_curve25519_key;
	account_class->sign = vz_olm_account_sign;
	account_class->get_max_one_time_keys = vz_olm_account_get_max_one_time_keys;
	account_class->generate_one_time_keys = vz_olm_account_generate_one_time_keys;
	account_class->get_one_time_keys = vz_olm_account_get_one_time_keys;
	account_class->generate_fallback_key = vz_olm_account_generate_fallback_key;
	account_class->get_fallback_key = vz_olm_account_get_fallback_key;
	account_class->forget_fallback_key = vz_olm_account_forget_fallback_key;
	account_class->mark_keys_as_published = vz_olm_account_mark_keys_as_published;
	account_class->pickle = vz_olm_account_pickle;
	account_class->create_outbound_session = vz_olm_account_create_outbound_session;
	account_class->create_inbound_session = vz_olm_account_create_inbound_session;
	account_class->to_dehydrated_device = vz_olm_account_to_dehydrated_device;
}

static void
matrix_vz_olm_account_init(
	MatrixVzOlmAccount *self
){
	(void)self;
}

/* --------------------------------------------------- Megolm outbound -- */

#define MATRIX_TYPE_VZ_MEGOLM_SESSION (matrix_vz_megolm_session_get_type ())
G_DECLARE_FINAL_TYPE(MatrixVzMegolmSession, matrix_vz_megolm_session, MATRIX, VZ_MEGOLM_SESSION, MatrixMegolmSession)

struct _MatrixVzMegolmSession
{
	MatrixMegolmSession  parent_instance;
	MvzGroupSession     *session;
};

G_DEFINE_FINAL_TYPE(MatrixVzMegolmSession, matrix_vz_megolm_session, MATRIX_TYPE_MEGOLM_SESSION)

static MatrixMegolmSession *
vz_megolm_session_wrap(
	MvzGroupSession *session
){
	MatrixVzMegolmSession *self;

	self = g_object_new(MATRIX_TYPE_VZ_MEGOLM_SESSION, NULL);
	self->session = session;
	return MATRIX_MEGOLM_SESSION(self);
}

static gchar *
vz_megolm_session_get_session_id(
	MatrixMegolmSession *session
){
	char *id;

	id = NULL;
	if (mvz_group_session_id(MATRIX_VZ_MEGOLM_SESSION(session)->session, &id) != MVZ_OK)
		return NULL;
	return take_string(id);
}

static guint32
vz_megolm_session_get_message_index(
	MatrixMegolmSession *session
){
	return mvz_group_session_message_index(MATRIX_VZ_MEGOLM_SESSION(session)->session);
}

static gchar *
vz_megolm_session_get_session_key(
	MatrixMegolmSession  *session,
	GError              **error
){
	char *key;
	gint32 rc;

	key = NULL;
	rc = mvz_group_session_key(MATRIX_VZ_MEGOLM_SESSION(session)->session, &key);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Megolm session key");
		return NULL;
	}
	return take_string(key);
}

static gchar *
vz_megolm_session_encrypt(
	MatrixMegolmSession  *session,
	GBytes               *plaintext,
	GError              **error
){
	gconstpointer data;
	gsize len;
	char *ct;
	gint32 rc;

	data = g_bytes_get_data(plaintext, &len);
	ct = NULL;
	rc = mvz_group_session_encrypt(MATRIX_VZ_MEGOLM_SESSION(session)->session,
	                               (const uint8_t *)data, len, &ct);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Megolm encrypt");
		return NULL;
	}
	return take_string(ct);
}

static gchar *
vz_megolm_session_pickle(
	MatrixMegolmSession  *session,
	GBytes               *pickle_key,
	GError              **error
){
	char *out;
	gint32 rc;

	out = NULL;
	rc = mvz_group_session_pickle(MATRIX_VZ_MEGOLM_SESSION(session)->session,
	                              g_bytes_get_data(pickle_key, NULL), &out);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Megolm session pickle");
		return NULL;
	}
	return take_string(out);
}

static void
matrix_vz_megolm_session_finalize(
	GObject *object
){
	MatrixVzMegolmSession *self;

	self = MATRIX_VZ_MEGOLM_SESSION(object);
	g_clear_pointer(&self->session, mvz_group_session_free);
	G_OBJECT_CLASS(matrix_vz_megolm_session_parent_class)->finalize(object);
}

static void
matrix_vz_megolm_session_class_init(
	MatrixVzMegolmSessionClass *klass
){
	MatrixMegolmSessionClass *session_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_vz_megolm_session_finalize;
	session_class = MATRIX_MEGOLM_SESSION_CLASS(klass);
	session_class->get_session_id = vz_megolm_session_get_session_id;
	session_class->get_message_index = vz_megolm_session_get_message_index;
	session_class->get_session_key = vz_megolm_session_get_session_key;
	session_class->encrypt = vz_megolm_session_encrypt;
	session_class->pickle = vz_megolm_session_pickle;
}

static void
matrix_vz_megolm_session_init(
	MatrixVzMegolmSession *self
){
	(void)self;
}

/* ---------------------------------------------------- Megolm inbound -- */

#define MATRIX_TYPE_VZ_MEGOLM_INBOUND (matrix_vz_megolm_inbound_get_type ())
G_DECLARE_FINAL_TYPE(MatrixVzMegolmInbound, matrix_vz_megolm_inbound, MATRIX, VZ_MEGOLM_INBOUND, MatrixMegolmInboundSession)

struct _MatrixVzMegolmInbound
{
	MatrixMegolmInboundSession  parent_instance;
	MvzInboundGroupSession     *session;
};

G_DEFINE_FINAL_TYPE(MatrixVzMegolmInbound, matrix_vz_megolm_inbound, MATRIX_TYPE_MEGOLM_INBOUND_SESSION)

static MatrixMegolmInboundSession *
vz_megolm_inbound_wrap(
	MvzInboundGroupSession *session
){
	MatrixVzMegolmInbound *self;

	self = g_object_new(MATRIX_TYPE_VZ_MEGOLM_INBOUND, NULL);
	self->session = session;
	return MATRIX_MEGOLM_INBOUND_SESSION(self);
}

static gchar *
vz_megolm_inbound_get_session_id(
	MatrixMegolmInboundSession *session
){
	char *id;

	id = NULL;
	if (mvz_inbound_group_session_id(MATRIX_VZ_MEGOLM_INBOUND(session)->session, &id) != MVZ_OK)
		return NULL;
	return take_string(id);
}

static guint32
vz_megolm_inbound_get_first_known_index(
	MatrixMegolmInboundSession *session
){
	return mvz_inbound_group_session_first_known_index(MATRIX_VZ_MEGOLM_INBOUND(session)->session);
}

static GBytes *
vz_megolm_inbound_decrypt(
	MatrixMegolmInboundSession  *session,
	const gchar                 *ciphertext,
	guint32                     *message_index,
	GError                     **error
){
	uint8_t *pt;
	size_t pt_len;
	uint32_t index;
	gint32 rc;

	pt = NULL;
	pt_len = 0;
	index = 0;
	rc = mvz_inbound_group_session_decrypt(MATRIX_VZ_MEGOLM_INBOUND(session)->session,
	                                       ciphertext, &pt, &pt_len, &index);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Megolm decrypt");
		return NULL;
	}
	*message_index = index;
	return take_bytes(pt, pt_len);
}

static gchar *
vz_megolm_inbound_export_at(
	MatrixMegolmInboundSession  *session,
	guint32                      index,
	GError                     **error
){
	char *out;
	gint32 rc;

	out = NULL;
	rc = mvz_inbound_group_session_export_at(MATRIX_VZ_MEGOLM_INBOUND(session)->session, index, &out);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Megolm export");
		return NULL;
	}
	return take_string(out);
}

static gchar *
vz_megolm_inbound_pickle(
	MatrixMegolmInboundSession  *session,
	GBytes                      *pickle_key,
	GError                     **error
){
	char *out;
	gint32 rc;

	out = NULL;
	rc = mvz_inbound_group_session_pickle(MATRIX_VZ_MEGOLM_INBOUND(session)->session,
	                                      g_bytes_get_data(pickle_key, NULL), &out);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Megolm inbound pickle");
		return NULL;
	}
	return take_string(out);
}

static void
matrix_vz_megolm_inbound_finalize(
	GObject *object
){
	MatrixVzMegolmInbound *self;

	self = MATRIX_VZ_MEGOLM_INBOUND(object);
	g_clear_pointer(&self->session, mvz_inbound_group_session_free);
	G_OBJECT_CLASS(matrix_vz_megolm_inbound_parent_class)->finalize(object);
}

static void
matrix_vz_megolm_inbound_class_init(
	MatrixVzMegolmInboundClass *klass
){
	MatrixMegolmInboundSessionClass *session_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_vz_megolm_inbound_finalize;
	session_class = MATRIX_MEGOLM_INBOUND_SESSION_CLASS(klass);
	session_class->get_session_id = vz_megolm_inbound_get_session_id;
	session_class->get_first_known_index = vz_megolm_inbound_get_first_known_index;
	session_class->decrypt = vz_megolm_inbound_decrypt;
	session_class->export_at = vz_megolm_inbound_export_at;
	session_class->pickle = vz_megolm_inbound_pickle;
}

static void
matrix_vz_megolm_inbound_init(
	MatrixVzMegolmInbound *self
){
	(void)self;
}

/* ---------------------------------------------------------------- SAS -- */

#define MATRIX_TYPE_VZ_SAS (matrix_vz_sas_get_type ())
G_DECLARE_FINAL_TYPE(MatrixVzSas, matrix_vz_sas, MATRIX, VZ_SAS, MatrixSas)

/*
 * Before the key agreement only @sas is set; mvz_sas_diffie_hellman()
 * consumes it and @established takes over.  Our public key is cached at
 * creation because the established object no longer exposes it.
 */
struct _MatrixVzSas
{
	MatrixSas          parent_instance;
	MvzSas            *sas;
	MvzEstablishedSas *established;
	gchar             *public_key;
};

G_DEFINE_FINAL_TYPE(MatrixVzSas, matrix_vz_sas, MATRIX_TYPE_SAS)

static gchar *
vz_sas_get_public_key(
	MatrixSas *sas
){
	return g_strdup(MATRIX_VZ_SAS(sas)->public_key);
}

static gboolean
vz_sas_set_their_public_key(
	MatrixSas    *sas,
	const gchar  *public_key,
	GError      **error
){
	MatrixVzSas *self;

	self = MATRIX_VZ_SAS(sas);
	if (self->sas == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "SAS key agreement already completed or failed");
		return FALSE;
	}
	/* The shim consumes the SAS object whatever the outcome. */
	self->established = mvz_sas_diffie_hellman(self->sas, public_key);
	self->sas = NULL;
	if (self->established == NULL)
	{
		set_mvz_error(error, MVZ_ERR_KEY, "SAS key agreement");
		return FALSE;
	}
	return TRUE;
}

static gboolean
vz_sas_is_established(
	MatrixSas *sas
){
	return MATRIX_VZ_SAS(sas)->established != NULL;
}

/*
 * require_established:
 *
 * Every derivation needs the shared secret; refuse with a clear error
 * rather than letting the shim report a NULL pointer.
 */
static gboolean
require_established(
	MatrixVzSas  *self,
	GError      **error
){
	if (self->established != NULL)
		return TRUE;
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
	                    "SAS key agreement has not completed");
	return FALSE;
}

static gboolean
vz_sas_get_emoji_indices(
	MatrixSas    *sas,
	const gchar  *info,
	guint8       *indices,
	GError      **error
){
	MatrixVzSas *self;
	gint32 rc;

	self = MATRIX_VZ_SAS(sas);
	if (!require_established(self, error))
		return FALSE;
	rc = mvz_established_sas_emoji(self->established, info, indices);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "SAS emoji");
		return FALSE;
	}
	return TRUE;
}

static gboolean
vz_sas_get_decimals(
	MatrixSas    *sas,
	const gchar  *info,
	guint16      *decimals,
	GError      **error
){
	MatrixVzSas *self;
	gint32 rc;

	self = MATRIX_VZ_SAS(sas);
	if (!require_established(self, error))
		return FALSE;
	rc = mvz_established_sas_decimals(self->established, info, decimals);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "SAS decimals");
		return FALSE;
	}
	return TRUE;
}

static gchar *
vz_sas_calculate_mac(
	MatrixSas    *sas,
	const gchar  *input,
	const gchar  *info,
	GError      **error
){
	MatrixVzSas *self;
	char *mac;
	gint32 rc;

	self = MATRIX_VZ_SAS(sas);
	if (!require_established(self, error))
		return NULL;
	mac = NULL;
	rc = mvz_established_sas_calculate_mac(self->established, input, info, &mac);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "SAS MAC");
		return NULL;
	}
	return take_string(mac);
}

static gboolean
vz_sas_verify_mac(
	MatrixSas    *sas,
	const gchar  *input,
	const gchar  *info,
	const gchar  *mac,
	GError      **error
){
	MatrixVzSas *self;
	gint32 rc;

	self = MATRIX_VZ_SAS(sas);
	if (!require_established(self, error))
		return FALSE;
	rc = mvz_established_sas_verify_mac(self->established, input, info, mac);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "SAS MAC verification");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_vz_sas_finalize(
	GObject *object
){
	MatrixVzSas *self;

	self = MATRIX_VZ_SAS(object);
	g_clear_pointer(&self->sas, mvz_sas_free);
	g_clear_pointer(&self->established, mvz_established_sas_free);
	g_clear_pointer(&self->public_key, g_free);
	G_OBJECT_CLASS(matrix_vz_sas_parent_class)->finalize(object);
}

static void
matrix_vz_sas_class_init(
	MatrixVzSasClass *klass
){
	MatrixSasClass *sas_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_vz_sas_finalize;
	sas_class = MATRIX_SAS_CLASS(klass);
	sas_class->get_public_key = vz_sas_get_public_key;
	sas_class->set_their_public_key = vz_sas_set_their_public_key;
	sas_class->is_established = vz_sas_is_established;
	sas_class->get_emoji_indices = vz_sas_get_emoji_indices;
	sas_class->get_decimals = vz_sas_get_decimals;
	sas_class->calculate_mac = vz_sas_calculate_mac;
	sas_class->verify_mac = vz_sas_verify_mac;
}

static void
matrix_vz_sas_init(
	MatrixVzSas *self
){
	(void)self;
}

/* ------------------------------------------------------ PK decryption -- */

#define MATRIX_TYPE_VZ_PK_DECRYPTION (matrix_vz_pk_decryption_get_type ())
G_DECLARE_FINAL_TYPE(MatrixVzPkDecryption, matrix_vz_pk_decryption, MATRIX, VZ_PK_DECRYPTION, MatrixPkDecryption)

struct _MatrixVzPkDecryption
{
	MatrixPkDecryption  parent_instance;
	MvzPkDecryption    *decryption;
};

G_DEFINE_FINAL_TYPE(MatrixVzPkDecryption, matrix_vz_pk_decryption, MATRIX_TYPE_PK_DECRYPTION)

static gchar *
vz_pk_get_public_key(
	MatrixPkDecryption *pk
){
	char *key;

	key = NULL;
	if (mvz_pk_decryption_public_key(MATRIX_VZ_PK_DECRYPTION(pk)->decryption, &key) != MVZ_OK)
		return NULL;
	return take_string(key);
}

static GBytes *
vz_pk_get_secret_key(
	MatrixPkDecryption  *pk,
	GError             **error
){
	guint8 key[MVZ_KEY_LEN];
	GBytes *out;
	gint32 rc;

	rc = mvz_pk_decryption_secret_key(MATRIX_VZ_PK_DECRYPTION(pk)->decryption, key);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Backup secret key");
		return NULL;
	}
	out = matrix_secure_bytes_new(key, sizeof(key));
	matrix_secure_wipe(key, sizeof(key));
	return out;
}

static GBytes *
vz_pk_decrypt(
	MatrixPkDecryption  *pk,
	const gchar         *ciphertext,
	const gchar         *mac,
	const gchar         *ephemeral,
	GError             **error
){
	uint8_t *pt;
	size_t pt_len;
	gint32 rc;

	pt = NULL;
	pt_len = 0;
	rc = mvz_pk_decryption_decrypt(MATRIX_VZ_PK_DECRYPTION(pk)->decryption,
	                               ciphertext, mac, ephemeral, &pt, &pt_len);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Backup decrypt");
		return NULL;
	}
	return take_bytes(pt, pt_len);
}

static void
matrix_vz_pk_decryption_finalize(
	GObject *object
){
	MatrixVzPkDecryption *self;

	self = MATRIX_VZ_PK_DECRYPTION(object);
	g_clear_pointer(&self->decryption, mvz_pk_decryption_free);
	G_OBJECT_CLASS(matrix_vz_pk_decryption_parent_class)->finalize(object);
}

static void
matrix_vz_pk_decryption_class_init(
	MatrixVzPkDecryptionClass *klass
){
	MatrixPkDecryptionClass *pk_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_vz_pk_decryption_finalize;
	pk_class = MATRIX_PK_DECRYPTION_CLASS(klass);
	pk_class->get_public_key = vz_pk_get_public_key;
	pk_class->get_secret_key = vz_pk_get_secret_key;
	pk_class->decrypt = vz_pk_decrypt;
}

static void
matrix_vz_pk_decryption_init(
	MatrixVzPkDecryption *self
){
	(void)self;
}

/* ------------------------------------------------------ secure channel -- */

#define MATRIX_TYPE_VZ_SECURE_CHANNEL (matrix_vz_secure_channel_get_type ())
G_DECLARE_FINAL_TYPE(MatrixVzSecureChannel, matrix_vz_secure_channel, MATRIX, VZ_SECURE_CHANNEL, MatrixSecureChannel)

struct _MatrixVzSecureChannel
{
	MatrixSecureChannel      parent_instance;
	MatrixSecureChannelRole  role;
	MvzHpke                 *hpke;
};

G_DEFINE_FINAL_TYPE(MatrixVzSecureChannel, matrix_vz_secure_channel, MATRIX_TYPE_SECURE_CHANNEL)

/* The AAD bytes of an optional GBytes (NULL = empty). */
static const guint8 *
aad_data(
	GBytes *aad,
	gsize  *len
){
	if (aad == NULL)
	{
		*len = 0;
		return NULL;
	}
	return g_bytes_get_data(aad, len);
}

static MatrixSecureChannelRole
vz_channel_get_role(
	MatrixSecureChannel *channel
){
	return MATRIX_VZ_SECURE_CHANNEL(channel)->role;
}

static gchar *
vz_channel_get_public_key(
	MatrixSecureChannel  *channel,
	GError              **error
){
	char *key;
	gint32 rc;

	key = NULL;
	rc = mvz_hpke_public_key(MATRIX_VZ_SECURE_CHANNEL(channel)->hpke, &key);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Secure channel public key");
		return NULL;
	}
	return take_string(key);
}

static gchar *
vz_channel_initiate(
	MatrixSecureChannel  *channel,
	const gchar          *their_public_key,
	GBytes               *plaintext,
	GBytes               *aad,
	GError              **error
){
	MatrixVzSecureChannel *self;
	gconstpointer pt;
	const guint8 *ad;
	gsize pt_len;
	gsize ad_len;
	char *out;
	gint32 rc;

	self = MATRIX_VZ_SECURE_CHANNEL(channel);
	pt = g_bytes_get_data(plaintext, &pt_len);
	ad = aad_data(aad, &ad_len);
	out = NULL;
	rc = mvz_hpke_sender_initiate(self->hpke, their_public_key, pt, pt_len, ad, ad_len, &out);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Secure channel initiate");
		return NULL;
	}
	return take_string(out);
}

static GBytes *
vz_channel_accept(
	MatrixSecureChannel  *channel,
	const gchar          *message,
	GBytes               *aad,
	GError              **error
){
	const guint8 *ad;
	gsize ad_len;
	uint8_t *pt;
	size_t pt_len;
	gint32 rc;

	ad = aad_data(aad, &ad_len);
	pt = NULL;
	pt_len = 0;
	rc = mvz_hpke_recipient_accept(MATRIX_VZ_SECURE_CHANNEL(channel)->hpke, message, ad, ad_len, &pt, &pt_len);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Secure channel accept");
		return NULL;
	}
	return take_bytes(pt, pt_len);
}

static gchar *
vz_channel_respond(
	MatrixSecureChannel  *channel,
	GBytes               *plaintext,
	GBytes               *aad,
	GError              **error
){
	gconstpointer pt;
	const guint8 *ad;
	gsize pt_len;
	gsize ad_len;
	char *out;
	gint32 rc;

	pt = g_bytes_get_data(plaintext, &pt_len);
	ad = aad_data(aad, &ad_len);
	out = NULL;
	rc = mvz_hpke_recipient_respond(MATRIX_VZ_SECURE_CHANNEL(channel)->hpke, pt, pt_len, ad, ad_len, &out);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Secure channel respond");
		return NULL;
	}
	return take_string(out);
}

static GBytes *
vz_channel_finish(
	MatrixSecureChannel  *channel,
	const gchar          *message,
	GBytes               *aad,
	GError              **error
){
	const guint8 *ad;
	gsize ad_len;
	uint8_t *pt;
	size_t pt_len;
	gint32 rc;

	ad = aad_data(aad, &ad_len);
	pt = NULL;
	pt_len = 0;
	rc = mvz_hpke_sender_finish(MATRIX_VZ_SECURE_CHANNEL(channel)->hpke, message, ad, ad_len, &pt, &pt_len);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Secure channel finish");
		return NULL;
	}
	return take_bytes(pt, pt_len);
}

static gboolean
vz_channel_get_check_code(
	MatrixSecureChannel  *channel,
	guint8               *code,
	GError              **error
){
	gint32 rc;

	rc = mvz_hpke_check_code(MATRIX_VZ_SECURE_CHANNEL(channel)->hpke, code);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Secure channel check code");
		return FALSE;
	}
	return TRUE;
}

static gchar *
vz_channel_seal(
	MatrixSecureChannel  *channel,
	GBytes               *plaintext,
	GBytes               *aad,
	GError              **error
){
	gconstpointer pt;
	const guint8 *ad;
	gsize pt_len;
	gsize ad_len;
	char *out;
	gint32 rc;

	pt = g_bytes_get_data(plaintext, &pt_len);
	ad = aad_data(aad, &ad_len);
	out = NULL;
	rc = mvz_hpke_seal(MATRIX_VZ_SECURE_CHANNEL(channel)->hpke, pt, pt_len, ad, ad_len, &out);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Secure channel seal");
		return NULL;
	}
	return take_string(out);
}

static GBytes *
vz_channel_open(
	MatrixSecureChannel  *channel,
	const gchar          *message,
	GBytes               *aad,
	GError              **error
){
	const guint8 *ad;
	gsize ad_len;
	uint8_t *pt;
	size_t pt_len;
	gint32 rc;

	ad = aad_data(aad, &ad_len);
	pt = NULL;
	pt_len = 0;
	rc = mvz_hpke_open(MATRIX_VZ_SECURE_CHANNEL(channel)->hpke, message, ad, ad_len, &pt, &pt_len);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Secure channel open");
		return NULL;
	}
	return take_bytes(pt, pt_len);
}

static void
matrix_vz_secure_channel_finalize(
	GObject *object
){
	MatrixVzSecureChannel *self;

	self = MATRIX_VZ_SECURE_CHANNEL(object);
	g_clear_pointer(&self->hpke, mvz_hpke_free);
	G_OBJECT_CLASS(matrix_vz_secure_channel_parent_class)->finalize(object);
}

static void
matrix_vz_secure_channel_class_init(
	MatrixVzSecureChannelClass *klass
){
	MatrixSecureChannelClass *channel_class;

	G_OBJECT_CLASS(klass)->finalize = matrix_vz_secure_channel_finalize;
	channel_class = MATRIX_SECURE_CHANNEL_CLASS(klass);
	channel_class->get_role = vz_channel_get_role;
	channel_class->get_public_key = vz_channel_get_public_key;
	channel_class->initiate = vz_channel_initiate;
	channel_class->accept = vz_channel_accept;
	channel_class->respond = vz_channel_respond;
	channel_class->finish = vz_channel_finish;
	channel_class->get_check_code = vz_channel_get_check_code;
	channel_class->seal = vz_channel_seal;
	channel_class->open = vz_channel_open;
}

static void
matrix_vz_secure_channel_init(
	MatrixVzSecureChannel *self
){
	(void)self;
}

/* ------------------------------------------------------------ provider -- */

/**
 * MatrixCryptoVodozemac:
 *
 * The default #MatrixCryptoProvider, built on vodozemac (the audited Rust
 * Olm/Megolm implementation also used by Element and FluffyChat) through
 * a private C shim.  Stateless: every object it creates owns its own
 * crypto state.
 */
struct _MatrixCryptoVodozemac
{
	GObject parent_instance;
};

static void matrix_crypto_vodozemac_provider_init(MatrixCryptoProviderInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixCryptoVodozemac, matrix_crypto_vodozemac, G_TYPE_OBJECT,
	G_IMPLEMENT_INTERFACE(MATRIX_TYPE_CRYPTO_PROVIDER, matrix_crypto_vodozemac_provider_init))

static const gchar *
vz_get_name(
	MatrixCryptoProvider *provider
){
	(void)provider;
	return "vodozemac";
}

static MatrixOlmAccount *
vz_create_account(
	MatrixCryptoProvider  *provider,
	GError               **error
){
	(void)provider;
	(void)error;
	return vz_olm_account_wrap(mvz_account_new());
}

static MatrixOlmAccount *
vz_unpickle_account(
	MatrixCryptoProvider  *provider,
	const gchar           *pickle,
	GBytes                *pickle_key,
	GError               **error
){
	MvzAccount *account;

	(void)provider;
	account = mvz_account_unpickle(pickle, g_bytes_get_data(pickle_key, NULL));
	if (account == NULL)
	{
		set_mvz_error(error, MVZ_ERR_PICKLE, "Account unpickle");
		return NULL;
	}
	return vz_olm_account_wrap(account);
}

static MatrixOlmSession *
vz_unpickle_olm_session(
	MatrixCryptoProvider  *provider,
	const gchar           *pickle,
	GBytes                *pickle_key,
	GError               **error
){
	MvzSession *session;

	(void)provider;
	session = mvz_session_unpickle(pickle, g_bytes_get_data(pickle_key, NULL));
	if (session == NULL)
	{
		set_mvz_error(error, MVZ_ERR_PICKLE, "Olm session unpickle");
		return NULL;
	}
	return vz_olm_session_wrap(session);
}

static MatrixMegolmSession *
vz_create_megolm_session(
	MatrixCryptoProvider  *provider,
	GError               **error
){
	(void)provider;
	(void)error;
	return vz_megolm_session_wrap(mvz_group_session_new());
}

static MatrixMegolmSession *
vz_unpickle_megolm_session(
	MatrixCryptoProvider  *provider,
	const gchar           *pickle,
	GBytes                *pickle_key,
	GError               **error
){
	MvzGroupSession *session;

	(void)provider;
	session = mvz_group_session_unpickle(pickle, g_bytes_get_data(pickle_key, NULL));
	if (session == NULL)
	{
		set_mvz_error(error, MVZ_ERR_PICKLE, "Megolm session unpickle");
		return NULL;
	}
	return vz_megolm_session_wrap(session);
}

static MatrixMegolmInboundSession *
vz_create_megolm_inbound_session(
	MatrixCryptoProvider  *provider,
	const gchar           *session_key,
	GError               **error
){
	MvzInboundGroupSession *session;

	(void)provider;
	session = mvz_inbound_group_session_new(session_key);
	if (session == NULL)
	{
		set_mvz_error(error, MVZ_ERR_DECODE, "Megolm session key");
		return NULL;
	}
	return vz_megolm_inbound_wrap(session);
}

static MatrixMegolmInboundSession *
vz_import_megolm_inbound_session(
	MatrixCryptoProvider  *provider,
	const gchar           *exported_key,
	GError               **error
){
	MvzInboundGroupSession *session;

	(void)provider;
	session = mvz_inbound_group_session_import(exported_key);
	if (session == NULL)
	{
		set_mvz_error(error, MVZ_ERR_DECODE, "Megolm exported key");
		return NULL;
	}
	return vz_megolm_inbound_wrap(session);
}

static MatrixMegolmInboundSession *
vz_unpickle_megolm_inbound_session(
	MatrixCryptoProvider  *provider,
	const gchar           *pickle,
	GBytes                *pickle_key,
	GError               **error
){
	MvzInboundGroupSession *session;

	(void)provider;
	session = mvz_inbound_group_session_unpickle(pickle, g_bytes_get_data(pickle_key, NULL));
	if (session == NULL)
	{
		set_mvz_error(error, MVZ_ERR_PICKLE, "Megolm inbound unpickle");
		return NULL;
	}
	return vz_megolm_inbound_wrap(session);
}

static MatrixSas *
vz_create_sas(
	MatrixCryptoProvider  *provider,
	GError               **error
){
	MatrixVzSas *self;
	char *key;

	(void)provider;
	self = g_object_new(MATRIX_TYPE_VZ_SAS, NULL);
	self->sas = mvz_sas_new();
	key = NULL;
	if (mvz_sas_public_key(self->sas, &key) != MVZ_OK)
	{
		set_mvz_error(error, MVZ_ERR_CRYPTO, "SAS public key");
		g_object_unref(self);
		return NULL;
	}
	self->public_key = take_string(key);
	return MATRIX_SAS(self);
}

static MatrixPkDecryption *
vz_create_pk_decryption(
	MatrixCryptoProvider  *provider,
	GBytes                *secret_key,
	GError               **error
){
	MatrixVzPkDecryption *self;
	MvzPkDecryption *dec;

	(void)provider;
	if (secret_key != NULL)
		dec = mvz_pk_decryption_from_secret_key(g_bytes_get_data(secret_key, NULL));
	else
		dec = mvz_pk_decryption_new();
	if (dec == NULL)
	{
		set_mvz_error(error, MVZ_ERR_KEY, "Backup decryption key");
		return NULL;
	}
	self = g_object_new(MATRIX_TYPE_VZ_PK_DECRYPTION, NULL);
	self->decryption = dec;
	return MATRIX_PK_DECRYPTION(self);
}

static gboolean
vz_pk_encrypt(
	MatrixCryptoProvider  *provider,
	const gchar           *public_key,
	GBytes                *plaintext,
	gchar                **ciphertext,
	gchar                **mac,
	gchar                **ephemeral,
	GError               **error
){
	gconstpointer data;
	gsize len;
	char *ct;
	char *m;
	char *e;
	gint32 rc;

	(void)provider;
	data = g_bytes_get_data(plaintext, &len);
	ct = NULL;
	m = NULL;
	e = NULL;
	rc = mvz_pk_encrypt(public_key, (const uint8_t *)data, len, &ct, &m, &e);
	if (rc != MVZ_OK)
	{
		mvz_string_free(ct);
		mvz_string_free(m);
		mvz_string_free(e);
		set_mvz_error(error, rc, "Backup encrypt");
		return FALSE;
	}
	*ciphertext = take_string(ct);
	*mac = take_string(m);
	*ephemeral = take_string(e);
	return TRUE;
}

static gboolean
vz_ed25519_verify(
	MatrixCryptoProvider  *provider,
	const gchar           *public_key,
	GBytes                *message,
	const gchar           *signature,
	GError               **error
){
	gconstpointer data;
	gsize len;
	gint32 rc;

	(void)provider;
	data = g_bytes_get_data(message, &len);
	rc = mvz_ed25519_verify(public_key, (const uint8_t *)data, len, signature);
	if (rc != MVZ_OK)
	{
		set_mvz_error(error, rc, "Ed25519 verify");
		return FALSE;
	}
	return TRUE;
}

static gchar *
vz_ed25519_public_key(
	MatrixCryptoProvider  *provider,
	GBytes                *seed,
	GError               **error
){
	char *key;
	gint32 rc;

	(void)provider;
	key = NULL;
	rc = mvz_ed25519_public_key((const uint8_t *)g_bytes_get_data(seed, NULL), &key);
	if (rc != MVZ_OK)
	{
		mvz_string_free(key);
		set_mvz_error(error, rc, "Ed25519 public key");
		return NULL;
	}
	return take_string(key);
}

static gchar *
vz_ed25519_sign(
	MatrixCryptoProvider  *provider,
	GBytes                *seed,
	GBytes                *message,
	GError               **error
){
	gconstpointer data;
	gsize len;
	char *signature;
	gint32 rc;

	(void)provider;
	data = g_bytes_get_data(message, &len);
	signature = NULL;
	rc = mvz_ed25519_sign((const uint8_t *)g_bytes_get_data(seed, NULL), (const uint8_t *)data, len, &signature);
	if (rc != MVZ_OK)
	{
		mvz_string_free(signature);
		set_mvz_error(error, rc, "Ed25519 sign");
		return NULL;
	}
	return take_string(signature);
}

static MatrixOlmAccount *
vz_account_from_dehydrated_device(
	MatrixCryptoProvider  *provider,
	const gchar           *ciphertext,
	const gchar           *nonce,
	GBytes                *key,
	GError               **error
){
	MvzAccount *account;

	(void)provider;
	account = mvz_account_from_dehydrated_device(ciphertext, nonce, g_bytes_get_data(key, NULL));
	if (account == NULL)
	{
		set_mvz_error(error, MVZ_ERR_PICKLE, "Rehydrate account");
		return NULL;
	}
	return vz_olm_account_wrap(account);
}

static MatrixSecureChannel *
vz_create_secure_channel(
	MatrixCryptoProvider     *provider,
	MatrixSecureChannelRole   role,
	GError                  **error
){
	MatrixVzSecureChannel *channel;

	(void)provider;
	(void)error;
	channel = g_object_new(MATRIX_TYPE_VZ_SECURE_CHANNEL, NULL);
	channel->role = role;
	channel->hpke = role == MATRIX_SECURE_CHANNEL_ROLE_GENERATOR ? mvz_hpke_new_recipient() : mvz_hpke_new_sender();
	return MATRIX_SECURE_CHANNEL(channel);
}

static void
matrix_crypto_vodozemac_provider_init(
	MatrixCryptoProviderInterface *iface
){
	iface->get_name = vz_get_name;
	iface->create_account = vz_create_account;
	iface->unpickle_account = vz_unpickle_account;
	iface->unpickle_olm_session = vz_unpickle_olm_session;
	iface->create_megolm_session = vz_create_megolm_session;
	iface->unpickle_megolm_session = vz_unpickle_megolm_session;
	iface->create_megolm_inbound_session = vz_create_megolm_inbound_session;
	iface->import_megolm_inbound_session = vz_import_megolm_inbound_session;
	iface->unpickle_megolm_inbound_session = vz_unpickle_megolm_inbound_session;
	iface->create_sas = vz_create_sas;
	iface->create_pk_decryption = vz_create_pk_decryption;
	iface->pk_encrypt = vz_pk_encrypt;
	iface->ed25519_verify = vz_ed25519_verify;
	iface->ed25519_public_key = vz_ed25519_public_key;
	iface->ed25519_sign = vz_ed25519_sign;
	iface->account_from_dehydrated_device = vz_account_from_dehydrated_device;
	iface->create_secure_channel = vz_create_secure_channel;
}

static void
matrix_crypto_vodozemac_class_init(
	MatrixCryptoVodozemacClass *klass
){
	(void)klass;
}

static void
matrix_crypto_vodozemac_init(
	MatrixCryptoVodozemac *self
){
	(void)self;
}

/**
 * matrix_crypto_vodozemac_new:
 *
 * Creates the vodozemac crypto provider.
 *
 * Returns: (transfer full): a new #MatrixCryptoVodozemac
 */
MatrixCryptoVodozemac *
matrix_crypto_vodozemac_new(void)
{
	return g_object_new(MATRIX_TYPE_CRYPTO_VODOZEMAC, NULL);
}

/**
 * matrix_crypto_provider_get_default:
 *
 * Gets the process-wide default provider (vodozemac).  The provider is
 * stateless: it has no fields, holds no per-account state, and every
 * object it creates owns its own crypto state.  So one instance is shared
 * by every #MatrixClient and crypto machine in the process, and its
 * methods may be called from several threads at once; the shim's
 * last-error text is thread-local.  The objects it returns are not
 * locked: use each from one thread at a time.
 *
 * Returns: (transfer none): the default #MatrixCryptoProvider
 */
MatrixCryptoProvider *
matrix_crypto_provider_get_default(void)
{
	static gsize provider = 0;

	if (g_once_init_enter(&provider))
		g_once_init_leave(&provider, (gsize)matrix_crypto_vodozemac_new());
	return MATRIX_CRYPTO_PROVIDER((gpointer)provider);
}
