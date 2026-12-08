/* matrix-olm-account.h - abstract Olm device account
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MATRIX_OLM_ACCOUNT_H
#define MATRIX_OLM_ACCOUNT_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "core/matrix-types.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_OLM_ACCOUNT (matrix_olm_account_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixOlmAccount, matrix_olm_account, MATRIX, OLM_ACCOUNT, GObject)

/**
 * MatrixOlmAccountClass:
 * @parent_class: the parent class
 * @get_ed25519_key: implements matrix_olm_account_get_ed25519_key()
 * @get_curve25519_key: implements matrix_olm_account_get_curve25519_key()
 * @sign: implements matrix_olm_account_sign()
 * @get_max_one_time_keys: implements matrix_olm_account_get_max_one_time_keys()
 * @generate_one_time_keys: implements matrix_olm_account_generate_one_time_keys()
 * @get_one_time_keys: implements matrix_olm_account_get_one_time_keys()
 * @generate_fallback_key: implements matrix_olm_account_generate_fallback_key()
 * @get_fallback_key: implements matrix_olm_account_get_fallback_key()
 * @forget_fallback_key: implements matrix_olm_account_forget_fallback_key()
 * @mark_keys_as_published: implements matrix_olm_account_mark_keys_as_published()
 * @pickle: implements matrix_olm_account_pickle()
 * @create_outbound_session: implements matrix_olm_account_create_outbound_session()
 * @create_inbound_session: implements matrix_olm_account_create_inbound_session()
 * @to_dehydrated_device: implements matrix_olm_account_to_dehydrated_device()
 *
 * An Olm account: a device's long-term Ed25519/Curve25519 identity keys plus its one-time and fallback keys.  Abstract; a #MatrixCryptoProvider creates concrete instances.  The account holds private keys: persist it only via matrix_olm_account_pickle() with a key from the secret store.
 */
struct _MatrixOlmAccountClass
{
	GObjectClass parent_class;

	gchar *(*get_ed25519_key)(MatrixOlmAccount *self);
	gchar *(*get_curve25519_key)(MatrixOlmAccount *self);
	gchar *(*sign)(MatrixOlmAccount *self, const gchar *message, GError **error);
	gsize (*get_max_one_time_keys)(MatrixOlmAccount *self);
	gboolean (*generate_one_time_keys)(MatrixOlmAccount *self, guint count, GError **error);
	GHashTable *(*get_one_time_keys)(MatrixOlmAccount *self, GError **error);
	gboolean (*generate_fallback_key)(MatrixOlmAccount *self, GError **error);
	GHashTable *(*get_fallback_key)(MatrixOlmAccount *self, GError **error);
	gboolean (*forget_fallback_key)(MatrixOlmAccount *self, GError **error);
	gboolean (*mark_keys_as_published)(MatrixOlmAccount *self, GError **error);
	gchar *(*pickle)(MatrixOlmAccount *self, GBytes *pickle_key, GError **error);
	MatrixOlmSession *(*create_outbound_session)(MatrixOlmAccount *self, const gchar *identity_key, const gchar *one_time_key, GError **error);
	MatrixOlmSession *(*create_inbound_session)(MatrixOlmAccount *self, const gchar *identity_key, const gchar *prekey_message, GBytes **plaintext, GError **error);
	gchar *(*to_dehydrated_device)(MatrixOlmAccount *self, GBytes *key, gchar **nonce, GError **error);

	/*< private >*/
	gpointer padding[7];
};

gchar *
matrix_olm_account_get_ed25519_key(
	MatrixOlmAccount *self
);

gchar *
matrix_olm_account_get_curve25519_key(
	MatrixOlmAccount *self
);

gchar *
matrix_olm_account_sign(
	MatrixOlmAccount *self,
	const gchar      *message,
	GError           **error
);

gsize
matrix_olm_account_get_max_one_time_keys(
	MatrixOlmAccount *self
);

gboolean
matrix_olm_account_generate_one_time_keys(
	MatrixOlmAccount *self,
	guint            count,
	GError           **error
);

GHashTable *
matrix_olm_account_get_one_time_keys(
	MatrixOlmAccount *self,
	GError           **error
);

gboolean
matrix_olm_account_generate_fallback_key(
	MatrixOlmAccount *self,
	GError           **error
);

GHashTable *
matrix_olm_account_get_fallback_key(
	MatrixOlmAccount *self,
	GError           **error
);

gboolean
matrix_olm_account_forget_fallback_key(
	MatrixOlmAccount *self,
	GError           **error
);

gboolean
matrix_olm_account_mark_keys_as_published(
	MatrixOlmAccount *self,
	GError           **error
);

gchar *
matrix_olm_account_pickle(
	MatrixOlmAccount *self,
	GBytes           *pickle_key,
	GError           **error
);

MatrixOlmSession *
matrix_olm_account_create_outbound_session(
	MatrixOlmAccount *self,
	const gchar      *identity_key,
	const gchar      *one_time_key,
	GError           **error
);

MatrixOlmSession *
matrix_olm_account_create_inbound_session(
	MatrixOlmAccount *self,
	const gchar      *identity_key,
	const gchar      *prekey_message,
	GBytes           **plaintext,
	GError           **error
);

gchar *
matrix_olm_account_to_dehydrated_device(
	MatrixOlmAccount *self,
	GBytes           *key,
	gchar            **nonce,
	GError           **error
);

G_END_DECLS

#endif /* MATRIX_OLM_ACCOUNT_H */
