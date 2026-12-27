/* matrix-device.c - devices and cross-signing identities of Matrix users
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Both objects are read-only snapshots for frontends; the crypto machine
 * owns and updates them (keys only ever come from signature-checked
 * /keys/query responses, trust flags from the machine's trust
 * computation).
 */

#include "e2ee/matrix-crypto-machine-private.h"

/**
 * matrix_device_local_trust_get_type:
 *
 * Registers #MatrixDeviceLocalTrust.
 *
 * Returns: the #GType of #MatrixDeviceLocalTrust
 */
GType
matrix_device_local_trust_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_DEVICE_LOCAL_TRUST_UNSET, "MATRIX_DEVICE_LOCAL_TRUST_UNSET", "unset" },
		{ MATRIX_DEVICE_LOCAL_TRUST_VERIFIED, "MATRIX_DEVICE_LOCAL_TRUST_VERIFIED", "verified" },
		{ MATRIX_DEVICE_LOCAL_TRUST_BLOCKED, "MATRIX_DEVICE_LOCAL_TRUST_BLOCKED", "blocked" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id,
		                  g_enum_register_static(g_intern_static_string("MatrixDeviceLocalTrust"), values));
	return (GType)type_id;
}

/* ── MatrixDevice ────────────────────────────────────────────────────── */

G_DEFINE_FINAL_TYPE(MatrixDevice, matrix_device, G_TYPE_OBJECT)

enum
{
	DEV_PROP_0,
	DEV_PROP_LOCAL_TRUST,
	DEV_PROP_VERIFIED,
	DEV_N_PROPS
};

static GParamSpec *dev_properties[DEV_N_PROPS];

static void
matrix_device_finalize(
	GObject *object
){
	MatrixDevice *self;

	self = MATRIX_DEVICE(object);
	g_free(self->user_id);
	g_free(self->device_id);
	g_free(self->display_name);
	g_free(self->ed25519);
	g_free(self->curve25519);
	g_free(self->sign_for);
	g_strfreev(self->algorithms);
	g_clear_pointer(&self->keys, json_object_unref);
	G_OBJECT_CLASS(matrix_device_parent_class)->finalize(object);
}

static void
matrix_device_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixDevice *self;

	self = MATRIX_DEVICE(object);
	switch (prop_id)
	{
	case DEV_PROP_LOCAL_TRUST: g_value_set_enum(value, self->local_trust); break;
	case DEV_PROP_VERIFIED:    g_value_set_boolean(value, matrix_device_is_verified(self)); break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec); break;
	}
}

static void
matrix_device_class_init(
	MatrixDeviceClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_device_finalize;
	object_class->get_property = matrix_device_get_property;

	/**
	 * MatrixDevice:local-trust:
	 *
	 * The local trust decision about this device.
	 */
	dev_properties[DEV_PROP_LOCAL_TRUST] =
		g_param_spec_enum("local-trust", NULL, NULL, MATRIX_TYPE_DEVICE_LOCAL_TRUST,
		                  MATRIX_DEVICE_LOCAL_TRUST_UNSET,
		                  G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);

	/**
	 * MatrixDevice:verified:
	 *
	 * Whether the device is verified (see matrix_device_is_verified()).
	 */
	dev_properties[DEV_PROP_VERIFIED] =
		g_param_spec_boolean("verified", NULL, NULL, FALSE,
		                     G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, DEV_N_PROPS, dev_properties);
}

static void
matrix_device_init(
	MatrixDevice *self
){
	self->local_trust = MATRIX_DEVICE_LOCAL_TRUST_UNSET;
}

/* Creates an empty device record (filled by the machine). */
MatrixDevice *
matrix_device_new_internal(
	const gchar *user_id,
	const gchar *device_id
){
	MatrixDevice *self;

	self = g_object_new(MATRIX_TYPE_DEVICE, NULL);
	self->user_id = g_strdup(user_id);
	self->device_id = g_strdup(device_id);
	return self;
}

/* Updates the computed cross-signing flags, notifying on change. */
void
matrix_device_set_trust_internal(
	MatrixDevice *self,
	gboolean      cross_signing_trusted,
	gboolean      signed_by_owner
){
	gboolean was_verified;

	was_verified = matrix_device_is_verified(self);
	self->cross_signing_trusted = cross_signing_trusted != FALSE;
	self->signed_by_owner = signed_by_owner != FALSE;
	if (was_verified != matrix_device_is_verified(self))
		g_object_notify_by_pspec(G_OBJECT(self), dev_properties[DEV_PROP_VERIFIED]);
}

/* Updates the local trust decision, notifying on change. */
void
matrix_device_set_local_trust_internal(
	MatrixDevice           *self,
	MatrixDeviceLocalTrust  trust
){
	gboolean was_verified;

	if (self->local_trust == trust)
		return;
	was_verified = matrix_device_is_verified(self);
	self->local_trust = trust;
	g_object_notify_by_pspec(G_OBJECT(self), dev_properties[DEV_PROP_LOCAL_TRUST]);
	if (was_verified != matrix_device_is_verified(self))
		g_object_notify_by_pspec(G_OBJECT(self), dev_properties[DEV_PROP_VERIFIED]);
}

/**
 * matrix_device_get_user_id:
 * @self: a #MatrixDevice
 *
 * Returns: the owning user's id
 */
const gchar *
matrix_device_get_user_id(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), NULL);
	return self->user_id;
}

/**
 * matrix_device_get_device_id:
 * @self: a #MatrixDevice
 *
 * Returns: the device id
 */
const gchar *
matrix_device_get_device_id(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), NULL);
	return self->device_id;
}

/**
 * matrix_device_get_display_name:
 * @self: a #MatrixDevice
 *
 * The device's display name from the unsigned part of its keys (set by
 * its owner, not authenticated).
 *
 * Returns: (nullable): the display name, or %NULL
 */
const gchar *
matrix_device_get_display_name(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), NULL);
	return self->display_name;
}

/**
 * matrix_device_get_ed25519_key:
 * @self: a #MatrixDevice
 *
 * Returns: (nullable): the device's Ed25519 fingerprint key
 */
const gchar *
matrix_device_get_ed25519_key(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), NULL);
	return self->ed25519;
}

/**
 * matrix_device_get_curve25519_key:
 * @self: a #MatrixDevice
 *
 * Returns: (nullable): the device's Curve25519 identity key
 */
const gchar *
matrix_device_get_curve25519_key(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), NULL);
	return self->curve25519;
}

/**
 * matrix_device_get_algorithms:
 * @self: a #MatrixDevice
 *
 * Returns: (transfer none) (array zero-terminated=1) (nullable): the
 *   encryption algorithms the device supports
 */
const gchar * const *
matrix_device_get_algorithms(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), NULL);
	return (const gchar * const *)self->algorithms;
}

/**
 * matrix_device_get_local_trust:
 * @self: a #MatrixDevice
 *
 * Returns: the local trust decision
 */
MatrixDeviceLocalTrust
matrix_device_get_local_trust(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), MATRIX_DEVICE_LOCAL_TRUST_UNSET);
	return self->local_trust;
}

/**
 * matrix_device_is_cross_signing_trusted:
 * @self: a #MatrixDevice
 *
 * Whether a cross-signing chain we trust vouches for this device: its
 * owner's self-signing key signed it, and the owner's master key is our
 * own (trusted) or was signed by our user-signing key.
 *
 * Returns: %TRUE if trusted through cross-signing
 */
gboolean
matrix_device_is_cross_signing_trusted(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), FALSE);
	return self->cross_signing_trusted;
}

/**
 * matrix_device_is_signed_by_owner:
 * @self: a #MatrixDevice
 *
 * Whether the owner's current self-signing key signed this device,
 * whether or not we verified the owner.
 *
 * Returns: %TRUE if the owner cross-signed the device
 */
gboolean
matrix_device_is_signed_by_owner(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), FALSE);
	return self->signed_by_owner;
}

/**
 * matrix_device_is_verified:
 * @self: a #MatrixDevice
 *
 * A device is verified when it is not blocked and either we verified it
 * locally or it is trusted through cross-signing.
 *
 * Returns: %TRUE if the device is verified
 */
gboolean
matrix_device_is_verified(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), FALSE);
	if (self->local_trust == MATRIX_DEVICE_LOCAL_TRUST_BLOCKED || self->deleted)
		return FALSE;
	return self->local_trust == MATRIX_DEVICE_LOCAL_TRUST_VERIFIED || self->cross_signing_trusted;
}

/**
 * matrix_device_is_dehydrated:
 * @self: a #MatrixDevice
 *
 * Whether this is an MSC3814 dehydrated device (a server-stored device that receives keys while its owner is offline).  Room keys are only ever shared with a dehydrated device its owner cross-signed.
 *
 * Returns: %TRUE if the device's signed keys carry `"dehydrated": true`
 */
gboolean
matrix_device_is_dehydrated(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), FALSE);
	return self->dehydrated;
}

/**
 * matrix_device_is_blocked:
 * @self: a #MatrixDevice
 *
 * Returns: %TRUE if the device is blocked locally
 */
gboolean
matrix_device_is_blocked(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), FALSE);
	return self->local_trust == MATRIX_DEVICE_LOCAL_TRUST_BLOCKED;
}

/**
 * matrix_device_is_deleted:
 * @self: a #MatrixDevice
 *
 * Returns: %TRUE if the device no longer appears in its owner's list
 */
gboolean
matrix_device_is_deleted(
	MatrixDevice *self
){
	g_return_val_if_fail(MATRIX_IS_DEVICE(self), FALSE);
	return self->deleted;
}

/* ── MatrixUserIdentity ──────────────────────────────────────────────── */

G_DEFINE_FINAL_TYPE(MatrixUserIdentity, matrix_user_identity, G_TYPE_OBJECT)

enum
{
	ID_PROP_0,
	ID_PROP_VERIFIED,
	ID_N_PROPS
};

static GParamSpec *id_properties[ID_N_PROPS];

static void
matrix_user_identity_finalize(
	GObject *object
){
	MatrixUserIdentity *self;

	self = MATRIX_USER_IDENTITY(object);
	g_free(self->user_id);
	g_free(self->master_key);
	g_free(self->self_signing_key);
	g_free(self->user_signing_key);
	g_free(self->verified_master);
	g_clear_pointer(&self->master, json_object_unref);
	g_clear_pointer(&self->self_signing, json_object_unref);
	g_clear_pointer(&self->user_signing, json_object_unref);
	G_OBJECT_CLASS(matrix_user_identity_parent_class)->finalize(object);
}

static void
matrix_user_identity_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	switch (prop_id)
	{
	case ID_PROP_VERIFIED: g_value_set_boolean(value, MATRIX_USER_IDENTITY(object)->verified); break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec); break;
	}
}

static void
matrix_user_identity_class_init(
	MatrixUserIdentityClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->finalize = matrix_user_identity_finalize;
	object_class->get_property = matrix_user_identity_get_property;

	/**
	 * MatrixUserIdentity:verified:
	 *
	 * Whether we verified this identity (see
	 * matrix_user_identity_is_verified()).
	 */
	id_properties[ID_PROP_VERIFIED] =
		g_param_spec_boolean("verified", NULL, NULL, FALSE,
		                     G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, ID_N_PROPS, id_properties);
}

static void
matrix_user_identity_init(
	MatrixUserIdentity *self
){
}

/* Creates an empty identity record (filled by the machine). */
MatrixUserIdentity *
matrix_user_identity_new_internal(
	const gchar *user_id
){
	MatrixUserIdentity *self;

	self = g_object_new(MATRIX_TYPE_USER_IDENTITY, NULL);
	self->user_id = g_strdup(user_id);
	return self;
}

/* Updates the computed verification flag. */
void
matrix_user_identity_set_verified_internal(
	MatrixUserIdentity *self,
	gboolean            verified
){
	verified = verified != FALSE;
	if (self->verified == verified)
		return;
	self->verified = verified;
	if (verified)
		self->previously_verified = TRUE;
	g_object_notify_by_pspec(G_OBJECT(self), id_properties[ID_PROP_VERIFIED]);
}

/**
 * matrix_user_identity_get_user_id:
 * @self: a #MatrixUserIdentity
 *
 * Returns: the user id
 */
const gchar *
matrix_user_identity_get_user_id(
	MatrixUserIdentity *self
){
	g_return_val_if_fail(MATRIX_IS_USER_IDENTITY(self), NULL);
	return self->user_id;
}

/**
 * matrix_user_identity_get_master_key:
 * @self: a #MatrixUserIdentity
 *
 * Returns: (nullable): the master cross-signing public key
 */
const gchar *
matrix_user_identity_get_master_key(
	MatrixUserIdentity *self
){
	g_return_val_if_fail(MATRIX_IS_USER_IDENTITY(self), NULL);
	return self->master_key;
}

/**
 * matrix_user_identity_get_self_signing_key:
 * @self: a #MatrixUserIdentity
 *
 * Returns: (nullable): the self-signing public key (signed by the master
 *   key; %NULL if missing or its signature did not verify)
 */
const gchar *
matrix_user_identity_get_self_signing_key(
	MatrixUserIdentity *self
){
	g_return_val_if_fail(MATRIX_IS_USER_IDENTITY(self), NULL);
	return self->self_signing_key;
}

/**
 * matrix_user_identity_get_user_signing_key:
 * @self: a #MatrixUserIdentity
 *
 * Only our own identity has a visible user-signing key.
 *
 * Returns: (nullable): the user-signing public key
 */
const gchar *
matrix_user_identity_get_user_signing_key(
	MatrixUserIdentity *self
){
	g_return_val_if_fail(MATRIX_IS_USER_IDENTITY(self), NULL);
	return self->user_signing_key;
}

/**
 * matrix_user_identity_is_verified:
 * @self: a #MatrixUserIdentity
 *
 * Our own identity is verified when this device holds (or verified) the
 * master key; another user's when our user-signing key signed their
 * current master key.
 *
 * Returns: %TRUE if verified
 */
gboolean
matrix_user_identity_is_verified(
	MatrixUserIdentity *self
){
	g_return_val_if_fail(MATRIX_IS_USER_IDENTITY(self), FALSE);
	return self->verified;
}

/**
 * matrix_user_identity_was_previously_verified:
 * @self: a #MatrixUserIdentity
 *
 * Returns: %TRUE if any master key of this user was verified before
 */
gboolean
matrix_user_identity_was_previously_verified(
	MatrixUserIdentity *self
){
	g_return_val_if_fail(MATRIX_IS_USER_IDENTITY(self), FALSE);
	return self->previously_verified;
}

/**
 * matrix_user_identity_has_changed:
 * @self: a #MatrixUserIdentity
 *
 * Whether the user's master key changed ("identity reset") since we
 * first saw it, and the change was not yet acknowledged with
 * matrix_crypto_machine_acknowledge_identity_change().  Frontends should
 * warn, loudly if matrix_user_identity_was_previously_verified().
 *
 * Returns: %TRUE on an unacknowledged identity change
 */
gboolean
matrix_user_identity_has_changed(
	MatrixUserIdentity *self
){
	g_return_val_if_fail(MATRIX_IS_USER_IDENTITY(self), FALSE);
	return self->changed;
}
