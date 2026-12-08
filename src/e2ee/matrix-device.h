/* matrix-device.h - devices and cross-signing identities of Matrix users
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_DEVICE_H
#define MATRIX_DEVICE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

/**
 * MatrixDeviceLocalTrust:
 * @MATRIX_DEVICE_LOCAL_TRUST_UNSET: no local decision
 * @MATRIX_DEVICE_LOCAL_TRUST_VERIFIED: verified on this device (SAS, QR,
 *   or a deliberate manual decision)
 * @MATRIX_DEVICE_LOCAL_TRUST_BLOCKED: blocked: never receives our keys,
 *   and its events are never shown as verified
 *
 * The trust decision this device made about another device.  It is
 * persisted locally and never uploaded.
 */
typedef enum
{
	MATRIX_DEVICE_LOCAL_TRUST_UNSET,
	MATRIX_DEVICE_LOCAL_TRUST_VERIFIED,
	MATRIX_DEVICE_LOCAL_TRUST_BLOCKED
} MatrixDeviceLocalTrust;

GType
matrix_device_local_trust_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_DEVICE_LOCAL_TRUST (matrix_device_local_trust_get_type ())

/* ── MatrixDevice ────────────────────────────────────────────────────── */

#define MATRIX_TYPE_DEVICE (matrix_device_get_type ())

G_DECLARE_FINAL_TYPE(MatrixDevice, matrix_device, MATRIX, DEVICE, GObject)

const gchar *
matrix_device_get_user_id(
	MatrixDevice *self
);

const gchar *
matrix_device_get_device_id(
	MatrixDevice *self
);

const gchar *
matrix_device_get_display_name(
	MatrixDevice *self
);

const gchar *
matrix_device_get_ed25519_key(
	MatrixDevice *self
);

const gchar *
matrix_device_get_curve25519_key(
	MatrixDevice *self
);

const gchar * const *
matrix_device_get_algorithms(
	MatrixDevice *self
);

MatrixDeviceLocalTrust
matrix_device_get_local_trust(
	MatrixDevice *self
);

gboolean
matrix_device_is_cross_signing_trusted(
	MatrixDevice *self
);

gboolean
matrix_device_is_signed_by_owner(
	MatrixDevice *self
);

gboolean
matrix_device_is_dehydrated(
	MatrixDevice *self
);

gboolean
matrix_device_is_verified(
	MatrixDevice *self
);

gboolean
matrix_device_is_blocked(
	MatrixDevice *self
);

gboolean
matrix_device_is_deleted(
	MatrixDevice *self
);

/* ── MatrixUserIdentity ──────────────────────────────────────────────── */

#define MATRIX_TYPE_USER_IDENTITY (matrix_user_identity_get_type ())

G_DECLARE_FINAL_TYPE(MatrixUserIdentity, matrix_user_identity, MATRIX, USER_IDENTITY, GObject)

const gchar *
matrix_user_identity_get_user_id(
	MatrixUserIdentity *self
);

const gchar *
matrix_user_identity_get_master_key(
	MatrixUserIdentity *self
);

const gchar *
matrix_user_identity_get_self_signing_key(
	MatrixUserIdentity *self
);

const gchar *
matrix_user_identity_get_user_signing_key(
	MatrixUserIdentity *self
);

gboolean
matrix_user_identity_is_verified(
	MatrixUserIdentity *self
);

gboolean
matrix_user_identity_was_previously_verified(
	MatrixUserIdentity *self
);

gboolean
matrix_user_identity_has_changed(
	MatrixUserIdentity *self
);

G_END_DECLS

#endif /* MATRIX_DEVICE_H */
