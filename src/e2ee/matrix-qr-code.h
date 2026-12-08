/* matrix-qr-code.h - QR code verification payloads (m.qr_code.show.v1 / scan.v1)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_QR_CODE_H
#define MATRIX_QR_CODE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

/**
 * MATRIX_QR_CODE_MIN_SECRET_LEN:
 *
 * The shortest shared secret a QR code may carry (8 bytes, per spec).
 */
#define MATRIX_QR_CODE_MIN_SECRET_LEN (8)

/**
 * MATRIX_QR_CODE_MAX_LEN:
 *
 * The longest QR payload matrix-glib parses.
 */
#define MATRIX_QR_CODE_MAX_LEN (4096)

/**
 * MatrixQrCodeMode:
 * @MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER: verifying another user; the keys
 *   are our master key and what we think the other user's master key is
 * @MATRIX_QR_CODE_MODE_SELF_VERIFY_TRUSTED: self-verification where the
 *   showing device trusts the master key; the keys are our master key and
 *   what we think the other device's key is
 * @MATRIX_QR_CODE_MODE_SELF_VERIFY_UNTRUSTED: self-verification where the
 *   showing device does not yet trust the master key; the keys are our
 *   device key and what we think the master key is
 *
 * The mode byte of a QR verification payload.
 */
typedef enum
{
	MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER = 0,
	MATRIX_QR_CODE_MODE_SELF_VERIFY_TRUSTED = 1,
	MATRIX_QR_CODE_MODE_SELF_VERIFY_UNTRUSTED = 2
} MatrixQrCodeMode;

GType
matrix_qr_code_mode_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_QR_CODE_MODE (matrix_qr_code_mode_get_type ())

/**
 * MatrixQrCode:
 *
 * A parsed or to-be-rendered QR verification payload ("MATRIX", version
 * 2, mode, flow id, two Ed25519 keys and a shared secret).  Rendering
 * the bytes as a QR image is left to the frontend.
 */
typedef struct _MatrixQrCode MatrixQrCode;

GType
matrix_qr_code_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_QR_CODE (matrix_qr_code_get_type ())

MatrixQrCode *
matrix_qr_code_new(
	MatrixQrCodeMode mode,
	const gchar     *flow_id,
	const gchar     *first_key,
	const gchar     *second_key,
	GBytes          *shared_secret,
	GError         **error
);

MatrixQrCode *
matrix_qr_code_parse(
	GBytes  *data,
	GError **error
);

GBytes *
matrix_qr_code_encode(
	MatrixQrCode *self
);

MatrixQrCode *
matrix_qr_code_copy(
	MatrixQrCode *self
);

void
matrix_qr_code_free(
	MatrixQrCode *self
);

MatrixQrCodeMode
matrix_qr_code_get_mode(
	MatrixQrCode *self
);

const gchar *
matrix_qr_code_get_flow_id(
	MatrixQrCode *self
);

const gchar *
matrix_qr_code_get_first_key(
	MatrixQrCode *self
);

const gchar *
matrix_qr_code_get_second_key(
	MatrixQrCode *self
);

GBytes *
matrix_qr_code_get_shared_secret(
	MatrixQrCode *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixQrCode, matrix_qr_code_free)

G_END_DECLS

#endif /* MATRIX_QR_CODE_H */
