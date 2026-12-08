/* matrix-qr-code.c - QR code verification payloads (m.qr_code.show.v1 / scan.v1)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Layout (spec "QR code format"):
 *   "MATRIX"                 6 bytes, ASCII
 *   version                  1 byte, 0x02
 *   mode                     1 byte, 0x00 / 0x01 / 0x02
 *   flow id length           2 bytes, big-endian
 *   flow id                  that many bytes (transaction or event id)
 *   first key                32 bytes (Ed25519, raw)
 *   second key               32 bytes (Ed25519, raw)
 *   shared secret            the rest, at least 8 bytes
 * Parsing is strict: wrong magic, version or mode, a truncated payload, a
 * non-UTF-8 flow id or a short secret are MATRIX_ERROR_DECODE.
 */

#include "matrix-glib.h"
#include "e2ee/matrix-crypto-symmetric-private.h"

#include <string.h>

#define QR_MAGIC       "MATRIX"
#define QR_MAGIC_LEN   (6)
#define QR_VERSION     (0x02)
#define QR_KEY_LEN     (32)
#define QR_MAX_FLOW_ID (255)

struct _MatrixQrCode
{
	MatrixQrCodeMode mode;
	gchar           *flow_id;
	gchar           *first_key;
	gchar           *second_key;
	GBytes          *shared_secret;  /* wipe-on-free */
};

G_DEFINE_BOXED_TYPE(MatrixQrCode, matrix_qr_code, matrix_qr_code_copy, matrix_qr_code_free)

/**
 * matrix_qr_code_mode_get_type:
 *
 * Registers #MatrixQrCodeMode.
 *
 * Returns: the #GType of #MatrixQrCodeMode
 */
GType
matrix_qr_code_mode_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER, "MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER", "verify-other-user" },
		{ MATRIX_QR_CODE_MODE_SELF_VERIFY_TRUSTED, "MATRIX_QR_CODE_MODE_SELF_VERIFY_TRUSTED", "self-verify-trusted" },
		{ MATRIX_QR_CODE_MODE_SELF_VERIFY_UNTRUSTED, "MATRIX_QR_CODE_MODE_SELF_VERIFY_UNTRUSTED",
		  "self-verify-untrusted" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixQrCodeMode"), values));
	return (GType)type_id;
}

/* Decodes an unpadded base64 Ed25519 key into exactly 32 raw bytes. */
static gboolean
decode_key(
	const gchar *key,
	guint8      *out,
	GError     **error
){
	g_autofree guint8 *raw = NULL;
	gsize len;

	raw = matrix_unpadded_base64_decode(key, QR_KEY_LEN, &len, error);
	if (raw == NULL)
		return FALSE;
	if (len != QR_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "A QR code key must be 32 bytes");
		return FALSE;
	}
	memcpy(out, raw, QR_KEY_LEN);
	return TRUE;
}

/**
 * matrix_qr_code_new:
 * @mode: the QR mode
 * @flow_id: the verification's transaction id or request event id
 * @first_key: unpadded base64 Ed25519 key (see #MatrixQrCodeMode)
 * @second_key: unpadded base64 Ed25519 key (see #MatrixQrCodeMode)
 * @shared_secret: at least %MATRIX_QR_CODE_MIN_SECRET_LEN random bytes
 * @error: return location for a #GError
 *
 * Builds a QR verification payload.
 *
 * Returns: (transfer full) (nullable): the payload, or %NULL on error
 */
MatrixQrCode *
matrix_qr_code_new(
	MatrixQrCodeMode mode,
	const gchar     *flow_id,
	const gchar     *first_key,
	const gchar     *second_key,
	GBytes          *shared_secret,
	GError         **error
){
	guint8 scratch[QR_KEY_LEN];
	MatrixQrCode *self;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (mode > MATRIX_QR_CODE_MODE_SELF_VERIFY_UNTRUSTED || flow_id == NULL || *flow_id == '\0' ||
	    strlen(flow_id) > QR_MAX_FLOW_ID || !g_utf8_validate(flow_id, -1, NULL) ||
	    shared_secret == NULL || g_bytes_get_size(shared_secret) < MATRIX_QR_CODE_MIN_SECRET_LEN ||
	    g_bytes_get_size(shared_secret) > 64)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Bad QR code parameters");
		return NULL;
	}
	if (!decode_key(first_key, scratch, error) || !decode_key(second_key, scratch, error))
		return NULL;

	self = g_new0(MatrixQrCode, 1);
	self->mode = mode;
	self->flow_id = g_strdup(flow_id);
	self->first_key = g_strdup(first_key);
	self->second_key = g_strdup(second_key);
	self->shared_secret = matrix_secure_bytes_new(g_bytes_get_data(shared_secret, NULL),
	                                              g_bytes_get_size(shared_secret));
	return self;
}

/**
 * matrix_qr_code_parse:
 * @data: the bytes read from a QR code
 * @error: return location for a #GError
 *
 * Parses a scanned QR verification payload.  The keys it carries are
 * claims: the caller must compare them with the keys it already knows
 * before trusting anything.
 *
 * Returns: (transfer full) (nullable): the payload, or %NULL on error
 */
MatrixQrCode *
matrix_qr_code_parse(
	GBytes  *data,
	GError **error
){
	const guint8 *p;
	gsize len;
	gsize flow_len;
	gsize offset;
	g_autofree gchar *flow_id = NULL;
	g_autofree gchar *first = NULL;
	g_autofree gchar *second = NULL;
	g_autoptr(GBytes) secret = NULL;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (data == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "No QR code data");
		return NULL;
	}
	p = g_bytes_get_data(data, &len);
	if (len > MATRIX_QR_CODE_MAX_LEN || len < QR_MAGIC_LEN + 4 ||
	    memcmp(p, QR_MAGIC, QR_MAGIC_LEN) != 0 || p[6] != QR_VERSION || p[7] > 2)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Not a Matrix verification QR code");
		return NULL;
	}

	/* Flow id, two keys, then at least the minimum secret. */
	flow_len = ((gsize)p[8] << 8) | p[9];
	offset = QR_MAGIC_LEN + 4;
	if (flow_len == 0 || flow_len > QR_MAX_FLOW_ID ||
	    len < offset + flow_len + 2 * QR_KEY_LEN + MATRIX_QR_CODE_MIN_SECRET_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Truncated QR code");
		return NULL;
	}
	flow_id = g_strndup((const gchar *)p + offset, flow_len);
	if (strlen(flow_id) != flow_len || !g_utf8_validate(flow_id, -1, NULL))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed QR code flow id");
		return NULL;
	}
	offset += flow_len;
	first = matrix_unpadded_base64_encode(p + offset, QR_KEY_LEN);
	offset += QR_KEY_LEN;
	second = matrix_unpadded_base64_encode(p + offset, QR_KEY_LEN);
	offset += QR_KEY_LEN;
	secret = matrix_secure_bytes_new(p + offset, len - offset);
	return matrix_qr_code_new((MatrixQrCodeMode)p[7], flow_id, first, second, secret, error);
}

/**
 * matrix_qr_code_encode:
 * @self: a #MatrixQrCode
 *
 * Serialises the payload for rendering as a QR code (byte mode).  The
 * bytes contain the shared secret; they are wipe-on-free.
 *
 * Returns: (transfer full): the payload bytes
 */
GBytes *
matrix_qr_code_encode(
	MatrixQrCode *self
){
	GByteArray *out;
	guint8 key[QR_KEY_LEN];
	guint8 header[4];
	gsize flow_len;
	gsize len;
	guint8 *data;

	g_return_val_if_fail(self != NULL, NULL);
	flow_len = strlen(self->flow_id);
	out = g_byte_array_new();
	g_byte_array_append(out, (const guint8 *)QR_MAGIC, QR_MAGIC_LEN);
	header[0] = QR_VERSION;
	header[1] = (guint8)self->mode;
	header[2] = (guint8)(flow_len >> 8);
	header[3] = (guint8)(flow_len & 0xff);
	g_byte_array_append(out, header, sizeof(header));
	g_byte_array_append(out, (const guint8 *)self->flow_id, flow_len);
	/* Both keys were validated at construction. */
	if (decode_key(self->first_key, key, NULL))
		g_byte_array_append(out, key, QR_KEY_LEN);
	if (decode_key(self->second_key, key, NULL))
		g_byte_array_append(out, key, QR_KEY_LEN);
	g_byte_array_append(out, g_bytes_get_data(self->shared_secret, NULL),
	                    g_bytes_get_size(self->shared_secret));
	len = out->len;
	data = g_byte_array_free(out, FALSE);
	return matrix_secure_bytes_new_take(data, len);
}

/**
 * matrix_qr_code_copy:
 * @self: a #MatrixQrCode
 *
 * Returns: (transfer full): a copy of @self
 */
MatrixQrCode *
matrix_qr_code_copy(
	MatrixQrCode *self
){
	MatrixQrCode *copy;

	g_return_val_if_fail(self != NULL, NULL);
	copy = g_new0(MatrixQrCode, 1);
	copy->mode = self->mode;
	copy->flow_id = g_strdup(self->flow_id);
	copy->first_key = g_strdup(self->first_key);
	copy->second_key = g_strdup(self->second_key);
	copy->shared_secret = g_bytes_ref(self->shared_secret);
	return copy;
}

/**
 * matrix_qr_code_free:
 * @self: (nullable): a #MatrixQrCode
 *
 * Frees @self (the shared secret is wiped).
 */
void
matrix_qr_code_free(
	MatrixQrCode *self
){
	if (self == NULL)
		return;
	g_free(self->flow_id);
	g_free(self->first_key);
	g_free(self->second_key);
	g_bytes_unref(self->shared_secret);
	g_free(self);
}

/**
 * matrix_qr_code_get_mode:
 * @self: a #MatrixQrCode
 *
 * Returns: the mode
 */
MatrixQrCodeMode
matrix_qr_code_get_mode(
	MatrixQrCode *self
){
	g_return_val_if_fail(self != NULL, MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER);
	return self->mode;
}

/**
 * matrix_qr_code_get_flow_id:
 * @self: a #MatrixQrCode
 *
 * Returns: the transaction id or request event id
 */
const gchar *
matrix_qr_code_get_flow_id(
	MatrixQrCode *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->flow_id;
}

/**
 * matrix_qr_code_get_first_key:
 * @self: a #MatrixQrCode
 *
 * Returns: the first key (unpadded base64)
 */
const gchar *
matrix_qr_code_get_first_key(
	MatrixQrCode *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->first_key;
}

/**
 * matrix_qr_code_get_second_key:
 * @self: a #MatrixQrCode
 *
 * Returns: the second key (unpadded base64)
 */
const gchar *
matrix_qr_code_get_second_key(
	MatrixQrCode *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->second_key;
}

/**
 * matrix_qr_code_get_shared_secret:
 * @self: a #MatrixQrCode
 *
 * Returns: (transfer none): the shared secret (wipe-on-free)
 */
GBytes *
matrix_qr_code_get_shared_secret(
	MatrixQrCode *self
){
	g_return_val_if_fail(self != NULL, NULL);
	return self->shared_secret;
}
