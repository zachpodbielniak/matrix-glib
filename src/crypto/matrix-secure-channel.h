/* matrix-secure-channel.h - abstract HPKE secure channel (MSC4388)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef MATRIX_SECURE_CHANNEL_H
#define MATRIX_SECURE_CHANNEL_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "core/matrix-types.h"

G_BEGIN_DECLS

/**
 * MATRIX_SECURE_CHANNEL_CHECK_CODE_LEN:
 *
 * Number of raw check-code bytes an established channel exports.
 */
#define MATRIX_SECURE_CHANNEL_CHECK_CODE_LEN (2)

/**
 * MatrixSecureChannelRole:
 * @MATRIX_SECURE_CHANNEL_ROLE_GENERATOR: the device that shows the QR code
 *   (HPKE recipient, "G" in MSC4388); its public key is in the QR code
 * @MATRIX_SECURE_CHANNEL_ROLE_SCANNER: the device that scans the QR code
 *   (HPKE sender, "S" in MSC4388)
 *
 * Which side of an MSC4388 secure channel a #MatrixSecureChannel is.
 */
typedef enum
{
	MATRIX_SECURE_CHANNEL_ROLE_GENERATOR,
	MATRIX_SECURE_CHANNEL_ROLE_SCANNER
} MatrixSecureChannelRole;

GType
matrix_secure_channel_role_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_SECURE_CHANNEL_ROLE (matrix_secure_channel_role_get_type ())

#define MATRIX_TYPE_SECURE_CHANNEL (matrix_secure_channel_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixSecureChannel, matrix_secure_channel, MATRIX, SECURE_CHANNEL, GObject)

/**
 * MatrixSecureChannelClass:
 * @parent_class: the parent class
 * @get_role: implements matrix_secure_channel_get_role()
 * @get_public_key: implements matrix_secure_channel_get_public_key()
 * @initiate: implements matrix_secure_channel_initiate()
 * @accept: implements matrix_secure_channel_accept()
 * @respond: implements matrix_secure_channel_respond()
 * @finish: implements matrix_secure_channel_finish()
 * @get_check_code: implements matrix_secure_channel_get_check_code()
 * @seal: implements matrix_secure_channel_seal()
 * @open: implements matrix_secure_channel_open()
 *
 * One side of the MSC4388 secure channel used by sign in with QR: HPKE base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, info "MATRIX_QR_CODE_LOGIN", made bidirectional as in RFC 9458.  The generator calls accept() then respond(); the scanner calls initiate() then finish(); afterwards both use seal() and open().  A failed step leaves the channel unusable: every later call fails.  Abstract; a #MatrixCryptoProvider creates concrete instances.
 */
struct _MatrixSecureChannelClass
{
	GObjectClass parent_class;

	MatrixSecureChannelRole (*get_role)(MatrixSecureChannel *self);
	gchar *(*get_public_key)(MatrixSecureChannel *self, GError **error);
	gchar *(*initiate)(MatrixSecureChannel *self, const gchar *their_public_key, GBytes *plaintext, GBytes *aad, GError **error);
	GBytes *(*accept)(MatrixSecureChannel *self, const gchar *message, GBytes *aad, GError **error);
	gchar *(*respond)(MatrixSecureChannel *self, GBytes *plaintext, GBytes *aad, GError **error);
	GBytes *(*finish)(MatrixSecureChannel *self, const gchar *message, GBytes *aad, GError **error);
	gboolean (*get_check_code)(MatrixSecureChannel *self, guint8 *code, GError **error);
	gchar *(*seal)(MatrixSecureChannel *self, GBytes *plaintext, GBytes *aad, GError **error);
	GBytes *(*open)(MatrixSecureChannel *self, const gchar *message, GBytes *aad, GError **error);

	/*< private >*/
	gpointer padding[8];
};

MatrixSecureChannelRole
matrix_secure_channel_get_role(
	MatrixSecureChannel *self
);

gchar *
matrix_secure_channel_get_public_key(
	MatrixSecureChannel *self,
	GError             **error
);

gchar *
matrix_secure_channel_initiate(
	MatrixSecureChannel *self,
	const gchar         *their_public_key,
	GBytes              *plaintext,
	GBytes              *aad,
	GError             **error
);

GBytes *
matrix_secure_channel_accept(
	MatrixSecureChannel *self,
	const gchar         *message,
	GBytes              *aad,
	GError             **error
);

gchar *
matrix_secure_channel_respond(
	MatrixSecureChannel *self,
	GBytes              *plaintext,
	GBytes              *aad,
	GError             **error
);

GBytes *
matrix_secure_channel_finish(
	MatrixSecureChannel *self,
	const gchar         *message,
	GBytes              *aad,
	GError             **error
);

gboolean
matrix_secure_channel_get_check_code(
	MatrixSecureChannel *self,
	guint8              *code,
	GError             **error
);

guint
matrix_secure_channel_get_check_code_digits(
	MatrixSecureChannel *self,
	GError             **error
);

gchar *
matrix_secure_channel_seal(
	MatrixSecureChannel *self,
	GBytes              *plaintext,
	GBytes              *aad,
	GError             **error
);

GBytes *
matrix_secure_channel_open(
	MatrixSecureChannel *self,
	const gchar         *message,
	GBytes              *aad,
	GError             **error
);

G_END_DECLS

#endif /* MATRIX_SECURE_CHANNEL_H */
