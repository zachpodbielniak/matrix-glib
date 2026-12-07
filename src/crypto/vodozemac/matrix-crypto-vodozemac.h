/* matrix-crypto-vodozemac.h - MatrixCryptoProvider backed by vodozemac
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_CRYPTO_VODOZEMAC_H
#define MATRIX_CRYPTO_VODOZEMAC_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "crypto/matrix-crypto-provider.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_CRYPTO_VODOZEMAC (matrix_crypto_vodozemac_get_type ())

G_DECLARE_FINAL_TYPE(MatrixCryptoVodozemac, matrix_crypto_vodozemac, MATRIX, CRYPTO_VODOZEMAC, GObject)

MatrixCryptoVodozemac *
matrix_crypto_vodozemac_new(void);

MatrixCryptoProvider *
matrix_crypto_provider_get_default(void);

G_END_DECLS

#endif /* MATRIX_CRYPTO_VODOZEMAC_H */
