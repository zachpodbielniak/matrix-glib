/* matrix-crypto-native.h - opt-in native C MatrixCryptoProvider (unaudited)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_CRYPTO_NATIVE_H
#define MATRIX_CRYPTO_NATIVE_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "crypto/matrix-crypto-provider.h"

G_BEGIN_DECLS

#define MATRIX_TYPE_CRYPTO_NATIVE (matrix_crypto_native_get_type ())

G_DECLARE_FINAL_TYPE(MatrixCryptoNative, matrix_crypto_native, MATRIX, CRYPTO_NATIVE, GObject)

MatrixCryptoNative *
matrix_crypto_native_new(void);

G_END_DECLS

#endif /* MATRIX_CRYPTO_NATIVE_H */
