/* matrix-types.h - forward declarations shared across matrix-glib
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_TYPES_H
#define MATRIX_TYPES_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

typedef struct _MatrixCryptoProvider        MatrixCryptoProvider;
typedef struct _MatrixOlmAccount            MatrixOlmAccount;
typedef struct _MatrixOlmSession            MatrixOlmSession;
typedef struct _MatrixMegolmSession         MatrixMegolmSession;
typedef struct _MatrixMegolmInboundSession  MatrixMegolmInboundSession;
typedef struct _MatrixSas                   MatrixSas;
typedef struct _MatrixPkDecryption          MatrixPkDecryption;
typedef struct _MatrixSecureChannel         MatrixSecureChannel;

/**
 * MATRIX_PICKLE_KEY_LEN:
 *
 * Length in bytes of the key used to encrypt pickled crypto state at rest.
 */
#define MATRIX_PICKLE_KEY_LEN (32)

G_END_DECLS

#endif /* MATRIX_TYPES_H */
