/* matrix-glib.h - umbrella header
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The only header consumers include.  Every public header refuses direct
 * inclusion unless MATRIX_INSIDE or MATRIX_COMPILATION is defined, so the
 * set of headers a consumer sees is always this complete, consistent set.
 */

#ifndef MATRIX_GLIB_H
#define MATRIX_GLIB_H

#define MATRIX_INSIDE

#include "core/matrix-types.h"
#include "core/matrix-version.h"
#include "core/matrix-error.h"
#include "core/matrix-ids.h"
#include "util/matrix-secure.h"
#include "http/matrix-http.h"
#include "core/matrix-discovery.h"
#include "media/matrix-encrypted-file.h"
#include "media/matrix-media-manager.h"
#include "auth/matrix-session.h"
#include "auth/matrix-auth-flow.h"
#include "auth/matrix-login-password.h"
#include "auth/matrix-login-token.h"
#include "auth/matrix-login-oidc.h"
#include "auth/matrix-uia.h"
#include "secret/matrix-secret-store.h"
#include "secret/matrix-secret-store-memory.h"
#include "secret/matrix-secret-store-libsecret.h"
#include "secret/matrix-secret-store-passphrase.h"
#include "store/matrix-store.h"
#include "store/matrix-store-memory.h"
#include "store/matrix-store-sql.h"
#include "crypto/matrix-crypto-provider.h"
#include "crypto/matrix-olm-account.h"
#include "crypto/matrix-olm-session.h"
#include "crypto/matrix-megolm-session.h"
#include "crypto/matrix-megolm-inbound-session.h"
#include "crypto/matrix-sas.h"
#include "crypto/matrix-pk-decryption.h"
#include "crypto/vodozemac/matrix-crypto-vodozemac.h"

#undef MATRIX_INSIDE

#endif /* MATRIX_GLIB_H */
