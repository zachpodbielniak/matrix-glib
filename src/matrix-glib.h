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
#include "media/matrix-url-preview.h"
#include "events/matrix-event-types.h"
#include "events/matrix-event.h"
#include "events/matrix-media-info.h"
#include "events/matrix-message-event.h"
#include "events/matrix-room-events.h"
#include "events/matrix-poll-events.h"
#include "events/matrix-event-registry.h"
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
#include "store/matrix-event-index.h"
#include "store/matrix-store.h"
#include "store/matrix-store-memory.h"
#include "store/matrix-store-sql.h"
#include "rooms/matrix-room-member.h"
#include "rooms/matrix-timeline.h"
#include "rooms/matrix-room.h"
#include "rooms/matrix-room-list.h"
#include "rooms/matrix-thread.h"
#include "events/matrix-poll-tally.h"
#include "events/matrix-location.h"
#include "events/matrix-emote-pack.h"
#include "rooms/matrix-room-settings.h"
#include "client/matrix-account.h"
#include "client/matrix-encryptor.h"
#include "client/matrix-send-queue.h"
#include "sync/matrix-sync-provider.h"
#include "sync/matrix-sync-progress.h"
#include "client/matrix-client.h"
#include "client/matrix-event-indexer.h"
#include "client/matrix-delayed-events.h"
#include "client/matrix-create-room-options.h"
#include "sync/matrix-sync-v2.h"
#include "sync/matrix-sliding-sync.h"
#include "notifications/matrix-push-rules.h"
#include "notifications/matrix-pushers.h"
#include "crypto/matrix-crypto-provider.h"
#include "crypto/matrix-olm-account.h"
#include "crypto/matrix-olm-session.h"
#include "crypto/matrix-megolm-session.h"
#include "crypto/matrix-megolm-inbound-session.h"
#include "crypto/matrix-sas.h"
#include "crypto/matrix-pk-decryption.h"
#include "crypto/matrix-secure-channel.h"
#include "crypto/vodozemac/matrix-crypto-vodozemac.h"
#include "crypto/native/matrix-crypto-native.h"
#include "e2ee/matrix-canonical-json.h"
#include "e2ee/matrix-crypto-policy.h"
#include "e2ee/matrix-device.h"
#include "e2ee/matrix-secret-storage.h"
#include "e2ee/matrix-qr-code.h"
#include "e2ee/matrix-verification-request.h"
#include "e2ee/matrix-crypto-machine.h"
#include "e2ee/matrix-qr-login.h"
#include "games/matrix-game-crypto.h"

#undef MATRIX_INSIDE

#endif /* MATRIX_GLIB_H */
