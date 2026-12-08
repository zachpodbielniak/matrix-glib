/* matrix-rtc-key-exchange.h - MatrixRTC media key distribution over Olm
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_KEY_EXCHANGE_H
#define MATRIX_RTC_KEY_EXCHANGE_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <glib-object.h>
#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-session.h"
#include "rtc/matrix-rtc-keyring.h"

G_BEGIN_DECLS

#define MATRIX_RTC_TYPE_KEY_EXCHANGE (matrix_rtc_key_exchange_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcKeyExchange, matrix_rtc_key_exchange, MATRIX_RTC, KEY_EXCHANGE, GObject)

MatrixRtcKeyExchange *
matrix_rtc_key_exchange_new(
	MatrixRtcSession *session,
	MatrixRtcKeyring *keyring
);

MatrixRtcKeyring *
matrix_rtc_key_exchange_get_keyring(
	MatrixRtcKeyExchange *self
);

MatrixRtcDeviceTrust
matrix_rtc_key_exchange_get_device_trust(
	MatrixRtcKeyExchange *self
);

void
matrix_rtc_key_exchange_set_device_trust(
	MatrixRtcKeyExchange *self,
	MatrixRtcDeviceTrust  trust
);

gboolean
matrix_rtc_key_exchange_start(
	MatrixRtcKeyExchange *self,
	GError              **error
);

void
matrix_rtc_key_exchange_stop(
	MatrixRtcKeyExchange *self
);

gboolean
matrix_rtc_key_exchange_is_running(
	MatrixRtcKeyExchange *self
);

gint
matrix_rtc_key_exchange_get_own_key_index(
	MatrixRtcKeyExchange *self
);

void
matrix_rtc_key_exchange_rotate(
	MatrixRtcKeyExchange *self
);

guint
matrix_rtc_key_exchange_get_rotation_count(
	MatrixRtcKeyExchange *self
);

G_END_DECLS

#endif /* MATRIX_RTC_KEY_EXCHANGE_H */
