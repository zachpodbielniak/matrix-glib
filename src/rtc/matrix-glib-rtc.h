/* matrix-glib-rtc.h - umbrella header of libmatrix-glib-rtc (MatrixRTC calls)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * The only header consumers of the optional MatrixRTC library include.
 * It pulls in <matrix-glib.h>; every other MatrixRTC header refuses
 * direct inclusion unless MATRIX_RTC_INSIDE or MATRIX_RTC_COMPILATION is
 * defined.
 */

#ifndef MATRIX_GLIB_RTC_H
#define MATRIX_GLIB_RTC_H

#include <matrix-glib.h>

#define MATRIX_RTC_INSIDE

#include "rtc/matrix-rtc-types.h"
#include "rtc/matrix-rtc-transport.h"
#include "rtc/matrix-rtc-membership.h"
#include "rtc/matrix-rtc-notification.h"
#include "rtc/matrix-rtc-session.h"
#include "rtc/matrix-rtc-sfu.h"
#include "rtc/matrix-rtc-keyring.h"
#include "rtc/matrix-rtc-key-exchange.h"
#include "rtc/matrix-rtc-frame-crypto.h"
#include "rtc/matrix-rtc-participant.h"
#include "rtc/matrix-rtc-call.h"
#include "rtc/matrix-rtc-game-lobby.h"
#include "rtc/matrix-rtc-game-session.h"

#undef MATRIX_RTC_INSIDE

#endif /* MATRIX_GLIB_RTC_H */
