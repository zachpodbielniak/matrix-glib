/* matrix-rtc-call-private.h - calls that carry a game's data
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Internal: not installed.
 */

#ifndef MATRIX_RTC_CALL_PRIVATE_H
#define MATRIX_RTC_CALL_PRIVATE_H

#include "rtc/matrix-rtc-call.h"
#include "rtc/matrix-rtc-data-private.h"

G_BEGIN_DECLS

/*
 * matrix_rtc_call_new_for_game_internal:
 * @session: (transfer none): a game's session; the call is on its slot
 * @machine: (nullable): the client's crypto machine
 *
 * The connection of a game session: a call on a slot of its own, with data
 * channels, and with a microphone only when @voice is set.
 */
G_GNUC_INTERNAL MatrixRtcCall *
matrix_rtc_call_new_for_game_internal(
	MatrixRtcSession    *session,
	MatrixCryptoMachine *machine,
	gboolean             voice
);

/* The data engine, from the moment the join is under way (its keys and its
 * name on the SFU are the session's) until the call is left; %NULL else. */
G_GNUC_INTERNAL MatrixRtcData *
matrix_rtc_call_get_data_internal(
	MatrixRtcCall *self
);

/* @func is called when a new engine was made, before anything can come. */
G_GNUC_INTERNAL void
matrix_rtc_call_set_data_func_internal(
	MatrixRtcCall *self,
	void         (*func)(MatrixRtcData *data, gpointer user_data),
	gpointer       user_data
);

G_END_DECLS

#endif /* MATRIX_RTC_CALL_PRIVATE_H */
