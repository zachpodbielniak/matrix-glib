/* matrix-rtc-keyring.h - per-participant media keys for LiveKit frame encryption
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_RTC_KEYRING_H
#define MATRIX_RTC_KEYRING_H

#if !defined(MATRIX_RTC_INSIDE) && !defined(MATRIX_RTC_COMPILATION)
#error "Only <matrix-glib-rtc.h> can be included directly."
#endif

#include <glib-object.h>

G_BEGIN_DECLS

#define MATRIX_RTC_TYPE_KEYRING (matrix_rtc_keyring_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRtcKeyring, matrix_rtc_keyring, MATRIX_RTC, KEYRING, GObject)

MatrixRtcKeyring *
matrix_rtc_keyring_new(void);

gboolean
matrix_rtc_keyring_set_key(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint             index,
	GBytes           *key,
	GError          **error
);

gboolean
matrix_rtc_keyring_has_key(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint             index
);

gint
matrix_rtc_keyring_get_latest_index(
	MatrixRtcKeyring *self,
	const gchar      *identity
);

void
matrix_rtc_keyring_set_send_index(
	MatrixRtcKeyring *self,
	const gchar      *identity,
	guint             index
);

gint
matrix_rtc_keyring_get_send_index(
	MatrixRtcKeyring *self,
	const gchar      *identity
);

void
matrix_rtc_keyring_remove_participant(
	MatrixRtcKeyring *self,
	const gchar      *identity
);

void
matrix_rtc_keyring_clear(
	MatrixRtcKeyring *self
);

G_END_DECLS

#endif /* MATRIX_RTC_KEYRING_H */
