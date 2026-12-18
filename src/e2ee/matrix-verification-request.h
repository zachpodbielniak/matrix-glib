/* matrix-verification-request.h - interactive key verification (SAS)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_VERIFICATION_REQUEST_H
#define MATRIX_VERIFICATION_REQUEST_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <glib-object.h>
#include "e2ee/matrix-qr-code.h"

G_BEGIN_DECLS

/**
 * MATRIX_VERIFICATION_TIMEOUT_MS:
 *
 * A verification that has not finished this long after its request is
 * cancelled with `m.timeout` (10 minutes, as the spec requires).
 */
#define MATRIX_VERIFICATION_TIMEOUT_MS (10 * 60 * 1000)

/**
 * MATRIX_VERIFICATION_FUTURE_SKEW_MS:
 *
 * A request whose `timestamp` (to-device) or `origin_server_ts` (in-room)
 * is more than this far in the future is ignored (5 minutes, as the spec
 * requires).  A request within it times out
 * %MATRIX_VERIFICATION_TIMEOUT_MS after it arrived, never later.
 */
#define MATRIX_VERIFICATION_FUTURE_SKEW_MS (5 * 60 * 1000)

/**
 * MATRIX_VERIFICATION_MAX_OPEN_PER_SENDER:
 *
 * How many incoming verification flows one user may have open with us at
 * once.  A request beyond it is cancelled at once (never queued) and never
 * reaches the application.
 */
#define MATRIX_VERIFICATION_MAX_OPEN_PER_SENDER (2)

/**
 * MATRIX_VERIFICATION_MAX_DEVICE_ID_LEN:
 *
 * The longest device id a verification flow accepts, in bytes.  Device ids
 * must also be printable ASCII without spaces (0x21 to 0x7E); see
 * docs/e2ee/verification.org.
 */
#define MATRIX_VERIFICATION_MAX_DEVICE_ID_LEN (255)

/**
 * MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED:
 *
 * The local cancel code (matrix_verification_request_get_cancel_code())
 * of a flow that ended, by timeout or either side cancelling, after it
 * refused the other side's plaintext messages
 * (#MatrixVerificationRequest:plaintext-refused).  It is never sent: the
 * other side gets the real code (`m.timeout`, `m.user`, ...).
 *
 * Since: 0.22.3
 */
#define MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED "matrix_glib.plaintext_refused"

/**
 * MATRIX_SAS_EMOJI_COUNT:
 *
 * The number of emoji a SAS shows.
 */
#define MATRIX_SAS_EMOJI_COUNT (7)

/**
 * MatrixVerificationState:
 * @MATRIX_VERIFICATION_STATE_REQUESTED: a request was sent or received
 *   and is waiting for `m.key.verification.ready`
 * @MATRIX_VERIFICATION_STATE_READY: both sides are ready; either may
 *   start SAS
 * @MATRIX_VERIFICATION_STATE_STARTED: SAS was started and keys are being
 *   exchanged
 * @MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED: the short authentication
 *   string is available: show the emoji/decimals and ask the user to
 *   confirm or deny
 * @MATRIX_VERIFICATION_STATE_CONFIRMED: the user confirmed; waiting for
 *   the other side's MAC
 * @MATRIX_VERIFICATION_STATE_DONE: both MACs verified; the other device
 *   (and its user's master key, if it was MACed) is now verified
 * @MATRIX_VERIFICATION_STATE_CANCELLED: cancelled by either side, by a
 *   protocol error or by the timeout; see the cancel code
 * @MATRIX_VERIFICATION_STATE_RECIPROCATED: QR only: the other device scanned
 *   the code we show and returned its secret: ask the user whether the
 *   other device really scanned it, then call
 *   matrix_verification_request_confirm_reciprocation() or cancel
 *
 * The state of a #MatrixVerificationRequest.  DONE and CANCELLED are
 * final.
 */
typedef enum
{
	MATRIX_VERIFICATION_STATE_REQUESTED,
	MATRIX_VERIFICATION_STATE_READY,
	MATRIX_VERIFICATION_STATE_STARTED,
	MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED,
	MATRIX_VERIFICATION_STATE_CONFIRMED,
	MATRIX_VERIFICATION_STATE_DONE,
	MATRIX_VERIFICATION_STATE_CANCELLED,
	MATRIX_VERIFICATION_STATE_RECIPROCATED
} MatrixVerificationState;

GType
matrix_verification_state_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_VERIFICATION_STATE (matrix_verification_state_get_type ())

#define MATRIX_TYPE_VERIFICATION_REQUEST (matrix_verification_request_get_type ())

G_DECLARE_FINAL_TYPE(MatrixVerificationRequest, matrix_verification_request, MATRIX, VERIFICATION_REQUEST, GObject)

MatrixVerificationState
matrix_verification_request_get_state(
	MatrixVerificationRequest *self
);

const gchar *
matrix_verification_request_get_flow_id(
	MatrixVerificationRequest *self
);

const gchar *
matrix_verification_request_get_room_id(
	MatrixVerificationRequest *self
);

const gchar *
matrix_verification_request_get_other_user_id(
	MatrixVerificationRequest *self
);

const gchar *
matrix_verification_request_get_other_device_id(
	MatrixVerificationRequest *self
);

gboolean
matrix_verification_request_is_we_started(
	MatrixVerificationRequest *self
);

const gchar *
matrix_verification_request_get_cancel_code(
	MatrixVerificationRequest *self
);

gboolean
matrix_verification_request_get_plaintext_refused(
	MatrixVerificationRequest *self
);

const gchar *
matrix_verification_request_get_cancel_reason(
	MatrixVerificationRequest *self
);

gboolean
matrix_verification_request_accept(
	MatrixVerificationRequest *self,
	GError                   **error
);

gboolean
matrix_verification_request_start_sas(
	MatrixVerificationRequest *self,
	GError                   **error
);

gchar **
matrix_verification_request_get_sas_emoji(
	MatrixVerificationRequest *self
);

gchar **
matrix_verification_request_get_sas_emoji_descriptions(
	MatrixVerificationRequest *self
);

gboolean
matrix_verification_request_get_sas_emoji_indices(
	MatrixVerificationRequest *self,
	guint8                    *indices
);

gboolean
matrix_verification_request_get_sas_decimals(
	MatrixVerificationRequest *self,
	guint16                   *first,
	guint16                   *second,
	guint16                   *third
);

gboolean
matrix_verification_request_confirm_sas(
	MatrixVerificationRequest *self,
	GError                   **error
);

void
matrix_verification_request_mismatch_sas(
	MatrixVerificationRequest *self
);

void
matrix_verification_request_cancel(
	MatrixVerificationRequest *self
);

gboolean
matrix_verification_request_can_show_qr_code(
	MatrixVerificationRequest *self
);

gboolean
matrix_verification_request_can_scan_qr_code(
	MatrixVerificationRequest *self
);

MatrixQrCode *
matrix_verification_request_get_qr_code(
	MatrixVerificationRequest *self,
	GError                   **error
);

gboolean
matrix_verification_request_scan_qr_code(
	MatrixVerificationRequest *self,
	GBytes                    *data,
	GError                   **error
);

gboolean
matrix_verification_request_confirm_reciprocation(
	MatrixVerificationRequest *self,
	GError                   **error
);

const gchar *
matrix_sas_emoji_get_symbol(
	guint index
);

const gchar *
matrix_sas_emoji_get_description(
	guint index
);

G_END_DECLS

#endif /* MATRIX_VERIFICATION_REQUEST_H */
