/* matrix-room-events.h - reactions, redactions, encrypted, state and call-member events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_ROOM_EVENTS_H
#define MATRIX_ROOM_EVENTS_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include "events/matrix-event.h"

G_BEGIN_DECLS

/* ── MatrixReactionEvent (m.reaction) ────────────────────────────────── */

#define MATRIX_TYPE_REACTION_EVENT (matrix_reaction_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixReactionEvent, matrix_reaction_event, MATRIX, REACTION_EVENT, MatrixEvent)

const gchar *
matrix_reaction_event_get_key(
	MatrixReactionEvent *self
);

const gchar *
matrix_reaction_event_get_target(
	MatrixReactionEvent *self
);

/* ── MatrixRedactionEvent (m.room.redaction) ─────────────────────────── */

#define MATRIX_TYPE_REDACTION_EVENT (matrix_redaction_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixRedactionEvent, matrix_redaction_event, MATRIX, REDACTION_EVENT, MatrixEvent)

const gchar *
matrix_redaction_event_get_redacts(
	MatrixRedactionEvent *self
);

const gchar *
matrix_redaction_event_get_reason(
	MatrixRedactionEvent *self
);

/* ── MatrixEncryptedEvent (m.room.encrypted) ─────────────────────────── */

/**
 * MatrixEventVerification:
 * @MATRIX_EVENT_VERIFICATION_PENDING: not decrypted (yet); no verdict
 * @MATRIX_EVENT_VERIFICATION_VERIFIED: decrypted with a key the sender's
 *   own device sent us directly, and that device is verified
 * @MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE: decrypted with a key sent
 *   directly by a known device of the sender that is not verified
 * @MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE: decrypted, but the key's
 *   device is not (or no longer) among the sender's devices, or its keys
 *   do not match: the sender is not authenticated
 * @MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED: decrypted with a key
 *   that was forwarded or restored from backup: the content is genuine
 *   ciphertext but the sender cannot be authenticated
 * @MATRIX_EVENT_VERIFICATION_UNDECRYPTABLE: decryption failed; see
 *   matrix_encrypted_event_get_decryption_error()
 *
 * How far the plaintext attached to a #MatrixEncryptedEvent can be
 * trusted.  Frontends should mark everything but
 * %MATRIX_EVENT_VERIFICATION_VERIFIED.
 */
typedef enum
{
	MATRIX_EVENT_VERIFICATION_PENDING,
	MATRIX_EVENT_VERIFICATION_VERIFIED,
	MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE,
	MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE,
	MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED,
	MATRIX_EVENT_VERIFICATION_UNDECRYPTABLE
} MatrixEventVerification;

GType
matrix_event_verification_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_EVENT_VERIFICATION (matrix_event_verification_get_type ())

#define MATRIX_TYPE_ENCRYPTED_EVENT (matrix_encrypted_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixEncryptedEvent, matrix_encrypted_event, MATRIX, ENCRYPTED_EVENT, MatrixEvent)

const gchar *
matrix_encrypted_event_get_algorithm(
	MatrixEncryptedEvent *self
);

const gchar *
matrix_encrypted_event_get_sender_key(
	MatrixEncryptedEvent *self
);

const gchar *
matrix_encrypted_event_get_device_id(
	MatrixEncryptedEvent *self
);

const gchar *
matrix_encrypted_event_get_session_id(
	MatrixEncryptedEvent *self
);

const gchar *
matrix_encrypted_event_get_ciphertext(
	MatrixEncryptedEvent *self
);

MatrixEvent *
matrix_encrypted_event_get_decrypted(
	MatrixEncryptedEvent *self
);

void
matrix_encrypted_event_set_decrypted(
	MatrixEncryptedEvent *self,
	MatrixEvent          *decrypted
);

MatrixEventVerification
matrix_encrypted_event_get_verification(
	MatrixEncryptedEvent *self
);

const GError *
matrix_encrypted_event_get_decryption_error(
	MatrixEncryptedEvent *self
);

const gchar *
matrix_encrypted_event_get_sender_device_id(
	MatrixEncryptedEvent *self
);

/* ── MatrixStateEvent (any state event) ──────────────────────────────── */

#define MATRIX_TYPE_STATE_EVENT (matrix_state_event_get_type ())

G_DECLARE_DERIVABLE_TYPE(MatrixStateEvent, matrix_state_event, MATRIX, STATE_EVENT, MatrixEvent)

/**
 * MatrixStateEventClass:
 * @parent_class: the parent class
 *
 * The class of #MatrixStateEvent; subclass it for typed state kinds.
 */
struct _MatrixStateEventClass
{
	MatrixEventClass parent_class;

	/*< private >*/
	gpointer padding[8];
};

JsonObject *
matrix_state_event_get_prev_content(
	MatrixStateEvent *self
);

/* ── MatrixCallMemberEvent (m.call.member, MSC4143) ──────────────────── */

#define MATRIX_TYPE_CALL_MEMBER_EVENT (matrix_call_member_event_get_type ())

G_DECLARE_FINAL_TYPE(MatrixCallMemberEvent, matrix_call_member_event, MATRIX, CALL_MEMBER_EVENT, MatrixStateEvent)

gboolean
matrix_call_member_event_is_active(
	MatrixCallMemberEvent *self
);

const gchar *
matrix_call_member_event_get_application(
	MatrixCallMemberEvent *self
);

const gchar *
matrix_call_member_event_get_call_id(
	MatrixCallMemberEvent *self
);

const gchar *
matrix_call_member_event_get_scope(
	MatrixCallMemberEvent *self
);

const gchar *
matrix_call_member_event_get_device_id(
	MatrixCallMemberEvent *self
);

gint64
matrix_call_member_event_get_expires(
	MatrixCallMemberEvent *self
);

JsonObject *
matrix_call_member_event_get_focus_active(
	MatrixCallMemberEvent *self
);

guint
matrix_call_member_event_get_legacy_membership_count(
	MatrixCallMemberEvent *self
);

G_END_DECLS

#endif /* MATRIX_ROOM_EVENTS_H */
