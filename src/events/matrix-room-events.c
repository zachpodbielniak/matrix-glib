/* matrix-room-events.c - reactions, redactions, encrypted, state and call-member events
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Small event kinds.  Each validate() checks only what its kind cannot
 * work without; optional fields are type-checked in the getters, which
 * return NULL for anything malformed.
 */

#include "matrix-glib.h"
#include "events/matrix-event-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

/* ── MatrixReactionEvent ─────────────────────────────────────────────── */

struct _MatrixReactionEvent
{
	MatrixEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixReactionEvent, matrix_reaction_event, MATRIX_TYPE_EVENT)

/* A reaction needs an m.annotation relation with a target and a key. */
static gboolean
matrix_reaction_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	MatrixRelation *relation;

	relation = matrix_event_get_relation(event);
	if (relation == NULL || matrix_relation_get_relation_type(relation) != MATRIX_RELATION_TYPE_ANNOTATION ||
	    matrix_relation_get_key(relation) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Malformed reaction: no m.annotation with an event_id and a key");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_reaction_event_class_init(
	MatrixReactionEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = matrix_reaction_event_validate;
}

static void
matrix_reaction_event_init(
	MatrixReactionEvent *self
){
}

/**
 * matrix_reaction_event_get_key:
 * @self: a #MatrixReactionEvent
 *
 * Returns: (nullable): the annotation key (usually an emoji), or %NULL
 *   once redacted
 */
const gchar *
matrix_reaction_event_get_key(
	MatrixReactionEvent *self
){
	MatrixRelation *relation;

	g_return_val_if_fail(MATRIX_IS_REACTION_EVENT(self), NULL);
	relation = matrix_event_get_relation(MATRIX_EVENT(self));
	return relation != NULL ? matrix_relation_get_key(relation) : NULL;
}

/**
 * matrix_reaction_event_get_target:
 * @self: a #MatrixReactionEvent
 *
 * Returns: (nullable): the event reacted to, or %NULL once redacted
 */
const gchar *
matrix_reaction_event_get_target(
	MatrixReactionEvent *self
){
	MatrixRelation *relation;

	g_return_val_if_fail(MATRIX_IS_REACTION_EVENT(self), NULL);
	relation = matrix_event_get_relation(MATRIX_EVENT(self));
	return relation != NULL ? matrix_relation_get_event_id(relation) : NULL;
}

/* ── MatrixRedactionEvent ────────────────────────────────────────────── */

struct _MatrixRedactionEvent
{
	MatrixEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixRedactionEvent, matrix_redaction_event, MATRIX_TYPE_EVENT)

/*
 * The target: `content.redacts` (room version 11+) or the top-level
 * `redacts` (earlier versions); whichever is a valid event id.
 */
static const gchar *
redaction_target(
	MatrixEvent *event
){
	const gchar *redacts;

	redacts = matrix_json_object_get_string(matrix_event_get_content(event), "redacts");
	if (matrix_id_is_valid_event_id(redacts))
		return redacts;
	redacts = matrix_json_object_get_string(matrix_event_get_object_internal(event), "redacts");
	if (matrix_id_is_valid_event_id(redacts))
		return redacts;
	return NULL;
}

static gboolean
matrix_redaction_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	if (redaction_target(event) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Malformed redaction: no valid redacts");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_redaction_event_class_init(
	MatrixRedactionEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = matrix_redaction_event_validate;
}

static void
matrix_redaction_event_init(
	MatrixRedactionEvent *self
){
}

/**
 * matrix_redaction_event_get_redacts:
 * @self: a #MatrixRedactionEvent
 *
 * Returns: (nullable): the redacted event id (from `content.redacts` in
 *   room version 11+, the top-level `redacts` before)
 */
const gchar *
matrix_redaction_event_get_redacts(
	MatrixRedactionEvent *self
){
	g_return_val_if_fail(MATRIX_IS_REDACTION_EVENT(self), NULL);
	return redaction_target(MATRIX_EVENT(self));
}

/**
 * matrix_redaction_event_get_reason:
 * @self: a #MatrixRedactionEvent
 *
 * Returns: (nullable): the `reason`, or %NULL
 */
const gchar *
matrix_redaction_event_get_reason(
	MatrixRedactionEvent *self
){
	g_return_val_if_fail(MATRIX_IS_REDACTION_EVENT(self), NULL);
	return matrix_json_object_get_string(matrix_event_get_content(MATRIX_EVENT(self)), "reason");
}

/* ── MatrixEncryptedEvent ────────────────────────────────────────────── */

struct _MatrixEncryptedEvent
{
	MatrixEvent              parent_instance;

	MatrixEvent             *decrypted;
	MatrixEventVerification  verification;
	gchar                   *sender_device_id;
	gchar                   *sender_curve25519;  /* the keys the Megolm session named, */
	gchar                   *sender_ed25519;     /* for re-checking the verdict later */
	GError                  *decryption_error;
};

G_DEFINE_FINAL_TYPE(MatrixEncryptedEvent, matrix_encrypted_event, MATRIX_TYPE_EVENT)

enum
{
	ENC_PROP_0,
	ENC_PROP_DECRYPTED,
	ENC_PROP_VERIFICATION,
	ENC_N_PROPS
};

static GParamSpec *enc_properties[ENC_N_PROPS];

/**
 * matrix_event_verification_get_type:
 *
 * Registers #MatrixEventVerification.
 *
 * Returns: the #GType of #MatrixEventVerification
 */
GType
matrix_event_verification_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_EVENT_VERIFICATION_PENDING, "MATRIX_EVENT_VERIFICATION_PENDING", "pending" },
		{ MATRIX_EVENT_VERIFICATION_VERIFIED, "MATRIX_EVENT_VERIFICATION_VERIFIED", "verified" },
		{ MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE, "MATRIX_EVENT_VERIFICATION_UNVERIFIED_DEVICE",
		  "unverified-device" },
		{ MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE, "MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE", "unknown-device" },
		{ MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED, "MATRIX_EVENT_VERIFICATION_UNTRUSTED_FORWARDED",
		  "untrusted-forwarded" },
		{ MATRIX_EVENT_VERIFICATION_UNDECRYPTABLE, "MATRIX_EVENT_VERIFICATION_UNDECRYPTABLE", "undecryptable" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id,
		                  g_enum_register_static(g_intern_static_string("MatrixEventVerification"), values));
	return (GType)type_id;
}

/* The algorithm is what decryption dispatches on; nothing works without it. */
static gboolean
matrix_encrypted_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	const gchar *algorithm;

	algorithm = matrix_json_object_get_string(content, "algorithm");
	if (algorithm == NULL || *algorithm == '\0' || strlen(algorithm) > 255)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Malformed encrypted event: missing algorithm");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_encrypted_event_dispose(
	GObject *object
){
	g_clear_object(&MATRIX_ENCRYPTED_EVENT(object)->decrypted);
	G_OBJECT_CLASS(matrix_encrypted_event_parent_class)->dispose(object);
}

static void
matrix_encrypted_event_finalize(
	GObject *object
){
	MatrixEncryptedEvent *self;

	self = MATRIX_ENCRYPTED_EVENT(object);
	g_free(self->sender_curve25519);
	g_free(self->sender_ed25519);
	g_free(self->sender_device_id);
	g_clear_error(&self->decryption_error);
	G_OBJECT_CLASS(matrix_encrypted_event_parent_class)->finalize(object);
}

static void
matrix_encrypted_event_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	MatrixEncryptedEvent *self;

	self = MATRIX_ENCRYPTED_EVENT(object);
	switch (prop_id)
	{
	case ENC_PROP_DECRYPTED:    g_value_set_object(value, self->decrypted); break;
	case ENC_PROP_VERIFICATION: g_value_set_enum(value, self->verification); break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec); break;
	}
}

static void
matrix_encrypted_event_class_init(
	MatrixEncryptedEventClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_encrypted_event_dispose;
	object_class->finalize = matrix_encrypted_event_finalize;
	object_class->get_property = matrix_encrypted_event_get_property;
	MATRIX_EVENT_CLASS(klass)->validate = matrix_encrypted_event_validate;

	/**
	 * MatrixEncryptedEvent:decrypted:
	 *
	 * The decrypted event, or %NULL.  Notified when the E2EE layer
	 * decrypts the event (also later, when a missing key arrives).
	 */
	enc_properties[ENC_PROP_DECRYPTED] =
		g_param_spec_object("decrypted", NULL, NULL, MATRIX_TYPE_EVENT,
		                    G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);

	/**
	 * MatrixEncryptedEvent:verification:
	 *
	 * The #MatrixEventVerification of the decrypted content.
	 */
	enc_properties[ENC_PROP_VERIFICATION] =
		g_param_spec_enum("verification", NULL, NULL, MATRIX_TYPE_EVENT_VERIFICATION,
		                  MATRIX_EVENT_VERIFICATION_PENDING,
		                  G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, ENC_N_PROPS, enc_properties);
}

static void
matrix_encrypted_event_init(
	MatrixEncryptedEvent *self
){
}

/* A bounded string member of the content. */
static const gchar *
content_string(
	MatrixEvent *event,
	const gchar *member
){
	const gchar *value;

	value = matrix_json_object_get_string(matrix_event_get_content(event), member);
	if (value == NULL || strlen(value) > MATRIX_EVENT_MAX_SIZE)
		return NULL;
	return value;
}

/**
 * matrix_encrypted_event_get_algorithm:
 * @self: a #MatrixEncryptedEvent
 *
 * Returns: (nullable): the algorithm, e.g. `m.megolm.v1.aes-sha2`
 */
const gchar *
matrix_encrypted_event_get_algorithm(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return content_string(MATRIX_EVENT(self), "algorithm");
}

/**
 * matrix_encrypted_event_get_sender_key:
 * @self: a #MatrixEncryptedEvent
 *
 * Returns: (nullable): the (deprecated) `sender_key`, or %NULL
 */
const gchar *
matrix_encrypted_event_get_sender_key(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return content_string(MATRIX_EVENT(self), "sender_key");
}

/**
 * matrix_encrypted_event_get_device_id:
 * @self: a #MatrixEncryptedEvent
 *
 * Returns: (nullable): the (deprecated) sending `device_id`, or %NULL
 */
const gchar *
matrix_encrypted_event_get_device_id(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return content_string(MATRIX_EVENT(self), "device_id");
}

/**
 * matrix_encrypted_event_get_session_id:
 * @self: a #MatrixEncryptedEvent
 *
 * Returns: (nullable): the Megolm `session_id`, or %NULL
 */
const gchar *
matrix_encrypted_event_get_session_id(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return content_string(MATRIX_EVENT(self), "session_id");
}

/**
 * matrix_encrypted_event_get_ciphertext:
 * @self: a #MatrixEncryptedEvent
 *
 * Returns: (nullable): the Megolm `ciphertext` string, or %NULL (Olm
 *   ciphertexts are objects; read them from the content)
 */
const gchar *
matrix_encrypted_event_get_ciphertext(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return content_string(MATRIX_EVENT(self), "ciphertext");
}

/**
 * matrix_encrypted_event_get_decrypted:
 * @self: a #MatrixEncryptedEvent
 *
 * Returns: (transfer none) (nullable): the decrypted event attached by
 *   the E2EE layer, or %NULL while undecrypted
 */
MatrixEvent *
matrix_encrypted_event_get_decrypted(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return self->decrypted;
}

/**
 * matrix_encrypted_event_set_decrypted:
 * @self: a #MatrixEncryptedEvent
 * @decrypted: (nullable): the decrypted event
 *
 * Attaches the plaintext event once the E2EE layer decrypted @self.  The
 * caller is responsible for having verified it (room, sender, replay).
 */
void
matrix_encrypted_event_set_decrypted(
	MatrixEncryptedEvent *self,
	MatrixEvent          *decrypted
){
	g_return_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self));
	g_return_if_fail(decrypted == NULL || MATRIX_IS_EVENT(decrypted));
	if (g_set_object(&self->decrypted, decrypted))
		g_object_notify_by_pspec(G_OBJECT(self), enc_properties[ENC_PROP_DECRYPTED]);
}

/**
 * matrix_encrypted_event_get_verification:
 * @self: a #MatrixEncryptedEvent
 *
 * Returns: how far the attached plaintext can be trusted
 */
MatrixEventVerification
matrix_encrypted_event_get_verification(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), MATRIX_EVENT_VERIFICATION_PENDING);
	return self->verification;
}

/**
 * matrix_encrypted_event_get_decryption_error:
 * @self: a #MatrixEncryptedEvent
 *
 * The reason decryption failed: %MATRIX_ERROR_KEY (no key yet; a request
 * may be pending), %MATRIX_ERROR_UNTRUSTED (key withheld, or refused by
 * policy), %MATRIX_ERROR_REPLAY, %MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX,
 * %MATRIX_ERROR_PROTOCOL (malformed or for another room),
 * %MATRIX_ERROR_NOT_SUPPORTED (algorithm) or %MATRIX_ERROR_CRYPTO.
 *
 * Returns: (transfer none) (nullable): the error, or %NULL
 */
const GError *
matrix_encrypted_event_get_decryption_error(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return self->decryption_error;
}

/**
 * matrix_encrypted_event_get_sender_device_id:
 * @self: a #MatrixEncryptedEvent
 *
 * The device the E2EE layer attributed the event to after decryption,
 * from the device list (not the deprecated, unauthenticated `device_id`
 * field of the content).
 *
 * Returns: (nullable): the device id, or %NULL when unknown
 */
const gchar *
matrix_encrypted_event_get_sender_device_id(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return self->sender_device_id;
}

/*
 * matrix_encrypted_event_set_result_internal:
 * Records the outcome of a decryption attempt and notifies.
 */
void
matrix_encrypted_event_set_result_internal(
	MatrixEncryptedEvent   *self,
	MatrixEvent            *decrypted,
	MatrixEventVerification verification,
	const gchar            *sender_device_id,
	const GError           *error
){
	gboolean verification_changed;

	g_return_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self));

	g_object_freeze_notify(G_OBJECT(self));
	g_clear_error(&self->decryption_error);
	if (error != NULL)
		self->decryption_error = g_error_copy(error);
	g_free(self->sender_device_id);
	self->sender_device_id = g_strdup(sender_device_id);
	verification_changed = self->verification != verification;
	self->verification = verification;
	if (g_set_object(&self->decrypted, decrypted))
		g_object_notify_by_pspec(G_OBJECT(self), enc_properties[ENC_PROP_DECRYPTED]);
	if (verification_changed)
		g_object_notify_by_pspec(G_OBJECT(self), enc_properties[ENC_PROP_VERIFICATION]);
	g_object_thaw_notify(G_OBJECT(self));
}

/*
 * matrix_encrypted_event_set_sender_keys_internal:
 * The sender's keys as the Megolm session named them (curve25519, the
 * claimed ed25519), kept so the verdict can be checked again when trust
 * changes (matrix_crypto_machine_reverify_events_internal()).  NULL for a
 * key that came forwarded or from the backup: its verdict never changes.
 */
void
matrix_encrypted_event_set_sender_keys_internal(
	MatrixEncryptedEvent *self,
	const gchar          *curve25519,
	const gchar          *ed25519
){
	g_return_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self));
	g_free(self->sender_curve25519);
	self->sender_curve25519 = g_strdup(curve25519);
	g_free(self->sender_ed25519);
	self->sender_ed25519 = g_strdup(ed25519);
}

/* The keys matrix_encrypted_event_set_sender_keys_internal() kept. */
const gchar *
matrix_encrypted_event_get_sender_curve25519_internal(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return self->sender_curve25519;
}

const gchar *
matrix_encrypted_event_get_sender_ed25519_internal(
	MatrixEncryptedEvent *self
){
	g_return_val_if_fail(MATRIX_IS_ENCRYPTED_EVENT(self), NULL);
	return self->sender_ed25519;
}

/* ── MatrixStateEvent ────────────────────────────────────────────────── */

G_DEFINE_TYPE(MatrixStateEvent, matrix_state_event, MATRIX_TYPE_EVENT)

static gboolean
matrix_state_event_validate(
	MatrixEvent *event,
	JsonObject  *content,
	GError     **error
){
	if (matrix_event_get_state_key(event) == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "Malformed state event: missing state_key");
		return FALSE;
	}
	return TRUE;
}

static void
matrix_state_event_class_init(
	MatrixStateEventClass *klass
){
	MATRIX_EVENT_CLASS(klass)->validate = matrix_state_event_validate;
}

static void
matrix_state_event_init(
	MatrixStateEvent *self
){
}

/**
 * matrix_state_event_get_prev_content:
 * @self: a #MatrixStateEvent
 *
 * Returns: (transfer none) (nullable): `unsigned.prev_content`, the
 *   content this event replaced, or %NULL
 */
JsonObject *
matrix_state_event_get_prev_content(
	MatrixStateEvent *self
){
	g_return_val_if_fail(MATRIX_IS_STATE_EVENT(self), NULL);
	return matrix_json_get_object(matrix_event_get_unsigned(MATRIX_EVENT(self)), "prev_content");
}

/* ── MatrixCallMemberEvent ───────────────────────────────────────────── */

struct _MatrixCallMemberEvent
{
	MatrixStateEvent parent_instance;
};

G_DEFINE_FINAL_TYPE(MatrixCallMemberEvent, matrix_call_member_event, MATRIX_TYPE_STATE_EVENT)

static void
matrix_call_member_event_class_init(
	MatrixCallMemberEventClass *klass
){
}

static void
matrix_call_member_event_init(
	MatrixCallMemberEvent *self
){
}

static const gchar *
call_string(
	MatrixCallMemberEvent *self,
	const gchar           *member
){
	const gchar *value;

	value = matrix_json_object_get_string(matrix_event_get_content(MATRIX_EVENT(self)), member);
	if (value == NULL || strlen(value) > 1024)
		return NULL;
	return value;
}

/**
 * matrix_call_member_event_is_active:
 * @self: a #MatrixCallMemberEvent
 *
 * A membership is active while its content is non-empty (a session
 * membership with an `application`, or a legacy non-empty
 * `memberships` array).  Expiry is not evaluated here.
 *
 * Returns: %TRUE for an active call membership
 */
gboolean
matrix_call_member_event_is_active(
	MatrixCallMemberEvent *self
){
	g_return_val_if_fail(MATRIX_IS_CALL_MEMBER_EVENT(self), FALSE);
	return call_string(self, "application") != NULL ||
	       matrix_call_member_event_get_legacy_membership_count(self) > 0;
}

/**
 * matrix_call_member_event_get_application:
 * @self: a #MatrixCallMemberEvent
 *
 * Returns: (nullable): the `application` (e.g. `m.call`), or %NULL
 */
const gchar *
matrix_call_member_event_get_application(
	MatrixCallMemberEvent *self
){
	g_return_val_if_fail(MATRIX_IS_CALL_MEMBER_EVENT(self), NULL);
	return call_string(self, "application");
}

/**
 * matrix_call_member_event_get_call_id:
 * @self: a #MatrixCallMemberEvent
 *
 * Returns: (nullable): the `call_id` (empty for the room call), or %NULL
 */
const gchar *
matrix_call_member_event_get_call_id(
	MatrixCallMemberEvent *self
){
	g_return_val_if_fail(MATRIX_IS_CALL_MEMBER_EVENT(self), NULL);
	return call_string(self, "call_id");
}

/**
 * matrix_call_member_event_get_scope:
 * @self: a #MatrixCallMemberEvent
 *
 * Returns: (nullable): the `scope` (e.g. `m.room`), or %NULL
 */
const gchar *
matrix_call_member_event_get_scope(
	MatrixCallMemberEvent *self
){
	g_return_val_if_fail(MATRIX_IS_CALL_MEMBER_EVENT(self), NULL);
	return call_string(self, "scope");
}

/**
 * matrix_call_member_event_get_device_id:
 * @self: a #MatrixCallMemberEvent
 *
 * Returns: (nullable): the member's `device_id`, or %NULL
 */
const gchar *
matrix_call_member_event_get_device_id(
	MatrixCallMemberEvent *self
){
	g_return_val_if_fail(MATRIX_IS_CALL_MEMBER_EVENT(self), NULL);
	return call_string(self, "device_id");
}

/**
 * matrix_call_member_event_get_expires:
 * @self: a #MatrixCallMemberEvent
 *
 * Returns: the `expires` duration in milliseconds, or -1 if absent
 */
gint64
matrix_call_member_event_get_expires(
	MatrixCallMemberEvent *self
){
	gint64 value;

	g_return_val_if_fail(MATRIX_IS_CALL_MEMBER_EVENT(self), -1);
	if (!matrix_json_object_get_int(matrix_event_get_content(MATRIX_EVENT(self)), "expires", &value) ||
	    value < 0)
		return -1;
	return value;
}

/**
 * matrix_call_member_event_get_focus_active:
 * @self: a #MatrixCallMemberEvent
 *
 * Returns: (transfer none) (nullable): the `focus_active` object (e.g.
 *   a LiveKit focus selection), or %NULL
 */
JsonObject *
matrix_call_member_event_get_focus_active(
	MatrixCallMemberEvent *self
){
	g_return_val_if_fail(MATRIX_IS_CALL_MEMBER_EVENT(self), NULL);
	return matrix_json_get_object(matrix_event_get_content(MATRIX_EVENT(self)), "focus_active");
}

/**
 * matrix_call_member_event_get_legacy_membership_count:
 * @self: a #MatrixCallMemberEvent
 *
 * Returns: the number of entries in a legacy `memberships` array (0 for
 *   session-style memberships)
 */
guint
matrix_call_member_event_get_legacy_membership_count(
	MatrixCallMemberEvent *self
){
	JsonArray *memberships;

	g_return_val_if_fail(MATRIX_IS_CALL_MEMBER_EVENT(self), 0);
	memberships = matrix_json_get_array(matrix_event_get_content(MATRIX_EVENT(self)), "memberships");
	return memberships != NULL ? json_array_get_length(memberships) : 0;
}
