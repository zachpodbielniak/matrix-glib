/* matrix-verification-request.c - interactive key verification (SAS)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * One object per verification flow, to-device (flow id = transaction_id)
 * or in a room (flow id = the request event's id, later messages refer to
 * it with an m.reference relation).
 *
 *   request -> ready -> start (m.sas.v1) -> accept (commitment)
 *           -> key (starter) -> key (accepter) -> [users compare SAS]
 *           -> mac (both) -> done (both)
 *
 * Only curve25519-hkdf-sha256 key agreement, sha256 and the
 * hkdf-hmac-sha256.v2 MAC are offered or accepted.  The starter checks
 * the accepter's key against its commitment (sha256 of key || canonical
 * start content) in constant time (m.mismatched_commitment).  MACs are
 * checked only after the local user confirmed the SAS: first the MAC
 * over the sorted key id list, then every key we know for that id; a
 * mismatch cancels with m.key_mismatch.  Only when both MACs verified is
 * anything marked verified: the other device locally, and a MACed master
 * key (another user's: signed with our user-signing key; our own: this
 * device now trusts it).  Every unexpected message cancels the flow
 * (m.unexpected_message), and 10 minutes after the request it times out
 * (m.timeout).
 *
 * Device binding.  Once the flow knows the other device, every later
 * message (accept, key, mac, done, cancel; to-device and in-room) must
 * come from that device: a `from_device` naming another one, an Olm
 * sender (to-device) or Megolm session (in-room) of another device, or a
 * plaintext message after the flow already saw an encrypted one, is
 * dropped without a word.  It never cancels the flow: whoever could send
 * it (another device of the user, the homeserver) could otherwise kill a
 * good verification.  A message from another user is dropped the same
 * way.  Unless MatrixCryptoMachine:verification-allow-plaintext is set,
 * a message no Olm or Megolm session ties to a device (plaintext
 * to-device, an unencrypted room event) is dropped too, a request or a
 * cancel excepted: without that, another device of the user could answer
 * a plaintext flow with its own key and MAC, the user would compare a SAS
 * with the injector, and the pinned device would be marked verified.
 *
 * Requests.  The other device's id must be printable ASCII without
 * spaces, at most 255 bytes; a sender may have at most
 * MATRIX_VERIFICATION_MAX_OPEN_PER_SENDER incoming flows open (more are
 * cancelled); and the device must be one the sender lists (from the
 * cached device list, or a keys/query made asynchronously) before the
 * request reaches the application.  An unknown device is cancelled with
 * m.user_mismatch.
 */

#include "e2ee/matrix-crypto-machine-private.h"
#include "util/matrix-source.h"

#include <string.h>

#define SAS_METHOD        "m.sas.v1"
#define QR_SHOW_METHOD    "m.qr_code.show.v1"
#define QR_SCAN_METHOD    "m.qr_code.scan.v1"
#define RECIPROCATE       "m.reciprocate.v1"
#define QR_SECRET_LEN     (16)
#define KEY_AGREEMENT     "curve25519-hkdf-sha256"
#define HASH_METHOD       "sha256"
#define MAC_METHOD        "hkdf-hmac-sha256.v2"

/* The 64-entry SAS emoji table (spec appendix), with English names. */
static const struct
{
	const gchar *symbol;
	const gchar *description;
} SAS_EMOJI[64] = {
	{ "🐶", "Dog" },        { "🐱", "Cat" },         { "🦁", "Lion" },        { "🐎", "Horse" },
	{ "🦄", "Unicorn" },    { "🐷", "Pig" },         { "🐘", "Elephant" },    { "🐰", "Rabbit" },
	{ "🐼", "Panda" },      { "🐓", "Rooster" },     { "🐧", "Penguin" },     { "🐢", "Turtle" },
	{ "🐟", "Fish" },       { "🐙", "Octopus" },     { "🦋", "Butterfly" },   { "🌷", "Flower" },
	{ "🌳", "Tree" },       { "🌵", "Cactus" },      { "🍄", "Mushroom" },    { "🌏", "Globe" },
	{ "🌙", "Moon" },       { "☁️", "Cloud" },       { "🔥", "Fire" },        { "🍌", "Banana" },
	{ "🍎", "Apple" },      { "🍓", "Strawberry" },  { "🌽", "Corn" },        { "🍕", "Pizza" },
	{ "🎂", "Cake" },       { "❤️", "Heart" },       { "😀", "Smiley" },      { "🤖", "Robot" },
	{ "🎩", "Hat" },        { "👓", "Glasses" },     { "🔧", "Spanner" },     { "🎅", "Santa" },
	{ "👍", "Thumbs Up" },  { "☂️", "Umbrella" },    { "⌛", "Hourglass" },   { "⏰", "Clock" },
	{ "🎁", "Gift" },       { "💡", "Light Bulb" },  { "📕", "Book" },        { "✏️", "Pencil" },
	{ "📎", "Paperclip" },  { "✂️", "Scissors" },    { "🔒", "Lock" },        { "🔑", "Key" },
	{ "🔨", "Hammer" },     { "☎️", "Telephone" },   { "🏁", "Flag" },        { "🚂", "Train" },
	{ "🚲", "Bicycle" },    { "✈️", "Aeroplane" },   { "🚀", "Rocket" },      { "🏆", "Trophy" },
	{ "⚽", "Ball" },       { "🎸", "Guitar" },      { "🎺", "Trumpet" },     { "🔔", "Bell" },
	{ "⚓", "Anchor" },     { "🎧", "Headphones" },  { "📁", "Folder" },      { "📌", "Pin" }
};

struct _MatrixVerificationRequest
{
	GObject                  parent_instance;

	MatrixCryptoMachine     *machine;        /* unowned; detached on dispose */
	gchar                   *flow_id;
	gchar                   *room_id;        /* NULL: to-device */
	gchar                   *other_user_id;
	gchar                   *other_device_id;
	gboolean                 we_started;     /* we sent the request */
	gboolean                 bound;          /* a message came Olm/Megolm-bound to other_device_id:
	                                          * plaintext ones are refused from then on */
	gboolean                 announced;      /* incoming: handed to the application */
	gboolean                 plaintext_refused; /* the default dropped a plaintext step of the peer */
	MatrixVerificationState  state;
	gchar                   *cancel_code;
	gchar                   *cancel_reason;
	guint                    timeout_source;
	GQueue                   outbox;         /* OutMessage*: sent one at a time, in order */
	gboolean                 sending;        /* one of them is on its way */

	/* SAS. */
	MatrixSas               *sas;
	gboolean                 we_sent_start;
	gchar                   *start_canonical; /* canonical JSON of the start content */
	gchar                   *their_commitment;
	gchar                   *their_key;
	gboolean                 key_sent;
	gboolean                 sas_ready;
	guint8                   emoji[MATRIX_SAS_EMOJI_COUNT];
	guint16                  decimals[3];
	gboolean                 emoji_allowed;
	JsonObject              *their_mac;      /* held until the user confirmed */
	gboolean                 mac_sent;
	gboolean                 their_mac_ok;
	gboolean                 done_sent;
	gboolean                 done_received;

	/* QR codes. */
	gboolean                 their_can_scan;  /* they advertised m.qr_code.scan.v1 */
	gboolean                 their_can_show;  /* they advertised m.qr_code.show.v1 */
	MatrixQrCode            *shown;           /* the code we show (holds the secret) */
	MatrixQrCode            *scanned;         /* the code we scanned and accepted */
	gboolean                 reciprocated;    /* shower: the secret came back */
};

G_DEFINE_FINAL_TYPE(MatrixVerificationRequest, matrix_verification_request, G_TYPE_OBJECT)

/* One message of a flow waiting in its outbox. */
typedef struct
{
	gchar      *event_type;
	JsonObject *content;
} OutMessage;

static void
out_message_free(
	gpointer data
){
	OutMessage *message = data;

	g_free(message->event_type);
	matrix_e2ee_json_wipe_object(message->content);
	json_object_unref(message->content);
	g_free(message);
}

enum
{
	PROP_0,
	PROP_STATE,
	PROP_PLAINTEXT_REFUSED,
	N_PROPS
};

static GParamSpec *properties[N_PROPS];

/* Test hook: a shorter timeout (0 = the spec's 10 minutes). */
static guint timeout_override_ms = 0;

/**
 * matrix_verification_state_get_type:
 *
 * Registers #MatrixVerificationState.
 *
 * Returns: the #GType of #MatrixVerificationState
 */
GType
matrix_verification_state_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_VERIFICATION_STATE_REQUESTED, "MATRIX_VERIFICATION_STATE_REQUESTED", "requested" },
		{ MATRIX_VERIFICATION_STATE_READY, "MATRIX_VERIFICATION_STATE_READY", "ready" },
		{ MATRIX_VERIFICATION_STATE_STARTED, "MATRIX_VERIFICATION_STATE_STARTED", "started" },
		{ MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED, "MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED", "keys-exchanged" },
		{ MATRIX_VERIFICATION_STATE_CONFIRMED, "MATRIX_VERIFICATION_STATE_CONFIRMED", "confirmed" },
		{ MATRIX_VERIFICATION_STATE_DONE, "MATRIX_VERIFICATION_STATE_DONE", "done" },
		{ MATRIX_VERIFICATION_STATE_CANCELLED, "MATRIX_VERIFICATION_STATE_CANCELLED", "cancelled" },
		{ MATRIX_VERIFICATION_STATE_RECIPROCATED, "MATRIX_VERIFICATION_STATE_RECIPROCATED", "reciprocated" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id,
		                  g_enum_register_static(g_intern_static_string("MatrixVerificationState"), values));
	return (GType)type_id;
}

/* ── GObject ─────────────────────────────────────────────────────────── */

static void
clear_timeout(
	MatrixVerificationRequest *self
){
	if (self->timeout_source != 0)
	{
		matrix_source_remove(self->timeout_source);
		self->timeout_source = 0;
	}
}

static void
matrix_verification_request_dispose(
	GObject *object
){
	MatrixVerificationRequest *self;

	self = MATRIX_VERIFICATION_REQUEST(object);
	clear_timeout(self);
	matrix_context_release(object);
	g_clear_object(&self->sas);
	g_queue_clear_full(&self->outbox, out_message_free);
	G_OBJECT_CLASS(matrix_verification_request_parent_class)->dispose(object);
}

static void
matrix_verification_request_finalize(
	GObject *object
){
	MatrixVerificationRequest *self;

	self = MATRIX_VERIFICATION_REQUEST(object);
	g_free(self->flow_id);
	g_free(self->room_id);
	g_free(self->other_user_id);
	g_free(self->other_device_id);
	g_free(self->cancel_code);
	g_free(self->cancel_reason);
	g_free(self->start_canonical);
	g_free(self->their_commitment);
	g_free(self->their_key);
	g_clear_pointer(&self->their_mac, json_object_unref);
	g_clear_pointer(&self->shown, matrix_qr_code_free);
	g_clear_pointer(&self->scanned, matrix_qr_code_free);
	matrix_secure_wipe(self->emoji, sizeof(self->emoji));
	matrix_secure_wipe(self->decimals, sizeof(self->decimals));
	G_OBJECT_CLASS(matrix_verification_request_parent_class)->finalize(object);
}

static void
matrix_verification_request_get_property(
	GObject    *object,
	guint       prop_id,
	GValue     *value,
	GParamSpec *pspec
){
	switch (prop_id)
	{
	case PROP_STATE: g_value_set_enum(value, MATRIX_VERIFICATION_REQUEST(object)->state); break;
	case PROP_PLAINTEXT_REFUSED:
		g_value_set_boolean(value, MATRIX_VERIFICATION_REQUEST(object)->plaintext_refused);
		break;
	default: G_OBJECT_WARN_INVALID_PROPERTY_ID(object, prop_id, pspec); break;
	}
}

static void
matrix_verification_request_class_init(
	MatrixVerificationRequestClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_verification_request_dispose;
	object_class->finalize = matrix_verification_request_finalize;
	object_class->get_property = matrix_verification_request_get_property;

	/**
	 * MatrixVerificationRequest:state:
	 *
	 * The #MatrixVerificationState.  Frontends drive their UI from its
	 * notifications: show the request, then the SAS at KEYS_EXCHANGED,
	 * then the result.
	 */
	properties[PROP_STATE] =
		g_param_spec_enum("state", NULL, NULL, MATRIX_TYPE_VERIFICATION_STATE, MATRIX_VERIFICATION_STATE_REQUESTED,
		                  G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);

	/**
	 * MatrixVerificationRequest:plaintext-refused:
	 *
	 * %TRUE once the flow dropped a ready, start, accept, key or mac
	 * that no Olm or Megolm session ties to a device, because
	 * #MatrixCryptoMachine:verification-allow-plaintext is off: the other
	 * side verifies in the clear and this flow cannot finish.  It does
	 * not cancel (a homeserver could then kill any flow); when the flow
	 * ends anyway (timeout, either side cancels) its local cancel code is
	 * %MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED.  A UI should tell the
	 * user to verify in an encrypted DM, or turn the machine property on.
	 *
	 * Since: 0.22.3
	 */
	properties[PROP_PLAINTEXT_REFUSED] =
		g_param_spec_boolean("plaintext-refused", NULL, NULL, FALSE,
		                     G_PARAM_READABLE | G_PARAM_STATIC_STRINGS | G_PARAM_EXPLICIT_NOTIFY);
	g_object_class_install_properties(object_class, N_PROPS, properties);
}

static void
matrix_verification_request_init(
	MatrixVerificationRequest *self
){
	matrix_context_capture(G_OBJECT(self));
	self->state = MATRIX_VERIFICATION_STATE_REQUESTED;
}

static void
set_state(
	MatrixVerificationRequest *self,
	MatrixVerificationState    state
){
	if (self->state == state)
		return;
	self->state = state;
	if (state == MATRIX_VERIFICATION_STATE_CANCELLED && self->plaintext_refused)
	{
		/* Locally, not on the wire: the caller can tell "the peer talks
		 * in the clear and we refused it" from "the peer went away". */
		g_free(self->cancel_code);
		self->cancel_code = g_strdup(MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED);
		g_free(self->cancel_reason);
		self->cancel_reason = g_strdup("The other device verifies in plaintext and verification-allow-plaintext "
		                               "is off: verify in an encrypted room, or turn it on");
	}
	if (state == MATRIX_VERIFICATION_STATE_DONE || state == MATRIX_VERIFICATION_STATE_CANCELLED)
	{
		clear_timeout(self);
		g_clear_object(&self->sas);
	}
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_STATE]);
}

static gboolean
is_final(
	MatrixVerificationRequest *self
){
	return self->state == MATRIX_VERIFICATION_STATE_DONE || self->state == MATRIX_VERIFICATION_STATE_CANCELLED;
}

/* ── Sending ─────────────────────────────────────────────────────────── */

static void outbox_sent(MatrixVerificationRequest *self);

/* A to-device message of the flow went out (or failed): send the next. */
static void
on_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixVerificationRequest) self = user_data;
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_send_to_device_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: a verification message failed: %s", error->message);
	outbox_sent(self);
}

typedef struct
{
	MatrixCryptoMachine *machine;
	gchar               *room_id;
	gchar               *event_type;
	MatrixVerificationRequest *request;   /* set when the event id is the flow id */
	MatrixVerificationRequest *outbox;    /* set when the flow's outbox waits for this one */
} RoomSendData;

static void
room_send_data_free(
	RoomSendData *rd
){
	g_object_unref(rd->machine);
	g_free(rd->room_id);
	g_free(rd->event_type);
	g_clear_object(&rd->request);
	/* the flow's next message goes out once this one is done, whichever
	 * way it ended */
	if (rd->outbox != NULL)
	{
		outbox_sent(rd->outbox);
		g_object_unref(rd->outbox);
	}
	g_free(rd);
}

static void
on_room_event_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	RoomSendData *rd;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *event_id;

	rd = user_data;
	root = matrix_crypto_machine_request_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error);
	event_id = root != NULL ? matrix_json_object_get_string(json_node_get_object(root), "event_id") : NULL;
	if (rd->request != NULL)
	{
		/* The request event's id is the flow id from now on. */
		if (event_id != NULL && matrix_id_is_valid_event_id(event_id) && rd->machine->verifications != NULL)
		{
			g_free(rd->request->flow_id);
			rd->request->flow_id = g_strdup(event_id);
			g_hash_table_replace(rd->machine->verifications, g_strdup(event_id), g_object_ref(rd->request));
		}
		else if (!is_final(rd->request))
		{
			g_free(rd->request->cancel_code);
			rd->request->cancel_code = g_strdup("m.user");
			set_state(rd->request, MATRIX_VERIFICATION_STATE_CANCELLED);
		}
	}
	if (error != NULL)
		g_debug("E2EE: an in-room verification message failed: %s", error->message);
	room_send_data_free(rd);
}

static void
on_room_event_encrypted(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	RoomSendData *rd;
	g_autoptr(JsonObject) encrypted = NULL;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GError) error = NULL;
	g_autofree gchar *room = NULL;
	g_autofree gchar *txn = NULL;
	g_autofree gchar *path = NULL;

	rd = user_data;
	encrypted = matrix_crypto_machine_encrypt_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error);
	if (encrypted == NULL)
	{
		g_debug("E2EE: could not encrypt a verification message: %s", error->message);
		/* the opening request never went out: end it now rather than
		 * leaving it REQUESTED until the timeout (as a failed send does) */
		if (rd->request != NULL && !is_final(rd->request))
		{
			g_free(rd->request->cancel_code);
			rd->request->cancel_code = g_strdup("m.user");
			set_state(rd->request, MATRIX_VERIFICATION_STATE_CANCELLED);
		}
		room_send_data_free(rd);
		return;
	}
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, encrypted);
	room = matrix_http_escape_path_segment(rd->room_id);
	txn = matrix_http_new_transaction_id();
	path = g_strconcat("/_matrix/client/v3/rooms/", room, "/send/m.room.encrypted/", txn, NULL);
	matrix_crypto_machine_request_internal(rd->machine, "PUT", path, NULL, node, on_room_event_sent, rd);
}

/*
 * send_room_event:
 *
 * Sends a room event for an in-room flow, encrypted if the room is.
 * @flow_owner is set for the opening request only (its event id becomes
 * the flow id).  @peer_user_id is the other party: in an encrypted room
 * the message then gets a session of its own that the peer's devices can
 * read while still unverified (they are being verified), never the room's.
 */
static void
send_room_event(
	MatrixCryptoMachine       *machine,
	const gchar               *room_id,
	const gchar               *event_type,
	JsonObject                *content,
	MatrixVerificationRequest *flow_owner,
	const gchar               *peer_user_id,
	MatrixVerificationRequest *outbox
){
	RoomSendData *rd;
	MatrixRoom *room;

	rd = g_new0(RoomSendData, 1);
	rd->machine = g_object_ref(machine);
	rd->room_id = g_strdup(room_id);
	rd->event_type = g_strdup(event_type);
	rd->request = flow_owner != NULL ? g_object_ref(flow_owner) : NULL;
	rd->outbox = outbox != NULL ? g_object_ref(outbox) : NULL;
	room = machine->client != NULL ? matrix_client_get_room(machine->client, room_id) : NULL;
	if (room != NULL && matrix_room_is_encrypted(room))
	{
		/* a session of its own, readable by the other party's devices even
		 * while they are unverified: verifying them is the point */
		if (peer_user_id != NULL)
			matrix_crypto_machine_encrypt_verification_async_internal(machine, room, event_type, content,
			                                                          peer_user_id, NULL, on_room_event_encrypted,
			                                                          rd);
		else
			matrix_crypto_machine_encrypt_async_internal(machine, room, event_type, content, NULL,
			                                             on_room_event_encrypted, rd);
		return;
	}
	if (room == NULL)
	{
		room_send_data_free(rd);
		return;
	}
	{
		g_autoptr(JsonNode) node = NULL;
		g_autofree gchar *escaped_room = NULL;
		g_autofree gchar *escaped_type = NULL;
		g_autofree gchar *txn = NULL;
		g_autofree gchar *path = NULL;

		node = json_node_new(JSON_NODE_OBJECT);
		json_node_set_object(node, content);
		escaped_room = matrix_http_escape_path_segment(room_id);
		escaped_type = matrix_http_escape_path_segment(event_type);
		txn = matrix_http_new_transaction_id();
		path = g_strconcat("/_matrix/client/v3/rooms/", escaped_room, "/send/", escaped_type, "/", txn, NULL);
		matrix_crypto_machine_request_internal(machine, "PUT", path, NULL, node, on_room_event_sent, rd);
	}
}

/* A to-device step on its way through Olm, kept for a plaintext retry. */
typedef struct
{
	MatrixVerificationRequest *request;
	gchar                     *event_type;
	JsonObject                *content;   /* may hold a QR secret: wiped */
} OlmStep;

static void
olm_step_free(
	OlmStep *step
){
	g_object_unref(step->request);
	g_free(step->event_type);
	matrix_e2ee_json_wipe_object(step->content);
	json_object_unref(step->content);
	g_free(step);
}

/*
 * Whether a step that could not go through Olm may go in the clear: only
 * with verification-allow-plaintext on (the other side would drop it
 * otherwise, and the default exists so that nothing unauthenticated
 * verifies a device), or a cancel, which the other side takes
 * unauthenticated anyway and which carries nothing.
 */
static gboolean
plaintext_permitted(
	MatrixVerificationRequest *self,
	const gchar               *event_type
){
	return self->machine->verification_allow_plaintext ||
	       g_strcmp0(event_type, "m.key.verification.cancel") == 0;
}

/* Sends one step of a to-device flow in the clear, to its device. */
static void
send_plain_step(
	MatrixVerificationRequest *self,
	const gchar               *event_type,
	JsonObject                *content
){
	g_autoptr(JsonObject) messages = NULL;
	JsonObject *per_user;

	messages = json_object_new();
	per_user = json_object_new();
	json_object_set_object_member(per_user, self->other_device_id != NULL ? self->other_device_id : "*",
	                              json_object_ref(content));
	json_object_set_object_member(messages, self->other_user_id, per_user);
	matrix_crypto_machine_send_to_device_internal(self->machine, event_type, messages, on_sent, g_object_ref(self));
}

static void cancel_with(MatrixVerificationRequest *self, const gchar *code, const gchar *reason);

/*
 * No Olm session with the flow's device could be had and the step may not
 * go in the clear: the flow cannot go on, so it ends now (telling the
 * other side, which takes a cancel unauthenticated) rather than sitting
 * until the timeout with nothing on the wire.
 */
static void
refuse_plaintext_send(
	MatrixVerificationRequest *self,
	const gchar               *event_type
){
	g_message("E2EE: no Olm session with %s's device for verification flow %s; "
	          "not sending %s in plaintext (verification-allow-plaintext is off)",
	          self->other_user_id, self->flow_id, event_type);
	if (is_final(self))
		return;
	cancel_with(self, MATRIX_VERIFICATION_CANCEL_PLAINTEXT_REFUSED,
	            "No Olm session with the other device, and verification-allow-plaintext is off");
}

/*
 * An Olm step finished.  Sent: on to the next.  No session to be had
 * (MATRIX_ERROR_KEY: the claim found no one-time key, or the device has
 * none): in the clear where plaintext_permitted() says so, else the flow
 * ends.  Any other failure (the network) is a lost message like a failed
 * plaintext send, never a reason to fall back to plaintext.
 */
static void
on_olm_step_sent(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	OlmStep *step;
	g_autoptr(GError) error = NULL;
	MatrixVerificationRequest *self;

	step = user_data;
	self = step->request;
	if (matrix_crypto_machine_send_olm_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
	{
		outbox_sent(self);
		olm_step_free(step);
		return;
	}
	if (self->machine != NULL && g_error_matches(error, MATRIX_ERROR, MATRIX_ERROR_KEY))
	{
		if (plaintext_permitted(self, step->event_type))
		{
			send_plain_step(self, step->event_type, step->content);
			olm_step_free(step);
			return;
		}
		refuse_plaintext_send(self, step->event_type);
	}
	else
		g_debug("E2EE: a verification message failed: %s", error->message);
	outbox_sent(self);
	olm_step_free(step);
}

/*
 * Sends one queued message (the flow's outbox holds the rest).  Messages
 * of a flow go out one at a time, the next once the previous request
 * finished: two in flight at once can reach the other side in either
 * order (each in-room one even comes with a room key of its own), and a
 * done that overtakes its MAC makes the other side cancel the flow with
 * m.unexpected_message.
 */
static void
outbox_send(
	MatrixVerificationRequest *self,
	OutMessage                *message
){
	JsonObject *content = message->content;

	if (self->room_id != NULL)
	{
		JsonObject *relates;

		relates = json_object_new();
		json_object_set_string_member(relates, "rel_type", "m.reference");
		json_object_set_string_member(relates, "event_id", self->flow_id);
		json_object_set_object_member(content, "m.relates_to", relates);
		send_room_event(self->machine, self->room_id, message->event_type, content, NULL, self->other_user_id, self);
		return;
	}
	json_object_set_string_member(content, "transaction_id", self->flow_id);
	{
		MatrixDevice *device;

		/*
		 * Olm first (#603): since 0.22.3 the other side drops a plaintext
		 * ready, start, accept, key or mac by default, because nothing ties
		 * it to a device.  Our own steps go to the pinned device only,
		 * encrypted, with a session claimed (asynchronously) when there is
		 * none yet; on_olm_step_sent() decides what a failure may fall
		 * back to.
		 */
		device = self->other_device_id != NULL && !self->machine->verification_send_plaintext
		         ? matrix_crypto_machine_get_device(self->machine, self->other_user_id, self->other_device_id)
		         : NULL;
		if (device != NULL && !matrix_device_is_deleted(device))
		{
			g_autoptr(GPtrArray) devices = NULL;
			OlmStep *step;

			devices = g_ptr_array_new();
			g_ptr_array_add(devices, device);
			step = g_new0(OlmStep, 1);
			step->request = g_object_ref(self);
			step->event_type = g_strdup(message->event_type);
			step->content = matrix_e2ee_json_deep_copy(content);
			matrix_crypto_machine_send_olm_async_internal(self->machine, devices, message->event_type, content,
			                                              on_olm_step_sent, step);
			return;
		}
		if (self->machine->verification_send_plaintext || plaintext_permitted(self, message->event_type))
		{
			send_plain_step(self, message->event_type, content);
			return;
		}
		refuse_plaintext_send(self, message->event_type);
		outbox_sent(self);
	}
}

/* Sends the next queued message, unless one is on its way. */
static void
outbox_pump(
	MatrixVerificationRequest *self
){
	OutMessage *message;

	if (self->sending)
		return;
	message = g_queue_pop_head(&self->outbox);
	if (message == NULL)
		return;
	if (self->machine == NULL)
	{
		/* the machine went away: nothing more can be sent */
		out_message_free(message);
		g_queue_clear_full(&self->outbox, out_message_free);
		return;
	}
	self->sending = TRUE;
	outbox_send(self, message);
	out_message_free(message);
}

/* The message on its way finished (sent or failed): on to the next. */
static void
outbox_sent(
	MatrixVerificationRequest *self
){
	self->sending = FALSE;
	outbox_pump(self);
}

/* Sends one verification message of this flow to the other party, after
 * every message queued before it. */
static void
send_message(
	MatrixVerificationRequest *self,
	const gchar               *event_type,
	JsonObject                *content
){
	OutMessage *message;

	if (self->machine == NULL)
		return;
	message = g_new0(OutMessage, 1);
	message->event_type = g_strdup(event_type);
	/* a copy: callers wipe what they passed (a QR secret) once this
	 * returns, and the message may wait behind an earlier one */
	message->content = matrix_e2ee_json_deep_copy(content);
	g_queue_push_tail(&self->outbox, message);
	outbox_pump(self);
}

/* Cancels the flow with @code, telling the other side. */
static void
cancel_with(
	MatrixVerificationRequest *self,
	const gchar               *code,
	const gchar               *reason
){
	g_autoptr(JsonObject) content = NULL;

	if (is_final(self))
		return;
	content = json_object_new();
	json_object_set_string_member(content, "code", code);
	json_object_set_string_member(content, "reason", reason);
	send_message(self, "m.key.verification.cancel", content);
	g_free(self->cancel_code);
	self->cancel_code = g_strdup(code);
	g_free(self->cancel_reason);
	self->cancel_reason = g_strdup(reason);
	set_state(self, MATRIX_VERIFICATION_STATE_CANCELLED);
}

static gboolean
on_timeout(
	gpointer user_data
){
	MatrixVerificationRequest *self;

	self = MATRIX_VERIFICATION_REQUEST(user_data);
	self->timeout_source = 0;
	cancel_with(self, "m.timeout", "The verification timed out");
	return G_SOURCE_REMOVE;
}

/* The methods we offer in request and ready. */
static JsonArray *
our_methods(void)
{
	JsonArray *methods;

	methods = json_array_new();
	json_array_add_string_element(methods, SAS_METHOD);
	json_array_add_string_element(methods, QR_SHOW_METHOD);
	json_array_add_string_element(methods, QR_SCAN_METHOD);
	json_array_add_string_element(methods, RECIPROCATE);
	return methods;
}

static gboolean json_array_has_string(JsonObject *object, const gchar *member, const gchar *value);

/* Whether the other side offers a method we can complete. */
static gboolean
methods_usable(
	JsonObject *content
){
	return json_array_has_string(content, "methods", SAS_METHOD) ||
	       (json_array_has_string(content, "methods", RECIPROCATE) &&
	        (json_array_has_string(content, "methods", QR_SHOW_METHOD) ||
	         json_array_has_string(content, "methods", QR_SCAN_METHOD)));
}

/* Records which QR roles the other side offered. */
static void
note_their_methods(
	MatrixVerificationRequest *self,
	JsonObject                *content
){
	gboolean reciprocate;

	reciprocate = json_array_has_string(content, "methods", RECIPROCATE);
	self->their_can_scan = reciprocate && json_array_has_string(content, "methods", QR_SCAN_METHOD);
	self->their_can_show = reciprocate && json_array_has_string(content, "methods", QR_SHOW_METHOD);
}

/* ── Device ids ──────────────────────────────────────────────────────── */

/*
 * matrix_verification_device_id_is_valid:
 * @device_id: (nullable): a device id from the other side
 *
 * The device ids a verification flow accepts: 1 to
 * MATRIX_VERIFICATION_MAX_DEVICE_ID_LEN bytes, each printable ASCII other
 * than space (0x21 to 0x7E).  The spec calls device ids opaque, but every
 * server issues ids like this, and the id is shown to the user ("verify
 * device PHONE?"): a control character, an escape sequence, a newline or
 * a look-alike Unicode string could rewrite what a terminal or a decision
 * card prints.
 *
 * Returns: %TRUE if @device_id is acceptable
 */
gboolean
matrix_verification_device_id_is_valid(
	const gchar *device_id
){
	gsize i;

	if (device_id == NULL || *device_id == '\0')
		return FALSE;
	for (i = 0; device_id[i] != '\0'; i++)
	{
		guchar c;

		if (i >= MATRIX_VERIFICATION_MAX_DEVICE_ID_LEN)
			return FALSE;
		c = (guchar)device_id[i];
		if (c < 0x21 || c > 0x7e)
			return FALSE;
	}
	return TRUE;
}

/* ── Construction ────────────────────────────────────────────────────── */

/* Creates a flow; @started_ms is when the request was made. */
MatrixVerificationRequest *
matrix_verification_request_new_internal(
	MatrixCryptoMachine *machine,
	const gchar         *flow_id,
	const gchar         *room_id,
	const gchar         *other_user_id,
	const gchar         *other_device_id,
	gboolean             we_started,
	gint64               started_ms
){
	MatrixVerificationRequest *self;
	gint64 now;
	gint64 timeout;
	gint64 remaining;

	self = g_object_new(MATRIX_TYPE_VERIFICATION_REQUEST, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_context_of(G_OBJECT(machine)));
	self->machine = machine;
	self->flow_id = g_strdup(flow_id);
	self->room_id = g_strdup(room_id);
	self->other_user_id = g_strdup(other_user_id);
	self->other_device_id = g_strdup(other_device_id);
	self->we_started = we_started;

	/* Time out 10 minutes after the request was made. */
	now = g_get_real_time() / 1000;
	timeout = timeout_override_ms != 0 ? timeout_override_ms : MATRIX_VERIFICATION_TIMEOUT_MS;
	remaining = started_ms > 0 && started_ms <= now ? timeout - (now - started_ms) : timeout;
	if (remaining < 1)
		remaining = 1;
	self->timeout_source = matrix_timeout_add(matrix_context_of(G_OBJECT(self)), (guint)MIN(remaining, (gint64)G_MAXUINT), on_timeout, self);
	return self;
}

/* The machine is going away: forget it, stop timers. */
void
matrix_verification_request_detach_internal(
	MatrixVerificationRequest *self
){
	clear_timeout(self);
	self->machine = NULL;
}

/* Test hook: shortens the verification timeout (0 restores 10 min). */
void
matrix_verification_set_timeout_for_testing(
	guint ms
){
	timeout_override_ms = ms;
}

/* ── SAS computations ────────────────────────────────────────────────── */

static gboolean
json_array_has_string(
	JsonObject  *object,
	const gchar *member,
	const gchar *value
){
	JsonArray *array;
	guint i;

	array = matrix_json_get_array(object, member);
	for (i = 0; array != NULL && i < json_array_get_length(array) && i < 64; i++)
	{
		JsonNode *element;

		element = json_array_get_element(array, i);
		if (JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING &&
		    g_strcmp0(json_node_get_string(element), value) == 0)
			return TRUE;
	}
	return FALSE;
}

/* Who started (sent m.key.verification.start) and who accepted. */
static void
roles(
	MatrixVerificationRequest *self,
	const gchar              **starter_user,
	const gchar              **starter_device,
	const gchar              **starter_key,
	const gchar              **accepter_user,
	const gchar              **accepter_device,
	const gchar              **accepter_key,
	gchar                    **our_key
){
	*our_key = matrix_sas_get_public_key(self->sas);
	if (self->we_sent_start)
	{
		*starter_user = self->machine->user_id;
		*starter_device = self->machine->device_id;
		*starter_key = *our_key;
		*accepter_user = self->other_user_id;
		*accepter_device = self->other_device_id;
		*accepter_key = self->their_key;
	}
	else
	{
		*starter_user = self->other_user_id;
		*starter_device = self->other_device_id;
		*starter_key = self->their_key;
		*accepter_user = self->machine->user_id;
		*accepter_device = self->machine->device_id;
		*accepter_key = *our_key;
	}
}

/* Completes the key agreement and derives the SAS. */
static gboolean
derive_sas(
	MatrixVerificationRequest *self,
	GError                   **error
){
	const gchar *su;
	const gchar *sd;
	const gchar *sk;
	const gchar *au;
	const gchar *ad;
	const gchar *ak;
	g_autofree gchar *our_key = NULL;
	g_autofree gchar *info = NULL;

	if (!matrix_sas_set_their_public_key(self->sas, self->their_key, error))
		return FALSE;
	roles(self, &su, &sd, &sk, &au, &ad, &ak, &our_key);
	info = g_strdup_printf("MATRIX_KEY_VERIFICATION_SAS|%s|%s|%s|%s|%s|%s|%s", su, sd, sk, au, ad, ak,
	                       self->flow_id);
	if (!matrix_sas_get_emoji_indices(self->sas, info, self->emoji, error) ||
	    !matrix_sas_get_decimals(self->sas, info, self->decimals, error))
		return FALSE;
	self->sas_ready = TRUE;
	return TRUE;
}

/* The MAC info prefix: sender user/device, receiver user/device, flow. */
static gchar *
mac_info(
	const gchar *from_user,
	const gchar *from_device,
	const gchar *to_user,
	const gchar *to_device,
	const gchar *flow_id,
	const gchar *key_id
){
	return g_strconcat("MATRIX_KEY_VERIFICATION_MAC", from_user, from_device, to_user, to_device, flow_id, key_id,
	                   NULL);
}

static gint
compare_strings(
	gconstpointer a,
	gconstpointer b
){
	return strcmp(*(const gchar * const *)a, *(const gchar * const *)b);
}

/* Sends our m.key.verification.mac. */
static gboolean
send_mac(
	MatrixVerificationRequest *self,
	GError                   **error
){
	MatrixCryptoMachine *machine;
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(GPtrArray) ids = NULL;
	g_autofree gchar *joined = NULL;
	g_autofree gchar *keys_info = NULL;
	g_autofree gchar *keys_mac = NULL;
	g_autofree gchar *device_key_id = NULL;
	JsonObject *macs;
	MatrixUserIdentity *own;
	guint i;

	machine = self->machine;
	content = json_object_new();
	macs = json_object_new();
	json_object_set_object_member(content, "mac", macs);
	ids = g_ptr_array_new_with_free_func(g_free);

	/* Our device key, and our master key if we have an identity. */
	device_key_id = g_strconcat("ed25519:", machine->device_id, NULL);
	g_ptr_array_add(ids, g_strdup(device_key_id));
	own = matrix_crypto_machine_get_user_identity(machine, machine->user_id);
	if (own != NULL && own->master_key != NULL)
		g_ptr_array_add(ids, g_strconcat("ed25519:", own->master_key, NULL));
	for (i = 0; i < ids->len; i++)
	{
		const gchar *key_id;
		const gchar *key;
		g_autofree gchar *info = NULL;
		g_autofree gchar *mac = NULL;

		key_id = g_ptr_array_index(ids, i);
		key = strcmp(key_id, device_key_id) == 0 ? machine->ed25519 : key_id + 8;
		info = mac_info(machine->user_id, machine->device_id, self->other_user_id, self->other_device_id,
		                self->flow_id, key_id);
		mac = matrix_sas_calculate_mac(self->sas, key, info, error);
		if (mac == NULL)
			return FALSE;
		json_object_set_string_member(macs, key_id, mac);
	}
	g_ptr_array_sort(ids, compare_strings);
	g_ptr_array_add(ids, NULL);
	joined = g_strjoinv(",", (gchar **)ids->pdata);
	g_ptr_array_remove_index(ids, ids->len - 1);
	keys_info = mac_info(machine->user_id, machine->device_id, self->other_user_id, self->other_device_id,
	                     self->flow_id, "KEY_IDS");
	keys_mac = matrix_sas_calculate_mac(self->sas, joined, keys_info, error);
	if (keys_mac == NULL)
		return FALSE;
	json_object_set_string_member(content, "keys", keys_mac);
	send_message(self, "m.key.verification.mac", content);
	self->mac_sent = TRUE;
	return TRUE;
}

/* Marks what the verified MAC vouched for, then sends done. */
static void
mark_verified(
	MatrixVerificationRequest *self,
	gboolean                   device_ok,
	const gchar               *verified_master
){
	MatrixCryptoMachine *machine;
	g_autoptr(JsonObject) done = NULL;
	MatrixUserDevices *user;

	machine = self->machine;
	user = matrix_crypto_machine_lookup_user_internal(machine, self->other_user_id);
	if (device_ok)
		matrix_crypto_machine_set_device_local_trust(machine, self->other_user_id, self->other_device_id,
		                                             MATRIX_DEVICE_LOCAL_TRUST_VERIFIED, NULL);
	if (verified_master != NULL && user != NULL && user->identity != NULL)
	{
		if (g_strcmp0(self->other_user_id, machine->user_id) == 0)
		{
			/* Self-verification: this device now trusts our identity. */
			g_free(user->identity->verified_master);
			user->identity->verified_master = g_strdup(verified_master);
			matrix_crypto_machine_save_user_internal(machine, user);
			matrix_crypto_machine_recompute_trust_internal(machine);
		}
		else
			matrix_crypto_machine_verify_user_async(machine, self->other_user_id, NULL, NULL, NULL);
	}
	/* The user matched our own other session: we sign it, now or when the
	 * key is here.  A session that does not trust the identity yet vouches
	 * for its device key alone, so this must not wait for a master key. */
	if (device_ok && g_strcmp0(self->other_user_id, machine->user_id) == 0)
		matrix_crypto_machine_vouch_for_session_internal(machine, self->other_device_id);
	matrix_crypto_machine_emit_devices_changed_internal(machine, self->other_user_id);
	done = json_object_new();
	send_message(self, "m.key.verification.done", done);
	self->done_sent = TRUE;
	if (self->done_received)
		set_state(self, MATRIX_VERIFICATION_STATE_DONE);
}

/* Verifies the other side's MAC (only after the user confirmed);
 * cancels and returns FALSE on any mismatch. */
static gboolean
verify_their_mac(
	MatrixVerificationRequest *self,
	gboolean                  *device_verified,
	const gchar              **master_verified
){
	MatrixCryptoMachine *machine;
	MatrixDevice *device;
	MatrixUserIdentity *identity;
	JsonObject *macs;
	JsonObjectIter iter;
	const gchar *key_id;
	JsonNode *value;
	g_autoptr(GPtrArray) ids = NULL;
	g_autofree gchar *joined = NULL;
	g_autofree gchar *keys_info = NULL;
	g_autofree gchar *device_key_id = NULL;
	const gchar *keys_mac;
	const gchar *verified_master;
	gboolean device_ok;

	machine = self->machine;
	macs = matrix_json_get_object(self->their_mac, "mac");
	keys_mac = matrix_json_object_get_string(self->their_mac, "keys");
	if (macs == NULL || keys_mac == NULL || json_object_get_size(macs) == 0 || json_object_get_size(macs) > 16)
	{
		cancel_with(self, "m.invalid_message", "Malformed MAC message");
		return FALSE;
	}

	/* 1. The MAC over the sorted key id list. */
	ids = g_ptr_array_new();
	json_object_iter_init(&iter, macs);
	while (json_object_iter_next(&iter, &key_id, &value))
		g_ptr_array_add(ids, (gpointer)key_id);
	g_ptr_array_sort(ids, compare_strings);
	g_ptr_array_add(ids, NULL);
	joined = g_strjoinv(",", (gchar **)ids->pdata);
	keys_info = mac_info(self->other_user_id, self->other_device_id, machine->user_id, machine->device_id,
	                     self->flow_id, "KEY_IDS");
	if (!matrix_sas_verify_mac(self->sas, joined, keys_info, keys_mac, NULL))
	{
		cancel_with(self, "m.key_mismatch", "The key list MAC does not match");
		return FALSE;
	}

	/* 2. Each key we know for its id. */
	device = matrix_crypto_machine_get_device(machine, self->other_user_id, self->other_device_id);
	identity = matrix_crypto_machine_get_user_identity(machine, self->other_user_id);
	device_key_id = g_strconcat("ed25519:", self->other_device_id, NULL);
	device_ok = FALSE;
	verified_master = NULL;
	json_object_iter_init(&iter, macs);
	while (json_object_iter_next(&iter, &key_id, &value))
	{
		g_autofree gchar *info = NULL;
		const gchar *key;
		const gchar *mac;
		gboolean is_master;

		if (!JSON_NODE_HOLDS_VALUE(value) || json_node_get_value_type(value) != G_TYPE_STRING)
		{
			cancel_with(self, "m.invalid_message", "Malformed MAC message");
			return FALSE;
		}
		mac = json_node_get_string(value);
		is_master = FALSE;
		if (strcmp(key_id, device_key_id) == 0)
			key = device != NULL ? device->ed25519 : NULL;
		else if (identity != NULL && identity->master_key != NULL && g_str_has_prefix(key_id, "ed25519:") &&
		         strcmp(key_id + 8, identity->master_key) == 0)
		{
			key = identity->master_key;
			is_master = TRUE;
		}
		else
			continue;   /* a key we do not know: ignored, per spec */
		if (key == NULL)
			continue;
		info = mac_info(self->other_user_id, self->other_device_id, machine->user_id, machine->device_id,
		                self->flow_id, key_id);
		if (!matrix_sas_verify_mac(self->sas, key, info, mac, NULL))
		{
			cancel_with(self, "m.key_mismatch", "A key MAC does not match");
			return FALSE;
		}
		if (is_master)
			verified_master = identity->master_key;
		else
			device_ok = TRUE;
	}
	if (!device_ok)
	{
		/* Without the device's own key nothing is proven. */
		cancel_with(self, "m.key_mismatch", "The other device's key was not verified");
		return FALSE;
	}
	self->their_mac_ok = TRUE;
	*device_verified = device_ok;
	*master_verified = verified_master;
	return TRUE;
}

/* ── Handling messages ───────────────────────────────────────────────── */

/* Builds and sends our m.key.verification.start. */
static gboolean
send_start(
	MatrixVerificationRequest *self,
	GError                   **error
){
	g_autoptr(JsonObject) content = NULL;
	g_autoptr(JsonObject) canonical_copy = NULL;
	JsonArray *array;

	self->sas = matrix_crypto_provider_create_sas(self->machine->provider, error);
	if (self->sas == NULL)
		return FALSE;
	content = json_object_new();
	json_object_set_string_member(content, "from_device", self->machine->device_id);
	json_object_set_string_member(content, "method", SAS_METHOD);
	array = json_array_new();
	json_array_add_string_element(array, KEY_AGREEMENT);
	json_object_set_array_member(content, "key_agreement_protocols", array);
	array = json_array_new();
	json_array_add_string_element(array, HASH_METHOD);
	json_object_set_array_member(content, "hashes", array);
	array = json_array_new();
	json_array_add_string_element(array, MAC_METHOD);
	json_object_set_array_member(content, "message_authentication_codes", array);
	array = json_array_new();
	json_array_add_string_element(array, "decimal");
	json_array_add_string_element(array, "emoji");
	json_object_set_array_member(content, "short_authentication_string", array);

	/* The commitment covers the start content as the other side sees
	 * it, flow reference included. */
	if (self->room_id != NULL)
	{
		JsonObject *relates;

		relates = json_object_new();
		json_object_set_string_member(relates, "rel_type", "m.reference");
		json_object_set_string_member(relates, "event_id", self->flow_id);
		json_object_set_object_member(content, "m.relates_to", relates);
	}
	else
		json_object_set_string_member(content, "transaction_id", self->flow_id);
	self->start_canonical = matrix_canonical_json_encode_object(content, error);
	if (self->start_canonical == NULL)
		return FALSE;
	self->we_sent_start = TRUE;
	self->emoji_allowed = TRUE;
	if (self->room_id != NULL)
		json_object_remove_member(content, "m.relates_to");
	send_message(self, "m.key.verification.start", content);
	set_state(self, MATRIX_VERIFICATION_STATE_STARTED);
	return TRUE;
}

/* Their start: accept it with our commitment. */
static void
handle_start(
	MatrixVerificationRequest *self,
	JsonObject                *content
){
	g_autoptr(GError) error = NULL;
	g_autoptr(JsonObject) accept = NULL;
	g_autofree gchar *our_key = NULL;
	g_autofree gchar *canonical = NULL;
	g_autofree gchar *commitment_input = NULL;
	g_autofree gchar *commitment = NULL;
	guint8 digest[MATRIX_SYM_SHA256_LEN];
	JsonArray *sas_methods;

	if (self->state != MATRIX_VERIFICATION_STATE_READY &&
	    !(self->state == MATRIX_VERIFICATION_STATE_STARTED && self->we_sent_start))
	{
		cancel_with(self, "m.unexpected_message", "Unexpected start");
		return;
	}
	if (g_strcmp0(matrix_json_object_get_string(content, "method"), SAS_METHOD) != 0 ||
	    !json_array_has_string(content, "key_agreement_protocols", KEY_AGREEMENT) ||
	    !json_array_has_string(content, "hashes", HASH_METHOD) ||
	    !json_array_has_string(content, "message_authentication_codes", MAC_METHOD) ||
	    !json_array_has_string(content, "short_authentication_string", "decimal"))
	{
		cancel_with(self, "m.unknown_method", "Unsupported verification method");
		return;
	}

	/* Both started: the lexicographically smaller user/device wins. */
	if (self->we_sent_start)
	{
		gint order;

		order = g_strcmp0(self->machine->user_id, self->other_user_id);
		if (order == 0)
			order = g_strcmp0(self->machine->device_id, self->other_device_id);
		if (order < 0)
			return;   /* ours stands; theirs is ignored */
		self->we_sent_start = FALSE;
		g_clear_pointer(&self->start_canonical, g_free);
		g_clear_object(&self->sas);
	}

	self->sas = matrix_crypto_provider_create_sas(self->machine->provider, &error);
	canonical = self->sas != NULL ? matrix_canonical_json_encode_object(content, &error) : NULL;
	if (canonical == NULL)
	{
		cancel_with(self, "m.invalid_message", "Malformed start");
		return;
	}
	self->emoji_allowed = json_array_has_string(content, "short_authentication_string", "emoji");

	/* commitment = base64(sha256(our public key || canonical(start))). */
	our_key = matrix_sas_get_public_key(self->sas);
	commitment_input = g_strconcat(our_key, canonical, NULL);
	matrix_sym_sha256(commitment_input, strlen(commitment_input), digest);
	commitment = matrix_unpadded_base64_encode(digest, sizeof(digest));

	accept = json_object_new();
	json_object_set_string_member(accept, "method", SAS_METHOD);
	json_object_set_string_member(accept, "key_agreement_protocol", KEY_AGREEMENT);
	json_object_set_string_member(accept, "hash", HASH_METHOD);
	json_object_set_string_member(accept, "message_authentication_code", MAC_METHOD);
	sas_methods = json_array_new();
	json_array_add_string_element(sas_methods, "decimal");
	if (self->emoji_allowed)
		json_array_add_string_element(sas_methods, "emoji");
	json_object_set_array_member(accept, "short_authentication_string", sas_methods);
	json_object_set_string_member(accept, "commitment", commitment);
	send_message(self, "m.key.verification.accept", accept);
	set_state(self, MATRIX_VERIFICATION_STATE_STARTED);
}

/* Their accept (we started): remember the commitment, send our key. */
static void
handle_accept(
	MatrixVerificationRequest *self,
	JsonObject                *content
){
	g_autoptr(JsonObject) key = NULL;
	g_autofree gchar *ours = NULL;
	const gchar *commitment;

	if (self->state != MATRIX_VERIFICATION_STATE_STARTED || !self->we_sent_start || self->their_commitment != NULL)
	{
		cancel_with(self, "m.unexpected_message", "Unexpected accept");
		return;
	}
	commitment = matrix_json_object_get_string(content, "commitment");
	if (g_strcmp0(matrix_json_object_get_string(content, "key_agreement_protocol"), KEY_AGREEMENT) != 0 ||
	    g_strcmp0(matrix_json_object_get_string(content, "hash"), HASH_METHOD) != 0 ||
	    g_strcmp0(matrix_json_object_get_string(content, "message_authentication_code"), MAC_METHOD) != 0 ||
	    !json_array_has_string(content, "short_authentication_string", "decimal"))
	{
		cancel_with(self, "m.unknown_method", "The accepted method was not offered");
		return;
	}
	if (commitment == NULL || strlen(commitment) != 43)
	{
		cancel_with(self, "m.invalid_message", "Malformed accept");
		return;
	}
	self->emoji_allowed = json_array_has_string(content, "short_authentication_string", "emoji");
	self->their_commitment = g_strdup(commitment);
	ours = matrix_sas_get_public_key(self->sas);
	key = json_object_new();
	json_object_set_string_member(key, "key", ours);
	send_message(self, "m.key.verification.key", key);
	self->key_sent = TRUE;
}

/* Their key. */
static void
handle_key(
	MatrixVerificationRequest *self,
	JsonObject                *content
){
	g_autoptr(GError) error = NULL;
	const gchar *their_key;

	their_key = matrix_json_object_get_string(content, "key");
	if (self->state != MATRIX_VERIFICATION_STATE_STARTED || self->their_key != NULL || self->sas == NULL ||
	    (self->we_sent_start && !self->key_sent))
	{
		cancel_with(self, "m.unexpected_message", "Unexpected key");
		return;
	}
	if (their_key == NULL || strlen(their_key) != 43)
	{
		cancel_with(self, "m.invalid_message", "Malformed key");
		return;
	}

	if (self->we_sent_start)
	{
		g_autofree gchar *input = NULL;
		g_autofree gchar *expected = NULL;
		guint8 digest[MATRIX_SYM_SHA256_LEN];

		/* The accepter committed to this key before seeing ours. */
		input = g_strconcat(their_key, self->start_canonical, NULL);
		matrix_sym_sha256(input, strlen(input), digest);
		expected = matrix_unpadded_base64_encode(digest, sizeof(digest));
		if (!matrix_secure_equal(expected, self->their_commitment, strlen(expected) + 1))
		{
			cancel_with(self, "m.mismatched_commitment", "The key does not match the commitment");
			return;
		}
	}
	else
	{
		g_autoptr(JsonObject) key = NULL;
		g_autofree gchar *ours = NULL;

		ours = matrix_sas_get_public_key(self->sas);
		key = json_object_new();
		json_object_set_string_member(key, "key", ours);
		send_message(self, "m.key.verification.key", key);
		self->key_sent = TRUE;
	}
	self->their_key = g_strdup(their_key);
	if (!derive_sas(self, &error))
	{
		cancel_with(self, "m.invalid_message", "Key agreement failed");
		return;
	}
	set_state(self, MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED);
}

/* Their MAC: held until the user confirmed. */
static void
handle_mac(
	MatrixVerificationRequest *self,
	JsonObject                *content
){
	if ((self->state != MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED &&
	     self->state != MATRIX_VERIFICATION_STATE_CONFIRMED) || self->their_mac != NULL)
	{
		cancel_with(self, "m.unexpected_message", "Unexpected MAC");
		return;
	}
	self->their_mac = matrix_e2ee_json_deep_copy(content);
	if (self->state == MATRIX_VERIFICATION_STATE_CONFIRMED)
	{
		gboolean device_ok;
		const gchar *master;

		if (verify_their_mac(self, &device_ok, &master))
			mark_verified(self, device_ok, master);
	}
}

static void qr_scanner_done(MatrixVerificationRequest *self);

static void
handle_done(
	MatrixVerificationRequest *self
){
	/* QR: the scanner learns the shower confirmed; the shower that
	 * already confirmed learns the scanner finished. */
	if (self->scanned != NULL && self->state == MATRIX_VERIFICATION_STATE_STARTED && !self->done_received)
	{
		self->done_received = TRUE;
		qr_scanner_done(self);
		return;
	}
	if (self->shown != NULL && self->reciprocated && !self->done_received)
	{
		self->done_received = TRUE;
		if (self->done_sent)
			set_state(self, MATRIX_VERIFICATION_STATE_DONE);
		return;
	}
	if (self->state != MATRIX_VERIFICATION_STATE_CONFIRMED && self->state != MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED)
	{
		cancel_with(self, "m.unexpected_message", "Unexpected done");
		return;
	}
	self->done_received = TRUE;
	if (self->done_sent && self->their_mac_ok)
		set_state(self, MATRIX_VERIFICATION_STATE_DONE);
}

/* ── QR codes ────────────────────────────────────────────────────────── */

/* Our own identity record, or NULL. */
static MatrixUserIdentity *
own_identity(
	MatrixVerificationRequest *self
){
	return matrix_crypto_machine_get_user_identity(self->machine, self->machine->user_id);
}

/* Builds the code we show for this flow (once). */
static MatrixQrCode *
build_shown_code(
	MatrixVerificationRequest *self,
	GError                   **error
){
	MatrixCryptoMachine *machine;
	MatrixUserIdentity *mine;
	MatrixQrCodeMode mode;
	const gchar *first;
	const gchar *second;
	guint8 raw[QR_SECRET_LEN];
	g_autoptr(GBytes) secret = NULL;

	machine = self->machine;
	mine = own_identity(self);
	first = NULL;
	second = NULL;
	if (g_strcmp0(self->other_user_id, machine->user_id) != 0)
	{
		MatrixUserIdentity *theirs;

		/* 0x00: our master key, and what we believe is theirs. */
		theirs = matrix_crypto_machine_get_user_identity(machine, self->other_user_id);
		mode = MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER;
		first = mine != NULL ? mine->master_key : NULL;
		second = theirs != NULL ? theirs->master_key : NULL;
	}
	else
	{
		MatrixDevice *device;

		device = matrix_crypto_machine_get_device(machine, self->other_user_id, self->other_device_id);
		if (matrix_crypto_machine_own_identity_trusted_internal(machine))
		{
			/* 0x01: the master key we trust, and the other device's key. */
			mode = MATRIX_QR_CODE_MODE_SELF_VERIFY_TRUSTED;
			first = mine != NULL ? mine->master_key : NULL;
			second = device != NULL ? device->ed25519 : NULL;
		}
		else
		{
			/* 0x02: our device key, and the master key we do not trust yet. */
			mode = MATRIX_QR_CODE_MODE_SELF_VERIFY_UNTRUSTED;
			first = machine->ed25519;
			second = mine != NULL ? mine->master_key : NULL;
		}
	}
	if (first == NULL || second == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY,
		                    "The keys a QR code needs are not known (cross-signing set up on both sides?)");
		return NULL;
	}
	if (!matrix_secure_random(raw, sizeof(raw), error))
		return NULL;
	secret = matrix_secure_bytes_new(raw, sizeof(raw));
	matrix_secure_wipe(raw, sizeof(raw));
	return matrix_qr_code_new(mode, self->flow_id, first, second, secret, error);
}

/**
 * matrix_verification_request_can_show_qr_code:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: %TRUE if the request is ready and the other side can scan a
 *   code we show
 */
gboolean
matrix_verification_request_can_show_qr_code(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	return self->state == MATRIX_VERIFICATION_STATE_READY && self->their_can_scan && self->machine != NULL;
}

/**
 * matrix_verification_request_can_scan_qr_code:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: %TRUE if the request is ready and the other side can show a
 *   code for us to scan
 */
gboolean
matrix_verification_request_can_scan_qr_code(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	return self->state == MATRIX_VERIFICATION_STATE_READY && self->their_can_show && self->machine != NULL;
}

/**
 * matrix_verification_request_get_qr_code:
 * @self: a #MatrixVerificationRequest
 * @error: return location for a #GError
 *
 * The QR payload to show for this flow (`m.qr_code.show.v1`): mode 0x00
 * when verifying another user, 0x01 when verifying our own device while
 * this device trusts our master key, 0x02 when it does not.  The code is
 * created once per flow with a fresh 16-byte secret; render
 * matrix_qr_code_encode() with any QR library.  When the other device
 * scans it, the state becomes %MATRIX_VERIFICATION_STATE_RECIPROCATED.
 *
 * Returns: (transfer full) (nullable): the code, or %NULL
 */
MatrixQrCode *
matrix_verification_request_get_qr_code(
	MatrixVerificationRequest *self,
	GError                   **error
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (self->shown == NULL)
	{
		if (!matrix_verification_request_can_show_qr_code(self))
		{
			g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
			                    "The other device cannot scan a QR code in this state");
			return NULL;
		}
		self->shown = build_shown_code(self, error);
		if (self->shown == NULL)
			return NULL;
	}
	return matrix_qr_code_copy(self->shown);
}

/* Checks a scanned code against what we know; NULL code on success. */
static const gchar *
check_scanned(
	MatrixVerificationRequest *self,
	MatrixQrCode              *code
){
	MatrixCryptoMachine *machine;
	MatrixUserIdentity *mine;
	const gchar *first;
	const gchar *second;
	gboolean other_user;

	machine = self->machine;
	mine = own_identity(self);
	first = matrix_qr_code_get_first_key(code);
	second = matrix_qr_code_get_second_key(code);
	other_user = g_strcmp0(self->other_user_id, machine->user_id) != 0;

	switch (matrix_qr_code_get_mode(code))
	{
	case MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER:
	{
		MatrixUserIdentity *theirs;

		/* Their master key as we know it; ours as they believe it. */
		theirs = matrix_crypto_machine_get_user_identity(machine, self->other_user_id);
		if (!other_user || theirs == NULL || theirs->master_key == NULL || mine == NULL || mine->master_key == NULL ||
		    strcmp(first, theirs->master_key) != 0 || strcmp(second, mine->master_key) != 0)
			return "m.key_mismatch";
		return NULL;
	}
	case MATRIX_QR_CODE_MODE_SELF_VERIFY_TRUSTED:
		/* Our master key (as published), and this very device. */
		if (other_user || mine == NULL || mine->master_key == NULL || strcmp(first, mine->master_key) != 0 ||
		    strcmp(second, machine->ed25519) != 0)
			return "m.key_mismatch";
		return NULL;
	case MATRIX_QR_CODE_MODE_SELF_VERIFY_UNTRUSTED:
	{
		MatrixDevice *device;

		/* The shower's device key, and the master key we must trust. */
		device = matrix_crypto_machine_get_device(machine, self->other_user_id, self->other_device_id);
		if (other_user || device == NULL || mine == NULL || mine->master_key == NULL ||
		    !matrix_crypto_machine_own_identity_trusted_internal(machine) ||
		    strcmp(first, device->ed25519) != 0 || strcmp(second, mine->master_key) != 0)
			return "m.key_mismatch";
		return NULL;
	}
	default:
		return "m.key_mismatch";
	}
}

/**
 * matrix_verification_request_scan_qr_code:
 * @self: a #MatrixVerificationRequest
 * @data: the bytes read from the other device's QR code
 * @error: return location for a #GError
 *
 * Scans the other device's code (`m.qr_code.scan.v1`).  The code must be
 * for this very flow (else the flow is cancelled with
 * `m.unknown_transaction`), carry the mode for this kind of verification
 * and exactly the keys we know (else `m.key_mismatch`).  On success the
 * shared secret goes back in `m.key.verification.start` with method
 * `m.reciprocate.v1`; the keys the code vouches for are marked verified
 * once the other device confirms with `m.key.verification.done`.
 *
 * Returns: %TRUE if the code was accepted
 */
gboolean
matrix_verification_request_scan_qr_code(
	MatrixVerificationRequest *self,
	GBytes                    *data,
	GError                   **error
){
	g_autoptr(MatrixQrCode) code = NULL;
	g_autoptr(JsonObject) start = NULL;
	const gchar *cancel_code;
	GBytes *secret;
	gchar *encoded;

	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (!matrix_verification_request_can_scan_qr_code(self))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "The other device cannot show a QR code in this state");
		return FALSE;
	}
	code = matrix_qr_code_parse(data, error);
	if (code == NULL)
	{
		cancel_with(self, "m.invalid_message", "Unreadable QR code");
		return FALSE;
	}

	/* 1. This flow, not a stale or replayed one. */
	if (strcmp(matrix_qr_code_get_flow_id(code), self->flow_id) != 0)
	{
		cancel_with(self, "m.unknown_transaction", "The QR code belongs to another verification");
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED, "The QR code is for another verification");
		return FALSE;
	}

	/* 2. Exactly the keys we know. */
	cancel_code = check_scanned(self, code);
	if (cancel_code != NULL)
	{
		cancel_with(self, cancel_code, "The QR code does not show the expected keys");
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED, "The QR code shows unexpected keys");
		return FALSE;
	}

	/* 3. Send the secret back. */
	secret = matrix_qr_code_get_shared_secret(code);
	encoded = matrix_unpadded_base64_encode(g_bytes_get_data(secret, NULL), g_bytes_get_size(secret));
	start = json_object_new();
	json_object_set_string_member(start, "from_device", self->machine->device_id);
	json_object_set_string_member(start, "method", RECIPROCATE);
	json_object_set_string_member(start, "secret", encoded);
	matrix_secure_free_string(encoded);
	send_message(self, "m.key.verification.start", start);
	matrix_e2ee_json_wipe_object(start);
	self->scanned = g_steal_pointer(&code);
	set_state(self, MATRIX_VERIFICATION_STATE_STARTED);
	return TRUE;
}

/* The shower receives the secret back. */
static void
handle_reciprocate(
	MatrixVerificationRequest *self,
	JsonObject                *content
){
	g_autofree guint8 *secret = NULL;
	GBytes *expected;
	gsize len;

	if (self->state != MATRIX_VERIFICATION_STATE_READY || self->shown == NULL)
	{
		cancel_with(self, "m.unexpected_message", "Unexpected reciprocation");
		return;
	}
	secret = matrix_unpadded_base64_decode(matrix_json_object_get_string(content, "secret"), 64, &len, NULL);
	expected = matrix_qr_code_get_shared_secret(self->shown);
	if (secret == NULL || len != g_bytes_get_size(expected) ||
	    !matrix_secure_equal(secret, g_bytes_get_data(expected, NULL), len))
	{
		if (secret != NULL)
			matrix_secure_wipe(secret, len);
		cancel_with(self, "m.key_mismatch", "The QR code secret does not match");
		return;
	}
	matrix_secure_wipe(secret, len);
	self->reciprocated = TRUE;
	set_state(self, MATRIX_VERIFICATION_STATE_RECIPROCATED);
}

/* Marks what a QR code vouched for: @trusted_key is the key the code
 * proved, interpreted per @mode and whether we showed or scanned. */
static void
qr_mark(
	MatrixVerificationRequest *self,
	MatrixQrCodeMode           mode,
	gboolean                   shower
){
	MatrixCryptoMachine *machine;
	MatrixUserDevices *own;
	MatrixQrCode *code;
	const gchar *key;

	machine = self->machine;
	code = shower ? self->shown : self->scanned;
	/* The shower learns about its second key, the scanner its first. */
	key = shower ? matrix_qr_code_get_second_key(code) : matrix_qr_code_get_first_key(code);
	own = matrix_crypto_machine_lookup_user_internal(machine, machine->user_id);

	if (mode == MATRIX_QR_CODE_MODE_VERIFY_OTHER_USER)
	{
		MatrixUserIdentity *theirs;

		/* Their master key, if it is still the one in the code. */
		theirs = matrix_crypto_machine_get_user_identity(machine, self->other_user_id);
		if (theirs != NULL && g_strcmp0(theirs->master_key, key) == 0)
			matrix_crypto_machine_verify_user_async(machine, self->other_user_id, NULL, NULL, NULL);
	}
	else if ((mode == MATRIX_QR_CODE_MODE_SELF_VERIFY_TRUSTED && shower) ||
	         (mode == MATRIX_QR_CODE_MODE_SELF_VERIFY_UNTRUSTED && !shower))
	{
		MatrixDevice *device;

		/* The other device's key; vouch for it with our self-signing key. */
		device = matrix_crypto_machine_get_device(machine, self->other_user_id, self->other_device_id);
		if (device != NULL && g_strcmp0(device->ed25519, key) == 0)
		{
			matrix_crypto_machine_set_device_local_trust(machine, self->other_user_id, self->other_device_id,
			                                             MATRIX_DEVICE_LOCAL_TRUST_VERIFIED, NULL);
			matrix_crypto_machine_vouch_for_session_internal(machine, self->other_device_id);
		}
	}
	else if (own != NULL && own->identity != NULL && g_strcmp0(own->identity->master_key, key) == 0)
	{
		/* Our master key: this device trusts it from now on. */
		g_free(own->identity->verified_master);
		own->identity->verified_master = g_strdup(key);
		matrix_crypto_machine_save_user_internal(machine, own);
		matrix_crypto_machine_recompute_trust_internal(machine);
	}
	matrix_crypto_machine_emit_devices_changed_internal(machine, self->other_user_id);
}

/* The scanner: the shower confirmed; mark and finish. */
static void
qr_scanner_done(
	MatrixVerificationRequest *self
){
	g_autoptr(JsonObject) done = NULL;

	qr_mark(self, matrix_qr_code_get_mode(self->scanned), FALSE);
	done = json_object_new();
	send_message(self, "m.key.verification.done", done);
	self->done_sent = TRUE;
	set_state(self, MATRIX_VERIFICATION_STATE_DONE);
}

/**
 * matrix_verification_request_confirm_reciprocation:
 * @self: a #MatrixVerificationRequest
 * @error: return location for a #GError
 *
 * The user confirmed that the other device scanned our QR code (state
 * %MATRIX_VERIFICATION_STATE_RECIPROCATED): marks what the code proved
 * and sends `m.key.verification.done`.  To deny, call
 * matrix_verification_request_cancel().
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_verification_request_confirm_reciprocation(
	MatrixVerificationRequest *self,
	GError                   **error
){
	g_autoptr(JsonObject) done = NULL;

	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (self->state != MATRIX_VERIFICATION_STATE_RECIPROCATED || self->shown == NULL || self->machine == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Nothing to confirm");
		return FALSE;
	}
	qr_mark(self, matrix_qr_code_get_mode(self->shown), TRUE);
	done = json_object_new();
	send_message(self, "m.key.verification.done", done);
	self->done_sent = TRUE;
	if (self->done_received)
		set_state(self, MATRIX_VERIFICATION_STATE_DONE);
	return TRUE;
}

/*
 * The default dropped a plaintext step of the peer: mark the flow (once:
 * the property, one log line) so a UI can say why it will not finish.
 * Not a cancel: the homeserver can send plaintext too.  A flow that is
 * already bound is not marked: its device talks Olm or Megolm, so a
 * plaintext step there is an injection, and telling the operator to turn
 * verification-allow-plaintext on would only reopen it to that injection.
 */
static void
note_plaintext_refused(
	MatrixVerificationRequest *self,
	const gchar               *from_device
){
	g_autofree gchar *user = NULL;
	g_autofree gchar *device = NULL;
	const gchar *named;

	if (self->plaintext_refused || self->bound)
		return;
	self->plaintext_refused = TRUE;
	named = self->other_device_id != NULL ? self->other_device_id : from_device;
	user = g_strescape(self->other_user_id != NULL ? self->other_user_id : "", NULL);
	device = g_strescape(named != NULL ? named : "?", NULL);
	g_message("E2EE: %s (device %s) is verifying in plaintext and verification-allow-plaintext is off: "
	          "its messages are dropped; verify in an encrypted room, or turn the property on", user, device);
	g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_PLAINTEXT_REFUSED]);
}

/*
 * Whether a message of the flow comes from the flow's device: the
 * device binding.  @from_device is what the content claims (ready and
 * start carry it; the others usually do not), @sender_device the device
 * Olm or Megolm bound the message to (%NULL: plaintext).  Before the flow
 * knows the other device (our in-room request, until the ready) only the
 * two must agree.  Plaintext stays accepted (the spec allows it and
 * Element sends it), unless this flow already had a bound message: then
 * a plaintext one is an injection.
 */
static gboolean
from_flow_device(
	MatrixVerificationRequest *self,
	const gchar               *from_device,
	const gchar               *sender_device
){
	if (from_device != NULL && sender_device != NULL && strcmp(from_device, sender_device) != 0)
		return FALSE;
	if (self->other_device_id == NULL)
		return TRUE;
	if (from_device != NULL && strcmp(from_device, self->other_device_id) != 0)
		return FALSE;
	if (sender_device != NULL && strcmp(sender_device, self->other_device_id) != 0)
		return FALSE;
	if (sender_device == NULL && self->bound)
		return FALSE;
	return TRUE;
}

/* Routes one message of an existing flow. */
static void
dispatch(
	MatrixVerificationRequest *self,
	const gchar               *sender,
	const gchar               *sender_device,
	const gchar               *event_type,
	JsonObject                *content
){
	const gchar *from_device;
	gboolean is_cancel;

	/* Another user: dropped, never a reason to cancel (anybody in the
	 * room can relate an event to an in-room flow). */
	if (is_final(self) || self->machine == NULL || g_strcmp0(sender, self->other_user_id) != 0)
		return;
	from_device = matrix_json_object_get_string(content, "from_device");
	is_cancel = strcmp(event_type, "m.key.verification.cancel") == 0;

	/* Unauthenticated (plaintext to-device, unencrypted room): nothing
	 * proves which device sent it, so by default only a cancel gets
	 * through.  Dropped, not cancelled: the homeserver could send it. */
	if (sender_device == NULL && !is_cancel && !self->machine->verification_allow_plaintext)
	{
		g_debug("E2EE: dropped an unauthenticated %s for flow %s (verification-allow-plaintext is off)",
		        event_type, self->flow_id);
		if (strcmp(event_type, "m.key.verification.done") != 0)
			note_plaintext_refused(self, from_device);
		return;
	}

	/* The device binding: a message from another device of the user (or
	 * one the homeserver made up) never reaches the state machine, and
	 * never cancels the flow either: only the flow's own device can. */
	if (!from_flow_device(self, from_device, sender_device))
	{
		g_debug("E2EE: dropped %s for flow %s: not from the flow's device", event_type, self->flow_id);
		return;
	}
	if (sender_device != NULL && !self->bound)
	{
		self->bound = TRUE;
		/* An authenticated message from the flow's device: an earlier
		 * plaintext step was not this device (or the homeserver held its
		 * real one back), so the flow no longer says "refused plaintext"
		 * and a later end keeps its real code. */
		if (self->plaintext_refused)
		{
			self->plaintext_refused = FALSE;
			g_object_notify_by_pspec(G_OBJECT(self), properties[PROP_PLAINTEXT_REFUSED]);
		}
	}

	if (is_cancel)
	{
		const gchar *code;
		const gchar *reason;

		code = matrix_json_object_get_string(content, "code");
		reason = matrix_json_object_get_string(content, "reason");
		g_free(self->cancel_code);
		self->cancel_code = code != NULL ? matrix_sanitize_server_text(code) : g_strdup("m.user");
		g_free(self->cancel_reason);
		self->cancel_reason = reason != NULL ? matrix_sanitize_server_text(reason) : NULL;
		set_state(self, MATRIX_VERIFICATION_STATE_CANCELLED);
		return;
	}
	if (strcmp(event_type, "m.key.verification.ready") == 0)
	{
		if (!self->we_started || self->state != MATRIX_VERIFICATION_STATE_REQUESTED || from_device == NULL ||
		    !methods_usable(content))
		{
			cancel_with(self, "m.unexpected_message", "Unexpected ready");
			return;
		}
		if (!matrix_verification_device_id_is_valid(from_device))
		{
			cancel_with(self, "m.invalid_message", "Malformed device id");
			return;
		}
		/* from_flow_device() already refused another device */
		if (self->other_device_id == NULL)
			self->other_device_id = g_strdup(from_device);
		note_their_methods(self, content);
		set_state(self, MATRIX_VERIFICATION_STATE_READY);
		return;
	}
	if (strcmp(event_type, "m.key.verification.start") == 0)
	{
		if (from_device == NULL || g_strcmp0(from_device, self->other_device_id) != 0)
		{
			cancel_with(self, "m.user_mismatch", "Start from another device");
			return;
		}
		if (g_strcmp0(matrix_json_object_get_string(content, "method"), RECIPROCATE) == 0)
			handle_reciprocate(self, content);
		else
			handle_start(self, content);
		return;
	}
	if (strcmp(event_type, "m.key.verification.accept") == 0)
		handle_accept(self, content);
	else if (strcmp(event_type, "m.key.verification.key") == 0)
		handle_key(self, content);
	else if (strcmp(event_type, "m.key.verification.mac") == 0)
		handle_mac(self, content);
	else if (strcmp(event_type, "m.key.verification.done") == 0)
		handle_done(self);
	else
		cancel_with(self, "m.unexpected_message", "Unknown verification message");
}

/*
 * Takes ended flows out of the machine's table.
 *
 * A flow went into the table when it began and nothing ever took it
 * out, so every request a peer sent and cancelled -- or that timed out,
 * or that we refused -- stayed for the life of the machine, with its
 * SAS state and outbox (VENTURE #810).  A flow that has ended and has
 * nothing left to send is removed and detached (the application may
 * still hold it; it is final and needs the machine no more).  Its id is
 * remembered until a request carrying it could no longer pass the
 * freshness check (the timeout plus the allowed clock skew), so a
 * replayed or re-read request is not a new flow; at most
 * MATRIX_E2EE_MAX_ENDED_FLOWS ids, the oldest dropped first.
 *
 * Called where flows are added or looked up, never from inside a flow's
 * own code, so no flow is in use while it runs.
 */
void
matrix_crypto_machine_prune_verifications_internal(
	MatrixCryptoMachine *self
){
	GHashTableIter iter;
	gpointer key;
	gpointer value;
	gint64 now;
	gint64 horizon;

	if (self->verifications == NULL || self->verifications_ended == NULL)
		return;
	now = g_get_real_time() / 1000;
	horizon = now - MATRIX_VERIFICATION_TIMEOUT_MS - MATRIX_VERIFICATION_FUTURE_SKEW_MS;

	/* 1. Forget ended ids that can no longer come back fresh. */
	g_hash_table_iter_init(&iter, self->verifications_ended);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		if (*(gint64 *)value < horizon)
			g_hash_table_iter_remove(&iter);
	}

	/* 2. Move ended flows with nothing in flight out of the table (an
	 *    in-room flow can be there under two keys). */
	g_hash_table_iter_init(&iter, self->verifications);
	while (g_hash_table_iter_next(&iter, &key, &value))
	{
		MatrixVerificationRequest *request;
		gint64 *ended;

		request = value;
		if (!is_final(request) || request->sending || !g_queue_is_empty(&request->outbox))
			continue;
		ended = g_new(gint64, 1);
		*ended = now;
		g_hash_table_replace(self->verifications_ended, g_strdup(key), ended);
		matrix_verification_request_detach_internal(request);
		g_hash_table_iter_remove(&iter);
	}

	/* 3. Bound the remembered ids: drop the oldest. */
	while (g_hash_table_size(self->verifications_ended) > MATRIX_E2EE_MAX_ENDED_FLOWS)
	{
		gpointer oldest_key;
		gint64 oldest;

		oldest_key = NULL;
		oldest = G_MAXINT64;
		g_hash_table_iter_init(&iter, self->verifications_ended);
		while (g_hash_table_iter_next(&iter, &key, &value))
		{
			if (*(gint64 *)value < oldest)
			{
				oldest = *(gint64 *)value;
				oldest_key = key;
			}
		}
		if (oldest_key == NULL)
			break;
		g_hash_table_remove(self->verifications_ended, oldest_key);
	}
}

/* How many incoming flows @sender has open with us. */
static guint
open_incoming_flows(
	MatrixCryptoMachine *self,
	const gchar         *sender
){
	GHashTableIter iter;
	gpointer value;
	guint count;

	count = 0;
	g_hash_table_iter_init(&iter, self->verifications);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixVerificationRequest *request;

		/* incoming flows are in the table once, under their flow id */
		request = value;
		if (!request->we_started && !is_final(request) && g_strcmp0(request->other_user_id, sender) == 0)
			count++;
	}
	return count;
}

/* Whether @device_id is a (live) device @user_id lists, as cached. */
static gboolean
device_listed(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *device_id
){
	MatrixUserDevices *user;
	MatrixDevice *device;

	user = matrix_crypto_machine_lookup_user_internal(self, user_id);
	device = user != NULL ? g_hash_table_lookup(user->devices, device_id) : NULL;
	return device != NULL && !matrix_device_is_deleted(device);
}

/* An incoming request whose device is confirmed: hand it over. */
static void
announce_request(
	MatrixVerificationRequest *self
){
	if (self->announced || is_final(self) || self->machine == NULL)
		return;
	self->announced = TRUE;
	matrix_crypto_machine_emit_verification_request_internal(self->machine, self);
}

/* The device list of the requester came back: announce or cancel. */
static void
on_request_devices(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(MatrixVerificationRequest) self = user_data;
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_ensure_devices_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: could not fetch the device list for a verification request: %s", error->message);
	if (is_final(self) || self->machine == NULL)
		return;
	if (error == NULL && device_listed(self->machine, self->other_user_id, self->other_device_id))
		announce_request(self);
	else
		cancel_with(self, "m.user_mismatch",
		            error == NULL ? "The device is not one of the sender's devices"
		                          : "The sender's devices could not be checked");
}

/*
 * Hands a new incoming request to the application once its device is
 * known to be one of the sender's: at once when the cached list has it,
 * after an asynchronous keys/query when the list is missing or outdated,
 * never when an up-to-date list lacks it (cancelled).
 */
static void
check_request_device(
	MatrixCryptoMachine       *self,
	MatrixVerificationRequest *request
){
	MatrixUserDevices *user;
	const gchar *users[2];

	users[0] = request->other_user_id;
	users[1] = NULL;
	if (device_listed(self, request->other_user_id, request->other_device_id))
	{
		announce_request(request);
		/* keep the list fresh for the MAC check (asynchronous) */
		matrix_crypto_machine_track_users_internal(self, users);
		matrix_crypto_machine_query_outdated_internal(self);
		return;
	}
	user = matrix_crypto_machine_lookup_user_internal(self, request->other_user_id);
	if (user != NULL && user->tracked && !user->outdated)
	{
		cancel_with(request, "m.user_mismatch", "The device is not one of the sender's devices");
		return;
	}
	if (user != NULL)
		user->query_retry_us = 0;   /* their server is there: it just sent this */
	matrix_crypto_machine_ensure_devices_async_internal(self, users, NULL, on_request_devices,
	                                                    g_object_ref(request));
}

/* Entry point for every verification message (to-device or in-room). */
void
matrix_crypto_machine_handle_verification_internal(
	MatrixCryptoMachine *self,
	const gchar         *sender,
	const gchar         *sender_device,
	const gchar         *event_type,
	JsonObject          *content,
	const gchar         *room_id,
	const gchar         *event_id,
	gint64               origin_server_ts
){
	MatrixVerificationRequest *request;
	const gchar *flow_id;
	const gchar *from_device;
	gint64 now;

	if (content == NULL || sender == NULL)
		return;
	matrix_crypto_machine_prune_verifications_internal(self);
	from_device = matrix_json_object_get_string(content, "from_device");
	/* Our own echo (in-room) is not a message to us. */
	if (g_strcmp0(sender, self->user_id) == 0 && (from_device == NULL || g_strcmp0(from_device, self->device_id) == 0))
	{
		if (room_id != NULL)
			return;
	}
	now = g_get_real_time() / 1000;

	/* A new request. */
	if (strcmp(event_type, "m.key.verification.request") == 0 || strcmp(event_type, "m.room.message") == 0)
	{
		gint64 timestamp;
		g_autoptr(MatrixVerificationRequest) created = NULL;

		if (room_id != NULL)
		{
			flow_id = event_id;
			timestamp = origin_server_ts;
			if (g_strcmp0(matrix_json_object_get_string(content, "to"), self->user_id) != 0)
				return;
		}
		else
		{
			flow_id = matrix_json_object_get_string(content, "transaction_id");
			if (!matrix_json_object_get_int(content, "timestamp", &timestamp))
				return;
		}
		/* Stale (over 10 min) or from the future (over 5 min): ignored.
		 * A device id that is not printable ASCII is never shown to
		 * anybody, and a request bound to another device than the one it
		 * names is an injection. */
		if (flow_id == NULL || strlen(flow_id) > 255 || !matrix_verification_device_id_is_valid(from_device) ||
		    (sender_device != NULL && strcmp(sender_device, from_device) != 0) ||
		    timestamp < now - MATRIX_VERIFICATION_TIMEOUT_MS || timestamp > now + MATRIX_VERIFICATION_FUTURE_SKEW_MS ||
		    !methods_usable(content) ||
		    g_hash_table_contains(self->verifications, flow_id) ||
		    g_hash_table_contains(self->verifications_ended, flow_id) ||
		    (g_strcmp0(sender, self->user_id) == 0 && g_strcmp0(from_device, self->device_id) == 0))
		{
			g_debug("E2EE: ignored a verification request from %s", sender);
			return;
		}
		created = matrix_verification_request_new_internal(self, flow_id, room_id, sender, from_device, FALSE,
		                                                   timestamp);
		created->bound = sender_device != NULL;

		/* Too many open at once from this user: cancelled, never queued,
		 * and never in the table (a flood costs no memory). */
		if (open_incoming_flows(self, sender) >= MATRIX_VERIFICATION_MAX_OPEN_PER_SENDER)
		{
			cancel_with(created, "m.unexpected_message", "Too many open verification requests");
			return;
		}
		note_their_methods(created, content);
		g_hash_table_replace(self->verifications, g_strdup(flow_id), g_object_ref(created));
		/* The application sees it once the device is one the sender
		 * lists; the same device list serves the MAC check later. */
		check_request_device(self, created);
		return;
	}

	/* A message of an existing flow. */
	if (room_id != NULL)
	{
		JsonObject *relates;

		relates = matrix_json_get_object(content, "m.relates_to");
		if (g_strcmp0(matrix_json_object_get_string(relates, "rel_type"), "m.reference") != 0)
			return;
		flow_id = matrix_json_object_get_string(relates, "event_id");
	}
	else
		flow_id = matrix_json_object_get_string(content, "transaction_id");
	request = flow_id != NULL ? g_hash_table_lookup(self->verifications, flow_id) : NULL;
	if (request == NULL || g_strcmp0(request->room_id, room_id) != 0)
		return;
	g_object_ref(request);
	dispatch(request, sender, sender_device, event_type, content);
	g_object_unref(request);
}

/* ── Public API ──────────────────────────────────────────────────────── */

/*
 * matrix_crypto_machine_set_verification_send_plaintext_for_testing:
 * Tests only: this machine sends its to-device verification steps in the
 * clear, as Element and matrix-glib before 0.22.7 did, so a suite can
 * play a plaintext peer.
 */
void
matrix_crypto_machine_set_verification_send_plaintext_for_testing(
	MatrixCryptoMachine *self,
	gboolean             plaintext
){
	self->verification_send_plaintext = plaintext;
}

/**
 * matrix_crypto_machine_request_device_verification:
 * @self: a #MatrixCryptoMachine
 * @user_id: the device's owner (may be us)
 * @device_id: the device to verify
 * @error: return location for a #GError
 *
 * Sends a to-device verification request offering SAS.  Watch the
 * returned request's state.
 *
 * Returns: (transfer full) (nullable): the request, or %NULL for an
 *   unknown device
 */
MatrixVerificationRequest *
matrix_crypto_machine_request_device_verification(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *device_id,
	GError             **error
){
	MatrixVerificationRequest *request;
	g_autoptr(JsonObject) content = NULL;
	g_autofree gchar *flow_id = NULL;
	JsonArray *methods;
	gint64 now;

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!self->ready || user_id == NULL || device_id == NULL ||
	    matrix_crypto_machine_get_device(self, user_id, device_id) == NULL ||
	    (g_strcmp0(user_id, self->user_id) == 0 && g_strcmp0(device_id, self->device_id) == 0))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown device");
		return NULL;
	}
	matrix_crypto_machine_prune_verifications_internal(self);
	now = g_get_real_time() / 1000;
	flow_id = matrix_http_new_transaction_id();
	request = matrix_verification_request_new_internal(self, flow_id, NULL, user_id, device_id, TRUE, now);
	g_hash_table_replace(self->verifications, g_strdup(flow_id), g_object_ref(request));
	content = json_object_new();
	json_object_set_string_member(content, "from_device", self->device_id);
	methods = our_methods();
	json_object_set_array_member(content, "methods", methods);
	json_object_set_int_member(content, "timestamp", now);
	send_message(request, "m.key.verification.request", content);
	return request;
}

/**
 * matrix_crypto_machine_request_user_verification:
 * @self: a #MatrixCryptoMachine
 * @room: a (direct) room shared with @user_id
 * @user_id: the user to verify
 * @error: return location for a #GError
 *
 * Sends an in-room verification request (`m.key.verification.request`
 * message) offering SAS.
 *
 * Returns: (transfer full) (nullable): the request
 */
MatrixVerificationRequest *
matrix_crypto_machine_request_user_verification(
	MatrixCryptoMachine *self,
	MatrixRoom          *room,
	const gchar         *user_id,
	GError             **error
){
	MatrixVerificationRequest *request;
	g_autoptr(JsonObject) content = NULL;
	g_autofree gchar *placeholder = NULL;
	JsonArray *methods;
	const gchar *users[2];

	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(self), NULL);
	g_return_val_if_fail(MATRIX_IS_ROOM(room), NULL);
	g_return_val_if_fail(error == NULL || *error == NULL, NULL);
	if (!self->ready || !matrix_id_is_valid_user_id(user_id) || g_strcmp0(user_id, self->user_id) == 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Cannot verify this user in a room");
		return NULL;
	}

	matrix_crypto_machine_prune_verifications_internal(self);
	/* The flow id becomes the request's event id once it is sent. */
	placeholder = matrix_http_new_transaction_id();
	request = matrix_verification_request_new_internal(self, placeholder, matrix_room_get_room_id(room), user_id,
	                                                   NULL, TRUE, g_get_real_time() / 1000);
	content = json_object_new();
	json_object_set_string_member(content, "msgtype", "m.key.verification.request");
	json_object_set_string_member(content, "body", "Verification request (your client does not support it)");
	json_object_set_string_member(content, "from_device", self->device_id);
	json_object_set_string_member(content, "to", user_id);
	methods = our_methods();
	json_object_set_array_member(content, "methods", methods);
	/* the flow's outbox waits for the request itself: its event id is
	 * the flow id the next messages relate to */
	request->sending = TRUE;
	send_room_event(self, matrix_room_get_room_id(room), "m.room.message", content, request,
	                request->other_user_id, request);
	users[0] = user_id;
	users[1] = NULL;
	matrix_crypto_machine_track_users_internal(self, users);
	matrix_crypto_machine_query_outdated_internal(self);
	return request;
}

/**
 * matrix_verification_request_get_state:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: the state
 */
MatrixVerificationState
matrix_verification_request_get_state(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), MATRIX_VERIFICATION_STATE_CANCELLED);
	return self->state;
}

/**
 * matrix_verification_request_get_flow_id:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: the transaction id (to-device) or request event id (in-room)
 */
const gchar *
matrix_verification_request_get_flow_id(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	return self->flow_id;
}

/**
 * matrix_verification_request_get_room_id:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: (nullable): the room of an in-room flow, or %NULL
 */
const gchar *
matrix_verification_request_get_room_id(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	return self->room_id;
}

/**
 * matrix_verification_request_get_other_user_id:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: the other party's user id
 */
const gchar *
matrix_verification_request_get_other_user_id(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	return self->other_user_id;
}

/**
 * matrix_verification_request_get_other_device_id:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: (nullable): the other party's device, once known
 */
const gchar *
matrix_verification_request_get_other_device_id(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	return self->other_device_id;
}

/**
 * matrix_verification_request_is_we_started:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: %TRUE if we sent the request
 */
gboolean
matrix_verification_request_is_we_started(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	return self->we_started;
}

/**
 * matrix_verification_request_get_cancel_code:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: (nullable): the cancellation code (e.g. `m.mismatched_sas`)
 */
const gchar *
matrix_verification_request_get_cancel_code(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	return self->cancel_code;
}

/**
 * matrix_verification_request_get_plaintext_refused:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: the #MatrixVerificationRequest:plaintext-refused property
 *
 * Since: 0.22.3
 */
gboolean
matrix_verification_request_get_plaintext_refused(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	return self->plaintext_refused;
}

/**
 * matrix_verification_request_get_cancel_reason:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: (nullable): the human-readable reason, if any (sanitised)
 */
const gchar *
matrix_verification_request_get_cancel_reason(
	MatrixVerificationRequest *self
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	return self->cancel_reason;
}

/**
 * matrix_verification_request_accept:
 * @self: a #MatrixVerificationRequest
 * @error: return location for a #GError
 *
 * Accepts an incoming request (sends `m.key.verification.ready`).
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_verification_request_accept(
	MatrixVerificationRequest *self,
	GError                   **error
){
	g_autoptr(JsonObject) content = NULL;
	JsonArray *methods;

	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (self->we_started || self->state != MATRIX_VERIFICATION_STATE_REQUESTED || self->machine == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Nothing to accept");
		return FALSE;
	}
	content = json_object_new();
	json_object_set_string_member(content, "from_device", self->machine->device_id);
	methods = our_methods();
	json_object_set_array_member(content, "methods", methods);
	send_message(self, "m.key.verification.ready", content);
	set_state(self, MATRIX_VERIFICATION_STATE_READY);
	return TRUE;
}

/**
 * matrix_verification_request_start_sas:
 * @self: a #MatrixVerificationRequest
 * @error: return location for a #GError
 *
 * Starts SAS once the request is ready.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_verification_request_start_sas(
	MatrixVerificationRequest *self,
	GError                   **error
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);
	if (self->state != MATRIX_VERIFICATION_STATE_READY || self->machine == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "The request is not ready");
		return FALSE;
	}
	return send_start(self, error);
}

/**
 * matrix_verification_request_get_sas_emoji:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: (transfer full) (array zero-terminated=1) (nullable): the
 *   seven SAS emoji, or %NULL before keys were exchanged or if emoji were
 *   not agreed
 */
gchar **
matrix_verification_request_get_sas_emoji(
	MatrixVerificationRequest *self
){
	gchar **out;
	guint i;

	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	if (!self->sas_ready || !self->emoji_allowed)
		return NULL;
	out = g_new0(gchar *, MATRIX_SAS_EMOJI_COUNT + 1);
	for (i = 0; i < MATRIX_SAS_EMOJI_COUNT; i++)
		out[i] = g_strdup(SAS_EMOJI[self->emoji[i] & 63].symbol);
	return out;
}

/**
 * matrix_verification_request_get_sas_emoji_descriptions:
 * @self: a #MatrixVerificationRequest
 *
 * Returns: (transfer full) (array zero-terminated=1) (nullable): the
 *   English names of the seven SAS emoji (the spec's table), or %NULL
 */
gchar **
matrix_verification_request_get_sas_emoji_descriptions(
	MatrixVerificationRequest *self
){
	gchar **out;
	guint i;

	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), NULL);
	if (!self->sas_ready || !self->emoji_allowed)
		return NULL;
	out = g_new0(gchar *, MATRIX_SAS_EMOJI_COUNT + 1);
	for (i = 0; i < MATRIX_SAS_EMOJI_COUNT; i++)
		out[i] = g_strdup(SAS_EMOJI[self->emoji[i] & 63].description);
	return out;
}

/**
 * matrix_verification_request_get_sas_emoji_indices:
 * @self: a #MatrixVerificationRequest
 * @indices: (out caller-allocates) (array fixed-size=7): the seven indices
 *   into the SAS emoji table
 *
 * Returns: %TRUE once the SAS is available
 */
gboolean
matrix_verification_request_get_sas_emoji_indices(
	MatrixVerificationRequest *self,
	guint8                    *indices
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	g_return_val_if_fail(indices != NULL, FALSE);
	if (!self->sas_ready)
		return FALSE;
	memcpy(indices, self->emoji, MATRIX_SAS_EMOJI_COUNT);
	return TRUE;
}

/**
 * matrix_verification_request_get_sas_decimals:
 * @self: a #MatrixVerificationRequest
 * @first: (out): first number (1000-9191)
 * @second: (out): second number
 * @third: (out): third number
 *
 * Returns: %TRUE once the SAS is available
 */
gboolean
matrix_verification_request_get_sas_decimals(
	MatrixVerificationRequest *self,
	guint16                   *first,
	guint16                   *second,
	guint16                   *third
){
	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	g_return_val_if_fail(first != NULL && second != NULL && third != NULL, FALSE);
	if (!self->sas_ready)
		return FALSE;
	*first = self->decimals[0];
	*second = self->decimals[1];
	*third = self->decimals[2];
	return TRUE;
}

/**
 * matrix_verification_request_confirm_sas:
 * @self: a #MatrixVerificationRequest
 * @error: return location for a #GError
 *
 * The user confirmed that both devices show the same SAS: sends our MAC
 * and checks theirs when it arrives.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_verification_request_confirm_sas(
	MatrixVerificationRequest *self,
	GError                   **error
){
	gboolean device_ok;
	const gchar *master;

	g_return_val_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (self->state != MATRIX_VERIFICATION_STATE_KEYS_EXCHANGED || self->machine == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "There is no SAS to confirm");
		return FALSE;
	}

	/* Their MAC already here: check it before revealing ours, so a
	 * mismatch never hands the other side a valid MAC. */
	device_ok = FALSE;
	master = NULL;
	if (self->their_mac != NULL && !verify_their_mac(self, &device_ok, &master))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE, "The other device's MAC does not match");
		return FALSE;
	}
	if (!send_mac(self, error))
	{
		cancel_with(self, "m.invalid_message", "Could not compute the MAC");
		return FALSE;
	}
	set_state(self, MATRIX_VERIFICATION_STATE_CONFIRMED);
	if (self->their_mac_ok)
		mark_verified(self, device_ok, master);
	return TRUE;
}

/**
 * matrix_verification_request_mismatch_sas:
 * @self: a #MatrixVerificationRequest
 *
 * The user saw different SAS on the two devices: cancels with
 * `m.mismatched_sas`.  Nothing is marked verified.
 */
void
matrix_verification_request_mismatch_sas(
	MatrixVerificationRequest *self
){
	g_return_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self));
	cancel_with(self, "m.mismatched_sas", "The short authentication strings do not match");
}

/**
 * matrix_verification_request_cancel:
 * @self: a #MatrixVerificationRequest
 *
 * Cancels the flow (`m.user`).
 */
void
matrix_verification_request_cancel(
	MatrixVerificationRequest *self
){
	g_return_if_fail(MATRIX_IS_VERIFICATION_REQUEST(self));
	cancel_with(self, "m.user", "Cancelled by the user");
}

/**
 * matrix_sas_emoji_get_symbol:
 * @index: an index from 0 to 63
 *
 * Returns: (nullable): the emoji for @index in the spec's SAS table
 */
const gchar *
matrix_sas_emoji_get_symbol(
	guint index
){
	return index < G_N_ELEMENTS(SAS_EMOJI) ? SAS_EMOJI[index].symbol : NULL;
}

/**
 * matrix_sas_emoji_get_description:
 * @index: an index from 0 to 63
 *
 * Returns: (nullable): the English name for @index in the spec's table
 */
const gchar *
matrix_sas_emoji_get_description(
	guint index
){
	return index < G_N_ELEMENTS(SAS_EMOJI) ? SAS_EMOJI[index].description : NULL;
}
