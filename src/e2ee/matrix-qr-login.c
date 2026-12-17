/* matrix-qr-login.c - sign in with QR (MSC4108 over the MSC4388 secure channel)
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Two devices of one user meet through a rendezvous session on the
 * homeserver (MSC4388: POST/GET/PUT/DELETE on .../rendezvous, a payload of
 * at most 4 KiB replaced by compare-and-swap on a sequence token), set up
 * an HPKE channel (MatrixSecureChannel, from the crypto provider) whose
 * check code the user compares, and run MSC4108 over it: the new device
 * gets an OAuth 2.0 device authorization (RFC 8628), the existing device
 * opens the verification URI for the user's consent, the new device
 * receives its token, and the existing device then shares the
 * cross-signing keys and the backup key over the channel.
 *
 *   QR generator   show (POST, QR bytes) -> connect (accept INITIATE,
 *                  respond OK) -> the user types the check code ->
 *                  confirm_check_code -> run
 *   QR scanner     connect(QR) (GET, initiate, PUT, wait for OK) ->
 *                  display get_check_code -> run
 *
 * Every Seal/Open uses AAD = len8(base_url) || base_url || len8(id) || id
 * || len8(token) || token, where token is the sequence token of the
 * payload being replaced, so a payload cannot be moved to another slot,
 * session or server.  Rules beyond the MSC (see stricter-than-spec.org):
 * the generator neither sends nor acts on anything before the user
 * confirmed the check code (a wrong code tears the session down); the
 * base URL each side announces must match the one the session lives on;
 * the existing device refuses to run without the cross-signing keys; the
 * new device imports secrets only through the same public-key checks as
 * secret storage.  Login requires next-generation auth (OAuth 2.0 with a
 * device_authorization_endpoint): on a server without it the new device
 * answers m.unsupported_protocol.
 */

#include "e2ee/matrix-crypto-machine-private.h"
#include "util/matrix-source.h"
#include "auth/matrix-auth-private.h"

#include <string.h>

#define QR_PREFIX_STABLE    "MATRIX"
#define QR_PREFIX_UNSTABLE  "IO_ELEMENT_MSC4388"
#define QR_TYPE_LOGIN       (0x03)
#define QR_KEY_LEN          (32)

#define LOGIN_INITIATE      "MATRIX_QR_CODE_LOGIN_INITIATE"
#define LOGIN_OK            "MATRIX_QR_CODE_LOGIN_OK"

#define RV_MAX_DATA         (4096)
#define RV_MAX_TOKEN        (255)
#define RV_MAX_TTL_MS       (G_GINT64_CONSTANT(10) * 60 * 1000)
#define POLL_DEFAULT_MS     (1000)
#define DEVICE_WAIT_MS      (G_GINT64_CONSTANT(10) * 1000)

/* ── QR payload ──────────────────────────────────────────────────────── */

/**
 * matrix_qr_login_intent_get_type:
 *
 * Registers #MatrixQrLoginIntent.
 *
 * Returns: the #GType of #MatrixQrLoginIntent
 */
GType
matrix_qr_login_intent_get_type(void)
{
	static gsize type_id = 0;
	static const GEnumValue values[] = {
		{ MATRIX_QR_LOGIN_INTENT_NEW_DEVICE, "MATRIX_QR_LOGIN_INTENT_NEW_DEVICE", "new-device" },
		{ MATRIX_QR_LOGIN_INTENT_EXISTING_DEVICE, "MATRIX_QR_LOGIN_INTENT_EXISTING_DEVICE", "existing-device" },
		{ 0, NULL, NULL }
	};

	if (g_once_init_enter(&type_id))
		g_once_init_leave(&type_id, g_enum_register_static(g_intern_static_string("MatrixQrLoginIntent"), values));
	return (GType)type_id;
}

/* A rendezvous id / sequence token: the opaque identifier grammar. */
static gboolean
is_opaque_id(
	const gchar *text
){
	gsize i;

	if (text == NULL || text[0] == '\0' || strlen(text) > RV_MAX_TOKEN)
		return FALSE;
	for (i = 0; text[i] != '\0'; i++)
		if (!g_ascii_isalnum(text[i]) && strchr("-._~", text[i]) == NULL)
			return FALSE;
	return TRUE;
}

/* The base URL without trailing slashes (for building request URLs and
 * comparing; the AAD uses the byte-exact form). */
static gchar *
normalise_base_url(
	const gchar *base_url
){
	gchar *out;
	gsize len;

	out = g_strdup(base_url);
	len = strlen(out);
	while (len > 0 && out[len - 1] == '/')
		out[--len] = '\0';
	return out;
}

static gboolean
same_base_url(
	const gchar *a,
	const gchar *b
){
	g_autofree gchar *na = NULL;
	g_autofree gchar *nb = NULL;

	if (a == NULL || b == NULL)
		return FALSE;
	na = normalise_base_url(a);
	nb = normalise_base_url(b);
	return strcmp(na, nb) == 0;
}

/**
 * matrix_qr_login_encode_qr:
 * @intent: who generated the code
 * @public_key: the generator's unpadded base64 Curve25519 key
 * @rendezvous_id: the rendezvous session id
 * @base_url: the homeserver base URL the session lives on (byte-exact)
 * @error: return location for a #GError
 *
 * Builds the binary MSC4388 QR payload (unstable prefix "IO_ELEMENT_MSC4388"): prefix, type 0x03, intent, the raw 32-byte key, then the session id and base URL, each with a one-byte length.  Render it as a binary-mode QR code (error correction level Q).
 *
 * Returns: (transfer full) (nullable): the payload
 */
GBytes *
matrix_qr_login_encode_qr(
	MatrixQrLoginIntent  intent,
	const gchar         *public_key,
	const gchar         *rendezvous_id,
	const gchar         *base_url,
	GError             **error
){
	g_autofree guint8 *key = NULL;
	GByteArray *out;
	gsize key_len;
	guint8 byte;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (intent != MATRIX_QR_LOGIN_INTENT_NEW_DEVICE && intent != MATRIX_QR_LOGIN_INTENT_EXISTING_DEVICE)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Unknown QR login intent");
		return NULL;
	}
	if (public_key == NULL || !is_opaque_id(rendezvous_id) || base_url == NULL || strlen(base_url) > 255 ||
	    base_url[0] == '\0')
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Invalid public key, rendezvous id or base URL");
		return NULL;
	}
	key = matrix_unpadded_base64_decode(public_key, QR_KEY_LEN, &key_len, error);
	if (key == NULL)
		return NULL;
	if (key_len != QR_KEY_LEN)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_KEY, "The public key must be 32 bytes");
		return NULL;
	}
	out = g_byte_array_new();
	g_byte_array_append(out, (const guint8 *)QR_PREFIX_UNSTABLE, strlen(QR_PREFIX_UNSTABLE));
	byte = QR_TYPE_LOGIN;
	g_byte_array_append(out, &byte, 1);
	byte = (guint8)intent;
	g_byte_array_append(out, &byte, 1);
	g_byte_array_append(out, key, QR_KEY_LEN);
	byte = (guint8)strlen(rendezvous_id);
	g_byte_array_append(out, &byte, 1);
	g_byte_array_append(out, (const guint8 *)rendezvous_id, byte);
	byte = (guint8)strlen(base_url);
	g_byte_array_append(out, &byte, 1);
	g_byte_array_append(out, (const guint8 *)base_url, byte);
	return g_byte_array_free_to_bytes(out);
}

/* Reads a one-byte-length UTF-8 string at *@pos. */
static gchar *
read_string8(
	const guint8 *data,
	gsize         len,
	gsize        *pos
){
	gsize n;
	gchar *out;

	if (*pos >= len)
		return NULL;
	n = data[*pos];
	if (n == 0 || *pos + 1 + n > len)
		return NULL;
	if (!g_utf8_validate((const gchar *)data + *pos + 1, (gssize)n, NULL) ||
	    memchr(data + *pos + 1, '\0', n) != NULL)
		return NULL;
	out = g_strndup((const gchar *)data + *pos + 1, n);
	*pos += 1 + n;
	return out;
}

/**
 * matrix_qr_login_parse_qr:
 * @data: the scanned QR payload (untrusted)
 * @intent: (out): who generated the code
 * @public_key: (out) (transfer full): the generator's unpadded base64 key
 * @rendezvous_id: (out) (transfer full): the rendezvous session id
 * @base_url: (out) (transfer full): the homeserver base URL (byte-exact)
 * @error: return location for a #GError
 *
 * Parses an MSC4388 sign-in QR payload, with either the stable "MATRIX" or the unstable "IO_ELEMENT_MSC4388" prefix.  Anything malformed, of another type (a verification QR code is type 0x02), with trailing bytes or with a base URL that is not https (or loopback http) fails with %MATRIX_ERROR_DECODE.
 *
 * Returns: %TRUE on success
 */
gboolean
matrix_qr_login_parse_qr(
	GBytes              *data,
	MatrixQrLoginIntent *intent,
	gchar              **public_key,
	gchar              **rendezvous_id,
	gchar              **base_url,
	GError             **error
){
	const guint8 *raw;
	gsize len;
	gsize pos;
	g_autofree gchar *id = NULL;
	g_autofree gchar *url = NULL;

	g_return_val_if_fail(intent != NULL, FALSE);
	g_return_val_if_fail(public_key != NULL, FALSE);
	g_return_val_if_fail(rendezvous_id != NULL, FALSE);
	g_return_val_if_fail(base_url != NULL, FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (data == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "No QR payload");
		return FALSE;
	}
	raw = g_bytes_get_data(data, &len);

	/* Prefix, type, intent. */
	if (len >= strlen(QR_PREFIX_UNSTABLE) && memcmp(raw, QR_PREFIX_UNSTABLE, strlen(QR_PREFIX_UNSTABLE)) == 0)
		pos = strlen(QR_PREFIX_UNSTABLE);
	else if (len >= strlen(QR_PREFIX_STABLE) && memcmp(raw, QR_PREFIX_STABLE, strlen(QR_PREFIX_STABLE)) == 0)
		pos = strlen(QR_PREFIX_STABLE);
	else
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Not a Matrix QR code");
		return FALSE;
	}
	if (pos + 2 + QR_KEY_LEN > len || raw[pos] != QR_TYPE_LOGIN ||
	    (raw[pos + 1] != MATRIX_QR_LOGIN_INTENT_NEW_DEVICE && raw[pos + 1] != MATRIX_QR_LOGIN_INTENT_EXISTING_DEVICE))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Not a sign-in QR code");
		return FALSE;
	}
	*intent = (MatrixQrLoginIntent)raw[pos + 1];
	pos += 2;

	/* Key, session id, base URL; nothing may follow. */
	*public_key = matrix_unpadded_base64_encode(raw + pos, QR_KEY_LEN);
	pos += QR_KEY_LEN;
	id = read_string8(raw, len, &pos);
	url = id != NULL ? read_string8(raw, len, &pos) : NULL;
	if (url == NULL || pos != len || !is_opaque_id(id) || !matrix_http_check_url(url, TRUE, NULL))
	{
		g_clear_pointer(public_key, g_free);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_DECODE, "Malformed sign-in QR code");
		return FALSE;
	}
	*rendezvous_id = g_steal_pointer(&id);
	*base_url = g_steal_pointer(&url);
	return TRUE;
}

/* ── Object ──────────────────────────────────────────────────────────── */

/**
 * MatrixQrLogin:
 *
 * One side of a sign in with QR session (MSC4108 over the MSC4388 rendezvous and secure channel).  Create it with matrix_qr_login_new_for_existing_device() on a signed-in device or matrix_qr_login_new_for_new_device() on the device that wants to sign in.  The device showing the QR code calls matrix_qr_login_show_async() then matrix_qr_login_connect_async() with %NULL; the scanning device calls matrix_qr_login_connect_async() with the scanned bytes.  Then the scanner displays matrix_qr_login_get_check_code(), the user types it on the generator (matrix_qr_login_confirm_check_code()), and both call matrix_qr_login_run_async().
 */
struct _MatrixQrLogin
{
	GObject              parent_instance;

	gboolean             existing;         /* role in MSC4108 */
	MatrixClient        *client;           /* existing device */
	MatrixCryptoMachine *machine;          /* existing device */
	MatrixLoginOidc     *oidc;             /* new device */
	MatrixHttp          *http;             /* the homeserver (nullable for a new scanner until scanned) */
	gboolean             allow_insecure_loopback;
	GCancellable        *cancellable;

	/* Rendezvous and channel. */
	MatrixSecureChannel *channel;
	gchar               *base_url;         /* byte-exact, as in the QR code */
	gchar               *rendezvous_url;   /* normalised base + path + "/" + id */
	gchar               *rendezvous_id;
	gchar               *token;            /* sequence token of the current payload */
	gint64               deadline_us;      /* monotonic expiry */
	guint                poll_ms;
	gboolean             connected;
	gboolean             check_confirmed;
	gboolean             done;
	guint                check_code;

	/* Results. */
	gchar               *device_id;        /* the new device */
	MatrixSession       *session;          /* new device: after run */
	JsonObject          *secrets;          /* new device: m.login.secrets (wipe on free) */
};

enum
{
	SIGNAL_VERIFICATION_URI,
	SIGNAL_USER_CODE,
	N_SIGNALS
};

static guint signals[N_SIGNALS];

G_DEFINE_FINAL_TYPE(MatrixQrLogin, matrix_qr_login, G_TYPE_OBJECT)

static void
matrix_qr_login_dispose(
	GObject *object
){
	MatrixQrLogin *self;

	self = MATRIX_QR_LOGIN(object);
	g_cancellable_cancel(self->cancellable);
	g_clear_object(&self->client);
	g_clear_object(&self->machine);
	g_clear_object(&self->oidc);
	g_clear_object(&self->http);
	g_clear_object(&self->channel);
	G_OBJECT_CLASS(matrix_qr_login_parent_class)->dispose(object);
}

static void
matrix_qr_login_finalize(
	GObject *object
){
	MatrixQrLogin *self;

	self = MATRIX_QR_LOGIN(object);
	matrix_context_release(object);
	g_clear_object(&self->cancellable);
	g_free(self->base_url);
	g_free(self->rendezvous_url);
	g_free(self->rendezvous_id);
	g_free(self->token);
	g_free(self->device_id);
	g_clear_pointer(&self->session, matrix_session_free);
	if (self->secrets != NULL)
	{
		matrix_e2ee_json_wipe_object(self->secrets);
		json_object_unref(self->secrets);
	}
	G_OBJECT_CLASS(matrix_qr_login_parent_class)->finalize(object);
}

static void
matrix_qr_login_class_init(
	MatrixQrLoginClass *klass
){
	GObjectClass *object_class;

	object_class = G_OBJECT_CLASS(klass);
	object_class->dispose = matrix_qr_login_dispose;
	object_class->finalize = matrix_qr_login_finalize;

	/**
	 * MatrixQrLogin::verification-uri:
	 * @self: the existing device's #MatrixQrLogin
	 * @uri: the OAuth 2.0 verification URI to open in a browser
	 *
	 * Emitted on the existing device when the new device asked for consent.  A handler opens @uri so the user can approve the new device and returns %TRUE; returning %FALSE (or having no handler) aborts with m.unable_to_open_verification_uri.
	 *
	 * Returns: %TRUE if the URI was opened
	 */
	signals[SIGNAL_VERIFICATION_URI] =
		g_signal_new("verification-uri", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0,
		             g_signal_accumulator_first_wins, NULL, NULL, G_TYPE_BOOLEAN, 1, G_TYPE_STRING);

	/**
	 * MatrixQrLogin::user-code:
	 * @self: the new device's #MatrixQrLogin
	 * @user_code: the code the authorization server shows on the consent page
	 *
	 * Emitted on the new device once the existing device opened the verification URI, so the new device can display the code the user should see there.
	 */
	signals[SIGNAL_USER_CODE] =
		g_signal_new("user-code", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE,
		             1, G_TYPE_STRING);
}

static void
matrix_qr_login_init(
	MatrixQrLogin *self
){
	matrix_context_capture(G_OBJECT(self));
	self->cancellable = g_cancellable_new();
	self->poll_ms = POLL_DEFAULT_MS;
}

/**
 * matrix_qr_login_new_for_existing_device:
 * @client: the signed-in #MatrixClient
 * @machine: its started #MatrixCryptoMachine (holding the cross-signing keys)
 *
 * Creates the existing-device side: it approves the new device's sign in and then shares the cross-signing keys and the backup key with it.
 *
 * Returns: (transfer full): a new #MatrixQrLogin
 */
MatrixQrLogin *
matrix_qr_login_new_for_existing_device(
	MatrixClient        *client,
	MatrixCryptoMachine *machine
){
	MatrixQrLogin *self;

	g_return_val_if_fail(MATRIX_IS_CLIENT(client), NULL);
	g_return_val_if_fail(MATRIX_IS_CRYPTO_MACHINE(machine), NULL);

	self = g_object_new(MATRIX_TYPE_QR_LOGIN, NULL);
	matrix_context_adopt(G_OBJECT(self), matrix_client_get_main_context(client));
	self->existing = TRUE;
	self->client = g_object_ref(client);
	self->machine = g_object_ref(machine);
	self->http = g_object_ref(matrix_client_get_http(client));
	return self;
}

/**
 * matrix_qr_login_new_for_new_device:
 * @oidc: the #MatrixLoginOidc to sign in with (device authorization grant)
 * @http: (nullable): the homeserver to sign in to; may be %NULL when this device will scan the QR code (the code carries the homeserver)
 *
 * Creates the new-device side.  After matrix_qr_login_run_finish() the new session is available from matrix_qr_login_get_session(); after starting a #MatrixCryptoMachine with it, matrix_qr_login_import_secrets_async() imports the shared secrets.
 *
 * Returns: (transfer full): a new #MatrixQrLogin
 */
MatrixQrLogin *
matrix_qr_login_new_for_new_device(
	MatrixLoginOidc *oidc,
	MatrixHttp      *http
){
	MatrixQrLogin *self;

	g_return_val_if_fail(MATRIX_IS_LOGIN_OIDC(oidc), NULL);
	g_return_val_if_fail(http == NULL || MATRIX_IS_HTTP(http), NULL);

	self = g_object_new(MATRIX_TYPE_QR_LOGIN, NULL);
	/* With a transport, run where it runs; without, where it was made. */
	if (http != NULL)
		matrix_context_adopt(G_OBJECT(self), matrix_http_get_main_context(http));
	self->existing = FALSE;
	self->oidc = g_object_ref(oidc);
	self->http = http != NULL ? g_object_ref(http) : NULL;
	return self;
}

/**
 * matrix_qr_login_set_allow_insecure_loopback:
 * @self: a new-device #MatrixQrLogin
 * @allow: whether a scanned QR code may name a plain-http loopback homeserver
 *
 * For local development and tests only: lets a new device that scans a QR code (and so creates its own #MatrixHttp) accept `http://` for a loopback homeserver, exactly as matrix_http_new() does.  Never affects TLS verification.
 */
void
matrix_qr_login_set_allow_insecure_loopback(
	MatrixQrLogin *self,
	gboolean       allow
){
	g_return_if_fail(MATRIX_IS_QR_LOGIN(self));
	self->allow_insecure_loopback = allow;
}

/* Tests: poll the rendezvous every @ms milliseconds. */
void
matrix_qr_login_set_poll_interval_for_testing(
	MatrixQrLogin *self,
	guint          ms
){
	self->poll_ms = MAX(ms, 1);
}

/* ── Operation state ─────────────────────────────────────────────────── */

typedef void (*Step)(GTask *task);

typedef struct
{
	Step        next;        /* continuation of the pending transport call */
	Step        after;       /* continuation once a secure message is opened */
	gchar      *data;        /* last rendezvous payload received */
	gchar      *aad_token;   /* token the received payload replaced */
	JsonObject *msg;         /* last secure message received (wiped) */
	gchar      *uri;         /* existing: the URI to open */
	gint64      wait_until;  /* existing: device appearance deadline */
	GBytes     *scanned;     /* connect: the QR the scanner read */
	gchar      *their_key;   /* connect: the generator's key */
	GError     *pending;     /* error to return after a farewell message */
	guint       imported;    /* import: secrets imported */
} OpData;

static void
op_data_free(
	gpointer data
){
	OpData *op;

	op = data;
	g_free(op->data);
	g_free(op->aad_token);
	if (op->msg != NULL)
	{
		matrix_e2ee_json_wipe_object(op->msg);
		json_object_unref(op->msg);
	}
	g_free(op->uri);
	g_clear_pointer(&op->scanned, g_bytes_unref);
	g_free(op->their_key);
	g_clear_error(&op->pending);
	g_free(op);
}

static GTask *
op_new(
	MatrixQrLogin       *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;

	task = g_task_new(self, cancellable, callback, user_data);
	g_task_set_task_data(task, g_new0(OpData, 1), op_data_free);
	return task;
}

static OpData *
op_of(
	GTask *task
){
	return g_task_get_task_data(task);
}

/* Fails @task with @error (taken). */
static void
op_fail(
	GTask  *task,
	GError *error
){
	g_task_return_error(task, error);
	g_object_unref(task);
}

static void
op_fail_literal(
	GTask       *task,
	GQuark       domain,
	gint         code,
	const gchar *message
){
	op_fail(task, g_error_new_literal(domain, code, message));
}

/* ── Rendezvous transport (MSC4388) ──────────────────────────────────── */

/* AAD: len8(base_url) || base_url || len8(id) || id || len8(token) || token. */
static GBytes *
build_aad(
	MatrixQrLogin *self,
	const gchar   *token
){
	GByteArray *aad;
	const gchar *parts[3];
	guint i;

	parts[0] = self->base_url;
	parts[1] = self->rendezvous_id;
	parts[2] = token;
	aad = g_byte_array_new();
	for (i = 0; i < 3; i++)
	{
		guint8 n;

		n = (guint8)MIN(strlen(parts[i]), (gsize)255);
		g_byte_array_append(aad, &n, 1);
		g_byte_array_append(aad, (const guint8 *)parts[i], n);
	}
	return g_byte_array_free_to_bytes(aad);
}

/* Takes id/token/expiry from a POST or GET response. */
static gboolean
take_session_fields(
	MatrixQrLogin *self,
	JsonObject    *object,
	gboolean       want_id,
	GError       **error
){
	const gchar *id;
	const gchar *token;
	gint64 ttl;

	id = matrix_json_object_get_string(object, "id");
	token = matrix_json_object_get_string(object, "sequence_token");
	if ((want_id && !is_opaque_id(id)) || !is_opaque_id(token) ||
	    !matrix_json_object_get_int(object, "expires_in_ms", &ttl) || ttl < 0 || ttl > RV_MAX_TTL_MS)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed rendezvous response");
		return FALSE;
	}
	if (want_id)
	{
		g_autofree gchar *base = NULL;

		g_free(self->rendezvous_id);
		self->rendezvous_id = g_strdup(id);
		base = normalise_base_url(self->base_url);
		g_free(self->rendezvous_url);
		self->rendezvous_url = g_strconcat(base, MATRIX_QR_LOGIN_RENDEZVOUS_PATH "/", id, NULL);
	}
	g_free(self->token);
	self->token = g_strdup(token);
	self->deadline_us = g_get_monotonic_time() + ttl * 1000;
	return TRUE;
}

/* Maps a rendezvous transport error: a vanished session is expiry. */
static GError *
rendezvous_error(
	GError *error
){
	if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		g_error_free(error);
		return g_error_new_literal(G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
		                           "The sign-in session expired or was closed");
	}
	return error;
}

static void
on_put(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	const gchar *token;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		/* A concurrent write (409) means someone else wrote: abort. */
		op_fail(task, rendezvous_error(error));
		return;
	}
	token = matrix_json_object_get_string(json_node_get_object(root), "sequence_token");
	if (!is_opaque_id(token) || g_strcmp0(token, self->token) == 0)
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed rendezvous response");
		return;
	}
	g_free(self->token);
	self->token = g_strdup(token);
	op_of(task)->next(task);
}

/* Replaces the payload (compare-and-swap on the current token). */
static void
rv_put(
	GTask       *task,
	const gchar *data,
	Step         next
){
	MatrixQrLogin *self;
	g_autoptr(JsonBuilder) builder = NULL;
	g_autoptr(JsonNode) body = NULL;
	g_autofree gchar *txn = NULL;
	g_autofree gchar *url = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	error = NULL;
	if (strlen(data) > RV_MAX_DATA)
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_TOO_LARGE, "Secure channel message is too large");
		return;
	}
	txn = matrix_random_token(16, &error);
	if (txn == NULL)
	{
		op_fail(task, error);
		return;
	}
	builder = json_builder_new();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "sequence_token");
	json_builder_add_string_value(builder, self->token);
	json_builder_set_member_name(builder, "data");
	json_builder_add_string_value(builder, data);
	json_builder_end_object(builder);
	body = json_builder_get_root(builder);
	url = g_strconcat(self->rendezvous_url, "/", txn, NULL);
	op_of(task)->next = next;
	matrix_http_request_url_async(self->http, "PUT", url, NULL, body, MATRIX_HTTP_FLAG_NO_AUTH, self->cancellable,
	                              on_put, task);
}

static void rv_poll_once(GTask *task);

static gboolean
on_poll_timer(
	gpointer user_data
){
	rv_poll_once(G_TASK(user_data));
	return G_SOURCE_REMOVE;
}

static void
on_get(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	OpData *op;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	JsonObject *object;
	const gchar *data;
	const gchar *token;

	task = user_data;
	self = g_task_get_source_object(task);
	op = op_of(task);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL)
	{
		op_fail(task, rendezvous_error(error));
		return;
	}
	object = json_node_get_object(root);
	data = matrix_json_object_get_string(object, "data");
	token = matrix_json_object_get_string(object, "sequence_token");
	if (data == NULL || strlen(data) > RV_MAX_DATA || !is_opaque_id(token))
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed rendezvous response");
		return;
	}

	/* Unchanged: poll again until the session expires. */
	if (g_strcmp0(token, self->token) == 0)
	{
		if (g_get_monotonic_time() >= self->deadline_us)
		{
			op_fail_literal(task, G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "The sign-in session expired");
			return;
		}
		matrix_timeout_add(matrix_context_of(G_OBJECT(self)), self->poll_ms, on_poll_timer, task);
		return;
	}
	{
		gint64 ttl;

		if (matrix_json_object_get_int(object, "expires_in_ms", &ttl) && ttl >= 0 && ttl <= RV_MAX_TTL_MS)
			self->deadline_us = g_get_monotonic_time() + ttl * 1000;
	}
	g_free(op->data);
	op->data = g_strdup(data);
	g_free(op->aad_token);
	op->aad_token = g_steal_pointer(&self->token);
	self->token = g_strdup(token);
	op->next(task);
}

static void
rv_poll_once(
	GTask *task
){
	MatrixQrLogin *self;

	self = g_task_get_source_object(task);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	matrix_http_request_url_async(self->http, "GET", self->rendezvous_url, NULL, NULL, MATRIX_HTTP_FLAG_NO_AUTH,
	                              self->cancellable, on_get, task);
}

/* Waits for the other side to replace the payload. */
static void
rv_poll(
	GTask *task,
	Step   next
){
	op_of(task)->next = next;
	rv_poll_once(task);
}

static void
on_deleted(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(JsonNode) root = NULL;

	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, NULL);
	(void)user_data;
}

/* Closes the rendezvous session (best effort, fire and forget). */
static void
rv_delete(
	MatrixQrLogin *self
){
	if (self->rendezvous_url == NULL || self->http == NULL)
		return;
	matrix_http_request_url_async(self->http, "DELETE", self->rendezvous_url, NULL, NULL, MATRIX_HTTP_FLAG_NO_AUTH,
	                              NULL, on_deleted, NULL);
}

/* ── Secure messages ─────────────────────────────────────────────────── */

/* Seals @msg (a JSON object, wiped afterwards) and sends it. */
static void
secure_send(
	GTask      *task,
	JsonObject *msg,
	Step        next
){
	MatrixQrLogin *self;
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(GBytes) aad = NULL;
	g_autofree gchar *sealed = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	error = NULL;
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, msg);
	plaintext = matrix_json_to_secure_bytes(node);
	matrix_json_wipe(node);
	aad = build_aad(self, self->token);
	sealed = matrix_secure_channel_seal(self->channel, plaintext, aad, &error);
	if (sealed == NULL)
	{
		op_fail(task, error);
		return;
	}
	rv_put(task, sealed, next);
}

/* Sends {"type": @type} plus optional @reason. */
static void
send_simple(
	GTask       *task,
	const gchar *type,
	const gchar *reason,
	Step         next
){
	g_autoptr(JsonObject) msg = NULL;

	msg = json_object_new();
	json_object_set_string_member(msg, "type", type);
	if (reason != NULL)
		json_object_set_string_member(msg, "reason", reason);
	secure_send(task, msg, next);
}

static void
on_received(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	g_autoptr(GBytes) aad = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(JsonNode) node = NULL;
	gconstpointer data;
	gsize len;
	GError *error;
	Step next;

	self = g_task_get_source_object(task);
	op = op_of(task);
	error = NULL;
	aad = build_aad(self, op->aad_token);
	plaintext = matrix_secure_channel_open(self->channel, op->data, aad, &error);
	if (plaintext == NULL)
	{
		/* Tampering or a man in the middle: never continue. */
		op_fail(task, error);
		return;
	}
	data = g_bytes_get_data(plaintext, &len);
	node = matrix_json_parse_object(data, len, &error);
	if (node == NULL || matrix_json_object_get_string(json_node_get_object(node), "type") == NULL)
	{
		g_clear_error(&error);
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed secure channel message");
		return;
	}
	if (op->msg != NULL)
	{
		matrix_e2ee_json_wipe_object(op->msg);
		json_object_unref(op->msg);
	}
	/* The parsed object lives on as op->msg, which is wiped when the
	 * operation ends. */
	op->msg = json_object_ref(json_node_get_object(node));
	next = op->after;
	next(task);
}

/* Waits for, opens and parses the next secure message into op->msg. */
static void
secure_receive(
	GTask *task,
	Step   next
){
	op_of(task)->after = next;
	rv_poll(task, on_received);
}

/* ── Show (the QR generator creates the session) ─────────────────────── */

/* The provider for the channel: the machine's, else the default. */
static MatrixCryptoProvider *
channel_provider(
	MatrixQrLogin *self
){
	if (self->machine != NULL)
		return self->machine->provider;
	return matrix_crypto_provider_get_default();
}

static void
on_created(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	g_autoptr(JsonNode) root = NULL;
	g_autofree gchar *key = NULL;
	GBytes *qr;
	GError *error;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root == NULL || !take_session_fields(self, json_node_get_object(root), TRUE, &error))
	{
		op_fail(task, error);
		return;
	}
	key = matrix_secure_channel_get_public_key(self->channel, &error);
	qr = key != NULL ? matrix_qr_login_encode_qr(self->existing ? MATRIX_QR_LOGIN_INTENT_EXISTING_DEVICE :
	                                             MATRIX_QR_LOGIN_INTENT_NEW_DEVICE, key, self->rendezvous_id,
	                                             self->base_url, &error) : NULL;
	if (qr == NULL)
	{
		rv_delete(self);
		op_fail(task, error);
		return;
	}
	g_task_return_pointer(task, qr, (GDestroyNotify)g_bytes_unref);
	g_object_unref(task);
}

/**
 * matrix_qr_login_show_async:
 * @self: a #MatrixQrLogin that has not connected yet
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Makes this device the QR generator: creates a fresh ephemeral key and a rendezvous session on the homeserver, and returns the binary QR payload to display.  Then call matrix_qr_login_connect_async() with %NULL to wait for the other device to scan it.  A new device needs the #MatrixHttp of its homeserver for this.
 */
void
matrix_qr_login_show_async(
	MatrixQrLogin       *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	GError *error;
	g_autoptr(JsonNode) body = NULL;
	g_autofree gchar *url = NULL;

	g_return_if_fail(MATRIX_IS_QR_LOGIN(self));

	task = op_new(self, cancellable, callback, user_data);
	error = NULL;
	if (self->channel != NULL || self->done)
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "This sign-in session was already used");
		return;
	}
	if (self->http == NULL)
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                "Showing a QR code needs the homeserver (a MatrixHttp)");
		return;
	}
	self->channel = matrix_crypto_provider_create_secure_channel(channel_provider(self),
	                                                             MATRIX_SECURE_CHANNEL_ROLE_GENERATOR, &error);
	if (self->channel == NULL)
	{
		op_fail(task, error);
		return;
	}
	g_free(self->base_url);
	self->base_url = g_strdup(matrix_http_get_homeserver(self->http));
	body = json_from_string("{\"data\":\"\"}", NULL);
	url = g_strconcat(self->base_url, MATRIX_QR_LOGIN_RENDEZVOUS_PATH, NULL);
	matrix_http_request_url_async(self->http, "POST", url, NULL, body,
	                              self->existing ? MATRIX_HTTP_FLAG_NONE : MATRIX_HTTP_FLAG_NO_AUTH, self->cancellable,
	                              on_created, task);
}

/**
 * matrix_qr_login_show_finish:
 * @self: a #MatrixQrLogin
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: (transfer full) (nullable): the binary QR payload to display
 */
GBytes *
matrix_qr_login_show_finish(
	MatrixQrLogin *self,
	GAsyncResult  *result,
	GError       **error
){
	g_return_val_if_fail(MATRIX_IS_QR_LOGIN(self), NULL);
	g_return_val_if_fail(g_task_is_valid(result, self), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

/* ── Connect (channel establishment) ─────────────────────────────────── */

/* The channel is up: remember the check code. */
static void
connected(
	GTask *task
){
	MatrixQrLogin *self;
	GError *error;

	self = g_task_get_source_object(task);
	error = NULL;
	self->check_code = matrix_secure_channel_get_check_code_digits(self->channel, &error);
	if (self->check_code == 0)
	{
		op_fail(task, error);
		return;
	}
	self->connected = TRUE;
	/* Only the generator has something to confirm. */
	self->check_confirmed = matrix_secure_channel_get_role(self->channel) == MATRIX_SECURE_CHANNEL_ROLE_SCANNER;
	g_task_return_boolean(task, TRUE);
	g_object_unref(task);
}

/* Aborts establishment: the session is closed so nobody else can use it. */
static void
abort_connect(
	GTask  *task,
	GError *error
){
	MatrixQrLogin *self;

	self = g_task_get_source_object(task);
	self->done = TRUE;
	rv_delete(self);
	op_fail(task, error);
}

/* Generator: the OK response was stored. */
static void
gen_responded(
	GTask *task
){
	connected(task);
}

/* Generator: the scanner's INITIATE arrived. */
static void
gen_got_initiate(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	g_autoptr(GBytes) aad = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	g_autoptr(GBytes) ok = NULL;
	g_autofree gchar *response = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	op = op_of(task);
	error = NULL;
	aad = build_aad(self, op->aad_token);
	plaintext = matrix_secure_channel_accept(self->channel, op->data, aad, &error);
	if (plaintext == NULL)
	{
		abort_connect(task, error);
		return;
	}
	if (g_bytes_get_size(plaintext) != strlen(LOGIN_INITIATE) ||
	    memcmp(g_bytes_get_data(plaintext, NULL), LOGIN_INITIATE, strlen(LOGIN_INITIATE)) != 0)
	{
		abort_connect(task, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                                        "Unexpected secure channel handshake"));
		return;
	}
	ok = g_bytes_new_static(LOGIN_OK, strlen(LOGIN_OK));
	g_clear_pointer(&aad, g_bytes_unref);
	aad = build_aad(self, self->token);
	response = matrix_secure_channel_respond(self->channel, ok, aad, &error);
	if (response == NULL)
	{
		abort_connect(task, error);
		return;
	}
	rv_put(task, response, gen_responded);
}

/* Scanner: the generator's OK arrived. */
static void
scan_got_ok(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	g_autoptr(GBytes) aad = NULL;
	g_autoptr(GBytes) plaintext = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	op = op_of(task);
	error = NULL;
	aad = build_aad(self, op->aad_token);
	plaintext = matrix_secure_channel_finish(self->channel, op->data, aad, &error);
	if (plaintext == NULL)
	{
		abort_connect(task, error);
		return;
	}
	if (g_bytes_get_size(plaintext) != strlen(LOGIN_OK) ||
	    memcmp(g_bytes_get_data(plaintext, NULL), LOGIN_OK, strlen(LOGIN_OK)) != 0)
	{
		abort_connect(task, g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                                        "Unexpected secure channel handshake"));
		return;
	}
	connected(task);
}

/* Scanner: INITIATE stored; wait for OK. */
static void
scan_initiated(
	GTask *task
){
	rv_poll(task, scan_got_ok);
}

/* Scanner: the fresh session's (empty) payload. */
static void
scan_got_empty(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	g_autoptr(GBytes) aad = NULL;
	g_autoptr(GBytes) initiate = NULL;
	g_autofree gchar *message = NULL;
	GError *error;

	self = g_task_get_source_object(task);
	op = op_of(task);
	error = NULL;
	if (op->data[0] != '\0')
	{
		/* Someone already answered this code: it is not ours to use. */
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED, "This QR code was already used");
		return;
	}
	self->channel = matrix_crypto_provider_create_secure_channel(channel_provider(self),
	                                                             MATRIX_SECURE_CHANNEL_ROLE_SCANNER, &error);
	if (self->channel == NULL)
	{
		op_fail(task, error);
		return;
	}
	initiate = g_bytes_new_static(LOGIN_INITIATE, strlen(LOGIN_INITIATE));
	aad = build_aad(self, self->token);
	message = matrix_secure_channel_initiate(self->channel, op->their_key, initiate, aad, &error);
	if (message == NULL)
	{
		op_fail(task, error);
		return;
	}
	rv_put(task, message, scan_initiated);
}

/* Scanner: validates the QR code and binds this side to it. */
static gboolean
scanner_setup(
	MatrixQrLogin *self,
	OpData        *op,
	GError       **error
){
	MatrixQrLoginIntent intent;
	g_autofree gchar *key = NULL;
	g_autofree gchar *id = NULL;
	g_autofree gchar *url = NULL;
	g_autofree gchar *base = NULL;

	if (!matrix_qr_login_parse_qr(op->scanned, &intent, &key, &id, &url, error))
		return FALSE;
	/* An existing device scans a new device's code and vice versa. */
	if ((self->existing && intent != MATRIX_QR_LOGIN_INTENT_NEW_DEVICE) ||
	    (!self->existing && intent != MATRIX_QR_LOGIN_INTENT_EXISTING_DEVICE))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                    "This QR code was made for the other kind of device");
		return FALSE;
	}
	/* The session must live on our homeserver (existing device), or on
	 * the one the new device was told to use. */
	if (self->http != NULL && !same_base_url(url, matrix_http_get_homeserver(self->http)))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "The QR code names a different homeserver");
		return FALSE;
	}
	if (self->http == NULL)
	{
		base = normalise_base_url(url);
		self->http = matrix_http_new(base, self->allow_insecure_loopback, error);
		if (self->http == NULL)
			return FALSE;
	}
	self->base_url = g_steal_pointer(&url);
	self->rendezvous_id = g_steal_pointer(&id);
	g_free(base);
	base = normalise_base_url(self->base_url);
	self->rendezvous_url = g_strconcat(base, MATRIX_QR_LOGIN_RENDEZVOUS_PATH "/", self->rendezvous_id, NULL);
	self->deadline_us = g_get_monotonic_time() + RV_MAX_TTL_MS * 1000;
	op->their_key = g_steal_pointer(&key);
	return TRUE;
}

/**
 * matrix_qr_login_connect_async:
 * @self: a #MatrixQrLogin
 * @scanned_qr: (nullable): the payload scanned from the other device's QR code, or %NULL on the device that showed its own (after matrix_qr_login_show_finish())
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when the secure channel is established
 * @user_data: data for @callback
 *
 * Establishes the MSC4388 secure channel.  A failed or tampered handshake closes the rendezvous session (%MATRIX_ERROR_CRYPTO); a session that expires first fails with %G_IO_ERROR_TIMED_OUT.  Afterwards matrix_qr_login_get_check_code() gives the two-digit code: the scanner displays it and the generator's user must type it into matrix_qr_login_confirm_check_code().
 */
void
matrix_qr_login_connect_async(
	MatrixQrLogin       *self,
	GBytes              *scanned_qr,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	OpData *op;
	GError *error;

	g_return_if_fail(MATRIX_IS_QR_LOGIN(self));

	task = op_new(self, cancellable, callback, user_data);
	op = op_of(task);
	error = NULL;
	if (self->connected || self->done)
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "This sign-in session was already used");
		return;
	}
	if (scanned_qr == NULL)
	{
		/* Generator: wait for the scanner's INITIATE. */
		if (self->channel == NULL || self->rendezvous_url == NULL)
		{
			op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "Show the QR code first");
			return;
		}
		rv_poll(task, gen_got_initiate);
		return;
	}
	if (self->channel != NULL)
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                "This device showed a QR code; it cannot also scan one");
		return;
	}
	op->scanned = g_bytes_ref(scanned_qr);
	if (!scanner_setup(self, op, &error))
	{
		op_fail(task, error);
		return;
	}
	rv_poll(task, scan_got_empty);
}

/**
 * matrix_qr_login_connect_finish:
 * @self: a #MatrixQrLogin
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE once the secure channel is established
 */
gboolean
matrix_qr_login_connect_finish(
	MatrixQrLogin *self,
	GAsyncResult  *result,
	GError       **error
){
	g_return_val_if_fail(MATRIX_IS_QR_LOGIN(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_qr_login_get_check_code:
 * @self: a #MatrixQrLogin
 *
 * Gets the MSC4388 check code of the established channel (two digits, 10..99).  The scanning device displays it; the generating device's user types it into matrix_qr_login_confirm_check_code().
 *
 * Returns: the check code, or 0 before the channel is established
 */
guint
matrix_qr_login_get_check_code(
	MatrixQrLogin *self
){
	g_return_val_if_fail(MATRIX_IS_QR_LOGIN(self), 0);
	return self->connected ? self->check_code : 0;
}

/**
 * matrix_qr_login_confirm_check_code:
 * @self: the generating device's connected #MatrixQrLogin
 * @code: the check code the user typed (as shown on the other device)
 * @error: return location for a #GError
 *
 * Confirms the check code on the device that showed the QR code.  Until this succeeded, matrix_qr_login_run_async() refuses to start.  A wrong code means another party may sit in the middle: the session is closed and cannot be retried (%MATRIX_ERROR_UNTRUSTED).
 *
 * Returns: %TRUE if the code matches
 */
gboolean
matrix_qr_login_confirm_check_code(
	MatrixQrLogin *self,
	guint          code,
	GError       **error
){
	g_return_val_if_fail(MATRIX_IS_QR_LOGIN(self), FALSE);
	g_return_val_if_fail(error == NULL || *error == NULL, FALSE);

	if (!self->connected || self->done ||
	    matrix_secure_channel_get_role(self->channel) != MATRIX_SECURE_CHANNEL_ROLE_GENERATOR)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Only a connected QR generator confirms a check code");
		return FALSE;
	}
	if (code != self->check_code)
	{
		self->done = TRUE;
		rv_delete(self);
		g_cancellable_cancel(self->cancellable);
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "The check code does not match: the sign in was cancelled");
		return FALSE;
	}
	self->check_confirmed = TRUE;
	return TRUE;
}

/* ── Run: shared helpers ─────────────────────────────────────────────── */

static void
fail_pending(
	GTask *task
){
	OpData *op;
	GError *error;

	op = op_of(task);
	error = op->pending;
	op->pending = NULL;
	op_fail(task, error);
}

/* Tells the other side why we stop (m.login.failure or a bare type),
 * then fails @task with @error. */
static void
send_and_fail(
	GTask       *task,
	const gchar *type,
	const gchar *reason,
	GError      *error
){
	OpData *op;

	op = op_of(task);
	g_clear_error(&op->pending);
	op->pending = error;
	send_simple(task, type, reason, fail_pending);
}

/* An m.login.failure / m.login.declined from the other side. */
static gboolean
check_remote_failure(
	GTask      *task,
	JsonObject *msg
){
	const gchar *type;
	const gchar *reason;
	g_autofree gchar *safe = NULL;

	type = matrix_json_object_get_string(msg, "type");
	if (g_strcmp0(type, "m.login.declined") == 0)
	{
		op_fail_literal(task, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "The sign in was declined");
		return TRUE;
	}
	if (g_strcmp0(type, "m.login.failure") != 0)
		return FALSE;
	reason = matrix_json_object_get_string(msg, "reason");
	if (g_strcmp0(reason, "m.authorization_expired") == 0)
		op_fail_literal(task, G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "The other device reports the sign in expired");
	else if (g_strcmp0(reason, "m.user_cancelled") == 0)
		op_fail_literal(task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "The other device cancelled the sign in");
	else
	{
		safe = matrix_sanitize_server_text(reason != NULL ? reason : "unknown");
		op_fail(task, g_error_new(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "The other device aborted the sign in: %s",
		                          safe));
	}
	return TRUE;
}

/* Fails because the other side sent something out of order. */
static void
unexpected(
	GTask *task
){
	send_and_fail(task, "m.login.failure", "m.unexpected_message_received",
	              g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
	                                  "Unexpected message from the other device"));
}

static gboolean
run_preconditions(
	MatrixQrLogin *self,
	GError       **error
){
	if (!self->connected || self->done)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                    "Connect the secure channel first");
		return FALSE;
	}
	if (!self->check_confirmed)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "Confirm the check code before signing in");
		return FALSE;
	}
	return TRUE;
}

static void
run_done(
	GTask *task
){
	MatrixQrLogin *self;

	self = g_task_get_source_object(task);
	self->done = TRUE;
	g_task_return_boolean(task, TRUE);
	g_object_unref(task);
}

/* ── Run: existing device ────────────────────────────────────────────── */

static void ex_check_device(GTask *task);

static void
ex_secrets_sent(
	GTask *task
){
	/* The new device closes the session once it read the secrets. */
	run_done(task);
}

/* Shares the cross-signing keys (and the backup key) with the new device. */
static void
ex_send_secrets(
	GTask *task
){
	MatrixQrLogin *self;
	g_autoptr(JsonObject) msg = NULL;
	JsonObject *secrets;
	static const gchar *const names[] = {
		MATRIX_SECRET_CROSS_SIGNING_MASTER,
		MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING,
		MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING,
		MATRIX_SECRET_MEGOLM_BACKUP,
		NULL
	};
	guint i;

	self = g_task_get_source_object(task);
	msg = json_object_new();
	json_object_set_string_member(msg, "type", "m.login.secrets");
	secrets = json_object_new();
	for (i = 0; names[i] != NULL; i++)
	{
		g_autoptr(GBytes) raw = NULL;
		gchar *encoded;

		raw = matrix_crypto_machine_get_local_secret_internal(self->machine, names[i]);
		if (raw == NULL)
			continue;
		encoded = matrix_unpadded_base64_encode(g_bytes_get_data(raw, NULL), g_bytes_get_size(raw));
		json_object_set_string_member(secrets, names[i], encoded);
		matrix_secure_free_string(encoded);
	}
	json_object_set_object_member(msg, "secrets", secrets);
	if (json_object_has_member(secrets, MATRIX_SECRET_MEGOLM_BACKUP) && self->machine->backup_version != NULL)
	{
		JsonObject *backup;

		backup = json_object_new();
		json_object_set_string_member(backup, "algorithm", MATRIX_BACKUP_ALGORITHM);
		json_object_set_string_member(backup, "version", self->machine->backup_version);
		json_object_set_object_member(msg, "backup", backup);
	}
	else if (json_object_has_member(secrets, MATRIX_SECRET_MEGOLM_BACKUP))
		json_object_remove_member(secrets, MATRIX_SECRET_MEGOLM_BACKUP);
	secure_send(task, msg, ex_secrets_sent);
	matrix_e2ee_json_wipe_object(msg);
}

static gboolean
on_device_retry(
	gpointer user_data
){
	ex_check_device(G_TASK(user_data));
	return G_SOURCE_REMOVE;
}

/* After m.login.success: the new device must now exist on the server. */
static void
on_device_appeared(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	g_autoptr(JsonNode) root = NULL;
	g_autoptr(GError) error = NULL;

	task = user_data;
	self = g_task_get_source_object(task);
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root != NULL)
	{
		ex_send_secrets(task);
		return;
	}
	if (g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND) &&
	    g_get_monotonic_time() < op_of(task)->wait_until)
	{
		matrix_timeout_add(matrix_context_of(G_OBJECT(self)), self->poll_ms, on_device_retry, task);
		return;
	}
	send_and_fail(task, "m.login.failure", "m.device_not_found",
	              g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
	                                  "The new device did not appear on the homeserver; no secrets were shared"));
}

static gchar *
device_path(
	MatrixQrLogin *self
){
	g_autofree gchar *escaped = NULL;

	escaped = matrix_http_escape_path_segment(self->device_id);
	return g_strconcat("/_matrix/client/v3/devices/", escaped, NULL);
}

static void
ex_check_device(
	GTask *task
){
	MatrixQrLogin *self;
	g_autofree gchar *path = NULL;

	self = g_task_get_source_object(task);
	if (g_task_return_error_if_cancelled(task))
	{
		g_object_unref(task);
		return;
	}
	path = device_path(self);
	matrix_http_request_async(self->http, "GET", path, NULL, NULL, MATRIX_HTTP_FLAG_NONE, self->cancellable,
	                          on_device_appeared, task);
}

/* The new device's answer to our consent. */
static void
ex_got_result(
	GTask *task
){
	OpData *op;

	op = op_of(task);
	if (check_remote_failure(task, op->msg))
		return;
	if (g_strcmp0(matrix_json_object_get_string(op->msg, "type"), "m.login.success") != 0)
	{
		unexpected(task);
		return;
	}
	op->wait_until = g_get_monotonic_time() + DEVICE_WAIT_MS * 1000;
	ex_check_device(task);
}

static void
ex_accepted_sent(
	GTask *task
){
	secure_receive(task, ex_got_result);
}

/* The device id is free: ask the user to approve the new device. */
static void
ex_open_uri(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	gboolean opened;

	self = g_task_get_source_object(task);
	op = op_of(task);
	opened = FALSE;
	g_signal_emit(self, signals[SIGNAL_VERIFICATION_URI], 0, op->uri, &opened);
	if (!opened)
	{
		send_and_fail(task, "m.login.failure", "m.unable_to_open_verification_uri",
		              g_error_new_literal(G_IO_ERROR, G_IO_ERROR_FAILED, "The verification URI was not opened"));
		return;
	}
	send_simple(task, "m.login.protocol_accepted", NULL, ex_accepted_sent);
}

static void
on_device_probed(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	g_autoptr(JsonNode) root = NULL;
	GError *error;

	task = user_data;
	error = NULL;
	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, &error);
	if (root != NULL)
	{
		send_and_fail(task, "m.login.failure", "m.device_already_exists",
		              g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                                  "The new device asked for a device id that already exists"));
		return;
	}
	if (!g_error_matches(error, MATRIX_SERVER_ERROR, MATRIX_SERVER_ERROR_NOT_FOUND))
	{
		op_fail(task, error);
		return;
	}
	g_error_free(error);
	ex_open_uri(task);
}

/* The new device's m.login.protocol. */
static void
ex_got_protocol(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	const gchar *protocol;
	const gchar *device_id;
	const gchar *uri;
	const gchar *uri_complete;
	g_autofree gchar *path = NULL;

	self = g_task_get_source_object(task);
	op = op_of(task);
	if (check_remote_failure(task, op->msg))
		return;
	if (g_strcmp0(matrix_json_object_get_string(op->msg, "type"), "m.login.protocol") != 0)
	{
		unexpected(task);
		return;
	}
	protocol = matrix_json_object_get_string(op->msg, "protocol");
	device_id = matrix_json_object_get_string(op->msg, "device_id");
	uri = matrix_json_object_get_string(op->msg, "verification_uri");
	uri_complete = matrix_json_object_get_string(op->msg, "verification_uri_complete");
	if (g_strcmp0(protocol, MATRIX_QR_LOGIN_PROTOCOL_DEVICE_AUTHORIZATION_GRANT) != 0)
	{
		send_and_fail(task, "m.login.failure", "m.unsupported_protocol",
		              g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                                  "The new device chose an unsupported login protocol"));
		return;
	}
	/* What we hand to a browser must be a web URL we would accept. */
	if (!matrix_auth_check_text(device_id, 255) || strchr(device_id, ' ') != NULL || uri == NULL ||
	    strlen(uri) > 2048 || !matrix_http_check_url(uri, matrix_http_get_allow_insecure_loopback(self->http), NULL) ||
	    (uri_complete != NULL && (strlen(uri_complete) > 2048 ||
	                              !matrix_http_check_url(uri_complete,
	                                                     matrix_http_get_allow_insecure_loopback(self->http), NULL))))
	{
		unexpected(task);
		return;
	}
	g_free(self->device_id);
	self->device_id = g_strdup(device_id);
	g_free(op->uri);
	op->uri = g_strdup(uri_complete != NULL ? uri_complete : uri);

	/* MSC4108: the device id must not exist yet. */
	path = device_path(self);
	matrix_http_request_async(self->http, "GET", path, NULL, NULL, MATRIX_HTTP_FLAG_NONE, self->cancellable,
	                          on_device_probed, task);
}

static void
ex_protocols_sent(
	GTask *task
){
	secure_receive(task, ex_got_protocol);
}

static void
run_existing(
	GTask *task
){
	MatrixQrLogin *self;
	g_autoptr(JsonObject) msg = NULL;
	JsonArray *protocols;

	self = g_task_get_source_object(task);
	if (!matrix_crypto_machine_has_cross_signing_keys(self->machine))
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                "This device does not hold the cross-signing keys to share");
		return;
	}
	msg = json_object_new();
	json_object_set_string_member(msg, "type", "m.login.protocols");
	protocols = json_array_new();
	json_array_add_string_element(protocols, MATRIX_QR_LOGIN_PROTOCOL_DEVICE_AUTHORIZATION_GRANT);
	json_object_set_array_member(msg, "protocols", protocols);
	json_object_set_string_member(msg, "base_url", matrix_http_get_homeserver(self->http));
	secure_send(task, msg, ex_protocols_sent);
}

/* ── Run: new device ─────────────────────────────────────────────────── */

/* A secret value: unpadded base64 of exactly 32 bytes. */
static gboolean
check_secret_value(
	JsonObject  *secrets,
	const gchar *name,
	gboolean     required
){
	const gchar *value;
	guint8 *raw;
	gsize len;

	value = matrix_json_object_get_string(secrets, name);
	if (value == NULL)
		return !required && !json_object_has_member(secrets, name);
	raw = matrix_unpadded_base64_decode(value, 32, &len, NULL);
	if (raw == NULL)
		return FALSE;
	matrix_secure_wipe(raw, len);
	g_free(raw);
	return len == 32;
}

static void
nd_got_secrets(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	JsonObject *secrets;
	JsonObject *backup;

	self = g_task_get_source_object(task);
	op = op_of(task);
	if (check_remote_failure(task, op->msg))
		return;
	if (g_strcmp0(matrix_json_object_get_string(op->msg, "type"), "m.login.secrets") != 0)
	{
		unexpected(task);
		return;
	}
	secrets = matrix_json_get_object(op->msg, "secrets");
	backup = matrix_json_get_object(op->msg, "backup");
	if (secrets == NULL || !check_secret_value(secrets, MATRIX_SECRET_CROSS_SIGNING_MASTER, TRUE) ||
	    !check_secret_value(secrets, MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING, TRUE) ||
	    !check_secret_value(secrets, MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING, TRUE) ||
	    !check_secret_value(secrets, MATRIX_SECRET_MEGOLM_BACKUP, FALSE) ||
	    (json_object_has_member(secrets, MATRIX_SECRET_MEGOLM_BACKUP) !=
	     (backup != NULL && matrix_json_object_get_string(backup, "version") != NULL &&
	      g_strcmp0(matrix_json_object_get_string(backup, "algorithm"), MATRIX_BACKUP_ALGORITHM) == 0)))
	{
		unexpected(task);
		return;
	}
	if (self->secrets != NULL)
	{
		matrix_e2ee_json_wipe_object(self->secrets);
		json_object_unref(self->secrets);
	}
	self->secrets = matrix_e2ee_json_deep_copy(op->msg);
	/* We read last: close the session. */
	rv_delete(self);
	run_done(task);
}

static void
nd_success_sent(
	GTask *task
){
	secure_receive(task, nd_got_secrets);
}

static void
on_token(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	MatrixSession *session;
	GError *error;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	session = matrix_login_oidc_poll_device_token_finish(MATRIX_LOGIN_OIDC(source), result, &error);
	if (session == NULL)
	{
		if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED))
			send_and_fail(task, "m.login.declined", NULL, error);
		else if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT))
			send_and_fail(task, "m.login.failure", "m.authorization_expired", error);
		else
			op_fail(task, error);
		return;
	}
	g_clear_pointer(&self->session, matrix_session_free);
	self->session = session;
	send_simple(task, "m.login.success", NULL, nd_success_sent);
}

static void
nd_got_accepted(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	const gchar *user_code;

	self = g_task_get_source_object(task);
	op = op_of(task);
	if (check_remote_failure(task, op->msg))
		return;
	if (g_strcmp0(matrix_json_object_get_string(op->msg, "type"), "m.login.protocol_accepted") != 0)
	{
		unexpected(task);
		return;
	}
	user_code = matrix_login_oidc_get_user_code(self->oidc);
	if (user_code != NULL)
		g_signal_emit(self, signals[SIGNAL_USER_CODE], 0, user_code);
	matrix_login_oidc_poll_device_token_async(self->oidc, self->http, self->cancellable, on_token, task);
}

static void
nd_protocol_sent(
	GTask *task
){
	secure_receive(task, nd_got_accepted);
}

static void
on_device_authorized(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	g_autoptr(JsonObject) msg = NULL;
	GError *error;
	const gchar *complete;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	if (!matrix_login_oidc_request_device_authorization_finish(MATRIX_LOGIN_OIDC(source), result, &error))
	{
		send_and_fail(task, "m.login.failure", "m.unsupported_protocol", error);
		return;
	}
	g_free(self->device_id);
	self->device_id = g_strdup(matrix_login_oidc_get_device_id(self->oidc));
	msg = json_object_new();
	json_object_set_string_member(msg, "type", "m.login.protocol");
	json_object_set_string_member(msg, "protocol", MATRIX_QR_LOGIN_PROTOCOL_DEVICE_AUTHORIZATION_GRANT);
	json_object_set_string_member(msg, "device_id", self->device_id);
	json_object_set_string_member(msg, "verification_uri", matrix_login_oidc_get_verification_uri(self->oidc));
	complete = matrix_login_oidc_get_verification_uri_complete(self->oidc);
	if (complete != NULL)
		json_object_set_string_member(msg, "verification_uri_complete", complete);
	secure_send(task, msg, nd_protocol_sent);
}

static void
nd_authorize(
	GTask *task
){
	MatrixQrLogin *self;

	self = g_task_get_source_object(task);
	matrix_login_oidc_request_device_authorization_async(self->oidc, self->http, NULL, self->cancellable,
	                                                     on_device_authorized, task);
}

static void
on_registered(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	GError *error;

	task = user_data;
	error = NULL;
	if (!matrix_login_oidc_register_client_finish(MATRIX_LOGIN_OIDC(source), result, &error))
	{
		send_and_fail(task, "m.login.failure", "m.unsupported_protocol", error);
		return;
	}
	nd_authorize(task);
}

static void
on_discovered(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	GError *error;

	task = user_data;
	self = g_task_get_source_object(task);
	error = NULL;
	if (!matrix_login_oidc_discover_finish(MATRIX_LOGIN_OIDC(source), result, &error) ||
	    !matrix_login_oidc_supports_device_authorization(self->oidc))
	{
		/* Sign in with QR needs next-generation (OAuth 2.0) auth with the
		 * device authorization grant. */
		g_clear_error(&error);
		send_and_fail(task, "m.login.failure", "m.unsupported_protocol",
		              g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                                  "The homeserver does not offer OAuth 2.0 device authorization; sign "
		                                  "in with QR needs next-generation auth"));
		return;
	}
	if (matrix_login_oidc_get_client_id(self->oidc) == NULL)
	{
		matrix_login_oidc_register_client_async(self->oidc, self->http, self->cancellable, on_registered, task);
		return;
	}
	nd_authorize(task);
}

/* The existing device's m.login.protocols. */
static void
nd_got_protocols(
	GTask *task
){
	MatrixQrLogin *self;
	OpData *op;
	JsonArray *protocols;
	gboolean found;
	guint i;

	self = g_task_get_source_object(task);
	op = op_of(task);
	if (check_remote_failure(task, op->msg))
		return;
	if (g_strcmp0(matrix_json_object_get_string(op->msg, "type"), "m.login.protocols") != 0)
	{
		unexpected(task);
		return;
	}
	/* The account lives where the session does. */
	if (!same_base_url(matrix_json_object_get_string(op->msg, "base_url"), self->base_url))
	{
		send_and_fail(task, "m.login.failure", "m.unexpected_message_received",
		              g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                                  "The other device belongs to a different homeserver"));
		return;
	}
	protocols = matrix_json_get_array(op->msg, "protocols");
	found = FALSE;
	for (i = 0; protocols != NULL && i < json_array_get_length(protocols) && i < 64; i++)
	{
		JsonNode *element;

		element = json_array_get_element(protocols, i);
		if (JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING &&
		    g_strcmp0(json_node_get_string(element), MATRIX_QR_LOGIN_PROTOCOL_DEVICE_AUTHORIZATION_GRANT) == 0)
			found = TRUE;
	}
	if (!found)
	{
		send_and_fail(task, "m.login.failure", "m.unsupported_protocol",
		              g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_NOT_SUPPORTED,
		                                  "The other device offers no supported login protocol"));
		return;
	}
	matrix_login_oidc_discover_async(self->oidc, self->http, self->cancellable, on_discovered, task);
}

static void
run_new(
	GTask *task
){
	secure_receive(task, nd_got_protocols);
}

/**
 * matrix_qr_login_run_async:
 * @self: a connected #MatrixQrLogin (check code confirmed on the generator)
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when the sign in completes or fails
 * @user_data: data for @callback
 *
 * Runs MSC4108 over the secure channel.  On the existing device: offers the device authorization grant, checks that the requested device id is free, emits #MatrixQrLogin::verification-uri for the user's consent, waits for the new device's success, checks the device now exists and sends the cross-signing keys and the backup key.  On the new device: discovers the homeserver's OAuth 2.0 server, requests a device authorization, emits #MatrixQrLogin::user-code once the existing device opened the consent page, polls for the token and receives the secrets.  Errors: %G_IO_ERROR_PERMISSION_DENIED (declined), %G_IO_ERROR_TIMED_OUT (expired), %G_IO_ERROR_CANCELLED, %MATRIX_ERROR_NOT_SUPPORTED (no next-gen auth), %MATRIX_ERROR_CRYPTO (tampered channel), %MATRIX_ERROR_UNTRUSTED or %MATRIX_ERROR_PROTOCOL.
 */
void
matrix_qr_login_run_async(
	MatrixQrLogin       *self,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	GError *error;

	g_return_if_fail(MATRIX_IS_QR_LOGIN(self));

	task = op_new(self, cancellable, callback, user_data);
	error = NULL;
	if (!run_preconditions(self, &error))
	{
		op_fail(task, error);
		return;
	}
	if (self->existing)
		run_existing(task);
	else
		run_new(task);
}

/**
 * matrix_qr_login_run_finish:
 * @self: a #MatrixQrLogin
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: %TRUE if the new device signed in (and, on the new device, the secrets arrived)
 */
gboolean
matrix_qr_login_run_finish(
	MatrixQrLogin *self,
	GAsyncResult  *result,
	GError       **error
){
	g_return_val_if_fail(MATRIX_IS_QR_LOGIN(self), FALSE);
	g_return_val_if_fail(g_task_is_valid(result, self), FALSE);
	return g_task_propagate_boolean(G_TASK(result), error);
}

/**
 * matrix_qr_login_get_session:
 * @self: a new-device #MatrixQrLogin
 *
 * Returns: (transfer none) (nullable): the new session once matrix_qr_login_run_finish() succeeded
 */
MatrixSession *
matrix_qr_login_get_session(
	MatrixQrLogin *self
){
	g_return_val_if_fail(MATRIX_IS_QR_LOGIN(self), NULL);
	return self->session;
}

/**
 * matrix_qr_login_get_user_code:
 * @self: a new-device #MatrixQrLogin
 *
 * Returns: (transfer none) (nullable): the device authorization's user code, to display while the user approves
 */
const gchar *
matrix_qr_login_get_user_code(
	MatrixQrLogin *self
){
	g_return_val_if_fail(MATRIX_IS_QR_LOGIN(self), NULL);
	return self->oidc != NULL ? matrix_login_oidc_get_user_code(self->oidc) : NULL;
}

/* ── Importing the shared secrets (new device) ───────────────────────── */

/* Decodes the 32-byte secret @name from the received message. */
static GBytes *
secret_bytes(
	JsonObject  *secrets,
	const gchar *name
){
	const gchar *value;
	guint8 *raw;
	gsize len;

	value = matrix_json_object_get_string(secrets, name);
	if (value == NULL)
		return NULL;
	raw = matrix_unpadded_base64_decode(value, 32, &len, NULL);
	if (raw == NULL)
		return NULL;
	return matrix_secure_bytes_new_take(raw, len);
}

static void
import_finish(
	GTask *task
){
	MatrixCryptoMachine *machine;
	OpData *op;

	machine = g_object_get_data(G_OBJECT(task), "machine");
	op = op_of(task);
	if (machine->self_signing_seed != NULL)
		matrix_crypto_machine_sign_own_device_internal(machine, machine->device_id);
	matrix_crypto_machine_emit_devices_changed_internal(machine, machine->user_id);
	if (op->pending != NULL)
	{
		fail_pending(task);
		return;
	}
	g_task_return_int(task, op->imported);
	g_object_unref(task);
}

static void
on_backup_checked(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	MatrixCryptoMachine *machine;
	OpData *op;
	g_autoptr(GBytes) key = NULL;
	g_autoptr(GError) error = NULL;
	const gchar *version;

	task = user_data;
	self = g_task_get_source_object(task);
	machine = MATRIX_CRYPTO_MACHINE(source);
	op = op_of(task);
	matrix_crypto_machine_check_key_backup_finish(machine, result, &error);
	version = matrix_json_object_get_string(matrix_json_get_object(self->secrets, "backup"), "version");
	key = secret_bytes(matrix_json_get_object(self->secrets, "secrets"), MATRIX_SECRET_MEGOLM_BACKUP);
	/* Only for the backup the server currently has, and only if the key
	 * matches its public key (checked by the import). */
	if (key != NULL && g_strcmp0(version, machine->backup_version) == 0 &&
	    matrix_crypto_machine_import_backup_key_internal(machine, key, NULL))
		op->imported++;
	import_finish(task);
}

static void
on_own_keys(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	MatrixQrLogin *self;
	MatrixCryptoMachine *machine;
	OpData *op;
	JsonObject *secrets;
	g_autoptr(GError) error = NULL;
	static const gchar *const names[] = {
		MATRIX_SECRET_CROSS_SIGNING_MASTER,
		MATRIX_SECRET_CROSS_SIGNING_SELF_SIGNING,
		MATRIX_SECRET_CROSS_SIGNING_USER_SIGNING,
		NULL
	};
	guint i;

	task = user_data;
	self = g_task_get_source_object(task);
	machine = MATRIX_CRYPTO_MACHINE(source);
	op = op_of(task);
	if (!matrix_crypto_machine_ensure_devices_finish_internal(machine, result, &error))
	{
		op_fail(task, g_steal_pointer(&error));
		return;
	}

	/* Each seed must match the key the server lists for us: a hostile
	 * channel peer cannot install another identity. */
	secrets = matrix_json_get_object(self->secrets, "secrets");
	for (i = 0; names[i] != NULL; i++)
	{
		g_autoptr(GBytes) seed = NULL;
		GError *import_error;

		import_error = NULL;
		seed = secret_bytes(secrets, names[i]);
		if (seed != NULL && matrix_crypto_machine_import_cross_signing_seed_internal(machine, names[i], seed,
		                                                                              &import_error))
			op->imported++;
		else if (op->pending == NULL)
			op->pending = import_error != NULL ? import_error :
			              g_error_new_literal(MATRIX_ERROR, MATRIX_ERROR_DECODE, "A shared secret is malformed");
		else
			g_clear_error(&import_error);
	}
	if (json_object_has_member(secrets, MATRIX_SECRET_MEGOLM_BACKUP))
	{
		matrix_crypto_machine_check_key_backup_async(machine, NULL, on_backup_checked, task);
		return;
	}
	import_finish(task);
}

/**
 * matrix_qr_login_import_secrets_async:
 * @self: a new-device #MatrixQrLogin after a successful run
 * @machine: the started #MatrixCryptoMachine of the new session
 * @cancellable: (nullable): a #GCancellable
 * @callback: called when done
 * @user_data: data for @callback
 *
 * Imports the secrets the existing device shared: each cross-signing key only if its public key is the one the homeserver lists for the user (as for secret storage), and the backup key only for the current backup version and only if it matches the backup's public key.  Then this device signs itself with the self-signing key.  Fails with %MATRIX_ERROR_UNTRUSTED if a cross-signing key does not match (the others are still imported).
 */
void
matrix_qr_login_import_secrets_async(
	MatrixQrLogin       *self,
	MatrixCryptoMachine *machine,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	const gchar *users[2];

	g_return_if_fail(MATRIX_IS_QR_LOGIN(self));
	g_return_if_fail(MATRIX_IS_CRYPTO_MACHINE(machine));

	task = op_new(self, cancellable, callback, user_data);
	if (self->existing || self->secrets == NULL || self->session == NULL)
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT, "No secrets were received");
		return;
	}
	if (!machine->ready || g_strcmp0(machine->user_id, matrix_session_get_user_id(self->session)) != 0 ||
	    g_strcmp0(machine->device_id, matrix_session_get_device_id(self->session)) != 0)
	{
		op_fail_literal(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                "The machine must be started for the session this sign in created");
		return;
	}
	g_object_set_data_full(G_OBJECT(task), "machine", g_object_ref(machine), g_object_unref);
	users[0] = machine->user_id;
	users[1] = NULL;
	matrix_crypto_machine_ensure_devices_async_internal(machine, users, NULL, on_own_keys, task);
}

/**
 * matrix_qr_login_import_secrets_finish:
 * @self: a #MatrixQrLogin
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Returns: the number of secrets imported
 */
guint
matrix_qr_login_import_secrets_finish(
	MatrixQrLogin *self,
	GAsyncResult  *result,
	GError       **error
){
	gssize n;

	g_return_val_if_fail(MATRIX_IS_QR_LOGIN(self), 0);
	g_return_val_if_fail(g_task_is_valid(result, self), 0);
	n = g_task_propagate_int(G_TASK(result), error);
	return n > 0 ? (guint)n : 0;
}

/* ── Cancel ──────────────────────────────────────────────────────────── */

static void
on_farewell(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(JsonNode) root = NULL;

	root = matrix_http_request_finish(MATRIX_HTTP(source), result, NULL, NULL);
	(void)user_data;
}

/**
 * matrix_qr_login_cancel:
 * @self: a #MatrixQrLogin
 *
 * Abandons the sign in: tells the other device (m.login.failure with m.user_cancelled) when the channel is up, and stops every pending operation (they fail with %G_IO_ERROR_CANCELLED).
 */
void
matrix_qr_login_cancel(
	MatrixQrLogin *self
){
	g_return_if_fail(MATRIX_IS_QR_LOGIN(self));

	if (self->connected && !self->done && self->token != NULL)
	{
		g_autoptr(JsonObject) msg = NULL;
		g_autoptr(JsonNode) node = NULL;
		g_autoptr(GBytes) plaintext = NULL;
		g_autoptr(GBytes) aad = NULL;
		g_autofree gchar *sealed = NULL;
		g_autofree gchar *txn = NULL;

		msg = json_object_new();
		json_object_set_string_member(msg, "type", "m.login.failure");
		json_object_set_string_member(msg, "reason", "m.user_cancelled");
		node = json_node_new(JSON_NODE_OBJECT);
		json_node_set_object(node, msg);
		plaintext = matrix_json_to_secure_bytes(node);
		aad = build_aad(self, self->token);
		sealed = matrix_secure_channel_seal(self->channel, plaintext, aad, NULL);
		txn = matrix_random_token(16, NULL);
		if (sealed != NULL && txn != NULL)
		{
			g_autoptr(JsonBuilder) builder = NULL;
			g_autoptr(JsonNode) body = NULL;
			g_autofree gchar *url = NULL;

			builder = json_builder_new();
			json_builder_begin_object(builder);
			json_builder_set_member_name(builder, "sequence_token");
			json_builder_add_string_value(builder, self->token);
			json_builder_set_member_name(builder, "data");
			json_builder_add_string_value(builder, sealed);
			json_builder_end_object(builder);
			body = json_builder_get_root(builder);
			url = g_strconcat(self->rendezvous_url, "/", txn, NULL);
			matrix_http_request_url_async(self->http, "PUT", url, NULL, body, MATRIX_HTTP_FLAG_NO_AUTH, NULL,
			                              on_farewell, NULL);
		}
	}
	self->done = TRUE;
	g_cancellable_cancel(self->cancellable);
}
