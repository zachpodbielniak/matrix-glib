/* matrix-crypto-devices.c - device tracking, key queries, signatures and trust
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Device lists are fetched with /keys/query for every tracked user (us,
 * and members of encrypted rooms we send to).  Nothing from a response is
 * believed until it checks out:
 *   - a device object must name the same user_id and device_id it is
 *     listed under, carry ed25519:<id> and curve25519:<id> keys and be
 *     signed by its own ed25519 key (else it is dropped and reported);
 *   - a device id we already know whose keys changed is treated as a new,
 *     untrusted device (local trust reset, outbound sessions rotated,
 *     security warning): the server must not be able to swap keys under
 *     a verified device;
 *   - cross-signing keys must name the user and the right usage, carry
 *     exactly one Ed25519 key, and (self-signing, user-signing) be signed
 *     by the master key; a master key that differs from the one we saw
 *     before is an identity reset: the identity is flagged changed and
 *     loses any verification.
 * Trust: our identity is trusted when this device holds the master key
 * or verified it interactively; another user's identity when our
 * (trusted) user-signing key signed their master key, or we verified it
 * interactively.  A device is cross-signing trusted when its owner's
 * trusted identity's self-signing key signed it.
 */

#include "e2ee/matrix-crypto-machine-private.h"

#include <string.h>

#define ED25519_B64_LEN (43)

/* ── JSON signatures ─────────────────────────────────────────────────── */

/* "a|b": the separator never occurs in user ids or base64 keys. */
gchar *
matrix_e2ee_pair_key(
	const gchar *a,
	const gchar *b
){
	return g_strconcat(a, "|", b, NULL);
}

/* Whether @key is a well-formed unpadded base64 32-byte key. */
static gboolean
valid_key(
	const gchar *key
){
	gsize i;

	if (key == NULL || strlen(key) != ED25519_B64_LEN)
		return FALSE;
	for (i = 0; i < ED25519_B64_LEN; i++)
		if (!g_ascii_isalnum(key[i]) && key[i] != '+' && key[i] != '/')
			return FALSE;
	return TRUE;
}

/* Verifies signatures[@signer_user_id][@key_id] over @object with
 * @public_key.  Missing signature: MATRIX_ERROR_SIGNATURE. */
gboolean
matrix_e2ee_verify_json_signature(
	MatrixCryptoProvider *provider,
	JsonObject           *object,
	const gchar          *signer_user_id,
	const gchar          *key_id,
	const gchar          *public_key,
	GError              **error
){
	g_autofree gchar *canonical = NULL;
	g_autoptr(GBytes) message = NULL;
	const gchar *signature;
	JsonObject *signatures;

	signatures = matrix_json_get_object(matrix_json_get_object(object, "signatures"), signer_user_id);
	signature = signatures != NULL ? matrix_json_object_get_string(signatures, key_id) : NULL;
	if (signature == NULL || strlen(signature) > 128)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_SIGNATURE, "Missing signature");
		return FALSE;
	}
	canonical = matrix_canonical_json_signable(object, error);
	if (canonical == NULL)
		return FALSE;
	message = g_bytes_new(canonical, strlen(canonical));
	return matrix_crypto_provider_ed25519_verify(provider, public_key, message, signature, error);
}

/* Adds signatures[@user_id][@key_id] = @signature to @object (mutable). */
void
matrix_e2ee_add_signature(
	JsonObject  *object,
	const gchar *user_id,
	const gchar *key_id,
	const gchar *signature
){
	JsonObject *signatures;
	JsonObject *mine;

	signatures = matrix_json_get_object(object, "signatures");
	if (signatures == NULL)
	{
		signatures = json_object_new();
		json_object_set_object_member(object, "signatures", signatures);
	}
	mine = matrix_json_get_object(signatures, user_id);
	if (mine == NULL)
	{
		mine = json_object_new();
		json_object_set_object_member(signatures, user_id, mine);
	}
	json_object_set_string_member(mine, key_id, signature);
}

/* Signs @object's signable form with the Ed25519 seed @seed. */
gchar *
matrix_e2ee_sign_with_seed(
	MatrixCryptoProvider *provider,
	GBytes               *seed,
	JsonObject           *object,
	GError              **error
){
	g_autofree gchar *canonical = NULL;
	g_autoptr(GBytes) message = NULL;

	canonical = matrix_canonical_json_signable(object, error);
	if (canonical == NULL)
		return NULL;
	message = g_bytes_new(canonical, strlen(canonical));
	return matrix_crypto_provider_ed25519_sign(provider, seed, message, error);
}

/* Validates a cross-signing key object for @user_id/@usage and returns
 * its single Ed25519 public key. */
gchar *
matrix_e2ee_cross_signing_key(
	JsonObject  *key,
	const gchar *user_id,
	const gchar *usage,
	GError     **error
){
	JsonArray *usages;
	JsonObject *keys;
	JsonObjectIter iter;
	const gchar *key_id;
	JsonNode *value;
	const gchar *found;
	gboolean has_usage;
	guint i;

	if (key == NULL || g_strcmp0(matrix_json_object_get_string(key, "user_id"), user_id) != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED, "Cross-signing key for another user");
		return NULL;
	}
	usages = matrix_json_get_array(key, "usage");
	has_usage = FALSE;
	for (i = 0; usages != NULL && i < json_array_get_length(usages); i++)
	{
		JsonNode *u;

		u = json_array_get_element(usages, i);
		if (JSON_NODE_HOLDS_VALUE(u) && json_node_get_value_type(u) == G_TYPE_STRING &&
		    g_strcmp0(json_node_get_string(u), usage) == 0)
			has_usage = TRUE;
	}
	keys = matrix_json_get_object(key, "keys");
	if (!has_usage || keys == NULL || json_object_get_size(keys) != 1)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed cross-signing key");
		return NULL;
	}
	found = NULL;
	json_object_iter_init(&iter, keys);
	while (json_object_iter_next(&iter, &key_id, &value))
	{
		const gchar *pub;

		pub = JSON_NODE_HOLDS_VALUE(value) && json_node_get_value_type(value) == G_TYPE_STRING ?
		      json_node_get_string(value) : NULL;
		/* The key id must be ed25519:<the key itself>. */
		if (g_str_has_prefix(key_id, "ed25519:") && valid_key(pub) && strcmp(key_id + 8, pub) == 0)
			found = pub;
	}
	if (found == NULL)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Malformed cross-signing key");
		return NULL;
	}
	return g_strdup(found);
}

/* A deep, mutable copy of @object (json-glib copies are shallow). */
JsonObject *
matrix_e2ee_json_deep_copy(
	JsonObject *object
){
	g_autoptr(JsonNode) node = NULL;
	g_autoptr(JsonParser) parser = NULL;
	g_autofree gchar *json = NULL;
	JsonNode *root;

	json = matrix_json_object_to_string(object);
	parser = json_parser_new();
	if (!json_parser_load_from_data(parser, json, -1, NULL))
	{
		matrix_secure_wipe(json, strlen(json));
		return json_object_new();
	}
	matrix_secure_wipe(json, strlen(json));
	root = json_parser_get_root(parser);
	if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root))
		return json_object_new();
	return json_object_ref(json_node_get_object(root));
}

/* Wipes every string inside @object in place. */
void
matrix_e2ee_json_wipe_object(
	JsonObject *object
){
	g_autoptr(JsonNode) node = NULL;

	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, object);
	matrix_json_wipe(node);
}

/* Frees a heap GWeakRef. */
void
matrix_e2ee_weak_ref_free(
	gpointer data
){
	g_weak_ref_clear((GWeakRef *)data);
	g_free(data);
}

/* ── User records ────────────────────────────────────────────────────── */

void
matrix_user_devices_free(
	gpointer data
){
	MatrixUserDevices *user;

	user = data;
	g_free(user->user_id);
	g_hash_table_unref(user->devices);
	g_clear_object(&user->identity);
	g_free(user);
}

MatrixUserDevices *
matrix_crypto_machine_lookup_user_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	return g_hash_table_lookup(self->users, user_id);
}

/* The state of @user_id's homeserver. */
static MatrixServerState *
ensure_server(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	MatrixServerState *server;
	const gchar *name;

	name = strchr(user_id, ':');
	name = name != NULL ? name + 1 : "";
	server = g_hash_table_lookup(self->servers, name);
	if (server == NULL)
	{
		server = g_new0(MatrixServerState, 1);
		server->name = g_strdup(name);
		g_hash_table_insert(self->servers, server->name, server);
	}
	return server;
}

MatrixUserDevices *
matrix_crypto_machine_ensure_user_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	MatrixUserDevices *user;

	user = g_hash_table_lookup(self->users, user_id);
	if (user == NULL)
	{
		user = g_new0(MatrixUserDevices, 1);
		user->user_id = g_strdup(user_id);
		user->devices = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, g_object_unref);
		user->server = ensure_server(self, user_id);
		g_hash_table_insert(self->users, user->user_id, user);
	}
	return user;
}

/* The non-deleted device of @user_id whose Curve25519 key is @curve. */
MatrixDevice *
matrix_crypto_machine_device_by_curve_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *curve25519
){
	MatrixUserDevices *user;
	GHashTableIter iter;
	gpointer value;

	if (user_id == NULL || curve25519 == NULL)
		return NULL;
	user = g_hash_table_lookup(self->users, user_id);
	if (user == NULL)
		return NULL;
	g_hash_table_iter_init(&iter, user->devices);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixDevice *device;

		device = value;
		if (!device->deleted && g_strcmp0(device->curve25519, curve25519) == 0)
			return device;
	}
	return NULL;
}

/* Starts tracking @user_ids (new ones are outdated). */
void
matrix_crypto_machine_track_users_internal(
	MatrixCryptoMachine *self,
	const gchar * const *user_ids
){
	guint i;

	for (i = 0; user_ids != NULL && user_ids[i] != NULL; i++)
	{
		MatrixUserDevices *user;

		if (!matrix_id_is_valid_user_id(user_ids[i]))
			continue;
		user = matrix_crypto_machine_ensure_user_internal(self, user_ids[i]);
		if (!user->tracked)
		{
			user->tracked = TRUE;
			user->outdated = TRUE;
			user->serial++;
		}
	}
}

/* Applies a sync device_lists section. */
void
matrix_crypto_machine_mark_outdated_internal(
	MatrixCryptoMachine *self,
	const gchar * const *changed,
	const gchar * const *left
){
	guint i;

	for (i = 0; changed != NULL && changed[i] != NULL; i++)
	{
		MatrixUserDevices *user;

		user = g_hash_table_lookup(self->users, changed[i]);
		if (user != NULL && user->tracked)
		{
			user->outdated = TRUE;
			user->serial++;
			user->query_retry_us = 0;   /* their server is there */
			user->server->claim_retry_us = 0;
		}
	}
	for (i = 0; left != NULL && left[i] != NULL; i++)
	{
		MatrixUserDevices *user;

		/* We no longer share a room: stop tracking (but keep what we
		 * know, so trust survives a later re-join).  Never ourselves. */
		user = g_hash_table_lookup(self->users, left[i]);
		if (user != NULL && g_strcmp0(left[i], self->user_id) != 0)
		{
			user->tracked = FALSE;
			matrix_crypto_machine_save_user_internal(self, user);
		}
	}
}

/* ── Processing a /keys/query response ───────────────────────────────── */

/* Validates one device object; returns its (ed25519, curve25519) keys. */
static gboolean
check_device_keys(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	const gchar         *device_id,
	JsonObject          *keys_json,
	gchar              **ed25519,
	gchar              **curve25519,
	GError             **error
){
	JsonObject *keys;
	g_autofree gchar *ed_id = NULL;
	g_autofree gchar *curve_id = NULL;
	const gchar *ed;
	const gchar *curve;

	/* 1. The object names exactly the user and device it is listed as. */
	if (g_strcmp0(matrix_json_object_get_string(keys_json, "user_id"), user_id) != 0 ||
	    g_strcmp0(matrix_json_object_get_string(keys_json, "device_id"), device_id) != 0)
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_UNTRUSTED,
		                    "Device keys name a different user or device than they are listed under");
		return FALSE;
	}

	/* 2. Both identity keys are present and well-formed. */
	keys = matrix_json_get_object(keys_json, "keys");
	ed_id = g_strconcat("ed25519:", device_id, NULL);
	curve_id = g_strconcat("curve25519:", device_id, NULL);
	ed = keys != NULL ? matrix_json_object_get_string(keys, ed_id) : NULL;
	curve = keys != NULL ? matrix_json_object_get_string(keys, curve_id) : NULL;
	if (!valid_key(ed) || !valid_key(curve))
	{
		g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL, "Device keys are malformed");
		return FALSE;
	}

	/* 3. The device signed them itself. */
	if (!matrix_e2ee_verify_json_signature(self->provider, keys_json, user_id, ed_id, ed, error))
	{
		g_prefix_error(error, "Device self-signature: ");
		return FALSE;
	}
	*ed25519 = g_strdup(ed);
	*curve25519 = g_strdup(curve);
	return TRUE;
}

/* Merges a verified device into @user; returns TRUE if anything changed. */
static gboolean
apply_device(
	MatrixCryptoMachine *self,
	MatrixUserDevices   *user,
	const gchar         *device_id,
	JsonObject          *keys_json,
	gchar               *ed25519,
	gchar               *curve25519
){
	MatrixDevice *device;
	JsonObject *unsigned_obj;
	const gchar *name;

	device = g_hash_table_lookup(user->devices, device_id);
	if (device != NULL && (g_strcmp0(device->ed25519, ed25519) != 0 ||
	                       g_strcmp0(device->curve25519, curve25519) != 0))
	{
		g_autofree gchar *msg = NULL;

		/* Same id, new keys: a new device as far as trust goes. */
		msg = g_strdup_printf("The identity keys of device %s of %s changed; it is now an unverified device",
		                      device_id, user->user_id);
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED, msg);
		matrix_device_set_local_trust_internal(device, MATRIX_DEVICE_LOCAL_TRUST_UNSET);
		g_clear_pointer(&device->sign_for, g_free);
		matrix_crypto_machine_invalidate_outbound_internal(self, user->user_id);
	}
	if (device == NULL)
	{
		device = matrix_device_new_internal(user->user_id, device_id);
		g_hash_table_insert(user->devices, device->device_id, device);
		/* This very device is verified by definition (its keys were
		 * checked to be ours above). */
		if (g_strcmp0(user->user_id, self->user_id) == 0 && g_strcmp0(device_id, self->device_id) == 0)
			device->local_trust = MATRIX_DEVICE_LOCAL_TRUST_VERIFIED;
	}
	g_free(device->ed25519);
	device->ed25519 = ed25519;
	g_free(device->curve25519);
	device->curve25519 = curve25519;
	g_clear_pointer(&device->keys, json_object_unref);
	device->keys = json_object_ref(keys_json);
	device->deleted = FALSE;
	/* MSC3814: covered by the device's own signature. */
	device->dehydrated = matrix_json_get_bool(keys_json, "dehydrated", FALSE);
	g_strfreev(device->algorithms);
	device->algorithms = matrix_json_array_to_id_strv(matrix_json_get_array(keys_json, "algorithms"), NULL, 16);
	unsigned_obj = matrix_json_get_object(keys_json, "unsigned");
	name = unsigned_obj != NULL ? matrix_json_object_get_string(unsigned_obj, "device_display_name") : NULL;
	g_free(device->display_name);
	device->display_name = name != NULL ? matrix_sanitize_server_text(name) : NULL;
	return TRUE;
}

/* Applies the device_keys of one user. */
static void
apply_user_devices(
	MatrixCryptoMachine *self,
	MatrixUserDevices   *user,
	JsonObject          *devices
){
	g_autoptr(GHashTable) seen = NULL;
	JsonObjectIter iter;
	const gchar *device_id;
	JsonNode *value;
	GHashTableIter hiter;
	gpointer hvalue;
	guint n;

	seen = g_hash_table_new(g_str_hash, g_str_equal);
	n = 0;
	json_object_iter_init(&iter, devices);
	while (json_object_iter_next(&iter, &device_id, &value))
	{
		g_autoptr(GError) error = NULL;
		gchar *ed = NULL;
		gchar *curve = NULL;

		if (++n > MATRIX_E2EE_MAX_DEVICES_PER_USER)
			break;
		if (!JSON_NODE_HOLDS_OBJECT(value) || *device_id == '\0' || strlen(device_id) > 255)
			continue;
		if (!check_device_keys(self, user->user_id, device_id, json_node_get_object(value), &ed, &curve, &error))
		{
			g_autofree gchar *msg = NULL;

			msg = g_strdup_printf("Ignored device %s of %s: %s", device_id, user->user_id, error->message);
			matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_SIGNATURE, msg);
			continue;
		}

		/* Our own device must be exactly us. */
		if (g_strcmp0(user->user_id, self->user_id) == 0 && g_strcmp0(device_id, self->device_id) == 0 &&
		    (g_strcmp0(ed, self->ed25519) != 0 || g_strcmp0(curve, self->curve25519) != 0))
		{
			matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED,
			                                                "The server lists different keys for this device");
			g_free(ed);
			g_free(curve);
			continue;
		}
		g_hash_table_add(seen, (gpointer)device_id);
		apply_device(self, user, device_id, json_node_get_object(value), ed, curve);
	}

	/* Devices no longer listed are gone (their sessions must rotate). */
	g_hash_table_iter_init(&hiter, user->devices);
	while (g_hash_table_iter_next(&hiter, NULL, &hvalue))
	{
		MatrixDevice *device;

		device = hvalue;
		if (!device->deleted && !g_hash_table_contains(seen, device->device_id))
		{
			device->deleted = TRUE;
			matrix_crypto_machine_invalidate_outbound_internal(self, user->user_id);
		}
	}
}

/* Applies the cross-signing keys of one user. */
static void
apply_identity(
	MatrixCryptoMachine *self,
	MatrixUserDevices   *user,
	JsonObject          *master,
	JsonObject          *self_signing,
	JsonObject          *user_signing
){
	g_autoptr(GError) error = NULL;
	g_autofree gchar *master_key = NULL;
	g_autofree gchar *ssk = NULL;
	g_autofree gchar *usk = NULL;
	g_autofree gchar *master_id = NULL;
	MatrixUserIdentity *identity;

	if (master == NULL)
		return;
	master_key = matrix_e2ee_cross_signing_key(master, user->user_id, "master", &error);
	if (master_key == NULL)
	{
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED, error->message);
		return;
	}
	master_id = g_strconcat("ed25519:", master_key, NULL);

	/* Sub-keys only with a valid signature by this master key. */
	if (self_signing != NULL)
	{
		ssk = matrix_e2ee_cross_signing_key(self_signing, user->user_id, "self_signing", NULL);
		if (ssk != NULL && !matrix_e2ee_verify_json_signature(self->provider, self_signing, user->user_id,
		                                                       master_id, master_key, NULL))
			g_clear_pointer(&ssk, g_free);
	}
	if (user_signing != NULL)
	{
		usk = matrix_e2ee_cross_signing_key(user_signing, user->user_id, "user_signing", NULL);
		if (usk != NULL && !matrix_e2ee_verify_json_signature(self->provider, user_signing, user->user_id,
		                                                       master_id, master_key, NULL))
			g_clear_pointer(&usk, g_free);
	}

	identity = user->identity;
	if (identity == NULL)
	{
		identity = matrix_user_identity_new_internal(user->user_id);
		user->identity = identity;
	}
	else if (identity->master_key != NULL && g_strcmp0(identity->master_key, master_key) != 0)
	{
		g_autofree gchar *msg = NULL;
		gboolean was_verified;

		/* Identity reset: the new identity starts untrusted. */
		was_verified = identity->verified || identity->previously_verified;
		identity->changed = TRUE;
		g_clear_pointer(&identity->verified_master, g_free);
		matrix_user_identity_set_verified_internal(identity, FALSE);
		identity->previously_verified = was_verified;
		msg = g_strdup_printf("The cross-signing identity of %s changed%s", user->user_id,
		                      was_verified ? " (it was verified)" : "");
		matrix_crypto_machine_security_warning_internal(self, MATRIX_ERROR_UNTRUSTED, msg);
		matrix_crypto_machine_invalidate_outbound_internal(self, user->user_id);
		matrix_crypto_machine_emit_identity_changed_internal(self, user->user_id, was_verified);
	}
	g_free(identity->master_key);
	identity->master_key = g_steal_pointer(&master_key);
	g_free(identity->self_signing_key);
	identity->self_signing_key = g_steal_pointer(&ssk);
	g_free(identity->user_signing_key);
	identity->user_signing_key = g_steal_pointer(&usk);
	g_clear_pointer(&identity->master, json_object_unref);
	identity->master = json_object_ref(master);
	g_clear_pointer(&identity->self_signing, json_object_unref);
	identity->self_signing = self_signing != NULL && identity->self_signing_key != NULL ?
	                         json_object_ref(self_signing) : NULL;
	g_clear_pointer(&identity->user_signing, json_object_unref);
	identity->user_signing = user_signing != NULL && identity->user_signing_key != NULL ?
	                         json_object_ref(user_signing) : NULL;
}

/* Whether the server of @user_id is under the response's "failures": it
 * could not be asked. */
gboolean
matrix_e2ee_server_failed(
	JsonObject  *response,
	const gchar *user_id
){
	JsonObject *failures;
	const gchar *server;

	failures = matrix_json_get_object(response, "failures");
	server = strchr(user_id, ':');
	return failures != NULL && server != NULL && json_object_has_member(failures, server + 1);
}

/*
 * no_answer:
 * Whether the response says nothing about @user_id because their server
 * could not be asked: it is under "failures" and lists no device.  That
 * is not "this user has no devices".
 */
static gboolean
no_answer(
	JsonObject  *response,
	const gchar *user_id
){
	JsonObject *device_keys;
	JsonObject *devices;

	if (!matrix_e2ee_server_failed(response, user_id))
		return FALSE;
	device_keys = matrix_json_get_object(response, "device_keys");
	devices = device_keys != NULL ? matrix_json_get_object(device_keys, user_id) : NULL;
	return devices == NULL || json_object_get_size(devices) == 0;
}

/* ── Servers that do not answer ──────────────────────────────────────── */

gint64 matrix_e2ee_clock_skew_us;

gint64
matrix_e2ee_monotonic_us(void)
{
	return g_get_monotonic_time() + matrix_e2ee_clock_skew_us;
}

gint64
matrix_e2ee_real_ms(void)
{
	return (g_get_real_time() + matrix_e2ee_clock_skew_us) / 1000;
}

void
matrix_server_state_free_internal(
	gpointer data
){
	MatrixServerState *server = data;

	g_free(server->name);
	g_free(server);
}

/* When (monotonic) to ask again a server that failed @failures times. */
static gint64
next_try(
	guint failures
){
	gint64 wait;

	/* 64 bits wide: G_USEC_PER_SEC is an int, and the ninth failure's wait
	 * was negative, that is over */
	wait = (gint64)MATRIX_E2EE_QUERY_RETRY_US << MIN(failures - 1, 10);
	return matrix_e2ee_monotonic_us() + MIN(wait, MATRIX_E2EE_QUERY_RETRY_MAX_US);
}

/* Puts off the next query about a user by what their failures earn. */
static void
back_off(
	MatrixUserDevices *user
){
	user->query_retry_us = next_try(user->query_failures);
	user->server->query_paused = TRUE;
}

/*
 * Our homeserver answered, and says that the server of some user did not:
 * their devices may be there or gone for good, nobody knows.  A message
 * waits for such a server for MATRIX_E2EE_GRACE_MS, once
 * (wait_for_servers() in matrix-crypto-megolm.c); then it goes to
 * everybody else, and the server is asked now and then.
 *
 * The wait is the server's, not a user's or a message's, and an answer
 * does not earn it another by itself: a server that answers now and then,
 * with nothing in it, would have every message wait.  It has to have been
 * of use since (a key, a list with a device), and an hour has to pass.
 */
static void
server_failed(
	MatrixServerState *server
){
	gint64 now = matrix_e2ee_real_ms();

	if (server->grace_ms != 0 &&
	    (!server->useful || now - server->grace_ms < MATRIX_E2EE_GRACE_INTERVAL_MS))
		return;
	server->grace_ms = now;
	server->useful = FALSE;
}

/* Whether a failure of @server is one of those of the wait for it. */
static gboolean
let_pass(
	MatrixServerState *server,
	guint             *leeway
){
	if (matrix_server_state_awaited_internal(server))
		*leeway = MATRIX_E2EE_LEEWAY;
	if (*leeway == 0)
		return FALSE;
	(*leeway)--;
	return TRUE;
}

/* Records whether @server @answered a claim. */
void
matrix_server_state_claimed_internal(
	MatrixServerState *server,
	gboolean           answered
){
	server->silent = !answered;
	if (answered)
	{
		server->claim_failures = 0;
		server->claim_leeway = 0;
		server->claim_retry_us = 0;
		return;
	}
	server_failed(server);
	/* The wait asks every few seconds: counted, those failures alone made
	 * the first pause longer than a minute, and a server back after a
	 * short outage was left out of every message until then. */
	if (let_pass(server, &server->claim_leeway))
		return;
	server->claim_failures++;
	server->claim_retry_us = next_try(server->claim_failures);
}

/* Counts a query about @user that their server did not answer, and puts
 * off the next one; like a claim, once for all those of the wait. */
static void
query_failed(
	MatrixUserDevices *user
){
	gboolean passed;

	server_failed(user->server);
	/* Those of the wait together count as one, and so does the first after
	 * them: not as none, or unlisted_recipient() takes the user for one
	 * whose server was not asked. */
	passed = let_pass(user->server, &user->query_leeway);
	if (user->query_failures == 0 || (!passed && !user->query_passed))
		user->query_failures++;
	user->query_passed = passed;
	back_off(user);
}

/*
 * The server of @user_id sent something or answered: it is asked again
 * with the next message, not when the pause its silence earned is over.
 * How often it failed stays counted, for the next pause.
 */
void
matrix_crypto_machine_server_alive_internal(
	MatrixCryptoMachine *self,
	const gchar         *user_id
){
	MatrixUserDevices *user;
	MatrixServerState *server;
	GHashTableIter iter;
	gpointer value;
	gint64 now;

	user = user_id != NULL ? matrix_crypto_machine_lookup_user_internal(self, user_id) : NULL;
	if (user == NULL || g_strcmp0(user_id, self->user_id) == 0)
		return;
	server = user->server;
	now = matrix_e2ee_monotonic_us();
	if ((server->claim_retry_us <= now && !server->query_paused) ||
	    (server->alive_us != 0 && now - server->alive_us < MATRIX_E2EE_ALIVE_INTERVAL_US))
		return;
	server->alive_us = now;
	server->claim_retry_us = 0;
	if (!server->query_paused)
		return;
	server->query_paused = FALSE;
	g_hash_table_iter_init(&iter, self->users);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		user = value;
		if (user->server == server)
			user->query_retry_us = 0;
	}
}

/* Whether messages still wait for @server, which did not answer. */
gboolean
matrix_server_state_awaited_internal(
	MatrixServerState *server
){
	gint64 age;

	if (server->grace_ms == 0)
		return FALSE;
	age = matrix_e2ee_real_ms() - server->grace_ms;
	/* negative: the clock was set back, so the age says nothing */
	return age >= 0 && age < MATRIX_E2EE_GRACE_MS;
}

/* Whether to claim from @server: one given up on makes every message wait
 * for it to time out, so it is asked only now and then. */
gboolean
matrix_server_state_claim_due_internal(
	MatrixServerState *server
){
	return !server->silent || matrix_server_state_awaited_internal(server) ||
	       server->claim_retry_us <= matrix_e2ee_monotonic_us();
}

typedef struct
{
	GHashTable *serials;   /* user_id -> serial at query time */
	guint64     seq;       /* MatrixCryptoMachine.query_seq */
} QueryData;

static void
query_data_free(
	gpointer data
){
	QueryData *qd;

	qd = data;
	g_hash_table_unref(qd->serials);
	g_free(qd);
}

/*
 * Whether the response to @qd says something new about @user.  Queries
 * overlap (a message asks for its recipients while another query that
 * waits for a slow server is on its way) and may be answered in any order:
 * an older list applied over a newer one would bring back a device that
 * was removed, or drop a new one, until the user's next change.
 */
static gboolean
query_is_news(
	MatrixUserDevices *user,
	QueryData         *qd
){
	return g_hash_table_contains(qd->serials, user->user_id) && qd->seq > user->listed_seq;
}

/* Applies a /keys/query response for the tracked users asked about in @qd
 * (NULL: whoever is in it), but not over the answer to a later query. */
static void
apply_keys_query(
	MatrixCryptoMachine *self,
	JsonObject          *response,
	QueryData           *qd
){
	JsonObject *device_keys;
	JsonObject *masters;
	JsonObject *ssks;
	JsonObject *usks;
	GHashTableIter iter;
	gpointer value;

	device_keys = matrix_json_get_object(response, "device_keys");
	masters = matrix_json_get_object(response, "master_keys");
	ssks = matrix_json_get_object(response, "self_signing_keys");
	usks = matrix_json_get_object(response, "user_signing_keys");

	g_hash_table_iter_init(&iter, self->users);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixUserDevices *user;
		JsonObject *devices;

		/* Only users we track are taken from the response. */
		user = value;
		if (!user->tracked || (qd != NULL && !query_is_news(user, qd)))
			continue;
		devices = device_keys != NULL ? matrix_json_get_object(device_keys, user->user_id) : NULL;
		if (devices == NULL || no_answer(response, user->user_id))
			continue;
		apply_user_devices(self, user, devices);
		apply_identity(self, user,
		               masters != NULL ? matrix_json_get_object(masters, user->user_id) : NULL,
		               ssks != NULL ? matrix_json_get_object(ssks, user->user_id) : NULL,
		               usks != NULL && g_strcmp0(user->user_id, self->user_id) == 0 ?
		               matrix_json_get_object(usks, user->user_id) : NULL);
	}
	matrix_crypto_machine_recompute_trust_internal(self);
}

/* Applies a whole /keys/query response, whoever is in it (tests). */
gboolean
matrix_crypto_machine_process_keys_query_internal(
	MatrixCryptoMachine *self,
	JsonObject          *response,
	GError             **error
){
	(void)error;
	apply_keys_query(self, response, NULL);
	return TRUE;
}

/* ── Trust ───────────────────────────────────────────────────────────── */

/* Whether our own identity is trusted by this device. */
gboolean
matrix_crypto_machine_own_identity_trusted_internal(
	MatrixCryptoMachine *self
){
	MatrixUserDevices *own;
	MatrixUserIdentity *identity;

	own = g_hash_table_lookup(self->users, self->user_id);
	identity = own != NULL ? own->identity : NULL;
	if (identity == NULL || identity->master_key == NULL)
		return FALSE;
	if (identity->verified_master != NULL && g_strcmp0(identity->verified_master, identity->master_key) == 0)
		return TRUE;
	if (self->master_seed != NULL)
	{
		g_autofree gchar *pub = NULL;

		pub = matrix_crypto_provider_ed25519_public_key(self->provider, self->master_seed, NULL);
		return pub != NULL && strcmp(pub, identity->master_key) == 0;
	}
	return FALSE;
}

/* Whether @identity (another user's) is vouched for by our USK. */
static gboolean
signed_by_our_usk(
	MatrixCryptoMachine *self,
	MatrixUserIdentity  *identity
){
	MatrixUserDevices *own;
	g_autofree gchar *usk_id = NULL;

	own = g_hash_table_lookup(self->users, self->user_id);
	if (own == NULL || own->identity == NULL || own->identity->user_signing_key == NULL ||
	    identity->master == NULL)
		return FALSE;
	usk_id = g_strconcat("ed25519:", own->identity->user_signing_key, NULL);
	return matrix_e2ee_verify_json_signature(self->provider, identity->master, self->user_id, usk_id,
	                                         own->identity->user_signing_key, NULL);
}

/* Whether @device is signed by @identity's self-signing key. */
static gboolean
signed_by_ssk(
	MatrixCryptoMachine *self,
	MatrixUserIdentity  *identity,
	MatrixDevice        *device
){
	g_autofree gchar *ssk_id = NULL;

	if (identity == NULL || identity->self_signing_key == NULL || device->keys == NULL)
		return FALSE;
	ssk_id = g_strconcat("ed25519:", identity->self_signing_key, NULL);
	return matrix_e2ee_verify_json_signature(self->provider, device->keys, device->user_id, ssk_id,
	                                         identity->self_signing_key, NULL);
}

/* Recomputes identity verification and device cross-signing trust. */
void
matrix_crypto_machine_recompute_trust_internal(
	MatrixCryptoMachine *self
){
	GHashTableIter iter;
	gpointer value;
	gboolean own_trusted;

	own_trusted = matrix_crypto_machine_own_identity_trusted_internal(self);
	g_hash_table_iter_init(&iter, self->users);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixUserDevices *user;
		MatrixUserIdentity *identity;
		gboolean verified;
		GHashTableIter diter;
		gpointer dvalue;

		user = value;
		identity = user->identity;
		verified = FALSE;
		if (identity != NULL && identity->master_key != NULL)
		{
			if (g_strcmp0(user->user_id, self->user_id) == 0)
				verified = own_trusted;
			else
				verified = (identity->verified_master != NULL &&
				            g_strcmp0(identity->verified_master, identity->master_key) == 0) ||
				           (own_trusted && signed_by_our_usk(self, identity));
			matrix_user_identity_set_verified_internal(identity, verified);
		}

		g_hash_table_iter_init(&diter, user->devices);
		while (g_hash_table_iter_next(&diter, NULL, &dvalue))
		{
			MatrixDevice *device;
			gboolean by_owner;

			device = dvalue;
			by_owner = signed_by_ssk(self, identity, device);
			matrix_device_set_trust_internal(device, verified && by_owner, by_owner);
		}
	}
	/* cross-signing trust may have moved for anyone: the decrypted
	 * messages follow (matrix_crypto_machine_reverify_events_internal()) */
	matrix_crypto_machine_reverify_events_internal(self, NULL);
}

/* Whether @device is verified (local decision or cross-signing). */
gboolean
matrix_crypto_machine_device_is_verified_internal(
	MatrixCryptoMachine *self,
	MatrixDevice        *device
){
	return device != NULL && matrix_device_is_verified(device);
}

/* ── Persistence ─────────────────────────────────────────────────────── */

/* Persists everything about one user. */
gboolean
matrix_crypto_machine_save_user_internal(
	MatrixCryptoMachine *self,
	MatrixUserDevices   *user
){
	g_autoptr(JsonObject) record = NULL;
	JsonObject *devices;
	GHashTableIter iter;
	gpointer value;

	record = json_object_new();
	json_object_set_boolean_member(record, "tracked", user->tracked);
	json_object_set_boolean_member(record, "listed", user->listed);
	/* its server's: messages would wait for it again after every restart */
	if (user->server->grace_ms != 0 && (user->server->silent || user->query_failures > 0))
		json_object_set_int_member(record, "unreachable", user->server->grace_ms);
	devices = json_object_new();
	g_hash_table_iter_init(&iter, user->devices);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixDevice *device;
		JsonObject *entry;

		device = value;
		if (device->keys == NULL)
			continue;
		entry = json_object_new();
		json_object_set_object_member(entry, "keys", json_object_ref(device->keys));
		json_object_set_int_member(entry, "local_trust", device->local_trust);
		json_object_set_boolean_member(entry, "deleted", device->deleted);
		/* or the next claim that fails would hold up a room for it */
		if (device->keyless)
			json_object_set_boolean_member(entry, "keyless", TRUE);
		if (device->sign_for != NULL)
			json_object_set_string_member(entry, "sign_for", device->sign_for);
		json_object_set_object_member(devices, device->device_id, entry);
	}
	json_object_set_object_member(record, "devices", devices);
	if (user->identity != NULL && user->identity->master != NULL)
	{
		JsonObject *identity;

		identity = json_object_new();
		json_object_set_object_member(identity, "master", json_object_ref(user->identity->master));
		if (user->identity->self_signing != NULL)
			json_object_set_object_member(identity, "self_signing", json_object_ref(user->identity->self_signing));
		if (user->identity->user_signing != NULL)
			json_object_set_object_member(identity, "user_signing", json_object_ref(user->identity->user_signing));
		if (user->identity->verified_master != NULL)
			json_object_set_string_member(identity, "verified_master", user->identity->verified_master);
		json_object_set_boolean_member(identity, "previously_verified",
		                               user->identity->previously_verified || user->identity->verified);
		json_object_set_boolean_member(identity, "changed", user->identity->changed);
		json_object_set_object_member(record, "identity", identity);
	}
	return matrix_crypto_machine_save_internal(self, MATRIX_E2EE_KIND_USER, user->user_id, record);
}

/* Restores one persisted user from its record (read on the store's
 * thread).  Stored device keys are re-verified: the store is encrypted,
 * but a corrupt row must not become a trusted key. */
static void
load_user(
	MatrixCryptoMachine *self,
	const gchar         *user_id,
	JsonObject          *record
){
	MatrixUserDevices *user;
	JsonObject *devices;
	JsonObject *identity;
	JsonObjectIter iter;
	const gchar *device_id;
	JsonNode *value;
	gint64 unreachable;

	if (record == NULL || !matrix_id_is_valid_user_id(user_id))
		return;
	user = matrix_crypto_machine_ensure_user_internal(self, user_id);
	user->tracked = matrix_json_get_bool(record, "tracked", FALSE);
	user->outdated = TRUE;   /* re-query after a restart */
	user->serial++;
	if (matrix_json_object_get_int(record, "unreachable", &unreachable) && unreachable > user->server->grace_ms)
	{
		user->server->grace_ms = unreachable;
		user->server->silent = TRUE;
	}

	devices = matrix_json_get_object(record, "devices");
	if (devices != NULL)
	{
		json_object_iter_init(&iter, devices);
		while (json_object_iter_next(&iter, &device_id, &value))
		{
			JsonObject *entry;
			JsonObject *keys;
			gchar *ed = NULL;
			gchar *curve = NULL;
			MatrixDevice *device;
			gint64 trust;

			entry = JSON_NODE_HOLDS_OBJECT(value) ? json_node_get_object(value) : NULL;
			keys = entry != NULL ? matrix_json_get_object(entry, "keys") : NULL;
			if (keys == NULL || !check_device_keys(self, user_id, device_id, keys, &ed, &curve, NULL))
				continue;
			apply_device(self, user, device_id, keys, ed, curve);
			device = g_hash_table_lookup(user->devices, device_id);
			if (matrix_json_object_get_int(entry, "local_trust", &trust) &&
			    trust >= MATRIX_DEVICE_LOCAL_TRUST_UNSET && trust <= MATRIX_DEVICE_LOCAL_TRUST_BLOCKED)
				device->local_trust = (MatrixDeviceLocalTrust)trust;
			device->deleted = matrix_json_get_bool(entry, "deleted", FALSE);
			device->keyless = matrix_json_get_bool(entry, "keyless", FALSE);
			g_free(device->sign_for);
			device->sign_for = g_strdup(matrix_json_object_get_string(entry, "sign_for"));
		}
	}
	/* records written before the member existed: devices are an answer */
	user->listed = matrix_json_get_bool(record, "listed", g_hash_table_size(user->devices) > 0);

	identity = matrix_json_get_object(record, "identity");
	if (identity != NULL)
	{
		const gchar *verified_master;

		apply_identity(self, user, matrix_json_get_object(identity, "master"),
		               matrix_json_get_object(identity, "self_signing"),
		               matrix_json_get_object(identity, "user_signing"));
		if (user->identity != NULL)
		{
			verified_master = matrix_json_object_get_string(identity, "verified_master");
			user->identity->verified_master = g_strdup(verified_master);
			user->identity->previously_verified = matrix_json_get_bool(identity, "previously_verified", FALSE);
			user->identity->changed = matrix_json_get_bool(identity, "changed", FALSE);
		}
	}
}

/* Restores every persisted user (records read by matrix-crypto-restore.c). */
void
matrix_crypto_machine_restore_users_internal(
	MatrixCryptoMachine *self,
	GPtrArray           *users
){
	guint i;

	for (i = 0; users != NULL && i < users->len; i++)
	{
		MatrixCryptoLoaded *loaded = g_ptr_array_index(users, i);

		load_user(self, loaded->id, loaded->record);
	}
}

/* ── Querying ────────────────────────────────────────────────────────── */

static void
on_keys_queried(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	MatrixCryptoMachine *self;
	g_autoptr(GTask) task = NULL;
	g_autoptr(JsonNode) root = NULL;
	GError *error;
	QueryData *qd;
	GHashTableIter iter;
	gpointer key;
	gpointer value;

	self = MATRIX_CRYPTO_MACHINE(source);
	task = user_data;
	qd = g_task_get_task_data(task);
	error = NULL;
	root = matrix_crypto_machine_request_finish_passing_internal(self, result, &error);
	g_hash_table_iter_init(&iter, qd->serials);
	while (g_hash_table_iter_next(&iter, &key, NULL))
	{
		MatrixUserDevices *user = g_hash_table_lookup(self->users, key);

		if (user != NULL && user->querying > 0)
			user->querying--;
	}
	if (root == NULL)
	{
		g_task_return_error(task, error);
		return;
	}
	apply_keys_query(self, json_node_get_object(root), qd);

	/* Up to date unless a newer "changed" arrived meanwhile, or their
	 * server did not answer (asked again later); persist. */
	g_hash_table_iter_init(&iter, qd->serials);
	while (g_hash_table_iter_next(&iter, &key, &value))
	{
		MatrixUserDevices *user;

		user = g_hash_table_lookup(self->users, key);
		if (user == NULL || !query_is_news(user, qd))
			continue;   /* a later query was answered first */
		if (no_answer(json_node_get_object(root), user->user_id))
		{
			query_failed(user);
		}
		else
		{
			user->query_failures = 0;
			user->query_leeway = 0;
			user->query_passed = FALSE;
			user->query_retry_us = 0;
			user->listed = TRUE;
			user->listed_seq = qd->seq;
			if (g_hash_table_size(user->devices) > 0)
				user->server->useful = TRUE;
			if (user->serial == GPOINTER_TO_UINT(value))
				user->outdated = FALSE;
		}
		matrix_crypto_machine_save_user_internal(self, user);
		matrix_crypto_machine_emit_devices_changed_internal(self, user->user_id);
	}

	/* Held to-device payloads may now be checkable. */
	matrix_crypto_machine_process_pending_to_device_internal(self);
	/* those who changed while this query was on its way, and those who did
	 * not fit in it */
	matrix_crypto_machine_query_outdated_internal(self);
	/* an own device left unsigned by an older unlock: signed now */
	matrix_crypto_machine_repair_own_device_internal(self);
	g_task_return_boolean(task, TRUE);
}

/* Makes sure @user_ids (tracked from now on) have up-to-date device lists;
 * queries the outdated ones.  One whose server just failed to answer is
 * left for later: every message sent would wait for that server again. */
void
matrix_crypto_machine_ensure_devices_async_internal(
	MatrixCryptoMachine *self,
	const gchar * const *user_ids,
	GCancellable        *cancellable,
	GAsyncReadyCallback  callback,
	gpointer             user_data
){
	GTask *task;
	QueryData *qd;
	g_autoptr(JsonObject) body = NULL;
	g_autoptr(JsonNode) node = NULL;
	JsonObject *wanted;
	gint64 now;
	guint i;

	now = matrix_e2ee_monotonic_us();
	task = g_task_new(self, cancellable, callback, user_data);
	matrix_crypto_machine_track_users_internal(self, user_ids);
	qd = g_new0(QueryData, 1);
	qd->serials = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
	g_task_set_task_data(task, qd, query_data_free);

	wanted = json_object_new();
	for (i = 0; user_ids != NULL && user_ids[i] != NULL; i++)
	{
		MatrixUserDevices *user;

		user = g_hash_table_lookup(self->users, user_ids[i]);
		if (user == NULL || !user->outdated || user->query_retry_us > now ||
		    g_hash_table_contains(qd->serials, user->user_id))
			continue;
		if (g_hash_table_size(qd->serials) >= MATRIX_E2EE_MAX_QUERY_USERS)
			break;
		if (user->query_failures > 0)
			back_off(user);   /* one such query at a time */
		user->querying++;
		g_hash_table_insert(qd->serials, g_strdup(user->user_id), GUINT_TO_POINTER(user->serial));
		json_object_set_array_member(wanted, user->user_id, json_array_new());
	}
	if (json_object_get_size(wanted) == 0)
	{
		json_object_unref(wanted);
		g_task_return_boolean(task, TRUE);
		g_object_unref(task);
		return;
	}
	qd->seq = ++self->query_seq;
	body = json_object_new();
	json_object_set_object_member(body, "device_keys", wanted);
	json_object_set_int_member(body, "timeout", 10000);
	node = json_node_new(JSON_NODE_OBJECT);
	json_node_set_object(node, body);
	matrix_crypto_machine_request_internal(self, "POST", "/_matrix/client/v3/keys/query", NULL, node,
	                                       on_keys_queried, task);
}

/* Finishes matrix_crypto_machine_ensure_devices_async_internal(). */
gboolean
matrix_crypto_machine_ensure_devices_finish_internal(
	MatrixCryptoMachine *self,
	GAsyncResult        *result,
	GError             **error
){
	return g_task_propagate_boolean(G_TASK(result), error);
}

static void
on_outdated_queried(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	g_autoptr(GError) error = NULL;

	if (!matrix_crypto_machine_ensure_devices_finish_internal(MATRIX_CRYPTO_MACHINE(source), result, &error))
		g_debug("E2EE: device list query failed: %s", error->message);
}

/* Queries every tracked, outdated user (after a sync batch) that no query
 * on its way asks about; when it comes, this runs again. */
void
matrix_crypto_machine_query_outdated_internal(
	MatrixCryptoMachine *self
){
	g_autoptr(GPtrArray) ids = NULL;
	GHashTableIter iter;
	gpointer value;

	ids = g_ptr_array_new();
	g_hash_table_iter_init(&iter, self->users);
	while (g_hash_table_iter_next(&iter, NULL, &value))
	{
		MatrixUserDevices *user;

		user = value;
		if (user->tracked && user->outdated && user->querying == 0 &&
		    user->query_retry_us <= matrix_e2ee_monotonic_us())
			g_ptr_array_add(ids, user->user_id);
	}
	if (ids->len == 0)
		return;
	g_ptr_array_add(ids, NULL);
	matrix_crypto_machine_ensure_devices_async_internal(self, (const gchar * const *)ids->pdata, NULL,
	                                                    on_outdated_queried, NULL);
}
