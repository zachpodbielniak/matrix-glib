/* matrix-error.c - error domains for matrix-glib
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"

G_DEFINE_QUARK(matrix-error-quark, matrix_error)
G_DEFINE_QUARK(matrix-server-error-quark, matrix_server_error)

/*
 * One table drives the errcode mapping in both directions.  Index ==
 * enum value, which test-error.c checks for every entry, so appending a
 * code to the enum without appending it here fails the suite.
 */
static const gchar * const server_errcodes[] = {
	"M_UNKNOWN",
	"M_FORBIDDEN",
	"M_UNKNOWN_TOKEN",
	"M_MISSING_TOKEN",
	"M_USER_LOCKED",
	"M_USER_SUSPENDED",
	"M_BAD_JSON",
	"M_NOT_JSON",
	"M_NOT_FOUND",
	"M_LIMIT_EXCEEDED",
	"M_UNRECOGNIZED",
	"M_UNAUTHORIZED",
	"M_USER_DEACTIVATED",
	"M_USER_IN_USE",
	"M_INVALID_USERNAME",
	"M_ROOM_IN_USE",
	"M_INVALID_ROOM_STATE",
	"M_UNSUPPORTED_ROOM_VERSION",
	"M_INCOMPATIBLE_ROOM_VERSION",
	"M_BAD_STATE",
	"M_GUEST_ACCESS_FORBIDDEN",
	"M_CAPTCHA_NEEDED",
	"M_CAPTCHA_INVALID",
	"M_MISSING_PARAM",
	"M_INVALID_PARAM",
	"M_TOO_LARGE",
	"M_EXCLUSIVE",
	"M_RESOURCE_LIMIT_EXCEEDED",
	"M_CANNOT_LEAVE_SERVER_NOTICE_ROOM",
	"M_THREEPID_IN_USE",
	"M_THREEPID_NOT_FOUND",
	"M_THREEPID_AUTH_FAILED",
	"M_THREEPID_DENIED",
	"M_SERVER_NOT_TRUSTED",
	"M_WEAK_PASSWORD",
	"M_UNSUPPORTED",
	"M_UNKNOWN_POS",
	"M_NOT_YET_UPLOADED",
	"M_CANNOT_OVERWRITE_MEDIA",
	"M_WRONG_ROOM_KEYS_VERSION",
};

G_STATIC_ASSERT(G_N_ELEMENTS(server_errcodes) == MATRIX_SERVER_ERROR_WRONG_ROOM_KEYS_VERSION + 1);

static const GEnumValue matrix_error_values[] = {
	{ MATRIX_ERROR_FAILED, "MATRIX_ERROR_FAILED", "failed" },
	{ MATRIX_ERROR_INVALID_ARGUMENT, "MATRIX_ERROR_INVALID_ARGUMENT", "invalid-argument" },
	{ MATRIX_ERROR_DECODE, "MATRIX_ERROR_DECODE", "decode" },
	{ MATRIX_ERROR_CRYPTO, "MATRIX_ERROR_CRYPTO", "crypto" },
	{ MATRIX_ERROR_PICKLE, "MATRIX_ERROR_PICKLE", "pickle" },
	{ MATRIX_ERROR_KEY, "MATRIX_ERROR_KEY", "key" },
	{ MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX, "MATRIX_ERROR_UNKNOWN_MESSAGE_INDEX", "unknown-message-index" },
	{ MATRIX_ERROR_SIGNATURE, "MATRIX_ERROR_SIGNATURE", "signature" },
	{ MATRIX_ERROR_NOT_SUPPORTED, "MATRIX_ERROR_NOT_SUPPORTED", "not-supported" },
	{ MATRIX_ERROR_REPLAY, "MATRIX_ERROR_REPLAY", "replay" },
	{ MATRIX_ERROR_UNTRUSTED, "MATRIX_ERROR_UNTRUSTED", "untrusted" },
	{ MATRIX_ERROR_HTTP, "MATRIX_ERROR_HTTP", "http" },
	{ MATRIX_ERROR_PROTOCOL, "MATRIX_ERROR_PROTOCOL", "protocol" },
	{ MATRIX_ERROR_STORE, "MATRIX_ERROR_STORE", "store" },
	{ MATRIX_ERROR_TOO_LARGE, "MATRIX_ERROR_TOO_LARGE", "too-large" },
	{ 0, NULL, NULL }
};

static const GEnumValue matrix_server_error_values[] = {
	{ MATRIX_SERVER_ERROR_UNKNOWN, "MATRIX_SERVER_ERROR_UNKNOWN", "unknown" },
	{ MATRIX_SERVER_ERROR_FORBIDDEN, "MATRIX_SERVER_ERROR_FORBIDDEN", "forbidden" },
	{ MATRIX_SERVER_ERROR_UNKNOWN_TOKEN, "MATRIX_SERVER_ERROR_UNKNOWN_TOKEN", "unknown-token" },
	{ MATRIX_SERVER_ERROR_MISSING_TOKEN, "MATRIX_SERVER_ERROR_MISSING_TOKEN", "missing-token" },
	{ MATRIX_SERVER_ERROR_USER_LOCKED, "MATRIX_SERVER_ERROR_USER_LOCKED", "user-locked" },
	{ MATRIX_SERVER_ERROR_USER_SUSPENDED, "MATRIX_SERVER_ERROR_USER_SUSPENDED", "user-suspended" },
	{ MATRIX_SERVER_ERROR_BAD_JSON, "MATRIX_SERVER_ERROR_BAD_JSON", "bad-json" },
	{ MATRIX_SERVER_ERROR_NOT_JSON, "MATRIX_SERVER_ERROR_NOT_JSON", "not-json" },
	{ MATRIX_SERVER_ERROR_NOT_FOUND, "MATRIX_SERVER_ERROR_NOT_FOUND", "not-found" },
	{ MATRIX_SERVER_ERROR_LIMIT_EXCEEDED, "MATRIX_SERVER_ERROR_LIMIT_EXCEEDED", "limit-exceeded" },
	{ MATRIX_SERVER_ERROR_UNRECOGNIZED, "MATRIX_SERVER_ERROR_UNRECOGNIZED", "unrecognized" },
	{ MATRIX_SERVER_ERROR_UNAUTHORIZED, "MATRIX_SERVER_ERROR_UNAUTHORIZED", "unauthorized" },
	{ MATRIX_SERVER_ERROR_USER_DEACTIVATED, "MATRIX_SERVER_ERROR_USER_DEACTIVATED", "user-deactivated" },
	{ MATRIX_SERVER_ERROR_USER_IN_USE, "MATRIX_SERVER_ERROR_USER_IN_USE", "user-in-use" },
	{ MATRIX_SERVER_ERROR_INVALID_USERNAME, "MATRIX_SERVER_ERROR_INVALID_USERNAME", "invalid-username" },
	{ MATRIX_SERVER_ERROR_ROOM_IN_USE, "MATRIX_SERVER_ERROR_ROOM_IN_USE", "room-in-use" },
	{ MATRIX_SERVER_ERROR_INVALID_ROOM_STATE, "MATRIX_SERVER_ERROR_INVALID_ROOM_STATE", "invalid-room-state" },
	{ MATRIX_SERVER_ERROR_UNSUPPORTED_ROOM_VERSION, "MATRIX_SERVER_ERROR_UNSUPPORTED_ROOM_VERSION", "unsupported-room-version" },
	{ MATRIX_SERVER_ERROR_INCOMPATIBLE_ROOM_VERSION, "MATRIX_SERVER_ERROR_INCOMPATIBLE_ROOM_VERSION", "incompatible-room-version" },
	{ MATRIX_SERVER_ERROR_BAD_STATE, "MATRIX_SERVER_ERROR_BAD_STATE", "bad-state" },
	{ MATRIX_SERVER_ERROR_GUEST_ACCESS_FORBIDDEN, "MATRIX_SERVER_ERROR_GUEST_ACCESS_FORBIDDEN", "guest-access-forbidden" },
	{ MATRIX_SERVER_ERROR_CAPTCHA_NEEDED, "MATRIX_SERVER_ERROR_CAPTCHA_NEEDED", "captcha-needed" },
	{ MATRIX_SERVER_ERROR_CAPTCHA_INVALID, "MATRIX_SERVER_ERROR_CAPTCHA_INVALID", "captcha-invalid" },
	{ MATRIX_SERVER_ERROR_MISSING_PARAM, "MATRIX_SERVER_ERROR_MISSING_PARAM", "missing-param" },
	{ MATRIX_SERVER_ERROR_INVALID_PARAM, "MATRIX_SERVER_ERROR_INVALID_PARAM", "invalid-param" },
	{ MATRIX_SERVER_ERROR_TOO_LARGE, "MATRIX_SERVER_ERROR_TOO_LARGE", "too-large" },
	{ MATRIX_SERVER_ERROR_EXCLUSIVE, "MATRIX_SERVER_ERROR_EXCLUSIVE", "exclusive" },
	{ MATRIX_SERVER_ERROR_RESOURCE_LIMIT_EXCEEDED, "MATRIX_SERVER_ERROR_RESOURCE_LIMIT_EXCEEDED", "resource-limit-exceeded" },
	{ MATRIX_SERVER_ERROR_CANNOT_LEAVE_SERVER_NOTICE_ROOM, "MATRIX_SERVER_ERROR_CANNOT_LEAVE_SERVER_NOTICE_ROOM", "cannot-leave-server-notice-room" },
	{ MATRIX_SERVER_ERROR_THREEPID_IN_USE, "MATRIX_SERVER_ERROR_THREEPID_IN_USE", "threepid-in-use" },
	{ MATRIX_SERVER_ERROR_THREEPID_NOT_FOUND, "MATRIX_SERVER_ERROR_THREEPID_NOT_FOUND", "threepid-not-found" },
	{ MATRIX_SERVER_ERROR_THREEPID_AUTH_FAILED, "MATRIX_SERVER_ERROR_THREEPID_AUTH_FAILED", "threepid-auth-failed" },
	{ MATRIX_SERVER_ERROR_THREEPID_DENIED, "MATRIX_SERVER_ERROR_THREEPID_DENIED", "threepid-denied" },
	{ MATRIX_SERVER_ERROR_SERVER_NOT_TRUSTED, "MATRIX_SERVER_ERROR_SERVER_NOT_TRUSTED", "server-not-trusted" },
	{ MATRIX_SERVER_ERROR_WEAK_PASSWORD, "MATRIX_SERVER_ERROR_WEAK_PASSWORD", "weak-password" },
	{ MATRIX_SERVER_ERROR_UNSUPPORTED, "MATRIX_SERVER_ERROR_UNSUPPORTED", "unsupported" },
	{ MATRIX_SERVER_ERROR_UNKNOWN_POS, "MATRIX_SERVER_ERROR_UNKNOWN_POS", "unknown-pos" },
	{ MATRIX_SERVER_ERROR_NOT_YET_UPLOADED, "MATRIX_SERVER_ERROR_NOT_YET_UPLOADED", "not-yet-uploaded" },
	{ MATRIX_SERVER_ERROR_CANNOT_OVERWRITE_MEDIA, "MATRIX_SERVER_ERROR_CANNOT_OVERWRITE_MEDIA", "cannot-overwrite-media" },
	{ MATRIX_SERVER_ERROR_WRONG_ROOM_KEYS_VERSION, "MATRIX_SERVER_ERROR_WRONG_ROOM_KEYS_VERSION",
	  "wrong-room-keys-version" },
	{ 0, NULL, NULL }
};

/**
 * matrix_error_get_type:
 *
 * Returns: the #GType of #MatrixError
 */
GType
matrix_error_get_type(void)
{
	static gsize type_id = 0;

	if (g_once_init_enter(&type_id))
	{
		GType t;

		t = g_enum_register_static(g_intern_static_string("MatrixError"), matrix_error_values);
		g_once_init_leave(&type_id, t);
	}
	return (GType)type_id;
}

/**
 * matrix_server_error_get_type:
 *
 * Returns: the #GType of #MatrixServerError
 */
GType
matrix_server_error_get_type(void)
{
	static gsize type_id = 0;

	if (g_once_init_enter(&type_id))
	{
		GType t;

		t = g_enum_register_static(g_intern_static_string("MatrixServerError"),
		                           matrix_server_error_values);
		g_once_init_leave(&type_id, t);
	}
	return (GType)type_id;
}

/**
 * matrix_server_error_from_errcode:
 * @errcode: (nullable): the `errcode` string from an error response
 *
 * Maps a homeserver `errcode` to #MatrixServerError.  Unknown, custom
 * (non-`M_`) or %NULL codes map to %MATRIX_SERVER_ERROR_UNKNOWN; the
 * caller keeps the original string in the error message.
 *
 * Returns: the matching #MatrixServerError
 */
MatrixServerError
matrix_server_error_from_errcode(
	const gchar *errcode
){
	guint i;

	if (errcode == NULL)
		return MATRIX_SERVER_ERROR_UNKNOWN;

	for (i = 0; i < G_N_ELEMENTS(server_errcodes); i++)
	{
		if (g_strcmp0(errcode, server_errcodes[i]) == 0)
			return (MatrixServerError)i;
	}
	return MATRIX_SERVER_ERROR_UNKNOWN;
}

/**
 * matrix_server_error_to_errcode:
 * @code: a #MatrixServerError
 *
 * Returns: (transfer none): the spec `errcode` string for @code, or
 *   "M_UNKNOWN" for an out-of-range value
 */
const gchar *
matrix_server_error_to_errcode(
	MatrixServerError code
){
	if ((guint)code >= G_N_ELEMENTS(server_errcodes))
		return server_errcodes[MATRIX_SERVER_ERROR_UNKNOWN];
	return server_errcodes[code];
}
