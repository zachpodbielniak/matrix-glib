/* matrix-login-password.c - m.login.password
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "matrix-glib.h"
#include "auth/matrix-auth-private.h"

/**
 * MatrixLoginPassword:
 *
 * Password login (`m.login.password` with an `m.id.user` identifier).
 * The password is held only until the object is finalised and is wiped
 * then; the request body that carries it is wiped after sending.  Login
 * always asks for a refresh token.
 */
struct _MatrixLoginPassword
{
	GObject  parent_instance;

	gchar   *user;
	gchar   *password;  /* secret: wiped */
	gchar   *device_id;
	gchar   *device_display_name;
};

static void matrix_login_password_auth_flow_init(MatrixAuthFlowInterface *iface);

G_DEFINE_FINAL_TYPE_WITH_CODE(MatrixLoginPassword, matrix_login_password, G_TYPE_OBJECT,
                              G_IMPLEMENT_INTERFACE(MATRIX_TYPE_AUTH_FLOW,
                                                    matrix_login_password_auth_flow_init))

static void
matrix_login_password_finalize(
	GObject *object
){
	MatrixLoginPassword *self;

	self = MATRIX_LOGIN_PASSWORD(object);
	g_free(self->user);
	matrix_secure_free_string(self->password);
	g_free(self->device_id);
	g_free(self->device_display_name);
	G_OBJECT_CLASS(matrix_login_password_parent_class)->finalize(object);
}

static void
matrix_login_password_class_init(
	MatrixLoginPasswordClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_login_password_finalize;
}

static void
matrix_login_password_init(
	MatrixLoginPassword *self
){
	(void)self;
}

static const gchar *
password_get_name(
	MatrixAuthFlow *flow
){
	return "m.login.password";
}

static void
password_login_async(
	MatrixAuthFlow     *flow,
	MatrixHttp         *http,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	MatrixLoginPassword *self;
	g_autoptr(JsonBuilder) builder = NULL;

	self = MATRIX_LOGIN_PASSWORD(flow);

	/* Caller-supplied, but checked as data: report, don't abort. */
	if (!matrix_auth_check_text(self->user, 255) || self->password == NULL || *self->password == '\0' ||
	    (self->device_id != NULL && !matrix_auth_check_text(self->device_id, 255)))
	{
		g_task_report_new_error(self, callback, user_data, password_login_async,
		                        MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Invalid user name, password or device id");
		return;
	}

	builder = json_builder_new();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "type");
	json_builder_add_string_value(builder, "m.login.password");
	json_builder_set_member_name(builder, "identifier");
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "type");
	json_builder_add_string_value(builder, "m.id.user");
	json_builder_set_member_name(builder, "user");
	json_builder_add_string_value(builder, self->user);
	json_builder_end_object(builder);
	json_builder_set_member_name(builder, "password");
	json_builder_add_string_value(builder, self->password);
	matrix_auth_add_device_members(builder, self->device_id, self->device_display_name);
	json_builder_end_object(builder);

	matrix_auth_post_login(self, password_login_async, http, json_builder_get_root(builder),
	                       cancellable, callback, user_data);
	json_builder_reset(builder);
}

static MatrixSession *
password_login_finish(
	MatrixAuthFlow *flow,
	GAsyncResult   *result,
	GError        **error
){
	g_return_val_if_fail(g_task_is_valid(result, flow), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}

static void
matrix_login_password_auth_flow_init(
	MatrixAuthFlowInterface *iface
){
	iface->get_name = password_get_name;
	iface->login_async = password_login_async;
	iface->login_finish = password_login_finish;
}

/**
 * matrix_login_password_new:
 * @user: a full user id (`@alice:example.org`) or a bare localpart
 * @password: the password (copied; wiped when the flow is finalised)
 *
 * Creates a password login flow.  Run it with
 * matrix_auth_flow_login_async().
 *
 * Returns: (transfer full): a new #MatrixLoginPassword
 */
MatrixLoginPassword *
matrix_login_password_new(
	const gchar *user,
	const gchar *password
){
	MatrixLoginPassword *self;

	self = g_object_new(MATRIX_TYPE_LOGIN_PASSWORD, NULL);
	self->user = g_strdup(user);
	self->password = g_strdup(password);
	return self;
}

/**
 * matrix_login_password_set_device_display_name:
 * @self: a #MatrixLoginPassword
 * @device_display_name: (nullable): the `initial_device_display_name`
 *
 * Sets the display name for a newly created device.
 */
void
matrix_login_password_set_device_display_name(
	MatrixLoginPassword *self,
	const gchar         *device_display_name
){
	g_return_if_fail(MATRIX_IS_LOGIN_PASSWORD(self));
	g_free(self->device_display_name);
	self->device_display_name = g_strdup(device_display_name);
}

/**
 * matrix_login_password_set_device_id:
 * @self: a #MatrixLoginPassword
 * @device_id: (nullable): an existing device id to log in as
 *
 * Reuses an existing device (keeping its crypto identity) instead of
 * creating a new one.
 */
void
matrix_login_password_set_device_id(
	MatrixLoginPassword *self,
	const gchar         *device_id
){
	g_return_if_fail(MATRIX_IS_LOGIN_PASSWORD(self));
	g_free(self->device_id);
	self->device_id = g_strdup(device_id);
}
