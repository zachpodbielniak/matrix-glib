/* matrix-uia.c - user-interactive authentication
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * UIA-protected endpoints (/delete_devices, /keys/device_signing/upload,
 * /account/password, ...) answer the first request with HTTP 401 and a
 * challenge: the flows that would satisfy them, a session id, per-stage
 * params and the stages already completed.  MatrixUia parses and
 * validates that challenge; matrix_uia_request_async() drives the
 * challenge/response loop, asking a callback for each stage's auth
 * dictionary.  Auth dictionaries carry passwords, so every serialised
 * request is wiped after it is sent.
 */

#include "matrix-glib.h"
#include "auth/matrix-auth-private.h"
#include "util/matrix-util-private.h"

#include <string.h>

#define MAX_FLOWS        (32)
#define MAX_STAGES       (16)
#define MAX_STAGE_LEN    (255)

/**
 * MatrixUia:
 *
 * A parsed user-interactive authentication challenge.
 */
struct _MatrixUia
{
	GObject     parent_instance;

	gchar      *session;
	GPtrArray  *flows;      /* of gchar ** */
	gchar     **completed;
	JsonNode   *params;     /* object or NULL */
	gchar      *errcode;
	gchar      *error_text;
};

G_DEFINE_FINAL_TYPE(MatrixUia, matrix_uia, G_TYPE_OBJECT)

static void
matrix_uia_finalize(
	GObject *object
){
	MatrixUia *self;

	self = MATRIX_UIA(object);
	g_free(self->session);
	g_ptr_array_unref(self->flows);
	g_strfreev(self->completed);
	g_clear_pointer(&self->params, json_node_unref);
	g_free(self->errcode);
	g_free(self->error_text);
	G_OBJECT_CLASS(matrix_uia_parent_class)->finalize(object);
}

static void
matrix_uia_class_init(
	MatrixUiaClass *klass
){
	G_OBJECT_CLASS(klass)->finalize = matrix_uia_finalize;
}

static void
matrix_uia_init(
	MatrixUia *self
){
	self->flows = g_ptr_array_new_with_free_func((GDestroyNotify)g_strfreev);
}

/* A bounded array of stage names, or NULL if malformed. */
static gchar **
parse_stage_list(
	JsonNode *node,
	guint     max
){
	JsonArray *array;
	GPtrArray *list;
	guint i;

	if (node == NULL || !JSON_NODE_HOLDS_ARRAY(node))
		return NULL;
	array = json_node_get_array(node);
	if (json_array_get_length(array) > max)
		return NULL;
	list = g_ptr_array_new_with_free_func(g_free);
	for (i = 0; i < json_array_get_length(array); i++)
	{
		JsonNode *element;
		const gchar *stage;

		element = json_array_get_element(array, i);
		stage = JSON_NODE_HOLDS_VALUE(element) && json_node_get_value_type(element) == G_TYPE_STRING
			? json_node_get_string(element) : NULL;
		if (!matrix_auth_check_text(stage, MAX_STAGE_LEN))
		{
			g_ptr_array_unref(list);
			return NULL;
		}
		g_ptr_array_add(list, g_strdup(stage));
	}
	g_ptr_array_add(list, NULL);
	return (gchar **)g_ptr_array_free(list, FALSE);
}

/**
 * matrix_uia_new_from_response:
 * @response: the body of an HTTP 401 UIA challenge
 * @error: return location for a #GError
 *
 * Parses and validates a challenge: `flows` (an array of objects with
 * `stages` string arrays), optional `session`, `completed`, `params`,
 * `errcode` and `error`.  Malformed or oversized challenges fail with
 * %MATRIX_ERROR_PROTOCOL.
 *
 * Returns: (transfer full) (nullable): a new #MatrixUia
 */
MatrixUia *
matrix_uia_new_from_response(
	JsonNode *response,
	GError  **error
){
	g_autoptr(MatrixUia) self = NULL;
	JsonObject *object;
	JsonNode *member;
	JsonArray *flows;
	const gchar *session;
	guint i;

	g_return_val_if_fail(error == NULL || *error == NULL, NULL);

	if (response == NULL || !JSON_NODE_HOLDS_OBJECT(response))
		goto malformed;
	object = json_node_get_object(response);
	self = g_object_new(MATRIX_TYPE_UIA, NULL);

	member = json_object_get_member(object, "flows");
	if (member == NULL || !JSON_NODE_HOLDS_ARRAY(member))
		goto malformed;
	flows = json_node_get_array(member);
	if (json_array_get_length(flows) == 0 || json_array_get_length(flows) > MAX_FLOWS)
		goto malformed;
	for (i = 0; i < json_array_get_length(flows); i++)
	{
		JsonNode *flow;
		gchar **stages;

		flow = json_array_get_element(flows, i);
		if (!JSON_NODE_HOLDS_OBJECT(flow))
			goto malformed;
		stages = parse_stage_list(json_object_get_member(json_node_get_object(flow), "stages"), MAX_STAGES);
		if (stages == NULL)
			goto malformed;
		g_ptr_array_add(self->flows, stages);
	}

	if (json_object_has_member(object, "session"))
	{
		session = matrix_json_object_get_string(object, "session");
		if (!matrix_auth_check_text(session, MAX_STAGE_LEN))
			goto malformed;
		self->session = g_strdup(session);
	}

	member = json_object_get_member(object, "completed");
	if (member != NULL)
	{
		self->completed = parse_stage_list(member, MAX_FLOWS);
		if (self->completed == NULL)
			goto malformed;
	}
	else
		self->completed = g_new0(gchar *, 1);

	member = json_object_get_member(object, "params");
	if (member != NULL && JSON_NODE_HOLDS_OBJECT(member))
		self->params = json_node_copy(member);

	self->errcode = g_strdup(matrix_json_object_get_string(object, "errcode"));
	self->error_text = matrix_sanitize_server_text(matrix_json_object_get_string(object, "error"));
	return g_steal_pointer(&self);

malformed:
	g_set_error_literal(error, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
	                    "Malformed user-interactive authentication challenge");
	return NULL;
}

/**
 * matrix_uia_get_session:
 * @self: a #MatrixUia
 *
 * Gets the UIA session id.
 *
 * Returns: (transfer none) (nullable): the session id
 */
const gchar *
matrix_uia_get_session(
	MatrixUia *self
){
	g_return_val_if_fail(MATRIX_IS_UIA(self), NULL);
	return self->session;
}

/**
 * matrix_uia_get_n_flows:
 * @self: a #MatrixUia
 *
 * Gets the number of offered flows.
 *
 * Returns: the number of flows
 */
guint
matrix_uia_get_n_flows(
	MatrixUia *self
){
	g_return_val_if_fail(MATRIX_IS_UIA(self), 0);
	return self->flows->len;
}

/**
 * matrix_uia_get_flow:
 * @self: a #MatrixUia
 * @index: a flow index below matrix_uia_get_n_flows()
 *
 * Gets the stages of one flow.
 *
 * Returns: (transfer none) (array zero-terminated=1): the stage names
 */
const gchar * const *
matrix_uia_get_flow(
	MatrixUia *self,
	guint      index
){
	g_return_val_if_fail(MATRIX_IS_UIA(self), NULL);
	g_return_val_if_fail(index < self->flows->len, NULL);
	return (const gchar * const *)g_ptr_array_index(self->flows, index);
}

/**
 * matrix_uia_get_completed:
 * @self: a #MatrixUia
 *
 * Gets the stages already completed in this session.
 *
 * Returns: (transfer none) (array zero-terminated=1): the stage names
 */
const gchar * const *
matrix_uia_get_completed(
	MatrixUia *self
){
	g_return_val_if_fail(MATRIX_IS_UIA(self), NULL);
	return (const gchar * const *)self->completed;
}

/**
 * matrix_uia_get_params:
 * @self: a #MatrixUia
 * @stage: a stage name
 *
 * Gets the server's parameters for @stage (for example the terms for
 * `m.login.terms`).  Untrusted data: validate before use.
 *
 * Returns: (transfer none) (nullable): the parameters
 */
JsonNode *
matrix_uia_get_params(
	MatrixUia   *self,
	const gchar *stage
){
	g_return_val_if_fail(MATRIX_IS_UIA(self), NULL);

	if (self->params == NULL || stage == NULL)
		return NULL;
	return json_object_get_member(json_node_get_object(self->params), stage);
}

/**
 * matrix_uia_get_errcode:
 * @self: a #MatrixUia
 *
 * Gets the `errcode` of a failed attempt (e.g. `M_FORBIDDEN` after a
 * wrong password), if the challenge carries one.
 *
 * Returns: (transfer none) (nullable): the errcode
 */
const gchar *
matrix_uia_get_errcode(
	MatrixUia *self
){
	g_return_val_if_fail(MATRIX_IS_UIA(self), NULL);
	return self->errcode;
}

/**
 * matrix_uia_get_next_stage:
 * @self: a #MatrixUia
 *
 * Picks the next stage: from the first flow (in server order) that
 * contains every completed stage and has one left, its first uncompleted
 * stage.
 *
 * Returns: (transfer none) (nullable): the stage, or %NULL if no flow can
 *   be continued
 */
const gchar *
matrix_uia_get_next_stage(
	MatrixUia *self
){
	guint i;

	g_return_val_if_fail(MATRIX_IS_UIA(self), NULL);

	for (i = 0; i < self->flows->len; i++)
	{
		gchar **stages;
		gchar **done;
		gboolean usable;
		guint j;

		stages = g_ptr_array_index(self->flows, i);
		usable = TRUE;
		for (done = self->completed; *done != NULL && usable; done++)
			usable = g_strv_contains((const gchar * const *)stages, *done);
		if (!usable)
			continue;
		for (j = 0; stages[j] != NULL; j++)
			if (!g_strv_contains((const gchar * const *)self->completed, stages[j]))
				return stages[j];
	}
	return NULL;
}

/**
 * matrix_uia_build_password_auth:
 * @self: a #MatrixUia
 * @user: a user id or localpart
 * @password: the password
 *
 * Builds the `auth` dictionary for `m.login.password`.  The result holds
 * the password; matrix_uia_request_async() wipes it after sending.
 *
 * Returns: (transfer full): the auth dictionary
 */
JsonNode *
matrix_uia_build_password_auth(
	MatrixUia   *self,
	const gchar *user,
	const gchar *password
){
	g_autoptr(JsonBuilder) builder = NULL;

	g_return_val_if_fail(MATRIX_IS_UIA(self), NULL);
	g_return_val_if_fail(user != NULL, NULL);
	g_return_val_if_fail(password != NULL, NULL);

	builder = json_builder_new();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "type");
	json_builder_add_string_value(builder, "m.login.password");
	json_builder_set_member_name(builder, "identifier");
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "type");
	json_builder_add_string_value(builder, "m.id.user");
	json_builder_set_member_name(builder, "user");
	json_builder_add_string_value(builder, user);
	json_builder_end_object(builder);
	json_builder_set_member_name(builder, "password");
	json_builder_add_string_value(builder, password);
	if (self->session != NULL)
	{
		json_builder_set_member_name(builder, "session");
		json_builder_add_string_value(builder, self->session);
	}
	json_builder_end_object(builder);
	return json_builder_get_root(builder);
}

/**
 * matrix_uia_build_dummy_auth:
 * @self: a #MatrixUia
 *
 * Builds the `auth` dictionary for `m.login.dummy`.
 *
 * Returns: (transfer full): the auth dictionary
 */
JsonNode *
matrix_uia_build_dummy_auth(
	MatrixUia *self
){
	g_autoptr(JsonBuilder) builder = NULL;

	g_return_val_if_fail(MATRIX_IS_UIA(self), NULL);

	builder = json_builder_new();
	json_builder_begin_object(builder);
	json_builder_set_member_name(builder, "type");
	json_builder_add_string_value(builder, "m.login.dummy");
	if (self->session != NULL)
	{
		json_builder_set_member_name(builder, "session");
		json_builder_add_string_value(builder, self->session);
	}
	json_builder_end_object(builder);
	return json_builder_get_root(builder);
}

/* ── The challenge/response loop ─────────────────────────────────────── */

typedef struct
{
	MatrixHttp         *http;
	gchar              *method;
	gchar              *path;
	JsonNode           *body;       /* private deep copy, object */
	MatrixUiaStageFunc  stage_func;
	gpointer            stage_data;
	GDestroyNotify      stage_destroy;
	guint               rounds;
} UiaData;

static void
uia_data_free(
	gpointer user_data
){
	UiaData *data;

	data = (UiaData *)user_data;
	g_clear_object(&data->http);
	g_free(data->method);
	g_free(data->path);
	matrix_json_node_free_wiped(data->body);
	if (data->stage_destroy != NULL)
		data->stage_destroy(data->stage_data);
	g_free(data);
}

/*
 * A deep copy via text.  json_node_copy() shares values, so wiping a
 * shallow copy would also wipe the caller's tree.
 */
static JsonNode *
deep_copy_object(
	JsonNode *node
){
	g_autoptr(GBytes) text = NULL;
	gconstpointer data;
	gsize len;

	if (node == NULL)
	{
		JsonNode *empty;

		empty = json_node_new(JSON_NODE_OBJECT);
		json_node_take_object(empty, json_object_new());
		return empty;
	}
	text = matrix_json_to_secure_bytes(node);
	data = g_bytes_get_data(text, &len);
	return matrix_json_parse_object(data, len, NULL);
}

static void on_uia_response(GObject *source, GAsyncResult *result, gpointer user_data);

/* Sends body (+ auth, consumed and wiped). */
static void
uia_send(
	GTask    *task,
	JsonNode *auth
){
	UiaData *data;
	JsonNode *request;

	data = g_task_get_task_data(task);
	request = deep_copy_object(data->body);
	if (auth != NULL)
		json_object_set_member(json_node_get_object(request), "auth", auth);
	matrix_http_request_async(data->http, data->method, data->path, NULL, request,
	                          MATRIX_HTTP_FLAG_ACCEPT_UIA, g_task_get_cancellable(task),
	                          on_uia_response, task);
	matrix_json_node_free_wiped(request);
}

static void
on_uia_response(
	GObject      *source,
	GAsyncResult *result,
	gpointer      user_data
){
	GTask *task;
	UiaData *data;
	g_autoptr(MatrixUia) uia = NULL;
	JsonNode *node;
	JsonNode *auth;
	const gchar *stage;
	GError *error;
	guint status;

	task = G_TASK(user_data);
	data = g_task_get_task_data(task);
	error = NULL;
	node = matrix_http_request_finish(MATRIX_HTTP(source), result, &status, &error);
	if (node == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (status != 401)
	{
		g_task_return_pointer(task, node, (GDestroyNotify)json_node_unref);
		g_object_unref(task);
		return;
	}

	/* A challenge: pick the next stage and ask the caller for it. */
	uia = matrix_uia_new_from_response(node, &error);
	json_node_unref(node);
	if (uia == NULL)
	{
		g_task_return_error(task, error);
		g_object_unref(task);
		return;
	}
	if (++data->rounds > MATRIX_UIA_MAX_ROUNDS)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "User-interactive authentication did not finish in %u rounds",
		                        MATRIX_UIA_MAX_ROUNDS);
		g_object_unref(task);
		return;
	}
	stage = matrix_uia_get_next_stage(uia);
	if (stage == NULL)
	{
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_PROTOCOL,
		                        "No offered authentication flow can be completed");
		g_object_unref(task);
		return;
	}

	auth = data->stage_func(uia, stage, data->stage_data);
	if (auth == NULL)
	{
		/* Abandoned: report the server's complaint if there was one. */
		if (uia->errcode != NULL)
		{
			g_autofree gchar *safe_code = NULL;

			safe_code = matrix_sanitize_server_text(uia->errcode);
			g_task_return_new_error(task, MATRIX_SERVER_ERROR,
			                        (gint)matrix_server_error_from_errcode(uia->errcode),
			                        "%s: %s", safe_code, uia->error_text);
		}
		else
			g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_FAILED,
			                        "User-interactive authentication was abandoned");
		g_object_unref(task);
		return;
	}
	if (!JSON_NODE_HOLDS_OBJECT(auth))
	{
		matrix_json_node_free_wiped(auth);
		g_task_return_new_error(task, MATRIX_ERROR, MATRIX_ERROR_INVALID_ARGUMENT,
		                        "Stage callback must return a JSON object");
		g_object_unref(task);
		return;
	}
	uia_send(task, auth);
}

/**
 * matrix_uia_request_async:
 * @http: the #MatrixHttp (with the access token, if the endpoint needs one)
 * @method: the HTTP method
 * @path: the request path (segments escaped)
 * @body: (nullable): the request body without `auth` (not modified)
 * @stage_func: (scope notified) (closure stage_data) (destroy stage_destroy):
 *   supplies the auth dictionary for each stage
 * @stage_data: data for @stage_func
 * @stage_destroy: (nullable): frees @stage_data
 * @cancellable: (nullable): a #GCancellable
 * @callback: (scope async): called when the request completes
 * @user_data: data for @callback
 *
 * Sends a UIA-protected request.  Each HTTP 401 challenge is parsed into
 * a #MatrixUia and @stage_func is asked for the next stage's `auth`
 * dictionary; the request is retried with it, at most
 * %MATRIX_UIA_MAX_ROUNDS times.  If @stage_func returns %NULL the request
 * fails, with the challenge's `errcode` mapped to %MATRIX_SERVER_ERROR if
 * there was one (a wrong password gives `M_FORBIDDEN`), else
 * %MATRIX_ERROR_FAILED.
 */
void
matrix_uia_request_async(
	MatrixHttp         *http,
	const gchar        *method,
	const gchar        *path,
	JsonNode           *body,
	MatrixUiaStageFunc  stage_func,
	gpointer            stage_data,
	GDestroyNotify      stage_destroy,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
){
	GTask *task;
	UiaData *data;

	g_return_if_fail(MATRIX_IS_HTTP(http));
	g_return_if_fail(method != NULL);
	g_return_if_fail(path != NULL);
	g_return_if_fail(stage_func != NULL);
	g_return_if_fail(body == NULL || JSON_NODE_HOLDS_OBJECT(body));

	task = g_task_new(NULL, cancellable, callback, user_data);
	g_task_set_source_tag(task, matrix_uia_request_async);
	data = g_new0(UiaData, 1);
	data->http = g_object_ref(http);
	data->method = g_strdup(method);
	data->path = g_strdup(path);
	data->body = deep_copy_object(body);
	data->stage_func = stage_func;
	data->stage_data = stage_data;
	data->stage_destroy = stage_destroy;
	g_task_set_task_data(task, data, uia_data_free);

	uia_send(task, NULL);
}

/**
 * matrix_uia_request_finish:
 * @result: the #GAsyncResult
 * @error: return location for a #GError
 *
 * Finishes matrix_uia_request_async().
 *
 * Returns: (transfer full) (nullable): the final response body
 */
JsonNode *
matrix_uia_request_finish(
	GAsyncResult *result,
	GError      **error
){
	g_return_val_if_fail(g_task_is_valid(result, NULL), NULL);
	return g_task_propagate_pointer(G_TASK(result), error);
}
