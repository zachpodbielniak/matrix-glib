/* matrix-push-rules.h - push rules: parsing, evaluation and editing
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#ifndef MATRIX_PUSH_RULES_H
#define MATRIX_PUSH_RULES_H

#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)
#error "Only <matrix-glib.h> can be included directly."
#endif

#include <gio/gio.h>
#include <json-glib/json-glib.h>
#include "events/matrix-event.h"
#include "rooms/matrix-room.h"
#include "client/matrix-client.h"

G_BEGIN_DECLS

/**
 * MATRIX_PUSH_RULES_MAX_RULES:
 *
 * The most rules read from `m.push_rules` (all kinds together); the rest
 * are ignored.
 */
#define MATRIX_PUSH_RULES_MAX_RULES (2000)

/**
 * MATRIX_PUSH_RULES_MAX_PATTERN_LEN:
 *
 * Longest glob pattern (in bytes) a rule may carry; longer patterns make
 * the rule never match.
 */
#define MATRIX_PUSH_RULES_MAX_PATTERN_LEN (512)

/**
 * MatrixPushRuleKind:
 * @MATRIX_PUSH_RULE_KIND_OVERRIDE: `override`: highest priority
 * @MATRIX_PUSH_RULE_KIND_CONTENT: `content`: a glob over `content.body`
 * @MATRIX_PUSH_RULE_KIND_ROOM: `room`: the rule id is a room id
 * @MATRIX_PUSH_RULE_KIND_SENDER: `sender`: the rule id is a user id
 * @MATRIX_PUSH_RULE_KIND_UNDERRIDE: `underride`: lowest priority
 *
 * The kinds of push rules, in evaluation order.
 */
typedef enum
{
	MATRIX_PUSH_RULE_KIND_OVERRIDE,
	MATRIX_PUSH_RULE_KIND_CONTENT,
	MATRIX_PUSH_RULE_KIND_ROOM,
	MATRIX_PUSH_RULE_KIND_SENDER,
	MATRIX_PUSH_RULE_KIND_UNDERRIDE
} MatrixPushRuleKind;

GType
matrix_push_rule_kind_get_type(void) G_GNUC_CONST;
#define MATRIX_TYPE_PUSH_RULE_KIND (matrix_push_rule_kind_get_type ())

const gchar *
matrix_push_rule_kind_to_string(
	MatrixPushRuleKind kind
);

/* ── MatrixPushResult ────────────────────────────────────────────────── */

#define MATRIX_TYPE_PUSH_RESULT (matrix_push_result_get_type ())

/**
 * MatrixPushResult:
 *
 * What the push rules decided for one event: whether to notify, whether
 * to highlight, which sound to play, and the rule that matched.
 */
typedef struct _MatrixPushResult MatrixPushResult;

GType
matrix_push_result_get_type(void) G_GNUC_CONST;

MatrixPushResult *
matrix_push_result_ref(
	MatrixPushResult *self
);

void
matrix_push_result_unref(
	MatrixPushResult *self
);

gboolean
matrix_push_result_get_notify(
	MatrixPushResult *self
);

gboolean
matrix_push_result_get_highlight(
	MatrixPushResult *self
);

const gchar *
matrix_push_result_get_sound(
	MatrixPushResult *self
);

const gchar *
matrix_push_result_get_rule_id(
	MatrixPushResult *self
);

MatrixPushRuleKind
matrix_push_result_get_kind(
	MatrixPushResult *self
);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(MatrixPushResult, matrix_push_result_unref)

/* ── MatrixPushRule ──────────────────────────────────────────────────── */

#define MATRIX_TYPE_PUSH_RULE (matrix_push_rule_get_type ())

G_DECLARE_FINAL_TYPE(MatrixPushRule, matrix_push_rule, MATRIX, PUSH_RULE, GObject)

MatrixPushRuleKind
matrix_push_rule_get_kind(
	MatrixPushRule *self
);

const gchar *
matrix_push_rule_get_rule_id(
	MatrixPushRule *self
);

gboolean
matrix_push_rule_is_default(
	MatrixPushRule *self
);

gboolean
matrix_push_rule_is_enabled(
	MatrixPushRule *self
);

const gchar *
matrix_push_rule_get_pattern(
	MatrixPushRule *self
);

JsonArray *
matrix_push_rule_get_conditions(
	MatrixPushRule *self
);

JsonArray *
matrix_push_rule_get_actions(
	MatrixPushRule *self
);

gboolean
matrix_push_rule_get_notify(
	MatrixPushRule *self
);

gboolean
matrix_push_rule_get_highlight(
	MatrixPushRule *self
);

const gchar *
matrix_push_rule_get_sound(
	MatrixPushRule *self
);

/* ── MatrixPushRules ─────────────────────────────────────────────────── */

#define MATRIX_TYPE_PUSH_RULES (matrix_push_rules_get_type ())

G_DECLARE_FINAL_TYPE(MatrixPushRules, matrix_push_rules, MATRIX, PUSH_RULES, GObject)

MatrixPushRules *
matrix_push_rules_new(void);

MatrixPushRules *
matrix_push_rules_new_from_json(
	JsonObject *content,
	GError    **error
);

gboolean
matrix_push_rules_is_server_default(
	MatrixPushRules *self
);

MatrixPushRule *
matrix_push_rules_lookup(
	MatrixPushRules   *self,
	MatrixPushRuleKind kind,
	const gchar       *rule_id
);

gchar **
matrix_push_rules_get_keywords(
	MatrixPushRules *self
);

MatrixPushResult *
matrix_push_rules_evaluate(
	MatrixPushRules *self,
	MatrixEvent     *event,
	MatrixRoom      *room,
	const gchar     *own_user_id
);

gboolean
matrix_push_rules_is_room_muted(
	MatrixPushRules *self,
	const gchar     *room_id
);

gboolean
matrix_push_rules_is_user_muted(
	MatrixPushRules *self,
	const gchar     *user_id
);

/* Defined in matrix-client.c. */
MatrixPushRules *
matrix_client_get_push_rules(
	MatrixClient *self
);

/* ── Unread counts computed locally ──────────────────────────────────── */

gboolean
matrix_room_compute_unread_counts(
	MatrixRoom  *room,
	const gchar *thread_id,
	guint       *notifications,
	guint       *highlights
);

/* ── Editing (PUT/DELETE /pushrules) ─────────────────────────────────── */

void
matrix_client_set_push_rule_enabled_async(
	MatrixClient       *self,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	gboolean            enabled,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_set_push_rule_enabled_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_set_push_rule_actions_async(
	MatrixClient       *self,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	JsonArray          *actions,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_set_push_rule_actions_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_add_push_rule_async(
	MatrixClient       *self,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	JsonArray          *conditions,
	const gchar        *pattern,
	JsonArray          *actions,
	const gchar        *before,
	const gchar        *after,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_add_push_rule_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_delete_push_rule_async(
	MatrixClient       *self,
	MatrixPushRuleKind  kind,
	const gchar        *rule_id,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_delete_push_rule_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_add_push_keyword_async(
	MatrixClient       *self,
	const gchar        *keyword,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_add_push_keyword_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_remove_push_keyword_async(
	MatrixClient       *self,
	const gchar        *keyword,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_remove_push_keyword_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_set_room_muted_async(
	MatrixClient       *self,
	const gchar        *room_id,
	gboolean            muted,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_set_room_muted_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

void
matrix_client_set_user_muted_async(
	MatrixClient       *self,
	const gchar        *user_id,
	gboolean            muted,
	GCancellable       *cancellable,
	GAsyncReadyCallback callback,
	gpointer            user_data
);

gboolean
matrix_client_set_user_muted_finish(
	MatrixClient *self,
	GAsyncResult *result,
	GError      **error
);

G_END_DECLS

#endif /* MATRIX_PUSH_RULES_H */
