/* matrix-push-private.h - internal entry points of the push rules
 *
 * Copyright (C) 2026 Zach Podbielniak
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Not installed; everything here is G_GNUC_INTERNAL.  The client keeps
 * one MatrixPushRules per account and reloads it in place whenever
 * m.push_rules changes, so callers holding the object see the update
 * (GListModel::items-changed).
 */

#ifndef MATRIX_PUSH_PRIVATE_H
#define MATRIX_PUSH_PRIVATE_H

#include "matrix-glib.h"

G_BEGIN_DECLS

/* Replaces the rules with @content (an m.push_rules content), or with the
 * server-default rules when @content is NULL.  On a malformed @content
 * the rules are left as they were and FALSE is returned. */
G_GNUC_INTERNAL gboolean
matrix_push_rules_load_internal(
	MatrixPushRules *self,
	JsonObject      *content,
	GError         **error
);

G_END_DECLS

#endif /* MATRIX_PUSH_PRIVATE_H */
