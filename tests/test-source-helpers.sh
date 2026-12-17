#!/usr/bin/env bash
#
# test-source-helpers.sh - Timers must attach to the captured context
#
# Copyright (C) 2026 Zach Podbielniak
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# g_timeout_add(), g_idle_add() and g_source_attach(source, NULL) attach
# to the global default main context. Pushing a thread-default context
# does not redirect them. g_source_remove() searches that same default
# context, and a GLib source id from a private context can name a
# different source there.
#
# matrix_timeout_add() / matrix_idle_add() / matrix_source_remove() take
# the context captured when the object was constructed. This check fails
# the build when src/ goes back to the bare calls. src/util/matrix-source.c
# is the implementation and names them on purpose.

set -euo pipefail

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
bad=0

# Comments are stripped first. A paragraph that names the forbidden call
# is not a call. Only /* */, which is the only comment form in src/.
strip_comments() {
	awk '
	{
		line = $0
		out = ""
		while (length(line) > 0) {
			if (incomment) {
				p = index(line, "*/")
				if (p == 0) { line = "" }
				else { incomment = 0; line = substr(line, p + 2) }
			} else {
				p = index(line, "/*")
				if (p == 0) { out = out line; line = "" }
				else {
					out = out substr(line, 1, p - 1)
					incomment = 1
					line = substr(line, p + 2)
				}
			}
		}
		printf "%d:%s\n", NR, out
	}' "$@"
}

while IFS= read -r file
do
	hits=$(strip_comments "${file}" \
		| grep -nE '\bg_(timeout_add(_seconds)?(_full|_once)?|idle_add(_full)?|source_remove)[[:space:]]*\(|g_source_attach[[:space:]]*\([^;]*NULL' \
		|| true)
	if [[ -n "${hits}" ]]
	then
		printf 'source-helpers: %s\n' "${file}" >&2
		printf '%s\n' "${hits}" | sed 's/^/source-helpers:   /' >&2
		bad=1
	fi
done < <(find "${root}/src" -type f \( -name '*.c' -o -name '*.h' \) \
	! -name 'matrix-source.c' ! -name 'matrix-source.h' | sort)

if [[ "${bad}" -ne 0 ]]
then
	cat >&2 <<'EOF'
source-helpers: FAILED
source-helpers: use matrix_timeout_add(), matrix_timeout_add_seconds(),
source-helpers: matrix_timeout_add_once(), matrix_idle_add(),
source-helpers: matrix_idle_add_full() and matrix_source_remove() from
source-helpers: util/matrix-source.h, and pass matrix_context_of().
source-helpers: A GSource held directly is fine when g_source_attach()
source-helpers: is given that same context. NULL is the global default.
EOF
	exit 1
fi

echo "source-helpers: OK (no timer attached to the global default by accident)"
