#!/usr/bin/env bash
# test-http-constructors.sh - every SoupSession goes through the helper
#
# Copyright (C) 2026 Zach Podbielniak
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# libsoup 3.8.1's connection idle timer can disconnect a connection a
# request has just taken from the pool (same main-loop iteration), which
# hangs the request or aborts in soup_message_io_get_response_istream().
# matrix_soup_session_new_internal() builds sessions with the timer off;
# a bare soup_session_new*() anywhere else, or re-arming the timer, is the
# same session made by hand.  Reads matrix-glib's own sources only.

set -euo pipefail

usage () {
	echo 'Usage: test-http-constructors.sh [-h|--help] [--license] [SRCDIR]'
	echo 'Fails when a SoupSession is built outside matrix_soup_session_new_internal().'
	echo 'Example: tests/test-http-constructors.sh'
	echo 'Example: tests/test-http-constructors.sh /path/to/matrix-glib/src'
}

case "${1:-}" in
	-h|--help) usage; exit 0 ;;
	--license) echo 'AGPL-3.0-or-later'; exit 0 ;;
	*) ;;
esac

root="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
srcdir="${1:-${root}/src}"
helper='http/matrix-soup-session-private.h'

pattern='soup_session_new(_with_options)?[[:space:]]*\(|soup_session_set_idle_timeout[[:space:]]*\(|"idle-timeout"'
offenders="$(grep -rnE --include='*.c' --include='*.h' "${pattern}" "${srcdir}" \
	| grep -v "${helper}:" || true)"

if [[ -n "${offenders}" ]]
then
	echo 'http-constructors: a SoupSession made outside matrix_soup_session_new_internal():' >&2
	echo "${offenders}" >&2
	echo 'Use matrix_soup_session_new_internal(); see its header for why the idle timer is off.' >&2
	exit 1
fi

# The helper must still switch the timer off.
grep -q '"idle-timeout", 0u' "${srcdir}/${helper}"

echo 'http-constructors: OK'
