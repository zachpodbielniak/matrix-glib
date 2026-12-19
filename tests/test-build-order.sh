#!/usr/bin/env bash
#
# test-build-order.sh - Generated files must wait for the build directory
#
# Copyright (C) 2026 Zach Podbielniak
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The generated version header and the .pc files are written into
# build/release, which the object-directory stamp creates. Each rule names
# the stamp as an order-only prerequisite. If the stamp variable is set
# after the rule is read (it used to live only in rules.mk, included last),
# make expands it to nothing, the rule runs before the directory exists,
# and a parallel build fails with "No such file or directory". This asks
# make for its database and checks every such rule lists the stamp.

set -euo pipefail

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
bad=0

# DEBUG/ASAN/UBSAN pinned off: under `make DEBUG=1 ... tests` they
# reach this sub-make through MAKEFLAGS, the rules then write into
# build/debug, and build/release has no rule to check at all.
db=$(make --no-print-directory -C "${root}" -pn GIR=0 RTC=1 DEBUG=0 ASAN=0 UBSAN=0 \
	build/release/matrix-version-generated.h 2>/dev/null || true)

for target in build/release/matrix-version-generated.h \
	build/release/matrix-glib-1.0.pc build/release/matrix-glib-rtc-1.0.pc
do
	line=$(printf '%s\n' "${db}" | grep -m1 -- "^${target}:" || true)
	if [[ -z "${line}" ]]
	then
		continue
	fi
	if [[ "${line}" != *"| build/release/obj/.dirs-stamp"* ]]
	then
		printf 'test-build-order: %s does not wait for the build directory:\n  %s\n' \
			"${target}" "${line}" >&2
		bad=1
	fi
done

if [[ "$(printf '%s\n' "${db}" | grep -c -- '^build/release/matrix-version-generated.h:')" -eq 0 ]]
then
	echo 'test-build-order: make database has no rule for the version header' >&2
	bad=1
fi

if [[ ${bad} -ne 0 ]]
then
	exit 1
fi
echo 'test-build-order: ok'
