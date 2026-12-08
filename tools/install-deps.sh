#!/usr/bin/env bash
# install-deps.sh - install or list matrix-glib build packages
#
# Copyright (C) 2026 Zach Podbielniak
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Usage: install-deps.sh <install|list> [fedora|debian|arch]
#
# The distribution is detected from /etc/os-release (ID, then ID_LIKE)
# unless given.  `install` refuses on an ostree/bootc host (Silverblue,
# Immutablue, ...): there the packages belong in the image build, and
# `list` prints them for that purpose.
#
# The RTC_PACKAGES are for the optional MatrixRTC library
# (libmatrix-glib-rtc, RTC=1): GStreamer and webrtcbin headers to build,
# the plugins (opus, vpx, RTP, webrtcbin, libnice's nicesrc/nicesink) to
# run calls.  Both lists are printed and installed.

set -euo pipefail

declare -A PACKAGES=(
	[fedora]="gcc make pkgconf-pkg-config git glib2-devel libsoup3-devel json-glib-devel openssl-devel libsecret-devel sqlcipher-devel cargo rust gobject-introspection-devel"
	[debian]="gcc make pkg-config git libglib2.0-dev libsoup-3.0-dev libjson-glib-dev libssl-dev libsecret-1-dev libsqlcipher-dev cargo rustc gobject-introspection libgirepository1.0-dev"
	[arch]="gcc make pkgconf git glib2 libsoup3 json-glib openssl libsecret sqlcipher rust gobject-introspection"
)

declare -A RTC_PACKAGES=(
	[fedora]="gstreamer1-devel gstreamer1-plugins-base-devel gstreamer1-plugins-bad-free-devel gstreamer1-plugins-base gstreamer1-plugins-good gstreamer1-plugins-bad-free libnice-gstreamer1"
	[debian]="libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev libgstreamer-plugins-bad1.0-dev gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-plugins-bad gstreamer1.0-nice"
	[arch]="gstreamer gst-plugins-base gst-plugins-good gst-plugins-bad libnice"
)

detect_distro () {
	local id=""
	local id_like=""

	if [[ -r /etc/os-release ]]
	then
		# shellcheck disable=SC1091
		. /etc/os-release
		id="${ID:-}"
		id_like="${ID_LIKE:-}"
	fi

	for candidate in ${id} ${id_like}
	do
		case "${candidate}" in
			fedora|rhel|centos|rocky|almalinux) echo fedora; return 0 ;;
			debian|ubuntu|linuxmint|pop) echo debian; return 0 ;;
			arch|manjaro|endeavouros|cachyos) echo arch; return 0 ;;
		esac
	done
	return 1
}

main () {
	if [[ $# -lt 1 || $# -gt 2 ]]
	then
		echo 'install-deps.sh requires 1 or 2 positional arguments'
		echo 'install-deps.sh <install|list> [fedora|debian|arch]'
		exit 1
	fi

	local action="${1}"
	local distro="${2:-}"

	if [[ -z "${distro}" ]]
	then
		if ! distro="$(detect_distro)"
		then
			echo "install-deps: unsupported distribution; pass DISTRO=fedora|debian|arch" >&2
			exit 1
		fi
	fi

	if [[ -z "${PACKAGES[${distro}]:-}" ]]
	then
		echo "install-deps: unknown distribution '${distro}' (fedora|debian|arch)" >&2
		exit 1
	fi

	case "${action}" in
		list)
			echo "${PACKAGES[${distro}]} ${RTC_PACKAGES[${distro}]}"
			;;
		install)
			if [[ -e /run/ostree-booted ]]
			then
				echo "install-deps: this is an ostree/bootc host; add these to the image instead:" >&2
				echo "  ${PACKAGES[${distro}]} ${RTC_PACKAGES[${distro}]}" >&2
				exit 1
			fi
			# shellcheck disable=SC2086
			case "${distro}" in
				fedora) sudo dnf install -y ${PACKAGES[fedora]} ${RTC_PACKAGES[fedora]} ;;
				debian) sudo apt-get update && sudo apt-get install -y ${PACKAGES[debian]} ${RTC_PACKAGES[debian]} ;;
				arch) sudo pacman -S --needed --noconfirm ${PACKAGES[arch]} ${RTC_PACKAGES[arch]} ;;
			esac
			;;
		*)
			echo "install-deps: unknown action '${action}' (install|list)" >&2
			exit 1
			;;
	esac
}

main "$@"
