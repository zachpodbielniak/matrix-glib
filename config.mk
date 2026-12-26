# config.mk - Build configuration for matrix-glib
#
# Copyright (C) 2026 Zach Podbielniak
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Three-file layout (config.mk / rules.mk / Makefile), the same one lattice
# and clawtilla use: this file only *describes* the build, rules.mk holds
# the generic rules, and the Makefile lists sources and targets.

# ── Project ────────────────────────────────────────────────────────────
PROJECT_NAME  = matrix-glib
VERSION_MAJOR = 0
VERSION_MINOR = 25
VERSION_MICRO = 1
VERSION       = $(VERSION_MAJOR).$(VERSION_MINOR).$(VERSION_MICRO)

# API generation: the soname, pkg-config name and GIR namespace version.
# Changes only with an incompatible API generation, not with every minor.
API_VERSION   = 1.0

# ── Install paths ──────────────────────────────────────────────────────
PREFIX     ?= /usr/local
INCLUDEDIR ?= $(PREFIX)/include
LIBDIR     ?= $(PREFIX)/lib64
DATADIR    ?= $(PREFIX)/share
PKGCONFIGDIR = $(LIBDIR)/pkgconfig
GIRDIR       = $(DATADIR)/gir-1.0
TYPELIBDIR   = $(LIBDIR)/girepository-1.0

# ── Toolchain ──────────────────────────────────────────────────────────
CC       = gcc
AR       = ar
CSTD     = -std=gnu89
WARNINGS = -Wall -Wextra -Wformat=2 -Wformat-security -Wshadow \
           -Wmissing-prototypes -Wstrict-prototypes -Wnull-dereference \
           -Wno-unused-parameter

# Hardening.  matrix-glib parses untrusted input from homeservers and
# federation peers on every sync, so every build carries the stack
# protector, FORTIFY_SOURCE, full RELRO and immediate binding.  Control-flow
# protection is architecture-specific: CET on x86_64, PAC/BTI on aarch64
# (Asahi machines), nothing elsewhere rather than a flag gcc rejects.
ARCH := $(shell uname -m)
HARDEN_CFLAGS  = -fstack-protector-strong -fstack-clash-protection
HARDEN_LDFLAGS = -Wl,-z,relro,-z,now -Wl,-z,noexecstack
ifeq ($(ARCH),x86_64)
    HARDEN_CFLAGS += -fcf-protection=full
endif
ifeq ($(ARCH),aarch64)
    HARDEN_CFLAGS += -mbranch-protection=standard
endif

CFLAGS_BASE = $(CSTD) $(WARNINGS) $(HARDEN_CFLAGS) -fPIC -fvisibility=default

# ── Build type ─────────────────────────────────────────────────────────
DEBUG ?= 0
ASAN  ?= 0
UBSAN ?= 0

ifeq ($(DEBUG),1)
    BUILD_TYPE = debug
    CFLAGS_OPT = -O0 -g3 -DMATRIX_DEBUG
else
    BUILD_TYPE = release
    # _FORTIFY_SOURCE needs optimisation; -U first so a distro default of
    # level 2 does not trigger a redefinition warning.
    CFLAGS_OPT = -O2 -g -DNDEBUG -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
endif

ifeq ($(ASAN),1)
    CFLAGS_SAN  += -fsanitize=address -fno-omit-frame-pointer
    LDFLAGS_SAN += -fsanitize=address
endif
ifeq ($(UBSAN),1)
    CFLAGS_SAN  += -fsanitize=undefined -fno-sanitize-recover=undefined
    LDFLAGS_SAN += -fsanitize=undefined
endif

BUILDDIR = build
OUTDIR   = $(BUILDDIR)/$(BUILD_TYPE)
OBJDIR   = $(OUTDIR)/obj
BUILD_FLAGS_STAMP = $(OUTDIR)/.build-flags

# ── System dependencies ────────────────────────────────────────────────
#
# One pkg-config list: a single missing package blanks the whole list and
# surfaces as "glib.h: No such file or directory", so `make check-deps`
# names the missing one instead.
#
#   glib/gobject/gio  - everything
#   libsoup-3.0       - client-server API transport
#   json-glib-1.0     - event and API bodies (1.10 or later: strict parsing)
#   libcrypto         - AES-CTR/HMAC/HKDF/PBKDF2/SHA-256 (attachments,
#                       SSSS, key backup); Olm/Megolm/SAS come from vodozemac
#   libsecret-1       - MatrixSecretStore default backend
#   sqlcipher         - encrypted local store (via orm-glib ENABLE_SQLCIPHER=1)
PKG_DEPS = glib-2.0 gobject-2.0 gio-2.0 gmodule-2.0 libsoup-3.0 json-glib-1.0 \
           libcrypto libsecret-1 sqlcipher

PKG_CFLAGS := $(patsubst -I/%,-isystem /%,$(shell pkg-config --cflags $(PKG_DEPS) 2>/dev/null))
PKG_LIBS   := $(shell pkg-config --libs $(PKG_DEPS) 2>/dev/null)

# ── Vendored dependencies ──────────────────────────────────────────────
#
# Paths are overridable so a consumer that vendors the same libraries
# (lattice) can point us at its copies: one orm-glib build per process,
# never two copies registering the same GTypes.
ORM_GLIB_DIR  ?= deps/orm-glib
# orm-glib names its archive after its API version (major.minor): read
# it from orm-glib's own config.mk, so a minor bump there needs no edit here
ORM_GLIB_API   = $(shell sed -n 's/^VERSION_MAJOR *:= *//p' $(ORM_GLIB_DIR)/config.mk).$(shell sed -n 's/^VERSION_MINOR *:= *//p' $(ORM_GLIB_DIR)/config.mk)
ORM_GLIB_LIB   = $(ORM_GLIB_DIR)/build/release/liborm-glib-$(ORM_GLIB_API).a
ORM_GLIB_FLAGS = ENABLE_SQLITE=1 ENABLE_SQLCIPHER=1 ENABLE_POSTGRES=0 ENABLE_MYSQL=0 \
                 BUILD_GIR=0 BUILD_TESTS=0 BUILD_EXAMPLES=0 DEBUG=0 ASAN=0 UBSAN=0

# vodozemac through the mvz C shim (crypto-shim/).  /usr/bin/cargo is
# preferred when present because a PATH cargo may be a container wrapper.
VODOZEMAC_DIR ?= deps/vodozemac
CARGO         ?= $(if $(wildcard /usr/bin/cargo),/usr/bin/cargo,cargo)
SHIM_DIR       = crypto-shim
CARGO_TARGET   = $(abspath $(BUILDDIR))/cargo
MVZ_LIB        = $(CARGO_TARGET)/release/libmvz.a
# --locked always: Cargo.lock carries a checksum for every crate, so the
# crypto dependency graph cannot drift.  When `make vendor` has populated
# crypto-shim/vendor the build is also fully offline.
CARGO_FLAGS    = --release --locked --manifest-path $(SHIM_DIR)/Cargo.toml \
                 --target-dir $(CARGO_TARGET)
ifneq ($(wildcard $(SHIM_DIR)/vendor),)
    CARGO_FLAGS += --offline --config 'source.crates-io.replace-with="vendored-sources"' \
                   --config 'source.vendored-sources.directory="$(abspath $(SHIM_DIR))/vendor"'
endif
# What a Rust staticlib needs from the system (cargo rustc
# --print native-static-libs on Linux).
MVZ_NATIVE_LIBS = -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc

# ── Library ────────────────────────────────────────────────────────────
LIB_BASENAME = libmatrix-glib-$(API_VERSION)
LIB_STATIC   = $(OUTDIR)/$(LIB_BASENAME).a
LIB_SONAME   = $(LIB_BASENAME).so.$(VERSION_MAJOR)
LIB_SHARED   = $(OUTDIR)/$(LIB_BASENAME).so.$(VERSION)
PC_FILE      = $(OUTDIR)/matrix-glib-$(API_VERSION).pc

# ── GObject Introspection ──────────────────────────────────────────────
#
# Auto-detected; off for sanitizer builds (the scanner's dump binary dies
# with "ASan runtime does not come first").  GIR=1 forces it on.
GIR_SCANNER  = g-ir-scanner
GIR_COMPILER = g-ir-compiler
ifeq ($(origin GIR),undefined)
    ifneq ($(filter 1,$(ASAN) $(UBSAN)),)
        GIR := 0
    else ifeq ($(shell command -v $(GIR_SCANNER) 2>/dev/null),)
        GIR := 0
    else
        GIR := 1
    endif
endif
GIR_NAMESPACE = Matrix
GIR_FILE      = $(OUTDIR)/$(GIR_NAMESPACE)-$(API_VERSION).gir
TYPELIB_FILE  = $(OUTDIR)/$(GIR_NAMESPACE)-$(API_VERSION).typelib

# ── MatrixRTC (optional library) ──────────────────────────────────────
#
# libmatrix-glib-rtc-1.0 (GIR namespace MatrixRtc-1.0) adds MatrixRTC
# group calls on top of the core library.  It is the only part of the
# tree that depends on GStreamer; the core library never does.  RTC is
# auto-detected from pkg-config; RTC=0 skips it (and its tests), RTC=1
# insists on it.
RTC_PKG_DEPS = gstreamer-1.0 gstreamer-base-1.0 gstreamer-app-1.0 gstreamer-rtp-1.0 gstreamer-sdp-1.0 \
               gstreamer-webrtc-1.0 libsoup-3.0 json-glib-1.0 libcrypto
ifeq ($(origin RTC),undefined)
    RTC := $(shell pkg-config --exists $(RTC_PKG_DEPS) 2>/dev/null && echo 1 || echo 0)
endif
ifeq ($(RTC),1)
    RTC_PKG_CFLAGS := $(patsubst -I/%,-isystem /%,$(shell pkg-config --cflags $(RTC_PKG_DEPS) 2>/dev/null))
    RTC_PKG_LIBS   := $(shell pkg-config --libs $(RTC_PKG_DEPS) 2>/dev/null)
endif
RTC_LIB_BASENAME = libmatrix-glib-rtc-$(API_VERSION)
RTC_LIB_STATIC   = $(OUTDIR)/$(RTC_LIB_BASENAME).a
RTC_LIB_SONAME   = $(RTC_LIB_BASENAME).so.$(VERSION_MAJOR)
RTC_LIB_SHARED   = $(OUTDIR)/$(RTC_LIB_BASENAME).so.$(VERSION)
RTC_PC_FILE      = $(OUTDIR)/matrix-glib-rtc-$(API_VERSION).pc
RTC_GIR_NAMESPACE = MatrixRtc
RTC_GIR_FILE     = $(OUTDIR)/$(RTC_GIR_NAMESPACE)-$(API_VERSION).gir
RTC_TYPELIB_FILE = $(OUTDIR)/$(RTC_GIR_NAMESPACE)-$(API_VERSION).typelib

# ── Combined flags ─────────────────────────────────────────────────────
GIT_SHA ?= unknown

CFLAGS = $(CFLAGS_BASE) $(CFLAGS_OPT) $(CFLAGS_SAN) $(PKG_CFLAGS) \
         -isystem $(ORM_GLIB_DIR)/src -I$(SHIM_DIR)/include \
         -DMATRIX_COMPILATION -DG_LOG_DOMAIN=\"Matrix\" \
         -DGLIB_VERSION_MIN_REQUIRED=GLIB_VERSION_2_80 \
         -Isrc -I$(OUTDIR)

DEP_LIBS = $(ORM_GLIB_LIB) $(MVZ_LIB)

# The MatrixRTC objects add GStreamer/WebRTC flags and their own log domain.
RTC_CFLAGS = $(CFLAGS) $(RTC_PKG_CFLAGS) -DMATRIX_RTC_COMPILATION -UG_LOG_DOMAIN -DG_LOG_DOMAIN=\"MatrixRtc\"
LDFLAGS  = $(LDFLAGS_SAN) $(HARDEN_LDFLAGS) $(PKG_LIBS) $(MVZ_NATIVE_LIBS)
