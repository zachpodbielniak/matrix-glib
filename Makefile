# Makefile - matrix-glib: a Matrix client-server library for GLib/GObject
#
# Copyright (C) 2026 Zach Podbielniak
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# `make` builds the library; `make tests` builds and runs the hermetic test
# suite; `make help` lists every target.

# install-deps / list-deps must work on a machine with none of the
# packages yet, so they are dispatched before config.mk runs pkg-config.
ifneq ($(filter install-deps list-deps,$(MAKECMDGOALS)),)
.PHONY: install-deps  ## Install build packages (fedora/debian/arch; refuses on ostree hosts)
install-deps:
	bash tools/install-deps.sh install $(DISTRO)
.PHONY: list-deps  ## Print the build packages for this (or DISTRO=) distribution
list-deps:
	bash tools/install-deps.sh list $(DISTRO)
else

include config.mk

GIT_SHA := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)$(shell \
             git diff --quiet HEAD 2>/dev/null || echo -UNSTAGED)

# ── Sources ────────────────────────────────────────────────────────────
#
# Listed explicitly: the same list feeds the archive, the shared library
# and g-ir-scanner, and a wildcard would silently pick up scratch files.
LIB_SOURCES = \
	src/core/matrix-error.c \
	src/core/matrix-version.c \
	src/core/matrix-discovery.c \
	src/core/matrix-ids.c \
	src/media/matrix-encrypted-file.c \
	src/media/matrix-media-cache.c \
	src/media/matrix-media-manager.c \
	src/media/matrix-url-preview.c \
	src/events/matrix-event-types.c \
	src/events/matrix-event.c \
	src/events/matrix-event-registry.c \
	src/events/matrix-media-info.c \
	src/events/matrix-message-event.c \
	src/events/matrix-room-events.c \
	src/events/matrix-poll-events.c \
	src/rooms/matrix-room-member.c \
	src/rooms/matrix-timeline.c \
	src/rooms/matrix-room.c \
	src/rooms/matrix-room-list.c \
	src/rooms/matrix-thread.c \
	src/events/matrix-poll-tally.c \
	src/events/matrix-location.c \
	src/events/matrix-emote-pack.c \
	src/rooms/matrix-room-settings.c \
	src/client/matrix-account.c \
	src/client/matrix-encryptor.c \
	src/client/matrix-send-queue.c \
	src/sync/matrix-sync-provider.c \
	src/sync/matrix-sync-progress.c \
	src/sync/matrix-sync-v2.c \
	src/sync/matrix-sliding-sync.c \
	src/client/matrix-client.c \
	src/client/matrix-event-indexer.c \
	src/client/matrix-delayed-events.c \
	src/client/matrix-create-room-options.c \
	src/notifications/matrix-push-rules.c \
	src/notifications/matrix-pushers.c \
	src/util/matrix-secure.c \
	src/util/matrix-util-private.c \
	src/util/matrix-source.c \
	src/http/matrix-http.c \
	src/auth/matrix-session.c \
	src/auth/matrix-auth-flow.c \
	src/auth/matrix-login-password.c \
	src/auth/matrix-login-token.c \
	src/auth/matrix-login-oidc.c \
	src/auth/matrix-uia.c \
	src/secret/matrix-secret-store.c \
	src/secret/matrix-secret-store-memory.c \
	src/secret/matrix-secret-store-libsecret.c \
	src/secret/matrix-secret-store-passphrase.c \
	src/store/matrix-event-index.c \
	src/store/matrix-event-index-worker.c \
	src/store/matrix-store.c \
	src/store/matrix-store-memory.c \
	src/store/matrix-store-sql.c \
	src/store/matrix-store-writer.c \
	src/crypto/matrix-crypto-provider.c \
	src/crypto/matrix-olm-account.c \
	src/crypto/matrix-olm-session.c \
	src/crypto/matrix-megolm-session.c \
	src/crypto/matrix-megolm-inbound-session.c \
	src/crypto/matrix-sas.c \
	src/crypto/matrix-pk-decryption.c \
	src/crypto/matrix-secure-channel.c \
	src/crypto/vodozemac/matrix-crypto-vodozemac.c \
	src/crypto/native/matrix-native-primitives.c \
	src/crypto/native/matrix-native-olm.c \
	src/crypto/native/matrix-native-megolm.c \
	src/crypto/native/matrix-native-sas-pk.c \
	src/crypto/native/matrix-crypto-native.c \
	src/e2ee/matrix-crypto-symmetric.c \
	src/e2ee/matrix-canonical-json.c \
	src/e2ee/matrix-crypto-policy.c \
	src/e2ee/matrix-device.c \
	src/e2ee/matrix-secret-storage.c \
	src/e2ee/matrix-qr-code.c \
	src/e2ee/matrix-verification-request.c \
	src/e2ee/matrix-crypto-machine.c \
	src/e2ee/matrix-crypto-devices.c \
	src/e2ee/matrix-crypto-olm.c \
	src/e2ee/matrix-crypto-megolm.c \
	src/e2ee/matrix-crypto-cross-signing.c \
	src/e2ee/matrix-crypto-ssss.c \
	src/e2ee/matrix-crypto-backup.c \
	src/e2ee/matrix-crypto-restore.c \
	src/e2ee/matrix-crypto-dehydrated.c \
	src/e2ee/matrix-qr-login.c \
	src/games/matrix-game-crypto.c

PUBLIC_HEADERS = \
	src/matrix-glib.h \
	src/core/matrix-types.h \
	src/core/matrix-error.h \
	src/core/matrix-version.h \
	src/core/matrix-discovery.h \
	src/core/matrix-ids.h \
	src/media/matrix-encrypted-file.h \
	src/media/matrix-media-manager.h \
	src/media/matrix-url-preview.h \
	src/events/matrix-event-types.h \
	src/events/matrix-event.h \
	src/events/matrix-event-registry.h \
	src/events/matrix-media-info.h \
	src/events/matrix-message-event.h \
	src/events/matrix-room-events.h \
	src/events/matrix-poll-events.h \
	src/rooms/matrix-room-member.h \
	src/rooms/matrix-timeline.h \
	src/rooms/matrix-room.h \
	src/rooms/matrix-room-list.h \
	src/rooms/matrix-thread.h \
	src/events/matrix-poll-tally.h \
	src/events/matrix-location.h \
	src/events/matrix-emote-pack.h \
	src/rooms/matrix-room-settings.h \
	src/client/matrix-account.h \
	src/client/matrix-encryptor.h \
	src/client/matrix-send-queue.h \
	src/sync/matrix-sync-provider.h \
	src/sync/matrix-sync-progress.h \
	src/sync/matrix-sync-v2.h \
	src/sync/matrix-sliding-sync.h \
	src/client/matrix-client.h \
	src/client/matrix-event-indexer.h \
	src/client/matrix-delayed-events.h \
	src/client/matrix-create-room-options.h \
	src/notifications/matrix-push-rules.h \
	src/notifications/matrix-pushers.h \
	src/util/matrix-secure.h \
	src/http/matrix-http.h \
	src/auth/matrix-session.h \
	src/auth/matrix-auth-flow.h \
	src/auth/matrix-login-password.h \
	src/auth/matrix-login-token.h \
	src/auth/matrix-login-oidc.h \
	src/auth/matrix-uia.h \
	src/secret/matrix-secret-store.h \
	src/secret/matrix-secret-store-memory.h \
	src/secret/matrix-secret-store-libsecret.h \
	src/secret/matrix-secret-store-passphrase.h \
	src/store/matrix-event-index.h \
	src/store/matrix-store.h \
	src/store/matrix-store-memory.h \
	src/store/matrix-store-sql.h \
	src/crypto/matrix-crypto-provider.h \
	src/crypto/matrix-olm-account.h \
	src/crypto/matrix-olm-session.h \
	src/crypto/matrix-megolm-session.h \
	src/crypto/matrix-megolm-inbound-session.h \
	src/crypto/matrix-sas.h \
	src/crypto/matrix-pk-decryption.h \
	src/crypto/matrix-secure-channel.h \
	src/crypto/vodozemac/matrix-crypto-vodozemac.h \
	src/crypto/native/matrix-crypto-native.h \
	src/e2ee/matrix-canonical-json.h \
	src/e2ee/matrix-crypto-policy.h \
	src/e2ee/matrix-device.h \
	src/e2ee/matrix-secret-storage.h \
	src/e2ee/matrix-qr-code.h \
	src/e2ee/matrix-verification-request.h \
	src/e2ee/matrix-crypto-machine.h \
	src/e2ee/matrix-qr-login.h \
	src/games/matrix-game-crypto.h

# MatrixRTC: the optional libmatrix-glib-rtc-1.0 (built when RTC=1).
RTC_SOURCES = \
	src/rtc/matrix-rtc-types.c \
	src/rtc/matrix-rtc-util.c \
	src/rtc/matrix-rtc-transport.c \
	src/rtc/matrix-rtc-membership.c \
	src/rtc/matrix-rtc-notification.c \
	src/rtc/matrix-rtc-session.c \
	src/rtc/matrix-rtc-sfu.c \
	src/rtc/matrix-rtc-keyring.c \
	src/rtc/matrix-rtc-key-exchange.c \
	src/rtc/matrix-rtc-frame-crypto.c \
	src/rtc/matrix-rtc-frame-element.c \
	src/rtc/matrix-rtc-proto.c \
	src/rtc/matrix-rtc-livekit.c \
	src/rtc/matrix-rtc-bwe.c \
	src/rtc/matrix-rtc-data.c \
	src/rtc/matrix-rtc-media.c \
	src/rtc/matrix-rtc-participant.c \
	src/rtc/matrix-rtc-call.c \
	src/rtc/matrix-rtc-game-lobby.c \
	src/rtc/matrix-rtc-game-session.c

RTC_PUBLIC_HEADERS = \
	src/rtc/matrix-glib-rtc.h \
	src/rtc/matrix-rtc-types.h \
	src/rtc/matrix-rtc-transport.h \
	src/rtc/matrix-rtc-membership.h \
	src/rtc/matrix-rtc-notification.h \
	src/rtc/matrix-rtc-session.h \
	src/rtc/matrix-rtc-sfu.h \
	src/rtc/matrix-rtc-keyring.h \
	src/rtc/matrix-rtc-key-exchange.h \
	src/rtc/matrix-rtc-frame-crypto.h \
	src/rtc/matrix-rtc-participant.h \
	src/rtc/matrix-rtc-call.h \
	src/rtc/matrix-rtc-game-lobby.h \
	src/rtc/matrix-rtc-game-session.h

GENERATED_HEADERS = $(OUTDIR)/matrix-version-generated.h

# The object-directory stamp is named here, before the rules below that
# list it as an order-only prerequisite (the generated header and the .pc
# files).  make expands a rule's prerequisites when it reads the rule, so a
# variable first set later (rules.mk is included at the end) is empty there,
# and those rules could run before build/release existed.
OBJ_DIRS_STAMP := $(OBJDIR)/.dirs-stamp

LIB_OBJECTS  = $(patsubst src/%.c,$(OBJDIR)/%.o,$(LIB_SOURCES))
RTC_OBJECTS  = $(patsubst src/%.c,$(OBJDIR)/%.o,$(RTC_SOURCES))
# test-rtc-*.c link the RTC library and exist only when RTC=1.
RTC_TEST_SOURCES = $(wildcard tests/test-rtc-*.c)
TEST_SOURCES = $(filter-out $(RTC_TEST_SOURCES),$(wildcard tests/test-*.c))
ifeq ($(RTC),1)
TEST_SOURCES += $(RTC_TEST_SOURCES)
endif
TEST_BINS    = $(patsubst tests/%.c,$(OUTDIR)/tests/%,$(TEST_SOURCES))
# The example programs use the RTC library; `make tests` builds them, so
# that they cannot rot, and test-integration plays with them.
ifeq ($(RTC),1)
EXAMPLE_BINS = $(patsubst examples/%.c,$(OUTDIR)/examples/%,$(wildcard examples/*.c))
endif

.DEFAULT_GOAL := all

# `make clean all -j` must not race the clean against the build, so a
# clean combined with other goals runs first, in its own sub-make.
ifneq ($(filter clean clean-all,$(MAKECMDGOALS)),)
ifneq ($(filter-out clean clean-all clean-deps,$(MAKECMDGOALS)),)
.NOTPARALLEL:
endif
endif

.PHONY: all  ## Build the static and shared library, pkg-config file and GIR (plus MatrixRTC when RTC=1)
all: check-deps $(LIB_STATIC) $(LIB_SHARED) $(PC_FILE) $(if $(filter 1,$(GIR)),$(TYPELIB_FILE)) \
	$(if $(filter 1,$(RTC)),rtc)

# ── Generated version header ───────────────────────────────────────────
$(OUTDIR)/matrix-version-generated.h: config.mk | $(OBJ_DIRS_STAMP)
	@printf '%s\n' \
		'/* Generated by the build from config.mk -- do not edit. */' \
		'#define MATRIX_GLIB_MAJOR_VERSION ($(VERSION_MAJOR))' \
		'#define MATRIX_GLIB_MINOR_VERSION ($(VERSION_MINOR))' \
		'#define MATRIX_GLIB_MICRO_VERSION ($(VERSION_MICRO))' \
		'#define MATRIX_GLIB_VERSION_STRING "$(VERSION)"' > $@

# ── Dependencies ───────────────────────────────────────────────────────
.PHONY: check-deps  ## Name any missing pkg-config package instead of failing obscurely
check-deps:
	@missing=""; for p in $(PKG_DEPS); do pkg-config --exists $$p || missing="$$missing $$p"; done; \
	if [ -n "$$missing" ]; then \
		echo "matrix-glib: missing pkg-config packages:$$missing" >&2; \
		echo "matrix-glib: run 'make list-deps' for the distribution package names" >&2; \
		exit 1; fi
	@test -f $(ORM_GLIB_DIR)/Makefile || { echo "matrix-glib: $(ORM_GLIB_DIR) missing; run git submodule update --init" >&2; exit 1; }
	@test -f $(VODOZEMAC_DIR)/Cargo.toml || { echo "matrix-glib: $(VODOZEMAC_DIR) missing; run git submodule update --init" >&2; exit 1; }

$(ORM_GLIB_LIB):
	$(MAKE) --no-print-directory -C $(ORM_GLIB_DIR) lib $(ORM_GLIB_FLAGS)

$(MVZ_LIB): $(SHIM_DIR)/Cargo.toml $(SHIM_DIR)/Cargo.lock $(SHIM_DIR)/src/lib.rs
	$(CARGO) build $(CARGO_FLAGS)
	@touch $@

.PHONY: deps  ## Build orm-glib (SQLCipher) and the vodozemac shim
deps: $(ORM_GLIB_LIB) $(MVZ_LIB)

.PHONY: vendor  ## Vendor the shim's crates into crypto-shim/vendor for offline builds
vendor:
	$(CARGO) vendor --locked --manifest-path $(SHIM_DIR)/Cargo.toml $(SHIM_DIR)/vendor >/dev/null

# ── Library ────────────────────────────────────────────────────────────
$(LIB_STATIC): $(LIB_OBJECTS)
	@rm -f $@
	$(AR) rcs $@ $^

# --exclude-libs,ALL keeps orm-glib's and the shim's symbols out of the
# shared library's dynamic table: consumers see matrix_* only, and nothing
# can interpose on the crypto shim's entry points.
$(LIB_SHARED): $(LIB_OBJECTS) $(DEP_LIBS)
	$(CC) -shared -Wl,-soname,$(LIB_SONAME) -Wl,--exclude-libs,ALL \
		-o $@ $(LIB_OBJECTS) $(DEP_LIBS) $(LDFLAGS)
	@ln -sf $(notdir $@) $(OUTDIR)/$(LIB_SONAME)
	@ln -sf $(LIB_SONAME) $(OUTDIR)/$(LIB_BASENAME).so

$(PC_FILE): matrix-glib.pc.in config.mk | $(OBJ_DIRS_STAMP)
	sed -e 's|@PREFIX@|$(PREFIX)|' -e 's|@LIBDIR@|$(LIBDIR)|' \
	    -e 's|@INCLUDEDIR@|$(INCLUDEDIR)|' -e 's|@VERSION@|$(VERSION)|' \
	    -e 's|@API_VERSION@|$(API_VERSION)|' $< > $@

# ── Introspection ──────────────────────────────────────────────────────
#
# Only -I/-D flags go to the scanner: it runs cpp, and -std=gnu89 or the
# hardening flags are rejected.  --warn-error makes a missing annotation a
# build failure, which is how GI compliance is kept rather than hoped for.
$(GIR_FILE): $(LIB_SHARED) $(PUBLIC_HEADERS) $(LIB_SOURCES)
	LD_LIBRARY_PATH=$(OUTDIR) $(GIR_SCANNER) --quiet --warn-all --warn-error \
		--namespace=$(GIR_NAMESPACE) --nsversion=$(API_VERSION) \
		--identifier-prefix=Matrix --symbol-prefix=matrix \
		--library=matrix-glib-$(API_VERSION) --library-path=$(OUTDIR) \
		--include=GLib-2.0 --include=GObject-2.0 --include=Gio-2.0 --include=Json-1.0 \
		--pkg=glib-2.0 --pkg=gobject-2.0 --pkg=gio-2.0 --pkg=json-glib-1.0 \
		--pkg=libsoup-3.0 --pkg=libsecret-1 --pkg=libcrypto \
		--c-include=matrix-glib.h -DMATRIX_COMPILATION -Isrc -I$(OUTDIR) -I$(ORM_GLIB_DIR)/src \
		--output=$@ $(PUBLIC_HEADERS) $(LIB_SOURCES)

$(TYPELIB_FILE): $(GIR_FILE)
	$(GIR_COMPILER) --output=$@ $<

.PHONY: gir  ## Build Matrix-1.0.gir and .typelib (and MatrixRtc-1.0 when RTC=1)
gir: $(TYPELIB_FILE) $(if $(filter 1,$(RTC)),$(RTC_TYPELIB_FILE))

# ── MatrixRTC library ──────────────────────────────────────────────────
#
# A separate library so the core never depends on GStreamer.  It links
# the core shared library (and only its public API); the GStreamer,
# WebRTC and OpenSSL flags apply to its objects alone.
.PHONY: rtc  ## Build libmatrix-glib-rtc-1.0 (static, shared, .pc, GIR); needs RTC=1
rtc: check-rtc-deps $(RTC_LIB_STATIC) $(RTC_LIB_SHARED) $(RTC_PC_FILE) \
	$(if $(filter 1,$(GIR)),$(RTC_TYPELIB_FILE))

.PHONY: check-rtc-deps  ## Name any missing pkg-config package of the MatrixRTC library
check-rtc-deps:
	@if [ "$(RTC)" != "1" ]; then echo "matrix-glib: RTC=0; MatrixRTC is not built" >&2; exit 1; fi
	@missing=""; for p in $(RTC_PKG_DEPS); do pkg-config --exists $$p || missing="$$missing $$p"; done; \
	if [ -n "$$missing" ]; then \
		echo "matrix-glib: RTC=1 but missing pkg-config packages:$$missing" >&2; \
		echo "matrix-glib: run 'make list-deps' for the distribution package names" >&2; \
		exit 1; fi

$(RTC_LIB_STATIC): $(RTC_OBJECTS)
	@rm -f $@
	$(AR) rcs $@ $^

$(RTC_LIB_SHARED): $(RTC_OBJECTS) $(LIB_SHARED)
	$(CC) -shared -Wl,-soname,$(RTC_LIB_SONAME) \
		-o $@ $(RTC_OBJECTS) -L$(OUTDIR) -lmatrix-glib-$(API_VERSION) \
		$(LDFLAGS_SAN) $(HARDEN_LDFLAGS) $(RTC_PKG_LIBS) $(PKG_LIBS)
	@ln -sf $(notdir $@) $(OUTDIR)/$(RTC_LIB_SONAME)
	@ln -sf $(RTC_LIB_SONAME) $(OUTDIR)/$(RTC_LIB_BASENAME).so

$(RTC_PC_FILE): matrix-glib-rtc.pc.in config.mk | $(OBJ_DIRS_STAMP)
	sed -e 's|@PREFIX@|$(PREFIX)|' -e 's|@LIBDIR@|$(LIBDIR)|' \
	    -e 's|@INCLUDEDIR@|$(INCLUDEDIR)|' -e 's|@VERSION@|$(VERSION)|' \
	    -e 's|@API_VERSION@|$(API_VERSION)|' $< > $@

$(RTC_GIR_FILE): $(RTC_LIB_SHARED) $(GIR_FILE) $(RTC_PUBLIC_HEADERS) $(RTC_SOURCES)
	LD_LIBRARY_PATH=$(OUTDIR) GI_TYPELIB_PATH=$(OUTDIR) $(GIR_SCANNER) --quiet --warn-all --warn-error \
		--namespace=$(RTC_GIR_NAMESPACE) --nsversion=$(API_VERSION) \
		--identifier-prefix=MatrixRtc --symbol-prefix=matrix_rtc \
		--library=matrix-glib-rtc-$(API_VERSION) --library=matrix-glib-$(API_VERSION) --library-path=$(OUTDIR) \
		--include-uninstalled=$(GIR_FILE) \
		--include=GLib-2.0 --include=GObject-2.0 --include=Gio-2.0 --include=Json-1.0 --include=Gst-1.0 \
		--pkg=glib-2.0 --pkg=gobject-2.0 --pkg=gio-2.0 --pkg=json-glib-1.0 --pkg=gstreamer-1.0 \
		--pkg=libsoup-3.0 \
		--c-include=matrix-glib-rtc.h -DMATRIX_RTC_COMPILATION -DMATRIX_COMPILATION -Isrc -Isrc/rtc -I$(OUTDIR) \
		--output=$@ $(RTC_PUBLIC_HEADERS) $(RTC_SOURCES)

$(RTC_TYPELIB_FILE): $(RTC_GIR_FILE)
	$(GIR_COMPILER) --includedir=$(OUTDIR) --output=$@ $<

# ── Tests ──────────────────────────────────────────────────────────────
#
# `make tests` builds AND runs the hermetic suite.  Each binary gets a
# private HOME/XDG/TMPDIR so nothing reads or writes the user's real
# keyring or config.  The run then insists every test binary that exists
# actually ran: a binary that failed to link must not look like a pass.
.PHONY: tests test  ## Build and run the hermetic test suite (test is an alias)
tests test: $(TEST_BINS) $(EXAMPLE_BINS)
	@bash tests/test-http-constructors.sh
	@bash tests/test-source-helpers.sh
	@bash tests/test-build-order.sh
	@ran=0; failed=0; \
	for t in $(TEST_BINS); do \
		sandbox=$$(mktemp -d "$${TMPDIR:-/tmp}/matrix-glib-test.XXXXXX"); \
		mkdir -p "$$sandbox/home" "$$sandbox/tmp"; \
		if env -i PATH="$$PATH" HOME="$$sandbox/home" TMPDIR="$$sandbox/tmp" \
			XDG_CONFIG_HOME="$$sandbox/home/.config" XDG_DATA_HOME="$$sandbox/home/.local/share" \
			XDG_CACHE_HOME="$$sandbox/home/.cache" XDG_RUNTIME_DIR="$$sandbox/tmp" \
			G_DEBUG=fatal-criticals $$t; then :; else failed=$$((failed + 1)); echo "FAIL: $$t"; fi; \
		ran=$$((ran + 1)); rm -rf "$$sandbox"; \
	done; \
	expected=$(words $(TEST_BINS)); \
	if [ $$ran -ne $$expected ]; then echo "tests: only $$ran of $$expected binaries ran" >&2; exit 1; fi; \
	if [ $$failed -ne 0 ]; then echo "tests: $$failed of $$ran binaries failed" >&2; exit 1; fi; \
	echo "tests: all $$ran binaries passed"
ifneq ($(RTC),1)
	@echo "tests: RTC=0: skipped the MatrixRTC suites ($(notdir $(basename $(RTC_TEST_SOURCES))))"
endif

.PHONY: examples  ## Build the example programs (needs RTC=1)
examples: $(EXAMPLE_BINS)

# Real servers in rootless podman, on loopback; skips with a reason when
# something it needs is missing.
.PHONY: test-integration  ## Play a game through a real LiveKit server (podman)
test-integration: $(EXAMPLE_BINS)
	MATRIX_TEST_INTEGRATION=1 MATRIX_BUILD_DIR=$(OUTDIR) bash tests/integration-rtc-game.sh

# ── Install ────────────────────────────────────────────────────────────
.PHONY: install  ## Install library, headers, pkg-config file and GIR under PREFIX
install: all
	install -d $(DESTDIR)$(LIBDIR) $(DESTDIR)$(PKGCONFIGDIR) \
		$(DESTDIR)$(INCLUDEDIR)/matrix-glib-$(API_VERSION)
	install -m 0644 $(LIB_STATIC) $(DESTDIR)$(LIBDIR)/
	install -m 0755 $(LIB_SHARED) $(DESTDIR)$(LIBDIR)/
	ln -sf $(notdir $(LIB_SHARED)) $(DESTDIR)$(LIBDIR)/$(LIB_SONAME)
	ln -sf $(LIB_SONAME) $(DESTDIR)$(LIBDIR)/$(LIB_BASENAME).so
	install -m 0644 $(PC_FILE) $(DESTDIR)$(PKGCONFIGDIR)/
	cd src && for h in $(patsubst src/%,%,$(PUBLIC_HEADERS)); do \
		install -D -m 0644 $$h $(DESTDIR)$(INCLUDEDIR)/matrix-glib-$(API_VERSION)/$$h; done
	install -m 0644 $(GENERATED_HEADERS) $(DESTDIR)$(INCLUDEDIR)/matrix-glib-$(API_VERSION)/
ifeq ($(GIR),1)
	install -D -m 0644 $(GIR_FILE) $(DESTDIR)$(GIRDIR)/$(notdir $(GIR_FILE))
	install -D -m 0644 $(TYPELIB_FILE) $(DESTDIR)$(TYPELIBDIR)/$(notdir $(TYPELIB_FILE))
endif
ifeq ($(RTC),1)
	install -m 0644 $(RTC_LIB_STATIC) $(DESTDIR)$(LIBDIR)/
	install -m 0755 $(RTC_LIB_SHARED) $(DESTDIR)$(LIBDIR)/
	ln -sf $(notdir $(RTC_LIB_SHARED)) $(DESTDIR)$(LIBDIR)/$(RTC_LIB_SONAME)
	ln -sf $(RTC_LIB_SONAME) $(DESTDIR)$(LIBDIR)/$(RTC_LIB_BASENAME).so
	install -m 0644 $(RTC_PC_FILE) $(DESTDIR)$(PKGCONFIGDIR)/
	cd src && for h in $(patsubst src/%,%,$(RTC_PUBLIC_HEADERS)); do \
		install -D -m 0644 $$h $(DESTDIR)$(INCLUDEDIR)/matrix-glib-$(API_VERSION)/$$h; done
	install -m 0644 src/rtc/matrix-glib-rtc.h $(DESTDIR)$(INCLUDEDIR)/matrix-glib-$(API_VERSION)/
ifeq ($(GIR),1)
	install -D -m 0644 $(RTC_GIR_FILE) $(DESTDIR)$(GIRDIR)/$(notdir $(RTC_GIR_FILE))
	install -D -m 0644 $(RTC_TYPELIB_FILE) $(DESTDIR)$(TYPELIBDIR)/$(notdir $(RTC_TYPELIB_FILE))
endif
endif

.PHONY: uninstall  ## Remove what install put under PREFIX
uninstall:
	rm -f $(DESTDIR)$(LIBDIR)/$(LIB_BASENAME).* $(DESTDIR)$(PKGCONFIGDIR)/$(notdir $(PC_FILE))
	rm -f $(DESTDIR)$(LIBDIR)/$(RTC_LIB_BASENAME).* $(DESTDIR)$(PKGCONFIGDIR)/$(notdir $(RTC_PC_FILE))
	rm -f $(DESTDIR)$(GIRDIR)/$(notdir $(RTC_GIR_FILE)) $(DESTDIR)$(TYPELIBDIR)/$(notdir $(RTC_TYPELIB_FILE))
	rm -rf $(DESTDIR)$(INCLUDEDIR)/matrix-glib-$(API_VERSION)
	rm -f $(DESTDIR)$(GIRDIR)/$(notdir $(GIR_FILE)) $(DESTDIR)$(TYPELIBDIR)/$(notdir $(TYPELIB_FILE))

# ── Maintenance ────────────────────────────────────────────────────────
.PHONY: version  ## Print the version from config.mk
version:
	@echo $(VERSION)

.PHONY: check-submodules  ## Warn when a submodule is not at the recorded commit
check-submodules:
	@git submodule status | awk '/^[+-]/ { print "warning: submodule " $$2 " is not at the recorded commit"; bad=1 } END { exit 0 }'

.PHONY: docs-check  ## Fail if a public header (core or MatrixRTC) is not mentioned in docs/
docs-check:
	@bad=0; for h in $(PUBLIC_HEADERS) $(RTC_PUBLIC_HEADERS); do b=$$(basename $$h); \
		grep -rqF "$$b" docs || { echo "docs-check: $$b is not documented in docs/" >&2; bad=1; }; done; \
	exit $$bad

include rules.mk

endif
