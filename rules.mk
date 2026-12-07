# rules.mk - Generic build rules for matrix-glib
#
# Copyright (C) 2026 Zach Podbielniak
# SPDX-License-Identifier: AGPL-3.0-or-later

# Every object directory is created by one mkdir behind one stamp: parallel
# per-object "mkdir -p" calls race on shared parents and fail
# intermittently.  The stamp depends on the Makefile because the object
# list (and so the directory list) is defined there.
OBJ_DIRS       := $(sort $(dir $(LIB_OBJECTS)))
OBJ_DIRS_STAMP := $(OBJDIR)/.dirs-stamp

$(OBJ_DIRS_STAMP): Makefile config.mk
	@mkdir -p $(OBJ_DIRS) $(OUTDIR)/tests
	@touch $@

# Objects rebuild when the flags change, not only when sources do: a
# DEBUG=1 ASAN=1 build followed by DEBUG=1 would otherwise link stale
# instrumented objects and fail on __asan_* symbols far from the cause.
.PHONY: FORCE
FORCE:

$(BUILD_FLAGS_STAMP): FORCE
	@mkdir -p $(OUTDIR)
	@printf '%s\n' "CC=$(CC)" "CFLAGS=$(CFLAGS)" "LDFLAGS=$(LDFLAGS)" > $@.tmp
	@if test -r $@ && cmp -s $@.tmp $@; then rm -f $@.tmp; else mv -f $@.tmp $@; fi

# -MMD -MP: a header edit rebuilds what includes it; a deleted header does
# not wedge the build.
$(OBJDIR)/%.o: src/%.c $(BUILD_FLAGS_STAMP) $(GENERATED_HEADERS) | $(OBJ_DIRS_STAMP)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

# Tests link the static library plus every dependency archive.  The
# archives are prerequisites so a fix in a dependency relinks the tests.
$(OUTDIR)/tests/%: tests/%.c $(LIB_STATIC) $(DEP_LIBS) $(BUILD_FLAGS_STAMP) | $(OBJ_DIRS_STAMP)
	$(CC) $(CFLAGS) -MMD -MP -Itests \
		-DMATRIX_TEST_FIXTURES='"$(CURDIR)/tests/fixtures"' \
		$< -o $@ $(LIB_STATIC) $(DEP_LIBS) $(LDFLAGS)

.PHONY: clean  ## Remove this build type's output (deps and cargo kept)
clean:
	rm -rf $(OUTDIR)

.PHONY: clean-deps  ## Clean vendored dependencies and the cargo target
clean-deps:
	-$(MAKE) --no-print-directory -C $(ORM_GLIB_DIR) clean $(ORM_GLIB_FLAGS) >/dev/null 2>&1
	rm -rf $(CARGO_TARGET)

.PHONY: clean-all  ## Remove every build artifact, deps included
clean-all: clean-deps
	rm -rf $(BUILDDIR)

# The help text is derived from `.PHONY: target  ## description` lines so
# it cannot drift from the targets that exist.
.PHONY: help  ## Show this help
help:
	@echo "matrix-glib $(VERSION) build system"
	@echo ""
	@echo "Targets:"
	@awk '/^\.PHONY:/ { line = $$0; desc = ""; i = index(line, "##"); \
		if (i > 0) { desc = substr(line, i + 2); line = substr(line, 1, i - 1); \
		sub(/^[ \t]+/, "", desc); } sub(/^\.PHONY:/, "", line); \
		n = split(line, t, "[ \t]+"); \
		for (j = 1; j <= n; j++) { if (t[j] == "" || t[j] ~ /\$$/ || seen[t[j]]++) continue; \
		printf "  %-16s %s\n", t[j], (desc == "" ? "(undocumented)" : desc); } }' \
		Makefile rules.mk
	@echo ""
	@echo "Options: DEBUG=1 ASAN=1 UBSAN=1 GIR=0|1 PREFIX=/path"
	@echo "         ORM_GLIB_DIR=/path  (use a consumer's orm-glib checkout)"

-include $(shell find $(OUTDIR) -name '*.d' 2>/dev/null)
