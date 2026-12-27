# AGENTS.md - matrix-glib

Guide for agents and contributors working on matrix-glib: a Matrix client-server library for GLib/GObject, written in gnu89 C, licensed AGPL-3.0-or-later, and built to back the `lattice` Matrix client. Read this file before changing anything. Deeper material lives in `docs/` (org-mode); the entry point is `docs/index.org`.

## Security first

matrix-glib parses untrusted input from homeservers and federation peers on every sync, and it holds end-to-end encryption keys: device identity keys, Olm and Megolm session state, backup keys and cross-signing secrets. A parser bug is a remote bug; a leaked key is a permanent loss of confidentiality for every room the key ever touched. Every rule in this section is a hard rule. A change that breaks one is wrong even if the tests pass.

### Crypto primitives

- Crypto primitives are reached **only** through the `MatrixCryptoProvider` interface (`src/crypto/matrix-crypto-provider.h`) and the abstract classes it creates (`MatrixOlmAccount`, `MatrixOlmSession`, `MatrixMegolmSession`, `MatrixMegolmInboundSession`, `MatrixSas`, `MatrixPkDecryption`).
- **Only** `src/crypto/vodozemac/matrix-crypto-vodozemac.c` may include `mvz.h` (the private C ABI of `crypto-shim/`). No other C file, test or tool includes it, links against `mvz_*` symbols directly, or reimplements an Olm/Megolm/SAS/PK primitive. This keeps the planned native-C provider a drop-in replacement.
- The one exception to "no reimplemented primitive" is the opt-in native provider in `src/crypto/native/` (`MatrixCryptoNative`): it implements the same abstract classes over OpenSSL, must stay wire-compatible with vodozemac (`tests/test-crypto-native.c` checks every primitive both ways), may call `EVP_*` directly, never includes `mvz.h`, and is never selected implicitly (no environment variable, no build option): the default provider stays vodozemac. Read `docs/e2ee/native-provider.org` before touching it.
- The MatrixRTC library keeps its own small OpenSSL wrapper in `src/rtc/matrix-rtc-util.c` (AES-GCM for LiveKit frame encryption, HKDF-SHA-256, SHA-256), as the media code does, because it may use the core's public API only; nothing else in `src/rtc/` calls `EVP_*`. MatrixRTC media keys travel only Olm-encrypted, only between devices with an active call membership that pass the trust policy (`docs/rtc/index.org`, invariants 56-61 in `docs/security/stricter-than-spec.org`).
- The game primitives (`src/games/matrix-game-crypto.c`, `docs/games/index.org`) keep their own small OpenSSL wrapper too: salted SHA-256 commitments through `matrix_sym_sha256()`, CSPRNG shuffles through `matrix_secure_random()`, and the SRA commutative cipher (RFC 3526 2048-bit safe prime, quadratic-residue subgroup only, constant-time exponentiation) as the only direct `BN_*` calls in the library. Every element read from another player is range- and subgroup-checked before use.
- Do not hand-roll crypto. Symmetric primitives the protocol needs outside vodozemac (AES-CTR, HMAC-SHA-256, HKDF, PBKDF2, SHA-256 for SSSS, key backup, SAS commitments) come from OpenSSL `libcrypto` through the internal helper `src/e2ee/matrix-crypto-symmetric-private.h` (`matrix_sym_*`); protocol code never calls `EVP_*` directly. Attachments and the media cache keep their own small OpenSSL wrappers in `src/media/`.
- Cross-signing keys are 32-byte Ed25519 seeds used only through `matrix_crypto_provider_ed25519_public_key()` / `matrix_crypto_provider_ed25519_sign()`; seeds live in the secret store (and encrypted in SSSS), never in the local store.

### Secrets

- Secrets are wiped with the `matrix_secure_*` helpers (`src/util/matrix-secure.h`): `matrix_secure_wipe()` before freeing any buffer that held a key, pickle, passphrase or plaintext; `matrix_secure_free_string()` for secret strings (pickles, exported session keys, recovery keys). Never use a bare `memset()` before `free()`; the optimiser removes it.
- Plaintexts and raw keys handed to callers are wipe-on-free `GBytes` (`matrix_secure_bytes_new()` / `matrix_secure_bytes_new_take()`), never plain `g_bytes_new()`.
- Secrets are **never** logged (no `g_debug`/`g_message`/`g_warning` of a key, pickle, session key, plaintext or token, not even truncated or in `MATRIX_DEBUG` builds) and **never** placed in a `GError` message. Error text describes what failed, not with what. The shim's `mvz_last_error()` is guaranteed key-free; keep it that way.
- Compare MACs, tags, fingerprints and any secret-derived value with `matrix_secure_equal()` (constant time). Never `memcmp()`/`strcmp()`/`g_strcmp0()` a secret.
- Randomness for anything secret comes **only** from `matrix_secure_random()` (OpenSSL DRBG over the OS CSPRNG). Never `g_random_*()`, `rand()`, or `GRand`; they are not cryptographic.

### Untrusted input

- Validate everything that arrives from the network: NULL, size limits, base64 well-formedness, JSON shape and types, UTF-8. Return a `MATRIX_ERROR` code (`MATRIX_ERROR_INVALID_ARGUMENT`, `_DECODE`, `_PROTOCOL`, `_TOO_LARGE`, ...) through `GError`.
- `g_return_if_fail()` / `g_return_val_if_fail()` are for **programmer errors** only (a NULL `self`, a NULL out-pointer). They must never be the check for untrusted data: under `G_DEBUG=fatal-criticals` (which `make tests` sets) they abort, and in release builds they turn attacker input into a log line. The abstract wrappers already follow this split; copy them.
- Sizes from the network are bounded before allocation. Integer arithmetic on sizes is checked for overflow.

### Transport

- TLS certificate verification is **never** disabled, not behind an option, an environment variable or a debug build.
- Plain `http://` is accepted **only** for loopback homeservers (`localhost`, `127.0.0.0/8`, `::1`), for local development and tests.

### E2EE invariants (enforced by `src/e2ee/`)

These are stricter than the spec allows and are not negotiable; each has a negative test. The full, numbered list (75 invariants, with test names: 42 for E2EE, 43-55 for the protocol layers, 56-61 for application to-device messages and MatrixRTC, 62-66 for URL previews, voice messages, encrypted edits, dehydration-key clearing and key backup restore bounds, 67 for screen sharing, 68 for MatrixRTC transports and participant identities, 69 for verification flows, 70 for provisional Olm sessions, 71 for backup entries against forwarded keys, 72 for unsent messages, 73-74 for what an SFU and a proxy may do to a call, 75 for the dehydration key in secret storage) is `docs/security/stricter-than-spec.org`; a change to `src/e2ee/` or `src/rtc/` that weakens any of them is wrong.

- Never accept removal or downgrade of `m.room.encryption` once a room is encrypted (a state event that drops it, or changes the algorithm to something weaker, is ignored and surfaced as `MATRIX_ERROR_UNTRUSTED`).
- Megolm replay detection: remember `(session_id, message_index) -> event_id`; a second, different event id at an already-seen index is rejected with `MATRIX_ERROR_REPLAY`. Megolm itself does not prevent this (`test-crypto-vodozemac.c` pins that contract).
- Forwarded room keys (`m.forwarded_room_key`) and imported/backup keys are unsigned; reject them by default unless they come from our own verified devices or a trusted, signed backup. `matrix_crypto_provider_import_megolm_inbound_session()` does no trust check; the caller must.
- Verify that the Olm sender Curve25519 key of a to-device message matches the key of the device it claims to come from (and the `sender_key`/`keys.ed25519` inside the decrypted payload).
- Share room keys only with verified devices by default (`MatrixCryptoPolicy`); anything looser is an explicit, user-visible opt-in. Excluded devices get `m.room_key.withheld`.
- A Megolm plaintext must name the room it arrived in (checked before the replay record), and events are attributed to a device only when the session's keys belong to a device of the event's sender (else `MATRIX_EVENT_VERIFICATION_UNKNOWN_DEVICE`).
- Device keys must be self-signed and match the user/device id they are listed under; a known device id with new keys is a new, unverified device. A changed master key is an identity reset: flagged, verification lost.
- Secret storage: a key without a passing key check is never used; MACs are verified (constant time) before anything is decrypted; imported secrets must match the public keys they belong to. Secrets travel only Olm-encrypted between our own verified devices, and only on request.
- SAS: nothing is marked verified until both MACs verified; the other side's MAC is checked before ours is revealed; every unexpected message cancels the flow.

### Storage

- The local store is SQLCipher, via orm-glib built with `ENABLE_SQLCIPHER=1`. The database key and pickle keys live in the secret store (libsecret), never on disk in clear, never in config files.
- Crypto state is persisted only as encrypted pickles (`*_pickle()` with a 32-byte key, `MATRIX_PICKLE_KEY_LEN`).

### Build and supply chain

- The hardening flags in `config.mk` (`-fstack-protector-strong`, `-fstack-clash-protection`, `-D_FORTIFY_SOURCE=3`, full RELRO + `-z now`, `-z noexecstack`, `-fcf-protection=full` on x86_64, `-mbranch-protection=standard` on aarch64) and `-Wl,--exclude-libs,ALL` on the shared library must never be removed or weakened.
- The Rust side is pinned: `crypto-shim/Cargo.lock` is committed and every cargo invocation uses `--locked` (plus `--offline` against `crypto-shim/vendor/` after `make vendor`). `deps/vodozemac` is a submodule pinned to an upstream release tag (currently `0.12.0`). Shim release profile uses `panic = "abort"`; unwinding into C is undefined behaviour.

### Tests

- Tests are hermetic: no network, private `HOME`/`XDG_*`/`TMPDIR` per binary (the `make tests` sandbox). A test must never touch the user's real keyring, config or a real homeserver.
- Any change to crypto, authentication or a parser needs **negative tests**: tampered ciphertexts and MACs, wrong keys, wrong pickle keys, garbage base64/JSON, truncated input, NULLs, oversized input. Happy-path-only tests for these areas are rejected.

### Reporting vulnerabilities

Report suspected vulnerabilities privately to the maintainer (Zach Podbielniak). Do not open a public issue, merge request or commit message describing an unfixed vulnerability.

## Build and test

All builds use GNU make and gcc; there is no meson. `make help` lists every target with its description (generated from the `.PHONY: target ## description` lines, so it cannot drift).

```sh
git submodule update --init         # deps/orm-glib and deps/vodozemac
make                                # static + shared library, .pc, GIR/typelib (if g-ir-scanner exists)
make tests                          # build and run the hermetic test suite (`make test` is an alias)
make DEBUG=1 ASAN=1 UBSAN=1 tests   # debug + AddressSanitizer + UBSan (GIR is disabled automatically)
make gir                            # build build/release/Matrix-1.0.gir and .typelib only
make deps                           # build orm-glib (SQLCipher) and the vodozemac shim
make vendor                         # vendor the shim's crates into crypto-shim/vendor (offline builds)
make list-deps                      # print the distro build packages (DISTRO=fedora|debian|arch)
make install-deps                   # install them; refuses on ostree/bootc hosts (prints the list instead)
make docs-check                     # fail if a public header is not mentioned under docs/
make check-submodules               # warn when a submodule is not at the recorded commit
make version                        # print VERSION from config.mk
make help                           # list targets and options
```

- Options: `DEBUG=1`, `ASAN=1`, `UBSAN=1`, `GIR=0|1`, `RTC=0|1`, `PREFIX=/path`, `ORM_GLIB_DIR=/path`, `VODOZEMAC_DIR=/path`, `CARGO=/path/to/cargo`.
- `RTC` (auto-detected from pkg-config) builds the optional MatrixRTC library `libmatrix-glib-rtc-1.0` (`src/rtc/`, header `matrix-glib-rtc.h`, GIR `MatrixRtc-1.0`, `make rtc`) and its `tests/test-rtc-*.c` suites; `RTC=0` skips them. The core library must never depend on GStreamer: only `src/rtc/` includes GStreamer headers, and it uses the core's public API only. Release gate with RTC: `make clean all && make tests` (RTC auto), `make RTC=0 clean all tests`, the sanitizer build, `make GIR=1 gir`, `make docs-check`.
- `make examples` builds `examples/` (RTC=1; `make tests` does too). `make test-integration` plays a game and holds a call through a real LiveKit in podman; run it when `src/rtc/` changes, since no hermetic test sees what a real SFU does.
- Output goes to `build/release/` or `build/debug/`. Objects rebuild when flags change (a flags stamp), so switching `ASAN` on and off is safe.
- `CARGO` defaults to `/usr/bin/cargo` when it exists, because a `cargo` earlier on `PATH` may be a distrobox/container wrapper that cannot see this tree or builds for the wrong root. Override with `CARGO=` only deliberately.
- `install-deps` and `list-deps` are dispatched before `config.mk` runs `pkg-config`, so they work on a machine with nothing installed. On an immutable host (Silverblue, Immutablue, Hyacinth Macaw) use `make list-deps` and add the packages to the image build.
- Fedora build packages: `gcc make pkgconf-pkg-config git glib2-devel libsoup3-devel json-glib-devel openssl-devel libsecret-devel sqlcipher-devel cargo rust gobject-introspection-devel`.
- MatrixRTC (`RTC=1`) adds, to build: `gstreamer1-devel gstreamer1-plugins-base-devel gstreamer1-plugins-bad-free-devel`; to run calls: `gstreamer1-plugins-base` (opus), `gstreamer1-plugins-good` (vpx, RTP), `gstreamer1-plugins-bad-free` (webrtcbin) and `libnice-gstreamer1` (nicesrc/nicesink for webrtcbin's ICE; without it calls with media fail with `MATRIX_ERROR_NOT_SUPPORTED` and the webrtcbin loopback test is skipped).

## Layout and architecture

```
src/matrix-glib.h                   umbrella header (the only one consumers include)
src/core/                           matrix-types.h, matrix-error.{h,c}, matrix-version.{h,c}, matrix-ids.{h,c},
                                    matrix-discovery.{h,c} (.well-known + /versions, MatrixServerInfo)
src/util/                           matrix-secure.{h,c} (wipe, constant-time compare, CSPRNG, secure GBytes),
                                    matrix-util-private.{h,c} (internal JSON/base64url/validation helpers),
                                    matrix-source.{h,c} (timers on the context captured at construction)
src/http/                           MatrixHttp: libsoup 3 transport, URL policy, error mapping, rate limiting
src/auth/                           MatrixSession, MatrixAuthFlow (password, login token/SSO, OAuth 2.0), MatrixUia
src/secret/                         MatrixSecretStore: libsecret, passphrase file, memory
src/store/                          MatrixStore: SQLCipher via orm-glib (migrations), memory
src/media/                          MatrixMediaManager, MatrixEncryptedFile, encrypted media cache
src/events/                         MatrixEvent + kinds, MatrixEventRegistry, MatrixMediaInfo, relations,
                                    poll tallies, location/beacons, emote packs
src/rooms/                          MatrixRoom, MatrixRoomMember, MatrixRoomList, MatrixTimeline, MatrixThread,
                                    room settings (previews, ACLs, restricted joins, upgrades)
src/sync/                           MatrixSyncProvider interface, MatrixSyncV2, MatrixSlidingSync (MSC4186)
src/notifications/                  push rules (parse, evaluate, edit), pushers, notifications list
src/client/                         MatrixClient (composition root; the client API is split across
                                    matrix-client.c, matrix-account.c and the feature files, sharing
                                    matrix-client-private.h), MatrixSendQueue, MatrixEncryptor
src/crypto/                         MatrixCryptoProvider interface + abstract classes:
                                    matrix-crypto-provider, matrix-olm-account, matrix-olm-session,
                                    matrix-megolm-session, matrix-megolm-inbound-session,
                                    matrix-sas, matrix-pk-decryption, matrix-secure-channel
src/crypto/vodozemac/               MatrixCryptoVodozemac: the default provider (only includer of mvz.h)
src/crypto/native/                  MatrixCryptoNative: opt-in, unaudited native C provider over OpenSSL
src/e2ee/                           the E2EE protocol layer, provider-independent:
                                    MatrixCryptoMachine (matrix-crypto-machine*.c, -devices, -olm, -megolm,
                                    -cross-signing, -ssss, -backup, -dehydrated; private state in
                                    matrix-crypto-machine-private.h), MatrixCryptoPolicy, MatrixDevice /
                                    MatrixUserIdentity, MatrixVerificationRequest (SAS), canonical JSON,
                                    SSSS primitives (matrix-secret-storage), QR payloads (matrix-qr-code), MatrixQrLogin (matrix-qr-login, sign in with QR),
                                    matrix-crypto-symmetric-private (OpenSSL AES-CTR/HMAC/HKDF/PBKDF2/SHA-256)
crypto-shim/                        Rust staticlib "mvz": C ABI over vodozemac (include/mvz.h, src/lib.rs)
deps/vodozemac/                     submodule, pinned to tag 0.12.0
deps/orm-glib/                      submodule, pinned to tag v0.3.3 (built with SQLCipher)
src/games/                          matrix-game-crypto: commitments, CSPRNG permutations, MatrixGameSraKey (mental poker)
src/rtc/                            the optional MatrixRTC library (libmatrix-glib-rtc-1.0, RTC=1): matrix-glib-rtc.h,
                                    MatrixRtcCall, MatrixRtcSession, memberships, transports, SFU tokens, ringing,
                                    MatrixRtcKeyExchange/MatrixRtcKeyring (Olm media keys), LiveKit frame crypto
                                    and GStreamer elements, hand-written LiveKit protobuf + WebSocket client,
                                    webrtcbin media engine; games (MatrixRtcGameSession/Lobby, the encrypted data
                                    engine in matrix-rtc-data.c); private helpers in matrix-rtc-*-private.h
tests/                              GTest suites (test-*.c are picked up automatically; test-rtc-*.c only with RTC=1);
                                    mock-homeserver.{h,c}: in-process SoupServer, #included by suites;
                                    mock-e2ee.c: stateful multi-device homeserver (keys, to-device, rooms,
                                    account data, backup, dehydrated devices) for the test-e2ee*.c suites;
                                    fixtures/: canned JSON responses (MATRIX_TEST_FIXTURES)
tools/install-deps.sh               distro package lists / installer
docs/                               org-mode documentation
```

- **Layering.** Consumers see `matrix_*` only. Everything above `MatrixCryptoProvider` (device tracking, key sharing, trust and verification flows in `src/e2ee/`) is provider-independent. The machine plugs into the client as its `MatrixEncryptor` (encrypting sends, and `process_event` for decrypting timeline events and in-room verification) and into the sync provider's E2EE signals. Providers implement the interface and subclass the abstract classes privately (the vodozemac subclasses `MatrixVzOlmAccount` etc. are file-static).
- **Why abstract classes plus an interface.** The interface is the factory (create/unpickle/import, plus stateless operations such as `ed25519_verify` and `pk_encrypt`); each stateful object is an abstract `GObject` class with vfuncs, so callers hold a typed, ref-counted object with a stable public wrapper API, GIR sees ordinary classes, and a provider adds an implementation without changing a single caller.
- **Linking.** The shared library links orm-glib and the shim statically with `-Wl,--exclude-libs,ALL`, so only `matrix_*` symbols are exported and nothing can interpose on `mvz_*`.
- **Dependency overrides.** `ORM_GLIB_DIR` (default `deps/orm-glib`) and `VODOZEMAC_DIR` (default `deps/vodozemac`) are overridable so a consumer that vendors the same libraries (lattice) points matrix-glib at its own copy: one orm-glib build per process, never two copies registering the same GTypes.

## Code style

- C: `gnu89`, compiled with `gcc` only. Declarations at the top of a block.
- Indent with **TAB**, displayed 4 wide. Never spaces for indentation.
- Function definitions:

  ```c
  gchar *
  matrix_olm_account_sign(
  	MatrixOlmAccount *self,
  	const gchar      *message,
  	GError           **error
  ){
  	MatrixOlmAccountClass *klass;

  	/* logic */
  }
  ```

  Return type on its own line, name on the next, one parameter per line, `){` closing the parameter list.
- Comments are `/* ... */` only, never `//`. Explain the logic; for longer functions, comment each logical chunk.
- Every public symbol carries a GObject-Introspection doc comment with full annotations (`(transfer ...)`, `(nullable)`, `(out)`, `(array ...)`, `(element-type ...)`). `g-ir-scanner` runs with `--warn-all --warn-error`, so a missing annotation fails the build.
- Every file starts with an SPDX header: `SPDX-License-Identifier: AGPL-3.0-or-later` plus the copyright line.
- Prefix: every exported symbol is `matrix_*`, every type `Matrix*`, every macro `MATRIX_*`.
- Headers: one umbrella header `matrix-glib.h`. Every other public header starts with the guard `#if !defined(MATRIX_INSIDE) && !defined(MATRIX_COMPILATION)` / `#error "Only <matrix-glib.h> can be included directly."`. A new public header must be added to the umbrella header, to `PUBLIC_HEADERS` in the Makefile, and mentioned under `docs/` (`make docs-check`).
- Naming: `UPPER_SNAKE_CASE` for macros, `PascalCase` for types, `lower_snake_case` for everything else. No camelCase.
- Prefer `g_autoptr()` / `g_autofree` and `g_steal_pointer()` for ownership.
- **Zero warnings**: `make clean all`, `make tests` and the sanitizer build are warning-free. Fix the code; never silence a warning with `-Wno-*`, a pragma or a cast that hides a real type mismatch.
- **Abstract wrappers**: every public wrapper validates its arguments (`g_return_val_if_fail` for `self`/out-pointers, `GError` for data), then calls the vfunc. A missing vfunc in a `GError`-returning method yields `MATRIX_ERROR_NOT_SUPPORTED`; for the few getters without a `GError` it is a `g_critical()` and a NULL/0 return. Never silently succeed.
- **Enums are append-only**: `MatrixError` and `MatrixServerError` values are never reordered, renumbered or removed. The errcode table in `matrix-error.c` must stay index-aligned with `MatrixServerError` (a `G_STATIC_ASSERT` and `test-error.c` enforce it).
- New public functions take `GError **error` as the last argument whenever they can fail on input.

## Versioning and git tags

The version lives in `config.mk` (`VERSION_MAJOR`, `VERSION_MINOR`, `VERSION_MICRO`); `make version` prints it, and the build generates `matrix-version-generated.h` from it. Every release on master carries an annotated tag `v<MAJOR>.<MINOR>.<MICRO>` on the commit that sets it. `v0.0.1` is the baseline: the tree as it stood when this section was written (crypto provider layer only).

- **Micro** (+1): every change landing on master that changes what is built: bug fixes, patches, small features, new options, polish (`fix`, `perf`, small `feat`, `refactor`, `build`). Changes that touch only docs, tests or tooling (`docs`, `test`, `ci`, `chore`) do not bump; they ride along with the next release.
- **Minor** (+1, micro back to 0): a major feature (a new protocol layer such as sync, auth, the E2EE machine, media), or anything that breaks compatibility: the C API or ABI, the GIR API, `MatrixError`/`MatrixServerError` codes or meanings, or the pickle/store format (including the SQLCipher schema).
- **Major**: never bumped without asking the user first.
- `API_VERSION` (`1.0`), the soname (`libmatrix-glib-1.0.so.<MAJOR>`), the pkg-config name `matrix-glib-1.0` and the GIR namespace `Matrix-1.0` are separate from the release version and change only with an incompatible API generation.

One bump per landing, the highest kind it contains: a run of commits that lands together bumps once (minor if any is a major feature or a break, else micro).

- **Every landing that changes the build is released at once**: bumped, tagged and pushed with its tag; nothing that changes the build waits on master untagged.
- **Release gate** before tagging, all with zero warnings:

  ```sh
  make clean all
  make tests
  make DEBUG=1 ASAN=1 UBSAN=1 clean all tests
  make docs-check
  make gir
  ```

  A fix a later run needs lands as its own micro.
- **Merging a worktree branch** (the usual case here): bump `config.mk` in the merge commit itself (`git merge --no-ff --no-commit`, edit, commit), so the tag marks the merge and the branch never carries a version. Working directly on master: bump in the change's own commit (or the last of a run), then tag that commit.

  ```sh
  $EDITOR config.mk                    # bump VERSION_MINOR or VERSION_MICRO
  # run the release gate above
  git commit                           # the message names the new version
  git tag -a v0.1.0 -m 'v0.1.0'
  git push origin master v0.1.0
  ```

- Tag only a commit whose `config.mk` matches the tag, after its build and tests pass. **Never move or delete a pushed tag**; a broken release is fixed by the next micro.
- **Dependencies are pinned to tags.** `deps/orm-glib` (currently `v0.3.3`) and `deps/vodozemac` (currently `0.12.0`) are bumped deliberately to an upstream tag, with `crypto-shim/Cargo.lock` regenerated and reviewed in the same commit, as `build(deps): <dep> vX.Y.Z -- why`. The full release gate runs against the new pin before it lands. A change needed in orm-glib lands there first, tagged, and is then pinned here.
- A version bump is always pushed together with its tag. Anything else still waits for the user to ask.

## Event Loop

- The main-loop thread only dispatches callbacks and applies finished results. It never does I/O (file, network, IPC, subprocess, database), never waits (`_sync` calls, `g_usleep`, nested main-context iteration), and never does compute-intensive work (large parses, hashing, compression, big sorts).
- That work runs on a worker thread: `GTask` + `g_task_run_in_thread()`, a libdex thread-pool scheduler (never blocking work in a fiber on the main scheduler), a bounded `GThreadPool`, or a dedicated I/O thread with its own `GMainContext`. Workers get copied inputs and never touch loop-owned state; the completion applies the result on the loop after re-checking the entity and generation.
- This covers every loop callback: signal handlers, idles, timeouts, D-Bus methods, HTTP routes, MCP tool handlers (use deferred tools), and GTK actions. Moving a blocking call into `g_idle_add()` or a timeout does not fix it, and small or "fast" I/O is not an exception.
- Every loop-facing operation that does I/O has a test that stalls the dependency and asserts that a heartbeat on the loop keeps firing.
- Timers attach to the context captured at construction (`matrix_context_capture()` in `src/util/matrix-source.h`). Do not call `g_timeout_add*`, `g_idle_add*` or `g_source_attach(source, NULL)`, and do not pass those tokens to `g_source_remove()`. `tests/test-source-helpers.sh` fails `make tests` when `src/` does.

## Workflow

- Feature and bugfix work happens in git worktrees under `./trees/` (ignored by `.gitignore`), not in the main checkout: `git worktree add trees/<topic> -b <type>/<topic>`.
- Commits follow Conventional Commits: `<type>[optional scope]: <description>`, `!` after the type for breaking changes. Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `chore`, `ci`, `build`. Scopes in use: `crypto`, `games`, `shim`, `e2ee`, `error`, `secure`, `http`, `discovery`, `auth`, `secret`, `store`, `media`, `events`, `rooms`, `sync`, `client`, `notifications`, `core`, `rtc`, `build`, `deps`, `docs`, `tests`.
- Documentation is updated in the same change as the code, never later. New public headers must appear under `docs/` (`make docs-check`); new invariants go in `docs/security/stricter-than-spec.org`; new features flip their row in `docs/spec-coverage.org` and `roadmap.org`.
- Documentation is org-mode under `docs/` (this file is the one markdown exception). One paragraph per line; no hard wrapping.
- Never commit secrets, `crypto-shim/vendor/` or `build/`.
