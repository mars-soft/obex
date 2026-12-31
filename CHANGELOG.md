# Changelog

All notable changes to Obex are documented in this file.

## [v0.2.16] - 2026-12-31

### Added
- **Local WireGuard tunnel discovery (`internal/scanner/host_wireguard.go`):** Detects active WireGuard interfaces (`wg show all` with `WG_HIDE_KEYS=always` and `ip link show type wireguard` fallback, never reading raw PSK material) and classifies them as `wireguard-psk256` when all peers enforce 256-bit `PresharedKey`s or `wireguard` when any peer relies on Curve25519 alone.
- **Internal TLS PEM certificate & key discovery (`internal/scanner/host_tls_certs.go`, `internal/scanner/vault_keys_tls.go`):** Detects Doppler `*_CA_PEM`, `*_CERT_PEM`, and `*_KEY_PEM` TLS secrets and local service TLS certs (`/etc/postgresql-tls/*.crt`, `/etc/nginx/ssl/*.pem`, `/etc/tls/*.pem`, plus optional `OBEX_TLS_CERT_GLOBS`), inspecting public X.509 certificates to report real observed algorithms (`DSA`, `RSA-*`, `ECDSA-P224`/`P256`/`P384`/`P521`, `Ed25519`) and flagging multi-cert CA bundles by their weakest member.
- **1Password WireGuard PSK & TLS CA/cert coverage:** Recognizes 1Password WireGuard PSK backups (`wireguard-psk256` when PSK/PQ-tagged) and internal TLS CA/server cert items (`ECDSA-P384` when P-384-tagged).

### Changed
- Mobile apps bumped to `0.2.16` (build `19`).

## [v0.2.15] - 2026-12-31

### Security
- **USG December 2026 PQC Follow-Up policy & scanner coverage:** Updated `pq-hybrid-2026` (v3) and `rsa-evict-2026` (v3) to ban DSA, deprecated Diffie-Hellman groups (IKE 22/23/24, RFC 5114, weak MODP), and elliptic-curve pairing-based cryptography (`bls12-381`, `bn254`, `groth16`, `kzg`), and updated `pq-hybrid-2026` to evict Ed25519/X25519 alongside P-256 while retaining CNSA 1.0 P-384/P-521 (`ecdsa-sha2-nistp384` for SSH) and PQ-hybrid KEX.
- **New repository & SSHD detectors:** Added repo scanner rules for DSA, deprecated DH groups, and EC pairing-based libraries/curves, broadened Ed25519 detection (`ed25519-dalek`, `@noble/ed25519`, `Ed25519PrivateKey`), and added local `sshd_config` KEX policy scanning (`scanSSHDKexPolicy`).
- **Hardened SSH connector & playbook guidance:** Updated `RenderHardenedSSHDConfig`, `TargetAlgorithmsForAsset`, and `pqc-ssh-kex-hardening` to prefer `ecdsa-sha2-nistp384` host/user keys with PQ-hybrid KEX.

### Changed
- Mobile apps bumped to `0.2.15` (build `18`), with algorithm display labels for DSA, Weak DH, EC Pairing, ECDSA-521, and OpenSSH PQ-hybrid KEX.

## [v0.2.14] - 2026-12-16

### Added
- **In-app update on Android:** Each time the app opens, it asks GitHub for the latest release. If a newer version exists, a sheet offers it; one tap downloads the APK, verifies it against the published `SHA256SUMS`, and installs it. The check reads the `releases/latest` redirect of `github.com/mars-soft/obex` only, accepts only a newer `vX.Y.Z` tag of that repository, and Android accepts only an APK signed with the same key as the installed app. The first update asks one time for the Android permission to install apps from obex.

### Changed
- Mobile apps bumped to `0.2.14` (build `17`).

## [v0.2.13] - 2026-12-16

### Security
- **Prevent asymmetric/public key overwrite in Doppler scanner & broker:** Explicitly classify `*_PUBLIC_KEY`, `*_PUBKEY`, and `*_CERT` env vars as asymmetric non-auto keys instead of promoting them via the generic `_PREVIOUS` fallback, restrict that fallback to symmetric secret suffixes, refuse asymmetric/PEM targets in `DopplerConnector.Stage`, and respect explicit `guided`/`manual`/`vendor` metadata in `engine.BuildPlanWithOptions`.

### Added
- **Clear capability icons & per-key one-tap rotation in the main app view (Android & iOS):** Every rotatable key now displays a tappable yellow circular-arrow icon directly on its row for immediate individual one-tap rotation (even when its current algorithm is already compliant); unsupported/vendor-owned keys display a red circle-with-slash icon; app-owned refactors display a migrate/code icon; and the summary card shows accurate rotatable/migrate/vendor counts with an inline legend.
- **Paced full-cycle rotation in Break Glass (`POST /api/v1/swap` `fullCycle` + `paceSeconds`, Android & iOS):** Break Glass now runs a full-cycle rotation across all rotatable keys serially per broker with configurable inter-key pacing (`3s` / `5s` / `10s`), live progress updates, clean cancel-between-keys, improved `Retry-After` backoff handling, and an explicit opt-in breach-revoke toggle.

### Improved
- **Reduced repo-scanner noise:** Excluded test/fixture files (`.testing.`, `.testkit.`, `_tests.rs`, `-fixture.sh`) and Obex's own CLI/prompt sources from self-matches while keeping all real vulnerable encryption (`AES-CBC`, `Fernet`, weak ciphers), weak hash (`MD5`/`SHA-1`), classical KEX, and signing findings intact.
- **Consistent vendor classification:** Marked `vendor-locked` cloud/store/tunnel keys with `rotation=vendor` across Doppler, 1Password, Tailscale, and mobile parsers.

### Changed
- Mobile apps bumped to `0.2.13` (build `16`).

## [v0.2.12] - 2026-12-15

### Improved
- **~80% smaller Android release APK:** Scoped release Android builds to `arm64-v8a` (keeping `x86_64` for debug/emulator builds), enabled R8 code and resource shrinking with explicit `go.**` / `obexcore.**` JNI keep rules, and enabled compressed APK packaging (`useLegacyPackaging = true` for `jniLibs` and `dex`).

### Changed
- Mobile apps bumped to `0.2.12` (build `15`).

## [v0.2.11] - 2026-12-15

### Added
- **One-tap Doppler rotation for versioned quads, dual-key AEAD secrets, and `*_KEYRING_JSON` env vars:** Upgraded `ParseDopplerCryptoKeyNames` and `EnrichAssetsWithEnvProfiles` to classify Doppler `_PREVIOUS` + `_KEY_VERSION` / `_KEY_VERSION_PREVIOUS` encryption quads, dual-key AEAD pairs, and `OBEX_KEYRING_JSON` / `OBEX_AEAD_KEYRING_JSON` / `*_KEYRING_JSON` env vars as `auto` (`hot-swap` / One-tap).
- **Safe Doppler 4-var quad, dual-key AEAD, and JSON signing keyring connector (`internal/connectors`):** Added full `Stage -> Promote -> Verify -> Retire -> Rollback` and `RetireDueDoppler` support for versioned quads (preserving `_PREVIOUS` and `_KEY_VERSION_PREVIOUS` before promoting new secrets/version tags, respecting `minSecretLen`/`versionMaxLen`, and revoking immediately in breach mode), plus fail-closed protection against overwriting raw non-JSON Doppler secrets with JSON keyrings.
- **Agent onboarding & migration guidance (`skills/obex-migrate/SKILL.md`, `obex prompt`):** Documented how agents upgrade existing single-var Doppler/env keys (`_PREVIOUS` / versioned quad or `*_KEYRING_JSON`) so any existing project flips from `Guided`/`Manual` to `One-tap` mobile rotation.

### Changed
- Mobile apps bumped to `0.2.11` (build `14`).

## [v0.2.10] - 2026-12-06

### Security
- **Plain HTTP local UI disabled by default (`obex serve`):** Changed `-local` default to `off` so `obex serve` only opens the pinned post-quantum TLS 1.3 (`X25519MLKEM768`) listener unless `-local 127.0.0.1:8787` is explicitly passed.
- **Strict loopback binding, fail-closed auth, & memory-only UI token:** Refused non-loopback `-local` listen addresses and non-loopback bind hosts, removed on-disk `local-ui.token` persistence (cleaning up stale files on startup), made `checkLocalAuth` fail closed when local auth is not initialized, blocked cross-site `/?token=` bootstrap probes, and added `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Content-Security-Policy` headers on opt-in local UI responses.
- **Headless mobile pairing (`obex serve -pair` & `obex pair`):** Added `-pair` to `obex serve` for in-memory startup pairing URIs and backed standalone `obex pair` with short-lived, single-use, `flock` + `O_NOFOLLOW` `0600` tickets that are deleted immediately once consumed or expired, enabling phone pairing without starting a plain HTTP server.

### Changed
- Mobile apps bumped to `0.2.10` (build `13`).

## [v0.2.9] - 2026-12-06

### Security
- **Local control-plane & transport hardening:** Added loopback `Host` validation (DNS rebinding guard) and per-daemon session token authentication on the `obex serve` local Web UI (`-local off` disables the local HTTP listener on headless servers, now default in `deploy/obex.service`), restricted HTTP profile selection/planning to built-in profiles, required paired device auth on remote `GET /api/v1/devices`, isolated authenticated pipelined nonces from unauthenticated challenge floods, and bound HTTP method and request path into `c2s-req` client HMAC signatures across Go, Android, and iOS.
- **Zero-plaintext broker tokens & anchored audit chain:** Kept interactive broker tokens in daemon memory only (cleaning up legacy `broker-tokens.json` files on startup and scoping environment injection to active rotation jobs) and added an HMAC-SHA256 head checkpoint (`ledger-head.json`) so `obex audit` detects tail truncation and ledger file deletion.
- **Keyring, SDK, & generated helper hardening:** Enforced runtime `retireAfter` expiry checks in `Verify()`/`Open()` across `pkg/keyring`, `@mars-soft/keyring` (`sdk/ts`), and `obex helper init` (`ts`/`go`/`py`); closed `legacyVerify` / `VerifyTokenWithFallback` downgrade paths for `obex+tok` tokens and `immediate` policies; added `chacha20-poly1305` and strict `Object.hasOwn`/base64url/HMAC-length validation to `@mars-soft/keyring` and helpers; rejected `:` in key IDs; and added cross-process `flock` + `O_NOFOLLOW` protection to `KeyringFileConnector`.
- **Break-glass playbooks, scanner, connectors, & mobile vaults:** Blocked wildcards and loopback/metadata/private DNS rebinding on outbound playbook HTTP requests, forbade auth headers in step definitions and runtime `vars` overrides, displayed `vars` and full step target URLs/headers/bodies before mobile approval, sanitized TTY output in `obex playbook approve`, enforced screen-lock gating (including Android 9–10) and AAD-bound AES-GCM vault entries on Android, extended `-sandbox-repos` confinement across swap/state/inventory/prompt, skipped symlinks and redacted full multiline PEM blocks in scanner snippets, and piped secrets via `stdin` instead of `argv` in CLI connectors.

### Changed
- Mobile apps bumped to `0.2.9` (build `12`) — upgrade `obex` node and mobile apps together for method/path-bound `c2s-req` HMAC verification (no QR re-pairing required).

## [v0.2.8] - 2026-12-06

### Improved
- **Broader vendor-locked protocol detection (`internal/scanner`):** Automatically classifies custom zero-dependency OIDC/JWKS ID-token verifiers, Apple App Attest, Apple StoreKit JWS (`signedPayload`), and Apple APNs provider JWTs as `vendor-locked` while guarding verifier-only rules against matching files that sign first-party tokens.
- **Clearer crypto migration triage (`skills/obex-migrate/SKILL.md`, `obex prompt`):** Added explicit resolution paths separating first-party symmetric tokens (`HS256` with `ttl`), encryption at rest (`aes-256-gcm` with `reencrypt`), asymmetric-required protocols (DPoP, X.509/PAdES PDF signing — `ES384`/`EdDSA`/`ML-DSA-65`, never symmetric `HS256`), TLS/nginx cert scripts (CNSA 1.0 P-384 + PQ-hybrid curves), third-party binary key flags, and stale docs/UI copy, plus a file-wide `obex:vendor-locked` isolation warning.
- **Safer cloud SSH key rollover guidance (`skills/obex-break-glass/SKILL.md`):** Documented the zero-lockout order for rotating Hetzner/cloud SSH keys (`ssh-ed25519` added and verified on running hosts before removing legacy `ssh-rsa`/`ecdsa-sha2-nistp256` keys).

### Changed
- Mobile apps bumped to `0.2.8` (build `11`).

## [v0.2.7] - 2026-12-04

### Security
- **Complete ECDSA P-256 eviction across Obex:** Upgraded node TLS certificates to CNSA 1.0 P-384, replaced hybrid `ES256+HS256` mobile auth with pure 256-bit `HS256` mutual HMAC authentication (`X-Obex-Mac` / `X-Obex-Server-Mac`) across Go, `pkg/obexcore`, Android, and iOS (breaking change: re-pair mobile devices after upgrading), replaced Ed25519 audit signing with a 256-bit `HMAC-SHA256` audit ledger key, and restricted the SSH connector away from RSA and `nistp256`.
- **Banned `ES256` / P-256 across SDKs, helpers, and profiles:** Updated `pkg/keyring`, `@mars-soft/keyring` (`sdk/ts`), `obex helper init`, and all built-in policy profiles (`pq-hybrid-2026`, `rsa-evict-2026`, `pqc-evict-2026`, `symmetric-lockdown`) to evict ECDSA P-256 (`secp256r1` / `secp256k1` / `ES256`) while keeping PQ-hybrid TLS curves (`X25519MLKEM768`, `secp384r1mlkem1024`, `secp256r1mlkem768`) compliant.
- **Expanded live TLS and repository crypto scanning:** Added live TLS certificate-chain scanning (leaf + intermediate CA RSA/P-256 detection) and expanded code scanning for ECDSA P-256 key generation and signing across Go, TypeScript, Python, Swift, and Kotlin.

### Changed
- Mobile apps bumped to `0.2.7` (build `10`); synced `README.md`, `SECURITY.md`, and `skills/` to pure `HS256` mutual HMAC mobile auth and `HMAC-SHA256` audit verification.

## [v0.2.6] - 2026-12-03

### Added
- **TTL-safe & DB-reencrypt-safe rotations:** Keyrings now declare `retirePolicy` (`"ttl"`, `"reencrypt"`, or `"immediate"`) and `graceSeconds`, and retiring key entries carry `retireAfter` RFC3339 timestamps (`pkg/keyring`). Planned rotations (`pq-hybrid-2026`, `rsa-evict-2026`, `pqc-evict-2026`) keep previous signing keys verify-only for 1× token TTL (default 24h) and previous AEAD keys decrypt-only until database re-encryption completes — zero broken sessions or unreadable rows.
- **Immediate breach revocation preserved:** `symmetric-lockdown`, CLI `-immediate` / `-grace 0s`, API `POST /api/v1/swap` `"immediate": true`, and phone-native Emergency kill-switch playbooks bypass grace windows and revoke compromised old keys immediately.
- **Safe deferred key pruning (`obex retire` & `POST /api/v1/retire`):** Prunes only expired `ttl` keys (`now >= retireAfter`) across local keyring files and Doppler secrets, protects `reencrypt` AEAD keys unless `-confirm-reencrypted` or `-force` is passed, and writes Ed25519-signed audit entries.
- **Granular protocol & algorithm selection:** Added `ES384`, `HS384`, `HS512`, NIST FIPS 204 `ML-DSA-87`, `chacha20-poly1305`, and `xchacha20-poly1305` to `pkg/keyring` and built-in profiles, per-swap/per-slot overrides (`obex swap -alg ... -slot-alg ...`, `POST /api/v1/swap` `targetAlg` / `slotOverrides`), and a target-protocol chip picker inside the Android and iOS Key Detail sheets (`AssetSheet`).
- **Automatic policy discovery & starter helper flags:** `obex scan` and MCP inventory automatically read and expose `retirePolicy`, `graceSeconds`, `retiringCount`, and `retireAfter` on discovered keyrings (plus `ML-DSA-65` / `ML-DSA-87` keyring detection). `obex helper init` accepts `--retire-policy`, `--ttl`, and all expanded signing/AEAD algorithms.

### Changed
- Updated [skills/obex-migrate/SKILL.md](skills/obex-migrate/SKILL.md) and `obex prompt` to instruct agents to inspect real token TTLs / encrypted DB columns and declare `retirePolicy` and `graceSeconds` during one-time migration.
- Mobile apps bumped to `0.2.6` (build `9`); Android and iOS `SwapReportSheet` receipts now distinguish TTL grace, DB re-encrypt grace, and immediate breach revocation.

## [v0.2.5] - 2026-12-03

### Added
- **Vendor-locked protocol separation:** Automatically classifies third-party vendor-controlled code protocols (Google OAuth/FCM, Cloudflare Access JWT, external OIDC/JWKS, WebAuthn/FIDO2, Apple/Google Store APIs, plus opt-in `obex:vendor-locked`) as `vendor-locked` (`rotation=vendor`). Excludes them from actionable `obex check` failures and displays a muted `Vendor` chip on Android and iOS while listing them under **Vendor-Locked Protocols (Do Not Modify)** in `obex prompt`.
- **Cloudflare `X25519MLKEM768` post-quantum TLS:** Added `kex.tls` slot across all built-in profiles, live Go 1.26 `X25519MLKEM768` TLS probing (`internal/tlsprobe`), Cloudflare zone posture scanning (`min_tls_version`, `tls_1_3`, `origin_post_quantum_encryption`, edge curve), and full 4-phase Cloudflare upgrade + live PQ verification + automatic rollback.
- **Single-file crypto helper & migration skill:** Added `obex helper init --lang <ts|go|py>` generating a fixed-format helper (`OBEX_MANAGED_CRYPTO_HELPER`) backed by `OBEX_KEYRING_JSON` / `*.obex-keyring.json` with `kid`-based multi-key verification, legacy verify fallback, and `needsReencrypt` for encrypted DB rows, plus [skills/obex-migrate/SKILL.md](skills/obex-migrate/SKILL.md).
- **Direct README package links & Changelog:** Added clickable download links for Android APK, iOS IPA, CLI archives, and `SHA256SUMS` in [README.md](README.md) with version sync enforced by `scripts/check-docs-sync.sh`.

### Changed
- Mobile apps bumped to `0.2.5` (build `8`) with `Vendor` chip parity and PQ/TLS algorithm labels (`PQ-P256`, `PQ-P384`, `TLS 1.2`).
- `Copy fix list for AI` (`obex prompt`) now directs agents to `obex helper init` and `skills/obex-migrate/SKILL.md` for first-party code while warning against modifying vendor-locked protocols.

## [v0.2.4] - 2026-12-03

### Fixed
- **Tactile CTA feedback:** Added `RippleDrawable`, `0.975` press-scale animation, and haptic click feedback on Android (plus press animation on iOS) so buttons visibly depress when tapped.
- **Inline kill-switch sync & run status:** Moved syncing indicators, timestamped sync results, offline errors, and execution results inside the kill-switch modal sheets instead of toasts behind the modal window.
- **Clear kill-switch steps & approval flow:** Replaced technical `CSPRNG` lines and static `Ready` labels with plain-English step descriptions, rendered checklist bullets, and live `Queued` → `Running` → `Done`/`Failed`/`Skipped` transitions. Kept the detail sheet open after `Approve & lock on phone` and skipped unnecessary vault biometrics on dry runs requiring zero stored tokens.
- Mobile apps bumped to `0.2.4` (build `7`).

## [v0.2.3] - 2026-12-03

### Added
- **Verified swap receipts:** Added detailed `SwapReportSheet` on Android and iOS showing elapsed verification time, new key IDs, `(fresh keypair)` labels, 4-phase proof (`Staged → Canary verified → Promoted → Old key retired`), and an animated verification checkmark transition.

### Fixed
- **Android edge-to-edge insets:** Applied `WindowInsets.Type.systemBars()` padding so Select-mode `Rotate` and `Test first` buttons clear the Android system navigation bar.
- Mobile apps bumped to `0.2.3` (build `6`).

## [v0.2.2] - 2026-12-03

### Added
- **Sandbox scan confinement:** Added `-sandbox-repos` / `OBEX_SANDBOX_REPOS` to `obex serve` so sandbox testing rescans stay strictly isolated from host keys and external repos.

### Fixed
- **Overflow menu clarity:** Removed trailing `›` chevrons from immediate-action overflow menu items (`Rescan computer & code`, `Copy fix list for AI`, `Disconnect computer`) and visually separated them from navigation rows on Android and iOS.
- Mobile apps bumped to `0.2.2` (build `5`).

## [v0.2.1] - 2026-12-03

### Added
- **Mobile UX overhaul:** Added tappable **Protection level** home selector bar with 4 mode cards (`Normal`, `Replace RSA`, `Quantum-ready`, `Emergency lockdown`), one-tap/code/manual hero breakdown, and 3-step **Emergency kill-switch** setup guide.
- **PQ age detection:** Detected post-quantum `age1pq1` backup keys in Doppler and 1Password vaults and skipped demo fixture files during repo scans.
- **Docs & release gate:** Added `scripts/check-docs-sync.sh` and signed Android APK support in `scripts/build-release.sh`.

## [v0.2.0] - 2026-12-03

### Added
- **`pqc-evict-2026` profile & ML-DSA-65 keyring:** Added NIST FIPS 204 `ML-DSA-65` signing keyring support, ECC code scanning, and PQ-only TLS 1.3 (`X25519MLKEM768`) mutual-HMAC mobile transport.
- **PQ playbook templates:** Added `pqc-evict-2026` skill workflow and post-quantum age/SSH starter templates.

## [v0.1.1] - 2026-12-02

### Added
- **Native mobile installers:** Published signed Android APK (`obex_v0.1.1_android.apk`) and unsigned iOS IPA (`obex_v0.1.1_ios_unsigned.ipa`), plus dedicated Obex icon and social card.

### Fixed
- Stripped host filesystem paths from `mobilecore` release binaries and fixed sub-second key ID collisions.

## [v0.1.0] - 2026-12-02

### Added
- Initial public release: observed-only crypto scanner (`obex discover` / `obex scan`), 4-phase atomic hot-swap engine (`obex swap`), Ed25519-signed hash-chained audit log (`obex audit`), CI policy gating (`obex check`), Go/TS keyring SDKs, stdio MCP server (`obex mcp`), and phone-native break-glass playbooks (`pkg/obexcore`, Android, iOS).
