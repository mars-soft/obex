---
name: obex-migrate
description: Triage and migrate first-party application signing, encryption, and TLS/cert findings safely using Obex crypto helpers (OBEX_KEYRING_JSON / *.obex-keyring.json), declaring real TTL or DB re-encryption policies while preserving asymmetric-required protocols and vendor-locked external integrations.
---

# Obex First-Party Crypto Migration Skill

Triage every finding before editing code, keep vendor-locked and asymmetric-required protocols intact, and route first-party symmetric signing and encryption-at-rest call sites into **one fixed-format helper file** per repository with explicit retirement policies (`ttl`, `reencrypt`, or `immediate`). After this one-time migration, planned `obex swap` rotations stay zero-downtime automatically, while breach rotations (`symmetric-lockdown`, `-immediate`, or Emergency kill-switch) still revoke compromised keys immediately.

## Hard Rules

1. **NEVER modify `vendor-locked` protocols.** Do not change signature algorithms dictated by third parties:
   - Google OAuth / FCM / Play Integrity service-account JWTs (`RS256` required by Google).
   - Cloudflare Access JWT verification (`/cdn-cgi/access/certs` — Cloudflare signs Access JWTs with `RS256`; Cloudflare edge/origin TLS still upgrades to `X25519MLKEM768` via Obex's Cloudflare setting).
   - External OIDC / JWKS verifiers (Sign in with Apple, Google Sign-In, `createRemoteJWKSet`, custom OIDC ID-token verifiers).
   - Apple App Attest, Apple StoreKit JWS (`signedPayload`), Apple APNs provider JWTs (`ES256` required by Apple), WebAuthn / FIDO2 RP verification, and Google Play store APIs.
   - **File-wide marker warning:** `obex:vendor-locked` suppresses scanning for the **entire file**. Never add `obex:vendor-locked` to a mixed file that contains both first-party signing/encryption and external vendor verification — move the external verifier into its own dedicated file first, then mark only that verifier file if Obex did not auto-detect it.
2. **NEVER swap asymmetric-required protocols to symmetric `HS256`.**
   - Public-key proof-of-possession (DPoP), X.509 / PAdES PDF digital signatures, and third-party public-key verification require asymmetric keys. Upgrade those to `ECDSA-P384` (`ES384`), `EdDSA`, or NIST FIPS 204 `ML-DSA-65`/`ML-DSA-87` (verifying platform/hardware constraints such as Apple Secure Enclave P-256-only or PAdES reader support first).
3. **NEVER commit real production private keys to git.** Load production keyrings from `OBEX_KEYRING_JSON` (or a named env var) in Doppler, Fly, Vercel, or your secret manager. Only keep throwaway dev/sandbox `*.obex-keyring.json` files on disk (or gitignore them).
4. **NEVER break live clients or unreadable DB rows during planned rollovers.**
   - Every signing keyring MUST declare its real `retirePolicy` and `graceSeconds` (matched to at least 1× max token/session TTL found in code).
   - Every encryption-at-rest AEAD keyring MUST keep `retirePolicy: "reencrypt"` so old decrypt keys remain in `keys{}` until `needsReencrypt(envelope)` confirms zero stored rows reference the old `kid`.
   - Never strip immediate revocation: `obex swap -profile symmetric-lockdown`, `obex swap -immediate`, and phone-native **Emergency kill-switch** playbooks intentionally bypass grace windows during an active breach.

## Exact 4-Step Migration Workflow

### Step 1 — Inspect and triage EVERY finding before running `obex helper init`
Run:
```bash
obex scan --repos . --host=false --json
```
Inspect each file reported under `needs-refactor` and classify it into the right resolution path:

| Finding class observed in repo | Right resolution | Use `obex helper init`? |
| --- | --- | --- |
| **First-party symmetric signing / session / internal API tokens** (you control signer and verifier) | Migrate to `HS256` keyring with `--retire-policy ttl --ttl <>=1× max TTL>` (or `immediate` for zero-TTL MACs) | **Yes** (`--alg HS256`) |
| **First-party encryption at rest** (`Fernet`, `AES-CBC`, static `AES-GCM` DB columns/blobs) | Migrate to `aes-256-gcm` keyring with `--retire-policy reencrypt`, `legacyOpen`, and `needsReencrypt` sweep | **Yes** (`--alg aes-256-gcm`) |
| **Asymmetric-required first-party protocols** (DPoP public-key PoP, X.509 / PAdES PDF signing, public-key verification) | Upgrade to `ES384` / `ECDSA-P384`, `EdDSA`, or `ML-DSA-65`; **never** downgrade to symmetric `HS256` | Only if keyring-backed (`--alg ES384` / `EdDSA` / Go `pkg/keyring`) |
| **TLS / Nginx / certificate-generation scripts** (`openssl req`, `ssl_ecdh_curve`) | Upgrade directly to CNSA 1.0 P-384 (`ec_paramgen_curve:secp384r1`) and PQ-hybrid `ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024`; remove RSA and `prime256v1` | **No** (edit script/config directly) |
| **Third-party runtime / database binary key flags** (e.g. embedded DB `--jwt-priv-key-path`) | Confirm the target binary supports `secp384r1` (`ES384`) or `EdDSA` before rotating; if the binary hardcodes `ES256`/`RS256`, isolate and mark `obex:vendor-locked` | **No** |
| **Missed external vendor verifier** (OIDC/JWKS, Cloudflare Access, Apple/Google APIs) | Leave algorithm untouched; keep in a dedicated verifier-only file and add `obex:vendor-locked` if not auto-detected | **No** |
| **Stale documentation, UI copy, or marketing strings** | Update the stale text directly to match the shipped implementation | **No** |

For keyring-backed first-party code, pick the exact retirement policy from the codebase's real lifetimes:

| Key usage observed in repo | `--retire-policy` | `--ttl` / `graceSeconds` | Planned `obex swap` behavior | Breach (`symmetric-lockdown` / `-immediate`) |
| --- | --- | --- | --- | --- |
| JWT access / session / refresh tokens (`exp`, `expiresIn`, `maxAge`) | `ttl` | Set to `>= 1×` max token TTL (e.g. `15m`, `1h`, `24h`, `168h`) | Keeps old key verify-only with `retireAfter = now + grace`; pruned later by `obex retire` | Deletes old key immediately (forces logout / invalidates stolen tokens) |
| Encrypted DB columns / stored blobs (`aes-256-gcm`, `Fernet`, `AES-CBC`) | `reencrypt` | `0` (held until sweep confirmed) | Keeps old key decrypt-only until `obex retire -confirm-reencrypted` | Deletes old key immediately (or `-force` on `obex retire`) |
| Stateless / zero-TTL request MACs or ephemeral tokens with no in-flight lifetime | `immediate` | `0` | Retires old key immediately even on planned swaps | Deletes old key immediately |

### Step 2 — Generate the single fixed-format crypto helper and starter keyring
Run `obex helper init` once in the repository's shared crypto/lib directory:
```bash
# First-party signing tokens (v0.2.7+ default target: 256-bit HS256 with TTL grace)
obex helper init --lang ts --dir src/lib --name app-crypto --env OBEX_KEYRING_JSON --with-keyring --alg HS256 --retire-policy ttl --ttl 1h

# Encryption at rest / Fernet or AES-CBC migration (AEAD with re-encryption hold)
obex helper init --lang py --dir app/lib --name app-secrets --env OBEX_AEAD_KEYRING_JSON --with-keyring --alg aes-256-gcm --retire-policy reencrypt
```
Supported languages: `--lang ts` (`obex-crypto.ts`), `--lang go` (`obex_crypto.go`), `--lang py` (`obex_crypto.py`).
- Supported standalone helper algorithms: signing (`HS256`, `HS384`, `HS512`, `EdDSA`, `ES384`) and AEAD (`aes-256-gcm`, plus `chacha20-poly1305` for TS/Python); use Go `github.com/mars-soft/obex/pkg/keyring` for `ML-DSA-65`, `ML-DSA-87`, or `xchacha20-poly1305`.
- Omit `--with-keyring` (along with `--retire-policy` / `--ttl`) when only writing the helper file alongside an existing Doppler/secret-manager keyring, and add `"retirePolicy"` and `"graceSeconds"` directly to that keyring JSON so `obex scan` detects them automatically.

The generated helper:
- Marks itself with `OBEX_MANAGED_CRYPTO_HELPER` so Obex scans the keyring JSON (`hot-swap` / one-tap Auto) instead of flagging the helper code.
- Exposes one permanent API (`signToken` / `verifyToken`, `sealData` / `openData`, `needsReencrypt`) regardless of how many keys exist or which algorithm (`HS256`, `EdDSA`, `ES384`, `aes-256-gcm`, or future `ML-DSA-65`) is active.
- Reads keyring JSON from `OBEX_KEYRING_JSON` in production (Doppler/env) and falls back to `<name>.obex-keyring.json` locally.

### Step 3 — Route first-party call sites through the helper safely
For each first-party keyring-backed file reported under `needs-refactor`:
1. **Signing / JWTs:** Replace hardcoded signing/verification calls with `signer.signToken(payload)` and `signer.verifyToken(token, legacyVerify)`.
   - Pass the existing verifier as `legacyVerify` during the initial rollover window so already-issued client tokens keep working until they expire, then remove `legacyVerify` once the grace window passes.
   - If mobile or external clients verify tokens locally, ship client support for the new algorithm before switching `active` in production.
2. **Encryption at rest:** Replace raw `AES-CBC` / `Fernet` / static-key `AES-GCM` calls with `cipher.sealData(plaintext, aad)` and `cipher.openData(envelope, aad, legacyOpen)`.
   - Wire `cipher.needsReencrypt(envelope)` into a lazy on-read re-save or background migration job. Only run `obex retire -confirm-reencrypted` after zero rows still use the previous `kid`.
3. **Multiple keys in one repo:** Keep one single helper file and instantiate separate `loadSigningKeyring({ envVar: "AUTH_KEYRING_JSON" })` / `loadAEADKeyring({ envVar: "DB_KEYRING_JSON" })` instances for each key boundary with each boundary's own `retirePolicy` and `graceSeconds`.

### Step 4 — Verify with real tests, re-scan, and schedule safe retirement
1. Run the repository's real unit and integration tests (never synthetic mocks).
2. Confirm in a real round-trip test that:
   - New tokens/ciphertexts are minted with the active key.
   - Tokens/ciphertexts signed or sealed under a previous `kid` still verify/decrypt during the grace window.
3. Re-run `obex scan --repos . --host=false --json` and confirm first-party `needs-refactor` findings are resolved (replaced by `hot-swap` keyring assets with the right `retirePolicy`/`graceSeconds`, upgraded TLS/asymmetric code, or cleanly separated `vendor-locked` verifier files).
4. For ongoing planned rotations, run `obex retire` on a schedule (or after 1× token TTL) to remove expired verify-only keys safely with an HMAC-SHA256 authenticated audit entry, and run `obex retire -confirm-reencrypted` after AEAD DB re-encryption sweeps complete.
