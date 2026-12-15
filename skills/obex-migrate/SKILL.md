---
name: obex-migrate
description: Plug Obex into any existing project so existing vault/Doppler keys and first-party application crypto rotate one-tap from the mobile app (`rotation: auto` / `hot-swap`) with zero downtime, using either Doppler dual-key/versioned-quad env slots (`_PREVIOUS` / `_KEY_VERSION`) or Obex JSON keyrings (`*_KEYRING_JSON` / `*.obex-keyring.json`), while preserving asymmetric-required protocols and vendor-locked integrations.
---

# Obex First-Party Crypto Migration Skill

Obex plugs into any existing project so first-party signing, session, and encryption keys rotate **one-tap (`Auto`)** from the mobile app or CLI with zero downtime. Triage every finding before editing code, keep vendor-locked and asymmetric-required protocols intact, and convert every rotatable first-party key into one of two **one-tap (`auto` / `hot-swap`)** shapes:

1. **Existing Doppler / env-var secrets (zero-rewrite upgrade):** Add `_PREVIOUS` (and `_KEY_VERSION` + `_KEY_VERSION_PREVIOUS` for versioned encryption at rest) in both app code and Doppler. Obex automatically detects the pair or quad as **`One-tap` (`auto`)** — no rewrite to JSON keyrings required.
2. **Obex JSON keyring (`OBEX_KEYRING_JSON` / `OBEX_AEAD_KEYRING_JSON` / `*_KEYRING_JSON` via `obex helper init`):** Consolidate legacy or multi-algorithm signing/encryption call sites (`RS256`, `ES256`, `Fernet`, `AES-CBC`, or future `ML-DSA-65`) into **one fixed-format helper file** per repository with explicit retirement policies (`ttl`, `reencrypt`, or `immediate`).

After this one-time migration, planned `obex swap` rotations stay zero-downtime automatically, while breach rotations (`symmetric-lockdown`, `-immediate`, or **Emergency kill-switch**) revoke compromised keys immediately.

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

### Step 1 — Discover BOTH existing vault keys (`Guided`) and repo code (`Manual`) before editing
Run:
```bash
obex discover --json
# or scoped to one repo + Doppler/vault inventory:
obex scan --repos . --json
```
Inspect every `guided` key (Doppler/vault) and `manual` (`needs-refactor`) repo finding, and route each item to its exact resolution path:

| Finding class observed in repo or vault | Right resolution for One-tap (`auto`) rotation | Use `obex helper init`? |
| --- | --- | --- |
| **Existing Doppler signing / session / HMAC / pepper env var** (`Guided` single-var secret) | Either add `SECRET_PREVIOUS` fallback in app verifier + Doppler (`dual-key`, `ttl` grace) **or** move to `*_KEYRING_JSON` (`--alg HS256 --retire-policy ttl`) | Optional (only if moving to JSON keyring) |
| **Existing Doppler AES-256-GCM encryption env var** (`Guided` single-var `ENCRYPTION_KEY`/`ENCRYPTION_SECRET`) | Either add `SECRET_PREVIOUS` (+ `*_KEY_VERSION` and `*_KEY_VERSION_PREVIOUS` if version-tagged) in app decryptor + Doppler (`versioned-quad`/`dual-key`, `reencrypt` hold) **or** move to `OBEX_AEAD_KEYRING_JSON` | Optional (only if moving to JSON keyring) |
| **Hardcoded first-party symmetric signing / session / internal API tokens** | Migrate to `HS256` keyring (`*_KEYRING_JSON`) with `--retire-policy ttl --ttl <≥1× max TTL>` (or `immediate` for zero-TTL MACs) | **Yes** (`--alg HS256`) |
| **Hardcoded first-party encryption at rest** (`Fernet`, `AES-CBC`, static `AES-GCM` DB columns/blobs) | Migrate to `aes-256-gcm` keyring (`OBEX_AEAD_KEYRING_JSON`) with `--retire-policy reencrypt`, `legacyOpen`, and `needsReencrypt` sweep | **Yes** (`--alg aes-256-gcm`) |
| **Asymmetric-required first-party protocols** (DPoP public-key PoP, X.509 / PAdES PDF signing, public-key verification) | Upgrade to `ES384` / `ECDSA-P384`, `EdDSA`, or `ML-DSA-65`; **never** downgrade to symmetric `HS256` | Only if keyring-backed (`--alg ES384` / `EdDSA` / Go `pkg/keyring`) |
| **TLS / Nginx / certificate-generation scripts** (`openssl req`, `ssl_ecdh_curve`) | Upgrade directly to CNSA 1.0 P-384 (`ec_paramgen_curve:secp384r1`) and PQ-hybrid `ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024`; remove RSA and `prime256v1` | **No** (edit script/config directly) |
| **Third-party runtime / database binary key flags** (e.g. embedded DB `--jwt-priv-key-path`) | Confirm the target binary supports `secp384r1` (`ES384`) or `EdDSA` before rotating; if the binary hardcodes `ES256`/`RS256`, isolate and mark `obex:vendor-locked` | **No** |
| **External-issuer keys** (Apple APNs/Distribution, Google Play/FCM, GPG, cloud SSH) | Keep as `Guided` / `Vendor` and cover breach containment with `obex playbook scaffold --write` (`skills/obex-break-glass/SKILL.md`) | **No** |
| **Missed external vendor verifier** (OIDC/JWKS, Cloudflare Access, Apple/Google APIs) | Leave algorithm untouched; keep in a dedicated verifier-only file and add `obex:vendor-locked` if not auto-detected | **No** |
| **Stale documentation, UI copy, or marketing strings** | Update the stale text directly to match the shipped implementation | **No** |

### Upgrading Existing Doppler / Env-Var Keys to One-Tap (`auto`) Without Rewriting Crypto

When an existing project already reads raw symmetric or AES-GCM keys from Doppler env vars (shown as `Guided` in Obex):
1. **Signing / HMAC / cookie / session / pepper secrets:**
   - Update the verifier to try `SECRET` first and fall back to `SECRET_PREVIOUS` (when non-empty). Keep signing/minting strictly on `SECRET`.
   - Provision the companion `SECRET_PREVIOUS` slot in Doppler (empty until first rotation).
   - If the app tags tokens with a key version env var, also wire `*_KEY_VERSION` and `*_KEY_VERSION_PREVIOUS` (accept short tags like `v-a1b2c3d4`, `<= 16` chars).
2. **Encryption-at-rest AEAD secrets (`ENCRYPTION_KEY` / `ENCRYPTION_SECRET`):**
   - For **version-tagged ciphertexts** (recommended): wire `SECRET`, `SECRET_PREVIOUS`, `<BASE>_KEY_VERSION`, and `<BASE>_KEY_VERSION_PREVIOUS`. Encrypt with `SECRET` tagged by `<BASE>_KEY_VERSION`; decrypt by matching the stored tag against active or previous version; re-encrypt old rows lazily or via background sweep before calling `obex retire -confirm-reencrypted`.
   - For **unversioned ciphertexts**: wire `SECRET` + `SECRET_PREVIOUS`, encrypt with `SECRET`, try `SECRET` then `SECRET_PREVIOUS` on decrypt, and re-encrypt old rows before retiring `_PREVIOUS`.
   - Provision the companion env var(s) in Doppler and document them in `.env.example` / env schema so `obex scan` detects `previousEnv`, `versionEnv`, `minSecretLen`, and `versionMaxLen`.
3. **Result:** On the next `obex discover` / `obex scan`, Obex automatically promotes the asset from `Guided` to **`One-tap` (`rotation: auto`, `readiness: hot-swap`)** and rotates all 2 or 4 Doppler vars cleanly on tap (shifting active into `_PREVIOUS` before promoting the new key, or revoking `_PREVIOUS` immediately in breach mode).

For keyring-backed first-party code (`*_KEYRING_JSON`), pick the exact retirement policy from the codebase's real lifetimes:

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

### Step 4 — Verify with real tests, confirm `One-tap` (`auto`) in Obex, and scaffold offline playbooks
1. Run the repository's real unit and integration tests (never synthetic mocks).
2. Confirm in a real round-trip test that:
   - New tokens/ciphertexts are minted with the active key (and active `KEY_VERSION` when versioned).
   - Tokens/ciphertexts signed or sealed under a previous `kid` or `_PREVIOUS` secret still verify/decrypt during the grace window.
3. Re-run `obex discover --json` (or `obex scan --repos . --json`) and confirm:
   - Every upgraded Doppler key (`_PREVIOUS` / versioned quad / `*_KEYRING_JSON`) and `*.obex-keyring.json` asset now reports `rotation: "auto"` and `readiness: "hot-swap"` (`One-tap` in the mobile app).
   - First-party `needs-refactor` code findings are resolved (or cleanly isolated into `vendor-locked` verifier files).
4. Dry-run `obex swap -asset <id>` on each upgraded key to confirm Obex plans the exact rotation shape (`dual-key`, `versioned-quad`, or `keyring-json`), and run `obex playbook scaffold --write` so offline **Emergency kill-switch** playbooks also cover them when the host is down.
5. For ongoing planned rotations, run `obex retire` on a schedule (or after 1× token TTL) to remove expired verify-only keys safely with an HMAC-SHA256 authenticated audit entry, and run `obex retire -confirm-reencrypted` after AEAD DB re-encryption sweeps complete.
