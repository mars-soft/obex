---
name: obex-migrate
description: Migrate first-party application signing and encryption code once into a single fixed-format Obex crypto helper file backed by OBEX_KEYRING_JSON / *.obex-keyring.json, declaring each key's TTL or DB re-encryption policy so Obex rotates keys safely with zero downtime while preserving immediate breach revocation.
---

# Obex First-Party Crypto Migration Skill

Move all first-party signing and encryption call sites into **one fixed-format helper file** per repository, and declare each keyring's real retirement policy (`ttl`, `reencrypt`, or `immediate`) once based on the codebase's actual token TTLs and database schema. After this one-time migration, planned `obex swap` rotations stay zero-downtime automatically, while breach rotations (`symmetric-lockdown`, `-immediate`, or Emergency kill-switch) still revoke compromised keys immediately.

## Hard Rules

1. **NEVER modify `vendor-locked` protocols.** Do not change signature algorithms required by third parties:
   - Google OAuth / FCM / Play Integrity service-account JWTs (`RS256` required by Google).
   - Cloudflare Access JWT verification (`/cdn-cgi/access/certs` — Cloudflare signs Access JWTs with `RS256`; Cloudflare edge/origin TLS still upgrades to `X25519MLKEM768` via Obex's Cloudflare setting).
   - External OIDC / JWKS verifiers (Sign in with Apple, Google Sign-In, `createRemoteJWKSet`).
   - WebAuthn / FIDO2 RP verification and Apple/Google store APIs.
2. **NEVER commit real production private keys to git.** Load production keyrings from `OBEX_KEYRING_JSON` (or a named env var) in Doppler, Fly, Vercel, or your secret manager. Only keep throwaway dev/sandbox `*.obex-keyring.json` files on disk (or gitignore them).
3. **NEVER break live clients or unreadable DB rows during planned rollovers.**
   - Every signing keyring MUST declare its real `retirePolicy` and `graceSeconds` (matched to at least 1× max token/session TTL found in code).
   - Every encryption-at-rest AEAD keyring MUST keep `retirePolicy: "reencrypt"` so old decrypt keys remain in `keys{}` until `needsReencrypt(envelope)` confirms zero stored rows reference the old `kid`.
   - Never strip immediate revocation: `obex swap -profile symmetric-lockdown`, `obex swap -immediate`, and phone-native **Emergency kill-switch** playbooks intentionally bypass grace windows during an active breach.

## Exact 4-Step Migration Workflow

### Step 1 — Inspect findings and classify each key's retirement policy
Run:
```bash
obex scan --repos . --host=false --json
```
Separate findings by `readiness`:
- **`vendor-locked`**: Leave untouched. If a custom external vendor integration was misclassified, add `obex:vendor-locked` in a single-line marker near the verifier so future scans respect it.
- **`needs-refactor`**: First-party code you control on both sides. Before generating helpers/keyrings, inspect the codebase for each key's real lifetime:

| Key usage observed in repo | `--retire-policy` | `--ttl` / `graceSeconds` | Planned `obex swap` behavior | Breach (`symmetric-lockdown` / `-immediate`) |
| --- | --- | --- | --- | --- |
| JWT access / session / refresh tokens (`exp`, `expiresIn`, `maxAge`) | `ttl` | Set to `>= 1×` max token TTL (e.g. `15m`, `1h`, `24h`, `168h`) | Keeps old key verify-only with `retireAfter = now + grace`; pruned later by `obex retire` | Deletes old key immediately (forces logout / invalidates stolen tokens) |
| Encrypted DB columns / stored blobs (`aes-256-gcm`, `Fernet`, `AES-CBC`) | `reencrypt` | `0` (held until sweep confirmed) | Keeps old key decrypt-only until `obex retire -confirm-reencrypted` | Deletes old key immediately (or `-force` on `obex retire`) |
| Stateless / zero-TTL request MACs or ephemeral tokens with no in-flight lifetime | `immediate` | `0` | Retires old key immediately even on planned swaps | Deletes old key immediately |

### Step 2 — Generate the single fixed-format crypto helper and starter keyring
Run `obex helper init` once in the repository's shared crypto/lib directory:
```bash
obex helper init --lang ts --dir src/lib --name app-crypto --env OBEX_KEYRING_JSON --with-keyring --alg EdDSA --retire-policy ttl --ttl 1h
```
Supported languages: `--lang ts` (`obex-crypto.ts`), `--lang go` (`obex_crypto.go`), `--lang py` (`obex_crypto.py`).
- Supported standalone helper algorithms: signing (`EdDSA`, `ES384`, `HS256`, `HS384`, `HS512`) and AEAD (`aes-256-gcm`, plus `chacha20-poly1305` for TS/Python); use Go `github.com/mars-soft/obex/pkg/keyring` for `ML-DSA-65`, `ML-DSA-87`, or `xchacha20-poly1305`.
- Omit `--with-keyring` (along with `--retire-policy` / `--ttl`) when only writing the helper file alongside an existing Doppler/secret-manager keyring, and add `"retirePolicy"` and `"graceSeconds"` directly to that keyring JSON so `obex scan` detects them automatically.

The generated helper:
- Marks itself with `OBEX_MANAGED_CRYPTO_HELPER` so Obex scans the keyring JSON (`hot-swap` / one-tap Auto) instead of flagging the helper code.
- Exposes one permanent API (`signToken` / `verifyToken`, `sealData` / `openData`, `needsReencrypt`) regardless of how many keys exist or which algorithm (`EdDSA`, `ES384`, `HS256`, `aes-256-gcm`, or future `ML-DSA-65`) is active.
- Reads keyring JSON from `OBEX_KEYRING_JSON` in production (Doppler/env) and falls back to `<name>.obex-keyring.json` locally.

### Step 3 — Route first-party call sites through the helper safely
For each first-party file reported under `needs-refactor`:
1. **Signing / JWTs:** Replace hardcoded signing/verification calls with `signer.signToken(payload)` and `signer.verifyToken(token, legacyVerify)`.
   - Pass the existing verifier as `legacyVerify` during the initial rollover window so already-issued client tokens keep working until they expire.
   - If mobile or external clients verify tokens locally, ship client support for the new algorithm before switching `active` in production.
2. **Encryption at rest:** Replace raw `AES-CBC` / `Fernet` / static-key `AES-GCM` calls with `cipher.sealData(plaintext, aad)` and `cipher.openData(envelope, aad, legacyOpen)`.
   - Wire `cipher.needsReencrypt(envelope)` into a lazy on-read re-save or background migration job. Only run `obex retire -confirm-reencrypted` after zero rows still use the previous `kid`.
3. **Multiple keys in one repo:** Keep one single helper file and instantiate separate `loadSigningKeyring({ envVar: "AUTH_KEYRING_JSON" })` / `loadAEADKeyring({ envVar: "DB_KEYRING_JSON" })` instances for each key boundary with each boundary's own `retirePolicy` and `graceSeconds`.

### Step 4 — Verify with real tests, re-scan, and schedule safe retirement
1. Run the repository's real unit and integration tests (never synthetic mocks).
2. Confirm in a real round-trip test that:
   - New tokens/ciphertexts are minted with the active key.
   - Tokens/ciphertexts signed or sealed under a previous `kid` still verify/decrypt during the grace window.
3. Re-run `obex scan --repos . --host=false --json` and confirm first-party `needs-refactor` findings are gone and replaced by `hot-swap` (`Auto`) keyring assets with the right `retirePolicy` and `graceSeconds` metadata.
4. For ongoing planned rotations, run `obex retire` on a schedule (or after 1× token TTL) to remove expired verify-only keys safely with an HMAC-SHA256 authenticated audit entry, and run `obex retire -confirm-reencrypted` after AEAD DB re-encryption sweeps complete.
