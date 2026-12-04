---
name: obex-migrate
description: Migrate first-party application signing and encryption code once into a single fixed-format Obex crypto helper file backed by OBEX_KEYRING_JSON / *.obex-keyring.json so Obex can swap algorithms and rotate keys programmatically with zero code changes or client breakage.
---

# Obex First-Party Crypto Migration Skill

Move all first-party signing and encryption call sites into **one fixed-format helper file** per repository. After this one-time migration, every key in the repository rotates in one tap via Obex without editing application code again.

## Hard Rules

1. **NEVER modify `vendor-locked` protocols.** Do not change signature algorithms required by third parties:
   - Google OAuth / FCM / Play Integrity service-account JWTs (`RS256` required by Google).
   - Cloudflare Access JWT verification (`/cdn-cgi/access/certs` — Cloudflare signs Access JWTs with `RS256`; Cloudflare edge/origin TLS still upgrades to `X25519MLKEM768` via Obex's Cloudflare setting).
   - External OIDC / JWKS verifiers (Sign in with Apple, Google Sign-In, `createRemoteJWKSet`).
   - WebAuthn / FIDO2 RP verification and Apple/Google store APIs.
2. **NEVER commit real production private keys to git.** Load production keyrings from `OBEX_KEYRING_JSON` (or a named env var) in Doppler, Fly, Vercel, or your secret manager. Only keep throwaway dev/sandbox `*.obex-keyring.json` files on disk (or gitignore them).
3. **NEVER break live clients or unreadable DB rows during rollover.**
   - Keep old signing keys inside `keys{}` for at least 1× token TTL so active sessions continue to verify by `kid`.
   - Never delete an AEAD decrypt key until `needsReencrypt(envelope)` confirms zero stored rows still reference the old `kid`.

## Exact 4-Step Migration Workflow

### Step 1 — Inspect findings and skip `vendor-locked` items
Run:
```bash
obex scan --repos . --host=false --json
```
Separate findings by `readiness`:
- **`vendor-locked`**: Leave untouched. If a custom external vendor integration was misclassified, add `obex:vendor-locked` in a single-line marker near the verifier so future scans respect it.
- **`needs-refactor`**: First-party code you control on both sides. Migrate these in Steps 2–4.

### Step 2 — Generate the single fixed-format crypto helper
Run `obex helper init` once in the repository's shared crypto/lib directory:
```bash
obex helper init --lang ts --dir src/lib --name app-crypto --env OBEX_KEYRING_JSON
```
Supported languages: `--lang ts` (`obex-crypto.ts`), `--lang go` (`obex_crypto.go`), `--lang py` (`obex_crypto.py`).
Add `--with-keyring --alg EdDSA` (or `aes-256-gcm`) only for local dev/sandbox fixtures.

The generated helper:
- Marks itself with `OBEX_MANAGED_CRYPTO_HELPER` so Obex scans the keyring JSON (`hot-swap` / one-tap Auto) instead of flagging the helper code.
- Exposes one permanent API (`signToken` / `verifyToken`, `sealData` / `openData`, `needsReencrypt`) regardless of how many keys exist or which algorithm (`EdDSA`, `ES256`, `HS256`, `aes-256-gcm`, or future `ML-DSA-65`) is active.
- Reads keyring JSON from `OBEX_KEYRING_JSON` in production (Doppler/env) and falls back to `<name>.obex-keyring.json` locally.

### Step 3 — Route first-party call sites through the helper safely
For each first-party file reported under `needs-refactor`:
1. **Signing / JWTs:** Replace hardcoded signing/verification calls with `signer.signToken(payload)` and `signer.verifyToken(token, legacyVerify)`.
   - Pass the existing verifier as `legacyVerify` during the initial rollover window so already-issued client tokens keep working until they expire.
   - If mobile or external clients verify tokens locally, ship client support for the new algorithm before switching `active` in production.
2. **Encryption at rest:** Replace raw `AES-CBC` / `Fernet` / static-key `AES-GCM` calls with `cipher.sealData(plaintext, aad)` and `cipher.openData(envelope, aad, legacyOpen)`.
   - Use `cipher.needsReencrypt(envelope)` in a lazy on-read upgrade or batch job before retiring legacy keys.
3. **Multiple keys in one repo:** Keep one single helper file and instantiate separate `loadSigningKeyring({ envVar: "AUTH_KEYRING_JSON" })` / `loadAEADKeyring({ envVar: "DB_KEYRING_JSON" })` instances for each key boundary.

### Step 4 — Verify with real tests and re-scan
1. Run the repository's real unit and integration tests (never synthetic mocks).
2. Confirm in a real round-trip test that:
   - New tokens/ciphertexts are minted with the active key.
   - Tokens/ciphertexts signed or sealed under a previous `kid` still verify/decrypt.
3. Re-run `obex scan --repos . --host=false --json` and confirm first-party `needs-refactor` findings are gone and replaced by `hot-swap` (`Auto`) keyring assets.
