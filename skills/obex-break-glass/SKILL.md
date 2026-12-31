---
name: obex-break-glass
description: Deterministically scaffold, fill in the blanks, validate, and stage phone-native break-glass rotation playbooks in Obex using `obex mcp` or `obex playbook`. Use whenever setting up emergency containment or key/secret rotation for stolen devices, breached VPSes, leaked secrets, offboarding, or crypto breaks.
---

# Obex Break-Glass Playbook Authoring Skill

Obex handles the deterministic work in code (scanning repos for `.env.example`, Zod/Pydantic/Go env schemas, `fly.toml`/`vercel.json`, Doppler dual/versioned pairs, Tailscale device IDs, Hetzner server IDs, and GitHub key IDs). **Your job as an agent is simply to run the scaffolder, fill in the exact remaining blanks using the repo code snippets Obex hands you, and pass machine validation.**

## Hard Rules (Enforced by Code)

1. **NEVER read or embed secret values.** `obex_save_playbook` rejects secret patterns (`AKIA...`, `ghp_...`, `dp.st....`, `tskey-...`, `sk_live_...`, PEM blocks).
2. **NEVER leave placeholder values** (`REPLACE_*`, `TODO_*`, `CHANGEME`, `<ID>`). `obex_validate_playbook` rejects them.
3. **NEVER self-approve playbooks.** Saved playbooks start as `DRAFT`, `obex_save_playbook` refuses to overwrite already-armed playbooks, and `obex playbook approve` requires an interactive TTY (or biometric locking directly on the user's phone, which stores its own SHA-256 trust root independent of the host). Always give the user the exact approval command or instruct them to tap **Approve & lock on phone** inside **Emergency kill-switch**.
4. **NEVER revoke a token before steps that still use the same `credentialRef`.** Keep downstream app/DB steps early (`order 10–35`), infra/restarts mid (`order 40–75`), and Tailscale/GitHub/admin token kills last (`order 80–95`).

## Exact 3-Step "Fill in the Blanks" Workflow

### Step 1 — Run the deterministic scaffolder FIRST (do NOT write playbooks from scratch)
Call **`obex_scaffold_playbooks`** with `{"writeDrafts": true}` (or CLI `obex playbook scaffold --write --json`).

This single call automatically:
- Generates and saves validated draft playbooks for every Doppler dual-key pair (`_PREVIOUS`), Doppler versioned encryption quad (`_KEY_VERSION` + `_PREVIOUS`), Tailscale node (including `Self`), Hetzner VPS, GitHub SSH key, and vendor-portal-only key (Apple `.p8`, Google Play keystore).
- Checks every generated playbook against the repository's env schemas (`.env.example`, Zod/Pydantic/Go config, `fly.toml`, `vercel.json`).
- Returns **`fillInTheBlanks`** packets for the remaining targets — each packet includes:
  - `repoSnippets`: the exact config/schema/deploy code lines from the repo (no `.env` values)
  - `templateToFill`: a pre-built JSON template
  - `blanksToFill`: the exact fields you need to fill

### Step 2 — Fill ONLY the blanks for each `fillInTheBlanks` packet
For each item in `fillInTheBlanks`:
1. Read `repoSnippets` (or call `obex_get_repo_context` with `symbol` if you need extra context for another env var).
2. Check two questions directly from `repoSnippets`:
   - **Versioning:** Does the code pair this secret with a `*_KEY_VERSION` / `*_VERSION` var (and what regex/max-length does it enforce)? If yes, use `doppler-versioned-key-pair` with `generate.kind = "version-tag"`, `bytes = 4`, `encoding = "hex"`, `prefix = "v-"` (10 lowercase chars).
   - **Platform reload / IDs:** Look up any missing non-secret IDs via read-only CLI (`gcloud iam service-accounts list`, `fly machines list`, `wrangler ...`) and replace every `REPLACE_*` value in `templateToFill`.
3. Call **`obex_validate_playbook`**. If it returns `errors`, fix every error until `valid: true`:
   - `secret X is version-tagged with ...` -> Switch to `doppler-versioned-key-pair` and include both version vars.
   - `secret X has companion X_PREVIOUS` -> Shift old value to `X_PREVIOUS` before overwriting `X`.
   - `version generator step outputs N chars, exceeding max length` -> Use `"kind": "version-tag", "bytes": 4, "prefix": "v-"`.
   - `unresolved placeholder "REPLACE_..."` -> Replace with real resource ID.
   - `host "..." is not in allowlist` -> Call `obex_list_providers` to check exact `allowedHosts` (`api.machines.dev`, `**.amazonaws.com`, `console.neon.tech`, etc.).
   - For **AWS SigV4** steps (`action: "aws.sigv4"`): keep `dryRunUrl` on the **same `awsService`** as `url` (e.g. `iam.amazonaws.com/?Action=ListAccessKeys...` for `iam`), and extract XML fields with `xml:<Tag>`.
4. Call **`obex_save_playbook`** to save the validated draft.

### Step 3 — Audit coverage and hand off to the user
Call **`obex_audit_coverage`** (or CLI `obex playbook audit`). Confirm there are zero hard validation errors, then present the user with:
1. Summary of all scaffolded + filled draft playbooks (`id`, `scenario`, `steps`, `sha256`).
2. Any **warnings** reported by `obex_audit_coverage` (for example, encryption secrets without a version var, or Doppler secrets that require a Fly/Vercel restart step).
3. Exact `credentialRef` tokens to add in **Obex Mobile -> Saved cloud tokens** (with least-privilege scopes from `obex_list_providers`).
4. Approval commands (`obex playbook approve <id>`) or instruction to tap **Approve & lock on phone** and **Test safely (dry run)** inside **Emergency kill-switch** on the phone.

## Post-Quantum Eviction Workflow (`pqc-evict-2026` / `v0.2.7+`)

Use this sequence when migrating away from RSA, ECDSA, Ed25519, and classical X25519 under the `pqc-evict-2026` (or `symmetric-lockdown`) profile:

1. **Discover & plan PQ eviction:**
   Run `obex discover` followed by `obex plan -profile pqc-evict-2026` (or `obex plan -profile symmetric-lockdown`) to identify every non-compliant signing, KEX, and backup asset across repos, hosts, Doppler, and 1Password.
2. **Keyring swap (`ML-DSA-65` / `ML-DSA-87` / `HS256`):**
   Preview managed `*.obex-keyring.json` rotations with `obex swap -profile pqc-evict-2026` (dry-run by default), then run `obex swap -profile pqc-evict-2026 -dry-run=false` (optionally scoped with `-scope`, `-asset`, or `-alg`). Planned swaps honor each keyring's `retirePolicy` (`ttl` keeps previous signing keys verify-only for 1× TTL; `reencrypt` holds AEAD decrypt keys until `obex retire -confirm-reencrypted`). During an active breach, `-profile symmetric-lockdown` or `-immediate` overrides grace windows and revokes all non-active keys immediately.
3. **Pre-rotation prerequisite check for PQ `age` backups (`age-x25519` -> `age-x25519-pq`):**
   Use the `doppler-age-pq-backup` starter playbook and follow this exact order **before** rotating backup secrets:
   - Verify target hosts and bootstrap/backup scripts install checksum-pinned **`age v1.4.0+`** (PQ by default; distro `apt` packages are often pre-PQ and fail to decrypt PQ archives).
   - Verify repo credential format probes and CI gates accept `AGE-SECRET-KEY-PQ-1...` secret identities and `age1pq1...` recipients.
   - Generate the new PQ identity with `age-keygen` (`v1.4.0+`), store it in your password vault alongside the legacy identity until old backups expire, and update Doppler secret + recipient vars.
   - Redeploy backup units, run a backup + restore verification drill, and re-encrypt or expire legacy X25519 archives.
4. **OpenSSH & vendor-locked keys:**
   - Use `pqc-ssh-kex-hardening` to pin OpenSSH hybrid PQ `KexAlgorithms` (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`) on hosts and clients, validate with `sshd -t`, migrate legacy `ssh-rsa` / `ssh-dss` / `ecdsa-sha2-nistp256` / `ssh-ed25519` host and user keys to `ecdsa-sha2-nistp384`, and restrict SSH to private tailnet/admin CIDRs.
   - **Cloud-managed SSH key rollover order (Hetzner `hcloud`, GitHub, cloud consoles):** Deleting or replacing a cloud SSH key does not automatically update `/root/.ssh/authorized_keys` on already-running servers. Always (1) generate and add the new `ecdsa-sha2-nistp384` public key to `authorized_keys` on every running host, (2) verify non-interactive SSH login with the new key, and (3) only then remove the old `ssh-rsa` / `ecdsa-sha2-nistp256` / `ssh-ed25519` key from `authorized_keys` and delete it in the cloud console.
   - Use `portal-locked-checklist` for vendor-locked RSA/ECC credentials (Apple `.p8`/certs, Google Cloud/Play Console, Android keystores).
5. **Obex Node <-> Mobile PQ hardening:**
   Re-pair mobile clients on `v0.2.7+` to enroll pure 256-bit `HS256` mutual HMAC authentication over `X25519MLKEM768`-only TLS 1.3 with CNSA 1.0 P-384 SPKI pinning (mandatory by default with zero classical fallback), and verify authenticated commands succeed.
