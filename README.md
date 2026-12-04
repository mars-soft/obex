<p align="center">
  <img src="docs/images/obex-icon-192.png" alt="Obex" width="96" height="96" />
</p>

<h1 align="center">obex</h1>

<p align="center">
  <strong>When encryption breaks, swap every key in seconds — from your phone.</strong>
</p>

<p align="center">
  <a href="#download--install">Download (CLI · Android · iOS)</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="#try-it-in-60-seconds">60-Second Demo</a> ·
  <a href="#how-obex-works">How It Works</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="#license--commercial-licensing">AGPL-3.0 / Commercial</a>
</p>

Everyone is worried about RSA and public-key encryption getting cracked — by quantum computers, a surprise math breakthrough, or a stolen laptop at 2 AM. The scary reality is that most teams don't even know where all their keys are hidden, and replacing them under fire means hours of panic and broken production apps.

**Obex solves both problems before an emergency hits.** It scans your repos, servers, and cloud accounts to find every vulnerable key and cipher, lets you swap them live with **zero downtime**, and puts an **Emergency kill-switch** on your iPhone or Android that revokes cloud access over cellular — **even if your laptop or server is dead or compromised.**

![Live Key Rotation — Vulnerable RSA to Ed25519 to Quantum-Resistant HMAC-256](docs/images/obex-live-rotation.png)

---

## Why Teams Need This Right Now

| What keeps you up at night | What Obex does in seconds |
| --- | --- |
| **"What if RSA or elliptic-curve encryption breaks tomorrow?"** | Switch **Protection level** (**Quantum-ready** or **Emergency lockdown**) right from the home screen. Obex immediately re-plans your fleet and hot-swaps every managed signing key into NIST FIPS 204 `ML-DSA-65` or quantum-resistant symmetric `HMAC-256` (`HS256`) with a signed audit trail. |
| **"I don't even know where all our keys and weak ciphers live."** | `obex discover` scans local hosts (OpenSSH, GPG, Tailscale), repositories (`*.obex-keyring.json`, `.env` schemas, hardcoded crypto calls), and cloud brokers (including post-quantum `age1pq1` backup keys) — reporting only real, observed assets. |
| **"Key rotations break production and log everyone out."** | Obex uses an atomic **4-phase hot-swap** (`Stage → Verify canary → Promote → Retire`). Old tokens stay valid during cutover, canary verification runs before promotion, and any error rolls back automatically. |
| **"My laptop got stolen or a token leaked and I'm away from my desk."** | Open Obex on your phone, pass Face ID / Biometrics, and open **Emergency kill-switch**. Pre-approved containment playbooks run **directly from your phone** using credentials locked in your phone's Secure Enclave / StrongBox — no server required. |
| **"Hardcoded legacy crypto keeps sneaking back into repos."** | Run `obex check` in CI to fail PRs that reintroduce banned algorithms, and tap **Copy fix list** (`obex prompt`) to copy exact file-and-line remediation instructions for any manual code fix. |

---

## Download & Install

Direct downloads for the latest release (**v0.2.5** — see [CHANGELOG.md](CHANGELOG.md) and [All Releases](https://github.com/mars-soft/obex/releases/latest), verify with [`SHA256SUMS`](https://github.com/mars-soft/obex/releases/download/v0.2.5/SHA256SUMS)):

| Platform | Direct Download | How to install |
| --- | --- | --- |
| **Android (9+)** | [`obex_v0.2.5_android.apk`](https://github.com/mars-soft/obex/releases/download/v0.2.5/obex_v0.2.5_android.apk) *(signed release)* | Download on your phone and tap to install — or track `https://github.com/mars-soft/obex` in [Obtainium](https://github.com/ImranR98/Obtainium) for automatic updates. |
| **iOS (17+)** | [`obex_v0.2.5_ios_unsigned.ipa`](https://github.com/mars-soft/obex/releases/download/v0.2.5/obex_v0.2.5_ios_unsigned.ipa) *(unsigned)* | Sideload with [AltStore](https://altstore.io), [SideStore](https://sidestore.io), or [Sideloadly](https://sideloadly.io), or sign and install directly from Xcode (`apps/ios`). |
| **Linux CLI** | [`linux_amd64`](https://github.com/mars-soft/obex/releases/download/v0.2.5/obex_v0.2.5_linux_amd64.tar.gz) · [`linux_arm64`](https://github.com/mars-soft/obex/releases/download/v0.2.5/obex_v0.2.5_linux_arm64.tar.gz) | Extract `obex` into your `PATH`, or install via `go install github.com/mars-soft/obex/cmd/obex@latest`. |
| **macOS CLI** | [`darwin_arm64`](https://github.com/mars-soft/obex/releases/download/v0.2.5/obex_v0.2.5_darwin_arm64.tar.gz) *(Apple Silicon)* · [`darwin_amd64`](https://github.com/mars-soft/obex/releases/download/v0.2.5/obex_v0.2.5_darwin_amd64.tar.gz) *(Intel)* | Extract `obex` into your `PATH`, or install via `go install github.com/mars-soft/obex/cmd/obex@latest`. |

---

## How Obex Works

![How Obex Works — 4 End-to-End Flows](docs/images/obex-user-flows.png)

---

## Try It in 60 Seconds

Test a full live rotation right now on a throwaway 2048-bit RSA key — zero impact on any real keys or servers.

### 1. Install the CLI

Download a prebuilt static binary from [GitHub Releases](https://github.com/mars-soft/obex/releases/latest), or install with Go 1.26+:

```bash
go install github.com/mars-soft/obex/cmd/obex@latest
obex version
```

### 2. Create a throwaway RSA keyring and rotate it twice

```bash
DEMO=$(mktemp -d)
mkdir -p "$DEMO/demo-app"

# Generate a throwaway 2048-bit RSA signing keyring (RS256)
python3 - "$DEMO/demo-app" <<'PY'
import json, subprocess, sys, pathlib
out = pathlib.Path(sys.argv[1])
pem = subprocess.check_output(
    ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    stderr=subprocess.DEVNULL,
).decode()
pub = subprocess.check_output(
    ["openssl", "pkey", "-pubout"], input=pem.encode(), stderr=subprocess.DEVNULL
).decode()
(out / "api-jwt.obex-keyring.json").write_text(json.dumps({
    "active": "legacy-rsa-1",
    "keys": {"legacy-rsa-1": {"alg": "RS256", "private": pem, "public": pub}},
}, indent=2))
PY

export OBEX_STATE_DIR="$DEMO/state"

# 1. Scan the repo — Obex discovers the RS256 keyring automatically
obex scan -repos "$DEMO/demo-app" -host=false

# 2. Preview what Normal protection wants to fix (zero disk changes)
obex swap -profile pq-hybrid-2026

# 3. Rotate LIVE: RS256 -> EdDSA (stages new key, verifies canary, promotes, retires RSA)
obex swap -profile pq-hybrid-2026 -dry-run=false

# 4. Simulate a total public-key break: rotate LIVE EdDSA -> quantum-resistant HS256
obex swap -profile symmetric-lockdown -dry-run=false

# 5. Verify the Ed25519-signed, SHA-256 hash-chained audit log
obex audit
```

**What actually happens on disk (in ~1 millisecond per rotation):**

```json
{
  "profileName": "pq-hybrid-2026",
  "dryRun": false,
  "succeeded": 1,
  "failed": 0,
  "results": [
    {
      "assetName": "api-jwt",
      "status": "ok",
      "beforeAlg": "RS256",
      "afterAlg": "EdDSA",
      "detail": "staged signing key k-...-01 (EdDSA) alongside legacy-rsa-1 -> promoted signing active key -> retired signing key legacy-rsa-1"
    }
  ]
}
```

And after `symmetric-lockdown`, `api-jwt.obex-keyring.json` holds only the newly promoted `HS256` symmetric key — every legacy RSA and EdDSA key is gone, and `obex audit` returns `"verified": true` across every phase.

---

## Zero-Downtime Keyrings & Single-File Migration Helper

To move all first-party signing and encryption calls in a repository into **one fixed-format helper file** backed by `OBEX_KEYRING_JSON` (Doppler/production env) or `*.obex-keyring.json` (local dev), run `obex helper init`:

```bash
obex helper init --lang ts --dir src/lib --name app-crypto --env OBEX_KEYRING_JSON
```

Supported languages: `--lang ts` (`obex-crypto.ts`), `--lang go` (`obex_crypto.go`), `--lang py` (`obex_crypto.py`). Follow [skills/obex-migrate/SKILL.md](skills/obex-migrate/SKILL.md) to migrate first-party call sites once while keeping **vendor-locked** third-party protocols (Google FCM/OAuth, Cloudflare Access JWTs, external OIDC/JWKS, WebAuthn) untouched.

For **Cloudflare TLS**, Obex probes live edge `X25519MLKEM768` handshakes plus zone `min_tls_version`, `tls_1_3`, and `origin_post_quantum_encryption`, and can upgrade zones to TLS 1.3 + `X25519MLKEM768` in one tap with automatic rollback if verification fails.

You can also use the included runtime SDKs (`pkg/keyring` for Go, `sdk/ts` `@mars-soft/keyring` for Node/TS) directly. During a swap, Obex writes the new key alongside the old one, verifies signing/encryption with a canary, switches `active`, and retires the old key cleanly.

### Go (`pkg/keyring`)

```go
raw, _ := os.ReadFile("api-jwt.obex-keyring.json")
kr, _ := keyring.ParseSigningKeyring(raw)

token, _ := kr.Sign([]byte(`{"sub":"user_42"}`))
payload, kid, alg, _ := kr.Verify(token) // verifies both new active and staged/retiring keys
```

### Node / TypeScript (`@mars-soft/keyring`)

```js
import { readFileSync } from "node:fs";
import { SigningKeyring } from "@mars-soft/keyring";

const kr = SigningKeyring.fromJSON(readFileSync("api-jwt.obex-keyring.json", "utf8"));
const token = kr.sign('{"sub":"user_42"}');
const { payload, keyId, alg } = kr.verify(token);
```

---

## Native iOS & Android Apps

Both mobile apps share one Go 1.26 security core (`pkg/obexcore`, compiled via `gomobile` into `Obexcore.xcframework` and `obexcore.aar`), talk to your node over mandatory post-quantum **TLS 1.3 (`X25519MLKEM768`-only)** with SPKI pinning and hybrid `ES256+HS256` mutual HMAC authentication, and keep your device identity and emergency vendor tokens locked inside hardware keystores.

![Native iOS & Android Apps — Shared Go Core & Hardware Keystore](docs/images/obex-mobile-parity.png)

### Pair your phone in 30 seconds

```bash
# Scan your real machine & repos
obex discover

# Start local web UI + pinned TLS 1.3 remote listener
obex serve -local 127.0.0.1:8787 -remote <tailnet-or-lan-ip>:9443

# Print a pairing link / QR (obex://pair?...) and open it on Obex Mobile
obex pair
```

Opening an `obex://pair?...` link on an already-paired phone always displays a **Replace paired node?** confirmation sheet showing both the current and incoming host + pinned SPKI fingerprints before replacing anything.

### Build from source

<details>
<summary><strong>Android</strong> (API 35, Android NDK, JDK 17+, Go 1.26+)</summary>

```bash
./scripts/build-mobilecore.sh android
cd apps/android
./gradlew assembleDebug
```

For signed release APKs, set `OBEX_KEYSTORE_PATH`, `OBEX_KEYSTORE_PASSWORD`, `OBEX_KEY_ALIAS`, and `OBEX_KEY_PASSWORD` in the environment and run `./gradlew assembleRelease`.

</details>

<details>
<summary><strong>iOS</strong> (macOS, Xcode 16+, iOS 17+, XcodeGen, Go 1.26+)</summary>

```bash
./scripts/build-mobilecore.sh ios
cd apps/ios
xcodegen generate
open ObexMobile.xcodeproj
```

</details>

---

## Emergency Kill-Switch & AI-Safe MCP Server

When a laptop disappears, a VPS is compromised, or an API token leaks, waiting on SSH or CI is too slow. Obex ships with deterministic emergency kill-switch playbook templates across 32 allowlisted cloud and infrastructure providers (Cloudflare, GitHub, Tailscale, AWS SigV4, Doppler, Hetzner, Fly, GCP, Vault, Vercel, and more).

- **Phone-direct execution:** Store emergency revocation tokens in your phone's encrypted **Saved cloud tokens** store and run approved playbooks straight from iOS or Android over cellular — even if your server is offline.
- **Human-locked approval:** AI agents can inspect inventory and draft, validate, audit, or dry-run playbooks over stdio MCP (`obex mcp` + [skills/obex-break-glass/SKILL.md](skills/obex-break-glass/SKILL.md)), **but cannot approve or execute them.** Every playbook is locked to its exact SHA-256 hash by a human via interactive TTY (`obex playbook approve`) or **Approve & lock on phone** biometrics before it can run.

```bash
obex playbook scaffold --write
obex playbook audit
obex playbook approve <playbook-id>
```

---

## Policy Profiles & CI Gating

Built-in profiles cover day-to-day hardening and emergency crypto breaks — or pass your own JSON policy with `-profile path/to/policy.json`:

| Profile | Protection level | What it enforces |
| --- | --- | --- |
| `pq-hybrid-2026` | **Normal** | Upgrades RSA and legacy ciphers to `Ed25519`, `AES-256-GCM`, and post-quantum hybrid TLS (`X25519MLKEM768`). |
| `rsa-evict-2026` | **Replace RSA** | Flags every RSA key and hardcoded RSA call across your fleet for immediate replacement. |
| `pqc-evict-2026` | **Quantum-ready** | Bans RSA, ECDSA, Ed25519, and classical X25519; migrates signing to NIST FIPS 204 `ML-DSA-65` and key exchange to `X25519MLKEM768`. |
| `symmetric-lockdown` | **Emergency lockdown** | Last resort: evicts RSA, ECDSA, and Ed25519 into quantum-resistant symmetric `HMAC-256` (`HS256`) and `AES-256-GCM`. |

Gate pull requests in CI so weak crypto never creeps back in:

```bash
obex check -profile pq-hybrid-2026 -repo .
```

Copy remediation instructions for manual code findings directly to your clipboard (`pbcopy`, `wl-copy`, `xclip`, `xsel`, or custom `OBEX_CLIPBOARD_CMD`):

```bash
obex prompt -profile pq-hybrid-2026 -copy
```

---

## Building Release Archives & Installers

```bash
./scripts/build-release.sh v0.2.5
```

Verifies README/skill label sync, builds stripped `linux/amd64`, `linux/arm64`, `darwin/amd64`, and `darwin/arm64` CLI archives, builds and verifies the signed Android APK when Android SDK + keystore variables are set, writes `SHA256SUMS`, and prints the full release receipt checklist (CLI, Android APK, iOS IPA, README, playbooks/skill, and website).

## Security

See [SECURITY.md](SECURITY.md) for the security architecture, threat model, and private vulnerability reporting instructions.

## License & Commercial Licensing

Copyright (c) 2026 **MARS Software LLC**.

Obex is licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

### Commercial Licenses

If you want to embed Obex in proprietary software, modify and operate it as a hosted service without AGPL-3.0 copyleft obligations, or need enterprise support, commercial licenses are available from **MARS Software LLC**. Open an issue or contact MARS Software LLC via [mars-software.com](https://mars-software.com).

### Contributions (CLA)

To keep Obex dual-licensed under AGPL-3.0 and commercial terms, external pull requests require a Contributor License Agreement (CLA) granting copyright rights to MARS Software LLC before merge.
