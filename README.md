# obex

**Crypto-agility control plane and phone-native break-glass containment.**

Obex scans your hosts, repositories, and cloud brokers for observed cryptographic assets (keys, weak code patterns, TLS/SSH/tunnel settings), plans rotations against swappable policy profiles, and lets you execute SHA-256-pinned break-glass containment playbooks directly from Android or iOS over cellular — even when your laptop or CI is offline.

## Why Obex

Cryptographic assumptions change on short notice — whether from RSA deprecation, leaked production tokens, stolen laptops, or shifts in post-quantum standards. Most teams discover too late that keys, secrets, and weak algorithms are scattered across repos, `.env` schemas, VPS hosts, and cloud consoles.

Obex gives you three primitives in one small Go binary + native mobile apps:

1. **Observed-only crypto inventory:** Scans local hosts (OpenSSH, GPG, Tailscale), repositories (`.env.example`, Zod/Pydantic/Go env schemas, crypto calls, `fleet-shape.json`), and connected brokers without guessing or fabricating assets.
2. **Swappable crypto policy profiles:** Built-in `pq-hybrid-2026`, `rsa-evict-2026`, and `symmetric-lockdown` profiles, plus custom JSON profiles via `obex plan -profile path/to/policy.json`.
3. **Phone-native Break Glass (`pkg/obexcore`):** One shared Go engine compiled via `gomobile` into Android (`obexcore.aar`) and iOS (`Obexcore.xcframework`) with a 32-provider allowlisted catalog, AWS SigV4 signing, hardware-backed phone token vault, and biometric SHA-256 playbook pinning.

## Quickstart

### Install CLI

Requires Go 1.26+.

```bash
go install github.com/mars-soft/obex/cmd/obex@latest
obex version
```

Or build from source:

```bash
git clone https://github.com/mars-soft/obex.git
cd obex
go build -o obex ./cmd/obex
```

### Scan, Plan, and Serve

```bash
obex discover
obex plan -profile pq-hybrid-2026
obex check -profile pq-hybrid-2026
```

Start the local web UI and direct pinned TLS 1.3 node for mobile pairing:

```bash
obex serve -local 127.0.0.1:8787 -remote <tailnet-or-lan-ip>:9443
```

Generate a pairing URI (`obex://pair?...`) from the local UI or CLI (`obex pair`) and open it on Obex Mobile (Android or iOS).

### MCP Server & Break-Glass Playbook Authoring

Obex includes a stdio MCP server and an agent skill ([skills/obex-break-glass/SKILL.md](skills/obex-break-glass/SKILL.md)) for deterministic break-glass playbook scaffolding:

```bash
obex playbook scaffold --write
obex playbook audit
obex playbook approve <playbook-id>
```

Or expose the tools over stdio MCP:

```bash
obex mcp
```

Playbooks are validated against provider host allowlists, reject embedded secret patterns and placeholders, and require interactive TTY or on-phone biometric SHA-256 pinning before execution.

## Mobile Apps (Android & iOS)

Both mobile apps share the same Go break-glass engine (`pkg/obexcore`) and dark terse UI.

### Android

Requires Android SDK (API 35), Android NDK, JDK 17+, and Go 1.26+.

```bash
./scripts/build-mobilecore.sh android
cd apps/android
./gradlew assembleDebug
```

For signed release APKs, provide an absolute `OBEX_KEYSTORE_PATH` along with `OBEX_KEYSTORE_PASSWORD`, `OBEX_KEY_ALIAS`, and `OBEX_KEY_PASSWORD` in the environment and run `./gradlew assembleRelease`.

### iOS

Requires macOS, Xcode 16+ (iOS 17+ deployment target), [XcodeGen](https://github.com/yonaskolb/XcodeGen), and Go 1.26+.

```bash
./scripts/build-mobilecore.sh ios
cd apps/ios
xcodegen generate
open ObexMobile.xcodeproj
```

## Clipboard Integration

When copying migration briefs (`obex prompt -copy`) or asset paths from mobile, the node attempts standard host clipboard utilities (`pbcopy`, `wl-copy`, `xclip`, `xsel`) or a whitespace-delimited command specified via `OBEX_CLIPBOARD_CMD` (no shell quoting/spaces in arguments), falling back to the phone clipboard if unavailable.

## Building Release Archives

```bash
./scripts/build-release.sh v0.1.0
```

Produces stripped `linux/amd64`, `linux/arm64`, `darwin/amd64`, and `darwin/arm64` archives plus `SHA256SUMS` in `dist/`.

## Security

See [SECURITY.md](SECURITY.md) for the security model and vulnerability reporting instructions.

## License & Commercial Licensing

Copyright (c) 2026 **MARS Software LLC**.

Obex is licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).

### Commercial Licenses

If you want to embed Obex in proprietary software, modify and operate it as a hosted service without AGPL-3.0 copyleft obligations, or need enterprise support, commercial licenses are available from **MARS Software LLC**. Open an issue or contact MARS Software LLC via [mars-software.com](https://mars-software.com).

### Contributions (CLA)

To keep Obex dual-licensed under AGPL-3.0 and commercial terms, external pull requests require a Contributor License Agreement (CLA) granting copyright rights to MARS Software LLC before merge.
