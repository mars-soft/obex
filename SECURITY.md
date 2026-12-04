# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub Security Advisories on this repository rather than opening a public issue. Include reproduction steps, affected component (`cmd/obex`, `internal/remote`, `pkg/obexcore`, `apps/android`, or `apps/ios`), and impact.

## Security Model & Invariants

Obex is designed to hold **zero cloud/provider credentials on disk in plaintext** and to allow emergency break-glass containment directly from a phone even if your workstation or CI node is offline or compromised:

- **Node ↔ Mobile transport:** Mandatory TLS 1.3 (`X25519MLKEM768`-only, zero classical `X25519` fallback, enforced via shared Go 1.26 `obexcore` across Android 9+ and iOS 17+), CNSA 1.0 P-384 leaf SPKI SHA-256 pinning, one-time challenge nonces, pure 256-bit out-of-band pairing-derived `HS256` (`HMAC-SHA256`) device auth (`X-Obex-Device-Mac`) sealed in Android Hardware Keystore / Apple Keychain (`WhenPasscodeSetThisDeviceOnly`), and mutual `X-Obex-Server-Mac` response/stream authentication.
- **Re-pairing protection:** Incoming `obex://pair?...` deep links require explicit user confirmation showing current host, target host, and SPKI pin prefix when a node is already paired.
- **Phone-native Break Glass vault:** Scoped provider credentials are encrypted on-device (`StrongBox` / hardware Keystore on Android, `WhenPasscodeSetThisDeviceOnly` + biometric/passcode Keychain on physical iOS devices) and never leave the phone except over HTTPS to provider-allowlisted hosts.
- **Canonical SHA-256 playbook pinning:** Playbooks authored via CLI or MCP start as `DRAFT` and reject embedded secret patterns or placeholders. Execution verifies the canonical playbook JSON SHA-256 against a locally pinned hash approved with device biometrics, independent of the host node.
- **Audit chain:** Local inventory and rotation actions append to a SHA-256 hash-chained, 256-bit `HMAC-SHA256` authenticated audit log verifiable with `obex audit`.
