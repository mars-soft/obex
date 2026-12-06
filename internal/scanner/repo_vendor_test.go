package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mars-soft/obex/internal/helpergen"
	"github.com/mars-soft/obex/internal/inventory"
)

func TestScanRepoSeparatesVendorProtocolsAndSkipsObexHelper(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	files := map[string]string{
		"fcmTransport.ts": `export function mintGoogleServiceAccountJwt() {
  const header = { alg: "RS256", typ: "JWT" };
  const scope = "https://www.googleapis.com/auth/firebase.messaging";
  return { header, scope };
}`,
		"browserAccess.ts": `export async function verifyAccess(token: string) {
  const url = issuer + "/cdn-cgi/access/certs";
  return verify("RSA-SHA256", Buffer.from(token), key, sig);
}`,
		"oidc.ts": `export function createOidcVerifier() {
  const jwks = createRemoteJWKSet(new URL("https://accounts.google.com/.well-known/jwks.json"));
  const algorithms = ["RS256"];
  return { jwks, algorithms };
}`,
		"legacyAuth.ts": `export const SESSION_JWT = { alg: "RS256", issuer: "my-app" };`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := helpergen.Generate(helpergen.Options{
		Lang:        "ts",
		Dir:         srcDir,
		Name:        "session-jwt",
		Alg:         "EdDSA",
		WithKeyring: true,
	}); err != nil {
		t.Fatal(err)
	}

	assets, err := ScanRepo(dir)
	if err != nil {
		t.Fatal(err)
	}

	var vendorCount, firstPartyCodeCount, hotSwapKeyringCount int
	for _, a := range assets {
		if a.Metadata["kind"] == "code" && a.Readiness == inventory.ReadinessVendorLocked {
			vendorCount++
			if a.Metadata["rotation"] != "vendor" {
				t.Fatalf("expected vendor rotation on %s, got %q", a.Name, a.Metadata["rotation"])
			}
		}
		if a.Metadata["kind"] == "code" && a.Readiness == inventory.ReadinessNeedsRefactor {
			firstPartyCodeCount++
			if a.Location != filepath.Base(dir)+"/src/legacyAuth.ts:1" {
				t.Fatalf("expected only legacyAuth.ts in first-party code, got %s", a.Location)
			}
		}
		if a.Readiness == inventory.ReadinessHotSwap && a.Connector == "keyring-file" {
			hotSwapKeyringCount++
		}
	}

	if vendorCount != 3 {
		t.Fatalf("expected 3 vendor-locked protocol assets (FCM, Cloudflare Access, OIDC), got %d (all=%+v)", vendorCount, assets)
	}
	if firstPartyCodeCount != 1 {
		t.Fatalf("expected exactly 1 first-party needs-refactor code asset (helper skipped), got %d", firstPartyCodeCount)
	}
	if hotSwapKeyringCount != 1 {
		t.Fatalf("expected 1 hot-swap keyring asset, got %d", hotSwapKeyringCount)
	}
}

func TestScanRepoDetectsExtendedVendorProtocolsAndGuardsSigners(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"src", "src/oidc", "src/apns"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	files := map[string]string{
		"src/oidcSignIn.ts": `const RSA_ALGS = { RS256: { hash: "RSA-SHA256" } };
const EC_ALGS = { ES256: { hash: "SHA256", crv: "P-256" } };
export function verifyOidcIdToken(jwks: unknown, id_token: string) { return { jwks, id_token, RSA_ALGS, EC_ALGS }; }
`,
		"src/appAttestVerifier.ts": `const NONCE_OID = "1.2.840.113635.100.8.2";
const AAGUID = "appattestdevelop";
export const ALG = "ES256";
export { NONCE_OID, AAGUID };
`,
		"src/appleSignedPayload.ts": `const ROOT = "APPLE_ROOT_CA_G3";
const LEAF_MARKER = "1.2.840.113635.100.6.11.1";
export const JWS_ALG = "ES256";
export { ROOT, LEAF_MARKER };
`,
		"src/apnsJwt.ts": `export function signApns(creds: ApnsCredentials) {
  return { alg: "ES256", iss: creds.teamId, kid: creds.keyId };
}
`,
		"src/oidc/issuer.ts": `export async function issue(myPrivateKey: unknown) {
  const jwks = {};
  const id_token = await new SignJWT({ sub: "u1" }).setProtectedHeader({ alg: "RS256" }).sign(myPrivateKey);
  return { jwks, id_token };
}
`,
		"src/auth.ts": `export function login(key: string) {
  const scope = "openid email";
  const id_token = jwt.sign({ scope }, key, { algorithm: "RS256" });
  return id_token;
}
`,
		"src/session.ts": `// behind Cloudflare Access; sign our own jwt
export function mint(key: string) {
  return jwt.sign({ ok: true }, key, { algorithm: "RS256" });
}
`,
		"src/apns/keyring.ts": `export function signOwn(keyId: string) {
  return sign({ keyId }, "ES256");
}
`,
		"src/cf_prefix.ts": `export function signCfPrefix(key: string) {
  const hdr = "cf-access-jwt-foo";
  return jwt.sign({ hdr }, key, { algorithm: "RS256" });
}
`,
	}
	for rel, body := range files {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	assets, err := ScanRepo(dir)
	if err != nil {
		t.Fatal(err)
	}

	vendorByLoc := map[string]string{}
	firstPartyLocs := map[string]bool{}
	for _, a := range assets {
		if a.Metadata["kind"] != "code" {
			continue
		}
		if a.Readiness == inventory.ReadinessVendorLocked {
			vendorByLoc[a.Location] = a.Name
			for _, line := range splitLines(a.Metadata["files"]) {
				vendorByLoc[line] = a.Name
			}
		} else if a.Readiness == inventory.ReadinessNeedsRefactor {
			firstPartyLocs[a.Location] = true
			for _, line := range splitLines(a.Metadata["files"]) {
				firstPartyLocs[line] = true
			}
		}
	}

	base := filepath.Base(dir)
	wantVendor := map[string]string{
		base + "/src/oidcSignIn.ts:1":         "OIDC / JWKS (RS256)",
		base + "/src/oidcSignIn.ts:2":         "OIDC / JWKS (ES256)",
		base + "/src/appAttestVerifier.ts:3":  "Apple App Attest (ES256)",
		base + "/src/appleSignedPayload.ts:3": "App Store / Play API (ES256)",
		base + "/src/apnsJwt.ts:2":            "App Store / Play API (ES256)",
	}
	for loc, prefix := range wantVendor {
		got, ok := vendorByLoc[loc]
		if !ok {
			t.Fatalf("expected vendor-locked asset at %s, got map=%v", loc, vendorByLoc)
		}
		if len(got) < len(prefix) || got[:len(prefix)] != prefix {
			t.Fatalf("expected vendor name prefix %q at %s, got %q", prefix, loc, got)
		}
	}

	mustStayFirstParty := []string{
		base + "/src/oidc/issuer.ts:3",
		base + "/src/auth.ts:3",
		base + "/src/session.ts:3",
		base + "/src/apns/keyring.ts:2",
		base + "/src/cf_prefix.ts:3",
	}
	for _, loc := range mustStayFirstParty {
		if !firstPartyLocs[loc] {
			t.Fatalf("first-party signer %s must stay needs-refactor (not vendor-locked); got firstParty=%v vendor=%v", loc, firstPartyLocs, vendorByLoc)
		}
		if _, leaked := vendorByLoc[loc]; leaked {
			t.Fatalf("first-party signer %s was wrongly marked vendor-locked", loc)
		}
	}
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
