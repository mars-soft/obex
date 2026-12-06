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

func TestScanRepoDetectsExtendedVendorProtocols(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	files := map[string]string{
		"admin_gateway.py": `# Cloudflare Access signs with RS256 only
def verify_gateway(token, jwks):
    return decode(token, jwks, algorithm="RS256")
`,
		"oidcSignIn.ts": `// Raw OIDC JWKS ID-token verifier
const RSA_ALGS = { RS256: { hash: "RSA-SHA256" } };
const EC_ALGS = { ES256: { hash: "SHA256", crv: "P-256" } };
export function verifyOidcIdToken(jwks: unknown, id_token: string) { return { jwks, id_token, RSA_ALGS, EC_ALGS }; }
`,
		"appAttestVerifier.ts": `const NONCE_OID = "1.2.840.113635.100.8.2";
const AAGUID = "appattestdevelop";
export const ALG = "ES256";
export { NONCE_OID, AAGUID };
`,
		"appleSignedPayload.ts": `const ROOT = "APPLE_ROOT_CA_G3";
const LEAF_MARKER = "1.2.840.113635.100.6.11.1";
export const JWS_ALG = "ES256";
export { ROOT, LEAF_MARKER };
`,
		"apnsJwt.ts": `export function signApns(creds: { teamId: string; keyId: string }) {
  return { alg: "ES256", iss: creds.teamId, kid: creds.keyId };
}
`,
		"firstPartySession.ts": `export const SESSION_ALG = "ES256";`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	assets, err := ScanRepo(dir)
	if err != nil {
		t.Fatal(err)
	}

	var vendorFiles, firstPartyFiles []string
	for _, a := range assets {
		if a.Metadata["kind"] != "code" {
			continue
		}
		if a.Readiness == inventory.ReadinessVendorLocked {
			vendorFiles = append(vendorFiles, a.Name)
		} else if a.Readiness == inventory.ReadinessNeedsRefactor {
			firstPartyFiles = append(firstPartyFiles, a.Location)
		}
	}

	if len(vendorFiles) < 5 {
		t.Fatalf("expected at least 5 vendor-locked protocol assets (CF Access, OIDC RS256+ES256, App Attest, StoreKit, APNs), got %d: %v", len(vendorFiles), vendorFiles)
	}
	if len(firstPartyFiles) != 1 || firstPartyFiles[0] != filepath.Base(dir)+"/src/firstPartySession.ts:1" {
		t.Fatalf("expected only firstPartySession.ts as needs-refactor, got %v", firstPartyFiles)
	}
}
