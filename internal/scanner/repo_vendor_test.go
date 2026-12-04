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
