package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mars-soft/obex/internal/inventory"
)

func TestScanRepoEnvProfileAndEnrichAssets(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "billing")
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repo, "fly.toml"), []byte("app = \"billing-api\"\nprimary_region = \"iad\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, ".env"), []byte("BILLING_TOKEN_ENCRYPTION_SECRET=super-secret-value-never-read\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "src", "configEnv.ts"), []byte(`
export const cfg = {
  tokenEncryptionSecret: env.BILLING_TOKEN_ENCRYPTION_SECRET,
  tokenEncryptionSecretPrevious: env.BILLING_TOKEN_ENCRYPTION_SECRET_PREVIOUS,
  tokenEncryptionKeyVersion: env.BILLING_TOKEN_ENCRYPTION_KEY_VERSION,
  tokenEncryptionKeyVersionPrevious: env.BILLING_TOKEN_ENCRYPTION_KEY_VERSION_PREVIOUS,
};
`), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "src", "configSchema.ts"), []byte(`
export const schema = z.object({
  billingTokenEncryptionSecret: z.string().min(32),
  billingTokenEncryptionKeyVersion: z.string().regex(/^[a-z0-9][a-z0-9._-]{0,15}$/),
});
`), 0o600)

	prof := ScanRepoEnvProfile(repo)
	if prof.Deploy.Platform != "fly" || prof.Deploy.AppName != "billing-api" {
		t.Fatalf("expected fly/billing-api deploy info, got %+v", prof.Deploy)
	}
	c, ok := prof.Constraints["BILLING_TOKEN_ENCRYPTION_SECRET"]
	if !ok {
		t.Fatalf("expected constraint for BILLING_TOKEN_ENCRYPTION_SECRET, got %+v", prof.Constraints)
	}
	if c.PreviousVar != "BILLING_TOKEN_ENCRYPTION_SECRET_PREVIOUS" || c.VersionVar != "BILLING_TOKEN_ENCRYPTION_KEY_VERSION" || c.PreviousVersionVar != "BILLING_TOKEN_ENCRYPTION_KEY_VERSION_PREVIOUS" {
		t.Fatalf("unexpected companion vars: %+v", c)
	}
	if c.VersionMaxLen != 16 || c.MinLen != 32 {
		t.Fatalf("expected versionMaxLen=16 minLen=32, got %+v", c)
	}

	assets := []inventory.Asset{{
		ID: "d1", Name: "BILLING_TOKEN_ENCRYPTION_SECRET", Slot: "aead", Connector: "doppler", Readiness: inventory.ReadinessNeedsRefactor,
		Metadata: map[string]string{"dopplerProject": "billing", "dopplerConfig": "prd", "env": "BILLING_TOKEN_ENCRYPTION_SECRET", "rotation": "guided"},
	}}
	EnrichAssetsWithEnvProfiles(assets, map[string]RepoEnvProfile{"billing": prof})
	m := assets[0].Metadata
	if m["recommendedTemplate"] != "doppler-versioned-key-pair" || m["versionMaxLen"] != "16" || m["deployApp"] != "billing-api" {
		t.Fatalf("unexpected enriched metadata: %+v", m)
	}
	if m["rotation"] != "auto" || m["dopplerFormat"] != "versioned-quad" || assets[0].Readiness != inventory.ReadinessHotSwap {
		t.Fatalf("expected enriched versioned Doppler AEAD asset to upgrade to auto/hot-swap, got readiness=%s meta=%+v", assets[0].Readiness, m)
	}

	snippets := CollectEnvContext(repo, "BILLING_TOKEN_ENCRYPTION_SECRET")
	if len(snippets) < 2 {
		t.Fatalf("expected >=2 snippets (fly.toml + config), got %+v", snippets)
	}
	for _, s := range snippets {
		if strings.Contains(s.Lines, "super-secret-value-never-read") || strings.HasSuffix(s.File, "/.env") {
			t.Fatalf("CollectEnvContext leaked .env secret: %+v", s)
		}
	}

	// C3: symlinked .env, hardcoded inline secret literals, unquoted YAML secrets, and URL credentials must never leak
	pemBlock := "-----" + "BEGIN " + "PRIVATE KEY-----\ntest-pem-body-line-should-be-redacted\nBILLING_TOKEN_ENCRYPTION_SECRET_MARKER\n-----" + "END " + "PRIVATE KEY-----"
	_ = os.Symlink(filepath.Join(repo, ".env"), filepath.Join(repo, "src", "env_link.ts"))
	_ = os.WriteFile(filepath.Join(repo, "src", "settings.py"), []byte("KEY_PEM = '''"+pemBlock+"'''\nBILLING_TOKEN_ENCRYPTION_SECRET = \"hardcoded-prod-secret-value-123456\"\nDATABASE_URL = \"postgres://admin:supersecretpass99@db.internal:5432/app\"\nAPI_TOKEN: unquotedSuperSecretValue98765\n"), 0o600)
	c3Snippets := CollectEnvContext(repo, "BILLING_TOKEN_ENCRYPTION_SECRET")
	for _, s := range c3Snippets {
		for _, leaked := range []string{"super-secret-value-never-read", "hardcoded-prod-secret-value-123456", "supersecretpass99", "unquotedSuperSecretValue98765", "test-pem-body-line-should-be-redacted"} {
			if strings.Contains(s.Lines, leaked) {
				t.Fatalf("secret %q leaked via CollectEnvContext: %+v", leaked, s)
			}
		}
	}
}
