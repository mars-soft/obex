package playbook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mars-soft/obex/internal/inventory"
)

func TestValidateWithInventoryCatchesMissingVersionAndPrevious(t *testing.T) {
	assets := []inventory.Asset{
		{
			ID:   "doppler-msg",
			Name: "APP_MSG_ENCRYPTION_SECRET",
			Metadata: map[string]string{
				"dopplerProject":     "demo",
				"dopplerConfig":      "prd",
				"env":                "APP_MSG_ENCRYPTION_SECRET",
				"previousEnv":        "APP_MSG_ENCRYPTION_SECRET_PREVIOUS",
				"versionEnv":         "APP_MSG_ENCRYPTION_KEY_VERSION",
				"previousVersionEnv": "APP_MSG_ENCRYPTION_KEY_VERSION_PREVIOUS",
				"versionMaxLen":      "16",
				"minSecretLen":       "32",
				"kind":               "key",
				"issuer":             "Doppler",
			},
		},
	}

	// Agent mistakenly picks doppler-dual-key-pair instead of doppler-versioned-key-pair
	wrongPB, err := BuildStarterPlaybook("doppler-dual-key-pair", map[string]string{
		"id":                   "rotate-demo-msg",
		"project":              "demo",
		"config":               "prd",
		"secret_name":          "APP_MSG_ENCRYPTION_SECRET",
		"previous_secret_name": "APP_MSG_ENCRYPTION_SECRET_PREVIOUS",
	})
	if err != nil {
		t.Fatal(err)
	}
	rep := ValidateWithInventory(wrongPB, assets)
	if rep.Valid {
		t.Fatalf("expected hard validation error for missing KEY_VERSION, got valid")
	}
	if !strings.Contains(strings.Join(rep.Errors, " "), "APP_MSG_ENCRYPTION_KEY_VERSION") {
		t.Fatalf("expected error naming APP_MSG_ENCRYPTION_KEY_VERSION, got %v", rep.Errors)
	}

	// Agent uses doppler-versioned-key-pair -> must pass!
	rightPB, err := BuildStarterPlaybook("doppler-versioned-key-pair", map[string]string{
		"id":                    "rotate-demo-msg",
		"project":               "demo",
		"config":                "prd",
		"secret_name":           "APP_MSG_ENCRYPTION_SECRET",
		"previous_secret_name":  "APP_MSG_ENCRYPTION_SECRET_PREVIOUS",
		"version_name":          "APP_MSG_ENCRYPTION_KEY_VERSION",
		"previous_version_name": "APP_MSG_ENCRYPTION_KEY_VERSION_PREVIOUS",
	})
	if err != nil {
		t.Fatal(err)
	}
	okRep := ValidateWithInventory(rightPB, assets)
	if !okRep.Valid {
		t.Fatalf("expected versioned playbook to pass, got errors: %v", okRep.Errors)
	}

	// Overlong version generator (>16 chars) -> hard error!
	rightPB.Steps[3].Generate.Bytes = 10
	longRep := ValidateWithInventory(rightPB, assets)
	if longRep.Valid {
		t.Fatalf("expected overlong version tag (>16 chars) to fail validation")
	}
}

func TestScaffoldFromInventoryAndAuditCoverage(t *testing.T) {
	assets := []inventory.Asset{
		{
			ID: "a1", Name: "APP_MSG_ENCRYPTION_SECRET",
			Metadata: map[string]string{
				"dopplerProject": "demo", "dopplerConfig": "prd", "kind": "key", "issuer": "Doppler",
				"env": "APP_MSG_ENCRYPTION_SECRET", "previousEnv": "APP_MSG_ENCRYPTION_SECRET_PREVIOUS",
				"versionEnv": "APP_MSG_ENCRYPTION_KEY_VERSION", "previousVersionEnv": "APP_MSG_ENCRYPTION_KEY_VERSION_PREVIOUS",
			},
		},
		{
			ID: "a2", Name: "Tailscale node · dev-laptop", Scope: "host:dev-laptop",
			Metadata: map[string]string{"tailscaleDeviceId": "n12345CNTRL", "kind": "setting", "issuer": "Tailscale"},
		},
		{
			ID: "a3", Name: "VPS root SSH · prod",
			Metadata: map[string]string{"hcloudServerIds": "app-1:9001,app-2:9002", "kind": "key", "issuer": "Hetzner"},
		},
		{
			ID: "a4", Name: "Custom GCP SA",
			Metadata: map[string]string{"kind": "key", "issuer": "Google Cloud"},
		},
	}

	res := ScaffoldFromInventory(assets)
	if len(res.Playbooks) != 4 {
		t.Fatalf("expected 4 scaffolded playbooks (1 doppler quad + 1 tailscale + 2 hetzner), got %d", len(res.Playbooks))
	}
	if len(res.Gaps) != 1 || res.Gaps[0].AssetID != "a4" {
		t.Fatalf("expected 1 gap for a4, got %+v", res.Gaps)
	}

	// M5: drafts do NOT count as armed coverage; approve them first to verify coverage counts only armed playbooks
	draftCov := AuditCoverage(res.Playbooks, assets)
	if draftCov.CoveredAssets != 0 || draftCov.ArmedPlaybooks != 0 {
		t.Fatalf("expected 0 covered/armed for unapproved drafts, got %+v", draftCov)
	}
	for i := range res.Playbooks {
		sha, _ := res.Playbooks[i].CanonicalSHA256()
		res.Playbooks[i].ApprovedSHA256 = sha
	}
	cov := AuditCoverage(res.Playbooks, assets)
	if cov.CoveredAssets < 3 || cov.ArmedPlaybooks != 4 {
		t.Fatalf("expected >=3 covered assets and 4 armed, got %+v", cov)
	}
	if len(cov.Gaps) != 1 || cov.Gaps[0].AssetID != "a4" {
		t.Fatalf("expected coverage audit to flag a4 gap, got %+v", cov.Gaps)
	}
	_ = os.TempDir()
	_ = filepath.Join("a", "b")
}
