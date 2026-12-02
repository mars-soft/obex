package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
	"github.com/mars-soft/obex/internal/scanner"
	"github.com/mars-soft/obex/pkg/keyring"
)

func TestEndToEndThreePhaseHotSwapAndAuditChain(t *testing.T) {
	dir := t.TempDir()
	store, err := inventory.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}

	krPath := filepath.Join(dir, "signing-keyring.json")
	hs, err := keyring.GenerateSigningKey(keyring.AlgHS256)
	if err != nil {
		t.Fatal(err)
	}
	initial := &keyring.SigningKeyring{
		Active:      "k-old",
		AllowedAlgs: []string{keyring.AlgHS256, keyring.AlgEdDSA},
		Keys:        map[string]keyring.SigningKeyEntry{"k-old": hs},
	}
	raw, _ := json.Marshal(initial)
	if err := os.WriteFile(krPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	repoDir := filepath.Join(dir, "sample-repo")
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "auth.ts"), []byte("const alg = 'RS256';\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	scanned, err := scanner.ScanRepo(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(scanned) == 0 {
		t.Fatal("expected repo scanner to find RS256")
	}

	assets := append(scanned, inventory.Asset{
		ID:         "app-signing-1",
		Name:       "Sample API Signing Keyring",
		Scope:      "repo:sample-repo",
		Location:   krPath,
		Slot:       "sign.software",
		CurrentAlg: "RS256",
		KeyID:      "k-old",
		Readiness:  inventory.ReadinessHotSwap,
		Connector:  "keyring-file",
		Metadata:   map[string]string{"keyringFile": krPath},
	})
	if _, err := store.UpsertAssets(assets); err != nil {
		t.Fatal(err)
	}

	prof, err := profile.Resolve("pq-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	plan := BuildPlan(assets, prof, false)
	if plan.Automated != 1 || plan.ManualBlocked != 1 {
		t.Fatalf("unexpected plan counts: auto=%d blocked=%d", plan.Automated, plan.ManualBlocked)
	}

	exec := NewExecutor(store, connectors.NewDefaultRegistry())
	rep, err := exec.Execute(context.Background(), plan, "test-actor", false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Succeeded != 1 || rep.Skipped != 1 || rep.Failed != 0 {
		t.Fatalf("unexpected execution report: %+v", rep)
	}

	updatedRaw, err := os.ReadFile(krPath)
	if err != nil {
		t.Fatal(err)
	}
	updatedKR, err := keyring.ParseSigningKeyring(updatedRaw)
	if err != nil {
		t.Fatal(err)
	}
	if updatedKR.Active == "k-old" {
		t.Fatal("expected active key to rotate away from k-old")
	}
	if _, stillOld := updatedKR.Keys["k-old"]; stillOld {
		t.Fatal("expected k-old to be retired after 3-phase swap")
	}
	if updatedKR.Keys[updatedKR.Active].Alg != keyring.AlgEdDSA {
		t.Fatalf("expected EdDSA active key, got %s", updatedKR.Keys[updatedKR.Active].Alg)
	}

	if err := store.VerifyAuditChain(); err != nil {
		t.Fatalf("audit chain verification failed: %v", err)
	}

	auditFile := filepath.Join(dir, "state", "audit.jsonl")
	b, _ := os.ReadFile(auditFile)
	b = append(b[:10], append([]byte("X"), b[11:]...)...)
	_ = os.WriteFile(auditFile, b, 0o600)
	if err := store.VerifyAuditChain(); err == nil {
		t.Fatal("expected tampered audit log to fail verification")
	}
}

func TestRealHostScanDryRunZeroFailures(t *testing.T) {
	store, err := inventory.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	assets, err := scanner.ScanLocalHost()
	if err != nil {
		t.Fatal(err)
	}
	reg := connectors.NewDefaultRegistry()
	for _, prof := range profile.BuiltinProfiles() {
		plan := BuildPlan(assets, prof, false)
		for _, act := range plan.Actions {
			if act.Automated {
				if _, err := reg.Get(act.Asset.Connector); err != nil {
					t.Fatalf("automated asset %s uses unregistered connector %q", act.Asset.ID, act.Asset.Connector)
				}
			}
		}
		exec := NewExecutor(store, reg)
		rep, err := exec.Execute(context.Background(), plan, "test", true)
		if err != nil {
			t.Fatalf("dry-run failed for %s: %v", prof.Name, err)
		}
		if rep.Failed != 0 {
			t.Fatalf("expected 0 dry-run failures for %s, got %d (%+v)", prof.Name, rep.Failed, rep.Results)
		}
	}
}

func TestBuildPlanSubSecondKeyIDsUnique(t *testing.T) {
	assets := []inventory.Asset{{
		ID:         "k1",
		Name:       "api-jwt",
		Slot:       "sign.software",
		CurrentAlg: "RS256",
		Readiness:  inventory.ReadinessHotSwap,
		Connector:  "keyring-file",
	}}
	prof, err := profile.Resolve("pq-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	p1 := BuildPlan(assets, prof, false)
	p2 := BuildPlan(assets, prof, false)
	if len(p1.Actions) != 1 || len(p2.Actions) != 1 {
		t.Fatalf("expected 1 action in each plan")
	}
	if p1.Actions[0].NewKeyID == p2.Actions[0].NewKeyID {
		t.Fatalf("sub-second plans collided on key id %q", p1.Actions[0].NewKeyID)
	}
}
