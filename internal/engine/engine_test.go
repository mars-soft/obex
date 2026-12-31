package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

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
		Active:       "k-old",
		AllowedAlgs:  []string{keyring.AlgHS256, keyring.AlgEdDSA},
		RetirePolicy: keyring.RetirePolicyTTL,
		GraceSeconds: 3600,
		Keys:         map[string]keyring.SigningKeyEntry{"k-old": hs},
	}
	oldTok, err := initial.Sign([]byte(`{"sub":"active-session"}`))
	if err != nil {
		t.Fatal(err)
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
	oldEntry, stillOld := updatedKR.Keys["k-old"]
	if !stillOld || oldEntry.RetireAfter == "" {
		t.Fatalf("expected k-old to stay verify-only with retireAfter during 1x TTL grace, got stillOld=%v entry=%+v", stillOld, oldEntry)
	}
	if _, kid, _, err := updatedKR.Verify(oldTok); err != nil || kid != "k-old" {
		t.Fatalf("expected in-flight token signed under k-old to verify during grace window: err=%v kid=%s", err, kid)
	}
	if updatedKR.Keys[updatedKR.Active].Alg != keyring.AlgHS256 {
		t.Fatalf("expected HS256 active key, got %s", updatedKR.Keys[updatedKR.Active].Alg)
	}

	snap, _ := store.LoadSnapshot()
	earlyRetire, err := RetireDueAssets(store, snap.Assets, RetireOptions{
		Actor: "test-actor",
		Now:   time.Now().UTC().Add(10 * time.Minute),
	})
	if err != nil || earlyRetire.RetiredCount != 0 || earlyRetire.StillInGrace != 1 {
		t.Fatalf("expected k-old to remain in grace at +10m: %+v err=%v", earlyRetire, err)
	}
	dueRetire, err := RetireDueAssets(store, snap.Assets, RetireOptions{
		Actor: "test-actor",
		Now:   time.Now().UTC().Add(2 * time.Hour),
	})
	if err != nil || dueRetire.RetiredCount != 1 || dueRetire.StillInGrace != 0 {
		t.Fatalf("expected k-old to retire at +2h: %+v err=%v", dueRetire, err)
	}
	afterRetireRaw, _ := os.ReadFile(krPath)
	afterRetireKR, _ := keyring.ParseSigningKeyring(afterRetireRaw)
	if _, ok := afterRetireKR.Keys["k-old"]; ok {
		t.Fatal("expected k-old to be removed after TTL expired")
	}
	if _, _, _, err := afterRetireKR.Verify(oldTok); err == nil {
		t.Fatal("expected old token to fail verification after k-old retired")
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

func TestBreachImmediateRevocationAndAEADReencryptProtection(t *testing.T) {
	dir := t.TempDir()
	store, err := inventory.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}

	sigPath := filepath.Join(dir, "auth.obex-keyring.json")
	edKey, err := keyring.GenerateSigningKey(keyring.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	sigKR := &keyring.SigningKeyring{
		Active:       "k-compromised",
		AllowedAlgs:  []string{keyring.AlgEdDSA, keyring.AlgHS256},
		RetirePolicy: keyring.RetirePolicyTTL,
		GraceSeconds: 86400,
		Keys:         map[string]keyring.SigningKeyEntry{"k-compromised": edKey},
	}
	stolenTok, err := sigKR.Sign([]byte(`{"sub":"attacker"}`))
	if err != nil {
		t.Fatal(err)
	}
	sigRaw, _ := json.Marshal(sigKR)
	if err := os.WriteFile(sigPath, sigRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	aeadPath := filepath.Join(dir, "db.obex-keyring.json")
	aeadKey, err := keyring.GenerateAEADKey(keyring.AlgAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	aeadKR := &keyring.AEADKeyring{
		Active:       "db-k1",
		AllowedAlgs:  []string{keyring.AlgAES256GCM},
		RetirePolicy: keyring.RetirePolicyReencrypt,
		Keys:         map[string]keyring.AEADKeyEntry{"db-k1": aeadKey},
	}
	sealedRow, err := aeadKR.Seal([]byte("customer-pii"), []byte("users:42"))
	if err != nil {
		t.Fatal(err)
	}
	aeadRaw, _ := json.Marshal(aeadKR)
	if err := os.WriteFile(aeadPath, aeadRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	assets := []inventory.Asset{
		{
			ID: "sig-1", Name: "auth", Scope: "repo:app", Location: sigPath,
			Slot: "sign.software", CurrentAlg: keyring.AlgEdDSA, KeyID: "k-compromised",
			Readiness: inventory.ReadinessHotSwap, Connector: "keyring-file",
			Metadata: map[string]string{"keyringFile": sigPath},
		},
		{
			ID: "aead-1", Name: "db", Scope: "repo:app", Location: aeadPath,
			Slot: "aead", CurrentAlg: keyring.AlgAES256GCM, KeyID: "db-k1",
			Readiness: inventory.ReadinessHotSwap, Connector: "keyring-file",
			Metadata: map[string]string{"keyringFile": aeadPath},
		},
	}
	if _, err := store.UpsertAssets(assets); err != nil {
		t.Fatal(err)
	}

	lockProf, err := profile.Resolve("symmetric-lockdown")
	if err != nil {
		t.Fatal(err)
	}
	exec := NewExecutor(store, connectors.NewDefaultRegistry())
	breachPlan := BuildPlan([]inventory.Asset{assets[0]}, lockProf, false)
	breachRep, err := exec.Execute(context.Background(), breachPlan, "ir-operator", false)
	if err != nil || breachRep.Succeeded != 1 {
		t.Fatalf("breach execute failed: %+v err=%v", breachRep, err)
	}
	sigAfterRaw, _ := os.ReadFile(sigPath)
	sigAfter, _ := keyring.ParseSigningKeyring(sigAfterRaw)
	if _, ok := sigAfter.Keys["k-compromised"]; ok {
		t.Fatal("expected symmetric-lockdown to revoke compromised key immediately despite 24h TTL policy")
	}
	if _, _, _, err := sigAfter.Verify(stolenTok); err == nil {
		t.Fatal("expected stolen token to be rejected immediately after symmetric-lockdown")
	}

	normProf, err := profile.Resolve("pq-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	aeadPlan := BuildPlan([]inventory.Asset{assets[1]}, normProf, true)
	aeadRep, err := exec.Execute(context.Background(), aeadPlan, "planned-ops", false)
	if err != nil || aeadRep.Succeeded != 1 {
		t.Fatalf("planned AEAD execute failed: %+v err=%v", aeadRep, err)
	}
	aeadMidRaw, _ := os.ReadFile(aeadPath)
	aeadMid, _ := keyring.ParseAEADKeyring(aeadMidRaw)
	if pt, kid, err := aeadMid.Open(sealedRow, []byte("users:42")); err != nil || string(pt) != "customer-pii" || kid != "db-k1" {
		t.Fatalf("expected existing DB row to decrypt after planned AEAD swap: err=%v pt=%q kid=%s", err, pt, kid)
	}
	noConfirm, err := RetireDueAssets(store, []inventory.Asset{assets[1]}, RetireOptions{Actor: "cron", Now: time.Now().UTC().Add(365 * 24 * time.Hour)})
	if err != nil || noConfirm.RetiredCount != 0 || noConfirm.StillInGrace != 1 {
		t.Fatalf("expected AEAD key to stay protected without confirmReencrypted: %+v err=%v", noConfirm, err)
	}
	confirmed, err := RetireDueAssets(store, []inventory.Asset{assets[1]}, RetireOptions{Actor: "ops", ConfirmReencrypted: true})
	if err != nil || confirmed.RetiredCount != 1 || confirmed.StillInGrace != 0 {
		t.Fatalf("expected AEAD key to retire once confirmReencrypted=true: %+v err=%v", confirmed, err)
	}
}

func TestGranularProtocolSelectionAndBreachPurgeOfCompliantKeyring(t *testing.T) {
	dir := t.TempDir()
	store, err := inventory.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}

	sigPath := filepath.Join(dir, "jwt.obex-keyring.json")
	edKey, _ := keyring.GenerateSigningKey(keyring.AlgEdDSA)
	sigKR := keyring.SigningKeyring{
		Active:       "k1",
		AllowedAlgs:  []string{keyring.AlgEdDSA},
		RetirePolicy: keyring.RetirePolicyTTL,
		GraceSeconds: 3600,
		Keys:         map[string]keyring.SigningKeyEntry{"k1": edKey},
	}
	sigRaw, _ := json.Marshal(sigKR)
	_ = os.WriteFile(sigPath, sigRaw, 0o600)

	aeadPath := filepath.Join(dir, "db.obex-keyring.json")
	aeadKey, _ := keyring.GenerateAEADKey(keyring.AlgAES256GCM)
	aeadKR := keyring.AEADKeyring{
		Active:       "db1",
		AllowedAlgs:  []string{keyring.AlgAES256GCM},
		RetirePolicy: keyring.RetirePolicyReencrypt,
		Keys:         map[string]keyring.AEADKeyEntry{"db1": aeadKey},
	}
	aeadRaw, _ := json.Marshal(aeadKR)
	_ = os.WriteFile(aeadPath, aeadRaw, 0o600)

	assets := []inventory.Asset{
		{
			ID: "s1", Name: "jwt", Scope: "repo:app", Location: sigPath,
			Slot: "sign.software", CurrentAlg: keyring.AlgEdDSA, KeyID: "k1",
			Readiness: inventory.ReadinessHotSwap, Connector: "keyring-file",
			Metadata: map[string]string{"keyringFile": sigPath},
		},
		{
			ID: "a1", Name: "db", Scope: "repo:app", Location: aeadPath,
			Slot: "aead", CurrentAlg: keyring.AlgAES256GCM, KeyID: "db1",
			Readiness: inventory.ReadinessHotSwap, Connector: "keyring-file",
			Metadata: map[string]string{"keyringFile": aeadPath},
		},
	}
	_, _ = store.UpsertAssets(assets)

	prof, _ := profile.Resolve("pq-hybrid-2026")
	if _, err := BuildPlanWithOptions([]inventory.Asset{assets[0]}, prof, PlanOptions{TargetAlg: "aes-256-gcm"}); err == nil {
		t.Fatal("expected mismatched target algorithm on signing asset to fail")
	}

	customPlan, err := BuildPlanWithOptions(assets, prof, PlanOptions{
		SlotOverrides: map[string]string{
			"sign.software": "ML-DSA-87",
			"aead":          "xchacha20-poly1305",
		},
	})
	if err != nil || customPlan.Automated != 2 {
		t.Fatalf("expected 2 custom-protocol actions, got plan=%+v err=%v", customPlan, err)
	}
	exec := NewExecutor(store, connectors.NewDefaultRegistry())
	rep, err := exec.ExecuteWithOptions(context.Background(), customPlan, ExecuteOptions{Actor: "ops"})
	if err != nil || rep.Succeeded != 2 {
		t.Fatalf("custom protocol swap failed: %+v err=%v", rep, err)
	}
	if rep.Results[0].RetireMode != "ttl" || rep.Results[1].RetireMode != "reencrypt" {
		t.Fatalf("unexpected retireModes: %+v", rep.Results)
	}

	rawSig, _ := os.ReadFile(sigPath)
	parsedSig, err := keyring.ParseSigningKeyring(rawSig)
	if err != nil || parsedSig.Keys[parsedSig.Active].Alg != keyring.AlgMLDSA87 || len(parsedSig.Keys) != 2 {
		t.Fatalf("expected ML-DSA-87 active + k1 in TTL grace, got %+v err=%v", parsedSig, err)
	}
	rawAEAD, _ := os.ReadFile(aeadPath)
	parsedAEAD, err := keyring.ParseAEADKeyring(rawAEAD)
	if err != nil || parsedAEAD.Keys[parsedAEAD.Active].Alg != keyring.AlgXChaCha20Poly1305 || len(parsedAEAD.Keys) != 2 {
		t.Fatalf("expected xchacha20-poly1305 active + db1 held, got %+v err=%v", parsedAEAD, err)
	}

	snap, _ := store.LoadSnapshot()
	lockProf, _ := profile.Resolve("symmetric-lockdown")
	breachPlan, err := BuildPlanWithOptions(snap.Assets, lockProf, PlanOptions{Immediate: true})
	if err != nil || breachPlan.Automated != 2 {
		t.Fatalf("expected symmetric-lockdown to catch already-compliant keyrings with pending grace keys, got %+v err=%v", breachPlan, err)
	}
	breachRep, err := exec.ExecuteWithOptions(context.Background(), breachPlan, ExecuteOptions{Actor: "ir"})
	if err != nil || breachRep.Succeeded != 2 {
		t.Fatalf("breach purge failed: %+v err=%v", breachRep, err)
	}
	rawSig2, _ := os.ReadFile(sigPath)
	parsedSig2, _ := keyring.ParseSigningKeyring(rawSig2)
	if len(parsedSig2.Keys) != 1 {
		t.Fatalf("expected breach lockdown to purge all non-active signing keys, got %d", len(parsedSig2.Keys))
	}
}

func TestBuildPlanRespectsGuidedManualVendorMetadata(t *testing.T) {
	prof, err := profile.ResolveBuiltin("pq-hybrid-2026")
	if err != nil {
		t.Fatalf("resolve profile: %v", err)
	}
	assets := []inventory.Asset{
		{
			ID: "age-guided", Name: "BACKUP_AGE_PRIVATE_KEY", Scope: "repo:app",
			Slot: "backup", CurrentAlg: "age-x25519", Readiness: inventory.ReadinessConfigSwap,
			Connector: "1password", Metadata: map[string]string{"rotation": "guided"},
		},
		{
			ID: "doppler-auto", Name: "COOKIE_SECRET", Scope: "repo:app",
			Slot: "mac", CurrentAlg: "HS256", Readiness: inventory.ReadinessHotSwap,
			Connector: "doppler", Metadata: map[string]string{"rotation": "auto"},
		},
	}
	plan, err := BuildPlanWithOptions(assets, prof, PlanOptions{ForceRotateAll: true})
	if err != nil {
		t.Fatalf("BuildPlanWithOptions: %v", err)
	}
	if plan.Automated != 1 {
		t.Fatalf("expected only 1 automated asset (guided config-swap excluded), got %d: %+v", plan.Automated, plan.Actions)
	}
	for _, act := range plan.Actions {
		if act.Asset.ID == "age-guided" && act.Automated {
			t.Fatalf("expected guided config-swap asset not to be marked automated")
		}
	}
}

func TestTargetAlgorithmsForHostSSHRespectsSlot(t *testing.T) {
	signTargets := TargetAlgorithmsForAsset(inventory.Asset{Connector: "host-ssh", Slot: "sign.ssh"})
	if len(signTargets) == 0 || signTargets[0] != "ecdsa-sha2-nistp384" {
		t.Fatalf("expected sign.ssh host-ssh targets starting with ecdsa-sha2-nistp384, got %v", signTargets)
	}
	kexTargets := TargetAlgorithmsForAsset(inventory.Asset{Connector: "host-ssh", Slot: "kex"})
	if len(kexTargets) != 0 {
		t.Fatalf("expected kex host-ssh asset to have no signature target algs, got %v", kexTargets)
	}
}
