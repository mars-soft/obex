package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

func TestCLIScanPlanSwapAuditEndToEnd(t *testing.T) {
	stateDir := t.TempDir()
	repoDir := filepath.Join(t.TempDir(), "throwaway-svc")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	krPath := filepath.Join(repoDir, "api-jwt.obex-keyring.json")
	krPayload := keyring.SigningKeyring{
		Active: "legacy-rsa-1",
		Keys: map[string]keyring.SigningKeyEntry{
			"legacy-rsa-1": {
				Alg:        "RS256",
				PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
				PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
			},
		},
	}
	raw, _ := json.MarshalIndent(krPayload, "", "  ")
	if err := os.WriteFile(krPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := cmdScan(stateDir, []string{"--host=false", "--repos", repoDir}); err != nil {
		t.Fatalf("cmdScan: %v", err)
	}
	store, err := inventory.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := store.LoadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Assets) != 1 || snap.Assets[0].CurrentAlg != "RS256" || snap.Assets[0].Connector != "keyring-file" {
		t.Fatalf("unexpected scanned assets: %+v", snap.Assets)
	}

	if err := cmdCheck(stateDir, []string{"--profile", "pq-hybrid-2026", "--repo", repoDir}); err == nil {
		t.Fatalf("expected cmdCheck to fail before rotating RS256 keyring")
	}

	if err := cmdSwap(stateDir, []string{"--profile", "pq-hybrid-2026", "--dry-run"}); err != nil {
		t.Fatalf("cmdSwap dry-run: %v", err)
	}
	afterDry, _ := os.ReadFile(krPath)
	krAfterDry, _ := keyring.ParseSigningKeyring(afterDry)
	if krAfterDry.Active != "legacy-rsa-1" {
		t.Fatalf("dry-run mutated keyring active key: %s", krAfterDry.Active)
	}

	if err := cmdPlan(stateDir, []string{"--profile", "pq-hybrid-2026"}); err != nil {
		t.Fatalf("cmdPlan: %v", err)
	}
	if err := cmdProfiles(); err != nil {
		t.Fatalf("cmdProfiles: %v", err)
	}
	if err := cmdSwap(stateDir, []string{"--profile", "pq-hybrid-2026", "--dry-run=false", "--grace", "1h"}); err != nil {
		t.Fatalf("cmdSwap live: %v", err)
	}
	afterLive, _ := os.ReadFile(krPath)
	krAfterLive, err := keyring.ParseSigningKeyring(afterLive)
	if err != nil {
		t.Fatalf("parse rotated keyring: %v", err)
	}
	if krAfterLive.Keys[krAfterLive.Active].Alg != keyring.AlgHS256 {
		t.Fatalf("expected rotated active alg HS256, got %s", krAfterLive.Keys[krAfterLive.Active].Alg)
	}
	oldEntry, stillOld := krAfterLive.Keys["legacy-rsa-1"]
	if !stillOld || oldEntry.RetireAfter == "" {
		t.Fatalf("expected legacy-rsa-1 to remain verify-only with retireAfter during planned swap, got stillOld=%v entry=%+v", stillOld, oldEntry)
	}

	if err := cmdRetire(stateDir, []string{}); err != nil {
		t.Fatalf("cmdRetire during grace: %v", err)
	}
	afterGraceRetire, _ := os.ReadFile(krPath)
	krAfterGraceRetire, _ := keyring.ParseSigningKeyring(afterGraceRetire)
	if _, ok := krAfterGraceRetire.Keys["legacy-rsa-1"]; !ok {
		t.Fatalf("expected cmdRetire to preserve legacy-rsa-1 while inside TTL grace window")
	}

	if err := cmdCheck(stateDir, []string{"--profile", "pq-hybrid-2026", "--repo", repoDir}); err != nil {
		t.Fatalf("expected cmdCheck to pass after live rotation: %v", err)
	}

	if err := cmdSwap(stateDir, []string{"--profile", "symmetric-lockdown", "--dry-run=false"}); err != nil {
		t.Fatalf("cmdSwap symmetric-lockdown: %v", err)
	}
	afterLockdown, _ := os.ReadFile(krPath)
	krAfterLockdown, err := keyring.ParseSigningKeyring(afterLockdown)
	if err != nil {
		t.Fatalf("parse lockdown keyring: %v", err)
	}
	if krAfterLockdown.Keys[krAfterLockdown.Active].Alg != keyring.AlgHS256 {
		t.Fatalf("expected lockdown active alg HS256, got %s", krAfterLockdown.Keys[krAfterLockdown.Active].Alg)
	}
	if _, stillEd := krAfterLockdown.Keys[krAfterLive.Active]; stillEd {
		t.Fatalf("expected symmetric-lockdown breach swap to revoke previous active key immediately")
	}

	if err := cmdRetire(stateDir, []string{"--force"}); err != nil {
		t.Fatalf("cmdRetire force: %v", err)
	}
	afterForce, _ := os.ReadFile(krPath)
	krAfterForce, _ := keyring.ParseSigningKeyring(afterForce)
	if len(krAfterForce.Keys) != 1 {
		t.Fatalf("expected only active key after cmdRetire --force, got %d keys", len(krAfterForce.Keys))
	}

	if err := cmdAudit(stateDir, []string{"--limit", "20"}); err != nil {
		t.Fatalf("cmdAudit failed: %v", err)
	}
	if err := cmdPair(stateDir, []string{"--host", "127.0.0.1:19443"}); err != nil {
		t.Fatalf("cmdPair failed: %v", err)
	}
	if err := cmdPrompt(stateDir, []string{"--profile", "pq-hybrid-2026"}); err != nil {
		t.Fatalf("cmdPrompt failed: %v", err)
	}
	if v := resolvedVersion(); strings.TrimSpace(v) == "" {
		t.Fatalf("resolvedVersion returned empty string")
	}
}

func TestServeRefusesNonLoopbackLocalAndRemovesLegacyTokenFile(t *testing.T) {
	stateDir := t.TempDir()
	legacyToken := filepath.Join(stateDir, "local-ui.token")
	if err := os.WriteFile(legacyToken, []byte("stale-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := cmdServe(stateDir, []string{"-local", "0.0.0.0:8787", "-remote", "127.0.0.1:0"})
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected cmdServe to reject non-loopback -local address, got err=%v", err)
	}
	if _, statErr := os.Stat(legacyToken); !os.IsNotExist(statErr) {
		t.Fatalf("expected cmdServe to delete stale local-ui.token on startup, got err=%v", statErr)
	}
}
