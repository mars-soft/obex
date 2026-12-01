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
	if err := cmdSwap(stateDir, []string{"--profile", "pq-hybrid-2026", "--dry-run=false"}); err != nil {
		t.Fatalf("cmdSwap live: %v", err)
	}
	afterLive, _ := os.ReadFile(krPath)
	krAfterLive, err := keyring.ParseSigningKeyring(afterLive)
	if err != nil {
		t.Fatalf("parse rotated keyring: %v", err)
	}
	if krAfterLive.Keys[krAfterLive.Active].Alg != keyring.AlgEdDSA {
		t.Fatalf("expected rotated active alg EdDSA, got %s", krAfterLive.Keys[krAfterLive.Active].Alg)
	}
	if _, stillOld := krAfterLive.Keys["legacy-rsa-1"]; stillOld {
		t.Fatalf("expected legacy-rsa-1 to be retired after swap")
	}

	if err := cmdCheck(stateDir, []string{"--profile", "pq-hybrid-2026", "--repo", repoDir}); err != nil {
		t.Fatalf("expected cmdCheck to pass after live rotation: %v", err)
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
