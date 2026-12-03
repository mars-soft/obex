package connectors

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

func TestKeyringFileConnectorSigningRotationAndRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "api-jwt.obex-keyring.json")
	oldEntry, err := keyring.GenerateSigningKey(keyring.AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	initial := keyring.SigningKeyring{
		Active: "k-old",
		Keys:   map[string]keyring.SigningKeyEntry{"k-old": oldEntry},
	}
	if err := writeJSONAtomic(path, initial); err != nil {
		t.Fatal(err)
	}
	oldToken, err := initial.Sign([]byte("before-rotation"))
	if err != nil {
		t.Fatal(err)
	}

	conn := &KeyringFileConnector{}
	req := SwapRequest{
		Asset: inventory.Asset{
			ID:         "asset-sign",
			Slot:       "sign.software",
			CurrentAlg: keyring.AlgES256,
			Metadata:   map[string]string{"keyringFile": path},
		},
		TargetAlg: keyring.AlgEdDSA,
		NewKeyID:  "k-new-ed25519",
	}

	dryReq := req
	dryReq.DryRun = true
	if _, err := conn.Stage(context.Background(), dryReq); err != nil {
		t.Fatalf("dry-run stage failed: %v", err)
	}
	rawAfterDry, _ := os.ReadFile(path)
	krDry, _ := keyring.ParseSigningKeyring(rawAfterDry)
	if krDry.Active != "k-old" || len(krDry.Keys) != 1 {
		t.Fatalf("dry-run mutated keyring: %+v", krDry)
	}

	staged, err := conn.Stage(context.Background(), req)
	if err != nil {
		t.Fatalf("stage failed: %v", err)
	}
	if err := conn.Verify(context.Background(), req, staged); err != nil {
		t.Fatalf("verify-stage failed: %v", err)
	}
	if _, err := conn.Promote(context.Background(), req, staged); err != nil {
		t.Fatalf("promote failed: %v", err)
	}
	if err := conn.Verify(context.Background(), req, staged); err != nil {
		t.Fatalf("verify-promote failed: %v", err)
	}

	rawPromoted, _ := os.ReadFile(path)
	krPromoted, _ := keyring.ParseSigningKeyring(rawPromoted)
	if _, kid, _, err := krPromoted.Verify(oldToken); err != nil || kid != "k-old" {
		t.Fatalf("expected old token to remain verifiable before retire: err=%v kid=%s", err, kid)
	}

	if _, err := conn.Retire(context.Background(), req, staged); err != nil {
		t.Fatalf("retire failed: %v", err)
	}
	rawFinal, _ := os.ReadFile(path)
	krFinal, _ := keyring.ParseSigningKeyring(rawFinal)
	if krFinal.Active != "k-new-ed25519" || krFinal.Keys[krFinal.Active].Alg != keyring.AlgEdDSA {
		t.Fatalf("unexpected final signing keyring: active=%s keys=%v", krFinal.Active, krFinal.Keys)
	}
	if _, ok := krFinal.Keys["k-old"]; ok {
		t.Fatalf("expected k-old to be retired")
	}

	rollbackReq := req
	rollbackReq.NewKeyID = "k-rollback"
	rollbackReq.TargetAlg = keyring.AlgHS256
	rbStaged, err := conn.Stage(context.Background(), rollbackReq)
	if err != nil {
		t.Fatalf("rollback stage failed: %v", err)
	}
	if _, err := conn.Promote(context.Background(), rollbackReq, rbStaged); err != nil {
		t.Fatalf("rollback promote failed: %v", err)
	}
	if err := conn.Rollback(context.Background(), rollbackReq, rbStaged); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	rawRB, _ := os.ReadFile(path)
	krRB, _ := keyring.ParseSigningKeyring(rawRB)
	if krRB.Active != "k-new-ed25519" {
		t.Fatalf("expected rollback to restore k-new-ed25519, got %s", krRB.Active)
	}
	if _, ok := krRB.Keys["k-rollback"]; ok {
		t.Fatalf("expected rollback to remove staged key k-rollback")
	}
}

func TestKeyringFileConnectorAEADRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.obex-keyring.json")
	oldEntry, err := keyring.GenerateAEADKey(keyring.AlgAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	initial := keyring.AEADKeyring{
		Active: "aead-1",
		Keys:   map[string]keyring.AEADKeyEntry{"aead-1": oldEntry},
	}
	if err := writeJSONAtomic(path, initial); err != nil {
		t.Fatal(err)
	}
	sealedOld, err := initial.Seal([]byte("secret-payload"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}

	conn := &KeyringFileConnector{}
	req := SwapRequest{
		Asset: inventory.Asset{
			ID:         "asset-aead",
			Slot:       "aead",
			CurrentAlg: keyring.AlgAES256GCM,
			Metadata:   map[string]string{"keyringFile": path},
		},
		TargetAlg: keyring.AlgAES256GCM,
		NewKeyID:  "aead-2",
	}
	staged, err := conn.Stage(context.Background(), req)
	if err != nil {
		t.Fatalf("aead stage: %v", err)
	}
	if err := conn.Verify(context.Background(), req, staged); err != nil {
		t.Fatalf("aead verify-stage: %v", err)
	}
	if _, err := conn.Promote(context.Background(), req, staged); err != nil {
		t.Fatalf("aead promote: %v", err)
	}
	if err := conn.Verify(context.Background(), req, staged); err != nil {
		t.Fatalf("aead verify-promote: %v", err)
	}
	rawMid, _ := os.ReadFile(path)
	krMid, _ := keyring.ParseAEADKeyring(rawMid)
	if pt, kid, err := krMid.Open(sealedOld, []byte("aad")); err != nil || string(pt) != "secret-payload" || kid != "aead-1" {
		t.Fatalf("expected old ciphertext to open before retire: err=%v pt=%q kid=%s", err, pt, kid)
	}
	if _, err := conn.Retire(context.Background(), req, staged); err != nil {
		t.Fatalf("aead retire: %v", err)
	}
	rawEnd, _ := os.ReadFile(path)
	var parsed keyring.AEADKeyring
	if err := json.Unmarshal(rawEnd, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Active != "aead-2" || len(parsed.Keys) != 1 {
		t.Fatalf("unexpected final aead keyring: %+v", parsed)
	}
}

func TestSSHHostConnectorRotationAndRollback(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	dropinPath := filepath.Join(dir, "99-obex-pq.conf")
	conn := &SSHHostConnector{}
	req := SwapRequest{
		Asset: inventory.Asset{
			ID:         "ssh-throwaway",
			Slot:       "sign.ssh",
			CurrentAlg: "ssh-rsa",
			Metadata: map[string]string{
				"outputDir":      dir,
				"sshdDropinPath": dropinPath,
			},
		},
		TargetAlg: "ssh-ed25519",
		NewKeyID:  "testkey1",
	}

	staged, err := conn.Stage(context.Background(), req)
	if err != nil {
		t.Fatalf("ssh stage: %v", err)
	}
	if _, err := conn.Promote(context.Background(), req, staged); err != nil {
		t.Fatalf("ssh promote: %v", err)
	}
	if err := conn.Verify(context.Background(), req, staged); err != nil {
		t.Fatalf("ssh verify: %v", err)
	}
	dropinRaw, err := os.ReadFile(dropinPath)
	if err != nil || !strings.Contains(string(dropinRaw), "mlkem768x25519-sha256") {
		t.Fatalf("expected hardened PQ sshd drop-in, got err=%v content=%q", err, string(dropinRaw))
	}
	if err := conn.Rollback(context.Background(), req, staged); err != nil {
		t.Fatalf("ssh rollback: %v", err)
	}
	if _, err := os.Stat(staged.Material["keyPath"]); !os.IsNotExist(err) {
		t.Fatalf("expected rollback to delete staged SSH key")
	}
}

func TestSSHHostConnectorRejectsUnsupportedTargetAlg(t *testing.T) {
	dir := t.TempDir()
	conn := &SSHHostConnector{}
	for _, tc := range []struct {
		alg    string
		dryRun bool
	}{
		{alg: "ml-dsa-65-ssh", dryRun: false},
		{alg: "ml-dsa-65-ssh", dryRun: true},
		{alg: "ssh-rsa", dryRun: false},
		{alg: "", dryRun: false},
	} {
		req := SwapRequest{
			Asset: inventory.Asset{
				ID:       "ssh-pqc",
				Slot:     "sign.ssh",
				Metadata: map[string]string{"outputDir": dir},
			},
			TargetAlg: tc.alg,
			NewKeyID:  "rejected-key",
			DryRun:    tc.dryRun,
		}
		if _, err := conn.Stage(context.Background(), req); err == nil {
			t.Fatalf("expected Stage to reject targetAlg=%q (dryRun=%v)", tc.alg, tc.dryRun)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no key files created for rejected algorithms, got %d", len(entries))
	}
}
