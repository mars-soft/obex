package connectors

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

func TestKeyringFileConnectorSigningRotationAndRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "api-jwt.obex-keyring.json")
	oldEntry, err := keyring.GenerateSigningKey(keyring.AlgES384)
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
			CurrentAlg: keyring.AlgES384,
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
	oldAfterGrace, ok := krFinal.Keys["k-old"]
	if !ok || oldAfterGrace.RetireAfter == "" {
		t.Fatalf("expected planned retire to keep k-old verify-only with retireAfter, got ok=%v entry=%+v", ok, oldAfterGrace)
	}
	if _, kid, _, err := krFinal.Verify(oldToken); err != nil || kid != "k-old" {
		t.Fatalf("expected old token to remain verifiable during TTL grace: err=%v kid=%s", err, kid)
	}
	earlyOut, err := RetireDueKeyringFile(path, "sign.software", time.Now().UTC().Add(time.Hour), false, false, false)
	if err != nil || len(earlyOut.Retired) != 0 || earlyOut.Remaining != 1 || earlyOut.Policy != keyring.RetirePolicyTTL {
		t.Fatalf("expected k-old to stay in grace before TTL: out=%+v err=%v", earlyOut, err)
	}
	dueOut, err := RetireDueKeyringFile(path, "sign.software", time.Now().UTC().Add(25*time.Hour), false, false, false)
	if err != nil || len(dueOut.Retired) != 1 || dueOut.Retired[0] != "k-old" || dueOut.Remaining != 0 {
		t.Fatalf("expected k-old to retire after TTL: out=%+v err=%v", dueOut, err)
	}
	rawPruned, _ := os.ReadFile(path)
	krPruned, _ := keyring.ParseSigningKeyring(rawPruned)
	if _, stillOld := krPruned.Keys["k-old"]; stillOld {
		t.Fatalf("expected k-old to be removed after TTL expiry")
	}

	immReq := req
	immReq.NewKeyID = "k-breach-hs256"
	immReq.TargetAlg = keyring.AlgHS256
	immReq.Immediate = true
	immStaged, err := conn.Stage(context.Background(), immReq)
	if err != nil {
		t.Fatalf("breach stage failed: %v", err)
	}
	if _, err := conn.Promote(context.Background(), immReq, immStaged); err != nil {
		t.Fatalf("breach promote failed: %v", err)
	}
	if _, err := conn.Retire(context.Background(), immReq, immStaged); err != nil {
		t.Fatalf("breach retire failed: %v", err)
	}
	rawImm, _ := os.ReadFile(path)
	krImm, _ := keyring.ParseSigningKeyring(rawImm)
	if krImm.Active != "k-breach-hs256" || len(krImm.Keys) != 1 {
		t.Fatalf("expected breach immediate retire to remove previous key immediately: active=%s keys=%v", krImm.Active, krImm.Keys)
	}

	rollbackReq := req
	rollbackReq.NewKeyID = "k-rollback"
	rollbackReq.TargetAlg = keyring.AlgEdDSA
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
	if krRB.Active != "k-breach-hs256" {
		t.Fatalf("expected rollback to restore k-breach-hs256, got %s", krRB.Active)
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
	if parsed.Active != "aead-2" || len(parsed.Keys) != 2 {
		t.Fatalf("expected planned AEAD swap to keep old decrypt key until re-encrypt: %+v", parsed)
	}
	if pt, kid, err := parsed.Open(sealedOld, []byte("aad")); err != nil || string(pt) != "secret-payload" || kid != "aead-1" {
		t.Fatalf("expected old ciphertext to open during reencrypt window: err=%v pt=%q kid=%s", err, pt, kid)
	}
	noConfirmOut, err := RetireDueKeyringFile(path, "aead", time.Now().UTC().Add(1000*time.Hour), false, false, false)
	if err != nil || len(noConfirmOut.Retired) != 0 || noConfirmOut.Remaining != 1 || noConfirmOut.Policy != keyring.RetirePolicyReencrypt {
		t.Fatalf("expected AEAD key to remain protected without confirmReencrypted: out=%+v err=%v", noConfirmOut, err)
	}
	confirmedOut, err := RetireDueKeyringFile(path, "aead", time.Now().UTC(), false, true, false)
	if err != nil || len(confirmedOut.Retired) != 1 || confirmedOut.Retired[0] != "aead-1" || confirmedOut.Remaining != 0 {
		t.Fatalf("expected AEAD key to retire when confirmReencrypted=true: out=%+v err=%v", confirmedOut, err)
	}
	rawAfterConfirm, _ := os.ReadFile(path)
	parsedAfter, _ := keyring.ParseAEADKeyring(rawAfterConfirm)
	if parsedAfter.Active != "aead-2" || len(parsedAfter.Keys) != 1 {
		t.Fatalf("unexpected final aead keyring after confirm: %+v", parsedAfter)
	}
}

func TestKeyringFileConnectorImmediatePolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "webhook.obex-keyring.json")
	oldEntry, err := keyring.GenerateSigningKey(keyring.AlgHS256)
	if err != nil {
		t.Fatal(err)
	}
	initial := keyring.SigningKeyring{
		Active:       "wh-1",
		RetirePolicy: keyring.RetirePolicyImmediate,
		Keys:         map[string]keyring.SigningKeyEntry{"wh-1": oldEntry},
	}
	if err := writeJSONAtomic(path, initial); err != nil {
		t.Fatal(err)
	}
	conn := &KeyringFileConnector{}
	req := SwapRequest{
		Asset: inventory.Asset{
			ID:         "asset-wh",
			Slot:       "sign.software",
			CurrentAlg: keyring.AlgHS256,
			Metadata:   map[string]string{"keyringFile": path},
		},
		TargetAlg: keyring.AlgEdDSA,
		NewKeyID:  "wh-2",
	}
	staged, err := conn.Stage(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Promote(context.Background(), req, staged); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Retire(context.Background(), req, staged); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		t.Fatal(err)
	}
	if kr.Active != "wh-2" || len(kr.Keys) != 1 {
		t.Fatalf("expected immediate-policy keyring to retire wh-1 immediately: %+v", kr)
	}
}

func TestKeyringFileRejectsSymlinkAndUpdatesAllowedAlgs(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "real.obex-keyring.json")
	linkPath := filepath.Join(dir, "link.obex-keyring.json")
	oldEntry, err := keyring.GenerateSigningKey(keyring.AlgES384)
	if err != nil {
		t.Fatal(err)
	}
	initial := keyring.SigningKeyring{
		Active:      "k1",
		AllowedAlgs: []string{keyring.AlgES384},
		Keys:        map[string]keyring.SigningKeyEntry{"k1": oldEntry},
	}
	if err := writeJSONAtomic(realPath, initial); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skip("symlink unavailable")
	}
	if _, err := RetireDueKeyringFile(linkPath, "sign.software", time.Now().UTC(), false, false, true); err == nil {
		t.Fatal("expected symlink keyring path to be rejected")
	}

	conn := &KeyringFileConnector{}
	req := SwapRequest{
		Asset: inventory.Asset{
			ID: "a1", Slot: "sign.software", CurrentAlg: keyring.AlgES384,
			Metadata: map[string]string{"keyringFile": realPath},
		},
		TargetAlg: keyring.AlgMLDSA87,
		NewKeyID:  "k-mldsa87",
	}
	staged, err := conn.Stage(context.Background(), req)
	if err != nil {
		t.Fatalf("stage ML-DSA-87 failed: %v", err)
	}
	if err := conn.Verify(context.Background(), req, staged); err != nil {
		t.Fatalf("verify ML-DSA-87 failed: %v", err)
	}
	if err := conn.Rollback(context.Background(), req, staged); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	rawRB, _ := os.ReadFile(realPath)
	krRB, _ := keyring.ParseSigningKeyring(rawRB)
	if len(krRB.AllowedAlgs) != 1 || krRB.AllowedAlgs[0] != keyring.AlgES384 {
		t.Fatalf("expected rollback to restore original allowedAlgs, got %v", krRB.AllowedAlgs)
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
		TargetAlg: "ecdsa-sha2-nistp384",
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
	if err != nil || !strings.Contains(string(dropinRaw), "mlkem768x25519-sha256") || !strings.Contains(string(dropinRaw), "ecdsa-sha2-nistp384") || !strings.Contains(string(dropinRaw), "HostKey "+staged.Material["keyPath"]) {
		t.Fatalf("expected hardened PQ+P384 sshd drop-in referencing staged HostKey, got err=%v content=%q", err, string(dropinRaw))
	}
	if strings.Contains(string(dropinRaw), "nistp256") || strings.Contains(string(dropinRaw), "ssh-ed25519") {
		t.Fatalf("hardened sshd drop-in must not include ECDSA P-256 or Ed25519: %q", string(dropinRaw))
	}
	missingDropin := filepath.Join(dir, "99-missing.conf")
	missingReq := req
	missingReq.Asset.Metadata = map[string]string{
		"outputDir":      dir,
		"sshdDropinPath": missingDropin,
		"hostKeyPath":    filepath.Join(dir, "does-not-exist"),
	}
	if _, err := conn.Promote(context.Background(), missingReq, staged); err == nil {
		t.Fatalf("expected Promote to refuse writing drop-in when HostKey file is missing")
	}
	if _, err := os.Stat(missingDropin); !os.IsNotExist(err) {
		t.Fatalf("expected no drop-in written when HostKey is missing")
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
		{alg: "ecdsa-sha2-nistp256", dryRun: false},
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
