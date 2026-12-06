package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReplaceAllPrunesStaleAssetsAndPreservesRotationTimestamp(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rot := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	_, err = s.UpsertAssets([]Asset{
		{ID: "keep-1", Name: "Key 1", LastRotatedAt: &rot},
		{ID: "stale-2", Name: "Old Ghost"},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.ReplaceAll([]Asset{
		{ID: "keep-1", Name: "Key 1 updated"},
		{ID: "new-3", Name: "Key 3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Assets) != 2 {
		t.Fatalf("expected 2 assets after ReplaceAll pruning, got %d", len(snap.Assets))
	}
	for _, a := range snap.Assets {
		if a.ID == "stale-2" {
			t.Fatalf("stale asset was not pruned")
		}
		if a.ID == "keep-1" && (a.LastRotatedAt == nil || !a.LastRotatedAt.Equal(rot)) {
			t.Fatalf("expected LastRotatedAt preserved on keep-1, got %v", a.LastRotatedAt)
		}
	}

	if _, err := s.ReplaceAll([]Asset{{ID: "new-3", Name: "Key 3"}}); err != nil {
		t.Fatal(err)
	}
	reappeared, err := s.ReplaceAll([]Asset{{ID: "keep-1", Name: "Key 1 back"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(reappeared.Assets) != 1 || reappeared.Assets[0].LastRotatedAt == nil || !reappeared.Assets[0].LastRotatedAt.Equal(rot) {
		t.Fatalf("expected LastRotatedAt restored after transient disappearance, got %+v", reappeared.Assets)
	}
}

func TestAuditLedgerUsesHMACSHA256AndPersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	s1, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ledger-hmac.key")); err != nil {
		t.Fatalf("expected ledger-hmac.key to exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ledger-ed25519.key")); !os.IsNotExist(err) {
		t.Fatalf("unexpected legacy ledger-ed25519.key created")
	}
	if _, err := s1.AppendAudit(AuditEntry{Actor: "cli", Action: "scan", Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.AppendAudit(AuditEntry{Actor: "device:p1", Action: "swap", Status: "ok"}); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.VerifyAuditChain(); err != nil {
		t.Fatalf("VerifyAuditChain failed after reopen: %v", err)
	}

	auditPath := filepath.Join(dir, "audit.jsonl")
	raw, _ := os.ReadFile(auditPath)
	raw[len(raw)-5] ^= 0xff
	_ = os.WriteFile(auditPath, raw, 0o600)
	if err := s2.VerifyAuditChain(); err == nil {
		t.Fatalf("expected tampered HMAC audit chain to fail verification")
	}
}

func TestOpenArchivesLegacyEd25519LedgerAndPreservesTamperDetection(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ledger-ed25519.key"), []byte("legacy-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte(`{"seq":1,"prevHash":"genesis","entryHash":"old","signature":"old"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open legacy dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ledger-ed25519.key")); !os.IsNotExist(err) {
		t.Fatalf("expected legacy ledger-ed25519.key to be removed on upgrade")
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.ed25519.legacy.jsonl")); err != nil {
		t.Fatalf("expected legacy audit.jsonl archived to audit.ed25519.legacy.jsonl: %v", err)
	}
	if _, err := s.AppendAudit(AuditEntry{Actor: "cli", Action: "scan", Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAuditChain(); err != nil {
		t.Fatalf("expected fresh HMAC audit chain to verify after legacy archive: %v", err)
	}

	if err := os.Remove(filepath.Join(dir, "ledger-hmac.key")); err != nil {
		t.Fatal(err)
	}
	sTamper, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := sTamper.VerifyAuditChain(); err == nil {
		t.Fatalf("expected deleted ledger-hmac.key without legacy key to fail verification instead of wiping audit.jsonl")
	}
}

func TestAuditChainDetectsTailTruncationAndFileDeletion(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAuditChain(); err != nil {
		t.Fatalf("empty audit chain should verify: %v", err)
	}
	for _, act := range []string{"scan", "swap", "retire"} {
		if _, err := store.AppendAudit(AuditEntry{Actor: "cli", Action: act, Status: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.VerifyAuditChain(); err != nil {
		t.Fatalf("3-entry audit chain should verify: %v", err)
	}

	auditPath := filepath.Join(dir, "audit.jsonl")
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	if err := os.WriteFile(auditPath, []byte(strings.Join(lines[:2], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAuditChain(); err == nil {
		t.Fatal("expected tail-truncated audit.jsonl to fail VerifyAuditChain")
	}

	if err := os.WriteFile(auditPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAuditChain(); err != nil {
		t.Fatalf("restored audit chain should verify: %v", err)
	}

	if err := os.Remove(auditPath); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAuditChain(); err == nil {
		t.Fatal("expected deleted audit.jsonl to fail VerifyAuditChain when head checkpoint exists")
	}

	if err := os.WriteFile(auditPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	headPath := filepath.Join(dir, "ledger-head.json")
	headRaw, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(headPath); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAuditChain(); err == nil {
		t.Fatal("expected deleted ledger-head.json to fail VerifyAuditChain")
	}
	if err := os.WriteFile(headPath, headRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendAudit(AuditEntry{Actor: "cli", Action: "post-crash", Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headPath, headRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyAuditChain(); err != nil {
		t.Fatalf("expected crash-lagging head checkpoint with valid trailing HMAC entry to recover cleanly: %v", err)
	}
}
