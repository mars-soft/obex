package profile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuiltinProfilesResolveAndCompliance(t *testing.T) {
	p, err := Resolve("pq-hybrid-2026")
	if err != nil {
		t.Fatalf("Resolve pq-hybrid-2026: %v", err)
	}
	if !p.IsBanned("RS256") || !p.IsBanned("rsa-2048") || !p.IsBanned("aes-128-gcm") || !p.IsBanned("aes-256-cbc") {
		t.Fatalf("expected legacy algorithms to be banned under pq-hybrid-2026")
	}
	if p.IsBanned("EdDSA") || p.IsBanned("aes-256-gcm") || p.IsBanned("") {
		t.Fatalf("unexpected ban on compliant/empty alg")
	}
	if !p.IsCompliant("sign.software", "EdDSA") || p.IsCompliant("sign.software", "RS256") {
		t.Fatalf("sign.software compliance mismatch")
	}
	if !p.IsCompliant("aead", "aes-256-gcm") || p.IsCompliant("aead", "aes-128-gcm") {
		t.Fatalf("aead compliance mismatch")
	}
	if !p.IsCompliant("unknown-slot", "custom-alg") {
		t.Fatalf("unknown non-banned slot should pass compliance")
	}
	if tgt, ok := p.TargetForSlot("kex"); !ok || tgt != "x25519mlkem768" {
		t.Fatalf("kex target got (%q, %v)", tgt, ok)
	}
	if _, ok := p.TargetForSlot("missing-slot"); ok {
		t.Fatalf("expected missing slot to return false")
	}

	rsaEvict, err := Resolve("rsa-evict-2026")
	if err != nil {
		t.Fatalf("Resolve rsa-evict-2026: %v", err)
	}
	if !rsaEvict.IsBanned("ssh-rsa") || !rsaEvict.IsCompliant("sign.ssh", "ssh-ed25519") {
		t.Fatalf("rsa-evict-2026 SSH policy mismatch")
	}

	lockdown, err := Resolve("symmetric-lockdown")
	if err != nil {
		t.Fatalf("Resolve symmetric-lockdown: %v", err)
	}
	if !lockdown.IsBanned("EdDSA") || !lockdown.IsBanned("ES256") || !lockdown.IsCompliant("sign.software", "HS256") {
		t.Fatalf("symmetric-lockdown should ban ECC/EdDSA and allow HS256")
	}
}

func TestResolveCustomProfileFile(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "custom.json")
	raw := `{"name":"custom-pq","version":1,"banned":["rsa*"],"slots":{"sign.software":{"preferred":["EdDSA"],"allowed":["EdDSA"]}}}`
	if err := os.WriteFile(validPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Resolve(validPath)
	if err != nil {
		t.Fatalf("Resolve custom file: %v", err)
	}
	if p.Name != "custom-pq" || !p.IsBanned("rsa-4096") || !p.IsCompliant("sign.software", "EdDSA") {
		t.Fatalf("unexpected custom profile behavior: %+v", p)
	}

	missingName := filepath.Join(dir, "noname.json")
	if err := os.WriteFile(missingName, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(missingName); err == nil {
		t.Fatalf("expected error for profile missing name")
	}
	if _, err := Resolve(filepath.Join(dir, "does-not-exist.json")); err == nil {
		t.Fatalf("expected error for missing profile path")
	}
}
