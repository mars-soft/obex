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
	if !p.IsBanned("ECDSA-P256") || !p.IsBanned("ES256") || !p.IsBanned("ecdsa-sha2-nistp256") || !p.IsBanned("secp256r1") || !p.IsBanned("sha1") || !p.IsBanned("md5") {
		t.Fatalf("expected P-256 and weak hashes to be banned under pq-hybrid-2026")
	}
	if !p.IsBanned("EdDSA") || !p.IsBanned("ed25519") || !p.IsBanned("ssh-ed25519") || !p.IsBanned("x25519") || !p.IsBanned("dh-deprecated") || !p.IsBanned("ec-pairing") || !p.IsBanned("bls12-381") || !p.IsBanned("bn254") || !p.IsBanned("dsa") {
		t.Fatalf("expected Ed25519/X25519, DSA, deprecated DH, and EC pairing to be banned under pq-hybrid-2026")
	}
	if p.IsBanned("HS256") || p.IsBanned("ES384") || p.IsBanned("ECDSA-P384") || p.IsBanned("ecdsa-sha2-nistp384") || p.IsBanned("aes-256-gcm") || p.IsBanned("x25519mlkem768") || p.IsBanned("mlkem768x25519-sha256") || p.IsBanned("") {
		t.Fatalf("unexpected ban on compliant/empty alg")
	}
	if !p.IsCompliant("sign.software", "HS256") || !p.IsCompliant("sign.software", "ES384") || !p.IsCompliant("sign.software", "ML-DSA-65") || p.IsCompliant("sign.software", "EdDSA") || p.IsCompliant("sign.software", "RS256") || p.IsCompliant("sign.software", "ES256") {
		t.Fatalf("sign.software compliance mismatch")
	}
	if !p.IsCompliant("sign.ssh", "ecdsa-sha2-nistp384") || p.IsCompliant("sign.ssh", "ssh-ed25519") || p.IsCompliant("sign.ssh", "ecdsa-sha2-nistp256") {
		t.Fatalf("sign.ssh compliance mismatch")
	}
	if !p.IsCompliant("kex", "mlkem768x25519-sha256") || !p.IsCompliant("kex", "sntrup761x25519-sha512@openssh.com") || p.IsCompliant("kex", "dh-deprecated") || p.IsCompliant("kex", "ecdh-p256") {
		t.Fatalf("kex compliance mismatch")
	}
	if !p.IsCompliant("sign.tls", "ECDSA-P384") || p.IsCompliant("sign.tls", "ECDSA-P256") {
		t.Fatalf("sign.tls compliance mismatch")
	}
	if !p.IsCompliant("sign.tls.ca", "ECDSA-P384") || p.IsCompliant("sign.tls.ca", "ECDSA-P256") {
		t.Fatalf("sign.tls.ca compliance mismatch")
	}
	if !p.IsCompliant("hash", "sha-256") || p.IsCompliant("hash", "sha1") {
		t.Fatalf("hash compliance mismatch")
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
	if tgt, ok := p.TargetForSlot("sign.software"); !ok || tgt != "HS256" {
		t.Fatalf("sign.software target got (%q, %v)", tgt, ok)
	}
	if tgt, ok := p.TargetForSlot("sign.ssh"); !ok || tgt != "ecdsa-sha2-nistp384" {
		t.Fatalf("sign.ssh target got (%q, %v)", tgt, ok)
	}
	if tgt, ok := p.TargetForSlot("sign.tls.ca"); !ok || tgt != "ECDSA-P384" {
		t.Fatalf("sign.tls.ca target got (%q, %v)", tgt, ok)
	}
	if _, ok := p.TargetForSlot("missing-slot"); ok {
		t.Fatalf("expected missing slot to return false")
	}

	rsaEvict, err := Resolve("rsa-evict-2026")
	if err != nil {
		t.Fatalf("Resolve rsa-evict-2026: %v", err)
	}
	if !rsaEvict.IsBanned("ssh-rsa") || !rsaEvict.IsBanned("dsa") || !rsaEvict.IsBanned("dh-deprecated") || !rsaEvict.IsBanned("ec-pairing") || !rsaEvict.IsBanned("diffie-hellman-group1-sha1") || !rsaEvict.IsBanned("diffie-hellman-group14-sha1") || !rsaEvict.IsCompliant("sign.ssh", "ecdsa-sha2-nistp384") || rsaEvict.IsCompliant("sign.tls", "ECDSA-P256") {
		t.Fatalf("rsa-evict-2026 policy mismatch")
	}
	if rsaEvict.IsBanned("diffie-hellman-group14-sha256") || rsaEvict.IsBanned("diffie-hellman-group16-sha512") || rsaEvict.IsBanned("diffie-hellman-group18-sha512") {
		t.Fatalf("rsa-evict-2026 must not ban RFC 8268 MODP groups as deprecated group1")
	}

	lockdown, err := Resolve("symmetric-lockdown")
	if err != nil {
		t.Fatalf("Resolve symmetric-lockdown: %v", err)
	}
	if !lockdown.IsBanned("EdDSA") || !lockdown.IsBanned("ES256") || !lockdown.IsCompliant("sign.software", "HS256") {
		t.Fatalf("symmetric-lockdown should ban ECC/EdDSA and allow HS256")
	}
}

func TestPQCEvict2026AndHardenedLockdown(t *testing.T) {
	pqc, err := Resolve("pqc-evict-2026")
	if err != nil {
		t.Fatalf("Resolve pqc-evict-2026: %v", err)
	}
	lockdown, err := Resolve("symmetric-lockdown")
	if err != nil {
		t.Fatalf("Resolve symmetric-lockdown: %v", err)
	}

	mustBan := []string{
		"rsa-2048", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
		"ES256", "ES384", "ES512", "ecdsa-p256", "ed25519", "ed448", "EdDSA",
		"x25519", "x448", "p-256", "p-384", "p-521", "p256", "p384", "p521",
		"prime256v1", "secp256k1", "secp256r1", "secp384r1", "secp521r1", "curve25519",
		"ecdh-p256", "ssh-rsa", "rsa-sha2-256", "ssh-dss", "dsa-2048", "ssh-ed25519",
		"sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com",
		"age-x25519", "aes-128-gcm", "aes-256-cbc", "aes/256-cbc", "fernet", "sha1", "md5",
	}
	for _, prof := range []CryptoProfile{pqc, lockdown} {
		for _, alg := range mustBan {
			if !prof.IsBanned(alg) {
				t.Fatalf("%s must ban %q", prof.Name, alg)
			}
		}
		for _, okAlg := range []string{"x25519mlkem768", "age-x25519-pq", "ML-DSA-65", "ml-dsa-65-ssh", "HS256", "aes-256-gcm"} {
			if prof.IsBanned(okAlg) {
				t.Fatalf("%s must not ban %q", prof.Name, okAlg)
			}
		}
		if prof.IsCompliant("sign.ssh", "ssh-ed25519") {
			t.Fatalf("%s must reject ssh-ed25519 in sign.ssh", prof.Name)
		}
		if !prof.IsCompliant("sign.ssh", "ml-dsa-65-ssh") {
			t.Fatalf("%s must allow ml-dsa-65-ssh in sign.ssh", prof.Name)
		}
		if !prof.IsCompliant("sign.tls", "ML-DSA-65") || prof.IsCompliant("sign.tls", "ECDSA-P256") {
			t.Fatalf("%s sign.tls compliance mismatch", prof.Name)
		}
		if !prof.IsCompliant("aead", "aes-256-gcm") || !prof.IsCompliant("kex", "x25519mlkem768") {
			t.Fatalf("%s aead/kex compliance mismatch", prof.Name)
		}
		if !prof.IsCompliant("kex.tls", "secp384r1mlkem1024") || !prof.IsCompliant("kex.tls", "secp256r1mlkem768") {
			t.Fatalf("%s must allow hybrid PQ TLS KEX curves", prof.Name)
		}
	}

	if tgt, ok := pqc.TargetForSlot("sign.software"); !ok || tgt != "ML-DSA-65" {
		t.Fatalf("pqc-evict-2026 sign.software target got (%q, %v)", tgt, ok)
	}
	if !pqc.IsCompliant("sign.software", "ML-DSA-65") || !pqc.IsCompliant("sign.software", "HS256") {
		t.Fatalf("pqc-evict-2026 sign.software should allow ML-DSA-65 and HS256")
	}
	if !pqc.IsCompliant("sign.hardware", "ML-DSA-65") || !pqc.IsCompliant("sign.hardware", "HS256") {
		t.Fatalf("pqc-evict-2026 sign.hardware should allow ML-DSA-65 and HS256")
	}
	if !pqc.IsCompliant("kex", "mlkem768x25519-sha256") || !pqc.IsCompliant("kex", "sntrup761x25519-sha512") || !pqc.IsCompliant("kex", "sntrup761x25519-sha512@openssh.com") {
		t.Fatalf("pqc-evict-2026 kex should allow hybrid PQ KEX variants")
	}
	if !lockdown.IsCompliant("kex", "mlkem768x25519-sha256") || !lockdown.IsCompliant("kex", "sntrup761x25519-sha512@openssh.com") {
		t.Fatalf("symmetric-lockdown kex should allow OpenSSH hybrid PQ KEX variants")
	}
	if !pqc.IsCompliant("backup", "age-x25519-pq") || !pqc.IsCompliant("backup", "aes-256-gcm") || pqc.IsCompliant("backup", "age-x25519") {
		t.Fatalf("pqc-evict-2026 backup compliance mismatch")
	}
	if tgt, ok := lockdown.TargetForSlot("sign.software"); !ok || tgt != "HS256" {
		t.Fatalf("symmetric-lockdown sign.software target got (%q, %v)", tgt, ok)
	}
	if tgt, ok := lockdown.TargetForSlot("sign.hardware"); !ok || tgt != "ML-DSA-65" {
		t.Fatalf("symmetric-lockdown sign.hardware target got (%q, %v)", tgt, ok)
	}
	if !lockdown.IsCompliant("sign.hardware", "ML-DSA-65") || !lockdown.IsCompliant("sign.hardware", "HS256") {
		t.Fatalf("symmetric-lockdown sign.hardware should allow ML-DSA-65 and HS256")
	}
}

func TestMatchAlgPatternPathAgnostic(t *testing.T) {
	cases := []struct {
		pattern string
		value   string
		want    bool
	}{
		{pattern: "*-cbc", value: "aes-256-cbc", want: true},
		{pattern: "*-cbc", value: "aes/256-cbc", want: true},
		{pattern: "*-cbc", value: "tls/aes/128-cbc", want: true},
		{pattern: "rsa*", value: "rsa/2048", want: true},
		{pattern: "a[0-9]b", value: "a5b", want: false},
		{pattern: "a[0-9]b", value: "a[0-9]b", want: true},
		{pattern: "aes-?", value: "aes-1", want: false},
		{pattern: "aes-?", value: "aes-?", want: true},
		{pattern: `a\*b`, value: "a*b", want: false},
		{pattern: `a\*b`, value: `a\xyzb`, want: true},
		{pattern: "x25519", value: "x25519mlkem768", want: false},
		{pattern: "age-x25519", value: "age-x25519-pq", want: false},
		{pattern: "dsa*", value: "ml-dsa-65", want: false},
	}
	for _, tc := range cases {
		if got := matchAlgPattern(tc.pattern, tc.value); got != tc.want {
			t.Fatalf("matchAlgPattern(%q, %q) = %v, want %v", tc.pattern, tc.value, got, tc.want)
		}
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
