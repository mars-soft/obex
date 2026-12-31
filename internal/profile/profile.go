package profile

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type SlotPolicy struct {
	Preferred []string `json:"preferred"`
	Allowed   []string `json:"allowed"`
}

type CryptoProfile struct {
	Name        string                `json:"name"`
	Version     int                   `json:"version"`
	Description string                `json:"description"`
	Banned      []string              `json:"banned"`
	Slots       map[string]SlotPolicy `json:"slots"`
}

func dec2026ImmediateBanned() []string {
	return []string{
		"ssh-dss", "dsa*",
		"dh-deprecated*", "dh-group22", "dh-group23", "dh-group24",
		"diffie-hellman-group1-*", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
		"modp1024", "modp1536", "modp1024s160", "modp2048s224", "modp2048s256", "rfc5114*",
		"ec-pairing*", "pairing*", "bls12-381", "bls12_381", "bn254", "bn256", "alt_bn128", "groth16", "kzg*",
	}
}

func pqcEvictBanned() []string {
	base := []string{
		"rsa*", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512",
		"es256", "es384", "es512", "ecdsa*", "ed25519", "ed448", "eddsa",
		"x25519", "x448", "p-256", "p-384", "p-521", "p256", "p384", "p521",
		"prime256v1", "secp256r1", "secp256k1", "secp384r1", "secp521r1", "curve25519*", "ecdh*",
		"ssh-rsa", "rsa-sha2-*", "ssh-ed25519", "sk-ssh-ed25519*",
		"ecdsa-sha2-*", "sk-ecdsa-sha2-*",
		"age-x25519", "aes-128-*", "*-cbc", "*-ecb", "des*", "3des*", "rc4*", "fernet", "sha1", "sha-1", "md5",
	}
	return append(base, dec2026ImmediateBanned()...)
}

func BuiltinProfiles() map[string]CryptoProfile {
	immediate := dec2026ImmediateBanned()
	pqHybridBanned := append([]string{
		"rsa*", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "ssh-rsa", "rsa-sha2-*",
		"ecdsa-p256", "ecdsa-256", "es256", "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256*",
		"secp256r1", "secp256k1", "prime256v1", "p-256", "p256", "ecdh-p256", "ecdh-sha2-nistp256",
		"ed25519", "ed448", "eddsa", "ssh-ed25519", "sk-ssh-ed25519*",
		"x25519", "x448", "curve25519*", "age-x25519",
		"aes-128-*", "*-cbc", "*-ecb", "des*", "3des*", "rc4*", "fernet", "sha1", "sha-1", "md5",
	}, immediate...)
	rsaEvictBanned := append([]string{
		"rsa*", "rs256", "rs384", "rs512", "ps256", "ps384", "ps512", "ssh-rsa", "rsa-sha2-*",
	}, immediate...)
	return map[string]CryptoProfile{
		"pq-hybrid-2026": {
			Name:        "pq-hybrid-2026",
			Version:     3,
			Description: "Evicts RSA, DSA, deprecated DH, EC pairing, P-256, Ed25519/X25519, AES-128, CBC, and weak hashes; allows CNSA 1.0 P-384/P-521, 256-bit symmetric, PQ-hybrid KEX, and ML-DSA.",
			Banned:      pqHybridBanned,
			Slots: map[string]SlotPolicy{
				"kex":           {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}},
				"kex.tls":       {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "secp384r1mlkem1024", "secp256r1mlkem768"}},
				"sign.software": {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "ML-DSA-65", "ML-DSA-87", "ES384", "ES512"}},
				"sign.hardware": {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "ML-DSA-65", "ML-DSA-87", "ES384", "ES512"}},
				"sign.tls":      {Preferred: []string{"ECDSA-P384"}, Allowed: []string{"ECDSA-P384", "ECDSA-P521", "ML-DSA-65", "ML-DSA-87"}},
				"sign.tls.ca":   {Preferred: []string{"ECDSA-P384"}, Allowed: []string{"ECDSA-P384", "ECDSA-P521", "ML-DSA-65", "ML-DSA-87"}},
				"sign.ssh":      {Preferred: []string{"ecdsa-sha2-nistp384"}, Allowed: []string{"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ml-dsa-65-ssh"}},
				"aead":          {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"}},
				"hash":          {Preferred: []string{"sha-256"}, Allowed: []string{"sha-256", "sha-384", "sha-512", "blake2b-256", "blake3"}},
				"mac":           {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "HMAC-SHA256"}},
				"tunnel":        {Preferred: []string{"wireguard-psk256"}, Allowed: []string{"wireguard-psk256"}},
				"backup":        {Preferred: []string{"age-x25519-pq"}, Allowed: []string{"age-x25519-pq", "aes-256-gcm"}},
			},
		},
		"rsa-evict-2026": {
			Name:        "rsa-evict-2026",
			Version:     3,
			Description: "Immediate eviction of RSA, DSA, deprecated DH, and EC pairing-based crypto; migrates TLS and SSH to CNSA 1.0 P-384.",
			Banned:      rsaEvictBanned,
			Slots: map[string]SlotPolicy{
				"kex":           {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "x25519"}},
				"kex.tls":       {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "secp384r1mlkem1024", "secp256r1mlkem768", "x25519"}},
				"sign.software": {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "ML-DSA-65", "ML-DSA-87", "EdDSA", "ES384", "ES512"}},
				"sign.hardware": {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "ML-DSA-65", "ML-DSA-87", "ES384", "ES512", "EdDSA"}},
				"sign.tls":      {Preferred: []string{"ECDSA-P384"}, Allowed: []string{"ECDSA-P384", "ECDSA-P521", "ML-DSA-65", "ML-DSA-87"}},
				"sign.tls.ca":   {Preferred: []string{"ECDSA-P384"}, Allowed: []string{"ECDSA-P384", "ECDSA-P521", "ML-DSA-65", "ML-DSA-87"}},
				"sign.ssh":      {Preferred: []string{"ecdsa-sha2-nistp384"}, Allowed: []string{"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed25519", "sk-ssh-ed25519@openssh.com"}},
				"aead":          {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"}},
				"hash":          {Preferred: []string{"sha-256"}, Allowed: []string{"sha-256", "sha-384", "sha-512", "blake2b-256", "blake3"}},
				"mac":           {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "HMAC-SHA256"}},
				"tunnel":        {Preferred: []string{"wireguard-psk256"}, Allowed: []string{"wireguard-psk256", "wireguard"}},
				"backup":        {Preferred: []string{"age-x25519-pq"}, Allowed: []string{"age-x25519-pq", "age-x25519", "aes-256-gcm"}},
			},
		},
		"pqc-evict-2026": {
			Name:        "pqc-evict-2026",
			Version:     3,
			Description: "Immediate RSA + ECC eviction: bans RSA, ECDSA, Ed25519, and classical X25519; requires ML-DSA-65, HS256, AES-256-GCM, and X25519MLKEM768.",
			Banned:      pqcEvictBanned(),
			Slots: map[string]SlotPolicy{
				"kex":           {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}},
				"kex.tls":       {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "secp384r1mlkem1024", "secp256r1mlkem768"}},
				"sign.software": {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65", "ML-DSA-87", "HS256", "HS384", "HS512"}},
				"sign.hardware": {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65", "ML-DSA-87", "HS256", "HS384", "HS512"}},
				"sign.tls":      {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65", "ML-DSA-87"}},
				"sign.tls.ca":   {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65", "ML-DSA-87"}},
				"sign.ssh":      {Preferred: []string{"ml-dsa-65-ssh"}, Allowed: []string{"ml-dsa-65-ssh"}},
				"aead":          {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"}},
				"hash":          {Preferred: []string{"sha-256"}, Allowed: []string{"sha-256", "sha-384", "sha-512", "blake2b-256", "blake3"}},
				"mac":           {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "HMAC-SHA256"}},
				"tunnel":        {Preferred: []string{"wireguard-psk256"}, Allowed: []string{"wireguard-psk256"}},
				"backup":        {Preferred: []string{"age-x25519-pq"}, Allowed: []string{"age-x25519-pq", "aes-256-gcm"}},
			},
		},
		"symmetric-lockdown": {
			Name:        "symmetric-lockdown",
			Version:     3,
			Description: "Emergency asymmetric break mode: forces 256-bit symmetric and PQ primitives everywhere possible.",
			Banned:      pqcEvictBanned(),
			Slots: map[string]SlotPolicy{
				"kex":           {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}},
				"kex.tls":       {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "secp384r1mlkem1024", "secp256r1mlkem768"}},
				"sign.software": {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "ML-DSA-65", "ML-DSA-87"}},
				"sign.hardware": {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65", "ML-DSA-87", "HS256", "HS384", "HS512"}},
				"sign.tls":      {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65", "ML-DSA-87"}},
				"sign.tls.ca":   {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65", "ML-DSA-87"}},
				"sign.ssh":      {Preferred: []string{"ml-dsa-65-ssh"}, Allowed: []string{"ml-dsa-65-ssh"}},
				"aead":          {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"}},
				"hash":          {Preferred: []string{"sha-256"}, Allowed: []string{"sha-256", "sha-384", "sha-512", "blake2b-256", "blake3"}},
				"mac":           {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HS384", "HS512", "HMAC-SHA256"}},
				"tunnel":        {Preferred: []string{"wireguard-psk256"}, Allowed: []string{"wireguard-psk256"}},
				"backup":        {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm"}},
			},
		},
	}
}

func ResolveBuiltin(name string) (CryptoProfile, error) {
	builtins := BuiltinProfiles()
	if p, ok := builtins[strings.TrimSpace(name)]; ok {
		return p, nil
	}
	return CryptoProfile{}, fmt.Errorf("obex: unknown built-in profile %q", name)
}

func Resolve(nameOrPath string) (CryptoProfile, error) {
	builtins := BuiltinProfiles()
	if p, ok := builtins[nameOrPath]; ok {
		return p, nil
	}
	raw, err := os.ReadFile(nameOrPath)
	if err != nil {
		return CryptoProfile{}, fmt.Errorf("obex: unknown profile %q", nameOrPath)
	}
	var p CryptoProfile
	if err := json.Unmarshal(raw, &p); err != nil {
		return CryptoProfile{}, err
	}
	if p.Name == "" {
		return CryptoProfile{}, fmt.Errorf("obex: profile file missing name")
	}
	return p, nil
}

func matchAlgPattern(pattern, value string) bool {
	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0
	for vi < len(value) {
		if pi < len(pattern) && pattern[pi] == value[vi] {
			pi++
			vi++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = vi
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			vi = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func (p CryptoProfile) IsBanned(alg string) bool {
	norm := strings.ToLower(strings.TrimSpace(alg))
	if norm == "" {
		return false
	}
	for _, pat := range p.Banned {
		if matchAlgPattern(strings.ToLower(strings.TrimSpace(pat)), norm) {
			return true
		}
	}
	return false
}

func (p CryptoProfile) lookupSlot(slot string) (SlotPolicy, bool) {
	if sp, ok := p.Slots[slot]; ok {
		return sp, true
	}
	if dot := strings.IndexByte(slot, '.'); dot > 0 {
		if sp, ok := p.Slots[slot[:dot]]; ok {
			return sp, true
		}
	}
	return SlotPolicy{}, false
}

func (p CryptoProfile) TargetForSlot(slot string) (string, bool) {
	sp, ok := p.lookupSlot(slot)
	if !ok || len(sp.Preferred) == 0 {
		return "", false
	}
	return sp.Preferred[0], true
}

func (p CryptoProfile) IsCompliant(slot, alg string) bool {
	if p.IsBanned(alg) {
		return false
	}
	sp, ok := p.lookupSlot(slot)
	if !ok {
		return true
	}
	norm := strings.ToLower(strings.TrimSpace(alg))
	for _, a := range sp.Allowed {
		if strings.ToLower(a) == norm {
			return true
		}
	}
	return false
}
