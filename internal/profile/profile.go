package profile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

func BuiltinProfiles() map[string]CryptoProfile {
	return map[string]CryptoProfile{
		"pq-hybrid-2026": {
			Name:        "pq-hybrid-2026",
			Version:     1,
			Description: "Evicts RSA, AES-128, and CBC; requires PQ-hybrid KEX and 256-bit AEAD/HMAC.",
			Banned:      []string{"rsa*", "rs256", "rs384", "rs512", "ps256", "aes-128-*", "*-cbc", "fernet", "sha1", "md5", "ssh-rsa", "rsa-sha2-*"},
			Slots: map[string]SlotPolicy{
				"kex":           {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "sntrup761x25519-sha512"}},
				"sign.software": {Preferred: []string{"EdDSA"}, Allowed: []string{"EdDSA", "ES256", "HS256", "ML-DSA-65"}},
				"sign.hardware": {Preferred: []string{"ES256"}, Allowed: []string{"ES256", "EdDSA"}},
				"sign.tls":      {Preferred: []string{"ECDSA-P256"}, Allowed: []string{"ECDSA-P256", "ECDSA-P384"}},
				"sign.ssh":      {Preferred: []string{"ssh-ed25519"}, Allowed: []string{"ssh-ed25519", "ecdsa-sha2-nistp256"}},
				"aead":          {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm", "xchacha20-poly1305"}},
				"mac":           {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HMAC-SHA256"}},
				"tunnel":        {Preferred: []string{"wireguard-psk256"}, Allowed: []string{"wireguard-psk256"}},
				"backup":        {Preferred: []string{"age-x25519-pq"}, Allowed: []string{"age-x25519-pq", "age-x25519", "aes-256-gcm"}},
			},
		},
		"rsa-evict-2026": {
			Name:        "rsa-evict-2026",
			Version:     1,
			Description: "Immediate eviction of all RSA keys, certs, and RS256/PS256 signatures.",
			Banned:      []string{"rsa*", "rs256", "rs384", "rs512", "ps256", "ssh-rsa", "rsa-sha2-*"},
			Slots: map[string]SlotPolicy{
				"kex":           {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768", "x25519"}},
				"sign.software": {Preferred: []string{"EdDSA"}, Allowed: []string{"EdDSA", "ES256", "HS256"}},
				"sign.hardware": {Preferred: []string{"ES256"}, Allowed: []string{"ES256", "EdDSA"}},
				"sign.tls":      {Preferred: []string{"ECDSA-P256"}, Allowed: []string{"ECDSA-P256", "ECDSA-P384"}},
				"sign.ssh":      {Preferred: []string{"ssh-ed25519"}, Allowed: []string{"ssh-ed25519", "ecdsa-sha2-nistp256"}},
				"aead":          {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm", "xchacha20-poly1305"}},
				"mac":           {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HMAC-SHA256"}},
				"tunnel":        {Preferred: []string{"wireguard-psk256"}, Allowed: []string{"wireguard-psk256", "wireguard"}},
				"backup":        {Preferred: []string{"age-x25519"}, Allowed: []string{"age-x25519", "aes-256-gcm"}},
			},
		},
		"symmetric-lockdown": {
			Name:        "symmetric-lockdown",
			Version:     1,
			Description: "Emergency asymmetric break mode: forces 256-bit symmetric and PQ primitives everywhere possible.",
			Banned:      []string{"rsa*", "rs256", "ps256", "es256", "ecdsa*", "ed25519", "eddsa", "x25519", "aes-128-*", "*-cbc", "fernet"},
			Slots: map[string]SlotPolicy{
				"kex":           {Preferred: []string{"x25519mlkem768"}, Allowed: []string{"x25519mlkem768"}},
				"sign.software": {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "ML-DSA-65"}},
				"sign.hardware": {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65"}},
				"sign.tls":      {Preferred: []string{"ML-DSA-65"}, Allowed: []string{"ML-DSA-65"}},
				"sign.ssh":      {Preferred: []string{"ssh-ed25519"}, Allowed: []string{"ssh-ed25519"}},
				"aead":          {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm", "xchacha20-poly1305"}},
				"mac":           {Preferred: []string{"HS256"}, Allowed: []string{"HS256", "HMAC-SHA256"}},
				"tunnel":        {Preferred: []string{"wireguard-psk256"}, Allowed: []string{"wireguard-psk256"}},
				"backup":        {Preferred: []string{"aes-256-gcm"}, Allowed: []string{"aes-256-gcm"}},
			},
		},
	}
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

func (p CryptoProfile) IsBanned(alg string) bool {
	norm := strings.ToLower(strings.TrimSpace(alg))
	if norm == "" {
		return false
	}
	for _, pat := range p.Banned {
		matched, err := filepath.Match(strings.ToLower(pat), norm)
		if err == nil && matched {
			return true
		}
		if strings.HasSuffix(pat, "*") && strings.HasPrefix(norm, strings.ToLower(strings.TrimSuffix(pat, "*"))) {
			return true
		}
	}
	return false
}

func (p CryptoProfile) TargetForSlot(slot string) (string, bool) {
	sp, ok := p.Slots[slot]
	if !ok || len(sp.Preferred) == 0 {
		return "", false
	}
	return sp.Preferred[0], true
}

func (p CryptoProfile) IsCompliant(slot, alg string) bool {
	if p.IsBanned(alg) {
		return false
	}
	sp, ok := p.Slots[slot]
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
