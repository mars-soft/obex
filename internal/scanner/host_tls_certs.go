package scanner

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

const (
	maxHostTLSCertFiles = 32
	maxHostTLSCertBytes = 128 * 1024
	maxPEMBlocksPerCert = 32
)

var defaultHostCertGlobs = []string{
	"/etc/postgresql-tls/*.crt",
	"/etc/nginx/ssl/*.pem",
	"/etc/tls/*.pem",
	"/etc/tls/*.crt",
}

func InspectPEMCertAlg(pemRaw string) (string, bool) {
	if len(pemRaw) > maxHostTLSCertBytes {
		pemRaw = pemRaw[:maxHostTLSCertBytes]
	}
	rest := []byte(pemRaw)
	weakestAlg := ""
	weakestRank := 999
	for blocks := 0; len(rest) > 0 && blocks < maxPEMBlocksPerCert; blocks++ {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		alg, rank := certPublicKeyAlgAndRank(cert)
		if alg != "" && rank < weakestRank {
			weakestRank = rank
			weakestAlg = alg
		}
	}
	if weakestAlg == "" {
		return "", false
	}
	return weakestAlg, true
}

func certPublicKeyAlgAndRank(cert *x509.Certificate) (string, int) {
	if cert.PublicKeyAlgorithm == x509.DSA {
		return "DSA", 5
	}
	switch pub := cert.PublicKey.(type) {
	case *dsa.PublicKey:
		return "DSA", 5
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		switch {
		case bits < 2048:
			return fmt.Sprintf("RSA-%d", bits), 8
		case bits == 2048:
			return "RSA-2048", 10
		default:
			return fmt.Sprintf("RSA-%d", bits), 20
		}
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P224():
			return "ECDSA-P224", 15
		case elliptic.P256():
			return "ECDSA-P256", 30
		case elliptic.P384():
			return "ECDSA-P384", 60
		case elliptic.P521():
			return "ECDSA-P521", 70
		default:
			return "ECDSA", 25
		}
	case ed25519.PublicKey:
		return "Ed25519", 40
	default:
		return "unknown-cert", 25
	}
}

func isCertCAFilename(base string) bool {
	stem := strings.TrimSuffix(strings.ToLower(base), strings.ToLower(filepath.Ext(base)))
	for _, tok := range splitAlphaNumTokens(stem) {
		if tok == "ca" || tok == "rootca" || tok == "cacert" || tok == "cabundle" {
			return true
		}
	}
	return false
}

func splitAlphaNumTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

func hasToken(s, want string) bool {
	for _, tok := range splitAlphaNumTokens(s) {
		if tok == want {
			return true
		}
	}
	return false
}

func scanHostServiceTLSCerts(host string, now time.Time) []inventory.Asset {
	globs := append([]string(nil), defaultHostCertGlobs...)
	if extra := strings.TrimSpace(os.Getenv("OBEX_TLS_CERT_GLOBS")); extra != "" {
		for _, part := range strings.FieldsFunc(extra, func(r rune) bool { return r == ':' || r == ',' }) {
			if g := strings.TrimSpace(part); g != "" {
				globs = append(globs, g)
			}
		}
	}
	return scanHostServiceTLSCertsFromGlobs(globs, host, now)
}

func scanHostServiceTLSCertsFromGlobs(globs []string, host string, now time.Time) []inventory.Asset {
	canon := canonicalHost(host)
	seen := map[string]bool{}
	var paths []string
	for _, g := range globs {
		matches, err := filepath.Glob(g)
		if err != nil {
			continue
		}
		for _, p := range matches {
			low := strings.ToLower(filepath.Base(p))
			if strings.Contains(low, "key") || strings.Contains(low, "priv") || strings.Contains(low, "secret") || strings.Contains(low, ".bak") || seen[p] {
				continue
			}
			seen[p] = true
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	if len(paths) > maxHostTLSCertFiles {
		paths = paths[:maxHostTLSCertFiles]
	}

	var out []inventory.Asset
	for _, p := range paths {
		raw, err := readFileNoFollow(p, maxHostTLSCertBytes)
		if err != nil {
			continue
		}
		alg, ok := InspectPEMCertAlg(string(raw))
		clear(raw)
		if !ok {
			continue
		}
		base := filepath.Base(p)
		parent := filepath.Base(filepath.Dir(p))
		slot := "sign.tls"
		role := "TLS cert"
		impact := "Rotate service TLS certificate and private key to CNSA 1.0 ECDSA P-384 (or ML-DSA when supported)."
		if isCertCAFilename(base) {
			slot = "sign.tls.ca"
			role = "TLS CA bundle"
			impact = "Rotate internal CA bundle to CNSA 1.0 ECDSA P-384 (dual-CA stage, reload services, then prune legacy CA)."
		}
		label := fmt.Sprintf("Host %s · %s/%s", role, parent, base)
		out = append(out, inventory.Asset{
			ID:         assetID("host-tls-cert", canon, p),
			Name:       label,
			Scope:      "host:" + canon,
			Location:   p,
			Slot:       slot,
			CurrentAlg: alg,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  "tls-probe",
			Metadata: map[string]string{
				"host":     host,
				"absPath":  p,
				"kind":     "key",
				"issuer":   "Self-hosted",
				"rotation": "guided",
				"label":    label,
				"purpose":  fmt.Sprintf("Local service %s at %s (%s)", role, p, alg),
				"usedBy":   parent,
				"impact":   impact,
				"tags":     fmt.Sprintf("machine:%s,tls,cert", canon),
			},
			LastScannedAt: now,
		})
	}
	return out
}
