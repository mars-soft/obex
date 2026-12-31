package scanner

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

func mustSelfSignedCertPEM(t *testing.T, kind string) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "db.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	var der []byte
	var err error
	switch kind {
	case "rsa1024":
		k, e := rsa.GenerateKey(rand.Reader, 1024)
		if e != nil {
			t.Fatal(e)
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	case "rsa2048":
		k, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			t.Fatal(e)
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	case "p224":
		k, e := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	case "p256":
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	case "p384":
		k, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	default:
		t.Fatalf("unknown cert kind %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestParseWireGuardShowAllAndIPLink(t *testing.T) {
	now := time.Now().UTC()
	raw := strings.Join([]string{
		"interface: wg0",
		"  public key: pub0=",
		"  private key: (hidden)",
		"  listening port: 51820",
		"",
		"peer: peerA=",
		"  preshared key: (hidden)",
		"  allowed ips: 10.10.0.1/32",
		"",
		"peer: peerB=",
		"  preshared key: (hidden)",
		"  allowed ips: 10.10.0.2/32",
		"",
		"interface: wg1",
		"  public key: pub1=",
		"  private key: (hidden)",
		"",
		"peer: peerC=",
		"  allowed ips: 10.10.1.1/32",
		"",
		"peer: peerD=",
		"  preshared key: (hidden)",
		"  allowed ips: 10.10.1.2/32",
		"",
		"interface: wg-empty",
		"  public key: pub2=",
		"  private key: (hidden)",
	}, "\n")

	assets := ParseWireGuardShowAll(raw, "box-a", now)
	if len(assets) != 3 {
		t.Fatalf("expected 3 wireguard interfaces including 0-peer wg-empty, got %d: %+v", len(assets), assets)
	}
	byIface := map[string]inventory.Asset{}
	for _, a := range assets {
		byIface[a.Metadata["interface"]] = a
	}
	if got := byIface["wg0"].CurrentAlg; got != "wireguard-psk256" {
		t.Fatalf("expected wg0 with all hidden PSKs to be wireguard-psk256, got %q", got)
	}
	if got := byIface["wg1"].CurrentAlg; got != "wireguard" {
		t.Fatalf("expected wg1 with peer missing PSK to be wireguard, got %q", got)
	}
	if got := byIface["wg-empty"].CurrentAlg; got != "wireguard" {
		t.Fatalf("expected 0-peer wg-empty to be wireguard, got %q", got)
	}

	ipRaw := "4: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/none\n"
	ipAssets := ParseIPLinkWireGuard(ipRaw, "box-a", now)
	if len(ipAssets) != 1 || ipAssets[0].CurrentAlg != "wireguard" || ipAssets[0].Metadata["interface"] != "wg0" {
		t.Fatalf("unexpected ParseIPLinkWireGuard output: %+v", ipAssets)
	}
}

func TestInspectPEMCertAlgRankingAndHostServiceCerts(t *testing.T) {
	rsa1024PEM := mustSelfSignedCertPEM(t, "rsa1024")
	rsa2048PEM := mustSelfSignedCertPEM(t, "rsa2048")
	p224PEM := mustSelfSignedCertPEM(t, "p224")
	p256PEM := mustSelfSignedCertPEM(t, "p256")
	p384PEM := mustSelfSignedCertPEM(t, "p384")

	if alg, ok := InspectPEMCertAlg(rsa2048PEM); !ok || alg != "RSA-2048" {
		t.Fatalf("expected RSA-2048, got (%q, %v)", alg, ok)
	}
	if alg, ok := InspectPEMCertAlg(p224PEM); !ok || alg != "ECDSA-P224" {
		t.Fatalf("expected ECDSA-P224, got (%q, %v)", alg, ok)
	}
	if alg, ok := InspectPEMCertAlg(p256PEM); !ok || alg != "ECDSA-P256" {
		t.Fatalf("expected ECDSA-P256, got (%q, %v)", alg, ok)
	}
	if alg, ok := InspectPEMCertAlg(p384PEM); !ok || alg != "ECDSA-P384" {
		t.Fatalf("expected ECDSA-P384, got (%q, %v)", alg, ok)
	}
	// Multi-cert bundles must report the weakest cert.
	if alg, ok := InspectPEMCertAlg(p384PEM + rsa2048PEM); !ok || alg != "RSA-2048" {
		t.Fatalf("expected P384+RSA2048 bundle to report RSA-2048, got (%q, %v)", alg, ok)
	}
	if alg, ok := InspectPEMCertAlg(rsa2048PEM + rsa1024PEM); !ok || alg != "RSA-1024" {
		t.Fatalf("expected RSA2048+RSA1024 bundle to report RSA-1024, got (%q, %v)", alg, ok)
	}
	if alg, ok := InspectPEMCertAlg(p256PEM + p224PEM); !ok || alg != "ECDSA-P224" {
		t.Fatalf("expected P256+P224 bundle to report ECDSA-P224, got (%q, %v)", alg, ok)
	}
	// DSA public key classification (rank 5 < all others).
	if alg, rank := certPublicKeyAlgAndRank(&x509.Certificate{PublicKeyAlgorithm: x509.DSA, PublicKey: &dsa.PublicKey{}}); alg != "DSA" || rank >= 8 {
		t.Fatalf("expected DSA rank < 8, got (%q, %d)", alg, rank)
	}

	dir := t.TempDir()
	svcDir := filepath.Join(dir, "postgres")
	if err := os.MkdirAll(svcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"postgres-ca.crt":      p384PEM,
		"postgres-replica.crt": rsa2048PEM, // contains "ca" in "replica" — must be sign.tls, NOT sign.tls.ca
		"localhost.crt":        p384PEM,    // contains "ca" in "local" — must be sign.tls, NOT sign.tls.ca
		"priv.pem":             rsa2048PEM, // must be skipped (*priv*)
		"server.key":           rsa2048PEM, // must be skipped (*key*)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(svcDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	assets := scanHostServiceTLSCertsFromGlobs([]string{filepath.Join(dir, "*", "*.crt"), filepath.Join(dir, "*", "*.pem")}, "db-a", time.Now().UTC())
	if len(assets) != 3 {
		t.Fatalf("expected 3 public host TLS certs (skipping priv/key), got %d: %+v", len(assets), assets)
	}
	byBase := map[string]inventory.Asset{}
	for _, a := range assets {
		byBase[filepath.Base(a.Location)] = a
	}
	if byBase["postgres-ca.crt"].Slot != "sign.tls.ca" || byBase["postgres-ca.crt"].CurrentAlg != "ECDSA-P384" {
		t.Fatalf("unexpected CA cert asset: %+v", byBase["postgres-ca.crt"])
	}
	if byBase["postgres-replica.crt"].Slot != "sign.tls" || byBase["postgres-replica.crt"].CurrentAlg != "RSA-2048" {
		t.Fatalf("postgres-replica.crt misclassified: %+v", byBase["postgres-replica.crt"])
	}
	if byBase["localhost.crt"].Slot != "sign.tls" || byBase["localhost.crt"].CurrentAlg != "ECDSA-P384" {
		t.Fatalf("localhost.crt misclassified: %+v", byBase["localhost.crt"])
	}
}

func TestDopplerTLSPEMDiscoveryAndOnePasswordCoverage(t *testing.T) {
	now := time.Now().UTC()
	names := []string{
		"DB_POSTGRES_CA_PEM",
		"DB_POSTGRES_CA_KEY_PEM",
		"DB_POSTGRES_PRIMARY_CERT_PEM",
		"DB_POSTGRES_PRIMARY_KEY_PEM",
		"APP_TLS_CERT_PEM",
		"APP_TLS_PRIVATE_KEY_PEM",
		"SAML_IDP_CERT_PEM", // non-TLS cert must stay sign.software
	}
	assets := ParseDopplerCryptoKeyNames("acme", "prd", names, now)
	if len(assets) != 7 {
		t.Fatalf("expected 7 Doppler assets, got %d: %+v", len(assets), assets)
	}

	p384PEM := mustSelfSignedCertPEM(t, "p384")
	publicCerts := map[string]string{
		"DB_POSTGRES_CA_PEM":           p384PEM,
		"DB_POSTGRES_PRIMARY_CERT_PEM": p384PEM,
		"APP_TLS_CERT_PEM":             p384PEM,
	}
	upgradeTLSPEMAssets(assets, func(envUpper string) (string, bool) {
		raw, ok := publicCerts[envUpper]
		if !ok {
			return "", false
		}
		return InspectPEMCertAlg(raw)
	})
	byName := map[string]inventory.Asset{}
	for _, a := range assets {
		byName[a.Name] = a
	}
	for _, tlsName := range []string{"DB_POSTGRES_CA_PEM", "DB_POSTGRES_CA_KEY_PEM", "DB_POSTGRES_PRIMARY_CERT_PEM", "DB_POSTGRES_PRIMARY_KEY_PEM", "APP_TLS_CERT_PEM", "APP_TLS_PRIVATE_KEY_PEM"} {
		a := byName[tlsName]
		if a.CurrentAlg != "ECDSA-P384" {
			t.Fatalf("expected %s to upgrade to ECDSA-P384, got %q", tlsName, a.CurrentAlg)
		}
		if !strings.Contains(a.Metadata["impact"], "CNSA 1.0 ECDSA-P384 active") {
			t.Fatalf("expected updated compliant impact on %s, got %q", tlsName, a.Metadata["impact"])
		}
	}
	if byName["DB_POSTGRES_CA_PEM"].Slot != "sign.tls.ca" || byName["DB_POSTGRES_CA_KEY_PEM"].Slot != "sign.tls.ca" {
		t.Fatalf("expected CA cert & CA key in sign.tls.ca slot")
	}
	if byName["SAML_IDP_CERT_PEM"].Slot != "sign.software" {
		t.Fatalf("expected non-TLS SAML_IDP_CERT_PEM to stay sign.software, got %q", byName["SAML_IDP_CERT_PEM"].Slot)
	}

	opRaw := []byte(`[
		{"id":"wg-psk","title":"WireGuard wg0 — Operator Tunnel & PSKs","category":"SECURE_NOTE","tags":["wireguard","psk"],"vault":{"name":"Ops"}},
		{"id":"wg-nopsk","title":"WireGuard Tunnel (No PSK)","category":"SECURE_NOTE","tags":[],"vault":{"name":"Ops"}},
		{"id":"wg-opskey","title":"WireGuard OpsKey Tunnel","category":"SECURE_NOTE","tags":[],"vault":{"name":"Ops"}},
		{"id":"wg-fly","title":"Fly.io WireGuard private key","category":"SECURE_NOTE","tags":["age-pq"],"vault":{"name":"Ops"}},
		{"id":"age-psk","title":"Prod Age Key","category":"SECURE_NOTE","tags":["psk"],"vault":{"name":"Ops"}},
		{"id":"pg-p384","title":"Database PostgreSQL TLS CA & Server Certs (P-384)","category":"SECURE_NOTE","tags":["postgres","tls","p384"],"vault":{"name":"Ops"}},
		{"id":"noise-1","title":"Local TLS Dev Setup","category":"SECURE_NOTE","tags":[],"vault":{"name":"Ops"}},
		{"id":"noise-2","title":"Redis TLS Cache","category":"SECURE_NOTE","tags":[],"vault":{"name":"Ops"}},
		{"id":"noise-3","title":"TLS Callback Secret","category":"SECURE_NOTE","tags":[],"vault":{"name":"Ops"}}
	]`)
	opAssets := ParseOnePasswordCryptoItems(opRaw, now)
	byID := map[string]inventory.Asset{}
	for _, a := range opAssets {
		byID[a.KeyID] = a
	}
	if byID["wg-psk"].CurrentAlg != "wireguard-psk256" || byID["wg-psk"].Metadata["rotation"] != "guided" {
		t.Fatalf("unexpected wg-psk: %+v", byID["wg-psk"])
	}
	if byID["wg-nopsk"].CurrentAlg != "wireguard" || byID["wg-nopsk"].Metadata["rotation"] != "guided" {
		t.Fatalf("expected negated No PSK title to stay wireguard/guided, got %+v", byID["wg-nopsk"])
	}
	if byID["wg-opskey"].CurrentAlg != "wireguard" {
		t.Fatalf("expected OpsKey not to falsely match psk, got %+v", byID["wg-opskey"])
	}
	if byID["wg-fly"].CurrentAlg != "wireguard" || byID["wg-fly"].Readiness != inventory.ReadinessVendorLocked {
		t.Fatalf("expected Fly.io WireGuard with age-pq tag not to cross-upgrade to wireguard-psk256 and stay vendor-locked, got %+v", byID["wg-fly"])
	}
	if byID["age-psk"].CurrentAlg != "age-x25519" {
		t.Fatalf("expected age key with psk tag not to cross-upgrade to age-x25519-pq, got %+v", byID["age-psk"])
	}
	if byID["pg-p384"].CurrentAlg != "ECDSA-P384" || byID["pg-p384"].Slot != "sign.tls" {
		t.Fatalf("unexpected pg-p384: %+v", byID["pg-p384"])
	}
	for _, noise := range []string{"noise-1", "noise-2", "noise-3"} {
		if _, exists := byID[noise]; exists {
			t.Fatalf("unrelated 1Password item %s must not be classified as TLS cert", noise)
		}
	}
}
