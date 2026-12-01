package remote

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadOrCreatePinnedTLSRenewsWithoutChangingPin(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreatePinnedTLS(dir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	certPath := filepath.Join(dir, "remote-tls.crt")
	keyPath := filepath.Join(dir, "remote-tls.key")
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load pair: %v", err)
	}
	priv := pair.PrivateKey.(*ecdsa.PrivateKey)

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "obex-direct-node"},
		NotBefore:    time.Now().Add(-360 * 24 * time.Hour),
		NotAfter:     time.Now().Add(2 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create expiring cert: %v", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write expiring cert: %v", err)
	}

	renewed, err := LoadOrCreatePinnedTLS(dir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("renewed load: %v", err)
	}
	if renewed.SPKIPinHex != first.SPKIPinHex {
		t.Fatalf("expected identical SPKI pin after renewal: got %s want %s", renewed.SPKIPinHex, first.SPKIPinHex)
	}
	if len(renewed.Config.Certificates) != 0 {
		t.Fatalf("expected empty static Certificates so GetCertificate serves IP handshakes")
	}
	served, err := renewed.Config.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate without SNI: %v", err)
	}
	leaf, err := x509.ParseCertificate(served.Certificate[0])
	if err != nil {
		t.Fatalf("parse renewed leaf: %v", err)
	}
	if time.Until(leaf.NotAfter) < 300*24*time.Hour {
		t.Fatalf("expected renewed cert validity >300d, got %v", time.Until(leaf.NotAfter))
	}
}
