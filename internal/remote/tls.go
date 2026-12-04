package remote

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type PinnedTLS struct {
	Config      *tls.Config
	SPKIPinHex  string
	CertPEMPath string
}

type renewingCert struct {
	mu         sync.Mutex
	certPath   string
	keyPath    string
	hosts      []string
	cert       tls.Certificate
	notAfter   time.Time
	retryAfter time.Time
}

func (r *renewingCert) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Until(r.notAfter) < 30*24*time.Hour && time.Now().After(r.retryAfter) {
		renewed := false
		if priv, ok := r.cert.PrivateKey.(*ecdsa.PrivateKey); ok && priv.Curve == elliptic.P384() {
			if err := writeECDSACertAtomic(r.certPath, r.keyPath, priv, r.hosts, false); err == nil {
				if reloaded, err := tls.LoadX509KeyPair(r.certPath, r.keyPath); err == nil {
					if parsed, err := x509.ParseCertificate(reloaded.Certificate[0]); err == nil {
						r.cert = reloaded
						r.notAfter = parsed.NotAfter
						renewed = true
					}
				}
			}
		}
		if !renewed {
			r.retryAfter = time.Now().Add(5 * time.Minute)
		}
	}
	c := r.cert
	return &c, nil
}

func LoadOrCreatePinnedTLS(stateDir string, hosts []string) (*PinnedTLS, error) {
	certPath := filepath.Join(stateDir, "remote-tls.crt")
	keyPath := filepath.Join(stateDir, "remote-tls.key")

	needNewKey := false
	if _, err := os.Stat(certPath); os.IsNotExist(err) {
		needNewKey = true
	} else if existing, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if priv, ok := existing.PrivateKey.(*ecdsa.PrivateKey); !ok || priv.Curve != elliptic.P384() {
			needNewKey = true
		}
	} else {
		needNewKey = true
	}

	if needNewKey {
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := writeECDSACertAtomic(certPath, keyPath, priv, hosts, true); err != nil {
			return nil, err
		}
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	if time.Until(leaf.NotAfter) < 30*24*time.Hour {
		if priv, ok := cert.PrivateKey.(*ecdsa.PrivateKey); ok && priv.Curve == elliptic.P384() {
			if err := writeECDSACertAtomic(certPath, keyPath, priv, hosts, false); err != nil {
				return nil, err
			}
			if reloaded, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
				cert = reloaded
				if parsed, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
					leaf = parsed
				}
			}
		}
	}
	pin := SPKIPin(leaf)
	holder := &renewingCert{
		certPath: certPath,
		keyPath:  keyPath,
		hosts:    append([]string(nil), hosts...),
		cert:     cert,
		notAfter: leaf.NotAfter,
	}

	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		GetCertificate:   holder.getCertificate,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	return &PinnedTLS{
		Config:      tlsCfg,
		SPKIPinHex:  pin,
		CertPEMPath: certPath,
	}, nil
}

const TLSChannelBindingLabel = "EXPORTER-obex-channel-v1"

func ExportTLSChannelBinding(cs *tls.ConnectionState) (string, error) {
	if cs == nil {
		return "", nil
	}
	raw, err := cs.ExportKeyingMaterial(TLSChannelBindingLabel, nil, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func PinnedClientTLSConfig(expectedPinHex string) *tls.Config {
	wantPin := strings.ToLower(strings.TrimSpace(expectedPinHex))
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
				return fmt.Errorf("obex: PQ TLS 1.3 X25519MLKEM768 required, got version=%x curve=%s", cs.Version, cs.CurveID)
			}
			return nil
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("obex: server presented no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			actual := SPKIPin(cert)
			if wantPin == "" || subtle.ConstantTimeCompare([]byte(actual), []byte(wantPin)) != 1 {
				return fmt.Errorf("obex: server SPKI pin mismatch: got %s want %s", actual, wantPin)
			}
			return nil
		},
	}
}

func writeECDSACertAtomic(certPath, keyPath string, priv *ecdsa.PrivateKey, hosts []string, writeKey bool) error {
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "obex-direct-node"},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	if len(tmpl.IPAddresses) == 0 {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"))
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	if writeKey {
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return err
		}
		if err := atomicWriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
			return err
		}
	}
	return atomicWriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".obex-tls-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
