package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

type Result struct {
	Host        string
	HostPort    string
	TLSVersion  uint16
	CurveID     tls.CurveID
	CurveName   string
	IsTLS13     bool
	IsPQ        bool
	LeafAlg     string
	LeafSubject string
	LeafExpiry  string
	CAAlg       string
	CAIssuer    string
	CAExpiry    string
	CAChain     []string
}

func CurveInfo(id tls.CurveID) (string, bool) {
	switch id {
	case tls.X25519MLKEM768:
		return "x25519mlkem768", true
	case tls.SecP256r1MLKEM768:
		return "secp256r1mlkem768", true
	case tls.SecP384r1MLKEM1024:
		return "secp384r1mlkem1024", true
	case tls.X25519:
		return "x25519", false
	case tls.CurveP256:
		return "p256", false
	case tls.CurveP384:
		return "p384", false
	case tls.CurveP521:
		return "p521", false
	default:
		if id == 0 {
			return "", false
		}
		return fmt.Sprintf("curve-%d", uint16(id)), false
	}
}

func NormalizeHost(raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("obex: empty tls probe host")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", "", fmt.Errorf("obex: invalid tls probe url %q", raw)
		}
		s = u.Host
	} else if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.Trim(s, "[]")
		port = "443"
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", "", fmt.Errorf("obex: empty tls probe host")
	}
	return host, net.JoinHostPort(host, port), nil
}

func ProbeHost(ctx context.Context, host string) (Result, error) {
	return ProbeHostWithConfig(ctx, host, nil)
}

func ProbeHostWithConfig(ctx context.Context, target string, baseCfg *tls.Config) (Result, error) {
	serverName, addr, err := NormalizeHost(target)
	if err != nil {
		return Result{}, err
	}
	var cfg *tls.Config
	if baseCfg != nil {
		cfg = baseCfg.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if len(cfg.CurvePreferences) == 0 {
		cfg.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.SecP256r1MLKEM768,
			tls.X25519,
			tls.CurveP384,
			tls.CurveP256,
		}
	}
	if cfg.ServerName == "" && net.ParseIP(serverName) == nil {
		cfg.ServerName = serverName
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 4 * time.Second},
		Config:    cfg,
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()

	tc, ok := conn.(*tls.Conn)
	if !ok {
		return Result{}, fmt.Errorf("obex: unexpected non-tls connection")
	}
	state := tc.ConnectionState()
	name, isPQ := CurveInfo(state.CurveID)
	res := Result{
		Host:       serverName,
		HostPort:   addr,
		TLSVersion: state.Version,
		CurveID:    state.CurveID,
		CurveName:  name,
		IsTLS13:    state.Version == tls.VersionTLS13,
		IsPQ:       isPQ,
	}

	chain := state.PeerCertificates
	if len(state.VerifiedChains) > 0 && len(state.VerifiedChains[0]) > 0 {
		chain = state.VerifiedChains[0]
	}
	if len(chain) > 0 {
		leaf := chain[0]
		res.LeafAlg = CertPublicKeyAlg(leaf)
		res.LeafSubject = CertDisplayName(leaf)
		res.LeafExpiry = leaf.NotAfter.UTC().Format("2006-01-02")
	}
	if len(chain) > 1 {
		caCerts := chain[1:]
		caAlg, worst := weakestCACert(caCerts)
		res.CAAlg = caAlg
		res.CAIssuer = CertDisplayName(worst)
		res.CAExpiry = worst.NotAfter.UTC().Format("2006-01-02")
		res.CAChain = make([]string, 0, len(caCerts))
		for _, c := range caCerts {
			res.CAChain = append(res.CAChain, fmt.Sprintf("%s (%s)", CertDisplayName(c), CertPublicKeyAlg(c)))
		}
	}
	return res, nil
}

func CertPublicKeyAlg(cert *x509.Certificate) string {
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return "ECDSA-P256"
		case elliptic.P384():
			return "ECDSA-P384"
		case elliptic.P521():
			return "ECDSA-P521"
		default:
			return "ECDSA-" + pub.Curve.Params().Name
		}
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", pub.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return strings.ToUpper(cert.PublicKeyAlgorithm.String())
	}
}

func CertDisplayName(cert *x509.Certificate) string {
	if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
		return cn
	}
	if len(cert.Subject.Organization) > 0 && strings.TrimSpace(cert.Subject.Organization[0]) != "" {
		return strings.TrimSpace(cert.Subject.Organization[0])
	}
	return "Unknown CA"
}

func weakestCACert(certs []*x509.Certificate) (string, *x509.Certificate) {
	worst := certs[0]
	worstAlg := CertPublicKeyAlg(worst)
	worstRank := caRiskRank(worstAlg)
	for _, c := range certs[1:] {
		alg := CertPublicKeyAlg(c)
		if r := caRiskRank(alg); r > worstRank {
			worst = c
			worstAlg = alg
			worstRank = r
		}
	}
	return worstAlg, worst
}

func caRiskRank(alg string) int {
	switch {
	case alg == "ECDSA-P256":
		return 100
	case strings.HasPrefix(alg, "RSA-"):
		return 80
	case alg == "Ed25519":
		return 60
	case alg == "ECDSA-P384":
		return 20
	case alg == "ECDSA-P521":
		return 10
	default:
		return 50
	}
}
