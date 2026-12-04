package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestProbeHostWithConfigExtractsLeafAndCAChainAlgorithms(t *testing.T) {
	runCase := func(name string, caCurve, leafCurve elliptic.Curve, wantCA, wantLeaf string) {
		t.Run(name, func(t *testing.T) {
			caPriv, err := ecdsa.GenerateKey(caCurve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			caTmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "Test " + name + " Root CA"},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
			}
			caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
			if err != nil {
				t.Fatal(err)
			}
			caCert, err := x509.ParseCertificate(caDER)
			if err != nil {
				t.Fatal(err)
			}

			leafPriv, err := ecdsa.GenerateKey(leafCurve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			leafTmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(2),
				Subject:               pkix.Name{CommonName: "127.0.0.1"},
				IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				KeyUsage:              x509.KeyUsageDigitalSignature,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true,
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafPriv.PublicKey, caPriv)
			if err != nil {
				t.Fatal(err)
			}

			srvCfg := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{leafDER, caDER},
					PrivateKey:  leafPriv,
				}},
			}
			ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}()

			pool := x509.NewCertPool()
			pool.AddCert(caCert)
			res, err := ProbeHostWithConfig(context.Background(), ln.Addr().String(), &tls.Config{RootCAs: pool})
			if err != nil {
				t.Fatalf("ProbeHostWithConfig: %v", err)
			}
			if res.LeafAlg != wantLeaf || res.CAAlg != wantCA || !res.IsPQ || res.CurveName != "x25519mlkem768" {
				t.Fatalf("unexpected probe result: %+v (want leaf=%s ca=%s)", res, wantLeaf, wantCA)
			}
		})
	}

	runCase("P256CA", elliptic.P256(), elliptic.P384(), "ECDSA-P256", "ECDSA-P384")
	runCase("P384CA", elliptic.P384(), elliptic.P384(), "ECDSA-P384", "ECDSA-P384")
}
