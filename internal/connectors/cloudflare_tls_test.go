package connectors

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/tlsprobe"
)

func startLoopbackPQServer(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestCloudflareConnectorPromotesAndVerifiesLivePQHandshake(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "test-cf-token")
	pqAddr := startLoopbackPQServer(t, []tls.CurveID{tls.X25519MLKEM768})

	var mu sync.Mutex
	settings := map[string]string{
		"min_tls_version":              "1.2",
		"tls_1_3":                      "on",
		"origin_post_quantum_encryption": "off",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-cf-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		key := parts[len(parts)-1]
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"value": settings[key]}})
			return
		}
		var body struct {
			Value string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		settings[key] = body.Value
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"value": body.Value}})
	}))
	defer srv.Close()

	conn := &CloudflareConnector{
		APIBase: srv.URL,
		Client:  srv.Client(),
		ProbeFn: func(ctx context.Context, _ string) (tlsprobe.Result, error) {
			d := &tls.Dialer{
				NetDialer: &net.Dialer{Timeout: 2 * time.Second},
				Config: &tls.Config{
					InsecureSkipVerify: true,
					MinVersion:         tls.VersionTLS13,
					CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
				},
			}
			c, err := d.DialContext(ctx, "tcp", pqAddr)
			if err != nil {
				return tlsprobe.Result{}, err
			}
			defer c.Close()
			st := c.(*tls.Conn).ConnectionState()
			name, isPQ := tlsprobe.CurveInfo(st.CurveID)
			return tlsprobe.Result{TLSVersion: st.Version, CurveID: st.CurveID, CurveName: name, IsTLS13: st.Version == tls.VersionTLS13, IsPQ: isPQ}, nil
		},
	}

	req := SwapRequest{
		Asset: inventory.Asset{
			ID:         "cf-1",
			Name:       "Cloudflare TLS · example.com",
			Slot:       "kex.tls",
			CurrentAlg: "tls-1.2",
			Metadata:   map[string]string{"zoneId": "zone123", "zoneName": "example.com"},
		},
		TargetAlg: "x25519mlkem768",
	}

	ctx := context.Background()
	staged, err := conn.Stage(ctx, req)
	if err != nil {
		t.Fatalf("stage failed: %v", err)
	}
	if err := conn.Verify(ctx, req, staged); err != nil {
		t.Fatalf("verify-stage failed: %v", err)
	}
	if _, err := conn.Promote(ctx, req, staged); err != nil {
		t.Fatalf("promote failed: %v", err)
	}
	if err := conn.Verify(ctx, req, staged); err != nil {
		t.Fatalf("verify-promote failed: %v", err)
	}
	if _, err := conn.Retire(ctx, req, staged); err != nil {
		t.Fatalf("retire failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if settings["min_tls_version"] != "1.3" || settings["tls_1_3"] != "on" || settings["origin_post_quantum_encryption"] != "preferred" {
		t.Fatalf("unexpected final settings: %+v", settings)
	}
}

func TestCloudflareConnectorRollsBackWhenEdgeNotPQ(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "test-cf-token")
	var mu sync.Mutex
	settings := map[string]string{
		"min_tls_version":                "1.2",
		"tls_1_3":                        "on",
		"origin_post_quantum_encryption": "off",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		key := parts[len(parts)-1]
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"value": settings[key]}})
			return
		}
		var body struct {
			Value string `json:"value"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		settings[key] = body.Value
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"value": body.Value}})
	}))
	defer srv.Close()

	conn := &CloudflareConnector{
		APIBase: srv.URL,
		Client:  srv.Client(),
		ProbeFn: func(_ context.Context, _ string) (tlsprobe.Result, error) {
			return tlsprobe.Result{TLSVersion: tls.VersionTLS13, CurveID: tls.X25519, CurveName: "x25519", IsTLS13: true, IsPQ: false}, nil
		},
	}
	req := SwapRequest{
		Asset: inventory.Asset{
			ID: "cf-2", Slot: "kex.tls", Metadata: map[string]string{"zoneId": "zone999", "zoneName": "classic.example"},
		},
		TargetAlg: "x25519mlkem768",
	}

	ctx := context.Background()
	staged, err := conn.Stage(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Promote(ctx, req, staged); err != nil {
		t.Fatal(err)
	}
	if err := conn.Verify(ctx, req, staged); err == nil {
		t.Fatal("expected verify-promote to fail when edge only negotiates classical x25519")
	}
	if err := conn.Rollback(ctx, req, staged); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if settings["min_tls_version"] != "1.2" || settings["origin_post_quantum_encryption"] != "off" {
		t.Fatalf("expected rollback to restore prior settings, got %+v", settings)
	}
}
