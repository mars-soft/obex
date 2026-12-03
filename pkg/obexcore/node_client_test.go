package obexcore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/remote"
)

type capturedConnect struct {
	serverMac string
	tlsEkm    string
}

type captureStreamListener struct {
	mu            sync.Mutex
	acceptConnect bool
	connected     chan capturedConnect
	events        chan capturedEvent
	errors        chan capturedErr
}

type capturedEvent struct {
	id        string
	eventType string
	data      string
}

type capturedErr struct {
	fatal   bool
	message string
}

func newCaptureStreamListener() *captureStreamListener {
	return &captureStreamListener{
		acceptConnect: true,
		connected:     make(chan capturedConnect, 4),
		events:        make(chan capturedEvent, 16),
		errors:        make(chan capturedErr, 8),
	}
}

func (c *captureStreamListener) OnConnected(serverMac, tlsEkm string) bool {
	c.connected <- capturedConnect{serverMac: serverMac, tlsEkm: tlsEkm}
	return c.acceptConnect
}

func (c *captureStreamListener) OnEvent(id, eventType, data string) {
	c.events <- capturedEvent{id: id, eventType: eventType, data: data}
}

func (c *captureStreamListener) OnError(fatal bool, message string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.errors <- capturedErr{fatal: fatal, message: message}
}

func startPinnedTestServer(t *testing.T, handler http.Handler) (*httptest.Server, *remote.PinnedTLS) {
	t.Helper()
	pinned, err := remote.LoadOrCreatePinnedTLS(t.TempDir(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := pinned.Config.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := pinned.Config.Clone()
	tlsCfg.Certificates = []tls.Certificate{*cert}
	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = tlsCfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, pinned
}

func TestPinnedNodeRequestPQOnlyAndPinVerification(t *testing.T) {
	serverEkmCh := make(chan string, 2)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/echo", func(w http.ResponseWriter, r *http.Request) {
		ekm, _ := remote.ExportTLSChannelBinding(r.TLS)
		serverEkmCh <- ekm
		w.Header().Set("X-Obex-Next-Nonce", "nonce-next-123")
		w.Header().Set("X-Obex-Server-Mac", "mac-server-456")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"hdr":%q}`, r.Header.Get("X-Test-Hdr"))
	})

	ts, pinned := startPinnedTestServer(t, mux)

	classicalSrvPinned, err := remote.LoadOrCreatePinnedTLS(t.TempDir(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	classicalCert, err := classicalSrvPinned.Config.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	classicalTS := httptest.NewUnstartedServer(mux)
	classicalTS.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{*classicalCert},
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	classicalTS.StartTLS()
	defer classicalTS.Close()
	if _, err := PinnedNodeRequest("POST", classicalTS.URL+"/api/v1/echo", classicalSrvPinned.SPKIPinHex, `{}`, `{}`, 5000); err == nil {
		t.Fatal("expected VerifyConnection / CurvePreferences to reject classical X25519-only server")
	}

	classicalClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				CurvePreferences:   []tls.CurveID{tls.X25519},
			},
		},
	}
	if _, err := classicalClient.Get(ts.URL + "/api/v1/echo"); err == nil {
		t.Fatal("expected classical-only X25519 client to be rejected by X25519MLKEM768 server")
	}

	if _, err := PinnedNodeRequest("POST", ts.URL+"/api/v1/echo", strings.Repeat("0", 64), `{}`, `{}`, 5000); err == nil {
		t.Fatal("expected SPKI pin mismatch to fail")
	}

	raw, err := PinnedNodeRequest(
		"POST",
		ts.URL+"/api/v1/echo",
		strings.ToUpper(pinned.SPKIPinHex),
		`{"X-Test-Hdr":"hello-pq"}`,
		`{"k":"v"}`,
		5000,
	)
	if err != nil {
		t.Fatalf("PinnedNodeRequest failed: %v", err)
	}
	var res nodeResponse
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("expected 200, got %d", res.Status)
	}
	if res.Body != `{"hdr":"hello-pq"}` {
		t.Fatalf("unexpected body: %q", res.Body)
	}
	if res.NextNonce != "nonce-next-123" {
		t.Fatalf("unexpected nextNonce: %q", res.NextNonce)
	}
	if res.ServerMac != "mac-server-456" {
		t.Fatalf("unexpected serverMac: %q", res.ServerMac)
	}
	if res.TLSCurve != tls.X25519MLKEM768.String() {
		t.Fatalf("expected X25519MLKEM768, got %q", res.TLSCurve)
	}
	srvEkm := <-serverEkmCh
	if len(res.TLSEkm) != 64 || res.TLSEkm != srvEkm {
		t.Fatalf("expected matching 64-char TLS EKM, got client=%q server=%q", res.TLSEkm, srvEkm)
	}
}

func TestPinnedNodePairCompleteNoRawTokenAndEKMBound(t *testing.T) {
	dir := t.TempDir()
	store, err := inventory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := remote.OpenDeviceAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := remote.LoadOrCreatePinnedTLS(dir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	srv := remote.NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", pinned.SPKIPinHex)
	var wireBody string
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		wireBody = string(raw)
		r.Body = io.NopCloser(strings.NewReader(wireBody))
		srv.RemoteHandler().ServeHTTP(w, r)
	})
	cert, err := pinned.Config.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := pinned.Config.Clone()
	tlsCfg.Certificates = []tls.Certificate{*cert}
	ts := httptest.NewUnstartedServer(wrapped)
	ts.TLS = tlsCfg
	ts.StartTLS()
	defer ts.Close()

	_, token, err := auth.CreatePairingURI("127.0.0.1:9443", pinned.SPKIPinHex, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	rawResp, err := PinnedNodePairComplete(ts.URL+"/api/v1/pair/complete", pinned.SPKIPinHex, token, "dev-pair-1", "Pixel", "ES256+HS256", pubPEM, 5000)
	if err != nil {
		t.Fatalf("PinnedNodePairComplete failed: %v", err)
	}
	if strings.Contains(wireBody, token) {
		t.Fatalf("raw pairing token leaked on the wire: %s", wireBody)
	}
	if !strings.Contains(wireBody, `"tokenId"`) || !strings.Contains(wireBody, `"tokenProof"`) {
		t.Fatalf("expected tokenId and tokenProof on wire, got: %s", wireBody)
	}
	var res nodeResponse
	if err := json.Unmarshal([]byte(rawResp), &res); err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", res.Status, res.Body)
	}
	macKey := remote.DeriveDeviceMACKey(token, "dev-pair-1")
	wantAck := remote.ComputePairingAckMAC(macKey, "dev-pair-1", res.NextNonce, res.TLSEkm)
	if res.ServerMac != wantAck {
		t.Fatalf("pair ack MAC mismatch: got %q want %q", res.ServerMac, wantAck)
	}
}

func TestStartPinnedNodeStreamEventsFatalErrorsAndClose(t *testing.T) {
	closedCh := make(chan struct{}, 1)
	serverEkmCh := make(chan string, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Obex-Device") == "unauthorized" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"bad device"}`))
			return
		}
		if r.Header.Get("X-Obex-Device") == "stale-nonce" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"obex: invalid or expired challenge nonce"}`))
			return
		}
		ekm, _ := remote.ExportTLSChannelBinding(r.TLS)
		select {
		case serverEkmCh <- ekm:
		default:
		}
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Obex-Server-Mac", "stream-ack-mac")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, ": keepalive\r\n")
		_, _ = fmt.Fprint(w, "id: 7\r\nevent: state_sync\r\ndata: {\"a\":1}\r\ndata: {\"b\":2}\r\n\r\n")
		flusher.Flush()
		<-r.Context().Done()
		select {
		case closedCh <- struct{}{}:
		default:
		}
	})

	ts, pinned := startPinnedTestServer(t, mux)

	pinListener := newCaptureStreamListener()
	pinHandle := StartPinnedNodeStream(ts.URL+"/api/v1/stream", strings.Repeat("a", 64), `{}`, pinListener)
	defer pinHandle.Close()
	select {
	case e := <-pinListener.errors:
		if !e.fatal {
			t.Fatalf("expected fatal pin mismatch error, got fatal=false msg=%q", e.message)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for pin mismatch error")
	}

	unauthListener := newCaptureStreamListener()
	unauthHandle := StartPinnedNodeStream(ts.URL+"/api/v1/stream", pinned.SPKIPinHex, `{"X-Obex-Device":"unauthorized"}`, unauthListener)
	defer unauthHandle.Close()
	select {
	case e := <-unauthListener.errors:
		if !e.fatal || !strings.Contains(e.message, "401") {
			t.Fatalf("expected fatal 401 error, got %+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for 401 error")
	}

	staleListener := newCaptureStreamListener()
	staleHandle := StartPinnedNodeStream(ts.URL+"/api/v1/stream", pinned.SPKIPinHex, `{"X-Obex-Device":"stale-nonce"}`, staleListener)
	defer staleHandle.Close()
	select {
	case e := <-staleListener.errors:
		if e.fatal || !strings.Contains(strings.ToLower(e.message), "nonce") {
			t.Fatalf("expected non-fatal stale nonce error, got %+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stale nonce error")
	}

	rejectListener := newCaptureStreamListener()
	rejectListener.acceptConnect = false
	rejectHandle := StartPinnedNodeStream(ts.URL+"/api/v1/stream", pinned.SPKIPinHex, `{"X-Obex-Device":"phone-reject"}`, rejectListener)
	defer rejectHandle.Close()
	select {
	case c := <-rejectListener.connected:
		if len(c.tlsEkm) != 64 {
			t.Fatalf("expected 64-char EKM on rejectListener, got %q", c.tlsEkm)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for rejectListener OnConnected")
	}
	<-serverEkmCh
	select {
	case ev := <-rejectListener.events:
		t.Fatalf("OnEvent must NEVER fire when OnConnected returns false, got %+v", ev)
	case <-time.After(200 * time.Millisecond):
	}
	select {
	case <-closedCh:
	case <-time.After(time.Second):
	}

	listener := newCaptureStreamListener()
	handle := StartPinnedNodeStream(ts.URL+"/api/v1/stream", pinned.SPKIPinHex, `{"X-Obex-Device":"phone-1"}`, listener)

	select {
	case c := <-listener.connected:
		srvEkm := <-serverEkmCh
		if c.serverMac != "stream-ack-mac" || c.tlsEkm != srvEkm {
			t.Fatalf("unexpected OnConnected: got %+v want ekm=%q", c, srvEkm)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnConnected")
	}

	select {
	case ev := <-listener.events:
		if ev.id != "7" || ev.eventType != "state_sync" || ev.data != "{\"a\":1}\n{\"b\":2}" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE event")
	}

	handle.Close()
	select {
	case <-closedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("expected server stream handler context to cancel on Close()")
	}
	select {
	case e := <-listener.errors:
		t.Fatalf("expected no error callback after clean Close(), got %+v", e)
	case <-time.After(150 * time.Millisecond):
	}
}
