package remote

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
)

func TestLocalHandlerFailsClosedWithoutEnableLocalAuth(t *testing.T) {
	dir := t.TempDir()
	store, err := inventory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := OpenDeviceAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", "deadbeef")
	handler := srv.LocalHandler()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/state", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 fail-closed when EnableLocalAuth was not called, got %d: %s", rec.Code, rec.Body.String())
	}

	bootReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/?token=any-token", nil)
	bootRec := httptest.NewRecorder()
	handler.ServeHTTP(bootRec, bootReq)
	if bootRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for /?token= when EnableLocalAuth was not called, got %d", bootRec.Code)
	}
}

func TestValidateLoopbackListenAddrAndBindHostGuard(t *testing.T) {
	for _, good := range []string{"127.0.0.1:8787", "127.0.0.1:0", "127.0.0.2:8787", "[::1]:8787", "localhost:8787"} {
		if _, err := ValidateLoopbackListenAddr(good); err != nil {
			t.Fatalf("expected %q to be accepted as loopback, got err=%v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		":8787",
		"0.0.0.0:8787",
		"[::]:8787",
		"100.64.0.5:8787",
		"192.168.1.10:8787",
		"evil.localhost:8787",
		"example.com:8787",
		"127.0.0.1",
		"127.0.0.1:99999",
		"127.0.0.1:-1",
	} {
		if _, err := ValidateLoopbackListenAddr(bad); err == nil {
			t.Fatalf("expected %q to be rejected as non-loopback/invalid", bad)
		}
	}

	dir := t.TempDir()
	store, _ := inventory.Open(dir)
	auth, _ := OpenDeviceAuth(dir)
	srv := NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", "deadbeef")
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	srv.SetLocalBindHost("0.0.0.0:8787")
	if srv.isAllowedLocalHost("0.0.0.0:8787") {
		t.Fatal("SetLocalBindHost must refuse non-loopback host")
	}
	srv.SetLocalBindHost("127.0.0.2:8787")
	if !srv.isAllowedLocalHost("127.0.0.2:8787") {
		t.Fatal("SetLocalBindHost should allow validated loopback IP")
	}
	if srv.isAllowedLocalHost("127.0.0.1:8787@evil.com") {
		t.Fatal("isAllowedLocalHost must reject malformed authority host")
	}

	handler := srv.LocalHandler()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/state", nil)
	req.Host = "0.0.0.0:8787"
	req.Header.Set("X-Obex-Local-Token", tok)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for 0.0.0.0 Host header, got %d", rec.Code)
	}
}

func TestLocalSecurityHeadersAndCrossSiteTokenBootstrapBlocked(t *testing.T) {
	dir := t.TempDir()
	store, _ := inventory.Open(dir)
	auth, _ := OpenDeviceAuth(dir)
	srv := NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", "deadbeef")
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.LocalHandler()

	xsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/?token="+url.QueryEscape(tok), nil)
	xsReq.Header.Set("Sec-Fetch-Site", "cross-site")
	xsRec := httptest.NewRecorder()
	handler.ServeHTTP(xsRec, xsReq)
	if xsRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site /?token= bootstrap, got %d", xsRec.Code)
	}

	okReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/state", nil)
	okReq.Header.Set("X-Obex-Local-Token", tok)
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated local request, got %d", okRec.Code)
	}
	if okRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", okRec.Header().Get("Cache-Control"))
	}
	if okRec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected Referrer-Policy: no-referrer, got %q", okRec.Header().Get("Referrer-Policy"))
	}
	if okRec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options: DENY, got %q", okRec.Header().Get("X-Frame-Options"))
	}
	if !strings.Contains(okRec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("expected frame-ancestors 'none' in CSP, got %q", okRec.Header().Get("Content-Security-Policy"))
	}
}

func TestCLIPairingTicketRoundTripAndSymlinkProtection(t *testing.T) {
	dir := t.TempDir()
	cliAuth, err := OpenDeviceAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	daemonAuth, err := OpenDeviceAuth(dir)
	if err != nil {
		t.Fatal(err)
	}

	uri, tok, err := cliAuth.CreateCLIPairingURI("127.0.0.1:9443", strings.Repeat("a", 64), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "obex://pair?") {
		t.Fatalf("unexpected pairing uri: %s", uri)
	}
	ticketsPath := filepath.Join(dir, pairingTicketsFile)
	info, err := os.Stat(ticketsPath)
	if err != nil {
		t.Fatalf("expected pairing-tickets.json after CLI pair: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on pairing-tickets.json, got %o", info.Mode().Perm())
	}

	tokID := ComputePairingTokenID(tok)
	ekm := strings.Repeat("b", 64)
	if _, err := daemonAuth.CompletePairingWithProof(tokID, "wrong-proof", "phone-1", "Pixel", DeviceAlgHS256, ekm); err == nil {
		t.Fatal("expected wrong proof to be rejected")
	}

	macKey := DeriveDeviceMACKey(tok, "phone-1")
	proof := ComputePairingProof(macKey, "phone-1", DeviceAlgHS256, "", ekm)
	dev, err := daemonAuth.CompletePairingWithProof(tokID, proof, "phone-1", "Pixel", DeviceAlgHS256, ekm)
	if err != nil {
		t.Fatalf("expected daemon to accept CLI pairing ticket: %v", err)
	}
	if dev.ID != "phone-1" || dev.Alg != DeviceAlgHS256 {
		t.Fatalf("unexpected enrolled device: %+v", dev)
	}
	if _, err := os.Stat(ticketsPath); !os.IsNotExist(err) {
		t.Fatalf("expected pairing-tickets.json to be deleted once consumed, got err=%v", err)
	}
	if _, err := daemonAuth.CompletePairingWithProof(tokID, proof, "phone-2", "Replay", DeviceAlgHS256, ekm); err == nil {
		t.Fatal("expected replayed CLI pairing ticket to be rejected")
	}

	expired, _ := json.Marshal([]storedPairingTicket{{Token: "stale-tok", ExpiresAt: time.Now().UTC().Add(-time.Minute)}})
	if err := os.WriteFile(ticketsPath, expired, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDeviceAuth(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ticketsPath); !os.IsNotExist(err) {
		t.Fatalf("expected OpenDeviceAuth to delete expired pairing-tickets.json, got err=%v", err)
	}

	target := filepath.Join(dir, "other.json")
	_ = os.WriteFile(target, []byte(`[]`), 0o600)
	if err := os.Symlink(target, ticketsPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cliAuth.CreateCLIPairingURI("127.0.0.1:9443", strings.Repeat("a", 64), 5*time.Minute); err == nil {
		t.Fatal("expected CreateCLIPairingURI to refuse overwriting symlink pairing-tickets.json")
	}
}
