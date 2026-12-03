package remote

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
)

func TestHandleScanConfinedToSandboxRepos(t *testing.T) {
	stateDir := t.TempDir()
	sandboxRepo := filepath.Join(t.TempDir(), "sandbox-app")
	outsideRepo := filepath.Join(t.TempDir(), "outside-app")
	for _, d := range []string{sandboxRepo, outsideRepo} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	krJSON := `{"active":"k1","keys":{"k1":{"alg":"HS256","secret":"` + strings.Repeat("01", 32) + `"}}}`
	if err := os.WriteFile(filepath.Join(sandboxRepo, "sandbox.obex-keyring.json"), []byte(krJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideRepo, "secret.obex-keyring.json"), []byte(krJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := inventory.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := OpenDeviceAuth(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", strings.Repeat("a", 64))
	srv.SetSandboxRepos([]string{sandboxRepo})

	for _, payload := range []string{
		`{"auto":true}`,
		`{"host":true,"paths":["` + filepath.ToSlash(outsideRepo) + `"]}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/scan", bytes.NewBufferString(payload))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.LocalHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("payload %s: expected 200, got %d: %s", payload, rec.Code, rec.Body.String())
		}
		var resp struct {
			Scanned int `json:"scanned"`
			Total   int `json:"total"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Total != 1 || resp.Scanned != 1 {
			t.Fatalf("payload %s: expected exactly 1 sandbox asset, got %+v", payload, resp)
		}
		snap, err := store.LoadSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Assets) != 1 || snap.Assets[0].Scope != "repo:sandbox-app" {
			t.Fatalf("payload %s: unexpected assets leaked outside sandbox: %+v", payload, snap.Assets)
		}
	}
}
