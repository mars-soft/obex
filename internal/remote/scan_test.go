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
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	srv.SetSandboxRepos([]string{sandboxRepo})

	for _, payload := range []string{
		`{"auto":true}`,
		`{"host":true,"paths":["` + filepath.ToSlash(outsideRepo) + `"]}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/scan", bytes.NewBufferString(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Obex-Local-Token", tok)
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

	_, _ = store.UpsertAssets([]inventory.Asset{{
		ID: "outside-kr", Name: "secret", Scope: "repo:outside-app", Slot: "sign.software",
		CurrentAlg: "RS256", Readiness: inventory.ReadinessHotSwap, Connector: "keyring-file",
		Metadata: map[string]string{"keyringFile": filepath.Join(outsideRepo, "secret.obex-keyring.json")},
	}})
	swapOutside := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/swap", bytes.NewBufferString(`{"profile":"pq-hybrid-2026","assetIds":["outside-kr"]}`))
	swapOutside.Header.Set("Content-Type", "application/json")
	swapOutside.Header.Set("X-Obex-Local-Token", tok)
	swapRec := httptest.NewRecorder()
	srv.LocalHandler().ServeHTTP(swapRec, swapOutside)
	if swapRec.Code != http.StatusNotFound {
		t.Fatalf("expected sandbox server to block swapping outside asset, got %d: %s", swapRec.Code, swapRec.Body.String())
	}
}
