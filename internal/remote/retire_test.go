package remote

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

func TestAPISwapGraceImmediateAndRetireEndpoint(t *testing.T) {
	dir := t.TempDir()
	store, err := inventory.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	auth, err := OpenDeviceAuth(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}

	sigPath := filepath.Join(dir, "auth.obex-keyring.json")
	sigKey, err := keyring.GenerateSigningKey(keyring.AlgHS256)
	if err != nil {
		t.Fatal(err)
	}
	sigKR := keyring.SigningKeyring{
		Active:       "sig-1",
		AllowedAlgs:  []string{keyring.AlgHS256, keyring.AlgEdDSA},
		RetirePolicy: keyring.RetirePolicyTTL,
		GraceSeconds: 3600,
		Keys:         map[string]keyring.SigningKeyEntry{"sig-1": sigKey},
	}
	sigRaw, _ := json.Marshal(sigKR)
	if err := os.WriteFile(sigPath, sigRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	aeadPath := filepath.Join(dir, "db.obex-keyring.json")
	aeadKey, err := keyring.GenerateAEADKey(keyring.AlgAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	aeadKR := keyring.AEADKeyring{
		Active:       "db-1",
		AllowedAlgs:  []string{keyring.AlgAES256GCM},
		RetirePolicy: keyring.RetirePolicyReencrypt,
		Keys:         map[string]keyring.AEADKeyEntry{"db-1": aeadKey},
	}
	aeadRaw, _ := json.Marshal(aeadKR)
	if err := os.WriteFile(aeadPath, aeadRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	assets := []inventory.Asset{
		{
			ID: "a-sig", Name: "auth", Scope: "repo:demo", Location: sigPath,
			Slot: "sign.software", CurrentAlg: "RS256", KeyID: "sig-1",
			Readiness: inventory.ReadinessHotSwap, Connector: "keyring-file",
			Metadata: map[string]string{"keyringFile": sigPath},
		},
		{
			ID: "a-aead", Name: "db", Scope: "repo:demo", Location: aeadPath,
			Slot: "aead", CurrentAlg: keyring.AlgAES256GCM, KeyID: "db-1",
			Readiness: inventory.ReadinessHotSwap, Connector: "keyring-file",
			Metadata: map[string]string{"keyringFile": aeadPath},
		},
	}
	if _, err := store.UpsertAssets(assets); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", "deadbeef")
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.LocalHandler()

	postJSON := func(path string, payload any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-Obex-Local-Token", tok)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	badGrace := postJSON("/api/v1/swap", map[string]any{"profile": "pq-hybrid-2026", "graceSeconds": -5})
	if badGrace.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative graceSeconds, got %d", badGrace.Code)
	}
	overflowGrace := postJSON("/api/v1/swap", map[string]any{"profile": "pq-hybrid-2026", "graceSeconds": int64(10000000000)})
	if overflowGrace.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on overflow graceSeconds, got %d", overflowGrace.Code)
	}
	badAlg := postJSON("/api/v1/swap", map[string]any{"profile": "pq-hybrid-2026", "targetAlg": "aes-256-gcm", "assetIds": []string{"a-sig"}})
	if badAlg.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on mismatched targetAlg, got %d", badAlg.Code)
	}
	malformedReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/swap", bytes.NewReader([]byte(`{"dryRun":"not-a-bool"}`)))
	malformedReq.Header.Set("Content-Type", "application/json")
	malformedReq.Header.Set("Sec-Fetch-Site", "same-origin")
	malformedReq.Header.Set("X-Obex-Local-Token", tok)
	malformedW := httptest.NewRecorder()
	handler.ServeHTTP(malformedW, malformedReq)
	if malformedW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed swap JSON, got %d", malformedW.Code)
	}

	stReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/state", nil)
	stReq.Header.Set("X-Obex-Local-Token", tok)
	stW := httptest.NewRecorder()
	handler.ServeHTTP(stW, stReq)
	var live LiveState
	if err := json.Unmarshal(stW.Body.Bytes(), &live); err != nil || len(live.Plan.TargetAlgs["a-sig"]) < 6 || len(live.Plan.TargetAlgs["a-aead"]) != 3 {
		t.Fatalf("expected targetAlgs in live state, got %+v err=%v", live.Plan.TargetAlgs, err)
	}

	swapSig := postJSON("/api/v1/swap", map[string]any{
		"profile": "pq-hybrid-2026", "dryRun": false, "graceSeconds": 7200, "targetAlg": "ES384", "assetIds": []string{"a-sig"},
	})
	if swapSig.Code != http.StatusOK {
		t.Fatalf("planned signing swap to ES384 failed: %d %s", swapSig.Code, swapSig.Body.String())
	}
	swapAEAD := postJSON("/api/v1/swap", map[string]any{
		"profile": "pq-hybrid-2026", "forceAll": true, "dryRun": false, "targetAlg": "xchacha20-poly1305", "assetIds": []string{"a-aead"},
	})
	if swapAEAD.Code != http.StatusOK {
		t.Fatalf("planned AEAD swap to xchacha20-poly1305 failed: %d %s", swapAEAD.Code, swapAEAD.Body.String())
	}

	ret1 := postJSON("/api/v1/retire", map[string]any{})
	if ret1.Code != http.StatusOK {
		t.Fatalf("retire failed: %d %s", ret1.Code, ret1.Body.String())
	}
	var rep1 engine.RetireReport
	_ = json.Unmarshal(ret1.Body.Bytes(), &rep1)
	if rep1.RetiredCount != 0 || rep1.StillInGrace != 2 {
		t.Fatalf("expected both keys in grace, got %+v", rep1)
	}

	ret2 := postJSON("/api/v1/retire", map[string]any{"confirmReencrypted": true})
	if ret2.Code != http.StatusOK {
		t.Fatalf("retire confirmReencrypted failed: %d %s", ret2.Code, ret2.Body.String())
	}
	var rep2 engine.RetireReport
	_ = json.Unmarshal(ret2.Body.Bytes(), &rep2)
	if rep2.RetiredCount != 1 || rep2.StillInGrace != 1 {
		t.Fatalf("expected AEAD retired and signing still in TTL grace, got %+v", rep2)
	}

	breachSwap := postJSON("/api/v1/swap", map[string]any{
		"profile": "pq-hybrid-2026", "forceAll": true, "dryRun": false, "immediate": true, "assetIds": []string{"a-sig"},
	})
	if breachSwap.Code != http.StatusOK {
		t.Fatalf("immediate breach swap failed: %d %s", breachSwap.Code, breachSwap.Body.String())
	}
	rawSigAfter, _ := os.ReadFile(sigPath)
	krSigAfter, _ := keyring.ParseSigningKeyring(rawSigAfter)
	if len(krSigAfter.Keys) != 1 {
		t.Fatalf("expected immediate breach swap to revoke all non-active keys including grace keys, got keys=%v", krSigAfter.Keys)
	}

	retDone := postJSON("/api/v1/retire", map[string]any{})
	if retDone.Code != http.StatusOK {
		t.Fatalf("retire after breach failed: %d %s", retDone.Code, retDone.Body.String())
	}
	var repDone engine.RetireReport
	_ = json.Unmarshal(retDone.Body.Bytes(), &repDone)
	if repDone.RetiredCount != 0 || repDone.StillInGrace != 0 {
		t.Fatalf("expected 0 remaining grace keys after immediate breach swap, got %+v", repDone)
	}
}
