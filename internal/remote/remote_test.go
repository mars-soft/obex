package remote

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/playbook"
)

func TestDirectPQTLSNoncePipelineAndSSEReplay(t *testing.T) {
	stateDir := t.TempDir()
	store, err := inventory.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := OpenDeviceAuth(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := LoadOrCreatePinnedTLS(stateDir, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", pinned.SPKIPinHex)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", pinned.Config)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv.RemoteHandler()}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()
	baseURL := "https://" + ln.Addr().String()

	badClient := &http.Client{Transport: &http.Transport{TLSClientConfig: PinnedClientTLSConfig("0000000000000000")}}
	if _, err := badClient.Get(baseURL + "/api/v1/health"); err == nil {
		t.Fatal("expected SPKI pin mismatch to reject connection")
	}

	goodClient := &http.Client{Transport: &http.Transport{TLSClientConfig: PinnedClientTLSConfig(pinned.SPKIPinHex)}}
	resp, err := goodClient.Get(baseURL + "/api/v1/health")
	if err != nil {
		t.Fatalf("pinned PQ TLS health failed: %v", err)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected TLS 1.3 X25519MLKEM768, got v=%v curve=%v", resp.TLS.Version, resp.TLS.CurveID)
	}
	resp.Body.Close()

	pairURI, _, err := auth.CreatePairingURI("127.0.0.1:9443", pinned.SPKIPinHex, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(pairURI)
	token := parsed.Query().Get("token")

	devPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubDER, _ := x509.MarshalPKIXPublicKey(&devPriv.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	pairBody, _ := json.Marshal(map[string]string{
		"token": token, "deviceId": "phone-1", "name": "Test Phone", "alg": "ES256", "publicPem": pubPEM,
	})
	pairResp, err := goodClient.Post(baseURL+"/api/v1/pair/complete", "application/json", bytes.NewReader(pairBody))
	if err != nil || pairResp.StatusCode != http.StatusOK {
		t.Fatalf("device pairing failed: status=%v err=%v", pairResp.StatusCode, err)
	}
	pipelinedNonce := pairResp.Header.Get("X-Obex-Next-Nonce")
	pairResp.Body.Close()
	if pipelinedNonce == "" {
		t.Fatal("expected X-Obex-Next-Nonce header from pair/complete")
	}

	unsignedResp, err := goodClient.Post(baseURL+"/api/v1/plan", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil || unsignedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unsigned command 401, got %v err=%v", unsignedResp.StatusCode, err)
	}
	unsignedResp.Body.Close()

	selBody := []byte(`{"profile":"rsa-evict-2026"}`)
	sig := signES256(t, devPriv, CanonicalCommandPayload("profile_select", pipelinedNonce, selBody))
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/profile/select", bytes.NewReader(selBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Obex-Device", "phone-1")
	req.Header.Set("X-Obex-Nonce", pipelinedNonce)
	req.Header.Set("X-Obex-Signature", sig)

	t0 := time.Now()
	selResp, err := goodClient.Do(req)
	if err != nil || selResp.StatusCode != http.StatusOK {
		t.Fatalf("1-RTT pipelined profile select failed: status=%v err=%v", selResp.StatusCode, err)
	}
	nextNonce := selResp.Header.Get("X-Obex-Next-Nonce")
	selResp.Body.Close()
	t.Logf("1-RTT pipelined signed command latency: %v", time.Since(t0))
	if nextNonce == "" || nextNonce == pipelinedNonce {
		t.Fatal("expected fresh X-Obex-Next-Nonce after signed command")
	}

	replayReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/profile/select", bytes.NewReader(selBody))
	replayReq.Header.Set("X-Obex-Device", "phone-1")
	replayReq.Header.Set("X-Obex-Nonce", pipelinedNonce)
	replayReq.Header.Set("X-Obex-Signature", sig)
	replayResp, err := goodClient.Do(replayReq)
	if err != nil || replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected replayed nonce 401, got %v err=%v", replayResp.StatusCode, err)
	}
	replayResp.Body.Close()

	// Verify SSE replay order: publish a phase event while disconnected, then reconnect with Last-Event-ID.
	beforeSeq := srv.hub.CurrentSeq()
	srv.hub.Publish("swap_phase", map[string]string{"phase": "stage", "assetName": "demo-key"})

	streamSig := signES256(t, devPriv, CanonicalCommandPayload("stream", nextNonce, nil))
	streamReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/stream", nil)
	streamReq.Header.Set("X-Obex-Device", "phone-1")
	streamReq.Header.Set("X-Obex-Nonce", nextNonce)
	streamReq.Header.Set("X-Obex-Signature", streamSig)
	streamReq.Header.Set("Last-Event-ID", jsonNumber(beforeSeq))
	streamResp, err := goodClient.Do(streamReq)
	if err != nil || streamResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE reconnect failed: status=%v err=%v", streamResp.StatusCode, err)
	}
	defer streamResp.Body.Close()

	sc := bufio.NewScanner(streamResp.Body)
	var seenEvents []string
	deadline := time.Now().Add(2 * time.Second)
	for len(seenEvents) < 3 && time.Now().Before(deadline) && sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "event:") {
			seenEvents = append(seenEvents, strings.TrimSpace(strings.TrimPrefix(line, "event:")))
		}
	}
	if len(seenEvents) < 3 || seenEvents[0] != "swap_phase" || seenEvents[1] != "nonce_ready" || seenEvents[2] != "state_sync" {
		t.Fatalf("expected replay order [swap_phase, nonce_ready, state_sync], got %v", seenEvents)
	}
}

func TestTargetedAssetAndScopeSwap(t *testing.T) {
	dir := t.TempDir()
	store, err := inventory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.UpsertAssets([]inventory.Asset{
		{ID: "a-host-1", Name: "Workstation SSH", Scope: "host:box-a", Slot: "sign.ssh", CurrentAlg: "RSA-2048", Readiness: inventory.ReadinessConfigSwap, Connector: "host-ssh"},
		{ID: "a-host-2", Name: "VPS SSH", Scope: "host:box-b", Slot: "sign.ssh", CurrentAlg: "RSA-2048", Readiness: inventory.ReadinessConfigSwap, Connector: "host-ssh"},
		{ID: "a-repo-1", Name: "App Fly secret", Scope: "repo:demo", Slot: "mac", CurrentAlg: "HS256", Readiness: inventory.ReadinessAPIRotate, Connector: "fly", Metadata: map[string]string{"flyApp": "demo", "env": "SECRET"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := OpenDeviceAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", "deadbeef")
	ts := httptest.NewServer(srv.LocalHandler())
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/api/v1/swap", "application/json", bytes.NewReader([]byte(`{"profile":"pq-hybrid-2026","dryRun":true,"assetIds":["a-host-1"]}`)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("single-asset swap failed: status=%v err=%v", resp.StatusCode, err)
	}
	var rep struct {
		Succeeded int `json:"succeeded"`
		Results   []struct {
			AssetID string `json:"assetId"`
		} `json:"results"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&rep)
	resp.Body.Close()
	if rep.Succeeded != 1 || len(rep.Results) != 1 || rep.Results[0].AssetID != "a-host-1" {
		t.Fatalf("expected only a-host-1 rotated, got %+v", rep)
	}

	resp2, err := http.Post(ts.URL+"/api/v1/swap", "application/json", bytes.NewReader([]byte(`{"profile":"pq-hybrid-2026","dryRun":true,"scopes":["host:"]}`)))
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("scope swap failed: status=%v err=%v", resp2.StatusCode, err)
	}
	var rep2 struct {
		Succeeded int `json:"succeeded"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&rep2)
	resp2.Body.Close()
	if rep2.Succeeded != 2 {
		t.Fatalf("expected 2 host assets in host: scope, got %d", rep2.Succeeded)
	}

	stResp, err := http.Get(ts.URL + "/api/v1/state")
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("state failed: %v", err)
	}
	var st struct {
		LastReport *struct {
			Succeeded int `json:"succeeded"`
		} `json:"lastReport"`
	}
	_ = json.NewDecoder(stResp.Body).Decode(&st)
	stResp.Body.Close()
	if st.LastReport == nil || st.LastReport.Succeeded != 2 {
		t.Fatalf("expected lastReport in state with succeeded=2, got %+v", st.LastReport)
	}
}

func TestLocalCSRFOriginGuardAndDeviceRevokeDisconnectsStream(t *testing.T) {
	stateDir := t.TempDir()
	store, err := inventory.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := OpenDeviceAuth(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, auth, connectors.NewDefaultRegistry(), "127.0.0.1:9443", "deadbeef")
	ts := httptest.NewServer(srv.LocalHandler())
	defer ts.Close()

	badOrigin, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/clipboard", bytes.NewReader([]byte(`{"text":"x"}`)))
	badOrigin.Header.Set("Content-Type", "application/json")
	badOrigin.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(badOrigin)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()

	badCT, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/clipboard", bytes.NewReader([]byte(`{"text":"x"}`)))
	badCT.Header.Set("Content-Type", "text/plain")
	resp2, err := http.DefaultClient.Do(badCT)
	if err != nil || resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for text/plain POST, got status=%v err=%v", resp2.StatusCode, err)
	}
	resp2.Body.Close()

	ch, _, _, cancel := srv.hub.SubscribeDevice(0, "phone-revoked")
	defer cancel()
	revReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/devices/revoke", bytes.NewReader([]byte(`{"deviceId":"phone-revoked"}`)))
	revReq.Header.Set("Content-Type", "application/json")
	revResp, err := http.DefaultClient.Do(revReq)
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke failed: status=%v err=%v", revResp.StatusCode, err)
	}
	revResp.Body.Close()
	select {
	case _, open := <-ch:
		if open {
			t.Fatalf("expected revoked device stream channel to be closed")
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for revoked device stream disconnect")
	}

	// C2: local HTTP handler must forbid non-device playbook approval
	appReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/playbooks/approve", bytes.NewReader([]byte(`{"id":"demo","sha256":"abc"}`)))
	appReq.Header.Set("Content-Type", "application/json")
	appResp, err := http.DefaultClient.Do(appReq)
	if err != nil || appResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for local playbook approval, got status=%v err=%v", appResp.StatusCode, err)
	}
	appResp.Body.Close()

	ps, err := playbook.OpenStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	savedPB, err := ps.SaveDraft(playbook.Playbook{
		ID: "pb-toctou", Name: "TOCTOU test", Scenario: playbook.ScenarioSecretLeak, Tier: playbook.TierPhoneDirect,
		Steps: []playbook.Step{{
			ID: "s1", Name: "Read", Provider: "doppler", Action: playbook.ActionHTTPRequest,
			CredentialRef: "doppler-breakglass", Method: "GET", URL: "https://api.doppler.com/v3/projects",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantSHA, _ := savedPB.CanonicalSHA256()

	recMissing := httptest.NewRecorder()
	srv.handleApprovePlaybook(recMissing, httptest.NewRequest(http.MethodPost, "/api/v1/playbooks/approve", nil), "dev-1", []byte(`{"id":"pb-toctou"}`))
	if recMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when sha256 omitted, got %d", recMissing.Code)
	}

	recWrong := httptest.NewRecorder()
	srv.handleApprovePlaybook(recWrong, httptest.NewRequest(http.MethodPost, "/api/v1/playbooks/approve", nil), "dev-1", []byte(`{"id":"pb-toctou","sha256":"000000000000"}`))
	if recWrong.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on sha256 mismatch, got %d", recWrong.Code)
	}

	recOK := httptest.NewRecorder()
	srv.handleApprovePlaybook(recOK, httptest.NewRequest(http.MethodPost, "/api/v1/playbooks/approve", nil), "dev-1", []byte(`{"id":"pb-toctou","sha256":"`+wantSHA+`"}`))
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on matching sha256, got %d: %s", recOK.Code, recOK.Body.String())
	}
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func signES256(t *testing.T, priv *ecdsa.PrivateKey, msg []byte) string {
	t.Helper()
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return base64.RawURLEncoding.EncodeToString(raw)
}
