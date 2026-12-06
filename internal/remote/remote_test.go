package remote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

	pairResp, _, _ := postHS256PairComplete(t, ln.Addr().String(), pinned.SPKIPinHex, token, "phone-1", "Test Phone")
	if pairResp.StatusCode != http.StatusOK {
		t.Fatalf("device pairing failed: status=%v", pairResp.StatusCode)
	}
	pipelinedNonce := pairResp.Header.Get("X-Obex-Next-Nonce")
	pairResp.Body.Close()
	if pipelinedNonce == "" {
		t.Fatal("expected X-Obex-Next-Nonce header from pair/complete")
	}

	macKey := DeriveDeviceMACKey(token, "phone-1")

	unsignedResp, err := goodClient.Post(baseURL+"/api/v1/plan", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil || unsignedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unsigned command 401, got %v err=%v", unsignedResp.StatusCode, err)
	}
	unsignedResp.Body.Close()

	selBody := []byte(`{"profile":"rsa-evict-2026"}`)
	mac := ComputeCommandMAC(macKey, http.MethodPost, "/api/v1/profile/select", "profile_select", pipelinedNonce, selBody)
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/profile/select", bytes.NewReader(selBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Obex-Device", "phone-1")
	req.Header.Set("X-Obex-Nonce", pipelinedNonce)
	req.Header.Set("X-Obex-Mac", mac)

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
	replayReq.Header.Set("X-Obex-Mac", mac)
	replayResp, err := goodClient.Do(replayReq)
	if err != nil || replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected replayed nonce 401, got %v err=%v", replayResp.StatusCode, err)
	}
	replayResp.Body.Close()

	beforeSeq := srv.hub.CurrentSeq()
	srv.hub.Publish("swap_phase", map[string]string{"phase": "stage", "assetName": "demo-key"})

	streamMac := ComputeCommandMAC(macKey, http.MethodGet, "/api/v1/stream", "stream", nextNonce, nil)
	streamReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/stream", nil)
	streamReq.Header.Set("X-Obex-Device", "phone-1")
	streamReq.Header.Set("X-Obex-Nonce", nextNonce)
	streamReq.Header.Set("X-Obex-Mac", streamMac)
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
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.LocalHandler())
	defer ts.Close()

	doLocal := func(method, path string, body []byte) (*http.Response, error) {
		var rdr *bytes.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			return nil, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Obex-Local-Token", tok)
		return http.DefaultClient.Do(req)
	}

	resp, err := doLocal(http.MethodPost, "/api/v1/swap", []byte(`{"profile":"pq-hybrid-2026","dryRun":true,"assetIds":["a-host-1"]}`))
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

	resp2, err := doLocal(http.MethodPost, "/api/v1/swap", []byte(`{"profile":"pq-hybrid-2026","dryRun":true,"scopes":["host:"]}`))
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

	stResp, err := doLocal(http.MethodGet, "/api/v1/state", nil)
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
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.LocalHandler())
	defer ts.Close()

	badOrigin, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/clipboard", bytes.NewReader([]byte(`{"text":"x"}`)))
	badOrigin.Header.Set("Content-Type", "application/json")
	badOrigin.Header.Set("Origin", "https://evil.example")
	badOrigin.Header.Set("X-Obex-Local-Token", tok)
	resp, err := http.DefaultClient.Do(badOrigin)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()

	badCT, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/clipboard", bytes.NewReader([]byte(`{"text":"x"}`)))
	badCT.Header.Set("Content-Type", "text/plain")
	badCT.Header.Set("X-Obex-Local-Token", tok)
	resp2, err := http.DefaultClient.Do(badCT)
	if err != nil || resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for text/plain POST, got status=%v err=%v", resp2.StatusCode, err)
	}
	resp2.Body.Close()

	ch, _, _, cancel := srv.hub.SubscribeDevice(0, "phone-revoked")
	defer cancel()
	revReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/devices/revoke", bytes.NewReader([]byte(`{"deviceId":"phone-revoked"}`)))
	revReq.Header.Set("Content-Type", "application/json")
	revReq.Header.Set("X-Obex-Local-Token", tok)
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
	appReq.Header.Set("X-Obex-Local-Token", tok)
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

func postHS256PairComplete(t *testing.T, addr, pinHex, token, deviceID, name string) (*http.Response, []byte, string) {
	t.Helper()
	tlsCfg := PinnedClientTLSConfig(pinHex)
	rawConn, err := (&tls.Dialer{Config: tlsCfg}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial pair tls: %v", err)
	}
	tlsConn := rawConn.(*tls.Conn)
	cs := tlsConn.ConnectionState()
	ekm, err := ExportTLSChannelBinding(&cs)
	if err != nil {
		t.Fatalf("export ekm: %v", err)
	}
	macKey := DeriveDeviceMACKey(token, deviceID)
	body, _ := json.Marshal(map[string]string{
		"tokenId":    ComputePairingTokenID(token),
		"tokenProof": ComputePairingProof(macKey, deviceID, DeviceAlgHS256, "", ekm),
		"deviceId":   deviceID,
		"name":       name,
		"alg":        DeviceAlgHS256,
	})
	var once sync.Once
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn
			once.Do(func() { c = tlsConn })
			return c, nil
		},
	}
	c := &http.Client{Transport: tr}
	resp, err := c.Post("https://"+addr+"/api/v1/pair/complete", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post pair/complete: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	return resp, respBody, ekm
}

func TestPQOnlyTLSAndMutualHMACDeviceAuth(t *testing.T) {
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

	classicalClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
				CurvePreferences:   []tls.CurveID{tls.X25519},
			},
		},
	}
	if _, err := classicalClient.Get(baseURL + "/api/v1/health"); err == nil {
		t.Fatal("expected classical X25519 client to fail handshake against X25519MLKEM768-only server")
	}

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: PinnedClientTLSConfig(pinned.SPKIPinHex)}}

	_, tokenHS, err := auth.CreatePairingURI("127.0.0.1:9443", pinned.SPKIPinHex, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if rawTok, err := base64.RawURLEncoding.DecodeString(tokenHS); err != nil || len(rawTok) != 32 {
		t.Fatalf("expected 32-byte pairing token, got len=%d err=%v", len(rawTok), err)
	}

	rawBody, _ := json.Marshal(map[string]string{
		"token": tokenHS, "deviceId": "raw-1", "name": "Raw", "alg": "HS256",
	})
	rawResp, err := client.Post(baseURL+"/api/v1/pair/complete", "application/json", bytes.NewReader(rawBody))
	if err != nil || rawResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected raw token pairing 401, got status=%v err=%v", rawResp.StatusCode, err)
	}
	rawResp.Body.Close()

	pairResp, pairRespBody, pairEkm := postHS256PairComplete(t, ln.Addr().String(), pinned.SPKIPinHex, tokenHS, "hs-phone-1", "HS256 Phone")
	pairResp.Body.Close()
	if pairResp.StatusCode != http.StatusOK {
		t.Fatalf("HS256 pairing failed: status=%v body=%s", pairResp.StatusCode, pairRespBody)
	}
	if strings.Contains(string(pairRespBody), "macKeyB64") {
		t.Fatalf("pair/complete leaked macKeyB64: %s", pairRespBody)
	}
	if len(pairEkm) != 64 {
		t.Fatalf("expected 64-char hex TLS EKM, got %q", pairEkm)
	}
	nonce := pairResp.Header.Get("X-Obex-Next-Nonce")
	macKey := DeriveDeviceMACKey(tokenHS, "hs-phone-1")
	wantPairAck := ComputePairingAckMAC(macKey, "hs-phone-1", nonce, pairEkm)
	if got := pairResp.Header.Get("X-Obex-Server-Mac"); got != wantPairAck {
		t.Fatalf("pair ack MAC mismatch: got %q want %q", got, wantPairAck)
	}
	if ComputePairingAckMAC(macKey, "hs-phone-1", "tampered-nonce", pairEkm) == wantPairAck {
		t.Fatal("expected tampered nextNonce to change pairing ack MAC")
	}

	unauthDevResp, err := client.Get(baseURL + "/api/v1/devices")
	if err != nil || unauthDevResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated GET /api/v1/devices 401, got status=%v err=%v", unauthDevResp.StatusCode, err)
	}
	unauthDevResp.Body.Close()

	devNonce, _, err := auth.IssueChallenge()
	if err != nil {
		t.Fatal(err)
	}
	devReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/devices", nil)
	devReq.Header.Set("X-Obex-Device", "hs-phone-1")
	devReq.Header.Set("X-Obex-Nonce", devNonce)
	devReq.Header.Set("X-Obex-Mac", ComputeCommandMAC(macKey, http.MethodGet, "/api/v1/devices", "devices", devNonce, nil))
	devResp, err := client.Do(devReq)
	if err != nil || devResp.StatusCode != http.StatusOK {
		t.Fatalf("devices list failed: status=%v err=%v", devResp.StatusCode, err)
	}
	devRespBody, _ := io.ReadAll(devResp.Body)
	devResp.Body.Close()
	if strings.Contains(string(devRespBody), "macKeyB64") {
		t.Fatalf("GET /api/v1/devices leaked macKeyB64: %s", devRespBody)
	}

	selBody := []byte(`{"profile":"rsa-evict-2026"}`)
	missingMacReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/profile/select", bytes.NewReader(selBody))
	missingMacReq.Header.Set("Content-Type", "application/json")
	missingMacReq.Header.Set("X-Obex-Device", "hs-phone-1")
	missingMacReq.Header.Set("X-Obex-Nonce", nonce)
	missingMacResp, err := client.Do(missingMacReq)
	if err != nil || missingMacResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected missing X-Obex-Mac 401, got status=%v err=%v", missingMacResp.StatusCode, err)
	}
	missingMacResp.Body.Close()

	nonceBadMac, _, err := auth.IssueChallenge()
	if err != nil {
		t.Fatal(err)
	}
	badReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/profile/select", bytes.NewReader(selBody))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-Obex-Device", "hs-phone-1")
	badReq.Header.Set("X-Obex-Nonce", nonceBadMac)
	badReq.Header.Set("X-Obex-Mac", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
	badResp, err := client.Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected tampered MAC 401, got status=%v err=%v", badResp.StatusCode, err)
	}
	badResp.Body.Close()

	nonce2, _, err := auth.IssueChallenge()
	if err != nil {
		t.Fatal(err)
	}
	okReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/profile/select", bytes.NewReader(selBody))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("X-Obex-Device", "hs-phone-1")
	okReq.Header.Set("X-Obex-Nonce", nonce2)
	okReq.Header.Set("X-Obex-Mac", ComputeCommandMAC(macKey, http.MethodPost, "/api/v1/profile/select", "profile_select", nonce2, selBody))
	okResp, err := client.Do(okReq)
	if err != nil || okResp.StatusCode != http.StatusOK {
		t.Fatalf("HS256 command failed: status=%v err=%v", okResp.StatusCode, err)
	}
	okRespBody, _ := io.ReadAll(okResp.Body)
	okResp.Body.Close()

	okEkm, err := ExportTLSChannelBinding(okResp.TLS)
	if err != nil || len(okEkm) != 64 {
		t.Fatalf("expected okResp TLS EKM, got %q err=%v", okEkm, err)
	}
	nonceStream := okResp.Header.Get("X-Obex-Next-Nonce")
	devWithKey := EnrolledDevice{MACKeyB64: base64.RawURLEncoding.EncodeToString(macKey)}
	wantRespMac := SignServerResponse(devWithKey, http.StatusOK, "profile_select", nonce2, nonceStream, okRespBody, okEkm)
	if got := okResp.Header.Get("X-Obex-Server-Mac"); got != wantRespMac {
		t.Fatalf("server response MAC mismatch: got %q want %q", got, wantRespMac)
	}
	if SignServerResponse(devWithKey, http.StatusCreated, "profile_select", nonce2, nonceStream, okRespBody, okEkm) == wantRespMac {
		t.Fatal("expected tampered HTTP status to change server response MAC")
	}
	if SignServerResponse(devWithKey, http.StatusOK, "profile_select", nonce2, "tampered-next-nonce", okRespBody, okEkm) == wantRespMac {
		t.Fatal("expected tampered X-Obex-Next-Nonce to change server response MAC")
	}

	streamReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/stream", nil)
	streamReq.Header.Set("X-Obex-Device", "hs-phone-1")
	streamReq.Header.Set("X-Obex-Nonce", nonceStream)
	streamReq.Header.Set("X-Obex-Mac", ComputeCommandMAC(macKey, http.MethodGet, "/api/v1/stream", "stream", nonceStream, nil))
	streamResp, err := client.Do(streamReq)
	if err != nil || streamResp.StatusCode != http.StatusOK {
		t.Fatalf("HS256 stream failed: status=%v err=%v", streamResp.StatusCode, err)
	}
	streamEkm, err := ExportTLSChannelBinding(streamResp.TLS)
	if err != nil || len(streamEkm) != 64 {
		t.Fatalf("expected streamResp TLS EKM, got %q err=%v", streamEkm, err)
	}
	wantStreamMac := SignStreamAck(devWithKey, nonceStream, streamEkm)
	if got := streamResp.Header.Get("X-Obex-Server-Mac"); got != wantStreamMac {
		t.Fatalf("stream ack MAC mismatch: got %q want %q", got, wantStreamMac)
	}
	streamResp.Body.Close()

	if ComputeCommandMAC(macKey, http.MethodGet, "/api/v1/stream", "stream", nonceStream, nil) == wantStreamMac {
		t.Fatal("stream ack MAC must not collide with client command MAC")
	}
	if ComputeCommandMAC(macKey, http.MethodGet, "/api/v1/stream", "s2c-stream", nonceStream, nil) == wantStreamMac {
		t.Fatal("domain separation must prevent s2c-stream reflection into client command MAC")
	}

	pathSwapNonce, _, err := auth.IssueChallenge()
	if err != nil {
		t.Fatal(err)
	}
	pathSwapReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/jobs/job-victim/cancel", nil)
	pathSwapReq.Header.Set("X-Obex-Device", "hs-phone-1")
	pathSwapReq.Header.Set("X-Obex-Nonce", pathSwapNonce)
	pathSwapReq.Header.Set("X-Obex-Mac", ComputeCommandMAC(macKey, http.MethodPost, "/api/v1/jobs/job-other/cancel", "job_cancel", pathSwapNonce, nil))
	pathSwapResp, err := client.Do(pathSwapReq)
	if err != nil || pathSwapResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected path-swapped MAC 401, got status=%v err=%v", pathSwapResp.StatusCode, err)
	}
	pathSwapResp.Body.Close()

	stNonce, _, err := auth.IssueChallenge()
	if err != nil {
		t.Fatal(err)
	}
	stReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/state", nil)
	stReq.Header.Set("X-Obex-Device", "hs-phone-1")
	stReq.Header.Set("X-Obex-Nonce", stNonce)
	stReq.Header.Set("X-Obex-Mac", ComputeCommandMAC(macKey, http.MethodGet, "/api/v1/state", "state", stNonce, nil))
	stResp, err := client.Do(stReq)
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("HS256 state failed: status=%v err=%v", stResp.StatusCode, err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	stResp.Body.Close()
	if strings.Contains(string(stBody), "macKeyB64") {
		t.Fatalf("GET /api/v1/state leaked macKeyB64")
	}
	var stObj struct {
		Devices []DeviceSummary `json:"devices"`
	}
	if err := json.Unmarshal(stBody, &stObj); err != nil {
		t.Fatal(err)
	}
	if len(stObj.Devices) != 1 || !stObj.Devices[0].PQAuth || stObj.Devices[0].Alg != DeviceAlgHS256 {
		t.Fatalf("expected single HS256 pqAuth=true device, got %+v", stObj.Devices)
	}
}

func TestPairingProofHygieneChallengePruningAndVectors(t *testing.T) {
	dir := t.TempDir()
	auth, err := OpenDeviceAuth(dir)
	if err != nil {
		t.Fatal(err)
	}

	_, tok, err := auth.CreatePairingURI("127.0.0.1:9443", strings.Repeat("a", 64), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ekm := strings.Repeat("b", 64)
	macKey := DeriveDeviceMACKey(tok, "proof-dev")
	tokID := ComputePairingTokenID(tok)

	for _, badAlg := range []string{"ES256", "EdDSA", "ES256+HS256"} {
		if _, err := auth.CompletePairingWithProof(tokID, "bad", "proof-dev", "Phone", badAlg, ekm); err == nil {
			t.Fatalf("expected non-HS256 algorithm %q to fail", badAlg)
		}
	}
	if _, err := auth.CompletePairingWithProof(tokID, "bad-proof", "proof-dev", "Phone", DeviceAlgHS256, ekm); err == nil {
		t.Fatal("expected bad tokenProof to fail")
	}
	goodProof := ComputePairingProof(macKey, "proof-dev", DeviceAlgHS256, "", ekm)
	dev, err := auth.CompletePairingWithProof(tokID, goodProof, "proof-dev", "Phone", DeviceAlgHS256, ekm)
	if err != nil {
		t.Fatalf("proof pairing failed: %v", err)
	}
	marshaled, err := json.Marshal(dev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(marshaled), "macKeyB64") || strings.Contains(string(marshaled), dev.MACKeyB64) {
		t.Fatalf("EnrolledDevice JSON marshaling leaked MACKeyB64: %s", marshaled)
	}

	legacyDisk := `[{"id":"old-es","name":"Legacy","alg":"ES256","publicPem":"x"},{"id":"proof-dev","name":"Phone","alg":"HS256","macKeyB64":"` + dev.MACKeyB64 + `"}]`
	if err := os.WriteFile(filepath.Join(dir, "devices.json"), []byte(legacyDisk), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := OpenDeviceAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := reloaded.devices["old-es"]; leaked {
		t.Fatal("expected legacy ES256 device to be dropped on clean break reload")
	}
	if reloaded.devices["proof-dev"].MACKeyB64 != dev.MACKeyB64 {
		t.Fatal("expected devices.json reload to preserve HS256 MACKeyB64")
	}

	auth.mu.Lock()
	auth.challenges["expired-1"] = challengeRecord{ExpiresAt: time.Now().UTC().Add(-time.Minute)}
	auth.mu.Unlock()
	if _, _, err := auth.IssueChallenge(); err != nil {
		t.Fatal(err)
	}
	auth.mu.Lock()
	_, stillExpired := auth.challenges["expired-1"]
	auth.mu.Unlock()
	if stillExpired {
		t.Fatal("expected IssueChallenge to prune expired challenges")
	}
	for i := 0; i < maxActiveChallenges+20; i++ {
		if _, _, err := auth.IssueChallenge(); err != nil {
			t.Fatal(err)
		}
	}
	auth.mu.Lock()
	count := len(auth.challenges)
	auth.mu.Unlock()
	if count > maxActiveChallenges {
		t.Fatalf("expected active challenges <= %d, got %d", maxActiveChallenges, count)
	}

	vecKey := DeriveDeviceMACKey("test-token-256", "dev-1")
	vecDev := EnrolledDevice{MACKeyB64: base64.RawURLEncoding.EncodeToString(vecKey)}
	vecEkm := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	vecNonce := "nonce-1234567890abcdef"
	vecNext := "next-1234567890abcdef"
	if got := base64.RawURLEncoding.EncodeToString(vecKey); got != "x6FqXJSuiRtRhKdAaCUAGfT0wdGLWHwcbuCqlxtuyRk" {
		t.Fatalf("vec key mismatch: %s", got)
	}
	if got := ComputePairingTokenID("test-token-256"); got != "93bc1651c2b1be50d78e2d58d0888c89121bdf9604796d4a4156e9f6cb80b845" {
		t.Fatalf("vec tokId mismatch: %s", got)
	}
	if got := ComputePairingProof(vecKey, "dev-1", DeviceAlgHS256, "", vecEkm); got != "tXq7RCtZwBPjOiA-OrVUtD5TXn8mmwUtrzKrVxJqaKY" {
		t.Fatalf("vec c2sPair mismatch: %s", got)
	}
	if got := ComputePairingAckMAC(vecKey, "dev-1", vecNext, vecEkm); got != "XGQzV4oXnjTFQauLDNKbcZy_to0ReW37kGSGJCuhfkM" {
		t.Fatalf("vec s2cPair mismatch: %s", got)
	}
	if got := ComputeCommandMAC(vecKey, http.MethodPost, "/api/v1/profile/select", "profile_select", vecNonce, []byte(`{"profile":"pqc-evict-2026"}`)); got != "GvivKKf951qW79EipgJ8mSGTQ6ujqWIzevPG9ue--Ws" {
		t.Fatalf("vec c2sReq mismatch: %s", got)
	}
	if got := SignServerResponse(vecDev, 200, "profile_select", vecNonce, vecNext, []byte(`{"ok":true}`), vecEkm); got != "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0" {
		t.Fatalf("vec s2cResp mismatch: %s", got)
	}
	if got := SignStreamAck(vecDev, vecNonce, vecEkm); got != "w04M34EAuXpofTV5yJeaQVSAQvY_Dk0NS0w0MvSlTKU" {
		t.Fatalf("vec s2cStream mismatch: %s", got)
	}
}

func TestLocalDNSRebindingTokenAuthBuiltinProfileAndUnauthChallengeIsolation(t *testing.T) {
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
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.LocalHandler())
	defer ts.Close()

	rebindReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/state", nil)
	rebindReq.Host = "evil.rebind.example:8787"
	rebindReq.Header.Set("X-Obex-Local-Token", tok)
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil || rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected DNS rebinding Host to get 403, got status=%v err=%v", rebindResp.StatusCode, err)
	}
	rebindResp.Body.Close()

	noTokResp, err := http.Get(ts.URL + "/api/v1/state")
	if err != nil || noTokResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated local /api/v1/state to get 401, got status=%v err=%v", noTokResp.StatusCode, err)
	}
	noTokResp.Body.Close()

	hdrReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/state", nil)
	hdrReq.Header.Set("X-Obex-Local-Token", tok)
	hdrResp, err := http.DefaultClient.Do(hdrReq)
	if err != nil || hdrResp.StatusCode != http.StatusOK {
		t.Fatalf("expected X-Obex-Local-Token request to get 200, got status=%v err=%v", hdrResp.StatusCode, err)
	}
	hdrResp.Body.Close()

	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	bootResp, err := noRedirect.Get(ts.URL + "/?token=" + url.QueryEscape(tok))
	if err != nil || bootResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected /?token=... to 303 redirect and set session cookie, got status=%v err=%v", bootResp.StatusCode, err)
	}
	cookies := bootResp.Cookies()
	bootResp.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("expected local session cookie on /?token=...")
	}
	cookieReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/state", nil)
	cookieReq.AddCookie(cookies[0])
	cookieResp, err := http.DefaultClient.Do(cookieReq)
	if err != nil || cookieResp.StatusCode != http.StatusOK {
		t.Fatalf("expected cookie-authenticated local request to get 200, got status=%v err=%v", cookieResp.StatusCode, err)
	}
	cookieResp.Body.Close()

	customPolicyPath := filepath.Join(dir, "custom-prof.json")
	_ = os.WriteFile(customPolicyPath, []byte(`{"name":"custom","version":1}`), 0o600)
	profReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/profile/select", bytes.NewBufferString(`{"profile":"`+filepath.ToSlash(customPolicyPath)+`"}`))
	profReq.Header.Set("Content-Type", "application/json")
	profReq.Header.Set("X-Obex-Local-Token", tok)
	profResp, err := http.DefaultClient.Do(profReq)
	if err != nil || profResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected file-path profile over HTTP to be rejected with 400, got status=%v err=%v", profResp.StatusCode, err)
	}
	profResp.Body.Close()

	pipelinedNonce, _, err := auth.IssueChallenge()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxActiveChallenges+50; i++ {
		_, _, _ = auth.IssueUnauthenticatedChallenge()
	}
	auth.mu.Lock()
	_, kept := auth.challenges[pipelinedNonce]
	auth.mu.Unlock()
	if !kept {
		t.Fatal("expected authenticated pipelined nonce to survive unauthenticated challenge flood")
	}
}
