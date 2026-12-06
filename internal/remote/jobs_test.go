package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
)

type stubAuthConnector struct {
	name   string
	envVar string
	calls  atomic.Int32
}

func (c *stubAuthConnector) Name() string { return c.name }
func (c *stubAuthConnector) Stage(_ context.Context, _ connectors.SwapRequest) (connectors.PhaseResult, error) {
	c.calls.Add(1)
	if os.Getenv(c.envVar) == "" {
		return connectors.PhaseResult{}, &connectors.ConnectorError{
			Kind:      connectors.ErrAuthRequired,
			Connector: c.name,
			Err:       fmt.Errorf("requires %s", c.envVar),
		}
	}
	return connectors.PhaseResult{Detail: "staged " + c.name}, nil
}
func (c *stubAuthConnector) Promote(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) (connectors.PhaseResult, error) {
	return connectors.PhaseResult{Detail: "promoted " + c.name}, nil
}
func (c *stubAuthConnector) Verify(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) error {
	return nil
}
func (c *stubAuthConnector) Retire(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) (connectors.PhaseResult, error) {
	return connectors.PhaseResult{Detail: "retired " + c.name}, nil
}
func (c *stubAuthConnector) Rollback(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) error {
	return nil
}

type stubRateLimitConnector struct {
	name      string
	failTimes int32
	attempts  atomic.Int32
}

func (c *stubRateLimitConnector) Name() string { return c.name }
func (c *stubRateLimitConnector) Stage(_ context.Context, _ connectors.SwapRequest) (connectors.PhaseResult, error) {
	n := c.attempts.Add(1)
	if n <= c.failTimes {
		return connectors.PhaseResult{}, &connectors.ConnectorError{
			Kind:       connectors.ErrRateLimited,
			Connector:  c.name,
			RetryAfter: 10 * time.Millisecond,
			Err:        fmt.Errorf("status 429 too many requests"),
		}
	}
	return connectors.PhaseResult{Detail: "staged after backoff"}, nil
}
func (c *stubRateLimitConnector) Promote(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) (connectors.PhaseResult, error) {
	return connectors.PhaseResult{Detail: "promoted"}, nil
}
func (c *stubRateLimitConnector) Verify(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) error {
	return nil
}
func (c *stubRateLimitConnector) Retire(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) (connectors.PhaseResult, error) {
	return connectors.PhaseResult{Detail: "retired"}, nil
}
func (c *stubRateLimitConnector) Rollback(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) error {
	return nil
}

type stubSlowConnector struct {
	name string
}

func (c *stubSlowConnector) Name() string { return c.name }
func (c *stubSlowConnector) Stage(ctx context.Context, _ connectors.SwapRequest) (connectors.PhaseResult, error) {
	<-ctx.Done()
	return connectors.PhaseResult{}, ctx.Err()
}
func (c *stubSlowConnector) Promote(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) (connectors.PhaseResult, error) {
	return connectors.PhaseResult{}, nil
}
func (c *stubSlowConnector) Verify(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) error {
	return nil
}
func (c *stubSlowConnector) Retire(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) (connectors.PhaseResult, error) {
	return connectors.PhaseResult{}, nil
}
func (c *stubSlowConnector) Rollback(_ context.Context, _ connectors.SwapRequest, _ connectors.PhaseResult) error {
	return nil
}

func waitPrompt(t *testing.T, srv *Server, wantConnector string) *JobSnapshot {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := srv.jobs.CurrentSnapshot()
		if snap != nil && snap.Status == "awaiting_auth" && snap.ActivePrompt != nil && snap.ActivePrompt.Connector == wantConnector {
			return snap
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for auth prompt on %s (current=%+v)", wantConnector, srv.jobs.CurrentSnapshot())
	return nil
}

func TestSequentialBrokerAuthQueueAndRetry(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	t.Setenv("TEST_READY_OK", "1")

	dir := t.TempDir()
	legacyTokensPath := filepath.Join(dir, "broker-tokens.json")
	_ = os.WriteFile(legacyTokensPath, []byte(`{"CLOUDFLARE_API_TOKEN":"stale"}`), 0o600)
	store, err := inventory.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.UpsertAssets([]inventory.Asset{
		{ID: "ready-1", Name: "Ready SSH", Scope: "host:a", Slot: "sign.ssh", CurrentAlg: "RSA-2048", Readiness: inventory.ReadinessConfigSwap, Connector: "host-ssh"},
		{ID: "cf-1", Name: "CF Zone 1", Scope: "broker:cloudflare", Slot: "sign.tls", CurrentAlg: "RSA-2048", Readiness: inventory.ReadinessAPIRotate, Connector: "cloudflare"},
		{ID: "cf-2", Name: "CF Zone 2", Scope: "broker:cloudflare", Slot: "sign.tls", CurrentAlg: "RSA-2048", Readiness: inventory.ReadinessAPIRotate, Connector: "cloudflare"},
		{ID: "gh-1", Name: "GitHub Key", Scope: "broker:github", Slot: "sign.ssh", CurrentAlg: "RSA-2048", Readiness: inventory.ReadinessAPIRotate, Connector: "github"},
	})
	if err != nil {
		t.Fatal(err)
	}

	reg := connectors.NewDefaultRegistry()
	reg.Register(&stubAuthConnector{name: "host-ssh", envVar: "TEST_READY_OK"})
	reg.Register(&stubAuthConnector{name: "cloudflare", envVar: "CLOUDFLARE_API_TOKEN"})
	reg.Register(&stubAuthConnector{name: "github", envVar: "GH_TOKEN"})

	auth, err := OpenDeviceAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, auth, reg, "127.0.0.1:9443", "deadbeef")
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.LocalHandler())
	defer ts.Close()

	postLocal := func(path string, body []byte) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Obex-Local-Token", tok)
		return http.DefaultClient.Do(req)
	}

	resp, err := postLocal("/api/v1/swap", []byte(`{"profile":"pq-hybrid-2026","dryRun":false,"async":true}`))
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("async swap start failed: status=%v err=%v", resp.StatusCode, err)
	}
	var started JobSnapshot
	_ = json.NewDecoder(resp.Body).Decode(&started)
	resp.Body.Close()

	snap1 := waitPrompt(t, srv, "cloudflare")
	if snap1.ActivePrompt.StepIndex != 1 || snap1.ActivePrompt.TotalSteps != 2 || snap1.ActivePrompt.AffectedCount != 2 {
		t.Fatalf("expected cloudflare step 1/2 with 2 keys, got %+v", snap1.ActivePrompt)
	}
	if snap1.Succeeded != 1 {
		t.Fatalf("expected already-authorized host-ssh item to succeed first, got succeeded=%d", snap1.Succeeded)
	}

	r1, err := postLocal("/api/v1/jobs/"+started.ID+"/auth", []byte(`{"connector":"cloudflare","token":"cf-secret-token"}`))
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("cloudflare auth submit failed: status=%v err=%v", r1.StatusCode, err)
	}
	r1.Body.Close()

	snap2 := waitPrompt(t, srv, "github")
	if snap2.ActivePrompt.StepIndex != 2 || snap2.ActivePrompt.TotalSteps != 2 || snap2.ActivePrompt.AffectedCount != 1 {
		t.Fatalf("expected github step 2/2 with 1 key, got %+v", snap2.ActivePrompt)
	}
	if snap2.Succeeded != 3 {
		t.Fatalf("expected cloudflare's 2 items to finish before prompting github (total 3), got %d", snap2.Succeeded)
	}

	r2, err := postLocal("/api/v1/jobs/"+started.ID+"/auth", []byte(`{"connector":"github","token":"gh-secret-token"}`))
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("github auth submit failed: status=%v err=%v", r2.StatusCode, err)
	}
	r2.Body.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.jobs.CurrentSnapshot() == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv.stateMu.RLock()
	rep := srv.lastReport
	srv.stateMu.RUnlock()
	if rep == nil || rep.Succeeded != 4 || rep.Failed != 0 {
		t.Fatalf("expected all 4 assets rotated after sequential auth, got %+v", rep)
	}
	if _, err := os.Stat(legacyTokensPath); !os.IsNotExist(err) {
		t.Fatalf("expected zero-plaintext TokenStore to delete/omit broker-tokens.json, got err=%v", err)
	}
	if got := os.Getenv("CLOUDFLARE_API_TOKEN"); got != "" {
		t.Fatalf("expected CLOUDFLARE_API_TOKEN cleared from process env after job finished, got %q", got)
	}
}

func TestRateLimitBackoffAndJobCancel(t *testing.T) {
	dir := t.TempDir()
	store, _ := inventory.Open(dir)
	_, _ = store.UpsertAssets([]inventory.Asset{
		{ID: "rl-1", Name: "Flaky GitHub", Scope: "broker:github", Slot: "sign.ssh", CurrentAlg: "RSA-2048", Readiness: inventory.ReadinessAPIRotate, Connector: "github"},
	})
	reg := connectors.NewDefaultRegistry()
	rl := &stubRateLimitConnector{name: "github", failTimes: 2}
	reg.Register(rl)
	auth, _ := OpenDeviceAuth(dir)
	srv := NewServer(store, auth, reg, "127.0.0.1:9443", "deadbeef")
	tok, err := srv.EnableLocalAuth()
	if err != nil {
		t.Fatal(err)
	}
	srv.jobs.baseBackoff = 15 * time.Millisecond
	ts := httptest.NewServer(srv.LocalHandler())
	defer ts.Close()

	postLocal := func(path string, body []byte) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Obex-Local-Token", tok)
		return http.DefaultClient.Do(req)
	}

	resp, err := postLocal("/api/v1/swap", []byte(`{"profile":"pq-hybrid-2026","dryRun":false}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("rate-limited swap failed: status=%v err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
	if rl.attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts (2 retries + success), got %d", rl.attempts.Load())
	}

	reg.Register(&stubSlowConnector{name: "github"})
	_, _ = store.UpsertAssets([]inventory.Asset{
		{ID: "slow-1", Name: "Hung Key", Scope: "broker:github", Slot: "sign.ssh", CurrentAlg: "RSA-2048", Readiness: inventory.ReadinessAPIRotate, Connector: "github"},
	})
	rStart, err := postLocal("/api/v1/swap", []byte(`{"profile":"pq-hybrid-2026","dryRun":false,"async":true,"assetIds":["slow-1"]}`))
	if err != nil || rStart.StatusCode != http.StatusAccepted {
		t.Fatalf("slow swap start failed: %v", err)
	}
	var slowJob JobSnapshot
	_ = json.NewDecoder(rStart.Body).Decode(&slowJob)
	rStart.Body.Close()

	rCancel, err := postLocal("/api/v1/jobs/"+slowJob.ID+"/cancel", nil)
	if err != nil || rCancel.StatusCode != http.StatusOK {
		t.Fatalf("cancel failed: status=%v err=%v", rCancel.StatusCode, err)
	}
	rCancel.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.jobs.CurrentSnapshot() == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv.stateMu.RLock()
	rep := srv.lastReport
	srv.stateMu.RUnlock()
	if rep == nil || rep.Failed != 1 {
		t.Fatalf("expected cancelled job to record 1 failed asset for retry, got %+v", rep)
	}
}
