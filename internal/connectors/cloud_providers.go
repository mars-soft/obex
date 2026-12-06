package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/tlsprobe"
)

var (
	validCFZoneIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	validFlyAppRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	validEnvKeyRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

type CloudflareConnector struct {
	APIBase string
	Client  *http.Client
	ProbeFn func(context.Context, string) (tlsprobe.Result, error)
}

func (c *CloudflareConnector) apiBase() string {
	if strings.TrimSpace(c.APIBase) != "" {
		return strings.TrimRight(c.APIBase, "/")
	}
	return "https://api.cloudflare.com/client/v4"
}

func (c *CloudflareConnector) httpClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (c *CloudflareConnector) probeHost(ctx context.Context, host string) (tlsprobe.Result, error) {
	if c.ProbeFn != nil {
		return c.ProbeFn(ctx, host)
	}
	return tlsprobe.ProbeHost(ctx, host)
}

func (c *CloudflareConnector) cfSettingGet(ctx context.Context, token, path string) (string, int, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiBase()+path, nil)
	if err != nil {
		return "", 0, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", resp.StatusCode, fmt.Errorf("obex: cloudflare api status %d", resp.StatusCode)
	}
	var out struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", resp.StatusCode, err
	}
	return strings.TrimSpace(out.Result.Value), resp.StatusCode, nil
}

func (c *CloudflareConnector) cfSettingSet(ctx context.Context, token, method, path, value string) (int, error) {
	body, _ := json.Marshal(map[string]string{"value": value})
	httpReq, err := http.NewRequestWithContext(ctx, method, c.apiBase()+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("obex: cloudflare api status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func (c *CloudflareConnector) Name() string { return "cloudflare" }

func (c *CloudflareConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	if req.Asset.Slot != "kex.tls" {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "cloudflare",
			Err:       fmt.Errorf("obex: cloudflare connector only updates zone TLS settings, not %q", req.Asset.Slot),
		}
	}
	zoneID := strings.TrimSpace(req.Asset.Metadata["zoneId"])
	if !validCFZoneIDRe.MatchString(zoneID) {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "cloudflare",
			Err:       fmt.Errorf("obex: cloudflare connector requires valid metadata.zoneId"),
		}
	}
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage Cloudflare zone %s TLS 1.3 + X25519MLKEM768 policy", zoneID)}, nil
	}
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	if token == "" {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrAuthRequired,
			Connector: "cloudflare",
			Err:       fmt.Errorf("obex: cloudflare connector requires CLOUDFLARE_API_TOKEN"),
		}
	}
	prevMin, code, err := c.cfSettingGet(ctx, token, "/zones/"+zoneID+"/settings/min_tls_version")
	if err != nil {
		if code == http.StatusUnauthorized || code == http.StatusForbidden {
			return PhaseResult{}, &ConnectorError{Kind: ErrAuthRequired, Connector: "cloudflare", Err: err}
		}
		return PhaseResult{}, err
	}
	prevTLS13, _, _ := c.cfSettingGet(ctx, token, "/zones/"+zoneID+"/settings/tls_1_3")
	prevOriginPQ, _, _ := c.cfSettingGet(ctx, token, "/zones/"+zoneID+"/cache/origin_post_quantum_encryption")
	return PhaseResult{
		Detail: "validated Cloudflare credentials and snapshotted TLS settings for zone " + zoneID,
		Material: map[string]string{
			"zoneId":       zoneID,
			"zoneName":     req.Asset.Metadata["zoneName"],
			"prevMinTLS":   prevMin,
			"prevTLS13":    prevTLS13,
			"prevOriginPQ": prevOriginPQ,
		},
	}, nil
}

func (c *CloudflareConnector) Promote(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run set Cloudflare min_tls_version=1.3, tls_1_3=on, origin_post_quantum_encryption=preferred"}, nil
	}
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	zoneID := staged.Material["zoneId"]
	if code, err := c.cfSettingSet(ctx, token, http.MethodPatch, "/zones/"+zoneID+"/settings/min_tls_version", "1.3"); err != nil {
		if code == http.StatusUnauthorized || code == http.StatusForbidden {
			return PhaseResult{}, &ConnectorError{Kind: ErrAuthRequired, Connector: "cloudflare", Err: err}
		}
		return PhaseResult{}, err
	}
	if code, err := c.cfSettingSet(ctx, token, http.MethodPatch, "/zones/"+zoneID+"/settings/tls_1_3", "on"); err != nil {
		if code == http.StatusUnauthorized || code == http.StatusForbidden {
			return PhaseResult{}, &ConnectorError{Kind: ErrAuthRequired, Connector: "cloudflare", Err: err}
		}
		return PhaseResult{}, err
	}
	originMode := "preferred"
	code, err := c.cfSettingSet(ctx, token, http.MethodPut, "/zones/"+zoneID+"/cache/origin_post_quantum_encryption", "preferred")
	if err != nil {
		if code == http.StatusBadRequest || code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
			originMode = "auto"
		} else if code == http.StatusUnauthorized || code == http.StatusForbidden {
			return PhaseResult{}, &ConnectorError{Kind: ErrAuthRequired, Connector: "cloudflare", Err: err}
		} else {
			return PhaseResult{}, err
		}
	}
	if staged.Material != nil {
		staged.Material["promoted"] = "1"
		staged.Material["originMode"] = originMode
	}
	return PhaseResult{
		Detail: fmt.Sprintf("enabled TLS 1.3 + PQ key exchange (origin=%s) for zone %s", originMode, zoneID),
		Material: map[string]string{
			"zoneId":     zoneID,
			"zoneName":   staged.Material["zoneName"],
			"originMode": originMode,
		},
	}, nil
}

func (c *CloudflareConnector) Verify(ctx context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	zoneID := staged.Material["zoneId"]
	minTLS, _, err := c.cfSettingGet(ctx, token, "/zones/"+zoneID+"/settings/min_tls_version")
	if err != nil {
		return err
	}
	if staged.Material["promoted"] != "1" {
		return nil
	}
	if minTLS != "1.3" {
		return fmt.Errorf("obex: cloudflare min_tls_version is %q, expected 1.3", minTLS)
	}
	zoneName := strings.TrimSpace(staged.Material["zoneName"])
	if zoneName == "" {
		zoneName = strings.TrimSpace(req.Asset.Metadata["zoneName"])
	}
	if zoneName != "" {
		res, err := c.probeHost(ctx, zoneName)
		if err != nil {
			return fmt.Errorf("obex: tls verify failed for %s: %w", zoneName, err)
		}
		if !res.IsTLS13 || !res.IsPQ {
			return fmt.Errorf("obex: %s negotiated %s (tls13=%v), expected X25519MLKEM768", zoneName, res.CurveName, res.IsTLS13)
		}
	}
	return nil
}

func (c *CloudflareConnector) Retire(_ context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run confirm Cloudflare TLS 1.3 + X25519MLKEM768 active"}, nil
	}
	return PhaseResult{Detail: "Cloudflare legacy TLS retired; TLS 1.3 + X25519MLKEM768 verified for " + staged.Material["zoneId"]}, nil
}

func (c *CloudflareConnector) Rollback(ctx context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	zoneID := staged.Material["zoneId"]
	if token == "" || zoneID == "" {
		return nil
	}
	var errs []string
	if prev := staged.Material["prevMinTLS"]; prev != "" {
		if _, err := c.cfSettingSet(ctx, token, http.MethodPatch, "/zones/"+zoneID+"/settings/min_tls_version", prev); err != nil {
			errs = append(errs, "min_tls_version: "+err.Error())
		}
	}
	if prev := staged.Material["prevTLS13"]; prev != "" {
		if _, err := c.cfSettingSet(ctx, token, http.MethodPatch, "/zones/"+zoneID+"/settings/tls_1_3", prev); err != nil {
			errs = append(errs, "tls_1_3: "+err.Error())
		}
	}
	if prev := staged.Material["prevOriginPQ"]; prev != "" {
		if _, err := c.cfSettingSet(ctx, token, http.MethodPut, "/zones/"+zoneID+"/cache/origin_post_quantum_encryption", prev); err != nil {
			errs = append(errs, "origin_post_quantum_encryption: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("obex: cloudflare rollback partial failure: %s", strings.Join(errs, "; "))
	}
	return nil
}

type FlyConnector struct{}

func (c *FlyConnector) Name() string { return "fly" }

func (c *FlyConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	app := strings.TrimSpace(req.Asset.Metadata["flyApp"])
	secret := strings.TrimSpace(req.Asset.Metadata["env"])
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage secret %s_NEXT on Fly app %s", secret, app)}, nil
	}
	if _, err := exec.LookPath("flyctl"); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: flyctl not found")
	}
	if !validFlyAppRe.MatchString(app) || !validEnvKeyRe.MatchString(secret) {
		return PhaseResult{}, fmt.Errorf("obex: fly connector requires valid metadata.flyApp and metadata.env")
	}
	val, err := randomSecret256()
	if err != nil {
		return PhaseResult{}, err
	}
	cmd := exec.CommandContext(ctx, "flyctl", "secrets", "import", "--stage", "-a", app)
	cmd.Stdin = strings.NewReader(secret + "_NEXT=" + val + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: fly stage failed: %s", string(out))
	}
	return PhaseResult{
		Detail:   fmt.Sprintf("staged %s_NEXT on Fly app %s", secret, app),
		Material: map[string]string{"app": app, "secret": secret},
	}, nil
}

func (c *FlyConnector) Promote(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run deploy staged Fly secrets"}, nil
	}
	cmd := exec.CommandContext(ctx, "flyctl", "secrets", "deploy", "-a", staged.Material["app"])
	if out, err := cmd.CombinedOutput(); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: fly deploy failed: %s", string(out))
	}
	return PhaseResult{Detail: "deployed staged secrets to Fly app " + staged.Material["app"]}, nil
}

func (c *FlyConnector) Verify(ctx context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	cmd := exec.CommandContext(ctx, "flyctl", "status", "-a", staged.Material["app"])
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("obex: fly status verify failed: %s", string(out))
	}
	return nil
}

func (c *FlyConnector) Retire(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run unset Fly staging secret"}, nil
	}
	_ = exec.CommandContext(ctx, "flyctl", "secrets", "unset", "-a", staged.Material["app"], staged.Material["secret"]+"_NEXT").Run()
	return PhaseResult{Detail: "retired Fly staging slot"}, nil
}

func (c *FlyConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error {
	return nil
}
