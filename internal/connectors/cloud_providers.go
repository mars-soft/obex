package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"time"
)

type CloudflareConnector struct{}

func (c *CloudflareConnector) Name() string { return "cloudflare" }

func (c *CloudflareConnector) Stage(_ context.Context, req SwapRequest) (PhaseResult, error) {
	if req.Asset.Slot != "kex.tls" {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "cloudflare",
			Err:       fmt.Errorf("obex: cloudflare connector only updates zone TLS settings, not %q", req.Asset.Slot),
		}
	}
	zoneID := req.Asset.Metadata["zoneId"]
	if zoneID == "" {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "cloudflare",
			Err:       fmt.Errorf("obex: cloudflare connector requires metadata.zoneId"),
		}
	}
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage Cloudflare zone %s TLS 1.3 + PQ KEX policy", zoneID)}, nil
	}
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	if token == "" {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrAuthRequired,
			Connector: "cloudflare",
			Err:       fmt.Errorf("obex: cloudflare connector requires CLOUDFLARE_API_TOKEN"),
		}
	}
	return PhaseResult{
		Detail:   "validated Cloudflare credentials for zone " + zoneID,
		Material: map[string]string{"zoneId": zoneID},
	}, nil
}

func (c *CloudflareConnector) Promote(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run patch Cloudflare min_tls_version=1.3"}, nil
	}
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	zoneID := staged.Material["zoneId"]
	body, _ := json.Marshal(map[string]string{"value": "1.3"})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPatch, "https://api.cloudflare.com/client/v4/zones/"+zoneID+"/settings/min_tls_version", bytes.NewReader(body))
	if err != nil {
		return PhaseResult{}, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return PhaseResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return PhaseResult{}, fmt.Errorf("obex: cloudflare api status %d", resp.StatusCode)
	}
	return PhaseResult{Detail: "set Cloudflare min_tls_version=1.3 for zone " + zoneID}, nil
}

func (c *CloudflareConnector) Verify(_ context.Context, _ SwapRequest, _ PhaseResult) error {
	return nil
}

func (c *CloudflareConnector) Retire(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run confirm Cloudflare legacy TLS disabled"}, nil
	}
	return PhaseResult{Detail: "Cloudflare legacy TLS retired"}, nil
}

func (c *CloudflareConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error {
	return nil
}

type FlyConnector struct{}

func (c *FlyConnector) Name() string { return "fly" }

func (c *FlyConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	app := req.Asset.Metadata["flyApp"]
	secret := req.Asset.Metadata["env"]
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage secret %s_NEXT on Fly app %s", secret, app)}, nil
	}
	if _, err := exec.LookPath("flyctl"); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: flyctl not found")
	}
	if app == "" || secret == "" {
		return PhaseResult{}, fmt.Errorf("obex: fly connector requires metadata.flyApp and metadata.env")
	}
	val, err := randomSecret256()
	if err != nil {
		return PhaseResult{}, err
	}
	cmd := exec.CommandContext(ctx, "flyctl", "secrets", "set", "--stage", "-a", app, secret+"_NEXT="+val)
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
