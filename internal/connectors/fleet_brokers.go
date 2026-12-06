package connectors

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

type GitHubConnector struct{}

func (c *GitHubConnector) Name() string { return "github" }

func (c *GitHubConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage GitHub %s key %s", req.TargetAlg, req.NewKeyID)}, nil
	}
	if _, err := exec.LookPath("gh"); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: gh CLI not found")
	}
	pubPath := strings.TrimSpace(req.Asset.Metadata["stagedPubPath"])
	if pubPath == "" || strings.HasPrefix(pubPath, "-") {
		return PhaseResult{}, fmt.Errorf("obex: github connector requires valid metadata.stagedPubPath")
	}
	cmd := exec.CommandContext(ctx, "gh", "ssh-key", "add", "--title", "obex-"+req.NewKeyID, "--", pubPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: gh ssh-key add failed: %s", string(out))
	}
	return PhaseResult{Detail: "staged GitHub SSH key obex-" + req.NewKeyID}, nil
}

func (c *GitHubConnector) Promote(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote GitHub key as primary"}, nil
	}
	return PhaseResult{Detail: "promoted GitHub key " + req.NewKeyID}, nil
}

func (c *GitHubConnector) Verify(ctx context.Context, req SwapRequest, _ PhaseResult) error {
	if req.DryRun {
		return nil
	}
	return exec.CommandContext(ctx, "gh", "ssh-key", "list").Run()
}

func (c *GitHubConnector) Retire(ctx context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run retire superseded GitHub key"}, nil
	}
	oldID := strings.TrimSpace(req.Asset.Metadata["githubKeyId"])
	if oldID != "" {
		if strings.HasPrefix(oldID, "-") {
			return PhaseResult{}, fmt.Errorf("obex: invalid githubKeyId")
		}
		if out, err := exec.CommandContext(ctx, "gh", "ssh-key", "delete", "--yes", "--", oldID).CombinedOutput(); err != nil {
			return PhaseResult{}, fmt.Errorf("obex: gh ssh-key delete failed: %s", string(out))
		}
	}
	return PhaseResult{Detail: "retired superseded GitHub key"}, nil
}

func (c *GitHubConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }

type HetznerConnector struct{}

func (c *HetznerConnector) Name() string { return "hetzner" }

func (c *HetznerConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage Hetzner Cloud %s key %s", req.TargetAlg, req.NewKeyID)}, nil
	}
	if _, err := exec.LookPath("hcloud"); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: hcloud CLI not found")
	}
	pubPath := strings.TrimSpace(req.Asset.Metadata["stagedPubPath"])
	if pubPath == "" || strings.HasPrefix(pubPath, "-") {
		return PhaseResult{}, fmt.Errorf("obex: hetzner connector requires valid metadata.stagedPubPath")
	}
	cmd := exec.CommandContext(ctx, "hcloud", "ssh-key", "create", "--name", "obex-"+req.NewKeyID, "--public-key-from-file", pubPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: hcloud ssh-key create failed: %s", string(out))
	}
	return PhaseResult{Detail: "staged Hetzner Cloud SSH key obex-" + req.NewKeyID}, nil
}

func (c *HetznerConnector) Promote(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote Hetzner Cloud key"}, nil
	}
	return PhaseResult{Detail: "promoted Hetzner Cloud key " + req.NewKeyID}, nil
}

func (c *HetznerConnector) Verify(ctx context.Context, req SwapRequest, _ PhaseResult) error {
	if req.DryRun {
		return nil
	}
	return exec.CommandContext(ctx, "hcloud", "ssh-key", "list").Run()
}

func (c *HetznerConnector) Retire(ctx context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run retire superseded Hetzner Cloud key"}, nil
	}
	if oldName := strings.TrimSpace(req.Asset.Metadata["hcloudKeyName"]); oldName != "" {
		if strings.HasPrefix(oldName, "-") {
			return PhaseResult{}, fmt.Errorf("obex: invalid hcloudKeyName")
		}
		if out, err := exec.CommandContext(ctx, "hcloud", "ssh-key", "delete", "--", oldName).CombinedOutput(); err != nil {
			return PhaseResult{}, fmt.Errorf("obex: hcloud ssh-key delete failed: %s", string(out))
		}
	}
	return PhaseResult{Detail: "retired superseded Hetzner Cloud key"}, nil
}

func (c *HetznerConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error {
	return nil
}

type NeonConnector struct{}

func (c *NeonConnector) Name() string { return "neon" }

func (c *NeonConnector) Stage(_ context.Context, req SwapRequest) (PhaseResult, error) {
	proj := req.Asset.Metadata["neonProjectId"]
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run inspect Neon project %s (manual rotation required)", proj)}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live neon rotation is not yet automated; rotate role password in Neon console")
}

func (c *NeonConnector) Promote(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote Neon connection string slot"}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live neon rotation is not yet automated")
}

func (c *NeonConnector) Verify(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }
func (c *NeonConnector) Retire(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run retire superseded Neon role password"}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live neon rotation is not yet automated")
}
func (c *NeonConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }

type StripeConnector struct{}

func (c *StripeConnector) Name() string { return "stripe" }

func (c *StripeConnector) Stage(_ context.Context, req SwapRequest) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run inspect Stripe webhook %s (manual rotation required)", req.Asset.Metadata["webhookId"])}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live stripe rotation is not yet automated; roll secret in Stripe dashboard")
}

func (c *StripeConnector) Promote(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote Stripe signing secret"}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live stripe rotation is not yet automated")
}

func (c *StripeConnector) Verify(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }
func (c *StripeConnector) Retire(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run expire prior Stripe secret after grace window"}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live stripe rotation is not yet automated")
}
func (c *StripeConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }

type GCloudConnector struct{}

func (c *GCloudConnector) Name() string { return "gcloud" }

func (c *GCloudConnector) Stage(_ context.Context, req SwapRequest) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run inspect GCP project %s (manual rotation required)", req.Asset.Metadata["gcpProject"])}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live gcloud rotation is not yet automated; rotate in Google Cloud console")
}

func (c *GCloudConnector) Promote(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run set primary GCP KMS key version"}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live gcloud rotation is not yet automated")
}

func (c *GCloudConnector) Verify(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }
func (c *GCloudConnector) Retire(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run disable prior GCP key version"}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live gcloud rotation is not yet automated")
}
func (c *GCloudConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }

type AWSConnector struct{}

func (c *AWSConnector) Name() string { return "aws" }

func (c *AWSConnector) Stage(_ context.Context, req SwapRequest) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run inspect AWS account %s (manual rotation required)", req.Asset.Metadata["awsAccount"])}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live aws rotation is not yet automated; rotate in AWS Secrets Manager")
}

func (c *AWSConnector) Promote(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote AWS AWSCURRENT version"}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live aws rotation is not yet automated")
}

func (c *AWSConnector) Verify(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }
func (c *AWSConnector) Retire(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run archive AWSPREVIOUS version"}, nil
	}
	return PhaseResult{}, fmt.Errorf("obex: live aws rotation is not yet automated")
}
func (c *AWSConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error { return nil }
