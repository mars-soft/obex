package scanner

import (
	"context"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
)

func TestParseGitHubAndHetznerSSHKeys(t *testing.T) {
	now := time.Now().UTC()
	ghOut := "work-laptop\tssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\t2024-01-01\t101\nnew-box\tssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI\t2026-01-01\t102\n"
	ghAssets := ParseGitHubSSHKeys(ghOut, now)
	if len(ghAssets) != 2 {
		t.Fatalf("expected 2 GitHub SSH keys, got %d", len(ghAssets))
	}
	if ghAssets[0].CurrentAlg != "RSA-2048" || ghAssets[1].CurrentAlg != "ssh-ed25519" {
		t.Fatalf("unexpected GitHub key algorithms: %s, %s", ghAssets[0].CurrentAlg, ghAssets[1].CurrentAlg)
	}

	hcloudRaw := []byte(`[{"id":1,"name":"legacy","public_key":"ssh-rsa AAAAB3"},{"id":2,"name":"modern","public_key":"ssh-ed25519 AAAAC3"}]`)
	hcAssets := ParseHetznerSSHKeys(hcloudRaw, now)
	if len(hcAssets) != 2 {
		t.Fatalf("expected 2 Hetzner SSH keys, got %d", len(hcAssets))
	}
	if hcAssets[0].CurrentAlg != "RSA-2048" || hcAssets[1].CurrentAlg != "ssh-ed25519" {
		t.Fatalf("unexpected Hetzner key algorithms: %s, %s", hcAssets[0].CurrentAlg, hcAssets[1].CurrentAlg)
	}

	reg := connectors.NewDefaultRegistry()
	for _, name := range []string{"1password", "doppler", "github", "cloudflare", "fly", "hetzner", "neon", "stripe", "gcloud", "aws"} {
		if _, err := reg.Get(name); err != nil {
			t.Fatalf("broker connector %q missing from default registry: %v", name, err)
		}
	}
	for _, manualName := range []string{"neon", "stripe", "gcloud", "aws"} {
		conn, _ := reg.Get(manualName)
		if _, err := conn.Stage(context.Background(), connectors.SwapRequest{DryRun: false}); err == nil {
			t.Fatalf("discovery-only connector %q must refuse live Stage instead of falsely succeeding", manualName)
		}
	}
}
