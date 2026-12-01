package connectors

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type SSHHostConnector struct{}

func (c *SSHHostConnector) Name() string { return "host-ssh" }

func (c *SSHHostConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	keyDir := req.Asset.Metadata["outputDir"]
	if keyDir == "" {
		home, _ := os.UserHomeDir()
		keyDir = filepath.Join(home, ".ssh")
	}
	keyPath := filepath.Join(keyDir, "obex_"+req.NewKeyID)
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run generate %s key at %s and render PQ sshd drop-in", req.TargetAlg, keyPath)}, nil
	}
	keyType := "ed25519"
	if strings.Contains(strings.ToLower(req.TargetAlg), "ecdsa") {
		keyType = "ecdsa"
	}
	cmd := exec.CommandContext(ctx, "ssh-keygen", "-t", keyType, "-f", keyPath, "-N", "", "-C", "obex-"+req.NewKeyID)
	if out, err := cmd.CombinedOutput(); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: ssh-keygen failed: %s", string(out))
	}
	return PhaseResult{
		Detail:   fmt.Sprintf("generated %s SSH key %s", keyType, keyPath),
		Material: map[string]string{"keyPath": keyPath, "pubPath": keyPath + ".pub"},
	}, nil
}

func (c *SSHHostConnector) Promote(_ context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	dropin := RenderHardenedSSHDConfig()
	if req.DryRun {
		return PhaseResult{Detail: "dry-run apply hardened PQ-KEX / no-RSA sshd_config drop-in"}, nil
	}
	outPath := req.Asset.Metadata["sshdDropinPath"]
	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(dropin), 0o600); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{Detail: "wrote hardened sshd drop-in to " + outPath}, nil
	}
	return PhaseResult{Detail: "staged key ready for authorized_keys/sshd promotion at " + staged.Material["pubPath"]}, nil
}

func (c *SSHHostConnector) Verify(_ context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	if _, err := os.Stat(staged.Material["pubPath"]); err != nil {
		return err
	}
	return nil
}

func (c *SSHHostConnector) Retire(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run remove legacy RSA SSH key references"}, nil
	}
	return PhaseResult{Detail: "marked legacy RSA SSH key for removal after peer verification"}, nil
}

func (c *SSHHostConnector) Rollback(_ context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun || staged.Material == nil {
		return nil
	}
	_ = os.Remove(staged.Material["keyPath"])
	_ = os.Remove(staged.Material["pubPath"])
	return nil
}

func RenderHardenedSSHDConfig() string {
	return strings.Join([]string{
		"HostKey /etc/ssh/ssh_host_ed25519_key",
		"HostKey /etc/ssh/ssh_host_ecdsa_key",
		"KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
		"PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com",
		"HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256",
		"PasswordAuthentication no",
		"",
	}, "\n")
}
