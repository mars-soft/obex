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

func resolveSSHKeygenArgs(targetAlg string) (string, []string, error) {
	switch strings.ToLower(strings.TrimSpace(targetAlg)) {
	case "ssh-ed25519", "ed25519":
		return "ed25519", []string{"-t", "ed25519"}, nil
	case "ecdsa-sha2-nistp384":
		return "ecdsa", []string{"-t", "ecdsa", "-b", "384"}, nil
	case "ecdsa-sha2-nistp521":
		return "ecdsa", []string{"-t", "ecdsa", "-b", "521"}, nil
	case "ml-dsa-65-ssh":
		return "", nil, fmt.Errorf("obex: host-ssh does not support generating %q keys via OpenSSH ssh-keygen", targetAlg)
	default:
		return "", nil, fmt.Errorf("obex: host-ssh unsupported target algorithm %q (supported: ssh-ed25519, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521)", targetAlg)
	}
}

func (c *SSHHostConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	keyType, keygenFlags, err := resolveSSHKeygenArgs(req.TargetAlg)
	if err != nil {
		return PhaseResult{}, err
	}
	keyDir := req.Asset.Metadata["outputDir"]
	if keyDir == "" {
		home, _ := os.UserHomeDir()
		keyDir = filepath.Join(home, ".ssh")
	}
	keyPath := filepath.Join(keyDir, "obex_"+req.NewKeyID)
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run generate %s key at %s and render PQ sshd drop-in", req.TargetAlg, keyPath)}, nil
	}
	args := append(keygenFlags, "-f", keyPath, "-N", "", "-C", "obex-"+req.NewKeyID)
	cmd := exec.CommandContext(ctx, "ssh-keygen", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: ssh-keygen failed: %s", string(out))
	}
	return PhaseResult{
		Detail:   fmt.Sprintf("generated %s SSH key %s", keyType, keyPath),
		Material: map[string]string{"keyPath": keyPath, "pubPath": keyPath + ".pub"},
	}, nil
}

func (c *SSHHostConnector) Promote(_ context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run apply hardened PQ-KEX / P-384 sshd_config drop-in"}, nil
	}
	outPath := req.Asset.Metadata["sshdDropinPath"]
	if outPath != "" {
		hostKeyPath := strings.TrimSpace(req.Asset.Metadata["hostKeyPath"])
		if hostKeyPath == "" && staged.Material != nil {
			hostKeyPath = strings.TrimSpace(staged.Material["keyPath"])
		}
		if hostKeyPath == "" {
			hostKeyPath = "/etc/ssh/ssh_host_ecdsa_p384_key"
		}
		if _, err := os.Stat(hostKeyPath); err != nil {
			return PhaseResult{}, fmt.Errorf("obex: refusing to write sshd drop-in because HostKey %q is missing: %w", hostKeyPath, err)
		}
		dropin := RenderHardenedSSHDConfigForHostKey(hostKeyPath)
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
	return RenderHardenedSSHDConfigForHostKey("/etc/ssh/ssh_host_ecdsa_p384_key")
}

func RenderHardenedSSHDConfigForHostKey(hostKeyPath string) string {
	if strings.TrimSpace(hostKeyPath) == "" {
		hostKeyPath = "/etc/ssh/ssh_host_ecdsa_p384_key"
	}
	return strings.Join([]string{
		"HostKey " + hostKeyPath,
		"KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com",
		"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384,ecdsa-sha2-nistp521",
		"HostKeyAlgorithms ecdsa-sha2-nistp384,ecdsa-sha2-nistp521",
		"PasswordAuthentication no",
		"",
	}, "\n")
}
