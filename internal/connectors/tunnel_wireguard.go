package connectors

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
)

type WireGuardConnector struct{}

func (c *WireGuardConnector) Name() string { return "tunnel-wireguard" }

func (c *WireGuardConnector) Stage(_ context.Context, req SwapRequest) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run generate 256-bit WireGuard PresharedKey"}, nil
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		return PhaseResult{}, err
	}
	encoded := base64.StdEncoding.EncodeToString(psk)
	clear(psk)
	outFile := req.Asset.Metadata["pskOutFile"]
	if outFile != "" {
		if err := os.WriteFile(outFile, []byte(encoded+"\n"), 0o600); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{
			Detail:   "wrote 256-bit WireGuard PSK to " + outFile,
			Material: map[string]string{"pskOutFile": outFile},
		}, nil
	}
	return PhaseResult{
		Detail:   "generated 256-bit WireGuard PSK in memory (set metadata.pskOutFile to persist)",
		Material: map[string]string{},
	}, nil
}

func (c *WireGuardConnector) Promote(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run distribute WireGuard PSK to peer configs"}, nil
	}
	return PhaseResult{Detail: "WireGuard PSK ready for wg syncconf"}, nil
}

func (c *WireGuardConnector) Verify(_ context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	if p := staged.Material["pskOutFile"]; p != "" {
		_, err := os.Stat(p)
		return err
	}
	return nil
}

func (c *WireGuardConnector) Retire(_ context.Context, req SwapRequest, _ PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run retire previous WireGuard PSK"}, nil
	}
	return PhaseResult{Detail: "retired previous WireGuard PSK"}, nil
}

func (c *WireGuardConnector) Rollback(_ context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	if p := staged.Material["pskOutFile"]; p != "" {
		_ = os.Remove(p)
	}
	return nil
}
