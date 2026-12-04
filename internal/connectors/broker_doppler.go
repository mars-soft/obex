package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/mars-soft/obex/pkg/keyring"
)

type DopplerConnector struct{}

func (c *DopplerConnector) Name() string { return "doppler" }

func (c *DopplerConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	if req.Asset.Slot != "aead" && req.Asset.Slot != "mac" {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: doppler connector only rotates AEAD or HMAC keyring slots, not %q", req.Asset.Slot),
		}
	}
	project := req.Asset.Metadata["dopplerProject"]
	cfg := req.Asset.Metadata["dopplerConfig"]
	secretName := req.Asset.Metadata["env"]
	if secretName == "" {
		secretName = req.Asset.Name
	}
	if project == "" || cfg == "" {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: doppler connector requires metadata.dopplerProject and metadata.dopplerConfig"),
		}
	}
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage %s (%s) in Doppler %s/%s %s", req.NewKeyID, req.TargetAlg, project, cfg, secretName)}, nil
	}
	if _, err := exec.LookPath("doppler"); err != nil {
		return PhaseResult{}, fmt.Errorf("obex: doppler cli not found")
	}
	if req.Asset.Slot == "aead" {
		entry, err := keyring.GenerateAEADKey(req.TargetAlg)
		if err != nil {
			return PhaseResult{}, err
		}
		curRaw, err := exec.CommandContext(ctx, "doppler", "secrets", "get", secretName, "--project", project, "--config", cfg, "--plain").Output()
		var kr *keyring.AEADKeyring
		if err == nil && len(strings.TrimSpace(string(curRaw))) > 0 {
			kr, _ = keyring.ParseAEADKeyring(curRaw)
		}
		if kr == nil {
			kr = &keyring.AEADKeyring{Active: req.NewKeyID, Keys: map[string]keyring.AEADKeyEntry{req.NewKeyID: entry}}
		} else if err := kr.Stage(req.NewKeyID, entry); err != nil {
			return PhaseResult{}, err
		}
		payload, err := json.Marshal(kr)
		if err != nil {
			return PhaseResult{}, err
		}
		if err := dopplerSet(ctx, project, cfg, secretName, string(payload)); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{
			Detail:   fmt.Sprintf("staged AEAD key %s in Doppler %s/%s %s", req.NewKeyID, project, cfg, secretName),
			Material: map[string]string{"project": project, "config": cfg, "secret": secretName, "oldActive": kr.Active},
		}, nil
	}
	val, err := randomSecret256()
	if err != nil {
		return PhaseResult{}, err
	}
	nextName := secretName + "_NEXT"
	if err := dopplerSet(ctx, project, cfg, nextName, val); err != nil {
		return PhaseResult{}, err
	}
	return PhaseResult{
		Detail:   fmt.Sprintf("staged %s in Doppler %s/%s", nextName, project, cfg),
		Material: map[string]string{"project": project, "config": cfg, "secret": secretName, "nextSecret": nextName},
	}, nil
}

func (c *DopplerConnector) Promote(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote Doppler secret"}, nil
	}
	project, cfg, secret := staged.Material["project"], staged.Material["config"], staged.Material["secret"]
	if req.Asset.Slot == "aead" {
		raw, err := exec.CommandContext(ctx, "doppler", "secrets", "get", secret, "--project", project, "--config", cfg, "--plain").Output()
		if err != nil {
			return PhaseResult{}, err
		}
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return PhaseResult{}, err
		}
		if err := kr.Promote(req.NewKeyID); err != nil {
			return PhaseResult{}, err
		}
		payload, err := json.Marshal(kr)
		if err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{Detail: "promoted Doppler AEAD keyring active=" + req.NewKeyID}, dopplerSet(ctx, project, cfg, secret, string(payload))
	}
	prevVal, _ := exec.CommandContext(ctx, "doppler", "secrets", "get", secret, "--project", project, "--config", cfg, "--plain").Output()
	nextVal, err := exec.CommandContext(ctx, "doppler", "secrets", "get", staged.Material["nextSecret"], "--project", project, "--config", cfg, "--plain").Output()
	if err != nil {
		return PhaseResult{}, err
	}
	if len(strings.TrimSpace(string(prevVal))) > 0 {
		if err := dopplerSet(ctx, project, cfg, secret+"_PREVIOUS", strings.TrimSpace(string(prevVal))); err != nil {
			return PhaseResult{}, err
		}
	}
	return PhaseResult{Detail: "promoted Doppler secret " + secret}, dopplerSet(ctx, project, cfg, secret, strings.TrimSpace(string(nextVal)))
}

func (c *DopplerConnector) Verify(ctx context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	cmd := exec.CommandContext(ctx, "doppler", "secrets", "get", staged.Material["secret"], "--project", staged.Material["project"], "--config", staged.Material["config"], "--plain")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("obex: doppler verify failed: %s", string(out))
	}
	return nil
}

func (c *DopplerConnector) Retire(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run retire previous Doppler key"}, nil
	}
	project, cfg, secret := staged.Material["project"], staged.Material["config"], staged.Material["secret"]
	if req.Asset.Slot == "aead" {
		raw, err := exec.CommandContext(ctx, "doppler", "secrets", "get", secret, "--project", project, "--config", cfg, "--plain").Output()
		if err != nil {
			return PhaseResult{}, err
		}
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return PhaseResult{}, err
		}
		oldActive := staged.Material["oldActive"]
		detail := "retired previous AEAD key from Doppler keyring"
		if req.Immediate {
			retired, _ := kr.RetireDue(time.Now().UTC(), true, true)
			detail = fmt.Sprintf("revoked %d previous Doppler AEAD key(s) immediately: %s", len(retired), strings.Join(retired, ", "))
		} else if oldActive != "" && oldActive != kr.Active {
			pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
			if pol == keyring.RetirePolicyImmediate {
				_ = kr.Retire(oldActive)
				detail = "retired previous AEAD key " + oldActive + " from Doppler keyring immediately"
			} else if pol == keyring.RetirePolicyReencrypt {
				_ = kr.MarkRetiring(oldActive, time.Time{})
				detail = "kept Doppler AEAD key " + oldActive + " for decrypt-only until DB re-encryption sweep"
			} else {
				if req.GracePeriod > 0 {
					grace = req.GracePeriod
				}
				until := time.Now().UTC().Add(grace)
				_ = kr.MarkRetiring(oldActive, until)
				detail = fmt.Sprintf("kept Doppler AEAD key %s for decrypt-only until %s", oldActive, until.Format(time.RFC3339))
			}
		}
		payload, err := json.Marshal(kr)
		if err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{Detail: detail}, dopplerSet(ctx, project, cfg, secret, string(payload))
	}
	_ = exec.CommandContext(ctx, "doppler", "secrets", "delete", staged.Material["nextSecret"], "--project", project, "--config", cfg, "--yes").Run()
	return PhaseResult{Detail: "cleaned Doppler staging slot"}, nil
}

func (c *DopplerConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error {
	return nil
}

func dopplerSet(ctx context.Context, project, cfg, name, val string) error {
	cmd := exec.CommandContext(ctx, "doppler", "secrets", "set", "--project", project, "--config", cfg, name+"="+val)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("obex: doppler set %s failed: %s", name, string(out))
	}
	return nil
}
