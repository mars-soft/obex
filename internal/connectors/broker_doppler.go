package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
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
	if project == "" || cfg == "" || strings.HasPrefix(project, "-") || strings.HasPrefix(cfg, "-") || strings.HasPrefix(secretName, "-") {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: doppler connector requires valid metadata.dopplerProject, dopplerConfig, and secret name"),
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
		} else {
			kr.AllowedAlgs = ensureAlgAllowed(kr.AllowedAlgs, req.TargetAlg)
			if err := kr.Stage(req.NewKeyID, entry); err != nil {
				return PhaseResult{}, err
			}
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
	nextVal, err := exec.CommandContext(ctx, "doppler", "secrets", "get", staged.Material["nextSecret"], "--project", project, "--config", cfg, "--plain").Output()
	if err != nil {
		return PhaseResult{}, err
	}
	if !req.Immediate {
		prevVal, _ := exec.CommandContext(ctx, "doppler", "secrets", "get", secret, "--project", project, "--config", cfg, "--plain").Output()
		if len(strings.TrimSpace(string(prevVal))) > 0 {
			if err := dopplerSet(ctx, project, cfg, secret+"_PREVIOUS", strings.TrimSpace(string(prevVal))); err != nil {
				return PhaseResult{}, err
			}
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
		if req.Immediate {
			return PhaseResult{Detail: "dry-run revoke previous Doppler key immediately", Material: map[string]string{"retireMode": "immediate"}}, nil
		}
		if req.Asset.Slot == "aead" {
			return PhaseResult{Detail: "dry-run keep previous Doppler AEAD key for decrypt-only until DB re-encryption sweep", Material: map[string]string{"retireMode": "reencrypt"}}, nil
		}
		return PhaseResult{Detail: "dry-run keep Doppler _PREVIOUS secret for rollover grace", Material: map[string]string{"retireMode": "ttl"}}, nil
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
		pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
		now := time.Now().UTC()
		detail := "no previous Doppler AEAD key to retire"
		mode := "retired"
		if req.Immediate || (oldActive != "" && oldActive != kr.Active) {
			var rerr error
			detail, mode, rerr = applyAEADRetire(kr, oldActive, pol, grace, req, now)
			if rerr != nil {
				return PhaseResult{}, rerr
			}
		}
		payload, err := json.Marshal(kr)
		if err != nil {
			return PhaseResult{}, err
		}
		if err := dopplerSet(ctx, project, cfg, secret, string(payload)); err != nil {
			return PhaseResult{}, err
		}
		cnt, earliest := kr.RetiringSummary()
		return PhaseResult{
			Detail: detail,
			Material: map[string]string{
				"retireMode":    mode,
				"retiringCount": fmt.Sprintf("%d", cnt),
				"retireAfter":   earliest,
				"activeKid":     kr.Active,
			},
		}, nil
	}
	_ = exec.CommandContext(ctx, "doppler", "secrets", "delete", staged.Material["nextSecret"], "--project", project, "--config", cfg, "--yes").Run()
	if req.Immediate {
		prevName := secret + "_PREVIOUS"
		prevVal, getErr := exec.CommandContext(ctx, "doppler", "secrets", "get", prevName, "--project", project, "--config", cfg, "--plain").Output()
		if getErr == nil && len(strings.TrimSpace(string(prevVal))) > 0 {
			delCmd := exec.CommandContext(ctx, "doppler", "secrets", "delete", prevName, "--project", project, "--config", cfg, "--yes")
			if out, delErr := delCmd.CombinedOutput(); delErr != nil {
				return PhaseResult{}, fmt.Errorf("obex: failed revoking Doppler %s: %s", prevName, strings.TrimSpace(string(out)))
			}
		}
		return PhaseResult{
			Detail:   "revoked Doppler " + prevName + " immediately",
			Material: map[string]string{"retireMode": "immediate", "retiringCount": "0"},
		}, nil
	}
	return PhaseResult{
		Detail:   "cleaned Doppler staging slot (kept " + secret + "_PREVIOUS for rollover grace)",
		Material: map[string]string{"retireMode": "ttl", "retiringCount": "1"},
	}, nil
}

func RetireDueDoppler(ctx context.Context, asset inventory.Asset, now time.Time, dryRun, confirmReencrypted, force bool) (RetireOutcome, error) {
	project := asset.Metadata["dopplerProject"]
	cfg := asset.Metadata["dopplerConfig"]
	secret := asset.Metadata["env"]
	if secret == "" {
		secret = asset.Name
	}
	if project == "" || cfg == "" || strings.HasPrefix(project, "-") || strings.HasPrefix(cfg, "-") || strings.HasPrefix(secret, "-") {
		return RetireOutcome{}, fmt.Errorf("obex: doppler asset %s missing or invalid dopplerProject/dopplerConfig", asset.ID)
	}
	if _, err := exec.LookPath("doppler"); err != nil {
		return RetireOutcome{}, fmt.Errorf("obex: doppler cli not found")
	}
	if asset.Slot == "aead" {
		raw, err := exec.CommandContext(ctx, "doppler", "secrets", "get", secret, "--project", project, "--config", cfg, "--plain").Output()
		if err != nil {
			return RetireOutcome{}, err
		}
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return RetireOutcome{}, err
		}
		pol, _ := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
		retired, remaining, missing := kr.RetireDueDetailed(now, confirmReencrypted, force)
		if !dryRun && len(retired) > 0 {
			payload, err := json.Marshal(kr)
			if err != nil {
				return RetireOutcome{Remaining: remaining, MissingDeadline: missing, ActiveKid: kr.Active, Policy: pol}, err
			}
			if err := dopplerSet(ctx, project, cfg, secret, string(payload)); err != nil {
				return RetireOutcome{Remaining: remaining, MissingDeadline: missing, ActiveKid: kr.Active, Policy: pol}, err
			}
		}
		_, earliest := kr.RetiringSummary()
		return RetireOutcome{
			Retired:             retired,
			Remaining:           remaining,
			MissingDeadline:     missing,
			ActiveKid:           kr.Active,
			EarliestRetireAfter: earliest,
			Policy:              pol,
		}, nil
	}
	prevName := secret + "_PREVIOUS"
	prevVal, err := exec.CommandContext(ctx, "doppler", "secrets", "get", prevName, "--project", project, "--config", cfg, "--plain").Output()
	if err != nil || len(strings.TrimSpace(string(prevVal))) == 0 {
		return RetireOutcome{Policy: keyring.RetirePolicyTTL}, nil
	}
	if !force && !confirmReencrypted {
		return RetireOutcome{Remaining: 1, Policy: keyring.RetirePolicyTTL}, nil
	}
	if !dryRun {
		cmd := exec.CommandContext(ctx, "doppler", "secrets", "delete", prevName, "--project", project, "--config", cfg, "--yes")
		if out, err := cmd.CombinedOutput(); err != nil {
			return RetireOutcome{Remaining: 1, Policy: keyring.RetirePolicyTTL}, fmt.Errorf("obex: doppler delete %s failed: %s", prevName, string(out))
		}
	}
	return RetireOutcome{Retired: []string{prevName}, Policy: keyring.RetirePolicyTTL}, nil
}

func (c *DopplerConnector) Rollback(_ context.Context, _ SwapRequest, _ PhaseResult) error {
	return nil
}

func dopplerSet(ctx context.Context, project, cfg, name, val string) error {
	if strings.HasPrefix(project, "-") || strings.HasPrefix(cfg, "-") || strings.HasPrefix(name, "-") {
		return fmt.Errorf("obex: invalid doppler identifier")
	}
	cmd := exec.CommandContext(ctx, "doppler", "secrets", "set", name, "--project", project, "--config", cfg, "--silent")
	cmd.Stdin = strings.NewReader(val)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("obex: doppler set %s failed: %s", name, string(out))
	}
	return nil
}
