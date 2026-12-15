package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

func stageDopplerKeyringJSON(ctx context.Context, req SwapRequest, project, cfg, secretName string) (PhaseResult, error) {
	curRaw, getErr := dopplerCLI.Get(ctx, project, cfg, secretName)
	if getErr != nil {
		return PhaseResult{}, fmt.Errorf("obex: failed reading Doppler keyring %s/%s %s: %w", project, cfg, secretName, getErr)
	}
	if curRaw != "" && !strings.HasPrefix(curRaw, "{") {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: refusing to overwrite non-JSON Doppler secret %s with keyring JSON (add %s_PREVIOUS for dual-key rotation or migrate to OBEX_KEYRING_JSON)", secretName, secretName),
		}
	}
	if req.Asset.Slot == "aead" {
		entry, err := keyring.GenerateAEADKey(req.TargetAlg)
		if err != nil {
			return PhaseResult{}, err
		}
		var kr *keyring.AEADKeyring
		if curRaw != "" {
			kr, err = keyring.ParseAEADKeyring([]byte(curRaw))
			if err != nil {
				return PhaseResult{}, fmt.Errorf("obex: invalid Doppler AEAD keyring JSON in %s: %w", secretName, err)
			}
			kr.AllowedAlgs = ensureAlgAllowed(kr.AllowedAlgs, req.TargetAlg)
			if err := kr.Stage(req.NewKeyID, entry); err != nil {
				return PhaseResult{}, err
			}
		} else {
			kr = &keyring.AEADKeyring{Active: req.NewKeyID, Keys: map[string]keyring.AEADKeyEntry{req.NewKeyID: entry}}
		}
		payload, err := json.Marshal(kr)
		if err != nil {
			return PhaseResult{}, err
		}
		if err := dopplerCLI.Set(ctx, project, cfg, secretName, string(payload)); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{
			Detail: fmt.Sprintf("staged AEAD key %s in Doppler %s/%s %s", req.NewKeyID, project, cfg, secretName),
			Material: map[string]string{
				"mode":      dopplerFormatKeyringJSON,
				"kind":      "aead",
				"project":   project,
				"config":    cfg,
				"secret":    secretName,
				"oldActive": kr.Active,
			},
		}, nil
	}
	entry, err := keyring.GenerateSigningKey(req.TargetAlg)
	if err != nil {
		return PhaseResult{}, err
	}
	var kr *keyring.SigningKeyring
	if curRaw != "" {
		kr, err = keyring.ParseSigningKeyring([]byte(curRaw))
		if err != nil {
			return PhaseResult{}, fmt.Errorf("obex: invalid Doppler signing keyring JSON in %s: %w", secretName, err)
		}
		kr.AllowedAlgs = ensureAlgAllowed(kr.AllowedAlgs, req.TargetAlg)
		if err := kr.Stage(req.NewKeyID, entry); err != nil {
			return PhaseResult{}, err
		}
	} else {
		kr = &keyring.SigningKeyring{Active: req.NewKeyID, Keys: map[string]keyring.SigningKeyEntry{req.NewKeyID: entry}}
	}
	payload, err := json.Marshal(kr)
	if err != nil {
		return PhaseResult{}, err
	}
	if err := dopplerCLI.Set(ctx, project, cfg, secretName, string(payload)); err != nil {
		return PhaseResult{}, err
	}
	return PhaseResult{
		Detail: fmt.Sprintf("staged signing key %s (%s) in Doppler %s/%s %s", req.NewKeyID, req.TargetAlg, project, cfg, secretName),
		Material: map[string]string{
			"mode":      dopplerFormatKeyringJSON,
			"kind":      "signing",
			"project":   project,
			"config":    cfg,
			"secret":    secretName,
			"oldActive": kr.Active,
		},
	}, nil
}

func promoteDopplerKeyringJSON(ctx context.Context, req SwapRequest, project, cfg, secret string) (PhaseResult, error) {
	raw, err := dopplerCLI.Get(ctx, project, cfg, secret)
	if err != nil {
		return PhaseResult{}, err
	}
	if req.Asset.Slot == "aead" {
		kr, err := keyring.ParseAEADKeyring([]byte(raw))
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
		return PhaseResult{Detail: "promoted Doppler AEAD keyring active=" + req.NewKeyID}, dopplerCLI.Set(ctx, project, cfg, secret, string(payload))
	}
	kr, err := keyring.ParseSigningKeyring([]byte(raw))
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
	return PhaseResult{Detail: "promoted Doppler signing keyring active=" + req.NewKeyID}, dopplerCLI.Set(ctx, project, cfg, secret, string(payload))
}

func retireDopplerKeyringJSON(ctx context.Context, req SwapRequest, staged PhaseResult, project, cfg, secret string) (PhaseResult, error) {
	raw, err := dopplerCLI.Get(ctx, project, cfg, secret)
	if err != nil {
		return PhaseResult{}, err
	}
	oldActive := staged.Material["oldActive"]
	now := time.Now().UTC()
	if req.Asset.Slot == "aead" {
		kr, err := keyring.ParseAEADKeyring([]byte(raw))
		if err != nil {
			return PhaseResult{}, err
		}
		pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
		detail, mode := "no previous Doppler AEAD key to retire", "retired"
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
		if err := dopplerCLI.Set(ctx, project, cfg, secret, string(payload)); err != nil {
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
	kr, err := keyring.ParseSigningKeyring([]byte(raw))
	if err != nil {
		return PhaseResult{}, err
	}
	pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, false)
	detail, mode := "no previous Doppler signing key to retire", "retired"
	if req.Immediate || (oldActive != "" && oldActive != kr.Active) {
		var rerr error
		detail, mode, rerr = applySigningRetire(kr, oldActive, pol, grace, req, now)
		if rerr != nil {
			return PhaseResult{}, rerr
		}
	}
	payload, err := json.Marshal(kr)
	if err != nil {
		return PhaseResult{}, err
	}
	if err := dopplerCLI.Set(ctx, project, cfg, secret, string(payload)); err != nil {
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

func retireDueDopplerKeyringJSON(ctx context.Context, asset inventory.Asset, project, cfg, secret string, now time.Time, dryRun, confirmReencrypted, force bool) (RetireOutcome, error) {
	raw, err := dopplerCLI.Get(ctx, project, cfg, secret)
	if err != nil {
		return RetireOutcome{}, err
	}
	if asset.Slot == "aead" {
		kr, err := keyring.ParseAEADKeyring([]byte(raw))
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
			if err := dopplerCLI.Set(ctx, project, cfg, secret, string(payload)); err != nil {
				return RetireOutcome{Remaining: remaining, MissingDeadline: missing, ActiveKid: kr.Active, Policy: pol}, err
			}
		}
		_, earliest := kr.RetiringSummary()
		return RetireOutcome{Retired: retired, Remaining: remaining, MissingDeadline: missing, ActiveKid: kr.Active, EarliestRetireAfter: earliest, Policy: pol}, nil
	}
	kr, err := keyring.ParseSigningKeyring([]byte(raw))
	if err != nil {
		return RetireOutcome{}, err
	}
	pol, _ := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, false)
	retired, remaining, missing := kr.RetireDueDetailed(now, confirmReencrypted, force)
	if !dryRun && len(retired) > 0 {
		payload, err := json.Marshal(kr)
		if err != nil {
			return RetireOutcome{Remaining: remaining, MissingDeadline: missing, ActiveKid: kr.Active, Policy: pol}, err
		}
		if err := dopplerCLI.Set(ctx, project, cfg, secret, string(payload)); err != nil {
			return RetireOutcome{Remaining: remaining, MissingDeadline: missing, ActiveKid: kr.Active, Policy: pol}, err
		}
	}
	_, earliest := kr.RetiringSummary()
	return RetireOutcome{Retired: retired, Remaining: remaining, MissingDeadline: missing, ActiveKid: kr.Active, EarliestRetireAfter: earliest, Policy: pol}, nil
}
