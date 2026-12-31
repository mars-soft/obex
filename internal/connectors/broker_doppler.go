package connectors

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

type DopplerConnector struct{}

func (c *DopplerConnector) Name() string { return "doppler" }

func (c *DopplerConnector) Stage(ctx context.Context, req SwapRequest) (PhaseResult, error) {
	mode := dopplerMode(req.Asset)
	slotOK := req.Asset.Slot == "aead" || req.Asset.Slot == "mac" || (mode == dopplerFormatKeyringJSON && req.Asset.Slot == "sign.software")
	if !slotOK {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: doppler connector only rotates AEAD, HMAC, or signing keyring slots, not %q", req.Asset.Slot),
		}
	}
	project := strings.TrimSpace(req.Asset.Metadata["dopplerProject"])
	cfg := strings.TrimSpace(req.Asset.Metadata["dopplerConfig"])
	secretName := strings.TrimSpace(req.Asset.Metadata["env"])
	if secretName == "" {
		secretName = strings.TrimSpace(req.Asset.Name)
	}
	if !validDopplerIdent(project) || !validDopplerIdent(cfg) || !validDopplerIdent(secretName) {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: doppler connector requires valid metadata.dopplerProject, dopplerConfig, and secret name"),
		}
	}
	if mode != dopplerFormatKeyringJSON && isAsymmetricDopplerName(secretName) {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: refusing to rotate asymmetric key or certificate %q via symmetric Doppler rotation", secretName),
		}
	}
	if mode == dopplerFormatVersionedQuad {
		if !req.DryRun {
			if err := dopplerCLI.LookPath(); err != nil {
				return PhaseResult{}, err
			}
		}
		return stageDopplerVersionedQuad(ctx, req, project, cfg, secretName)
	}
	if mode == dopplerFormatDualKey {
		prevName := dopplerPrevEnv(req.Asset, secretName)
		if !validDopplerIdent(prevName) {
			return PhaseResult{}, &ConnectorError{
				Kind:      ErrPermanent,
				Connector: "doppler",
				Err:       fmt.Errorf("obex: doppler dual-key requires valid previousEnv metadata"),
			}
		}
		if req.DryRun {
			return PhaseResult{
				Detail: fmt.Sprintf("dry-run stage dual-key %s (%s) in Doppler %s/%s", secretName, req.TargetAlg, project, cfg),
				Material: map[string]string{
					"mode":       dopplerFormatDualKey,
					"project":    project,
					"config":     cfg,
					"secret":     secretName,
					"prevSecret": prevName,
				},
			}, nil
		}
		if err := dopplerCLI.LookPath(); err != nil {
			return PhaseResult{}, err
		}
		if err := checkAEADPreviousEmpty(ctx, req, project, cfg, prevName, ""); err != nil {
			return PhaseResult{}, err
		}
		curSecret, err := dopplerCLI.Get(ctx, project, cfg, secretName)
		if err != nil || curSecret == "" {
			return PhaseResult{}, fmt.Errorf("obex: failed reading current Doppler secret %s/%s %s: %w", project, cfg, secretName, err)
		}
		if err := validateSymmetricDopplerValue(secretName, curSecret); err != nil {
			return PhaseResult{}, err
		}
		val, err := generateDopplerSecretMatching(curSecret, req.Asset.Slot, req.Asset.Metadata)
		if err != nil {
			return PhaseResult{}, err
		}
		nextName := secretName + "_NEXT"
		if err := dopplerCLI.Set(ctx, project, cfg, nextName, val); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{
			Detail: fmt.Sprintf("staged %s in Doppler %s/%s", nextName, project, cfg),
			Material: map[string]string{
				"mode":       dopplerFormatDualKey,
				"project":    project,
				"config":     cfg,
				"secret":     secretName,
				"prevSecret": prevName,
				"nextSecret": nextName,
				"stagedHash": secretDigestHex(val),
			},
		}, nil
	}
	if req.DryRun {
		return PhaseResult{
			Detail: fmt.Sprintf("dry-run stage %s (%s) in Doppler %s/%s %s", req.NewKeyID, req.TargetAlg, project, cfg, secretName),
			Material: map[string]string{
				"mode":    dopplerFormatKeyringJSON,
				"project": project,
				"config":  cfg,
				"secret":  secretName,
			},
		}, nil
	}
	if err := dopplerCLI.LookPath(); err != nil {
		return PhaseResult{}, err
	}
	return stageDopplerKeyringJSON(ctx, req, project, cfg, secretName)
}

func (c *DopplerConnector) Promote(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote Doppler secret"}, nil
	}
	mode := staged.Material["mode"]
	if mode == "" {
		mode = dopplerMode(req.Asset)
	}
	if mode == dopplerFormatVersionedQuad {
		return promoteDopplerVersionedQuad(ctx, req, staged)
	}
	project, cfg, secret := staged.Material["project"], staged.Material["config"], staged.Material["secret"]
	if mode == dopplerFormatKeyringJSON {
		res, err := promoteDopplerKeyringJSON(ctx, req, project, cfg, secret)
		if err == nil {
			staged.Material["promoted"] = "1"
		}
		return res, err
	}
	nextVal, err := dopplerCLI.Get(ctx, project, cfg, staged.Material["nextSecret"])
	if err != nil || nextVal == "" {
		return PhaseResult{}, fmt.Errorf("obex: missing staged Doppler secret %s: %w", staged.Material["nextSecret"], err)
	}
	prevName := staged.Material["prevSecret"]
	if prevName == "" {
		prevName = dopplerPrevEnv(req.Asset, secret)
	}
	if !req.Immediate {
		prevVal, err := dopplerCLI.Get(ctx, project, cfg, secret)
		if err != nil || prevVal == "" {
			return PhaseResult{}, fmt.Errorf("obex: failed reading current Doppler secret %s before promote: %w", secret, err)
		}
		if err := dopplerCLI.Set(ctx, project, cfg, prevName, prevVal); err != nil {
			return PhaseResult{}, err
		}
		staged.Material["preservedPrev"] = "1"
	}
	if err := dopplerCLI.Set(ctx, project, cfg, secret, nextVal); err != nil {
		return PhaseResult{}, err
	}
	staged.Material["promoted"] = "1"
	return PhaseResult{Detail: "promoted Doppler secret " + secret}, nil
}

func (c *DopplerConnector) Verify(ctx context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	m := staged.Material
	mode := m["mode"]
	if mode == dopplerFormatVersionedQuad {
		return verifyDopplerVersionedQuad(ctx, staged)
	}
	project, cfg := m["project"], m["config"]
	if mode == dopplerFormatDualKey {
		target := m["nextSecret"]
		if m["promoted"] == "1" {
			target = m["secret"]
		}
		val, err := dopplerCLI.Get(ctx, project, cfg, target)
		if err != nil || val == "" {
			return fmt.Errorf("obex: doppler verify failed for %s: %w", target, err)
		}
		if wantHash := m["stagedHash"]; wantHash != "" && secretDigestHex(val) != wantHash {
			return fmt.Errorf("obex: doppler verify hash mismatch on %s", target)
		}
		return nil
	}
	val, err := dopplerCLI.Get(ctx, project, cfg, m["secret"])
	if err != nil || val == "" {
		return fmt.Errorf("obex: doppler verify failed for %s: %w", m["secret"], err)
	}
	return nil
}

func (c *DopplerConnector) Retire(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	mode := staged.Material["mode"]
	if mode == "" {
		mode = dopplerMode(req.Asset)
	}
	if req.DryRun {
		if req.Immediate {
			return PhaseResult{Detail: "dry-run revoke previous Doppler key immediately", Material: map[string]string{"retireMode": "immediate"}}, nil
		}
		if req.Asset.Slot == "aead" {
			return PhaseResult{Detail: "dry-run keep previous Doppler AEAD key for decrypt-only until DB re-encryption sweep", Material: map[string]string{"retireMode": "reencrypt"}}, nil
		}
		return PhaseResult{Detail: "dry-run keep Doppler _PREVIOUS secret for rollover grace", Material: map[string]string{"retireMode": "ttl"}}, nil
	}
	if mode == dopplerFormatVersionedQuad {
		return retireDopplerVersionedQuad(ctx, req, staged)
	}
	project, cfg, secret := staged.Material["project"], staged.Material["config"], staged.Material["secret"]
	if mode == dopplerFormatKeyringJSON {
		return retireDopplerKeyringJSON(ctx, req, staged, project, cfg, secret)
	}
	_ = dopplerCLI.Delete(ctx, project, cfg, staged.Material["nextSecret"])
	prevName := staged.Material["prevSecret"]
	if prevName == "" {
		prevName = dopplerPrevEnv(req.Asset, secret)
	}
	if req.Immediate {
		if err := dopplerCLI.Set(ctx, project, cfg, prevName, ""); err != nil {
			return PhaseResult{}, fmt.Errorf("obex: failed clearing Doppler %s: %w", prevName, err)
		}
		return PhaseResult{
			Detail:   "cleared Doppler " + prevName + " immediately",
			Material: map[string]string{"retireMode": "immediate", "retiringCount": "0"},
		}, nil
	}
	retireMode := dopplerRetireMode(req.Asset.Slot)
	return PhaseResult{
		Detail:   fmt.Sprintf("cleaned Doppler staging slot (kept %s for %s grace)", prevName, retireMode),
		Material: map[string]string{"retireMode": retireMode, "retiringCount": "1"},
	}, nil
}

func RetireDueDoppler(ctx context.Context, asset inventory.Asset, now time.Time, dryRun, confirmReencrypted, force bool) (RetireOutcome, error) {
	project := strings.TrimSpace(asset.Metadata["dopplerProject"])
	cfg := strings.TrimSpace(asset.Metadata["dopplerConfig"])
	secret := strings.TrimSpace(asset.Metadata["env"])
	if secret == "" {
		secret = strings.TrimSpace(asset.Name)
	}
	if !validDopplerIdent(project) || !validDopplerIdent(cfg) || !validDopplerIdent(secret) {
		return RetireOutcome{}, fmt.Errorf("obex: doppler asset %s missing or invalid dopplerProject/dopplerConfig", asset.ID)
	}
	if err := dopplerCLI.LookPath(); err != nil {
		return RetireOutcome{}, err
	}
	mode := dopplerMode(asset)
	if mode == dopplerFormatKeyringJSON {
		return retireDueDopplerKeyringJSON(ctx, asset, project, cfg, secret, now, dryRun, confirmReencrypted, force)
	}
	policy := keyring.RetirePolicyTTL
	if asset.Slot == "aead" {
		policy = keyring.RetirePolicyReencrypt
	}
	prevName := dopplerPrevEnv(asset, secret)
	prevVal, err := dopplerCLI.Get(ctx, project, cfg, prevName)
	if err != nil || prevVal == "" {
		return RetireOutcome{Policy: policy}, nil
	}
	if !force && !confirmReencrypted {
		return RetireOutcome{Remaining: 1, Policy: policy}, nil
	}
	retired := []string{prevName}
	if !dryRun {
		if err := dopplerCLI.Set(ctx, project, cfg, prevName, ""); err != nil {
			return RetireOutcome{Remaining: 1, Policy: policy}, err
		}
	}
	if mode == dopplerFormatVersionedQuad {
		if prevVer := strings.TrimSpace(asset.Metadata["previousVersionEnv"]); validDopplerIdent(prevVer) {
			if pv, gerr := dopplerCLI.Get(ctx, project, cfg, prevVer); gerr == nil && pv != "" {
				if !dryRun {
					if err := dopplerCLI.Set(ctx, project, cfg, prevVer, ""); err != nil {
						return RetireOutcome{Retired: retired, Remaining: 1, Policy: policy}, err
					}
				}
				retired = append(retired, prevVer)
			}
		}
	}
	return RetireOutcome{Retired: retired, Policy: policy}, nil
}

func (c *DopplerConnector) Rollback(ctx context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun || staged.Material == nil {
		return nil
	}
	mode := staged.Material["mode"]
	if mode == dopplerFormatVersionedQuad || mode == dopplerFormatDualKey {
		return rollbackDopplerQuadOrDual(ctx, req, staged)
	}
	return nil
}

func isAsymmetricDopplerName(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	return strings.Contains(u, "PUBLIC_KEY") ||
		strings.Contains(u, "PRIVATE_KEY") ||
		strings.HasSuffix(u, "_PUBKEY") ||
		strings.HasSuffix(u, "_PUB_KEY") ||
		strings.Contains(u, "TLS_CERT") ||
		strings.HasSuffix(u, "_CERTIFICATE") ||
		strings.HasSuffix(u, "_CERT") ||
		strings.HasSuffix(u, "_CERT_PEM") ||
		strings.HasSuffix(u, "_CA_PEM") ||
		strings.HasSuffix(u, "_CA_CRT") ||
		strings.HasSuffix(u, "_KEY_PEM") ||
		strings.HasSuffix(u, "_RECIPIENT")
}

func validateSymmetricDopplerValue(secretName, val string) error {
	if strings.Contains(val, "-----BEGIN ") {
		return &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: refusing to overwrite PEM asymmetric key or certificate in %s with symmetric bytes", secretName),
		}
	}
	return nil
}
