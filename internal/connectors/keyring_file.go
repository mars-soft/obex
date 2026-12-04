package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mars-soft/obex/pkg/keyring"
)

type KeyringFileConnector struct{}

func (c *KeyringFileConnector) Name() string { return "keyring-file" }

func (c *KeyringFileConnector) Stage(_ context.Context, req SwapRequest) (PhaseResult, error) {
	path := req.Asset.Metadata["keyringFile"]
	if path == "" {
		return PhaseResult{}, fmt.Errorf("obex: asset %s missing metadata.keyringFile", req.Asset.ID)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return PhaseResult{}, err
	}
	if req.Asset.Slot == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return PhaseResult{}, err
		}
		oldActive := kr.Active
		entry, err := keyring.GenerateAEADKey(req.TargetAlg)
		if err != nil {
			return PhaseResult{}, err
		}
		if req.DryRun {
			return PhaseResult{Detail: fmt.Sprintf("dry-run stage AEAD %s (%s) in %s", req.NewKeyID, req.TargetAlg, path)}, nil
		}
		if err := kr.Stage(req.NewKeyID, entry); err != nil {
			return PhaseResult{}, err
		}
		if err := writeJSONAtomic(path, kr); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{
			Detail:   fmt.Sprintf("staged AEAD key %s (%s) alongside %s", req.NewKeyID, req.TargetAlg, oldActive),
			Material: map[string]string{"oldActive": oldActive, "path": path, "kind": "aead"},
		}, nil
	}

	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return PhaseResult{}, err
	}
	oldActive := kr.Active
	entry, err := keyring.GenerateSigningKey(req.TargetAlg)
	if err != nil {
		return PhaseResult{}, err
	}
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage signing %s (%s) in %s", req.NewKeyID, req.TargetAlg, path)}, nil
	}
	if err := kr.Stage(req.NewKeyID, entry); err != nil {
		return PhaseResult{}, err
	}
	if err := writeJSONAtomic(path, kr); err != nil {
		return PhaseResult{}, err
	}
	return PhaseResult{
		Detail:   fmt.Sprintf("staged signing key %s (%s) alongside %s", req.NewKeyID, req.TargetAlg, oldActive),
		Material: map[string]string{"oldActive": oldActive, "path": path, "kind": "signing"},
	}, nil
}

func (c *KeyringFileConnector) Promote(_ context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote " + req.NewKeyID}, nil
	}
	path := staged.Material["path"]
	raw, err := os.ReadFile(path)
	if err != nil {
		return PhaseResult{}, err
	}
	if staged.Material["kind"] == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return PhaseResult{}, err
		}
		if err := kr.Promote(req.NewKeyID); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{Detail: "promoted AEAD active key to " + req.NewKeyID}, writeJSONAtomic(path, kr)
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return PhaseResult{}, err
	}
	if err := kr.Promote(req.NewKeyID); err != nil {
		return PhaseResult{}, err
	}
	return PhaseResult{Detail: "promoted signing active key to " + req.NewKeyID}, writeJSONAtomic(path, kr)
}

func (c *KeyringFileConnector) Verify(_ context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	raw, err := os.ReadFile(staged.Material["path"])
	if err != nil {
		return err
	}
	if staged.Material["kind"] == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return err
		}
		if _, ok := kr.Keys[req.NewKeyID]; !ok {
			return fmt.Errorf("obex: staged aead key %s missing", req.NewKeyID)
		}
		probe := *kr
		probe.Active = req.NewKeyID
		env, err := probe.Seal([]byte("obex-canary"), []byte(req.Asset.ID))
		if err != nil {
			return err
		}
		pt, kid, err := probe.Open(env, []byte(req.Asset.ID))
		if err != nil || string(pt) != "obex-canary" || kid != req.NewKeyID {
			return fmt.Errorf("obex: aead canary failed")
		}
		return nil
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return err
	}
	if _, ok := kr.Keys[req.NewKeyID]; !ok {
		return fmt.Errorf("obex: staged signing key %s missing", req.NewKeyID)
	}
	probe := *kr
	probe.Active = req.NewKeyID
	tok, err := probe.Sign([]byte("obex-canary"))
	if err != nil {
		return err
	}
	pt, kid, _, err := probe.Verify(tok)
	if err != nil || string(pt) != "obex-canary" || kid != req.NewKeyID {
		return fmt.Errorf("obex: signing canary failed")
	}
	return nil
}

func (c *KeyringFileConnector) Retire(_ context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		pol, _ := keyring.EffectivePolicy(req.Asset.Metadata["retirePolicy"], 0, req.Asset.Slot == "aead")
		if req.Immediate || pol == keyring.RetirePolicyImmediate {
			return PhaseResult{Detail: "dry-run retire old key immediately"}, nil
		}
		if pol == keyring.RetirePolicyReencrypt {
			return PhaseResult{Detail: "dry-run keep old key for decrypt-only until DB re-encryption sweep"}, nil
		}
		return PhaseResult{Detail: "dry-run keep old key for 1x TTL grace window"}, nil
	}
	path := staged.Material["path"]
	oldActive := staged.Material["oldActive"]
	raw, err := os.ReadFile(path)
	if err != nil {
		return PhaseResult{}, err
	}
	now := time.Now().UTC()
	if staged.Material["kind"] == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return PhaseResult{}, err
		}
		pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
		if req.Immediate {
			retired, _ := kr.RetireDue(now, true, true)
			if len(retired) == 0 {
				return PhaseResult{Detail: "no previous AEAD keys to revoke"}, nil
			}
			return PhaseResult{Detail: fmt.Sprintf("revoked %d previous AEAD key(s) immediately: %s", len(retired), strings.Join(retired, ", "))}, writeJSONAtomic(path, kr)
		}
		if pol == keyring.RetirePolicyImmediate {
			if err := kr.Retire(oldActive); err != nil {
				return PhaseResult{}, err
			}
			return PhaseResult{Detail: "retired AEAD key " + oldActive + " immediately"}, writeJSONAtomic(path, kr)
		}
		if pol == keyring.RetirePolicyReencrypt {
			if err := kr.MarkRetiring(oldActive, time.Time{}); err != nil {
				return PhaseResult{}, err
			}
			return PhaseResult{Detail: "kept AEAD key " + oldActive + " for decrypt-only until DB re-encryption sweep"}, writeJSONAtomic(path, kr)
		}
		if req.GracePeriod > 0 {
			grace = req.GracePeriod
		}
		until := now.Add(grace)
		if err := kr.MarkRetiring(oldActive, until); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{Detail: fmt.Sprintf("kept AEAD key %s for decrypt-only until %s (%s grace)", oldActive, until.Format(time.RFC3339), grace)}, writeJSONAtomic(path, kr)
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return PhaseResult{}, err
	}
	pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, false)
	if req.Immediate {
		retired, _ := kr.RetireDue(now, true, true)
		if len(retired) == 0 {
			return PhaseResult{Detail: "no previous signing keys to revoke"}, nil
		}
		return PhaseResult{Detail: fmt.Sprintf("revoked %d previous signing key(s) immediately: %s", len(retired), strings.Join(retired, ", "))}, writeJSONAtomic(path, kr)
	}
	if pol == keyring.RetirePolicyImmediate {
		if err := kr.Retire(oldActive); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{Detail: "retired signing key " + oldActive + " immediately"}, writeJSONAtomic(path, kr)
	}
	if pol == keyring.RetirePolicyReencrypt {
		if err := kr.MarkRetiring(oldActive, time.Time{}); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{Detail: "kept signing key " + oldActive + " until confirmed"}, writeJSONAtomic(path, kr)
	}
	if req.GracePeriod > 0 {
		grace = req.GracePeriod
	}
	until := now.Add(grace)
	if err := kr.MarkRetiring(oldActive, until); err != nil {
		return PhaseResult{}, err
	}
	return PhaseResult{Detail: fmt.Sprintf("kept signing key %s for verify-only until %s (%s TTL grace)", oldActive, until.Format(time.RFC3339), grace)}, writeJSONAtomic(path, kr)
}

func RetireDueKeyringFile(path, slot string, now time.Time, dryRun, confirmReencrypted, force bool) ([]string, int, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, "", err
	}
	if slot == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return nil, 0, "", err
		}
		pol, _ := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
		retired, remaining := kr.RetireDue(now, confirmReencrypted, force)
		if !dryRun && len(retired) > 0 {
			if err := writeJSONAtomic(path, kr); err != nil {
				return nil, remaining, pol, err
			}
		}
		return retired, remaining, pol, nil
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return nil, 0, "", err
	}
	pol, _ := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, false)
	retired, remaining := kr.RetireDue(now, confirmReencrypted, force)
	if !dryRun && len(retired) > 0 {
		if err := writeJSONAtomic(path, kr); err != nil {
			return nil, remaining, pol, err
		}
	}
	return retired, remaining, pol, nil
}

func (c *KeyringFileConnector) Rollback(_ context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun || staged.Material == nil {
		return nil
	}
	path := staged.Material["path"]
	oldActive := staged.Material["oldActive"]
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if staged.Material["kind"] == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return err
		}
		_ = kr.Promote(oldActive)
		_ = kr.Retire(req.NewKeyID)
		return writeJSONAtomic(path, kr)
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return err
	}
	_ = kr.Promote(oldActive)
	_ = kr.Retire(req.NewKeyID)
	return writeJSONAtomic(path, kr)
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
