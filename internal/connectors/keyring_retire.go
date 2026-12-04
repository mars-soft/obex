package connectors

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mars-soft/obex/pkg/keyring"
)

type RetireOutcome struct {
	Retired             []string
	Remaining           int
	MissingDeadline     int
	ActiveKid           string
	EarliestRetireAfter string
	Policy              string
}

func KeyringHasNonActiveKeys(path, slot string) bool {
	if strings.TrimSpace(path) == "" || rejectSymlink(path) != nil {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	if slot == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		return err == nil && len(kr.Keys) > 1
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	return err == nil && len(kr.Keys) > 1
}

func dryRunKeyringRetire(req SwapRequest) PhaseResult {
	isAEAD := req.Asset.Slot == "aead"
	pol, grace := keyring.EffectivePolicy(req.Asset.Metadata["retirePolicy"], 0, isAEAD)
	if p := req.Asset.Metadata["keyringFile"]; p != "" && rejectSymlink(p) == nil {
		if raw, err := os.ReadFile(p); err == nil {
			if isAEAD {
				if kr, err := keyring.ParseAEADKeyring(raw); err == nil {
					pol, grace = keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
				}
			} else {
				if kr, err := keyring.ParseSigningKeyring(raw); err == nil {
					pol, grace = keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, false)
				}
			}
		}
	}
	if req.Immediate {
		return PhaseResult{Detail: "dry-run revoke all previous keys immediately (breach mode)", Material: map[string]string{"retireMode": "immediate"}}
	}
	if pol == keyring.RetirePolicyReencrypt {
		return PhaseResult{Detail: "dry-run keep old key for decrypt-only until DB re-encryption sweep", Material: map[string]string{"retireMode": "reencrypt"}}
	}
	if req.GracePeriod > 0 {
		return PhaseResult{Detail: fmt.Sprintf("dry-run keep old key for %s TTL grace window", req.GracePeriod), Material: map[string]string{"retireMode": "ttl"}}
	}
	if pol == keyring.RetirePolicyImmediate {
		return PhaseResult{Detail: "dry-run retire old key immediately", Material: map[string]string{"retireMode": "immediate"}}
	}
	return PhaseResult{Detail: fmt.Sprintf("dry-run keep old key for %s (1x TTL grace window)", grace), Material: map[string]string{"retireMode": "ttl"}}
}

func applyAEADRetire(kr *keyring.AEADKeyring, oldActive, pol string, grace time.Duration, req SwapRequest, now time.Time) (string, string, error) {
	if req.Immediate {
		retired, _, _ := kr.RetireDueDetailed(now, true, true)
		if len(retired) == 0 {
			return "no previous AEAD keys to revoke", "immediate", nil
		}
		return fmt.Sprintf("revoked %d previous AEAD key(s) immediately: %s", len(retired), strings.Join(retired, ", ")), "immediate", nil
	}
	if pol == keyring.RetirePolicyReencrypt {
		if err := kr.MarkRetiring(oldActive, time.Time{}); err != nil {
			return "", "", err
		}
		return "kept AEAD key " + oldActive + " for decrypt-only until DB re-encryption sweep", "reencrypt", nil
	}
	if req.GracePeriod > 0 {
		until := now.Add(req.GracePeriod)
		if err := kr.MarkRetiring(oldActive, until); err != nil {
			return "", "", err
		}
		return fmt.Sprintf("kept AEAD key %s for decrypt-only until %s (%s grace)", oldActive, until.Format(time.RFC3339), req.GracePeriod), "ttl", nil
	}
	if pol == keyring.RetirePolicyImmediate {
		retired, _, _ := kr.RetireDueDetailed(now, true, true)
		if len(retired) == 0 {
			return "no previous AEAD keys to retire", "immediate", nil
		}
		return fmt.Sprintf("retired %d AEAD key(s) immediately: %s", len(retired), strings.Join(retired, ", ")), "immediate", nil
	}
	until := now.Add(grace)
	if err := kr.MarkRetiring(oldActive, until); err != nil {
		return "", "", err
	}
	return fmt.Sprintf("kept AEAD key %s for decrypt-only until %s (%s grace)", oldActive, until.Format(time.RFC3339), grace), "ttl", nil
}

func applySigningRetire(kr *keyring.SigningKeyring, oldActive, pol string, grace time.Duration, req SwapRequest, now time.Time) (string, string, error) {
	if req.Immediate {
		retired, _, _ := kr.RetireDueDetailed(now, true, true)
		if len(retired) == 0 {
			return "no previous signing keys to revoke", "immediate", nil
		}
		return fmt.Sprintf("revoked %d previous signing key(s) immediately: %s", len(retired), strings.Join(retired, ", ")), "immediate", nil
	}
	if pol == keyring.RetirePolicyReencrypt {
		if err := kr.MarkRetiring(oldActive, time.Time{}); err != nil {
			return "", "", err
		}
		return "kept signing key " + oldActive + " until confirmed", "reencrypt", nil
	}
	if req.GracePeriod > 0 {
		until := now.Add(req.GracePeriod)
		if err := kr.MarkRetiring(oldActive, until); err != nil {
			return "", "", err
		}
		return fmt.Sprintf("kept signing key %s for verify-only until %s (%s TTL grace)", oldActive, until.Format(time.RFC3339), req.GracePeriod), "ttl", nil
	}
	if pol == keyring.RetirePolicyImmediate {
		retired, _, _ := kr.RetireDueDetailed(now, true, true)
		if len(retired) == 0 {
			return "no previous signing keys to retire", "immediate", nil
		}
		return fmt.Sprintf("retired %d signing key(s) immediately: %s", len(retired), strings.Join(retired, ", ")), "immediate", nil
	}
	until := now.Add(grace)
	if err := kr.MarkRetiring(oldActive, until); err != nil {
		return "", "", err
	}
	return fmt.Sprintf("kept signing key %s for verify-only until %s (%s TTL grace)", oldActive, until.Format(time.RFC3339), grace), "ttl", nil
}

func RetireDueKeyringFile(path, slot string, now time.Time, dryRun, confirmReencrypted, force bool) (RetireOutcome, error) {
	unlock := lockKeyringPath(path)
	defer unlock()
	if err := rejectSymlink(path); err != nil {
		return RetireOutcome{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return RetireOutcome{}, err
	}
	if slot == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return RetireOutcome{}, err
		}
		pol, _ := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
		retired, remaining, missing := kr.RetireDueDetailed(now, confirmReencrypted, force)
		if !dryRun && len(retired) > 0 {
			if err := writeJSONAtomic(path, kr); err != nil {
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
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return RetireOutcome{}, err
	}
	pol, _ := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, false)
	retired, remaining, missing := kr.RetireDueDetailed(now, confirmReencrypted, force)
	if !dryRun && len(retired) > 0 {
		if err := writeJSONAtomic(path, kr); err != nil {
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
