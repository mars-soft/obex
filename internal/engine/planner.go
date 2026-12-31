package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
	"github.com/mars-soft/obex/pkg/keyring"
)

type PlanAction struct {
	Asset      inventory.Asset `json:"asset"`
	Reason     string          `json:"reason"`
	TargetAlg  string          `json:"targetAlg"`
	NewKeyID   string          `json:"newKeyId"`
	Automated  bool            `json:"automated"`
	BlockedMsg string          `json:"blockedMsg,omitempty"`
}

type SwapPlan struct {
	ProfileName   string       `json:"profileName"`
	GeneratedAt   time.Time    `json:"generatedAt"`
	TotalAssets   int          `json:"totalAssets"`
	Compliant     int          `json:"compliant"`
	VendorLocked  int          `json:"vendorLocked,omitempty"`
	Automated     int          `json:"automated"`
	ManualBlocked int          `json:"manualBlocked"`
	Actions       []PlanAction `json:"actions"`
}

type PlanOptions struct {
	ForceRotateAll bool
	Immediate      bool
	TargetAlg      string
	SlotOverrides  map[string]string
}

func TargetAlgorithmsForAsset(a inventory.Asset) []string {
	switch a.Connector {
	case "keyring-file":
		if a.Slot == "aead" {
			return []string{keyring.AlgAES256GCM, keyring.AlgChaCha20Poly1305, keyring.AlgXChaCha20Poly1305}
		}
		return []string{
			keyring.AlgHS256, keyring.AlgHS384, keyring.AlgHS512,
			keyring.AlgMLDSA65, keyring.AlgMLDSA87,
			keyring.AlgEdDSA, keyring.AlgES384,
		}
	case "doppler":
		if a.Slot == "aead" {
			if a.Metadata["previousEnv"] != "" || a.Metadata["dopplerFormat"] == "dual-key" || a.Metadata["dopplerFormat"] == "versioned-quad" {
				return []string{keyring.AlgAES256GCM}
			}
			return []string{keyring.AlgAES256GCM, keyring.AlgChaCha20Poly1305, keyring.AlgXChaCha20Poly1305}
		}
		if a.Slot == "mac" || a.Slot == "sign.software" {
			if a.Metadata["dopplerFormat"] == "keyring-json" {
				return []string{
					keyring.AlgHS256, keyring.AlgHS384, keyring.AlgHS512,
					keyring.AlgMLDSA65, keyring.AlgMLDSA87,
					keyring.AlgEdDSA, keyring.AlgES384,
				}
			}
			if a.Slot == "mac" {
				return []string{keyring.AlgHS256}
			}
		}
	case "host-ssh":
		if a.Slot == "sign.ssh" {
			return []string{"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed25519"}
		}
	case "cloudflare":
		if a.Slot == "kex.tls" {
			return []string{"x25519mlkem768"}
		}
	}
	return nil
}

func ResolveTargetAlg(a inventory.Asset, raw string) (string, error) {
	supported := TargetAlgorithmsForAsset(a)
	if len(supported) == 0 {
		return "", fmt.Errorf("obex: asset %s (%s) does not support custom target algorithm selection", a.Name, a.Connector)
	}
	want := canonicalAlgAlias(raw)
	for _, s := range supported {
		if strings.EqualFold(s, want) {
			return s, nil
		}
	}
	return "", fmt.Errorf("obex: unsupported target algorithm %q for %s (supported: %s)", raw, a.Name, strings.Join(supported, ", "))
}

func canonicalAlgAlias(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ed25519", "eddsa":
		return keyring.AlgEdDSA
	case "ecdsa-p384", "es384":
		return keyring.AlgES384
	case "hmac", "hmac-256", "hs256":
		return keyring.AlgHS256
	case "hmac-384", "hs384":
		return keyring.AlgHS384
	case "hmac-512", "hs512":
		return keyring.AlgHS512
	case "mldsa65", "ml-dsa-65":
		return keyring.AlgMLDSA65
	case "mldsa87", "ml-dsa-87":
		return keyring.AlgMLDSA87
	case "aes-gcm", "aes256gcm", "aes-256-gcm":
		return keyring.AlgAES256GCM
	case "chacha20", "chacha20-poly1305":
		return keyring.AlgChaCha20Poly1305
	case "xchacha20", "xchacha20-poly1305":
		return keyring.AlgXChaCha20Poly1305
	default:
		return strings.TrimSpace(raw)
	}
}

func BuildPlan(assets []inventory.Asset, prof profile.CryptoProfile, forceRotateAll bool) SwapPlan {
	plan, _ := BuildPlanWithOptions(assets, prof, PlanOptions{ForceRotateAll: forceRotateAll})
	return plan
}

func BuildPlanWithOptions(assets []inventory.Asset, prof profile.CryptoProfile, opts PlanOptions) (SwapPlan, error) {
	now := time.Now().UTC()
	plan := SwapPlan{
		ProfileName: prof.Name,
		GeneratedAt: now,
		TotalAssets: len(assets),
		Actions:     []PlanAction{},
	}
	stamp := now.Format("20060102-150405")
	var nonce [4]byte
	_, _ = rand.Read(nonce[:])
	tag := hex.EncodeToString(nonce[:])

	for i, a := range assets {
		if a.Readiness == inventory.ReadinessVendorLocked && a.Metadata["kind"] == "code" {
			plan.VendorLocked++
			continue
		}
		automated := a.Readiness == inventory.ReadinessHotSwap ||
			a.Readiness == inventory.ReadinessConfigSwap ||
			a.Readiness == inventory.ReadinessAPIRotate
		switch strings.ToLower(strings.TrimSpace(a.Metadata["rotation"])) {
		case "guided", "manual", "vendor":
			automated = false
		}

		overrideRaw := strings.TrimSpace(opts.TargetAlg)
		if overrideRaw == "" && len(opts.SlotOverrides) > 0 {
			overrideRaw = strings.TrimSpace(opts.SlotOverrides[a.Slot])
		}

		if overrideRaw != "" && automated {
			resolved, err := ResolveTargetAlg(a, overrideRaw)
			if err != nil {
				return SwapPlan{}, err
			}
			sameAlg := strings.EqualFold(a.CurrentAlg, resolved)
			breachPurge := (opts.Immediate || prof.Name == "symmetric-lockdown") && hasPendingOldKeys(a)
			if sameAlg && !opts.ForceRotateAll && !breachPurge {
				plan.Compliant++
				continue
			}
			reason := fmt.Sprintf("custom target protocol %q requested", resolved)
			if sameAlg && breachPurge {
				reason = fmt.Sprintf("breach lockdown: revoking previous keys still in grace (%s)", resolved)
			} else if sameAlg {
				reason = fmt.Sprintf("forced key rotation requested (%s)", resolved)
			}
			kid := fmt.Sprintf("k-%s-%s-%02d", stamp, tag, i+1)
			plan.Automated++
			plan.Actions = append(plan.Actions, PlanAction{
				Asset:     a,
				Reason:    reason,
				TargetAlg: resolved,
				NewKeyID:  kid,
				Automated: true,
			})
			continue
		}

		compliant := prof.IsCompliant(a.Slot, a.CurrentAlg)
		breachPurge := (opts.Immediate || prof.Name == "symmetric-lockdown") && automated && hasPendingOldKeys(a)
		if compliant && !opts.ForceRotateAll && !breachPurge {
			plan.Compliant++
			continue
		}
		target, ok := prof.TargetForSlot(a.Slot)
		if !ok {
			target = a.CurrentAlg
		}
		reason := fmt.Sprintf("algorithm %q violates profile %q (slot %s)", a.CurrentAlg, prof.Name, a.Slot)
		if compliant && breachPurge {
			reason = "breach lockdown: revoking previous keys still in grace"
		} else if compliant && opts.ForceRotateAll {
			reason = "forced key rotation requested"
		}
		kid := fmt.Sprintf("k-%s-%s-%02d", stamp, tag, i+1)
		blocked := ""
		if a.Readiness == inventory.ReadinessNeedsRefactor {
			blocked = "code uses hardcoded primitive; migrate to obex keyring SDK first"
		} else if a.Readiness == inventory.ReadinessVendorLocked {
			blocked = "vendor-mandated primitive; rotate credential via vendor console until vendor upgrades"
		} else if !automated {
			if strings.EqualFold(strings.TrimSpace(a.Metadata["rotation"]), "vendor") {
				blocked = "vendor-mandated primitive; rotate credential via vendor console until vendor upgrades"
			} else {
				blocked = "requires guided or manual rotation"
			}
		}
		if automated {
			plan.Automated++
		} else {
			plan.ManualBlocked++
		}
		plan.Actions = append(plan.Actions, PlanAction{
			Asset:      a,
			Reason:     reason,
			TargetAlg:  target,
			NewKeyID:   kid,
			Automated:  automated,
			BlockedMsg: blocked,
		})
	}
	return plan, nil
}

func hasPendingOldKeys(a inventory.Asset) bool {
	if a.Connector == "keyring-file" {
		if connectors.KeyringHasNonActiveKeys(a.Metadata["keyringFile"], a.Slot) {
			return true
		}
	}
	if a.Connector == "keyring-file" || a.Connector == "doppler" {
		if rc := strings.TrimSpace(a.Metadata["retiringCount"]); rc != "" && rc != "0" {
			return true
		}
	}
	return false
}
