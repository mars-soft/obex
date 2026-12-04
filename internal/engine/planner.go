package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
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

func BuildPlan(assets []inventory.Asset, prof profile.CryptoProfile, forceRotateAll bool) SwapPlan {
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
		compliant := prof.IsCompliant(a.Slot, a.CurrentAlg)
		if compliant && !forceRotateAll {
			plan.Compliant++
			continue
		}
		target, ok := prof.TargetForSlot(a.Slot)
		if !ok {
			target = a.CurrentAlg
		}
		reason := fmt.Sprintf("algorithm %q violates profile %q (slot %s)", a.CurrentAlg, prof.Name, a.Slot)
		if compliant && forceRotateAll {
			reason = "forced key rotation requested"
		}
		kid := fmt.Sprintf("k-%s-%s-%02d", stamp, tag, i+1)
		automated := a.Readiness == inventory.ReadinessHotSwap ||
			a.Readiness == inventory.ReadinessConfigSwap ||
			a.Readiness == inventory.ReadinessAPIRotate
		blocked := ""
		if a.Readiness == inventory.ReadinessNeedsRefactor {
			blocked = "code uses hardcoded primitive; migrate to obex keyring SDK first"
		} else if a.Readiness == inventory.ReadinessVendorLocked {
			blocked = "vendor-mandated primitive; rotate credential via vendor console until vendor upgrades"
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
	return plan
}
