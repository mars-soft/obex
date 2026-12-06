package remote

import (
	"fmt"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
)

type DeviceSummary struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Alg        string    `json:"alg"`
	PQAuth     bool      `json:"pqAuth"`
	EnrolledAt time.Time `json:"enrolledAt"`
}

type ActionHint struct {
	TargetAlg  string `json:"targetAlg"`
	Automated  bool   `json:"automated"`
	BlockedMsg string `json:"blockedMsg,omitempty"`
}

type PrimaryAction struct {
	Label    string `json:"label"`
	DryLabel string `json:"dryLabel"`
	Enabled  bool   `json:"enabled"`
	ForceAll bool   `json:"forceAll"`
	Danger   bool   `json:"danger"`
}

type PlanSummary struct {
	ProfileName   string                `json:"profileName"`
	TotalAssets   int                   `json:"totalAssets"`
	Compliant     int                   `json:"compliant"`
	Automated     int                   `json:"automated"`
	ManualBlocked int                   `json:"manualBlocked"`
	PrimaryAction PrimaryAction         `json:"primaryAction"`
	ByAsset       map[string]ActionHint `json:"byAsset"`
	TargetAlgs    map[string][]string   `json:"targetAlgs,omitempty"`
}

type LiveState struct {
	SelectedProfile string                  `json:"selectedProfile"`
	Pin             string                  `json:"pin"`
	Peers           int                     `json:"peers"`
	Devices         []DeviceSummary         `json:"devices"`
	Assets          []inventory.Asset       `json:"assets"`
	Plan            PlanSummary             `json:"plan"`
	AuditVerified   bool                    `json:"auditVerified"`
	RecentAudit     []inventory.AuditEntry  `json:"recentAudit"`
	LastReport      *engine.ExecutionReport `json:"lastReport,omitempty"`
	ActiveJob       *JobSnapshot            `json:"activeJob,omitempty"`
}

func (s *Server) buildLiveState() (LiveState, error) {
	snap, err := s.store.LoadSnapshot()
	if err != nil {
		return LiveState{}, err
	}
	if sandboxRoots := s.getSandboxRepos(); len(sandboxRoots) > 0 {
		snap.Assets = filterAssetsWithinSandbox(snap.Assets, sandboxRoots)
	}
	profName := s.currentProfile()
	prof, err := profile.ResolveBuiltin(profName)
	if err != nil {
		prof, _ = profile.ResolveBuiltin("pq-hybrid-2026")
		profName = prof.Name
	}
	fullPlan := engine.BuildPlan(snap.Assets, prof, false)
	byAsset := make(map[string]ActionHint, len(fullPlan.Actions))
	for _, act := range fullPlan.Actions {
		byAsset[act.Asset.ID] = ActionHint{
			TargetAlg:  act.TargetAlg,
			Automated:  act.Automated,
			BlockedMsg: act.BlockedMsg,
		}
	}
	targetAlgs := make(map[string][]string, len(snap.Assets))
	for _, a := range snap.Assets {
		if opts := engine.TargetAlgorithmsForAsset(a); len(opts) > 0 {
			targetAlgs[a.ID] = opts
		}
	}
	devs := s.auth.ListDevices()
	devSummaries := make([]DeviceSummary, 0, len(devs))
	for _, d := range devs {
		devSummaries = append(devSummaries, DeviceSummary{
			ID: d.ID, Name: d.Name, Alg: d.Alg, PQAuth: d.HasPQAuth(), EnrolledAt: d.EnrolledAt,
		})
	}
	audit, _ := s.store.ReadAudit(12)
	s.stateMu.RLock()
	verified := s.auditVerified
	lastRep := s.lastReport
	s.stateMu.RUnlock()

	var activeJob *JobSnapshot
	if s.jobs != nil {
		activeJob = s.jobs.CurrentSnapshot()
	}

	return LiveState{
		SelectedProfile: profName,
		Pin:             s.tlsPinHex,
		Peers:           s.hub.SubscriberCount(),
		Devices:         devSummaries,
		Assets:          snap.Assets,
		Plan: PlanSummary{
			ProfileName:   fullPlan.ProfileName,
			TotalAssets:   fullPlan.TotalAssets,
			Compliant:     fullPlan.Compliant,
			Automated:     fullPlan.Automated,
			ManualBlocked: fullPlan.ManualBlocked,
			PrimaryAction: computePrimaryAction(fullPlan),
			ByAsset:       byAsset,
			TargetAlgs:    targetAlgs,
		},
		AuditVerified: verified,
		RecentAudit:   audit,
		LastReport:    lastRep,
		ActiveJob:     activeJob,
	}, nil
}

func filterAssetsForSwap(assets []inventory.Asset, assetIDs, scopes []string) []inventory.Asset {
	if len(assetIDs) == 0 && len(scopes) == 0 {
		return assets
	}
	idSet := make(map[string]bool, len(assetIDs))
	for _, id := range assetIDs {
		if id = strings.TrimSpace(id); id != "" {
			idSet[id] = true
		}
	}
	var out []inventory.Asset
	for _, a := range assets {
		if idSet[a.ID] {
			out = append(out, a)
			continue
		}
		for _, sc := range scopes {
			sc = strings.TrimSpace(sc)
			if sc == "" {
				continue
			}
			if a.Scope == sc || (strings.HasSuffix(sc, ":") && strings.HasPrefix(a.Scope, sc)) {
				out = append(out, a)
				break
			}
		}
	}
	return out
}

func computePrimaryAction(p engine.SwapPlan) PrimaryAction {
	if p.Automated > 0 {
		return PrimaryAction{
			Label:    fmt.Sprintf("Swap %d Now", p.Automated),
			DryLabel: fmt.Sprintf("Dry-Run %d", p.Automated),
			Enabled:  true,
			ForceAll: false,
			Danger:   true,
		}
	}
	if p.ManualBlocked > 0 {
		return PrimaryAction{
			Label:    "No Auto Swaps Left",
			DryLabel: "No Auto Swaps Left",
			Enabled:  false,
			ForceAll: false,
			Danger:   false,
		}
	}
	if p.TotalAssets == 0 {
		return PrimaryAction{
			Label:    "No Assets Scanned",
			DryLabel: "No Assets Scanned",
			Enabled:  false,
			ForceAll: false,
			Danger:   false,
		}
	}
	return PrimaryAction{
		Label:    "Rotate All Keys",
		DryLabel: "Dry-Run All",
		Enabled:  true,
		ForceAll: true,
		Danger:   false,
	}
}
