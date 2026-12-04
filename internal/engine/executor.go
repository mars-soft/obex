package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/inventory"
)

type ActionResult struct {
	AssetID   string `json:"assetId"`
	AssetName string `json:"assetName"`
	Status    string `json:"status"`
	BeforeAlg string `json:"beforeAlg"`
	AfterAlg  string `json:"afterAlg"`
	NewKeyID  string `json:"newKeyId"`
	Detail    string `json:"detail"`
	Error     string `json:"error,omitempty"`
}

type ExecutionReport struct {
	ProfileName string         `json:"profileName"`
	DryRun      bool           `json:"dryRun"`
	Actor       string         `json:"actor"`
	StartedAt   time.Time      `json:"startedAt"`
	CompletedAt time.Time      `json:"completedAt"`
	Succeeded   int            `json:"succeeded"`
	Failed      int            `json:"failed"`
	Skipped     int            `json:"skipped"`
	Results     []ActionResult `json:"results"`
}

type PhaseEvent struct {
	AssetID   string `json:"assetId"`
	AssetName string `json:"assetName"`
	Phase     string `json:"phase"`
	Status    string `json:"status"`
	BeforeAlg string `json:"beforeAlg"`
	AfterAlg  string `json:"afterAlg"`
	NewKeyID  string `json:"newKeyId"`
	Detail    string `json:"detail"`
}

type Executor struct {
	store    *inventory.Store
	registry *connectors.Registry
	onPhase  func(PhaseEvent)
}

func NewExecutor(store *inventory.Store, registry *connectors.Registry) *Executor {
	return &Executor{store: store, registry: registry}
}

func (e *Executor) SetPhaseObserver(fn func(PhaseEvent)) {
	e.onPhase = fn
}

type ExecuteOptions struct {
	Actor       string
	DryRun      bool
	Immediate   bool
	GracePeriod time.Duration
}

func (e *Executor) Execute(ctx context.Context, plan SwapPlan, actor string, dryRun bool) (ExecutionReport, error) {
	return e.ExecuteWithOptions(ctx, plan, ExecuteOptions{
		Actor:     actor,
		DryRun:    dryRun,
		Immediate: plan.ProfileName == "symmetric-lockdown",
	})
}

func (e *Executor) ExecuteWithOptions(ctx context.Context, plan SwapPlan, opts ExecuteOptions) (ExecutionReport, error) {
	actor := opts.Actor
	dryRun := opts.DryRun
	report := ExecutionReport{
		ProfileName: plan.ProfileName,
		DryRun:      dryRun,
		Actor:       actor,
		StartedAt:   time.Now().UTC(),
		Results:     make([]ActionResult, 0, len(plan.Actions)),
	}
	var updatedAssets []inventory.Asset

	for _, act := range plan.Actions {
		if !act.Automated {
			report.Skipped++
			report.Results = append(report.Results, ActionResult{
				AssetID:   act.Asset.ID,
				AssetName: act.Asset.Name,
				Status:    "skipped",
				BeforeAlg: act.Asset.CurrentAlg,
				AfterAlg:  act.TargetAlg,
				Detail:    act.BlockedMsg,
			})
			_, _ = e.store.AppendAudit(inventory.AuditEntry{
				Actor: actor, Action: "swap", AssetID: act.Asset.ID, Phase: "skip",
				BeforeAlg: act.Asset.CurrentAlg, AfterAlg: act.TargetAlg,
				Status: "skipped", Detail: act.BlockedMsg,
			})
			continue
		}

		res := e.runThreePhase(ctx, act, opts)
		report.Results = append(report.Results, res)
		if res.Status == "ok" {
			report.Succeeded++
			if !dryRun {
				now := time.Now().UTC()
				a := act.Asset
				a.CurrentAlg = act.TargetAlg
				a.KeyID = act.NewKeyID
				a.LastRotatedAt = &now
				updatedAssets = append(updatedAssets, a)
			}
		} else {
			report.Failed++
		}
	}

	if !dryRun && len(updatedAssets) > 0 {
		if _, err := e.store.UpsertAssets(updatedAssets); err != nil {
			return report, err
		}
	}
	report.CompletedAt = time.Now().UTC()
	return report, nil
}

func (e *Executor) runThreePhase(ctx context.Context, act PlanAction, opts ExecuteOptions) ActionResult {
	actor := opts.Actor
	conn, err := e.registry.Get(act.Asset.Connector)
	if err != nil {
		return e.recordFail(act, actor, "resolve", err)
	}
	req := connectors.SwapRequest{
		Asset:       act.Asset,
		TargetAlg:   act.TargetAlg,
		NewKeyID:    act.NewKeyID,
		DryRun:      opts.DryRun,
		Immediate:   opts.Immediate,
		GracePeriod: opts.GracePeriod,
	}

	staged, err := conn.Stage(ctx, req)
	if err != nil {
		return e.recordFail(act, actor, "stage", err)
	}
	e.logPhase(act, actor, "stage", "ok", staged.Detail)

	if err := conn.Verify(ctx, req, staged); err != nil {
		_ = conn.Rollback(ctx, req, staged)
		return e.recordFail(act, actor, "verify-stage", err)
	}

	promoted, err := conn.Promote(ctx, req, staged)
	if err != nil {
		_ = conn.Rollback(ctx, req, staged)
		return e.recordFail(act, actor, "promote", err)
	}
	e.logPhase(act, actor, "promote", "ok", promoted.Detail)

	if err := conn.Verify(ctx, req, staged); err != nil {
		_ = conn.Rollback(ctx, req, staged)
		return e.recordFail(act, actor, "verify-promote", err)
	}

	retired, err := conn.Retire(ctx, req, staged)
	if err != nil {
		return e.recordFail(act, actor, "retire", err)
	}
	e.logPhase(act, actor, "retire", "ok", retired.Detail)

	return ActionResult{
		AssetID:   act.Asset.ID,
		AssetName: act.Asset.Name,
		Status:    "ok",
		BeforeAlg: act.Asset.CurrentAlg,
		AfterAlg:  act.TargetAlg,
		NewKeyID:  act.NewKeyID,
		Detail:    fmt.Sprintf("%s -> %s -> %s", staged.Detail, promoted.Detail, retired.Detail),
	}
}

func (e *Executor) logPhase(act PlanAction, actor, phase, status, detail string) {
	_, _ = e.store.AppendAudit(inventory.AuditEntry{
		Actor:     actor,
		Action:    "swap",
		AssetID:   act.Asset.ID,
		Phase:     phase,
		BeforeAlg: act.Asset.CurrentAlg,
		AfterAlg:  act.TargetAlg,
		BeforeKid: act.Asset.KeyID,
		AfterKid:  act.NewKeyID,
		Status:    status,
		Detail:    detail,
	})
	if e.onPhase != nil {
		e.onPhase(PhaseEvent{
			AssetID:   act.Asset.ID,
			AssetName: act.Asset.Name,
			Phase:     phase,
			Status:    status,
			BeforeAlg: act.Asset.CurrentAlg,
			AfterAlg:  act.TargetAlg,
			NewKeyID:  act.NewKeyID,
			Detail:    detail,
		})
	}
}

func (e *Executor) recordFail(act PlanAction, actor, phase string, err error) ActionResult {
	e.logPhase(act, actor, phase, "error", err.Error())
	return ActionResult{
		AssetID:   act.Asset.ID,
		AssetName: act.Asset.Name,
		Status:    "failed",
		BeforeAlg: act.Asset.CurrentAlg,
		AfterAlg:  act.TargetAlg,
		NewKeyID:  act.NewKeyID,
		Error:     fmt.Sprintf("%s: %v", phase, err),
	}
}
