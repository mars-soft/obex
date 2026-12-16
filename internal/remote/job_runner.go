package remote

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
)

const (
	defaultFullCyclePaceDelay = 5 * time.Second
	maxFullCyclePaceSeconds   = 60
	fullCycleMinRateRetries   = 5
	maxBackoffDelay           = 30 * time.Second
)

func sortActionsForPacedCycle(acts []engine.PlanAction) []engine.PlanAction {
	ordered := make([]engine.PlanAction, len(acts))
	copy(ordered, acts)
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := ordered[i].Asset, ordered[j].Asset
		pa, pb := a.Metadata["dopplerProject"], b.Metadata["dopplerProject"]
		if pa != pb {
			return pa < pb
		}
		ca, cb := a.Metadata["dopplerConfig"], b.Metadata["dopplerConfig"]
		if ca != cb {
			return ca < cb
		}
		if a.Slot != b.Slot {
			return a.Slot < b.Slot
		}
		return a.Name < b.Name
	})
	return ordered
}

func (m *JobManager) runBrokerBatch(
	ctx context.Context,
	job *activeSwapJob,
	connectorName string,
	acts []engine.PlanAction,
	opts SwapOptions,
	deferOnAuth bool,
	resultsMu *sync.Mutex,
	results *[]engine.ActionResult,
	updatedAssets *[]inventory.Asset,
	failedIDs *[]string,
	blockedByBroker map[string][]engine.PlanAction,
	blockedErr map[string]string,
) {
	paced := opts.FullCycle || opts.PaceDelay > 0
	conc := m.brokerConcLimit
	if paced {
		conc = 1
		acts = sortActionsForPacedCycle(acts)
	}
	sem := make(chan struct{}, conc)
	var batchMu sync.Mutex
	authPaused := false
	var wg sync.WaitGroup

	for i, act := range acts {
		batchMu.Lock()
		isPaused := authPaused
		batchMu.Unlock()
		if isPaused {
			resultsMu.Lock()
			blockedByBroker[connectorName] = append(blockedByBroker[connectorName], acts[i:]...)
			resultsMu.Unlock()
			break
		}
		if ctx.Err() != nil {
			resultsMu.Lock()
			for _, rem := range acts[i:] {
				*results = append(*results, cancelledResult(rem))
				*failedIDs = append(*failedIDs, rem.Asset.ID)
			}
			resultsMu.Unlock()
			break
		}

		if paced && i > 0 && !opts.DryRun && opts.PaceDelay > 0 {
			waitSecs := max(1, int(opts.PaceDelay.Round(time.Second).Seconds()))
			job.mu.Lock()
			if job.snap.Status != "cancelling" {
				job.snap.CurrentMessage = fmt.Sprintf("Pacing %ds before %s (%d/%d)…", waitSecs, act.Asset.Name, i+1, len(acts))
			}
			job.mu.Unlock()
			m.publishUpdate(job)
			if !sleepContext(ctx, opts.PaceDelay) {
				resultsMu.Lock()
				for _, rem := range acts[i:] {
					*results = append(*results, cancelledResult(rem))
					*failedIDs = append(*failedIDs, rem.Asset.ID)
				}
				resultsMu.Unlock()
				break
			}
		}

		if paced {
			verb := "Rotating"
			if opts.DryRun {
				verb = "Testing"
			}
			job.mu.Lock()
			if job.snap.Status != "cancelling" {
				job.snap.CurrentMessage = fmt.Sprintf("%s %s (%d/%d)…", verb, act.Asset.Name, i+1, len(acts))
			}
			job.mu.Unlock()
			m.publishUpdate(job)
		}

		sem <- struct{}{}
		wg.Add(1)
		go func(a engine.PlanAction) {
			defer wg.Done()
			defer func() { <-sem }()

			res, metaUpdates, kind, rawErr := m.executeOneWithBackoff(ctx, job, a, opts)
			if kind == connectors.ErrAuthRequired && deferOnAuth {
				batchMu.Lock()
				authPaused = true
				batchMu.Unlock()
				resultsMu.Lock()
				blockedByBroker[connectorName] = append(blockedByBroker[connectorName], a)
				if blockedErr[connectorName] == "" && rawErr != nil {
					blockedErr[connectorName] = rawErr.Error()
				}
				resultsMu.Unlock()
				return
			}

			resultsMu.Lock()
			*results = append(*results, res)
			if res.Status == "ok" {
				if !opts.DryRun {
					now := time.Now().UTC()
					u := a.Asset
					u.CurrentAlg = a.TargetAlg
					u.KeyID = a.NewKeyID
					u.LastRotatedAt = &now
					u.Metadata = mergeAssetMeta(u.Metadata, metaUpdates)
					*updatedAssets = append(*updatedAssets, u)
				}
			} else if res.Status != "skipped" && kind != connectors.ErrPermanent {
				*failedIDs = append(*failedIDs, a.Asset.ID)
			}
			resultsMu.Unlock()

			job.mu.Lock()
			job.snap.Completed++
			if res.Status == "ok" {
				job.snap.Succeeded++
			} else if res.Status != "skipped" {
				job.snap.Failed++
			}
			job.mu.Unlock()
			m.publishUpdate(job)
		}(act)
		if paced {
			wg.Wait()
		}
	}
	wg.Wait()
}

func (m *JobManager) executeOneWithBackoff(ctx context.Context, job *activeSwapJob, act engine.PlanAction, opts SwapOptions) (engine.ActionResult, map[string]string, connectors.ErrorKind, error) {
	actor := opts.Actor
	conn, err := m.registry.Get(act.Asset.Connector)
	if err != nil {
		return failResult(act, "resolve", err), nil, connectors.ErrPermanent, err
	}
	req := connectors.SwapRequest{
		Asset:       act.Asset,
		TargetAlg:   act.TargetAlg,
		NewKeyID:    act.NewKeyID,
		DryRun:      opts.DryRun,
		Immediate:   opts.Immediate,
		GracePeriod: opts.GracePeriod,
	}

	maxRetries := m.maxRetries
	if opts.FullCycle && maxRetries < fullCycleMinRateRetries {
		maxRetries = fullCycleMinRateRetries
	}
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return cancelledResult(act), nil, connectors.ErrCancelled, ctx.Err()
		}
		staged, err := conn.Stage(ctx, req)
		if err != nil {
			kind, hint := connectors.ClassifyError(act.Asset.Connector, err)
			if (kind == connectors.ErrRateLimited || kind == connectors.ErrTransient) && attempt < maxRetries {
				delay := m.backoffDelay(attempt, hint)
				job.mu.Lock()
				if job.snap.Status != "cancelling" {
					job.snap.Status = "backing_off"
					job.snap.CurrentMessage = fmt.Sprintf("%s busy · retrying in %ds", connectors.BrokerAuthSpec(act.Asset.Connector).DisplayName, max(1, int(delay.Seconds())))
				}
				job.mu.Unlock()
				m.publishUpdate(job)
				if !sleepContext(ctx, delay) {
					return cancelledResult(act), nil, connectors.ErrCancelled, ctx.Err()
				}
				job.mu.Lock()
				if job.snap.Status == "backing_off" {
					job.snap.Status = "running"
				}
				job.mu.Unlock()
				continue
			}
			return failResult(act, "stage", err), nil, kind, err
		}
		m.recordPhase(act, actor, "stage", "ok", staged.Detail)

		safeFinish := func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		}

		if err := conn.Verify(ctx, req, staged); err != nil {
			rbCtx, rbCancel := safeFinish()
			_ = conn.Rollback(rbCtx, req, staged)
			rbCancel()
			kind, _ := connectors.ClassifyError(act.Asset.Connector, err)
			return failResult(act, "verify-stage", err), nil, kind, err
		}
		promoted, err := conn.Promote(ctx, req, staged)
		if err != nil {
			rbCtx, rbCancel := safeFinish()
			_ = conn.Rollback(rbCtx, req, staged)
			rbCancel()
			kind, _ := connectors.ClassifyError(act.Asset.Connector, err)
			return failResult(act, "promote", err), nil, kind, err
		}
		m.recordPhase(act, actor, "promote", "ok", promoted.Detail)

		verCtx, verCancel := safeFinish()
		verErr := conn.Verify(verCtx, req, staged)
		verCancel()
		if verErr != nil {
			rbCtx, rbCancel := safeFinish()
			_ = conn.Rollback(rbCtx, req, staged)
			rbCancel()
			kind, _ := connectors.ClassifyError(act.Asset.Connector, verErr)
			return failResult(act, "verify-promote", verErr), nil, kind, verErr
		}
		retCtx, retCancel := safeFinish()
		retired, err := conn.Retire(retCtx, req, staged)
		retCancel()
		if err != nil {
			kind, _ := connectors.ClassifyError(act.Asset.Connector, err)
			return failResult(act, "retire", err), nil, kind, err
		}
		m.recordPhase(act, actor, "retire", "ok", retired.Detail)

		mode := ""
		var metaUpdates map[string]string
		if retired.Material != nil {
			mode = retired.Material["retireMode"]
			metaUpdates = map[string]string{}
			if v, ok := retired.Material["activeKid"]; ok && v != "" {
				metaUpdates["activeKid"] = v
			}
			if v, ok := retired.Material["retiringCount"]; ok {
				metaUpdates["retiringCount"] = v
			}
			if v, ok := retired.Material["retireAfter"]; ok {
				metaUpdates["retireAfter"] = v
			}
		}

		return engine.ActionResult{
			AssetID: act.Asset.ID, AssetName: act.Asset.Name, Status: "ok",
			BeforeAlg: act.Asset.CurrentAlg, AfterAlg: act.TargetAlg, NewKeyID: act.NewKeyID,
			RetireMode: mode,
			Detail:     fmt.Sprintf("%s -> %s -> %s", staged.Detail, promoted.Detail, retired.Detail),
		}, metaUpdates, connectors.ErrNone, nil
	}
	return failResult(act, "stage", fmt.Errorf("rate limit retries exhausted")), nil, connectors.ErrRateLimited, nil
}

func mergeAssetMeta(orig, updates map[string]string) map[string]string {
	if len(updates) == 0 {
		return orig
	}
	out := make(map[string]string, len(orig)+len(updates))
	for k, v := range orig {
		out[k] = v
	}
	for k, v := range updates {
		if k == "retireAfter" && v == "" {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

func (m *JobManager) recordPhase(act engine.PlanAction, actor, phase, status, detail string) {
	_, _ = m.store.AppendAudit(inventory.AuditEntry{
		Actor: actor, Action: "swap", AssetID: act.Asset.ID, Phase: phase,
		BeforeAlg: act.Asset.CurrentAlg, AfterAlg: act.TargetAlg,
		BeforeKid: act.Asset.KeyID, AfterKid: act.NewKeyID, Status: status, Detail: detail,
	})
	if m.hub != nil {
		m.hub.Publish("swap_phase", engine.PhaseEvent{
			AssetID: act.Asset.ID, AssetName: act.Asset.Name, Phase: phase, Status: status,
			BeforeAlg: act.Asset.CurrentAlg, AfterAlg: act.TargetAlg, NewKeyID: act.NewKeyID, Detail: detail,
		})
	}
}

func (m *JobManager) publishUpdate(job *activeSwapJob) {
	if m.hub == nil {
		return
	}
	m.hub.Publish("job_update", job.snapshotCopy())
}

func (m *JobManager) backoffDelay(attempt int, hint time.Duration) time.Duration {
	base := m.baseBackoff
	if base <= 0 {
		base = 10 * time.Millisecond
	}
	shift := attempt
	if shift < 0 {
		shift = 0
	} else if shift > 10 {
		shift = 10
	}
	capDelay := base << shift
	if capDelay <= 0 || capDelay > maxBackoffDelay {
		capDelay = maxBackoffDelay
	}
	if hint > 0 {
		if hint > maxBackoffDelay {
			hint = maxBackoffDelay
		}
		if hint < base || hint >= capDelay {
			return hint
		}
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(capDelay)))
	if err != nil {
		return capDelay
	}
	d := capDelay/2 + time.Duration(n.Int64())/2
	if hint > 0 && d < hint {
		return hint
	}
	return d
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func failResult(act engine.PlanAction, phase string, err error) engine.ActionResult {
	return engine.ActionResult{
		AssetID: act.Asset.ID, AssetName: act.Asset.Name, Status: "failed",
		BeforeAlg: act.Asset.CurrentAlg, AfterAlg: act.TargetAlg, NewKeyID: act.NewKeyID,
		Error: fmt.Sprintf("%s: %v", phase, err),
	}
}

func cancelledResult(act engine.PlanAction) engine.ActionResult {
	return engine.ActionResult{
		AssetID: act.Asset.ID, AssetName: act.Asset.Name, Status: "failed",
		BeforeAlg: act.Asset.CurrentAlg, AfterAlg: act.TargetAlg, Error: "cancelled by user",
	}
}
