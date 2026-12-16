package remote

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/profile"
	"github.com/mars-soft/obex/pkg/keyring"
)

func (s *Server) handlePlan(w http.ResponseWriter, _ *http.Request, _ string, body []byte) {
	var req struct {
		Profile       string            `json:"profile"`
		ForceAll      bool              `json:"forceAll"`
		Immediate     bool              `json:"immediate"`
		TargetAlg     string            `json:"targetAlg"`
		SlotOverrides map[string]string `json:"slotOverrides"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid plan payload")
			return
		}
	}
	if req.Profile == "" {
		req.Profile = s.currentProfile()
	}
	prof, err := profile.ResolveBuiltin(req.Profile)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	snap, err := s.store.LoadSnapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	planAssets := snap.Assets
	if sandboxRoots := s.getSandboxRepos(); len(sandboxRoots) > 0 {
		planAssets = filterAssetsWithinSandbox(planAssets, sandboxRoots)
	}
	plan, err := engine.BuildPlanWithOptions(planAssets, prof, engine.PlanOptions{
		ForceRotateAll: req.ForceAll,
		Immediate:      req.Immediate || prof.Name == "symmetric-lockdown",
		TargetAlg:      req.TargetAlg,
		SlotOverrides:  req.SlotOverrides,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleSwap(w http.ResponseWriter, r *http.Request, actor string, body []byte) {
	var req struct {
		Profile       string            `json:"profile"`
		ForceAll      bool              `json:"forceAll"`
		FullCycle     bool              `json:"fullCycle"`
		PaceSeconds   *int              `json:"paceSeconds"`
		DryRun        bool              `json:"dryRun"`
		Async         bool              `json:"async"`
		Immediate     bool              `json:"immediate"`
		GraceSeconds  *int64            `json:"graceSeconds"`
		TargetAlg     string            `json:"targetAlg"`
		SlotOverrides map[string]string `json:"slotOverrides"`
		AssetIDs      []string          `json:"assetIds"`
		Scopes        []string          `json:"scopes"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid swap payload")
			return
		}
	}
	var grace time.Duration
	immediate := req.Immediate
	if req.GraceSeconds != nil {
		gs := *req.GraceSeconds
		if gs < 0 || gs > keyring.MaxGraceSeconds {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("graceSeconds must be between 0 and %d", keyring.MaxGraceSeconds))
			return
		}
		if gs == 0 {
			immediate = true
		} else {
			grace = time.Duration(gs) * time.Second
		}
	}
	var paceDelay time.Duration
	if req.PaceSeconds != nil {
		ps := *req.PaceSeconds
		if ps < 0 || ps > maxFullCyclePaceSeconds {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("paceSeconds must be between 0 and %d", maxFullCyclePaceSeconds))
			return
		}
		paceDelay = time.Duration(ps) * time.Second
	} else if req.FullCycle {
		paceDelay = defaultFullCyclePaceDelay
	}
	forceAll := req.ForceAll || req.FullCycle
	if req.Profile == "" {
		req.Profile = s.currentProfile()
	}
	prof, err := profile.ResolveBuiltin(req.Profile)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if prof.Name == "symmetric-lockdown" {
		immediate = true
	}
	snap, err := s.store.LoadSnapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	baseAssets := snap.Assets
	if sandboxRoots := s.getSandboxRepos(); len(sandboxRoots) > 0 {
		baseAssets = confineToSandboxRoots(baseAssets, sandboxRoots)
	}
	targeted := len(req.AssetIDs) > 0 || len(req.Scopes) > 0
	assets := filterAssetsForSwap(baseAssets, req.AssetIDs, req.Scopes)
	if targeted && len(assets) == 0 {
		writeErr(w, http.StatusNotFound, "no matching assets for target selection")
		return
	}
	plan, err := engine.BuildPlanWithOptions(assets, prof, engine.PlanOptions{
		ForceRotateAll: forceAll,
		Immediate:      immediate,
		TargetAlg:      strings.TrimSpace(req.TargetAlg),
		SlotOverrides:  req.SlotOverrides,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if plan.Automated == 0 {
		writeErr(w, http.StatusConflict, "no automated swap actions available for this selection")
		return
	}
	job, err := s.jobs.StartWithOptions(plan, SwapOptions{
		Actor:           actor,
		DryRun:          req.DryRun,
		InteractiveAuth: req.Async,
		Immediate:       immediate,
		GracePeriod:     grace,
		FullCycle:       req.FullCycle,
		PaceDelay:       paceDelay,
	})
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if req.Async {
		writeJSON(w, http.StatusAccepted, job.snapshotCopy())
		return
	}
	select {
	case <-job.doneCh:
		writeJSON(w, http.StatusOK, job.report)
	case <-r.Context().Done():
		_ = s.jobs.Cancel(job.snap.ID)
		<-job.doneCh
		writeErr(w, http.StatusRequestTimeout, "request cancelled")
	}
}
