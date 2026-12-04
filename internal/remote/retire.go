package remote

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
)

func (s *Server) handleRetire(w http.ResponseWriter, _ *http.Request, actor string, body []byte) {
	if s.jobs != nil {
		release, err := s.jobs.TryBeginExclusive()
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		defer release()
	}
	var req struct {
		DryRun             bool     `json:"dryRun"`
		ConfirmReencrypted bool     `json:"confirmReencrypted"`
		Force              bool     `json:"force"`
		AssetIDs           []string `json:"assetIds"`
		Scopes             []string `json:"scopes"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid retire payload")
			return
		}
	}
	snap, err := s.store.LoadSnapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	targeted := len(req.AssetIDs) > 0 || len(req.Scopes) > 0
	assets := filterAssetsForSwap(snap.Assets, req.AssetIDs, req.Scopes)
	if targeted && len(assets) == 0 {
		writeErr(w, http.StatusNotFound, "no matching assets for target selection")
		return
	}
	if sandboxRoots := s.getSandboxRepos(); len(sandboxRoots) > 0 {
		assets = confineToSandboxRoots(assets, sandboxRoots)
	}
	rep, err := engine.RetireDueAssets(s.store, assets, engine.RetireOptions{
		Actor:              actor,
		DryRun:             req.DryRun,
		ConfirmReencrypted: req.ConfirmReencrypted,
		Force:              req.Force,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !req.DryRun && (rep.RetiredCount > 0 || rep.Failed > 0) {
		s.refreshAuditStatus()
		s.broadcastState()
	}
	writeJSON(w, http.StatusOK, rep)
}

func confineToSandboxRoots(assets []inventory.Asset, roots []string) []inventory.Asset {
	resolvedRoots := make([]string, 0, len(roots))
	for _, root := range roots {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
			resolvedRoots = append(resolvedRoots, realRoot)
		} else {
			resolvedRoots = append(resolvedRoots, absRoot)
		}
	}
	out := make([]inventory.Asset, 0, len(assets))
	for _, a := range assets {
		if a.Connector != "keyring-file" {
			continue
		}
		p := strings.TrimSpace(a.Metadata["keyringFile"])
		if p == "" {
			continue
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		if info, err := os.Lstat(abs); err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		realDir, err := filepath.EvalSymlinks(filepath.Dir(abs))
		if err != nil {
			continue
		}
		realPath := filepath.Join(realDir, filepath.Base(abs))
		for _, root := range resolvedRoots {
			rel, err := filepath.Rel(root, realPath)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				out = append(out, a)
				break
			}
		}
	}
	return out
}
