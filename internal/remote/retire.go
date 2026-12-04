package remote

import (
	"encoding/json"
	"net/http"

	"github.com/mars-soft/obex/internal/engine"
)

func (s *Server) handleRetire(w http.ResponseWriter, _ *http.Request, actor string, body []byte) {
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
	if !req.DryRun && rep.RetiredCount > 0 {
		s.refreshAuditStatus()
		s.broadcastState()
	}
	writeJSON(w, http.StatusOK, rep)
}
