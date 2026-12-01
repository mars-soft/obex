package remote

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/playbook"
)

func (s *Server) playbookStore() (*playbook.Store, error) {
	return playbook.OpenStore(s.auth.StateDir())
}

func (s *Server) handleListPlaybooks(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) {
	ps, err := s.playbookStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	list, err := ps.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type wirePlaybook struct {
		playbook.Playbook
		CanonicalJSON   string `json:"canonicalJson"`
		CanonicalSHA256 string `json:"canonicalSha256"`
		Approved        bool   `json:"approved"`
	}
	wire := make([]wirePlaybook, 0, len(list))
	for _, pb := range list {
		cj, _ := pb.CanonicalJSON()
		sha, _ := pb.CanonicalSHA256()
		wire = append(wire, wirePlaybook{
			Playbook:        pb,
			CanonicalJSON:   string(cj),
			CanonicalSHA256: sha,
			Approved:        pb.IsApproved(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"playbooks": wire,
		"providers": playbook.Catalog(),
	})
}

func (s *Server) handleApprovePlaybook(w http.ResponseWriter, _ *http.Request, actor string, body []byte) {
	var req struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
	}
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.ID) == "" || strings.TrimSpace(req.SHA256) == "" {
		writeErr(w, http.StatusBadRequest, "id and sha256 required")
		return
	}
	ps, err := s.playbookStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	pb, err := ps.ApproveExpected(strings.TrimSpace(req.ID), strings.TrimSpace(req.SHA256))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = s.store.AppendAudit(inventory.AuditEntry{
		Actor:   actor,
		Action:  "playbook_approve",
		AssetID: pb.ID,
		Status:  "ok",
		Detail:  "approved sha256:" + pb.ApprovedSHA256[:12],
	})
	s.broadcastState()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "playbook": pb})
}

func (s *Server) handleRunPlaybook(w http.ResponseWriter, r *http.Request, actor string, body []byte) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "playbook id required")
		return
	}
	var req struct {
		DryRun bool              `json:"dryRun"`
		Vars   map[string]string `json:"vars"`
	}
	_ = json.Unmarshal(body, &req)
	ps, err := s.playbookStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	pb, err := ps.Get(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if pb.Tier != playbook.TierHostRunbook && !req.DryRun {
		writeErr(w, http.StatusBadRequest, "phone-direct playbooks execute directly from the mobile app vault")
		return
	}
	if !req.DryRun && len(req.Vars) > 0 {
		writeErr(w, http.StatusBadRequest, "runtime vars override is forbidden on live runs")
		return
	}
	rec := playbook.Execute(r.Context(), pb, playbook.RunOptions{
		DryRun: req.DryRun,
		Actor:  actor,
		Vars:   req.Vars,
	})
	_ = ps.SaveReceipt(rec)
	_, _ = s.store.AppendAudit(inventory.AuditEntry{
		Actor:   actor,
		Action:  "playbook_run",
		AssetID: pb.ID,
		Status:  rec.Status,
	})
	writeJSON(w, http.StatusOK, rec)
}
