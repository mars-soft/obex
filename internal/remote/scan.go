package remote

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/scanner"
)

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request, actor string, body []byte) {
	var req struct {
		Paths      []string `json:"paths"`
		Roots      []string `json:"roots"`
		TLSHosts   []string `json:"tlsHosts"`
		Host       bool     `json:"host"`
		Auto       bool     `json:"auto"`
		FleetFiles []string `json:"fleetFiles"`
	}
	_ = json.Unmarshal(body, &req)
	var found []inventory.Asset
	sandboxDirs := s.getSandboxRepos()
	isFullAuto := req.Auto || (len(req.Paths) == 0 && len(req.FleetFiles) == 0 && len(req.TLSHosts) == 0 && !req.Host)
	if len(sandboxDirs) > 0 {
		isFullAuto = true
		for _, dir := range sandboxDirs {
			ra, err := scanner.ScanRepo(dir)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			found = append(found, ra...)
		}
	} else if isFullAuto {
		scanCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 45*time.Second)
		defer cancel()
		da, _, err := scanner.AutoDiscover(scanCtx, scanner.DiscoverOptions{
			WorkspaceRoots: req.Roots,
			TLSHosts:       req.TLSHosts,
			IncludeHost:    true,
			IncludeSSH:     true,
			IncludeTailnet: true,
			IncludeBrokers: true,
		})
		if err != nil || scanCtx.Err() != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(scanCtx.Err(), context.DeadlineExceeded) {
				status = http.StatusGatewayTimeout
			}
			msg := "scan incomplete; inventory unchanged"
			if err != nil {
				msg = err.Error()
			}
			writeErr(w, status, msg)
			return
		}
		found = append(found, da...)
	} else {
		if req.Host {
			if ha, err := scanner.ScanLocalHost(); err == nil {
				found = append(found, ha...)
			}
		}
		for _, p := range req.Paths {
			if ra, err := scanner.ScanRepo(p); err == nil {
				found = append(found, ra...)
			}
		}
		for _, f := range req.FleetFiles {
			if fa, err := scanner.ImportFleetShape(f); err == nil {
				found = append(found, fa...)
			}
		}
		if len(req.TLSHosts) > 0 {
			probeCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
			found = append(found, scanner.ProbeTLSHosts(probeCtx, req.TLSHosts, time.Now().UTC())...)
			cancel()
		}
	}

	var (
		snap inventory.Snapshot
		err  error
	)
	if isFullAuto {
		snap, err = s.store.ReplaceAll(found)
	} else {
		snap, err = s.store.UpsertAssets(found)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.store.AppendAudit(inventory.AuditEntry{Actor: actor, Action: "scan", Status: "ok"})
	s.refreshAuditStatus()
	s.broadcastState()
	writeJSON(w, http.StatusOK, map[string]any{"scanned": len(found), "total": len(snap.Assets)})
}
