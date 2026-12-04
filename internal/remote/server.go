package remote

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
	"github.com/mars-soft/obex/internal/webui"
)

type Server struct {
	store     *inventory.Store
	auth      *DeviceAuth
	jobs      *JobManager
	hub       *EventHub
	tlsPinHex string
	hostAddr  string

	stateMu         sync.RWMutex
	selectedProfile string
	auditVerified   bool
	lastReport      *engine.ExecutionReport
	sandboxRepos    []string
}

func NewServer(store *inventory.Store, auth *DeviceAuth, reg *connectors.Registry, hostAddr, tlsPinHex string) *Server {
	hub := NewEventHub()
	srv := &Server{
		store:           store,
		auth:            auth,
		hub:             hub,
		tlsPinHex:       tlsPinHex,
		hostAddr:        hostAddr,
		selectedProfile: "pq-hybrid-2026",
		auditVerified:   store.VerifyAuditChain() == nil,
	}
	tokens := OpenTokenStore(auth.StateDir())
	srv.jobs = NewJobManager(store, reg, tokens, hub, func(rep engine.ExecutionReport) {
		srv.stateMu.Lock()
		repCopy := rep
		srv.lastReport = &repCopy
		srv.stateMu.Unlock()
		srv.refreshAuditStatus()
		srv.hub.Publish("swap_complete", rep)
		srv.broadcastState()
	})
	return srv
}

func (s *Server) SetSandboxRepos(dirs []string) {
	cleaned := make([]string, 0, len(dirs))
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if abs, err := filepath.Abs(d); err == nil {
			cleaned = append(cleaned, abs)
		}
	}
	s.stateMu.Lock()
	s.sandboxRepos = cleaned
	s.stateMu.Unlock()
}

func (s *Server) getSandboxRepos() []string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if len(s.sandboxRepos) == 0 {
		return nil
	}
	out := make([]string, len(s.sandboxRepos))
	copy(out, s.sandboxRepos)
	return out
}

func (s *Server) LocalHandler() http.Handler {
	mux := http.NewServeMux()
	s.registerAPI(mux, false)
	mux.Handle("/", webui.Handler())
	return mux
}

func (s *Server) RemoteHandler() http.Handler {
	mux := http.NewServeMux()
	s.registerAPI(mux, true)
	return mux
}

func (s *Server) currentProfile() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.selectedProfile
}

func (s *Server) setProfile(name string) error {
	if _, err := profile.Resolve(name); err != nil {
		return err
	}
	s.stateMu.Lock()
	s.selectedProfile = name
	s.stateMu.Unlock()
	return nil
}

func (s *Server) refreshAuditStatus() bool {
	ok := s.store.VerifyAuditChain() == nil
	s.stateMu.Lock()
	s.auditVerified = ok
	s.stateMu.Unlock()
	return ok
}

func (s *Server) broadcastState() {
	if st, err := s.buildLiveState(); err == nil {
		s.hub.Publish("state_sync", st)
	}
}

func (s *Server) broadcastPeers() {
	s.hub.Publish("peers", map[string]int{"peers": s.hub.SubscriberCount()})
}

func (s *Server) registerAPI(mux *http.ServeMux, requireDeviceAuth bool) {
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		kex := "local"
		if r.TLS != nil {
			kex = r.TLS.CurveID.String()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":   "ok",
			"pin":      s.tlsPinHex,
			"tlsCurve": kex,
			"peers":    s.hub.SubscriberCount(),
		})
	})

	mux.HandleFunc("POST /api/v1/auth/challenge", func(w http.ResponseWriter, _ *http.Request) {
		nonce, exp, err := s.auth.IssueChallenge()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"nonce": nonce, "expiresAt": exp})
	})

	mux.HandleFunc("POST /api/v1/pair/create", func(w http.ResponseWriter, r *http.Request) {
		if requireDeviceAuth {
			writeErr(w, http.StatusForbidden, "pairing tickets can only be created locally")
			return
		}
		if err := validateLocalMutation(r); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		uri, token, err := s.auth.CreatePairingURI(s.hostAddr, s.tlsPinHex, 5*time.Minute)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"uri": uri, "token": token, "pin": s.tlsPinHex, "ttlSeconds": 300})
	})

	mux.HandleFunc("POST /api/v1/pair/complete", s.handlePairComplete)

	mux.HandleFunc("GET /api/v1/profiles", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, profile.BuiltinProfiles())
	})

	mux.HandleFunc("GET /api/v1/devices", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.auth.ListDevices())
	})

	mux.HandleFunc("GET /api/v1/state", s.guard(requireDeviceAuth, "state", func(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) {
		st, err := s.buildLiveState()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	mux.HandleFunc("GET /api/v1/stream", s.guard(requireDeviceAuth, "stream", func(w http.ResponseWriter, r *http.Request, actor string, _ []byte) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeErr(w, http.StatusInternalServerError, "streaming unsupported")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache, no-transform")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		afterSeq, _ := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64)
		devID := ""
		if strings.HasPrefix(actor, "device:") {
			devID = strings.TrimPrefix(actor, "device:")
		}
		ch, backlog, curSeq, cancel := s.hub.SubscribeDevice(afterSeq, devID)
		defer func() {
			cancel()
			s.broadcastPeers()
		}()

		for _, ev := range backlog {
			if err := writeSSE(w, flusher, ev); err != nil {
				return
			}
		}
		if requireDeviceAuth {
			if nextNonce, exp, err := s.auth.IssueChallenge(); err == nil {
				_ = writeSSE(w, flusher, StreamEvent{
					Seq:  0,
					Type: "nonce_ready",
					At:   time.Now().UTC(),
					Data: map[string]any{"nonce": nextNonce, "expiresAt": exp},
				})
			}
		}
		if st, err := s.buildLiveState(); err == nil {
			_ = writeSSE(w, flusher, StreamEvent{Seq: curSeq, Type: "state_sync", At: time.Now().UTC(), Data: st})
		}
		s.broadcastPeers()

		keepalive := time.NewTicker(15 * time.Second)
		defer keepalive.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case ev, open := <-ch:
				if !open {
					return
				}
				if err := writeSSE(w, flusher, ev); err != nil {
					return
				}
			case <-keepalive.C:
				if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	}))

	mux.HandleFunc("POST /api/v1/profile/select", s.guard(requireDeviceAuth, "profile_select", func(w http.ResponseWriter, _ *http.Request, _ string, body []byte) {
		var req struct {
			Profile string `json:"profile"`
		}
		if err := json.Unmarshal(body, &req); err != nil || req.Profile == "" {
			writeErr(w, http.StatusBadRequest, "profile required")
			return
		}
		if err := s.setProfile(req.Profile); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.broadcastState()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "selectedProfile": req.Profile})
	}))

	mux.HandleFunc("GET /api/v1/inventory", s.guard(requireDeviceAuth, "inventory", func(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) {
		snap, err := s.store.LoadSnapshot()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	}))

	mux.HandleFunc("GET /api/v1/audit", s.guard(requireDeviceAuth, "audit", func(w http.ResponseWriter, _ *http.Request, _ string, _ []byte) {
		entries, err := s.store.ReadAudit(100)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"verified": s.refreshAuditStatus(),
			"entries":  entries,
		})
	}))

	mux.HandleFunc("POST /api/v1/scan", s.guard(requireDeviceAuth, "scan", s.handleScan))

	mux.HandleFunc("POST /api/v1/plan", s.guard(requireDeviceAuth, "plan", func(w http.ResponseWriter, _ *http.Request, _ string, body []byte) {
		var req struct {
			Profile  string `json:"profile"`
			ForceAll bool   `json:"forceAll"`
		}
		_ = json.Unmarshal(body, &req)
		if req.Profile == "" {
			req.Profile = s.currentProfile()
		}
		prof, err := profile.Resolve(req.Profile)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		snap, err := s.store.LoadSnapshot()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, engine.BuildPlan(snap.Assets, prof, req.ForceAll))
	}))

	mux.HandleFunc("POST /api/v1/swap", s.guard(requireDeviceAuth, "swap", func(w http.ResponseWriter, r *http.Request, actor string, body []byte) {
		var req struct {
			Profile      string   `json:"profile"`
			ForceAll     bool     `json:"forceAll"`
			DryRun       bool     `json:"dryRun"`
			Async        bool     `json:"async"`
			Immediate    bool     `json:"immediate"`
			GraceSeconds int64    `json:"graceSeconds"`
			AssetIDs     []string `json:"assetIds"`
			Scopes       []string `json:"scopes"`
		}
		_ = json.Unmarshal(body, &req)
		if req.GraceSeconds < 0 {
			writeErr(w, http.StatusBadRequest, "graceSeconds must be >= 0")
			return
		}
		if req.Profile == "" {
			req.Profile = s.currentProfile()
		}
		prof, err := profile.Resolve(req.Profile)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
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
		basePlan := engine.BuildPlan(assets, prof, false)
		primary := computePrimaryAction(basePlan)
		if !primary.Enabled {
			writeErr(w, http.StatusConflict, "no automated swap actions available for this selection")
			return
		}
		plan := basePlan
		if (req.ForceAll && primary.ForceAll) || (targeted && basePlan.Automated == 0 && req.ForceAll) {
			plan = engine.BuildPlan(assets, prof, true)
		}
		immediate := req.Immediate || prof.Name == "symmetric-lockdown"
		job, err := s.jobs.StartWithOptions(plan, SwapOptions{
			Actor:           actor,
			DryRun:          req.DryRun,
			InteractiveAuth: req.Async,
			Immediate:       immediate,
			GracePeriod:     time.Duration(req.GraceSeconds) * time.Second,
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
	}))

	mux.HandleFunc("POST /api/v1/retire", s.guard(requireDeviceAuth, "retire", s.handleRetire))

	mux.HandleFunc("POST /api/v1/jobs/{id}/cancel", s.guard(requireDeviceAuth, "job_cancel", func(w http.ResponseWriter, r *http.Request, _ string, _ []byte) {
		if err := s.jobs.Cancel(r.PathValue("id")); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))

	mux.HandleFunc("POST /api/v1/jobs/{id}/auth", s.guard(requireDeviceAuth, "job_auth", func(w http.ResponseWriter, r *http.Request, _ string, body []byte) {
		var sub AuthSubmission
		if err := json.Unmarshal(body, &sub); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid auth payload")
			return
		}
		if err := s.jobs.SubmitAuth(r.PathValue("id"), sub); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))

	mux.HandleFunc("POST /api/v1/devices/revoke", s.guard(requireDeviceAuth, "device_revoke", s.handleRevokeDevice))
	mux.HandleFunc("POST /api/v1/clipboard", s.guard(requireDeviceAuth, "clipboard", s.handleClipboard))
	mux.HandleFunc("POST /api/v1/prompt", s.guard(requireDeviceAuth, "prompt", s.handleAgentPrompt))
	mux.HandleFunc("GET /api/v1/playbooks", s.guard(requireDeviceAuth, "playbooks", s.handleListPlaybooks))
	if requireDeviceAuth {
		mux.HandleFunc("POST /api/v1/playbooks/approve", s.guard(true, "playbook_approve", s.handleApprovePlaybook))
	} else {
		mux.HandleFunc("POST /api/v1/playbooks/approve", func(w http.ResponseWriter, _ *http.Request) {
			writeErr(w, http.StatusForbidden, "playbook approval requires a paired mobile device or interactive TTY (obex playbook approve)")
		})
	}
	mux.HandleFunc("POST /api/v1/playbooks/{id}/run", s.guard(requireDeviceAuth, "playbook_run", s.handleRunPlaybook))
}

func (s *Server) guard(requireDeviceAuth bool, action string, next func(http.ResponseWriter, *http.Request, string, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "failed to read body")
			return
		}
		actor := "local-ui"
		if !requireDeviceAuth {
			if err := validateLocalMutation(r); err != nil {
				writeErr(w, http.StatusForbidden, err.Error())
				return
			}
		} else {
			devID := strings.TrimSpace(r.Header.Get("X-Obex-Device"))
			nonce := strings.TrimSpace(r.Header.Get("X-Obex-Nonce"))
			sig := strings.TrimSpace(r.Header.Get("X-Obex-Signature"))
			macHdr := strings.TrimSpace(r.Header.Get("X-Obex-Mac"))
			dev, err := s.auth.VerifySignedRequest(devID, nonce, action, body, sig, macHdr)
			if err != nil {
				writeErr(w, http.StatusUnauthorized, err.Error())
				return
			}
			tlsEkmHex, err := ExportTLSChannelBinding(r.TLS)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "tls channel binding failed")
				return
			}
			actor = "device:" + dev.ID
			if action == "stream" {
				if ack := SignStreamAck(dev, nonce, tlsEkmHex); ack != "" {
					w.Header().Set("X-Obex-Server-Mac", ack)
				}
				next(w, r, actor, body)
				return
			}
			nextNonce := ""
			if n, _, err := s.auth.IssueChallenge(); err == nil {
				nextNonce = n
				w.Header().Set("X-Obex-Next-Nonce", nextNonce)
			}
			if dev.MACKeyB64 != "" {
				bw := newMACResponseWriter(w)
				next(bw, r, actor, body)
				bw.flushTo(w, dev, action, nonce, nextNonce, tlsEkmHex)
				return
			}
		}
		next(w, r, actor, body)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func ShutdownServer(ctx context.Context, srv *http.Server) error {
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}
