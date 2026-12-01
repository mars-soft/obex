package remote

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request, actor string, body []byte) {
	var req struct {
		DeviceID string `json:"deviceId"`
	}
	_ = json.Unmarshal(body, &req)
	target := strings.TrimSpace(req.DeviceID)
	if target == "" && strings.HasPrefix(actor, "device:") {
		target = strings.TrimPrefix(actor, "device:")
	}
	if target == "" {
		writeErr(w, http.StatusBadRequest, "deviceId required")
		return
	}
	if strings.HasPrefix(actor, "device:") && target != strings.TrimPrefix(actor, "device:") {
		writeErr(w, http.StatusForbidden, "devices may only revoke themselves")
		return
	}
	if err := s.auth.RevokeDevice(target); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.hub.DisconnectDevice(target)
	_, _ = s.store.AppendAudit(inventory.AuditEntry{Actor: actor, Action: "device_revoke", AssetID: target, Status: "ok"})
	s.broadcastState()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": target})
}

func (s *Server) handleClipboard(w http.ResponseWriter, r *http.Request, _ string, body []byte) {
	var req struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.Text) == "" {
		writeErr(w, http.StatusBadRequest, "text required")
		return
	}
	copied := CopyToHostClipboard(r.Context(), req.Text)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "copiedToHost": copied})
}

func CopyToHostClipboard(ctx context.Context, text string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	if custom := strings.Fields(os.Getenv("OBEX_CLIPBOARD_CMD")); len(custom) > 0 {
		return runClipboardCommand(ctx, custom[0], custom[1:], text)
	}
	candidates := [][]string{
		{"pbcopy"},
		{"wl-copy"},
		{"xclip", "-selection", "clipboard"},
		{"xsel", "--clipboard", "--input"},
	}
	for _, cmd := range candidates {
		if _, err := exec.LookPath(cmd[0]); err != nil {
			continue
		}
		if runClipboardCommand(ctx, cmd[0], cmd[1:], text) {
			return true
		}
	}
	return false
}

func runClipboardCommand(ctx context.Context, name string, args []string, text string) bool {
	tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c := exec.CommandContext(tctx, name, args...)
	c.Stdin = strings.NewReader(text)
	return c.Run() == nil
}
