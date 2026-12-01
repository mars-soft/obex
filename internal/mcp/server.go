package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/playbook"
	"github.com/mars-soft/obex/internal/scanner"
)

type Server struct {
	invStore *inventory.Store
	pbStore  *playbook.Store
}

func NewServer(invStore *inventory.Store, pbStore *playbook.Store) *Server {
	return &Server{invStore: invStore, pbStore: pbStore}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)

	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		resp := s.Handle(ctx, req)
		if resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

func (s *Server) Handle(ctx context.Context, req rpcRequest) *rpcResponse {
	if strings.HasPrefix(req.Method, "notifications/") || len(req.ID) == 0 {
		return nil
	}
	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]string{"name": "obex-mcp", "version": "0.2.0"},
			},
		}
	case "ping":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolDefinitions()}}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		text, isErr := s.callTool(ctx, params.Name, params.Arguments)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]string{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, bool) {
	switch name {
	case "obex_list_providers":
		return marshalPretty(map[string]any{
			"providers": playbook.Catalog(),
			"starters":  playbook.StarterCatalog(),
		}), false

	case "obex_list_inventory":
		snap, err := s.invStore.LoadSnapshot()
		if err != nil {
			return "failed to load inventory: " + err.Error(), true
		}
		type item struct {
			ID         string            `json:"id"`
			Name       string            `json:"name"`
			Scope      string            `json:"scope"`
			Location   string            `json:"location"`
			CurrentAlg string            `json:"currentAlg"`
			Connector  string            `json:"connector"`
			Metadata   map[string]string `json:"metadata,omitempty"`
		}
		items := make([]item, 0, len(snap.Assets))
		for _, a := range snap.Assets {
			items = append(items, item{
				ID: a.ID, Name: a.Name, Scope: a.Scope, Location: a.Location,
				CurrentAlg: a.CurrentAlg, Connector: a.Connector, Metadata: a.Metadata,
			})
		}
		return marshalPretty(map[string]any{"total": len(items), "assets": items}), false

	case "obex_list_playbooks":
		list, err := s.pbStore.List()
		if err != nil {
			return "failed to list playbooks: " + err.Error(), true
		}
		type summary struct {
			ID          string            `json:"id"`
			Name        string            `json:"name"`
			Scenario    playbook.Scenario `json:"scenario"`
			Tier        playbook.Tier     `json:"tier"`
			Order       int               `json:"order"`
			Steps       int               `json:"steps"`
			Approved    bool              `json:"approved"`
			CanonicalSH string            `json:"canonicalSha256"`
		}
		out := make([]summary, 0, len(list))
		for _, pb := range list {
			sha, _ := pb.CanonicalSHA256()
			out = append(out, summary{
				ID: pb.ID, Name: pb.Name, Scenario: pb.Scenario, Tier: pb.Tier,
				Order: pb.Order, Steps: len(pb.Steps), Approved: pb.IsApproved(), CanonicalSH: sha,
			})
		}
		return marshalPretty(map[string]any{"playbooks": out}), false

	case "obex_generate_starter_playbook":
		var args struct {
			Template string            `json:"template"`
			Params   map[string]string `json:"params"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Template == "" {
			return "template name is required (call obex_list_providers to view starters)", true
		}
		pb, err := playbook.BuildStarterPlaybook(args.Template, args.Params)
		if err != nil {
			return err.Error(), true
		}
		return marshalPretty(pb), false

	case "obex_validate_playbook":
		pb, err := decodePlaybookArg(rawArgs)
		if err != nil {
			return "invalid playbook JSON: " + err.Error(), true
		}
		snap, _ := s.invStore.LoadSnapshot()
		rep := playbook.ValidateWithInventory(pb, snap.Assets)
		return marshalPretty(rep), !rep.Valid

	case "obex_save_playbook":
		pb, err := decodePlaybookArg(rawArgs)
		if err != nil {
			return "invalid playbook JSON: " + err.Error(), true
		}
		snap, _ := s.invStore.LoadSnapshot()
		rep := playbook.ValidateWithInventory(pb, snap.Assets)
		if !rep.Valid {
			return marshalPretty(rep), true
		}
		saved, err := s.pbStore.SaveDraft(pb)
		if err != nil {
			return "save blocked: " + err.Error(), true
		}
		sha, _ := saved.CanonicalSHA256()
		return marshalPretty(map[string]any{
			"saved":           true,
			"id":              saved.ID,
			"approved":        false,
			"canonicalSha256": sha,
			"warnings":        rep.Warnings,
			"nextStep":        fmt.Sprintf("Review the playbook and approve via interactive TTY (`obex playbook approve %s`) or from the Obex mobile app", saved.ID),
		}), false

	case "obex_scaffold_playbooks":
		var args struct {
			WriteDrafts bool `json:"writeDrafts"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		snap, err := s.invStore.LoadSnapshot()
		if err != nil {
			return "failed to load inventory: " + err.Error(), true
		}
		sc := playbook.ScaffoldFromInventory(snap.Assets)
		var savedIDs []string
		var skippedArmed []string
		if args.WriteDrafts {
			for _, pb := range sc.Playbooks {
				if _, err := s.pbStore.SaveDraft(pb); err == nil {
					savedIDs = append(savedIDs, pb.ID)
				} else if err == playbook.ErrAlreadyApproved {
					skippedArmed = append(skippedArmed, pb.ID)
				}
			}
		}
		packets := buildFillBlankPackets(sc.Gaps, snap.Assets)
		return marshalPretty(map[string]any{
			"scaffoldedCount": len(sc.Playbooks),
			"savedDraftIds":   savedIDs,
			"skippedArmedIds": skippedArmed,
			"playbooks":       sc.Playbooks,
			"warnings":        sc.Warnings,
			"fillInTheBlanks": packets,
		}), false

	case "obex_audit_coverage":
		snap, err := s.invStore.LoadSnapshot()
		if err != nil {
			return "failed to load inventory: " + err.Error(), true
		}
		list, err := s.pbStore.List()
		if err != nil {
			return "failed to list playbooks: " + err.Error(), true
		}
		cov := playbook.AuditCoverage(list, snap.Assets)
		packets := buildFillBlankPackets(cov.Gaps, snap.Assets)
		return marshalPretty(map[string]any{
			"coverage":        cov,
			"fillInTheBlanks": packets,
		}), false

	case "obex_get_repo_context":
		var args struct {
			RepoName string `json:"repoName"`
			Symbol   string `json:"symbol"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Symbol) == "" {
			return "symbol is required (and optional repoName from inventory)", true
		}
		repoName := strings.TrimSpace(args.RepoName)
		if repoName == "" {
			snap, _ := s.invStore.LoadSnapshot()
			for _, a := range snap.Assets {
				if a.Metadata != nil && (strings.EqualFold(a.Metadata["env"], args.Symbol) || strings.EqualFold(a.Name, args.Symbol)) {
					if rn := a.Metadata["repoName"]; rn != "" {
						repoName = rn
						break
					}
					if dp := a.Metadata["dopplerProject"]; dp != "" {
						repoName = dp
						break
					}
				}
			}
		}
		repoDir := scanner.ResolveWorkspaceRepo(repoName)
		if repoDir == "" {
			return "could not resolve known workspace repo for symbol; pass a valid repoName from inventory", true
		}
		snippets := scanner.CollectEnvContext(repoDir, args.Symbol)
		return marshalPretty(map[string]any{
			"repoName": repoName,
			"symbol":   args.Symbol,
			"snippets": snippets,
		}), false

	case "obex_dry_run_playbook":
		var args struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.ID == "" {
			return "playbook id is required", true
		}
		pb, err := s.pbStore.Get(args.ID)
		if err != nil {
			return err.Error(), true
		}
		snap, _ := s.invStore.LoadSnapshot()
		rep := playbook.ValidateWithInventory(pb, snap.Assets)
		steps := make([]map[string]any, 0, len(pb.Steps))
		for _, st := range pb.Steps {
			steps = append(steps, map[string]any{
				"id":            st.ID,
				"provider":      st.Provider,
				"action":        st.Action,
				"credentialRef": st.CredentialRef,
				"dryRunMethod":  st.DryRunMethod,
				"dryRunUrl":     st.DryRunURL,
				"hasPreflight":  st.DryRunURL != "" || st.Action == playbook.ActionGenerateSecret || st.Action == playbook.ActionPortalChecklist,
			})
		}
		return marshalPretty(map[string]any{
			"id":       pb.ID,
			"approved": pb.IsApproved(),
			"valid":    rep.Valid,
			"errors":   rep.Errors,
			"warnings": rep.Warnings,
			"steps":    steps,
			"note":     "Live HTTPS preflight runs directly from the Obex mobile Phone Token Vault.",
		}), !rep.Valid

	default:
		return "unknown tool: " + name, true
	}
}

func decodePlaybookArg(raw json.RawMessage) (playbook.Playbook, error) {
	var wrapper struct {
		Playbook json.RawMessage `json:"playbook"`
	}
	if err := json.Unmarshal(raw, &wrapper); err == nil && len(wrapper.Playbook) > 0 {
		var pb playbook.Playbook
		err := json.Unmarshal(wrapper.Playbook, &pb)
		return pb, err
	}
	var pb playbook.Playbook
	err := json.Unmarshal(raw, &pb)
	return pb, err
}

func marshalPretty(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "obex_list_providers",
			"description": "List all built-in Obex break-glass providers (host allowlists, auth modes, scopes) and deterministic starter playbook templates.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "obex_list_inventory",
			"description": "List discovered real keys, devices, and Doppler dual-key pairs (names and metadata only, never secret values).",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "obex_list_playbooks",
			"description": "List saved break-glass playbooks with approval state and SHA-256 hashes.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "obex_generate_starter_playbook",
			"description": "Generate a pre-validated starter playbook JSON for common providers (tailscale-yeet-device, doppler-dual-key-pair, aws-rotate-iam-key, github-kill-ssh-key, cloudflare-roll-token, hetzner-isolate-vps, fly-restart-app, gcp-rotate-sa-key, neon-reset-password, vercel-rotate-env, portal-locked-checklist).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"template"},
				"properties": map[string]any{
					"template": map[string]any{"type": "string"},
					"params":   map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				},
			},
		},
		{
			"name":        "obex_validate_playbook",
			"description": "Validate a candidate break-glass playbook against host allowlists, embedded-secret bans, placeholder bans, repo env schemas (_KEY_VERSION/_PREVIOUS/length), and token-revocation ordering.",
			"inputSchema": map[string]any{
				"type":       "object",
				"required":   []string{"playbook"},
				"properties": map[string]any{"playbook": map[string]any{"type": "object"}},
			},
		},
		{
			"name":        "obex_save_playbook",
			"description": "Validate against inventory + repo schemas and save a break-glass playbook as an unapproved draft.",
			"inputSchema": map[string]any{
				"type":       "object",
				"required":   []string{"playbook"},
				"properties": map[string]any{"playbook": map[string]any{"type": "object"}},
			},
		},
		{
			"name":        "obex_scaffold_playbooks",
			"description": "Deterministically scaffold all standard break-glass playbooks from discovered inventory + repo env schemas (Doppler versioned/dual pairs, Tailscale nodes, Hetzner VPSes, GitHub keys, portal checklists) and return fill-in-the-blanks packets with repo code/schema excerpts for remaining gaps.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"writeDrafts": map[string]any{"type": "boolean", "description": "Set true to save all deterministically generated playbooks as drafts immediately."},
				},
			},
		},
		{
			"name":        "obex_audit_coverage",
			"description": "Audit all saved playbooks against discovered inventory and repo schemas; returns hard errors, versioning/restart warnings, and fill-in-the-blanks packets for uncovered targets.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "obex_get_repo_context",
			"description": "Return read-only code and schema excerpts (.env.example, Zod/Pydantic/Go config, fly.toml, vercel.json) for a secret env var or symbol without reading .env or secret values.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"symbol"},
				"properties": map[string]any{
					"symbol":   map[string]any{"type": "string"},
					"repoName": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "obex_dry_run_playbook",
			"description": "Validate a saved playbook offline against inventory, repo schemas, and read-only preflight URLs (no host vault tokens needed).",
			"inputSchema": map[string]any{
				"type":       "object",
				"required":   []string{"id"},
				"properties": map[string]any{"id": map[string]any{"type": "string"}},
			},
		},
	}
}
