package remote

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
)

func BuildAgentPrompt(assets []inventory.Asset, prof profile.CryptoProfile, stateDir string) (string, string, int, error) {
	plan := engine.BuildPlan(assets, prof, false)

	var keys, code, settings []engine.PlanAction
	for _, act := range plan.Actions {
		switch act.Asset.Metadata["kind"] {
		case "code":
			code = append(code, act)
		case "setting":
			settings = append(settings, act)
		default:
			keys = append(keys, act)
		}
	}
	var vendorCode []inventory.Asset
	for _, a := range assets {
		if a.Readiness == inventory.ReadinessVendorLocked && a.Metadata["kind"] == "code" {
			vendorCode = append(vendorCode, a)
		}
	}

	sort.Slice(keys, func(i, j int) bool { return keys[i].Asset.Name < keys[j].Asset.Name })
	sort.Slice(code, func(i, j int) bool { return code[i].Asset.Name < code[j].Asset.Name })
	sort.Slice(settings, func(i, j int) bool { return settings[i].Asset.Name < settings[j].Asset.Name })
	sort.Slice(vendorCode, func(i, j int) bool { return vendorCode[i].Name < vendorCode[j].Name })

	var b strings.Builder
	fmt.Fprintf(&b, "# Obex Crypto Migration Brief (%s)\n\n", prof.Name)
	fmt.Fprintf(&b, "Target policy: `%s` (%s)\n", prof.Name, prof.Description)
	fmt.Fprintf(&b, "Total items to migrate: %d (%d keys, %d code patterns, %d settings)\n\n", len(plan.Actions), len(keys), len(code), len(settings))

	if len(keys) > 0 {
		b.WriteString("## Keys to Rotate\n")
		b.WriteString("Follow `skills/obex-migrate/SKILL.md` to make existing first-party Doppler/env keys one-tap rotatable (`auto` / `hot-swap`): wire `_PREVIOUS` (and `*_KEY_VERSION` / `*_KEY_VERSION_PREVIOUS` for versioned encryption) in app code and Doppler, or migrate to `*_KEYRING_JSON` (`obex helper init`), then re-run `obex discover` and `obex playbook scaffold --write`.\n\n")
		for _, act := range keys {
			a := act.Asset
			loc := a.Metadata["absPath"]
			if loc == "" {
				loc = a.Location
			}
			fmt.Fprintf(&b, "- **%s** (`%s` → `%s`) — %s\n", a.Name, a.CurrentAlg, act.TargetAlg, loc)
			if p := a.Metadata["purpose"]; p != "" {
				fmt.Fprintf(&b, "  - Details: %s\n", p)
			}
			if imp := a.Metadata["impact"]; imp != "" {
				fmt.Fprintf(&b, "  - Action: %s\n", imp)
			}
		}
		b.WriteString("\n")
	}

	if len(code) > 0 {
		b.WriteString("## First-Party Source Code to Migrate (Triage First, Then Single Obex Helper)\n")
		b.WriteString("Follow `skills/obex-migrate/SKILL.md`: triage each hit before editing. Use `obex helper init --lang <ts|go|py> --dir <src> --with-keyring --alg HS256 --retire-policy ttl --ttl <duration>` for first-party symmetric tokens and `--alg aes-256-gcm --retire-policy reencrypt` for encryption at rest. Never swap asymmetric-required protocols (DPoP, X.509/PAdES PDF signing, public-key verification) to symmetric HS256 — use ES384, EdDSA, or ML-DSA-65 instead. Upgrade TLS/cert scripts directly to CNSA 1.0 P-384 + PQ-hybrid curves, fix stale copy directly, and isolate missed external vendor verifiers into dedicated vendor-locked files.\n\n")
		for _, act := range code {
			a := act.Asset
			fmt.Fprintf(&b, "- **%s** (`%s` → `%s`)\n", a.Name, a.CurrentAlg, act.TargetAlg)
			if p := a.Metadata["purpose"]; p != "" {
				fmt.Fprintf(&b, "  - Goal: %s\n", p)
			}
			rawFiles := a.Metadata["absFiles"]
			if rawFiles == "" {
				rawFiles = a.Metadata["files"]
			}
			for _, f := range strings.Split(rawFiles, "\n") {
				f = strings.TrimSpace(f)
				if f != "" {
					fmt.Fprintf(&b, "  - `%s`\n", f)
				}
			}
		}
		b.WriteString("\n")
	}

	if len(vendorCode) > 0 {
		b.WriteString("## Vendor-Locked Protocols (Do Not Modify)\n")
		b.WriteString("External vendors dictate these algorithms. Swapping them locally breaks third-party APIs or sign-in.\n")
		for _, a := range vendorCode {
			fmt.Fprintf(&b, "- **%s** (`%s`) — %s\n", a.Name, a.CurrentAlg, a.Metadata["purpose"])
		}
		b.WriteString("\n")
	}

	if len(settings) > 0 {
		b.WriteString("## Network & Platform Settings\n")
		for _, act := range settings {
			a := act.Asset
			fmt.Fprintf(&b, "- **%s** (`%s` → `%s`) — %s\n", a.Name, a.CurrentAlg, act.TargetAlg, a.Metadata["impact"])
		}
		b.WriteString("\n")
	}

	if len(plan.Actions) == 0 {
		b.WriteString("All discovered cryptographic assets comply with this policy.\n")
	}

	text := b.String()
	briefPath := ""
	if stateDir != "" {
		briefPath = filepath.Join(stateDir, "migration-brief.md")
		if err := os.WriteFile(briefPath, []byte(text), 0o600); err != nil {
			briefPath = ""
		}
	}
	return text, briefPath, len(plan.Actions), nil
}

func (s *Server) handleAgentPrompt(w http.ResponseWriter, r *http.Request, _ string, _ []byte) {
	prof, err := profile.ResolveBuiltin(s.currentProfile())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	snap, err := s.store.LoadSnapshot()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	assets := snap.Assets
	if sandboxRoots := s.getSandboxRepos(); len(sandboxRoots) > 0 {
		assets = filterAssetsWithinSandbox(assets, sandboxRoots)
	}
	text, briefPath, count, err := BuildAgentPrompt(assets, prof, s.auth.StateDir())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	copied := CopyToHostClipboard(r.Context(), text)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"text":         text,
		"path":         briefPath,
		"count":        count,
		"copiedToHost": copied,
	})
}
