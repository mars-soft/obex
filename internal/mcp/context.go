package mcp

import (
	"strings"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/playbook"
	"github.com/mars-soft/obex/internal/scanner"
)

type fillBlankPacket struct {
	AssetID             string                `json:"assetId"`
	Name                string                `json:"name"`
	Issuer              string                `json:"issuer"`
	Reason              string                `json:"reason"`
	RecommendedTemplate string                `json:"recommendedTemplate,omitempty"`
	BlanksToFill        []string              `json:"blanksToFill"`
	RepoSnippets        []scanner.CodeSnippet `json:"repoSnippets,omitempty"`
	TemplateToFill      *playbook.Playbook    `json:"templateToFill,omitempty"`
}

func buildFillBlankPackets(gaps []playbook.CoverageGap, assets []inventory.Asset) []fillBlankPacket {
	byID := make(map[string]inventory.Asset, len(assets))
	for _, a := range assets {
		byID[a.ID] = a
	}
	out := make([]fillBlankPacket, 0, len(gaps))
	for _, g := range gaps {
		a := byID[g.AssetID]
		m := a.Metadata
		pkt := fillBlankPacket{
			AssetID:             g.AssetID,
			Name:                g.Name,
			Issuer:              g.Issuer,
			Reason:              g.Reason,
			RecommendedTemplate: g.RecommendedTemplate,
		}
		if m != nil {
			repoName := m["repoName"]
			if repoName == "" {
				repoName = m["dopplerProject"]
			}
			if repoDir := scanner.ResolveWorkspaceRepo(repoName); repoDir != "" {
				sym := m["env"]
				if sym == "" {
					sym = a.Name
				}
				pkt.RepoSnippets = scanner.CollectEnvContext(repoDir, sym)
			}
		}

		switch strings.ToLower(g.Issuer) {
		case "google cloud":
			pb, _ := playbook.BuildStarterPlaybook("gcp-rotate-sa-key", map[string]string{
				"id": "rotate-gcp-" + sanitizeID(a.Name),
			})
			pkt.RecommendedTemplate = "gcp-rotate-sa-key"
			pkt.TemplateToFill = &pb
			pkt.BlanksToFill = []string{
				"Fill vars.project_id, vars.sa_email, and vars.old_key_id via read-only `gcloud iam service-accounts list` + `keys list`",
				"If stored in Doppler, append a Doppler POST /v3/configs/config/secrets step using {{outputs.create-gcp-key.privateKeyData}}",
			}
		case "doppler":
			tpl := "doppler-dual-key-pair"
			if m != nil && m["versionEnv"] != "" {
				tpl = "doppler-versioned-key-pair"
			}
			params := map[string]string{
				"id":          "rotate-" + sanitizeID(a.Name),
				"project":     metaOr(m, "dopplerProject", "REPLACE_PROJECT"),
				"config":      metaOr(m, "dopplerConfig", "prd"),
				"secret_name": metaOr(m, "env", a.Name),
			}
			pb, _ := playbook.BuildStarterPlaybook(tpl, params)
			pkt.RecommendedTemplate = tpl
			pkt.TemplateToFill = &pb
			pkt.BlanksToFill = []string{
				"Read repoSnippets to confirm whether this key supports _PREVIOUS and/or _KEY_VERSION in code",
				"Replace any remaining REPLACE_* vars, then validate with obex_validate_playbook before saving",
			}
		default:
			pkt.BlanksToFill = []string{
				"Pick a matching starter from obex_list_providers (or tier=host-runbook for local SSH/GPG) and validate with obex_validate_playbook",
			}
		}
		out = append(out, pkt)
	}
	return out
}

func metaOr(m map[string]string, k, fallback string) string {
	if m != nil && strings.TrimSpace(m[k]) != "" {
		return strings.TrimSpace(m[k])
	}
	return fallback
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 {
			b.WriteByte('-')
		}
		if b.Len() >= 28 {
			break
		}
	}
	res := strings.Trim(b.String(), "-")
	if len(res) < 2 {
		return "item"
	}
	return res
}
