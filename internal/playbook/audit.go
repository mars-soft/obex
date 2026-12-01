package playbook

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/mars-soft/obex/internal/inventory"
)

type ValidationReport struct {
	Valid           bool     `json:"valid"`
	Errors          []string `json:"errors,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	CanonicalSHA256 string   `json:"canonicalSha256,omitempty"`
}

type CoverageGap struct {
	AssetID             string `json:"assetId"`
	Name                string `json:"name"`
	Issuer              string `json:"issuer"`
	Reason              string `json:"reason"`
	RecommendedTemplate string `json:"recommendedTemplate,omitempty"`
}

type CoverageReport struct {
	TotalPlaybooks int           `json:"totalPlaybooks"`
	ArmedPlaybooks int           `json:"armedPlaybooks"`
	CoveredAssets  int           `json:"coveredAssets"`
	Warnings       []string      `json:"warnings,omitempty"`
	Gaps           []CoverageGap `json:"gaps,omitempty"`
}

type ScaffoldResult struct {
	Playbooks []Playbook    `json:"playbooks"`
	Warnings  []string      `json:"warnings,omitempty"`
	Gaps      []CoverageGap `json:"gaps,omitempty"`
}

func ValidateWithInventory(pb Playbook, assets []inventory.Asset) ValidationReport {
	errs := Validate(pb)
	var warns []string

	byDopplerKey := map[string]inventory.Asset{}
	for _, a := range assets {
		if a.Metadata == nil {
			continue
		}
		proj := strings.ToLower(strings.TrimSpace(a.Metadata["dopplerProject"]))
		env := strings.ToUpper(strings.TrimSpace(a.Metadata["env"]))
		if proj != "" && env != "" {
			byDopplerKey[proj+"/"+env] = a
		}
	}

	stepByID := map[string]Step{}
	for _, st := range pb.Steps {
		stepByID[st.ID] = st
	}

	writesRuntimeSecret := false
	restartsApp := false
	for _, st := range pb.Steps {
		if st.Provider == "fly" || st.Provider == "vercel" || st.Provider == "render" || st.Provider == "railway" {
			if strings.Contains(strings.ToLower(st.URL), "restart") || strings.Contains(strings.ToLower(st.URL), "deploy") {
				restartsApp = true
			}
		}
		if st.Provider == "doppler" && strings.EqualFold(st.Method, "POST") && strings.Contains(st.URL, "/secrets") {
			writesRuntimeSecret = true
			proj := strings.ToLower(strings.TrimSpace(pb.Vars["project"]))
			secName := strings.ToUpper(strings.TrimSpace(pb.Vars["secret_name"]))
			bodyUpper := strings.ToUpper(st.Body)

			if asset, ok := byDopplerKey[proj+"/"+secName]; ok {
				m := asset.Metadata
				prevEnv := strings.ToUpper(strings.TrimSpace(m["previousEnv"]))
				verEnv := strings.ToUpper(strings.TrimSpace(m["versionEnv"]))
				prevVerEnv := strings.ToUpper(strings.TrimSpace(m["previousVersionEnv"]))

				if prevEnv != "" && !bodyMentionsVar(bodyUpper, prevEnv, pb.Vars["previous_secret_name"]) {
					errs = append(errs, fmt.Sprintf("secret %s has companion %s slot (%s); shift current secret into %s before overwriting to prevent outage", secName, prevEnv, sourceHint(m["previousEnvSource"]), prevEnv))
				}
				if verEnv != "" && !bodyMentionsVar(bodyUpper, verEnv, pb.Vars["version_name"]) {
					errs = append(errs, fmt.Sprintf("secret %s is version-tagged with %s (%s); use doppler-versioned-key-pair and rotate %s/%s atomically so existing ciphertext remains decryptable", secName, verEnv, sourceHint(m["versionEnvSource"]), verEnv, prevVerEnv))
				}
				if maxLen, err := strconv.Atoi(m["versionMaxLen"]); err == nil && maxLen > 0 {
					checkVersionGenLength(st.Body, stepByID, maxLen, &errs)
				}
				if minLen, err := strconv.Atoi(m["minSecretLen"]); err == nil && minLen > 0 {
					checkSecretGenLength(st.Body, stepByID, minLen, &errs)
				}
				if verEnv == "" && looksVersionSensitiveEncryption(secName) {
					warns = append(warns, fmt.Sprintf("encryption secret %s rotates without a KEY_VERSION var; verify repo config does not version-tag ciphertext", secName))
				}
				if m["deployPlatform"] != "" {
					warns = append(warns, fmt.Sprintf("secret %s belongs to %s (%s %s); confirm app reloads Doppler secrets or pair with a restart playbook", secName, proj, m["deployPlatform"], m["deployApp"]))
				}
			} else if looksVersionSensitiveEncryption(secName) && pb.Vars["version_name"] == "" {
				warns = append(warns, fmt.Sprintf("encryption secret %s has no version_name in vars; confirm repo does not require a companion KEY_VERSION var", secName))
			}

			if pb.Vars["version_name"] != "" {
				checkVersionGenLength(st.Body, stepByID, 16, &errs)
			}
		}
	}

	if writesRuntimeSecret && !restartsApp && len(warns) == 0 {
		warns = append(warns, "playbook updates runtime secrets without a restart/redeploy step; ensure services pick up rotated values")
	}

	sha, _ := pb.CanonicalSHA256()
	return ValidationReport{
		Valid:           len(errs) == 0,
		Errors:          errs,
		Warnings:        warns,
		CanonicalSHA256: sha,
	}
}

func ScaffoldFromInventory(assets []inventory.Asset) ScaffoldResult {
	var out ScaffoldResult
	seenIDs := map[string]bool{}
	add := func(pb Playbook) {
		if seenIDs[pb.ID] {
			out.Warnings = append(out.Warnings, fmt.Sprintf("scaffold ID collision on %q; rename or author the duplicate target explicitly", pb.ID))
			return
		}
		rep := ValidateWithInventory(pb, assets)
		if !rep.Valid {
			out.Warnings = append(out.Warnings, fmt.Sprintf("skipped scaffold %s: %s", pb.ID, strings.Join(rep.Errors, "; ")))
			return
		}
		seenIDs[pb.ID] = true
		out.Playbooks = append(out.Playbooks, pb)
		for _, w := range rep.Warnings {
			out.Warnings = append(out.Warnings, fmt.Sprintf("[%s] %s", pb.ID, w))
		}
	}

	for _, a := range assets {
		m := a.Metadata
		if m == nil {
			continue
		}
		switch {
		case m["dopplerProject"] != "" && m["env"] != "" && m["previousEnv"] != "":
			proj := m["dopplerProject"]
			cfg := m["dopplerConfig"]
			if cfg == "" {
				cfg = "prd"
			}
			env := m["env"]
			trimmedEnv := strings.TrimPrefix(strings.ToUpper(env), strings.ToUpper(proj)+"_")
			id := safeSlug("rotate-" + proj + "-" + shortEnvSlug(trimmedEnv))
			if m["versionEnv"] != "" && m["previousVersionEnv"] != "" {
				if pb, err := BuildStarterPlaybook("doppler-versioned-key-pair", map[string]string{
					"id":                    id,
					"name":                  fmt.Sprintf("Rotate %s (%s/%s)", env, proj, cfg),
					"project":               proj,
					"config":                cfg,
					"secret_name":           env,
					"previous_secret_name":  m["previousEnv"],
					"version_name":          m["versionEnv"],
					"previous_version_name": m["previousVersionEnv"],
				}); err == nil {
					add(pb)
				}
			} else {
				if pb, err := BuildStarterPlaybook("doppler-dual-key-pair", map[string]string{
					"id":                   id,
					"name":                 fmt.Sprintf("Rotate %s (%s/%s)", env, proj, cfg),
					"project":              proj,
					"config":               cfg,
					"secret_name":          env,
					"previous_secret_name": m["previousEnv"],
				}); err == nil {
					add(pb)
				}
			}

		case m["tailscaleDeviceId"] != "":
			slug := safeSlug("yeet-ts-" + strings.TrimPrefix(a.Scope, "host:"))
			if pb, err := BuildStarterPlaybook("tailscale-yeet-device", map[string]string{
				"id":        slug,
				"name":      "Yeet " + strings.TrimPrefix(a.Name, "Tailscale node · ") + " from Tailnet",
				"device_id": m["tailscaleDeviceId"],
			}); err == nil {
				add(pb)
			}

		case m["hcloudServerIds"] != "":
			for _, pair := range strings.Split(m["hcloudServerIds"], ",") {
				name, sid, ok := strings.Cut(strings.TrimSpace(pair), ":")
				if !ok || name == "" || sid == "" {
					continue
				}
				slug := safeSlug("isolate-vps-" + name)
				if pb, err := BuildStarterPlaybook("hetzner-isolate-vps", map[string]string{
					"id":        slug,
					"name":      "Power off " + name + " VPS",
					"server_id": sid,
				}); err == nil {
					add(pb)
				}
			}

		case m["githubKeyId"] != "":
			slug := safeSlug("kill-gh-ssh-" + m["githubKeyId"])
			if pb, err := BuildStarterPlaybook("github-kill-ssh-key", map[string]string{
				"id":     slug,
				"name":   "Delete GitHub SSH key · " + m["title"],
				"key_id": m["githubKeyId"],
			}); err == nil {
				add(pb)
			}

		case m["issuer"] == "Apple" || m["issuer"] == "Android":
			prov := "apple"
			portal := "https://developer.apple.com/account/resources/authkeys/list"
			if m["issuer"] == "Android" {
				prov = "google-play"
				portal = "https://play.google.com/console/"
			}
			slug := safeSlug("portal-" + prov + "-" + shortEnvSlug(a.Name))
			if pb, err := BuildStarterPlaybook("portal-locked-checklist", map[string]string{
				"id":         slug,
				"name":       a.Name + " (portal)",
				"provider":   prov,
				"portal_url": portal,
				"step_name":  "Rotate " + a.Name + " in vendor portal",
			}); err == nil {
				add(pb)
			}

		case m["kind"] == "key":
			out.Gaps = append(out.Gaps, CoverageGap{
				AssetID:             a.ID,
				Name:                a.Name,
				Issuer:              m["issuer"],
				Reason:              "Needs repo/provider-specific lookup (single-slot secret, GCP SA key ID, or host SSH/GPG)",
				RecommendedTemplate: m["recommendedTemplate"],
			})
		}
	}

	sort.Slice(out.Playbooks, func(i, j int) bool {
		if out.Playbooks[i].Order != out.Playbooks[j].Order {
			return out.Playbooks[i].Order < out.Playbooks[j].Order
		}
		return out.Playbooks[i].ID < out.Playbooks[j].ID
	})
	return out
}

func AuditCoverage(playbooks []Playbook, assets []inventory.Asset) CoverageReport {
	rep := CoverageReport{TotalPlaybooks: len(playbooks)}
	coveredTokens := map[string]bool{}
	for _, pb := range playbooks {
		v := ValidateWithInventory(pb, assets)
		for _, e := range v.Errors {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("[%s] ERROR: %s", pb.ID, e))
		}
		for _, w := range v.Warnings {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("[%s] %s", pb.ID, w))
		}
		if !pb.IsApproved() || !v.Valid {
			continue
		}
		rep.ArmedPlaybooks++
		for _, val := range pb.Vars {
			if val != "" {
				coveredTokens[strings.ToUpper(val)] = true
			}
		}
		for _, st := range pb.Steps {
			if st.Action == ActionPortalChecklist && st.Provider != "" {
				coveredTokens["PORTAL:"+strings.ToUpper(st.Provider)] = true
			}
		}
	}

	for _, a := range assets {
		m := a.Metadata
		if m == nil || m["kind"] == "code" {
			continue
		}
		covered := false
		if env := strings.ToUpper(m["env"]); env != "" && coveredTokens[env] {
			covered = true
		}
		if tsID := strings.ToUpper(m["tailscaleDeviceId"]); tsID != "" && coveredTokens[tsID] {
			covered = true
		}
		if ghID := strings.ToUpper(m["githubKeyId"]); ghID != "" && coveredTokens[ghID] {
			covered = true
		}
		if m["hcloudServerIds"] != "" {
			for _, pair := range strings.Split(m["hcloudServerIds"], ",") {
				if _, sid, ok := strings.Cut(pair, ":"); ok && coveredTokens[strings.ToUpper(sid)] {
					covered = true
				}
			}
		}
		if m["issuer"] == "Apple" && coveredTokens["PORTAL:APPLE"] {
			covered = true
		}
		if m["issuer"] == "Android" && coveredTokens["PORTAL:GOOGLE-PLAY"] {
			covered = true
		}
		if covered {
			rep.CoveredAssets++
		} else if m["kind"] == "key" || m["tailscaleDeviceId"] != "" {
			rep.Gaps = append(rep.Gaps, CoverageGap{
				AssetID:             a.ID,
				Name:                a.Name,
				Issuer:              m["issuer"],
				Reason:              "No saved break-glass playbook covers this target yet",
				RecommendedTemplate: m["recommendedTemplate"],
			})
		}
	}
	return rep
}

func bodyMentionsVar(bodyUpper, wantEnv, varValue string) bool {
	if strings.EqualFold(strings.TrimSpace(varValue), wantEnv) {
		return true
	}
	return strings.Contains(bodyUpper, wantEnv)
}

func sourceHint(src string) string {
	if src == "" {
		return "observed in Doppler"
	}
	return src
}

func looksVersionSensitiveEncryption(upper string) bool {
	return strings.Contains(upper, "ENCRYPTION") || strings.Contains(upper, "CIPHER") || strings.Contains(upper, "SEAL")
}

func checkVersionGenLength(body string, stepByID map[string]Step, maxLen int, errs *[]string) {
	if !strings.Contains(body, "version_name") {
		return
	}
	for _, ref := range collectRefs("", body, "", "", nil, nil) {
		if !strings.HasPrefix(ref, "outputs.") || !strings.HasSuffix(ref, ".value") {
			continue
		}
		sid := strings.TrimSuffix(strings.TrimPrefix(ref, "outputs."), ".value")
		st, ok := stepByID[sid]
		if !ok || st.Action != ActionGenerateSecret || st.Generate == nil {
			continue
		}
		if strings.Contains(strings.ToLower(sid), "ver") || strings.EqualFold(st.Generate.Kind, "version-tag") {
			outLen := encodedSecretLen(st.Generate)
			if outLen > maxLen {
				*errs = append(*errs, fmt.Sprintf("version generator step %q outputs %d chars, exceeding max length %d (use kind=version-tag, bytes=4, prefix=v-)", sid, outLen, maxLen))
			}
		}
	}
}

func checkSecretGenLength(body string, stepByID map[string]Step, minLen int, errs *[]string) {
	for _, ref := range collectRefs("", body, "", "", nil, nil) {
		if !strings.HasPrefix(ref, "outputs.") || !strings.HasSuffix(ref, ".value") {
			continue
		}
		sid := strings.TrimSuffix(strings.TrimPrefix(ref, "outputs."), ".value")
		st, ok := stepByID[sid]
		if !ok || st.Action != ActionGenerateSecret || st.Generate == nil || strings.EqualFold(st.Generate.Kind, "version-tag") {
			continue
		}
		outLen := encodedSecretLen(st.Generate)
		if outLen < minLen {
			*errs = append(*errs, fmt.Sprintf("secret generator step %q outputs %d chars, below repo min length %d", sid, outLen, minLen))
		}
	}
}

func encodedSecretLen(spec *GenerateSpec) int {
	if spec == nil {
		return 0
	}
	switch strings.ToLower(spec.Encoding) {
	case "base64url":
		return len(spec.Prefix) + (spec.Bytes*4+2)/3
	case "base64":
		return len(spec.Prefix) + ((spec.Bytes+2)/3)*4
	default:
		return len(spec.Prefix) + spec.Bytes*2
	}
}

func safeSlug(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	res := strings.Trim(b.String(), "-")
	if len(res) < 2 {
		return "pb-item"
	}
	return res
}

func shortEnvSlug(name string) string {
	s := strings.ToLower(name)
	for _, drop := range []string{"_encryption_secret", "_signing_key", "_secret", "_key", "apple ", "android "} {
		s = strings.ReplaceAll(s, drop, "")
	}
	return safeSlug(s)
}
