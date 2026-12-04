package scanner

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

func hasAEADKeyField(raw []byte) bool {
	var envelope struct {
		Keys map[string]map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return false
	}
	for _, entry := range envelope.Keys {
		if _, ok := entry["key"]; ok {
			return true
		}
	}
	return false
}

func isKnownSigningAlg(alg string) bool {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "HS256", "HS384", "HS512", "EDDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ML-DSA-65", "ML-DSA-87":
		return true
	default:
		return false
	}
}

func keyringImpactText(isAEAD bool, policy string, grace time.Duration) string {
	switch policy {
	case keyring.RetirePolicyImmediate:
		if isAEAD {
			return "Stages new 256-bit AEAD key, verifies seal/open canary, promotes active key, and retires old key immediately."
		}
		return "Stages new signing key, verifies sign/verify canary, promotes active key, and retires old key immediately."
	case keyring.RetirePolicyReencrypt:
		if isAEAD {
			return "Stages new 256-bit AEAD key, verifies seal/open canary, promotes active key, and keeps previous key for decrypt-only until DB re-encryption sweep completes."
		}
		return "Stages new signing key, verifies sign/verify canary, promotes active key, and keeps previous key verify-only until explicitly confirmed."
	default:
		if isAEAD {
			return fmt.Sprintf("Stages new 256-bit AEAD key, verifies seal/open canary, promotes active key, and keeps previous key decrypt-only for %s (1x TTL grace).", grace)
		}
		return fmt.Sprintf("Stages new signing key, verifies sign/verify canary, promotes active key, and keeps previous key verify-only for %s (1x TTL grace).", grace)
	}
}

func scanKeyringFiles(repoName, absRoot string, now time.Time) []inventory.Asset {
	var paths []string
	_ = filepath.WalkDir(absRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") || skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		if lower == "obex-keyring.json" || strings.HasSuffix(lower, ".obex-keyring.json") {
			paths = append(paths, path)
		}
		return nil
	})
	sort.Strings(paths)

	var out []inventory.Asset
	for _, fullPath := range paths {
		raw, err := os.ReadFile(fullPath)
		if err != nil || len(raw) > 512*1024 {
			continue
		}
		rel, err := filepath.Rel(absRoot, fullPath)
		if err != nil {
			rel = filepath.Base(fullPath)
		}
		if kr, err := keyring.ParseAEADKeyring(raw); err == nil {
			active := kr.Keys[kr.Active]
			label := strings.TrimSuffix(filepath.Base(fullPath), ".obex-keyring.json")
			if label == "" || label == "obex-keyring.json" {
				label = "AEAD Keyring"
			}
			pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
			retCount, earliest := kr.RetiringSummary()
			meta := map[string]string{
				"repo":          repoName,
				"keyringFile":   fullPath,
				"absPath":       fullPath,
				"activeKid":     kr.Active,
				"retirePolicy":  pol,
				"graceSeconds":  fmt.Sprintf("%d", int64(grace.Seconds())),
				"retiringCount": fmt.Sprintf("%d", retCount),
				"source":        "keyring-scan",
				"kind":          "key",
				"issuer":        "Obex Keyring",
				"rotation":      "auto",
				"label":         label,
				"purpose":       fmt.Sprintf("Obex AEAD keyring (active key %s · policy %s)", kr.Active, pol),
				"usedBy":        repoName,
				"impact":        keyringImpactText(true, pol, grace),
				"tags":          fmt.Sprintf("project:%s,key,aead", strings.ToLower(repoName)),
			}
			if earliest != "" {
				meta["retireAfter"] = earliest
			}
			out = append(out, inventory.Asset{
				ID:            assetID("keyring-aead", repoName, rel),
				Name:          label,
				Scope:         "repo:" + repoName,
				Location:      repoName + "/" + rel,
				Slot:          "aead",
				CurrentAlg:    active.Alg,
				KeyID:         kr.Active,
				Readiness:     inventory.ReadinessHotSwap,
				Connector:     "keyring-file",
				Metadata:      meta,
				LastScannedAt: now,
			})
			continue
		}
		if hasAEADKeyField(raw) {
			continue
		}
		if kr, err := keyring.ParseSigningKeyring(raw); err == nil {
			active := kr.Keys[kr.Active]
			if !isKnownSigningAlg(active.Alg) {
				continue
			}
			label := strings.TrimSuffix(filepath.Base(fullPath), ".obex-keyring.json")
			if label == "" || label == "obex-keyring.json" {
				label = "Signing Keyring"
			}
			pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, false)
			retCount, earliest := kr.RetiringSummary()
			meta := map[string]string{
				"repo":          repoName,
				"keyringFile":   fullPath,
				"absPath":       fullPath,
				"activeKid":     kr.Active,
				"retirePolicy":  pol,
				"graceSeconds":  fmt.Sprintf("%d", int64(grace.Seconds())),
				"retiringCount": fmt.Sprintf("%d", retCount),
				"source":        "keyring-scan",
				"kind":          "key",
				"issuer":        "Obex Keyring",
				"rotation":      "auto",
				"label":         label,
				"purpose":       fmt.Sprintf("Obex signing keyring (active key %s · policy %s)", kr.Active, pol),
				"usedBy":        repoName,
				"impact":        keyringImpactText(false, pol, grace),
				"tags":          fmt.Sprintf("project:%s,key,signing", strings.ToLower(repoName)),
			}
			if earliest != "" {
				meta["retireAfter"] = earliest
			}
			out = append(out, inventory.Asset{
				ID:            assetID("keyring-sign", repoName, rel),
				Name:          label,
				Scope:         "repo:" + repoName,
				Location:      repoName + "/" + rel,
				Slot:          "sign.software",
				CurrentAlg:    active.Alg,
				KeyID:         kr.Active,
				Readiness:     inventory.ReadinessHotSwap,
				Connector:     "keyring-file",
				Metadata:      meta,
				LastScannedAt: now,
			})
		}
	}
	return out
}
