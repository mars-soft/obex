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
	case "HS256", "HS384", "HS512", "EDDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		return true
	default:
		return false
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
			out = append(out, inventory.Asset{
				ID:         assetID("keyring-aead", repoName, rel),
				Name:       label,
				Scope:      "repo:" + repoName,
				Location:   repoName + "/" + rel,
				Slot:       "aead",
				CurrentAlg: active.Alg,
				Readiness:  inventory.ReadinessHotSwap,
				Connector:  "keyring-file",
				Metadata: map[string]string{
					"repo":        repoName,
					"keyringFile": fullPath,
					"absPath":     fullPath,
					"activeKid":   kr.Active,
					"source":      "keyring-scan",
					"kind":        "key",
					"issuer":      "Obex Keyring",
					"rotation":    "auto",
					"label":       label,
					"purpose":     fmt.Sprintf("Obex AEAD keyring (active key %s)", kr.Active),
					"usedBy":      repoName,
					"impact":      "Stages new 256-bit AEAD key, verifies seal/open canary, promotes active key, and retires old key.",
					"tags":        fmt.Sprintf("project:%s,key,aead", strings.ToLower(repoName)),
				},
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
			out = append(out, inventory.Asset{
				ID:         assetID("keyring-sign", repoName, rel),
				Name:       label,
				Scope:      "repo:" + repoName,
				Location:   repoName + "/" + rel,
				Slot:       "sign.software",
				CurrentAlg: active.Alg,
				Readiness:  inventory.ReadinessHotSwap,
				Connector:  "keyring-file",
				Metadata: map[string]string{
					"repo":        repoName,
					"keyringFile": fullPath,
					"absPath":     fullPath,
					"activeKid":   kr.Active,
					"source":      "keyring-scan",
					"kind":        "key",
					"issuer":      "Obex Keyring",
					"rotation":    "auto",
					"label":       label,
					"purpose":     fmt.Sprintf("Obex signing keyring (active key %s)", kr.Active),
					"usedBy":      repoName,
					"impact":      "Stages new signing key, verifies sign/verify canary, promotes active key, and retires old key.",
					"tags":        fmt.Sprintf("project:%s,key,signing", strings.ToLower(repoName)),
				},
				LastScannedAt: now,
			})
		}
	}
	return out
}
