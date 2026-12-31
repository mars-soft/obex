package scanner

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

const (
	maxSSHDIncludeDepth = 4
	maxSSHDIncludeFiles = 32
	maxSSHDConfigBytes  = 512 * 1024
)

func scanSSHDKexPolicy(host string, now time.Time) []inventory.Asset {
	asset, ok := ParseSSHDConfigFile("/etc/ssh/sshd_config", host, now)
	if !ok {
		return nil
	}
	return []inventory.Asset{asset}
}

func ParseSSHDConfigFile(mainPath, host string, now time.Time) (inventory.Asset, bool) {
	visited := map[string]bool{}
	filesRead := 0
	foundAny := false
	kexExpr, foundKex := resolveSSHDKexFromFile(mainPath, filepath.Dir(mainPath), 0, &filesRead, &foundAny, visited)
	if !foundAny {
		return inventory.Asset{}, false
	}
	return buildSSHDKexAsset(kexExpr, foundKex, host, now), true
}

func resolveSSHDKexFromFile(path, baseDir string, depth int, filesRead *int, foundAny *bool, visited map[string]bool) (string, bool) {
	if depth > maxSSHDIncludeDepth || *filesRead >= maxSSHDIncludeFiles {
		return "", false
	}
	clean := filepath.Clean(path)
	if visited[clean] {
		return "", false
	}
	raw, err := readFileNoFollow(clean, maxSSHDConfigBytes)
	if err != nil {
		return "", false
	}
	visited[clean] = true
	*filesRead++
	*foundAny = true

	inConditionalMatch := false
	for _, line := range strings.Split(string(raw), "\n") {
		key, val, ok := parseSSHDDirective(line)
		if !ok {
			continue
		}
		if strings.EqualFold(key, "Match") {
			inConditionalMatch = !strings.EqualFold(strings.TrimSpace(val), "all")
			continue
		}
		if inConditionalMatch {
			continue
		}
		if strings.EqualFold(key, "Include") {
			for _, pattern := range strings.Fields(val) {
				if !filepath.IsAbs(pattern) {
					pattern = filepath.Join(baseDir, pattern)
				}
				matches, err := filepath.Glob(pattern)
				if err != nil {
					continue
				}
				sort.Strings(matches)
				for _, inc := range matches {
					if expr, found := resolveSSHDKexFromFile(inc, baseDir, depth+1, filesRead, foundAny, visited); found {
						return expr, true
					}
				}
			}
			continue
		}
		if strings.EqualFold(key, "KexAlgorithms") {
			return val, true
		}
	}
	return "", false
}

func ParseSSHDKexConfig(raw, host string, now time.Time) (inventory.Asset, bool) {
	inConditionalMatch := false
	for _, line := range strings.Split(raw, "\n") {
		key, val, ok := parseSSHDDirective(line)
		if !ok {
			continue
		}
		if strings.EqualFold(key, "Match") {
			inConditionalMatch = !strings.EqualFold(strings.TrimSpace(val), "all")
			continue
		}
		if inConditionalMatch {
			continue
		}
		if strings.EqualFold(key, "KexAlgorithms") {
			return buildSSHDKexAsset(val, true, host, now), true
		}
	}
	return buildSSHDKexAsset("", false, host, now), true
}

func parseSSHDDirective(line string) (string, string, bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return "", "", false
	}
	sep := strings.IndexAny(t, " \t=")
	if sep <= 0 {
		return "", "", false
	}
	key := t[:sep]
	rest := strings.TrimSpace(t[sep:])
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimSpace(rest[1:])
	}
	if rest == "" {
		return "", "", false
	}
	return key, rest, true
}

func isDeprecatedSSHDKex(low string) bool {
	return strings.Contains(low, "diffie-hellman-group1-") ||
		strings.Contains(low, "diffie-hellman-group14-sha1") ||
		strings.Contains(low, "group-exchange-sha1")
}

func buildSSHDKexAsset(kexExpr string, found bool, host string, now time.Time) inventory.Asset {
	canon := canonicalHost(host)
	alg := "ecdh-p256"
	purpose := "sshd KexAlgorithms is unpinned (allows classical ECDH/DH fallback)"

	if found {
		expr := strings.TrimSpace(kexExpr)
		if strings.HasPrefix(expr, "-") {
			alg = "ecdh-p256"
			purpose = "sshd KexAlgorithms only removes entries (classical defaults remain active): " + expr
		} else if strings.HasPrefix(expr, "+") || strings.HasPrefix(expr, "^") {
			hasDeprecatedDH := false
			for _, item := range strings.Split(strings.TrimSpace(expr[1:]), ",") {
				if isDeprecatedSSHDKex(strings.ToLower(strings.TrimSpace(item))) {
					hasDeprecatedDH = true
					break
				}
			}
			if hasDeprecatedDH {
				alg = "dh-deprecated"
				purpose = "sshd KexAlgorithms adds deprecated Diffie-Hellman group: " + expr
			} else {
				alg = "ecdh-p256"
				purpose = "sshd KexAlgorithms extends defaults (classical fallback remains active): " + expr
			}
		} else {
			hasDeprecatedDH := false
			hasClassical := false
			firstPQ := ""
			for _, item := range strings.Split(expr, ",") {
				item = strings.TrimSpace(item)
				low := strings.ToLower(item)
				if low == "" {
					continue
				}
				if isDeprecatedSSHDKex(low) {
					hasDeprecatedDH = true
				} else if strings.HasPrefix(low, "mlkem") || strings.HasPrefix(low, "sntrup761") {
					if firstPQ == "" {
						firstPQ = item
					}
				} else {
					hasClassical = true
				}
			}
			switch {
			case hasDeprecatedDH:
				alg = "dh-deprecated"
				purpose = "sshd KexAlgorithms allows deprecated Diffie-Hellman group: " + expr
			case !hasClassical && firstPQ != "":
				alg = firstPQ
				purpose = "sshd KexAlgorithms pinned to PQ-hybrid: " + expr
			default:
				alg = "ecdh-p256"
				purpose = "sshd KexAlgorithms permits classical fallback: " + expr
			}
		}
	}

	return inventory.Asset{
		ID:         assetID("sshd-kex", canon),
		Name:       "SSH incoming · KEX policy",
		Scope:      "host:" + canon,
		Location:   "/etc/ssh/sshd_config",
		Slot:       "kex",
		CurrentAlg: alg,
		Readiness:  inventory.ReadinessNeedsRefactor,
		Connector:  "host-ssh",
		Metadata: map[string]string{
			"host":     host,
			"absPath":  "/etc/ssh/sshd_config",
			"kind":     "setting",
			"issuer":   "OpenSSH",
			"rotation": "guided",
			"label":    "SSH incoming · KEX policy",
			"purpose":  purpose,
			"usedBy":   "sshd",
			"impact":   "Pin KexAlgorithms to mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com in /etc/ssh/sshd_config.d/10-pqc-kex.conf and reload sshd.",
			"tags":     fmt.Sprintf("machine:%s,ssh,kex", canon),
		},
		LastScannedAt: now,
	}
}
