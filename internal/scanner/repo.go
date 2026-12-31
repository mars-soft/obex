package scanner

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, ".next": true, "dist": true,
	"build": true, "target": true, ".turbo": true, ".venv": true,
	"venv": true, "__pycache__": true, ".worktrees": true, "vendor": true,
	".gradle": true, ".cache": true, "coverage": true, "out": true,
	"public": true, "patches": true, "test-results": true, "e2e-screenshots": true,
	"e2e": true, "tests": true, "__tests__": true,
	"perf": true, "demo": true, "fixtures": true, "mocks": true,
	"testdata": true, "stories": true,
}

var scanExts = map[string]bool{
	".go": true, ".ts": true, ".tsx": true, ".js": true, ".jsx": true,
	".mjs": true, ".cjs": true, ".py": true, ".rs": true, ".sh": true,
	".bash": true, ".yml": true, ".yaml": true, ".toml": true, ".conf": true,
	".kt": true, ".swift": true,
}

type fileHit struct {
	display string
	abs     string
}

type ruleGroup struct {
	rule       repoRule
	vendorName string
	vendorDesc string
	hits       []fileHit
	seen       map[string]bool
}

func isObexModule(absRoot string) bool {
	raw, err := os.ReadFile(filepath.Join(absRoot, "go.mod"))
	return err == nil && strings.Contains(string(raw), "module github.com/mars-soft/obex")
}

func ScanRepo(root string) ([]inventory.Asset, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	repoName := filepath.Base(absRoot)
	obexSelf := isObexModule(absRoot)
	now := time.Now().UTC()
	groups := map[string]*ruleGroup{}

	err = filepath.WalkDir(absRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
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
		name := d.Name()
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".d.ts") ||
			strings.Contains(lower, ".test.") || strings.Contains(lower, "_test.") ||
			strings.Contains(lower, ".testing.") || strings.Contains(lower, ".testkit.") ||
			strings.HasSuffix(lower, "_tests.rs") ||
			strings.HasPrefix(lower, "test_") || strings.HasSuffix(lower, ".spec.ts") ||
			strings.HasSuffix(lower, ".spec.js") || strings.Contains(lower, "standin") ||
			strings.Contains(lower, "demo-data") || strings.Contains(lower, "demo_data") ||
			strings.HasSuffix(lower, "mock.ts") || strings.HasSuffix(lower, "fixture.ts") ||
			strings.HasSuffix(lower, "-fixture.sh") || strings.HasSuffix(lower, "_fixture.sh") ||
			strings.HasSuffix(lower, "test.kt") || strings.HasSuffix(lower, "tests.swift") ||
			name == "ci-local.sh" {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		if !scanExts[ext] && name != "Dockerfile" && name != "Caddyfile" {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 512*1024 {
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if obexSelf && (strings.HasPrefix(rel, "cmd/obex/") ||
			strings.HasPrefix(rel, "internal/scanner/") ||
			strings.HasPrefix(rel, "internal/profile/") ||
			strings.HasPrefix(rel, "internal/connectors/") ||
			strings.HasPrefix(rel, "internal/helpergen/") ||
			strings.HasPrefix(rel, "internal/playbook/") ||
			strings.HasPrefix(rel, "internal/tlsprobe/") ||
			strings.HasPrefix(rel, "internal/engine/") ||
			strings.HasPrefix(rel, "internal/webui/") ||
			strings.HasPrefix(rel, "pkg/keyring/") ||
			strings.HasPrefix(rel, "sdk/ts/") ||
			rel == "internal/remote/agent_prompt.go" ||
			rel == "internal/remote/tls.go" ||
			strings.HasSuffix(rel, "/ObexTheme.kt") ||
			strings.HasSuffix(rel, "/ObexTheme.swift") ||
			strings.HasSuffix(rel, "/InventoryModel.kt") ||
			strings.HasSuffix(rel, "/InventoryModel.swift")) {
			return nil
		}
		collectFileMatches(repoName, absRoot, rel, path, groups)
		return nil
	})
	if err != nil {
		return nil, err
	}

	var keys []string
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var assets []inventory.Asset
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.hits, func(i, j int) bool { return g.hits[i].display < g.hits[j].display })
		count := len(g.hits)
		noun := "file"
		if count != 1 {
			noun = "files"
		}
		label := fmt.Sprintf("%s · %d %s", g.rule.name, count, noun)
		if count == 1 {
			label = fmt.Sprintf("%s · %s", g.rule.name, filepath.Base(strings.Split(g.hits[0].display, ":")[0]))
		}
		if g.vendorName != "" {
			if count == 1 {
				label = fmt.Sprintf("%s (%s) · %s", g.vendorName, g.rule.alg, filepath.Base(strings.Split(g.hits[0].display, ":")[0]))
			} else {
				label = fmt.Sprintf("%s (%s) · %d %s", g.vendorName, g.rule.alg, count, noun)
			}
		}
		displays := make([]string, 0, count)
		absPaths := make([]string, 0, count)
		for _, h := range g.hits {
			displays = append(displays, h.display)
			absPaths = append(absPaths, h.abs)
		}
		readiness := g.rule.readiness
		connector := g.rule.connector
		rotation := "manual"
		purpose := g.rule.purpose
		impact := g.rule.impact
		tags := fmt.Sprintf("project:%s,code", strings.ToLower(repoName))
		id := assetID("repo-code", repoName, g.rule.slot, g.rule.alg)
		if g.vendorName != "" {
			readiness = inventory.ReadinessVendorLocked
			connector = "vendor-protocol"
			rotation = "vendor"
			purpose = g.vendorDesc
			impact = "External vendor controls this algorithm. Do not swap locally or third-party integration will break."
			tags = fmt.Sprintf("project:%s,code,vendor-locked", strings.ToLower(repoName))
			id = assetID("repo-vendor", repoName, g.vendorName, g.rule.slot, g.rule.alg)
		}
		meta := map[string]string{
			"repo":     repoName,
			"absPath":  g.hits[0].abs,
			"source":   "repo-scan",
			"kind":     "code",
			"issuer":   repoName,
			"rotation": rotation,
			"count":    fmt.Sprintf("%d", count),
			"files":    strings.Join(displays, "\n"),
			"absFiles": strings.Join(absPaths, "\n"),
			"label":    label,
			"purpose":  purpose,
			"usedBy":   repoName,
			"impact":   impact,
			"tags":     tags,
		}
		if g.vendorName != "" {
			meta["vendor"] = g.vendorName
			meta["issuer"] = g.vendorName
		}
		assets = append(assets, inventory.Asset{
			ID:            id,
			Name:          label,
			Scope:         "repo:" + repoName,
			Location:      g.hits[0].display,
			Slot:          g.rule.slot,
			CurrentAlg:    g.rule.alg,
			Readiness:     readiness,
			Connector:     connector,
			Metadata:      meta,
			LastScannedAt: now,
		})
	}
	assets = append(assets, scanKeyringFiles(repoName, absRoot, now)...)
	return assets, nil
}

func collectFileMatches(repoName, absRoot, rel, fullPath string, groups map[string]*ruleGroup) {
	raw, err := readFileNoFollow(fullPath, 512*1024)
	if err != nil {
		return
	}
	text := string(raw)
	if isObexManagedHelper(text) || !hasCryptoHint(text) {
		return
	}
	vm, isVendor := detectVendorProtocol(rel, text)
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if len(line) > 1024 || !hasCryptoHint(line) || isNonActionableCodeLine(line) {
			continue
		}
		for _, rule := range defaultRepoRules {
			if !rule.pattern.MatchString(line) {
				continue
			}
			applyVendor := isVendor && (rule.slot == "sign.software" || rule.slot == "sign.tls")
			key := rule.slot + "|" + rule.alg
			if applyVendor {
				key = "vendor|" + vm.name + "|" + rule.slot + "|" + rule.alg
			}
			g := groups[key]
			if g == nil {
				g = &ruleGroup{
					rule: rule,
					seen: map[string]bool{},
				}
				if applyVendor {
					g.vendorName = vm.name
					g.vendorDesc = vm.detail
				}
				groups[key] = g
			}
			if !g.seen[rel] {
				g.seen[rel] = true
				g.hits = append(g.hits, fileHit{
					display: fmt.Sprintf("%s/%s:%d", repoName, rel, lineNo),
					abs:     fmt.Sprintf("%s:%d", fullPath, lineNo),
				})
			}
			break
		}
	}
}

func isNonActionableCodeLine(line string) bool {
	t := strings.TrimSpace(line)
	if t == "" {
		return true
	}
	for _, pfx := range []string{"//", "/*", "*", "#", `"""`, `'''`, "console.", "logger."} {
		if strings.HasPrefix(t, pfx) {
			return true
		}
	}
	if strings.HasPrefix(t, "export type ") || strings.HasPrefix(t, "type ") ||
		strings.Contains(t, "algorithms?:") ||
		strings.Contains(t, `!== "RS256"`) || strings.Contains(t, `!== 'RS256'`) ||
		strings.Contains(t, `!= "RS256"`) || strings.Contains(t, `!= 'RS256'`) ||
		strings.Contains(t, `!== "ES256"`) || strings.Contains(t, `!== 'ES256'`) ||
		strings.Contains(t, `!= "ES256"`) || strings.Contains(t, `!= 'ES256'`) {
		return true
	}
	return false
}

func hasCryptoHint(s string) bool {
	return strings.Contains(s, "RS256") ||
		strings.Contains(s, "RS384") ||
		strings.Contains(s, "RS512") ||
		strings.Contains(s, "PS256") ||
		strings.Contains(s, "PS384") ||
		strings.Contains(s, "PS512") ||
		strings.Contains(s, "RSA") ||
		strings.Contains(s, "rsa") ||
		strings.Contains(s, "ES256") ||
		strings.Contains(s, "ES384") ||
		strings.Contains(s, "ES512") ||
		strings.Contains(s, "EdDSA") ||
		strings.Contains(s, "Ed25519") ||
		strings.Contains(s, "ed25519") ||
		strings.Contains(s, "ecdsa.") ||
		strings.Contains(s, "elliptic.") ||
		strings.Contains(s, "secp256") ||
		strings.Contains(s, "secp384") ||
		strings.Contains(s, "secp521") ||
		strings.Contains(s, "prime256v1") ||
		strings.Contains(s, "ecparam") ||
		strings.Contains(s, "dsaparam") ||
		strings.Contains(s, "crypto/dsa") ||
		strings.Contains(s, "dsa.") ||
		strings.Contains(s, "DSAWithSHA") ||
		strings.Contains(s, "ssh-dss") ||
		strings.Contains(s, "diffie-hellman-group") ||
		strings.Contains(s, "modp1024") ||
		strings.Contains(s, "modp1536") ||
		strings.Contains(s, "modp2048s2") ||
		strings.Contains(s, "rfc5114") ||
		strings.Contains(s, "RFC5114") ||
		strings.Contains(s, "dhgroup2") ||
		strings.Contains(s, "DHGroup2") ||
		strings.Contains(s, "ike=") ||
		strings.Contains(s, "ikev1") ||
		strings.Contains(s, "ikev2") ||
		strings.Contains(s, "IKEv1") ||
		strings.Contains(s, "IKEv2") ||
		strings.Contains(s, "oakley") ||
		strings.Contains(s, "Oakley") ||
		strings.Contains(s, "bls12") ||
		strings.Contains(s, "BLS12") ||
		strings.Contains(s, "bn254") ||
		strings.Contains(s, "BN254") ||
		strings.Contains(s, "bn256") ||
		strings.Contains(s, "BN256") ||
		strings.Contains(s, "alt_bn128") ||
		strings.Contains(s, "groth16") ||
		strings.Contains(s, "Groth16") ||
		strings.Contains(s, "ark-ec") ||
		strings.Contains(s, "ark_ec") ||
		strings.Contains(s, "blst") ||
		strings.Contains(s, "py_ecc") ||
		strings.Contains(s, "c-kzg") ||
		strings.Contains(s, "gnark") ||
		strings.Contains(s, "halo2") ||
		strings.Contains(s, "genpkey") ||
		strings.Contains(s, "generateKeyPairSync") ||
		strings.Contains(s, "createECDH") ||
		strings.Contains(s, "ecdh.") ||
		strings.Contains(s, "ECDH.") ||
		strings.Contains(s, "cbc") ||
		strings.Contains(s, "CBC") ||
		strings.Contains(s, "aes-128") ||
		strings.Contains(s, "AES-128") ||
		strings.Contains(s, "ecb") ||
		strings.Contains(s, "ECB") ||
		strings.Contains(s, "des-") ||
		strings.Contains(s, "DES-") ||
		strings.Contains(s, "3des") ||
		strings.Contains(s, "3DES") ||
		strings.Contains(s, "rc4") ||
		strings.Contains(s, "RC4") ||
		strings.Contains(s, "crypto/des") ||
		strings.Contains(s, "crypto/rc4") ||
		strings.Contains(s, "md5") ||
		strings.Contains(s, "MD5") ||
		strings.Contains(s, "sha1") ||
		strings.Contains(s, "SHA1") ||
		strings.Contains(s, "sha-1") ||
		strings.Contains(s, "SHA-1") ||
		strings.Contains(s, "P256.") ||
		strings.Contains(s, "P-256") ||
		strings.Contains(s, "P-384") ||
		strings.Contains(s, "P-521") ||
		strings.Contains(s, "Fernet")
}

func assetID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "::")))
	return parts[0] + "-" + hex.EncodeToString(h[:8])
}
