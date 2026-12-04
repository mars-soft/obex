package scanner

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

type repoRule struct {
	name      string
	purpose   string
	impact    string
	slot      string
	alg       string
	readiness inventory.Readiness
	connector string
	pattern   *regexp.Regexp
}

var defaultRepoRules = []repoRule{
	{
		name:      "ECDH / X25519 KEX",
		purpose:   "Classical ECDH/X25519 key exchange — migrate to X25519MLKEM768",
		impact:    "Replace classical ECDH and X25519 key exchange calls with hybrid ML-KEM (X25519MLKEM768).",
		slot:      "kex",
		alg:       "x25519",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+genpkey[^\n]*\bx25519\b|generateKeyPairSync\([^)]*['"]x25519['"]|createECDH\(|\becdh\.(P256|P384|P521|X25519)\b)`),
	},
	{
		name:      "RSA keygen",
		purpose:   "RSA key/cert generation command — switch to ML-DSA-65 or PQ-safe symmetric",
		impact:    "Update keygen commands in listed files.",
		slot:      "sign.tls",
		alg:       "rsa-2048",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+(genrsa|req[^\n]*rsa:\d+|genpkey[^\n]*\brsa\b)|generateKeyPairSync\([^)]*['"]rsa['"]|rsa\.GenerateKey\()`),
	},
	{
		name:      "ECC keygen (P-384/P-521)",
		purpose:   "Elliptic-curve P-384/P-521 keygen reference — migrate to ML-DSA-65 when supported",
		impact:    "Replace classical ECC keygen calls with ML-DSA-65 as ecosystem support lands.",
		slot:      "sign.tls",
		alg:       "ECDSA-P384",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+(ecparam|genpkey)[^\n]*(secp384r1|secp521r1|P-384|P-521)|generateKeyPairSync\([^)]*['"]ec['"][^\n]*(secp384r1|secp521r1|P-384|P-521))`),
	},
	{
		name:      "Ed25519 keygen",
		purpose:   "Ed25519/Ed448 keygen reference — migrate to ML-DSA-65 or CNSA 1.0 P-384 for TLS",
		impact:    "Replace Ed25519 keygen calls with ML-DSA-65 or CNSA 1.0 ECDSA P-384.",
		slot:      "sign.tls",
		alg:       "ed25519",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+genpkey[^\n]*\b(ed25519|ed448)\b|generateKeyPairSync\([^)]*['"](ed25519|ed448)['"])`),
	},
	{
		name:      "ECDSA P-256 keygen",
		purpose:   "ECDSA P-256 keygen reference — migrate to ML-DSA-65 or CNSA 1.0 ECDSA P-384",
		impact:    "Replace ECDSA P-256 keygen calls with ML-DSA-65 or CNSA 1.0 P-384.",
		slot:      "sign.tls",
		alg:       "ecdsa-p256",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+(ecparam|genpkey)[^\n]*(prime256v1|secp256r1|secp256k1|P-256)|generateKeyPairSync\([^)]*['"]ec['"][^\n]*(prime256v1|secp256r1|secp256k1|P-256))`),
	},
	{
		name:      "RS256 JWT",
		purpose:   "RSA JWT signing reference — switch to ML-DSA-65 or HS256",
		impact:    "Update JWT signing/verification algorithm in listed files.",
		slot:      "sign.software",
		alg:       "RS256",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(RS256|RS384|RS512|PS256|PS384|PS512|RSA-SHA256|RSASSA-PKCS1-v1_5)\b`),
	},
	{
		name:      "ECDSA P-256",
		purpose:   "ECDSA P-256 signing/curve reference — migrate to HS256, ML-DSA-65, or P-384",
		impact:    "Replace ECDSA P-256 usage in listed files with HS256, ML-DSA-65, or CNSA 1.0 P-384.",
		slot:      "sign.software",
		alg:       "ES256",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(ES256|elliptic\.P256|secp256k1|secp256r1|prime256v1|P256\.(Signing|KeyAgreement))\b|['"]P-256['"]`),
	},
	{
		name:      "ECDSA P-384/P-521",
		purpose:   "Elliptic-curve P-384/P-521 signing reference — migrate to ML-DSA-65 or HS256",
		impact:    "Update signing/verification algorithm in listed files to ML-DSA-65 or HS256.",
		slot:      "sign.software",
		alg:       "ES384",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(ES384|ES512|ecdsa\.GenerateKey|elliptic\.P384|elliptic\.P521|secp384r1|secp521r1)\b|['"]P-(384|521)['"]`),
	},
	{
		name:      "Ed25519 / EdDSA",
		purpose:   "Ed25519 signing reference — migrate to ML-DSA-65 or HS256",
		impact:    "Update signing/verification algorithm in listed files to ML-DSA-65 or HS256.",
		slot:      "sign.software",
		alg:       "EdDSA",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(EdDSA|ed25519\.GenerateKey|ed25519\.Sign)\b`),
	},
	{
		name:      "AES-CBC cipher",
		purpose:   "AES-CBC cipher without integrity check — switch to AES-256-GCM",
		impact:    "Migrate encryption/decryption code and re-encrypt stored blobs.",
		slot:      "aead",
		alg:       "aes-256-cbc",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(aes-256-cbc|aes-128-cbc|AES-CBC)\b`),
	},
	{
		name:      "Weak cipher (AES-128/ECB/DES/RC4)",
		purpose:   "Weak or 128-bit symmetric cipher — switch to 256-bit AES-256-GCM or XChaCha20-Poly1305",
		impact:    "Migrate encryption/decryption code to 256-bit AEAD and re-encrypt stored blobs.",
		slot:      "aead",
		alg:       "aes-128-gcm",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)\b(aes-128-gcm|aes-128-ctr|aes-128-ecb|aes-256-ecb|des-ede3|des-cbc|3des|rc4)\b|"crypto/(des|rc4)"`),
	},
	{
		name:      "Fernet cipher",
		purpose:   "128-bit Fernet encryption — migrate to 256-bit AES-GCM",
		impact:    "Migrate encryption code and re-encrypt stored values.",
		slot:      "aead",
		alg:       "fernet",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\bFernet\(`),
	},
	{
		name:      "Weak hash (MD5/SHA-1)",
		purpose:   "Weak MD5/SHA-1 hash primitive — switch to SHA-256, SHA-384, or BLAKE3",
		impact:    "Replace MD5/SHA-1 digest calls with SHA-256 or stronger.",
		slot:      "hash",
		alg:       "sha1",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(\b(md5\.New|md5\.Sum|sha1\.New|sha1\.Sum)\b|createHash\(['"](md5|sha1|sha-1)['"]\)|hashlib\.(md5|sha1)\(|"crypto/(md5|sha1)"|MessageDigest\.getInstance\(["'](MD5|SHA-1|SHA1)["']\)|\bInsecure\.(MD5|SHA1)\b)`),
	},
}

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
			strings.HasPrefix(lower, "test_") || strings.HasSuffix(lower, ".spec.ts") ||
			strings.HasSuffix(lower, ".spec.js") || strings.Contains(lower, "standin") ||
			strings.Contains(lower, "demo-data") || strings.Contains(lower, "demo_data") ||
			strings.HasSuffix(lower, "mock.ts") || strings.HasSuffix(lower, "fixture.ts") ||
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
		if obexSelf && (strings.HasPrefix(rel, "internal/scanner/") ||
			strings.HasPrefix(rel, "internal/profile/") ||
			strings.HasPrefix(rel, "internal/connectors/") ||
			strings.HasPrefix(rel, "internal/helpergen/") ||
			strings.HasPrefix(rel, "internal/tlsprobe/") ||
			strings.HasPrefix(rel, "internal/engine/") ||
			strings.HasPrefix(rel, "internal/webui/") ||
			strings.HasPrefix(rel, "pkg/keyring/") ||
			strings.HasPrefix(rel, "sdk/ts/") ||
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
	raw, err := os.ReadFile(fullPath)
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
		strings.Contains(s, "ecdsa.") ||
		strings.Contains(s, "ed25519.") ||
		strings.Contains(s, "elliptic.") ||
		strings.Contains(s, "secp256") ||
		strings.Contains(s, "secp384") ||
		strings.Contains(s, "secp521") ||
		strings.Contains(s, "prime256v1") ||
		strings.Contains(s, "ecparam") ||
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
