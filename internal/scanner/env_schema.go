package scanner

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/mars-soft/obex/internal/inventory"
)

type EnvConstraint struct {
	PreviousVar        string
	VersionVar         string
	PreviousVersionVar string
	MinLen             int
	VersionMaxLen      int
	SourceFile         string
}

type RepoDeployInfo struct {
	Platform string
	AppName  string
}

type RepoEnvProfile struct {
	RepoName    string
	RepoDir     string
	Constraints map[string]EnvConstraint
	Deploy      RepoDeployInfo
}

type CodeSnippet struct {
	File      string `json:"file"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
	Lines     string `json:"lines"`
}

var (
	envIdentRe           = regexp.MustCompile(`\b([A-Z][A-Z0-9]{1,}_[A-Z0-9_]{2,})\b`)
	flyAppNameRe         = regexp.MustCompile(`(?m)^\s*app\s*=\s*["']([^"']+)["']`)
	zodRegexMaxRe        = regexp.MustCompile(`\{0,(\d+)\}\$/`)
	zodMinRe             = regexp.MustCompile(`\.min\((\d+)\)`)
	snippetPEMBlockRe    = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	snippetSecretLitRe   = regexp.MustCompile(`(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AGE-SECRET-KEY(-PQ)?-1[A-Z0-9]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|dp\.(?:st|pt|ct|sa)\.[A-Za-z0-9._-]{16,}|dop_v1_[a-f0-9]{32,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|tskey-[a-z]+-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|ops_[A-Za-z0-9+/=]{24,})`)
	snippetAssignValRe   = regexp.MustCompile(`(?i)(\b[a-z0-9_]*(?:secret|token|key|password|passwd|pwd)[a-z0-9_]*\s*[:=]\s*)(["'])([^"']{12,})(["'])`)
	snippetUnquotedValRe = regexp.MustCompile(`(?i)(\b[a-z0-9_]*(?:secret|token|key|password|passwd|pwd)[a-z0-9_]*\s*[:=]\s*)([A-Za-z0-9_./+=-]{16,})`)
	snippetURLCredsRe    = regexp.MustCompile(`(://)([^:\s/@]+:[^@\s/]+)(@)`)
)

func ScanRepoEnvProfile(repoDir string) RepoEnvProfile {
	repoName := filepath.Base(repoDir)
	prof := RepoEnvProfile{
		RepoName:    repoName,
		RepoDir:     repoDir,
		Constraints: map[string]EnvConstraint{},
		Deploy:      detectRepoDeploy(repoDir),
	}

	seenVars := map[string]string{}
	recordVar := func(name, rel string) {
		if _, exists := seenVars[name]; !exists {
			seenVars[name] = rel
		}
	}

	versionMaxByCamel := map[string]int{}
	minLenByCamel := map[string]int{}

	_ = filepath.WalkDir(repoDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if path != repoDir && (strings.HasPrefix(name, ".") || skipDirs[name]) {
				return filepath.SkipDir
			}
			return nil
		}
		if isEnvSecretFile(name) {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil || info.Size() > 256*1024 {
			return nil
		}
		rel, _ := filepath.Rel(repoDir, path)
		if isEnvSchemaCandidate(name, rel) {
			scanEnvSchemaFile(path, rel, recordVar, versionMaxByCamel, minLenByCamel)
		}
		return nil
	})

	for varName, rel := range seenVars {
		if isNonKeySuffix(varName) {
			continue
		}
		c := EnvConstraint{SourceFile: repoName + "/" + rel}
		if _, ok := seenVars[varName+"_PREVIOUS"]; ok {
			c.PreviousVar = varName + "_PREVIOUS"
		}
		base := trimSecretSuffix(varName)
		if base != "" {
			if _, ok := seenVars[base+"_KEY_VERSION"]; ok {
				c.VersionVar = base + "_KEY_VERSION"
			} else if _, ok := seenVars[base+"_VERSION"]; ok {
				c.VersionVar = base + "_VERSION"
			}
			if c.VersionVar != "" {
				if _, ok := seenVars[c.VersionVar+"_PREVIOUS"]; ok {
					c.PreviousVersionVar = c.VersionVar + "_PREVIOUS"
				}
			}
		}
		camel := envToLowerKey(varName)
		if m := minLenByCamel[camel]; m > 0 {
			c.MinLen = m
		}
		if c.VersionVar != "" {
			if mx := versionMaxByCamel[envToLowerKey(c.VersionVar)]; mx > 0 {
				c.VersionMaxLen = mx
			}
		}
		if c.PreviousVar != "" || c.VersionVar != "" || c.MinLen > 0 || c.VersionMaxLen > 0 {
			prof.Constraints[varName] = c
		}
	}
	return prof
}

func EnrichAssetsWithEnvProfiles(assets []inventory.Asset, profiles map[string]RepoEnvProfile) {
	for i := range assets {
		a := &assets[i]
		if a.Metadata == nil {
			continue
		}
		envName := strings.ToUpper(strings.TrimSpace(a.Metadata["env"]))
		proj := strings.ToLower(strings.TrimSpace(a.Metadata["dopplerProject"]))
		if envName == "" || proj == "" {
			continue
		}
		prof, ok := profiles[proj]
		if !ok {
			continue
		}
		if prof.RepoName != "" {
			a.Metadata["repoName"] = prof.RepoName
		}
		if prof.Deploy.Platform != "" {
			a.Metadata["deployPlatform"] = prof.Deploy.Platform
			if prof.Deploy.AppName != "" {
				a.Metadata["deployApp"] = prof.Deploy.AppName
			}
		}
		c, hasConstraint := prof.Constraints[envName]
		if !hasConstraint {
			continue
		}
		if a.Metadata["previousEnv"] == "" && c.PreviousVar != "" {
			a.Metadata["previousEnv"] = c.PreviousVar
			a.Metadata["previousEnvSource"] = "repo-schema:" + c.SourceFile
		}
		if a.Metadata["versionEnv"] == "" && c.VersionVar != "" {
			a.Metadata["versionEnv"] = c.VersionVar
			if c.PreviousVersionVar != "" {
				a.Metadata["previousVersionEnv"] = c.PreviousVersionVar
			}
			a.Metadata["versionEnvSource"] = "repo-schema:" + c.SourceFile
		}
		if c.MinLen > 0 {
			a.Metadata["minSecretLen"] = strconv.Itoa(c.MinLen)
		}
		if c.VersionMaxLen > 0 {
			a.Metadata["versionMaxLen"] = strconv.Itoa(c.VersionMaxLen)
		}
		if a.Metadata["versionEnv"] != "" && a.Metadata["previousEnv"] != "" {
			a.Metadata["recommendedTemplate"] = "doppler-versioned-key-pair"
		} else if a.Metadata["previousEnv"] != "" && a.Metadata["recommendedTemplate"] == "" {
			a.Metadata["recommendedTemplate"] = "doppler-dual-key-pair"
		}
		if a.Connector == "doppler" && (a.Slot == "aead" || a.Slot == "mac") && a.Metadata["previousEnv"] != "" && a.Metadata["dopplerFormat"] != "keyring-json" {
			if a.Metadata["versionEnv"] != "" && a.Metadata["previousVersionEnv"] != "" {
				a.Metadata["dopplerFormat"] = "versioned-quad"
			} else {
				a.Metadata["dopplerFormat"] = "dual-key"
			}
			if a.Metadata["rotation"] == "guided" {
				a.Metadata["rotation"] = "auto"
				a.Readiness = inventory.ReadinessHotSwap
			}
			if a.Metadata["retirePolicy"] == "" {
				if a.Slot == "aead" {
					a.Metadata["retirePolicy"] = "reencrypt"
				} else {
					a.Metadata["retirePolicy"] = "ttl"
				}
			}
		}
	}
}

func detectRepoDeploy(repoDir string) RepoDeployInfo {
	flyCandidates := []string{filepath.Join(repoDir, "fly.toml")}
	if matches, err := filepath.Glob(filepath.Join(repoDir, "apps", "*", "fly.toml")); err == nil {
		flyCandidates = append(flyCandidates, matches...)
	}
	if matches, err := filepath.Glob(filepath.Join(repoDir, "deploy", "*", "fly.toml")); err == nil {
		flyCandidates = append(flyCandidates, matches...)
	}
	for _, p := range flyCandidates {
		if raw, err := readFileNoFollow(p, 64*1024); err == nil {
			app := ""
			if m := flyAppNameRe.FindSubmatch(raw); len(m) == 2 {
				app = strings.TrimSpace(string(m[1]))
			}
			return RepoDeployInfo{Platform: "fly", AppName: app}
		}
	}
	if _, err := lstatRegular(filepath.Join(repoDir, "vercel.json")); err == nil {
		return RepoDeployInfo{Platform: "vercel"}
	}
	if _, err := lstatRegular(filepath.Join(repoDir, "render.yaml")); err == nil {
		return RepoDeployInfo{Platform: "render"}
	}
	if _, err := lstatRegular(filepath.Join(repoDir, "wrangler.toml")); err == nil {
		return RepoDeployInfo{Platform: "cloudflare"}
	}
	return RepoDeployInfo{}
}

func lstatRegular(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return info, nil
}

func readFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	if _, err := lstatRegular(path); err != nil {
		return nil, err
	}
	f, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, os.ErrInvalid
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func redactPEMBlocksPreserveLines(s string) string {
	return snippetPEMBlockRe.ReplaceAllStringFunc(s, func(block string) string {
		n := strings.Count(block, "\n")
		if n == 0 {
			return "[REDACTED]"
		}
		parts := make([]string, n+1)
		for i := range parts {
			parts[i] = "[REDACTED]"
		}
		return strings.Join(parts, "\n")
	})
}

func redactSnippetSecrets(s string) string {
	out := redactPEMBlocksPreserveLines(s)
	out = snippetSecretLitRe.ReplaceAllString(out, "[REDACTED]")
	out = snippetURLCredsRe.ReplaceAllString(out, `${1}[REDACTED]${3}`)
	out = snippetAssignValRe.ReplaceAllString(out, `${1}${2}[REDACTED]${4}`)
	out = snippetUnquotedValRe.ReplaceAllString(out, `${1}[REDACTED]`)
	return out
}

func ResolveWorkspaceRepo(repoName string) string {
	want := strings.TrimSpace(repoName)
	if want == "" || strings.Contains(want, "/") || strings.Contains(want, "..") {
		return ""
	}
	for _, root := range DefaultWorkspaceRoots() {
		cand := filepath.Join(root, want)
		if info, err := os.Stat(filepath.Join(cand, ".git")); err == nil && (info.IsDir() || info.Mode().IsRegular()) {
			return cand
		}
	}
	return ""
}

func isEnvSecretFile(name string) bool {
	lower := strings.ToLower(name)
	if lower == ".env" || strings.HasPrefix(lower, ".env.local") || strings.HasPrefix(lower, ".env.prod") || strings.HasPrefix(lower, ".env.staging") {
		return true
	}
	return false
}

func isEnvSchemaCandidate(name, rel string) bool {
	lower := strings.ToLower(name)
	if lower == ".env.example" || lower == ".env.sample" || lower == ".env.template" || lower == "fleet-shape.json" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(name))
	if ext != ".ts" && ext != ".js" && ext != ".py" && ext != ".go" {
		return false
	}
	if strings.HasSuffix(lower, ".test.ts") || strings.HasSuffix(lower, ".spec.ts") || strings.HasSuffix(lower, "_test.go") || strings.HasSuffix(lower, ".d.ts") {
		return false
	}
	lrel := strings.ToLower(rel)
	return strings.Contains(lrel, "config") || strings.Contains(lrel, "env") || strings.Contains(lrel, "setting")
}

func scanEnvSchemaFile(path, rel string, recordVar func(string, string), versionMax, minLen map[string]int) {
	raw, err := readFileNoFollow(path, 256*1024)
	if err != nil {
		return
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	var window []string
	for sc.Scan() {
		line := sc.Text()
		for _, m := range envIdentRe.FindAllStringSubmatch(line, -1) {
			if len(m) == 2 {
				recordVar(m[1], rel)
			}
		}
		window = append(window, line)
		if len(window) > 5 {
			window = window[1:]
		}
		joined := strings.Join(window, " ")
		if m := zodRegexMaxRe.FindStringSubmatch(line); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				if field := extractLeadingField(joined); field != "" {
					versionMax[envToLowerKey(field)] = n + 1
				}
			}
		}
		if m := zodMinRe.FindStringSubmatch(line); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n >= 16 {
				if field := extractLeadingField(joined); field != "" {
					minLen[envToLowerKey(field)] = n
				}
			}
		}
	}
}

func extractLeadingField(snippet string) string {
	idx := strings.LastIndex(snippet, ":")
	if idx <= 0 {
		return ""
	}
	left := strings.TrimSpace(snippet[:idx])
	fields := strings.FieldsFunc(left, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_')
	})
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}

func trimSecretSuffix(upper string) string {
	for _, sfx := range []string{"_SECRET", "_KEY"} {
		if strings.HasSuffix(upper, sfx) {
			return strings.TrimSuffix(upper, sfx)
		}
	}
	return ""
}

func envToLowerKey(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
		}
	}
	return b.String()
}

func CollectEnvContext(repoDir, symbol string) []CodeSnippet {
	repoDir = strings.TrimSpace(repoDir)
	symbol = strings.TrimSpace(symbol)
	if repoDir == "" || symbol == "" {
		return nil
	}
	repoName := filepath.Base(repoDir)
	terms := []string{strings.ToUpper(symbol)}
	if base := trimSecretSuffix(strings.ToUpper(symbol)); base != "" {
		terms = append(terms, base)
	}
	camel := envToLowerKey(symbol)
	var snippets []CodeSnippet

	for _, deployFile := range []string{"fly.toml", "vercel.json", "render.yaml", "wrangler.toml"} {
		full := filepath.Join(repoDir, deployFile)
		if raw, err := readFileNoFollow(full, 8192); err == nil && len(raw) > 0 {
			lines := strings.Split(strings.TrimSpace(redactSnippetSecrets(string(raw))), "\n")
			if len(lines) > 20 {
				lines = lines[:20]
			}
			snippets = append(snippets, CodeSnippet{
				File: repoName + "/" + deployFile, StartLine: 1, EndLine: len(lines), Lines: strings.Join(lines, "\n"),
			})
		}
	}

	_ = filepath.WalkDir(repoDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if len(snippets) >= 6 {
			return filepath.SkipAll
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != repoDir && (strings.HasPrefix(name, ".") || skipDirs[name]) {
				return filepath.SkipDir
			}
			return nil
		}
		if isEnvSecretFile(name) {
			return nil
		}
		rel, _ := filepath.Rel(repoDir, path)
		if !isEnvSchemaCandidate(name, rel) {
			return nil
		}
		raw, rerr := readFileNoFollow(path, 256*1024)
		if rerr != nil {
			return nil
		}
		lines := strings.Split(redactPEMBlocksPreserveLines(string(raw)), "\n")
		for idx, ln := range lines {
			if len(snippets) >= 6 {
				return filepath.SkipAll
			}
			upperLine := strings.ToUpper(ln)
			matched := false
			for _, t := range terms {
				if strings.Contains(upperLine, t) {
					matched = true
					break
				}
			}
			if !matched && len(camel) >= 8 && strings.Contains(envToLowerKey(ln), camel) {
				matched = true
			}
			if !matched {
				continue
			}
			start := idx - 2
			if start < 0 {
				start = 0
			}
			end := idx + 8
			if end >= len(lines) {
				end = len(lines) - 1
			}
			snippets = append(snippets, CodeSnippet{
				File:      repoName + "/" + rel,
				StartLine: start + 1,
				EndLine:   end + 1,
				Lines:     redactSnippetSecrets(strings.Join(lines[start:end+1], "\n")),
			})
			break
		}
		return nil
	})
	return snippets
}
