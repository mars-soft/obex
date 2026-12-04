package helpergen

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mars-soft/obex/pkg/keyring"
)

type Options struct {
	Lang         string
	Dir          string
	Name         string
	EnvVar       string
	Alg          string
	PackageName  string
	RetirePolicy string
	TTL          time.Duration
	WithKeyring  bool
	Force        bool
}

type Result struct {
	HelperPath   string `json:"helperPath"`
	KeyringPath  string `json:"keyringPath,omitempty"`
	Lang         string `json:"lang"`
	EnvVar       string `json:"envVar"`
	Alg          string `json:"alg,omitempty"`
	RetirePolicy string `json:"retirePolicy,omitempty"`
	GraceSeconds int64  `json:"graceSeconds,omitempty"`
}

func Generate(opts Options) (Result, error) {
	lang := normalizeLang(opts.Lang)
	if lang == "" {
		return Result{}, fmt.Errorf("obex: unsupported --lang %q (use ts, go, or py)", opts.Lang)
	}
	dir := strings.TrimSpace(opts.Dir)
	if dir == "" {
		dir = "."
	}
	name := sanitizeName(opts.Name)
	if name == "" {
		name = "app-crypto"
	}
	envVar := strings.TrimSpace(opts.EnvVar)
	if envVar == "" {
		envVar = "OBEX_KEYRING_JSON"
	}
	pkgName := sanitizePkg(opts.PackageName)
	if pkgName == "" {
		pkgName = "obexcrypto"
	}
	alg := strings.TrimSpace(opts.Alg)
	if alg == "" {
		alg = keyring.AlgEdDSA
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Result{}, err
	}

	var fileName, content string
	switch lang {
	case "ts":
		fileName = "obex-crypto.ts"
		content = renderTSHelper(envVar, name+".obex-keyring.json")
	case "go":
		fileName = "obex_crypto.go"
		content = renderGoHelper(pkgName, envVar, name+".obex-keyring.json")
	case "py":
		fileName = "obex_crypto.py"
		content = renderPyHelper(envVar, name+".obex-keyring.json")
	}

	helperPath := filepath.Join(dir, fileName)
	if !opts.Force {
		if _, err := os.Stat(helperPath); err == nil {
			return Result{}, fmt.Errorf("obex: %s already exists (pass --force to overwrite)", helperPath)
		}
	}

	var krPath string
	var krRaw []byte
	var resolvedAlg string
	var resolvedPolicy string
	var resolvedGrace int64
	if opts.WithKeyring {
		krPath = filepath.Join(dir, name+".obex-keyring.json")
		if !opts.Force {
			if _, err := os.Stat(krPath); err == nil {
				return Result{}, fmt.Errorf("obex: %s already exists (pass --force to overwrite)", krPath)
			}
		}
		var err error
		krRaw, resolvedAlg, resolvedPolicy, resolvedGrace, err = buildStarterKeyring(alg, opts.RetirePolicy, opts.TTL)
		if err != nil {
			return Result{}, err
		}
	}

	if err := os.WriteFile(helperPath, []byte(content), 0o644); err != nil {
		return Result{}, err
	}

	res := Result{
		HelperPath: helperPath,
		Lang:       lang,
		EnvVar:     envVar,
	}
	if opts.WithKeyring {
		if err := os.WriteFile(krPath, krRaw, 0o600); err != nil {
			return Result{}, err
		}
		if err := os.Chmod(krPath, 0o600); err != nil {
			return Result{}, err
		}
		res.KeyringPath = krPath
		res.Alg = resolvedAlg
		res.RetirePolicy = resolvedPolicy
		res.GraceSeconds = resolvedGrace
	}
	return res, nil
}

func normalizeRetirePolicy(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "", keyring.RetirePolicyTTL, keyring.RetirePolicyReencrypt, keyring.RetirePolicyImmediate:
		return p, nil
	default:
		return "", fmt.Errorf("obex: unsupported --retire-policy %q (use ttl, reencrypt, or immediate)", raw)
	}
}

func buildStarterKeyring(alg, rawPolicy string, ttl time.Duration) ([]byte, string, string, int64, error) {
	if ttl < 0 {
		return nil, "", "", 0, fmt.Errorf("obex: --ttl must be >= 0")
	}
	normPol, err := normalizeRetirePolicy(rawPolicy)
	if err != nil {
		return nil, "", "", 0, err
	}
	var nonce [3]byte
	_, _ = rand.Read(nonce[:])
	kid := fmt.Sprintf("k-%s-%s", time.Now().UTC().Format("20060102"), hex.EncodeToString(nonce[:]))
	norm := strings.ToLower(strings.TrimSpace(alg))
	if norm == "aes-256-gcm" || norm == "aead" {
		entry, err := keyring.GenerateAEADKey(keyring.AlgAES256GCM)
		if err != nil {
			return nil, "", "", 0, err
		}
		pol, grace := keyring.EffectivePolicy(normPol, int64(ttl.Seconds()), true)
		graceSecs := int64(grace.Seconds())
		kr := keyring.AEADKeyring{
			Active:       kid,
			AllowedAlgs:  []string{keyring.AlgAES256GCM},
			RetirePolicy: pol,
			GraceSeconds: graceSecs,
			Keys:         map[string]keyring.AEADKeyEntry{kid: entry},
		}
		raw, err := json.MarshalIndent(kr, "", "  ")
		return append(raw, '\n'), keyring.AlgAES256GCM, pol, graceSecs, err
	}
	canonAlg := keyring.AlgEdDSA
	switch norm {
	case "eddsa", "ed25519":
		canonAlg = keyring.AlgEdDSA
	case "es256", "ecdsa":
		canonAlg = keyring.AlgES256
	case "hs256", "hmac":
		canonAlg = keyring.AlgHS256
	default:
		return nil, "", "", 0, fmt.Errorf("obex: unsupported --alg %q (use EdDSA, ES256, HS256, or aes-256-gcm)", alg)
	}
	entry, err := keyring.GenerateSigningKey(canonAlg)
	if err != nil {
		return nil, "", "", 0, err
	}
	pol, grace := keyring.EffectivePolicy(normPol, int64(ttl.Seconds()), false)
	graceSecs := int64(grace.Seconds())
	kr := keyring.SigningKeyring{
		Active:       kid,
		AllowedAlgs:  []string{keyring.AlgEdDSA, keyring.AlgES256, keyring.AlgHS256},
		RetirePolicy: pol,
		GraceSeconds: graceSecs,
		Keys:         map[string]keyring.SigningKeyEntry{kid: entry},
	}
	raw, err := json.MarshalIndent(kr, "", "  ")
	return append(raw, '\n'), canonAlg, pol, graceSecs, err
}

func normalizeLang(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ts", "typescript", "js", "mjs", "node":
		return "ts"
	case "go", "golang":
		return "go"
	case "py", "python":
		return "py"
	default:
		return ""
	}
}

func sanitizeName(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return strings.Trim(b.String(), "-_")
}

func sanitizePkg(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9' && b.Len() > 0) || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
