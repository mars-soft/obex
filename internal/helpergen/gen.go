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

	if _, err := normalizeRetirePolicy(opts.RetirePolicy); err != nil {
		return Result{}, err
	}
	if opts.TTL < 0 || (opts.TTL > 0 && opts.TTL < time.Second) || opts.TTL > time.Duration(keyring.MaxGraceSeconds)*time.Second {
		return Result{}, fmt.Errorf("obex: --ttl must be 0 or between 1s and %ds", keyring.MaxGraceSeconds)
	}
	if !opts.WithKeyring && (strings.TrimSpace(opts.RetirePolicy) != "" || opts.TTL != 0) {
		return Result{}, fmt.Errorf("obex: --retire-policy and --ttl require --with-keyring")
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
		krRaw, resolvedAlg, resolvedPolicy, resolvedGrace, err = buildStarterKeyring(lang, alg, opts.RetirePolicy, opts.TTL)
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

func buildStarterKeyring(lang, alg, rawPolicy string, ttl time.Duration) ([]byte, string, string, int64, error) {
	if ttl < 0 || (ttl > 0 && ttl < time.Second) || ttl > time.Duration(keyring.MaxGraceSeconds)*time.Second {
		return nil, "", "", 0, fmt.Errorf("obex: --ttl must be 0 or between 1s and %ds", keyring.MaxGraceSeconds)
	}
	normPol, err := normalizeRetirePolicy(rawPolicy)
	if err != nil {
		return nil, "", "", 0, err
	}
	var nonce [3]byte
	_, _ = rand.Read(nonce[:])
	kid := fmt.Sprintf("k-%s-%s", time.Now().UTC().Format("20060102"), hex.EncodeToString(nonce[:]))
	norm := strings.ToLower(strings.TrimSpace(alg))
	if norm == "aes-256-gcm" || norm == "aead" || norm == "chacha20-poly1305" {
		canonAEAD := keyring.AlgAES256GCM
		allowedAEAD := []string{keyring.AlgAES256GCM}
		if lang == "ts" || lang == "py" {
			allowedAEAD = []string{keyring.AlgAES256GCM, keyring.AlgChaCha20Poly1305}
		}
		if norm == "chacha20-poly1305" {
			if lang == "go" {
				return nil, "", "", 0, fmt.Errorf("obex: --alg chacha20-poly1305 requires github.com/mars-soft/obex/pkg/keyring (standalone Go helper supports aes-256-gcm)")
			}
			canonAEAD = keyring.AlgChaCha20Poly1305
		}
		entry, err := keyring.GenerateAEADKey(canonAEAD)
		if err != nil {
			return nil, "", "", 0, err
		}
		pol, grace := keyring.EffectivePolicy(normPol, int64(ttl.Seconds()), true)
		graceSecs := int64(grace.Seconds())
		kr := keyring.AEADKeyring{
			Active:       kid,
			AllowedAlgs:  allowedAEAD,
			RetirePolicy: pol,
			GraceSeconds: graceSecs,
			Keys:         map[string]keyring.AEADKeyEntry{kid: entry},
		}
		raw, err := json.MarshalIndent(kr, "", "  ")
		return append(raw, '\n'), canonAEAD, pol, graceSecs, err
	}
	canonAlg := keyring.AlgEdDSA
	switch norm {
	case "eddsa", "ed25519":
		canonAlg = keyring.AlgEdDSA
	case "es256", "ecdsa":
		canonAlg = keyring.AlgES256
	case "es384":
		canonAlg = keyring.AlgES384
	case "hs256", "hmac":
		canonAlg = keyring.AlgHS256
	case "hs384":
		canonAlg = keyring.AlgHS384
	case "hs512":
		canonAlg = keyring.AlgHS512
	case "ml-dsa-65", "mldsa65", "ml-dsa-87", "mldsa87", "xchacha20-poly1305":
		return nil, "", "", 0, fmt.Errorf("obex: --alg %s requires github.com/mars-soft/obex/pkg/keyring (standalone %s helper supports EdDSA, ES256, ES384, HS256, HS384, HS512, aes-256-gcm)", alg, lang)
	default:
		return nil, "", "", 0, fmt.Errorf("obex: unsupported --alg %q (use EdDSA, ES256, ES384, HS256, HS384, HS512, aes-256-gcm, or chacha20-poly1305)", alg)
	}
	entry, err := keyring.GenerateSigningKey(canonAlg)
	if err != nil {
		return nil, "", "", 0, err
	}
	pol, grace := keyring.EffectivePolicy(normPol, int64(ttl.Seconds()), false)
	graceSecs := int64(grace.Seconds())
	kr := keyring.SigningKeyring{
		Active:       kid,
		AllowedAlgs:  []string{keyring.AlgEdDSA, keyring.AlgES256, keyring.AlgES384, keyring.AlgHS256, keyring.AlgHS384, keyring.AlgHS512},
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
