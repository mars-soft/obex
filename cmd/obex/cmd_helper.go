package main

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/helpergen"
)

func cmdHelper(args []string) error {
	if len(args) == 0 || args[0] != "init" {
		return fmt.Errorf("usage: obex helper init --lang <ts|go|py> [--dir <path>] [--name <keyring-name>] [--env <ENV_VAR>] [--alg <EdDSA|ES256|ES384|HS256|HS384|HS512|ML-DSA-65|ML-DSA-87|aes-256-gcm|chacha20-poly1305|xchacha20-poly1305>] [--retire-policy <ttl|reencrypt|immediate>] [--ttl <duration>] [--with-keyring] [--force] [--json]")
	}
	fs := flag.NewFlagSet("helper init", flag.ExitOnError)
	lang := fs.String("lang", "ts", "target language: ts, go, or py")
	dir := fs.String("dir", ".", "output directory for the single crypto helper file")
	name := fs.String("name", "app-crypto", "keyring base name (<name>.obex-keyring.json)")
	envVar := fs.String("env", "OBEX_KEYRING_JSON", "production environment variable for keyring JSON (e.g. Doppler)")
	alg := fs.String("alg", "EdDSA", "starter keyring algorithm when --with-keyring is set (EdDSA, ES256, ES384, HS256, HS384, HS512, ML-DSA-65, ML-DSA-87, aes-256-gcm, chacha20-poly1305, xchacha20-poly1305)")
	pkgName := fs.String("pkg", "obexcrypto", "Go package name (when --lang go)")
	retirePolicy := fs.String("retire-policy", "", "starter keyring retire policy: ttl, reencrypt, or immediate (defaults to ttl for signing, reencrypt for AEAD)")
	ttlFlag := fs.String("ttl", "", "1x token/session TTL grace duration for ttl policy (e.g. 15m, 1h, 24h)")
	withKeyring := fs.Bool("with-keyring", false, "also write a local starter <name>.obex-keyring.json (mode 0600)")
	force := fs.Bool("force", false, "overwrite existing helper or keyring file")
	jsonOut := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args[1:])

	var ttl time.Duration
	if strings.TrimSpace(*ttlFlag) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(*ttlFlag))
		if err != nil || d < 0 {
			return fmt.Errorf("invalid --ttl duration %q", *ttlFlag)
		}
		ttl = d
	}

	res, err := helpergen.Generate(helpergen.Options{
		Lang:         *lang,
		Dir:          *dir,
		Name:         *name,
		EnvVar:       *envVar,
		Alg:          *alg,
		PackageName:  *pkgName,
		RetirePolicy: *retirePolicy,
		TTL:          ttl,
		WithKeyring:  *withKeyring,
		Force:        *force,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(res)
	}
	fmt.Printf("wrote fixed-format crypto helper: %s (env: %s)\n", res.HelperPath, res.EnvVar)
	if res.KeyringPath != "" {
		if res.GraceSeconds > 0 {
			fmt.Printf("wrote starter keyring (%s · policy=%s · grace=%ds): %s\n", res.Alg, res.RetirePolicy, res.GraceSeconds, res.KeyringPath)
		} else {
			fmt.Printf("wrote starter keyring (%s · policy=%s): %s\n", res.Alg, res.RetirePolicy, res.KeyringPath)
		}
		fmt.Println("note: keep production keyring JSON in your secret manager (Doppler/env); do not commit real private keys to git.")
	}
	return nil
}
