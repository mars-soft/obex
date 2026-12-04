package main

import (
	"flag"
	"fmt"

	"github.com/mars-soft/obex/internal/helpergen"
)

func cmdHelper(args []string) error {
	if len(args) == 0 || args[0] != "init" {
		return fmt.Errorf("usage: obex helper init --lang <ts|go|py> [--dir <path>] [--name <keyring-name>] [--env <ENV_VAR>] [--alg <EdDSA|ES256|HS256|aes-256-gcm>] [--with-keyring] [--force] [--json]")
	}
	fs := flag.NewFlagSet("helper init", flag.ExitOnError)
	lang := fs.String("lang", "ts", "target language: ts, go, or py")
	dir := fs.String("dir", ".", "output directory for the single crypto helper file")
	name := fs.String("name", "app-crypto", "keyring base name (<name>.obex-keyring.json)")
	envVar := fs.String("env", "OBEX_KEYRING_JSON", "production environment variable for keyring JSON (e.g. Doppler)")
	alg := fs.String("alg", "EdDSA", "starter keyring algorithm when --with-keyring is set (EdDSA, ES256, HS256, aes-256-gcm)")
	pkgName := fs.String("pkg", "obexcrypto", "Go package name (when --lang go)")
	withKeyring := fs.Bool("with-keyring", false, "also write a local starter <name>.obex-keyring.json (mode 0600)")
	force := fs.Bool("force", false, "overwrite existing helper or keyring file")
	jsonOut := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args[1:])

	res, err := helpergen.Generate(helpergen.Options{
		Lang:        *lang,
		Dir:         *dir,
		Name:        *name,
		EnvVar:      *envVar,
		Alg:         *alg,
		PackageName: *pkgName,
		WithKeyring: *withKeyring,
		Force:       *force,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(res)
	}
	fmt.Printf("wrote fixed-format crypto helper: %s (env: %s)\n", res.HelperPath, res.EnvVar)
	if res.KeyringPath != "" {
		fmt.Printf("wrote starter keyring (%s): %s\n", res.Alg, res.KeyringPath)
		fmt.Println("note: keep production keyring JSON in your secret manager (Doppler/env); do not commit real private keys to git.")
	}
	return nil
}
