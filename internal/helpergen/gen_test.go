package helpergen

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mars-soft/obex/pkg/keyring"
)

func TestGenerateAndExecuteTSHelperRoundTrip(t *testing.T) {
	dir := t.TempDir()
	res, err := Generate(Options{
		Lang:        "ts",
		Dir:         dir,
		Name:        "api-jwt",
		Alg:         "EdDSA",
		WithKeyring: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	aeadRes, err := Generate(Options{
		Lang:        "ts",
		Dir:         dir,
		Name:        "db-aead",
		Alg:         "aes-256-gcm",
		WithKeyring: true,
		Force:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}

	script := `
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadSigningKeyring, loadAEADKeyring, OBEX_MANAGED_CRYPTO_HELPER } from "./obex-crypto.ts";

assert.equal(OBEX_MANAGED_CRYPTO_HELPER, true);
const rawSig = JSON.parse(readFileSync(process.env.SIG_PATH, "utf8"));
const oldKid = rawSig.active;
const signer1 = loadSigningKeyring({ rawJson: JSON.stringify(rawSig) });
const tok1 = signer1.signToken({ sub: "u1" });
const ver1 = signer1.verifyToken(tok1);
assert.equal(ver1.payload.sub, "u1");
assert.equal(ver1.keyId, oldKid);

const legacy = signer1.verifyToken("not-a-jwt", (raw) => raw === "not-a-jwt" ? { sub: "legacy-user" } : null);
assert.equal(legacy.keyId, "legacy");
assert.equal(legacy.payload.sub, "legacy-user");

const rawAead = JSON.parse(readFileSync(process.env.AEAD_PATH, "utf8"));
const cipher = loadAEADKeyring({ rawJson: JSON.stringify(rawAead) });
const env = cipher.sealData("hello-obex", "aad-1");
assert.equal(cipher.needsReencrypt(env), false);
const opened = cipher.openData(env, "aad-1");
assert.equal(opened.plaintext.toString("utf8"), "hello-obex");
console.log("TS_HELPER_OK");
`
	runner := filepath.Join(dir, "run.mjs")
	if err := os.WriteFile(runner, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(nodeBin, runner)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "SIG_PATH="+res.KeyringPath, "AEAD_PATH="+aeadRes.KeyringPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node execution failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "TS_HELPER_OK") {
		t.Fatalf("unexpected node output: %s", string(out))
	}
}

func TestGenerateAndCompileGoHelperRoundTrip(t *testing.T) {
	dir := t.TempDir()
	res, err := Generate(Options{
		Lang:        "go",
		Dir:         dir,
		Name:        "svc-auth",
		Alg:         "ES256",
		PackageName: "obexcrypto",
		WithKeyring: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(res.KeyringPath)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		t.Fatalf("starter keyring invalid: %v", err)
	}
	newKey, err := keyring.GenerateSigningKey(keyring.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	kr.Keys["k-next"] = newKey
	kr.Active = "k-next"
	dualRaw, _ := json.Marshal(kr)
	dualPath := filepath.Join(dir, "dual.json")
	if err := os.WriteFile(dualPath, dualRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	goMod := "module example.com/helpertest\n\ngo 1.24\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	testSrc := `package obexcrypto

import (
	"os"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	s1, err := LoadSigner("UNUSED_ENV", "` + res.KeyringPath + `")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s1.SignToken([]byte("{\"sub\":\"u1\"}"))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := LoadSigner("UNUSED_ENV", "` + dualPath + `")
	if err != nil {
		t.Fatal(err)
	}
	body, kid, err := s2.VerifyToken(tok)
	if err != nil || string(body) != "{\"sub\":\"u1\"}" || kid != s1.Active {
		t.Fatalf("cross-rotation verify failed: body=%q kid=%q err=%v", string(body), kid, err)
	}
	if ObexManagedCryptoMarker != "OBEX_MANAGED_CRYPTO_HELPER" {
		t.Fatal("missing marker")
	}
	_ = os.Getenv("HOME")
}
`
	if err := os.WriteFile(filepath.Join(dir, "obex_crypto_test.go"), []byte(testSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "test", "-v", "./...")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("generated go helper failed go test: %v\n%s", err, string(out))
	}
}

func TestGenerateAndExecutePyHelperRoundTrip(t *testing.T) {
	dir := t.TempDir()
	res, err := Generate(Options{
		Lang:        "py",
		Dir:         dir,
		Name:        "py-auth",
		Alg:         "HS256",
		WithKeyring: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	check := `
import obex_crypto
assert obex_crypto.OBEX_MANAGED_CRYPTO_HELPER is True
s = obex_crypto.load_signer(file_path="` + res.KeyringPath + `")
tok = s.sign_token({"sub": "u9"})
payload, kid, alg = s.verify_token(tok)
assert payload["sub"] == "u9" and alg == "HS256" and kid == s.active
print("PY_HELPER_OK")
`
	cmd := exec.Command(pyBin, "-c", check)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python helper test failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "PY_HELPER_OK") {
		t.Fatalf("unexpected python output: %s", string(out))
	}
}
