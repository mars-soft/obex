package helpergen

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

assert.throws(() => signer1.verifyToken(
  Buffer.from(JSON.stringify({ alg: "EdDSA", kid: "pruned-kid", typ: "obex+tok" })).toString("base64url") + ".e30.abc",
  () => ({ sub: "forged" })
), /unknown key id/);
assert.throws(() => signer1.verifyToken(
  Buffer.from("null").toString("base64url") + ".e30.abc",
  () => ({ sub: "forged" })
), /invalid signed token/);
const immSigner = loadSigningKeyring({ rawJson: JSON.stringify({ ...rawSig, retirePolicy: "immediate" }) });
assert.throws(() => immSigner.verifyToken("not-a-jwt", () => ({ sub: "blocked-by-immediate" })), /invalid signed token/);
const padSecretSigner = loadSigningKeyring({ rawJson: JSON.stringify({ active: "k1", allowedAlgs: ["HS256"], keys: { k1: { alg: "HS256", secret: "===" } } }) });
assert.throws(() => padSecretSigner.signToken({ sub: "x" }), /invalid HS256 secret/);

const rawAead = JSON.parse(readFileSync(process.env.AEAD_PATH, "utf8"));
const cipher = loadAEADKeyring({ rawJson: JSON.stringify(rawAead) });
const env = cipher.sealData("hello-obex", "aad-1");
assert.equal(cipher.needsReencrypt(env), false);
const opened = cipher.openData(env, "aad-1");
assert.equal(opened.plaintext.toString("utf8"), "hello-obex");
assert.throws(() => signer1.verifyToken(
  Buffer.from(JSON.stringify({ alg: "HS256", kid: "constructor" })).toString("base64url") + ".e30.abc"
));
const badCipher = loadAEADKeyring({ rawJson: JSON.stringify({ active: "k1", allowedAlgs: ["aes-256-cbc"], keys: { k1: { alg: "aes-256-cbc", key: rawAead.keys[rawAead.active].key } } }) });
assert.throws(() => badCipher.sealData("nope"));
const chachaSpec = { active: "c1", allowedAlgs: ["aes-256-gcm", "chacha20-poly1305"], keys: { c1: { alg: "chacha20-poly1305", key: rawAead.keys[rawAead.active].key } } };
const chachaCipher = loadAEADKeyring({ rawJson: JSON.stringify(chachaSpec) });
const chachaEnv = chachaCipher.sealData("hello-chacha", "aad-2");
assert.equal(chachaCipher.openData(chachaEnv, "aad-2").plaintext.toString("utf8"), "hello-chacha");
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
		Alg:         "ES384",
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
	emptyHS := &Signer{Active: "k0", AllowedAlgs: []string{"HS256"}, Keys: map[string]SigningKeyEntry{"k0": {Alg: "HS256", Secret: ""}}}
	if _, err := emptyHS.SignToken([]byte("{}")); err == nil {
		t.Fatal("expected empty HS256 secret to fail")
	}
	shortHS := &Signer{Active: "k0", AllowedAlgs: []string{"HS256"}, Keys: map[string]SigningKeyEntry{"k0": {Alg: "HS256", Secret: "AAAA"}}}
	if _, err := shortHS.SignToken([]byte("{}")); err == nil {
		t.Fatal("expected short HS256 secret to fail")
	}
	tampered := tok + "x"
	if _, _, err := s1.VerifyTokenWithFallback(tampered, func(string) ([]byte, error) { return []byte("{\"sub\":\"forged\"}"), nil }); err == nil {
		t.Fatal("expected tampered Obex token not to fall back to legacy verifier")
	}
	ciph := &Cipher{
		Active:      "k1",
		AllowedAlgs: []string{"aes-256-gcm"},
		Keys:        map[string]AEADKeyEntry{"k1": {Alg: "aes-256-gcm", Key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}
	if _, _, err := ciph.OpenData("v1:aes-256-gcm:k1:AAAA:AAAA:AAAA", nil); err == nil {
		t.Fatal("expected malformed nonce/tag to return error without panic")
	}
	badAlgCiph := &Cipher{
		Active:      "k1",
		AllowedAlgs: []string{"chacha20"},
		Keys:        map[string]AEADKeyEntry{"k1": {Alg: "chacha20", Key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}
	if _, err := badAlgCiph.SealData([]byte("hi"), nil); err == nil {
		t.Fatal("expected non-aes-256-gcm alg to fail")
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

import base64, json
bypass_signer = obex_crypto.ObexSigner({"active": "k1", "allowedAlgs": ["none"], "keys": {"k1": {"alg": "none"}}})
hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": "k1"}).encode()).rstrip(b"=").decode()
body = base64.urlsafe_b64encode(b'{"sub":"admin"}').rstrip(b"=").decode()
try:
    bypass_signer.verify_token(f"{hdr}.{body}.forged")
    raise SystemExit("BYPASS_NOT_BLOCKED")
except ValueError:
    pass

empty_hs = obex_crypto.ObexSigner({"active": "k1", "allowedAlgs": ["HS256"], "keys": {"k1": {"alg": "HS256", "secret": ""}}})
try:
    empty_hs.sign_token({"sub": "x"})
    raise SystemExit("EMPTY_HS256_NOT_BLOCKED")
except ValueError:
    pass
short_hs = obex_crypto.ObexSigner({"active": "k1", "allowedAlgs": ["HS256"], "keys": {"k1": {"alg": "HS256", "secret": "AAAA"}}})
try:
    short_hs.sign_token({"sub": "x"})
    raise SystemExit("SHORT_HS256_NOT_BLOCKED")
except ValueError:
    pass
forged_obex = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": "pruned", "typ": "obex+tok"}).encode()).rstrip(b"=").decode() + ".e30.abc"
try:
    s.verify_token(forged_obex, legacy_verify=lambda _: {"sub": "forged"})
    raise SystemExit("OBEX_TOK_DOWNGRADE_NOT_BLOCKED")
except ValueError:
    pass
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

func TestGenerateStarterKeyringRetirePolicies(t *testing.T) {
	dir := t.TempDir()
	resTTL, err := Generate(Options{
		Lang:         "ts",
		Dir:          dir,
		Name:         "jwt-ttl",
		Alg:          "EdDSA",
		RetirePolicy: "ttl",
		TTL:          time.Hour,
		WithKeyring:  true,
		Force:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resTTL.RetirePolicy != keyring.RetirePolicyTTL || resTTL.GraceSeconds != 3600 {
		t.Fatalf("unexpected ttl result: %+v", resTTL)
	}
	rawTTL, _ := os.ReadFile(resTTL.KeyringPath)
	krTTL, err := keyring.ParseSigningKeyring(rawTTL)
	if err != nil || krTTL.RetirePolicy != keyring.RetirePolicyTTL || krTTL.GraceSeconds != 3600 {
		t.Fatalf("unexpected parsed ttl keyring: %+v err=%v", krTTL, err)
	}

	resAEAD, err := Generate(Options{
		Lang:        "ts",
		Dir:         dir,
		Name:        "db-enc",
		Alg:         "aes-256-gcm",
		WithKeyring: true,
		Force:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resAEAD.RetirePolicy != keyring.RetirePolicyReencrypt || resAEAD.GraceSeconds != 0 {
		t.Fatalf("unexpected AEAD default policy: %+v", resAEAD)
	}

	resImm, err := Generate(Options{
		Lang:         "ts",
		Dir:          dir,
		Name:         "webhook",
		Alg:          "HS256",
		RetirePolicy: "immediate",
		WithKeyring:  true,
		Force:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resImm.RetirePolicy != keyring.RetirePolicyImmediate || resImm.GraceSeconds != 0 {
		t.Fatalf("unexpected immediate policy: %+v", resImm)
	}

	if _, err := Generate(Options{Lang: "ts", Dir: dir, Name: "bad", RetirePolicy: "bogus", WithKeyring: true, Force: true}); err == nil {
		t.Fatal("expected invalid retire policy to fail")
	}
	if _, err := Generate(Options{Lang: "ts", Dir: dir, Name: "neg", TTL: -time.Second, WithKeyring: true, Force: true}); err == nil {
		t.Fatal("expected negative ttl to fail")
	}
	if _, err := Generate(Options{Lang: "ts", Dir: dir, Name: "subsec", TTL: 500 * time.Millisecond, WithKeyring: true, Force: true}); err == nil {
		t.Fatal("expected sub-second ttl to fail")
	}
	if _, err := Generate(Options{Lang: "ts", Dir: dir, Name: "nokr", RetirePolicy: "ttl", TTL: time.Hour, WithKeyring: false, Force: true}); err == nil {
		t.Fatal("expected --retire-policy/--ttl without --with-keyring to fail")
	}
	for _, alg := range []string{"ES384", "HS384", "HS512", "chacha20-poly1305"} {
		r, err := Generate(Options{Lang: "ts", Dir: dir, Name: "alg-" + strings.ToLower(alg), Alg: alg, WithKeyring: true, Force: true})
		if err != nil || r.Alg != alg {
			t.Fatalf("expected starter keyring for %s, got res=%+v err=%v", alg, r, err)
		}
	}
	for _, alg := range []string{"ML-DSA-65", "ML-DSA-87", "xchacha20-poly1305"} {
		if _, err := Generate(Options{Lang: "ts", Dir: dir, Name: "sdk-" + strings.ToLower(alg), Alg: alg, WithKeyring: true, Force: true}); err == nil {
			t.Fatalf("expected %s to require pkg/keyring rather than standalone helper", alg)
		}
	}
	if _, err := Generate(Options{Lang: "go", Dir: dir, Name: "go-chacha", Alg: "chacha20-poly1305", WithKeyring: true, Force: true}); err == nil {
		t.Fatal("expected go standalone helper to reject chacha20-poly1305")
	}
	if _, err := Generate(Options{Lang: "ts", Dir: dir, Name: "no-p256", Alg: "ES256", WithKeyring: true, Force: true}); err == nil {
		t.Fatal("expected standalone helper to reject ES256")
	}
}
