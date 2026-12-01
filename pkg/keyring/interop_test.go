package keyring

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoAndTypeScriptWireInterop(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	aeadKey, err := GenerateAEADKey(AlgAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	aeadKR := &AEADKeyring{Active: "k1", Keys: map[string]AEADKeyEntry{"k1": aeadKey}}
	goSealed, err := aeadKR.Seal([]byte("go-to-ts-secret"), []byte("aad:1"))
	if err != nil {
		t.Fatal(err)
	}

	hsKey, _ := GenerateSigningKey(AlgHS256)
	edKey, _ := GenerateSigningKey(AlgEdDSA)
	esKey, _ := GenerateSigningKey(AlgES256)
	signKR := &SigningKeyring{
		Active:      "ed1",
		AllowedAlgs: []string{AlgHS256, AlgEdDSA, AlgES256},
		Keys: map[string]SigningKeyEntry{
			"hs1": hsKey,
			"ed1": edKey,
			"es1": esKey,
		},
	}
	goTokEd, err := signKR.Sign([]byte(`{"from":"go","alg":"EdDSA"}`))
	if err != nil {
		t.Fatal(err)
	}
	signKR.Active = "es1"
	goTokES, err := signKR.Sign([]byte(`{"from":"go","alg":"ES256"}`))
	if err != nil {
		t.Fatal(err)
	}

	inputJSON, _ := json.Marshal(map[string]any{
		"aeadKeyring": aeadKR,
		"signKeyring": signKR,
		"goSealed":    goSealed,
		"goTokEd":     goTokEd,
		"goTokES":     goTokES,
	})

	sdkPath, _ := filepath.Abs(filepath.Join("..", "..", "sdk", "ts", "keyring.mjs"))
	script := `
import { AEADKeyring, SigningKeyring } from '` + sdkPath + `';
const data = JSON.parse(process.argv[1]);
const aead = new AEADKeyring(data.aeadKeyring);
const opened = aead.open(data.goSealed, "aad:1");
if (opened.plaintext.toString("utf8") !== "go-to-ts-secret") throw new Error("aead mismatch");
const sign = new SigningKeyring(data.signKeyring);
if (sign.verify(data.goTokEd).alg !== "EdDSA") throw new Error("eddsa mismatch");
if (sign.verify(data.goTokES).alg !== "ES256") throw new Error("es256 mismatch");
const tsSealed = aead.seal("ts-to-go-secret", "aad:2");
sign.active = "ed1";
const tsTokEd = sign.sign('{"from":"ts","alg":"EdDSA"}');
sign.active = "es1";
const tsTokES = sign.sign('{"from":"ts","alg":"ES256"}');
console.log(JSON.stringify({ tsSealed, tsTokEd, tsTokES }));
`
	cmd := exec.Command("node", "--input-type=module", "-e", script, string(inputJSON))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node interop failed: %v\n%s", err, string(out))
	}

	var res struct {
		TSSealed string `json:"tsSealed"`
		TSTokEd  string `json:"tsTokEd"`
		TSTokES  string `json:"tsTokES"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &res); err != nil {
		t.Fatalf("parse node output failed: %v (%s)", err, string(out))
	}

	pt, kid, err := aeadKR.Open(res.TSSealed, []byte("aad:2"))
	if err != nil || kid != "k1" || string(pt) != "ts-to-go-secret" {
		t.Fatalf("go failed opening TS envelope: pt=%q kid=%q err=%v", pt, kid, err)
	}
	if _, _, alg, err := signKR.Verify(res.TSTokEd); err != nil || alg != AlgEdDSA {
		t.Fatalf("go failed verifying TS EdDSA token: alg=%s err=%v", alg, err)
	}
	if _, _, alg, err := signKR.Verify(res.TSTokES); err != nil || alg != AlgES256 {
		t.Fatalf("go failed verifying TS ES256 token: alg=%s err=%v", alg, err)
	}
}
