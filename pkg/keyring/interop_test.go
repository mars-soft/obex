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
	esKey, _ := GenerateSigningKey(AlgES384)
	pqKey, err := GenerateSigningKey(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	signKR := &SigningKeyring{
		Active:      "hs1",
		AllowedAlgs: []string{AlgHS256, AlgEdDSA, AlgES384, AlgMLDSA65},
		Keys: map[string]SigningKeyEntry{
			"hs1": hsKey,
			"ed1": edKey,
			"es1": esKey,
			"pq1": pqKey,
		},
	}
	goTokHS, err := signKR.Sign([]byte(`{"from":"go","alg":"HS256"}`))
	if err != nil {
		t.Fatal(err)
	}
	signKR.Active = "ed1"
	goTokEd, err := signKR.Sign([]byte(`{"from":"go","alg":"EdDSA"}`))
	if err != nil {
		t.Fatal(err)
	}
	signKR.Active = "es1"
	goTokES, err := signKR.Sign([]byte(`{"from":"go","alg":"ES384"}`))
	if err != nil {
		t.Fatal(err)
	}
	signKR.Active = "pq1"
	goTokPQ, err := signKR.Sign([]byte(`{"from":"go","alg":"ML-DSA-65"}`))
	if err != nil {
		t.Fatal(err)
	}

	inputJSON, _ := json.Marshal(map[string]any{
		"aeadKeyring": aeadKR,
		"signKeyring": signKR,
		"goSealed":    goSealed,
		"goTokHS":     goTokHS,
		"goTokEd":     goTokEd,
		"goTokES":     goTokES,
		"goTokPQ":     goTokPQ,
	})

	sdkPath, _ := filepath.Abs(filepath.Join("..", "..", "sdk", "ts", "keyring.mjs"))
	script := `
import { AEADKeyring, SigningKeyring, generateSigningKey } from '` + sdkPath + `';
const data = JSON.parse(process.argv[1]);
const aead = new AEADKeyring(data.aeadKeyring);
const opened = aead.open(data.goSealed, "aad:1");
if (opened.plaintext.toString("utf8") !== "go-to-ts-secret") throw new Error("aead mismatch");
const sign = new SigningKeyring(data.signKeyring);
if (sign.verify(data.goTokHS).alg !== "HS256") throw new Error("hs256 mismatch");
if (sign.verify(data.goTokEd).alg !== "EdDSA") throw new Error("eddsa mismatch");
if (sign.verify(data.goTokES).alg !== "ES384") throw new Error("es384 mismatch");
const pqRes = sign.verify(data.goTokPQ);
if (pqRes.alg !== "ML-DSA-65" || pqRes.payload.toString("utf8") !== '{"from":"go","alg":"ML-DSA-65"}') throw new Error("mldsa65 go->ts mismatch");
const tsSealed = aead.seal("ts-to-go-secret", "aad:2");
sign.active = "hs1";
const tsTokHS = sign.sign('{"from":"ts","alg":"HS256"}');
sign.active = "ed1";
const tsTokEd = sign.sign('{"from":"ts","alg":"EdDSA"}');
sign.active = "es1";
const tsTokES = sign.sign('{"from":"ts","alg":"ES384"}');
sign.active = "pq1";
const tsTokPQFromGoKey = sign.sign('{"from":"ts","alg":"ML-DSA-65","key":"go"}');
const nodePQKey = generateSigningKey("ML-DSA-65");
const nodeSignKR = new SigningKeyring({ active: "node-pq1", keys: { "node-pq1": nodePQKey } });
const nodeTokPQ = nodeSignKR.sign('{"from":"ts","alg":"ML-DSA-65","key":"node"}');
console.log(JSON.stringify({
  tsSealed,
  tsTokHS,
  tsTokEd,
  tsTokES,
  tsTokPQFromGoKey,
  nodePQKeyring: { active: "node-pq1", keys: { "node-pq1": nodePQKey } },
  nodeTokPQ,
}));
`
	cmd := exec.Command("node", "--input-type=module", "-e", script, string(inputJSON))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node interop failed: %v\n%s", err, string(out))
	}

	var res struct {
		TSSealed         string         `json:"tsSealed"`
		TSTokHS          string         `json:"tsTokHS"`
		TSTokEd          string         `json:"tsTokEd"`
		TSTokES          string         `json:"tsTokES"`
		TSTokPQFromGoKey string         `json:"tsTokPQFromGoKey"`
		NodePQKeyring    SigningKeyring `json:"nodePQKeyring"`
		NodeTokPQ        string         `json:"nodeTokPQ"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &res); err != nil {
		t.Fatalf("parse node output failed: %v (%s)", err, string(out))
	}

	pt, kid, err := aeadKR.Open(res.TSSealed, []byte("aad:2"))
	if err != nil || kid != "k1" || string(pt) != "ts-to-go-secret" {
		t.Fatalf("go failed opening TS envelope: pt=%q kid=%q err=%v", pt, kid, err)
	}
	if _, _, alg, err := signKR.Verify(res.TSTokHS); err != nil || alg != AlgHS256 {
		t.Fatalf("go failed verifying TS HS256 token: alg=%s err=%v", alg, err)
	}
	if _, _, alg, err := signKR.Verify(res.TSTokEd); err != nil || alg != AlgEdDSA {
		t.Fatalf("go failed verifying TS EdDSA token: alg=%s err=%v", alg, err)
	}
	if _, _, alg, err := signKR.Verify(res.TSTokES); err != nil || alg != AlgES384 {
		t.Fatalf("go failed verifying TS ES384 token: alg=%s err=%v", alg, err)
	}
	if payload, kid, alg, err := signKR.Verify(res.TSTokPQFromGoKey); err != nil || alg != AlgMLDSA65 || kid != "pq1" || string(payload) != `{"from":"ts","alg":"ML-DSA-65","key":"go"}` {
		t.Fatalf("go failed verifying TS ML-DSA-65 token from Go key: payload=%q kid=%q alg=%s err=%v", payload, kid, alg, err)
	}
	if payload, kid, alg, err := res.NodePQKeyring.Verify(res.NodeTokPQ); err != nil || alg != AlgMLDSA65 || kid != "node-pq1" || string(payload) != `{"from":"ts","alg":"ML-DSA-65","key":"node"}` {
		t.Fatalf("go failed verifying Node-generated ML-DSA-65 token: payload=%q kid=%q alg=%s err=%v", payload, kid, alg, err)
	}

	goSignedWithNodeKey, err := res.NodePQKeyring.Sign([]byte(`{"from":"go","key":"node"}`))
	if err != nil {
		t.Fatalf("go failed signing with Node-generated ML-DSA-65 key: %v", err)
	}
	verifyJSON, _ := json.Marshal(map[string]any{
		"nodePQKeyring": res.NodePQKeyring,
		"token":         goSignedWithNodeKey,
	})
	verifyScript := `
import { SigningKeyring } from '` + sdkPath + `';
const data = JSON.parse(process.argv[1]);
const kr = new SigningKeyring(data.nodePQKeyring);
const res = kr.verify(data.token);
if (res.alg !== "ML-DSA-65" || res.keyId !== "node-pq1" || res.payload.toString("utf8") !== '{"from":"go","key":"node"}') {
  throw new Error("node failed verifying go-signed token from node key");
}
`
	cmd2 := exec.Command("node", "--input-type=module", "-e", verifyScript, string(verifyJSON))
	if out2, err := cmd2.CombinedOutput(); err != nil {
		t.Fatalf("node verify of go-signed node-key token failed: %v\n%s", err, string(out2))
	}
}
