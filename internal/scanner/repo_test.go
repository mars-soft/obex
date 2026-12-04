package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

func TestScanRepoDetectsECCAndGuidesToMLDSA65(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "svc-auth")
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"src/jwt_rsa.ts":     "export const signAlg = 'RS256';\n",
		"src/jwt_ps384.ts":   "export const signAlg = 'PS384';\n",
		"src/jwt_ps512.ts":   "export const signAlg = 'PS512';\n",
		"src/gen_rsa.sh":     "openssl genrsa -out key.pem 2048\n",
		"src/gen_rsa_low.sh": "openssl genpkey -algorithm rsa -out key.pem\n",
		"src/gen_rsa.go":     "_, _ = rsa.GenerateKey(nil, 2048)\n",
		"src/jwt_ecc.ts":     "export const signAlg = 'ES384';\n",
		"src/ed_sign.go":     "_, priv, _ := ed25519.GenerateKey(nil)\n",
		"src/ed_sign2.go":    "sig := ed25519.Sign(priv, msg)\n",
		"src/ec_sign.go":     "_, _ = ecdsa.GenerateKey(elliptic.P256(), nil)\n",
		"src/curve.ts":       "export const curve = 'secp256k1';\n",
		"src/curve384.ts":    "export const curve = 'secp384r1';\n",
		"src/curve521.ts":    "export const curve = 'secp521r1';\n",
		"src/gen_ec.sh":      "openssl ecparam -name prime256v1 -genkey -noout -out ec.pem\n",
		"src/gen_ec384.sh":   "openssl ecparam -name secp384r1 -genkey -noout -out ec384.pem\n",
		"src/gen_ed.sh":      "openssl genpkey -algorithm ED25519 -out ed.pem\n",
		"src/gen_ed_low.sh":  "openssl genpkey -algorithm ed25519 -out ed_low.pem\n",
		"src/gen_x25519.sh":  "openssl genpkey -algorithm x25519 -out x.pem\n",
		"src/node_ec.js":     "const kp = crypto.generateKeyPairSync('x25519');\n",
		"src/node_p384.js":   "const kp = crypto.generateKeyPairSync('ec', {\n  namedCurve: 'P-384',\n});\n",
		"src/node_p256.js":   "const kp = crypto.generateKeyPairSync('ec', {\n  namedCurve: 'P-256',\n});\n",
		"src/node_ecdh.js":   "const ecdh = crypto.createECDH('secp256k1');\n",
		"src/go_ecdh.go":     "priv, _ := ecdh.X25519().GenerateKey(nil)\n",
		"src/weak_aes.ts":    "const cipher = crypto.createCipheriv('aes-128-gcm', key, iv);\n",
		"src/weak_hash.go":   "h := sha1.Sum(data)\n",
		"src/weak_md5.py":    "d = hashlib.md5(b'hello').hexdigest()\n",
		"src/clean_pq.ts":    "export const signAlg = 'ML-DSA-65';\n",
	}
	for rel, body := range files {
		if err := os.WriteFile(filepath.Join(repo, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	assets, err := ScanRepo(repo)
	if err != nil {
		t.Fatalf("ScanRepo: %v", err)
	}

	byKey := map[string]inventory.Asset{}
	for _, a := range assets {
		byKey[a.Slot+"|"+a.CurrentAlg] = a
	}

	rsaJWT, ok := byKey["sign.software|RS256"]
	if !ok {
		t.Fatalf("expected sign.software|RS256 asset, got %+v", assets)
	}
	if !strings.Contains(rsaJWT.Metadata["purpose"], "ML-DSA-65") || strings.Contains(rsaJWT.Metadata["purpose"], "Ed25519") {
		t.Fatalf("unexpected RSA JWT purpose: %q", rsaJWT.Metadata["purpose"])
	}
	for _, wantFile := range []string{"src/jwt_rsa.ts", "src/jwt_ps384.ts", "src/jwt_ps512.ts"} {
		if !strings.Contains(rsaJWT.Metadata["files"], wantFile) {
			t.Fatalf("expected RSA JWT to include %s, got %q", wantFile, rsaJWT.Metadata["files"])
		}
	}

	rsaKeygen, ok := byKey["sign.tls|rsa-2048"]
	if !ok {
		t.Fatalf("expected sign.tls|rsa-2048 asset, got %+v", assets)
	}
	if !strings.Contains(rsaKeygen.Metadata["purpose"], "ML-DSA-65") || strings.Contains(rsaKeygen.Metadata["purpose"], "Ed25519") {
		t.Fatalf("unexpected RSA keygen purpose: %q", rsaKeygen.Metadata["purpose"])
	}
	for _, wantFile := range []string{"src/gen_rsa.sh", "src/gen_rsa_low.sh", "src/gen_rsa.go"} {
		if !strings.Contains(rsaKeygen.Metadata["files"], wantFile) {
			t.Fatalf("expected RSA keygen to include %s, got %q", wantFile, rsaKeygen.Metadata["files"])
		}
	}

	p256Sign, ok := byKey["sign.software|ES256"]
	if !ok {
		t.Fatalf("expected sign.software|ES256 P-256 signing asset, got %+v", assets)
	}
	for _, wantFile := range []string{"src/ec_sign.go", "src/curve.ts", "src/node_p256.js"} {
		if !strings.Contains(p256Sign.Metadata["files"], wantFile) {
			t.Fatalf("expected ES256 to include %s, got %q", wantFile, p256Sign.Metadata["files"])
		}
	}
	for _, noDoubleCount := range []string{"src/clean_pq.ts", "src/gen_ec.sh", "src/jwt_ecc.ts", "src/ed_sign.go", "src/curve384.ts", "src/node_p384.js", "src/node_ecdh.js", "src/go_ecdh.go", "src/node_ec.js"} {
		if strings.Contains(p256Sign.Metadata["files"], noDoubleCount) {
			t.Fatalf("file %s should not be mapped under sign.software|ES256: %q", noDoubleCount, p256Sign.Metadata["files"])
		}
	}

	p384Sign, ok := byKey["sign.software|ES384"]
	if !ok {
		t.Fatalf("expected sign.software|ES384 asset, got %+v", assets)
	}
	for _, wantFile := range []string{"src/jwt_ecc.ts", "src/curve384.ts", "src/curve521.ts", "src/node_p384.js"} {
		if !strings.Contains(p384Sign.Metadata["files"], wantFile) {
			t.Fatalf("expected ES384 to include %s, got %q", wantFile, p384Sign.Metadata["files"])
		}
	}

	edSign, ok := byKey["sign.software|EdDSA"]
	if !ok {
		t.Fatalf("expected sign.software|EdDSA asset, got %+v", assets)
	}
	for _, wantFile := range []string{"src/ed_sign.go", "src/ed_sign2.go"} {
		if !strings.Contains(edSign.Metadata["files"], wantFile) {
			t.Fatalf("expected EdDSA to include %s, got %q", wantFile, edSign.Metadata["files"])
		}
	}

	p256Keygen, ok := byKey["sign.tls|ecdsa-p256"]
	if !ok {
		t.Fatalf("expected sign.tls|ecdsa-p256 keygen asset, got %+v", assets)
	}
	if !strings.Contains(p256Keygen.Metadata["files"], "src/gen_ec.sh") {
		t.Fatalf("expected ecdsa-p256 keygen to include src/gen_ec.sh, got %q", p256Keygen.Metadata["files"])
	}
	for _, other := range []string{"src/gen_ec384.sh", "src/gen_ed.sh", "src/gen_x25519.sh", "src/node_ec.js", "src/node_p384.js", "src/node_ecdh.js", "src/go_ecdh.go"} {
		if strings.Contains(p256Keygen.Metadata["files"], other) {
			t.Fatalf("file %s should not be mapped to sign.tls|ecdsa-p256: %q", other, p256Keygen.Metadata["files"])
		}
	}

	p384Keygen, ok := byKey["sign.tls|ECDSA-P384"]
	if !ok || !strings.Contains(p384Keygen.Metadata["files"], "src/gen_ec384.sh") {
		t.Fatalf("expected sign.tls|ECDSA-P384 keygen with src/gen_ec384.sh, got %+v", p384Keygen)
	}

	edKeygen, ok := byKey["sign.tls|ed25519"]
	if !ok {
		t.Fatalf("expected sign.tls|ed25519 keygen asset, got %+v", assets)
	}
	for _, wantFile := range []string{"src/gen_ed.sh", "src/gen_ed_low.sh"} {
		if !strings.Contains(edKeygen.Metadata["files"], wantFile) {
			t.Fatalf("expected ed25519 keygen to include %s, got %q", wantFile, edKeygen.Metadata["files"])
		}
	}

	weakCipher, ok := byKey["aead|aes-128-gcm"]
	if !ok || !strings.Contains(weakCipher.Metadata["files"], "src/weak_aes.ts") {
		t.Fatalf("expected aead|aes-128-gcm weak cipher asset, got %+v", weakCipher)
	}
	weakHash, ok := byKey["hash|sha1"]
	if !ok || !strings.Contains(weakHash.Metadata["files"], "src/weak_hash.go") || !strings.Contains(weakHash.Metadata["files"], "src/weak_md5.py") {
		t.Fatalf("expected hash|sha1 weak hash asset with go+py files, got %+v", weakHash)
	}

	kexAsset, ok := byKey["kex|x25519"]
	if !ok {
		t.Fatalf("expected kex|x25519 asset, got %+v", assets)
	}
	if !strings.Contains(kexAsset.Metadata["purpose"], "X25519MLKEM768") {
		t.Fatalf("unexpected KEX purpose: %q", kexAsset.Metadata["purpose"])
	}
	for _, wantFile := range []string{"src/gen_x25519.sh", "src/node_ec.js", "src/node_ecdh.js", "src/go_ecdh.go"} {
		if !strings.Contains(kexAsset.Metadata["files"], wantFile) {
			t.Fatalf("expected kex|x25519 to include %s, got %q", wantFile, kexAsset.Metadata["files"])
		}
	}
}

func TestUpdatedPQGuidanceInHostAndVaultKeys(t *testing.T) {
	now := time.Now().UTC()
	gpgSample := "pub:u:4096:1:AAAABBBBCCCC1111:1700000000:::u:::escarESCA:\n"
	gpgAssets := ParseGPGColons(gpgSample, "dev-host", now)
	if len(gpgAssets) != 1 {
		t.Fatalf("expected 1 gpg asset, got %d", len(gpgAssets))
	}
	if !strings.Contains(gpgAssets[0].Metadata["impact"], "ML-DSA-65") || strings.Contains(gpgAssets[0].Metadata["impact"], "Ed25519") {
		t.Fatalf("unexpected GPG impact: %q", gpgAssets[0].Metadata["impact"])
	}

	dopplerAssets := ParseDopplerCryptoKeyNames("api", "prd", []string{"JWT_PRIVATE_KEY"}, now)
	if len(dopplerAssets) != 1 {
		t.Fatalf("expected 1 doppler asset, got %d", len(dopplerAssets))
	}
	if !strings.Contains(dopplerAssets[0].Metadata["impact"], "ML-DSA-65") || strings.Contains(dopplerAssets[0].Metadata["impact"], "Ed25519") {
		t.Fatalf("unexpected Doppler JWT_PRIVATE_KEY impact: %q", dopplerAssets[0].Metadata["impact"])
	}
}

func TestScanRepoSkipsObexSelfSDKAndInternals(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "obex")
	for _, dir := range []string{"internal/scanner", "internal/profile", "pkg/keyring", "sdk/ts"} {
		if err := os.MkdirAll(filepath.Join(repo, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module github.com/mars-soft/obex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "sdk/ts/keyring.mjs"), []byte("generateKeyPairSync('ed25519');\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal/profile/profile.go"), []byte("const a = \"ES256\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := ScanRepo(repo)
	if err != nil {
		t.Fatalf("ScanRepo obex self: %v", err)
	}
	if len(assets) != 0 {
		t.Fatalf("expected 0 self-scan false positives, got %+v", assets)
	}
}

func TestScanRepoSkipsDemoDataFixtures(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "web-showcase")
	if err := os.MkdirAll(filepath.Join(repo, "components"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "components/obex-demo-data.ts"), []byte("export const algs = ['RS256', 'ES256', 'aes-256-cbc'];\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := ScanRepo(repo)
	if err != nil {
		t.Fatalf("ScanRepo demo-data: %v", err)
	}
	if len(assets) != 0 {
		t.Fatalf("expected 0 findings from demo-data fixture, got %+v", assets)
	}
}
