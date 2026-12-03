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
		"src/jwt_ecc.ts":     "export const signAlg = 'ES384';\n",
		"src/ed_sign.go":     "_, priv, _ := ed25519.GenerateKey(nil)\n",
		"src/ed_sign2.go":    "sig := ed25519.Sign(priv, msg)\n",
		"src/ec_sign.go":     "_, _ = ecdsa.GenerateKey(elliptic.P256(), nil)\n",
		"src/curve.ts":       "export const curve = 'secp256k1';\n",
		"src/curve384.ts":    "export const curve = 'secp384r1';\n",
		"src/curve521.ts":    "export const curve = 'secp521r1';\n",
		"src/gen_ec.sh":      "openssl ecparam -name prime256v1 -genkey -noout -out ec.pem\n",
		"src/gen_ed.sh":      "openssl genpkey -algorithm ED25519 -out ed.pem\n",
		"src/gen_ed_low.sh":  "openssl genpkey -algorithm ed25519 -out ed_low.pem\n",
		"src/gen_x25519.sh":  "openssl genpkey -algorithm x25519 -out x.pem\n",
		"src/node_ec.js":     "const kp = crypto.generateKeyPairSync('x25519');\n",
		"src/node_ecdh.js":   "const ecdh = crypto.createECDH('secp256k1');\n",
		"src/go_ecdh.go":     "priv, _ := ecdh.X25519().GenerateKey(nil)\n",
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
	for _, wantFile := range []string{"src/gen_rsa.sh", "src/gen_rsa_low.sh"} {
		if !strings.Contains(rsaKeygen.Metadata["files"], wantFile) {
			t.Fatalf("expected RSA keygen to include %s, got %q", wantFile, rsaKeygen.Metadata["files"])
		}
	}

	eccSign, ok := byKey["sign.software|ES256"]
	if !ok {
		t.Fatalf("expected sign.software|ES256 ECC signing asset, got %+v", assets)
	}
	if !strings.Contains(eccSign.Metadata["purpose"], "ML-DSA-65") || !strings.Contains(eccSign.Metadata["impact"], "ML-DSA-65") {
		t.Fatalf("unexpected ECC signing metadata: %+v", eccSign.Metadata)
	}
	for _, wantFile := range []string{"src/jwt_ecc.ts", "src/ed_sign.go", "src/ed_sign2.go", "src/ec_sign.go", "src/curve.ts", "src/curve384.ts", "src/curve521.ts"} {
		if !strings.Contains(eccSign.Metadata["files"], wantFile) {
			t.Fatalf("expected ECC signing to include %s, got %q", wantFile, eccSign.Metadata["files"])
		}
	}
	for _, noDoubleCount := range []string{"src/clean_pq.ts", "src/gen_ec.sh", "src/node_ecdh.js", "src/go_ecdh.go", "src/node_ec.js"} {
		if strings.Contains(eccSign.Metadata["files"], noDoubleCount) {
			t.Fatalf("file %s should not be double-counted under sign.software|ES256: %q", noDoubleCount, eccSign.Metadata["files"])
		}
	}

	eccKeygen, ok := byKey["sign.tls|ecdsa-p256"]
	if !ok {
		t.Fatalf("expected sign.tls|ecdsa-p256 ECC keygen asset, got %+v", assets)
	}
	if !strings.Contains(eccKeygen.Metadata["purpose"], "ML-DSA-65") {
		t.Fatalf("unexpected ECC keygen purpose: %q", eccKeygen.Metadata["purpose"])
	}
	for _, wantFile := range []string{"src/gen_ec.sh", "src/gen_ed.sh", "src/gen_ed_low.sh"} {
		if !strings.Contains(eccKeygen.Metadata["files"], wantFile) {
			t.Fatalf("expected ECC keygen to include %s, got %q", wantFile, eccKeygen.Metadata["files"])
		}
	}
	for _, kexOnly := range []string{"src/gen_x25519.sh", "src/node_ec.js", "src/node_ecdh.js", "src/go_ecdh.go"} {
		if strings.Contains(eccKeygen.Metadata["files"], kexOnly) {
			t.Fatalf("KEX file %s should not be mapped to sign.tls|ecdsa-p256: %q", kexOnly, eccKeygen.Metadata["files"])
		}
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
