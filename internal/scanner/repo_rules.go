package scanner

import (
	"regexp"

	"github.com/mars-soft/obex/internal/inventory"
)

type repoRule struct {
	name      string
	purpose   string
	impact    string
	slot      string
	alg       string
	readiness inventory.Readiness
	connector string
	pattern   *regexp.Regexp
}

var defaultRepoRules = []repoRule{
	{
		name:      "ECDH / X25519 KEX",
		purpose:   "Classical ECDH/X25519 key exchange — migrate to X25519MLKEM768",
		impact:    "Replace classical ECDH and X25519 key exchange calls with hybrid ML-KEM (X25519MLKEM768).",
		slot:      "kex",
		alg:       "x25519",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+genpkey[^\n]*\bx25519\b|generateKeyPairSync\([^)]*['"]x25519['"]|createECDH\(|\becdh\.(P256|P384|P521|X25519)\b)`),
	},
	{
		name:      "RSA keygen",
		purpose:   "RSA key/cert generation command — switch to ML-DSA-65 or PQ-safe symmetric",
		impact:    "Update keygen commands in listed files.",
		slot:      "sign.tls",
		alg:       "rsa-2048",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+(genrsa|req[^\n]*rsa:\d+|genpkey[^\n]*\brsa\b)|generateKeyPairSync\([^)]*['"]rsa['"]|rsa\.GenerateKey\()`),
	},
	{
		name:      "ECC keygen (P-384/P-521)",
		purpose:   "Elliptic-curve P-384/P-521 keygen reference — migrate to ML-DSA-65 when supported",
		impact:    "Replace classical ECC keygen calls with ML-DSA-65 as ecosystem support lands.",
		slot:      "sign.tls",
		alg:       "ECDSA-P384",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+(ecparam|genpkey)[^\n]*(secp384r1|secp521r1|P-384|P-521)|generateKeyPairSync\([^)]*['"]ec['"][^\n]*(secp384r1|secp521r1|P-384|P-521))`),
	},
	{
		name:      "Ed25519 keygen",
		purpose:   "Ed25519/Ed448 keygen reference — migrate to ML-DSA-65 or CNSA 1.0 P-384 for TLS",
		impact:    "Replace Ed25519 keygen calls with ML-DSA-65 or CNSA 1.0 ECDSA P-384.",
		slot:      "sign.tls",
		alg:       "ed25519",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+genpkey[^\n]*\b(ed25519|ed448)\b|generateKeyPairSync\([^)]*['"](ed25519|ed448)['"])`),
	},
	{
		name:      "ECDSA P-256 keygen",
		purpose:   "ECDSA P-256 keygen reference — migrate to ML-DSA-65 or CNSA 1.0 ECDSA P-384",
		impact:    "Replace ECDSA P-256 keygen calls with ML-DSA-65 or CNSA 1.0 P-384.",
		slot:      "sign.tls",
		alg:       "ecdsa-p256",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)(openssl\s+(ecparam|genpkey)[^\n]*(prime256v1|secp256r1|secp256k1|P-256)|generateKeyPairSync\([^)]*['"]ec['"][^\n]*(prime256v1|secp256r1|secp256k1|P-256))`),
	},
	{
		name:      "RS256 JWT",
		purpose:   "RSA JWT signing reference — switch to ML-DSA-65 or HS256",
		impact:    "Update JWT signing/verification algorithm in listed files.",
		slot:      "sign.software",
		alg:       "RS256",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(RS256|RS384|RS512|PS256|PS384|PS512|RSA-SHA256|RSASSA-PKCS1-v1_5)\b`),
	},
	{
		name:      "ECDSA P-256",
		purpose:   "ECDSA P-256 signing/curve reference — migrate to HS256, ML-DSA-65, or P-384",
		impact:    "Replace ECDSA P-256 usage in listed files with HS256, ML-DSA-65, or CNSA 1.0 P-384.",
		slot:      "sign.software",
		alg:       "ES256",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(ES256|elliptic\.P256|secp256k1|secp256r1|prime256v1|P256\.(Signing|KeyAgreement))\b|['"]P-256['"]`),
	},
	{
		name:      "ECDSA P-384/P-521",
		purpose:   "Elliptic-curve P-384/P-521 signing reference — migrate to ML-DSA-65 or HS256",
		impact:    "Update signing/verification algorithm in listed files to ML-DSA-65 or HS256.",
		slot:      "sign.software",
		alg:       "ES384",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(ES384|ES512|ecdsa\.GenerateKey|elliptic\.P384|elliptic\.P521|secp384r1|secp521r1)\b|['"]P-(384|521)['"]`),
	},
	{
		name:      "Ed25519 / EdDSA",
		purpose:   "Ed25519 signing reference — migrate to ML-DSA-65 or HS256",
		impact:    "Update signing/verification algorithm in listed files to ML-DSA-65 or HS256.",
		slot:      "sign.software",
		alg:       "EdDSA",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(EdDSA|ed25519\.GenerateKey|ed25519\.Sign)\b`),
	},
	{
		name:      "AES-CBC cipher",
		purpose:   "AES-CBC cipher without integrity check — switch to AES-256-GCM",
		impact:    "Migrate encryption/decryption code and re-encrypt stored blobs.",
		slot:      "aead",
		alg:       "aes-256-cbc",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\b(aes-256-cbc|aes-128-cbc|AES-CBC)\b`),
	},
	{
		name:      "Weak cipher (AES-128/ECB/DES/RC4)",
		purpose:   "Weak or 128-bit symmetric cipher — switch to 256-bit AES-256-GCM or XChaCha20-Poly1305",
		impact:    "Migrate encryption/decryption code to 256-bit AEAD and re-encrypt stored blobs.",
		slot:      "aead",
		alg:       "aes-128-gcm",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(?i)\b(aes-128-gcm|aes-128-ctr|aes-128-ecb|aes-256-ecb|des-ede3|des-cbc|3des|rc4)\b|"crypto/(des|rc4)"`),
	},
	{
		name:      "Fernet cipher",
		purpose:   "128-bit Fernet encryption — migrate to 256-bit AES-GCM",
		impact:    "Migrate encryption code and re-encrypt stored values.",
		slot:      "aead",
		alg:       "fernet",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`\bFernet\(`),
	},
	{
		name:      "Weak hash (MD5/SHA-1)",
		purpose:   "Weak MD5/SHA-1 hash primitive — switch to SHA-256, SHA-384, or BLAKE3",
		impact:    "Replace MD5/SHA-1 digest calls with SHA-256 or stronger.",
		slot:      "hash",
		alg:       "sha1",
		readiness: inventory.ReadinessNeedsRefactor,
		connector: "keyring-file",
		pattern:   regexp.MustCompile(`(\b(md5\.New|md5\.Sum|sha1\.New|sha1\.Sum)\b|createHash\(['"](md5|sha1|sha-1)['"]\)|hashlib\.(md5|sha1)\(|"crypto/(md5|sha1)"|MessageDigest\.getInstance\(["'](MD5|SHA-1|SHA1)["']\)|\bInsecure\.(MD5|SHA1)\b)`),
	},
}
