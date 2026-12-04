package helpergen

import "fmt"

func renderGoHelper(pkgName, envVar, defaultFile string) string {
	return fmt.Sprintf(`package %s

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
)

const ObexManagedCryptoMarker = "OBEX_MANAGED_CRYPTO_HELPER"

const (
	defaultEnvVar   = %q
	defaultFilePath = %q
	envelopeVer     = "v1"
)

type SigningKeyEntry struct {
	Alg        string `+"`json:\"alg\"`"+`
	Secret     string `+"`json:\"secret,omitempty\"`"+`
	PrivatePEM string `+"`json:\"privatePem,omitempty\"`"+`
	PublicPEM  string `+"`json:\"publicPem,omitempty\"`"+`
}

type Signer struct {
	Active      string                     `+"`json:\"active\"`"+`
	AllowedAlgs []string                   `+"`json:\"allowedAlgs,omitempty\"`"+`
	Keys        map[string]SigningKeyEntry `+"`json:\"keys\"`"+`
}

type AEADKeyEntry struct {
	Alg string `+"`json:\"alg\"`"+`
	Key string `+"`json:\"key\"`"+`
}

type Cipher struct {
	Active      string                  `+"`json:\"active\"`"+`
	AllowedAlgs []string                `+"`json:\"allowedAlgs,omitempty\"`"+`
	Keys        map[string]AEADKeyEntry `+"`json:\"keys\"`"+`
}

func loadRaw(envVar, filePath string) ([]byte, error) {
	if envVar == "" {
		envVar = defaultEnvVar
	}
	if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
		return []byte(v), nil
	}
	if filePath == "" {
		filePath = strings.TrimSpace(os.Getenv("OBEX_KEYRING_PATH"))
	}
	if filePath == "" {
		filePath = defaultFilePath
	}
	return os.ReadFile(filePath)
}

func LoadSigner(envVar, filePath string) (*Signer, error) {
	raw, err := loadRaw(envVar, filePath)
	if err != nil {
		return nil, err
	}
	var s Signer
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	if s.Active == "" || s.Keys[s.Active].Alg == "" {
		return nil, errors.New("obex: signing keyring missing active key")
	}
	return &s, nil
}

func LoadCipher(envVar, filePath string) (*Cipher, error) {
	raw, err := loadRaw(envVar, filePath)
	if err != nil {
		return nil, err
	}
	var c Cipher
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.Active == "" || c.Keys[c.Active].Key == "" {
		return nil, errors.New("obex: aead keyring missing active key")
	}
	return &c, nil
}

func isAlgAllowed(allowed []string, defaults []string, alg string) bool {
	list := allowed
	if len(list) == 0 {
		list = defaults
	}
	for _, a := range list {
		if a == alg {
			return true
		}
	}
	return false
}

func (s *Signer) SignToken(payload []byte) (string, error) {
	entry, ok := s.Keys[s.Active]
	if !ok {
		return "", errors.New("obex: unknown active key id")
	}
	if !isAlgAllowed(s.AllowedAlgs, []string{"EdDSA", "ES256", "HS256"}, entry.Alg) {
		return "", fmt.Errorf("obex: algorithm disallowed by policy: %%s", entry.Alg)
	}
	hdrBytes, _ := json.Marshal(map[string]string{"alg": entry.Alg, "kid": s.Active, "typ": "JWT"})
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payload)
	var sig []byte
	switch entry.Alg {
	case "HS256":
		if strings.TrimSpace(entry.Secret) == "" {
			return "", errors.New("obex: missing HS256 secret")
		}
		sec, err := base64.RawURLEncoding.DecodeString(entry.Secret)
		if err != nil || len(sec) == 0 {
			return "", errors.New("obex: invalid HS256 secret")
		}
		mac := hmac.New(sha256.New, sec)
		mac.Write([]byte(signingInput))
		sig = mac.Sum(nil)
	case "EdDSA":
		block, _ := pem.Decode([]byte(entry.PrivatePEM))
		if block == nil {
			return "", errors.New("obex: invalid EdDSA privatePem")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return "", err
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return "", errors.New("obex: expected ed25519 private key")
		}
		sig = ed25519.Sign(priv, []byte(signingInput))
	case "ES256":
		block, _ := pem.Decode([]byte(entry.PrivatePEM))
		if block == nil {
			return "", errors.New("obex: invalid ES256 privatePem")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return "", err
		}
		priv, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return "", errors.New("obex: expected ecdsa private key")
		}
		h := sha256.Sum256([]byte(signingInput))
		r, sv, err := ecdsa.Sign(rand.Reader, priv, h[:])
		if err != nil {
			return "", err
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		sv.FillBytes(sig[32:])
	default:
		return "", fmt.Errorf("obex: unsupported signing alg: %%s", entry.Alg)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (s *Signer) VerifyToken(token string) ([]byte, string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, "", errors.New("obex: invalid token")
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", err
	}
	var hdr struct {
		Alg string `+"`json:\"alg\"`"+`
		Kid string `+"`json:\"kid\"`"+`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return nil, "", err
	}
	entry, ok := s.Keys[hdr.Kid]
	if !ok || entry.Alg != hdr.Alg || !isAlgAllowed(s.AllowedAlgs, []string{"EdDSA", "ES256", "HS256"}, hdr.Alg) {
		return nil, "", errors.New("obex: unknown key or disallowed alg")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, "", err
	}
	signingInput := parts[0] + "." + parts[1]
	switch entry.Alg {
	case "HS256":
		if strings.TrimSpace(entry.Secret) == "" {
			return nil, "", errors.New("obex: missing HS256 secret")
		}
		sec, err := base64.RawURLEncoding.DecodeString(entry.Secret)
		if err != nil || len(sec) == 0 {
			return nil, "", errors.New("obex: invalid HS256 secret")
		}
		mac := hmac.New(sha256.New, sec)
		mac.Write([]byte(signingInput))
		if !hmac.Equal(mac.Sum(nil), sig) {
			return nil, "", errors.New("obex: invalid signature")
		}
	case "EdDSA":
		block, _ := pem.Decode([]byte(entry.PublicPEM))
		if block == nil {
			return nil, "", errors.New("obex: invalid EdDSA publicPem")
		}
		pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, "", err
		}
		pub, ok := pubAny.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, []byte(signingInput), sig) {
			return nil, "", errors.New("obex: invalid signature")
		}
	case "ES256":
		if len(sig) != 64 {
			return nil, "", errors.New("obex: invalid ES256 signature length")
		}
		block, _ := pem.Decode([]byte(entry.PublicPEM))
		if block == nil {
			return nil, "", errors.New("obex: invalid ES256 publicPem")
		}
		pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, "", err
		}
		pub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			return nil, "", errors.New("obex: expected ecdsa public key")
		}
		h := sha256.Sum256([]byte(signingInput))
		r := new(big.Int).SetBytes(sig[:32])
		sv := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, h[:], r, sv) {
			return nil, "", errors.New("obex: invalid signature")
		}
	default:
		return nil, "", fmt.Errorf("obex: unsupported signing alg: %%s", entry.Alg)
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	return body, hdr.Kid, err
}

func (s *Signer) VerifyTokenWithFallback(token string, legacy func(string) ([]byte, error)) ([]byte, string, error) {
	if body, kid, err := s.VerifyToken(token); err == nil {
		return body, kid, nil
	} else if legacy != nil {
		if lbody, lerr := legacy(token); lerr == nil {
			return lbody, "legacy", nil
		}
		return nil, "", err
	} else {
		return nil, "", err
	}
}

func (c *Cipher) SealData(plaintext, aad []byte) (string, error) {
	entry, ok := c.Keys[c.Active]
	if !ok {
		return "", errors.New("obex: unknown active key id")
	}
	if entry.Alg != "aes-256-gcm" || !isAlgAllowed(c.AllowedAlgs, []string{"aes-256-gcm"}, entry.Alg) {
		return "", fmt.Errorf("obex: algorithm disallowed by policy: %%s", entry.Alg)
	}
	rawKey, err := base64.RawURLEncoding.DecodeString(entry.Key)
	if err != nil || len(rawKey) != 32 {
		return "", errors.New("obex: invalid 32-byte key")
	}
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	ct := sealed[:len(sealed)-16]
	tag := sealed[len(sealed)-16:]
	return strings.Join([]string{
		envelopeVer,
		entry.Alg,
		c.Active,
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(ct),
		base64.RawURLEncoding.EncodeToString(tag),
	}, ":"), nil
}

func (c *Cipher) OpenData(envelope string, aad []byte) ([]byte, string, error) {
	parts := strings.Split(envelope, ":")
	if len(parts) != 6 || parts[0] != envelopeVer {
		return nil, "", errors.New("obex: invalid aead envelope")
	}
	entry, ok := c.Keys[parts[2]]
	if !ok || entry.Alg != "aes-256-gcm" || entry.Alg != parts[1] || !isAlgAllowed(c.AllowedAlgs, []string{"aes-256-gcm"}, parts[1]) {
		return nil, "", errors.New("obex: unknown key or disallowed alg")
	}
	rawKey, err := base64.RawURLEncoding.DecodeString(entry.Key)
	if err != nil || len(rawKey) != 32 {
		return nil, "", errors.New("obex: invalid 32-byte key")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return nil, "", err
	}
	ct, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		return nil, "", err
	}
	tag, err := base64.RawURLEncoding.DecodeString(parts[5])
	if err != nil {
		return nil, "", err
	}
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	if len(nonce) != gcm.NonceSize() || len(tag) != gcm.Overhead() {
		return nil, "", errors.New("obex: malformed nonce or tag")
	}
	pt, err := gcm.Open(nil, nonce, append(ct, tag...), aad)
	return pt, parts[2], err
}

func (c *Cipher) NeedsReencrypt(envelope string) bool {
	parts := strings.Split(envelope, ":")
	return len(parts) != 6 || parts[0] != envelopeVer || parts[2] != c.Active
}
`, pkgName, envVar, defaultFile)
}
