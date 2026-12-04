package keyring

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
)

const (
	AlgHS256   = "HS256"
	AlgHS384   = "HS384"
	AlgHS512   = "HS512"
	AlgEdDSA   = "EdDSA"
	AlgES256   = "ES256"
	AlgES384   = "ES384"
	AlgMLDSA65 = "ML-DSA-65"
	AlgMLDSA87 = "ML-DSA-87"
)

var (
	ErrInvalidToken     = errors.New("obex: invalid signed token")
	ErrInvalidSignature = errors.New("obex: invalid signature")
)

type SigningKeyEntry struct {
	Alg         string `json:"alg"`
	Secret      string `json:"secret,omitempty"`
	PrivatePEM  string `json:"privatePem,omitempty"`
	PublicPEM   string `json:"publicPem,omitempty"`
	RetireAfter string `json:"retireAfter,omitempty"`
}

type SigningKeyring struct {
	Active       string                     `json:"active"`
	AllowedAlgs  []string                   `json:"allowedAlgs,omitempty"`
	RetirePolicy string                     `json:"retirePolicy,omitempty"`
	GraceSeconds int64                      `json:"graceSeconds,omitempty"`
	Keys         map[string]SigningKeyEntry `json:"keys"`
}

type tokenHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func GenerateSigningKey(alg string) (SigningKeyEntry, error) {
	switch alg {
	case AlgHS256:
		return generateHMACKey(AlgHS256, 32)
	case AlgHS384:
		return generateHMACKey(AlgHS384, 48)
	case AlgHS512:
		return generateHMACKey(AlgHS512, 64)
	case AlgEdDSA:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return SigningKeyEntry{}, err
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return SigningKeyEntry{}, err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return SigningKeyEntry{}, err
		}
		return SigningKeyEntry{
			Alg:        AlgEdDSA,
			PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
			PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		}, nil
	case AlgES256:
		return generateECDSAKey(AlgES256, elliptic.P256())
	case AlgES384:
		return generateECDSAKey(AlgES384, elliptic.P384())
	case AlgMLDSA65:
		return generateMLDSA65Key()
	case AlgMLDSA87:
		return generateMLDSA87Key()
	default:
		return SigningKeyEntry{}, fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg)
	}
}

func generateHMACKey(alg string, size int) (SigningKeyEntry, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return SigningKeyEntry{}, err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	return SigningKeyEntry{Alg: alg, Secret: enc}, nil
}

func generateECDSAKey(alg string, curve elliptic.Curve) (SigningKeyEntry, error) {
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return SigningKeyEntry{}, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return SigningKeyEntry{}, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return SigningKeyEntry{}, err
	}
	return SigningKeyEntry{
		Alg:        alg,
		PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	}, nil
}

func ParseSigningKeyring(data []byte) (*SigningKeyring, error) {
	var kr SigningKeyring
	if err := json.Unmarshal(data, &kr); err != nil {
		return nil, err
	}
	if kr.Active == "" {
		return nil, errors.New("obex: signing keyring missing active key id")
	}
	if _, ok := kr.Keys[kr.Active]; !ok {
		return nil, fmt.Errorf("%w: active %s", ErrUnknownKey, kr.Active)
	}
	if err := ValidateRetireConfig(kr.RetirePolicy, kr.GraceSeconds); err != nil {
		return nil, err
	}
	return &kr, nil
}

func (k *SigningKeyring) isAllowed(alg string) bool {
	if len(k.AllowedAlgs) == 0 {
		switch alg {
		case AlgHS256, AlgHS384, AlgHS512, AlgEdDSA, AlgES256, AlgES384, AlgMLDSA65, AlgMLDSA87:
			return true
		default:
			return false
		}
	}
	for _, a := range k.AllowedAlgs {
		if a == alg {
			return true
		}
	}
	return false
}

func (k *SigningKeyring) Sign(payload []byte) (string, error) {
	entry, ok := k.Keys[k.Active]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnknownKey, k.Active)
	}
	if !k.isAllowed(entry.Alg) {
		return "", fmt.Errorf("%w: %s", ErrAlgorithmBanned, entry.Alg)
	}
	hdrBytes, err := json.Marshal(tokenHeader{Alg: entry.Alg, Kid: k.Active, Typ: "obex+tok"})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payload)

	sig, err := signBytes(entry, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (k *SigningKeyring) Verify(token string) ([]byte, string, string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, "", "", ErrInvalidToken
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", "", ErrInvalidToken
	}
	var hdr tokenHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, "", "", ErrInvalidToken
	}
	if !k.isAllowed(hdr.Alg) {
		return nil, "", "", fmt.Errorf("%w: %s", ErrAlgorithmBanned, hdr.Alg)
	}
	entry, ok := k.Keys[hdr.Kid]
	if !ok {
		return nil, "", "", fmt.Errorf("%w: %s", ErrUnknownKey, hdr.Kid)
	}
	if entry.Alg != hdr.Alg {
		return nil, "", "", fmt.Errorf("%w: algorithm mismatch", ErrInvalidToken)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, "", "", ErrInvalidToken
	}
	signingInput := parts[0] + "." + parts[1]
	if err := verifyBytes(entry, []byte(signingInput), sig); err != nil {
		return nil, "", "", err
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, "", "", ErrInvalidToken
	}
	return payload, hdr.Kid, hdr.Alg, nil
}

func signHMAC(secret string, minBytes int, h func() hash.Hash, msg []byte) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(raw) < minBytes {
		clear(raw)
		return nil, errors.New("obex: invalid HMAC secret")
	}
	defer clear(raw)
	mac := hmac.New(h, raw)
	mac.Write(msg)
	return mac.Sum(nil), nil
}

func signECDSA(privatePEM string, expectedCurve elliptic.Curve, digest []byte, partSize int) ([]byte, error) {
	block, _ := pem.Decode([]byte(privatePEM))
	if block == nil {
		return nil, errors.New("obex: invalid ECDSA private PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("obex: key is not ECDSA")
	}
	if priv.Curve != expectedCurve {
		return nil, errors.New("obex: ECDSA private key curve mismatch")
	}
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, partSize*2)
	r.FillBytes(out[:partSize])
	s.FillBytes(out[partSize:])
	return out, nil
}

func verifyECDSA(publicPEM string, expectedCurve elliptic.Curve, digest, sig []byte, partSize int) error {
	if len(sig) != partSize*2 {
		return ErrInvalidSignature
	}
	block, _ := pem.Decode([]byte(publicPEM))
	if block == nil {
		return errors.New("obex: invalid ECDSA public PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("obex: key is not ECDSA public")
	}
	if pub.Curve != expectedCurve {
		return errors.New("obex: ECDSA public key curve mismatch")
	}
	r := new(big.Int).SetBytes(sig[:partSize])
	s := new(big.Int).SetBytes(sig[partSize:])
	if !ecdsa.Verify(pub, digest, r, s) {
		return ErrInvalidSignature
	}
	return nil
}

func signBytes(entry SigningKeyEntry, msg []byte) ([]byte, error) {
	switch entry.Alg {
	case AlgHS256:
		return signHMAC(entry.Secret, 32, sha256.New, msg)
	case AlgHS384:
		return signHMAC(entry.Secret, 48, sha512.New384, msg)
	case AlgHS512:
		return signHMAC(entry.Secret, 64, sha512.New, msg)
	case AlgEdDSA:
		block, _ := pem.Decode([]byte(entry.PrivatePEM))
		if block == nil {
			return nil, errors.New("obex: invalid EdDSA private PEM")
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("obex: key is not Ed25519")
		}
		return ed25519.Sign(priv, msg), nil
	case AlgES256:
		digest := sha256.Sum256(msg)
		return signECDSA(entry.PrivatePEM, elliptic.P256(), digest[:], 32)
	case AlgES384:
		digest := sha512.Sum384(msg)
		return signECDSA(entry.PrivatePEM, elliptic.P384(), digest[:], 48)
	case AlgMLDSA65:
		return signMLDSA65(entry.PrivatePEM, msg)
	case AlgMLDSA87:
		return signMLDSA87(entry.PrivatePEM, msg)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlg, entry.Alg)
	}
}

func verifyBytes(entry SigningKeyEntry, msg, sig []byte) error {
	switch entry.Alg {
	case AlgHS256, AlgHS384, AlgHS512:
		expected, err := signBytes(entry, msg)
		if err != nil {
			return err
		}
		if !hmac.Equal(expected, sig) {
			return ErrInvalidSignature
		}
		return nil
	case AlgEdDSA:
		block, _ := pem.Decode([]byte(entry.PublicPEM))
		if block == nil {
			return errors.New("obex: invalid EdDSA public PEM")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return err
		}
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return errors.New("obex: key is not Ed25519 public")
		}
		if !ed25519.Verify(pub, msg, sig) {
			return ErrInvalidSignature
		}
		return nil
	case AlgES256:
		digest := sha256.Sum256(msg)
		return verifyECDSA(entry.PublicPEM, elliptic.P256(), digest[:], sig, 32)
	case AlgES384:
		digest := sha512.Sum384(msg)
		return verifyECDSA(entry.PublicPEM, elliptic.P384(), digest[:], sig, 48)
	case AlgMLDSA65:
		return verifyMLDSA65(entry.PublicPEM, msg, sig)
	case AlgMLDSA87:
		return verifyMLDSA87(entry.PublicPEM, msg, sig)
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedAlg, entry.Alg)
	}
}

func (k *SigningKeyring) Stage(kid string, entry SigningKeyEntry) error {
	if _, exists := k.Keys[kid]; exists {
		return fmt.Errorf("obex: key id already exists: %s", kid)
	}
	if k.Keys == nil {
		k.Keys = map[string]SigningKeyEntry{}
	}
	k.Keys[kid] = entry
	return nil
}

func (k *SigningKeyring) Promote(kid string) error {
	entry, ok := k.Keys[kid]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownKey, kid)
	}
	entry.RetireAfter = ""
	k.Keys[kid] = entry
	k.Active = kid
	return nil
}

func (k *SigningKeyring) Retire(kid string) error {
	if kid == k.Active {
		return errors.New("obex: cannot retire active signing key")
	}
	delete(k.Keys, kid)
	return nil
}
