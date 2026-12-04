package keyring

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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
	"strings"
)

const (
	AlgHS256   = "HS256"
	AlgEdDSA   = "EdDSA"
	AlgES256   = "ES256"
	AlgMLDSA65 = "ML-DSA-65"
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
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return SigningKeyEntry{}, err
		}
		enc := base64.RawURLEncoding.EncodeToString(raw)
		clear(raw)
		return SigningKeyEntry{Alg: AlgHS256, Secret: enc}, nil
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
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
			Alg:        AlgES256,
			PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
			PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		}, nil
	case AlgMLDSA65:
		return generateMLDSA65Key()
	default:
		return SigningKeyEntry{}, fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg)
	}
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
	return &kr, nil
}

func (k *SigningKeyring) isAllowed(alg string) bool {
	if len(k.AllowedAlgs) == 0 {
		return alg == AlgHS256 || alg == AlgEdDSA || alg == AlgES256 || alg == AlgMLDSA65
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

func signBytes(entry SigningKeyEntry, msg []byte) ([]byte, error) {
	switch entry.Alg {
	case AlgHS256:
		raw, err := base64.RawURLEncoding.DecodeString(entry.Secret)
		if err != nil || len(raw) < 32 {
			clear(raw)
			return nil, errors.New("obex: invalid HS256 secret")
		}
		defer clear(raw)
		mac := hmac.New(sha256.New, raw)
		mac.Write(msg)
		return mac.Sum(nil), nil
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
		block, _ := pem.Decode([]byte(entry.PrivatePEM))
		if block == nil {
			return nil, errors.New("obex: invalid ES256 private PEM")
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("obex: key is not ECDSA")
		}
		digest := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	case AlgMLDSA65:
		return signMLDSA65(entry.PrivatePEM, msg)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlg, entry.Alg)
	}
}

func verifyBytes(entry SigningKeyEntry, msg, sig []byte) error {
	switch entry.Alg {
	case AlgHS256:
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
		if len(sig) != 64 {
			return ErrInvalidSignature
		}
		block, _ := pem.Decode([]byte(entry.PublicPEM))
		if block == nil {
			return errors.New("obex: invalid ES256 public PEM")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return err
		}
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("obex: key is not ECDSA public")
		}
		digest := sha256.Sum256(msg)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return ErrInvalidSignature
		}
		return nil
	case AlgMLDSA65:
		return verifyMLDSA65(entry.PublicPEM, msg, sig)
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
	if _, ok := k.Keys[kid]; !ok {
		return fmt.Errorf("%w: %s", ErrUnknownKey, kid)
	}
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
