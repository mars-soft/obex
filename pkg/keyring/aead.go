package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	AlgAES256GCM         = "aes-256-gcm"
	AlgChaCha20Poly1305  = "chacha20-poly1305"
	AlgXChaCha20Poly1305 = "xchacha20-poly1305"
	envelopeVer          = "v1"
)

var (
	ErrInvalidEnvelope = errors.New("obex: invalid aead envelope")
	ErrUnknownKey      = errors.New("obex: unknown key id")
	ErrUnsupportedAlg  = errors.New("obex: unsupported algorithm")
	ErrAlgorithmBanned = errors.New("obex: algorithm disallowed by policy")
)

type AEADKeyEntry struct {
	Alg         string `json:"alg"`
	Key         string `json:"key"`
	RetireAfter string `json:"retireAfter,omitempty"`
}

type AEADKeyring struct {
	Active       string                  `json:"active"`
	AllowedAlgs  []string                `json:"allowedAlgs,omitempty"`
	RetirePolicy string                  `json:"retirePolicy,omitempty"`
	GraceSeconds int64                   `json:"graceSeconds,omitempty"`
	Keys         map[string]AEADKeyEntry `json:"keys"`
}

func isSupportedAEADAlg(alg string) bool {
	switch alg {
	case AlgAES256GCM, AlgChaCha20Poly1305, AlgXChaCha20Poly1305:
		return true
	default:
		return false
	}
}

func newAEADCipher(alg string, rawKey []byte) (cipher.AEAD, error) {
	switch alg {
	case AlgAES256GCM:
		block, err := aes.NewCipher(rawKey)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case AlgChaCha20Poly1305:
		return chacha20poly1305.New(rawKey)
	case AlgXChaCha20Poly1305:
		return chacha20poly1305.NewX(rawKey)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg)
	}
}

func GenerateAEADKey(alg string) (AEADKeyEntry, error) {
	if !isSupportedAEADAlg(alg) {
		return AEADKeyEntry{}, fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return AEADKeyEntry{}, err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	return AEADKeyEntry{Alg: alg, Key: enc}, nil
}

func ParseAEADKeyring(data []byte) (*AEADKeyring, error) {
	var kr AEADKeyring
	if err := json.Unmarshal(data, &kr); err != nil {
		return nil, err
	}
	if err := kr.Validate(); err != nil {
		return nil, err
	}
	return &kr, nil
}

func (k *AEADKeyring) Validate() error {
	if k.Active == "" {
		return errors.New("obex: keyring missing active key id")
	}
	if err := validateKeyID(k.Active); err != nil {
		return err
	}
	if _, ok := k.Keys[k.Active]; !ok {
		return fmt.Errorf("%w: active %s", ErrUnknownKey, k.Active)
	}
	if err := ValidateRetireConfig(k.RetirePolicy, k.GraceSeconds); err != nil {
		return err
	}
	for kid, entry := range k.Keys {
		if err := validateKeyID(kid); err != nil {
			return err
		}
		if err := validateRetireAfter(entry.RetireAfter); err != nil {
			return err
		}
		if !isSupportedAEADAlg(entry.Alg) {
			return fmt.Errorf("%w: %s on %s", ErrUnsupportedAlg, entry.Alg, kid)
		}
		raw, err := base64.RawURLEncoding.DecodeString(entry.Key)
		if err != nil || len(raw) != 32 {
			clear(raw)
			return fmt.Errorf("obex: invalid 32-byte key for %s", kid)
		}
		clear(raw)
	}
	return nil
}

func (k *AEADKeyring) isAllowed(alg string) bool {
	if len(k.AllowedAlgs) == 0 {
		return isSupportedAEADAlg(alg)
	}
	for _, a := range k.AllowedAlgs {
		if a == alg {
			return true
		}
	}
	return false
}

func (k *AEADKeyring) Seal(plaintext, aad []byte) (string, error) {
	if err := validateKeyID(k.Active); err != nil {
		return "", err
	}
	entry, ok := k.Keys[k.Active]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnknownKey, k.Active)
	}
	if !k.isAllowed(entry.Alg) {
		return "", fmt.Errorf("%w: %s", ErrAlgorithmBanned, entry.Alg)
	}
	rawKey, err := base64.RawURLEncoding.DecodeString(entry.Key)
	if err != nil || len(rawKey) != 32 {
		clear(rawKey)
		return "", errors.New("obex: invalid 32-byte key")
	}
	defer clear(rawKey)

	aead, err := newAEADCipher(entry.Alg, rawKey)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nonce, plaintext, aad)
	tagSize := aead.Overhead()
	ct := sealed[:len(sealed)-tagSize]
	tag := sealed[len(sealed)-tagSize:]

	return strings.Join([]string{
		envelopeVer,
		entry.Alg,
		k.Active,
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(ct),
		base64.RawURLEncoding.EncodeToString(tag),
	}, ":"), nil
}

func (k *AEADKeyring) Open(envelope string, aad []byte) ([]byte, string, error) {
	parts := strings.Split(envelope, ":")
	if len(parts) != 6 || parts[0] != envelopeVer {
		return nil, "", ErrInvalidEnvelope
	}
	alg, kid := parts[1], parts[2]
	if !k.isAllowed(alg) {
		return nil, "", fmt.Errorf("%w: %s", ErrAlgorithmBanned, alg)
	}
	entry, ok := k.Keys[kid]
	if !ok {
		return nil, "", fmt.Errorf("%w: %s", ErrUnknownKey, kid)
	}
	if entry.Alg != alg {
		return nil, "", fmt.Errorf("%w: header %s != key %s", ErrInvalidEnvelope, alg, entry.Alg)
	}
	if isEntryRetired(kid, k.Active, entry.RetireAfter, time.Now().UTC()) {
		return nil, "", fmt.Errorf("%w: %s", ErrKeyRetired, kid)
	}

	rawKey, err := base64.RawURLEncoding.DecodeString(entry.Key)
	if err != nil || len(rawKey) != 32 {
		clear(rawKey)
		return nil, "", errors.New("obex: invalid 32-byte key")
	}
	defer clear(rawKey)

	aead, err := newAEADCipher(entry.Alg, rawKey)
	if err != nil {
		return nil, "", err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(nonce) != aead.NonceSize() {
		return nil, "", ErrInvalidEnvelope
	}
	ct, err := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil {
		return nil, "", ErrInvalidEnvelope
	}
	tag, err := base64.RawURLEncoding.DecodeString(parts[5])
	if err != nil || len(tag) != aead.Overhead() {
		return nil, "", ErrInvalidEnvelope
	}

	combined := make([]byte, len(ct)+len(tag))
	copy(combined, ct)
	copy(combined[len(ct):], tag)

	pt, err := aead.Open(nil, nonce, combined, aad)
	if err != nil {
		return nil, "", err
	}
	return pt, kid, nil
}

func (k *AEADKeyring) Stage(kid string, entry AEADKeyEntry) error {
	if err := validateKeyID(kid); err != nil {
		return err
	}
	if err := validateRetireAfter(entry.RetireAfter); err != nil {
		return err
	}
	if !isSupportedAEADAlg(entry.Alg) {
		return fmt.Errorf("%w: %s on %s", ErrUnsupportedAlg, entry.Alg, kid)
	}
	raw, err := base64.RawURLEncoding.DecodeString(entry.Key)
	if err != nil || len(raw) != 32 {
		clear(raw)
		return fmt.Errorf("obex: invalid 32-byte key for %s", kid)
	}
	clear(raw)
	if _, exists := k.Keys[kid]; exists {
		return fmt.Errorf("obex: key id already exists: %s", kid)
	}
	if k.Keys == nil {
		k.Keys = map[string]AEADKeyEntry{}
	}
	k.Keys[kid] = entry
	return k.Validate()
}

func (k *AEADKeyring) Promote(kid string) error {
	entry, ok := k.Keys[kid]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownKey, kid)
	}
	entry.RetireAfter = ""
	k.Keys[kid] = entry
	k.Active = kid
	return k.Validate()
}

func (k *AEADKeyring) Retire(kid string) error {
	if kid == k.Active {
		return errors.New("obex: cannot retire active key")
	}
	delete(k.Keys, kid)
	return nil
}
