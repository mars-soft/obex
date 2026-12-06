package keyring

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

func validateSigningEntry(entry SigningKeyEntry) error {
	switch entry.Alg {
	case AlgHS256, AlgHS384, AlgHS512:
		minLen := 32
		if entry.Alg == AlgHS384 {
			minLen = 48
		} else if entry.Alg == AlgHS512 {
			minLen = 64
		}
		raw, err := base64.RawURLEncoding.DecodeString(entry.Secret)
		defer clear(raw)
		if err != nil || len(raw) < minLen {
			return fmt.Errorf("obex: invalid %s secret", entry.Alg)
		}
		return nil
	case AlgEdDSA:
		if strings.TrimSpace(entry.PrivatePEM) == "" && strings.TrimSpace(entry.PublicPEM) == "" {
			return errors.New("obex: EdDSA key missing PEM")
		}
		if strings.TrimSpace(entry.PrivatePEM) != "" {
			b, _ := pem.Decode([]byte(entry.PrivatePEM))
			if b == nil {
				return errors.New("obex: invalid EdDSA private PEM")
			}
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			clear(b.Bytes)
			if err != nil {
				return err
			}
			if _, ok := k.(ed25519.PrivateKey); !ok {
				return errors.New("obex: key is not Ed25519")
			}
		}
		if strings.TrimSpace(entry.PublicPEM) != "" {
			b, _ := pem.Decode([]byte(entry.PublicPEM))
			if b == nil {
				return errors.New("obex: invalid EdDSA public PEM")
			}
			k, err := x509.ParsePKIXPublicKey(b.Bytes)
			if err != nil {
				return err
			}
			if _, ok := k.(ed25519.PublicKey); !ok {
				return errors.New("obex: key is not Ed25519 public")
			}
		}
		return nil
	case AlgES384:
		if strings.TrimSpace(entry.PrivatePEM) == "" && strings.TrimSpace(entry.PublicPEM) == "" {
			return errors.New("obex: ES384 key missing PEM")
		}
		if strings.TrimSpace(entry.PrivatePEM) != "" {
			b, _ := pem.Decode([]byte(entry.PrivatePEM))
			if b == nil {
				return errors.New("obex: invalid ECDSA private PEM")
			}
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			clear(b.Bytes)
			if err != nil {
				return err
			}
			priv, ok := k.(*ecdsa.PrivateKey)
			if !ok || priv.Curve != elliptic.P384() {
				return errors.New("obex: ECDSA private key curve mismatch")
			}
		}
		if strings.TrimSpace(entry.PublicPEM) != "" {
			b, _ := pem.Decode([]byte(entry.PublicPEM))
			if b == nil {
				return errors.New("obex: invalid ECDSA public PEM")
			}
			k, err := x509.ParsePKIXPublicKey(b.Bytes)
			if err != nil {
				return err
			}
			pub, ok := k.(*ecdsa.PublicKey)
			if !ok || pub.Curve != elliptic.P384() {
				return errors.New("obex: ECDSA public key curve mismatch")
			}
		}
		return nil
	case AlgMLDSA65:
		if strings.TrimSpace(entry.PrivatePEM) == "" && strings.TrimSpace(entry.PublicPEM) == "" {
			return errors.New("obex: ML-DSA-65 key missing PEM")
		}
		if strings.TrimSpace(entry.PrivatePEM) != "" {
			if _, err := parseMLDSA65PrivatePEM(entry.PrivatePEM); err != nil {
				return err
			}
		}
		if strings.TrimSpace(entry.PublicPEM) != "" {
			if _, err := parseMLDSA65PublicPEM(entry.PublicPEM); err != nil {
				return err
			}
		}
		return nil
	case AlgMLDSA87:
		if strings.TrimSpace(entry.PrivatePEM) == "" && strings.TrimSpace(entry.PublicPEM) == "" {
			return errors.New("obex: ML-DSA-87 key missing PEM")
		}
		if strings.TrimSpace(entry.PrivatePEM) != "" {
			if _, err := parseMLDSA87PrivatePEM(entry.PrivatePEM); err != nil {
				return err
			}
		}
		if strings.TrimSpace(entry.PublicPEM) != "" {
			if _, err := parseMLDSA87PublicPEM(entry.PublicPEM); err != nil {
				return err
			}
		}
		return nil
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES512":
		return nil
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedAlg, entry.Alg)
	}
}

func (k *SigningKeyring) Validate() error {
	if k.Active == "" {
		return errors.New("obex: signing keyring missing active key id")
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
		if err := validateSigningEntry(entry); err != nil {
			return fmt.Errorf("%s: %w", kid, err)
		}
	}
	return nil
}
