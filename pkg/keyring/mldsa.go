package keyring

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

type mldsaAlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

type mldsaSubjectPublicKeyInfo struct {
	Algorithm mldsaAlgorithmIdentifier
	PublicKey asn1.BitString
}

type mldsaParsedSPKI struct {
	Algorithm asn1.RawValue
	PublicKey asn1.BitString
}

type mldsaPKCS8PrivateKey struct {
	Version    int
	Algorithm  mldsaAlgorithmIdentifier
	PrivateKey []byte
}

type mldsaParsedPKCS8 struct {
	Version    int
	Algorithm  asn1.RawValue
	PrivateKey []byte
	Attributes asn1.RawValue  `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

func isMLDSA65AlgorithmIdentifier(raw asn1.RawValue) bool {
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence || !raw.IsCompound {
		return false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(raw.Bytes, &oid)
	return err == nil && len(rest) == 0 && oid.Equal(oidMLDSA65)
}

type mldsaBothPrivateKey struct {
	Seed     []byte
	Expanded []byte
}

func generateMLDSA65Key() (SigningKeyEntry, error) {
	var seed [mldsa65.SeedSize]byte
	defer clear(seed[:])
	if _, err := rand.Read(seed[:]); err != nil {
		return SigningKeyEntry{}, err
	}
	pub, _ := mldsa65.NewKeyFromSeed(&seed)

	privDER, err := marshalMLDSA65PrivateDER(&seed)
	if err != nil {
		return SigningKeyEntry{}, err
	}
	defer clear(privDER)

	pubDER, err := marshalMLDSA65PublicDER(pub)
	if err != nil {
		return SigningKeyEntry{}, err
	}

	return SigningKeyEntry{
		Alg:        AlgMLDSA65,
		PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	}, nil
}

func marshalMLDSA65PrivateDER(seed *[mldsa65.SeedSize]byte) ([]byte, error) {
	seedDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: false,
		Bytes:      seed[:],
	})
	if err != nil {
		return nil, err
	}
	defer clear(seedDER)

	return asn1.Marshal(mldsaPKCS8PrivateKey{
		Version:    0,
		Algorithm:  mldsaAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PrivateKey: seedDER,
	})
}

func marshalMLDSA65PublicDER(pub *mldsa65.PublicKey) ([]byte, error) {
	pubBytes := pub.Bytes()
	return asn1.Marshal(mldsaSubjectPublicKeyInfo{
		Algorithm: mldsaAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PublicKey: asn1.BitString{
			Bytes:     pubBytes,
			BitLength: len(pubBytes) * 8,
		},
	})
}

func parseMLDSA65PrivatePEM(pemStr string) (*mldsa65.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("obex: invalid ML-DSA-65 private PEM")
	}
	defer clear(block.Bytes)

	var pkcs8 mldsaParsedPKCS8
	rest, err := asn1.Unmarshal(block.Bytes, &pkcs8)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("obex: invalid ML-DSA-65 PKCS#8 encoding")
	}
	defer clear(pkcs8.PrivateKey)

	if pkcs8.Version != 0 && pkcs8.Version != 1 {
		return nil, errors.New("obex: unsupported ML-DSA-65 PKCS#8 version")
	}
	if !isMLDSA65AlgorithmIdentifier(pkcs8.Algorithm) {
		return nil, errors.New("obex: key is not ML-DSA-65")
	}

	return parseMLDSA65PrivateKeyBytes(pkcs8.PrivateKey)
}

func parseMLDSA65PrivateKeyBytes(rawKey []byte) (*mldsa65.PrivateKey, error) {
	var inner asn1.RawValue
	rest, err := asn1.Unmarshal(rawKey, &inner)
	if err == nil && len(rest) == 0 {
		if inner.Class == asn1.ClassContextSpecific && inner.Tag == 0 && !inner.IsCompound && len(inner.Bytes) == mldsa65.SeedSize {
			var seed [mldsa65.SeedSize]byte
			defer clear(seed[:])
			copy(seed[:], inner.Bytes)
			_, priv := mldsa65.NewKeyFromSeed(&seed)
			return priv, nil
		}
		if inner.Class == asn1.ClassUniversal && inner.Tag == asn1.TagOctetString && !inner.IsCompound && len(inner.Bytes) == mldsa65.PrivateKeySize {
			priv := new(mldsa65.PrivateKey)
			if err := priv.UnmarshalBinary(inner.Bytes); err != nil {
				return nil, err
			}
			return priv, nil
		}
		if inner.Class == asn1.ClassUniversal && inner.Tag == asn1.TagSequence && inner.IsCompound {
			var both mldsaBothPrivateKey
			bothRest, bothErr := asn1.Unmarshal(rawKey, &both)
			if bothErr != nil || len(bothRest) != 0 {
				return nil, errors.New("obex: invalid ML-DSA-65 both private key")
			}
			defer clear(both.Seed)
			defer clear(both.Expanded)
			if len(both.Seed) != mldsa65.SeedSize || len(both.Expanded) != mldsa65.PrivateKeySize {
				return nil, errors.New("obex: invalid ML-DSA-65 both key lengths")
			}
			var seed [mldsa65.SeedSize]byte
			defer clear(seed[:])
			copy(seed[:], both.Seed)
			_, priv := mldsa65.NewKeyFromSeed(&seed)
			derived := priv.Bytes()
			defer clear(derived)
			if subtle.ConstantTimeCompare(derived, both.Expanded) != 1 {
				return nil, errors.New("obex: inconsistent ML-DSA-65 seed and expanded key")
			}
			return priv, nil
		}
	}

	if len(rawKey) == mldsa65.PrivateKeySize {
		priv := new(mldsa65.PrivateKey)
		if err := priv.UnmarshalBinary(rawKey); err != nil {
			return nil, err
		}
		return priv, nil
	}

	return nil, errors.New("obex: invalid ML-DSA-65 private key payload")
}

func parseMLDSA65PublicPEM(pemStr string) (*mldsa65.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("obex: invalid ML-DSA-65 public PEM")
	}

	var spki mldsaParsedSPKI
	rest, err := asn1.Unmarshal(block.Bytes, &spki)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("obex: invalid ML-DSA-65 SPKI encoding")
	}
	if !isMLDSA65AlgorithmIdentifier(spki.Algorithm) {
		return nil, errors.New("obex: key is not ML-DSA-65 public")
	}
	if spki.PublicKey.BitLength != mldsa65.PublicKeySize*8 || len(spki.PublicKey.Bytes) != mldsa65.PublicKeySize {
		return nil, errors.New("obex: invalid ML-DSA-65 public key length")
	}

	pub := new(mldsa65.PublicKey)
	if err := pub.UnmarshalBinary(spki.PublicKey.Bytes); err != nil {
		return nil, err
	}
	return pub, nil
}

func signMLDSA65(privatePEM string, msg []byte) ([]byte, error) {
	priv, err := parseMLDSA65PrivatePEM(privatePEM)
	if err != nil {
		return nil, err
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(priv, msg, nil, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func verifyMLDSA65(publicPEM string, msg, sig []byte) error {
	if len(sig) != mldsa65.SignatureSize {
		return ErrInvalidSignature
	}
	pub, err := parseMLDSA65PublicPEM(publicPEM)
	if err != nil {
		return err
	}
	if !mldsa65.Verify(pub, msg, nil, sig) {
		return ErrInvalidSignature
	}
	return nil
}
