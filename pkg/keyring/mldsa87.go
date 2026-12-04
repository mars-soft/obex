package keyring

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

var oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

func isMLDSA87AlgorithmIdentifier(raw asn1.RawValue) bool {
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence || !raw.IsCompound {
		return false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(raw.Bytes, &oid)
	return err == nil && len(rest) == 0 && oid.Equal(oidMLDSA87)
}

func generateMLDSA87Key() (SigningKeyEntry, error) {
	var seed [mldsa87.SeedSize]byte
	defer clear(seed[:])
	if _, err := rand.Read(seed[:]); err != nil {
		return SigningKeyEntry{}, err
	}
	pub, _ := mldsa87.NewKeyFromSeed(&seed)

	privDER, err := marshalMLDSA87PrivateDER(&seed)
	if err != nil {
		return SigningKeyEntry{}, err
	}
	defer clear(privDER)

	pubDER, err := marshalMLDSA87PublicDER(pub)
	if err != nil {
		return SigningKeyEntry{}, err
	}

	return SigningKeyEntry{
		Alg:        AlgMLDSA87,
		PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	}, nil
}

func marshalMLDSA87PrivateDER(seed *[mldsa87.SeedSize]byte) ([]byte, error) {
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
		Algorithm:  mldsaAlgorithmIdentifier{Algorithm: oidMLDSA87},
		PrivateKey: seedDER,
	})
}

func marshalMLDSA87PublicDER(pub *mldsa87.PublicKey) ([]byte, error) {
	pubBytes := pub.Bytes()
	return asn1.Marshal(mldsaSubjectPublicKeyInfo{
		Algorithm: mldsaAlgorithmIdentifier{Algorithm: oidMLDSA87},
		PublicKey: asn1.BitString{
			Bytes:     pubBytes,
			BitLength: len(pubBytes) * 8,
		},
	})
}

func parseMLDSA87PrivatePEM(pemStr string) (*mldsa87.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("obex: invalid ML-DSA-87 private PEM")
	}
	defer clear(block.Bytes)

	var pkcs8 mldsaParsedPKCS8
	rest, err := asn1.Unmarshal(block.Bytes, &pkcs8)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("obex: invalid ML-DSA-87 PKCS#8 encoding")
	}
	defer clear(pkcs8.PrivateKey)

	if pkcs8.Version != 0 && pkcs8.Version != 1 {
		return nil, errors.New("obex: unsupported ML-DSA-87 PKCS#8 version")
	}
	if !isMLDSA87AlgorithmIdentifier(pkcs8.Algorithm) {
		return nil, errors.New("obex: key is not ML-DSA-87")
	}

	return parseMLDSA87PrivateKeyBytes(pkcs8.PrivateKey)
}

func parseMLDSA87PrivateKeyBytes(rawKey []byte) (*mldsa87.PrivateKey, error) {
	var inner asn1.RawValue
	rest, err := asn1.Unmarshal(rawKey, &inner)
	if err == nil && len(rest) == 0 {
		if inner.Class == asn1.ClassContextSpecific && inner.Tag == 0 && !inner.IsCompound && len(inner.Bytes) == mldsa87.SeedSize {
			var seed [mldsa87.SeedSize]byte
			defer clear(seed[:])
			copy(seed[:], inner.Bytes)
			_, priv := mldsa87.NewKeyFromSeed(&seed)
			return priv, nil
		}
		if inner.Class == asn1.ClassUniversal && inner.Tag == asn1.TagOctetString && !inner.IsCompound && len(inner.Bytes) == mldsa87.PrivateKeySize {
			priv := new(mldsa87.PrivateKey)
			if err := priv.UnmarshalBinary(inner.Bytes); err != nil {
				return nil, err
			}
			return priv, nil
		}
		if inner.Class == asn1.ClassUniversal && inner.Tag == asn1.TagSequence && inner.IsCompound {
			var both mldsaBothPrivateKey
			bothRest, bothErr := asn1.Unmarshal(rawKey, &both)
			if bothErr != nil || len(bothRest) != 0 {
				return nil, errors.New("obex: invalid ML-DSA-87 both private key")
			}
			defer clear(both.Seed)
			defer clear(both.Expanded)
			if len(both.Seed) != mldsa87.SeedSize || len(both.Expanded) != mldsa87.PrivateKeySize {
				return nil, errors.New("obex: invalid ML-DSA-87 both key lengths")
			}
			var seed [mldsa87.SeedSize]byte
			defer clear(seed[:])
			copy(seed[:], both.Seed)
			_, priv := mldsa87.NewKeyFromSeed(&seed)
			derived := priv.Bytes()
			defer clear(derived)
			if subtle.ConstantTimeCompare(derived, both.Expanded) != 1 {
				return nil, errors.New("obex: inconsistent ML-DSA-87 seed and expanded key")
			}
			return priv, nil
		}
	}

	if len(rawKey) == mldsa87.PrivateKeySize {
		priv := new(mldsa87.PrivateKey)
		if err := priv.UnmarshalBinary(rawKey); err != nil {
			return nil, err
		}
		return priv, nil
	}

	return nil, errors.New("obex: invalid ML-DSA-87 private key payload")
}

func parseMLDSA87PublicPEM(pemStr string) (*mldsa87.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("obex: invalid ML-DSA-87 public PEM")
	}

	var spki mldsaParsedSPKI
	rest, err := asn1.Unmarshal(block.Bytes, &spki)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("obex: invalid ML-DSA-87 SPKI encoding")
	}
	if !isMLDSA87AlgorithmIdentifier(spki.Algorithm) {
		return nil, errors.New("obex: key is not ML-DSA-87 public")
	}
	if spki.PublicKey.BitLength != mldsa87.PublicKeySize*8 || len(spki.PublicKey.Bytes) != mldsa87.PublicKeySize {
		return nil, errors.New("obex: invalid ML-DSA-87 public key length")
	}

	pub := new(mldsa87.PublicKey)
	if err := pub.UnmarshalBinary(spki.PublicKey.Bytes); err != nil {
		return nil, err
	}
	return pub, nil
}

func signMLDSA87(privatePEM string, msg []byte) ([]byte, error) {
	priv, err := parseMLDSA87PrivatePEM(privatePEM)
	if err != nil {
		return nil, err
	}
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(priv, msg, nil, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func verifyMLDSA87(publicPEM string, msg, sig []byte) error {
	if len(sig) != mldsa87.SignatureSize {
		return ErrInvalidSignature
	}
	pub, err := parseMLDSA87PublicPEM(publicPEM)
	if err != nil {
		return err
	}
	if !mldsa87.Verify(pub, msg, nil, sig) {
		return ErrInvalidSignature
	}
	return nil
}
