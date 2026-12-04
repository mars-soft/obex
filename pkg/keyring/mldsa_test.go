package keyring

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestMLDSA65KeygenSignVerifyAndTamper(t *testing.T) {
	entry, err := GenerateSigningKey(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Alg != AlgMLDSA65 {
		t.Fatalf("got alg %q, want %q", entry.Alg, AlgMLDSA65)
	}

	privBlock, _ := pem.Decode([]byte(entry.PrivatePEM))
	if privBlock == nil || privBlock.Type != "PRIVATE KEY" || len(privBlock.Bytes) != 54 {
		t.Fatalf("unexpected private PEM block: %v len=%d", privBlock != nil, len(privBlock.Bytes))
	}
	pubBlock, _ := pem.Decode([]byte(entry.PublicPEM))
	if pubBlock == nil || pubBlock.Type != "PUBLIC KEY" || len(pubBlock.Bytes) != 1974 {
		t.Fatalf("unexpected public PEM block: %v len=%d", pubBlock != nil, len(pubBlock.Bytes))
	}

	kr := &SigningKeyring{
		Active: "pq1",
		Keys:   map[string]SigningKeyEntry{"pq1": entry},
	}
	payload := []byte(`{"sub":"alice","pqc":true}`)
	tok, err := kr.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 token parts, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != mldsa65.SignatureSize {
		t.Fatalf("unexpected signature length: len=%d err=%v", len(sig), err)
	}

	gotPayload, kid, alg, err := kr.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPayload, payload) || kid != "pq1" || alg != AlgMLDSA65 {
		t.Fatalf("verify mismatch: payload=%q kid=%q alg=%q", gotPayload, kid, alg)
	}

	tamperedPayload := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"mallory","pqc":true}`)) + "." + parts[2]
	if _, _, _, err := kr.Verify(tamperedPayload); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered payload, got %v", err)
	}

	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xff
	tamperedSig := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(badSig)
	if _, _, _, err := kr.Verify(tamperedSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered sig, got %v", err)
	}

	other, err := GenerateSigningKey(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	wrongKR := &SigningKeyring{
		Active: "pq1",
		Keys:   map[string]SigningKeyEntry{"pq1": other},
	}
	if _, _, _, err := wrongKR.Verify(tok); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for wrong key, got %v", err)
	}
}

func TestMLDSA65RotationAndPolicyBanning(t *testing.T) {
	ed, err := GenerateSigningKey(AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	es, err := GenerateSigningKey(AlgES384)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := GenerateSigningKey(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}

	kr := &SigningKeyring{
		Active: "ed1",
		Keys:   map[string]SigningKeyEntry{"ed1": ed},
	}
	tokEd, err := kr.Sign([]byte(`{"phase":"ed"}`))
	if err != nil {
		t.Fatal(err)
	}

	if err := kr.Stage("es1", es); err != nil {
		t.Fatal(err)
	}
	if err := kr.Promote("es1"); err != nil {
		t.Fatal(err)
	}
	tokES, err := kr.Sign([]byte(`{"phase":"es"}`))
	if err != nil {
		t.Fatal(err)
	}

	if err := kr.Stage("pq1", pq); err != nil {
		t.Fatal(err)
	}
	if err := kr.Promote("pq1"); err != nil {
		t.Fatal(err)
	}
	tokPQ, err := kr.Sign([]byte(`{"phase":"pq"}`))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		tok string
		alg string
	}{
		{tokEd, AlgEdDSA},
		{tokES, AlgES384},
		{tokPQ, AlgMLDSA65},
	} {
		if _, _, gotAlg, err := kr.Verify(tc.tok); err != nil || gotAlg != tc.alg {
			t.Fatalf("verify failed for %s: alg=%s err=%v", tc.alg, gotAlg, err)
		}
	}

	kr.AllowedAlgs = []string{AlgMLDSA65}
	if _, _, _, err := kr.Verify(tokEd); !errors.Is(err, ErrAlgorithmBanned) {
		t.Fatalf("expected EdDSA banned, got %v", err)
	}
	if _, _, _, err := kr.Verify(tokES); !errors.Is(err, ErrAlgorithmBanned) {
		t.Fatalf("expected ES384 banned, got %v", err)
	}
	if _, _, gotAlg, err := kr.Verify(tokPQ); err != nil || gotAlg != AlgMLDSA65 {
		t.Fatalf("expected ML-DSA-65 allowed, got alg=%s err=%v", gotAlg, err)
	}

	if err := kr.Retire("ed1"); err != nil {
		t.Fatal(err)
	}
	if err := kr.Retire("es1"); err != nil {
		t.Fatal(err)
	}
	if err := kr.Retire("pq1"); err == nil {
		t.Fatal("expected retiring active pq1 to fail")
	}
	kr.AllowedAlgs = nil
	if _, _, _, err := kr.Verify(tokEd); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("expected ErrUnknownKey for retired ed1, got %v", err)
	}
}

func TestMLDSA65PrivateKeyRFC9881Forms(t *testing.T) {
	var seed [mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	pub, priv := mldsa65.NewKeyFromSeed(&seed)
	pubDER, err := marshalMLDSA65PublicDER(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	expanded := priv.Bytes()
	msg := []byte("rfc9881-form-check")

	expandedInner, err := asn1.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	expandedPKCS8, err := asn1.Marshal(mldsaPKCS8PrivateKey{
		Version:    0,
		Algorithm:  mldsaAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PrivateKey: expandedInner,
	})
	if err != nil {
		t.Fatal(err)
	}
	expandedPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: expandedPKCS8}))
	sig, err := signMLDSA65(expandedPEM, msg)
	if err != nil {
		t.Fatalf("sign with expanded key failed: %v", err)
	}
	if err := verifyMLDSA65(pubPEM, msg, sig); err != nil {
		t.Fatalf("verify expanded key sig failed: %v", err)
	}

	bothInner, err := asn1.Marshal(mldsaBothPrivateKey{Seed: seed[:], Expanded: expanded})
	if err != nil {
		t.Fatal(err)
	}
	bothPKCS8, err := asn1.Marshal(mldsaPKCS8PrivateKey{
		Version:    0,
		Algorithm:  mldsaAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PrivateKey: bothInner,
	})
	if err != nil {
		t.Fatal(err)
	}
	bothPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: bothPKCS8}))
	sigBoth, err := signMLDSA65(bothPEM, msg)
	if err != nil {
		t.Fatalf("sign with both key failed: %v", err)
	}
	if err := verifyMLDSA65(pubPEM, msg, sigBoth); err != nil {
		t.Fatalf("verify both key sig failed: %v", err)
	}

	badExpanded := append([]byte(nil), expanded...)
	badExpanded[0] ^= 0x01
	badBothInner, err := asn1.Marshal(mldsaBothPrivateKey{Seed: seed[:], Expanded: badExpanded})
	if err != nil {
		t.Fatal(err)
	}
	badBothPKCS8, err := asn1.Marshal(mldsaPKCS8PrivateKey{
		Version:    0,
		Algorithm:  mldsaAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PrivateKey: badBothInner,
	})
	if err != nil {
		t.Fatal(err)
	}
	badBothPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: badBothPKCS8}))
	if _, err := parseMLDSA65PrivatePEM(badBothPEM); err == nil {
		t.Fatal("expected inconsistent both key to fail")
	}

	edKey, err := GenerateSigningKey(AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseMLDSA65PrivatePEM(edKey.PrivatePEM); err == nil {
		t.Fatal("expected Ed25519 private PEM to fail ML-DSA-65 parser")
	}
	if _, err := parseMLDSA65PublicPEM(edKey.PublicPEM); err == nil {
		t.Fatal("expected Ed25519 public PEM to fail ML-DSA-65 parser")
	}

	rawExpandedPKCS8, err := asn1.Marshal(mldsaPKCS8PrivateKey{
		Version:    0,
		Algorithm:  mldsaAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PrivateKey: expanded,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawExpandedPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawExpandedPKCS8}))
	sigRaw, err := signMLDSA65(rawExpandedPEM, msg)
	if err != nil {
		t.Fatalf("sign with raw 4032-byte expanded key failed: %v", err)
	}
	if err := verifyMLDSA65(pubPEM, msg, sigRaw); err != nil {
		t.Fatalf("verify raw expanded key sig failed: %v", err)
	}

	seedInner, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: false,
		Bytes:      seed[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := pub.Bytes()
	type pkcs8V2 struct {
		Version    int
		Algorithm  mldsaAlgorithmIdentifier
		PrivateKey []byte
		PublicKey  asn1.BitString `asn1:"optional,tag:1"`
	}
	v2DER, err := asn1.Marshal(pkcs8V2{
		Version:    1,
		Algorithm:  mldsaAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PrivateKey: seedInner,
		PublicKey:  asn1.BitString{Bytes: pubBytes, BitLength: len(pubBytes) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	v2PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: v2DER}))
	sigV2, err := signMLDSA65(v2PEM, msg)
	if err != nil {
		t.Fatalf("sign with PKCS#8 version 1 key failed: %v", err)
	}
	if err := verifyMLDSA65(pubPEM, msg, sigV2); err != nil {
		t.Fatalf("verify PKCS#8 version 1 sig failed: %v", err)
	}
	if bytes.Equal(sigRaw, sigV2) {
		t.Fatal("expected hedged ML-DSA-65 signatures to differ across signings")
	}

	vBadDER, err := asn1.Marshal(mldsaPKCS8PrivateKey{
		Version:    2,
		Algorithm:  mldsaAlgorithmIdentifier{Algorithm: oidMLDSA65},
		PrivateKey: seedInner,
	})
	if err != nil {
		t.Fatal(err)
	}
	vBadPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: vBadDER}))
	if _, err := parseMLDSA65PrivatePEM(vBadPEM); err == nil {
		t.Fatal("expected PKCS#8 version 2 to fail")
	}

	type algWithNull struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue
	}
	type spkiWithNull struct {
		Algorithm algWithNull
		PublicKey asn1.BitString
	}
	type pkcs8WithNull struct {
		Version    int
		Algorithm  algWithNull
		PrivateKey []byte
	}
	nullAlg := algWithNull{
		Algorithm:  oidMLDSA65,
		Parameters: asn1.NullRawValue,
	}
	spkiNullDER, err := asn1.Marshal(spkiWithNull{
		Algorithm: nullAlg,
		PublicKey: asn1.BitString{Bytes: pubBytes, BitLength: len(pubBytes) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	spkiNullPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiNullDER}))
	if _, err := parseMLDSA65PublicPEM(spkiNullPEM); err == nil {
		t.Fatal("expected SPKI with ASN.1 NULL parameters to fail")
	}

	pkcs8NullDER, err := asn1.Marshal(pkcs8WithNull{
		Version:    0,
		Algorithm:  nullAlg,
		PrivateKey: seedInner,
	})
	if err != nil {
		t.Fatal(err)
	}
	pkcs8NullPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8NullDER}))
	if _, err := parseMLDSA65PrivatePEM(pkcs8NullPEM); err == nil {
		t.Fatal("expected PKCS#8 with ASN.1 NULL parameters to fail")
	}
}
