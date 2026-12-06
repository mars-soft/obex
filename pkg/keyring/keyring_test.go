package keyring

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

func TestAEADThreePhaseRotation(t *testing.T) {
	k1, err := GenerateAEADKey(AlgAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	kr := &AEADKeyring{Active: "k1", Keys: map[string]AEADKeyEntry{"k1": k1}}

	env1, err := kr.Seal([]byte("secret-payload"), []byte("user:42"))
	if err != nil {
		t.Fatal(err)
	}

	k2, err := GenerateAEADKey(AlgAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.Stage("k2", k2); err != nil {
		t.Fatal(err)
	}
	if err := kr.Promote("k2"); err != nil {
		t.Fatal(err)
	}

	pt1, kid1, err := kr.Open(env1, []byte("user:42"))
	if err != nil || kid1 != "k1" || !bytes.Equal(pt1, []byte("secret-payload")) {
		t.Fatalf("failed reading k1 envelope during dual window: pt=%q kid=%q err=%v", pt1, kid1, err)
	}

	env2, err := kr.Seal([]byte("new-payload"), []byte("user:42"))
	if err != nil {
		t.Fatal(err)
	}
	pt2, kid2, err := kr.Open(env2, []byte("user:42"))
	if err != nil || kid2 != "k2" || !bytes.Equal(pt2, []byte("new-payload")) {
		t.Fatalf("failed reading k2 envelope: pt=%q kid=%q err=%v", pt2, kid2, err)
	}

	if _, _, err := kr.Open(env2, []byte("wrong-aad")); err == nil {
		t.Fatal("expected AAD mismatch to fail")
	}

	if err := kr.Retire("k1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := kr.Open(env1, []byte("user:42")); err == nil {
		t.Fatal("expected retired k1 envelope to fail")
	}
}

func TestSigningAlgorithmHotSwap(t *testing.T) {
	hs, err := GenerateSigningKey(AlgHS256)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := GenerateSigningKey(AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	es, err := GenerateSigningKey(AlgES384)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateSigningKey("ES256"); err == nil {
		t.Fatal("expected ES256 key generation to be rejected")
	}

	kr := &SigningKeyring{
		Active:      "s1",
		AllowedAlgs: []string{AlgHS256, AlgEdDSA, AlgES384},
		Keys:        map[string]SigningKeyEntry{"s1": hs},
	}
	tokHS, err := kr.Sign([]byte(`{"sub":"u1"}`))
	if err != nil {
		t.Fatal(err)
	}

	if err := kr.Stage("s2", ed); err != nil {
		t.Fatal(err)
	}
	if err := kr.Promote("s2"); err != nil {
		t.Fatal(err)
	}
	tokEd, err := kr.Sign([]byte(`{"sub":"u2"}`))
	if err != nil {
		t.Fatal(err)
	}

	if err := kr.Stage("s3", es); err != nil {
		t.Fatal(err)
	}
	if err := kr.Promote("s3"); err != nil {
		t.Fatal(err)
	}
	tokES, err := kr.Sign([]byte(`{"sub":"u3"}`))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		tok     string
		wantAlg string
	}{
		{tokHS, AlgHS256},
		{tokEd, AlgEdDSA},
		{tokES, AlgES384},
	} {
		_, _, alg, err := kr.Verify(tc.tok)
		if err != nil || alg != tc.wantAlg {
			t.Fatalf("verify failed for %s: got alg=%s err=%v", tc.wantAlg, alg, err)
		}
	}

	kr.AllowedAlgs = []string{AlgHS256}
	if _, _, _, err := kr.Verify(tokES); err == nil {
		t.Fatal("expected banned ES384 token to be rejected")
	}
}

func TestExpandedSigningAndAEADAlgorithms(t *testing.T) {
	for _, alg := range []string{AlgEdDSA, AlgES384, AlgHS256, AlgHS384, AlgHS512, AlgMLDSA65, AlgMLDSA87} {
		entry, err := GenerateSigningKey(alg)
		if err != nil {
			t.Fatalf("GenerateSigningKey(%s): %v", alg, err)
		}
		kr := &SigningKeyring{Active: "k1", Keys: map[string]SigningKeyEntry{"k1": entry}}
		tok, err := kr.Sign([]byte(`{"alg":"` + alg + `"}`))
		if err != nil {
			t.Fatalf("Sign(%s): %v", alg, err)
		}
		body, kid, gotAlg, err := kr.Verify(tok)
		if err != nil || kid != "k1" || gotAlg != alg || !bytes.Contains(body, []byte(alg)) {
			t.Fatalf("Verify(%s): body=%q kid=%s alg=%s err=%v", alg, body, kid, gotAlg, err)
		}
	}

	for _, alg := range []string{AlgAES256GCM, AlgChaCha20Poly1305, AlgXChaCha20Poly1305} {
		entry, err := GenerateAEADKey(alg)
		if err != nil {
			t.Fatalf("GenerateAEADKey(%s): %v", alg, err)
		}
		kr := &AEADKeyring{Active: "a1", Keys: map[string]AEADKeyEntry{"a1": entry}}
		env, err := kr.Seal([]byte("payload-"+alg), []byte("aad"))
		if err != nil {
			t.Fatalf("Seal(%s): %v", alg, err)
		}
		pt, kid, err := kr.Open(env, []byte("aad"))
		if err != nil || kid != "a1" || string(pt) != "payload-"+alg {
			t.Fatalf("Open(%s): pt=%q kid=%s err=%v", alg, pt, kid, err)
		}
	}
}

func TestRetirePolicyValidationOverflowAndChronology(t *testing.T) {
	aeadEntry, _ := GenerateAEADKey(AlgAES256GCM)
	badPolRaw, _ := json.Marshal(AEADKeyring{
		Active:       "a1",
		RetirePolicy: "re-encrypt",
		Keys:         map[string]AEADKeyEntry{"a1": aeadEntry},
	})
	if _, err := ParseAEADKeyring(badPolRaw); err == nil {
		t.Fatal("expected unknown retirePolicy on AEAD keyring to fail")
	}
	if pol, _ := EffectivePolicy("re-encrypt", 0, true); pol != RetirePolicyReencrypt {
		t.Fatalf("expected EffectivePolicy to fail closed to reencrypt for AEAD, got %s", pol)
	}

	overflowRaw, _ := json.Marshal(AEADKeyring{
		Active:       "a1",
		RetirePolicy: RetirePolicyTTL,
		GraceSeconds: 10000000000,
		Keys:         map[string]AEADKeyEntry{"a1": aeadEntry},
	})
	if _, err := ParseAEADKeyring(overflowRaw); err == nil {
		t.Fatal("expected overflow graceSeconds to fail ParseAEADKeyring")
	}

	k1, _ := GenerateSigningKey(AlgEdDSA)
	k2, _ := GenerateSigningKey(AlgEdDSA)
	k3, _ := GenerateSigningKey(AlgEdDSA)
	k2.RetireAfter = "2026-12-04T00:00:00-05:00"
	k3.RetireAfter = "2026-12-04T02:00:00Z"
	kr := &SigningKeyring{
		Active: "k1",
		Keys:   map[string]SigningKeyEntry{"k1": k1, "k2": k2, "k3": k3},
	}
	cnt, earliest := kr.RetiringSummary()
	if cnt != 2 || earliest != "2026-12-04T02:00:00Z" {
		t.Fatalf("expected chronological UTC earliest 2026-12-04T02:00:00Z, got cnt=%d earliest=%q", cnt, earliest)
	}
	if err := kr.Promote("k2"); err != nil {
		t.Fatal(err)
	}
	if kr.Keys["k2"].RetireAfter != "" {
		t.Fatalf("expected Promote to clear RetireAfter, got %q", kr.Keys["k2"].RetireAfter)
	}
	if err := kr.MarkRetiring("k3", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if kr.Keys["k3"].RetireAfter != "" {
		t.Fatalf("expected zero-time MarkRetiring to clear RetireAfter, got %q", kr.Keys["k3"].RetireAfter)
	}
}

func TestECDSACurveMismatchRejectedWithoutPanic(t *testing.T) {
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, _ := x509.MarshalPKCS8PrivateKey(p256Priv)
	pubDER, _ := x509.MarshalPKIXPublicKey(&p256Priv.PublicKey)
	bad384 := SigningKeyEntry{
		Alg:        AlgES384,
		PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	}
	kr384 := &SigningKeyring{Active: "k1", Keys: map[string]SigningKeyEntry{"k1": bad384}}
	if _, err := kr384.Sign([]byte(`{}`)); err == nil {
		t.Fatal("expected P-256 key tagged ES384 to return error")
	}
	rawBad384, _ := json.Marshal(kr384)
	if _, err := ParseSigningKeyring(rawBad384); err == nil {
		t.Fatal("expected ParseSigningKeyring to reject P-256 key tagged ES384")
	}
}

func TestRuntimeRetireAfterAndKeyIDValidation(t *testing.T) {
	sOld, _ := GenerateSigningKey(AlgHS256)
	sNew, _ := GenerateSigningKey(AlgHS256)
	skr := &SigningKeyring{
		Active: "s-old",
		Keys:   map[string]SigningKeyEntry{"s-old": sOld},
	}
	oldTok, err := skr.Sign([]byte(`{"sub":"grace"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := skr.Stage("bad:kid", sNew); !errors.Is(err, ErrInvalidKeyID) {
		t.Fatalf("expected colon kid rejection, got %v", err)
	}
	if err := skr.Stage("s-new", sNew); err != nil {
		t.Fatal(err)
	}
	if err := skr.Promote("s-new"); err != nil {
		t.Fatal(err)
	}
	if err := skr.MarkRetiring("s-old", time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, kid, _, err := skr.Verify(oldTok); err != nil || kid != "s-old" {
		t.Fatalf("expected unexpired retiring key to verify, got kid=%s err=%v", kid, err)
	}
	if err := skr.MarkRetiring("s-old", time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := skr.Verify(oldTok); !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("expected expired retiring signing key to fail with ErrKeyRetired, got %v", err)
	}

	aOld, _ := GenerateAEADKey(AlgAES256GCM)
	aNew, _ := GenerateAEADKey(AlgAES256GCM)
	akr := &AEADKeyring{
		Active: "a-old",
		Keys:   map[string]AEADKeyEntry{"a-old": aOld},
	}
	env, err := akr.Seal([]byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if err := akr.Stage("bad:kid", aNew); !errors.Is(err, ErrInvalidKeyID) {
		t.Fatalf("expected colon AEAD kid rejection, got %v", err)
	}
	if err := akr.Stage("a-new", aNew); err != nil {
		t.Fatal(err)
	}
	if err := akr.Promote("a-new"); err != nil {
		t.Fatal(err)
	}
	if err := akr.MarkRetiring("a-old", time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := akr.Open(env, []byte("aad")); !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("expected expired retiring AEAD key to fail with ErrKeyRetired, got %v", err)
	}
}
