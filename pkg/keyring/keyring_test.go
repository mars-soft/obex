package keyring

import (
	"bytes"
	"testing"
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
	es, err := GenerateSigningKey(AlgES256)
	if err != nil {
		t.Fatal(err)
	}

	kr := &SigningKeyring{
		Active:      "s1",
		AllowedAlgs: []string{AlgHS256, AlgEdDSA, AlgES256},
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
		{tokES, AlgES256},
	} {
		_, _, alg, err := kr.Verify(tc.tok)
		if err != nil || alg != tc.wantAlg {
			t.Fatalf("verify failed for %s: got alg=%s err=%v", tc.wantAlg, alg, err)
		}
	}

	kr.AllowedAlgs = []string{AlgEdDSA, AlgES256}
	if _, _, _, err := kr.Verify(tokHS); err == nil {
		t.Fatal("expected banned HS256 token to be rejected")
	}
}
