package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

func TestScanKeyringFilesRejectsMalformedAEADAndSymlinks(t *testing.T) {
	repoDir := t.TempDir()
	outsideDir := t.TempDir()

	validAEAD, err := keyring.GenerateAEADKey(keyring.AlgAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	aeadBytes, _ := json.Marshal(keyring.AEADKeyring{
		Active: "aead-1",
		Keys:   map[string]keyring.AEADKeyEntry{"aead-1": validAEAD},
	})
	if err := os.WriteFile(filepath.Join(repoDir, "session.obex-keyring.json"), aeadBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	validSign, err := keyring.GenerateSigningKey(keyring.AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	signBytes, _ := json.Marshal(keyring.SigningKeyring{
		Active: "sign-1",
		Keys:   map[string]keyring.SigningKeyEntry{"sign-1": validSign},
	})
	if err := os.WriteFile(filepath.Join(repoDir, "api.obex-keyring.json"), signBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	legacyAEAD := `{"active":"old","keys":{"old":{"alg":"aes-128-gcm","key":"AAAAAAAAAAAAAAAAAAAAAA"}}}`
	if err := os.WriteFile(filepath.Join(repoDir, "legacy-aead.obex-keyring.json"), []byte(legacyAEAD), 0o600); err != nil {
		t.Fatal(err)
	}

	unknownAlgSign := `{"active":"weird","keys":{"weird":{"alg":"aes-128-gcm","secret":"AAAA"}}}`
	if err := os.WriteFile(filepath.Join(repoDir, "weird.obex-keyring.json"), []byte(unknownAlgSign), 0o600); err != nil {
		t.Fatal(err)
	}

	outsidePath := filepath.Join(outsideDir, "secret.obex-keyring.json")
	if err := os.WriteFile(outsidePath, signBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePath, filepath.Join(repoDir, "link.obex-keyring.json")); err != nil {
		t.Fatal(err)
	}

	assets := scanKeyringFiles("demo", repoDir, time.Now().UTC())
	if len(assets) != 2 {
		t.Fatalf("expected exactly 2 valid keyring assets, got %d: %+v", len(assets), assets)
	}
	byName := map[string]inventory.Asset{}
	for _, a := range assets {
		byName[a.Name] = a
	}
	if got, ok := byName["session"]; !ok || got.Slot != "aead" || got.Readiness != inventory.ReadinessHotSwap {
		t.Fatalf("unexpected session asset: %+v", got)
	}
	if got, ok := byName["api"]; !ok || got.Slot != "sign.software" || got.Readiness != inventory.ReadinessHotSwap {
		t.Fatalf("unexpected api asset: %+v", got)
	}
	if _, leaked := byName["legacy-aead"]; leaked {
		t.Fatalf("legacy AEAD keyring must not be misclassified as signing")
	}
	if _, leaked := byName["weird"]; leaked {
		t.Fatalf("unknown algorithm keyring must not be classified as signing")
	}
	if _, leaked := byName["link"]; leaked {
		t.Fatalf("symlinked keyring must be skipped")
	}
}
