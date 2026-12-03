package scanner

import (
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

func TestParseDopplerCryptoKeyNamesFiltersNonKeysAndSuffixes(t *testing.T) {
	now := time.Now().UTC()
	names := []string{
		"REDIS_URL",
		"STRIPE_SECRET_KEY",
		"EXP_FCM_SERVICE_ACCOUNT_JSON",
		"EXP_APNS_KEY_ID",
		"EXP_APNS_KEY_P8",
		"EXP_BACKUP_ENCRYPTION_KEY",
		"EXP_BACKUP_ENCRYPTION_KEY_PREVIOUS",
		"EXP_PLAY_INTEGRITY_ENABLED",
	}
	assets := ParseDopplerCryptoKeyNames("myapp", "prd", names, now)
	if len(assets) != 3 {
		t.Fatalf("expected 3 real crypto keys, got %d: %+v", len(assets), assets)
	}
	for _, a := range assets {
		if a.Metadata["evidence"] != "present" || a.Metadata["dopplerProject"] != "myapp" || a.Metadata["dopplerConfig"] != "prd" {
			t.Fatalf("unexpected doppler metadata on %s: %+v", a.Name, a.Metadata)
		}
	}
}

func TestParseOnePasswordCryptoItemsFiltersAPICredentials(t *testing.T) {
	raw := []byte(`[
		{"id":"1","title":"Android upload keystore (.jks)","category":"DOCUMENT","vault":{"name":"Ops"}},
		{"id":"2","title":"Service Account Auth Token","category":"API_CREDENTIAL","vault":{"name":"Ops"}},
		{"id":"3","title":"Firebase Service Account","category":"DOCUMENT","vault":{"name":"Ops"}},
		{"id":"4","title":"Phone Number","category":"SECURE_NOTE","vault":{"name":"Ops"}}
	]`)
	assets := ParseOnePasswordCryptoItems(raw, time.Now().UTC())
	if len(assets) != 2 {
		t.Fatalf("expected 2 real 1Password crypto items, got %d: %+v", len(assets), assets)
	}
}

func TestIsNonActionableCodeLineFiltersCommentsTypesAndOIDCVerify(t *testing.T) {
	skip := []string{
		"/// verifies the RS256 signature",
		"* one RS256 signature check",
		"# Cloudflare Access signs with RS256 only",
		`export type KeyAlgorithm = "ES256" | "RS256";`,
		`if (header?.alg !== "RS256") return false;`,
	}
	for _, s := range skip {
		if !isNonActionableCodeLine(s) {
			t.Fatalf("expected non-actionable skip for %q", s)
		}
	}
	keep := []string{
		`const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });`,
		`openssl genrsa -out private.pem 2048`,
		`algorithm: 'RS256',`,
		`cipher = Fernet(key)`,
	}
	for _, s := range keep {
		if isNonActionableCodeLine(s) {
			t.Fatalf("expected real crypto line kept: %q", s)
		}
	}
}

func TestAgeX25519RecommendsPQBackupTemplate(t *testing.T) {
	now := time.Now().UTC()
	dopplerAssets := ParseDopplerCryptoKeyNames("infra", "prd", []string{"BACKUP_AGE_PRIVATE_KEY", "BACKUP_AGE_PRIVATE_KEY_PREVIOUS"}, now)
	if len(dopplerAssets) != 1 || dopplerAssets[0].CurrentAlg != "age-x25519" {
		t.Fatalf("expected 1 age-x25519 Doppler asset, got %+v", dopplerAssets)
	}
	if got := dopplerAssets[0].Metadata["recommendedTemplate"]; got != "doppler-age-pq-backup" {
		t.Fatalf("expected doppler recommendedTemplate=doppler-age-pq-backup even with _PREVIOUS, got %q", got)
	}

	opRaw := []byte(`[{"id":"age-1","title":"Prod Age Key","category":"SECURE_NOTE","vault":{"name":"Ops"}}]`)
	opAssets := ParseOnePasswordCryptoItems(opRaw, now)
	if len(opAssets) != 1 || opAssets[0].CurrentAlg != "age-x25519" {
		t.Fatalf("expected 1 age-x25519 1Password asset, got %+v", opAssets)
	}
	if got := opAssets[0].Metadata["recommendedTemplate"]; got != "doppler-age-pq-backup" {
		t.Fatalf("expected 1Password recommendedTemplate=doppler-age-pq-backup, got %q", got)
	}
}

func TestUpgradePQAgeAssetsAndTags(t *testing.T) {
	now := time.Now().UTC()
	dopplerAssets := ParseDopplerCryptoKeyNames("infra", "prd", []string{"GT_BACKUP_AGE_PRIVATE_KEY", "GT_BACKUP_AGE_RECIPIENT"}, now)
	upgradePQAgeAssets(dopplerAssets, func(_ inventory.Asset) bool {
		return isPQAgeRecipient("age1pq1amnsznyxzdummy000000000000000")
	})
	if len(dopplerAssets) != 1 || dopplerAssets[0].CurrentAlg != "age-x25519-pq" {
		t.Fatalf("expected age-x25519-pq after upgrade, got %+v", dopplerAssets)
	}
	if tpl := dopplerAssets[0].Metadata["recommendedTemplate"]; tpl != "" {
		t.Fatalf("expected recommendedTemplate cleared for PQ age key, got %q", tpl)
	}

	opRaw := []byte(`[{"id":"age-pq","title":"Prod Age Key","category":"SECURE_NOTE","tags":["pqc"],"vault":{"id":"v1","name":"Ops"}}]`)
	opAssets := ParseOnePasswordCryptoItems(opRaw, now)
	if len(opAssets) != 1 || opAssets[0].CurrentAlg != "age-x25519-pq" {
		t.Fatalf("expected pqc-tagged 1Password age key to classify as age-x25519-pq, got %+v", opAssets)
	}
}
