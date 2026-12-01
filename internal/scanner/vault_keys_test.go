package scanner

import (
	"testing"
	"time"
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
