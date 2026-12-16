package connectors

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/pkg/keyring"
)

type memDopplerBackend struct {
	mu      sync.Mutex
	secrets map[string]string
	failGet map[string]error
	failSet map[string]error
}

func newMemDoppler(initial map[string]string) *memDopplerBackend {
	m := make(map[string]string, len(initial))
	for k, v := range initial {
		m[k] = v
	}
	return &memDopplerBackend{secrets: m, failGet: map[string]error{}, failSet: map[string]error{}}
}

func (b *memDopplerBackend) key(project, cfg, name string) string {
	return project + "/" + cfg + "/" + name
}

func (b *memDopplerBackend) LookPath() error { return nil }

func (b *memDopplerBackend) Get(_ context.Context, project, cfg, name string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.failGet[name]; err != nil {
		return "", err
	}
	v, ok := b.secrets[b.key(project, cfg, name)]
	if !ok {
		return "", fmt.Errorf("secret %s not found", name)
	}
	return v, nil
}

func (b *memDopplerBackend) Set(_ context.Context, project, cfg, name, val string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.failSet[name]; err != nil {
		return err
	}
	b.secrets[b.key(project, cfg, name)] = val
	return nil
}

func (b *memDopplerBackend) Delete(_ context.Context, project, cfg, name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.secrets, b.key(project, cfg, name))
	return nil
}

func withMemDoppler(t *testing.T, b *memDopplerBackend) {
	t.Helper()
	prev := dopplerCLI
	dopplerCLI = b
	t.Cleanup(func() { dopplerCLI = prev })
}

func runExecutorOrder(t *testing.T, c *DopplerConnector, req SwapRequest) (PhaseResult, PhaseResult) {
	t.Helper()
	ctx := context.Background()
	staged, err := c.Stage(ctx, req)
	if err != nil {
		t.Fatalf("Stage failed: %v", err)
	}
	if err := c.Verify(ctx, req, staged); err != nil {
		t.Fatalf("Verify (post-stage) failed: %v", err)
	}
	if _, err := c.Promote(ctx, req, staged); err != nil {
		t.Fatalf("Promote failed: %v", err)
	}
	if err := c.Verify(ctx, req, staged); err != nil {
		t.Fatalf("Verify (post-promote) failed: %v", err)
	}
	ret, err := c.Retire(ctx, req, staged)
	if err != nil {
		t.Fatalf("Retire failed: %v", err)
	}
	return staged, ret
}

func TestDopplerVersionedQuadAEADExecutorOrderAndRetireKeepsSlots(t *testing.T) {
	origHex := strings.Repeat("a", 64)
	store := newMemDoppler(map[string]string{
		"acme/prd/MFA_ENCRYPTION_KEY":                  origHex,
		"acme/prd/MFA_ENCRYPTION_KEY_VERSION":          "v1",
		"acme/prd/MFA_ENCRYPTION_KEY_PREVIOUS":         "",
		"acme/prd/MFA_ENCRYPTION_KEY_VERSION_PREVIOUS": "",
	})
	withMemDoppler(t, store)

	asset := inventory.Asset{
		ID: "doppler-mfa", Name: "MFA_ENCRYPTION_KEY", Slot: "aead", Connector: "doppler",
		Metadata: map[string]string{
			"dopplerProject":     "acme",
			"dopplerConfig":      "prd",
			"env":                "MFA_ENCRYPTION_KEY",
			"previousEnv":        "MFA_ENCRYPTION_KEY_PREVIOUS",
			"versionEnv":         "MFA_ENCRYPTION_KEY_VERSION",
			"previousVersionEnv": "MFA_ENCRYPTION_KEY_VERSION_PREVIOUS",
			"dopplerFormat":      "versioned-quad",
			"versionMaxLen":      "12",
		},
	}
	req := SwapRequest{Asset: asset, TargetAlg: keyring.AlgAES256GCM, NewKeyID: "k-new"}
	c := &DopplerConnector{}
	ctx := context.Background()

	staged, ret := runExecutorOrder(t, c, req)
	if _, hasPlain := staged.Material["newSecret"]; hasPlain {
		t.Fatalf("Stage must not store plaintext secret in PhaseResult.Material")
	}
	if staged.Material["newVersion"] != "v2" {
		t.Fatalf("expected v1 -> v2 increment, got %q", staged.Material["newVersion"])
	}
	if ret.Material["retireMode"] != "reencrypt" {
		t.Fatalf("expected retireMode=reencrypt, got %+v", ret.Material)
	}
	if got := store.secrets["acme/prd/MFA_ENCRYPTION_KEY_PREVIOUS"]; got != origHex {
		t.Fatalf("expected previous secret preserved, got %q", got)
	}
	if got := store.secrets["acme/prd/MFA_ENCRYPTION_KEY_VERSION_PREVIOUS"]; got != "v1" {
		t.Fatalf("expected previous version preserved, got %q", got)
	}
	if got := store.secrets["acme/prd/MFA_ENCRYPTION_KEY_VERSION"]; got != "v2" {
		t.Fatalf("expected active version v2, got %q", got)
	}
	activeSecret := store.secrets["acme/prd/MFA_ENCRYPTION_KEY"]
	if len(activeSecret) != 64 || activeSecret == origHex {
		t.Fatalf("expected distinct 64-char hex secret, got len=%d", len(activeSecret))
	}
	if _, err := hex.DecodeString(activeSecret); err != nil {
		t.Fatalf("expected valid hex secret: %v", err)
	}
	if _, exists := store.secrets["acme/prd/MFA_ENCRYPTION_KEY_NEXT"]; exists {
		t.Fatalf("expected staging _NEXT deleted")
	}

	if _, err := c.Stage(ctx, req); err == nil {
		t.Fatalf("expected second planned AEAD rotation to fail closed while _PREVIOUS is still populated")
	}

	outHold, err := RetireDueDoppler(ctx, asset, time.Now().UTC(), false, false, false)
	if err != nil || outHold.Remaining != 1 || len(outHold.Retired) != 0 || outHold.Policy != keyring.RetirePolicyReencrypt {
		t.Fatalf("expected RetireDueDoppler to hold until confirmReencrypted, got %+v err=%v", outHold, err)
	}
	outDone, err := RetireDueDoppler(ctx, asset, time.Now().UTC(), false, true, false)
	if err != nil || outDone.Remaining != 0 || len(outDone.Retired) != 2 {
		t.Fatalf("expected RetireDueDoppler to clear both previous vars when confirmed, got %+v err=%v", outDone, err)
	}
	prevVal, prevExists := store.secrets["acme/prd/MFA_ENCRYPTION_KEY_PREVIOUS"]
	if !prevExists || prevVal != "" {
		t.Fatalf("expected _PREVIOUS cleared to empty string (not deleted), exists=%v val=%q", prevExists, prevVal)
	}
	prevVer, prevVerExists := store.secrets["acme/prd/MFA_ENCRYPTION_KEY_VERSION_PREVIOUS"]
	if !prevVerExists || prevVer != "" {
		t.Fatalf("expected _KEY_VERSION_PREVIOUS cleared to empty string (not deleted), exists=%v val=%q", prevVerExists, prevVer)
	}

	staged2, _ := runExecutorOrder(t, c, req)
	if staged2.Material["newVersion"] != "v3" {
		t.Fatalf("expected second rotation after confirm-reencrypted to bump v2 -> v3, got %q", staged2.Material["newVersion"])
	}

	store.secrets["acme/prd/MFA_ENCRYPTION_KEY_PREVIOUS"] = ""
	store.secrets["acme/prd/MFA_ENCRYPTION_KEY_VERSION_PREVIOUS"] = ""
	store.failGet["MFA_ENCRYPTION_KEY_PREVIOUS"] = errors.New("doppler 503")
	_, stageErr := c.Stage(ctx, req)
	delete(store.failGet, "MFA_ENCRYPTION_KEY_PREVIOUS")
	if stageErr == nil {
		t.Fatalf("expected Stage to fail closed when reading _PREVIOUS returns a transient error")
	}
	var ce *ConnectorError
	if !errors.As(stageErr, &ce) || ce.Kind != ErrTransient {
		t.Fatalf("expected ErrTransient on _PREVIOUS read failure, got %v", stageErr)
	}
}

func TestDopplerDualKeyBase64FormatAndReadFailClosed(t *testing.T) {
	origB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	store := newMemDoppler(map[string]string{
		"demo/prd/BACKUP_ENCRYPTION_KEY":          origB64,
		"demo/prd/BACKUP_ENCRYPTION_KEY_PREVIOUS": "",
		"demo/prd/BAD_AEAD_KEY":                   "not-valid-hex-or-base64!",
		"demo/prd/BAD_AEAD_KEY_PREVIOUS":          "",
	})
	withMemDoppler(t, store)

	c := &DopplerConnector{}
	ctx := context.Background()

	asset := inventory.Asset{
		ID: "b64-aead", Name: "BACKUP_ENCRYPTION_KEY", Slot: "aead", Connector: "doppler",
		Metadata: map[string]string{
			"dopplerProject": "demo",
			"dopplerConfig":  "prd",
			"env":            "BACKUP_ENCRYPTION_KEY",
			"previousEnv":    "BACKUP_ENCRYPTION_KEY_PREVIOUS",
			"dopplerFormat":  "dual-key",
		},
	}
	runExecutorOrder(t, c, SwapRequest{Asset: asset, TargetAlg: keyring.AlgAES256GCM, NewKeyID: "k-b64"})
	newVal := store.secrets["demo/prd/BACKUP_ENCRYPTION_KEY"]
	dec, err := base64.StdEncoding.DecodeString(newVal)
	if err != nil || len(dec) != 32 || len(newVal) != 44 {
		t.Fatalf("expected 44-char base64 encoding 32 bytes, got len=%d err=%v", len(newVal), err)
	}
	if store.secrets["demo/prd/BACKUP_ENCRYPTION_KEY_PREVIOUS"] != origB64 {
		t.Fatalf("expected original base64 key preserved in _PREVIOUS")
	}

	badAsset := inventory.Asset{
		ID: "bad-aead", Name: "BAD_AEAD_KEY", Slot: "aead", Connector: "doppler",
		Metadata: map[string]string{
			"dopplerProject": "demo", "dopplerConfig": "prd",
			"env": "BAD_AEAD_KEY", "previousEnv": "BAD_AEAD_KEY_PREVIOUS", "dopplerFormat": "dual-key",
		},
	}
	if _, err := c.Stage(ctx, SwapRequest{Asset: badAsset, TargetAlg: keyring.AlgAES256GCM}); err == nil {
		t.Fatalf("expected unrecognized AEAD secret encoding to fail closed")
	}

	store.secrets["demo/prd/BACKUP_ENCRYPTION_KEY_PREVIOUS"] = ""
	staged, err := c.Stage(ctx, SwapRequest{Asset: asset, TargetAlg: keyring.AlgAES256GCM})
	if err != nil {
		t.Fatalf("Stage failed: %v", err)
	}
	store.failGet["BACKUP_ENCRYPTION_KEY"] = errors.New("doppler transient error")
	if _, err := c.Promote(ctx, SwapRequest{Asset: asset, TargetAlg: keyring.AlgAES256GCM}, staged); err == nil {
		t.Fatalf("expected dual-key Promote to fail closed when reading current secret fails")
	}
}

func TestDopplerVersionedQuadRollbackAndNumericVersionAndImmediate(t *testing.T) {
	origHex := strings.Repeat("b", 64)
	store := newMemDoppler(map[string]string{
		"demo/prd/MSG_SECRET":              origHex,
		"demo/prd/MSG_KEY_VERSION":         "7",
		"demo/prd/MSG_SECRET_PREVIOUS":     "",
		"demo/prd/MSG_KEY_VERSION_PREVIOUS": "",
	})
	withMemDoppler(t, store)

	asset := inventory.Asset{
		ID: "doppler-msg", Name: "MSG_SECRET", Slot: "aead", Connector: "doppler",
		Metadata: map[string]string{
			"dopplerProject":     "demo",
			"dopplerConfig":      "prd",
			"env":                "MSG_SECRET",
			"previousEnv":        "MSG_SECRET_PREVIOUS",
			"versionEnv":         "MSG_KEY_VERSION",
			"previousVersionEnv": "MSG_KEY_VERSION_PREVIOUS",
			"dopplerFormat":      "versioned-quad",
		},
	}
	req := SwapRequest{Asset: asset, TargetAlg: keyring.AlgAES256GCM, NewKeyID: "k-new"}
	c := &DopplerConnector{}
	ctx := context.Background()

	staged, err := c.Stage(ctx, req)
	if err != nil {
		t.Fatalf("Stage failed: %v", err)
	}
	if staged.Material["newVersion"] != "8" {
		t.Fatalf("expected numeric version 7 -> 8, got %q", staged.Material["newVersion"])
	}
	store.failSet["MSG_KEY_VERSION"] = errors.New("doppler 503")
	if _, err := c.Promote(ctx, req, staged); err == nil {
		t.Fatalf("expected Promote failure when version write fails")
	}
	delete(store.failSet, "MSG_KEY_VERSION")
	if err := c.Rollback(ctx, req, staged); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if got := store.secrets["demo/prd/MSG_SECRET"]; got != origHex {
		t.Fatalf("expected original secret restored on rollback, got %q", got)
	}
	if got := store.secrets["demo/prd/MSG_KEY_VERSION"]; got != "7" {
		t.Fatalf("expected original version restored on rollback, got %q", got)
	}

	store.secrets["demo/prd/MSG_SECRET_PREVIOUS"] = strings.Repeat("c", 64)
	store.secrets["demo/prd/MSG_KEY_VERSION_PREVIOUS"] = "6"
	immReq := SwapRequest{Asset: asset, TargetAlg: keyring.AlgAES256GCM, NewKeyID: "k-breach", Immediate: true}
	_, ret := runExecutorOrder(t, c, immReq)
	if ret.Material["retireMode"] != "immediate" {
		t.Fatalf("expected immediate retire mode, got %+v", ret.Material)
	}
	if v, ok := store.secrets["demo/prd/MSG_SECRET_PREVIOUS"]; !ok || v != "" {
		t.Fatalf("expected _PREVIOUS cleared to empty string on immediate breach revoke, ok=%v v=%q", ok, v)
	}
	if v, ok := store.secrets["demo/prd/MSG_KEY_VERSION_PREVIOUS"]; !ok || v != "" {
		t.Fatalf("expected _KEY_VERSION_PREVIOUS cleared to empty string on immediate breach revoke, ok=%v v=%q", ok, v)
	}
}

func TestDopplerRejectsEqualsSignAndKeyringJSONLifecycle(t *testing.T) {
	c := &DopplerConnector{}
	ctx := context.Background()
	for _, bad := range []string{"FOO=bar", "-flag", "FOO BAR", ""} {
		if validDopplerIdent(bad) {
			t.Fatalf("expected invalid doppler ident %q to be rejected", bad)
		}
	}
	badAsset := inventory.Asset{
		ID: "inj", Name: "FOO=evil", Slot: "mac", Connector: "doppler",
		Metadata: map[string]string{"dopplerProject": "app", "dopplerConfig": "prd", "env": "FOO=evil"},
	}
	if _, err := c.Stage(ctx, SwapRequest{Asset: badAsset, TargetAlg: keyring.AlgHS256, DryRun: true}); err == nil {
		t.Fatalf("expected Stage to reject secret name containing '='")
	}

	entry, err := keyring.GenerateSigningKey(keyring.AlgHS256)
	if err != nil {
		t.Fatal(err)
	}
	initialKR := &keyring.SigningKeyring{
		Active:       "k-init",
		RetirePolicy: keyring.RetirePolicyTTL,
		GraceSeconds: 3600,
		AllowedAlgs:  []string{keyring.AlgHS256},
		Keys:         map[string]keyring.SigningKeyEntry{"k-init": entry},
	}
	krBytes, _ := json.Marshal(initialKR)

	store := newMemDoppler(map[string]string{
		"app/prd/RAW_ENCRYPTION_KEY": "plain-hex-not-json-123456",
		"app/prd/OBEX_KEYRING_JSON":  string(krBytes),
	})
	withMemDoppler(t, store)

	rawAsset := inventory.Asset{
		ID: "raw-aead", Name: "RAW_ENCRYPTION_KEY", Slot: "aead", Connector: "doppler",
		Metadata: map[string]string{"dopplerProject": "app", "dopplerConfig": "prd", "env": "RAW_ENCRYPTION_KEY"},
	}
	if _, err := c.Stage(ctx, SwapRequest{Asset: rawAsset, TargetAlg: keyring.AlgAES256GCM, NewKeyID: "k-2"}); err == nil {
		t.Fatalf("expected keyring-json mode to refuse overwriting raw non-JSON Doppler secret")
	}

	krAsset := inventory.Asset{
		ID: "kr-sign", Name: "OBEX_KEYRING_JSON", Slot: "mac", Connector: "doppler",
		Metadata: map[string]string{
			"dopplerProject": "app",
			"dopplerConfig":  "prd",
			"env":            "OBEX_KEYRING_JSON",
			"dopplerFormat":  "keyring-json",
		},
	}
	_, ret := runExecutorOrder(t, c, SwapRequest{Asset: krAsset, TargetAlg: keyring.AlgHS256, NewKeyID: "k-rot"})
	if ret.Material["activeKid"] != "k-rot" || ret.Material["retireMode"] != "ttl" {
		t.Fatalf("unexpected signing keyring retire result: %+v", ret.Material)
	}
	updated, err := keyring.ParseSigningKeyring([]byte(store.secrets["app/prd/OBEX_KEYRING_JSON"]))
	if err != nil || updated.Active != "k-rot" || len(updated.Keys) != 2 {
		t.Fatalf("expected promoted signing keyring with 2 keys (grace), got %+v err=%v", updated, err)
	}
}

func TestDopplerRefusesAsymmetricNameAndPEMValue(t *testing.T) {
	ctx := context.Background()
	store := newMemDoppler(map[string]string{
		"app/prd/JWT_PUBLIC_KEY":          "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----",
		"app/prd/JWT_PUBLIC_KEY_PREVIOUS": "",
		"app/prd/CUSTOM_PEM_SECRET":       "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
		"app/prd/CUSTOM_PEM_SECRET_PREV":  "",
	})
	withMemDoppler(t, store)
	c := &DopplerConnector{}

	pubAsset := inventory.Asset{
		ID: "pub-1", Name: "JWT_PUBLIC_KEY", Slot: "mac", Connector: "doppler",
		Metadata: map[string]string{
			"dopplerProject": "app",
			"dopplerConfig":  "prd",
			"env":            "JWT_PUBLIC_KEY",
			"previousEnv":    "JWT_PUBLIC_KEY_PREVIOUS",
			"dopplerFormat":  "dual-key",
		},
	}
	if _, err := c.Stage(ctx, SwapRequest{Asset: pubAsset, TargetAlg: keyring.AlgHS256, NewKeyID: "k-1"}); err == nil {
		t.Fatalf("expected Doppler Stage to refuse JWT_PUBLIC_KEY asymmetric name")
	}

	pemAsset := inventory.Asset{
		ID: "pem-1", Name: "CUSTOM_PEM_SECRET", Slot: "mac", Connector: "doppler",
		Metadata: map[string]string{
			"dopplerProject": "app",
			"dopplerConfig":  "prd",
			"env":            "CUSTOM_PEM_SECRET",
			"previousEnv":    "CUSTOM_PEM_SECRET_PREV",
			"dopplerFormat":  "dual-key",
		},
	}
	if _, err := c.Stage(ctx, SwapRequest{Asset: pemAsset, TargetAlg: keyring.AlgHS256, NewKeyID: "k-2"}); err == nil {
		t.Fatalf("expected Doppler Stage to refuse overwriting PEM secret value")
	}
	if store.secrets["app/prd/CUSTOM_PEM_SECRET_NEXT"] != "" {
		t.Fatalf("expected no staged _NEXT written for refused PEM value")
	}
}
