package connectors

import (
	"context"
	"testing"

	"github.com/mars-soft/obex/internal/inventory"
)

func TestDopplerConnectorRejectsInvalidSlotAndMissingMetadataOnDryRun(t *testing.T) {
	c := &DopplerConnector{}
	_, err := c.Stage(context.Background(), SwapRequest{
		Asset:     inventory.Asset{Name: "REDIS_URL", Slot: "sign.ssh"},
		TargetAlg: "HS256",
		DryRun:    true,
	})
	if err == nil {
		t.Fatalf("expected doppler to reject non-aead/mac slot on dry run")
	}

	_, err = c.Stage(context.Background(), SwapRequest{
		Asset:     inventory.Asset{Name: "KEYRING", Slot: "aead", Metadata: map[string]string{}},
		TargetAlg: "aes-256-gcm",
		DryRun:    true,
	})
	if err == nil {
		t.Fatalf("expected doppler to reject missing project/config on dry run")
	}
}

func TestCloudflareConnectorRejectsNonTLSAndMissingZoneOnDryRun(t *testing.T) {
	c := &CloudflareConnector{}
	_, err := c.Stage(context.Background(), SwapRequest{
		Asset:     inventory.Asset{Name: "CF_TOKEN", Slot: "mac", Metadata: map[string]string{"zoneId": "z1"}},
		TargetAlg: "X25519MLKEM768",
		DryRun:    true,
	})
	if err == nil {
		t.Fatalf("expected cloudflare to reject non-kex.tls slot on dry run")
	}

	_, err = c.Stage(context.Background(), SwapRequest{
		Asset:     inventory.Asset{Name: "CF_ZONE", Slot: "kex.tls", Metadata: map[string]string{}},
		TargetAlg: "X25519MLKEM768",
		DryRun:    true,
	})
	if err == nil {
		t.Fatalf("expected cloudflare to reject missing zoneId on dry run")
	}

	_, err = c.Stage(context.Background(), SwapRequest{
		Asset:     inventory.Asset{Name: "CF_ZONE", Slot: "kex.tls", Metadata: map[string]string{"zoneId": "../accounts/123"}},
		TargetAlg: "X25519MLKEM768",
		DryRun:    true,
	})
	if err == nil {
		t.Fatalf("expected cloudflare to reject path-traversal zoneId")
	}
}
