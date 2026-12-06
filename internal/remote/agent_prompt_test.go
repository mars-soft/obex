package remote

import (
	"os"
	"strings"
	"testing"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/profile"
)

func TestBuildAgentPromptWritesBriefAndGroupsItems(t *testing.T) {
	prof, err := profile.Resolve("pq-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	assets := []inventory.Asset{
		{
			ID: "k1", Name: "SSH incoming · rsa host key", Slot: "sign.ssh", CurrentAlg: "ssh-rsa", Location: "/etc/ssh/ssh_host_rsa_key",
			Metadata: map[string]string{"kind": "key", "purpose": "sshd key", "impact": "regen host key"},
		},
		{
			ID: "c1", Name: "RS256 JWT · 2 files", Slot: "sign.software", CurrentAlg: "RS256",
			Readiness: inventory.ReadinessNeedsRefactor,
			Metadata:  map[string]string{"kind": "code", "purpose": "switch to Ed25519", "absFiles": "/repo/a.ts:10\n/repo/b.ts:20"},
		},
		{
			ID: "v1", Name: "Cloudflare Access (RS256) · browserAccess.ts", Slot: "sign.software", CurrentAlg: "RS256",
			Readiness: inventory.ReadinessVendorLocked,
			Metadata:  map[string]string{"kind": "code", "rotation": "vendor", "purpose": "Cloudflare Access JWT verification"},
		},
	}
	text, path, count, err := BuildAgentPrompt(assets, prof, dir)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("expected 2 actionable items (vendor-locked excluded), got %d", count)
	}
	if !strings.Contains(text, "## Keys to Rotate") || !strings.Contains(text, "/repo/a.ts:10") {
		t.Fatalf("unexpected prompt text:\n%s", text)
	}
	if !strings.Contains(text, "skills/obex-migrate/SKILL.md") || !strings.Contains(text, "obex helper init") || !strings.Contains(text, "--alg HS256") || !strings.Contains(text, "asymmetric-required") {
		t.Fatalf("expected prompt to reference obex-migrate skill, HS256 helper init, and asymmetric-protocol triage:\n%s", text)
	}
	if !strings.Contains(text, "## Vendor-Locked Protocols (Do Not Modify)") || !strings.Contains(text, "Cloudflare Access (RS256)") {
		t.Fatalf("expected vendor-locked protocols section:\n%s", text)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected brief file written at %s: %v", path, err)
	}
}
