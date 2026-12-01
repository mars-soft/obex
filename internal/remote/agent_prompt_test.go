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
			Metadata: map[string]string{"kind": "code", "purpose": "switch to Ed25519", "absFiles": "/repo/a.ts:10\n/repo/b.ts:20"},
		},
	}
	text, path, count, err := BuildAgentPrompt(assets, prof, dir)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("expected 2 actions, got %d", count)
	}
	if !strings.Contains(text, "## Keys to Rotate") || !strings.Contains(text, "/repo/a.ts:10") {
		t.Fatalf("unexpected prompt text:\n%s", text)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected brief file written at %s: %v", path, err)
	}
}
