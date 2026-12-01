package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAutoDiscoverExcludesDeclaredOnlyManifestsAndGroupsRepoCode(t *testing.T) {
	ws := t.TempDir()
	repo := filepath.Join(ws, "payments-api")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repo, "auth.ts"), []byte("export const alg = 'RS256';\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "token.ts"), []byte("export const alg = 'RS256';\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "fleet-shape.json"), []byte(`{"env":{"JWT_PRIVATE_KEY":{"secret":true,"why":"schema only"},"REDIS_URL":{"secret":true,"why":"cache"}}}`), 0o600)

	assets, sum, err := AutoDiscover(context.Background(), DiscoverOptions{
		WorkspaceRoots: []string{ws},
		IncludeHost:    false,
		IncludeSSH:     false,
		IncludeTailnet: false,
		IncludeBrokers: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sum.ReposScanned != 1 {
		t.Fatalf("expected 1 repo scanned, got %d", sum.ReposScanned)
	}
	if len(assets) != 1 {
		t.Fatalf("expected 1 grouped code asset (excluding unverified fleet-shape declarations), got %d: %+v", len(assets), assets)
	}
	if assets[0].Metadata["count"] != "2" {
		t.Fatalf("expected count=2, got %q", assets[0].Metadata["count"])
	}
	if !strings.Contains(assets[0].Metadata["files"], "payments-api/auth.ts:1") {
		t.Fatalf("expected repo-prefixed file path, got %q", assets[0].Metadata["files"])
	}
}

func TestCanonicalHostAndSSHConfigParsing(t *testing.T) {
	cases := map[string]string{
		"Alice’s MacBook Air": "alices-air",
		"Alices-Air-ts":       "alices-air",
		"alices-air-linux":    "alices-air",
		"dev-box.local":       "dev-box",
	}
	for in, want := range cases {
		if got := canonicalHost(in); got != want {
			t.Fatalf("canonicalHost(%q) = %q, want %q", in, got, want)
		}
	}

	sshCfg := filepath.Join(t.TempDir(), "config")
	_ = os.WriteFile(sshCfg, []byte("Host prod-a\n  HostName 10.0.0.1\nHost *\n  IdentitiesOnly yes\n"), 0o600)
	hosts := ParseSSHConfigHosts(sshCfg)
	if len(hosts) != 1 || hosts[0] != "prod-a" {
		t.Fatalf("expected [prod-a], got %+v", hosts)
	}
}

func TestParseGPGColonsExtractsRealOwnerAndDates(t *testing.T) {
	sample := strings.Join([]string{
		"pub:u:4096:1:AAAABBBBCCCC1111:1700000000:::u:::escarESCA:",
		"fpr:::::::::00112233445566778899AAAABBBBCCCC1111:",
		"uid:u::::1700000000::HASH::build-bot <bot@example.com>::::::::::0:",
		"sub:u:4096:1:DDDDEEEEFFFF2222:1700000000::::::esa:",
	}, "\n")
	assets := ParseGPGColons(sample, "dev-host", time.Now().UTC())
	if len(assets) != 2 {
		t.Fatalf("expected 2 gpg assets, got %d", len(assets))
	}
	if !strings.Contains(assets[0].Metadata["purpose"], "build-bot <bot@example.com>") {
		t.Fatalf("expected real UID in purpose, got %q", assets[0].Metadata["purpose"])
	}
	if assets[0].Metadata["usedBy"] != "GPG" {
		t.Fatalf("expected usedBy=GPG, got %q", assets[0].Metadata["usedBy"])
	}
}

func TestAutoDiscoverReturnsErrorOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assets, _, err := AutoDiscover(ctx, DiscoverOptions{
		WorkspaceRoots: []string{t.TempDir()},
		IncludeHost:    false,
		IncludeSSH:     false,
		IncludeTailnet: false,
		IncludeBrokers: false,
	})
	if err == nil {
		t.Fatalf("expected context error, got nil with %d assets", len(assets))
	}
}
