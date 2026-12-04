package scanner

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/profile"
	"github.com/mars-soft/obex/internal/tlsprobe"
)

func TestParseGitHubAndHetznerSSHKeys(t *testing.T) {
	now := time.Now().UTC()
	ghOut := "work-laptop\tssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\t2024-01-01\t101\nnew-box\tssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI\t2026-01-01\t102\n"
	ghAssets := ParseGitHubSSHKeys(ghOut, now)
	if len(ghAssets) != 2 {
		t.Fatalf("expected 2 GitHub SSH keys, got %d", len(ghAssets))
	}
	if ghAssets[0].CurrentAlg != "RSA-2048" || ghAssets[1].CurrentAlg != "ssh-ed25519" {
		t.Fatalf("unexpected GitHub key algorithms: %s, %s", ghAssets[0].CurrentAlg, ghAssets[1].CurrentAlg)
	}

	hcloudRaw := []byte(`[{"id":1,"name":"legacy","public_key":"ssh-rsa AAAAB3"},{"id":2,"name":"modern","public_key":"ssh-ed25519 AAAAC3"}]`)
	hcAssets := ParseHetznerSSHKeys(hcloudRaw, now)
	if len(hcAssets) != 2 {
		t.Fatalf("expected 2 Hetzner SSH keys, got %d", len(hcAssets))
	}
	if hcAssets[0].CurrentAlg != "RSA-2048" || hcAssets[1].CurrentAlg != "ssh-ed25519" {
		t.Fatalf("unexpected Hetzner key algorithms: %s, %s", hcAssets[0].CurrentAlg, hcAssets[1].CurrentAlg)
	}

	reg := connectors.NewDefaultRegistry()
	for _, name := range []string{"1password", "doppler", "github", "cloudflare", "fly", "hetzner", "neon", "stripe", "gcloud", "aws"} {
		if _, err := reg.Get(name); err != nil {
			t.Fatalf("broker connector %q missing from default registry: %v", name, err)
		}
	}
	for _, manualName := range []string{"neon", "stripe", "gcloud", "aws"} {
		conn, _ := reg.Get(manualName)
		if _, err := conn.Stage(context.Background(), connectors.SwapRequest{DryRun: false}); err == nil {
			t.Fatalf("discovery-only connector %q must refuse live Stage instead of falsely succeeding", manualName)
		}
	}
}

func TestProbeCloudflareWithDetectsPQAndLegacyZones(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/zones?"), r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": []map[string]string{
					{"id": "z-pq", "name": "pq.example.com"},
					{"id": "z-old", "name": "legacy.example.com"},
				},
			})
		case r.URL.Path == "/zones/z-pq/settings/min_tls_version":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{"value": "1.3"}})
		case r.URL.Path == "/zones/z-pq/settings/tls_1_3":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{"value": "on"}})
		case r.URL.Path == "/zones/z-pq/cache/origin_post_quantum_encryption":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{"value": "preferred"}})
		case r.URL.Path == "/zones/z-old/settings/min_tls_version":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{"value": "1.2"}})
		case r.URL.Path == "/zones/z-old/settings/tls_1_3":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{"value": "on"}})
		case r.URL.Path == "/zones/z-old/cache/origin_post_quantum_encryption":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]string{"value": "off"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	probeFn := func(_ context.Context, host string) (tlsprobe.Result, error) {
		if host == "pq.example.com" {
			return tlsprobe.Result{TLSVersion: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CurveName: "x25519mlkem768", IsTLS13: true, IsPQ: true}, nil
		}
		return tlsprobe.Result{TLSVersion: tls.VersionTLS12, CurveID: tls.X25519, CurveName: "x25519", IsTLS13: false, IsPQ: false}, nil
	}

	assets := probeCloudflareWith(context.Background(), srv.URL, "tok", srv.Client(), probeFn, time.Now().UTC())
	if len(assets) != 2 {
		t.Fatalf("expected 2 cloudflare zones, got %d", len(assets))
	}
	prof, err := profile.Resolve("pq-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	if assets[0].CurrentAlg != "x25519mlkem768" || !prof.IsCompliant(assets[0].Slot, assets[0].CurrentAlg) {
		t.Fatalf("expected pq zone compliant as x25519mlkem768, got alg=%s", assets[0].CurrentAlg)
	}
	if assets[1].CurrentAlg != "tls-1.2" || prof.IsCompliant(assets[1].Slot, assets[1].CurrentAlg) {
		t.Fatalf("expected legacy zone non-compliant as tls-1.2, got alg=%s", assets[1].CurrentAlg)
	}
}
