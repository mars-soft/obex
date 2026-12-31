package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/tlsprobe"
)

func discoverVaultsAndBrokers(ctx context.Context, now time.Time) ([]inventory.Asset, int) {
	probes := []func(context.Context, time.Time) []inventory.Asset{
		probeGitHub,
		probeCloudflare,
		probeHetzner,
		probeGCloud,
		probeDopplerCryptoKeys,
		probeOnePasswordCryptoKeys,
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out []inventory.Asset
	brokers := 0
	for _, fn := range probes {
		wg.Add(1)
		go func(p func(context.Context, time.Time) []inventory.Asset) {
			defer wg.Done()
			items := p(ctx, now)
			if len(items) > 0 {
				mu.Lock()
				out = append(out, items...)
				brokers++
				mu.Unlock()
			}
		}(fn)
	}
	wg.Wait()
	return out, brokers
}

func runProbeCmd(ctx context.Context, timeout time.Duration, extraEnv []string, name string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, err
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.Output()
}

func probeGitHub(ctx context.Context, now time.Time) []inventory.Asset {
	raw, err := runProbeCmd(ctx, 3*time.Second, nil, "gh", "ssh-key", "list")
	if err != nil {
		return nil
	}
	return ParseGitHubSSHKeys(string(raw), now)
}

func ParseGitHubSSHKeys(raw string, now time.Time) []inventory.Asset {
	var out []inventory.Asset
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		title := strings.TrimSpace(parts[0])
		keyBlob := strings.TrimSpace(parts[1])
		id := ""
		if len(parts) >= 4 {
			id = strings.TrimSpace(parts[3])
		}
		alg := sshKeyAlgFromBlob(keyBlob)
		label := "SSH key · " + title
		out = append(out, inventory.Asset{
			ID:         assetID("gh-ssh-key", title+"-"+id),
			Name:       label,
			Scope:      "broker:github",
			Location:   "github://ssh-keys/" + title,
			Slot:       "sign.ssh",
			CurrentAlg: alg,
			Readiness:  inventory.ReadinessAPIRotate,
			Connector:  "github",
			Metadata: map[string]string{
				"githubKeyId": id,
				"title":       title,
				"source":      "gh-cli",
				"kind":        "key",
				"issuer":      "GitHub",
				"rotation":    "auto",
				"label":       label,
				"purpose":     "SSH key authenticating Git push & pull to GitHub",
				"usedBy":      "GitHub",
				"impact":      "Adds replacement ECDSA P-384 (ecdsa-sha2-nistp384) key to GitHub before removing old key.",
				"tags":        "broker:github,ssh,outgoing",
			},
			LastScannedAt: now,
		})
	}
	return out
}

func sshKeyAlgFromBlob(blob string) string {
	switch {
	case strings.HasPrefix(blob, "ssh-rsa"):
		return "RSA-2048"
	case strings.HasPrefix(blob, "ssh-dss"):
		return "ssh-dss"
	case strings.HasPrefix(blob, "ssh-ed25519"), strings.HasPrefix(blob, "sk-ssh-ed25519"):
		return "ssh-ed25519"
	case strings.HasPrefix(blob, "ecdsa-sha2-nistp256"), strings.HasPrefix(blob, "sk-ecdsa-sha2-nistp256"):
		return "ecdsa-sha2-nistp256"
	case strings.HasPrefix(blob, "ecdsa-sha2-nistp384"):
		return "ecdsa-sha2-nistp384"
	case strings.HasPrefix(blob, "ecdsa-sha2-nistp521"):
		return "ecdsa-sha2-nistp521"
	default:
		return "ssh-ed25519"
	}
}

func probeCloudflare(ctx context.Context, now time.Time) []inventory.Asset {
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	if token == "" {
		return nil
	}
	return probeCloudflareWith(ctx, "https://api.cloudflare.com/client/v4", token, &http.Client{Timeout: 4 * time.Second}, tlsprobe.ProbeHost, now)
}

func fetchCFSetting(ctx context.Context, client *http.Client, url, token string) (string, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", resp.StatusCode
	}
	var payload struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if json.NewDecoder(resp.Body).Decode(&payload) != nil {
		return "", resp.StatusCode
	}
	return strings.TrimSpace(payload.Result.Value), resp.StatusCode
}

func probeCloudflareWith(
	ctx context.Context,
	apiBase, token string,
	client *http.Client,
	probeFn func(context.Context, string) (tlsprobe.Result, error),
	now time.Time,
) []inventory.Asset {
	base := strings.TrimRight(apiBase, "/")
	tctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodGet, base+"/zones?per_page=50", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode >= 300 {
		if resp != nil {
			resp.Body.Close()
		}
		return nil
	}
	defer resp.Body.Close()
	var body struct {
		Result []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"result"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return nil
	}
	var out []inventory.Asset
	for _, z := range body.Result {
		minTLS, _ := fetchCFSetting(tctx, client, base+"/zones/"+z.ID+"/settings/min_tls_version", token)
		tls13, _ := fetchCFSetting(tctx, client, base+"/zones/"+z.ID+"/settings/tls_1_3", token)
		originPQ, originCode := fetchCFSetting(tctx, client, base+"/zones/"+z.ID+"/cache/origin_post_quantum_encryption", token)
		if originPQ == "" && (originCode == http.StatusBadRequest || originCode == http.StatusNotFound || originCode == http.StatusMethodNotAllowed) {
			originPQ = "auto"
		}
		edgeCurve := ""
		edgePQ := false
		var probed tlsprobe.Result
		var hasProbe bool
		if probeFn != nil {
			pctx, pcancel := context.WithTimeout(tctx, 3*time.Second)
			if res, perr := probeFn(pctx, z.Name); perr == nil {
				if res.Host == "" {
					res.Host = z.Name
				}
				if res.HostPort == "" {
					res.HostPort = z.Name + ":443"
				}
				probed = res
				hasProbe = true
				edgeCurve = res.CurveName
				edgePQ = res.IsTLS13 && res.IsPQ
			}
			pcancel()
		}

		originOK := strings.EqualFold(originPQ, "preferred") || strings.EqualFold(originPQ, "supported") || strings.EqualFold(originPQ, "auto")
		curAlg := "X25519"
		if edgePQ && minTLS == "1.3" && originOK {
			curAlg = edgeCurve
			if curAlg == "" {
				curAlg = "x25519mlkem768"
			}
		} else if minTLS != "" && minTLS != "1.3" {
			curAlg = "tls-" + minTLS
		}

		label := "Cloudflare TLS · " + z.Name
		detailParts := []string{}
		if minTLS != "" {
			detailParts = append(detailParts, "min TLS "+minTLS)
		}
		if edgeCurve != "" {
			detailParts = append(detailParts, "edge "+edgeCurve)
		}
		if originPQ != "" {
			detailParts = append(detailParts, "origin PQ "+originPQ)
		}
		purpose := "Edge & origin TLS 1.3 post-quantum key exchange for " + z.Name
		if len(detailParts) > 0 {
			purpose += " (" + strings.Join(detailParts, ", ") + ")"
		}
		out = append(out, inventory.Asset{
			ID: assetID("cf-zone", z.ID), Name: label, Scope: "broker:cloudflare", Location: "cloudflare://zones/" + z.Name,
			Slot: "kex.tls", CurrentAlg: curAlg, Readiness: inventory.ReadinessAPIRotate, Connector: "cloudflare",
			Metadata: map[string]string{
				"zoneId":        z.ID,
				"zoneName":      z.Name,
				"minTlsVersion": minTLS,
				"tls13":         tls13,
				"originPq":      originPQ,
				"edgeCurve":     edgeCurve,
				"source":        "cloudflare-api",
				"label":         label,
				"kind":          "setting",
				"issuer":        "Cloudflare",
				"rotation":      "auto",
				"purpose":       purpose,
				"usedBy":        z.Name,
				"impact":        "Enforces TLS 1.3 + X25519MLKEM768 hybrid PQ key exchange on Cloudflare edge and origin; legacy TLS 1.2 clients blocked.",
				"tags":          "broker:cloudflare,tls,pq",
			},
			LastScannedAt: now,
		})
		if hasProbe {
			out = append(out, assetsFromTLSProbeResult(probed, "broker:cloudflare", "broker:cloudflare", now, false)...)
		}
	}
	return out
}

func probeFly(ctx context.Context, now time.Time) []inventory.Asset {
	raw, err := runProbeCmd(ctx, 3*time.Second, nil, "flyctl", "apps", "list", "--json")
	if err != nil {
		return nil
	}
	var apps []struct {
		Name   string `json:"Name"`
		Status string `json:"Status"`
	}
	if json.Unmarshal(raw, &apps) != nil {
		return nil
	}
	var out []inventory.Asset
	for _, a := range apps {
		if a.Name == "" {
			continue
		}
		label := "Fly.io app secrets · " + a.Name
		out = append(out, inventory.Asset{
			ID: assetID("fly-cli-app", a.Name), Name: label, Scope: "broker:fly", Location: "fly://" + a.Name,
			Slot: "mac", CurrentAlg: "HS256", Readiness: inventory.ReadinessAPIRotate, Connector: "fly",
			Metadata: map[string]string{
				"flyApp": a.Name, "status": a.Status, "source": "flyctl", "label": label,
				"purpose": "Runtime environment secrets for Fly app " + a.Name, "usedBy": "Fly.io app " + a.Name,
				"impact": "Stages new secret slot before deploy; zero downtime",
				"tags":   "broker:fly,project:" + strings.ToLower(a.Name) + ",secret",
			},
			LastScannedAt: now,
		})
	}
	return out
}
