package scanner

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
	"github.com/mars-soft/obex/internal/tlsprobe"
)

func ProbeTLSHosts(ctx context.Context, targets []string, now time.Time) []inventory.Asset {
	var clean []string
	seen := map[string]bool{}
	for _, t := range targets {
		_, hp, err := tlsprobe.NormalizeHost(t)
		if err != nil || seen[hp] {
			continue
		}
		seen[hp] = true
		clean = append(clean, hp)
	}
	if len(clean) == 0 {
		return nil
	}
	workers := 8
	if len(clean) < workers {
		workers = len(clean)
	}
	jobs := make(chan string, len(clean))
	for _, hp := range clean {
		jobs <- hp
	}
	close(jobs)

	var mu sync.Mutex
	var out []inventory.Asset
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for hp := range jobs {
				if ctx.Err() != nil {
					return
				}
				pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
				res, err := tlsprobe.ProbeHost(pctx, hp)
				cancel()
				if err != nil {
					continue
				}
				items := assetsFromTLSProbeResult(res, "", "", now, true)
				if len(items) > 0 {
					mu.Lock()
					out = append(out, items...)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return out
}

func assetsFromTLSProbeResult(res tlsprobe.Result, scopeOverride, brokerTag string, now time.Time, includeKEX bool) []inventory.Asset {
	host := res.Host
	hostPort := res.HostPort
	if host == "" {
		return nil
	}
	if hostPort == "" {
		hostPort = host + ":443"
	}
	scope := scopeOverride
	if scope == "" {
		scope = "tls:" + strings.ToLower(host)
	}
	loc := "tls://" + hostPort
	connector := "tls-probe"
	if brokerTag == "broker:cloudflare" {
		connector = "cloudflare"
	}
	baseTags := "tls,host:" + strings.ToLower(host)
	if brokerTag != "" {
		baseTags += "," + brokerTag
	}

	var out []inventory.Asset
	if res.LeafAlg != "" {
		label := "TLS leaf cert · " + host
		issuer := res.LeafSubject
		if issuer == "" {
			issuer = host
		}
		out = append(out, inventory.Asset{
			ID:         assetID("tls-leaf", hostPort),
			Name:       label,
			Scope:      scope,
			Location:   loc,
			Slot:       "sign.tls",
			CurrentAlg: res.LeafAlg,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  connector,
			Metadata: map[string]string{
				"host":     host,
				"hostPort": hostPort,
				"notAfter": res.LeafExpiry,
				"source":   "tls-probe",
				"kind":     "key",
				"issuer":   issuer,
				"rotation": "guided",
				"label":    label,
				"purpose":  fmt.Sprintf("Leaf TLS certificate for %s (%s, expires %s)", host, res.LeafAlg, res.LeafExpiry),
				"usedBy":   host,
				"impact":   "Re-issue TLS certificate with CNSA 1.0 ECDSA P-384 (or ML-DSA when supported).",
				"tags":     baseTags + ",cert",
			},
			LastScannedAt: now,
		})
	}
	if res.CAAlg != "" {
		label := "TLS CA chain · " + host
		impact := "Switch certificate issuance to a CNSA 1.0 compliant CA (ECDSA P-384 or higher)."
		if res.CAAlg == "ECDSA-P256" {
			impact = "Chrome distrusts ECDSA P-256 CAs starting March 15, 2027; migrate to a CNSA 1.0 P-384 CA."
		}
		chainDesc := strings.Join(res.CAChain, " → ")
		if chainDesc == "" {
			chainDesc = res.CAIssuer + " (" + res.CAAlg + ")"
		}
		out = append(out, inventory.Asset{
			ID:         assetID("tls-ca", hostPort),
			Name:       label,
			Scope:      scope,
			Location:   loc,
			Slot:       "sign.tls.ca",
			CurrentAlg: res.CAAlg,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  connector,
			Metadata: map[string]string{
				"host":     host,
				"hostPort": hostPort,
				"caChain":  chainDesc,
				"notAfter": res.CAExpiry,
				"source":   "tls-probe",
				"kind":     "setting",
				"issuer":   res.CAIssuer,
				"rotation": "guided",
				"label":    label,
				"purpose":  "Issuing CA chain: " + chainDesc,
				"usedBy":   host,
				"impact":   impact,
				"tags":     baseTags + ",ca",
			},
			LastScannedAt: now,
		})
	}
	if includeKEX && res.CurveName != "" {
		label := "TLS KEX · " + host
		out = append(out, inventory.Asset{
			ID:         assetID("tls-kex", hostPort),
			Name:       label,
			Scope:      scope,
			Location:   loc,
			Slot:       "kex.tls",
			CurrentAlg: res.CurveName,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  connector,
			Metadata: map[string]string{
				"host":     host,
				"hostPort": hostPort,
				"source":   "tls-probe",
				"kind":     "setting",
				"issuer":   "TLS",
				"rotation": "guided",
				"label":    label,
				"purpose":  fmt.Sprintf("Negotiated TLS key exchange (%s) for %s", res.CurveName, host),
				"usedBy":   host,
				"impact":   "Enable TLS 1.3 with X25519MLKEM768 hybrid post-quantum key exchange.",
				"tags":     baseTags + ",kex",
			},
			LastScannedAt: now,
		})
	}
	return out
}
