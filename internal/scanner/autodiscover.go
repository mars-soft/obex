package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

type DiscoverOptions struct {
	WorkspaceRoots []string
	TLSHosts       []string
	IncludeHost    bool
	IncludeSSH     bool
	IncludeTailnet bool
	IncludeBrokers bool
}

type DiscoverSummary struct {
	ReposScanned int `json:"reposScanned"`
	HostsFound   int `json:"hostsFound"`
	VaultsFound  int `json:"vaultsFound"`
	AssetsFound  int `json:"assetsFound"`
}

func DefaultWorkspaceRoots() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	candidates := []string{
		filepath.Join(home, "Dev"),
		filepath.Join(home, "dev"),
		filepath.Join(home, "Projects"),
		filepath.Join(home, "projects"),
		filepath.Join(home, "src"),
		filepath.Join(home, "code"),
		filepath.Join(home, "workspace"),
		filepath.Join(home, "repos"),
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			if abs, err := filepath.Abs(c); err == nil && !seen[abs] {
				seen[abs] = true
				out = append(out, abs)
			}
		}
	}
	return out
}

func AutoDiscover(ctx context.Context, opts DiscoverOptions) ([]inventory.Asset, DiscoverSummary, error) {
	now := time.Now().UTC()
	var sum DiscoverSummary
	var all []inventory.Asset
	var mu sync.Mutex

	if opts.IncludeHost {
		if ha, err := ScanLocalHost(); err == nil {
			all = append(all, ha...)
			sum.HostsFound++
		}
	}

	roots := opts.WorkspaceRoots
	if len(roots) == 0 {
		roots = DefaultWorkspaceRoots()
	}

	repoDirs := map[string]bool{}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
			repoDirs[root] = true
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			sub := filepath.Join(root, e.Name())
			if _, err := os.Stat(filepath.Join(sub, ".git")); err == nil {
				repoDirs[sub] = true
			}
		}
	}

	var sortedRepos []string
	for r := range repoDirs {
		sortedRepos = append(sortedRepos, r)
	}
	sort.Strings(sortedRepos)
	sum.ReposScanned = len(sortedRepos)

	envProfiles := map[string]RepoEnvProfile{}
	if len(sortedRepos) > 0 {
		workers := 8
		if len(sortedRepos) < workers {
			workers = len(sortedRepos)
		}
		jobs := make(chan string, len(sortedRepos))
		for _, r := range sortedRepos {
			jobs <- r
		}
		close(jobs)

		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for repoDir := range jobs {
					if ctx.Err() != nil {
						return
					}
					prof := ScanRepoEnvProfile(repoDir)
					ra, err := ScanRepo(repoDir)
					mu.Lock()
					key := strings.ToLower(prof.RepoName)
					if existing, ok := envProfiles[key]; ok {
						for k, v := range prof.Constraints {
							if _, exists := existing.Constraints[k]; !exists {
								existing.Constraints[k] = v
							}
						}
						if existing.Deploy.Platform == "" {
							existing.Deploy = prof.Deploy
						}
						envProfiles[key] = existing
					} else {
						envProfiles[key] = prof
					}
					if err == nil && len(ra) > 0 {
						all = append(all, ra...)
					}
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}

	if err := ctx.Err(); err != nil {
		return nil, sum, err
	}
	if opts.IncludeTailnet {
		tsAssets, peers := discoverTailnetPeers(ctx, now)
		all = append(all, tsAssets...)
		sum.HostsFound += peers
	}
	if opts.IncludeBrokers {
		bAssets, vaults := discoverVaultsAndBrokers(ctx, now)
		all = append(all, bAssets...)
		sum.VaultsFound += vaults
	}

	tlsHosts := append([]string{}, opts.TLSHosts...)
	if envHosts := strings.TrimSpace(os.Getenv("OBEX_TLS_HOSTS")); envHosts != "" {
		for _, h := range strings.Split(envHosts, ",") {
			if t := strings.TrimSpace(h); t != "" {
				tlsHosts = append(tlsHosts, t)
			}
		}
	}
	if len(tlsHosts) > 0 {
		all = append(all, ProbeTLSHosts(ctx, tlsHosts, now)...)
	}

	if err := ctx.Err(); err != nil {
		return nil, sum, err
	}
	EnrichAssetsWithEnvProfiles(all, envProfiles)
	sum.AssetsFound = len(all)
	return all, sum, nil
}

func discoverTailnetPeers(ctx context.Context, now time.Time) ([]inventory.Asset, int) {
	if _, err := exec.LookPath("tailscale"); err != nil {
		return nil, 0
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(tctx, "tailscale", "status", "--json").Output()
	if err != nil {
		return nil, 0
	}
	type tsNode struct {
		ID       string `json:"ID"`
		HostName string `json:"HostName"`
		OS       string `json:"OS"`
		Online   bool   `json:"Online"`
		isSelf   bool
	}
	var status struct {
		Self *tsNode           `json:"Self"`
		Peer map[string]tsNode `json:"Peer"`
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return nil, 0
	}
	nodes := make([]tsNode, 0, len(status.Peer)+1)
	if status.Self != nil && status.Self.HostName != "" {
		selfNode := *status.Self
		selfNode.isSelf = true
		nodes = append(nodes, selfNode)
	}
	for _, p := range status.Peer {
		if p.HostName != "" {
			nodes = append(nodes, p)
		}
	}
	var out []inventory.Asset
	for _, p := range nodes {
		canon := canonicalHost(p.HostName)
		label := "Tailscale node · " + p.HostName
		if p.isSelf {
			label += " (this host)"
		}
		state := "offline"
		if p.Online {
			state = "online"
		}
		meta := map[string]string{
			"os":       p.OS,
			"online":   fmt.Sprintf("%t", p.Online),
			"source":   "tailnet",
			"kind":     "setting",
			"issuer":   "Tailscale",
			"rotation": "vendor",
			"label":    label,
			"purpose":  fmt.Sprintf("Tailscale node (%s, %s) · WireGuard protocol controlled by Tailscale", p.OS, state),
			"usedBy":   "Tailscale",
			"impact":   "Tailscale controls the WireGuard cipher; use a break-glass playbook to deauthorize a compromised device.",
			"tags":     fmt.Sprintf("machine:%s,tailnet,vendor-locked", canon),
		}
		if p.isSelf {
			meta["isSelf"] = "true"
		}
		if p.ID != "" {
			meta["tailscaleDeviceId"] = p.ID
		}
		out = append(out, inventory.Asset{
			ID:            assetID("tailnet-peer", canon),
			Name:          label,
			Scope:         "host:" + canon,
			Location:      "tailscale://" + p.HostName,
			Slot:          "tunnel",
			CurrentAlg:    "wireguard",
			Readiness:     inventory.ReadinessVendorLocked,
			Connector:     "tunnel-wireguard",
			Metadata:      meta,
			LastScannedAt: now,
		})
	}
	return out, len(out)
}
