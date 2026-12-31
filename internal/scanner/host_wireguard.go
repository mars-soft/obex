package scanner

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

func scanWireGuardInterfaces(host string, now time.Time) []inventory.Asset {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if _, err := exec.LookPath("wg"); err == nil {
		env := []string{"WG_HIDE_KEYS=always", "WG_COLOR_MODE=never"}
		if raw, err := runProbeCmd(ctx, 3*time.Second, env, "wg", "show", "all"); err == nil {
			if assets := ParseWireGuardShowAll(string(raw), host, now); len(assets) > 0 {
				return assets
			}
		}
	}
	if _, err := exec.LookPath("ip"); err == nil {
		if raw, err := runProbeCmd(ctx, 3*time.Second, nil, "ip", "-o", "link", "show", "type", "wireguard"); err == nil {
			return ParseIPLinkWireGuard(string(raw), host, now)
		}
	}
	return nil
}

func ParseWireGuardShowAll(raw, host string, now time.Time) []inventory.Asset {
	type ifaceStats struct {
		total int
		psk   int
	}
	stats := map[string]*ifaceStats{}
	var cur *ifaceStats
	inPeer := false
	peerHasPSK := false

	flushPeer := func() {
		if cur != nil && inPeer {
			cur.total++
			if peerHasPSK {
				cur.psk++
			}
		}
		inPeer = false
		peerHasPSK = false
	}

	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		switch {
		case strings.HasPrefix(low, "interface:"):
			flushPeer()
			name := strings.TrimSpace(t[len("interface:"):])
			if name == "" {
				cur = nil
				continue
			}
			cur = stats[name]
			if cur == nil {
				cur = &ifaceStats{}
				stats[name] = cur
			}
		case strings.HasPrefix(low, "peer:"):
			if cur == nil {
				continue
			}
			flushPeer()
			inPeer = true
		case strings.HasPrefix(low, "preshared key:"):
			if cur == nil || !inPeer {
				continue
			}
			val := strings.TrimSpace(t[len("preshared key:"):])
			if val != "" && !strings.EqualFold(val, "(none)") {
				peerHasPSK = true
			}
		}
	}
	flushPeer()

	if len(stats) == 0 {
		return nil
	}
	ifaces := make([]string, 0, len(stats))
	for name := range stats {
		ifaces = append(ifaces, name)
	}
	sort.Strings(ifaces)
	canon := canonicalHost(host)
	out := make([]inventory.Asset, 0, len(ifaces))
	for _, iface := range ifaces {
		st := stats[iface]
		alg := "wireguard"
		purpose := fmt.Sprintf("WireGuard interface %s (%d/%d peers with 256-bit PSK — Curve25519 only)", iface, st.psk, st.total)
		impact := "Generate unique 256-bit PresharedKeys (wg genpsk), back them up in your password vault, and apply to all peers on both ends."
		if st.total == 0 {
			purpose = fmt.Sprintf("WireGuard interface %s (0 peers configured)", iface)
		} else if st.psk == st.total {
			alg = "wireguard-psk256"
			purpose = fmt.Sprintf("WireGuard interface %s (%d/%d peers enforcing 256-bit PSK)", iface, st.psk, st.total)
			impact = "All WireGuard peers enforce a 256-bit post-quantum PresharedKey."
		}
		label := "WireGuard · " + iface
		out = append(out, inventory.Asset{
			ID:         assetID("wireguard", canon, iface),
			Name:       label,
			Scope:      "host:" + canon,
			Location:   "/etc/wireguard/" + iface + ".conf",
			Slot:       "tunnel",
			CurrentAlg: alg,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  "tunnel-wireguard",
			Metadata: map[string]string{
				"host":       host,
				"absPath":    "/etc/wireguard/" + iface + ".conf",
				"interface":  iface,
				"peersTotal": fmt.Sprintf("%d", st.total),
				"peersPSK":   fmt.Sprintf("%d", st.psk),
				"kind":       "setting",
				"issuer":     "WireGuard",
				"rotation":   "guided",
				"label":      label,
				"purpose":    purpose,
				"usedBy":     "WireGuard",
				"impact":     impact,
				"tags":       fmt.Sprintf("machine:%s,wireguard,tunnel", canon),
			},
			LastScannedAt: now,
		})
	}
	return out
}

func ParseIPLinkWireGuard(raw, host string, now time.Time) []inventory.Asset {
	seen := map[string]bool{}
	var ifaces []string
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[1])
		if at := strings.IndexByte(name, '@'); at > 0 {
			name = name[:at]
		}
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		ifaces = append(ifaces, name)
	}
	if len(ifaces) == 0 {
		return nil
	}
	sort.Strings(ifaces)
	canon := canonicalHost(host)
	out := make([]inventory.Asset, 0, len(ifaces))
	for _, iface := range ifaces {
		label := "WireGuard · " + iface
		out = append(out, inventory.Asset{
			ID:         assetID("wireguard", canon, iface),
			Name:       label,
			Scope:      "host:" + canon,
			Location:   "/etc/wireguard/" + iface + ".conf",
			Slot:       "tunnel",
			CurrentAlg: "wireguard",
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  "tunnel-wireguard",
			Metadata: map[string]string{
				"host":      host,
				"absPath":   "/etc/wireguard/" + iface + ".conf",
				"interface": iface,
				"kind":      "setting",
				"issuer":    "WireGuard",
				"rotation":  "guided",
				"label":     label,
				"purpose":   fmt.Sprintf("WireGuard interface %s detected (run with privileges to verify 256-bit PSK per peer)", iface),
				"usedBy":    "WireGuard",
				"impact":    "Verify every peer has a unique 256-bit PresharedKey via sudo wg show " + iface + ".",
				"tags":      fmt.Sprintf("machine:%s,wireguard,tunnel", canon),
			},
			LastScannedAt: now,
		})
	}
	return out
}
