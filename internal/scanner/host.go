package scanner

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

func ScanLocalHost() ([]inventory.Asset, error) {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	now := time.Now().UTC()
	var out []inventory.Asset

	out = append(out, scanSSHUserKeys(host, now)...)
	out = append(out, scanSSHHostKeys(host, now)...)
	out = append(out, scanSSHDKexPolicy(host, now)...)
	out = append(out, scanWireGuardInterfaces(host, now)...)
	out = append(out, scanHostServiceTLSCerts(host, now)...)
	out = append(out, scanGPGKeys(host, now)...)
	out = append(out, scanTailscaleLock(host, now)...)
	return out, nil
}

func canonicalHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "’", "'")
	s = strings.ReplaceAll(s, "'s ", "s-")
	s = strings.ReplaceAll(s, "macbook ", "")
	s = strings.Join(strings.Fields(s), "-")
	for _, suffix := range []string{"-tailscale", "-ts", "-linux", ".local", ".lan"} {
		s = strings.TrimSuffix(s, suffix)
	}
	return s
}

func sshPubFingerprint(keyB64 string) string {
	raw, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func ParseSSHConfigHosts(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var hosts []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "Host") {
			continue
		}
		alias := fields[1]
		if alias == "*" || strings.ContainsAny(alias, "*?") || seen[alias] {
			continue
		}
		seen[alias] = true
		hosts = append(hosts, alias)
	}
	return hosts
}

func scanSSHUserKeys(host string, now time.Time) []inventory.Asset {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	canon := canonicalHost(host)
	sshDir := filepath.Join(home, ".ssh")
	configHosts := ParseSSHConfigHosts(filepath.Join(sshDir, "config"))
	matches, _ := filepath.Glob(filepath.Join(sshDir, "*.pub"))
	var out []inventory.Asset
	for _, pubPath := range matches {
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			continue
		}
		fields := strings.Fields(string(raw))
		if len(fields) < 2 {
			continue
		}
		alg := fields[0]
		fp := sshPubFingerprint(fields[1])
		comment := ""
		if len(fields) >= 3 {
			comment = strings.Join(fields[2:], " ")
		}
		keyName := strings.TrimSuffix(filepath.Base(pubPath), ".pub")
		absPriv := strings.TrimSuffix(pubPath, ".pub")
		label := fmt.Sprintf("SSH outgoing · %s", keyName)

		purposeParts := []string{"Outgoing SSH key"}
		if comment != "" {
			purposeParts = append(purposeParts, "comment: "+comment)
		}
		if fp != "" {
			purposeParts = append(purposeParts, fp)
		}
		tags := []string{"machine:" + canon, "ssh", "outgoing"}
		for _, ch := range configHosts {
			tags = append(tags, "machine:"+canonicalHost(ch))
		}
		usedBy := "OpenSSH"
		if len(configHosts) > 0 {
			usedBy = "SSH targets: " + strings.Join(configHosts, ", ")
		}

		out = append(out, inventory.Asset{
			ID:         assetID("ssh-user", canon, filepath.Base(pubPath)),
			Name:       label,
			Scope:      "host:" + canon,
			Location:   "~/.ssh/" + keyName,
			Slot:       "sign.ssh",
			CurrentAlg: alg,
			KeyID:      fp,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  "host-ssh",
			Metadata: map[string]string{
				"host":     host,
				"absPath":  absPriv,
				"comment":  comment,
				"kind":     "key",
				"issuer":   "OpenSSH",
				"rotation": "guided",
				"label":    label,
				"purpose":  strings.Join(purposeParts, " · "),
				"usedBy":   usedBy,
				"impact":   "Enforce PQ SSH KEX (mlkem768x25519-sha256) and migrate RSA/DSA/P-256/Ed25519 SSH keys to ecdsa-sha2-nistp384 until PQ SSH auth rolls out.",
				"tags":     strings.Join(tags, ","),
			},
			LastScannedAt: now,
		})
	}
	return out
}

func scanSSHHostKeys(host string, now time.Time) []inventory.Asset {
	canon := canonicalHost(host)
	matches, _ := filepath.Glob("/etc/ssh/ssh_host_*_key.pub")
	var out []inventory.Asset
	for _, pubPath := range matches {
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			continue
		}
		fields := strings.Fields(string(raw))
		if len(fields) < 2 {
			continue
		}
		alg := fields[0]
		fp := sshPubFingerprint(fields[1])
		absPriv := strings.TrimSuffix(pubPath, ".pub")
		keyKind := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(pubPath), "ssh_host_"), "_key.pub")
		label := "SSH incoming · " + keyKind + " host key"
		purpose := "sshd host identity key"
		if fp != "" {
			purpose += " · " + fp
		}
		out = append(out, inventory.Asset{
			ID:         assetID("ssh-host", canon, filepath.Base(pubPath)),
			Name:       label,
			Scope:      "host:" + canon,
			Location:   absPriv,
			Slot:       "sign.ssh",
			CurrentAlg: alg,
			KeyID:      fp,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  "host-ssh",
			Metadata: map[string]string{
				"host":     host,
				"absPath":  absPriv,
				"kind":     "key",
				"issuer":   "OpenSSH",
				"rotation": "guided",
				"label":    label,
				"purpose":  purpose,
				"usedBy":   "sshd",
				"impact":   "Generate /etc/ssh/ssh_host_ecdsa_p384_key (ecdsa-sha2-nistp384), update HostKey in sshd_config, reload sshd, and update client known_hosts.",
				"tags":     fmt.Sprintf("machine:%s,ssh,incoming", canon),
			},
			LastScannedAt: now,
		})
	}
	return out
}

func formatUnixDate(raw string) string {
	sec, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || sec <= 0 {
		return ""
	}
	return time.Unix(sec, 0).UTC().Format("2006-01-02")
}

func scanGPGKeys(host string, now time.Time) []inventory.Asset {
	if _, err := exec.LookPath("gpg"); err != nil {
		return nil
	}
	raw, err := exec.Command("gpg", "--list-keys", "--with-colons").Output()
	if err != nil {
		return nil
	}
	return ParseGPGColons(string(raw), host, now)
}

func ParseGPGColons(raw, host string, now time.Time) []inventory.Asset {
	canon := canonicalHost(host)
	type gpgRec struct {
		record  string
		bits    string
		algo    string
		keyID   string
		created string
		expires string
		uid     string
		fpr     string
	}
	var recs []*gpgRec
	var curPrimary *gpgRec
	var curRec *gpgRec

	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		cols := strings.Split(line, ":")
		if len(cols) < 5 {
			continue
		}
		switch cols[0] {
		case "pub":
			r := &gpgRec{
				record:  "pub",
				bits:    cols[2],
				algo:    cols[3],
				keyID:   cols[4],
				created: safeCol(cols, 5),
				expires: safeCol(cols, 6),
			}
			recs = append(recs, r)
			curPrimary = r
			curRec = r
		case "sub":
			r := &gpgRec{
				record:  "sub",
				bits:    cols[2],
				algo:    cols[3],
				keyID:   cols[4],
				created: safeCol(cols, 5),
				expires: safeCol(cols, 6),
			}
			if curPrimary != nil {
				r.uid = curPrimary.uid
			}
			recs = append(recs, r)
			curRec = r
		case "uid":
			uid := safeCol(cols, 9)
			if curPrimary != nil && curPrimary.uid == "" && uid != "" {
				curPrimary.uid = uid
				for _, prev := range recs {
					if prev.uid == "" {
						prev.uid = uid
					}
				}
			}
		case "fpr":
			if curRec != nil && curRec.fpr == "" {
				curRec.fpr = safeCol(cols, 9)
			}
		}
	}

	var out []inventory.Asset
	for _, r := range recs {
		alg := gpgAlgoName(r.algo, r.bits)
		shortID := r.keyID
		if len(shortID) > 8 {
			shortID = shortID[len(shortID)-8:]
		}
		role := "GPG key"
		if r.record == "sub" {
			role = "GPG subkey"
		}
		label := fmt.Sprintf("%s · %s", role, shortID)
		var facts []string
		if r.uid != "" {
			facts = append(facts, r.uid)
		}
		if c := formatUnixDate(r.created); c != "" {
			facts = append(facts, "created "+c)
		}
		if e := formatUnixDate(r.expires); e != "" {
			facts = append(facts, "expires "+e)
		} else {
			facts = append(facts, "no expiry")
		}
		out = append(out, inventory.Asset{
			ID:         assetID("gpg", canon, r.keyID),
			Name:       label,
			Scope:      "host:" + canon,
			Location:   "gpg://" + r.keyID,
			Slot:       "sign.software",
			CurrentAlg: alg,
			KeyID:      r.keyID,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  "1password",
			Metadata: map[string]string{
				"host":        host,
				"record":      r.record,
				"uid":         r.uid,
				"fingerprint": r.fpr,
				"kind":        "key",
				"issuer":      "GPG",
				"rotation":    "manual",
				"label":       label,
				"purpose":     strings.Join(facts, " · "),
				"usedBy":      "GPG",
				"impact":      "Migrate signing workflows from RSA/ECC GPG keys to ML-DSA-65 or PQ-safe signing.",
				"tags":        fmt.Sprintf("machine:%s,gpg", canon),
			},
			LastScannedAt: now,
		})
	}
	return out
}

func safeCol(cols []string, i int) string {
	if i >= 0 && i < len(cols) {
		return strings.TrimSpace(cols[i])
	}
	return ""
}

func gpgAlgoName(code, bits string) string {
	switch code {
	case "1", "2", "3":
		return "rsa-" + bits
	case "17":
		return "dsa-" + bits
	case "19":
		switch bits {
		case "256":
			return "ecdsa-p256"
		case "384":
			return "ecdsa-p384"
		case "521":
			return "ecdsa-p521"
		default:
			return "ecdsa-" + bits
		}
	case "22":
		return "EdDSA"
	default:
		return "gpg-" + code + "-" + bits
	}
}

func scanTailscaleLock(host string, now time.Time) []inventory.Asset {
	if _, err := exec.LookPath("tailscale"); err != nil {
		return nil
	}
	raw, err := exec.Command("tailscale", "lock", "status").CombinedOutput()
	if err != nil {
		return nil
	}
	text := string(raw)
	locked := !strings.Contains(text, "NOT enabled")
	alg := "wireguard-psk256"
	if !locked {
		alg = "wireguard"
	}
	canon := canonicalHost(host)
	stateText := "Disabled"
	if locked {
		stateText = "Enabled"
	}
	return []inventory.Asset{{
		ID:         assetID("tailscale-lock", canon),
		Name:       "Tailnet Lock",
		Scope:      "host:" + canon,
		Location:   "tailscale://" + host,
		Slot:       "tunnel",
		CurrentAlg: alg,
		Readiness:  inventory.ReadinessNeedsRefactor,
		Connector:  "tunnel-wireguard",
		Metadata: map[string]string{
			"host":               host,
			"tailnetLockEnabled": fmt.Sprintf("%t", locked),
			"kind":               "setting",
			"issuer":             "Tailscale",
			"rotation":           "manual",
			"label":              "Tailnet Lock",
			"purpose":            "Tailnet Lock status: " + stateText,
			"usedBy":             "Tailscale",
			"impact":             "Run tailscale lock init on a trusted machine.",
			"tags":               fmt.Sprintf("machine:%s,tailnet", canon),
		},
		LastScannedAt: now,
	}}
}
