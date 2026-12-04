package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

func probeDopplerCryptoKeys(ctx context.Context, now time.Time) []inventory.Asset {
	dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	projRaw, err := runProbeCmd(dctx, 3*time.Second, nil, "doppler", "projects", "--json")
	if err != nil {
		return nil
	}
	var projects []struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(projRaw, &projects) != nil {
		return nil
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []inventory.Asset
	)
	sem := make(chan struct{}, 4)
	for _, p := range projects {
		if p.Name == "" || dctx.Err() != nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(projName string) {
			defer wg.Done()
			defer func() { <-sem }()
			cfgRaw, err := runProbeCmd(dctx, 3*time.Second, nil, "doppler", "configs", "--project", projName, "--json")
			if err != nil {
				return
			}
			var configs []struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(cfgRaw, &configs) != nil {
				return
			}
			targetCfg := pickProdConfig(configs)
			if targetCfg == "" {
				return
			}
			secRaw, err := runProbeCmd(dctx, 3*time.Second, nil, "doppler", "secrets", "--project", projName, "--config", targetCfg, "--only-names", "--json")
			if err != nil {
				return
			}
			var names map[string]any
			if json.Unmarshal(secRaw, &names) != nil {
				return
			}
			keys := make([]string, 0, len(names))
			for k := range names {
				keys = append(keys, k)
			}
			items := ParseDopplerCryptoKeyNames(projName, targetCfg, keys, now)
			if len(items) > 0 {
				upgradeDopplerPQAgeAssets(dctx, projName, targetCfg, names, items)
				mu.Lock()
				out = append(out, items...)
				mu.Unlock()
			}
		}(p.Name)
	}
	wg.Wait()
	return out
}

func upgradeDopplerPQAgeAssets(ctx context.Context, project, config string, secretNames map[string]any, items []inventory.Asset) {
	upperToOrig := make(map[string]string, len(secretNames))
	for k := range secretNames {
		upperToOrig[strings.ToUpper(strings.TrimSpace(k))] = k
	}
	upgradePQAgeAssets(items, func(a inventory.Asset) bool {
		envName := strings.ToUpper(strings.TrimSpace(a.Metadata["env"]))
		cand := strings.Replace(envName, "_PRIVATE_KEY", "_RECIPIENT", 1)
		if cand == envName || !strings.HasSuffix(cand, "_RECIPIENT") {
			return false
		}
		orig, ok := upperToOrig[cand]
		if !ok || orig == "" {
			return false
		}
		raw, err := runProbeCmd(ctx, 2*time.Second, nil, "doppler", "secrets", "get", orig, "--project", project, "--config", config, "--plain")
		return err == nil && isPQAgeRecipient(string(raw))
	})
}

func isPQAgeRecipient(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "age1pq1") {
			return true
		}
	}
	return false
}

func upgradePQAgeAssets(items []inventory.Asset, isPQ func(inventory.Asset) bool) {
	for i := range items {
		if items[i].CurrentAlg != "age-x25519" {
			continue
		}
		if !isPQ(items[i]) {
			continue
		}
		items[i].CurrentAlg = "age-x25519-pq"
		if items[i].Metadata != nil {
			delete(items[i].Metadata, "recommendedTemplate")
			items[i].Metadata["purpose"] = strings.Replace(items[i].Metadata["purpose"], "Age X25519 backup key", "Post-quantum hybrid age backup key", 1)
			items[i].Metadata["impact"] = "Post-quantum hybrid age keypair active."
		}
	}
}

func pickProdConfig(configs []struct {
	Name string `json:"name"`
}) string {
	for _, want := range []string{"prd", "prod", "production"} {
		for _, c := range configs {
			if strings.EqualFold(c.Name, want) {
				return c.Name
			}
		}
	}
	return ""
}

func ParseDopplerCryptoKeyNames(project, config string, names []string, now time.Time) []inventory.Asset {
	nameSet := make(map[string]string, len(names))
	for _, n := range names {
		u := strings.ToUpper(strings.TrimSpace(n))
		if u != "" {
			nameSet[u] = strings.TrimSpace(n)
		}
	}
	var out []inventory.Asset
	for _, envName := range names {
		upper := strings.ToUpper(strings.TrimSpace(envName))
		if upper == "" || isNonKeySuffix(upper) {
			continue
		}
		prevName := nameSet[upper+"_PREVIOUS"]
		spec, ok := classifyProvisionedCryptoKey(upper, project)
		if !ok && prevName != "" {
			spec = cryptoKeySpec{
				slot: "mac", alg: "HS256", readiness: inventory.ReadinessHotSwap,
				rotation: "auto", issuer: "Doppler", connector: "doppler",
				purpose: "Dual-key rotatable secret pair (" + prevName + ")",
				impact:  "Rotate zero-downtime via doppler-dual-key-pair playbook.",
			}
			ok = true
		}
		if !ok {
			continue
		}
		tags := []string{"project:" + strings.ToLower(project), "broker:doppler", "key"}
		if prevName != "" {
			tags = append(tags, "dual-key")
		}
		if spec.issuer != "" {
			tags = append(tags, "issuer:"+strings.ToLower(spec.issuer))
		}
		meta := map[string]string{
			"dopplerProject": project,
			"dopplerConfig":  config,
			"env":            envName,
			"source":         "doppler-names",
			"evidence":       "present",
			"kind":           "key",
			"issuer":         spec.issuer,
			"rotation":       spec.rotation,
			"label":          envName,
			"purpose":        fmt.Sprintf("Present in Doppler %s/%s · %s", project, config, spec.purpose),
			"usedBy":         fmt.Sprintf("Doppler %s/%s", project, config),
			"impact":         spec.impact,
			"tags":           strings.Join(tags, ","),
		}
		if prevName != "" {
			meta["previousEnv"] = prevName
			base := strings.TrimSuffix(upper, "_SECRET")
			if base == upper {
				base = strings.TrimSuffix(upper, "_KEY")
			}
			verName := nameSet[base+"_KEY_VERSION"]
			prevVerName := nameSet[base+"_KEY_VERSION_PREVIOUS"]
			if verName != "" && prevVerName != "" {
				meta["versionEnv"] = verName
				meta["previousVersionEnv"] = prevVerName
				meta["recommendedTemplate"] = "doppler-versioned-key-pair"
			} else {
				meta["recommendedTemplate"] = "doppler-dual-key-pair"
			}
		}
		if spec.alg == "age-x25519" {
			meta["recommendedTemplate"] = "doppler-age-pq-backup"
		}
		out = append(out, inventory.Asset{
			ID:            assetID("doppler-key", project, config, upper),
			Name:          envName,
			Scope:         "repo:" + project,
			Location:      fmt.Sprintf("doppler://%s/%s/%s", project, config, envName),
			Slot:          spec.slot,
			CurrentAlg:    spec.alg,
			Readiness:     spec.readiness,
			Connector:     spec.connector,
			BrokerRef:     fmt.Sprintf("doppler://%s/%s/%s", project, config, envName),
			Metadata:      meta,
			LastScannedAt: now,
		})
	}
	return out
}

func isNonKeySuffix(upper string) bool {
	for _, sfx := range []string{"_PREVIOUS", "_NEXT", "_ID", "_ENABLED", "_VERSION", "_TEAM_ID", "_EMAIL", "_URL", "_HOST", "_PORT", "_BUCKET", "_REGION"} {
		if strings.HasSuffix(upper, sfx) {
			return true
		}
	}
	return false
}

func classifyProvisionedCryptoKey(upper, project string) (cryptoKeySpec, bool) {
	switch {
	case strings.Contains(upper, "SERVICE_ACCOUNT") || strings.Contains(upper, "PLAY_INTEGRITY") || strings.Contains(upper, "PLAY_BILLING"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "RS256", readiness: inventory.ReadinessVendorLocked,
			rotation: "guided", issuer: "Google Cloud", connector: "gcloud",
			purpose: "Google Cloud RSA service-account key",
			impact:  "Create replacement key in Google Cloud IAM, update Doppler " + project + ", then delete old key.",
		}, true
	case strings.Contains(upper, "KEYSTORE"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "rsa-2048", readiness: inventory.ReadinessVendorLocked,
			rotation: "manual", issuer: "Android", connector: "1password",
			purpose: "Android RSA signing keystore",
			impact:  "Reset upload key via Google Play App Signing.",
		}, true
	case strings.Contains(upper, "APNS_KEY") || strings.Contains(upper, "APPLE_REVOCATION"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "ES256", readiness: inventory.ReadinessVendorLocked,
			rotation: "guided", issuer: "Apple", connector: "1password",
			purpose: "Apple ECDSA P-256 signing key",
			impact:  "Apple mandates ECDSA P-256 (ES256); generate replacement P8 key in Apple Developer portal and update Doppler " + project + ".",
		}, true
	case strings.Contains(upper, "AGE_PRIVATE_KEY"):
		return cryptoKeySpec{
			slot: "backup", alg: "age-x25519", readiness: inventory.ReadinessConfigSwap,
			rotation: "guided", issuer: "Self-hosted", connector: "1password",
			purpose: "Age X25519 backup key",
			impact:  "Generate new PQ-safe age keypair, re-encrypt backups, and update Doppler " + project + ".",
		}, true
	case strings.Contains(upper, "JWT_PRIVATE_KEY") || strings.Contains(upper, "PRIVATE_KEY") || strings.Contains(upper, "TLS_KEY"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "RS256", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", connector: "doppler",
			purpose: "Asymmetric private signing key",
			impact:  "Update verifiers to ML-DSA-65 or HS256 and roll out replacement key material.",
		}, true
	case strings.Contains(upper, "ENCRYPTION_KEY") || strings.Contains(upper, "ENCRYPTION_SECRET") || strings.Contains(upper, "OBEX_KEYRING"):
		return cryptoKeySpec{
			slot: "aead", alg: "aes-256-gcm", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Doppler", connector: "doppler",
			purpose: "AES-256-GCM encryption key",
			impact:  "Stage new key version alongside previous key so existing ciphertext decrypts cleanly.",
		}, true
	default:
		return cryptoKeySpec{}, false
	}
}

func probeOnePasswordCryptoKeys(ctx context.Context, now time.Time) []inventory.Asset {
	if os.Getenv("OBEX_SKIP_1PASSWORD") == "1" {
		return nil
	}
	raw, err := runProbeCmd(ctx, 4*time.Second, []string{"OP_BIOMETRIC_UNLOCK_ENABLED=false"}, "op", "item", "list", "--format=json")
	if err != nil {
		return nil
	}
	items := ParseOnePasswordCryptoItems(raw, now)
	upgradePQAgeAssets(items, func(a inventory.Asset) bool {
		itemID := a.Metadata["opItemId"]
		vaultID := a.Metadata["opVaultId"]
		if itemID == "" || vaultID == "" {
			return false
		}
		out, err := runProbeCmd(ctx, 3*time.Second, []string{"OP_BIOMETRIC_UNLOCK_ENABLED=false"}, "op", "item", "get", itemID, "--vault", vaultID, "--fields", "label=recipient", "--format=json")
		if err != nil {
			return false
		}
		var field struct {
			Value string `json:"value"`
		}
		return json.Unmarshal(out, &field) == nil && isPQAgeRecipient(field.Value)
	})
	return items
}

func ParseOnePasswordCryptoItems(raw []byte, now time.Time) []inventory.Asset {
	var items []struct {
		ID       string   `json:"id"`
		Title    string   `json:"title"`
		Category string   `json:"category"`
		Tags     []string `json:"tags"`
		Vault    struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"vault"`
	}
	if json.Unmarshal(raw, &items) != nil {
		return nil
	}
	var out []inventory.Asset
	for _, it := range items {
		cat := strings.ToUpper(strings.TrimSpace(it.Category))
		if cat == "API_CREDENTIAL" || cat == "LOGIN" {
			continue
		}
		spec, ok := classifyOnePasswordTitle(it.Title, cat)
		if !ok {
			continue
		}
		if spec.alg == "age-x25519" && hasPQTag(it.Tags) {
			spec.alg = "age-x25519-pq"
			spec.purpose = "Post-quantum hybrid age backup key"
			spec.impact = "Post-quantum hybrid age keypair active."
		}
		vault := it.Vault.Name
		if vault == "" {
			vault = "1Password"
		}
		tags := []string{"broker:1password", "key"}
		if spec.issuer != "" {
			tags = append(tags, "issuer:"+strings.ToLower(spec.issuer))
		}
		meta := map[string]string{
			"opItemId":  it.ID,
			"opVaultId": it.Vault.ID,
			"opVault":   vault,
			"source":   "op-cli",
			"evidence": "present",
			"kind":     "key",
			"issuer":   spec.issuer,
			"rotation": spec.rotation,
			"label":    it.Title,
			"purpose":  fmt.Sprintf("Stored in 1Password (%s) · %s", vault, spec.purpose),
			"usedBy":   "1Password · " + vault,
			"impact":   spec.impact,
			"tags":     strings.Join(tags, ","),
		}
		if spec.alg == "age-x25519" {
			meta["recommendedTemplate"] = "doppler-age-pq-backup"
		}
		out = append(out, inventory.Asset{
			ID:            assetID("op-key", it.ID),
			Name:          it.Title,
			Scope:         "broker:1password",
			Location:      "op://" + vault + "/" + it.Title,
			Slot:          spec.slot,
			CurrentAlg:    spec.alg,
			KeyID:         it.ID,
			Readiness:     spec.readiness,
			Connector:     "1password",
			VaultRef:      "op://" + vault + "/" + it.ID,
			Metadata:      meta,
			LastScannedAt: now,
		})
	}
	return out
}

func hasPQTag(tags []string) bool {
	for _, t := range tags {
		l := strings.ToLower(strings.TrimSpace(t))
		if l == "pqc" || l == "age-pq" || l == "age-x25519-pq" || l == "mlkem" {
			return true
		}
	}
	return false
}

func classifyOnePasswordTitle(title, cat string) (cryptoKeySpec, bool) {
	l := strings.ToLower(title)
	switch {
	case cat == "SSH_KEY":
		return cryptoKeySpec{
			slot: "sign.ssh", alg: "ssh-ed25519", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "1Password", purpose: "SSH key in 1Password",
			impact: "Generate replacement SSH key and update remote hosts.",
		}, true
	case strings.Contains(l, "keystore") || strings.Contains(l, "upload certificate"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "rsa-2048", readiness: inventory.ReadinessVendorLocked,
			rotation: "manual", issuer: "Android", purpose: "Android Play signing key/certificate",
			impact: "Reset upload key via Google Play App Signing (48h cooldown).",
		}, true
	case strings.Contains(l, "distribution certificate"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "rsa-2048", readiness: inventory.ReadinessVendorLocked,
			rotation: "guided", issuer: "Apple", purpose: "Apple Distribution signing certificate",
			impact: "Revoke and re-issue in Apple Developer Certificates.",
		}, true
	case strings.Contains(l, "signing private key"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "rsa-2048", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "1Password", purpose: "Code/update signing private key",
			impact: "Rotate signing keypair and distribute new public certificate.",
		}, true
	case strings.Contains(l, "service account"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "RS256", readiness: inventory.ReadinessVendorLocked,
			rotation: "guided", issuer: "Google Cloud", purpose: "Google Cloud RSA service-account JSON key",
			impact: "Create replacement key in Google Cloud IAM, update 1Password, then delete old key.",
		}, true
	case strings.Contains(l, "apns") && strings.Contains(l, "key"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "ES256", readiness: inventory.ReadinessVendorLocked,
			rotation: "guided", issuer: "Apple", purpose: "Apple Push Notification (APNs) ECDSA P-256 key",
			impact: "Apple mandates ECDSA P-256 (ES256); create new APNs P8 key in Apple Developer portal and update apps.",
		}, true
	case strings.Contains(l, "wireguard") && strings.Contains(l, "key"):
		return cryptoKeySpec{
			slot: "tunnel", alg: "wireguard", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "WireGuard", purpose: "WireGuard tunnel private key",
			impact: "Generate replacement WireGuard peer key and update peer config.",
		}, true
	case strings.Contains(l, "age key") || strings.Contains(l, "age private"):
		return cryptoKeySpec{
			slot: "backup", alg: "age-x25519", readiness: inventory.ReadinessConfigSwap,
			rotation: "guided", issuer: "Self-hosted", purpose: "Age X25519 backup key",
			impact: "Generate new PQ-safe age keypair and re-encrypt backup archives.",
		}, true
	default:
		return cryptoKeySpec{}, false
	}
}
