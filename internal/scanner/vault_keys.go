package scanner

import (
	"context"
	"encoding/json"
	"fmt"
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
				upgradeDopplerTLSCertAssets(dctx, projName, targetCfg, names, items)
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
		var verName, prevVerName string
		if prevName != "" {
			base := strings.TrimSuffix(upper, "_SECRET")
			if base == upper {
				base = strings.TrimSuffix(upper, "_KEY")
			}
			if base != "" {
				if v := nameSet[base+"_KEY_VERSION"]; v != "" && nameSet[base+"_KEY_VERSION_PREVIOUS"] != "" {
					verName = v
					prevVerName = nameSet[base+"_KEY_VERSION_PREVIOUS"]
				} else if v := nameSet[base+"_VERSION"]; v != "" && nameSet[base+"_VERSION_PREVIOUS"] != "" {
					verName = v
					prevVerName = nameSet[base+"_VERSION_PREVIOUS"]
				}
			}
		}
		isObexKeyring := isObexKeyringEnv(upper)
		spec, ok := classifyProvisionedCryptoKey(upper, project)
		if !ok && prevName != "" && isSymmetricSecretEnvName(upper) {
			spec = cryptoKeySpec{
				slot: "mac", alg: "HS256", readiness: inventory.ReadinessHotSwap,
				rotation: "auto", issuer: "Doppler", connector: "doppler",
				purpose: "Dual-key rotatable secret pair (" + prevName + ")",
				impact:  "Rotate zero-downtime in Doppler (keeps " + prevName + " for rollover grace).",
			}
			ok = true
		}
		if !ok {
			continue
		}
		if !isObexKeyring && spec.connector == "doppler" && spec.slot == "aead" && prevName != "" {
			spec.rotation = "auto"
			spec.readiness = inventory.ReadinessHotSwap
			if verName != "" && prevVerName != "" {
				spec.purpose = fmt.Sprintf("Versioned AES-256-GCM key quad (%s, %s)", prevName, verName)
				spec.impact = "Rotate zero-downtime in Doppler (shifts secret + KEY_VERSION into _PREVIOUS slots until DB re-encryption completes)."
			} else {
				spec.purpose = fmt.Sprintf("Dual-key AES-256-GCM secret pair (%s)", prevName)
				spec.impact = "Rotate zero-downtime in Doppler (keeps " + prevName + " for decrypt until DB re-encryption completes)."
			}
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
		if isObexKeyring {
			meta["dopplerFormat"] = "keyring-json"
			if spec.slot == "aead" {
				meta["retirePolicy"] = "reencrypt"
			} else {
				meta["retirePolicy"] = "ttl"
			}
		} else if prevName != "" {
			meta["previousEnv"] = prevName
			if verName != "" && prevVerName != "" {
				meta["versionEnv"] = verName
				meta["previousVersionEnv"] = prevVerName
				meta["recommendedTemplate"] = "doppler-versioned-key-pair"
				if spec.connector == "doppler" && (spec.slot == "aead" || spec.slot == "mac") {
					meta["dopplerFormat"] = "versioned-quad"
				}
			} else {
				meta["recommendedTemplate"] = "doppler-dual-key-pair"
				if spec.connector == "doppler" && (spec.slot == "aead" || spec.slot == "mac") {
					meta["dopplerFormat"] = "dual-key"
				}
			}
			if spec.connector == "doppler" {
				if spec.slot == "aead" {
					meta["retirePolicy"] = "reencrypt"
				} else if spec.slot == "mac" {
					meta["retirePolicy"] = "ttl"
				}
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

func isObexKeyringEnv(upper string) bool {
	return strings.Contains(upper, "OBEX_KEYRING") ||
		(strings.HasPrefix(upper, "OBEX_") && strings.Contains(upper, "KEYRING")) ||
		strings.HasSuffix(upper, "_KEYRING_JSON")
}

func isAsymmetricPublicOrCertEnv(upper string) bool {
	return strings.Contains(upper, "PUBLIC_KEY") ||
		strings.HasSuffix(upper, "_PUBKEY") ||
		strings.HasSuffix(upper, "_PUB_KEY") ||
		strings.Contains(upper, "TLS_CERT") ||
		strings.HasSuffix(upper, "_CERTIFICATE") ||
		strings.HasSuffix(upper, "_CERT") ||
		strings.HasSuffix(upper, "_CERT_PEM")
}

func isSymmetricSecretEnvName(upper string) bool {
	if isAsymmetricPublicOrCertEnv(upper) ||
		strings.Contains(upper, "PRIVATE_KEY") ||
		strings.Contains(upper, "SSH_KEY") ||
		strings.Contains(upper, "PGP_KEY") ||
		strings.Contains(upper, "GPG_KEY") ||
		strings.Contains(upper, "AGE_KEY") ||
		strings.Contains(upper, "RSA_KEY") ||
		strings.Contains(upper, "ECDSA_KEY") ||
		strings.Contains(upper, "ED25519_KEY") ||
		strings.Contains(upper, "KEYSTORE") ||
		strings.Contains(upper, "RECIPIENT") ||
		strings.Contains(upper, "JWKS") ||
		strings.HasSuffix(upper, "_PEM") ||
		strings.HasSuffix(upper, "_KID") ||
		strings.HasSuffix(upper, "_ID") {
		return false
	}
	switch upper {
	case "SECRET_KEY", "SECRET_KEY_BASE", "APP_KEY", "SESSION_KEY", "API_KEY", "HMAC_KEY", "SIGNING_KEY":
		return true
	}
	for _, sfx := range []string{
		"_SECRET", "_PEPPER", "_TOKEN", "_HMAC",
		"_KEY", "_KEY_BASE", "_PASSWORD", "_PASS", "_SALT",
	} {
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
			rotation: "vendor", issuer: "Google Cloud", connector: "gcloud",
			purpose: "Google Cloud RSA service-account key",
			impact:  "Create replacement key in Google Cloud IAM, update Doppler " + project + ", then delete old key.",
		}, true
	case strings.Contains(upper, "KEYSTORE"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "rsa-2048", readiness: inventory.ReadinessVendorLocked,
			rotation: "vendor", issuer: "Android", connector: "1password",
			purpose: "Android RSA signing keystore",
			impact:  "Reset upload key via Google Play App Signing.",
		}, true
	case strings.Contains(upper, "APNS_KEY") || strings.Contains(upper, "APPLE_REVOCATION"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "ES256", readiness: inventory.ReadinessVendorLocked,
			rotation: "vendor", issuer: "Apple", connector: "1password",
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
	case isTLSPEMCAEnv(upper):
		return cryptoKeySpec{
			slot: "sign.tls.ca", alg: "RSA-4096", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", connector: "doppler",
			purpose: "Internal TLS PEM CA certificate",
			impact:  "Rotate internal CA bundle to CNSA 1.0 ECDSA P-384 (dual-CA stage, reload servers, then prune legacy RSA CA) and update Doppler " + project + ".",
		}, true
	case isTLSPEMCertEnv(upper):
		return cryptoKeySpec{
			slot: "sign.tls", alg: "RSA-2048", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", connector: "doppler",
			purpose: "Internal TLS PEM server certificate (paired with private key)",
			impact:  "Issue CNSA 1.0 ECDSA P-384 replacement certificate with its paired private key and update Doppler " + project + ".",
		}, true
	case isTLSPEMKeyEnv(upper):
		slot := "sign.tls"
		if isTLSPEMCAKeyEnv(upper) {
			slot = "sign.tls.ca"
		}
		return cryptoKeySpec{
			slot: slot, alg: "RSA-2048", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", connector: "doppler",
			purpose: "Internal TLS PEM private key (paired with server/CA certificate)",
			impact:  "Rotate to CNSA 1.0 ECDSA P-384 keypair with paired certificate, reload TLS listeners, and update Doppler " + project + ".",
		}, true
	case isAsymmetricPublicOrCertEnv(upper):
		return cryptoKeySpec{
			slot: "sign.software", alg: "RS256", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", connector: "doppler",
			purpose: "Asymmetric public verification key (paired with private signing key — never rotate alone)",
			impact:  "Rotate together with its paired private key, or migrate verification to ML-DSA-65 or HS256.",
		}, true
	case strings.Contains(upper, "JWT_PRIVATE_KEY") || strings.Contains(upper, "PRIVATE_KEY") || strings.Contains(upper, "TLS_KEY"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "RS256", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", connector: "doppler",
			purpose: "Asymmetric private signing key",
			impact:  "Update verifiers to ML-DSA-65 or HS256 and roll out replacement key material.",
		}, true
	case isObexKeyringEnv(upper):
		if strings.Contains(upper, "AEAD") || strings.Contains(upper, "ENC") || strings.Contains(upper, "DB_KEYRING") {
			return cryptoKeySpec{
				slot: "aead", alg: "aes-256-gcm", readiness: inventory.ReadinessHotSwap,
				rotation: "auto", issuer: "Doppler", connector: "doppler",
				purpose: "Obex AEAD JSON keyring",
				impact:  "One-tap zero-downtime AEAD keyring rotation in Doppler.",
			}, true
		}
		return cryptoKeySpec{
			slot: "mac", alg: "HS256", readiness: inventory.ReadinessHotSwap,
			rotation: "auto", issuer: "Doppler", connector: "doppler",
			purpose: "Obex signing JSON keyring",
			impact:  "One-tap zero-downtime keyring rotation in Doppler.",
		}, true
	case strings.Contains(upper, "ENCRYPTION_KEY") || strings.Contains(upper, "ENCRYPTION_SECRET"):
		return cryptoKeySpec{
			slot: "aead", alg: "aes-256-gcm", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Doppler", connector: "doppler",
			purpose: "AES-256-GCM encryption key",
			impact:  "Add _PREVIOUS (and _KEY_VERSION/_KEY_VERSION_PREVIOUS if versioned) or migrate to OBEX_AEAD_KEYRING_JSON for one-tap rotation.",
		}, true
	default:
		return cryptoKeySpec{}, false
	}
}

