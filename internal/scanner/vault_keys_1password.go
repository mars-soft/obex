package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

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
			"source":    "op-cli",
			"evidence":  "present",
			"kind":      "key",
			"issuer":    spec.issuer,
			"rotation":  spec.rotation,
			"label":     it.Title,
			"purpose":   fmt.Sprintf("Stored in 1Password (%s) · %s", vault, spec.purpose),
			"usedBy":    "1Password · " + vault,
			"impact":    spec.impact,
			"tags":      strings.Join(tags, ","),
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
			rotation: "vendor", issuer: "Android", purpose: "Android Play signing key/certificate",
			impact: "Reset upload key via Google Play App Signing (48h cooldown).",
		}, true
	case strings.Contains(l, "distribution certificate"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "rsa-2048", readiness: inventory.ReadinessVendorLocked,
			rotation: "vendor", issuer: "Apple", purpose: "Apple Distribution signing certificate",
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
			rotation: "vendor", issuer: "Google Cloud", purpose: "Google Cloud RSA service-account JSON key",
			impact: "Create replacement key in Google Cloud IAM, update 1Password, then delete old key.",
		}, true
	case strings.Contains(l, "apns") && strings.Contains(l, "key"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "ES256", readiness: inventory.ReadinessVendorLocked,
			rotation: "vendor", issuer: "Apple", purpose: "Apple Push Notification (APNs) ECDSA P-256 key",
			impact: "Apple mandates ECDSA P-256 (ES256); create new APNs P8 key in Apple Developer portal and update apps.",
		}, true
	case strings.Contains(l, "wireguard") && strings.Contains(l, "key"):
		return cryptoKeySpec{
			slot: "tunnel", alg: "wireguard", readiness: inventory.ReadinessVendorLocked,
			rotation: "vendor", issuer: "WireGuard", purpose: "WireGuard tunnel private key",
			impact: "WireGuard uses Curve25519; rotate peer key manually in provider console when needed.",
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
