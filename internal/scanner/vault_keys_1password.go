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
		if spec.alg == "age-x25519" && hasAgePQTag(it.Tags) {
			spec.alg = "age-x25519-pq"
			spec.purpose = "Post-quantum hybrid age backup key"
			spec.impact = "Post-quantum hybrid age keypair active."
		}
		if spec.alg == "wireguard" && (hasWireGuardPSKTag(it.Tags) || hasWireGuardPSKTitle(it.Title)) {
			spec.alg = "wireguard-psk256"
			spec.readiness = inventory.ReadinessNeedsRefactor
			spec.rotation = "guided"
			spec.purpose = "Post-quantum WireGuard tunnel with 256-bit PresharedKeys"
			spec.impact = "256-bit WireGuard PresharedKeys active; rotate per-peer PSKs when needed."
		}
		if (spec.slot == "sign.tls" || spec.slot == "sign.tls.ca") && hasP384Hint(it.Title, it.Tags) {
			spec.alg = "ECDSA-P384"
			spec.purpose = "CNSA 1.0 ECDSA P-384 internal TLS CA & server certificate backup"
			spec.impact = "CNSA 1.0 ECDSA P-384 active; rotate before expiry or when ML-DSA TLS lands."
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

func hasAgePQTag(tags []string) bool {
	for _, t := range tags {
		l := strings.ToLower(strings.TrimSpace(t))
		if l == "pqc" || l == "age-pq" || l == "age-x25519-pq" || l == "mlkem" {
			return true
		}
	}
	return false
}

func hasWireGuardPSKTag(tags []string) bool {
	for _, t := range tags {
		l := strings.ToLower(strings.TrimSpace(t))
		if l == "pqc" || l == "psk" || l == "wireguard-psk256" {
			return true
		}
	}
	return false
}

func hasWireGuardPSKTitle(title string) bool {
	low := strings.ToLower(title)
	for _, neg := range []string{"no psk", "without psk", "no-psk", "non-psk"} {
		if strings.Contains(low, neg) {
			return false
		}
	}
	return hasToken(title, "psk") || hasToken(title, "psks") || hasToken(title, "presharedkey")
}

func isManagedWireGuardTitle(title string) bool {
	low := strings.ToLower(title)
	return strings.Contains(low, "fly.io") || hasToken(low, "fly") || hasToken(low, "tailscale") || hasToken(low, "cloudflare") || hasToken(low, "mullvad")
}

func isOnePasswordTLSCertTitle(title string) bool {
	if !hasToken(title, "tls") && !hasToken(title, "ssl") {
		return false
	}
	return hasToken(title, "cert") || hasToken(title, "certs") || hasToken(title, "certificate") || hasToken(title, "certificates") || hasToken(title, "ca")
}

func hasP384Hint(title string, tags []string) bool {
	lt := strings.ToLower(title)
	if strings.Contains(lt, "p-384") || strings.Contains(lt, "p384") || strings.Contains(lt, "secp384") {
		return true
	}
	for _, t := range tags {
		l := strings.ToLower(strings.TrimSpace(t))
		if l == "p384" || l == "p-384" || l == "ecdsa-p384" {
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
	case strings.Contains(l, "wireguard") && (hasToken(l, "key") || hasToken(l, "keys") || hasToken(l, "psk") || hasToken(l, "psks") || hasToken(l, "tunnel")):
		readiness := inventory.ReadinessNeedsRefactor
		rotation := "guided"
		if isManagedWireGuardTitle(title) {
			readiness = inventory.ReadinessVendorLocked
			rotation = "vendor"
		}
		return cryptoKeySpec{
			slot: "tunnel", alg: "wireguard", readiness: readiness,
			rotation: rotation, issuer: "WireGuard", purpose: "WireGuard tunnel private key",
			impact: "WireGuard uses Curve25519; add 256-bit PresharedKeys or rotate peer key manually when needed.",
		}, true
	case isOnePasswordTLSCertTitle(title):
		slot := "sign.tls"
		if hasToken(title, "ca") && !hasToken(title, "server") {
			slot = "sign.tls.ca"
		}
		return cryptoKeySpec{
			slot: slot, alg: "RSA-2048", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", purpose: "Internal TLS CA/certificate backup in 1Password",
			impact: "Rotate internal TLS CA and server certificates to CNSA 1.0 ECDSA P-384.",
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
