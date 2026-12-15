package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

type fleetShapeDoc struct {
	Env map[string]struct {
		Why      string   `json:"why"`
		Apps     []string `json:"apps"`
		Secret   bool     `json:"secret"`
		Rotation *struct {
			Vendor     string `json:"vendor"`
			Reason     string `json:"reason"`
			Retirement string `json:"retirement"`
			Vault      string `json:"vault"`
		} `json:"rotation"`
	} `json:"env"`
}

type cryptoKeySpec struct {
	slot      string
	alg       string
	readiness inventory.Readiness
	rotation  string
	issuer    string
	purpose   string
	impact    string
	connector string
}

func ImportFleetShape(path string) ([]inventory.Asset, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc fleetShapeDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	absPath, _ := filepath.Abs(path)
	repoName := filepath.Base(filepath.Dir(absPath))
	if repoName == "gates" {
		repoName = filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(absPath))))
	}
	now := time.Now().UTC()
	var out []inventory.Asset

	for envName, entry := range doc.Env {
		if !entry.Secret {
			continue
		}
		upper := strings.ToUpper(envName)
		if strings.HasSuffix(upper, "_PREVIOUS") || strings.HasSuffix(upper, "_NEXT") {
			continue
		}
		spec, ok := classifyCryptoKey(envName, repoName)
		if !ok {
			continue
		}
		vaultRef := ""
		if entry.Rotation != nil {
			vaultRef = entry.Rotation.Vault
		}
		usedBy := repoName
		if len(entry.Apps) > 0 {
			usedBy = repoName + " (" + strings.Join(entry.Apps, ", ") + ")"
		}
		tags := []string{"project:" + strings.ToLower(repoName), "key"}
		if spec.issuer != "" {
			tags = append(tags, "issuer:"+strings.ToLower(spec.issuer))
		}
		meta := map[string]string{
			"env":      envName,
			"source":   "fleet-shape",
			"kind":     "key",
			"issuer":   spec.issuer,
			"rotation": spec.rotation,
			"label":    envName,
			"purpose":  spec.purpose,
			"usedBy":   usedBy,
			"impact":   spec.impact,
			"tags":     strings.Join(tags, ","),
		}
		if note := strings.TrimSpace(entry.Why); note != "" {
			meta["sourceNotes"] = note
		}
		out = append(out, inventory.Asset{
			ID:            assetID("fleet-key", repoName, envName),
			Name:          envName,
			Scope:         "repo:" + repoName,
			Location:      repoName + "/fleet-shape.json#" + envName,
			Slot:          spec.slot,
			CurrentAlg:    spec.alg,
			Readiness:     spec.readiness,
			Connector:     spec.connector,
			VaultRef:      vaultRef,
			Metadata:      meta,
			LastScannedAt: now,
		})
	}
	return out, nil
}

func classifyCryptoKey(name, repo string) (cryptoKeySpec, bool) {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "SERVICE_ACCOUNT") || strings.Contains(upper, "PLAY_INTEGRITY") || strings.Contains(upper, "PLAY_BILLING"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "RS256", readiness: inventory.ReadinessVendorLocked,
			rotation: "guided", issuer: "Google Cloud", connector: "gcloud",
			purpose: "Google Cloud RSA service-account key for " + repo,
			impact:  "Create replacement key in Google Cloud IAM, update " + repo + ", then delete old key.",
		}, true
	case strings.Contains(upper, "KEYSTORE"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "rsa-2048", readiness: inventory.ReadinessVendorLocked,
			rotation: "manual", issuer: "Android", connector: "1password",
			purpose: "Android RSA app-signing keystore for " + repo,
			impact:  "Reset upload key via Google Play App Signing.",
		}, true
	case strings.Contains(upper, "APNS_KEY") || strings.Contains(upper, "APPLE_REVOCATION"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "ES256", readiness: inventory.ReadinessVendorLocked,
			rotation: "guided", issuer: "Apple", connector: "1password",
			purpose: "Apple ECDSA P-256 signing key for " + repo,
			impact:  "Apple mandates ECDSA P-256 (ES256) for APNs/revocation; rotate P8 key in Apple Developer portal until Apple supports PQC.",
		}, true
	case strings.Contains(upper, "AGE_PRIVATE_KEY"):
		return cryptoKeySpec{
			slot: "backup", alg: "age-x25519", readiness: inventory.ReadinessConfigSwap,
			rotation: "guided", issuer: "Self-hosted", connector: "1password",
			purpose: "Age X25519 backup decryption key for " + repo,
			impact:  "Generate new age keypair, re-encrypt backups, and update deployment secret.",
		}, true
	case strings.Contains(upper, "JWT_PRIVATE_KEY") || strings.Contains(upper, "PRIVATE_KEY") || strings.Contains(upper, "TLS_KEY"):
		return cryptoKeySpec{
			slot: "sign.software", alg: "RS256", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "manual", issuer: "Self-hosted", connector: "keyring-file",
			purpose: "Asymmetric private key signing tokens in " + repo,
			impact:  "Switch token verification to HS256 or ML-DSA-65 and roll out a new keypair.",
		}, true
	case isObexKeyringEnv(upper):
		if strings.Contains(upper, "AEAD") || strings.Contains(upper, "ENC") || strings.Contains(upper, "DB_KEYRING") {
			return cryptoKeySpec{
				slot: "aead", alg: "aes-256-gcm", readiness: inventory.ReadinessNeedsRefactor,
				rotation: "guided", issuer: "Self-hosted", connector: "doppler",
				purpose: "Obex AEAD JSON keyring declared for " + repo,
				impact:  "Run obex discover with Doppler access to bind dopplerProject/dopplerConfig for one-tap rotation.",
			}, true
		}
		return cryptoKeySpec{
			slot: "mac", alg: "HS256", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", connector: "doppler",
			purpose: "Obex signing JSON keyring declared for " + repo,
			impact:  "Run obex discover with Doppler access to bind dopplerProject/dopplerConfig for one-tap rotation.",
		}, true
	case strings.Contains(upper, "ENCRYPTION_KEY") || strings.Contains(upper, "ENCRYPTION_SECRET") || strings.Contains(upper, "MFA_SECRET"):
		return cryptoKeySpec{
			slot: "aead", alg: "aes-256-gcm", readiness: inventory.ReadinessNeedsRefactor,
			rotation: "guided", issuer: "Self-hosted", connector: "doppler",
			purpose: "AES-256-GCM symmetric encryption key for " + repo,
			impact:  "Requires dual-key decrypt window or re-encryption of stored ciphertext.",
		}, true
	default:
		return cryptoKeySpec{}, false
	}
}
