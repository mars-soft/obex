package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

func probeHetzner(ctx context.Context, now time.Time) []inventory.Asset {
	raw, err := runProbeCmd(ctx, 3*time.Second, nil, "hcloud", "ssh-key", "list", "-o", "json")
	if err != nil {
		return nil
	}
	project := ""
	if pRaw, err := runProbeCmd(ctx, 2*time.Second, nil, "hcloud", "context", "active"); err == nil {
		project = strings.TrimSpace(string(pRaw))
	}
	var serverNames []string
	var serverIDs []string
	if sRaw, err := runProbeCmd(ctx, 3*time.Second, nil, "hcloud", "server", "list", "-o", "json"); err == nil {
		var servers []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
		}
		if json.Unmarshal(sRaw, &servers) == nil {
			for _, s := range servers {
				if s.Name != "" {
					serverNames = append(serverNames, s.Name)
					if s.ID > 0 {
						serverIDs = append(serverIDs, fmt.Sprintf("%s:%d", s.Name, s.ID))
					}
				}
			}
		}
	}
	keys := ParseHetznerSSHKeys(raw, now)
	for i := range keys {
		if project != "" {
			keys[i].Metadata["project"] = project
			keys[i].Metadata["label"] = fmt.Sprintf("VPS root SSH · %s (%s)", keys[i].Metadata["hcloudKeyName"], project)
			keys[i].Name = keys[i].Metadata["label"]
		}
		if len(serverNames) > 0 {
			keys[i].Metadata["usedBy"] = strings.Join(serverNames, ", ")
			keys[i].Metadata["purpose"] = "Hetzner Cloud SSH key · servers: " + strings.Join(serverNames, ", ")
		}
		if len(serverIDs) > 0 {
			keys[i].Metadata["hcloudServerIds"] = strings.Join(serverIDs, ",")
		}
		tags := []string{"broker:hetzner", "ssh", "fleet"}
		if project != "" {
			tags = append(tags, "project:"+strings.ToLower(project))
		}
		for _, s := range serverNames {
			tags = append(tags, "machine:"+canonicalHost(s))
		}
		keys[i].Metadata["tags"] = strings.Join(tags, ",")
	}
	return keys
}

func ParseHetznerSSHKeys(raw []byte, now time.Time) []inventory.Asset {
	var keys []struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		Fingerprint string `json:"fingerprint"`
		PublicKey   string `json:"public_key"`
	}
	if json.Unmarshal(raw, &keys) != nil {
		return nil
	}
	var out []inventory.Asset
	for _, k := range keys {
		label := "VPS root SSH · " + k.Name
		purpose := "Hetzner Cloud SSH key"
		if k.Fingerprint != "" {
			purpose += " · " + k.Fingerprint
		}
		out = append(out, inventory.Asset{
			ID:         assetID("hcloud-ssh-key", fmt.Sprintf("%d", k.ID)),
			Name:       label,
			Scope:      "broker:hetzner",
			Location:   "hcloud://ssh-keys/" + k.Name,
			Slot:       "sign.ssh",
			CurrentAlg: sshKeyAlgFromBlob(k.PublicKey),
			KeyID:      k.Fingerprint,
			Readiness:  inventory.ReadinessNeedsRefactor,
			Connector:  "hetzner",
			Metadata: map[string]string{
				"hcloudKeyId":   fmt.Sprintf("%d", k.ID),
				"hcloudKeyName": k.Name,
				"fingerprint":   k.Fingerprint,
				"source":        "hcloud-cli",
				"kind":          "key",
				"issuer":        "Hetzner",
				"rotation":      "guided",
				"label":         label,
				"purpose":       purpose,
				"usedBy":        "Hetzner Cloud",
				"impact":        "Upload new ECDSA P-384 (ecdsa-sha2-nistp384) key in Hetzner, update authorized_keys on existing servers, then remove old key.",
				"tags":          "broker:hetzner,ssh,fleet",
			},
			LastScannedAt: now,
		})
	}
	return out
}

func probeGCloud(ctx context.Context, now time.Time) []inventory.Asset {
	projRaw, err := runProbeCmd(ctx, 2*time.Second, nil, "gcloud", "config", "get-value", "project")
	if err != nil {
		return nil
	}
	proj := strings.TrimSpace(string(projRaw))
	if proj == "" || strings.HasPrefix(proj, "(") {
		return nil
	}
	saRaw, err := runProbeCmd(ctx, 4*time.Second, nil, "gcloud", "iam", "service-accounts", "list", "--project", proj, "--format=json")
	if err != nil {
		return nil
	}
	var sas []struct {
		Email       string `json:"email"`
		DisplayName string `json:"displayName"`
	}
	if json.Unmarshal(saRaw, &sas) != nil || len(sas) == 0 {
		return nil
	}
	var out []inventory.Asset
	for _, sa := range sas {
		if sa.Email == "" {
			continue
		}
		kRaw, err := runProbeCmd(ctx, 4*time.Second, nil, "gcloud", "iam", "service-accounts", "keys", "list", "--iam-account", sa.Email, "--managed-by=user", "--format=json")
		if err != nil {
			continue
		}
		var keys []struct {
			Name            string `json:"name"`
			KeyAlgorithm    string `json:"keyAlgorithm"`
			ValidAfterTime  string `json:"validAfterTime"`
			ValidBeforeTime string `json:"validBeforeTime"`
		}
		if json.Unmarshal(kRaw, &keys) != nil {
			continue
		}
		for _, k := range keys {
			alg := gcloudKeyAlg(k.KeyAlgorithm)
			parts := strings.Split(k.Name, "/")
			keyShort := parts[len(parts)-1]
			if len(keyShort) > 8 {
				keyShort = keyShort[:8]
			}
			label := fmt.Sprintf("GCP SA key · %s (%s)", strings.Split(sa.Email, "@")[0], keyShort)
			purpose := fmt.Sprintf("User-managed key for %s (created %s)", sa.Email, strings.Split(k.ValidAfterTime, "T")[0])
			out = append(out, inventory.Asset{
				ID:         assetID("gcp-sa-key", proj, k.Name),
				Name:       label,
				Scope:      "broker:gcloud",
				Location:   "gcp://" + proj + "/" + sa.Email,
				Slot:       "sign.software",
				CurrentAlg: alg,
				KeyID:      keyShort,
				Readiness:  inventory.ReadinessVendorLocked,
				Connector:  "gcloud",
				Metadata: map[string]string{
					"gcpProject": proj,
					"saEmail":    sa.Email,
					"source":     "gcloud-cli",
					"kind":       "key",
					"issuer":     "Google Cloud",
					"rotation":   "guided",
					"label":      label,
					"purpose":    purpose,
					"usedBy":     proj,
					"impact":     "Create replacement key via gcloud iam service-accounts keys create, update consumers, then delete old key.",
					"tags":       "broker:gcloud,project:" + strings.ToLower(proj),
				},
				LastScannedAt: now,
			})
		}
	}
	return out
}

func gcloudKeyAlg(raw string) string {
	switch strings.ToUpper(raw) {
	case "KEY_ALG_RSA_2048":
		return "rsa-2048"
	case "KEY_ALG_RSA_1024":
		return "rsa-1024"
	default:
		if raw == "" {
			return "rsa-2048"
		}
		return strings.ToLower(raw)
	}
}
