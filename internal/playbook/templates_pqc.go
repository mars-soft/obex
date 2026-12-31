package playbook

import "fmt"

func pqcStarterCatalog() []StarterInfo {
	return []StarterInfo{
		{
			Name: "doppler-age-pq-backup", Description: "Guided checklist to safely upgrade Doppler/vault age X25519 backup keys to post-quantum age v1.4.0+ (age-x25519-pq)",
			Provider: "doppler", Scenario: ScenarioCryptoBreak, Tier: TierPortalChecklist,
			Required: []string{"id", "project", "config", "secret_name", "recipient_name"},
		},
		{
			Name: "pqc-ssh-kex-hardening", Description: "Guided checklist to pin hybrid PQ OpenSSH KexAlgorithms, migrate SSH keys to ecdsa-sha2-nistp384, and restrict SSH to private CIDRs",
			Provider: "hetzner", Scenario: ScenarioCryptoBreak, Tier: TierPortalChecklist,
			Required: []string{"id", "host"},
		},
	}
}

func buildPQCStarterPlaybook(templateName, id string, get func(string, string) string) (Playbook, bool) {
	switch templateName {
	case "doppler-age-pq-backup":
		proj := get("project", "REPLACE_PROJECT")
		cfg := get("config", "prd")
		secName := get("secret_name", "BACKUP_AGE_PRIVATE_KEY")
		recipName := get("recipient_name", "BACKUP_AGE_RECIPIENT")
		return Playbook{
			ID:          id,
			Name:        get("name", fmt.Sprintf("Upgrade %s to PQ age v1.4.0+ (%s/%s)", secName, proj, cfg)),
			Scenario:    ScenarioCryptoBreak,
			Tier:        TierPortalChecklist,
			Order:       50,
			Description: "Pre-rotation prerequisite and rollout checklist for upgrading age-x25519 backup keys to post-quantum age v1.4.0+ (age-x25519-pq).",
			Vars: map[string]string{
				"project":        proj,
				"config":         cfg,
				"secret_name":    secName,
				"recipient_name": recipName,
			},
			Steps: []Step{{
				ID:        "upgrade-age-pq-backup",
				Name:      get("step_name", fmt.Sprintf("Upgrade %s to PQ age v1.4.0+", secName)),
				Provider:  "doppler",
				Action:    ActionPortalChecklist,
				PortalURL: get("portal_url", "https://dashboard.doppler.com/"),
				Checklist: []string{
					"Verify host bootstrap and backup scripts install checksum-pinned age v1.4.0+ (not pre-PQ distro age)",
					"Verify credential format probes and CI gates accept AGE-SECRET-KEY-PQ-1... identities and age1pq1... recipients",
					"Generate a new PQ identity with age-keygen (v1.4.0+, outputs AGE-SECRET-KEY-PQ-1... and age1pq1...)",
					"Store the new PQ identity in your password vault alongside the legacy identity until old backups expire",
					fmt.Sprintf("Update %s and %s in Doppler (%s/%s) and redeploy backup units", secName, recipName, proj, cfg),
					"Run a backup + restore verification drill and re-encrypt or expire legacy X25519 archives",
				},
			}},
		}, true

	case "pqc-ssh-kex-hardening":
		host := get("host", "REPLACE_HOST")
		prov := get("provider", "hetzner")
		defaultPortalURL := "https://console.hetzner.cloud/"
		if spec, ok := LookupProvider(prov); ok && spec.TokenSetupURL != "" {
			defaultPortalURL = spec.TokenSetupURL
		}
		portalURL := get("portal_url", defaultPortalURL)
		return Playbook{
			ID:          id,
			Name:        get("name", fmt.Sprintf("Harden OpenSSH PQ KEX on %s", host)),
			Scenario:    ScenarioCryptoBreak,
			Tier:        TierPortalChecklist,
			Order:       55,
			Description: "Pin hybrid post-quantum OpenSSH KexAlgorithms, migrate SSH host/user keys away from RSA/DSA/P-256/Ed25519 to ecdsa-sha2-nistp384, and restrict SSH to private tailnet/admin CIDRs.",
			Vars: map[string]string{
				"host": host,
			},
			Steps: []Step{{
				ID:        "harden-ssh-pqc-kex",
				Name:      get("step_name", fmt.Sprintf("Pin hybrid PQ OpenSSH KEX on %s", host)),
				Provider:  prov,
				Action:    ActionPortalChecklist,
				PortalURL: portalURL,
				Checklist: []string{
					fmt.Sprintf("Pin hybrid PQ KexAlgorithms (mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com) in sshd_config on %s and in client ~/.ssh/config", host),
					"Validate sshd configuration with sshd -t and reload sshd while keeping a fallback admin session open",
					fmt.Sprintf("Generate /etc/ssh/ssh_host_ecdsa_p384_key (ecdsa-sha2-nistp384) and migrate authorized user keys away from ssh-rsa, ssh-dss, ecdsa-sha2-nistp256, and ssh-ed25519 on %s", host),
					"Restrict SSH ingress to private tailnet or admin CIDRs and confirm hybrid PQ KEX + P-384 host key negotiation with ssh -vv",
				},
			}},
		}, true

	default:
		return Playbook{}, false
	}
}
