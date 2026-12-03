package playbook

import (
	"fmt"
	"strings"
)

type StarterInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Provider    string   `json:"provider"`
	Scenario    Scenario `json:"scenario"`
	Tier        Tier     `json:"tier"`
	Required    []string `json:"requiredParams"`
}

func StarterCatalog() []StarterInfo {
	out := []StarterInfo{
		{
			Name: "tailscale-yeet-device", Description: "Remove a stolen or compromised device from your tailnet over HTTPS",
			Provider: "tailscale", Scenario: ScenarioStolenDevice, Tier: TierPhoneDirect,
			Required: []string{"id", "device_id"},
		},
		{
			Name: "github-kill-ssh-key", Description: "Delete a compromised machine SSH key from GitHub",
			Provider: "github", Scenario: ScenarioStolenDevice, Tier: TierPhoneDirect,
			Required: []string{"id", "key_id"},
		},
		{
			Name: "doppler-dual-key-pair", Description: "Zero-downtime rotation of a Doppler CURRENT/_PREVIOUS secret pair",
			Provider: "doppler", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
			Required: []string{"id", "project", "config", "secret_name", "previous_secret_name"},
		},
		{
			Name: "doppler-versioned-key-pair", Description: "Zero-downtime rotation of a versioned Doppler secret + KEY_VERSION + _PREVIOUS quad",
			Provider: "doppler", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
			Required: []string{"id", "project", "config", "secret_name", "previous_secret_name", "version_name", "previous_version_name"},
		},
		{
			Name: "aws-rotate-iam-key", Description: "Mint a replacement AWS IAM access key via SigV4 and deactivate the compromised key",
			Provider: "aws", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
			Required: []string{"id", "iam_user", "old_access_key_id"},
		},
		{
			Name: "cloudflare-roll-token", Description: "Roll a Cloudflare API token value via REST",
			Provider: "cloudflare", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
			Required: []string{"id", "token_id"},
		},
		{
			Name: "cloudflare-rotate-access-token", Description: "Rotate a Cloudflare Access service token",
			Provider: "cloudflare", Scenario: ScenarioVPSBreach, Tier: TierPhoneDirect,
			Required: []string{"id", "account_id", "service_token_id"},
		},
		{
			Name: "hetzner-isolate-vps", Description: "Power off a compromised Hetzner Cloud VPS immediately",
			Provider: "hetzner", Scenario: ScenarioVPSBreach, Tier: TierPhoneDirect,
			Required: []string{"id", "server_id"},
		},
		{
			Name: "fly-restart-app", Description: "Restart a Fly.io machine so it picks up rotated Doppler secrets",
			Provider: "fly", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
			Required: []string{"id", "app_name", "machine_id"},
		},
		{
			Name: "gcp-rotate-sa-key", Description: "Mint a new GCP service-account key and delete the old key",
			Provider: "gcp", Scenario: ScenarioCryptoBreak, Tier: TierPhoneDirect,
			Required: []string{"id", "project_id", "sa_email", "old_key_id"},
		},
		{
			Name: "neon-reset-password", Description: "Reset a Neon Postgres role password directly over HTTPS",
			Provider: "neon", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
			Required: []string{"id", "project_id", "branch_id", "role_name"},
		},
		{
			Name: "vercel-rotate-env", Description: "Generate a fresh secret and upsert a Vercel project env var",
			Provider: "vercel", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
			Required: []string{"id", "project_id", "env_key"},
		},
		{
			Name: "portal-locked-checklist", Description: "Guided web-portal checklist for keys vendors block from API rotation (Stripe live, Apple .p8, Play keystore)",
			Provider: "stripe", Scenario: ScenarioSecretLeak, Tier: TierPortalChecklist,
			Required: []string{"id", "provider", "portal_url"},
		},
	}
	return append(out, pqcStarterCatalog()...)
}

func BuildStarterPlaybook(templateName string, params map[string]string) (Playbook, error) {
	get := func(k, fallback string) string {
		if v := strings.TrimSpace(params[k]); v != "" {
			return v
		}
		return fallback
	}
	id := get("id", templateName)
	cred := func(def string) string { return get("credential_ref", def) }

	switch templateName {
	case "tailscale-yeet-device":
		return Playbook{
			ID: id, Name: get("name", "Remove compromised Tailscale device"),
			Scenario: ScenarioStolenDevice, Tier: TierPhoneDirect, Order: 90,
			Description: "Immediately deletes the compromised node from your Tailnet over HTTPS.",
			Vars:        map[string]string{"device_id": get("device_id", "REPLACE_DEVICE_ID")},
			Steps: []Step{{
				ID: "delete-tailscale-device", Name: "Delete device from Tailnet",
				Provider: "tailscale", Action: ActionHTTPRequest, CredentialRef: cred("tailscale-breakglass"),
				Method: "DELETE", URL: "https://api.tailscale.com/api/v2/device/{{vars.device_id}}",
				DryRunMethod: "GET", DryRunURL: "https://api.tailscale.com/api/v2/device/{{vars.device_id}}",
			}},
		}, nil

	case "github-kill-ssh-key":
		return Playbook{
			ID: id, Name: get("name", "Revoke compromised GitHub SSH key"),
			Scenario: ScenarioStolenDevice, Tier: TierPhoneDirect, Order: 80,
			Description: "Deletes the compromised machine's SSH public key from GitHub.",
			Vars:        map[string]string{"key_id": get("key_id", "REPLACE_KEY_ID")},
			Steps: []Step{{
				ID: "delete-gh-ssh-key", Name: "Delete SSH key on GitHub",
				Provider: "github", Action: ActionHTTPRequest, CredentialRef: cred("github-breakglass"),
				Method: "DELETE", URL: "https://api.github.com/user/keys/{{vars.key_id}}",
				Headers:      map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
				DryRunMethod: "GET", DryRunURL: "https://api.github.com/user/keys/{{vars.key_id}}",
			}},
		}, nil

	case "doppler-dual-key-pair":
		proj := get("project", "REPLACE_PROJECT")
		cfg := get("config", "prd")
		curKey := get("secret_name", "APP_ENCRYPTION_SECRET")
		prevKey := get("previous_secret_name", curKey+"_PREVIOUS")
		return Playbook{
			ID: id, Name: get("name", fmt.Sprintf("Rotate %s (%s/%s)", curKey, proj, cfg)),
			Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect, Order: 20,
			Description: "Fetches current secret, generates a new 256-bit key on the phone, and writes CURRENT + PREVIOUS atomically to Doppler.",
			Vars: map[string]string{
				"project": proj, "config": cfg, "secret_name": curKey, "previous_secret_name": prevKey,
			},
			Steps: []Step{
				{
					ID: "read-current", Name: "Read current secret from Doppler",
					Provider: "doppler", Action: ActionHTTPRequest, CredentialRef: cred("doppler-breakglass"),
					Method: "GET", URL: "https://api.doppler.com/v3/configs/config/secret?project={{vars.project}}&config={{vars.config}}&name={{vars.secret_name}}",
					DryRunMethod: "GET", DryRunURL: "https://api.doppler.com/v3/configs/config/secret?project={{vars.project}}&config={{vars.config}}&name={{vars.secret_name}}",
					Extract: map[string]string{"current": "value.computed"},
				},
				{
					ID: "gen-next", Name: "Generate 256-bit replacement key",
					Provider: "doppler", Action: ActionGenerateSecret,
					Generate: &GenerateSpec{Bytes: 32, Encoding: "hex"},
				},
				{
					ID: "stage-dual", Name: "Promote new key and preserve PREVIOUS in Doppler",
					Provider: "doppler", Action: ActionHTTPRequest, CredentialRef: cred("doppler-breakglass"),
					Method: "POST", URL: "https://api.doppler.com/v3/configs/config/secrets",
					Body:         `{"project":"{{vars.project}}","config":"{{vars.config}}","secrets":{"{{vars.previous_secret_name}}":"{{outputs.read-current.current}}","{{vars.secret_name}}":"{{outputs.gen-next.value}}"}}`,
					DryRunMethod: "GET", DryRunURL: "https://api.doppler.com/v3/projects",
				},
			},
		}, nil

	case "doppler-versioned-key-pair":
		proj := get("project", "REPLACE_PROJECT")
		cfg := get("config", "prd")
		curKey := get("secret_name", "APP_ENCRYPTION_SECRET")
		prevKey := get("previous_secret_name", curKey+"_PREVIOUS")
		verKey := get("version_name", strings.TrimSuffix(curKey, "_SECRET")+"_KEY_VERSION")
		prevVerKey := get("previous_version_name", verKey+"_PREVIOUS")
		return Playbook{
			ID: id, Name: get("name", fmt.Sprintf("Rotate versioned %s (%s/%s)", curKey, proj, cfg)),
			Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect, Order: 20,
			Description: "Reads current secret and KEY_VERSION, generates a 256-bit key and short v-tag on the phone, and writes all 4 Doppler vars atomically.",
			Vars: map[string]string{
				"project": proj, "config": cfg,
				"secret_name": curKey, "previous_secret_name": prevKey,
				"version_name": verKey, "previous_version_name": prevVerKey,
			},
			Steps: []Step{
				{
					ID: "read-secret", Name: "Read current secret from Doppler",
					Provider: "doppler", Action: ActionHTTPRequest, CredentialRef: cred("doppler-breakglass"),
					Method: "GET", URL: "https://api.doppler.com/v3/configs/config/secret?project={{vars.project}}&config={{vars.config}}&name={{vars.secret_name}}",
					DryRunMethod: "GET", DryRunURL: "https://api.doppler.com/v3/configs/config/secret?project={{vars.project}}&config={{vars.config}}&name={{vars.secret_name}}",
					Extract: map[string]string{"current": "value.computed"},
				},
				{
					ID: "read-version", Name: "Read current KEY_VERSION from Doppler",
					Provider: "doppler", Action: ActionHTTPRequest, CredentialRef: cred("doppler-breakglass"),
					Method: "GET", URL: "https://api.doppler.com/v3/configs/config/secret?project={{vars.project}}&config={{vars.config}}&name={{vars.version_name}}",
					DryRunMethod: "GET", DryRunURL: "https://api.doppler.com/v3/configs/config/secret?project={{vars.project}}&config={{vars.config}}&name={{vars.version_name}}",
					Extract: map[string]string{"current": "value.computed"},
				},
				{
					ID: "gen-key", Name: "Generate 256-bit replacement key",
					Provider: "doppler", Action: ActionGenerateSecret,
					Generate: &GenerateSpec{Bytes: 32, Encoding: "hex"},
				},
				{
					ID: "gen-version", Name: "Generate short replacement KEY_VERSION tag",
					Provider: "doppler", Action: ActionGenerateSecret,
					Generate: &GenerateSpec{Kind: "version-tag", Bytes: 4, Encoding: "hex", Prefix: "v-"},
				},
				{
					ID: "stage-quad", Name: "Promote new secret + KEY_VERSION and preserve PREVIOUS in Doppler",
					Provider: "doppler", Action: ActionHTTPRequest, CredentialRef: cred("doppler-breakglass"),
					Method: "POST", URL: "https://api.doppler.com/v3/configs/config/secrets",
					Body:         `{"project":"{{vars.project}}","config":"{{vars.config}}","secrets":{"{{vars.previous_secret_name}}":"{{outputs.read-secret.current}}","{{vars.secret_name}}":"{{outputs.gen-key.value}}","{{vars.previous_version_name}}":"{{outputs.read-version.current}}","{{vars.version_name}}":"{{outputs.gen-version.value}}"}}`,
					DryRunMethod: "GET", DryRunURL: "https://api.doppler.com/v3/projects",
				},
			},
		}, nil

	case "aws-rotate-iam-key":
		return Playbook{
			ID: id, Name: get("name", "Rotate AWS IAM access key"),
			Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect, Order: 40,
			Description: "Mints a replacement IAM access key via SigV4 and deactivates the compromised key.",
			Vars: map[string]string{
				"iam_user": get("iam_user", "REPLACE_IAM_USER"), "old_access_key_id": get("old_access_key_id", "REPLACE_OLD_KEY_ID"),
			},
			Steps: []Step{
				{
					ID: "create-key", Name: "Create replacement IAM access key",
					Provider: "aws", Action: ActionAWSSigV4, CredentialRef: cred("aws-breakglass"),
					AWSService: "iam", AWSRegion: "us-east-1",
					Method: "POST", URL: "https://iam.amazonaws.com/?Action=CreateAccessKey&UserName={{vars.iam_user}}&Version=2010-05-08",
					DryRunMethod: "POST", DryRunURL: "https://iam.amazonaws.com/?Action=ListAccessKeys&UserName={{vars.iam_user}}&Version=2010-05-08",
					Extract: map[string]string{"newKeyId": "xml:AccessKeyId", "newSecret": "xml:SecretAccessKey"},
				},
				{
					ID: "deactivate-old", Name: "Deactivate compromised IAM access key",
					Provider: "aws", Action: ActionAWSSigV4, CredentialRef: cred("aws-breakglass"),
					AWSService: "iam", AWSRegion: "us-east-1",
					Method: "POST", URL: "https://iam.amazonaws.com/?Action=UpdateAccessKey&UserName={{vars.iam_user}}&AccessKeyId={{vars.old_access_key_id}}&Status=Inactive&Version=2010-05-08",
					DryRunMethod: "POST", DryRunURL: "https://iam.amazonaws.com/?Action=ListAccessKeys&UserName={{vars.iam_user}}&Version=2010-05-08",
				},
			},
		}, nil

	case "cloudflare-roll-token":
		return Playbook{
			ID: id, Name: get("name", "Roll Cloudflare API token"),
			Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect, Order: 60,
			Description: "Rolls the value of a Cloudflare API token via REST.",
			Vars:        map[string]string{"token_id": get("token_id", "REPLACE_TOKEN_ID")},
			Steps: []Step{{
				ID: "roll-cf-token", Name: "Roll Cloudflare API token",
				Provider: "cloudflare", Action: ActionHTTPRequest, CredentialRef: cred("cloudflare-breakglass"),
				Method: "PUT", URL: "https://api.cloudflare.com/client/v4/user/tokens/{{vars.token_id}}/value",
				Body:         `{}`,
				DryRunMethod: "GET", DryRunURL: "https://api.cloudflare.com/client/v4/user/tokens/{{vars.token_id}}",
				Extract: map[string]string{"token": "result"},
			}},
		}, nil

	case "cloudflare-rotate-access-token":
		return Playbook{
			ID: id, Name: get("name", "Rotate Cloudflare Access service token"),
			Scenario: ScenarioVPSBreach, Tier: TierPhoneDirect, Order: 55,
			Description: "Rotates a Cloudflare Access service token secret.",
			Vars: map[string]string{
				"account_id": get("account_id", "REPLACE_ACCOUNT_ID"), "service_token_id": get("service_token_id", "REPLACE_SERVICE_TOKEN_ID"),
			},
			Steps: []Step{{
				ID: "rotate-access-token", Name: "Rotate Access service token",
				Provider: "cloudflare", Action: ActionHTTPRequest, CredentialRef: cred("cloudflare-breakglass"),
				Method: "POST", URL: "https://api.cloudflare.com/client/v4/accounts/{{vars.account_id}}/access/service_tokens/{{vars.service_token_id}}/rotate",
				Body:         `{}`,
				DryRunMethod: "GET", DryRunURL: "https://api.cloudflare.com/client/v4/accounts/{{vars.account_id}}/access/service_tokens",
				Extract: map[string]string{"clientSecret": "result.client_secret"},
			}},
		}, nil

	case "hetzner-isolate-vps":
		return Playbook{
			ID: id, Name: get("name", "Power off compromised Hetzner VPS"),
			Scenario: ScenarioVPSBreach, Tier: TierPhoneDirect, Order: 75,
			Description: "Immediately powers off a breached Hetzner Cloud server.",
			Vars:        map[string]string{"server_id": get("server_id", "REPLACE_SERVER_ID")},
			Steps: []Step{{
				ID: "poweroff-vps", Name: "Power off Hetzner VPS",
				Provider: "hetzner", Action: ActionHTTPRequest, CredentialRef: cred("hetzner-breakglass"),
				Method: "POST", URL: "https://api.hetzner.cloud/v1/servers/{{vars.server_id}}/actions/poweroff",
				Body:         `{}`,
				DryRunMethod: "GET", DryRunURL: "https://api.hetzner.cloud/v1/servers/{{vars.server_id}}",
			}},
		}, nil

	case "fly-restart-app":
		return Playbook{
			ID: id, Name: get("name", "Restart Fly.io machine"),
			Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect, Order: 65,
			Description: "Restarts a Fly machine so it loads updated production secrets.",
			Vars: map[string]string{
				"app_name": get("app_name", "REPLACE_APP_NAME"), "machine_id": get("machine_id", "REPLACE_MACHINE_ID"),
			},
			Steps: []Step{{
				ID: "restart-fly-machine", Name: "Restart Fly machine",
				Provider: "fly", Action: ActionHTTPRequest, CredentialRef: cred("fly-breakglass"),
				Method: "POST", URL: "https://api.machines.dev/v1/apps/{{vars.app_name}}/machines/{{vars.machine_id}}/restart",
				DryRunMethod: "GET", DryRunURL: "https://api.machines.dev/v1/apps/{{vars.app_name}}/machines/{{vars.machine_id}}",
			}},
		}, nil

	case "gcp-rotate-sa-key":
		return Playbook{
			ID: id, Name: get("name", "Rotate Google Cloud service-account key"),
			Scenario: ScenarioCryptoBreak, Tier: TierPhoneDirect, Order: 45,
			Description: "Creates a replacement GCP service-account key and deletes the old key.",
			Vars: map[string]string{
				"project_id": get("project_id", "REPLACE_PROJECT_ID"),
				"sa_email":   get("sa_email", "REPLACE_SA_EMAIL"),
				"old_key_id": get("old_key_id", "REPLACE_OLD_KEY_ID"),
			},
			Steps: []Step{
				{
					ID: "create-gcp-key", Name: "Mint replacement SA key",
					Provider: "gcp", Action: ActionHTTPRequest, CredentialRef: cred("gcp-breakglass"),
					Method: "POST", URL: "https://iam.googleapis.com/v1/projects/{{vars.project_id}}/serviceAccounts/{{vars.sa_email}}/keys",
					Body:         `{"privateKeyType":"TYPE_GOOGLE_CREDENTIALS_FILE","keyAlgorithm":"` + "KEY_ALG_" + `RSA_2048"}`,
					DryRunMethod: "GET", DryRunURL: "https://iam.googleapis.com/v1/projects/{{vars.project_id}}/serviceAccounts/{{vars.sa_email}}/keys",
					Extract: map[string]string{"privateKeyData": "privateKeyData"},
				},
				{
					ID: "delete-old-gcp-key", Name: "Delete old SA key",
					Provider: "gcp", Action: ActionHTTPRequest, CredentialRef: cred("gcp-breakglass"),
					Method: "DELETE", URL: "https://iam.googleapis.com/v1/projects/{{vars.project_id}}/serviceAccounts/{{vars.sa_email}}/keys/{{vars.old_key_id}}",
					DryRunMethod: "GET", DryRunURL: "https://iam.googleapis.com/v1/projects/{{vars.project_id}}/serviceAccounts/{{vars.sa_email}}/keys",
				},
			},
		}, nil

	case "neon-reset-password":
		return Playbook{
			ID: id, Name: get("name", "Reset Neon Postgres password"),
			Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect, Order: 30,
			Description: "Resets the Neon role password over HTTPS.",
			Vars: map[string]string{
				"project_id": get("project_id", "REPLACE_PROJECT_ID"),
				"branch_id":  get("branch_id", "REPLACE_BRANCH_ID"),
				"role_name":  get("role_name", "REPLACE_ROLE_NAME"),
			},
			Steps: []Step{{
				ID: "reset-neon-role", Name: "Reset Neon role password",
				Provider: "neon", Action: ActionHTTPRequest, CredentialRef: cred("neon-breakglass"),
				Method: "POST", URL: "https://console.neon.tech/api/v2/projects/{{vars.project_id}}/branches/{{vars.branch_id}}/roles/{{vars.role_name}}/reset_password",
				DryRunMethod: "GET", DryRunURL: "https://console.neon.tech/api/v2/projects/{{vars.project_id}}/branches/{{vars.branch_id}}/roles",
				Extract: map[string]string{"password": "role.password"},
			}},
		}, nil

	case "vercel-rotate-env":
		return Playbook{
			ID: id, Name: get("name", "Rotate Vercel project secret"),
			Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect, Order: 35,
			Description: "Generates a new random secret on the phone and upserts the Vercel production env var via POST.",
			Vars: map[string]string{
				"project_id": get("project_id", "REPLACE_PROJECT_ID"),
				"env_key":    get("env_key", "REPLACE_ENV_KEY"),
			},
			Steps: []Step{
				{
					ID: "gen-secret", Name: "Generate replacement secret",
					Provider: "vercel", Action: ActionGenerateSecret,
					Generate: &GenerateSpec{Bytes: 32, Encoding: "base64url"},
				},
				{
					ID: "upsert-vercel-env", Name: "Upsert Vercel env variable",
					Provider: "vercel", Action: ActionHTTPRequest, CredentialRef: cred("vercel-breakglass"),
					Method: "POST", URL: "https://api.vercel.com/v10/projects/{{vars.project_id}}/env?upsert=true",
					Body:         `{"key":"{{vars.env_key}}","value":"{{outputs.gen-secret.value}}","type":"encrypted","target":["production"]}`,
					DryRunMethod: "GET", DryRunURL: "https://api.vercel.com/v9/projects/{{vars.project_id}}/env",
				},
			},
		}, nil

	case "portal-locked-checklist":
		prov := get("provider", "stripe")
		portalURL := get("portal_url", "https://dashboard.stripe.com/apikeys")
		return Playbook{
			ID: id, Name: get("name", "Manual portal rotation checklist"),
			Scenario: ScenarioSecretLeak, Tier: TierPortalChecklist, Order: 95,
			Description: "Vendor blocks programmatic rotation; follow checklist in web portal.",
			Steps: []Step{{
				ID: "portal-step", Name: get("step_name", "Rotate key in vendor portal"),
				Provider: prov, Action: ActionPortalChecklist, PortalURL: portalURL,
				Checklist: []string{
					"Open vendor portal URL and authenticate with passkey/MFA",
					"Generate replacement key/certificate and store in secret manager",
					"Verify production health, then revoke old credential",
				},
			}},
		}, nil

	default:
		if pb, ok := buildPQCStarterPlaybook(templateName, id, get); ok {
			return pb, nil
		}
		return Playbook{}, fmt.Errorf("unknown starter template %q", templateName)
	}
}
