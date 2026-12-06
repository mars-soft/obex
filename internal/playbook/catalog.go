package playbook

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

type AuthMode string

const (
	AuthBearer     AuthMode = "bearer"
	AuthBasic      AuthMode = "basic"
	AuthHeader     AuthMode = "header"
	AuthAWSSigV4   AuthMode = "aws-sigv4"
	AuthPortalOnly AuthMode = "portal-only"
)

type ProviderSpec struct {
	ID                   string   `json:"id"`
	Name                 string   `json:"name"`
	Category             string   `json:"category"`
	AuthMode             AuthMode `json:"authMode"`
	AuthHeader           string   `json:"authHeader,omitempty"`
	AuthPrefix           string   `json:"authPrefix,omitempty"`
	AllowedHosts         []string `json:"allowedHosts"`
	AllowCustomHost      bool     `json:"allowCustomHost,omitempty"`
	TokenSetupURL        string   `json:"tokenSetupUrl"`
	LeastPrivilegeScopes string   `json:"leastPrivilegeScopes"`
	PreflightMethod      string   `json:"preflightMethod,omitempty"`
	PreflightURL         string   `json:"preflightUrl,omitempty"`
	Capabilities         []string `json:"capabilities"`
	PortalOnlyNote       string   `json:"portalOnlyNote,omitempty"`
}

var builtinCatalog = []ProviderSpec{
	{
		ID: "aws", Name: "AWS", Category: "cloud",
		AuthMode: AuthAWSSigV4, AllowedHosts: []string{
			"iam.amazonaws.com",
			"sts.amazonaws.com",
			"sts.*.amazonaws.com",
			"ec2.*.amazonaws.com",
			"secretsmanager.*.amazonaws.com",
			"ssm.*.amazonaws.com",
		},
		TokenSetupURL:        "https://console.aws.amazon.com/iam/home#/users",
		LeastPrivilegeScopes: "iam:CreateAccessKey, iam:UpdateAccessKey, iam:DeleteAccessKey, iam:PutUserPolicy, ec2:StopInstances, ec2:RevokeSecurityGroupIngress, secretsmanager:PutSecretValue",
		PreflightMethod:      "POST", PreflightURL: "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
		Capabilities: []string{"iam-rotate-key", "iam-deny-all", "ec2-stop", "sg-revoke-ingress", "secrets-manager-update"},
	},
	{
		ID: "gcp", Name: "Google Cloud", Category: "cloud",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"iam.googleapis.com", "compute.googleapis.com", "secretmanager.googleapis.com", "oauth2.googleapis.com"},
		TokenSetupURL:        "https://console.cloud.google.com/iam-admin/serviceaccounts",
		LeastPrivilegeScopes: "roles/iam.serviceAccountKeyAdmin, roles/secretmanager.secretVersionAdder",
		PreflightMethod:      "GET", PreflightURL: "https://iam.googleapis.com/v1/projects/-/serviceAccounts",
		Capabilities: []string{"sa-key-create", "sa-key-delete", "compute-stop", "secret-version-add"},
	},
	{
		ID: "azure", Name: "Azure / Entra ID", Category: "cloud",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"graph.microsoft.com", "management.azure.com", "*.vault.azure.net"},
		TokenSetupURL:        "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
		LeastPrivilegeScopes: "User.RevokeSessions.All, Application.ReadWrite.OwnedBy",
		PreflightMethod:      "GET", PreflightURL: "https://graph.microsoft.com/v1.0/organization",
		Capabilities: []string{"revoke-signin-sessions", "sp-secret-rotate", "keyvault-set-secret"},
	},
	{
		ID: "hetzner", Name: "Hetzner Cloud", Category: "cloud",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.hetzner.cloud"},
		TokenSetupURL:        "https://console.hetzner.cloud/",
		LeastPrivilegeScopes: "Project Read & Write API token",
		PreflightMethod:      "GET", PreflightURL: "https://api.hetzner.cloud/v1/servers",
		Capabilities: []string{"firewall-drop-all", "server-poweroff", "ssh-key-create", "ssh-key-delete"},
	},
	{
		ID: "digitalocean", Name: "DigitalOcean", Category: "cloud",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.digitalocean.com"},
		TokenSetupURL:        "https://cloud.digitalocean.com/account/api/tokens",
		LeastPrivilegeScopes: "droplet:update, firewall:update, ssh_key:delete",
		PreflightMethod:      "GET", PreflightURL: "https://api.digitalocean.com/v2/account",
		Capabilities: []string{"droplet-poweroff", "firewall-drop-all", "ssh-key-delete"},
	},
	{
		ID: "linode", Name: "Linode / Akamai", Category: "cloud",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.linode.com"},
		TokenSetupURL:        "https://cloud.linode.com/profile/tokens",
		LeastPrivilegeScopes: "Linodes:R/W, Firewalls:R/W, Account:R/W",
		PreflightMethod:      "GET", PreflightURL: "https://api.linode.com/v4/profile",
		Capabilities: []string{"instance-shutdown", "firewall-drop-all", "ssh-key-delete"},
	},
	{
		ID: "cloudflare", Name: "Cloudflare", Category: "edge",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.cloudflare.com"},
		TokenSetupURL:        "https://dash.cloudflare.com/profile/api-tokens",
		LeastPrivilegeScopes: "API Tokens:Edit, Access Service Tokens:Edit, Cloudflare Tunnel:Edit, Zone Settings:Edit",
		PreflightMethod:      "GET", PreflightURL: "https://api.cloudflare.com/client/v4/user/tokens/verify",
		Capabilities: []string{"token-roll", "access-service-token-rotate", "r2-token-rotate", "tunnel-delete", "access-revoke-sessions"},
	},
	{
		ID: "vercel", Name: "Vercel", Category: "paas",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.vercel.com"},
		TokenSetupURL:        "https://vercel.com/account/tokens",
		LeastPrivilegeScopes: "Scoped team token: env vars & deployments",
		PreflightMethod:      "GET", PreflightURL: "https://api.vercel.com/v2/user",
		Capabilities: []string{"env-update", "redeploy", "token-delete"},
	},
	{
		ID: "fly", Name: "Fly.io", Category: "paas",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.machines.dev", "api.fly.io"},
		TokenSetupURL:        "https://fly.io/user/personal_access_tokens",
		LeastPrivilegeScopes: "App-scoped deploy/machine token",
		PreflightMethod:      "GET", PreflightURL: "https://api.machines.dev/v1/apps",
		Capabilities: []string{"machine-restart", "machine-stop", "token-revoke"},
	},
	{
		ID: "render", Name: "Render", Category: "paas",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.render.com"},
		TokenSetupURL:        "https://dashboard.render.com/u/settings#api-keys",
		LeastPrivilegeScopes: "API key for service env vars and deploys",
		PreflightMethod:      "GET", PreflightURL: "https://api.render.com/v1/owners",
		Capabilities: []string{"env-update", "deploy-trigger", "service-suspend"},
	},
	{
		ID: "railway", Name: "Railway", Category: "paas",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"backboard.railway.app"},
		TokenSetupURL:        "https://railway.app/account/tokens",
		LeastPrivilegeScopes: "Project or team API token",
		Capabilities:         []string{"variable-upsert", "service-redeploy"},
	},
	{
		ID: "tailscale", Name: "Tailscale", Category: "identity",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.tailscale.com"},
		TokenSetupURL:        "https://login.tailscale.com/admin/settings/keys",
		LeastPrivilegeScopes: "devices:core:write, auth_keys:write",
		PreflightMethod:      "GET", PreflightURL: "https://api.tailscale.com/api/v2/tailnet/-/devices",
		Capabilities: []string{"device-delete", "device-deauthorize", "auth-key-delete"},
	},
	{
		ID: "google-workspace", Name: "Google Workspace", Category: "identity",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"admin.googleapis.com", "oauth2.googleapis.com"},
		TokenSetupURL:        "https://admin.google.com/ac/security",
		LeastPrivilegeScopes: "admin.directory.user.security, admin.directory.user",
		Capabilities:         []string{"user-signout", "user-suspend"},
	},
	{
		ID: "okta", Name: "Okta", Category: "identity",
		AuthMode: AuthHeader, AuthHeader: "Authorization", AuthPrefix: "SSWS ",
		AllowedHosts:         []string{"*.okta.com", "*.oktapreview.com"},
		TokenSetupURL:        "https://developer.okta.com/docs/guides/create-an-api-token/",
		LeastPrivilegeScopes: "okta.users.manage, okta.sessions.manage",
		Capabilities:         []string{"clear-sessions", "user-suspend"},
	},
	{
		ID: "github", Name: "GitHub", Category: "vcs",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.github.com"},
		TokenSetupURL:        "https://github.com/settings/tokens?type=beta",
		LeastPrivilegeScopes: "admin:public_key, admin:gpg_key, secrets:write",
		PreflightMethod:      "GET", PreflightURL: "https://api.github.com/user",
		Capabilities: []string{"ssh-key-delete", "gpg-key-delete", "actions-secret-put"},
	},
	{
		ID: "gitlab", Name: "GitLab", Category: "vcs",
		AuthMode: AuthHeader, AuthHeader: "PRIVATE-TOKEN", AuthPrefix: "",
		AllowedHosts:         []string{"gitlab.com"},
		AllowCustomHost:      true,
		TokenSetupURL:        "https://gitlab.com/-/user_settings/personal_access_tokens",
		LeastPrivilegeScopes: "api, write_repository",
		PreflightMethod:      "GET", PreflightURL: "https://gitlab.com/api/v4/user",
		Capabilities: []string{"ssh-key-delete", "gpg-key-delete", "pat-rotate", "ci-var-update"},
	},
	{
		ID: "doppler", Name: "Doppler", Category: "secrets",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.doppler.com"},
		TokenSetupURL:        "https://dashboard.doppler.com/",
		LeastPrivilegeScopes: "Dedicated break-glass workplace or config write token",
		PreflightMethod:      "GET", PreflightURL: "https://api.doppler.com/v3/projects",
		Capabilities: []string{"dual-key-rotate", "secret-update", "service-token-revoke"},
	},
	{
		ID: "infisical", Name: "Infisical", Category: "secrets",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"app.infisical.com", "us.infisical.com", "eu.infisical.com"},
		AllowCustomHost:      true,
		TokenSetupURL:        "https://app.infisical.com/",
		LeastPrivilegeScopes: "Machine identity: secrets write + token revoke",
		Capabilities:         []string{"secret-update", "token-revoke"},
	},
	{
		ID: "vault", Name: "HashiCorp Vault / OpenBao", Category: "secrets",
		AuthMode: AuthHeader, AuthHeader: "X-Vault-Token", AuthPrefix: "",
		AllowedHosts:         []string{},
		AllowCustomHost:      true,
		TokenSetupURL:        "https://developer.hashicorp.com/vault/api-docs/auth/token",
		LeastPrivilegeScopes: "sys/leases/revoke-prefix, auth/token/revoke",
		Capabilities:         []string{"lease-revoke-prefix", "token-revoke", "kv-put"},
	},
	{
		ID: "neon", Name: "Neon Postgres", Category: "database",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"console.neon.tech"},
		TokenSetupURL:        "https://console.neon.tech/app/settings/api-keys",
		LeastPrivilegeScopes: "Project role password reset & API key revoke",
		PreflightMethod:      "GET", PreflightURL: "https://console.neon.tech/api/v2/projects",
		Capabilities: []string{"role-reset-password", "api-key-revoke"},
	},
	{
		ID: "supabase", Name: "Supabase", Category: "database",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.supabase.com"},
		TokenSetupURL:        "https://supabase.com/dashboard/account/tokens",
		LeastPrivilegeScopes: "Management API token",
		PreflightMethod:      "GET", PreflightURL: "https://api.supabase.com/v1/projects",
		Capabilities: []string{"db-password-rotate", "api-key-rotate"},
	},
	{
		ID: "planetscale", Name: "PlanetScale", Category: "database",
		AuthMode: AuthHeader, AuthHeader: "Authorization", AuthPrefix: "",
		AllowedHosts:         []string{"api.planetscale.com"},
		TokenSetupURL:        "https://app.planetscale.com/app/settings/service-tokens",
		LeastPrivilegeScopes: "create_passwords, delete_passwords",
		Capabilities:         []string{"password-create", "password-delete"},
	},
	{
		ID: "upstash", Name: "Upstash", Category: "database",
		AuthMode: AuthBasic, AuthHeader: "Authorization", AuthPrefix: "Basic ",
		AllowedHosts:         []string{"api.upstash.com"},
		TokenSetupURL:        "https://console.upstash.com/account/api",
		LeastPrivilegeScopes: "Management API email:key",
		PreflightMethod:      "GET", PreflightURL: "https://api.upstash.com/v2/redis/databases",
		Capabilities: []string{"redis-reset-password"},
	},
	{
		ID: "twilio", Name: "Twilio", Category: "comms",
		AuthMode: AuthBasic, AuthHeader: "Authorization", AuthPrefix: "Basic ",
		AllowedHosts:         []string{"api.twilio.com", "accounts.twilio.com"},
		TokenSetupURL:        "https://console.twilio.com/",
		LeastPrivilegeScopes: "Account SID + Auth Token or API Key",
		Capabilities:         []string{"secondary-token-create", "secondary-token-promote", "api-key-delete"},
	},
	{
		ID: "resend", Name: "Resend", Category: "comms",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.resend.com"},
		TokenSetupURL:        "https://resend.com/api-keys",
		LeastPrivilegeScopes: "Full access API key for key rotation",
		PreflightMethod:      "GET", PreflightURL: "https://api.resend.com/api-keys",
		Capabilities: []string{"api-key-create", "api-key-delete"},
	},
	{
		ID: "sendgrid", Name: "SendGrid", Category: "comms",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.sendgrid.com"},
		TokenSetupURL:        "https://app.sendgrid.com/settings/api_keys",
		LeastPrivilegeScopes: "api_keys.create, api_keys.delete",
		PreflightMethod:      "GET", PreflightURL: "https://api.sendgrid.com/v3/api_keys",
		Capabilities: []string{"api-key-create", "api-key-delete"},
	},
	{
		ID: "sentry", Name: "Sentry", Category: "observability",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"sentry.io", "*.ingest.sentry.io"},
		AllowCustomHost:      true,
		TokenSetupURL:        "https://sentry.io/settings/account/api/auth-tokens/",
		LeastPrivilegeScopes: "project:admin, org:read",
		PreflightMethod:      "GET", PreflightURL: "https://sentry.io/api/0/organizations/",
		Capabilities: []string{"dsn-key-create", "dsn-key-delete"},
	},
	{
		ID: "openai", Name: "OpenAI Admin", Category: "ai",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.openai.com"},
		TokenSetupURL:        "https://platform.openai.com/settings/organization/admin-keys",
		LeastPrivilegeScopes: "Organization Admin API key",
		PreflightMethod:      "GET", PreflightURL: "https://api.openai.com/v1/organization/projects",
		Capabilities: []string{"project-key-delete"},
	},
	{
		ID: "anthropic", Name: "Anthropic Admin", Category: "ai",
		AuthMode: AuthHeader, AuthHeader: "x-api-key", AuthPrefix: "",
		AllowedHosts:         []string{"api.anthropic.com"},
		TokenSetupURL:        "https://console.anthropic.com/settings/admin-keys",
		LeastPrivilegeScopes: "Organization Admin API key",
		PreflightMethod:      "GET", PreflightURL: "https://api.anthropic.com/v1/organizations/api_keys",
		Capabilities: []string{"api-key-disable"},
	},
	{
		ID: "stripe", Name: "Stripe", Category: "payments",
		AuthMode: AuthBearer, AuthHeader: "Authorization", AuthPrefix: "Bearer ",
		AllowedHosts:         []string{"api.stripe.com"},
		TokenSetupURL:        "https://dashboard.stripe.com/apikeys",
		LeastPrivilegeScopes: "Webhook endpoints only; live sk_live_* rotation is Dashboard-only",
		Capabilities:         []string{"webhook-rotate", "portal-checklist"},
		PortalOnlyNote:       "Stripe blocks programmatic sk_live_* rotation; roll live secret keys in Stripe Dashboard.",
	},
	{
		ID: "apple", Name: "Apple Developer", Category: "mobile",
		AuthMode: AuthPortalOnly, AllowedHosts: []string{},
		TokenSetupURL:  "https://developer.apple.com/account/resources/authkeys/list",
		Capabilities:   []string{"portal-checklist"},
		PortalOnlyNote: "APNs .p8 and Sign-in-with-Apple revocation keys must be generated in Apple Developer Portal.",
	},
	{
		ID: "google-play", Name: "Google Play Console", Category: "mobile",
		AuthMode: AuthPortalOnly, AllowedHosts: []string{},
		TokenSetupURL:  "https://play.google.com/console/",
		Capabilities:   []string{"portal-checklist"},
		PortalOnlyNote: "Android upload keystore reset requires Google Play Console approval.",
	},
}

func Catalog() []ProviderSpec {
	out := make([]ProviderSpec, len(builtinCatalog))
	copy(out, builtinCatalog)
	return out
}

func LookupProvider(id string) (ProviderSpec, bool) {
	want := strings.ToLower(strings.TrimSpace(id))
	for _, p := range builtinCatalog {
		if p.ID == want {
			return p, true
		}
	}
	return ProviderSpec{}, false
}

func ValidateProviderURL(providerID, rawURL string, customAllowedHosts []string) error {
	spec, ok := LookupProvider(providerID)
	if !ok {
		return fmt.Errorf("unknown provider %q", providerID)
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid URL %q", rawURL)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("URL %q must use https", rawURL)
	}
	if u.User != nil {
		return errors.New("URL must not embed userinfo credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return fmt.Errorf("loopback host %q is not allowed", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !spec.AllowCustomHost {
			return fmt.Errorf("IP host %q not allowed for provider %q", host, providerID)
		}
		if IsBlockedOutboundIP(ip, true) {
			return fmt.Errorf("restricted IP host %q not allowed for provider %q", host, providerID)
		}
	}
	allowed := append([]string(nil), spec.AllowedHosts...)
	var exactCustomHosts []string
	if spec.AllowCustomHost {
		for _, ch := range customAllowedHosts {
			trimmed := strings.ToLower(strings.TrimSpace(ch))
			if trimmed == "" {
				continue
			}
			if !IsSafeCustomHost(trimmed) {
				return fmt.Errorf("unsafe customAllowedHost %q (wildcards, loopback, and metadata IPs are forbidden)", ch)
			}
			exactCustomHosts = append(exactCustomHosts, trimmed)
		}
	}
	if len(allowed) == 0 && len(exactCustomHosts) == 0 {
		return fmt.Errorf("provider %q has no allowed HTTPS hosts configured", providerID)
	}
	for _, pat := range allowed {
		if hostMatchesPattern(host, strings.ToLower(strings.TrimSpace(pat))) {
			return nil
		}
	}
	for _, exact := range exactCustomHosts {
		if host == exact {
			return nil
		}
	}
	all := append(allowed, exactCustomHosts...)
	return fmt.Errorf("host %q is not in allowlist for provider %q (%s)", host, providerID, strings.Join(all, ", "))
}

func hostMatchesPattern(host, pattern string) bool {
	if pattern == "" || host == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:]
		if !strings.HasSuffix(host, suffix) {
			return false
		}
		prefix := strings.TrimSuffix(host, suffix)
		return validDNSLabels(prefix, 1, 1)
	}
	if idx := strings.Index(pattern, ".*."); idx > 0 {
		prefix := pattern[:idx+1]
		suffix := pattern[idx+2:]
		if !strings.HasPrefix(host, prefix) || !strings.HasSuffix(host, suffix) || len(host) <= len(prefix)+len(suffix) {
			return false
		}
		mid := host[len(prefix) : len(host)-len(suffix)]
		return validDNSLabels(mid, 1, 1)
	}
	return host == pattern
}

func validDNSLabels(prefix string, minLabels, maxLabels int) bool {
	if prefix == "" {
		return false
	}
	labels := strings.Split(prefix, ".")
	if len(labels) < minLabels || len(labels) > maxLabels {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}
