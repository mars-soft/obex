package connectors

import (
	"context"
	"errors"
	"strings"
	"time"
)

type ErrorKind string

const (
	ErrNone         ErrorKind = ""
	ErrAuthRequired ErrorKind = "auth_required"
	ErrRateLimited  ErrorKind = "rate_limited"
	ErrTransient    ErrorKind = "transient"
	ErrCancelled    ErrorKind = "cancelled"
	ErrPermanent    ErrorKind = "permanent"
)

type ConnectorError struct {
	Kind       ErrorKind
	Connector  string
	RetryAfter time.Duration
	Err        error
}

func (e *ConnectorError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return string(e.Kind)
}

func (e *ConnectorError) Unwrap() error { return e.Err }

type AuthPromptSpec struct {
	Connector    string `json:"connector"`
	DisplayName  string `json:"displayName"`
	Mode         string `json:"mode"`
	EnvVar       string `json:"envVar,omitempty"`
	URL          string `json:"url"`
	Instructions string `json:"instructions"`
}

func BrokerAuthSpec(connector string) AuthPromptSpec {
	switch connector {
	case "cloudflare":
		return AuthPromptSpec{
			Connector:    "cloudflare",
			DisplayName:  "Cloudflare",
			Mode:         "token",
			EnvVar:       "CLOUDFLARE_API_TOKEN",
			URL:          "https://dash.cloudflare.com/profile/api-tokens",
			Instructions: "Zone Settings token",
		}
	case "github":
		return AuthPromptSpec{
			Connector:    "github",
			DisplayName:  "GitHub",
			Mode:         "token",
			EnvVar:       "GH_TOKEN",
			URL:          "https://github.com/settings/tokens/new?scopes=admin:public_key",
			Instructions: "admin:public_key token",
		}
	case "hetzner":
		return AuthPromptSpec{
			Connector:    "hetzner",
			DisplayName:  "Hetzner",
			Mode:         "token",
			EnvVar:       "HCLOUD_TOKEN",
			URL:          "https://console.hetzner.cloud/",
			Instructions: "Read & Write API token",
		}
	case "fly":
		return AuthPromptSpec{
			Connector:    "fly",
			DisplayName:  "Fly.io",
			Mode:         "token",
			EnvVar:       "FLY_API_TOKEN",
			URL:          "https://fly.io/user/personal_access_tokens",
			Instructions: "Deploy token",
		}
	case "neon":
		return AuthPromptSpec{
			Connector:    "neon",
			DisplayName:  "Neon",
			Mode:         "token",
			EnvVar:       "NEON_API_KEY",
			URL:          "https://console.neon.tech/app/settings/api-keys",
			Instructions: "API key",
		}
	case "stripe":
		return AuthPromptSpec{
			Connector:    "stripe",
			DisplayName:  "Stripe",
			Mode:         "token",
			EnvVar:       "STRIPE_API_KEY",
			URL:          "https://dashboard.stripe.com/apikeys",
			Instructions: "Restricted API key",
		}
	case "1password":
		return AuthPromptSpec{
			Connector:    "1password",
			DisplayName:  "1Password",
			Mode:         "token",
			EnvVar:       "OP_SERVICE_ACCOUNT_TOKEN",
			URL:          "https://my.1password.com/developer-tools/infrastructure-secrets/serviceaccount/",
			Instructions: "Service account token",
		}
	case "doppler":
		return AuthPromptSpec{
			Connector:    "doppler",
			DisplayName:  "Doppler",
			Mode:         "token",
			EnvVar:       "DOPPLER_TOKEN",
			URL:          "https://dashboard.doppler.com/",
			Instructions: "Service token",
		}
	case "gcloud":
		return AuthPromptSpec{
			Connector:    "gcloud",
			DisplayName:  "Google Cloud",
			Mode:         "cli_reauth",
			URL:          "https://console.cloud.google.com/iam-admin/serviceaccounts",
			Instructions: "Run gcloud auth login",
		}
	case "aws":
		return AuthPromptSpec{
			Connector:    "aws",
			DisplayName:  "AWS",
			Mode:         "cli_reauth",
			URL:          "https://console.aws.amazon.com/iam/",
			Instructions: "Refresh AWS session",
		}
	default:
		return AuthPromptSpec{
			Connector:    connector,
			DisplayName:  connector,
			Mode:         "cli_reauth",
			Instructions: "Refresh host login",
		}
	}
}

func ClassifyError(connector string, err error) (ErrorKind, time.Duration) {
	if err == nil {
		return ErrNone, 0
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ErrCancelled, 0
	}
	var ce *ConnectorError
	if errors.As(err, &ce) {
		return ce.Kind, ce.RetryAfter
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "status 429"),
		strings.Contains(msg, "too many requests"),
		strings.Contains(msg, "rate limit"),
		strings.Contains(msg, "throttl"):
		return ErrRateLimited, 2 * time.Second
	case strings.Contains(msg, "status 502"),
		strings.Contains(msg, "status 503"),
		strings.Contains(msg, "status 504"),
		strings.Contains(msg, "connection reset"),
		strings.Contains(msg, "timeout"),
		strings.Contains(msg, "temporary failure"):
		return ErrTransient, 1500 * time.Millisecond
	case strings.Contains(msg, "status 401"),
		strings.Contains(msg, "status 403"),
		strings.Contains(msg, "unauthorized"),
		strings.Contains(msg, "not logged in"),
		strings.Contains(msg, "authentication failed"),
		strings.Contains(msg, "invalid api token"),
		strings.Contains(msg, "token expired"),
		strings.Contains(msg, "requires cloudflare_api_token"),
		strings.Contains(msg, "requires neon_api_key"),
		strings.Contains(msg, "requires stripe_api_key"):
		return ErrAuthRequired, 0
	default:
		return ErrPermanent, 0
	}
}
