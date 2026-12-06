package playbook

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func TestCredential(ctx context.Context, providerID string, cred Credential, client *http.Client, now time.Time) (string, error) {
	spec, ok := LookupProvider(providerID)
	if !ok {
		return "", fmt.Errorf("unknown provider %q", providerID)
	}
	if spec.AuthMode == AuthPortalOnly {
		return "", errors.New("provider is portal-only and has no API token")
	}
	targetURL := strings.TrimSpace(spec.PreflightURL)
	if targetURL == "" {
		return "No standalone preflight endpoint — verify with a playbook dry run", nil
	}
	if spec.AllowCustomHost && len(cred.CustomHosts) > 0 {
		u, err := url.Parse(targetURL)
		if err != nil {
			return "", err
		}
		defaultAllowed := false
		for _, h := range cred.CustomHosts {
			if strings.EqualFold(strings.TrimSpace(h), u.Hostname()) {
				defaultAllowed = true
				break
			}
		}
		if !defaultAllowed {
			customHost := strings.TrimSpace(cred.CustomHosts[0])
			if !IsSafeCustomHost(customHost) {
				return "", fmt.Errorf("unsafe custom host %q", customHost)
			}
			u.Host = strings.ToLower(customHost)
			targetURL = u.String()
		}
	}
	if err := ValidateProviderURL(spec.ID, targetURL, cred.CustomHosts); err != nil {
		return "", err
	}
	if strings.TrimSpace(cred.Token) == "" {
		return "", errors.New("credential token is empty")
	}
	if spec.AuthMode == AuthAWSSigV4 && strings.TrimSpace(cred.SecretKey) == "" {
		return "", errors.New("AWS secret access key is empty")
	}

	method := strings.ToUpper(strings.TrimSpace(spec.PreflightMethod))
	if method == "" {
		method = http.MethodGet
	}
	reqCtx := WithAllowPrivateHost(ctx, spec.AllowCustomHost && IsCustomHostTarget(targetURL, cred.CustomHosts))
	req, err := http.NewRequestWithContext(reqCtx, method, targetURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")

	if spec.AuthMode == AuthAWSSigV4 {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		SignAWSV4(req, nil, AWSCredentials{
			AccessKeyID:     cred.Token,
			SecretAccessKey: cred.SecretKey,
			SessionToken:    cred.SessionToken,
		}, "us-east-1", "sts", now)
	} else {
		applyAuthHeader(req, spec, cred)
	}

	if client == nil {
		client = &http.Client{
			Timeout:   15 * time.Second,
			Transport: NewSafeHTTPTransport(nil),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("network error: %s", scrubSecrets(err.Error(), []string{cred.Token, cred.SecretKey, cred.SessionToken}))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return fmt.Sprintf("HTTP %d — token valid", resp.StatusCode), nil
	}
	return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, spec.ID)
}
