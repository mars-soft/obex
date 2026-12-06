package playbook

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type allowPrivateCtxKey struct{}

func WithAllowPrivateHost(ctx context.Context, allow bool) context.Context {
	return context.WithValue(ctx, allowPrivateCtxKey{}, allow)
}

func allowPrivateFromContext(ctx context.Context) bool {
	v, _ := ctx.Value(allowPrivateCtxKey{}).(bool)
	return v
}

func IsBlockedOutboundIP(ip net.IP, allowPrivate bool) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if !allowPrivate {
		if ip.IsPrivate() {
			return true
		}
		if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

func IsSafeCustomHost(raw string) bool {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" || len(h) > 253 {
		return false
	}
	if strings.ContainsAny(h, "*:/\\?#@ \t\r\n") {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
		return !IsBlockedOutboundIP(ip, true)
	}
	return validDNSLabels(h, 1, 32)
}

func IsCustomHostTarget(rawURL string, customHosts []string) bool {
	if len(customHosts) == 0 {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	target := strings.ToLower(u.Hostname())
	if target == "" {
		return false
	}
	for _, ch := range customHosts {
		trimmed := strings.ToLower(strings.TrimSpace(ch))
		bare := strings.Trim(trimmed, "[]")
		if bare != "" && IsSafeCustomHost(trimmed) && target == bare {
			return true
		}
	}
	return false
}

func NewSafeHTTPTransport(tlsCfg *tls.Config) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		TLSClientConfig:     tlsCfg,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			allowPrivate := allowPrivateFromContext(ctx)
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errors.New("obex: host resolved to zero addresses")
			}
			for _, ipAddr := range ips {
				if IsBlockedOutboundIP(ipAddr.IP, allowPrivate) {
					return nil, fmt.Errorf("obex: blocked outbound connection to restricted address %s for %s", ipAddr.IP.String(), host)
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("obex: dial failed")
		},
	}
}
