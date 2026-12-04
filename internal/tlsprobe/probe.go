package tlsprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

type Result struct {
	TLSVersion uint16
	CurveID    tls.CurveID
	CurveName  string
	IsTLS13    bool
	IsPQ       bool
}

func CurveInfo(id tls.CurveID) (string, bool) {
	switch id {
	case tls.X25519MLKEM768:
		return "x25519mlkem768", true
	case tls.SecP256r1MLKEM768:
		return "secp256r1mlkem768", true
	case tls.SecP384r1MLKEM1024:
		return "secp384r1mlkem1024", true
	case tls.X25519:
		return "x25519", false
	case tls.CurveP256:
		return "p256", false
	case tls.CurveP384:
		return "p384", false
	case tls.CurveP521:
		return "p521", false
	default:
		if id == 0 {
			return "", false
		}
		return fmt.Sprintf("curve-%d", uint16(id)), false
	}
}

func ProbeHost(ctx context.Context, host string) (Result, error) {
	clean := strings.TrimSpace(host)
	if clean == "" {
		return Result{}, fmt.Errorf("obex: empty tls probe host")
	}
	addr := clean
	serverName := clean
	if h, _, err := net.SplitHostPort(clean); err == nil {
		serverName = h
	} else {
		addr = net.JoinHostPort(clean, "443")
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 4 * time.Second},
		Config: &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{
				tls.X25519MLKEM768,
				tls.SecP256r1MLKEM768,
				tls.X25519,
				tls.CurveP256,
			},
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()

	tc, ok := conn.(*tls.Conn)
	if !ok {
		return Result{}, fmt.Errorf("obex: unexpected non-tls connection")
	}
	state := tc.ConnectionState()
	name, isPQ := CurveInfo(state.CurveID)
	return Result{
		TLSVersion: state.Version,
		CurveID:    state.CurveID,
		CurveName:  name,
		IsTLS13:    state.Version == tls.VersionTLS13,
		IsPQ:       isPQ,
	}, nil
}
