package obexcore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxNodePayloadBytes    = 8 * 1024 * 1024
	tlsChannelBindingLabel = "EXPORTER-obex-channel-v1"
)

type nodeResponse struct {
	Status    int    `json:"status"`
	Body      string `json:"body"`
	NextNonce string `json:"nextNonce"`
	ServerMac string `json:"serverMac"`
	TLSCurve  string `json:"tlsCurve"`
	TLSEkm    string `json:"tlsEkm"`
}

var (
	pinnedTransportMu sync.Mutex
	pinnedTransports  = map[string]*http.Transport{}
)

func pinnedNodeTLSConfig(spkiPinHex string) (*tls.Config, error) {
	wantPin := strings.ToLower(strings.TrimSpace(spkiPinHex))
	if wantPin == "" {
		return nil, errors.New("obex: SPKI pin required")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
				return fmt.Errorf("obex: PQ TLS 1.3 X25519MLKEM768 required, got version=%x curve=%s", cs.Version, cs.CurveID)
			}
			return nil
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("obex: server presented no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			actual := hex.EncodeToString(sum[:])
			if subtle.ConstantTimeCompare([]byte(actual), []byte(wantPin)) != 1 {
				return errors.New("obex: server SPKI pin mismatch")
			}
			return nil
		},
	}, nil
}

func getPinnedNodeTransport(spkiPinHex string) (*http.Transport, error) {
	normPin := strings.ToLower(strings.TrimSpace(spkiPinHex))
	pinnedTransportMu.Lock()
	defer pinnedTransportMu.Unlock()
	if tr, ok := pinnedTransports[normPin]; ok {
		return tr, nil
	}
	tlsCfg, err := pinnedNodeTLSConfig(normPin)
	if err != nil {
		return nil, err
	}
	if len(pinnedTransports) >= 16 {
		for k, old := range pinnedTransports {
			old.CloseIdleConnections()
			delete(pinnedTransports, k)
		}
	}
	tr := &http.Transport{
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: tlsCfg,
	}
	pinnedTransports[normPin] = tr
	return tr, nil
}

func parseHeadersJSON(headersJSON string) (map[string]string, error) {
	trimmed := strings.TrimSpace(headersJSON)
	if trimmed == "" {
		return map[string]string{}, nil
	}
	var hdrs map[string]string
	if err := json.Unmarshal([]byte(trimmed), &hdrs); err != nil {
		return nil, fmt.Errorf("obex: invalid headers json: %w", err)
	}
	return hdrs, nil
}

func exportTLSChannelBinding(cs *tls.ConnectionState) (string, error) {
	if cs == nil {
		return "", errors.New("obex: TLS connection state unavailable")
	}
	raw, err := cs.ExportKeyingMaterial(tlsChannelBindingLabel, nil, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func validateHTTPSURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil, errors.New("obex: https node URL required")
	}
	return u, nil
}

func PinnedNodePairComplete(rawURL, spkiPinHex, token, deviceID, name, alg, publicPEM string, timeoutMs int) (string, error) {
	if alg != "HS256" {
		return "", fmt.Errorf("obex: unsupported pairing algorithm %q (HS256 required)", alg)
	}
	publicPEM = ""
	u, err := validateHTTPSURL(rawURL)
	if err != nil {
		return "", err
	}
	tlsCfg, err := pinnedNodeTLSConfig(spkiPinHex)
	if err != nil {
		return "", err
	}
	timeout := 15 * time.Second
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dialAddr := u.Host
	if _, _, err := net.SplitHostPort(dialAddr); err != nil {
		dialAddr = net.JoinHostPort(u.Hostname(), "443")
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		Config:    tlsCfg,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return "", err
	}
	tlsConn := rawConn.(*tls.Conn)
	defer tlsConn.Close()

	cs := tlsConn.ConnectionState()
	tlsEkmHex, err := exportTLSChannelBinding(&cs)
	if err != nil {
		return "", err
	}
	tokenIDSum := sha256.Sum256([]byte("obex-pair-id-v1:" + token))
	keyMAC := hmac.New(sha256.New, []byte(token))
	keyMAC.Write([]byte("obex-device-mac-v1:" + deviceID))
	macKey := keyMAC.Sum(nil)
	pubSum := sha256.Sum256([]byte(publicPEM))
	proofMAC := hmac.New(sha256.New, macKey)
	proofMAC.Write([]byte("c2s-pair:" + deviceID + ":" + alg + ":" + hex.EncodeToString(pubSum[:]) + ":" + tlsEkmHex))
	tokenProof := base64.RawURLEncoding.EncodeToString(proofMAC.Sum(nil))
	for i := range macKey {
		macKey[i] = 0
	}

	payload, err := json.Marshal(map[string]string{
		"tokenId":    hex.EncodeToString(tokenIDSum[:]),
		"tokenProof": tokenProof,
		"deviceId":   deviceID,
		"name":       name,
		"alg":        alg,
	})
	if err != nil {
		return "", err
	}
	var dialOnce sync.Once
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn
			dialOnce.Do(func() { c = tlsConn })
			if c == nil {
				return nil, errors.New("obex: pairing connection already consumed")
			}
			return c, nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(rawURL), bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	return marshalNodeResponse(resp, cs.CurveID.String(), tlsEkmHex)
}

func marshalNodeResponse(resp *http.Response, curve, tlsEkmHex string) (string, error) {
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxNodePayloadBytes+1))
	if err != nil {
		return "", err
	}
	if len(rawBody) > maxNodePayloadBytes {
		return "", errors.New("obex: node response exceeds 8 MiB limit")
	}
	out, err := json.Marshal(nodeResponse{
		Status:    resp.StatusCode,
		Body:      string(rawBody),
		NextNonce: resp.Header.Get("X-Obex-Next-Nonce"),
		ServerMac: resp.Header.Get("X-Obex-Server-Mac"),
		TLSCurve:  curve,
		TLSEkm:    tlsEkmHex,
	})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func PinnedNodeRequest(method, rawURL, spkiPinHex, headersJSON, body string, timeoutMs int) (string, error) {
	if _, err := validateHTTPSURL(rawURL); err != nil {
		return "", err
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = http.MethodGet
	}
	tr, err := getPinnedNodeTransport(spkiPinHex)
	if err != nil {
		return "", err
	}
	hdrs, err := parseHeadersJSON(headersJSON)
	if err != nil {
		return "", err
	}
	var bodyReader io.Reader
	hasBody := body != "" || m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch
	if hasBody {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(m, strings.TrimSpace(rawURL), bodyReader)
	if err != nil {
		return "", err
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	if hasBody && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	timeout := 15 * time.Second
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	tlsEkmHex, err := exportTLSChannelBinding(resp.TLS)
	if err != nil {
		return "", err
	}
	curve := ""
	if resp.TLS != nil {
		curve = resp.TLS.CurveID.String()
	}
	return marshalNodeResponse(resp, curve, tlsEkmHex)
}
