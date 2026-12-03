package obexcore

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type StreamListener interface {
	OnConnected(serverMac, tlsEkm string) bool
	OnEvent(id, eventType, data string)
	OnError(fatal bool, message string)
}

type StreamHandle struct {
	cancel context.CancelFunc
}

func (h *StreamHandle) Close() {
	if h != nil && h.cancel != nil {
		h.cancel()
	}
}

func StartPinnedNodeStream(rawURL, spkiPinHex, headersJSON string, listener StreamListener) *StreamHandle {
	ctx, cancel := context.WithCancel(context.Background())
	go runPinnedNodeStream(ctx, rawURL, spkiPinHex, headersJSON, listener)
	return &StreamHandle{cancel: cancel}
}

func runPinnedNodeStream(ctx context.Context, rawURL, spkiPinHex, headersJSON string, listener StreamListener) {
	reportErr := func(fatal bool, msg string) {
		if listener != nil && ctx.Err() == nil {
			listener.OnError(fatal, msg)
		}
	}
	if _, err := validateHTTPSURL(rawURL); err != nil {
		reportErr(true, err.Error())
		return
	}
	hdrs, err := parseHeadersJSON(headersJSON)
	if err != nil {
		reportErr(true, err.Error())
		return
	}
	tlsCfg, err := pinnedNodeTLSConfig(spkiPinHex)
	if err != nil {
		reportErr(true, err.Error())
		return
	}
	tr := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: tlsCfg,
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(rawURL), nil)
	if err != nil {
		reportErr(true, err.Error())
		return
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "text/event-stream")
	}
	if req.Header.Get("Cache-Control") == "" {
		req.Header.Set("Cache-Control", "no-cache")
	}

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		reportErr(isFatalStreamError(err), err.Error())
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := extractErrorMessage(resp.StatusCode, snippet)
		fatal := true
		if resp.StatusCode == http.StatusUnauthorized && strings.Contains(strings.ToLower(string(snippet)), "nonce") {
			fatal = false
		}
		reportErr(fatal, msg)
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		reportErr(false, fmt.Sprintf("HTTP %d", resp.StatusCode))
		return
	}
	tlsEkmHex, err := exportTLSChannelBinding(resp.TLS)
	if err != nil {
		reportErr(true, err.Error())
		return
	}
	if listener != nil && ctx.Err() == nil {
		if !listener.OnConnected(resp.Header.Get("X-Obex-Server-Mac"), tlsEkmHex) {
			return
		}
	}
	if ctx.Err() != nil {
		return
	}

	br := bufio.NewReaderSize(resp.Body, 64*1024)
	var evID, evType string
	var dataLines []string
	dataSize := 0
	for {
		line, err := readSSELine(br, maxNodePayloadBytes)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, io.EOF) {
				if len(dataLines) > 0 && listener != nil {
					listener.OnEvent(evID, evType, strings.Join(dataLines, "\n"))
				}
				reportErr(false, "stream closed")
				return
			}
			reportErr(false, err.Error())
			return
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "id:"):
			evID = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
		case strings.HasPrefix(line, "event:"):
			evType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			part := strings.TrimPrefix(line, "data:")
			part = strings.TrimPrefix(part, " ")
			dataSize += len(part)
			if dataSize > maxNodePayloadBytes {
				reportErr(false, "obex: SSE event exceeds 8 MiB limit")
				return
			}
			dataLines = append(dataLines, part)
		case line == "":
			if len(dataLines) > 0 {
				if listener != nil && ctx.Err() == nil {
					listener.OnEvent(evID, evType, strings.Join(dataLines, "\n"))
				}
				evID = ""
				evType = ""
				dataLines = dataLines[:0]
				dataSize = 0
			}
		}
	}
}

func readSSELine(br *bufio.Reader, maxLen int) (string, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(buf)+len(chunk) > maxLen+2 {
			return "", errors.New("obex: SSE line exceeds 8 MiB limit")
		}
		buf = append(buf, chunk...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(buf) == 0 {
				return "", io.EOF
			}
			break
		}
		return "", err
	}
	if len(buf) > 0 && buf[len(buf)-1] == '\n' {
		buf = buf[:len(buf)-1]
	}
	if len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
	}
	return string(buf), nil
}

func isFatalStreamError(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "spki pin") ||
		strings.Contains(msg, "no certificate") ||
		strings.Contains(msg, "x25519mlkem768 required")
}

func extractErrorMessage(status int, body []byte) string {
	var parsed struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil && strings.TrimSpace(parsed.Error) != "" {
		return fmt.Sprintf("HTTP %d: %s", status, strings.TrimSpace(parsed.Error))
	}
	return fmt.Sprintf("HTTP %d", status)
}
