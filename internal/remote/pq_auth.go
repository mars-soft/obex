package remote

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/mars-soft/obex/internal/inventory"
)

func DeriveDeviceMACKey(token, deviceID string) []byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("obex-device-mac-v1:" + deviceID))
	return mac.Sum(nil)
}

func ComputePairingTokenID(token string) string {
	sum := sha256.Sum256([]byte("obex-pair-id-v1:" + token))
	return hex.EncodeToString(sum[:])
}

func ComputePairingProof(macKey []byte, deviceID, alg, publicPEM, tlsEkmHex string) string {
	pubSum := sha256.Sum256([]byte(publicPEM))
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte("c2s-pair:" + deviceID + ":" + alg + ":" + hex.EncodeToString(pubSum[:]) + ":" + tlsEkmHex))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func ComputePairingAckMAC(macKey []byte, deviceID, nextNonce, tlsEkmHex string) string {
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte("s2c-pair:" + deviceID + ":" + nextNonce + ":" + tlsEkmHex))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func CanonicalMACPayload(method, path, action, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte("c2s-req:" + method + ":" + path + ":" + action + ":" + nonce + ":" + hex.EncodeToString(sum[:]))
}

func ComputeCommandMAC(macKey []byte, method, path, action, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, macKey)
	mac.Write(CanonicalMACPayload(method, path, action, nonce, body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func SignServerResponse(dev EnrolledDevice, status int, action, nonce, nextNonce string, respBody []byte, tlsEkmHex string) string {
	macKey, err := dev.macKeyBytes()
	if err != nil {
		return ""
	}
	defer clear(macKey)
	sum := sha256.Sum256(respBody)
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte("s2c-resp:" + strconv.Itoa(status) + ":" + action + ":" + nonce + ":" + nextNonce + ":" + hex.EncodeToString(sum[:]) + ":" + tlsEkmHex))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func SignStreamAck(dev EnrolledDevice, nonce, tlsEkmHex string) string {
	macKey, err := dev.macKeyBytes()
	if err != nil {
		return ""
	}
	defer clear(macKey)
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte("s2c-stream:" + nonce + ":" + tlsEkmHex))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyDeviceMAC(dev EnrolledDevice, msg []byte, macB64 string) error {
	macKey, err := dev.macKeyBytes()
	if err != nil {
		return err
	}
	defer clear(macKey)
	got, err := base64.RawURLEncoding.DecodeString(macB64)
	if err != nil || len(got) != sha256.Size {
		return errors.New("obex: invalid device HMAC")
	}
	m := hmac.New(sha256.New, macKey)
	m.Write(msg)
	want := m.Sum(nil)
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return errors.New("obex: invalid device HMAC")
	}
	return nil
}

type macResponseWriter struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func newMACResponseWriter(w http.ResponseWriter) *macResponseWriter {
	return &macResponseWriter{header: w.Header()}
}

func (m *macResponseWriter) Header() http.Header {
	return m.header
}

func (m *macResponseWriter) WriteHeader(code int) {
	if m.status == 0 {
		m.status = code
	}
}

func (m *macResponseWriter) Write(p []byte) (int, error) {
	if m.status == 0 {
		m.status = http.StatusOK
	}
	return m.buf.Write(p)
}

func (m *macResponseWriter) flushTo(w http.ResponseWriter, dev EnrolledDevice, action, nonce, nextNonce, tlsEkmHex string) {
	raw := m.buf.Bytes()
	status := m.status
	if status == 0 {
		status = http.StatusOK
	}
	if sig := SignServerResponse(dev, status, action, nonce, nextNonce, raw, tlsEkmHex); sig != "" {
		w.Header().Set("X-Obex-Server-Mac", sig)
	}
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func (s *Server) handlePairComplete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token      string `json:"token"`
		TokenID    string `json:"tokenId"`
		TokenProof string `json:"tokenProof"`
		DeviceID   string `json:"deviceId"`
		Name       string `json:"name"`
		Alg        string `json:"alg"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Token != "" {
		writeErr(w, http.StatusUnauthorized, "obex: raw pairing token rejected; use tokenId and tokenProof")
		return
	}
	tlsEkmHex, err := ExportTLSChannelBinding(r.TLS)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "tls channel binding failed")
		return
	}
	dev, err := s.auth.CompletePairingWithProof(req.TokenID, req.TokenProof, req.DeviceID, req.Name, req.Alg, tlsEkmHex)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	_, _ = s.store.AppendAudit(inventory.AuditEntry{
		Actor:  "device:" + dev.ID,
		Action: "pair",
		Status: "ok",
		Detail: "enrolled device " + dev.Name + " (" + dev.Alg + ")",
	})
	s.refreshAuditStatus()
	s.hub.Publish("device_paired", DeviceSummary{ID: dev.ID, Name: dev.Name, Alg: dev.Alg, PQAuth: dev.HasPQAuth(), EnrolledAt: dev.EnrolledAt})
	s.broadcastState()
	nextNonce := ""
	if n, _, err := s.auth.IssueChallenge(); err == nil {
		nextNonce = n
		w.Header().Set("X-Obex-Next-Nonce", nextNonce)
	}
	if key, err := dev.macKeyBytes(); err == nil {
		w.Header().Set("X-Obex-Server-Mac", ComputePairingAckMAC(key, dev.ID, nextNonce, tlsEkmHex))
		clear(key)
	}
	writeJSON(w, http.StatusOK, dev.Redacted())
}
