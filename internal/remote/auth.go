package remote

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxActiveChallenges = 1024

type EnrolledDevice struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Alg        string    `json:"alg"`
	PublicPEM  string    `json:"publicPem"`
	MACKeyB64  string    `json:"-"`
	EnrolledAt time.Time `json:"enrolledAt"`
}

type storedDevice struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Alg        string    `json:"alg"`
	PublicPEM  string    `json:"publicPem"`
	MACKeyB64  string    `json:"macKeyB64,omitempty"`
	EnrolledAt time.Time `json:"enrolledAt"`
}

func (d EnrolledDevice) Redacted() EnrolledDevice {
	d.MACKeyB64 = ""
	return d
}

func (d EnrolledDevice) HasPQAuth() bool {
	return d.Alg == "HS256" || d.Alg == "ES256+HS256"
}

func (d EnrolledDevice) macKeyBytes() ([]byte, error) {
	if d.MACKeyB64 == "" {
		return nil, errors.New("obex: device has no MAC key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(d.MACKeyB64)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("obex: malformed device MAC key")
	}
	return raw, nil
}

type pairingTicket struct {
	Token     string
	ExpiresAt time.Time
}

type challengeRecord struct {
	ExpiresAt time.Time
}

type DeviceAuth struct {
	mu         sync.Mutex
	stateDir   string
	devices    map[string]EnrolledDevice
	tickets    map[string]pairingTicket
	challenges map[string]challengeRecord
}

func (a *DeviceAuth) StateDir() string {
	return a.stateDir
}

func OpenDeviceAuth(stateDir string) (*DeviceAuth, error) {
	a := &DeviceAuth{
		stateDir:   stateDir,
		devices:    map[string]EnrolledDevice{},
		tickets:    map[string]pairingTicket{},
		challenges: map[string]challengeRecord{},
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, "devices.json"))
	if err == nil {
		var list []storedDevice
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, err
		}
		for _, d := range list {
			a.devices[d.ID] = EnrolledDevice{
				ID:         d.ID,
				Name:       d.Name,
				Alg:        d.Alg,
				PublicPEM:  d.PublicPEM,
				MACKeyB64:  d.MACKeyB64,
				EnrolledAt: d.EnrolledAt,
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return a, nil
}

func (a *DeviceAuth) CreatePairingURI(hostAddr, spkiPin string, ttl time.Duration) (string, string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	now := time.Now().UTC()
	a.mu.Lock()
	for k, t := range a.tickets {
		if now.After(t.ExpiresAt) {
			delete(a.tickets, k)
		}
	}
	a.tickets[token] = pairingTicket{Token: token, ExpiresAt: now.Add(ttl)}
	a.mu.Unlock()

	q := url.Values{}
	q.Set("host", hostAddr)
	q.Set("pin", "sha256:"+spkiPin)
	q.Set("token", token)
	return "obex://pair?" + q.Encode(), token, nil
}

func (a *DeviceAuth) CompletePairing(token, deviceID, name, alg, publicPEM string) (EnrolledDevice, error) {
	return a.CompletePairingWithProof(token, "", "", deviceID, name, alg, publicPEM, "")
}

func (a *DeviceAuth) CompletePairingWithProof(token, tokenID, tokenProof, deviceID, name, alg, publicPEM, tlsEkmHex string) (EnrolledDevice, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if os.Getenv("OBEX_REQUIRE_PQ_AUTH") == "1" && alg != "ES256+HS256" && alg != "HS256" {
		return EnrolledDevice{}, errors.New("obex: PQ device auth required — use ES256+HS256 or HS256")
	}
	if deviceID == "" {
		return EnrolledDevice{}, errors.New("obex: device id required")
	}
	if tokenID != "" && token != "" {
		return EnrolledDevice{}, errors.New("obex: raw token cannot be sent with tokenId")
	}

	now := time.Now().UTC()
	matched := ""
	if tokenID != "" {
		if alg != "ES256+HS256" && alg != "HS256" {
			return EnrolledDevice{}, errors.New("obex: token proof pairing requires ES256+HS256 or HS256")
		}
		if tokenProof == "" {
			return EnrolledDevice{}, errors.New("obex: pairing token proof required")
		}
		wantID := strings.ToLower(strings.TrimSpace(tokenID))
		for k, t := range a.tickets {
			if now.After(t.ExpiresAt) {
				delete(a.tickets, k)
				continue
			}
			if subtle.ConstantTimeCompare([]byte(ComputePairingTokenID(k)), []byte(wantID)) == 1 {
				matched = k
			}
		}
		if matched == "" {
			return EnrolledDevice{}, errors.New("obex: invalid or expired pairing token")
		}
		macKey := DeriveDeviceMACKey(matched, deviceID)
		wantProof := ComputePairingProof(macKey, deviceID, alg, publicPEM, tlsEkmHex)
		if subtle.ConstantTimeCompare([]byte(tokenProof), []byte(wantProof)) != 1 {
			return EnrolledDevice{}, errors.New("obex: invalid pairing token proof")
		}
	} else {
		for k, t := range a.tickets {
			if now.After(t.ExpiresAt) {
				delete(a.tickets, k)
				continue
			}
			if subtle.ConstantTimeCompare([]byte(k), []byte(token)) == 1 {
				matched = k
			}
		}
		if matched == "" {
			return EnrolledDevice{}, errors.New("obex: invalid or expired pairing token")
		}
	}

	var macKeyB64 string
	switch alg {
	case "ES256+HS256":
		if _, err := parseDevicePubKey("ES256", publicPEM); err != nil {
			return EnrolledDevice{}, err
		}
		macKeyB64 = base64.RawURLEncoding.EncodeToString(DeriveDeviceMACKey(matched, deviceID))
	case "HS256":
		macKeyB64 = base64.RawURLEncoding.EncodeToString(DeriveDeviceMACKey(matched, deviceID))
	case "ES256", "EdDSA":
		if _, err := parseDevicePubKey(alg, publicPEM); err != nil {
			return EnrolledDevice{}, err
		}
	default:
		return EnrolledDevice{}, fmt.Errorf("obex: unsupported device key algorithm %q", alg)
	}
	delete(a.tickets, matched)
	dev := EnrolledDevice{
		ID:         deviceID,
		Name:       name,
		Alg:        alg,
		PublicPEM:  publicPEM,
		MACKeyB64:  macKeyB64,
		EnrolledAt: now,
	}
	a.devices[deviceID] = dev
	return dev, a.saveDevicesLocked()
}

func (a *DeviceAuth) ListDevices() []EnrolledDevice {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]EnrolledDevice, 0, len(a.devices))
	for _, d := range a.devices {
		out = append(out, d.Redacted())
	}
	return out
}

func (a *DeviceAuth) IssueChallenge() (string, time.Time, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", time.Time{}, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(buf)
	now := time.Now().UTC()
	exp := now.Add(60 * time.Second)
	a.mu.Lock()
	for k, rec := range a.challenges {
		if now.After(rec.ExpiresAt) {
			delete(a.challenges, k)
		}
	}
	if len(a.challenges) >= maxActiveChallenges {
		var oldestKey string
		var oldestExp time.Time
		for k, rec := range a.challenges {
			if oldestKey == "" || rec.ExpiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = rec.ExpiresAt
			}
		}
		if oldestKey != "" {
			delete(a.challenges, oldestKey)
		}
	}
	a.challenges[nonce] = challengeRecord{ExpiresAt: exp}
	a.mu.Unlock()
	return nonce, exp, nil
}

func (a *DeviceAuth) VerifySignedCommand(deviceID, nonce, action string, body []byte, sigB64 string) (EnrolledDevice, error) {
	return a.VerifySignedRequest(deviceID, nonce, action, body, sigB64, "")
}

func (a *DeviceAuth) VerifySignedRequest(deviceID, nonce, action string, body []byte, sigB64, macB64 string) (EnrolledDevice, error) {
	a.mu.Lock()
	dev, ok := a.devices[deviceID]
	ch, hasCh := a.challenges[nonce]
	if hasCh {
		delete(a.challenges, nonce)
	}
	a.mu.Unlock()

	if !ok {
		return EnrolledDevice{}, errors.New("obex: unknown device")
	}
	if !hasCh || time.Now().UTC().After(ch.ExpiresAt) {
		return EnrolledDevice{}, errors.New("obex: invalid or expired challenge nonce")
	}
	if os.Getenv("OBEX_REQUIRE_PQ_AUTH") == "1" && !dev.HasPQAuth() {
		return EnrolledDevice{}, errors.New("obex: PQ device auth required — re-pair device")
	}
	msg := CanonicalCommandPayload(action, nonce, body)
	macMsg := CanonicalMACPayload(action, nonce, body)
	switch dev.Alg {
	case "HS256":
		cand := sigB64
		if cand == "" {
			cand = macB64
		}
		if err := verifyDeviceMAC(dev, macMsg, cand); err != nil {
			return EnrolledDevice{}, err
		}
	case "ES256+HS256":
		if err := verifyES256Signature(dev.PublicPEM, msg, sigB64); err != nil {
			return EnrolledDevice{}, err
		}
		if err := verifyDeviceMAC(dev, macMsg, macB64); err != nil {
			return EnrolledDevice{}, err
		}
	case "EdDSA":
		sig, err := base64.RawURLEncoding.DecodeString(sigB64)
		if err != nil {
			return EnrolledDevice{}, errors.New("obex: malformed signature encoding")
		}
		pub, err := parseDevicePubKey("EdDSA", dev.PublicPEM)
		if err != nil {
			return EnrolledDevice{}, err
		}
		if !ed25519.Verify(pub.(ed25519.PublicKey), msg, sig) {
			return EnrolledDevice{}, errors.New("obex: invalid EdDSA device signature")
		}
	case "ES256":
		if err := verifyES256Signature(dev.PublicPEM, msg, sigB64); err != nil {
			return EnrolledDevice{}, err
		}
	default:
		return EnrolledDevice{}, fmt.Errorf("obex: unsupported device key algorithm %q", dev.Alg)
	}
	return dev, nil
}

func verifyES256Signature(publicPEM string, msg []byte, sigB64 string) error {
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return errors.New("obex: malformed signature encoding")
	}
	if len(sig) != 64 {
		return errors.New("obex: invalid ES256 signature length")
	}
	pub, err := parseDevicePubKey("ES256", publicPEM)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub.(*ecdsa.PublicKey), digest[:], r, s) {
		return errors.New("obex: invalid ES256 device signature")
	}
	return nil
}

func CanonicalCommandPayload(action, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(action + ":" + nonce + ":" + hex.EncodeToString(sum[:]))
}

func parseDevicePubKey(alg, publicPEM string) (any, error) {
	block, _ := pem.Decode([]byte(publicPEM))
	if block == nil {
		return nil, errors.New("obex: invalid device public key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	switch alg {
	case "EdDSA":
		if _, ok := pub.(ed25519.PublicKey); !ok {
			return nil, errors.New("obex: expected Ed25519 public key")
		}
	case "ES256":
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve.Params().Name != "P-256" {
			return nil, errors.New("obex: expected ECDSA P-256 public key")
		}
	}
	return pub, nil
}

func (a *DeviceAuth) RevokeDevice(deviceID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.devices[deviceID]; !ok {
		return nil
	}
	delete(a.devices, deviceID)
	return a.saveDevicesLocked()
}

func (a *DeviceAuth) saveDevicesLocked() error {
	list := make([]storedDevice, 0, len(a.devices))
	for _, d := range a.devices {
		list = append(list, storedDevice{
			ID:         d.ID,
			Name:       d.Name,
			Alg:        d.Alg,
			PublicPEM:  d.PublicPEM,
			MACKeyB64:  d.MACKeyB64,
			EnrolledAt: d.EnrolledAt,
		})
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(a.stateDir, "devices.json.tmp")
	dst := filepath.Join(a.stateDir, "devices.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func validateLocalMutation(r *http.Request) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return errors.New("cross-site request blocked")
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return errors.New("cross-origin request blocked")
		}
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return errors.New("application/json Content-Type required")
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mt, "application/json") {
		return errors.New("application/json Content-Type required")
	}
	return nil
}
