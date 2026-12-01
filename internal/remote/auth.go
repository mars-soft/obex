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

type EnrolledDevice struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Alg        string    `json:"alg"`
	PublicPEM  string    `json:"publicPem"`
	EnrolledAt time.Time `json:"enrolledAt"`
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
		var list []EnrolledDevice
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, err
		}
		for _, d := range list {
			a.devices[d.ID] = d
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return a, nil
}

func (a *DeviceAuth) CreatePairingURI(hostAddr, spkiPin string, ttl time.Duration) (string, string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	a.mu.Lock()
	a.tickets[token] = pairingTicket{Token: token, ExpiresAt: time.Now().UTC().Add(ttl)}
	a.mu.Unlock()

	q := url.Values{}
	q.Set("host", hostAddr)
	q.Set("pin", "sha256:"+spkiPin)
	q.Set("token", token)
	return "obex://pair?" + q.Encode(), token, nil
}

func (a *DeviceAuth) CompletePairing(token, deviceID, name, alg, publicPEM string) (EnrolledDevice, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	matched := ""
	now := time.Now().UTC()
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
	delete(a.tickets, matched)

	if alg != "ES256" && alg != "EdDSA" {
		return EnrolledDevice{}, fmt.Errorf("obex: unsupported device key algorithm %q", alg)
	}
	if _, err := parseDevicePubKey(alg, publicPEM); err != nil {
		return EnrolledDevice{}, err
	}
	if deviceID == "" {
		return EnrolledDevice{}, errors.New("obex: device id required")
	}
	dev := EnrolledDevice{
		ID:         deviceID,
		Name:       name,
		Alg:        alg,
		PublicPEM:  publicPEM,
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
		out = append(out, d)
	}
	return out
}

func (a *DeviceAuth) IssueChallenge() (string, time.Time, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", time.Time{}, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(buf)
	exp := time.Now().UTC().Add(60 * time.Second)
	a.mu.Lock()
	a.challenges[nonce] = challengeRecord{ExpiresAt: exp}
	a.mu.Unlock()
	return nonce, exp, nil
}

func (a *DeviceAuth) VerifySignedCommand(deviceID, nonce, action string, body []byte, sigB64 string) (EnrolledDevice, error) {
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
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return EnrolledDevice{}, errors.New("obex: malformed signature encoding")
	}
	msg := CanonicalCommandPayload(action, nonce, body)
	pub, err := parseDevicePubKey(dev.Alg, dev.PublicPEM)
	if err != nil {
		return EnrolledDevice{}, err
	}
	switch dev.Alg {
	case "EdDSA":
		if !ed25519.Verify(pub.(ed25519.PublicKey), msg, sig) {
			return EnrolledDevice{}, errors.New("obex: invalid EdDSA device signature")
		}
	case "ES256":
		if len(sig) != 64 {
			return EnrolledDevice{}, errors.New("obex: invalid ES256 signature length")
		}
		digest := sha256.Sum256(msg)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub.(*ecdsa.PublicKey), digest[:], r, s) {
			return EnrolledDevice{}, errors.New("obex: invalid ES256 device signature")
		}
	}
	return dev, nil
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
	list := make([]EnrolledDevice, 0, len(a.devices))
	for _, d := range a.devices {
		list = append(list, d)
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
