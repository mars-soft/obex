package remote

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxActiveChallenges        = 1024
	maxUnauthChallenges        = 512
	DeviceAlgHS256             = "HS256"
)

type EnrolledDevice struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Alg        string    `json:"alg"`
	MACKeyB64  string    `json:"-"`
	EnrolledAt time.Time `json:"enrolledAt"`
}

type storedDevice struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Alg        string    `json:"alg"`
	MACKeyB64  string    `json:"macKeyB64,omitempty"`
	EnrolledAt time.Time `json:"enrolledAt"`
}

func (d EnrolledDevice) Redacted() EnrolledDevice {
	d.MACKeyB64 = ""
	return d
}

func (d EnrolledDevice) HasPQAuth() bool {
	return d.Alg == DeviceAlgHS256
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
	ExpiresAt     time.Time
	Authenticated bool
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
			if d.Alg != DeviceAlgHS256 || d.ID == "" {
				continue
			}
			dev := EnrolledDevice{
				ID:         d.ID,
				Name:       d.Name,
				Alg:        d.Alg,
				MACKeyB64:  d.MACKeyB64,
				EnrolledAt: d.EnrolledAt,
			}
			if _, err := dev.macKeyBytes(); err != nil {
				continue
			}
			a.devices[d.ID] = dev
		}
		if len(a.devices) < len(list) {
			_ = a.saveDevicesLocked()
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

func (a *DeviceAuth) CompletePairingWithProof(tokenID, tokenProof, deviceID, name, alg, tlsEkmHex string) (EnrolledDevice, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if alg != DeviceAlgHS256 {
		return EnrolledDevice{}, fmt.Errorf("obex: unsupported device key algorithm %q (HS256 required)", alg)
	}
	if strings.TrimSpace(deviceID) == "" {
		return EnrolledDevice{}, errors.New("obex: device id required")
	}
	wantID := strings.ToLower(strings.TrimSpace(tokenID))
	if wantID == "" {
		return EnrolledDevice{}, errors.New("obex: pairing tokenId required")
	}
	if strings.TrimSpace(tokenProof) == "" {
		return EnrolledDevice{}, errors.New("obex: pairing token proof required")
	}

	now := time.Now().UTC()
	matched := ""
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
	wantProof := ComputePairingProof(macKey, deviceID, DeviceAlgHS256, "", tlsEkmHex)
	if subtle.ConstantTimeCompare([]byte(tokenProof), []byte(wantProof)) != 1 {
		clear(macKey)
		return EnrolledDevice{}, errors.New("obex: invalid pairing token proof")
	}
	delete(a.tickets, matched)
	dev := EnrolledDevice{
		ID:         deviceID,
		Name:       name,
		Alg:        DeviceAlgHS256,
		MACKeyB64:  base64.RawURLEncoding.EncodeToString(macKey),
		EnrolledAt: now,
	}
	clear(macKey)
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
	return a.issueChallenge(true)
}

func (a *DeviceAuth) IssueUnauthenticatedChallenge() (string, time.Time, error) {
	return a.issueChallenge(false)
}

func (a *DeviceAuth) issueChallenge(authenticated bool) (string, time.Time, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", time.Time{}, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(buf)
	now := time.Now().UTC()
	exp := now.Add(60 * time.Second)
	a.mu.Lock()
	unauthCount := 0
	for k, rec := range a.challenges {
		if now.After(rec.ExpiresAt) {
			delete(a.challenges, k)
			continue
		}
		if !rec.Authenticated {
			unauthCount++
		}
	}
	if !authenticated && unauthCount >= maxUnauthChallenges {
		var oldestKey string
		var oldestExp time.Time
		for k, rec := range a.challenges {
			if rec.Authenticated {
				continue
			}
			if oldestKey == "" || rec.ExpiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = rec.ExpiresAt
			}
		}
		if oldestKey != "" {
			delete(a.challenges, oldestKey)
		}
	}
	if len(a.challenges) >= maxActiveChallenges {
		var oldestUnauthKey, oldestAnyKey string
		var oldestUnauthExp, oldestAnyExp time.Time
		for k, rec := range a.challenges {
			if oldestAnyKey == "" || rec.ExpiresAt.Before(oldestAnyExp) {
				oldestAnyKey = k
				oldestAnyExp = rec.ExpiresAt
			}
			if !rec.Authenticated && (oldestUnauthKey == "" || rec.ExpiresAt.Before(oldestUnauthExp)) {
				oldestUnauthKey = k
				oldestUnauthExp = rec.ExpiresAt
			}
		}
		if oldestUnauthKey != "" {
			delete(a.challenges, oldestUnauthKey)
		} else if authenticated && oldestAnyKey != "" {
			delete(a.challenges, oldestAnyKey)
		} else {
			a.mu.Unlock()
			return "", time.Time{}, errors.New("obex: challenge capacity reached")
		}
	}
	a.challenges[nonce] = challengeRecord{ExpiresAt: exp, Authenticated: authenticated}
	a.mu.Unlock()
	return nonce, exp, nil
}

func (a *DeviceAuth) VerifySignedRequest(deviceID, nonce, method, path, action string, body []byte, macB64 string) (EnrolledDevice, error) {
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
	if dev.Alg != DeviceAlgHS256 {
		return EnrolledDevice{}, errors.New("obex: HS256 device auth required — re-pair device")
	}
	if err := verifyDeviceMAC(dev, CanonicalMACPayload(method, path, action, nonce, body), macB64); err != nil {
		return EnrolledDevice{}, err
	}
	return dev, nil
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
