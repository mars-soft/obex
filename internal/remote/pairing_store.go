package remote

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	pairingTicketsFile = "pairing-tickets.json"
	pairingTicketsLock = "pairing-tickets.lock"
	maxStoredTickets   = 16
	maxTicketFileBytes = 64 * 1024
)

type storedPairingTicket struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (a *DeviceAuth) lockTicketFile() (func(), error) {
	if a.stateDir == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(a.stateDir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(a.stateDir, pairingTicketsLock)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func (a *DeviceAuth) readStoredTicketsLocked(now time.Time) ([]storedPairingTicket, bool, error) {
	if a.stateDir == "" {
		return nil, false, nil
	}
	path := filepath.Join(a.stateDir, pairingTicketsFile)
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("obex: refusing symlink pairing tickets file %s", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxTicketFileBytes+1))
	_ = f.Close()
	if readErr != nil {
		return nil, false, readErr
	}
	if len(raw) > maxTicketFileBytes {
		return nil, false, errors.New("obex: pairing tickets file exceeds maximum size")
	}
	var all []storedPairingTicket
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, false, err
	}
	live := make([]storedPairingTicket, 0, len(all))
	pruned := false
	for _, t := range all {
		if t.Token == "" || now.After(t.ExpiresAt) {
			pruned = true
			continue
		}
		live = append(live, t)
	}
	return live, pruned, nil
}

func (a *DeviceAuth) writeStoredTicketsLocked(tickets []storedPairingTicket) error {
	if a.stateDir == "" {
		return nil
	}
	path := filepath.Join(a.stateDir, pairingTicketsFile)
	if len(tickets) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if len(tickets) > maxStoredTickets {
		tickets = tickets[len(tickets)-maxStoredTickets:]
	}
	raw, err := json.Marshal(tickets)
	if err != nil {
		return err
	}
	return writeFileAtomic0600(a.stateDir, pairingTicketsFile, raw)
}

func writeFileAtomic0600(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	dst := filepath.Join(dir, name)
	if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(tmpName)
		return fmt.Errorf("obex: refusing to overwrite symlink %s", dst)
	}
	return os.Rename(tmpName, dst)
}

func (a *DeviceAuth) pruneStoredTickets() {
	unlock, err := a.lockTicketFile()
	if err != nil {
		return
	}
	defer unlock()
	now := time.Now().UTC()
	live, pruned, err := a.readStoredTicketsLocked(now)
	if err != nil {
		return
	}
	if pruned {
		_ = a.writeStoredTicketsLocked(live)
	}
}

func (a *DeviceAuth) CreateCLIPairingURI(hostAddr, spkiPin string, ttl time.Duration) (string, string, error) {
	if ttl <= 0 || ttl > 15*time.Minute {
		ttl = 5 * time.Minute
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	clear(buf)
	now := time.Now().UTC()
	exp := now.Add(ttl)

	unlock, err := a.lockTicketFile()
	if err != nil {
		return "", "", err
	}
	defer unlock()

	live, _, err := a.readStoredTicketsLocked(now)
	if err != nil {
		live = nil
	}
	live = append(live, storedPairingTicket{Token: token, ExpiresAt: exp})
	if err := a.writeStoredTicketsLocked(live); err != nil {
		return "", "", err
	}

	q := url.Values{}
	q.Set("host", hostAddr)
	q.Set("pin", "sha256:"+spkiPin)
	q.Set("token", token)
	return "obex://pair?" + q.Encode(), token, nil
}

func (a *DeviceAuth) consumeStoredTicketLocked(wantID, deviceID, tokenProof, tlsEkmHex string, now time.Time) ([]byte, error) {
	unlock, err := a.lockTicketFile()
	if err != nil {
		return nil, errors.New("obex: invalid or expired pairing token")
	}
	defer unlock()

	live, pruned, err := a.readStoredTicketsLocked(now)
	if err != nil {
		return nil, errors.New("obex: invalid or expired pairing token")
	}
	matchIdx := -1
	for i, t := range live {
		if subtle.ConstantTimeCompare([]byte(ComputePairingTokenID(t.Token)), []byte(wantID)) == 1 {
			matchIdx = i
		}
	}
	if matchIdx < 0 {
		if pruned {
			_ = a.writeStoredTicketsLocked(live)
		}
		return nil, errors.New("obex: invalid or expired pairing token")
	}
	macKey := DeriveDeviceMACKey(live[matchIdx].Token, deviceID)
	wantProof := ComputePairingProof(macKey, deviceID, DeviceAlgHS256, "", tlsEkmHex)
	if subtle.ConstantTimeCompare([]byte(tokenProof), []byte(wantProof)) != 1 {
		clear(macKey)
		if pruned {
			_ = a.writeStoredTicketsLocked(live)
		}
		return nil, errors.New("obex: invalid pairing token proof")
	}
	remaining := make([]storedPairingTicket, 0, len(live)-1)
	remaining = append(remaining, live[:matchIdx]...)
	remaining = append(remaining, live[matchIdx+1:]...)
	if err := a.writeStoredTicketsLocked(remaining); err != nil {
		clear(macKey)
		return nil, err
	}
	return macKey, nil
}
