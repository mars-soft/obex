package inventory

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Store struct {
	mu      sync.Mutex
	dir     string
	hmacKey []byte
}

type auditHeadCheckpoint struct {
	Seq       int64  `json:"seq"`
	EntryHash string `json:"entryHash"`
	MAC       string `json:"mac"`
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0o700)
	s := &Store{dir: dir}
	if err := s.loadOrCreateLedgerKey(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Dir() string { return s.dir }

func (s *Store) loadOrCreateLedgerKey() error {
	keyPath := filepath.Join(s.dir, "ledger-hmac.key")
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		_ = os.Chmod(keyPath, 0o600)
		trimmed := strings.TrimSpace(string(raw))
		anchored := strings.HasPrefix(trimmed, "v2:")
		b64 := strings.TrimPrefix(trimmed, "v2:")
		key, err := base64.RawURLEncoding.DecodeString(b64)
		if err != nil || len(key) != 32 {
			return errors.New("obex: corrupted ledger hmac key")
		}
		s.hmacKey = key
		if !anchored {
			if err := s.bootstrapHeadFromV1Locked(b64); err != nil {
				return err
			}
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	legacyKeyPath := filepath.Join(s.dir, "ledger-ed25519.key")
	if _, statErr := os.Stat(legacyKeyPath); statErr == nil {
		auditPath := filepath.Join(s.dir, "audit.jsonl")
		if _, aErr := os.Stat(auditPath); aErr == nil {
			if err := os.Rename(auditPath, filepath.Join(s.dir, "audit.ed25519.legacy.jsonl")); err != nil {
				return fmt.Errorf("obex: archive legacy ed25519 audit ledger: %w", err)
			}
		}
		if err := os.Remove(legacyKeyPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("obex: remove legacy ed25519 ledger key: %w", err)
		}
		_ = os.Remove(filepath.Join(s.dir, "ledger-head.json"))
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	s.hmacKey = key
	if _, statErr := os.Stat(filepath.Join(s.dir, "audit.jsonl")); os.IsNotExist(statErr) {
		if err := s.writeHeadCheckpointLocked(0, "genesis"); err != nil {
			return err
		}
	}
	enc := "v2:" + base64.RawURLEncoding.EncodeToString(key) + "\n"
	return os.WriteFile(keyPath, []byte(enc), 0o600)
}

func (s *Store) bootstrapHeadFromV1Locked(b64Key string) error {
	entries, err := s.readAuditLocked()
	if err != nil {
		return err
	}
	if err := s.verifyEntriesLocked(entries); err != nil {
		return err
	}
	var seq int64
	hash := "genesis"
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		seq = last.Seq
		hash = last.EntryHash
	}
	if err := s.writeHeadCheckpointLocked(seq, hash); err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "ledger-hmac.key.tmp")
	dst := filepath.Join(s.dir, "ledger-hmac.key")
	if err := os.WriteFile(tmp, []byte("v2:"+b64Key+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func (s *Store) SaveSnapshot(assets []Asset) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.loadSnapshotLocked()
	if err != nil {
		return err
	}
	return s.saveSnapshotLocked(assets, prev.RotationHistory)
}

func (s *Store) saveSnapshotLocked(assets []Asset, history map[string]time.Time) error {
	sorted := append([]Asset(nil), assets...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	if len(history) == 0 {
		history = nil
	}
	snap := Snapshot{UpdatedAt: time.Now().UTC(), Assets: sorted, RotationHistory: history}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "inventory.json.tmp")
	dst := filepath.Join(s.dir, "inventory.json")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func (s *Store) LoadSnapshot() (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadSnapshotLocked()
}

func (s *Store) loadSnapshotLocked() (Snapshot, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, "inventory.json"))
	if os.IsNotExist(err) {
		return Snapshot{Assets: []Asset{}}, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return Snapshot{}, err
	}
	if snap.Assets == nil {
		snap.Assets = []Asset{}
	}
	return snap, nil
}

func buildRotationHistory(prev Snapshot) map[string]time.Time {
	history := make(map[string]time.Time, len(prev.RotationHistory)+len(prev.Assets))
	for id, ts := range prev.RotationHistory {
		history[id] = ts
	}
	for _, a := range prev.Assets {
		if a.LastRotatedAt != nil {
			history[a.ID] = *a.LastRotatedAt
		}
	}
	return history
}

func (s *Store) UpsertAssets(incoming []Asset) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snap, err := s.loadSnapshotLocked()
	if err != nil {
		return Snapshot{}, err
	}
	history := buildRotationHistory(snap)
	byID := make(map[string]Asset, len(snap.Assets)+len(incoming))
	for _, a := range snap.Assets {
		byID[a.ID] = a
	}
	for _, a := range incoming {
		if a.LastRotatedAt != nil {
			history[a.ID] = *a.LastRotatedAt
		} else if ts, ok := history[a.ID]; ok {
			t := ts
			a.LastRotatedAt = &t
		}
		byID[a.ID] = a
	}
	merged := make([]Asset, 0, len(byID))
	for _, a := range byID {
		merged = append(merged, a)
	}
	if err := s.saveSnapshotLocked(merged, history); err != nil {
		return Snapshot{}, err
	}
	return s.loadSnapshotLocked()
}

func (s *Store) ReplaceAll(incoming []Asset) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snap, err := s.loadSnapshotLocked()
	if err != nil {
		return Snapshot{}, err
	}
	history := buildRotationHistory(snap)
	dedup := make(map[string]Asset, len(incoming))
	for _, a := range incoming {
		if a.LastRotatedAt != nil {
			history[a.ID] = *a.LastRotatedAt
		} else if ts, ok := history[a.ID]; ok {
			t := ts
			a.LastRotatedAt = &t
		}
		dedup[a.ID] = a
	}
	next := make([]Asset, 0, len(dedup))
	for _, a := range dedup {
		next = append(next, a)
	}
	if err := s.saveSnapshotLocked(next, history); err != nil {
		return Snapshot{}, err
	}
	return s.loadSnapshotLocked()
}

func (s *Store) AppendAudit(entry AuditEntry) (AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := s.readAuditLocked()
	if err != nil {
		return AuditEntry{}, err
	}
	prevHash := "genesis"
	var seq int64 = 1
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		prevHash = last.EntryHash
		seq = last.Seq + 1
	}
	entry.Seq = seq
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	entry.PrevHash = prevHash
	entry.EntryHash = ""
	entry.Signature = ""

	canonical, err := json.Marshal(entry)
	if err != nil {
		return AuditEntry{}, err
	}
	sum := sha256.Sum256(canonical)
	entry.EntryHash = hex.EncodeToString(sum[:])
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write(sum[:])
	entry.Signature = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	line, err := json.Marshal(entry)
	if err != nil {
		return AuditEntry{}, err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, "audit.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return AuditEntry{}, err
	}
	_ = f.Chmod(0o600)
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return AuditEntry{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return AuditEntry{}, err
	}
	if err := f.Close(); err != nil {
		return AuditEntry{}, err
	}
	if err := s.writeHeadCheckpointLocked(entry.Seq, entry.EntryHash); err != nil {
		return AuditEntry{}, err
	}
	return entry, nil
}

func (s *Store) computeHeadMAC(seq int64, entryHash string) []byte {
	mac := hmac.New(sha256.New, s.hmacKey)
	fmt.Fprintf(mac, "obex-audit-head-v1:%d:%s", seq, entryHash)
	return mac.Sum(nil)
}

func (s *Store) writeHeadCheckpointLocked(seq int64, entryHash string) error {
	cp := auditHeadCheckpoint{
		Seq:       seq,
		EntryHash: entryHash,
		MAC:       base64.RawURLEncoding.EncodeToString(s.computeHeadMAC(seq, entryHash)),
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "ledger-head.json.tmp")
	dst := filepath.Join(s.dir, "ledger-head.json")
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func (s *Store) ReadAudit(limit int) ([]AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.readAuditLocked()
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(entries) > limit {
		return entries[len(entries)-limit:], nil
	}
	return entries, nil
}

func (s *Store) verifyEntriesLocked(entries []AuditEntry) error {
	expectedPrev := "genesis"
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return fmt.Errorf("obex: audit sequence break at %d", i)
		}
		if e.PrevHash != expectedPrev {
			return fmt.Errorf("obex: audit chain hash mismatch at seq %d", e.Seq)
		}
		sig, err := base64.RawURLEncoding.DecodeString(e.Signature)
		if err != nil {
			return fmt.Errorf("obex: bad signature encoding at seq %d", e.Seq)
		}
		check := e
		check.EntryHash = ""
		check.Signature = ""
		canonical, err := json.Marshal(check)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(canonical)
		if hex.EncodeToString(sum[:]) != e.EntryHash {
			return fmt.Errorf("obex: entry hash tampered at seq %d", e.Seq)
		}
		mac := hmac.New(sha256.New, s.hmacKey)
		mac.Write(sum[:])
		if !hmac.Equal(mac.Sum(nil), sig) {
			return fmt.Errorf("obex: invalid signature at seq %d", e.Seq)
		}
		expectedPrev = e.EntryHash
	}
	return nil
}

func (s *Store) VerifyAuditChain() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.readAuditLocked()
	if err != nil {
		return err
	}
	if err := s.verifyEntriesLocked(entries); err != nil {
		return err
	}
	headPath := filepath.Join(s.dir, "ledger-head.json")
	headRaw, err := os.ReadFile(headPath)
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("obex: audit head checkpoint missing")
		}
		return err
	}
	var cp auditHeadCheckpoint
	if err := json.Unmarshal(headRaw, &cp); err != nil || cp.Seq < 0 || cp.EntryHash == "" {
		return errors.New("obex: corrupted audit head checkpoint")
	}
	gotMAC, err := base64.RawURLEncoding.DecodeString(cp.MAC)
	if err != nil || !hmac.Equal(s.computeHeadMAC(cp.Seq, cp.EntryHash), gotMAC) {
		return errors.New("obex: audit head checkpoint signature invalid")
	}
	if cp.Seq == 0 {
		if cp.EntryHash != "genesis" {
			return errors.New("obex: invalid genesis audit head checkpoint")
		}
		if len(entries) > 0 {
			last := entries[len(entries)-1]
			_ = s.writeHeadCheckpointLocked(last.Seq, last.EntryHash)
		}
		return nil
	}
	if int64(len(entries)) < cp.Seq {
		return fmt.Errorf("obex: audit ledger truncated or missing (got %d entries, expected >= %d)", len(entries), cp.Seq)
	}
	atCP := entries[cp.Seq-1]
	if atCP.Seq != cp.Seq || atCP.EntryHash != cp.EntryHash {
		return fmt.Errorf("obex: audit ledger diverged from checkpoint at seq %d", cp.Seq)
	}
	if int64(len(entries)) > cp.Seq {
		last := entries[len(entries)-1]
		_ = s.writeHeadCheckpointLocked(last.Seq, last.EntryHash)
	}
	return nil
}

func (s *Store) readAuditLocked() ([]AuditEntry, error) {
	p := filepath.Join(s.dir, "audit.jsonl")
	f, err := os.Open(p)
	if os.IsNotExist(err) {
		return []AuditEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := []AuditEntry{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
