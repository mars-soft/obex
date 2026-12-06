package connectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mars-soft/obex/pkg/keyring"
)

type KeyringFileConnector struct{}

var (
	keyringLocksMu sync.Mutex
	keyringLocks   = map[string]*sync.Mutex{}
)

func lockKeyringPath(path string) func() {
	clean := filepath.Clean(path)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	if realDir, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
		clean = filepath.Join(realDir, filepath.Base(clean))
	}
	keyringLocksMu.Lock()
	mu, ok := keyringLocks[clean]
	if !ok {
		mu = &sync.Mutex{}
		keyringLocks[clean] = mu
	}
	keyringLocksMu.Unlock()
	mu.Lock()

	var lockFile *os.File
	lockDir := filepath.Join(os.TempDir(), fmt.Sprintf("obex-krlock-%d", os.Getuid()))
	if err := os.MkdirAll(lockDir, 0o700); err == nil {
		_ = os.Chmod(lockDir, 0o700)
		sum := sha256.Sum256([]byte(clean))
		lfPath := filepath.Join(lockDir, hex.EncodeToString(sum[:])+".lock")
		if f, err := os.OpenFile(lfPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600); err == nil {
			if syscall.Flock(int(f.Fd()), syscall.LOCK_EX) == nil {
				lockFile = f
			} else {
				_ = f.Close()
			}
		}
	}
	return func() {
		if lockFile != nil {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
		}
		mu.Unlock()
	}
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("obex: refusing to operate on symlink keyring path %s", path)
	}
	return nil
}

func readKeyringFileSafe(path string) ([]byte, error) {
	if err := rejectSymlink(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 512*1024+1))
}

func (c *KeyringFileConnector) Name() string { return "keyring-file" }

func (c *KeyringFileConnector) Stage(_ context.Context, req SwapRequest) (PhaseResult, error) {
	path := req.Asset.Metadata["keyringFile"]
	if path == "" {
		return PhaseResult{}, fmt.Errorf("obex: asset %s missing metadata.keyringFile", req.Asset.ID)
	}
	unlock := lockKeyringPath(path)
	defer unlock()
	raw, err := readKeyringFileSafe(path)
	if err != nil {
		return PhaseResult{}, err
	}
	if req.Asset.Slot == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return PhaseResult{}, err
		}
		oldActive := kr.Active
		entry, err := keyring.GenerateAEADKey(req.TargetAlg)
		if err != nil {
			return PhaseResult{}, err
		}
		if req.DryRun {
			return PhaseResult{Detail: fmt.Sprintf("dry-run stage AEAD %s (%s) in %s", req.NewKeyID, req.TargetAlg, path)}, nil
		}
		origAllowed, _ := json.Marshal(kr.AllowedAlgs)
		kr.AllowedAlgs = ensureAlgAllowed(kr.AllowedAlgs, req.TargetAlg)
		if err := kr.Stage(req.NewKeyID, entry); err != nil {
			return PhaseResult{}, err
		}
		if err := writeJSONAtomic(path, kr); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{
			Detail:   fmt.Sprintf("staged AEAD key %s (%s) alongside %s", req.NewKeyID, req.TargetAlg, oldActive),
			Material: map[string]string{"oldActive": oldActive, "path": path, "kind": "aead", "origAllowedAlgs": string(origAllowed)},
		}, nil
	}

	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return PhaseResult{}, err
	}
	oldActive := kr.Active
	entry, err := keyring.GenerateSigningKey(req.TargetAlg)
	if err != nil {
		return PhaseResult{}, err
	}
	if req.DryRun {
		return PhaseResult{Detail: fmt.Sprintf("dry-run stage signing %s (%s) in %s", req.NewKeyID, req.TargetAlg, path)}, nil
	}
	origAllowed, _ := json.Marshal(kr.AllowedAlgs)
	kr.AllowedAlgs = ensureAlgAllowed(kr.AllowedAlgs, req.TargetAlg)
	if err := kr.Stage(req.NewKeyID, entry); err != nil {
		return PhaseResult{}, err
	}
	if err := writeJSONAtomic(path, kr); err != nil {
		return PhaseResult{}, err
	}
	return PhaseResult{
		Detail:   fmt.Sprintf("staged signing key %s (%s) alongside %s", req.NewKeyID, req.TargetAlg, oldActive),
		Material: map[string]string{"oldActive": oldActive, "path": path, "kind": "signing", "origAllowedAlgs": string(origAllowed)},
	}, nil
}

func (c *KeyringFileConnector) Promote(_ context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return PhaseResult{Detail: "dry-run promote " + req.NewKeyID}, nil
	}
	path := staged.Material["path"]
	unlock := lockKeyringPath(path)
	defer unlock()
	raw, err := readKeyringFileSafe(path)
	if err != nil {
		return PhaseResult{}, err
	}
	if staged.Material["kind"] == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return PhaseResult{}, err
		}
		if err := kr.Promote(req.NewKeyID); err != nil {
			return PhaseResult{}, err
		}
		return PhaseResult{Detail: "promoted AEAD active key to " + req.NewKeyID}, writeJSONAtomic(path, kr)
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return PhaseResult{}, err
	}
	if err := kr.Promote(req.NewKeyID); err != nil {
		return PhaseResult{}, err
	}
	return PhaseResult{Detail: "promoted signing active key to " + req.NewKeyID}, writeJSONAtomic(path, kr)
}

func (c *KeyringFileConnector) Verify(_ context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun {
		return nil
	}
	path := staged.Material["path"]
	unlock := lockKeyringPath(path)
	defer unlock()
	raw, err := readKeyringFileSafe(path)
	if err != nil {
		return err
	}
	if staged.Material["kind"] == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return err
		}
		if _, ok := kr.Keys[req.NewKeyID]; !ok {
			return fmt.Errorf("obex: staged aead key %s missing", req.NewKeyID)
		}
		probe := *kr
		probe.Active = req.NewKeyID
		env, err := probe.Seal([]byte("obex-canary"), []byte(req.Asset.ID))
		if err != nil {
			return err
		}
		pt, kid, err := probe.Open(env, []byte(req.Asset.ID))
		if err != nil || string(pt) != "obex-canary" || kid != req.NewKeyID {
			return fmt.Errorf("obex: aead canary failed")
		}
		return nil
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return err
	}
	if _, ok := kr.Keys[req.NewKeyID]; !ok {
		return fmt.Errorf("obex: staged signing key %s missing", req.NewKeyID)
	}
	probe := *kr
	probe.Active = req.NewKeyID
	tok, err := probe.Sign([]byte("obex-canary"))
	if err != nil {
		return err
	}
	pt, kid, _, err := probe.Verify(tok)
	if err != nil || string(pt) != "obex-canary" || kid != req.NewKeyID {
		return fmt.Errorf("obex: signing canary failed")
	}
	return nil
}

func (c *KeyringFileConnector) Retire(_ context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	if req.DryRun {
		return dryRunKeyringRetire(req), nil
	}
	path := staged.Material["path"]
	oldActive := staged.Material["oldActive"]
	unlock := lockKeyringPath(path)
	defer unlock()
	raw, err := readKeyringFileSafe(path)
	if err != nil {
		return PhaseResult{}, err
	}
	now := time.Now().UTC()
	if staged.Material["kind"] == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return PhaseResult{}, err
		}
		pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, true)
		detail, mode, err := applyAEADRetire(kr, oldActive, pol, grace, req, now)
		if err != nil {
			return PhaseResult{}, err
		}
		if err := writeJSONAtomic(path, kr); err != nil {
			return PhaseResult{}, err
		}
		cnt, earliest := kr.RetiringSummary()
		return PhaseResult{
			Detail: detail,
			Material: map[string]string{
				"retireMode":    mode,
				"retiringCount": fmt.Sprintf("%d", cnt),
				"retireAfter":   earliest,
				"activeKid":     kr.Active,
			},
		}, nil
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return PhaseResult{}, err
	}
	pol, grace := keyring.EffectivePolicy(kr.RetirePolicy, kr.GraceSeconds, false)
	detail, mode, err := applySigningRetire(kr, oldActive, pol, grace, req, now)
	if err != nil {
		return PhaseResult{}, err
	}
	if err := writeJSONAtomic(path, kr); err != nil {
		return PhaseResult{}, err
	}
	cnt, earliest := kr.RetiringSummary()
	return PhaseResult{
		Detail: detail,
		Material: map[string]string{
			"retireMode":    mode,
			"retiringCount": fmt.Sprintf("%d", cnt),
			"retireAfter":   earliest,
			"activeKid":     kr.Active,
		},
	}, nil
}

func (c *KeyringFileConnector) Rollback(_ context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun || staged.Material == nil {
		return nil
	}
	path := staged.Material["path"]
	oldActive := staged.Material["oldActive"]
	unlock := lockKeyringPath(path)
	defer unlock()
	raw, err := readKeyringFileSafe(path)
	if err != nil {
		return err
	}
	if staged.Material["kind"] == "aead" {
		kr, err := keyring.ParseAEADKeyring(raw)
		if err != nil {
			return err
		}
		_ = kr.Promote(oldActive)
		_ = kr.Retire(req.NewKeyID)
		if orig := staged.Material["origAllowedAlgs"]; orig != "" {
			var restored []string
			if err := json.Unmarshal([]byte(orig), &restored); err == nil {
				kr.AllowedAlgs = restored
			}
		}
		return writeJSONAtomic(path, kr)
	}
	kr, err := keyring.ParseSigningKeyring(raw)
	if err != nil {
		return err
	}
	_ = kr.Promote(oldActive)
	_ = kr.Retire(req.NewKeyID)
	if orig := staged.Material["origAllowedAlgs"]; orig != "" {
		var restored []string
		if err := json.Unmarshal([]byte(orig), &restored); err == nil {
			kr.AllowedAlgs = restored
		}
	}
	return writeJSONAtomic(path, kr)
}

func ensureAlgAllowed(allowed []string, target string) []string {
	if len(allowed) == 0 || strings.TrimSpace(target) == "" {
		return allowed
	}
	for _, a := range allowed {
		if a == target {
			return allowed
		}
	}
	return append(allowed, target)
}

func writeJSONAtomic(path string, v any) error {
	if err := rejectSymlink(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".obex-keyring-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}
