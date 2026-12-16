package connectors

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/mars-soft/obex/internal/inventory"
)

const (
	dopplerFormatKeyringJSON   = "keyring-json"
	dopplerFormatDualKey       = "dual-key"
	dopplerFormatVersionedQuad = "versioned-quad"
)

type dopplerBackend interface {
	LookPath() error
	Get(ctx context.Context, project, cfg, name string) (string, error)
	Set(ctx context.Context, project, cfg, name, val string) error
	Delete(ctx context.Context, project, cfg, name string) error
}

type execDopplerBackend struct{}

func (execDopplerBackend) LookPath() error {
	if _, err := exec.LookPath("doppler"); err != nil {
		return fmt.Errorf("obex: doppler cli not found")
	}
	return nil
}

func (execDopplerBackend) Get(ctx context.Context, project, cfg, name string) (string, error) {
	if !validDopplerIdent(project) || !validDopplerIdent(cfg) || !validDopplerIdent(name) {
		return "", fmt.Errorf("obex: invalid doppler identifier")
	}
	out, err := exec.CommandContext(ctx, "doppler", "secrets", "get", name, "--project", project, "--config", cfg, "--plain").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func (execDopplerBackend) Set(ctx context.Context, project, cfg, name, val string) error {
	if !validDopplerIdent(project) || !validDopplerIdent(cfg) || !validDopplerIdent(name) {
		return fmt.Errorf("obex: invalid doppler identifier")
	}
	cmd := exec.CommandContext(ctx, "doppler", "secrets", "set", name, "--project", project, "--config", cfg, "--silent")
	cmd.Stdin = strings.NewReader(val)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("obex: doppler set %s failed: %s", name, strings.TrimSpace(string(out)))
	}
	return nil
}

func (execDopplerBackend) Delete(ctx context.Context, project, cfg, name string) error {
	if !validDopplerIdent(project) || !validDopplerIdent(cfg) || !validDopplerIdent(name) {
		return fmt.Errorf("obex: invalid doppler identifier")
	}
	cmd := exec.CommandContext(ctx, "doppler", "secrets", "delete", name, "--project", project, "--config", cfg, "--yes")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("obex: doppler delete %s failed: %s", name, strings.TrimSpace(string(out)))
	}
	return nil
}

var dopplerCLI dopplerBackend = execDopplerBackend{}

func validDopplerIdent(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func dopplerMode(asset inventory.Asset) string {
	meta := asset.Metadata
	switch meta["dopplerFormat"] {
	case dopplerFormatVersionedQuad, dopplerFormatDualKey, dopplerFormatKeyringJSON:
		return meta["dopplerFormat"]
	}
	if meta["previousEnv"] != "" && meta["versionEnv"] != "" && meta["previousVersionEnv"] != "" {
		return dopplerFormatVersionedQuad
	}
	if meta["previousEnv"] != "" || asset.Slot == "mac" {
		return dopplerFormatDualKey
	}
	return dopplerFormatKeyringJSON
}

func dopplerPrevEnv(asset inventory.Asset, secretName string) string {
	if prev := strings.TrimSpace(asset.Metadata["previousEnv"]); prev != "" {
		return prev
	}
	return secretName + "_PREVIOUS"
}

func dopplerRetireMode(slot string) string {
	if slot == "aead" {
		return "reencrypt"
	}
	return "ttl"
}

func secretDigestHex(val string) string {
	sum := sha256.Sum256([]byte(val))
	return hex.EncodeToString(sum[:])
}

func generateDopplerSecretMatching(current, slot string, meta map[string]string) (string, error) {
	cur := strings.TrimSpace(current)
	if len(cur) == 64 {
		if _, err := hex.DecodeString(cur); err == nil {
			return randomHexBytes(32)
		}
	}
	if len(cur) == 44 && strings.HasSuffix(cur, "=") {
		if dec, err := base64.StdEncoding.DecodeString(cur); err == nil && len(dec) == 32 {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return "", err
			}
			return base64.StdEncoding.EncodeToString(buf), nil
		}
	}
	if len(cur) == 43 {
		if dec, err := base64.RawURLEncoding.DecodeString(cur); err == nil && len(dec) == 32 {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return "", err
			}
			return base64.RawURLEncoding.EncodeToString(buf), nil
		}
	}
	if slot == "aead" {
		if len(cur) >= 64 && len(cur)%2 == 0 {
			if _, err := hex.DecodeString(cur); err == nil {
				n := len(cur) / 2
				if n <= 256 {
					return randomHexBytes(n)
				}
			}
		}
		return "", &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: refusing to rotate AEAD secret with unrecognized encoding (expected 64-char hex, 44-char base64, or 43-char base64url)"),
		}
	}
	numBytes := 32
	if raw := strings.TrimSpace(meta["minSecretLen"]); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 64 {
			if n > 512 {
				n = 512
			}
			numBytes = (n + 1) / 2
		}
	}
	return randomHexBytes(numBytes)
}

func randomHexBytes(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func generateDopplerVersionTag(current string, meta map[string]string) (string, error) {
	cur := strings.TrimSpace(current)
	maxLen := 0
	if raw := strings.TrimSpace(meta["versionMaxLen"]); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			maxLen = n
		}
	}
	if cur != "" {
		if n, err := strconv.ParseUint(cur, 10, 64); err == nil {
			next := strconv.FormatUint(n+1, 10)
			if maxLen > 0 && len(next) > maxLen {
				return "", &ConnectorError{
					Kind:      ErrPermanent,
					Connector: "doppler",
					Err:       fmt.Errorf("obex: incremented version %q exceeds versionMaxLen=%d", next, maxLen),
				}
			}
			return next, nil
		}
		if strings.HasPrefix(cur, "v") && len(cur) > 1 {
			if n, err := strconv.ParseUint(cur[1:], 10, 64); err == nil {
				next := fmt.Sprintf("v%d", n+1)
				if maxLen > 0 && len(next) > maxLen {
					return "", &ConnectorError{
						Kind:      ErrPermanent,
						Connector: "doppler",
						Err:       fmt.Errorf("obex: incremented version %q exceeds versionMaxLen=%d", next, maxLen),
					}
				}
				return next, nil
			}
		}
	}
	const prefix = "v-"
	hexLen := 8
	if maxLen > 0 {
		if maxLen < len(prefix)+2 {
			return "", &ConnectorError{
				Kind:      ErrPermanent,
				Connector: "doppler",
				Err:       fmt.Errorf("obex: versionMaxLen=%d is too small for a collision-safe version tag", maxLen),
			}
		}
		if avail := maxLen - len(prefix); avail < hexLen {
			hexLen = avail
		}
	}
	numBytes := (hexLen + 1) / 2
	for range 8 {
		buf := make([]byte, numBytes)
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		tag := prefix + hex.EncodeToString(buf)[:hexLen]
		if tag != cur {
			return tag, nil
		}
	}
	return "", fmt.Errorf("obex: failed generating distinct Doppler key version tag")
}

func checkAEADPreviousEmpty(ctx context.Context, req SwapRequest, project, cfg, prevName, prevVerName string) error {
	if req.Asset.Slot != "aead" || req.Immediate {
		return nil
	}
	prevVal, err := dopplerCLI.Get(ctx, project, cfg, prevName)
	if err != nil {
		return &ConnectorError{
			Kind:      ErrTransient,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: failed checking previous AEAD key slot %s before rotation: %w", prevName, err),
		}
	}
	if prevVal != "" {
		return &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: previous AEAD key slot %s is still populated; finish DB re-encryption and run 'obex retire -confirm-reencrypted' before rotating again (or use -immediate for breach revocation)", prevName),
		}
	}
	if prevVerName != "" {
		prevVer, err := dopplerCLI.Get(ctx, project, cfg, prevVerName)
		if err != nil {
			return &ConnectorError{
				Kind:      ErrTransient,
				Connector: "doppler",
				Err:       fmt.Errorf("obex: failed checking previous AEAD version slot %s before rotation: %w", prevVerName, err),
			}
		}
		if prevVer != "" {
			return &ConnectorError{
				Kind:      ErrPermanent,
				Connector: "doppler",
				Err:       fmt.Errorf("obex: previous AEAD version slot %s is still populated; finish DB re-encryption and run 'obex retire -confirm-reencrypted' before rotating again (or use -immediate for breach revocation)", prevVerName),
			}
		}
	}
	return nil
}

func stageDopplerVersionedQuad(ctx context.Context, req SwapRequest, project, cfg, secretName string) (PhaseResult, error) {
	prevName := dopplerPrevEnv(req.Asset, secretName)
	verName := strings.TrimSpace(req.Asset.Metadata["versionEnv"])
	prevVerName := strings.TrimSpace(req.Asset.Metadata["previousVersionEnv"])
	if !validDopplerIdent(prevName) || !validDopplerIdent(verName) || !validDopplerIdent(prevVerName) {
		return PhaseResult{}, &ConnectorError{
			Kind:      ErrPermanent,
			Connector: "doppler",
			Err:       fmt.Errorf("obex: doppler versioned-quad requires valid previousEnv, versionEnv, and previousVersionEnv metadata"),
		}
	}
	if req.DryRun {
		return PhaseResult{
			Detail: fmt.Sprintf("dry-run stage versioned quad (%s, %s) in Doppler %s/%s", secretName, verName, project, cfg),
			Material: map[string]string{
				"mode":          dopplerFormatVersionedQuad,
				"project":       project,
				"config":        cfg,
				"secret":        secretName,
				"prevSecret":    prevName,
				"verSecret":     verName,
				"prevVerSecret": prevVerName,
			},
		}, nil
	}
	if err := checkAEADPreviousEmpty(ctx, req, project, cfg, prevName, prevVerName); err != nil {
		return PhaseResult{}, err
	}
	curSecret, err := dopplerCLI.Get(ctx, project, cfg, secretName)
	if err != nil || curSecret == "" {
		return PhaseResult{}, fmt.Errorf("obex: failed reading current Doppler secret %s/%s %s: %w", project, cfg, secretName, err)
	}
	if err := validateSymmetricDopplerValue(secretName, curSecret); err != nil {
		return PhaseResult{}, err
	}
	curVer, err := dopplerCLI.Get(ctx, project, cfg, verName)
	if err != nil || curVer == "" {
		return PhaseResult{}, fmt.Errorf("obex: failed reading current Doppler version %s/%s %s: %w", project, cfg, verName, err)
	}
	newSecret, err := generateDopplerSecretMatching(curSecret, req.Asset.Slot, req.Asset.Metadata)
	if err != nil {
		return PhaseResult{}, err
	}
	newVer, err := generateDopplerVersionTag(curVer, req.Asset.Metadata)
	if err != nil {
		return PhaseResult{}, err
	}
	nextSecret := secretName + "_NEXT"
	nextVer := verName + "_NEXT"
	if err := dopplerCLI.Set(ctx, project, cfg, nextSecret, newSecret); err != nil {
		return PhaseResult{}, err
	}
	if err := dopplerCLI.Set(ctx, project, cfg, nextVer, newVer); err != nil {
		_ = dopplerCLI.Delete(ctx, project, cfg, nextSecret)
		return PhaseResult{}, err
	}
	return PhaseResult{
		Detail: fmt.Sprintf("staged %s and %s (%s) in Doppler %s/%s", nextSecret, nextVer, newVer, project, cfg),
		Material: map[string]string{
			"mode":          dopplerFormatVersionedQuad,
			"project":       project,
			"config":        cfg,
			"secret":        secretName,
			"prevSecret":    prevName,
			"verSecret":     verName,
			"prevVerSecret": prevVerName,
			"nextSecret":    nextSecret,
			"nextVerSecret": nextVer,
			"oldVersion":    curVer,
			"newVersion":    newVer,
			"stagedHash":    secretDigestHex(newSecret),
		},
	}, nil
}

func promoteDopplerVersionedQuad(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	m := staged.Material
	project, cfg := m["project"], m["config"]
	secret, prevSecret := m["secret"], m["prevSecret"]
	verSecret, prevVerSecret := m["verSecret"], m["prevVerSecret"]
	nextSecret, nextVerSecret := m["nextSecret"], m["nextVerSecret"]

	newSecret, err := dopplerCLI.Get(ctx, project, cfg, nextSecret)
	if err != nil || newSecret == "" {
		return PhaseResult{}, fmt.Errorf("obex: missing staged Doppler secret %s: %w", nextSecret, err)
	}
	newVer, err := dopplerCLI.Get(ctx, project, cfg, nextVerSecret)
	if err != nil || newVer == "" {
		return PhaseResult{}, fmt.Errorf("obex: missing staged Doppler version %s: %w", nextVerSecret, err)
	}
	if !req.Immediate {
		curSecret, err := dopplerCLI.Get(ctx, project, cfg, secret)
		if err != nil || curSecret == "" {
			return PhaseResult{}, fmt.Errorf("obex: failed reading current Doppler secret %s before promote: %w", secret, err)
		}
		curVer, err := dopplerCLI.Get(ctx, project, cfg, verSecret)
		if err != nil || curVer == "" {
			return PhaseResult{}, fmt.Errorf("obex: failed reading current Doppler version %s before promote: %w", verSecret, err)
		}
		if err := dopplerCLI.Set(ctx, project, cfg, prevSecret, curSecret); err != nil {
			return PhaseResult{}, err
		}
		if err := dopplerCLI.Set(ctx, project, cfg, prevVerSecret, curVer); err != nil {
			return PhaseResult{}, err
		}
		m["preservedPrev"] = "1"
	}
	if err := dopplerCLI.Set(ctx, project, cfg, secret, newSecret); err != nil {
		return PhaseResult{}, err
	}
	m["promoted"] = "1"
	if err := dopplerCLI.Set(ctx, project, cfg, verSecret, newVer); err != nil {
		return PhaseResult{}, err
	}
	return PhaseResult{Detail: fmt.Sprintf("promoted Doppler versioned quad %s (%s=%s)", secret, verSecret, newVer)}, nil
}

func verifyDopplerVersionedQuad(ctx context.Context, staged PhaseResult) error {
	m := staged.Material
	project, cfg := m["project"], m["config"]
	if m["promoted"] != "1" {
		val, err := dopplerCLI.Get(ctx, project, cfg, m["nextSecret"])
		if err != nil || val == "" {
			return fmt.Errorf("obex: doppler stage verify failed for %s: %w", m["nextSecret"], err)
		}
		if wantHash := m["stagedHash"]; wantHash != "" && secretDigestHex(val) != wantHash {
			return fmt.Errorf("obex: doppler stage verify hash mismatch on %s", m["nextSecret"])
		}
		ver, err := dopplerCLI.Get(ctx, project, cfg, m["nextVerSecret"])
		if err != nil || ver == "" {
			return fmt.Errorf("obex: doppler stage verify failed for %s: %w", m["nextVerSecret"], err)
		}
		if want := m["newVersion"]; want != "" && ver != want {
			return fmt.Errorf("obex: doppler stage verify version mismatch on %s: got %q want %q", m["nextVerSecret"], ver, want)
		}
		return nil
	}
	val, err := dopplerCLI.Get(ctx, project, cfg, m["secret"])
	if err != nil || val == "" {
		return fmt.Errorf("obex: doppler verify failed for %s: %w", m["secret"], err)
	}
	if wantHash := m["stagedHash"]; wantHash != "" && secretDigestHex(val) != wantHash {
		return fmt.Errorf("obex: doppler verify hash mismatch on %s", m["secret"])
	}
	ver, err := dopplerCLI.Get(ctx, project, cfg, m["verSecret"])
	if err != nil || ver == "" {
		return fmt.Errorf("obex: doppler verify failed for %s: %w", m["verSecret"], err)
	}
	if want := m["newVersion"]; want != "" && ver != want {
		return fmt.Errorf("obex: doppler verify version mismatch on %s: got %q want %q", m["verSecret"], ver, want)
	}
	return nil
}

func retireDopplerVersionedQuad(ctx context.Context, req SwapRequest, staged PhaseResult) (PhaseResult, error) {
	m := staged.Material
	project, cfg := m["project"], m["config"]
	_ = dopplerCLI.Delete(ctx, project, cfg, m["nextSecret"])
	_ = dopplerCLI.Delete(ctx, project, cfg, m["nextVerSecret"])
	if req.Immediate {
		for _, name := range []string{m["prevSecret"], m["prevVerSecret"]} {
			if name == "" {
				continue
			}
			if err := dopplerCLI.Set(ctx, project, cfg, name, ""); err != nil {
				return PhaseResult{}, fmt.Errorf("obex: failed clearing Doppler %s: %w", name, err)
			}
		}
		return PhaseResult{
			Detail:   fmt.Sprintf("cleared Doppler %s and %s immediately", m["prevSecret"], m["prevVerSecret"]),
			Material: map[string]string{"retireMode": "immediate", "retiringCount": "0", "activeKid": m["newVersion"]},
		}, nil
	}
	retireMode := dopplerRetireMode(req.Asset.Slot)
	return PhaseResult{
		Detail: fmt.Sprintf("cleaned Doppler staging slots (kept %s and %s for %s grace)", m["prevSecret"], m["prevVerSecret"], retireMode),
		Material: map[string]string{
			"retireMode":    retireMode,
			"retiringCount": "1",
			"activeKid":     m["newVersion"],
		},
	}, nil
}

func rollbackDopplerQuadOrDual(ctx context.Context, req SwapRequest, staged PhaseResult) error {
	if req.DryRun || staged.Material == nil {
		return nil
	}
	m := staged.Material
	project, cfg := m["project"], m["config"]
	if next := m["nextSecret"]; next != "" {
		_ = dopplerCLI.Delete(ctx, project, cfg, next)
	}
	if nextVer := m["nextVerSecret"]; nextVer != "" {
		_ = dopplerCLI.Delete(ctx, project, cfg, nextVer)
	}
	if m["promoted"] == "1" && m["preservedPrev"] == "1" {
		if prevVal, err := dopplerCLI.Get(ctx, project, cfg, m["prevSecret"]); err == nil && prevVal != "" {
			if err := dopplerCLI.Set(ctx, project, cfg, m["secret"], prevVal); err != nil {
				return err
			}
		}
		if verSecret, prevVerSecret := m["verSecret"], m["prevVerSecret"]; verSecret != "" && prevVerSecret != "" {
			if prevVer, err := dopplerCLI.Get(ctx, project, cfg, prevVerSecret); err == nil && prevVer != "" {
				if err := dopplerCLI.Set(ctx, project, cfg, verSecret, prevVer); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
