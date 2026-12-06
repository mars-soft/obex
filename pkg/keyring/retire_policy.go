package keyring

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	RetirePolicyTTL       = "ttl"
	RetirePolicyReencrypt = "reencrypt"
	RetirePolicyImmediate = "immediate"

	DefaultSigningGraceSeconds int64 = 86400
	MaxGraceSeconds            int64 = 365 * 24 * 3600
)

var (
	ErrKeyRetired   = errors.New("obex: key has retired")
	ErrInvalidKeyID = errors.New("obex: invalid key id")
)

func validateKeyID(kid string) error {
	if kid == "" || len(kid) > 128 {
		return ErrInvalidKeyID
	}
	for _, r := range kid {
		if r == ':' || r <= 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %q", ErrInvalidKeyID, kid)
		}
	}
	return nil
}

func validateRetireAfter(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if _, err := time.Parse(time.RFC3339, trimmed); err != nil {
		return fmt.Errorf("obex: invalid retireAfter RFC3339 timestamp %q", raw)
	}
	return nil
}

func isEntryRetired(kid, active, retireAfter string, now time.Time) bool {
	if kid == active {
		return false
	}
	trimmed := strings.TrimSpace(retireAfter)
	if trimmed == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return true
	}
	return !t.After(now.UTC())
}

func ValidateRetireConfig(rawPolicy string, rawGraceSeconds int64) error {
	p := strings.ToLower(strings.TrimSpace(rawPolicy))
	switch p {
	case "", RetirePolicyTTL, RetirePolicyReencrypt, RetirePolicyImmediate:
	default:
		return fmt.Errorf("obex: unsupported retirePolicy %q (use ttl, reencrypt, or immediate)", rawPolicy)
	}
	if rawGraceSeconds < 0 || rawGraceSeconds > MaxGraceSeconds {
		return fmt.Errorf("obex: graceSeconds %d out of range (0..%d)", rawGraceSeconds, MaxGraceSeconds)
	}
	return nil
}

func EffectivePolicy(rawPolicy string, rawGraceSeconds int64, isAEAD bool) (string, time.Duration) {
	p := strings.ToLower(strings.TrimSpace(rawPolicy))
	switch p {
	case RetirePolicyImmediate:
		return RetirePolicyImmediate, 0
	case RetirePolicyReencrypt:
		return RetirePolicyReencrypt, 0
	case RetirePolicyTTL:
		return RetirePolicyTTL, clampGrace(rawGraceSeconds)
	default:
		if isAEAD {
			return RetirePolicyReencrypt, 0
		}
		return RetirePolicyTTL, clampGrace(rawGraceSeconds)
	}
}

func clampGrace(secs int64) time.Duration {
	if secs <= 0 {
		secs = DefaultSigningGraceSeconds
	}
	if secs > MaxGraceSeconds {
		secs = MaxGraceSeconds
	}
	return time.Duration(secs) * time.Second
}

func (k *SigningKeyring) MarkRetiring(kid string, after time.Time) error {
	if kid == k.Active {
		return errors.New("obex: cannot mark active signing key retiring")
	}
	entry, ok := k.Keys[kid]
	if !ok {
		return ErrUnknownKey
	}
	if after.IsZero() {
		entry.RetireAfter = ""
	} else {
		entry.RetireAfter = after.UTC().Format(time.RFC3339)
	}
	k.Keys[kid] = entry
	return nil
}

func (k *AEADKeyring) MarkRetiring(kid string, after time.Time) error {
	if kid == k.Active {
		return errors.New("obex: cannot mark active aead key retiring")
	}
	entry, ok := k.Keys[kid]
	if !ok {
		return ErrUnknownKey
	}
	if after.IsZero() {
		entry.RetireAfter = ""
	} else {
		entry.RetireAfter = after.UTC().Format(time.RFC3339)
	}
	k.Keys[kid] = entry
	return nil
}

func (k *SigningKeyring) RetireDue(now time.Time, confirmReencrypted, force bool) ([]string, int) {
	retired, remaining, _ := k.RetireDueDetailed(now, confirmReencrypted, force)
	return retired, remaining
}

func (k *SigningKeyring) RetireDueDetailed(now time.Time, confirmReencrypted, force bool) ([]string, int, int) {
	policy, _ := EffectivePolicy(k.RetirePolicy, k.GraceSeconds, false)
	var retired []string
	remaining := 0
	missingDeadline := 0
	for kid, entry := range k.Keys {
		if kid == k.Active {
			continue
		}
		retire, badDeadline := evalRetireEntry(policy, entry.RetireAfter, now, confirmReencrypted, force)
		if retire {
			delete(k.Keys, kid)
			retired = append(retired, kid)
		} else {
			remaining++
			if badDeadline {
				missingDeadline++
			}
		}
	}
	sort.Strings(retired)
	return retired, remaining, missingDeadline
}

func (k *AEADKeyring) RetireDue(now time.Time, confirmReencrypted, force bool) ([]string, int) {
	retired, remaining, _ := k.RetireDueDetailed(now, confirmReencrypted, force)
	return retired, remaining
}

func (k *AEADKeyring) RetireDueDetailed(now time.Time, confirmReencrypted, force bool) ([]string, int, int) {
	policy, _ := EffectivePolicy(k.RetirePolicy, k.GraceSeconds, true)
	var retired []string
	remaining := 0
	missingDeadline := 0
	for kid, entry := range k.Keys {
		if kid == k.Active {
			continue
		}
		retire, badDeadline := evalRetireEntry(policy, entry.RetireAfter, now, confirmReencrypted, force)
		if retire {
			delete(k.Keys, kid)
			retired = append(retired, kid)
		} else {
			remaining++
			if badDeadline {
				missingDeadline++
			}
		}
	}
	sort.Strings(retired)
	return retired, remaining, missingDeadline
}

func evalRetireEntry(policy, retireAfter string, now time.Time, confirmReencrypted, force bool) (bool, bool) {
	if force {
		return true, false
	}
	if policy == RetirePolicyReencrypt {
		return confirmReencrypted, false
	}
	if policy == RetirePolicyImmediate {
		return true, false
	}
	trimmed := strings.TrimSpace(retireAfter)
	if trimmed == "" {
		return false, true
	}
	t, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return false, true
	}
	return !t.After(now.UTC()), false
}

func (k *SigningKeyring) RetiringSummary() (int, string) {
	count := 0
	var earliest time.Time
	for kid, entry := range k.Keys {
		if kid == k.Active {
			continue
		}
		count++
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(entry.RetireAfter)); err == nil {
			u := t.UTC()
			if earliest.IsZero() || u.Before(earliest) {
				earliest = u
			}
		}
	}
	if earliest.IsZero() {
		return count, ""
	}
	return count, earliest.Format(time.RFC3339)
}

func (k *AEADKeyring) RetiringSummary() (int, string) {
	count := 0
	var earliest time.Time
	for kid, entry := range k.Keys {
		if kid == k.Active {
			continue
		}
		count++
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(entry.RetireAfter)); err == nil {
			u := t.UTC()
			if earliest.IsZero() || u.Before(earliest) {
				earliest = u
			}
		}
	}
	if earliest.IsZero() {
		return count, ""
	}
	return count, earliest.Format(time.RFC3339)
}
