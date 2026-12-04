package keyring

import (
	"errors"
	"sort"
	"strings"
	"time"
)

const (
	RetirePolicyTTL       = "ttl"
	RetirePolicyReencrypt = "reencrypt"
	RetirePolicyImmediate = "immediate"

	DefaultSigningGraceSeconds int64 = 86400
)

func EffectivePolicy(rawPolicy string, rawGraceSeconds int64, isAEAD bool) (string, time.Duration) {
	p := strings.ToLower(strings.TrimSpace(rawPolicy))
	if p == "" {
		if isAEAD {
			p = RetirePolicyReencrypt
		} else {
			p = RetirePolicyTTL
		}
	}
	switch p {
	case RetirePolicyImmediate:
		return RetirePolicyImmediate, 0
	case RetirePolicyReencrypt:
		return RetirePolicyReencrypt, 0
	default:
		secs := rawGraceSeconds
		if secs <= 0 {
			secs = DefaultSigningGraceSeconds
		}
		return RetirePolicyTTL, time.Duration(secs) * time.Second
	}
}

func (k *SigningKeyring) MarkRetiring(kid string, after time.Time) error {
	if kid == k.Active {
		return errors.New("obex: cannot mark active signing key retiring")
	}
	entry, ok := k.Keys[kid]
	if !ok {
		return ErrUnknownKey
	}
	if !after.IsZero() {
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
	if !after.IsZero() {
		entry.RetireAfter = after.UTC().Format(time.RFC3339)
	}
	k.Keys[kid] = entry
	return nil
}

func (k *SigningKeyring) RetireDue(now time.Time, confirmReencrypted, force bool) ([]string, int) {
	policy, _ := EffectivePolicy(k.RetirePolicy, k.GraceSeconds, false)
	var retired []string
	remaining := 0
	for kid, entry := range k.Keys {
		if kid == k.Active {
			continue
		}
		if shouldRetireEntry(policy, entry.RetireAfter, now, confirmReencrypted, force) {
			delete(k.Keys, kid)
			retired = append(retired, kid)
		} else {
			remaining++
		}
	}
	sort.Strings(retired)
	return retired, remaining
}

func (k *AEADKeyring) RetireDue(now time.Time, confirmReencrypted, force bool) ([]string, int) {
	policy, _ := EffectivePolicy(k.RetirePolicy, k.GraceSeconds, true)
	var retired []string
	remaining := 0
	for kid, entry := range k.Keys {
		if kid == k.Active {
			continue
		}
		if shouldRetireEntry(policy, entry.RetireAfter, now, confirmReencrypted, force) {
			delete(k.Keys, kid)
			retired = append(retired, kid)
		} else {
			remaining++
		}
	}
	sort.Strings(retired)
	return retired, remaining
}

func shouldRetireEntry(policy, retireAfter string, now time.Time, confirmReencrypted, force bool) bool {
	if force {
		return true
	}
	if policy == RetirePolicyReencrypt {
		return confirmReencrypted
	}
	if policy == RetirePolicyImmediate {
		return true
	}
	if strings.TrimSpace(retireAfter) == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(retireAfter))
	if err != nil {
		return false
	}
	return !t.After(now.UTC())
}

func (k *SigningKeyring) RetiringSummary() (int, string) {
	count := 0
	earliest := ""
	for kid, entry := range k.Keys {
		if kid == k.Active {
			continue
		}
		count++
		if entry.RetireAfter != "" && (earliest == "" || entry.RetireAfter < earliest) {
			earliest = entry.RetireAfter
		}
	}
	return count, earliest
}

func (k *AEADKeyring) RetiringSummary() (int, string) {
	count := 0
	earliest := ""
	for kid, entry := range k.Keys {
		if kid == k.Active {
			continue
		}
		count++
		if entry.RetireAfter != "" && (earliest == "" || entry.RetireAfter < earliest) {
			earliest = entry.RetireAfter
		}
	}
	return count, earliest
}
