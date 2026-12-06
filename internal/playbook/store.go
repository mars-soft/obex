package playbook

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	validPlaybookID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	templateExprRe  = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}`)
	placeholderRe   = regexp.MustCompile(`(REPLACE_[A-Z0-9_]+|CHANGEME|TODO_[A-Z0-9_]+|<[A-Z0-9_-]{3,}>)`)
	embeddedSecret  = regexp.MustCompile(`(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AGE-SECRET-KEY(-PQ)?-1[A-Z0-9]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|dp\.(?:st|pt|ct|sa)\.[A-Za-z0-9._-]{16,}|dop_v1_[a-f0-9]{32,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|tskey-[a-z]+-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|ops_[A-Za-z0-9+/=]{24,}|rnd_[A-Za-z0-9]{20,}|sbp_[a-f0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|re_[A-Za-z0-9_]{20,})`)
)

func isForbiddenStepHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "x-vault-token", "private-token", "x-api-key", "x-amz-security-token":
		return true
	default:
		return false
	}
}

type Store struct {
	mu      sync.Mutex
	dir     string
	runsDir string
}

func OpenStore(stateDir string) (*Store, error) {
	dir := filepath.Join(stateDir, "playbooks")
	runsDir := filepath.Join(dir, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, runsDir: runsDir}, nil
}

func Validate(pb Playbook) []string {
	var errs []string
	if !validPlaybookID.MatchString(pb.ID) {
		errs = append(errs, fmt.Sprintf("invalid playbook id %q (use lowercase a-z, 0-9, -, _, 2-64 chars)", pb.ID))
	}
	if strings.TrimSpace(pb.Name) == "" {
		errs = append(errs, "playbook name is required")
	}
	switch pb.Scenario {
	case ScenarioStolenDevice, ScenarioVPSBreach, ScenarioSecretLeak, ScenarioOffboarding, ScenarioCryptoBreak, ScenarioRoutine:
	default:
		errs = append(errs, fmt.Sprintf("invalid scenario %q (use stolen-device|vps-breach|secret-leak|offboarding|crypto-break|routine)", pb.Scenario))
	}
	switch pb.Tier {
	case TierPhoneDirect, TierHostRunbook, TierPortalChecklist:
	default:
		errs = append(errs, fmt.Sprintf("invalid tier %q (use phone-direct|host-runbook|portal-checklist)", pb.Tier))
	}
	if len(pb.Steps) == 0 {
		errs = append(errs, "playbook must define at least one step")
	}

	raw, _ := json.Marshal(pb)
	if embeddedSecret.Match(raw) {
		errs = append(errs, "embedded secret literal detected in playbook; move credentials into phone vault credentialRef")
	}
	if m := placeholderRe.FindString(string(raw)); m != "" {
		errs = append(errs, fmt.Sprintf("unresolved placeholder %q found; replace with real resource ID from obex_list_inventory or CLI before saving", m))
	}

	seenSteps := map[string]bool{}
	definedOutputs := map[string]bool{}
	revokedCredStep := map[string]string{}
	for idx, st := range pb.Steps {
		prefix := fmt.Sprintf("step[%d](%s)", idx, st.ID)
		if !validPlaybookID.MatchString(st.ID) {
			errs = append(errs, prefix+": invalid step id")
		}
		if seenSteps[st.ID] {
			errs = append(errs, prefix+": duplicate step id")
		}
		seenSteps[st.ID] = true

		if strings.TrimSpace(st.Name) == "" {
			errs = append(errs, prefix+": step name is required")
		}
		if st.Action != ActionGenerateSecret && st.Action != ActionHostCommand {
			if _, ok := LookupProvider(st.Provider); !ok {
				errs = append(errs, fmt.Sprintf("%s: unknown provider %q (call obex_list_providers for valid IDs)", prefix, st.Provider))
			}
		}

		for _, ref := range collectRefs(st.URL, st.Body, st.DryRunURL, st.DryRunBody, st.Headers, st.Command) {
			if strings.HasPrefix(ref, "outputs.") && !definedOutputs[ref] {
				errs = append(errs, fmt.Sprintf("%s: references %q before an earlier step produces it", prefix, ref))
			}
		}

		switch st.Action {
		case ActionHTTPRequest, ActionAWSSigV4:
			if pb.Tier == TierPortalChecklist {
				errs = append(errs, prefix+": portal-checklist tier cannot run HTTP actions")
			}
			if strings.TrimSpace(st.CredentialRef) == "" {
				errs = append(errs, prefix+": credentialRef is required for authenticated HTTPS step")
			}
			methodUpper := strings.ToUpper(strings.TrimSpace(st.Method))
			if methodUpper == "" || strings.TrimSpace(st.URL) == "" {
				errs = append(errs, prefix+": method and url are required")
			} else {
				if err := validateTemplateURL(st.Provider, st.URL, pb.Vars); err != nil {
					errs = append(errs, prefix+": "+err.Error())
				}
			}
			if st.DryRunURL != "" {
				if err := validateDryRunSpec(st, pb.Vars); err != nil {
					errs = append(errs, prefix+": "+err.Error())
				}
			}
			if st.Action == ActionAWSSigV4 && strings.TrimSpace(st.AWSService) == "" {
				errs = append(errs, prefix+": awsService is required for aws.sigv4")
			}
			for hk := range st.Headers {
				if isForbiddenStepHeader(hk) {
					errs = append(errs, fmt.Sprintf("%s: header %q is forbidden; supply credentials via credentialRef", prefix, hk))
				}
			}
			if prevRevoke, revoked := revokedCredStep[st.CredentialRef]; revoked {
				errs = append(errs, fmt.Sprintf("%s: reuses credentialRef %q after step %q already revoked/rolled a token on that provider; move token revocation to the end", prefix, st.CredentialRef, prevRevoke))
			}
			if isTokenRevokeStep(st) {
				revokedCredStep[st.CredentialRef] = st.ID
			}
			for outKey := range st.Extract {
				definedOutputs["outputs."+st.ID+"."+outKey] = true
			}
		case ActionGenerateSecret:
			if st.Generate == nil {
				errs = append(errs, prefix+": generate spec is required")
			} else if strings.EqualFold(st.Generate.Kind, "version-tag") {
				if st.Generate.Bytes < 4 || st.Generate.Bytes > 16 {
					errs = append(errs, prefix+": generate.bytes for version-tag must be between 4 and 16")
				}
			} else if st.Generate.Bytes < 16 || st.Generate.Bytes > 128 {
				errs = append(errs, prefix+": generate.bytes must be between 16 and 128 (or use kind=version-tag for short version IDs)")
			}
			definedOutputs["outputs."+st.ID+".value"] = true
		case ActionPortalChecklist:
			if strings.TrimSpace(st.PortalURL) == "" || !strings.HasPrefix(strings.ToLower(st.PortalURL), "https://") {
				errs = append(errs, prefix+": portalUrl must be an https:// URL")
			}
			if len(st.Checklist) == 0 {
				errs = append(errs, prefix+": portal checklist must include at least one instruction")
			}
		case ActionHostCommand:
			if pb.Tier != TierHostRunbook {
				errs = append(errs, prefix+": host.command is only permitted in tier=host-runbook")
			}
			if len(st.Command) == 0 || strings.TrimSpace(st.Command[0]) == "" {
				errs = append(errs, prefix+": command argv is required")
			} else if templateExprRe.MatchString(st.Command[0]) {
				errs = append(errs, prefix+": command[0] executable must be a static binary name, not a template")
			}
		default:
			errs = append(errs, fmt.Sprintf("%s: unknown action %q", prefix, st.Action))
		}
	}
	return errs
}

func validateDryRunSpec(st Step, vars map[string]string) error {
	return validateDryRunURL(st.Action, st.Provider, st.DryRunMethod, st.DryRunURL, st.DryRunBody, vars, false)
}

func validateDryRunURL(action ActionType, provider, method, rawURL, dryBody string, vars map[string]string, resolved bool) error {
	if strings.TrimSpace(dryBody) != "" {
		return errors.New("dryRunBody is forbidden; dry-run must be read-only")
	}
	if !resolved {
		if err := validateTemplateURL(provider, rawURL, vars); err != nil {
			return fmt.Errorf("dryRunUrl: %w", err)
		}
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	if action == ActionAWSSigV4 {
		if m != "GET" && m != "HEAD" && m != "POST" {
			return fmt.Errorf("dryRunMethod %q is not allowed for aws.sigv4", m)
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return fmt.Errorf("invalid dryRunUrl: %w", err)
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return fmt.Errorf("invalid dryRunUrl query: %w", err)
		}
		var actions []string
		for k, vals := range q {
			if strings.EqualFold(k, "Action") {
				actions = append(actions, vals...)
			}
		}
		if len(actions) != 1 {
			return errors.New("aws.sigv4 dry-run requires exactly one Action=List*|Get*|Describe* query parameter")
		}
		act := actions[0]
		if !strings.HasPrefix(act, "List") && !strings.HasPrefix(act, "Get") && !strings.HasPrefix(act, "Describe") {
			return fmt.Errorf("aws.sigv4 dry-run Action=%q is not read-only (allowed: List*, Get*, Describe*)", act)
		}
		return nil
	}
	if m == "GET" || m == "HEAD" {
		return nil
	}
	return fmt.Errorf("dryRunMethod %q is not read-only (allowed: GET, HEAD)", m)
}

func isTokenRevokeStep(st Step) bool {
	u := strings.ToLower(st.URL)
	m := strings.ToUpper(st.Method)
	if m == "DELETE" && (strings.Contains(u, "/tokens") || strings.Contains(u, "/api-keys") || strings.Contains(u, "/api_keys")) {
		return true
	}
	return m == "PUT" && strings.Contains(u, "/user/tokens/") && strings.HasSuffix(u, "/value")
}

func validateTemplateURL(provider, raw string, vars map[string]string) error {
	sample := templateExprRe.ReplaceAllStringFunc(raw, func(match string) string {
		m := templateExprRe.FindStringSubmatch(match)
		if len(m) == 2 && strings.HasPrefix(m[1], "vars.") {
			if val, ok := vars[strings.TrimPrefix(m[1], "vars.")]; ok && val != "" {
				return val
			}
		}
		return "placeholder"
	})
	spec, ok := LookupProvider(provider)
	if !ok {
		return fmt.Errorf("unknown provider %q", provider)
	}
	if spec.AllowCustomHost {
		u, err := url.Parse(strings.TrimSpace(sample))
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
			return fmt.Errorf("invalid https URL %q", raw)
		}
		if u.User != nil {
			return errors.New("URL must not embed userinfo credentials")
		}
		if !IsSafeCustomHost(u.Hostname()) {
			return fmt.Errorf("unsafe custom host %q in URL", u.Hostname())
		}
		return nil
	}
	return ValidateProviderURL(provider, sample, nil)
}

func collectRefs(urlStr, body, dryURL, dryBody string, headers map[string]string, cmd []string) []string {
	var refs []string
	scan := func(s string) {
		for _, m := range templateExprRe.FindAllStringSubmatch(s, -1) {
			if len(m) == 2 {
				refs = append(refs, m[1])
			}
		}
	}
	scan(urlStr)
	scan(body)
	scan(dryURL)
	scan(dryBody)
	for _, v := range headers {
		scan(v)
	}
	for _, arg := range cmd {
		scan(arg)
	}
	return refs
}

var ErrAlreadyApproved = errors.New("playbook is already armed; delete or confirm replacement explicitly")

func (s *Store) Save(pb Playbook) (Playbook, error) {
	return s.saveInternal(pb, true)
}

func (s *Store) SaveDraft(pb Playbook) (Playbook, error) {
	return s.saveInternal(pb, false)
}

func (s *Store) saveInternal(pb Playbook, allowOverwriteArmed bool) (Playbook, error) {
	if errs := Validate(pb); len(errs) > 0 {
		return Playbook{}, errors.New(strings.Join(errs, "; "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if !allowOverwriteArmed {
		if existing, err := s.getLocked(pb.ID); err == nil && existing.IsApproved() {
			return Playbook{}, ErrAlreadyApproved
		}
	}

	pb.ApprovedSHA256 = ""
	pb.ApprovedAt = nil
	pb.UpdatedAt = time.Now().UTC()
	if err := s.writeLocked(pb); err != nil {
		return Playbook{}, err
	}
	return pb, nil
}

func (s *Store) Approve(id string) (Playbook, error) {
	return s.ApproveExpected(id, "")
}

func (s *Store) ApproveExpected(id, expectedSHA string) (Playbook, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pb, err := s.getLocked(id)
	if err != nil {
		return Playbook{}, err
	}
	if errs := Validate(pb); len(errs) > 0 {
		return Playbook{}, errors.New(strings.Join(errs, "; "))
	}
	sha, err := pb.CanonicalSHA256()
	if err != nil {
		return Playbook{}, err
	}
	if expectedSHA != "" && !strings.EqualFold(sha, expectedSHA) {
		return Playbook{}, fmt.Errorf("playbook %q changed during approval (expected sha256:%s, got %s)", id, expectedSHA[:min(12, len(expectedSHA))], sha[:12])
	}
	now := time.Now().UTC()
	pb.ApprovedSHA256 = sha
	pb.ApprovedAt = &now
	if err := s.writeLocked(pb); err != nil {
		return Playbook{}, err
	}
	return pb, nil
}

func (s *Store) Get(id string) (Playbook, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getLocked(id)
}

func (s *Store) List() ([]Playbook, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []Playbook
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		var pb Playbook
		if json.Unmarshal(raw, &pb) == nil && pb.ID != "" {
			out = append(out, pb)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *Store) Delete(id string) error {
	if !validPlaybookID.MatchString(id) {
		return fmt.Errorf("invalid playbook id %q", id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(filepath.Join(s.dir, id+".json"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *Store) SaveReceipt(rec RunReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	dst := filepath.Join(s.runsDir, rec.RunID+".json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func (s *Store) getLocked(id string) (Playbook, error) {
	if !validPlaybookID.MatchString(id) {
		return Playbook{}, fmt.Errorf("invalid playbook id %q", id)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, id+".json"))
	if err != nil {
		return Playbook{}, err
	}
	var pb Playbook
	if err := json.Unmarshal(raw, &pb); err != nil {
		return Playbook{}, err
	}
	return pb, nil
}

func (s *Store) writeLocked(pb Playbook) error {
	raw, err := json.MarshalIndent(pb, "", "  ")
	if err != nil {
		return err
	}
	dst := filepath.Join(s.dir, pb.ID+".json")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
