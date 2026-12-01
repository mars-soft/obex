package obexcore

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mars-soft/obex/internal/playbook"
)

type CredentialPayload struct {
	Provider     string
	Token        string
	SecretKey    string
	SessionToken string
	CustomHosts  string
}

type CredentialSource interface {
	GetCredential(ref string) (*CredentialPayload, error)
}

type StepListener interface {
	OnStep(stepID, status, message string)
}

type playbookSummary struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Scenario         string   `json:"scenario"`
	Tier             string   `json:"tier"`
	Description      string   `json:"description,omitempty"`
	CanonicalSHA256  string   `json:"canonicalSha256"`
	CanonicalJSON    string   `json:"canonicalJson"`
	RequiredCredRefs []string `json:"requiredCredRefs"`
	Valid            bool     `json:"valid"`
	Errors           []string `json:"errors,omitempty"`
}

func CatalogJSON() string {
	b, err := json.Marshal(playbook.Catalog())
	if err != nil {
		return "[]"
	}
	return string(b)
}

func InspectPlaybook(wrapperOrCanonicalJSON string) (string, error) {
	pb, canonical, sha, err := parseCanonicalPlaybook(wrapperOrCanonicalJSON)
	if err != nil {
		return "", err
	}
	errs := playbook.Validate(pb)
	summary := playbookSummary{
		ID:               pb.ID,
		Name:             pb.Name,
		Scenario:         string(pb.Scenario),
		Tier:             string(pb.Tier),
		Description:      pb.Description,
		CanonicalSHA256:  sha,
		CanonicalJSON:    string(canonical),
		RequiredCredRefs: collectCredRefs(pb),
		Valid:            len(errs) == 0,
		Errors:           errs,
	}
	out, err := json.Marshal(summary)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func CanonicalSHA256(wrapperOrCanonicalJSON string) string {
	_, _, sha, err := parseCanonicalPlaybook(wrapperOrCanonicalJSON)
	if err != nil {
		return ""
	}
	return sha
}

func IsPlaybookPinned(wrapperOrCanonicalJSON, pinnedSHA256 string) bool {
	pin := strings.ToLower(strings.TrimSpace(pinnedSHA256))
	if pin == "" {
		return false
	}
	_, _, sha, err := parseCanonicalPlaybook(wrapperOrCanonicalJSON)
	if err != nil || sha == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pin), []byte(sha)) == 1
}

func ExecutePlaybook(
	wrapperOrCanonicalJSON string,
	pinnedSHA256 string,
	dryRun bool,
	creds CredentialSource,
	listener StepListener,
) (string, error) {
	return executePlaybookWithClient(wrapperOrCanonicalJSON, pinnedSHA256, dryRun, creds, listener, mobileHTTPClient(20*time.Second), nil)
}

func TestCredential(providerID string, cred *CredentialPayload) (string, error) {
	return testCredentialWithClient(providerID, cred, mobileHTTPClient(15*time.Second), time.Time{})
}

func executePlaybookWithClient(
	wrapperOrCanonicalJSON string,
	pinnedSHA256 string,
	dryRun bool,
	creds CredentialSource,
	listener StepListener,
	client *http.Client,
	nowFn func() time.Time,
) (string, error) {
	pb, _, actualSHA, err := parseCanonicalPlaybook(wrapperOrCanonicalJSON)
	if err != nil {
		notifyStep(listener, "validate", "FAILED", err.Error())
		return "", err
	}
	if errs := playbook.Validate(pb); len(errs) > 0 {
		msg := strings.Join(errs, "; ")
		notifyStep(listener, "validate", "FAILED", msg)
		return "", errors.New(msg)
	}
	if !dryRun {
		pin := strings.ToLower(strings.TrimSpace(pinnedSHA256))
		if pin == "" || subtle.ConstantTimeCompare([]byte(pin), []byte(actualSHA)) != 1 {
			msg := "playbook is not pinned on this phone or SHA-256 changed since pinning"
			notifyStep(listener, "approval", "FAILED", msg)
			return "", errors.New(msg)
		}
		if pb.Tier != playbook.TierPhoneDirect && pb.Tier != playbook.TierPortalChecklist {
			msg := fmt.Sprintf("playbook tier %q cannot execute live on mobile", pb.Tier)
			notifyStep(listener, "approval", "FAILED", msg)
			return "", errors.New(msg)
		}
		pb.ApprovedSHA256 = actualSHA
	}

	var lookup playbook.CredentialLookup
	if creds != nil {
		lookup = func(ref string) (playbook.Credential, bool) {
			cp, gerr := creds.GetCredential(ref)
			if gerr != nil || cp == nil {
				return playbook.Credential{}, false
			}
			return toPlaybookCred(ref, cp), true
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	rec := playbook.Execute(ctx, pb, playbook.RunOptions{
		DryRun:               dryRun,
		DisallowHostCommands: true,
		Actor:                "mobile-vault",
		Credentials:          lookup,
		HTTPClient:           client,
		Now:                  nowFn,
		OnStep: func(sp playbook.StepProgress) {
			notifyStep(listener, sp.StepID, sp.Status, sp.Message)
		},
	})
	out, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func testCredentialWithClient(providerID string, cred *CredentialPayload, client *http.Client, now time.Time) (string, error) {
	if cred == nil {
		return "", errors.New("credential payload is nil")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return playbook.TestCredential(ctx, strings.TrimSpace(providerID), toPlaybookCred("", cred), client, now)
}

func parseCanonicalPlaybook(raw string) (playbook.Playbook, []byte, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return playbook.Playbook{}, nil, "", errors.New("empty playbook JSON")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return playbook.Playbook{}, nil, "", fmt.Errorf("invalid playbook JSON: %w", err)
	}

	canonicalInput := trimmed
	if cjRaw, hasWrapper := obj["canonicalJson"]; hasWrapper {
		var cj string
		if err := json.Unmarshal(cjRaw, &cj); err != nil || strings.TrimSpace(cj) == "" {
			return playbook.Playbook{}, nil, "", errors.New("playbook wrapper has empty or invalid canonicalJson")
		}
		canonicalInput = cj
	} else if _, hasApproved := obj["approvedSha256"]; hasApproved {
		return playbook.Playbook{}, nil, "", errors.New("playbook wrapper missing canonicalJson")
	} else if _, hasApprovedBool := obj["approved"]; hasApprovedBool {
		return playbook.Playbook{}, nil, "", errors.New("playbook wrapper missing canonicalJson")
	}

	var pb playbook.Playbook
	dec := json.NewDecoder(strings.NewReader(canonicalInput))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pb); err != nil {
		return playbook.Playbook{}, nil, "", fmt.Errorf("invalid canonical playbook: %w", err)
	}
	pb.ApprovedSHA256 = ""
	pb.ApprovedAt = nil

	canonicalBytes, err := pb.CanonicalJSON()
	if err != nil {
		return playbook.Playbook{}, nil, "", err
	}
	sha, err := pb.CanonicalSHA256()
	if err != nil {
		return playbook.Playbook{}, nil, "", err
	}
	return pb, canonicalBytes, sha, nil
}

func collectCredRefs(pb playbook.Playbook) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, st := range pb.Steps {
		if st.Action != playbook.ActionHTTPRequest && st.Action != playbook.ActionAWSSigV4 {
			continue
		}
		ref := strings.TrimSpace(st.CredentialRef)
		if ref == "" {
			continue
		}
		if _, ok := seen[ref]; ok {
			continue
		}
		seen[ref] = struct{}{}
		out = append(out, ref)
	}
	return out
}

func toPlaybookCred(ref string, cp *CredentialPayload) playbook.Credential {
	var hosts []string
	for _, part := range strings.Split(cp.CustomHosts, ",") {
		if h := strings.TrimSpace(part); h != "" {
			hosts = append(hosts, h)
		}
	}
	return playbook.Credential{
		ID:           ref,
		Provider:     strings.TrimSpace(cp.Provider),
		Token:        cp.Token,
		SecretKey:    cp.SecretKey,
		SessionToken: cp.SessionToken,
		CustomHosts:  hosts,
	}
}

var (
	mobileTransportOnce   sync.Once
	sharedMobileTransport *http.Transport
)

func mobileHTTPClient(timeout time.Duration) *http.Client {
	mobileTransportOnce.Do(func() {
		sharedMobileTransport = &http.Transport{
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    platformRootCAs(),
			},
		}
	})
	return &http.Client{
		Timeout:   timeout,
		Transport: sharedMobileTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func notifyStep(listener StepListener, stepID, status, msg string) {
	if listener != nil {
		listener.OnStep(stepID, status, msg)
	}
}
