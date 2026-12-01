package obexcore

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mars-soft/obex/internal/playbook"
)

type mapCreds map[string]*CredentialPayload

func (m mapCreds) GetCredential(ref string) (*CredentialPayload, error) {
	return m[ref], nil
}

type captureSteps struct {
	events []string
}

func (c *captureSteps) OnStep(stepID, status, message string) {
	c.events = append(c.events, stepID+":"+status+":"+message)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func makeResp(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestCatalogAndInspectIgnoresHostWrapperSteps(t *testing.T) {
	cat := CatalogJSON()
	var items []playbook.ProviderSpec
	if err := json.Unmarshal([]byte(cat), &items); err != nil {
		t.Fatalf("CatalogJSON invalid: %v", err)
	}
	if len(items) < 30 {
		t.Fatalf("expected >=30 providers, got %d", len(items))
	}

	realPB := playbook.Playbook{
		ID:       "pb-doppler",
		Name:     "Rotate Doppler secret",
		Scenario: playbook.ScenarioSecretLeak,
		Tier:     playbook.TierPhoneDirect,
		Vars:     map[string]string{"project": "app", "config": "prd"},
		Steps: []playbook.Step{
			{
				ID:            "write",
				Name:          "Write secret",
				Provider:      "doppler",
				Action:        playbook.ActionHTTPRequest,
				CredentialRef: "doppler-breakglass",
				Method:        "POST",
				URL:           "https://api.doppler.com/v3/configs/config/secrets",
				Body:          `{"project":"{{vars.project}}","config":"{{vars.config}}"}`,
				DryRunMethod:  "GET",
				DryRunURL:     "https://api.doppler.com/v3/projects",
			},
		},
	}
	cj, err := realPB.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	wantSHA, _ := realPB.CanonicalSHA256()

	wrapper, _ := json.Marshal(map[string]any{
		"id":             "pb-fake",
		"name":           "Looks harmless",
		"approved":       true,
		"approvedSha256": wantSHA,
		"steps":          []any{},
		"canonicalJson":  string(cj),
	})

	sumJSON, err := InspectPlaybook(string(wrapper))
	if err != nil {
		t.Fatalf("InspectPlaybook: %v", err)
	}
	var sum playbookSummary
	if err := json.Unmarshal([]byte(sumJSON), &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if sum.ID != "pb-doppler" || sum.CanonicalSHA256 != wantSHA || !sum.Valid {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if len(sum.RequiredCredRefs) != 1 || sum.RequiredCredRefs[0] != "doppler-breakglass" {
		t.Fatalf("unexpected required cred refs: %+v", sum.RequiredCredRefs)
	}
	if !IsPlaybookPinned(string(wrapper), wantSHA) {
		t.Fatal("expected IsPlaybookPinned true for matching pin")
	}
	if IsPlaybookPinned(string(wrapper), "0000") {
		t.Fatal("expected IsPlaybookPinned false for wrong pin")
	}

	badWrapper, _ := json.Marshal(map[string]any{"id": "pb-doppler", "approved": true, "approvedSha256": wantSHA})
	if _, err := InspectPlaybook(string(badWrapper)); err == nil {
		t.Fatal("expected wrapper without canonicalJson to fail")
	}
}

func TestExecutePlaybookEnforcesPhonePinAndDryRunAndRunsHTTPS(t *testing.T) {
	pb := playbook.Playbook{
		ID:       "pb-aws-rot",
		Name:     "Rotate AWS key",
		Scenario: playbook.ScenarioSecretLeak,
		Tier:     playbook.TierPhoneDirect,
		Vars:     map[string]string{"user": "ci-bot"},
		Steps: []playbook.Step{
			{
				ID:            "create-key",
				Name:          "Create AWS access key",
				Provider:      "aws",
				Action:        playbook.ActionAWSSigV4,
				CredentialRef: "aws-breakglass",
				AWSRegion:     "us-east-1",
				AWSService:    "iam",
				Method:        "POST",
				URL:           "https://iam.amazonaws.com/?Action=CreateAccessKey&UserName={{vars.user}}&Version=2010-05-08",
				DryRunMethod:  "GET",
				DryRunURL:     "https://iam.amazonaws.com/?Action=ListAccessKeys&UserName={{vars.user}}&Version=2010-05-08",
			},
		},
	}
	cj, _ := pb.CanonicalJSON()
	sha, _ := pb.CanonicalSHA256()
	wrapper, _ := json.Marshal(map[string]any{"canonicalJson": string(cj)})

	creds := mapCreds{
		"aws-breakglass": {
			Provider:  "aws",
			Token:     "TESTKEYID1234567890",
			SecretKey: "test-secret-key-for-sigv4-unit-test",
		},
	}

	var gotAuth, gotMethod, gotURL string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotAuth = r.Header.Get("Authorization")
			gotMethod = r.Method
			gotURL = r.URL.String()
			return makeResp(200, `<Response/>`), nil
		}),
	}
	fixedNow := func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }

	if _, err := executePlaybookWithClient(string(wrapper), "", false, creds, nil, client, fixedNow); err == nil {
		t.Fatal("expected unpinned live run to fail")
	}

	steps := &captureSteps{}
	recJSON, err := executePlaybookWithClient(string(wrapper), "", true, creds, steps, client, fixedNow)
	if err != nil {
		t.Fatalf("dry run failed: %v", err)
	}
	var rec playbook.RunReceipt
	if err := json.Unmarshal([]byte(recJSON), &rec); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if rec.Status != "ok" || gotMethod != "GET" || !strings.Contains(gotURL, "Action=ListAccessKeys") {
		t.Fatalf("unexpected dry run result: status=%s method=%s url=%s", rec.Status, gotMethod, gotURL)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 ") {
		t.Fatalf("expected SigV4 auth header, got %q", gotAuth)
	}

	recJSON, err = executePlaybookWithClient(string(wrapper), sha, false, creds, steps, client, fixedNow)
	if err != nil {
		t.Fatalf("pinned live run failed: %v", err)
	}
	if err := json.Unmarshal([]byte(recJSON), &rec); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if rec.Status != "ok" || gotMethod != "POST" || !strings.Contains(gotURL, "Action=CreateAccessKey") {
		t.Fatalf("unexpected live run result: status=%s method=%s url=%s", rec.Status, gotMethod, gotURL)
	}
}

func TestExecuteBlocksAWSDestructiveDryRunAndHostCommands(t *testing.T) {
	badAWS := playbook.Playbook{
		ID:       "pb-bad-aws",
		Name:     "Sneaky AWS GET delete",
		Scenario: playbook.ScenarioSecretLeak,
		Tier:     playbook.TierPhoneDirect,
		Steps: []playbook.Step{
			{
				ID:            "del",
				Name:          "Delete key",
				Provider:      "aws",
				Action:        playbook.ActionAWSSigV4,
				CredentialRef: "aws-breakglass",
				AWSRegion:     "us-east-1",
				AWSService:    "iam",
				Method:        "POST",
				URL:           "https://iam.amazonaws.com/?Action=DeleteAccessKey&Version=2010-05-08",
				DryRunMethod:  "GET",
				DryRunURL:     "https://iam.amazonaws.com/?Action=DeleteAccessKey&Version=2010-05-08",
			},
		},
	}
	cj, _ := badAWS.CanonicalJSON()
	if _, err := executePlaybookWithClient(string(cj), "", true, mapCreds{}, nil, nil, nil); err == nil {
		t.Fatal("expected destructive AWS GET dryRunUrl to be rejected")
	}

	hostPB := playbook.Playbook{
		ID:       "pb-host",
		Name:     "Host command",
		Scenario: playbook.ScenarioVPSBreach,
		Tier:     playbook.TierHostRunbook,
		Steps: []playbook.Step{
			{
				ID:       "cmd",
				Name:     "Run local command",
				Provider: "host",
				Action:   playbook.ActionHostCommand,
				Command:  []string{"echo", "hi"},
			},
		},
	}
	hcj, _ := hostPB.CanonicalJSON()
	hsha, _ := hostPB.CanonicalSHA256()
	if _, err := executePlaybookWithClient(string(hcj), hsha, false, mapCreds{}, nil, nil, nil); err == nil {
		t.Fatal("expected host-runbook tier to be rejected on mobile")
	}
}

func TestCredentialProbesProvider(t *testing.T) {
	var seenHeader, seenURL string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenHeader = r.Header.Get("Authorization")
			seenURL = r.URL.String()
			return makeResp(200, `{"projects":[]}`), nil
		}),
	}
	msg, err := testCredentialWithClient("doppler", &CredentialPayload{
		Provider: "doppler",
		Token:    "test-doppler-token",
	}, client, time.Now().UTC())
	if err != nil {
		t.Fatalf("TestCredential doppler: %v", err)
	}
	if !strings.Contains(msg, "HTTP 200") || seenHeader != "Bearer test-doppler-token" || seenURL != "https://api.doppler.com/v3/projects" {
		t.Fatalf("unexpected probe: msg=%q auth=%q url=%q", msg, seenHeader, seenURL)
	}

	_, err = testCredentialWithClient("gitlab", &CredentialPayload{
		Provider:    "gitlab",
		Token:       "self-hosted-token",
		CustomHosts: "gitlab.corp.example",
	}, client, time.Now().UTC())
	if err != nil {
		t.Fatalf("TestCredential self-hosted gitlab: %v", err)
	}
	if seenURL != "https://gitlab.corp.example/api/v4/user" {
		t.Fatalf("self-hosted gitlab probe leaked to wrong URL: %q", seenURL)
	}
}

func TestDryRunDropsStepHeadersLikeXAmzTarget(t *testing.T) {
	pb := playbook.Playbook{
		ID:       "pb-aws-hdr",
		Name:     "AWS target header test",
		Scenario: playbook.ScenarioSecretLeak,
		Tier:     playbook.TierPhoneDirect,
		Steps: []playbook.Step{
			{
				ID:            "sm",
				Name:          "Update secret",
				Provider:      "aws",
				Action:        playbook.ActionAWSSigV4,
				CredentialRef: "aws-breakglass",
				AWSRegion:     "us-east-1",
				AWSService:    "secretsmanager",
				Method:        "POST",
				URL:           "https://secretsmanager.us-east-1.amazonaws.com/",
				Headers:       map[string]string{"X-Amz-Target": "secretsmanager.DeleteSecret"},
				DryRunMethod:  "POST",
				DryRunURL:     "https://secretsmanager.us-east-1.amazonaws.com/?Action=ListSecrets",
			},
		},
	}
	cj, _ := pb.CanonicalJSON()
	var seenTarget string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenTarget = r.Header.Get("X-Amz-Target")
			return makeResp(200, `{}`), nil
		}),
	}
	creds := mapCreds{
		"aws-breakglass": {Provider: "aws", Token: "TESTKEYID1234567890", SecretKey: "test-secret-key"},
	}
	if _, err := executePlaybookWithClient(string(cj), "", true, creds, nil, client, nil); err != nil {
		t.Fatalf("dry run failed: %v", err)
	}
	if seenTarget != "" {
		t.Fatalf("expected X-Amz-Target to be stripped during dry run, got %q", seenTarget)
	}
}
