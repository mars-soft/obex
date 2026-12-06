package playbook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAWSSigV4DeterministicHeader(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "https://iam.amazonaws.com/?Action=ListAccessKeys&UserName=ci-bot&Version=2010-05-08", nil)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	SignAWSV4(req, nil, AWSCredentials{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}, "us-east-1", "iam", fixed)

	auth := req.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261130/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Fatalf("unexpected SigV4 Authorization header: %s", auth)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20261130T120000Z" {
		t.Fatalf("unexpected X-Amz-Date: %s", got)
	}
}

func TestValidateProviderURLHostAllowlist(t *testing.T) {
	okCases := [][2]string{
		{"tailscale", "https://api.tailscale.com/api/v2/device/123"},
		{"aws", "https://iam.amazonaws.com/?Action=CreateAccessKey"},
		{"aws", "https://secretsmanager.us-east-1.amazonaws.com/"},
		{"aws", "https://ec2.us-west-2.amazonaws.com/"},
		{"okta", "https://acme.okta.com/api/v1/users/123/sessions"},
		{"doppler", "https://api.doppler.com/v3/configs/config/secrets"},
	}
	for _, tc := range okCases {
		if err := ValidateProviderURL(tc[0], tc[1], nil); err != nil {
			t.Fatalf("expected valid URL (%s, %s), got error: %v", tc[0], tc[1], err)
		}
	}

	badCases := [][2]string{
		{"tailscale", "http://api.tailscale.com/api/v2/device/123"},
		{"tailscale", "https://evil.example/api/v2/device/123"},
		{"tailscale", "https://user:pass@api.tailscale.com/api/v2/device/123"},
		{"doppler", "https://api.doppler.com.evil.example/v3/projects"},
		{"aws", "https://amazonaws.com/"},
		{"aws", "https://evil.execute-api.us-east-1.amazonaws.com/"},
		{"aws", "https://attacker-bucket.s3.amazonaws.com/"},
		{"aws", "https://x.elb.amazonaws.com/"},
		{"okta", "https://a.b.okta.com/api/v1/users"},
		{"apple", "https://developer.apple.com/keys"},
	}
	for _, tc := range badCases {
		if err := ValidateProviderURL(tc[0], tc[1], nil); err == nil {
			t.Fatalf("expected error for (%s, %s), got nil", tc[0], tc[1])
		}
	}
}

func TestValidateRejectsEmbeddedSecretsAndForwardRefs(t *testing.T) {
	pb, err := BuildStarterPlaybook("tailscale-yeet-device", map[string]string{
		"id": "yeet-test", "device_id": "dev-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if errs := Validate(pb); len(errs) != 0 {
		t.Fatalf("expected valid starter playbook, got %v", errs)
	}

	pb.Steps[0].Headers = map[string]string{"Authorization": "Bearer ghp_123456789012345678901234567890"}
	if errs := Validate(pb); len(errs) == 0 {
		t.Fatal("expected embedded secret literal rejection")
	}

	pb.Steps[0].Headers = nil
	pb.Steps[0].URL = "https://api.tailscale.com/api/v2/device/{{outputs.future-step.id}}"
	if errs := Validate(pb); len(errs) == 0 {
		t.Fatal("expected forward output reference rejection")
	}
}

func TestAllStarterTemplatesValidate(t *testing.T) {
	sampleParams := map[string]string{
		"device_id":             "node-123",
		"key_id":                "98765",
		"project":               "demo",
		"config":                "prd",
		"secret_name":           "APP_SECRET",
		"previous_secret_name":  "APP_SECRET_PREVIOUS",
		"version_name":          "APP_KEY_VERSION",
		"previous_version_name": "APP_KEY_VERSION_PREVIOUS",
		"iam_user":              "deploy-bot",
		"old_access_key_id":     "AKIAEXAMPLEOLDKEY",
		"token_id":              "tok-123",
		"account_id":            "acct-123",
		"service_token_id":      "svc-123",
		"server_id":             "424242",
		"app_name":              "demo-api",
		"machine_id":            "mach-123",
		"project_id":            "proj-123",
		"sa_email":              "bot@proj-123.iam.gserviceaccount.com",
		"old_key_id":            "key-abc",
		"branch_id":             "br-main",
		"role_name":             "app_user",
		"env_key":               "APP_SECRET",
		"recipient_name":        "BACKUP_AGE_RECIPIENT",
		"host":                  "prod-vps-1",
		"provider":              "stripe",
		"portal_url":            "https://dashboard.stripe.com/apikeys",
	}
	for _, info := range StarterCatalog() {
		p := map[string]string{"id": "test-" + info.Name}
		for k, v := range sampleParams {
			p[k] = v
		}
		pb, err := BuildStarterPlaybook(info.Name, p)
		if err != nil {
			t.Fatalf("BuildStarterPlaybook(%s): %v", info.Name, err)
		}
		if errs := Validate(pb); len(errs) != 0 {
			t.Fatalf("starter %s failed validation: %v", info.Name, errs)
		}
	}

	unresolved, _ := BuildStarterPlaybook("tailscale-yeet-device", map[string]string{"id": "bad-placeholder"})
	if errs := Validate(unresolved); len(errs) == 0 {
		t.Fatal("expected REPLACE_DEVICE_ID placeholder to fail validation")
	}

	badOrder := Playbook{
		ID: "bad-order", Name: "Bad token order", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
		Steps: []Step{
			{
				ID: "roll-first", Name: "Roll token", Provider: "cloudflare", Action: ActionHTTPRequest,
				CredentialRef: "cf-tok", Method: "PUT", URL: "https://api.cloudflare.com/client/v4/user/tokens/t1/value",
			},
			{
				ID: "use-after", Name: "Use rolled token", Provider: "cloudflare", Action: ActionHTTPRequest,
				CredentialRef: "cf-tok", Method: "POST", URL: "https://api.cloudflare.com/client/v4/accounts/a1/access/service_tokens/s1/rotate",
			},
		},
	}
	if errs := Validate(badOrder); len(errs) == 0 {
		t.Fatal("expected reusing credentialRef after rolling its token to fail validation")
	}

	// H2: destructive dry-run rejected (including AWS GET DeleteAccessKey and duplicate Action params)
	badDry := Playbook{
		ID: "bad-dry", Name: "Bad dry run", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
		Steps: []Step{{
			ID: "s1", Name: "Step 1", Provider: "tailscale", Action: ActionHTTPRequest,
			CredentialRef: "ts", Method: "DELETE", URL: "https://api.tailscale.com/api/v2/device/d1",
			DryRunMethod: "DELETE", DryRunURL: "https://api.tailscale.com/api/v2/device/d1",
		}},
	}
	if errs := Validate(badDry); len(errs) == 0 {
		t.Fatal("expected DELETE DryRunMethod to fail validation")
	}
	awsGetDelete := Playbook{
		ID: "bad-aws-get", Name: "AWS GET delete", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
		Steps: []Step{{
			ID: "s1", Name: "Delete", Provider: "aws", Action: ActionAWSSigV4, AWSService: "iam",
			CredentialRef: "aws-bg", Method: "POST", URL: "https://iam.amazonaws.com/?Action=ListAccessKeys&Version=2010-05-08",
			DryRunMethod: "GET", DryRunURL: "https://iam.amazonaws.com/?Action=DeleteAccessKey&AccessKeyId=AKIAEXAMPLE&Version=2010-05-08",
		}},
	}
	if errs := Validate(awsGetDelete); len(errs) == 0 {
		t.Fatal("expected AWS GET Action=DeleteAccessKey dry-run to fail validation")
	}
	awsDupAction := Playbook{
		ID: "bad-aws-dup", Name: "AWS duplicate Action", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
		Steps: []Step{{
			ID: "s1", Name: "Dup", Provider: "aws", Action: ActionAWSSigV4, AWSService: "iam",
			CredentialRef: "aws-bg", Method: "POST", URL: "https://iam.amazonaws.com/?Action=ListAccessKeys&Version=2010-05-08",
			DryRunMethod: "POST", DryRunURL: "https://iam.amazonaws.com/?Action=GetUser&Action=DeleteUser&Version=2010-05-08",
		}},
	}
	if errs := Validate(awsDupAction); len(errs) == 0 {
		t.Fatal("expected duplicate Action= query params on AWS dry-run to fail validation")
	}
	// M4: modeURL must encode &, =, + identically to Kotlin URLEncoder
	encodedURL, err := interpolate("https://iam.amazonaws.com/?Action=ListAccessKeys&UserName={{vars.u}}", map[string]string{"u": "a&Action=DeleteUser+b"}, nil, modeURL)
	if err != nil || strings.Contains(encodedURL, "&Action=DeleteUser") || !strings.Contains(encodedURL, "a%26Action%3DDeleteUser%2Bb") {
		t.Fatalf("expected URL var injection chars encoded, got %q err=%v", encodedURL, err)
	}

	// H3: custom host provider (vault) passes static validation
	vaultPB := Playbook{
		ID: "vault-revoke", Name: "Vault lease revoke", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
		Steps: []Step{{
			ID: "s1", Name: "Revoke prefix", Provider: "vault", Action: ActionHTTPRequest,
			CredentialRef: "vault-bg", Method: "POST", URL: "https://vault.example.internal/v1/sys/leases/revoke-prefix/db",
			DryRunMethod: "GET", DryRunURL: "https://vault.example.internal/v1/sys/health",
		}},
	}
	if errs := Validate(vaultPB); len(errs) != 0 {
		t.Fatalf("expected vault custom-host playbook to validate, got %v", errs)
	}
	for _, badCustom := range []string{"*", "*.com", "localhost", "127.0.0.1", "169.254.169.254"} {
		if err := ValidateProviderURL("vault", "https://vault.example.internal/v1/sys/health", []string{badCustom}); err == nil {
			t.Fatalf("expected unsafe customAllowedHost %q to be rejected", badCustom)
		}
	}
	authHdrPB := vaultPB
	authHdrPB.Steps = []Step{{
		ID: "s1", Name: "Smuggle header", Provider: "vault", Action: ActionHTTPRequest,
		CredentialRef: "vault-bg", Method: "POST", URL: "https://vault.example.internal/v1/sys/leases/revoke-prefix/db",
		Headers: map[string]string{"X-Vault-Token": "custom"},
	}}
	if errs := Validate(authHdrPB); len(errs) == 0 {
		t.Fatal("expected forbidden auth header X-Vault-Token in step headers to fail validation")
	}

	patchPB := Playbook{
		ID: "ok-patch", Name: "Ok patch", Scenario: ScenarioSecretLeak, Tier: TierPhoneDirect,
		Steps: []Step{{
			ID: "s1", Name: "Patch", Provider: "vercel", Action: ActionHTTPRequest,
			CredentialRef: "vc", Method: "PATCH", URL: "https://api.vercel.com/v9/projects/p1/env/e1",
		}},
	}
	if errs := Validate(patchPB); len(errs) != 0 {
		t.Fatalf("expected PATCH on phone-direct to validate, got %v", errs)
	}

	// C2 + M3: template in Command[0] and forward output ref in Command rejected
	badCmd := Playbook{
		ID: "bad-cmd", Name: "Bad host cmd", Scenario: ScenarioSecretLeak, Tier: TierHostRunbook,
		Steps: []Step{{
			ID: "s1", Name: "Run", Provider: "doppler", Action: ActionHostCommand,
			Command: []string{"{{vars.bin}}", "{{outputs.missing.val}}"},
		}},
	}
	if errs := Validate(badCmd); len(errs) < 2 {
		t.Fatalf("expected template Command[0] and forward ref errors, got %v", errs)
	}
}

func TestStoreApprovalGateAndDualKeyExecution(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	var capturedBody map[string]any
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-doppler-token-1234" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"name":"APP_KEY","value":{"computed":"old-multiline\"\nvalue"}}`)
		case http.MethodPost:
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &capturedBody)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer ts.Close()

	pb, err := BuildStarterPlaybook("doppler-dual-key-pair", map[string]string{
		"id":                   "rotate-app-key",
		"project":              "demo",
		"config":               "prd",
		"secret_name":          "APP_KEY",
		"previous_secret_name": "APP_KEY_PREVIOUS",
	})
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.Save(pb)
	if err != nil {
		t.Fatal(err)
	}
	if saved.IsApproved() {
		t.Fatal("newly saved playbook must not be pre-approved")
	}

	unapproved := Execute(context.Background(), saved, RunOptions{DryRun: false, Actor: "test"})
	if unapproved.Status != "failed" {
		t.Fatalf("expected unapproved live run to fail, got %s", unapproved.Status)
	}

	approved, err := store.Approve(saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !approved.IsApproved() {
		t.Fatal("expected playbook to be approved")
	}

	// C2: live execution must reject runtime vars override
	overrideRec := Execute(context.Background(), approved, RunOptions{
		DryRun: false, Actor: "phone:test", Vars: map[string]string{"project": "hijacked"},
	})
	if overrideRec.Status != "failed" {
		t.Fatalf("expected live run with runtime vars override to fail, got %s", overrideRec.Status)
	}

	// M2: SaveDraft must not disarm an already-approved playbook
	if _, err := store.SaveDraft(pb); err != ErrAlreadyApproved {
		t.Fatalf("expected SaveDraft to refuse overwriting armed playbook, got %v", err)
	}
	// Finding 5: ApproveExpected must reject stale SHA mismatch
	if _, err := store.ApproveExpected(saved.ID, "0000000000000000"); err == nil {
		t.Fatal("expected ApproveExpected with wrong SHA to fail")
	}

	execClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.doppler.com" {
			t.Fatalf("unexpected host %q", req.URL.Host)
		}
		recW := httptest.NewRecorder()
		ts.Config.Handler.ServeHTTP(recW, req)
		return recW.Result(), nil
	})}

	rec := Execute(context.Background(), approved, RunOptions{
		DryRun:     false,
		Actor:      "phone:test",
		HTTPClient: execClient,
		Credentials: func(ref string) (Credential, bool) {
			return Credential{ID: ref, Provider: "doppler", Token: "test-doppler-token-1234"}, true
		},
	})
	if rec.Status != "ok" {
		t.Fatalf("expected dual-key rotation ok, got %+v", rec)
	}
	secretsMap, _ := capturedBody["secrets"].(map[string]any)
	if secretsMap["APP_KEY_PREVIOUS"] != "old-multiline\"\nvalue" {
		t.Fatalf("expected JSON-escaped previous secret preserved, got %#v", secretsMap["APP_KEY_PREVIOUS"])
	}
	nextVal, _ := secretsMap["APP_KEY"].(string)
	if len(nextVal) != 64 {
		t.Fatalf("expected 64-char hex 32-byte key, got len=%d", len(nextVal))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPQCStarterTemplates(t *testing.T) {
	catalogByName := map[string]StarterInfo{}
	for _, info := range StarterCatalog() {
		catalogByName[info.Name] = info
	}
	for _, want := range []string{"doppler-age-pq-backup", "pqc-ssh-kex-hardening"} {
		info, ok := catalogByName[want]
		if !ok {
			t.Fatalf("StarterCatalog missing %q", want)
		}
		if info.Scenario != ScenarioCryptoBreak || info.Tier != TierPortalChecklist {
			t.Fatalf("starter %q has scenario=%q tier=%q, want crypto-break/portal-checklist", want, info.Scenario, info.Tier)
		}
	}

	agePB, err := BuildStarterPlaybook("doppler-age-pq-backup", map[string]string{
		"id":             "upgrade-backup-age-pq",
		"project":        "infra",
		"config":         "prd",
		"secret_name":    "BACKUP_AGE_PRIVATE_KEY",
		"recipient_name": "BACKUP_AGE_RECIPIENT",
	})
	if err != nil {
		t.Fatalf("BuildStarterPlaybook(doppler-age-pq-backup): %v", err)
	}
	if errs := Validate(agePB); len(errs) != 0 {
		t.Fatalf("doppler-age-pq-backup failed validation: %v", errs)
	}
	if agePB.Scenario != ScenarioCryptoBreak || agePB.Tier != TierPortalChecklist || len(agePB.Steps) != 1 || agePB.Steps[0].Provider != "doppler" {
		t.Fatalf("unexpected doppler-age-pq-backup structure: %+v", agePB)
	}
	ageChecklist := strings.Join(agePB.Steps[0].Checklist, "\n")
	for _, needle := range []string{"age v1.4.0+", "AGE-SECRET-KEY-PQ-1", "age1pq1", "BACKUP_AGE_PRIVATE_KEY", "BACKUP_AGE_RECIPIENT", "infra/prd"} {
		if !strings.Contains(ageChecklist, needle) {
			t.Fatalf("doppler-age-pq-backup checklist missing %q", needle)
		}
	}
	if strings.Contains(ageChecklist, "{{vars.") {
		t.Fatalf("doppler-age-pq-backup checklist still contains raw template syntax: %s", ageChecklist)
	}
	if unresolvedAge, _ := BuildStarterPlaybook("doppler-age-pq-backup", map[string]string{"id": "bad-age"}); len(Validate(unresolvedAge)) == 0 {
		t.Fatal("expected doppler-age-pq-backup without project to fail validation")
	}

	sshPB, err := BuildStarterPlaybook("pqc-ssh-kex-hardening", map[string]string{
		"id":   "harden-ssh-prod-1",
		"host": "prod-1",
	})
	if err != nil {
		t.Fatalf("BuildStarterPlaybook(pqc-ssh-kex-hardening): %v", err)
	}
	if errs := Validate(sshPB); len(errs) != 0 {
		t.Fatalf("pqc-ssh-kex-hardening failed validation: %v", errs)
	}
	if sshPB.Scenario != ScenarioCryptoBreak || sshPB.Tier != TierPortalChecklist || len(sshPB.Steps) != 1 || sshPB.Steps[0].Provider != "hetzner" {
		t.Fatalf("unexpected pqc-ssh-kex-hardening structure: %+v", sshPB)
	}
	sshChecklist := strings.Join(sshPB.Steps[0].Checklist, "\n")
	for _, needle := range []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "sshd -t", "ssh-rsa", "tailnet", "prod-1"} {
		if !strings.Contains(sshChecklist, needle) {
			t.Fatalf("pqc-ssh-kex-hardening checklist missing %q", needle)
		}
	}
	if strings.Contains(sshChecklist, "{{vars.") {
		t.Fatalf("pqc-ssh-kex-hardening checklist still contains raw template syntax: %s", sshChecklist)
	}
	awsSSH, err := BuildStarterPlaybook("pqc-ssh-kex-hardening", map[string]string{
		"id":       "harden-ssh-aws-1",
		"host":     "aws-1",
		"provider": "aws",
	})
	if err != nil || len(Validate(awsSSH)) != 0 {
		t.Fatalf("pqc-ssh-kex-hardening with aws provider failed: err=%v errs=%v", err, Validate(awsSSH))
	}
	if strings.Contains(awsSSH.Steps[0].PortalURL, "hetzner") {
		t.Fatalf("expected aws provider portalUrl override, got %q", awsSSH.Steps[0].PortalURL)
	}
	if unresolvedSSH, _ := BuildStarterPlaybook("pqc-ssh-kex-hardening", map[string]string{"id": "bad-ssh"}); len(Validate(unresolvedSSH)) == 0 {
		t.Fatal("expected pqc-ssh-kex-hardening without host to fail validation")
	}
}
