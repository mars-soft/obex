package playbook

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

type Credential struct {
	ID           string
	Provider     string
	Token        string
	SecretKey    string
	SessionToken string
	CustomHosts  []string
}

type CredentialLookup func(ref string) (Credential, bool)

type StepProgress struct {
	StepID  string
	Status  string
	Message string
}

type RunOptions struct {
	DryRun               bool
	DisallowHostCommands bool
	Actor                string
	Vars                 map[string]string
	Credentials          CredentialLookup
	HTTPClient           *http.Client
	Now                  func() time.Time
	OnStep               func(StepProgress)
}

func emitStep(fn func(StepProgress), stepID, status, msg string) {
	if fn != nil {
		fn(StepProgress{StepID: stepID, Status: status, Message: msg})
	}
}

func Execute(ctx context.Context, pb Playbook, opts RunOptions) RunReceipt {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	sha, _ := pb.CanonicalSHA256()
	rec := RunReceipt{
		RunID:       fmt.Sprintf("run-%d", nowFn().UnixNano()),
		PlaybookID:  pb.ID,
		PlaybookSHA: sha,
		DryRun:      opts.DryRun,
		Actor:       opts.Actor,
		Status:      "ok",
		StartedAt:   nowFn(),
	}

	if errs := Validate(pb); len(errs) > 0 {
		rec.Status = "failed"
		rec.Steps = append(rec.Steps, StepResult{
			StepID: "validate", Name: "Validate playbook", Status: "failed",
			Message: strings.Join(errs, "; "), StartedAt: nowFn(), EndedAt: nowFn(),
		})
		rec.EndedAt = nowFn()
		return rec
	}

	if len(opts.Vars) > 0 {
		rec.Status = "failed"
		rec.Steps = append(rec.Steps, StepResult{
			StepID: "approval", Name: "Verify approved variables", Status: "failed",
			Message:   "runtime vars override is forbidden; declare exact vars inside the playbook",
			StartedAt: nowFn(), EndedAt: nowFn(),
		})
		rec.EndedAt = nowFn()
		return rec
	}

	if !opts.DryRun && !pb.IsApproved() {
		rec.Status = "failed"
		rec.Steps = append(rec.Steps, StepResult{
			StepID: "approval", Name: "Verify SHA-256 approval", Status: "failed",
			Message:   "playbook is not approved or hash changed since approval",
			StartedAt: nowFn(), EndedAt: nowFn(),
		})
		rec.EndedAt = nowFn()
		return rec
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout:   20 * time.Second,
			Transport: NewSafeHTTPTransport(nil),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	vars := map[string]string{}
	for k, v := range pb.Vars {
		vars[k] = v
	}
	outputs := map[string]string{}
	var redactValues []string

	for _, st := range pb.Steps {
		sr := StepResult{
			StepID: st.ID, Name: st.Name, Provider: st.Provider, StartedAt: nowFn(),
		}
		emitStep(opts.OnStep, st.ID, "RUNNING", map[bool]string{true: "preflight...", false: "executing..."}[opts.DryRun])
		var err error
		switch st.Action {
		case ActionGenerateSecret:
			val, gerr := generateSecretValue(st.Generate)
			if gerr != nil {
				err = gerr
			} else {
				outputs[st.ID+".value"] = val
				redactValues = append(redactValues, val)
				sr.Status = "ok"
				sr.Message = fmt.Sprintf("generated %d random bytes", st.Generate.Bytes)
			}
		case ActionPortalChecklist:
			sr.Status = "manual_required"
			sr.Message = fmt.Sprintf("open %s (%d checklist items)", st.PortalURL, len(st.Checklist))
		case ActionHTTPRequest, ActionAWSSigV4:
			var code int
			code, err = executeHTTPStep(ctx, client, st, vars, outputs, opts, nowFn(), &redactValues)
			sr.HTTPStatus = code
			if err == nil {
				if opts.DryRun {
					sr.Status = "dry_run_ok"
					if code == 0 && st.DryRunURL == "" {
						sr.Message = "no preflight URL (skipped)"
					} else {
						sr.Message = fmt.Sprintf("preflight HTTP %d", code)
					}
				} else {
					sr.Status = "ok"
					sr.Message = fmt.Sprintf("HTTP %d", code)
				}
			}
		case ActionHostCommand:
			if opts.DisallowHostCommands {
				err = errors.New("host.command steps can only run on the host daemon")
			} else if opts.DryRun {
				sr.Status = "dry_run_ok"
				sr.Message = fmt.Sprintf("would run %s (%d args)", st.Command[0], len(st.Command)-1)
			} else {
				err = executeHostCommand(ctx, st.Command, vars, outputs, redactValues)
				if err == nil {
					sr.Status = "ok"
					sr.Message = "command succeeded"
				}
			}
		default:
			err = fmt.Errorf("unsupported action %q", st.Action)
		}

		sr.EndedAt = nowFn()
		if err != nil {
			sr.Status = "failed"
			sr.Message = scrubSecrets(err.Error(), redactValues)
			emitStep(opts.OnStep, st.ID, "FAILED", sr.Message)
			rec.Steps = append(rec.Steps, sr)
			if !st.ContinueOnError {
				rec.Status = "failed"
				break
			}
			rec.Status = "partial"
		} else {
			uiStatus := "OK"
			if sr.Status == "manual_required" {
				uiStatus = "PORTAL"
			}
			emitStep(opts.OnStep, st.ID, uiStatus, sr.Message)
			rec.Steps = append(rec.Steps, sr)
		}
	}

	for k := range outputs {
		delete(outputs, k)
	}
	rec.EndedAt = nowFn()
	return rec
}

func executeHTTPStep(
	ctx context.Context,
	client *http.Client,
	st Step,
	vars, outputs map[string]string,
	opts RunOptions,
	now time.Time,
	redactValues *[]string,
) (int, error) {
	method := st.Method
	rawURL := st.URL
	rawBody := st.Body
	if opts.DryRun {
		if st.DryRunURL == "" {
			return 0, nil
		}
		if err := validateDryRunSpec(st, vars); err != nil {
			return 0, err
		}
		method = st.DryRunMethod
		if method == "" {
			method = http.MethodGet
		}
		rawURL = st.DryRunURL
		rawBody = ""
	}

	resolvedURL, err := interpolate(rawURL, vars, outputs, modeURL)
	if err != nil {
		return 0, err
	}
	if opts.DryRun {
		if err := validateDryRunURL(st.Action, st.Provider, method, resolvedURL, st.DryRunBody, vars, true); err != nil {
			return 0, err
		}
	}
	trimmedBody := strings.TrimSpace(rawBody)
	bodyMode := modePlain
	if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
		bodyMode = modeJSON
	}
	resolvedBody, err := interpolate(rawBody, vars, outputs, bodyMode)
	if err != nil {
		return 0, err
	}

	if opts.Credentials == nil {
		return 0, fmt.Errorf("no credential provider configured for %q", st.CredentialRef)
	}
	cred, ok := opts.Credentials(st.CredentialRef)
	if !ok {
		return 0, fmt.Errorf("vault credential %q not found", st.CredentialRef)
	}
	if cred.Provider != "" && !strings.EqualFold(cred.Provider, st.Provider) {
		return 0, fmt.Errorf("credential %q belongs to provider %q, not %q", st.CredentialRef, cred.Provider, st.Provider)
	}
	if cred.Token != "" {
		*redactValues = append(*redactValues, cred.Token)
	}
	if cred.SecretKey != "" {
		*redactValues = append(*redactValues, cred.SecretKey)
	}
	if cred.SessionToken != "" {
		*redactValues = append(*redactValues, cred.SessionToken)
	}
	if err := ValidateProviderURL(st.Provider, resolvedURL, cred.CustomHosts); err != nil {
		return 0, err
	}

	spec, ok := LookupProvider(st.Provider)
	if !ok {
		return 0, fmt.Errorf("unknown provider %q", st.Provider)
	}

	var bodyBytes []byte
	if resolvedBody != "" {
		bodyBytes = []byte(resolvedBody)
	}
	reqCtx := WithAllowPrivateHost(ctx, spec.AllowCustomHost && IsCustomHostTarget(resolvedURL, cred.CustomHosts))
	req, err := http.NewRequestWithContext(reqCtx, method, resolvedURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, err
	}
	if opts.DryRun {
		req.Header.Set("Accept", "application/json")
	} else {
		for k, v := range st.Headers {
			if isForbiddenStepHeader(k) {
				return 0, fmt.Errorf("forbidden auth header %q in step headers", k)
			}
			rv, err := interpolate(v, vars, outputs, modePlain)
			if err != nil {
				return 0, err
			}
			req.Header.Set(k, rv)
		}
	}
	if len(bodyBytes) > 0 && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	if st.Action == ActionAWSSigV4 {
		SignAWSV4(req, bodyBytes, AWSCredentials{
			AccessKeyID:     cred.Token,
			SecretAccessKey: cred.SecretKey,
			SessionToken:    cred.SessionToken,
		}, st.AWSRegion, st.AWSService, now)
	} else {
		applyAuthHeader(req, spec, cred)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))

	if !statusAccepted(resp.StatusCode, st.ExpectedStatus) {
		return resp.StatusCode, fmt.Errorf("HTTP %d from %s", resp.StatusCode, st.Provider)
	}
	if !opts.DryRun && len(st.Extract) > 0 {
		for outKey, pathExpr := range st.Extract {
			val, ok := extractField(respBody, pathExpr)
			if !ok {
				return resp.StatusCode, fmt.Errorf("could not extract %q from %s response", pathExpr, st.Provider)
			}
			outputs[st.ID+"."+outKey] = val
			*redactValues = append(*redactValues, val)
		}
	}
	return resp.StatusCode, nil
}

func applyAuthHeader(req *http.Request, spec ProviderSpec, cred Credential) {
	switch spec.AuthMode {
	case AuthBasic:
		encoded := base64.StdEncoding.EncodeToString([]byte(cred.Token))
		req.Header.Set("Authorization", "Basic "+encoded)
	case AuthBearer:
		req.Header.Set("Authorization", "Bearer "+cred.Token)
	case AuthHeader:
		hdr := spec.AuthHeader
		if hdr == "" {
			hdr = "Authorization"
		}
		req.Header.Set(hdr, spec.AuthPrefix+cred.Token)
	}
}

func statusAccepted(code int, expected []int) bool {
	if len(expected) == 0 {
		return code >= 200 && code < 300
	}
	for _, want := range expected {
		if code == want {
			return true
		}
	}
	return false
}

func executeHostCommand(ctx context.Context, argv []string, vars, outputs map[string]string, secrets []string) error {
	resolved := make([]string, len(argv))
	for i, arg := range argv {
		v, err := interpolate(arg, vars, outputs, modePlain)
		if err != nil {
			return err
		}
		resolved[i] = v
	}
	cmd := exec.CommandContext(ctx, resolved[0], resolved[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, scrubSecrets(strings.TrimSpace(string(out)), secrets))
	}
	return nil
}
