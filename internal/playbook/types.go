package playbook

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

type Tier string

const (
	TierPhoneDirect     Tier = "phone-direct"
	TierHostRunbook     Tier = "host-runbook"
	TierPortalChecklist Tier = "portal-checklist"
)

type Scenario string

const (
	ScenarioStolenDevice Scenario = "stolen-device"
	ScenarioVPSBreach    Scenario = "vps-breach"
	ScenarioSecretLeak   Scenario = "secret-leak"
	ScenarioOffboarding  Scenario = "offboarding"
	ScenarioCryptoBreak  Scenario = "crypto-break"
	ScenarioRoutine      Scenario = "routine"
)

type ActionType string

const (
	ActionHTTPRequest     ActionType = "http.request"
	ActionAWSSigV4        ActionType = "aws.sigv4"
	ActionGenerateSecret  ActionType = "generate.secret"
	ActionPortalChecklist ActionType = "portal.checklist"
	ActionHostCommand     ActionType = "host.command"
)

type GenerateSpec struct {
	Kind     string `json:"kind,omitempty"`
	Bytes    int    `json:"bytes"`
	Encoding string `json:"encoding"`
	Prefix   string `json:"prefix,omitempty"`
}

type Step struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Provider        string            `json:"provider"`
	Action          ActionType        `json:"action"`
	CredentialRef   string            `json:"credentialRef,omitempty"`
	Method          string            `json:"method,omitempty"`
	URL             string            `json:"url,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	AWSService      string            `json:"awsService,omitempty"`
	AWSRegion       string            `json:"awsRegion,omitempty"`
	Generate        *GenerateSpec     `json:"generate,omitempty"`
	Extract         map[string]string `json:"extract,omitempty"`
	ExpectedStatus  []int             `json:"expectedStatus,omitempty"`
	DryRunMethod    string            `json:"dryRunMethod,omitempty"`
	DryRunURL       string            `json:"dryRunUrl,omitempty"`
	DryRunBody      string            `json:"dryRunBody,omitempty"`
	PortalURL       string            `json:"portalUrl,omitempty"`
	Checklist       []string          `json:"checklist,omitempty"`
	Command         []string          `json:"command,omitempty"`
	DependsOn       []string          `json:"dependsOn,omitempty"`
	ContinueOnError bool              `json:"continueOnError,omitempty"`
}

type Playbook struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Scenario       Scenario          `json:"scenario"`
	Tier           Tier              `json:"tier"`
	Description    string            `json:"description"`
	Order          int               `json:"order"`
	Vars           map[string]string `json:"vars,omitempty"`
	Steps          []Step            `json:"steps"`
	ApprovedSHA256 string            `json:"approvedSha256,omitempty"`
	ApprovedAt     *time.Time        `json:"approvedAt,omitempty"`
	UpdatedAt      time.Time         `json:"updatedAt"`
}

type canonicalPlaybook struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Scenario    Scenario          `json:"scenario"`
	Tier        Tier              `json:"tier"`
	Description string            `json:"description"`
	Order       int               `json:"order"`
	Vars        map[string]string `json:"vars,omitempty"`
	Steps       []Step            `json:"steps"`
}

func (p Playbook) CanonicalJSON() ([]byte, error) {
	c := canonicalPlaybook{
		ID:          p.ID,
		Name:        p.Name,
		Scenario:    p.Scenario,
		Tier:        p.Tier,
		Description: p.Description,
		Order:       p.Order,
		Vars:        p.Vars,
		Steps:       p.Steps,
	}
	return json.Marshal(c)
}

func (p Playbook) CanonicalSHA256() (string, error) {
	raw, err := p.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (p Playbook) IsApproved() bool {
	if p.ApprovedSHA256 == "" {
		return false
	}
	cur, err := p.CanonicalSHA256()
	return err == nil && cur == p.ApprovedSHA256
}

type StepResult struct {
	StepID     string    `json:"stepId"`
	Name       string    `json:"name"`
	Provider   string    `json:"provider"`
	Status     string    `json:"status"`
	HTTPStatus int       `json:"httpStatus,omitempty"`
	Message    string    `json:"message,omitempty"`
	StartedAt  time.Time `json:"startedAt"`
	EndedAt    time.Time `json:"endedAt"`
}

type RunReceipt struct {
	RunID       string       `json:"runId"`
	PlaybookID  string       `json:"playbookId"`
	PlaybookSHA string       `json:"playbookSha"`
	DryRun      bool         `json:"dryRun"`
	Actor       string       `json:"actor"`
	Status      string       `json:"status"`
	StartedAt   time.Time    `json:"startedAt"`
	EndedAt     time.Time    `json:"endedAt"`
	Steps       []StepResult `json:"steps"`
}
