package remote

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/mars-soft/obex/internal/connectors"
	"github.com/mars-soft/obex/internal/engine"
	"github.com/mars-soft/obex/internal/inventory"
)

const (
	defaultPerBrokerConcurrency = 2
	defaultMaxRateRetries       = 3
)

type AuthPrompt struct {
	JobID         string `json:"jobId"`
	Connector     string `json:"connector"`
	DisplayName   string `json:"displayName"`
	Mode          string `json:"mode"`
	EnvVar        string `json:"envVar,omitempty"`
	URL           string `json:"url"`
	Instructions  string `json:"instructions"`
	AffectedCount int    `json:"affectedCount"`
	StepIndex     int    `json:"stepIndex"`
	TotalSteps    int    `json:"totalSteps"`
	ErrorMessage  string `json:"errorMessage,omitempty"`
}

type AuthSubmission struct {
	Connector string `json:"connector"`
	Token     string `json:"token"`
	Skip      bool   `json:"skip"`
}

type JobSnapshot struct {
	ID             string      `json:"id"`
	ProfileName    string      `json:"profileName"`
	DryRun         bool        `json:"dryRun"`
	Status         string      `json:"status"`
	Total          int         `json:"total"`
	Completed      int         `json:"completed"`
	Succeeded      int         `json:"succeeded"`
	Failed         int         `json:"failed"`
	Skipped        int         `json:"skipped"`
	CurrentMessage string      `json:"currentMessage"`
	ActivePrompt   *AuthPrompt `json:"activePrompt,omitempty"`
	PendingBrokers []string    `json:"pendingBrokers,omitempty"`
	FailedAssetIDs []string    `json:"failedAssetIds,omitempty"`
}

type activeSwapJob struct {
	mu     sync.Mutex
	snap   JobSnapshot
	cancel context.CancelFunc
	authCh chan AuthSubmission
	doneCh chan struct{}
	report engine.ExecutionReport
}

type JobManager struct {
	store    *inventory.Store
	registry *connectors.Registry
	tokens   *TokenStore
	hub      *EventHub
	onFinish func(engine.ExecutionReport)

	mu              sync.Mutex
	active          *activeSwapJob
	exclusiveActive bool
	maxRetries      int
	baseBackoff     time.Duration
	brokerConcLimit int
}

func NewJobManager(store *inventory.Store, reg *connectors.Registry, tokens *TokenStore, hub *EventHub, onFinish func(engine.ExecutionReport)) *JobManager {
	return &JobManager{
		store:           store,
		registry:        reg,
		tokens:          tokens,
		hub:             hub,
		onFinish:        onFinish,
		maxRetries:      defaultMaxRateRetries,
		baseBackoff:     1200 * time.Millisecond,
		brokerConcLimit: defaultPerBrokerConcurrency,
	}
}

func (m *JobManager) CurrentSnapshot() *JobSnapshot {
	m.mu.Lock()
	job := m.active
	m.mu.Unlock()
	if job == nil {
		return nil
	}
	return job.snapshotCopy()
}

func (j *activeSwapJob) snapshotCopy() *JobSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := j.snap
	if j.snap.ActivePrompt != nil {
		p := *j.snap.ActivePrompt
		cp.ActivePrompt = &p
	}
	return &cp
}

type SwapOptions struct {
	Actor           string
	DryRun          bool
	InteractiveAuth bool
	Immediate       bool
	GracePeriod     time.Duration
	FullCycle       bool
	PaceDelay       time.Duration
}

func (m *JobManager) Start(plan engine.SwapPlan, actor string, dryRun bool, interactiveAuth bool) (*activeSwapJob, error) {
	return m.StartWithOptions(plan, SwapOptions{
		Actor:           actor,
		DryRun:          dryRun,
		InteractiveAuth: interactiveAuth,
		Immediate:       plan.ProfileName == "symmetric-lockdown",
	})
}

func (m *JobManager) TryBeginExclusive() (func(), error) {
	m.mu.Lock()
	if m.active != nil {
		id := m.active.snap.ID
		m.mu.Unlock()
		return nil, fmt.Errorf("a rotation job (%s) is already running", id)
	}
	if m.exclusiveActive {
		m.mu.Unlock()
		return nil, fmt.Errorf("another retire operation is already in progress")
	}
	m.exclusiveActive = true
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.exclusiveActive = false
			m.mu.Unlock()
		})
	}, nil
}

func (m *JobManager) StartWithOptions(plan engine.SwapPlan, opts SwapOptions) (*activeSwapJob, error) {
	if plan.ProfileName == "symmetric-lockdown" {
		opts.Immediate = true
	}
	m.mu.Lock()
	if m.active != nil {
		id := m.active.snap.ID
		m.mu.Unlock()
		return nil, fmt.Errorf("a rotation job (%s) is already running; cancel it first", id)
	}
	if m.exclusiveActive {
		m.mu.Unlock()
		return nil, fmt.Errorf("a key retire operation is currently running; try again shortly")
	}
	ctx, cancel := context.WithCancel(context.Background())
	autoCount := 0
	for _, a := range plan.Actions {
		if a.Automated {
			autoCount++
		}
	}
	job := &activeSwapJob{
		snap: JobSnapshot{
			ID:             randomJobID(),
			ProfileName:    plan.ProfileName,
			DryRun:         opts.DryRun,
			Status:         "running",
			Total:          autoCount,
			CurrentMessage: "Starting rotation…",
		},
		cancel: cancel,
		authCh: make(chan AuthSubmission, 1),
		doneCh: make(chan struct{}),
	}
	m.active = job
	m.mu.Unlock()

	m.publishUpdate(job)
	go m.runJob(ctx, job, plan, opts)
	return job, nil
}

func (m *JobManager) Cancel(jobID string) error {
	m.mu.Lock()
	job := m.active
	m.mu.Unlock()
	if job == nil {
		return fmt.Errorf("no active job %q", jobID)
	}
	job.mu.Lock()
	if (jobID != "" && job.snap.ID != jobID) || job.snap.Status == "completed" || job.snap.Status == "cancelled" {
		job.mu.Unlock()
		return fmt.Errorf("no active job %q", jobID)
	}
	job.snap.Status = "cancelling"
	job.snap.CurrentMessage = "Cancelling safely…"
	job.snap.ActivePrompt = nil
	job.mu.Unlock()
	m.publishUpdate(job)
	job.cancel()
	return nil
}

func (m *JobManager) SubmitAuth(jobID string, sub AuthSubmission) error {
	m.mu.Lock()
	job := m.active
	m.mu.Unlock()
	if job == nil {
		return fmt.Errorf("no active job %q", jobID)
	}
	job.mu.Lock()
	if jobID != "" && job.snap.ID != jobID {
		job.mu.Unlock()
		return fmt.Errorf("no active job %q", jobID)
	}
	prompt := job.snap.ActivePrompt
	job.mu.Unlock()
	if prompt == nil {
		return fmt.Errorf("job %q is not waiting for authentication", jobID)
	}
	if sub.Connector == "" {
		sub.Connector = prompt.Connector
	}
	if sub.Connector != prompt.Connector {
		return fmt.Errorf("job is waiting for %s, not %s", prompt.Connector, sub.Connector)
	}
	select {
	case job.authCh <- sub:
		return nil
	default:
		return fmt.Errorf("auth submission already pending")
	}
}

func (m *JobManager) runJob(ctx context.Context, job *activeSwapJob, plan engine.SwapPlan, opts SwapOptions) {
	var sessionPrev map[string]string
	var jobAppliedEnv []struct{ k, prev string }
	if m.tokens != nil {
		sessionPrev = m.tokens.ApplySessionEnv()
	}
	var restoreOnce sync.Once
	restoreJobEnv := func() {
		restoreOnce.Do(func() {
			if m.tokens != nil {
				for i := len(jobAppliedEnv) - 1; i >= 0; i-- {
					m.tokens.RestoreEnv(jobAppliedEnv[i].k, jobAppliedEnv[i].prev)
				}
				m.tokens.RestoreSessionEnv(sessionPrev)
			}
		})
	}
	defer func() {
		restoreJobEnv()
		m.mu.Lock()
		if m.active == job {
			m.active = nil
		}
		m.mu.Unlock()
		close(job.doneCh)
	}()

	actor := opts.Actor
	dryRun := opts.DryRun
	interactiveAuth := opts.InteractiveAuth
	started := time.Now().UTC()
	var resultsMu sync.Mutex
	var results []engine.ActionResult
	var updatedAssets []inventory.Asset
	var failedIDs []string
	blockedByBroker := map[string][]engine.PlanAction{}
	blockedErr := map[string]string{}

	byBroker := map[string][]engine.PlanAction{}
	for _, act := range plan.Actions {
		if !act.Automated {
			results = append(results, engine.ActionResult{
				AssetID: act.Asset.ID, AssetName: act.Asset.Name, Status: "skipped",
				BeforeAlg: act.Asset.CurrentAlg, AfterAlg: act.TargetAlg, Detail: act.BlockedMsg,
			})
			job.mu.Lock()
			job.snap.Skipped++
			job.mu.Unlock()
			continue
		}
		byBroker[act.Asset.Connector] = append(byBroker[act.Asset.Connector], act)
	}

	var wg sync.WaitGroup
	for brokerName, acts := range byBroker {
		wg.Add(1)
		go func(connectorName string, brokerActs []engine.PlanAction) {
			defer wg.Done()
			m.runBrokerBatch(ctx, job, connectorName, brokerActs, opts, interactiveAuth, &resultsMu, &results, &updatedAssets, &failedIDs, blockedByBroker, blockedErr)
		}(brokerName, acts)
	}
	wg.Wait()

	if interactiveAuth && len(blockedByBroker) > 0 && ctx.Err() == nil {
		m.processAuthQueue(ctx, job, opts, &resultsMu, &results, &updatedAssets, &failedIDs, blockedByBroker, blockedErr, &jobAppliedEnv)
	}

	if !dryRun && len(updatedAssets) > 0 {
		_, _ = m.store.UpsertAssets(updatedAssets)
	}

	succeeded, failed, skipped := 0, 0, 0
	for _, r := range results {
		switch r.Status {
		case "ok":
			succeeded++
		case "skipped":
			skipped++
		default:
			failed++
		}
	}
	report := engine.ExecutionReport{
		ProfileName: plan.ProfileName,
		DryRun:      dryRun,
		Actor:       actor,
		StartedAt:   started,
		CompletedAt: time.Now().UTC(),
		Succeeded:   succeeded,
		Failed:      failed,
		Skipped:     skipped,
		Results:     results,
	}

	restoreJobEnv()

	m.mu.Lock()
	if m.active == job {
		m.active = nil
	}
	m.mu.Unlock()

	job.mu.Lock()
	job.report = report
	job.snap.ActivePrompt = nil
	job.snap.PendingBrokers = nil
	job.snap.Succeeded = succeeded
	job.snap.Failed = failed
	job.snap.Skipped = skipped
	job.snap.FailedAssetIDs = failedIDs
	if ctx.Err() != nil {
		job.snap.Status = "cancelled"
		job.snap.CurrentMessage = fmt.Sprintf("Cancelled · %d rotated", succeeded)
	} else {
		job.snap.Status = "completed"
		job.snap.CurrentMessage = fmt.Sprintf("Done · %d passed", succeeded)
	}
	job.mu.Unlock()

	if m.onFinish != nil {
		m.onFinish(report)
	}
	m.publishUpdate(job)
}

func (m *JobManager) processAuthQueue(
	ctx context.Context,
	job *activeSwapJob,
	opts SwapOptions,
	resultsMu *sync.Mutex,
	results *[]engine.ActionResult,
	updatedAssets *[]inventory.Asset,
	failedIDs *[]string,
	blockedByBroker map[string][]engine.PlanAction,
	blockedErr map[string]string,
	jobAppliedEnv *[]struct{ k, prev string },
) {
	brokers := make([]string, 0, len(blockedByBroker))
	for b := range blockedByBroker {
		brokers = append(brokers, b)
	}
	sort.Strings(brokers)
	totalSteps := len(brokers)

	for idx, brokerName := range brokers {
		pausedActs := blockedByBroker[brokerName]
		if ctx.Err() != nil {
			resultsMu.Lock()
			for _, act := range pausedActs {
				*results = append(*results, cancelledResult(act))
				*failedIDs = append(*failedIDs, act.Asset.ID)
			}
			resultsMu.Unlock()
			continue
		}

		spec := connectors.BrokerAuthSpec(brokerName)
		job.mu.Lock()
		jobID := job.snap.ID
		prompt := &AuthPrompt{
			JobID:         jobID,
			Connector:     brokerName,
			DisplayName:   spec.DisplayName,
			Mode:          spec.Mode,
			EnvVar:        spec.EnvVar,
			URL:           spec.URL,
			Instructions:  spec.Instructions,
			AffectedCount: len(pausedActs),
			StepIndex:     idx + 1,
			TotalSteps:    totalSteps,
			ErrorMessage:  "Authentication required for " + spec.DisplayName,
		}
		if job.snap.Status != "cancelling" {
			job.snap.Status = "awaiting_auth"
			job.snap.ActivePrompt = prompt
			job.snap.PendingBrokers = brokers[idx:]
			job.snap.CurrentMessage = fmt.Sprintf("Sign in to %s (%d of %d)", spec.DisplayName, idx+1, totalSteps)
		}
		job.mu.Unlock()
		m.publishUpdate(job)

		select {
		case <-ctx.Done():
			resultsMu.Lock()
			for _, act := range pausedActs {
				*results = append(*results, cancelledResult(act))
				*failedIDs = append(*failedIDs, act.Asset.ID)
			}
			resultsMu.Unlock()
		case sub := <-job.authCh:
			job.mu.Lock()
			job.snap.ActivePrompt = nil
			if job.snap.Status != "cancelling" {
				job.snap.Status = "running"
			}
			job.mu.Unlock()
			if sub.Skip {
				resultsMu.Lock()
				for _, act := range pausedActs {
					*results = append(*results, engine.ActionResult{
						AssetID: act.Asset.ID, AssetName: act.Asset.Name, Status: "skipped",
						BeforeAlg: act.Asset.CurrentAlg, AfterAlg: act.TargetAlg, Detail: "skipped broker sign-in",
					})
				}
				resultsMu.Unlock()
				job.mu.Lock()
				job.snap.Skipped += len(pausedActs)
				job.snap.Completed += len(pausedActs)
				job.snap.CurrentMessage = fmt.Sprintf("Skipped %s", spec.DisplayName)
				job.mu.Unlock()
				m.publishUpdate(job)
				continue
			}
			var prevEnv string
			if sub.Token != "" && spec.EnvVar != "" && m.tokens != nil {
				prevEnv = m.tokens.SetEnvTemporary(spec.EnvVar, sub.Token)
			}
			beforeSucc := 0
			job.mu.Lock()
			beforeSucc = job.snap.Succeeded
			job.snap.CurrentMessage = fmt.Sprintf("Retrying %s (%d keys)…", spec.DisplayName, len(pausedActs))
			job.mu.Unlock()
			m.publishUpdate(job)
			m.runBrokerBatch(ctx, job, brokerName, pausedActs, opts, false, resultsMu, results, updatedAssets, failedIDs, nil, nil)
			job.mu.Lock()
			grew := job.snap.Succeeded > beforeSucc
			job.mu.Unlock()
			if sub.Token != "" && spec.EnvVar != "" && m.tokens != nil {
				if grew {
					_ = m.tokens.Set(spec.EnvVar, sub.Token)
					*jobAppliedEnv = append(*jobAppliedEnv, struct{ k, prev string }{spec.EnvVar, prevEnv})
				} else {
					m.tokens.RestoreEnv(spec.EnvVar, prevEnv)
				}
			}
		}
	}
}

func randomJobID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "job-" + hex.EncodeToString(b)
}
