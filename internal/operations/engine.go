package operations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/logging"
	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	pemPrivateKeyPattern = regexp.MustCompile(`(?is)-----BEGIN[^-]*PRIVATE KEY-----.*?(?:-----END[^-]*PRIVATE KEY-----|$)`)
	urlCredsPattern      = regexp.MustCompile(`(?i)(https?|postgres(?:ql)?|mysql|redis|amqp)://([^:\s/@]+):([^@\s/]+)@`)
	bearerTokenPattern   = regexp.MustCompile(`(?i)\b(Bearer)\s+[A-Za-z0-9._\-~+/]+=*`)
	githubTokenPattern   = regexp.MustCompile(`\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{8,}`)
	kvSecretPattern      = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_ ]?key|auth[_-]?token|credential|dsn|authorization)(\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)`)
)

// RedactLogLine masks secret material (tokens, passwords, private keys, DSNs, URL credentials) in log lines.
func RedactLogLine(line string) string {
	if line == "" {
		return ""
	}
	redacted := pemPrivateKeyPattern.ReplaceAllString(line, logging.RedactedPlaceholder)
	redacted = urlCredsPattern.ReplaceAllString(redacted, "$1://$2:"+logging.RedactedPlaceholder+"@")
	redacted = bearerTokenPattern.ReplaceAllString(redacted, "$1 "+logging.RedactedPlaceholder)
	redacted = githubTokenPattern.ReplaceAllString(redacted, logging.RedactedPlaceholder)
	redacted = kvSecretPattern.ReplaceAllString(redacted, "${1}${2}"+logging.RedactedPlaceholder)
	return redacted
}

// Engine orchestrates durable operation queuing, locking, dispatch, leases, retries, cancellation, and recovery.
type Engine struct {
	store              Store
	dispatcher         Dispatcher
	audit              *audit.Recorder
	payloadValidator   PayloadValidator
	leaseDuration      time.Duration
	heartbeatInterval  time.Duration
	cancelPollInterval time.Duration
	now                func() time.Time
}

// NewEngine constructs an operation Engine from cfg.
func NewEngine(cfg EngineConfig) *Engine {
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}

	recorder := cfg.AuditRecorder
	if recorder == nil && cfg.AuditStore != nil {
		recorder = audit.NewRecorder(cfg.AuditStore)
	}

	leaseDur := cfg.LeaseDuration
	if leaseDur <= 0 {
		leaseDur = DefaultLeaseDuration
	}
	hbInterval := cfg.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	if hbInterval >= leaseDur {
		hbInterval = max(leaseDur/3, 10*time.Millisecond)
	}
	cancelPoll := cfg.CancelPollInterval
	if cancelPoll <= 0 {
		cancelPoll = DefaultCancelPollInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Engine{
		store:              store,
		dispatcher:         cfg.Dispatcher,
		audit:              recorder,
		payloadValidator:   cfg.PayloadValidator,
		leaseDuration:      leaseDur,
		heartbeatInterval:  hbInterval,
		cancelPollInterval: cancelPoll,
		now:                nowFn,
	}
}

// Enqueue validates, redacts inputs, and persists a new durable operation or returns an existing one on duplicate IdempotencyKey.
func (e *Engine) Enqueue(ctx context.Context, req CreateRequest) (Operation, bool, error) {
	if strings.TrimSpace(req.OrganizationID) == "" {
		return Operation{}, false, ErrInvalidOrganization
	}
	if !req.Type.IsAllowlisted() {
		return Operation{}, false, ErrInvalidOperation
	}
	if strings.TrimSpace(req.IdempotencyKey) == "" {
		return Operation{}, false, ErrInvalidIdempotencyKey
	}
	if len(req.Payload) > 0 && !json.Valid(req.Payload) {
		return Operation{}, false, ErrInvalidPayload
	}
	if e.payloadValidator != nil {
		if err := e.payloadValidator(req.Type, req.Payload); err != nil {
			return Operation{}, false, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
		}
	}

	timeout := req.TimeoutSeconds
	if timeout <= 0 {
		timeout = DefaultTimeoutSeconds
	} else if timeout > MaxTimeoutSeconds {
		timeout = MaxTimeoutSeconds
	}

	retryable := req.Retryable && contracts.IsRetryableOperation(req.Type)
	maxAttempts := 1
	if retryable && req.MaxAttempts > 1 {
		maxAttempts = req.MaxAttempts
	}

	lockKey := strings.TrimSpace(req.ResourceLockKey)
	if lockKey == "" && req.ServerID != "" {
		lockKey = "server:" + req.ServerID
	}

	redactedInput := redactInput(req.ParamsForRedaction, req.Payload)
	now := e.now().UTC()

	var auditEventID string
	if e.audit != nil {
		auditEventID = newUUID()
	}

	op := Operation{
		ID:              newUUID(),
		OrganizationID:  req.OrganizationID,
		ProjectID:       req.ProjectID,
		ServerID:        req.ServerID,
		OperationType:   req.Type,
		IdempotencyKey:  req.IdempotencyKey,
		ResourceLockKey: lockKey,
		State:           contracts.JobStateQueued,
		Payload:         json.RawMessage(slices.Clone(req.Payload)),
		RedactedInput:   redactedInput,
		ResultSummary:   map[string]any{},
		TimeoutSeconds:  timeout,
		Attempt:         0,
		MaxAttempts:     maxAttempts,
		Retryable:       retryable,
		CreatedByUserID: req.CreatedByUserID,
		ActorRole:       req.ActorRole,
		ConfirmationID:  req.ConfirmationID,
		AuditEventID:    auditEventID,
		CreatedAt:       now,
	}

	stored, created, err := e.store.CreateOrGetByIdempotency(ctx, op)
	if err != nil {
		return Operation{}, false, err
	}
	if !created {
		return stored, false, nil
	}

	_ = e.store.AppendProgress(ctx, ProgressEvent{
		OperationID: stored.ID,
		Step:        "queued",
		Message:     "operation queued",
		Percent:     0,
		OccurredAt:  now,
	})

	e.recordAudit(ctx, audit.Event{
		ID:             stored.AuditEventID,
		OccurredAt:     now,
		OrganizationID: stored.OrganizationID,
		ProjectID:      stored.ProjectID,
		ServerID:       stored.ServerID,
		ActorUserID:    stored.CreatedByUserID,
		ActorRole:      stored.ActorRole,
		Action:         "operation.queued",
		ResourceType:   "operation",
		ResourceID:     stored.ID,
		OperationID:    stored.ID,
		ConfirmationID: stored.ConfirmationID,
		RedactedParams: stored.RedactedInput,
		Outcome:        audit.OutcomeSucceeded,
	})

	return stored, true, nil
}

// Get retrieves an operation scoped to orgID.
func (e *Engine) Get(ctx context.Context, orgID, opID string) (Operation, error) {
	return e.store.Get(ctx, orgID, opID)
}

// ListByOrganization returns recent operations for orgID.
func (e *Engine) ListByOrganization(ctx context.Context, orgID string, limit int) ([]Operation, error) {
	return e.store.ListByOrganization(ctx, orgID, limit)
}

// ListLogs returns streamed log entries after afterSeq for an operation scoped to orgID.
func (e *Engine) ListLogs(ctx context.Context, orgID, opID string, afterSeq int) ([]LogEntry, error) {
	return e.store.ListLogs(ctx, orgID, opID, afterSeq)
}

// ListEvents returns progress events after afterSeq for an operation scoped to orgID.
func (e *Engine) ListEvents(ctx context.Context, orgID, opID string, afterSeq int) ([]ProgressEvent, error) {
	return e.store.ListEvents(ctx, orgID, opID, afterSeq)
}

// RunNext claims the next available unlocked Queued operation, runs it with lease heartbeats, timeout, and cancel monitoring, and persists the outcome.
func (e *Engine) RunNext(ctx context.Context, workerID string) (bool, error) {
	if e.dispatcher == nil {
		return false, errors.New("dispatcher is not configured")
	}
	if strings.TrimSpace(workerID) == "" {
		workerID = "worker-" + newUUID()[:8]
	}

	now := e.now().UTC()
	op, claimed, err := e.store.ClaimNextQueued(ctx, workerID, e.leaseDuration, now)
	if err != nil || !claimed {
		return false, err
	}

	_ = e.store.AppendProgress(ctx, ProgressEvent{
		OperationID: op.ID,
		Step:        "running",
		Message:     fmt.Sprintf("attempt %d/%d started on %s", op.Attempt, op.MaxAttempts, workerID),
		Percent:     10,
		OccurredAt:  now,
	})

	env := buildEnvelope(op, now)

	opCtx, cancelOp := context.WithTimeout(ctx, time.Duration(op.TimeoutSeconds)*time.Second)
	defer cancelOp()

	var cancelRequested atomic.Bool
	if op.CancelRequestedAt != nil {
		cancelRequested.Store(true)
		cancelOp()
	}

	doneCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		hbTicker := time.NewTicker(e.heartbeatInterval)
		cancelTicker := time.NewTicker(e.cancelPollInterval)
		defer hbTicker.Stop()
		defer cancelTicker.Stop()

		for {
			select {
			case <-doneCh:
				return
			case <-opCtx.Done():
				return
			case <-hbTicker.C:
				hbNow := e.now().UTC()
				if err := e.store.RenewLease(ctx, op.ID, workerID, hbNow.Add(e.leaseDuration), hbNow); errors.Is(err, ErrLeaseLost) {
					cancelOp()
					return
				}
			case <-cancelTicker.C:
				curr, err := e.store.Get(ctx, op.OrganizationID, op.ID)
				if err == nil && curr.CancelRequestedAt != nil {
					cancelRequested.Store(true)
					cancelOp()
					return
				}
			}
		}
	}()

	flushCtx := context.WithoutCancel(ctx)

	emitLog := func(stream, line string) {
		_ = e.store.AppendLog(flushCtx, LogEntry{
			OperationID: op.ID,
			Stream:      normalizeStream(stream),
			Line:        RedactLogLine(line),
			OccurredAt:  e.now().UTC(),
		})
	}

	emitProgress := func(step, msg string, pct int) {
		_ = e.store.AppendProgress(flushCtx, ProgressEvent{
			OperationID: op.ID,
			Step:        step,
			Message:     RedactLogLine(msg),
			Percent:     clampPercent(pct),
			OccurredAt:  e.now().UTC(),
		})
	}

	res, dispatchErr := e.dispatcher.Dispatch(opCtx, env, emitLog, emitProgress)

	close(doneCh)
	wg.Wait()

	finalizeCtx, cancelFinalize := context.WithTimeout(flushCtx, 5*time.Second)
	defer cancelFinalize()

	if !cancelRequested.Load() {
		if curr, getErr := e.store.Get(finalizeCtx, op.OrganizationID, op.ID); getErr == nil && curr.CancelRequestedAt != nil {
			cancelRequested.Store(true)
		}
	}

	completedAt := e.now().UTC()
	if cancelRequested.Load() && res.State != contracts.JobStateCancelled {
		res.State = contracts.JobStateCancelled
	} else if dispatchErr == nil && res.State == "" && res.ExitCode == 0 && res.ErrorCode == "" {
		res.State = contracts.JobStateSucceeded
	}

	timedOut := errors.Is(dispatchErr, context.DeadlineExceeded) || errors.Is(opCtx.Err(), context.DeadlineExceeded)
	if err := e.finalizeOperationOutcome(finalizeCtx, op, workerID, res, dispatchErr, timedOut, completedAt); err != nil {
		return true, err
	}
	return true, nil
}

// ClaimForServer claims the next queued unlocked operation assigned to serverID and returns its envelope.
func (e *Engine) ClaimForServer(ctx context.Context, serverID string) (contracts.OperationEnvelope, Operation, bool, error) {
	if strings.TrimSpace(serverID) == "" {
		return contracts.OperationEnvelope{}, Operation{}, false, errors.New("server_id is required")
	}

	workerID := agentWorkerID(serverID)
	now := e.now().UTC()
	op, claimed, err := e.store.ClaimNextQueuedForServer(ctx, serverID, workerID, e.leaseDuration, now)
	if err != nil || !claimed {
		return contracts.OperationEnvelope{}, Operation{}, false, err
	}

	e.emitSystemLog(ctx, op.ID, fmt.Sprintf("dispatched attempt %d/%d to %s", op.Attempt, op.MaxAttempts, workerID), now)
	_ = e.store.AppendProgress(ctx, ProgressEvent{
		OperationID: op.ID,
		Step:        "running",
		Message:     fmt.Sprintf("attempt %d/%d dispatched to %s", op.Attempt, op.MaxAttempts, workerID),
		Percent:     10,
		OccurredAt:  now,
	})

	return buildEnvelope(op, now), op, true, nil
}

// RenewServerLeases extends active Running leases for operations owned by the agent on serverID.
func (e *Engine) RenewServerLeases(ctx context.Context, serverID string) error {
	if strings.TrimSpace(serverID) == "" {
		return errors.New("server_id is required")
	}
	now := e.now().UTC()
	return e.store.RenewServerLeases(ctx, serverID, agentWorkerID(serverID), now.Add(e.leaseDuration), now)
}

// RecordAgentResult persists logs/progress and finalizes (or requeues) an operation reported by a server agent.
func (e *Engine) RecordAgentResult(ctx context.Context, serverID, opID string, req contracts.AgentResultRequest) (Operation, error) {
	if strings.TrimSpace(serverID) == "" || strings.TrimSpace(opID) == "" {
		return Operation{}, ErrNotFound
	}

	lookup, ok := e.store.(recoveryLookup)
	if !ok {
		return Operation{}, errors.New("store does not support operation lookup by id")
	}
	op, err := lookup.getByID(ctx, opID)
	if err != nil {
		return Operation{}, err
	}
	if op.ServerID != serverID {
		return Operation{}, ErrNotFound
	}

	workerID := agentWorkerID(serverID)
	if op.State != contracts.JobStateRunning || op.LeaseOwner != workerID {
		return Operation{}, ErrLeaseLost
	}

	completedAt := req.Result.CompletedAt.UTC()
	if completedAt.IsZero() {
		completedAt = e.now().UTC()
	}

	for _, chunk := range req.Logs {
		occurredAt := chunk.OccurredAt.UTC()
		if occurredAt.IsZero() {
			occurredAt = completedAt
		}
		if err := e.store.AppendLog(ctx, LogEntry{
			OperationID: op.ID,
			Stream:      normalizeStream(chunk.Stream),
			Line:        RedactLogLine(chunk.Line),
			OccurredAt:  occurredAt,
		}); err != nil {
			return Operation{}, err
		}
	}

	for _, ev := range req.Events {
		occurredAt := ev.OccurredAt.UTC()
		if occurredAt.IsZero() {
			occurredAt = completedAt
		}
		if err := e.store.AppendProgress(ctx, ProgressEvent{
			OperationID: op.ID,
			Step:        ev.Step,
			Message:     RedactLogLine(ev.Message),
			Percent:     clampPercent(ev.Percent),
			OccurredAt:  occurredAt,
		}); err != nil {
			return Operation{}, err
		}
	}

	res := req.Result
	strictSuccess := res.State == contracts.JobStateSucceeded && res.ExitCode == 0 && res.ErrorCode == ""
	if !strictSuccess && op.CancelRequestedAt != nil {
		res.State = contracts.JobStateCancelled
	}

	if err := e.finalizeOperationOutcome(ctx, op, workerID, res, nil, false, completedAt); err != nil {
		return Operation{}, err
	}

	return e.store.Get(ctx, op.OrganizationID, op.ID)
}

func (e *Engine) finalizeOperationOutcome(
	ctx context.Context,
	op Operation,
	workerID string,
	res contracts.OperationResult,
	dispatchErr error,
	timedOut bool,
	completedAt time.Time,
) error {
	if res.State == contracts.JobStateCancelled {
		errCode := res.ErrorCode
		if errCode == "" {
			errCode = "cancelled"
		}
		errMsg := RedactLogLine(res.ErrorMessage)
		if errMsg == "" {
			errMsg = "operation cancelled"
		}
		summary := map[string]any{
			"summary":    RedactLogLine(res.Summary),
			"exit_code":  res.ExitCode,
			"error_code": errCode,
		}
		if err := e.store.Complete(ctx, op.ID, workerID, contracts.JobStateCancelled, res.ExitCode, summary, errCode, errMsg, completedAt); err != nil {
			return err
		}
		e.emitSystemLog(ctx, op.ID, "operation cancelled", completedAt)
		e.emitTerminalProgress(ctx, op.ID, "cancelled", errMsg, completedAt)
		e.recordOpAudit(ctx, op, "operation.cancelled", audit.OutcomeCancelled, errCode, completedAt)
		return nil
	}

	succeeded := dispatchErr == nil && res.State == contracts.JobStateSucceeded && res.ExitCode == 0 && res.ErrorCode == ""
	if succeeded {
		summary := map[string]any{
			"summary":   RedactLogLine(res.Summary),
			"exit_code": res.ExitCode,
		}
		if err := e.store.Complete(ctx, op.ID, workerID, contracts.JobStateSucceeded, res.ExitCode, summary, "", "", completedAt); err != nil {
			return err
		}
		e.emitSystemLog(ctx, op.ID, "operation succeeded", completedAt)
		e.emitTerminalProgress(ctx, op.ID, "succeeded", "operation succeeded", completedAt)
		e.recordOpAudit(ctx, op, "operation.succeeded", audit.OutcomeSucceeded, "", completedAt)
		return nil
	}

	errCode := res.ErrorCode
	errMsg := res.ErrorMessage
	if timedOut {
		errCode = "timeout"
		if errMsg == "" {
			errMsg = fmt.Sprintf("operation exceeded timeout of %ds", op.TimeoutSeconds)
		}
	}
	if errCode == "" {
		errCode = "dispatch_failed"
	}
	if errMsg == "" && dispatchErr != nil {
		errMsg = dispatchErr.Error()
	}
	errMsg = RedactLogLine(errMsg)

	if op.Retryable && op.Attempt < op.MaxAttempts {
		if err := e.store.RequeueForRetry(ctx, op.ID, workerID, errCode, errMsg, completedAt); err != nil {
			return err
		}
		msg := fmt.Sprintf("attempt %d/%d failed (%s: %s); requeuing for retry", op.Attempt, op.MaxAttempts, errCode, errMsg)
		e.emitSystemLog(ctx, op.ID, msg, completedAt)
		_ = e.store.AppendProgress(ctx, ProgressEvent{
			OperationID: op.ID,
			Step:        "retrying",
			Message:     msg,
			Percent:     0,
			OccurredAt:  completedAt,
		})
		e.recordOpAudit(ctx, op, "operation.requeued", audit.OutcomeFailed, errCode, completedAt)
		return nil
	}

	exitCode := res.ExitCode
	if exitCode == 0 {
		exitCode = 1
	}
	summary := map[string]any{
		"summary":    RedactLogLine(res.Summary),
		"exit_code":  exitCode,
		"error_code": errCode,
	}
	if err := e.store.Complete(ctx, op.ID, workerID, contracts.JobStateFailed, exitCode, summary, errCode, errMsg, completedAt); err != nil {
		return err
	}
	e.emitSystemLog(ctx, op.ID, fmt.Sprintf("operation failed (%s: %s)", errCode, errMsg), completedAt)
	e.emitTerminalProgress(ctx, op.ID, "failed", errMsg, completedAt)
	e.recordOpAudit(ctx, op, "operation.failed", audit.OutcomeFailed, errCode, completedAt)
	return nil
}

func buildEnvelope(op Operation, now time.Time) contracts.OperationEnvelope {
	return contracts.OperationEnvelope{
		OperationID:    op.ID,
		ServerID:       op.ServerID,
		Type:           op.OperationType,
		IdempotencyKey: op.IdempotencyKey,
		TimeoutSeconds: op.TimeoutSeconds,
		IssuedAt:       now,
		ExpiresAt:      now.Add(time.Duration(op.TimeoutSeconds) * time.Second),
		Payload:        json.RawMessage(slices.Clone(op.Payload)),
	}
}

func agentWorkerID(serverID string) string {
	return "agent:" + serverID
}

func normalizeStream(stream string) string {
	switch stream {
	case StreamStdout, StreamStderr, StreamSystem:
		return stream
	default:
		return StreamStdout
	}
}

func clampPercent(pct int) int {
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

// Cancel immediately cancels a Queued operation or flags a Running operation for cancellation.
func (e *Engine) Cancel(ctx context.Context, orgID, opID string) (Operation, error) {
	now := e.now().UTC()
	op, err := e.store.RequestCancel(ctx, orgID, opID, now)
	if err != nil {
		return Operation{}, err
	}

	switch op.State {
	case contracts.JobStateCancelled:
		e.emitSystemLog(ctx, op.ID, "operation cancelled while queued", now)
		e.emitTerminalProgress(ctx, op.ID, "cancelled", "operation cancelled while queued", now)
		e.recordOpAudit(ctx, op, "operation.cancelled", audit.OutcomeCancelled, "cancelled", now)
	case contracts.JobStateRunning:
		e.emitSystemLog(ctx, op.ID, "cancellation requested for running operation", now)
		e.recordOpAudit(ctx, op, "operation.cancel_requested", audit.OutcomeCancelled, "cancel_requested", now)
	}
	return op, nil
}

// RecoverOnStartup inspects expired Running leases after a crash or restart, safely requeuing retryable operations and marking non-retryable ones Unknown.
func (e *Engine) RecoverOnStartup(ctx context.Context) ([]string, []string, error) {
	now := e.now().UTC()
	requeued, markedUnknown, err := e.store.RecoverExpiredLeases(ctx, now)
	if err != nil {
		return nil, nil, err
	}

	lookup, hasLookup := e.store.(recoveryLookup)

	for _, id := range requeued {
		e.emitSystemLog(ctx, id, "control-plane recovery: worker lease expired; requeued retryable operation", now)
		_ = e.store.AppendProgress(ctx, ProgressEvent{
			OperationID: id,
			Step:        "retrying",
			Message:     "control-plane recovery requeued retryable operation",
			Percent:     0,
			OccurredAt:  now,
		})
		if hasLookup {
			if op, err := lookup.getByID(ctx, id); err == nil {
				e.recordOpAudit(ctx, op, "operation.recovered_requeued", audit.OutcomeFailed, "lease_expired", now)
			}
		}
	}

	for _, id := range markedUnknown {
		e.emitSystemLog(ctx, id, "control-plane recovery: worker lease expired; non-retryable operation marked Unknown", now)
		e.emitTerminalProgress(ctx, id, "unknown", "worker lease expired; marked Unknown", now)
		if hasLookup {
			if op, err := lookup.getByID(ctx, id); err == nil {
				e.recordOpAudit(ctx, op, "operation.recovered_unknown", audit.OutcomeFailed, "lease_expired", now)
			}
		}
	}

	return requeued, markedUnknown, nil
}

func (e *Engine) emitSystemLog(ctx context.Context, opID, msg string, at time.Time) {
	_ = e.store.AppendLog(ctx, LogEntry{
		OperationID: opID,
		Stream:      StreamSystem,
		Line:        RedactLogLine(msg),
		OccurredAt:  at,
	})
}

func (e *Engine) emitTerminalProgress(ctx context.Context, opID, step, msg string, at time.Time) {
	_ = e.store.AppendProgress(ctx, ProgressEvent{
		OperationID: opID,
		Step:        step,
		Message:     RedactLogLine(msg),
		Percent:     100,
		OccurredAt:  at,
	})
}

func (e *Engine) recordOpAudit(ctx context.Context, op Operation, action string, outcome audit.Outcome, errCode string, at time.Time) {
	e.recordAudit(ctx, audit.Event{
		OccurredAt:     at,
		OrganizationID: op.OrganizationID,
		ProjectID:      op.ProjectID,
		ServerID:       op.ServerID,
		ActorUserID:    op.CreatedByUserID,
		ActorRole:      op.ActorRole,
		Action:         action,
		ResourceType:   "operation",
		ResourceID:     op.ID,
		OperationID:    op.ID,
		ConfirmationID: op.ConfirmationID,
		RedactedParams: op.RedactedInput,
		Outcome:        outcome,
		ErrorCode:      errCode,
	})
}

func (e *Engine) recordAudit(ctx context.Context, ev audit.Event) {
	if e.audit == nil {
		return
	}
	_, _ = e.audit.Record(ctx, ev)
}

func redactInput(params map[string]any, payload json.RawMessage) map[string]any {
	out := map[string]any{}
	if len(payload) > 0 {
		var parsed map[string]any
		if err := json.Unmarshal(payload, &parsed); err == nil && parsed != nil {
			out = redactMapRecursive(logging.RedactMap(parsed))
		}
	}
	if len(params) > 0 {
		redactedParams := redactMapRecursive(logging.RedactMap(params))
		for k, v := range redactedParams {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
	}
	return out
}

func redactMapRecursive(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if logging.IsSensitiveKey(k) {
			out[k] = logging.RedactedPlaceholder
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return redactMapRecursive(tv)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = redactValue(item)
		}
		return out
	case string:
		return RedactLogLine(tv)
	default:
		return v
	}
}
