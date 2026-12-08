package operations

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// Store defines durable persistence for operations, leases, logs, and progress events.
type Store interface {
	CreateOrGetByIdempotency(ctx context.Context, op Operation) (Operation, bool, error)
	Get(ctx context.Context, orgID, opID string) (Operation, error)
	ListByOrganization(ctx context.Context, orgID string, limit int) ([]Operation, error)
	ClaimNextQueued(ctx context.Context, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, error)
	ClaimNextQueuedForServer(ctx context.Context, serverID, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, error)
	RenewLease(ctx context.Context, opID, workerID string, leaseExpiresAt, heartbeatAt time.Time) error
	RenewServerLeases(ctx context.Context, serverID, workerID string, leaseExpiresAt, heartbeatAt time.Time) error
	Complete(ctx context.Context, opID, workerID string, finalState contracts.JobState, exitCode int, summary map[string]any, errCode, errMsg string, completedAt time.Time) error
	RequeueForRetry(ctx context.Context, opID, workerID, errCode, errMsg string, now time.Time) error
	RequestCancel(ctx context.Context, orgID, opID string, now time.Time) (Operation, error)
	RecoverExpiredLeases(ctx context.Context, now time.Time) (requeued []string, markedUnknown []string, err error)
	AppendLog(ctx context.Context, entry LogEntry) error
	ListLogs(ctx context.Context, orgID, opID string, afterSeq int) ([]LogEntry, error)
	AppendProgress(ctx context.Context, ev ProgressEvent) error
	ListEvents(ctx context.Context, orgID, opID string, afterSeq int) ([]ProgressEvent, error)
}

type recoveryLookup interface {
	getByID(ctx context.Context, opID string) (Operation, error)
}

// MemoryStore is a thread-safe in-memory Store for unit tests and local development.
type MemoryStore struct {
	mu       sync.Mutex
	ops      map[string]Operation
	byIdem   map[string]string
	order    []string
	logs     map[string][]LogEntry
	logSeq   map[string]int
	events   map[string][]ProgressEvent
	eventSeq map[string]int
}

// NewMemoryStore constructs an empty thread-safe in-memory operation store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		ops:      make(map[string]Operation),
		byIdem:   make(map[string]string),
		logs:     make(map[string][]LogEntry),
		logSeq:   make(map[string]int),
		events:   make(map[string][]ProgressEvent),
		eventSeq: make(map[string]int),
	}
}

// CreateOrGetByIdempotency persists op if IdempotencyKey is unseen, or returns the existing operation.
func (s *MemoryStore) CreateOrGetByIdempotency(_ context.Context, op Operation) (Operation, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if existingID, ok := s.byIdem[op.IdempotencyKey]; ok {
		existing := s.ops[existingID]
		if existing.OrganizationID != op.OrganizationID {
			return Operation{}, false, ErrNotFound
		}
		return cloneOperation(existing), false, nil
	}

	if op.ID == "" {
		op.ID = newUUID()
	}
	if op.CreatedAt.IsZero() {
		op.CreatedAt = time.Now().UTC()
	}
	stored := cloneOperation(op)
	s.ops[stored.ID] = stored
	s.byIdem[stored.IdempotencyKey] = stored.ID
	s.order = append(s.order, stored.ID)
	return cloneOperation(stored), true, nil
}

// Get retrieves an operation scoped to orgID.
func (s *MemoryStore) Get(_ context.Context, orgID, opID string) (Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	op, ok := s.ops[opID]
	if !ok || op.OrganizationID != orgID {
		return Operation{}, ErrNotFound
	}
	return cloneOperation(op), nil
}

func (s *MemoryStore) getByID(_ context.Context, opID string) (Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	op, ok := s.ops[opID]
	if !ok {
		return Operation{}, ErrNotFound
	}
	return cloneOperation(op), nil
}

// ListByOrganization returns operations for orgID in reverse creation order.
func (s *MemoryStore) ListByOrganization(_ context.Context, orgID string, limit int) ([]Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := make([]Operation, 0)
	for i := len(s.order) - 1; i >= 0; i-- {
		op := s.ops[s.order[i]]
		if op.OrganizationID != orgID {
			continue
		}
		out = append(out, cloneOperation(op))
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// ClaimNextQueued atomically claims the oldest Queued operation whose ResourceLockKey is not held by a Running job.
func (s *MemoryStore) ClaimNextQueued(_ context.Context, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, error) {
	return s.claimNextQueued("", workerID, leaseDuration, now)
}

// ClaimNextQueuedForServer atomically claims the oldest Queued operation targeted at serverID whose ResourceLockKey is not held by a Running job.
func (s *MemoryStore) ClaimNextQueuedForServer(_ context.Context, serverID, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, error) {
	if serverID == "" {
		return Operation{}, false, nil
	}
	return s.claimNextQueued(serverID, workerID, leaseDuration, now)
}

func (s *MemoryStore) claimNextQueued(serverID, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	runningLocks := make(map[string]struct{})
	for _, op := range s.ops {
		if op.State == contracts.JobStateRunning && op.ResourceLockKey != "" {
			runningLocks[op.ResourceLockKey] = struct{}{}
		}
	}

	nowUTC := now.UTC()
	for _, id := range s.order {
		op := s.ops[id]
		if op.State != contracts.JobStateQueued {
			continue
		}
		if serverID != "" && op.ServerID != serverID {
			continue
		}
		if op.ResourceLockKey != "" {
			if _, locked := runningLocks[op.ResourceLockKey]; locked {
				continue
			}
		}

		op.State = contracts.JobStateRunning
		op.Attempt++
		op.LeaseOwner = workerID
		exp := nowUTC.Add(leaseDuration)
		op.LeaseExpiresAt = &exp
		hb := nowUTC
		op.HeartbeatAt = &hb
		if op.StartedAt == nil {
			st := nowUTC
			op.StartedAt = &st
		}
		s.ops[id] = op
		return cloneOperation(op), true, nil
	}

	return Operation{}, false, nil
}

// RenewLease extends the worker lease and heartbeat if workerID still owns the Running operation.
func (s *MemoryStore) RenewLease(_ context.Context, opID, workerID string, leaseExpiresAt, heartbeatAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	op, ok := s.ops[opID]
	if !ok {
		return ErrNotFound
	}
	if op.State != contracts.JobStateRunning || op.LeaseOwner != workerID {
		return ErrLeaseLost
	}
	exp := leaseExpiresAt.UTC()
	hb := heartbeatAt.UTC()
	op.LeaseExpiresAt = &exp
	op.HeartbeatAt = &hb
	s.ops[opID] = op
	return nil
}

// RenewServerLeases extends leases and heartbeats for all active Running operations on serverID owned by workerID.
func (s *MemoryStore) RenewServerLeases(_ context.Context, serverID, workerID string, leaseExpiresAt, heartbeatAt time.Time) error {
	if serverID == "" || workerID == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	exp := leaseExpiresAt.UTC()
	hb := heartbeatAt.UTC()
	for id, op := range s.ops {
		if op.ServerID == serverID && op.State == contracts.JobStateRunning && op.LeaseOwner == workerID {
			expCopy := exp
			hbCopy := hb
			op.LeaseExpiresAt = &expCopy
			op.HeartbeatAt = &hbCopy
			s.ops[id] = op
		}
	}
	return nil
}

// Complete marks an operation with its terminal state, exit code, summary, and error details if workerID holds the Running lease.
func (s *MemoryStore) Complete(_ context.Context, opID, workerID string, finalState contracts.JobState, exitCode int, summary map[string]any, errCode, errMsg string, completedAt time.Time) error {
	if !finalState.IsTerminal() {
		return ErrInvalidTransition
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	op, ok := s.ops[opID]
	if !ok {
		return ErrNotFound
	}
	if op.State != contracts.JobStateRunning || op.LeaseOwner != workerID {
		return ErrLeaseLost
	}
	done := completedAt.UTC()
	op.State = finalState
	op.ExitCode = exitCode
	op.ResultSummary = cloneMap(summary)
	op.ErrorCode = errCode
	op.ErrorMessage = errMsg
	op.CompletedAt = &done
	op.LeaseOwner = ""
	op.LeaseExpiresAt = nil
	s.ops[opID] = op
	return nil
}

// RequeueForRetry moves a Running operation owned by workerID back to Queued while preserving its Attempt counter.
func (s *MemoryStore) RequeueForRetry(_ context.Context, opID, workerID, errCode, errMsg string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	op, ok := s.ops[opID]
	if !ok {
		return ErrNotFound
	}
	if op.State != contracts.JobStateRunning || op.LeaseOwner != workerID {
		return ErrLeaseLost
	}
	hb := now.UTC()
	op.State = contracts.JobStateQueued
	op.ErrorCode = errCode
	op.ErrorMessage = errMsg
	op.LeaseOwner = ""
	op.LeaseExpiresAt = nil
	op.HeartbeatAt = &hb
	s.ops[opID] = op
	return nil
}

// RequestCancel immediately cancels a Queued operation or flags a Running operation for cancellation.
func (s *MemoryStore) RequestCancel(_ context.Context, orgID, opID string, now time.Time) (Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	op, ok := s.ops[opID]
	if !ok || op.OrganizationID != orgID {
		return Operation{}, ErrNotFound
	}

	nowUTC := now.UTC()
	switch op.State {
	case contracts.JobStateQueued:
		op.State = contracts.JobStateCancelled
		op.CancelRequestedAt = &nowUTC
		op.CompletedAt = &nowUTC
		op.ErrorCode = "cancelled"
		op.ErrorMessage = "operation cancelled while queued"
		s.ops[opID] = op
		return cloneOperation(op), nil
	case contracts.JobStateRunning:
		if op.CancelRequestedAt == nil {
			op.CancelRequestedAt = &nowUTC
			s.ops[opID] = op
		}
		return cloneOperation(op), nil
	case contracts.JobStateCancelled:
		return cloneOperation(op), nil
	default:
		return cloneOperation(op), ErrInvalidTransition
	}
}

// RecoverExpiredLeases inspects Running operations with expired leases and safely requeues or marks Unknown.
func (s *MemoryStore) RecoverExpiredLeases(_ context.Context, now time.Time) ([]string, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nowUTC := now.UTC()
	var requeued []string
	var markedUnknown []string

	for _, id := range s.order {
		op := s.ops[id]
		if op.State != contracts.JobStateRunning || op.LeaseExpiresAt == nil {
			continue
		}
		if op.LeaseExpiresAt.After(nowUTC) {
			continue
		}

		op.LeaseOwner = ""
		op.LeaseExpiresAt = nil
		if op.Retryable && op.Attempt < op.MaxAttempts {
			op.State = contracts.JobStateQueued
			op.ErrorCode = "lease_expired"
			op.ErrorMessage = "worker lease expired; requeued for retry"
			requeued = append(requeued, id)
		} else {
			done := nowUTC
			op.State = contracts.JobStateUnknown
			op.CompletedAt = &done
			op.ErrorCode = "lease_expired"
			op.ErrorMessage = "worker lease expired before completion"
			markedUnknown = append(markedUnknown, id)
		}
		s.ops[id] = op
	}

	return requeued, markedUnknown, nil
}

// AppendLog appends an ordered log entry for an operation.
func (s *MemoryStore) AppendLog(_ context.Context, entry LogEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.ops[entry.OperationID]; !ok {
		return ErrNotFound
	}
	if entry.ID == "" {
		entry.ID = newUUID()
	}
	if entry.OccurredAt.IsZero() {
		entry.OccurredAt = time.Now().UTC()
	}
	if entry.Seq <= 0 {
		s.logSeq[entry.OperationID]++
		entry.Seq = s.logSeq[entry.OperationID]
	} else if entry.Seq > s.logSeq[entry.OperationID] {
		s.logSeq[entry.OperationID] = entry.Seq
	}
	s.logs[entry.OperationID] = append(s.logs[entry.OperationID], entry)
	return nil
}

// ListLogs returns log entries with Seq > afterSeq for an operation scoped to orgID.
func (s *MemoryStore) ListLogs(_ context.Context, orgID, opID string, afterSeq int) ([]LogEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	op, ok := s.ops[opID]
	if !ok || op.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	entries := s.logs[opID]
	out := make([]LogEntry, 0, len(entries))
	for _, e := range entries {
		if e.Seq > afterSeq {
			out = append(out, e)
		}
	}
	return out, nil
}

// AppendProgress appends an ordered progress event for an operation.
func (s *MemoryStore) AppendProgress(_ context.Context, ev ProgressEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.ops[ev.OperationID]; !ok {
		return ErrNotFound
	}
	if ev.ID == "" {
		ev.ID = newUUID()
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	if ev.Seq <= 0 {
		s.eventSeq[ev.OperationID]++
		ev.Seq = s.eventSeq[ev.OperationID]
	} else if ev.Seq > s.eventSeq[ev.OperationID] {
		s.eventSeq[ev.OperationID] = ev.Seq
	}
	s.events[ev.OperationID] = append(s.events[ev.OperationID], ev)
	return nil
}

// ListEvents returns progress events with Seq > afterSeq for an operation scoped to orgID.
func (s *MemoryStore) ListEvents(_ context.Context, orgID, opID string, afterSeq int) ([]ProgressEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	op, ok := s.ops[opID]
	if !ok || op.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	events := s.events[opID]
	out := make([]ProgressEvent, 0, len(events))
	for _, ev := range events {
		if ev.Seq > afterSeq {
			out = append(out, ev)
		}
	}
	return out, nil
}

// SQLStore persists operations, leases, logs, and progress events in PostgreSQL via database/sql.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a PostgreSQL-backed operation store.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

const sqlSelectOperationCols = `
	id::text, organization_id::text, COALESCE(project_id::text, ''), COALESCE(server_id::text, ''),
	operation_type, idempotency_key, resource_lock_key, state, COALESCE(payload, ''::bytea),
	redacted_input::text, result_summary::text, timeout_seconds, attempt, max_attempts, retryable,
	lease_owner, lease_expires_at, heartbeat_at, cancel_requested_at, COALESCE(exit_code, 0), error_code, error_message,
	COALESCE(created_by_user_id::text, ''), actor_role, confirmation_id, COALESCE(audit_event_id::text, ''),
	created_at, started_at, completed_at`

// CreateOrGetByIdempotency inserts a new operation or returns the existing one matching IdempotencyKey.
func (s *SQLStore) CreateOrGetByIdempotency(ctx context.Context, op Operation) (Operation, bool, error) {
	if op.ID == "" {
		op.ID = newUUID()
	}
	if op.CreatedAt.IsZero() {
		op.CreatedAt = time.Now().UTC()
	}
	redactedJSON, err := marshalJSONMap(op.RedactedInput)
	if err != nil {
		return Operation{}, false, fmt.Errorf("marshal redacted_input: %w", err)
	}
	summaryJSON, err := marshalJSONMap(op.ResultSummary)
	if err != nil {
		return Operation{}, false, fmt.Errorf("marshal result_summary: %w", err)
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO operations (
			id, organization_id, project_id, server_id, operation_type, idempotency_key,
			resource_lock_key, state, payload, redacted_input, result_summary,
			timeout_seconds, attempt, max_attempts, retryable,
			lease_owner, lease_expires_at, heartbeat_at, cancel_requested_at,
			exit_code, error_code, error_message,
			created_by_user_id, actor_role, confirmation_id, audit_event_id,
			created_at, started_at, completed_at
		) VALUES (
			$1, $2, NULLIF($3, '')::uuid, NULLIF($4, '')::uuid, $5, $6,
			$7, $8, $9, $10::jsonb, $11::jsonb,
			$12, $13, $14, $15,
			$16, $17, $18, $19,
			$20, $21, $22,
			NULLIF($23, '')::uuid, $24, $25, NULLIF($26, '')::uuid,
			$27, $28, $29
		)
		ON CONFLICT (idempotency_key) DO NOTHING`,
		op.ID, op.OrganizationID, op.ProjectID, op.ServerID, string(op.OperationType), op.IdempotencyKey,
		op.ResourceLockKey, string(op.State), []byte(op.Payload), redactedJSON, summaryJSON,
		op.TimeoutSeconds, op.Attempt, op.MaxAttempts, op.Retryable,
		op.LeaseOwner, nullTime(op.LeaseExpiresAt), nullTime(op.HeartbeatAt), nullTime(op.CancelRequestedAt),
		op.ExitCode, op.ErrorCode, op.ErrorMessage,
		op.CreatedByUserID, string(op.ActorRole), op.ConfirmationID, op.AuditEventID,
		op.CreatedAt.UTC(), nullTime(op.StartedAt), nullTime(op.CompletedAt),
	)
	if err != nil {
		return Operation{}, false, err
	}
	rowsAffected, err := res.RowsAffected()
	if err == nil && rowsAffected == 1 {
		return cloneOperation(op), true, nil
	}

	row := s.db.QueryRowContext(ctx, `SELECT `+sqlSelectOperationCols+` FROM operations WHERE idempotency_key = $1`, op.IdempotencyKey)
	existing, err := scanOperation(row)
	if err != nil {
		return Operation{}, false, err
	}
	if existing.OrganizationID != op.OrganizationID {
		return Operation{}, false, ErrNotFound
	}
	return existing, false, nil
}

// Get fetches an operation scoped to orgID.
func (s *SQLStore) Get(ctx context.Context, orgID, opID string) (Operation, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+sqlSelectOperationCols+`
		FROM operations
		WHERE id = $1 AND organization_id = $2`, opID, orgID)
	return scanOperation(row)
}

func (s *SQLStore) getByID(ctx context.Context, opID string) (Operation, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+sqlSelectOperationCols+`
		FROM operations
		WHERE id = $1`, opID)
	return scanOperation(row)
}

// ListByOrganization returns operations for orgID ordered newest first.
func (s *SQLStore) ListByOrganization(ctx context.Context, orgID string, limit int) ([]Operation, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+sqlSelectOperationCols+`
		FROM operations
		WHERE organization_id = $1
		ORDER BY created_at DESC
		LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Operation
	for rows.Next() {
		op, err := scanOperation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

// ClaimNextQueued claims the oldest unlocked Queued operation using FOR UPDATE SKIP LOCKED and per-resource advisory locks.
func (s *SQLStore) ClaimNextQueued(ctx context.Context, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, error) {
	return s.claimNextQueuedLoop(ctx, "", workerID, leaseDuration, now)
}

// ClaimNextQueuedForServer claims the oldest unlocked Queued operation for serverID using FOR UPDATE SKIP LOCKED and per-resource advisory locks.
func (s *SQLStore) ClaimNextQueuedForServer(ctx context.Context, serverID, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, error) {
	if serverID == "" {
		return Operation{}, false, nil
	}
	return s.claimNextQueuedLoop(ctx, serverID, workerID, leaseDuration, now)
}

func (s *SQLStore) claimNextQueuedLoop(ctx context.Context, serverID, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, error) {
	const maxContentionRetries = 16
	for range maxContentionRetries {
		op, claimed, retry, err := s.tryClaimNextQueued(ctx, serverID, workerID, leaseDuration, now)
		if err != nil {
			return Operation{}, false, err
		}
		if retry {
			continue
		}
		return op, claimed, nil
	}
	return Operation{}, false, nil
}

func (s *SQLStore) tryClaimNextQueued(ctx context.Context, serverID, workerID string, leaseDuration time.Duration, now time.Time) (Operation, bool, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, false, false, err
	}
	defer tx.Rollback()

	var row *sql.Row
	if serverID != "" {
		row = tx.QueryRowContext(ctx, `
			SELECT `+sqlSelectOperationCols+`
			FROM operations o
			WHERE o.state = 'Queued'
			  AND o.server_id::text = $1
			  AND (
				o.resource_lock_key = ''
				OR NOT EXISTS (
					SELECT 1 FROM operations r
					WHERE r.state = 'Running' AND r.resource_lock_key = o.resource_lock_key
				)
			  )
			ORDER BY o.created_at ASC
			FOR UPDATE OF o SKIP LOCKED
			LIMIT 1`, serverID)
	} else {
		row = tx.QueryRowContext(ctx, `
			SELECT `+sqlSelectOperationCols+`
			FROM operations o
			WHERE o.state = 'Queued'
			  AND (
				o.resource_lock_key = ''
				OR NOT EXISTS (
					SELECT 1 FROM operations r
					WHERE r.state = 'Running' AND r.resource_lock_key = o.resource_lock_key
				)
			  )
			ORDER BY o.created_at ASC
			FOR UPDATE OF o SKIP LOCKED
			LIMIT 1`)
	}

	op, err := scanOperation(row)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Operation{}, false, false, nil
		}
		return Operation{}, false, false, err
	}

	if op.ResourceLockKey != "" {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, op.ResourceLockKey); err != nil {
			return Operation{}, false, false, err
		}
		var lockHeld bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM operations r
				WHERE r.state = 'Running' AND r.resource_lock_key = $1
			)`, op.ResourceLockKey).Scan(&lockHeld); err != nil {
			return Operation{}, false, false, err
		}
		if lockHeld {
			return Operation{}, false, true, nil
		}
	}

	nowUTC := now.UTC()
	exp := nowUTC.Add(leaseDuration)
	if _, err := tx.ExecContext(ctx, `
		UPDATE operations
		SET state = 'Running',
		    attempt = attempt + 1,
		    lease_owner = $2,
		    lease_expires_at = $3,
		    heartbeat_at = $4,
		    started_at = COALESCE(started_at, $4)
		WHERE id = $1 AND state = 'Queued'`, op.ID, workerID, exp, nowUTC); err != nil {
		return Operation{}, false, false, err
	}

	if err := tx.Commit(); err != nil {
		return Operation{}, false, false, err
	}

	op.State = contracts.JobStateRunning
	op.Attempt++
	op.LeaseOwner = workerID
	op.LeaseExpiresAt = &exp
	op.HeartbeatAt = &nowUTC
	if op.StartedAt == nil {
		op.StartedAt = &nowUTC
	}
	return op, true, false, nil
}

// RenewLease updates the lease expiration and heartbeat for a Running operation owned by workerID.
func (s *SQLStore) RenewLease(ctx context.Context, opID, workerID string, leaseExpiresAt, heartbeatAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE operations
		SET lease_expires_at = $3,
		    heartbeat_at = $4
		WHERE id = $1 AND state = 'Running' AND lease_owner = $2`,
		opID, workerID, leaseExpiresAt.UTC(), heartbeatAt.UTC())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLeaseLost
	}
	return nil
}

// RenewServerLeases updates lease_expires_at and heartbeat_at for all Running operations on serverID owned by workerID.
func (s *SQLStore) RenewServerLeases(ctx context.Context, serverID, workerID string, leaseExpiresAt, heartbeatAt time.Time) error {
	if serverID == "" || workerID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE operations
		SET lease_expires_at = $1,
		    heartbeat_at = $2
		WHERE server_id = $3 AND state = 'Running' AND lease_owner = $4`,
		leaseExpiresAt.UTC(), heartbeatAt.UTC(), serverID, workerID)
	return err
}

// Complete persists the final terminal state, exit code, summary, and completion timestamp if workerID holds the Running lease.
func (s *SQLStore) Complete(ctx context.Context, opID, workerID string, finalState contracts.JobState, exitCode int, summary map[string]any, errCode, errMsg string, completedAt time.Time) error {
	if !finalState.IsTerminal() {
		return ErrInvalidTransition
	}
	summaryJSON, err := marshalJSONMap(summary)
	if err != nil {
		return fmt.Errorf("marshal result_summary: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE operations
		SET state = $2,
		    exit_code = $3,
		    result_summary = $4::jsonb,
		    error_code = $5,
		    error_message = $6,
		    completed_at = $7,
		    lease_owner = '',
		    lease_expires_at = NULL
		WHERE id = $1 AND state = 'Running' AND lease_owner = $8`,
		opID, string(finalState), exitCode, summaryJSON, errCode, errMsg, completedAt.UTC(), workerID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var exists int
		if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM operations WHERE id = $1`, opID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return ErrLeaseLost
	}
	return nil
}

// RequeueForRetry transitions a Running operation owned by workerID back to Queued for another attempt.
func (s *SQLStore) RequeueForRetry(ctx context.Context, opID, workerID, errCode, errMsg string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE operations
		SET state = 'Queued',
		    error_code = $2,
		    error_message = $3,
		    lease_owner = '',
		    lease_expires_at = NULL,
		    heartbeat_at = $4
		WHERE id = $1 AND state = 'Running' AND lease_owner = $5`,
		opID, errCode, errMsg, now.UTC(), workerID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var exists int
		if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM operations WHERE id = $1`, opID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return ErrLeaseLost
	}
	return nil
}

// RequestCancel immediately cancels Queued operations or marks Running operations with CancelRequestedAt.
func (s *SQLStore) RequestCancel(ctx context.Context, orgID, opID string, now time.Time) (Operation, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, `
		SELECT `+sqlSelectOperationCols+`
		FROM operations
		WHERE id = $1 AND organization_id = $2
		FOR UPDATE`, opID, orgID)
	op, err := scanOperation(row)
	if err != nil {
		return Operation{}, err
	}

	nowUTC := now.UTC()
	switch op.State {
	case contracts.JobStateQueued:
		if _, err := tx.ExecContext(ctx, `
			UPDATE operations
			SET state = 'Cancelled',
			    cancel_requested_at = $2,
			    completed_at = $2,
			    error_code = 'cancelled',
			    error_message = 'operation cancelled while queued'
			WHERE id = $1`, op.ID, nowUTC); err != nil {
			return Operation{}, err
		}
		op.State = contracts.JobStateCancelled
		op.CancelRequestedAt = &nowUTC
		op.CompletedAt = &nowUTC
		op.ErrorCode = "cancelled"
		op.ErrorMessage = "operation cancelled while queued"
	case contracts.JobStateRunning:
		if op.CancelRequestedAt == nil {
			if _, err := tx.ExecContext(ctx, `
				UPDATE operations
				SET cancel_requested_at = $2
				WHERE id = $1`, op.ID, nowUTC); err != nil {
				return Operation{}, err
			}
			op.CancelRequestedAt = &nowUTC
		}
	case contracts.JobStateCancelled:
	default:
		return op, ErrInvalidTransition
	}

	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return op, nil
}

// RecoverExpiredLeases scans expired Running leases and requeues retryable jobs or marks them Unknown.
func (s *SQLStore) RecoverExpiredLeases(ctx context.Context, now time.Time) ([]string, []string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	nowUTC := now.UTC()
	rows, err := tx.QueryContext(ctx, `
		SELECT id::text, retryable, attempt, max_attempts
		FROM operations
		WHERE state = 'Running'
		  AND lease_expires_at IS NOT NULL
		  AND lease_expires_at <= $1
		FOR UPDATE`, nowUTC)
	if err != nil {
		return nil, nil, err
	}

	type expiredRow struct {
		id          string
		retryable   bool
		attempt     int
		maxAttempts int
	}
	var expired []expiredRow
	for rows.Next() {
		var r expiredRow
		if err := rows.Scan(&r.id, &r.retryable, &r.attempt, &r.maxAttempts); err != nil {
			rows.Close()
			return nil, nil, err
		}
		expired = append(expired, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, err
	}
	rows.Close()

	var requeued []string
	var markedUnknown []string
	for _, r := range expired {
		if r.retryable && r.attempt < r.maxAttempts {
			if _, err := tx.ExecContext(ctx, `
				UPDATE operations
				SET state = 'Queued',
				    lease_owner = '',
				    lease_expires_at = NULL,
				    error_code = 'lease_expired',
				    error_message = 'worker lease expired; requeued for retry'
				WHERE id = $1`, r.id); err != nil {
				return nil, nil, err
			}
			requeued = append(requeued, r.id)
		} else {
			if _, err := tx.ExecContext(ctx, `
				UPDATE operations
				SET state = 'Unknown',
				    lease_owner = '',
				    lease_expires_at = NULL,
				    completed_at = $2,
				    error_code = 'lease_expired',
				    error_message = 'worker lease expired before completion'
				WHERE id = $1`, r.id, nowUTC); err != nil {
				return nil, nil, err
			}
			markedUnknown = append(markedUnknown, r.id)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return requeued, markedUnknown, nil
}

// AppendLog appends an ordered operation log row.
func (s *SQLStore) AppendLog(ctx context.Context, entry LogEntry) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM operations WHERE id = $1 FOR UPDATE`, entry.OperationID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}

	if entry.ID == "" {
		entry.ID = newUUID()
	}
	if entry.OccurredAt.IsZero() {
		entry.OccurredAt = time.Now().UTC()
	}
	if entry.Seq <= 0 {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM operation_logs WHERE operation_id = $1`, entry.OperationID).Scan(&entry.Seq); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO operation_logs (id, operation_id, seq, stream, line, occurred_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		entry.ID, entry.OperationID, entry.Seq, entry.Stream, entry.Line, entry.OccurredAt.UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

// ListLogs queries ordered operation logs after afterSeq scoped to orgID.
func (s *SQLStore) ListLogs(ctx context.Context, orgID, opID string, afterSeq int) ([]LogEntry, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM operations WHERE id = $1 AND organization_id = $2`, opID, orgID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, operation_id::text, seq, stream, line, occurred_at
		FROM operation_logs
		WHERE operation_id = $1 AND seq > $2
		ORDER BY seq ASC`, opID, afterSeq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LogEntry
	for rows.Next() {
		var entry LogEntry
		if err := rows.Scan(&entry.ID, &entry.OperationID, &entry.Seq, &entry.Stream, &entry.Line, &entry.OccurredAt); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

// AppendProgress appends an ordered operation progress event row.
func (s *SQLStore) AppendProgress(ctx context.Context, ev ProgressEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM operations WHERE id = $1 FOR UPDATE`, ev.OperationID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}

	if ev.ID == "" {
		ev.ID = newUUID()
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	if ev.Seq <= 0 {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM operation_events WHERE operation_id = $1`, ev.OperationID).Scan(&ev.Seq); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO operation_events (id, operation_id, seq, step, message, percent, occurred_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		ev.ID, ev.OperationID, ev.Seq, ev.Step, ev.Message, ev.Percent, ev.OccurredAt.UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

// ListEvents queries ordered operation progress events after afterSeq scoped to orgID.
func (s *SQLStore) ListEvents(ctx context.Context, orgID, opID string, afterSeq int) ([]ProgressEvent, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM operations WHERE id = $1 AND organization_id = $2`, opID, orgID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, operation_id::text, seq, step, message, percent, occurred_at
		FROM operation_events
		WHERE operation_id = $1 AND seq > $2
		ORDER BY seq ASC`, opID, afterSeq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ProgressEvent
	for rows.Next() {
		var ev ProgressEvent
		if err := rows.Scan(&ev.ID, &ev.OperationID, &ev.Seq, &ev.Step, &ev.Message, &ev.Percent, &ev.OccurredAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanOperation(scanner rowScanner) (Operation, error) {
	var op Operation
	var opTypeStr, stateStr, roleStr string
	var payloadBytes []byte
	var redactedRaw, summaryRaw string
	var leaseExp, hbAt, cancelAt, startedAt, completedAt sql.NullTime

	err := scanner.Scan(
		&op.ID, &op.OrganizationID, &op.ProjectID, &op.ServerID,
		&opTypeStr, &op.IdempotencyKey, &op.ResourceLockKey, &stateStr, &payloadBytes,
		&redactedRaw, &summaryRaw, &op.TimeoutSeconds, &op.Attempt, &op.MaxAttempts, &op.Retryable,
		&op.LeaseOwner, &leaseExp, &hbAt, &cancelAt, &op.ExitCode, &op.ErrorCode, &op.ErrorMessage,
		&op.CreatedByUserID, &roleStr, &op.ConfirmationID, &op.AuditEventID,
		&op.CreatedAt, &startedAt, &completedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Operation{}, ErrNotFound
		}
		return Operation{}, err
	}

	op.OperationType = contracts.OperationType(opTypeStr)
	op.State = contracts.JobState(stateStr)
	op.ActorRole = contracts.Role(roleStr)
	if len(payloadBytes) > 0 {
		op.Payload = json.RawMessage(payloadBytes)
	}
	if redactedRaw != "" {
		_ = json.Unmarshal([]byte(redactedRaw), &op.RedactedInput)
	}
	if summaryRaw != "" {
		_ = json.Unmarshal([]byte(summaryRaw), &op.ResultSummary)
	}
	op.LeaseExpiresAt = timePtrFromNull(leaseExp)
	op.HeartbeatAt = timePtrFromNull(hbAt)
	op.CancelRequestedAt = timePtrFromNull(cancelAt)
	op.StartedAt = timePtrFromNull(startedAt)
	op.CompletedAt = timePtrFromNull(completedAt)
	return op, nil
}

func marshalJSONMap(m map[string]any) (string, error) {
	if len(m) == 0 {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	if len(b) == 0 || string(b) == "null" {
		return "{}", nil
	}
	return string(b), nil
}

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC(), Valid: true}
}

func timePtrFromNull(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	t := nt.Time.UTC()
	return &t
}

func cloneOperation(op Operation) Operation {
	op.Payload = json.RawMessage(slices.Clone(op.Payload))
	op.RedactedInput = cloneMap(op.RedactedInput)
	op.ResultSummary = cloneMap(op.ResultSummary)
	op.LeaseExpiresAt = cloneTimePtr(op.LeaseExpiresAt)
	op.HeartbeatAt = cloneTimePtr(op.HeartbeatAt)
	op.CancelRequestedAt = cloneTimePtr(op.CancelRequestedAt)
	op.StartedAt = cloneTimePtr(op.StartedAt)
	op.CompletedAt = cloneTimePtr(op.CompletedAt)
	return op
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch tv := v.(type) {
		case map[string]any:
			out[k] = cloneMap(tv)
		case []any:
			out[k] = cloneSlice(tv)
		default:
			out[k] = v
		}
	}
	return out
}

func cloneSlice(in []any) []any {
	if in == nil {
		return nil
	}
	out := make([]any, len(in))
	for i, v := range in {
		switch tv := v.(type) {
		case map[string]any:
			out[i] = cloneMap(tv)
		case []any:
			out[i] = cloneSlice(tv)
		default:
			out[i] = v
		}
	}
	return out
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
