package operations

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	ErrNotFound              = errors.New("operation not found")
	ErrInvalidOperation      = errors.New("operation type is not allowlisted")
	ErrInvalidIdempotencyKey = errors.New("idempotency_key is required")
	ErrInvalidOrganization   = errors.New("organization_id is required")
	ErrInvalidPayload        = errors.New("invalid operation payload")
	ErrLeaseLost             = errors.New("operation lease lost")
	ErrInvalidTransition     = errors.New("invalid operation state transition")
)

const (
	StreamStdout = "stdout"
	StreamStderr = "stderr"
	StreamSystem = "system"

	DefaultTimeoutSeconds = 300
	MaxTimeoutSeconds     = 3600

	DefaultLeaseDuration      = 30 * time.Second
	DefaultHeartbeatInterval  = 5 * time.Second
	DefaultCancelPollInterval = 100 * time.Millisecond
)

// Operation represents a durable, idempotent, lock-aware unit of infrastructure or deployment work.
type Operation struct {
	ID                string                  `json:"id"`
	OrganizationID    string                  `json:"organization_id"`
	ProjectID         string                  `json:"project_id,omitempty"`
	ServerID          string                  `json:"server_id,omitempty"`
	OperationType     contracts.OperationType `json:"operation_type"`
	IdempotencyKey    string                  `json:"idempotency_key"`
	ResourceLockKey   string                  `json:"resource_lock_key,omitempty"`
	State             contracts.JobState      `json:"state"`
	Payload           json.RawMessage         `json:"-"`
	RedactedInput     map[string]any          `json:"redacted_input,omitempty"`
	ResultSummary     map[string]any          `json:"result_summary,omitempty"`
	TimeoutSeconds    int                     `json:"timeout_seconds"`
	Attempt           int                     `json:"attempt"`
	MaxAttempts       int                     `json:"max_attempts"`
	Retryable         bool                    `json:"retryable"`
	LeaseOwner        string                  `json:"lease_owner,omitempty"`
	LeaseExpiresAt    *time.Time              `json:"lease_expires_at,omitempty"`
	HeartbeatAt       *time.Time              `json:"heartbeat_at,omitempty"`
	CancelRequestedAt *time.Time              `json:"cancel_requested_at,omitempty"`
	ExitCode          int                     `json:"exit_code"`
	ErrorCode         string                  `json:"error_code,omitempty"`
	ErrorMessage      string                  `json:"error_message,omitempty"`
	CreatedByUserID   string                  `json:"created_by_user_id,omitempty"`
	ActorRole         contracts.Role          `json:"actor_role,omitempty"`
	ConfirmationID    string                  `json:"confirmation_id,omitempty"`
	AuditEventID      string                  `json:"audit_event_id,omitempty"`
	CreatedAt         time.Time               `json:"created_at"`
	StartedAt         *time.Time              `json:"started_at,omitempty"`
	CompletedAt       *time.Time              `json:"completed_at,omitempty"`
}

// LogEntry represents an ordered streamed log line emitted by an operation.
type LogEntry struct {
	ID          string    `json:"id"`
	OperationID string    `json:"operation_id"`
	Seq         int       `json:"seq"`
	Stream      string    `json:"stream"`
	Line        string    `json:"line"`
	OccurredAt  time.Time `json:"occurred_at"`
}

// ProgressEvent represents an ordered lifecycle or step progress update for an operation.
type ProgressEvent struct {
	ID          string    `json:"id"`
	OperationID string    `json:"operation_id"`
	Seq         int       `json:"seq"`
	Step        string    `json:"step"`
	Message     string    `json:"message"`
	Percent     int       `json:"percent"`
	OccurredAt  time.Time `json:"occurred_at"`
}

// CreateRequest carries validated inputs for enqueueing a new durable operation.
type CreateRequest struct {
	OrganizationID     string
	ProjectID          string
	ServerID           string
	ResourceLockKey    string
	Type               contracts.OperationType
	IdempotencyKey     string
	TimeoutSeconds     int
	Retryable          bool
	MaxAttempts        int
	Payload            json.RawMessage
	ParamsForRedaction map[string]any
	CreatedByUserID    string
	ActorRole          contracts.Role
	ConfirmationID     string
}

// Dispatcher executes a claimed typed operation envelope against a target agent or local adapter.
type Dispatcher interface {
	Dispatch(
		ctx context.Context,
		env contracts.OperationEnvelope,
		emitLog func(stream, line string),
		emitProgress func(step, msg string, pct int),
	) (contracts.OperationResult, error)
}

// PayloadValidator validates typed operation JSON payloads prior to enqueueing.
type PayloadValidator func(opType contracts.OperationType, payload json.RawMessage) error

// EngineConfig configures the durable operation Engine.
type EngineConfig struct {
	Store              Store
	Dispatcher         Dispatcher
	AuditRecorder      *audit.Recorder
	AuditStore         audit.Store
	PayloadValidator   PayloadValidator
	LeaseDuration      time.Duration
	HeartbeatInterval  time.Duration
	CancelPollInterval time.Duration
	Now                func() time.Time
}
