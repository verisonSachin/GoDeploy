package audit

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/godeploy/godeploy/internal/logging"
	"github.com/godeploy/godeploy/pkg/contracts"
)

// Outcome classifies the final status of an audited action.
type Outcome string

const (
	OutcomeSucceeded Outcome = "succeeded"
	OutcomeFailed    Outcome = "failed"
	OutcomeDenied    Outcome = "denied"
	OutcomeCancelled Outcome = "cancelled"
)

// Event represents an immutable, append-only audit log entry per ADR-0005.
type Event struct {
	ID             string         `json:"id"`
	OccurredAt     time.Time      `json:"occurred_at"`
	OrganizationID string         `json:"organization_id"`
	ProjectID      string         `json:"project_id,omitempty"`
	ServerID       string         `json:"server_id,omitempty"`
	ApplicationID  string         `json:"application_id,omitempty"`
	ActorUserID    string         `json:"actor_user_id,omitempty"`
	ActorRole      contracts.Role `json:"actor_role"`
	ActorIP        string         `json:"actor_ip,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	Action         string         `json:"action"`
	ResourceType   string         `json:"resource_type"`
	ResourceID     string         `json:"resource_id"`
	OperationID    string         `json:"operation_id,omitempty"`
	ConfirmationID string         `json:"confirmation_id,omitempty"`
	RedactedParams map[string]any `json:"redacted_params,omitempty"`
	BeforeRef      string         `json:"before_ref,omitempty"`
	AfterRef       string         `json:"after_ref,omitempty"`
	Outcome        Outcome        `json:"outcome"`
	ErrorCode      string         `json:"error_code,omitempty"`
}

// Store persists and queries append-only audit events.
type Store interface {
	Append(ctx context.Context, ev Event) error
	ListByOrganization(ctx context.Context, orgID string, limit int) ([]Event, error)
}

// Recorder redacts parameters and assigns defaults before appending events.
type Recorder struct {
	store Store
	now   func() time.Time
}

// NewRecorder creates an audit Recorder backed by store.
func NewRecorder(store Store) *Recorder {
	return &Recorder{
		store: store,
		now:   time.Now,
	}
}

// Record sanitizes ev.RedactedParams and appends an immutable audit event.
func (r *Recorder) Record(ctx context.Context, ev Event) (Event, error) {
	if ev.OrganizationID == "" {
		return Event{}, errors.New("organization_id is required for audit event")
	}
	if ev.Action == "" || ev.ResourceType == "" || ev.ResourceID == "" {
		return Event{}, errors.New("action, resource_type, and resource_id are required")
	}
	if ev.ID == "" {
		ev.ID = newUUID()
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = r.now().UTC()
	}
	if ev.Outcome == "" {
		ev.Outcome = OutcomeSucceeded
	}
	if ev.RedactedParams != nil {
		ev.RedactedParams = logging.RedactMap(ev.RedactedParams)
	}
	if err := r.store.Append(ctx, ev); err != nil {
		return Event{}, err
	}
	return ev, nil
}

// MemoryStore is a thread-safe append-only in-memory audit Store for tests and local dev.
type MemoryStore struct {
	mu     sync.RWMutex
	events []Event
}

// NewMemoryStore constructs an empty in-memory audit store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{}
}

// Append adds a cloned Event to the append-only slice.
func (s *MemoryStore) Append(_ context.Context, ev Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev.RedactedParams = cloneMap(ev.RedactedParams)
	s.events = append(s.events, ev)
	return nil
}

// ListByOrganization returns up to limit events for orgID in reverse chronological order.
func (s *MemoryStore) ListByOrganization(_ context.Context, orgID string, limit int) ([]Event, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := make([]Event, 0)
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i].OrganizationID != orgID {
			continue
		}
		ev := s.events[i]
		ev.RedactedParams = cloneMap(ev.RedactedParams)
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// SQLStore persists audit events into PostgreSQL via database/sql.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a PostgreSQL-backed audit store.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

// Append inserts an immutable audit_events row.
func (s *SQLStore) Append(ctx context.Context, ev Event) error {
	paramsJSON, err := json.Marshal(ev.RedactedParams)
	if err != nil {
		return fmt.Errorf("marshal redacted_params: %w", err)
	}
	if len(paramsJSON) == 0 || string(paramsJSON) == "null" {
		paramsJSON = []byte(`{}`)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO audit_events (
			id, occurred_at, organization_id, project_id, server_id, application_id,
			actor_user_id, actor_role, actor_ip, session_id, action,
			resource_type, resource_id, operation_id, confirmation_id,
			redacted_params, before_ref, after_ref, outcome, error_code
		) VALUES (
			$1, $2, $3, NULLIF($4, '')::uuid, NULLIF($5, '')::uuid, NULLIF($6, '')::uuid,
			NULLIF($7, '')::uuid, $8, $9, NULLIF($10, '')::uuid, $11,
			$12, $13, NULLIF($14, '')::uuid, $15,
			$16::jsonb, $17, $18, $19, $20
		)`,
		ev.ID, ev.OccurredAt, ev.OrganizationID, ev.ProjectID, ev.ServerID, ev.ApplicationID,
		ev.ActorUserID, string(ev.ActorRole), ev.ActorIP, ev.SessionID, ev.Action,
		ev.ResourceType, ev.ResourceID, ev.OperationID, ev.ConfirmationID,
		string(paramsJSON), ev.BeforeRef, ev.AfterRef, string(ev.Outcome), ev.ErrorCode,
	)
	return err
}

// ListByOrganization fetches recent audit events scoped to orgID.
func (s *SQLStore) ListByOrganization(ctx context.Context, orgID string, limit int) ([]Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, occurred_at, organization_id::text, COALESCE(project_id::text, ''),
		       COALESCE(server_id::text, ''), COALESCE(application_id::text, ''),
		       COALESCE(actor_user_id::text, ''), actor_role, actor_ip,
		       COALESCE(session_id::text, ''), action, resource_type, resource_id,
		       COALESCE(operation_id::text, ''), confirmation_id, redacted_params::text,
		       before_ref, after_ref, outcome, error_code
		FROM audit_events
		WHERE organization_id = $1
		ORDER BY occurred_at DESC
		LIMIT $2`, orgID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []Event
	for rows.Next() {
		var ev Event
		var roleStr, outcomeStr, paramsRaw string
		if err := rows.Scan(
			&ev.ID, &ev.OccurredAt, &ev.OrganizationID, &ev.ProjectID,
			&ev.ServerID, &ev.ApplicationID, &ev.ActorUserID, &roleStr, &ev.ActorIP,
			&ev.SessionID, &ev.Action, &ev.ResourceType, &ev.ResourceID,
			&ev.OperationID, &ev.ConfirmationID, &paramsRaw,
			&ev.BeforeRef, &ev.AfterRef, &outcomeStr, &ev.ErrorCode,
		); err != nil {
			return nil, err
		}
		ev.ActorRole = contracts.Role(roleStr)
		ev.Outcome = Outcome(outcomeStr)
		if paramsRaw != "" {
			_ = json.Unmarshal([]byte(paramsRaw), &ev.RedactedParams)
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if m, ok := v.(map[string]any); ok {
			out[k] = cloneMap(m)
			continue
		}
		out[k] = v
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
