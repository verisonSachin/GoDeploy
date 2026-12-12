package backups

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound      = errors.New("backup not found")
	ErrInvalidConfig = errors.New("invalid backup configuration")
)

type Schedule struct {
	ID                  string     `json:"id"`
	OrganizationID      string     `json:"organization_id"`
	ApplicationID       string     `json:"application_id"`
	CronExpression      string     `json:"cron_expression"`
	SQLitePath          string     `json:"sqlite_path"`
	DestinationPrefix   string     `json:"destination_prefix"`
	ExternalDestination string     `json:"external_destination,omitempty"`
	RetentionCount      int        `json:"retention_count"`
	EncryptionRequired  bool       `json:"encryption_required"`
	Enabled             bool       `json:"enabled"`
	LastEnqueuedAt      *time.Time `json:"last_enqueued_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

type Record struct {
	ID                  string     `json:"id"`
	OrganizationID      string     `json:"organization_id"`
	ApplicationID       string     `json:"application_id"`
	ServerID            string     `json:"server_id"`
	OperationID         string     `json:"operation_id,omitempty"`
	ScheduleID          string     `json:"schedule_id,omitempty"`
	State               string     `json:"state"`
	SQLitePath          string     `json:"sqlite_path"`
	ArtifactPath        string     `json:"artifact_path"`
	ExternalDestination string     `json:"external_destination,omitempty"`
	Verified            bool       `json:"verified"`
	Encrypted           bool       `json:"encrypted"`
	SizeBytes           int64      `json:"size_bytes"`
	ChecksumSHA256      string     `json:"checksum_sha256,omitempty"`
	ErrorMessage        string     `json:"error_message,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	CompletedAt         *time.Time `json:"completed_at,omitempty"`
}

type Store interface {
	UpsertSchedule(ctx context.Context, schedule Schedule) (Schedule, error)
	GetSchedule(ctx context.Context, orgID, applicationID string) (Schedule, error)
	ListSchedules(ctx context.Context, orgID string) ([]Schedule, error)
	CreateRecord(ctx context.Context, record Record) (Record, error)
	ListRecords(ctx context.Context, orgID, applicationID string) ([]Record, error)
}

type MemoryStore struct {
	mu        sync.RWMutex
	schedules map[string]Schedule
	records   map[string][]Record
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{schedules: make(map[string]Schedule), records: make(map[string][]Record)}
}

func (m *MemoryStore) UpsertSchedule(_ context.Context, s Schedule) (Schedule, error) {
	if err := ValidateSchedule(s); err != nil {
		return Schedule{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := s.OrganizationID + ":" + s.ApplicationID
	if s.ID == "" {
		s.ID = fmt.Sprintf("bks-%d", time.Now().UnixNano())
	}
	now := time.Now().UTC()
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	s.UpdatedAt = now
	m.schedules[key] = s
	return s, nil
}

func (m *MemoryStore) GetSchedule(_ context.Context, orgID, applicationID string) (Schedule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.schedules[orgID+":"+applicationID]
	if !ok {
		return Schedule{}, ErrNotFound
	}
	return s, nil
}

func (m *MemoryStore) ListSchedules(_ context.Context, orgID string) ([]Schedule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Schedule, 0)
	for _, s := range m.schedules {
		if s.OrganizationID == orgID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *MemoryStore) CreateRecord(_ context.Context, r Record) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.ID == "" {
		r.ID = fmt.Sprintf("bk-%d", time.Now().UnixNano())
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	key := r.OrganizationID + ":" + r.ApplicationID
	m.records[key] = append(m.records[key], r)
	return r, nil
}

func (m *MemoryStore) ListRecords(_ context.Context, orgID, applicationID string) ([]Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Record(nil), m.records[orgID+":"+applicationID]...), nil
}

func ValidateSchedule(s Schedule) error {
	if strings.TrimSpace(s.OrganizationID) == "" || strings.TrimSpace(s.ApplicationID) == "" {
		return fmt.Errorf("%w: organization and application are required", ErrInvalidConfig)
	}
	if strings.TrimSpace(s.CronExpression) == "" {
		return fmt.Errorf("%w: cron_expression is required", ErrInvalidConfig)
	}
	if !strings.HasPrefix(s.SQLitePath, "/") || !strings.HasPrefix(s.DestinationPrefix, "/") {
		return fmt.Errorf("%w: absolute SQLite and destination paths are required", ErrInvalidConfig)
	}
	if s.RetentionCount < 1 || s.RetentionCount > 365 {
		return fmt.Errorf("%w: retention_count must be between 1 and 365", ErrInvalidConfig)
	}
	return nil
}
