package backups

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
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

type SQLStore struct {
	db *sql.DB
}

func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

func (s *SQLStore) UpsertSchedule(ctx context.Context, schedule Schedule) (Schedule, error) {
	if err := ValidateSchedule(schedule); err != nil {
		return Schedule{}, err
	}
	if s == nil || s.db == nil {
		return Schedule{}, errors.New("backup SQL store is not initialized")
	}
	if schedule.ID == "" {
		schedule.ID = newUUID()
	}
	now := time.Now().UTC()
	if schedule.CreatedAt.IsZero() {
		schedule.CreatedAt = now
	}
	schedule.UpdatedAt = now

	var out Schedule
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO backup_schedules (
			id, organization_id, application_id, cron_expression, sqlite_path,
			destination_prefix, external_destination, retention_count,
			encryption_required, enabled, last_enqueued_at, created_at, updated_at
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (organization_id, application_id) DO UPDATE SET
			cron_expression=EXCLUDED.cron_expression,
			sqlite_path=EXCLUDED.sqlite_path,
			destination_prefix=EXCLUDED.destination_prefix,
			external_destination=EXCLUDED.external_destination,
			retention_count=EXCLUDED.retention_count,
			encryption_required=EXCLUDED.encryption_required,
			enabled=EXCLUDED.enabled,
			updated_at=EXCLUDED.updated_at
		RETURNING id, organization_id, application_id, cron_expression, sqlite_path,
			destination_prefix, external_destination, retention_count,
			encryption_required, enabled, last_enqueued_at, created_at, updated_at`,
		schedule.ID, schedule.OrganizationID, schedule.ApplicationID, schedule.CronExpression,
		schedule.SQLitePath, schedule.DestinationPrefix, schedule.ExternalDestination,
		schedule.RetentionCount, schedule.EncryptionRequired, schedule.Enabled,
		schedule.LastEnqueuedAt, schedule.CreatedAt, schedule.UpdatedAt,
	).Scan(&out.ID, &out.OrganizationID, &out.ApplicationID, &out.CronExpression,
		&out.SQLitePath, &out.DestinationPrefix, &out.ExternalDestination,
		&out.RetentionCount, &out.EncryptionRequired, &out.Enabled,
		&out.LastEnqueuedAt, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return Schedule{}, err
	}
	return out, nil
}

func (s *SQLStore) GetSchedule(ctx context.Context, orgID, applicationID string) (Schedule, error) {
	if s == nil || s.db == nil {
		return Schedule{}, errors.New("backup SQL store is not initialized")
	}
	var out Schedule
	err := s.db.QueryRowContext(ctx, `
		SELECT id, organization_id, application_id, cron_expression, sqlite_path,
			destination_prefix, external_destination, retention_count,
			encryption_required, enabled, last_enqueued_at, created_at, updated_at
		FROM backup_schedules
		WHERE organization_id=$1 AND application_id=$2`, orgID, applicationID,
	).Scan(&out.ID, &out.OrganizationID, &out.ApplicationID, &out.CronExpression,
		&out.SQLitePath, &out.DestinationPrefix, &out.ExternalDestination,
		&out.RetentionCount, &out.EncryptionRequired, &out.Enabled,
		&out.LastEnqueuedAt, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Schedule{}, ErrNotFound
	}
	return out, err
}

func (s *SQLStore) ListSchedules(ctx context.Context, orgID string) ([]Schedule, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("backup SQL store is not initialized")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, organization_id, application_id, cron_expression, sqlite_path,
			destination_prefix, external_destination, retention_count,
			encryption_required, enabled, last_enqueued_at, created_at, updated_at
		FROM backup_schedules WHERE organization_id=$1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Schedule, 0)
	for rows.Next() {
		var schedule Schedule
		if err := rows.Scan(&schedule.ID, &schedule.OrganizationID, &schedule.ApplicationID,
			&schedule.CronExpression, &schedule.SQLitePath, &schedule.DestinationPrefix,
			&schedule.ExternalDestination, &schedule.RetentionCount,
			&schedule.EncryptionRequired, &schedule.Enabled, &schedule.LastEnqueuedAt,
			&schedule.CreatedAt, &schedule.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, schedule)
	}
	return out, rows.Err()
}

func (s *SQLStore) CreateRecord(ctx context.Context, record Record) (Record, error) {
	if s == nil || s.db == nil {
		return Record{}, errors.New("backup SQL store is not initialized")
	}
	if record.ID == "" {
		record.ID = newUUID()
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now().UTC()
	}
	var out Record
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO backup_records (
			id, organization_id, application_id, server_id, operation_id, schedule_id,
			state, sqlite_path, artifact_path, external_destination, verified,
			encrypted, size_bytes, checksum_sha256, error_message, created_at, completed_at
		)
		VALUES ($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''),$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
		RETURNING id, organization_id, application_id, server_id,
			COALESCE(operation_id::text,''), COALESCE(schedule_id::text,''), state,
			sqlite_path, artifact_path, external_destination, verified, encrypted,
			size_bytes, checksum_sha256, error_message, created_at, completed_at`,
		record.ID, record.OrganizationID, record.ApplicationID, record.ServerID,
		record.OperationID, record.ScheduleID, record.State, record.SQLitePath,
		record.ArtifactPath, record.ExternalDestination, record.Verified,
		record.Encrypted, record.SizeBytes, record.ChecksumSHA256,
		record.ErrorMessage, record.CreatedAt, record.CompletedAt,
	).Scan(&out.ID, &out.OrganizationID, &out.ApplicationID, &out.ServerID,
		&out.OperationID, &out.ScheduleID, &out.State, &out.SQLitePath,
		&out.ArtifactPath, &out.ExternalDestination, &out.Verified, &out.Encrypted,
		&out.SizeBytes, &out.ChecksumSHA256, &out.ErrorMessage,
		&out.CreatedAt, &out.CompletedAt)
	if err != nil {
		return Record{}, err
	}
	return out, nil
}

func (s *SQLStore) ListRecords(ctx context.Context, orgID, applicationID string) ([]Record, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("backup SQL store is not initialized")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, organization_id, application_id, server_id,
			COALESCE(operation_id::text,''), COALESCE(schedule_id::text,''), state,
			sqlite_path, artifact_path, external_destination, verified, encrypted,
			size_bytes, checksum_sha256, error_message, created_at, completed_at
		FROM backup_records
		WHERE organization_id=$1 AND application_id=$2
		ORDER BY created_at DESC`, orgID, applicationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Record, 0)
	for rows.Next() {
		var record Record
		if err := rows.Scan(&record.ID, &record.OrganizationID, &record.ApplicationID,
			&record.ServerID, &record.OperationID, &record.ScheduleID, &record.State,
			&record.SQLitePath, &record.ArtifactPath, &record.ExternalDestination,
			&record.Verified, &record.Encrypted, &record.SizeBytes,
			&record.ChecksumSHA256, &record.ErrorMessage, &record.CreatedAt,
			&record.CompletedAt); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func ValidateExternalDestination(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "s3" || u.Host == "" {
		return fmt.Errorf("%w: external_destination must be an s3://bucket/prefix URL", ErrInvalidConfig)
	}
	if u.User != nil {
		return fmt.Errorf("%w: external destination credentials must not be embedded", ErrInvalidConfig)
	}
	return nil
}

func RecordsToPrune(records []Record, retentionCount int) []Record {
	if retentionCount < 1 || len(records) <= retentionCount {
		return nil
	}
	ordered := append([]Record(nil), records...)
	for i := 0; i < len(ordered); i++ {
		for j := i + 1; j < len(ordered); j++ {
			if ordered[j].CreatedAt.Before(ordered[i].CreatedAt) {
				ordered[i], ordered[j] = ordered[j], ordered[i]
			}
		}
	}
	return ordered[:len(ordered)-retentionCount]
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
	if err := ValidateExternalDestination(s.ExternalDestination); err != nil {
		return err
	}
	return nil
}
