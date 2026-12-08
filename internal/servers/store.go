package servers

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	ErrServerNotFound        = errors.New("server not found")
	ErrAgentNotFound         = errors.New("server agent not found")
	ErrBootstrapPlanNotFound = errors.New("bootstrap plan not found")
)

const (
	PlanStatusPendingApproval = "pending_approval"
	PlanStatusApproved        = "approved"
	PlanStatusBootstrapping   = "bootstrapping"
	PlanStatusCompleted       = "completed"
	PlanStatusFailed          = "failed"
	PlanStatusRejected        = "rejected"
)

// Server represents a managed VPS registered in a GoDeploy organization.
// Bootstrap SSH private keys are never stored on Server.
type Server struct {
	ID                  string                `json:"id"`
	OrganizationID      string                `json:"organization_id"`
	ProjectID           string                `json:"project_id,omitempty"`
	Name                string                `json:"name"`
	Host                string                `json:"host"`
	SSHPort             int                   `json:"ssh_port"`
	SSHUser             string                `json:"ssh_user"`
	HostKeyFingerprint  string                `json:"host_key_fingerprint"`
	KnownHostsLine      string                `json:"known_hosts_line,omitempty"`
	State               contracts.ServerState `json:"state"`
	OSDistro            string                `json:"os_distro"`
	OSVersion           string                `json:"os_version"`
	Arch                string                `json:"arch"`
	CPUCores            int                   `json:"cpu_cores"`
	MemoryBytes         int64                 `json:"memory_bytes"`
	DiskTotalBytes      int64                 `json:"disk_total_bytes"`
	DiskFreeBytes       int64                 `json:"disk_free_bytes"`
	AgentVersion        string                `json:"agent_version"`
	DesiredAgentVersion string                `json:"desired_agent_version"`
	LastHeartbeatAt     *time.Time            `json:"last_heartbeat_at,omitempty"`
	BootstrapApprovedAt *time.Time            `json:"bootstrap_approved_at,omitempty"`
	BootstrapApprovedBy string                `json:"bootstrap_approved_by,omitempty"`
	CreatedAt           time.Time             `json:"created_at"`
	UpdatedAt           time.Time             `json:"updated_at"`
}

// ServerAgent tracks the enrolled per-server mTLS identity, enrollment token hash, and telemetry.
type ServerAgent struct {
	ID                  string         `json:"id"`
	ServerID            string         `json:"server_id"`
	CertSerial          string         `json:"cert_serial"`
	CertPEM             string         `json:"cert_pem,omitempty"`
	PublicKeyPEM        string         `json:"public_key_pem,omitempty"`
	EnrollmentTokenHash string         `json:"-"`
	EnrollmentExpiresAt *time.Time     `json:"enrollment_expires_at,omitempty"`
	EnrolledAt          *time.Time     `json:"enrolled_at,omitempty"`
	RevokedAt           *time.Time     `json:"revoked_at,omitempty"`
	RevocationReason    string         `json:"revocation_reason,omitempty"`
	AgentVersion        string         `json:"agent_version"`
	LastHeartbeatAt     *time.Time     `json:"last_heartbeat_at,omitempty"`
	LastAppliedState    map[string]any `json:"last_applied_state,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
}

// BootstrapPlanRecord persists a host preflight report, previewed provisioning plan, and approval status.
type BootstrapPlanRecord struct {
	ID                 string                        `json:"id"`
	ServerID           string                        `json:"server_id"`
	OrganizationID     string                        `json:"organization_id"`
	Preflight          contracts.HostPreflightReport `json:"preflight"`
	Plan               contracts.ProvisioningPlan    `json:"plan"`
	Status             string                        `json:"status"`
	ApprovedByUserID   string                        `json:"approved_by_user_id,omitempty"`
	ApprovedAt         *time.Time                    `json:"approved_at,omitempty"`
	ConfirmationID     string                        `json:"confirmation_id,omitempty"`
	BootstrapRevokedAt *time.Time                    `json:"bootstrap_revoked_at,omitempty"`
	RevocationGuidance string                        `json:"revocation_guidance,omitempty"`
	CreatedAt          time.Time                     `json:"created_at"`
}

// Store defines durable persistence for managed servers, bootstrap plans, and server agents.
type Store interface {
	CreateServer(ctx context.Context, srv Server) (Server, error)
	GetServer(ctx context.Context, orgID, serverID string) (Server, error)
	GetServerByID(ctx context.Context, serverID string) (Server, error)
	ListServers(ctx context.Context, orgID string) ([]Server, error)
	UpdateServer(ctx context.Context, srv Server) error

	CreateBootstrapPlan(ctx context.Context, plan BootstrapPlanRecord) (BootstrapPlanRecord, error)
	GetBootstrapPlan(ctx context.Context, orgID, serverID, planID string) (BootstrapPlanRecord, error)
	UpdateBootstrapPlan(ctx context.Context, plan BootstrapPlanRecord) error

	UpsertServerAgent(ctx context.Context, agent ServerAgent) (ServerAgent, error)
	CompleteEnrollment(ctx context.Context, serverID, expectedTokenHash string, updated ServerAgent, now time.Time) (ServerAgent, error)
	GetAgentByServerID(ctx context.Context, serverID string) (ServerAgent, error)
	GetAgentByCertSerial(ctx context.Context, serverID, certSerial string) (ServerAgent, error)

	MarkStaleServersOffline(ctx context.Context, staleBefore, now time.Time) ([]string, error)
}

// MemoryStore is a thread-safe in-memory Store for unit tests and local development.
type MemoryStore struct {
	mu          sync.RWMutex
	servers     map[string]Server
	serverOrder []string
	plans       map[string]BootstrapPlanRecord
	agents      map[string]ServerAgent // keyed by server_id
}

// NewMemoryStore constructs an empty in-memory server/agent store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		servers: make(map[string]Server),
		plans:   make(map[string]BootstrapPlanRecord),
		agents:  make(map[string]ServerAgent),
	}
}

func (s *MemoryStore) CreateServer(_ context.Context, srv Server) (Server, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if srv.ID == "" {
		srv.ID = newUUID()
	}
	now := time.Now().UTC()
	if srv.CreatedAt.IsZero() {
		srv.CreatedAt = now
	}
	if srv.UpdatedAt.IsZero() {
		srv.UpdatedAt = srv.CreatedAt
	}
	stored := cloneServer(srv)
	s.servers[stored.ID] = stored
	s.serverOrder = append(s.serverOrder, stored.ID)
	return cloneServer(stored), nil
}

func (s *MemoryStore) GetServer(_ context.Context, orgID, serverID string) (Server, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	srv, ok := s.servers[serverID]
	if !ok || srv.OrganizationID != orgID {
		return Server{}, ErrServerNotFound
	}
	return cloneServer(srv), nil
}

func (s *MemoryStore) GetServerByID(_ context.Context, serverID string) (Server, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	srv, ok := s.servers[serverID]
	if !ok {
		return Server{}, ErrServerNotFound
	}
	return cloneServer(srv), nil
}

func (s *MemoryStore) ListServers(_ context.Context, orgID string) ([]Server, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Server, 0)
	for _, id := range s.serverOrder {
		srv := s.servers[id]
		if srv.OrganizationID == orgID {
			out = append(out, cloneServer(srv))
		}
	}
	return out, nil
}

func (s *MemoryStore) UpdateServer(_ context.Context, srv Server) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.servers[srv.ID]
	if !ok || existing.OrganizationID != srv.OrganizationID {
		return ErrServerNotFound
	}
	s.servers[srv.ID] = cloneServer(srv)
	return nil
}

func (s *MemoryStore) CreateBootstrapPlan(_ context.Context, plan BootstrapPlanRecord) (BootstrapPlanRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if plan.ID == "" {
		plan.ID = newUUID()
	}
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = time.Now().UTC()
	}
	stored := clonePlanRecord(plan)
	s.plans[stored.ID] = stored
	return clonePlanRecord(stored), nil
}

func (s *MemoryStore) GetBootstrapPlan(_ context.Context, orgID, serverID, planID string) (BootstrapPlanRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.plans[planID]
	if !ok || rec.OrganizationID != orgID || rec.ServerID != serverID {
		return BootstrapPlanRecord{}, ErrBootstrapPlanNotFound
	}
	return clonePlanRecord(rec), nil
}

func (s *MemoryStore) UpdateBootstrapPlan(_ context.Context, plan BootstrapPlanRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.plans[plan.ID]
	if !ok || existing.OrganizationID != plan.OrganizationID || existing.ServerID != plan.ServerID {
		return ErrBootstrapPlanNotFound
	}
	s.plans[plan.ID] = clonePlanRecord(plan)
	return nil
}

func (s *MemoryStore) UpsertServerAgent(_ context.Context, agent ServerAgent) (ServerAgent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.agents[agent.ServerID]; ok {
		if agent.ID == "" {
			agent.ID = existing.ID
		}
		if agent.CreatedAt.IsZero() {
			agent.CreatedAt = existing.CreatedAt
		}
	}
	if agent.ID == "" {
		agent.ID = newUUID()
	}
	if agent.CreatedAt.IsZero() {
		agent.CreatedAt = time.Now().UTC()
	}
	stored := cloneServerAgent(agent)
	s.agents[stored.ServerID] = stored
	return cloneServerAgent(stored), nil
}

func (s *MemoryStore) CompleteEnrollment(_ context.Context, serverID, expectedTokenHash string, updated ServerAgent, now time.Time) (ServerAgent, error) {
	if strings.TrimSpace(expectedTokenHash) == "" {
		return ServerAgent{}, ErrInvalidEnrollmentToken
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	agent, ok := s.agents[serverID]
	if !ok {
		return ServerAgent{}, ErrAgentNotFound
	}
	if err := validateEnrollmentCandidate(agent, expectedTokenHash, now); err != nil {
		return ServerAgent{}, err
	}

	enrolledAt := now.UTC()
	agent.CertSerial = updated.CertSerial
	agent.CertPEM = updated.CertPEM
	agent.PublicKeyPEM = updated.PublicKeyPEM
	agent.AgentVersion = updated.AgentVersion
	agent.EnrolledAt = &enrolledAt
	agent.EnrollmentTokenHash = ""
	agent.EnrollmentExpiresAt = nil
	s.agents[serverID] = agent
	return cloneServerAgent(agent), nil
}

func validateEnrollmentCandidate(agent ServerAgent, expectedTokenHash string, now time.Time) error {
	if agent.RevokedAt != nil {
		return ErrAgentRevoked
	}
	if agent.EnrolledAt != nil || agent.EnrollmentTokenHash == "" {
		return ErrEnrollmentTokenUsed
	}
	if agent.EnrollmentExpiresAt == nil || !now.Before(*agent.EnrollmentExpiresAt) {
		return ErrEnrollmentTokenExpired
	}
	if subtle.ConstantTimeCompare([]byte(expectedTokenHash), []byte(agent.EnrollmentTokenHash)) != 1 {
		return ErrInvalidEnrollmentToken
	}
	return nil
}

func (s *MemoryStore) GetAgentByServerID(_ context.Context, serverID string) (ServerAgent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	agent, ok := s.agents[serverID]
	if !ok {
		return ServerAgent{}, ErrAgentNotFound
	}
	return cloneServerAgent(agent), nil
}

func (s *MemoryStore) GetAgentByCertSerial(_ context.Context, serverID, certSerial string) (ServerAgent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	agent, ok := s.agents[serverID]
	if !ok || agent.CertSerial == "" || agent.CertSerial != certSerial {
		return ServerAgent{}, ErrAgentNotFound
	}
	return cloneServerAgent(agent), nil
}

func (s *MemoryStore) MarkStaleServersOffline(_ context.Context, staleBefore, now time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var marked []string
	for _, id := range s.serverOrder {
		srv := s.servers[id]
		if srv.State != contracts.ServerStateReady || srv.LastHeartbeatAt == nil {
			continue
		}
		if srv.LastHeartbeatAt.Before(staleBefore) {
			srv.State = contracts.ServerStateOffline
			srv.UpdatedAt = now
			s.servers[id] = srv
			marked = append(marked, id)
		}
	}
	return marked, nil
}

// SQLStore persists servers, bootstrap plans, and agents into PostgreSQL via database/sql.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a PostgreSQL-backed Store targeting migrations/0004_servers_and_agent.sql.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

func (s *SQLStore) CreateServer(ctx context.Context, srv Server) (Server, error) {
	if srv.ID == "" {
		srv.ID = newUUID()
	}
	now := time.Now().UTC()
	if srv.CreatedAt.IsZero() {
		srv.CreatedAt = now
	}
	if srv.UpdatedAt.IsZero() {
		srv.UpdatedAt = srv.CreatedAt
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO servers (
			id, organization_id, project_id, name, host, ssh_port, ssh_user,
			host_key_fingerprint, state, os_distro, os_version, arch,
			cpu_cores, memory_bytes, disk_total_bytes, disk_free_bytes,
			agent_version, desired_agent_version, last_heartbeat_at,
			bootstrap_approved_at, bootstrap_approved_by, created_at, updated_at, known_hosts_line
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12,
			$13, $14, $15, $16,
			$17, $18, $19,
			$20, $21, $22, $23, $24
		)
	`,
		srv.ID, srv.OrganizationID, nullableUUID(srv.ProjectID), srv.Name, srv.Host, srv.SSHPort, srv.SSHUser,
		srv.HostKeyFingerprint, string(srv.State), srv.OSDistro, srv.OSVersion, srv.Arch,
		srv.CPUCores, srv.MemoryBytes, srv.DiskTotalBytes, srv.DiskFreeBytes,
		srv.AgentVersion, srv.DesiredAgentVersion, srv.LastHeartbeatAt,
		srv.BootstrapApprovedAt, nullableUUID(srv.BootstrapApprovedBy), srv.CreatedAt, srv.UpdatedAt, srv.KnownHostsLine,
	)
	if err != nil {
		return Server{}, fmt.Errorf("insert server: %w", err)
	}
	return cloneServer(srv), nil
}

func (s *SQLStore) GetServer(ctx context.Context, orgID, serverID string) (Server, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id, organization_id, COALESCE(project_id::text, ''), name, host, ssh_port, ssh_user,
			host_key_fingerprint, state, os_distro, os_version, arch,
			cpu_cores, memory_bytes, disk_total_bytes, disk_free_bytes,
			agent_version, desired_agent_version, last_heartbeat_at,
			bootstrap_approved_at, COALESCE(bootstrap_approved_by::text, ''), created_at, updated_at, known_hosts_line
		FROM servers
		WHERE id = $1 AND organization_id = $2
	`, serverID, orgID)
	return scanServer(row)
}

func (s *SQLStore) GetServerByID(ctx context.Context, serverID string) (Server, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id, organization_id, COALESCE(project_id::text, ''), name, host, ssh_port, ssh_user,
			host_key_fingerprint, state, os_distro, os_version, arch,
			cpu_cores, memory_bytes, disk_total_bytes, disk_free_bytes,
			agent_version, desired_agent_version, last_heartbeat_at,
			bootstrap_approved_at, COALESCE(bootstrap_approved_by::text, ''), created_at, updated_at, known_hosts_line
		FROM servers
		WHERE id = $1
	`, serverID)
	return scanServer(row)
}

func (s *SQLStore) ListServers(ctx context.Context, orgID string) ([]Server, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			id, organization_id, COALESCE(project_id::text, ''), name, host, ssh_port, ssh_user,
			host_key_fingerprint, state, os_distro, os_version, arch,
			cpu_cores, memory_bytes, disk_total_bytes, disk_free_bytes,
			agent_version, desired_agent_version, last_heartbeat_at,
			bootstrap_approved_at, COALESCE(bootstrap_approved_by::text, ''), created_at, updated_at, known_hosts_line
		FROM servers
		WHERE organization_id = $1
		ORDER BY created_at ASC
	`, orgID)
	if err != nil {
		return nil, fmt.Errorf("list servers: %w", err)
	}
	defer rows.Close()

	var out []Server
	for rows.Next() {
		srv, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

func (s *SQLStore) UpdateServer(ctx context.Context, srv Server) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE servers SET
			project_id = $3,
			name = $4,
			host = $5,
			ssh_port = $6,
			ssh_user = $7,
			host_key_fingerprint = $8,
			state = $9,
			os_distro = $10,
			os_version = $11,
			arch = $12,
			cpu_cores = $13,
			memory_bytes = $14,
			disk_total_bytes = $15,
			disk_free_bytes = $16,
			agent_version = $17,
			desired_agent_version = $18,
			last_heartbeat_at = $19,
			bootstrap_approved_at = $20,
			bootstrap_approved_by = $21,
			updated_at = $22,
			known_hosts_line = $23
		WHERE id = $1 AND organization_id = $2
	`,
		srv.ID, srv.OrganizationID, nullableUUID(srv.ProjectID), srv.Name, srv.Host, srv.SSHPort, srv.SSHUser,
		srv.HostKeyFingerprint, string(srv.State), srv.OSDistro, srv.OSVersion, srv.Arch,
		srv.CPUCores, srv.MemoryBytes, srv.DiskTotalBytes, srv.DiskFreeBytes,
		srv.AgentVersion, srv.DesiredAgentVersion, srv.LastHeartbeatAt,
		srv.BootstrapApprovedAt, nullableUUID(srv.BootstrapApprovedBy), srv.UpdatedAt, srv.KnownHostsLine,
	)
	if err != nil {
		return fmt.Errorf("update server: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrServerNotFound
	}
	return nil
}

func (s *SQLStore) CreateBootstrapPlan(ctx context.Context, plan BootstrapPlanRecord) (BootstrapPlanRecord, error) {
	if plan.ID == "" {
		plan.ID = newUUID()
	}
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = time.Now().UTC()
	}
	preflightJSON, err := json.Marshal(plan.Preflight)
	if err != nil {
		return BootstrapPlanRecord{}, fmt.Errorf("marshal preflight: %w", err)
	}
	planJSON, err := json.Marshal(plan.Plan)
	if err != nil {
		return BootstrapPlanRecord{}, fmt.Errorf("marshal plan: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO server_bootstrap_plans (
			id, server_id, organization_id, preflight, plan, status,
			approved_by_user_id, approved_at, confirmation_id,
			bootstrap_revoked_at, revocation_guidance, created_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9,
			$10, $11, $12
		)
	`,
		plan.ID, plan.ServerID, plan.OrganizationID, preflightJSON, planJSON, plan.Status,
		nullableUUID(plan.ApprovedByUserID), plan.ApprovedAt, plan.ConfirmationID,
		plan.BootstrapRevokedAt, plan.RevocationGuidance, plan.CreatedAt,
	)
	if err != nil {
		return BootstrapPlanRecord{}, fmt.Errorf("insert bootstrap plan: %w", err)
	}
	return clonePlanRecord(plan), nil
}

func (s *SQLStore) GetBootstrapPlan(ctx context.Context, orgID, serverID, planID string) (BootstrapPlanRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id, server_id, organization_id, preflight, plan, status,
			COALESCE(approved_by_user_id::text, ''), approved_at, confirmation_id,
			bootstrap_revoked_at, revocation_guidance, created_at
		FROM server_bootstrap_plans
		WHERE id = $1 AND server_id = $2 AND organization_id = $3
	`, planID, serverID, orgID)
	return scanBootstrapPlan(row)
}

func (s *SQLStore) UpdateBootstrapPlan(ctx context.Context, plan BootstrapPlanRecord) error {
	preflightJSON, err := json.Marshal(plan.Preflight)
	if err != nil {
		return fmt.Errorf("marshal preflight: %w", err)
	}
	planJSON, err := json.Marshal(plan.Plan)
	if err != nil {
		return fmt.Errorf("marshal plan: %w", err)
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE server_bootstrap_plans SET
			preflight = $4,
			plan = $5,
			status = $6,
			approved_by_user_id = $7,
			approved_at = $8,
			confirmation_id = $9,
			bootstrap_revoked_at = $10,
			revocation_guidance = $11
		WHERE id = $1 AND server_id = $2 AND organization_id = $3
	`,
		plan.ID, plan.ServerID, plan.OrganizationID, preflightJSON, planJSON, plan.Status,
		nullableUUID(plan.ApprovedByUserID), plan.ApprovedAt, plan.ConfirmationID,
		plan.BootstrapRevokedAt, plan.RevocationGuidance,
	)
	if err != nil {
		return fmt.Errorf("update bootstrap plan: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrBootstrapPlanNotFound
	}
	return nil
}

func (s *SQLStore) UpsertServerAgent(ctx context.Context, agent ServerAgent) (ServerAgent, error) {
	if agent.ID == "" {
		agent.ID = newUUID()
	}
	if agent.CreatedAt.IsZero() {
		agent.CreatedAt = time.Now().UTC()
	}
	stateJSON, err := json.Marshal(agent.LastAppliedState)
	if err != nil {
		return ServerAgent{}, fmt.Errorf("marshal last_applied_state: %w", err)
	}
	if len(stateJSON) == 0 || string(stateJSON) == "null" {
		stateJSON = []byte(`{}`)
	}

	row := s.db.QueryRowContext(ctx, `
		INSERT INTO server_agents (
			id, server_id, cert_serial, cert_pem, public_key_pem,
			enrollment_token_hash, enrollment_expires_at, enrolled_at,
			revoked_at, revocation_reason, agent_version, last_heartbeat_at,
			last_applied_state, created_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6, $7, $8,
			$9, $10, $11, $12,
			$13, $14
		)
		ON CONFLICT (server_id) DO UPDATE SET
			cert_serial = EXCLUDED.cert_serial,
			cert_pem = EXCLUDED.cert_pem,
			public_key_pem = EXCLUDED.public_key_pem,
			enrollment_token_hash = EXCLUDED.enrollment_token_hash,
			enrollment_expires_at = EXCLUDED.enrollment_expires_at,
			enrolled_at = EXCLUDED.enrolled_at,
			revoked_at = EXCLUDED.revoked_at,
			revocation_reason = EXCLUDED.revocation_reason,
			agent_version = EXCLUDED.agent_version,
			last_heartbeat_at = EXCLUDED.last_heartbeat_at,
			last_applied_state = EXCLUDED.last_applied_state
		RETURNING id, created_at
	`,
		agent.ID, agent.ServerID, agent.CertSerial, agent.CertPEM, agent.PublicKeyPEM,
		agent.EnrollmentTokenHash, agent.EnrollmentExpiresAt, agent.EnrolledAt,
		agent.RevokedAt, agent.RevocationReason, agent.AgentVersion, agent.LastHeartbeatAt,
		stateJSON, agent.CreatedAt,
	)
	if err := row.Scan(&agent.ID, &agent.CreatedAt); err != nil {
		return ServerAgent{}, fmt.Errorf("upsert server agent: %w", err)
	}
	return cloneServerAgent(agent), nil
}

func (s *SQLStore) CompleteEnrollment(ctx context.Context, serverID, expectedTokenHash string, updated ServerAgent, now time.Time) (ServerAgent, error) {
	if strings.TrimSpace(expectedTokenHash) == "" {
		return ServerAgent{}, ErrInvalidEnrollmentToken
	}

	enrolledAt := now.UTC()
	row := s.db.QueryRowContext(ctx, `
		UPDATE server_agents
		SET cert_serial = $1,
			cert_pem = $2,
			public_key_pem = $3,
			agent_version = $4,
			enrolled_at = $5,
			enrollment_token_hash = '',
			enrollment_expires_at = NULL
		WHERE server_id = $6
		  AND enrollment_token_hash = $7
		  AND enrollment_token_hash <> ''
		  AND enrolled_at IS NULL
		  AND revoked_at IS NULL
		  AND enrollment_expires_at IS NOT NULL
		  AND enrollment_expires_at > $5
		RETURNING
			id, server_id, cert_serial, cert_pem, public_key_pem,
			enrollment_token_hash, enrollment_expires_at, enrolled_at,
			revoked_at, revocation_reason, agent_version, last_heartbeat_at,
			last_applied_state, created_at
	`,
		updated.CertSerial, updated.CertPEM, updated.PublicKeyPEM, updated.AgentVersion,
		enrolledAt, serverID, expectedTokenHash,
	)
	agent, err := scanServerAgent(row)
	if err == nil {
		return agent, nil
	}
	if !errors.Is(err, ErrAgentNotFound) {
		return ServerAgent{}, fmt.Errorf("complete enrollment: %w", err)
	}

	existing, lookupErr := s.GetAgentByServerID(ctx, serverID)
	if lookupErr != nil {
		return ServerAgent{}, lookupErr
	}
	if err := validateEnrollmentCandidate(existing, expectedTokenHash, enrolledAt); err != nil {
		return ServerAgent{}, err
	}
	return ServerAgent{}, ErrEnrollmentTokenUsed
}

func (s *SQLStore) GetAgentByServerID(ctx context.Context, serverID string) (ServerAgent, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id, server_id, cert_serial, cert_pem, public_key_pem,
			enrollment_token_hash, enrollment_expires_at, enrolled_at,
			revoked_at, revocation_reason, agent_version, last_heartbeat_at,
			last_applied_state, created_at
		FROM server_agents
		WHERE server_id = $1
	`, serverID)
	return scanServerAgent(row)
}

func (s *SQLStore) GetAgentByCertSerial(ctx context.Context, serverID, certSerial string) (ServerAgent, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT
			id, server_id, cert_serial, cert_pem, public_key_pem,
			enrollment_token_hash, enrollment_expires_at, enrolled_at,
			revoked_at, revocation_reason, agent_version, last_heartbeat_at,
			last_applied_state, created_at
		FROM server_agents
		WHERE server_id = $1 AND cert_serial = $2 AND cert_serial <> ''
	`, serverID, certSerial)
	return scanServerAgent(row)
}

func (s *SQLStore) MarkStaleServersOffline(ctx context.Context, staleBefore, now time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		UPDATE servers
		SET state = $1, updated_at = $2
		WHERE state = $3 AND last_heartbeat_at IS NOT NULL AND last_heartbeat_at < $4
		RETURNING id
	`, string(contracts.ServerStateOffline), now, string(contracts.ServerStateReady), staleBefore)
	if err != nil {
		return nil, fmt.Errorf("mark stale servers offline: %w", err)
	}
	defer rows.Close()

	var marked []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		marked = append(marked, id)
	}
	return marked, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanServer(row rowScanner) (Server, error) {
	var srv Server
	var state string
	var lastHB, approvedAt sql.NullTime
	err := row.Scan(
		&srv.ID, &srv.OrganizationID, &srv.ProjectID, &srv.Name, &srv.Host, &srv.SSHPort, &srv.SSHUser,
		&srv.HostKeyFingerprint, &state, &srv.OSDistro, &srv.OSVersion, &srv.Arch,
		&srv.CPUCores, &srv.MemoryBytes, &srv.DiskTotalBytes, &srv.DiskFreeBytes,
		&srv.AgentVersion, &srv.DesiredAgentVersion, &lastHB,
		&approvedAt, &srv.BootstrapApprovedBy, &srv.CreatedAt, &srv.UpdatedAt, &srv.KnownHostsLine,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, ErrServerNotFound
	}
	if err != nil {
		return Server{}, fmt.Errorf("scan server: %w", err)
	}
	srv.State = contracts.ServerState(state)
	srv.LastHeartbeatAt = nullTimePtr(lastHB)
	srv.BootstrapApprovedAt = nullTimePtr(approvedAt)
	return srv, nil
}

func scanBootstrapPlan(row rowScanner) (BootstrapPlanRecord, error) {
	var rec BootstrapPlanRecord
	var preflightRaw, planRaw []byte
	var approvedAt, revokedAt sql.NullTime
	err := row.Scan(
		&rec.ID, &rec.ServerID, &rec.OrganizationID, &preflightRaw, &planRaw, &rec.Status,
		&rec.ApprovedByUserID, &approvedAt, &rec.ConfirmationID,
		&revokedAt, &rec.RevocationGuidance, &rec.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return BootstrapPlanRecord{}, ErrBootstrapPlanNotFound
	}
	if err != nil {
		return BootstrapPlanRecord{}, fmt.Errorf("scan bootstrap plan: %w", err)
	}
	if len(preflightRaw) > 0 {
		if err := json.Unmarshal(preflightRaw, &rec.Preflight); err != nil {
			return BootstrapPlanRecord{}, fmt.Errorf("unmarshal preflight: %w", err)
		}
	}
	if len(planRaw) > 0 {
		if err := json.Unmarshal(planRaw, &rec.Plan); err != nil {
			return BootstrapPlanRecord{}, fmt.Errorf("unmarshal plan: %w", err)
		}
	}
	rec.ApprovedAt = nullTimePtr(approvedAt)
	rec.BootstrapRevokedAt = nullTimePtr(revokedAt)
	return rec, nil
}

func scanServerAgent(row rowScanner) (ServerAgent, error) {
	var agent ServerAgent
	var expAt, enrolledAt, revokedAt, lastHB sql.NullTime
	var stateRaw []byte
	err := row.Scan(
		&agent.ID, &agent.ServerID, &agent.CertSerial, &agent.CertPEM, &agent.PublicKeyPEM,
		&agent.EnrollmentTokenHash, &expAt, &enrolledAt,
		&revokedAt, &agent.RevocationReason, &agent.AgentVersion, &lastHB,
		&stateRaw, &agent.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ServerAgent{}, ErrAgentNotFound
	}
	if err != nil {
		return ServerAgent{}, fmt.Errorf("scan server agent: %w", err)
	}
	agent.EnrollmentExpiresAt = nullTimePtr(expAt)
	agent.EnrolledAt = nullTimePtr(enrolledAt)
	agent.RevokedAt = nullTimePtr(revokedAt)
	agent.LastHeartbeatAt = nullTimePtr(lastHB)
	if len(stateRaw) > 0 {
		if err := json.Unmarshal(stateRaw, &agent.LastAppliedState); err != nil {
			return ServerAgent{}, fmt.Errorf("unmarshal last_applied_state: %w", err)
		}
	}
	return agent, nil
}

func nullableUUID(v string) sql.NullString {
	if v == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: v, Valid: true}
}

func nullTimePtr(nt sql.NullTime) *time.Time {
	if !nt.Valid {
		return nil
	}
	t := nt.Time.UTC()
	return &t
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func cloneServer(in Server) Server {
	out := in
	out.LastHeartbeatAt = cloneTimePtr(in.LastHeartbeatAt)
	out.BootstrapApprovedAt = cloneTimePtr(in.BootstrapApprovedAt)
	return out
}

func clonePlanRecord(in BootstrapPlanRecord) BootstrapPlanRecord {
	out := in
	out.ApprovedAt = cloneTimePtr(in.ApprovedAt)
	out.BootstrapRevokedAt = cloneTimePtr(in.BootstrapRevokedAt)
	out.Plan.Steps = slices.Clone(in.Plan.Steps)
	out.Plan.PrivilegeRequirements = slices.Clone(in.Plan.PrivilegeRequirements)
	return out
}

func cloneServerAgent(in ServerAgent) ServerAgent {
	out := in
	out.EnrollmentExpiresAt = cloneTimePtr(in.EnrollmentExpiresAt)
	out.EnrolledAt = cloneTimePtr(in.EnrolledAt)
	out.RevokedAt = cloneTimePtr(in.RevokedAt)
	out.LastHeartbeatAt = cloneTimePtr(in.LastHeartbeatAt)
	if in.LastAppliedState != nil {
		out.LastAppliedState = make(map[string]any, len(in.LastAppliedState))
		for k, v := range in.LastAppliedState {
			out.LastAppliedState[k] = v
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
