// Package deployments manages deployment records, lifecycle transitions, and Compose generation.
package deployments

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	ErrNotFound          = errors.New("deployment not found")
	ErrInProgress        = errors.New("deployment already in progress for application")
	ErrInvalidTransition = errors.New("invalid deployment state transition")
	ErrInvalidDeployment = errors.New("invalid deployment configuration")
)

var sha256ImageRefRE = regexp.MustCompile(`@sha256:[a-fA-F0-9]{64}$`)

type Deployment struct {
	ID             string                    `json:"id"`
	OrganizationID string                    `json:"organization_id"`
	ProjectID      string                    `json:"project_id"`
	ApplicationID  string                    `json:"application_id"`
	ServerID       string                    `json:"server_id"`
	OperationID    string                    `json:"operation_id,omitempty"`
	ImageRef       string                    `json:"image_ref"`
	PreviousImage  string                    `json:"previous_image,omitempty"`
	State          contracts.DeploymentState `json:"state"`
	ErrorMessage   string                    `json:"error_message,omitempty"`
	CreatedAt      time.Time                 `json:"created_at"`
	UpdatedAt      time.Time                 `json:"updated_at"`
	CompletedAt    *time.Time                `json:"completed_at,omitempty"`
}

type Store interface {
	Create(context.Context, Deployment) error
	Get(context.Context, string, string) (Deployment, error)
	GetByOperation(context.Context, string) (Deployment, error)
	List(context.Context, string, string) ([]Deployment, error)
	BindOperation(context.Context, string, string, string) error
	SetImageRef(context.Context, string, string, string) error
	Transition(context.Context, string, string, contracts.DeploymentState, string, time.Time) (Deployment, error)
}

type Service struct {
	store Store
	now   func() time.Time
}

func NewService(store Store) *Service {
	if store == nil {
		store = NewMemoryStore()
	}
	return &Service{store: store, now: time.Now}
}

func (s *Service) Create(ctx context.Context, orgID, projectID, appID, serverID, imageRef, previousImage string) (Deployment, error) {
	if orgID == "" || projectID == "" || appID == "" || serverID == "" {
		return Deployment{}, ErrInvalidDeployment
	}
	payload, err := json.Marshal(contracts.ApplicationDeployPayload{
		ApplicationID: appID, ImageRef: imageRef, ContainerPort: 1, BindLoopback: true,
	})
	if err != nil {
		return Deployment{}, fmt.Errorf("%w: %v", ErrInvalidDeployment, err)
	}
	if err := contracts.ValidatePayload(contracts.OpApplicationDeploy, payload); err != nil {
		return Deployment{}, fmt.Errorf("%w: %v", ErrInvalidDeployment, err)
	}
	if previousImage != "" {
		previousPayload, err := json.Marshal(contracts.ApplicationRollbackPayload{
			ApplicationID: appID, DeploymentID: "previous-release", TargetImageRef: previousImage,
			ContainerPort: 1, BindLoopback: true,
		})
		if err != nil {
			return Deployment{}, fmt.Errorf("%w: %v", ErrInvalidDeployment, err)
		}
		if err := contracts.ValidatePayload(contracts.OpApplicationRollback, previousPayload); err != nil {
			return Deployment{}, fmt.Errorf("%w: invalid previous image: %v", ErrInvalidDeployment, err)
		}
	}
	now := s.now().UTC()
	deployment := Deployment{
		ID:             newUUID(),
		OrganizationID: orgID,
		ProjectID:      projectID,
		ApplicationID:  appID,
		ServerID:       serverID,
		ImageRef:       imageRef,
		PreviousImage:  previousImage,
		State:          contracts.DeploymentStateQueued,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.store.Create(ctx, deployment); err != nil {
		return Deployment{}, err
	}
	return deployment, nil
}

func (s *Service) Get(ctx context.Context, orgID, deploymentID string) (Deployment, error) {
	return s.store.Get(ctx, orgID, deploymentID)
}

func (s *Service) GetByOperation(ctx context.Context, operationID string) (Deployment, error) {
	return s.store.GetByOperation(ctx, operationID)
}

func (s *Service) List(ctx context.Context, orgID, applicationID string) ([]Deployment, error) {
	return s.store.List(ctx, orgID, applicationID)
}

func (s *Service) BindOperation(ctx context.Context, orgID, deploymentID, operationID string) error {
	if operationID == "" {
		return ErrInvalidDeployment
	}
	return s.store.BindOperation(ctx, orgID, deploymentID, operationID)
}

func (s *Service) SetImageRef(ctx context.Context, orgID, deploymentID, imageRef string) error {
	if !sha256ImageRefRE.MatchString(imageRef) {
		return ErrInvalidDeployment
	}
	payload, err := json.Marshal(contracts.ApplicationDeployPayload{
		ApplicationID: "image-validation", ImageRef: imageRef, ContainerPort: 1, BindLoopback: true,
	})
	if err != nil || contracts.ValidatePayload(contracts.OpApplicationDeploy, payload) != nil {
		return ErrInvalidDeployment
	}
	return s.store.SetImageRef(ctx, orgID, deploymentID, imageRef)
}

func (s *Service) Transition(ctx context.Context, orgID, deploymentID string, next contracts.DeploymentState, errMessage string) (Deployment, error) {
	if _, err := s.store.Get(ctx, orgID, deploymentID); err != nil {
		return Deployment{}, err
	}
	return s.store.Transition(ctx, orgID, deploymentID, next, errMessage, s.now().UTC())
}

func canTransition(from, to contracts.DeploymentState) bool {
	switch from {
	case contracts.DeploymentStateQueued:
		return to == contracts.DeploymentStatePreparing || to == contracts.DeploymentStateCancelled || to == contracts.DeploymentStateDeployFailed
	case contracts.DeploymentStatePreparing:
		return to == contracts.DeploymentStateBuilding || to == contracts.DeploymentStatePulling ||
			to == contracts.DeploymentStateBuildFailed || to == contracts.DeploymentStateDeployFailed || to == contracts.DeploymentStateCancelled
	case contracts.DeploymentStateBuilding:
		return to == contracts.DeploymentStatePublishing || to == contracts.DeploymentStatePulling ||
			to == contracts.DeploymentStateBuildFailed || to == contracts.DeploymentStateCancelled
	case contracts.DeploymentStatePublishing:
		return to == contracts.DeploymentStatePulling || to == contracts.DeploymentStateDeployFailed || to == contracts.DeploymentStateCancelled
	case contracts.DeploymentStatePulling:
		return to == contracts.DeploymentStateStarting || to == contracts.DeploymentStateDeployFailed || to == contracts.DeploymentStateCancelled
	case contracts.DeploymentStateStarting:
		return to == contracts.DeploymentStateHealthChecking || to == contracts.DeploymentStateDeployFailed || to == contracts.DeploymentStateCancelled
	case contracts.DeploymentStateHealthChecking:
		return to == contracts.DeploymentStateSuccessful || to == contracts.DeploymentStateHealthCheckFailed || to == contracts.DeploymentStateCancelled
	default:
		return false
	}
}

type ComposeConfig struct {
	ApplicationID   string
	ImageRef        string
	ContainerPort   int
	BindLoopback    bool
	HealthCheckPath string
	RestartPolicy   string
	CPULimit        string
	MemoryLimit     string
	StoragePaths    []string
	Env             map[string]string
}

func GenerateCompose(cfg ComposeConfig) ([]byte, error) {
	payload := contracts.ApplicationDeployPayload{
		ApplicationID: cfg.ApplicationID, ImageRef: cfg.ImageRef, ContainerPort: cfg.ContainerPort,
		BindLoopback: cfg.BindLoopback, HealthCheckPath: cfg.HealthCheckPath,
		RestartPolicy: cfg.RestartPolicy, CPULimit: cfg.CPULimit, MemoryLimit: cfg.MemoryLimit,
		StoragePaths: cfg.StoragePaths, Env: cfg.Env,
	}
	compose, err := contracts.GenerateComposeConfig(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDeployment, err)
	}
	return compose, nil
}

type MemoryStore struct {
	mu          sync.RWMutex
	deployments map[string]Deployment
	order       []string
	activeApps  map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		deployments: make(map[string]Deployment),
		activeApps:  make(map[string]string),
	}
}

func (m *MemoryStore) Create(_ context.Context, deployment Deployment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	appKey := deployment.OrganizationID + ":" + deployment.ApplicationID
	if existingID := m.activeApps[appKey]; existingID != "" {
		if existing := m.deployments[existingID]; !isTerminal(existing.State) {
			return ErrInProgress
		}
	}
	m.deployments[deployment.ID] = deployment
	m.order = append(m.order, deployment.ID)
	m.activeApps[appKey] = deployment.ID
	return nil
}

func (m *MemoryStore) Get(_ context.Context, orgID, deploymentID string) (Deployment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	deployment, ok := m.deployments[deploymentID]
	if !ok || deployment.OrganizationID != orgID {
		return Deployment{}, ErrNotFound
	}
	return deployment, nil
}

func (m *MemoryStore) GetByOperation(_ context.Context, operationID string) (Deployment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, deployment := range m.deployments {
		if deployment.OperationID == operationID && operationID != "" {
			return deployment, nil
		}
	}
	return Deployment{}, ErrNotFound
}

func (m *MemoryStore) List(_ context.Context, orgID, applicationID string) ([]Deployment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Deployment, 0)
	for _, id := range m.order {
		deployment := m.deployments[id]
		if deployment.OrganizationID == orgID && (applicationID == "" || deployment.ApplicationID == applicationID) {
			out = append(out, deployment)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) BindOperation(_ context.Context, orgID, deploymentID, operationID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	deployment, ok := m.deployments[deploymentID]
	if !ok || deployment.OrganizationID != orgID {
		return ErrNotFound
	}
	if deployment.OperationID != "" && deployment.OperationID != operationID {
		return ErrInvalidDeployment
	}
	for _, current := range m.deployments {
		if current.OperationID == operationID && current.ID != deploymentID {
			return ErrInvalidDeployment
		}
	}
	deployment.OperationID = operationID
	deployment.UpdatedAt = time.Now().UTC()
	m.deployments[deploymentID] = deployment
	return nil
}

func (m *MemoryStore) SetImageRef(_ context.Context, orgID, deploymentID, imageRef string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	deployment, ok := m.deployments[deploymentID]
	if !ok || deployment.OrganizationID != orgID {
		return ErrNotFound
	}
	deployment.ImageRef = imageRef
	deployment.UpdatedAt = time.Now().UTC()
	m.deployments[deploymentID] = deployment
	return nil
}

func (m *MemoryStore) Transition(_ context.Context, orgID, deploymentID string, next contracts.DeploymentState, message string, at time.Time) (Deployment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	deployment, ok := m.deployments[deploymentID]
	if !ok || deployment.OrganizationID != orgID {
		return Deployment{}, ErrNotFound
	}
	if !canTransition(deployment.State, next) {
		return Deployment{}, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, deployment.State, next)
	}
	deployment.State = next
	deployment.ErrorMessage = message
	deployment.UpdatedAt = at
	if isTerminal(next) {
		completed := at
		deployment.CompletedAt = &completed
	}
	m.deployments[deploymentID] = deployment
	return deployment, nil
}

type SQLStore struct {
	db *sql.DB
}

func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

func (s *SQLStore) Create(ctx context.Context, d Deployment) error {
	result, err := s.db.ExecContext(ctx, `INSERT INTO deployments
		(id, organization_id, project_id, application_id, server_id, image_ref, previous_image, state, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`, d.ID, d.OrganizationID, d.ProjectID, d.ApplicationID,
		d.ServerID, d.ImageRef, d.PreviousImage, d.State, d.CreatedAt, d.UpdatedAt)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInProgress
	}
	return nil
}

func (s *SQLStore) Get(ctx context.Context, orgID, id string) (Deployment, error) {
	d, err := scanDeployment(s.db.QueryRowContext(ctx, `SELECT id::text, organization_id::text, project_id::text,
		application_id::text, server_id::text, operation_id::text, image_ref, previous_image, state, error_message,
		created_at, updated_at, completed_at FROM deployments WHERE organization_id=$1 AND id=$2`, orgID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Deployment{}, ErrNotFound
	}
	return d, err
}

func (s *SQLStore) GetByOperation(ctx context.Context, opID string) (Deployment, error) {
	d, err := scanDeployment(s.db.QueryRowContext(ctx, `SELECT id::text, organization_id::text, project_id::text,
		application_id::text, server_id::text, operation_id::text, image_ref, previous_image, state, error_message,
		created_at, updated_at, completed_at FROM deployments WHERE operation_id=$1`, opID))
	if errors.Is(err, sql.ErrNoRows) {
		return Deployment{}, ErrNotFound
	}
	return d, err
}

func (s *SQLStore) List(ctx context.Context, orgID, appID string) ([]Deployment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id::text, organization_id::text, project_id::text, application_id::text,
		server_id::text, operation_id::text, image_ref, previous_image, state, error_message, created_at, updated_at, completed_at
		FROM deployments WHERE organization_id=$1 AND ($2='' OR application_id::text=$2) ORDER BY created_at DESC`, orgID, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Deployment, 0)
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLStore) BindOperation(ctx context.Context, orgID, deploymentID, opID string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE deployments SET operation_id=$3, updated_at=NOW()
		WHERE organization_id=$1 AND id=$2 AND (operation_id IS NULL OR operation_id=$3)`, orgID, deploymentID, opID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLStore) SetImageRef(ctx context.Context, orgID, deploymentID, imageRef string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE deployments SET image_ref=$3, updated_at=NOW()
		WHERE organization_id=$1 AND id=$2`, orgID, deploymentID, imageRef)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLStore) Transition(ctx context.Context, orgID, id string, next contracts.DeploymentState, message string, at time.Time) (Deployment, error) {
	var completed any
	if isTerminal(next) {
		completed = at
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Deployment{}, err
	}
	defer tx.Rollback()
	var current contracts.DeploymentState
	if err := tx.QueryRowContext(ctx, `SELECT state FROM deployments WHERE organization_id=$1 AND id=$2 FOR UPDATE`,
		orgID, id).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Deployment{}, ErrNotFound
		}
		return Deployment{}, err
	}
	if !canTransition(current, next) {
		return Deployment{}, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, current, next)
	}
	_, err = tx.ExecContext(ctx, `UPDATE deployments SET state=$3, error_message=$4, updated_at=$5,
		completed_at=$6 WHERE organization_id=$1 AND id=$2`, orgID, id, next, message, at, completed)
	if err != nil {
		return Deployment{}, err
	}
	if err := tx.Commit(); err != nil {
		return Deployment{}, err
	}
	return s.Get(ctx, orgID, id)
}

type rowScanner interface {
	Scan(...any) error
}

func scanDeployment(row rowScanner) (Deployment, error) {
	var d Deployment
	var completed sql.NullTime
	var operationID sql.NullString
	var previousImage, errorMessage sql.NullString
	err := row.Scan(&d.ID, &d.OrganizationID, &d.ProjectID, &d.ApplicationID, &d.ServerID, &operationID,
		&d.ImageRef, &previousImage, &d.State, &errorMessage, &d.CreatedAt, &d.UpdatedAt, &completed)
	if err != nil {
		return Deployment{}, err
	}
	d.OperationID = operationID.String
	d.PreviousImage = previousImage.String
	d.ErrorMessage = errorMessage.String
	if completed.Valid {
		d.CompletedAt = &completed.Time
	}
	return d, nil
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func isTerminal(state contracts.DeploymentState) bool {
	switch state {
	case contracts.DeploymentStateSuccessful, contracts.DeploymentStateBuildFailed,
		contracts.DeploymentStateDeployFailed, contracts.DeploymentStateHealthCheckFailed,
		contracts.DeploymentStateCancelled:
		return true
	default:
		return false
	}
}
