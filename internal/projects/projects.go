package projects

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound    = errors.New("project not found")
	ErrSlugTaken   = errors.New("project slug already exists in organization")
	ErrInvalidSlug = errors.New("project slug must be 3-48 lowercase alphanumeric or hyphen characters")
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$`)

// Project groups related applications and environments inside an organization.
type Project struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	Slug           string    `json:"slug"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	CreatedAt      time.Time `json:"created_at"`
}

// Store abstracts persistence for projects and developer project assignments.
type Store interface {
	CreateProject(ctx context.Context, p Project) error
	GetProject(ctx context.Context, orgID, projectID string) (Project, error)
	ListProjects(ctx context.Context, orgID string) ([]Project, error)
	AssignUser(ctx context.Context, projectID, userID string, at time.Time) error
	UnassignUser(ctx context.Context, projectID, userID string) error
	ListAssignedProjectIDs(ctx context.Context, orgID, userID string) (map[string]bool, error)
}

// Service implements project management and developer assignment scoping.
type Service struct {
	store Store
	now   func() time.Time
}

// NewService creates a project Service backed by store.
func NewService(store Store) *Service {
	return &Service{
		store: store,
		now:   time.Now,
	}
}

// Create validates and persists a new project inside orgID.
func (s *Service) Create(ctx context.Context, orgID, slug, name, description string) (Project, error) {
	slug = strings.TrimSpace(strings.ToLower(slug))
	name = strings.TrimSpace(name)
	if !slugPattern.MatchString(slug) {
		return Project{}, ErrInvalidSlug
	}
	if name == "" {
		name = slug
	}
	p := Project{
		ID:             newUUID(),
		OrganizationID: orgID,
		Slug:           slug,
		Name:           name,
		Description:    strings.TrimSpace(description),
		CreatedAt:      s.now().UTC(),
	}
	if err := s.store.CreateProject(ctx, p); err != nil {
		return Project{}, err
	}
	return p, nil
}

// Get fetches a project scoped to orgID.
func (s *Service) Get(ctx context.Context, orgID, projectID string) (Project, error) {
	return s.store.GetProject(ctx, orgID, projectID)
}

// List returns all projects in orgID.
func (s *Service) List(ctx context.Context, orgID string) ([]Project, error) {
	return s.store.ListProjects(ctx, orgID)
}

// AssignUser grants a Developer access to projectID within orgID.
func (s *Service) AssignUser(ctx context.Context, orgID, projectID, userID string) error {
	if _, err := s.store.GetProject(ctx, orgID, projectID); err != nil {
		return err
	}
	return s.store.AssignUser(ctx, projectID, userID, s.now().UTC())
}

// UnassignUser revokes a Developer's project assignment.
func (s *Service) UnassignUser(ctx context.Context, orgID, projectID, userID string) error {
	if _, err := s.store.GetProject(ctx, orgID, projectID); err != nil {
		return err
	}
	return s.store.UnassignUser(ctx, projectID, userID)
}

// ListAssignedProjectIDs returns the set of project IDs assigned to userID inside orgID.
func (s *Service) ListAssignedProjectIDs(ctx context.Context, orgID, userID string) (map[string]bool, error) {
	return s.store.ListAssignedProjectIDs(ctx, orgID, userID)
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// MemoryStore is an in-memory project Store for tests and local dev.
type MemoryStore struct {
	mu          sync.RWMutex
	projects    map[string]Project
	slugIndex   map[string]string          // orgID + ":" + slug -> projectID
	assignments map[string]map[string]bool // projectID -> userID -> assigned
}

// NewMemoryStore initializes a thread-safe in-memory project store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		projects:    make(map[string]Project),
		slugIndex:   make(map[string]string),
		assignments: make(map[string]map[string]bool),
	}
}

func (m *MemoryStore) CreateProject(_ context.Context, p Project) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := p.OrganizationID + ":" + p.Slug
	if _, exists := m.slugIndex[key]; exists {
		return ErrSlugTaken
	}
	m.projects[p.ID] = p
	m.slugIndex[key] = p.ID
	return nil
}

func (m *MemoryStore) GetProject(_ context.Context, orgID, projectID string) (Project, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.projects[projectID]
	if !ok || p.OrganizationID != orgID {
		return Project{}, ErrNotFound
	}
	return p, nil
}

func (m *MemoryStore) ListProjects(_ context.Context, orgID string) ([]Project, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Project
	for _, p := range m.projects {
		if p.OrganizationID == orgID {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *MemoryStore) AssignUser(_ context.Context, projectID, userID string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.assignments[projectID] == nil {
		m.assignments[projectID] = make(map[string]bool)
	}
	m.assignments[projectID][userID] = true
	return nil
}

func (m *MemoryStore) UnassignUser(_ context.Context, projectID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.assignments[projectID] != nil {
		delete(m.assignments[projectID], userID)
	}
	return nil
}

func (m *MemoryStore) ListAssignedProjectIDs(_ context.Context, orgID, userID string) (map[string]bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]bool)
	for projectID, users := range m.assignments {
		if users[userID] {
			if p, ok := m.projects[projectID]; ok && p.OrganizationID == orgID {
				out[projectID] = true
			}
		}
	}
	return out, nil
}

// SQLStore persists projects and developer assignments in PostgreSQL via database/sql.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a PostgreSQL-backed project store.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

func (s *SQLStore) CreateProject(ctx context.Context, p Project) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO projects (id, organization_id, slug, name, description, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6)
		ON CONFLICT (organization_id, slug) DO NOTHING`,
		p.ID, p.OrganizationID, p.Slug, p.Name, p.Description, p.CreatedAt)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrSlugTaken
	}
	return nil
}

func (s *SQLStore) GetProject(ctx context.Context, orgID, projectID string) (Project, error) {
	var p Project
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, organization_id::text, slug, name, description, created_at
		FROM projects WHERE organization_id = $1 AND id = $2`, orgID, projectID).
		Scan(&p.ID, &p.OrganizationID, &p.Slug, &p.Name, &p.Description, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}

func (s *SQLStore) ListProjects(ctx context.Context, orgID string) ([]Project, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, organization_id::text, slug, name, description, created_at
		FROM projects WHERE organization_id = $1 ORDER BY created_at ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Project
	for rows.Next() {
		var p Project
		if err := rows.Scan(&p.ID, &p.OrganizationID, &p.Slug, &p.Name, &p.Description, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLStore) AssignUser(ctx context.Context, projectID, userID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO project_assignments (project_id, user_id, created_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (project_id, user_id) DO NOTHING`, projectID, userID, at)
	return err
}

func (s *SQLStore) UnassignUser(ctx context.Context, projectID, userID string) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM project_assignments WHERE project_id = $1 AND user_id = $2`, projectID, userID)
	return err
}

func (s *SQLStore) ListAssignedProjectIDs(ctx context.Context, orgID, userID string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT pa.project_id::text
		FROM project_assignments pa
		INNER JOIN projects p ON p.id = pa.project_id
		WHERE p.organization_id = $1 AND pa.user_id = $2`, orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
