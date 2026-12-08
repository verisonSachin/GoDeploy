package providers

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/godeploy/godeploy/internal/secrets"
)

var (
	ErrNotFound          = errors.New("provider connection or repository not found")
	ErrInvalidAccount    = errors.New("provider account is required")
	ErrInvalidCredential = errors.New("provider credential is required")
	ErrInvalidRepo       = errors.New("repository owner and name are required")
	ErrInvalidWebhook    = errors.New("invalid webhook signature")
	ErrKeyRingRequired   = errors.New("secret key ring is required")
)

var ownerNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

type Connection struct {
	ID             string           `json:"id"`
	OrganizationID string           `json:"organization_id"`
	Provider       string           `json:"provider"`
	Account        string           `json:"account"`
	CreatedAt      time.Time        `json:"created_at"`
	RevokedAt      *time.Time       `json:"revoked_at,omitempty"`
	GitHubToken    secrets.Envelope `json:"-"`
	WebhookSecret  secrets.Envelope `json:"-"`
	GHCRUsername   string           `json:"ghcr_username,omitempty"`
	GHCRToken      secrets.Envelope `json:"-"`
}

type Repository struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	ConnectionID   string    `json:"connection_id"`
	Owner          string    `json:"owner"`
	Name           string    `json:"name"`
	DefaultBranch  string    `json:"default_branch"`
	CreatedAt      time.Time `json:"created_at"`
}

type Release struct {
	ID             string    `json:"id"`
	OrganizationID string    `json:"organization_id"`
	RepositoryID   string    `json:"repository_id"`
	Branch         string    `json:"branch"`
	CommitSHA      string    `json:"commit_sha"`
	ImageRef       string    `json:"image_ref"`
	ImageDigest    string    `json:"image_digest"`
	CreatedAt      time.Time `json:"created_at"`
}

type Store interface {
	CreateConnection(context.Context, Connection) error
	GetConnection(context.Context, string, string) (Connection, error)
	ListConnections(context.Context, string) ([]Connection, error)
	RevokeConnection(context.Context, string, string, time.Time) error
	CreateRepository(context.Context, Repository) error
	GetRepository(context.Context, string, string) (Repository, error)
	ListRepositories(context.Context, string) ([]Repository, error)
	CreateRelease(context.Context, Release) error
	ListReleases(context.Context, string) ([]Release, error)
}

type Service struct {
	store   Store
	keyRing *secrets.KeyRing
	now     func() time.Time
}

type ServiceConfig struct {
	Store   Store
	KeyRing *secrets.KeyRing
}

func NewService(cfg ServiceConfig) (*Service, error) {
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}
	if cfg.KeyRing == nil {
		return nil, ErrKeyRingRequired
	}
	return &Service{store: store, keyRing: cfg.KeyRing, now: time.Now}, nil
}

func (s *Service) Connect(ctx context.Context, orgID, account, githubToken, webhookSecret, ghcrUsername, ghcrToken string) (Connection, error) {
	account = strings.TrimSpace(account)
	if account == "" {
		return Connection{}, ErrInvalidAccount
	}
	githubToken = strings.TrimSpace(githubToken)
	if githubToken == "" {
		return Connection{}, ErrInvalidCredential
	}
	if strings.TrimSpace(webhookSecret) == "" {
		return Connection{}, ErrInvalidCredential
	}
	if strings.TrimSpace(ghcrUsername) != "" && strings.TrimSpace(ghcrToken) == "" {
		return Connection{}, ErrInvalidCredential
	}

	gitHubEnvelope, err := s.keyRing.Encrypt([]byte(githubToken))
	if err != nil {
		return Connection{}, err
	}
	webhookEnvelope, err := s.keyRing.Encrypt([]byte(strings.TrimSpace(webhookSecret)))
	if err != nil {
		return Connection{}, err
	}
	var ghcrEnvelope secrets.Envelope
	if strings.TrimSpace(ghcrToken) != "" {
		ghcrEnvelope, err = s.keyRing.Encrypt([]byte(strings.TrimSpace(ghcrToken)))
		if err != nil {
			return Connection{}, err
		}
	}

	conn := Connection{
		ID:             newUUID(),
		OrganizationID: orgID,
		Provider:       "github",
		Account:        account,
		CreatedAt:      s.now().UTC(),
		GitHubToken:    gitHubEnvelope,
		WebhookSecret:  webhookEnvelope,
		GHCRUsername:   strings.TrimSpace(ghcrUsername),
		GHCRToken:      ghcrEnvelope,
	}
	if err := s.store.CreateConnection(ctx, conn); err != nil {
		return Connection{}, err
	}
	return conn, nil
}

func (s *Service) ListConnections(ctx context.Context, orgID string) ([]Connection, error) {
	return s.store.ListConnections(ctx, orgID)
}

func (s *Service) GetConnection(ctx context.Context, orgID, connectionID string) (Connection, error) {
	return s.store.GetConnection(ctx, orgID, connectionID)
}

func (s *Service) Revoke(ctx context.Context, orgID, connectionID string) error {
	if _, err := s.store.GetConnection(ctx, orgID, connectionID); err != nil {
		return err
	}
	return s.store.RevokeConnection(ctx, orgID, connectionID, s.now().UTC())
}

func (s *Service) RegisterRepository(ctx context.Context, orgID, connectionID, owner, name, defaultBranch string) (Repository, error) {
	owner = strings.TrimSpace(owner)
	name = strings.TrimSpace(name)
	defaultBranch = strings.TrimSpace(defaultBranch)
	if !ownerNamePattern.MatchString(owner) || !ownerNamePattern.MatchString(name) {
		return Repository{}, ErrInvalidRepo
	}
	if defaultBranch == "" {
		defaultBranch = "main"
	}
	if _, err := s.store.GetConnection(ctx, orgID, connectionID); err != nil {
		return Repository{}, err
	}
	repo := Repository{
		ID:             newUUID(),
		OrganizationID: orgID,
		ConnectionID:   connectionID,
		Owner:          owner,
		Name:           name,
		DefaultBranch:  defaultBranch,
		CreatedAt:      s.now().UTC(),
	}
	if err := s.store.CreateRepository(ctx, repo); err != nil {
		return Repository{}, err
	}
	return repo, nil
}

func (s *Service) ListRepositories(ctx context.Context, orgID string) ([]Repository, error) {
	return s.store.ListRepositories(ctx, orgID)
}

func (s *Service) RecordRelease(ctx context.Context, orgID, repositoryID, branch, commitSHA, imageRef, imageDigest string) (Release, error) {
	repo, err := s.store.GetRepository(ctx, orgID, repositoryID)
	if err != nil {
		return Release{}, err
	}
	branch = strings.TrimSpace(branch)
	if branch == "" {
		branch = repo.DefaultBranch
	}
	commitSHA = strings.TrimSpace(commitSHA)
	if len(commitSHA) != 40 && len(commitSHA) != 64 {
		return Release{}, errors.New("commit SHA must be 40 or 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(commitSHA); err != nil {
		return Release{}, errors.New("commit SHA must be hexadecimal")
	}
	release := Release{
		ID:             newUUID(),
		OrganizationID: orgID,
		RepositoryID:   repositoryID,
		Branch:         branch,
		CommitSHA:      strings.ToLower(commitSHA),
		ImageRef:       strings.TrimSpace(imageRef),
		ImageDigest:    strings.TrimSpace(imageDigest),
		CreatedAt:      s.now().UTC(),
	}
	if err := s.store.CreateRelease(ctx, release); err != nil {
		return Release{}, err
	}
	return release, nil
}

func (s *Service) ListReleases(ctx context.Context, orgID string) ([]Release, error) {
	return s.store.ListReleases(ctx, orgID)
}

func (s *Service) ValidateWebhook(ctx context.Context, orgID, connectionID string, payload []byte, signature string) error {
	conn, err := s.store.GetConnection(ctx, orgID, connectionID)
	if err != nil {
		return err
	}
	if conn.RevokedAt != nil {
		return ErrNotFound
	}
	secret, err := s.keyRing.Decrypt(conn.WebhookSecret)
	if err != nil || len(secret) == 0 {
		return ErrInvalidWebhook
	}
	const prefix = "sha256="
	if !strings.HasPrefix(strings.ToLower(signature), prefix) {
		return ErrInvalidWebhook
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(signature), prefix))
	if err != nil {
		return ErrInvalidWebhook
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return ErrInvalidWebhook
	}
	return nil
}

type MemoryStore struct {
	mu           sync.RWMutex
	connections  map[string]Connection
	repositories map[string]Repository
	releases     map[string]Release
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		connections:  make(map[string]Connection),
		repositories: make(map[string]Repository),
		releases:     make(map[string]Release),
	}
}

func (m *MemoryStore) CreateConnection(_ context.Context, conn Connection) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connections[conn.ID] = conn
	return nil
}

func (m *MemoryStore) GetConnection(_ context.Context, orgID, connectionID string) (Connection, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	conn, ok := m.connections[connectionID]
	if !ok || conn.OrganizationID != orgID {
		return Connection{}, ErrNotFound
	}
	return conn, nil
}

func (m *MemoryStore) ListConnections(_ context.Context, orgID string) ([]Connection, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Connection, 0)
	for _, conn := range m.connections {
		if conn.OrganizationID == orgID {
			out = append(out, conn)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) RevokeConnection(_ context.Context, orgID, connectionID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	conn, ok := m.connections[connectionID]
	if !ok || conn.OrganizationID != orgID {
		return ErrNotFound
	}
	conn.RevokedAt = &at
	m.connections[connectionID] = conn
	return nil
}

func (m *MemoryStore) CreateRepository(_ context.Context, repo Repository) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.repositories {
		if existing.OrganizationID == repo.OrganizationID && existing.Owner == repo.Owner && existing.Name == repo.Name {
			return errors.New("repository is already registered")
		}
	}
	m.repositories[repo.ID] = repo
	return nil
}

func (m *MemoryStore) GetRepository(_ context.Context, orgID, repositoryID string) (Repository, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	repo, ok := m.repositories[repositoryID]
	if !ok || repo.OrganizationID != orgID {
		return Repository{}, ErrNotFound
	}
	return repo, nil
}

func (m *MemoryStore) ListRepositories(_ context.Context, orgID string) ([]Repository, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Repository, 0)
	for _, repo := range m.repositories {
		if repo.OrganizationID == orgID {
			out = append(out, repo)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) CreateRelease(_ context.Context, release Release) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releases[release.ID] = release
	return nil
}

func (m *MemoryStore) ListReleases(_ context.Context, orgID string) ([]Release, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Release, 0)
	for _, release := range m.releases {
		if release.OrganizationID == orgID {
			out = append(out, release)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
