package organizations

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	ErrNotFound            = errors.New("organization or membership not found")
	ErrSlugTaken           = errors.New("organization slug already exists")
	ErrInvalidSlug         = errors.New("slug must be 3-48 lowercase alphanumeric or hyphen characters")
	ErrLastOwnerProtected  = errors.New("cannot remove or demote the last organization Owner")
	ErrInvitationInvalid   = errors.New("invitation is invalid, expired, or already used")
	ErrInvitationEmailDiff = errors.New("authenticated user email does not match invitation")
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$`)

// Organization is the primary tenant boundary in GoDeploy.
type Organization struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// Membership binds a User to an Organization with a specific RBAC role.
type Membership struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organization_id"`
	UserID         string         `json:"user_id"`
	Role           contracts.Role `json:"role"`
	CreatedAt      time.Time      `json:"created_at"`
}

// Invitation grants a future or existing user permission to join an Organization with Role.
type Invitation struct {
	ID              string         `json:"id"`
	OrganizationID  string         `json:"organization_id"`
	Email           string         `json:"email"`
	Role            contracts.Role `json:"role"`
	TokenHash       string         `json:"-"`
	InvitedByUserID string         `json:"invited_by_user_id"`
	CreatedAt       time.Time      `json:"created_at"`
	ExpiresAt       time.Time      `json:"expires_at"`
	AcceptedAt      *time.Time     `json:"accepted_at,omitempty"`
	RevokedAt       *time.Time     `json:"revoked_at,omitempty"`
}

// Store abstracts persistence for organizations, memberships, and invitations.
type Store interface {
	CreateOrganization(ctx context.Context, org Organization, owner Membership) error
	GetOrganization(ctx context.Context, id string) (Organization, error)
	ListOrganizationsForUser(ctx context.Context, userID string) ([]Organization, error)
	GetMembership(ctx context.Context, orgID, userID string) (Membership, error)
	ListMemberships(ctx context.Context, orgID string) ([]Membership, error)
	UpdateMembershipRole(ctx context.Context, orgID, userID string, role contracts.Role) error
	DeleteMembership(ctx context.Context, orgID, userID string) error
	CreateInvitation(ctx context.Context, inv Invitation) error
	GetInvitationByTokenHash(ctx context.Context, tokenHash string) (Invitation, error)
	AcceptInvitation(ctx context.Context, invID string, m Membership, at time.Time) error
	RevokeInvitation(ctx context.Context, orgID, invID string, at time.Time) error
}

// Service implements organization, membership, and invitation business rules.
type Service struct {
	store Store
	now   func() time.Time
}

// NewService creates an organization Service backed by store.
func NewService(store Store) *Service {
	return &Service{
		store: store,
		now:   time.Now,
	}
}

// Create creates a new organization and assigns creatorUserID as its initial Owner.
func (s *Service) Create(ctx context.Context, creatorUserID, slug, name string) (Organization, Membership, error) {
	if creatorUserID == "" {
		return Organization{}, Membership{}, auth.ErrUnauthenticated
	}
	slug = strings.TrimSpace(strings.ToLower(slug))
	name = strings.TrimSpace(name)
	if !slugPattern.MatchString(slug) {
		return Organization{}, Membership{}, ErrInvalidSlug
	}
	if name == "" {
		name = slug
	}

	now := s.now().UTC()
	org := Organization{
		ID:        newUUID(),
		Slug:      slug,
		Name:      name,
		CreatedAt: now,
	}
	owner := Membership{
		ID:             newUUID(),
		OrganizationID: org.ID,
		UserID:         creatorUserID,
		Role:           contracts.RoleOwner,
		CreatedAt:      now,
	}
	if err := s.store.CreateOrganization(ctx, org, owner); err != nil {
		return Organization{}, Membership{}, err
	}
	return org, owner, nil
}

// ListForUser lists organizations the user belongs to.
func (s *Service) ListForUser(ctx context.Context, userID string) ([]Organization, error) {
	return s.store.ListOrganizationsForUser(ctx, userID)
}

// GetMembership returns the user's membership inside orgID.
func (s *Service) GetMembership(ctx context.Context, orgID, userID string) (Membership, error) {
	return s.store.GetMembership(ctx, orgID, userID)
}

// ListMemberships lists all members of orgID.
func (s *Service) ListMemberships(ctx context.Context, orgID string) ([]Membership, error) {
	return s.store.ListMemberships(ctx, orgID)
}

// UpdateRole changes a member's role while protecting the last Owner.
func (s *Service) UpdateRole(ctx context.Context, orgID, targetUserID string, newRole contracts.Role) error {
	if !newRole.IsValid() {
		return fmt.Errorf("invalid role %q", newRole)
	}
	current, err := s.store.GetMembership(ctx, orgID, targetUserID)
	if err != nil {
		return err
	}
	if current.Role == contracts.RoleOwner && newRole != contracts.RoleOwner {
		if err := s.ensureAnotherOwnerExists(ctx, orgID, targetUserID); err != nil {
			return err
		}
	}
	return s.store.UpdateMembershipRole(ctx, orgID, targetUserID, newRole)
}

// RemoveMember removes a user from an organization while protecting the last Owner.
func (s *Service) RemoveMember(ctx context.Context, orgID, targetUserID string) error {
	current, err := s.store.GetMembership(ctx, orgID, targetUserID)
	if err != nil {
		return err
	}
	if current.Role == contracts.RoleOwner {
		if err := s.ensureAnotherOwnerExists(ctx, orgID, targetUserID); err != nil {
			return err
		}
	}
	return s.store.DeleteMembership(ctx, orgID, targetUserID)
}

// Invite creates an expiring invitation and returns the raw token once for delivery.
func (s *Service) Invite(ctx context.Context, orgID, invitedByUserID, email string, role contracts.Role, ttl time.Duration) (Invitation, string, error) {
	if !role.IsValid() {
		return Invitation{}, "", fmt.Errorf("invalid role %q", role)
	}
	normEmail, err := auth.NormalizeEmail(email)
	if err != nil {
		return Invitation{}, "", err
	}
	if ttl <= 0 {
		ttl = 72 * time.Hour
	}

	rawToken, err := generateToken(24)
	if err != nil {
		return Invitation{}, "", err
	}
	now := s.now().UTC()
	inv := Invitation{
		ID:              newUUID(),
		OrganizationID:  orgID,
		Email:           normEmail,
		Role:            role,
		TokenHash:       auth.HashToken(rawToken),
		InvitedByUserID: invitedByUserID,
		CreatedAt:       now,
		ExpiresAt:       now.Add(ttl),
	}
	if err := s.store.CreateInvitation(ctx, inv); err != nil {
		return Invitation{}, "", err
	}
	return inv, rawToken, nil
}

// AcceptInvitation validates the invite token and email match, creating the organization membership.
func (s *Service) AcceptInvitation(ctx context.Context, rawToken, userID, userEmail string) (Membership, error) {
	normEmail, err := auth.NormalizeEmail(userEmail)
	if err != nil {
		return Membership{}, ErrInvitationEmailDiff
	}
	inv, err := s.store.GetInvitationByTokenHash(ctx, auth.HashToken(rawToken))
	if err != nil {
		return Membership{}, ErrInvitationInvalid
	}
	now := s.now().UTC()
	if inv.RevokedAt != nil || inv.AcceptedAt != nil || !now.Before(inv.ExpiresAt) {
		return Membership{}, ErrInvitationInvalid
	}
	if inv.Email != normEmail {
		return Membership{}, ErrInvitationEmailDiff
	}

	m := Membership{
		ID:             newUUID(),
		OrganizationID: inv.OrganizationID,
		UserID:         userID,
		Role:           inv.Role,
		CreatedAt:      now,
	}
	if err := s.store.AcceptInvitation(ctx, inv.ID, m, now); err != nil {
		return Membership{}, err
	}
	return m, nil
}

// RevokeInvitation cancels a pending invitation.
func (s *Service) RevokeInvitation(ctx context.Context, orgID, invID string) error {
	return s.store.RevokeInvitation(ctx, orgID, invID, s.now().UTC())
}

func (s *Service) ensureAnotherOwnerExists(ctx context.Context, orgID, excludingUserID string) error {
	members, err := s.store.ListMemberships(ctx, orgID)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.UserID != excludingUserID && m.Role == contracts.RoleOwner {
			return nil
		}
	}
	return ErrLastOwnerProtected
}

func generateToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// MemoryStore is an in-memory organization/membership/invitation store for tests and dev mode.
type MemoryStore struct {
	mu          sync.RWMutex
	orgs        map[string]Organization
	slugs       map[string]string
	memberships map[string]map[string]Membership // orgID -> userID -> Membership
	invites     map[string]Invitation
	inviteHash  map[string]string
}

// NewMemoryStore creates an in-memory organization Store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		orgs:        make(map[string]Organization),
		slugs:       make(map[string]string),
		memberships: make(map[string]map[string]Membership),
		invites:     make(map[string]Invitation),
		inviteHash:  make(map[string]string),
	}
}

func (m *MemoryStore) CreateOrganization(_ context.Context, org Organization, owner Membership) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.slugs[org.Slug]; exists {
		return ErrSlugTaken
	}
	m.orgs[org.ID] = org
	m.slugs[org.Slug] = org.ID
	m.memberships[org.ID] = map[string]Membership{
		owner.UserID: owner,
	}
	return nil
}

func (m *MemoryStore) GetOrganization(_ context.Context, id string) (Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	org, ok := m.orgs[id]
	if !ok {
		return Organization{}, ErrNotFound
	}
	return org, nil
}

func (m *MemoryStore) ListOrganizationsForUser(_ context.Context, userID string) ([]Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Organization
	for orgID, members := range m.memberships {
		if _, ok := members[userID]; ok {
			out = append(out, m.orgs[orgID])
		}
	}
	return out, nil
}

func (m *MemoryStore) GetMembership(_ context.Context, orgID, userID string) (Membership, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	members, ok := m.memberships[orgID]
	if !ok {
		return Membership{}, ErrNotFound
	}
	mem, ok := members[userID]
	if !ok {
		return Membership{}, ErrNotFound
	}
	return mem, nil
}

func (m *MemoryStore) ListMemberships(_ context.Context, orgID string) ([]Membership, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	members, ok := m.memberships[orgID]
	if !ok {
		return nil, ErrNotFound
	}
	out := make([]Membership, 0, len(members))
	for _, mem := range members {
		out = append(out, mem)
	}
	return out, nil
}

func (m *MemoryStore) UpdateMembershipRole(_ context.Context, orgID, userID string, role contracts.Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	members, ok := m.memberships[orgID]
	if !ok {
		return ErrNotFound
	}
	mem, ok := members[userID]
	if !ok {
		return ErrNotFound
	}
	mem.Role = role
	members[userID] = mem
	return nil
}

func (m *MemoryStore) DeleteMembership(_ context.Context, orgID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	members, ok := m.memberships[orgID]
	if !ok {
		return ErrNotFound
	}
	if _, ok := members[userID]; !ok {
		return ErrNotFound
	}
	delete(members, userID)
	return nil
}

func (m *MemoryStore) CreateInvitation(_ context.Context, inv Invitation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.orgs[inv.OrganizationID]; !ok {
		return ErrNotFound
	}
	m.invites[inv.ID] = inv
	m.inviteHash[inv.TokenHash] = inv.ID
	return nil
}

func (m *MemoryStore) GetInvitationByTokenHash(_ context.Context, tokenHash string) (Invitation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.inviteHash[tokenHash]
	if !ok {
		return Invitation{}, ErrInvitationInvalid
	}
	return m.invites[id], nil
}

func (m *MemoryStore) AcceptInvitation(_ context.Context, invID string, mem Membership, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.invites[invID]
	if !ok {
		return ErrInvitationInvalid
	}
	t := at
	inv.AcceptedAt = &t
	m.invites[invID] = inv
	if m.memberships[mem.OrganizationID] == nil {
		m.memberships[mem.OrganizationID] = make(map[string]Membership)
	}
	m.memberships[mem.OrganizationID][mem.UserID] = mem
	return nil
}

func (m *MemoryStore) RevokeInvitation(_ context.Context, orgID, invID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.invites[invID]
	if !ok || inv.OrganizationID != orgID {
		return ErrInvitationInvalid
	}
	t := at
	inv.RevokedAt = &t
	m.invites[invID] = inv
	return nil
}

// SQLStore persists organizations, memberships, and invitations in PostgreSQL via database/sql.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a PostgreSQL-backed organization Store.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

func (s *SQLStore) CreateOrganization(ctx context.Context, org Organization, owner Membership) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO organizations (id, slug, name, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $4)
		ON CONFLICT (slug) DO NOTHING`,
		org.ID, org.Slug, org.Name, org.CreatedAt)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrSlugTaken
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (id, organization_id, user_id, role, created_at)
		VALUES ($1, $2, $3, $4, $5)`,
		owner.ID, owner.OrganizationID, owner.UserID, string(owner.Role), owner.CreatedAt); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) GetOrganization(ctx context.Context, id string) (Organization, error) {
	var org Organization
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, slug, name, created_at FROM organizations WHERE id = $1`, id).
		Scan(&org.ID, &org.Slug, &org.Name, &org.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Organization{}, ErrNotFound
	}
	return org, err
}

func (s *SQLStore) ListOrganizationsForUser(ctx context.Context, userID string) ([]Organization, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT o.id::text, o.slug, o.name, o.created_at
		FROM organizations o
		INNER JOIN memberships m ON m.organization_id = o.id
		WHERE m.user_id = $1
		ORDER BY o.created_at ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Organization
	for rows.Next() {
		var org Organization
		if err := rows.Scan(&org.ID, &org.Slug, &org.Name, &org.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, org)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetMembership(ctx context.Context, orgID, userID string) (Membership, error) {
	var mem Membership
	var roleStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, organization_id::text, user_id::text, role, created_at
		FROM memberships WHERE organization_id = $1 AND user_id = $2`, orgID, userID).
		Scan(&mem.ID, &mem.OrganizationID, &mem.UserID, &roleStr, &mem.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Membership{}, ErrNotFound
	}
	mem.Role = contracts.Role(roleStr)
	return mem, err
}

func (s *SQLStore) ListMemberships(ctx context.Context, orgID string) ([]Membership, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, organization_id::text, user_id::text, role, created_at
		FROM memberships WHERE organization_id = $1 ORDER BY created_at ASC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Membership
	for rows.Next() {
		var mem Membership
		var roleStr string
		if err := rows.Scan(&mem.ID, &mem.OrganizationID, &mem.UserID, &roleStr, &mem.CreatedAt); err != nil {
			return nil, err
		}
		mem.Role = contracts.Role(roleStr)
		out = append(out, mem)
	}
	return out, rows.Err()
}

func (s *SQLStore) UpdateMembershipRole(ctx context.Context, orgID, userID string, role contracts.Role) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE memberships SET role = $1 WHERE organization_id = $2 AND user_id = $3`,
		string(role), orgID, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLStore) DeleteMembership(ctx context.Context, orgID, userID string) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM memberships WHERE organization_id = $1 AND user_id = $2`, orgID, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLStore) CreateInvitation(ctx context.Context, inv Invitation) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO invitations (id, organization_id, email, role, token_hash, invited_by_user_id, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::uuid, $7, $8)`,
		inv.ID, inv.OrganizationID, inv.Email, string(inv.Role), inv.TokenHash,
		inv.InvitedByUserID, inv.CreatedAt, inv.ExpiresAt)
	return err
}

func (s *SQLStore) GetInvitationByTokenHash(ctx context.Context, tokenHash string) (Invitation, error) {
	var inv Invitation
	var roleStr string
	var accepted, revoked sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, organization_id::text, email, role, token_hash,
		       COALESCE(invited_by_user_id::text, ''), created_at, expires_at, accepted_at, revoked_at
		FROM invitations WHERE token_hash = $1`, tokenHash).
		Scan(&inv.ID, &inv.OrganizationID, &inv.Email, &roleStr, &inv.TokenHash,
			&inv.InvitedByUserID, &inv.CreatedAt, &inv.ExpiresAt, &accepted, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Invitation{}, ErrInvitationInvalid
	}
	inv.Role = contracts.Role(roleStr)
	if accepted.Valid {
		t := accepted.Time
		inv.AcceptedAt = &t
	}
	if revoked.Valid {
		t := revoked.Time
		inv.RevokedAt = &t
	}
	return inv, err
}

func (s *SQLStore) AcceptInvitation(ctx context.Context, invID string, m Membership, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE invitations SET accepted_at = $1
		WHERE id = $2 AND accepted_at IS NULL AND revoked_at IS NULL`, at, invID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrInvitationInvalid
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (id, organization_id, user_id, role, created_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (organization_id, user_id) DO UPDATE SET role = EXCLUDED.role`,
		m.ID, m.OrganizationID, m.UserID, string(m.Role), m.CreatedAt); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) RevokeInvitation(ctx context.Context, orgID, invID string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE invitations SET revoked_at = $1
		WHERE id = $2 AND organization_id = $3 AND revoked_at IS NULL`, at, invID, orgID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrInvitationInvalid
	}
	return nil
}
