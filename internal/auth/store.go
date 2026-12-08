package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"sync"
	"time"
)

var (
	ErrUserExists          = errors.New("user with this email already exists")
	ErrInvalidCredentials  = errors.New("invalid email or password")
	ErrSessionNotFound     = errors.New("session not found or expired")
	ErrInvalidEmailAddress = errors.New("invalid email address")
)

// User represents a GoDeploy platform account (never exposing PasswordHash in JSON).
type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	DisplayName  string    `json:"display_name"`
	PasswordHash string    `json:"-"`
	IsActive     bool      `json:"is_active"`
	CreatedAt    time.Time `json:"created_at"`
}

// Session represents an authenticated user session; TokenHash stores SHA-256 of the bearer/cookie token.
type Session struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	TokenHash  string     `json:"-"`
	IPAddress  string     `json:"ip_address"`
	UserAgent  string     `json:"user_agent"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// Store abstracts persistence for users and sessions.
type Store interface {
	CreateUser(ctx context.Context, u User) error
	GetUserByEmail(ctx context.Context, email string) (User, error)
	GetUserByID(ctx context.Context, id string) (User, error)
	CreateSession(ctx context.Context, s Session) error
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (Session, error)
	ListUserSessions(ctx context.Context, userID string) ([]Session, error)
	RevokeSession(ctx context.Context, userID, sessionID string, at time.Time) error
	RevokeAllUserSessions(ctx context.Context, userID string, at time.Time) error
}

// Service implements registration, login, session validation, and session revocation.
type Service struct {
	store      Store
	sessionTTL time.Duration
	now        func() time.Time
}

// NewService creates an auth Service backed by store.
func NewService(store Store, sessionTTL time.Duration) *Service {
	if sessionTTL <= 0 {
		sessionTTL = 24 * time.Hour
	}
	return &Service{
		store:      store,
		sessionTTL: sessionTTL,
		now:        time.Now,
	}
}

// Register validates input, hashes the password, and creates a new active user.
func (s *Service) Register(ctx context.Context, email, displayName, password string) (User, error) {
	normEmail, err := NormalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = strings.Split(normEmail, "@")[0]
	}
	hash, err := HashPassword(password)
	if err != nil {
		return User{}, err
	}
	u := User{
		ID:           newUUID(),
		Email:        normEmail,
		DisplayName:  displayName,
		PasswordHash: hash,
		IsActive:     true,
		CreatedAt:    s.now().UTC(),
	}
	if err := s.store.CreateUser(ctx, u); err != nil {
		return User{}, err
	}
	return u, nil
}

// Login verifies credentials and issues an opaque session token alongside the persisted Session.
func (s *Service) Login(ctx context.Context, email, password, ipAddr, userAgent string) (User, Session, string, error) {
	normEmail, err := NormalizeEmail(email)
	if err != nil {
		return User{}, Session{}, "", ErrInvalidCredentials
	}
	u, err := s.store.GetUserByEmail(ctx, normEmail)
	if err != nil || !u.IsActive {
		return User{}, Session{}, "", ErrInvalidCredentials
	}
	ok, err := VerifyPassword(password, u.PasswordHash)
	if err != nil || !ok {
		return User{}, Session{}, "", ErrInvalidCredentials
	}
	sess, rawToken, err := s.IssueSession(ctx, u.ID, ipAddr, userAgent)
	if err != nil {
		return User{}, Session{}, "", err
	}
	return u, sess, rawToken, nil
}

// IssueSession creates a new CSPRNG session token and stores only its SHA-256 hash.
func (s *Service) IssueSession(ctx context.Context, userID, ipAddr, userAgent string) (Session, string, error) {
	rawToken, err := generateToken(32)
	if err != nil {
		return Session{}, "", err
	}
	now := s.now().UTC()
	sess := Session{
		ID:         newUUID(),
		UserID:     userID,
		TokenHash:  HashToken(rawToken),
		IPAddress:  ipAddr,
		UserAgent:  userAgent,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(s.sessionTTL),
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return Session{}, "", err
	}
	return sess, rawToken, nil
}

// Authenticate validates a raw session token against expiry, revocation, and user status.
func (s *Service) Authenticate(ctx context.Context, rawToken string) (User, Session, error) {
	if strings.TrimSpace(rawToken) == "" {
		return User{}, Session{}, ErrSessionNotFound
	}
	sess, err := s.store.GetSessionByTokenHash(ctx, HashToken(rawToken))
	if err != nil {
		return User{}, Session{}, ErrSessionNotFound
	}
	now := s.now().UTC()
	if sess.RevokedAt != nil || !now.Before(sess.ExpiresAt) {
		return User{}, Session{}, ErrSessionNotFound
	}
	u, err := s.store.GetUserByID(ctx, sess.UserID)
	if err != nil || !u.IsActive {
		return User{}, Session{}, ErrSessionNotFound
	}
	return u, sess, nil
}

// ListSessions lists all sessions belonging to userID.
func (s *Service) ListSessions(ctx context.Context, userID string) ([]Session, error) {
	return s.store.ListUserSessions(ctx, userID)
}

// RevokeSession revokes a specific session owned by userID.
func (s *Service) RevokeSession(ctx context.Context, userID, sessionID string) error {
	return s.store.RevokeSession(ctx, userID, sessionID, s.now().UTC())
}

// RevokeAllSessions revokes every active session owned by userID.
func (s *Service) RevokeAllSessions(ctx context.Context, userID string) error {
	return s.store.RevokeAllUserSessions(ctx, userID, s.now().UTC())
}

// NormalizeEmail parses and lowercases an email address.
func NormalizeEmail(raw string) (string, error) {
	trimmed := strings.TrimSpace(strings.ToLower(raw))
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address != trimmed || !strings.Contains(trimmed, "@") {
		return "", ErrInvalidEmailAddress
	}
	return trimmed, nil
}

// HashToken returns the SHA-256 hex digest of an opaque token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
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

// MemoryStore is an in-memory Store for unit tests and local development.
type MemoryStore struct {
	mu       sync.RWMutex
	users    map[string]User
	byEmail  map[string]string
	sessions map[string]Session
	byHash   map[string]string
}

// NewMemoryStore initializes a thread-safe in-memory auth store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:    make(map[string]User),
		byEmail:  make(map[string]string),
		sessions: make(map[string]Session),
		byHash:   make(map[string]string),
	}
}

func (m *MemoryStore) CreateUser(_ context.Context, u User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byEmail[u.Email]; exists {
		return ErrUserExists
	}
	m.users[u.ID] = u
	m.byEmail[u.Email] = u.ID
	return nil
}

func (m *MemoryStore) GetUserByEmail(_ context.Context, email string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.byEmail[email]
	if !ok {
		return User{}, ErrInvalidCredentials
	}
	return m.users[id], nil
}

func (m *MemoryStore) GetUserByID(_ context.Context, id string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return User{}, ErrInvalidCredentials
	}
	return u, nil
}

func (m *MemoryStore) CreateSession(_ context.Context, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	m.byHash[s.TokenHash] = s.ID
	return nil
}

func (m *MemoryStore) GetSessionByTokenHash(_ context.Context, tokenHash string) (Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.byHash[tokenHash]
	if !ok {
		return Session{}, ErrSessionNotFound
	}
	return m.sessions[id], nil
}

func (m *MemoryStore) ListUserSessions(_ context.Context, userID string) ([]Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Session
	for _, s := range m.sessions {
		if s.UserID == userID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *MemoryStore) RevokeSession(_ context.Context, userID, sessionID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok || s.UserID != userID {
		return ErrSessionNotFound
	}
	t := at
	s.RevokedAt = &t
	m.sessions[sessionID] = s
	return nil
}

func (m *MemoryStore) RevokeAllUserSessions(_ context.Context, userID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.UserID == userID && s.RevokedAt == nil {
			t := at
			s.RevokedAt = &t
			m.sessions[id] = s
		}
	}
	return nil
}

// SQLStore persists users and sessions in PostgreSQL via database/sql.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a PostgreSQL-backed auth store.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

func (s *SQLStore) CreateUser(ctx context.Context, u User) error {
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO users (id, email, display_name, password_hash, is_active, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6)
		ON CONFLICT (email) DO NOTHING`,
		u.ID, u.Email, u.DisplayName, u.PasswordHash, u.IsActive, u.CreatedAt)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrUserExists
	}
	return nil
}

func (s *SQLStore) GetUserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, email, display_name, password_hash, is_active, created_at
		FROM users WHERE email = $1`, email).
		Scan(&u.ID, &u.Email, &u.DisplayName, &u.PasswordHash, &u.IsActive, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrInvalidCredentials
	}
	return u, err
}

func (s *SQLStore) GetUserByID(ctx context.Context, id string) (User, error) {
	var u User
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, email, display_name, password_hash, is_active, created_at
		FROM users WHERE id = $1`, id).
		Scan(&u.ID, &u.Email, &u.DisplayName, &u.PasswordHash, &u.IsActive, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrInvalidCredentials
	}
	return u, err
}

func (s *SQLStore) CreateSession(ctx context.Context, sess Session) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, created_at, last_seen_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		sess.ID, sess.UserID, sess.TokenHash, sess.IPAddress, sess.UserAgent,
		sess.CreatedAt, sess.LastSeenAt, sess.ExpiresAt)
	return err
}

func (s *SQLStore) GetSessionByTokenHash(ctx context.Context, tokenHash string) (Session, error) {
	var sess Session
	var revoked sql.NullTime
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, user_id::text, token_hash, ip_address, user_agent,
		       created_at, last_seen_at, expires_at, revoked_at
		FROM sessions WHERE token_hash = $1`, tokenHash).
		Scan(&sess.ID, &sess.UserID, &sess.TokenHash, &sess.IPAddress, &sess.UserAgent,
			&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrSessionNotFound
	}
	if revoked.Valid {
		t := revoked.Time
		sess.RevokedAt = &t
	}
	return sess, err
}

func (s *SQLStore) ListUserSessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, user_id::text, token_hash, ip_address, user_agent,
		       created_at, last_seen_at, expires_at, revoked_at
		FROM sessions WHERE user_id = $1 ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Session
	for rows.Next() {
		var sess Session
		var revoked sql.NullTime
		if err := rows.Scan(&sess.ID, &sess.UserID, &sess.TokenHash, &sess.IPAddress, &sess.UserAgent,
			&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &revoked); err != nil {
			return nil, err
		}
		if revoked.Valid {
			t := revoked.Time
			sess.RevokedAt = &t
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *SQLStore) RevokeSession(ctx context.Context, userID, sessionID string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = $1
		WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL`, at, sessionID, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrSessionNotFound
	}
	return nil
}

func (s *SQLStore) RevokeAllUserSessions(ctx context.Context, userID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = $1
		WHERE user_id = $2 AND revoked_at IS NULL`, at, userID)
	return err
}
