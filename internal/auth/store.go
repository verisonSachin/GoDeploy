package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/godeploy/godeploy/internal/secrets"
)

var (
	ErrUserExists          = errors.New("user with this email already exists")
	ErrInvalidCredentials  = errors.New("invalid email or password")
	ErrSessionNotFound     = errors.New("session not found or expired")
	ErrInvalidEmailAddress = errors.New("invalid email address")
)

// User represents a GoDeploy platform account (never exposing PasswordHash in JSON).
type User struct {
	ID                   string    `json:"id"`
	Email                string    `json:"email"`
	DisplayName          string    `json:"display_name"`
	PasswordHash         string    `json:"-"`
	IsActive             bool      `json:"is_active"`
	TOTPEnrollmentStatus string    `json:"totp_enrollment_status,omitempty"`
	TOTPSecretEnvelope   string    `json:"-"`
	TOTPRecoveryHashes   []string  `json:"-"`
	TOTPLastUsedWindow   *int64    `json:"-"`
	CreatedAt            time.Time `json:"created_at"`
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
	UpdateTOTPEnrollment(ctx context.Context, userID, status, secretEnvelope string, recoveryHashes []string) error
	UpdateTOTPLastUsedWindow(ctx context.Context, userID string, window int64) error
}

// Service implements registration, login, session validation, and session revocation.
type Service struct {
	store      Store
	sessionTTL time.Duration
	now        func() time.Time
	keyRing    interface {
		Encrypt([]byte) (secrets.Envelope, error)
		Decrypt(secrets.Envelope) ([]byte, error)
	}
	challengesMu sync.RWMutex
	challenges   map[string]mfaChallenge
}

type mfaChallenge struct {
	UserID    string
	ExpiresAt time.Time
	IPAddress string
	UserAgent string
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
		challenges: make(map[string]mfaChallenge),
	}
}

func (s *Service) SetKeyRing(keyRing interface {
	Encrypt([]byte) (secrets.Envelope, error)
	Decrypt(secrets.Envelope) ([]byte, error)
}) {
	s.keyRing = keyRing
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
	if u.TOTPEnrollmentStatus == "enabled" {
		return u, Session{}, "", ErrMFAChallengeRequired
	}
	sess, rawToken, err := s.IssueSession(ctx, u.ID, ipAddr, userAgent)
	if err != nil {
		return User{}, Session{}, "", err
	}
	return u, sess, rawToken, nil
}

var ErrMFAChallengeRequired = errors.New("MFA challenge required")
var ErrMFAChallengeInvalid = errors.New("MFA challenge invalid or expired")

func (s *Service) BeginMFAEnrollment(ctx context.Context, userID string) (string, []string, error) {
	if s.keyRing == nil {
		return "", nil, errors.New("MFA keyring is not configured")
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return "", nil, err
	}
	codes, hashes, err := GenerateRecoveryCodes(10)
	if err != nil {
		return "", nil, err
	}
	envelope, err := s.keyRing.Encrypt([]byte(secret))
	if err != nil {
		return "", nil, err
	}
	envelopeJSON, err := json.Marshal(envelope)
	if err != nil {
		return "", nil, err
	}
	if err := s.store.UpdateTOTPEnrollment(ctx, userID, "pending", string(envelopeJSON), hashes); err != nil {
		return "", nil, err
	}
	return secret, codes, nil
}

func (s *Service) ConfirmMFAEnrollment(ctx context.Context, userID, code string) error {
	user, err := s.store.GetUserByID(ctx, userID)
	if err != nil || user.TOTPEnrollmentStatus != "pending" {
		return ErrMFAChallengeInvalid
	}
	var envelope secrets.Envelope
	if err := json.Unmarshal([]byte(user.TOTPSecretEnvelope), &envelope); err != nil {
		return errors.New("invalid MFA secret envelope")
	}
	secretBytes, err := s.keyRing.Decrypt(envelope)
	if err != nil {
		return errors.New("unable to decrypt MFA secret")
	}
	valid, err := VerifyTOTP(string(secretBytes), code, s.now().UTC(), nil)
	if err != nil || !valid {
		return ErrInvalidTOTP
	}
	window := s.now().UTC().Unix() / totpPeriod
	if err := s.store.UpdateTOTPEnrollment(ctx, userID, "enabled", user.TOTPSecretEnvelope, user.TOTPRecoveryHashes); err != nil {
		return err
	}
	return s.store.UpdateTOTPLastUsedWindow(ctx, userID, window)
}

func (s *Service) BeginMFAChallenge(user User, ipAddr, userAgent string) (string, error) {
	if s == nil || s.store == nil {
		return "", ErrMFAChallengeInvalid
	}
	token, err := generateToken(32)
	if err != nil {
		return "", err
	}
	challenge := mfaChallenge{
		UserID:    user.ID,
		ExpiresAt: s.now().UTC().Add(5 * time.Minute),
		IPAddress: ipAddr,
		UserAgent: userAgent,
	}
	s.challengesMu.Lock()
	s.challenges[token] = challenge
	s.challengesMu.Unlock()
	return token, nil
}

func (s *Service) CompleteMFAChallenge(ctx context.Context, challengeToken, code string) (User, Session, string, error) {
	s.challengesMu.Lock()
	challenge, ok := s.challenges[challengeToken]
	if ok {
		delete(s.challenges, challengeToken)
	}
	s.challengesMu.Unlock()
	if !ok || !s.now().UTC().Before(challenge.ExpiresAt) {
		return User{}, Session{}, "", ErrMFAChallengeInvalid
	}
	user, err := s.store.GetUserByID(ctx, challenge.UserID)
	if err != nil || user.TOTPEnrollmentStatus != "enabled" {
		return User{}, Session{}, "", ErrMFAChallengeInvalid
	}

	valid := false
	if VerifyRecoveryCode(code, user.TOTPRecoveryHashes) {
		valid = true
	} else if s.keyRing == nil {
		return User{}, Session{}, "", errors.New("MFA keyring is not configured")
	} else {
		var envelope secrets.Envelope
		if err := json.Unmarshal([]byte(user.TOTPSecretEnvelope), &envelope); err != nil {
			return User{}, Session{}, "", errors.New("invalid MFA secret envelope")
		}
		secretBytes, err := s.keyRing.Decrypt(envelope)
		if err != nil {
			return User{}, Session{}, "", errors.New("unable to decrypt MFA secret")
		}
		valid, err = VerifyTOTP(string(secretBytes), code, s.now().UTC(), user.TOTPLastUsedWindow)
		if err != nil {
			valid = false
		}
		if valid {
			window := s.now().UTC().Unix() / totpPeriod
			_ = s.store.UpdateTOTPLastUsedWindow(ctx, user.ID, window)
		}
	}
	if !valid {
		return User{}, Session{}, "", ErrInvalidTOTP
	}
	sess, rawToken, err := s.IssueSession(ctx, user.ID, challenge.IPAddress, challenge.UserAgent)
	if err != nil {
		return User{}, Session{}, "", err
	}
	return user, sess, rawToken, nil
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

func (m *MemoryStore) UpdateTOTPEnrollment(_ context.Context, userID, status, secretEnvelope string, recoveryHashes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, user := range m.users {
		if id == userID {
			user.TOTPEnrollmentStatus = status
			user.TOTPSecretEnvelope = secretEnvelope
			user.TOTPRecoveryHashes = append([]string(nil), recoveryHashes...)
			m.users[id] = user
			return nil
		}
	}
	return ErrInvalidCredentials
}

func (m *MemoryStore) UpdateTOTPLastUsedWindow(_ context.Context, userID string, window int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, user := range m.users {
		if id == userID {
			user.TOTPLastUsedWindow = &window
			m.users[id] = user
			return nil
		}
	}
	return ErrInvalidCredentials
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

func (s *SQLStore) UpdateTOTPEnrollment(ctx context.Context, userID, status, secretEnvelope string, recoveryHashes []string) error {
	hashesJSON, err := json.Marshal(recoveryHashes)
	if err != nil {
		return err
	}
	var envelope any
	if strings.TrimSpace(secretEnvelope) == "" {
		envelope = nil
	} else {
		envelope = json.RawMessage(secretEnvelope)
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE users SET totp_enrollment_status=$2, totp_secret_envelope=$3,
			totp_recovery_hashes=$4::jsonb,
			totp_enabled_at=CASE WHEN $2='enabled' THEN COALESCE(totp_enabled_at,NOW()) ELSE totp_enabled_at END,
			updated_at=NOW()
		WHERE id=$1`, userID, status, envelope, string(hashesJSON))
	return err
}

func (s *SQLStore) UpdateTOTPLastUsedWindow(ctx context.Context, userID string, window int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE users SET totp_last_used_window=$2, updated_at=NOW() WHERE id=$1`, userID, window)
	return err
}

func (s *SQLStore) GetUserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	var envelopeJSON []byte
	var recoveryJSON []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, email, display_name, password_hash, is_active,
			COALESCE(totp_enrollment_status,'disabled'), COALESCE(totp_secret_envelope,'null'::jsonb)::text,
			COALESCE(totp_recovery_hashes,'[]'::jsonb)::text, totp_last_used_window, created_at
		FROM users WHERE email = $1`, email).
		Scan(&u.ID, &u.Email, &u.DisplayName, &u.PasswordHash, &u.IsActive,
			&u.TOTPEnrollmentStatus, &envelopeJSON, &recoveryJSON, &u.TOTPLastUsedWindow, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrInvalidCredentials
	}
	if err == nil {
		u.TOTPSecretEnvelope = string(envelopeJSON)
		_ = json.Unmarshal(recoveryJSON, &u.TOTPRecoveryHashes)
	}
	return u, err
}

func (s *SQLStore) GetUserByID(ctx context.Context, id string) (User, error) {
	var u User
	var envelopeJSON []byte
	var recoveryJSON []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT id::text, email, display_name, password_hash, is_active,
			COALESCE(totp_enrollment_status,'disabled'), COALESCE(totp_secret_envelope,'null'::jsonb)::text,
			COALESCE(totp_recovery_hashes,'[]'::jsonb)::text, totp_last_used_window, created_at
		FROM users WHERE id = $1`, id).
		Scan(&u.ID, &u.Email, &u.DisplayName, &u.PasswordHash, &u.IsActive,
			&u.TOTPEnrollmentStatus, &envelopeJSON, &recoveryJSON, &u.TOTPLastUsedWindow, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrInvalidCredentials
	}
	if err == nil {
		u.TOTPSecretEnvelope = string(envelopeJSON)
		_ = json.Unmarshal(recoveryJSON, &u.TOTPRecoveryHashes)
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
