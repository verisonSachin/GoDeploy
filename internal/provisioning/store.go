package provisioning

import (
	"context"
	"crypto/rand"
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
	ErrConfigNotFound = errors.New("server configuration not found")
	ErrSSHKeyNotFound = errors.New("ssh key not found")
)

// ServerConfiguration stores desired and observed baseline state for a managed server.
type ServerConfiguration struct {
	ServerID       string                           `json:"server_id"`
	OrganizationID string                           `json:"organization_id"`
	DesiredState   contracts.ServerBaselineSnapshot `json:"desired_state"`
	ObservedState  contracts.ServerBaselineSnapshot `json:"observed_state"`
	UpdatedAt      time.Time                        `json:"updated_at"`
}

// LinuxUserRecord represents a managed Linux user account on a server.
type LinuxUserRecord struct {
	ID               string    `json:"id"`
	ServerID         string    `json:"server_id"`
	OrganizationID   string    `json:"organization_id"`
	Username         string    `json:"username"`
	HasSudo          bool      `json:"has_sudo"`
	IsManagementUser bool      `json:"is_management_user"`
	CreatedAt        time.Time `json:"created_at"`
}

// SSHKeyRecord represents a stored SSH public key (never private keys) for a server user.
type SSHKeyRecord struct {
	ID             string    `json:"id"`
	ServerID       string    `json:"server_id"`
	OrganizationID string    `json:"organization_id"`
	Username       string    `json:"username"`
	PublicKey      string    `json:"public_key"`
	Fingerprint    string    `json:"fingerprint"`
	Comment        string    `json:"comment,omitempty"`
	Verified       bool      `json:"verified"`
	CreatedAt      time.Time `json:"created_at"`
}

// FirewallRuleRecord represents a persisted UFW rule for a server.
type FirewallRuleRecord struct {
	ID             string    `json:"id"`
	ServerID       string    `json:"server_id"`
	OrganizationID string    `json:"organization_id"`
	Direction      string    `json:"direction"`
	Action         string    `json:"action"`
	Protocol       string    `json:"protocol"`
	Port           int       `json:"port"`
	SourceCIDR     string    `json:"source_cidr"`
	IPv6           bool      `json:"ipv6"`
	Description    string    `json:"description"`
	Enabled        bool      `json:"enabled"`
	CreatedAt      time.Time `json:"created_at"`
}

// NginxSiteRecord tracks a managed or unmanaged Nginx virtual host on a server.
type NginxSiteRecord struct {
	ID              string     `json:"id"`
	ServerID        string     `json:"server_id"`
	OrganizationID  string     `json:"organization_id"`
	Domain          string     `json:"domain"`
	UpstreamPort    int        `json:"upstream_port"`
	EnableHTTPS     bool       `json:"enable_https"`
	Managed         bool       `json:"managed"`
	ConfigPath      string     `json:"config_path"`
	LastValidatedAt *time.Time `json:"last_validated_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// CertificateRecord tracks TLS certificate issuance, expiry, and renewal status for a domain.
type CertificateRecord struct {
	ID                 string     `json:"id"`
	ServerID           string     `json:"server_id"`
	OrganizationID     string     `json:"organization_id"`
	Domain             string     `json:"domain"`
	Issuer             string     `json:"issuer"`
	Staging            bool       `json:"staging"`
	Status             string     `json:"status"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	LastRenewedAt      *time.Time `json:"last_renewed_at,omitempty"`
	LastRenewalCheckAt *time.Time `json:"last_renewal_check_at,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

// Store defines durable persistence for Phase 5 server provisioning state.
type Store interface {
	GetServerConfig(ctx context.Context, orgID, serverID string) (ServerConfiguration, error)
	UpsertServerConfig(ctx context.Context, cfg ServerConfiguration) (ServerConfiguration, error)

	UpsertLinuxUser(ctx context.Context, user LinuxUserRecord) (LinuxUserRecord, error)
	ListLinuxUsers(ctx context.Context, orgID, serverID string) ([]LinuxUserRecord, error)

	UpsertSSHKey(ctx context.Context, key SSHKeyRecord) (SSHKeyRecord, error)
	ListSSHKeys(ctx context.Context, orgID, serverID string) ([]SSHKeyRecord, error)
	DeleteSSHKey(ctx context.Context, orgID, serverID, keyID string) error

	ReplaceFirewallRules(ctx context.Context, orgID, serverID string, rules []FirewallRuleRecord) ([]FirewallRuleRecord, error)
	ListFirewallRules(ctx context.Context, orgID, serverID string) ([]FirewallRuleRecord, error)

	UpsertNginxSite(ctx context.Context, site NginxSiteRecord) (NginxSiteRecord, error)
	ListNginxSites(ctx context.Context, orgID, serverID string) ([]NginxSiteRecord, error)

	UpsertCertificate(ctx context.Context, cert CertificateRecord) (CertificateRecord, error)
	ListCertificates(ctx context.Context, orgID, serverID string) ([]CertificateRecord, error)
}

// MemoryStore is a thread-safe in-memory provisioning Store for tests and local development.
type MemoryStore struct {
	mu      sync.RWMutex
	configs map[string]ServerConfiguration
	users   map[string][]LinuxUserRecord
	keys    map[string][]SSHKeyRecord
	rules   map[string][]FirewallRuleRecord
	sites   map[string][]NginxSiteRecord
	certs   map[string][]CertificateRecord
}

// NewMemoryStore constructs an empty in-memory provisioning store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		configs: make(map[string]ServerConfiguration),
		users:   make(map[string][]LinuxUserRecord),
		keys:    make(map[string][]SSHKeyRecord),
		rules:   make(map[string][]FirewallRuleRecord),
		sites:   make(map[string][]NginxSiteRecord),
		certs:   make(map[string][]CertificateRecord),
	}
}

func (s *MemoryStore) GetServerConfig(_ context.Context, orgID, serverID string) (ServerConfiguration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cfg, ok := s.configs[serverID]
	if !ok || cfg.OrganizationID != orgID {
		return ServerConfiguration{}, ErrConfigNotFound
	}
	return cloneServerConfig(cfg), nil
}

func (s *MemoryStore) UpsertServerConfig(_ context.Context, cfg ServerConfiguration) (ServerConfiguration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = time.Now().UTC()
	}
	stored := cloneServerConfig(cfg)
	s.configs[cfg.ServerID] = stored
	return cloneServerConfig(stored), nil
}

func (s *MemoryStore) UpsertLinuxUser(_ context.Context, user LinuxUserRecord) (LinuxUserRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if user.ID == "" {
		user.ID = newUUID()
	}
	if user.CreatedAt.IsZero() {
		user.CreatedAt = time.Now().UTC()
	}

	list := s.users[user.ServerID]
	for i := range list {
		if list[i].OrganizationID == user.OrganizationID && list[i].Username == user.Username {
			user.ID = list[i].ID
			user.CreatedAt = list[i].CreatedAt
			list[i] = user
			s.users[user.ServerID] = list
			return user, nil
		}
	}
	s.users[user.ServerID] = append(list, user)
	return user, nil
}

func (s *MemoryStore) ListLinuxUsers(_ context.Context, orgID, serverID string) ([]LinuxUserRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []LinuxUserRecord
	for _, u := range s.users[serverID] {
		if u.OrganizationID == orgID {
			out = append(out, u)
		}
	}
	return out, nil
}

func (s *MemoryStore) UpsertSSHKey(_ context.Context, key SSHKeyRecord) (SSHKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if key.ID == "" {
		key.ID = newUUID()
	}
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}

	list := s.keys[key.ServerID]
	for i := range list {
		if list[i].OrganizationID == key.OrganizationID &&
			list[i].Username == key.Username &&
			list[i].Fingerprint == key.Fingerprint {
			key.ID = list[i].ID
			key.CreatedAt = list[i].CreatedAt
			list[i] = key
			s.keys[key.ServerID] = list
			return key, nil
		}
	}
	s.keys[key.ServerID] = append(list, key)
	return key, nil
}

func (s *MemoryStore) ListSSHKeys(_ context.Context, orgID, serverID string) ([]SSHKeyRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []SSHKeyRecord
	for _, k := range s.keys[serverID] {
		if k.OrganizationID == orgID {
			out = append(out, k)
		}
	}
	return out, nil
}

func (s *MemoryStore) DeleteSSHKey(_ context.Context, orgID, serverID, keyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	list := s.keys[serverID]
	for i := range list {
		if list[i].OrganizationID == orgID && list[i].ID == keyID {
			s.keys[serverID] = append(list[:i], list[i+1:]...)
			return nil
		}
	}
	return ErrSSHKeyNotFound
}

func (s *MemoryStore) ReplaceFirewallRules(_ context.Context, orgID, serverID string, rules []FirewallRuleRecord) ([]FirewallRuleRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	var kept []FirewallRuleRecord
	for _, existing := range s.rules[serverID] {
		if existing.OrganizationID != orgID {
			kept = append(kept, existing)
		}
	}

	inserted := make([]FirewallRuleRecord, 0, len(rules))
	for _, r := range rules {
		r.ServerID = serverID
		r.OrganizationID = orgID
		if r.ID == "" {
			r.ID = newUUID()
		}
		if r.CreatedAt.IsZero() {
			r.CreatedAt = now
		}
		inserted = append(inserted, r)
	}
	s.rules[serverID] = append(kept, inserted...)
	return slices.Clone(inserted), nil
}

func (s *MemoryStore) ListFirewallRules(_ context.Context, orgID, serverID string) ([]FirewallRuleRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []FirewallRuleRecord
	for _, r := range s.rules[serverID] {
		if r.OrganizationID == orgID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *MemoryStore) UpsertNginxSite(_ context.Context, site NginxSiteRecord) (NginxSiteRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if site.ID == "" {
		site.ID = newUUID()
	}
	if site.CreatedAt.IsZero() {
		site.CreatedAt = time.Now().UTC()
	}

	list := s.sites[site.ServerID]
	for i := range list {
		if list[i].OrganizationID == site.OrganizationID && strings.EqualFold(list[i].Domain, site.Domain) {
			site.ID = list[i].ID
			site.CreatedAt = list[i].CreatedAt
			list[i] = cloneNginxSite(site)
			s.sites[site.ServerID] = list
			return cloneNginxSite(site), nil
		}
	}
	s.sites[site.ServerID] = append(list, cloneNginxSite(site))
	return cloneNginxSite(site), nil
}

func (s *MemoryStore) ListNginxSites(_ context.Context, orgID, serverID string) ([]NginxSiteRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []NginxSiteRecord
	for _, site := range s.sites[serverID] {
		if site.OrganizationID == orgID {
			out = append(out, cloneNginxSite(site))
		}
	}
	return out, nil
}

func (s *MemoryStore) UpsertCertificate(_ context.Context, cert CertificateRecord) (CertificateRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cert.ID == "" {
		cert.ID = newUUID()
	}
	if cert.CreatedAt.IsZero() {
		cert.CreatedAt = time.Now().UTC()
	}
	if cert.Issuer == "" {
		cert.Issuer = "letsencrypt"
	}

	list := s.certs[cert.ServerID]
	for i := range list {
		if list[i].OrganizationID == cert.OrganizationID && strings.EqualFold(list[i].Domain, cert.Domain) {
			cert.ID = list[i].ID
			cert.CreatedAt = list[i].CreatedAt
			list[i] = cloneCertificate(cert)
			s.certs[cert.ServerID] = list
			return cloneCertificate(cert), nil
		}
	}
	s.certs[cert.ServerID] = append(list, cloneCertificate(cert))
	return cloneCertificate(cert), nil
}

func (s *MemoryStore) ListCertificates(_ context.Context, orgID, serverID string) ([]CertificateRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []CertificateRecord
	for _, c := range s.certs[serverID] {
		if c.OrganizationID == orgID {
			out = append(out, cloneCertificate(c))
		}
	}
	return out, nil
}

// SQLStore persists Phase 5 provisioning records in PostgreSQL via database/sql.
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a PostgreSQL-backed provisioning store.
func NewSQLStore(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

func (s *SQLStore) GetServerConfig(ctx context.Context, orgID, serverID string) (ServerConfiguration, error) {
	var cfg ServerConfiguration
	var desiredRaw, observedRaw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT server_id::text, organization_id::text, desired_state, observed_state, updated_at
		FROM server_configurations
		WHERE server_id = $1 AND organization_id = $2
	`, serverID, orgID).Scan(&cfg.ServerID, &cfg.OrganizationID, &desiredRaw, &observedRaw, &cfg.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ServerConfiguration{}, ErrConfigNotFound
	}
	if err != nil {
		return ServerConfiguration{}, fmt.Errorf("get server configuration: %w", err)
	}
	if len(desiredRaw) > 0 {
		if err := json.Unmarshal(desiredRaw, &cfg.DesiredState); err != nil {
			return ServerConfiguration{}, fmt.Errorf("decode desired_state: %w", err)
		}
	}
	if len(observedRaw) > 0 {
		if err := json.Unmarshal(observedRaw, &cfg.ObservedState); err != nil {
			return ServerConfiguration{}, fmt.Errorf("decode observed_state: %w", err)
		}
	}
	return cfg, nil
}

func (s *SQLStore) UpsertServerConfig(ctx context.Context, cfg ServerConfiguration) (ServerConfiguration, error) {
	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = time.Now().UTC()
	}
	desiredRaw, err := json.Marshal(cfg.DesiredState)
	if err != nil {
		return ServerConfiguration{}, fmt.Errorf("marshal desired_state: %w", err)
	}
	observedRaw, err := json.Marshal(cfg.ObservedState)
	if err != nil {
		return ServerConfiguration{}, fmt.Errorf("marshal observed_state: %w", err)
	}

	err = s.db.QueryRowContext(ctx, `
		INSERT INTO server_configurations (server_id, organization_id, desired_state, observed_state, updated_at)
		VALUES ($1, $2, $3::jsonb, $4::jsonb, $5)
		ON CONFLICT (server_id) DO UPDATE SET
			desired_state = EXCLUDED.desired_state,
			observed_state = EXCLUDED.observed_state,
			updated_at = EXCLUDED.updated_at
		WHERE server_configurations.organization_id = EXCLUDED.organization_id
		RETURNING updated_at
	`, cfg.ServerID, cfg.OrganizationID, string(desiredRaw), string(observedRaw), cfg.UpdatedAt).Scan(&cfg.UpdatedAt)
	if err != nil {
		return ServerConfiguration{}, fmt.Errorf("upsert server configuration: %w", err)
	}
	return cloneServerConfig(cfg), nil
}

func (s *SQLStore) UpsertLinuxUser(ctx context.Context, user LinuxUserRecord) (LinuxUserRecord, error) {
	if user.ID == "" {
		user.ID = newUUID()
	}
	if user.CreatedAt.IsZero() {
		user.CreatedAt = time.Now().UTC()
	}
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO linux_users (id, server_id, organization_id, username, has_sudo, is_management_user, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (server_id, username) DO UPDATE SET
			has_sudo = EXCLUDED.has_sudo,
			is_management_user = EXCLUDED.is_management_user
		WHERE linux_users.organization_id = EXCLUDED.organization_id
		RETURNING id::text, created_at
	`, user.ID, user.ServerID, user.OrganizationID, user.Username, user.HasSudo, user.IsManagementUser, user.CreatedAt).
		Scan(&user.ID, &user.CreatedAt)
	if err != nil {
		return LinuxUserRecord{}, fmt.Errorf("upsert linux user: %w", err)
	}
	return user, nil
}

func (s *SQLStore) ListLinuxUsers(ctx context.Context, orgID, serverID string) ([]LinuxUserRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, server_id::text, organization_id::text, username, has_sudo, is_management_user, created_at
		FROM linux_users
		WHERE server_id = $1 AND organization_id = $2
		ORDER BY created_at ASC, username ASC
	`, serverID, orgID)
	if err != nil {
		return nil, fmt.Errorf("list linux users: %w", err)
	}
	defer rows.Close()

	var out []LinuxUserRecord
	for rows.Next() {
		var u LinuxUserRecord
		if err := rows.Scan(&u.ID, &u.ServerID, &u.OrganizationID, &u.Username, &u.HasSudo, &u.IsManagementUser, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *SQLStore) UpsertSSHKey(ctx context.Context, key SSHKeyRecord) (SSHKeyRecord, error) {
	if key.ID == "" {
		key.ID = newUUID()
	}
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO ssh_keys (id, server_id, organization_id, username, public_key, fingerprint, comment, verified, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (server_id, username, fingerprint) DO UPDATE SET
			public_key = EXCLUDED.public_key,
			comment = EXCLUDED.comment,
			verified = EXCLUDED.verified
		WHERE ssh_keys.organization_id = EXCLUDED.organization_id
		RETURNING id::text, created_at
	`, key.ID, key.ServerID, key.OrganizationID, key.Username, key.PublicKey, key.Fingerprint, key.Comment, key.Verified, key.CreatedAt).
		Scan(&key.ID, &key.CreatedAt)
	if err != nil {
		return SSHKeyRecord{}, fmt.Errorf("upsert ssh key: %w", err)
	}
	return key, nil
}

func (s *SQLStore) ListSSHKeys(ctx context.Context, orgID, serverID string) ([]SSHKeyRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, server_id::text, organization_id::text, username, public_key, fingerprint, comment, verified, created_at
		FROM ssh_keys
		WHERE server_id = $1 AND organization_id = $2
		ORDER BY created_at ASC
	`, serverID, orgID)
	if err != nil {
		return nil, fmt.Errorf("list ssh keys: %w", err)
	}
	defer rows.Close()

	var out []SSHKeyRecord
	for rows.Next() {
		var k SSHKeyRecord
		if err := rows.Scan(&k.ID, &k.ServerID, &k.OrganizationID, &k.Username, &k.PublicKey, &k.Fingerprint, &k.Comment, &k.Verified, &k.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *SQLStore) DeleteSSHKey(ctx context.Context, orgID, serverID, keyID string) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM ssh_keys
		WHERE id = $1 AND server_id = $2 AND organization_id = $3
	`, keyID, serverID, orgID)
	if err != nil {
		return fmt.Errorf("delete ssh key: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSSHKeyNotFound
	}
	return nil
}

func (s *SQLStore) ReplaceFirewallRules(ctx context.Context, orgID, serverID string, rules []FirewallRuleRecord) ([]FirewallRuleRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin firewall rules tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := tx.ExecContext(ctx, `
		DELETE FROM firewall_rules
		WHERE server_id = $1 AND organization_id = $2
	`, serverID, orgID); err != nil {
		return nil, fmt.Errorf("clear firewall rules: %w", err)
	}

	now := time.Now().UTC()
	out := make([]FirewallRuleRecord, 0, len(rules))
	for _, r := range rules {
		r.ServerID = serverID
		r.OrganizationID = orgID
		if r.ID == "" {
			r.ID = newUUID()
		}
		if r.CreatedAt.IsZero() {
			r.CreatedAt = now
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO firewall_rules (
				id, server_id, organization_id, direction, action, protocol,
				port, source_cidr, ipv6, description, enabled, created_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		`, r.ID, r.ServerID, r.OrganizationID, r.Direction, r.Action, r.Protocol,
			r.Port, r.SourceCIDR, r.IPv6, r.Description, r.Enabled, r.CreatedAt); err != nil {
			return nil, fmt.Errorf("insert firewall rule: %w", err)
		}
		out = append(out, r)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit firewall rules tx: %w", err)
	}
	return out, nil
}

func (s *SQLStore) ListFirewallRules(ctx context.Context, orgID, serverID string) ([]FirewallRuleRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, server_id::text, organization_id::text, direction, action, protocol,
		       port, source_cidr, ipv6, description, enabled, created_at
		FROM firewall_rules
		WHERE server_id = $1 AND organization_id = $2
		ORDER BY created_at ASC
	`, serverID, orgID)
	if err != nil {
		return nil, fmt.Errorf("list firewall rules: %w", err)
	}
	defer rows.Close()

	var out []FirewallRuleRecord
	for rows.Next() {
		var r FirewallRuleRecord
		if err := rows.Scan(
			&r.ID, &r.ServerID, &r.OrganizationID, &r.Direction, &r.Action, &r.Protocol,
			&r.Port, &r.SourceCIDR, &r.IPv6, &r.Description, &r.Enabled, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLStore) UpsertNginxSite(ctx context.Context, site NginxSiteRecord) (NginxSiteRecord, error) {
	if site.ID == "" {
		site.ID = newUUID()
	}
	if site.CreatedAt.IsZero() {
		site.CreatedAt = time.Now().UTC()
	}
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO nginx_sites (
			id, server_id, organization_id, domain, upstream_port,
			enable_https, managed, config_path, last_validated_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (server_id, domain) DO UPDATE SET
			upstream_port = EXCLUDED.upstream_port,
			enable_https = EXCLUDED.enable_https,
			managed = EXCLUDED.managed,
			config_path = EXCLUDED.config_path,
			last_validated_at = EXCLUDED.last_validated_at
		WHERE nginx_sites.organization_id = EXCLUDED.organization_id
		RETURNING id::text, created_at
	`, site.ID, site.ServerID, site.OrganizationID, site.Domain, site.UpstreamPort,
		site.EnableHTTPS, site.Managed, site.ConfigPath, site.LastValidatedAt, site.CreatedAt).
		Scan(&site.ID, &site.CreatedAt)
	if err != nil {
		return NginxSiteRecord{}, fmt.Errorf("upsert nginx site: %w", err)
	}
	return cloneNginxSite(site), nil
}

func (s *SQLStore) ListNginxSites(ctx context.Context, orgID, serverID string) ([]NginxSiteRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, server_id::text, organization_id::text, domain, upstream_port,
		       enable_https, managed, config_path, last_validated_at, created_at
		FROM nginx_sites
		WHERE server_id = $1 AND organization_id = $2
		ORDER BY domain ASC
	`, serverID, orgID)
	if err != nil {
		return nil, fmt.Errorf("list nginx sites: %w", err)
	}
	defer rows.Close()

	var out []NginxSiteRecord
	for rows.Next() {
		var site NginxSiteRecord
		if err := rows.Scan(
			&site.ID, &site.ServerID, &site.OrganizationID, &site.Domain, &site.UpstreamPort,
			&site.EnableHTTPS, &site.Managed, &site.ConfigPath, &site.LastValidatedAt, &site.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, site)
	}
	return out, rows.Err()
}

func (s *SQLStore) UpsertCertificate(ctx context.Context, cert CertificateRecord) (CertificateRecord, error) {
	if cert.ID == "" {
		cert.ID = newUUID()
	}
	if cert.CreatedAt.IsZero() {
		cert.CreatedAt = time.Now().UTC()
	}
	if cert.Issuer == "" {
		cert.Issuer = "letsencrypt"
	}
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO certificates (
			id, server_id, organization_id, domain, issuer, staging, status,
			expires_at, last_renewed_at, last_renewal_check_at, last_error, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (server_id, domain) DO UPDATE SET
			issuer = EXCLUDED.issuer,
			staging = EXCLUDED.staging,
			status = EXCLUDED.status,
			expires_at = EXCLUDED.expires_at,
			last_renewed_at = EXCLUDED.last_renewed_at,
			last_renewal_check_at = EXCLUDED.last_renewal_check_at,
			last_error = EXCLUDED.last_error
		WHERE certificates.organization_id = EXCLUDED.organization_id
		RETURNING id::text, created_at
	`, cert.ID, cert.ServerID, cert.OrganizationID, cert.Domain, cert.Issuer, cert.Staging, cert.Status,
		cert.ExpiresAt, cert.LastRenewedAt, cert.LastRenewalCheckAt, cert.LastError, cert.CreatedAt).
		Scan(&cert.ID, &cert.CreatedAt)
	if err != nil {
		return CertificateRecord{}, fmt.Errorf("upsert certificate: %w", err)
	}
	return cloneCertificate(cert), nil
}

func (s *SQLStore) ListCertificates(ctx context.Context, orgID, serverID string) ([]CertificateRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id::text, server_id::text, organization_id::text, domain, issuer, staging, status,
		       expires_at, last_renewed_at, last_renewal_check_at, last_error, created_at
		FROM certificates
		WHERE server_id = $1 AND organization_id = $2
		ORDER BY domain ASC
	`, serverID, orgID)
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	defer rows.Close()

	var out []CertificateRecord
	for rows.Next() {
		var c CertificateRecord
		if err := rows.Scan(
			&c.ID, &c.ServerID, &c.OrganizationID, &c.Domain, &c.Issuer, &c.Staging, &c.Status,
			&c.ExpiresAt, &c.LastRenewedAt, &c.LastRenewalCheckAt, &c.LastError, &c.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func cloneServerConfig(cfg ServerConfiguration) ServerConfiguration {
	out := cfg
	out.DesiredState = cloneBaselineSnapshot(cfg.DesiredState)
	out.ObservedState = cloneBaselineSnapshot(cfg.ObservedState)
	return out
}

func cloneBaselineSnapshot(s contracts.ServerBaselineSnapshot) contracts.ServerBaselineSnapshot {
	out := s
	if s.Firewall.Rules != nil {
		out.Firewall.Rules = slices.Clone(s.Firewall.Rules)
	}
	if s.Nginx.ManagedSites != nil {
		out.Nginx.ManagedSites = slices.Clone(s.Nginx.ManagedSites)
	}
	if s.Nginx.UnmanagedConfigs != nil {
		out.Nginx.UnmanagedConfigs = slices.Clone(s.Nginx.UnmanagedConfigs)
	}
	if s.Certificates != nil {
		out.Certificates = slices.Clone(s.Certificates)
	}
	return out
}

func cloneNginxSite(s NginxSiteRecord) NginxSiteRecord {
	out := s
	if s.LastValidatedAt != nil {
		t := *s.LastValidatedAt
		out.LastValidatedAt = &t
	}
	return out
}

func cloneCertificate(c CertificateRecord) CertificateRecord {
	out := c
	if c.ExpiresAt != nil {
		t := *c.ExpiresAt
		out.ExpiresAt = &t
	}
	if c.LastRenewedAt != nil {
		t := *c.LastRenewedAt
		out.LastRenewedAt = &t
	}
	if c.LastRenewalCheckAt != nil {
		t := *c.LastRenewalCheckAt
		out.LastRenewalCheckAt = &t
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
