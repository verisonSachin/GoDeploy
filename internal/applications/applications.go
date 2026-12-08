// Package applications manages application configuration and encrypted environments.
package applications

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/godeploy/godeploy/internal/secrets"
	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	ErrNotFound       = errors.New("application or environment not found")
	ErrSlugTaken      = errors.New("application slug already exists in project")
	ErrInvalidConfig  = errors.New("invalid application configuration")
	ErrInvalidEnvName = errors.New("environment must be staging or production")
	ErrKeyRingNeeded  = errors.New("application secret encryption key ring is required")
)

var (
	slugRegexp   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	envKeyRE     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	imageRefRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,511}$`)
	portRE       = regexp.MustCompile(`^[0-9]+([.][0-9]+)?$`)
	branchRE     = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,256}$`)
	packageRE    = regexp.MustCompile(`^(?:\./)?[A-Za-z0-9_./-]{1,256}$`)
	repoSSHRE    = regexp.MustCompile(`^git@[A-Za-z0-9.-]+:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?$`)
	cgoLibRE     = regexp.MustCompile(`^[A-Za-z0-9.+:-]{1,128}$`)
	domainNameRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
	hookNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

type Application struct {
	ID                string                    `json:"id"`
	OrganizationID    string                    `json:"organization_id"`
	ProjectID         string                    `json:"project_id"`
	ServerID          string                    `json:"server_id"`
	Slug              string                    `json:"slug"`
	Name              string                    `json:"name"`
	RepositoryURL     string                    `json:"repository_url"`
	Branch            string                    `json:"branch"`
	BuildMode         string                    `json:"build_mode"`
	DockerfilePath    string                    `json:"dockerfile_path"`
	BuildContext      string                    `json:"build_context"`
	Package           string                    `json:"package"`
	CGOEnabled        bool                      `json:"cgo_enabled"`
	CGORuntimeLibs    []string                  `json:"cgo_runtime_libraries"`
	ImageRef          string                    `json:"image_ref"`
	Registry          string                    `json:"registry"`
	ContainerPort     int                       `json:"container_port"`
	HealthCheck       string                    `json:"health_check_path"`
	RestartPolicy     string                    `json:"restart_policy"`
	CPULimit          string                    `json:"cpu_limit"`
	MemoryLimit       string                    `json:"memory_limit"`
	StoragePaths      []string                  `json:"storage_paths"`
	Domains           []string                  `json:"domains,omitempty"`
	PreDeployBackup   bool                      `json:"pre_deploy_backup,omitempty"`
	BackupSQLitePath  string                    `json:"backup_sqlite_path,omitempty"`
	BackupDestination string                    `json:"backup_destination,omitempty"`
	MigrationHooks    []contracts.MigrationHook `json:"migration_hooks,omitempty"`
	CreatedAt         time.Time                 `json:"created_at"`
	UpdatedAt         time.Time                 `json:"updated_at"`
}

type VariableView struct {
	Name       string `json:"name"`
	Value      string `json:"value,omitempty"`
	Secret     bool   `json:"secret"`
	Configured bool   `json:"configured"`
}

type Environment struct {
	ID             string         `json:"id"`
	OrganizationID string         `json:"organization_id"`
	ApplicationID  string         `json:"application_id"`
	Name           string         `json:"name"`
	Variables      []VariableView `json:"variables"`
	UpdatedAt      time.Time      `json:"updated_at"`
	secrets        map[string]secrets.Envelope
}

type EnvironmentInput struct {
	Variables map[string]string
	Secrets   map[string]string
}

type Store interface {
	Create(context.Context, Application) error
	Get(context.Context, string, string) (Application, error)
	List(context.Context, string, string) ([]Application, error)
	Update(context.Context, Application) error
	GetEnvironment(context.Context, string, string, string) (Environment, error)
	SaveEnvironment(context.Context, Environment) error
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
	if cfg.KeyRing == nil {
		return nil, ErrKeyRingNeeded
	}
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}
	return &Service{store: store, keyRing: cfg.KeyRing, now: time.Now}, nil
}

func (s *Service) Create(ctx context.Context, app Application) (Application, error) {
	app.Slug = strings.TrimSpace(strings.ToLower(app.Slug))
	app.Name = strings.TrimSpace(app.Name)
	if app.Name == "" {
		app.Name = app.Slug
	}
	if app.OrganizationID == "" || app.ProjectID == "" || app.ServerID == "" || !slugRegexp.MatchString(app.Slug) {
		return Application{}, ErrInvalidConfig
	}
	if app.Name == "" || len(app.Name) > 128 || !validRepositoryURL(app.RepositoryURL) {
		return Application{}, ErrInvalidConfig
	}
	if app.Branch == "" {
		app.Branch = "main"
	}
	if !validBranch(app.Branch) {
		return Application{}, ErrInvalidConfig
	}
	if app.BuildMode == "" {
		app.BuildMode = "dockerfile"
	}
	if app.BuildMode != "dockerfile" && app.BuildMode != "managed" {
		return Application{}, ErrInvalidConfig
	}
	if app.DockerfilePath == "" {
		app.DockerfilePath = "Dockerfile"
	}
	if app.BuildContext == "" {
		app.BuildContext = "."
	}
	if app.Package == "" {
		app.Package = "./..."
	}
	if !validRelativePath(app.DockerfilePath) || !validRelativePath(app.BuildContext) || !validGoPackage(app.Package) {
		return Application{}, ErrInvalidConfig
	}
	if app.ContainerPort < 1 || app.ContainerPort > 65535 {
		return Application{}, ErrInvalidConfig
	}
	if app.ImageRef != "" && !imageRefRE.MatchString(app.ImageRef) {
		return Application{}, ErrInvalidConfig
	}
	if app.HealthCheck != "" && (!strings.HasPrefix(app.HealthCheck, "/") || strings.Contains(app.HealthCheck, "..") || strings.ContainsAny(app.HealthCheck, "\r\n\t ;|&$`<>")) {
		return Application{}, ErrInvalidConfig
	}
	if app.RestartPolicy == "" {
		app.RestartPolicy = "unless-stopped"
	}
	switch app.RestartPolicy {
	case "no", "on-failure", "always", "unless-stopped":
	default:
		return Application{}, ErrInvalidConfig
	}
	if !validResourceLimit(app.CPULimit, portRE) || !validMemoryLimit(app.MemoryLimit) {
		return Application{}, ErrInvalidConfig
	}
	if len(app.StoragePaths) > 32 {
		return Application{}, ErrInvalidConfig
	}
	for _, storagePath := range app.StoragePaths {
		if !validStoragePath(storagePath) {
			return Application{}, ErrInvalidConfig
		}
	}
	for _, lib := range app.CGORuntimeLibs {
		if !cgoLibRE.MatchString(lib) {
			return Application{}, ErrInvalidConfig
		}
	}
	normalizedDomains, err := normalizeAndValidateDomains(app.Domains)
	if err != nil {
		return Application{}, err
	}
	app.Domains = normalizedDomains
	if err := validateBackupAndHooks(app); err != nil {
		return Application{}, err
	}
	now := s.now().UTC()
	app.ID = newUUID()
	app.CreatedAt = now
	app.UpdatedAt = now
	if err := s.store.Create(ctx, app); err != nil {
		return Application{}, err
	}
	return app, nil
}

func (s *Service) Get(ctx context.Context, orgID, applicationID string) (Application, error) {
	return s.store.Get(ctx, orgID, applicationID)
}

func (s *Service) List(ctx context.Context, orgID, projectID string) ([]Application, error) {
	return s.store.List(ctx, orgID, projectID)
}

func (s *Service) Update(ctx context.Context, app Application) (Application, error) {
	current, err := s.store.Get(ctx, app.OrganizationID, app.ID)
	if err != nil {
		return Application{}, err
	}
	app.CreatedAt = current.CreatedAt
	app.UpdatedAt = s.now().UTC()
	normalizedDomains, err := normalizeAndValidateDomains(app.Domains)
	if err != nil {
		return Application{}, err
	}
	app.Domains = normalizedDomains
	if err := validateUpdate(app); err != nil {
		return Application{}, err
	}
	if err := s.store.Update(ctx, app); err != nil {
		return Application{}, err
	}
	return app, nil
}

// UpdateDomains replaces the validated list of hostnames attached to an application.
func (s *Service) UpdateDomains(ctx context.Context, orgID, appID string, domains []string) (Application, error) {
	app, err := s.store.Get(ctx, orgID, appID)
	if err != nil {
		return Application{}, err
	}
	normalized, err := normalizeAndValidateDomains(domains)
	if err != nil {
		return Application{}, err
	}
	app.Domains = normalized
	app.UpdatedAt = s.now().UTC()
	if err := s.store.Update(ctx, app); err != nil {
		return Application{}, err
	}
	return app, nil
}

func (s *Service) SaveEnvironment(ctx context.Context, orgID, appID, name string, input EnvironmentInput) (Environment, error) {
	name = strings.TrimSpace(strings.ToLower(name))
	if name != "staging" && name != "production" {
		return Environment{}, ErrInvalidEnvName
	}
	if _, err := s.store.Get(ctx, orgID, appID); err != nil {
		return Environment{}, err
	}
	existing, err := s.store.GetEnvironment(ctx, orgID, appID, name)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Environment{}, err
	}
	if len(input.Variables)+len(input.Secrets) > 256 {
		return Environment{}, fmt.Errorf("%w: too many environment variables", ErrInvalidConfig)
	}
	env := Environment{
		ID:             newUUID(),
		OrganizationID: orgID,
		ApplicationID:  appID,
		Name:           name,
		UpdatedAt:      s.now().UTC(),
		secrets:        make(map[string]secrets.Envelope, len(input.Secrets)),
	}
	if existing.ID != "" {
		env.ID = existing.ID
	}
	seen := make(map[string]bool)
	for key, value := range input.Variables {
		if !envKeyRE.MatchString(key) || len(value) > 8192 || strings.ContainsRune(value, 0) || isSecretLikeKey(key) {
			return Environment{}, fmt.Errorf("%w: invalid environment variable %q", ErrInvalidConfig, key)
		}
		seen[key] = true
		env.Variables = append(env.Variables, VariableView{Name: key, Value: value, Configured: true})
	}
	for key, value := range input.Secrets {
		if !envKeyRE.MatchString(key) || len(value) > 8192 || strings.ContainsRune(value, 0) || seen[key] {
			return Environment{}, fmt.Errorf("%w: invalid secret variable %q", ErrInvalidConfig, key)
		}
		encrypted, err := s.keyRing.Encrypt([]byte(value))
		if err != nil {
			return Environment{}, err
		}
		env.secrets[key] = encrypted
		env.Variables = append(env.Variables, VariableView{Name: key, Secret: true, Configured: true})
	}
	sort.Slice(env.Variables, func(i, j int) bool { return env.Variables[i].Name < env.Variables[j].Name })
	if err := s.store.SaveEnvironment(ctx, env); err != nil {
		return Environment{}, err
	}
	return env, nil
}

func (s *Service) GetEnvironment(ctx context.Context, orgID, appID, name string) (Environment, error) {
	name = strings.TrimSpace(strings.ToLower(name))
	if name != "staging" && name != "production" {
		return Environment{}, ErrInvalidEnvName
	}
	return s.store.GetEnvironment(ctx, orgID, appID, name)
}

func (s *Service) ResolveEnvironment(ctx context.Context, orgID, appID, name string) (map[string]string, error) {
	env, err := s.GetEnvironment(ctx, orgID, appID, name)
	if err != nil {
		return nil, err
	}
	resolved := make(map[string]string, len(env.Variables))
	for _, variable := range env.Variables {
		if !variable.Secret {
			resolved[variable.Name] = variable.Value
			continue
		}
		ciphertext, ok := env.secrets[variable.Name]
		if !ok {
			return nil, errors.New("secret envelope missing from environment")
		}
		value, err := s.keyRing.Decrypt(ciphertext)
		if err != nil {
			return nil, fmt.Errorf("decrypt environment secret %q: %w", variable.Name, err)
		}
		resolved[variable.Name] = string(value)
	}
	return resolved, nil
}

// SplitEnvironment returns non-secret variables and encrypted secret key names separately
// so operation payloads never store plaintext secrets.
func (s *Service) SplitEnvironment(ctx context.Context, orgID, appID, name string) (map[string]string, []string, error) {
	env, err := s.GetEnvironment(ctx, orgID, appID, name)
	if err != nil {
		return nil, nil, err
	}
	vars := make(map[string]string)
	var secretRefs []string
	for _, variable := range env.Variables {
		if !variable.Secret {
			vars[variable.Name] = variable.Value
			continue
		}
		if _, ok := env.secrets[variable.Name]; !ok {
			return nil, nil, errors.New("secret envelope missing from environment")
		}
		secretRefs = append(secretRefs, variable.Name)
	}
	sort.Strings(secretRefs)
	return vars, secretRefs, nil
}

// ResolveSecretValues decrypts only the requested secret keys from an environment.
func (s *Service) ResolveSecretValues(ctx context.Context, orgID, appID, name string, refs []string) (map[string]string, error) {
	env, err := s.GetEnvironment(ctx, orgID, appID, name)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(refs))
	for _, key := range refs {
		envelope, ok := env.secrets[key]
		if !ok {
			return nil, fmt.Errorf("secret %q not found in %s environment", key, name)
		}
		plain, err := s.keyRing.Decrypt(envelope)
		if err != nil {
			return nil, fmt.Errorf("decrypt environment secret %q: %w", key, err)
		}
		out[key] = string(plain)
	}
	return out, nil
}

func validateUpdate(app Application) error {
	if app.ServerID == "" || app.Name == "" || len(app.Name) > 128 || !validRepositoryURL(app.RepositoryURL) ||
		!validBranch(app.Branch) || !validRelativePath(app.DockerfilePath) || !validRelativePath(app.BuildContext) ||
		!validGoPackage(app.Package) ||
		(app.BuildMode != "dockerfile" && app.BuildMode != "managed") ||
		app.ContainerPort < 1 || app.ContainerPort > 65535 || (app.ImageRef != "" && !imageRefRE.MatchString(app.ImageRef)) ||
		!validResourceLimit(app.CPULimit, portRE) || !validMemoryLimit(app.MemoryLimit) ||
		len(app.StoragePaths) > 32 || len(app.CGORuntimeLibs) > 32 {
		return ErrInvalidConfig
	}
	switch app.RestartPolicy {
	case "no", "on-failure", "always", "unless-stopped":
	default:
		return ErrInvalidConfig
	}
	if app.HealthCheck != "" && (!strings.HasPrefix(app.HealthCheck, "/") || strings.Contains(app.HealthCheck, "..") || strings.ContainsAny(app.HealthCheck, "\r\n\t ;|&$`<>")) {
		return ErrInvalidConfig
	}
	for _, p := range app.StoragePaths {
		if !validStoragePath(p) {
			return ErrInvalidConfig
		}
	}
	for _, lib := range app.CGORuntimeLibs {
		if !cgoLibRE.MatchString(lib) {
			return ErrInvalidConfig
		}
	}
	return validateBackupAndHooks(app)
}

func normalizeAndValidateDomains(domains []string) ([]string, error) {
	if len(domains) > 16 {
		return nil, fmt.Errorf("%w: at most 16 domains allowed per application", ErrInvalidConfig)
	}
	seen := make(map[string]bool, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if d == "" || len(d) > 253 || !domainNameRE.MatchString(d) {
			return nil, fmt.Errorf("%w: invalid domain %q", ErrInvalidConfig, raw)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

func validateBackupAndHooks(app Application) error {
	if app.PreDeployBackup {
		if !validStoragePath(app.BackupSQLitePath) {
			return fmt.Errorf("%w: invalid backup_sqlite_path", ErrInvalidConfig)
		}
		if app.BackupDestination != "" && !validStoragePath(app.BackupDestination) {
			return fmt.Errorf("%w: invalid backup_destination", ErrInvalidConfig)
		}
	}
	if len(app.MigrationHooks) > 16 {
		return fmt.Errorf("%w: too many migration hooks", ErrInvalidConfig)
	}
	for _, h := range app.MigrationHooks {
		if !hookNameRE.MatchString(h.Name) {
			return fmt.Errorf("%w: invalid migration hook name %q", ErrInvalidConfig, h.Name)
		}
		cmd := strings.TrimSpace(h.Command)
		if cmd == "" || len(cmd) > 256 || strings.Contains(cmd, "..") || strings.ContainsAny(cmd, " \t\r\n;|&$`<>\\") {
			return fmt.Errorf("%w: invalid migration hook command %q", ErrInvalidConfig, h.Command)
		}
		base := path.Base(cmd)
		switch strings.ToLower(base) {
		case "", "sh", "bash", "dash", "zsh", "ash", "ksh":
			return fmt.Errorf("%w: shell migration hook command %q is prohibited", ErrInvalidConfig, h.Command)
		}
		if h.TimeoutSeconds < 0 || h.TimeoutSeconds > 900 {
			return fmt.Errorf("%w: invalid migration hook timeout", ErrInvalidConfig)
		}
	}
	return nil
}

func validResourceLimit(value string, re *regexp.Regexp) bool {
	return value == "" || (len(value) <= 16 && re.MatchString(value))
}

func validMemoryLimit(value string) bool {
	if value == "" {
		return true
	}
	return len(value) <= 16 && regexp.MustCompile(`^[0-9]+[kKmMgG]$`).MatchString(value)
}

func validStoragePath(value string) bool {
	if !strings.HasPrefix(value, "/") || strings.Contains(value, "\\") || strings.ContainsAny(value, "\r\n\t ;|&$`<>") {
		return false
	}
	clean := path.Clean(value)
	return clean == value && clean != "/" && clean != "." &&
		!isWithinSystemPath(clean, "/proc") && !isWithinSystemPath(clean, "/sys") && !isWithinSystemPath(clean, "/dev")
}

func isWithinSystemPath(value, root string) bool {
	return value == root || strings.HasPrefix(value, root+"/")
}

func validRelativePath(value string) bool {
	if value == "" || len(value) > 256 || path.IsAbs(value) || path.Clean(value) != value ||
		strings.Contains(value, "..") || strings.ContainsAny(value, "\\\r\n\t ;|&$`<>") {
		return false
	}
	return true
}

func validBranch(branch string) bool {
	return branchRE.MatchString(branch) && !strings.Contains(branch, "..") && !strings.HasPrefix(branch, "-") &&
		!strings.HasSuffix(branch, "/") && !strings.HasSuffix(branch, ".")
}

func validGoPackage(pkg string) bool {
	if pkg == "./..." {
		return true
	}
	return packageRE.MatchString(pkg) && !strings.Contains(pkg, "..")
}

func validRepositoryURL(raw string) bool {
	if len(raw) == 0 || len(raw) > 512 || strings.ContainsAny(raw, "\r\n\t ;|&$`<>") {
		return false
	}
	if repoSSHRE.MatchString(raw) {
		return strings.HasPrefix(raw, "git@github.com:")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	return strings.EqualFold(parsed.Hostname(), "github.com") && parsed.Port() == ""
}

func isSecretLikeKey(key string) bool {
	lower := strings.ToLower(key)
	for _, marker := range []string{"secret", "token", "password", "passwd", "private_key", "api_key", "credential"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

type MemoryStore struct {
	mu           sync.RWMutex
	applications map[string]Application
	environments map[string]Environment
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{applications: make(map[string]Application), environments: make(map[string]Environment)}
}

func (m *MemoryStore) Create(_ context.Context, app Application) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.applications {
		if existing.OrganizationID == app.OrganizationID && existing.ProjectID == app.ProjectID && existing.Slug == app.Slug {
			return ErrSlugTaken
		}
	}
	m.applications[app.ID] = app
	return nil
}

func (m *MemoryStore) Get(_ context.Context, orgID, appID string) (Application, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	app, ok := m.applications[appID]
	if !ok || app.OrganizationID != orgID {
		return Application{}, ErrNotFound
	}
	return app, nil
}

func (m *MemoryStore) List(_ context.Context, orgID, projectID string) ([]Application, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Application, 0)
	for _, app := range m.applications {
		if app.OrganizationID == orgID && (projectID == "" || app.ProjectID == projectID) {
			out = append(out, app)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) Update(_ context.Context, app Application) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.applications[app.ID]
	if !ok || current.OrganizationID != app.OrganizationID || current.ProjectID != app.ProjectID {
		return ErrNotFound
	}
	m.applications[app.ID] = app
	return nil
}

func (m *MemoryStore) GetEnvironment(_ context.Context, orgID, appID, name string) (Environment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	env, ok := m.environments[appID+":"+name]
	if !ok || env.OrganizationID != orgID {
		return Environment{}, ErrNotFound
	}
	return cloneEnvironment(env), nil
}

func (m *MemoryStore) SaveEnvironment(_ context.Context, env Environment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := env.ApplicationID + ":" + env.Name
	if old, ok := m.environments[key]; ok {
		env.ID = old.ID
	}
	m.environments[key] = cloneEnvironment(env)
	return nil
}

func cloneEnvironment(env Environment) Environment {
	env.Variables = append([]VariableView(nil), env.Variables...)
	secretCopy := make(map[string]secrets.Envelope, len(env.secrets))
	for key, value := range env.secrets {
		secretCopy[key] = value
	}
	env.secrets = secretCopy
	return env
}

type SQLStore struct {
	db *sql.DB
}

func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

func (s *SQLStore) Create(ctx context.Context, app Application) error {
	libs, err := json.Marshal(app.CGORuntimeLibs)
	if err != nil {
		return err
	}
	paths, err := json.Marshal(app.StoragePaths)
	if err != nil {
		return err
	}
	domains, err := json.Marshal(app.Domains)
	if err != nil {
		return err
	}
	hooks, err := json.Marshal(app.MigrationHooks)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO applications (
		id, organization_id, project_id, server_id, slug, name, repository_url, branch, build_mode,
		dockerfile_path, build_context, package, cgo_enabled, cgo_runtime_libraries, image_ref,
		registry, container_port, health_check_path, restart_policy, cpu_limit, memory_limit,
		storage_paths, created_at, updated_at, domains, pre_deploy_backup, backup_sqlite_path, backup_destination, migration_hooks
	) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15,$16,$17,$18,$19,$20,$21,$22::jsonb,$23,$24,$25::jsonb,$26,$27,$28,$29::jsonb)
	ON CONFLICT (organization_id, project_id, slug) DO NOTHING`,
		app.ID, app.OrganizationID, app.ProjectID, app.ServerID, app.Slug, app.Name, app.RepositoryURL, app.Branch,
		app.BuildMode, app.DockerfilePath, app.BuildContext, app.Package, app.CGOEnabled, string(libs), app.ImageRef,
		app.Registry, app.ContainerPort, app.HealthCheck, app.RestartPolicy, app.CPULimit, app.MemoryLimit, string(paths), app.CreatedAt, app.UpdatedAt,
		string(domains), app.PreDeployBackup, app.BackupSQLitePath, app.BackupDestination, string(hooks))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrSlugTaken
	}
	return nil
}

func (s *SQLStore) Get(ctx context.Context, orgID, appID string) (Application, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id::text, organization_id::text, project_id::text, server_id::text, slug, name, repository_url, branch, build_mode,
		dockerfile_path, build_context, package, cgo_enabled, cgo_runtime_libraries, image_ref, registry, container_port,
		health_check_path, restart_policy, cpu_limit, memory_limit, storage_paths, created_at, updated_at,
		domains, pre_deploy_backup, backup_sqlite_path, backup_destination, migration_hooks
		FROM applications WHERE organization_id=$1 AND id=$2`, orgID, appID)
	app, err := scanApplication(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Application{}, ErrNotFound
	}
	return app, err
}

func (s *SQLStore) List(ctx context.Context, orgID, projectID string) ([]Application, error) {
	query := `SELECT id::text, organization_id::text, project_id::text, server_id::text, slug, name, repository_url, branch, build_mode,
		dockerfile_path, build_context, package, cgo_enabled, cgo_runtime_libraries, image_ref, registry, container_port,
		health_check_path, restart_policy, cpu_limit, memory_limit, storage_paths, created_at, updated_at,
		domains, pre_deploy_backup, backup_sqlite_path, backup_destination, migration_hooks
		FROM applications WHERE organization_id=$1 AND ($2='' OR project_id::text=$2) ORDER BY created_at`
	rows, err := s.db.QueryContext(ctx, query, orgID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Application, 0)
	for rows.Next() {
		app, err := scanApplication(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, app)
	}
	return out, rows.Err()
}

func (s *SQLStore) Update(ctx context.Context, app Application) error {
	libs, err := json.Marshal(app.CGORuntimeLibs)
	if err != nil {
		return err
	}
	paths, err := json.Marshal(app.StoragePaths)
	if err != nil {
		return err
	}
	domains, err := json.Marshal(app.Domains)
	if err != nil {
		return err
	}
	hooks, err := json.Marshal(app.MigrationHooks)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE applications SET server_id=$3, name=$4, repository_url=$5, branch=$6, build_mode=$7,
		dockerfile_path=$8, build_context=$9, package=$10, cgo_enabled=$11, cgo_runtime_libraries=$12::jsonb,
		image_ref=$13, registry=$14, container_port=$15, health_check_path=$16, restart_policy=$17, cpu_limit=$18,
		memory_limit=$19, storage_paths=$20::jsonb, updated_at=$21, domains=$22::jsonb, pre_deploy_backup=$23,
		backup_sqlite_path=$24, backup_destination=$25, migration_hooks=$26::jsonb WHERE organization_id=$1 AND id=$2`,
		app.OrganizationID, app.ID, app.ServerID, app.Name, app.RepositoryURL, app.Branch, app.BuildMode,
		app.DockerfilePath, app.BuildContext, app.Package, app.CGOEnabled, string(libs), app.ImageRef,
		app.Registry, app.ContainerPort, app.HealthCheck, app.RestartPolicy, app.CPULimit, app.MemoryLimit, string(paths), app.UpdatedAt,
		string(domains), app.PreDeployBackup, app.BackupSQLitePath, app.BackupDestination, string(hooks))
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

func (s *SQLStore) GetEnvironment(ctx context.Context, orgID, appID, name string) (Environment, error) {
	var env Environment
	var variableJSON, secretJSON []byte
	err := s.db.QueryRowContext(ctx, `SELECT id::text, organization_id::text, application_id::text, name, variables, encrypted_secrets, updated_at
		FROM application_environments WHERE organization_id=$1 AND application_id=$2 AND name=$3`, orgID, appID, name).
		Scan(&env.ID, &env.OrganizationID, &env.ApplicationID, &env.Name, &variableJSON, &secretJSON, &env.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Environment{}, ErrNotFound
	}
	if err != nil {
		return Environment{}, err
	}
	var variables map[string]string
	if err := json.Unmarshal(variableJSON, &variables); err != nil {
		return Environment{}, err
	}
	if err := json.Unmarshal(secretJSON, &env.secrets); err != nil {
		return Environment{}, err
	}
	for key, value := range variables {
		env.Variables = append(env.Variables, VariableView{Name: key, Value: value, Configured: true})
	}
	for key := range env.secrets {
		env.Variables = append(env.Variables, VariableView{Name: key, Secret: true, Configured: true})
	}
	sort.Slice(env.Variables, func(i, j int) bool { return env.Variables[i].Name < env.Variables[j].Name })
	return env, nil
}

func (s *SQLStore) SaveEnvironment(ctx context.Context, env Environment) error {
	variables := make(map[string]string)
	for _, variable := range env.Variables {
		if !variable.Secret {
			variables[variable.Name] = variable.Value
		}
	}
	variableJSON, err := json.Marshal(variables)
	if err != nil {
		return err
	}
	secretJSON, err := json.Marshal(env.secrets)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO application_environments
		(id, organization_id, application_id, name, variables, encrypted_secrets, updated_at)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)
		ON CONFLICT (application_id, name) DO UPDATE SET variables=EXCLUDED.variables,
		encrypted_secrets=EXCLUDED.encrypted_secrets, updated_at=EXCLUDED.updated_at`,
		env.ID, env.OrganizationID, env.ApplicationID, env.Name, string(variableJSON), string(secretJSON), env.UpdatedAt)
	return err
}

type scanner interface {
	Scan(...any) error
}

func scanApplication(row scanner) (Application, error) {
	var app Application
	var libsJSON, pathsJSON, domainsJSON, hooksJSON []byte
	err := row.Scan(&app.ID, &app.OrganizationID, &app.ProjectID, &app.ServerID, &app.Slug, &app.Name,
		&app.RepositoryURL, &app.Branch, &app.BuildMode, &app.DockerfilePath, &app.BuildContext, &app.Package,
		&app.CGOEnabled, &libsJSON, &app.ImageRef, &app.Registry, &app.ContainerPort, &app.HealthCheck,
		&app.RestartPolicy, &app.CPULimit, &app.MemoryLimit, &pathsJSON, &app.CreatedAt, &app.UpdatedAt,
		&domainsJSON, &app.PreDeployBackup, &app.BackupSQLitePath, &app.BackupDestination, &hooksJSON)
	if err != nil {
		return Application{}, err
	}
	if err := json.Unmarshal(libsJSON, &app.CGORuntimeLibs); err != nil {
		return Application{}, err
	}
	if err := json.Unmarshal(pathsJSON, &app.StoragePaths); err != nil {
		return Application{}, err
	}
	if err := json.Unmarshal(domainsJSON, &app.Domains); err != nil {
		return Application{}, err
	}
	if err := json.Unmarshal(hooksJSON, &app.MigrationHooks); err != nil {
		return Application{}, err
	}
	return app, nil
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
