package contracts

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	linuxUsernameRegexp = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	inspectCheckRegexp  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	identifierRegexp    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	domainRegexp        = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
	imageRefRegexp      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,511}$`)
	envKeyRegexp        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	portRangeRegexp     = regexp.MustCompile(`^[1-9][0-9]{0,4}(:[1-9][0-9]{0,4})?$`)
	commitSHARegexp     = regexp.MustCompile(`^[A-Fa-f0-9]{40}([A-Fa-f0-9]{24})?$`)
)

var allowedSSHKeyTypes = map[string]struct{}{
	"ssh-ed25519":                        {},
	"ssh-rsa":                            {},
	"ecdsa-sha2-nistp256":                {},
	"ecdsa-sha2-nistp384":                {},
	"ecdsa-sha2-nistp521":                {},
	"sk-ssh-ed25519@openssh.com":         {},
	"sk-ecdsa-sha2-nistp256@openssh.com": {},
}

// ServerInspectPayload configures a read-only server inspection operation.
type ServerInspectPayload struct {
	Checks []string `json:"checks"`
}

// ServerInstallDockerPayload configures Docker Engine and Compose installation.
type ServerInstallDockerPayload struct {
	ConfigureLogRotation bool `json:"configure_log_rotation"`
}

// ServerCreateUserPayload configures creation of a managed Linux user account.
type ServerCreateUserPayload struct {
	Username      string   `json:"username"`
	Sudo          bool     `json:"sudo"`
	SSHPublicKeys []string `json:"ssh_public_keys"`
}

// ServerAddSSHKeyPayload configures adding an authorized SSH public key for a user.
type ServerAddSSHKeyPayload struct {
	Username  string `json:"username"`
	PublicKey string `json:"public_key"`
	Comment   string `json:"comment,omitempty"`
}

// ServerSSHPolicyPayload configures hardened OpenSSH daemon policy with lockout safeguards.
type ServerSSHPolicyPayload struct {
	Port                   int    `json:"port"`
	PermitRootLogin        string `json:"permit_root_login"`
	PasswordAuthentication bool   `json:"password_authentication"`
	PubkeyAuthentication   bool   `json:"pubkey_authentication"`
	KeyAuthVerified        bool   `json:"key_auth_verified"`
	Confirmed              bool   `json:"confirmed"`
	PreserveUser           string `json:"preserve_user"`
}

// FirewallRuleSpec defines a single typed UFW firewall rule.
type FirewallRuleSpec struct {
	Direction   string `json:"direction"`
	Action      string `json:"action"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port"`
	PortRange   string `json:"port_range,omitempty"`
	SourceCIDR  string `json:"source_cidr"`
	IPv6        bool   `json:"ipv6"`
	Description string `json:"description"`
}

// FirewallApplyPayload configures the desired firewall ruleset with SSH lockout protection.
type FirewallApplyPayload struct {
	Rules           []FirewallRuleSpec `json:"rules"`
	PreserveSSHPort int                `json:"preserve_ssh_port"`
}

// NginxInstallPayload configures Nginx installation and managed configuration directory setup.
type NginxInstallPayload struct {
	CreateManagedDir bool `json:"create_managed_dir"`
}

// NginxConfigureSitePayload configures an Nginx reverse-proxy virtual host.
type NginxConfigureSitePayload struct {
	Domain          string `json:"domain"`
	UpstreamPort    int    `json:"upstream_port"`
	EnableHTTPS     bool   `json:"enable_https"`
	ClientMaxBodyMB int    `json:"client_max_body_mb"`
}

// CertificateIssuePayload configures TLS certificate issuance via Certbot/ACME.
type CertificateIssuePayload struct {
	Domain  string `json:"domain"`
	Email   string `json:"email"`
	Staging bool   `json:"staging"`
}

// CertificateRenewTestPayload configures a Certbot renewal check or dry-run test.
type CertificateRenewTestPayload struct {
	Domain string `json:"domain"`
	DryRun bool   `json:"dry_run"`
}

// GoBuildPayload configures an isolated Go container image build.
type GoBuildPayload struct {
	BuildID        string            `json:"build_id"`
	RepositoryURL  string            `json:"repository_url"`
	Branch         string            `json:"branch"`
	CommitSHA      string            `json:"commit_sha"`
	BuildMode      string            `json:"build_mode"`
	DockerfilePath string            `json:"dockerfile_path"`
	BuildContext   string            `json:"build_context"`
	Package        string            `json:"package"`
	GoVersion      string            `json:"go_version"`
	CGOEnabled     bool              `json:"cgo_enabled"`
	CGORuntimeLibs []string          `json:"cgo_runtime_libraries"`
	BuildArgs      map[string]string `json:"build_args"`
	ImageName      string            `json:"image_name"`
	CPULimit       string            `json:"cpu_limit"`
	MemoryLimit    string            `json:"memory_limit"`
	TimeoutSeconds int               `json:"timeout_seconds"`
}

// RegistryPublishPayload publishes an immutable image reference to a container registry.
type RegistryPublishPayload struct {
	BuildID        string `json:"build_id"`
	Registry       string `json:"registry"`
	RegistryUser   string `json:"registry_user"`
	RegistryToken  string `json:"registry_token"`
	ImageRef       string `json:"image_ref"`
	ImageDigest    string `json:"image_digest,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// MigrationHook defines an ordered, non-shell migration command executed inside the release container before traffic switch.
type MigrationHook struct {
	Name           string   `json:"name"`
	Command        string   `json:"command"`
	Args           []string `json:"args,omitempty"`
	Order          int      `json:"order,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// ApplicationDeployPayload configures a typed container deployment on a managed server.
type ApplicationDeployPayload struct {
	ApplicationID     string              `json:"application_id"`
	DeploymentID      string              `json:"deployment_id,omitempty"`
	Environment       string              `json:"environment,omitempty"`
	ImageRef          string              `json:"image_ref"`
	ContainerPort     int                 `json:"container_port"`
	BindLoopback      bool                `json:"bind_loopback"`
	HealthCheckPath   string              `json:"health_check_path"`
	RestartPolicy     string              `json:"restart_policy,omitempty"`
	CPULimit          string              `json:"cpu_limit,omitempty"`
	MemoryLimit       string              `json:"memory_limit,omitempty"`
	StoragePaths      []string            `json:"storage_paths,omitempty"`
	Env               map[string]string   `json:"env"`
	SecretRefs        []string            `json:"secret_refs"`
	SealedSecrets     *SealedSecretBundle `json:"sealed_secrets,omitempty"`
	PreDeployBackup   bool                `json:"pre_deploy_backup,omitempty"`
	BackupSQLitePath  string              `json:"backup_sqlite_path,omitempty"`
	BackupDestination string              `json:"backup_destination,omitempty"`
	MigrationHooks    []MigrationHook     `json:"migration_hooks,omitempty"`
}

// ApplicationRollbackPayload configures rolling back an application to a prior image release.
type ApplicationRollbackPayload struct {
	ApplicationID   string              `json:"application_id"`
	DeploymentID    string              `json:"deployment_id"`
	Environment     string              `json:"environment,omitempty"`
	TargetImageRef  string              `json:"target_image_ref"`
	ContainerPort   int                 `json:"container_port"`
	BindLoopback    bool                `json:"bind_loopback"`
	HealthCheckPath string              `json:"health_check_path,omitempty"`
	RestartPolicy   string              `json:"restart_policy,omitempty"`
	CPULimit        string              `json:"cpu_limit,omitempty"`
	MemoryLimit     string              `json:"memory_limit,omitempty"`
	StoragePaths    []string            `json:"storage_paths,omitempty"`
	Env             map[string]string   `json:"env,omitempty"`
	SecretRefs      []string            `json:"secret_refs,omitempty"`
	SealedSecrets   *SealedSecretBundle `json:"sealed_secrets,omitempty"`
}

// BackupCreatePayload configures an online SQLite backup operation.
type BackupCreatePayload struct {
	ApplicationID string `json:"application_id"`
	SQLitePath    string `json:"sqlite_path"`
	Destination   string `json:"destination"`
}

// BackupRestorePayload configures an explicitly confirmed SQLite backup restore operation.
type BackupRestorePayload struct {
	BackupID       string `json:"backup_id"`
	ApplicationID  string `json:"application_id"`
	SQLitePath     string `json:"sqlite_path"`
	BackupPath     string `json:"backup_path"`
	Confirmed      bool   `json:"confirmed"`
	IsolatedVerify bool   `json:"isolated_verify"`
}

// OperationProgressEvent captures an ordered progress update emitted during operation execution.
type OperationProgressEvent struct {
	OperationID string    `json:"operation_id"`
	Sequence    int       `json:"sequence"`
	Step        string    `json:"step"`
	Message     string    `json:"message"`
	Percent     int       `json:"percent"`
	OccurredAt  time.Time `json:"occurred_at"`
}

// OperationLogChunk captures a single ordered log line emitted during operation execution.
type OperationLogChunk struct {
	OperationID string    `json:"operation_id"`
	Sequence    int       `json:"sequence"`
	Stream      string    `json:"stream"`
	Line        string    `json:"line"`
	OccurredAt  time.Time `json:"occurred_at"`
}

// IsRetryableOperation reports whether opType is safe to automatically retry on transient failure.
func IsRetryableOperation(opType OperationType) bool {
	switch opType {
	case OpServerInspect, OpBackupCreate:
		return true
	default:
		return false
	}
}

// ValidatePayload strictly decodes and validates the typed payload for an allowlisted operation.
func ValidatePayload(opType OperationType, payload json.RawMessage) error {
	if !opType.IsAllowlisted() {
		return fmt.Errorf("operation type %q is not allowlisted", opType)
	}

	switch opType {
	case OpServerInspect:
		p, err := decodeStrictPayload[ServerInspectPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpServerInstallDocker:
		_, err := decodeStrictPayload[ServerInstallDockerPayload](payload)
		return err
	case OpServerCreateUser:
		p, err := decodeStrictPayload[ServerCreateUserPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpServerAddSSHKey:
		p, err := decodeStrictPayload[ServerAddSSHKeyPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpServerSSHPolicy:
		p, err := decodeStrictPayload[ServerSSHPolicyPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpFirewallApply:
		p, err := decodeStrictPayload[FirewallApplyPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpNginxInstall:
		_, err := decodeStrictPayload[NginxInstallPayload](payload)
		return err
	case OpNginxConfigureSite:
		p, err := decodeStrictPayload[NginxConfigureSitePayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpCertificateIssue:
		p, err := decodeStrictPayload[CertificateIssuePayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpCertificateRenewTest:
		p, err := decodeStrictPayload[CertificateRenewTestPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpGoBuild:
		p, err := decodeStrictPayload[GoBuildPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpRegistryPublish:
		p, err := decodeStrictPayload[RegistryPublishPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpApplicationDeploy:
		p, err := decodeStrictPayload[ApplicationDeployPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpApplicationRollback:
		p, err := decodeStrictPayload[ApplicationRollbackPayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpBackupCreate:
		p, err := decodeStrictPayload[BackupCreatePayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	case OpBackupRestore:
		p, err := decodeStrictPayload[BackupRestorePayload](payload)
		if err != nil {
			return err
		}
		return p.validate()
	default:
		return fmt.Errorf("operation type %q has no payload schema", opType)
	}
}

func decodeStrictPayload[T any](raw json.RawMessage) (T, error) {
	var zero T
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return zero, errors.New("payload is required")
	}
	if trimmed[0] != '{' {
		return zero, errors.New("payload must be a JSON object")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()

	var out T
	if err := dec.Decode(&out); err != nil {
		return zero, fmt.Errorf("decode payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return zero, errors.New("payload must contain a single JSON object")
	}
	return out, nil
}

func (p ServerInspectPayload) validate() error {
	if len(p.Checks) > 32 {
		return errors.New("checks must not exceed 32 entries")
	}
	for _, c := range p.Checks {
		if !inspectCheckRegexp.MatchString(c) {
			return fmt.Errorf("invalid inspect check %q", c)
		}
	}
	return nil
}

func (p ServerCreateUserPayload) validate() error {
	if err := validateLinuxUsername(p.Username); err != nil {
		return err
	}
	if p.Username == "root" {
		return errors.New("cannot create root user")
	}
	for _, key := range p.SSHPublicKeys {
		if err := validateSSHPublicKey(key); err != nil {
			return err
		}
	}
	return nil
}

func (p ServerAddSSHKeyPayload) validate() error {
	if err := validateLinuxUsername(p.Username); err != nil {
		return err
	}
	if err := validateSSHPublicKey(p.PublicKey); err != nil {
		return err
	}
	if p.Comment != "" {
		if err := validateSafeText(p.Comment, "comment", 256); err != nil {
			return err
		}
	}
	return nil
}

func (p ServerSSHPolicyPayload) validate() error {
	if err := validatePort(p.Port, "port"); err != nil {
		return err
	}
	switch p.PermitRootLogin {
	case "no", "prohibit-password":
	default:
		return fmt.Errorf("permit_root_login must be \"no\" or \"prohibit-password\", got %q", p.PermitRootLogin)
	}
	if !p.PasswordAuthentication && !p.KeyAuthVerified {
		return errors.New("cannot disable password authentication before key-based authentication is verified")
	}
	if !p.PasswordAuthentication && !p.PubkeyAuthentication {
		return errors.New("cannot disable both password and pubkey authentication")
	}
	if !p.Confirmed {
		return errors.New("confirmed must be true for ssh policy changes")
	}
	if p.PreserveUser != "" {
		if err := validateLinuxUsername(p.PreserveUser); err != nil {
			return err
		}
	}
	return nil
}

func (p FirewallApplyPayload) validate() error {
	if p.PreserveSSHPort < 0 || p.PreserveSSHPort > 65535 {
		return errors.New("preserve_ssh_port must be between 0 and 65535")
	}

	hasSSHAllowRule := false
	for i, r := range p.Rules {
		if err := r.validate(); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		if r.Direction == "in" && (r.Action == "allow" || r.Action == "limit") &&
			(r.Protocol == "tcp" || r.Protocol == "any") && r.coversPort(22) {
			hasSSHAllowRule = true
		}
		if p.PreserveSSHPort > 0 && r.Direction == "in" &&
			(r.Action == "deny" || r.Action == "reject") &&
			(r.Protocol == "tcp" || r.Protocol == "any") &&
			r.coversPort(p.PreserveSSHPort) && isGlobalSourceCIDR(r.SourceCIDR) {
			return fmt.Errorf("rules[%d]: cannot globally deny preserved ssh port %d", i, p.PreserveSSHPort)
		}
	}

	if p.PreserveSSHPort == 0 && !hasSSHAllowRule {
		return errors.New("firewall rules must preserve ssh access via preserve_ssh_port > 0 or an inbound ssh allow rule")
	}
	return nil
}

func isGlobalSourceCIDR(cidr string) bool {
	return cidr == "" || cidr == "0.0.0.0/0" || cidr == "::/0"
}

func (r FirewallRuleSpec) coversPort(target int) bool {
	if target <= 0 {
		return false
	}
	if r.PortRange != "" {
		start, end, err := parsePortRange(r.PortRange)
		if err != nil {
			return false
		}
		return target >= start && target <= end
	}
	if r.Protocol == "any" && r.Port == 0 {
		return true
	}
	return r.Port == target
}

func (r FirewallRuleSpec) validate() error {
	switch r.Direction {
	case "in", "out":
	default:
		return fmt.Errorf("invalid direction %q", r.Direction)
	}
	switch r.Action {
	case "allow", "deny", "reject", "limit":
	default:
		return fmt.Errorf("invalid action %q", r.Action)
	}
	if r.PortRange != "" {
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return fmt.Errorf("port_range requires protocol tcp or udp, got %q", r.Protocol)
		}
		start, end, err := parsePortRange(r.PortRange)
		if err != nil {
			return err
		}
		if r.Port != 0 && (start != end || r.Port != start) {
			return fmt.Errorf("port %d conflicts with port_range %q", r.Port, r.PortRange)
		}
	} else {
		switch r.Protocol {
		case "tcp", "udp":
			if err := validatePort(r.Port, "port"); err != nil {
				return err
			}
		case "any":
			if r.Port < 0 || r.Port > 65535 {
				return errors.New("port must be between 0 and 65535")
			}
		default:
			return fmt.Errorf("invalid protocol %q", r.Protocol)
		}
	}
	if r.SourceCIDR != "" {
		prefix, err := netip.ParsePrefix(r.SourceCIDR)
		if err != nil {
			return fmt.Errorf("invalid source_cidr %q: %w", r.SourceCIDR, err)
		}
		if prefix.Addr().Is6() != r.IPv6 {
			return fmt.Errorf("source_cidr %q ip family does not match ipv6=%v", r.SourceCIDR, r.IPv6)
		}
	}
	if r.Description != "" {
		if err := validateSafeText(r.Description, "description", 256); err != nil {
			return err
		}
	}
	return nil
}

func parsePortRange(pr string) (int, int, error) {
	if !portRangeRegexp.MatchString(pr) {
		return 0, 0, fmt.Errorf("invalid port_range %q", pr)
	}
	parts := strings.Split(pr, ":")
	start, err := strconv.Atoi(parts[0])
	if err != nil || start < 1 || start > 65535 {
		return 0, 0, fmt.Errorf("invalid port_range %q", pr)
	}
	if len(parts) == 1 {
		return start, start, nil
	}
	end, err := strconv.Atoi(parts[1])
	if err != nil || end < 1 || end > 65535 || start >= end {
		return 0, 0, fmt.Errorf("invalid port_range %q", pr)
	}
	return start, end, nil
}

func (p NginxConfigureSitePayload) validate() error {
	if err := validateDomain(p.Domain); err != nil {
		return err
	}
	if err := validatePort(p.UpstreamPort, "upstream_port"); err != nil {
		return err
	}
	if p.ClientMaxBodyMB < 0 || p.ClientMaxBodyMB > 10240 {
		return errors.New("client_max_body_mb must be between 0 and 10240")
	}
	return nil
}

func (p CertificateIssuePayload) validate() error {
	if err := validateDomain(p.Domain); err != nil {
		return err
	}
	return validateEmail(p.Email)
}

func (p CertificateRenewTestPayload) validate() error {
	if p.Domain != "" {
		if err := validateDomain(p.Domain); err != nil {
			return err
		}
	}
	return nil
}

func (p GoBuildPayload) validate() error {
	if err := validateIdentifier(p.BuildID, "build_id"); err != nil {
		return err
	}
	if p.RepositoryURL == "" || len(p.RepositoryURL) > 512 || hasWhitespaceOrControl(p.RepositoryURL) || containsShellMeta(p.RepositoryURL) {
		return errors.New("repository_url is invalid")
	}
	if p.Branch == "" || len(p.Branch) > 256 || hasWhitespaceOrControl(p.Branch) || containsShellMeta(p.Branch) {
		return errors.New("branch is invalid")
	}
	if !commitSHARegexp.MatchString(p.CommitSHA) {
		return errors.New("commit_sha must be a 40 or 64 character hexadecimal SHA")
	}
	switch p.BuildMode {
	case "dockerfile", "managed":
	default:
		return errors.New("build_mode must be \"dockerfile\" or \"managed\"")
	}
	if p.DockerfilePath == "" {
		p.DockerfilePath = "Dockerfile"
	}
	if len(p.DockerfilePath) > 256 || hasWhitespaceOrControl(p.DockerfilePath) || containsShellMeta(p.DockerfilePath) || strings.Contains(p.DockerfilePath, "..") {
		return errors.New("dockerfile_path is invalid")
	}
	if p.BuildContext == "" {
		p.BuildContext = "."
	}
	if len(p.BuildContext) > 256 || hasWhitespaceOrControl(p.BuildContext) || containsShellMeta(p.BuildContext) || strings.Contains(p.BuildContext, "..") {
		return errors.New("build_context is invalid")
	}
	if p.Package == "" {
		p.Package = "./..."
	}
	if len(p.Package) > 256 || hasWhitespaceOrControl(p.Package) || containsShellMeta(p.Package) ||
		(strings.Contains(p.Package, "..") && p.Package != "./...") {
		return errors.New("package is invalid")
	}
	if p.GoVersion != "" && (len(p.GoVersion) > 32 || hasWhitespaceOrControl(p.GoVersion)) {
		return errors.New("go_version is invalid")
	}
	if len(p.CGORuntimeLibs) > 32 {
		return errors.New("cgo_runtime_libraries must not exceed 32 entries")
	}
	for _, lib := range p.CGORuntimeLibs {
		if len(lib) > 128 || hasWhitespaceOrControl(lib) || containsShellMeta(lib) {
			return fmt.Errorf("invalid CGO runtime library %q", lib)
		}
	}
	if len(p.BuildArgs) > 64 {
		return errors.New("build_args must not exceed 64 entries")
	}
	for key, value := range p.BuildArgs {
		if !envKeyRegexp.MatchString(key) {
			return fmt.Errorf("invalid build argument key %q", key)
		}
		if len(value) > 1024 || hasWhitespaceOrControl(value) || strings.Contains(strings.ToLower(key), "secret") ||
			strings.Contains(strings.ToLower(key), "password") || strings.Contains(strings.ToLower(key), "token") {
			return fmt.Errorf("invalid or secret build argument %q", key)
		}
	}
	if err := validateImageRef(p.ImageName, "image_name"); err != nil {
		return err
	}
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > 3600 {
		return errors.New("timeout_seconds must be between 1 and 3600")
	}
	if p.CPULimit != "" {
		if len(p.CPULimit) > 16 || !regexp.MustCompile(`^[0-9]+([.][0-9]+)?$`).MatchString(p.CPULimit) {
			return errors.New("cpu_limit is invalid")
		}
	}
	if p.MemoryLimit != "" {
		if len(p.MemoryLimit) > 16 || !regexp.MustCompile(`^[0-9]+[kKmMgG]$`).MatchString(p.MemoryLimit) {
			return errors.New("memory_limit is invalid")
		}
	}
	return nil
}

func (p RegistryPublishPayload) validate() error {
	if err := validateIdentifier(p.BuildID, "build_id"); err != nil {
		return err
	}
	if p.Registry == "" || len(p.Registry) > 255 || hasWhitespaceOrControl(p.Registry) || containsShellMeta(p.Registry) {
		return errors.New("registry is invalid")
	}
	if p.RegistryUser == "" || len(p.RegistryUser) > 128 || hasWhitespaceOrControl(p.RegistryUser) {
		return errors.New("registry_user is invalid")
	}
	if p.RegistryToken == "" || len(p.RegistryToken) > 4096 || hasWhitespaceOrControl(p.RegistryToken) {
		return errors.New("registry_token is invalid")
	}
	if err := validateImageRef(p.ImageRef, "image_ref"); err != nil {
		return err
	}
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > 3600 {
		return errors.New("timeout_seconds must be between 1 and 3600")
	}
	return nil
}

func (p ApplicationDeployPayload) validate() error {
	if err := validateIdentifier(p.ApplicationID, "application_id"); err != nil {
		return err
	}
	if p.DeploymentID != "" {
		if err := validateIdentifier(p.DeploymentID, "deployment_id"); err != nil {
			return err
		}
	}
	if err := validateImageRef(p.ImageRef, "image_ref"); err != nil {
		return err
	}
	if err := validatePort(p.ContainerPort, "container_port"); err != nil {
		return err
	}
	if !p.BindLoopback {
		return errors.New("bind_loopback must be true")
	}
	if p.HealthCheckPath != "" {
		if !strings.HasPrefix(p.HealthCheckPath, "/") || len(p.HealthCheckPath) > 256 {
			return errors.New("health_check_path must start with '/' and be at most 256 characters")
		}
		if hasWhitespaceOrControl(p.HealthCheckPath) || containsShellMeta(p.HealthCheckPath) || strings.Contains(p.HealthCheckPath, "..") {
			return errors.New("health_check_path contains disallowed characters")
		}
	}
	if err := validateApplicationRuntime(p.RestartPolicy, p.CPULimit, p.MemoryLimit, p.StoragePaths); err != nil {
		return err
	}
	for k, v := range p.Env {
		if !envKeyRegexp.MatchString(k) {
			return fmt.Errorf("invalid env key %q", k)
		}
		if containsControlChars(v) || containsPrivateKeyMaterial(v) {
			return fmt.Errorf("env value for %q contains disallowed control characters or private key material", k)
		}
	}
	for _, ref := range p.SecretRefs {
		if err := validateIdentifier(ref, "secret_ref"); err != nil {
			return err
		}
	}
	if p.Environment != "" && p.Environment != "staging" && p.Environment != "production" {
		return errors.New("environment must be staging or production")
	}
	if p.PreDeployBackup {
		if err := validateSafeAbsPath(p.BackupSQLitePath, "backup_sqlite_path"); err != nil {
			return err
		}
		if p.BackupDestination != "" {
			if err := validateSafeAbsPath(p.BackupDestination, "backup_destination"); err != nil {
				return err
			}
		}
	}
	if err := validateMigrationHooks(p.MigrationHooks); err != nil {
		return err
	}
	return nil
}

func (p ApplicationRollbackPayload) validate() error {
	if err := validateIdentifier(p.ApplicationID, "application_id"); err != nil {
		return err
	}
	if err := validateImageRef(p.TargetImageRef, "target_image_ref"); err != nil {
		return err
	}
	if err := validateIdentifier(p.DeploymentID, "deployment_id"); err != nil {
		return err
	}
	if err := validatePort(p.ContainerPort, "container_port"); err != nil {
		return err
	}
	if !p.BindLoopback {
		return errors.New("bind_loopback must be true")
	}
	if p.HealthCheckPath != "" && (!strings.HasPrefix(p.HealthCheckPath, "/") || len(p.HealthCheckPath) > 256 ||
		hasWhitespaceOrControl(p.HealthCheckPath) || containsShellMeta(p.HealthCheckPath) ||
		strings.Contains(p.HealthCheckPath, "..")) {
		return errors.New("health_check_path is invalid")
	}
	if err := validateApplicationRuntime(p.RestartPolicy, p.CPULimit, p.MemoryLimit, p.StoragePaths); err != nil {
		return err
	}
	for key, value := range p.Env {
		if !envKeyRegexp.MatchString(key) || len(value) > 8192 || containsControlChars(value) || containsPrivateKeyMaterial(value) {
			return fmt.Errorf("invalid environment variable %q", key)
		}
	}
	for _, ref := range p.SecretRefs {
		if err := validateIdentifier(ref, "secret_ref"); err != nil {
			return err
		}
	}
	if p.Environment != "" && p.Environment != "staging" && p.Environment != "production" {
		return errors.New("environment must be staging or production")
	}
	return nil
}

func validateMigrationHooks(hooks []MigrationHook) error {
	if len(hooks) > 16 {
		return errors.New("migration_hooks must not exceed 16 entries")
	}
	for i, hook := range hooks {
		if err := validateIdentifier(hook.Name, fmt.Sprintf("migration_hooks[%d].name", i)); err != nil {
			return err
		}
		cmd := strings.TrimSpace(hook.Command)
		if cmd == "" || len(cmd) > 256 || hasWhitespaceOrControl(cmd) || containsShellMeta(cmd) || strings.Contains(cmd, "..") {
			return fmt.Errorf("migration_hooks[%d].command is invalid", i)
		}
		base := cmd
		if idx := strings.LastIndex(cmd, "/"); idx >= 0 {
			base = cmd[idx+1:]
		}
		switch strings.ToLower(base) {
		case "", "sh", "bash", "dash", "zsh", "ash", "ksh":
			return fmt.Errorf("migration_hooks[%d].command must not invoke a shell", i)
		}
		if len(hook.Args) > 32 {
			return fmt.Errorf("migration_hooks[%d].args must not exceed 32 entries", i)
		}
		for _, arg := range hook.Args {
			if len(arg) > 512 || containsControlChars(arg) {
				return fmt.Errorf("migration_hooks[%d].args contains invalid argument", i)
			}
		}
		if hook.TimeoutSeconds < 0 || hook.TimeoutSeconds > 900 {
			return fmt.Errorf("migration_hooks[%d].timeout_seconds must be between 0 and 900", i)
		}
	}
	return nil
}

func validateApplicationRuntime(restartPolicy, cpuLimit, memoryLimit string, storagePaths []string) error {
	if restartPolicy != "" {
		switch restartPolicy {
		case "no", "on-failure", "always", "unless-stopped":
		default:
			return errors.New("restart_policy is invalid")
		}
	}
	if cpuLimit != "" && (len(cpuLimit) > 16 ||
		!regexp.MustCompile(`^[0-9]+([.][0-9]+)?$`).MatchString(cpuLimit)) {
		return errors.New("cpu_limit is invalid")
	}
	if memoryLimit != "" && (len(memoryLimit) > 16 ||
		!regexp.MustCompile(`^[0-9]+[kKmMgG]$`).MatchString(memoryLimit)) {
		return errors.New("memory_limit is invalid")
	}
	if len(storagePaths) > 32 {
		return errors.New("storage_paths must not exceed 32 entries")
	}
	for _, storagePath := range storagePaths {
		if err := validateSafeAbsPath(storagePath, "storage_path"); err != nil {
			return err
		}
		for _, systemPath := range []string{"/proc", "/sys", "/dev"} {
			if storagePath == systemPath || strings.HasPrefix(storagePath, systemPath+"/") {
				return fmt.Errorf("storage_path %q is within a protected system directory", storagePath)
			}
		}
	}
	return nil
}

func (p BackupCreatePayload) validate() error {
	if err := validateIdentifier(p.ApplicationID, "application_id"); err != nil {
		return err
	}
	if err := validateSafeAbsPath(p.SQLitePath, "sqlite_path"); err != nil {
		return err
	}
	return validateSafeDestination(p.Destination)
}

func (p BackupRestorePayload) validate() error {
	if err := validateIdentifier(p.BackupID, "backup_id"); err != nil {
		return err
	}
	if err := validateIdentifier(p.ApplicationID, "application_id"); err != nil {
		return err
	}
	if err := validateSafeAbsPath(p.SQLitePath, "sqlite_path"); err != nil {
		return err
	}
	if err := validateSafeDestination(p.BackupPath); err != nil {
		return err
	}
	if !p.Confirmed {
		return errors.New("confirmed must be true for backup restore")
	}
	return nil
}

func validateLinuxUsername(username string) error {
	if !linuxUsernameRegexp.MatchString(username) {
		return fmt.Errorf("invalid linux username %q", username)
	}
	return nil
}

func validateSSHPublicKey(key string) error {
	if key == "" {
		return errors.New("ssh public key must not be empty")
	}
	if containsPrivateKeyMaterial(key) {
		return errors.New("ssh public key must not contain private key material")
	}
	if containsControlChars(key) || containsShellMeta(key) {
		return errors.New("ssh public key contains disallowed characters")
	}
	fields := strings.Fields(key)
	if len(fields) < 2 {
		return errors.New("ssh public key must include key type and base64 payload")
	}
	if _, ok := allowedSSHKeyTypes[fields[0]]; !ok {
		return fmt.Errorf("unsupported ssh public key type %q", fields[0])
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(decoded) == 0 {
		return errors.New("ssh public key contains invalid base64 data")
	}
	return nil
}

func validateSafeText(val, field string, maxLen int) error {
	if len(val) > maxLen {
		return fmt.Errorf("%s exceeds maximum length %d", field, maxLen)
	}
	if containsPrivateKeyMaterial(val) {
		return fmt.Errorf("%s must not contain private key material", field)
	}
	if containsControlChars(val) || containsShellMeta(val) {
		return fmt.Errorf("%s contains disallowed characters", field)
	}
	return nil
}

func validateIdentifier(val, field string) error {
	if !identifierRegexp.MatchString(val) || containsPrivateKeyMaterial(val) {
		return fmt.Errorf("invalid %s %q", field, val)
	}
	return nil
}

func validatePort(port int, field string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s must be between 1 and 65535", field)
	}
	return nil
}

func validateDomain(domain string) error {
	if domain == "" || len(domain) > 253 || !domainRegexp.MatchString(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	return nil
}

func validateEmail(email string) error {
	if email == "" || len(email) > 254 || hasWhitespaceOrControl(email) || containsShellMeta(email) {
		return fmt.Errorf("invalid email %q", email)
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || !strings.Contains(addr.Address, "@") {
		return fmt.Errorf("invalid email %q", email)
	}
	return nil
}

func validateImageRef(ref, field string) error {
	if ref == "" || !imageRefRegexp.MatchString(ref) || strings.Contains(ref, "..") || containsPrivateKeyMaterial(ref) {
		return fmt.Errorf("invalid %s %q", field, ref)
	}
	return nil
}

func validateSafeAbsPath(p, field string) error {
	if p == "" || len(p) > 1024 || !strings.HasPrefix(p, "/") || p == "/" {
		return fmt.Errorf("%s must be a non-root absolute path", field)
	}
	if hasWhitespaceOrControl(p) || containsShellMeta(p) || containsPrivateKeyMaterial(p) {
		return fmt.Errorf("%s contains disallowed characters", field)
	}
	if hasDotDotSegment(p) {
		return fmt.Errorf("%s must not contain path traversal segments", field)
	}
	return nil
}

func validateSafeDestination(dest string) error {
	if dest == "" || len(dest) > 1024 || strings.HasPrefix(dest, "-") {
		return errors.New("destination is invalid")
	}
	if hasWhitespaceOrControl(dest) || containsShellMeta(dest) || containsPrivateKeyMaterial(dest) {
		return errors.New("destination contains disallowed characters")
	}
	if hasDotDotSegment(dest) {
		return errors.New("destination must not contain path traversal segments")
	}
	return nil
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func hasWhitespaceOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func containsShellMeta(s string) bool {
	return strings.ContainsAny(s, ";|&$`><()\\")
}

func containsPrivateKeyMaterial(s string) bool {
	upper := strings.ToUpper(s)
	return strings.Contains(upper, "PRIVATE KEY") || strings.Contains(upper, "-----BEGIN ")
}
