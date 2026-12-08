package servers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// BootstrapCredentialType identifies the supported SSH bootstrap authentication mechanisms.
type BootstrapCredentialType string

const (
	BootstrapCredEphemeralSSHKey BootstrapCredentialType = "ephemeral_ssh_key"
	BootstrapCredDedicatedSSHKey BootstrapCredentialType = "dedicated_ssh_key"
)

var (
	sshUsernameRegexp = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	hostnameRegexp    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

var validPrivateKeyPEMTypes = map[string]struct{}{
	"OPENSSH PRIVATE KEY":   {},
	"RSA PRIVATE KEY":       {},
	"EC PRIVATE KEY":        {},
	"PRIVATE KEY":           {},
	"ENCRYPTED PRIVATE KEY": {},
}

// BootstrapCredential holds short-lived SSH credentials used solely during preflight and agent install.
// Secret fields carry json:"-" and are redacted in String/GoString to prevent persistence or logging.
type BootstrapCredential struct {
	Type          BootstrapCredentialType `json:"type"`
	SSHUser       string                  `json:"ssh_user"`
	PrivateKeyPEM string                  `json:"-"`
	Passphrase    string                  `json:"-"`
}

// String prevents accidental secret disclosure when formatting BootstrapCredential.
func (c BootstrapCredential) String() string {
	return fmt.Sprintf("BootstrapCredential{Type:%q, SSHUser:%q, PrivateKeyPEM:[REDACTED]}", c.Type, c.SSHUser)
}

// GoString prevents accidental secret disclosure with %#v formatting.
func (c BootstrapCredential) GoString() string {
	return c.String()
}

// RedactedSummary returns a safe metadata map for audit events without secret material.
func (c BootstrapCredential) RedactedSummary() map[string]any {
	return map[string]any{
		"credential_type": string(c.Type),
		"ssh_user":        c.SSHUser,
		"has_passphrase":  c.Passphrase != "",
	}
}

// Validate checks credential type, SSH username, and PEM private key structure.
func (c BootstrapCredential) Validate() error {
	switch c.Type {
	case BootstrapCredEphemeralSSHKey, BootstrapCredDedicatedSSHKey:
	default:
		return fmt.Errorf("unsupported bootstrap credential type %q", c.Type)
	}

	user := strings.TrimSpace(c.SSHUser)
	if !sshUsernameRegexp.MatchString(user) {
		return fmt.Errorf("invalid ssh_user %q", c.SSHUser)
	}

	trimmedKey := strings.TrimSpace(c.PrivateKeyPEM)
	if trimmedKey == "" {
		return errors.New("private_key_pem is required")
	}

	block, rest := pem.Decode([]byte(trimmedKey))
	if block == nil || len(block.Bytes) == 0 {
		return errors.New("malformed private_key_pem: invalid PEM encoding")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return errors.New("malformed private_key_pem: unexpected trailing data")
	}
	if _, ok := validPrivateKeyPEMTypes[block.Type]; !ok {
		return fmt.Errorf("unsupported private_key_pem block type %q", block.Type)
	}
	return nil
}

// ValidateHostKeyFingerprint requires an explicit SHA256:<base64> host key fingerprint.
// Empty, wildcard, or disabled host-key verification values are always rejected.
func ValidateHostKeyFingerprint(fp string) error {
	trimmed := strings.TrimSpace(fp)
	if trimmed == "" {
		return errors.New("expected host key fingerprint is required")
	}
	if strings.ContainsAny(trimmed, " \t\r\n*") {
		return errors.New("invalid host key fingerprint format")
	}
	if !strings.HasPrefix(trimmed, "SHA256:") {
		return errors.New("host key fingerprint must use SHA256:<base64> format")
	}
	encoded := strings.TrimPrefix(trimmed, "SHA256:")
	if encoded == "" {
		return errors.New("host key fingerprint missing digest")
	}

	decoded, err := decodeFingerprintBase64(encoded)
	if err != nil {
		return fmt.Errorf("invalid host key fingerprint base64: %w", err)
	}
	if len(decoded) != sha256.Size {
		return fmt.Errorf("invalid host key fingerprint digest length %d", len(decoded))
	}
	return nil
}

func decodeFingerprintBase64(encoded string) ([]byte, error) {
	if strings.Contains(encoded, "=") {
		return base64.StdEncoding.DecodeString(encoded)
	}
	return base64.RawStdEncoding.DecodeString(encoded)
}

func normalizeSHA256Fingerprint(fp string) (string, error) {
	if err := ValidateHostKeyFingerprint(fp); err != nil {
		return "", err
	}
	encoded := strings.TrimPrefix(strings.TrimSpace(fp), "SHA256:")
	decoded, err := decodeFingerprintBase64(encoded)
	if err != nil {
		return "", err
	}
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(decoded), nil
}

// AgentInstallConfig holds the non-persistent bootstrap settings delivered to the installer over SSH stdin.
type AgentInstallConfig struct {
	ServerID                 string `json:"server_id"`
	ControlPlaneURL          string `json:"control_plane_url"`
	EnrollmentToken          string `json:"-"`
	CACertPEM                string `json:"ca_cert_pem"`
	SigningKeyID             string `json:"signing_key_id"`
	SigningPubKeyBase64      string `json:"signing_pub_key_base64"`
	AgentVersion             string `json:"agent_version"`
	AgentBinaryPath          string `json:"agent_binary_path,omitempty"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
}

// String redacts the single-use enrollment token when formatting AgentInstallConfig.
func (c AgentInstallConfig) String() string {
	return fmt.Sprintf("AgentInstallConfig{ServerID:%q, ControlPlaneURL:%q, EnrollmentToken:[REDACTED]}", c.ServerID, c.ControlPlaneURL)
}

// GoString redacts the single-use enrollment token with %#v formatting.
func (c AgentInstallConfig) GoString() string {
	return c.String()
}

// Validate ensures all required agent bootstrap configuration fields are present.
func (c AgentInstallConfig) Validate() error {
	if strings.TrimSpace(c.ServerID) == "" {
		return errors.New("server_id is required")
	}
	if strings.TrimSpace(c.ControlPlaneURL) == "" {
		return errors.New("control_plane_url is required")
	}
	if strings.TrimSpace(c.EnrollmentToken) == "" {
		return errors.New("enrollment_token is required")
	}
	if strings.TrimSpace(c.CACertPEM) == "" {
		return errors.New("ca_cert_pem is required")
	}
	if strings.TrimSpace(c.SigningKeyID) == "" || strings.TrimSpace(c.SigningPubKeyBase64) == "" {
		return errors.New("signing key metadata is required")
	}
	return nil
}

// BootstrapTransport defines the narrow, host-key-verified SSH boundary used only before agent enrollment.
type BootstrapTransport interface {
	VerifyHostKey(ctx context.Context, host string, port int, expectedFingerprint string) (knownHostsLine string, err error)
	InspectHost(ctx context.Context, host string, port int, knownHostsLine string, creds BootstrapCredential) (contracts.HostPreflightReport, error)
	InstallAgent(ctx context.Context, host string, port int, knownHostsLine string, creds BootstrapCredential, installCfg AgentInstallConfig) error
	RevokeBootstrapAccess(ctx context.Context, host string, port int, knownHostsLine string, creds BootstrapCredential) (revoked bool, guidance string, err error)
}

// CommandRunner abstracts os/exec invocation for deterministic unit testing of OpenSSHTransport.
type CommandRunner func(ctx context.Context, name string, args []string, stdin io.Reader) (stdout []byte, stderr []byte, err error)

// OpenSSHTransport implements BootstrapTransport using OpenSSH CLI binaries with strict host-key verification
// and ephemeral 0700/0600 temp files that are never persisted to the database.
type OpenSSHTransport struct {
	SSHBinary      string
	KeyscanBinary  string
	ConnectTimeout time.Duration
	RunCommand     CommandRunner
}

// NewOpenSSHTransport creates an OpenSSHTransport backed by os/exec.
func NewOpenSSHTransport() *OpenSSHTransport {
	return &OpenSSHTransport{
		SSHBinary:      "ssh",
		KeyscanBinary:  "ssh-keyscan",
		ConnectTimeout: 15 * time.Second,
		RunCommand:     execCommandRunner,
	}
}

func execCommandRunner(ctx context.Context, name string, args []string, stdin io.Reader) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func (t *OpenSSHTransport) runner() CommandRunner {
	if t.RunCommand != nil {
		return t.RunCommand
	}
	return execCommandRunner
}

func (t *OpenSSHTransport) sshBinary() string {
	if strings.TrimSpace(t.SSHBinary) != "" {
		return t.SSHBinary
	}
	return "ssh"
}

func (t *OpenSSHTransport) keyscanBinary() string {
	if strings.TrimSpace(t.KeyscanBinary) != "" {
		return t.KeyscanBinary
	}
	return "ssh-keyscan"
}

func (t *OpenSSHTransport) connectTimeoutSeconds() int {
	secs := int(t.ConnectTimeout.Seconds())
	if secs <= 0 {
		return 15
	}
	return secs
}

// VerifyHostKey scans the remote SSH host key and verifies it matches expectedFingerprint.
func (t *OpenSSHTransport) VerifyHostKey(ctx context.Context, host string, port int, expectedFingerprint string) (string, error) {
	if err := validateTargetHostPort(host, port); err != nil {
		return "", err
	}
	normalizedExpected, err := normalizeSHA256Fingerprint(expectedFingerprint)
	if err != nil {
		return "", err
	}

	args := []string{
		"-p", strconv.Itoa(port),
		"-T", strconv.Itoa(t.connectTimeoutSeconds()),
		host,
	}
	stdout, stderr, err := t.runner()(ctx, t.keyscanBinary(), args, nil)
	if err != nil {
		return "", fmt.Errorf("ssh-keyscan failed: %w (%s)", err, strings.TrimSpace(string(stderr)))
	}

	lines := strings.Split(string(stdout), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		keyBytes, err := base64.StdEncoding.DecodeString(fields[2])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(keyBytes)
		gotFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(gotFP), []byte(normalizedExpected)) == 1 {
			return line, nil
		}
	}

	return "", fmt.Errorf("ssh host key verification failed for %s:%d: expected fingerprint %s did not match any presented host key", host, port, normalizedExpected)
}

const remoteInspectScript = `set -eu
. /etc/os-release 2>/dev/null || true
printf 'os_distro=%s\n' "${ID:-}"
printf 'os_version=%s\n' "${VERSION_ID:-}"
printf 'arch=%s\n' "$(uname -m)"
printf 'kernel=%s\n' "$(uname -r)"
printf 'cpu_cores=%s\n' "$(nproc 2>/dev/null || echo 0)"
awk '/MemTotal:/ {printf "memory_bytes=%d\n", $2*1024}' /proc/meminfo 2>/dev/null || echo 'memory_bytes=0'
df -B1 / 2>/dev/null | awk 'NR==2 {printf "disk_total_bytes=%s\ndisk_free_bytes=%s\n", $2, $4}'
command -v docker >/dev/null 2>&1 && echo 'docker_installed=true' || echo 'docker_installed=false'
command -v ufw >/dev/null 2>&1 && echo 'ufw_installed=true' || echo 'ufw_installed=false'
command -v nginx >/dev/null 2>&1 && echo 'nginx_installed=true' || echo 'nginx_installed=false'
command -v certbot >/dev/null 2>&1 && echo 'certbot_installed=true' || echo 'certbot_installed=false'`

// InspectHost executes a fixed read-only host inspection over verified SSH and parses the HostPreflightReport.
func (t *OpenSSHTransport) InspectHost(ctx context.Context, host string, port int, knownHostsLine string, creds BootstrapCredential) (contracts.HostPreflightReport, error) {
	if err := validateTargetHostPort(host, port); err != nil {
		return contracts.HostPreflightReport{}, err
	}
	if err := creds.Validate(); err != nil {
		return contracts.HostPreflightReport{}, err
	}

	var report contracts.HostPreflightReport
	err := t.withTempSSHFiles(knownHostsLine, creds, func(knownHostsPath, identityPath string) error {
		args := t.sshArgs(knownHostsPath, identityPath, creds.SSHUser, host, port, remoteInspectScript)
		stdout, stderr, runErr := t.runner()(ctx, t.sshBinary(), args, nil)
		if runErr != nil {
			return fmt.Errorf("ssh host inspection failed: %w (%s)", runErr, strings.TrimSpace(string(stderr)))
		}
		parsed, parseErr := parsePreflightOutput(string(stdout))
		if parseErr != nil {
			return parseErr
		}
		parsed.ActiveSSHPort = port
		parsed.ActiveSSHUser = creds.SSHUser
		report = parsed
		return nil
	})
	if err != nil {
		return contracts.HostPreflightReport{}, err
	}
	return report, nil
}

type bootstrapInstallPayload struct {
	ServerID                 string `json:"server_id"`
	ControlPlaneURL          string `json:"control_plane_url"`
	EnrollmentToken          string `json:"enrollment_token"`
	CACertPEM                string `json:"ca_cert_pem"`
	SigningKeyID             string `json:"signing_key_id"`
	SigningPubKeyBase64      string `json:"signing_pub_key_base64"`
	AgentVersion             string `json:"agent_version"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
}

const remoteInstallCommand = `set -eu
umask 077
id -u godeploy-agent >/dev/null 2>&1 || useradd --system --home /var/lib/godeploy --shell /usr/sbin/nologin godeploy-agent
install -d -m 0750 -o root -g godeploy-agent /etc/godeploy
install -d -m 0750 -o godeploy-agent -g godeploy-agent /var/lib/godeploy
cat > /etc/godeploy/bootstrap.json
chmod 0640 /etc/godeploy/bootstrap.json
chown root:godeploy-agent /etc/godeploy/bootstrap.json
if command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/godeploy-agent.service ]; then
  systemctl daemon-reload
  systemctl enable --now godeploy-agent.service
fi`

// InstallAgent delivers the agent bootstrap configuration over SSH stdin and configures the systemd service.
func (t *OpenSSHTransport) InstallAgent(ctx context.Context, host string, port int, knownHostsLine string, creds BootstrapCredential, installCfg AgentInstallConfig) error {
	if err := validateTargetHostPort(host, port); err != nil {
		return err
	}
	if err := creds.Validate(); err != nil {
		return err
	}
	if err := installCfg.Validate(); err != nil {
		return err
	}

	payloadBytes, err := json.Marshal(bootstrapInstallPayload{
		ServerID:                 installCfg.ServerID,
		ControlPlaneURL:          installCfg.ControlPlaneURL,
		EnrollmentToken:          installCfg.EnrollmentToken,
		CACertPEM:                installCfg.CACertPEM,
		SigningKeyID:             installCfg.SigningKeyID,
		SigningPubKeyBase64:      installCfg.SigningPubKeyBase64,
		AgentVersion:             installCfg.AgentVersion,
		HeartbeatIntervalSeconds: installCfg.HeartbeatIntervalSeconds,
	})
	if err != nil {
		return fmt.Errorf("marshal bootstrap install payload: %w", err)
	}

	return t.withTempSSHFiles(knownHostsLine, creds, func(knownHostsPath, identityPath string) error {
		args := t.sshArgs(knownHostsPath, identityPath, creds.SSHUser, host, port, remoteInstallCommand)
		_, stderr, runErr := t.runner()(ctx, t.sshBinary(), args, bytes.NewReader(payloadBytes))
		if runErr != nil {
			return fmt.Errorf("ssh agent install failed: %w (%s)", runErr, strings.TrimSpace(string(stderr)))
		}
		return nil
	})
}

const remoteRevokeEphemeralScript = `set -eu
AUTH_FILE="$HOME/.ssh/authorized_keys"
if [ -f "$AUTH_FILE" ]; then
  TMP_FILE="$(mktemp)"
  grep -v "godeploy-bootstrap-ephemeral" "$AUTH_FILE" > "$TMP_FILE" || true
  chmod 0600 "$TMP_FILE"
  mv "$TMP_FILE" "$AUTH_FILE"
fi`

// RevokeBootstrapAccess removes temporary ephemeral bootstrap SSH keys or provides manual revocation guidance.
func (t *OpenSSHTransport) RevokeBootstrapAccess(ctx context.Context, host string, port int, knownHostsLine string, creds BootstrapCredential) (bool, string, error) {
	if err := validateTargetHostPort(host, port); err != nil {
		return false, "", err
	}
	if err := creds.Validate(); err != nil {
		return false, "", err
	}

	if creds.Type == BootstrapCredDedicatedSSHKey {
		guidance := fmt.Sprintf(
			"Dedicated SSH bootstrap key for user %q was left intact to prevent administrative lockout. Remove or rotate the bootstrap public key from ~%s/.ssh/authorized_keys after confirming steady-state agent heartbeats.",
			creds.SSHUser, creds.SSHUser,
		)
		return false, guidance, nil
	}

	err := t.withTempSSHFiles(knownHostsLine, creds, func(knownHostsPath, identityPath string) error {
		args := t.sshArgs(knownHostsPath, identityPath, creds.SSHUser, host, port, remoteRevokeEphemeralScript)
		_, stderr, runErr := t.runner()(ctx, t.sshBinary(), args, nil)
		if runErr != nil {
			return fmt.Errorf("revoke ephemeral bootstrap ssh key failed: %w (%s)", runErr, strings.TrimSpace(string(stderr)))
		}
		return nil
	})
	if err != nil {
		return false, "", err
	}

	return true, "Ephemeral bootstrap SSH key entry marked 'godeploy-bootstrap-ephemeral' was removed from authorized_keys.", nil
}

func (t *OpenSSHTransport) withTempSSHFiles(knownHostsLine string, creds BootstrapCredential, fn func(knownHostsPath, identityPath string) error) error {
	trimmedKnown := strings.TrimSpace(knownHostsLine)
	if trimmedKnown == "" || strings.ContainsAny(trimmedKnown, "\r\n\x00") {
		return errors.New("valid single-line known_hosts entry is required")
	}

	tmpDir, err := os.MkdirTemp("", "godeploy-ssh-*")
	if err != nil {
		return fmt.Errorf("create temp ssh directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return fmt.Errorf("chmod temp ssh directory: %w", err)
	}

	knownHostsPath := filepath.Join(tmpDir, "known_hosts")
	if err := os.WriteFile(knownHostsPath, []byte(trimmedKnown+"\n"), 0o600); err != nil {
		return fmt.Errorf("write known_hosts temp file: %w", err)
	}
	if err := os.Chmod(knownHostsPath, 0o600); err != nil {
		return fmt.Errorf("chmod known_hosts temp file: %w", err)
	}

	identityPath := filepath.Join(tmpDir, "id_bootstrap")
	keyBytes := []byte(strings.TrimSpace(creds.PrivateKeyPEM) + "\n")
	if err := os.WriteFile(identityPath, keyBytes, 0o600); err != nil {
		return fmt.Errorf("write identity temp file: %w", err)
	}
	if err := os.Chmod(identityPath, 0o600); err != nil {
		return fmt.Errorf("chmod identity temp file: %w", err)
	}

	return fn(knownHostsPath, identityPath)
}

func (t *OpenSSHTransport) sshArgs(knownHostsPath, identityPath, user, host string, port int, remoteCmd string) []string {
	return []string{
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + knownHostsPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=" + strconv.Itoa(t.connectTimeoutSeconds()),
		"-i", identityPath,
		"-p", strconv.Itoa(port),
		user + "@" + host,
		remoteCmd,
	}
}

func validateTargetHostPort(host string, port int) error {
	h := strings.TrimSpace(host)
	if h == "" || strings.HasPrefix(h, "-") || strings.ContainsAny(h, " \t\r\n\x00/@") {
		return fmt.Errorf("invalid target host %q", host)
	}
	if ip := net.ParseIP(h); ip == nil && !hostnameRegexp.MatchString(h) {
		return fmt.Errorf("invalid target host %q", host)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid ssh port %d: must be between 1 and 65535", port)
	}
	return nil
}

func parsePreflightOutput(out string) (contracts.HostPreflightReport, error) {
	var r contracts.HostPreflightReport
	lines := strings.Split(out, "\n")
	parsedFields := 0
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		parsedFields++
		switch k {
		case "os_distro":
			r.OSDistro = v
		case "os_version":
			r.OSVersion = v
		case "arch":
			r.Arch = v
		case "kernel":
			r.Kernel = v
		case "cpu_cores":
			if n, err := strconv.Atoi(v); err == nil {
				r.CPUCores = n
			}
		case "memory_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				r.MemoryBytes = n
			}
		case "disk_total_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				r.DiskTotalBytes = n
			}
		case "disk_free_bytes":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				r.DiskFreeBytes = n
			}
		case "docker_installed":
			r.DockerInstalled = v == "true"
		case "ufw_installed":
			r.UFWInstalled = v == "true"
		case "nginx_installed":
			r.NginxInstalled = v == "true"
		case "certbot_installed":
			r.CertbotInstalled = v == "true"
		}
	}
	if parsedFields == 0 {
		return contracts.HostPreflightReport{}, errors.New("preflight inspection produced no parseable host metadata")
	}
	return r, nil
}

// BuildProvisioningPlan constructs an explicit preview plan before making any server changes.
// Only Ubuntu 24.04 on amd64 (or x86_64) is marked Supported.
func BuildProvisioningPlan(serverID string, preflight contracts.HostPreflightReport) contracts.ProvisioningPlan {
	distro := strings.TrimSpace(preflight.OSDistro)
	version := strings.TrimSpace(preflight.OSVersion)
	arch := strings.ToLower(strings.TrimSpace(preflight.Arch))

	isUbuntu2404 := strings.EqualFold(distro, "ubuntu") && version == "24.04"
	isSupportedArch := arch == "amd64" || arch == "x86_64"
	supported := isUbuntu2404 && isSupportedArch

	plan := contracts.ProvisioningPlan{
		ServerID:    serverID,
		GeneratedAt: time.Now().UTC(),
		Supported:   supported,
		Steps: []contracts.ProvisioningPlanStep{
			{
				ID:           "create-agent-user",
				Title:        "Create dedicated godeploy-agent service user",
				Description:  "Create system user 'godeploy-agent' with no login shell and /etc/godeploy, /var/lib/godeploy directories.",
				RequiresRoot: true,
				Reversible:   true,
			},
			{
				ID:           "install-agent-service",
				Title:        "Install godeploy-agent binary and systemd unit",
				Description:  "Install the typed GoDeploy server agent binary, control-plane CA bundle, Ed25519 verification key, and enable godeploy-agent.service.",
				RequiresRoot: true,
				Reversible:   true,
			},
			{
				ID:           "enroll-agent-identity",
				Title:        "Enroll per-server mTLS agent identity",
				Description:  "Exchange the short-lived single-use enrollment token for a server-scoped X.509 client certificate issued by the internal CA.",
				RequiresRoot: true,
				Reversible:   true,
			},
			{
				ID:           "revoke-bootstrap-access",
				Title:        "Revoke or remove temporary SSH bootstrap access",
				Description:  "Remove ephemeral bootstrap SSH keys or output operator guidance to rotate dedicated bootstrap SSH keys once agent heartbeats are active.",
				RequiresRoot: true,
				Reversible:   false,
			},
		},
		PrivilegeRequirements: []string{
			"Root or passwordless sudo privileges to create system user 'godeploy-agent' and directories under /etc/godeploy and /var/lib/godeploy",
			"Root or sudo privileges to install and start systemd unit 'godeploy-agent.service'",
			"Permission to update ~/.ssh/authorized_keys when revoking ephemeral bootstrap credentials",
		},
		RevocationGuidance: "Once godeploy-agent reports Ready via mTLS heartbeat, remove or rotate the temporary SSH bootstrap key from authorized_keys.",
		RequiresApproval:   true,
	}

	if !supported {
		plan.UnsupportedReason = fmt.Sprintf(
			"Unsupported host OS or architecture (%s %s on %s): GoDeploy Phase 4 requires Ubuntu 24.04 LTS on amd64/x86_64. Provision an Ubuntu 24.04 amd64 VPS and re-run preflight.",
			nonEmptyOrUnknown(distro), nonEmptyOrUnknown(version), nonEmptyOrUnknown(preflight.Arch),
		)
	}
	return plan
}

func nonEmptyOrUnknown(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unknown"
	}
	return strings.TrimSpace(v)
}
