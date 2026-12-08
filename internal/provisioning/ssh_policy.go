package provisioning

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	ErrSSHLockoutRisk = errors.New("ssh policy change would risk server lockout")
	ErrLastSSHKey     = errors.New("cannot remove the last administrator ssh key without a verified recovery path")

	linuxUsernameRegexp = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

var allowedOpenSSHKeyTypes = map[string]struct{}{
	"ssh-ed25519":                        {},
	"ssh-rsa":                            {},
	"ecdsa-sha2-nistp256":                {},
	"ecdsa-sha2-nistp384":                {},
	"ecdsa-sha2-nistp521":                {},
	"sk-ssh-ed25519@openssh.com":         {},
	"sk-ecdsa-sha2-nistp256@openssh.com": {},
}

// SSHPolicyDiff describes a single configuration field transition in an SSH policy preview.
type SSHPolicyDiff struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// SSHPolicyPreview models the before/after diff, lockout checks, drop-in config, and recovery guidance.
type SSHPolicyPreview struct {
	Current          contracts.SSHPolicyState         `json:"current"`
	Proposed         contracts.ServerSSHPolicyPayload `json:"proposed"`
	Diffs            []SSHPolicyDiff                  `json:"diffs"`
	Warnings         []string                         `json:"warnings"`
	BlockedRisk      bool                             `json:"blocked_risk"`
	BlockReason      string                           `json:"block_reason,omitempty"`
	RenderedConfig   string                           `json:"rendered_config"`
	RecoveryGuidance string                           `json:"recovery_guidance"`
}

// ValidateSSHPublicKey validates an OpenSSH public key, rejects private key material,
// and computes its SHA-256 fingerprint (SHA256:...).
func ValidateSSHPublicKey(pubKey string) (string, error) {
	trimmed := strings.TrimSpace(pubKey)
	if trimmed == "" {
		return "", errors.New("ssh public key must not be empty")
	}
	upper := strings.ToUpper(trimmed)
	if strings.Contains(upper, "PRIVATE KEY") || strings.Contains(upper, "-----BEGIN ") {
		return "", errors.New("ssh public key must not contain private key material")
	}
	if strings.ContainsAny(trimmed, "\r\n;|&$`><()\\") {
		return "", errors.New("ssh public key contains disallowed control or shell characters")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", errors.New("ssh public key contains control characters")
		}
	}

	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return "", errors.New("ssh public key must include key type and base64 payload")
	}
	keyType := fields[0]
	if _, ok := allowedOpenSSHKeyTypes[keyType]; !ok {
		return "", fmt.Errorf("unsupported ssh public key type %q", keyType)
	}

	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(decoded) == 0 {
		return "", errors.New("ssh public key contains invalid base64 payload")
	}

	sum := sha256.Sum256(decoded)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// CanRemoveSSHKey enforces that the last working admin SSH key cannot be removed
// unless an independent verified recovery path is present.
func CanRemoveSSHKey(currentKeyCount int, hasRecoveryPath bool) error {
	if currentKeyCount <= 0 {
		return errors.New("no ssh keys are present to remove")
	}
	if currentKeyCount == 1 && !hasRecoveryPath {
		return ErrLastSSHKey
	}
	return nil
}

// PreviewSSHPolicyChange computes exact diffs, enforces lockout guards, renders the deterministic
// sshd drop-in configuration, and generates explicit operator recovery guidance.
func PreviewSSHPolicyChange(current contracts.SSHPolicyState, proposed contracts.ServerSSHPolicyPayload) (SSHPolicyPreview, error) {
	preview := SSHPolicyPreview{
		Current:  current,
		Proposed: proposed,
		Diffs:    make([]SSHPolicyDiff, 0),
		Warnings: make([]string, 0),
	}

	if err := validateSSHPolicyInputs(proposed); err != nil {
		return preview, err
	}

	rendered, err := RenderSSHDropInConfig(proposed)
	if err != nil {
		return preview, err
	}
	preview.RenderedConfig = rendered
	preview.RecoveryGuidance = buildSSHRecoveryGuidance(current, proposed)

	preview.Diffs = computeSSHPolicyDiffs(current, proposed)

	if !proposed.PasswordAuthentication && !proposed.PubkeyAuthentication {
		preview.BlockedRisk = true
		preview.BlockReason = "cannot disable both password authentication and public key authentication"
		return preview, fmt.Errorf("%w: %s", ErrSSHLockoutRisk, preview.BlockReason)
	}

	if !proposed.PasswordAuthentication {
		if !proposed.KeyAuthVerified || current.AuthorizedKeyCount <= 0 {
			preview.BlockedRisk = true
			preview.BlockReason = "cannot disable password authentication until key-based authentication is verified and at least one authorized SSH key exists"
			return preview, fmt.Errorf("%w: %s", ErrSSHLockoutRisk, preview.BlockReason)
		}
		preview.Warnings = append(preview.Warnings,
			"Password authentication will be disabled; keep your current SSH session open and verify a second key-based SSH login before disconnecting.",
		)
	}

	if current.Port > 0 && proposed.Port != current.Port {
		preview.Warnings = append(preview.Warnings,
			fmt.Sprintf("SSH port will change from %d to %d; ensure UFW and cloud firewall rules allow port %d before reloading sshd.", current.Port, proposed.Port, proposed.Port),
		)
	}

	if proposed.PermitRootLogin == "no" && strings.TrimSpace(current.ActiveSSHUser) == "root" {
		preview.Warnings = append(preview.Warnings,
			"Disabling root SSH login while the active SSH user is root; ensure a non-root sudo management user with a verified SSH key is ready.",
		)
	}

	return preview, nil
}

// RenderSSHDropInConfig renders a deterministic OpenSSH drop-in configuration file.
func RenderSSHDropInConfig(proposed contracts.ServerSSHPolicyPayload) (string, error) {
	if err := validateSSHPolicyInputs(proposed); err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("# Managed by GoDeploy (/etc/ssh/sshd_config.d/99-godeploy.conf). Do not edit manually.\n")
	fmt.Fprintf(&b, "Port %d\n", proposed.Port)
	fmt.Fprintf(&b, "PermitRootLogin %s\n", proposed.PermitRootLogin)
	fmt.Fprintf(&b, "PasswordAuthentication %s\n", sshBool(proposed.PasswordAuthentication))
	fmt.Fprintf(&b, "PubkeyAuthentication %s\n", sshBool(proposed.PubkeyAuthentication))
	b.WriteString("KbdInteractiveAuthentication no\n")
	b.WriteString("ChallengeResponseAuthentication no\n")
	b.WriteString("UsePAM yes\n")
	return b.String(), nil
}

func validateSSHPolicyInputs(proposed contracts.ServerSSHPolicyPayload) error {
	if proposed.Port < 1 || proposed.Port > 65535 {
		return fmt.Errorf("ssh port must be between 1 and 65535, got %d", proposed.Port)
	}
	switch proposed.PermitRootLogin {
	case "no", "prohibit-password":
	default:
		return fmt.Errorf("permit_root_login must be \"no\" or \"prohibit-password\", got %q", proposed.PermitRootLogin)
	}
	if proposed.PreserveUser != "" && !linuxUsernameRegexp.MatchString(proposed.PreserveUser) {
		return fmt.Errorf("invalid preserve_user %q", proposed.PreserveUser)
	}
	return nil
}

func computeSSHPolicyDiffs(current contracts.SSHPolicyState, proposed contracts.ServerSSHPolicyPayload) []SSHPolicyDiff {
	diffs := make([]SSHPolicyDiff, 0, 4)
	if current.Port != proposed.Port {
		diffs = append(diffs, SSHPolicyDiff{
			Field:  "port",
			Before: strconv.Itoa(current.Port),
			After:  strconv.Itoa(proposed.Port),
		})
	}
	if current.PermitRootLogin != proposed.PermitRootLogin {
		diffs = append(diffs, SSHPolicyDiff{
			Field:  "permit_root_login",
			Before: current.PermitRootLogin,
			After:  proposed.PermitRootLogin,
		})
	}
	if current.PasswordAuthentication != proposed.PasswordAuthentication {
		diffs = append(diffs, SSHPolicyDiff{
			Field:  "password_authentication",
			Before: sshBool(current.PasswordAuthentication),
			After:  sshBool(proposed.PasswordAuthentication),
		})
	}
	if current.PubkeyAuthentication != proposed.PubkeyAuthentication {
		diffs = append(diffs, SSHPolicyDiff{
			Field:  "pubkey_authentication",
			Before: sshBool(current.PubkeyAuthentication),
			After:  sshBool(proposed.PubkeyAuthentication),
		})
	}
	return diffs
}

func buildSSHRecoveryGuidance(current contracts.SSHPolicyState, proposed contracts.ServerSSHPolicyPayload) string {
	user := proposed.PreserveUser
	if user == "" {
		user = current.ActiveSSHUser
	}
	if user == "" {
		user = "deploy"
	}
	return fmt.Sprintf(
		"1) Keep an active SSH session open until you verify a new connection: ssh -p %d %s@<server-host>. "+
			"2) Validate sshd syntax with 'sshd -t' before reloading. "+
			"3) If locked out, open your VPS provider serial/web console, remove or revert /etc/ssh/sshd_config.d/99-godeploy.conf, run 'sshd -t && systemctl reload ssh', and verify UFW allows TCP port %d.",
		proposed.Port, user, proposed.Port,
	)
}

func sshBool(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func validateLinuxUsername(username string) error {
	if !linuxUsernameRegexp.MatchString(username) {
		return fmt.Errorf("invalid linux username %q", username)
	}
	return nil
}
