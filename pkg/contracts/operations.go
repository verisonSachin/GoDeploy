package contracts

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// OperationType enumerates the strictly allowlisted typed operations accepted by the server agent.
type OperationType string

const (
	OpServerInspect        OperationType = "server.inspect"
	OpServerInstallDocker  OperationType = "server.install_docker"
	OpServerCreateUser     OperationType = "server.create_user"
	OpServerAddSSHKey      OperationType = "server.add_ssh_key"
	OpServerSSHPolicy      OperationType = "server.ssh_policy"
	OpFirewallApply        OperationType = "firewall.apply"
	OpNginxInstall         OperationType = "nginx.install"
	OpNginxConfigureSite   OperationType = "nginx.configure_site"
	OpCertificateIssue     OperationType = "certificate.issue"
	OpCertificateRenewTest OperationType = "certificate.renew_test"
	OpGoBuild              OperationType = "go.build"
	OpRegistryPublish      OperationType = "registry.publish"
	OpApplicationDeploy    OperationType = "application.deploy"
	OpApplicationRollback  OperationType = "application.rollback"
	OpBackupCreate         OperationType = "backup.create"
	OpBackupRestore        OperationType = "backup.restore"
)

var allowlistedOperations = map[OperationType]struct{}{
	OpServerInspect:        {},
	OpServerInstallDocker:  {},
	OpServerCreateUser:     {},
	OpServerAddSSHKey:      {},
	OpServerSSHPolicy:      {},
	OpFirewallApply:        {},
	OpNginxInstall:         {},
	OpNginxConfigureSite:   {},
	OpCertificateIssue:     {},
	OpCertificateRenewTest: {},
	OpGoBuild:              {},
	OpRegistryPublish:      {},
	OpApplicationDeploy:    {},
	OpApplicationRollback:  {},
	OpBackupCreate:         {},
	OpBackupRestore:        {},
}

// IsAllowlisted reports whether op is an approved typed operation.
func (op OperationType) IsAllowlisted() bool {
	_, ok := allowlistedOperations[op]
	return ok
}

// OperationEnvelope is the signed, expiring command envelope sent from the control plane to an agent.
type OperationEnvelope struct {
	OperationID    string          `json:"operation_id"`
	ServerID       string          `json:"server_id"`
	Type           OperationType   `json:"type"`
	IdempotencyKey string          `json:"idempotency_key"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	IssuedAt       time.Time       `json:"issued_at"`
	ExpiresAt      time.Time       `json:"expires_at"`
	Payload        json.RawMessage `json:"payload"`
}

// Validate checks envelope invariants and rejects unallowlisted or expired operations.
func (e OperationEnvelope) Validate(now time.Time) error {
	if e.OperationID == "" {
		return errors.New("operation_id is required")
	}
	if e.ServerID == "" {
		return errors.New("server_id is required")
	}
	if !e.Type.IsAllowlisted() {
		return fmt.Errorf("operation type %q is not allowlisted", e.Type)
	}
	if e.IdempotencyKey == "" {
		return errors.New("idempotency_key is required")
	}
	if e.TimeoutSeconds <= 0 || e.TimeoutSeconds > 3600 {
		return errors.New("timeout_seconds must be between 1 and 3600")
	}
	if e.IssuedAt.IsZero() || e.ExpiresAt.IsZero() || !e.ExpiresAt.After(e.IssuedAt) {
		return errors.New("expires_at must be after issued_at")
	}
	if !now.Before(e.ExpiresAt) {
		return errors.New("operation envelope has expired")
	}
	if len(e.Payload) > 0 && !json.Valid(e.Payload) {
		return errors.New("payload must be valid JSON")
	}
	return nil
}

// OperationResult captures the structured execution outcome reported by an agent.
type OperationResult struct {
	OperationID    string    `json:"operation_id"`
	IdempotencyKey string    `json:"idempotency_key"`
	State          JobState  `json:"state"`
	ExitCode       int       `json:"exit_code"`
	Summary        string    `json:"summary"`
	ErrorCode      string    `json:"error_code,omitempty"`
	ErrorMessage   string    `json:"error_message,omitempty"`
	StartedAt      time.Time `json:"started_at"`
	CompletedAt    time.Time `json:"completed_at"`
}
