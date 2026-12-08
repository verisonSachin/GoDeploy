package contracts

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// HostPreflightReport summarizes observed Ubuntu 24.04 VPS state prior to provisioning.
type HostPreflightReport struct {
	OSDistro           string `json:"os_distro"`
	OSVersion          string `json:"os_version"`
	Arch               string `json:"arch"`
	Kernel             string `json:"kernel"`
	CPUCores           int    `json:"cpu_cores"`
	MemoryBytes        int64  `json:"memory_bytes"`
	DiskTotalBytes     int64  `json:"disk_total_bytes"`
	DiskFreeBytes      int64  `json:"disk_free_bytes"`
	DockerInstalled    bool   `json:"docker_installed"`
	UFWInstalled       bool   `json:"ufw_installed"`
	NginxInstalled     bool   `json:"nginx_installed"`
	CertbotInstalled   bool   `json:"certbot_installed"`
	ActiveSSHPort      int    `json:"active_ssh_port"`
	ActiveSSHUser      string `json:"active_ssh_user"`
	HostKeyFingerprint string `json:"host_key_fingerprint"`
}

// ProvisioningPlanStep describes a single previewed step in an agent bootstrap plan.
type ProvisioningPlanStep struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	RequiresRoot bool   `json:"requires_root"`
	Reversible   bool   `json:"reversible"`
}

// ProvisioningPlan previews the exact actions, privilege scope, and revocation steps for server bootstrap.
type ProvisioningPlan struct {
	ServerID              string                 `json:"server_id"`
	GeneratedAt           time.Time              `json:"generated_at"`
	Supported             bool                   `json:"supported"`
	UnsupportedReason     string                 `json:"unsupported_reason,omitempty"`
	Steps                 []ProvisioningPlanStep `json:"steps"`
	PrivilegeRequirements []string               `json:"privilege_requirements"`
	RevocationGuidance    string                 `json:"revocation_guidance"`
	RequiresApproval      bool                   `json:"requires_approval"`
}

// SignedOperationEnvelope wraps an OperationEnvelope with a control-plane Ed25519 signature.
type SignedOperationEnvelope struct {
	Envelope  OperationEnvelope `json:"envelope"`
	KeyID     string            `json:"key_id"`
	Signature string            `json:"signature"`
}

type canonicalEnvelope struct {
	OperationID    string          `json:"operation_id"`
	ServerID       string          `json:"server_id"`
	Type           OperationType   `json:"type"`
	IdempotencyKey string          `json:"idempotency_key"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	IssuedAt       string          `json:"issued_at"`
	ExpiresAt      string          `json:"expires_at"`
	Payload        json.RawMessage `json:"payload"`
}

// CanonicalEnvelopeBytes produces deterministic JSON bytes for signing and verifying an OperationEnvelope.
func CanonicalEnvelopeBytes(env OperationEnvelope) ([]byte, error) {
	canonicalPayload, err := canonicalizeJSONPayload(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("canonicalize payload: %w", err)
	}

	c := canonicalEnvelope{
		OperationID:    env.OperationID,
		ServerID:       env.ServerID,
		Type:           env.Type,
		IdempotencyKey: env.IdempotencyKey,
		TimeoutSeconds: env.TimeoutSeconds,
		IssuedAt:       env.IssuedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:      env.ExpiresAt.UTC().Format(time.RFC3339Nano),
		Payload:        canonicalPayload,
	}
	return json.Marshal(c)
}

func canonicalizeJSONPayload(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("null"), nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("trailing JSON data in payload")
	}

	out, err := json.Marshal(parsed)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// SignOperationEnvelope signs the canonical representation of env using the control plane's Ed25519 key.
func SignOperationEnvelope(env OperationEnvelope, keyID string, priv ed25519.PrivateKey) (SignedOperationEnvelope, error) {
	if keyID == "" {
		return SignedOperationEnvelope{}, errors.New("key_id is required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return SignedOperationEnvelope{}, fmt.Errorf("invalid ed25519 private key size %d", len(priv))
	}

	canonical, err := CanonicalEnvelopeBytes(env)
	if err != nil {
		return SignedOperationEnvelope{}, err
	}

	sig := ed25519.Sign(priv, canonical)
	return SignedOperationEnvelope{
		Envelope:  env,
		KeyID:     keyID,
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyOperationEnvelope verifies both the Ed25519 signature and the envelope's validity invariants at now.
func VerifyOperationEnvelope(signed SignedOperationEnvelope, pub ed25519.PublicKey, now time.Time) error {
	if signed.KeyID == "" {
		return errors.New("key_id is required")
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key size %d", len(pub))
	}
	if signed.Signature == "" {
		return errors.New("signature is required")
	}

	sig, err := base64.StdEncoding.DecodeString(signed.Signature)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid ed25519 signature size %d", len(sig))
	}

	canonical, err := CanonicalEnvelopeBytes(signed.Envelope)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canonical, sig) {
		return errors.New("invalid operation envelope signature")
	}

	return signed.Envelope.Validate(now)
}

// AgentEnrollRequest is sent by a server agent exchanging a one-time enrollment token for an identity certificate.
type AgentEnrollRequest struct {
	ServerID        string `json:"server_id"`
	EnrollmentToken string `json:"enrollment_token"`
	PublicKeyPEM    string `json:"public_key_pem"`
	AgentVersion    string `json:"agent_version"`
}

// AgentEnrollResponse returns the issued agent identity credentials and control-plane signing public key.
type AgentEnrollResponse struct {
	ServerID                        string `json:"server_id"`
	AgentID                         string `json:"agent_id"`
	CertPEM                         string `json:"cert_pem"`
	CACertPEM                       string `json:"ca_cert_pem"`
	ControlPlaneSigningPubKeyBase64 string `json:"control_plane_signing_pub_key_base64"`
	SigningKeyID                    string `json:"signing_key_id"`
	HeartbeatIntervalSeconds        int    `json:"heartbeat_interval_seconds"`
}

// AgentHeartbeatRequest reports host health, resource telemetry, and last applied operation state.
type AgentHeartbeatRequest struct {
	ServerID               string    `json:"server_id"`
	AgentVersion           string    `json:"agent_version"`
	OSDistro               string    `json:"os_distro"`
	OSVersion              string    `json:"os_version"`
	Arch                   string    `json:"arch"`
	CPUCores               int       `json:"cpu_cores"`
	MemoryBytes            int64     `json:"memory_bytes"`
	DiskTotalBytes         int64     `json:"disk_total_bytes"`
	DiskFreeBytes          int64     `json:"disk_free_bytes"`
	DockerStatus           string    `json:"docker_status"`
	FirewallStatus         string    `json:"firewall_status"`
	UptimeSeconds          int64     `json:"uptime_seconds"`
	LastAppliedOperationID string    `json:"last_applied_operation_id,omitempty"`
	LastAppliedAt          time.Time `json:"last_applied_at,omitzero"`
}

// AgentHeartbeatResponse conveys control-plane liveness acknowledgment and upgrade metadata.
type AgentHeartbeatResponse struct {
	Status              string    `json:"status"`
	DesiredAgentVersion string    `json:"desired_agent_version"`
	UpgradeAvailable    bool      `json:"upgrade_available"`
	ServerTime          time.Time `json:"server_time"`
}

// AgentPollRequest polls the control plane for the next signed operation assigned to ServerID.
type AgentPollRequest struct {
	ServerID       string `json:"server_id"`
	MaxWaitSeconds int    `json:"max_wait_seconds"`
}

// AgentPollResponse delivers an optional signed operation envelope to the polling agent.
type AgentPollResponse struct {
	Operation *SignedOperationEnvelope `json:"operation,omitempty"`
}

// AgentResultRequest reports an operation's terminal outcome alongside buffered log chunks and progress events.
type AgentResultRequest struct {
	Result OperationResult          `json:"result"`
	Logs   []OperationLogChunk      `json:"logs,omitempty"`
	Events []OperationProgressEvent `json:"events,omitempty"`
}
