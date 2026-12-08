package servers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	ErrBootstrapApprovalRequired = errors.New("explicit approval and confirmation_id are required for bootstrap")
	ErrUnsupportedPlatform       = errors.New("server platform is unsupported for GoDeploy bootstrap")
	ErrInvalidPlanState          = errors.New("bootstrap plan is not pending approval")
	ErrAgentUnauthorized         = errors.New("agent identity is not authorized")
	ErrAgentRevoked              = errors.New("agent identity has been revoked")
	ErrInvalidEnrollmentToken    = errors.New("invalid enrollment token")
	ErrEnrollmentTokenExpired    = errors.New("enrollment token has expired")
	ErrEnrollmentTokenUsed       = errors.New("enrollment token has already been used")
)

const (
	defaultControlPlaneURL     = "https://control-plane.internal"
	defaultDesiredAgentVersion = "0.1.0"
	defaultEnrollmentTTL       = 15 * time.Minute
	defaultHeartbeatInterval   = 30 * time.Second
)

// ServiceConfig configures the control-plane server registry, preflight, bootstrap, and agent identity service.
type ServiceConfig struct {
	Store               Store
	CA                  *InternalCA
	Transport           BootstrapTransport
	AuditRecorder       *audit.Recorder
	AuditStore          audit.Store
	ControlPlaneURL     string
	DesiredAgentVersion string
	EnrollmentTTL       time.Duration
	AgentCertTTL        time.Duration
	HeartbeatInterval   time.Duration
	Now                 func() time.Time
}

// Service coordinates server registration, host-key-verified SSH preflight/bootstrap,
// single-use agent enrollment, mTLS authentication, heartbeats, and revocation.
type Service struct {
	store               Store
	ca                  *InternalCA
	transport           BootstrapTransport
	audit               *audit.Recorder
	controlPlaneURL     string
	desiredAgentVersion string
	enrollmentTTL       time.Duration
	agentCertTTL        time.Duration
	heartbeatInterval   time.Duration
	now                 func() time.Time
}

// NewService constructs a validated servers Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.CA == nil {
		return nil, errors.New("internal CA is required")
	}
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}
	recorder := cfg.AuditRecorder
	if recorder == nil && cfg.AuditStore != nil {
		recorder = audit.NewRecorder(cfg.AuditStore)
	}
	cpURL := strings.TrimSpace(cfg.ControlPlaneURL)
	if cpURL == "" {
		cpURL = defaultControlPlaneURL
	}
	desiredVer := strings.TrimSpace(cfg.DesiredAgentVersion)
	if desiredVer == "" {
		desiredVer = defaultDesiredAgentVersion
	}
	enrollTTL := cfg.EnrollmentTTL
	if enrollTTL <= 0 {
		enrollTTL = defaultEnrollmentTTL
	}
	certTTL := cfg.AgentCertTTL
	if certTTL <= 0 {
		certTTL = defaultCertTTL
	}
	hbInterval := cfg.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = defaultHeartbeatInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Service{
		store:               store,
		ca:                  cfg.CA,
		transport:           cfg.Transport,
		audit:               recorder,
		controlPlaneURL:     cpURL,
		desiredAgentVersion: desiredVer,
		enrollmentTTL:       enrollTTL,
		agentCertTTL:        certTTL,
		heartbeatInterval:   hbInterval,
		now:                 nowFn,
	}, nil
}

// CA returns the control-plane InternalCA used for agent mTLS certificates and envelope signing.
func (s *Service) CA() *InternalCA {
	return s.ca
}

// GetServer retrieves a registered server scoped to orgID.
func (s *Service) GetServer(ctx context.Context, orgID, serverID string) (Server, error) {
	return s.store.GetServer(ctx, orgID, serverID)
}

// ListServers lists all registered servers for orgID.
func (s *Service) ListServers(ctx context.Context, orgID string) ([]Server, error) {
	return s.store.ListServers(ctx, orgID)
}

// RegisterServer validates target metadata and registers a new VPS in Pending state.
func (s *Service) RegisterServer(
	ctx context.Context,
	orgID, projectID, name, host string,
	sshPort int,
	sshUser, expectedFingerprint string,
	actor auth.Actor,
) (Server, error) {
	if err := auth.Authorize(actor, auth.PermServerManage, auth.Scope{OrganizationID: orgID}); err != nil {
		return Server{}, err
	}

	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" || len(trimmedName) > 128 {
		return Server{}, errors.New("server name must be between 1 and 128 characters")
	}
	if sshPort == 0 {
		sshPort = 22
	}
	trimmedHost := strings.TrimSpace(host)
	if err := validateTargetHostPort(trimmedHost, sshPort); err != nil {
		return Server{}, err
	}

	user := strings.TrimSpace(sshUser)
	if user == "" {
		user = "root"
	}
	if !sshUsernameRegexp.MatchString(user) {
		return Server{}, fmt.Errorf("invalid ssh_user %q", sshUser)
	}

	normalizedFP, err := normalizeSHA256Fingerprint(expectedFingerprint)
	if err != nil {
		return Server{}, err
	}

	now := s.now().UTC()
	srv, err := s.store.CreateServer(ctx, Server{
		ID:                  newUUID(),
		OrganizationID:      orgID,
		ProjectID:           strings.TrimSpace(projectID),
		Name:                trimmedName,
		Host:                trimmedHost,
		SSHPort:             sshPort,
		SSHUser:             user,
		HostKeyFingerprint:  normalizedFP,
		State:               contracts.ServerStatePending,
		DesiredAgentVersion: s.desiredAgentVersion,
		CreatedAt:           now,
		UpdatedAt:           now,
	})
	if err != nil {
		return Server{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       srv.ID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.registered",
		ResourceType:   "server",
		ResourceID:     srv.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"name":                 srv.Name,
			"host":                 srv.Host,
			"ssh_port":             srv.SSHPort,
			"ssh_user":             srv.SSHUser,
			"host_key_fingerprint": srv.HostKeyFingerprint,
		},
	})
	return srv, nil
}

// RunPreflight verifies the server's SSH host key, inspects OS/hardware state, and stores a provisioning plan.
func (s *Service) RunPreflight(
	ctx context.Context,
	orgID, serverID string,
	creds BootstrapCredential,
	actor auth.Actor,
) (BootstrapPlanRecord, error) {
	if err := auth.Authorize(actor, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}); err != nil {
		return BootstrapPlanRecord{}, err
	}
	if err := creds.Validate(); err != nil {
		return BootstrapPlanRecord{}, err
	}
	if s.transport == nil {
		return BootstrapPlanRecord{}, errors.New("bootstrap transport is not configured")
	}

	srv, err := s.store.GetServer(ctx, orgID, serverID)
	if err != nil {
		return BootstrapPlanRecord{}, err
	}
	if srv.State == contracts.ServerStateRemoving {
		return BootstrapPlanRecord{}, errors.New("cannot run preflight on a server being removed")
	}
	if err := ValidateHostKeyFingerprint(srv.HostKeyFingerprint); err != nil {
		return BootstrapPlanRecord{}, err
	}

	knownHostsLine, err := s.transport.VerifyHostKey(ctx, srv.Host, srv.SSHPort, srv.HostKeyFingerprint)
	if err != nil {
		params := creds.RedactedSummary()
		params["host"] = srv.Host
		params["ssh_port"] = srv.SSHPort
		params["expected_fingerprint"] = srv.HostKeyFingerprint
		s.recordAudit(ctx, audit.Event{
			OrganizationID: orgID,
			ProjectID:      srv.ProjectID,
			ServerID:       srv.ID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "server.preflight",
			ResourceType:   "server",
			ResourceID:     srv.ID,
			Outcome:        audit.OutcomeFailed,
			ErrorCode:      "host_key_verification_failed",
			RedactedParams: params,
		})
		return BootstrapPlanRecord{}, err
	}

	now := s.now().UTC()
	srv.State = contracts.ServerStateConnecting
	srv.KnownHostsLine = knownHostsLine
	srv.UpdatedAt = now
	if err := s.store.UpdateServer(ctx, srv); err != nil {
		return BootstrapPlanRecord{}, err
	}

	report, err := s.transport.InspectHost(ctx, srv.Host, srv.SSHPort, knownHostsLine, creds)
	if err != nil {
		srv.State = contracts.ServerStateError
		srv.UpdatedAt = s.now().UTC()
		_ = s.store.UpdateServer(ctx, srv)

		params := creds.RedactedSummary()
		params["host"] = srv.Host
		params["ssh_port"] = srv.SSHPort
		s.recordAudit(ctx, audit.Event{
			OrganizationID: orgID,
			ProjectID:      srv.ProjectID,
			ServerID:       srv.ID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "server.preflight",
			ResourceType:   "server",
			ResourceID:     srv.ID,
			Outcome:        audit.OutcomeFailed,
			ErrorCode:      "host_inspection_failed",
			RedactedParams: params,
		})
		return BootstrapPlanRecord{}, err
	}

	if report.HostKeyFingerprint == "" {
		report.HostKeyFingerprint = srv.HostKeyFingerprint
	}
	if report.ActiveSSHPort == 0 {
		report.ActiveSSHPort = srv.SSHPort
	}
	if report.ActiveSSHUser == "" {
		report.ActiveSSHUser = creds.SSHUser
	}

	plan := BuildProvisioningPlan(srv.ID, report)
	plan.GeneratedAt = s.now().UTC()

	srv.OSDistro = report.OSDistro
	srv.OSVersion = report.OSVersion
	srv.Arch = report.Arch
	srv.CPUCores = report.CPUCores
	srv.MemoryBytes = report.MemoryBytes
	srv.DiskTotalBytes = report.DiskTotalBytes
	srv.DiskFreeBytes = report.DiskFreeBytes
	srv.UpdatedAt = s.now().UTC()
	if err := s.store.UpdateServer(ctx, srv); err != nil {
		return BootstrapPlanRecord{}, err
	}

	rec, err := s.store.CreateBootstrapPlan(ctx, BootstrapPlanRecord{
		ID:             newUUID(),
		ServerID:       srv.ID,
		OrganizationID: orgID,
		Preflight:      report,
		Plan:           plan,
		Status:         PlanStatusPendingApproval,
		CreatedAt:      s.now().UTC(),
	})
	if err != nil {
		return BootstrapPlanRecord{}, err
	}

	params := creds.RedactedSummary()
	params["plan_id"] = rec.ID
	params["os_distro"] = report.OSDistro
	params["os_version"] = report.OSVersion
	params["arch"] = report.Arch
	params["supported"] = plan.Supported
	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       srv.ID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.preflight",
		ResourceType:   "bootstrap_plan",
		ResourceID:     rec.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: params,
	})
	return rec, nil
}

// ApproveAndBootstrap enforces explicit approval and confirmation_id, checks OS support,
// issues a single-use hashed enrollment token, installs the agent, and revokes/guides bootstrap cleanup.
func (s *Service) ApproveAndBootstrap(
	ctx context.Context,
	orgID, serverID, planID, confirmationID string,
	approved bool,
	creds BootstrapCredential,
	actor auth.Actor,
) (Server, BootstrapPlanRecord, string, error) {
	if err := auth.Authorize(actor, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}); err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	confID := strings.TrimSpace(confirmationID)
	if !approved || confID == "" {
		s.recordAudit(ctx, audit.Event{
			OrganizationID: orgID,
			ServerID:       serverID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "server.bootstrap.approved",
			ResourceType:   "bootstrap_plan",
			ResourceID:     nonEmptyOrDefault(planID, serverID),
			ConfirmationID: confID,
			Outcome:        audit.OutcomeDenied,
			ErrorCode:      "approval_required",
			RedactedParams: map[string]any{
				"approved": approved,
			},
		})
		return Server{}, BootstrapPlanRecord{}, "", ErrBootstrapApprovalRequired
	}

	if err := creds.Validate(); err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}
	if s.transport == nil {
		return Server{}, BootstrapPlanRecord{}, "", errors.New("bootstrap transport is not configured")
	}

	srv, err := s.store.GetServer(ctx, orgID, serverID)
	if err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}
	planRec, err := s.store.GetBootstrapPlan(ctx, orgID, serverID, planID)
	if err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}
	if !planRec.Plan.Supported {
		return Server{}, BootstrapPlanRecord{}, "", fmt.Errorf("%w: %s", ErrUnsupportedPlatform, planRec.Plan.UnsupportedReason)
	}
	if planRec.Status != PlanStatusPendingApproval {
		return Server{}, BootstrapPlanRecord{}, "", fmt.Errorf("%w: current status is %q", ErrInvalidPlanState, planRec.Status)
	}

	now := s.now().UTC()
	planRec.Status = PlanStatusApproved
	planRec.ApprovedByUserID = actor.UserID
	planRec.ApprovedAt = &now
	planRec.ConfirmationID = confID
	if err := s.store.UpdateBootstrapPlan(ctx, planRec); err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	srv.State = contracts.ServerStateProvisioning
	srv.BootstrapApprovedAt = &now
	srv.BootstrapApprovedBy = actor.UserID
	srv.UpdatedAt = now
	if err := s.store.UpdateServer(ctx, srv); err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	approveParams := creds.RedactedSummary()
	approveParams["plan_id"] = planRec.ID
	approveParams["approved"] = true
	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       srv.ID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.bootstrap.approved",
		ResourceType:   "bootstrap_plan",
		ResourceID:     planRec.ID,
		ConfirmationID: confID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: approveParams,
	})

	enrollmentToken, tokenHash, err := generateEnrollmentToken()
	if err != nil {
		return Server{}, BootstrapPlanRecord{}, "", fmt.Errorf("generate enrollment token: %w", err)
	}
	expiresAt := now.Add(s.enrollmentTTL)

	_, err = s.store.UpsertServerAgent(ctx, ServerAgent{
		ID:                  newUUID(),
		ServerID:            srv.ID,
		EnrollmentTokenHash: tokenHash,
		EnrollmentExpiresAt: &expiresAt,
		CreatedAt:           now,
	})
	if err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	knownHostsLine := srv.KnownHostsLine
	if knownHostsLine == "" {
		knownHostsLine, err = s.transport.VerifyHostKey(ctx, srv.Host, srv.SSHPort, srv.HostKeyFingerprint)
		if err != nil {
			s.markBootstrapFailed(ctx, &srv, &planRec, confID, actor, "host_key_verification_failed")
			return Server{}, BootstrapPlanRecord{}, "", err
		}
		srv.KnownHostsLine = knownHostsLine
	}

	planRec.Status = PlanStatusBootstrapping
	if err := s.store.UpdateBootstrapPlan(ctx, planRec); err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	installCfg := AgentInstallConfig{
		ServerID:                 srv.ID,
		ControlPlaneURL:          s.controlPlaneURL,
		EnrollmentToken:          enrollmentToken,
		CACertPEM:                s.ca.CACertPEM(),
		SigningKeyID:             s.ca.KeyID(),
		SigningPubKeyBase64:      s.ca.SigningPubKeyBase64(),
		AgentVersion:             s.desiredAgentVersion,
		HeartbeatIntervalSeconds: int(s.heartbeatInterval.Seconds()),
	}
	if err := s.transport.InstallAgent(ctx, srv.Host, srv.SSHPort, knownHostsLine, creds, installCfg); err != nil {
		s.markBootstrapFailed(ctx, &srv, &planRec, confID, actor, "agent_install_failed")
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	revoked, guidance, err := s.transport.RevokeBootstrapAccess(ctx, srv.Host, srv.SSHPort, knownHostsLine, creds)
	if err != nil {
		s.markBootstrapFailed(ctx, &srv, &planRec, confID, actor, "bootstrap_revocation_failed")
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	completedAt := s.now().UTC()
	if revoked {
		planRec.BootstrapRevokedAt = &completedAt
	}
	if strings.TrimSpace(guidance) != "" {
		planRec.RevocationGuidance = guidance
	} else {
		planRec.RevocationGuidance = planRec.Plan.RevocationGuidance
	}
	planRec.Status = PlanStatusCompleted
	if err := s.store.UpdateBootstrapPlan(ctx, planRec); err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	srv.UpdatedAt = completedAt
	if err := s.store.UpdateServer(ctx, srv); err != nil {
		return Server{}, BootstrapPlanRecord{}, "", err
	}

	completedParams := creds.RedactedSummary()
	completedParams["plan_id"] = planRec.ID
	completedParams["bootstrap_revoked"] = revoked
	completedParams["enrollment_expires_at"] = expiresAt.Format(time.RFC3339)
	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       srv.ID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.bootstrap.completed",
		ResourceType:   "bootstrap_plan",
		ResourceID:     planRec.ID,
		ConfirmationID: confID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: completedParams,
	})

	return srv, planRec, enrollmentToken, nil
}

func (s *Service) markBootstrapFailed(
	ctx context.Context,
	srv *Server,
	planRec *BootstrapPlanRecord,
	confID string,
	actor auth.Actor,
	errCode string,
) {
	now := s.now().UTC()
	planRec.Status = PlanStatusFailed
	_ = s.store.UpdateBootstrapPlan(ctx, *planRec)

	srv.State = contracts.ServerStateError
	srv.UpdatedAt = now
	_ = s.store.UpdateServer(ctx, *srv)

	s.recordAudit(ctx, audit.Event{
		OrganizationID: srv.OrganizationID,
		ProjectID:      srv.ProjectID,
		ServerID:       srv.ID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.bootstrap.completed",
		ResourceType:   "bootstrap_plan",
		ResourceID:     planRec.ID,
		ConfirmationID: confID,
		Outcome:        audit.OutcomeFailed,
		ErrorCode:      errCode,
	})
}

// EnrollAgent exchanges a valid, unexpired, single-use enrollment token for a server-scoped mTLS certificate.
func (s *Service) EnrollAgent(
	ctx context.Context,
	serverID, enrollmentToken, publicKeyPEM, agentVersion string,
) (contracts.AgentEnrollResponse, error) {
	serverID = strings.TrimSpace(serverID)
	if serverID == "" || strings.TrimSpace(enrollmentToken) == "" || strings.TrimSpace(publicKeyPEM) == "" {
		return contracts.AgentEnrollResponse{}, errors.New("server_id, enrollment_token, and public_key_pem are required")
	}

	srv, err := s.store.GetServerByID(ctx, serverID)
	if err != nil {
		return contracts.AgentEnrollResponse{}, err
	}
	agent, err := s.store.GetAgentByServerID(ctx, serverID)
	if err != nil {
		return contracts.AgentEnrollResponse{}, err
	}

	now := s.now().UTC()
	gotHash := hashEnrollmentToken(enrollmentToken)
	if err := validateEnrollmentCandidate(agent, gotHash, now); err != nil {
		return contracts.AgentEnrollResponse{}, err
	}

	certPEM, serialHex, err := s.ca.IssueServerCertificate(serverID, publicKeyPEM, s.agentCertTTL)
	if err != nil {
		return contracts.AgentEnrollResponse{}, err
	}

	ver := strings.TrimSpace(agentVersion)
	updatedAgent, err := s.store.CompleteEnrollment(ctx, serverID, gotHash, ServerAgent{
		CertSerial:   serialHex,
		CertPEM:      certPEM,
		PublicKeyPEM: publicKeyPEM,
		AgentVersion: ver,
	}, now)
	if err != nil {
		return contracts.AgentEnrollResponse{}, err
	}

	if ver != "" {
		srv.AgentVersion = ver
	}
	srv.UpdatedAt = now
	if err := s.store.UpdateServer(ctx, srv); err != nil {
		return contracts.AgentEnrollResponse{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: srv.OrganizationID,
		ProjectID:      srv.ProjectID,
		ServerID:       srv.ID,
		ActorRole:      contracts.Role("agent"),
		Action:         "agent.enrolled",
		ResourceType:   "server_agent",
		ResourceID:     updatedAgent.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"cert_serial":   serialHex,
			"agent_version": ver,
		},
	})

	return contracts.AgentEnrollResponse{
		ServerID:                        serverID,
		AgentID:                         updatedAgent.ID,
		CertPEM:                         certPEM,
		CACertPEM:                       s.ca.CACertPEM(),
		ControlPlaneSigningPubKeyBase64: s.ca.SigningPubKeyBase64(),
		SigningKeyID:                    s.ca.KeyID(),
		HeartbeatIntervalSeconds:        int(s.heartbeatInterval.Seconds()),
	}, nil
}

// AuthenticateAgent verifies that (serverID, certSerial) corresponds to an enrolled, non-revoked agent.
func (s *Service) AuthenticateAgent(ctx context.Context, serverID, certSerial string) (ServerAgent, error) {
	serverID = strings.TrimSpace(serverID)
	certSerial = strings.ToLower(strings.TrimSpace(certSerial))
	if serverID == "" || certSerial == "" {
		return ServerAgent{}, ErrAgentUnauthorized
	}

	agent, err := s.store.GetAgentByCertSerial(ctx, serverID, certSerial)
	if err != nil {
		return ServerAgent{}, ErrAgentUnauthorized
	}
	if agent.EnrolledAt == nil {
		return ServerAgent{}, ErrAgentUnauthorized
	}
	if agent.RevokedAt != nil {
		return ServerAgent{}, ErrAgentRevoked
	}
	return agent, nil
}

// RecordHeartbeat authenticates the reporting agent, persists host telemetry, and marks the server Ready.
func (s *Service) RecordHeartbeat(
	ctx context.Context,
	serverID, certSerial string,
	hb contracts.AgentHeartbeatRequest,
) (contracts.AgentHeartbeatResponse, error) {
	if hb.ServerID != "" && hb.ServerID != serverID {
		return contracts.AgentHeartbeatResponse{}, fmt.Errorf("%w: heartbeat server_id mismatch", ErrAgentUnauthorized)
	}

	agent, err := s.AuthenticateAgent(ctx, serverID, certSerial)
	if err != nil {
		return contracts.AgentHeartbeatResponse{}, err
	}

	srv, err := s.store.GetServerByID(ctx, serverID)
	if err != nil {
		return contracts.AgentHeartbeatResponse{}, err
	}

	now := s.now().UTC()
	agent.LastHeartbeatAt = &now
	if strings.TrimSpace(hb.AgentVersion) != "" {
		agent.AgentVersion = strings.TrimSpace(hb.AgentVersion)
	}
	agent.LastAppliedState = map[string]any{
		"last_applied_operation_id": hb.LastAppliedOperationID,
		"last_applied_at":           hb.LastAppliedAt,
		"docker_status":             hb.DockerStatus,
		"firewall_status":           hb.FirewallStatus,
		"uptime_seconds":            hb.UptimeSeconds,
	}
	if _, err := s.store.UpsertServerAgent(ctx, agent); err != nil {
		return contracts.AgentHeartbeatResponse{}, err
	}

	if srv.State != contracts.ServerStateRemoving {
		srv.State = contracts.ServerStateReady
	}
	srv.LastHeartbeatAt = &now
	if strings.TrimSpace(hb.OSDistro) != "" {
		srv.OSDistro = strings.TrimSpace(hb.OSDistro)
	}
	if strings.TrimSpace(hb.OSVersion) != "" {
		srv.OSVersion = strings.TrimSpace(hb.OSVersion)
	}
	if strings.TrimSpace(hb.Arch) != "" {
		srv.Arch = strings.TrimSpace(hb.Arch)
	}
	if hb.CPUCores > 0 {
		srv.CPUCores = hb.CPUCores
	}
	if hb.MemoryBytes > 0 {
		srv.MemoryBytes = hb.MemoryBytes
	}
	if hb.DiskTotalBytes > 0 {
		srv.DiskTotalBytes = hb.DiskTotalBytes
	}
	if hb.DiskFreeBytes > 0 {
		srv.DiskFreeBytes = hb.DiskFreeBytes
	}
	if strings.TrimSpace(hb.AgentVersion) != "" {
		srv.AgentVersion = strings.TrimSpace(hb.AgentVersion)
	}
	srv.UpdatedAt = now
	if err := s.store.UpdateServer(ctx, srv); err != nil {
		return contracts.AgentHeartbeatResponse{}, err
	}

	desired := srv.DesiredAgentVersion
	if desired == "" {
		desired = s.desiredAgentVersion
	}
	upgradeAvailable := hb.AgentVersion != "" && desired != "" && hb.AgentVersion != desired

	return contracts.AgentHeartbeatResponse{
		Status:              "ok",
		DesiredAgentVersion: desired,
		UpgradeAvailable:    upgradeAvailable,
		ServerTime:          now,
	}, nil
}

// GetAgentPublicKeyPEM returns the enrolled, non-revoked agent's ECDSA public key PEM for sealing secrets.
func (s *Service) GetAgentPublicKeyPEM(ctx context.Context, serverID string) (string, error) {
	agent, err := s.store.GetAgentByServerID(ctx, strings.TrimSpace(serverID))
	if err != nil {
		return "", err
	}
	if agent.RevokedAt != nil {
		return "", ErrAgentRevoked
	}
	if strings.TrimSpace(agent.PublicKeyPEM) == "" {
		return "", ErrAgentUnauthorized
	}
	return agent.PublicKeyPEM, nil
}

// RevokeAgent immediately revokes the server's agent identity and marks the server Offline.
func (s *Service) RevokeAgent(ctx context.Context, orgID, serverID, reason string, actor auth.Actor) error {
	if err := auth.Authorize(actor, auth.PermServerManage, auth.Scope{OrganizationID: orgID}); err != nil {
		return err
	}

	srv, err := s.store.GetServer(ctx, orgID, serverID)
	if err != nil {
		return err
	}
	agent, err := s.store.GetAgentByServerID(ctx, serverID)
	if err != nil {
		return err
	}

	now := s.now().UTC()
	agent.RevokedAt = &now
	agent.RevocationReason = strings.TrimSpace(reason)
	agent.EnrollmentTokenHash = ""
	if _, err := s.store.UpsertServerAgent(ctx, agent); err != nil {
		return err
	}

	srv.State = contracts.ServerStateOffline
	srv.UpdatedAt = now
	if err := s.store.UpdateServer(ctx, srv); err != nil {
		return err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       srv.ID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "agent.revoked",
		ResourceType:   "server_agent",
		ResourceID:     agent.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"reason":      agent.RevocationReason,
			"cert_serial": agent.CertSerial,
		},
	})
	return nil
}

// MarkStaleServersOffline transitions Ready servers whose last heartbeat is older than staleAfter to Offline.
func (s *Service) MarkStaleServersOffline(ctx context.Context, staleAfter time.Duration) ([]string, error) {
	if staleAfter <= 0 {
		return nil, errors.New("stale_after must be positive")
	}
	now := s.now().UTC()
	return s.store.MarkStaleServersOffline(ctx, now.Add(-staleAfter), now)
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	_, _ = s.audit.Record(ctx, ev)
}

func generateEnrollmentToken() (rawToken string, tokenHash string, err error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", err
	}
	rawToken = base64.RawURLEncoding.EncodeToString(buf[:])
	return rawToken, hashEnrollmentToken(rawToken), nil
}

func hashEnrollmentToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func nonEmptyOrDefault(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
