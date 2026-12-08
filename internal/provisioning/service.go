package provisioning

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"strings"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

var ErrConfirmationRequired = errors.New("explicit confirmation and confirmation_id are required")

// BaselineView combines desired and observed server baseline state with relational provisioning records.
type BaselineView struct {
	ServerID     string                           `json:"server_id"`
	Desired      contracts.ServerBaselineSnapshot `json:"desired"`
	Observed     contracts.ServerBaselineSnapshot `json:"observed"`
	UpdatedAt    time.Time                        `json:"updated_at,omitzero"`
	Users        []LinuxUserRecord                `json:"users"`
	SSHKeys      []SSHKeyRecord                   `json:"ssh_keys"`
	Rules        []FirewallRuleRecord             `json:"rules"`
	Sites        []NginxSiteRecord                `json:"sites"`
	Certificates []CertificateRecord              `json:"certificates"`
}

// ServiceConfig configures the Phase 5 provisioning Service.
type ServiceConfig struct {
	Store         Store
	Servers       *servers.Service
	Operations    *operations.Engine
	AuditRecorder *audit.Recorder
	AuditStore    audit.Store
	DNSResolver   DNSResolver
	PortProbe     PortProbe
	Now           func() time.Time
}

// Service coordinates Phase 5 provisioning previews, safety guards, state persistence,
// durable operation enqueueing, and audit trail recording.
type Service struct {
	store   Store
	servers *servers.Service
	ops     *operations.Engine
	audit   *audit.Recorder
	dns     DNSResolver
	probe   PortProbe
	now     func() time.Time
}

// NewService constructs a validated Phase 5 provisioning Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Servers == nil {
		return nil, errors.New("servers service is required")
	}
	if cfg.Operations == nil {
		return nil, errors.New("operations engine is required")
	}
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}
	recorder := cfg.AuditRecorder
	if recorder == nil && cfg.AuditStore != nil {
		recorder = audit.NewRecorder(cfg.AuditStore)
	}
	resolver := cfg.DNSResolver
	if resolver == nil {
		resolver = NetDNSResolver{}
	}
	probe := cfg.PortProbe
	if probe == nil {
		probe = NetPortProbe{}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Service{
		store:   store,
		servers: cfg.Servers,
		ops:     cfg.Operations,
		audit:   recorder,
		dns:     resolver,
		probe:   probe,
		now:     nowFn,
	}, nil
}

// GetBaseline returns desired and observed provisioning configuration alongside users, public SSH keys,
// firewall rules, Nginx sites, and TLS certificates for a server.
func (s *Service) GetBaseline(ctx context.Context, orgID, serverID string, actor auth.Actor) (BaselineView, error) {
	if err := auth.Authorize(actor, auth.PermAuditView, auth.Scope{OrganizationID: orgID}); err != nil {
		return BaselineView{}, err
	}
	if _, err := s.servers.GetServer(ctx, orgID, serverID); err != nil {
		return BaselineView{}, err
	}

	cfg, err := s.loadOrInitConfig(ctx, orgID, serverID)
	if err != nil {
		return BaselineView{}, err
	}
	users, err := s.store.ListLinuxUsers(ctx, orgID, serverID)
	if err != nil {
		return BaselineView{}, err
	}
	keys, err := s.store.ListSSHKeys(ctx, orgID, serverID)
	if err != nil {
		return BaselineView{}, err
	}
	rules, err := s.store.ListFirewallRules(ctx, orgID, serverID)
	if err != nil {
		return BaselineView{}, err
	}
	sites, err := s.store.ListNginxSites(ctx, orgID, serverID)
	if err != nil {
		return BaselineView{}, err
	}
	certs, err := s.store.ListCertificates(ctx, orgID, serverID)
	if err != nil {
		return BaselineView{}, err
	}

	return BaselineView{
		ServerID:     serverID,
		Desired:      cfg.DesiredState,
		Observed:     cfg.ObservedState,
		UpdatedAt:    cfg.UpdatedAt,
		Users:        nonNilSlice(users),
		SSHKeys:      nonNilSlice(keys),
		Rules:        nonNilSlice(rules),
		Sites:        nonNilSlice(sites),
		Certificates: nonNilSlice(certs),
	}, nil
}

// CreateLinuxUserAndEnqueue validates user and public SSH key inputs, persists desired user/keys,
// and enqueues a server.create_user operation.
func (s *Service) CreateLinuxUserAndEnqueue(
	ctx context.Context,
	orgID, serverID string,
	payload contracts.ServerCreateUserPayload,
	actor auth.Actor,
) (operations.Operation, error) {
	if err := auth.Authorize(actor, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	if err := validateLinuxUsername(payload.Username); err != nil {
		return operations.Operation{}, err
	}
	if payload.Username == "root" {
		return operations.Operation{}, errors.New("cannot create root user")
	}

	fingerprints := make([]string, 0, len(payload.SSHPublicKeys))
	for _, rawKey := range payload.SSHPublicKeys {
		fp, err := ValidateSSHPublicKey(rawKey)
		if err != nil {
			return operations.Operation{}, err
		}
		fingerprints = append(fingerprints, fp)
	}

	now := s.now().UTC()
	if _, err := s.store.UpsertLinuxUser(ctx, LinuxUserRecord{
		ID:               newUUID(),
		ServerID:         serverID,
		OrganizationID:   orgID,
		Username:         payload.Username,
		HasSudo:          payload.Sudo,
		IsManagementUser: true,
		CreatedAt:        now,
	}); err != nil {
		return operations.Operation{}, err
	}

	for i, rawKey := range payload.SSHPublicKeys {
		if _, err := s.store.UpsertSSHKey(ctx, SSHKeyRecord{
			ID:             newUUID(),
			ServerID:       serverID,
			OrganizationID: orgID,
			Username:       payload.Username,
			PublicKey:      strings.TrimSpace(rawKey),
			Fingerprint:    fingerprints[i],
			Verified:       false,
			CreatedAt:      now,
		}); err != nil {
			return operations.Operation{}, err
		}
	}

	cfg, err := s.loadOrInitConfig(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	allKeys, err := s.store.ListSSHKeys(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	if cfg.DesiredState.SSH.ActiveSSHUser == "" {
		cfg.DesiredState.SSH.ActiveSSHUser = payload.Username
	}
	cfg.DesiredState.SSH.AuthorizedKeyCount = len(allKeys)
	cfg.UpdatedAt = now
	if _, err := s.store.UpsertServerConfig(ctx, cfg); err != nil {
		return operations.Operation{}, err
	}

	op, err := s.enqueueOp(ctx, srv, contracts.OpServerCreateUser, "", "", payload, map[string]any{
		"username":         payload.Username,
		"sudo":             payload.Sudo,
		"key_fingerprints": fingerprints,
	}, actor)
	if err != nil {
		return operations.Operation{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.user.create_queued",
		ResourceType:   "linux_user",
		ResourceID:     payload.Username,
		OperationID:    op.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"username":         payload.Username,
			"sudo":             payload.Sudo,
			"key_fingerprints": fingerprints,
		},
	})
	return op, nil
}

// AddSSHKeyAndEnqueue validates a public SSH key (rejecting private keys), stores it with its
// SHA-256 fingerprint, and enqueues server.add_ssh_key.
func (s *Service) AddSSHKeyAndEnqueue(
	ctx context.Context,
	orgID, serverID string,
	payload contracts.ServerAddSSHKeyPayload,
	actor auth.Actor,
) (operations.Operation, error) {
	if err := auth.Authorize(actor, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	if err := validateLinuxUsername(payload.Username); err != nil {
		return operations.Operation{}, err
	}
	fp, err := ValidateSSHPublicKey(payload.PublicKey)
	if err != nil {
		return operations.Operation{}, err
	}

	now := s.now().UTC()
	trimmedKey := strings.TrimSpace(payload.PublicKey)
	keyRec, err := s.store.UpsertSSHKey(ctx, SSHKeyRecord{
		ID:             newUUID(),
		ServerID:       serverID,
		OrganizationID: orgID,
		Username:       payload.Username,
		PublicKey:      trimmedKey,
		Fingerprint:    fp,
		Comment:        strings.TrimSpace(payload.Comment),
		Verified:       false,
		CreatedAt:      now,
	})
	if err != nil {
		return operations.Operation{}, err
	}

	cfg, err := s.loadOrInitConfig(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	allKeys, err := s.store.ListSSHKeys(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	cfg.DesiredState.SSH.AuthorizedKeyCount = len(allKeys)
	cfg.UpdatedAt = now
	if _, err := s.store.UpsertServerConfig(ctx, cfg); err != nil {
		return operations.Operation{}, err
	}

	payload.PublicKey = trimmedKey
	op, err := s.enqueueOp(ctx, srv, contracts.OpServerAddSSHKey, "", "", payload, map[string]any{
		"username":    payload.Username,
		"fingerprint": fp,
		"comment":     keyRec.Comment,
	}, actor)
	if err != nil {
		return operations.Operation{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.ssh_key.add_queued",
		ResourceType:   "ssh_key",
		ResourceID:     keyRec.ID,
		OperationID:    op.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"username":    payload.Username,
			"fingerprint": fp,
		},
	})
	return op, nil
}

// PreviewSSHPolicy computes an SSH policy diff, drop-in config, lockout risk check, and recovery guidance.
func (s *Service) PreviewSSHPolicy(
	ctx context.Context,
	orgID, serverID string,
	proposed contracts.ServerSSHPolicyPayload,
	actor auth.Actor,
) (SSHPolicyPreview, error) {
	if err := auth.Authorize(actor, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}); err != nil {
		return SSHPolicyPreview{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return SSHPolicyPreview{}, err
	}

	current, _, err := s.currentSSHState(ctx, srv)
	if err != nil {
		return SSHPolicyPreview{}, err
	}
	return PreviewSSHPolicyChange(current, proposed)
}

// ApplySSHPolicy enforces explicit confirmation + lockout guards, persists desired SSH state,
// records before/after audit refs, and enqueues server.ssh_policy.
func (s *Service) ApplySSHPolicy(
	ctx context.Context,
	orgID, serverID string,
	proposed contracts.ServerSSHPolicyPayload,
	confirmed bool,
	confirmationID string,
	actor auth.Actor,
) (operations.Operation, SSHPolicyPreview, error) {
	if err := auth.Authorize(actor, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, SSHPolicyPreview{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, SSHPolicyPreview{}, err
	}

	confID := strings.TrimSpace(confirmationID)
	if !confirmed || confID == "" {
		s.recordAudit(ctx, audit.Event{
			OrganizationID: orgID,
			ProjectID:      srv.ProjectID,
			ServerID:       serverID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "server.ssh_policy.apply",
			ResourceType:   "server_configuration",
			ResourceID:     serverID,
			ConfirmationID: confID,
			Outcome:        audit.OutcomeDenied,
			ErrorCode:      "confirmation_required",
			RedactedParams: map[string]any{"confirmed": confirmed},
		})
		return operations.Operation{}, SSHPolicyPreview{}, ErrConfirmationRequired
	}

	proposed.Confirmed = true
	currentSSH, cfg, err := s.currentSSHState(ctx, srv)
	if err != nil {
		return operations.Operation{}, SSHPolicyPreview{}, err
	}

	preview, err := PreviewSSHPolicyChange(currentSSH, proposed)
	if err != nil {
		s.recordAudit(ctx, audit.Event{
			OrganizationID: orgID,
			ProjectID:      srv.ProjectID,
			ServerID:       serverID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "server.ssh_policy.apply",
			ResourceType:   "server_configuration",
			ResourceID:     serverID,
			ConfirmationID: confID,
			Outcome:        audit.OutcomeDenied,
			ErrorCode:      "ssh_lockout_guard",
			RedactedParams: map[string]any{"block_reason": preview.BlockReason},
		})
		return operations.Operation{}, preview, err
	}

	beforeRef := stateRef("ssh-policy", currentSSH)

	cfg.DesiredState.ServerID = serverID
	cfg.DesiredState.SSH = contracts.SSHPolicyState{
		Port:                   proposed.Port,
		PermitRootLogin:        proposed.PermitRootLogin,
		PasswordAuthentication: proposed.PasswordAuthentication,
		PubkeyAuthentication:   proposed.PubkeyAuthentication,
		ActiveSSHUser:          nonEmptyString(proposed.PreserveUser, currentSSH.ActiveSSHUser),
		ActiveSSHPort:          proposed.Port,
		AuthorizedKeyCount:     currentSSH.AuthorizedKeyCount,
		ConfigValid:            true,
		RecoveryGuidance:       preview.RecoveryGuidance,
	}
	cfg.UpdatedAt = s.now().UTC()
	if _, err := s.store.UpsertServerConfig(ctx, cfg); err != nil {
		return operations.Operation{}, preview, err
	}

	afterRef := stateRef("ssh-policy", cfg.DesiredState.SSH)
	idemKey := fmt.Sprintf("%s:%s:%s", contracts.OpServerSSHPolicy, serverID, confID)
	op, err := s.enqueueOp(ctx, srv, contracts.OpServerSSHPolicy, idemKey, confID, proposed, map[string]any{
		"port":                    proposed.Port,
		"permit_root_login":       proposed.PermitRootLogin,
		"password_authentication": proposed.PasswordAuthentication,
		"pubkey_authentication":   proposed.PubkeyAuthentication,
		"key_auth_verified":       proposed.KeyAuthVerified,
	}, actor)
	if err != nil {
		return operations.Operation{}, preview, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.ssh_policy.apply",
		ResourceType:   "server_configuration",
		ResourceID:     serverID,
		OperationID:    op.ID,
		ConfirmationID: confID,
		BeforeRef:      beforeRef,
		AfterRef:       afterRef,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"port":                    proposed.Port,
			"permit_root_login":       proposed.PermitRootLogin,
			"password_authentication": proposed.PasswordAuthentication,
			"pubkey_authentication":   proposed.PubkeyAuthentication,
		},
	})
	return op, preview, nil
}

// PreviewFirewall validates proposed UFW rules against active SSH access and returns a safety preview.
func (s *Service) PreviewFirewall(
	ctx context.Context,
	orgID, serverID string,
	proposed []contracts.FirewallRuleSpec,
	actor auth.Actor,
) (contracts.FirewallPreview, error) {
	if err := auth.Authorize(actor, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}); err != nil {
		return contracts.FirewallPreview{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return contracts.FirewallPreview{}, err
	}

	currentRules, sshPort, _, err := s.currentFirewallState(ctx, srv)
	if err != nil {
		return contracts.FirewallPreview{}, err
	}
	return PreviewFirewallChange(currentRules, proposed, sshPort)
}

// ApplyFirewall requires explicit confirmation, blocks SSH lockouts, persists before/after state,
// records an audit event, and enqueues firewall.apply.
func (s *Service) ApplyFirewall(
	ctx context.Context,
	orgID, serverID string,
	proposed []contracts.FirewallRuleSpec,
	confirmed bool,
	confirmationID string,
	actor auth.Actor,
) (operations.Operation, contracts.FirewallPreview, error) {
	if err := auth.Authorize(actor, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, contracts.FirewallPreview{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, contracts.FirewallPreview{}, err
	}

	confID := strings.TrimSpace(confirmationID)
	if !confirmed || confID == "" {
		s.recordAudit(ctx, audit.Event{
			OrganizationID: orgID,
			ProjectID:      srv.ProjectID,
			ServerID:       serverID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "firewall.apply",
			ResourceType:   "firewall_rules",
			ResourceID:     serverID,
			ConfirmationID: confID,
			Outcome:        audit.OutcomeDenied,
			ErrorCode:      "confirmation_required",
			RedactedParams: map[string]any{"confirmed": confirmed},
		})
		return operations.Operation{}, contracts.FirewallPreview{}, ErrConfirmationRequired
	}

	currentRules, sshPort, cfg, err := s.currentFirewallState(ctx, srv)
	if err != nil {
		return operations.Operation{}, contracts.FirewallPreview{}, err
	}

	preview, err := PreviewFirewallChange(currentRules, proposed, sshPort)
	if err != nil {
		s.recordAudit(ctx, audit.Event{
			OrganizationID: orgID,
			ProjectID:      srv.ProjectID,
			ServerID:       serverID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "firewall.apply",
			ResourceType:   "firewall_rules",
			ResourceID:     serverID,
			ConfirmationID: confID,
			Outcome:        audit.OutcomeDenied,
			ErrorCode:      "firewall_lockout_guard",
			RedactedParams: map[string]any{"block_reason": preview.BlockReason},
		})
		return operations.Operation{}, preview, err
	}

	beforeRef := stateRef("firewall", currentRules)
	now := s.now().UTC()
	records := make([]FirewallRuleRecord, 0, len(preview.ProposedRules))
	for _, r := range preview.ProposedRules {
		records = append(records, FirewallRuleRecord{
			ID:             newUUID(),
			ServerID:       serverID,
			OrganizationID: orgID,
			Direction:      r.Direction,
			Action:         r.Action,
			Protocol:       r.Protocol,
			Port:           r.Port,
			SourceCIDR:     r.SourceCIDR,
			IPv6:           r.IPv6,
			Description:    r.Description,
			Enabled:        true,
			CreatedAt:      now,
		})
	}
	if _, err := s.store.ReplaceFirewallRules(ctx, orgID, serverID, records); err != nil {
		return operations.Operation{}, preview, err
	}

	cfg.DesiredState.ServerID = serverID
	cfg.DesiredState.Firewall = contracts.FirewallStatusState{
		Enabled:               true,
		DefaultIncoming:       "deny",
		DefaultOutgoing:       "allow",
		Rules:                 cloneFirewallRules(preview.ProposedRules),
		DockerLoopbackWarning: DockerLoopbackWarning,
		LastAppliedAt:         now,
	}
	cfg.UpdatedAt = now
	if _, err := s.store.UpsertServerConfig(ctx, cfg); err != nil {
		return operations.Operation{}, preview, err
	}

	afterRef := stateRef("firewall", preview.ProposedRules)
	payload := contracts.FirewallApplyPayload{
		Rules:           preview.ProposedRules,
		PreserveSSHPort: sshPort,
	}
	idemKey := fmt.Sprintf("%s:%s:%s", contracts.OpFirewallApply, serverID, confID)
	op, err := s.enqueueOp(ctx, srv, contracts.OpFirewallApply, idemKey, confID, payload, map[string]any{
		"rule_count":           len(preview.ProposedRules),
		"preserve_ssh_port":    sshPort,
		"added_ssh_allow_rule": preview.AddedSSHAllowRule,
	}, actor)
	if err != nil {
		return operations.Operation{}, preview, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "firewall.apply",
		ResourceType:   "firewall_rules",
		ResourceID:     serverID,
		OperationID:    op.ID,
		ConfirmationID: confID,
		BeforeRef:      beforeRef,
		AfterRef:       afterRef,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"rule_count":           len(preview.ProposedRules),
			"preserve_ssh_port":    sshPort,
			"added_ssh_allow_rule": preview.AddedSSHAllowRule,
		},
	})
	return op, preview, nil
}

// InstallDockerAndEnqueue updates desired Docker state and enqueues server.install_docker.
func (s *Service) InstallDockerAndEnqueue(
	ctx context.Context,
	orgID, serverID string,
	payload contracts.ServerInstallDockerPayload,
	actor auth.Actor,
) (operations.Operation, error) {
	if err := auth.Authorize(actor, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}

	cfg, err := s.loadOrInitConfig(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	cfg.DesiredState.ServerID = serverID
	cfg.DesiredState.Docker.Installed = true
	cfg.DesiredState.Docker.DaemonRunning = true
	cfg.DesiredState.Docker.LogRotationConfigured = payload.ConfigureLogRotation
	if payload.ConfigureLogRotation {
		cfg.DesiredState.Docker.LogMaxSize = defaultDockerLogMaxSize
		cfg.DesiredState.Docker.LogMaxFile = defaultDockerLogMaxFile
	}
	cfg.UpdatedAt = s.now().UTC()
	if _, err := s.store.UpsertServerConfig(ctx, cfg); err != nil {
		return operations.Operation{}, err
	}

	op, err := s.enqueueOp(ctx, srv, contracts.OpServerInstallDocker, "", "", payload, map[string]any{
		"configure_log_rotation": payload.ConfigureLogRotation,
	}, actor)
	if err != nil {
		return operations.Operation{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "server.docker.install_queued",
		ResourceType:   "server_configuration",
		ResourceID:     serverID,
		OperationID:    op.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{"configure_log_rotation": payload.ConfigureLogRotation},
	})
	return op, nil
}

// InstallNginxAndEnqueue updates desired Nginx state and enqueues nginx.install.
func (s *Service) InstallNginxAndEnqueue(
	ctx context.Context,
	orgID, serverID string,
	payload contracts.NginxInstallPayload,
	actor auth.Actor,
) (operations.Operation, error) {
	if err := auth.Authorize(actor, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}

	cfg, err := s.loadOrInitConfig(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	cfg.DesiredState.ServerID = serverID
	cfg.DesiredState.Nginx.Installed = true
	cfg.DesiredState.Nginx.ServiceRunning = true
	cfg.DesiredState.Nginx.ManagedDir = ManagedConfigDir
	cfg.UpdatedAt = s.now().UTC()
	if _, err := s.store.UpsertServerConfig(ctx, cfg); err != nil {
		return operations.Operation{}, err
	}

	op, err := s.enqueueOp(ctx, srv, contracts.OpNginxInstall, "", "", payload, map[string]any{
		"create_managed_dir": payload.CreateManagedDir,
	}, actor)
	if err != nil {
		return operations.Operation{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "nginx.install_queued",
		ResourceType:   "server_configuration",
		ResourceID:     serverID,
		OperationID:    op.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{"create_managed_dir": payload.CreateManagedDir},
	})
	return op, nil
}

// ConfigureNginxSiteAndEnqueue validates virtual host rendering, persists the managed site record,
// and enqueues nginx.configure_site.
func (s *Service) ConfigureNginxSiteAndEnqueue(
	ctx context.Context,
	orgID, serverID string,
	payload contracts.NginxConfigureSitePayload,
	actor auth.Actor,
) (operations.Operation, error) {
	if err := auth.Authorize(actor, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}

	if _, err := RenderNginxSiteConfig(payload); err != nil {
		return operations.Operation{}, err
	}
	configPath, err := ManagedSiteConfigPath(payload.Domain)
	if err != nil {
		return operations.Operation{}, err
	}

	now := s.now().UTC()
	siteRec, err := s.store.UpsertNginxSite(ctx, NginxSiteRecord{
		ID:             newUUID(),
		ServerID:       serverID,
		OrganizationID: orgID,
		Domain:         strings.ToLower(payload.Domain),
		UpstreamPort:   payload.UpstreamPort,
		EnableHTTPS:    payload.EnableHTTPS,
		Managed:        true,
		ConfigPath:     configPath,
		CreatedAt:      now,
	})
	if err != nil {
		return operations.Operation{}, err
	}

	cfg, err := s.loadOrInitConfig(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	allSites, err := s.store.ListNginxSites(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	managedSites := make([]contracts.NginxSiteState, 0, len(allSites))
	for _, st := range allSites {
		if !st.Managed {
			continue
		}
		managedSites = append(managedSites, contracts.NginxSiteState{
			Domain:       st.Domain,
			UpstreamPort: st.UpstreamPort,
			EnableHTTPS:  st.EnableHTTPS,
			Managed:      st.Managed,
			ConfigPath:   st.ConfigPath,
			ConfigValid:  st.LastValidatedAt != nil,
		})
	}
	cfg.DesiredState.ServerID = serverID
	cfg.DesiredState.Nginx.Installed = true
	cfg.DesiredState.Nginx.ManagedDir = ManagedConfigDir
	cfg.DesiredState.Nginx.ManagedSites = managedSites
	cfg.UpdatedAt = now
	if _, err := s.store.UpsertServerConfig(ctx, cfg); err != nil {
		return operations.Operation{}, err
	}

	op, err := s.enqueueOp(ctx, srv, contracts.OpNginxConfigureSite, "", "", payload, map[string]any{
		"domain":             siteRec.Domain,
		"upstream_port":      payload.UpstreamPort,
		"enable_https":       payload.EnableHTTPS,
		"client_max_body_mb": payload.ClientMaxBodyMB,
	}, actor)
	if err != nil {
		return operations.Operation{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "nginx.site.configure_queued",
		ResourceType:   "nginx_site",
		ResourceID:     siteRec.ID,
		OperationID:    op.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"domain":        siteRec.Domain,
			"upstream_port": payload.UpstreamPort,
			"enable_https":  payload.EnableHTTPS,
		},
	})
	return op, nil
}

// IssueCertificateAndEnqueue runs DNS preflight verification before persisting desired certificate
// state and enqueueing certificate.issue.
func (s *Service) IssueCertificateAndEnqueue(
	ctx context.Context,
	orgID, serverID string,
	payload contracts.CertificateIssuePayload,
	actor auth.Actor,
) (operations.Operation, error) {
	if err := auth.Authorize(actor, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}

	if err := ValidateDomain(payload.Domain); err != nil {
		return operations.Operation{}, err
	}
	if err := validateCertEmail(payload.Email); err != nil {
		return operations.Operation{}, err
	}

	expectedIP := ""
	if addr, parseErr := netip.ParseAddr(strings.TrimSpace(srv.Host)); parseErr == nil {
		expectedIP = addr.String()
	}
	if err := VerifyDomainDNS(ctx, s.dns, payload.Domain, expectedIP); err != nil {
		s.recordAudit(ctx, audit.Event{
			OrganizationID: orgID,
			ProjectID:      srv.ProjectID,
			ServerID:       serverID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "certificate.issue",
			ResourceType:   "certificate",
			ResourceID:     strings.ToLower(payload.Domain),
			Outcome:        audit.OutcomeFailed,
			ErrorCode:      "dns_preflight_failed",
			RedactedParams: map[string]any{
				"domain":  strings.ToLower(payload.Domain),
				"staging": payload.Staging,
			},
		})
		return operations.Operation{}, err
	}

	now := s.now().UTC()
	domain := strings.ToLower(payload.Domain)
	certRec, err := s.store.UpsertCertificate(ctx, CertificateRecord{
		ID:             newUUID(),
		ServerID:       serverID,
		OrganizationID: orgID,
		Domain:         domain,
		Issuer:         "letsencrypt",
		Staging:        payload.Staging,
		Status:         "pending",
		CreatedAt:      now,
	})
	if err != nil {
		return operations.Operation{}, err
	}

	cfg, err := s.loadOrInitConfig(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	cfg.DesiredState.ServerID = serverID
	cfg.DesiredState.Certificates = upsertDesiredCertState(cfg.DesiredState.Certificates, contracts.CertificateState{
		Domain:  domain,
		Issuer:  "letsencrypt",
		Staging: payload.Staging,
		Status:  "pending",
	})
	cfg.UpdatedAt = now
	if _, err := s.store.UpsertServerConfig(ctx, cfg); err != nil {
		return operations.Operation{}, err
	}

	op, err := s.enqueueOp(ctx, srv, contracts.OpCertificateIssue, "", "", payload, map[string]any{
		"domain":  domain,
		"staging": payload.Staging,
	}, actor)
	if err != nil {
		return operations.Operation{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "certificate.issue_queued",
		ResourceType:   "certificate",
		ResourceID:     certRec.ID,
		OperationID:    op.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"domain":  domain,
			"staging": payload.Staging,
		},
	})
	return op, nil
}

func (s *Service) PreflightDomainDNS(ctx context.Context, orgID, serverID, domain string) (DomainDNSPreflight, error) {
	if err := ValidateDomain(domain); err != nil {
		return DomainDNSPreflight{}, err
	}
	server, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return DomainDNSPreflight{}, err
	}
	host := strings.TrimSpace(server.Host)
	expectedAddresses := make([]string, 0, 2)
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		expectedAddresses = append(expectedAddresses, address.String())
	} else {
		addresses, lookupErr := s.dns.LookupHost(ctx, host)
		if lookupErr != nil {
			result, _ := CheckDomainDNS(ctx, s.dns, domain, nil)
			result.Error = fmt.Sprintf("could not resolve server address: %v", lookupErr)
			return result, nil
		}
		expectedAddresses = append(expectedAddresses, addresses...)
	}
	return CheckDomainDNS(ctx, s.dns, domain, expectedAddresses)
}

// CheckDomainReachability probes inbound ports 80 and 443 on the managed server host.
func (s *Service) CheckDomainReachability(ctx context.Context, orgID, serverID, domain string, ports []int) (DomainReachabilityResult, error) {
	if domain != "" {
		if err := ValidateDomain(domain); err != nil {
			return DomainReachabilityResult{}, err
		}
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return DomainReachabilityResult{}, err
	}
	res := CheckPortReachability(ctx, s.probe, srv.Host, domain, ports)
	res.ServerID = srv.ID
	return res, nil
}

// RecordRenewalCheckResult persists the timestamp and status of a certificate renewal dry-run check.
func (s *Service) RecordRenewalCheckResult(ctx context.Context, orgID, serverID, domain string, succeeded bool, errMsg string) error {
	now := s.now().UTC()
	certs, err := s.store.ListCertificates(ctx, orgID, serverID)
	if err != nil {
		return err
	}
	for _, cert := range certs {
		if domain != "" && !strings.EqualFold(cert.Domain, domain) {
			continue
		}
		cert.LastRenewalCheckAt = &now
		if succeeded {
			cert.LastError = ""
		} else if errMsg != "" {
			cert.LastError = errMsg
		}
		if _, err := s.store.UpsertCertificate(ctx, cert); err != nil {
			return err
		}
	}
	return nil
}

// TestCertificateRenewalAndEnqueue validates the domain and enqueues certificate.renew_test.
func (s *Service) TestCertificateRenewalAndEnqueue(
	ctx context.Context,
	orgID, serverID string,
	payload contracts.CertificateRenewTestPayload,
	actor auth.Actor,
) (operations.Operation, error) {
	if err := auth.Authorize(actor, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}); err != nil {
		return operations.Operation{}, err
	}
	srv, err := s.servers.GetServer(ctx, orgID, serverID)
	if err != nil {
		return operations.Operation{}, err
	}
	if err := ValidateDomain(payload.Domain); err != nil {
		return operations.Operation{}, err
	}

	domain := strings.ToLower(payload.Domain)
	op, err := s.enqueueOp(ctx, srv, contracts.OpCertificateRenewTest, "", "", payload, map[string]any{
		"domain":  domain,
		"dry_run": payload.DryRun,
	}, actor)
	if err != nil {
		return operations.Operation{}, err
	}

	s.recordAudit(ctx, audit.Event{
		OrganizationID: orgID,
		ProjectID:      srv.ProjectID,
		ServerID:       serverID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "certificate.renew_test_queued",
		ResourceType:   "certificate",
		ResourceID:     domain,
		OperationID:    op.ID,
		Outcome:        audit.OutcomeSucceeded,
		RedactedParams: map[string]any{
			"domain":  domain,
			"dry_run": payload.DryRun,
		},
	})
	return op, nil
}

// RecordObservedBaseline updates the server's observed provisioning snapshot from agent inspection
// or operation outcomes while preserving desired state.
func (s *Service) RecordObservedBaseline(
	ctx context.Context,
	orgID, serverID string,
	snapshot contracts.ServerBaselineSnapshot,
) (ServerConfiguration, error) {
	if _, err := s.servers.GetServer(ctx, orgID, serverID); err != nil {
		return ServerConfiguration{}, err
	}

	cfg, err := s.loadOrInitConfig(ctx, orgID, serverID)
	if err != nil {
		return ServerConfiguration{}, err
	}

	now := s.now().UTC()
	observed := cloneBaselineSnapshot(snapshot)
	observed.ServerID = serverID
	if observed.ObservedAt.IsZero() {
		observed.ObservedAt = now
	}
	if observed.Firewall.DockerLoopbackWarning == "" {
		observed.Firewall.DockerLoopbackWarning = DockerLoopbackWarning
	}

	cfg.ObservedState = observed
	cfg.UpdatedAt = now

	saved, err := s.store.UpsertServerConfig(ctx, cfg)
	if err != nil {
		return ServerConfiguration{}, err
	}

	for _, site := range observed.Nginx.ManagedSites {
		var validatedAt *time.Time
		if site.ConfigValid {
			t := observed.ObservedAt
			validatedAt = &t
		}
		_, _ = s.store.UpsertNginxSite(ctx, NginxSiteRecord{
			ID:              newUUID(),
			ServerID:        serverID,
			OrganizationID:  orgID,
			Domain:          strings.ToLower(site.Domain),
			UpstreamPort:    site.UpstreamPort,
			EnableHTTPS:     site.EnableHTTPS,
			Managed:         site.Managed,
			ConfigPath:      site.ConfigPath,
			LastValidatedAt: validatedAt,
			CreatedAt:       now,
		})
	}

	for _, cert := range observed.Certificates {
		rec := CertificateRecord{
			ID:             newUUID(),
			ServerID:       serverID,
			OrganizationID: orgID,
			Domain:         strings.ToLower(cert.Domain),
			Issuer:         nonEmptyString(cert.Issuer, "letsencrypt"),
			Staging:        cert.Staging,
			Status:         cert.Status,
			LastError:      cert.LastError,
			CreatedAt:      now,
		}
		if !cert.ExpiresAt.IsZero() {
			t := cert.ExpiresAt
			rec.ExpiresAt = &t
		}
		if !cert.LastRenewedAt.IsZero() {
			t := cert.LastRenewedAt
			rec.LastRenewedAt = &t
		}
		if !cert.LastCheckAt.IsZero() {
			t := cert.LastCheckAt
			rec.LastRenewalCheckAt = &t
		}
		_, _ = s.store.UpsertCertificate(ctx, rec)
	}

	return saved, nil
}

func (s *Service) loadOrInitConfig(ctx context.Context, orgID, serverID string) (ServerConfiguration, error) {
	cfg, err := s.store.GetServerConfig(ctx, orgID, serverID)
	if err == nil {
		return cfg, nil
	}
	if !errors.Is(err, ErrConfigNotFound) {
		return ServerConfiguration{}, err
	}
	return ServerConfiguration{
		ServerID:       serverID,
		OrganizationID: orgID,
		DesiredState: contracts.ServerBaselineSnapshot{
			ServerID: serverID,
		},
		ObservedState: contracts.ServerBaselineSnapshot{
			ServerID: serverID,
		},
	}, nil
}

func (s *Service) currentSSHState(ctx context.Context, srv servers.Server) (contracts.SSHPolicyState, ServerConfiguration, error) {
	cfg, err := s.loadOrInitConfig(ctx, srv.OrganizationID, srv.ID)
	if err != nil {
		return contracts.SSHPolicyState{}, ServerConfiguration{}, err
	}
	state := cfg.ObservedState.SSH
	if state.Port == 0 {
		state.Port = srv.SSHPort
	}
	if state.Port == 0 {
		state.Port = 22
	}
	if state.ActiveSSHPort == 0 {
		state.ActiveSSHPort = state.Port
	}
	if state.ActiveSSHUser == "" {
		state.ActiveSSHUser = srv.SSHUser
	}
	if state.AuthorizedKeyCount == 0 {
		keys, err := s.store.ListSSHKeys(ctx, srv.OrganizationID, srv.ID)
		if err != nil {
			return contracts.SSHPolicyState{}, ServerConfiguration{}, err
		}
		verifiedCount := 0
		for _, k := range keys {
			if k.Verified {
				verifiedCount++
			}
		}
		state.AuthorizedKeyCount = verifiedCount
	}
	return state, cfg, nil
}

func (s *Service) currentFirewallState(ctx context.Context, srv servers.Server) ([]contracts.FirewallRuleSpec, int, ServerConfiguration, error) {
	cfg, err := s.loadOrInitConfig(ctx, srv.OrganizationID, srv.ID)
	if err != nil {
		return nil, 0, ServerConfiguration{}, err
	}

	rules := cloneFirewallRules(cfg.ObservedState.Firewall.Rules)
	if len(rules) == 0 {
		storedRules, err := s.store.ListFirewallRules(ctx, srv.OrganizationID, srv.ID)
		if err != nil {
			return nil, 0, ServerConfiguration{}, err
		}
		for _, r := range storedRules {
			if !r.Enabled {
				continue
			}
			rules = append(rules, contracts.FirewallRuleSpec{
				Direction:   r.Direction,
				Action:      r.Action,
				Protocol:    r.Protocol,
				Port:        r.Port,
				SourceCIDR:  r.SourceCIDR,
				IPv6:        r.IPv6,
				Description: r.Description,
			})
		}
	}

	sshPort := cfg.ObservedState.SSH.ActiveSSHPort
	if sshPort == 0 {
		sshPort = cfg.ObservedState.SSH.Port
	}
	if sshPort == 0 {
		sshPort = srv.SSHPort
	}
	if sshPort == 0 {
		sshPort = 22
	}
	return rules, sshPort, cfg, nil
}

func (s *Service) enqueueOp(
	ctx context.Context,
	srv servers.Server,
	opType contracts.OperationType,
	idempotencyKey string,
	confirmationID string,
	payload any,
	redactedParams map[string]any,
	actor auth.Actor,
) (operations.Operation, error) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return operations.Operation{}, fmt.Errorf("marshal %s payload: %w", opType, err)
	}
	if strings.TrimSpace(idempotencyKey) == "" {
		idempotencyKey = fmt.Sprintf("%s:%s:%s", opType, srv.ID, newUUID())
	}

	op, _, err := s.ops.Enqueue(ctx, operations.CreateRequest{
		OrganizationID:     srv.OrganizationID,
		ProjectID:          srv.ProjectID,
		ServerID:           srv.ID,
		ResourceLockKey:    "server:" + srv.ID,
		Type:               opType,
		IdempotencyKey:     idempotencyKey,
		Payload:            rawPayload,
		ParamsForRedaction: redactedParams,
		CreatedByUserID:    actor.UserID,
		ActorRole:          actor.Role,
		ConfirmationID:     confirmationID,
	})
	return op, err
}

func (s *Service) recordAudit(ctx context.Context, ev audit.Event) {
	if s.audit == nil {
		return
	}
	_, _ = s.audit.Record(ctx, ev)
}

func validateCertEmail(email string) error {
	if email == "" || len(email) > 254 {
		return fmt.Errorf("invalid email %q", email)
	}
	if strings.ContainsAny(email, "\r\n\t ;|&$`><()\\") {
		return fmt.Errorf("invalid email %q", email)
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || !strings.Contains(addr.Address, "@") {
		return fmt.Errorf("invalid email %q", email)
	}
	return nil
}

func upsertDesiredCertState(existing []contracts.CertificateState, next contracts.CertificateState) []contracts.CertificateState {
	out := make([]contracts.CertificateState, 0, len(existing)+1)
	replaced := false
	for _, c := range existing {
		if strings.EqualFold(c.Domain, next.Domain) {
			out = append(out, next)
			replaced = true
			continue
		}
		out = append(out, c)
	}
	if !replaced {
		out = append(out, next)
	}
	return out
}

func stateRef(prefix string, v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return prefix + ":unknown"
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%s:%s", prefix, hex.EncodeToString(sum[:8]))
}

func nonEmptyString(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return fallback
}

func nonNilSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
