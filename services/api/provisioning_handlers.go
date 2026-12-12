package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/godeploy/godeploy/apps/web"
	"github.com/godeploy/godeploy/internal/applications"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/organizations"
	"github.com/godeploy/godeploy/internal/projects"
	"github.com/godeploy/godeploy/internal/provisioning"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

func (s *APIServer) handleGetServerProvisioning(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAuditView, auth.Scope{OrganizationID: orgID}, "provisioning.get", "server_configuration", serverID)
	if !ok {
		return
	}

	baseline, err := s.provSvc.GetBaseline(r.Context(), orgID, serverID, actor)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, baseline)
}

func (s *APIServer) handleRecordObservedBaseline(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-observed") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "provisioning.observed.record", "server_configuration", serverID); !ok {
		return
	}

	var snapshot contracts.ServerBaselineSnapshot
	if err := decodeJSON(r, &snapshot); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg, err := s.provSvc.RecordObservedBaseline(r.Context(), orgID, serverID, snapshot)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *APIServer) handleCreateLinuxUser(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-create-user") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}, "server.user.create", "linux_user", serverID)
	if !ok {
		return
	}

	var req contracts.ServerCreateUserPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	op, err := s.provSvc.CreateLinuxUserAndEnqueue(r.Context(), orgID, serverID, req, actor)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
	})
}

func (s *APIServer) handleAddSSHKey(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-add-ssh-key") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}, "server.ssh_key.add", "ssh_key", serverID)
	if !ok {
		return
	}

	var req contracts.ServerAddSSHKeyPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	op, err := s.provSvc.AddSSHKeyAndEnqueue(r.Context(), orgID, serverID, req, actor)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
	})
}

func (s *APIServer) handlePreviewSSHPolicy(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}, "server.ssh_policy.preview", "server_configuration", serverID)
	if !ok {
		return
	}

	var req contracts.ServerSSHPolicyPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	preview, err := s.provSvc.PreviewSSHPolicy(r.Context(), orgID, serverID, req, actor)
	if err != nil {
		if errors.Is(err, provisioning.ErrSSHLockoutRisk) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   err.Error(),
				"preview": preview,
			})
			return
		}
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *APIServer) handleApplySSHPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-apply-ssh-policy") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}, "server.ssh_policy.apply", "server_configuration", serverID)
	if !ok {
		return
	}

	var req struct {
		Port                   int                               `json:"port"`
		PermitRootLogin        string                            `json:"permit_root_login"`
		PasswordAuthentication bool                              `json:"password_authentication"`
		PubkeyAuthentication   bool                              `json:"pubkey_authentication"`
		KeyAuthVerified        bool                              `json:"key_auth_verified"`
		Confirmed              bool                              `json:"confirmed"`
		ConfirmationID         string                            `json:"confirmation_id"`
		PreserveUser           string                            `json:"preserve_user"`
		Policy                 *contracts.ServerSSHPolicyPayload `json:"policy"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	policy := contracts.ServerSSHPolicyPayload{
		Port:                   req.Port,
		PermitRootLogin:        req.PermitRootLogin,
		PasswordAuthentication: req.PasswordAuthentication,
		PubkeyAuthentication:   req.PubkeyAuthentication,
		KeyAuthVerified:        req.KeyAuthVerified,
		Confirmed:              req.Confirmed,
		PreserveUser:           req.PreserveUser,
	}
	if req.Policy != nil {
		policy = *req.Policy
	}

	op, preview, err := s.provSvc.ApplySSHPolicy(r.Context(), orgID, serverID, policy, req.Confirmed, req.ConfirmationID, actor)
	if err != nil {
		if errors.Is(err, provisioning.ErrSSHLockoutRisk) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   err.Error(),
				"preview": preview,
			})
			return
		}
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
		"preview":      preview,
	})
}

func (s *APIServer) handlePreviewFirewall(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}, "firewall.preview", "firewall_rules", serverID)
	if !ok {
		return
	}

	var req struct {
		Rules []contracts.FirewallRuleSpec `json:"rules"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	preview, err := s.provSvc.PreviewFirewall(r.Context(), orgID, serverID, req.Rules, actor)
	if err != nil {
		if errors.Is(err, provisioning.ErrFirewallLockoutRisk) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   err.Error(),
				"preview": preview,
			})
			return
		}
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *APIServer) handleApplyFirewall(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-apply-firewall") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerSSHFirewall, auth.Scope{OrganizationID: orgID}, "firewall.apply", "firewall_rules", serverID)
	if !ok {
		return
	}

	var req struct {
		Rules          []contracts.FirewallRuleSpec `json:"rules"`
		Confirmed      bool                         `json:"confirmed"`
		ConfirmationID string                       `json:"confirmation_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	op, preview, err := s.provSvc.ApplyFirewall(r.Context(), orgID, serverID, req.Rules, req.Confirmed, req.ConfirmationID, actor)
	if err != nil {
		if errors.Is(err, provisioning.ErrFirewallLockoutRisk) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   err.Error(),
				"preview": preview,
			})
			return
		}
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
		"preview":      preview,
	})
}

func (s *APIServer) handleInstallDocker(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-install-docker") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "server.docker.install", "server_configuration", serverID)
	if !ok {
		return
	}

	var req contracts.ServerInstallDockerPayload
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	op, err := s.provSvc.InstallDockerAndEnqueue(r.Context(), orgID, serverID, req, actor)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
	})
}

func (s *APIServer) handleDockerCleanupPreview(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "server.docker.cleanup_preview", "server_configuration", serverID); !ok {
		return
	}

	if _, err := s.serverSvc.GetServer(r.Context(), orgID, serverID); err != nil {
		s.writeProvisioningError(w, err)
		return
	}

	var req struct {
		Containers []provisioning.DockerResourceItem `json:"containers"`
		Images     []provisioning.DockerResourceItem `json:"images"`
		Volumes    []provisioning.DockerResourceItem `json:"volumes"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	preview := provisioning.BuildDockerCleanupPreview(req.Containers, req.Images, req.Volumes)
	writeJSON(w, http.StatusOK, preview)
}

func (s *APIServer) handleInstallNginx(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-install-nginx") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "nginx.install", "server_configuration", serverID)
	if !ok {
		return
	}

	var req contracts.NginxInstallPayload
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	op, err := s.provSvc.InstallNginxAndEnqueue(r.Context(), orgID, serverID, req, actor)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
	})
}

func (s *APIServer) handleConfigureNginxSite(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-nginx-site") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "nginx.site.configure", "nginx_site", serverID)
	if !ok {
		return
	}

	var req contracts.NginxConfigureSitePayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	op, err := s.provSvc.ConfigureNginxSiteAndEnqueue(r.Context(), orgID, serverID, req, actor)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
	})
}

func (s *APIServer) handleDomainDNSPreflight(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision,
		auth.Scope{OrganizationID: orgID}, "domain.dns_preflight", "domain", serverID); !ok {
		return
	}
	var req struct {
		Domain string `json:"domain"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	result, err := s.provSvc.PreflightDomainDNS(r.Context(), orgID, serverID, req.Domain)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *APIServer) handleDomainPortReachability(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision,
		auth.Scope{OrganizationID: orgID}, "domain.port_reachability", "domain", serverID); !ok {
		return
	}
	var req struct {
		Domain string `json:"domain"`
		Ports  []int  `json:"ports"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	result, err := s.provSvc.CheckDomainReachability(r.Context(), orgID, serverID, req.Domain, req.Ports)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *APIServer) handleIssueCertificate(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-cert-issue") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "certificate.issue", "certificate", serverID)
	if !ok {
		return
	}

	var req contracts.CertificateIssuePayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	op, err := s.provSvc.IssueCertificateAndEnqueue(r.Context(), orgID, serverID, req, actor)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
	})
}

func (s *APIServer) handleTestCertificateRenewal(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "prov-cert-renew-test") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "certificate.renew_test", "certificate", serverID)
	if !ok {
		return
	}

	var req contracts.CertificateRenewTestPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	op, err := s.provSvc.TestCertificateRenewalAndEnqueue(r.Context(), orgID, serverID, req, actor)
	if err != nil {
		s.writeProvisioningError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"operation_id": op.ID,
		"state":        op.State,
		"operation":    op,
	})
}

func (s *APIServer) writeProvisioningError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, servers.ErrServerNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, auth.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, provisioning.ErrConfirmationRequired),
		errors.Is(err, provisioning.ErrSSHLockoutRisk),
		errors.Is(err, provisioning.ErrFirewallLockoutRisk):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

type webServerAdapter struct {
	authSvc        *auth.Service
	orgSvc         *organizations.Service
	projectSvc     *projects.Service
	applicationSvc *applications.Service
	serverSvc      *servers.Service
	provSvc        *provisioning.Service
}

func (a *webServerAdapter) ListServers(ctx context.Context, r *http.Request) ([]web.ServerSummaryView, error) {
	rawToken := extractToken(r)
	if rawToken == "" {
		return nil, nil
	}
	user, sess, err := a.authSvc.Authenticate(ctx, rawToken)
	if err != nil {
		return nil, web.ErrUnauthorized
	}
	orgs, err := a.orgSvc.ListForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	var out []web.ServerSummaryView
	for _, org := range orgs {
		mem, memErr := a.orgSvc.GetMembership(ctx, org.ID, user.ID)
		if memErr != nil {
			continue
		}
		actor := auth.Actor{
			UserID:         user.ID,
			Email:          user.Email,
			DisplayName:    user.DisplayName,
			SessionID:      sess.ID,
			OrganizationID: org.ID,
			Role:           mem.Role,
		}
		if err := auth.Authorize(actor, auth.PermAuditView, auth.Scope{OrganizationID: org.ID}); err != nil {
			continue
		}
		srvs, err := a.serverSvc.ListServers(ctx, org.ID)
		if err != nil {
			return nil, err
		}
		for _, srv := range srvs {
			out = append(out, toServerSummaryView(srv))
		}
	}
	return out, nil
}

func (a *webServerAdapter) ListApplications(ctx context.Context, r *http.Request) ([]web.ApplicationSummaryView, error) {
	rawToken := extractToken(r)
	if rawToken == "" {
		return nil, web.ErrUnauthorized
	}
	user, sess, err := a.authSvc.Authenticate(ctx, rawToken)
	if err != nil {
		return nil, web.ErrUnauthorized
	}
	orgs, err := a.orgSvc.ListForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	out := make([]web.ApplicationSummaryView, 0)
	for _, org := range orgs {
		membership, err := a.orgSvc.GetMembership(ctx, org.ID, user.ID)
		if err != nil {
			continue
		}
		assigned, err := a.projectSvc.ListAssignedProjectIDs(ctx, org.ID, user.ID)
		if err != nil {
			return nil, err
		}
		actor := auth.Actor{
			UserID: user.ID, Email: user.Email, DisplayName: user.DisplayName,
			SessionID: sess.ID, OrganizationID: org.ID, Role: membership.Role,
			AssignedProjects: assigned,
		}
		projectList, err := a.projectSvc.List(ctx, org.ID)
		if err != nil {
			return nil, err
		}
		for _, project := range projectList {
			if err := auth.Authorize(actor, auth.PermAppView, auth.Scope{
				OrganizationID: org.ID,
				ProjectID:      project.ID,
			}); err != nil {
				continue
			}
			appList, err := a.applicationSvc.List(ctx, org.ID, project.ID)
			if err != nil {
				return nil, err
			}
			for _, app := range appList {
				out = append(out, web.ApplicationSummaryView{
					ID: app.ID, Name: app.Name, Slug: app.Slug, Project: project.Name,
					ServerID: app.ServerID, Branch: app.Branch, RepositoryURL: app.RepositoryURL,
					BuildMode: app.BuildMode, ImageRef: app.ImageRef, ContainerPort: app.ContainerPort,
				})
			}
		}
	}
	return out, nil
}

func (a *webServerAdapter) GetServerBaseline(ctx context.Context, r *http.Request, serverID string) (web.ServerDetailView, error) {
	rawToken := extractToken(r)
	if rawToken == "" {
		return web.ServerDetailView{}, web.ErrUnauthorized
	}
	user, sess, err := a.authSvc.Authenticate(ctx, rawToken)
	if err != nil {
		return web.ServerDetailView{}, web.ErrUnauthorized
	}
	orgs, err := a.orgSvc.ListForUser(ctx, user.ID)
	if err != nil {
		return web.ServerDetailView{}, err
	}

	for _, org := range orgs {
		srv, err := a.serverSvc.GetServer(ctx, org.ID, serverID)
		if err != nil {
			continue
		}
		mem, memErr := a.orgSvc.GetMembership(ctx, org.ID, user.ID)
		if memErr != nil {
			continue
		}
		assigned, _ := a.projectSvc.ListAssignedProjectIDs(ctx, org.ID, user.ID)
		actor := auth.Actor{
			UserID:           user.ID,
			Email:            user.Email,
			DisplayName:      user.DisplayName,
			SessionID:        sess.ID,
			OrganizationID:   org.ID,
			Role:             mem.Role,
			AssignedProjects: assigned,
		}
		baseline, err := a.provSvc.GetBaseline(ctx, org.ID, serverID, actor)
		if err != nil {
			return web.ServerDetailView{}, err
		}
		return toServerDetailView(srv, baseline), nil
	}
	return web.ServerDetailView{}, web.ErrNotFound
}

func toServerSummaryView(srv servers.Server) web.ServerSummaryView {
	hb := ""
	if srv.LastHeartbeatAt != nil {
		hb = srv.LastHeartbeatAt.UTC().Format(time.RFC3339)
	}
	return web.ServerSummaryView{
		ID:              srv.ID,
		OrganizationID:  srv.OrganizationID,
		Name:            srv.Name,
		Host:            srv.Host,
		SSHPort:         srv.SSHPort,
		SSHUser:         srv.SSHUser,
		State:           string(srv.State),
		OSDistro:        srv.OSDistro,
		OSVersion:       srv.OSVersion,
		Arch:            srv.Arch,
		AgentVersion:    srv.AgentVersion,
		LastHeartbeatAt: hb,
		CPUCores:        srv.CPUCores,
		MemoryBytes:     srv.MemoryBytes,
		DiskTotalBytes:  srv.DiskTotalBytes,
		DiskFreeBytes:   srv.DiskFreeBytes,
	}
}

func toServerDetailView(srv servers.Server, b provisioning.BaselineView) web.ServerDetailView {
	keys := make([]web.SSHKeySummaryView, 0, len(b.SSHKeys))
	for _, k := range b.SSHKeys {
		keys = append(keys, web.SSHKeySummaryView{
			Username:    k.Username,
			Fingerprint: k.Fingerprint,
			Comment:     k.Comment,
			Verified:    k.Verified,
		})
	}

	rules := b.Observed.Firewall.Rules
	if len(rules) == 0 {
		rules = b.Desired.Firewall.Rules
	}
	if len(rules) == 0 && len(b.Rules) > 0 {
		rules = make([]contracts.FirewallRuleSpec, 0, len(b.Rules))
		for _, r := range b.Rules {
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

	sites := make([]web.NginxSiteView, 0, len(b.Sites))
	for _, st := range b.Sites {
		sites = append(sites, web.NginxSiteView{
			Domain:       st.Domain,
			UpstreamPort: st.UpstreamPort,
			EnableHTTPS:  st.EnableHTTPS,
			Managed:      st.Managed,
			ConfigPath:   st.ConfigPath,
		})
	}

	certs := make([]web.CertificateView, 0, len(b.Certificates))
	for _, c := range b.Certificates {
		exp := ""
		if c.ExpiresAt != nil {
			exp = c.ExpiresAt.UTC().Format(time.RFC3339)
		}
		certs = append(certs, web.CertificateView{
			Domain:    c.Domain,
			Issuer:    c.Issuer,
			Status:    c.Status,
			Staging:   c.Staging,
			ExpiresAt: exp,
			LastError: c.LastError,
		})
	}

	keyCount := b.Desired.SSH.AuthorizedKeyCount
	if len(keys) > keyCount {
		keyCount = len(keys)
	}

	return web.ServerDetailView{
		Server:                toServerSummaryView(srv),
		DesiredSSH:            b.Desired.SSH,
		ObservedSSH:           b.Observed.SSH,
		AuthorizedKeyCount:    keyCount,
		SSHKeys:               keys,
		DesiredFirewall:       b.Desired.Firewall,
		ObservedFirewall:      b.Observed.Firewall,
		FirewallRules:         rules,
		DockerLoopbackWarning: provisioning.DockerLoopbackWarning,
		DesiredDocker:         b.Desired.Docker,
		ObservedDocker:        b.Observed.Docker,
		DesiredNginx:          b.Desired.Nginx,
		ObservedNginx:         b.Observed.Nginx,
		NginxSites:            sites,
		Certificates:          certs,
	}
}
