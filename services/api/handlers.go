package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/godeploy/godeploy/internal/applications"
	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/backups"
	"github.com/godeploy/godeploy/internal/deployments"
	"github.com/godeploy/godeploy/internal/logging"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/organizations"
	"github.com/godeploy/godeploy/internal/projects"
	"github.com/godeploy/godeploy/internal/providers"
	"github.com/godeploy/godeploy/internal/provisioning"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

const sessionCookieName = "godeploy_session"

// APIServer wires Phase 2+ authentication, workspace tenancy, RBAC, rate limiting, operations, servers, provisioning, and audit handlers.
type APIServer struct {
	env              string
	logger           *slog.Logger
	authSvc          *auth.Service
	orgSvc           *organizations.Service
	projectSvc       *projects.Service
	applicationSvc   *applications.Service
	deploymentSvc    *deployments.Service
	auditRec         *audit.Recorder
	auditStore       audit.Store
	opsEngine        *operations.Engine
	serverSvc        *servers.Service
	provSvc          *provisioning.Service
	providerSvc      *providers.Service
	backupStore      backups.Store
	authLimiter      *auth.RateLimiter
	sensitiveLimiter *auth.RateLimiter
}

// NewAPIServer constructs an APIServer with the provided domain services.
func NewAPIServer(
	env string,
	logger *slog.Logger,
	authSvc *auth.Service,
	orgSvc *organizations.Service,
	projectSvc *projects.Service,
	auditStore audit.Store,
	opsEngine *operations.Engine,
	serverSvc *servers.Service,
	provSvc *provisioning.Service,
	authLimiter *auth.RateLimiter,
	sensitiveLimiter *auth.RateLimiter,
) *APIServer {
	if authLimiter == nil {
		authLimiter = auth.NewRateLimiter(15, time.Minute)
	}
	if sensitiveLimiter == nil {
		sensitiveLimiter = auth.NewRateLimiter(30, time.Minute)
	}
	if opsEngine == nil {
		opsEngine = operations.NewEngine(operations.EngineConfig{
			Store:            operations.NewMemoryStore(),
			AuditStore:       auditStore,
			PayloadValidator: contracts.ValidatePayload,
		})
	}
	if serverSvc == nil {
		ca, err := servers.NewInternalCA("", 0)
		if err != nil {
			panic(fmt.Sprintf("initialize internal CA: %v", err))
		}
		serverSvc, err = servers.NewService(servers.ServiceConfig{
			Store:      servers.NewMemoryStore(),
			CA:         ca,
			Transport:  servers.NewOpenSSHTransport(),
			AuditStore: auditStore,
		})
		if err != nil {
			panic(fmt.Sprintf("initialize servers service: %v", err))
		}
	}
	if provSvc == nil {
		var err error
		provSvc, err = provisioning.NewService(provisioning.ServiceConfig{
			Store:      provisioning.NewMemoryStore(),
			Servers:    serverSvc,
			Operations: opsEngine,
			AuditStore: auditStore,
		})
		if err != nil {
			panic(fmt.Sprintf("initialize provisioning service: %v", err))
		}
	}
	return &APIServer{
		env:              env,
		logger:           logger,
		authSvc:          authSvc,
		orgSvc:           orgSvc,
		projectSvc:       projectSvc,
		auditRec:         audit.NewRecorder(auditStore),
		auditStore:       auditStore,
		opsEngine:        opsEngine,
		deploymentSvc:    deployments.NewService(deployments.NewMemoryStore()),
		serverSvc:        serverSvc,
		provSvc:          provSvc,
		backupStore:      backups.NewMemoryStore(),
		authLimiter:      authLimiter,
		sensitiveLimiter: sensitiveLimiter,
	}
}

// Register attaches all control-plane and agent-gateway API routes onto mux.
func (s *APIServer) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/register", s.handleRegister)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/mfa/verify", s.handleMFAVerify)
	mux.HandleFunc("POST /api/v1/auth/mfa/enroll", s.handleMFAEnroll)
	mux.HandleFunc("POST /api/v1/auth/mfa/confirm", s.handleMFAConfirm)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/sessions", s.handleListSessions)
	mux.HandleFunc("DELETE /api/v1/auth/sessions/{sessionID}", s.handleRevokeSession)
	mux.HandleFunc("POST /api/v1/auth/sessions/revoke-all", s.handleRevokeAllSessions)

	mux.HandleFunc("POST /api/v1/orgs", s.handleCreateOrg)
	mux.HandleFunc("GET /api/v1/orgs", s.handleListOrgs)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/members", s.handleListMembers)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/invitations", s.handleCreateInvitation)
	mux.HandleFunc("POST /api/v1/invitations/accept", s.handleAcceptInvitation)
	mux.HandleFunc("PATCH /api/v1/orgs/{orgID}/members/{userID}", s.handleUpdateMemberRole)
	mux.HandleFunc("DELETE /api/v1/orgs/{orgID}/members/{userID}", s.handleRemoveMember)

	mux.HandleFunc("POST /api/v1/orgs/{orgID}/projects", s.handleCreateProject)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/projects", s.handleListProjects)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/projects/{projectID}/assignments", s.handleAssignProjectMember)

	mux.HandleFunc("POST /api/v1/orgs/{orgID}/projects/{projectID}/applications", s.handleCreateApplication)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/applications", s.handleListApplications)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/applications/{applicationID}", s.handleGetApplication)
	mux.HandleFunc("PUT /api/v1/orgs/{orgID}/applications/{applicationID}", s.handleUpdateApplication)
	mux.HandleFunc("PUT /api/v1/orgs/{orgID}/applications/{applicationID}/domains", s.handleUpdateApplicationDomains)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/applications/{applicationID}/domains/configure", s.handleConfigureApplicationDomains)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/applications/{applicationID}/environments/{environment}", s.handleGetApplicationEnvironment)
	mux.HandleFunc("PUT /api/v1/orgs/{orgID}/applications/{applicationID}/environments/{environment}", s.handleSaveApplicationEnvironment)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/applications/{applicationID}/backups", s.handleCreateApplicationBackup)
	mux.HandleFunc("PUT /api/v1/orgs/{orgID}/applications/{applicationID}/backup-schedule", s.handleUpsertApplicationBackupSchedule)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/applications/{applicationID}/backup-schedule", s.handleGetApplicationBackupSchedule)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/applications/{applicationID}/backups/restore-preview", s.handlePreviewApplicationBackupRestore)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/applications/{applicationID}/backups/restore", s.handleRestoreApplicationBackup)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/applications/{applicationID}/deployments", s.handleCreateDeployment)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/applications/{applicationID}/deployments", s.handleListDeployments)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/applications/{applicationID}/deployments/{deploymentID}/rollback", s.handleRollbackDeployment)

	mux.HandleFunc("POST /api/v1/orgs/{orgID}/providers/github/connect", s.handleConnectGitHub)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/providers", s.handleListProviders)
	mux.HandleFunc("DELETE /api/v1/orgs/{orgID}/providers/{connectionID}", s.handleRevokeProvider)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/providers/{connectionID}/repositories", s.handleRegisterRepository)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/repositories", s.handleListRepositories)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/providers/{connectionID}/webhook", s.handleGitHubWebhook)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/repositories/{repositoryID}/releases", s.handleRecordRelease)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/releases", s.handleListReleases)

	mux.HandleFunc("POST /api/v1/orgs/{orgID}/builds", s.handleCreateBuild)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/builds/{buildID}/publish", s.handlePublishBuild)

	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers", s.handleRegisterServer)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/servers", s.handleListServers)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/servers/{serverID}", s.handleGetServer)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/preflight", s.handleServerPreflight)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/bootstrap", s.handleServerBootstrap)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/agent/revoke", s.handleRevokeServerAgent)

	mux.HandleFunc("GET /api/v1/orgs/{orgID}/servers/{serverID}/provisioning", s.handleGetServerProvisioning)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/provisioning/observed", s.handleRecordObservedBaseline)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/ssh/users", s.handleCreateLinuxUser)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/ssh/keys", s.handleAddSSHKey)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/ssh/policy/preview", s.handlePreviewSSHPolicy)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/ssh/policy/apply", s.handleApplySSHPolicy)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/firewall/preview", s.handlePreviewFirewall)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/firewall/apply", s.handleApplyFirewall)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/docker/install", s.handleInstallDocker)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/docker/cleanup-preview", s.handleDockerCleanupPreview)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/nginx/install", s.handleInstallNginx)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/nginx/sites", s.handleConfigureNginxSite)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/domains/preflight", s.handleDomainDNSPreflight)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/domains/reachability", s.handleDomainPortReachability)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/certificates/issue", s.handleIssueCertificate)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/servers/{serverID}/certificates/renew-test", s.handleTestCertificateRenewal)

	mux.HandleFunc("POST /api/v1/orgs/{orgID}/operations", s.handleCreateOperation)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/operations", s.handleListOperations)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/operations/{opID}", s.handleGetOperation)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/operations/{opID}/logs", s.handleGetOperationLogs)
	mux.HandleFunc("POST /api/v1/orgs/{orgID}/operations/{opID}/cancel", s.handleCancelOperation)
	mux.HandleFunc("GET /api/v1/orgs/{orgID}/audit", s.handleListAudit)

	mux.HandleFunc("POST /agent/v1/enroll", s.handleAgentEnroll)
	mux.HandleFunc("POST /agent/v1/heartbeat", s.handleAgentHeartbeat)
	mux.HandleFunc("POST /agent/v1/operations/poll", s.handleAgentPoll)
	mux.HandleFunc("POST /agent/v1/operations/{opID}/result", s.handleAgentResult)
}

func (s *APIServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.authLimiter, "register") {
		return
	}
	var req struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		OrgSlug     string `json:"org_slug"`
		OrgName     string `json:"org_name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, err := s.authSvc.Register(r.Context(), req.Email, req.DisplayName, req.Password)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrUserExists) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}

	slug := strings.TrimSpace(req.OrgSlug)
	if slug == "" {
		slug = "ws-" + user.ID[:8]
	}
	orgName := strings.TrimSpace(req.OrgName)
	if orgName == "" {
		orgName = user.DisplayName + " Workspace"
	}
	org, _, err := s.orgSvc.Create(r.Context(), user.ID, slug, orgName)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	sess, rawToken, err := s.authSvc.IssueSession(r.Context(), user.ID, clientIP(r), r.UserAgent())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	s.recordAudit(r, audit.Event{
		OrganizationID: org.ID,
		ActorUserID:    user.ID,
		ActorRole:      contracts.RoleOwner,
		SessionID:      sess.ID,
		Action:         "user.registered",
		ResourceType:   "organization",
		ResourceID:     org.ID,
		Outcome:        audit.OutcomeSucceeded,
	})

	s.setSessionCookie(w, rawToken, sess.ExpiresAt)
	writeJSON(w, http.StatusCreated, map[string]any{
		"user":         user,
		"organization": org,
		"session":      sess,
		"token":        rawToken,
	})
}

func (s *APIServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.authLimiter, "login") {
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	// Browsers submit the login form as application/x-www-form-urlencoded while
	// API clients send JSON. Support both so the web console can sign in.
	fromForm := isFormRequest(r)
	if fromForm {
		if err := r.ParseForm(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid form body")
			return
		}
		req.Email = r.PostFormValue("email")
		req.Password = r.PostFormValue("password")
	} else if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, sess, rawToken, err := s.authSvc.Login(r.Context(), req.Email, req.Password, clientIP(r), r.UserAgent())
	if errors.Is(err, auth.ErrMFAChallengeRequired) {
		challenge, challengeErr := s.authSvc.BeginMFAChallenge(user, clientIP(r), r.UserAgent())
		if challengeErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to create MFA challenge")
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"mfa_required": true, "challenge": challenge})
		return
	}
	if err != nil {
		if fromForm {
			http.Redirect(w, r, "/login?error=invalid_credentials", http.StatusSeeOther)
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	orgs, _ := s.orgSvc.ListForUser(r.Context(), user.ID)
	if len(orgs) > 0 {
		mem, memErr := s.orgSvc.GetMembership(r.Context(), orgs[0].ID, user.ID)
		role := contracts.RoleReadOnly
		if memErr == nil {
			role = mem.Role
		}
		s.recordAudit(r, audit.Event{
			OrganizationID: orgs[0].ID,
			ActorUserID:    user.ID,
			ActorRole:      role,
			SessionID:      sess.ID,
			Action:         "auth.login",
			ResourceType:   "session",
			ResourceID:     sess.ID,
			Outcome:        audit.OutcomeSucceeded,
		})
	}

	s.setSessionCookie(w, rawToken, sess.ExpiresAt)
	if fromForm {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":    user,
		"session": sess,
		"token":   rawToken,
	})
}

func (s *APIServer) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	secret, recoveryCodes, err := s.authSvc.BeginMFAEnrollment(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin MFA enrollment")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":         secret,
		"recovery_codes": recoveryCodes,
		"issuer":         "GoDeploy",
		"account":        user.Email,
	})
}

func (s *APIServer) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.authSvc.ConfirmMFAEnrollment(r.Context(), user.ID, req.Code); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid TOTP confirmation code")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mfa_enabled": true})
}

func (s *APIServer) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.authLimiter, "mfa_verify") {
		return
	}
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	user, sess, rawToken, err := s.authSvc.CompleteMFAChallenge(r.Context(), req.Challenge, req.Code)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid MFA challenge or code")
		return
	}
	orgs, _ := s.orgSvc.ListForUser(r.Context(), user.ID)
	if len(orgs) > 0 {
		mem, memErr := s.orgSvc.GetMembership(r.Context(), orgs[0].ID, user.ID)
		role := contracts.RoleReadOnly
		if memErr == nil {
			role = mem.Role
		}
		s.recordAudit(r, audit.Event{
			OrganizationID: orgs[0].ID,
			ActorUserID:    user.ID,
			ActorRole:      role,
			SessionID:      sess.ID,
			Action:         "auth.mfa.login",
			ResourceType:   "session",
			ResourceID:     sess.ID,
			Outcome:        audit.OutcomeSucceeded,
		})
	}
	s.setSessionCookie(w, rawToken, sess.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]any{"user": user, "session": sess, "token": rawToken})
}

func (s *APIServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	user, sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if err := s.authSvc.RevokeSession(r.Context(), user.ID, sess.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke session")
		return
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *APIServer) handleListSessions(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	sessions, err := s.authSvc.ListSessions(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list sessions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *APIServer) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "revoke-session") {
		return
	}
	user, _, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	sessionID := r.PathValue("sessionID")
	if err := s.authSvc.RevokeSession(r.Context(), user.ID, sessionID); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "session_id": sessionID})
}

func (s *APIServer) handleRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "revoke-all-sessions") {
		return
	}
	user, _, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if err := s.authSvc.RevokeAllSessions(r.Context(), user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke sessions")
		return
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "all_sessions_revoked"})
}

func (s *APIServer) handleCreateOrg(w http.ResponseWriter, r *http.Request) {
	user, sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	org, mem, err := s.orgSvc.Create(r.Context(), user.ID, req.Slug, req.Name)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, organizations.ErrSlugTaken) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: org.ID,
		ActorUserID:    user.ID,
		ActorRole:      mem.Role,
		SessionID:      sess.ID,
		Action:         "organization.create",
		ResourceType:   "organization",
		ResourceID:     org.ID,
		RedactedParams: map[string]any{"slug": org.Slug, "name": org.Name},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"organization": org, "membership": mem})
}

func (s *APIServer) handleListOrgs(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	orgs, err := s.orgSvc.ListForUser(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list organizations")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"organizations": orgs})
}

func (s *APIServer) handleListMembers(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAuditView, auth.Scope{OrganizationID: orgID}, "members.list", "organization", orgID)
	if !ok {
		return
	}
	_ = actor
	members, err := s.orgSvc.ListMemberships(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members})
}

func (s *APIServer) handleCreateInvitation(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "invite") {
		return
	}
	orgID := r.PathValue("orgID")
	var req struct {
		Email string         `json:"email"`
		Role  contracts.Role `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermOrgMemberInvite, auth.Scope{
		OrganizationID: orgID,
		TargetRole:     req.Role,
	}, "membership.invite", "invitation", orgID)
	if !ok {
		return
	}

	inv, rawToken, err := s.orgSvc.Invite(r.Context(), orgID, actor.UserID, req.Email, req.Role, 72*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "membership.invite",
		ResourceType:   "invitation",
		ResourceID:     inv.ID,
		RedactedParams: map[string]any{"email": inv.Email, "role": inv.Role},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"invitation": inv,
		"token":      rawToken,
	})
}

func (s *APIServer) handleAcceptInvitation(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "accept-invite") {
		return
	}
	user, sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	mem, err := s.orgSvc.AcceptInvitation(r.Context(), req.Token, user.ID, user.Email)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, organizations.ErrInvitationEmailDiff) {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: mem.OrganizationID,
		ActorUserID:    user.ID,
		ActorRole:      mem.Role,
		SessionID:      sess.ID,
		Action:         "membership.invite.accepted",
		ResourceType:   "membership",
		ResourceID:     mem.ID,
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]any{"membership": mem})
}

func (s *APIServer) handleUpdateMemberRole(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	targetUserID := r.PathValue("userID")
	var req struct {
		Role contracts.Role `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := s.orgSvc.GetMembership(r.Context(), orgID, targetUserID)
	if err != nil {
		// Enforce auth first so non-members cannot probe user existence.
		if _, ok := s.authorizeOrg(w, r, orgID, auth.PermOrgMemberManage, auth.Scope{
			OrganizationID: orgID,
			TargetRole:     req.Role,
		}, "membership.role.update", "membership", targetUserID); !ok {
			return
		}
		writeError(w, http.StatusNotFound, err.Error())
		return
	}

	targetRole := req.Role
	if existing.Role == contracts.RoleOwner {
		targetRole = contracts.RoleOwner
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermOrgMemberManage, auth.Scope{
		OrganizationID: orgID,
		TargetRole:     targetRole,
	}, "membership.role.update", "membership", targetUserID)
	if !ok {
		return
	}

	if err := s.orgSvc.UpdateRole(r.Context(), orgID, targetUserID, req.Role); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, organizations.ErrLastOwnerProtected) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "membership.role.update",
		ResourceType:   "membership",
		ResourceID:     targetUserID,
		BeforeRef:      string(existing.Role),
		AfterRef:       string(req.Role),
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated", "role": string(req.Role)})
}

func (s *APIServer) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	targetUserID := r.PathValue("userID")

	existing, err := s.orgSvc.GetMembership(r.Context(), orgID, targetUserID)
	if err != nil {
		if _, ok := s.authorizeOrg(w, r, orgID, auth.PermOrgMemberManage, auth.Scope{OrganizationID: orgID}, "membership.remove", "membership", targetUserID); !ok {
			return
		}
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermOrgMemberManage, auth.Scope{
		OrganizationID: orgID,
		TargetRole:     existing.Role,
	}, "membership.remove", "membership", targetUserID)
	if !ok {
		return
	}

	if err := s.orgSvc.RemoveMember(r.Context(), orgID, targetUserID); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, organizations.ErrLastOwnerProtected) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "membership.remove",
		ResourceType:   "membership",
		ResourceID:     targetUserID,
		BeforeRef:      string(existing.Role),
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

func (s *APIServer) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermProjectCreate, auth.Scope{OrganizationID: orgID}, "project.create", "project", orgID)
	if !ok {
		return
	}
	var req struct {
		Slug        string `json:"slug"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	proj, err := s.projectSvc.Create(r.Context(), orgID, req.Slug, req.Name, req.Description)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, projects.ErrSlugTaken) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ProjectID:      proj.ID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "project.create",
		ResourceType:   "project",
		ResourceID:     proj.ID,
		RedactedParams: map[string]any{"slug": proj.Slug, "name": proj.Name},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"project": proj})
}

func (s *APIServer) handleListProjects(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	user, sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveActor(r.Context(), user, sess, orgID)
	if err != nil {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	all, err := s.projectSvc.List(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list projects")
		return
	}
	if actor.Role == contracts.RoleDeveloper {
		filtered := make([]projects.Project, 0)
		for _, p := range all {
			if actor.AssignedProjects[p.ID] {
				filtered = append(filtered, p)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"projects": filtered})
		return
	}
	if err := auth.Authorize(actor, auth.PermProjectView, auth.Scope{OrganizationID: orgID}); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": all})
}

func (s *APIServer) handleAssignProjectMember(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	projectID := r.PathValue("projectID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermProjectManage, auth.Scope{
		OrganizationID: orgID,
		ProjectID:      projectID,
	}, "project.assign_user", "project", projectID)
	if !ok {
		return
	}
	var req struct {
		UserID string `json:"user_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.orgSvc.GetMembership(r.Context(), orgID, req.UserID); err != nil {
		writeError(w, http.StatusBadRequest, "target user is not a member of the organization")
		return
	}
	if err := s.projectSvc.AssignUser(r.Context(), orgID, projectID, req.UserID); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ProjectID:      projectID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "project.assign_user",
		ResourceType:   "project",
		ResourceID:     projectID,
		RedactedParams: map[string]any{"assigned_user_id": req.UserID},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "assigned"})
}

// handleCreateOperation validates typed operation schemas, enforces RBAC, and enqueues durable jobs.
func (s *APIServer) handleCreateOperation(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "create-operation") {
		return
	}
	orgID := r.PathValue("orgID")
	user, sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Type            contracts.OperationType `json:"type"`
		ProjectID       string                  `json:"project_id"`
		ServerID        string                  `json:"server_id"`
		ResourceLockKey string                  `json:"resource_lock_key"`
		IdempotencyKey  string                  `json:"idempotency_key"`
		TimeoutSeconds  int                     `json:"timeout_seconds"`
		ConfirmationID  string                  `json:"confirmation_id"`
		Payload         json.RawMessage         `json:"payload"`
		Params          map[string]any          `json:"params"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !req.Type.IsAllowlisted() {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("operation %q is not allowlisted", req.Type))
		return
	}

	actor, err := s.resolveActor(r.Context(), user, sess, orgID)
	if err != nil {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := auth.AuthorizeOperation(actor, req.Type, auth.Scope{
		OrganizationID: orgID,
		ProjectID:      req.ProjectID,
	}); err != nil {
		s.recordAudit(r, audit.Event{
			OrganizationID: orgID,
			ProjectID:      req.ProjectID,
			ServerID:       req.ServerID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "operation.create." + string(req.Type),
			ResourceType:   "operation",
			ResourceID:     req.ServerID,
			RedactedParams: redactRequestParams(req.Params, req.Payload),
			Outcome:        audit.OutcomeDenied,
			ErrorCode:      "forbidden",
		})
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if req.Type == contracts.OpApplicationDeploy || req.Type == contracts.OpApplicationRollback {
		writeError(w, http.StatusBadRequest, "application deployment operations must use the application deployments API")
		return
	}

	idempotencyKey := strings.TrimSpace(req.IdempotencyKey)
	if idempotencyKey == "" {
		idempotencyKey = newUUID()
	}

	payload := req.Payload
	if len(bytes.TrimSpace(payload)) == 0 && len(req.Params) > 0 {
		encoded, err := json.Marshal(req.Params)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid params payload")
			return
		}
		payload = encoded
	}

	retryable := contracts.IsRetryableOperation(req.Type)
	maxAttempts := 1
	if retryable {
		maxAttempts = 3
	}

	op, created, err := s.opsEngine.Enqueue(r.Context(), operations.CreateRequest{
		OrganizationID:     orgID,
		ProjectID:          req.ProjectID,
		ServerID:           req.ServerID,
		ResourceLockKey:    req.ResourceLockKey,
		Type:               req.Type,
		IdempotencyKey:     idempotencyKey,
		TimeoutSeconds:     req.TimeoutSeconds,
		Retryable:          retryable,
		MaxAttempts:        maxAttempts,
		Payload:            payload,
		ParamsForRedaction: req.Params,
		CreatedByUserID:    actor.UserID,
		ActorRole:          actor.Role,
		ConfirmationID:     req.ConfirmationID,
	})
	if err != nil {
		switch {
		case errors.Is(err, operations.ErrInvalidPayload),
			errors.Is(err, operations.ErrInvalidOperation),
			errors.Is(err, operations.ErrInvalidIdempotencyKey),
			errors.Is(err, operations.ErrInvalidOrganization):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, operations.ErrNotFound):
			writeError(w, http.StatusConflict, "idempotency key conflict")
		default:
			writeError(w, http.StatusInternalServerError, "failed to enqueue operation")
		}
		return
	}

	status := http.StatusAccepted
	if !created {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{
		"operation_id":    op.ID,
		"organization_id": op.OrganizationID,
		"type":            op.OperationType,
		"state":           op.State,
		"idempotency_key": op.IdempotencyKey,
		"redacted_params": op.RedactedInput,
		"redacted_input":  op.RedactedInput,
		"deduplicated":    !created,
	})
}

func (s *APIServer) handleListOperations(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAuditView, auth.Scope{OrganizationID: orgID}, "operations.list", "operation", orgID); !ok {
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = v
	}
	ops, err := s.opsEngine.ListByOrganization(r.Context(), orgID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list operations")
		return
	}
	if ops == nil {
		ops = []operations.Operation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"operations": ops})
}

func (s *APIServer) handleGetOperation(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	opID := r.PathValue("opID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAuditView, auth.Scope{OrganizationID: orgID}, "operations.get", "operation", opID); !ok {
		return
	}
	op, err := s.opsEngine.Get(r.Context(), orgID, opID)
	if err != nil {
		if errors.Is(err, operations.ErrNotFound) {
			writeError(w, http.StatusNotFound, "operation not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get operation")
		return
	}
	events, err := s.opsEngine.ListEvents(r.Context(), orgID, opID, 0)
	if err != nil && !errors.Is(err, operations.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "failed to list operation events")
		return
	}
	if events == nil {
		events = []operations.ProgressEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"operation_id":    op.ID,
		"id":              op.ID,
		"organization_id": op.OrganizationID,
		"type":            op.OperationType,
		"state":           op.State,
		"exit_code":       op.ExitCode,
		"result_summary":  op.ResultSummary,
		"error_code":      op.ErrorCode,
		"error_message":   op.ErrorMessage,
		"redacted_input":  op.RedactedInput,
		"operation":       op,
		"events":          events,
	})
}

func (s *APIServer) handleGetOperationLogs(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	opID := r.PathValue("opID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAuditView, auth.Scope{OrganizationID: orgID}, "operations.logs", "operation", opID); !ok {
		return
	}
	afterSeq := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "invalid after_seq")
			return
		}
		afterSeq = v
	}
	logs, err := s.opsEngine.ListLogs(r.Context(), orgID, opID, afterSeq)
	if err != nil {
		if errors.Is(err, operations.ErrNotFound) {
			writeError(w, http.StatusNotFound, "operation not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to list operation logs")
		return
	}
	if logs == nil {
		logs = []operations.LogEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"operation_id": opID,
		"logs":         logs,
	})
}

func (s *APIServer) handleCancelOperation(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "cancel-operation") {
		return
	}
	orgID := r.PathValue("orgID")
	opID := r.PathValue("opID")
	user, sess, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	actor, err := s.resolveActor(r.Context(), user, sess, orgID)
	if err != nil {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}

	op, err := s.opsEngine.Get(r.Context(), orgID, opID)
	if err != nil {
		if errors.Is(err, operations.ErrNotFound) {
			writeError(w, http.StatusNotFound, "operation not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get operation")
		return
	}

	if err := auth.AuthorizeOperation(actor, op.OperationType, auth.Scope{
		OrganizationID: orgID,
		ProjectID:      op.ProjectID,
	}); err != nil {
		s.recordAudit(r, audit.Event{
			OrganizationID: orgID,
			ProjectID:      op.ProjectID,
			ServerID:       op.ServerID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         "operation.cancel." + string(op.OperationType),
			ResourceType:   "operation",
			ResourceID:     op.ID,
			OperationID:    op.ID,
			Outcome:        audit.OutcomeDenied,
			ErrorCode:      "forbidden",
		})
		writeError(w, http.StatusForbidden, err.Error())
		return
	}

	cancelled, err := s.opsEngine.Cancel(r.Context(), orgID, opID)
	if err != nil {
		switch {
		case errors.Is(err, operations.ErrNotFound):
			writeError(w, http.StatusNotFound, "operation not found")
		case errors.Is(err, operations.ErrInvalidTransition):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to cancel operation")
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"operation_id":     cancelled.ID,
		"organization_id":  cancelled.OrganizationID,
		"type":             cancelled.OperationType,
		"state":            cancelled.State,
		"cancel_requested": cancelled.CancelRequestedAt != nil,
		"operation":        cancelled,
	})
}

func (s *APIServer) handleListAudit(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAuditView, auth.Scope{OrganizationID: orgID}, "audit.list", "audit", orgID); !ok {
		return
	}
	events, err := s.auditStore.ListByOrganization(r.Context(), orgID, 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *APIServer) requireAuth(w http.ResponseWriter, r *http.Request) (auth.User, auth.Session, bool) {
	rawToken := extractToken(r)
	user, sess, err := s.authSvc.Authenticate(r.Context(), rawToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return auth.User{}, auth.Session{}, false
	}
	return user, sess, true
}

func (s *APIServer) resolveActor(ctx context.Context, user auth.User, sess auth.Session, orgID string) (auth.Actor, error) {
	mem, err := s.orgSvc.GetMembership(ctx, orgID, user.ID)
	if err != nil {
		return auth.Actor{}, err
	}
	assigned, err := s.projectSvc.ListAssignedProjectIDs(ctx, orgID, user.ID)
	if err != nil {
		assigned = map[string]bool{}
	}
	return auth.Actor{
		UserID:           user.ID,
		Email:            user.Email,
		DisplayName:      user.DisplayName,
		SessionID:        sess.ID,
		OrganizationID:   orgID,
		Role:             mem.Role,
		AssignedProjects: assigned,
	}, nil
}

func (s *APIServer) authorizeOrg(
	w http.ResponseWriter,
	r *http.Request,
	orgID string,
	perm auth.Permission,
	scope auth.Scope,
	action, resourceType, resourceID string,
) (auth.Actor, bool) {
	user, sess, ok := s.requireAuth(w, r)
	if !ok {
		return auth.Actor{}, false
	}
	actor, err := s.resolveActor(r.Context(), user, sess, orgID)
	if err != nil {
		writeError(w, http.StatusForbidden, "forbidden")
		return auth.Actor{}, false
	}
	if err := auth.Authorize(actor, perm, scope); err != nil {
		s.recordAudit(r, audit.Event{
			OrganizationID: orgID,
			ProjectID:      scope.ProjectID,
			ActorUserID:    actor.UserID,
			ActorRole:      actor.Role,
			SessionID:      actor.SessionID,
			Action:         action,
			ResourceType:   resourceType,
			ResourceID:     resourceID,
			Outcome:        audit.OutcomeDenied,
			ErrorCode:      "forbidden",
		})
		writeError(w, http.StatusForbidden, err.Error())
		return auth.Actor{}, false
	}
	return actor, true
}

func (s *APIServer) enforceRateLimit(w http.ResponseWriter, r *http.Request, limiter *auth.RateLimiter, bucket string) bool {
	key := bucket + ":" + clientIP(r)
	allowed, retryAfter := limiter.Allow(key)
	if !allowed {
		secs := int(retryAfter.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded; try again later")
		return false
	}
	return true
}

func (s *APIServer) recordAudit(r *http.Request, ev audit.Event) {
	if ev.ActorIP == "" {
		ev.ActorIP = clientIP(r)
	}
	if _, err := s.auditRec.Record(r.Context(), ev); err != nil && s.logger != nil {
		s.logger.Error("failed to record audit event", "error", err, "action", ev.Action)
	}
}

func (s *APIServer) setSessionCookie(w http.ResponseWriter, rawToken string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawToken,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.env == "production",
	})
}

func (s *APIServer) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.env == "production",
	})
}

func extractToken(r *http.Request) string {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authz, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	}
	if c, err := r.Cookie(sessionCookieName); err == nil {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	return nil
}

// isFormRequest reports whether the request body is browser form-encoded rather than JSON.
func isFormRequest(r *http.Request) bool {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "application/x-www-form-urlencoded") ||
		strings.HasPrefix(ct, "multipart/form-data")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func redactRequestParams(params map[string]any, payload json.RawMessage) map[string]any {
	merged := make(map[string]any)
	if len(bytes.TrimSpace(payload)) > 0 {
		var parsed map[string]any
		if err := json.Unmarshal(payload, &parsed); err == nil {
			for k, v := range parsed {
				merged[k] = v
			}
		}
	}
	for k, v := range params {
		merged[k] = v
	}
	if len(merged) == 0 {
		return nil
	}
	return redactAuditMap(merged)
}

func redactAuditMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if logging.IsSensitiveKey(k) {
			out[k] = logging.RedactedPlaceholder
			continue
		}
		out[k] = redactAuditValue(v)
	}
	return out
}

func redactAuditValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return redactAuditMap(tv)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = redactAuditValue(item)
		}
		return out
	case string:
		return operations.RedactLogLine(tv)
	default:
		return v
	}
}
