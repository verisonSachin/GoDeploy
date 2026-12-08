package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

type bootstrapCredInput struct {
	Type          servers.BootstrapCredentialType `json:"type"`
	SSHUser       string                          `json:"ssh_user"`
	PrivateKeyPEM string                          `json:"private_key_pem"`
	Passphrase    string                          `json:"passphrase"`
}

func (c bootstrapCredInput) toCredential() servers.BootstrapCredential {
	return servers.BootstrapCredential{
		Type:          c.Type,
		SSHUser:       c.SSHUser,
		PrivateKeyPEM: c.PrivateKeyPEM,
		Passphrase:    c.Passphrase,
	}
}

func (s *APIServer) handleRegisterServer(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerManage, auth.Scope{OrganizationID: orgID}, "server.register", "server", orgID)
	if !ok {
		return
	}

	var req struct {
		Name               string `json:"name"`
		Host               string `json:"host"`
		SSHPort            int    `json:"ssh_port"`
		SSHUser            string `json:"ssh_user"`
		ProjectID          string `json:"project_id"`
		HostKeyFingerprint string `json:"host_key_fingerprint"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	srv, err := s.serverSvc.RegisterServer(
		r.Context(),
		orgID,
		req.ProjectID,
		req.Name,
		req.Host,
		req.SSHPort,
		req.SSHUser,
		req.HostKeyFingerprint,
		actor,
	)
	if err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"server": srv})
}

func (s *APIServer) handleListServers(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAuditView, auth.Scope{OrganizationID: orgID}, "server.list", "server", orgID); !ok {
		return
	}

	srvs, err := s.serverSvc.ListServers(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list servers")
		return
	}
	if srvs == nil {
		srvs = []servers.Server{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": srvs})
}

func (s *APIServer) handleGetServer(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAuditView, auth.Scope{OrganizationID: orgID}, "server.get", "server", serverID); !ok {
		return
	}

	srv, err := s.serverSvc.GetServer(r.Context(), orgID, serverID)
	if err != nil {
		if errors.Is(err, servers.ErrServerNotFound) {
			writeError(w, http.StatusNotFound, "server not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get server")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"server": srv})
}

func (s *APIServer) handleServerPreflight(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "server-preflight") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "server.preflight", "server", serverID)
	if !ok {
		return
	}

	var req bootstrapCredInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	planRec, err := s.serverSvc.RunPreflight(r.Context(), orgID, serverID, req.toCredential(), actor)
	if err != nil {
		switch {
		case errors.Is(err, servers.ErrServerNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, planRec)
}

func (s *APIServer) handleServerBootstrap(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "server-bootstrap") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID}, "server.bootstrap", "server", serverID)
	if !ok {
		return
	}

	var req struct {
		PlanID         string                          `json:"plan_id"`
		ConfirmationID string                          `json:"confirmation_id"`
		Approved       bool                            `json:"approved"`
		Credential     *bootstrapCredInput             `json:"credential"`
		Type           servers.BootstrapCredentialType `json:"type"`
		SSHUser        string                          `json:"ssh_user"`
		PrivateKeyPEM  string                          `json:"private_key_pem"`
		Passphrase     string                          `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var creds servers.BootstrapCredential
	if req.Credential != nil {
		creds = req.Credential.toCredential()
	} else {
		creds = servers.BootstrapCredential{
			Type:          req.Type,
			SSHUser:       req.SSHUser,
			PrivateKeyPEM: req.PrivateKeyPEM,
			Passphrase:    req.Passphrase,
		}
	}

	srv, planRec, enrollmentToken, err := s.serverSvc.ApproveAndBootstrap(
		r.Context(),
		orgID,
		serverID,
		req.PlanID,
		req.ConfirmationID,
		req.Approved,
		creds,
		actor,
	)
	if err != nil {
		switch {
		case errors.Is(err, servers.ErrBootstrapApprovalRequired),
			errors.Is(err, servers.ErrUnsupportedPlatform):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, servers.ErrInvalidPlanState):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, servers.ErrServerNotFound),
			errors.Is(err, servers.ErrBootstrapPlanNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"server":           srv,
		"plan":             planRec,
		"enrollment_token": enrollmentToken,
	})
}

func (s *APIServer) handleRevokeServerAgent(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "revoke-agent") {
		return
	}
	orgID := r.PathValue("orgID")
	serverID := r.PathValue("serverID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerManage, auth.Scope{OrganizationID: orgID}, "agent.revoke", "server_agent", serverID)
	if !ok {
		return
	}

	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if err := s.serverSvc.RevokeAgent(r.Context(), orgID, serverID, req.Reason, actor); err != nil {
		switch {
		case errors.Is(err, servers.ErrServerNotFound),
			errors.Is(err, servers.ErrAgentNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, auth.ErrForbidden):
			writeError(w, http.StatusForbidden, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "revoked",
		"server_id": serverID,
	})
}

func (s *APIServer) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, s.sensitiveLimiter, "agent-enroll") {
		return
	}

	var req contracts.AgentEnrollRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	resp, err := s.serverSvc.EnrollAgent(r.Context(), req.ServerID, req.EnrollmentToken, req.PublicKeyPEM, req.AgentVersion)
	if err != nil {
		switch {
		case errors.Is(err, servers.ErrInvalidEnrollmentToken),
			errors.Is(err, servers.ErrEnrollmentTokenExpired):
			writeError(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, servers.ErrEnrollmentTokenUsed):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, servers.ErrAgentRevoked):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, servers.ErrServerNotFound),
			errors.Is(err, servers.ErrAgentNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *APIServer) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	serverID, certSerial, ok := s.authenticateAgentMTLS(w, r)
	if !ok {
		return
	}

	var req contracts.AgentHeartbeatRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	resp, err := s.serverSvc.RecordHeartbeat(r.Context(), serverID, certSerial, req)
	if err != nil {
		switch {
		case errors.Is(err, servers.ErrAgentRevoked):
			writeError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, servers.ErrAgentUnauthorized):
			writeError(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, servers.ErrServerNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}

	if err := s.opsEngine.RenewServerLeases(r.Context(), serverID); err != nil && s.logger != nil {
		s.logger.Warn("failed to renew active agent operation leases", "server_id", serverID, "error", err)
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *APIServer) handleAgentPoll(w http.ResponseWriter, r *http.Request) {
	serverID, _, ok := s.authenticateAgentMTLS(w, r)
	if !ok {
		return
	}

	var req contracts.AgentPollRequest
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.ServerID != "" && req.ServerID != serverID {
		writeError(w, http.StatusUnauthorized, "poll server_id mismatch")
		return
	}

	env, op, claimed, err := s.opsEngine.ClaimForServer(r.Context(), serverID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to claim operation")
		return
	}
	if !claimed {
		writeJSON(w, http.StatusOK, contracts.AgentPollResponse{})
		return
	}

	if sealedEnv, sealErr := s.sealEnvelopeSecrets(r.Context(), op, env); sealErr != nil {
		writeError(w, http.StatusInternalServerError, "failed to seal deployment secrets")
		return
	} else {
		env = sealedEnv
	}

	signed, err := s.serverSvc.CA().SignEnvelope(env)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sign operation envelope")
		return
	}

	writeJSON(w, http.StatusOK, contracts.AgentPollResponse{Operation: &signed})
}

func (s *APIServer) handleAgentResult(w http.ResponseWriter, r *http.Request) {
	serverID, _, ok := s.authenticateAgentMTLS(w, r)
	if !ok {
		return
	}
	opID := r.PathValue("opID")

	var req contracts.AgentResultRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Result.OperationID != "" && req.Result.OperationID != opID {
		writeError(w, http.StatusBadRequest, "result operation_id mismatch")
		return
	}

	op, err := s.opsEngine.RecordAgentResult(r.Context(), serverID, opID, req)
	if err != nil {
		switch {
		case errors.Is(err, operations.ErrNotFound):
			writeError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, operations.ErrLeaseLost):
			writeError(w, http.StatusConflict, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to record agent result")
		}
		return
	}

	if op.State == contracts.JobStateSucceeded && s.provSvc != nil {
		if trimmed := strings.TrimSpace(req.Result.Summary); strings.HasPrefix(trimmed, "{") {
			var snap contracts.ServerBaselineSnapshot
			if err := json.Unmarshal([]byte(trimmed), &snap); err == nil {
				if _, recErr := s.provSvc.RecordObservedBaseline(r.Context(), op.OrganizationID, serverID, snap); recErr != nil && s.logger != nil {
					s.logger.Warn("failed to record observed baseline from agent result", "server_id", serverID, "operation_id", op.ID, "error", recErr)
				}
			}
		}
	}
	if op.OperationType == contracts.OpCertificateRenewTest && s.provSvc != nil {
		var p contracts.CertificateRenewTestPayload
		_ = json.Unmarshal(op.Payload, &p)
		_ = s.provSvc.RecordRenewalCheckResult(r.Context(), op.OrganizationID, serverID, p.Domain, op.State == contracts.JobStateSucceeded, req.Result.ErrorMessage)
	}
	if op.OperationType == contracts.OpApplicationDeploy || op.OperationType == contracts.OpApplicationRollback {
		if err := s.completeDeploymentOperation(r.Context(), op, req.Result); err != nil && s.logger != nil {
			s.logger.Error("failed to update deployment result", "operation_id", op.ID, "error", err)
		}
	}

	writeJSON(w, http.StatusOK, op)
}

func (s *APIServer) authenticateAgentMTLS(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeError(w, http.StatusUnauthorized, "mTLS client certificate required")
		return "", "", false
	}

	serverID, certSerial, err := s.serverSvc.CA().VerifyClientCert(r.TLS.PeerCertificates[0], time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid agent client certificate")
		return "", "", false
	}

	if hdrServerID := strings.TrimSpace(r.Header.Get("X-GoDeploy-Server-ID")); hdrServerID != "" && hdrServerID != serverID {
		writeError(w, http.StatusUnauthorized, "client certificate server_id mismatch")
		return "", "", false
	}

	if _, err := s.serverSvc.AuthenticateAgent(r.Context(), serverID, certSerial); err != nil {
		if errors.Is(err, servers.ErrAgentRevoked) {
			writeError(w, http.StatusForbidden, err.Error())
			return "", "", false
		}
		writeError(w, http.StatusUnauthorized, err.Error())
		return "", "", false
	}

	return serverID, certSerial, true
}

func (s *APIServer) sealEnvelopeSecrets(ctx context.Context, op operations.Operation, env contracts.OperationEnvelope) (contracts.OperationEnvelope, error) {
	if s.applicationSvc == nil {
		return env, nil
	}
	switch env.Type {
	case contracts.OpApplicationDeploy:
		var p contracts.ApplicationDeployPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return env, err
		}
		if len(p.SecretRefs) == 0 {
			return env, nil
		}
		bundle, err := s.buildSealedSecretBundle(ctx, op.OrganizationID, p.ApplicationID, p.Environment, op.ServerID, p.SecretRefs)
		if err != nil {
			return env, err
		}
		p.SealedSecrets = bundle
		raw, err := json.Marshal(p)
		if err != nil {
			return env, err
		}
		env.Payload = raw
	case contracts.OpApplicationRollback:
		var p contracts.ApplicationRollbackPayload
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return env, err
		}
		if len(p.SecretRefs) == 0 {
			return env, nil
		}
		bundle, err := s.buildSealedSecretBundle(ctx, op.OrganizationID, p.ApplicationID, p.Environment, op.ServerID, p.SecretRefs)
		if err != nil {
			return env, err
		}
		p.SealedSecrets = bundle
		raw, err := json.Marshal(p)
		if err != nil {
			return env, err
		}
		env.Payload = raw
	}
	return env, nil
}

func (s *APIServer) buildSealedSecretBundle(ctx context.Context, orgID, appID, environment, serverID string, refs []string) (*contracts.SealedSecretBundle, error) {
	if environment == "" {
		environment = "production"
	}
	secretVals, err := s.applicationSvc.ResolveSecretValues(ctx, orgID, appID, environment, refs)
	if err != nil {
		return nil, err
	}
	pubPEM, err := s.serverSvc.GetAgentPublicKeyPEM(ctx, serverID)
	if err != nil {
		return nil, err
	}
	return contracts.SealSecretsForAgent(pubPEM, secretVals)
}
