package main

import (
	"errors"
	"io"
	"net/http"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/providers"
)

func (s *APIServer) handleConnectGitHub(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermProviderManage, auth.Scope{OrganizationID: orgID}, "provider.github.connect", "provider_connection", orgID)
	if !ok {
		return
	}
	var req struct {
		Account       string `json:"account"`
		GitHubToken   string `json:"github_token"`
		WebhookSecret string `json:"webhook_secret"`
		GHCRUsername  string `json:"ghcr_username"`
		GHCRToken     string `json:"ghcr_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	conn, err := s.providerSvc.Connect(r.Context(), orgID, req.Account, req.GitHubToken, req.WebhookSecret, req.GHCRUsername, req.GHCRToken)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, providers.ErrKeyRingRequired) {
			status = http.StatusInternalServerError
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "provider.github.connect",
		ResourceType:   "provider_connection",
		ResourceID:     conn.ID,
		RedactedParams: map[string]any{"provider": "github", "account": conn.Account, "ghcr_username": conn.GHCRUsername},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"connection": conn})
}

func (s *APIServer) handleListProviders(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermProviderView, auth.Scope{OrganizationID: orgID}, "provider.list", "provider_connection", orgID); !ok {
		return
	}
	connections, err := s.providerSvc.ListConnections(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list provider connections")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": connections})
}

func (s *APIServer) handleRevokeProvider(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	connectionID := r.PathValue("connectionID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermProviderManage, auth.Scope{OrganizationID: orgID}, "provider.revoke", "provider_connection", connectionID)
	if !ok {
		return
	}
	if err := s.providerSvc.Revoke(r.Context(), orgID, connectionID); err != nil {
		status := http.StatusNotFound
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "provider.revoke",
		ResourceType:   "provider_connection",
		ResourceID:     connectionID,
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *APIServer) handleRegisterRepository(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	connectionID := r.PathValue("connectionID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermProviderManage, auth.Scope{OrganizationID: orgID}, "provider.repository.register", "provider_repository", connectionID)
	if !ok {
		return
	}
	var req struct {
		Owner         string `json:"owner"`
		Name          string `json:"name"`
		DefaultBranch string `json:"default_branch"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	repo, err := s.providerSvc.RegisterRepository(r.Context(), orgID, connectionID, req.Owner, req.Name, req.DefaultBranch)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, providers.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "provider.repository.register",
		ResourceType:   "provider_repository",
		ResourceID:     repo.ID,
		RedactedParams: map[string]any{"owner": repo.Owner, "name": repo.Name, "default_branch": repo.DefaultBranch},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"repository": repo})
}

func (s *APIServer) handleListRepositories(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermProviderView, auth.Scope{OrganizationID: orgID}, "provider.repository.list", "provider_repository", orgID); !ok {
		return
	}
	repositories, err := s.providerSvc.ListRepositories(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list repositories")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"repositories": repositories})
}

func (s *APIServer) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	connectionID := r.PathValue("connectionID")
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read webhook payload")
		return
	}
	signature := r.Header.Get("X-Hub-Signature-256")
	if err := s.providerSvc.ValidateWebhook(r.Context(), orgID, connectionID, body, signature); err != nil {
		status := http.StatusForbidden
		if errors.Is(err, providers.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func (s *APIServer) handleRecordRelease(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	repositoryID := r.PathValue("repositoryID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermProviderManage, auth.Scope{OrganizationID: orgID}, "provider.release.record", "provider_release", repositoryID)
	if !ok {
		return
	}
	var req struct {
		Branch      string `json:"branch"`
		CommitSHA   string `json:"commit_sha"`
		ImageRef    string `json:"image_ref"`
		ImageDigest string `json:"image_digest"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	release, err := s.providerSvc.RecordRelease(r.Context(), orgID, repositoryID, req.Branch, req.CommitSHA, req.ImageRef, req.ImageDigest)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, providers.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "provider.release.record",
		ResourceType:   "provider_release",
		ResourceID:     release.ID,
		RedactedParams: map[string]any{"commit_sha": release.CommitSHA, "image_ref": release.ImageRef, "image_digest": release.ImageDigest},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"release": release})
}

func (s *APIServer) handleListReleases(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermProviderView, auth.Scope{OrganizationID: orgID}, "provider.release.list", "provider_release", orgID); !ok {
		return
	}
	releases, err := s.providerSvc.ListReleases(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list releases")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}
