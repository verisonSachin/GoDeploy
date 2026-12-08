package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/providers"
	"github.com/godeploy/godeploy/pkg/contracts"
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

	eventName := strings.ToLower(strings.TrimSpace(r.Header.Get("X-GitHub-Event")))
	if eventName == "" || eventName == "push" {
		var push struct {
			Ref        string `json:"ref"`
			After      string `json:"after"`
			Deleted    bool   `json:"deleted"`
			Repository struct {
				FullName string `json:"full_name"`
				CloneURL string `json:"clone_url"`
				HTMLURL  string `json:"html_url"`
				SSHURL   string `json:"ssh_url"`
			} `json:"repository"`
		}
		if err := json.Unmarshal(body, &push); err == nil && !push.Deleted &&
			strings.HasPrefix(push.Ref, "refs/heads/") &&
			len(push.After) >= 40 && !strings.HasPrefix(push.After, "00000000") {
			branch := strings.TrimPrefix(push.Ref, "refs/heads/")
			triggeredBuilds := make([]string, 0)
			if s.applicationSvc != nil && s.opsEngine != nil {
				apps, _ := s.applicationSvc.List(r.Context(), orgID, "")
				for _, app := range apps {
					if app.Branch != branch || !repoURLMatches(app.RepositoryURL, push.Repository.FullName, push.Repository.CloneURL, push.Repository.HTMLURL, push.Repository.SSHURL) {
						continue
					}
					imageName := app.ImageRef
					if imageName == "" {
						repoPart := strings.ToLower(strings.TrimSpace(push.Repository.FullName))
						if repoPart == "" {
							repoPart = app.Slug
						}
						imageName = "ghcr.io/" + repoPart + ":" + push.After[:12]
					}
					buildID := "wb-" + app.Slug + "-" + push.After[:12]
					payload := contracts.GoBuildPayload{
						BuildID:        buildID,
						RepositoryURL:  app.RepositoryURL,
						Branch:         branch,
						CommitSHA:      push.After,
						BuildMode:      app.BuildMode,
						DockerfilePath: app.DockerfilePath,
						BuildContext:   app.BuildContext,
						Package:        app.Package,
						CGOEnabled:     app.CGOEnabled,
						CGORuntimeLibs: app.CGORuntimeLibs,
						ImageName:      imageName,
						CPULimit:       app.CPULimit,
						MemoryLimit:    app.MemoryLimit,
						TimeoutSeconds: 900,
					}
					raw, marshalErr := json.Marshal(payload)
					if marshalErr == nil && contracts.ValidatePayload(contracts.OpGoBuild, raw) == nil {
						op, _, enqErr := s.opsEngine.Enqueue(r.Context(), operations.CreateRequest{
							OrganizationID:  orgID,
							ProjectID:       app.ProjectID,
							ServerID:        app.ServerID,
							ResourceLockKey: "server:" + app.ServerID,
							Type:            contracts.OpGoBuild,
							IdempotencyKey:  "webhook-build:" + app.ID + ":" + push.After,
							TimeoutSeconds:  900,
							Retryable:       false,
							ActorRole:       contracts.Role("webhook"),
							Payload:         raw,
						})
						if enqErr == nil {
							triggeredBuilds = append(triggeredBuilds, op.ID)
							s.recordAudit(r, audit.Event{
								OrganizationID: orgID,
								ProjectID:      app.ProjectID,
								ServerID:       app.ServerID,
								ActorRole:      contracts.Role("webhook"),
								Action:         "provider.github.push_triggered",
								ResourceType:   "application",
								ResourceID:     app.ID,
								OperationID:    op.ID,
								RedactedParams: map[string]any{"branch": branch, "commit_sha": push.After, "build_id": buildID},
								Outcome:        audit.OutcomeSucceeded,
							})
						}
					}
				}
			}
			writeJSON(w, http.StatusAccepted, map[string]any{
				"status":           "accepted",
				"event":            "push",
				"branch":           branch,
				"commit_sha":       push.After,
				"triggered_builds": triggeredBuilds,
			})
			return
		}
	}

	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func repoURLMatches(appRepo, fullName string, candidates ...string) bool {
	norm := func(v string) string {
		v = strings.TrimSpace(strings.ToLower(v))
		v = strings.TrimSuffix(v, ".git")
		v = strings.TrimPrefix(v, "https://github.com/")
		v = strings.TrimPrefix(v, "git@github.com:")
		return strings.Trim(v, "/")
	}
	target := norm(appRepo)
	if target == "" {
		return false
	}
	if fullName != "" && target == norm(fullName) {
		return true
	}
	for _, c := range candidates {
		if c != "" && norm(c) == target {
			return true
		}
	}
	return false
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
