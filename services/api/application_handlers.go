package main

import (
	"errors"
	"net/http"

	"github.com/godeploy/godeploy/internal/applications"
	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/pkg/contracts"
)

type applicationRequest struct {
	ServerID          string                    `json:"server_id"`
	Slug              string                    `json:"slug"`
	Name              string                    `json:"name"`
	RepositoryURL     string                    `json:"repository_url"`
	Branch            string                    `json:"branch"`
	BuildMode         string                    `json:"build_mode"`
	DockerfilePath    string                    `json:"dockerfile_path"`
	BuildContext      string                    `json:"build_context"`
	Package           string                    `json:"package"`
	CGOEnabled        bool                      `json:"cgo_enabled"`
	CGORuntimeLibs    []string                  `json:"cgo_runtime_libraries"`
	ImageRef          string                    `json:"image_ref"`
	Registry          string                    `json:"registry"`
	ContainerPort     int                       `json:"container_port"`
	HealthCheck       string                    `json:"health_check_path"`
	RestartPolicy     string                    `json:"restart_policy"`
	CPULimit          string                    `json:"cpu_limit"`
	MemoryLimit       string                    `json:"memory_limit"`
	StoragePaths      []string                  `json:"storage_paths"`
	Domains           []string                  `json:"domains"`
	PreDeployBackup   bool                      `json:"pre_deploy_backup"`
	BackupSQLitePath  string                    `json:"backup_sqlite_path"`
	BackupDestination string                    `json:"backup_destination"`
	MigrationHooks    []contracts.MigrationHook `json:"migration_hooks"`
}

func (s *APIServer) handleCreateApplication(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	projectID := r.PathValue("projectID")
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppManage, auth.Scope{OrganizationID: orgID, ProjectID: projectID}, "application.create", "application", projectID)
	if !ok {
		return
	}
	var req applicationRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.projectSvc.Get(r.Context(), orgID, projectID); err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if _, err := s.serverSvc.GetServer(r.Context(), orgID, req.ServerID); err != nil {
		writeError(w, http.StatusBadRequest, "server does not belong to this organization")
		return
	}
	app, err := s.applicationSvc.Create(r.Context(), toApplication(orgID, projectID, req))
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, applications.ErrSlugTaken) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ProjectID:      projectID,
		ServerID:       app.ServerID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "application.create",
		ResourceType:   "application",
		ResourceID:     app.ID,
		RedactedParams: map[string]any{"slug": app.Slug, "name": app.Name, "repository_url": app.RepositoryURL},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"application": app})
}

func (s *APIServer) handleListApplications(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	projectID := r.URL.Query().Get("project_id")
	if projectID != "" {
		if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAppView, auth.Scope{OrganizationID: orgID, ProjectID: projectID}, "application.list", "application", projectID); !ok {
			return
		}
	} else {
		user, sess, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		actor, err := s.resolveActor(r.Context(), user, sess, orgID)
		if err != nil {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if err := auth.Authorize(actor, auth.PermAppView, auth.Scope{OrganizationID: orgID}); err != nil {
			if actor.Role == contracts.RoleDeveloper {
				writeError(w, http.StatusBadRequest, "project_id is required for developer application listing")
			} else {
				writeError(w, http.StatusForbidden, err.Error())
			}
			return
		}
	}
	apps, err := s.applicationSvc.List(r.Context(), orgID, projectID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list applications")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"applications": apps})
}

func (s *APIServer) handleGetApplication(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAppView, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.get", "application", app.ID); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"application": app})
}

func (s *APIServer) handleUpdateApplication(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppManage, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.update", "application", app.ID)
	if !ok {
		return
	}
	var req applicationRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.serverSvc.GetServer(r.Context(), orgID, req.ServerID); err != nil {
		writeError(w, http.StatusBadRequest, "server does not belong to this organization")
		return
	}
	updated := toApplication(orgID, app.ProjectID, req)
	updated.ID = app.ID
	updated.Slug = app.Slug
	updated.CreatedAt = app.CreatedAt
	updated, err = s.applicationSvc.Update(r.Context(), updated)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ProjectID:      app.ProjectID,
		ServerID:       updated.ServerID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "application.update",
		ResourceType:   "application",
		ResourceID:     updated.ID,
		RedactedParams: map[string]any{"name": updated.Name, "branch": updated.Branch, "image_ref": updated.ImageRef},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]any{"application": updated})
}

func (s *APIServer) handleGetApplicationEnvironment(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermSecretUseMasked, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.environment.get", "application_environment", app.ID); !ok {
		return
	}
	env, err := s.applicationSvc.GetEnvironment(r.Context(), orgID, app.ID, r.PathValue("environment"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"environment": env})
}

func (s *APIServer) handleSaveApplicationEnvironment(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermSecretManage, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.environment.update", "application_environment", app.ID)
	if !ok {
		return
	}
	var req struct {
		Variables map[string]string `json:"variables"`
		Secrets   map[string]string `json:"secrets"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	env, err := s.applicationSvc.SaveEnvironment(r.Context(), orgID, app.ID, r.PathValue("environment"), applications.EnvironmentInput{
		Variables: req.Variables,
		Secrets:   req.Secrets,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ProjectID:      app.ProjectID,
		ServerID:       app.ServerID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "application.environment.update",
		ResourceType:   "application_environment",
		ResourceID:     env.ID,
		RedactedParams: map[string]any{"environment": env.Name, "variable_count": len(env.Variables), "secret_count": len(req.Secrets)},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]any{"environment": env})
}

func (s *APIServer) handleUpdateApplicationDomains(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppManage, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.domains.update", "application", app.ID)
	if !ok {
		return
	}
	var req struct {
		Domains []string `json:"domains"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.applicationSvc.UpdateDomains(r.Context(), orgID, app.ID, req.Domains)
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID,
		ProjectID:      app.ProjectID,
		ServerID:       app.ServerID,
		ActorUserID:    actor.UserID,
		ActorRole:      actor.Role,
		SessionID:      actor.SessionID,
		Action:         "application.domains.update",
		ResourceType:   "application",
		ResourceID:     updated.ID,
		RedactedParams: map[string]any{"domains": updated.Domains},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]any{"application": updated})
}

func (s *APIServer) handleConfigureApplicationDomains(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermServerProvision, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.domains.configure", "application", app.ID)
	if !ok {
		return
	}
	var req struct {
		EnableHTTPS     bool `json:"enable_https"`
		ClientMaxBodyMB int  `json:"client_max_body_mb"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	if len(app.Domains) == 0 {
		writeError(w, http.StatusBadRequest, "no domains attached to application")
		return
	}
	ops := make([]any, 0, len(app.Domains))
	for _, domain := range app.Domains {
		op, err := s.provSvc.ConfigureNginxSiteAndEnqueue(r.Context(), orgID, app.ServerID, contracts.NginxConfigureSitePayload{
			Domain:          domain,
			UpstreamPort:    app.ContainerPort,
			EnableHTTPS:     req.EnableHTTPS,
			ClientMaxBodyMB: req.ClientMaxBodyMB,
		}, actor)
		if err != nil {
			s.writeProvisioningError(w, err)
			return
		}
		ops = append(ops, op)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"application_id": app.ID,
		"domains":        app.Domains,
		"operations":     ops,
	})
}

func toApplication(orgID, projectID string, req applicationRequest) applications.Application {
	return applications.Application{
		OrganizationID: orgID, ProjectID: projectID, ServerID: req.ServerID,
		Slug: req.Slug, Name: req.Name, RepositoryURL: req.RepositoryURL, Branch: req.Branch,
		BuildMode: req.BuildMode, DockerfilePath: req.DockerfilePath, BuildContext: req.BuildContext,
		Package: req.Package, CGOEnabled: req.CGOEnabled, CGORuntimeLibs: req.CGORuntimeLibs,
		ImageRef: req.ImageRef, Registry: req.Registry, ContainerPort: req.ContainerPort,
		HealthCheck: req.HealthCheck, RestartPolicy: req.RestartPolicy, CPULimit: req.CPULimit,
		MemoryLimit: req.MemoryLimit, StoragePaths: req.StoragePaths,
		Domains: req.Domains, PreDeployBackup: req.PreDeployBackup,
		BackupSQLitePath: req.BackupSQLitePath, BackupDestination: req.BackupDestination,
		MigrationHooks: req.MigrationHooks,
	}
}

func writeApplicationError(w http.ResponseWriter, err error) {
	if errors.Is(err, applications.ErrNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if errors.Is(err, applications.ErrInvalidEnvName) || errors.Is(err, applications.ErrInvalidConfig) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeError(w, http.StatusInternalServerError, "application operation failed")
}
