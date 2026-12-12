package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/godeploy/godeploy/internal/applications"
	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/backups"
	"github.com/godeploy/godeploy/internal/operations"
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

func (s *APIServer) handleUpsertApplicationBackupSchedule(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppManage, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.backup.schedule.update", "application", app.ID)
	if !ok {
		return
	}
	var req struct {
		CronExpression      string `json:"cron_expression"`
		SQLitePath          string `json:"sqlite_path"`
		DestinationPrefix   string `json:"destination_prefix"`
		ExternalDestination string `json:"external_destination"`
		RetentionCount      int    `json:"retention_count"`
		EncryptionRequired  bool   `json:"encryption_required"`
		Enabled             bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.SQLitePath == "" {
		req.SQLitePath = app.BackupSQLitePath
	}
	if req.DestinationPrefix == "" {
		req.DestinationPrefix = app.BackupDestination
	}
	if req.RetentionCount == 0 {
		req.RetentionCount = 14
	}
	schedule := backups.Schedule{
		OrganizationID: orgID, ApplicationID: app.ID,
		CronExpression: req.CronExpression, SQLitePath: req.SQLitePath,
		DestinationPrefix: req.DestinationPrefix, ExternalDestination: req.ExternalDestination,
		RetentionCount: req.RetentionCount, EncryptionRequired: req.EncryptionRequired, Enabled: req.Enabled,
	}
	created, err := s.backupStore.UpsertSchedule(r.Context(), schedule)
	if err != nil {
		if errors.Is(err, backups.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to save backup schedule")
		return
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: orgID, ProjectID: app.ProjectID, ServerID: app.ServerID,
		ActorUserID: actor.UserID, ActorRole: actor.Role, SessionID: actor.SessionID,
		Action: "application.backup.schedule.update", ResourceType: "backup_schedule", ResourceID: created.ID,
		RedactedParams: map[string]any{"application_id": app.ID, "enabled": created.Enabled, "retention_count": created.RetentionCount},
		Outcome:        audit.OutcomeSucceeded,
	})
	writeJSON(w, http.StatusOK, map[string]any{"schedule": created})
}

func (s *APIServer) handleGetApplicationBackupSchedule(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAppView, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.backup.schedule.get", "backup_schedule", app.ID); !ok {
		return
	}
	schedule, err := s.backupStore.GetSchedule(r.Context(), orgID, app.ID)
	if errors.Is(err, backups.ErrNotFound) {
		writeError(w, http.StatusNotFound, "backup schedule not configured")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get backup schedule")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedule": schedule})
}

func (s *APIServer) handleCreateApplicationBackup(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppManage, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.backup.create", "application", app.ID)
	if !ok {
		return
	}

	var req struct {
		SQLitePath  string `json:"sqlite_path"`
		Destination string `json:"destination"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.SQLitePath == "" {
		req.SQLitePath = app.BackupSQLitePath
	}
	if req.SQLitePath == "" {
		writeError(w, http.StatusBadRequest, "sqlite_path is required")
		return
	}
	backupID := "bak-" + app.ID + "-" + fmt.Sprintf("%d", time.Now().Unix())
	if req.Destination == "" {
		req.Destination = fmt.Sprintf("/var/lib/godeploy/backups/%s/%s.db", app.ID, backupID)
	}
	payload := contracts.BackupCreatePayload{ApplicationID: app.ID, SQLitePath: req.SQLitePath, Destination: req.Destination}
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encode backup payload")
		return
	}
	if err := contracts.ValidatePayload(contracts.OpBackupCreate, raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	op, _, err := s.opsEngine.Enqueue(r.Context(), operations.CreateRequest{
		OrganizationID: orgID, ProjectID: app.ProjectID, ServerID: app.ServerID,
		ResourceLockKey:    "server:" + app.ServerID,
		Type:               contracts.OpBackupCreate,
		IdempotencyKey:     "backup-create:" + backupID,
		TimeoutSeconds:     900,
		ActorRole:          actor.Role,
		Payload:            raw,
		ParamsForRedaction: map[string]any{"application_id": app.ID, "backup_id": backupID},
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"backup_id": backupID, "operation": op})
}

func (s *APIServer) handlePreviewApplicationBackupRestore(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAppManage, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.backup.restore_preview", "application", app.ID); !ok {
		return
	}

	var req struct {
		BackupID   string `json:"backup_id"`
		BackupPath string `json:"backup_path"`
		SQLitePath string `json:"sqlite_path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.SQLitePath == "" {
		req.SQLitePath = app.BackupSQLitePath
	}
	payload := contracts.BackupRestorePayload{BackupID: req.BackupID, ApplicationID: app.ID, SQLitePath: req.SQLitePath, BackupPath: req.BackupPath, Confirmed: true, IsolatedVerify: true}
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encode restore preview")
		return
	}
	if err := contracts.ValidatePayload(contracts.OpBackupRestore, raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"preview": payload, "confirmation_required": true, "impact": "Restore replaces the application SQLite database; create a backup first unless the artifact is already verified."})
}

func (s *APIServer) handleRestoreApplicationBackup(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppManage, auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID}, "application.backup.restore", "application", app.ID)
	if !ok {
		return
	}

	var req struct {
		BackupID       string `json:"backup_id"`
		BackupPath     string `json:"backup_path"`
		SQLitePath     string `json:"sqlite_path"`
		Confirmed      bool   `json:"confirmed"`
		IsolatedVerify bool   `json:"isolated_verify"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !req.Confirmed {
		writeError(w, http.StatusConflict, "explicit confirmed=true is required")
		return
	}
	if req.SQLitePath == "" {
		req.SQLitePath = app.BackupSQLitePath
	}
	payload := contracts.BackupRestorePayload{BackupID: req.BackupID, ApplicationID: app.ID, SQLitePath: req.SQLitePath, BackupPath: req.BackupPath, Confirmed: true, IsolatedVerify: req.IsolatedVerify}
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encode restore payload")
		return
	}
	if err := contracts.ValidatePayload(contracts.OpBackupRestore, raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	op, _, err := s.opsEngine.Enqueue(r.Context(), operations.CreateRequest{
		OrganizationID: orgID, ProjectID: app.ProjectID, ServerID: app.ServerID,
		ResourceLockKey:    "server:" + app.ServerID,
		Type:               contracts.OpBackupRestore,
		IdempotencyKey:     "backup-restore:" + req.BackupID + ":" + fmt.Sprintf("%d", time.Now().Unix()),
		TimeoutSeconds:     900,
		ConfirmationID:     req.BackupID,
		ActorRole:          actor.Role,
		Payload:            raw,
		ParamsForRedaction: map[string]any{"application_id": app.ID, "backup_id": req.BackupID},
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"operation": op})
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
