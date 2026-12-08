package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/godeploy/godeploy/internal/applications"
	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/deployments"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/pkg/contracts"
)

type deploymentRequest struct {
	ImageRef       string `json:"image_ref"`
	Environment    string `json:"environment"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

func (s *APIServer) handleCreateDeployment(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppDeploy,
		auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID},
		"deployment.create", "application", app.ID)
	if !ok {
		return
	}
	if app.HealthCheck == "" {
		writeError(w, http.StatusBadRequest, "configure a health_check_path before deploying")
		return
	}
	var req deploymentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	imageRef := strings.TrimSpace(req.ImageRef)
	if imageRef == "" {
		imageRef = app.ImageRef
	}
	if req.Environment == "" {
		req.Environment = "production"
	}
	if req.Environment != "staging" && req.Environment != "production" {
		writeError(w, http.StatusBadRequest, "environment must be staging or production")
		return
	}
	envVars, secretRefs, err := s.deploymentEnvironment(r, orgID, app, req.Environment)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	timeout := req.TimeoutSeconds
	if timeout == 0 {
		timeout = 900
	}
	deployment, payload, err := s.createDeploymentRecord(r, app, req.Environment, imageRef, "", envVars, secretRefs)
	if err != nil {
		writeDeploymentError(w, err)
		return
	}
	op, err := s.enqueueDeployment(r, actor, app, deployment, contracts.OpApplicationDeploy, payload, timeout)
	if err != nil {
		_, _ = s.deploymentSvc.Transition(r.Context(), orgID, deployment.ID, contracts.DeploymentStateDeployFailed, "operation enqueue failed")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	deployment, _ = s.deploymentSvc.Get(r.Context(), orgID, deployment.ID)
	writeJSON(w, http.StatusAccepted, map[string]any{"deployment": deployment, "operation": op})
}

func (s *APIServer) handleListDeployments(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	if _, ok := s.authorizeOrg(w, r, orgID, auth.PermAppView,
		auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID},
		"deployment.list", "application", app.ID); !ok {
		return
	}
	items, err := s.deploymentSvc.List(r.Context(), orgID, app.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list deployments")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deployments": items})
}

func (s *APIServer) handleRollbackDeployment(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	app, err := s.applicationSvc.Get(r.Context(), orgID, r.PathValue("applicationID"))
	if err != nil {
		writeApplicationError(w, err)
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppDeploy,
		auth.Scope{OrganizationID: orgID, ProjectID: app.ProjectID},
		"deployment.rollback", "application", app.ID)
	if !ok {
		return
	}
	if app.HealthCheck == "" {
		writeError(w, http.StatusBadRequest, "configure a health_check_path before rolling back")
		return
	}
	target, err := s.deploymentSvc.Get(r.Context(), orgID, r.PathValue("deploymentID"))
	if err != nil || target.ApplicationID != app.ID || target.State != contracts.DeploymentStateSuccessful {
		writeError(w, http.StatusNotFound, "successful deployment not found for application")
		return
	}
	var req deploymentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Environment == "" {
		req.Environment = "production"
	}
	if req.Environment != "staging" && req.Environment != "production" {
		writeError(w, http.StatusBadRequest, "environment must be staging or production")
		return
	}
	envVars, secretRefs, err := s.deploymentEnvironment(r, orgID, app, req.Environment)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	deploymentsForApp, err := s.deploymentSvc.List(r.Context(), orgID, app.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load deployment history")
		return
	}
	currentImage := ""
	for _, current := range deploymentsForApp {
		if current.State == contracts.DeploymentStateSuccessful {
			currentImage = current.ImageRef
			break
		}
	}
	deployment, _, err := s.createDeploymentRecord(r, app, req.Environment, target.ImageRef, currentImage, envVars, secretRefs)
	if err != nil {
		writeDeploymentError(w, err)
		return
	}
	rollback := contracts.ApplicationRollbackPayload{
		ApplicationID: app.ID, DeploymentID: target.ID, Environment: req.Environment,
		TargetImageRef: target.ImageRef,
		ContainerPort:  app.ContainerPort, BindLoopback: true, HealthCheckPath: app.HealthCheck,
		RestartPolicy: app.RestartPolicy, CPULimit: app.CPULimit, MemoryLimit: app.MemoryLimit,
		StoragePaths: app.StoragePaths, Env: envVars, SecretRefs: secretRefs,
	}
	op, err := s.enqueueDeployment(r, actor, app, deployment, contracts.OpApplicationRollback, rollback, req.TimeoutSeconds)
	if err != nil {
		_, _ = s.deploymentSvc.Transition(r.Context(), orgID, deployment.ID, contracts.DeploymentStateDeployFailed, "operation enqueue failed")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	deployment, _ = s.deploymentSvc.Get(r.Context(), orgID, deployment.ID)
	writeJSON(w, http.StatusAccepted, map[string]any{"deployment": deployment, "operation": op})
}

func (s *APIServer) createDeploymentRecord(r *http.Request, app applications.Application, environment, imageRef, previousImage string, env map[string]string, secretRefs []string) (deployments.Deployment, contracts.ApplicationDeployPayload, error) {
	payload := contracts.ApplicationDeployPayload{
		ApplicationID: app.ID, Environment: environment, ImageRef: imageRef, ContainerPort: app.ContainerPort,
		BindLoopback: true, HealthCheckPath: app.HealthCheck, RestartPolicy: app.RestartPolicy,
		CPULimit: app.CPULimit, MemoryLimit: app.MemoryLimit, StoragePaths: app.StoragePaths,
		Env: env, SecretRefs: secretRefs,
		PreDeployBackup: app.PreDeployBackup, BackupSQLitePath: app.BackupSQLitePath,
		BackupDestination: app.BackupDestination, MigrationHooks: app.MigrationHooks,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return deployments.Deployment{}, contracts.ApplicationDeployPayload{}, err
	}
	if err := contracts.ValidatePayload(contracts.OpApplicationDeploy, raw); err != nil {
		return deployments.Deployment{}, contracts.ApplicationDeployPayload{}, fmt.Errorf("%w: %v", deployments.ErrInvalidDeployment, err)
	}
	deployment, err := s.deploymentSvc.Create(r.Context(), app.OrganizationID, app.ProjectID, app.ID, app.ServerID, imageRef, previousImage)
	if err != nil {
		return deployments.Deployment{}, contracts.ApplicationDeployPayload{}, err
	}
	payload.DeploymentID = deployment.ID
	return deployment, payload, nil
}

func (s *APIServer) deploymentEnvironment(r *http.Request, orgID string, app applications.Application, environment string) (map[string]string, []string, error) {
	vars, secretRefs, err := s.applicationSvc.SplitEnvironment(r.Context(), orgID, app.ID, environment)
	if err != nil {
		if errors.Is(err, applications.ErrNotFound) {
			return map[string]string{}, nil, nil
		}
		return nil, nil, err
	}
	if len(secretRefs) > 0 {
		if _, err := s.serverSvc.GetAgentPublicKeyPEM(r.Context(), app.ServerID); err != nil {
			return nil, nil, fmt.Errorf("enrolled agent public key is required to deliver encrypted secrets: %w", err)
		}
	}
	return vars, secretRefs, nil
}

func (s *APIServer) enqueueDeployment(r *http.Request, actor auth.Actor, app applications.Application, deployment deployments.Deployment, opType contracts.OperationType, payload any, timeout int) (operations.Operation, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return operations.Operation{}, err
	}
	if err := contracts.ValidatePayload(opType, raw); err != nil {
		return operations.Operation{}, fmt.Errorf("invalid deployment operation: %w", err)
	}
	if timeout == 0 {
		timeout = 900
	}
	op, _, err := s.opsEngine.Enqueue(r.Context(), operations.CreateRequest{
		OrganizationID: app.OrganizationID, ProjectID: app.ProjectID, ServerID: app.ServerID,
		ResourceLockKey: "application:" + app.ID,
		Type:            opType, IdempotencyKey: "deployment:" + deployment.ID,
		TimeoutSeconds: timeout, Retryable: false, CreatedByUserID: actor.UserID,
		ActorRole: actor.Role, Payload: raw,
	})
	if err != nil {
		return operations.Operation{}, err
	}
	if err := s.deploymentSvc.BindOperation(r.Context(), app.OrganizationID, deployment.ID, op.ID); err != nil {
		return operations.Operation{}, err
	}
	if _, err := s.deploymentSvc.Transition(r.Context(), app.OrganizationID, deployment.ID, contracts.DeploymentStatePreparing, ""); err != nil {
		return operations.Operation{}, err
	}
	s.recordAudit(r, audit.Event{
		OrganizationID: app.OrganizationID, ProjectID: app.ProjectID, ServerID: app.ServerID,
		ActorUserID: actor.UserID, ActorRole: actor.Role, SessionID: actor.SessionID,
		Action: "deployment.queued", ResourceType: "deployment", ResourceID: deployment.ID,
		OperationID: op.ID, RedactedParams: map[string]any{"image_ref": deployment.ImageRef},
		Outcome: audit.OutcomeSucceeded,
	})
	return op, nil
}

func writeDeploymentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, deployments.ErrInProgress):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, deployments.ErrInvalidDeployment):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "deployment operation failed")
	}
}
