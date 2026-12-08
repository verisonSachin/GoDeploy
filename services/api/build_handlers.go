package main

import (
	"encoding/json"
	"net/http"

	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/pkg/contracts"
)

func (s *APIServer) handleCreateBuild(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	var req struct {
		ProjectID      string            `json:"project_id"`
		ServerID       string            `json:"server_id"`
		BuildID        string            `json:"build_id"`
		RepositoryURL  string            `json:"repository_url"`
		Branch         string            `json:"branch"`
		CommitSHA      string            `json:"commit_sha"`
		BuildMode      string            `json:"build_mode"`
		DockerfilePath string            `json:"dockerfile_path"`
		BuildContext   string            `json:"build_context"`
		Package        string            `json:"package"`
		GoVersion      string            `json:"go_version"`
		CGOEnabled     bool              `json:"cgo_enabled"`
		CGORuntimeLibs []string          `json:"cgo_runtime_libraries"`
		BuildArgs      map[string]string `json:"build_args"`
		ImageName      string            `json:"image_name"`
		CPULimit       string            `json:"cpu_limit"`
		MemoryLimit    string            `json:"memory_limit"`
		TimeoutSeconds int               `json:"timeout_seconds"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppDeploy, auth.Scope{OrganizationID: orgID, ProjectID: req.ProjectID}, "build.create", "build", req.BuildID)
	if !ok {
		return
	}
	payload := contracts.GoBuildPayload{
		BuildID: req.BuildID, RepositoryURL: req.RepositoryURL, Branch: req.Branch,
		CommitSHA: req.CommitSHA, BuildMode: req.BuildMode, DockerfilePath: req.DockerfilePath,
		BuildContext: req.BuildContext, Package: req.Package, GoVersion: req.GoVersion,
		CGOEnabled: req.CGOEnabled, CGORuntimeLibs: req.CGORuntimeLibs, BuildArgs: req.BuildArgs,
		ImageName: req.ImageName, CPULimit: req.CPULimit, MemoryLimit: req.MemoryLimit,
		TimeoutSeconds: req.TimeoutSeconds,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := contracts.ValidatePayload(contracts.OpGoBuild, raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	op, _, err := s.opsEngine.Enqueue(r.Context(), operations.CreateRequest{
		OrganizationID:  orgID,
		ProjectID:       req.ProjectID,
		ServerID:        req.ServerID,
		ResourceLockKey: "server:" + req.ServerID,
		Type:            contracts.OpGoBuild,
		IdempotencyKey:  "build:" + req.BuildID,
		TimeoutSeconds:  req.TimeoutSeconds,
		Retryable:       false,
		CreatedByUserID: actor.UserID,
		ActorRole:       actor.Role,
		Payload:         raw,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"operation_id": op.ID, "state": op.State, "operation": op})
}

func (s *APIServer) handlePublishBuild(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("orgID")
	buildID := r.PathValue("buildID")
	var req struct {
		ProjectID      string `json:"project_id"`
		ServerID       string `json:"server_id"`
		Registry       string `json:"registry"`
		RegistryUser   string `json:"registry_user"`
		RegistryToken  string `json:"registry_token"`
		ImageRef       string `json:"image_ref"`
		ImageDigest    string `json:"image_digest"`
		TimeoutSeconds int    `json:"timeout_seconds"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor, ok := s.authorizeOrg(w, r, orgID, auth.PermAppDeploy, auth.Scope{OrganizationID: orgID, ProjectID: req.ProjectID}, "build.publish", "build", buildID)
	if !ok {
		return
	}
	payload := contracts.RegistryPublishPayload{
		BuildID: buildID, Registry: req.Registry, RegistryUser: req.RegistryUser,
		RegistryToken: req.RegistryToken, ImageRef: req.ImageRef,
		ImageDigest: req.ImageDigest, TimeoutSeconds: req.TimeoutSeconds,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := contracts.ValidatePayload(contracts.OpRegistryPublish, raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	op, _, err := s.opsEngine.Enqueue(r.Context(), operations.CreateRequest{
		OrganizationID:  orgID,
		ProjectID:       req.ProjectID,
		ServerID:        req.ServerID,
		ResourceLockKey: "server:" + req.ServerID,
		Type:            contracts.OpRegistryPublish,
		IdempotencyKey:  "publish:" + buildID,
		TimeoutSeconds:  req.TimeoutSeconds,
		Retryable:       false,
		CreatedByUserID: actor.UserID,
		ActorRole:       actor.Role,
		Payload:         raw,
		ParamsForRedaction: map[string]any{
			"registry_token": req.RegistryToken,
		},
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"operation_id": op.ID, "state": op.State, "operation": op})
}
