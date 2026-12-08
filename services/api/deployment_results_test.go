package main

import (
	"context"
	"testing"

	"github.com/godeploy/godeploy/internal/deployments"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestCompleteDeploymentOperationRecordsDigestAndSuccessfulState(t *testing.T) {
	ctx := context.Background()
	service := deployments.NewService(deployments.NewMemoryStore())
	deployment, err := service.Create(ctx, "org-1", "project-1", "app-1", "server-1", "ghcr.io/acme/app:v1", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.BindOperation(ctx, "org-1", deployment.ID, "op-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Transition(ctx, "org-1", deployment.ID, contracts.DeploymentStatePreparing, ""); err != nil {
		t.Fatal(err)
	}
	server := &APIServer{deploymentSvc: service}
	digest := "ghcr.io/acme/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := server.completeDeploymentOperation(ctx, operations.Operation{
		ID: "op-1", State: contracts.JobStateSucceeded,
	}, contracts.OperationResult{Summary: "image_ref=" + digest}); err != nil {
		t.Fatal(err)
	}
	got, err := service.Get(ctx, "org-1", deployment.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != contracts.DeploymentStateSuccessful || got.ImageRef != digest || got.CompletedAt == nil {
		t.Fatalf("deployment result = %+v, want successful digest-pinned record", got)
	}
}

func TestCompleteDeploymentOperationMapsHealthFailure(t *testing.T) {
	ctx := context.Background()
	service := deployments.NewService(deployments.NewMemoryStore())
	deployment, err := service.Create(ctx, "org-1", "project-1", "app-1", "server-1", "ghcr.io/acme/app:v1", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.BindOperation(ctx, "org-1", deployment.ID, "op-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Transition(ctx, "org-1", deployment.ID, contracts.DeploymentStatePreparing, ""); err != nil {
		t.Fatal(err)
	}
	server := &APIServer{deploymentSvc: service}
	if err := server.completeDeploymentOperation(ctx, operations.Operation{
		ID: "op-1", State: contracts.JobStateFailed,
	}, contracts.OperationResult{ErrorCode: "health_check_failed", ErrorMessage: "not healthy"}); err != nil {
		t.Fatal(err)
	}
	got, err := service.Get(ctx, "org-1", deployment.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != contracts.DeploymentStateHealthCheckFailed || got.ErrorMessage != "not healthy" {
		t.Fatalf("deployment result = %+v, want health-check failure", got)
	}
}
