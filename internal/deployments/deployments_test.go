package deployments

import (
	"context"
	"errors"
	"testing"

	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestServiceEnforcesActiveDeploymentLockAndTransitions(t *testing.T) {
	ctx := context.Background()
	service := NewService(NewMemoryStore())
	first, err := service.Create(ctx, "org-1", "project-1", "app-1", "server-1", "ghcr.io/acme/app:v1", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, "org-1", "project-1", "app-1", "server-1", "ghcr.io/acme/app:v2", ""); !errors.Is(err, ErrInProgress) {
		t.Fatalf("second active deployment error = %v, want ErrInProgress", err)
	}
	if _, err := service.Transition(ctx, "org-1", first.ID, contracts.DeploymentStateSuccessful, ""); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("queued-to-success transition error = %v, want ErrInvalidTransition", err)
	}
	for _, state := range []contracts.DeploymentState{
		contracts.DeploymentStatePreparing,
		contracts.DeploymentStatePulling,
		contracts.DeploymentStateStarting,
		contracts.DeploymentStateHealthChecking,
		contracts.DeploymentStateSuccessful,
	} {
		if _, err := service.Transition(ctx, "org-1", first.ID, state, ""); err != nil {
			t.Fatalf("transition to %q: %v", state, err)
		}
	}
	if _, err := service.Create(ctx, "org-1", "project-1", "app-1", "server-1", "ghcr.io/acme/app:v2", ""); err != nil {
		t.Fatalf("new deployment after terminal state: %v", err)
	}
}

func TestServiceRejectsImageRefsWithoutResolvedDigest(t *testing.T) {
	service := NewService(NewMemoryStore())
	deployment, err := service.Create(context.Background(), "org-1", "project-1", "app-1", "server-1", "ghcr.io/acme/app:v1", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetImageRef(context.Background(), "org-1", deployment.ID, "ghcr.io/acme/app:v1"); !errors.Is(err, ErrInvalidDeployment) {
		t.Fatalf("tag-only image reference error = %v, want ErrInvalidDeployment", err)
	}
	if err := service.SetImageRef(context.Background(), "org-1", deployment.ID,
		"ghcr.io/acme/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("digest image reference: %v", err)
	}
}
