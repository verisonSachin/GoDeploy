package applications

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/godeploy/godeploy/internal/secrets"
)

func testApplicationService(t *testing.T) *Service {
	t.Helper()
	keyRing, err := secrets.NewKeyRing(1, strings.Repeat("12", 32))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(ServiceConfig{Store: NewMemoryStore(), KeyRing: keyRing})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func validApplication() Application {
	return Application{
		OrganizationID: "org-1", ProjectID: "project-1", ServerID: "server-1",
		Slug: "api", Name: "API", RepositoryURL: "https://github.com/acme/api.git",
		Branch: "main", BuildMode: "managed", ContainerPort: 8080,
		HealthCheck: "/healthz", RestartPolicy: "unless-stopped",
		StoragePaths: []string{"/var/lib/godeploy/data"},
	}
}

func TestCreateApplicationAndTenantBoundaries(t *testing.T) {
	service := testApplicationService(t)
	app, err := service.Create(context.Background(), validApplication())
	if err != nil {
		t.Fatalf("create application: %v", err)
	}
	if app.DockerfilePath != "Dockerfile" || app.BuildContext != "." || app.Package != "./..." {
		t.Fatalf("expected build defaults, got %+v", app)
	}
	if _, err := service.Get(context.Background(), "org-2", app.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected cross-organization lookup to fail, got %v", err)
	}
	if _, err := service.Create(context.Background(), validApplication()); !errors.Is(err, ErrSlugTaken) {
		t.Fatalf("expected duplicate slug error, got %v", err)
	}
}

func TestEnvironmentSecretsAreEncryptedAndMasked(t *testing.T) {
	service := testApplicationService(t)
	app, err := service.Create(context.Background(), validApplication())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	env, err := service.SaveEnvironment(ctx, "org-1", app.ID, "production", EnvironmentInput{
		Variables: map[string]string{"LOG_LEVEL": "info"},
		Secrets:   map[string]string{"DATABASE_PASSWORD": "initial-secret"},
	})
	if err != nil {
		t.Fatalf("save environment: %v", err)
	}
	encoded, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "initial-secret") {
		t.Fatal("secret value was exposed in environment response")
	}
	if len(env.Variables) != 2 || !env.Variables[1].Secret && !env.Variables[0].Secret {
		t.Fatalf("expected one masked secret variable, got %+v", env.Variables)
	}
	resolved, err := service.ResolveEnvironment(ctx, "org-1", app.ID, "production")
	if err != nil {
		t.Fatalf("resolve environment: %v", err)
	}
	if resolved["DATABASE_PASSWORD"] != "initial-secret" || resolved["LOG_LEVEL"] != "info" {
		t.Fatalf("unexpected resolved environment: %#v", resolved)
	}

	updated, err := service.SaveEnvironment(ctx, "org-1", app.ID, "production", EnvironmentInput{
		Secrets: map[string]string{"DATABASE_PASSWORD": "rotated-secret"},
	})
	if err != nil {
		t.Fatalf("rotate environment secret: %v", err)
	}
	if updated.ID != env.ID {
		t.Fatalf("environment id changed during replacement: old=%s new=%s", env.ID, updated.ID)
	}
	resolved, err = service.ResolveEnvironment(ctx, "org-1", app.ID, "production")
	if err != nil || resolved["DATABASE_PASSWORD"] != "rotated-secret" {
		t.Fatalf("secret rotation failed: resolved=%#v err=%v", resolved, err)
	}
}

func TestApplicationConfigurationRejectsUnsafePathsAndEnvironmentNames(t *testing.T) {
	service := testApplicationService(t)
	app := validApplication()
	app.StoragePaths = []string{"/srv/data/../etc"}
	if _, err := service.Create(context.Background(), app); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected unsafe storage path rejection, got %v", err)
	}
	app = validApplication()
	app.HealthCheck = "/health; touch /tmp/x"
	if _, err := service.Create(context.Background(), app); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected unsafe health check rejection, got %v", err)
	}
	app, err := service.Create(context.Background(), validApplication())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.SaveEnvironment(context.Background(), "org-1", app.ID, "preview", EnvironmentInput{}); !errors.Is(err, ErrInvalidEnvName) {
		t.Fatalf("expected unsupported environment rejection, got %v", err)
	}
}
