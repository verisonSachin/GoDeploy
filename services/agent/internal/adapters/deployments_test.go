package adapters

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestApplicationDeployPinsImageAndPreservesPersistentStorage(t *testing.T) {
	runner := NewFakeCommandRunner()
	runner.Default = func(_ context.Context, _ string, args []string) CommandResult {
		if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
			return CommandResult{Stdout: "ghcr.io/acme/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
		}
		if len(args) >= 2 && args[0] == "inspect" {
			return CommandResult{Stdout: "true"}
		}
		if len(args) >= 7 && args[5] == "config" {
			return CommandResult{Stdout: "password=short-secret"}
		}
		return CommandResult{}
	}
	fs := NewMemFileSystem()
	provisioner := NewProvisioner(runner, fs)
	var logged strings.Builder
	hooks := Hooks{OnLog: func(_, line string) { logged.WriteString(line) }}
	env := makeEnvelope(contracts.OpApplicationDeploy, contracts.ApplicationDeployPayload{
		ApplicationID: "app-123", DeploymentID: "dep-456",
		ImageRef: "ghcr.io/acme/app:latest", ContainerPort: 8080, BindLoopback: true,
		StoragePaths: []string{"/var/lib/godeploy/data"},
		Env:          map[string]string{"APP_MODE": "prod", "DB_PASSWORD": "short-secret"},
	})

	result, err := provisioner.ApplicationDeploy(context.Background(), env, hooks)
	if err != nil || result.State != contracts.JobStateSucceeded {
		t.Fatalf("ApplicationDeploy() = (%+v, %v), want success", result, err)
	}
	project := contracts.ComposeProjectName("app-123")
	configPath := "/var/lib/godeploy/apps/" + project + "/compose.yaml"
	if got := fs.Perms[configPath]; got != 0o600 {
		t.Fatalf("Compose file mode = %o, want 0600", got)
	}
	config := string(fs.Files[configPath])
	if !strings.Contains(config, "ghcr.io/acme/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Fatalf("Compose config is not pinned to resolved image digest: %s", config)
	}
	if !strings.Contains(config, "127.0.0.1:8080:8080") || !strings.Contains(config, "/var/lib/godeploy/data") {
		t.Fatalf("Compose config lost loopback binding or persistent storage: %s", config)
	}
	if strings.Contains(logged.String(), "short-secret") {
		t.Fatalf("operation logs exposed an environment value: %s", logged.String())
	}
	for _, call := range runner.Calls {
		for _, arg := range call.Args {
			if arg == "down" {
				t.Fatalf("deployment must not tear down volumes: %v", call.Args)
			}
		}
	}
}

func TestApplicationDeployFailsWhenHealthCheckDoesNotPass(t *testing.T) {
	runner := NewFakeCommandRunner()
	runner.Default = func(_ context.Context, _ string, args []string) CommandResult {
		if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
			return CommandResult{Stdout: "ghcr.io/acme/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
		}
		if len(args) >= 2 && args[0] == "inspect" {
			return CommandResult{Stdout: "true"}
		}
		return CommandResult{}
	}
	provisioner := NewProvisioner(runner, NewMemFileSystem())
	provisioner.healthCheck = func(ctx context.Context, _ int, _ string) error {
		<-ctx.Done()
		return errors.New("health endpoint unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	env := makeEnvelope(contracts.OpApplicationDeploy, contracts.ApplicationDeployPayload{
		ApplicationID: "app-123", ImageRef: "ghcr.io/acme/app:v1",
		ContainerPort: 8080, BindLoopback: true, HealthCheckPath: "/healthz",
	})

	result, err := provisioner.ApplicationDeploy(ctx, env, Hooks{})
	if err == nil || result.State != contracts.JobStateFailed || result.ErrorCode != "health_check_failed" {
		t.Fatalf("ApplicationDeploy() = (%+v, %v), want health-check failure", result, err)
	}
}

func TestApplicationRollbackUsesSelectedImage(t *testing.T) {
	runner := NewFakeCommandRunner()
	runner.Default = func(_ context.Context, _ string, args []string) CommandResult {
		if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
			return CommandResult{Stdout: "ghcr.io/acme/app@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}
		}
		if len(args) >= 2 && args[0] == "inspect" {
			return CommandResult{Stdout: "true"}
		}
		return CommandResult{}
	}
	fs := NewMemFileSystem()
	provisioner := NewProvisioner(runner, fs)
	env := makeEnvelope(contracts.OpApplicationRollback, contracts.ApplicationRollbackPayload{
		ApplicationID: "app-123", DeploymentID: "dep-old",
		TargetImageRef: "ghcr.io/acme/app:v1", ContainerPort: 8080,
		BindLoopback: true, StoragePaths: []string{"/var/lib/godeploy/data"},
	})

	result, err := provisioner.ApplicationRollback(context.Background(), env, Hooks{})
	if err != nil || result.State != contracts.JobStateSucceeded {
		t.Fatalf("ApplicationRollback() = (%+v, %v), want success", result, err)
	}
	configPath := "/var/lib/godeploy/apps/" + contracts.ComposeProjectName("app-123") + "/compose.yaml"
	if !strings.Contains(string(fs.Files[configPath]), "ghcr.io/acme/app@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789") {
		t.Fatalf("rollback did not apply the selected prior image: %s", fs.Files[configPath])
	}
}
