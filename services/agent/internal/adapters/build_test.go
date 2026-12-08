package adapters

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestGoBuildManagedDockerfile(t *testing.T) {
	runner := NewFakeCommandRunner()
	runner.Handlers["docker"] = func(_ context.Context, args []string) CommandResult {
		if len(args) > 0 && args[0] == "build" {
			return CommandResult{Stdout: "Successfully built image\n"}
		}
		return CommandResult{Stdout: "ghcr.io/acme/widget@sha256:123\n"}
	}
	fs := NewMemFileSystem()
	provisioner := NewProvisioner(runner, fs)
	payload, _ := json.Marshal(contracts.GoBuildPayload{
		BuildID: "build-1", RepositoryURL: "https://github.com/acme/widget.git",
		Branch: "main", CommitSHA: strings.Repeat("a", 40), BuildMode: "managed",
		BuildContext: ".", Package: "./cmd/widget", GoVersion: "1.24",
		CGOEnabled: false, ImageName: "ghcr.io/acme/widget:" + strings.Repeat("a", 40),
		TimeoutSeconds: 600,
	})
	result, err := provisioner.GoBuild(context.Background(), contracts.OperationEnvelope{
		OperationID: "op-1", IdempotencyKey: "idem-1", Payload: payload,
	}, Hooks{})
	if err != nil {
		t.Fatalf("managed build failed: %v", err)
	}
	if result.State != contracts.JobStateSucceeded {
		t.Fatalf("expected succeeded, got %q", result.State)
	}
	if _, err := fs.ReadFile("/tmp/godeploy-build-1-Dockerfile"); err != nil {
		t.Fatalf("managed Dockerfile was not written: %v", err)
	}
	foundBuild := false
	for _, call := range runner.Calls {
		if call.Name == "docker" && len(call.Args) > 0 && call.Args[0] == "build" {
			foundBuild = true
		}
	}
	if !foundBuild {
		t.Fatal("docker build was not invoked")
	}
}

func TestRegistryPublishUsesTypedCommand(t *testing.T) {
	runner := NewFakeCommandRunner()
	runner.Default = func(_ context.Context, name string, args []string) CommandResult {
		return CommandResult{Stdout: "ok\n"}
	}
	provisioner := NewProvisioner(runner, NewMemFileSystem())
	payload, _ := json.Marshal(contracts.RegistryPublishPayload{
		BuildID: "build-1", Registry: "ghcr.io", RegistryUser: "acme",
		RegistryToken: "ghp_secret", ImageRef: "ghcr.io/acme/widget:v1",
		TimeoutSeconds: 300,
	})
	result, err := provisioner.RegistryPublish(context.Background(), contracts.OperationEnvelope{
		OperationID: "op-2", IdempotencyKey: "idem-2", Payload: payload,
	}, Hooks{})
	if err != nil {
		t.Fatalf("publish failed: %v", err)
	}
	if result.State != contracts.JobStateSucceeded {
		t.Fatalf("expected succeeded, got %q", result.State)
	}
	for _, call := range runner.Calls {
		if call.Name == "bash" || call.Name == "sh" {
			t.Fatal("registry publish attempted shell execution")
		}
	}
}
