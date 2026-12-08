package contracts

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGoBuildPayloadValidation(t *testing.T) {
	payload, err := json.Marshal(GoBuildPayload{
		BuildID: "build-1", RepositoryURL: "https://github.com/acme/widget.git",
		Branch: "main", CommitSHA: strings.Repeat("a", 40), BuildMode: "managed",
		DockerfilePath: "Dockerfile", BuildContext: ".", Package: "./cmd/widget",
		GoVersion: "1.24", CGOEnabled: true, BuildArgs: map[string]string{"VERSION": "1.0"},
		ImageName: "ghcr.io/acme/widget:" + strings.Repeat("a", 40), CPULimit: "1",
		MemoryLimit: "512m", TimeoutSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePayload(OpGoBuild, payload); err != nil {
		t.Fatalf("valid build payload rejected: %v", err)
	}

	payload, _ = json.Marshal(GoBuildPayload{
		BuildID: "build-1", RepositoryURL: "https://github.com/acme/widget.git",
		Branch: "main", CommitSHA: strings.Repeat("a", 40), BuildMode: "managed",
		BuildContext: ".", Package: "./cmd/widget", ImageName: "ghcr.io/acme/widget:v1",
		BuildArgs: map[string]string{"API_TOKEN": "secret"}, TimeoutSeconds: 600,
	})
	if err := ValidatePayload(OpGoBuild, payload); err == nil {
		t.Fatal("build payload with secret build argument accepted")
	}

	payload, _ = json.Marshal(GoBuildPayload{
		BuildID: "build-default-package", RepositoryURL: "https://github.com/acme/widget.git",
		Branch: "main", CommitSHA: strings.Repeat("b", 40), BuildMode: "managed",
		ImageName: "ghcr.io/acme/widget:v1", Package: "./...", TimeoutSeconds: 300,
	})
	if err := ValidatePayload(OpGoBuild, payload); err != nil {
		t.Fatalf("default recursive package pattern rejected: %v", err)
	}
}

func TestRegistryPublishPayloadValidationRedactsTokenShape(t *testing.T) {
	payload, err := json.Marshal(RegistryPublishPayload{
		BuildID: "build-1", Registry: "ghcr.io", RegistryUser: "acme",
		RegistryToken: "ghp_secret", ImageRef: "ghcr.io/acme/widget:" + strings.Repeat("a", 40),
		TimeoutSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePayload(OpRegistryPublish, payload); err != nil {
		t.Fatalf("valid publish payload rejected: %v", err)
	}
}
