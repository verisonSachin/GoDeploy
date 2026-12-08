package contracts

import (
	"strings"
	"testing"
)

func TestGenerateComposeConfigEscapesEnvironmentAndKeepsPersistentLoopbackSettings(t *testing.T) {
	config, err := GenerateComposeConfig(ApplicationDeployPayload{
		ApplicationID: "app_123", ImageRef: "ghcr.io/acme/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ContainerPort: 8080, BindLoopback: true, RestartPolicy: "unless-stopped",
		CPULimit: "1.5", MemoryLimit: "512M", StoragePaths: []string{"/var/lib/godeploy/data"},
		Env: map[string]string{"DATABASE_URL": "postgres://db/app?password=$value"},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(config)
	for _, required := range []string{
		"127.0.0.1:8080:8080", "/var/lib/godeploy/data", "restart: \"unless-stopped\"",
		"cpus: \"1.5\"", "memory: \"512M\"", "$$value",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("Compose config missing %q:\n%s", required, text)
		}
	}
	if !strings.Contains(text, "password=$$value") {
		t.Fatalf("Compose environment value was not escaped: %s", text)
	}
}

func TestComposeProjectNameIsSafeAndBounded(t *testing.T) {
	name := ComposeProjectName(strings.Repeat("A_", 80))
	if len(name) > 60 || strings.ContainsAny(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ.") {
		t.Fatalf("unsafe project name %q (length %d)", name, len(name))
	}
}
