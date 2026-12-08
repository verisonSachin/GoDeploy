package adapters

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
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

func TestApplicationDeployUnsealsSecretsRunsBackupAndOrderedMigrationHooks(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, _ := x509.MarshalECPrivateKey(priv)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}))
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	bundle, err := contracts.SealSecretsForAgent(pubPEM, map[string]string{
		"DATABASE_PASSWORD": "ultra-secret-password",
	})
	if err != nil {
		t.Fatal(err)
	}

	runner := NewFakeCommandRunner()
	runner.Default = func(_ context.Context, _ string, args []string) CommandResult {
		if len(args) >= 2 && args[0] == "image" && args[1] == "inspect" {
			return CommandResult{Stdout: "ghcr.io/acme/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
		}
		if len(args) >= 2 && args[0] == "inspect" {
			return CommandResult{Stdout: "true"}
		}
		if len(args) >= 7 && args[5] == "run" {
			return CommandResult{Stdout: "DATABASE_PASSWORD=ultra-secret-password migrated"}
		}
		return CommandResult{}
	}
	fs := NewMemFileSystem()
	provisioner := NewProvisioner(runner, fs)
	provisioner.SetAgentPrivateKeyPEM(privPEM)
	var logged strings.Builder
	hooks := Hooks{OnLog: func(_, line string) { logged.WriteString(line + "\n") }}

	env := makeEnvelope(contracts.OpApplicationDeploy, contracts.ApplicationDeployPayload{
		ApplicationID:     "app-sec",
		DeploymentID:      "dep-sec",
		Environment:       "production",
		ImageRef:          "ghcr.io/acme/app:v1",
		ContainerPort:     8080,
		BindLoopback:      true,
		PreDeployBackup:   true,
		BackupSQLitePath:  "/var/lib/godeploy/data/app.db",
		BackupDestination: "/var/lib/godeploy/backups/pre.db",
		Env:               map[string]string{"LOG_LEVEL": "info"},
		SecretRefs:        []string{"DATABASE_PASSWORD"},
		SealedSecrets:     bundle,
		MigrationHooks: []contracts.MigrationHook{
			{Name: "second", Command: "/app/seed", Order: 2},
			{Name: "first", Command: "/app/migrate", Args: []string{"up"}, Order: 1},
		},
	})

	result, err := provisioner.ApplicationDeploy(context.Background(), env, hooks)
	if err != nil || result.State != contracts.JobStateSucceeded {
		t.Fatalf("ApplicationDeploy() = (%+v, %v), want success", result, err)
	}

	if strings.Contains(logged.String(), "ultra-secret-password") {
		t.Fatalf("logs exposed unsealed secret: %s", logged.String())
	}

	configPath := "/var/lib/godeploy/apps/" + contracts.ComposeProjectName("app-sec") + "/compose.yaml"
	if !strings.Contains(string(fs.Files[configPath]), "ultra-secret-password") {
		t.Fatal("expected unsealed secret to be rendered into 0600 compose configuration")
	}

	var cmds []string
	for _, call := range runner.Calls {
		cmds = append(cmds, call.Name+" "+strings.Join(call.Args, " "))
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "sqlite3 /var/lib/godeploy/data/app.db .backup /var/lib/godeploy/backups/pre.db") {
		t.Fatalf("expected pre-deploy sqlite3 backup call, got:\n%s", joined)
	}
	firstIdx := strings.Index(joined, "run --rm -T --no-deps app /app/migrate up")
	secondIdx := strings.Index(joined, "run --rm -T --no-deps app /app/seed")
	upIdx := strings.Index(joined, "up -d --force-recreate app")
	if firstIdx < 0 || secondIdx < 0 || upIdx < 0 || !(firstIdx < secondIdx && secondIdx < upIdx) {
		t.Fatalf("expected ordered migration hooks before container up, got:\n%s", joined)
	}
}
