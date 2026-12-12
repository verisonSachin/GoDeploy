package adapters

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

func (p *Provisioner) ApplicationDeploy(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.ApplicationDeployPayload](contracts.OpApplicationDeploy, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid application deployment payload", 1, err)
	}
	if len(payload.SecretRefs) != 0 {
		if payload.SealedSecrets == nil || strings.TrimSpace(p.agentPrivKeyPEM) == "" {
			err := fmt.Errorf("secret references cannot be resolved by this agent")
			return failedResult(env, "secret_refs_unsupported", "application deployment secret references are unsupported", 1, err)
		}
		unsealed, err := contracts.UnsealSecretsForAgent(p.agentPrivKeyPEM, payload.SealedSecrets)
		if err != nil {
			return failedResult(env, "secret_unseal_failed", "could not decrypt sealed deployment secrets", 1, err)
		}
		if payload.Env == nil {
			payload.Env = make(map[string]string, len(payload.SecretRefs))
		}
		for _, ref := range payload.SecretRefs {
			val, ok := unsealed[ref]
			if !ok {
				return failedResult(env, "secret_missing", "sealed secret bundle is missing a required secret reference", 1, fmt.Errorf("missing secret %q", ref))
			}
			payload.Env[ref] = val
		}
	}
	if payload.PreDeployBackup && payload.BackupSQLitePath != "" {
		if err := p.runPreDeployBackup(ctx, hooks, payload); err != nil {
			return failedResult(env, "pre_deploy_backup_failed", "pre-deployment SQLite backup failed", 1, err)
		}
	}
	compose, err := contracts.GenerateComposeConfig(payload)
	if err != nil {
		return failedResult(env, "invalid_compose", "application Compose configuration is invalid", 1, err)
	}
	projectName := contracts.ComposeProjectName(payload.ApplicationID)
	composePath := path.Join("/var/lib/godeploy/apps", projectName, "compose.yaml")
	if err := p.fs.MkdirAll(path.Dir(composePath), 0o700); err != nil {
		return failedResult(env, "compose_directory_failed", "could not create application directory", 1, err)
	}
	if err := p.fs.WriteFileAtomic(composePath, compose, 0o600); err != nil {
		return failedResult(env, "compose_write_failed", "could not write application Compose configuration", 1, err)
	}

	baseArgs := []string{"compose", "-p", projectName, "-f", composePath}
	hooks.progress("validating", "validating Docker Compose configuration", 10)
	_, _, code, err := p.runDeploymentCommand(ctx, hooks, payload.Env, append(append([]string(nil), baseArgs...), "config", "--quiet")...)
	if err != nil || code != 0 {
		return commandFailure(env, "compose_invalid", "Docker Compose validation failed", code, err)
	}
	hooks.progress("pulling", "pulling the configured immutable image reference", 30)
	_, _, code, err = p.runDeploymentCommand(ctx, hooks, payload.Env, append(append([]string(nil), baseArgs...), "pull", "app")...)
	if err != nil || code != 0 {
		return commandFailure(env, "image_pull_failed", "application image pull failed", code, err)
	}
	digest, err := p.imageDigest(ctx, payload.ImageRef)
	if err != nil {
		return failedResult(env, "image_digest_unavailable", "could not resolve an immutable image digest", 1, err)
	}
	payload.ImageRef = digest
	compose, err = contracts.GenerateComposeConfig(payload)
	if err != nil {
		return failedResult(env, "invalid_compose", "digest-pinned Compose configuration is invalid", 1, err)
	}
	if err := p.fs.WriteFileAtomic(composePath, compose, 0o600); err != nil {
		return failedResult(env, "compose_write_failed", "could not write digest-pinned Compose configuration", 1, err)
	}
	hooks.progress("validating", "validating digest-pinned Docker Compose configuration", 45)
	_, _, code, err = p.runDeploymentCommand(ctx, hooks, payload.Env, append(append([]string(nil), baseArgs...), "config", "--quiet")...)
	if err != nil || code != 0 {
		return commandFailure(env, "compose_invalid", "digest-pinned Docker Compose validation failed", code, err)
	}
	if len(payload.MigrationHooks) > 0 {
		if res, failed := p.runMigrationHooks(ctx, env, hooks, baseArgs, payload); failed {
			return res, fmt.Errorf("%s", res.ErrorMessage)
		}
	}
	hooks.progress("starting", "recreating the application container", 55)
	_, _, code, err = p.runDeploymentCommand(ctx, hooks, payload.Env, append(append([]string(nil), baseArgs...), "up", "-d", "--force-recreate", "app")...)
	if err != nil || code != 0 {
		return commandFailure(env, "container_start_failed", "application container failed to start", code, err)
	}

	containerName := projectName + "-app"
	stdout, stderr, code, err := p.runner.Run(ctx, "docker", "inspect", "--format", "{{.State.Running}}", containerName)
	if err != nil || code != 0 || strings.TrimSpace(stdout) != "true" {
		if err == nil {
			err = fmt.Errorf("container %s is not running: %s", containerName, strings.TrimSpace(stderr))
		}
		return commandFailure(env, "container_not_running", "application container is not running", code, err)
	}

	hooks.progress("health_check", "checking application health", 75)
	if payload.HealthCheckPath != "" && p.healthCheck != nil {
		healthCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if err := waitForApplicationHealth(healthCtx, payload.ContainerPort, payload.HealthCheckPath, p.healthCheck); err != nil {
			logs, _, _, logErr := p.runner.Run(ctx, "docker", append(baseArgs, "logs", "--no-color", "--tail", "200", "app")...)
			if strings.TrimSpace(logs) != "" {
				hooks.log("stdout", redactEnvironment(logs, payload.Env))
			}
			if logErr != nil {
				hooks.log("system", "could not retrieve application logs after health-check failure")
			}
			return failedResult(env, "health_check_failed", "application health check failed", 1, err)
		}
	}

	hooks.progress("complete", "application deployment is healthy", 100)
	return succeededResult(env, "image_ref="+payload.ImageRef), nil
}

func (p *Provisioner) ApplicationRollback(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	rollback, err := decodePayload[contracts.ApplicationRollbackPayload](contracts.OpApplicationRollback, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid application rollback payload", 1, err)
	}
	if rollback.ContainerPort == 0 {
		err := fmt.Errorf("rollback payload is missing application runtime configuration")
		return failedResult(env, "invalid_payload", "rollback requires the recorded application runtime configuration", 1, err)
	}
	payload := contracts.ApplicationDeployPayload{
		ApplicationID: rollback.ApplicationID, DeploymentID: rollback.DeploymentID,
		Environment: rollback.Environment,
		ImageRef:    rollback.TargetImageRef, ContainerPort: rollback.ContainerPort,
		BindLoopback: rollback.BindLoopback, HealthCheckPath: rollback.HealthCheckPath,
		RestartPolicy: rollback.RestartPolicy, CPULimit: rollback.CPULimit,
		MemoryLimit: rollback.MemoryLimit, StoragePaths: rollback.StoragePaths,
		Env: rollback.Env, SecretRefs: rollback.SecretRefs, SealedSecrets: rollback.SealedSecrets,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "could not encode rollback configuration", 1, err)
	}
	deployEnv := env
	deployEnv.Type = contracts.OpApplicationDeploy
	deployEnv.Payload = raw
	result, err := p.ApplicationDeploy(ctx, deployEnv, hooks)
	result.OperationID = env.OperationID
	result.IdempotencyKey = env.IdempotencyKey
	return result, err
}

func (p *Provisioner) runDeploymentCommand(ctx context.Context, hooks Hooks, env map[string]string, args ...string) (string, string, int, error) {
	hooks.log("system", "exec: docker "+strings.Join(args, " "))
	stdout, stderr, code, err := p.runner.Run(ctx, "docker", args...)
	if strings.TrimSpace(stdout) != "" {
		hooks.log("stdout", redactEnvironment(stdout, env))
	}
	if strings.TrimSpace(stderr) != "" {
		hooks.log("stderr", redactEnvironment(stderr, env))
	}
	return stdout, stderr, code, err
}

func (p *Provisioner) imageDigest(ctx context.Context, imageRef string) (string, error) {
	stdout, _, code, err := p.runner.Run(ctx, "docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", imageRef)
	if err != nil {
		return "", err
	}
	if code != 0 || strings.TrimSpace(stdout) == "" || strings.Contains(stdout, "<no value>") {
		if isSHA256ImageRef(imageRef) {
			return imageRef, nil
		}
		return "", fmt.Errorf("no repository digest for image %q", imageRef)
	}
	digest := strings.TrimSpace(stdout)
	if !isSHA256ImageRef(digest) {
		return "", fmt.Errorf("Docker returned an invalid image digest for %q", imageRef)
	}
	return digest, nil
}

func isSHA256ImageRef(imageRef string) bool {
	const marker = "@sha256:"
	index := strings.LastIndex(imageRef, marker)
	if index <= 0 || len(imageRef)-index-len(marker) != 64 {
		return false
	}
	_, err := hex.DecodeString(imageRef[index+len(marker):])
	return err == nil
}

func waitForApplicationHealth(ctx context.Context, port int, healthPath string, check func(context.Context, int, string) error) error {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var lastErr error
	for {
		if err := check(ctx, port, healthPath); err == nil {
			return nil
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("health check timed out: %w", lastErr)
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func checkApplicationHealth(ctx context.Context, port int, healthPath string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d%s", port, healthPath), nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	closeErr := response.Body.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("health endpoint returned status %d", response.StatusCode)
	}
	return nil
}

func redactEnvironment(input string, env map[string]string) string {
	for _, value := range env {
		if value != "" {
			input = strings.ReplaceAll(input, value, "[REDACTED]")
		}
	}
	return input
}

func commandFailure(env contracts.OperationEnvelope, code, summary string, exitCode int, err error) (contracts.OperationResult, error) {
	if err == nil {
		err = fmt.Errorf("command exited with code %d", exitCode)
	}
	return failedResult(env, code, summary, exitCode, err)
}

func (p *Provisioner) BackupCreate(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.BackupCreatePayload](contracts.OpBackupCreate, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid SQLite backup payload", 1, err)
	}

	if err := p.fs.MkdirAll(path.Dir(payload.Destination), 0o700); err != nil {
		return failedResult(env, "backup_directory_failed", "could not create SQLite backup directory", 1, err)
	}

	hooks.progress("backup", "creating verified SQLite online backup", 10)
	_, _, code, err := p.runChecked(ctx, hooks, "sqlite3", payload.SQLitePath, ".backup "+payload.Destination)
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("sqlite3 backup exited with code %d", code)
		}
		return failedResult(env, "backup_failed", "SQLite backup failed", code, err)
	}

	stat, err := p.fs.Stat(payload.Destination)
	if err != nil || stat == nil || stat.Size() <= 0 {
		if err == nil {
			err = fmt.Errorf("backup artifact is missing or empty")
		}
		return failedResult(env, "backup_verification_failed", "SQLite backup verification failed", 1, err)
	}

	hooks.progress("verify", "verifying SQLite backup integrity", 90)
	_, _, code, err = p.runChecked(ctx, hooks, "sqlite3", payload.Destination, "PRAGMA integrity_check;")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("sqlite3 integrity check exited with code %d", code)
		}
		return failedResult(env, "backup_verification_failed", "SQLite backup verification failed", code, err)
	}

	return succeededResult(env, "SQLite backup created and verified"), nil
}

func (p *Provisioner) BackupRestore(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.BackupRestorePayload](contracts.OpBackupRestore, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid SQLite restore payload", 1, err)
	}
	if !payload.Confirmed {
		return failedResult(env, "confirmation_required", "explicit restore confirmation is required", 1, fmt.Errorf("confirmed must be true"))
	}

	backupPath := payload.BackupPath
	if payload.IsolatedVerify {
		hooks.progress("verify", "verifying backup in isolated location", 20)
		isolated := "/var/lib/godeploy/restore-verify/" + payload.BackupID + ".db"
		if err := p.fs.MkdirAll(path.Dir(isolated), 0o700); err != nil {
			return failedResult(env, "restore_verify_failed", "could not prepare isolated restore verification", 1, err)
		}
		_, _, code, err := p.runChecked(ctx, hooks, "sqlite3", backupPath, ".backup "+isolated)
		if err != nil || code != 0 {
			if err == nil {
				err = fmt.Errorf("isolated restore verification exited with code %d", code)
			}
			return failedResult(env, "restore_verify_failed", "isolated restore verification failed", code, err)
		}
		backupPath = isolated
	}

	hooks.progress("restore", "restoring SQLite database", 50)
	_, _, code, err := p.runChecked(ctx, hooks, "sqlite3", payload.SQLitePath, ".restore "+backupPath)
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("sqlite3 restore exited with code %d", code)
		}
		return failedResult(env, "restore_failed", "SQLite restore failed", code, err)
	}

	return succeededResult(env, "SQLite backup restored successfully"), nil
}

func (p *Provisioner) runPreDeployBackup(ctx context.Context, hooks Hooks, payload contracts.ApplicationDeployPayload) error {
	hooks.progress("backup", "creating pre-deployment SQLite online backup", 5)
	dest := strings.TrimSpace(payload.BackupDestination)
	if dest == "" {
		dest = fmt.Sprintf("/var/lib/godeploy/backups/%s/predeploy-%d.db",
			contracts.ComposeProjectName(payload.ApplicationID), time.Now().UTC().Unix())
	}
	if err := p.fs.MkdirAll(path.Dir(dest), 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	hooks.log("system", fmt.Sprintf("creating pre-deployment SQLite backup of %s -> %s", payload.BackupSQLitePath, dest))
	_, stderr, code, err := p.runner.Run(ctx, "sqlite3", payload.BackupSQLitePath, ".backup "+dest)
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("sqlite3 exited with code %d: %s", code, strings.TrimSpace(stderr))
		}
		return err
	}
	return nil
}

func (p *Provisioner) runMigrationHooks(
	ctx context.Context,
	env contracts.OperationEnvelope,
	hooks Hooks,
	baseArgs []string,
	payload contracts.ApplicationDeployPayload,
) (contracts.OperationResult, bool) {
	ordered := append([]contracts.MigrationHook(nil), payload.MigrationHooks...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Order < ordered[j].Order
	})
	hooks.progress("migrating", fmt.Sprintf("running %d ordered migration hook(s)", len(ordered)), 50)
	for _, hook := range ordered {
		hookCtx := ctx
		var cancel context.CancelFunc
		if hook.TimeoutSeconds > 0 {
			hookCtx, cancel = context.WithTimeout(ctx, time.Duration(hook.TimeoutSeconds)*time.Second)
		}
		args := append(append([]string(nil), baseArgs...), "run", "--rm", "-T", "--no-deps", "app", hook.Command)
		args = append(args, hook.Args...)
		hooks.log("system", fmt.Sprintf("running migration hook %q (order=%d)", hook.Name, hook.Order))
		_, _, code, err := p.runDeploymentCommand(hookCtx, hooks, payload.Env, args...)
		if cancel != nil {
			cancel()
		}
		if err != nil || code != 0 {
			res, _ := commandFailure(env, "migration_hook_failed", fmt.Sprintf("migration hook %q failed", hook.Name), code, err)
			return res, true
		}
	}
	return contracts.OperationResult{}, false
}
