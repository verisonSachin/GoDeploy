package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

const dockerDaemonJSONPath = "/etc/docker/daemon.json"

// ServerInstallDocker installs Docker Engine and the Compose plugin if missing,
// optionally configures json-file log rotation in /etc/docker/daemon.json,
// enables the docker service, and verifies docker + docker compose versions.
func (p *Provisioner) ServerInstallDocker(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.ServerInstallDockerPayload](contracts.OpServerInstallDocker, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid server.install_docker payload", 1, err)
	}

	hooks.progress("checking_docker", "checking existing Docker installation", 15)
	_, _, verCode, verErr := p.runChecked(ctx, hooks, "docker", "version")
	installedNow := false
	if verErr != nil || verCode != 0 {
		hooks.progress("apt_update", "updating apt package index", 30)
		_, stderr, code, err := p.runChecked(ctx, hooks, "apt-get", "update")
		if err != nil || code != 0 {
			if err == nil {
				err = fmt.Errorf("apt-get update exited with code %d", code)
			}
			return failedResult(env, "apt_update_failed", "apt-get update failed", code, fmt.Errorf("apt-get update: %w (%s)", err, strings.TrimSpace(stderr)))
		}

		hooks.progress("installing_docker", "installing Docker Engine and Compose plugin", 55)
		_, stderr, code, err = p.runChecked(
			ctx,
			hooks,
			"apt-get",
			"install",
			"-y",
			"docker-ce",
			"docker-ce-cli",
			"containerd.io",
			"docker-buildx-plugin",
			"docker-compose-plugin",
		)
		if err != nil || code != 0 {
			if err == nil {
				err = fmt.Errorf("apt-get install exited with code %d", code)
			}
			return failedResult(env, "docker_install_failed", "failed to install Docker packages", code, fmt.Errorf("apt-get install docker: %w (%s)", err, strings.TrimSpace(stderr)))
		}
		installedNow = true
	}

	if payload.ConfigureLogRotation {
		hooks.progress("configuring_log_rotation", "configuring Docker daemon json-file log rotation", 70)
		if err := p.writeDockerLogRotation(); err != nil {
			return failedResult(env, "docker_config_failed", "failed to write /etc/docker/daemon.json", 1, err)
		}
	}

	hooks.progress("enabling_docker", "enabling and starting docker service", 80)
	_, stderr, code, err := p.runChecked(ctx, hooks, "systemctl", "enable", "--now", "docker")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("systemctl enable --now docker exited with code %d", code)
		}
		return failedResult(env, "docker_service_failed", "failed to enable docker service", code, fmt.Errorf("systemctl enable --now docker: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	hooks.progress("verifying_docker", "verifying docker and docker compose versions", 92)
	_, stderr, code, err = p.runChecked(ctx, hooks, "docker", "version")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("docker version exited with code %d", code)
		}
		return failedResult(env, "docker_verify_failed", "docker version verification failed", code, fmt.Errorf("docker version: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	_, stderr, code, err = p.runChecked(ctx, hooks, "docker", "compose", "version")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("docker compose version exited with code %d", code)
		}
		return failedResult(env, "docker_compose_verify_failed", "docker compose version verification failed", code, fmt.Errorf("docker compose version: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	action := "verified Docker Engine and Compose plugin"
	if installedNow {
		action = "installed Docker Engine and Compose plugin"
	}
	return succeededResult(env, fmt.Sprintf("%s (log_rotation=%v)", action, payload.ConfigureLogRotation)), nil
}

func (p *Provisioner) writeDockerLogRotation() error {
	if err := p.fs.MkdirAll(filepath.Dir(dockerDaemonJSONPath), 0o755); err != nil {
		return fmt.Errorf("mkdir /etc/docker: %w", err)
	}

	cfg := make(map[string]any)
	existing, err := p.fs.ReadFile(dockerDaemonJSONPath)
	if err == nil && len(strings.TrimSpace(string(existing))) > 0 {
		if jsonErr := json.Unmarshal(existing, &cfg); jsonErr != nil {
			return fmt.Errorf("parse existing %s: %w", dockerDaemonJSONPath, jsonErr)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", dockerDaemonJSONPath, err)
	}

	cfg["log-driver"] = "json-file"
	cfg["log-opts"] = map[string]string{
		"max-size": "10m",
		"max-file": "5",
	}

	encoded, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal daemon.json: %w", err)
	}
	encoded = append(encoded, '\n')
	return p.fs.WriteFileAtomic(dockerDaemonJSONPath, encoded, 0o644)
}
