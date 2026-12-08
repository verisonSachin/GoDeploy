package adapters

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

const sshdDropInPath = "/etc/ssh/sshd_config.d/99-godeploy.conf"

// ServerCreateUser creates a non-root Linux user idempotently, configures sudo if requested,
// and installs authorized SSH public keys with strict 0700/0600 permissions.
func (p *Provisioner) ServerCreateUser(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.ServerCreateUserPayload](contracts.OpServerCreateUser, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid server.create_user payload", 1, err)
	}
	if payload.Username == "root" {
		return failedResult(env, "invalid_username", "cannot create root user", 1, errors.New("cannot create root user"))
	}

	hooks.progress("checking_user", fmt.Sprintf("checking linux user %s", payload.Username), 20)
	_, _, idCode, idErr := p.runChecked(ctx, hooks, "id", "-u", payload.Username)
	userCreated := false
	if idErr != nil || idCode != 0 {
		hooks.progress("creating_user", fmt.Sprintf("creating linux user %s", payload.Username), 40)
		_, stderr, code, err := p.runChecked(ctx, hooks, "useradd", "-m", "-s", "/bin/bash", payload.Username)
		if err != nil {
			return failedResult(env, "user_create_failed", fmt.Sprintf("failed to create user %s", payload.Username), code, fmt.Errorf("useradd %s: %w (%s)", payload.Username, err, strings.TrimSpace(stderr)))
		}
		userCreated = true
	}

	if payload.Sudo {
		hooks.progress("configuring_sudo", fmt.Sprintf("adding %s to sudo group", payload.Username), 60)
		_, stderr, code, err := p.runChecked(ctx, hooks, "usermod", "-aG", "sudo", payload.Username)
		if err != nil {
			return failedResult(env, "sudo_config_failed", fmt.Sprintf("failed to grant sudo to %s", payload.Username), code, fmt.Errorf("usermod %s: %w (%s)", payload.Username, err, strings.TrimSpace(stderr)))
		}
	}

	addedKeys := 0
	if len(payload.SSHPublicKeys) > 0 {
		hooks.progress("installing_keys", fmt.Sprintf("installing %d SSH key(s) for %s", len(payload.SSHPublicKeys), payload.Username), 80)
		homeDir := p.resolveHomeDir(ctx, hooks, payload.Username)
		var err error
		addedKeys, err = p.appendAuthorizedKeys(ctx, hooks, payload.Username, homeDir, payload.SSHPublicKeys)
		if err != nil {
			return failedResult(env, "ssh_key_install_failed", "failed to install SSH keys", 1, err)
		}
	}

	status := "verified existing user"
	if userCreated {
		status = "created user"
	}
	return succeededResult(env, fmt.Sprintf("%s %s (sudo=%v, keys_added=%d)", status, payload.Username, payload.Sudo, addedKeys)), nil
}

// ServerAddSSHKey appends an SSH public key idempotently to the target user's authorized_keys.
func (p *Provisioner) ServerAddSSHKey(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.ServerAddSSHKeyPayload](contracts.OpServerAddSSHKey, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid server.add_ssh_key payload", 1, err)
	}

	hooks.progress("checking_user", fmt.Sprintf("verifying user %s exists", payload.Username), 25)
	_, stderr, code, err := p.runChecked(ctx, hooks, "id", "-u", payload.Username)
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("user %s does not exist", payload.Username)
		}
		return failedResult(env, "user_not_found", fmt.Sprintf("user %s not found", payload.Username), code, fmt.Errorf("id %s: %w (%s)", payload.Username, err, strings.TrimSpace(stderr)))
	}

	keyLine := strings.TrimSpace(payload.PublicKey)
	if comment := strings.TrimSpace(payload.Comment); comment != "" && len(strings.Fields(keyLine)) == 2 {
		keyLine = keyLine + " " + comment
	}

	hooks.progress("updating_authorized_keys", fmt.Sprintf("updating authorized_keys for %s", payload.Username), 70)
	homeDir := p.resolveHomeDir(ctx, hooks, payload.Username)
	added, err := p.appendAuthorizedKeys(ctx, hooks, payload.Username, homeDir, []string{keyLine})
	if err != nil {
		return failedResult(env, "ssh_key_add_failed", "failed to update authorized_keys", 1, err)
	}

	if added == 0 {
		return succeededResult(env, fmt.Sprintf("SSH public key already present for %s", payload.Username)), nil
	}
	return succeededResult(env, fmt.Sprintf("added SSH public key for %s", payload.Username)), nil
}

// ServerSSHPolicy writes the OpenSSH daemon drop-in policy, validates with sshd -t before reloading,
// and rolls back automatically if validation or reload fails.
func (p *Provisioner) ServerSSHPolicy(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.ServerSSHPolicyPayload](contracts.OpServerSSHPolicy, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid server.ssh_policy payload", 1, err)
	}
	if !payload.Confirmed {
		return failedResult(env, "confirmation_required", "SSH policy change requires explicit confirmation", 1, errors.New("confirmed must be true"))
	}

	if payload.PreserveUser != "" && !payload.PasswordAuthentication {
		hooks.progress("verifying_preserve_user", fmt.Sprintf("verifying key access for %s", payload.PreserveUser), 20)
		_, stderr, code, err := p.runChecked(ctx, hooks, "id", "-u", payload.PreserveUser)
		if err != nil || code != 0 {
			if err == nil {
				err = fmt.Errorf("preserve_user %s does not exist", payload.PreserveUser)
			}
			return failedResult(env, "preserve_user_missing", "preserved SSH user does not exist", code, fmt.Errorf("verify preserve_user %s: %w (%s)", payload.PreserveUser, err, strings.TrimSpace(stderr)))
		}
		authPath := filepath.Join(p.resolveHomeDir(ctx, hooks, payload.PreserveUser), ".ssh", "authorized_keys")
		authData, readErr := p.fs.ReadFile(authPath)
		if readErr != nil || strings.TrimSpace(string(authData)) == "" {
			return failedResult(env, "missing_authorized_keys", "cannot disable password authentication without authorized_keys for preserve_user", 1, fmt.Errorf("authorized_keys missing or empty at %s", authPath))
		}
	}

	hooks.progress("checkpointing_sshd", "snapshotting existing SSH policy drop-in", 35)
	prevContent, prevErr := p.fs.ReadFile(sshdDropInPath)
	hadPrev := prevErr == nil
	if prevErr != nil && !os.IsNotExist(prevErr) {
		return failedResult(env, "ssh_checkpoint_failed", "failed to inspect existing sshd drop-in", 1, prevErr)
	}

	if err := p.fs.MkdirAll(filepath.Dir(sshdDropInPath), 0o755); err != nil {
		return failedResult(env, "ssh_dir_failed", "failed to ensure sshd_config.d directory", 1, err)
	}

	configContent := renderSSHPolicyConfig(payload)
	hooks.progress("writing_sshd_config", fmt.Sprintf("writing %s", sshdDropInPath), 55)
	if err := p.fs.WriteFileAtomic(sshdDropInPath, []byte(configContent), 0o644); err != nil {
		return failedResult(env, "ssh_write_failed", "failed to write sshd policy drop-in", 1, err)
	}

	rollback := func() {
		if hadPrev {
			_ = p.fs.WriteFileAtomic(sshdDropInPath, prevContent, 0o644)
		} else {
			_ = p.fs.Remove(sshdDropInPath)
		}
	}

	hooks.progress("validating_sshd", "running sshd -t configuration test", 75)
	_, stderr, code, err := p.runChecked(ctx, hooks, "sshd", "-t")
	if err != nil || code != 0 {
		rollback()
		if err == nil {
			err = fmt.Errorf("sshd -t exited with code %d", code)
		}
		return failedResult(env, "ssh_config_invalid", "sshd -t validation failed; rolled back SSH policy", code, fmt.Errorf("sshd -t failed: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	hooks.progress("reloading_sshd", "reloading ssh service", 90)
	_, stderr, code, err = p.runChecked(ctx, hooks, "systemctl", "reload", "ssh")
	if err != nil || code != 0 {
		rollback()
		if err == nil {
			err = fmt.Errorf("systemctl reload ssh exited with code %d", code)
		}
		return failedResult(env, "ssh_reload_failed", "systemctl reload ssh failed; rolled back SSH policy", code, fmt.Errorf("reload ssh failed: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	return succeededResult(env, fmt.Sprintf("applied and verified SSH policy on port %d (permit_root_login=%s, password_auth=%v)", payload.Port, payload.PermitRootLogin, payload.PasswordAuthentication)), nil
}

func renderSSHPolicyConfig(p contracts.ServerSSHPolicyPayload) string {
	pwAuth := "no"
	if p.PasswordAuthentication {
		pwAuth = "yes"
	}
	pubAuth := "no"
	if p.PubkeyAuthentication {
		pubAuth = "yes"
	}
	return fmt.Sprintf(
		"# Managed by GoDeploy - do not edit manually\nPort %d\nPermitRootLogin %s\nPasswordAuthentication %s\nPubkeyAuthentication %s\n",
		p.Port,
		p.PermitRootLogin,
		pwAuth,
		pubAuth,
	)
}

func (p *Provisioner) resolveHomeDir(ctx context.Context, hooks Hooks, username string) string {
	stdout, _, code, err := p.runChecked(ctx, hooks, "getent", "passwd", username)
	if err == nil && code == 0 {
		fields := strings.Split(strings.TrimSpace(stdout), ":")
		if len(fields) >= 6 && strings.HasPrefix(fields[5], "/") {
			return fields[5]
		}
	}
	if username == "root" {
		return "/root"
	}
	return filepath.Join("/home", username)
}

func (p *Provisioner) appendAuthorizedKeys(ctx context.Context, hooks Hooks, username, homeDir string, keys []string) (int, error) {
	sshDir := filepath.Join(homeDir, ".ssh")
	if err := p.fs.MkdirAll(sshDir, 0o700); err != nil {
		return 0, fmt.Errorf("mkdir %s: %w", sshDir, err)
	}

	authPath := filepath.Join(sshDir, "authorized_keys")
	existingRaw, err := p.fs.ReadFile(authPath)
	if err != nil && !os.IsNotExist(err) {
		return 0, fmt.Errorf("read %s: %w", authPath, err)
	}

	var lines []string
	seenTokens := make(map[string]struct{})
	for _, rawLine := range strings.Split(string(existingRaw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lines = append(lines, line)
		if tok := sshKeyIdentityToken(line); tok != "" {
			seenTokens[tok] = struct{}{}
		}
	}

	added := 0
	for _, rawKey := range keys {
		keyLine := strings.TrimSpace(rawKey)
		if keyLine == "" {
			continue
		}
		tok := sshKeyIdentityToken(keyLine)
		if tok != "" {
			if _, exists := seenTokens[tok]; exists {
				continue
			}
			seenTokens[tok] = struct{}{}
		}
		lines = append(lines, keyLine)
		added++
	}

	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	if err := p.fs.WriteFileAtomic(authPath, []byte(content), 0o600); err != nil {
		return 0, fmt.Errorf("write %s: %w", authPath, err)
	}

	_, stderr, code, err := p.runChecked(ctx, hooks, "chown", "-R", username+":"+username, sshDir)
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("chown exited with code %d", code)
		}
		return 0, fmt.Errorf("chown %s: %w (%s)", sshDir, err, strings.TrimSpace(stderr))
	}
	return added, nil
}

func sshKeyIdentityToken(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return ""
	}
	return fields[0] + " " + fields[1]
}
