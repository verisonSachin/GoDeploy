package adapters

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

const nginxManagedDir = "/etc/nginx/godeploy-managed"

// NginxInstall installs Nginx via apt-get if missing, prepares /etc/nginx/godeploy-managed,
// validates configuration with nginx -t, and enables/starts the nginx service.
func (p *Provisioner) NginxInstall(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.NginxInstallPayload](contracts.OpNginxInstall, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid nginx.install payload", 1, err)
	}

	hooks.progress("checking_nginx", "checking existing Nginx installation", 15)
	_, _, verCode, verErr := p.runChecked(ctx, hooks, "nginx", "-v")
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

		hooks.progress("installing_nginx", "installing nginx package", 55)
		_, stderr, code, err = p.runChecked(ctx, hooks, "apt-get", "install", "-y", "nginx")
		if err != nil || code != 0 {
			if err == nil {
				err = fmt.Errorf("apt-get install nginx exited with code %d", code)
			}
			return failedResult(env, "nginx_install_failed", "failed to install nginx", code, fmt.Errorf("apt-get install nginx: %w (%s)", err, strings.TrimSpace(stderr)))
		}
		installedNow = true
	}

	if payload.CreateManagedDir || true {
		hooks.progress("creating_managed_dir", fmt.Sprintf("ensuring %s directory", nginxManagedDir), 70)
		if err := p.fs.MkdirAll(nginxManagedDir, 0o755); err != nil {
			return failedResult(env, "nginx_dir_failed", "failed to create nginx managed directory", 1, err)
		}
	}

	hooks.progress("testing_nginx", "running nginx -t", 82)
	_, stderr, code, err := p.runChecked(ctx, hooks, "nginx", "-t")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("nginx -t exited with code %d", code)
		}
		return failedResult(env, "nginx_config_invalid", "nginx -t failed", code, fmt.Errorf("nginx -t: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	hooks.progress("enabling_nginx", "enabling and starting nginx service", 92)
	_, stderr, code, err = p.runChecked(ctx, hooks, "systemctl", "enable", "--now", "nginx")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("systemctl enable --now nginx exited with code %d", code)
		}
		return failedResult(env, "nginx_service_failed", "failed to enable nginx service", code, fmt.Errorf("systemctl enable --now nginx: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	action := "verified nginx"
	if installedNow {
		action = "installed nginx"
	}
	return succeededResult(env, fmt.Sprintf("%s and verified %s", action, nginxManagedDir)), nil
}

// NginxConfigureSite renders a reverse-proxy vhost strictly bound to 127.0.0.1:<UpstreamPort>,
// validates with nginx -t before reloading, and rolls back automatically on validation/reload error.
func (p *Provisioner) NginxConfigureSite(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.NginxConfigureSitePayload](contracts.OpNginxConfigureSite, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid nginx.configure_site payload", 1, err)
	}

	if err := p.fs.MkdirAll(nginxManagedDir, 0o755); err != nil {
		return failedResult(env, "nginx_dir_failed", "failed to ensure nginx managed directory", 1, err)
	}

	sitePath := filepath.Join(nginxManagedDir, payload.Domain+".conf")
	hooks.progress("checkpointing_site", fmt.Sprintf("snapshotting %s", sitePath), 20)
	prevData, prevErr := p.fs.ReadFile(sitePath)
	hadPrev := prevErr == nil
	if prevErr != nil && !os.IsNotExist(prevErr) {
		return failedResult(env, "nginx_checkpoint_failed", "failed to read previous nginx site config", 1, prevErr)
	}

	rollback := func() {
		if hadPrev {
			_ = p.fs.WriteFileAtomic(sitePath, prevData, 0o644)
		} else {
			_ = p.fs.Remove(sitePath)
		}
	}

	vhost := renderNginxSiteConfig(payload)
	hooks.progress("writing_site", fmt.Sprintf("writing %s", sitePath), 45)
	if err := p.fs.WriteFileAtomic(sitePath, []byte(vhost), 0o644); err != nil {
		return failedResult(env, "nginx_write_failed", "failed to write nginx site configuration", 1, err)
	}

	hooks.progress("validating_nginx", "running nginx -t before reload", 70)
	_, stderr, code, err := p.runChecked(ctx, hooks, "nginx", "-t")
	if err != nil || code != 0 {
		rollback()
		if err == nil {
			err = fmt.Errorf("nginx -t exited with code %d", code)
		}
		return failedResult(env, "nginx_config_invalid", fmt.Sprintf("nginx -t failed for %s; rolled back site config", payload.Domain), code, fmt.Errorf("nginx -t: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	hooks.progress("reloading_nginx", "reloading nginx service", 90)
	_, stderr, code, err = p.runChecked(ctx, hooks, "systemctl", "reload", "nginx")
	if err != nil || code != 0 {
		rollback()
		if err == nil {
			err = fmt.Errorf("systemctl reload nginx exited with code %d", code)
		}
		return failedResult(env, "nginx_reload_failed", fmt.Sprintf("systemctl reload nginx failed for %s; rolled back site config", payload.Domain), code, fmt.Errorf("systemctl reload nginx: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	return succeededResult(env, fmt.Sprintf("configured and reloaded nginx site %s -> http://127.0.0.1:%d", payload.Domain, payload.UpstreamPort)), nil
}

func renderNginxSiteConfig(p contracts.NginxConfigureSitePayload) string {
	var b strings.Builder
	b.WriteString("# Managed by GoDeploy - do not edit manually\n")
	b.WriteString("server {\n")
	b.WriteString("    listen 80;\n")
	b.WriteString("    listen [::]:80;\n")
	b.WriteString(fmt.Sprintf("    server_name %s;\n\n", p.Domain))
	if p.ClientMaxBodyMB > 0 {
		b.WriteString(fmt.Sprintf("    client_max_body_size %dm;\n\n", p.ClientMaxBodyMB))
	}
	b.WriteString("    location / {\n")
	b.WriteString(fmt.Sprintf("        proxy_pass http://127.0.0.1:%d;\n", p.UpstreamPort))
	b.WriteString("        proxy_http_version 1.1;\n")
	b.WriteString("        proxy_set_header Host $host;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}
