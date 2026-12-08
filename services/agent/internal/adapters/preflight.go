package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// ServerInspect performs read-only host inventory checks using direct binaries.
func (p *Provisioner) ServerInspect(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.ServerInspectPayload](contracts.OpServerInspect, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid server inspection payload", 1, err)
	}

	checks := payload.Checks
	if len(checks) == 0 {
		checks = []string{"os", "architecture", "disk", "memory", "docker", "ufw"}
	}

	hooks.progress("inspecting", "running read-only host checks", 10)
	inventory := map[string]any{}

	for i, check := range checks {
		switch strings.ToLower(strings.TrimSpace(check)) {
		case "os", "distro":
			hooks.progress("os", "checking operating system", percent(i, len(checks)))
			osRelease, readErr := p.fs.ReadFile("/etc/os-release")
			if readErr == nil {
				inventory["os"] = parseKeyValues(string(osRelease))
			} else {
				inventory["os"] = map[string]any{"source": "unknown", "error": readErr.Error()}
			}
		case "architecture", "arch":
			hooks.progress("architecture", "checking architecture", percent(i, len(checks)))
			stdout, stderr, code, runErr := p.runChecked(ctx, hooks, "uname", "-m")
			inventory["architecture"] = commandOutput(stdout, stderr, code, runErr)
		case "kernel":
			hooks.progress("kernel", "checking kernel", percent(i, len(checks)))
			stdout, stderr, code, runErr := p.runChecked(ctx, hooks, "uname", "-sr")
			inventory["kernel"] = commandOutput(stdout, stderr, code, runErr)
		case "disk":
			hooks.progress("disk", "checking disk capacity", percent(i, len(checks)))
			stdout, stderr, code, runErr := p.runChecked(ctx, hooks, "df", "-Pk", "/")
			inventory["disk"] = commandOutput(stdout, stderr, code, runErr)
		case "memory":
			hooks.progress("memory", "checking memory", percent(i, len(checks)))
			stdout, stderr, code, runErr := p.runChecked(ctx, hooks, "free", "-b")
			inventory["memory"] = commandOutput(stdout, stderr, code, runErr)
		case "docker":
			hooks.progress("docker", "checking Docker", percent(i, len(checks)))
			stdout, stderr, code, runErr := p.runChecked(ctx, hooks, "docker", "version", "--format", "{{.Server.Version}}")
			inventory["docker"] = commandOutput(stdout, stderr, code, runErr)
		case "ufw":
			hooks.progress("ufw", "checking firewall", percent(i, len(checks)))
			stdout, stderr, code, runErr := p.runChecked(ctx, hooks, "ufw", "status")
			inventory["ufw"] = commandOutput(stdout, stderr, code, runErr)
		default:
			inventory[strings.ToLower(check)] = map[string]any{"supported": false}
		}
	}

	raw, err := json.Marshal(inventory)
	if err != nil {
		return failedResult(env, "inspection_result", "could not encode inspection result", 1, err)
	}
	hooks.progress("complete", "server inspection complete", 100)
	hooks.log("system", fmt.Sprintf("server inspection collected %d checks", len(checks)))
	return succeededResult(env, string(raw)), nil
}

func percent(index, total int) int {
	if total <= 0 {
		return 100
	}
	return 10 + ((index + 1) * 80 / total)
}

func parseKeyValues(raw string) map[string]any {
	out := make(map[string]any)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"'`)
		out[strings.ToLower(key)] = value
	}
	return out
}

func commandOutput(stdout, stderr string, code int, err error) map[string]any {
	out := map[string]any{
		"stdout":    strings.TrimSpace(stdout),
		"stderr":    strings.TrimSpace(stderr),
		"exit_code": code,
	}
	if err != nil {
		out["error"] = err.Error()
	}
	return out
}
