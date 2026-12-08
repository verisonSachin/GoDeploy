package adapters

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// FirewallApply inspects UFW, adds the preserved SSH allow rule before enabling UFW,
// applies validated firewall rules via explicit argument slices, and verifies SSH access remains permitted.
func (p *Provisioner) FirewallApply(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.FirewallApplyPayload](contracts.OpFirewallApply, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid firewall.apply payload", 1, err)
	}

	sshPort := payload.PreserveSSHPort
	if sshPort == 0 {
		sshPort = 22
	}

	hooks.progress("inspecting_ufw", "inspecting current UFW status", 15)
	beforeOut, stderr, code, err := p.runChecked(ctx, hooks, "ufw", "status", "verbose")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("ufw status verbose exited with code %d", code)
		}
		return failedResult(env, "ufw_inspect_failed", "failed to inspect UFW status", code, fmt.Errorf("ufw status verbose: %w (%s)", err, strings.TrimSpace(stderr)))
	}
	beforeSummary := summarizeUFWStatus(beforeOut)

	// Always add SSH allow rule BEFORE enabling UFW to prevent server lockout.
	hooks.progress("preserving_ssh", fmt.Sprintf("adding UFW allow rule for SSH port %d/tcp before enable", sshPort), 30)
	sshRule := fmt.Sprintf("%d/tcp", sshPort)
	_, stderr, code, err = p.runChecked(ctx, hooks, "ufw", "allow", sshRule)
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("ufw allow %s exited with code %d", sshRule, code)
		}
		return failedResult(env, "ufw_ssh_allow_failed", "failed to add preserved SSH allow rule", code, fmt.Errorf("ufw allow %s: %w (%s)", sshRule, err, strings.TrimSpace(stderr)))
	}

	// Apply remaining typed rules via explicit argument slices.
	if len(payload.Rules) > 0 {
		hooks.progress("applying_rules", fmt.Sprintf("applying %d UFW firewall rule(s)", len(payload.Rules)), 55)
	}
	for i, rule := range payload.Rules {
		args := buildUFWRuleArgs(rule)
		_, stderr, code, err := p.runChecked(ctx, hooks, "ufw", args...)
		if err != nil || code != 0 {
			if err == nil {
				err = fmt.Errorf("ufw rule[%d] exited with code %d", i, code)
			}
			return failedResult(env, "ufw_rule_failed", fmt.Sprintf("failed to apply firewall rule %d", i), code, fmt.Errorf("ufw %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr)))
		}
	}

	hooks.progress("enabling_ufw", "enabling UFW firewall", 75)
	_, stderr, code, err = p.runChecked(ctx, hooks, "ufw", "--force", "enable")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("ufw --force enable exited with code %d", code)
		}
		return failedResult(env, "ufw_enable_failed", "failed to enable UFW", code, fmt.Errorf("ufw --force enable: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	hooks.progress("verifying_ufw", fmt.Sprintf("verifying SSH port %d remains allowed in UFW status", sshPort), 90)
	afterOut, stderr, code, err := p.runChecked(ctx, hooks, "ufw", "status")
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("ufw status exited with code %d", code)
		}
		return failedResult(env, "ufw_verify_failed", "failed to verify UFW status after apply", code, fmt.Errorf("ufw status: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	if !ufwStatusAllowsSSH(afterOut, sshPort) {
		return failedResult(
			env,
			"ssh_lockout_detected",
			fmt.Sprintf("UFW verification failed: SSH port %d/tcp not allowed after apply", sshPort),
			1,
			fmt.Errorf("post-apply ufw status does not show active ALLOW for SSH port %d", sshPort),
		)
	}

	afterSummary := summarizeUFWStatus(afterOut)
	return succeededResult(env, fmt.Sprintf("applied %d UFW rule(s) with SSH port %d preserved (before: %s; after: %s)", len(payload.Rules), sshPort, beforeSummary, afterSummary)), nil
}

func buildUFWRuleArgs(rule contracts.FirewallRuleSpec) []string {
	args := []string{rule.Action, rule.Direction}

	src := "any"
	if rule.SourceCIDR != "" {
		src = rule.SourceCIDR
	}
	args = append(args, "from", src, "to", "any")

	portSpec := rule.PortRange
	if portSpec == "" && rule.Port > 0 {
		portSpec = strconv.Itoa(rule.Port)
	}
	if portSpec != "" {
		args = append(args, "port", portSpec)
	}
	if rule.Protocol != "" && rule.Protocol != "any" {
		args = append(args, "proto", rule.Protocol)
	}
	if rule.Description != "" {
		args = append(args, "comment", rule.Description)
	}
	return args
}

func ufwStatusAllowsSSH(statusOutput string, sshPort int) bool {
	lower := strings.ToLower(statusOutput)
	if !strings.Contains(lower, "status: active") {
		return false
	}
	portToken := strconv.Itoa(sshPort)
	portTCP := portToken + "/tcp"
	for _, line := range strings.Split(lower, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		hasPort := strings.Contains(line, portTCP) || strings.HasPrefix(line, portToken+" ")
		hasAllow := strings.Contains(line, "allow") || strings.Contains(line, "limit")
		if hasPort && hasAllow {
			return true
		}
	}
	return false
}

func summarizeUFWStatus(statusOutput string) string {
	lines := strings.Split(strings.TrimSpace(statusOutput), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return "unknown"
	}
	statusLine := strings.TrimSpace(lines[0])
	ruleLines := 0
	for _, l := range lines[1:] {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "To ") || strings.HasPrefix(t, "--") || strings.HasPrefix(t, "Logging:") || strings.HasPrefix(t, "Default:") || strings.HasPrefix(t, "New profiles:") {
			continue
		}
		ruleLines++
	}
	return fmt.Sprintf("%s, %d rule line(s)", statusLine, ruleLines)
}
