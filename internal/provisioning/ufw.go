package provisioning

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// DockerLoopbackWarning warns operators that Docker-published ports bypass UFW iptables rules.
const DockerLoopbackWarning = "Docker-published ports can bypass UFW rules because Docker manages iptables directly. Managed GoDeploy application containers bind to 127.0.0.1 by default."

var ErrFirewallLockoutRisk = errors.New("firewall ruleset would block active ssh access")

// FirewallTemplates returns standard baseline inbound allow rule templates for SSH, HTTP, and HTTPS.
func FirewallTemplates() []contracts.FirewallRuleSpec {
	return []contracts.FirewallRuleSpec{
		{
			Direction:   "in",
			Action:      "allow",
			Protocol:    "tcp",
			Port:        22,
			SourceCIDR:  "0.0.0.0/0",
			IPv6:        false,
			Description: "Allow inbound SSH",
		},
		{
			Direction:   "in",
			Action:      "allow",
			Protocol:    "tcp",
			Port:        80,
			SourceCIDR:  "0.0.0.0/0",
			IPv6:        false,
			Description: "Allow inbound HTTP",
		},
		{
			Direction:   "in",
			Action:      "allow",
			Protocol:    "tcp",
			Port:        443,
			SourceCIDR:  "0.0.0.0/0",
			IPv6:        false,
			Description: "Allow inbound HTTPS",
		},
	}
}

// PreviewFirewallChange inspects current vs proposed UFW rules, rejects global lockout rules against
// activeSSHPort, guarantees an inbound SSH allow rule is ordered before enabling UFW, and always
// includes DockerLoopbackWarning.
func PreviewFirewallChange(
	current []contracts.FirewallRuleSpec,
	proposed []contracts.FirewallRuleSpec,
	activeSSHPort int,
) (contracts.FirewallPreview, error) {
	if activeSSHPort == 0 {
		activeSSHPort = 22
	}
	if activeSSHPort < 1 || activeSSHPort > 65535 {
		return contracts.FirewallPreview{}, fmt.Errorf("active_ssh_port must be between 1 and 65535, got %d", activeSSHPort)
	}

	preview := contracts.FirewallPreview{
		CurrentRules:  cloneFirewallRules(current),
		ProposedRules: make([]contracts.FirewallRuleSpec, 0, len(proposed)+1),
		Warnings:      []string{DockerLoopbackWarning},
	}

	for i, r := range proposed {
		if err := validateFirewallRule(r); err != nil {
			return preview, fmt.Errorf("proposed[%d]: %w", i, err)
		}
		if isGlobalSSHBlockRule(r, activeSSHPort) {
			preview.BlockedRisk = true
			preview.BlockReason = fmt.Sprintf(
				"proposed rule[%d] (%s %s/%d from %q) would block active SSH port %d",
				i, r.Action, r.Protocol, activeSSHPort, r.SourceCIDR, activeSSHPort,
			)
			preview.ProposedRules = cloneFirewallRules(proposed)
			return preview, fmt.Errorf("%w: %s", ErrFirewallLockoutRisk, preview.BlockReason)
		}
		if r.Direction == "in" && (r.Action == "deny" || r.Action == "reject") &&
			(r.Protocol == "tcp" || r.Protocol == "any") && ruleCoversPort(r, activeSSHPort) {
			preview.Warnings = append(preview.Warnings,
				fmt.Sprintf("Rule %d restricts SSH port %d from CIDR %s; confirm your operator IP is not in this range.", i, activeSSHPort, r.SourceCIDR),
			)
		}
	}

	sshAllowIdx := -1
	for i, r := range proposed {
		if r.Direction == "in" && r.Action == "allow" &&
			(r.Protocol == "tcp" || r.Protocol == "any") &&
			ruleCoversPort(r, activeSSHPort) {
			sshAllowIdx = i
			break
		}
	}

	if sshAllowIdx == -1 {
		sshRule := contracts.FirewallRuleSpec{
			Direction:   "in",
			Action:      "allow",
			Protocol:    "tcp",
			Port:        activeSSHPort,
			SourceCIDR:  "0.0.0.0/0",
			IPv6:        false,
			Description: fmt.Sprintf("Allow active SSH port %d before enabling UFW", activeSSHPort),
		}
		preview.ProposedRules = append(preview.ProposedRules, sshRule)
		preview.ProposedRules = append(preview.ProposedRules, cloneFirewallRules(proposed)...)
		preview.AddedSSHAllowRule = true
	} else {
		// Ensure the SSH allow rule is ordered first (before enabling UFW or applying subsequent rules).
		preview.ProposedRules = append(preview.ProposedRules, proposed[sshAllowIdx])
		for i, r := range proposed {
			if i == sshAllowIdx {
				continue
			}
			preview.ProposedRules = append(preview.ProposedRules, r)
		}
	}

	return preview, nil
}

func validateFirewallRule(r contracts.FirewallRuleSpec) error {
	switch r.Direction {
	case "in", "out":
	default:
		return fmt.Errorf("invalid direction %q", r.Direction)
	}
	switch r.Action {
	case "allow", "deny", "reject", "limit":
	default:
		return fmt.Errorf("invalid action %q", r.Action)
	}

	if r.PortRange != "" {
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return fmt.Errorf("port_range requires protocol tcp or udp, got %q", r.Protocol)
		}
		start, end, err := parseFirewallPortRange(r.PortRange)
		if err != nil {
			return err
		}
		if r.Port != 0 && (start != end || r.Port != start) {
			return fmt.Errorf("port %d conflicts with port_range %q", r.Port, r.PortRange)
		}
	} else {
		switch r.Protocol {
		case "tcp", "udp":
			if r.Port < 1 || r.Port > 65535 {
				return fmt.Errorf("port must be between 1 and 65535, got %d", r.Port)
			}
		case "any":
			if r.Port < 0 || r.Port > 65535 {
				return fmt.Errorf("port must be between 0 and 65535, got %d", r.Port)
			}
		default:
			return fmt.Errorf("invalid protocol %q", r.Protocol)
		}
	}

	if r.SourceCIDR != "" {
		prefix, err := netip.ParsePrefix(r.SourceCIDR)
		if err != nil {
			return fmt.Errorf("invalid source_cidr %q: %w", r.SourceCIDR, err)
		}
		if prefix.Addr().Is6() != r.IPv6 {
			return fmt.Errorf("source_cidr %q ip family does not match ipv6=%v", r.SourceCIDR, r.IPv6)
		}
	}

	if strings.ContainsAny(r.Description, "\r\n;|&$`><()\\") {
		return errors.New("description contains disallowed characters")
	}
	return nil
}

func isGlobalSSHBlockRule(r contracts.FirewallRuleSpec, sshPort int) bool {
	if r.Direction != "in" {
		return false
	}
	if r.Action != "deny" && r.Action != "reject" {
		return false
	}
	if r.Protocol != "tcp" && r.Protocol != "any" {
		return false
	}
	if !ruleCoversPort(r, sshPort) {
		return false
	}
	cidr := strings.TrimSpace(r.SourceCIDR)
	return cidr == "" || cidr == "0.0.0.0/0" || cidr == "::/0"
}

func ruleCoversPort(r contracts.FirewallRuleSpec, target int) bool {
	if target <= 0 {
		return false
	}
	if r.Protocol == "any" && r.Port == 0 && r.PortRange == "" {
		return true
	}
	if r.PortRange != "" {
		start, end, err := parseFirewallPortRange(r.PortRange)
		if err != nil {
			return false
		}
		return target >= start && target <= end
	}
	return r.Port == target
}

func parseFirewallPortRange(pr string) (int, int, error) {
	parts := strings.Split(pr, ":")
	if len(parts) != 1 && len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid port_range %q", pr)
	}
	start, err := strconv.Atoi(parts[0])
	if err != nil || start < 1 || start > 65535 {
		return 0, 0, fmt.Errorf("invalid port_range %q", pr)
	}
	if len(parts) == 1 {
		return start, start, nil
	}
	end, err := strconv.Atoi(parts[1])
	if err != nil || end < 1 || end > 65535 || start >= end {
		return 0, 0, fmt.Errorf("invalid port_range %q", pr)
	}
	return start, end, nil
}

func cloneFirewallRules(rules []contracts.FirewallRuleSpec) []contracts.FirewallRuleSpec {
	if rules == nil {
		return nil
	}
	out := make([]contracts.FirewallRuleSpec, len(rules))
	copy(out, rules)
	return out
}
