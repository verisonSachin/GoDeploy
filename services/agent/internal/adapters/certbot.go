package adapters

import (
	"context"
	"fmt"
	"strings"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// CertificateIssue ensures certbot and its nginx plugin are installed, requests a Let's Encrypt
// certificate via certbot --nginx, and maps rate-limit or DNS/challenge failures to actionable error codes.
func (p *Provisioner) CertificateIssue(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.CertificateIssuePayload](contracts.OpCertificateIssue, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid certificate.issue payload", 1, err)
	}

	hooks.progress("checking_certbot", "checking certbot installation", 15)
	_, _, verCode, verErr := p.runChecked(ctx, hooks, "certbot", "--version")
	if verErr != nil || verCode != 0 {
		hooks.progress("apt_update", "updating apt package index", 30)
		_, stderr, code, err := p.runChecked(ctx, hooks, "apt-get", "update")
		if err != nil || code != 0 {
			if err == nil {
				err = fmt.Errorf("apt-get update exited with code %d", code)
			}
			return failedResult(env, "apt_update_failed", "apt-get update failed", code, fmt.Errorf("apt-get update: %w (%s)", err, strings.TrimSpace(stderr)))
		}

		hooks.progress("installing_certbot", "installing certbot and python3-certbot-nginx", 50)
		_, stderr, code, err = p.runChecked(ctx, hooks, "apt-get", "install", "-y", "certbot", "python3-certbot-nginx")
		if err != nil || code != 0 {
			if err == nil {
				err = fmt.Errorf("apt-get install certbot exited with code %d", code)
			}
			return failedResult(env, "certbot_install_failed", "failed to install certbot", code, fmt.Errorf("apt-get install certbot: %w (%s)", err, strings.TrimSpace(stderr)))
		}
	}

	args := []string{
		"--nginx",
		"--non-interactive",
		"--agree-tos",
		"--redirect",
		"-m", payload.Email,
		"-d", payload.Domain,
	}
	if payload.Staging {
		args = append(args, "--staging")
	}

	hooks.progress("issuing_certificate", fmt.Sprintf("requesting certificate for %s (staging=%v)", payload.Domain, payload.Staging), 75)
	stdout, stderr, code, err := p.runChecked(ctx, hooks, "certbot", args...)
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("certbot exited with code %d", code)
		}
		errCode, summary := classifyCertbotError(stdout + "\n" + stderr)
		return failedResult(env, errCode, summary, code, fmt.Errorf("certbot issue %s: %w (%s)", payload.Domain, err, strings.TrimSpace(stderr)))
	}

	mode := "production"
	if payload.Staging {
		mode = "staging"
	}
	return succeededResult(env, fmt.Sprintf("issued %s TLS certificate for %s", mode, payload.Domain)), nil
}

// CertificateRenewTest runs certbot renew --dry-run (scoped to --cert-name <domain> if provided)
// and reports renewal readiness.
func (p *Provisioner) CertificateRenewTest(ctx context.Context, env contracts.OperationEnvelope, hooks Hooks) (contracts.OperationResult, error) {
	payload, err := decodePayload[contracts.CertificateRenewTestPayload](contracts.OpCertificateRenewTest, env.Payload)
	if err != nil {
		return failedResult(env, "invalid_payload", "invalid certificate.renew_test payload", 1, err)
	}

	hooks.progress("checking_timer", "verifying systemd certbot renewal timer", 25)
	timerOut, _, timerCode, timerErr := p.runChecked(ctx, hooks, "systemctl", "is-active", "certbot.timer")
	timerStatus := strings.TrimSpace(timerOut)
	if timerErr != nil || timerCode != 0 {
		if timerStatus == "" {
			timerStatus = "inactive"
		}
		hooks.log("system", fmt.Sprintf("certbot.timer status: %s", timerStatus))
	} else {
		hooks.log("system", fmt.Sprintf("certbot.timer active (%s)", timerStatus))
	}

	args := []string{"renew", "--dry-run"}
	if payload.Domain != "" {
		args = append(args, "--cert-name", payload.Domain)
	}

	hooks.progress("testing_renewal", "running certbot renew --dry-run", 60)
	stdout, stderr, code, err := p.runChecked(ctx, hooks, "certbot", args...)
	if err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("certbot renew --dry-run exited with code %d", code)
		}
		errCode, summary := classifyCertbotError(stdout + "\n" + stderr)
		if errCode == "certbot_issue_failed" {
			errCode = "certbot_renew_test_failed"
			summary = "certbot renewal dry-run failed"
		}
		return failedResult(env, errCode, summary, code, fmt.Errorf("certbot renew --dry-run: %w (%s)", err, strings.TrimSpace(stderr)))
	}

	target := "all certificates"
	if payload.Domain != "" {
		target = payload.Domain
	}
	return succeededResult(env, fmt.Sprintf("certbot renewal dry-run succeeded for %s (timer=%s)", target, timerStatus)), nil
}

func classifyCertbotError(output string) (string, string) {
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, "ratelimited") ||
		strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "too many certificates") ||
		strings.Contains(lower, "too many failed authorizations"):
		return "certbot_rate_limited", "ACME rate limit reached; wait before retrying or use staging=true"
	case strings.Contains(lower, "dns problem") ||
		strings.Contains(lower, "nxdomain") ||
		strings.Contains(lower, "no valid a records") ||
		strings.Contains(lower, "no valid aaaa records"):
		return "certbot_dns_error", "DNS resolution failed for domain; verify A/AAAA records point to this server"
	case strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "timeout during connect") ||
		strings.Contains(lower, "unauthorized") ||
		strings.Contains(lower, "invalid response from"):
		return "certbot_challenge_failed", "ACME HTTP-01 challenge failed; ensure port 80 is reachable and Nginx is serving the domain"
	default:
		return "certbot_issue_failed", "certbot certificate issuance failed"
	}
}
