package provisioning

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// DNSResolver resolves hostnames to IP addresses for certificate issuance preflight checks.
type DNSResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// NetDNSResolver implements DNSResolver using Go's standard net.Resolver.
type NetDNSResolver struct {
	Resolver *net.Resolver
}

type DNSRecordRequirement struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type DomainDNSPreflight struct {
	Domain            string                 `json:"domain"`
	RequiredRecords   []DNSRecordRequirement `json:"required_records"`
	TargetAddresses   []string               `json:"target_addresses"`
	ResolvedAddresses []string               `json:"resolved_addresses"`
	Verified          bool                   `json:"verified"`
	Error             string                 `json:"error,omitempty"`
}

// LookupHost resolves host to its configured IP addresses.
func (r NetDNSResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	res := r.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	return res.LookupHost(ctx, host)
}

// CertErrorCategory classifies common Certbot / ACME issuance and renewal failures.
type CertErrorCategory string

const (
	CertErrorRateLimited     CertErrorCategory = "rate_limited"
	CertErrorDNS             CertErrorCategory = "dns_error"
	CertErrorPortUnreachable CertErrorCategory = "port_unreachable"
	CertErrorUnauthorized    CertErrorCategory = "unauthorized"
	CertErrorUnknown         CertErrorCategory = "unknown"
)

// ActionableCertError provides structured classification and operator guidance for Certbot failures.
type ActionableCertError struct {
	Category   CertErrorCategory `json:"category"`
	Summary    string            `json:"summary"`
	Guidance   string            `json:"guidance"`
	RetryAfter string            `json:"retry_after,omitempty"`
	RawSnippet string            `json:"raw_snippet,omitempty"`
}

// VerifyDomainDNS verifies that domain resolves to at least one IP address and,
// when expectedServerIP is provided, matches the target server's IP address.
func VerifyDomainDNS(ctx context.Context, resolver DNSResolver, domain string, expectedServerIP string) error {
	if err := ValidateDomain(domain); err != nil {
		return err
	}
	if resolver == nil {
		resolver = NetDNSResolver{}
	}

	var expectedAddr netip.Addr
	checkExpected := strings.TrimSpace(expectedServerIP) != ""
	if checkExpected {
		parsed, err := netip.ParseAddr(strings.TrimSpace(expectedServerIP))
		if err != nil {
			return fmt.Errorf("invalid expected_server_ip %q: %w", expectedServerIP, err)
		}
		expectedAddr = parsed.Unmap()
	}

	ips, err := resolver.LookupHost(ctx, domain)
	if err != nil {
		return fmt.Errorf("dns preflight lookup failed for %q: %w", domain, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("dns preflight failed for %q: no IP records resolved", domain)
	}

	if !checkExpected {
		return nil
	}

	for _, rawIP := range ips {
		addr, parseErr := netip.ParseAddr(strings.TrimSpace(rawIP))
		if parseErr != nil {
			continue
		}
		if addr.Unmap() == expectedAddr {
			return nil
		}
	}

	return fmt.Errorf(
		"dns preflight mismatch for %q: resolved %v, expected %s",
		domain, ips, expectedAddr.String(),
	)
}

func CheckDomainDNS(ctx context.Context, resolver DNSResolver, domain string, expectedAddresses []string) (DomainDNSPreflight, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	result := DomainDNSPreflight{
		Domain:          domain,
		RequiredRecords: make([]DNSRecordRequirement, 0, len(expectedAddresses)),
		TargetAddresses: make([]string, 0, len(expectedAddresses)),
	}
	if err := ValidateDomain(domain); err != nil {
		return result, err
	}
	if resolver == nil {
		resolver = NetDNSResolver{}
	}

	expected := make(map[netip.Addr]bool, len(expectedAddresses))
	for _, raw := range expectedAddresses {
		address, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		address = address.Unmap()
		if expected[address] {
			continue
		}
		expected[address] = true
		result.TargetAddresses = append(result.TargetAddresses, address.String())
		recordType := "A"
		if address.Is6() {
			recordType = "AAAA"
		}
		result.RequiredRecords = append(result.RequiredRecords, DNSRecordRequirement{
			Type: recordType, Name: domain, Value: address.String(),
		})
	}
	sort.Strings(result.TargetAddresses)
	sort.Slice(result.RequiredRecords, func(i, j int) bool {
		if result.RequiredRecords[i].Type == result.RequiredRecords[j].Type {
			return result.RequiredRecords[i].Value < result.RequiredRecords[j].Value
		}
		return result.RequiredRecords[i].Type < result.RequiredRecords[j].Type
	})
	if len(expected) == 0 {
		result.Error = "no valid target IP addresses are available for this server"
		return result, nil
	}

	resolved, err := resolver.LookupHost(ctx, domain)
	if err != nil {
		result.Error = fmt.Sprintf("DNS lookup failed: %v", err)
		return result, nil
	}
	resolvedSet := make(map[netip.Addr]bool)
	for _, raw := range resolved {
		address, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		address = address.Unmap()
		if resolvedSet[address] {
			continue
		}
		resolvedSet[address] = true
		result.ResolvedAddresses = append(result.ResolvedAddresses, address.String())
		if expected[address] {
			result.Verified = true
		}
	}
	sort.Strings(result.ResolvedAddresses)
	if len(result.ResolvedAddresses) == 0 {
		result.Error = "DNS lookup returned no valid A or AAAA addresses"
	}
	return result, nil
}

// ClassifyCertbotError inspects Certbot output and produces actionable guidance for operators.
func ClassifyCertbotError(output string) ActionableCertError {
	trimmed := strings.TrimSpace(output)
	lower := strings.ToLower(trimmed)
	snippet := truncateSnippet(trimmed, 400)

	if containsAny(lower,
		"too many certificates",
		"too many failed authorizations",
		"urn:ietf:params:acme:error:ratelimited",
		"rate limit",
		"ratelimited",
		"429 too many requests",
	) {
		return ActionableCertError{
			Category:   CertErrorRateLimited,
			Summary:    "Let's Encrypt ACME rate limit reached",
			Guidance:   "Wait until the ACME rate-limit window resets (1 hour for failed authorizations, up to 7 days for duplicate certificates). Use Certbot staging mode while testing domain or proxy configuration.",
			RetryAfter: "Wait for ACME rate-limit cooldown before retrying",
			RawSnippet: snippet,
		}
	}

	if containsAny(lower,
		"nxdomain",
		"dns problem",
		"no valid a records",
		"no valid aaaa records",
		"could not resolve",
		"servfail",
		"urn:ietf:params:acme:error:dns",
	) {
		return ActionableCertError{
			Category:   CertErrorDNS,
			Summary:    "Domain DNS resolution failed or does not point to this server",
			Guidance:   "Confirm that A/AAAA records for the domain exist and resolve to the server's public IP, remove conflicting records, and wait for DNS TTL propagation before retrying.",
			RawSnippet: snippet,
		}
	}

	if containsAny(lower,
		"timeout during connect",
		"connection refused",
		"connection timed out",
		"likely firewall problem",
		"urn:ietf:params:acme:error:connection",
		"port 80",
		"port 443",
		"unable to reach",
	) {
		return ActionableCertError{
			Category:   CertErrorPortUnreachable,
			Summary:    "ACME validation could not reach ports 80/443 on the server",
			Guidance:   "Ensure UFW allows inbound TCP ports 80 and 443, Nginx is running and listening on port 80, and any external cloud provider firewall permits inbound HTTP/HTTPS traffic.",
			RawSnippet: snippet,
		}
	}

	if containsAny(lower,
		"urn:ietf:params:acme:error:unauthorized",
		"invalid response from",
		"unauthorized",
	) {
		return ActionableCertError{
			Category:   CertErrorUnauthorized,
			Summary:    "ACME HTTP-01 challenge verification was unauthorized",
			Guidance:   "Verify that DNS points directly to this server, Nginx serves /.well-known/acme-challenge/ from /var/www/certbot, and no proxy or CDN is intercepting challenge requests.",
			RawSnippet: snippet,
		}
	}

	if trimmed == "" {
		return ActionableCertError{
			Category: CertErrorUnknown,
			Summary:  "Certbot failed without diagnostic output",
			Guidance: "Inspect /var/log/letsencrypt/letsencrypt.log on the server, verify DNS A/AAAA records, and confirm ports 80 and 443 are reachable.",
		}
	}

	return ActionableCertError{
		Category:   CertErrorUnknown,
		Summary:    errors.New("certificate issuance or renewal failed").Error(),
		Guidance:   "Review the Certbot error output, confirm DNS points to the server IP, and verify Nginx configuration and port 80/443 reachability.",
		RawSnippet: snippet,
	}
}

func containsAny(s string, patterns ...string) bool {
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func truncateSnippet(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
