package provisioning

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

type mockDNSResolver struct {
	ips map[string][]string
	err error
}

func (m mockDNSResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if m.err != nil {
		return nil, m.err
	}
	ips, ok := m.ips[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return ips, nil
}

func testPubKey(t *testing.T, keyType, rawPayload, comment string) (string, string) {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString([]byte(rawPayload))
	sum := sha256.Sum256([]byte(rawPayload))
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	if comment != "" {
		return keyType + " " + b64 + " " + comment, fp
	}
	return keyType + " " + b64, fp
}

func testActor(orgID string, role contracts.Role) auth.Actor {
	return auth.Actor{
		UserID:         "11111111-1111-4111-8111-111111111111",
		Email:          "operator@example.com",
		DisplayName:    "Operator",
		SessionID:      "22222222-2222-4222-8222-222222222222",
		OrganizationID: orgID,
		Role:           role,
	}
}

func setupProvisioningHarness(t *testing.T, resolver DNSResolver) (*Service, *servers.Service, *operations.Engine, *audit.MemoryStore, servers.Server) {
	t.Helper()
	ca, err := servers.NewInternalCA("GoDeploy Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewInternalCA: %v", err)
	}
	auditStore := audit.NewMemoryStore()
	auditRec := audit.NewRecorder(auditStore)

	srvSvc, err := servers.NewService(servers.ServiceConfig{
		CA:            ca,
		AuditRecorder: auditRec,
	})
	if err != nil {
		t.Fatalf("servers.NewService: %v", err)
	}

	opEngine := operations.NewEngine(operations.EngineConfig{
		AuditRecorder:    auditRec,
		PayloadValidator: contracts.ValidatePayload,
	})

	orgID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	actor := testActor(orgID, contracts.RoleOwner)
	sum := sha256.Sum256([]byte("host-key-material"))
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	srv, err := srvSvc.RegisterServer(context.Background(), orgID, "", "prod-vps-1", "203.0.113.10", 22, "root", fp, actor)
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}

	provSvc, err := NewService(ServiceConfig{
		Servers:       srvSvc,
		Operations:    opEngine,
		AuditRecorder: auditRec,
		DNSResolver:   resolver,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	return provSvc, srvSvc, opEngine, auditStore, srv
}

func TestValidateSSHPublicKey(t *testing.T) {
	edKey, expectedFP := testPubKey(t, "ssh-ed25519", "ed25519-test-key-bytes", "deploy@laptop")
	fp, err := ValidateSSHPublicKey(edKey)
	if err != nil {
		t.Fatalf("expected valid ed25519 key, got error: %v", err)
	}
	if fp != expectedFP {
		t.Fatalf("fingerprint = %q, want %q", fp, expectedFP)
	}

	ecdsaKey, _ := testPubKey(t, "ecdsa-sha2-nistp256", "ecdsa-test-key-bytes", "")
	if _, err := ValidateSSHPublicKey(ecdsaKey); err != nil {
		t.Fatalf("expected valid ecdsa key, got error: %v", err)
	}

	rsaKey, _ := testPubKey(t, "ssh-rsa", "rsa-test-key-bytes", "")
	if _, err := ValidateSSHPublicKey(rsaKey); err != nil {
		t.Fatalf("expected valid rsa key, got error: %v", err)
	}

	cases := []struct {
		name string
		key  string
	}{
		{name: "empty", key: ""},
		{name: "openssh private key", key: "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----"},
		{name: "rsa private key", key: "-----BEGIN RSA PRIVATE KEY-----\nsecret\n-----END RSA PRIVATE KEY-----"},
		{name: "private key keyword", key: "ssh-ed25519 AAAAC3Nza PRIVATE KEY"},
		{name: "unsupported type", key: "ssh-dss AAAAC3NzaC1lZDI1NTE5"},
		{name: "invalid base64", key: "ssh-ed25519 !!!not-base64!!!"},
		{name: "shell injection", key: edKey + "; rm -rf /"},
		{name: "newline injection", key: edKey + "\nPermitRootLogin yes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateSSHPublicKey(tc.key); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestSSHPolicyPreviewAndLockoutGuards(t *testing.T) {
	current := contracts.SSHPolicyState{
		Port:                   22,
		PermitRootLogin:        "prohibit-password",
		PasswordAuthentication: true,
		PubkeyAuthentication:   true,
		ActiveSSHUser:          "deploy",
		ActiveSSHPort:          22,
		AuthorizedKeyCount:     1,
	}

	// Reject disabling PasswordAuthentication when KeyAuthVerified is false.
	preview, err := PreviewSSHPolicyChange(current, contracts.ServerSSHPolicyPayload{
		Port:                   22,
		PermitRootLogin:        "no",
		PasswordAuthentication: false,
		PubkeyAuthentication:   true,
		KeyAuthVerified:        false,
		PreserveUser:           "deploy",
	})
	if !errors.Is(err, ErrSSHLockoutRisk) || !preview.BlockedRisk {
		t.Fatalf("expected ErrSSHLockoutRisk and BlockedRisk=true when !KeyAuthVerified, got err=%v blocked=%v", err, preview.BlockedRisk)
	}

	// Reject disabling PasswordAuthentication when AuthorizedKeyCount == 0 even if KeyAuthVerified is true.
	noKeys := current
	noKeys.AuthorizedKeyCount = 0
	preview, err = PreviewSSHPolicyChange(noKeys, contracts.ServerSSHPolicyPayload{
		Port:                   22,
		PermitRootLogin:        "no",
		PasswordAuthentication: false,
		PubkeyAuthentication:   true,
		KeyAuthVerified:        true,
		PreserveUser:           "deploy",
	})
	if !errors.Is(err, ErrSSHLockoutRisk) || !preview.BlockedRisk {
		t.Fatalf("expected ErrSSHLockoutRisk when AuthorizedKeyCount==0, got err=%v blocked=%v", err, preview.BlockedRisk)
	}

	// Valid hardening change with verified key auth.
	preview, err = PreviewSSHPolicyChange(current, contracts.ServerSSHPolicyPayload{
		Port:                   2222,
		PermitRootLogin:        "no",
		PasswordAuthentication: false,
		PubkeyAuthentication:   true,
		KeyAuthVerified:        true,
		PreserveUser:           "deploy",
	})
	if err != nil {
		t.Fatalf("expected valid preview, got error: %v", err)
	}
	if preview.BlockedRisk {
		t.Fatalf("expected BlockedRisk=false, got true: %s", preview.BlockReason)
	}
	if len(preview.Diffs) != 3 {
		t.Fatalf("expected 3 diffs (port, permit_root_login, password_authentication), got %d: %+v", len(preview.Diffs), preview.Diffs)
	}
	if !strings.Contains(preview.RenderedConfig, "Port 2222\n") ||
		!strings.Contains(preview.RenderedConfig, "PermitRootLogin no\n") ||
		!strings.Contains(preview.RenderedConfig, "PasswordAuthentication no\n") {
		t.Fatalf("unexpected rendered sshd config:\n%s", preview.RenderedConfig)
	}
	if !strings.Contains(preview.RecoveryGuidance, "sshd -t") {
		t.Fatalf("expected recovery guidance to mention sshd -t, got %q", preview.RecoveryGuidance)
	}

	// Last admin SSH key removal guard.
	if err := CanRemoveSSHKey(1, false); !errors.Is(err, ErrLastSSHKey) {
		t.Fatalf("expected ErrLastSSHKey when removing last key without recovery path, got %v", err)
	}
	if err := CanRemoveSSHKey(1, true); err != nil {
		t.Fatalf("expected removal allowed with verified recovery path, got %v", err)
	}
	if err := CanRemoveSSHKey(2, false); err != nil {
		t.Fatalf("expected removal allowed when >1 keys exist, got %v", err)
	}
}

func TestUFWFirewallPreview(t *testing.T) {
	templates := FirewallTemplates()
	if len(templates) != 3 {
		t.Fatalf("expected 3 standard firewall templates (22, 80, 443), got %d", len(templates))
	}

	// Detect lockout risk when globally denying active SSH port.
	blocked, err := PreviewFirewallChange(nil, []contracts.FirewallRuleSpec{
		{Direction: "in", Action: "deny", Protocol: "tcp", Port: 2222, SourceCIDR: "0.0.0.0/0"},
	}, 2222)
	if !errors.Is(err, ErrFirewallLockoutRisk) || !blocked.BlockedRisk {
		t.Fatalf("expected ErrFirewallLockoutRisk and BlockedRisk=true, got err=%v blocked=%v", err, blocked.BlockedRisk)
	}

	// Detect lockout risk with empty CIDR and reject action.
	blockedEmpty, err := PreviewFirewallChange(nil, []contracts.FirewallRuleSpec{
		{Direction: "in", Action: "reject", Protocol: "any", Port: 22},
	}, 22)
	if !errors.Is(err, ErrFirewallLockoutRisk) || !blockedEmpty.BlockedRisk {
		t.Fatalf("expected ErrFirewallLockoutRisk for empty CIDR reject, got err=%v", err)
	}

	// Auto-adds inbound SSH allow rule ordered FIRST before HTTP/HTTPS rules, and includes Docker loopback warning.
	preview, err := PreviewFirewallChange(nil, []contracts.FirewallRuleSpec{
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: 80, SourceCIDR: "0.0.0.0/0", Description: "HTTP"},
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: 443, SourceCIDR: "0.0.0.0/0", Description: "HTTPS"},
	}, 2222)
	if err != nil {
		t.Fatalf("PreviewFirewallChange unexpected error: %v", err)
	}
	if !preview.AddedSSHAllowRule {
		t.Fatalf("expected AddedSSHAllowRule=true")
	}
	if len(preview.ProposedRules) != 3 {
		t.Fatalf("expected 3 proposed rules, got %d", len(preview.ProposedRules))
	}
	first := preview.ProposedRules[0]
	if first.Direction != "in" || first.Action != "allow" || first.Port != 2222 {
		t.Fatalf("expected first rule to allow active SSH port 2222, got %+v", first)
	}
	if len(preview.Warnings) == 0 || preview.Warnings[0] != DockerLoopbackWarning {
		t.Fatalf("expected DockerLoopbackWarning in warnings, got %+v", preview.Warnings)
	}
}

func TestDockerDaemonConfigAndCleanupPreview(t *testing.T) {
	raw, err := RenderDockerDaemonConfig("25m", "5")
	if err != nil {
		t.Fatalf("RenderDockerDaemonConfig: %v", err)
	}
	var parsed struct {
		LogDriver string            `json:"log-driver"`
		LogOpts   map[string]string `json:"log-opts"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal daemon.json: %v", err)
	}
	if parsed.LogDriver != "json-file" || parsed.LogOpts["max-size"] != "25m" || parsed.LogOpts["max-file"] != "5" {
		t.Fatalf("unexpected daemon config: %+v", parsed)
	}

	if _, err := RenderDockerDaemonConfig("invalid-size", "3"); err == nil {
		t.Fatal("expected error for invalid max-size")
	}
	if _, err := RenderDockerDaemonConfig("10m", "0"); err == nil {
		t.Fatal("expected error for max-file=0")
	}

	cleanup := BuildDockerCleanupPreview(
		[]DockerResourceItem{
			{ID: "c1", Name: "web-active", SizeBytes: 1000, InUse: true},
			{ID: "c2", Name: "old-exited", SizeBytes: 2500, InUse: false},
		},
		[]DockerResourceItem{
			{ID: "i1", Name: "ghcr.io/app:v2", SizeBytes: 5000, InUse: true},
			{ID: "i2", Name: "ghcr.io/app:v1", SizeBytes: 4000, InUse: false},
		},
		[]DockerResourceItem{
			{ID: "v1", Name: "app_sqlite_data", SizeBytes: 9000, InUse: true},
			{ID: "v2", Name: "orphaned_cache", SizeBytes: 1500, InUse: false},
		},
	)
	if len(cleanup.UnusedContainers) != 1 || cleanup.UnusedContainers[0] != "old-exited" {
		t.Fatalf("unexpected unused containers: %+v", cleanup.UnusedContainers)
	}
	if len(cleanup.UnusedImages) != 1 || cleanup.UnusedImages[0] != "ghcr.io/app:v1" {
		t.Fatalf("unexpected unused images: %+v", cleanup.UnusedImages)
	}
	if len(cleanup.UnusedVolumes) != 1 || cleanup.UnusedVolumes[0] != "orphaned_cache" {
		t.Fatalf("unexpected unused volumes: %+v", cleanup.UnusedVolumes)
	}
	if cleanup.ReclaimableBytes != 8000 {
		t.Fatalf("ReclaimableBytes = %d, want 8000", cleanup.ReclaimableBytes)
	}
	if cleanup.Warning == "" {
		t.Fatal("expected non-empty cleanup warning")
	}
}

func TestNginxSiteRenderingAndInjectionRejection(t *testing.T) {
	if ManagedConfigDir != "/etc/nginx/godeploy-managed" {
		t.Fatalf("ManagedConfigDir = %q, want /etc/nginx/godeploy-managed", ManagedConfigDir)
	}

	cfg, err := RenderNginxSiteConfig(contracts.NginxConfigureSitePayload{
		Domain:          "app.example.com",
		UpstreamPort:    8080,
		EnableHTTPS:     true,
		ClientMaxBodyMB: 50,
	})
	if err != nil {
		t.Fatalf("RenderNginxSiteConfig: %v", err)
	}
	for _, want := range []string{
		"server_name app.example.com;",
		"proxy_pass http://127.0.0.1:8080;",
		"X-Forwarded-For",
		"X-Forwarded-Proto",
		"location /.well-known/acme-challenge/",
		"client_max_body_size 50m;",
		"listen 443 ssl http2;",
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("expected nginx config to contain %q\n%s", want, cfg)
		}
	}

	badDomains := []string{
		"",
		"example.com\r\nlocation /evil {",
		"example.com; return 200 ok;",
		"{{.Evil}}.example.com",
		"example.com/../../etc/passwd",
		"localhost",
	}
	for _, d := range badDomains {
		if _, err := RenderNginxSiteConfig(contracts.NginxConfigureSitePayload{
			Domain:       d,
			UpstreamPort: 8080,
		}); err == nil {
			t.Fatalf("expected error for malicious/invalid domain %q", d)
		}
	}
	if _, err := RenderNginxSiteConfig(contracts.NginxConfigureSitePayload{
		Domain:       "app.example.com",
		UpstreamPort: 70000,
	}); err == nil {
		t.Fatal("expected error for invalid upstream_port")
	}
}

func TestCertbotDNSPreflightAndErrorClassification(t *testing.T) {
	ctx := context.Background()
	resolver := mockDNSResolver{
		ips: map[string][]string{
			"app.example.com": {"203.0.113.10"},
			"cdn.example.com": {"198.51.100.44"},
		},
	}

	if err := VerifyDomainDNS(ctx, resolver, "app.example.com", "203.0.113.10"); err != nil {
		t.Fatalf("expected DNS preflight success, got: %v", err)
	}
	if err := VerifyDomainDNS(ctx, resolver, "app.example.com", ""); err != nil {
		t.Fatalf("expected DNS preflight success without expected IP, got: %v", err)
	}
	if err := VerifyDomainDNS(ctx, resolver, "cdn.example.com", "203.0.113.10"); err == nil {
		t.Fatal("expected DNS mismatch error")
	}
	if err := VerifyDomainDNS(ctx, resolver, "missing.example.com", "203.0.113.10"); err == nil {
		t.Fatal("expected NXDOMAIN error")
	}
	preflight, err := CheckDomainDNS(ctx, mockDNSResolver{ips: map[string][]string{
		"dual.example.com": {"203.0.113.10", "2001:db8::10"},
	}}, "dual.example.com", []string{"203.0.113.10", "2001:db8::10"})
	if err != nil || !preflight.Verified || len(preflight.RequiredRecords) != 2 {
		t.Fatalf("unexpected dual-stack DNS preflight: %+v, %v", preflight, err)
	}
	if preflight.RequiredRecords[0].Type != "A" || preflight.RequiredRecords[1].Type != "AAAA" {
		t.Fatalf("expected A and AAAA DNS record requirements, got %+v", preflight.RequiredRecords)
	}

	rateErr := ClassifyCertbotError("An unexpected error occurred: urn:ietf:params:acme:error:rateLimited :: too many certificates already issued")
	if rateErr.Category != CertErrorRateLimited || !strings.Contains(strings.ToLower(rateErr.Guidance), "staging") {
		t.Fatalf("unexpected rate-limit classification: %+v", rateErr)
	}

	dnsErr := ClassifyCertbotError("DNS problem: NXDOMAIN looking up A for app.example.com")
	if dnsErr.Category != CertErrorDNS {
		t.Fatalf("unexpected DNS error classification: %+v", dnsErr)
	}

	portErr := ClassifyCertbotError("Fetching http://app.example.com/.well-known/acme-challenge/xyz: Timeout during connect (likely firewall problem) on port 80")
	if portErr.Category != CertErrorPortUnreachable {
		t.Fatalf("unexpected port error classification: %+v", portErr)
	}
}

func TestServiceProvisioningFlow(t *testing.T) {
	ctx := context.Background()
	resolver := mockDNSResolver{
		ips: map[string][]string{
			"app.example.com":   {"203.0.113.10"},
			"wrong.example.com": {"198.51.100.99"},
		},
	}
	svc, _, opEngine, auditStore, srv := setupProvisioningHarness(t, resolver)
	orgID := srv.OrganizationID
	opActor := testActor(orgID, contracts.RoleOperator)
	readOnlyActor := testActor(orgID, contracts.RoleReadOnly)
	wrongOrgActor := testActor("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", contracts.RoleOwner)

	// RBAC checks.
	if _, err := svc.InstallDockerAndEnqueue(ctx, orgID, srv.ID, contracts.ServerInstallDockerPayload{ConfigureLogRotation: true}, readOnlyActor); !errors.Is(err, auth.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for ReadOnly actor, got %v", err)
	}
	if _, err := svc.GetBaseline(ctx, orgID, srv.ID, wrongOrgActor); !errors.Is(err, auth.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for cross-org GetBaseline, got %v", err)
	}

	// Reject private key in user creation.
	if _, err := svc.CreateLinuxUserAndEnqueue(ctx, orgID, srv.ID, contracts.ServerCreateUserPayload{
		Username:      "deploy",
		Sudo:          true,
		SSHPublicKeys: []string{"-----BEGIN OPENSSH PRIVATE KEY-----\nsecret"},
	}, opActor); err == nil {
		t.Fatal("expected CreateLinuxUserAndEnqueue to reject private key")
	}

	// Create Linux user with valid Ed25519 public key.
	pubKey1, fp1 := testPubKey(t, "ssh-ed25519", "operator-ed25519-key-1", "op1")
	userOp, err := svc.CreateLinuxUserAndEnqueue(ctx, orgID, srv.ID, contracts.ServerCreateUserPayload{
		Username:      "deploy",
		Sudo:          true,
		SSHPublicKeys: []string{pubKey1},
	}, opActor)
	if err != nil {
		t.Fatalf("CreateLinuxUserAndEnqueue: %v", err)
	}
	if userOp.OperationType != contracts.OpServerCreateUser {
		t.Fatalf("expected %s, got %s", contracts.OpServerCreateUser, userOp.OperationType)
	}

	// Add second SSH key.
	pubKey2, fp2 := testPubKey(t, "ssh-ed25519", "operator-ed25519-key-2", "op2")
	keyOp, err := svc.AddSSHKeyAndEnqueue(ctx, orgID, srv.ID, contracts.ServerAddSSHKeyPayload{
		Username:  "deploy",
		PublicKey: pubKey2,
		Comment:   "backup key",
	}, opActor)
	if err != nil {
		t.Fatalf("AddSSHKeyAndEnqueue: %v", err)
	}
	if keyOp.OperationType != contracts.OpServerAddSSHKey {
		t.Fatalf("expected %s, got %s", contracts.OpServerAddSSHKey, keyOp.OperationType)
	}

	// Record observed state from agent inspection (separating desired vs observed).
	_, err = svc.RecordObservedBaseline(ctx, orgID, srv.ID, contracts.ServerBaselineSnapshot{
		SSH: contracts.SSHPolicyState{
			Port:                   22,
			PermitRootLogin:        "prohibit-password",
			PasswordAuthentication: true,
			PubkeyAuthentication:   true,
			ActiveSSHUser:          "deploy",
			ActiveSSHPort:          22,
			AuthorizedKeyCount:     2,
			ConfigValid:            true,
		},
		Firewall: contracts.FirewallStatusState{
			Enabled: false,
			Rules:   nil,
		},
	})
	if err != nil {
		t.Fatalf("RecordObservedBaseline: %v", err)
	}

	// ApplySSHPolicy requires confirmation & confirmationID.
	sshHardening := contracts.ServerSSHPolicyPayload{
		Port:                   22,
		PermitRootLogin:        "no",
		PasswordAuthentication: false,
		PubkeyAuthentication:   true,
		KeyAuthVerified:        true,
		PreserveUser:           "deploy",
	}
	if _, _, err := svc.ApplySSHPolicy(ctx, orgID, srv.ID, sshHardening, false, "conf-1", opActor); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("expected ErrConfirmationRequired when confirmed=false, got %v", err)
	}
	if _, _, err := svc.ApplySSHPolicy(ctx, orgID, srv.ID, sshHardening, true, "", opActor); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("expected ErrConfirmationRequired when confirmationID empty, got %v", err)
	}

	// SSH lockout guard blocks unverified key auth on ApplySSHPolicy too.
	unverifiedSSH := sshHardening
	unverifiedSSH.KeyAuthVerified = false
	if _, _, err := svc.ApplySSHPolicy(ctx, orgID, srv.ID, unverifiedSSH, true, "conf-lockout", opActor); !errors.Is(err, ErrSSHLockoutRisk) {
		t.Fatalf("expected ErrSSHLockoutRisk, got %v", err)
	}

	sshOp, sshPreview, err := svc.ApplySSHPolicy(ctx, orgID, srv.ID, sshHardening, true, "conf-ssh-1", opActor)
	if err != nil {
		t.Fatalf("ApplySSHPolicy: %v", err)
	}
	if sshOp.OperationType != contracts.OpServerSSHPolicy || sshOp.ConfirmationID != "conf-ssh-1" {
		t.Fatalf("unexpected ssh operation: %+v", sshOp)
	}
	if len(sshPreview.Diffs) == 0 {
		t.Fatal("expected non-empty SSH policy diffs")
	}

	// ApplyFirewall requires confirmation, blocks lockout, auto-prepends SSH allow rule.
	if _, _, err := svc.ApplyFirewall(ctx, orgID, srv.ID, []contracts.FirewallRuleSpec{
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: 80, SourceCIDR: "0.0.0.0/0"},
	}, false, "conf-fw-0", opActor); !errors.Is(err, ErrConfirmationRequired) {
		t.Fatalf("expected ErrConfirmationRequired for firewall, got %v", err)
	}

	fwOp, fwPreview, err := svc.ApplyFirewall(ctx, orgID, srv.ID, []contracts.FirewallRuleSpec{
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: 80, SourceCIDR: "0.0.0.0/0"},
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: 443, SourceCIDR: "0.0.0.0/0"},
	}, true, "conf-fw-1", opActor)
	if err != nil {
		t.Fatalf("ApplyFirewall: %v", err)
	}
	if !fwPreview.AddedSSHAllowRule || fwPreview.ProposedRules[0].Port != 22 {
		t.Fatalf("expected auto-prepended SSH allow rule at index 0, got %+v", fwPreview)
	}
	if fwOp.OperationType != contracts.OpFirewallApply {
		t.Fatalf("expected %s, got %s", contracts.OpFirewallApply, fwOp.OperationType)
	}

	// Docker, Nginx install & site, Certbot DNS preflight & renewal test.
	if _, err := svc.InstallDockerAndEnqueue(ctx, orgID, srv.ID, contracts.ServerInstallDockerPayload{ConfigureLogRotation: true}, opActor); err != nil {
		t.Fatalf("InstallDockerAndEnqueue: %v", err)
	}
	if _, err := svc.InstallNginxAndEnqueue(ctx, orgID, srv.ID, contracts.NginxInstallPayload{CreateManagedDir: true}, opActor); err != nil {
		t.Fatalf("InstallNginxAndEnqueue: %v", err)
	}
	if _, err := svc.ConfigureNginxSiteAndEnqueue(ctx, orgID, srv.ID, contracts.NginxConfigureSitePayload{
		Domain:          "app.example.com",
		UpstreamPort:    8080,
		EnableHTTPS:     true,
		ClientMaxBodyMB: 20,
	}, opActor); err != nil {
		t.Fatalf("ConfigureNginxSiteAndEnqueue: %v", err)
	}

	// DNS mismatch blocks Certbot issuance before enqueueing.
	if _, err := svc.IssueCertificateAndEnqueue(ctx, orgID, srv.ID, contracts.CertificateIssuePayload{
		Domain: "wrong.example.com",
		Email:  "ops@example.com",
	}, opActor); err == nil {
		t.Fatal("expected DNS mismatch to block certificate issuance")
	}

	certOp, err := svc.IssueCertificateAndEnqueue(ctx, orgID, srv.ID, contracts.CertificateIssuePayload{
		Domain:  "app.example.com",
		Email:   "ops@example.com",
		Staging: true,
	}, opActor)
	if err != nil {
		t.Fatalf("IssueCertificateAndEnqueue: %v", err)
	}
	if certOp.OperationType != contracts.OpCertificateIssue {
		t.Fatalf("expected %s, got %s", contracts.OpCertificateIssue, certOp.OperationType)
	}

	renewOp, err := svc.TestCertificateRenewalAndEnqueue(ctx, orgID, srv.ID, contracts.CertificateRenewTestPayload{
		Domain: "app.example.com",
		DryRun: true,
	}, opActor)
	if err != nil {
		t.Fatalf("TestCertificateRenewalAndEnqueue: %v", err)
	}
	if renewOp.OperationType != contracts.OpCertificateRenewTest {
		t.Fatalf("expected %s, got %s", contracts.OpCertificateRenewTest, renewOp.OperationType)
	}

	// Verify GetBaseline shows desired vs observed state, public-only SSH keys, and records.
	baseline, err := svc.GetBaseline(ctx, orgID, srv.ID, readOnlyActor)
	if err != nil {
		t.Fatalf("GetBaseline: %v", err)
	}
	if baseline.Observed.SSH.PasswordAuthentication != true || baseline.Desired.SSH.PasswordAuthentication != false {
		t.Fatalf("expected desired vs observed SSH policy distinction, desired=%+v observed=%+v", baseline.Desired.SSH, baseline.Observed.SSH)
	}
	if len(baseline.SSHKeys) != 2 || baseline.SSHKeys[0].Fingerprint != fp1 || baseline.SSHKeys[1].Fingerprint != fp2 {
		t.Fatalf("unexpected SSHKeys in baseline: %+v", baseline.SSHKeys)
	}
	if len(baseline.Rules) != 3 || len(baseline.Sites) != 1 || len(baseline.Certificates) != 1 {
		t.Fatalf("unexpected baseline counts: rules=%d sites=%d certs=%d", len(baseline.Rules), len(baseline.Sites), len(baseline.Certificates))
	}

	// Verify audit trail has before_ref and after_ref for SSH policy and firewall apply, and no private keys.
	events, err := auditStore.ListByOrganization(ctx, orgID, 50)
	if err != nil {
		t.Fatalf("ListByOrganization: %v", err)
	}
	var sawSSHApply, sawFWApply bool
	for _, ev := range events {
		if ev.Action == "server.ssh_policy.apply" && ev.Outcome == audit.OutcomeSucceeded {
			sawSSHApply = true
			if ev.BeforeRef == "" || ev.AfterRef == "" || ev.BeforeRef == ev.AfterRef || ev.ConfirmationID != "conf-ssh-1" {
				t.Fatalf("expected distinct before_ref/after_ref and confirmation_id on ssh_policy audit event, got %+v", ev)
			}
		}
		if ev.Action == "firewall.apply" && ev.Outcome == audit.OutcomeSucceeded {
			sawFWApply = true
			if ev.BeforeRef == "" || ev.AfterRef == "" || ev.BeforeRef == ev.AfterRef || ev.ConfirmationID != "conf-fw-1" {
				t.Fatalf("expected distinct before_ref/after_ref and confirmation_id on firewall audit event, got %+v", ev)
			}
		}
	}
	if !sawSSHApply || !sawFWApply {
		t.Fatalf("expected both ssh_policy and firewall apply audit events, sawSSHApply=%v sawFWApply=%v", sawSSHApply, sawFWApply)
	}

	// Verify operations were durably persisted in the operations engine.
	ops, err := opEngine.ListByOrganization(ctx, orgID, 50)
	if err != nil {
		t.Fatalf("opEngine.ListByOrganization: %v", err)
	}
	if len(ops) != 9 {
		t.Fatalf("expected 9 enqueued operations, got %d", len(ops))
	}
}

type mockPortProbe struct {
	open map[int]bool
}

func (m mockPortProbe) CheckTCP(_ context.Context, _ string, port int) error {
	if m.open[port] {
		return nil
	}
	return errors.New("connection refused")
}

func TestCheckPortReachabilityAndRenewalCheckResult(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, srv := setupProvisioningHarness(t, mockDNSResolver{
		ips: map[string][]string{"app.example.com": {"203.0.113.10"}},
	})
	svc.probe = mockPortProbe{open: map[int]bool{80: true, 443: false}}

	res, err := svc.CheckDomainReachability(ctx, srv.OrganizationID, srv.ID, "app.example.com", nil)
	if err != nil {
		t.Fatalf("CheckDomainReachability failed: %v", err)
	}
	if res.AllReachable || len(res.Ports) != 2 || !res.Ports[0].Reachable || res.Ports[1].Reachable {
		t.Fatalf("unexpected reachability result: %+v", res)
	}

	actor := testActor(srv.OrganizationID, contracts.RoleOperator)
	if _, err := svc.IssueCertificateAndEnqueue(ctx, srv.OrganizationID, srv.ID, contracts.CertificateIssuePayload{
		Domain: "app.example.com", Email: "ops@example.com", Staging: true,
	}, actor); err != nil {
		t.Fatalf("IssueCertificateAndEnqueue failed: %v", err)
	}
	if err := svc.RecordRenewalCheckResult(ctx, srv.OrganizationID, srv.ID, "app.example.com", true, ""); err != nil {
		t.Fatalf("RecordRenewalCheckResult failed: %v", err)
	}
	baseline, err := svc.GetBaseline(ctx, srv.OrganizationID, srv.ID, actor)
	if err != nil {
		t.Fatalf("GetBaseline failed: %v", err)
	}
	if len(baseline.Certificates) != 1 || baseline.Certificates[0].LastRenewalCheckAt == nil {
		t.Fatalf("expected LastRenewalCheckAt to be recorded, got %+v", baseline.Certificates)
	}
}
