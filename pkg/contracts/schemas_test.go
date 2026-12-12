package contracts

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func testSSHPublicKey() string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("test-ed25519-public-key-material")) + " deploy@godeploy"
}

func mustMarshalJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return b
}

func TestValidatePayloadValidAllAllowlisted(t *testing.T) {
	pubKey := testSSHPublicKey()

	cases := []struct {
		name    string
		opType  OperationType
		payload any
	}{
		{
			name:    "server.inspect",
			opType:  OpServerInspect,
			payload: ServerInspectPayload{Checks: []string{"os", "docker", "ufw"}},
		},
		{
			name:    "server.install_docker",
			opType:  OpServerInstallDocker,
			payload: ServerInstallDockerPayload{ConfigureLogRotation: true},
		},
		{
			name:   "server.create_user",
			opType: OpServerCreateUser,
			payload: ServerCreateUserPayload{
				Username:      "deploy",
				Sudo:          true,
				SSHPublicKeys: []string{pubKey},
			},
		},
		{
			name:   "server.add_ssh_key",
			opType: OpServerAddSSHKey,
			payload: ServerAddSSHKeyPayload{
				Username:  "deploy",
				PublicKey: pubKey,
				Comment:   "laptop key",
			},
		},
		{
			name:   "firewall.apply preserve port",
			opType: OpFirewallApply,
			payload: FirewallApplyPayload{
				PreserveSSHPort: 2222,
				Rules: []FirewallRuleSpec{
					{
						Direction:   "in",
						Action:      "allow",
						Protocol:    "tcp",
						Port:        443,
						SourceCIDR:  "0.0.0.0/0",
						IPv6:        false,
						Description: "Allow HTTPS",
					},
				},
			},
		},
		{
			name:   "firewall.apply explicit ssh rule",
			opType: OpFirewallApply,
			payload: FirewallApplyPayload{
				PreserveSSHPort: 0,
				Rules: []FirewallRuleSpec{
					{
						Direction:   "in",
						Action:      "allow",
						Protocol:    "tcp",
						Port:        22,
						SourceCIDR:  "2001:db8::/32",
						IPv6:        true,
						Description: "Allow SSH IPv6",
					},
				},
			},
		},
		{
			name:   "nginx.configure_site",
			opType: OpNginxConfigureSite,
			payload: NginxConfigureSitePayload{
				Domain:          "app.example.com",
				UpstreamPort:    8080,
				EnableHTTPS:     true,
				ClientMaxBodyMB: 32,
			},
		},
		{
			name:   "server.ssh_policy",
			opType: OpServerSSHPolicy,
			payload: ServerSSHPolicyPayload{
				Port:                   22,
				PermitRootLogin:        "prohibit-password",
				PasswordAuthentication: false,
				PubkeyAuthentication:   true,
				KeyAuthVerified:        true,
				Confirmed:              true,
				PreserveUser:           "deploy",
			},
		},
		{
			name:   "firewall.apply port range",
			opType: OpFirewallApply,
			payload: FirewallApplyPayload{
				PreserveSSHPort: 22,
				Rules: []FirewallRuleSpec{
					{
						Direction:   "in",
						Action:      "allow",
						Protocol:    "tcp",
						PortRange:   "8000:8010",
						SourceCIDR:  "10.0.0.0/8",
						Description: "App worker range",
					},
				},
			},
		},
		{
			name:    "nginx.install",
			opType:  OpNginxInstall,
			payload: NginxInstallPayload{CreateManagedDir: true},
		},
		{
			name:   "certificate.issue",
			opType: OpCertificateIssue,
			payload: CertificateIssuePayload{
				Domain:  "app.example.com",
				Email:   "ops@example.com",
				Staging: true,
			},
		},
		{
			name:   "certificate.renew_test",
			opType: OpCertificateRenewTest,
			payload: CertificateRenewTestPayload{
				Domain: "app.example.com",
				DryRun: true,
			},
		},
		{
			name:   "certificate.renew_test all domains",
			opType: OpCertificateRenewTest,
			payload: CertificateRenewTestPayload{
				DryRun: true,
			},
		},
		{
			name:   "application.deploy",
			opType: OpApplicationDeploy,
			payload: ApplicationDeployPayload{
				ApplicationID:   "app-123",
				ImageRef:        "ghcr.io/org/app:v1.2.3",
				ContainerPort:   8080,
				BindLoopback:    true,
				HealthCheckPath: "/healthz",
				Env:             map[string]string{"APP_ENV": "production"},
				SecretRefs:      []string{"db-password"},
			},
		},
		{
			name:   "application.rollback",
			opType: OpApplicationRollback,
			payload: ApplicationRollbackPayload{
				ApplicationID:  "app-123",
				TargetImageRef: "ghcr.io/org/app@sha256:abcdef0123456789",
				DeploymentID:   "dep-456",
				ContainerPort:  8080,
				BindLoopback:   true,
			},
		},
		{
			name:   "backup.create",
			opType: OpBackupCreate,
			payload: BackupCreatePayload{
				ApplicationID: "app-123",
				SQLitePath:    "/var/lib/godeploy/app-123/app.db",
				Destination:   "/var/backups/godeploy/app-123-20261207.db",
			},
		},
		{
			name:   "backup.restore",
			opType: OpBackupRestore,
			payload: BackupRestorePayload{
				BackupID:       "bak-789",
				ApplicationID:  "app-123",
				SQLitePath:     "/var/lib/godeploy/app-123/app.db",
				BackupPath:     "/var/lib/godeploy/backups/app-123/bak-789.db",
				Confirmed:      true,
				IsolatedVerify: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := mustMarshalJSON(t, tc.payload)
			if err := ValidatePayload(tc.opType, raw); err != nil {
				t.Fatalf("expected valid payload for %s, got error: %v", tc.opType, err)
			}
		})
	}
}

func TestValidatePayloadRejections(t *testing.T) {
	pubKey := testSSHPublicKey()

	cases := []struct {
		name    string
		opType  OperationType
		payload json.RawMessage
	}{
		{
			name:    "unallowlisted operation",
			opType:  OperationType("shell.exec"),
			payload: json.RawMessage(`{"cmd":"id"}`),
		},
		{
			name:    "empty payload",
			opType:  OpServerInspect,
			payload: json.RawMessage(``),
		},
		{
			name:    "null payload",
			opType:  OpServerInspect,
			payload: json.RawMessage(`null`),
		},
		{
			name:    "trailing json token",
			opType:  OpServerInstallDocker,
			payload: json.RawMessage(`{"configure_log_rotation":true}{"extra":1}`),
		},
		{
			name:    "unknown field rejected",
			opType:  OpServerInstallDocker,
			payload: json.RawMessage(`{"configure_log_rotation":true,"shell":"bash"}`),
		},
		{
			name:    "inspect invalid check shell meta",
			opType:  OpServerInspect,
			payload: json.RawMessage(`{"checks":["os;rm -rf /"]}`),
		},
		{
			name:    "create_user invalid username",
			opType:  OpServerCreateUser,
			payload: json.RawMessage(`{"username":"1invalid","sudo":false,"ssh_public_keys":[]}`),
		},
		{
			name:    "create_user root rejected",
			opType:  OpServerCreateUser,
			payload: json.RawMessage(`{"username":"root","sudo":true,"ssh_public_keys":[]}`),
		},
		{
			name:   "create_user private key rejected",
			opType: OpServerCreateUser,
			payload: mustMarshalJSON(t, ServerCreateUserPayload{
				Username:      "deploy",
				Sudo:          true,
				SSHPublicKeys: []string{"-----BEGIN OPENSSH PRIVATE KEY-----\nabc"},
			}),
		},
		{
			name:   "add_ssh_key invalid base64",
			opType: OpServerAddSSHKey,
			payload: mustMarshalJSON(t, ServerAddSSHKeyPayload{
				Username:  "deploy",
				PublicKey: "ssh-ed25519 !!!notbase64!!!",
			}),
		},
		{
			name:   "add_ssh_key shell meta in comment",
			opType: OpServerAddSSHKey,
			payload: mustMarshalJSON(t, ServerAddSSHKeyPayload{
				Username:  "deploy",
				PublicKey: pubKey,
				Comment:   "key $(whoami)",
			}),
		},
		{
			name:   "firewall missing ssh preservation",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 0,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "allow", Protocol: "tcp", Port: 443},
				},
			}),
		},
		{
			name:   "firewall globally denies preserved ssh port",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 22,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "deny", Protocol: "tcp", Port: 22},
				},
			}),
		},
		{
			name:   "firewall denies preserved ssh port for 0.0.0.0/0",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 22,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "deny", Protocol: "tcp", Port: 22, SourceCIDR: "0.0.0.0/0"},
				},
			}),
		},
		{
			name:   "firewall rejects preserved ssh port for ::/0",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 2222,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "reject", Protocol: "tcp", Port: 2222, SourceCIDR: "::/0", IPv6: true},
				},
			}),
		},
		{
			name:   "firewall denies all protocol any port 0",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 22,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "deny", Protocol: "any", Port: 0},
				},
			}),
		},
		{
			name:   "firewall invalid cidr ip family mismatch",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 22,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "allow", Protocol: "tcp", Port: 443, SourceCIDR: "10.0.0.0/8", IPv6: true},
				},
			}),
		},
		{
			name:   "nginx invalid domain",
			opType: OpNginxConfigureSite,
			payload: mustMarshalJSON(t, NginxConfigureSitePayload{
				Domain:       "https://bad.example.com",
				UpstreamPort: 8080,
			}),
		},
		{
			name:   "nginx invalid port",
			opType: OpNginxConfigureSite,
			payload: mustMarshalJSON(t, NginxConfigureSitePayload{
				Domain:       "app.example.com",
				UpstreamPort: 70000,
			}),
		},
		{
			name:   "certificate invalid email",
			opType: OpCertificateIssue,
			payload: mustMarshalJSON(t, CertificateIssuePayload{
				Domain: "app.example.com",
				Email:  "ops@example.com;id",
			}),
		},
		{
			name:   "deploy bind_loopback false rejected",
			opType: OpApplicationDeploy,
			payload: mustMarshalJSON(t, ApplicationDeployPayload{
				ApplicationID: "app-1",
				ImageRef:      "ghcr.io/org/app:v1",
				ContainerPort: 8080,
				BindLoopback:  false,
			}),
		},
		{
			name:   "deploy invalid container port",
			opType: OpApplicationDeploy,
			payload: mustMarshalJSON(t, ApplicationDeployPayload{
				ApplicationID: "app-1",
				ImageRef:      "ghcr.io/org/app:v1",
				ContainerPort: 0,
				BindLoopback:  true,
			}),
		},
		{
			name:   "deploy private key in env rejected",
			opType: OpApplicationDeploy,
			payload: mustMarshalJSON(t, ApplicationDeployPayload{
				ApplicationID: "app-1",
				ImageRef:      "ghcr.io/org/app:v1",
				ContainerPort: 8080,
				BindLoopback:  true,
				Env:           map[string]string{"KEY": "-----BEGIN PRIVATE KEY-----"},
			}),
		},
		{
			name:   "deploy shell meta in image ref rejected",
			opType: OpApplicationDeploy,
			payload: mustMarshalJSON(t, ApplicationDeployPayload{
				ApplicationID: "app-1",
				ImageRef:      "ghcr.io/org/app:v1;id",
				ContainerPort: 8080,
				BindLoopback:  true,
			}),
		},
		{
			name:   "rollback missing deployment id",
			opType: OpApplicationRollback,
			payload: mustMarshalJSON(t, ApplicationRollbackPayload{
				ApplicationID:  "app-1",
				TargetImageRef: "ghcr.io/org/app:v1",
			}),
		},
		{
			name:   "backup create path traversal rejected",
			opType: OpBackupCreate,
			payload: mustMarshalJSON(t, BackupCreatePayload{
				ApplicationID: "app-1",
				SQLitePath:    "/var/lib/../etc/passwd",
				Destination:   "/var/backups/out.db",
			}),
		},
		{
			name:   "backup restore requires confirmed true",
			opType: OpBackupRestore,
			payload: mustMarshalJSON(t, BackupRestorePayload{
				BackupID:       "bak-1",
				ApplicationID:  "app-1",
				SQLitePath:     "/var/lib/godeploy/app.db",
				BackupPath:     "/var/lib/godeploy/backups/app-1/bak-1.db",
				Confirmed:      false,
				IsolatedVerify: true,
			}),
		},
		{
			name:   "ssh_policy rejects password disable without verified key auth",
			opType: OpServerSSHPolicy,
			payload: mustMarshalJSON(t, ServerSSHPolicyPayload{
				Port:                   22,
				PermitRootLogin:        "no",
				PasswordAuthentication: false,
				PubkeyAuthentication:   true,
				KeyAuthVerified:        false,
				Confirmed:              true,
			}),
		},
		{
			name:   "ssh_policy rejects permit root login yes",
			opType: OpServerSSHPolicy,
			payload: mustMarshalJSON(t, ServerSSHPolicyPayload{
				Port:                   22,
				PermitRootLogin:        "yes",
				PasswordAuthentication: true,
				PubkeyAuthentication:   true,
				KeyAuthVerified:        true,
				Confirmed:              true,
			}),
		},
		{
			name:   "ssh_policy requires confirmed true",
			opType: OpServerSSHPolicy,
			payload: mustMarshalJSON(t, ServerSSHPolicyPayload{
				Port:                   22,
				PermitRootLogin:        "no",
				PasswordAuthentication: false,
				PubkeyAuthentication:   true,
				KeyAuthVerified:        true,
				Confirmed:              false,
			}),
		},
		{
			name:   "ssh_policy rejects invalid port",
			opType: OpServerSSHPolicy,
			payload: mustMarshalJSON(t, ServerSSHPolicyPayload{
				Port:                   70000,
				PermitRootLogin:        "no",
				PasswordAuthentication: true,
				PubkeyAuthentication:   true,
				Confirmed:              true,
			}),
		},
		{
			name:   "ssh_policy rejects invalid preserve_user",
			opType: OpServerSSHPolicy,
			payload: mustMarshalJSON(t, ServerSSHPolicyPayload{
				Port:                   22,
				PermitRootLogin:        "no",
				PasswordAuthentication: true,
				PubkeyAuthentication:   true,
				Confirmed:              true,
				PreserveUser:           "deploy;id",
			}),
		},
		{
			name:    "nginx_install rejects unknown field",
			opType:  OpNginxInstall,
			payload: json.RawMessage(`{"create_managed_dir":true,"extra":"bad"}`),
		},
		{
			name:   "certificate_renew_test rejects invalid domain",
			opType: OpCertificateRenewTest,
			payload: mustMarshalJSON(t, CertificateRenewTestPayload{
				Domain: "https://bad.example.com",
				DryRun: true,
			}),
		},
		{
			name:   "firewall rejects inverted port range",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 22,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "8010:8000"},
				},
			}),
		},
		{
			name:   "firewall rejects port range with protocol any",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 22,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "allow", Protocol: "any", PortRange: "8000:8010"},
				},
			}),
		},
		{
			name:   "firewall rejects global deny range covering preserved ssh port",
			opType: OpFirewallApply,
			payload: mustMarshalJSON(t, FirewallApplyPayload{
				PreserveSSHPort: 22,
				Rules: []FirewallRuleSpec{
					{Direction: "in", Action: "deny", Protocol: "tcp", PortRange: "20:25"},
				},
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidatePayload(tc.opType, tc.payload); err == nil {
				t.Fatalf("expected validation error for case %q, got nil", tc.name)
			}
		})
	}
}

func TestIsRetryableOperation(t *testing.T) {
	retryable := map[OperationType]bool{
		OpServerInspect:        true,
		OpBackupCreate:         true,
		OpServerInstallDocker:  false,
		OpServerCreateUser:     false,
		OpServerAddSSHKey:      false,
		OpServerSSHPolicy:      false,
		OpFirewallApply:        false,
		OpNginxInstall:         false,
		OpNginxConfigureSite:   false,
		OpCertificateIssue:     false,
		OpCertificateRenewTest: false,
		OpApplicationDeploy:    false,
		OpApplicationRollback:  false,
		OpBackupRestore:        false,
		OperationType("bad"):   false,
	}

	for op, want := range retryable {
		if got := IsRetryableOperation(op); got != want {
			t.Fatalf("IsRetryableOperation(%q) = %v, want %v", op, got, want)
		}
	}
}

func TestProgressAndLogChunkJSON(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	evt := OperationProgressEvent{
		OperationID: "op-1",
		Sequence:    1,
		Step:        "pull",
		Message:     "Pulling image",
		Percent:     50,
		OccurredAt:  now,
	}
	rawEvt := mustMarshalJSON(t, evt)
	var decodedEvt OperationProgressEvent
	if err := json.Unmarshal(rawEvt, &decodedEvt); err != nil {
		t.Fatalf("unmarshal progress event: %v", err)
	}
	if decodedEvt.OperationID != evt.OperationID || decodedEvt.Sequence != evt.Sequence || decodedEvt.Percent != evt.Percent {
		t.Fatalf("progress event round-trip mismatch: %+v", decodedEvt)
	}

	chunk := OperationLogChunk{
		OperationID: "op-1",
		Sequence:    2,
		Stream:      "stdout",
		Line:        "Image pulled successfully",
		OccurredAt:  now,
	}
	rawChunk := mustMarshalJSON(t, chunk)
	var decodedChunk OperationLogChunk
	if err := json.Unmarshal(rawChunk, &decodedChunk); err != nil {
		t.Fatalf("unmarshal log chunk: %v", err)
	}
	if decodedChunk.OperationID != chunk.OperationID || decodedChunk.Stream != "stdout" || decodedChunk.Line != chunk.Line {
		t.Fatalf("log chunk round-trip mismatch: %+v", decodedChunk)
	}
}
