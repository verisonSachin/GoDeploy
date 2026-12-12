package adapters

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

func makeEnvelope(op contracts.OperationType, payload any) contracts.OperationEnvelope {
	raw, _ := json.Marshal(payload)
	now := time.Now().UTC()
	return contracts.OperationEnvelope{
		OperationID:    "op-test-1",
		ServerID:       "srv-test-1",
		Type:           op,
		IdempotencyKey: "idem-test-1",
		TimeoutSeconds: 60,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        raw,
	}
}

func assertNoShellCalls(t *testing.T, calls []RecordedCommand) {
	t.Helper()
	for _, c := range calls {
		if c.Name == "sh" || c.Name == "bash" || c.Name == "/bin/sh" || c.Name == "/bin/bash" {
			t.Fatalf("unexpected shell invocation: %s %v", c.Name, c.Args)
		}
		for _, arg := range c.Args {
			if arg == "-c" && (c.Name == "sh" || c.Name == "bash") {
				t.Fatalf("unexpected shell -c invocation: %s %v", c.Name, c.Args)
			}
		}
	}
}

func TestOSCommandRunnerRejectsShellBinaries(t *testing.T) {
	runner := OSCommandRunner{}
	for _, bin := range []string{"sh", "/bin/sh", "bash", "/usr/bin/bash"} {
		if _, _, _, err := runner.Run(context.Background(), bin, "-c", "echo hi"); err == nil {
			t.Fatalf("expected shell binary %q to be rejected", bin)
		}
	}
}

func TestServerCreateUserAndAddSSHKeyIdempotency(t *testing.T) {
	runner := NewFakeCommandRunner()
	fs := NewMemFileSystem()
	prov := NewProvisioner(runner, fs)

	userExists := false
	runner.Handlers["id"] = func(_ context.Context, args []string) CommandResult {
		if !userExists {
			return CommandResult{ExitCode: 1, Err: errors.New("no such user")}
		}
		return CommandResult{Stdout: "1001\n", ExitCode: 0}
	}
	runner.Handlers["useradd"] = func(_ context.Context, _ []string) CommandResult {
		userExists = true
		return CommandResult{ExitCode: 0}
	}
	runner.Handlers["getent"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{Stdout: "deploy:x:1001:1001::/home/deploy:/bin/bash\n", ExitCode: 0}
	}

	sshPub1 := "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("mock-ssh-ed25519-key-one")) + " deploy@host"
	env := makeEnvelope(contracts.OpServerCreateUser, contracts.ServerCreateUserPayload{
		Username:      "deploy",
		Sudo:          true,
		SSHPublicKeys: []string{sshPub1},
	})

	res, err := prov.ServerCreateUser(context.Background(), env, Hooks{})
	if err != nil || res.State != contracts.JobStateSucceeded {
		t.Fatalf("ServerCreateUser failed: res=%+v err=%v", res, err)
	}

	if perm := fs.Dirs["/home/deploy/.ssh"]; perm != 0o700 {
		t.Fatalf("expected .ssh dir mode 0700, got %o", perm)
	}
	if perm := fs.Perms["/home/deploy/.ssh/authorized_keys"]; perm != 0o600 {
		t.Fatalf("expected authorized_keys mode 0600, got %o", perm)
	}

	// Re-run with same key + ServerAddSSHKey with duplicate key and a second key.
	_, err = prov.ServerCreateUser(context.Background(), env, Hooks{})
	if err != nil {
		t.Fatalf("second ServerCreateUser failed: %v", err)
	}

	useraddCount := 0
	for _, c := range runner.Calls {
		if c.Name == "useradd" {
			useraddCount++
		}
	}
	if useraddCount != 1 {
		t.Fatalf("expected useradd called once, got %d", useraddCount)
	}

	// Add duplicate key (with different comment) and then a new key.
	_, err = prov.ServerAddSSHKey(context.Background(), makeEnvelope(contracts.OpServerAddSSHKey, contracts.ServerAddSSHKeyPayload{
		Username:  "deploy",
		PublicKey: "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("mock-ssh-ed25519-key-one")),
		Comment:   "duplicate",
	}), Hooks{})
	if err != nil {
		t.Fatalf("ServerAddSSHKey duplicate failed: %v", err)
	}

	sshPub2 := "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("mock-ssh-ed25519-key-two"))
	_, err = prov.ServerAddSSHKey(context.Background(), makeEnvelope(contracts.OpServerAddSSHKey, contracts.ServerAddSSHKeyPayload{
		Username:  "deploy",
		PublicKey: sshPub2,
		Comment:   "ci-key",
	}), Hooks{})
	if err != nil {
		t.Fatalf("ServerAddSSHKey new failed: %v", err)
	}

	// Reject private key material.
	if _, err := prov.ServerAddSSHKey(context.Background(), makeEnvelope(contracts.OpServerAddSSHKey, contracts.ServerAddSSHKeyPayload{
		Username:  "deploy",
		PublicKey: "-----BEGIN OPENSSH PRIVATE KEY-----",
	}), Hooks{}); err == nil {
		t.Fatal("expected private key material in ServerAddSSHKey to be rejected")
	}

	authBytes, err := fs.ReadFile("/home/deploy/.ssh/authorized_keys")
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(authBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exactly 2 deduplicated keys in authorized_keys, got %d: %q", len(lines), string(authBytes))
	}
	assertNoShellCalls(t, runner.Calls)
}

func TestServerSSHPolicyValidatesWithSSHDAndRollsBackOnFailure(t *testing.T) {
	runner := NewFakeCommandRunner()
	fs := NewMemFileSystem()
	prov := NewProvisioner(runner, fs)

	// Pre-existing drop-in and authorized_keys for deploy user.
	prevCfg := "# previous config\nPort 22\n"
	_ = fs.WriteFileAtomic(sshdDropInPath, []byte(prevCfg), 0o644)
	_ = fs.WriteFileAtomic("/home/deploy/.ssh/authorized_keys", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataOne111111111111111111111111111\n"), 0o600)
	runner.Handlers["getent"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{Stdout: "deploy:x:1001:1001::/home/deploy:/bin/bash\n", ExitCode: 0}
	}

	// Failure case: sshd -t fails -> must restore prevCfg and NOT call systemctl reload ssh.
	runner.Handlers["sshd -t"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{Stderr: "Bad configuration option", ExitCode: 255, Err: errors.New("exit status 255")}
	}

	env := makeEnvelope(contracts.OpServerSSHPolicy, contracts.ServerSSHPolicyPayload{
		Port:                   2222,
		PermitRootLogin:        "no",
		PasswordAuthentication: false,
		PubkeyAuthentication:   true,
		KeyAuthVerified:        true,
		Confirmed:              true,
		PreserveUser:           "deploy",
	})

	res, err := prov.ServerSSHPolicy(context.Background(), env, Hooks{})
	if err == nil || res.ErrorCode != "ssh_config_invalid" {
		t.Fatalf("expected ssh_config_invalid error, got res=%+v err=%v", res, err)
	}
	gotCfg, _ := fs.ReadFile(sshdDropInPath)
	if string(gotCfg) != prevCfg {
		t.Fatalf("expected rollback to previous sshd config %q, got %q", prevCfg, string(gotCfg))
	}
	for _, c := range runner.Calls {
		if c.Name == "systemctl" {
			t.Fatalf("systemctl reload ssh must not be called when sshd -t fails")
		}
	}

	// Success case: sshd -t succeeds -> sshd -t runs BEFORE systemctl reload ssh.
	runner.Calls = nil
	runner.Handlers["sshd -t"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{ExitCode: 0}
	}
	res, err = prov.ServerSSHPolicy(context.Background(), env, Hooks{})
	if err != nil || res.State != contracts.JobStateSucceeded {
		t.Fatalf("expected SSH policy success, got res=%+v err=%v", res, err)
	}
	gotCfg, _ = fs.ReadFile(sshdDropInPath)
	if !strings.Contains(string(gotCfg), "Port 2222") || !strings.Contains(string(gotCfg), "PasswordAuthentication no") {
		t.Fatalf("unexpected written sshd config:\n%s", string(gotCfg))
	}

	sshdTestIdx, reloadIdx := -1, -1
	for i, c := range runner.Calls {
		if c.Name == "sshd" && len(c.Args) == 1 && c.Args[0] == "-t" {
			sshdTestIdx = i
		}
		if c.Name == "systemctl" && len(c.Args) == 2 && c.Args[0] == "reload" && c.Args[1] == "ssh" {
			reloadIdx = i
		}
	}
	if sshdTestIdx < 0 || reloadIdx < 0 || sshdTestIdx >= reloadIdx {
		t.Fatalf("expected sshd -t before systemctl reload ssh, calls=%+v", runner.Calls)
	}
	assertNoShellCalls(t, runner.Calls)
}

func TestFirewallApplyPreservesSSHBeforeEnableAndVerifiesStatus(t *testing.T) {
	runner := NewFakeCommandRunner()
	prov := NewProvisioner(runner, NewMemFileSystem())

	runner.Handlers["ufw status verbose"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{Stdout: "Status: inactive\n", ExitCode: 0}
	}
	runner.Handlers["ufw status"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{
			Stdout:   "Status: active\n\nTo                         Action      From\n--                         ------      ----\n2222/tcp                   ALLOW       Anywhere\n80/tcp                     ALLOW       Anywhere\n",
			ExitCode: 0,
		}
	}

	env := makeEnvelope(contracts.OpFirewallApply, contracts.FirewallApplyPayload{
		PreserveSSHPort: 2222,
		Rules: []contracts.FirewallRuleSpec{
			{
				Direction:   "in",
				Action:      "allow",
				Protocol:    "tcp",
				Port:        80,
				Description: "HTTP",
			},
			{
				Direction:   "in",
				Action:      "allow",
				Protocol:    "tcp",
				PortRange:   "8000:8010",
				SourceCIDR:  "10.0.0.0/8",
				Description: "Internal range",
			},
		},
	})

	res, err := prov.FirewallApply(context.Background(), env, Hooks{})
	if err != nil || res.State != contracts.JobStateSucceeded {
		t.Fatalf("FirewallApply failed: res=%+v err=%v", res, err)
	}

	sshAllowIdx, enableIdx, verifyIdx := -1, -1, -1
	sawRange := false
	for i, c := range runner.Calls {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if joined == "ufw allow 2222/tcp" && sshAllowIdx == -1 {
			sshAllowIdx = i
		}
		if joined == "ufw --force enable" {
			enableIdx = i
		}
		if joined == "ufw status" {
			verifyIdx = i
		}
		if c.Name == "ufw" && strings.Contains(joined, "10.0.0.0/8") && strings.Contains(joined, "8000:8010") {
			sawRange = true
		}
	}
	if sshAllowIdx < 0 || enableIdx < 0 || verifyIdx < 0 {
		t.Fatalf("missing expected UFW lifecycle commands: calls=%+v", runner.Calls)
	}
	if !(sshAllowIdx < enableIdx && enableIdx < verifyIdx) {
		t.Fatalf("expected order allow SSH (%d) < enable (%d) < verify (%d)", sshAllowIdx, enableIdx, verifyIdx)
	}
	if !sawRange {
		t.Fatalf("expected port_range and source_cidr rule command, calls=%+v", runner.Calls)
	}

	// Verify lockout failure when post-apply ufw status lacks SSH port.
	runner.Handlers["ufw status"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{Stdout: "Status: active\n\n80/tcp ALLOW Anywhere\n", ExitCode: 0}
	}
	res, err = prov.FirewallApply(context.Background(), env, Hooks{})
	if err == nil || res.ErrorCode != "ssh_lockout_detected" {
		t.Fatalf("expected ssh_lockout_detected, got res=%+v err=%v", res, err)
	}
	assertNoShellCalls(t, runner.Calls)
}

func TestServerInstallDockerWritesLogRotationAndVerifiesCompose(t *testing.T) {
	runner := NewFakeCommandRunner()
	fs := NewMemFileSystem()
	prov := NewProvisioner(runner, fs)

	dockerInstalled := false
	runner.Handlers["docker version"] = func(_ context.Context, _ []string) CommandResult {
		if !dockerInstalled {
			return CommandResult{ExitCode: 127, Err: errors.New("not found")}
		}
		return CommandResult{Stdout: "Docker Engine 27.0\n", ExitCode: 0}
	}
	runner.Handlers["apt-get"] = func(_ context.Context, args []string) CommandResult {
		if len(args) >= 2 && args[0] == "install" {
			dockerInstalled = true
		}
		return CommandResult{ExitCode: 0}
	}
	runner.Handlers["docker compose version"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{Stdout: "Docker Compose version v2.29.0\n", ExitCode: 0}
	}

	env := makeEnvelope(contracts.OpServerInstallDocker, contracts.ServerInstallDockerPayload{
		ConfigureLogRotation: true,
	})
	res, err := prov.ServerInstallDocker(context.Background(), env, Hooks{})
	if err != nil || res.State != contracts.JobStateSucceeded {
		t.Fatalf("ServerInstallDocker failed: res=%+v err=%v", res, err)
	}

	raw, err := fs.ReadFile(dockerDaemonJSONPath)
	if err != nil {
		t.Fatalf("read daemon.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse daemon.json: %v", err)
	}
	if parsed["log-driver"] != "json-file" {
		t.Fatalf("expected log-driver json-file, got %v", parsed["log-driver"])
	}
	opts, _ := parsed["log-opts"].(map[string]any)
	if opts["max-size"] != "10m" || opts["max-file"] != "5" {
		t.Fatalf("unexpected log-opts: %v", opts)
	}

	var sawInstall, sawCompose bool
	for _, c := range runner.Calls {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if joined == "apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin" {
			sawInstall = true
		}
		if joined == "docker compose version" {
			sawCompose = true
		}
	}
	if !sawInstall || !sawCompose {
		t.Fatalf("missing expected docker install or compose verification calls: %+v", runner.Calls)
	}
	assertNoShellCalls(t, runner.Calls)
}

func TestNginxInstallAndConfigureSiteWithRollback(t *testing.T) {
	runner := NewFakeCommandRunner()
	fs := NewMemFileSystem()
	prov := NewProvisioner(runner, fs)

	nginxInstalled := false
	runner.Handlers["nginx -v"] = func(_ context.Context, _ []string) CommandResult {
		if !nginxInstalled {
			return CommandResult{ExitCode: 127, Err: errors.New("not found")}
		}
		return CommandResult{Stderr: "nginx version: nginx/1.24.0\n", ExitCode: 0}
	}
	runner.Handlers["apt-get"] = func(_ context.Context, args []string) CommandResult {
		if len(args) >= 2 && args[0] == "install" {
			nginxInstalled = true
		}
		return CommandResult{ExitCode: 0}
	}

	installRes, err := prov.NginxInstall(context.Background(), makeEnvelope(contracts.OpNginxInstall, contracts.NginxInstallPayload{
		CreateManagedDir: true,
	}), Hooks{})
	if err != nil || installRes.State != contracts.JobStateSucceeded {
		t.Fatalf("NginxInstall failed: res=%+v err=%v", installRes, err)
	}
	if perm := fs.Dirs[nginxManagedDir]; perm != 0o755 {
		t.Fatalf("expected managed dir mode 0755, got %o", perm)
	}

	// Configure site cleanly: verify proxy_pass http://127.0.0.1:8080 and nginx -t before reload.
	runner.Calls = nil
	siteEnv := makeEnvelope(contracts.OpNginxConfigureSite, contracts.NginxConfigureSitePayload{
		Domain:          "app.example.com",
		UpstreamPort:    8080,
		EnableHTTPS:     true,
		ClientMaxBodyMB: 25,
	})
	siteRes, err := prov.NginxConfigureSite(context.Background(), siteEnv, Hooks{})
	if err != nil || siteRes.State != contracts.JobStateSucceeded {
		t.Fatalf("NginxConfigureSite failed: res=%+v err=%v", siteRes, err)
	}

	sitePath := nginxManagedDir + "/app.example.com.conf"
	siteContent, err := fs.ReadFile(sitePath)
	if err != nil {
		t.Fatalf("read site config: %v", err)
	}
	if !strings.Contains(string(siteContent), "proxy_pass http://127.0.0.1:8080;") {
		t.Fatalf("expected loopback upstream proxy_pass, got:\n%s", string(siteContent))
	}
	if !strings.Contains(string(siteContent), "client_max_body_size 25m;") {
		t.Fatalf("expected client_max_body_size 25m, got:\n%s", string(siteContent))
	}

	testIdx, reloadIdx := -1, -1
	for i, c := range runner.Calls {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if joined == "nginx -t" {
			testIdx = i
		}
		if joined == "systemctl reload nginx" {
			reloadIdx = i
		}
	}
	if testIdx < 0 || reloadIdx < 0 || testIdx >= reloadIdx {
		t.Fatalf("expected nginx -t before systemctl reload nginx, calls=%+v", runner.Calls)
	}

	// Failure case: update site with failing nginx -t -> must roll back to previous siteContent and remove new file if none existed.
	runner.Calls = nil
	runner.Handlers["nginx -t"] = func(_ context.Context, _ []string) CommandResult {
		return CommandResult{Stderr: "nginx: configuration file test failed", ExitCode: 1, Err: errors.New("exit 1")}
	}
	badUpdate := makeEnvelope(contracts.OpNginxConfigureSite, contracts.NginxConfigureSitePayload{
		Domain:          "app.example.com",
		UpstreamPort:    9090,
		ClientMaxBodyMB: 5,
	})
	failRes, err := prov.NginxConfigureSite(context.Background(), badUpdate, Hooks{})
	if err == nil || failRes.ErrorCode != "nginx_config_invalid" {
		t.Fatalf("expected nginx_config_invalid, got res=%+v err=%v", failRes, err)
	}
	afterRollback, _ := fs.ReadFile(sitePath)
	if string(afterRollback) != string(siteContent) {
		t.Fatalf("expected rollback to previous vhost content, got:\n%s", string(afterRollback))
	}
	for _, c := range runner.Calls {
		if c.Name == "systemctl" {
			t.Fatalf("systemctl reload nginx must not run after failed nginx -t")
		}
	}

	// Also test brand new site rollback removes newly created file.
	newSitePath := nginxManagedDir + "/new.example.com.conf"
	_, err = prov.NginxConfigureSite(context.Background(), makeEnvelope(contracts.OpNginxConfigureSite, contracts.NginxConfigureSitePayload{
		Domain:       "new.example.com",
		UpstreamPort: 3000,
	}), Hooks{})
	if err == nil {
		t.Fatal("expected failed nginx -t")
	}
	if _, statErr := fs.ReadFile(newSitePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected new site file %s to be removed on rollback, got err=%v", newSitePath, statErr)
	}
	assertNoShellCalls(t, runner.Calls)
}

func TestCertbotIssueStagingErrorMappingAndRenewDryRun(t *testing.T) {
	runner := NewFakeCommandRunner()
	prov := NewProvisioner(runner, NewMemFileSystem())

	certbotInstalled := false
	runner.Handlers["certbot --version"] = func(_ context.Context, _ []string) CommandResult {
		if !certbotInstalled {
			return CommandResult{ExitCode: 127, Err: errors.New("not found")}
		}
		return CommandResult{Stdout: "certbot 2.9.0\n", ExitCode: 0}
	}
	runner.Handlers["apt-get"] = func(_ context.Context, args []string) CommandResult {
		if len(args) >= 2 && args[0] == "install" {
			certbotInstalled = true
		}
		return CommandResult{ExitCode: 0}
	}

	env := makeEnvelope(contracts.OpCertificateIssue, contracts.CertificateIssuePayload{
		Domain:  "app.example.com",
		Email:   "ops@example.com",
		Staging: true,
	})
	res, err := prov.CertificateIssue(context.Background(), env, Hooks{})
	if err != nil || res.State != contracts.JobStateSucceeded {
		t.Fatalf("CertificateIssue staging failed: res=%+v err=%v", res, err)
	}

	var sawCertbotInstall, sawStagingFlag bool
	for _, c := range runner.Calls {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if joined == "apt-get install -y certbot python3-certbot-nginx" {
			sawCertbotInstall = true
		}
		if c.Name == "certbot" && strings.Contains(joined, "--staging") && strings.Contains(joined, "-d app.example.com") {
			sawStagingFlag = true
		}
	}
	if !sawCertbotInstall || !sawStagingFlag {
		t.Fatalf("missing expected certbot install or --staging command: calls=%+v", runner.Calls)
	}

	// Rate limit error classification.
	runner.Handlers["certbot"] = func(_ context.Context, args []string) CommandResult {
		if len(args) > 0 && args[0] == "renew" {
			return CommandResult{Stdout: "Congratulations, all simulated renewals succeeded", ExitCode: 0}
		}
		return CommandResult{
			Stderr:   "An unexpected error occurred: urn:ietf:params:acme:error:rateLimited :: too many certificates already issued",
			ExitCode: 1,
			Err:      errors.New("exit 1"),
		}
	}
	failRes, err := prov.CertificateIssue(context.Background(), env, Hooks{})
	if err == nil || failRes.ErrorCode != "certbot_rate_limited" {
		t.Fatalf("expected certbot_rate_limited, got res=%+v err=%v", failRes, err)
	}

	// Renew dry-run test.
	runner.Calls = nil
	renewRes, err := prov.CertificateRenewTest(context.Background(), makeEnvelope(contracts.OpCertificateRenewTest, contracts.CertificateRenewTestPayload{
		Domain: "app.example.com",
		DryRun: true,
	}), Hooks{})
	if err != nil || renewRes.State != contracts.JobStateSucceeded {
		t.Fatalf("CertificateRenewTest failed: res=%+v err=%v", renewRes, err)
	}
	foundRenew := false
	for _, c := range runner.Calls {
		if c.Name == "certbot" && strings.Join(c.Args, " ") == "renew --dry-run --cert-name app.example.com" {
			foundRenew = true
		}
	}
	if !foundRenew {
		t.Fatalf("expected certbot renew --dry-run --cert-name app.example.com, calls=%+v", runner.Calls)
	}
	assertNoShellCalls(t, runner.Calls)
}

func TestBackupCreateAndRestoreAdapter(t *testing.T) {
	runner := NewFakeCommandRunner()
	fs := NewMemFileSystem()
	prov := NewProvisioner(runner, fs)

	runner.Handlers["sqlite3"] = func(_ context.Context, args []string) CommandResult {
		for _, arg := range args {
			if strings.HasPrefix(arg, ".backup ") {
				_ = fs.WriteFileAtomic(strings.TrimPrefix(arg, ".backup "), []byte("sqlite-backup"), 0o600)
			}
		}
		return CommandResult{Stdout: "ok", ExitCode: 0}
	}

	createEnv := makeEnvelope(contracts.OpBackupCreate, contracts.BackupCreatePayload{
		ApplicationID: "app-1",
		SQLitePath:    "/var/lib/godeploy/app-1/app.db",
		Destination:   "/var/lib/godeploy/backups/app-1/bak-1.db",
	})
	createRes, err := prov.BackupCreate(context.Background(), createEnv, Hooks{})
	if err != nil || createRes.State != contracts.JobStateSucceeded {
		t.Fatalf("BackupCreate failed: res=%+v err=%v", createRes, err)
	}

	restoreEnv := makeEnvelope(contracts.OpBackupRestore, contracts.BackupRestorePayload{
		BackupID:       "bak-1",
		ApplicationID:  "app-1",
		SQLitePath:     "/var/lib/godeploy/app-1/app.db",
		BackupPath:     "/var/lib/godeploy/backups/app-1/bak-1.db",
		Confirmed:      true,
		IsolatedVerify: true,
	})
	restoreRes, err := prov.BackupRestore(context.Background(), restoreEnv, Hooks{})
	if err != nil || restoreRes.State != contracts.JobStateSucceeded {
		t.Fatalf("BackupRestore failed: res=%+v err=%v", restoreRes, err)
	}

	restoreEnv.Payload, _ = json.Marshal(contracts.BackupRestorePayload{
		BackupID:      "bak-1",
		ApplicationID: "app-1",
		SQLitePath:    "/var/lib/godeploy/app-1/app.db",
		BackupPath:    "/var/lib/godeploy/backups/app-1/bak-1.db",
		Confirmed:     false,
	})
	unconfirmed, err := prov.BackupRestore(context.Background(), restoreEnv, Hooks{})
	if err == nil || unconfirmed.ErrorCode != "invalid_payload" {
		t.Fatalf("expected invalid_payload for unconfirmed restore, got res=%+v err=%v", unconfirmed, err)
	}
	assertNoShellCalls(t, runner.Calls)
}
