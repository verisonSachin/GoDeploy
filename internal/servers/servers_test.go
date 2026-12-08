package servers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/pkg/contracts"
)

type mockBootstrapTransport struct {
	mu             sync.Mutex
	verifyLine     string
	verifyErr      error
	inspectReport  contracts.HostPreflightReport
	inspectErr     error
	installErr     error
	revokeRevoked  bool
	revokeGuidance string
	revokeErr      error

	verifyCalls  int
	inspectCalls int
	installCalls int
	revokeCalls  int
	lastInstall  AgentInstallConfig
}

func (m *mockBootstrapTransport) VerifyHostKey(_ context.Context, _ string, _ int, _ string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verifyCalls++
	if m.verifyErr != nil {
		return "", m.verifyErr
	}
	return m.verifyLine, nil
}

func (m *mockBootstrapTransport) InspectHost(_ context.Context, _ string, _ int, _ string, _ BootstrapCredential) (contracts.HostPreflightReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inspectCalls++
	if m.inspectErr != nil {
		return contracts.HostPreflightReport{}, m.inspectErr
	}
	return m.inspectReport, nil
}

func (m *mockBootstrapTransport) InstallAgent(_ context.Context, _ string, _ int, _ string, _ BootstrapCredential, cfg AgentInstallConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.installCalls++
	m.lastInstall = cfg
	return m.installErr
}

func (m *mockBootstrapTransport) RevokeBootstrapAccess(_ context.Context, _ string, _ int, _ string, _ BootstrapCredential) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokeCalls++
	return m.revokeRevoked, m.revokeGuidance, m.revokeErr
}

func testActor(orgID string, role contracts.Role) auth.Actor {
	return auth.Actor{
		UserID:         "11111111-1111-4111-8111-111111111111",
		Email:          "admin@example.com",
		DisplayName:    "Admin User",
		SessionID:      "sess-1",
		OrganizationID: orgID,
		Role:           role,
	}
}

func generateTestECKeyPairPEM(t *testing.T) (privPEM string, pubPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	return privPEM, pubPEM
}

func testFingerprintForKeyMaterial(raw string) (knownHostsLine string, fp string) {
	encodedKey := base64.StdEncoding.EncodeToString([]byte(raw))
	sum := sha256.Sum256([]byte(raw))
	fp = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	knownHostsLine = "203.0.113.10 ssh-ed25519 " + encodedKey
	return knownHostsLine, fp
}

func TestInternalCA_CertAndEnvelope(t *testing.T) {
	ca, err := NewInternalCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewInternalCA: %v", err)
	}

	caCertPEM, caKeyPEM, keyID, signingKeyPEM, err := ca.ExportBundle()
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	reloaded, err := LoadInternalCA(caCertPEM, caKeyPEM, keyID, signingKeyPEM)
	if err != nil {
		t.Fatalf("LoadInternalCA: %v", err)
	}
	if reloaded.KeyID() != ca.KeyID() {
		t.Fatalf("reloaded KeyID = %q, want %q", reloaded.KeyID(), ca.KeyID())
	}
	if reloaded.SigningPubKeyBase64() != ca.SigningPubKeyBase64() {
		t.Fatalf("reloaded SigningPubKeyBase64 mismatch")
	}

	_, pubPEM1 := generateTestECKeyPairPEM(t)
	_, pubPEM2 := generateTestECKeyPairPEM(t)

	certPEM1, serial1, err := reloaded.IssueServerCertificate("srv-1", pubPEM1, 2*time.Hour)
	if err != nil {
		t.Fatalf("IssueServerCertificate 1: %v", err)
	}
	certPEM2, serial2, err := reloaded.IssueServerCertificate("srv-2", pubPEM2, 2*time.Hour)
	if err != nil {
		t.Fatalf("IssueServerCertificate 2: %v", err)
	}
	if serial1 == serial2 || serial1 == "" || serial2 == "" {
		t.Fatalf("expected distinct non-empty serials, got %q and %q", serial1, serial2)
	}

	block, _ := pem.Decode([]byte(certPEM1))
	cert1, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert1: %v", err)
	}
	if cert1.Subject.CommonName != "srv-1" {
		t.Fatalf("CommonName = %q, want srv-1", cert1.Subject.CommonName)
	}

	now := time.Now().UTC()
	gotSrv, gotSerial, err := reloaded.VerifyClientCert(cert1, now)
	if err != nil {
		t.Fatalf("VerifyClientCert valid: %v", err)
	}
	if gotSrv != "srv-1" || gotSerial != serial1 {
		t.Fatalf("VerifyClientCert = (%q, %q), want (%q, %q)", gotSrv, gotSerial, "srv-1", serial1)
	}

	// Expired cert must fail.
	if _, _, err := reloaded.VerifyClientCert(cert1, now.Add(3*time.Hour)); err == nil {
		t.Fatalf("expected VerifyClientCert to reject expired cert")
	}

	// Cert issued by a different CA must fail.
	otherCA, err := NewInternalCA("Other CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewInternalCA other: %v", err)
	}
	if _, _, err := otherCA.VerifyClientCert(cert1, now); err == nil {
		t.Fatalf("expected VerifyClientCert to reject untrusted CA cert")
	}
	if _, _, err := reloaded.VerifyClientCert(reloaded.CACert(), now); err == nil {
		t.Fatalf("expected VerifyClientCert to reject CA cert")
	}
	_ = certPEM2

	// Operation envelope signing and verification.
	env := contracts.OperationEnvelope{
		OperationID:    "op-1",
		ServerID:       "srv-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "idem-1",
		TimeoutSeconds: 60,
		IssuedAt:       now,
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        json.RawMessage(`{"checks":["os","disk"]}`),
	}
	signed, err := reloaded.SignEnvelope(env)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}
	if err := contracts.VerifyOperationEnvelope(signed, reloaded.SigningPubKey(), now); err != nil {
		t.Fatalf("VerifyOperationEnvelope: %v", err)
	}
}

func TestValidateHostKeyFingerprint(t *testing.T) {
	_, validFP := testFingerprintForKeyMaterial("test-host-key-bytes")
	if err := ValidateHostKeyFingerprint(validFP); err != nil {
		t.Fatalf("expected valid fingerprint %q to pass: %v", validFP, err)
	}

	invalid := []string{
		"",
		"   ",
		"*",
		"any",
		"none",
		"SHA256:*",
		"SHA256:",
		"MD5:aa:bb:cc",
		"SHA256:not-valid-base64!!!",
		"SHA256:" + base64.RawStdEncoding.EncodeToString([]byte("short")),
		validFP + " extra",
	}
	for _, fp := range invalid {
		if err := ValidateHostKeyFingerprint(fp); err == nil {
			t.Errorf("expected ValidateHostKeyFingerprint(%q) to fail", fp)
		}
	}
}

func TestOpenSSHTransport_TempFilesArgsAndHostKeyCheck(t *testing.T) {
	knownLine, validFP := testFingerprintForKeyMaterial("ssh-ed25519-mock-host-key-material")
	_, wrongFP := testFingerprintForKeyMaterial("attacker-mitm-host-key-material")
	privPEM, _ := generateTestECKeyPairPEM(t)

	var inspectedTempDir string
	var capturedArgs []string

	transport := &OpenSSHTransport{
		SSHBinary:      "ssh",
		KeyscanBinary:  "ssh-keyscan",
		ConnectTimeout: 10 * time.Second,
		RunCommand: func(_ context.Context, name string, args []string, stdin io.Reader) ([]byte, []byte, error) {
			if name == "ssh-keyscan" {
				return []byte(knownLine + "\n"), nil, nil
			}
			capturedArgs = append([]string(nil), args...)
			// Verify temp file modes during command execution.
			for _, a := range args {
				if strings.HasPrefix(a, "UserKnownHostsFile=") {
					khPath := strings.TrimPrefix(a, "UserKnownHostsFile=")
					inspectedTempDir = filepath.Dir(khPath)
					dirInfo, err := os.Stat(inspectedTempDir)
					if err != nil {
						return nil, nil, err
					}
					if dirInfo.Mode().Perm() != 0o700 {
						return nil, nil, fmt.Errorf("temp dir mode = %o, want 0700", dirInfo.Mode().Perm())
					}
					khInfo, err := os.Stat(khPath)
					if err != nil {
						return nil, nil, err
					}
					if khInfo.Mode().Perm() != 0o600 {
						return nil, nil, fmt.Errorf("known_hosts mode = %o, want 0600", khInfo.Mode().Perm())
					}
				}
			}
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "-i" {
					idInfo, err := os.Stat(args[i+1])
					if err != nil {
						return nil, nil, err
					}
					if idInfo.Mode().Perm() != 0o600 {
						return nil, nil, fmt.Errorf("identity mode = %o, want 0600", idInfo.Mode().Perm())
					}
				}
			}
			if stdin != nil {
				_, _ = io.ReadAll(stdin)
				return nil, nil, nil
			}
			out := strings.Join([]string{
				"os_distro=ubuntu",
				"os_version=24.04",
				"arch=x86_64",
				"kernel=6.8.0-45-generic",
				"cpu_cores=4",
				"memory_bytes=8589934592",
				"disk_total_bytes=85899345920",
				"disk_free_bytes=64424509440",
				"docker_installed=false",
				"ufw_installed=true",
				"nginx_installed=false",
				"certbot_installed=false",
			}, "\n")
			return []byte(out), nil, nil
		},
	}

	// Mismatched fingerprint must fail.
	if _, err := transport.VerifyHostKey(context.Background(), "203.0.113.10", 22, wrongFP); err == nil {
		t.Fatalf("expected VerifyHostKey to reject mismatched fingerprint")
	}

	gotKnown, err := transport.VerifyHostKey(context.Background(), "203.0.113.10", 22, validFP)
	if err != nil {
		t.Fatalf("VerifyHostKey valid: %v", err)
	}
	if gotKnown != knownLine {
		t.Fatalf("VerifyHostKey line = %q, want %q", gotKnown, knownLine)
	}

	creds := BootstrapCredential{
		Type:          BootstrapCredEphemeralSSHKey,
		SSHUser:       "ubuntu",
		PrivateKeyPEM: privPEM,
	}
	report, err := transport.InspectHost(context.Background(), "203.0.113.10", 22, gotKnown, creds)
	if err != nil {
		t.Fatalf("InspectHost: %v", err)
	}
	if report.OSDistro != "ubuntu" || report.OSVersion != "24.04" || report.Arch != "x86_64" || !report.UFWInstalled {
		t.Fatalf("unexpected preflight report: %+v", report)
	}

	// Temp dir must be deleted after InspectHost returns.
	if inspectedTempDir == "" {
		t.Fatalf("expected temp dir to be created")
	}
	if _, err := os.Stat(inspectedTempDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected temp dir %s to be cleaned up, stat err = %v", inspectedTempDir, err)
	}

	joinedArgs := strings.Join(capturedArgs, " ")
	for _, requiredFlag := range []string{
		"StrictHostKeyChecking=yes",
		"IdentitiesOnly=yes",
		"BatchMode=yes",
		"UserKnownHostsFile=",
	} {
		if !strings.Contains(joinedArgs, requiredFlag) {
			t.Fatalf("expected ssh args %q to contain %q", joinedArgs, requiredFlag)
		}
	}
}

func TestBuildProvisioningPlan_OSSupport(t *testing.T) {
	supportedAMD64 := BuildProvisioningPlan("srv-1", contracts.HostPreflightReport{
		OSDistro:  "ubuntu",
		OSVersion: "24.04",
		Arch:      "amd64",
	})
	if !supportedAMD64.Supported || !supportedAMD64.RequiresApproval || len(supportedAMD64.Steps) < 4 {
		t.Fatalf("expected supported Ubuntu 24.04 amd64 plan, got %+v", supportedAMD64)
	}

	supportedX86 := BuildProvisioningPlan("srv-1", contracts.HostPreflightReport{
		OSDistro:  "Ubuntu",
		OSVersion: "24.04",
		Arch:      "x86_64",
	})
	if !supportedX86.Supported {
		t.Fatalf("expected Ubuntu 24.04 x86_64 to be supported, got %+v", supportedX86)
	}

	unsupportedCases := []contracts.HostPreflightReport{
		{OSDistro: "ubuntu", OSVersion: "22.04", Arch: "amd64"},
		{OSDistro: "debian", OSVersion: "12", Arch: "amd64"},
		{OSDistro: "ubuntu", OSVersion: "24.04", Arch: "arm64"},
	}
	for _, tc := range unsupportedCases {
		plan := BuildProvisioningPlan("srv-1", tc)
		if plan.Supported || plan.UnsupportedReason == "" {
			t.Fatalf("expected unsupported plan with reason for %+v, got %+v", tc, plan)
		}
	}
}

func TestService_HostKeyMismatchBlocksInspection(t *testing.T) {
	ca, err := NewInternalCA("", 0)
	if err != nil {
		t.Fatalf("NewInternalCA: %v", err)
	}
	auditStore := audit.NewMemoryStore()
	transport := &mockBootstrapTransport{
		verifyErr: errors.New("ssh host key verification failed: MITM detected"),
	}
	svc, err := NewService(ServiceConfig{
		Store:      NewMemoryStore(),
		CA:         ca,
		Transport:  transport,
		AuditStore: auditStore,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	orgID := "22222222-2222-4222-8222-222222222222"
	actor := testActor(orgID, contracts.RoleOwner)
	_, fp := testFingerprintForKeyMaterial("expected-key")
	privPEM, _ := generateTestECKeyPairPEM(t)

	srv, err := svc.RegisterServer(context.Background(), orgID, "", "prod-1", "203.0.113.10", 22, "ubuntu", fp, actor)
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}

	_, err = svc.RunPreflight(context.Background(), orgID, srv.ID, BootstrapCredential{
		Type:          BootstrapCredEphemeralSSHKey,
		SSHUser:       "ubuntu",
		PrivateKeyPEM: privPEM,
	}, actor)
	if err == nil {
		t.Fatalf("expected RunPreflight to fail on host key mismatch")
	}
	if transport.inspectCalls != 0 {
		t.Fatalf("InspectHost must not be called when VerifyHostKey fails; calls=%d", transport.inspectCalls)
	}
}

func TestService_BootstrapApprovalSecretsAndEnrollmentLifecycle(t *testing.T) {
	ca, err := NewInternalCA("", 0)
	if err != nil {
		t.Fatalf("NewInternalCA: %v", err)
	}

	currentTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return currentTime
	}
	advanceTime := func(d time.Duration) {
		timeMu.Lock()
		defer timeMu.Unlock()
		currentTime = currentTime.Add(d)
	}

	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()
	knownLine, fp := testFingerprintForKeyMaterial("host-key-1")
	transport := &mockBootstrapTransport{
		verifyLine: knownLine,
		inspectReport: contracts.HostPreflightReport{
			OSDistro:       "ubuntu",
			OSVersion:      "24.04",
			Arch:           "amd64",
			CPUCores:       4,
			MemoryBytes:    8 << 30,
			DiskTotalBytes: 80 << 30,
			DiskFreeBytes:  60 << 30,
		},
		revokeRevoked:  true,
		revokeGuidance: "ephemeral key removed",
	}

	svc, err := NewService(ServiceConfig{
		Store:               store,
		CA:                  ca,
		Transport:           transport,
		AuditStore:          auditStore,
		DesiredAgentVersion: "0.2.0",
		EnrollmentTTL:       15 * time.Minute,
		Now:                 nowFn,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	orgID := "22222222-2222-4222-8222-222222222222"
	actor := testActor(orgID, contracts.RoleAdmin)
	privPEM, _ := generateTestECKeyPairPEM(t)
	passphrase := "super-secret-passphrase-xyz"
	creds := BootstrapCredential{
		Type:          BootstrapCredEphemeralSSHKey,
		SSHUser:       "ubuntu",
		PrivateKeyPEM: privPEM,
		Passphrase:    passphrase,
	}

	// Verify BootstrapCredential String/JSON redaction.
	if strings.Contains(creds.String(), privPEM) || strings.Contains(creds.String(), passphrase) {
		t.Fatalf("BootstrapCredential.String leaked secrets")
	}
	credJSON, _ := json.Marshal(creds)
	if strings.Contains(string(credJSON), privPEM) || strings.Contains(string(credJSON), passphrase) {
		t.Fatalf("BootstrapCredential JSON leaked secrets: %s", string(credJSON))
	}

	srv, err := svc.RegisterServer(context.Background(), orgID, "", "app-vps-1", "203.0.113.10", 22, "ubuntu", fp, actor)
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}
	if srv.State != contracts.ServerStatePending {
		t.Fatalf("initial state = %q, want Pending", srv.State)
	}

	planRec, err := svc.RunPreflight(context.Background(), orgID, srv.ID, creds, actor)
	if err != nil {
		t.Fatalf("RunPreflight: %v", err)
	}
	if planRec.Status != PlanStatusPendingApproval || !planRec.Plan.Supported {
		t.Fatalf("unexpected planRec after preflight: %+v", planRec)
	}

	// Must reject missing approval or empty confirmation_id.
	if _, _, _, err := svc.ApproveAndBootstrap(context.Background(), orgID, srv.ID, planRec.ID, "conf-1", false, creds, actor); !errors.Is(err, ErrBootstrapApprovalRequired) {
		t.Fatalf("expected ErrBootstrapApprovalRequired when approved=false, got %v", err)
	}
	if _, _, _, err := svc.ApproveAndBootstrap(context.Background(), orgID, srv.ID, planRec.ID, "", true, creds, actor); !errors.Is(err, ErrBootstrapApprovalRequired) {
		t.Fatalf("expected ErrBootstrapApprovalRequired when confirmationID empty, got %v", err)
	}
	if transport.installCalls != 0 {
		t.Fatalf("InstallAgent must not run without explicit approval")
	}

	// Approved bootstrap succeeds.
	srv, planRec, enrollToken, err := svc.ApproveAndBootstrap(context.Background(), orgID, srv.ID, planRec.ID, "conf-123", true, creds, actor)
	if err != nil {
		t.Fatalf("ApproveAndBootstrap: %v", err)
	}
	if srv.State != contracts.ServerStateProvisioning {
		t.Fatalf("state after bootstrap = %q, want Provisioning", srv.State)
	}
	if planRec.Status != PlanStatusCompleted || planRec.BootstrapRevokedAt == nil || planRec.ConfirmationID != "conf-123" {
		t.Fatalf("unexpected planRec after bootstrap: %+v", planRec)
	}
	if enrollToken == "" {
		t.Fatalf("expected non-empty enrollment token")
	}

	// Verify stored agent has hash, NOT raw token.
	storedAgent, err := store.GetAgentByServerID(context.Background(), srv.ID)
	if err != nil {
		t.Fatalf("GetAgentByServerID: %v", err)
	}
	if storedAgent.EnrollmentTokenHash == "" || storedAgent.EnrollmentTokenHash == enrollToken {
		t.Fatalf("expected hashed enrollment token, got %q", storedAgent.EnrollmentTokenHash)
	}

	// Verify NO plaintext SSH private key, passphrase, or raw enrollment token persisted anywhere.
	agentJSON, _ := json.Marshal(storedAgent)
	srvJSON, _ := json.Marshal(srv)
	planJSON, _ := json.Marshal(planRec)
	events, err := auditStore.ListByOrganization(context.Background(), orgID, 50)
	if err != nil {
		t.Fatalf("ListByOrganization audit: %v", err)
	}
	eventsJSON, _ := json.Marshal(events)

	for label, blob := range map[string]string{
		"server":       string(srvJSON),
		"server_agent": string(agentJSON),
		"plan_record":  string(planJSON),
		"audit_events": string(eventsJSON),
	} {
		for _, secret := range []string{privPEM, passphrase, enrollToken, storedAgent.EnrollmentTokenHash} {
			if strings.Contains(blob, secret) {
				t.Fatalf("%s JSON unexpectedly exposed sensitive value", label)
			}
		}
	}

	// Wrong enrollment token must fail.
	_, agentPubPEM := generateTestECKeyPairPEM(t)
	if _, err := svc.EnrollAgent(context.Background(), srv.ID, "wrong-token", agentPubPEM, "0.1.0"); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("expected ErrInvalidEnrollmentToken, got %v", err)
	}

	// Valid enrollment succeeds and issues verifiable mTLS cert.
	enrollResp, err := svc.EnrollAgent(context.Background(), srv.ID, enrollToken, agentPubPEM, "0.1.0")
	if err != nil {
		t.Fatalf("EnrollAgent: %v", err)
	}
	if enrollResp.SigningKeyID != ca.KeyID() || enrollResp.ControlPlaneSigningPubKeyBase64 != ca.SigningPubKeyBase64() {
		t.Fatalf("unexpected signing metadata in enroll response")
	}

	block, _ := pem.Decode([]byte(enrollResp.CertPEM))
	clientCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued agent cert: %v", err)
	}
	verifiedSrvID, certSerial, err := ca.VerifyClientCert(clientCert, time.Now().UTC())
	if err != nil {
		t.Fatalf("VerifyClientCert: %v", err)
	}
	if verifiedSrvID != srv.ID {
		t.Fatalf("verifiedSrvID = %q, want %q", verifiedSrvID, srv.ID)
	}

	// Enrollment token must be strictly single-use.
	if _, err := svc.EnrollAgent(context.Background(), srv.ID, enrollToken, agentPubPEM, "0.1.0"); !errors.Is(err, ErrEnrollmentTokenUsed) {
		t.Fatalf("expected ErrEnrollmentTokenUsed on reuse, got %v", err)
	}

	// Heartbeat marks server Ready and flags upgrade availability.
	hbResp, err := svc.RecordHeartbeat(context.Background(), srv.ID, certSerial, contracts.AgentHeartbeatRequest{
		ServerID:       srv.ID,
		AgentVersion:   "0.1.0",
		OSDistro:       "ubuntu",
		OSVersion:      "24.04",
		Arch:           "amd64",
		CPUCores:       4,
		MemoryBytes:    8 << 30,
		DiskTotalBytes: 80 << 30,
		DiskFreeBytes:  59 << 30,
		DockerStatus:   "active",
		FirewallStatus: "active",
		UptimeSeconds:  120,
	})
	if err != nil {
		t.Fatalf("RecordHeartbeat: %v", err)
	}
	if hbResp.Status != "ok" || !hbResp.UpgradeAvailable || hbResp.DesiredAgentVersion != "0.2.0" {
		t.Fatalf("unexpected heartbeat response: %+v", hbResp)
	}

	updatedSrv, err := svc.GetServer(context.Background(), orgID, srv.ID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if updatedSrv.State != contracts.ServerStateReady {
		t.Fatalf("state after heartbeat = %q, want Ready", updatedSrv.State)
	}

	// Stale heartbeat marks server Offline; fresh heartbeat restores Ready.
	advanceTime(3 * time.Minute)
	marked, err := svc.MarkStaleServersOffline(context.Background(), 2*time.Minute)
	if err != nil {
		t.Fatalf("MarkStaleServersOffline: %v", err)
	}
	if len(marked) != 1 || marked[0] != srv.ID {
		t.Fatalf("marked offline = %v, want [%s]", marked, srv.ID)
	}
	offlineSrv, _ := svc.GetServer(context.Background(), orgID, srv.ID)
	if offlineSrv.State != contracts.ServerStateOffline {
		t.Fatalf("state after stale check = %q, want Offline", offlineSrv.State)
	}

	hbResp2, err := svc.RecordHeartbeat(context.Background(), srv.ID, certSerial, contracts.AgentHeartbeatRequest{
		ServerID:     srv.ID,
		AgentVersion: "0.2.0",
	})
	if err != nil {
		t.Fatalf("RecordHeartbeat recovery: %v", err)
	}
	if hbResp2.UpgradeAvailable {
		t.Fatalf("expected UpgradeAvailable=false when agent matches desired version")
	}
	recoveredSrv, _ := svc.GetServer(context.Background(), orgID, srv.ID)
	if recoveredSrv.State != contracts.ServerStateReady {
		t.Fatalf("state after fresh heartbeat = %q, want Ready", recoveredSrv.State)
	}

	// Revoking agent immediately blocks AuthenticateAgent and RecordHeartbeat.
	if err := svc.RevokeAgent(context.Background(), orgID, srv.ID, "decommissioned key", actor); err != nil {
		t.Fatalf("RevokeAgent: %v", err)
	}
	revokedSrv, _ := svc.GetServer(context.Background(), orgID, srv.ID)
	if revokedSrv.State != contracts.ServerStateOffline {
		t.Fatalf("state after revocation = %q, want Offline", revokedSrv.State)
	}
	if _, err := svc.AuthenticateAgent(context.Background(), srv.ID, certSerial); !errors.Is(err, ErrAgentRevoked) {
		t.Fatalf("expected ErrAgentRevoked from AuthenticateAgent, got %v", err)
	}
	if _, err := svc.RecordHeartbeat(context.Background(), srv.ID, certSerial, contracts.AgentHeartbeatRequest{ServerID: srv.ID}); !errors.Is(err, ErrAgentRevoked) {
		t.Fatalf("expected ErrAgentRevoked from RecordHeartbeat, got %v", err)
	}
}

func TestService_EnrollmentTokenExpiryAndUnsupportedOS(t *testing.T) {
	ca, err := NewInternalCA("", 0)
	if err != nil {
		t.Fatalf("NewInternalCA: %v", err)
	}

	currentTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return currentTime
	}

	knownLine, fp := testFingerprintForKeyMaterial("host-key-expiry")
	transport := &mockBootstrapTransport{
		verifyLine: knownLine,
		inspectReport: contracts.HostPreflightReport{
			OSDistro:  "debian",
			OSVersion: "12",
			Arch:      "amd64",
		},
	}

	svc, err := NewService(ServiceConfig{
		Store:         NewMemoryStore(),
		CA:            ca,
		Transport:     transport,
		EnrollmentTTL: 15 * time.Minute,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	orgID := "22222222-2222-4222-8222-222222222222"
	actor := testActor(orgID, contracts.RoleOwner)
	privPEM, pubPEM := generateTestECKeyPairPEM(t)
	creds := BootstrapCredential{
		Type:          BootstrapCredDedicatedSSHKey,
		SSHUser:       "root",
		PrivateKeyPEM: privPEM,
	}

	srv, err := svc.RegisterServer(context.Background(), orgID, "", "debian-host", "203.0.113.11", 22, "root", fp, actor)
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}

	// Unsupported OS plan cannot be bootstrapped.
	unsupportedPlan, err := svc.RunPreflight(context.Background(), orgID, srv.ID, creds, actor)
	if err != nil {
		t.Fatalf("RunPreflight unsupported: %v", err)
	}
	if unsupportedPlan.Plan.Supported {
		t.Fatalf("expected debian 12 to be unsupported")
	}
	if _, _, _, err := svc.ApproveAndBootstrap(context.Background(), orgID, srv.ID, unsupportedPlan.ID, "conf-unsupported", true, creds, actor); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("expected ErrUnsupportedPlatform, got %v", err)
	}

	// Switch mock to Ubuntu 24.04 and test enrollment expiry.
	transport.inspectReport = contracts.HostPreflightReport{
		OSDistro:  "ubuntu",
		OSVersion: "24.04",
		Arch:      "amd64",
	}
	supportedPlan, err := svc.RunPreflight(context.Background(), orgID, srv.ID, creds, actor)
	if err != nil {
		t.Fatalf("RunPreflight supported: %v", err)
	}
	_, _, token, err := svc.ApproveAndBootstrap(context.Background(), orgID, srv.ID, supportedPlan.ID, "conf-ok", true, creds, actor)
	if err != nil {
		t.Fatalf("ApproveAndBootstrap: %v", err)
	}

	timeMu.Lock()
	currentTime = currentTime.Add(16 * time.Minute)
	timeMu.Unlock()

	if _, err := svc.EnrollAgent(context.Background(), srv.ID, token, pubPEM, "0.1.0"); !errors.Is(err, ErrEnrollmentTokenExpired) {
		t.Fatalf("expected ErrEnrollmentTokenExpired, got %v", err)
	}
}

func TestService_RBACAndConcurrentHeartbeats(t *testing.T) {
	ca, err := NewInternalCA("", 0)
	if err != nil {
		t.Fatalf("NewInternalCA: %v", err)
	}
	knownLine, fp := testFingerprintForKeyMaterial("host-key-rbac")
	transport := &mockBootstrapTransport{
		verifyLine: knownLine,
		inspectReport: contracts.HostPreflightReport{
			OSDistro:  "ubuntu",
			OSVersion: "24.04",
			Arch:      "amd64",
		},
	}
	svc, err := NewService(ServiceConfig{
		Store:     NewMemoryStore(),
		CA:        ca,
		Transport: transport,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	orgID := "22222222-2222-4222-8222-222222222222"
	devActor := testActor(orgID, contracts.RoleDeveloper)
	otherOrgOwner := testActor("33333333-3333-4333-8333-333333333333", contracts.RoleOwner)
	ownerActor := testActor(orgID, contracts.RoleOwner)

	if _, err := svc.RegisterServer(context.Background(), orgID, "", "s1", "203.0.113.12", 22, "ubuntu", fp, devActor); !errors.Is(err, auth.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for developer RegisterServer, got %v", err)
	}
	if _, err := svc.RegisterServer(context.Background(), orgID, "", "s1", "203.0.113.12", 22, "ubuntu", fp, otherOrgOwner); !errors.Is(err, auth.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for cross-org RegisterServer, got %v", err)
	}

	srv, err := svc.RegisterServer(context.Background(), orgID, "", "s1", "203.0.113.12", 22, "ubuntu", fp, ownerActor)
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}

	privPEM, pubPEM := generateTestECKeyPairPEM(t)
	creds := BootstrapCredential{Type: BootstrapCredEphemeralSSHKey, SSHUser: "ubuntu", PrivateKeyPEM: privPEM}
	planRec, err := svc.RunPreflight(context.Background(), orgID, srv.ID, creds, ownerActor)
	if err != nil {
		t.Fatalf("RunPreflight: %v", err)
	}
	_, _, token, err := svc.ApproveAndBootstrap(context.Background(), orgID, srv.ID, planRec.ID, "conf-race", true, creds, ownerActor)
	if err != nil {
		t.Fatalf("ApproveAndBootstrap: %v", err)
	}
	enrollResp, err := svc.EnrollAgent(context.Background(), srv.ID, token, pubPEM, "0.1.0")
	if err != nil {
		t.Fatalf("EnrollAgent: %v", err)
	}
	block, _ := pem.Decode([]byte(enrollResp.CertPEM))
	cert, _ := x509.ParseCertificate(block.Bytes)
	_, certSerial, err := ca.VerifyClientCert(cert, time.Now().UTC())
	if err != nil {
		t.Fatalf("VerifyClientCert: %v", err)
	}

	// Concurrent heartbeats and reads under -race.
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := svc.RecordHeartbeat(context.Background(), srv.ID, certSerial, contracts.AgentHeartbeatRequest{
				ServerID:      srv.ID,
				AgentVersion:  "0.1.0",
				UptimeSeconds: int64(idx + 1),
			})
			if err != nil {
				t.Errorf("concurrent RecordHeartbeat %d: %v", idx, err)
			}
			if _, err := svc.GetServer(context.Background(), orgID, srv.ID); err != nil {
				t.Errorf("concurrent GetServer %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestService_ConcurrentEnrollmentSingleUse(t *testing.T) {
	ca, err := NewInternalCA("", 0)
	if err != nil {
		t.Fatalf("NewInternalCA: %v", err)
	}
	knownLine, fp := testFingerprintForKeyMaterial("host-key-concurrent-enroll")
	transport := &mockBootstrapTransport{
		verifyLine: knownLine,
		inspectReport: contracts.HostPreflightReport{
			OSDistro:  "ubuntu",
			OSVersion: "24.04",
			Arch:      "amd64",
		},
	}
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()
	svc, err := NewService(ServiceConfig{
		Store:      store,
		CA:         ca,
		Transport:  transport,
		AuditStore: auditStore,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	orgID := "22222222-2222-4222-8222-222222222222"
	actor := testActor(orgID, contracts.RoleOwner)
	privPEM, pubPEM := generateTestECKeyPairPEM(t)
	creds := BootstrapCredential{Type: BootstrapCredEphemeralSSHKey, SSHUser: "ubuntu", PrivateKeyPEM: privPEM}

	srv, err := svc.RegisterServer(context.Background(), orgID, "", "concurrent-enroll", "203.0.113.20", 22, "ubuntu", fp, actor)
	if err != nil {
		t.Fatalf("RegisterServer: %v", err)
	}
	planRec, err := svc.RunPreflight(context.Background(), orgID, srv.ID, creds, actor)
	if err != nil {
		t.Fatalf("RunPreflight: %v", err)
	}
	_, _, token, err := svc.ApproveAndBootstrap(context.Background(), orgID, srv.ID, planRec.ID, "conf-concurrent", true, creds, actor)
	if err != nil {
		t.Fatalf("ApproveAndBootstrap: %v", err)
	}

	const workers = 5
	start := make(chan struct{})
	type enrollAttempt struct {
		resp contracts.AgentEnrollResponse
		err  error
	}
	results := make([]enrollAttempt, workers)

	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			resp, err := svc.EnrollAgent(context.Background(), srv.ID, token, pubPEM, "0.1.0")
			results[idx] = enrollAttempt{resp: resp, err: err}
		}(i)
	}
	close(start)
	wg.Wait()

	var successes []contracts.AgentEnrollResponse
	var failures []error
	for _, r := range results {
		if r.err == nil {
			successes = append(successes, r.resp)
			continue
		}
		if !errors.Is(r.err, ErrEnrollmentTokenUsed) && !errors.Is(r.err, ErrInvalidEnrollmentToken) {
			t.Fatalf("unexpected concurrent enrollment error: %v", r.err)
		}
		failures = append(failures, r.err)
	}

	if len(successes) != 1 || len(failures) != workers-1 {
		t.Fatalf("expected 1 success and %d failures, got %d successes and %d failures", workers-1, len(successes), len(failures))
	}

	agent, err := store.GetAgentByServerID(context.Background(), srv.ID)
	if err != nil {
		t.Fatalf("GetAgentByServerID: %v", err)
	}
	if agent.CertPEM != successes[0].CertPEM {
		t.Fatalf("stored agent CertPEM does not match winning enrollment response")
	}

	events, err := auditStore.ListByOrganization(context.Background(), orgID, 50)
	if err != nil {
		t.Fatalf("ListByOrganization: %v", err)
	}
	enrolledEvents := 0
	for _, ev := range events {
		if ev.Action == "agent.enrolled" {
			enrolledEvents++
		}
	}
	if enrolledEvents != 1 {
		t.Fatalf("expected 1 agent.enrolled audit event, got %d", enrolledEvents)
	}
}
