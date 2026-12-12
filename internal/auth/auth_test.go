package auth

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/godeploy/godeploy/internal/secrets"
	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestPasswordHashingAndVerification(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected short password to be rejected")
	}

	hash, err := hashPasswordWithIterations("correct-horse-battery", 10000)
	if err != nil {
		t.Fatalf("hash failed: %v", err)
	}
	ok, err := VerifyPassword("correct-horse-battery", hash)
	if err != nil || !ok {
		t.Fatalf("expected password verification to succeed, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong-password-123", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail verification, ok=%v err=%v", ok, err)
	}
}

func TestMFAEnrollmentConfirm(t *testing.T) {
	store := NewMemoryStore()
	svc := NewService(store, time.Hour)
	keyRing, err := secrets.NewKeyRing(1, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("create keyring failed: %v", err)
	}
	svc.SetKeyRing(keyRing)
	user, err := svc.Register(context.Background(), "enroll@example.com", "Enroll", "very-secure-password")
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	secret, _, err := svc.BeginMFAEnrollment(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("begin enrollment failed: %v", err)
	}
	code, err := TotpCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate enrollment code failed: %v", err)
	}
	if err := svc.ConfirmMFAEnrollment(context.Background(), user.ID, code); err != nil {
		t.Fatalf("confirm enrollment failed: %v", err)
	}
	enabled, err := store.GetUserByID(context.Background(), user.ID)
	if err != nil || enabled.TOTPEnrollmentStatus != "enabled" {
		t.Fatalf("MFA not enabled: user=%+v err=%v", enabled, err)
	}
}

func TestMFALoginChallengeDoesNotIssueSession(t *testing.T) {
	store := NewMemoryStore()
	svc := NewService(store, time.Hour)
	u, err := svc.Register(context.Background(), "mfa@example.com", "MFA User", "very-secure-password")
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate TOTP secret failed: %v", err)
	}
	keyRing, err := secrets.NewKeyRing(1, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("create keyring failed: %v", err)
	}
	envelope, err := keyRing.Encrypt([]byte(secret))
	if err != nil {
		t.Fatalf("encrypt TOTP secret failed: %v", err)
	}
	envelopeJSON, _ := json.Marshal(envelope)
	svc.SetKeyRing(keyRing)
	if err := store.UpdateTOTPEnrollment(context.Background(), u.ID, "enabled", string(envelopeJSON), nil); err != nil {
		t.Fatalf("enable MFA failed: %v", err)
	}

	_, _, _, err = svc.Login(context.Background(), u.Email, "very-secure-password", "127.0.0.1", "test")
	if !errors.Is(err, ErrMFAChallengeRequired) {
		t.Fatalf("expected MFA challenge required, got %v", err)
	}

	u, err = store.GetUserByID(context.Background(), u.ID)
	if err != nil {
		t.Fatalf("get MFA user failed: %v", err)
	}
	challenge, err := svc.BeginMFAChallenge(u, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("begin MFA challenge failed: %v", err)
	}
	code, err := TotpCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate TOTP code failed: %v", err)
	}
	_, _, rawToken, err := svc.CompleteMFAChallenge(context.Background(), challenge, code)
	if err != nil || rawToken == "" {
		t.Fatalf("complete MFA challenge failed: token=%q err=%v", rawToken, err)
	}

	_, _, _, err = svc.CompleteMFAChallenge(context.Background(), challenge, code)
	if !errors.Is(err, ErrMFAChallengeInvalid) {
		t.Fatalf("expected consumed challenge to fail, got %v", err)
	}
}

func TestSessionLifecycleAndRevocation(t *testing.T) {
	store := NewMemoryStore()
	svc := NewService(store, time.Hour)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	u, err := svc.Register(context.Background(), "Alice@Example.com", "Alice", "very-secure-password")
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	if u.Email != "alice@example.com" {
		t.Fatalf("expected normalized email, got %q", u.Email)
	}

	_, sess1, tok1, err := svc.Login(context.Background(), "alice@example.com", "very-secure-password", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	_, sess2, tok2, err := svc.Login(context.Background(), "alice@example.com", "very-secure-password", "127.0.0.2", "test")
	if err != nil {
		t.Fatalf("second login failed: %v", err)
	}

	if _, _, err := svc.Authenticate(context.Background(), tok1); err != nil {
		t.Fatalf("expected tok1 to authenticate: %v", err)
	}

	if err := svc.RevokeSession(context.Background(), u.ID, sess1.ID); err != nil {
		t.Fatalf("revoke session 1 failed: %v", err)
	}
	if _, _, err := svc.Authenticate(context.Background(), tok1); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected revoked tok1 to fail auth, got %v", err)
	}
	if _, _, err := svc.Authenticate(context.Background(), tok2); err != nil {
		t.Fatalf("expected tok2 to remain active: %v", err)
	}

	if err := svc.RevokeAllSessions(context.Background(), u.ID); err != nil {
		t.Fatalf("revoke all failed: %v", err)
	}
	if _, _, err := svc.Authenticate(context.Background(), tok2); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected tok2 to fail after revoke-all, got %v", err)
	}

	// Expiry check
	_, _, tok3, err := svc.Login(context.Background(), "alice@example.com", "very-secure-password", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("third login failed: %v", err)
	}
	_ = sess2
	now = now.Add(2 * time.Hour)
	if _, _, err := svc.Authenticate(context.Background(), tok3); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected expired tok3 to fail auth, got %v", err)
	}
}

func TestRBACMatrixAndResourceBoundaries(t *testing.T) {
	baseActor := func(role contracts.Role) Actor {
		return Actor{
			UserID:           "usr-1",
			SessionID:        "sess-1",
			OrganizationID:   "org-1",
			Role:             role,
			AssignedProjects: map[string]bool{"prj-assigned": true},
		}
	}

	cases := []struct {
		name    string
		actor   Actor
		perm    Permission
		scope   Scope
		allowed bool
	}{
		{"owner org manage", baseActor(contracts.RoleOwner), PermOrgManage, Scope{OrganizationID: "org-1"}, true},
		{"admin org manage denied", baseActor(contracts.RoleAdmin), PermOrgManage, Scope{OrganizationID: "org-1"}, false},
		{"admin assign admin ok", baseActor(contracts.RoleAdmin), PermOrgMemberInvite, Scope{OrganizationID: "org-1", TargetRole: contracts.RoleAdmin}, true},
		{"admin assign owner denied", baseActor(contracts.RoleAdmin), PermOrgMemberInvite, Scope{OrganizationID: "org-1", TargetRole: contracts.RoleOwner}, false},
		{"admin provider manage ok", baseActor(contracts.RoleAdmin), PermProviderManage, Scope{OrganizationID: "org-1"}, true},
		{"operator provider manage denied", baseActor(contracts.RoleOperator), PermProviderManage, Scope{OrganizationID: "org-1"}, false},
		{"readonly provider view ok", baseActor(contracts.RoleReadOnly), PermProviderView, Scope{OrganizationID: "org-1"}, true},
		{"operator ssh/firewall ok", baseActor(contracts.RoleOperator), PermServerSSHFirewall, Scope{OrganizationID: "org-1"}, true},
		{"operator reveal secret denied", baseActor(contracts.RoleOperator), PermSecretReveal, Scope{OrganizationID: "org-1"}, false},
		{"developer deploy assigned ok", baseActor(contracts.RoleDeveloper), PermAppDeploy, Scope{OrganizationID: "org-1", ProjectID: "prj-assigned"}, true},
		{"developer deploy unassigned denied", baseActor(contracts.RoleDeveloper), PermAppDeploy, Scope{OrganizationID: "org-1", ProjectID: "prj-other"}, false},
		{"developer ssh/firewall denied", baseActor(contracts.RoleDeveloper), PermServerSSHFirewall, Scope{OrganizationID: "org-1"}, false},
		{"readonly view audit ok", baseActor(contracts.RoleReadOnly), PermAuditView, Scope{OrganizationID: "org-1"}, true},
		{"readonly deploy denied", baseActor(contracts.RoleReadOnly), PermAppDeploy, Scope{OrganizationID: "org-1", ProjectID: "prj-assigned"}, false},
		{"cross-org owner denied", baseActor(contracts.RoleOwner), PermAuditView, Scope{OrganizationID: "org-2"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Authorize(tc.actor, tc.perm, tc.scope)
			if tc.allowed && err != nil {
				t.Fatalf("expected allowed, got %v", err)
			}
			if !tc.allowed && err == nil {
				t.Fatalf("expected forbidden, got nil")
			}
		})
	}
}

func TestAuthorizeOperationMapping(t *testing.T) {
	dev := Actor{
		UserID:           "usr-dev",
		SessionID:        "sess-dev",
		OrganizationID:   "org-1",
		Role:             contracts.RoleDeveloper,
		AssignedProjects: map[string]bool{"prj-1": true},
	}
	if err := AuthorizeOperation(dev, contracts.OpApplicationDeploy, Scope{OrganizationID: "org-1", ProjectID: "prj-1"}); err != nil {
		t.Fatalf("expected developer to deploy assigned project, got %v", err)
	}
	if err := AuthorizeOperation(dev, contracts.OpFirewallApply, Scope{OrganizationID: "org-1"}); err == nil {
		t.Fatal("expected developer to be denied firewall.apply")
	}
	if err := AuthorizeOperation(dev, contracts.OpServerSSHPolicy, Scope{OrganizationID: "org-1"}); err == nil {
		t.Fatal("expected developer to be denied server.ssh_policy")
	}
	if err := AuthorizeOperation(dev, contracts.OpNginxInstall, Scope{OrganizationID: "org-1"}); err == nil {
		t.Fatal("expected developer to be denied nginx.install")
	}
	if err := AuthorizeOperation(dev, contracts.OpCertificateRenewTest, Scope{OrganizationID: "org-1", ProjectID: "prj-1"}); err != nil {
		t.Fatalf("expected developer to run certificate.renew_test on assigned project, got %v", err)
	}
	if err := AuthorizeOperation(dev, contracts.OperationType("shell.exec"), Scope{OrganizationID: "org-1"}); err == nil {
		t.Fatal("expected unallowlisted operation to be denied")
	}
}

func TestRateLimiter(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(2, time.Minute)
	rl.now = func() time.Time { return now }

	if ok, _ := rl.Allow("login:1.2.3.4"); !ok {
		t.Fatal("1st request should pass")
	}
	if ok, _ := rl.Allow("login:1.2.3.4"); !ok {
		t.Fatal("2nd request should pass")
	}
	if ok, retry := rl.Allow("login:1.2.3.4"); ok || retry <= 0 {
		t.Fatalf("3rd request should be rate limited, ok=%v retry=%v", ok, retry)
	}

	now = now.Add(time.Minute)
	if ok, _ := rl.Allow("login:1.2.3.4"); !ok {
		t.Fatal("request after window reset should pass")
	}
}
