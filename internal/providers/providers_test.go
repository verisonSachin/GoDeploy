package providers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/godeploy/godeploy/internal/secrets"
)

func testService(t *testing.T) *Service {
	t.Helper()
	ring, err := secrets.NewKeyRing(1, strings.Repeat("a1", 32))
	if err != nil {
		t.Fatalf("create key ring: %v", err)
	}
	svc, err := NewService(ServiceConfig{Store: NewMemoryStore(), KeyRing: ring})
	if err != nil {
		t.Fatalf("create provider service: %v", err)
	}
	return svc
}

func TestConnectEncryptsCredentialsAndWebhookValidation(t *testing.T) {
	svc := testService(t)
	conn, err := svc.Connect(context.Background(), "org-1", "octocat", "ghp_secret", "webhook-secret", "octocat", "ghcr-secret")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if conn.GitHubToken.Ciphertext == "" || conn.WebhookSecret.Ciphertext == "" || conn.GHCRToken.Ciphertext == "" {
		t.Fatal("provider credentials must be encrypted")
	}
	if conn.GitHubToken.Ciphertext == "ghp_secret" {
		t.Fatal("GitHub token was stored in plaintext")
	}

	payload := []byte(`{"action":"pushed"}`)
	mac := hmac.New(sha256.New, []byte("webhook-secret"))
	_, _ = mac.Write(payload)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if err := svc.ValidateWebhook(context.Background(), "org-1", conn.ID, payload, signature); err != nil {
		t.Fatalf("valid webhook rejected: %v", err)
	}
	if err := svc.ValidateWebhook(context.Background(), "org-1", conn.ID, payload, "sha256=bad"); err == nil {
		t.Fatal("invalid webhook signature accepted")
	}
}

func TestRepositoryReleaseAndRevoke(t *testing.T) {
	svc := testService(t)
	conn, err := svc.Connect(context.Background(), "org-1", "octocat", "ghp_secret", "webhook-secret", "", "")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	repo, err := svc.RegisterRepository(context.Background(), "org-1", conn.ID, "octocat", "godeploy", "main")
	if err != nil {
		t.Fatalf("register repository: %v", err)
	}
	release, err := svc.RecordRelease(context.Background(), "org-1", repo.ID, "", strings.Repeat("a", 40), "ghcr.io/octocat/godeploy:abc", "sha256:123")
	if err != nil {
		t.Fatalf("record release: %v", err)
	}
	if release.CommitSHA != strings.Repeat("a", 40) || release.ImageDigest != "sha256:123" {
		t.Fatalf("unexpected release: %+v", release)
	}
	releases, err := svc.ListReleases(context.Background(), "org-1")
	if err != nil || len(releases) != 1 {
		t.Fatalf("expected one release, got len=%d err=%v", len(releases), err)
	}
	if err := svc.Revoke(context.Background(), "org-1", conn.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	payload := []byte(`{"action":"pushed"}`)
	if err := svc.ValidateWebhook(context.Background(), "org-1", conn.ID, payload, "sha256=00"); err == nil {
		t.Fatal("revoked connection accepted webhook")
	}
}
