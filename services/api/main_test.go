package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/config"
	"github.com/godeploy/godeploy/internal/logging"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/organizations"
	"github.com/godeploy/godeploy/internal/projects"
	"github.com/godeploy/godeploy/internal/provisioning"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

func doReq(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, reader)
	req.RemoteAddr = "127.0.0.1:43210"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAPIRouterHealthAndWeb(t *testing.T) {
	cfg := config.ControlPlaneConfig{
		Env:             "test",
		HTTPAddr:        ":0",
		LogLevel:        "info",
		LogFormat:       "json",
		ShutdownTimeout: 5 * time.Second,
	}
	logger, _ := logging.New("error", "json", io.Discard)
	router, err := buildRouter(cfg, logger, newDefaultDependencies())
	if err != nil {
		t.Fatalf("failed to build router: %v", err)
	}

	for _, path := range []string{"/healthz", "/readyz", "/", "/login"} {
		rec := doReq(t, router, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", path, rec.Code)
		}
	}
}

func TestPhase8ApplicationConfigurationAndMaskedEnvironments(t *testing.T) {
	cfg := config.ControlPlaneConfig{
		Env: "test", HTTPAddr: ":0", LogLevel: "error", LogFormat: "json", ShutdownTimeout: 5 * time.Second,
	}
	logger, _ := logging.New("error", "json", io.Discard)
	router, err := buildRouter(cfg, logger, newDefaultDependencies())
	if err != nil {
		t.Fatalf("build router: %v", err)
	}

	rec := doReq(t, router, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"email": "phase8-owner@example.test", "display_name": "Phase 8 Owner",
		"password": "phase8-secure-password", "org_slug": "phase8-org", "org_name": "Phase 8",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register owner: %d %s", rec.Code, rec.Body.String())
	}
	var registered struct {
		Token        string `json:"token"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&registered); err != nil {
		t.Fatal(err)
	}
	orgID := registered.Organization.ID
	token := registered.Token

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/projects", token, map[string]any{
		"slug": "web", "name": "Web",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create project: %d %s", rec.Code, rec.Body.String())
	}
	var projectResult struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&projectResult); err != nil {
		t.Fatal(err)
	}
	projectID := projectResult.Project.ID

	fingerprint := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers", token, map[string]any{
		"name": "test-server", "host": "203.0.113.10", "ssh_port": 22, "ssh_user": "root",
		"project_id": projectID, "host_key_fingerprint": fingerprint,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register server: %d %s", rec.Code, rec.Body.String())
	}
	var serverResult struct {
		Server struct {
			ID string `json:"id"`
		} `json:"server"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&serverResult); err != nil {
		t.Fatal(err)
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/projects/"+projectID+"/applications", token, map[string]any{
		"server_id": serverResult.Server.ID, "slug": "web-api", "name": "Web API",
		"repository_url": "https://github.com/acme/web-api.git", "branch": "main",
		"image_ref":  "ghcr.io/acme/web-api:v1",
		"build_mode": "managed", "container_port": 8080, "health_check_path": "/healthz",
		"restart_policy": "unless-stopped", "storage_paths": []string{"/var/lib/web-api"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create application: %d %s", rec.Code, rec.Body.String())
	}
	var appResult struct {
		Application struct {
			ID string `json:"id"`
		} `json:"application"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&appResult); err != nil {
		t.Fatal(err)
	}
	appID := appResult.Application.ID

	envPath := "/api/v1/orgs/" + orgID + "/applications/" + appID + "/environments/production"
	rec = doReq(t, router, http.MethodPut, envPath, token, map[string]any{
		"variables": map[string]string{"LOG_LEVEL": "info"},
		"secrets":   map[string]string{"DATABASE_PASSWORD": "never-return-this-secret"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save production environment: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "never-return-this-secret") {
		t.Fatal("environment write response exposed plaintext secret")
	}
	rec = doReq(t, router, http.MethodGet, envPath, token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get production environment: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "never-return-this-secret") {
		t.Fatal("environment read response exposed plaintext secret")
	}
	if !strings.Contains(rec.Body.String(), `"secret":true`) || !strings.Contains(rec.Body.String(), `"LOG_LEVEL"`) {
		t.Fatalf("environment response did not contain masked variable metadata: %s", rec.Body.String())
	}
	deployPath := "/api/v1/orgs/" + orgID + "/applications/" + appID + "/deployments"
	rec = doReq(t, router, http.MethodPost, deployPath, token, map[string]any{"environment": "production"})
	if rec.Code != http.StatusUnprocessableEntity || strings.Contains(rec.Body.String(), "never-return-this-secret") {
		t.Fatalf("deployment with stored secrets should be blocked without exposing them: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, router, http.MethodPut, envPath, token, map[string]any{
		"variables": map[string]string{"LOG_LEVEL": "info"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("replace environment without secrets: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, router, http.MethodPost, deployPath, token, map[string]any{"environment": "production"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("queue deployment: %d %s", rec.Code, rec.Body.String())
	}
	var deploymentResult struct {
		Deployment struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"deployment"`
		Operation struct {
			ID string `json:"id"`
		} `json:"operation"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&deploymentResult); err != nil {
		t.Fatal(err)
	}
	if deploymentResult.Deployment.ID == "" || deploymentResult.Operation.ID == "" || deploymentResult.Deployment.State != "Preparing" {
		t.Fatalf("unexpected queued deployment response: %+v", deploymentResult)
	}
	rec = doReq(t, router, http.MethodPost, deployPath, token, map[string]any{"environment": "production"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("concurrent deployment should be rejected, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, router, http.MethodGet, deployPath, token, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), deploymentResult.Deployment.ID) {
		t.Fatalf("deployment history response: %d %s", rec.Code, rec.Body.String())
	}
}

func TestPhase2AuthTenantRBACAndAuditFlow(t *testing.T) {
	cfg := config.ControlPlaneConfig{
		Env:             "test",
		HTTPAddr:        ":0",
		LogLevel:        "error",
		LogFormat:       "json",
		ShutdownTimeout: 5 * time.Second,
	}
	logger, _ := logging.New("error", "json", io.Discard)
	router, err := buildRouter(cfg, logger, newDefaultDependencies())
	if err != nil {
		t.Fatalf("failed to build router: %v", err)
	}

	// 1. Register Owner A (creates Org A)
	rec := doReq(t, router, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"email":        "owner@acme.test",
		"display_name": "Owner",
		"password":     "owner-secure-pass-1",
		"org_slug":     "acme-org",
		"org_name":     "Acme Org",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register owner failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var regOwner struct {
		Token        string `json:"token"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&regOwner)
	ownerTok := regOwner.Token
	orgA := regOwner.Organization.ID

	// 2. Owner A creates two projects: P1 and P2
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgA+"/projects", ownerTok, map[string]any{
		"slug": "proj-one",
		"name": "Project One",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create P1 failed: %d %s", rec.Code, rec.Body.String())
	}
	var p1Resp struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&p1Resp)
	p1ID := p1Resp.Project.ID

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgA+"/projects", ownerTok, map[string]any{
		"slug": "proj-two",
		"name": "Project Two",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create P2 failed: %d %s", rec.Code, rec.Body.String())
	}
	var p2Resp struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&p2Resp)
	p2ID := p2Resp.Project.ID

	// 3. Owner A invites Developer B
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgA+"/invitations", ownerTok, map[string]any{
		"email": "dev@acme.test",
		"role":  "Developer",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("invite failed: %d %s", rec.Code, rec.Body.String())
	}
	var invResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&invResp)

	// 4. Register Developer B (creates their own separate Org B) and accept invite to Org A
	rec = doReq(t, router, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"email":        "dev@acme.test",
		"display_name": "Dev",
		"password":     "dev-secure-pass-1",
		"org_slug":     "dev-personal",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register dev failed: %d %s", rec.Code, rec.Body.String())
	}
	var regDev struct {
		Token string `json:"token"`
		User  struct {
			ID string `json:"id"`
		} `json:"user"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&regDev)
	devTok := regDev.Token
	devID := regDev.User.ID
	orgB := regDev.Organization.ID

	rec = doReq(t, router, http.MethodPost, "/api/v1/invitations/accept", devTok, map[string]any{
		"token": invResp.Token,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("accept invite failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Assign Developer B only to P1
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgA+"/projects/"+p1ID+"/assignments", ownerTok, map[string]any{
		"user_id": devID,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("assign dev failed: %d %s", rec.Code, rec.Body.String())
	}

	// Developer B sees only P1
	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgA+"/projects", devTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("dev list projects failed: %d", rec.Code)
	}
	var listResp struct {
		Projects []struct {
			ID string `json:"id"`
		} `json:"projects"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&listResp)
	if len(listResp.Projects) != 1 || listResp.Projects[0].ID != p1ID {
		t.Fatalf("expected developer to see only assigned project %s, got %+v", p1ID, listResp.Projects)
	}

	// Generic operation creation cannot bypass deployment records and scoped environment handling.
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgA+"/operations", devTok, map[string]any{
		"type":       "application.deploy",
		"project_id": p1ID,
		"server_id":  "srv-1",
		"payload": map[string]any{
			"application_id":    "app-1",
			"image_ref":         "ghcr.io/acme/app:abc",
			"container_port":    8080,
			"bind_loopback":     true,
			"health_check_path": "/healthz",
		},
		"params": map[string]any{
			"image":     "ghcr.io/acme/app:abc",
			"api_token": "ghp_super_secret",
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected generic deployment to be rejected, got %d %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("ghp_super_secret")) {
		t.Fatal("secret leaked in operation creation response")
	}

	// Developer B denied on unassigned P2 and denied on firewall.apply
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgA+"/operations", devTok, map[string]any{
		"type":       "application.deploy",
		"project_id": p2ID,
		"server_id":  "srv-1",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unassigned P2 deploy, got %d", rec.Code)
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgA+"/operations", devTok, map[string]any{
		"type":      "firewall.apply",
		"server_id": "srv-1",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for dev firewall.apply, got %d", rec.Code)
	}

	// 6. Cross-workspace boundary: Owner A cannot read Org B audit log
	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgB+"/audit", ownerTok, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 across workspace boundary, got %d", rec.Code)
	}

	// Owner A audit log contains redacted operation events
	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgA+"/audit", ownerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on owner audit log, got %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("ghp_super_secret")) {
		t.Fatal("secret leaked in audit log output")
	}

	// 7. Logout revokes session token
	rec = doReq(t, router, http.MethodPost, "/api/v1/auth/logout", devTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", rec.Code)
	}
	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs", devTok, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec.Code)
	}
}

func TestAuthRateLimiting(t *testing.T) {
	cfg := config.ControlPlaneConfig{
		Env:             "test",
		HTTPAddr:        ":0",
		LogLevel:        "error",
		LogFormat:       "json",
		ShutdownTimeout: 5 * time.Second,
	}
	logger, _ := logging.New("error", "json", io.Discard)
	router, err := buildRouter(cfg, logger, newDefaultDependencies())
	if err != nil {
		t.Fatalf("failed to build router: %v", err)
	}

	var got429 bool
	for i := 0; i < 20; i++ {
		rec := doReq(t, router, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
			"email":    "nobody@example.com",
			"password": "wrong-password-123",
		})
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			if rec.Header().Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429 response")
			}
			break
		}
	}
	if !got429 {
		t.Fatal("expected rate limiter to return 429 after repeated login attempts")
	}
}

type testDispatcher struct {
	fn func(ctx context.Context, env contracts.OperationEnvelope, emitLog func(stream, line string), emitProgress func(step, msg string, pct int)) (contracts.OperationResult, error)
}

func (d *testDispatcher) Dispatch(
	ctx context.Context,
	env contracts.OperationEnvelope,
	emitLog func(stream, line string),
	emitProgress func(step, msg string, pct int),
) (contracts.OperationResult, error) {
	return d.fn(ctx, env, emitLog, emitProgress)
}

func TestPhase3OperationsLifecycleValidationLogsAndRBAC(t *testing.T) {
	cfg := config.ControlPlaneConfig{
		Env:             "test",
		HTTPAddr:        ":0",
		LogLevel:        "error",
		LogFormat:       "json",
		ShutdownTimeout: 5 * time.Second,
	}
	logger, _ := logging.New("error", "json", io.Discard)

	auditStore := audit.NewMemoryStore()
	opStore := operations.NewMemoryStore()
	disp := &testDispatcher{
		fn: func(_ context.Context, env contracts.OperationEnvelope, emitLog func(string, string), emitProgress func(string, string, int)) (contracts.OperationResult, error) {
			emitProgress("checking", "running os and docker checks", 50)
			emitLog(operations.StreamStdout, "checking docker status")
			emitLog(operations.StreamStderr, "Authorization: Bearer super-secret-bearer-token-123")
			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateSucceeded,
				ExitCode:       0,
				Summary:        "all checks passed",
			}, nil
		},
	}
	opsEngine := operations.NewEngine(operations.EngineConfig{
		Store:            opStore,
		Dispatcher:       disp,
		AuditStore:       auditStore,
		PayloadValidator: contracts.ValidatePayload,
	})

	deps := appDependencies{
		authSvc:    auth.NewService(auth.NewMemoryStore(), 24*time.Hour),
		orgSvc:     organizations.NewService(organizations.NewMemoryStore()),
		projectSvc: projects.NewService(projects.NewMemoryStore()),
		auditStore: auditStore,
		opsEngine:  opsEngine,
	}
	router, err := buildRouter(cfg, logger, deps)
	if err != nil {
		t.Fatalf("failed to build router: %v", err)
	}

	// Register Owner
	rec := doReq(t, router, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"email":        "ops-owner@acme.test",
		"display_name": "Ops Owner",
		"password":     "owner-secure-pass-1",
		"org_slug":     "ops-org",
		"org_name":     "Ops Org",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register owner failed: %d %s", rec.Code, rec.Body.String())
	}
	var regOwner struct {
		Token        string `json:"token"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&regOwner)
	ownerTok := regOwner.Token
	orgID := regOwner.Organization.ID

	// Invite and register Read-only member
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/invitations", ownerTok, map[string]any{
		"email": "viewer@acme.test",
		"role":  "Read-only",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("invite viewer failed: %d %s", rec.Code, rec.Body.String())
	}
	var invResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&invResp)

	rec = doReq(t, router, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"email":        "viewer@acme.test",
		"display_name": "Viewer",
		"password":     "viewer-secure-pass-1",
		"org_slug":     "viewer-personal",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register viewer failed: %d %s", rec.Code, rec.Body.String())
	}
	var regViewer struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&regViewer)
	viewerTok := regViewer.Token

	rec = doReq(t, router, http.MethodPost, "/api/v1/invitations/accept", viewerTok, map[string]any{
		"token": invResp.Token,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("accept viewer invite failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. Enqueue valid typed operation (server.inspect)
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/operations", ownerTok, map[string]any{
		"type":            "server.inspect",
		"server_id":       "srv-1",
		"idempotency_key": "idem-inspect-1",
		"payload": map[string]any{
			"checks": []string{"os", "docker"},
		},
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid server.inspect, got %d %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		OperationID  string `json:"operation_id"`
		State        string `json:"state"`
		Deduplicated bool   `json:"deduplicated"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&createResp)
	if createResp.OperationID == "" || createResp.State != string(contracts.JobStateQueued) || createResp.Deduplicated {
		t.Fatalf("unexpected create response: %+v", createResp)
	}

	// 2. Duplicate idempotency_key returns deduplicated: true without creating a second job
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/operations", ownerTok, map[string]any{
		"type":            "server.inspect",
		"server_id":       "srv-1",
		"idempotency_key": "idem-inspect-1",
		"payload": map[string]any{
			"checks": []string{"os", "docker"},
		},
	})
	if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
		t.Fatalf("expected 200 or 202 for duplicate idempotency_key, got %d %s", rec.Code, rec.Body.String())
	}
	var dupResp struct {
		OperationID  string `json:"operation_id"`
		Deduplicated bool   `json:"deduplicated"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&dupResp)
	if !dupResp.Deduplicated || dupResp.OperationID != createResp.OperationID {
		t.Fatalf("expected deduplicated=true with same operation_id %q, got %+v", createResp.OperationID, dupResp)
	}

	// List operations should contain only 1 operation
	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgID+"/operations", ownerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list operations failed: %d %s", rec.Code, rec.Body.String())
	}
	var listOps struct {
		Operations []operations.Operation `json:"operations"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&listOps)
	if len(listOps.Operations) != 1 {
		t.Fatalf("expected 1 operation after dedup, got %d", len(listOps.Operations))
	}

	// 3. Invalid payloads rejected with 400 Bad Request
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/operations", ownerTok, map[string]any{
		"type":      "firewall.apply",
		"server_id": "srv-1",
		"payload": map[string]any{
			"rules": []map[string]any{
				{"direction": "in", "action": "allow", "protocol": "tcp", "port": 80},
			},
			"preserve_ssh_port": 0,
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for firewall.apply without ssh preservation, got %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/operations", ownerTok, map[string]any{
		"type":      "server.inspect",
		"server_id": "srv-1",
		"payload": map[string]any{
			"unknown_field": true,
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field in payload, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Execute queued job and verify status, progress events, and redacted logs retrieval
	ran, err := opsEngine.RunNext(context.Background(), "api-test-worker")
	if err != nil || !ran {
		t.Fatalf("expected RunNext to execute operation, ran=%v err=%v", ran, err)
	}

	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgID+"/operations/"+createResp.OperationID, viewerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting operation as viewer, got %d %s", rec.Code, rec.Body.String())
	}
	var getResp struct {
		State         string                     `json:"state"`
		ExitCode      int                        `json:"exit_code"`
		ResultSummary map[string]any             `json:"result_summary"`
		Events        []operations.ProgressEvent `json:"events"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&getResp)
	if getResp.State != string(contracts.JobStateSucceeded) || getResp.ExitCode != 0 {
		t.Fatalf("expected Succeeded exit 0, got %+v", getResp)
	}
	if len(getResp.Events) < 3 {
		t.Fatalf("expected at least 3 progress events (queued, running, checking, succeeded), got %d", len(getResp.Events))
	}

	// Logs retrieval and ?after_seq=1 filtering + secret redaction
	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgID+"/operations/"+createResp.OperationID+"/logs", viewerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting logs, got %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret-bearer-token-123") {
		t.Fatal("secret leaked in operation logs endpoint")
	}
	var logsResp struct {
		Logs []operations.LogEntry `json:"logs"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&logsResp)
	if len(logsResp.Logs) < 2 {
		t.Fatalf("expected at least 2 log entries, got %d", len(logsResp.Logs))
	}

	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgID+"/operations/"+createResp.OperationID+"/logs?after_seq=1", viewerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting logs after_seq=1, got %d %s", rec.Code, rec.Body.String())
	}
	var filteredLogs struct {
		Logs []operations.LogEntry `json:"logs"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&filteredLogs)
	if len(filteredLogs.Logs) != len(logsResp.Logs)-1 {
		t.Fatalf("expected %d logs after seq 1, got %d", len(logsResp.Logs)-1, len(filteredLogs.Logs))
	}

	// 5. Enqueue another queued job and verify Read-only denied cancel (403) while Owner can cancel
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/operations", ownerTok, map[string]any{
		"type":      "server.inspect",
		"server_id": "srv-2",
		"params": map[string]any{
			"checks": []string{"os"},
		},
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for queued job via params synthesis, got %d %s", rec.Code, rec.Body.String())
	}
	var queuedResp struct {
		OperationID string `json:"operation_id"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&queuedResp)

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/operations/"+queuedResp.OperationID+"/cancel", viewerTok, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Read-only user attempts to cancel, got %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/operations/"+queuedResp.OperationID+"/cancel", ownerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when Owner cancels queued operation, got %d %s", rec.Code, rec.Body.String())
	}
	var cancelResp struct {
		State string `json:"state"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&cancelResp)
	if cancelResp.State != string(contracts.JobStateCancelled) {
		t.Fatalf("expected Cancelled state, got %q", cancelResp.State)
	}

	// 6. Denied operation creation with payload records redacted payload in audit log without leaking secrets
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/operations", viewerTok, map[string]any{
		"type":      "application.deploy",
		"server_id": "srv-2",
		"payload": map[string]any{
			"application_id": "app-denied",
			"image_ref":      "ghcr.io/acme/app:v2",
			"env": map[string]string{
				"API_TOKEN": "ghp_denied_secret_123456",
			},
		},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Read-only user attempts to create operation, got %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgID+"/audit", ownerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing audit events, got %d %s", rec.Code, rec.Body.String())
	}
	auditBody := rec.Body.String()
	if strings.Contains(auditBody, "ghp_denied_secret_123456") {
		t.Fatal("secret leaked in denied operation audit event")
	}
	if !strings.Contains(auditBody, "app-denied") {
		t.Fatal("expected redacted payload fields (application_id) to be captured in denied operation audit event")
	}
}

type fakeBootstrapTransport struct {
	knownHostsLine string
	installCount   int
}

func (f *fakeBootstrapTransport) VerifyHostKey(_ context.Context, host string, _ int, _ string) (string, error) {
	if f.knownHostsLine != "" {
		return f.knownHostsLine, nil
	}
	return host + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHostKey", nil
}

func (f *fakeBootstrapTransport) InspectHost(_ context.Context, _ string, port int, _ string, creds servers.BootstrapCredential) (contracts.HostPreflightReport, error) {
	return contracts.HostPreflightReport{
		OSDistro:         "ubuntu",
		OSVersion:        "24.04",
		Arch:             "amd64",
		Kernel:           "6.8.0-generic",
		CPUCores:         4,
		MemoryBytes:      8 * 1024 * 1024 * 1024,
		DiskTotalBytes:   80 * 1024 * 1024 * 1024,
		DiskFreeBytes:    60 * 1024 * 1024 * 1024,
		DockerInstalled:  false,
		UFWInstalled:     true,
		NginxInstalled:   false,
		CertbotInstalled: false,
		ActiveSSHPort:    port,
		ActiveSSHUser:    creds.SSHUser,
	}, nil
}

func (f *fakeBootstrapTransport) InstallAgent(_ context.Context, _ string, _ int, _ string, _ servers.BootstrapCredential, cfg servers.AgentInstallConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	f.installCount++
	return nil
}

func (f *fakeBootstrapTransport) RevokeBootstrapAccess(_ context.Context, _ string, _ int, _ string, _ servers.BootstrapCredential) (bool, string, error) {
	return true, "ephemeral bootstrap key removed", nil
}

func doHTTPJSON(t *testing.T, client *http.Client, method, url, bearerToken string, headers map[string]string, body any) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, respBody
}

func generateTestECDSAKeyPairPEM(t *testing.T) (privPEM, pubPEM string) {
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

func TestPhase4ServerBootstrapAgentEnrollmentMTLSAndSignedOperations(t *testing.T) {
	cfg := config.ControlPlaneConfig{
		Env:             "test",
		HTTPAddr:        ":0",
		LogLevel:        "error",
		LogFormat:       "json",
		ShutdownTimeout: 5 * time.Second,
	}
	logger, _ := logging.New("error", "json", io.Discard)

	auditStore := audit.NewMemoryStore()
	opsEngine := operations.NewEngine(operations.EngineConfig{
		Store:            operations.NewMemoryStore(),
		AuditStore:       auditStore,
		PayloadValidator: contracts.ValidatePayload,
	})
	ca, err := servers.NewInternalCA("", 0)
	if err != nil {
		t.Fatalf("NewInternalCA failed: %v", err)
	}
	transport := &fakeBootstrapTransport{}
	serverSvc, err := servers.NewService(servers.ServiceConfig{
		Store:      servers.NewMemoryStore(),
		CA:         ca,
		Transport:  transport,
		AuditStore: auditStore,
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	router, err := buildRouter(cfg, logger, appDependencies{
		authSvc:            auth.NewService(auth.NewMemoryStore(), 24*time.Hour),
		orgSvc:             organizations.NewService(organizations.NewMemoryStore()),
		projectSvc:         projects.NewService(projects.NewMemoryStore()),
		auditStore:         auditStore,
		opsEngine:          opsEngine,
		serverSvc:          serverSvc,
		bootstrapTransport: transport,
	})
	if err != nil {
		t.Fatalf("buildRouter failed: %v", err)
	}

	ts := httptest.NewUnstartedServer(router)
	ts.TLS = &tls.Config{
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  ca.CertPool(),
		MinVersion: tls.VersionTLS12,
	}
	ts.StartTLS()
	defer ts.Close()

	baseClient := ts.Client()

	// 1. Register owner + server with SHA256 host-key fingerprint
	resp, body := doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/auth/register", "", nil, map[string]any{
		"email":        "phase4-owner@acme.test",
		"display_name": "Phase4 Owner",
		"password":     "owner-secure-pass-1",
		"org_slug":     "phase4-org",
		"org_name":     "Phase4 Org",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register owner failed: %d %s", resp.StatusCode, string(body))
	}
	var regResp struct {
		Token        string `json:"token"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	_ = json.Unmarshal(body, &regResp)
	ownerTok := regResp.Token
	orgID := regResp.Organization.ID

	sum := sha256.Sum256([]byte("test-ssh-host-key"))
	hostFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers", ownerTok, nil, map[string]any{
		"name":                 "prod-vps-1",
		"host":                 "203.0.113.10",
		"ssh_port":             22,
		"ssh_user":             "ubuntu",
		"host_key_fingerprint": hostFP,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register server failed: %d %s", resp.StatusCode, string(body))
	}
	var srvResp struct {
		Server servers.Server `json:"server"`
	}
	_ = json.Unmarshal(body, &srvResp)
	serverID := srvResp.Server.ID
	if srvResp.Server.State != contracts.ServerStatePending {
		t.Fatalf("expected Pending server state, got %q", srvResp.Server.State)
	}

	// 2. Preflight inspection -> Ubuntu 24.04 amd64 plan (pending_approval)
	bootstrapPrivPEM, _ := generateTestECDSAKeyPairPEM(t)
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+serverID+"/preflight", ownerTok, nil, map[string]any{
		"type":            "ephemeral_ssh_key",
		"ssh_user":        "ubuntu",
		"private_key_pem": bootstrapPrivPEM,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("preflight failed: %d %s", resp.StatusCode, string(body))
	}
	var planRec servers.BootstrapPlanRecord
	_ = json.Unmarshal(body, &planRec)
	if planRec.Status != servers.PlanStatusPendingApproval || !planRec.Plan.Supported {
		t.Fatalf("expected pending_approval supported plan, got status=%q supported=%v", planRec.Status, planRec.Plan.Supported)
	}

	// 3. Bootstrap rejected without approved: true & confirmation_id (400)
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+serverID+"/bootstrap", ownerTok, nil, map[string]any{
		"plan_id":         planRec.ID,
		"confirmation_id": "",
		"approved":        false,
		"type":            "ephemeral_ssh_key",
		"ssh_user":        "ubuntu",
		"private_key_pem": bootstrapPrivPEM,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unapproved bootstrap, got %d %s", resp.StatusCode, string(body))
	}

	// 4. Bootstrap approved -> returns single-use enrollment_token
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+serverID+"/bootstrap", ownerTok, nil, map[string]any{
		"plan_id":         planRec.ID,
		"confirmation_id": "confirm-bootstrap-1",
		"approved":        true,
		"type":            "ephemeral_ssh_key",
		"ssh_user":        "ubuntu",
		"private_key_pem": bootstrapPrivPEM,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approved bootstrap failed: %d %s", resp.StatusCode, string(body))
	}
	var bootResp struct {
		Server          servers.Server              `json:"server"`
		Plan            servers.BootstrapPlanRecord `json:"plan"`
		EnrollmentToken string                      `json:"enrollment_token"`
	}
	_ = json.Unmarshal(body, &bootResp)
	if bootResp.EnrollmentToken == "" || bootResp.Plan.Status != servers.PlanStatusCompleted {
		t.Fatalf("unexpected bootstrap response: %+v", bootResp)
	}

	// Ensure GET /servers/{serverID} never leaks private keys or enrollment tokens
	resp, body = doHTTPJSON(t, baseClient, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+serverID, ownerTok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get server failed: %d %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), bootResp.EnrollmentToken) || strings.Contains(string(body), "PRIVATE KEY") {
		t.Fatal("sensitive secret leaked in server metadata response")
	}

	// 5. Agent generates ECDSA P-256 keypair, calls /agent/v1/enroll, gets mTLS client cert
	agentPrivPEM, agentPubPEM := generateTestECDSAKeyPairPEM(t)
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/agent/v1/enroll", "", nil, contracts.AgentEnrollRequest{
		ServerID:        serverID,
		EnrollmentToken: bootResp.EnrollmentToken,
		PublicKeyPEM:    agentPubPEM,
		AgentVersion:    "0.1.0",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent enroll failed: %d %s", resp.StatusCode, string(body))
	}
	var enrollResp contracts.AgentEnrollResponse
	_ = json.Unmarshal(body, &enrollResp)
	if enrollResp.CertPEM == "" || enrollResp.ControlPlaneSigningPubKeyBase64 == "" {
		t.Fatalf("incomplete enroll response: %+v", enrollResp)
	}

	// 6. Reusing enrollment_token fails
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/agent/v1/enroll", "", nil, contracts.AgentEnrollRequest{
		ServerID:        serverID,
		EnrollmentToken: bootResp.EnrollmentToken,
		PublicKeyPEM:    agentPubPEM,
		AgentVersion:    "0.1.0",
	})
	if resp.StatusCode != http.StatusConflict && resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected enrollment token reuse failure, got %d %s", resp.StatusCode, string(body))
	}

	// 8. Unauthenticated / non-mTLS call to /agent/v1/heartbeat or /agent/v1/operations/poll fails (401)
	resp, _ = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/agent/v1/heartbeat", "", nil, contracts.AgentHeartbeatRequest{
		ServerID: serverID,
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-mTLS heartbeat, got %d", resp.StatusCode)
	}
	resp, _ = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/agent/v1/operations/poll", "", nil, contracts.AgentPollRequest{
		ServerID: serverID,
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-mTLS poll, got %d", resp.StatusCode)
	}

	// Build mTLS client using issued agent certificate
	agentTLSCert, err := tls.X509KeyPair([]byte(enrollResp.CertPEM), []byte(agentPrivPEM))
	if err != nil {
		t.Fatalf("load agent mTLS keypair: %v", err)
	}
	baseTransport := baseClient.Transport.(*http.Transport).Clone()
	baseTransport.TLSClientConfig.Certificates = []tls.Certificate{agentTLSCert}
	mtlsClient := &http.Client{Transport: baseTransport}
	agentHeaders := map[string]string{"X-GoDeploy-Server-ID": serverID}

	// 7. Agent sends mTLS /agent/v1/heartbeat -> server transitions to Ready
	resp, body = doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/heartbeat", "", agentHeaders, contracts.AgentHeartbeatRequest{
		ServerID:       serverID,
		AgentVersion:   "0.1.0",
		OSDistro:       "ubuntu",
		OSVersion:      "24.04",
		Arch:           "amd64",
		CPUCores:       4,
		DockerStatus:   "active",
		FirewallStatus: "active",
		UptimeSeconds:  120,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS heartbeat failed: %d %s", resp.StatusCode, string(body))
	}

	resp, body = doHTTPJSON(t, baseClient, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+serverID, ownerTok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get server after heartbeat failed: %d %s", resp.StatusCode, string(body))
	}
	_ = json.Unmarshal(body, &srvResp)
	if srvResp.Server.State != contracts.ServerStateReady {
		t.Fatalf("expected Ready server state after heartbeat, got %q", srvResp.Server.State)
	}

	// 9. Owner enqueues server.inspect -> agent polls signed op -> verifies Ed25519 signature -> reports result -> Succeeded + redacted logs
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/operations", ownerTok, nil, map[string]any{
		"type":            "server.inspect",
		"server_id":       serverID,
		"idempotency_key": "idem-phase4-inspect-1",
		"payload": map[string]any{
			"checks": []string{"os", "docker"},
		},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("enqueue server.inspect failed: %d %s", resp.StatusCode, string(body))
	}
	var enqResp struct {
		OperationID string `json:"operation_id"`
	}
	_ = json.Unmarshal(body, &enqResp)

	resp, body = doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/operations/poll", "", agentHeaders, contracts.AgentPollRequest{
		ServerID: serverID,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS poll failed: %d %s", resp.StatusCode, string(body))
	}
	var pollResp contracts.AgentPollResponse
	_ = json.Unmarshal(body, &pollResp)
	if pollResp.Operation == nil || pollResp.Operation.Envelope.OperationID != enqResp.OperationID {
		t.Fatalf("expected claimed operation %q, got %+v", enqResp.OperationID, pollResp.Operation)
	}

	pubKeyBytes, err := base64.StdEncoding.DecodeString(enrollResp.ControlPlaneSigningPubKeyBase64)
	if err != nil {
		t.Fatalf("decode signing pub key: %v", err)
	}
	if err := contracts.VerifyOperationEnvelope(*pollResp.Operation, pubKeyBytes, time.Now().UTC()); err != nil {
		t.Fatalf("VerifyOperationEnvelope failed: %v", err)
	}

	// Heartbeat while operation is Running should renew active agent operation leases cleanly
	beforeOp, err := opsEngine.Get(context.Background(), orgID, enqResp.OperationID)
	if err != nil || beforeOp.State != contracts.JobStateRunning || beforeOp.LeaseExpiresAt == nil {
		t.Fatalf("expected Running operation with lease before heartbeat, got state=%q err=%v", beforeOp.State, err)
	}
	time.Sleep(5 * time.Millisecond)
	resp, body = doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/heartbeat", "", agentHeaders, contracts.AgentHeartbeatRequest{
		ServerID:       serverID,
		AgentVersion:   "0.1.0",
		DockerStatus:   "active",
		FirewallStatus: "active",
		UptimeSeconds:  125,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat while operation Running failed: %d %s", resp.StatusCode, string(body))
	}
	afterOp, err := opsEngine.Get(context.Background(), orgID, enqResp.OperationID)
	if err != nil || afterOp.State != contracts.JobStateRunning || afterOp.LeaseExpiresAt == nil {
		t.Fatalf("expected Running operation with renewed lease after heartbeat, got state=%q err=%v", afterOp.State, err)
	}
	if !afterOp.LeaseExpiresAt.After(*beforeOp.LeaseExpiresAt) {
		t.Fatalf("expected LeaseExpiresAt to advance on heartbeat: before=%v after=%v", *beforeOp.LeaseExpiresAt, *afterOp.LeaseExpiresAt)
	}

	resp, body = doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/operations/"+enqResp.OperationID+"/result", "", agentHeaders, contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID:    enqResp.OperationID,
			IdempotencyKey: pollResp.Operation.Envelope.IdempotencyKey,
			State:          contracts.JobStateSucceeded,
			ExitCode:       0,
			Summary:        "inspection complete",
			CompletedAt:    time.Now().UTC(),
		},
		Logs: []contracts.OperationLogChunk{
			{OperationID: enqResp.OperationID, Sequence: 1, Stream: "stdout", Line: "os=ubuntu 24.04", OccurredAt: time.Now().UTC()},
			{OperationID: enqResp.OperationID, Sequence: 2, Stream: "stderr", Line: "Authorization: Bearer secret-agent-leak-token", OccurredAt: time.Now().UTC()},
		},
		Events: []contracts.OperationProgressEvent{
			{OperationID: enqResp.OperationID, Sequence: 1, Step: "inspecting", Message: "checked os and docker", Percent: 80, OccurredAt: time.Now().UTC()},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report agent result failed: %d %s", resp.StatusCode, string(body))
	}

	resp, body = doHTTPJSON(t, baseClient, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/operations/"+enqResp.OperationID, ownerTok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get operation failed: %d %s", resp.StatusCode, string(body))
	}
	var opStatus struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(body, &opStatus)
	if opStatus.State != string(contracts.JobStateSucceeded) {
		t.Fatalf("expected Succeeded state, got %q", opStatus.State)
	}

	resp, body = doHTTPJSON(t, baseClient, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/operations/"+enqResp.OperationID+"/logs", ownerTok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get operation logs failed: %d %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), "secret-agent-leak-token") {
		t.Fatal("secret leaked in operation logs after agent result")
	}

	// 10. Owner revokes agent -> subsequent mTLS heartbeat and poll fail with 401/403
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+serverID+"/agent/revoke", ownerTok, nil, map[string]any{
		"reason": "compromised key rotation test",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke agent failed: %d %s", resp.StatusCode, string(body))
	}

	resp, _ = doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/heartbeat", "", agentHeaders, contracts.AgentHeartbeatRequest{
		ServerID: serverID,
	})
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 401 or 403 for revoked agent heartbeat, got %d", resp.StatusCode)
	}

	resp, _ = doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/operations/poll", "", agentHeaders, contracts.AgentPollRequest{
		ServerID: serverID,
	})
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 401 or 403 for revoked agent poll, got %d", resp.StatusCode)
	}
}

type stubDNSResolver struct {
	records map[string][]string
}

func (s stubDNSResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if ips, ok := s.records[strings.ToLower(host)]; ok {
		return ips, nil
	}
	return nil, nil
}

func TestPhase5ServerProvisioningBaselineAndSafetyGuards(t *testing.T) {
	cfg := config.ControlPlaneConfig{
		Env:             "test",
		HTTPAddr:        ":0",
		LogLevel:        "error",
		LogFormat:       "json",
		ShutdownTimeout: 5 * time.Second,
	}
	logger, _ := logging.New("error", "json", io.Discard)

	auditStore := audit.NewMemoryStore()
	opsEngine := operations.NewEngine(operations.EngineConfig{
		Store:            operations.NewMemoryStore(),
		AuditStore:       auditStore,
		PayloadValidator: contracts.ValidatePayload,
	})
	ca, err := servers.NewInternalCA("", 0)
	if err != nil {
		t.Fatalf("NewInternalCA failed: %v", err)
	}
	serverSvc, err := servers.NewService(servers.ServiceConfig{
		Store:      servers.NewMemoryStore(),
		CA:         ca,
		Transport:  &fakeBootstrapTransport{},
		AuditStore: auditStore,
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	dnsResolver := stubDNSResolver{
		records: map[string][]string{
			"app.example.com":   {"203.0.113.20"},
			"wrong.example.com": {"198.51.100.99"},
		},
	}

	router, err := buildRouter(cfg, logger, appDependencies{
		authSvc:     auth.NewService(auth.NewMemoryStore(), 24*time.Hour),
		orgSvc:      organizations.NewService(organizations.NewMemoryStore()),
		projectSvc:  projects.NewService(projects.NewMemoryStore()),
		auditStore:  auditStore,
		opsEngine:   opsEngine,
		serverSvc:   serverSvc,
		dnsResolver: dnsResolver,
	})
	if err != nil {
		t.Fatalf("buildRouter failed: %v", err)
	}

	// Register Owner + Developer member
	rec := doReq(t, router, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"email":        "prov-owner@acme.test",
		"display_name": "Prov Owner",
		"password":     "owner-secure-pass-1",
		"org_slug":     "prov-org",
		"org_name":     "Prov Org",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register owner failed: %d %s", rec.Code, rec.Body.String())
	}
	var regOwner struct {
		Token        string `json:"token"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&regOwner)
	ownerTok := regOwner.Token
	orgID := regOwner.Organization.ID

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/invitations", ownerTok, map[string]any{
		"email": "prov-dev@acme.test",
		"role":  "Developer",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("invite dev failed: %d %s", rec.Code, rec.Body.String())
	}
	var invResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&invResp)

	rec = doReq(t, router, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"email":        "prov-dev@acme.test",
		"display_name": "Prov Dev",
		"password":     "dev-secure-pass-1",
		"org_slug":     "prov-dev-personal",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register dev failed: %d %s", rec.Code, rec.Body.String())
	}
	var regDev struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&regDev)
	devTok := regDev.Token

	rec = doReq(t, router, http.MethodPost, "/api/v1/invitations/accept", devTok, map[string]any{
		"token": invResp.Token,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("accept dev invite failed: %d %s", rec.Code, rec.Body.String())
	}

	// Register a managed server
	sum := sha256.Sum256([]byte("prov-host-key"))
	hostFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers", ownerTok, map[string]any{
		"name":                 "prov-vps-1",
		"host":                 "203.0.113.20",
		"ssh_port":             22,
		"ssh_user":             "ubuntu",
		"host_key_fingerprint": hostFP,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register server failed: %d %s", rec.Code, rec.Body.String())
	}
	var srvResp struct {
		Server servers.Server `json:"server"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&srvResp)
	serverID := srvResp.Server.ID

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/domains/preflight", ownerTok, map[string]any{
		"domain": "app.example.com",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("domain DNS preflight: %d %s", rec.Code, rec.Body.String())
	}
	var dnsResult provisioning.DomainDNSPreflight
	if err := json.NewDecoder(rec.Body).Decode(&dnsResult); err != nil {
		t.Fatal(err)
	}
	if !dnsResult.Verified || len(dnsResult.RequiredRecords) != 1 ||
		dnsResult.RequiredRecords[0].Type != "A" || dnsResult.RequiredRecords[0].Value != "203.0.113.20" {
		t.Fatalf("unexpected DNS preflight result: %+v", dnsResult)
	}
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/domains/preflight", ownerTok, map[string]any{
		"domain": "wrong.example.com",
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"verified":true`) {
		t.Fatalf("mismatched domain should be returned as unverified, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/domains/preflight", ownerTok, map[string]any{
		"domain": "https://not-a-domain.test",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid domain preflight should be rejected, got %d %s", rec.Code, rec.Body.String())
	}

	pubKey1 := "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("test-ed25519-key-material-00001"))
	pubKey2 := "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("test-ed25519-key-material-00002"))

	// 1. Create management Linux user & add public SSH key (rejecting private key!)
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/ssh/users", ownerTok, map[string]any{
		"username":        "deploy",
		"sudo":            true,
		"ssh_public_keys": []string{pubKey1},
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("create linux user failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/ssh/keys", ownerTok, map[string]any{
		"username":   "deploy",
		"public_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when private key submitted to ssh/keys, got %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/ssh/keys", ownerTok, map[string]any{
		"username":   "deploy",
		"public_key": pubKey2,
		"comment":    "ci-deploy-key",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("add public ssh key failed: %d %s", rec.Code, rec.Body.String())
	}

	// Sync observed baseline so 2 verified SSH keys exist on the server before hardening
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/provisioning/observed", ownerTok, contracts.ServerBaselineSnapshot{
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
		Docker: contracts.DockerStatusState{
			Installed:             true,
			DaemonRunning:         true,
			EngineVersion:         "27.3.1",
			LogRotationConfigured: true,
			LogMaxSize:            "10m",
			LogMaxFile:            "3",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("record observed baseline failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Preview SSH policy change: disabling password auth without key_auth_verified fails (400)
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/ssh/policy/preview", ownerTok, map[string]any{
		"port":                    22,
		"permit_root_login":       "no",
		"password_authentication": false,
		"pubkey_authentication":   true,
		"key_auth_verified":       false,
		"preserve_user":           "deploy",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ssh policy disabling password auth without key_auth_verified, got %d %s", rec.Code, rec.Body.String())
	}

	// Valid SSH policy preview & apply (with confirmation)
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/ssh/policy/apply", ownerTok, map[string]any{
		"port":                    22,
		"permit_root_login":       "no",
		"password_authentication": false,
		"pubkey_authentication":   true,
		"key_auth_verified":       true,
		"confirmed":               false,
		"confirmation_id":         "",
		"preserve_user":           "deploy",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unconfirmed ssh policy apply, got %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/ssh/policy/apply", ownerTok, map[string]any{
		"port":                    22,
		"permit_root_login":       "no",
		"password_authentication": false,
		"pubkey_authentication":   true,
		"key_auth_verified":       true,
		"confirmed":               true,
		"confirmation_id":         "conf-ssh-policy-1",
		"preserve_user":           "deploy",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("apply ssh policy failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Preview UFW firewall change: reject SSH-blocking rule (400), auto-prepend SSH allow rule + Docker loopback warning
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/firewall/preview", ownerTok, map[string]any{
		"rules": []map[string]any{
			{"direction": "in", "action": "deny", "protocol": "tcp", "port": 22, "source_cidr": "0.0.0.0/0"},
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSH-blocking firewall rule, got %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/firewall/preview", ownerTok, map[string]any{
		"rules": []map[string]any{
			{"direction": "in", "action": "allow", "protocol": "tcp", "port": 80, "source_cidr": "0.0.0.0/0", "description": "HTTP"},
			{"direction": "in", "action": "allow", "protocol": "tcp", "port": 443, "source_cidr": "0.0.0.0/0", "description": "HTTPS"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("firewall preview failed: %d %s", rec.Code, rec.Body.String())
	}
	var fwPreview contracts.FirewallPreview
	_ = json.NewDecoder(rec.Body).Decode(&fwPreview)
	if !fwPreview.AddedSSHAllowRule || len(fwPreview.ProposedRules) == 0 || fwPreview.ProposedRules[0].Port != 22 {
		t.Fatalf("expected auto-prepended SSH allow rule, got %+v", fwPreview)
	}
	if len(fwPreview.Warnings) == 0 || !strings.Contains(strings.Join(fwPreview.Warnings, " "), "127.0.0.1") {
		t.Fatalf("expected Docker loopback warning in firewall preview, got %v", fwPreview.Warnings)
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/firewall/apply", ownerTok, map[string]any{
		"rules": []map[string]any{
			{"direction": "in", "action": "allow", "protocol": "tcp", "port": 80, "source_cidr": "0.0.0.0/0", "description": "HTTP"},
			{"direction": "in", "action": "allow", "protocol": "tcp", "port": 443, "source_cidr": "0.0.0.0/0", "description": "HTTPS"},
		},
		"confirmed":       true,
		"confirmation_id": "conf-fw-apply-1",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("firewall apply failed: %d %s", rec.Code, rec.Body.String())
	}

	// RBAC check: Developer denied firewall/apply and ssh/policy/apply (403)
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/firewall/apply", devTok, map[string]any{
		"rules":           []map[string]any{},
		"confirmed":       true,
		"confirmation_id": "conf-dev-fw",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Developer firewall/apply, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/ssh/policy/apply", devTok, map[string]any{
		"port":            22,
		"confirmed":       true,
		"confirmation_id": "conf-dev-ssh",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Developer ssh/policy/apply, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Docker install, Docker cleanup preview, Nginx install & site, Certificate issue (DNS preflight failure vs success), renewal test
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/docker/install", ownerTok, map[string]any{
		"configure_log_rotation": true,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("docker install failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/docker/cleanup-preview", ownerTok, map[string]any{
		"containers": []map[string]any{
			{"id": "c1", "name": "old-exited", "size_bytes": 1024, "in_use": false},
			{"id": "c2", "name": "live-app", "size_bytes": 2048, "in_use": true},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("docker cleanup preview failed: %d %s", rec.Code, rec.Body.String())
	}
	var cleanupPreview contracts.DockerCleanupPreview
	_ = json.NewDecoder(rec.Body).Decode(&cleanupPreview)
	if len(cleanupPreview.UnusedContainers) != 1 || cleanupPreview.ReclaimableBytes != 1024 {
		t.Fatalf("unexpected docker cleanup preview: %+v", cleanupPreview)
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/nginx/install", ownerTok, map[string]any{
		"create_managed_dir": true,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("nginx install failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/nginx/sites", ownerTok, map[string]any{
		"domain":             "app.example.com",
		"upstream_port":      8080,
		"enable_https":       true,
		"client_max_body_mb": 20,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("configure nginx site failed: %d %s", rec.Code, rec.Body.String())
	}

	// DNS mismatch blocks certificate issuance (400)
	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/certificates/issue", ownerTok, map[string]any{
		"domain":  "wrong.example.com",
		"email":   "ops@example.com",
		"staging": true,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DNS preflight mismatch, got %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/certificates/issue", ownerTok, map[string]any{
		"domain":  "app.example.com",
		"email":   "ops@example.com",
		"staging": true,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("issue certificate failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, router, http.MethodPost, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/certificates/renew-test", ownerTok, map[string]any{
		"domain":  "app.example.com",
		"dry_run": true,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("certificate renew test failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Fetch JSON baseline and HTML server detail page
	rec = doReq(t, router, http.MethodGet, "/api/v1/orgs/"+orgID+"/servers/"+serverID+"/provisioning", ownerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get provisioning baseline failed: %d %s", rec.Code, rec.Body.String())
	}
	var baseline provisioning.BaselineView
	_ = json.NewDecoder(rec.Body).Decode(&baseline)
	if baseline.Desired.SSH.PasswordAuthentication != false || baseline.Observed.SSH.PasswordAuthentication != true {
		t.Fatalf("expected desired vs observed SSH distinction, desired=%+v observed=%+v", baseline.Desired.SSH, baseline.Observed.SSH)
	}
	if len(baseline.Rules) != 3 || len(baseline.Sites) != 1 || len(baseline.Certificates) != 1 || len(baseline.SSHKeys) != 2 {
		t.Fatalf("unexpected baseline record counts: rules=%d sites=%d certs=%d keys=%d",
			len(baseline.Rules), len(baseline.Sites), len(baseline.Certificates), len(baseline.SSHKeys))
	}

	rec = doReq(t, router, http.MethodGet, "/servers/"+serverID, ownerTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /servers/%s, got %d %s", serverID, rec.Code, rec.Body.String())
	}
	htmlBody := rec.Body.String()
	for _, want := range []string{
		"prov-vps-1",
		"2 Public Keys",
		"Docker-published ports can bypass UFW rules",
		"app.example.com",
		"127.0.0.1:8080",
		"10m / 3 files",
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("expected %q in GET /servers/%s HTML", want, serverID)
		}
	}
}

func TestPhase9SealedSecretDeliveryAndGitHubPushWebhook(t *testing.T) {
	cfg := config.ControlPlaneConfig{
		Env: "test", HTTPAddr: ":0", LogLevel: "error", LogFormat: "json", ShutdownTimeout: 5 * time.Second,
	}
	logger, _ := logging.New("error", "json", io.Discard)
	auditStore := audit.NewMemoryStore()
	opsEngine := operations.NewEngine(operations.EngineConfig{
		Store: operations.NewMemoryStore(), AuditStore: auditStore, PayloadValidator: contracts.ValidatePayload,
	})
	ca, err := servers.NewInternalCA("", 0)
	if err != nil {
		t.Fatal(err)
	}
	transport := &fakeBootstrapTransport{}
	serverSvc, err := servers.NewService(servers.ServiceConfig{
		Store: servers.NewMemoryStore(), CA: ca, Transport: transport, AuditStore: auditStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	router, err := buildRouter(cfg, logger, appDependencies{
		authSvc:    auth.NewService(auth.NewMemoryStore(), 24*time.Hour),
		orgSvc:     organizations.NewService(organizations.NewMemoryStore()),
		projectSvc: projects.NewService(projects.NewMemoryStore()),
		auditStore: auditStore, opsEngine: opsEngine, serverSvc: serverSvc, bootstrapTransport: transport,
	})
	if err != nil {
		t.Fatalf("build router: %v", err)
	}

	ts := httptest.NewUnstartedServer(router)
	ts.TLS = &tls.Config{
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  ca.CertPool(),
		MinVersion: tls.VersionTLS12,
	}
	ts.StartTLS()
	defer ts.Close()
	baseClient := ts.Client()

	// Register org + project + server
	resp, body := doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/auth/register", "", nil, map[string]any{
		"email": "p9-owner@example.test", "display_name": "P9 Owner",
		"password": "p9-secure-password", "org_slug": "p9-org", "org_name": "P9 Org",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register: %d %s", resp.StatusCode, string(body))
	}
	var regResp struct {
		Token        string `json:"token"`
		Organization struct {
			ID string `json:"id"`
		} `json:"organization"`
	}
	_ = json.Unmarshal(body, &regResp)
	orgID, tok := regResp.Organization.ID, regResp.Token

	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/projects", tok, nil, map[string]any{
		"slug": "p9-proj", "name": "P9 Project",
	})
	var projResp struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	_ = json.Unmarshal(body, &projResp)
	projID := projResp.Project.ID

	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers", tok, nil, map[string]any{
		"name": "p9-vps", "host": "203.0.113.55", "ssh_port": 22, "ssh_user": "ubuntu",
		"project_id": projID, "host_key_fingerprint": fp,
	})
	var srvResp struct {
		Server struct {
			ID string `json:"id"`
		} `json:"server"`
	}
	_ = json.Unmarshal(body, &srvResp)
	srvID := srvResp.Server.ID

	// Create app with backup + migration hooks + domains
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/projects/"+projID+"/applications", tok, nil, map[string]any{
		"server_id":          srvID,
		"slug":               "p9-app",
		"name":               "P9 App",
		"repository_url":     "https://github.com/acme/p9-app.git",
		"branch":             "main",
		"image_ref":          "ghcr.io/acme/p9-app:v1",
		"build_mode":         "managed",
		"container_port":     8080,
		"health_check_path":  "/healthz",
		"domains":            []string{"api.example.com", "alt.example.com"},
		"pre_deploy_backup":  true,
		"backup_sqlite_path": "/var/lib/p9/app.db",
		"migration_hooks": []map[string]any{
			{"name": "migrate", "command": "/app/migrate", "args": []string{"up"}, "order": 1},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create app: %d %s", resp.StatusCode, string(body))
	}
	var appResp struct {
		Application struct {
			ID      string   `json:"id"`
			Domains []string `json:"domains"`
		} `json:"application"`
	}
	_ = json.Unmarshal(body, &appResp)
	appID := appResp.Application.ID
	if len(appResp.Application.Domains) != 2 {
		t.Fatalf("expected 2 domains on app, got %v", appResp.Application.Domains)
	}

	resp, body = doHTTPJSON(t, baseClient, http.MethodPut, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/backup-schedule", tok, nil, map[string]any{
		"cron_expression": "0 2 * * *", "sqlite_path": "/var/lib/p9/app.db",
		"destination_prefix": "/var/lib/godeploy/backups/p9-app", "retention_count": 14,
		"encryption_required": true, "enabled": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upsert backup schedule: %d %s", resp.StatusCode, string(body))
	}
	resp, body = doHTTPJSON(t, baseClient, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/backup-schedule", tok, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get backup schedule: %d %s", resp.StatusCode, string(body))
	}

	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/backups", tok, nil, map[string]any{
		"sqlite_path": "/var/lib/p9/app.db",
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("create application backup: %d %s", resp.StatusCode, string(body))
	}

	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/backups/restore-preview", tok, nil, map[string]any{
		"backup_id": "bak-p9-1", "backup_path": "/var/lib/godeploy/backups/p9-app/bak-p9-1.db",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restore preview: %d %s", resp.StatusCode, string(body))
	}

	resp, _ = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/backups/restore", tok, nil, map[string]any{
		"backup_id": "bak-p9-1", "backup_path": "/var/lib/godeploy/backups/p9-app/bak-p9-1.db", "confirmed": false,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected unconfirmed restore conflict, got %d", resp.StatusCode)
	}

	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/backups/restore", tok, nil, map[string]any{
		"backup_id": "bak-p9-1", "backup_path": "/var/lib/godeploy/backups/p9-app/bak-p9-1.db", "confirmed": true, "isolated_verify": true,
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("confirmed restore: %d %s", resp.StatusCode, string(body))
	}

	// Connect GitHub + send signed push webhook
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/providers/github/connect", tok, nil, map[string]any{
		"account": "acme", "github_token": "ghp_testtoken12345", "webhook_secret": "whsec_test_123",
		"ghcr_username": "acme", "ghcr_token": "ghp_ghcr12345",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("connect github: %d %s", resp.StatusCode, string(body))
	}
	var connResp struct {
		Connection struct {
			ID string `json:"id"`
		} `json:"connection"`
	}
	_ = json.Unmarshal(body, &connResp)

	pushBody, _ := json.Marshal(map[string]any{
		"ref":   "refs/heads/main",
		"after": "0123456789abcdef0123456789abcdef01234567",
		"repository": map[string]any{
			"full_name": "acme/p9-app",
			"clone_url": "https://github.com/acme/p9-app.git",
		},
	})
	mac := hmac.New(sha256.New, []byte("whsec_test_123"))
	mac.Write(pushBody)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	whReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/providers/"+connResp.Connection.ID+"/webhook", bytes.NewReader(pushBody))
	whReq.Header.Set("Content-Type", "application/json")
	whReq.Header.Set("X-GitHub-Event", "push")
	whReq.Header.Set("X-Hub-Signature-256", sig)
	whResp, err := baseClient.Do(whReq)
	if err != nil {
		t.Fatal(err)
	}
	whBody, _ := io.ReadAll(whResp.Body)
	whResp.Body.Close()
	if whResp.StatusCode != http.StatusAccepted {
		t.Fatalf("webhook push: %d %s", whResp.StatusCode, string(whBody))
	}
	var whParsed struct {
		TriggeredBuilds []string `json:"triggered_builds"`
	}
	_ = json.Unmarshal(whBody, &whParsed)
	if len(whParsed.TriggeredBuilds) != 1 {
		t.Fatalf("expected 1 triggered build from push webhook, got %s", string(whBody))
	}

	// Test domain reachability + app domain configure
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+srvID+"/domains/reachability", tok, nil, map[string]any{
		"domain": "api.example.com", "ports": []int{80, 443},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("domain reachability: %d %s", resp.StatusCode, string(body))
	}
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/domains/configure", tok, nil, map[string]any{
		"enable_https": false,
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("configure app domains: %d %s", resp.StatusCode, string(body))
	}

	// Save encrypted secret; before agent enrollment, deploy is blocked (422)
	resp, body = doHTTPJSON(t, baseClient, http.MethodPut, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/environments/production", tok, nil, map[string]any{
		"variables": map[string]string{"APP_ENV": "production"},
		"secrets":   map[string]string{"DB_SECRET": "top-secret-p9-value"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("save env: %d %s", resp.StatusCode, string(body))
	}
	resp, _ = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/deployments", tok, nil, map[string]any{"environment": "production"})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 before agent enrolled, got %d", resp.StatusCode)
	}

	// Bootstrap and enroll agent with mTLS
	bPrivPEM, _ := generateTestECDSAKeyPairPEM(t)
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+srvID+"/preflight", tok, nil, map[string]any{
		"type": "ephemeral_ssh_key", "ssh_user": "ubuntu", "private_key_pem": bPrivPEM,
	})
	var planRec servers.BootstrapPlanRecord
	_ = json.Unmarshal(body, &planRec)
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/servers/"+srvID+"/bootstrap", tok, nil, map[string]any{
		"plan_id": planRec.ID, "confirmation_id": "conf-p9", "approved": true,
		"credential": map[string]any{"type": "ephemeral_ssh_key", "ssh_user": "ubuntu", "private_key_pem": bPrivPEM},
	})
	var bootResp struct {
		EnrollmentToken string `json:"enrollment_token"`
	}
	_ = json.Unmarshal(body, &bootResp)

	agentPrivPEM, agentPubPEM := generateTestECDSAKeyPairPEM(t)
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/agent/v1/enroll", "", nil, map[string]any{
		"server_id": srvID, "enrollment_token": bootResp.EnrollmentToken,
		"public_key_pem": agentPubPEM, "agent_version": "0.1.0",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll agent: %d %s", resp.StatusCode, string(body))
	}
	var enrollResp contracts.AgentEnrollResponse
	_ = json.Unmarshal(body, &enrollResp)

	// Drain queued nginx configure ops first so poll gets deployment op
	agentCert, err := tls.X509KeyPair([]byte(enrollResp.CertPEM), []byte(agentPrivPEM))
	if err != nil {
		t.Fatal(err)
	}
	mtlsTransport := ts.Client().Transport.(*http.Transport).Clone()
	mtlsTransport.TLSClientConfig.Certificates = []tls.Certificate{agentCert}
	mtlsClient := &http.Client{Transport: mtlsTransport}
	for {
		pResp, pBody := doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/operations/poll", "", map[string]string{"X-GoDeploy-Server-ID": srvID}, map[string]any{"server_id": srvID})
		if pResp.StatusCode != http.StatusOK {
			t.Fatalf("poll drain: %d", pResp.StatusCode)
		}
		var pr contracts.AgentPollResponse
		_ = json.Unmarshal(pBody, &pr)
		if pr.Operation == nil {
			break
		}
		_, _ = doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/operations/"+pr.Operation.Envelope.OperationID+"/result", "", nil, contracts.AgentResultRequest{
			Result: contracts.OperationResult{OperationID: pr.Operation.Envelope.OperationID, IdempotencyKey: pr.Operation.Envelope.IdempotencyKey, State: contracts.JobStateSucceeded},
		})
	}

	// Now deploy WITH encrypted secret -> 202 Accepted!
	resp, body = doHTTPJSON(t, baseClient, http.MethodPost, ts.URL+"/api/v1/orgs/"+orgID+"/applications/"+appID+"/deployments", tok, nil, map[string]any{"environment": "production"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("deploy with enrolled agent failed: %d %s", resp.StatusCode, string(body))
	}
	var depResp struct {
		Operation struct {
			ID string `json:"id"`
		} `json:"operation"`
	}
	_ = json.Unmarshal(body, &depResp)

	// Stored operation MUST NOT contain plaintext secret!
	resp, body = doHTTPJSON(t, baseClient, http.MethodGet, ts.URL+"/api/v1/orgs/"+orgID+"/operations/"+depResp.Operation.ID, tok, nil, nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "top-secret-p9-value") {
		t.Fatalf("stored operation exposed plaintext secret or failed: %d %s", resp.StatusCode, string(body))
	}

	// Agent polls over mTLS -> receives SealedSecrets that ONLY agentPrivPEM can unseal!
	resp, body = doHTTPJSON(t, mtlsClient, http.MethodPost, ts.URL+"/agent/v1/operations/poll", "", map[string]string{"X-GoDeploy-Server-ID": srvID}, map[string]any{"server_id": srvID})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent poll: %d %s", resp.StatusCode, string(body))
	}
	var pollResp contracts.AgentPollResponse
	_ = json.Unmarshal(body, &pollResp)
	if pollResp.Operation == nil {
		t.Fatal("expected claimed deployment operation")
	}
	var deployPayload contracts.ApplicationDeployPayload
	if err := json.Unmarshal(pollResp.Operation.Envelope.Payload, &deployPayload); err != nil {
		t.Fatal(err)
	}
	if deployPayload.SealedSecrets == nil {
		t.Fatal("expected SealedSecrets in polled envelope")
	}
	unsealed, err := contracts.UnsealSecretsForAgent(agentPrivPEM, deployPayload.SealedSecrets)
	if err != nil {
		t.Fatalf("UnsealSecretsForAgent: %v", err)
	}
	if unsealed["DB_SECRET"] != "top-secret-p9-value" {
		t.Fatalf("unexpected unsealed secret value: %+v", unsealed)
	}
}
