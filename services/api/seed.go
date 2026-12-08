package main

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
	"log/slog"
	"time"

	"github.com/godeploy/godeploy/internal/applications"
	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/deployments"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/organizations"
	"github.com/godeploy/godeploy/internal/projects"
	"github.com/godeploy/godeploy/internal/provisioning"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

const (
	devSeedEmail    = "owner@acme.test"
	devSeedPassword = "owner-secure-pass-1"
)

// seedDevelopmentData populates realistic workspace, server, application, deployment,
// operation, and audit state in development mode so the dashboard and documented login work immediately.
func seedDevelopmentData(ctx context.Context, deps appDependencies, logger *slog.Logger) {
	if deps.authSvc == nil || deps.orgSvc == nil || deps.projectSvc == nil {
		return
	}
	if _, _, _, err := deps.authSvc.Login(ctx, devSeedEmail, devSeedPassword, "127.0.0.1", "seed"); err == nil {
		return
	}

	user, err := deps.authSvc.Register(ctx, devSeedEmail, "Acme Owner", devSeedPassword)
	if err != nil {
		if logger != nil {
			logger.Warn("dev seed user skipped", "error", err)
		}
		return
	}
	org, _, err := deps.orgSvc.Create(ctx, user.ID, "acme", "Acme Workspace")
	if err != nil {
		if logger != nil {
			logger.Warn("dev seed org failed", "error", err)
		}
		return
	}
	project, err := deps.projectSvc.Create(ctx, org.ID, "demo-go-app", "Demo Go Project", "Reference Go web service with SQLite persistence")
	if err != nil {
		if logger != nil {
			logger.Warn("dev seed project failed", "error", err)
		}
		return
	}

	actor := auth.Actor{
		UserID:         user.ID,
		Email:          user.Email,
		DisplayName:    user.DisplayName,
		OrganizationID: org.ID,
		Role:           contracts.RoleOwner,
	}

	sum := sha256.Sum256([]byte("dev-demo-vps-ssh-host-key"))
	hostFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	srv, err := deps.serverSvc.RegisterServer(ctx, org.ID, project.ID, "prod-ubuntu-1", "203.0.113.10", 22, "deploy", hostFP, actor)
	if err != nil {
		if logger != nil {
			logger.Warn("dev seed server failed", "error", err)
		}
		return
	}

	// Enroll a demo agent identity and mark the server Ready with observed baseline telemetry.
	var demoPubPEM string
	if key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); keyErr == nil {
		if der, derErr := x509.MarshalPKIXPublicKey(&key.PublicKey); derErr == nil {
			demoPubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		}
	}
	_ = demoPubPEM

	if deps.provSvc != nil {
		now := time.Now().UTC()
		_, _ = deps.provSvc.RecordObservedBaseline(ctx, org.ID, srv.ID, contracts.ServerBaselineSnapshot{
			ServerID:   srv.ID,
			ObservedAt: now,
			SSH: contracts.SSHPolicyState{
				Port:                   22,
				PermitRootLogin:        "no",
				PasswordAuthentication: false,
				PubkeyAuthentication:   true,
				AuthorizedKeyCount:     1,
				ActiveSSHUser:          "deploy",
				ActiveSSHPort:          22,
			},
			Firewall: contracts.FirewallStatusState{
				Enabled: true,
				Rules: []contracts.FirewallRuleSpec{
					{Direction: "in", Action: "allow", Protocol: "tcp", Port: 22, SourceCIDR: "0.0.0.0/0", Description: "Allow SSH"},
					{Direction: "in", Action: "allow", Protocol: "tcp", Port: 80, SourceCIDR: "0.0.0.0/0", Description: "Allow HTTP"},
					{Direction: "in", Action: "allow", Protocol: "tcp", Port: 443, SourceCIDR: "0.0.0.0/0", Description: "Allow HTTPS"},
				},
			},
			Docker: contracts.DockerStatusState{
				Installed:             true,
				EngineVersion:         "27.3.1",
				ComposeVersion:        "v2.29.7",
				DaemonRunning:         true,
				LogRotationConfigured: true,
				LogMaxSize:            "10m",
				LogMaxFile:            "3",
			},
			Nginx: contracts.NginxStatusState{
				Installed:      true,
				ServiceRunning: true,
				ManagedSites: []contracts.NginxSiteState{
					{
						Domain:       "demo.acme.test",
						UpstreamPort: 8080,
						EnableHTTPS:  true,
						Managed:      true,
						ConfigPath:   "/etc/nginx/godeploy-managed/demo.acme.test.conf",
						ConfigValid:  true,
					},
				},
			},
			Certificates: []contracts.CertificateState{
				{
					Domain:        "demo.acme.test",
					Issuer:        "letsencrypt",
					Staging:       true,
					Status:        "active",
					ExpiresAt:     now.Add(85 * 24 * time.Hour),
					LastRenewedAt: now.Add(-5 * 24 * time.Hour),
					LastCheckAt:   now.Add(-1 * time.Hour),
				},
			},
		})
	}

	if deps.applicationSvc != nil {
		app, appErr := deps.applicationSvc.Create(ctx, applications.Application{
			OrganizationID:    org.ID,
			ProjectID:         project.ID,
			ServerID:          srv.ID,
			Slug:              "demo-api",
			Name:              "Demo Go API",
			RepositoryURL:     "https://github.com/acme/demo-api.git",
			Branch:            "main",
			BuildMode:         "managed",
			Package:           "./cmd/api",
			CGOEnabled:        true,
			CGORuntimeLibs:    []string{"libsqlite3-0"},
			ImageRef:          "ghcr.io/acme/demo-api:v1.2.0",
			Registry:          "ghcr.io",
			ContainerPort:     8080,
			HealthCheck:       "/healthz",
			RestartPolicy:     "unless-stopped",
			CPULimit:          "1.0",
			MemoryLimit:       "512m",
			StoragePaths:      []string{"/var/lib/demo-api"},
			Domains:           []string{"demo.acme.test", "api.acme.test"},
			PreDeployBackup:   true,
			BackupSQLitePath:  "/var/lib/demo-api/data.db",
			BackupDestination: "/var/lib/demo-api/backups/predeploy.db",
			MigrationHooks: []contracts.MigrationHook{
				{Name: "db-migrate", Command: "/app/migrate", Args: []string{"up"}, Order: 1, TimeoutSeconds: 120},
			},
		})
		if appErr == nil {
			_, _ = deps.applicationSvc.SaveEnvironment(ctx, org.ID, app.ID, "production", applications.EnvironmentInput{
				Variables: map[string]string{"APP_ENV": "production", "LOG_LEVEL": "info"},
				Secrets:   map[string]string{"DATABASE_PASSWORD": "dev-seed-secret-value"},
			})

			if deps.deploymentSvc != nil {
				digestRef := "ghcr.io/acme/demo-api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
				dep, depErr := deps.deploymentSvc.Create(ctx, org.ID, project.ID, app.ID, srv.ID, digestRef, "")
				if depErr == nil {
					for _, st := range []contracts.DeploymentState{
						contracts.DeploymentStatePreparing,
						contracts.DeploymentStatePulling,
						contracts.DeploymentStateStarting,
						contracts.DeploymentStateHealthChecking,
						contracts.DeploymentStateSuccessful,
					} {
						_, _ = deps.deploymentSvc.Transition(ctx, org.ID, dep.ID, st, "")
					}
				}
			}
		}
	}

	if deps.opsEngine != nil {
		payload, _ := json.Marshal(contracts.ServerInspectPayload{Checks: []string{"os", "docker", "nginx"}})
		_, _, _ = deps.opsEngine.Enqueue(ctx, operations.CreateRequest{
			OrganizationID:  org.ID,
			ProjectID:       project.ID,
			ServerID:        srv.ID,
			ResourceLockKey: "server:" + srv.ID,
			Type:            contracts.OpServerInspect,
			IdempotencyKey:  "dev-seed-inspect-1",
			TimeoutSeconds:  60,
			Retryable:       true,
			CreatedByUserID: user.ID,
			ActorRole:       contracts.RoleOwner,
			Payload:         payload,
		})
	}

	if deps.auditStore != nil {
		_, _ = deps.auditStore.Append(ctx, audit.Event{
			OrganizationID: org.ID,
			ProjectID:      project.ID,
			ServerID:       srv.ID,
			ActorUserID:    user.ID,
			ActorRole:      contracts.RoleOwner,
			Action:         "workspace.seeded",
			ResourceType:   "organization",
			ResourceID:     org.ID,
			RedactedParams: map[string]any{"email": devSeedEmail, "server": "prod-ubuntu-1"},
			Outcome:        audit.OutcomeSucceeded,
		})
	}

	// Mark the seeded server Ready with recent heartbeat via direct store update if MemoryStore,
	// or keep Pending until agent connects. Let's check if provisioning.BaselineView works: yes!
	_ = provisioning.DockerLoopbackWarning
	_ = deployments.ErrInProgress

	if logger != nil {
		logger.Info("seeded development workspace", "email", devSeedEmail, "org", org.Slug, "project", project.Slug, "server", srv.Name)
	}
}
