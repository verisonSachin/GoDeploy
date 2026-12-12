package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/godeploy/godeploy/internal/applications"
	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/backups"
	"github.com/godeploy/godeploy/internal/config"
	"github.com/godeploy/godeploy/internal/db"
	"github.com/godeploy/godeploy/internal/deployments"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/organizations"
	"github.com/godeploy/godeploy/internal/projects"
	"github.com/godeploy/godeploy/internal/providers"
	"github.com/godeploy/godeploy/internal/provisioning"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/migrations"
	"github.com/godeploy/godeploy/pkg/contracts"
)

// openDatabase connects to PostgreSQL and applies pending migrations.
func openDatabase(ctx context.Context, url string, logger *slog.Logger) (*sql.DB, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	conn, err := db.Open(ctx, url)
	if err != nil {
		return nil, err
	}
	applied, err := db.Migrate(ctx, conn, migrations.FS)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("apply migrations: %w", err)
	}
	logger.Info("database ready", "applied_migrations", applied)
	return conn, nil
}

// newDatabaseDependencies builds the control-plane services on PostgreSQL stores.
func newDatabaseDependencies(cfg config.ControlPlaneConfig, conn *sql.DB) (appDependencies, error) {
	// Stored secrets are unreadable after a restart without a fixed key.
	if cfg.EncryptionKeyHex == "" {
		return appDependencies{}, errors.New("GODEPLOY_ENCRYPTION_KEY is required when a database is configured")
	}
	keyRing, err := newKeyRing(cfg.EncryptionKeyHex)
	if err != nil {
		return appDependencies{}, err
	}
	auditStore := audit.NewSQLStore(conn)
	opsEngine := operations.NewEngine(operations.EngineConfig{
		Store:            operations.NewSQLStore(conn),
		AuditStore:       auditStore,
		PayloadValidator: contracts.ValidatePayload,
	})
	ca, err := servers.NewInternalCA("", 0)
	if err != nil {
		return appDependencies{}, err
	}
	transport := servers.NewOpenSSHTransport()
	serverSvc, err := servers.NewService(servers.ServiceConfig{
		Store:      servers.NewSQLStore(conn),
		CA:         ca,
		Transport:  transport,
		AuditStore: auditStore,
	})
	if err != nil {
		return appDependencies{}, err
	}
	provSvc, err := provisioning.NewService(provisioning.ServiceConfig{
		Store:      provisioning.NewSQLStore(conn),
		Servers:    serverSvc,
		Operations: opsEngine,
		AuditStore: auditStore,
	})
	if err != nil {
		return appDependencies{}, err
	}
	providerSvc, err := providers.NewService(providers.ServiceConfig{Store: providers.NewSQLStore(conn), KeyRing: keyRing})
	if err != nil {
		return appDependencies{}, err
	}
	applicationSvc, err := applications.NewService(applications.ServiceConfig{Store: applications.NewSQLStore(conn), KeyRing: keyRing})
	if err != nil {
		return appDependencies{}, err
	}
	authSvc := auth.NewService(auth.NewSQLStore(conn), 24*time.Hour)
	authSvc.SetKeyRing(keyRing)
	return appDependencies{
		authSvc:            authSvc,
		orgSvc:             organizations.NewService(organizations.NewSQLStore(conn)),
		projectSvc:         projects.NewService(projects.NewSQLStore(conn)),
		applicationSvc:     applicationSvc,
		deploymentSvc:      deployments.NewService(deployments.NewSQLStore(conn)),
		auditStore:         auditStore,
		opsEngine:          opsEngine,
		serverSvc:          serverSvc,
		provSvc:            provSvc,
		providerSvc:        providerSvc,
		backupStore:        backups.NewSQLStore(conn),
		bootstrapTransport: transport,
	}, nil
}

// ensureAdmin creates the first Owner account and workspace. It never changes an existing password.
func ensureAdmin(ctx context.Context, deps appDependencies, email, password string, logger *slog.Logger) error {
	if email == "" && password == "" {
		return nil
	}
	if email == "" || password == "" {
		return errors.New("set both GODEPLOY_ADMIN_EMAIL and GODEPLOY_ADMIN_PASSWORD, or neither")
	}

	user, err := deps.authSvc.Register(ctx, email, "Administrator", password)
	if errors.Is(err, auth.ErrUserExists) {
		// Finish a half-completed bootstrap only if the caller proves the password.
		existing, session, _, loginErr := deps.authSvc.Login(ctx, email, password, "", "admin-bootstrap")
		if loginErr != nil {
			logger.Warn("admin account already exists; password left unchanged")
			return nil
		}
		if err := deps.authSvc.RevokeSession(ctx, existing.ID, session.ID); err != nil {
			return fmt.Errorf("revoke bootstrap session: %w", err)
		}
		user = existing
	} else if err != nil {
		return fmt.Errorf("create admin user: %w", err)
	}

	orgs, err := deps.orgSvc.ListForUser(ctx, user.ID)
	if err != nil {
		return fmt.Errorf("list admin workspaces: %w", err)
	}
	if len(orgs) > 0 {
		return nil
	}
	org, _, err := deps.orgSvc.Create(ctx, user.ID, "admin", "Admin Workspace")
	if errors.Is(err, organizations.ErrSlugTaken) {
		org, _, err = deps.orgSvc.Create(ctx, user.ID, "ws-"+user.ID[:8], "Admin Workspace")
	}
	if err != nil {
		return fmt.Errorf("create admin workspace: %w", err)
	}
	if _, err := audit.NewRecorder(deps.auditStore).Record(ctx, audit.Event{
		OrganizationID: org.ID,
		ActorUserID:    user.ID,
		ActorRole:      contracts.RoleOwner,
		Action:         "admin.bootstrapped",
		ResourceType:   "organization",
		ResourceID:     org.ID,
	}); err != nil {
		return fmt.Errorf("audit admin bootstrap: %w", err)
	}
	logger.Info("admin account ready", "organization", org.Slug)
	return nil
}
