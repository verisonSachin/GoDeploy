package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/godeploy/godeploy/apps/web"
	"github.com/godeploy/godeploy/internal/applications"
	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/internal/backups"
	"github.com/godeploy/godeploy/internal/config"
	"github.com/godeploy/godeploy/internal/deployments"
	"github.com/godeploy/godeploy/internal/health"
	"github.com/godeploy/godeploy/internal/logging"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/organizations"
	"github.com/godeploy/godeploy/internal/projects"
	"github.com/godeploy/godeploy/internal/providers"
	"github.com/godeploy/godeploy/internal/provisioning"
	"github.com/godeploy/godeploy/internal/secrets"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

var version = "0.1.0-dev"

type appDependencies struct {
	authSvc            *auth.Service
	orgSvc             *organizations.Service
	projectSvc         *projects.Service
	applicationSvc     *applications.Service
	deploymentSvc      *deployments.Service
	auditStore         audit.Store
	opsEngine          *operations.Engine
	serverSvc          *servers.Service
	provSvc            *provisioning.Service
	providerSvc        *providers.Service
	backupStore        backups.Store
	bootstrapTransport servers.BootstrapTransport
	dnsResolver        provisioning.DNSResolver
}

func newDefaultDependencies() appDependencies {
	auditStore := audit.NewMemoryStore()
	opsEngine := operations.NewEngine(operations.EngineConfig{
		Store:            operations.NewMemoryStore(),
		AuditStore:       auditStore,
		PayloadValidator: contracts.ValidatePayload,
	})
	ca, err := servers.NewInternalCA("", 0)
	if err != nil {
		panic(fmt.Sprintf("initialize internal CA: %v", err))
	}
	transport := servers.NewOpenSSHTransport()
	serverSvc, err := servers.NewService(servers.ServiceConfig{
		Store:      servers.NewMemoryStore(),
		CA:         ca,
		Transport:  transport,
		AuditStore: auditStore,
	})
	if err != nil {
		panic(fmt.Sprintf("initialize servers service: %v", err))
	}
	provSvc, err := provisioning.NewService(provisioning.ServiceConfig{
		Store:      provisioning.NewMemoryStore(),
		Servers:    serverSvc,
		Operations: opsEngine,
		AuditStore: auditStore,
	})
	if err != nil {
		panic(fmt.Sprintf("initialize provisioning service: %v", err))
	}
	authSvc := auth.NewService(auth.NewMemoryStore(), 24*time.Hour)
	memoryKeyRing, err := newKeyRing("")
	if err != nil {
		panic(fmt.Sprintf("initialize auth keyring: %v", err))
	}
	authSvc.SetKeyRing(memoryKeyRing)
	return appDependencies{
		authSvc:            authSvc,
		orgSvc:             organizations.NewService(organizations.NewMemoryStore()),
		projectSvc:         projects.NewService(projects.NewMemoryStore()),
		auditStore:         auditStore,
		opsEngine:          opsEngine,
		serverSvc:          serverSvc,
		provSvc:            provSvc,
		backupStore:        backups.NewMemoryStore(),
		bootstrapTransport: transport,
	}
}

func newKeyRing(keyHex string) (*secrets.KeyRing, error) {
	if keyHex == "" {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		keyHex = hex.EncodeToString(key)
	}
	return secrets.NewKeyRing(1, keyHex)
}

func newProviderService(keyHex string) (*providers.Service, error) {
	keyRing, err := newKeyRing(keyHex)
	if err != nil {
		return nil, err
	}
	return providers.NewService(providers.ServiceConfig{
		Store:   providers.NewMemoryStore(),
		KeyRing: keyRing,
	})
}

func newApplicationService(keyHex string) (*applications.Service, error) {
	keyRing, err := newKeyRing(keyHex)
	if err != nil {
		return nil, err
	}
	return applications.NewService(applications.ServiceConfig{
		Store:   applications.NewMemoryStore(),
		KeyRing: keyRing,
	})
}

func buildRouter(cfg config.ControlPlaneConfig, logger *slog.Logger, deps appDependencies) (http.Handler, error) {
	mux := http.NewServeMux()

	healthHandler := health.NewHandler("godeploy-api", version, health.DependencyCheck{
		Name: "config",
		Check: func(context.Context) error {
			return cfg.Validate()
		},
	})
	healthHandler.Register(mux)

	opsEngine := deps.opsEngine
	if opsEngine == nil {
		opsEngine = operations.NewEngine(operations.EngineConfig{
			Store:            operations.NewMemoryStore(),
			AuditStore:       deps.auditStore,
			PayloadValidator: contracts.ValidatePayload,
		})
	}

	serverSvc := deps.serverSvc
	if serverSvc == nil {
		ca, err := servers.NewInternalCA("", 0)
		if err != nil {
			return nil, err
		}
		transport := deps.bootstrapTransport
		if transport == nil {
			transport = servers.NewOpenSSHTransport()
		}
		serverSvc, err = servers.NewService(servers.ServiceConfig{
			Store:      servers.NewMemoryStore(),
			CA:         ca,
			Transport:  transport,
			AuditStore: deps.auditStore,
		})
		if err != nil {
			return nil, err
		}
	}

	provSvc := deps.provSvc
	if provSvc == nil {
		var err error
		provSvc, err = provisioning.NewService(provisioning.ServiceConfig{
			Store:       provisioning.NewMemoryStore(),
			Servers:     serverSvc,
			Operations:  opsEngine,
			AuditStore:  deps.auditStore,
			DNSResolver: deps.dnsResolver,
		})
		if err != nil {
			return nil, err
		}
	}
	if deps.providerSvc == nil {
		providerSvc, err := newProviderService(cfg.EncryptionKeyHex)
		if err != nil {
			return nil, err
		}
		deps.providerSvc = providerSvc
	}
	if deps.applicationSvc == nil {
		applicationSvc, err := newApplicationService(cfg.EncryptionKeyHex)
		if err != nil {
			return nil, err
		}
		deps.applicationSvc = applicationSvc
	}

	webHandler, err := web.NewHandler(cfg.Env, version)
	if err != nil {
		return nil, err
	}
	webAdapter := &webServerAdapter{
		authSvc:        deps.authSvc,
		orgSvc:         deps.orgSvc,
		projectSvc:     deps.projectSvc,
		applicationSvc: deps.applicationSvc,
		serverSvc:      serverSvc,
		provSvc:        provSvc,
	}
	webHandler.SetServerDataProviders(webAdapter, webAdapter)
	webHandler.SetApplicationLister(webAdapter)
	webHandler.Register(mux)

	api := NewAPIServer(
		cfg.Env,
		logger,
		deps.authSvc,
		deps.orgSvc,
		deps.projectSvc,
		deps.auditStore,
		opsEngine,
		serverSvc,
		provSvc,
		auth.NewRateLimiter(15, time.Minute),
		auth.NewRateLimiter(30, time.Minute),
	)
	api.providerSvc = deps.providerSvc
	api.applicationSvc = deps.applicationSvc
	if deps.backupStore != nil {
		api.backupStore = deps.backupStore
	}
	if deps.deploymentSvc != nil {
		api.deploymentSvc = deps.deploymentSvc
	}
	api.Register(mux)

	return mux, nil
}

func main() {
	cfg, err := config.LoadControlPlaneFromEnv()
	if err != nil {
		slog.Error("failed to load control-plane configuration", "error", err)
		os.Exit(1)
	}

	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat, os.Stdout)
	if err != nil {
		slog.Error("failed to initialize logger", "error", err)
		os.Exit(1)
	}

	var deps appDependencies
	var database *sql.DB
	if cfg.DatabaseURL == "" {
		logger.Warn("no database configured; all data is kept in memory and lost on restart")
		deps = newDefaultDependencies()
	} else {
		database, err = openDatabase(context.Background(), cfg.DatabaseURL, logger)
		if err != nil {
			logger.Error("failed to initialize database", "error", err)
			os.Exit(1)
		}
		defer database.Close()
		deps, err = newDatabaseDependencies(cfg, database)
		if err != nil {
			logger.Error("failed to initialize services", "error", err)
			os.Exit(1)
		}
	}
	if err := ensureAdmin(context.Background(), deps, os.Getenv("GODEPLOY_ADMIN_EMAIL"), os.Getenv("GODEPLOY_ADMIN_PASSWORD"), logger); err != nil {
		logger.Error("failed to create admin account", "error", err)
		os.Exit(1)
	}

	router, err := buildRouter(cfg, logger, deps)
	if err != nil {
		logger.Error("failed to build HTTP router", "error", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("starting godeploy-api", "addr", cfg.HTTPAddr, "env", cfg.Env, "version", version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down godeploy-api")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
		os.Exit(1)
	}
}
