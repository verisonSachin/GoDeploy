package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/config"
	"github.com/godeploy/godeploy/internal/logging"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

var version = "0.1.0-dev"

const (
	defaultPollInterval = 2 * time.Second
	defaultStaleAfter   = 90 * time.Second
)

type unconfiguredDispatcher struct{}

func (unconfiguredDispatcher) Dispatch(
	_ context.Context,
	env contracts.OperationEnvelope,
	_ func(stream, line string),
	_ func(step, msg string, pct int),
) (contracts.OperationResult, error) {
	return contracts.OperationResult{
		OperationID:    env.OperationID,
		IdempotencyKey: env.IdempotencyKey,
		State:          contracts.JobStateFailed,
		ExitCode:       1,
		ErrorCode:      "agent_unavailable",
		ErrorMessage:   "no remote agent dispatcher configured",
	}, errors.New("no remote agent dispatcher configured")
}

func newSchedulerEngine(store operations.Store, auditStore audit.Store, dispatcher operations.Dispatcher) *operations.Engine {
	if store == nil {
		store = operations.NewMemoryStore()
	}
	if auditStore == nil {
		auditStore = audit.NewMemoryStore()
	}
	if dispatcher == nil {
		dispatcher = unconfiguredDispatcher{}
	}
	return operations.NewEngine(operations.EngineConfig{
		Store:            store,
		Dispatcher:       dispatcher,
		AuditStore:       auditStore,
		PayloadValidator: contracts.ValidatePayload,
	})
}

func runStartupRecovery(ctx context.Context, engine *operations.Engine, logger *slog.Logger) ([]string, []string, error) {
	requeued, unknown, err := engine.RecoverOnStartup(ctx)
	if err != nil {
		if logger != nil {
			logger.Error("scheduler startup recovery failed", "error", err)
		}
		return nil, nil, err
	}
	if logger != nil {
		logger.Info("scheduler startup recovery completed",
			"requeued_count", len(requeued),
			"unknown_count", len(unknown),
		)
	}
	return requeued, unknown, nil
}

func runWorkerCycle(ctx context.Context, engine *operations.Engine, workerID string, logger *slog.Logger) (int, error) {
	processed := 0
	for {
		if ctx.Err() != nil {
			return processed, nil
		}
		ran, err := engine.RunNext(ctx, workerID)
		if err != nil {
			if logger != nil {
				logger.Error("scheduler worker cycle error", "worker_id", workerID, "error", err)
			}
			return processed, err
		}
		if !ran {
			return processed, nil
		}
		processed++
	}
}

func runStaleServerCheck(ctx context.Context, serverSvc *servers.Service, staleAfter time.Duration, logger *slog.Logger) ([]string, error) {
	if serverSvc == nil || staleAfter <= 0 || ctx.Err() != nil {
		return nil, nil
	}
	marked, err := serverSvc.MarkStaleServersOffline(ctx, staleAfter)
	if err != nil {
		if logger != nil {
			logger.Error("scheduler stale server check failed", "error", err)
		}
		return nil, err
	}
	if len(marked) > 0 && logger != nil {
		logger.Info("marked stale servers offline", "count", len(marked), "server_ids", marked)
	}
	return marked, nil
}

func runScheduler(
	ctx context.Context,
	engine *operations.Engine,
	serverSvc *servers.Service,
	staleAfter time.Duration,
	workerID string,
	pollInterval time.Duration,
	logger *slog.Logger,
) error {
	if _, _, err := runStartupRecovery(ctx, engine, logger); err != nil {
		return err
	}
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}

	if _, err := runWorkerCycle(ctx, engine, workerID, logger); err != nil && ctx.Err() == nil && logger != nil {
		logger.Warn("initial scheduler worker cycle reported error", "error", err)
	}
	_, _ = runStaleServerCheck(ctx, serverSvc, staleAfter, logger)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if logger != nil {
				logger.Info("shutting down godeploy-scheduler", "worker_id", workerID)
			}
			return nil
		case <-ticker.C:
			_, _ = runWorkerCycle(ctx, engine, workerID, logger)
			_, _ = runStaleServerCheck(ctx, serverSvc, staleAfter, logger)
		}
	}
}

func defaultWorkerID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "local"
	}
	return fmt.Sprintf("scheduler-%s-%d", host, os.Getpid())
}

func main() {
	cfg, err := config.LoadControlPlaneFromEnv()
	if err != nil {
		slog.Error("failed to load scheduler configuration", "error", err)
		os.Exit(1)
	}

	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat, os.Stdout)
	if err != nil {
		slog.Error("failed to initialize logger", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	workerID := defaultWorkerID()
	auditStore := audit.NewMemoryStore()
	engine := newSchedulerEngine(operations.NewMemoryStore(), auditStore, nil)

	ca, err := servers.NewInternalCA("", 0)
	if err != nil {
		logger.Error("failed to initialize internal CA", "error", err)
		os.Exit(1)
	}
	serverSvc, err := servers.NewService(servers.ServiceConfig{
		Store:      servers.NewMemoryStore(),
		CA:         ca,
		AuditStore: auditStore,
	})
	if err != nil {
		logger.Error("failed to initialize servers service", "error", err)
		os.Exit(1)
	}

	logger.Info("starting godeploy-scheduler", "env", cfg.Env, "version", version, "worker_id", workerID)

	if err := runScheduler(ctx, engine, serverSvc, defaultStaleAfter, workerID, defaultPollInterval, logger); err != nil {
		logger.Error("scheduler exited with error", "error", err)
		os.Exit(1)
	}
}
