package main

import (
	"context"
	"encoding/json"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/logging"
	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/servers"
	"github.com/godeploy/godeploy/pkg/contracts"
)

type stubDispatcher struct {
	fn func(ctx context.Context, env contracts.OperationEnvelope, emitLog func(stream, line string), emitProgress func(step, msg string, pct int)) (contracts.OperationResult, error)
}

func (d *stubDispatcher) Dispatch(
	ctx context.Context,
	env contracts.OperationEnvelope,
	emitLog func(stream, line string),
	emitProgress func(step, msg string, pct int),
) (contracts.OperationResult, error) {
	return d.fn(ctx, env, emitLog, emitProgress)
}

func TestSchedulerRecoverOnStartupAndRunWorkerCycle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := operations.NewMemoryStore()
	auditStore := audit.NewMemoryStore()
	logger, _ := logging.New("error", "json", io.Discard)

	var dispatches atomic.Int32
	disp := &stubDispatcher{
		fn: func(_ context.Context, env contracts.OperationEnvelope, emitLog func(string, string), emitProgress func(string, string, int)) (contracts.OperationResult, error) {
			dispatches.Add(1)
			emitProgress("executing", "running "+string(env.Type), 60)
			emitLog(operations.StreamStdout, "completed "+env.OperationID)
			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateSucceeded,
				ExitCode:       0,
				Summary:        "dispatched",
			}, nil
		},
	}

	engine := newSchedulerEngine(store, auditStore, disp)

	// Seed an expired Running retryable job (server.inspect) -> should recover to Queued and run.
	past := time.Now().UTC().Add(-time.Minute)
	retryOp, created, err := store.CreateOrGetByIdempotency(ctx, operations.Operation{
		ID:             "op-recover-retry",
		OrganizationID: "org-1",
		ServerID:       "srv-1",
		OperationType:  contracts.OpServerInspect,
		IdempotencyKey: "idem-recover-retry",
		State:          contracts.JobStateRunning,
		Payload:        json.RawMessage(`{"checks":["os"]}`),
		TimeoutSeconds: 60,
		Attempt:        1,
		MaxAttempts:    3,
		Retryable:      true,
		LeaseOwner:     "dead-worker",
		LeaseExpiresAt: &past,
		CreatedAt:      past.Add(-time.Minute),
	})
	if err != nil || !created {
		t.Fatalf("seed retryable op failed: created=%v err=%v", created, err)
	}

	// Seed an expired Running non-retryable job (application.deploy) -> should be marked Unknown.
	unknownOp, created, err := store.CreateOrGetByIdempotency(ctx, operations.Operation{
		ID:             "op-recover-unknown",
		OrganizationID: "org-1",
		ServerID:       "srv-2",
		OperationType:  contracts.OpApplicationDeploy,
		IdempotencyKey: "idem-recover-unknown",
		State:          contracts.JobStateRunning,
		Payload:        json.RawMessage(`{"application_id":"app-1","image_ref":"ghcr.io/acme/app:v1","container_port":8080,"bind_loopback":true}`),
		TimeoutSeconds: 60,
		Attempt:        1,
		MaxAttempts:    1,
		Retryable:      false,
		LeaseOwner:     "dead-worker",
		LeaseExpiresAt: &past,
		CreatedAt:      past.Add(-time.Minute),
	})
	if err != nil || !created {
		t.Fatalf("seed non-retryable op failed: created=%v err=%v", created, err)
	}

	// Also enqueue a fresh queued operation via the engine.
	freshOp, created, err := engine.Enqueue(ctx, operations.CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-3",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "idem-fresh-1",
		Retryable:      true,
		MaxAttempts:    3,
		Payload:        json.RawMessage(`{"checks":["docker"]}`),
	})
	if err != nil || !created {
		t.Fatalf("enqueue fresh op failed: created=%v err=%v", created, err)
	}

	requeued, unknown, err := runStartupRecovery(ctx, engine, logger)
	if err != nil {
		t.Fatalf("runStartupRecovery failed: %v", err)
	}
	if len(requeued) != 1 || requeued[0] != retryOp.ID {
		t.Fatalf("expected [%s] requeued, got %v", retryOp.ID, requeued)
	}
	if len(unknown) != 1 || unknown[0] != unknownOp.ID {
		t.Fatalf("expected [%s] unknown, got %v", unknownOp.ID, unknown)
	}

	processed, err := runWorkerCycle(ctx, engine, "scheduler-test-1", logger)
	if err != nil {
		t.Fatalf("runWorkerCycle failed: %v", err)
	}
	if processed != 2 {
		t.Fatalf("expected 2 processed operations (recovered + fresh), got %d", processed)
	}
	if dispatches.Load() != 2 {
		t.Fatalf("expected 2 dispatches, got %d", dispatches.Load())
	}

	gotRetry, err := engine.Get(ctx, "org-1", retryOp.ID)
	if err != nil || gotRetry.State != contracts.JobStateSucceeded {
		t.Fatalf("expected recovered job Succeeded, got state=%q err=%v", gotRetry.State, err)
	}
	gotUnknown, err := engine.Get(ctx, "org-1", unknownOp.ID)
	if err != nil || gotUnknown.State != contracts.JobStateUnknown {
		t.Fatalf("expected non-retryable expired job Unknown, got state=%q err=%v", gotUnknown.State, err)
	}
	gotFresh, err := engine.Get(ctx, "org-1", freshOp.ID)
	if err != nil || gotFresh.State != contracts.JobStateSucceeded {
		t.Fatalf("expected fresh job Succeeded, got state=%q err=%v", gotFresh.State, err)
	}
}

func TestRunSchedulerLoopExitsOnCancel(t *testing.T) {
	t.Parallel()

	logger, _ := logging.New("error", "json", io.Discard)
	disp := &stubDispatcher{
		fn: func(_ context.Context, env contracts.OperationEnvelope, _ func(string, string), _ func(string, string, int)) (contracts.OperationResult, error) {
			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateSucceeded,
			}, nil
		},
	}
	engine := newSchedulerEngine(operations.NewMemoryStore(), audit.NewMemoryStore(), disp)
	op, _, err := engine.Enqueue(context.Background(), operations.CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "idem-loop-1",
		Retryable:      true,
		MaxAttempts:    2,
		Payload:        json.RawMessage(`{"checks":["os"]}`),
	})
	if err != nil {
		t.Fatalf("enqueue failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runScheduler(ctx, engine, nil, 0, "scheduler-loop-1", 10*time.Millisecond, logger)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, err := engine.Get(context.Background(), "org-1", op.ID)
		if err == nil && got.State == contracts.JobStateSucceeded {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	if err := <-done; err != nil {
		t.Fatalf("runScheduler returned unexpected error: %v", err)
	}

	got, err := engine.Get(context.Background(), "org-1", op.ID)
	if err != nil || got.State != contracts.JobStateSucceeded {
		t.Fatalf("expected job Succeeded before shutdown, got state=%q err=%v", got.State, err)
	}
}

func TestSchedulerMarksStaleServersOffline(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	logger, _ := logging.New("error", "json", io.Discard)
	now := time.Now().UTC()

	ca, err := servers.NewInternalCA("", 0)
	if err != nil {
		t.Fatalf("NewInternalCA failed: %v", err)
	}
	srvStore := servers.NewMemoryStore()
	serverSvc, err := servers.NewService(servers.ServiceConfig{
		Store: srvStore,
		CA:    ca,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	staleHB := now.Add(-5 * time.Minute)
	freshHB := now.Add(-10 * time.Second)

	staleSrv, err := srvStore.CreateServer(ctx, servers.Server{
		ID:              "srv-stale",
		OrganizationID:  "org-1",
		Name:            "stale-vps",
		Host:            "192.0.2.10",
		SSHPort:         22,
		SSHUser:         "root",
		State:           contracts.ServerStateReady,
		LastHeartbeatAt: &staleHB,
	})
	if err != nil {
		t.Fatalf("seed stale server failed: %v", err)
	}

	freshSrv, err := srvStore.CreateServer(ctx, servers.Server{
		ID:              "srv-fresh",
		OrganizationID:  "org-1",
		Name:            "fresh-vps",
		Host:            "192.0.2.11",
		SSHPort:         22,
		SSHUser:         "root",
		State:           contracts.ServerStateReady,
		LastHeartbeatAt: &freshHB,
	})
	if err != nil {
		t.Fatalf("seed fresh server failed: %v", err)
	}

	engine := newSchedulerEngine(operations.NewMemoryStore(), audit.NewMemoryStore(), nil)

	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- runScheduler(loopCtx, engine, serverSvc, time.Minute, "scheduler-stale-check", 10*time.Millisecond, logger)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, err := serverSvc.GetServer(ctx, "org-1", staleSrv.ID)
		if err == nil && got.State == contracts.ServerStateOffline {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	if err := <-done; err != nil {
		t.Fatalf("runScheduler returned error: %v", err)
	}

	gotStale, err := serverSvc.GetServer(ctx, "org-1", staleSrv.ID)
	if err != nil || gotStale.State != contracts.ServerStateOffline {
		t.Fatalf("expected stale server Offline, got state=%q err=%v", gotStale.State, err)
	}
	gotFresh, err := serverSvc.GetServer(ctx, "org-1", freshSrv.ID)
	if err != nil || gotFresh.State != contracts.ServerStateReady {
		t.Fatalf("expected fresh server Ready, got state=%q err=%v", gotFresh.State, err)
	}
}
