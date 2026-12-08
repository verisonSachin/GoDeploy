package operations

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godeploy/godeploy/internal/audit"
	"github.com/godeploy/godeploy/internal/logging"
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

func TestEnqueueDuplicateIdempotencyKey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	var dispatches atomic.Int32
	disp := &stubDispatcher{
		fn: func(_ context.Context, env contracts.OperationEnvelope, emitLog func(string, string), _ func(string, string, int)) (contracts.OperationResult, error) {
			dispatches.Add(1)
			emitLog(StreamStdout, "inspected server "+env.ServerID)
			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateSucceeded,
				ExitCode:       0,
				Summary:        "ok",
			}, nil
		},
	}

	eng := NewEngine(EngineConfig{
		Store:      store,
		Dispatcher: disp,
		AuditStore: auditStore,
	})

	req := CreateRequest{
		OrganizationID:  "org-1",
		ServerID:        "srv-1",
		Type:            contracts.OpServerInspect,
		IdempotencyKey:  "idem-inspect-1",
		Payload:         json.RawMessage(`{"host":"10.0.0.10"}`),
		CreatedByUserID: "user-1",
		ActorRole:       contracts.RoleOperator,
	}

	op1, created1, err := eng.Enqueue(ctx, req)
	if err != nil {
		t.Fatalf("first Enqueue failed: %v", err)
	}
	if !created1 {
		t.Fatal("expected first Enqueue to return created=true")
	}
	if op1.AuditEventID == "" {
		t.Fatal("expected AuditEventID to be populated on newly queued operation")
	}

	op2, created2, err := eng.Enqueue(ctx, req)
	if err != nil {
		t.Fatalf("duplicate Enqueue failed: %v", err)
	}
	if created2 {
		t.Fatal("expected duplicate Enqueue to return created=false")
	}
	if op2.ID != op1.ID {
		t.Fatalf("expected same operation ID %q, got %q", op1.ID, op2.ID)
	}

	// Cross-tenant collision with the same idempotency key must not leak the first org's operation.
	crossOrgReq := req
	crossOrgReq.OrganizationID = "org-2"
	if _, _, err := eng.Enqueue(ctx, crossOrgReq); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-org idempotency collision, got %v", err)
	}

	ran, err := eng.RunNext(ctx, "worker-1")
	if err != nil || !ran {
		t.Fatalf("expected RunNext to execute job once, ran=%v err=%v", ran, err)
	}
	ranAgain, err := eng.RunNext(ctx, "worker-1")
	if err != nil || ranAgain {
		t.Fatalf("expected queue to be empty, ranAgain=%v err=%v", ranAgain, err)
	}
	if dispatches.Load() != 1 {
		t.Fatalf("expected exactly 1 dispatch, got %d", dispatches.Load())
	}

	auditEvents, err := auditStore.ListByOrganization(ctx, "org-1", 50)
	if err != nil {
		t.Fatalf("ListByOrganization failed: %v", err)
	}
	if len(auditEvents) != 2 {
		t.Fatalf("expected exactly 2 audit events (queued + succeeded), got %d", len(auditEvents))
	}
}

func TestResourceLockSerializesSameServerAllowsDifferentServersInParallel(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()

	srv1Started := make(chan struct{})
	srv1Release := make(chan struct{})
	srv2Started := make(chan struct{})
	srv2Release := make(chan struct{})

	var mu sync.Mutex
	activeByServer := map[string]int{}
	maxConcurrentSrv1 := 0
	srv2RanWhileSrv1Held := false

	disp := &stubDispatcher{
		fn: func(_ context.Context, env contracts.OperationEnvelope, _ func(string, string), _ func(string, string, int)) (contracts.OperationResult, error) {
			mu.Lock()
			activeByServer[env.ServerID]++
			if env.ServerID == "srv-1" && activeByServer["srv-1"] > maxConcurrentSrv1 {
				maxConcurrentSrv1 = activeByServer["srv-1"]
			}
			if env.ServerID == "srv-2" && activeByServer["srv-1"] > 0 {
				srv2RanWhileSrv1Held = true
			}
			mu.Unlock()

			switch env.IdempotencyKey {
			case "lock-srv1-a":
				close(srv1Started)
				<-srv1Release
			case "lock-srv2-a":
				close(srv2Started)
				<-srv2Release
			}

			mu.Lock()
			activeByServer[env.ServerID]--
			mu.Unlock()

			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateSucceeded,
			}, nil
		},
	}

	eng := NewEngine(EngineConfig{Store: store, Dispatcher: disp})

	_, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID:  "org-1",
		ServerID:        "srv-1",
		ResourceLockKey: "server:srv-1",
		Type:            contracts.OpServerInspect,
		IdempotencyKey:  "lock-srv1-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = eng.Enqueue(ctx, CreateRequest{
		OrganizationID:  "org-1",
		ServerID:        "srv-1",
		ResourceLockKey: "server:srv-1",
		Type:            contracts.OpFirewallApply,
		IdempotencyKey:  "lock-srv1-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = eng.Enqueue(ctx, CreateRequest{
		OrganizationID:  "org-1",
		ServerID:        "srv-2",
		ResourceLockKey: "server:srv-2",
		Type:            contracts.OpServerInspect,
		IdempotencyKey:  "lock-srv2-a",
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if ran, err := eng.RunNext(ctx, "worker-1"); err != nil || !ran {
			t.Errorf("worker-1 RunNext failed: ran=%v err=%v", ran, err)
		}
	}()

	<-srv1Started

	// While srv-1 is locked by lock-srv1-a, worker-2 must skip lock-srv1-b and claim lock-srv2-a in parallel.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if ran, err := eng.RunNext(ctx, "worker-2"); err != nil || !ran {
			t.Errorf("worker-2 RunNext failed: ran=%v err=%v", ran, err)
		}
	}()

	<-srv2Started

	// No unlocked jobs remain while srv-1 and srv-2 are both held.
	ran, err := eng.RunNext(ctx, "worker-3")
	if err != nil {
		t.Fatalf("worker-3 RunNext error: %v", err)
	}
	if ran {
		t.Fatal("expected worker-3 not to claim locked srv-1 job while srv-1 is running")
	}

	close(srv2Release)
	close(srv1Release)
	wg.Wait()

	// Now that lock-srv1-a finished, lock-srv1-b can be claimed and executed.
	ran, err = eng.RunNext(ctx, "worker-1")
	if err != nil || !ran {
		t.Fatalf("expected second srv-1 job to run after lock release: ran=%v err=%v", ran, err)
	}

	if maxConcurrentSrv1 != 1 {
		t.Fatalf("expected maxConcurrentSrv1 == 1, got %d", maxConcurrentSrv1)
	}
	if !srv2RanWhileSrv1Held {
		t.Fatal("expected srv-2 operation to run in parallel while srv-1 lock was held")
	}
}

func TestOperationTimeoutFailsNonRetryableJob(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	disp := &stubDispatcher{
		fn: func(opCtx context.Context, env contracts.OperationEnvelope, _ func(string, string), _ func(string, string, int)) (contracts.OperationResult, error) {
			<-opCtx.Done()
			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateFailed,
			}, opCtx.Err()
		},
	}

	eng := NewEngine(EngineConfig{
		Store:              store,
		Dispatcher:         disp,
		AuditStore:         auditStore,
		HeartbeatInterval:  50 * time.Millisecond,
		CancelPollInterval: 50 * time.Millisecond,
	})

	op, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-1",
		Type:           contracts.OpApplicationDeploy,
		IdempotencyKey: "timeout-1",
		TimeoutSeconds: 1,
		Retryable:      false,
	})
	if err != nil {
		t.Fatal(err)
	}

	ran, err := eng.RunNext(ctx, "worker-timeout")
	if err != nil || !ran {
		t.Fatalf("RunNext failed: ran=%v err=%v", ran, err)
	}

	got, err := eng.Get(ctx, "org-1", op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != contracts.JobStateFailed {
		t.Fatalf("expected state Failed, got %s", got.State)
	}
	if got.ErrorCode != "timeout" {
		t.Fatalf("expected ErrorCode timeout, got %q", got.ErrorCode)
	}
	if got.ExitCode == 0 {
		t.Fatal("expected non-zero ExitCode on timeout failure")
	}
}

func TestRetryPolicyRetriesUpToMaxAttemptsAndEnforcesNonRetryableSafety(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()

	var retryAttempts atomic.Int32
	var nonRetryAttempts atomic.Int32

	disp := &stubDispatcher{
		fn: func(_ context.Context, env contracts.OperationEnvelope, _ func(string, string), _ func(string, string, int)) (contracts.OperationResult, error) {
			if env.IdempotencyKey == "retry-exhaust" {
				retryAttempts.Add(1)
				return contracts.OperationResult{
					OperationID:  env.OperationID,
					State:        contracts.JobStateFailed,
					ExitCode:     2,
					ErrorCode:    "transient_network",
					ErrorMessage: "connection reset",
				}, errors.New("connection reset")
			}
			nonRetryAttempts.Add(1)
			return contracts.OperationResult{
				OperationID:  env.OperationID,
				State:        contracts.JobStateFailed,
				ExitCode:     1,
				ErrorCode:    "apply_failed",
				ErrorMessage: "iptables error",
			}, errors.New("iptables error")
		},
	}

	eng := NewEngine(EngineConfig{Store: store, Dispatcher: disp})

	retryOp, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "retry-exhaust",
		Retryable:      true,
		MaxAttempts:    3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if retryOp.MaxAttempts != 3 {
		t.Fatalf("expected MaxAttempts=3, got %d", retryOp.MaxAttempts)
	}

	// Destructive / non-retryable operations must be clamped to non-retryable and MaxAttempts=1
	// even if caller supplies Retryable=true and MaxAttempts=5.
	nonRetryOp, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-2",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "non-retry-firewall",
		Retryable:      true,
		MaxAttempts:    5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if nonRetryOp.Retryable {
		t.Fatal("expected destructive OpFirewallApply to be clamped to Retryable=false")
	}
	if nonRetryOp.MaxAttempts != 1 {
		t.Fatalf("expected non-retryable MaxAttempts clamped to 1, got %d", nonRetryOp.MaxAttempts)
	}

	// Drain queue.
	for {
		ran, err := eng.RunNext(ctx, "worker-retry")
		if err != nil {
			t.Fatal(err)
		}
		if !ran {
			break
		}
	}

	if retryAttempts.Load() != 3 {
		t.Fatalf("expected 3 attempts for retryable job, got %d", retryAttempts.Load())
	}
	if nonRetryAttempts.Load() != 1 {
		t.Fatalf("expected 1 attempt for non-retryable job, got %d", nonRetryAttempts.Load())
	}

	gotRetry, _ := eng.Get(ctx, "org-1", retryOp.ID)
	if gotRetry.State != contracts.JobStateFailed || gotRetry.Attempt != 3 {
		t.Fatalf("expected retryOp Failed after 3 attempts, got state=%s attempt=%d", gotRetry.State, gotRetry.Attempt)
	}
	gotNonRetry, _ := eng.Get(ctx, "org-1", nonRetryOp.ID)
	if gotNonRetry.State != contracts.JobStateFailed || gotNonRetry.Attempt != 1 {
		t.Fatalf("expected nonRetryOp Failed after 1 attempt, got state=%s attempt=%d", gotNonRetry.State, gotNonRetry.Attempt)
	}
}

func TestCancelQueuedAndRunningOperations(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	runningStarted := make(chan struct{})
	runningCtxCancelled := make(chan struct{})

	disp := &stubDispatcher{
		fn: func(opCtx context.Context, env contracts.OperationEnvelope, _ func(string, string), _ func(string, string, int)) (contracts.OperationResult, error) {
			close(runningStarted)
			<-opCtx.Done()
			close(runningCtxCancelled)
			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateCancelled,
			}, opCtx.Err()
		},
	}

	eng := NewEngine(EngineConfig{
		Store:              store,
		Dispatcher:         disp,
		AuditStore:         auditStore,
		HeartbeatInterval:  50 * time.Millisecond,
		CancelPollInterval: 20 * time.Millisecond,
	})

	// 1. Queued job transitions immediately to Cancelled.
	queuedOp, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "cancel-queued",
	})
	if err != nil {
		t.Fatal(err)
	}
	cancelledQueued, err := eng.Cancel(ctx, "org-1", queuedOp.ID)
	if err != nil {
		t.Fatalf("Cancel queued failed: %v", err)
	}
	if cancelledQueued.State != contracts.JobStateCancelled {
		t.Fatalf("expected Cancelled state for queued job, got %s", cancelledQueued.State)
	}

	// Ensure cancelled queued job is never claimed by a worker.
	ran, err := eng.RunNext(ctx, "worker-1")
	if err != nil || ran {
		t.Fatalf("expected cancelled job not to run, ran=%v err=%v", ran, err)
	}

	// 2. Running job gets CancelRequestedAt and cancels opCtx cleanly.
	runningOp, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-1",
		Type:           contracts.OpApplicationDeploy,
		IdempotencyKey: "cancel-running",
		TimeoutSeconds: 30,
	})
	if err != nil {
		t.Fatal(err)
	}

	doneRun := make(chan error, 1)
	go func() {
		_, err := eng.RunNext(ctx, "worker-1")
		doneRun <- err
	}()

	<-runningStarted
	flagged, err := eng.Cancel(ctx, "org-1", runningOp.ID)
	if err != nil {
		t.Fatalf("Cancel running failed: %v", err)
	}
	if flagged.CancelRequestedAt == nil {
		t.Fatal("expected CancelRequestedAt to be set on running job")
	}

	<-runningCtxCancelled
	if err := <-doneRun; err != nil {
		t.Fatalf("RunNext returned error: %v", err)
	}

	finalOp, err := eng.Get(ctx, "org-1", runningOp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if finalOp.State != contracts.JobStateCancelled {
		t.Fatalf("expected final state Cancelled, got %s", finalOp.State)
	}
}

func TestRecoverOnStartupHandlesExpiredLeasesSafely(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	baseTime := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	var currentTime atomic.Pointer[time.Time]
	currentTime.Store(&baseTime)

	eng := NewEngine(EngineConfig{
		Store:         store,
		AuditStore:    auditStore,
		LeaseDuration: 30 * time.Second,
		Now: func() time.Time {
			return *currentTime.Load()
		},
	})

	// Non-retryable running job with expired lease -> must become Unknown (never re-run blindly).
	nonRetryOp, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-1",
		Type:           contracts.OpBackupRestore,
		IdempotencyKey: "crash-non-retry",
		Retryable:      false,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Retryable running job with expired lease -> must become Queued.
	retryOp, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-2",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "crash-retry",
		Retryable:      true,
		MaxAttempts:    3,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Claim both operations to simulate active workers crashing mid-flight.
	if _, claimed, err := store.ClaimNextQueued(ctx, "dead-worker-1", 30*time.Second, baseTime); err != nil || !claimed {
		t.Fatalf("claim 1 failed: claimed=%v err=%v", claimed, err)
	}
	if _, claimed, err := store.ClaimNextQueued(ctx, "dead-worker-2", 30*time.Second, baseTime); err != nil || !claimed {
		t.Fatalf("claim 2 failed: claimed=%v err=%v", claimed, err)
	}

	// Advance time past lease expiration.
	afterCrash := baseTime.Add(45 * time.Second)
	currentTime.Store(&afterCrash)

	// Active running job with fresh lease must NOT be recovered.
	freshOp, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-3",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "healthy-job",
		Retryable:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, claimed, err := store.ClaimNextQueued(ctx, "live-worker", 30*time.Second, afterCrash); err != nil || !claimed {
		t.Fatalf("claim 3 failed: claimed=%v err=%v", claimed, err)
	}

	requeued, markedUnknown, err := eng.RecoverOnStartup(ctx)
	if err != nil {
		t.Fatalf("RecoverOnStartup failed: %v", err)
	}
	if len(requeued) != 1 || requeued[0] != retryOp.ID {
		t.Fatalf("expected [%s] requeued, got %v", retryOp.ID, requeued)
	}
	if len(markedUnknown) != 1 || markedUnknown[0] != nonRetryOp.ID {
		t.Fatalf("expected [%s] markedUnknown, got %v", nonRetryOp.ID, markedUnknown)
	}

	gotNonRetry, _ := eng.Get(ctx, "org-1", nonRetryOp.ID)
	if gotNonRetry.State != contracts.JobStateUnknown {
		t.Fatalf("expected Unknown state for crashed non-retryable op, got %s", gotNonRetry.State)
	}

	gotRetry, _ := eng.Get(ctx, "org-1", retryOp.ID)
	if gotRetry.State != contracts.JobStateQueued {
		t.Fatalf("expected Queued state for crashed retryable op, got %s", gotRetry.State)
	}

	gotFresh, _ := eng.Get(ctx, "org-1", freshOp.ID)
	if gotFresh.State != contracts.JobStateRunning {
		t.Fatalf("expected healthy op to stay Running, got %s", gotFresh.State)
	}

	logs, err := eng.ListLogs(ctx, "org-1", nonRetryOp.ID, 0)
	if err != nil || len(logs) == 0 {
		t.Fatalf("expected recovery system log on non-retryable op, logs=%v err=%v", logs, err)
	}
}

func TestSecretRedactionInInputLogsAndAuditEvents(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	secretToken := "ghp_SuperSecretGitHubToken99999"
	secretPass := "UltraSecretDBPass!123"
	secretPEM := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----"

	disp := &stubDispatcher{
		fn: func(_ context.Context, env contracts.OperationEnvelope, emitLog func(string, string), _ func(string, string, int)) (contracts.OperationResult, error) {
			emitLog(StreamStdout, "cloning with token="+secretToken)
			emitLog(StreamStderr, "failed auth password="+secretPass+" secret=inline_secret")
			emitLog(StreamStdout, "loaded key: "+secretPEM)
			emitLog(StreamStdout, "url https://x-access-token:"+secretToken+"@github.com/acme/repo.git")
			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateSucceeded,
				Summary:        "deployed with token=" + secretToken,
			}, nil
		},
	}

	eng := NewEngine(EngineConfig{
		Store:      store,
		Dispatcher: disp,
		AuditStore: auditStore,
	})

	payload, _ := json.Marshal(map[string]any{
		"repo_url":    "https://github.com/acme/repo.git",
		"api_token":   secretToken,
		"db_password": secretPass,
		"nested": map[string]any{
			"ssh_private_key": secretPEM,
			"region":          "us-east-1",
		},
	})

	op, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-1",
		Type:           contracts.OpApplicationDeploy,
		IdempotencyKey: "redact-1",
		Payload:        payload,
		// Attempt to shadow payload secrets and add an extra secret param:
		ParamsForRedaction: map[string]any{
			"api_token":    "harmless-shadow-attempt",
			"extra_secret": "extra_secret_value",
			"extra_tag":    "v1.2.3",
		},
		CreatedByUserID: "user-1",
		ActorRole:       contracts.RoleDeveloper,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify API JSON serialization omits raw Payload (json:"-").
	summaryJSON, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{secretToken, secretPass, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU="} {
		if strings.Contains(string(summaryJSON), secret) {
			t.Fatalf("serialized operation leaked secret %q: %s", secret, string(summaryJSON))
		}
	}

	if op.RedactedInput["api_token"] != logging.RedactedPlaceholder {
		t.Fatalf("expected api_token redacted (not shadowed by ParamsForRedaction), got %v", op.RedactedInput["api_token"])
	}
	if op.RedactedInput["extra_secret"] != logging.RedactedPlaceholder {
		t.Fatalf("expected extra_secret from ParamsForRedaction redacted, got %v", op.RedactedInput["extra_secret"])
	}
	if op.RedactedInput["extra_tag"] != "v1.2.3" {
		t.Fatalf("expected extra_tag merged from ParamsForRedaction, got %v", op.RedactedInput["extra_tag"])
	}
	if op.RedactedInput["db_password"] != logging.RedactedPlaceholder {
		t.Fatalf("expected db_password redacted, got %v", op.RedactedInput["db_password"])
	}
	nested, ok := op.RedactedInput["nested"].(map[string]any)
	if !ok || nested["ssh_private_key"] != logging.RedactedPlaceholder {
		t.Fatalf("expected nested ssh_private_key redacted, got %v", op.RedactedInput["nested"])
	}

	if ran, err := eng.RunNext(ctx, "worker-1"); err != nil || !ran {
		t.Fatalf("RunNext failed: ran=%v err=%v", ran, err)
	}

	logs, err := eng.ListLogs(ctx, "org-1", op.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range logs {
		for _, secret := range []string{secretToken, secretPass, "inline_secret", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=", "PRIVATE KEY"} {
			if strings.Contains(l.Line, secret) {
				t.Fatalf("operation log leaked secret %q in line %q", secret, l.Line)
			}
		}
	}

	events, err := auditStore.ListByOrganization(ctx, "org-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 {
		t.Fatalf("expected at least 2 audit events, got %d", len(events))
	}
	rawAudit, _ := json.Marshal(events)
	for _, secret := range []string{secretToken, secretPass, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU="} {
		if strings.Contains(string(rawAudit), secret) {
			t.Fatalf("audit events leaked secret %q: %s", secret, string(rawAudit))
		}
	}
}

func TestEnqueueValidationAndTimeoutBounds(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	eng := NewEngine(EngineConfig{
		PayloadValidator: func(opType contracts.OperationType, payload json.RawMessage) error {
			if opType == contracts.OpFirewallApply && len(payload) == 0 {
				return errors.New("firewall payload required")
			}
			return nil
		},
	})

	if _, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		Type:           contracts.OperationType("shell.exec"),
		IdempotencyKey: "bad-op",
	}); !errors.Is(err, ErrInvalidOperation) {
		t.Fatalf("expected ErrInvalidOperation, got %v", err)
	}

	if _, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "",
	}); !errors.Is(err, ErrInvalidIdempotencyKey) {
		t.Fatalf("expected ErrInvalidIdempotencyKey, got %v", err)
	}

	if _, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "missing-payload",
	}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload from PayloadValidator, got %v", err)
	}

	opDefault, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "default-timeout",
	})
	if err != nil {
		t.Fatal(err)
	}
	if opDefault.TimeoutSeconds != DefaultTimeoutSeconds {
		t.Fatalf("expected default timeout %d, got %d", DefaultTimeoutSeconds, opDefault.TimeoutSeconds)
	}

	opClamped, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "clamped-timeout",
		TimeoutSeconds: 99999,
	})
	if err != nil {
		t.Fatal(err)
	}
	if opClamped.TimeoutSeconds != MaxTimeoutSeconds {
		t.Fatalf("expected clamped timeout %d, got %d", MaxTimeoutSeconds, opClamped.TimeoutSeconds)
	}
}

func TestLeaseFencingPreventsSlowWorkerOverwritingUnknown(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	baseTime := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	var currentTime atomic.Pointer[time.Time]
	currentTime.Store(&baseTime)

	dispatchStarted := make(chan struct{})
	releaseSlowWorker := make(chan struct{})

	disp := &stubDispatcher{
		fn: func(_ context.Context, env contracts.OperationEnvelope, _ func(string, string), _ func(string, string, int)) (contracts.OperationResult, error) {
			close(dispatchStarted)
			<-releaseSlowWorker
			return contracts.OperationResult{
				OperationID:    env.OperationID,
				IdempotencyKey: env.IdempotencyKey,
				State:          contracts.JobStateSucceeded,
				ExitCode:       0,
				Summary:        "slow worker finished late",
			}, nil
		},
	}

	eng := NewEngine(EngineConfig{
		Store:              store,
		Dispatcher:         disp,
		AuditStore:         auditStore,
		LeaseDuration:      10 * time.Second,
		HeartbeatInterval:  1 * time.Hour, // Disable heartbeat renewal during test so lease expires cleanly.
		CancelPollInterval: 1 * time.Hour,
		Now: func() time.Time {
			return *currentTime.Load()
		},
	})

	op, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID:  "org-1",
		ServerID:        "srv-1",
		Type:            contracts.OpBackupRestore,
		IdempotencyKey:  "fencing-1",
		Retryable:       false,
		TimeoutSeconds:  60,
		CreatedByUserID: "user-1",
		ActorRole:       contracts.RoleOperator,
	})
	if err != nil {
		t.Fatal(err)
	}

	type runResult struct {
		ran bool
		err error
	}
	runCh := make(chan runResult, 1)
	go func() {
		ran, err := eng.RunNext(ctx, "slow-worker")
		runCh <- runResult{ran: ran, err: err}
	}()

	<-dispatchStarted

	// Advance clock past lease expiry and run startup recovery -> marks operation Unknown.
	expiredTime := baseTime.Add(30 * time.Second)
	currentTime.Store(&expiredTime)

	requeued, markedUnknown, err := eng.RecoverOnStartup(ctx)
	if err != nil {
		t.Fatalf("RecoverOnStartup failed: %v", err)
	}
	if len(requeued) != 0 || len(markedUnknown) != 1 || markedUnknown[0] != op.ID {
		t.Fatalf("expected [%s] markedUnknown, got requeued=%v unknown=%v", op.ID, requeued, markedUnknown)
	}

	// Now allow slow worker to finish and try to Complete the operation.
	close(releaseSlowWorker)
	res := <-runCh
	if !res.ran {
		t.Fatal("expected slow worker to report ran=true")
	}
	if !errors.Is(res.err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost from fenced slow worker, got %v", res.err)
	}

	// Operation state must stay Unknown and never be overwritten to Succeeded.
	got, err := eng.Get(ctx, "org-1", op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != contracts.JobStateUnknown {
		t.Fatalf("expected state to remain Unknown after fenced completion, got %s", got.State)
	}

	// Audit log must contain queued + recovered_unknown, and MUST NOT contain operation.succeeded.
	events, err := auditStore.ListByOrganization(ctx, "org-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.Action == "operation.succeeded" {
			t.Fatalf("unexpected operation.succeeded audit event after ErrLeaseLost: %+v", ev)
		}
	}
}

func TestClaimForServerAndRecordAgentResult(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	baseTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	eng := NewEngine(EngineConfig{
		Store:         store,
		AuditStore:    auditStore,
		LeaseDuration: 30 * time.Second,
		Now: func() time.Time {
			return baseTime
		},
	})

	// Enqueue one job for srv-1 and two jobs for srv-2 (second srv-2 job shares resource lock).
	opSrv1, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID:  "org-1",
		ServerID:        "srv-1",
		Type:            contracts.OpServerInspect,
		IdempotencyKey:  "agent-srv1-1",
		Payload:         json.RawMessage(`{"include_docker":true}`),
		CreatedByUserID: "user-1",
		ActorRole:       contracts.RoleOperator,
	})
	if err != nil {
		t.Fatal(err)
	}
	opSrv2First, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID:  "org-1",
		ServerID:        "srv-2",
		Type:            contracts.OpServerInspect,
		IdempotencyKey:  "agent-srv2-1",
		Retryable:       true,
		MaxAttempts:     2,
		CreatedByUserID: "user-1",
		ActorRole:       contracts.RoleOperator,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = eng.Enqueue(ctx, CreateRequest{
		OrganizationID:  "org-1",
		ServerID:        "srv-2",
		Type:            contracts.OpFirewallApply,
		IdempotencyKey:  "agent-srv2-2",
		CreatedByUserID: "user-1",
		ActorRole:       contracts.RoleOperator,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Polling for srv-2 must only claim srv-2's first job, never srv-1's job.
	env2, claimed2, ok, err := eng.ClaimForServer(ctx, "srv-2")
	if err != nil || !ok {
		t.Fatalf("ClaimForServer(srv-2) failed: ok=%v err=%v", ok, err)
	}
	if claimed2.ID != opSrv2First.ID || env2.OperationID != opSrv2First.ID || env2.ServerID != "srv-2" {
		t.Fatalf("claimed wrong job for srv-2: claimed=%+v env=%+v", claimed2, env2)
	}
	if claimed2.LeaseOwner != "agent:srv-2" {
		t.Fatalf("expected LeaseOwner agent:srv-2, got %q", claimed2.LeaseOwner)
	}

	// Polling srv-2 again while srv-2's lock is held must return ok=false (not claim agent-srv2-2 or srv-1).
	if _, _, okAgain, err := eng.ClaimForServer(ctx, "srv-2"); err != nil || okAgain {
		t.Fatalf("expected second ClaimForServer(srv-2) to respect resource lock, ok=%v err=%v", okAgain, err)
	}

	// Polling srv-1 succeeds independently.
	env1, claimed1, ok, err := eng.ClaimForServer(ctx, "srv-1")
	if err != nil || !ok {
		t.Fatalf("ClaimForServer(srv-1) failed: ok=%v err=%v", ok, err)
	}
	if claimed1.ID != opSrv1.ID || env1.OperationID != opSrv1.ID {
		t.Fatalf("claimed wrong job for srv-1: %+v", claimed1)
	}

	// Cross-server result submission must be rejected with ErrNotFound and leave opSrv1 Running.
	if _, err := eng.RecordAgentResult(ctx, "srv-2", opSrv1.ID, contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID: opSrv1.ID,
			State:       contracts.JobStateSucceeded,
			ExitCode:    0,
		},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-server RecordAgentResult, got %v", err)
	}

	// Valid success report for srv-1 redacts secrets in logs and marks Succeeded.
	secret := "ghp_AgentLogSecretToken12345"
	doneSrv1, err := eng.RecordAgentResult(ctx, "srv-1", opSrv1.ID, contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID:    opSrv1.ID,
			IdempotencyKey: opSrv1.IdempotencyKey,
			State:          contracts.JobStateSucceeded,
			ExitCode:       0,
			Summary:        "inspect ok",
			CompletedAt:    baseTime.Add(2 * time.Second),
		},
		Logs: []contracts.OperationLogChunk{
			{OperationID: opSrv1.ID, Sequence: 1, Stream: "stdout", Line: "docker check token=" + secret},
		},
		Events: []contracts.OperationProgressEvent{
			{OperationID: opSrv1.ID, Sequence: 1, Step: "inspect", Message: "checked host", Percent: 80},
		},
	})
	if err != nil {
		t.Fatalf("RecordAgentResult(srv-1) failed: %v", err)
	}
	if doneSrv1.State != contracts.JobStateSucceeded {
		t.Fatalf("expected Succeeded, got %s", doneSrv1.State)
	}

	logs1, err := eng.ListLogs(ctx, "org-1", opSrv1.ID, 0)
	if err != nil || len(logs1) < 2 {
		t.Fatalf("expected logs on srv-1 op, logs=%v err=%v", logs1, err)
	}
	for _, l := range logs1 {
		if strings.Contains(l.Line, secret) {
			t.Fatalf("agent log leaked secret in %q", l.Line)
		}
	}

	// Failure report for retryable srv-2 op on attempt 1/2 must requeue it.
	requeuedSrv2, err := eng.RecordAgentResult(ctx, "srv-2", opSrv2First.ID, contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID:  opSrv2First.ID,
			State:        contracts.JobStateFailed,
			ExitCode:     1,
			ErrorCode:    "agent_io",
			ErrorMessage: "transient read error",
		},
	})
	if err != nil {
		t.Fatalf("RecordAgentResult(srv-2 retryable failure) failed: %v", err)
	}
	if requeuedSrv2.State != contracts.JobStateQueued || requeuedSrv2.Attempt != 1 {
		t.Fatalf("expected Queued with Attempt=1 after retryable failure, got state=%s attempt=%d", requeuedSrv2.State, requeuedSrv2.Attempt)
	}
}

func TestRecordAgentResultLeaseFencedAfterRecoveryToUnknown(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	baseTime := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)
	var currentTime atomic.Pointer[time.Time]
	currentTime.Store(&baseTime)

	eng := NewEngine(EngineConfig{
		Store:         store,
		AuditStore:    auditStore,
		LeaseDuration: 15 * time.Second,
		Now: func() time.Time {
			return *currentTime.Load()
		},
	})

	op, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-9",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "agent-fencing-1",
		Retryable:      false,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, ok, err := eng.ClaimForServer(ctx, "srv-9"); err != nil || !ok {
		t.Fatalf("ClaimForServer failed: ok=%v err=%v", ok, err)
	}

	// Agent disconnects past lease expiry; startup recovery marks the non-retryable op Unknown.
	expired := baseTime.Add(30 * time.Second)
	currentTime.Store(&expired)

	_, markedUnknown, err := eng.RecoverOnStartup(ctx)
	if err != nil || len(markedUnknown) != 1 || markedUnknown[0] != op.ID {
		t.Fatalf("expected op marked Unknown, markedUnknown=%v err=%v", markedUnknown, err)
	}

	// Reconnected agent reports delayed success -> must fail with ErrLeaseLost and not overwrite Unknown.
	_, err = eng.RecordAgentResult(ctx, "srv-9", op.ID, contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID: op.ID,
			State:       contracts.JobStateSucceeded,
			ExitCode:    0,
			Summary:     "delayed finish",
		},
	})
	if !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost for stale agent result, got %v", err)
	}

	got, err := eng.Get(ctx, "org-1", op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != contracts.JobStateUnknown {
		t.Fatalf("expected state to remain Unknown, got %s", got.State)
	}

	events, err := auditStore.ListByOrganization(ctx, "org-1", 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.Action == "operation.succeeded" {
			t.Fatalf("unexpected operation.succeeded audit event after ErrLeaseLost: %+v", ev)
		}
	}
}

func TestRenewServerLeasesPreventsFalseExpiry(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	baseTime := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	var currentTime atomic.Pointer[time.Time]
	currentTime.Store(&baseTime)

	eng := NewEngine(EngineConfig{
		Store:         store,
		AuditStore:    auditStore,
		LeaseDuration: 30 * time.Second,
		Now: func() time.Time {
			return *currentTime.Load()
		},
	})

	op, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-hb",
		Type:           contracts.OpApplicationDeploy,
		IdempotencyKey: "hb-long-op",
		TimeoutSeconds: 600,
		Retryable:      false,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, ok, err := eng.ClaimForServer(ctx, "srv-hb"); err != nil || !ok {
		t.Fatalf("ClaimForServer failed: ok=%v err=%v", ok, err)
	}

	// Simulate heartbeats at +20s and +40s, extending lease beyond initial 30s deadline.
	t20 := baseTime.Add(20 * time.Second)
	currentTime.Store(&t20)
	if err := eng.RenewServerLeases(ctx, "srv-hb"); err != nil {
		t.Fatalf("RenewServerLeases at +20s failed: %v", err)
	}

	t40 := baseTime.Add(40 * time.Second)
	currentTime.Store(&t40)
	if err := eng.RenewServerLeases(ctx, "srv-hb"); err != nil {
		t.Fatalf("RenewServerLeases at +40s failed: %v", err)
	}

	// RecoverOnStartup at +45s must NOT mark the active renewed operation Unknown (lease expires at +70s).
	t45 := baseTime.Add(45 * time.Second)
	currentTime.Store(&t45)
	requeued, markedUnknown, err := eng.RecoverOnStartup(ctx)
	if err != nil {
		t.Fatalf("RecoverOnStartup failed: %v", err)
	}
	if len(requeued) != 0 || len(markedUnknown) != 0 {
		t.Fatalf("expected active renewed lease not to be recovered, requeued=%v unknown=%v", requeued, markedUnknown)
	}

	got, err := eng.Get(ctx, "org-1", op.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != contracts.JobStateRunning || got.HeartbeatAt == nil || !got.HeartbeatAt.Equal(t40) {
		t.Fatalf("expected Running op with HeartbeatAt=%v, got state=%s hb=%v", t40, got.State, got.HeartbeatAt)
	}

	doneOp, err := eng.RecordAgentResult(ctx, "srv-hb", op.ID, contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID: op.ID,
			State:       contracts.JobStateSucceeded,
			ExitCode:    0,
			Summary:     "deploy completed after 45s",
			CompletedAt: t45,
		},
	})
	if err != nil {
		t.Fatalf("RecordAgentResult after lease renewal failed: %v", err)
	}
	if doneOp.State != contracts.JobStateSucceeded {
		t.Fatalf("expected Succeeded, got %s", doneOp.State)
	}
}

func TestRecordAgentResultFailsOnNonZeroExitCodeOrErrorCode(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemoryStore()
	auditStore := audit.NewMemoryStore()

	eng := NewEngine(EngineConfig{
		Store:      store,
		AuditStore: auditStore,
	})

	opExit, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-exit",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "exit-nonzero-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := eng.ClaimForServer(ctx, "srv-exit"); err != nil || !ok {
		t.Fatalf("ClaimForServer(srv-exit) failed: ok=%v err=%v", ok, err)
	}

	// Agent reports State=Succeeded but ExitCode=2 -> must fail, never succeed.
	gotExit, err := eng.RecordAgentResult(ctx, "srv-exit", opExit.ID, contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID: opExit.ID,
			State:       contracts.JobStateSucceeded,
			ExitCode:    2,
			Summary:     "ufw exited 2",
		},
	})
	if err != nil {
		t.Fatalf("RecordAgentResult failed: %v", err)
	}
	if gotExit.State != contracts.JobStateFailed || gotExit.ExitCode != 2 {
		t.Fatalf("expected Failed with ExitCode=2, got state=%s exit=%d", gotExit.State, gotExit.ExitCode)
	}

	opErrCode, _, err := eng.Enqueue(ctx, CreateRequest{
		OrganizationID: "org-1",
		ServerID:       "srv-errcode",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "errcode-present-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := eng.ClaimForServer(ctx, "srv-errcode"); err != nil || !ok {
		t.Fatalf("ClaimForServer(srv-errcode) failed: ok=%v err=%v", ok, err)
	}

	// Agent reports State=Succeeded with ErrorCode set -> must fail.
	gotErrCode, err := eng.RecordAgentResult(ctx, "srv-errcode", opErrCode.ID, contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID:  opErrCode.ID,
			State:        contracts.JobStateSucceeded,
			ExitCode:     0,
			ErrorCode:    "partial_failure",
			ErrorMessage: "reload skipped",
		},
	})
	if err != nil {
		t.Fatalf("RecordAgentResult failed: %v", err)
	}
	if gotErrCode.State != contracts.JobStateFailed || gotErrCode.ErrorCode != "partial_failure" {
		t.Fatalf("expected Failed with ErrorCode=partial_failure, got state=%s errCode=%q", gotErrCode.State, gotErrCode.ErrorCode)
	}
}
