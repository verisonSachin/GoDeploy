package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
	"github.com/godeploy/godeploy/services/agent/internal/adapters"
	"github.com/godeploy/godeploy/services/agent/internal/client"
	"github.com/godeploy/godeploy/services/agent/internal/executor"
	"github.com/godeploy/godeploy/services/agent/internal/state"
)

func TestExecutorRejectsDisallowedAndDeduplicatesIdempotencyKey(t *testing.T) {
	exec := executor.New()
	calls := 0
	exec.Register(contracts.OpFirewallApply, func(_ context.Context, env contracts.OperationEnvelope) (contracts.OperationResult, error) {
		calls++
		return contracts.OperationResult{
			State:   contracts.JobStateSucceeded,
			Summary: "applied",
		}, nil
	})

	now := time.Now().UTC()
	env := contracts.OperationEnvelope{
		OperationID:    "op-1",
		ServerID:       "srv-1",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "idem-key-1",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(time.Minute),
		Payload:        json.RawMessage(`{"rules":[{"direction":"in","action":"allow","protocol":"tcp","port":22,"source_cidr":"","ipv6":false,"description":"ssh"}],"preserve_ssh_port":22}`),
	}

	res1, err := exec.Execute(context.Background(), env)
	if err != nil {
		t.Fatalf("first execute failed: %v", err)
	}
	res2, err := exec.Execute(context.Background(), env)
	if err != nil {
		t.Fatalf("duplicate execute failed: %v", err)
	}
	if calls != 1 || res1.Summary != res2.Summary {
		t.Fatalf("expected exactly 1 execution due to idempotency, got calls=%d", calls)
	}

	bad := env
	bad.Type = contracts.OperationType("shell.raw")
	if _, err := exec.Execute(context.Background(), bad); err == nil {
		t.Fatal("expected unallowlisted operation to be rejected")
	}
}

func TestExecutorRejectsInvalidPayloadSchemas(t *testing.T) {
	exec := executor.New()
	var handlerCalled bool
	exec.Register(contracts.OpFirewallApply, func(_ context.Context, _ contracts.OperationEnvelope) (contracts.OperationResult, error) {
		handlerCalled = true
		return contracts.OperationResult{State: contracts.JobStateSucceeded}, nil
	})
	exec.Register(contracts.OpApplicationDeploy, func(_ context.Context, _ contracts.OperationEnvelope) (contracts.OperationResult, error) {
		handlerCalled = true
		return contracts.OperationResult{State: contracts.JobStateSucceeded}, nil
	})

	now := time.Now().UTC()

	// Valid envelope, but firewall.apply payload lacks SSH preservation -> must be rejected before handler.
	invalidFirewall := contracts.OperationEnvelope{
		OperationID:    "op-fw-bad",
		ServerID:       "srv-1",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "idem-fw-bad",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(time.Minute),
		Payload:        json.RawMessage(`{"rules":[{"direction":"in","action":"allow","protocol":"tcp","port":80,"source_cidr":"","ipv6":false,"description":"http"}],"preserve_ssh_port":0}`),
	}
	if err := invalidFirewall.Validate(now); err != nil {
		t.Fatalf("expected envelope itself to be valid, got %v", err)
	}
	if _, err := exec.Execute(context.Background(), invalidFirewall); err == nil {
		t.Fatal("expected firewall.apply payload missing SSH preservation to be rejected")
	}
	if handlerCalled {
		t.Fatal("handler must not be invoked when payload schema validation fails")
	}

	// Valid envelope, but application.deploy payload sets bind_loopback=false -> must be rejected.
	invalidDeploy := contracts.OperationEnvelope{
		OperationID:    "op-deploy-bad",
		ServerID:       "srv-1",
		Type:           contracts.OpApplicationDeploy,
		IdempotencyKey: "idem-deploy-bad",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(time.Minute),
		Payload:        json.RawMessage(`{"application_id":"app-1","image_ref":"ghcr.io/acme/app:v1","container_port":8080,"bind_loopback":false}`),
	}
	if _, err := exec.Execute(context.Background(), invalidDeploy); err == nil {
		t.Fatal("expected application.deploy with bind_loopback=false to be rejected")
	}
	if handlerCalled {
		t.Fatal("handler must not be invoked for invalid deploy payload")
	}

	// Unknown field in server.inspect payload -> must be rejected.
	invalidInspect := contracts.OperationEnvelope{
		OperationID:    "op-inspect-bad",
		ServerID:       "srv-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "idem-inspect-bad",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(time.Minute),
		Payload:        json.RawMessage(`{"checks":["os"],"shell":"rm -rf /"}`),
	}
	if _, err := exec.Execute(context.Background(), invalidInspect); err == nil {
		t.Fatal("expected server.inspect with unknown field to be rejected")
	}
}

func TestExecutorExecuteWithHooksStreamsLogsAndProgress(t *testing.T) {
	exec := executor.New()
	now := time.Now().UTC()

	var logs []string
	var steps []string
	res, err := exec.ExecuteWithHooks(context.Background(), contracts.OperationEnvelope{
		OperationID:    "op-inspect-1",
		ServerID:       "srv-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "idem-inspect-hooks-1",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(time.Minute),
		Payload:        json.RawMessage(`{"checks":["os","docker"]}`),
	}, executor.ExecutionHooks{
		OnLog: func(stream, line string) {
			logs = append(logs, stream+":"+line)
		},
		OnProgress: func(step, _ string, _ int) {
			steps = append(steps, step)
		},
	})
	if err != nil {
		t.Fatalf("ExecuteWithHooks failed: %v", err)
	}
	if res.State != contracts.JobStateSucceeded {
		t.Fatalf("expected Succeeded, got %q", res.State)
	}
	if len(logs) == 0 {
		t.Fatal("expected OnLog hook to receive at least one log line")
	}
	if len(steps) < 2 {
		t.Fatalf("expected OnProgress hook to receive lifecycle steps, got %v", steps)
	}
}

func TestExecutorAgentRestartRecoveryWithJournal(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	journalPath := filepath.Join(t.TempDir(), "agent_state.json")
	j1, err := state.LoadJournal(journalPath)
	if err != nil {
		t.Fatalf("LoadJournal 1: %v", err)
	}

	var handlerCalls atomic.Int32
	exec1 := executor.NewWithJournal(j1)
	exec1.Register(contracts.OpFirewallApply, func(_ context.Context, _ contracts.OperationEnvelope) (contracts.OperationResult, error) {
		handlerCalls.Add(1)
		return contracts.OperationResult{
			State:   contracts.JobStateSucceeded,
			Summary: "firewall updated once",
		}, nil
	})

	now := time.Now().UTC()
	env := contracts.OperationEnvelope{
		OperationID:    "op-restart-1",
		ServerID:       "srv-1",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "idem-restart-1",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        json.RawMessage(`{"rules":[{"direction":"in","action":"allow","protocol":"tcp","port":22,"source_cidr":"","ipv6":false,"description":"ssh"}],"preserve_ssh_port":22}`),
	}
	signed, err := contracts.SignOperationEnvelope(env, "cp-key-1", priv)
	if err != nil {
		t.Fatalf("SignOperationEnvelope: %v", err)
	}

	res1, err := exec1.ExecuteSigned(context.Background(), signed, pub, executor.ExecutionHooks{})
	if err != nil {
		t.Fatalf("first ExecuteSigned failed: %v", err)
	}

	// Simulate agent process restart: new Journal loaded from same file, new Executor.
	j2, err := state.LoadJournal(journalPath)
	if err != nil {
		t.Fatalf("LoadJournal 2: %v", err)
	}
	exec2 := executor.NewWithJournal(j2)
	exec2.Register(contracts.OpFirewallApply, func(_ context.Context, _ contracts.OperationEnvelope) (contracts.OperationResult, error) {
		handlerCalls.Add(1)
		return contracts.OperationResult{
			State:   contracts.JobStateSucceeded,
			Summary: "must not re-run",
		}, nil
	})

	res2, err := exec2.ExecuteSigned(context.Background(), signed, pub, executor.ExecutionHooks{})
	if err != nil {
		t.Fatalf("duplicate ExecuteSigned after restart failed: %v", err)
	}
	if handlerCalls.Load() != 1 {
		t.Fatalf("expected handler to execute exactly once across restart, got %d", handlerCalls.Load())
	}
	if res2.Summary != res1.Summary || res2.OperationID != res1.OperationID {
		t.Fatalf("expected cached result %+v, got %+v", res1, res2)
	}
	lastID, _ := j2.LastApplied()
	if lastID != "op-restart-1" {
		t.Fatalf("expected LastApplied op-restart-1, got %q", lastID)
	}
}

func TestExecutorRejectsSignatureTampering(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey other: %v", err)
	}

	exec := executor.New()
	var handlerCalled atomic.Bool
	exec.Register(contracts.OpServerInspect, func(_ context.Context, _ contracts.OperationEnvelope) (contracts.OperationResult, error) {
		handlerCalled.Store(true)
		return contracts.OperationResult{State: contracts.JobStateSucceeded}, nil
	})

	now := time.Now().UTC()
	env := contracts.OperationEnvelope{
		OperationID:    "op-sig-1",
		ServerID:       "srv-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "idem-sig-1",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(time.Minute),
		Payload:        json.RawMessage(`{"checks":["os"]}`),
	}
	signed, err := contracts.SignOperationEnvelope(env, "cp-key-1", priv)
	if err != nil {
		t.Fatalf("SignOperationEnvelope: %v", err)
	}

	// Tamper with payload after signing.
	tamperedPayload := signed
	tamperedPayload.Envelope.Payload = json.RawMessage(`{"checks":["docker"]}`)
	if _, err := exec.ExecuteSigned(context.Background(), tamperedPayload, pub, executor.ExecutionHooks{}); err == nil {
		t.Fatal("expected tampered payload signature to be rejected")
	}

	// Tamper with operation_id after signing.
	tamperedID := signed
	tamperedID.Envelope.OperationID = "op-evil"
	if _, err := exec.ExecuteSigned(context.Background(), tamperedID, pub, executor.ExecutionHooks{}); err == nil {
		t.Fatal("expected tampered operation_id signature to be rejected")
	}

	// Verify with wrong public key.
	if _, err := exec.ExecuteSigned(context.Background(), signed, otherPub, executor.ExecutionHooks{}); err == nil {
		t.Fatal("expected wrong signing public key to be rejected")
	}

	if handlerCalled.Load() {
		t.Fatal("handler must never run when signature verification fails")
	}
}

func TestExecutorSerializesConcurrentExecutionsAndRedactsSecrets(t *testing.T) {
	exec := executor.New()
	var active atomic.Int32
	var maxActive atomic.Int32

	exec.RegisterWithHooks(contracts.OpApplicationDeploy, func(_ context.Context, _ contracts.OperationEnvelope, hooks executor.ExecutionHooks) (contracts.OperationResult, error) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		if hooks.OnLog != nil {
			hooks.OnLog("stdout", "deploying with DB_PASSWORD=super_secret_db_pw Bearer top_secret_bearer ghp_1234567890abcdef")
		}
		active.Add(-1)
		return contracts.OperationResult{
			State:   contracts.JobStateSucceeded,
			Summary: "deployed token=my_secret_token_value",
		}, nil
	})

	now := time.Now().UTC()
	var mu sync.Mutex
	var logLines []string

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			env := contracts.OperationEnvelope{
				OperationID:    "op-conc-" + string(rune('a'+idx)),
				ServerID:       "srv-1",
				Type:           contracts.OpApplicationDeploy,
				IdempotencyKey: "idem-conc-" + string(rune('a'+idx)),
				TimeoutSeconds: 30,
				IssuedAt:       now.Add(-time.Second),
				ExpiresAt:      now.Add(time.Minute),
				Payload: json.RawMessage(`{
					"application_id":"app-1",
					"image_ref":"ghcr.io/acme/app:v1",
					"container_port":8080,
					"bind_loopback":true,
					"env":{"API_SECRET":"super_secret_db_pw"}
				}`),
			}
			res, err := exec.ExecuteWithHooks(context.Background(), env, executor.ExecutionHooks{
				OnLog: func(_, line string) {
					mu.Lock()
					logLines = append(logLines, line)
					mu.Unlock()
				},
			})
			if err != nil {
				t.Errorf("concurrent execute %d failed: %v", idx, err)
				return
			}
			if strings.Contains(res.Summary, "my_secret_token_value") {
				t.Errorf("expected summary secret to be redacted, got %q", res.Summary)
			}
		}(i)
	}
	wg.Wait()

	if maxActive.Load() != 1 {
		t.Fatalf("expected execution lock to serialize host operations (maxActive=1), got %d", maxActive.Load())
	}
	for _, line := range logLines {
		for _, secret := range []string{"super_secret_db_pw", "top_secret_bearer", "ghp_1234567890abcdef"} {
			if strings.Contains(line, secret) {
				t.Fatalf("expected secret %q to be redacted in log line %q", secret, line)
			}
		}
	}
}

type mockControlPlane struct {
	mu               sync.Mutex
	failNextAttempts int
	authFail         bool
	heartbeats       []contracts.AgentHeartbeatRequest
	pollCount        int
	pendingOp        *contracts.SignedOperationEnvelope
	results          []contracts.AgentResultRequest
}

func (m *mockControlPlane) Heartbeat(_ context.Context, req contracts.AgentHeartbeatRequest) (contracts.AgentHeartbeatResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.authFail {
		return contracts.AgentHeartbeatResponse{}, client.ErrAgentUnauthorized
	}
	if m.failNextAttempts > 0 {
		m.failNextAttempts--
		return contracts.AgentHeartbeatResponse{}, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	}
	m.heartbeats = append(m.heartbeats, req)
	return contracts.AgentHeartbeatResponse{
		Status:     "ok",
		ServerTime: time.Now().UTC(),
	}, nil
}

func (m *mockControlPlane) PollOperation(_ context.Context, _ contracts.AgentPollRequest) (contracts.AgentPollResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pollCount++
	if m.pendingOp != nil {
		op := m.pendingOp
		m.pendingOp = nil
		return contracts.AgentPollResponse{Operation: op}, nil
	}
	return contracts.AgentPollResponse{}, nil
}

func (m *mockControlPlane) ReportResult(_ context.Context, _ string, req contracts.AgentResultRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.results = append(m.results, req)
	return nil
}

func TestRunnerReconnectsAfterTransientFailuresAndExecutesSignedOp(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	journal, err := state.LoadJournal(filepath.Join(t.TempDir(), "agent_state.json"))
	if err != nil {
		t.Fatalf("LoadJournal: %v", err)
	}

	exec := executor.NewWithJournal(journal)
	var execCalls atomic.Int32
	exec.RegisterWithHooks(contracts.OpServerInspect, func(_ context.Context, env contracts.OperationEnvelope, hooks executor.ExecutionHooks) (contracts.OperationResult, error) {
		execCalls.Add(1)
		if hooks.OnLog != nil {
			hooks.OnLog("stdout", "inspected host; token=should_not_leak")
		}
		if hooks.OnProgress != nil {
			hooks.OnProgress("inspecting", "checked disk", 60)
		}
		return contracts.OperationResult{
			State:   contracts.JobStateSucceeded,
			Summary: "host healthy",
		}, nil
	})

	now := time.Now().UTC()
	signedOp, err := contracts.SignOperationEnvelope(contracts.OperationEnvelope{
		OperationID:    "op-net-1",
		ServerID:       "srv-net-1",
		Type:           contracts.OpServerInspect,
		IdempotencyKey: "idem-net-1",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        json.RawMessage(`{"checks":["os","docker"]}`),
	}, "cp-key-1", priv)
	if err != nil {
		t.Fatalf("SignOperationEnvelope: %v", err)
	}

	mockCP := &mockControlPlane{
		failNextAttempts: 2, // Fail first 2 heartbeat attempts with network error, recover on 3rd.
		pendingOp:        &signedOp,
	}

	var logBuf bytes.Buffer
	runner, err := NewRunner(AgentConfig{
		ServerID:                  "srv-net-1",
		ControlPlaneSigningPubKey: pub,
		HeartbeatInterval:         10 * time.Millisecond,
		PollWaitSeconds:           1,
		InitialBackoff:            5 * time.Millisecond,
		MaxBackoff:                20 * time.Millisecond,
		AgentVersion:              "1.2.3",
		Logger:                    slog.New(slog.NewJSONHandler(&logBuf, nil)),
	}, mockCP, exec, journal)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- runner.Run(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mockCP.mu.Lock()
		gotResults := len(mockCP.results)
		gotHBs := len(mockCP.heartbeats)
		mockCP.mu.Unlock()
		if gotResults >= 1 && gotHBs >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	if err := <-done; err != nil {
		t.Fatalf("Runner.Run returned unexpected error: %v", err)
	}

	if execCalls.Load() != 1 {
		t.Fatalf("expected signed operation to execute once, got %d", execCalls.Load())
	}

	mockCP.mu.Lock()
	defer mockCP.mu.Unlock()
	if len(mockCP.results) != 1 {
		t.Fatalf("expected 1 reported result, got %d", len(mockCP.results))
	}
	res := mockCP.results[0]
	if res.Result.OperationID != "op-net-1" || res.Result.State != contracts.JobStateSucceeded {
		t.Fatalf("unexpected reported result: %+v", res.Result)
	}
	if len(res.Logs) == 0 || len(res.Events) == 0 {
		t.Fatalf("expected logs and events to be reported, got logs=%d events=%d", len(res.Logs), len(res.Events))
	}
	for _, chunk := range res.Logs {
		if strings.Contains(chunk.Line, "should_not_leak") {
			t.Fatalf("expected secret in log chunk to be redacted, got %q", chunk.Line)
		}
	}
	if strings.Contains(logBuf.String(), "should_not_leak") {
		t.Fatalf("expected agent logger never to contain secret values")
	}

	// Second heartbeat after execution must report LastAppliedOperationID.
	if len(mockCP.heartbeats) < 2 {
		t.Fatalf("expected at least 2 successful heartbeats, got %d", len(mockCP.heartbeats))
	}
	lastHB := mockCP.heartbeats[len(mockCP.heartbeats)-1]
	if lastHB.LastAppliedOperationID != "op-net-1" || lastHB.LastAppliedAt.IsZero() {
		t.Fatalf("expected subsequent heartbeat to include LastAppliedOperationID=op-net-1, got %+v", lastHB)
	}
}

func TestRunnerStopsOnPermanentUnauthorizedError(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	mockCP := &mockControlPlane{authFail: true}
	runner, err := NewRunner(AgentConfig{
		ServerID:                  "srv-auth-fail",
		ControlPlaneSigningPubKey: pub,
		HeartbeatInterval:         10 * time.Millisecond,
		InitialBackoff:            5 * time.Millisecond,
		MaxBackoff:                10 * time.Millisecond,
		Logger:                    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, mockCP, executor.New(), nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err = runner.Run(ctx)
	if !errors.Is(err, client.ErrAgentUnauthorized) {
		t.Fatalf("expected ErrAgentUnauthorized, got %v", err)
	}
}

func TestExecutorRunsPhase5AdaptersEndToEnd(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	journal, err := state.LoadJournal(filepath.Join(t.TempDir(), "agent_state.json"))
	if err != nil {
		t.Fatalf("LoadJournal: %v", err)
	}
	fakeRunner := adapters.NewFakeCommandRunner()
	memFS := adapters.NewMemFileSystem()

	fakeRunner.Handlers["ufw status verbose"] = func(_ context.Context, _ []string) adapters.CommandResult {
		return adapters.CommandResult{Stdout: "Status: inactive\n"}
	}
	fakeRunner.Handlers["ufw status"] = func(_ context.Context, _ []string) adapters.CommandResult {
		return adapters.CommandResult{Stdout: "Status: active\n\n22/tcp ALLOW Anywhere\n443/tcp ALLOW Anywhere\n"}
	}

	exec := executor.NewWithDependencies(journal, fakeRunner, memFS)
	now := time.Now().UTC()

	// 1. Signed firewall.apply
	fwSigned, err := contracts.SignOperationEnvelope(contracts.OperationEnvelope{
		OperationID:    "op-p5-fw",
		ServerID:       "srv-p5",
		Type:           contracts.OpFirewallApply,
		IdempotencyKey: "idem-p5-fw",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        json.RawMessage(`{"rules":[{"direction":"in","action":"allow","protocol":"tcp","port":443,"source_cidr":"","ipv6":false,"description":"HTTPS"}],"preserve_ssh_port":22}`),
	}, "cp-key-1", priv)
	if err != nil {
		t.Fatalf("SignOperationEnvelope fw: %v", err)
	}
	res, err := exec.ExecuteSigned(context.Background(), fwSigned, pub, executor.ExecutionHooks{})
	if err != nil || res.State != contracts.JobStateSucceeded {
		t.Fatalf("ExecuteSigned firewall.apply failed: res=%+v err=%v", res, err)
	}

	// 2. Signed nginx.configure_site
	nginxSigned, err := contracts.SignOperationEnvelope(contracts.OperationEnvelope{
		OperationID:    "op-p5-nginx",
		ServerID:       "srv-p5",
		Type:           contracts.OpNginxConfigureSite,
		IdempotencyKey: "idem-p5-nginx",
		TimeoutSeconds: 30,
		IssuedAt:       now.Add(-time.Second),
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        json.RawMessage(`{"domain":"web.example.com","upstream_port":8080,"enable_https":true,"client_max_body_mb":10}`),
	}, "cp-key-1", priv)
	if err != nil {
		t.Fatalf("SignOperationEnvelope nginx: %v", err)
	}
	res, err = exec.ExecuteSigned(context.Background(), nginxSigned, pub, executor.ExecutionHooks{})
	if err != nil || res.State != contracts.JobStateSucceeded {
		t.Fatalf("ExecuteSigned nginx.configure_site failed: res=%+v err=%v", res, err)
	}

	vhostBytes, err := memFS.ReadFile("/etc/nginx/godeploy-managed/web.example.com.conf")
	if err != nil || !strings.Contains(string(vhostBytes), "proxy_pass http://127.0.0.1:8080;") {
		t.Fatalf("expected nginx site written to memFS, got err=%v content=%q", err, string(vhostBytes))
	}

	lastID, _ := journal.LastApplied()
	if lastID != "op-p5-nginx" {
		t.Fatalf("expected journal LastApplied op-p5-nginx, got %q", lastID)
	}
}
