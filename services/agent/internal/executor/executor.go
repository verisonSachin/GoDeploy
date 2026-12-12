package executor

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
	"github.com/godeploy/godeploy/services/agent/internal/adapters"
	"github.com/godeploy/godeploy/services/agent/internal/state"
)

const redactedValue = "[REDACTED]"

var (
	pemPrivateKeyPattern = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	bearerPattern        = regexp.MustCompile(`(?i)(bearer\s+)[^\s"']+`)
	githubTokenPattern   = regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})\b`)
	kvSecretPattern      = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api_key|apikey|private_key|access_key|client_secret)\s*([:=])\s*([^\s"',;]+)`)
)

// Handler executes a single allowlisted typed operation with validated parameters.
type Handler func(ctx context.Context, env contracts.OperationEnvelope) (contracts.OperationResult, error)

// LogFunc receives an ordered stream ("stdout", "stderr", "system") and log line during execution.
type LogFunc func(stream, line string)

// ProgressFunc receives step progress updates during operation execution.
type ProgressFunc func(step, message string, percent int)

// ExecutionHooks provides optional streaming callbacks for logs and step progress.
type ExecutionHooks struct {
	OnLog      LogFunc
	OnProgress ProgressFunc
}

// HookHandler executes a single allowlisted typed operation with access to ExecutionHooks.
type HookHandler func(ctx context.Context, env contracts.OperationEnvelope, hooks ExecutionHooks) (contracts.OperationResult, error)

type hooksContextKey struct{}

// EmitLog sends a log line to any LogFunc attached to ctx via ExecuteWithHooks.
func EmitLog(ctx context.Context, stream, line string) {
	if hooks, ok := ctx.Value(hooksContextKey{}).(ExecutionHooks); ok && hooks.OnLog != nil {
		hooks.OnLog(stream, line)
	}
}

// EmitProgress sends a progress update to any ProgressFunc attached to ctx via ExecuteWithHooks.
func EmitProgress(ctx context.Context, step, message string, percent int) {
	if hooks, ok := ctx.Value(hooksContextKey{}).(ExecutionHooks); ok && hooks.OnProgress != nil {
		hooks.OnProgress(step, message, percent)
	}
}

// RedactSecrets masks PEM private keys, bearer/GitHub tokens, secret key-value pairs, and explicit literal secrets.
func RedactSecrets(input string, literals ...string) string {
	if input == "" {
		return ""
	}
	out := input
	for _, lit := range literals {
		if lit != "" {
			out = strings.ReplaceAll(out, lit, redactedValue)
		}
	}
	out = pemPrivateKeyPattern.ReplaceAllString(out, "[REDACTED PRIVATE KEY]")
	out = bearerPattern.ReplaceAllString(out, "${1}"+redactedValue)
	out = githubTokenPattern.ReplaceAllString(out, redactedValue)
	out = kvSecretPattern.ReplaceAllString(out, "${1}${2}"+redactedValue)
	if strings.Contains(strings.ToUpper(out), "PRIVATE KEY") {
		out = "[REDACTED PRIVATE KEY MATERIAL]"
	}
	return out
}

// Executor enforces allowlist validation, signature verification, payload schema validation,
// envelope expiry, serialized host execution, idempotency, and timeouts.
type Executor struct {
	mu       sync.Mutex
	execMu   sync.Mutex
	seen     map[string]contracts.OperationResult
	handlers map[contracts.OperationType]HookHandler
	journal  *state.Journal
	now      func() time.Time
}

// New creates an Executor with built-in safe baseline operation handlers and in-memory idempotency.
func New() *Executor {
	return NewWithJournal(nil)
}

// NewWithJournal creates an Executor backed by an optional durable local state journal
// and default OS provisioning adapters.
func NewWithJournal(j *state.Journal) *Executor {
	return NewWithDependencies(j, adapters.OSCommandRunner{}, adapters.OSFileSystem{})
}

// NewWithJournalAndKey creates an Executor backed by an optional journal and agent private key for unsealing deployment secrets.
func NewWithJournalAndKey(j *state.Journal, agentPrivKeyPEM string) *Executor {
	return NewWithDependenciesAndKey(j, adapters.OSCommandRunner{}, adapters.OSFileSystem{}, agentPrivKeyPEM)
}

// NewWithDependencies creates an Executor backed by an optional journal and explicit
// CommandRunner/FileSystem adapters for Phase 5 host provisioning operations.
func NewWithDependencies(j *state.Journal, runner adapters.CommandRunner, fs adapters.FileSystem) *Executor {
	return NewWithDependenciesAndKey(j, runner, fs, "")
}

// NewWithDependenciesAndKey creates an Executor with an explicit agent private key for sealed secret unsealing.
func NewWithDependenciesAndKey(j *state.Journal, runner adapters.CommandRunner, fs adapters.FileSystem, agentPrivKeyPEM string) *Executor {
	e := &Executor{
		seen:     make(map[string]contracts.OperationResult),
		handlers: make(map[contracts.OperationType]HookHandler),
		journal:  j,
		now:      time.Now,
	}
	prov := adapters.NewProvisioner(runner, fs)
	if agentPrivKeyPEM != "" {
		prov.SetAgentPrivateKeyPEM(agentPrivKeyPEM)
	}
	registerAdapter := func(op contracts.OperationType, fn func(context.Context, contracts.OperationEnvelope, adapters.Hooks) (contracts.OperationResult, error)) {
		e.RegisterWithHooks(op, func(ctx context.Context, env contracts.OperationEnvelope, hooks ExecutionHooks) (contracts.OperationResult, error) {
			return fn(ctx, env, adapters.Hooks{
				OnLog:      hooks.OnLog,
				OnProgress: hooks.OnProgress,
			})
		})
	}
	registerAdapter(contracts.OpServerInspect, prov.ServerInspect)
	registerAdapter(contracts.OpServerCreateUser, prov.ServerCreateUser)
	registerAdapter(contracts.OpServerAddSSHKey, prov.ServerAddSSHKey)
	registerAdapter(contracts.OpServerSSHPolicy, prov.ServerSSHPolicy)
	registerAdapter(contracts.OpFirewallApply, prov.FirewallApply)
	registerAdapter(contracts.OpGoBuild, prov.GoBuild)
	registerAdapter(contracts.OpRegistryPublish, prov.RegistryPublish)
	registerAdapter(contracts.OpServerInstallDocker, prov.ServerInstallDocker)
	registerAdapter(contracts.OpNginxInstall, prov.NginxInstall)
	registerAdapter(contracts.OpNginxConfigureSite, prov.NginxConfigureSite)
	registerAdapter(contracts.OpCertificateIssue, prov.CertificateIssue)
	registerAdapter(contracts.OpCertificateRenewTest, prov.CertificateRenewTest)
	registerAdapter(contracts.OpApplicationDeploy, prov.ApplicationDeploy)
	registerAdapter(contracts.OpApplicationRollback, prov.ApplicationRollback)
	registerAdapter(contracts.OpBackupCreate, prov.BackupCreate)
	registerAdapter(contracts.OpBackupRestore, prov.BackupRestore)

	return e
}

// Register binds a typed operation handler to an allowlisted OperationType.
func (e *Executor) Register(op contracts.OperationType, h Handler) {
	if !op.IsAllowlisted() || h == nil {
		return
	}
	e.RegisterWithHooks(op, func(ctx context.Context, env contracts.OperationEnvelope, _ ExecutionHooks) (contracts.OperationResult, error) {
		return h(ctx, env)
	})
}

// RegisterWithHooks binds a hook-aware typed operation handler to an allowlisted OperationType.
func (e *Executor) RegisterWithHooks(op contracts.OperationType, h HookHandler) {
	if !op.IsAllowlisted() || h == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handlers[op] = h
}

// Execute validates and runs env once per IdempotencyKey within its bounded timeout.
func (e *Executor) Execute(ctx context.Context, env contracts.OperationEnvelope) (contracts.OperationResult, error) {
	return e.ExecuteWithHooks(ctx, env, ExecutionHooks{})
}

// ExecuteSigned verifies the control-plane Ed25519 signature, envelope invariants, and typed payload schema
// before executing env once per IdempotencyKey and persisting the outcome to the local journal.
func (e *Executor) ExecuteSigned(
	ctx context.Context,
	signed contracts.SignedOperationEnvelope,
	signingPub ed25519.PublicKey,
	hooks ExecutionHooks,
) (contracts.OperationResult, error) {
	now := e.now().UTC()
	if err := contracts.VerifyOperationEnvelope(signed, signingPub, now); err != nil {
		return contracts.OperationResult{}, fmt.Errorf("verify operation envelope: %w", err)
	}
	if err := contracts.ValidatePayload(signed.Envelope.Type, signed.Envelope.Payload); err != nil {
		return contracts.OperationResult{}, fmt.Errorf("invalid payload: %w", err)
	}
	return e.ExecuteWithHooks(ctx, signed.Envelope, hooks)
}

// ExecuteWithHooks validates env and its typed payload, then runs the registered handler with streaming callbacks.
func (e *Executor) ExecuteWithHooks(ctx context.Context, env contracts.OperationEnvelope, hooks ExecutionHooks) (contracts.OperationResult, error) {
	now := e.now().UTC()
	if err := env.Validate(now); err != nil {
		return contracts.OperationResult{}, err
	}
	if err := contracts.ValidatePayload(env.Type, env.Payload); err != nil {
		return contracts.OperationResult{}, fmt.Errorf("invalid payload: %w", err)
	}

	literalSecrets := extractLiteralSecrets(env)
	safeHooks := wrapRedactedHooks(hooks, literalSecrets)

	e.execMu.Lock()
	defer e.execMu.Unlock()

	if prev, ok := e.lookupCompleted(env.IdempotencyKey); ok {
		return prev, nil
	}

	e.mu.Lock()
	handler, ok := e.handlers[env.Type]
	e.mu.Unlock()
	if !ok {
		return contracts.OperationResult{}, fmt.Errorf("no handler registered for operation %q", env.Type)
	}

	if safeHooks.OnProgress != nil {
		safeHooks.OnProgress("starting", fmt.Sprintf("starting %s", env.Type), 10)
	}

	opCtx, cancel := context.WithTimeout(ctx, time.Duration(env.TimeoutSeconds)*time.Second)
	defer cancel()
	opCtx = context.WithValue(opCtx, hooksContextKey{}, safeHooks)

	started := e.now().UTC()
	res, err := handler(opCtx, env, safeHooks)
	completed := e.now().UTC()
	if err != nil {
		errMsg := RedactSecrets(err.Error(), literalSecrets...)
		if errMsg != err.Error() {
			err = errors.New(errMsg)
		}
		if errors.Is(opCtx.Err(), context.DeadlineExceeded) {
			res.State = contracts.JobStateFailed
			res.ErrorCode = "timeout"
			res.ErrorMessage = errMsg
		} else if res.ErrorMessage != "" {
			res.ErrorMessage = RedactSecrets(res.ErrorMessage, literalSecrets...)
		}
		if safeHooks.OnLog != nil {
			safeHooks.OnLog("stderr", errMsg)
		}
		if safeHooks.OnProgress != nil {
			safeHooks.OnProgress("failed", errMsg, 100)
		}
		return res, err
	}

	res.OperationID = env.OperationID
	res.IdempotencyKey = env.IdempotencyKey
	if res.State == "" {
		res.State = contracts.JobStateSucceeded
	}
	res.Summary = RedactSecrets(res.Summary, literalSecrets...)
	res.ErrorMessage = RedactSecrets(res.ErrorMessage, literalSecrets...)
	res.StartedAt = started
	res.CompletedAt = completed

	e.mu.Lock()
	e.seen[env.IdempotencyKey] = res
	e.mu.Unlock()

	if e.journal != nil {
		if err := e.journal.RecordResult(env.IdempotencyKey, res); err != nil {
			return res, fmt.Errorf("persist operation result: %w", err)
		}
	}

	if safeHooks.OnProgress != nil {
		safeHooks.OnProgress("completed", "operation completed", 100)
	}

	return res, nil
}

func (e *Executor) lookupCompleted(idempotencyKey string) (contracts.OperationResult, bool) {
	e.mu.Lock()
	if prev, ok := e.seen[idempotencyKey]; ok {
		e.mu.Unlock()
		return prev, true
	}
	e.mu.Unlock()

	if e.journal != nil {
		if prev, ok := e.journal.Lookup(idempotencyKey); ok {
			e.mu.Lock()
			e.seen[idempotencyKey] = prev
			e.mu.Unlock()
			return prev, true
		}
	}
	return contracts.OperationResult{}, false
}

func wrapRedactedHooks(hooks ExecutionHooks, literalSecrets []string) ExecutionHooks {
	var wrapped ExecutionHooks
	if hooks.OnLog != nil {
		wrapped.OnLog = func(stream, line string) {
			hooks.OnLog(stream, RedactSecrets(line, literalSecrets...))
		}
	}
	if hooks.OnProgress != nil {
		wrapped.OnProgress = func(step, message string, percent int) {
			hooks.OnProgress(step, RedactSecrets(message, literalSecrets...), percent)
		}
	}
	return wrapped
}

func extractLiteralSecrets(env contracts.OperationEnvelope) []string {
	if len(env.Payload) == 0 {
		return nil
	}
	var values map[string]string
	switch env.Type {
	case contracts.OpApplicationDeploy:
		var payload contracts.ApplicationDeployPayload
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			return nil
		}
		values = payload.Env
	case contracts.OpApplicationRollback:
		var payload contracts.ApplicationRollbackPayload
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			return nil
		}
		values = payload.Env
	default:
		return nil
	}
	var secrets []string
	for _, v := range values {
		if v == "" {
			continue
		}
		secrets = append(secrets, v)
	}
	return secrets
}
