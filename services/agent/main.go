package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
	"github.com/godeploy/godeploy/services/agent/internal/client"
	"github.com/godeploy/godeploy/services/agent/internal/executor"
	"github.com/godeploy/godeploy/services/agent/internal/state"
)

var version = "0.1.0-dev"

const (
	defaultHeartbeatInterval = 15 * time.Second
	defaultPollWaitSeconds   = 5
	defaultInitialBackoff    = 1 * time.Second
	defaultMaxBackoff        = 30 * time.Second
	defaultDataDir           = "/var/lib/godeploy-agent"
)

// ControlPlaneClient defines the authenticated control-plane operations used by the agent runner.
type ControlPlaneClient interface {
	Heartbeat(ctx context.Context, req contracts.AgentHeartbeatRequest) (contracts.AgentHeartbeatResponse, error)
	PollOperation(ctx context.Context, req contracts.AgentPollRequest) (contracts.AgentPollResponse, error)
	ReportResult(ctx context.Context, opID string, req contracts.AgentResultRequest) error
}

// HostInfo holds observed host metadata reported in agent heartbeats.
type HostInfo struct {
	OSDistro  string
	OSVersion string
	Arch      string
	CPUCores  int
}

// AgentConfig configures the GoDeploy server agent runtime.
type AgentConfig struct {
	ServerID                  string
	ControlPlaneURL           string
	DataDir                   string
	CACertPEM                 string
	ClientCertPEM             string
	ClientKeyPEM              string
	ControlPlaneSigningPubKey ed25519.PublicKey
	HeartbeatInterval         time.Duration
	PollWaitSeconds           int
	InitialBackoff            time.Duration
	MaxBackoff                time.Duration
	AgentVersion              string
	Logger                    *slog.Logger
	HostInfo                  *HostInfo
}

// Runner coordinates periodic heartbeats, signed operation polling, execution, and reconnect backoff.
type Runner struct {
	cfg      AgentConfig
	cp       ControlPlaneClient
	exec     *executor.Executor
	journal  *state.Journal
	hostInfo HostInfo
	logger   *slog.Logger
}

// NewRunner validates cfg and constructs an agent Runner.
func NewRunner(cfg AgentConfig, cp ControlPlaneClient, exec *executor.Executor, journal *state.Journal) (*Runner, error) {
	cfg.ServerID = strings.TrimSpace(cfg.ServerID)
	if cfg.ServerID == "" {
		return nil, errors.New("server_id is required")
	}
	if len(cfg.ControlPlaneSigningPubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid control_plane_signing_pub_key length %d", len(cfg.ControlPlaneSigningPubKey))
	}
	if cp == nil {
		return nil, errors.New("control-plane client is required")
	}
	if exec == nil {
		return nil, errors.New("executor is required")
	}

	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultHeartbeatInterval
	}
	if cfg.PollWaitSeconds <= 0 {
		cfg.PollWaitSeconds = defaultPollWaitSeconds
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = defaultInitialBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultMaxBackoff
	}
	if cfg.MaxBackoff < cfg.InitialBackoff {
		cfg.MaxBackoff = cfg.InitialBackoff
	}
	if strings.TrimSpace(cfg.AgentVersion) == "" {
		cfg.AgentVersion = version
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	if journal == nil && strings.TrimSpace(cfg.DataDir) != "" {
		var err error
		journal, err = state.LoadJournal(filepath.Join(cfg.DataDir, "agent_state.json"))
		if err != nil {
			return nil, fmt.Errorf("load state journal: %w", err)
		}
	}
	if journal != nil {
		if err := journal.SetServerID(cfg.ServerID); err != nil {
			return nil, fmt.Errorf("persist server_id in journal: %w", err)
		}
	}

	hostInfo := detectHostInfo()
	if cfg.HostInfo != nil {
		hostInfo = *cfg.HostInfo
	}

	return &Runner{
		cfg:      cfg,
		cp:       cp,
		exec:     exec,
		journal:  journal,
		hostInfo: hostInfo,
		logger:   logger,
	}, nil
}

// Run executes the heartbeat, poll, and reconnect loop until ctx is canceled or a permanent auth failure occurs.
func (r *Runner) Run(ctx context.Context) error {
	backoff := r.cfg.InitialBackoff

	for {
		if ctx.Err() != nil {
			return nil
		}

		err := r.runOnce(ctx)
		if err == nil {
			backoff = r.cfg.InitialBackoff
			if !waitForDuration(ctx, r.cfg.HeartbeatInterval) {
				return nil
			}
			continue
		}

		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, client.ErrAgentUnauthorized) {
			r.logger.Error("agent authentication rejected permanently",
				"server_id", r.cfg.ServerID,
				"error", executor.RedactSecrets(err.Error()),
			)
			return err
		}

		r.logger.Warn("control-plane cycle failed; backing off before reconnect",
			"server_id", r.cfg.ServerID,
			"backoff", backoff.String(),
			"error", executor.RedactSecrets(err.Error()),
		)
		if !waitForDuration(ctx, backoff) {
			return nil
		}
		backoff *= 2
		if backoff > r.cfg.MaxBackoff {
			backoff = r.cfg.MaxBackoff
		}
	}
}

func (r *Runner) runOnce(ctx context.Context) error {
	var lastOpID string
	var lastOpAt time.Time
	if r.journal != nil {
		lastOpID, lastOpAt = r.journal.LastApplied()
	}

	hbReq := contracts.AgentHeartbeatRequest{
		ServerID:               r.cfg.ServerID,
		AgentVersion:           r.cfg.AgentVersion,
		OSDistro:               r.hostInfo.OSDistro,
		OSVersion:              r.hostInfo.OSVersion,
		Arch:                   r.hostInfo.Arch,
		CPUCores:               r.hostInfo.CPUCores,
		LastAppliedOperationID: lastOpID,
		LastAppliedAt:          lastOpAt,
	}
	hbResp, err := r.cp.Heartbeat(ctx, hbReq)
	if err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	if hbResp.UpgradeAvailable && hbResp.DesiredAgentVersion != "" {
		r.logger.Info("agent upgrade available",
			"server_id", r.cfg.ServerID,
			"current_version", r.cfg.AgentVersion,
			"desired_version", hbResp.DesiredAgentVersion,
		)
	}

	pollResp, err := r.cp.PollOperation(ctx, contracts.AgentPollRequest{
		ServerID:       r.cfg.ServerID,
		MaxWaitSeconds: r.cfg.PollWaitSeconds,
	})
	if err != nil {
		return fmt.Errorf("poll operation: %w", err)
	}
	if pollResp.Operation == nil {
		return nil
	}

	return r.handleOperation(ctx, *pollResp.Operation)
}

func (r *Runner) handleOperation(ctx context.Context, signed contracts.SignedOperationEnvelope) error {
	env := signed.Envelope
	if env.ServerID != r.cfg.ServerID {
		errMsg := fmt.Sprintf("operation server_id %q does not match agent server_id %q", env.ServerID, r.cfg.ServerID)
		r.logger.Warn("rejected misaddressed operation",
			"server_id", r.cfg.ServerID,
			"operation_id", env.OperationID,
			"operation_type", env.Type,
		)
		if env.OperationID != "" {
			now := time.Now().UTC()
			return r.cp.ReportResult(ctx, env.OperationID, contracts.AgentResultRequest{
				Result: contracts.OperationResult{
					OperationID:    env.OperationID,
					IdempotencyKey: env.IdempotencyKey,
					State:          contracts.JobStateFailed,
					ExitCode:       1,
					Summary:        "operation rejected: server_id mismatch",
					ErrorCode:      "server_mismatch",
					ErrorMessage:   errMsg,
					StartedAt:      now,
					CompletedAt:    now,
				},
			})
		}
		return nil
	}

	var (
		mu     sync.Mutex
		logs   []contracts.OperationLogChunk
		events []contracts.OperationProgressEvent
		logSeq int
		evtSeq int
	)

	hooks := executor.ExecutionHooks{
		OnLog: func(stream, line string) {
			mu.Lock()
			defer mu.Unlock()
			logSeq++
			logs = append(logs, contracts.OperationLogChunk{
				OperationID: env.OperationID,
				Sequence:    logSeq,
				Stream:      stream,
				Line:        executor.RedactSecrets(line),
				OccurredAt:  time.Now().UTC(),
			})
		},
		OnProgress: func(step, message string, percent int) {
			mu.Lock()
			defer mu.Unlock()
			evtSeq++
			events = append(events, contracts.OperationProgressEvent{
				OperationID: env.OperationID,
				Sequence:    evtSeq,
				Step:        step,
				Message:     executor.RedactSecrets(message),
				Percent:     percent,
				OccurredAt:  time.Now().UTC(),
			})
		},
	}

	r.logger.Info("executing signed operation",
		"server_id", r.cfg.ServerID,
		"operation_id", env.OperationID,
		"operation_type", env.Type,
		"idempotency_key", env.IdempotencyKey,
	)

	started := time.Now().UTC()
	res, err := r.exec.ExecuteSigned(ctx, signed, r.cfg.ControlPlaneSigningPubKey, hooks)
	if err != nil {
		redactedErr := executor.RedactSecrets(err.Error())
		r.logger.Warn("operation execution failed",
			"server_id", r.cfg.ServerID,
			"operation_id", env.OperationID,
			"operation_type", env.Type,
			"error", redactedErr,
		)
		if res.OperationID == "" {
			res.OperationID = env.OperationID
		}
		if res.IdempotencyKey == "" {
			res.IdempotencyKey = env.IdempotencyKey
		}
		if res.State == "" || res.State == contracts.JobStateSucceeded {
			res.State = contracts.JobStateFailed
		}
		if res.ExitCode == 0 {
			res.ExitCode = 1
		}
		if res.ErrorCode == "" {
			res.ErrorCode = "execution_failed"
		}
		if res.ErrorMessage == "" {
			res.ErrorMessage = redactedErr
		} else {
			res.ErrorMessage = executor.RedactSecrets(res.ErrorMessage)
		}
		if res.StartedAt.IsZero() {
			res.StartedAt = started
		}
		if res.CompletedAt.IsZero() {
			res.CompletedAt = time.Now().UTC()
		}
	} else {
		r.logger.Info("operation execution completed",
			"server_id", r.cfg.ServerID,
			"operation_id", res.OperationID,
			"state", res.State,
			"exit_code", res.ExitCode,
		)
	}

	if res.OperationID == "" {
		return nil
	}

	mu.Lock()
	logsCopy := append([]contracts.OperationLogChunk(nil), logs...)
	eventsCopy := append([]contracts.OperationProgressEvent(nil), events...)
	mu.Unlock()

	return r.cp.ReportResult(ctx, res.OperationID, contracts.AgentResultRequest{
		Result: res,
		Logs:   logsCopy,
		Events: eventsCopy,
	})
}

func waitForDuration(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func detectHostInfo() HostInfo {
	info := HostInfo{
		OSDistro: runtime.GOOS,
		Arch:     runtime.GOARCH,
		CPUCores: runtime.NumCPU(),
	}

	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return info
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = strings.Trim(val, `"'`)
		switch key {
		case "ID":
			if val != "" {
				info.OSDistro = val
			}
		case "VERSION_ID":
			if val != "" {
				info.OSVersion = val
			}
		}
	}
	return info
}

func loadConfigFromEnv(logger *slog.Logger) (AgentConfig, bool, error) {
	serverID := strings.TrimSpace(os.Getenv("GODEPLOY_AGENT_SERVER_ID"))
	if serverID == "" {
		serverID = "unregistered"
	}

	cpURL := strings.TrimSpace(os.Getenv("GODEPLOY_CONTROL_PLANE_URL"))
	if cpURL == "" {
		return AgentConfig{
			ServerID: serverID,
			Logger:   logger,
		}, false, nil
	}

	dataDir := strings.TrimSpace(os.Getenv("GODEPLOY_AGENT_DATA_DIR"))
	if dataDir == "" {
		dataDir = defaultDataDir
	}

	caCertPEM, err := readEnvOrFile("GODEPLOY_CA_CERT_PEM", "GODEPLOY_CA_CERT_FILE")
	if err != nil {
		return AgentConfig{}, true, fmt.Errorf("load CA cert: %w", err)
	}
	clientCertPEM, err := readEnvOrFile("GODEPLOY_CLIENT_CERT_PEM", "GODEPLOY_CLIENT_CERT_FILE")
	if err != nil {
		return AgentConfig{}, true, fmt.Errorf("load client cert: %w", err)
	}
	clientKeyPEM, err := readEnvOrFile("GODEPLOY_CLIENT_KEY_PEM", "GODEPLOY_CLIENT_KEY_FILE")
	if err != nil {
		return AgentConfig{}, true, fmt.Errorf("load client key: %w", err)
	}

	pubB64 := strings.TrimSpace(os.Getenv("GODEPLOY_SIGNING_PUBKEY_BASE64"))
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return AgentConfig{}, true, errors.New("GODEPLOY_SIGNING_PUBKEY_BASE64 must be a valid base64-encoded ed25519 public key")
	}

	hbInterval := defaultHeartbeatInterval
	if rawHB := strings.TrimSpace(os.Getenv("GODEPLOY_HEARTBEAT_INTERVAL")); rawHB != "" {
		parsed, err := time.ParseDuration(rawHB)
		if err != nil || parsed <= 0 {
			return AgentConfig{}, true, fmt.Errorf("invalid GODEPLOY_HEARTBEAT_INTERVAL %q", rawHB)
		}
		hbInterval = parsed
	}

	return AgentConfig{
		ServerID:                  serverID,
		ControlPlaneURL:           cpURL,
		DataDir:                   dataDir,
		CACertPEM:                 caCertPEM,
		ClientCertPEM:             clientCertPEM,
		ClientKeyPEM:              clientKeyPEM,
		ControlPlaneSigningPubKey: ed25519.PublicKey(pubBytes),
		HeartbeatInterval:         hbInterval,
		PollWaitSeconds:           defaultPollWaitSeconds,
		InitialBackoff:            defaultInitialBackoff,
		MaxBackoff:                defaultMaxBackoff,
		AgentVersion:              version,
		Logger:                    logger,
	}, true, nil
}

func readEnvOrFile(pemEnv, fileEnv string) (string, error) {
	if val := strings.TrimSpace(os.Getenv(pemEnv)); val != "" {
		return val, nil
	}
	if path := strings.TrimSpace(os.Getenv(fileEnv)); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	return "", nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, configured, err := loadConfigFromEnv(logger)
	if err != nil {
		logger.Error("invalid agent configuration", "error", executor.RedactSecrets(err.Error()))
		os.Exit(1)
	}

	if !configured {
		exec := executor.New()
		_ = exec
		logger.Info("starting godeploy-agent in standby mode (no control-plane URL configured)",
			"server_id", cfg.ServerID,
			"version", version,
		)
		<-ctx.Done()
		logger.Info("shutting down godeploy-agent", "server_id", cfg.ServerID)
		return
	}

	journal, err := state.LoadJournal(filepath.Join(cfg.DataDir, "agent_state.json"))
	if err != nil {
		logger.Error("failed to load agent journal", "error", err)
		os.Exit(1)
	}

	cpClient, err := client.NewClient(client.ClientConfig{
		ControlPlaneURL: cfg.ControlPlaneURL,
		ServerID:        cfg.ServerID,
		CACertPEM:       cfg.CACertPEM,
		ClientCertPEM:   cfg.ClientCertPEM,
		ClientKeyPEM:    cfg.ClientKeyPEM,
	})
	if err != nil {
		logger.Error("failed to initialize control-plane client", "error", executor.RedactSecrets(err.Error()))
		os.Exit(1)
	}

	exec := executor.NewWithJournalAndKey(journal, cfg.ClientKeyPEM)
	runner, err := NewRunner(cfg, cpClient, exec, journal)
	if err != nil {
		logger.Error("failed to initialize agent runner", "error", err)
		os.Exit(1)
	}

	logger.Info("starting godeploy-agent",
		"server_id", cfg.ServerID,
		"version", version,
		"cert_serial", cpClient.CertSerial(),
	)

	if err := runner.Run(ctx); err != nil {
		logger.Error("godeploy-agent exited with error", "server_id", cfg.ServerID, "error", executor.RedactSecrets(err.Error()))
		os.Exit(1)
	}
	logger.Info("shutting down godeploy-agent", "server_id", cfg.ServerID)
}
