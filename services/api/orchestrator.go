package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/internal/servers"
)

// ExternalSchedulerStatus captures observed health from the standalone godeploy-scheduler process.
type ExternalSchedulerStatus struct {
	URL       string `json:"url"`
	Reachable bool   `json:"reachable"`
	WorkerID  string `json:"worker_id,omitempty"`
	Status    string `json:"status,omitempty"`
	Cycles    int64  `json:"cycles,omitempty"`
	Error     string `json:"error,omitempty"`
}

// OrchestratorSnapshot summarizes live orchestrator/scheduler activity and queue observation.
type OrchestratorSnapshot struct {
	WorkerID          string                  `json:"worker_id"`
	Mode              string                  `json:"mode"`
	Status            string                  `json:"status"`
	StartedAt         time.Time               `json:"started_at"`
	LastCycleAt       time.Time               `json:"last_cycle_at,omitzero"`
	Cycles            int64                   `json:"cycles"`
	RequeuedTotal     int64                   `json:"requeued_total"`
	UnknownTotal      int64                   `json:"unknown_total"`
	StaleMarkedTotal  int64                   `json:"stale_marked_total"`
	ExternalScheduler ExternalSchedulerStatus `json:"external_scheduler"`
}

// OrchestratorTracker runs background lease-recovery and server-heartbeat observation for the control plane.
type OrchestratorTracker struct {
	mu               sync.RWMutex
	opsEngine        *operations.Engine
	serverSvc        *servers.Service
	logger           *slog.Logger
	workerID         string
	mode             string
	schedulerURL     string
	httpClient       *http.Client
	startedAt        time.Time
	lastCycleAt      time.Time
	cycles           int64
	requeuedTotal    int64
	unknownTotal     int64
	staleMarkedTotal int64
	extStatus        ExternalSchedulerStatus
}

// NewOrchestratorTracker constructs an OrchestratorTracker observing opsEngine, serverSvc, and optional external scheduler URL.
func NewOrchestratorTracker(env string, opsEngine *operations.Engine, serverSvc *servers.Service, logger *slog.Logger) *OrchestratorTracker {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "local"
	}
	schedURL := strings.TrimSpace(os.Getenv("GODEPLOY_SCHEDULER_URL"))
	if schedURL == "" {
		schedURL = "http://127.0.0.1:8081"
	}
	return &OrchestratorTracker{
		opsEngine:    opsEngine,
		serverSvc:    serverSvc,
		logger:       logger,
		workerID:     "control-plane-orchestrator-" + host,
		mode:         env,
		schedulerURL: strings.TrimRight(schedURL, "/"),
		httpClient:   &http.Client{Timeout: 600 * time.Millisecond},
		startedAt:    time.Now().UTC(),
		extStatus:    ExternalSchedulerStatus{URL: strings.TrimRight(schedURL, "/")},
	}
}

// Run executes periodic recovery, stale-server detection, and external scheduler probing until ctx is canceled.
func (o *OrchestratorTracker) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	o.tick(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			o.tick(ctx)
		}
	}
}

func (o *OrchestratorTracker) tick(ctx context.Context) {
	var requeuedCount, unknownCount, staleCount int
	if o.opsEngine != nil {
		requeued, unknown, err := o.opsEngine.RecoverOnStartup(ctx)
		if err != nil && o.logger != nil {
			o.logger.Warn("orchestrator lease check failed", "error", err)
		}
		requeuedCount = len(requeued)
		unknownCount = len(unknown)
	}
	if o.serverSvc != nil {
		marked, err := o.serverSvc.MarkStaleServersOffline(ctx, 90*time.Second)
		if err != nil && o.logger != nil {
			o.logger.Warn("orchestrator stale server check failed", "error", err)
		}
		staleCount = len(marked)
	}
	ext := o.probeExternalScheduler(ctx)

	o.mu.Lock()
	o.lastCycleAt = time.Now().UTC()
	o.cycles++
	o.requeuedTotal += int64(requeuedCount)
	o.unknownTotal += int64(unknownCount)
	o.staleMarkedTotal += int64(staleCount)
	o.extStatus = ext
	o.mu.Unlock()
}

func (o *OrchestratorTracker) probeExternalScheduler(ctx context.Context) ExternalSchedulerStatus {
	status := ExternalSchedulerStatus{URL: o.schedulerURL}
	if o.schedulerURL == "" || o.httpClient == nil {
		return status
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.schedulerURL+"/status", nil)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	resp, err := o.httpClient.Do(req)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		status.Error = resp.Status
		return status
	}
	var body struct {
		WorkerID string `json:"worker_id"`
		Status   string `json:"status"`
		Cycles   int64  `json:"cycles"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		status.Error = err.Error()
		return status
	}
	status.Reachable = true
	status.WorkerID = body.WorkerID
	status.Status = body.Status
	status.Cycles = body.Cycles
	return status
}

// Snapshot returns a thread-safe view of current orchestrator state.
func (o *OrchestratorTracker) Snapshot() OrchestratorSnapshot {
	if o == nil {
		return OrchestratorSnapshot{Status: "standby"}
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return OrchestratorSnapshot{
		WorkerID:          o.workerID,
		Mode:              o.mode,
		Status:            "observing",
		StartedAt:         o.startedAt,
		LastCycleAt:       o.lastCycleAt,
		Cycles:            o.cycles,
		RequeuedTotal:     o.requeuedTotal,
		UnknownTotal:      o.unknownTotal,
		StaleMarkedTotal:  o.staleMarkedTotal,
		ExternalScheduler: o.extStatus,
	}
}
