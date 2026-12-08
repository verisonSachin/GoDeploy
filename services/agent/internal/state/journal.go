package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

// DefaultMaxCompleted bounds the number of completed operation results retained in the local journal.
const DefaultMaxCompleted = 500

// JournalState is the durable on-disk representation of an agent's local execution state.
type JournalState struct {
	ServerID               string                               `json:"server_id"`
	LastAppliedOperationID string                               `json:"last_applied_operation_id,omitempty"`
	LastAppliedAt          time.Time                            `json:"last_applied_at,omitzero"`
	Completed              map[string]contracts.OperationResult `json:"completed"`
	Order                  []string                             `json:"order,omitempty"`
}

// Journal provides concurrency-safe, atomic local persistence for idempotency deduplication across restarts.
type Journal struct {
	mu         sync.RWMutex
	path       string
	maxEntries int
	state      JournalState
}

// LoadJournal loads an existing journal from path or initializes a new empty journal bound to path.
func LoadJournal(path string) (*Journal, error) {
	return LoadJournalWithLimit(path, DefaultMaxCompleted)
}

// LoadJournalWithLimit loads a journal with an explicit maximum number of retained completed entries.
func LoadJournalWithLimit(path string, maxEntries int) (*Journal, error) {
	if path == "" {
		return nil, errors.New("journal path is required")
	}
	if maxEntries <= 0 {
		return nil, errors.New("maxEntries must be positive")
	}

	j := &Journal{
		path:       path,
		maxEntries: maxEntries,
		state: JournalState{
			Completed: make(map[string]contracts.OperationResult),
		},
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return j, nil
		}
		return nil, fmt.Errorf("read journal %s: %w", path, err)
	}

	var loaded JournalState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("decode journal %s: %w", path, err)
	}
	if loaded.Completed == nil {
		loaded.Completed = make(map[string]contracts.OperationResult)
	}
	loaded.Order = reconcileOrder(loaded.Completed, loaded.Order)
	trimState(&loaded, maxEntries)
	j.state = loaded
	return j, nil
}

// Path returns the filesystem path backing the journal.
func (j *Journal) Path() string {
	return j.path
}

// ServerID returns the persisted server identifier.
func (j *Journal) ServerID() string {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.state.ServerID
}

// SetServerID updates the persisted server identifier and atomically writes the journal if changed.
func (j *Journal) SetServerID(serverID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.state.ServerID == serverID {
		return nil
	}
	prev := j.state.ServerID
	j.state.ServerID = serverID
	if err := j.saveLocked(); err != nil {
		j.state.ServerID = prev
		return err
	}
	return nil
}

// RecordResult persists a completed operation result by idempotencyKey using an atomic write-and-rename.
func (j *Journal) RecordResult(idempotencyKey string, res contracts.OperationResult) error {
	if idempotencyKey == "" {
		idempotencyKey = res.IdempotencyKey
	}
	if idempotencyKey == "" {
		return errors.New("idempotency_key is required")
	}
	res.IdempotencyKey = idempotencyKey

	j.mu.Lock()
	defer j.mu.Unlock()

	if j.state.Completed == nil {
		j.state.Completed = make(map[string]contracts.OperationResult)
	}

	j.state.Completed[idempotencyKey] = res
	j.state.Order = removeString(j.state.Order, idempotencyKey)
	j.state.Order = append(j.state.Order, idempotencyKey)
	trimState(&j.state, j.maxEntries)

	j.state.LastAppliedOperationID = res.OperationID
	if !res.CompletedAt.IsZero() {
		j.state.LastAppliedAt = res.CompletedAt.UTC()
	} else {
		j.state.LastAppliedAt = time.Now().UTC()
	}

	return j.saveLocked()
}

// Lookup returns a previously recorded OperationResult for idempotencyKey if present.
func (j *Journal) Lookup(idempotencyKey string) (contracts.OperationResult, bool) {
	if idempotencyKey == "" {
		return contracts.OperationResult{}, false
	}
	j.mu.RLock()
	defer j.mu.RUnlock()
	res, ok := j.state.Completed[idempotencyKey]
	return res, ok
}

// LastApplied returns the most recently applied operation ID and completion timestamp.
func (j *Journal) LastApplied() (string, time.Time) {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.state.LastAppliedOperationID, j.state.LastAppliedAt
}

// Len returns the number of completed operation entries currently retained in the journal.
func (j *Journal) Len() int {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return len(j.state.Completed)
}

func (j *Journal) saveLocked() error {
	payload, err := json.MarshalIndent(j.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal journal: %w", err)
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(j.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create journal dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".agent_state_*.tmp")
	if err != nil {
		return fmt.Errorf("create temp journal file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temp journal file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		return fmt.Errorf("write temp journal file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp journal file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp journal file: %w", err)
	}
	if err := os.Rename(tmpPath, j.path); err != nil {
		return fmt.Errorf("rename journal file: %w", err)
	}
	cleanup = false
	return nil
}

func reconcileOrder(completed map[string]contracts.OperationResult, order []string) []string {
	seen := make(map[string]struct{}, len(completed))
	clean := make([]string, 0, len(completed))
	for _, k := range order {
		if _, exists := completed[k]; !exists {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		clean = append(clean, k)
	}

	if len(clean) < len(completed) {
		missing := make([]string, 0, len(completed)-len(clean))
		for k := range completed {
			if _, ok := seen[k]; !ok {
				missing = append(missing, k)
			}
		}
		sort.Slice(missing, func(i, j int) bool {
			ti := completed[missing[i]].CompletedAt
			tj := completed[missing[j]].CompletedAt
			if !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return missing[i] < missing[j]
		})
		clean = append(clean, missing...)
	}
	return clean
}

func trimState(st *JournalState, maxEntries int) {
	if len(st.Order) <= maxEntries {
		return
	}
	excess := len(st.Order) - maxEntries
	for _, key := range st.Order[:excess] {
		delete(st.Completed, key)
	}
	st.Order = append([]string(nil), st.Order[excess:]...)
}

func removeString(items []string, target string) []string {
	if len(items) == 0 {
		return items
	}
	out := items[:0]
	for _, item := range items {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}
