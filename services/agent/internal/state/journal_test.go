package state

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

func TestJournalPersistencePermissionsAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent_state.json")

	j, err := LoadJournal(path)
	if err != nil {
		t.Fatalf("LoadJournal empty: %v", err)
	}
	if err := j.SetServerID("srv-123"); err != nil {
		t.Fatalf("SetServerID: %v", err)
	}

	t1 := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	res1 := contracts.OperationResult{
		OperationID:    "op-1",
		IdempotencyKey: "idem-1",
		State:          contracts.JobStateSucceeded,
		ExitCode:       0,
		Summary:        "done 1",
		StartedAt:      t1.Add(-2 * time.Second),
		CompletedAt:    t1,
	}
	if err := j.RecordResult("idem-1", res1); err != nil {
		t.Fatalf("RecordResult: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat journal file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected file mode 0600, got %o", perm)
	}

	// Reload in a fresh Journal instance (simulates agent restart).
	reloaded, err := LoadJournal(path)
	if err != nil {
		t.Fatalf("LoadJournal reload: %v", err)
	}
	if reloaded.ServerID() != "srv-123" {
		t.Fatalf("expected server_id srv-123, got %q", reloaded.ServerID())
	}

	got, ok := reloaded.Lookup("idem-1")
	if !ok {
		t.Fatal("expected idem-1 to be present after reload")
	}
	if got.OperationID != "op-1" || got.Summary != "done 1" {
		t.Fatalf("unexpected reloaded result: %+v", got)
	}

	lastID, lastAt := reloaded.LastApplied()
	if lastID != "op-1" || !lastAt.Equal(t1) {
		t.Fatalf("unexpected LastApplied (%q, %v)", lastID, lastAt)
	}
}

func TestJournalFIFOTrimmingAndDefaultLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent_state.json")

	j, err := LoadJournalWithLimit(path, 3)
	if err != nil {
		t.Fatalf("LoadJournalWithLimit: %v", err)
	}

	base := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)
	for i := 1; i <= 5; i++ {
		err := j.RecordResult(fmt.Sprintf("idem-%d", i), contracts.OperationResult{
			OperationID: fmt.Sprintf("op-%d", i),
			State:       contracts.JobStateSucceeded,
			Summary:     fmt.Sprintf("summary-%d", i),
			CompletedAt: base.Add(time.Duration(i) * time.Second),
		})
		if err != nil {
			t.Fatalf("RecordResult %d: %v", i, err)
		}
	}

	if j.Len() != 3 {
		t.Fatalf("expected journal len 3 after trimming, got %d", j.Len())
	}
	if _, ok := j.Lookup("idem-1"); ok {
		t.Fatal("expected oldest entry idem-1 to be trimmed")
	}
	if _, ok := j.Lookup("idem-2"); ok {
		t.Fatal("expected second oldest entry idem-2 to be trimmed")
	}
	for _, k := range []string{"idem-3", "idem-4", "idem-5"} {
		if _, ok := j.Lookup(k); !ok {
			t.Fatalf("expected recent entry %s to remain", k)
		}
	}

	// Reload and verify trimmed state persisted cleanly.
	reloaded, err := LoadJournalWithLimit(path, 3)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Len() != 3 {
		t.Fatalf("expected reloaded len 3, got %d", reloaded.Len())
	}
	lastID, _ := reloaded.LastApplied()
	if lastID != "op-5" {
		t.Fatalf("expected last applied op-5, got %q", lastID)
	}
}

func TestJournalDefault500CapAndConcurrentAccess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent_state.json")

	j, err := LoadJournal(path)
	if err != nil {
		t.Fatalf("LoadJournal: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 150; i++ {
				key := fmt.Sprintf("w%d-k%d", worker, i)
				_ = j.RecordResult(key, contracts.OperationResult{
					OperationID: fmt.Sprintf("op-%s", key),
					State:       contracts.JobStateSucceeded,
					CompletedAt: time.Now().UTC(),
				})
				_, _ = j.Lookup(key)
				_, _ = j.LastApplied()
			}
		}(g)
	}
	wg.Wait()

	if j.Len() != DefaultMaxCompleted {
		t.Fatalf("expected default cap %d after 600 writes, got %d", DefaultMaxCompleted, j.Len())
	}
}
