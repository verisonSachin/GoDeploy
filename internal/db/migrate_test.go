package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/godeploy/godeploy/migrations"
)

type fakeQueryExec struct {
	applied  map[string]bool
	executed []string
}

func (f *fakeQueryExec) Exec(_ context.Context, query string, args ...any) error {
	f.executed = append(f.executed, query)
	if strings.Contains(query, "INSERT INTO schema_migrations") && len(args) == 1 {
		if v, ok := args[0].(string); ok {
			f.applied[v] = true
		}
	}
	return nil
}

func (f *fakeQueryExec) HasMigration(_ context.Context, version string) (bool, error) {
	return f.applied[version], nil
}

func TestLoadEmbeddedMigrations(t *testing.T) {
	migs, err := LoadMigrations(migrations.FS)
	if err != nil {
		t.Fatalf("failed to load embedded migrations: %v", err)
	}
	if len(migs) == 0 {
		t.Fatal("expected at least one embedded migration")
	}
	if migs[0].Version != "0001" {
		t.Fatalf("expected first migration version 0001, got %q", migs[0].Version)
	}
	latest := migs[len(migs)-1]
	if latest.Version != "0010" || latest.Name != "0010_backup_schedules_and_records.sql" {
		t.Fatalf("expected latest migration 0010_backup_schedules_and_records.sql, got %q %q", latest.Version, latest.Name)
	}
}

func TestApplyMigrationsIsOrderedAndIdempotent(t *testing.T) {
	fsys := fstest.MapFS{
		"0002_second.sql": {Data: []byte("CREATE TABLE two (id INT);")},
		"0001_first.sql":  {Data: []byte("CREATE TABLE one (id INT);")},
	}
	qe := &fakeQueryExec{applied: map[string]bool{}}

	applied, err := ApplyMigrations(context.Background(), qe, fsys)
	if err != nil {
		t.Fatalf("first apply failed: %v", err)
	}
	if len(applied) != 2 || applied[0] != "0001_first.sql" || applied[1] != "0002_second.sql" {
		t.Fatalf("unexpected applied order: %v", applied)
	}

	appliedAgain, err := ApplyMigrations(context.Background(), qe, fsys)
	if err != nil {
		t.Fatalf("second apply failed: %v", err)
	}
	if len(appliedAgain) != 0 {
		t.Fatalf("expected zero migrations on rerun, got %v", appliedAgain)
	}
}

func TestSeedDevelopment(t *testing.T) {
	qe := &fakeQueryExec{applied: map[string]bool{}}
	if err := SeedDevelopment(context.Background(), qe); err != nil {
		t.Fatalf("seed failed: %v", err)
	}
	if len(qe.executed) != 2 {
		t.Fatalf("expected 2 seed statements, got %d", len(qe.executed))
	}
}
