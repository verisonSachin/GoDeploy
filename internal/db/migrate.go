package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// QueryExec abstracts transactional SQL execution for migrations and seeds.
type QueryExec interface {
	Exec(ctx context.Context, query string, args ...any) error
	HasMigration(ctx context.Context, version string) (bool, error)
}

// Migration represents a single ordered SQL migration script.
type Migration struct {
	Version  string
	Name     string
	SQL      string
	Checksum string
}

// LoadMigrations reads and sorts *.sql migrations from fsys by filename.
func LoadMigrations(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read migrations dir: %w", err)
	}

	var migrations []Migration
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		raw, err := fs.ReadFile(fsys, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		sqlText := strings.TrimSpace(string(raw))
		if sqlText == "" {
			return nil, fmt.Errorf("migration %s is empty", entry.Name())
		}
		version := strings.SplitN(entry.Name(), "_", 2)[0]
		sum := sha256.Sum256(raw)
		migrations = append(migrations, Migration{
			Version:  version,
			Name:     entry.Name(),
			SQL:      sqlText,
			Checksum: hex.EncodeToString(sum[:]),
		})
	}

	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].Name < migrations[j].Name
	})
	return migrations, nil
}

// ApplyMigrations executes any unapplied migrations in lexicographical order.
func ApplyMigrations(ctx context.Context, qe QueryExec, fsys fs.FS) ([]string, error) {
	if err := qe.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW());`); err != nil {
		return nil, fmt.Errorf("ensure schema_migrations: %w", err)
	}

	migs, err := LoadMigrations(fsys)
	if err != nil {
		return nil, err
	}

	var applied []string
	for _, m := range migs {
		exists, err := qe.HasMigration(ctx, m.Version)
		if err != nil {
			return applied, fmt.Errorf("check migration %s: %w", m.Version, err)
		}
		if exists {
			continue
		}
		if err := qe.Exec(ctx, m.SQL); err != nil {
			return applied, fmt.Errorf("apply migration %s: %w", m.Name, err)
		}
		if err := qe.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING;`, m.Version); err != nil {
			return applied, fmt.Errorf("record migration %s: %w", m.Version, err)
		}
		applied = append(applied, m.Name)
	}
	return applied, nil
}

// SeedDevelopment inserts idempotent baseline development records (default organization and project).
func SeedDevelopment(ctx context.Context, qe QueryExec) error {
	const (
		devOrgID     = "00000000-0000-0000-0000-000000000001"
		devProjectID = "00000000-0000-0000-0000-000000000002"
	)
	if err := qe.Exec(ctx, `
		INSERT INTO organizations (id, slug, name)
		VALUES ($1, 'default', 'Default Workspace')
		ON CONFLICT (slug) DO NOTHING;`, devOrgID); err != nil {
		return fmt.Errorf("seed organization: %w", err)
	}
	if err := qe.Exec(ctx, `
		INSERT INTO projects (id, organization_id, slug, name, description)
		VALUES ($1, $2, 'demo-go-app', 'Demo Go Project', 'Development seed project')
		ON CONFLICT (organization_id, slug) DO NOTHING;`, devProjectID, devOrgID); err != nil {
		return fmt.Errorf("seed project: %w", err)
	}
	return nil
}
