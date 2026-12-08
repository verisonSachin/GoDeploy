package providers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// SQLStore persists provider connections, repositories, and releases in PostgreSQL.
type SQLStore struct{ db *sql.DB }

// NewSQLStore constructs a PostgreSQL-backed provider store.
func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

const connectionColumns = `id::text, organization_id::text, provider, account, created_at, revoked_at,
	github_token_envelope, webhook_secret_envelope, ghcr_username, ghcr_token_envelope`

const repositoryColumns = `id::text, organization_id::text, connection_id::text, owner, name, default_branch, created_at`

type scanner interface{ Scan(...any) error }

// CreateConnection stores encrypted envelopes only. Reconnecting a revoked account replaces its credentials.
func (s *SQLStore) CreateConnection(ctx context.Context, c Connection) error {
	github, err := json.Marshal(c.GitHubToken)
	if err != nil {
		return err
	}
	webhook, err := json.Marshal(c.WebhookSecret)
	if err != nil {
		return err
	}
	ghcr, err := json.Marshal(c.GHCRToken)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO provider_connections
		(id, organization_id, provider, account, created_at, github_token_envelope,
		 webhook_secret_envelope, ghcr_username, ghcr_token_envelope)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9::jsonb)
		ON CONFLICT (organization_id, provider, account) DO NOTHING`,
		c.ID, c.OrganizationID, c.Provider, c.Account, c.CreatedAt, string(github), string(webhook), c.GHCRUsername, string(ghcr))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return errors.New("provider account is already connected")
}

func scanConnection(row scanner) (Connection, error) {
	var c Connection
	var revoked sql.NullTime
	var github, webhook, ghcr []byte
	err := row.Scan(&c.ID, &c.OrganizationID, &c.Provider, &c.Account, &c.CreatedAt, &revoked,
		&github, &webhook, &c.GHCRUsername, &ghcr)
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	if err != nil {
		return Connection{}, err
	}
	if revoked.Valid {
		c.RevokedAt = &revoked.Time
	}
	if err := json.Unmarshal(github, &c.GitHubToken); err != nil {
		return Connection{}, err
	}
	if err := json.Unmarshal(webhook, &c.WebhookSecret); err != nil {
		return Connection{}, err
	}
	if err := json.Unmarshal(ghcr, &c.GHCRToken); err != nil {
		return Connection{}, err
	}
	return c, nil
}

func (s *SQLStore) GetConnection(ctx context.Context, orgID, id string) (Connection, error) {
	return scanConnection(s.db.QueryRowContext(ctx, `SELECT `+connectionColumns+`
		FROM provider_connections WHERE organization_id=$1 AND id=$2`, orgID, id))
}

func (s *SQLStore) ListConnections(ctx context.Context, orgID string) ([]Connection, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+connectionColumns+`
		FROM provider_connections WHERE organization_id=$1 ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Connection, 0)
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLStore) RevokeConnection(ctx context.Context, orgID, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE provider_connections SET revoked_at=$3
		WHERE organization_id=$1 AND id=$2`, orgID, id, at)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return ErrNotFound
}

func (s *SQLStore) CreateRepository(ctx context.Context, r Repository) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO provider_repositories
		(id, organization_id, connection_id, owner, name, default_branch, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (organization_id, owner, name) DO NOTHING`,
		r.ID, r.OrganizationID, r.ConnectionID, r.Owner, r.Name, r.DefaultBranch, r.CreatedAt)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return errors.New("repository is already registered")
}

func scanRepository(row scanner) (Repository, error) {
	var r Repository
	err := row.Scan(&r.ID, &r.OrganizationID, &r.ConnectionID, &r.Owner, &r.Name, &r.DefaultBranch, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Repository{}, ErrNotFound
	}
	return r, err
}

func (s *SQLStore) GetRepository(ctx context.Context, orgID, id string) (Repository, error) {
	return scanRepository(s.db.QueryRowContext(ctx, `SELECT `+repositoryColumns+`
		FROM provider_repositories WHERE organization_id=$1 AND id=$2`, orgID, id))
}

func (s *SQLStore) ListRepositories(ctx context.Context, orgID string) ([]Repository, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+repositoryColumns+`
		FROM provider_repositories WHERE organization_id=$1 ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Repository, 0)
	for rows.Next() {
		r, err := scanRepository(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLStore) CreateRelease(ctx context.Context, r Release) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO provider_releases
		(id, organization_id, repository_id, branch, commit_sha, image_ref, image_digest, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		r.ID, r.OrganizationID, r.RepositoryID, r.Branch, r.CommitSHA, r.ImageRef, r.ImageDigest, r.CreatedAt)
	return err
}

func (s *SQLStore) ListReleases(ctx context.Context, orgID string) ([]Release, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id::text, organization_id::text, repository_id::text, branch,
		commit_sha, image_ref, image_digest, created_at FROM provider_releases
		WHERE organization_id=$1 ORDER BY created_at`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Release, 0)
	for rows.Next() {
		var r Release
		if err := rows.Scan(&r.ID, &r.OrganizationID, &r.RepositoryID, &r.Branch, &r.CommitSHA,
			&r.ImageRef, &r.ImageDigest, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
