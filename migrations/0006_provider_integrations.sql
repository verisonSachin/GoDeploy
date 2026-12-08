-- Phase 6 schema: GitHub/GHCR provider connections and repository release metadata.

CREATE TABLE IF NOT EXISTS provider_connections (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('github')),
    account TEXT NOT NULL,
    github_token_envelope JSONB,
    webhook_secret_envelope JSONB,
    ghcr_username TEXT NOT NULL DEFAULT '',
    ghcr_token_envelope JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    UNIQUE (organization_id, provider, account)
);

CREATE TABLE IF NOT EXISTS provider_repositories (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    connection_id UUID NOT NULL REFERENCES provider_connections(id) ON DELETE CASCADE,
    owner TEXT NOT NULL,
    name TEXT NOT NULL,
    default_branch TEXT NOT NULL DEFAULT 'main',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, owner, name)
);

CREATE TABLE IF NOT EXISTS provider_releases (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES provider_repositories(id) ON DELETE CASCADE,
    branch TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    image_ref TEXT NOT NULL DEFAULT '',
    image_digest TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_provider_releases_repository
    ON provider_releases (repository_id, created_at DESC);
