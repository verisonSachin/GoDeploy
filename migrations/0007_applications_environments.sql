-- Phase 8 schema: applications, staging/production environments, and encrypted secrets.

CREATE TABLE IF NOT EXISTS applications (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    repository_url TEXT NOT NULL,
    branch TEXT NOT NULL DEFAULT 'main',
    build_mode TEXT NOT NULL CHECK (build_mode IN ('dockerfile', 'managed')),
    dockerfile_path TEXT NOT NULL DEFAULT 'Dockerfile',
    build_context TEXT NOT NULL DEFAULT '.',
    package TEXT NOT NULL DEFAULT './...',
    cgo_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    cgo_runtime_libraries JSONB NOT NULL DEFAULT '[]'::jsonb,
    image_ref TEXT NOT NULL DEFAULT '',
    registry TEXT NOT NULL DEFAULT '',
    container_port INTEGER NOT NULL CHECK (container_port BETWEEN 1 AND 65535),
    health_check_path TEXT NOT NULL DEFAULT '',
    restart_policy TEXT NOT NULL CHECK (restart_policy IN ('no', 'on-failure', 'always', 'unless-stopped')),
    cpu_limit TEXT NOT NULL DEFAULT '',
    memory_limit TEXT NOT NULL DEFAULT '',
    storage_paths JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, project_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_applications_project ON applications (organization_id, project_id);
CREATE INDEX IF NOT EXISTS idx_applications_server ON applications (server_id);

CREATE TABLE IF NOT EXISTS application_environments (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (name IN ('staging', 'production')),
    variables JSONB NOT NULL DEFAULT '{}'::jsonb,
    encrypted_secrets JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (application_id, name)
);
