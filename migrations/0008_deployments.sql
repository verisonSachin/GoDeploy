-- Phase 9 schema: deployment lifecycle, exact image references, and application operation links.

CREATE TABLE IF NOT EXISTS deployments (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    operation_id UUID UNIQUE REFERENCES operations(id) ON DELETE SET NULL,
    image_ref TEXT NOT NULL,
    previous_image TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK (state IN (
        'Queued', 'Preparing', 'Building', 'Publishing', 'Pulling',
        'Starting', 'Health Checking', 'Successful', 'Build Failed',
        'Deploy Failed', 'Health Check Failed', 'Cancelled'
    )),
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_deployments_application
    ON deployments (organization_id, application_id, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_deployments_one_active_per_application
    ON deployments (organization_id, application_id)
    WHERE state IN ('Queued', 'Preparing', 'Building', 'Publishing', 'Pulling', 'Starting', 'Health Checking');
