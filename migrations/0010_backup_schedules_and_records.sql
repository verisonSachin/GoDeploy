-- Phase 11: persistent SQLite backup schedules and verified backup records.

CREATE TABLE IF NOT EXISTS backup_schedules (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    cron_expression TEXT NOT NULL,
    sqlite_path TEXT NOT NULL,
    destination_prefix TEXT NOT NULL,
    external_destination TEXT NOT NULL DEFAULT '',
    retention_count INTEGER NOT NULL DEFAULT 14 CHECK (retention_count BETWEEN 1 AND 365),
    encryption_required BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_enqueued_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, application_id)
);

CREATE TABLE IF NOT EXISTS backup_records (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    operation_id UUID UNIQUE REFERENCES operations(id) ON DELETE SET NULL,
    schedule_id UUID REFERENCES backup_schedules(id) ON DELETE SET NULL,
    state TEXT NOT NULL CHECK (state IN ('Queued', 'Running', 'Succeeded', 'Failed', 'Cancelled')),
    sqlite_path TEXT NOT NULL,
    artifact_path TEXT NOT NULL,
    external_destination TEXT NOT NULL DEFAULT '',
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    encrypted BOOLEAN NOT NULL DEFAULT FALSE,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    checksum_sha256 TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_backup_records_application
    ON backup_records (organization_id, application_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_backup_schedules_due
    ON backup_schedules (enabled, last_enqueued_at);
