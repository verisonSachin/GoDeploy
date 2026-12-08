-- 0003_durable_operations.sql
-- Phase 3 schema: durable operation leasing, resource locking, logs, and progress events.

ALTER TABLE operations
    ADD COLUMN IF NOT EXISTS project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS actor_role TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS payload BYTEA,
    ADD COLUMN IF NOT EXISTS resource_lock_key TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS lease_owner TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS attempt INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_attempts INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS retryable BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS cancel_requested_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS exit_code INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS error_code TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS error_message TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS confirmation_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS audit_event_id UUID;

CREATE INDEX IF NOT EXISTS idx_operations_queue_claim
    ON operations (state, created_at);

CREATE INDEX IF NOT EXISTS idx_operations_lease_expiry
    ON operations (state, lease_expires_at);

CREATE UNIQUE INDEX IF NOT EXISTS idx_operations_active_resource_lock
    ON operations (resource_lock_key)
    WHERE state = 'Running' AND resource_lock_key <> '';

CREATE TABLE IF NOT EXISTS operation_logs (
    id UUID PRIMARY KEY,
    operation_id UUID NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    stream TEXT NOT NULL CHECK (stream IN ('stdout', 'stderr', 'system')),
    line TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (operation_id, seq)
);

CREATE TABLE IF NOT EXISTS operation_events (
    id UUID PRIMARY KEY,
    operation_id UUID NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    step TEXT NOT NULL,
    message TEXT NOT NULL,
    percent INTEGER NOT NULL DEFAULT 0,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (operation_id, seq)
);
