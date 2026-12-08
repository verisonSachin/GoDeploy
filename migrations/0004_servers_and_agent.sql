-- 0004_servers_and_agent.sql
-- Phase 4 schema: server host telemetry, agent identity/enrollment, and bootstrap plans.

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS ssh_user TEXT NOT NULL DEFAULT 'root',
    ADD COLUMN IF NOT EXISTS host_key_fingerprint TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS cpu_cores INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS memory_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS disk_total_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS disk_free_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS agent_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS desired_agent_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_heartbeat_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS bootstrap_approved_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS bootstrap_approved_by UUID REFERENCES users(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_servers_org_state
    ON servers (organization_id, state);

CREATE TABLE IF NOT EXISTS server_agents (
    id UUID PRIMARY KEY,
    server_id UUID NOT NULL UNIQUE REFERENCES servers(id) ON DELETE CASCADE,
    cert_serial TEXT NOT NULL DEFAULT '',
    cert_pem TEXT NOT NULL DEFAULT '',
    public_key_pem TEXT NOT NULL DEFAULT '',
    enrollment_token_hash TEXT NOT NULL DEFAULT '',
    enrollment_expires_at TIMESTAMPTZ,
    enrolled_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    last_heartbeat_at TIMESTAMPTZ,
    last_applied_state JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS server_bootstrap_plans (
    id UUID PRIMARY KEY,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    preflight JSONB NOT NULL DEFAULT '{}'::jsonb,
    plan JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL CHECK (status IN (
        'pending_approval', 'approved', 'bootstrapping', 'completed', 'failed', 'rejected'
    )),
    approved_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    approved_at TIMESTAMPTZ,
    confirmation_id TEXT NOT NULL DEFAULT '',
    bootstrap_revoked_at TIMESTAMPTZ,
    revocation_guidance TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_server_bootstrap_plans_server_created
    ON server_bootstrap_plans (server_id, created_at DESC);
