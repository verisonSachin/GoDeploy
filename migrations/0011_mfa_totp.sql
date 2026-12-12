-- Phase 13: MFA/TOTP enrollment state. Secrets remain encrypted in application code and are never returned in login responses.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS totp_enrollment_status TEXT NOT NULL DEFAULT 'disabled'
        CHECK (totp_enrollment_status IN ('disabled', 'pending', 'enabled')),
    ADD COLUMN IF NOT EXISTS totp_secret_envelope JSONB,
    ADD COLUMN IF NOT EXISTS totp_recovery_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS totp_enabled_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS totp_last_used_window BIGINT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_totp_enabled
    ON users(id) WHERE totp_enrollment_status='enabled';
