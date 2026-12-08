-- 0009_persist_missing_fields.sql
-- Columns for fields the application models carry but earlier migrations did not store.

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS known_hosts_line TEXT NOT NULL DEFAULT '';

ALTER TABLE applications
    ADD COLUMN IF NOT EXISTS domains JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS pre_deploy_backup BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS backup_sqlite_path TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS backup_destination TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS migration_hooks JSONB NOT NULL DEFAULT '[]'::jsonb;
