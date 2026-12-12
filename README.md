# GoDeploy

Self-hostable web platform for provisioning and managing Ubuntu VPS infrastructure and deploying Go web applications from a single interface.

> Status: **Phases 0–11 foundations implemented and substantially verified** — Authentication/RBAC, durable operations, server bootstrap/provisioning, GitHub/GHCR metadata, typed builds, deployment and rollback, sealed secrets, migration hooks, pre-deployment SQLite backup, Nginx/Certbot, DNS preflight, port reachability, renewal checks, server-resource monitoring, standalone backup/restore, SQL-backed backup persistence, retention policy, and audit-safe webhook notifications are implemented. TOTP primitives, replay protection, recovery-code hashes, and MFA schema foundation are also implemented but login challenge enforcement is not yet complete. Remaining major work includes object-storage upload, notification routing, MFA login integration, expanded recovery testing, and MVP release documentation. See [PROJECT.md](PROJECT.md) and [PLAN.md](PLAN.md) for the full roadmap.

## Repository Layout

- `apps/web/` — Server-rendered Go HTML templates, HTMX partials, and embedded static assets.
- `services/api/` — Control-plane HTTP server (`/healthz`, `/readyz`, web UI, and future API routes).
- `services/scheduler/` — Background job scheduler/worker service.
- `services/agent/` — Standalone Go module for the VPS server agent (`pkg/contracts`-enforced typed operations only).
- `pkg/contracts/` — Zero-dependency shared typed operation envelopes, state enums, and validation rules.
- `internal/` — Control-plane packages (`config`, `logging`, `health`, `db`, and domain module foundations).
- `migrations/` — Embedded numbered PostgreSQL SQL migrations.
- `deploy/` — Local dev and self-hosted Docker Compose stacks, Dockerfiles, and Nginx config examples.
- `docs/` — Phase 0 ADRs (`docs/adr/`), [THREAT_MODEL.md](docs/THREAT_MODEL.md), and [MVP.md](docs/MVP.md).

## Local Development

```bash
cp .env.example .env
make dev-up      # Start local PostgreSQL 17
make test        # Run tests across control plane, contracts, and agent
make build       # Build api, scheduler, and linux/amd64 agent binaries into bin/
```

Run the control-plane API locally:

```bash
go run ./services/api
```


login :
email: owner@acme.test
password: owner-secure-pass-1
Then visit `http://127.0.0.1:8080/`, `http://127.0.0.1:8080/healthz`, and `http://127.0.0.1:8080/readyz`.

## Backup and Restore Safety

- SQLite online backups use the typed `backup.create` agent operation and verify the artifact before reporting success.
- Application restore previews do not mutate the database. Production restore requires `confirmed: true` and should use `isolated_verify: true` first.
- Backup schedules are application-scoped and support cron expressions, retention counts, encryption requirements, and external destination metadata.
- Persistent PostgreSQL data and application volumes must be included in control-plane/host disaster-recovery procedures; migration `0010` is the latest embedded schema migration.

## Recovery and Release Checklist

- [ ] Exercise control-plane restart while jobs are Running or Queued.
- [ ] Exercise agent restart and network interruption with duplicate operation delivery.
- [ ] Test SSH, UFW, Nginx, and Certbot failure recovery on disposable Ubuntu 24.04 hosts.
- [ ] Test application rollback and isolated SQLite restore verification.
- [ ] Test control-plane PostgreSQL backup and restore.
- [ ] Test agent revocation and server decommission workflows.
- [ ] Complete end-to-end clean-server onboarding and domain/TLS acceptance.
- [ ] Complete security review, dependency/image scanning, and pin GitHub Actions before MVP tagging.

## Known Limitations

- Backup schedules and records have SQL-store support, but scheduling workers and automatic retention pruning still need end-to-end wiring.
- External object-storage upload requires provider-specific implementation; `s3://` destinations are validated in configuration.
- MFA/TOTP primitives and schema foundations exist, but login challenge/recovery-session enforcement is not yet integrated.
- Webhook notifications are implemented as a validated delivery primitive; organization-level notification configuration and scheduler dispatch remain.
- Destructive/server recovery tests should run only against disposable Ubuntu 24.04 hosts.
