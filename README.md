# GoDeploy

Self-hostable web platform for provisioning and managing Ubuntu VPS infrastructure and deploying Go web applications from a single interface.

> Status: **Phases 0–10 foundations implemented and verified** — Authentication/RBAC, durable operations, server bootstrap/provisioning, GitHub/GHCR metadata, typed builds, deployment and rollback, sealed secrets, migration hooks, pre-deployment SQLite backup, Nginx/Certbot, DNS preflight, port reachability, and renewal checks are implemented. Standalone backup create/restore APIs and agent execution now include isolated restore verification and explicit confirmation. Remaining major work includes persistent backup records/scheduling, external/object backup storage, notifications, MFA, expanded recovery testing, and MVP release documentation. See [PROJECT.md](PROJECT.md) and [PLAN.md](PLAN.md) for the full roadmap.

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
