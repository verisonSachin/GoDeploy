# GoDeploy

Self-hostable web platform for provisioning and managing Ubuntu VPS infrastructure and deploying Go web applications from a single interface.

> Status: **Phase 9 deployment lifecycle in progress; Phase 10 started** — Phase 9 has deployment records, scoped deploy/rollback APIs, digest-pinned Compose execution, health verification, and rollback without volume deletion. Phase 10 now has a server-detail DNS preflight UI that displays required A/AAAA records and compares resolved addresses with the managed server. Application editing, encrypted secret delivery, pre-deployment backups, migration hooks, Git-push automation, app-associated multi-domain management, port reachability checks, and renewal-timer verification remain. See [PROJECT.md](PROJECT.md) and [PLAN.md](PLAN.md) for the full roadmap.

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
