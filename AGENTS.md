# AGENTS.md

This file provides project context, architectural rules, and implementation guidance for AI coding agents working in this repository.

## Project Overview

**GoDeploy** (working title) is a self-hostable web platform for provisioning and managing VPS infrastructure and deploying Go web applications from a single interface.

- **Initial target platform**: Ubuntu Server 24.04 LTS (`amd64`), Docker Engine + Docker Compose plugin, Nginx, UFW, Certbot (Let's Encrypt), GitHub, GHCR, and SQLite-aware persistent storage.
- **Current repository state**: Phase 0 through Phase 7 foundations are implemented and verified, including authentication/RBAC, durable operations, server bootstrap, baseline provisioning, GitHub/GHCR provider metadata, typed Go builds, and registry publishing operations. Phase 8 application APIs, inventory, staging/production environments, and encrypted secrets are implemented; application editing remains planned. Phase 9 deployment records, scoped deploy/rollback APIs, digest-pinned Compose execution, health verification, and image-only rollback are implemented; secure environment-secret delivery, pre-deployment backups, migration hooks, and Git-push automation remain. Phase 10 has validated domain configuration, DNS preflight with required-record output, Nginx/Certbot operations, HTTPS redirects, expiry tracking, and actionable issuance errors; a server-detail DNS preflight UI was added, while app-associated multi-domain management, port reachability checks, and renewal-timer verification remain.

## Authoritative Documentation

- [`PROJECT.md`](PROJECT.md) — Product scope, architecture, security model, data model, UX workflows, and MVP definition.
- [`PLAN.md`](PLAN.md) — Phased implementation checklist (Phase 0 through Phase 15), priority matrix (P0/P1/P2), testing strategy, and milestones.

## Architecture & Component Boundaries

GoDeploy consists of three layers:

1. **Control Plane** (`apps/web`, `services/api`, `services/scheduler`)
   - Web UI, API, authentication, sessions, RBAC (`Owner`, `Admin`, `Operator`, `Developer`, `Read-only`), organizations/projects, desired-state storage, durable job orchestration, secrets encryption, and append-only audit logging.
   - Must **not** execute arbitrary privileged commands on servers during synchronous HTTP request handling.
2. **Server Agent** (`services/agent`)
   - Small Go service installed on each managed VPS.
   - Communicates over authenticated, encrypted transport with per-server identity.
   - Executes only **typed, allowlisted, schema-validated operations** (e.g., `server.inspect`, `server.install_docker`, `firewall.apply`, `nginx.configure_site`, `certificate.issue`, `application.deploy`, `application.rollback`, `backup.create`, `backup.restore`).
   - Enforces parameter validation, timeouts, concurrency locks, and idempotency.
3. **Optional SSH Bootstrap**
   - Used only for initial server inspection and agent installation before the agent exists.
   - Must verify SSH host keys (never disable host-key verification) and avoid storing plaintext private keys in the database.

### Planned Logical Repository Layout

From `PLAN.md` (logical layout, not a mandate to force all components into a single binary):

```text
godeploy/
├── apps/web/                 # Web UI
├── services/
│   ├── api/                  # Control-plane API
│   ├── scheduler/            # Background jobs
│   └── agent/                # VPS agent
├── internal/
│   ├── auth/
│   ├── organizations/
│   ├── projects/
│   ├── servers/
│   ├── applications/
│   ├── deployments/
│   ├── operations/
│   ├── secrets/
│   ├── audit/
│   └── providers/
├── migrations/
├── deploy/
│   ├── compose.yaml
│   └── nginx/
└── docs/
```

## Non-Negotiable Engineering & Security Rules

1. **Follow dependency order**: Build authentication/RBAC (Phase 2), the durable job/operation engine (Phase 3), and the secure server execution layer (Phase 4) *before* exposing UI actions that mutate server state.
2. **No arbitrary shell execution**: Never pass free-form shell command strings from the browser or control plane to the agent. Every infrastructure action must be a typed operation with a schema, authorization check, timeout, idempotency key, and audit record.
3. **Privileged operation workflow**: For disruptive or destructive actions (SSH, firewall, Linux users, disk cleanup, restore, server decommission), always:
   - Inspect/show current state
   - Preview proposed changes and impact
   - Require explicit confirmation from an authorized user
   - Create a recovery checkpoint when possible
   - Execute with a timeout, verify the result, and record an audit event
4. **Prevent server lockout**:
   - Preserve active SSH access paths; add SSH allow rules before enabling UFW.
   - Validate SSH (`sshd -t`) and Nginx (`nginx -t`) configurations before reloading services.
   - Bind managed application container ports to loopback by default (Docker-published ports can bypass UFW).
   - Never remove the last working administrator SSH key or disable password auth before key-based access is verified.
5. **Secrets & credential hygiene**:
   - Encrypt secrets, provider tokens, and registry credentials at rest.
   - Redact secrets in UI responses, operation inputs, build logs, and audit logs.
   - Never store plaintext passwords, SSH private keys, or registry tokens in ordinary database columns.
   - Never bake production runtime secrets into Docker build layers.
6. **Data safety & durability**:
   - Jobs must survive control-plane restarts and handle agent reconnects without duplicate destructive execution.
   - Distinguish desired state from observed state in the UI.
   - Never delete persistent volumes or SQLite data when recreating or rolling back application containers.
   - Support SQLite online backups and isolated restore verification before production overwrite.
7. **Deployment & server state machines**:
   - Server states: `Pending`, `Connecting`, `Provisioning`, `Ready`, `Degraded`, `Offline`, `Removing`, `Error`.
   - Deployment states: `Queued → Preparing → Building → Publishing → Pulling → Starting → Health Checking → Successful` (failure states: `Build Failed`, `Deploy Failed`, `Health Check Failed`, `Cancelled`).

## Build, Test, and Development Conventions

- Keep each phase usable and testable before moving to the next.
- **Unit tests**: Config validation, RBAC policy checks, operation schema validation, firewall rule validation, Nginx template generation, deployment state transitions, secret masking, idempotency/retry behavior.
- **Integration tests**: Agent authentication, job queue/worker execution, Compose generation, GHCR pull, SQLite backup/restore, Nginx/Certbot adapters.
- **E2E tests**: Run only against disposable Ubuntu 24.04 VMs/containers—never run destructive provisioning tests against a developer's daily-use machine.
- When adding GitHub Actions workflows, pin actions to reviewed full commit SHAs (per Phase 13).
