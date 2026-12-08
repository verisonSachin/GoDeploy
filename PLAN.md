# GoDeploy --- Implementation Plan

## 1. Objective

Build a self-hostable web platform that provisions and manages VPS
infrastructure and deploys Go applications through one web interface.

The first release targets Ubuntu 24.04, Docker Compose, GitHub, GHCR,
Nginx, UFW, Certbot, and SQLite-aware persistent storage.

This plan intentionally prioritizes a secure, reliable single-server
deployment lifecycle over broad provider support or complex
orchestration.

## 2. Recommended Delivery Strategy

Build the platform in vertical slices and follow this implementation order:

1. **Foundation:** confirm product/technical decisions and establish the
   repository and local development workflow.
2. **Control plane:** implement authentication, tenancy, RBAC, and audit.
3. **Execution foundation:** implement the durable job/operation engine.
4. **Server connectivity:** build secure VPS registration, bootstrap, and
   the Go server agent.
5. **Server baseline:** provision the Linux service user and SSH policy,
   UFW, Docker/Compose, Nginx, and Certbot.
6. **Build pipeline:** connect GitHub/GHCR and build versioned Go images.
7. **Application configuration:** manage projects, services, environment
   variables, secrets, ports, and health checks.
8. **Deployment lifecycle:** deploy with Compose, verify health, retain
   release history, and support rollback.
9. **Networking:** configure domains, Nginx routing, HTTPS, and certificate
   renewal.
10. **Data safety:** configure persistent volumes and SQLite-aware
    backup/restore workflows.
11. **Operations:** add logs, metrics, status, alerts, and notifications.
12. **Release hardening:** complete security reviews, recovery tests,
    documentation, and MVP acceptance.

The detailed phases below are the execution checklist for this order. Some
work can overlap after dependencies are stable, but the security and
execution foundations must not be skipped.

Do not begin by implementing every server setting independently. First
build the shared operation/job/audit foundation; all infrastructure
features should use it.

## 3. Phase 0 --- Product and Technical Decisions

### Tasks

-   [ ] Confirm product name and repository organization.
-   [ ] Define single-user versus organization/workspace tenancy for
    MVP.
-   [ ] Confirm the initial control-plane deployment model.
-   [ ] Confirm Ubuntu 24.04 and amd64 as the first managed server
    target.
-   [ ] Define the initial role matrix.
-   [ ] Define supported Go build modes.
-   [ ] Define whether the agent or SSH bootstrap performs each
    privileged operation.
-   [ ] Define the agent-to-control-plane authentication method.
-   [ ] Define secret encryption and key rotation strategy.
-   [ ] Define job lifecycle, retry, timeout, and idempotency behavior.
-   [ ] Define audit event schema.
-   [ ] Define the MVP success criteria.

### Deliverables

-   Architecture decision records (ADRs).
-   Initial threat model.
-   MVP feature list.
-   Repository layout and development conventions.

### Exit criteria

No unresolved decisions remain around privileged execution, agent
identity, secret handling, or job lifecycle.

## 4. Phase 1 --- Repository Foundation and Local Development

### Tasks

-   [ ] Create the control-plane repository.
-   [ ] Create the server-agent module or separate repository.
-   [ ] Establish Go workspace/module conventions.
-   [ ] Establish frontend framework and component system.
-   [ ] Add local Docker Compose for development dependencies.
-   [ ] Add configuration loading and validation.
-   [ ] Add structured logging.
-   [ ] Add database migrations.
-   [ ] Add lint, formatting, unit-test, and build workflows.
-   [ ] Add development seed data.
-   [ ] Add health and readiness endpoints.
-   [ ] Add CI checks for control plane and agent.

### Suggested logical structure

``` text
godeploy/
├── apps/
│   └── web/                  # Web UI
├── services/
│   ├── api/                  # Control-plane API
│   ├── scheduler/            # Background jobs
│   └── agent/                # VPS agent, if kept in same repo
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
├── docs/
├── PROJECT.md
├── PLAN.md
└── README.md
```

This is a suggested logical layout, not a requirement to force all
components into one binary.

### Exit criteria

The control plane and agent build locally; database migrations and
automated tests run in CI.

## 5. Phase 2 --- Authentication, Organizations, RBAC, and Audit

### Tasks

-   [ ] Implement user authentication.
-   [ ] Implement secure session lifecycle.
-   [ ] Implement organization/workspace creation.
-   [ ] Implement membership and invitation flow.
-   [ ] Implement roles: Owner, Admin, Operator, Developer, Read-only.
-   [ ] Add project resource grouping.
-   [ ] Enforce authorization in API handlers and job creation.
-   [ ] Add audit-event persistence.
-   [ ] Redact credentials and secret values from logs.
-   [ ] Add session revocation.
-   [ ] Add rate limiting to authentication and sensitive endpoints.
-   [ ] Add authorization tests for every role and resource boundary.

### Exit criteria

Users can create a workspace and project, and unauthorized users cannot
access or operate another workspace's resources.

## 6. Phase 3 --- Durable Job and Operation Engine

This is a foundational phase. Server provisioning and deployment must
not be implemented as synchronous web requests.

### Tasks

-   [ ] Define typed operation schemas.
-   [ ] Define job states: Queued, Running, Succeeded, Failed,
    Cancelled, Unknown.
-   [ ] Implement persistent job storage.
-   [ ] Implement job scheduler/worker.
-   [ ] Implement operation timeouts.
-   [ ] Implement idempotency keys.
-   [ ] Implement concurrency locks per server/resource.
-   [ ] Implement progress events and streamed logs.
-   [ ] Implement cancellation where safe.
-   [ ] Implement retry policies for explicitly retryable operations.
-   [ ] Persist operation input with secret redaction.
-   [ ] Persist structured result and exit status.
-   [ ] Implement audit linkage.
-   [ ] Add recovery behavior after control-plane restart.
-   [ ] Add tests for duplicate delivery and worker crash.

### Exit criteria

A job can run asynchronously, survive control-plane restarts, avoid
duplicate destructive execution, and show accurate status and logs.

## 7. Phase 4 --- Secure Server Bootstrap and Agent

### Tasks

-   [ ] Define supported SSH bootstrap credentials.
-   [ ] Implement SSH host-key verification.
-   [ ] Implement connectivity and OS preflight inspection.
-   [ ] Detect architecture, distribution, version, disk, memory, and
    existing services.
-   [ ] Generate a provisioning plan before changing the server.
-   [ ] Require explicit approval for bootstrap.
-   [ ] Install the GoDeploy agent.
-   [ ] Create a unique agent identity per server.
-   [ ] Establish authenticated encrypted agent communication.
-   [ ] Implement agent heartbeat and reconnect.
-   [ ] Implement typed operation dispatch.
-   [ ] Validate every operation input in the agent.
-   [ ] Add operation timeouts and concurrency locks.
-   [ ] Add agent version reporting and upgrade strategy.
-   [ ] Revoke or remove temporary bootstrap access when appropriate.
-   [ ] Test agent restart and network interruption behavior.

### Security acceptance

-   [ ] No unauthenticated command endpoint exists.
-   [ ] The agent does not accept arbitrary browser-provided shell
    commands.
-   [ ] Host identity is verified during bootstrap.
-   [ ] Agent identity can be revoked.
-   [ ] Privileged operations are auditable.
-   [ ] Control-plane secrets are not written into agent logs.

### Exit criteria

A clean Ubuntu 24.04 VPS can be connected and shown as an online managed
server.

## 8. Phase 5 --- Server Provisioning Baseline

Build each operation as a typed, validated, idempotent job.

### 5.1 Linux user and SSH

-   [ ] Inspect existing users and SSH policy.
-   [ ] Create dedicated GoDeploy management user.
-   [ ] Add public SSH key.
-   [ ] Validate authorized-key permissions.
-   [ ] Display SSH authentication policy.
-   [ ] Support safe SSH policy changes.
-   [ ] Preserve an active access path.
-   [ ] Validate configuration before reload.
-   [ ] Verify a second connection before finalizing risky changes.
-   [ ] Provide recovery guidance.

### 5.2 UFW firewall

-   [ ] Inspect current UFW status and rules.
-   [ ] Model rule fields: direction, action, protocol, port, source
    CIDR, IPv4/IPv6, description.
-   [ ] Add SSH allow rule before enabling UFW.
-   [ ] Add HTTP and HTTPS rules when required.
-   [ ] Preview resulting ruleset.
-   [ ] Detect rules that may block management access.
-   [ ] Apply and verify changes.
-   [ ] Record before/after state.
-   [ ] Test Docker-published port exposure behavior.
-   [ ] Bind managed app ports to loopback by default.

### 5.3 Docker

-   [ ] Install Docker Engine from the official supported repository.
-   [ ] Install Docker Compose plugin.
-   [ ] Enable and verify Docker daemon.
-   [ ] Configure container log rotation.
-   [ ] Verify image pull access.
-   [ ] Display Docker version and status.
-   [ ] Add safe resource cleanup previews.

### 5.4 Nginx

-   [ ] Install Nginx.
-   [ ] Create managed configuration directory/template.
-   [ ] Generate virtual host from validated application/domain data.
-   [ ] Test configuration before reload.
-   [ ] Reload only after successful validation.
-   [ ] Track managed and unmanaged configuration separately.

### 5.5 Certbot

-   [ ] Install Certbot and Nginx integration.
-   [ ] Verify domain DNS before issuance.
-   [ ] Check ports 80/443.
-   [ ] Issue certificate.
-   [ ] Configure HTTPS and redirect.
-   [ ] Track expiry and renewal status.
-   [ ] Test renewal.
-   [ ] Display actionable errors and rate-limit guidance.

### Exit criteria

A clean VPS can be provisioned into a ready state without losing SSH
access, and the resulting configuration is visible in the dashboard.

## 9. Phase 6 --- GitHub and Registry Integrations

### Tasks

-   [ ] Register a GitHub App or implement least-privilege repository
    authorization.
-   [ ] Connect a GitHub account/organization.
-   [ ] List authorized repositories.
-   [ ] Select repository and branch.
-   [ ] Configure webhook secret and event validation.
-   [ ] Support manual build/deploy trigger.
-   [ ] Implement GHCR image publishing.
-   [ ] Configure private registry pull credentials on the target
    server.
-   [ ] Encrypt provider and registry credentials.
-   [ ] Implement connection revocation.
-   [ ] Record commit SHA and image digest.

### Exit criteria

A connected GitHub repository can trigger a controlled build, and the
resulting immutable image can be pulled by the target VPS.

## 10. Phase 7 --- Go Build System

### Tasks

-   [ ] Support an existing Dockerfile.
-   [ ] Support configurable Dockerfile path and build context.
-   [ ] Implement managed multi-stage Go build template.
-   [ ] Detect Go toolchain version from `go.mod`.
-   [ ] Support configurable build package/entry point.
-   [ ] Support `CGO_ENABLED` configuration.
-   [ ] Support CGO runtime library configuration.
-   [ ] Support build arguments that are not secrets.
-   [ ] Isolate build execution from production host privileges.
-   [ ] Apply CPU, memory, disk, and execution-time limits.
-   [ ] Avoid passing production runtime secrets into image builds.
-   [ ] Stream build logs.
-   [ ] Tag images with commit SHA.
-   [ ] Store build status, digest, and logs.

### Exit criteria

A representative Gin repository can build through both Dockerfile mode
and managed Go template mode, including a CGO-dependent SQLite example.

## 11. Phase 8 --- Application and Environment Management

### Tasks

-   [ ] Create application model and UI.
-   [ ] Assign application to project and server.
-   [ ] Configure repository and branch.
-   [ ] Configure build mode.
-   [ ] Configure image and registry.
-   [ ] Configure container port and health check.
-   [ ] Configure environment variables.
-   [ ] Implement encrypted secret storage.
-   [ ] Mask secrets in UI and logs.
-   [ ] Support secret rotation.
-   [ ] Support separate staging and production environments.
-   [ ] Configure persistent storage paths.
-   [ ] Configure restart policy and resource limits.
-   [ ] Validate application configuration before deployment.

### Exit criteria

An application can be fully configured from the dashboard without
manually editing the server's Compose file.

## 12. Phase 9 --- Deployment Engine

### Tasks

-   [x] Implement deployment state machine.
-   [x] Create a unique deployment record for each release.
-   [x] Resolve exact image tag/digest.
-   [x] Generate validated Compose configuration.
-   [x] Validate Compose configuration before applying.
-   [ ] Create pre-deployment backup when configured.
-   [x] Pull new image.
-   [x] Apply container update.
-   [x] Wait for configured HTTP health check.
-   [x] Mark deployment successful only after health verification.
-   [x] Capture logs and error output.
-   [x] Keep previous image metadata for rollback.
-   [x] Implement rollback to a selected prior image.
-   [x] Prevent concurrent deployment to the same application.
-   [ ] Deliver encrypted environment secrets to the agent without persisting plaintext operation payloads.
-   [ ] Add migration hooks with explicit ordering and failure handling.
-   [x] Distinguish application rollback from database rollback.
-   [ ] Connect GitHub push events to the build, publish, and deployment lifecycle.

### Exit criteria

A Git push can produce a healthy deployment, and a failed application
release can be rolled back to a prior image without deleting persistent
data.

## 13. Phase 10 --- Domain, Reverse Proxy, and TLS

### Tasks

-   [ ] Add domain management UI.
-   [x] Validate hostname format.
-   [x] Display required DNS A/AAAA records in server DNS preflight.
-   [x] Verify DNS A/AAAA resolution against the managed server address.
-   [ ] Check port reachability.
-   [x] Generate Nginx configuration.
-   [x] Validate configuration before reload.
-   [x] Issue Let's Encrypt certificate.
-   [x] Configure HTTPS redirection.
-   [x] Track certificate expiry.
-   [ ] Verify renewal timer and renewal dry run.
-   [ ] Support multiple domains per application.
-   [x] Handle issuance failures and rate limits.

### Exit criteria

A deployed application can be attached to a verified domain and served
over HTTPS through managed Nginx configuration.

## 14. Phase 11 --- Persistent Storage, SQLite, and Backups

### Tasks

-   [ ] Create managed persistent storage definitions.
-   [ ] Ensure container recreation does not remove persistent data.
-   [ ] Configure ownership and permissions.
-   [ ] Identify SQLite database paths.
-   [ ] Warn when SQLite is placed in ephemeral storage.
-   [ ] Support SQLite online backup.
-   [ ] Configure backup schedule and retention.
-   [ ] Add external object-storage destination.
-   [ ] Encrypt backup artifacts.
-   [ ] Implement backup verification.
-   [ ] Implement restore preview.
-   [ ] Stop or quiesce application writes during restore.
-   [ ] Require explicit restore confirmation.
-   [ ] Test restore into an isolated location.
-   [ ] Record backup and restore audit events.

### Exit criteria

SQLite data survives application deployments, backups are verifiable,
and a tested restore workflow exists.

## 15. Phase 12 --- Monitoring, Logs, and Notifications

### Tasks

-   [ ] Display server CPU, memory, disk, and load.
-   [ ] Display agent heartbeat and connectivity.
-   [ ] Display Docker daemon health.
-   [ ] Display application/container status.
-   [ ] Display application health-check status.
-   [ ] Stream application logs.
-   [ ] Add deployment and operation log views.
-   [ ] Add disk-space warning thresholds.
-   [ ] Add certificate expiry warnings.
-   [ ] Add backup failure notifications.
-   [ ] Add deployment failure notifications.
-   [ ] Add basic email/webhook notification channels.

### Exit criteria

Operators can diagnose a failed deployment or unhealthy server from the
dashboard without relying solely on SSH.

## 16. Phase 13 --- Security Hardening

### Tasks

-   [ ] Complete threat-model review.
-   [ ] Add MFA support or integration.
-   [ ] Review all RBAC boundaries.
-   [ ] Review agent identity and rotation.
-   [ ] Review SSH bootstrap and host-key verification.
-   [ ] Review operation allowlist and parameter validation.
-   [ ] Verify no browser-accessible arbitrary shell.
-   [ ] Verify secret encryption and key rotation.
-   [ ] Verify log redaction.
-   [ ] Review build isolation.
-   [ ] Review container security defaults.
-   [ ] Review UFW and Docker networking behavior.
-   [ ] Add rate limits and abuse controls.
-   [ ] Add dependency and container image scanning.
-   [ ] Pin GitHub Actions to reviewed full commit SHAs.
-   [ ] Add security tests for privileged operations.
-   [ ] Test audit completeness.

### Exit criteria

Security review has no unresolved critical findings, and sensitive
infrastructure operations are authorized, validated, and auditable.

## 17. Phase 14 --- Reliability and Recovery Testing

### Tasks

-   [ ] Restart control plane while jobs are running.
-   [ ] Restart agent while a job is running.
-   [ ] Simulate temporary network disconnection.
-   [ ] Test duplicate job delivery.
-   [ ] Test job timeout and cancellation.
-   [ ] Test SSH configuration failure recovery.
-   [ ] Test firewall change recovery.
-   [ ] Test failed Nginx configuration validation.
-   [ ] Test Certbot issuance failure handling.
-   [ ] Test failed application health check.
-   [ ] Test image rollback.
-   [ ] Test SQLite backup and restore.
-   [ ] Test control-plane database backup and restore.
-   [ ] Test agent revocation.
-   [ ] Test server removal/decommission workflow.

### Exit criteria

The platform reports uncertain or failed operations honestly, avoids
duplicate destructive execution, and has tested recovery procedures.

## 18. Phase 15 --- MVP Release and Documentation

### Tasks

-   [ ] Complete end-to-end clean-server onboarding test.
-   [ ] Complete end-to-end Go application deployment test.
-   [ ] Complete domain and TLS test.
-   [ ] Complete firewall and SSH policy tests.
-   [ ] Complete backup and restore test.
-   [ ] Complete application rollback test.
-   [ ] Prepare installation guide for the control plane.
-   [ ] Prepare agent bootstrap documentation.
-   [ ] Prepare operator guide.
-   [ ] Prepare security and threat-model documentation.
-   [ ] Prepare backup and disaster-recovery documentation.
-   [ ] Prepare upgrade and migration guide.
-   [ ] Prepare known limitations.
-   [ ] Tag the first MVP release.

### Exit criteria

A new user can install the control plane, connect a clean Ubuntu VPS,
deploy a Go application, configure a domain and TLS, and operate the
deployment through the web interface.

## 19. MVP Priority Matrix

  Priority   Feature
  ---------- -----------------------------------------
  P0         Authentication, organization, RBAC
  P0         Durable job and audit engine
  P0         Secure SSH bootstrap and agent
  P0         Ubuntu preflight and provisioning
  P0         Linux user and SSH key management
  P0         UFW baseline and safe rule management
  P0         Docker and Compose installation
  P0         GitHub repository connection
  P0         Go build and GHCR publishing
  P0         Application configuration and secrets
  P0         Docker Compose deployment
  P0         Nginx and Certbot
  P0         Health checks, logs, and image rollback
  P0         Persistent storage and SQLite backup
  P1         External backup storage
  P1         Resource monitoring and notifications
  P1         Staging environments
  P1         Deployment approvals
  P1         GitLab and additional registries
  P2         Additional Linux distributions
  P2         Advanced deployment strategies
  P2         Multi-region and high availability

## 20. Suggested Testing Strategy

### Unit tests

-   Configuration validation.
-   RBAC policy checks.
-   Operation schema validation.
-   Firewall rule validation.
-   Nginx template generation.
-   Deployment state transitions.
-   Secret masking.
-   Idempotency and retry behavior.

### Integration tests

-   Agent authentication.
-   Job queue and worker execution.
-   Docker Compose configuration generation.
-   GHCR authentication and image pull.
-   SQLite backup and restore.
-   Nginx configuration validation.
-   Certbot command adapter behavior.

### End-to-end tests

Use disposable Ubuntu 24.04 VPS instances or isolated virtual machines
to test:

1.  Bootstrap a clean host.
2.  Create a management user and SSH access.
3.  Apply firewall baseline.
4.  Install Docker, Nginx, and Certbot.
5.  Connect GitHub.
6.  Build and publish a Go app.
7.  Deploy with persistent SQLite storage.
8.  Attach a test domain.
9.  Issue a staging certificate where practical.
10. Deploy a new version.
11. Roll back.
12. Back up and restore data.
13. Remove the managed server safely.

Never run destructive provisioning tests against a developer's daily-use
server.

## 21. Delivery Milestones

  Milestone   Result
  ----------- -----------------------------------------
  M0          Product and security decisions approved
  M1          Control-plane foundation and CI
  M2          Authentication, RBAC, audit
  M3          Durable job engine
  M4          Secure server bootstrap and agent
  M5          Ubuntu provisioning baseline
  M6          GitHub and GHCR integration
  M7          Go build and application configuration
  M8          Application deployment and rollback
  M9          Domain, Nginx, and TLS
  M10         Persistent storage and backups
  M11         Monitoring and notifications
  M12         Security and recovery testing
  M13         MVP release

## 22. Definition of Done

-   [ ] A user can authenticate and create a workspace.
-   [ ] A user can securely connect an Ubuntu 24.04 VPS.
-   [ ] The platform can inspect and provision the server.
-   [ ] Linux user and SSH key access can be managed safely.
-   [ ] UFW rules can be reviewed and applied without accidental
    lockout.
-   [ ] Docker and Docker Compose can be installed and managed.
-   [ ] A GitHub repository can be connected.
-   [ ] A Go app can be built and published to GHCR.
-   [ ] Application configuration and secrets can be managed securely.
-   [ ] The app can be deployed through Docker Compose.
-   [ ] A domain can be attached and TLS issued/renewed.
-   [ ] Persistent storage and SQLite backups work.
-   [ ] Logs, health, deployments, and server status are visible.
-   [ ] A prior image can be redeployed.
-   [ ] Sensitive operations require authorization and create audit
    records.
-   [ ] Recovery and security tests pass.
