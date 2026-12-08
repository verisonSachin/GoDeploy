# GoDeploy --- Project Specification

> Working title: **GoDeploy**. Rename before public release if desired.

## 1. Product Summary

GoDeploy is a self-hostable web platform for deploying and operating Go
web applications on VPS infrastructure. It aims to provide a
Coolify/Vercel-like experience focused on Go workloads, while exposing
the infrastructure configuration and operational controls needed to
manage a VPS from one web interface.

A user should be able to connect a VPS, provision its baseline
configuration, connect a Git repository, configure build and runtime
settings, attach a domain, issue TLS certificates, deploy releases,
inspect logs and health, manage access, and perform routine server
operations without manually repeating SSH commands.

The platform is not merely a deployment script with a dashboard. It is
an infrastructure control plane with an auditable server-side execution
layer.

### Product promise

**Connect a VPS. Configure it once. Deploy and operate Go applications
from one interface.**

### Recommended Implementation Order

Implement GoDeploy in dependency order. Keep each stage usable and testable
before moving to the next one:

1. **Repository and product foundation** — confirm MVP scope, choose the
   control-plane stack, establish repository structure, local development,
   configuration, and CI checks.
2. **Control plane fundamentals** — implement authentication, users,
   organizations/projects (if included in MVP), role-based access control,
   and the audit trail.
3. **Durable operation engine** — add queued jobs, operation states,
   progress/events, retries, cancellation rules, timeouts, and audit linkage.
   Every infrastructure action should use this shared mechanism.
4. **Secure VPS connection and bootstrap** — implement SSH-based server
   registration, preflight checks, secure bootstrap, and the Go server agent.
5. **Server access and baseline provisioning** — manage the dedicated Linux
   service user and SSH policy, configure UFW safely, and install/configure
   Docker and Docker Compose.
6. **Web serving foundation** — install and configure Nginx, define safe
   reverse-proxy templates, and prepare Certbot integration.
7. **Source and image pipeline** — connect GitHub, validate webhooks, build
   Go applications, create versioned container images, and use GHCR.
8. **Application and environment management** — configure services, ports,
   health checks, environment variables, encrypted secrets, and deployment
   settings.
9. **Deployment lifecycle** — deploy with Docker Compose, track releases,
   verify health, retain deployment history, and support rollback.
10. **Domains and TLS** — attach domains, configure Nginx routes, issue and
    renew certificates, and validate HTTPS.
11. **Persistent data and backups** — manage Docker volumes and SQLite
    database paths, define backup/restore workflows, and verify persistence
    across deployments.
12. **Operations and observability** — add application/server status,
    resource metrics, logs, notifications, and operational dashboards.
13. **Security, recovery, and release readiness** — run privilege-boundary
    reviews, failure-injection and restore tests, documentation, and MVP
    acceptance checks.

**Critical dependency:** build authentication/RBAC, the durable job engine,
and the secure server execution layer before exposing buttons that change
server state. Do not implement dashboard actions as ad-hoc shell commands.

## 2. Product Vision and Target Users

### Target users

-   Go developers deploying APIs and web applications to VPS instances.
-   Small teams that want a self-hosted alternative to hosted PaaS
    products.
-   Agencies managing multiple client applications and servers.
-   Teams that prefer Docker-based deployment but do not want to
    maintain deployment scripts manually.

### Core use cases

1.  Connect an Ubuntu VPS securely.
2.  Provision a standard server baseline.
3.  Manage users, SSH access, firewall rules, and server policies.
4.  Connect GitHub repositories.
5.  Build and deploy Go applications.
6.  Configure environment variables, secrets, domains, reverse proxies,
    and TLS.
7.  View deployment history, logs, health, and resource usage.
8.  Roll back to a previous application image.
9.  Back up and restore persistent application data, including SQLite.
10. Operate multiple applications and servers from one dashboard.

## 3. Product Principles

-   **Safe by default:** privileged operations require explicit scope,
    validation, and audit records.
-   **Transparent:** show the commands, changes, and expected impact
    before executing sensitive operations.
-   **Reproducible:** infrastructure and application configuration
    should be represented as versioned desired state.
-   **Recoverable:** preserve previous configuration and provide
    rollback paths where technically possible.
-   **Least privilege:** separate control-plane users, server agents,
    application containers, and deployment credentials.
-   **Go-first, not Go-only forever:** optimize the first release for Go
    applications while keeping the application model extensible.
-   **No hidden magic:** display deployment status, logs, health checks,
    and actionable errors.
-   **Avoid destructive defaults:** never silently overwrite SSH,
    firewall, DNS, database, or application data.

## 4. Scope

### In scope

-   Web-based control panel.
-   User authentication and role-based access control.
-   VPS registration and secure server connection.
-   Server bootstrap and baseline provisioning.
-   Linux user and SSH key management.
-   UFW firewall management.
-   Package and Docker installation.
-   Nginx reverse-proxy configuration.
-   Domain and DNS validation.
-   Certbot / Let's Encrypt certificate issuance and renewal monitoring.
-   Go application creation from Git repositories.
-   Dockerfile-based builds and a managed build template for
    conventional Go projects.
-   GHCR integration initially, with extensible registry support.
-   Environment variables and encrypted secrets.
-   Docker Compose-based runtime deployment.
-   SQLite persistent-volume configuration and backup workflows.
-   Deployment history, health checks, logs, and rollback.
-   Server and application monitoring.
-   Audit log and operation history.
-   Backup, restore, and retention configuration.

### Explicitly out of scope for the initial MVP

-   Kubernetes orchestration.
-   Full cloud-provider resource provisioning.
-   Automatic DNS registrar integration for every provider.
-   Guaranteed zero-downtime deployments for every application.
-   Arbitrary shell access through the browser.
-   Multi-region orchestration.
-   Automatic database schema rollback.
-   Full support for every Linux distribution.
-   A general-purpose configuration-management replacement.

## 5. Supported Platform Baseline

### Initial server support

-   Ubuntu Server 24.04 LTS.
-   x86_64/amd64 initially.
-   AArch64/arm64 after build and agent compatibility testing.

### Initial application runtime

-   Go applications packaged as Docker images.
-   Docker Engine and Docker Compose plugin.
-   Nginx reverse proxy.
-   UFW firewall.
-   Certbot with Let's Encrypt.
-   SQLite as a supported persistent application database.

### Future server support

-   Ubuntu 22.04 LTS.
-   Debian stable.
-   Additional distributions only after package, firewall, service, and
    security behavior is tested.

## 6. High-Level Architecture

The platform consists of a **Control Plane**, a **Server Agent /
Execution Layer**, and **Application Runtime Resources**.

``` text
                    User / Browser
                          |
                          v
                 GoDeploy Web Console
                          |
                          v
                  GoDeploy API
             Auth / RBAC / Projects
             Servers / Apps / Domains
             Desired State / Audit
                          |
                Job Queue / Scheduler
                          |
              Secure Agent Communication
                          |
          +---------------+----------------+
          |                                |
          v                                v
   VPS Server Agent                 Optional SSH Bootstrap
          |                                |
          +---------------+----------------+
                          |
                    VPS Host OS
                          |
       +------------------+------------------+
       |                  |                  |
       v                  v                  v
  Docker Engine         UFW               Nginx
       |                                     |
       v                                     v
  Go App Containers                    Certbot / TLS
       |
       v
 Persistent Volumes / SQLite / Backups
```

### 6.1 Control Plane

Responsibilities:

-   Web UI and API.
-   Authentication, sessions, and RBAC.
-   Organizations, projects, servers, applications, and domains.
-   Desired configuration storage.
-   Job orchestration and scheduling.
-   Deployment state machine.
-   Audit records.
-   Secrets encryption and access control.
-   Server and application status aggregation.
-   Backup scheduling and retention metadata.

The control plane should not directly execute arbitrary privileged
commands on servers as part of ordinary request handling.

### 6.2 Server Agent

A small Go service installed on each managed VPS.

Responsibilities:

-   Establish authenticated communication with the control plane.
-   Report host information and health.
-   Receive signed, typed operations.
-   Validate operation parameters.
-   Execute approved provisioning and deployment tasks.
-   Report progress, logs, exit status, and resulting state.
-   Enforce operation timeouts and concurrency locks.
-   Maintain a local record of the last applied configuration.
-   Support safe recovery after agent or network restarts.

The agent is security-sensitive. It must not expose an unauthenticated
HTTP shell or accept arbitrary command strings from the control plane.

### 6.3 Bootstrap mechanism

Initial server access is required before an agent exists. Support a
deliberate bootstrap flow:

1.  User supplies server address, SSH port, and a temporary or dedicated
    SSH credential.
2.  Control plane verifies host identity and connectivity.
3.  User reviews the bootstrap plan and privilege requirements.
4.  Bootstrap installs the agent and creates its identity.
5.  Agent establishes mutually authenticated communication.
6.  Temporary bootstrap credentials are revoked or removed when
    possible.

Do not disable SSH host-key verification. Do not store plaintext private
keys in the database. Prefer short-lived credentials or a user-provided
dedicated key with clear revocation guidance.

### 6.4 Execution model

Represent work as typed operations, for example:

-   `server.inspect`
-   `server.install_docker`
-   `server.create_user`
-   `server.add_ssh_key`
-   `firewall.apply`
-   `nginx.configure_site`
-   `certificate.issue`
-   `application.deploy`
-   `application.rollback`
-   `backup.create`
-   `backup.restore`

Each operation must have a schema, authorization check, validation,
timeout, idempotency behavior, audit entry, and structured result.

Avoid passing a free-form command string from a browser to a privileged
agent.

## 7. Core Product Modules

### 7.1 Authentication and Access Management

-   Email/password or OAuth login.
-   Secure session handling.
-   Optional MFA.
-   Organization and project membership.
-   Roles: Owner, Admin, Operator, Developer, Read-only.
-   Server-level and application-level permissions.
-   Invitation and membership revocation.
-   Session revocation and audit history.

Example role capabilities:

  Capability                Owner     Admin         Operator        Developer   Read-only
  ----------------------- ------- --------- ---------------- ---------------- -----------
  Manage organization         Yes   Limited               No               No          No
  Add/remove servers          Yes       Yes          Limited               No          No
  Change firewall/SSH         Yes       Yes   Approved tasks               No          No
  Manage applications         Yes       Yes              Yes    Assigned apps        View
  Deploy application          Yes       Yes              Yes    Assigned apps          No
  Manage secrets              Yes       Yes          Limited   Assigned scope          No
  View logs/status            Yes       Yes              Yes    Assigned apps         Yes
  Delete server/project       Yes   Limited               No               No          No

Permission design must be enforced in the API and agent job
authorization, not only hidden in the UI.

### 7.2 Organization, Project, and Server Management

-   Organizations group users and resources.
-   Projects group related applications and environments.
-   Servers can be assigned to projects or shared under an organization.
-   Server detail view displays OS, architecture, CPU, memory, disk,
    agent version, Docker status, firewall status, and connectivity.
-   Server lifecycle states: Pending, Connecting, Provisioning, Ready,
    Degraded, Offline, Removing, Error.
-   Server removal requires confirmation and clearly explains that the
    platform may leave deployed workloads running unless the user
    chooses a separate decommission operation.

### 7.3 Server Provisioning

Provisioning should be a guided workflow with preflight checks, a review
screen, execution progress, and a final report.

Provisioning options:

-   Create a dedicated non-root deployment/agent user.
-   Install and configure the agent.
-   Configure SSH keys and access policy.
-   Install Docker Engine and Compose plugin.
-   Install and configure Nginx.
-   Install UFW and apply firewall policy.
-   Install Certbot.
-   Configure time synchronization and basic system settings.
-   Configure log rotation.
-   Configure disk and resource monitoring.
-   Configure backup destination and schedule.

Provisioning must inspect existing server state first. It must not
blindly overwrite existing SSH or firewall configuration.

### 7.4 Linux User and SSH Management

UI capabilities:

-   Create a named Linux user.
-   Add or remove authorized SSH public keys.
-   Enable/disable password login only after validating alternate
    access.
-   Configure SSH port and permitted authentication methods.
-   Show current SSH policy.
-   Validate a new SSH configuration before reload.
-   Keep the existing SSH session and verify a second connection before
    finalizing risky changes where possible.

Safety rules:

-   Never ask for or store a user's SSH private key as a server
    authorized key.
-   Public keys may be stored as configuration data.
-   Do not remove the last working administrator key without a recovery
    path.
-   Do not disable password authentication until key-based access is
    tested.
-   SSH policy changes require a preview and explicit confirmation.

### 7.5 Firewall Management

Initial support: UFW.

UI capabilities:

-   Display current firewall status and rules.
-   Add, edit, and remove rules.
-   Support IPv4/IPv6, protocol, port/range, source CIDR, and
    description.
-   Provide application templates for HTTP, HTTPS, and SSH.
-   Preview the complete resulting ruleset.
-   Apply changes and verify the expected access.
-   Record before/after state.

Safe defaults:

-   Preserve the active SSH access path.
-   Add required allow rules before enabling UFW.
-   Do not apply a deny rule that would lock out the management channel.
-   Keep Docker networking behavior visible. Docker-published ports can
    bypass some UFW expectations; bind application ports to loopback or
    use a carefully designed firewall integration.
-   Do not claim that UFW alone protects every Docker-published port.

### 7.6 Docker Management

-   Install Docker Engine from the official repository for supported
    distributions.
-   Install Docker Compose plugin.
-   Report daemon status and version.
-   Configure log rotation.
-   Display images, containers, networks, and volumes used by managed
    applications.
-   Provide controlled cleanup of unused resources.
-   Never run broad prune operations without showing what will be
    removed.

### 7.7 Git Provider Integration

Initial provider: GitHub.

-   Connect using a GitHub App or least-privilege OAuth integration.
-   List authorized repositories and branches.
-   Configure repository, branch, build context, and Dockerfile path.
-   Support webhook-triggered deployments.
-   Support manual deployments.
-   Store provider tokens encrypted and allow revocation.
-   Do not require users to expose private repository credentials in
    build logs.

Future providers: GitLab, Bitbucket, generic Git URL.

### 7.8 Go Build and Image Pipeline

Support two initial modes:

**Mode A --- Existing Dockerfile** - User supplies or selects Dockerfile
path. - Platform builds image using a controlled build environment. -
Build logs are streamed and retained according to policy. - Image is
tagged with immutable commit SHA.

**Mode B --- Managed Go build template** - Detect Go version from
`go.mod`. - Build with a multi-stage Dockerfile. - Support configurable
build command, output binary, entry point, and CGO setting. - Allow
runtime base image selection from an approved list. - Require explicit
runtime libraries for CGO-dependent applications such as some SQLite
drivers.

Do not assume every Go project has its entry point in repository root.
Support `./cmd/...` and configurable build paths.

### 7.9 Container Registry

Initial support: GHCR.

-   Configure registry credentials per organization or application.
-   Support public and private packages.
-   Store pull credentials encrypted.
-   Deploy immutable image tags.
-   Retain deployment-to-image and image-to-commit mapping.
-   Support registry cleanup policies as an opt-in feature.

Future: Docker Hub and generic OCI registries.

### 7.10 Application Configuration and Secrets

-   Environment variables stored per application and environment.
-   Secret values encrypted at rest using a managed encryption key.
-   Secret values masked in the UI and logs.
-   Access to reveal or rotate secrets requires elevated permission and
    audit.
-   Support separate Preview/Staging/Production configuration.
-   Validate required variables before deployment.
-   Never bake production secrets into images or Docker build layers.

### 7.11 Application Runtime and Deployment

Initial runtime: Docker Compose-managed single application service.

Application configuration:

-   Name and project.
-   Server.
-   Git repository and branch.
-   Build mode.
-   Docker image and tag.
-   Container port.
-   Hostname/domain.
-   Environment variables and secrets.
-   Health-check path and timing.
-   Persistent directories and volumes.
-   CPU/memory limits where supported.
-   Restart policy.
-   Deployment command and migration hooks.
-   Backup policy.

Deployment lifecycle:

`Queued → Preparing → Building → Publishing → Pulling → Starting → Health Checking → Successful`

Failure states:

`Build Failed`, `Deploy Failed`, `Health Check Failed`, `Cancelled`.

Every deployment records commit SHA, image digest, actor, timestamps,
logs, and outcome.

### 7.12 Domains, Nginx, and TLS

-   Add domain or subdomain to an application.
-   Display required DNS A/AAAA/CNAME records.
-   Verify DNS before issuing certificates.
-   Generate Nginx configuration from validated templates.
-   Test Nginx configuration before reload.
-   Issue Let's Encrypt certificates with Certbot.
-   Configure renewal and report renewal status.
-   Support certificate renewal testing.
-   Show expiry date and errors.
-   Support multiple domains per application where appropriate.

Do not assume the platform controls the user's DNS provider. DNS
automation should be a separate provider integration.

### 7.13 Persistent Storage and SQLite

-   Create managed persistent directories or Docker volumes.
-   Bind application storage to stable host paths.
-   Set explicit ownership and permissions.
-   Identify SQLite database paths as persistent data.
-   Support SQLite online backup.
-   Support backup retention and off-server destinations.
-   Provide restore workflow with confirmation and application
    write-stop coordination.
-   Warn that multiple application replicas sharing one SQLite file are
    not a supported scaling strategy.
-   Do not delete persistent data when deleting or recreating an
    application container.

### 7.14 Monitoring and Logs

Server-level: - CPU, memory, disk, load average. - Agent connectivity
and heartbeat. - Docker daemon status. - Disk-space alerts. - Firewall
and certificate status.

Application-level: - Container status and health. - Deployment
history. - Application stdout/stderr logs. - Restart count. - Resource
usage. - HTTP health check results.

Initial monitoring can use the agent and Docker APIs. More advanced
metrics and alerting can be added later.

### 7.15 Backups and Restore

-   Define backup targets and schedules.
-   Support local backup for initial setup, but clearly label it as not
    disaster recovery.
-   Add an external object-storage target in a later MVP milestone.
-   Use SQLite online backup mechanisms.
-   Encrypt backups before remote transfer.
-   Configure retention.
-   Show last successful backup, size, and verification state.
-   Test restore into an isolated location before offering production
    restore.
-   Require explicit confirmation before overwriting production data.

### 7.16 Audit and Activity

Record at minimum:

-   Actor and role.
-   Organization/project/server/application.
-   Operation type.
-   Requested parameters, with secret values redacted.
-   Approval/confirmation event.
-   Start and completion times.
-   Result and error details.
-   Before/after configuration references where appropriate.

Audit records should be append-only from the normal application UI.

## 8. Security Architecture

Security is a primary product requirement because the platform can
modify SSH, firewall, users, certificates, and containers.

### Trust boundaries

-   Browser to control plane.
-   Control plane to job queue.
-   Control plane to server agent.
-   Server agent to privileged host operations.
-   Build workers to source repositories and registries.
-   Application containers to host filesystem and network.

### Required controls

-   TLS for all external communication.
-   Strong authentication and optional MFA.
-   RBAC enforced server-side.
-   Per-server agent identity and certificate/token rotation.
-   Signed or authenticated agent requests.
-   Replay protection and job expiration.
-   Typed, allowlisted operations instead of arbitrary shell execution.
-   Parameter validation and command argument separation.
-   Timeouts, concurrency locks, and cancellation semantics.
-   Audit logging with secret redaction.
-   Encryption at rest for credentials and secrets.
-   Secure SSH host-key verification during bootstrap.
-   Least-privilege Linux users and container users.
-   Restrict application container capabilities and filesystem access.
-   Isolate builds from the control plane and production secrets.
-   Rate limits for authentication and sensitive operations.
-   Backups and disaster recovery for control-plane state.

### Privileged operation policy

For operations that may interrupt access or cause data loss (SSH
changes, firewall changes, user removal, disk cleanup, restore, server
decommission):

1.  Show current state.
2.  Show proposed changes and expected impact.
3.  Require a user with appropriate permission to confirm.
4.  Create a recovery checkpoint or rollback plan when possible.
5.  Execute with a timeout.
6.  Verify the result.
7.  Record the result in the audit log.

Never promise rollback when the operation cannot be reliably reversed.

## 9. Data Model --- Initial Entities

A relational control-plane database is recommended.

  Entity                  Purpose
  ----------------------- -----------------------------------------
  User                    Platform identity
  Organization            Tenant boundary
  Membership              User role within organization
  Project                 Resource grouping
  Server                  Managed VPS metadata
  ServerAgent             Agent identity and status
  ServerCredential        Encrypted bootstrap/connection metadata
  ServerConfiguration     Desired and observed server state
  Operation               Typed infrastructure job
  OperationLog            Progress and result output
  Application             Deployable application
  Environment             Staging/production configuration
  GitProviderConnection   Repository provider integration
  Repository              Connected source repository
  Build                   Build execution and logs
  Image                   Registry image and digest
  Deployment              Release and deployment history
  EnvironmentVariable     Application configuration
  Secret                  Encrypted secret metadata/value
  Domain                  Application hostname and DNS state
  Certificate             TLS certificate metadata
  FirewallRule            Desired firewall policy
  LinuxUser               Managed OS user metadata
  SSHKey                  Public-key metadata
  PersistentStorage       Volume and mount configuration
  Backup                  Backup artifact and status
  AuditEvent              Security and activity trail

Do not store plaintext passwords, SSH private keys, registry tokens, or
secret values in ordinary entity columns.

## 10. UX / Main Navigation

Suggested sidebar:

``` text
Overview

Workspace
  Projects
  Applications
  Deployments

Infrastructure
  Servers
  Server Provisioning
  Users & SSH
  Firewall
  Docker

Networking
  Domains
  TLS Certificates
  Reverse Proxy

Operations
  Logs
  Monitoring
  Backups & Restore
  Activity / Audit

Integrations
  GitHub
  Container Registries

Settings
  Members & Roles
  Secrets
  Notifications
  Platform Settings
```

### Key workflows

**Connect a server** 1. Add server address and SSH port. 2. Verify SSH
host key and connectivity. 3. Provide a dedicated bootstrap credential.
4. Run preflight inspection. 5. Review provisioning plan. 6. Approve and
execute bootstrap. 7. Confirm agent online and server ready.

**Deploy a Go application** 1. Create project. 2. Select server. 3.
Connect GitHub repository. 4. Select branch and build mode. 5. Configure
environment and secrets. 6. Set application port and health endpoint. 7.
Add domain. 8. Review DNS instructions. 9. Provision reverse proxy and
TLS. 10. Deploy. 11. Confirm health and public URL.

**Change firewall** 1. Inspect current rules and active SSH session
path. 2. Add or edit rule. 3. Preview final ruleset. 4. Confirm impact.
5. Apply rules. 6. Verify management connectivity. 7. Record audit
event.

## 11. Reliability and Operational Requirements

-   Jobs must survive control-plane restarts.
-   Agent reconnects must not cause duplicate execution of
    non-idempotent operations.
-   Jobs need unique IDs and idempotency keys.
-   Provisioning operations should be idempotent where possible.
-   Long-running tasks must stream progress and support timeouts.
-   The UI must distinguish desired state from observed state.
-   Configuration changes must be validated before application.
-   Deployment failures must preserve useful logs.
-   Server disconnection must not be reported as successful execution.
-   Control-plane backups and restore must be documented.
-   Application data must remain separate from disposable containers.

## 12. Initial Non-Functional Requirements

These are initial product targets to validate during implementation, not
guarantees.

-   Control-plane UI should remain responsive during long-running server
    jobs.
-   Server operations should execute asynchronously.
-   Every sensitive operation should be attributable to an actor.
-   Secrets should never appear in ordinary logs.
-   Agent communication should use authenticated encrypted transport.
-   The MVP should support multiple servers and applications per
    organization.
-   The first release should be installable on one control-plane VPS
    using Docker Compose.
-   The control plane should be designed so job execution can later be
    scaled independently.

## 13. MVP Definition

The MVP is complete when a user can:

1.  Sign in and create a workspace.
2.  Connect one Ubuntu 24.04 VPS using verified SSH bootstrap.
3.  Provision a dedicated user, SSH key, UFW baseline, Docker, Nginx,
    and Certbot.
4.  View and manage safe firewall rules and SSH public keys.
5.  Connect a GitHub repository.
6.  Build a Go application image and publish it to GHCR.
7.  Configure environment variables and secrets.
8.  Deploy the application using Docker Compose.
9.  Attach a domain and issue a TLS certificate.
10. Persist application data, including SQLite.
11. View deployments, logs, and health.
12. Roll back to a previous application image.
13. Create and restore a SQLite backup with explicit safeguards.
14. Review audit events for sensitive operations.

## 14. Success Metrics

-   Time from connecting a clean VPS to a ready server.
-   Time from Git push to healthy deployment.
-   Percentage of successful deployments.
-   Percentage of provisioning operations completed without manual
    intervention.
-   Recovery time from a failed application deployment.
-   Backup success rate and restore-test success rate.
-   Number of operations requiring manual SSH intervention.
-   Number of security incidents or unintended destructive operations.

## 15. Major Risks

  -----------------------------------------------------------------------
  Risk                                Mitigation
  ----------------------------------- -----------------------------------
  Platform compromise gives           Strong control-plane security,
  host-level access                   typed agent operations, least
                                      privilege, MFA, audit

  SSH/firewall changes lock out the   Preflight, preserve access,
  server                              preview, confirmation,
                                      verification, recovery path

  Docker ports bypass UFW assumptions Bind app ports to loopback; inspect
                                      Docker firewall behavior

  Build code is malicious             Isolated build workers, no
                                      production secrets in builds,
                                      resource limits

  SQLite write contention             Single instance, WAL/busy timeout,
                                      document limits

  Bad migration breaks rollback       Backward-compatible migration
                                      strategy and verified backups

  Certificate issuance fails          DNS preflight, rate-limit handling,
                                      clear diagnostics

  Agent disconnects mid-operation     Durable jobs, idempotency,
                                      reconciliation and explicit unknown
                                      state

  Multiple platform users exceed      API-side RBAC and per-operation
  permissions                         authorization

  Secret leakage                      Encryption, masking, log redaction,
                                      restricted reveal/rotation
  -----------------------------------------------------------------------

## 16. Future Roadmap

After the MVP:

-   GitLab and Bitbucket integrations.
-   Additional OCI registries.
-   More Linux distributions and CPU architectures.
-   Staging environments and preview deployments.
-   Scheduled deployments and approvals.
-   External object-storage backups.
-   Notifications and alerting.
-   Metrics dashboards and log search.
-   Build cache and remote build workers.
-   Multiple deployment strategies (rolling, blue/green where
    supported).
-   Managed PostgreSQL integration.
-   Templates for common Go frameworks and worker processes.
-   Infrastructure-as-code export and import.
-   Team-level policies and compliance reports.

## 17. Documentation Deliverables

The project should maintain:

-   `PROJECT.md` --- product scope, architecture, requirements, security
    model.
-   `PLAN.md` --- phased implementation tasks and acceptance criteria.
-   `ARCHITECTURE.md` --- component boundaries and data flow.
-   `SECURITY.md` --- threat model, secrets, agent permissions,
    hardening.
-   `API.md` --- control-plane and agent API contracts.
-   `OPERATIONS.md` --- installation, upgrades, backup, recovery.
-   `CONTRIBUTING.md` --- local development and contribution workflow.
-   `README.md` --- product overview and quick start.
