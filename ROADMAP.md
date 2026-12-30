# Aether — Modular Actionable Roadmap

## Environment Baseline (Ubuntu Linux `amd64`)

- **Go:** `1.27.5` (control plane, CLI, proxy, agent, Go SDK; `crypto/mldsa` &
  `GOFIPS140` in Phase 4)
- **Python:** `3.14.8` (Python SDK, conformance test runner,
  migration/importers)
- **Node:** `v26.15.1` (React web console bundled via `go:embed`)
- **Infra:** SQLite + `bbolt` (dev mode), PostgreSQL 16+ (production)

---

## Phase 0: Design & Repo Bootstrap

### 0.1 Repository & Toolchain Setup

- [ ] Run `go mod init github.com/<org>/aether` in the repo root.
- [ ] Create directory skeleton: `/proto`, `/cmd/aetherd`, `/cmd/aetherctl`,
      `/internal/{core,auth,policy,audit,storage,engine}`, `/pkg/plugin`,
      `/sdk/{go,python}`, `/web`, `/deploy`.
- [ ] Add `.gitignore` covering Go binaries, `node_modules`, `web/dist`,
      `.venv`, `.env`, and local `bbolt` DB files.
- [ ] Install `buf` CLI and create `buf.yaml` + `buf.gen.yaml` for Go +
      ConnectRPC codegen.
- [ ] Create `Makefile` with targets: `proto`, `build`, `test`, `lint`
      (`golangci-lint`), `vuln` (`govulncheck ./...`), and `web`.
- [ ] Set up local SQLite / `bbolt` dev-mode config (PostgreSQL 16+ for
      production).

### 0.2 API & Protobuf Contracts

- [ ] Define `proto/aether/v1/health.proto` (`HealthCheck`, `SealStatus`,
      `Unseal`).
- [ ] Define `proto/aether/v1/auth.proto` (`Login`, `TokenCreate`,
      `TokenRevoke`, `OIDCCallback`, `K8sLogin`).
- [ ] Define `proto/aether/v1/kv.proto` (`GetSecret`, `PutSecret`,
      `DeleteSecret`, `RestoreSecret`, `ListSecrets`, `GetMetadata`).
- [ ] Define `proto/aether/v1/lease.proto` (`RenewLease`, `RevokeLease`,
      `ListLeases`).
- [ ] Define `proto/aether/v1/policy.proto` (`PutPolicy`, `GetPolicy`,
      `DeletePolicy`, `EvaluatePolicy`).
- [ ] Define `proto/aether/v1/audit.proto` (`QueryAudit`, `GetCheckpoint`).
- [ ] Run `buf generate` and verify generated Go/ConnectRPC stubs compile with
      `go build ./...`.

### 0.3 Cryptographic & Threat Model Spec

- [ ] Document key hierarchy in `docs/crypto-spec.md`:
      `Unseal -> Root -> Keyring -> Namespace -> Data Key (AES-256-GCM)`.
- [ ] Define envelope header struct: `version`, `algorithm_id` (supporting
      AES-256-GCM and future `crypto/mldsa`), `key_id`, `nonce`, `ciphertext`.
- [ ] Define AAD (Additional Authenticated Data) canonical encoding:
      `namespace_id || path || secret_version`.
- [ ] Document threat model in `docs/threat-model.md` (root-on-host memory
      limits, SSRF allow-lists, audit-failure request refusal).

**Exit Criteria:** `buf generate` and `go build ./...` pass with zero errors;
specs reviewed.

---

## Phase 1: Core Control Plane (MVP — Replace `.env` files)

### 1.1 Storage Layer (`/internal/storage`)

- [ ] Define `Storage` interface in `internal/storage/storage.go` (`Get`, `Put`,
      `PutCAS`, `Delete`, `List`, `BeginTx`).
- [ ] Implement SQLite + `bbolt` backends for zero-dependency dev mode.
- [ ] Write shared storage conformance test suite and run it against SQLite and
      `bbolt`.

### 1.2 Multi-Tenancy & Namespaces (`/internal/core/namespace`)

- [ ] Implement `NamespaceManager` for creating, listing, and deleting tenant
      namespaces (free, no paid-tier gating).
- [ ] Enforce namespace-scoped request routing, auth resolution, and Cedar
      policy boundaries.
- [ ] Implement cryptographic erasure on namespace deletion (destroying the
      namespace key).
- [ ] Write cross-namespace isolation tests verifying tenants cannot read or
      reference each other's secrets.

### 1.3 Crypto Barrier & Seal (`/internal/core`)

- [ ] Enforce TLS 1.3 (`tls.VersionTLS13`) on `aetherd` gRPC/HTTP listeners with
      configurable cert/key paths and optional mTLS.
- [ ] Implement Shamir secret sharing (`internal/core/seal/shamir.go`) for
      splitting/reconstructing the unseal key.
- [ ] Implement Cloud KMS auto-unseal interface + first provider (e.g., AWS KMS
      or GCP KMS).
- [ ] Implement `Barrier` (`internal/core/barrier.go`): wrap/unwrap Root,
      Keyring, Namespace, and Data keys.
- [ ] Implement `SealedMiddleware` HTTP/ConnectRPC interceptor: reject all
      non-health/unseal requests with `503 Sealed` when sealed.
- [ ] Write unit tests verifying AAD mismatch, tampered ciphertext, and
      namespace-key destruction (cryptographic erasure).

### 1.4 AuthN & Policy Engine (`/internal/auth`, `/internal/policy`)

- [ ] Implement `Identity` resolver (`internal/auth/identity.go`) returning
      `PrincipalID`, `NamespaceID`, `Groups`, and `Attributes`.
- [ ] Implement local token auth (`internal/auth/token.go`) with SHA-256 hashed
      token storage and TTL.
- [ ] Integrate `cedar-go` (`internal/policy/cedar.go`): load Cedar policies per
      namespace, map request `(Principal, Action, Resource, Context)`, enforce
      deny-by-default.
- [ ] Write policy evaluation unit tests covering allow, explicit forbid,
      default deny, and cross-namespace isolation.

### 1.4 Audit Log (`/internal/audit`)

- [ ] Implement synchronous `AuditMiddleware` (`internal/audit/middleware.go`):
      log request before execution and outcome after; **return `500` and abort
      if audit write fails**.
- [ ] Implement redaction filter to strip plaintext secret values from audit
      records.
- [ ] Implement JSON-lines file sink and SIEM-ready structured sink.

### 1.5 Versioned KV Engine (`/internal/engine/kv`)

- [ ] Implement project, environment, and folder path validation
      (`internal/engine/kv/path.go`).
- [ ] Implement `PutSecret` with automatic version increment and optional `cas`
      (check-and-set) guard.
- [ ] Implement `GetSecret` (latest or specific version) and `DeleteSecret`
      (soft delete) / `RestoreSecret`.
- [ ] Implement secret reference resolution (`${env.KEY}` / `aether://...`) with
      cycle detection.

### 1.6 CLI & Go SDK (`/cmd/aetherctl`, `/sdk/go`)

- [ ] Scaffold `aetherctl` (`cmd/aetherctl/main.go`) using `cobra` or
      `urfave/cli`.
- [ ] Implement `aetherctl operator init`, `aetherctl operator unseal`,
      `aetherctl login`.
- [ ] Implement `aetherctl kv get/put/delete/list/rollback`.
- [ ] Implement `aetherctl run -- <command>`: fetch secrets, inject into child
      process `os.Environ()`, forward signals, and exit with child exit code.
- [ ] Build Go SDK (`sdk/go/`): client initialization, token/OIDC/K8s auth,
      in-memory TTL cache, typed `GetSecret`.

**Exit Criteria:** A team can start `aetherd` + PostgreSQL, initialize/unseal,
store versioned secrets, and inject them into an app via `aetherctl run`.

---

## Phase 2: Production Hardening (`v1.0`)

### 2.0 PostgreSQL Storage & AuthN Expansion

- [ ] Write SQL migrations (`internal/storage/postgres/migrations/`) for
      `namespaces`, `kv_secrets`, `kv_versions`, `leases`, `policies`,
      `audit_log`, `keyring`.
- [ ] Implement PostgreSQL backend (`internal/storage/postgres/`) using `pgx/v5`
      with connection pooling and transaction support, passing the storage
      conformance suite.
- [ ] Implement OIDC human login (`internal/auth/oidc.go`) with PKCE and state
      validation, plus OIDC federation.
- [ ] Implement Kubernetes ServiceAccount JWT auth (`internal/auth/k8s.go`) via
      TokenReview API.
- [ ] Implement AWS, GCP, and Azure machine IAM auth, plus optional token sender
      binding.
- [ ] Implement SAML and SCIM for enterprise human identity (Phase 3).

### 2.1 Lease Manager, Plugins & Dynamic Secrets (`/internal/core/lease`, `/internal/engine/dynamic`, `/pkg/plugin`)

- [ ] Implement out-of-process gRPC plugin host & SDK (`hashicorp/go-plugin`)
      for dynamic/transit engines.
- [ ] Implement `LeaseManager` (`internal/core/lease/`): issue lease ID, track
      TTL/max-TTL, handle `Renew`, and run background expiration worker.
- [ ] Implement retry-with-backoff revocation queue; emit alert/metric on
      repeated revocation failure.
- [ ] Implement PostgreSQL dynamic secrets engine
      (`internal/engine/dynamic/postgres/`): create temporary `ROLE` with
      `VALID UNTIL`, revoke on lease expiry; add MySQL, cloud IAM, and SSH
      dynamic secret engines.
- [ ] Implement scheduled rotation worker (`internal/engine/rotation/`) for
      static secrets on cron/interval.

### 2.2 High Availability & Disaster Recovery

- [ ] Implement PostgreSQL advisory-lock leader election (`internal/core/ha/`)
      for active-standby or active-active coordination.
- [ ] Implement `/v1/sys/health` readiness/liveness probes for load balancers.
- [ ] Write `aetherctl backup` / `aetherctl restore` scripts/commands
      (storing/backing up wrapped keys separately from secret data) and
      automated DR drill test (target: RPO < 5m, RTO < 30m).

### 2.3 Verifiable Audit (`/internal/audit`, `/cmd/aether-verify`)

- [ ] Implement Merkle-tree hash accumulator (`internal/audit/merkle.go`) over
      audit log entries.
- [ ] Implement periodic signed checkpoint generation (using server/KMS signing
      key).
- [ ] Build `cmd/aether-verify` CLI to verify log integrity and inclusion proofs
      offline.

### 2.4 Web Console (`/web` — Node `v26.15.1`)

- [ ] Initialize React app in `/web` using Vite (`npm create vite@latest`).
- [ ] Build Auth/Login flow (local token + OIDC).
- [ ] Build Secret Explorer UI: projects, environments, folders, version
      history, and side-by-side environment diff view.
- [ ] Build Policy & Audit Log viewer UI.
- [ ] Configure `go:embed web/dist` in `cmd/aetherd` to serve the console from
      the single binary.

### 2.5 Ecosystem & Integrations (`/sdk/python`, `/cmd/aether-agent`, `/deploy`)

- [ ] Build Python `3.14` SDK (`sdk/python/`) using generated protobuf/HTTP
      client + ergonomic wrapper.
- [ ] Write shared protobuf conformance test suite and run it against both Go
      and Python SDKs.
- [ ] Build `cmd/aether-agent` sidecar: auto-auth, local secret caching, and
      Go-template file rendering with SIGHUP reload.
- [ ] Implement webhook & SSE/event stream (`internal/core/events/`) for app
      reload notifications on rotation.
- [ ] Create Kubernetes Operator & CSI Secret Store provider in `/deploy/k8s`.
- [ ] Create Terraform provider in `/deploy/terraform` and GitHub/GitLab CI
      actions in `/deploy/ci`.

**Exit Criteria:** HA failover and backup/restore drills pass; p99 secret read <
20ms; external security audit complete.

---

## Phase 3: Differentiation (Secretless Agents & Governance)

### 3.1 Secretless Agent Gateway (`/cmd/aether-proxy`)

- [ ] Scaffold `cmd/aether-proxy` as a standalone binary (no shared memory or
      key-hierarchy access with `aetherd`).
- [ ] Implement outbound HTTP/HTTPS reverse proxy that fetches short-lived
      credentials from `aetherd` and injects `Authorization` / custom headers.
- [ ] Implement strict destination allow-list (host, method, URL path) and block
      RFC1918/link-local/metadata IPs by default (SSRF protection).
- [ ] Add per-agent rate limiting and request-body/header scrubbing.

### 3.2 MCP Server & Task-Bound Leases

- [ ] Build MCP server (`cmd/aether-mcp` or subcommand) exposing tools:
      `list_available_credentials`, `request_task_access`, `proxy_request`.
- [ ] Ensure MCP responses **never** include raw secret values.
- [ ] Extend `LeaseManager` to support `task_id` and `owner_id` metadata, plus
      `RevokeByTask(task_id)` on task completion.

### 3.3 Advanced Governance & Rotation

- [ ] Implement Change Requests & Approvals (`internal/core/approvals/`): hold
      sensitive KV/policy writes in `pending` state until M-of-N approvers sign
      off.
- [ ] Implement Just-In-Time (JIT) access (`internal/core/jit/`): time-boxed
      elevation requests that auto-expire.
- [ ] Implement One-Time Secret Sharing: encrypted ephemeral link with
      burn-after-read semantics.
- [ ] Implement Consumer-Aware Rotation: record `(identity_id, secret_version)`
      on every read; block old-version retirement or list stragglers until
      consumers migrate.
- [ ] Implement Policy Time Machine: replay historical audit events against a
      draft Cedar policy and output a diff report (newly allowed / newly
      denied).

### 3.4 Syncs, Scanning & Transit

- [ ] Implement two-way secret syncs (`internal/engine/sync/`) for GitHub
      Actions, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, and
      Vercel.
- [ ] Build `cmd/aether-scan` for regex/entropy leak detection + `git`
      pre-commit hook.
- [ ] Build `cmd/aether-migrate` importers for `.env`, HashiCorp Vault, AWS
      Secrets Manager, and Doppler.
- [ ] Implement Canary Secrets: decoy credentials that trigger high-priority
      webhook/SIEM alerts on any read or use.
- [ ] Implement Transit Encryption engine (`internal/engine/transit/`): encrypt,
      decrypt, sign, verify without exposing keys.

**Exit Criteria:** An AI agent completes an end-to-end task through
`aether-proxy` + MCP without ever seeing a raw credential.

---

## Phase 4: Enterprise & Scale

### 4.1 PKI, HSM & Replication

- [ ] Implement internal PKI engine (`internal/engine/pki/`): root/intermediate
      CA, certificate issuance, CRL/OCSP, and ACME support.
- [ ] Add HSM / PKCS#11 unseal and key-wrapping provider.
- [ ] Configure `GOFIPS140=latest` reproducible build pipeline + SBOM generation
      (`syft`/`cosign`).
- [ ] Implement multi-region read-replica / async replication for disaster
      recovery and low-latency global reads.

### 4.2 Extended Ecosystem & Intelligence

- [ ] Build Blast-Radius Graph: index `Identity -> Policy -> Secret/Target`
      edges and generate a one-click rotation plan for compromised identities.
- [ ] Implement Offline Leases: encrypted local cache in SDKs/`aether-agent`
      with strict hardware/time-bound expiry for control-plane outages.
- [ ] Build Java, .NET, and Rust SDKs passing the shared conformance suite.
- [ ] Build IDE extension (VS Code) for referencing secrets without writing
      `.env` files to disk.

**Exit Criteria:** Successful pilot with a regulated enterprise customer.
