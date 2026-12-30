# Aether

![Aether](./aether.svg)

Aether is a security-first, open-source (GPL-3.0) secret management platform
built with Go for all (individuals, small/mid-size teams, and enterprise),
delivered self-hosted at `1.0`.

It is designed around three core principles:

1. **Simple to run:** A single server binary with SQLite/`bbolt` for dev and
   PostgreSQL for production, requiring no paid tier for multi-tenancy or high
   availability.
2. **Developer-first:** A fast CLI, typed SDKs, and `run`-style secret injection
   from day one.
3. **Secretless execution for workloads and AI agents:** Workloads and agents
   can use credentials via a brokering proxy without ever seeing the raw secret
   values, backed by a cryptographically verifiable audit trail.

---

## Features

### Core & Essentials

- **Encryption & Sealing:** Envelope encryption (AES-256-GCM) with TLS 1.3 in
  transit; Shamir secret sharing and cloud KMS/HSM auto-unseal.
- **Versioned KV Secrets:** Soft delete, restore, check-and-set (CAS) writes,
  secret references, and organization via projects, environments, and folders.
- **Identity & Access:** Local and OIDC human login (SAML/SCIM planned), plus
  machine identity via tokens, Kubernetes, OIDC federation, and cloud IAM (AWS,
  GCP, Azure).
- **Policy Engine:** Deny-by-default authorization using
  [Cedar](https://www.cedarpolicy.com/) (`cedar-go`) with path and
  attribute-based rules.
- **Dynamic Secrets & Leases:** Short-lived, lease-managed credentials for
  databases (PostgreSQL, MySQL), cloud IAM, and SSH, with TTL tracking and
  automatic revocation.
- **Scheduled Rotation:** Automated rotation for static secrets where dynamic
  credentials aren't supported.
- **Developer Tooling:** CLI (`aetherctl` / `run` injection), REST/gRPC APIs,
  typed SDKs (Go, Python; Java, .NET, Rust planned), Web Console (browse, edit,
  compare environments, view audit), sidecar agent (`aether-agent` for
  auto-auth, templating, and caching), Terraform provider, Kubernetes
  Operator/CSI, CI/CD integrations, and IDE extension (planned).
- **Integrations, Syncs & Migration:** Two-way secret syncs (GitHub, AWS, GCP,
  Azure, Vercel) for governing secrets in external cloud stores, importers
  (`.env`, HashiCorp Vault, AWS, Doppler), and webhooks/event streams for app
  reloads after rotation.
- **Governance & Workflows:** Change requests and approvals, just-in-time (JIT)
  expiring access, one-time secret sharing, and leak scanning with pre-commit
  hooks.
- **High Availability & Recovery:** PostgreSQL-backed HA with tested backup and
  restore workflows.

### Differentiators & Advanced Capabilities

- **Secretless Agent Gateway:** A separate proxy binary that injects credentials
  into outbound requests, enforcing host, method, path, rate, and lifetime
  limits so AI agents and untrusted workloads never handle raw secrets.
- **MCP Server:** Allows AI agents to discover and request access to credentials
  without exposing secret values in model context.
- **Verifiable Audit Log:** Merkle-tree audit log with signed checkpoints and an
  offline verifier, exportable to SIEMs.
- **Consumer-Aware Rotation:** Tracks which identities fetched which secret
  version and retires old versions only after consumers migrate, flagging
  stragglers.
- **Task-Bound Leases:** Ties agent credentials to a specific task ID and human
  owner, revoking all associated leases when the task ends.
- **Policy Time Machine:** Replays historical audit events against proposed
  policy changes to preview what would break or newly open.
- **Canary Secrets & Blast-Radius Graph:** Decoy credentials that alert on use,
  plus dependency mapping to plan one-click rotations if an identity is
  compromised.
- **Offline Leases:** Encrypted local cache with strict expiry so applications
  can survive control-plane outages.
- **Encryption as a Service & PKI:** Transit encryption and built-in PKI/ACME
  (planned for later phases).

---

## High-Level Design (HLD)

### System Architecture

Aether is structured as a **modular monolith** for the control plane (`aetherd`)
paired with isolated edge binaries—most notably the credential-brokering gateway
(`aether-proxy`), which runs in a separate process so untrusted agent traffic
never shares memory with the key hierarchy.

```text
  Humans            Apps and CI              AI agents
  Web UI, CLI       SDKs, operator, agent    MCP server, proxy
        \                  |                     /
         +------- TLS 1.3: gRPC and HTTP/JSON --+
                           |
   +------------------ aetherd (control plane) ------------------+
   | API -> AuthN -> Policy -> Audit -> Router                   |
   | Engines: KV | Dynamic | Rotation | Transit | PKI            |
   | Core: Lease manager | Jobs | Events | Namespaces            |
   | Crypto barrier and seal                                     |
   +-----------+---------------------+---------------------+-----+
               |                     |                     |
         Storage interface       KMS / HSM          Engine plugins
         (PostgreSQL first)      (unseal)           (separate processes)
```

### Key Architectural Decisions

| Area                 | Choice                                      | Rationale                                                              |
| :------------------- | :------------------------------------------ | :--------------------------------------------------------------------- |
| **Deployment Shape** | Modular monolith + edge binaries            | Simpler to secure, reason about, and operate than microservices.       |
| **API Layer**        | Protobuf + ConnectRPC                       | Serves both gRPC and HTTP/JSON from a single handler and schema.       |
| **Storage**          | SQLite + `bbolt` (dev); PostgreSQL (prod)   | Zero-dependency local dev; PostgreSQL for production HA.               |
| **Policy Engine**    | Cedar (`cedar-go`)                          | Human-readable, statically analyzable, and decouples policy from code. |
| **Plugins**          | Out-of-process gRPC (`hashicorp/go-plugin`) | Isolates crashes so a faulty engine plugin cannot take down the core.  |
| **Web Console**      | React (`go:embed`)                          | Preserves the single-binary distribution model.                        |

### Encryption & Key Hierarchy

Aether uses envelope encryption with per-tenant (namespace) isolation:

```text
Unseal key (Shamir shares, KMS or HSM)
  -> wraps Root key
       -> wraps Keyring (versioned system keys)
            -> wraps Namespace key (one per tenant)
                 -> wraps Data key (one per secret version)
                      -> AES-256-GCM encrypts the value
```

- **Authenticated Data (AAD):** Namespace, path, and version are bound as AAD so
  ciphertext cannot be moved or replayed across records.
- **Key Rotation:** Rotating a parent key only re-wraps its child keys.
- **Cryptographic Erasure:** Destroying a namespace key renders that tenant's
  data unreadable (provided wrapped keys are not retained in backups).
- **Post-Quantum Readiness:** Every key, signature, and ciphertext stores an
  algorithm ID to support post-quantum options (such as Go's `crypto/mldsa`)
  without painful migrations.

### Request Path & Failure Rules

Every control-plane request follows a strict pipeline:

1. **Authenticate** and resolve the caller's identity.
2. **Evaluate policy** (deny-by-default).
3. **Record to audit log** — _if the audit log cannot be written, the request is
   refused._
4. **Execute** the operation and issue a lease if the credential is temporary.
5. **Record the outcome** and return.

A sealed server serves only health and unseal endpoints. Lease revocations are
retried until they succeed, with repeated failures raising alerts.

### Security & Threat Model

- **Database / Backup Theft:** Mitigated by envelope encryption with unseal keys
  held externally (KMS/HSM or Shamir shares).
- **Stolen Tokens / Compromised Agents:** Mitigated by short TTLs, workload
  identity, sender binding, and secretless proxying with strict destination
  allow-lists (blocking internal/SSRF ranges by default) and rate limits.
- **Malicious Admins:** Mitigated by split unseal shares, change approvals, and
  externally anchored Merkle-tree audit checkpoints.
- **Go Runtime Hardening:** Short-lived `[]byte` plaintext buffers, disabled
  core dumps, restricted swap, `govulncheck`, parser fuzzing, signed
  reproducible releases with SBOMs, and optional `GOFIPS140` builds (Phase 4).
- **Security Model:** Aether is a secure, server-managed secrets vault, not a
  zero-knowledge system. Secrets are encrypted at rest and in transit.
  Authorized server-side components may decrypt or access secrets when required
  for dynamic credential generation, secret rotation, and credential brokering.
  All such operations are governed by access controls and audit logging.

---

## Repository Layout

```text
/proto              Protobuf API definitions
/cmd                Binaries (server, CLI, agent, proxy, offline verifier)
/internal/core      Seal, crypto barrier, router, lease manager, namespaces
/internal/auth      Authentication methods
/internal/policy    Cedar policy integration
/internal/audit     Merkle hash tree and audit sinks
/internal/storage   Storage interface, PostgreSQL, and bbolt
/internal/engine    Secret engines (KV, dynamic, rotation, transit, PKI)
/pkg/plugin         Public plugin SDK
/sdk                Client SDKs (Go, Python)
/deploy             Helm charts, Kubernetes operator, Terraform
/web                Embedded React console
```

---

## Roadmap

- **Phase 0 — Design:** Threat model, API specification, cryptographic design.
- **Phase 1 — Core:** Seal/unseal, versioned KV, auth, Cedar policies, audit
  log, CLI, and Go SDK (replaces `.env` files).
- **Phase 2 — Production (1.0):** HA, leases, PostgreSQL dynamic secrets,
  scheduled rotation, Web UI, Kubernetes & Terraform integrations, verifiable
  audit.
- **Phase 3 — Differentiate:** Secretless agent proxy, MCP server, approvals,
  secret syncs, leak scanner, consumer-aware rotation, transit encryption.
- **Phase 4 — Enterprise:** Built-in PKI/ACME, HSM/PKCS#11, multi-region
  replication, additional SDKs, blast-radius graph.
