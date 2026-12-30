# Aether Vault Threat Model (Phase 1, Milestone 1.11)

> **Disclaimer:** Aether is **not** currently a production-ready vault, does
> **not** claim zero-knowledge security, and does **not** claim FIPS
> certification.

## Protected Assets

1. **Root Encryption Key (`rootKey`):** 32-byte AES-256 key held only in memory
   while unsealed; persisted only as an AES-256-GCM envelope (`sys/root_key`)
   encrypted under the Shamir-reconstructed unseal key.
2. **Shamir Unseal Shares:** Split off-box; never persisted by Aether.
3. **Cedar Policies (`sys/policies/*`):** Authorization rules governing future
   secret and administrative access.
4. **Audit Log (`audit_events`):** HMAC-SHA-256 chained security event log.

## Trust Boundaries

- **Host / OS Boundary:** Root on a running, unsealed host can read process
  memory. Aether assumes a hardened, dedicated host.
- **Network Boundary:** TLS 1.2+ (preferring TLS 1.3) protects data in transit;
  loopback HTTP is permitted only for local development.
- **Process / Storage Boundary:** SQLite (`0600` permissions) is treated as
  untrusted against offline modification by a privileged DBA—hence envelope
  encryption for `rootKey` and HMAC chaining + external checkpoints for
  `audit_events`.

## Threat Evaluation

| Threat                       | Control & Current Status                                                                                                                                |
| :--------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Database / Backup Theft**  | `sys/root_key` is AES-256-GCM encrypted; Shamir shares are not stored in SQLite.                                                                        |
| **Unauthorized HTTP Access** | `SealedMiddleware` (default-deny `503`), `AuthMiddleware` (default-deny `401`), `AuthorizeMiddleware` (Cedar `403`). No secret/admin endpoints exposed. |
| **Malicious Policy Updates** | Optimistic version locking, atomic snapshot activation, Cedar syntax/schema validation, and synchronous audit logging.                                  |
| **Audit-Log Tampering**      | HMAC-SHA-256 chain detects modification, insertion, deletion, and reordering; external `CheckpointStore` detects truncation/rollback.                   |
| **Denial of Service**        | HTTP timeouts, `MaxHeaderBytes` (`64 KiB`), `MaxBodySizeMiddleware` (`413`), and bounded per-IP `RateLimiter` (`429`).                                  |
| **Out-of-Scope Threats**     | Host root/kernel compromise on an unsealed node; physical cold-boot attacks; Go GC memory retention of `[]byte` keys.                                   |
