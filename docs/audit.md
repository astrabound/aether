# Tamper-Evident Audit Logging (Phase 1, Milestone 1.7)

> **Important:** Aether's audit log is **tamper-evident**, **not tamper-proof**.
> A privileged database administrator or host root user can modify SQLite files;
> cryptographic chaining and external checkpoints exist to _detect_ tampering,
> not physically prevent it. Aether is not yet production-ready.

## Architecture

- **Package:** `internal/audit` (`audit.go`, `event.go`, `repository.go`,
  `writer.go`, `verifier.go`, `errors.go`)
- **Storage:** Append-only `audit_events` table in the existing SQLite database
  (Migration 3). Application-level update and delete operations are
  intentionally omitted.
- **Synchronous Recording:** Security-critical operations record audit events
  synchronously before returning.

## Event Schema (`SchemaVersion = 1`)

Each `Event` includes `EventID`, `SchemaVersion`, `Timestamp` (UTC),
`EventType`, `PrincipalID`, `Action`, `Resource`, `Outcome`, `RequestID`, and
bounded `Metadata` (`MaxMetadataBytes = 4096`). Sensitive metadata keys
(`secret`, `password`, `token`, `key`, `root_key`, `unseal_key`, `share`,
`shamir_share`, `plaintext`) are rejected.

## HMAC-SHA-256 Chain & Canonical Encoding

- `Event.CanonicalBytes()` produces a deterministic, length-prefixed,
  domain-separated (`aether:audit:event:v1`) binary encoding with sorted
  metadata keys.
- `Repository.Append` atomically allocates `sequence = lastSeq + 1`, links
  `previous_mac` (32 zero bytes for sequence 1), and computes:
  `current_mac = HMAC-SHA-256(key, "aether:audit:chain:v1" || seq || previous_mac || canonical_event)`.

## Key Management & External Checkpoints

- `KeyProvider` abstracts MAC key retrieval (`ActiveKey`, `KeyByID`) without
  hardcoding keys or persisting plaintext keys in SQLite.
- `CheckpointStore` (`StoreCheckpoint`, `LoadCheckpoint`) anchors authenticated
  chain heads outside SQLite to detect database truncation or rollback.

## Cedar & Vault Lifecycle Integration

- **Cedar (`internal/policy`):** Records `authorization.allow`,
  `authorization.deny`, `policy.create`, `policy.update`, and `policy.delete`.
  Fails closed if audit persistence fails.
- **Vault (`internal/vault`):** Records `vault.initialize`, `vault.unseal`
  (success/failure), and `vault.seal`. Events occurring while sealed (when MAC
  keys are unavailable) are buffered in memory and flushed upon unseal—a
  documented tradeoff so the vault is not permanently bricked.
