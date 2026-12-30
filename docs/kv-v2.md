# KV v2 Secrets Engine (Phase 1, Milestone 1.3)

## Architecture

`internal/kv` implements a versioned, encrypted key-value secrets engine backed by SQLite (`storage.Store`), AES-256-GCM (`internal/crypto`), Vault lifecycle (`internal/vault`), Cedar authorization (`internal/policy`), and tamper-evident audit logging (`internal/audit`).

No public HTTP secret CRUD endpoints are exposed in this milestone.

## Encryption & AAD

- Plaintext secrets are encrypted in memory using `crypto.SealEnvelope` with the vault's in-memory `rootKey` (accessed via `vault.Vault.WithRootKey`) before persistence.
- `path` and `version` are bound into AES-GCM AAD (`aether:kv:v2:<path>:<version>`), preventing ciphertext relocation across paths or versions.
- Plaintext secrets are never persisted or logged.

## Versioning & Compare-and-Swap (CAS)

- Versions are monotonically increasing (`1, 2, 3...`) and allocated atomically inside a SQLite transaction.
- `cas == nil`: unconditional write (creates next version).
- `cas == 0`: create only if absent (`ErrCASConflict` if key already exists).
- `cas == N`: update only if `CurrentVersion == N` (`ErrCASConflict` otherwise).

## Deletion & Backup Limitations

- **Soft Delete (`SoftDelete`):** Sets `deletion_time`; `Get` returns `ErrDeleted`.
- **Restore (`Undelete`):** Clears `deletion_time` while retaining the original version number.
- **Permanent Destruction (`Destroy`):** Sets `destroyed = true` and wipes `Envelope` in SQLite while preserving version metadata.
- **Backup Limitation:** Destroying a version in the active SQLite database does **not** retroactively remove its ciphertext from prior SQLite backups.
