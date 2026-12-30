# Storage Architecture (Phase 0, Milestone 0.2)

## Overview

Aether's storage layer is defined by a database-agnostic interface in
`internal/storage/storage.go` (`Store`, `Tx`, and `Operations`). The SQLite
backend (`internal/storage/sqlite`) provides single-node persistence for
development and early milestones.

## Transaction Guarantees

- `BeginTx(ctx)` starts an atomic SQLite transaction.
- All operations inside `Tx` (`Get`, `Put`, `PutIfAbsent`, `CompareAndSwap`,
  `Delete`) execute within the same transaction and respect `ctx` cancellation.
- `Commit()` and `Rollback()` are guarded against double-invocation; calling
  either after a transaction is closed returns `storage.ErrTxClosed`.
- `CompareAndSwap` executes atomically inside a transaction and distinguishes
  between a missing key (`storage.ErrNotFound`) and a concurrent modification
  (`storage.ErrConflict`).

## SQLite Configuration & Tradeoffs

`sqlite.Open` applies the following settings on startup:

| Setting           | Value  | Rationale & Tradeoff                                                                                                   |
| :---------------- | :----- | :--------------------------------------------------------------------------------------------------------------------- |
| `journal_mode`    | `WAL`  | Allows concurrent reads with a single writer and faster commits; creates `-wal` and `-shm` sidecar files.              |
| `synchronous`     | `FULL` | Ensures `fsync` on every commit for maximum single-node durability against power loss, at a modest write-latency cost. |
| `foreign_keys`    | `ON`   | Enforces referential integrity for future relational tables.                                                           |
| `busy_timeout`    | `5000` | Waits up to 5s on transient locks before returning `SQLITE_BUSY` (mapped to `storage.ErrUnavailable`).                 |
| `SetMaxOpenConns` | `1`    | Guarantees connection-scoped pragmas apply consistently and serializes writes cleanly within a single process.         |

Database files are restricted to `0600` permissions where supported by the OS.

## Migration Workflow

- Applied schema versions are tracked in
  `schema_migrations (version, name, applied_at)`.
- On `Open`, pending migrations are sorted by `Version` and executed in order,
  each inside its own transaction.
- If any migration fails, its transaction is rolled back and `Open` returns an
  error, halting startup without altering prior state.
- Repeated startups are idempotent: already-applied versions are skipped.

## Known Limitations

- Single-node only; no multi-node replication or distributed locking.
- `storage.Store` is provisional and does not yet include namespace scoping or
  list/range queries.
- Values are not yet encrypted at rest (encryption and key hierarchy begin in
  Phase 1).
