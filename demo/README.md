# Aether Cedar Authorization Demo (`cedar-demo`)

## Purpose

Demonstrates Aether Vault's real `internal/policy` Cedar authorization engine
and `internal/storage/sqlite` persistence layer in a standalone Go module
(`cedar-demo`).

## Module Configuration

`demo/go.mod` references the local Aether module via:

```go
require github.com/astrabound/aether v0.0.0

replace github.com/astrabound/aether => ../
```

## Setup & Run

From the `demo/` directory:

```bash
go run .
```

To run tests:

```bash
go test ./...
```

## Example Output

```text
AETHER CEDAR DEMO

[Authorization]
Alice / ReadSecret / payment -> ALLOW
Alice / DeleteSecret / payment -> DENY
Bob / ReadSecret / payment -> DENY
payment-service / ReadSecret / payment -> ALLOW
payment-service / ReadSecret / analytics -> DENY
Unknown / ReadSecret / payment -> DENY
Alice / UnknownAction / payment -> DENY

[Policy Management]
Create -> PASS
Duplicate ID Rejection -> PASS
Update -> PASS
Version Conflict -> PASS
Delete -> PASS

[Security]
Default Deny -> PASS
Forbid Overrides Permit -> PASS
Invalid Policy Rejection -> PASS

[Persistence]
Reload Policies -> PASS

DEMO COMPLETE
```

## Security Limitations

- Uses a temporary SQLite database in `os.TempDir()` and passes `nil` for
  `VaultStateGate` (no seal/unseal or authentication is exercised in this
  standalone demo).
- Uses fictional identities and resource names; no real secrets or production
  credentials are used.
