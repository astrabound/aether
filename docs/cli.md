# `aetherctl` CLI (Phase 1, Milestone 1.9)

## Build & Run

```bash
go build -o bin/aetherctl ./cmd/aetherctl
# or run directly:
go run ./cmd/aetherctl help
```

## Available Commands

- `aetherctl status` — Queries `GET /v1/sys/health` and displays initialization
  and seal status.
- `aetherctl health` — Checks server health and returns exit code `3` if
  unreachable or unhealthy.
- `aetherctl version` — Displays CLI version and Go runtime version.
- `aetherctl help` — Displays usage information.

## Configuration & Precedence

CLI flags override environment variables, which override defaults:

| Flag        | Environment Variable | Default                 | Description                       |
| :---------- | :------------------- | :---------------------- | :-------------------------------- |
| `--addr`    | `AETHER_ADDR`        | `http://127.0.0.1:8200` | Aether server URL                 |
| `--cacert`  | `AETHER_CACERT`      | _(none)_                | Custom CA certificate PEM path    |
| `--timeout` | `AETHER_TIMEOUT`     | `10s`                   | HTTP request timeout              |
| `--output`  | `AETHER_OUTPUT`      | `table`                 | Output format (`table` or `json`) |

## TLS

`aetherctl` always verifies TLS certificates (`MinVersion: tls.VersionTLS12`)
and provides no `InsecureSkipVerify` option. Use `--cacert` / `AETHER_CACERT`
for private CAs.

## Exit Codes

- `0`: Success
- `1`: General error (invalid address, network/HTTP error)
- `2`: Usage / configuration error
- `3`: Server unhealthy or unreachable (`aetherctl health`)

## Known Limitations

- Secret CRUD, authentication, and unseal commands are not yet implemented in
  Milestone 1.9.
